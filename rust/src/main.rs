// SPDX-License-Identifier: MIT
//! Deterministic fixtures and release-mode smoke measurements.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use pors_s1::adrs::{derive_p, key_tag};
use pors_s1::params::SIGNATURE_HEADER_LEN;
use pors_s1::{
    AccountContext, Call, CallRekey, Error, HashCounter, Keypair, Params, PublicKey, S1_16_128,
    S1_20_134, S1_20_160, S1_20_160_BALANCED, S1_20_160_M123, S1_20_160_M124, S1_20_160_M125,
    S1_20_160_M127, S1_20_160_STARK, S1_20_160_V2, S1_20_160L_FAST, S1_20_160L_TIGHT, Slot,
    Workers, build_xmss_cache_payload, call_rekey_to_carry, encode_cached_call, encode_call,
    encode_call_rekey, encode_rekey, keygen_with_workers, sign_call_rekey_unchecked,
    sign_call_rekey_with_workers, sign_call_with_workers, sign_rekey_with_workers,
    verify_cached_call_envelope, verify_call, verify_call_envelope, verify_call_rekey_envelope,
    verify_carry_envelope, verify_rekey, verify_rekey_envelope,
};

mod fixtures;
use fixtures::{ACCOUNT, BIRTH_SALT, FACTORY, MASK, demo_keys, demo_rekey, demo_seed, hex};

const VERIFY_SAMPLES: usize = 101;

const CALL: Call<'static> = Call {
    chain_id: ACCOUNT.chain_id,
    account: ACCOUNT.account,
    nonce: ACCOUNT.nonce,
    valid_until: ACCOUNT.timestamp + 3600,
    to: [0x33; 20],
    value: 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00,
    data: &[0xde, 0xad, 0, 0xbe, 0xef, 0x01],
};

fn measure<T>(op: impl FnOnce(&mut HashCounter) -> T) -> (T, Duration, HashCounter) {
    let mut hashes = HashCounter::default();
    let start = Instant::now();
    let output = op(&mut hashes);
    (output, start.elapsed(), hashes)
}

fn measure_verification(
    mut verify: impl FnMut(&mut HashCounter) -> Result<(), Error>,
) -> Result<(Duration, HashCounter), Error> {
    let mut samples = [(Duration::ZERO, HashCounter::default()); VERIFY_SAMPLES];
    for sample in &mut samples {
        let (verified, elapsed, hashes) = measure(&mut verify);
        verified?;
        *sample = (elapsed, hashes);
    }
    samples.sort_unstable_by_key(|&(elapsed, _)| elapsed);
    Ok(samples[VERIFY_SAMPLES / 2])
}

fn report(
    profile: &str,
    threads: usize,
    op: &str,
    elapsed: Duration,
    hashes: HashCounter,
    signature_len: Option<usize>,
) {
    let bytes = signature_len.map_or_else(|| "-".into(), |len| len.to_string());
    println!(
        "{profile:<19} {threads:>7} {op:<13} {:>14.3} {:>9} {:>13} {:>14}",
        elapsed.as_secs_f64() * 1_000_000.0,
        bytes,
        hashes.calls(),
        hashes.permutations(),
    );
}

fn bench_profile<const N: usize>(
    params: Params<N>,
    workers: Workers,
) -> Result<[Vec<u8>; 2], Error> {
    let p = derive_p(&FACTORY, &BIRTH_SALT);
    let name = params.name();
    let threads = workers.count();
    let (key, elapsed, count) =
        measure(|hashes| keygen_with_workers(params, demo_seed(0), p, 4, workers, hashes));
    report(name, threads, "keygen", elapsed, count, None);
    let public = key.public_key();

    let (call_sig, elapsed, count) =
        measure(|hashes| sign_call_with_workers(&key, &CALL, workers, hashes));
    let call_sig = call_sig?;
    let bytes = Some(call_sig.len());
    report(name, threads, "sign_call", elapsed, count, bytes);
    let (elapsed, count) =
        measure_verification(|hashes| verify_call(&public, &CALL, &call_sig, hashes))?;
    report(name, threads, "verify_call", elapsed, count, bytes);

    let rekey = demo_rekey::<N>();
    let (rekey_sig, elapsed, count) =
        measure(|hashes| sign_rekey_with_workers(&key, &rekey, workers, hashes));
    let rekey_sig = rekey_sig?;
    let bytes = Some(rekey_sig.len());
    report(name, threads, "sign_rekey", elapsed, count, bytes);
    let (elapsed, count) =
        measure_verification(|hashes| verify_rekey(&public, &rekey, &rekey_sig, hashes))?;
    report(name, threads, "verify_rekey", elapsed, count, bytes);
    Ok([call_sig, rekey_sig])
}

fn bench_both<const N: usize>(params: Params<N>) -> Result<(), Error> {
    let serial = bench_profile(params, Workers::One)?;
    let parallel = bench_profile(params, Workers::Four)?;
    for (i, op) in ["CALL", "REKEY"].into_iter().enumerate() {
        assert!(
            serial[i] == parallel[i],
            "{} {op} signatures differ",
            params.name()
        );
    }
    Ok(())
}

fn bench() -> Result<(), Box<dyn std::error::Error>> {
    println!("{} / {}", std::env::consts::OS, std::env::consts::ARCH);
    println!(
        "Keygen and signing use single samples. Verification reports medians of {VERIFY_SAMPLES} samples."
    );
    println!(
        "profile             threads operation            time (us) sig bytes  Keccak calls   Keccak-f perm"
    );
    bench_both(S1_20_160)?;
    bench_both(S1_20_134)?;
    bench_both(S1_16_128)?;
    bench_both(S1_20_160_STARK)?;
    bench_both(S1_20_160_BALANCED)?;
    bench_both(S1_20_160L_FAST)?;
    bench_both(S1_20_160L_TIGHT)?;
    println!("CALL and REKEY signatures match across modes for all seven profiles");
    Ok(())
}

fn json_signatures<const N: usize>(json: &mut String, params: Params<N>, sigs: &[Vec<u8>; 2]) {
    write!(json, "[").unwrap();
    for (i, signature) in sigs.iter().enumerate() {
        let auth_count = (signature.len() - SIGNATURE_HEADER_LEN) / N
            - params.k()
            - params.l()
            - usize::from(params.xmss_height());
        let ctr_f = u32::from_be_bytes(signature[16..20].try_into().unwrap());
        let ctr_w = u32::from_be_bytes([0, signature[20], signature[21], signature[22]]);
        if i != 0 {
            write!(json, ", ").unwrap();
        }
        write!(
            json,
            r#"{{"r":"{}","ctr_f":{ctr_f},"ctr_w":{ctr_w},"m_auth":{auth_count},"bytes":"{}"}}"#,
            hex(&signature[..16]),
            hex(signature),
        )
        .unwrap();
    }
    write!(json, "]").unwrap();
}

fn kat<const N: usize>(
    json: &mut String,
    params: Params<N>,
    workers: Workers,
) -> Result<(), Error> {
    let hashes = &mut HashCounter::default();
    let (signers, public) = demo_keys(params, workers, hashes);
    let calls = [
        sign_call_with_workers(&signers[0], &CALL, workers, hashes)?,
        sign_call_with_workers(&signers[1], &CALL, workers, hashes)?,
    ];
    let rekey = demo_rekey::<N>();
    let rekeys = [
        sign_rekey_with_workers(&signers[0], &rekey, workers, hashes)?,
        sign_rekey_with_workers(&signers[1], &rekey, workers, hashes)?,
    ];
    let call_wire = encode_call(&CALL, MASK, [&calls[0], &calls[1]])?;
    let rekey_wire = encode_rekey(&rekey, MASK, [&rekeys[0], &rekeys[1]])?;
    assert_eq!(
        verify_call_envelope(&public, &ACCOUNT, &call_wire, hashes)?,
        CALL
    );
    assert_eq!(
        verify_rekey_envelope(&public, &ACCOUNT, &rekey_wire, hashes)?,
        rekey
    );

    write!(json, r#"    {{"profile":"{}","param_id":{},"n":{},"h":{},"H":{},"k":{},"z":{},"w":{},"L":{},"S":{},"m_max":{},"keys":["#,
        params.name(), params.id(), params.n(), params.xmss_height(), params.pors_height(),
        params.k(), params.z(), params.w(), params.l(), params.s(), params.m_max(),
    ).unwrap();
    for (i, key) in public.iter().enumerate() {
        if i != 0 {
            write!(json, ",").unwrap();
        }
        let stored = Slot::from_public(key);
        write!(
            json,
            r#"{{"slot":{i},"key_tag":{},"root":"{}","stored_root":"{}""#,
            key.key_tag(),
            hex(key.root()),
            hex(&stored.root),
        )
        .unwrap();
        if i == 0 || i == 3 {
            write!(json, r#","seed":"{}""#, hex(&demo_seed(i as u8))).unwrap();
        }
        write!(json, "}}").unwrap();
    }

    write!(json, r#"],"call":{{"nonce":{},"valid_until":{},"to":"{}","value":"{}","data":"{}","signatures":"#,
        CALL.nonce, CALL.valid_until, hex(&CALL.to), CALL.value, hex(CALL.data),
    ).unwrap();
    json_signatures(json, params, &calls);
    write!(
        json,
        r#","calldata":"{}"}},"rekey":{{"new_epoch":{},"config":["#,
        hex(&call_wire),
        rekey.new_epoch,
    )
    .unwrap();
    for (i, slot) in rekey.config.iter().enumerate() {
        if i != 0 {
            write!(json, ",").unwrap();
        }
        write!(
            json,
            r#"{{"root":"{}","key_tag":{}}}"#,
            hex(&slot.root),
            slot.key_tag
        )
        .unwrap();
    }
    write!(json, r#"],"signatures":"#).unwrap();
    json_signatures(json, params, &rekeys);
    write!(json, r#","calldata":"{}"}}}}"#, hex(&rekey_wire)).unwrap();
    Ok(())
}

fn gen_kats(path: &Path, workers: Workers) -> Result<(), Box<dyn std::error::Error>> {
    let mut json = String::new();
    writeln!(
        json,
        r#"{{"format":"pors-s1-daily-v1","factory":"{}","birth_salt":"{}","p":"{}","account":"{}","chain_id":{},"mask":{},"epoch":{},"timestamp":{},"profiles":["#,
        hex(&FACTORY),
        hex(&BIRTH_SALT),
        hex(&derive_p(&FACTORY, &BIRTH_SALT)),
        hex(&ACCOUNT.account),
        ACCOUNT.chain_id,
        MASK,
        ACCOUNT.epoch,
        ACCOUNT.timestamp,
    )?;
    kat(&mut json, S1_20_160, workers)?;
    writeln!(json, ",")?;
    kat(&mut json, S1_20_134, workers)?;
    writeln!(json, ",")?;
    kat(&mut json, S1_16_128, workers)?;
    writeln!(json, "\n]}}")?;
    std::fs::write(path, json)?;
    println!("wrote {}", path.display());
    Ok(())
}

fn full_demo_keys<const N: usize>(
    params: Params<N>,
    workers: Workers,
    hashes: &mut HashCounter,
) -> ([Keypair<N>; 4], [PublicKey<N>; 4]) {
    let p = derive_p(&FACTORY, &BIRTH_SALT);
    let keys: [Keypair<N>; 4] = std::array::from_fn(|slot| {
        keygen_with_workers(
            params,
            demo_seed(slot as u8),
            p,
            key_tag(1, slot as u8).unwrap(),
            workers,
            hashes,
        )
    });
    let pubkeys = keys.each_ref().map(Keypair::public_key);
    (keys, pubkeys)
}

fn routine_rekey_config<const N: usize>(current: &[PublicKey<N>; 4], new_epoch: u32) -> [Slot; 4] {
    std::array::from_fn(|i| {
        if i == 0 || i == 3 {
            let mut root = [0; 20];
            root[..N].fill(0xa0 + i as u8);
            Slot {
                root,
                key_tag: key_tag(new_epoch, i as u8).unwrap(),
            }
        } else {
            Slot::from_public(&current[i])
        }
    })
}

fn write_slots(json: &mut String, slots: &[Slot; 4]) {
    json.push('[');
    for (i, slot) in slots.iter().enumerate() {
        if i != 0 {
            json.push(',');
        }
        write!(
            json,
            r#"{{"slot":{i},"root":"{}","key_tag":{}}}"#,
            hex(&slot.root),
            slot.key_tag
        )
        .unwrap();
    }
    json.push(']');
}

fn gen_extensions_kats(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    const RELAY_CHAIN_ID: u64 = 42_161;
    let mut hashes = HashCounter::default();
    let (keys20, pub20) = full_demo_keys(S1_20_160, Workers::Four, &mut hashes);
    let cache_t4 = build_xmss_cache_payload(&keys20, 4)?;
    let cache_t6 = build_xmss_cache_payload(&keys20, 6)?;
    let cache_t8 = build_xmss_cache_payload(&keys20, 8)?;

    let mut json = String::new();
    writeln!(
        json,
        r#"{{"format":"pors-s1-extensions-v1","factory":"{}","birth_salt":"{}","p":"{}","account":"{}","chain_id":{},"relay_chain_id":{},"mask":{},"cached_mask":{},"epoch":{},"timestamp":{},"#,
        hex(&FACTORY),
        hex(&BIRTH_SALT),
        hex(&derive_p(&FACTORY, &BIRTH_SALT)),
        hex(&ACCOUNT.account),
        ACCOUNT.chain_id,
        RELAY_CHAIN_ID,
        MASK,
        MASK | 0x80,
        ACCOUNT.epoch,
        ACCOUNT.timestamp,
    )?;

    let stored20 = pub20.each_ref().map(Slot::from_public);
    write!(json, r#"  "s1_20_160_keys":"#)?;
    write_slots(&mut json, &stored20);
    writeln!(
        json,
        r#","caches":{{"t4":"{}","t6":"{}","t8":"{}"}},"packages":["#,
        hex(&cache_t4),
        hex(&cache_t6),
        hex(&cache_t8),
    )?;

    // Preserve the published reference timings as fixture metadata. Fresh wall times
    // are printed below, but vary by host and cannot be part of a KAT comparison.
    let m_tiers = [
        ("m131", S1_20_160, [175262, 89122], [49105, 25666]),
        ("m127", S1_20_160_M127, [187079, 260279], [51860, 70649]),
        ("m125", S1_20_160_M125, [187143, 256079], [51513, 69157]),
        ("m124", S1_20_160_M124, [2986532, 269769], [780967, 71118]),
        ("m123", S1_20_160_M123, [4058439, 259543], [1102789, 69245]),
    ];
    struct SignedTier {
        label: &'static str,
        params: Params<20>,
        sigs: [Vec<u8>; 2],
        m_auth: [usize; 2],
        ctr_f: [u32; 2],
        sign_1c_us: [u128; 2],
        sign_4c_us: [u128; 2],
        calls_1c: [u64; 2],
    }
    let mut signed_tiers = Vec::new();
    println!("m_tier   slot   m_auth       ctr_f   sign_1c (ms)   sign_4c (ms)   keccak_1c");
    for (label, tier_params, sign_1c_us, sign_4c_us) in m_tiers {
        let k0 = keys20[0].with_m_max(tier_params.name(), tier_params.m_max());
        let k3 = keys20[3].with_m_max(tier_params.name(), tier_params.m_max());
        let (s0_1c, t0_1c, c0_1c) =
            measure(|h| sign_call_with_workers(&k0, &CALL, Workers::One, h));
        let s0_1c = s0_1c?;
        let (s0_4c, t0_4c, _) = measure(|h| sign_call_with_workers(&k0, &CALL, Workers::Four, h));
        let s0_4c = s0_4c?;
        assert_eq!(s0_1c, s0_4c);

        let (s3_1c, t3_1c, c3_1c) =
            measure(|h| sign_call_with_workers(&k3, &CALL, Workers::One, h));
        let s3_1c = s3_1c?;
        let (s3_4c, t3_4c, _) = measure(|h| sign_call_with_workers(&k3, &CALL, Workers::Four, h));
        let s3_4c = s3_4c?;
        assert_eq!(s3_1c, s3_4c);

        let m0 = (s0_1c.len() - SIGNATURE_HEADER_LEN) / 20 - 12 - 27 - 15;
        let m3 = (s3_1c.len() - SIGNATURE_HEADER_LEN) / 20 - 12 - 27 - 15;
        let cf0 = u32::from_be_bytes(s0_1c[16..20].try_into().unwrap());
        let cf3 = u32::from_be_bytes(s3_1c[16..20].try_into().unwrap());
        println!(
            "{label:<8}    0      {m0:>3}  {cf0:>10}   {:>12.2}   {:>12.2}  {:>10}",
            t0_1c.as_secs_f64() * 1e3,
            t0_4c.as_secs_f64() * 1e3,
            c0_1c.calls()
        );
        println!(
            "{label:<8}    3      {m3:>3}  {cf3:>10}   {:>12.2}   {:>12.2}  {:>10}",
            t3_1c.as_secs_f64() * 1e3,
            t3_4c.as_secs_f64() * 1e3,
            c3_1c.calls()
        );
        signed_tiers.push(SignedTier {
            label,
            params: tier_params,
            sigs: [s0_1c, s3_1c],
            m_auth: [m0, m3],
            ctr_f: [cf0, cf3],
            sign_1c_us,
            sign_4c_us,
            calls_1c: [c0_1c.calls(), c3_1c.calls()],
        });
    }

    let package_specs: &[(&str, &str, u8)] = &[
        ("P0_m131_t0", "m131", 0),
        ("P0_m131_t8", "m131", 8),
        ("P1_m127_t0", "m127", 0),
        ("P2_m127_t4", "m127", 4),
        ("P3_m127_t8", "m127", 8),
        ("P4_m125_t0", "m125", 0),
        ("P4_m125_t4", "m125", 4),
        ("P4_m125_t6", "m125", 6),
        ("P4_m125_t8", "m125", 8),
        ("P5_m124_t8", "m124", 8),
        ("P6_m123_t8", "m123", 8),
    ];
    for (idx, &(pkg_name, tier_label, cache_t)) in package_specs.iter().enumerate() {
        let tier = signed_tiers.iter().find(|t| t.label == tier_label).unwrap();
        let calldata = if cache_t == 0 {
            let wire = encode_call(&CALL, MASK, [&tier.sigs[0], &tier.sigs[1]])?;
            assert_eq!(
                verify_call_envelope(&pub20, &ACCOUNT, &wire, &mut hashes)?,
                CALL
            );
            wire
        } else {
            let wire =
                encode_cached_call(&pub20, &CALL, MASK, cache_t, [&tier.sigs[0], &tier.sigs[1]])?;
            let cache_ref = match cache_t {
                4 => &cache_t4,
                6 => &cache_t6,
                8 => &cache_t8,
                _ => unreachable!(),
            };
            assert_eq!(
                verify_cached_call_envelope(
                    &pub20,
                    cache_ref,
                    cache_t,
                    &ACCOUNT,
                    &wire,
                    &mut hashes
                )?,
                CALL
            );
            wire
        };
        if idx != 0 {
            writeln!(json, ",")?;
        }
        write!(
            json,
            r#"    {{"package":"{pkg_name}","m_max":{},"cache_t":{cache_t},"mask":{},"m_auth":[{},{}],"ctr_f":[{},{}],"sign_1c_us":[{},{}],"sign_4c_us":[{},{}],"keccak_calls_1c":[{},{}],"calldata_bytes":{},"calldata":"{}"}}"#,
            tier.params.m_max(),
            if cache_t == 0 { MASK } else { MASK | 0x80 },
            tier.m_auth[0],
            tier.m_auth[1],
            tier.ctr_f[0],
            tier.ctr_f[1],
            tier.sign_1c_us[0],
            tier.sign_1c_us[1],
            tier.sign_4c_us[0],
            tier.sign_4c_us[1],
            tier.calls_1c[0],
            tier.calls_1c[1],
            calldata.len(),
            hex(&calldata),
        )?;
    }
    writeln!(json, "\n  ],")?;

    // 16-byte profile (paramId = 3) cached t=4 vector for cross-width coverage.
    let (keys16_full, pub16_full) = full_demo_keys(S1_16_128, Workers::Four, &mut hashes);
    let cache16_t4 = build_xmss_cache_payload(&keys16_full, 4)?;
    let sigs16 = [
        sign_call_with_workers(&keys16_full[0], &CALL, Workers::Four, &mut hashes)?,
        sign_call_with_workers(&keys16_full[3], &CALL, Workers::Four, &mut hashes)?,
    ];
    let call16_uncached = encode_call(&CALL, MASK, [&sigs16[0], &sigs16[1]])?;
    let call16_cached = encode_cached_call(&pub16_full, &CALL, MASK, 4, [&sigs16[0], &sigs16[1]])?;
    assert_eq!(
        verify_cached_call_envelope(
            &pub16_full,
            &cache16_t4,
            4,
            &ACCOUNT,
            &call16_cached,
            &mut hashes
        )?,
        CALL
    );
    let stored16 = pub16_full.each_ref().map(Slot::from_public);
    write!(
        json,
        r#"  "s1_16_128_cached":{{"param_id":3,"cache_t":4,"keys":"#
    )?;
    write_slots(&mut json, &stored16);
    writeln!(
        json,
        r#","cache_nodes":"{}","uncached_calldata":"{}","cached_calldata":"{}"}},"#,
        hex(&cache16_t4),
        hex(&call16_uncached),
        hex(&call16_cached),
    )?;

    // Auto-Rekey (0x03 CALLREKEY & 0x04 CARRY) across all 3 profiles (matching pors_s1_kats.json initial keys!).
    writeln!(json, r#"  "auto_rekey":["#)?;
    fn write_auto_rekey_entry<const N: usize>(
        json: &mut String,
        params: Params<N>,
        relay_chain_id: u64,
        hashes: &mut HashCounter,
    ) -> Result<(), Error> {
        let (signers, public) = demo_keys(params, Workers::Four, hashes);
        let current_slots = public.each_ref().map(Slot::from_public);
        let new_epoch = 3;
        let new_cfg = routine_rekey_config(&public, new_epoch);
        let cr = CallRekey {
            call: CALL,
            new_epoch,
            config: new_cfg,
        };
        let sig_lo = sign_call_rekey_with_workers(&signers[0], &cr, Workers::Four, hashes)?;
        let sig_hi = sign_call_rekey_with_workers(&signers[1], &cr, Workers::Four, hashes)?;
        let wire_03 = encode_call_rekey(&cr, MASK, [&sig_lo, &sig_hi])?;
        let wire_04 = call_rekey_to_carry(&wire_03, ACCOUNT.chain_id)?;
        assert_eq!(
            verify_call_rekey_envelope(&public, &ACCOUNT, &wire_03, hashes)?,
            cr
        );
        let remote_ctx = AccountContext {
            chain_id: relay_chain_id,
            nonce: ACCOUNT.nonce + 77,
            timestamp: CALL.valid_until + 100_000,
            ..ACCOUNT
        };
        assert_eq!(
            verify_carry_envelope(&public, &remote_ctx, &wire_04, hashes)?,
            cr
        );

        //Baseline 0x01 CALL on exact same keys for apples-to-apples delta.
        let call_lo = sign_call_with_workers(&signers[0], &CALL, Workers::Four, hashes)?;
        let call_hi = sign_call_with_workers(&signers[1], &CALL, Workers::Four, hashes)?;
        let wire_01 = encode_call(&CALL, MASK, [&call_lo, &call_hi])?;

        write!(
            json,
            r#"    {{"profile":"{}","param_id":{},"new_epoch":{new_epoch},"current_keys":"#,
            params.name(),
            params.id(),
        )
        .unwrap();
        write_slots(json, &current_slots);
        write!(json, r#","new_config":"#).unwrap();
        write_slots(json, &new_cfg);
        write!(
            json,
            r#","call_01_bytes":{},"call_rekey_03_bytes":{},"carry_04_bytes":{},"call_rekey_03":"{}","carry_04":"{}"}}"#,
            wire_01.len(),
            wire_03.len(),
            wire_04.len(),
            hex(&wire_03),
            hex(&wire_04),
        )
        .unwrap();
        Ok(())
    }

    write_auto_rekey_entry(&mut json, S1_20_160, RELAY_CHAIN_ID, &mut hashes)?;
    writeln!(json, ",")?;
    write_auto_rekey_entry(&mut json, S1_20_134, RELAY_CHAIN_ID, &mut hashes)?;
    writeln!(json, ",")?;
    write_auto_rekey_entry(&mut json, S1_16_128, RELAY_CHAIN_ID, &mut hashes)?;
    writeln!(json, "\n  ],")?;

    // Signed negative CallRekey / Carry malformed configs (rejected AFTER both signatures verify!).
    writeln!(json, r#"  "bad_call_rekey":["#)?;
    {
        let (signers20, pub20_kat) = demo_keys(S1_20_160, Workers::Four, &mut hashes);
        let cur20 = pub20_kat.each_ref().map(Slot::from_public);
        let base_cfg = demo_rekey::<20>().config;
        let mut dup_root = base_cfg;
        dup_root[2].root = base_cfg[1].root;
        let mut dup_tag = base_cfg;
        dup_tag[2].key_tag = base_cfg[1].key_tag;
        let mut bad_parity = base_cfg;
        bad_parity[2].key_tag = key_tag(4, 1).unwrap();

        let cases20 = [
            ("duplicate_root", dup_root),
            ("duplicate_key_tag", dup_tag),
            ("bad_slot_parity", bad_parity),
        ];
        for (i, (case_name, cfg)) in cases20.iter().enumerate() {
            let cr = CallRekey {
                call: CALL,
                new_epoch: 3,
                config: *cfg,
            };
            let lo = sign_call_rekey_unchecked(&signers20[0], &cr, Workers::Four, &mut hashes)?;
            let hi = sign_call_rekey_unchecked(&signers20[1], &cr, Workers::Four, &mut hashes)?;
            let w03 = encode_call_rekey(&cr, MASK, [&lo, &hi])?;
            let w04 = call_rekey_to_carry(&w03, ACCOUNT.chain_id)?;
            if i != 0 {
                writeln!(json, ",")?;
            }
            write!(
                json,
                r#"    {{"case":"{case_name}","param_id":1,"current_keys":"#
            )?;
            write_slots(&mut json, &cur20);
            write!(
                json,
                r#","call_rekey_03":"{}","carry_04":"{}"}}"#,
                hex(&w03),
                hex(&w04),
            )?;
        }
        writeln!(json, ",")?;

        let (signers16, pub16_kat) = demo_keys(S1_16_128, Workers::Four, &mut hashes);
        let cur16 = pub16_kat.each_ref().map(Slot::from_public);
        let mut bad_pad = demo_rekey::<16>().config;
        bad_pad[2].root[16..].copy_from_slice(&[1, 2, 3, 4]);
        let cr16 = CallRekey {
            call: CALL,
            new_epoch: 3,
            config: bad_pad,
        };
        let lo16 = sign_call_rekey_unchecked(&signers16[0], &cr16, Workers::Four, &mut hashes)?;
        let hi16 = sign_call_rekey_unchecked(&signers16[1], &cr16, Workers::Four, &mut hashes)?;
        let w03_16 = encode_call_rekey(&cr16, MASK, [&lo16, &hi16])?;
        let w04_16 = call_rekey_to_carry(&w03_16, ACCOUNT.chain_id)?;
        write!(
            json,
            r#"    {{"case":"nonzero_root_padding","param_id":3,"current_keys":"#
        )?;
        write_slots(&mut json, &cur16);
        write!(
            json,
            r#","call_rekey_03":"{}","carry_04":"{}"}}"#,
            hex(&w03_16),
            hex(&w04_16),
        )?;
    }
    writeln!(json, "\n  ]\n}}")?;

    std::fs::write(path, json)?;
    println!("wrote {}", path.display());
    Ok(())
}

fn gen_v2_kats(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    const RELAY_CHAIN_ID: u64 = 42_161;
    let params = S1_20_160_V2;
    let p = derive_p(&FACTORY, &BIRTH_SALT);
    let mut hashes = HashCounter::default();
    let keys: [Keypair<20>; 4] = std::array::from_fn(|slot| {
        keygen_with_workers(
            params,
            demo_seed(slot as u8),
            p,
            key_tag(1, slot as u8).unwrap(),
            Workers::Four,
            &mut hashes,
        )
    });
    let pub_keys = keys.each_ref().map(Keypair::public_key);
    let slots = pub_keys.each_ref().map(Slot::from_public);
    let cache_t4 = build_xmss_cache_payload(&keys, 4)?;
    let cache_t6 = build_xmss_cache_payload(&keys, 6)?;
    let cache_t8 = build_xmss_cache_payload(&keys, 8)?;

    let (sig0, dur0, _) = measure(|h| sign_call_with_workers(&keys[0], &CALL, Workers::Four, h));
    let sig0 = sig0?;
    let (sig3, dur3, _) = measure(|h| sign_call_with_workers(&keys[3], &CALL, Workers::Four, h));
    let sig3 = sig3?;
    let m0 = (sig0.len() - SIGNATURE_HEADER_LEN) / 20
        - params.k()
        - params.l()
        - usize::from(params.xmss_height());
    let m3 = (sig3.len() - SIGNATURE_HEADER_LEN) / 20
        - params.k()
        - params.l()
        - usize::from(params.xmss_height());

    let call_t0 = encode_call(&CALL, MASK, [&sig0, &sig3])?;
    let call_t4 = encode_cached_call(&pub_keys, &CALL, MASK, 4, [&sig0, &sig3])?;
    let call_t6 = encode_cached_call(&pub_keys, &CALL, MASK, 6, [&sig0, &sig3])?;
    let call_t8 = encode_cached_call(&pub_keys, &CALL, MASK, 8, [&sig0, &sig3])?;
    assert_eq!(
        verify_call_envelope(&pub_keys, &ACCOUNT, &call_t0, &mut hashes)?,
        CALL
    );
    assert_eq!(
        verify_cached_call_envelope(&pub_keys, &cache_t4, 4, &ACCOUNT, &call_t4, &mut hashes)?,
        CALL
    );
    assert_eq!(
        verify_cached_call_envelope(&pub_keys, &cache_t6, 6, &ACCOUNT, &call_t6, &mut hashes)?,
        CALL
    );
    assert_eq!(
        verify_cached_call_envelope(&pub_keys, &cache_t8, 8, &ACCOUNT, &call_t8, &mut hashes)?,
        CALL
    );

    // A bounded-top-digit profile also carries one CALL whose first signature
    // is honest except that its WOTS+C digits exceed the cap. The over-cap
    // digest is rare, so a message can exhaust the 24-bit counter: try a few.
    let mut over_cap = None;
    if params.top_digit_cap() < params.l() {
        for tweak in 1..=64 {
            let call = Call {
                value: CALL.value + tweak,
                ..CALL
            };
            let workers = Workers::Four;
            match pors_s1::sign_call_over_top_digit_cap(&keys[0], &call, workers, &mut hashes) {
                Ok(bad) => {
                    let good = sign_call_with_workers(&keys[3], &call, workers, &mut hashes)?;
                    let wire = encode_call(&call, MASK, [&bad, &good])?;
                    let verdict = verify_call_envelope(&pub_keys, &ACCOUNT, &wire, &mut hashes);
                    assert_eq!(verdict, Err(Error::TooManyTopDigits));
                    over_cap = Some((wire, bad.len()));
                    break;
                }
                Err(Error::WotsGrindExhausted) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if over_cap.is_none() {
            return Err("no over-cap WOTS+C digest in 64 messages".into());
        }
    }

    let rekey = demo_rekey::<20>();
    let rsig0 = sign_rekey_with_workers(&keys[0], &rekey, Workers::Four, &mut hashes)?;
    let rsig3 = sign_rekey_with_workers(&keys[3], &rekey, Workers::Four, &mut hashes)?;
    let rekey_wire = encode_rekey(&rekey, MASK, [&rsig0, &rsig3])?;
    assert_eq!(
        verify_rekey_envelope(&pub_keys, &ACCOUNT, &rekey_wire, &mut hashes)?,
        rekey
    );

    let cr = CallRekey {
        call: CALL,
        new_epoch: 2,
        config: std::array::from_fn(|i| {
            let mut root = [0u8; 20];
            root.fill(0xb0 + i as u8);
            Slot {
                root,
                key_tag: key_tag(2, i as u8).unwrap(),
            }
        }),
    };
    let cr0 = sign_call_rekey_with_workers(&keys[0], &cr, Workers::Four, &mut hashes)?;
    let cr3 = sign_call_rekey_with_workers(&keys[3], &cr, Workers::Four, &mut hashes)?;
    let cr_wire = encode_call_rekey(&cr, MASK, [&cr0, &cr3])?;
    let carry_wire = call_rekey_to_carry(&cr_wire, ACCOUNT.chain_id)?;
    assert_eq!(
        verify_call_rekey_envelope(&pub_keys, &ACCOUNT, &cr_wire, &mut hashes)?,
        cr
    );
    let remote_ctx = AccountContext {
        chain_id: RELAY_CHAIN_ID,
        nonce: 99,
        timestamp: CALL.valid_until + 100_000,
        ..ACCOUNT
    };
    assert_eq!(
        verify_carry_envelope(&pub_keys, &remote_ctx, &carry_wire, &mut hashes)?,
        cr
    );

    let write_slots_json = |out: &mut String, list: &[Slot; 4]| {
        out.push('[');
        for (i, s) in list.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            write!(
                out,
                r#"{{"root":"{}","key_tag":{}}}"#,
                hex(&s.root),
                s.key_tag
            )
            .unwrap();
        }
        out.push(']');
    };

    let mut json = String::new();
    writeln!(json, "{{")?;
    writeln!(json, r#"  "profile": "{}","#, params.name())?;
    writeln!(json, r#"  "param_id": {},"#, params.id())?;
    writeln!(json, r#"  "factory": "{}","#, hex(&FACTORY))?;
    writeln!(json, r#"  "birth_salt": "{}","#, hex(&BIRTH_SALT))?;
    writeln!(json, r#"  "public_seed_p": "{}","#, hex(&p))?;
    writeln!(json, r#"  "account": "{}","#, hex(&ACCOUNT.account))?;
    writeln!(json, r#"  "chain_id": {},"#, ACCOUNT.chain_id)?;
    writeln!(json, r#"  "relay_chain_id": {RELAY_CHAIN_ID},"#)?;
    writeln!(json, r#"  "epoch": {},"#, ACCOUNT.epoch)?;
    writeln!(json, r#"  "timestamp": {},"#, ACCOUNT.timestamp)?;
    writeln!(json, r#"  "mask": {MASK},"#)?;
    writeln!(
        json,
        r#"  "call": {{"nonce":{},"valid_until":{},"to":"{}","value":"{}","data":"{}"}},"#,
        CALL.nonce,
        CALL.valid_until,
        hex(&CALL.to),
        CALL.value,
        hex(CALL.data),
    )?;
    write!(json, r#"  "keys": "#)?;
    write_slots_json(&mut json, &slots);
    writeln!(json, ",")?;
    writeln!(json, r#"  "m_auth_call": [{m0}, {m3}],"#)?;
    writeln!(
        json,
        r#"  "caches": {{"t4":"{}","t6":"{}","t8":"{}"}},"#,
        hex(&cache_t4),
        hex(&cache_t6),
        hex(&cache_t8),
    )?;
    writeln!(
        json,
        r#"  "call_t0": {{"bytes":{},"calldata":"{}"}},"#,
        call_t0.len(),
        hex(&call_t0),
    )?;
    writeln!(
        json,
        r#"  "call_t4": {{"bytes":{},"calldata":"{}"}},"#,
        call_t4.len(),
        hex(&call_t4),
    )?;
    writeln!(
        json,
        r#"  "call_t6": {{"bytes":{},"calldata":"{}"}},"#,
        call_t6.len(),
        hex(&call_t6),
    )?;
    writeln!(
        json,
        r#"  "call_t8": {{"bytes":{},"calldata":"{}"}},"#,
        call_t8.len(),
        hex(&call_t8),
    )?;
    write!(
        json,
        r#"  "rekey": {{"new_epoch":{},"config":"#,
        rekey.new_epoch
    )?;
    write_slots_json(&mut json, &rekey.config);
    writeln!(
        json,
        r#","bytes":{},"calldata":"{}"}},"#,
        rekey_wire.len(),
        hex(&rekey_wire),
    )?;
    write!(
        json,
        r#"  "call_rekey": {{"new_epoch":{},"config":"#,
        cr.new_epoch
    )?;
    write_slots_json(&mut json, &cr.config);
    write!(
        json,
        r#","call_rekey_03_bytes":{},"carry_04_bytes":{},"call_rekey_03":"{}","carry_04":"{}"}}"#,
        cr_wire.len(),
        carry_wire.len(),
        hex(&cr_wire),
        hex(&carry_wire),
    )?;
    if let Some((wire, first_sig_bytes)) = &over_cap {
        writeln!(json, ",")?;
        write!(
            json,
            r#"  "call_t0_over_top_digit_cap": {{"bytes":{},"first_sig_bytes":{first_sig_bytes},"calldata":"{}"}}"#,
            wire.len(),
            hex(wire),
        )?;
    }
    writeln!(json, "\n}}")?;

    std::fs::write(path, json)?;
    println!(
        "wrote {} (m_auth=[{m0},{m3}], t0={}B, t8={}B, sign4c=[{:.1},{:.1}]ms)",
        path.display(),
        call_t0.len(),
        call_t8.len(),
        dur0.as_secs_f64() * 1e3,
        dur3.as_secs_f64() * 1e3,
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == "--bench" => bench(),
        [flag, out] if flag == "--gen-extensions-kats" => gen_extensions_kats(Path::new(out)),
        [flag, out] if flag == "--gen-v2-kats" => gen_v2_kats(Path::new(out)),
        [flag, out] if flag == "--gen-kats" => gen_kats(Path::new(out), Workers::One),
        [flag, out, workers] if flag == "--gen-kats" && workers == "4" => {
            gen_kats(Path::new(out), Workers::Four)
        }
        [flag, out, workers] if flag == "--gen-kats" && workers == "1" => {
            gen_kats(Path::new(out), Workers::One)
        }
        _ => Err(
            "usage: pors-s1 --bench | --gen-kats <out.json> [1|4] | --gen-extensions-kats <out.json> | --gen-v2-kats <out.json>"
                .into(),
        ),
    }
}
