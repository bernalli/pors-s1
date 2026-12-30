// SPDX-License-Identifier: MIT
//! Benchmark runner for the SHA-256 layout-v2 profiles.
//!
//! Prints one TSV row per measurement while it runs and Markdown tables at
//! the end. Signing is sampled over many distinct messages and reported as a
//! median, because the two grinding searches make a single signature time a
//! geometric random variable.

#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use pors_s1_offchain_v2_bench::keccak::KeccakBackend;
use pors_s1_offchain_v2_bench::keccak_evm::{self, EVM_S1_20_160, EVM_S1_20_160_V2, EvmParams};
use pors_s1_offchain_v2_bench::layout::{derive_p, key_tag};
use pors_s1_offchain_v2_bench::{
    Backend, CacheTier, Call, Error, HashCounter, KeySpec, Keypair, Params, Rekey, S1_20_160,
    S1_20_160_BALANCED, S1_20_160_D2, S1_20_160_V2_D2, S1_20_160_V2_D2C, S1_20_160_V2_SHA2, Slot,
    Workers, keygen, restore, sign_call, sign_rekey, verify_call, verify_rekey,
};

const PROFILES: [Params; 6] = [
    S1_20_160,
    S1_20_160_BALANCED,
    S1_20_160_D2,
    S1_20_160_V2_D2,
    S1_20_160_V2_D2C,
    S1_20_160_V2_SHA2,
];
const FIRST_NONCE: u32 = 0x0102_0304;
const USAGE: &str = "usage: pors-s1-offchain-v2-bench [--messages N] [--verify N] [--cold N] \
                     [--keccak | --portable-keccak] [PROFILE [{1|4|8} {keygen|512KB|64KB|root}]]";
const TSV_HEADER: &str = "profile\toperation\tworkers\tsamples\tmedian_us\tp95_us\tmin_us\tmax_us\t\
                          median_blocks\tmean_blocks\tbytes";

struct Options {
    /// Distinct messages per signing measurement.
    messages: usize,
    /// Timed verifications per action.
    verify: usize,
    /// Messages signed on the root-only tier, where each one rebuilds the tree.
    cold: usize,
    /// Run EVM-compatible Keccak-256 benchmark (`Auto` or `Portable`).
    keccak: Option<KeccakBackend>,
}

/// Elapsed time and SHA-256 compressions of one operation.
type Sample = (Duration, u64);

struct Row {
    profile: &'static str,
    operation: String,
    workers: usize,
    samples: usize,
    median: Duration,
    p95: Duration,
    min: Duration,
    max: Duration,
    median_blocks: u64,
    mean_blocks: u64,
    bytes: usize,
}

fn timed<T>(run: impl FnOnce(&mut HashCounter) -> T) -> (T, Sample) {
    let mut hashes = HashCounter::new();
    let start = Instant::now();
    let value = run(&mut hashes);
    let elapsed = start.elapsed();
    (value, (elapsed, hashes.blocks()))
}

fn median<T: Ord + Copy>(values: impl Iterator<Item = T>) -> T {
    let mut values: Vec<T> = values.collect();
    values.sort_unstable();
    values[values.len() / 2]
}

fn p95<T: Ord + Copy>(values: impl Iterator<Item = T>) -> T {
    let mut values: Vec<T> = values.collect();
    values.sort_unstable();
    let rank = (95 * values.len()).div_ceil(100).saturating_sub(1);
    values[rank.min(values.len() - 1)]
}

/// Summarizes a non-empty set of samples.
fn row(
    profile: &'static str,
    operation: impl Into<String>,
    workers: usize,
    samples: &[Sample],
    bytes: usize,
) -> Row {
    let times = || samples.iter().map(|sample| sample.0);
    let blocks = || samples.iter().map(|sample| sample.1);
    Row {
        profile,
        operation: operation.into(),
        workers,
        samples: samples.len(),
        median: median(times()),
        p95: p95(times()),
        min: times().min().unwrap_or_default(),
        max: times().max().unwrap_or_default(),
        median_blocks: median(blocks()),
        mean_blocks: blocks().sum::<u64>() / samples.len() as u64,
        bytes,
    }
}

fn micros(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000_000.0
}

fn emit(rows: &mut Vec<Row>, row: Row) {
    println!(
        "{}\t{}\t{}\t{}\t{:.3}\t{:.3}\t{:.3}\t{:.3}\t{}\t{}\t{}",
        row.profile,
        row.operation,
        row.workers,
        row.samples,
        micros(row.median),
        micros(row.p95),
        micros(row.min),
        micros(row.max),
        row.median_blocks,
        row.mean_blocks,
        row.bytes,
    );
    rows.push(row);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The public fixtures of the Keccak reference benchmark.
fn fixture(params: Params) -> KeySpec {
    KeySpec {
        params,
        seed: std::array::from_fn(|i| 0x51 + 3 * i as u8),
        p: derive_p(&[0x11; 20], &[0x42; 32]),
        key_tag: key_tag(1, 0).expect("generation 1 and slot 0 are in range"),
    }
}

fn call_fixture(index: usize) -> Call<'static> {
    Call {
        chain_id: 1,
        account: [0x22; 20],
        nonce: FIRST_NONCE + index as u32,
        valid_until: 1_800_003_600,
        to: [0x33; 20],
        value: 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00,
        data: &[0xde, 0xad, 0, 0xbe, 0xef, 0x01],
    }
}

fn rekey_fixture(index: usize) -> Rekey {
    Rekey {
        account: [0x22; 20],
        new_epoch: 3 + index as u32,
        config: std::array::from_fn(|i| Slot {
            root: [0xa0 + i as u8; 20],
            key_tag: key_tag(3, i as u8).expect("slots are below four"),
        }),
    }
}

fn bench_profile(params: Params, options: &Options, rows: &mut Vec<Row>) -> Result<(), Error> {
    let name = params.name();
    let spec = fixture(params);

    // Keygen with the full cache. The compression count is exact.
    let mut key: Option<Keypair> = None;
    for workers in [Workers::One, Workers::Four, Workers::Eight] {
        let (generated, sample) = timed(|hashes| keygen(&spec, CacheTier::Full, workers, hashes));
        assert_eq!(
            sample.1,
            params.keygen_blocks(),
            "{name}: keygen compressions differ from the exact count"
        );
        if let Some(first) = &key {
            assert_eq!(
                first.public_key().root(),
                generated.public_key().root(),
                "{name}: root differs across worker counts"
            );
        }
        let bytes = generated.cache_bytes();
        emit(rows, row(name, "keygen", workers.count(), &[sample], bytes));
        key = Some(generated);
    }
    let key = key.expect("keygen ran for three worker counts");
    let public = key.public_key();
    println!("# {name}: root {}", hex(&public.root()));

    // Signing over distinct messages. The one-worker pass fixes the
    // signatures; every later pass must reproduce them byte for byte.
    let messages = options.messages;
    let mut signatures: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(messages);
    for workers in [Workers::One, Workers::Four] {
        let mut calls = Vec::with_capacity(messages);
        let mut rekeys = Vec::with_capacity(messages);
        for index in 0..messages {
            let call = call_fixture(index);
            let rekey = rekey_fixture(index);
            let (signed, sample) = timed(|hashes| sign_call(&key, &call, workers, hashes));
            let call_signature = signed?;
            calls.push(sample);
            let (signed, sample) = timed(|hashes| sign_rekey(&key, &rekey, workers, hashes));
            let rekey_signature = signed?;
            rekeys.push(sample);
            match signatures.get(index) {
                Some((first_call, first_rekey)) => assert!(
                    *first_call == call_signature && *first_rekey == rekey_signature,
                    "{name}: signatures differ across worker counts"
                ),
                None => {
                    verify_call(&public, &call, &call_signature, &mut HashCounter::new())?;
                    verify_rekey(&public, &rekey, &rekey_signature, &mut HashCounter::new())?;
                    signatures.push((call_signature, rekey_signature));
                }
            }
        }
        let call_bytes = median(signatures.iter().map(|pair| pair.0.len()));
        let rekey_bytes = median(signatures.iter().map(|pair| pair.1.len()));
        emit(
            rows,
            row(name, "sign_call", workers.count(), &calls, call_bytes),
        );
        emit(
            rows,
            row(name, "sign_rekey", workers.count(), &rekeys, rekey_bytes),
        );
    }

    // Verification is serial; time it over the signed messages in rotation.
    for (operation, is_call) in [("verify_call", true), ("verify_rekey", false)] {
        let mut samples = Vec::with_capacity(options.verify);
        for round in 0..options.verify {
            let index = round % messages;
            let (call_signature, rekey_signature) = &signatures[index];
            let (result, sample) = if is_call {
                let call = call_fixture(index);
                timed(|hashes| verify_call(&public, &call, call_signature, hashes))
            } else {
                let rekey = rekey_fixture(index);
                timed(|hashes| verify_rekey(&public, &rekey, rekey_signature, hashes))
            };
            result?;
            samples.push(sample);
        }
        emit(rows, row(name, operation, 1, &samples, 0));
    }

    // Memory tiers. Each tier is exported, restored against the public root
    // with no keygen, and must sign the same bytes as the full cache.
    let mut seen_cuts = Vec::new();
    for tier in CacheTier::ALL {
        let cut = tier.cut(params.outer_height());
        if seen_cuts.contains(&cut) {
            continue;
        }
        seen_cuts.push(cut);
        let tiered = key
            .retier(tier)
            .expect("the full cache contains every smaller tier");
        let blob = tiered.export_cache();
        let (restored, sample) = timed(|hashes| restore(&spec, public.root(), &blob, hashes));
        let restored = restored?;
        let operation = format!("restore[{}]", tier.name());
        emit(rows, row(name, operation, 1, &[sample], blob.len()));

        let count = match tier {
            CacheTier::Full => 0,
            CacheTier::RootOnly => options.cold.min(messages),
            _ => messages,
        };
        if count == 0 {
            continue;
        }
        for workers in [Workers::One, Workers::Four] {
            let mut samples = Vec::with_capacity(count);
            for (index, (expected, _)) in signatures.iter().enumerate().take(count) {
                let call = call_fixture(index);
                let (signed, sample) = timed(|hashes| sign_call(&restored, &call, workers, hashes));
                assert!(
                    signed? == *expected,
                    "{name}: the {} tier signs different bytes",
                    tier.name()
                );
                samples.push(sample);
            }
            let operation = format!("sign_call[{}]", tier.name());
            let bytes = restored.cache_bytes();
            emit(rows, row(name, operation, workers.count(), &samples, bytes));
        }
    }
    Ok(())
}

/// One keygen sample at the requested cache tier for `/usr/bin/time -l`.
fn isolated(params: Params, workers: &str, mode: &str, rows: &mut Vec<Row>) -> Result<(), String> {
    let workers = workers
        .parse::<usize>()
        .ok()
        .and_then(Workers::from_count)
        .ok_or("worker count must be 1, 4, or 8")?;
    let tier = match mode {
        "keygen" => CacheTier::Full,
        "512KB" => CacheTier::Kb512,
        "64KB" => CacheTier::Kb64,
        "root" => CacheTier::RootOnly,
        _ => return Err("mode must be keygen, 512KB, 64KB, or root".into()),
    };
    let spec = fixture(params);
    let (key, sample) = timed(|hashes| keygen(&spec, tier, workers, hashes));
    assert_eq!(sample.1, params.keygen_blocks());
    println!(
        "# {}: root {}",
        params.name(),
        hex(&key.public_key().root())
    );
    let operation = format!("keygen[{}]", tier.name());
    let bytes = key.cache_bytes();
    emit(
        rows,
        row(params.name(), operation, workers.count(), &[sample], bytes),
    );
    std::hint::black_box(&key);
    Ok(())
}

fn human(duration: Duration) -> String {
    let seconds = duration.as_secs_f64();
    if seconds >= 1.0 {
        format!("{seconds:.3} s")
    } else if seconds >= 1e-3 {
        format!("{:.3} ms", seconds * 1e3)
    } else {
        format!("{:.1} µs", seconds * 1e6)
    }
}

/// Decimal digits in groups of three.
fn group(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// Median times of one operation for several worker counts, or `-`.
fn medians(rows: &[Row], profile: &str, operation: &str, workers: &[usize]) -> String {
    workers
        .iter()
        .map(|&count| {
            rows.iter()
                .find(|row| {
                    row.profile == profile && row.operation == operation && row.workers == count
                })
                .map_or_else(|| "-".to_string(), |row| human(row.median))
        })
        .collect::<Vec<_>>()
        .join(" / ")
}

fn print_markdown(rows: &[Row]) {
    println!();
    println!(
        "| Profile | Keygen 1c / 4c / 8c | Sign CALL 1c / 4c | Sign REKEY 1c / 4c | \
         Verify CALL / REKEY | Keygen blocks |"
    );
    println!("| --- | ---: | ---: | ---: | ---: | ---: |");
    for params in PROFILES {
        let name = params.name();
        if !rows
            .iter()
            .any(|row| row.profile == name && row.operation == "sign_call")
        {
            continue;
        }
        println!(
            "| {name} | {} | {} | {} | {} / {} | {} |",
            medians(rows, name, "keygen", &[1, 4, 8]),
            medians(rows, name, "sign_call", &[1, 4]),
            medians(rows, name, "sign_rekey", &[1, 4]),
            medians(rows, name, "verify_call", &[1]),
            medians(rows, name, "verify_rekey", &[1]),
            group(params.keygen_blocks()),
        );
    }

    println!();
    println!(
        "| Profile | Operation | Workers | Samples | Median | Min | Max | Median blocks | \
         Mean blocks | Bytes |"
    );
    println!("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
    for row in rows {
        println!(
            "| {} | `{}` | {} | {} | {} | {} | {} | {} | {} | {} |",
            row.profile,
            row.operation,
            row.workers,
            row.samples,
            human(row.median),
            human(row.min),
            human(row.max),
            group(row.median_blocks),
            group(row.mean_blocks),
            group(row.bytes as u64),
        );
    }
}

fn bench_keccak_evm(
    params: EvmParams,
    backend: KeccakBackend,
    options: &Options,
    rows: &mut Vec<Row>,
) -> Result<(), Error> {
    let name = params.name();
    let seed: [u8; 32] = std::array::from_fn(|i| 0x51 + 3 * i as u8);
    let p = derive_p(&[0x11; 20], &[0x42; 32]);
    let kt = key_tag(1, 0).expect("slot 0 valid");

    let mut key: Option<keccak_evm::EvmKeypair> = None;
    for workers in [Workers::One, Workers::Four, Workers::Eight] {
        let (generated, sample) =
            timed(|h| keccak_evm::keygen(params, seed, p, kt, workers, backend, h));
        assert_eq!(
            sample.1,
            params.keygen_perms(),
            "{name}: exact Keccak-f mismatch"
        );
        if let Some(prev) = &key {
            assert_eq!(prev.root(), generated.root());
        }
        emit(rows, row(name, "keygen", workers.count(), &[sample], 0));
        key = Some(generated);
    }
    let key = key.unwrap();
    let root_hex = hex(&key.root());
    println!("# {name} ({}): root {root_hex}", backend.name());
    if params.id() == EVM_S1_20_160_V2.id() {
        assert_eq!(
            root_hex, "82a681a91b17b692662850078a20bbb3cd735f03",
            "S1-20-160-V2 slot-0 root must match EVM KAT bit-for-bit"
        );
    }

    let messages = options.messages;
    let mut sigs = Vec::with_capacity(messages);
    for workers in [Workers::One, Workers::Four] {
        let mut calls = Vec::with_capacity(messages);
        let mut rekeys = Vec::with_capacity(messages);
        for index in 0..messages {
            let call = call_fixture(index);
            let rekey = rekey_fixture(index);
            let (s_call, sc) = timed(|h| keccak_evm::sign_call(&key, &call, workers, h));
            let s_call = s_call?;
            calls.push(sc);
            let (s_rekey, sr) = timed(|h| keccak_evm::sign_rekey(&key, &rekey, workers, h));
            let s_rekey = s_rekey?;
            rekeys.push(sr);
            if let Some((prev_c, prev_r)) = sigs.get(index) {
                assert!(prev_c == &s_call && prev_r == &s_rekey);
            } else {
                keccak_evm::verify_call(&key, &call, &s_call, &mut HashCounter::new())?;
                keccak_evm::verify_rekey(&key, &rekey, &s_rekey, &mut HashCounter::new())?;
                sigs.push((s_call, s_rekey));
            }
        }
        let c_bytes = median(sigs.iter().map(|s| s.0.len()));
        let r_bytes = median(sigs.iter().map(|s| s.1.len()));
        emit(
            rows,
            row(name, "sign_call", workers.count(), &calls, c_bytes),
        );
        emit(
            rows,
            row(name, "sign_rekey", workers.count(), &rekeys, r_bytes),
        );
    }

    for (op, is_call) in [("verify_call", true), ("verify_rekey", false)] {
        let mut samples = Vec::with_capacity(options.verify);
        for round in 0..options.verify {
            let index = round % messages;
            let (sc, sr) = &sigs[index];
            let (res, sample) = if is_call {
                let call = call_fixture(index);
                timed(|h| keccak_evm::verify_call(&key, &call, sc, h))
            } else {
                let rekey = rekey_fixture(index);
                timed(|h| keccak_evm::verify_rekey(&key, &rekey, sr, h))
            };
            res?;
            samples.push(sample);
        }
        emit(rows, row(name, op, 1, &samples, 0));
    }
    Ok(())
}

fn parse(args: &[String]) -> Result<(Options, Vec<&str>), String> {
    let mut options = Options {
        messages: 31,
        verify: 101,
        cold: 3,
        keccak: None,
    };
    let mut positional = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--keccak" => options.keccak = Some(KeccakBackend::Auto),
            "--portable-keccak" => options.keccak = Some(KeccakBackend::Portable),
            "--messages" | "--verify" | "--cold" => {
                let value: usize = args
                    .next()
                    .and_then(|value| value.parse::<usize>().ok())
                    .ok_or_else(|| format!("{arg} needs a number\n{USAGE}"))?;
                match arg.as_str() {
                    "--messages" => options.messages = value,
                    "--verify" => options.verify = value,
                    _ => options.cold = value,
                }
            }
            flag if flag.starts_with("--") => {
                return Err(format!("unknown option {flag}\n{USAGE}"));
            }
            name => positional.push(name),
        }
    }
    // Odd sample counts make the median a measured sample.
    options.messages = options.messages.max(1) | 1;
    options.verify = options.verify.max(1) | 1;
    Ok((options, positional))
}

fn find_profile(name: &str) -> Result<Params, String> {
    PROFILES
        .into_iter()
        .find(|params| params.name() == name)
        .ok_or_else(|| {
            let known: Vec<_> = PROFILES.iter().map(|params| params.name()).collect();
            format!(
                "unknown profile {name}; expected one of {}",
                known.join(", ")
            )
        })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if cfg!(debug_assertions) {
        return Err("run this benchmark with cargo run --offline --release".into());
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (options, positional) = parse(&args)?;

    if let Some(k_backend) = options.keccak {
        println!(
            "# {} / {} / Keccak-256 backend: {} / {} messages per signing row",
            std::env::consts::OS,
            std::env::consts::ARCH,
            k_backend.name(),
            options.messages,
        );
        println!("{TSV_HEADER}");
        let mut rows = Vec::new();
        let targets: &[EvmParams] = match positional.as_slice() {
            [] => &[EVM_S1_20_160, EVM_S1_20_160_V2],
            ["S1-20-160"] => &[EVM_S1_20_160],
            ["S1-20-160-V2"] => &[EVM_S1_20_160_V2],
            _ => return Err("with --keccak, pass S1-20-160, S1-20-160-V2, or omit".into()),
        };
        for &params in targets {
            bench_keccak_evm(params, k_backend, &options, &mut rows)?;
        }
        return Ok(());
    }

    println!(
        "# {} / {} / SHA-256 backend: {} / {} messages per signing row",
        std::env::consts::OS,
        std::env::consts::ARCH,
        Backend::Auto.name(),
        options.messages,
    );
    println!("{TSV_HEADER}");

    let mut rows = Vec::new();
    match positional.as_slice() {
        [] => {
            for params in PROFILES {
                bench_profile(params, &options, &mut rows)?;
            }
        }
        [profile] => bench_profile(find_profile(profile)?, &options, &mut rows)?,
        [profile, workers, mode] => isolated(find_profile(profile)?, workers, mode, &mut rows)?,
        _ => return Err(USAGE.into()),
    }
    print_markdown(&rows);
    Ok(())
}
