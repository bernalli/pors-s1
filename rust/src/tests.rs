// SPDX-License-Identifier: MIT

use super::*;
use crate::adrs::{derive_p, key_tag};
use crate::params::TEST;

const ACCOUNT: AccountContext = AccountContext {
    account: [0x22; 20],
    chain_id: 0x0102_0304_0506_0708,
    nonce: 0x1122_3344,
    epoch: 5,
    timestamp: 500,
};

const CALL: Call<'static> = Call {
    account: ACCOUNT.account,
    chain_id: ACCOUNT.chain_id,
    nonce: ACCOUNT.nonce,
    valid_until: 0x8877_6655_4433_2211,
    to: [0x33; 20],
    value: 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00,
    data: &[0xde, 0xad, 0, 0xbe, 0xef],
};

fn rekey() -> Rekey {
    Rekey {
        account: ACCOUNT.account,
        new_epoch: 7,
        config: std::array::from_fn(|i| {
            let mut root = [0; 20];
            root[..16].fill(0x91 + i as u8);
            Slot {
                root,
                key_tag: 8 + i as u32,
            }
        }),
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut result = String::new();
    for byte in bytes {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

fn fixture() -> ([Keypair<16>; 2], [PublicKey<16>; 4]) {
    let p = derive_p(&[0x11; 20], &[0x42; 32]);
    let signers = [0, 3].map(|i| {
        keygen(
            TEST,
            [i + 1; 32],
            p,
            key_tag(1, i).unwrap(),
            &mut HashCounter::default(),
        )
    });
    let public = std::array::from_fn(|i| match i {
        0 => signers[0].public_key(),
        3 => signers[1].public_key(),
        _ => PublicKey::new(TEST, p, 4 + i as u32, [i as u8; 16]),
    });
    (signers, public)
}

#[test]
fn birth_salt_and_mu_known_answers() {
    // Valori verificati con cast keccak su preimage costruite separatamente.
    let p = derive_p(&[0x11; 20], &[0x42; 32]);
    assert_eq!(hex(&p), "99fb615433d6d559d53811d909f92ab0fdae6417");
    let public = PublicKey::new(S1_16_128, p, 0x0102_0304, [0xa7; 16]);
    let r = [0xb8; R_LEN];
    let hashes = &mut HashCounter::default();
    let rekey = rekey();
    for (action, expected) in [
        (
            Action::Call(&CALL),
            "bfb8a33ec1c90ed48d542fe5d5c6892b9debe4f3849490c6483a3b3b6e19ba99",
        ),
        (
            Action::Rekey(&rekey),
            "f8f440d88081c40255092022d99c034f11e1c9a566e4251eaefcda460c662c7a",
        ),
    ] {
        assert_eq!(
            hex(&mu(&public, action.domain(), &r, &action.fields(), hashes)),
            expected
        );
    }
    assert_eq!(hashes.calls(), 2);
    assert_eq!(hashes.permutations(), 4);
}

#[test]
fn profile_sizes_match_the_wire_formula() {
    assert_eq!(S1_20_160.max_signature_len(), 3723);
    assert_eq!(S1_20_134.max_signature_len(), 3183);
    assert_eq!(S1_16_128.max_signature_len(), 2471);
    assert_eq!(S1_20_160_STARK.max_signature_len(), 3723);
    assert_eq!(S1_20_160_BALANCED.max_signature_len(), 3843);
    assert_eq!(S1_20_160L_FAST.max_signature_len(), 3903);
    assert_eq!(S1_20_160L_TIGHT.max_signature_len(), 3703);
}

#[test]
fn stark_profiles_match_the_exact_slot_budget() {
    // Same worst-case count as l0_stark_slots in scripts/pors_s1_security_dp.py.
    // A 2^14-row trace holds 655 Keccak-f slots of 25 rows.
    for (params, id, s, expected_slots) in [
        (S1_20_160_STARK, 4, 1243, 654),
        (S1_20_160_BALANCED, 5, 1250, 655),
        (S1_20_160L_FAST, 6, 1255, 655),
        (S1_20_160L_TIGHT, 7, 1241, 655),
    ] {
        assert_eq!((params.id(), params.s()), (id, s));
        let max_step = usize::from(params.w()) - 1;
        let sum = usize::from(params.s());
        let pors = params.k() + (params.m_max() + params.k() - 1);
        let chains = (params.l() * max_step - sum) + sum / max_step;
        let wots_pk = (PREFIX_LEN + params.l() * params.n()).div_ceil(keccak::RATE);
        // The leading 3 covers mu, H_msg, and the WOTS digest.
        let slots = 3 + pors + chains + wots_pk + usize::from(params.xmss_height());
        assert_eq!(slots, expected_slots, "{}", params.name());
    }
}

#[test]
fn deterministic_signing_and_exact_hash_counts() {
    let p = [0x99; 20];
    let mut hashes = HashCounter::default();
    let key = keygen(TEST, [2; 32], p, 4, &mut hashes);
    let leaves = 1u64 << TEST.xmss_height;
    let keygen_calls = leaves * (u64::from(TEST.w) * TEST.l as u64 + 1) + leaves - 1;
    assert_eq!(hashes.calls(), keygen_calls);
    assert_eq!(hashes.permutations(), keygen_calls);

    let sig = sign_call(&key, &CALL, &mut HashCounter::default()).unwrap();
    assert_eq!(
        sign_call(&key, &CALL, &mut HashCounter::default()).unwrap(),
        sig
    );
    let mut hashes = HashCounter::default();
    assert_eq!(
        verify_call(&key.public_key(), &CALL, &sig, &mut hashes),
        Ok(())
    );
    let m =
        (sig.len() - SIGNATURE_HEADER_LEN) / 16 - TEST.k - TEST.l - usize::from(TEST.xmss_height);
    let chain_steps = TEST.l as u64 * u64::from(TEST.w - 1) - u64::from(TEST.s);
    assert_eq!(
        hashes.calls(),
        (2 * TEST.k + m + 3 + usize::from(TEST.xmss_height)) as u64 + chain_steps
    );
    assert_eq!(hashes.permutations(), hashes.calls() + 1);
}

#[test]
fn signing_matches_across_worker_counts() {
    let hashes = &mut HashCounter::default();
    let key = keygen(TEST, [2; 32], [0x99; 20], 4, hashes);
    let rekey = rekey();

    assert_eq!(
        sign_call_with_workers(&key, &CALL, Workers::One, hashes).unwrap(),
        sign_call_with_workers(&key, &CALL, Workers::Four, hashes).unwrap(),
        "CALL signatures differ across worker counts"
    );
    assert_eq!(
        sign_rekey_with_workers(&key, &rekey, Workers::One, hashes).unwrap(),
        sign_rekey_with_workers(&key, &rekey, Workers::Four, hashes).unwrap(),
        "REKEY signatures differ across worker counts"
    );
}

#[test]
fn call_binds_all_fields_and_key_context() {
    let ([signer, _], _) = fixture();
    let hashes = &mut HashCounter::default();
    let key = signer.public_key();
    let sig = sign_call(&signer, &CALL, hashes).unwrap();
    let changes = [
        Call {
            chain_id: 1,
            ..CALL
        },
        Call {
            account: [2; 20],
            ..CALL
        },
        Call { nonce: 1, ..CALL },
        Call {
            valid_until: 0,
            ..CALL
        },
        Call {
            to: [3; 20],
            ..CALL
        },
        Call { value: 1, ..CALL },
        Call {
            data: &[0xde, 0xad, 0xbe, 0xef],
            ..CALL
        },
    ];
    for call in &changes {
        assert!(verify_call(&key, call, &sig, hashes).is_err());
    }
    for wrong_key in [
        PublicKey::new(TEST, key.ctx.p, 8, key.root),
        PublicKey::new(TEST, [0; 20], 4, key.root),
        PublicKey::new(Params { id: 0xfe, ..TEST }, key.ctx.p, 4, key.root),
        PublicKey::new(TEST, key.ctx.p, 4, [0; 16]),
    ] {
        assert!(verify_call(&wrong_key, &CALL, &sig, hashes).is_err());
    }
    assert!(verify_rekey(&key, &rekey(), &sig, hashes).is_err());
}

#[test]
fn rejects_truncated_extended_and_modified_signatures() {
    let ([signer, _], _) = fixture();
    let key = signer.public_key();
    let hashes = &mut HashCounter::default();
    let signature = sign_call(&signer, &CALL, hashes).unwrap();
    for len in [0, 15, 20, 22, 23, signature.len() - 1] {
        assert_eq!(
            verify_call(&key, &CALL, &signature[..len], hashes),
            Err(Error::WrongLength)
        );
    }
    let mut extended = signature.clone();
    extended.extend_from_slice(&[0; 16]);
    assert_eq!(
        verify_call(&key, &CALL, &extended, hashes),
        Err(Error::WrongLength)
    );
    let mut altered = signature;
    *altered.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify_call(&key, &CALL, &altered, hashes),
        Err(Error::WrongRoot)
    );
}

#[test]
fn call_envelope_round_trip_and_rejections() {
    let ([first, last], keys) = fixture();
    let hashes = &mut HashCounter::default();
    let lo = sign_call(&first, &CALL, hashes).unwrap();
    let hi = sign_call(&last, &CALL, hashes).unwrap();
    let calldata = encode_call(&CALL, 0x09, [&lo, &hi]).unwrap();
    assert_eq!(
        &calldata[..14],
        &[
            1, 9, 0x11, 0x22, 0x33, 0x44, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11
        ]
    );
    assert_eq!(&calldata[50..57], &[0, 5, 0xde, 0xad, 0, 0xbe, 0xef]);
    assert_eq!(
        verify_call_envelope(&keys, &ACCOUNT, &calldata, hashes),
        Ok(CALL)
    );

    let at_expiry = AccountContext {
        timestamp: CALL.valid_until,
        ..ACCOUNT
    };
    assert_eq!(
        verify_call_envelope(&keys, &at_expiry, &calldata, hashes),
        Ok(CALL)
    );
    let expired = AccountContext {
        timestamp: CALL.valid_until + 1,
        ..ACCOUNT
    };
    assert_eq!(
        verify_call_envelope(&keys, &expired, &calldata, hashes),
        Err(Error::Expired)
    );
    let wrong_nonce = AccountContext {
        nonce: CALL.nonce + 1,
        ..ACCOUNT
    };
    assert_eq!(
        verify_call_envelope(&keys, &wrong_nonce, &calldata, hashes),
        Err(Error::InvalidNonce)
    );

    let swapped = encode_call(&CALL, 0x09, [&hi, &lo]).unwrap();
    assert!(verify_call_envelope(&keys, &ACCOUNT, &swapped, hashes).is_err());
    let mut extended = calldata;
    extended.push(0);
    assert_eq!(
        verify_call_envelope(&keys, &ACCOUNT, &extended, hashes),
        Err(Error::WrongLength)
    );
    extended[50..52].copy_from_slice(&[0xff; 2]);
    assert_eq!(
        verify_call_envelope(&keys, &ACCOUNT, &extended, hashes),
        Err(Error::WrongLength)
    );
}

#[test]
fn rekey_envelope_binds_configuration_and_ignores_chain() {
    let ([first, last], keys) = fixture();
    let hashes = &mut HashCounter::default();
    let rekey = rekey();
    let lo = sign_rekey(&first, &rekey, hashes).unwrap();
    let hi = sign_rekey(&last, &rekey, hashes).unwrap();
    let calldata = encode_rekey(&rekey, 0x09, [&lo, &hi]).unwrap();
    assert_eq!(&calldata[..6], &[2, 9, 0, 0, 0, 7]);
    assert_eq!(&calldata[6..26], &rekey.config[0].root);
    assert_eq!(&calldata[26..30], &[0, 0, 0, 8]);
    assert_eq!(&calldata[102..102 + lo.len()], lo);
    let other_chain = AccountContext {
        chain_id: 999,
        ..ACCOUNT
    };
    assert_eq!(
        verify_rekey_envelope(&keys, &ACCOUNT, &calldata, hashes),
        Ok(rekey)
    );
    assert_eq!(
        verify_rekey_envelope(&keys, &other_chain, &calldata, hashes),
        Ok(rekey)
    );

    for epoch in [rekey.new_epoch, rekey.new_epoch + 1] {
        let stale = AccountContext { epoch, ..ACCOUNT };
        assert_eq!(
            verify_rekey_envelope(&keys, &stale, &calldata, hashes),
            Err(Error::InvalidEpoch)
        );
    }

    let mut equivocation = rekey;
    equivocation.config[0].root[0] ^= 1;
    assert!(verify_rekey(&keys[0], &equivocation, &lo, hashes).is_err());
    assert_ne!(
        sign_rekey(&first, &equivocation, hashes).unwrap()[..16],
        lo[..16]
    );
    assert!(verify_call(&keys[0], &CALL, &lo, hashes).is_err());
}

#[test]
fn rekey_rejects_duplicate_and_noncanonical_configuration() {
    let ([key, _], _) = fixture();
    let hashes = &mut HashCounter::default();
    let valid = rekey();
    let mut bad = valid;
    bad.config[1].root = bad.config[0].root;
    assert_eq!(sign_rekey(&key, &bad, hashes), Err(Error::InvalidConfig));
    bad = valid;
    bad.config[1].key_tag = bad.config[0].key_tag;
    assert_eq!(sign_rekey(&key, &bad, hashes), Err(Error::InvalidConfig));
    bad = valid;
    bad.config[1].root = [0; 20];
    assert_eq!(sign_rekey(&key, &bad, hashes), Err(Error::InvalidConfig));
    bad = valid;
    bad.config[1].root[19] = 1;
    assert_eq!(sign_rekey(&key, &bad, hashes), Err(Error::InvalidConfig));
}

#[test]
fn rejects_call_data_that_cannot_fit_the_wire() {
    let oversized = vec![0; usize::from(u16::MAX) + 1];
    let call = Call {
        data: &oversized,
        ..CALL
    };
    let ([key, _], _) = fixture();
    assert_eq!(
        encode_call(&call, 0x09, [&[], &[]]),
        Err(Error::WrongLength)
    );
    assert_eq!(
        sign_call(&key, &call, &mut HashCounter::default()),
        Err(Error::WrongLength)
    );
}

#[test]
fn call_rekey_and_carry_sign_once_round_trip_and_refusals() {
    let ([first, last], keys) = fixture();
    let hashes = &mut HashCounter::default();
    let mut cfg = keys.each_ref().map(Slot::from_public);
    // Routine auto-rekey: rotate signing slots 0 and 3 to generation 2, keep slots 1 and 2.
    cfg[0] = Slot {
        root: [0xd0; 20],
        key_tag: key_tag(2, 0).unwrap(),
    };
    cfg[0].root[16..].fill(0);
    cfg[3] = Slot {
        root: [0xd3; 20],
        key_tag: key_tag(2, 3).unwrap(),
    };
    cfg[3].root[16..].fill(0);

    let cr = CallRekey {
        call: CALL,
        new_epoch: ACCOUNT.epoch + 1,
        config: cfg,
    };
    let lo = sign_call_rekey(&first, &cr, hashes).unwrap();
    let hi = sign_call_rekey(&last, &cr, hashes).unwrap();
    let wire_03 = encode_call_rekey(&cr, 0x09, [&lo, &hi]).unwrap();
    let wire_04 = call_rekey_to_carry(&wire_03, ACCOUNT.chain_id).unwrap();
    assert_eq!(
        wire_04,
        encode_carry(&cr, 0x09, [&lo, &hi]).unwrap(),
        "0x03 -> 0x04 conversion must match direct Carry encoding"
    );

    // Home chain accepts 0x03 and refuses 0x04.
    assert_eq!(
        verify_call_rekey_envelope(&keys, &ACCOUNT, &wire_03, hashes),
        Ok(cr)
    );
    assert_eq!(
        verify_carry_envelope(&keys, &ACCOUNT, &wire_04, hashes),
        Err(Error::WrongChain)
    );

    // Remote chain refuses 0x03 (wrong chain_id) and accepts 0x04 even after expiry & different nonce!
    let remote = AccountContext {
        chain_id: ACCOUNT.chain_id + 99,
        nonce: ACCOUNT.nonce + 500,
        timestamp: CALL.valid_until + 999_999,
        ..ACCOUNT
    };
    assert!(verify_call_rekey_envelope(&keys, &remote, &wire_03, hashes).is_err());
    assert_eq!(
        verify_carry_envelope(&keys, &remote, &wire_04, hashes),
        Ok(cr)
    );

    // Strictly increasing epoch enforced on both 0x03 and 0x04.
    let stale = AccountContext {
        epoch: cr.new_epoch,
        ..ACCOUNT
    };
    assert_eq!(
        verify_call_rekey_envelope(&keys, &stale, &wire_03, hashes),
        Err(Error::InvalidEpoch)
    );
    let stale_remote = AccountContext {
        epoch: cr.new_epoch,
        ..remote
    };
    assert_eq!(
        verify_carry_envelope(&keys, &stale_remote, &wire_04, hashes),
        Err(Error::InvalidEpoch)
    );
}

fn cache_fixture(hashes: &mut HashCounter) -> [Keypair<20>; 4] {
    const FAST_CACHE_TEST: Params<20> = Params {
        name: "test-cache-20",
        id: 1,
        xmss_height: 6,
        pors_height: 8,
        k: 4,
        z: 4,
        w: 64,
        l: 4,
        s: 126,
        m_max: 22,
    };
    let p = derive_p(&[0x11; 20], &[0x42; 32]);
    std::array::from_fn(|slot| {
        keygen(
            FAST_CACHE_TEST,
            [0x31 + slot as u8; 32],
            p,
            key_tag(1, slot as u8).unwrap(),
            hashes,
        )
    })
}

#[test]
fn xmss_top_cache_verifies_stripped_signatures_without_resigning() {
    let hashes = &mut HashCounter::default();
    let keypairs = cache_fixture(hashes);
    let pubkeys = keypairs.each_ref().map(Keypair::public_key);
    let cache_t4 = build_xmss_cache_payload(&keypairs, 4).unwrap();
    assert_eq!(cache_t4.len(), 4 * 16 * 20);

    let lo = sign_call(&keypairs[0], &CALL, hashes).unwrap();
    let hi = sign_call(&keypairs[3], &CALL, hashes).unwrap();
    let uncached = encode_call(&CALL, 0x09, [&lo, &hi]).unwrap();
    let cached = encode_cached_call(&pubkeys, &CALL, 0x09, 4, [&lo, &hi]).unwrap();
    assert_eq!(uncached.len() - cached.len(), 2 * 4 * 20);

    assert_eq!(
        verify_call_envelope(&pubkeys, &ACCOUNT, &uncached, hashes),
        Ok(CALL)
    );
    assert_eq!(
        verify_cached_call_envelope(&pubkeys, &cache_t4, 4, &ACCOUNT, &cached, hashes),
        Ok(CALL)
    );

    // Tampered cache payload fails both activation verification and cached-path lookup.
    let mut bad_cache = cache_t4.clone();
    bad_cache[0] ^= 1;
    assert_eq!(
        verify_xmss_cache_payload(&pubkeys, 4, &bad_cache),
        Err(Error::WrongRoot)
    );
    for b in &mut bad_cache {
        *b ^= 0xff;
    }
    assert_eq!(
        verify_cached_call_envelope(&pubkeys, &bad_cache, 4, &ACCOUNT, &cached, hashes),
        Err(Error::WrongRoot)
    );

    // Tamper only slot 1, which mask 0x09 never reads: the verifier must still
    // authenticate the whole cache against all four roots (as 0x05 does on chain).
    let mut unread_tamper = cache_t4.clone();
    unread_tamper[16 * 20] ^= 1;
    let before = *hashes;
    assert_eq!(
        verify_cached_call_envelope(&pubkeys, &unread_tamper, 4, &ACCOUNT, &cached, hashes),
        Err(Error::WrongRoot)
    );
    // Authenticating slots 0 and 1 takes 15 hashes each before the mismatch.
    assert_eq!(hashes.calls() - before.calls(), 30);
    assert_eq!(hashes.permutations() - before.permutations(), 30);
}

#[test]
fn ordinary_call_nonce_upper_bound() {
    let ([first, last], keys) = fixture();
    let hashes = &mut HashCounter::default();
    for (nonce, expected_error) in [(u32::MAX - 1, None), (u32::MAX, Some(Error::InvalidNonce))] {
        let call = Call { nonce, ..CALL };
        let account = AccountContext { nonce, ..ACCOUNT };
        let lo = sign_call(&first, &call, hashes).unwrap();
        let hi = sign_call(&last, &call, hashes).unwrap();
        let wire = encode_call(&call, 0x09, [&lo, &hi]).unwrap();
        assert_eq!(
            verify_call_envelope(&keys, &account, &wire, hashes),
            expected_error.map_or(Ok(call), Err),
            "nonce {nonce}"
        );
    }
}

#[test]
fn cached_call_nonce_upper_bound() {
    let hashes = &mut HashCounter::default();
    let keypairs = cache_fixture(hashes);
    let keys = keypairs.each_ref().map(Keypair::public_key);
    let cache = build_xmss_cache_payload(&keypairs, 4).unwrap();
    for (nonce, expected_error) in [(u32::MAX - 1, None), (u32::MAX, Some(Error::InvalidNonce))] {
        let call = Call { nonce, ..CALL };
        let account = AccountContext { nonce, ..ACCOUNT };
        let lo = sign_call(&keypairs[0], &call, hashes).unwrap();
        let hi = sign_call(&keypairs[3], &call, hashes).unwrap();
        let wire = encode_cached_call(&keys, &call, 0x09, 4, [&lo, &hi]).unwrap();
        assert_eq!(
            verify_cached_call_envelope(&keys, &cache, 4, &account, &wire, hashes),
            expected_error.map_or(Ok(call), Err),
            "nonce {nonce}"
        );
    }
}

#[test]
fn rotations_round_trip_with_full_and_cached_paths() {
    let hashes = &mut HashCounter::default();
    let keypairs = cache_fixture(hashes);
    let keys = keypairs.each_ref().map(Keypair::public_key);
    let cache = build_xmss_cache_payload(&keypairs, 4).unwrap();
    let deeper_cache = build_xmss_cache_payload(&keypairs, 5).unwrap();

    let rekey = rekey();
    let lo = sign_rekey(&keypairs[0], &rekey, hashes).unwrap();
    let hi = sign_rekey(&keypairs[3], &rekey, hashes).unwrap();
    let signatures = [lo.as_slice(), hi.as_slice()];
    assert_eq!(
        encode_rekey(&rekey, 0x89, signatures),
        Err(Error::InvalidMask)
    );
    let full = encode_rekey(&rekey, 0x09, signatures).unwrap();
    let cached = encode_cached_rekey(&keys, &rekey, 0x09, 4, signatures).unwrap();
    assert_rotation_cache_paths(&full, &cached, &cache, &deeper_cache, |wire, active| {
        match active {
            None => verify_rekey_envelope(&keys, &ACCOUNT, wire, hashes),
            Some((nodes, t)) => {
                verify_cached_rekey_envelope(&keys, nodes, t, &ACCOUNT, wire, hashes)
            }
        }
        .map(|actual| assert_eq!(actual, rekey))
    });

    let cr = CallRekey {
        call: CALL,
        new_epoch: rekey.new_epoch,
        config: rekey.config,
    };
    let lo = sign_call_rekey(&keypairs[0], &cr, hashes).unwrap();
    let hi = sign_call_rekey(&keypairs[3], &cr, hashes).unwrap();
    let signatures = [lo.as_slice(), hi.as_slice()];
    assert_eq!(
        encode_call_rekey(&cr, 0x89, signatures),
        Err(Error::InvalidMask)
    );
    let full = encode_call_rekey(&cr, 0x09, signatures).unwrap();
    let cached = encode_cached_call_rekey(&keys, &cr, 0x09, 4, signatures).unwrap();
    assert_rotation_cache_paths(&full, &cached, &cache, &deeper_cache, |wire, active| {
        match active {
            None => verify_call_rekey_envelope(&keys, &ACCOUNT, wire, hashes),
            Some((nodes, t)) => {
                verify_cached_call_rekey_envelope(&keys, nodes, t, &ACCOUNT, wire, hashes)
            }
        }
        .map(|actual| assert_eq!(actual, cr))
    });
    let cached_call_rekey = cached;

    let remote = AccountContext {
        chain_id: ACCOUNT.chain_id + 1,
        nonce: u32::MAX,
        timestamp: CALL.valid_until + 1,
        ..ACCOUNT
    };
    assert_eq!(encode_carry(&cr, 0x89, signatures), Err(Error::InvalidMask));
    let full = encode_carry(&cr, 0x09, signatures).unwrap();
    let cached = encode_cached_carry(&keys, &cr, 0x09, 4, signatures).unwrap();
    assert_eq!(
        call_rekey_to_carry(&cached_call_rekey, ACCOUNT.chain_id).unwrap(),
        cached
    );
    assert_rotation_cache_paths(&full, &cached, &cache, &deeper_cache, |wire, active| {
        match active {
            None => verify_carry_envelope(&keys, &remote, wire, hashes),
            Some((nodes, t)) => {
                verify_cached_carry_envelope(&keys, nodes, t, &remote, wire, hashes)
            }
        }
        .map(|actual| assert_eq!(actual, cr))
    });
}

fn assert_rotation_cache_paths(
    full: &[u8],
    cached: &[u8],
    cache: &[u8],
    deeper_cache: &[u8],
    mut verify: impl FnMut(&[u8], Option<(&[u8], u8)>) -> Result<(), Error>,
) {
    let op = full[0];
    let active = Some((cache, 4));
    assert_eq!(full[1], 0x09, "op {op:#04x}");
    assert_eq!(cached[1], 0x89, "op {op:#04x}");
    assert_eq!(full.len() - cached.len(), 2 * 4 * 20, "op {op:#04x}");
    assert_eq!(verify(full, None), Ok(()), "op {op:#04x}");
    assert_eq!(verify(cached, active), Ok(()), "op {op:#04x}");

    assert_eq!(
        verify(cached, None),
        Err(Error::InvalidMask),
        "op {op:#04x}"
    );
    assert_eq!(
        verify(full, active),
        Err(Error::InvalidMask),
        "op {op:#04x}"
    );
    assert_eq!(
        verify(cached, Some((&[], 0))),
        Err(Error::InvalidCache),
        "op {op:#04x} with inactive cache"
    );

    let mut flagged_full = full.to_vec();
    flagged_full[1] = cached[1];
    assert!(
        verify(&flagged_full, active).is_err(),
        "op {op:#04x} with full paths"
    );
    let mut unflagged_stripped = cached.to_vec();
    unflagged_stripped[1] = full[1];
    assert!(
        verify(&unflagged_stripped, None).is_err(),
        "op {op:#04x} with stripped paths"
    );
    assert!(
        verify(cached, Some((deeper_cache, 5))).is_err(),
        "op {op:#04x} with a different active depth"
    );
    assert_eq!(
        verify(&cached[..cached.len() - 1], active),
        Err(Error::WrongLength),
        "op {op:#04x} with a truncated signature"
    );
    let mut trailing = cached.to_vec();
    trailing.push(0);
    assert_eq!(
        verify(&trailing, active),
        Err(Error::WrongLength),
        "op {op:#04x}"
    );

    let mut corrupt_cache = cache.to_vec();
    corrupt_cache[16 * 20] ^= 1; // Slot 1 is outside the signer mask.
    assert_eq!(
        verify(cached, Some((&corrupt_cache, 4))),
        Err(Error::WrongRoot),
        "op {op:#04x} with an unauthenticated cache"
    );
}

#[test]
fn account_key_set_and_cache_reject_noncanonical_slots() {
    let hashes = &mut HashCounter::default();
    let p = derive_p(&[0x11; 20], &[0x42; 32]);

    // 1. Slot 0 with forbidden key_tag == 0 (0 & 3 == 0) must be rejected by envelope verifiers.
    let zero_tag_s0 = keygen(TEST, [0x11; 32], p, 0, hashes);
    let valid_s3 = keygen(TEST, [0x44; 32], p, key_tag(1, 3).unwrap(), hashes);
    let zero_tag_keys = [
        zero_tag_s0.public_key(),
        PublicKey::new(TEST, p, key_tag(1, 1).unwrap(), [0x51; 16]),
        PublicKey::new(TEST, p, key_tag(1, 2).unwrap(), [0x52; 16]),
        valid_s3.public_key(),
    ];
    let lo_z = sign_call(&zero_tag_s0, &CALL, hashes).unwrap();
    let hi_z = sign_call(&valid_s3, &CALL, hashes).unwrap();
    let wire_z = encode_call(&CALL, 0x09, [&lo_z, &hi_z]).unwrap();
    assert_eq!(
        verify_call_envelope(&zero_tag_keys, &ACCOUNT, &wire_z, hashes),
        Err(Error::InvalidKeySet)
    );

    // 2. Duplicate or zero roots in inactive slots must be rejected by envelope verifiers.
    let ([first, last], valid_keys) = fixture();
    let lo = sign_call(&first, &CALL, hashes).unwrap();
    let hi = sign_call(&last, &CALL, hashes).unwrap();
    let wire = encode_call(&CALL, 0x09, [&lo, &hi]).unwrap();

    let mut dup_inactive = valid_keys;
    dup_inactive[1] = PublicKey::new(TEST, p, key_tag(1, 1).unwrap(), valid_keys[0].root);
    assert_eq!(
        verify_call_envelope(&dup_inactive, &ACCOUNT, &wire, hashes),
        Err(Error::InvalidKeySet)
    );

    let mut zero_inactive = valid_keys;
    zero_inactive[2] = PublicKey::new(TEST, p, key_tag(1, 2).unwrap(), [0; 16]);
    assert_eq!(
        verify_call_envelope(&zero_inactive, &ACCOUNT, &wire, hashes),
        Err(Error::InvalidKeySet)
    );

    // 3. Standalone verify_xmss_cache_payload and verify_cached_*_envelope must enforce account key-set invariants.
    let cache_kps = cache_fixture(hashes);
    let cache_pks = cache_kps.each_ref().map(Keypair::public_key);
    let cache_t4 = build_xmss_cache_payload(&cache_kps, 4).unwrap();
    let slot0_bytes = 16 * 20;
    let repeated_slot0_cache = cache_t4[..slot0_bytes].repeat(4);
    let repeated_slot0_pks = [cache_pks[0]; 4];
    assert_eq!(
        verify_xmss_cache_payload(&repeated_slot0_pks, 4, &repeated_slot0_cache),
        Err(Error::InvalidKeySet)
    );

    let lo_c = sign_call(&cache_kps[0], &CALL, hashes).unwrap();
    let hi_c = sign_call(&cache_kps[3], &CALL, hashes).unwrap();
    let cached_wire = encode_cached_call(&cache_pks, &CALL, 0x09, 4, [&lo_c, &hi_c]).unwrap();
    let mut mixed_seed = cache_pks;
    mixed_seed[1].ctx.p[0] ^= 1;
    assert_eq!(
        encode_cached_call(&mixed_seed, &CALL, 0x09, 4, [&lo_c, &hi_c]),
        Err(Error::InvalidKeySet)
    );
    let mut mixed_height_pks = cache_pks;
    mixed_height_pks[1] = PublicKey::new(
        S1_20_160_BALANCED,
        cache_pks[0].ctx.p,
        key_tag(1, 1).unwrap(),
        [0x77; 20],
    );
    assert_eq!(
        verify_cached_call_envelope(
            &mixed_height_pks,
            &cache_t4,
            4,
            &ACCOUNT,
            &cached_wire,
            hashes
        ),
        Err(Error::InvalidKeySet)
    );
}

#[test]
fn with_v2_shape_and_with_m_max_reject_out_of_bounds_shapes() {
    assert!(
        std::panic::catch_unwind(|| {
            S1_16_128.with_v2_shape("bad-n16-id8", 8, (18, 11, 2), 1215, 121)
        })
        .is_err()
    );
    assert!(
        std::panic::catch_unwind(|| {
            S1_20_160.with_v2_shape("bad-k17", 9, (18, 17, 2), 1215, 121)
        })
        .is_err()
    );
    assert!(
        std::panic::catch_unwind(|| {
            S1_20_160.with_v2_shape("bad-hmsg-bits", 9, (20, 13, 10), 1215, 121)
        })
        .is_err()
    );
    assert!(
        std::panic::catch_unwind(|| S1_20_160.with_m_max("bad-m-overflow", usize::MAX)).is_err()
    );
}

#[test]
fn fixture_signers_preserve_the_expected_rejection() {
    let hashes = &mut HashCounter::default();
    let params = Params {
        id: params::TEST_CAPPED_ID,
        ..TEST
    };
    let key = keygen(params, [0x11; 32], [0x22; 20], 4, hashes);
    let cloned = key.clone();
    drop(key);
    let sig = sign_call_over_top_digit_cap(&cloned, &CALL, Workers::One, hashes).unwrap();
    assert_eq!(
        verify_call(&cloned.public_key(), &CALL, &sig, hashes),
        Err(Error::TooManyTopDigits)
    );

    let mut cr = CallRekey {
        call: CALL,
        new_epoch: 7,
        config: rekey().config,
    };
    cr.config[1].root = cr.config[0].root;
    assert_eq!(
        sign_call_rekey(&cloned, &cr, hashes),
        Err(Error::InvalidConfig)
    );
    let sig = sign_call_rekey_unchecked(&cloned, &cr, Workers::One, hashes).unwrap();
    assert_eq!(
        verify_call_rekey(&cloned.public_key(), &cr, &sig, hashes),
        Err(Error::InvalidConfig)
    );
}

#[test]
fn cache_builder_checks_depth_and_slots_before_allocation() {
    let mut keys = cache_fixture(&mut HashCounter::default());
    for t in [0, 3, 6, 8, 9, 64, 255] {
        assert_eq!(build_xmss_cache_payload(&keys, t), Err(Error::InvalidCache));
    }
    keys.swap(1, 2);
    assert_eq!(
        build_xmss_cache_payload(&keys, 4),
        Err(Error::InvalidKeySet)
    );
    assert_eq!(
        build_xmss_cache_payload(&keys, 255),
        Err(Error::InvalidKeySet)
    );
}

// Verify the complete body independently of the expected header rejection.
fn check_nonzero_tail<const N: usize>(
    public: &PublicKey<N>,
    call: &Call<'_>,
    signature: &[u8],
    hashes: &mut HashCounter,
) -> Result<(), Error> {
    assert_eq!(
        verify_call(public, call, signature, hashes),
        Err(Error::NonzeroTail)
    );
    let mut input = signature;
    let r = read_node(&mut input)?;
    let ctr_f = read_node(&mut input)?;
    let ctr_w = read_node(&mut input)?;
    let action = Action::Call(call);
    let mu = mu(public, action.domain(), &r, &action.fields(), hashes);
    let digest = h_msg(&public.ctx.p, &mu, ctr_f, hashes);
    let selection = select_nonzero_tail(public.ctx.params, &digest)?;
    verify_body(public, selection, ctr_w, &mut input, hashes)?;
    assert!(input.is_empty());
    Ok(())
}

#[test]
fn call_rejects_nonzero_tail_with_valid_body() {
    let ([key, _], _) = fixture();
    let hashes = &mut HashCounter::default();
    let sig = sign_call_nonzero_tail(&key, &CALL, Workers::One, hashes).unwrap();
    check_nonzero_tail(&key.public_key(), &CALL, &sig, hashes).unwrap();
}

#[test]
#[ignore = "generates fixtures using production-height keys"]
fn generate_bad_tail_kats() -> Result<(), Box<dyn std::error::Error>> {
    use crate::fixtures::{ACCOUNT, BIRTH_SALT, FACTORY, MASK, demo_keys, hex};
    use std::fmt::Write as _;

    let call = Call {
        account: ACCOUNT.account,
        chain_id: ACCOUNT.chain_id,
        nonce: ACCOUNT.nonce,
        valid_until: ACCOUNT.timestamp + 3600,
        to: [0x33; 20],
        value: 12345,
        data: &[0xde, 0xad, 0x00, 0xbe, 0xef],
    };
    let mut json = String::new();
    writeln!(
        json,
        r#"{{"format":"pors-s1-bad-tail-v1","factory":"{}","birth_salt":"{}","account":"{}","chain_id":{},"mask":{},"epoch":{},"timestamp":{},"call":{{"nonce":{},"to":"{}","value":{},"data":"{}","valid_until":{}}},"#,
        hex(&FACTORY),
        hex(&BIRTH_SALT),
        hex(&ACCOUNT.account),
        ACCOUNT.chain_id,
        MASK,
        ACCOUNT.epoch,
        ACCOUNT.timestamp,
        call.nonce,
        hex(&call.to),
        call.value,
        hex(call.data),
        call.valid_until
    )?;
    let hashes = &mut HashCounter::default();
    let workers = Workers::Four;
    for (name, params) in [("v2", S1_20_160_V2), ("legacy", S1_20_160)] {
        let ([first, last], keys) = demo_keys(params, workers, hashes);
        let lo = sign_call_with_workers(&first, &call, workers, hashes)?;
        let hi = sign_call_with_workers(&last, &call, workers, hashes)?;
        let bad_lo = sign_call_nonzero_tail(&first, &call, workers, hashes)?;
        check_nonzero_tail(&keys[0], &call, &bad_lo, hashes)?;
        let valid = encode_call(&call, MASK, [&lo, &hi])?;
        let invalid = encode_call(&call, MASK, [&bad_lo, &hi])?;
        verify_call_envelope(&keys, &ACCOUNT, &valid, hashes)?;
        assert_eq!(
            verify_call_envelope(&keys, &ACCOUNT, &invalid, hashes),
            Err(Error::NonzeroTail)
        );

        if name == "legacy" {
            writeln!(json, ",")?;
        }
        write!(
            json,
            r#"  "{name}":{{"profile":"{}","param_id":{},"z":{},"keys":["#,
            params.name(),
            params.id(),
            params.z()
        )?;
        for (i, key) in keys.iter().enumerate() {
            if i != 0 {
                json.push(',');
            }
            write!(
                json,
                r#"{{"root":"{}","key_tag":{}}}"#,
                hex(key.root()),
                key.key_tag()
            )?;
        }
        write!(
            json,
            r#"],"valid_call":"{}","nonzero_tail_call":"{}"}}"#,
            hex(&valid),
            hex(&invalid)
        )?;
    }
    writeln!(json, "\n}}")?;
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/pors_s1_bad_tail_kats.json");
    std::fs::write(path, json)?;
    Ok(())
}
