// SPDX-License-Identifier: MIT

use std::fmt::Write as _;

use super::*;
use crate::adrs::{derive_p, key_tag};
use crate::hash::{Blake3, Keccak256};
use crate::params::TEST;

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

const CALL: Call<'static> = Call {
    chain_id: 1,
    account: [0x22; 20],
    nonce: 0x0102_0304,
    valid_until: 1_800_003_600,
    to: [0x33; 20],
    value: 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00,
    data: &[0xde, 0xad, 0, 0xbe, 0xef, 0x01],
};

fn rekey<const N: usize>() -> Rekey {
    Rekey {
        account: CALL.account,
        new_epoch: 3,
        config: std::array::from_fn(|i| {
            let mut root = [0; 20];
            root[..N].fill(0xa0 + i as u8);
            Slot {
                root,
                key_tag: key_tag(3, i as u8).unwrap(),
            }
        }),
    }
}

#[test]
fn matches_keccak_reference_s1_16_128() {
    // Slot 0 of ../../vectors/pors_s1_kats.json. SHA-256 fingerprints of the
    // complete signatures are checked when the ARM SHA2 backend is available.
    let p = derive_p::<Keccak256>(&[0x11; 20], &[0x42; 32]);
    assert_eq!(hex(&p), "99fb615433d6d559d53811d909f92ab0fdae6417");
    let seed = std::array::from_fn(|i| 0x51 + 3 * i as u8);
    let hashes = &mut HashCounter::<Keccak256>::default();
    let key = keygen(S1_16_128, seed, p, 4, Workers::Four, hashes);
    let public = key.public_key();
    assert_eq!(hex(public.root()), "245b5f2376c428e03ad0627e0af33495");

    let rekey = rekey::<16>();
    let call = sign_call(&key, &CALL, Workers::Four, hashes).unwrap();
    let sig = sign_rekey(&key, &rekey, Workers::Four, hashes).unwrap();
    assert_eq!(call.len(), 2455);
    assert_eq!(sig.len(), 2439);
    assert_eq!(u32::from_be_bytes(call[16..20].try_into().unwrap()), 1305);
    assert_eq!(u32::from_be_bytes(sig[16..20].try_into().unwrap()), 522757);
    #[cfg(target_arch = "aarch64")]
    if crate::hash::Sha256Arm::available() {
        use crate::hash::Sha256Arm;
        assert_eq!(
            hex(&Sha256Arm::digest(&call)),
            "e10692ac24a06d2de2c27ad30571d87b20e3c55dedd05037de7db332d5562ce9"
        );
        assert_eq!(
            hex(&Sha256Arm::digest(&sig)),
            "3ac44365cf8e35375284e23189ed0b9b7cc809be0605caed1baaccd8996b2f5d"
        );
    }
    verify_call(&public, &CALL, &call, hashes).unwrap();
    verify_rekey(&public, &rekey, &sig, hashes).unwrap();
}

fn check_keccak_kats<const N: usize>(params: Params<N>) {
    let fixture = include_str!("../../vectors/pors_s1_kats.json");
    let profile = fixture
        .lines()
        .find(|line| {
            line.trim_start()
                .starts_with(&format!(r#"{{"profile":"{}","#, params.name()))
        })
        .unwrap();
    let p = derive_p::<Keccak256>(&[0x11; 20], &[0x42; 32]);
    let (keys, actions) = profile.split_once(r#"],"call":"#).unwrap();
    let roots: Vec<_> = keys
        .split(r#""root":""#)
        .skip(1)
        .map(|key| unhex(key.split_once('"').unwrap().0).try_into().unwrap())
        .collect();
    assert_eq!(roots.len(), 4);
    let public = [
        PublicKey::new(params, p, 4, roots[0]),
        PublicKey::new(params, p, 7, roots[3]),
    ];
    let signatures: Vec<_> = actions
        .split(r#""bytes":""#)
        .skip(1)
        .map(|sig| unhex(sig.split_once('"').unwrap().0))
        .collect();
    let [call0, call3, rekey0, rekey3] = signatures.as_slice() else {
        panic!("expected CALL and REKEY signatures for slots 0 and 3");
    };
    let mut hashes = HashCounter::<Keccak256>::default();
    for (key, call, rekey_sig) in [(public[0], call0, rekey0), (public[1], call3, rekey3)] {
        verify_call(&key, &CALL, call, &mut hashes).unwrap();
        verify_rekey(&key, &rekey::<N>(), rekey_sig, &mut hashes).unwrap();
    }
}

fn unhex(value: &str) -> Vec<u8> {
    let value = value.strip_prefix("0x").unwrap_or(value);
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn verifies_all_published_keccak_signatures() {
    check_keccak_kats(S1_20_160);
    check_keccak_kats(Params {
        name: "S1-20-134",
        id: 2,
        xmss_height: 14,
        k: 10,
        m_max: 107,
        ..S1_20_160
    });
    check_keccak_kats(S1_16_128);
}

#[test]
fn rejects_all_published_bad_rekeys() {
    let fixture = include_str!("../../vectors/pors_s1_bad_rekey_kats.json");
    let cases: Vec<_> = fixture
        .lines()
        .filter(|line| line.contains(r#""case":"#))
        .collect();
    assert_eq!(cases.len(), 4);
    for case in cases {
        if case.contains(r#""param_id":1,"#) {
            reject_bad_rekey(S1_20_160, case);
        } else {
            assert!(case.contains(r#""param_id":3,"#));
            reject_bad_rekey(S1_16_128, case);
        }
    }
}

fn reject_bad_rekey<const N: usize>(params: Params<N>, case: &str) {
    let (_, current) = case.split_once(r#""current_config":["#).unwrap();
    let (current, _) = current.split_once(']').unwrap();
    let roots: Vec<_> = current
        .split(r#""root":""#)
        .skip(1)
        .map(|field| unhex(field.split_once('"').unwrap().0))
        .collect();
    let p = derive_p::<Keccak256>(&[0x11; 20], &[0x42; 32]);
    let (_, calldata) = case.split_once(r#""calldata":""#).unwrap();
    let calldata = unhex(calldata.split_once('"').unwrap().0);
    // The fixture uses an operation byte, mask, epoch and four config slots.
    let mut bytes = &calldata[2..];
    let new_epoch = u32::from_be_bytes(read_node(&mut bytes).unwrap());
    let rekey = Rekey {
        account: CALL.account,
        new_epoch,
        config: std::array::from_fn(|_| Slot {
            root: read_node(&mut bytes).unwrap(),
            key_tag: u32::from_be_bytes(read_node(&mut bytes).unwrap()),
        }),
    };
    let mut hashes = HashCounter::<Keccak256>::default();
    for slot in [0, 3] {
        let public = PublicKey::new(
            params,
            p,
            4 + slot as u32,
            roots[slot][..N].try_into().unwrap(),
        );
        let before = bytes;
        verify_prefix(&public, Action::Rekey(&rekey), &mut bytes, &mut hashes).unwrap();
        let signature = &before[..before.len() - bytes.len()];
        assert_eq!(
            verify_rekey(&public, &rekey, signature, &mut hashes),
            Err(Error::InvalidConfig)
        );
    }
    assert!(bytes.is_empty());
}

struct ScalarBlake3;

impl Backend for ScalarBlake3 {
    const NAME: &'static str = "Scalar BLAKE3";

    fn digest(input: &[u8]) -> [u8; 32] {
        Blake3::digest(input)
    }

    fn compressions(len: usize) -> u64 {
        Blake3::compressions(len)
    }
}

#[test]
fn blake3_call_and_rekey_match_across_worker_counts() {
    let data = [0x9a; 1100];
    let call = Call {
        data: &data,
        ..CALL
    };
    compare_blake3_signers(
        Params {
            xmss_height: 7,
            ..TEST
        },
        &call,
    );
    compare_blake3_signers(
        Params {
            xmss_height: 7,
            pors_height: 8,
            z: 5,
            ..S1_20_160
        },
        &call,
    );
}

fn signed<const N: usize, H: Backend>(
    params: Params<N>,
    call: &Call<'_>,
    workers: Workers,
) -> (PublicKey<N>, Vec<u8>, Vec<u8>, u64, u64) {
    let p = derive_p::<H>(&[0x11; 20], &[0x42; 32]);
    let hashes = &mut HashCounter::<H>::default();
    let key = keygen(params, [7; 32], p, 4, workers, hashes);
    let (calls, compressions) = (hashes.calls(), hashes.compressions());
    let sig_call = sign_call(&key, call, workers, hashes).unwrap();
    let sig_rekey = sign_rekey(&key, &rekey::<N>(), workers, hashes).unwrap();
    assert_eq!(
        verify_call(&key.public_key(), call, &sig_call, hashes),
        Ok(())
    );
    assert_eq!(
        verify_rekey(&key.public_key(), &rekey::<N>(), &sig_rekey, hashes),
        Ok(())
    );
    (key.public_key(), sig_call, sig_rekey, calls, compressions)
}

fn compare_blake3_signers<const N: usize>(params: Params<N>, call: &Call<'_>) {
    let scalar = signed::<N, ScalarBlake3>(params, call, Workers::One);
    assert_eq!(
        signed::<N, ScalarBlake3>(params, call, Workers::Four),
        scalar
    );
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    assert!(Blake3::batches_four());
    assert_eq!(signed::<N, Blake3>(params, call, Workers::One), scalar);
    assert_eq!(signed::<N, Blake3>(params, call, Workers::Four), scalar);

    let (public, mut sig_call, sig_rekey, _, _) = scalar;
    let rekey = rekey::<N>();
    let hashes = &mut HashCounter::<Blake3>::default();
    *sig_call.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify_call(&public, call, &sig_call, hashes),
        Err(Error::WrongRoot)
    );
    let altered = Rekey {
        new_epoch: rekey.new_epoch + 1,
        ..rekey
    };
    assert!(verify_rekey(&public, &altered, &sig_rekey, hashes).is_err());
}

#[test]
fn parallel_grind_considers_lower_counters_and_respects_the_inclusive_limit() {
    for workers in [Workers::One, Workers::Four] {
        let mut hashes = HashCounter::<Blake3>::default();
        let first = grind(255, workers, &mut hashes, [0; 4], 0..4, |i, digest| {
            assert_eq!(*digest, Blake3::digest(&i.to_be_bytes()));
            [59, 66, 101, 144].contains(&i).then_some(i)
        });
        assert_eq!(first, Some(59));
        assert!((60..=256).contains(&hashes.calls()));
        for max in [0, 3, 7, 15, 16, 17] {
            let mut hashes = HashCounter::<Blake3>::default();
            assert_eq!(
                grind(max, workers, &mut hashes, [0; 4], 0..4, |i, _| (i == max)
                    .then_some(i)),
                Some(max)
            );
            assert_eq!(hashes.calls(), u64::from(max) + 1);
        }
        let mut hashes = HashCounter::<Blake3>::default();
        assert_eq!(
            grind(17, workers, &mut hashes, [0; 4], 0..4, |_, _| None::<()>),
            None
        );
        assert_eq!(hashes.calls(), 18);
    }
}

#[test]
fn blake3_counts_data_and_parent_blocks() {
    for (len, compressions) in [
        (0, 1),
        (64, 1),
        (65, 2),
        (1024, 16),
        (1025, 18),
        (2048, 33),
        (2049, 35),
    ] {
        assert_eq!(Blake3::compressions(len), compressions);
    }
}
