// SPDX-License-Identifier: MIT

use super::*;
use crate::adrs::derive_p;
use crate::params::TEST;

#[test]
fn streaming_root_matches_cached_tree() {
    fn check<const N: usize>(params: Params<N>) {
        for algorithm in [HashAlgorithm::Sha256, HashAlgorithm::Keccak256] {
            for height in [0, 1, 2, 4] {
                let params = Params {
                    xmss_height: height,
                    ..params
                };
                let p = derive_p(algorithm, &[0x11; 20], &[0x42; 32]);
                let seed = [7; 32];
                let mut cached = HashCounter::new(algorithm);
                let key = keygen(params, seed, p, 4, Workers::One, &mut cached);
                for workers in [Workers::One, Workers::Four, Workers::Eight] {
                    let mut streamed = HashCounter::new(algorithm);
                    let root = keygen_root(params, seed, p, 4, workers, &mut streamed);
                    assert_eq!(root, key.public_key());
                    assert_eq!(streamed, cached);
                }
            }
        }
    }
    check(TEST);
    check(S1_20_160);
}

#[test]
fn signatures_match_across_workers_and_bind_action_and_bytes() {
    let call = Call {
        chain_id: 1,
        account: [0x22; 20],
        nonce: 7,
        valid_until: 0,
        to: [0x33; 20],
        value: 0,
        data: b"test call",
    };
    let rekey = Rekey {
        account: call.account,
        new_epoch: 3,
        config: std::array::from_fn(|i| {
            let mut root = [0; 20];
            root[..16].fill(0xa0 + i as u8);
            Slot {
                root,
                key_tag: 12 + i as u32,
            }
        }),
    };
    for algorithm in [HashAlgorithm::Sha256, HashAlgorithm::Keccak256] {
        let p = derive_p(algorithm, &[0x11; 20], &[0x42; 32]);
        let mut serial = HashCounter::new(algorithm);
        let mut parallel = HashCounter::new(algorithm);
        let key = keygen(TEST, [7; 32], p, 4, Workers::One, &mut serial);
        let other = keygen(TEST, [7; 32], p, 4, Workers::Four, &mut parallel);
        let public = key.public_key();
        assert_eq!(public, other.public_key());
        assert_eq!(serial, parallel);
        let sig = sign_call(&key, &call, Workers::One, &mut serial).unwrap();
        let other_sig = sign_call(&other, &call, Workers::Four, &mut parallel).unwrap();
        assert_eq!(sig, other_sig);
        assert_eq!(verify_call(&public, &call, &sig, &mut serial), Ok(()));

        let sig_rekey = sign_rekey(&key, &rekey, Workers::One, &mut serial).unwrap();
        let other_rekey = sign_rekey(&other, &rekey, Workers::Four, &mut parallel).unwrap();
        assert_eq!(sig_rekey, other_rekey);
        assert_eq!(
            verify_rekey(&public, &rekey, &sig_rekey, &mut serial),
            Ok(())
        );
        assert!(verify_rekey(&public, &rekey, &sig, &mut serial).is_err());
        assert!(verify_call(&public, &Call { nonce: 8, ..call }, &sig, &mut serial).is_err());

        let mut extra = sig.clone();
        extra.push(0);
        assert_eq!(
            verify_call(&public, &call, &extra, &mut serial),
            Err(Error::WrongLength)
        );
        assert_eq!(
            verify_call(&public, &call, &sig[..sig.len() - 1], &mut serial),
            Err(Error::WrongLength)
        );
        let mut changed = sig;
        changed[SIGNATURE_HEADER_LEN] ^= 1;
        assert!(verify_call(&public, &call, &changed, &mut serial).is_err());
    }
}
