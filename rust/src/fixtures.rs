// SPDX-License-Identifier: MIT
//! Deterministic account and keys shared by the fixture generators.

use std::fmt::Write as _;

use pors_s1::adrs::{derive_p, key_tag};
use pors_s1::{
    AccountContext, HashCounter, Keypair, Params, PublicKey, Rekey, Slot, Workers,
    keygen_with_workers,
};

pub(crate) const FACTORY: [u8; 20] = [0x11; 20];
pub(crate) const BIRTH_SALT: [u8; 32] = [0x42; 32];
pub(crate) const ACCOUNT: AccountContext = AccountContext {
    chain_id: 1,
    account: [0x22; 20],
    nonce: 0x0102_0304,
    epoch: 1,
    timestamp: 1_800_000_000,
};
pub(crate) const MASK: u8 = 0x09;

pub(crate) fn demo_seed(slot: u8) -> [u8; 32] {
    std::array::from_fn(|i| 0x51u8.wrapping_add(3 * i as u8).wrapping_add(slot * 29))
}

pub(crate) fn demo_keys<const N: usize>(
    params: Params<N>,
    workers: Workers,
    hashes: &mut HashCounter,
) -> ([Keypair<N>; 2], [PublicKey<N>; 4]) {
    let p = derive_p(&FACTORY, &BIRTH_SALT);
    let signers = [0, 3].map(|slot| {
        keygen_with_workers(
            params,
            demo_seed(slot),
            p,
            key_tag(1, slot).unwrap(),
            workers,
            hashes,
        )
    });
    let public = std::array::from_fn(|i| match i {
        0 => signers[0].public_key(),
        3 => signers[1].public_key(),
        _ => PublicKey::new(params, p, key_tag(1, i as u8).unwrap(), [0xc0 + i as u8; N]),
    });
    (signers, public)
}

pub(crate) fn demo_rekey<const N: usize>() -> Rekey {
    Rekey {
        account: ACCOUNT.account,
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

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + 2 * bytes.len());
    out.push_str("0x");
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}
