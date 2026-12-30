// SPDX-License-Identifier: MIT
//! Sign and verify standalone CALL and REKEY messages with public fixture data.
//! Run from the Rust crate with `cargo run --offline --release --example quickstart`.

#![forbid(unsafe_code)]

use pors_s1::adrs::{derive_p, key_tag};
use pors_s1::{
    Call, Error, HashCounter, Rekey, S1_16_128, Slot, keygen, sign_call, sign_rekey, verify_call,
    verify_rekey,
};

fn main() -> Result<(), Error> {
    // The slot-zero seed from the public test vectors is for demonstrations only.
    let seed = std::array::from_fn(|i| 0x51 + 3 * i as u8);
    let p = derive_p(&[0x11; 20], &[0x42; 32]);
    let mut hashes = HashCounter::default();
    let signer = keygen(
        S1_16_128,
        seed,
        p,
        key_tag(1, 0).expect("valid fixture key tag"),
        &mut hashes,
    );
    let public = signer.public_key();
    println!("Generated deterministic {} key", S1_16_128.name());

    let call = Call {
        chain_id: 1,
        account: [0x22; 20],
        nonce: 0x0102_0304,
        valid_until: 1_800_003_600,
        to: [0x33; 20],
        value: 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00,
        data: &[0xde, 0xad, 0xbe, 0xef, 0x01],
    };
    let call_signature = sign_call(&signer, &call, &mut hashes)?;
    verify_call(&public, &call, &call_signature, &mut hashes)?;
    println!("CALL verified ({} signature bytes)", call_signature.len());

    let tampered_call = Call {
        value: call.value + 1,
        ..call
    };
    assert!(
        verify_call(&public, &tampered_call, &call_signature, &mut hashes).is_err(),
        "changing the CALL value must invalidate the signature"
    );
    println!("Tampered CALL rejected");

    let rekey = Rekey {
        account: call.account,
        new_epoch: 3,
        // Use the replacement roots from the public fixture. The 16-byte roots
        // occupy the first 16 bytes of each 20-byte slot.
        config: std::array::from_fn(|slot| {
            let mut root = [0; 20];
            root[..16].fill(0xa0 + slot as u8);
            Slot {
                root,
                key_tag: key_tag(3, slot as u8).expect("valid replacement key tag"),
            }
        }),
    };
    let rekey_signature = sign_rekey(&signer, &rekey, &mut hashes)?;
    verify_rekey(&public, &rekey, &rekey_signature, &mut hashes)?;
    println!("REKEY verified ({} signature bytes)", rekey_signature.len());

    Ok(())
}
