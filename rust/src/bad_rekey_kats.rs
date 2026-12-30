// SPDX-License-Identifier: MIT
//! Signed negative REKEY fixtures for Solidity calldata tests.

use std::fmt::Write as _;
use std::path::Path;

use crate::adrs::{derive_p, key_tag};
use crate::fixtures::{ACCOUNT, BIRTH_SALT, FACTORY, MASK, demo_keys, demo_rekey, hex};
use crate::{
    Action, Error, HashCounter, Params, Rekey, S1_16_128, S1_20_160, Slot, Workers, encode_rekey,
    sign, sign_rekey, verify, verify_rekey_envelope, wire,
};

fn write_config(json: &mut String, config: &[Slot; 4]) {
    json.push('[');
    for (i, slot) in config.iter().enumerate() {
        if i != 0 {
            json.push(',');
        }
        write!(
            json,
            r#"{{"root":"{}","key_tag":{}}}"#,
            hex(&slot.root),
            slot.key_tag,
        )
        .unwrap();
    }
    json.push(']');
}

fn write_cases<const N: usize>(
    json: &mut String,
    params: Params<N>,
    cases: &[(&str, Rekey)],
) -> Result<(), Error> {
    let hashes = &mut HashCounter::default();
    let (signers, public) = demo_keys(params, Workers::One, hashes);
    let current_config = public.each_ref().map(Slot::from_public);
    wire::check_config::<N>(&current_config)?;
    wire::check_config::<N>(&demo_rekey::<N>().config)?;

    for (i, (name, rekey)) in cases.iter().enumerate() {
        assert_eq!(
            sign_rekey(&signers[0], rekey, hashes),
            Err(Error::InvalidConfig)
        );
        let action = Action::Rekey(rekey);
        // Il generatore usa la firma interna per includere esattamente i campi malformati.
        let signatures = [
            sign(&signers[0], action, Workers::One, hashes)?,
            sign(&signers[1], action, Workers::One, hashes)?,
        ];
        verify(&public[0], action, &signatures[0], hashes)?;
        verify(&public[3], action, &signatures[1], hashes)?;
        let calldata = encode_rekey(rekey, MASK, [&signatures[0], &signatures[1]])?;
        assert_eq!(
            verify_rekey_envelope(&public, &ACCOUNT, &calldata, hashes),
            Err(Error::InvalidConfig),
            "{name}"
        );

        if i != 0 {
            json.push_str(",\n");
        }
        write!(
            json,
            r#"    {{"case":"{name}","profile":"{}","param_id":{},"n":{N},"expected_error":"InvalidConfig","new_epoch":{},"current_config":"#,
            params.name(), params.id(), rekey.new_epoch,
        ).unwrap();
        write_config(json, &current_config);
        json.push_str(r#","config":"#);
        write_config(json, &rekey.config);
        write!(
            json,
            r#","signature_lengths":[{},{}],"calldata":"{}"}}"#,
            signatures[0].len(),
            signatures[1].len(),
            hex(&calldata),
        )
        .unwrap();
    }
    Ok(())
}

#[test]
#[ignore = "generates fixtures using production-height keys"]
fn generate_bad_rekey_kats() -> Result<(), Box<dyn std::error::Error>> {
    let mut json = String::new();
    writeln!(
        json,
        r#"{{"format":"pors-s1-bad-rekey-v1","factory":"{}","birth_salt":"{}","p":"{}","account":"{}","chain_id":{},"mask":{},"epoch":{},"timestamp":{},"cases":["#,
        hex(&FACTORY),
        hex(&BIRTH_SALT),
        hex(&derive_p(&FACTORY, &BIRTH_SALT)),
        hex(&ACCOUNT.account),
        ACCOUNT.chain_id,
        MASK,
        ACCOUNT.epoch,
        ACCOUNT.timestamp,
    )?;

    let baseline = demo_rekey::<20>();
    let mut duplicate_root = baseline;
    duplicate_root.config[2].root = baseline.config[1].root;
    let mut duplicate_key_tag = baseline;
    duplicate_key_tag.config[2].key_tag = baseline.config[1].key_tag;
    let mut bad_slot_parity = baseline;
    bad_slot_parity.config[2].key_tag = key_tag(4, 1).unwrap();
    write_cases(
        &mut json,
        S1_20_160,
        &[
            ("duplicate_root", duplicate_root),
            ("duplicate_key_tag", duplicate_key_tag),
            ("bad_slot_parity", bad_slot_parity),
        ],
    )?;
    writeln!(json, ",")?;

    let mut nonzero_root_padding = demo_rekey::<16>();
    nonzero_root_padding.config[2].root[16..].copy_from_slice(&[1, 2, 3, 4]);
    write_cases(
        &mut json,
        S1_16_128,
        &[("nonzero_root_padding", nonzero_root_padding)],
    )?;
    writeln!(json, "\n]}}")?;
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/pors_s1_bad_rekey_kats.json");
    std::fs::write(&path, json)?;
    println!("wrote {}", path.display());
    Ok(())
}
