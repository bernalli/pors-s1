// SPDX-License-Identifier: MIT
//! Standalone CALL and REKEY message fields.

use crate::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Call<'a> {
    pub chain_id: u64,
    pub account: [u8; 20],
    pub nonce: u32,
    pub valid_until: u64,
    pub to: [u8; 20],
    pub value: u128,
    pub data: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Slot {
    pub root: [u8; 20],
    pub key_tag: u32,
}

impl Slot {
    pub(crate) fn append_to(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&self.root);
        bytes.extend_from_slice(&self.key_tag.to_be_bytes());
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rekey {
    pub account: [u8; 20],
    pub new_epoch: u32,
    pub config: [Slot; 4],
}

pub(crate) fn call_data_len(call: &Call<'_>) -> Result<u16, Error> {
    u16::try_from(call.data.len()).map_err(|_| Error::WrongLength)
}

pub(crate) fn check_config<const N: usize>(config: &[Slot; 4]) -> Result<(), Error> {
    for (i, slot) in config.iter().enumerate() {
        if slot.root == [0; 20]
            || slot.root[N..].iter().any(|&byte| byte != 0)
            || slot.key_tag == 0
            || slot.key_tag & 3 != i as u32
            || config[..i]
                .iter()
                .any(|other| other.key_tag == slot.key_tag || other.root == slot.root)
        {
            return Err(Error::InvalidConfig);
        }
    }
    Ok(())
}
