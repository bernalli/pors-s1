// SPDX-License-Identifier: MIT
//! Byte-accurate PORS-S1 domain separation (SPEC §4.1–4.2).

use crate::HashAlgorithm;

pub const ADRS_LEN: usize = 22;
pub const P_LEN: usize = 20;
pub(crate) const PREFIX_LEN: usize = P_LEN + ADRS_LEN;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Domain {
    HMsg = 0x00,
    PorsLeaf = 0x01,
    PorsNode = 0x02,
    WotsDigest = 0x03,
    WotsHash = 0x04,
    WotsPk = 0x05,
    XmssNode = 0x06,
    Top = 0x07,
    MuCall = 0x0c,
    MuRekey = 0x0d,
    PrfR = 0x10,
    SkPors = 0x11,
    SkWots = 0x12,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Adrs {
    pub domain: Domain,
    pub lane: u8,
    pub param_id: u8,
    pub layer: u8,
    pub key_tag: u32,
    pub instance: u32,
    pub tree: u32,
    pub node_idx: u32,
    pub height: u8,
    pub step: u8,
}

impl Adrs {
    pub const fn daily(domain: Domain, param_id: u8, key_tag: u32) -> Self {
        Self {
            domain,
            lane: 0,
            param_id,
            layer: 0,
            key_tag,
            instance: 0,
            tree: 0,
            node_idx: 0,
            height: 0,
            step: 0,
        }
    }

    pub fn to_bytes(self) -> [u8; ADRS_LEN] {
        let mut bytes = [0; ADRS_LEN];
        bytes[..4].copy_from_slice(&[self.domain as u8, self.lane, self.param_id, self.layer]);
        bytes[4..8].copy_from_slice(&self.key_tag.to_be_bytes());
        bytes[8..12].copy_from_slice(&self.instance.to_be_bytes());
        bytes[12..16].copy_from_slice(&self.tree.to_be_bytes());
        bytes[16..20].copy_from_slice(&self.node_idx.to_be_bytes());
        bytes[20] = self.height;
        bytes[21] = self.step;
        bytes
    }
}

pub const fn key_tag(generation: u32, slot: u8) -> Option<u32> {
    if generation <= u32::MAX >> 2 && slot < 4 {
        Some((generation << 2) | slot as u32)
    } else {
        None
    }
}

pub fn derive_p(
    algorithm: HashAlgorithm,
    factory: &[u8; 20],
    birth_salt: &[u8; 32],
) -> [u8; P_LEN] {
    let mut input = [0; 64];
    input[..12].copy_from_slice(b"CALSHRINCS:P");
    input[12..32].copy_from_slice(factory);
    input[32..].copy_from_slice(birth_salt);
    algorithm.digest(&input)[..P_LEN].try_into().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_offsets_and_endianness() {
        let address = Adrs {
            domain: Domain::SkWots,
            lane: 1,
            param_id: 2,
            layer: 3,
            key_tag: 0x0405_0607,
            instance: 0x0809_0a0b,
            tree: 0x0c0d_0e0f,
            node_idx: 0x1011_1213,
            height: 20,
            step: 21,
        };
        assert_eq!(
            address.to_bytes(),
            std::array::from_fn(|i| if i == 0 { 0x12 } else { i as u8 })
        );
        assert_eq!(key_tag(0x102, 3), Some(0x40b));
        assert_eq!(key_tag(u32::MAX >> 2, 3), Some(u32::MAX));
        assert_eq!(key_tag((u32::MAX >> 2) + 1, 0), None);
        assert_eq!(key_tag(0, 4), None);
    }
}
