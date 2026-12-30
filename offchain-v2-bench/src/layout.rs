// SPDX-License-Identifier: MIT
//! SHA-256 layout v2: one compression per tweakable hash.
//!
//! Every hash of a key is `SHA-256(B0 ‖ ADRS ‖ payload)`:
//!
//! * `B0` is a full 64-byte key-context block holding the Birth-Salt public
//!   seed `P`, `keyTag`, `paramId`, the lane, and a layout tag. Its
//!   compression is cached once per key as a 32-byte midstate.
//! * `ADRS` is 12 bytes: `type ‖ layer ‖ instance(4) ‖ nodeIdx(4) ‖ height ‖
//!   step`. The fields that are constant per key moved into `B0`.
//! * `ADRS ‖ payload` is at most 52 bytes for chain steps, leaves, secrets,
//!   Merkle nodes, and both grinding digests, so it fits with the FIPS 180-4
//!   padding in the single block that follows `B0`.
//!
//! Three ADRS words plus 20-byte values (five words) keep every field on a
//! word boundary, so blocks are assembled from native `u32` words.

use crate::HashCounter;
use crate::keccak::keccak256;
use crate::params::Params;
use crate::sha256::{self, Backend, Block, CHAIN_BITS, IV, State};

/// Bytes of the Birth-Salt public seed `P`.
pub const P_LEN: usize = 20;
/// Bytes of every tree node, chain value, and derived secret.
pub const N: usize = 20;
/// Bytes of the compact address.
pub const ADRS_LEN: usize = 12;

/// A tree node, chain value, or derived secret as five big-endian words.
pub(crate) type Node = [u32; 5];

const CONTEXT_TAG: &[u8] = b"CALSHRINCS:PORS-S1:SHA256:V2";
const TWO_NODE_BITS: u32 = 8 * (64 + 12 + 40);
const SEED_BITS: u32 = 8 * (64 + 12 + 32);
const PADDING: u32 = 0x8000_0000;

/// Address types. Values 0x00..0x12 keep their SPEC §4.1 meaning.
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
    MuCall = 0x0c,
    MuRekey = 0x0d,
    PrfR = 0x10,
    SkPors = 0x11,
    SkWots = 0x12,
    /// Key for sealing the public tree cache (brief 08, mitigation M1).
    CacheKey = 0x13,
}

/// Compact 12-byte address.
///
/// `instance` is the global hypertree leaf index for PORS and WOTS domains
/// (`tree << h_bottom | leaf` on layer 0, the top-tree leaf on layer 1) and
/// the tree index for `XmssNode`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Adrs {
    pub domain: Domain,
    pub layer: u8,
    pub instance: u32,
    pub node_idx: u32,
    pub height: u8,
    pub step: u8,
}

impl Adrs {
    pub const fn new(domain: Domain, layer: u8, instance: u32) -> Self {
        Self {
            domain,
            layer,
            instance,
            node_idx: 0,
            height: 0,
            step: 0,
        }
    }

    /// The address as three big-endian words.
    #[inline]
    pub const fn words(self) -> [u32; 3] {
        [
            ((self.domain as u32) << 24) | ((self.layer as u32) << 16) | (self.instance >> 16),
            ((self.instance & 0xffff) << 16) | (self.node_idx >> 16),
            ((self.node_idx & 0xffff) << 16) | ((self.height as u32) << 8) | self.step as u32,
        ]
    }

    pub fn to_bytes(self) -> [u8; ADRS_LEN] {
        let mut bytes = [0u8; ADRS_LEN];
        for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(self.words()) {
            *chunk = word.to_be_bytes();
        }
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

/// `P = keccak256("CALSHRINCS:P" ‖ factory ‖ birthSalt)[0..20]`.
///
/// Always Keccak-256, exactly as the account constructor computes it, so the
/// SHA-256 profiles share the on-chain account identity and backup format.
pub fn derive_p(factory: &[u8; 20], birth_salt: &[u8; 32]) -> [u8; P_LEN] {
    let mut input = [0u8; 64];
    input[..12].copy_from_slice(b"CALSHRINCS:P");
    input[12..32].copy_from_slice(factory);
    input[32..].copy_from_slice(birth_salt);
    let digest = keccak256(&input);
    let mut p = [0u8; P_LEN];
    p.copy_from_slice(&digest[..P_LEN]);
    p
}

/// The key-context block `B0`.
///
/// | bytes | field |
/// | --- | --- |
/// | 0..20 | `P` |
/// | 20..24 | `keyTag = (gen << 2) \| slot`, big-endian |
/// | 24 | `paramId` |
/// | 25 | lane (0 = daily) |
/// | 26..32 | zero |
/// | 32..60 | ASCII `CALSHRINCS:PORS-S1:SHA256:V2` |
/// | 60..64 | zero |
pub fn context_block(p: &[u8; P_LEN], key_tag: u32, param_id: u8) -> [u8; 64] {
    let mut block = [0u8; 64];
    block[..P_LEN].copy_from_slice(p);
    block[20..24].copy_from_slice(&key_tag.to_be_bytes());
    block[24] = param_id;
    block[32..32 + CONTEXT_TAG.len()].copy_from_slice(CONTEXT_TAG);
    block
}

pub(crate) fn node_bytes(node: &Node) -> [u8; N] {
    let mut bytes = [0u8; N];
    for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(node) {
        *chunk = word.to_be_bytes();
    }
    bytes
}

pub(crate) fn node_from_bytes(bytes: &[u8; N]) -> Node {
    let mut node = [0u32; 5];
    for (word, chunk) in node.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*chunk);
    }
    node
}

#[inline]
pub(crate) fn node_of(state: &State) -> Node {
    [state[0], state[1], state[2], state[3], state[4]]
}

/// `ADRS ‖ value`: WOTS chain steps and PORS leaves (32 bytes).
#[inline]
pub(crate) fn block_one(adrs: [u32; 3], value: &Node) -> Block {
    let mut block = [0u32; 16];
    block[..3].copy_from_slice(&adrs);
    block[3..8].copy_from_slice(value);
    block[8] = PADDING;
    block[15] = CHAIN_BITS;
    block
}

/// `ADRS ‖ left ‖ right`: PORS and XMSS nodes (52 bytes).
#[inline]
pub(crate) fn block_two(adrs: [u32; 3], left: &Node, right: &Node) -> Block {
    let mut block = [0u32; 16];
    block[..3].copy_from_slice(&adrs);
    block[3..8].copy_from_slice(left);
    block[8..13].copy_from_slice(right);
    block[13] = PADDING;
    block[15] = TWO_NODE_BITS;
    block
}

/// `ADRS ‖ sk_seed`: secret derivation with the seed last (44 bytes).
#[inline]
pub(crate) fn block_seed(adrs: [u32; 3], seed: &[u32; 8]) -> Block {
    let mut block = [0u32; 16];
    block[..3].copy_from_slice(&adrs);
    block[3..11].copy_from_slice(seed);
    block[11] = PADDING;
    block[15] = SEED_BITS;
    block
}

/// Per-key hashing state: the parameters and the cached midstate of `B0`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct KeyContext {
    pub(crate) params: Params,
    pub(crate) p: [u8; P_LEN],
    pub(crate) key_tag: u32,
    pub(crate) midstate: State,
    pub(crate) backend: Backend,
}

impl KeyContext {
    /// Compresses `B0` once. Every later hash of the key starts from here.
    pub(crate) fn new(params: Params, p: [u8; P_LEN], key_tag: u32, backend: Backend) -> Self {
        let mut midstate = IV;
        let block = sha256::words(&context_block(&p, key_tag, params.id()));
        sha256::compress(backend, &mut midstate, &block);
        Self {
            params,
            p,
            key_tag,
            midstate,
            backend,
        }
    }

    /// One compression of a prepared block from the key midstate.
    #[inline]
    pub(crate) fn hash_state(&self, block: &Block, hashes: &mut HashCounter) -> State {
        let mut state = self.midstate;
        sha256::compress(self.backend, &mut state, block);
        hashes.add(1);
        state
    }

    /// Four independent single-block hashes, interleaved on ARMv8.
    #[inline]
    pub(crate) fn hash4(&self, blocks: &[Block; 4], hashes: &mut HashCounter) -> [Node; 4] {
        let mut states = [self.midstate; 4];
        sha256::compress_many(self.backend, &mut states, blocks);
        hashes.add(4);
        states.map(|state| node_of(&state))
    }

    #[inline]
    pub(crate) fn th1(&self, adrs: Adrs, value: &Node, hashes: &mut HashCounter) -> Node {
        node_of(&self.hash_state(&block_one(adrs.words(), value), hashes))
    }

    #[inline]
    pub(crate) fn th2(
        &self,
        adrs: Adrs,
        left: &Node,
        right: &Node,
        hashes: &mut HashCounter,
    ) -> Node {
        node_of(&self.hash_state(&block_two(adrs.words(), left, right), hashes))
    }

    #[inline]
    pub(crate) fn secret(&self, adrs: Adrs, seed: &[u32; 8], hashes: &mut HashCounter) -> Node {
        node_of(&self.hash_state(&block_seed(adrs.words(), seed), hashes))
    }

    /// Advances one WOTS chain by `steps` steps from `first_step`.
    #[cfg(test)]
    pub(crate) fn chain(
        &self,
        adrs: Adrs,
        value: Node,
        first_step: u8,
        steps: u8,
        hashes: &mut HashCounter,
    ) -> Node {
        let mut values = [value];
        sha256::chains(
            self.backend,
            &self.midstate,
            &[adrs.words()],
            &mut values,
            u32::from(first_step),
            u32::from(steps),
        );
        hashes.add(u64::from(steps));
        values[0]
    }

    /// Hashes adjacent child pairs into parents. `adrs` carries the parent
    /// height, and parent `i` gets node index `first + i`.
    pub(crate) fn parents(
        &self,
        adrs: Adrs,
        first: u32,
        children: &[Node],
        parents: &mut [Node],
        hashes: &mut HashCounter,
    ) {
        debug_assert_eq!(children.len(), 2 * parents.len());
        let done = sha256::parents_13_hw(
            self.backend,
            &self.midstate,
            Adrs {
                node_idx: 0,
                ..adrs
            }
            .words(),
            first,
            children,
            parents,
        );
        hashes.add(done as u64);
        let first = first + done as u32;
        let children = &children[2 * done..];
        let parents = &mut parents[done..];
        let at = |i: usize| {
            Adrs {
                node_idx: first + i as u32,
                ..adrs
            }
            .words()
        };
        let (quads, rest) = parents.as_chunks_mut::<4>();
        for (q, quad) in quads.iter_mut().enumerate() {
            let blocks: [Block; 4] = std::array::from_fn(|lane| {
                let i = 4 * q + lane;
                block_two(at(i), &children[2 * i], &children[2 * i + 1])
            });
            *quad = self.hash4(&blocks, hashes);
        }
        let done = 4 * quads.len();
        match rest.len() {
            3 => {
                let blocks: [Block; 3] = std::array::from_fn(|lane| {
                    let i = done + lane;
                    block_two(at(i), &children[2 * i], &children[2 * i + 1])
                });
                let mut states = [self.midstate; 3];
                sha256::compress_many(self.backend, &mut states, &blocks);
                hashes.add(3);
                for (parent, st) in rest.iter_mut().zip(&states) {
                    *parent = node_of(st);
                }
            }
            2 => {
                let blocks: [Block; 2] = std::array::from_fn(|lane| {
                    let i = done + lane;
                    block_two(at(i), &children[2 * i], &children[2 * i + 1])
                });
                let mut states = [self.midstate; 2];
                sha256::compress_many(self.backend, &mut states, &blocks);
                hashes.add(2);
                rest[0] = node_of(&states[0]);
                rest[1] = node_of(&states[1]);
            }
            1 => {
                let block = block_two(at(done), &children[2 * done], &children[2 * done + 1]);
                rest[0] = node_of(&self.hash_state(&block, hashes));
            }
            _ => {}
        }
    }

    /// Variable-length hash `SHA-256(B0 ‖ ADRS ‖ parts…)`.
    pub(crate) fn digest(&self, adrs: Adrs, parts: &[&[u8]], hashes: &mut HashCounter) -> State {
        let len = ADRS_LEN + parts.iter().map(|part| part.len()).sum::<usize>();
        if len <= 256 {
            let mut body = [0u8; 256];
            body[..ADRS_LEN].copy_from_slice(&adrs.to_bytes());
            let mut off = ADRS_LEN;
            for part in parts {
                body[off..off + part.len()].copy_from_slice(part);
                off += part.len();
            }
            let (state, blocks) = sha256::absorb(self.backend, self.midstate, 64, &body[..len]);
            hashes.add(blocks);
            return state;
        }
        let mut body = Vec::with_capacity(len);
        body.extend_from_slice(&adrs.to_bytes());
        for part in parts {
            body.extend_from_slice(part);
        }
        let (state, blocks) = sha256::absorb(self.backend, self.midstate, 64, &body);
        hashes.add(blocks);
        state
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_offsets_and_endianness() {
        let address = Adrs {
            domain: Domain::SkWots,
            layer: 1,
            instance: 0x0203_0405,
            node_idx: 0x0607_0809,
            height: 10,
            step: 11,
        };
        assert_eq!(
            address.to_bytes(),
            std::array::from_fn(|i| if i == 0 { 0x12 } else { i as u8 })
        );
        assert_eq!(address.words(), [0x1201_0203, 0x0405_0607, 0x0809_0a0b]);
        assert_eq!(key_tag(0x102, 3), Some(0x40b));
        assert_eq!(key_tag(u32::MAX >> 2, 3), Some(u32::MAX));
        assert_eq!(key_tag((u32::MAX >> 2) + 1, 0), None);
        assert_eq!(key_tag(0, 4), None);
    }

    #[test]
    fn public_seed_is_the_keccak_account_identity() {
        // Same vector as the Keccak reference (`vectors/pors_s1_kats.json`).
        let p = derive_p(&[0x11; 20], &[0x42; 32]);
        let hex: String = p.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "99fb615433d6d559d53811d909f92ab0fdae6417");

        let mut input = [0u8; 64];
        input[..12].copy_from_slice(b"CALSHRINCS:P");
        input[12..32].fill(0x11);
        input[32..].fill(0x42);
        assert_eq!(p[..], keccak256(&input)[..P_LEN]);
        // SHA-256 of the same preimage is a different identity.
        assert_ne!(p[..], sha256::digest(Backend::Portable, &input)[..P_LEN]);
    }

    #[test]
    fn context_block_layout() {
        let p: [u8; P_LEN] = std::array::from_fn(|i| 0xa0 + i as u8);
        let block = context_block(&p, 0x0102_0304, 5);
        assert_eq!(block[..20], p[..]);
        assert_eq!(block[20..26], [1u8, 2, 3, 4, 5, 0][..]);
        assert_eq!(block[26..32], [0u8; 6][..]);
        assert_eq!(block[32..60], b"CALSHRINCS:PORS-S1:SHA256:V2"[..]);
        assert_eq!(block[60..], [0u8; 4][..]);
        // Distinct key tags, profiles, and seeds give distinct contexts.
        assert_ne!(block, context_block(&p, 0x0102_0305, 5));
        assert_ne!(block, context_block(&p, 0x0102_0304, 1));
        assert_ne!(block, context_block(&[0; P_LEN], 0x0102_0304, 5));
    }

    #[test]
    fn nodes_round_trip_as_big_endian_words() {
        let bytes: [u8; N] = std::array::from_fn(|i| i as u8 + 1);
        let node = node_from_bytes(&bytes);
        assert_eq!(node[0], 0x0102_0304);
        assert_eq!(node[4], 0x1112_1314);
        assert_eq!(node_bytes(&node), bytes);
    }
}
