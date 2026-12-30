// SPDX-License-Identifier: MIT
//! Interleaved SHA2 compression for fixed-length keygen inputs.

#![allow(unsafe_code)]

use std::arch::aarch64::*;

use super::{Block, IV, K, compress_sha2, hardware_available};
use crate::adrs::{P_LEN, PREFIX_LEN};

type Vector = uint32x4_t;
type State = [Vector; 2];
type Words = [Vector; 4];

const NODE_IDX: usize = P_LEN + 16;

#[inline]
#[target_feature(enable = "neon")]
fn swap_word_bytes(bytes: uint8x16_t) -> uint8x16_t {
    if cfg!(target_endian = "little") {
        vrev32q_u8(bytes)
    } else {
        bytes
    }
}

#[inline]
#[target_feature(enable = "neon")]
fn load_words(block: &Block) -> Words {
    std::array::from_fn(|i| {
        // SAFETY: Each NEON load reads 16 bytes within the block.
        let bytes = unsafe { vld1q_u8(block.as_ptr().add(16 * i)) };
        vreinterpretq_u32_u8(swap_word_bytes(bytes))
    })
}

#[inline]
#[target_feature(enable = "neon")]
fn load_iv() -> State {
    load_state(&IV)
}

#[inline]
#[target_feature(enable = "neon")]
fn load_state(state: &super::State) -> State {
    // SAFETY: Both unaligned vector loads are within the eight-word state.
    unsafe { [vld1q_u32(state.as_ptr()), vld1q_u32(state.as_ptr().add(4))] }
}

#[inline]
#[target_feature(enable = "neon")]
fn add_state([hi, lo]: State, [initial_hi, initial_lo]: State) -> State {
    [vaddq_u32(hi, initial_hi), vaddq_u32(lo, initial_lo)]
}

#[inline]
#[target_feature(enable = "neon")]
fn output<const N: usize>(state: State) -> [u8; N] {
    let mut bytes = [0; 32];
    for (i, words) in state.into_iter().enumerate() {
        let big_endian = swap_word_bytes(vreinterpretq_u8_u32(words));
        // SAFETY: Each unaligned store writes 16 bytes within bytes.
        unsafe { vst1q_u8(bytes.as_mut_ptr().add(16 * i), big_endian) };
    }
    bytes[..N].try_into().unwrap()
}

#[inline]
#[target_feature(enable = "sha2")]
fn round([hi, lo]: State, wk: Vector) -> State {
    [vsha256hq_u32(hi, lo, wk), vsha256h2q_u32(lo, hi, wk)]
}

#[inline]
#[target_feature(enable = "sha2")]
fn next_words(w0: Vector, w1: Vector, w2: Vector, w3: Vector) -> Vector {
    vsha256su1q_u32(vsha256su0q_u32(w0, w1), w2, w3)
}

#[inline]
#[target_feature(enable = "sha2")]
fn rounds<const LANES: usize, const SKIP_PREFIX: bool>(
    states: &mut [State; LANES],
    mut words: [Words; LANES],
) {
    macro_rules! group {
        ($i:literal, $w0:literal, $w1:literal, $w2:literal, $w3:literal) => {{
            if !SKIP_PREFIX || $i >= 2 {
                // SAFETY: The unaligned load reads round constants within K.
                let k = unsafe { vld1q_u32(K.as_ptr().add(4 * $i)) };
                for (state, w) in states.iter_mut().zip(&words) {
                    *state = round(*state, vaddq_u32(w[$w0], k));
                }
            }
            if $i < 12 {
                for w in &mut words {
                    w[$w0] = next_words(w[$w0], w[$w1], w[$w2], w[$w3]);
                }
            }
        }};
    }
    group!(0, 0, 1, 2, 3);
    group!(1, 1, 2, 3, 0);
    group!(2, 2, 3, 0, 1);
    group!(3, 3, 0, 1, 2);
    group!(4, 0, 1, 2, 3);
    group!(5, 1, 2, 3, 0);
    group!(6, 2, 3, 0, 1);
    group!(7, 3, 0, 1, 2);
    group!(8, 0, 1, 2, 3);
    group!(9, 1, 2, 3, 0);
    group!(10, 2, 3, 0, 1);
    group!(11, 3, 0, 1, 2);
    group!(12, 0, 1, 2, 3);
    group!(13, 1, 2, 3, 0);
    group!(14, 2, 3, 0, 1);
    group!(15, 3, 0, 1, 2);
}

// WOTS stepping hashes 58 or 62 bytes. Its second block contains only the
// bit length, so all 64 scheduled words and their round constants are fixed.
const fn padding_schedule(len: usize) -> [u32; 64] {
    let mut w = [0u32; 64];
    w[15] = (len * 8) as u32;
    let mut i = 16;
    while i < 64 {
        let x = w[i - 15];
        let y = w[i - 2];
        let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
        i += 1;
    }
    i = 0;
    while i < 64 {
        w[i] = w[i].wrapping_add(K[i]);
        i += 1;
    }
    w
}

#[inline]
#[target_feature(enable = "sha2")]
fn padding_rounds<const N: usize, const LANES: usize>(states: &mut [State; LANES]) {
    let schedule = const { &padding_schedule(PREFIX_LEN + N) };
    for words in schedule.as_chunks::<4>().0 {
        // SAFETY: The unaligned load reads all four words of the chunk.
        let wk = unsafe { vld1q_u32(words.as_ptr()) };
        for state in &mut *states {
            *state = round(*state, wk);
        }
    }
}

// ADRS shares its first 12 bytes across the chains of a leaf. With the
// preceding seed and P, those 12 bytes complete the first SHA-256 block.
pub(crate) fn wots_endpoints<const N: usize>(
    secret_prefix: &[u8; 32 + PREFIX_LEN],
    chain_prefix: &[u8; PREFIX_LEN],
    steps: u8,
    endpoints: &mut [[u8; N]],
) -> bool {
    if !hardware_available() || !matches!(N, 16 | 20) {
        return false;
    }
    // SAFETY: The feature check above confirms SHA2 support on this CPU.
    unsafe { wots_endpoints_sha2(secret_prefix, chain_prefix, steps, endpoints) };
    true
}

#[target_feature(enable = "sha2")]
fn wots_endpoints_sha2<const N: usize>(
    secret_prefix: &[u8; 32 + PREFIX_LEN],
    chain_prefix: &[u8; PREFIX_LEN],
    steps: u8,
    endpoints: &mut [[u8; N]],
) {
    let mut secret_midstate = IV;
    compress_sha2(&mut secret_midstate, secret_prefix.first_chunk().unwrap());
    let mut secret_tail = [0; 64];
    let suffix = &secret_prefix[64..];
    secret_tail[..suffix.len()].copy_from_slice(suffix);
    secret_tail[suffix.len()] = 0x80;
    secret_tail[56..].copy_from_slice(&(8 * secret_prefix.len() as u64).to_be_bytes());

    let mut chain = [0; 64];
    chain[..PREFIX_LEN].copy_from_slice(chain_prefix);
    chain[PREFIX_LEN + N] = 0x80;
    let [w0, w1, ..] = load_words(&chain);
    let iv = load_iv();
    // The first eight rounds read only P and the first 12 bytes of ADRS.
    // SAFETY: Both unaligned vector loads are within K.
    let prefix = unsafe {
        let state = round(iv, vaddq_u32(w0, vld1q_u32(K.as_ptr())));
        round(state, vaddq_u32(w1, vld1q_u32(K.as_ptr().add(4))))
    };

    let (groups, remaining) = endpoints.as_chunks_mut::<4>();
    for (i, group) in groups.iter_mut().enumerate() {
        *group = chains(
            chain,
            secret_tail,
            secret_midstate,
            iv,
            prefix,
            4 * i,
            steps,
        );
    }
    let first = 4 * groups.len();
    let (pairs, remaining) = remaining.as_chunks_mut::<2>();
    if let [pair] = pairs {
        *pair = chains(
            chain,
            secret_tail,
            secret_midstate,
            iv,
            prefix,
            first,
            steps,
        );
    }
    let first = first + 2 * pairs.len();
    if let [last] = remaining {
        [*last] = chains(
            chain,
            secret_tail,
            secret_midstate,
            iv,
            prefix,
            first,
            steps,
        );
    }
}

#[inline]
#[target_feature(enable = "sha2")]
fn chains<const N: usize, const LANES: usize>(
    mut chain: Block,
    mut secret_tail: Block,
    secret_midstate: super::State,
    iv: State,
    prefix: State,
    first: usize,
    steps: u8,
) -> [[u8; N]; LANES] {
    let mut values: [State; LANES] = std::array::from_fn(|i| {
        let chain_idx = ((first + i) as u32).to_be_bytes();
        const SECRET_NODE_IDX: usize = 32 + NODE_IDX - 64;
        secret_tail[SECRET_NODE_IDX..SECRET_NODE_IDX + 4].copy_from_slice(&chain_idx);
        let mut secret = secret_midstate;
        compress_sha2(&mut secret, &secret_tail);
        load_state(&secret)
    });
    let headers: [uint8x16_t; LANES] = std::array::from_fn(|i| {
        let chain_idx = ((first + i) as u32).to_be_bytes();
        chain[NODE_IDX..NODE_IDX + 4].copy_from_slice(&chain_idx);
        // SAFETY: The unaligned load covers bytes 32 through 47 of chain.
        unsafe { vld1q_u8(chain.as_ptr().add(32)) }
    });
    let [w0, w1, _, w3] = load_words(&chain);
    let tail = swap_word_bytes(vreinterpretq_u8_u32(w3));
    const fn mask(count: usize) -> [u8; 16] {
        let mut bytes = [0; 16];
        let mut i = 0;
        while i < count {
            bytes[i] = 0xff;
            i += 1;
        }
        bytes
    }
    // SAFETY: This unaligned load reads all 16 bytes of the constant mask.
    let tail_mask = unsafe { vld1q_u8(const { &mask(N - 6) }.as_ptr()) };
    let zero = vdupq_n_u8(0);
    for step in 0..steps {
        let mut states = [prefix; LANES];
        let words = std::array::from_fn(|i| {
            let [hi, lo] = values[i].map(|v| swap_word_bytes(vreinterpretq_u8_u32(v)));
            // The first six value bytes fit after ADRS in the third vector.
            let header = vsetq_lane_u8::<9>(step, headers[i]);
            let w2 = vorrq_u8(header, vextq_u8::<6>(zero, hi));
            let w3 = vbslq_u8(tail_mask, vextq_u8::<6>(hi, lo), tail);
            [
                w0,
                w1,
                vreinterpretq_u32_u8(swap_word_bytes(w2)),
                vreinterpretq_u32_u8(swap_word_bytes(w3)),
            ]
        });
        rounds::<LANES, true>(&mut states, words);
        let initial = states.map(|state| add_state(state, iv));
        states = initial;
        padding_rounds::<N, LANES>(&mut states);
        values = std::array::from_fn(|i| add_state(states[i], initial[i]));
    }
    values.map(|state| output(state))
}

pub(crate) fn merkle_parents<const N: usize>(
    prefix: &[u8; PREFIX_LEN],
    start: usize,
    children: &[[u8; N]],
    parents: &mut [[u8; N]],
) {
    assert!(hardware_available());
    // SAFETY: The feature check above confirms SHA2 support on this CPU.
    unsafe {
        let (pairs, remaining) = parents.as_chunks_mut::<2>();
        for (i, pair) in pairs.iter_mut().enumerate() {
            *pair = parent_batch(prefix, start + 2 * i, &children[4 * i..]);
        }
        if let [last] = remaining {
            let i = pairs.len();
            [*last] = parent_batch(prefix, start + 2 * i, &children[4 * i..]);
        }
    }
}

#[inline]
#[target_feature(enable = "sha2")]
fn parent_batch<const N: usize, const LANES: usize>(
    prefix: &[u8; PREFIX_LEN],
    start: usize,
    children: &[[u8; N]],
) -> [[u8; N]; LANES] {
    let len = PREFIX_LEN + 2 * N;
    let messages: [[Block; 2]; LANES] = std::array::from_fn(|i| {
        let mut message = [0; 128];
        message[..PREFIX_LEN].copy_from_slice(prefix);
        message[NODE_IDX..NODE_IDX + 4].copy_from_slice(&((start + i) as u32).to_be_bytes());
        message[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&children[2 * i]);
        message[PREFIX_LEN + N..len].copy_from_slice(&children[2 * i + 1]);
        message[len] = 0x80;
        message[120..].copy_from_slice(&(8 * len as u64).to_be_bytes());
        message.as_chunks::<64>().0.try_into().unwrap()
    });
    let mut states = [load_iv(); LANES];
    for block in 0..2 {
        let initial = states;
        let words = messages
            .each_ref()
            .map(|message| load_words(&message[block]));
        rounds::<LANES, false>(&mut states, words);
        states = std::array::from_fn(|i| add_state(states[i], initial[i]));
    }
    states.map(|state| output(state))
}
