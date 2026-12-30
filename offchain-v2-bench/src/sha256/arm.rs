// SPDX-License-Identifier: MIT
//! Interleaved ARMv8 SHA2 compression on big-endian word blocks.
//!
//! Callers reach these functions only through the run-time feature check in
//! the parent module. Blocks arrive as native `u32` words, so no lane ever
//! swaps bytes. The grinding scanners delegate whole groups of 36 counters
//! to two 18-lane batches in `arm18` and scan the remainder with 4-lane NEON.
//! The `ctr_w_scan_4x` scanner uses 4-lane NEON throughout without a 27-digit target.

#![allow(unsafe_code)]

use super::arm18;

use std::arch::aarch64::*;
use std::arch::asm;

use super::{Block, CHAIN_BITS, K, Prefix8, State};

type Vector = uint32x4_t;
/// `[ABCD, EFGH]`: the eight working variables or a chaining value.
type Pair = [Vector; 2];
type Words = [Vector; 4];

#[inline]
#[target_feature(enable = "neon")]
fn load4(words: &[u32; 4]) -> Vector {
    // SAFETY: The unaligned load reads exactly the four words of the array.
    unsafe { vld1q_u32(words.as_ptr()) }
}

#[inline]
#[target_feature(enable = "neon")]
fn load_state(state: &State) -> Pair {
    // SAFETY: Both unaligned loads stay within the eight-word state.
    unsafe { [vld1q_u32(state.as_ptr()), vld1q_u32(state.as_ptr().add(4))] }
}

#[inline]
#[target_feature(enable = "neon")]
fn store_state([hi, lo]: Pair) -> State {
    let mut state: State = [0; 8];
    // SAFETY: Both unaligned stores stay within the eight-word state.
    unsafe {
        vst1q_u32(state.as_mut_ptr(), hi);
        vst1q_u32(state.as_mut_ptr().add(4), lo);
    }
    state
}

#[inline]
#[target_feature(enable = "neon")]
fn load_words(block: &Block) -> Words {
    std::array::from_fn(|i| {
        // SAFETY: Each unaligned load reads four words inside the block.
        unsafe { vld1q_u32(block.as_ptr().add(4 * i)) }
    })
}

#[inline]
#[target_feature(enable = "neon")]
fn add_pair([hi, lo]: Pair, [other_hi, other_lo]: Pair) -> Pair {
    [vaddq_u32(hi, other_hi), vaddq_u32(lo, other_lo)]
}

#[inline]
#[target_feature(enable = "sha2")]
fn round([hi, lo]: Pair, wk: Vector) -> Pair {
    [vsha256hq_u32(hi, lo, wk), vsha256h2q_u32(lo, hi, wk)]
}

#[inline]
#[target_feature(enable = "sha2")]
fn next_words(w0: Vector, w1: Vector, w2: Vector, w3: Vector) -> Vector {
    vsha256su1q_u32(vsha256su0q_u32(w0, w1), w2, w3)
}

/// Zero-spill 4-lane SHA-256 4-round group macro.
/// Register map:
/// - `v0..v7`  : 4 lanes `[hi, lo]` = `(v0,v1), (v2,v3), (v4,v5), (v6,v7)`
/// - `v8..v23` : 4 lanes `w[0..4]` = `(v8..v11), (v12..v15), (v16..v19), (v20..v23)`
/// - `v24,v25` : shared chaining state `[chain_hi, chain_lo]`
/// - `v26`     : round constants `K[4*g..4*g+4]`
/// - `v27..v31`: scratch (`wk0..wk3`, `hi_old`)
macro_rules! asm_sha256_4x_grp_su {
    ($off:literal, $a0:literal, $b0:literal, $c0:literal, $d0:literal,
                   $a1:literal, $b1:literal, $c1:literal, $d1:literal,
                   $a2:literal, $b2:literal, $c2:literal, $d2:literal,
                   $a3:literal, $b3:literal, $c3:literal, $d3:literal) => {
        concat!(
            "ldr q26, [{kptr}, #",
            $off,
            "]\n",
            "add v27.4s, v",
            $a0,
            ".4s, v26.4s\n",
            "add v28.4s, v",
            $a1,
            ".4s, v26.4s\n",
            "add v29.4s, v",
            $a2,
            ".4s, v26.4s\n",
            "add v30.4s, v",
            $a3,
            ".4s, v26.4s\n",
            "mov v31.16b, v0.16b\n",
            "sha256h  q0, q1, v27.4s\n",
            "sha256h2 q1, q31, v27.4s\n",
            "mov v31.16b, v2.16b\n",
            "sha256h  q2, q3, v28.4s\n",
            "sha256h2 q3, q31, v28.4s\n",
            "mov v31.16b, v4.16b\n",
            "sha256h  q4, q5, v29.4s\n",
            "sha256h2 q5, q31, v29.4s\n",
            "mov v31.16b, v6.16b\n",
            "sha256h  q6, q7, v30.4s\n",
            "sha256h2 q7, q31, v30.4s\n",
            "sha256su0 v",
            $a0,
            ".4s, v",
            $b0,
            ".4s\n",
            "sha256su0 v",
            $a1,
            ".4s, v",
            $b1,
            ".4s\n",
            "sha256su0 v",
            $a2,
            ".4s, v",
            $b2,
            ".4s\n",
            "sha256su0 v",
            $a3,
            ".4s, v",
            $b3,
            ".4s\n",
            "sha256su1 v",
            $a0,
            ".4s, v",
            $c0,
            ".4s, v",
            $d0,
            ".4s\n",
            "sha256su1 v",
            $a1,
            ".4s, v",
            $c1,
            ".4s, v",
            $d1,
            ".4s\n",
            "sha256su1 v",
            $a2,
            ".4s, v",
            $c2,
            ".4s, v",
            $d2,
            ".4s\n",
            "sha256su1 v",
            $a3,
            ".4s, v",
            $c3,
            ".4s, v",
            $d3,
            ".4s\n",
        )
    };
}

macro_rules! asm_sha256_4x_grp_nosu {
    ($off:literal, $a0:literal, $a1:literal, $a2:literal, $a3:literal) => {
        concat!(
            "ldr q26, [{kptr}, #",
            $off,
            "]\n",
            "add v27.4s, v",
            $a0,
            ".4s, v26.4s\n",
            "add v28.4s, v",
            $a1,
            ".4s, v26.4s\n",
            "add v29.4s, v",
            $a2,
            ".4s, v26.4s\n",
            "add v30.4s, v",
            $a3,
            ".4s, v26.4s\n",
            "mov v31.16b, v0.16b\n",
            "sha256h  q0, q1, v27.4s\n",
            "sha256h2 q1, q31, v27.4s\n",
            "mov v31.16b, v2.16b\n",
            "sha256h  q2, q3, v28.4s\n",
            "sha256h2 q3, q31, v28.4s\n",
            "mov v31.16b, v4.16b\n",
            "sha256h  q4, q5, v29.4s\n",
            "sha256h2 q5, q31, v29.4s\n",
            "mov v31.16b, v6.16b\n",
            "sha256h  q6, q7, v30.4s\n",
            "sha256h2 q7, q31, v30.4s\n",
        )
    };
}

/// Sixteen four-round groups for `LANES` interleaved blocks. With
/// `SKIP_PREFIX` the states already hold the working variables after eight
/// rounds, so the first two groups only extend the message schedule.
#[inline]
#[target_feature(enable = "sha2")]
fn rounds<const LANES: usize, const SKIP_PREFIX: bool>(
    states: &mut [Pair; LANES],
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

#[inline]
#[target_feature(enable = "sha2")]
pub(super) fn compress_many<const LANES: usize>(
    states: &mut [State; LANES],
    blocks: &[Block; LANES],
) {
    let initial: [Pair; LANES] = std::array::from_fn(|lane| load_state(&states[lane]));
    let words: [Words; LANES] = std::array::from_fn(|lane| load_words(&blocks[lane]));
    let mut work = initial;
    rounds::<LANES, false>(&mut work, words);
    for ((state, work), initial) in states.iter_mut().zip(work).zip(initial) {
        *state = store_state(add_pair(work, initial));
    }
}

#[inline]
#[target_feature(enable = "sha2")]
pub(super) fn finish_many<const LANES: usize>(
    prefix: &Prefix8,
    blocks: &[Block; LANES],
) -> [State; LANES] {
    let chain = load_state(&prefix.chain);
    let words: [Words; LANES] = std::array::from_fn(|lane| load_words(&blocks[lane]));
    let mut work = [load_state(&prefix.work); LANES];
    rounds::<LANES, true>(&mut work, words);
    work.map(|pair| store_state(add_pair(pair, chain)))
}

/// Rounds 0..15 for WOTS chains (`LANES` in 1..=3) where `w[2] = pad` and
/// `w[3] = length` are identical across all lanes.
#[inline]
#[target_feature(enable = "sha2")]
#[allow(clippy::too_many_arguments)]
fn rounds_chain<const LANES: usize>(
    states: &mut [Pair; LANES],
    mut w0: [Vector; LANES],
    mut w1: [Vector; LANES],
    pad: Vector,
    length: Vector,
    kp2: Vector,
    kp3: Vector,
    su0_pad_len: Vector,
) {
    let k0 = unsafe { vld1q_u32(K.as_ptr()) };
    for lane in 0..LANES {
        states[lane] = round(states[lane], vaddq_u32(w0[lane], k0));
    }
    for lane in 0..LANES {
        w0[lane] = next_words(w0[lane], w1[lane], pad, length);
    }
    let k1 = unsafe { vld1q_u32(K.as_ptr().add(4)) };
    for lane in 0..LANES {
        states[lane] = round(states[lane], vaddq_u32(w1[lane], k1));
    }
    for lane in 0..LANES {
        w1[lane] = next_words(w1[lane], pad, length, w0[lane]);
    }
    for state in states.iter_mut() {
        *state = round(*state, kp2);
    }
    let w2: [Vector; LANES] =
        std::array::from_fn(|lane| vsha256su1q_u32(su0_pad_len, w0[lane], w1[lane]));
    for state in states.iter_mut() {
        *state = round(*state, kp3);
    }
    let w3: [Vector; LANES] =
        std::array::from_fn(|lane| next_words(length, w0[lane], w1[lane], w2[lane]));

    let mut words: [Words; LANES] =
        std::array::from_fn(|lane| [w0[lane], w1[lane], w2[lane], w3[lane]]);

    macro_rules! group {
        ($i:literal, $w0:literal, $w1:literal, $w2:literal, $w3:literal) => {{
            let k = unsafe { vld1q_u32(K.as_ptr().add(4 * $i)) };
            for (state, w) in states.iter_mut().zip(&words) {
                *state = round(*state, vaddq_u32(w[$w0], k));
            }
            if $i < 12 {
                for w in &mut words {
                    w[$w0] = next_words(w[$w0], w[$w1], w[$w2], w[$w3]);
                }
            }
        }};
    }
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

#[inline]
fn v2_top6_passes_state(st: &State) -> bool {
    let w0 = (u64::from(st[0]) << 32) | u64::from(st[1]);
    let w1 = (u64::from(st[2]) << 32) | u64::from(st[3]);
    let w2 = (u64::from(st[4]) << 32) | u64::from(st[5]);
    let w3 = (u64::from(st[6]) << 32) | u64::from(st[7]);
    let m6 = (1u64 << ((w3 >> 14) & 63))
        | (1u64 << ((w3 >> 32) & 63))
        | (1u64 << ((w3 >> 50) & 63))
        | (1u64 << ((w2 >> 4) & 63))
        | (1u64 << ((w2 >> 22) & 63))
        | (1u64 << ((w2 >> 40) & 63))
        | (1u64 << ((w2 >> 58) & 63))
        | (1u64 << ((w1 >> 12) & 63))
        | (1u64 << ((w1 >> 30) & 63))
        | (1u64 << ((w1 >> 48) & 63))
        | (1u64 << ((w0 >> 2) & 63));
    let n12 = m6.count_ones();
    if n12 >= 10 {
        return false;
    }
    let m5 = (m6 | (m6 >> 1)) & 0x5555_5555_5555_5555;
    let m4 = (m5 | (m5 >> 2)) & 0x1111_1111_1111_1111;
    let m3 = (m4 | (m4 >> 4)) & 0x0101_0101_0101_0101;
    let m2 = (m3 | (m3 >> 8)) & 0x0001_0001_0001_0001;
    let m1 = (m2 | (m2 >> 16)) & 0x0000_0001_0000_0001;
    12 * n12
        + m5.count_ones()
        + m4.count_ones()
        + m3.count_ones()
        + m2.count_ones()
        + m1.count_ones()
        <= 130
}

#[inline]
fn swar_sum_27_state(st: &State) -> u32 {
    const D: u64 = 0x003f_03f0_3f03_f03f;
    const L: u64 = 0x0001_0010_0100_1001;
    let w0 = (u64::from(st[0]) << 32) | u64::from(st[1]);
    let w1 = (u64::from(st[2]) << 32) | u64::from(st[3]);
    let w2 = (u64::from(st[4]) << 32) | u64::from(st[5]);
    let t0 = w0 >> 4;
    let mut acc = (t0 & D) + ((t0 >> 6) & D);
    let t1 = w1 >> 2;
    acc += (t1 & D) + ((t1 >> 6) & D);
    let t2 = (w2 >> 30) & 0x3fff_ffff;
    acc += (t2 & D) + ((t2 >> 6) & D);
    let mut sum = (acc.wrapping_mul(L) >> 48) & 0xfff;
    sum += ((w0 & 0xf) << 2) | (w1 >> 62);
    sum += ((w1 & 0x3) << 4) | (w2 >> 60);
    sum as u32
}

/// 18-lane super-interleaved `ctrF` grinding scanner (`4x4 NEON + 2 Scalar`)
/// with compact 4-lane NEON tail for `< 36` remainders.
#[target_feature(enable = "sha2")]
pub(super) fn ctr_f_scan_4x(
    prefix: &Prefix8,
    template: &Block,
    first: u32,
    count: u32,
    tail_mask: u32,
    v2_top6_filter: bool,
    on_hit: &mut impl FnMut(u32, State) -> bool,
) -> (bool, u64) {
    assert!(count.is_multiple_of(4));
    if count == 0 {
        return (false, 0);
    }
    let mut cur = first;
    let mut rem = count;
    let mut blocks = 0u64;

    let n18_count = (count / 36) * 36;
    if n18_count > 0 {
        let (found, b18, next_cur, _) = arm18::ctr_f_scan_18x(
            prefix,
            template,
            cur,
            n18_count,
            tail_mask,
            v2_top6_filter,
            on_hit,
        );
        blocks += b18;
        if found {
            return (true, blocks);
        }
        cur = next_cur;
        rem -= n18_count;
    }

    while rem > 0 {
        let blks: [Block; 4] = std::array::from_fn(|lane| {
            let mut b = *template;
            b[11] = cur.wrapping_add(lane as u32);
            b
        });
        let states = finish_many(prefix, &blks);
        blocks += 4;
        for (lane, state) in states.into_iter().enumerate() {
            if (state[7] & tail_mask) == 0
                && (!v2_top6_filter || v2_top6_passes_state(&state))
                && on_hit(cur.wrapping_add(lane as u32), state)
            {
                return (true, blocks);
            }
        }
        cur = cur.wrapping_add(4);
        rem -= 4;
    }
    (false, blocks)
}

/// 18-lane super-interleaved `ctrW` grinding scanner (`4x4 NEON + 2 Scalar`)
/// with compact 4-lane NEON tail for `< 36` remainders or non-27 profiles.
#[target_feature(enable = "sha2")]
#[allow(clippy::too_many_arguments)]
pub(super) fn ctr_w_scan_4x(
    prefix: &Prefix8,
    template: &Block,
    first: u32,
    count: u32,
    state4_mask: u32,
    swar_target_27: Option<u32>,
    on_state: &mut impl FnMut(u32, State) -> bool,
) -> (bool, u64) {
    assert!(count.is_multiple_of(4));
    if count == 0 {
        return (false, 0);
    }
    let mut cur = first;
    let mut rem = count;
    let mut blocks = 0u64;

    let n18_count = (count / 36) * 36;
    if let Some(target_27) = swar_target_27
        && n18_count > 0
    {
        let (found, b18, next_cur, _) = arm18::ctr_w_scan_18x(
            prefix,
            template,
            cur,
            n18_count,
            state4_mask,
            target_27,
            on_state,
        );
        blocks += b18;
        if found {
            return (true, blocks);
        }
        cur = next_cur;
        rem -= n18_count;
    }

    while rem > 0 {
        let blks: [Block; 4] = std::array::from_fn(|lane| {
            let mut b = *template;
            b[8] = (cur.wrapping_add(lane as u32) << 8) | 0x80;
            b
        });
        let mut states = finish_many(prefix, &blks);
        blocks += 4;
        for (lane, state) in states.iter_mut().enumerate() {
            state[4] |= state4_mask;
            if swar_target_27.is_some_and(|t| swar_sum_27_state(state) != t) {
                continue;
            }
            if on_state(cur.wrapping_add(lane as u32), *state) {
                return (true, blocks);
            }
        }
        cur = cur.wrapping_add(4);
        rem -= 4;
    }
    (false, blocks)
}

/// WOTS chain steps kept entirely in registers.
#[inline]
#[target_feature(enable = "sha2")]
pub(super) fn chains_at<const LANES: usize>(
    midstate: &State,
    adrs: &[[u32; 3]; LANES],
    values: &mut [[u32; 5]; LANES],
    first_steps: &[u32; LANES],
    steps: u32,
) {
    super::assert_chain_range(first_steps, steps);
    if steps == 0 {
        return;
    }
    let mid = load_state(midstate);
    let pad = load4(&[0x8000_0000, 0, 0, 0]);
    let length = load4(&[0, 0, 0, CHAIN_BITS]);
    let k2 = unsafe { vld1q_u32(K.as_ptr().add(8)) };
    let k3 = unsafe { vld1q_u32(K.as_ptr().add(12)) };
    let kp2 = vaddq_u32(pad, k2);
    let kp3 = vaddq_u32(length, k3);
    let su0_pad_len = vsha256su0q_u32(pad, length);
    let next_step = load4(&[0, 0, 0, 1]);

    let mut headers: [Vector; LANES] = std::array::from_fn(|lane| {
        let [a0, a1, a2] = adrs[lane];
        load4(&[0, a0, a1, a2 | first_steps[lane]])
    });
    let mut state: [Pair; LANES] = std::array::from_fn(|lane| {
        let [v0, v1, v2, v3, v4] = values[lane];
        [load4(&[v0, v1, v2, v3]), load4(&[v4, 0, 0, 0])]
    });
    for _ in 0..steps {
        let w0: [Vector; LANES] =
            std::array::from_fn(|lane| vextq_u32::<1>(headers[lane], state[lane][0]));
        let w1: [Vector; LANES] =
            std::array::from_fn(|lane| vextq_u32::<1>(state[lane][0], state[lane][1]));
        let mut work = [mid; LANES];
        rounds_chain(&mut work, w0, w1, pad, length, kp2, kp3, su0_pad_len);
        state = work.map(|pair| add_pair(pair, mid));
        headers = headers.map(|header| vaddq_u32(header, next_step));
    }
    for (value, [hi, lo]) in values.iter_mut().zip(state) {
        let mut head = [0u32; 4];
        unsafe { vst1q_u32(head.as_mut_ptr(), hi) };
        *value = [head[0], head[1], head[2], head[3], vgetq_lane_u32::<0>(lo)];
    }
}

/// Fused 4-lane `SkPors` + `PorsLeaf` batch in ARMv8 SHA2 registers: shares
/// the constant seed vectors `w1, w2, w3`, `su0(w1, w2)`, and `w + K` across
/// all 4 lanes and feeds the derived 20-byte secret straight into `rounds_chain`
/// via `vext` without touching stack memory.
#[target_feature(enable = "sha2")]
pub(super) fn pors_leaves_4x(
    midstate: &State,
    sk_adrs_base: [u32; 3],
    lf_adrs_base: [u32; 3],
    seed: &[u32; 8],
    first_leaf: u32,
    out: &mut [[u32; 5]],
) {
    assert!(out.len().is_multiple_of(4));
    const SEED_BITS: u32 = 8 * (64 + 12 + 32);
    let mid = load_state(midstate);
    let sw1 = load4(&[seed[1], seed[2], seed[3], seed[4]]);
    let sw2 = load4(&[seed[5], seed[6], seed[7], 0x8000_0000]);
    let sw3 = load4(&[0, 0, 0, SEED_BITS]);
    let k0 = unsafe { vld1q_u32(K.as_ptr()) };
    let k1 = unsafe { vld1q_u32(K.as_ptr().add(4)) };
    let k2 = unsafe { vld1q_u32(K.as_ptr().add(8)) };
    let k3 = unsafe { vld1q_u32(K.as_ptr().add(12)) };
    let skp1 = vaddq_u32(sw1, k1);
    let skp2 = vaddq_u32(sw2, k2);
    let skp3 = vaddq_u32(sw3, k3);
    let su0_sw12 = vsha256su0q_u32(sw1, sw2);
    let su0_sw23 = vsha256su0q_u32(sw2, sw3);

    let pad = load4(&[0x8000_0000, 0, 0, 0]);
    let length = load4(&[0, 0, 0, CHAIN_BITS]);
    let kp2 = vaddq_u32(pad, k2);
    let kp3 = vaddq_u32(length, k3);
    let su0_pad_len = vsha256su0q_u32(pad, length);

    let mut pos = 0usize;
    // Process every full 18-leaf batch via 18-lane (`126/128 = 98.44%` at MICRO_H = 7).
    let n18 = out.len() / 18;
    if n18 > 0 {
        let mut sk_blks = [[0u32; 16]; 18];
        let mut lf_blks = [[0u32; 16]; 18];
        let mut states = [[0u32; 8]; 18];
        for blk in &mut sk_blks {
            blk[0] = sk_adrs_base[0];
            blk[3..11].copy_from_slice(seed);
            blk[11] = 0x8000_0000;
            blk[15] = SEED_BITS;
        }
        for blk in &mut lf_blks {
            blk[0] = lf_adrs_base[0];
            blk[8] = 0x8000_0000;
            blk[15] = CHAIN_BITS;
        }
        for _ in 0..n18 {
            let base = first_leaf + pos as u32;
            for (k, blk) in sk_blks.iter_mut().enumerate() {
                let idx = base + k as u32;
                let hi = idx >> 16;
                let lo = (idx & 0xffff) << 16;
                blk[1] = sk_adrs_base[1] | hi;
                blk[2] = sk_adrs_base[2] | lo;
                lf_blks[k][1] = lf_adrs_base[1] | hi;
                lf_blks[k][2] = lf_adrs_base[2] | lo;
            }
            arm18::compress_18x_fine_asm(midstate, &sk_blks, &mut states);
            for (k, blk) in lf_blks.iter_mut().enumerate() {
                blk[3..8].copy_from_slice(&states[k][..5]);
            }
            arm18::compress_18x_fine_asm(midstate, &lf_blks, &mut states);
            for (k, st) in states.iter().enumerate() {
                out[pos + k] = [st[0], st[1], st[2], st[3], st[4]];
            }
            pos += 18;
        }
    }

    let (quads, rest2) = out[pos..].as_chunks_mut::<4>();
    for (q, quad) in quads.iter_mut().enumerate() {
        let base = first_leaf + (pos + 4 * q) as u32;
        let mut w0: [Vector; 4] = std::array::from_fn(|l| {
            let idx = base + l as u32;
            load4(&[
                sk_adrs_base[0],
                sk_adrs_base[1] | (idx >> 16),
                sk_adrs_base[2] | ((idx & 0xffff) << 16),
                seed[0],
            ])
        });
        let mut work = [mid; 4];
        for lane in 0..4 {
            work[lane] = round(work[lane], vaddq_u32(w0[lane], k0));
            w0[lane] = next_words(w0[lane], sw1, sw2, sw3);
        }
        for state in &mut work {
            *state = round(*state, skp1);
        }
        let w1: [Vector; 4] = std::array::from_fn(|lane| vsha256su1q_u32(su0_sw12, sw3, w0[lane]));
        for state in &mut work {
            *state = round(*state, skp2);
        }
        let w2: [Vector; 4] =
            std::array::from_fn(|lane| vsha256su1q_u32(su0_sw23, w0[lane], w1[lane]));
        for state in &mut work {
            *state = round(*state, skp3);
        }
        let w3: [Vector; 4] =
            std::array::from_fn(|lane| next_words(sw3, w0[lane], w1[lane], w2[lane]));
        let mut words: [Words; 4] =
            std::array::from_fn(|lane| [w0[lane], w1[lane], w2[lane], w3[lane]]);
        macro_rules! grp {
            ($i:literal, $w0:literal, $w1:literal, $w2:literal, $w3:literal) => {{
                let k = unsafe { vld1q_u32(K.as_ptr().add(4 * $i)) };
                for (state, w) in work.iter_mut().zip(&words) {
                    *state = round(*state, vaddq_u32(w[$w0], k));
                }
                if $i < 12 {
                    for w in &mut words {
                        w[$w0] = next_words(w[$w0], w[$w1], w[$w2], w[$w3]);
                    }
                }
            }};
        }
        grp!(4, 0, 1, 2, 3);
        grp!(5, 1, 2, 3, 0);
        grp!(6, 2, 3, 0, 1);
        grp!(7, 3, 0, 1, 2);
        grp!(8, 0, 1, 2, 3);
        grp!(9, 1, 2, 3, 0);
        grp!(10, 2, 3, 0, 1);
        grp!(11, 3, 0, 1, 2);
        grp!(12, 0, 1, 2, 3);
        grp!(13, 1, 2, 3, 0);
        grp!(14, 2, 3, 0, 1);
        grp!(15, 3, 0, 1, 2);
        let sk_states = work.map(|pair| add_pair(pair, mid));

        let lf_w0: [Vector; 4] = std::array::from_fn(|l| {
            let idx = base + l as u32;
            let hdr = load4(&[
                0,
                lf_adrs_base[0],
                lf_adrs_base[1] | (idx >> 16),
                lf_adrs_base[2] | ((idx & 0xffff) << 16),
            ]);
            vextq_u32::<1>(hdr, sk_states[l][0])
        });
        let lf_w1: [Vector; 4] =
            std::array::from_fn(|l| vextq_u32::<1>(sk_states[l][0], sk_states[l][1]));
        let mut lf_work = [mid; 4];
        rounds_chain(
            &mut lf_work,
            lf_w0,
            lf_w1,
            pad,
            length,
            kp2,
            kp3,
            su0_pad_len,
        );
        let lf_states = lf_work.map(|pair| add_pair(pair, mid));
        for (dst, [hi, lo]) in quad.iter_mut().zip(lf_states) {
            let mut head = [0u32; 4];
            // SAFETY: `head` holds four u32 words.
            unsafe { vst1q_u32(head.as_mut_ptr(), hi) };
            *dst = [head[0], head[1], head[2], head[3], vgetq_lane_u32::<0>(lo)];
        }
    }
    if rest2.len() == 2 {
        let base = first_leaf + (pos + 4 * quads.len()) as u32;
        let sk_blks: [Block; 2] = std::array::from_fn(|l| {
            let idx = base + l as u32;
            let mut b = [0u32; 16];
            b[0] = sk_adrs_base[0];
            b[1] = sk_adrs_base[1] | (idx >> 16);
            b[2] = sk_adrs_base[2] | ((idx & 0xffff) << 16);
            b[3..11].copy_from_slice(seed);
            b[11] = 0x8000_0000;
            b[15] = SEED_BITS;
            b
        });
        let mut st2 = [*midstate; 2];
        compress_many(&mut st2, &sk_blks);
        let lf_blks: [Block; 2] = std::array::from_fn(|l| {
            let idx = base + l as u32;
            let mut b = [0u32; 16];
            b[0] = lf_adrs_base[0];
            b[1] = lf_adrs_base[1] | (idx >> 16);
            b[2] = lf_adrs_base[2] | ((idx & 0xffff) << 16);
            b[3..8].copy_from_slice(&st2[l][..5]);
            b[8] = 0x8000_0000;
            b[15] = CHAIN_BITS;
            b
        });
        let mut lf_st2 = [*midstate; 2];
        compress_many(&mut lf_st2, &lf_blks);
        for l in 0..2 {
            rest2[l] = [
                lf_st2[l][0],
                lf_st2[l][1],
                lf_st2[l][2],
                lf_st2[l][3],
                lf_st2[l][4],
            ];
        }
    }
}

/// Derive WOTS+C endpoints for four adjacent XMSS leaves. Full 18-chain
/// groups use `arm18` for seed hashing and chain steps. The remaining full
/// chains and the short chains share batches where their step ranges align,
/// with narrower NEON kernels handling tails.
#[target_feature(enable = "sha2")]
#[allow(clippy::too_many_arguments)]
pub(super) fn wots_endpoints_4x(
    midstate: &State,
    sk_adrs: &[[u32; 3]; 4],
    ch_adrs: &[[u32; 3]; 4],
    seed: &[u32; 8],
    l: usize,
    short_chains: usize,
    w: u32,
    out: &mut [[[u32; 5]; 27]; 4],
) {
    assert!(l <= 27 && short_chains <= l && w >= 1 && w - 1 <= crate::params::WOTS_MAX_STEPS);
    const SEED_BITS: u32 = 8 * (64 + 12 + 32);
    let short_from = l - short_chains;
    let full_steps = w - 1;
    let half_w = w / 2;
    let short_steps = (w - 1) - half_w;

    // Linear index `id = 4 * chain_idx + lane`: `0..n_full` are full chains,
    // `n_full..total_all` are short chains. With `l = 27, short_chains = 2`,
    // `n_full = 100 = 5 * 18 + 10` and `total_all - 90 = 18`, so every SK and
    // second-half chain lands on exact 18-lane fused batches with zero tail!
    let n_full = 4 * short_from;
    let total_all = 4 * l;
    let mut blks18 = [[0u32; 16]; 18];
    let mut states18 = [[0u32; 8]; 18];
    let mut hdrs18 = [[0u32; 8]; 18];
    for blk in &mut blks18 {
        blk[3..11].copy_from_slice(seed);
        blk[11] = 0x8000_0000;
        blk[15] = SEED_BITS;
    }
    let mut full_pos = 0usize;

    while full_pos + 18 <= n_full {
        for (k, blk) in blks18.iter_mut().enumerate() {
            let id = full_pos + k;
            let lane = id & 3;
            let idx_hi = ((id >> 2) as u32) << 16;
            blk[0] = sk_adrs[lane][0];
            blk[1] = sk_adrs[lane][1];
            blk[2] = sk_adrs[lane][2] | idx_hi;
        }
        arm18::compress_18x_fine_asm(midstate, &blks18, &mut states18);
        for (k, hdr) in hdrs18.iter_mut().enumerate() {
            let id = full_pos + k;
            let lane = id & 3;
            let idx_hi = ((id >> 2) as u32) << 16;
            hdr[0] = ch_adrs[lane][0];
            hdr[1] = ch_adrs[lane][1];
            hdr[2] = ch_adrs[lane][2] | idx_hi;
            hdr[3..8].copy_from_slice(&states18[k][..5]);
        }
        arm18::wots_chains_18x_asm(midstate, &mut hdrs18, full_steps);
        for (k, hdr) in hdrs18.iter().enumerate() {
            let id = full_pos + k;
            out[id & 3][id >> 2] = [hdr[3], hdr[4], hdr[5], hdr[6], hdr[7]];
        }
        full_pos += 18;
    }

    // Remaining full chains (`full_pos..n_full`) + all short chains (`n_full..total_all`):
    // store intermediate chain values directly in `out[lane][cidx]`.
    if full_pos == total_all {
        return;
    }
    let mut p = full_pos;
    while p + 18 <= total_all {
        for (k, blk) in blks18.iter_mut().enumerate() {
            let id = p + k;
            let lane = id & 3;
            blk[0] = sk_adrs[lane][0];
            blk[1] = sk_adrs[lane][1];
            blk[2] = sk_adrs[lane][2] | (((id >> 2) as u32) << 16);
        }
        arm18::compress_18x_fine_asm(midstate, &blks18, &mut states18);
        for (k, st) in states18.iter().enumerate() {
            let id = p + k;
            out[id & 3][id >> 2] = [st[0], st[1], st[2], st[3], st[4]];
        }
        p += 18;
    }
    while p + 4 <= total_all {
        let mut st4 = [*midstate; 4];
        let blks4: [Block; 4] = std::array::from_fn(|k| {
            let id = p + k;
            let lane = id & 3;
            let mut b = [0u32; 16];
            b[0] = sk_adrs[lane][0];
            b[1] = sk_adrs[lane][1];
            b[2] = sk_adrs[lane][2] | (((id >> 2) as u32) << 16);
            b[3..11].copy_from_slice(seed);
            b[11] = 0x8000_0000;
            b[15] = SEED_BITS;
            b
        });
        compress_many(&mut st4, &blks4);
        for (k, st) in st4.iter().enumerate() {
            let id = p + k;
            out[id & 3][id >> 2] = [st[0], st[1], st[2], st[3], st[4]];
        }
        p += 4;
    }
    while p < total_all {
        let mut st1 = [*midstate];
        let lane = p & 3;
        let mut b = [0u32; 16];
        b[0] = sk_adrs[lane][0];
        b[1] = sk_adrs[lane][1];
        b[2] = sk_adrs[lane][2] | (((p >> 2) as u32) << 16);
        b[3..11].copy_from_slice(seed);
        b[11] = 0x8000_0000;
        b[15] = SEED_BITS;
        compress_many(&mut st1, &[b]);
        out[lane][p >> 2] = [st1[0][0], st1[0][1], st1[0][2], st1[0][3], st1[0][4]];
        p += 1;
    }

    // Advance remaining full chains (`full_pos..n_full`) from step 0 to half_w (or full_steps).
    let first_phase_steps = if short_chains > 0 { half_w } else { full_steps };
    let mut fp = full_pos;
    while fp + 4 <= n_full && (n_full - fp) != 6 {
        let adrs4: [[u32; 3]; 4] = std::array::from_fn(|k| {
            let id = fp + k;
            let lane = id & 3;
            [
                ch_adrs[lane][0],
                ch_adrs[lane][1],
                ch_adrs[lane][2] | (((id >> 2) as u32) << 16),
            ]
        });
        let mut vals4: [[u32; 5]; 4] = std::array::from_fn(|k| {
            let id = fp + k;
            out[id & 3][id >> 2]
        });
        chains_at(midstate, &adrs4, &mut vals4, &[0; 4], first_phase_steps);
        for (k, val) in vals4.into_iter().enumerate() {
            let id = fp + k;
            out[id & 3][id >> 2] = val;
        }
        fp += 4;
    }
    while fp + 3 <= n_full {
        let adrs3: [[u32; 3]; 3] = std::array::from_fn(|k| {
            let id = fp + k;
            let lane = id & 3;
            [
                ch_adrs[lane][0],
                ch_adrs[lane][1],
                ch_adrs[lane][2] | (((id >> 2) as u32) << 16),
            ]
        });
        let mut vals3: [[u32; 5]; 3] = std::array::from_fn(|k| {
            let id = fp + k;
            out[id & 3][id >> 2]
        });
        chains_at(midstate, &adrs3, &mut vals3, &[0; 3], first_phase_steps);
        for (k, val) in vals3.into_iter().enumerate() {
            let id = fp + k;
            out[id & 3][id >> 2] = val;
        }
        fp += 3;
    }
    while fp < n_full {
        let lane = fp & 3;
        let adrs1 = [[
            ch_adrs[lane][0],
            ch_adrs[lane][1],
            ch_adrs[lane][2] | (((fp >> 2) as u32) << 16),
        ]];
        let mut vals1 = [out[lane][fp >> 2]];
        chains_at(midstate, &adrs1, &mut vals1, &[0], first_phase_steps);
        out[lane][fp >> 2] = vals1[0];
        fp += 1;
    }

    if short_chains > 0 {
        // Now all `full_pos..total_all` sit at `step = half_w` and need `short_steps` steps.
        let mut rp = full_pos;
        while rp + 18 <= total_all {
            for (k, hdr) in hdrs18.iter_mut().enumerate() {
                let id = rp + k;
                let lane = id & 3;
                let cidx = id >> 2;
                hdr[0] = ch_adrs[lane][0];
                hdr[1] = ch_adrs[lane][1];
                hdr[2] = ch_adrs[lane][2] | ((cidx as u32) << 16) | half_w;
                hdr[3..8].copy_from_slice(&out[lane][cidx]);
            }
            arm18::wots_chains_18x_asm(midstate, &mut hdrs18, short_steps);
            for (k, hdr) in hdrs18.iter().enumerate() {
                let id = rp + k;
                out[id & 3][id >> 2] = [hdr[3], hdr[4], hdr[5], hdr[6], hdr[7]];
            }
            rp += 18;
        }
        while rp + 4 <= total_all {
            let adrs4: [[u32; 3]; 4] = std::array::from_fn(|k| {
                let id = rp + k;
                let lane = id & 3;
                [
                    ch_adrs[lane][0],
                    ch_adrs[lane][1],
                    ch_adrs[lane][2] | (((id >> 2) as u32) << 16),
                ]
            });
            let mut vals4: [[u32; 5]; 4] = std::array::from_fn(|k| {
                let id = rp + k;
                out[id & 3][id >> 2]
            });
            chains_at(midstate, &adrs4, &mut vals4, &[half_w; 4], short_steps);
            for (k, val) in vals4.into_iter().enumerate() {
                let id = rp + k;
                out[id & 3][id >> 2] = val;
            }
            rp += 4;
        }
        while rp < total_all {
            let lane = rp & 3;
            let adrs1 = [[
                ch_adrs[lane][0],
                ch_adrs[lane][1],
                ch_adrs[lane][2] | (((rp >> 2) as u32) << 16),
            ]];
            let mut vals1 = [out[lane][rp >> 2]];
            chains_at(midstate, &adrs1, &mut vals1, &[half_w], short_steps);
            out[lane][rp >> 2] = vals1[0];
            rp += 1;
        }
    }
}

/// Streaming 18-leaf `SkWots` + WOTS+C chain walk + `WOTS_PK` compression at
/// 100.0% 18-lane chain utilization and ~4 KiB stack (zero `endpoints` / `pk_words`
/// buffers, eliminating ~20 KiB/thread of dirty stack pages during 8-worker keygen).
#[target_feature(enable = "sha2")]
#[allow(clippy::too_many_arguments)]
pub(super) fn wots_public_key_18x(
    midstate: &State,
    sk_adrs: &[[u32; 3]; 18],
    ch_adrs: &[[u32; 3]; 18],
    pk_adrs: &[[u32; 3]; 18],
    seed: &[u32; 8],
    l: usize,
    short_chains: usize,
    w: u32,
    out: &mut [[u32; 5]; 18],
) {
    assert!(l <= 27 && short_chains <= l && w >= 1 && w - 1 <= crate::params::WOTS_MAX_STEPS);
    const SEED_BITS: u32 = 8 * (64 + 12 + 32);
    let short_from = l - short_chains;
    let half_w = w / 2;
    let body = 3 + 5 * l;
    let total_bits = 32 * (16 + body) as u32;

    let mut blks18 = [[0u32; 16]; 18];
    let mut states18 = [[0u32; 8]; 18];
    let mut hdrs18 = [[0u32; 8]; 18];
    let mut pk_buf = [[0u32; 16]; 18];
    let mut pk_states = [*midstate; 18];

    for (k, blk) in blks18.iter_mut().enumerate() {
        blk[0] = sk_adrs[k][0];
        blk[1] = sk_adrs[k][1];
        blk[3..11].copy_from_slice(seed);
        blk[11] = 0x8000_0000;
        blk[15] = SEED_BITS;
        hdrs18[k][0] = ch_adrs[k][0];
        hdrs18[k][1] = ch_adrs[k][1];
        pk_buf[k][..3].copy_from_slice(&pk_adrs[k]);
    }

    let flush_pk = |st: &mut [State; 18], buf: &[Block; 18]| {
        for q in 0..4 {
            let base = 4 * q;
            let s: &mut [State; 4] = (&mut st[base..base + 4]).try_into().unwrap();
            let b: &[Block; 4] = (&buf[base..base + 4]).try_into().unwrap();
            compress_many(s, b);
        }
        let s2: &mut [State; 2] = (&mut st[16..18]).try_into().unwrap();
        let b2: &[Block; 2] = (&buf[16..18]).try_into().unwrap();
        compress_many(s2, b2);
    };

    let mut wpos = 3usize;
    for chain_idx in 0..l {
        let idx_hi = (chain_idx as u32) << 16;
        let start = if chain_idx >= short_from { half_w } else { 0 };
        let steps = (w - 1) - start;
        for (k, blk) in blks18.iter_mut().enumerate() {
            blk[2] = sk_adrs[k][2] | idx_hi;
        }
        arm18::compress_18x_fine_asm(midstate, &blks18, &mut states18);
        for (k, hdr) in hdrs18.iter_mut().enumerate() {
            hdr[2] = ch_adrs[k][2] | idx_hi | start;
            hdr[3..8].copy_from_slice(&states18[k][..5]);
        }
        arm18::wots_chains_18x_asm(midstate, &mut hdrs18, steps);
        for word_off in 0..5 {
            for (k, hdr) in hdrs18.iter().enumerate() {
                pk_buf[k][wpos] = hdr[3 + word_off];
            }
            wpos += 1;
            if wpos == 16 {
                flush_pk(&mut pk_states, &pk_buf);
                wpos = 0;
            }
        }
    }

    for blk in &mut pk_buf {
        blk[wpos] = 0x8000_0000;
        blk[wpos + 1..16].fill(0);
    }
    if wpos >= 14 {
        flush_pk(&mut pk_states, &pk_buf);
        for blk in &mut pk_buf {
            blk.fill(0);
        }
    }
    for blk in &mut pk_buf {
        blk[15] = total_bits;
    }
    flush_pk(&mut pk_states, &pk_buf);
    for (dst, st) in out.iter_mut().zip(&pk_states) {
        *dst = [st[0], st[1], st[2], st[3], st[4]];
    }
}

// ============================================================================
// 13-Lane Super-Interleaved SHA-256 (3 x 4x ARMv8 SHA2 + 1 x Scalar GPR)
// ============================================================================

macro_rules! asm_sha256_sr {
    ($r:literal, $a:literal, $b:literal, $c:literal, $d:literal, $e:literal, $f:literal, $g:literal, $h:literal, $wi:literal) => {
        concat!(
            "ldr w10, [{sw}, #",
            $wi,
            "]\n",
            "ldr w11, [{kptr}, #",
            $r,
            "]\n",
            "add w10, w10, w11\n add w10, w10, w",
            $h,
            "\n",
            "ror w11, w",
            $e,
            ", #6\n eor w11, w11, w",
            $e,
            ", ror #11\n eor w11, w11, w",
            $e,
            ", ror #25\n",
            "add w10, w10, w11\n",
            "eor w11, w",
            $f,
            ", w",
            $g,
            "\n and w11, w11, w",
            $e,
            "\n eor w11, w11, w",
            $g,
            "\n",
            "add w10, w10, w11\n add w",
            $d,
            ", w",
            $d,
            ", w10\n",
            "ror w11, w",
            $a,
            ", #2\n eor w11, w11, w",
            $a,
            ", ror #13\n eor w11, w11, w",
            $a,
            ", ror #22\n",
            "and w12, w",
            $a,
            ", w",
            $b,
            "\n orr w13, w",
            $a,
            ", w",
            $b,
            "\n and w13, w13, w",
            $c,
            "\n orr w12, w12, w13\n",
            "add w11, w11, w12\n add w",
            $h,
            ", w10, w11\n",
        )
    };
}

macro_rules! asm_sha256_ss {
    ($i:literal, $im15:literal, $im2:literal, $im7:literal) => {
        concat!(
            "ldr w10, [{sw}, #",
            $i,
            "]\n ldr w11, [{sw}, #",
            $im15,
            "]\n",
            "ldr w12, [{sw}, #",
            $im2,
            "]\n ldr w13, [{sw}, #",
            $im7,
            "]\n",
            "ror w14, w11, #7\n eor w14, w14, w11, ror #18\n eor w14, w14, w11, lsr #3\n",
            "ror w15, w12, #17\n eor w15, w15, w12, ror #19\n eor w15, w15, w12, lsr #10\n",
            "add w10, w10, w13\n add w10, w10, w14\n add w10, w10, w15\n str w10, [{sw}, #",
            $i,
            "]\n",
        )
    };
}

/// Hashes adjacent child pairs into parents using 18-lane super-interleaved
/// batches (`arm18::compress_18x_fine_asm`) followed by a 13-lane tail if
/// `13..=17` parents remain. Returns the number of parent nodes written.
#[target_feature(enable = "sha2")]
pub(super) fn parents_13(
    midstate: &State,
    adrs_base: [u32; 3],
    first: u32,
    children: &[[u32; 5]],
    parents: &mut [[u32; 5]],
) -> usize {
    assert!(children.len() >= 2 * parents.len());
    const TWO_NODE_BITS: u32 = 8 * (64 + 12 + 40);
    let mut pos = 0usize;
    if parents.len() >= 18 {
        let mut blks18 = [[0u32; 16]; 18];
        for blk in &mut blks18 {
            blk[0] = adrs_base[0];
            blk[13] = 0x8000_0000;
            blk[15] = TWO_NODE_BITS;
        }
        let mut states18 = [[0u32; 8]; 18];
        while pos + 18 <= parents.len() {
            for (k, blk) in blks18.iter_mut().enumerate() {
                let idx = first + (pos + k) as u32;
                blk[1] = adrs_base[1] | (idx >> 16);
                blk[2] = adrs_base[2] | ((idx & 0xffff) << 16);
                blk[3..8].copy_from_slice(&children[2 * (pos + k)]);
                blk[8..13].copy_from_slice(&children[2 * (pos + k) + 1]);
            }
            arm18::compress_18x_fine_asm(midstate, &blks18, &mut states18);
            for (k, st) in states18.iter().enumerate() {
                parents[pos + k] = [st[0], st[1], st[2], st[3], st[4]];
            }
            pos += 18;
        }
    }
    if pos + 13 <= parents.len() {
        let mut blks = [[0u32; 16]; 13];
        for blk in &mut blks {
            blk[0] = adrs_base[0];
            blk[13] = 0x8000_0000;
            blk[15] = TWO_NODE_BITS;
        }
        let mut states = [[0u32; 8]; 13];
        for (k, blk) in blks.iter_mut().enumerate() {
            let idx = first + (pos + k) as u32;
            blk[1] = adrs_base[1] | (idx >> 16);
            blk[2] = adrs_base[2] | ((idx & 0xffff) << 16);
            blk[3..8].copy_from_slice(&children[2 * (pos + k)]);
            blk[8..13].copy_from_slice(&children[2 * (pos + k) + 1]);
        }
        compress_13x_fine_asm(midstate, &blks, &mut states);
        for (k, st) in states.iter().enumerate() {
            parents[pos + k] = [st[0], st[1], st[2], st[3], st[4]];
        }
        pos += 13;
    }
    pos
}

/// Walks the `>= 18` longest chains in `queue[..*qlen]` using fused 18-lane
/// assembly (`arm18::wots_chains_18x_asm`), then drops to 13-lane while
/// `*qlen >= 13`. Returns the total SHA-256 blocks executed.
#[target_feature(enable = "sha2")]
pub(super) fn walk_chains_lpt13(
    midstate: &State,
    adrs_all: &[[u32; 3]],
    values: &mut [[u32; 5]],
    queue: &mut [(usize, u8, u8)],
    qlen: &mut usize,
) -> u64 {
    assert!(*qlen <= queue.len());
    let mut total_blocks = 0u64;

    if *qlen >= 18 {
        let mut active: [(usize, u8, u8); 18] = std::array::from_fn(|i| queue[i]);
        let mut next_q = 18usize;
        let mut hdrs = [[0u32; 8]; 18];
        for k in 0..18 {
            let idx = active[k].0;
            hdrs[k][0] = adrs_all[idx][0];
            hdrs[k][1] = adrs_all[idx][1];
            hdrs[k][2] = adrs_all[idx][2] | u32::from(active[k].1);
            hdrs[k][3..8].copy_from_slice(&values[idx]);
        }
        loop {
            let steps = active.iter().map(|slot| slot.2).min().unwrap();
            let starts: [u32; 18] = std::array::from_fn(|k| u32::from(active[k].1));
            super::assert_chain_range(&starts, u32::from(steps));
            arm18::wots_chains_18x_asm(midstate, &mut hdrs, u32::from(steps));
            total_blocks += 18 * u64::from(steps);
            let mut live = 0usize;
            for k in 0..18 {
                active[k].1 += steps;
                active[k].2 -= steps;
                if active[k].2 == 0 {
                    values[active[k].0].copy_from_slice(&hdrs[k][3..8]);
                    if next_q < *qlen {
                        active[k] = queue[next_q];
                        next_q += 1;
                        let idx = active[k].0;
                        hdrs[k][0] = adrs_all[idx][0];
                        hdrs[k][1] = adrs_all[idx][1];
                        hdrs[k][2] = adrs_all[idx][2] | u32::from(active[k].1);
                        hdrs[k][3..8].copy_from_slice(&values[idx]);
                        live += 1;
                    }
                } else {
                    live += 1;
                }
            }
            if live < 18 {
                let mut rem_q = 0usize;
                for k in 0..18 {
                    if active[k].2 > 0 {
                        values[active[k].0].copy_from_slice(&hdrs[k][3..8]);
                        queue[rem_q] = active[k];
                        rem_q += 1;
                    }
                }
                *qlen = rem_q;
                queue[..rem_q].sort_unstable_by_key(|item| std::cmp::Reverse(item.2));
                break;
            }
        }
    }

    if *qlen < 13 {
        return total_blocks;
    }
    let mut active: [(usize, u8, u8); 13] = std::array::from_fn(|i| queue[i]);
    let mut next_q = 13usize;
    let mut blks = [[0u32; 16]; 13];
    let mut states = [[0u32; 8]; 13];
    for k in 0..13 {
        let idx = active[k].0;
        blks[k][0] = adrs_all[idx][0];
        blks[k][1] = adrs_all[idx][1];
        blks[k][8] = 0x8000_0000;
        blks[k][15] = CHAIN_BITS;
        states[k][..5].copy_from_slice(&values[idx]);
    }
    loop {
        let steps = active.iter().map(|slot| slot.2).min().unwrap();
        let starts: [u32; 13] = std::array::from_fn(|k| u32::from(active[k].1));
        super::assert_chain_range(&starts, u32::from(steps));
        for off in 0..u32::from(steps) {
            for k in 0..13 {
                blks[k][2] = adrs_all[active[k].0][2] | (starts[k] + off);
                blks[k][3..8].copy_from_slice(&states[k][..5]);
            }
            compress_13x_fine_asm(midstate, &blks, &mut states);
        }
        total_blocks += 13 * u64::from(steps);
        let mut live = 0usize;
        for k in 0..13 {
            active[k].1 += steps;
            active[k].2 -= steps;
            if active[k].2 == 0 {
                values[active[k].0].copy_from_slice(&states[k][..5]);
                if next_q < *qlen {
                    active[k] = queue[next_q];
                    next_q += 1;
                    let idx = active[k].0;
                    blks[k][0] = adrs_all[idx][0];
                    blks[k][1] = adrs_all[idx][1];
                    states[k][..5].copy_from_slice(&values[idx]);
                    live += 1;
                }
            } else {
                live += 1;
            }
        }
        if live < 13 {
            let mut rem_q = 0usize;
            for k in 0..13 {
                if active[k].2 > 0 {
                    values[active[k].0].copy_from_slice(&states[k][..5]);
                    queue[rem_q] = active[k];
                    rem_q += 1;
                }
            }
            *qlen = rem_q;
            queue[..rem_q].sort_unstable_by_key(|item| std::cmp::Reverse(item.2));
            break;
        }
    }
    total_blocks
}

/// Advances 13 independent WOTS+C chains by `steps` steps using the 13-lane
/// super-interleaved ARMv8 SHA2 + Scalar kernel (`compress_13x_fine_asm`).
#[cfg(test)]
#[target_feature(enable = "sha2")]
pub(super) fn chains_at_13(
    midstate: &State,
    adrs: &[[u32; 3]; 13],
    values: &mut [[u32; 5]; 13],
    first_steps: &[u32; 13],
    steps: u32,
) {
    super::assert_chain_range(first_steps, steps);
    if steps == 0 {
        return;
    }
    let mut blks = [[0u32; 16]; 13];
    for k in 0..13 {
        blks[k][0] = adrs[k][0];
        blks[k][1] = adrs[k][1];
        blks[k][8] = 0x8000_0000;
        blks[k][15] = CHAIN_BITS;
    }
    let mut states = [[0u32; 8]; 13];
    for (st, val) in states.iter_mut().zip(values.iter()) {
        st[..5].copy_from_slice(val);
    }
    for off in 0..steps {
        for k in 0..13 {
            blks[k][2] = adrs[k][2] | (first_steps[k] + off);
            blks[k][3..8].copy_from_slice(&states[k][..5]);
        }
        compress_13x_fine_asm(midstate, &blks, &mut states);
    }
    for (val, st) in values.iter_mut().zip(states.iter()) {
        val.copy_from_slice(&st[..5]);
    }
}

/// 13-lane super-interleaved SHA-256 compression (`3 x 4x ARMv8 SHA2 + 1 x Scalar GPR`)
/// sharing one chaining `midstate` across all 13 blocks.
#[inline(never)]
#[target_feature(enable = "sha2")]
pub(super) fn compress_13x_fine_asm(midstate: &State, blks: &[Block; 13], out: &mut [State; 13]) {
    let mut sw = blks[12];
    unsafe {
        asm!(
            "ldp q24, q25, [{mid}, #0]",
            "ldp w0, w1, [{mid}, #0]",  "ldp w2, w3, [{mid}, #8]",
            "ldp w4, w5, [{mid}, #16]", "ldp w6, w7, [{mid}, #24]",
            // Batch 0 (lanes 0..3) + scalar rounds 0..15
            "mov v0.16b, v24.16b", "mov v1.16b, v25.16b",
            "mov v2.16b, v24.16b", "mov v3.16b, v25.16b",
            "mov v4.16b, v24.16b", "mov v5.16b, v25.16b",
            "mov v6.16b, v24.16b", "mov v7.16b, v25.16b",
            "ldp q8,  q9,  [{blk}, #0]",   "ldp q10, q11, [{blk}, #32]",
            "ldp q12, q13, [{blk}, #64]",  "ldp q14, q15, [{blk}, #96]",
            "ldp q16, q17, [{blk}, #128]", "ldp q18, q19, [{blk}, #160]",
            "ldp q20, q21, [{blk}, #192]", "ldp q22, q23, [{blk}, #224]",
            asm_sha256_4x_grp_su!(0,   8,9,10,11, 12,13,14,15, 16,17,18,19, 20,21,22,23), asm_sha256_sr!(0,  0,1,2,3,4,5,6,7, 0),
            asm_sha256_4x_grp_su!(16,  9,10,11,8, 13,14,15,12, 17,18,19,16, 21,22,23,20), asm_sha256_sr!(4,  7,0,1,2,3,4,5,6, 4),
            asm_sha256_4x_grp_su!(32,  10,11,8,9, 14,15,12,13, 18,19,16,17, 22,23,20,21), asm_sha256_sr!(8,  6,7,0,1,2,3,4,5, 8),
            asm_sha256_4x_grp_su!(48,  11,8,9,10, 15,12,13,14, 19,16,17,18, 23,20,21,22), asm_sha256_sr!(12, 5,6,7,0,1,2,3,4, 12),
            asm_sha256_4x_grp_su!(64,  8,9,10,11, 12,13,14,15, 16,17,18,19, 20,21,22,23), asm_sha256_sr!(16, 4,5,6,7,0,1,2,3, 16),
            asm_sha256_4x_grp_su!(80,  9,10,11,8, 13,14,15,12, 17,18,19,16, 21,22,23,20), asm_sha256_sr!(20, 3,4,5,6,7,0,1,2, 20),
            asm_sha256_4x_grp_su!(96,  10,11,8,9, 14,15,12,13, 18,19,16,17, 22,23,20,21), asm_sha256_sr!(24, 2,3,4,5,6,7,0,1, 24),
            asm_sha256_4x_grp_su!(112, 11,8,9,10, 15,12,13,14, 19,16,17,18, 23,20,21,22), asm_sha256_sr!(28, 1,2,3,4,5,6,7,0, 28),
            asm_sha256_4x_grp_su!(128, 8,9,10,11, 12,13,14,15, 16,17,18,19, 20,21,22,23), asm_sha256_sr!(32, 0,1,2,3,4,5,6,7, 32),
            asm_sha256_4x_grp_su!(144, 9,10,11,8, 13,14,15,12, 17,18,19,16, 21,22,23,20), asm_sha256_sr!(36, 7,0,1,2,3,4,5,6, 36),
            asm_sha256_4x_grp_su!(160, 10,11,8,9, 14,15,12,13, 18,19,16,17, 22,23,20,21), asm_sha256_sr!(40, 6,7,0,1,2,3,4,5, 40),
            asm_sha256_4x_grp_su!(176, 11,8,9,10, 15,12,13,14, 19,16,17,18, 23,20,21,22), asm_sha256_sr!(44, 5,6,7,0,1,2,3,4, 44),
            asm_sha256_4x_grp_nosu!(192, 8, 12, 16, 20), asm_sha256_sr!(48, 4,5,6,7,0,1,2,3, 48),
            asm_sha256_4x_grp_nosu!(208, 9, 13, 17, 21), asm_sha256_sr!(52, 3,4,5,6,7,0,1,2, 52),
            asm_sha256_4x_grp_nosu!(224, 10, 14, 18, 22), asm_sha256_sr!(56, 2,3,4,5,6,7,0,1, 56),
            asm_sha256_4x_grp_nosu!(240, 11, 15, 19, 23), asm_sha256_sr!(60, 1,2,3,4,5,6,7,0, 60),
            "add v0.4s, v0.4s, v24.4s", "add v1.4s, v1.4s, v25.4s",
            "add v2.4s, v2.4s, v24.4s", "add v3.4s, v3.4s, v25.4s",
            "add v4.4s, v4.4s, v24.4s", "add v5.4s, v5.4s, v25.4s",
            "add v6.4s, v6.4s, v24.4s", "add v7.4s, v7.4s, v25.4s",
            "stp q0, q1, [{out}, #0]",  "stp q2, q3, [{out}, #32]",
            "stp q4, q5, [{out}, #64]", "stp q6, q7, [{out}, #96]",
            // Batch 1 (lanes 4..7) + scalar rounds 16..39
            "mov v0.16b, v24.16b", "mov v1.16b, v25.16b",
            "mov v2.16b, v24.16b", "mov v3.16b, v25.16b",
            "mov v4.16b, v24.16b", "mov v5.16b, v25.16b",
            "mov v6.16b, v24.16b", "mov v7.16b, v25.16b",
            "ldp q8,  q9,  [{blk}, #256]", "ldp q10, q11, [{blk}, #288]",
            "ldp q12, q13, [{blk}, #320]", "ldp q14, q15, [{blk}, #352]",
            "ldp q16, q17, [{blk}, #384]", "ldp q18, q19, [{blk}, #416]",
            "ldp q20, q21, [{blk}, #448]", "ldp q22, q23, [{blk}, #480]",
            asm_sha256_4x_grp_su!(0,   8,9,10,11, 12,13,14,15, 16,17,18,19, 20,21,22,23), asm_sha256_ss!(0,4,56,36), asm_sha256_sr!(64, 0,1,2,3,4,5,6,7, 0), asm_sha256_ss!(4,8,60,40), asm_sha256_sr!(68, 7,0,1,2,3,4,5,6, 4),
            asm_sha256_4x_grp_su!(16,  9,10,11,8, 13,14,15,12, 17,18,19,16, 21,22,23,20), asm_sha256_ss!(8,12,0,44), asm_sha256_sr!(72, 6,7,0,1,2,3,4,5, 8),
            asm_sha256_4x_grp_su!(32,  10,11,8,9, 14,15,12,13, 18,19,16,17, 22,23,20,21), asm_sha256_ss!(12,16,4,48), asm_sha256_sr!(76, 5,6,7,0,1,2,3,4, 12), asm_sha256_ss!(16,20,8,52), asm_sha256_sr!(80, 4,5,6,7,0,1,2,3, 16),
            asm_sha256_4x_grp_su!(48,  11,8,9,10, 15,12,13,14, 19,16,17,18, 23,20,21,22), asm_sha256_ss!(20,24,12,56), asm_sha256_sr!(84, 3,4,5,6,7,0,1,2, 20),
            asm_sha256_4x_grp_su!(64,  8,9,10,11, 12,13,14,15, 16,17,18,19, 20,21,22,23), asm_sha256_ss!(24,28,16,60), asm_sha256_sr!(88, 2,3,4,5,6,7,0,1, 24), asm_sha256_ss!(28,32,20,0), asm_sha256_sr!(92, 1,2,3,4,5,6,7,0, 28),
            asm_sha256_4x_grp_su!(80,  9,10,11,8, 13,14,15,12, 17,18,19,16, 21,22,23,20), asm_sha256_ss!(32,36,24,4), asm_sha256_sr!(96, 0,1,2,3,4,5,6,7, 32),
            asm_sha256_4x_grp_su!(96,  10,11,8,9, 14,15,12,13, 18,19,16,17, 22,23,20,21), asm_sha256_ss!(36,40,28,8), asm_sha256_sr!(100, 7,0,1,2,3,4,5,6, 36), asm_sha256_ss!(40,44,32,12), asm_sha256_sr!(104, 6,7,0,1,2,3,4,5, 40),
            asm_sha256_4x_grp_su!(112, 11,8,9,10, 15,12,13,14, 19,16,17,18, 23,20,21,22), asm_sha256_ss!(44,48,36,16), asm_sha256_sr!(108, 5,6,7,0,1,2,3,4, 44),
            asm_sha256_4x_grp_su!(128, 8,9,10,11, 12,13,14,15, 16,17,18,19, 20,21,22,23), asm_sha256_ss!(48,52,40,20), asm_sha256_sr!(112, 4,5,6,7,0,1,2,3, 48), asm_sha256_ss!(52,56,44,24), asm_sha256_sr!(116, 3,4,5,6,7,0,1,2, 52),
            asm_sha256_4x_grp_su!(144, 9,10,11,8, 13,14,15,12, 17,18,19,16, 21,22,23,20), asm_sha256_ss!(56,60,48,28), asm_sha256_sr!(120, 2,3,4,5,6,7,0,1, 56),
            asm_sha256_4x_grp_su!(160, 10,11,8,9, 14,15,12,13, 18,19,16,17, 22,23,20,21), asm_sha256_ss!(60,0,52,32), asm_sha256_sr!(124, 1,2,3,4,5,6,7,0, 60), asm_sha256_ss!(0,4,56,36), asm_sha256_sr!(128, 0,1,2,3,4,5,6,7, 0),
            asm_sha256_4x_grp_su!(176, 11,8,9,10, 15,12,13,14, 19,16,17,18, 23,20,21,22), asm_sha256_ss!(4,8,60,40), asm_sha256_sr!(132, 7,0,1,2,3,4,5,6, 4),
            asm_sha256_4x_grp_nosu!(192, 8, 12, 16, 20), asm_sha256_ss!(8,12,0,44), asm_sha256_sr!(136, 6,7,0,1,2,3,4,5, 8), asm_sha256_ss!(12,16,4,48), asm_sha256_sr!(140, 5,6,7,0,1,2,3,4, 12),
            asm_sha256_4x_grp_nosu!(208, 9, 13, 17, 21), asm_sha256_ss!(16,20,8,52), asm_sha256_sr!(144, 4,5,6,7,0,1,2,3, 16),
            asm_sha256_4x_grp_nosu!(224, 10, 14, 18, 22), asm_sha256_ss!(20,24,12,56), asm_sha256_sr!(148, 3,4,5,6,7,0,1,2, 20), asm_sha256_ss!(24,28,16,60), asm_sha256_sr!(152, 2,3,4,5,6,7,0,1, 24),
            asm_sha256_4x_grp_nosu!(240, 11, 15, 19, 23), asm_sha256_ss!(28,32,20,0), asm_sha256_sr!(156, 1,2,3,4,5,6,7,0, 28),
            "add v0.4s, v0.4s, v24.4s", "add v1.4s, v1.4s, v25.4s",
            "add v2.4s, v2.4s, v24.4s", "add v3.4s, v3.4s, v25.4s",
            "add v4.4s, v4.4s, v24.4s", "add v5.4s, v5.4s, v25.4s",
            "add v6.4s, v6.4s, v24.4s", "add v7.4s, v7.4s, v25.4s",
            "stp q0, q1, [{out}, #128]", "stp q2, q3, [{out}, #160]",
            "stp q4, q5, [{out}, #192]", "stp q6, q7, [{out}, #224]",
            // Batch 2 (lanes 8..11) + scalar rounds 40..63
            "mov v0.16b, v24.16b", "mov v1.16b, v25.16b",
            "mov v2.16b, v24.16b", "mov v3.16b, v25.16b",
            "mov v4.16b, v24.16b", "mov v5.16b, v25.16b",
            "mov v6.16b, v24.16b", "mov v7.16b, v25.16b",
            "ldp q8,  q9,  [{blk}, #512]", "ldp q10, q11, [{blk}, #544]",
            "ldp q12, q13, [{blk}, #576]", "ldp q14, q15, [{blk}, #608]",
            "ldp q16, q17, [{blk}, #640]", "ldp q18, q19, [{blk}, #672]",
            "ldp q20, q21, [{blk}, #704]", "ldp q22, q23, [{blk}, #736]",
            asm_sha256_4x_grp_su!(0,   8,9,10,11, 12,13,14,15, 16,17,18,19, 20,21,22,23), asm_sha256_ss!(32,36,24,4), asm_sha256_sr!(160, 0,1,2,3,4,5,6,7, 32), asm_sha256_ss!(36,40,28,8), asm_sha256_sr!(164, 7,0,1,2,3,4,5,6, 36),
            asm_sha256_4x_grp_su!(16,  9,10,11,8, 13,14,15,12, 17,18,19,16, 21,22,23,20), asm_sha256_ss!(40,44,32,12), asm_sha256_sr!(168, 6,7,0,1,2,3,4,5, 40),
            asm_sha256_4x_grp_su!(32,  10,11,8,9, 14,15,12,13, 18,19,16,17, 22,23,20,21), asm_sha256_ss!(44,48,36,16), asm_sha256_sr!(172, 5,6,7,0,1,2,3,4, 44), asm_sha256_ss!(48,52,40,20), asm_sha256_sr!(176, 4,5,6,7,0,1,2,3, 48),
            asm_sha256_4x_grp_su!(48,  11,8,9,10, 15,12,13,14, 19,16,17,18, 23,20,21,22), asm_sha256_ss!(52,56,44,24), asm_sha256_sr!(180, 3,4,5,6,7,0,1,2, 52),
            asm_sha256_4x_grp_su!(64,  8,9,10,11, 12,13,14,15, 16,17,18,19, 20,21,22,23), asm_sha256_ss!(56,60,48,28), asm_sha256_sr!(184, 2,3,4,5,6,7,0,1, 56), asm_sha256_ss!(60,0,52,32), asm_sha256_sr!(188, 1,2,3,4,5,6,7,0, 60),
            asm_sha256_4x_grp_su!(80,  9,10,11,8, 13,14,15,12, 17,18,19,16, 21,22,23,20), asm_sha256_ss!(0,4,56,36), asm_sha256_sr!(192, 0,1,2,3,4,5,6,7, 0),
            asm_sha256_4x_grp_su!(96,  10,11,8,9, 14,15,12,13, 18,19,16,17, 22,23,20,21), asm_sha256_ss!(4,8,60,40), asm_sha256_sr!(196, 7,0,1,2,3,4,5,6, 4), asm_sha256_ss!(8,12,0,44), asm_sha256_sr!(200, 6,7,0,1,2,3,4,5, 8),
            asm_sha256_4x_grp_su!(112, 11,8,9,10, 15,12,13,14, 19,16,17,18, 23,20,21,22), asm_sha256_ss!(12,16,4,48), asm_sha256_sr!(204, 5,6,7,0,1,2,3,4, 12),
            asm_sha256_4x_grp_su!(128, 8,9,10,11, 12,13,14,15, 16,17,18,19, 20,21,22,23), asm_sha256_ss!(16,20,8,52), asm_sha256_sr!(208, 4,5,6,7,0,1,2,3, 16), asm_sha256_ss!(20,24,12,56), asm_sha256_sr!(212, 3,4,5,6,7,0,1,2, 20),
            asm_sha256_4x_grp_su!(144, 9,10,11,8, 13,14,15,12, 17,18,19,16, 21,22,23,20), asm_sha256_ss!(24,28,16,60), asm_sha256_sr!(216, 2,3,4,5,6,7,0,1, 24),
            asm_sha256_4x_grp_su!(160, 10,11,8,9, 14,15,12,13, 18,19,16,17, 22,23,20,21), asm_sha256_ss!(28,32,20,0), asm_sha256_sr!(220, 1,2,3,4,5,6,7,0, 28), asm_sha256_ss!(32,36,24,4), asm_sha256_sr!(224, 0,1,2,3,4,5,6,7, 32),
            asm_sha256_4x_grp_su!(176, 11,8,9,10, 15,12,13,14, 19,16,17,18, 23,20,21,22), asm_sha256_ss!(36,40,28,8), asm_sha256_sr!(228, 7,0,1,2,3,4,5,6, 36),
            asm_sha256_4x_grp_nosu!(192, 8, 12, 16, 20), asm_sha256_ss!(40,44,32,12), asm_sha256_sr!(232, 6,7,0,1,2,3,4,5, 40), asm_sha256_ss!(44,48,36,16), asm_sha256_sr!(236, 5,6,7,0,1,2,3,4, 44),
            asm_sha256_4x_grp_nosu!(208, 9, 13, 17, 21), asm_sha256_ss!(48,52,40,20), asm_sha256_sr!(240, 4,5,6,7,0,1,2,3, 48),
            asm_sha256_4x_grp_nosu!(224, 10, 14, 18, 22), asm_sha256_ss!(52,56,44,24), asm_sha256_sr!(244, 3,4,5,6,7,0,1,2, 52), asm_sha256_ss!(56,60,48,28), asm_sha256_sr!(248, 2,3,4,5,6,7,0,1, 56),
            asm_sha256_4x_grp_nosu!(240, 11, 15, 19, 23), asm_sha256_ss!(60,0,52,32), asm_sha256_sr!(252, 1,2,3,4,5,6,7,0, 60),
            "add v0.4s, v0.4s, v24.4s", "add v1.4s, v1.4s, v25.4s",
            "add v2.4s, v2.4s, v24.4s", "add v3.4s, v3.4s, v25.4s",
            "add v4.4s, v4.4s, v24.4s", "add v5.4s, v5.4s, v25.4s",
            "add v6.4s, v6.4s, v24.4s", "add v7.4s, v7.4s, v25.4s",
            "stp q0, q1, [{out}, #256]", "stp q2, q3, [{out}, #288]",
            "stp q4, q5, [{out}, #320]", "stp q6, q7, [{out}, #352]",
            "ldp w10, w11, [{mid}, #0]",  "ldp w12, w13, [{mid}, #8]",
            "add w0, w0, w10", "add w1, w1, w11", "add w2, w2, w12", "add w3, w3, w13",
            "ldp w10, w11, [{mid}, #16]", "ldp w12, w13, [{mid}, #24]",
            "add w4, w4, w10", "add w5, w5, w11", "add w6, w6, w12", "add w7, w7, w13",
            "add x10, {out}, #384",
            "stp w0, w1, [x10, #0]", "stp w2, w3, [x10, #8]",
            "stp w4, w5, [x10, #16]", "stp w6, w7, [x10, #24]",
            mid = in(reg) midstate.as_ptr(),
            blk = in(reg) blks.as_ptr(),
            out = in(reg) out.as_mut_ptr(),
            sw = in(reg) sw.as_mut_ptr(),
            kptr = in(reg) K.as_ptr(),
            out("x0") _, out("x1") _, out("x2") _, out("x3") _,
            out("x4") _, out("x5") _, out("x6") _, out("x7") _,
            out("x10") _, out("x11") _, out("x12") _, out("x13") _,
            out("x14") _, out("x15") _,
            out("v0") _, out("v1") _, out("v2") _, out("v3") _,
            out("v4") _, out("v5") _, out("v6") _, out("v7") _,
            out("v8") _, out("v9") _, out("v10") _, out("v11") _,
            out("v12") _, out("v13") _, out("v14") _, out("v15") _,
            out("v16") _, out("v17") _, out("v18") _, out("v19") _,
            out("v20") _, out("v21") _, out("v22") _, out("v23") _,
            out("v24") _, out("v25") _, out("v26") _, out("v27") _,
            out("v28") _, out("v29") _, out("v30") _, out("v31") _,
            options(nostack),
        );
    }
}
