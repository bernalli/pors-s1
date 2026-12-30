// SPDX-License-Identifier: MIT
//! 18-lane super-interleaved ARMv8 SHA-256 kernels (`4 x 4x NEON SHA2 + 2 x Scalar GPR`).
//!
//! On Apple Firestorm (8-wide decode, 6 integer ALUs, 2-cycle NEON SHA2 pipes),
//! pairing four 4-lane NEON SHA2 batches with two round-interleaved scalar GPR
//! lanes matches the ~320 ns latency of 4x4 NEON batches with 2x scalar blocks
//! and eliminates all per-step Rust-to-asm roundtrips for WOTS chains and both
//! `ctrF` / `ctrW` grinding scanners.

#![allow(unsafe_code)]

use std::arch::aarch64::*;
use std::arch::asm;

use super::{Block, CHAIN_BITS, K, Prefix8, State};

type Vector = uint32x4_t;

#[inline]
#[target_feature(enable = "neon")]
fn load4(words: &[u32; 4]) -> Vector {
    // SAFETY: The unaligned load reads exactly the four words of the array.
    unsafe { vld1q_u32(words.as_ptr()) }
}

/// 4-lane NEON SHA-256 4-round group + message schedule update, reading `K` from `x8`.
macro_rules! asm18_4x_grp_su {
    ($off:literal, $a0:literal, $b0:literal, $c0:literal, $d0:literal,
                   $a1:literal, $b1:literal, $c1:literal, $d1:literal,
                   $a2:literal, $b2:literal, $c2:literal, $d2:literal,
                   $a3:literal, $b3:literal, $c3:literal, $d3:literal) => {
        concat!(
            "ldr q26, [x8, #",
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

/// 4-lane NEON SHA-256 4-round group without schedule update, reading `K` from `x8`.
macro_rules! asm18_4x_grp_nosu {
    ($off:literal, $a0:literal, $a1:literal, $a2:literal, $a3:literal) => {
        concat!(
            "ldr q26, [x8, #",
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

/// Paired scalar SHA-256 round for Lane A (`w0..w7`, `sw` at `[x26, #0..64]`) and
/// Lane B (`w16,w17,w20..w25`, `sw` at `[x26, #64..128]`), sharing one `K[r]` load.
macro_rules! asm18_sr_ab {
    ($r:literal,
     $a1:literal, $b1:literal, $c1:literal, $d1:literal, $e1:literal, $f1:literal, $g1:literal, $h1:literal,
     $a2:literal, $b2:literal, $c2:literal, $d2:literal, $e2:literal, $f2:literal, $g2:literal, $h2:literal,
     $wia:literal, $wib:literal) => {
        concat!(
            "ldr w15, [x8, #",
            $r,
            "]\n",
            "ldr w10, [x26, #",
            $wia,
            "]\n",
            "ldr w9,  [x26, #",
            $wib,
            "]\n",
            "add w10, w10, w15\n",
            "add w9,  w9,  w15\n",
            "add w10, w10, w",
            $h1,
            "\n",
            "add w9,  w9,  w",
            $h2,
            "\n",
            "ror w11, w",
            $e1,
            ", #6\n",
            "ror w14, w",
            $e2,
            ", #6\n",
            "eor w11, w11, w",
            $e1,
            ", ror #11\n",
            "eor w14, w14, w",
            $e2,
            ", ror #11\n",
            "eor w11, w11, w",
            $e1,
            ", ror #25\n",
            "eor w14, w14, w",
            $e2,
            ", ror #25\n",
            "add w10, w10, w11\n",
            "add w9,  w9,  w14\n",
            "eor w11, w",
            $f1,
            ", w",
            $g1,
            "\n",
            "eor w14, w",
            $f2,
            ", w",
            $g2,
            "\n",
            "and w11, w11, w",
            $e1,
            "\n",
            "and w14, w14, w",
            $e2,
            "\n",
            "eor w11, w11, w",
            $g1,
            "\n",
            "eor w14, w14, w",
            $g2,
            "\n",
            "add w10, w10, w11\n",
            "add w9,  w9,  w14\n",
            "add w",
            $d1,
            ", w",
            $d1,
            ", w10\n",
            "add w",
            $d2,
            ", w",
            $d2,
            ", w9\n",
            "ror w11, w",
            $a1,
            ", #2\n",
            "ror w14, w",
            $a2,
            ", #2\n",
            "eor w11, w11, w",
            $a1,
            ", ror #13\n",
            "eor w14, w14, w",
            $a2,
            ", ror #13\n",
            "eor w11, w11, w",
            $a1,
            ", ror #22\n",
            "eor w14, w14, w",
            $a2,
            ", ror #22\n",
            "and w12, w",
            $a1,
            ", w",
            $b1,
            "\n",
            "orr w13, w",
            $a1,
            ", w",
            $b1,
            "\n",
            "and w13, w13, w",
            $c1,
            "\n",
            "orr w12, w12, w13\n",
            "add w11, w11, w12\n",
            "add w",
            $h1,
            ", w10, w11\n",
            "and w12, w",
            $a2,
            ", w",
            $b2,
            "\n",
            "orr w13, w",
            $a2,
            ", w",
            $b2,
            "\n",
            "and w13, w13, w",
            $c2,
            "\n",
            "orr w12, w12, w13\n",
            "add w14, w14, w12\n",
            "add w",
            $h2,
            ", w9, w14\n",
        )
    };
}

/// Paired scalar message-schedule update for Lane A (`[x26, #0..64]`) and Lane B (`[x26, #64..128]`).
macro_rules! asm18_ss_ab {
    ($ia:literal, $im15a:literal, $im2a:literal, $im7a:literal,
     $ib:literal, $im15b:literal, $im2b:literal, $im7b:literal) => {
        concat!(
            "ldr w10, [x26, #",
            $ia,
            "]\n",
            "ldr w11, [x26, #",
            $im15a,
            "]\n",
            "ldr w12, [x26, #",
            $im2a,
            "]\n",
            "ldr w13, [x26, #",
            $im7a,
            "]\n",
            "ror w14, w11, #7\n",
            "eor w14, w14, w11, ror #18\n",
            "eor w14, w14, w11, lsr #3\n",
            "ror w15, w12, #17\n",
            "eor w15, w15, w12, ror #19\n",
            "eor w15, w15, w12, lsr #10\n",
            "add w10, w10, w13\n",
            "add w10, w10, w14\n",
            "add w10, w10, w15\n",
            "str w10, [x26, #",
            $ia,
            "]\n",
            "ldr w10, [x26, #",
            $ib,
            "]\n",
            "ldr w11, [x26, #",
            $im15b,
            "]\n",
            "ldr w12, [x26, #",
            $im2b,
            "]\n",
            "ldr w13, [x26, #",
            $im7b,
            "]\n",
            "ror w14, w11, #7\n",
            "eor w14, w14, w11, ror #18\n",
            "eor w14, w14, w11, lsr #3\n",
            "ror w15, w12, #17\n",
            "eor w15, w15, w12, ror #19\n",
            "eor w15, w15, w12, lsr #10\n",
            "add w10, w10, w13\n",
            "add w10, w10, w14\n",
            "add w10, w10, w15\n",
            "str w10, [x26, #",
            $ib,
            "]\n",
        )
    };
}

/// Dispatch helper: round index `r` (0..63) maps to rotated state register indices for Lane A & B.
macro_rules! asm18_sr_rot {
    (0, $r:literal, $wa:literal, $wb:literal) => {
        asm18_sr_ab!(
            $r, 0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 20, 21, 22, 23, 24, 25, $wa, $wb
        )
    };
    (1, $r:literal, $wa:literal, $wb:literal) => {
        asm18_sr_ab!(
            $r, 7, 0, 1, 2, 3, 4, 5, 6, 25, 16, 17, 20, 21, 22, 23, 24, $wa, $wb
        )
    };
    (2, $r:literal, $wa:literal, $wb:literal) => {
        asm18_sr_ab!(
            $r, 6, 7, 0, 1, 2, 3, 4, 5, 24, 25, 16, 17, 20, 21, 22, 23, $wa, $wb
        )
    };
    (3, $r:literal, $wa:literal, $wb:literal) => {
        asm18_sr_ab!(
            $r, 5, 6, 7, 0, 1, 2, 3, 4, 23, 24, 25, 16, 17, 20, 21, 22, $wa, $wb
        )
    };
    (4, $r:literal, $wa:literal, $wb:literal) => {
        asm18_sr_ab!(
            $r, 4, 5, 6, 7, 0, 1, 2, 3, 22, 23, 24, 25, 16, 17, 20, 21, $wa, $wb
        )
    };
    (5, $r:literal, $wa:literal, $wb:literal) => {
        asm18_sr_ab!(
            $r, 3, 4, 5, 6, 7, 0, 1, 2, 21, 22, 23, 24, 25, 16, 17, 20, $wa, $wb
        )
    };
    (6, $r:literal, $wa:literal, $wb:literal) => {
        asm18_sr_ab!(
            $r, 2, 3, 4, 5, 6, 7, 0, 1, 20, 21, 22, 23, 24, 25, 16, 17, $wa, $wb
        )
    };
    (7, $r:literal, $wa:literal, $wb:literal) => {
        asm18_sr_ab!(
            $r, 1, 2, 3, 4, 5, 6, 7, 0, 17, 20, 21, 22, 23, 24, 25, 16, $wa, $wb
        )
    };
}

/// 16 full NEON groups paired 1:1 with scalar A+B rounds `0..15` (no schedule update).
macro_rules! asm18_batch_r0_15 {
    () => {
        concat!(
            asm18_4x_grp_su!(
                0, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_sr_rot!(0, 0, 0, 64),
            asm18_4x_grp_su!(
                16, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_sr_rot!(1, 4, 4, 68),
            asm18_4x_grp_su!(
                32, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_sr_rot!(2, 8, 8, 72),
            asm18_4x_grp_su!(
                48, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_sr_rot!(3, 12, 12, 76),
            asm18_4x_grp_su!(
                64, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_sr_rot!(4, 16, 16, 80),
            asm18_4x_grp_su!(
                80, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_sr_rot!(5, 20, 20, 84),
            asm18_4x_grp_su!(
                96, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_sr_rot!(6, 24, 24, 88),
            asm18_4x_grp_su!(
                112, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_sr_rot!(7, 28, 28, 92),
            asm18_4x_grp_su!(
                128, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_sr_rot!(0, 32, 32, 96),
            asm18_4x_grp_su!(
                144, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_sr_rot!(1, 36, 36, 100),
            asm18_4x_grp_su!(
                160, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_sr_rot!(2, 40, 40, 104),
            asm18_4x_grp_su!(
                176, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_sr_rot!(3, 44, 44, 108),
            asm18_4x_grp_nosu!(192, 8, 12, 16, 20),
            asm18_sr_rot!(4, 48, 48, 112),
            asm18_4x_grp_nosu!(208, 9, 13, 17, 21),
            asm18_sr_rot!(5, 52, 52, 116),
            asm18_4x_grp_nosu!(224, 10, 14, 18, 22),
            asm18_sr_rot!(6, 56, 56, 120),
            asm18_4x_grp_nosu!(240, 11, 15, 19, 23),
            asm18_sr_rot!(7, 60, 60, 124),
        )
    };
}

/// 16 full NEON groups paired 1:1 with scalar A+B rounds `base..base+15` (with schedule update).
macro_rules! asm18_batch_r16 {
    ($k0:literal, $k1:literal, $k2:literal, $k3:literal,
     $k4:literal, $k5:literal, $k6:literal, $k7:literal,
     $k8:literal, $k9:literal, $k10:literal, $k11:literal,
     $k12:literal, $k13:literal, $k14:literal, $k15:literal) => {
        concat!(
            asm18_4x_grp_su!(
                0, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_ss_ab!(0, 4, 56, 36, 64, 68, 120, 100),
            asm18_sr_rot!(0, $k0, 0, 64),
            asm18_4x_grp_su!(
                16, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_ss_ab!(4, 8, 60, 40, 68, 72, 124, 104),
            asm18_sr_rot!(1, $k1, 4, 68),
            asm18_4x_grp_su!(
                32, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_ss_ab!(8, 12, 0, 44, 72, 76, 64, 108),
            asm18_sr_rot!(2, $k2, 8, 72),
            asm18_4x_grp_su!(
                48, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_ss_ab!(12, 16, 4, 48, 76, 80, 68, 112),
            asm18_sr_rot!(3, $k3, 12, 76),
            asm18_4x_grp_su!(
                64, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_ss_ab!(16, 20, 8, 52, 80, 84, 72, 116),
            asm18_sr_rot!(4, $k4, 16, 80),
            asm18_4x_grp_su!(
                80, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_ss_ab!(20, 24, 12, 56, 84, 88, 76, 120),
            asm18_sr_rot!(5, $k5, 20, 84),
            asm18_4x_grp_su!(
                96, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_ss_ab!(24, 28, 16, 60, 88, 92, 80, 124),
            asm18_sr_rot!(6, $k6, 24, 88),
            asm18_4x_grp_su!(
                112, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_ss_ab!(28, 32, 20, 0, 92, 96, 84, 64),
            asm18_sr_rot!(7, $k7, 28, 92),
            asm18_4x_grp_su!(
                128, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_ss_ab!(32, 36, 24, 4, 96, 100, 88, 68),
            asm18_sr_rot!(0, $k8, 32, 96),
            asm18_4x_grp_su!(
                144, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_ss_ab!(36, 40, 28, 8, 100, 104, 92, 72),
            asm18_sr_rot!(1, $k9, 36, 100),
            asm18_4x_grp_su!(
                160, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_ss_ab!(40, 44, 32, 12, 104, 108, 96, 76),
            asm18_sr_rot!(2, $k10, 40, 104),
            asm18_4x_grp_su!(
                176, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_ss_ab!(44, 48, 36, 16, 108, 112, 100, 80),
            asm18_sr_rot!(3, $k11, 44, 108),
            asm18_4x_grp_nosu!(192, 8, 12, 16, 20),
            asm18_ss_ab!(48, 52, 40, 20, 112, 116, 104, 84),
            asm18_sr_rot!(4, $k12, 48, 112),
            asm18_4x_grp_nosu!(208, 9, 13, 17, 21),
            asm18_ss_ab!(52, 56, 44, 24, 116, 120, 108, 88),
            asm18_sr_rot!(5, $k13, 52, 116),
            asm18_4x_grp_nosu!(224, 10, 14, 18, 22),
            asm18_ss_ab!(56, 60, 48, 28, 120, 124, 112, 92),
            asm18_sr_rot!(6, $k14, 56, 120),
            asm18_4x_grp_nosu!(240, 11, 15, 19, 23),
            asm18_ss_ab!(60, 0, 52, 32, 124, 64, 116, 96),
            asm18_sr_rot!(7, $k15, 60, 124),
        )
    };
}

/// 18-lane super-interleaved SHA-256 compression (`4 x 4x ARMv8 SHA2 + 2 x Scalar GPR`)
/// sharing one chaining `midstate` across all 18 blocks.
#[inline(never)]
#[target_feature(enable = "sha2")]
pub(super) fn compress_18x_fine_asm(midstate: &State, blks: &[Block; 18], out: &mut [State; 18]) {
    #[repr(C)]
    struct CompressArgs {
        mid: *const State,
        blk: *const Block,
        out: *mut State,
    }
    const _: () = {
        assert!(std::mem::offset_of!(CompressArgs, mid) == 0);
        assert!(std::mem::offset_of!(CompressArgs, blk) == 8);
        assert!(std::mem::offset_of!(CompressArgs, out) == 16);
    };

    let mut sw = [0u32; 32];
    sw[..16].copy_from_slice(&blks[16]);
    sw[16..].copy_from_slice(&blks[17]);
    let args = CompressArgs {
        mid: midstate,
        blk: blks.as_ptr(),
        out: out.as_mut_ptr(),
    };
    unsafe {
        asm!(
            "ldr x9,  [x27, #0]", // midstate
            "ldr x28, [x27, #8]", // blks
            "ldp q24, q25, [x9, #0]",
            "ldp w0,  w1,  [x9, #0]",  "ldp w2,  w3,  [x9, #8]",
            "ldp w4,  w5,  [x9, #16]", "ldp w6,  w7,  [x9, #24]",
            "mov w16, w0", "mov w17, w1", "mov w20, w2", "mov w21, w3",
            "mov w22, w4", "mov w23, w5", "mov w24, w6", "mov w25, w7",
            // Batch 0 (lanes 0..3) + scalar rounds 0..15
            "mov v0.16b, v24.16b", "mov v1.16b, v25.16b",
            "mov v2.16b, v24.16b", "mov v3.16b, v25.16b",
            "mov v4.16b, v24.16b", "mov v5.16b, v25.16b",
            "mov v6.16b, v24.16b", "mov v7.16b, v25.16b",
            "ldp q8,  q9,  [x28, #0]",   "ldp q10, q11, [x28, #32]",
            "ldp q12, q13, [x28, #64]",  "ldp q14, q15, [x28, #96]",
            "ldp q16, q17, [x28, #128]", "ldp q18, q19, [x28, #160]",
            "ldp q20, q21, [x28, #192]", "ldp q22, q23, [x28, #224]",
            asm18_batch_r0_15!(),
            "add v0.4s, v0.4s, v24.4s", "add v1.4s, v1.4s, v25.4s",
            "add v2.4s, v2.4s, v24.4s", "add v3.4s, v3.4s, v25.4s",
            "add v4.4s, v4.4s, v24.4s", "add v5.4s, v5.4s, v25.4s",
            "add v6.4s, v6.4s, v24.4s", "add v7.4s, v7.4s, v25.4s",
            "ldr x9, [x27, #16]",
            "stp q0, q1, [x9, #0]",  "stp q2, q3, [x9, #32]",
            "stp q4, q5, [x9, #64]", "stp q6, q7, [x9, #96]",
            // Batch 1 (lanes 4..7) + scalar rounds 16..31
            "mov v0.16b, v24.16b", "mov v1.16b, v25.16b",
            "mov v2.16b, v24.16b", "mov v3.16b, v25.16b",
            "mov v4.16b, v24.16b", "mov v5.16b, v25.16b",
            "mov v6.16b, v24.16b", "mov v7.16b, v25.16b",
            "ldp q8,  q9,  [x28, #256]", "ldp q10, q11, [x28, #288]",
            "ldp q12, q13, [x28, #320]", "ldp q14, q15, [x28, #352]",
            "ldp q16, q17, [x28, #384]", "ldp q18, q19, [x28, #416]",
            "ldp q20, q21, [x28, #448]", "ldp q22, q23, [x28, #480]",
            asm18_batch_r16!(64,68,72,76, 80,84,88,92, 96,100,104,108, 112,116,120,124),
            "add v0.4s, v0.4s, v24.4s", "add v1.4s, v1.4s, v25.4s",
            "add v2.4s, v2.4s, v24.4s", "add v3.4s, v3.4s, v25.4s",
            "add v4.4s, v4.4s, v24.4s", "add v5.4s, v5.4s, v25.4s",
            "add v6.4s, v6.4s, v24.4s", "add v7.4s, v7.4s, v25.4s",
            "ldr x9, [x27, #16]",
            "stp q0, q1, [x9, #128]", "stp q2, q3, [x9, #160]",
            "stp q4, q5, [x9, #192]", "stp q6, q7, [x9, #224]",
            // Batch 2 (lanes 8..11) + scalar rounds 32..47
            "mov v0.16b, v24.16b", "mov v1.16b, v25.16b",
            "mov v2.16b, v24.16b", "mov v3.16b, v25.16b",
            "mov v4.16b, v24.16b", "mov v5.16b, v25.16b",
            "mov v6.16b, v24.16b", "mov v7.16b, v25.16b",
            "add x28, x28, #512",
            "ldp q8,  q9,  [x28, #0]",   "ldp q10, q11, [x28, #32]",
            "ldp q12, q13, [x28, #64]",  "ldp q14, q15, [x28, #96]",
            "ldp q16, q17, [x28, #128]", "ldp q18, q19, [x28, #160]",
            "ldp q20, q21, [x28, #192]", "ldp q22, q23, [x28, #224]",
            asm18_batch_r16!(128,132,136,140, 144,148,152,156, 160,164,168,172, 176,180,184,188),
            "add v0.4s, v0.4s, v24.4s", "add v1.4s, v1.4s, v25.4s",
            "add v2.4s, v2.4s, v24.4s", "add v3.4s, v3.4s, v25.4s",
            "add v4.4s, v4.4s, v24.4s", "add v5.4s, v5.4s, v25.4s",
            "add v6.4s, v6.4s, v24.4s", "add v7.4s, v7.4s, v25.4s",
            "ldr x9, [x27, #16]",
            "stp q0, q1, [x9, #256]", "stp q2, q3, [x9, #288]",
            "stp q4, q5, [x9, #320]", "stp q6, q7, [x9, #352]",
            // Batch 3 (lanes 12..15) + scalar rounds 48..63
            "mov v0.16b, v24.16b", "mov v1.16b, v25.16b",
            "mov v2.16b, v24.16b", "mov v3.16b, v25.16b",
            "mov v4.16b, v24.16b", "mov v5.16b, v25.16b",
            "mov v6.16b, v24.16b", "mov v7.16b, v25.16b",
            "ldp q8,  q9,  [x28, #256]", "ldp q10, q11, [x28, #288]",
            "ldp q12, q13, [x28, #320]", "ldp q14, q15, [x28, #352]",
            "ldp q16, q17, [x28, #384]", "ldp q18, q19, [x28, #416]",
            "ldp q20, q21, [x28, #448]", "ldp q22, q23, [x28, #480]",
            asm18_batch_r16!(192,196,200,204, 208,212,216,220, 224,228,232,236, 240,244,248,252),
            "add v0.4s, v0.4s, v24.4s", "add v1.4s, v1.4s, v25.4s",
            "add v2.4s, v2.4s, v24.4s", "add v3.4s, v3.4s, v25.4s",
            "add v4.4s, v4.4s, v24.4s", "add v5.4s, v5.4s, v25.4s",
            "add v6.4s, v6.4s, v24.4s", "add v7.4s, v7.4s, v25.4s",
            "ldr x9, [x27, #16]",
            "stp q0, q1, [x9, #384]", "stp q2, q3, [x9, #416]",
            "stp q4, q5, [x9, #448]", "stp q6, q7, [x9, #480]",
            // Add midstate to Scalar A & B and store to out[16..18]
            "ldr x14, [x27, #0]",
            "ldp w10, w11, [x14, #0]",  "ldp w12, w13, [x14, #8]",
            "add w0,  w0,  w10", "add w1,  w1,  w11", "add w2,  w2,  w12", "add w3,  w3,  w13",
            "add w16, w16, w10", "add w17, w17, w11", "add w20, w20, w12", "add w21, w21, w13",
            "ldp w10, w11, [x14, #16]", "ldp w12, w13, [x14, #24]",
            "add w4,  w4,  w10", "add w5,  w5,  w11", "add w6,  w6,  w12", "add w7,  w7,  w13",
            "add w22, w22, w10", "add w23, w23, w11", "add w24, w24, w12", "add w25, w25, w13",
            "add x9, x9, #512",
            "stp w0,  w1,  [x9, #0]",  "stp w2,  w3,  [x9, #8]",
            "stp w4,  w5,  [x9, #16]", "stp w6,  w7,  [x9, #24]",
            "stp w16, w17, [x9, #32]", "stp w20, w21, [x9, #40]",
            "stp w22, w23, [x9, #48]", "stp w24, w25, [x9, #56]",
            in("x8") K.as_ptr(),
            in("x26") sw.as_mut_ptr(),
            in("x27") &args,
            out("x0") _, out("x1") _, out("x2") _, out("x3") _,
            out("x4") _, out("x5") _, out("x6") _, out("x7") _,
            out("x9") _, out("x10") _, out("x11") _, out("x12") _,
            out("x13") _, out("x14") _, out("x15") _,
            out("x16") _, out("x17") _,
            out("x20") _, out("x21") _, out("x22") _, out("x23") _,
            out("x24") _, out("x25") _, out("x28") _,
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

/// Group 2 for WOTS chains: `w2 = pad` is identical across all 4 lanes, so
/// `kp2 = pad + K[2]` and `su0_pad_len = sha256su0(pad, len)` are hoisted!
macro_rules! asm18_4x_wots_g2 {
    () => {
        concat!(
            "ldr q26, [x27, #32]\n", // kp2
            "ldr q27, [x27, #64]\n", // su0_pad_len
            "mov v31.16b, v0.16b\n",
            "sha256h  q0, q1, v26.4s\n",
            "sha256h2 q1, q31, v26.4s\n",
            "mov v31.16b, v2.16b\n",
            "sha256h  q2, q3, v26.4s\n",
            "sha256h2 q3, q31, v26.4s\n",
            "mov v31.16b, v4.16b\n",
            "sha256h  q4, q5, v26.4s\n",
            "sha256h2 q5, q31, v26.4s\n",
            "mov v31.16b, v6.16b\n",
            "sha256h  q6, q7, v26.4s\n",
            "sha256h2 q7, q31, v26.4s\n",
            "mov v10.16b, v27.16b\n",
            "mov v14.16b, v27.16b\n",
            "mov v18.16b, v27.16b\n",
            "mov v22.16b, v27.16b\n",
            "sha256su1 v10.4s, v8.4s,  v9.4s\n",
            "sha256su1 v14.4s, v12.4s, v13.4s\n",
            "sha256su1 v18.4s, v16.4s, v17.4s\n",
            "sha256su1 v22.4s, v20.4s, v21.4s\n",
        )
    };
}

/// Group 3 for WOTS chains: `w3 = length` is identical across all 4 lanes, so
/// `kp3 = length + K[3]` is hoisted.
macro_rules! asm18_4x_wots_g3 {
    () => {
        concat!(
            "ldr q26, [x27, #48]\n", // kp3
            "mov v31.16b, v0.16b\n",
            "sha256h  q0, q1, v26.4s\n",
            "sha256h2 q1, q31, v26.4s\n",
            "mov v31.16b, v2.16b\n",
            "sha256h  q2, q3, v26.4s\n",
            "sha256h2 q3, q31, v26.4s\n",
            "mov v31.16b, v4.16b\n",
            "sha256h  q4, q5, v26.4s\n",
            "sha256h2 q5, q31, v26.4s\n",
            "mov v31.16b, v6.16b\n",
            "sha256h  q6, q7, v26.4s\n",
            "sha256h2 q7, q31, v26.4s\n",
            "sha256su0 v11.4s, v8.4s\n",
            "sha256su0 v15.4s, v12.4s\n",
            "sha256su0 v19.4s, v16.4s\n",
            "sha256su0 v23.4s, v20.4s\n",
            "sha256su1 v11.4s, v9.4s,  v10.4s\n",
            "sha256su1 v15.4s, v13.4s, v14.4s\n",
            "sha256su1 v19.4s, v17.4s, v18.4s\n",
            "sha256su1 v23.4s, v21.4s, v22.4s\n",
        )
    };
}

macro_rules! asm18_wots_batch_r0_15 {
    () => {
        concat!(
            asm18_4x_grp_su!(
                0, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_sr_rot!(0, 0, 0, 64),
            asm18_4x_grp_su!(
                16, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_sr_rot!(1, 4, 4, 68),
            asm18_4x_wots_g2!(),
            asm18_sr_rot!(2, 8, 8, 72),
            asm18_4x_wots_g3!(),
            asm18_sr_rot!(3, 12, 12, 76),
            asm18_4x_grp_su!(
                64, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_sr_rot!(4, 16, 16, 80),
            asm18_4x_grp_su!(
                80, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_sr_rot!(5, 20, 20, 84),
            asm18_4x_grp_su!(
                96, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_sr_rot!(6, 24, 24, 88),
            asm18_4x_grp_su!(
                112, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_sr_rot!(7, 28, 28, 92),
            asm18_4x_grp_su!(
                128, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_sr_rot!(0, 32, 32, 96),
            asm18_4x_grp_su!(
                144, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_sr_rot!(1, 36, 36, 100),
            asm18_4x_grp_su!(
                160, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_sr_rot!(2, 40, 40, 104),
            asm18_4x_grp_su!(
                176, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_sr_rot!(3, 44, 44, 108),
            asm18_4x_grp_nosu!(192, 8, 12, 16, 20),
            asm18_sr_rot!(4, 48, 48, 112),
            asm18_4x_grp_nosu!(208, 9, 13, 17, 21),
            asm18_sr_rot!(5, 52, 52, 116),
            asm18_4x_grp_nosu!(224, 10, 14, 18, 22),
            asm18_sr_rot!(6, 56, 56, 120),
            asm18_4x_grp_nosu!(240, 11, 15, 19, 23),
            asm18_sr_rot!(7, 60, 60, 124),
        )
    };
}

macro_rules! asm18_wots_batch_r16 {
    ($k0:literal, $k1:literal, $k2:literal, $k3:literal,
     $k4:literal, $k5:literal, $k6:literal, $k7:literal,
     $k8:literal, $k9:literal, $k10:literal, $k11:literal,
     $k12:literal, $k13:literal, $k14:literal, $k15:literal) => {
        concat!(
            asm18_4x_grp_su!(
                0, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_ss_ab!(0, 4, 56, 36, 64, 68, 120, 100),
            asm18_sr_rot!(0, $k0, 0, 64),
            asm18_4x_grp_su!(
                16, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_ss_ab!(4, 8, 60, 40, 68, 72, 124, 104),
            asm18_sr_rot!(1, $k1, 4, 68),
            asm18_4x_wots_g2!(),
            asm18_ss_ab!(8, 12, 0, 44, 72, 76, 64, 108),
            asm18_sr_rot!(2, $k2, 8, 72),
            asm18_4x_wots_g3!(),
            asm18_ss_ab!(12, 16, 4, 48, 76, 80, 68, 112),
            asm18_sr_rot!(3, $k3, 12, 76),
            asm18_4x_grp_su!(
                64, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_ss_ab!(16, 20, 8, 52, 80, 84, 72, 116),
            asm18_sr_rot!(4, $k4, 16, 80),
            asm18_4x_grp_su!(
                80, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_ss_ab!(20, 24, 12, 56, 84, 88, 76, 120),
            asm18_sr_rot!(5, $k5, 20, 84),
            asm18_4x_grp_su!(
                96, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_ss_ab!(24, 28, 16, 60, 88, 92, 80, 124),
            asm18_sr_rot!(6, $k6, 24, 88),
            asm18_4x_grp_su!(
                112, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_ss_ab!(28, 32, 20, 0, 92, 96, 84, 64),
            asm18_sr_rot!(7, $k7, 28, 92),
            asm18_4x_grp_su!(
                128, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_ss_ab!(32, 36, 24, 4, 96, 100, 88, 68),
            asm18_sr_rot!(0, $k8, 32, 96),
            asm18_4x_grp_su!(
                144, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_ss_ab!(36, 40, 28, 8, 100, 104, 92, 72),
            asm18_sr_rot!(1, $k9, 36, 100),
            asm18_4x_grp_su!(
                160, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_ss_ab!(40, 44, 32, 12, 104, 108, 96, 76),
            asm18_sr_rot!(2, $k10, 40, 104),
            asm18_4x_grp_su!(
                176, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_ss_ab!(44, 48, 36, 16, 108, 112, 100, 80),
            asm18_sr_rot!(3, $k11, 44, 108),
            asm18_4x_grp_nosu!(192, 8, 12, 16, 20),
            asm18_ss_ab!(48, 52, 40, 20, 112, 116, 104, 84),
            asm18_sr_rot!(4, $k12, 48, 112),
            asm18_4x_grp_nosu!(208, 9, 13, 17, 21),
            asm18_ss_ab!(52, 56, 44, 24, 116, 120, 108, 88),
            asm18_sr_rot!(5, $k13, 52, 116),
            asm18_4x_grp_nosu!(224, 10, 14, 18, 22),
            asm18_ss_ab!(56, 60, 48, 28, 120, 124, 112, 92),
            asm18_sr_rot!(6, $k14, 56, 120),
            asm18_4x_grp_nosu!(240, 11, 15, 19, 23),
            asm18_ss_ab!(60, 0, 52, 32, 124, 64, 116, 96),
            asm18_sr_rot!(7, $k15, 60, 124),
        )
    };
}

/// Fused in-assembly 18-lane WOTS+C chain stepper: runs `steps` iterations
/// without returning to Rust, reading/updating the compact 576-byte `hdrs`
/// buffer (`hdrs[k] = [a0, a1, a2 | step, v0, v1, v2, v3, v4]`) in place and
/// hoisting `midstate`, `pad`, `length`, `kp2`, `kp3`, and `su0_pad_len`.
#[inline(never)]
#[target_feature(enable = "sha2")]
pub(super) fn wots_chains_18x_asm(midstate: &State, hdrs: &mut [[u32; 8]; 18], steps: u32) {
    assert!(
        steps <= crate::params::WOTS_MAX_STEPS
            && hdrs
                .iter()
                .all(|h| (h[2] & 0xff) <= crate::params::WOTS_MAX_STEPS - steps)
    );
    if steps == 0 {
        return;
    }
    let pad = load4(&[0x8000_0000, 0, 0, 0]);
    let length = load4(&[0, 0, 0, CHAIN_BITS]);
    let k2 = unsafe { vld1q_u32(K.as_ptr().add(8)) };
    let k3 = unsafe { vld1q_u32(K.as_ptr().add(12)) };
    let kp2 = vaddq_u32(pad, k2);
    let kp3 = vaddq_u32(length, k3);
    let su0_pad_len = vsha256su0q_u32(pad, length);
    let mid0 = load4(&[midstate[0], midstate[1], midstate[2], midstate[3]]);
    let mid1 = load4(&[midstate[4], midstate[5], midstate[6], midstate[7]]);

    // Hot L1D constant block (128 bytes):
    // [0..16]=pad, [16..32]=length, [32..48]=kp2, [48..64]=kp3, [64..80]=su0_pad_len,
    // [80..96]=mid0, [96..112]=mid1, [112..120]=hdrs_ptr
    #[repr(C, align(16))]
    struct WotsCtx {
        pad: Vector,
        length: Vector,
        kp2: Vector,
        kp3: Vector,
        su0_pad_len: Vector,
        mid0: Vector,
        mid1: Vector,
        hdrs_ptr: *mut [u32; 8],
        _pad: usize,
    }
    const _: () = {
        assert!(std::mem::offset_of!(WotsCtx, pad) == 0);
        assert!(std::mem::offset_of!(WotsCtx, length) == 16);
        assert!(std::mem::offset_of!(WotsCtx, kp2) == 32);
        assert!(std::mem::offset_of!(WotsCtx, kp3) == 48);
        assert!(std::mem::offset_of!(WotsCtx, su0_pad_len) == 64);
        assert!(std::mem::offset_of!(WotsCtx, mid0) == 80);
        assert!(std::mem::offset_of!(WotsCtx, mid1) == 96);
        assert!(std::mem::offset_of!(WotsCtx, hdrs_ptr) == 112);
    };
    let ctx = WotsCtx {
        pad,
        length,
        kp2,
        kp3,
        su0_pad_len,
        mid0,
        mid1,
        hdrs_ptr: hdrs.as_mut_ptr(),
        _pad: 0,
    };
    let mut sw = [0u32; 32];
    unsafe {
        asm!(
            "ldp q24, q25, [x27, #80]", // midstate stays resident in v24, v25 across all steps!
            "2:",
            // Prepare Scalar A & B blocks in sw[0..32] from hdrs[16..18]
            "ldr x9, [x27, #112]",
            "add x10, x9, #512",
            "ldp q10, q11, [x27, #0]",   // pad, length
            "ldp q8,  q9,  [x10, #0]",   // hdrs[16]
            "stp q8,  q9,  [x26, #0]",
            "stp q10, q11, [x26, #32]",
            "ldp q8,  q9,  [x10, #32]",  // hdrs[17]
            "stp q8,  q9,  [x26, #64]",
            "stp q10, q11, [x26, #96]",
            // Init Scalar A & B working state from midstate ([x27, #80..112])
            "ldp w0,  w1,  [x27, #80]", "ldp w2,  w3,  [x27, #88]",
            "ldp w4,  w5,  [x27, #96]", "ldp w6,  w7,  [x27, #104]",
            "mov w16, w0", "mov w17, w1", "mov w20, w2", "mov w21, w3",
            "mov w22, w4", "mov w23, w5", "mov w24, w6", "mov w25, w7",
            // Batch 0 (lanes 0..3) + scalar rounds 0..15
            "mov v0.16b, v24.16b", "mov v1.16b, v25.16b",
            "mov v2.16b, v24.16b", "mov v3.16b, v25.16b",
            "mov v4.16b, v24.16b", "mov v5.16b, v25.16b",
            "mov v6.16b, v24.16b", "mov v7.16b, v25.16b",
            "ldp q8,  q9,  [x9, #0]",
            "ldp q12, q13, [x9, #32]",
            "ldp q16, q17, [x9, #64]",
            "ldp q20, q21, [x9, #96]",
            "mov v14.16b, v10.16b", "mov v15.16b, v11.16b",
            "mov v18.16b, v10.16b", "mov v19.16b, v11.16b",
            "mov v22.16b, v10.16b", "mov v23.16b, v11.16b",
            asm18_wots_batch_r0_15!(),
            "add v0.4s, v0.4s, v24.4s", "add v1.4s, v1.4s, v25.4s",
            "add v2.4s, v2.4s, v24.4s", "add v3.4s, v3.4s, v25.4s",
            "add v4.4s, v4.4s, v24.4s", "add v5.4s, v5.4s, v25.4s",
            "add v6.4s, v6.4s, v24.4s", "add v7.4s, v7.4s, v25.4s",
            "ldr x9, [x27, #112]",
            "ldr w10, [x9, #8]",   "add w10, w10, #1", "str w10, [x9, #8]",
            "ldr w11, [x9, #40]",  "add w11, w11, #1", "str w11, [x9, #40]",
            "ldr w12, [x9, #72]",  "add w12, w12, #1", "str w12, [x9, #72]",
            "ldr w13, [x9, #104]", "add w13, w13, #1", "str w13, [x9, #104]",
            "str q0, [x9, #12]",  "str s1, [x9, #28]",
            "str q2, [x9, #44]",  "str s3, [x9, #60]",
            "str q4, [x9, #76]",  "str s5, [x9, #92]",
            "str q6, [x9, #108]", "str s7, [x9, #124]",
            // Batch 1 (lanes 4..7) + scalar rounds 16..31
            "mov v0.16b, v24.16b", "mov v1.16b, v25.16b",
            "mov v2.16b, v24.16b", "mov v3.16b, v25.16b",
            "mov v4.16b, v24.16b", "mov v5.16b, v25.16b",
            "mov v6.16b, v24.16b", "mov v7.16b, v25.16b",
            "ldp q10, q11, [x27, #0]",
            "ldp q8,  q9,  [x9, #128]",
            "ldp q12, q13, [x9, #160]",
            "ldp q16, q17, [x9, #192]",
            "ldp q20, q21, [x9, #224]",
            "mov v14.16b, v10.16b", "mov v15.16b, v11.16b",
            "mov v18.16b, v10.16b", "mov v19.16b, v11.16b",
            "mov v22.16b, v10.16b", "mov v23.16b, v11.16b",
            asm18_wots_batch_r16!(64,68,72,76, 80,84,88,92, 96,100,104,108, 112,116,120,124),
            "add v0.4s, v0.4s, v24.4s", "add v1.4s, v1.4s, v25.4s",
            "add v2.4s, v2.4s, v24.4s", "add v3.4s, v3.4s, v25.4s",
            "add v4.4s, v4.4s, v24.4s", "add v5.4s, v5.4s, v25.4s",
            "add v6.4s, v6.4s, v24.4s", "add v7.4s, v7.4s, v25.4s",
            "ldr x9, [x27, #112]",
            "ldr w10, [x9, #136]", "add w10, w10, #1", "str w10, [x9, #136]",
            "ldr w11, [x9, #168]", "add w11, w11, #1", "str w11, [x9, #168]",
            "ldr w12, [x9, #200]", "add w12, w12, #1", "str w12, [x9, #200]",
            "ldr w13, [x9, #232]", "add w13, w13, #1", "str w13, [x9, #232]",
            "str q0, [x9, #140]", "str s1, [x9, #156]",
            "str q2, [x9, #172]", "str s3, [x9, #188]",
            "str q4, [x9, #204]", "str s5, [x9, #220]",
            "str q6, [x9, #236]", "str s7, [x9, #252]",
            // Batch 2 (lanes 8..11) + scalar rounds 32..47
            "mov v0.16b, v24.16b", "mov v1.16b, v25.16b",
            "mov v2.16b, v24.16b", "mov v3.16b, v25.16b",
            "mov v4.16b, v24.16b", "mov v5.16b, v25.16b",
            "mov v6.16b, v24.16b", "mov v7.16b, v25.16b",
            "ldp q10, q11, [x27, #0]",
            "ldp q8,  q9,  [x9, #256]",
            "ldp q12, q13, [x9, #288]",
            "ldp q16, q17, [x9, #320]",
            "ldp q20, q21, [x9, #352]",
            "mov v14.16b, v10.16b", "mov v15.16b, v11.16b",
            "mov v18.16b, v10.16b", "mov v19.16b, v11.16b",
            "mov v22.16b, v10.16b", "mov v23.16b, v11.16b",
            asm18_wots_batch_r16!(128,132,136,140, 144,148,152,156, 160,164,168,172, 176,180,184,188),
            "add v0.4s, v0.4s, v24.4s", "add v1.4s, v1.4s, v25.4s",
            "add v2.4s, v2.4s, v24.4s", "add v3.4s, v3.4s, v25.4s",
            "add v4.4s, v4.4s, v24.4s", "add v5.4s, v5.4s, v25.4s",
            "add v6.4s, v6.4s, v24.4s", "add v7.4s, v7.4s, v25.4s",
            "ldr x9, [x27, #112]",
            "add x9, x9, #256",
            "ldr w10, [x9, #8]",   "add w10, w10, #1", "str w10, [x9, #8]",
            "ldr w11, [x9, #40]",  "add w11, w11, #1", "str w11, [x9, #40]",
            "ldr w12, [x9, #72]",  "add w12, w12, #1", "str w12, [x9, #72]",
            "ldr w13, [x9, #104]", "add w13, w13, #1", "str w13, [x9, #104]",
            "str q0, [x9, #12]",  "str s1, [x9, #28]",
            "str q2, [x9, #44]",  "str s3, [x9, #60]",
            "str q4, [x9, #76]",  "str s5, [x9, #92]",
            "str q6, [x9, #108]", "str s7, [x9, #124]",
            // Batch 3 (lanes 12..15) + scalar rounds 48..63
            "mov v0.16b, v24.16b", "mov v1.16b, v25.16b",
            "mov v2.16b, v24.16b", "mov v3.16b, v25.16b",
            "mov v4.16b, v24.16b", "mov v5.16b, v25.16b",
            "mov v6.16b, v24.16b", "mov v7.16b, v25.16b",
            "ldp q10, q11, [x27, #0]",
            "ldp q8,  q9,  [x9, #128]",
            "ldp q12, q13, [x9, #160]",
            "ldp q16, q17, [x9, #192]",
            "ldp q20, q21, [x9, #224]",
            "mov v14.16b, v10.16b", "mov v15.16b, v11.16b",
            "mov v18.16b, v10.16b", "mov v19.16b, v11.16b",
            "mov v22.16b, v10.16b", "mov v23.16b, v11.16b",
            asm18_wots_batch_r16!(192,196,200,204, 208,212,216,220, 224,228,232,236, 240,244,248,252),
            "add v0.4s, v0.4s, v24.4s", "add v1.4s, v1.4s, v25.4s",
            "add v2.4s, v2.4s, v24.4s", "add v3.4s, v3.4s, v25.4s",
            "add v4.4s, v4.4s, v24.4s", "add v5.4s, v5.4s, v25.4s",
            "add v6.4s, v6.4s, v24.4s", "add v7.4s, v7.4s, v25.4s",
            "ldr x9, [x27, #112]",
            "add x9, x9, #384",
            "ldr w10, [x9, #8]",   "add w10, w10, #1", "str w10, [x9, #8]",
            "ldr w11, [x9, #40]",  "add w11, w11, #1", "str w11, [x9, #40]",
            "ldr w12, [x9, #72]",  "add w12, w12, #1", "str w12, [x9, #72]",
            "ldr w13, [x9, #104]", "add w13, w13, #1", "str w13, [x9, #104]",
            "str q0, [x9, #12]",  "str s1, [x9, #28]",
            "str q2, [x9, #44]",  "str s3, [x9, #60]",
            "str q4, [x9, #76]",  "str s5, [x9, #92]",
            "str q6, [x9, #108]", "str s7, [x9, #124]",
            // Finish Scalar A & B: only need words 0..4 (`w0..w4` and `w16..w22`)!
            "ldp w10, w11, [x27, #80]", "ldp w12, w13, [x27, #88]", "ldr w14, [x27, #96]",
            "add w0,  w0,  w10", "add w1,  w1,  w11", "add w2,  w2,  w12", "add w3,  w3,  w13", "add w4,  w4,  w14",
            "add w16, w16, w10", "add w17, w17, w11", "add w20, w20, w12", "add w21, w21, w13", "add w22, w22, w14",
            "add x9, x9, #128",
            "ldr w10, [x9, #8]",  "add w10, w10, #1", "str w10, [x9, #8]",
            "ldr w11, [x9, #40]", "add w11, w11, #1", "str w11, [x9, #40]",
            "str w0,  [x9, #12]", "stp w1,  w2,  [x9, #16]", "stp w3,  w4,  [x9, #24]",
            "str w16, [x9, #44]", "stp w17, w20, [x9, #48]", "stp w21, w22, [x9, #56]",
            "subs x28, x28, #1",
            "b.ne 2b",
            in("x8") K.as_ptr(),
            in("x26") sw.as_mut_ptr(),
            in("x27") &ctx as *const WotsCtx,
            inout("x28") u64::from(steps) => _,
            out("x0") _, out("x1") _, out("x2") _, out("x3") _,
            out("x4") _, out("x5") _, out("x6") _, out("x7") _,
            out("x9") _, out("x10") _, out("x11") _, out("x12") _,
            out("x13") _, out("x14") _, out("x15") _,
            out("x16") _, out("x17") _,
            out("x20") _, out("x21") _, out("x22") _, out("x23") _,
            out("x24") _, out("x25") _,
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

/// Group 3 with hoisted `kp3` loaded from `[x27, #128]` (used in `ctrF` & `ctrW` Prefix8).
macro_rules! asm18_4x_p8_g3 {
    () => {
        concat!(
            "ldr q26, [x27, #128]\n",
            "mov v31.16b, v0.16b\n",
            "sha256h  q0, q1, v26.4s\n",
            "sha256h2 q1, q31, v26.4s\n",
            "mov v31.16b, v2.16b\n",
            "sha256h  q2, q3, v26.4s\n",
            "sha256h2 q3, q31, v26.4s\n",
            "mov v31.16b, v4.16b\n",
            "sha256h  q4, q5, v26.4s\n",
            "sha256h2 q5, q31, v26.4s\n",
            "mov v31.16b, v6.16b\n",
            "sha256h  q6, q7, v26.4s\n",
            "sha256h2 q7, q31, v26.4s\n",
            "sha256su0 v11.4s, v8.4s\n",
            "sha256su0 v15.4s, v12.4s\n",
            "sha256su0 v19.4s, v16.4s\n",
            "sha256su0 v23.4s, v20.4s\n",
            "sha256su1 v11.4s, v9.4s,  v10.4s\n",
            "sha256su1 v15.4s, v13.4s, v14.4s\n",
            "sha256su1 v19.4s, v17.4s, v18.4s\n",
            "sha256su1 v23.4s, v21.4s, v22.4s\n",
        )
    };
}

/// 14 active NEON groups (`g2..g15`) paired 1:1 with 14 scalar A+B rounds:
/// Batch 0 runs scalar rounds `8..21` (`8..15` without `ss`, `16..21` with `ss`).
macro_rules! asm18_p8_batch0 {
    () => {
        concat!(
            asm18_4x_grp_su!(
                32, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_sr_rot!(0, 32, 32, 96),
            asm18_4x_p8_g3!(),
            asm18_sr_rot!(1, 36, 36, 100),
            asm18_4x_grp_su!(
                64, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_sr_rot!(2, 40, 40, 104),
            asm18_4x_grp_su!(
                80, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_sr_rot!(3, 44, 44, 108),
            asm18_4x_grp_su!(
                96, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_sr_rot!(4, 48, 48, 112),
            asm18_4x_grp_su!(
                112, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_sr_rot!(5, 52, 52, 116),
            asm18_4x_grp_su!(
                128, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_sr_rot!(6, 56, 56, 120),
            asm18_4x_grp_su!(
                144, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_sr_rot!(7, 60, 60, 124),
            asm18_4x_grp_su!(
                160, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_ss_ab!(0, 4, 56, 36, 64, 68, 120, 100),
            asm18_sr_rot!(0, 64, 0, 64),
            asm18_4x_grp_su!(
                176, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_ss_ab!(4, 8, 60, 40, 68, 72, 124, 104),
            asm18_sr_rot!(1, 68, 4, 68),
            asm18_4x_grp_nosu!(192, 8, 12, 16, 20),
            asm18_ss_ab!(8, 12, 0, 44, 72, 76, 64, 108),
            asm18_sr_rot!(2, 72, 8, 72),
            asm18_4x_grp_nosu!(208, 9, 13, 17, 21),
            asm18_ss_ab!(12, 16, 4, 48, 76, 80, 68, 112),
            asm18_sr_rot!(3, 76, 12, 76),
            asm18_4x_grp_nosu!(224, 10, 14, 18, 22),
            asm18_ss_ab!(16, 20, 8, 52, 80, 84, 72, 116),
            asm18_sr_rot!(4, 80, 16, 80),
            asm18_4x_grp_nosu!(240, 11, 15, 19, 23),
            asm18_ss_ab!(20, 24, 12, 56, 84, 88, 76, 120),
            asm18_sr_rot!(5, 84, 20, 84),
        )
    };
}

/// Batch 1 (`g2..g15`) paired with scalar A+B rounds `22..35`.
macro_rules! asm18_p8_batch1 {
    () => {
        concat!(
            asm18_4x_grp_su!(
                32, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_ss_ab!(24, 28, 16, 60, 88, 92, 80, 124),
            asm18_sr_rot!(6, 88, 24, 88),
            asm18_4x_p8_g3!(),
            asm18_ss_ab!(28, 32, 20, 0, 92, 96, 84, 64),
            asm18_sr_rot!(7, 92, 28, 92),
            asm18_4x_grp_su!(
                64, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_ss_ab!(32, 36, 24, 4, 96, 100, 88, 68),
            asm18_sr_rot!(0, 96, 32, 96),
            asm18_4x_grp_su!(
                80, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_ss_ab!(36, 40, 28, 8, 100, 104, 92, 72),
            asm18_sr_rot!(1, 100, 36, 100),
            asm18_4x_grp_su!(
                96, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_ss_ab!(40, 44, 32, 12, 104, 108, 96, 76),
            asm18_sr_rot!(2, 104, 40, 104),
            asm18_4x_grp_su!(
                112, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_ss_ab!(44, 48, 36, 16, 108, 112, 100, 80),
            asm18_sr_rot!(3, 108, 44, 108),
            asm18_4x_grp_su!(
                128, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_ss_ab!(48, 52, 40, 20, 112, 116, 104, 84),
            asm18_sr_rot!(4, 112, 48, 112),
            asm18_4x_grp_su!(
                144, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_ss_ab!(52, 56, 44, 24, 116, 120, 108, 88),
            asm18_sr_rot!(5, 116, 52, 116),
            asm18_4x_grp_su!(
                160, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_ss_ab!(56, 60, 48, 28, 120, 124, 112, 92),
            asm18_sr_rot!(6, 120, 56, 120),
            asm18_4x_grp_su!(
                176, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_ss_ab!(60, 0, 52, 32, 124, 64, 116, 96),
            asm18_sr_rot!(7, 124, 60, 124),
            asm18_4x_grp_nosu!(192, 8, 12, 16, 20),
            asm18_ss_ab!(0, 4, 56, 36, 64, 68, 120, 100),
            asm18_sr_rot!(0, 128, 0, 64),
            asm18_4x_grp_nosu!(208, 9, 13, 17, 21),
            asm18_ss_ab!(4, 8, 60, 40, 68, 72, 124, 104),
            asm18_sr_rot!(1, 132, 4, 68),
            asm18_4x_grp_nosu!(224, 10, 14, 18, 22),
            asm18_ss_ab!(8, 12, 0, 44, 72, 76, 64, 108),
            asm18_sr_rot!(2, 136, 8, 72),
            asm18_4x_grp_nosu!(240, 11, 15, 19, 23),
            asm18_ss_ab!(12, 16, 4, 48, 76, 80, 68, 112),
            asm18_sr_rot!(3, 140, 12, 76),
        )
    };
}

/// Batch 2 (`g2..g15`) paired with scalar A+B rounds `36..49`.
macro_rules! asm18_p8_batch2 {
    () => {
        concat!(
            asm18_4x_grp_su!(
                32, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_ss_ab!(16, 20, 8, 52, 80, 84, 72, 116),
            asm18_sr_rot!(4, 144, 16, 80),
            asm18_4x_p8_g3!(),
            asm18_ss_ab!(20, 24, 12, 56, 84, 88, 76, 120),
            asm18_sr_rot!(5, 148, 20, 84),
            asm18_4x_grp_su!(
                64, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_ss_ab!(24, 28, 16, 60, 88, 92, 80, 124),
            asm18_sr_rot!(6, 152, 24, 88),
            asm18_4x_grp_su!(
                80, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_ss_ab!(28, 32, 20, 0, 92, 96, 84, 64),
            asm18_sr_rot!(7, 156, 28, 92),
            asm18_4x_grp_su!(
                96, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_ss_ab!(32, 36, 24, 4, 96, 100, 88, 68),
            asm18_sr_rot!(0, 160, 32, 96),
            asm18_4x_grp_su!(
                112, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_ss_ab!(36, 40, 28, 8, 100, 104, 92, 72),
            asm18_sr_rot!(1, 164, 36, 100),
            asm18_4x_grp_su!(
                128, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_ss_ab!(40, 44, 32, 12, 104, 108, 96, 76),
            asm18_sr_rot!(2, 168, 40, 104),
            asm18_4x_grp_su!(
                144, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_ss_ab!(44, 48, 36, 16, 108, 112, 100, 80),
            asm18_sr_rot!(3, 172, 44, 108),
            asm18_4x_grp_su!(
                160, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_ss_ab!(48, 52, 40, 20, 112, 116, 104, 84),
            asm18_sr_rot!(4, 176, 48, 112),
            asm18_4x_grp_su!(
                176, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_ss_ab!(52, 56, 44, 24, 116, 120, 108, 88),
            asm18_sr_rot!(5, 180, 52, 116),
            asm18_4x_grp_nosu!(192, 8, 12, 16, 20),
            asm18_ss_ab!(56, 60, 48, 28, 120, 124, 112, 92),
            asm18_sr_rot!(6, 184, 56, 120),
            asm18_4x_grp_nosu!(208, 9, 13, 17, 21),
            asm18_ss_ab!(60, 0, 52, 32, 124, 64, 116, 96),
            asm18_sr_rot!(7, 188, 60, 124),
            asm18_4x_grp_nosu!(224, 10, 14, 18, 22),
            asm18_ss_ab!(0, 4, 56, 36, 64, 68, 120, 100),
            asm18_sr_rot!(0, 192, 0, 64),
            asm18_4x_grp_nosu!(240, 11, 15, 19, 23),
            asm18_ss_ab!(4, 8, 60, 40, 68, 72, 124, 104),
            asm18_sr_rot!(1, 196, 4, 68),
        )
    };
}

/// Batch 3 (`g2..g15`) paired with scalar A+B rounds `50..63`.
macro_rules! asm18_p8_batch3 {
    () => {
        concat!(
            asm18_4x_grp_su!(
                32, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_ss_ab!(8, 12, 0, 44, 72, 76, 64, 108),
            asm18_sr_rot!(2, 200, 8, 72),
            asm18_4x_p8_g3!(),
            asm18_ss_ab!(12, 16, 4, 48, 76, 80, 68, 112),
            asm18_sr_rot!(3, 204, 12, 76),
            asm18_4x_grp_su!(
                64, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_ss_ab!(16, 20, 8, 52, 80, 84, 72, 116),
            asm18_sr_rot!(4, 208, 16, 80),
            asm18_4x_grp_su!(
                80, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_ss_ab!(20, 24, 12, 56, 84, 88, 76, 120),
            asm18_sr_rot!(5, 212, 20, 84),
            asm18_4x_grp_su!(
                96, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_ss_ab!(24, 28, 16, 60, 88, 92, 80, 124),
            asm18_sr_rot!(6, 216, 24, 88),
            asm18_4x_grp_su!(
                112, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_ss_ab!(28, 32, 20, 0, 92, 96, 84, 64),
            asm18_sr_rot!(7, 220, 28, 92),
            asm18_4x_grp_su!(
                128, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            ),
            asm18_ss_ab!(32, 36, 24, 4, 96, 100, 88, 68),
            asm18_sr_rot!(0, 224, 32, 96),
            asm18_4x_grp_su!(
                144, 9, 10, 11, 8, 13, 14, 15, 12, 17, 18, 19, 16, 21, 22, 23, 20
            ),
            asm18_ss_ab!(36, 40, 28, 8, 100, 104, 92, 72),
            asm18_sr_rot!(1, 228, 36, 100),
            asm18_4x_grp_su!(
                160, 10, 11, 8, 9, 14, 15, 12, 13, 18, 19, 16, 17, 22, 23, 20, 21
            ),
            asm18_ss_ab!(40, 44, 32, 12, 104, 108, 96, 76),
            asm18_sr_rot!(2, 232, 40, 104),
            asm18_4x_grp_su!(
                176, 11, 8, 9, 10, 15, 12, 13, 14, 19, 16, 17, 18, 23, 20, 21, 22
            ),
            asm18_ss_ab!(44, 48, 36, 16, 108, 112, 100, 80),
            asm18_sr_rot!(3, 236, 44, 108),
            asm18_4x_grp_nosu!(192, 8, 12, 16, 20),
            asm18_ss_ab!(48, 52, 40, 20, 112, 116, 104, 84),
            asm18_sr_rot!(4, 240, 48, 112),
            asm18_4x_grp_nosu!(208, 9, 13, 17, 21),
            asm18_ss_ab!(52, 56, 44, 24, 116, 120, 108, 88),
            asm18_sr_rot!(5, 244, 52, 116),
            asm18_4x_grp_nosu!(224, 10, 14, 18, 22),
            asm18_ss_ab!(56, 60, 48, 28, 120, 124, 112, 92),
            asm18_sr_rot!(6, 248, 56, 120),
            asm18_4x_grp_nosu!(240, 11, 15, 19, 23),
            asm18_ss_ab!(60, 0, 52, 32, 124, 64, 116, 96),
            asm18_sr_rot!(7, 252, 60, 124),
        )
    };
}

/// Prepare 4 NEON `ctrF` lanes for counters `ctr + base .. ctr + base + 3`,
/// reusing hoisted `su0_0`, `su0_1`, `w2_base`, `w3_c`, and `init_work`.
macro_rules! asm18_ctrf_prep4 {
    ($base:literal) => {
        concat!(
            "ldr w9, [x27, #168]\n", // cur ctr
            "add w9,  w9, #",
            $base,
            "\n",
            "add w10, w9, #1\n",
            "add w11, w9, #2\n",
            "add w12, w9, #3\n",
            "ldp q28, q29, [x27, #64]\n", // su0_0, su0_1
            "ldp q26, q27, [x27, #96]\n", // w2_base, w3_c
            "mov v10.16b, v26.16b\n",
            "mov v14.16b, v26.16b\n",
            "mov v18.16b, v26.16b\n",
            "mov v22.16b, v26.16b\n",
            "ins v10.s[3], w9\n",
            "ins v14.s[3], w10\n",
            "ins v18.s[3], w11\n",
            "ins v22.s[3], w12\n",
            "mov v11.16b, v27.16b\n",
            "mov v15.16b, v27.16b\n",
            "mov v19.16b, v27.16b\n",
            "mov v23.16b, v27.16b\n",
            "mov v8.16b,  v28.16b\n",
            "mov v12.16b, v28.16b\n",
            "mov v16.16b, v28.16b\n",
            "mov v20.16b, v28.16b\n",
            "sha256su1 v8.4s,  v10.4s, v27.4s\n",
            "sha256su1 v12.4s, v14.4s, v27.4s\n",
            "sha256su1 v16.4s, v18.4s, v27.4s\n",
            "sha256su1 v20.4s, v22.4s, v27.4s\n",
            "mov v9.16b,  v29.16b\n",
            "mov v13.16b, v29.16b\n",
            "mov v17.16b, v29.16b\n",
            "mov v21.16b, v29.16b\n",
            "sha256su1 v9.4s,  v27.4s, v8.4s\n",
            "sha256su1 v13.4s, v27.4s, v12.4s\n",
            "sha256su1 v17.4s, v27.4s, v16.4s\n",
            "sha256su1 v21.4s, v27.4s, v20.4s\n",
            "ldp q0, q1, [x27, #32]\n",
            "mov v2.16b, v0.16b\n",
            "mov v3.16b, v1.16b\n",
            "mov v4.16b, v0.16b\n",
            "mov v5.16b, v1.16b\n",
            "mov v6.16b, v0.16b\n",
            "mov v7.16b, v1.16b\n",
        )
    };
}

/// Finish 4 NEON `ctrF` lanes: add chain, check `tail_mask` on `state[7]`,
/// branchlessly OR bits into `hmask` (`[x27, #176]`), and store to L1D `out`
/// with 128-bit `stp q` (zero branch mispredictions on `z = 2`!).
macro_rules! asm18_ctrf_finish4 {
    ($shift:literal, $out_off:literal) => {
        concat!(
            "add v0.4s, v0.4s, v24.4s\n",
            "add v1.4s, v1.4s, v25.4s\n",
            "add v2.4s, v2.4s, v24.4s\n",
            "add v3.4s, v3.4s, v25.4s\n",
            "add v4.4s, v4.4s, v24.4s\n",
            "add v5.4s, v5.4s, v25.4s\n",
            "add v6.4s, v6.4s, v24.4s\n",
            "add v7.4s, v7.4s, v25.4s\n",
            "ldr w14, [x27, #160]\n", // tail_mask
            "umov w9,  v1.s[3]\n",
            "umov w10, v3.s[3]\n",
            "umov w11, v5.s[3]\n",
            "umov w12, v7.s[3]\n",
            "tst w9,  w14\n",
            "cset x13, eq\n",
            "tst w10, w14\n",
            "cset x15, eq\n",
            "orr x13, x13, x15, lsl #1\n",
            "tst w11, w14\n",
            "cset x15, eq\n",
            "orr x13, x13, x15, lsl #2\n",
            "tst w12, w14\n",
            "cset x15, eq\n",
            "orr x13, x13, x15, lsl #3\n",
            "ldr x14, [x27, #176]\n", // hmask
            "orr x14, x14, x13, lsl #",
            $shift,
            "\n",
            "str x14, [x27, #176]\n",
            "ldr x14, [x27, #144]\n", // out_ptr
            "add x14, x14, #",
            $out_off,
            "\n",
            "stp q0, q1, [x14, #0]\n",
            "stp q2, q3, [x14, #32]\n",
            "stp q4, q5, [x14, #64]\n",
            "stp q6, q7, [x14, #96]\n",
        )
    };
}

/// Fused in-assembly 18-lane `ctrF` scanner (`4x4 NEON + 2 Scalar`, Prefix8 56 rounds).
/// Processes `18 * (count / 18)` counters without leaving assembly on misses (or on
/// `v2_top6_filter`-rejected hits), returning `(found, blocks_run, next_ctr, remaining)`.
#[inline(never)]
#[target_feature(enable = "sha2")]
#[allow(clippy::too_many_arguments)]
pub(super) fn ctr_f_scan_18x(
    prefix: &Prefix8,
    template: &Block,
    first: u32,
    count: u32,
    tail_mask: u32,
    v2_top6_filter: bool,
    on_hit: &mut impl FnMut(u32, State) -> bool,
) -> (bool, u64, u32, u32) {
    let mut rem = count;
    let mut cur = first;
    let mut blocks = 0u64;
    if rem < 18 {
        return (false, 0, cur, rem);
    }

    let chain0 = load4(&[
        prefix.chain[0],
        prefix.chain[1],
        prefix.chain[2],
        prefix.chain[3],
    ]);
    let chain1 = load4(&[
        prefix.chain[4],
        prefix.chain[5],
        prefix.chain[6],
        prefix.chain[7],
    ]);
    let work0 = load4(&[
        prefix.work[0],
        prefix.work[1],
        prefix.work[2],
        prefix.work[3],
    ]);
    let work1 = load4(&[
        prefix.work[4],
        prefix.work[5],
        prefix.work[6],
        prefix.work[7],
    ]);
    let w0_c = load4(&[template[0], template[1], template[2], template[3]]);
    let w1_c = load4(&[template[4], template[5], template[6], template[7]]);
    let w2_base = load4(&[template[8], template[9], template[10], 0]);
    let w3_c = load4(&[template[12], template[13], template[14], template[15]]);
    let su0_0 = vsha256su0q_u32(w0_c, w1_c);
    let su0_1 = vsha256su0q_u32(w1_c, w2_base);
    let k3 = unsafe { vld1q_u32(K.as_ptr().add(12)) };
    let kp3 = vaddq_u32(w3_c, k3);

    #[repr(C, align(16))]
    struct CtrFCtx {
        chain0: Vector,        // 0
        chain1: Vector,        // 16
        work0: Vector,         // 32
        work1: Vector,         // 48
        su0_0: Vector,         // 64
        su0_1: Vector,         // 80
        w2_base: Vector,       // 96
        w3_c: Vector,          // 112
        kp3: Vector,           // 128
        out_ptr: *mut State,   // 144
        tpl_ptr: *const Block, // 152
        tail_mask: u32,        // 160
        v2_filter: u32,        // 164
        cur_ctr: u32,          // 168
        _pad: u32,             // 172
        hmask: u64,            // 176
    }
    const _: () = {
        assert!(std::mem::offset_of!(CtrFCtx, chain0) == 0);
        assert!(std::mem::offset_of!(CtrFCtx, chain1) == 16);
        assert!(std::mem::offset_of!(CtrFCtx, work0) == 32);
        assert!(std::mem::offset_of!(CtrFCtx, work1) == 48);
        assert!(std::mem::offset_of!(CtrFCtx, su0_0) == 64);
        assert!(std::mem::offset_of!(CtrFCtx, su0_1) == 80);
        assert!(std::mem::offset_of!(CtrFCtx, w2_base) == 96);
        assert!(std::mem::offset_of!(CtrFCtx, w3_c) == 112);
        assert!(std::mem::offset_of!(CtrFCtx, kp3) == 128);
        assert!(std::mem::offset_of!(CtrFCtx, out_ptr) == 144);
        assert!(std::mem::offset_of!(CtrFCtx, tpl_ptr) == 152);
        assert!(std::mem::offset_of!(CtrFCtx, tail_mask) == 160);
        assert!(std::mem::offset_of!(CtrFCtx, v2_filter) == 164);
        assert!(std::mem::offset_of!(CtrFCtx, cur_ctr) == 168);
        assert!(std::mem::offset_of!(CtrFCtx, hmask) == 176);
    };

    let mut hit_states = [[0u32; 8]; 18];
    let hit_ptr = hit_states.as_mut_ptr();
    let mut ctx = CtrFCtx {
        chain0,
        chain1,
        work0,
        work1,
        su0_0,
        su0_1,
        w2_base,
        w3_c,
        kp3,
        out_ptr: hit_ptr,
        tpl_ptr: template,
        tail_mask,
        v2_filter: u32::from(v2_top6_filter),
        cur_ctr: cur,
        _pad: 0,
        hmask: 0,
    };
    let mut sw = [0u32; 32];

    while rem >= 18 {
        let batches = u64::from(rem / 18);
        let rem_batches: u64;
        ctx.cur_ctr = cur;
        ctx.hmask = 0;
        unsafe {
            asm!(
                "ldp q24, q25, [x27, #0]", // chain0, chain1
                "2:",
                "str xzr, [x27, #176]",    // hmask = 0
                // Copy template into sw[0..16] and sw[16..32], inject ctr+16 and ctr+17
                "ldr x9,  [x27, #152]",    // tpl_ptr
                "ldp q8,  q9,  [x9, #0]",
                "ldp q10, q11, [x9, #32]",
                "stp q8,  q9,  [x26, #0]",  "stp q10, q11, [x26, #32]",
                "stp q8,  q9,  [x26, #64]", "stp q10, q11, [x26, #96]",
                "ldr w10, [x27, #168]",    // cur_ctr
                "add w11, w10, #16",
                "add w12, w10, #17",
                "str w11, [x26, #44]",     // sw_a[11]
                "str w12, [x26, #108]",    // sw_b[11]
                // Init Scalar A & B working state from prefix.work ([x27, #32..64])
                "ldp w0,  w1,  [x27, #32]", "ldp w2,  w3,  [x27, #40]",
                "ldp w4,  w5,  [x27, #48]", "ldp w6,  w7,  [x27, #56]",
                "mov w16, w0", "mov w17, w1", "mov w20, w2", "mov w21, w3",
                "mov w22, w4", "mov w23, w5", "mov w24, w6", "mov w25, w7",
                // Batch 0 (lanes 0..3) + scalar rounds 8..21
                asm18_ctrf_prep4!(0),
                asm18_p8_batch0!(),
                asm18_ctrf_finish4!(0, 0),
                // Batch 1 (lanes 4..7) + scalar rounds 22..35
                asm18_ctrf_prep4!(4),
                asm18_p8_batch1!(),
                asm18_ctrf_finish4!(4, 128),
                // Batch 2 (lanes 8..11) + scalar rounds 36..49
                asm18_ctrf_prep4!(8),
                asm18_p8_batch2!(),
                asm18_ctrf_finish4!(8, 256),
                // Batch 3 (lanes 12..15) + scalar rounds 50..63
                asm18_ctrf_prep4!(12),
                asm18_p8_batch3!(),
                asm18_ctrf_finish4!(12, 384),
                // Check Scalar A & B state[7] against tail_mask
                "ldr w14, [x27, #160]",    // tail_mask
                "ldr w10, [x27, #28]",     // chain[7]
                "add w7,  w7,  w10",
                "add w25, w25, w10",
                "tst w7,  w14", "cset x11, eq",
                "tst w25, w14", "cset x12, eq",
                "orr x13, x11, x12, lsl #1",
                "cbz x13, 14f",
                "ldr x14, [x27, #176]",
                "orr x14, x14, x13, lsl #16",
                "str x14, [x27, #176]",
                "ldp w9,  w10, [x27, #0]",  "ldp w11, w12, [x27, #8]",
                "add w0,  w0,  w9",  "add w1,  w1,  w10", "add w2,  w2,  w11", "add w3,  w3,  w12",
                "add w16, w16, w9",  "add w17, w17, w10", "add w20, w20, w11", "add w21, w21, w12",
                "ldp w9,  w10, [x27, #16]", "ldr w11, [x27, #24]",
                "add w4,  w4,  w9",  "add w5,  w5,  w10", "add w6,  w6,  w11",
                "add w22, w22, w9",  "add w23, w23, w10", "add w24, w24, w11",
                // Store Scalar A & B via 128-bit q stores so `v2_top6` 128-bit `ldr q` hits zero-stall forwarding!
                "ins v0.s[0], w0",  "ins v0.s[1], w1",  "ins v0.s[2], w2",  "ins v0.s[3], w3",
                "ins v1.s[0], w4",  "ins v1.s[1], w5",  "ins v1.s[2], w6",  "ins v1.s[3], w7",
                "ins v2.s[0], w16", "ins v2.s[1], w17", "ins v2.s[2], w20", "ins v2.s[3], w21",
                "ins v3.s[0], w22", "ins v3.s[1], w23", "ins v3.s[2], w24", "ins v3.s[3], w25",
                "ldr x14, [x27, #144]",
                "add x14, x14, #512",
                "stp q0, q1, [x14, #0]",
                "stp q2, q3, [x14, #32]",
                "14:",
                "ldr x15, [x27, #176]",    // hmask
                "cbz x15, 19f",
                "ldr w14, [x27, #164]",    // v2_filter
                "cbz w14, 20f",
                // Sound in-asm V2 top-6-bit occupancy filter over set bits of hmask (`x15`).
                // Uses 128-bit `ldp q26, q27` matching `stp q` to avoid store-forwarding stalls.
                "mov x1, #0",              // kept mask
                "mov x2, #1",
                "ldr x3, [x27, #144]",     // out_ptr
                "16:",
                "rbit x4, x15",
                "clz  x4, x4",             // lane = trailing_zeros(x15)
                "lsl  x5, x2, x4",
                "bic  x15, x15, x5",       // clear bit in remaining mask
                "add  x12, x3, x4, lsl #5",
                "ldp  q26, q27, [x12, #0]",
                "umov x9,  v27.d[0]",      // x9 = s4|(s5<<32)
                "umov x10, v27.d[1]",      // x10 = s6|(s7<<32)
                "lsr  x11, x10, #46", "lsl x14, x2, x11",
                "lsl  x13, x2,  x10", "orr x14, x14, x13",
                "lsr  x11, x10, #18", "lsl x13, x2, x11", "orr x14, x14, x13",
                "lsr  x11, x9,  #36", "lsl x13, x2, x11", "orr x14, x14, x13",
                "lsr  x11, x9,  #54", "lsl x13, x2, x11", "orr x14, x14, x13",
                "lsr  x11, x9,  #8",  "lsl x13, x2, x11", "orr x14, x14, x13",
                "lsr  x11, x9,  #26", "lsl x13, x2, x11", "orr x14, x14, x13",
                "umov x9,  v26.d[0]",      // x9 = s0|(s1<<32)
                "umov x10, v26.d[1]",      // x10 = s2|(s3<<32)
                "ror  x10, x10, #32",      // w1 = (s2<<32)|s3
                "lsr  x11, x10, #12", "lsl x13, x2, x11", "orr x14, x14, x13",
                "lsr  x11, x10, #30", "lsl x13, x2, x11", "orr x14, x14, x13",
                "lsr  x11, x10, #48", "lsl x13, x2, x11", "orr x14, x14, x13",
                "lsr  x11, x9,  #34", "lsl x13, x2, x11", "orr x14, x14, x13",
                "fmov d27, x14",
                "cnt  v27.8b, v27.8b",
                "addv b27, v27.8b",
                "umov w11, v27.b[0]",
                "cmp  w11, #10",
                "b.hs 17f",
                "orr  x9,  x14, x14, lsr #1",
                "and  x9,  x9,  #0x5555555555555555",
                "orr  x10, x9,  x9,  lsr #2",
                "and  x10, x10, #0x1111111111111111",
                "fmov d27, x9",
                "ins  v27.d[1], x10",
                "orr  x9,  x10, x10, lsr #4",
                "and  x9,  x9,  #0x0101010101010101",
                "orr  x10, x9,  x9,  lsr #8",
                "and  x10, x10, #0x0001000100010001",
                "orr  x14, x10, x10, lsr #16",
                "and  x14, x14, #0x0000000100000001",
                "add  x9,  x9,  x10",
                "add  x9,  x9,  x14",
                "fmov d28, x9",
                "cnt  v27.16b, v27.16b",
                "addv b27, v27.16b",
                "addv b28, v28.8b",
                "umov w9,  v27.b[0]",
                "umov w10, v28.b[0]",
                "add  w11, w11, w11, lsl #1",
                "add  w9,  w9,  w10",
                "add  w9,  w9,  w11, lsl #2",
                "cmp  w9,  #130",
                "b.hi 17f",
                "orr  x1,  x1,  x5",
                "17:",
                "cbnz x15, 16b",
                "str  x1,  [x27, #176]",
                "cbnz x1,  20f",
                // Miss: advance cur_ctr += 18 and continue loop
                "19:",
                "ldr  w10, [x27, #168]",
                "add  w10, w10, #18",
                "str  w10, [x27, #168]",
                "subs x28, x28, #1",
                "b.ne 2b",
                "b    21f",
                "20:",
                "sub  x28, x28, #1",
                "21:",
                in("x8") K.as_ptr(),
                in("x26") sw.as_mut_ptr(),
                in("x27") &mut ctx as *mut CtrFCtx,
                inout("x28") batches => rem_batches,
                out("x0") _, out("x1") _, out("x2") _, out("x3") _,
                out("x4") _, out("x5") _, out("x6") _, out("x7") _,
                out("x9") _, out("x10") _, out("x11") _, out("x12") _,
                out("x13") _, out("x14") _, out("x15") _,
                out("x16") _, out("x17") _,
                out("x20") _, out("x21") _, out("x22") _, out("x23") _,
                out("x24") _, out("x25") _,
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
        let ran_batches = batches - rem_batches;
        let ran = ran_batches * 18;
        blocks += ran;
        rem -= ran as u32;
        let mut mask = ctx.hmask;
        let hit_base = ctx.cur_ctr;
        while mask != 0 {
            let lane = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            // SAFETY: Each set bit identifies one of the 18 lanes written by asm.
            let state = unsafe { *hit_ptr.add(lane) };
            if on_hit(hit_base.wrapping_add(lane as u32), state) {
                return (true, blocks, hit_base.wrapping_add(18), rem);
            }
        }
        if ctx.hmask == 0 {
            cur = ctx.cur_ctr;
            break;
        }
        cur = hit_base.wrapping_add(18);
    }
    (false, blocks, cur, rem)
}

/// Prepare 4 NEON `ctrW` lanes for counters `ctr + base .. ctr + base + 3`,
/// reusing hoisted `su0_0`, `w1_c`, `w2_base`, `w3_c`, and `init_work`.
macro_rules! asm18_ctrw_prep4 {
    ($base:literal) => {
        concat!(
            "ldr w9, [x27, #168]\n", // cur_ctr
            "add w9,  w9, #",
            $base,
            "\n",
            "add w10, w9, #1\n",
            "add w11, w9, #2\n",
            "add w12, w9, #3\n",
            "lsl w9,  w9,  #8\n",
            "orr w9,  w9,  #0x80\n",
            "lsl w10, w10, #8\n",
            "orr w10, w10, #0x80\n",
            "lsl w11, w11, #8\n",
            "orr w11, w11, #0x80\n",
            "lsl w12, w12, #8\n",
            "orr w12, w12, #0x80\n",
            "ldp q28, q29, [x27, #64]\n", // su0_0, w1_c
            "ldp q26, q27, [x27, #96]\n", // w2_base, w3_c
            "mov v10.16b, v26.16b\n",
            "mov v14.16b, v26.16b\n",
            "mov v18.16b, v26.16b\n",
            "mov v22.16b, v26.16b\n",
            "ins v10.s[0], w9\n",
            "ins v14.s[0], w10\n",
            "ins v18.s[0], w11\n",
            "ins v22.s[0], w12\n",
            "mov v11.16b, v27.16b\n",
            "mov v15.16b, v27.16b\n",
            "mov v19.16b, v27.16b\n",
            "mov v23.16b, v27.16b\n",
            "mov v8.16b,  v28.16b\n",
            "mov v12.16b, v28.16b\n",
            "mov v16.16b, v28.16b\n",
            "mov v20.16b, v28.16b\n",
            "sha256su1 v8.4s,  v10.4s, v27.4s\n",
            "sha256su1 v12.4s, v14.4s, v27.4s\n",
            "sha256su1 v16.4s, v18.4s, v27.4s\n",
            "sha256su1 v20.4s, v22.4s, v27.4s\n",
            "mov v9.16b,  v29.16b\n",
            "mov v13.16b, v29.16b\n",
            "mov v17.16b, v29.16b\n",
            "mov v21.16b, v29.16b\n",
            "sha256su0 v9.4s,  v10.4s\n",
            "sha256su0 v13.4s, v14.4s\n",
            "sha256su0 v17.4s, v18.4s\n",
            "sha256su0 v21.4s, v22.4s\n",
            "sha256su1 v9.4s,  v27.4s, v8.4s\n",
            "sha256su1 v13.4s, v27.4s, v12.4s\n",
            "sha256su1 v17.4s, v27.4s, v16.4s\n",
            "sha256su1 v21.4s, v27.4s, v20.4s\n",
            "ldp q0, q1, [x27, #32]\n",
            "mov v2.16b, v0.16b\n",
            "mov v3.16b, v1.16b\n",
            "mov v4.16b, v0.16b\n",
            "mov v5.16b, v1.16b\n",
            "mov v6.16b, v0.16b\n",
            "mov v7.16b, v1.16b\n",
        )
    };
}

/// Finish 4 NEON `ctrW` lanes: add chain, run 27-digit SWAR check in registers,
/// and store to `out` ONLY when at least one lane hits target sum.
macro_rules! asm18_ctrw_finish4 {
    ($shift:literal, $out_off:literal, $skip_lbl:literal) => {
        concat!(
            "add v0.4s, v0.4s, v24.4s\n",
            "add v1.4s, v1.4s, v25.4s\n",
            "add v2.4s, v2.4s, v24.4s\n",
            "add v3.4s, v3.4s, v25.4s\n",
            "add v4.4s, v4.4s, v24.4s\n",
            "add v5.4s, v5.4s, v25.4s\n",
            "add v6.4s, v6.4s, v24.4s\n",
            "add v7.4s, v7.4s, v25.4s\n",
            "ldp x14, x15, [x27, #176]\n", // s4m_hi, SWAR_D
            // Lane 0
            "umov x9, v0.d[0]\n",
            "umov x10, v0.d[1]\n",
            "umov x11, v1.d[0]\n",
            "ror x9, x9, #32\n",
            "ror x10, x10, #32\n",
            "ror x11, x11, #32\n",
            "orr x11, x11, x14\n",
            "lsr x12, x9, #4\n",
            "and x13, x12, x15\n",
            "lsr x12, x12, #6\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "lsr x12, x10, #2\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "lsr x12, x10, #8\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "lsr x12, x11, #30\n",
            "and x12, x12, #0x3fffffff\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "lsr x12, x11, #36\n",
            "and x12, x12, #0x00ffffff\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "ldr x12, [x27, #192]\n",
            "mul x13, x13, x12\n",
            "lsr x13, x13, #48\n",
            "and x13, x13, #0xfff\n",
            "and x12, x9, #0xf\n",
            "lsl x12, x12, #2\n",
            "orr x12, x12, x10, lsr #62\n",
            "add x13, x13, x12\n",
            "and x12, x10, #0x3\n",
            "lsl x12, x12, #4\n",
            "orr x12, x12, x11, lsr #60\n",
            "add x13, x13, x12\n",
            "ldr w12, [x27, #160]\n",
            "cmp w13, w12\n",
            "cset x12, eq\n",
            "fmov d26, x12\n",
            // Lane 1
            "umov x9, v2.d[0]\n",
            "umov x10, v2.d[1]\n",
            "umov x11, v3.d[0]\n",
            "ror x9, x9, #32\n",
            "ror x10, x10, #32\n",
            "ror x11, x11, #32\n",
            "orr x11, x11, x14\n",
            "lsr x12, x9, #4\n",
            "and x13, x12, x15\n",
            "lsr x12, x12, #6\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "lsr x12, x10, #2\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "lsr x12, x10, #8\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "lsr x12, x11, #30\n",
            "and x12, x12, #0x3fffffff\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "lsr x12, x11, #36\n",
            "and x12, x12, #0x00ffffff\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "ldr x12, [x27, #192]\n",
            "mul x13, x13, x12\n",
            "lsr x13, x13, #48\n",
            "and x13, x13, #0xfff\n",
            "and x12, x9, #0xf\n",
            "lsl x12, x12, #2\n",
            "orr x12, x12, x10, lsr #62\n",
            "add x13, x13, x12\n",
            "and x12, x10, #0x3\n",
            "lsl x12, x12, #4\n",
            "orr x12, x12, x11, lsr #60\n",
            "add x13, x13, x12\n",
            "ldr w12, [x27, #160]\n",
            "cmp w13, w12\n",
            "cset x12, eq\n",
            "fmov x13, d26\n",
            "orr x13, x13, x12, lsl #1\n",
            "fmov d26, x13\n",
            // Lane 2
            "umov x9, v4.d[0]\n",
            "umov x10, v4.d[1]\n",
            "umov x11, v5.d[0]\n",
            "ror x9, x9, #32\n",
            "ror x10, x10, #32\n",
            "ror x11, x11, #32\n",
            "orr x11, x11, x14\n",
            "lsr x12, x9, #4\n",
            "and x13, x12, x15\n",
            "lsr x12, x12, #6\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "lsr x12, x10, #2\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "lsr x12, x10, #8\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "lsr x12, x11, #30\n",
            "and x12, x12, #0x3fffffff\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "lsr x12, x11, #36\n",
            "and x12, x12, #0x00ffffff\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "ldr x12, [x27, #192]\n",
            "mul x13, x13, x12\n",
            "lsr x13, x13, #48\n",
            "and x13, x13, #0xfff\n",
            "and x12, x9, #0xf\n",
            "lsl x12, x12, #2\n",
            "orr x12, x12, x10, lsr #62\n",
            "add x13, x13, x12\n",
            "and x12, x10, #0x3\n",
            "lsl x12, x12, #4\n",
            "orr x12, x12, x11, lsr #60\n",
            "add x13, x13, x12\n",
            "ldr w12, [x27, #160]\n",
            "cmp w13, w12\n",
            "cset x12, eq\n",
            "fmov x13, d26\n",
            "orr x13, x13, x12, lsl #2\n",
            "fmov d26, x13\n",
            // Lane 3
            "umov x9, v6.d[0]\n",
            "umov x10, v6.d[1]\n",
            "umov x11, v7.d[0]\n",
            "ror x9, x9, #32\n",
            "ror x10, x10, #32\n",
            "ror x11, x11, #32\n",
            "orr x11, x11, x14\n",
            "lsr x12, x9, #4\n",
            "and x13, x12, x15\n",
            "lsr x12, x12, #6\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "lsr x12, x10, #2\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "lsr x12, x10, #8\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "lsr x12, x11, #30\n",
            "and x12, x12, #0x3fffffff\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "lsr x12, x11, #36\n",
            "and x12, x12, #0x00ffffff\n",
            "and x12, x12, x15\n",
            "add x13, x13, x12\n",
            "ldr x12, [x27, #192]\n",
            "mul x13, x13, x12\n",
            "lsr x13, x13, #48\n",
            "and x13, x13, #0xfff\n",
            "and x12, x9, #0xf\n",
            "lsl x12, x12, #2\n",
            "orr x12, x12, x10, lsr #62\n",
            "add x13, x13, x12\n",
            "and x12, x10, #0x3\n",
            "lsl x12, x12, #4\n",
            "orr x12, x12, x11, lsr #60\n",
            "add x13, x13, x12\n",
            "ldr w12, [x27, #160]\n",
            "cmp w13, w12\n",
            "cset x12, eq\n",
            "fmov x13, d26\n",
            "orr x13, x13, x12, lsl #3\n",
            "cbz x13, ",
            $skip_lbl,
            "f\n",
            "ldr x14, [x27, #200]\n", // hmask
            "orr x14, x14, x13, lsl #",
            $shift,
            "\n",
            "str x14, [x27, #200]\n",
            "ldr x14, [x27, #144]\n", // out_ptr
            "add x14, x14, #",
            $out_off,
            "\n",
            "stp q0, q1, [x14, #0]\n",
            "stp q2, q3, [x14, #32]\n",
            "stp q4, q5, [x14, #64]\n",
            "stp q6, q7, [x14, #96]\n",
            $skip_lbl,
            ":\n",
        )
    };
}

/// Fused in-assembly 18-lane `ctrW` scanner (`4x4 NEON + 2 Scalar`, Prefix8 56 rounds)
/// with in-register 64-bit SWAR 27-digit sum filtering on all 18 lanes.
#[inline(never)]
#[target_feature(enable = "sha2")]
#[allow(clippy::too_many_arguments)]
pub(super) fn ctr_w_scan_18x(
    prefix: &Prefix8,
    template: &Block,
    first: u32,
    count: u32,
    state4_mask: u32,
    target_27: u32,
    on_state: &mut impl FnMut(u32, State) -> bool,
) -> (bool, u64, u32, u32) {
    let mut rem = count;
    let mut cur = first;
    let mut blocks = 0u64;
    if rem < 18 {
        return (false, 0, cur, rem);
    }

    let chain0 = load4(&[
        prefix.chain[0],
        prefix.chain[1],
        prefix.chain[2],
        prefix.chain[3],
    ]);
    let chain1 = load4(&[
        prefix.chain[4],
        prefix.chain[5],
        prefix.chain[6],
        prefix.chain[7],
    ]);
    let work0 = load4(&[
        prefix.work[0],
        prefix.work[1],
        prefix.work[2],
        prefix.work[3],
    ]);
    let work1 = load4(&[
        prefix.work[4],
        prefix.work[5],
        prefix.work[6],
        prefix.work[7],
    ]);
    let w0_c = load4(&[template[0], template[1], template[2], template[3]]);
    let w1_c = load4(&[template[4], template[5], template[6], template[7]]);
    let w2_base = load4(&[0, template[9], template[10], template[11]]);
    let w3_c = load4(&[template[12], template[13], template[14], template[15]]);
    let su0_0 = vsha256su0q_u32(w0_c, w1_c);
    let k3 = unsafe { vld1q_u32(K.as_ptr().add(12)) };
    let kp3 = vaddq_u32(w3_c, k3);

    const SWAR_D: u64 = 0x003f_03f0_3f03_f03f;
    const SWAR_L: u64 = 0x0001_0010_0100_1001;

    #[repr(C, align(16))]
    struct CtrWCtx {
        chain0: Vector,        // 0
        chain1: Vector,        // 16
        work0: Vector,         // 32
        work1: Vector,         // 48
        su0_0: Vector,         // 64
        w1_c: Vector,          // 80
        w2_base: Vector,       // 96
        w3_c: Vector,          // 112
        kp3: Vector,           // 128
        out_ptr: *mut State,   // 144
        tpl_ptr: *const Block, // 152
        target: u32,           // 160
        _pad0: u32,            // 164
        cur_ctr: u32,          // 168
        _pad1: u32,            // 172
        s4m_hi: u64,           // 176
        swar_d: u64,           // 184
        swar_l: u64,           // 192
        hmask: u64,            // 200
    }
    const _: () = {
        assert!(std::mem::offset_of!(CtrWCtx, chain0) == 0);
        assert!(std::mem::offset_of!(CtrWCtx, chain1) == 16);
        assert!(std::mem::offset_of!(CtrWCtx, work0) == 32);
        assert!(std::mem::offset_of!(CtrWCtx, work1) == 48);
        assert!(std::mem::offset_of!(CtrWCtx, su0_0) == 64);
        assert!(std::mem::offset_of!(CtrWCtx, w1_c) == 80);
        assert!(std::mem::offset_of!(CtrWCtx, w2_base) == 96);
        assert!(std::mem::offset_of!(CtrWCtx, w3_c) == 112);
        assert!(std::mem::offset_of!(CtrWCtx, kp3) == 128);
        assert!(std::mem::offset_of!(CtrWCtx, out_ptr) == 144);
        assert!(std::mem::offset_of!(CtrWCtx, tpl_ptr) == 152);
        assert!(std::mem::offset_of!(CtrWCtx, target) == 160);
        assert!(std::mem::offset_of!(CtrWCtx, cur_ctr) == 168);
        assert!(std::mem::offset_of!(CtrWCtx, s4m_hi) == 176);
        assert!(std::mem::offset_of!(CtrWCtx, swar_d) == 184);
        assert!(std::mem::offset_of!(CtrWCtx, swar_l) == 192);
        assert!(std::mem::offset_of!(CtrWCtx, hmask) == 200);
    };

    let mut hit_states = [[0u32; 8]; 18];
    let hit_ptr = hit_states.as_mut_ptr();
    let mut ctx = CtrWCtx {
        chain0,
        chain1,
        work0,
        work1,
        su0_0,
        w1_c,
        w2_base,
        w3_c,
        kp3,
        out_ptr: hit_ptr,
        tpl_ptr: template,
        target: target_27,
        _pad0: 0,
        cur_ctr: cur,
        _pad1: 0,
        s4m_hi: u64::from(state4_mask) << 32,
        swar_d: SWAR_D,
        swar_l: SWAR_L,
        hmask: 0,
    };
    let mut sw = [0u32; 32];

    while rem >= 18 {
        let batches = u64::from(rem / 18);
        let rem_batches: u64;
        ctx.cur_ctr = cur;
        ctx.hmask = 0;
        unsafe {
            asm!(
                "ldp q24, q25, [x27, #0]", // chain0, chain1
                "2:",
                "str xzr, [x27, #200]",    // hmask = 0
                "ldr x9,  [x27, #152]",    // tpl_ptr
                "ldp q8,  q9,  [x9, #0]",
                "ldp q10, q11, [x9, #32]",
                "stp q8,  q9,  [x26, #0]",  "stp q10, q11, [x26, #32]",
                "stp q8,  q9,  [x26, #64]", "stp q10, q11, [x26, #96]",
                "ldr w10, [x27, #168]",    // cur_ctr
                "add w11, w10, #16", "lsl w11, w11, #8", "orr w11, w11, #0x80",
                "add w12, w10, #17", "lsl w12, w12, #8", "orr w12, w12, #0x80",
                "str w11, [x26, #32]",     // sw_a[8]
                "str w12, [x26, #96]",     // sw_b[8]
                "ldp w0,  w1,  [x27, #32]", "ldp w2,  w3,  [x27, #40]",
                "ldp w4,  w5,  [x27, #48]", "ldp w6,  w7,  [x27, #56]",
                "mov w16, w0", "mov w17, w1", "mov w20, w2", "mov w21, w3",
                "mov w22, w4", "mov w23, w5", "mov w24, w6", "mov w25, w7",
                // Batch 0 (lanes 0..3) + scalar rounds 8..21
                asm18_ctrw_prep4!(0),
                asm18_p8_batch0!(),
                asm18_ctrw_finish4!(0, 0, 10),
                // Batch 1 (lanes 4..7) + scalar rounds 22..35
                asm18_ctrw_prep4!(4),
                asm18_p8_batch1!(),
                asm18_ctrw_finish4!(4, 128, 11),
                // Batch 2 (lanes 8..11) + scalar rounds 36..49
                asm18_ctrw_prep4!(8),
                asm18_p8_batch2!(),
                asm18_ctrw_finish4!(8, 256, 12),
                // Batch 3 (lanes 12..15) + scalar rounds 50..63
                asm18_ctrw_prep4!(12),
                asm18_p8_batch3!(),
                asm18_ctrw_finish4!(12, 384, 13),
                // Add chain[0..6] to Scalar A & B and check 27-digit SWAR sum directly in GPRs
                "ldp w9,  w10, [x27, #0]",  "ldp w11, w12, [x27, #8]",
                "add w0,  w0,  w9",  "add w1,  w1,  w10", "add w2,  w2,  w11", "add w3,  w3,  w12",
                "add w16, w16, w9",  "add w17, w17, w10", "add w20, w20, w11", "add w21, w21, w12",
                "ldp w9,  w10, [x27, #16]",
                "add w4,  w4,  w9",  "add w5,  w5,  w10",
                "add w22, w22, w9",  "add w23, w23, w10",
                "ldp x14, x15, [x27, #176]", // s4m_hi, SWAR_D
                // Scalar A SWAR check (w0..w5)
                "orr x9,  x1, x0, lsl #32",
                "orr x10, x3, x2, lsl #32",
                "orr x11, x5, x4, lsl #32",
                "orr x11, x11, x14",
                "lsr x12, x9,  #4",  "and x13, x12, x15", "lsr x12, x12, #6", "and x12, x12, x15", "add x13, x13, x12",
                "lsr x12, x10, #2",  "and x12, x12, x15", "add x13, x13, x12",
                "lsr x12, x10, #8",  "and x12, x12, x15", "add x13, x13, x12",
                "lsr x12, x11, #30", "and x12, x12, #0x3fffffff", "and x12, x12, x15", "add x13, x13, x12",
                "lsr x12, x11, #36", "and x12, x12, #0x00ffffff", "and x12, x12, x15", "add x13, x13, x12",
                "ldr x12, [x27, #192]", "mul x13, x13, x12", "lsr x13, x13, #48", "and x13, x13, #0xfff",
                "and x12, x9,  #0xf", "lsl x12, x12, #2", "orr x12, x12, x10, lsr #62", "add x13, x13, x12",
                "and x12, x10, #0x3", "lsl x12, x12, #4", "orr x12, x12, x11, lsr #60", "add x13, x13, x12",
                "ldr w12, [x27, #160]", "cmp w13, w12", "cset x12, eq",
                "fmov d26, x12",
                // Scalar B SWAR check (w16,w17,w20..w23)
                "orr x9,  x17, x16, lsl #32",
                "orr x10, x21, x20, lsl #32",
                "orr x11, x23, x22, lsl #32",
                "orr x11, x11, x14",
                "lsr x12, x9,  #4",  "and x13, x12, x15", "lsr x12, x12, #6", "and x12, x12, x15", "add x13, x13, x12",
                "lsr x12, x10, #2",  "and x12, x12, x15", "add x13, x13, x12",
                "lsr x12, x10, #8",  "and x12, x12, x15", "add x13, x13, x12",
                "lsr x12, x11, #30", "and x12, x12, #0x3fffffff", "and x12, x12, x15", "add x13, x13, x12",
                "lsr x12, x11, #36", "and x12, x12, #0x00ffffff", "and x12, x12, x15", "add x13, x13, x12",
                "ldr x12, [x27, #192]", "mul x13, x13, x12", "lsr x13, x13, #48", "and x13, x13, #0xfff",
                "and x12, x9,  #0xf", "lsl x12, x12, #2", "orr x12, x12, x10, lsr #62", "add x13, x13, x12",
                "and x12, x10, #0x3", "lsl x12, x12, #4", "orr x12, x12, x11, lsr #60", "add x13, x13, x12",
                "ldr w12, [x27, #160]", "cmp w13, w12", "cset x12, eq",
                "fmov x13, d26", "orr x13, x13, x12, lsl #1",
                "cbz x13, 14f",
                "ldr x14, [x27, #200]",
                "orr x14, x14, x13, lsl #16",
                "str x14, [x27, #200]",
                "ldp w9, w10, [x27, #24]",
                "add w6,  w6,  w9",  "add w7,  w7,  w10",
                "add w24, w24, w9",  "add w25, w25, w10",
                "ldr x14, [x27, #144]",
                "add x14, x14, #512",
                "stp w0,  w1,  [x14, #0]",  "stp w2,  w3,  [x14, #8]",
                "stp w4,  w5,  [x14, #16]", "stp w6,  w7,  [x14, #24]",
                "stp w16, w17, [x14, #32]", "stp w20, w21, [x14, #40]",
                "stp w22, w23, [x14, #48]", "stp w24, w25, [x14, #56]",
                "14:",
                "ldr x15, [x27, #200]",
                "cbnz x15, 20f",
                "ldr  w10, [x27, #168]",
                "add  w10, w10, #18",
                "str  w10, [x27, #168]",
                "subs x28, x28, #1",
                "b.ne 2b",
                "b    21f",
                "20:",
                "sub  x28, x28, #1",
                "21:",
                in("x8") K.as_ptr(),
                in("x26") sw.as_mut_ptr(),
                in("x27") &mut ctx as *mut CtrWCtx,
                inout("x28") batches => rem_batches,
                out("x0") _, out("x1") _, out("x2") _, out("x3") _,
                out("x4") _, out("x5") _, out("x6") _, out("x7") _,
                out("x9") _, out("x10") _, out("x11") _, out("x12") _,
                out("x13") _, out("x14") _, out("x15") _,
                out("x16") _, out("x17") _,
                out("x20") _, out("x21") _, out("x22") _, out("x23") _,
                out("x24") _, out("x25") _,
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
        let ran_batches = batches - rem_batches;
        let ran = ran_batches * 18;
        blocks += ran;
        rem -= ran as u32;
        let mut mask = ctx.hmask;
        let hit_base = ctx.cur_ctr;
        while mask != 0 {
            let lane = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            // SAFETY: Each set bit identifies one of the 18 lanes written by asm.
            let mut full = unsafe { *hit_ptr.add(lane) };
            full[4] |= state4_mask;
            if on_state(hit_base.wrapping_add(lane as u32), full) {
                return (true, blocks, hit_base.wrapping_add(18), rem);
            }
        }
        if ctx.hmask == 0 {
            cur = ctx.cur_ctr;
            break;
        }
        cur = hit_base.wrapping_add(18);
    }
    (false, blocks, cur, rem)
}
