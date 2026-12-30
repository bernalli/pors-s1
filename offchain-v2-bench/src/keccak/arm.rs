// SPDX-License-Identifier: MIT
//! Two-lane ARMv8.2-SHA3 (`FEAT_SHA3`) NEON Keccak-f[1600] kernels.
//!
//! Each `uint64x2_t` holds one lane of two independent Keccak-f[1600] states.
//! In-place Rho+Pi and row-wise Chi avoid a second 25-lane state. Register
//! allocation and spills of temporaries depend on the compiler.
//! Hot PORS-S1 kernels (`wots_chain_2x`, `ctr_f_scan_2x`, `ctr_w_scan_2x`,
//! `pors_leaf_batch_2x`, `merkle_node_pair_2x`) additionally exploit Round-0 sparsity,
//! precomputed Round-0 invariants, and Row-0-only Round 23.
//!
//! Callers reach these functions only after verifying `is_aarch64_feature_detected!("sha3")`.

#![allow(unsafe_code)]

use std::arch::aarch64::*;
use std::arch::asm;

use super::RC;

/// Zero-spill ARMv8.2-SHA3 (`FEAT_SHA3`) 2x NEON Keccak-f[1600] round macro.
/// State lives permanently in `v0..v24`; temps use `v25..v30`; round constant
/// is streamed via `ld1r {v31.2d}, [rc], #8`. Zero stack spills.
macro_rules! asm_keccak_round_body {
    () => {
        // Theta: c0..c4 -> v25..v29
        "eor3 v25.16b, v0.16b, v5.16b, v10.16b\n\
         eor3 v26.16b, v1.16b, v6.16b, v11.16b\n\
         eor3 v27.16b, v2.16b, v7.16b, v12.16b\n\
         eor3 v28.16b, v3.16b, v8.16b, v13.16b\n\
         eor3 v29.16b, v4.16b, v9.16b, v14.16b\n\
         eor3 v25.16b, v25.16b, v15.16b, v20.16b\n\
         eor3 v26.16b, v26.16b, v16.16b, v21.16b\n\
         eor3 v27.16b, v27.16b, v17.16b, v22.16b\n\
         eor3 v28.16b, v28.16b, v18.16b, v23.16b\n\
         eor3 v29.16b, v29.16b, v19.16b, v24.16b\n\
         rax1 v30.2d, v29.2d, v26.2d\n\
         rax1 v31.2d, v25.2d, v27.2d\n\
         rax1 v25.2d, v28.2d, v25.2d\n\
         rax1 v28.2d, v26.2d, v28.2d\n\
         rax1 v26.2d, v27.2d, v29.2d\n\
         eor  v0.16b, v0.16b, v30.16b\n\
         xar  v27.2d, v6.2d,  v31.2d, #20\n\
         xar  v6.2d,  v9.2d,  v25.2d, #44\n\
         xar  v9.2d,  v22.2d, v28.2d, #3\n\
         xar  v22.2d, v14.2d, v25.2d, #25\n\
         xar  v14.2d, v20.2d, v30.2d, #46\n\
         xar  v20.2d, v2.2d,  v28.2d, #2\n\
         xar  v2.2d,  v12.2d, v28.2d, #21\n\
         xar  v12.2d, v13.2d, v26.2d, #39\n\
         xar  v13.2d, v19.2d, v25.2d, #56\n\
         xar  v19.2d, v23.2d, v26.2d, #8\n\
         xar  v23.2d, v15.2d, v30.2d, #23\n\
         xar  v15.2d, v4.2d,  v25.2d, #37\n\
         xar  v4.2d,  v24.2d, v25.2d, #50\n\
         xar  v24.2d, v21.2d, v31.2d, #62\n\
         xar  v21.2d, v8.2d,  v26.2d, #9\n\
         xar  v8.2d,  v16.2d, v31.2d, #19\n\
         xar  v16.2d, v5.2d,  v30.2d, #28\n\
         xar  v5.2d,  v3.2d,  v26.2d, #36\n\
         xar  v3.2d,  v18.2d, v26.2d, #43\n\
         xar  v18.2d, v17.2d, v28.2d, #49\n\
         xar  v17.2d, v11.2d, v31.2d, #54\n\
         xar  v11.2d, v7.2d,  v28.2d, #58\n\
         xar  v7.2d,  v10.2d, v30.2d, #61\n\
         xar  v10.2d, v1.2d,  v31.2d, #63\n\
         ld1r {{v31.2d}}, [{rc}], #8\n\
         mov  v25.16b, v0.16b\n\
         bcax v0.16b,  v25.16b, v2.16b,  v27.16b\n\
         bcax v1.16b,  v27.16b, v3.16b,  v2.16b\n\
         bcax v2.16b,  v2.16b,  v4.16b,  v3.16b\n\
         bcax v3.16b,  v3.16b,  v25.16b, v4.16b\n\
         bcax v4.16b,  v4.16b,  v27.16b, v25.16b\n\
         eor  v0.16b,  v0.16b,  v31.16b\n\
         mov  v25.16b, v5.16b\n\
         mov  v26.16b, v6.16b\n\
         bcax v5.16b,  v25.16b, v7.16b,  v26.16b\n\
         bcax v6.16b,  v26.16b, v8.16b,  v7.16b\n\
         bcax v7.16b,  v7.16b,  v9.16b,  v8.16b\n\
         bcax v8.16b,  v8.16b,  v25.16b, v9.16b\n\
         bcax v9.16b,  v9.16b,  v26.16b, v25.16b\n\
         mov  v25.16b, v10.16b\n\
         mov  v26.16b, v11.16b\n\
         bcax v10.16b, v25.16b, v12.16b, v26.16b\n\
         bcax v11.16b, v26.16b, v13.16b, v12.16b\n\
         bcax v12.16b, v12.16b, v14.16b, v13.16b\n\
         bcax v13.16b, v13.16b, v25.16b, v14.16b\n\
         bcax v14.16b, v14.16b, v26.16b, v25.16b\n\
         mov  v25.16b, v15.16b\n\
         mov  v26.16b, v16.16b\n\
         bcax v15.16b, v25.16b, v17.16b, v26.16b\n\
         bcax v16.16b, v26.16b, v18.16b, v17.16b\n\
         bcax v17.16b, v17.16b, v19.16b, v18.16b\n\
         bcax v18.16b, v18.16b, v25.16b, v19.16b\n\
         bcax v19.16b, v19.16b, v26.16b, v25.16b\n\
         mov  v25.16b, v20.16b\n\
         mov  v26.16b, v21.16b\n\
         bcax v20.16b, v25.16b, v22.16b, v26.16b\n\
         bcax v21.16b, v26.16b, v23.16b, v22.16b\n\
         bcax v22.16b, v22.16b, v24.16b, v23.16b\n\
         bcax v23.16b, v23.16b, v25.16b, v24.16b\n\
         bcax v24.16b, v24.16b, v26.16b, v25.16b\n"
    };
}

/// Complete Round-0 Chi + Iota(RC[0]), run rounds 1..=22 (2x unrolled, 11 iters),
/// then Row-0-only Round 23 producing `(out0, out1, out2)` in `(v0, v1, v2)`.
macro_rules! asm_r0_chi_through_r23_out3 {
    () => {
        concat!(
            // Round 0 Chi + Iota(RC[0])
            "ld1r {{v31.2d}}, [{rc}], #8\n\
             mov  v25.16b, v0.16b\n\
             mov  v26.16b, v1.16b\n\
             bcax v0.16b,  v25.16b, v2.16b,  v26.16b\n\
             bcax v1.16b,  v26.16b, v3.16b,  v2.16b\n\
             bcax v2.16b,  v2.16b,  v4.16b,  v3.16b\n\
             bcax v3.16b,  v3.16b,  v25.16b, v4.16b\n\
             bcax v4.16b,  v4.16b,  v26.16b, v25.16b\n\
             eor  v0.16b,  v0.16b,  v31.16b\n\
             mov  v25.16b, v5.16b\n\
             mov  v26.16b, v6.16b\n\
             bcax v5.16b,  v25.16b, v7.16b,  v26.16b\n\
             bcax v6.16b,  v26.16b, v8.16b,  v7.16b\n\
             bcax v7.16b,  v7.16b,  v9.16b,  v8.16b\n\
             bcax v8.16b,  v8.16b,  v25.16b, v9.16b\n\
             bcax v9.16b,  v9.16b,  v26.16b, v25.16b\n\
             mov  v25.16b, v10.16b\n\
             mov  v26.16b, v11.16b\n\
             bcax v10.16b, v25.16b, v12.16b, v26.16b\n\
             bcax v11.16b, v26.16b, v13.16b, v12.16b\n\
             bcax v12.16b, v12.16b, v14.16b, v13.16b\n\
             bcax v13.16b, v13.16b, v25.16b, v14.16b\n\
             bcax v14.16b, v14.16b, v26.16b, v25.16b\n\
             mov  v25.16b, v15.16b\n\
             mov  v26.16b, v16.16b\n\
             bcax v15.16b, v25.16b, v17.16b, v26.16b\n\
             bcax v16.16b, v26.16b, v18.16b, v17.16b\n\
             bcax v17.16b, v17.16b, v19.16b, v18.16b\n\
             bcax v18.16b, v18.16b, v25.16b, v19.16b\n\
             bcax v19.16b, v19.16b, v26.16b, v25.16b\n\
             mov  v25.16b, v20.16b\n\
             mov  v26.16b, v21.16b\n\
             bcax v20.16b, v25.16b, v22.16b, v26.16b\n\
             bcax v21.16b, v26.16b, v23.16b, v22.16b\n\
             bcax v22.16b, v22.16b, v24.16b, v23.16b\n\
             bcax v23.16b, v23.16b, v25.16b, v24.16b\n\
             bcax v24.16b, v24.16b, v26.16b, v25.16b\n\
             mov  {cnt}, #11\n\
             1:\n",
            asm_keccak_round_body!(),
            asm_keccak_round_body!(),
            "subs {cnt}, {cnt}, #1\n\
             b.ne 1b\n\
             eor3 v25.16b, v0.16b, v5.16b, v10.16b\n\
             eor3 v26.16b, v1.16b, v6.16b, v11.16b\n\
             eor3 v27.16b, v2.16b, v7.16b, v12.16b\n\
             eor3 v28.16b, v3.16b, v8.16b, v13.16b\n\
             eor3 v29.16b, v4.16b, v9.16b, v14.16b\n\
             eor3 v25.16b, v25.16b, v15.16b, v20.16b\n\
             eor3 v26.16b, v26.16b, v16.16b, v21.16b\n\
             eor3 v27.16b, v27.16b, v17.16b, v22.16b\n\
             eor3 v28.16b, v28.16b, v18.16b, v23.16b\n\
             eor3 v29.16b, v29.16b, v19.16b, v24.16b\n\
             rax1 v30.2d, v29.2d, v26.2d\n\
             rax1 v31.2d, v25.2d, v27.2d\n\
             rax1 v25.2d, v28.2d, v25.2d\n\
             rax1 v28.2d, v26.2d, v28.2d\n\
             rax1 v26.2d, v27.2d, v29.2d\n\
             eor  v4.16b, v0.16b,  v30.16b\n\
             xar  v5.2d,  v6.2d,   v31.2d, #20\n\
             xar  v6.2d,  v12.2d,  v28.2d, #21\n\
             xar  v7.2d,  v18.2d,  v26.2d, #43\n\
             xar  v8.2d,  v24.2d,  v25.2d, #50\n\
             ld1r {{v31.2d}}, [{rc}]\n\
             bcax v0.16b, v4.16b, v6.16b, v5.16b\n\
             eor  v0.16b, v0.16b, v31.16b\n\
             bcax v1.16b, v5.16b, v7.16b, v6.16b\n\
             bcax v2.16b, v6.16b, v8.16b, v7.16b\n",
        )
    };
}

/// Full 24-round zero-spill 2x NEON Keccak-f[1600] in-place on `a`.
#[inline]
#[target_feature(enable = "neon,sha3")]
unsafe fn permute_2x_vec_asm(a: &mut [uint64x2_t; 25]) {
    unsafe {
        asm!(
            "ldp q0,  q1,  [{st}, #0]",
            "ldp q2,  q3,  [{st}, #32]",
            "ldp q4,  q5,  [{st}, #64]",
            "ldp q6,  q7,  [{st}, #96]",
            "ldp q8,  q9,  [{st}, #128]",
            "ldp q10, q11, [{st}, #160]",
            "ldp q12, q13, [{st}, #192]",
            "ldp q14, q15, [{st}, #224]",
            "ldp q16, q17, [{st}, #256]",
            "ldp q18, q19, [{st}, #288]",
            "ldp q20, q21, [{st}, #320]",
            "ldp q22, q23, [{st}, #352]",
            "ldr q24,      [{st}, #384]",
            "1:",
            asm_keccak_round_body!(),
            asm_keccak_round_body!(),
            "subs {cnt}, {cnt}, #1",
            "b.ne 1b",
            "stp q0,  q1,  [{st}, #0]",
            "stp q2,  q3,  [{st}, #32]",
            "stp q4,  q5,  [{st}, #64]",
            "stp q6,  q7,  [{st}, #96]",
            "stp q8,  q9,  [{st}, #128]",
            "stp q10, q11, [{st}, #160]",
            "stp q12, q13, [{st}, #192]",
            "stp q14, q15, [{st}, #224]",
            "stp q16, q17, [{st}, #256]",
            "stp q18, q19, [{st}, #288]",
            "stp q20, q21, [{st}, #320]",
            "stp q22, q23, [{st}, #352]",
            "str q24,      [{st}, #384]",
            st = in(reg) a.as_mut_ptr(),
            rc = inout(reg) RC.as_ptr() => _,
            cnt = inout(reg) 12u64 => _,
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

/// Zero-stack-roundtrip sparse Round-0 + Rounds 1..22 + Row-0-only Round 23
/// for inputs where lanes `8..16` and `17..25` are all zero and `a[16] = pad16`
/// (input lengths `<= 62` bytes: WOTS chain, PORS leaf).
#[inline]
#[target_feature(enable = "neon,sha3")]
#[allow(clippy::too_many_arguments)]
unsafe fn permute_sparse8_out3(
    i0: uint64x2_t,
    i1: uint64x2_t,
    i2: uint64x2_t,
    i3: uint64x2_t,
    i4: uint64x2_t,
    i5: uint64x2_t,
    i6: uint64x2_t,
    i7: uint64x2_t,
    pad16: uint64x2_t,
    _zero: uint64x2_t,
) -> (uint64x2_t, uint64x2_t, uint64x2_t) {
    let (out0, out1, out2): (uint64x2_t, uint64x2_t, uint64x2_t);
    unsafe {
        asm!(
            // Sparse Round 0 Theta: c0..c4 -> v25..v29
            "eor  v25.16b, v0.16b, v5.16b",
            "eor3 v26.16b, v1.16b, v6.16b, v24.16b",
            "eor  v27.16b, v2.16b, v7.16b",
            "mov  v28.16b, v3.16b",
            "mov  v29.16b, v4.16b",
            // d0=v30, d1=v31, d4=v25, d2=v28, d3=v26
            "rax1 v30.2d,  v29.2d, v26.2d",
            "rax1 v31.2d,  v25.2d, v27.2d",
            "rax1 v25.2d,  v28.2d, v25.2d",
            "rax1 v28.2d,  v26.2d, v28.2d",
            "rax1 v26.2d,  v27.2d, v29.2d",
            // Sparse Round 0 Rho+Pi directly into v0..v24
            "xar  v20.2d,  v2.2d,  v28.2d, #2",
            "xar  v15.2d,  v4.2d,  v25.2d, #37",
            "xar  v16.2d,  v5.2d,  v30.2d, #28",
            "xar  v10.2d,  v1.2d,  v31.2d, #63",
            "xar  v11.2d,  v7.2d,  v28.2d, #58",
            "xar  v5.2d,   v3.2d,  v26.2d, #36",
            "xar  v1.2d,   v6.2d,  v31.2d, #20",
            "eor  v0.16b,  v0.16b, v30.16b",
            "xar  v8.2d,   v24.2d, v31.2d, #19",
            "eor  v27.16b, v27.16b, v27.16b",
            "xar  v21.2d,  v27.2d, v26.2d, #9",
            "xar  v6.2d,   v27.2d, v25.2d, #44",
            "xar  v7.2d,   v27.2d, v30.2d, #61",
            "xar  v17.2d,  v27.2d, v31.2d, #54",
            "xar  v2.2d,   v27.2d, v28.2d, #21",
            "xar  v12.2d,  v27.2d, v26.2d, #39",
            "xar  v22.2d,  v27.2d, v25.2d, #25",
            "xar  v23.2d,  v27.2d, v30.2d, #23",
            "xar  v18.2d,  v27.2d, v28.2d, #49",
            "xar  v3.2d,   v27.2d, v26.2d, #43",
            "xar  v13.2d,  v27.2d, v25.2d, #56",
            "xar  v14.2d,  v27.2d, v30.2d, #46",
            "xar  v24.2d,  v27.2d, v31.2d, #62",
            "xar  v9.2d,   v27.2d, v28.2d, #3",
            "xar  v19.2d,  v27.2d, v26.2d, #8",
            "xar  v4.2d,   v27.2d, v25.2d, #50",
            asm_r0_chi_through_r23_out3!(),
            rc = inout(reg) RC.as_ptr() => _,
            cnt = out(reg) _,
            inout("v0") i0 => out0,
            inout("v1") i1 => out1,
            inout("v2") i2 => out2,
            inout("v3") i3 => _,
            inout("v4") i4 => _,
            inout("v5") i5 => _,
            inout("v6") i6 => _,
            inout("v7") i7 => _,
            inout("v24") pad16 => _,
            out("v8") _, out("v9") _, out("v10") _, out("v11") _,
            out("v12") _, out("v13") _, out("v14") _, out("v15") _,
            out("v16") _, out("v17") _, out("v18") _, out("v19") _,
            out("v20") _, out("v21") _, out("v22") _, out("v23") _,
            out("v25") _, out("v26") _, out("v27") _, out("v28") _,
            out("v29") _, out("v30") _, out("v31") _,
            options(nostack, readonly),
        );
    }
    (out0, out1, out2)
}

/// Zero-stack-roundtrip sparse Round-0 + Rounds 1..22 + Row-0-only Round 23
/// for inputs where lanes `11..16` and `17..25` are zero and `a[16] = pad16`
/// (input lengths `<= 86` bytes: PORS secret 74 B, Merkle node 82 B).
#[inline]
#[target_feature(enable = "neon,sha3")]
#[allow(clippy::too_many_arguments)]
unsafe fn permute_sparse11_out3(
    i0: uint64x2_t,
    i1: uint64x2_t,
    i2: uint64x2_t,
    i3: uint64x2_t,
    i4: uint64x2_t,
    i5: uint64x2_t,
    i6: uint64x2_t,
    i7: uint64x2_t,
    i8: uint64x2_t,
    i9: uint64x2_t,
    i10: uint64x2_t,
    pad16: uint64x2_t,
    _zero: uint64x2_t,
) -> (uint64x2_t, uint64x2_t, uint64x2_t) {
    let (out0, out1, out2): (uint64x2_t, uint64x2_t, uint64x2_t);
    unsafe {
        asm!(
            // Sparse Round 0 Theta: c0..c4 -> v25..v29
            "eor3 v25.16b, v0.16b, v5.16b, v10.16b",
            "eor3 v26.16b, v1.16b, v6.16b, v24.16b",
            "eor  v27.16b, v2.16b, v7.16b",
            "eor  v28.16b, v3.16b, v8.16b",
            "eor  v29.16b, v4.16b, v9.16b",
            // d0=v30, d1=v31, d4=v25, d2=v28, d3=v26
            "rax1 v30.2d,  v29.2d, v26.2d",
            "rax1 v31.2d,  v25.2d, v27.2d",
            "rax1 v25.2d,  v28.2d, v25.2d",
            "rax1 v28.2d,  v26.2d, v28.2d",
            "rax1 v26.2d,  v27.2d, v29.2d",
            // Sparse Round 0 Rho+Pi directly into v0..v24
            "xar  v20.2d,  v2.2d,  v28.2d, #2",
            "xar  v15.2d,  v4.2d,  v25.2d, #37",
            "xar  v16.2d,  v5.2d,  v30.2d, #28",
            "xar  v21.2d,  v8.2d,  v26.2d, #9",
            "xar  v8.2d,   v24.2d, v31.2d, #19",
            "xar  v11.2d,  v7.2d,  v28.2d, #58",
            "xar  v7.2d,   v10.2d, v30.2d, #61",
            "xar  v10.2d,  v1.2d,  v31.2d, #63",
            "xar  v1.2d,   v6.2d,  v31.2d, #20",
            "xar  v6.2d,   v9.2d,  v25.2d, #44",
            "xar  v5.2d,   v3.2d,  v26.2d, #36",
            "eor  v0.16b,  v0.16b, v30.16b",
            "eor  v27.16b, v27.16b, v27.16b",
            "xar  v17.2d,  v27.2d, v31.2d, #54",
            "xar  v2.2d,   v27.2d, v28.2d, #21",
            "xar  v12.2d,  v27.2d, v26.2d, #39",
            "xar  v22.2d,  v27.2d, v25.2d, #25",
            "xar  v23.2d,  v27.2d, v30.2d, #23",
            "xar  v18.2d,  v27.2d, v28.2d, #49",
            "xar  v3.2d,   v27.2d, v26.2d, #43",
            "xar  v13.2d,  v27.2d, v25.2d, #56",
            "xar  v14.2d,  v27.2d, v30.2d, #46",
            "xar  v24.2d,  v27.2d, v31.2d, #62",
            "xar  v9.2d,   v27.2d, v28.2d, #3",
            "xar  v19.2d,  v27.2d, v26.2d, #8",
            "xar  v4.2d,   v27.2d, v25.2d, #50",
            asm_r0_chi_through_r23_out3!(),
            rc = inout(reg) RC.as_ptr() => _,
            cnt = out(reg) _,
            inout("v0") i0 => out0,
            inout("v1") i1 => out1,
            inout("v2") i2 => out2,
            inout("v3") i3 => _,
            inout("v4") i4 => _,
            inout("v5") i5 => _,
            inout("v6") i6 => _,
            inout("v7") i7 => _,
            inout("v8") i8 => _,
            inout("v9") i9 => _,
            inout("v10") i10 => _,
            inout("v24") pad16 => _,
            out("v11") _, out("v12") _, out("v13") _, out("v14") _,
            out("v15") _, out("v16") _, out("v17") _, out("v18") _,
            out("v19") _, out("v20") _, out("v21") _, out("v22") _,
            out("v23") _, out("v25") _, out("v26") _, out("v27") _,
            out("v28") _, out("v29") _, out("v30") _, out("v31") _,
            options(nostack, readonly),
        );
    }
    (out0, out1, out2)
}

/// Zero-stack-roundtrip 2-lane `SK_PORS_BATCH` (`0x14`) SHAKE256 sponge:
/// sparse Round 0 (only lanes 0..9 + `pad16` non-zero, suffix `0x1f` in `base[9]`),
/// full Rounds 1..23, returning only the first 15 lanes (120 bytes = 6 x 20 B) per state.
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn pors_secret_batch_2x(
    base: &[u64; 10],
    batch0: u32,
    batch1: u32,
) -> ([[u8; 20]; 6], [[u8; 20]; 6]) {
    let b0 = u32::from_le_bytes(batch0.to_be_bytes()) as u64;
    let b1 = u32::from_le_bytes(batch1.to_be_bytes()) as u64;
    let i0 = vdupq_n_u64(base[0]);
    let i1 = vdupq_n_u64(base[1]);
    let i2 = vdupq_n_u64(base[2]);
    let i3 = vdupq_n_u64(base[3]);
    let i4 = vdupq_n_u64(base[4]);
    let i5 = vdupq_n_u64(base[5]);
    let i6 = vdupq_n_u64(base[6]);
    let i7 = vdupq_n_u64(base[7]);
    let i8 = unsafe { pair_u64(base[8] | (b0 << 32), base[8] | (b1 << 32)) };
    let i9 = vdupq_n_u64(base[9]);
    let pad16 = vdupq_n_u64(0x8000_0000_0000_0000);
    let mut out_lanes = [pad16; 15];
    unsafe {
        asm!(
            // Sparse Round 0 Theta (lanes 0..9 + 16 non-zero)
            "eor  v25.16b, v0.16b, v5.16b",
            "eor3 v26.16b, v1.16b, v6.16b, v24.16b",
            "eor  v27.16b, v2.16b, v7.16b",
            "eor  v28.16b, v3.16b, v8.16b",
            "eor  v29.16b, v4.16b, v9.16b",
            "rax1 v30.2d,  v29.2d, v26.2d",
            "rax1 v31.2d,  v25.2d, v27.2d",
            "rax1 v25.2d,  v28.2d, v25.2d",
            "rax1 v28.2d,  v26.2d, v28.2d",
            "rax1 v26.2d,  v27.2d, v29.2d",
            "xar  v20.2d,  v2.2d,  v28.2d, #2",
            "xar  v15.2d,  v4.2d,  v25.2d, #37",
            "xar  v16.2d,  v5.2d,  v30.2d, #28",
            "xar  v21.2d,  v8.2d,  v26.2d, #9",
            "xar  v8.2d,   v24.2d, v31.2d, #19",
            "xar  v11.2d,  v7.2d,  v28.2d, #58",
            "xar  v10.2d,  v1.2d,  v31.2d, #63",
            "xar  v1.2d,   v6.2d,  v31.2d, #20",
            "xar  v6.2d,   v9.2d,  v25.2d, #44",
            "xar  v5.2d,   v3.2d,  v26.2d, #36",
            "eor  v0.16b,  v0.16b, v30.16b",
            "eor  v27.16b, v27.16b, v27.16b",
            "xar  v7.2d,   v27.2d, v30.2d, #61",
            "xar  v17.2d,  v27.2d, v31.2d, #54",
            "xar  v2.2d,   v27.2d, v28.2d, #21",
            "xar  v12.2d,  v27.2d, v26.2d, #39",
            "xar  v22.2d,  v27.2d, v25.2d, #25",
            "xar  v23.2d,  v27.2d, v30.2d, #23",
            "xar  v18.2d,  v27.2d, v28.2d, #49",
            "xar  v3.2d,   v27.2d, v26.2d, #43",
            "xar  v13.2d,  v27.2d, v25.2d, #56",
            "xar  v14.2d,  v27.2d, v30.2d, #46",
            "xar  v24.2d,  v27.2d, v31.2d, #62",
            "xar  v9.2d,   v27.2d, v28.2d, #3",
            "xar  v19.2d,  v27.2d, v26.2d, #8",
            "xar  v4.2d,   v27.2d, v25.2d, #50",
            // Round 0 Chi + Iota(RC[0])
            "ld1r {{v31.2d}}, [{rc}], #8",
            "mov  v25.16b, v0.16b", "mov  v26.16b, v1.16b",
            "bcax v0.16b,  v25.16b, v2.16b,  v26.16b",
            "bcax v1.16b,  v26.16b, v3.16b,  v2.16b",
            "bcax v2.16b,  v2.16b,  v4.16b,  v3.16b",
            "bcax v3.16b,  v3.16b,  v25.16b, v4.16b",
            "bcax v4.16b,  v4.16b,  v26.16b, v25.16b",
            "eor  v0.16b,  v0.16b,  v31.16b",
            "mov  v25.16b, v5.16b", "mov  v26.16b, v6.16b",
            "bcax v5.16b,  v25.16b, v7.16b,  v26.16b",
            "bcax v6.16b,  v26.16b, v8.16b,  v7.16b",
            "bcax v7.16b,  v7.16b,  v9.16b,  v8.16b",
            "bcax v8.16b,  v8.16b,  v25.16b, v9.16b",
            "bcax v9.16b,  v9.16b,  v26.16b, v25.16b",
            "mov  v25.16b, v10.16b", "mov  v26.16b, v11.16b",
            "bcax v10.16b, v25.16b, v12.16b, v26.16b",
            "bcax v11.16b, v26.16b, v13.16b, v12.16b",
            "bcax v12.16b, v12.16b, v14.16b, v13.16b",
            "bcax v13.16b, v13.16b, v25.16b, v14.16b",
            "bcax v14.16b, v14.16b, v26.16b, v25.16b",
            "mov  v25.16b, v15.16b", "mov  v26.16b, v16.16b",
            "bcax v15.16b, v25.16b, v17.16b, v26.16b",
            "bcax v16.16b, v26.16b, v18.16b, v17.16b",
            "bcax v17.16b, v17.16b, v19.16b, v18.16b",
            "bcax v18.16b, v18.16b, v25.16b, v19.16b",
            "bcax v19.16b, v19.16b, v26.16b, v25.16b",
            "mov  v25.16b, v20.16b", "mov  v26.16b, v21.16b",
            "bcax v20.16b, v25.16b, v22.16b, v26.16b",
            "bcax v21.16b, v26.16b, v23.16b, v22.16b",
            "bcax v22.16b, v22.16b, v24.16b, v23.16b",
            "bcax v23.16b, v23.16b, v25.16b, v24.16b",
            "bcax v24.16b, v24.16b, v26.16b, v25.16b",
            // Rounds 1..=22 (11 iters x 2)
            "mov  {cnt}, #11",
            "1:",
            asm_keccak_round_body!(),
            asm_keccak_round_body!(),
            "subs {cnt}, {cnt}, #1",
            "b.ne 1b",
            // Round 23: compute ONLY rows 0, 1, 2 (lanes 0..14 = 120 bytes)
            "eor3 v25.16b, v0.16b, v5.16b, v10.16b",
            "eor3 v26.16b, v1.16b, v6.16b, v11.16b",
            "eor3 v27.16b, v2.16b, v7.16b, v12.16b",
            "eor3 v28.16b, v3.16b, v8.16b, v13.16b",
            "eor3 v29.16b, v4.16b, v9.16b, v14.16b",
            "eor3 v25.16b, v25.16b, v15.16b, v20.16b",
            "eor3 v26.16b, v26.16b, v16.16b, v21.16b",
            "eor3 v27.16b, v27.16b, v17.16b, v22.16b",
            "eor3 v28.16b, v28.16b, v18.16b, v23.16b",
            "eor3 v29.16b, v29.16b, v19.16b, v24.16b",
            "rax1 v30.2d, v29.2d, v26.2d",  // d0
            "rax1 v31.2d, v25.2d, v27.2d",  // d1
            "rax1 v25.2d, v28.2d, v25.2d",  // d4
            "rax1 v28.2d, v26.2d, v28.2d",  // d2
            "rax1 v26.2d, v27.2d, v29.2d",  // d3
            // Save inputs needed for rows 0..2 before overwriting v0..v14
            "eor  v0.16b,  v0.16b,  v30.16b",       // b0
            "xar  v27.2d,  v6.2d,   v31.2d, #20",   // b1
            "xar  v6.2d,   v9.2d,   v25.2d, #44",   // b6
            "xar  v9.2d,   v22.2d,  v28.2d, #3",    // b9
            "xar  v2.2d,   v12.2d,  v28.2d, #21",   // b2
            "xar  v12.2d,  v13.2d,  v26.2d, #39",   // b12
            "xar  v13.2d,  v19.2d,  v25.2d, #56",   // b13
            "xar  v14.2d,  v20.2d,  v30.2d, #46",   // b14
            "xar  v4.2d,   v24.2d,  v25.2d, #50",   // b4
            "xar  v8.2d,   v16.2d,  v31.2d, #19",   // b8
            "xar  v5.2d,   v3.2d,   v26.2d, #36",   // b5
            "xar  v3.2d,   v18.2d,  v26.2d, #43",   // b3
            "xar  v11.2d,  v7.2d,   v28.2d, #58",   // b11
            "xar  v7.2d,   v10.2d,  v30.2d, #61",   // b7
            "xar  v10.2d,  v1.2d,   v31.2d, #63",   // b10
            "ld1r {{v31.2d}}, [{rc}]",
            // Row 0 Chi + Iota
            "mov  v25.16b, v0.16b",
            "bcax v0.16b,  v25.16b, v2.16b,  v27.16b",
            "bcax v1.16b,  v27.16b, v3.16b,  v2.16b",
            "bcax v2.16b,  v2.16b,  v4.16b,  v3.16b",
            "bcax v3.16b,  v3.16b,  v25.16b, v4.16b",
            "bcax v4.16b,  v4.16b,  v27.16b, v25.16b",
            "eor  v0.16b,  v0.16b,  v31.16b",
            // Row 1 Chi
            "mov  v25.16b, v5.16b",
            "mov  v26.16b, v6.16b",
            "bcax v5.16b,  v25.16b, v7.16b,  v26.16b",
            "bcax v6.16b,  v26.16b, v8.16b,  v7.16b",
            "bcax v7.16b,  v7.16b,  v9.16b,  v8.16b",
            "bcax v8.16b,  v8.16b,  v25.16b, v9.16b",
            "bcax v9.16b,  v9.16b,  v26.16b, v25.16b",
            // Row 2 Chi
            "mov  v25.16b, v10.16b",
            "mov  v26.16b, v11.16b",
            "bcax v10.16b, v25.16b, v12.16b, v26.16b",
            "bcax v11.16b, v26.16b, v13.16b, v12.16b",
            "bcax v12.16b, v12.16b, v14.16b, v13.16b",
            "bcax v13.16b, v13.16b, v25.16b, v14.16b",
            "bcax v14.16b, v14.16b, v26.16b, v25.16b",
            "stp q0,  q1,  [{dst}, #0]",
            "stp q2,  q3,  [{dst}, #32]",
            "stp q4,  q5,  [{dst}, #64]",
            "stp q6,  q7,  [{dst}, #96]",
            "stp q8,  q9,  [{dst}, #128]",
            "stp q10, q11, [{dst}, #160]",
            "stp q12, q13, [{dst}, #192]",
            "str q14,      [{dst}, #224]",
            dst = in(reg) out_lanes.as_mut_ptr(),
            rc = inout(reg) RC.as_ptr() => _,
            cnt = out(reg) _,
            inout("v0") i0 => _,
            inout("v1") i1 => _,
            inout("v2") i2 => _,
            inout("v3") i3 => _,
            inout("v4") i4 => _,
            inout("v5") i5 => _,
            inout("v6") i6 => _,
            inout("v7") i7 => _,
            inout("v8") i8 => _,
            inout("v9") i9 => _,
            inout("v24") pad16 => _,
            out("v10") _, out("v11") _, out("v12") _, out("v13") _,
            out("v14") _, out("v15") _, out("v16") _, out("v17") _,
            out("v18") _, out("v19") _, out("v20") _, out("v21") _,
            out("v22") _, out("v23") _, out("v25") _, out("v26") _,
            out("v27") _, out("v28") _, out("v29") _, out("v30") _,
            out("v31") _,
            options(nostack),
        );
    }
    let mut b0_out = [[0u8; 20]; 6];
    let mut b1_out = [[0u8; 20]; 6];
    let f0 = b0_out.as_flattened_mut().as_chunks_mut::<8>().0;
    let f1 = b1_out.as_flattened_mut().as_chunks_mut::<8>().0;
    for (i, &vec) in out_lanes.iter().enumerate() {
        f0[i] = vgetq_lane_u64::<0>(vec).to_le_bytes();
        f1[i] = vgetq_lane_u64::<1>(vec).to_le_bytes();
    }
    (b0_out, b1_out)
}

#[inline]
#[target_feature(enable = "neon")]
unsafe fn pair_u64(a: u64, b: u64) -> uint64x2_t {
    vsetq_lane_u64::<1>(b, vdupq_n_u64(a))
}

#[inline]
#[target_feature(enable = "neon")]
unsafe fn unpack_20(v0: uint64x2_t, v1: uint64x2_t, v2: uint64x2_t) -> ([u8; 20], [u8; 20]) {
    let mut o0 = [0u8; 20];
    let mut o1 = [0u8; 20];
    o0[0..8].copy_from_slice(&vgetq_lane_u64::<0>(v0).to_le_bytes());
    o0[8..16].copy_from_slice(&vgetq_lane_u64::<0>(v1).to_le_bytes());
    o0[16..20].copy_from_slice(&vgetq_lane_u64::<0>(v2).to_le_bytes()[..4]);
    o1[0..8].copy_from_slice(&vgetq_lane_u64::<1>(v0).to_le_bytes());
    o1[8..16].copy_from_slice(&vgetq_lane_u64::<1>(v1).to_le_bytes());
    o1[16..20].copy_from_slice(&vgetq_lane_u64::<1>(v2).to_le_bytes()[..4]);
    (o0, o1)
}

/// Permute two independent Keccak-f[1600] states in parallel using
/// zero-spill ARMv8.2-SHA3 (`EOR3`, `RAX1`, `XAR`, `BCAX`) inline assembly.
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn permute_2x(s0: &mut [u64; 25], s1: &mut [u64; 25]) {
    let mut a: [uint64x2_t; 25] = std::array::from_fn(|i| {
        let pair = [s0[i], s1[i]];
        // SAFETY: `pair` is a valid 2-element u64 array on the stack.
        unsafe { vld1q_u64(pair.as_ptr()) }
    });
    // SAFETY: caller enabled neon,sha3.
    unsafe { permute_2x_vec_asm(&mut a) };
    for i in 0..25 {
        let mut pair = [0u64; 2];
        // SAFETY: `pair` is a valid 2-element u64 array on the stack.
        unsafe { vst1q_u64(pair.as_mut_ptr(), a[i]) };
        s0[i] = pair[0];
        s1[i] = pair[1];
    }
}

/// Single-lane Keccak-f[1600] using zero-spill ARMv8.2-SHA3 inline assembly.
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn permute_1x(s: &mut [u64; 25]) {
    let mut a: [uint64x2_t; 25] = std::array::from_fn(|i| vdupq_n_u64(s[i]));
    // SAFETY: caller enabled neon,sha3.
    unsafe { permute_2x_vec_asm(&mut a) };
    for i in 0..25 {
        s[i] = vgetq_lane_u64::<0>(a[i]);
    }
}

/// Zero-stack-roundtrip multi-step 2-lane WOTS+C chain loop in ARMv8.2-SHA3
/// inline assembly. Keeps `o0, o1, o2` live in NEON registers across all
/// `steps` iterations and computes sparse Round 0, Chi(0), Rounds 1..=22,
/// and Row-0 Round 23 directly in `v0..v31` without ever spilling `a[0..25]`.
#[inline]
#[target_feature(enable = "neon,sha3")]
unsafe fn wots_chain_loop_asm(
    hdr_and_consts: &mut [uint64x2_t; 10],
    o0: &mut uint64x2_t,
    o1: &mut uint64x2_t,
    o2: &mut uint64x2_t,
    steps: u64,
) {
    if steps == 0 {
        return;
    }
    let out0: uint64x2_t;
    let out1: uint64x2_t;
    let out2: uint64x2_t;
    // hdr_and_consts layout:
    // [0..5] = i0..i4, [5] = lane5_hdr (updated each step),
    // [6] = pad16, [7] = pad01, [8] = mask32, [9] = step_inc
    unsafe {
        asm!(
            "2:",
            // Load i0..i4 into v0..v4, lane5_hdr into v25
            "ldp q0, q1, [{hc}, #0]",
            "ldp q2, q3, [{hc}, #32]",
            "ldp q4, q25, [{hc}, #64]",
            // Load pad16 -> v24, pad01 -> v22, mask32 -> v23, step_inc -> v21
            "ldp q24, q22, [{hc}, #96]",
            "ldp q23, q21, [{hc}, #128]",
            // Build i5, i6, i7 from (o0=v28, o1=v29, o2=v30)
            "shl  v26.2d,  v28.2d, #16",
            "orr  v5.16b,  v25.16b, v26.16b",
            "add  v25.2d,  v25.2d,  v21.2d",
            "str  q25,     [{hc}, #80]",
            "ushr v26.2d,  v28.2d, #48",
            "shl  v27.2d,  v29.2d, #16",
            "orr  v6.16b,  v26.16b, v27.16b",
            "ushr v26.2d,  v29.2d, #48",
            "and  v27.16b, v30.16b, v23.16b",
            "shl  v27.2d,  v27.2d, #16",
            "orr  v7.16b,  v26.16b, v27.16b",
            "orr  v7.16b,  v7.16b,  v22.16b",
            // Sparse Round 0 Theta: c0..c4 -> v25..v29
            "eor  v25.16b, v0.16b,  v5.16b",
            "eor3 v26.16b, v1.16b,  v6.16b, v24.16b",
            "eor  v27.16b, v2.16b,  v7.16b",
            "mov  v28.16b, v3.16b",
            "mov  v29.16b, v4.16b",
            // d0=v30, d1=v31, d4=v25, d2=v28, d3=v26
            "rax1 v30.2d,  v29.2d,  v26.2d",
            "rax1 v31.2d,  v25.2d,  v27.2d",
            "rax1 v25.2d,  v28.2d,  v25.2d",
            "rax1 v28.2d,  v26.2d,  v28.2d",
            "rax1 v26.2d,  v27.2d,  v29.2d",
            // Sparse Round 0 Rho+Pi directly into v0..v24
            "xar  v20.2d,  v2.2d,   v28.2d, #2",
            "xar  v15.2d,  v4.2d,   v25.2d, #37",
            "xar  v16.2d,  v5.2d,   v30.2d, #28",
            "xar  v10.2d,  v1.2d,   v31.2d, #63",
            "xar  v11.2d,  v7.2d,   v28.2d, #58",
            "xar  v5.2d,   v3.2d,   v26.2d, #36",
            "xar  v1.2d,   v6.2d,   v31.2d, #20",
            "eor  v0.16b,  v0.16b,  v30.16b",
            "xar  v8.2d,   v24.2d,  v31.2d, #19",
            "eor  v27.16b, v27.16b, v27.16b",
            "xar  v21.2d,  v27.2d,  v26.2d, #9",
            "xar  v6.2d,   v27.2d,  v25.2d, #44",
            "xar  v7.2d,   v27.2d,  v30.2d, #61",
            "xar  v17.2d,  v27.2d,  v31.2d, #54",
            "xar  v2.2d,   v27.2d,  v28.2d, #21",
            "xar  v12.2d,  v27.2d,  v26.2d, #39",
            "xar  v22.2d,  v27.2d,  v25.2d, #25",
            "xar  v23.2d,  v27.2d,  v30.2d, #23",
            "xar  v18.2d,  v27.2d,  v28.2d, #49",
            "xar  v3.2d,   v27.2d,  v26.2d, #43",
            "xar  v13.2d,  v27.2d,  v25.2d, #56",
            "xar  v14.2d,  v27.2d,  v30.2d, #46",
            "xar  v24.2d,  v27.2d,  v31.2d, #62",
            "xar  v9.2d,   v27.2d,  v28.2d, #3",
            "xar  v19.2d,  v27.2d,  v26.2d, #8",
            "xar  v4.2d,   v27.2d,  v25.2d, #50",
            // Round 0 Chi + Iota(RC[0])
            "mov  {rc},    {rc_base}",
            "ld1r {{v31.2d}}, [{rc}], #8",
            "mov  v25.16b, v0.16b",
            "mov  v26.16b, v1.16b",
            "bcax v0.16b,  v25.16b, v2.16b,  v26.16b",
            "bcax v1.16b,  v26.16b, v3.16b,  v2.16b",
            "bcax v2.16b,  v2.16b,  v4.16b,  v3.16b",
            "bcax v3.16b,  v3.16b,  v25.16b, v4.16b",
            "bcax v4.16b,  v4.16b,  v26.16b, v25.16b",
            "eor  v0.16b,  v0.16b,  v31.16b",
            "mov  v25.16b, v5.16b",
            "mov  v26.16b, v6.16b",
            "bcax v5.16b,  v25.16b, v7.16b,  v26.16b",
            "bcax v6.16b,  v26.16b, v8.16b,  v7.16b",
            "bcax v7.16b,  v7.16b,  v9.16b,  v8.16b",
            "bcax v8.16b,  v8.16b,  v25.16b, v9.16b",
            "bcax v9.16b,  v9.16b,  v26.16b, v25.16b",
            "mov  v25.16b, v10.16b",
            "mov  v26.16b, v11.16b",
            "bcax v10.16b, v25.16b, v12.16b, v26.16b",
            "bcax v11.16b, v26.16b, v13.16b, v12.16b",
            "bcax v12.16b, v12.16b, v14.16b, v13.16b",
            "bcax v13.16b, v13.16b, v25.16b, v14.16b",
            "bcax v14.16b, v14.16b, v26.16b, v25.16b",
            "mov  v25.16b, v15.16b",
            "mov  v26.16b, v16.16b",
            "bcax v15.16b, v25.16b, v17.16b, v26.16b",
            "bcax v16.16b, v26.16b, v18.16b, v17.16b",
            "bcax v17.16b, v17.16b, v19.16b, v18.16b",
            "bcax v18.16b, v18.16b, v25.16b, v19.16b",
            "bcax v19.16b, v19.16b, v26.16b, v25.16b",
            "mov  v25.16b, v20.16b",
            "mov  v26.16b, v21.16b",
            "bcax v20.16b, v25.16b, v22.16b, v26.16b",
            "bcax v21.16b, v26.16b, v23.16b, v22.16b",
            "bcax v22.16b, v22.16b, v24.16b, v23.16b",
            "bcax v23.16b, v23.16b, v25.16b, v24.16b",
            "bcax v24.16b, v24.16b, v26.16b, v25.16b",
            // Rounds 1..=22 (2x unrolled, 11 iterations)
            "mov  {cnt}, #11",
            "1:",
            asm_keccak_round_body!(),
            asm_keccak_round_body!(),
            "subs {cnt}, {cnt}, #1",
            "b.ne 1b",
            // Round 23: Row 0 only (out0..out2 -> v28..v30)
            "eor3 v25.16b, v0.16b, v5.16b, v10.16b",
            "eor3 v26.16b, v1.16b, v6.16b, v11.16b",
            "eor3 v27.16b, v2.16b, v7.16b, v12.16b",
            "eor3 v28.16b, v3.16b, v8.16b, v13.16b",
            "eor3 v29.16b, v4.16b, v9.16b, v14.16b",
            "eor3 v25.16b, v25.16b, v15.16b, v20.16b",
            "eor3 v26.16b, v26.16b, v16.16b, v21.16b",
            "eor3 v27.16b, v27.16b, v17.16b, v22.16b",
            "eor3 v28.16b, v28.16b, v18.16b, v23.16b",
            "eor3 v29.16b, v29.16b, v19.16b, v24.16b",
            "rax1 v30.2d, v29.2d, v26.2d",
            "rax1 v31.2d, v25.2d, v27.2d",
            "rax1 v25.2d, v28.2d, v25.2d",
            "rax1 v28.2d, v26.2d, v28.2d",
            "rax1 v26.2d, v27.2d, v29.2d",
            "eor  v4.16b, v0.16b,  v30.16b",       // b0
            "xar  v5.2d,  v6.2d,   v31.2d, #20",   // b1
            "xar  v6.2d,  v12.2d,  v28.2d, #21",   // b2
            "xar  v7.2d,  v18.2d,  v26.2d, #43",   // b3
            "xar  v8.2d,  v24.2d,  v25.2d, #50",   // b4
            "ld1r {{v31.2d}}, [{rc}]",
            "bcax v28.16b, v4.16b, v6.16b, v5.16b",
            "eor  v28.16b, v28.16b, v31.16b",
            "bcax v29.16b, v5.16b, v7.16b, v6.16b",
            "bcax v30.16b, v6.16b, v8.16b, v7.16b",
            "subs {steps}, {steps}, #1",
            "b.ne 2b",
            hc = in(reg) hdr_and_consts.as_mut_ptr(),
            rc_base = in(reg) RC.as_ptr(),
            rc = out(reg) _,
            cnt = out(reg) _,
            steps = inout(reg) steps => _,
            inout("v28") *o0 => out0,
            inout("v29") *o1 => out1,
            inout("v30") *o2 => out2,
            out("v0") _, out("v1") _, out("v2") _, out("v3") _,
            out("v4") _, out("v5") _, out("v6") _, out("v7") _,
            out("v8") _, out("v9") _, out("v10") _, out("v11") _,
            out("v12") _, out("v13") _, out("v14") _, out("v15") _,
            out("v16") _, out("v17") _, out("v18") _, out("v19") _,
            out("v20") _, out("v21") _, out("v22") _, out("v23") _,
            out("v24") _, out("v25") _, out("v26") _, out("v27") _,
            out("v31") _,
            options(nostack),
        );
    }
    *o0 = out0;
    *o1 = out1;
    *o2 = out2;
}

/// Fused 2-lane `SkWots` derivation (sparse Round 0 + Row-0 Round 23) directly
/// into `steps` WOTS+C chain hashes in NEON registers (no intermediate `[u8; 20]`
/// copy, zero full 24-round permute on `SkWots`).
#[target_feature(enable = "neon,sha3")]
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn wots_sk_and_chain_2x(
    sk_base0: &[u64; 10],
    sk_base1: &[u64; 10],
    ch_base0: &[u64; 6],
    ch_base1: &[u64; 6],
    chain_idx: u32,
    start: u8,
    steps: u8,
) -> ([u8; 20], [u8; 20]) {
    assert!(usize::from(start) + usize::from(steps) <= 63);
    let zero = vdupq_n_u64(0);
    let pad16 = vdupq_n_u64(0x8000_0000_0000_0000);
    let pad01 = vdupq_n_u64(0x01u64 << 48);
    let mask32 = vdupq_n_u64(0xffff_ffff);
    let step_inc = vdupq_n_u64(1u64 << 8);
    let idx_le = u32::from_le_bytes(chain_idx.to_be_bytes()) as u64;

    // SAFETY: neon,sha3 enabled.
    let (mut o0, mut o1, mut o2) = unsafe {
        let sk0 = pair_u64(sk_base0[0], sk_base1[0]);
        let sk1 = pair_u64(sk_base0[1], sk_base1[1]);
        let sk2 = pair_u64(sk_base0[2], sk_base1[2]);
        let sk3 = pair_u64(sk_base0[3], sk_base1[3]);
        let sk4 = pair_u64(sk_base0[4], sk_base1[4]);
        let sk5 = pair_u64(sk_base0[5], sk_base1[5]);
        let sk6 = pair_u64(sk_base0[6], sk_base1[6]);
        let sk7 = pair_u64(sk_base0[7], sk_base1[7]);
        let sk8 = pair_u64(
            (sk_base0[8] & 0xffff_ffff) | (idx_le << 32),
            (sk_base1[8] & 0xffff_ffff) | (idx_le << 32),
        );
        let sk9 = pair_u64(sk_base0[9], sk_base1[9]);
        permute_sparse11_out3(
            sk0, sk1, sk2, sk3, sk4, sk5, sk6, sk7, sk8, sk9, zero, pad16, zero,
        )
    };

    // SAFETY: neon,sha3 enabled.
    let mut hc = unsafe {
        [
            pair_u64(ch_base0[0], ch_base1[0]),
            pair_u64(ch_base0[1], ch_base1[1]),
            pair_u64(ch_base0[2], ch_base1[2]),
            pair_u64(ch_base0[3], ch_base1[3]),
            pair_u64(
                (ch_base0[4] & 0xffff_ffff) | (idx_le << 32),
                (ch_base1[4] & 0xffff_ffff) | (idx_le << 32),
            ),
            pair_u64(
                (ch_base0[5] & 0xff) | (u64::from(start) << 8),
                (ch_base1[5] & 0xff) | (u64::from(start) << 8),
            ),
            pad16,
            pad01,
            mask32,
            step_inc,
        ]
    };

    // SAFETY: neon,sha3 enabled.
    unsafe {
        wots_chain_loop_asm(&mut hc, &mut o0, &mut o1, &mut o2, u64::from(steps));
        unpack_20(o0, o1, o2)
    }
}

/// Run `steps` consecutive WOTS+C chain hashes on two independent chains
/// entirely in NEON registers (zero per-step transpose, sparse Round 0, row-0 Round 23).
#[target_feature(enable = "neon,sha3")]
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn wots_chain_2x(
    base0: &[u64; 6],
    base1: &[u64; 6],
    v0: &mut [u64; 3],
    v1: &mut [u64; 3],
    start0: u8,
    start1: u8,
    steps: u8,
) {
    assert!(usize::from(start0.max(start1)) + usize::from(steps) <= 63);
    if steps == 0 {
        return;
    }
    let pad16 = vdupq_n_u64(0x8000_0000_0000_0000);
    let pad01 = vdupq_n_u64(0x01u64 << 48);
    let mask32 = vdupq_n_u64(0xffff_ffff);
    let step_inc = vdupq_n_u64(1u64 << 8);

    // SAFETY: neon enabled by target_feature.
    let (mut hc, mut o0, mut o1, mut o2) = unsafe {
        (
            [
                pair_u64(base0[0], base1[0]),
                pair_u64(base0[1], base1[1]),
                pair_u64(base0[2], base1[2]),
                pair_u64(base0[3], base1[3]),
                pair_u64(base0[4], base1[4]),
                pair_u64(
                    (base0[5] & 0xff) | (u64::from(start0) << 8),
                    (base1[5] & 0xff) | (u64::from(start1) << 8),
                ),
                pad16,
                pad01,
                mask32,
                step_inc,
            ],
            pair_u64(v0[0], v1[0]),
            pair_u64(v0[1], v1[1]),
            pair_u64(v0[2] & 0xffff_ffff, v1[2] & 0xffff_ffff),
        )
    };

    // SAFETY: neon,sha3 enabled.
    unsafe { wots_chain_loop_asm(&mut hc, &mut o0, &mut o1, &mut o2, u64::from(steps)) };

    v0[0] = vgetq_lane_u64::<0>(o0);
    v0[1] = vgetq_lane_u64::<0>(o1);
    v0[2] = vgetq_lane_u64::<0>(o2) & 0xffff_ffff;
    v1[0] = vgetq_lane_u64::<1>(o0);
    v1[1] = vgetq_lane_u64::<1>(o1);
    v1[2] = vgetq_lane_u64::<1>(o2) & 0xffff_ffff;
}

/// Scan `count` (even) consecutive `ctrF` values starting at `first` with
/// 14 precomputed Round-0 invariants, `out3`-only early reject, and optional
/// in-asm V2 top-6-bit `N_12 >= 10` occupancy filter (`v2_n12_filter`) inside a
/// zero-stack-roundtrip ARMv8.2-SHA3 inline assembly loop.
/// Calls `on_hit(ctr, [out0, out1, out2, out3])` whenever a lane passes;
/// returns `(true, perms_run)` if `on_hit` accepts a counter.
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn ctr_f_scan_2x(
    hm_base: &[u64; 10],
    first: u32,
    count: u32,
    z_mask: u32,
    v2_n12_filter: bool,
    on_hit: &mut impl FnMut(u32, [u64; 4]) -> bool,
) -> (bool, u64) {
    assert!(count.is_multiple_of(2), "ctr_f_scan_2x requires even count");
    if count == 0 {
        return (false, 0);
    }
    let zero = vdupq_n_u64(0);
    let pad16 = vdupq_n_u64(0x8000_0000_0000_0000);
    let i0 = vdupq_n_u64(hm_base[0]);
    let i1 = vdupq_n_u64(hm_base[1]);
    let i2 = vdupq_n_u64(hm_base[2]);
    let i3 = vdupq_n_u64(hm_base[3]);
    let i4 = vdupq_n_u64(hm_base[4]);
    let i5 = vdupq_n_u64(hm_base[5]);
    let i6 = vdupq_n_u64(hm_base[6]);
    let i7 = vdupq_n_u64(hm_base[7]);
    let i8 = vdupq_n_u64(hm_base[8]);
    let lane9_keep = hm_base[9] & 0xffff_0000_0000_ffff;

    // Precompute Round-0 invariants: only lane 9 changes, so c0..c3 and d1, d2, d4
    // (14 of 25 Round-0 Rho+Pi lanes!) are 100% constant across all iterations.
    let c0 = veorq_u64(i0, i5);
    let c1 = veor3q_u64(i1, i6, pad16);
    let c2 = veorq_u64(i2, i7);
    let c3 = veorq_u64(i3, i8);
    let d1 = vrax1q_u64(c0, c2);
    let d2 = vrax1q_u64(c1, c3);
    let d4 = vrax1q_u64(c3, c0);

    // Packed read-only table (352 bytes, hot in L1D):
    // [0..14] = 14 constant Round-0 Rho+Pi lanes in ldp pairs
    // [14..22] = i0, i3, i4, i5, i8, c1, c2, d4
    let consts: [uint64x2_t; 22] = [
        vxarq_u64::<63>(i1, d1),    // [0]  k10
        vxarq_u64::<20>(i6, d1),    // [1]  k1
        vxarq_u64::<54>(zero, d1),  // [2]  k17
        vxarq_u64::<19>(pad16, d1), // [3]  k8
        vxarq_u64::<62>(zero, d1),  // [4]  k24
        vxarq_u64::<2>(i2, d2),     // [5]  k20
        vxarq_u64::<58>(i7, d2),    // [6]  k11
        vxarq_u64::<21>(zero, d2),  // [7]  k2
        vxarq_u64::<49>(zero, d2),  // [8]  k18
        vxarq_u64::<3>(zero, d2),   // [9]  k9
        vxarq_u64::<37>(i4, d4),    // [10] k15
        vxarq_u64::<25>(zero, d4),  // [11] k22
        vxarq_u64::<56>(zero, d4),  // [12] k13
        vxarq_u64::<50>(zero, d4),  // [13] k4
        i0,                         // [14]
        i3,                         // [15]
        i4,                         // [16]
        i5,                         // [17]
        i8,                         // [18]
        c1,                         // [19]
        c2,                         // [20]
        d4,                         // [21]
    ];

    let mut cur_ctr = first;
    let mut rem = u64::from(count);
    let mut perms = 0u64;

    // 5-lane super-interleaved in-assembly scan (2 x 2x NEON + 1 x Scalar GPR)
    // with 14 precomputed Round-0 invariants on va/vb, Sparse Round 0 on scalar,
    // 11+11 super-rounds, and out3-first Row-0 Round 23 z-tail early reject.
    let n5 = (count / 10) * 2;
    if n5 > 0 {
        let mut s_base = [0u64; 10];
        s_base[..9].copy_from_slice(&hm_base[..9]);
        s_base[9] = lane9_keep;
        let mut hit_outs = [[0u64; 4]; 5];
        let mut n5_rem = u64::from(n5);
        while n5_rem > 0 {
            let (hit_mask, next_ctr, next_n5) = unsafe {
                ctr_f_scan_5x_asm(
                    &consts,
                    &s_base,
                    cur_ctr,
                    n5_rem,
                    z_mask,
                    v2_n12_filter,
                    &mut hit_outs,
                )
            };
            let done_batches = n5_rem - next_n5;
            perms += done_batches * 5;
            if hit_mask == 0 {
                cur_ctr = next_ctr;
                rem -= done_batches * 5;
                break;
            }
            let base_c = next_ctr;
            for (lane, out4) in hit_outs.into_iter().enumerate() {
                if ((hit_mask >> lane) & 1) != 0 && on_hit(base_c.wrapping_add(lane as u32), out4) {
                    return (true, perms);
                }
            }
            cur_ctr = base_c.wrapping_add(5);
            rem -= done_batches * 5;
            n5_rem = next_n5;
        }
    }

    while rem > 0 {
        let out0: uint64x2_t;
        let out1: uint64x2_t;
        let out2: uint64x2_t;
        let out3: uint64x2_t;
        let hit_flag: u64;
        let next_ctr: u32;
        let next_rem: u64;
        unsafe {
            asm!(
                "mov  {hit}, #0",
                "2:",
                // Build i9 in v6 from (ctr, ctr + 1)
                "rev  w9, {ctr:w}",
                "add  w10, {ctr:w}, #1",
                "rev  w10, w10",
                "orr  x9, {l9k}, x9, lsl #16",
                "orr  x10, {l9k}, x10, lsl #16",
                "fmov d6, x9",
                "ins  v6.d[1], x10",
                // Load i4=v25, c1=v26, c2=v27, d4=v28 and compute c4, d0, d3, a[6]
                "ldr  q25, [{cs}, #256]",
                "ldp  q26, q27, [{cs}, #304]",
                "ldr  q28, [{cs}, #336]",
                "eor  v29.16b, v25.16b, v6.16b",
                "rax1 v30.2d,  v29.2d,  v26.2d",  // d0
                "rax1 v31.2d,  v27.2d,  v29.2d",  // d3
                "xar  v6.2d,   v6.2d,   v28.2d, #44",
                // Load i0=v0, i3=v5, i5=v16, i8=v21
                "ldp  q0,  q5,  [{cs}, #224]",
                "ldp  q16, q21, [{cs}, #272]",
                "eor  v0.16b,  v0.16b,  v30.16b",
                "xar  v16.2d,  v16.2d,  v30.2d, #28",
                "xar  v5.2d,   v5.2d,   v31.2d, #36",
                "xar  v21.2d,  v21.2d,  v31.2d, #9",
                "eor  v27.16b, v27.16b, v27.16b",
                "xar  v7.2d,   v27.2d,  v30.2d, #61",
                "xar  v23.2d,  v27.2d,  v30.2d, #23",
                "xar  v14.2d,  v27.2d,  v30.2d, #46",
                "xar  v12.2d,  v27.2d,  v31.2d, #39",
                "xar  v3.2d,   v27.2d,  v31.2d, #43",
                "xar  v19.2d,  v27.2d,  v31.2d, #8",
                // Load all 14 constant Round-0 Rho+Pi lanes directly
                "ldp  q10, q1,  [{cs}, #0]",
                "ldp  q17, q8,  [{cs}, #32]",
                "ldp  q24, q20, [{cs}, #64]",
                "ldp  q11, q2,  [{cs}, #96]",
                "ldp  q18, q9,  [{cs}, #128]",
                "ldp  q15, q22, [{cs}, #160]",
                "ldp  q13, q4,  [{cs}, #192]",
                // Round 0 Chi + Iota(RC[0])
                "mov  {rc}, {rc_base}",
                "ld1r {{v31.2d}}, [{rc}], #8",
                "mov  v25.16b, v0.16b",  "mov  v26.16b, v1.16b",
                "bcax v0.16b,  v25.16b, v2.16b,  v26.16b",
                "bcax v1.16b,  v26.16b, v3.16b,  v2.16b",
                "bcax v2.16b,  v2.16b,  v4.16b,  v3.16b",
                "bcax v3.16b,  v3.16b,  v25.16b, v4.16b",
                "bcax v4.16b,  v4.16b,  v26.16b, v25.16b",
                "eor  v0.16b,  v0.16b,  v31.16b",
                "mov  v25.16b, v5.16b",  "mov  v26.16b, v6.16b",
                "bcax v5.16b,  v25.16b, v7.16b,  v26.16b",
                "bcax v6.16b,  v26.16b, v8.16b,  v7.16b",
                "bcax v7.16b,  v7.16b,  v9.16b,  v8.16b",
                "bcax v8.16b,  v8.16b,  v25.16b, v9.16b",
                "bcax v9.16b,  v9.16b,  v26.16b, v25.16b",
                "mov  v25.16b, v10.16b", "mov  v26.16b, v11.16b",
                "bcax v10.16b, v25.16b, v12.16b, v26.16b",
                "bcax v11.16b, v26.16b, v13.16b, v12.16b",
                "bcax v12.16b, v12.16b, v14.16b, v13.16b",
                "bcax v13.16b, v13.16b, v25.16b, v14.16b",
                "bcax v14.16b, v14.16b, v26.16b, v25.16b",
                "mov  v25.16b, v15.16b", "mov  v26.16b, v16.16b",
                "bcax v15.16b, v25.16b, v17.16b, v26.16b",
                "bcax v16.16b, v26.16b, v18.16b, v17.16b",
                "bcax v17.16b, v17.16b, v19.16b, v18.16b",
                "bcax v18.16b, v18.16b, v25.16b, v19.16b",
                "bcax v19.16b, v19.16b, v26.16b, v25.16b",
                "mov  v25.16b, v20.16b", "mov  v26.16b, v21.16b",
                "bcax v20.16b, v25.16b, v22.16b, v26.16b",
                "bcax v21.16b, v26.16b, v23.16b, v22.16b",
                "bcax v22.16b, v22.16b, v24.16b, v23.16b",
                "bcax v23.16b, v23.16b, v25.16b, v24.16b",
                "bcax v24.16b, v24.16b, v26.16b, v25.16b",
                // Rounds 1..=22 (2x unrolled, 11 iterations)
                "mov  {cnt}, #11",
                "1:",
                asm_keccak_round_body!(),
                asm_keccak_round_body!(),
                "subs {cnt}, {cnt}, #1",
                "b.ne 1b",
                // Round 23: compute ONLY out3 first for fast z-tail rejection!
                "eor3 v25.16b, v0.16b, v5.16b, v10.16b",
                "eor3 v26.16b, v1.16b, v6.16b, v11.16b",
                "eor3 v27.16b, v2.16b, v7.16b, v12.16b",
                "eor3 v28.16b, v3.16b, v8.16b, v13.16b",
                "eor3 v29.16b, v4.16b, v9.16b, v14.16b",
                "eor3 v25.16b, v25.16b, v15.16b, v20.16b",
                "eor3 v26.16b, v26.16b, v16.16b, v21.16b",
                "eor3 v27.16b, v27.16b, v17.16b, v22.16b",
                "eor3 v28.16b, v28.16b, v18.16b, v23.16b",
                "eor3 v29.16b, v29.16b, v19.16b, v24.16b",
                "rax1 v30.2d, v29.2d, v26.2d",  // d0
                "rax1 v31.2d, v25.2d, v27.2d",  // d1
                "rax1 v25.2d, v28.2d, v25.2d",  // d4
                "rax1 v28.2d, v26.2d, v28.2d",  // d2
                "rax1 v26.2d, v27.2d, v29.2d",  // d3
                "eor  v4.16b, v0.16b,  v30.16b",       // b0
                "xar  v7.2d,  v18.2d,  v26.2d, #43",   // b3
                "xar  v8.2d,  v24.2d,  v25.2d, #50",   // b4
                "bcax v3.16b, v7.16b,  v4.16b, v8.16b", // out3
                "umov x9,  v3.d[0]",
                "umov x10, v3.d[1]",
                "lsr  x9,  x9,  #48",
                "lsr  x10, x10, #48",
                "rev16 w9,  w9",
                "rev16 w10, w10",
                "tst  w9,  {zmask:w}",
                "b.eq 3f",
                "tst  w10, {zmask:w}",
                "b.eq 3f",
                "add  {ctr:w}, {ctr:w}, #2",
                "subs {rem}, {rem}, #2",
                "b.ne 2b",
                "b    4f",
                "3:",
                // At least one lane passed z-tail: finish out0..out2.
                "xar  v5.2d,  v6.2d,   v31.2d, #20",   // b1
                "xar  v6.2d,  v12.2d,  v28.2d, #21",   // b2
                "ld1r {{v31.2d}}, [{rc}]",
                "bcax v0.16b, v4.16b, v6.16b, v5.16b",
                "eor  v0.16b, v0.16b, v31.16b",
                "bcax v1.16b, v5.16b, v7.16b, v6.16b",
                "bcax v2.16b, v6.16b, v8.16b, v7.16b",
                "cbz  {v2f}, 5f",
                // Sound V2 (H=18, k=11, z=2, m_max=121) in-asm filter:
                // if all z-passing lanes have N_12 >= 10 (=> m_auth >= 123 > 121),
                // reject immediately and stay inside the asm loop.
                "mov  x15, #1",
                "tst  w9, {zmask:w}",
                "b.ne 6f",
                // Check lane 0 N_12
                "umov x11, v3.d[0]",
                "rev  x11, x11",
                "lsr  x12, x11, #14", "lsl  x14, x15, x12",
                "lsr  x12, x11, #32", "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "lsr  x12, x11, #50", "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "umov x11, v2.d[0]",
                "rev  x11, x11",
                "lsr  x12, x11, #4",  "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "lsr  x12, x11, #22", "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "lsr  x12, x11, #40", "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "lsr  x12, x11, #58", "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "umov x11, v1.d[0]",
                "rev  x11, x11",
                "lsr  x12, x11, #12", "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "lsr  x12, x11, #30", "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "lsr  x12, x11, #48", "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "umov x11, v0.d[0]",
                "rev  x11, x11",
                "lsr  x12, x11, #2",  "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "fmov d4, x14",
                "cnt  v4.8b, v4.8b",
                "addv b4, v4.8b",
                "umov w12, v4.b[0]",
                "cmp  w12, #10",
                "b.lo 5f",
                "6:",
                "tst  w10, {zmask:w}",
                "b.ne 7f",
                // Check lane 1 N_12
                "umov x11, v3.d[1]",
                "rev  x11, x11",
                "lsr  x12, x11, #14", "lsl  x14, x15, x12",
                "lsr  x12, x11, #32", "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "lsr  x12, x11, #50", "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "umov x11, v2.d[1]",
                "rev  x11, x11",
                "lsr  x12, x11, #4",  "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "lsr  x12, x11, #22", "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "lsr  x12, x11, #40", "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "lsr  x12, x11, #58", "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "umov x11, v1.d[1]",
                "rev  x11, x11",
                "lsr  x12, x11, #12", "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "lsr  x12, x11, #30", "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "lsr  x12, x11, #48", "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "umov x11, v0.d[1]",
                "rev  x11, x11",
                "lsr  x12, x11, #2",  "lsl  x13, x15, x12", "orr  x14, x14, x13",
                "fmov d4, x14",
                "cnt  v4.8b, v4.8b",
                "addv b4, v4.8b",
                "umov w12, v4.b[0]",
                "cmp  w12, #10",
                "b.lo 5f",
                "7:",
                "add  {ctr:w}, {ctr:w}, #2",
                "subs {rem}, {rem}, #2",
                "b.ne 2b",
                "b    4f",
                "5:",
                "mov  {hit}, #1",
                "sub  {rem}, {rem}, #2",
                "4:",
                cs = in(reg) consts.as_ptr(),
                rc_base = in(reg) RC.as_ptr(),
                l9k = in(reg) lane9_keep,
                zmask = in(reg) z_mask,
                v2f = in(reg) u64::from(v2_n12_filter),
                ctr = inout(reg) cur_ctr => next_ctr,
                rem = inout(reg) rem => next_rem,
                rc = out(reg) _,
                cnt = out(reg) _,
                hit = out(reg) hit_flag,
                out("x9") _,
                out("x10") _,
                out("x11") _,
                out("x12") _,
                out("x13") _,
                out("x14") _,
                out("x15") _,
                lateout("v0") out0,
                lateout("v1") out1,
                lateout("v2") out2,
                lateout("v3") out3,
                out("v4") _, out("v5") _, out("v6") _, out("v7") _,
                out("v8") _, out("v9") _, out("v10") _, out("v11") _,
                out("v12") _, out("v13") _, out("v14") _, out("v15") _,
                out("v16") _, out("v17") _, out("v18") _, out("v19") _,
                out("v20") _, out("v21") _, out("v22") _, out("v23") _,
                out("v24") _, out("v25") _, out("v26") _, out("v27") _,
                out("v28") _, out("v29") _, out("v30") _, out("v31") _,
                options(nostack, readonly),
            );
        }
        perms += rem - next_rem;
        if hit_flag == 0 {
            break;
        }
        let c_lo = next_ctr;
        let c_hi = c_lo.wrapping_add(1);
        let o3_0 = vgetq_lane_u64::<0>(out3);
        let o3_1 = vgetq_lane_u64::<1>(out3);
        let t0 = u16::from_be_bytes([(o3_0 >> 48) as u8, (o3_0 >> 56) as u8]) as u32;
        let t1 = u16::from_be_bytes([(o3_1 >> 48) as u8, (o3_1 >> 56) as u8]) as u32;
        if (t0 & z_mask) == 0
            && on_hit(
                c_lo,
                [
                    vgetq_lane_u64::<0>(out0),
                    vgetq_lane_u64::<0>(out1),
                    vgetq_lane_u64::<0>(out2),
                    o3_0,
                ],
            )
        {
            return (true, perms);
        }
        if (t1 & z_mask) == 0
            && on_hit(
                c_hi,
                [
                    vgetq_lane_u64::<1>(out0),
                    vgetq_lane_u64::<1>(out1),
                    vgetq_lane_u64::<1>(out2),
                    o3_1,
                ],
            )
        {
            return (true, perms);
        }
        cur_ctr = next_ctr.wrapping_add(2);
        rem = next_rem;
    }
    (false, perms)
}

#[inline(always)]
fn sum16(x: u128) -> u32 {
    const DIGIT: u128 = 0x03f0_3f03_f03f_03f0_3f03_f03f;
    const LANES: u128 = 0x0010_0100_1001_0010_0100_1001;
    let pairs = (x & DIGIT) + ((x >> 6) & DIGIT);
    ((pairs.wrapping_mul(LANES) >> 84) & 0xfff) as u32
}

#[inline(always)]
pub(crate) fn swar_wots_sum_27_u64(o0: u64, o1: u64, o2: u64) -> u16 {
    let w0 = o0.swap_bytes();
    let w1 = o1.swap_bytes();
    let w2 = o2.swap_bytes();
    let g0 = (u128::from(w0) << 32) | u128::from(w1 >> 32);
    let g1 = (u128::from(w1 & 0xffff_ffff) << 34) | u128::from(w2 >> 30);
    (sum16(g0) + sum16(g1)) as u16
}

/// Scan `count` (even) consecutive `ctrW` values starting at `first` with
/// precomputed Round-0 invariants, Row-0-only Round 23, and an in-asm 64-bit
/// SWAR 27-digit sum filter inside a zero-stack-roundtrip inline assembly loop.
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn ctr_w_scan_2x(
    wd_base: &[u64; 9],
    first: u32,
    count: u32,
    target_s: u16,
    top_digit_cap: usize,
    lane2_or_mask: u64,
) -> (Option<(u32, [u64; 3])>, u64) {
    crate::keccak_evm::check_ctr_w_range(first, count);
    if count == 0 {
        return (None, 0);
    }
    let zero = vdupq_n_u64(0);
    let pad16 = vdupq_n_u64(0x8000_0000_0000_0000);
    let i0 = vdupq_n_u64(wd_base[0]);
    let i1 = vdupq_n_u64(wd_base[1]);
    let i2 = vdupq_n_u64(wd_base[2]);
    let i3 = vdupq_n_u64(wd_base[3]);
    let i4 = vdupq_n_u64(wd_base[4]);
    let i5 = vdupq_n_u64(wd_base[5]);
    let i6 = vdupq_n_u64(wd_base[6]);
    let l7_keep = wd_base[7] & 0x0000_ffff_ffff_ffff;
    let l8_keep = wd_base[8] & 0xffff_ffff_ffff_ff00;

    // Constant Round-0 Theta columns & d0
    let c0 = veorq_u64(i0, i5);
    let c1 = veor3q_u64(i1, i6, pad16);
    let c4 = i4;
    let d0 = vrax1q_u64(c4, c1);

    // Packed read-only table (224 bytes, hot in L1D):
    // [0]=k0, [1]=k16, [2]=k7, [3]=k23, [4]=k14,
    // [5]=i1, [6]=i2, [7]=i3, [8]=i4, [9]=i6, [10]=c0, [11]=c1, [12]=pad16
    let consts: [uint64x2_t; 14] = [
        veorq_u64(i0, d0),         // [0]  k0
        vxarq_u64::<28>(i5, d0),   // [1]  k16
        vxarq_u64::<61>(zero, d0), // [2]  k7
        vxarq_u64::<23>(zero, d0), // [3]  k23
        vxarq_u64::<46>(zero, d0), // [4]  k14
        i1,                        // [5]
        i2,                        // [6]
        i3,                        // [7]
        i4,                        // [8]
        i6,                        // [9]
        c0,                        // [10]
        c1,                        // [11]
        pad16,                     // [12]
        zero,                      // [13]
    ];

    const SWAR_D: u64 = 0x003f_03f0_3f03_f03f;
    const SWAR_L: u64 = 0x0001_0010_0100_1001;

    let mut cur_ctr = first;
    let mut rem = u64::from(count);
    let mut perms = 0u64;

    // 5-lane super-interleaved in-assembly scan (2 x 2x NEON + 1 x Scalar GPR)
    // for batches of 10 so any trailing remainder is even for the 2x fallback.
    let n5 = (count / 10) * 2;
    if n5 > 0 {
        let mut s_base = [0u64; 9];
        s_base[..7].copy_from_slice(&wd_base[..7]);
        s_base[7] = l7_keep;
        s_base[8] = l8_keep;
        let mut hit_outs = [[0u64; 3]; 5];
        let mut n5_rem = u64::from(n5);
        while n5_rem > 0 {
            let (hit_mask, next_ctr, next_n5) = unsafe {
                ctr_w_scan_5x_asm(
                    &consts,
                    &s_base,
                    cur_ctr,
                    n5_rem,
                    target_s,
                    lane2_or_mask,
                    &mut hit_outs,
                )
            };
            let done_batches = n5_rem - next_n5;
            perms += done_batches * 5;
            if hit_mask == 0 {
                cur_ctr = next_ctr;
                rem -= done_batches * 5;
                break;
            }
            let base_c = next_ctr;
            for (lane, out3) in hit_outs.into_iter().enumerate() {
                if ((hit_mask >> lane) & 1) != 0 {
                    let a0 = out3[0];
                    let a1 = out3[1];
                    let a2 = out3[2] | lane2_or_mask;
                    if swar_wots_sum_27_u64(a0, a1, a2) == target_s
                        && crate::keccak_evm::within_top_digit_cap(
                            top_digit_cap,
                            [a0, a1, a2].map(u64::swap_bytes),
                        )
                    {
                        return (Some((base_c + lane as u32, [a0, a1, a2])), perms);
                    }
                }
            }
            cur_ctr = base_c + 5;
            rem -= done_batches * 5;
            n5_rem = next_n5;
        }
    }

    while rem > 0 {
        let out0: uint64x2_t;
        let out1: uint64x2_t;
        let out2: uint64x2_t;
        let hit_flag: u64;
        let next_ctr: u32;
        let next_rem: u64;
        unsafe {
            asm!(
                "mov  {hit}, #0",
                "2:",
                // Build i7 (v11) and i8 (v21) from 24-bit (ctr, ctr + 1)
                // l7 = l7_keep | (cb[1] << 48) | (cb[2] << 56), l8 = l8_keep | cb[3]
                // Note: cb[1] = (ctr >> 16) & 0xff, cb[2] = (ctr >> 8) & 0xff, cb[3] = ctr & 0xff
                "lsr  w9,  {ctr:w}, #8",
                "rev16 w9, w9",
                "and  x9,  x9, #0xffff",
                "orr  x9,  {l7k}, x9, lsl #48",
                "and  w10, {ctr:w}, #0xff",
                "orr  x10, {l8k}, x10",
                "add  w11, {ctr:w}, #1",
                "lsr  w12, w11, #8",
                "rev16 w12, w12",
                "and  x12, x12, #0xffff",
                "orr  x12, {l7k}, x12, lsl #48",
                "and  x11, x11, #0xff",
                "orr  x11, {l8k}, x11",
                "fmov d11, x9",
                "ins  v11.d[1], x12",   // v11 = i7
                "fmov d21, x10",
                "ins  v21.d[1], x11",   // v21 = i8
                // Load i1=v10, i2=v20, i3=v5, i4=v15, i6=v1, c0=v25, c1=v26, pad16=v8
                "ldp  q10, q20, [{cs}, #80]",
                "ldp  q5,  q15, [{cs}, #112]",
                "ldp  q1,  q25, [{cs}, #144]",
                "ldp  q26, q8,  [{cs}, #176]",
                // c2 = i2 ^ i7 -> v27, c3 = i3 ^ i8 -> v28
                "eor  v27.16b, v20.16b, v11.16b",
                "eor  v28.16b, v5.16b,  v21.16b",
                // d1=v31, d2=v29, d3=v30, d4=v24
                "rax1 v31.2d, v25.2d, v27.2d",  // d1 = rax1(c0, c2)
                "rax1 v29.2d, v26.2d, v28.2d",  // d2 = rax1(c1, c3)
                "rax1 v30.2d, v27.2d, v15.2d",  // d3 = rax1(c2, i4)
                "rax1 v24.2d, v28.2d, v25.2d",  // d4 = rax1(c3, c0)
                // Round-0 Rho+Pi varying lanes
                "xar  v10.2d, v10.2d, v31.2d, #63",
                "xar  v20.2d, v20.2d, v29.2d, #2",
                "xar  v5.2d,  v5.2d,  v30.2d, #36",
                "xar  v15.2d, v15.2d, v24.2d, #37",
                "xar  v1.2d,  v1.2d,  v31.2d, #20",
                "xar  v11.2d, v11.2d, v29.2d, #58",
                "xar  v21.2d, v21.2d, v30.2d, #9",
                "xar  v8.2d,  v8.2d,  v31.2d, #19",
                "eor  v27.16b, v27.16b, v27.16b",
                "xar  v6.2d,  v27.2d, v24.2d, #44",
                "xar  v17.2d, v27.2d, v31.2d, #54",
                "xar  v2.2d,  v27.2d, v29.2d, #21",
                "xar  v12.2d, v27.2d, v30.2d, #39",
                "xar  v22.2d, v27.2d, v24.2d, #25",
                "xar  v18.2d, v27.2d, v29.2d, #49",
                "xar  v3.2d,  v27.2d, v30.2d, #43",
                "xar  v13.2d, v27.2d, v24.2d, #56",
                "xar  v9.2d,  v27.2d, v29.2d, #3",
                "xar  v19.2d, v27.2d, v30.2d, #8",
                "xar  v4.2d,  v27.2d, v24.2d, #50",
                "xar  v24.2d, v27.2d, v31.2d, #62",
                // Load 5 constant Round-0 Rho+Pi lanes: k0, k16, k7, k23, k14
                "ldp  q0,  q16, [{cs}, #0]",
                "ldp  q7,  q23, [{cs}, #32]",
                "ldr  q14,      [{cs}, #64]",
                "mov  {rc}, {rc_base}",
                asm_r0_chi_through_r23_out3!(),
                // Check lane 0 SWAR 27-digit sum in GPRs (zero u128!)
                "umov x9,  v0.d[0]",
                "umov x10, v1.d[0]",
                "umov x11, v2.d[0]",
                "orr  x11, x11, {l2m}",
                "rev  x9,  x9",
                "rev  x10, x10",
                "rev  x11, x11",
                "lsr  x12, x9,  #4",
                "and  x13, x12, {sw_d}",
                "lsr  x12, x12, #6",
                "and  x12, x12, {sw_d}",
                "add  x13, x13, x12",
                "lsr  x12, x10, #2",
                "and  x14, x12, {sw_d}",
                "lsr  x12, x12, #6",
                "and  x12, x12, {sw_d}",
                "add  x13, x13, x14",
                "add  x13, x13, x12",
                "lsr  x12, x11, #30",
                "and  x12, x12, #0x3fffffff",
                "and  x14, x12, {sw_d}",
                "lsr  x12, x12, #6",
                "and  x12, x12, {sw_d}",
                "add  x13, x13, x14",
                "add  x13, x13, x12",
                "mul  x13, x13, {sw_l}",
                "lsr  x13, x13, #48",
                "and  x13, x13, #0xfff",
                "and  x12, x9,  #0xf",
                "lsl  x12, x12, #2",
                "orr  x12, x12, x10, lsr #62",
                "add  x13, x13, x12",
                "and  x12, x10, #0x3",
                "lsl  x12, x12, #4",
                "orr  x12, x12, x11, lsr #60",
                "add  x13, x13, x12",
                "cmp  w13, {tgt:w}",
                "b.eq 3f",
                // Check lane 1 SWAR 27-digit sum in GPRs
                "umov x9,  v0.d[1]",
                "umov x10, v1.d[1]",
                "umov x11, v2.d[1]",
                "orr  x11, x11, {l2m}",
                "rev  x9,  x9",
                "rev  x10, x10",
                "rev  x11, x11",
                "lsr  x12, x9,  #4",
                "and  x13, x12, {sw_d}",
                "lsr  x12, x12, #6",
                "and  x12, x12, {sw_d}",
                "add  x13, x13, x12",
                "lsr  x12, x10, #2",
                "and  x14, x12, {sw_d}",
                "lsr  x12, x12, #6",
                "and  x12, x12, {sw_d}",
                "add  x13, x13, x14",
                "add  x13, x13, x12",
                "lsr  x12, x11, #30",
                "and  x12, x12, #0x3fffffff",
                "and  x14, x12, {sw_d}",
                "lsr  x12, x12, #6",
                "and  x12, x12, {sw_d}",
                "add  x13, x13, x14",
                "add  x13, x13, x12",
                "mul  x13, x13, {sw_l}",
                "lsr  x13, x13, #48",
                "and  x13, x13, #0xfff",
                "and  x12, x9,  #0xf",
                "lsl  x12, x12, #2",
                "orr  x12, x12, x10, lsr #62",
                "add  x13, x13, x12",
                "and  x12, x10, #0x3",
                "lsl  x12, x12, #4",
                "orr  x12, x12, x11, lsr #60",
                "add  x13, x13, x12",
                "cmp  w13, {tgt:w}",
                "b.eq 3f",
                "add  {ctr:w}, {ctr:w}, #2",
                "subs {rem}, {rem}, #2",
                "b.ne 2b",
                "b    4f",
                "3:",
                "mov  {hit}, #1",
                "sub  {rem}, {rem}, #2",
                "4:",
                cs = in(reg) consts.as_ptr(),
                rc_base = in(reg) RC.as_ptr(),
                l7k = in(reg) l7_keep,
                l8k = in(reg) l8_keep,
                l2m = in(reg) lane2_or_mask,
                sw_d = in(reg) SWAR_D,
                sw_l = in(reg) SWAR_L,
                tgt = in(reg) u32::from(target_s),
                ctr = inout(reg) cur_ctr => next_ctr,
                rem = inout(reg) rem => next_rem,
                rc = out(reg) _,
                cnt = out(reg) _,
                hit = out(reg) hit_flag,
                out("x9") _, out("x10") _, out("x11") _, out("x12") _,
                out("x13") _, out("x14") _,
                lateout("v0") out0,
                lateout("v1") out1,
                lateout("v2") out2,
                out("v3") _, out("v4") _, out("v5") _, out("v6") _,
                out("v7") _, out("v8") _, out("v9") _, out("v10") _,
                out("v11") _, out("v12") _, out("v13") _, out("v14") _,
                out("v15") _, out("v16") _, out("v17") _, out("v18") _,
                out("v19") _, out("v20") _, out("v21") _, out("v22") _,
                out("v23") _, out("v24") _, out("v25") _, out("v26") _,
                out("v27") _, out("v28") _, out("v29") _, out("v30") _,
                out("v31") _,
                options(nostack, readonly),
            );
        }
        perms += rem - next_rem;
        if hit_flag == 0 {
            break;
        }
        let c_lo = next_ctr;
        let c_hi = c_lo.wrapping_add(1);
        let a0 = vgetq_lane_u64::<0>(out0);
        let a1 = vgetq_lane_u64::<0>(out1);
        let a2 = vgetq_lane_u64::<0>(out2) | lane2_or_mask;
        if swar_wots_sum_27_u64(a0, a1, a2) == target_s
            && crate::keccak_evm::within_top_digit_cap(
                top_digit_cap,
                [a0, a1, a2].map(u64::swap_bytes),
            )
        {
            return (Some((c_lo, [a0, a1, a2])), perms);
        }
        let b0 = vgetq_lane_u64::<1>(out0);
        let b1 = vgetq_lane_u64::<1>(out1);
        let b2 = vgetq_lane_u64::<1>(out2) | lane2_or_mask;
        if swar_wots_sum_27_u64(b0, b1, b2) == target_s
            && crate::keccak_evm::within_top_digit_cap(
                top_digit_cap,
                [b0, b1, b2].map(u64::swap_bytes),
            )
        {
            return (Some((c_hi, [b0, b1, b2])), perms);
        }
        cur_ctr = next_ctr.wrapping_add(2);
        rem = next_rem;
    }
    (None, perms)
}

/// Derive PORS leaf secrets and immediately hash them into PORS leaves
/// 2 at a time in NEON registers (no intermediate `[u8; 20]` copy).
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn pors_leaf_batch_2x(
    sk_base: &[u64; 10],
    lf_base: &[u64; 5],
    first_leaf: u32,
    out: &mut [[u8; 20]],
) {
    assert!(out.len().is_multiple_of(2));
    let zero = vdupq_n_u64(0);
    let pad16 = vdupq_n_u64(0x8000_0000_0000_0000);
    let pad01 = vdupq_n_u64(0x01u64 << 48);
    let mask32 = vdupq_n_u64(0xffff_ffff);

    let sk0 = vdupq_n_u64(sk_base[0]);
    let sk1 = vdupq_n_u64(sk_base[1]);
    let sk2 = vdupq_n_u64(sk_base[2]);
    let sk3 = vdupq_n_u64(sk_base[3]);
    let sk4 = vdupq_n_u64(sk_base[4]);
    let sk5 = vdupq_n_u64(sk_base[5]);
    let sk6 = vdupq_n_u64(sk_base[6]);
    let sk7 = vdupq_n_u64(sk_base[7]);
    let sk8_lo = sk_base[8] & 0xffff_ffff;
    let sk9 = vdupq_n_u64(sk_base[9]); // height=0, step=0, pad 0x01 at byte 74

    let lf0 = vdupq_n_u64(lf_base[0]);
    let lf1 = vdupq_n_u64(lf_base[1]);
    let lf2 = vdupq_n_u64(lf_base[2]);
    let lf3 = vdupq_n_u64(lf_base[3]);
    let lf4_lo = lf_base[4] & 0xffff_ffff;

    for pair in 0..(out.len() / 2) {
        let idx0 = first_leaf + (2 * pair) as u32;
        let idx1 = idx0 + 1;
        let b0 = u32::from_le_bytes(idx0.to_be_bytes()) as u64;
        let b1 = u32::from_le_bytes(idx1.to_be_bytes()) as u64;
        // SAFETY: neon,sha3 enabled.
        let (s0, s1, s2) = unsafe {
            let sk8 = pair_u64(sk8_lo | (b0 << 32), sk8_lo | (b1 << 32));
            permute_sparse11_out3(
                sk0, sk1, sk2, sk3, sk4, sk5, sk6, sk7, sk8, sk9, zero, pad16, zero,
            )
        };
        // Feed (s0, s1, s2) directly into PORS leaf hash in NEON registers!
        let lf4 = unsafe { pair_u64(lf4_lo | (b0 << 32), lf4_lo | (b1 << 32)) };
        let lf5 = vshlq_n_u64::<16>(s0);
        let lf6 = vorrq_u64(vshrq_n_u64::<48>(s0), vshlq_n_u64::<16>(s1));
        let lf7 = vorrq_u64(
            vorrq_u64(
                vshrq_n_u64::<48>(s1),
                vshlq_n_u64::<16>(vandq_u64(s2, mask32)),
            ),
            pad01,
        );
        // SAFETY: neon,sha3 enabled.
        let (l0, l1, l2) =
            unsafe { permute_sparse8_out3(lf0, lf1, lf2, lf3, lf4, lf5, lf6, lf7, pad16, zero) };
        let (o0, o1) = unsafe { unpack_20(l0, l1, l2) };
        out[2 * pair] = o0;
        out[2 * pair + 1] = o1;
    }
}

/// Hash two independent PORS leaf secrets (`idx0, sk0` and `idx1, sk1`) in parallel.
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn pors_leaf_pair_2x(
    lf_base: &[u64; 5],
    idx0: u32,
    sk0: &[u8; 20],
    idx1: u32,
    sk1: &[u8; 20],
) -> ([u8; 20], [u8; 20]) {
    let zero = vdupq_n_u64(0);
    let pad16 = vdupq_n_u64(0x8000_0000_0000_0000);
    let pad01 = vdupq_n_u64(0x01u64 << 48);
    let lf0 = vdupq_n_u64(lf_base[0]);
    let lf1 = vdupq_n_u64(lf_base[1]);
    let lf2 = vdupq_n_u64(lf_base[2]);
    let lf3 = vdupq_n_u64(lf_base[3]);
    let lf4_lo = lf_base[4] & 0xffff_ffff;
    let b0 = u32::from_le_bytes(idx0.to_be_bytes()) as u64;
    let b1 = u32::from_le_bytes(idx1.to_be_bytes()) as u64;
    let s0_0 = u64::from_le_bytes(sk0[0..8].try_into().unwrap());
    let s0_1 = u64::from_le_bytes(sk0[8..16].try_into().unwrap());
    let s0_2 = u32::from_le_bytes(sk0[16..20].try_into().unwrap()) as u64;
    let s1_0 = u64::from_le_bytes(sk1[0..8].try_into().unwrap());
    let s1_1 = u64::from_le_bytes(sk1[8..16].try_into().unwrap());
    let s1_2 = u32::from_le_bytes(sk1[16..20].try_into().unwrap()) as u64;
    // SAFETY: neon,sha3 enabled.
    unsafe {
        let lf4 = pair_u64(lf4_lo | (b0 << 32), lf4_lo | (b1 << 32));
        let lf5 = pair_u64(s0_0 << 16, s1_0 << 16);
        let lf6 = pair_u64((s0_0 >> 48) | (s0_1 << 16), (s1_0 >> 48) | (s1_1 << 16));
        let lf7 = vorrq_u64(
            pair_u64((s0_1 >> 48) | (s0_2 << 16), (s1_1 >> 48) | (s1_2 << 16)),
            pad01,
        );
        let (l0, l1, l2) =
            permute_sparse8_out3(lf0, lf1, lf2, lf3, lf4, lf5, lf6, lf7, pad16, zero);
        unpack_20(l0, l1, l2)
    }
}

/// Hash two Merkle parent nodes (82 B input each) in parallel with sparse Round 0 & row-0 Round 23.
#[target_feature(enable = "neon,sha3")]
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn merkle_node_pair_2x(
    nd_base: &[u64; 5],
    height: u8,
    par0: u32,
    left0: &[u8; 20],
    right0: &[u8; 20],
    par1: u32,
    left1: &[u8; 20],
    right1: &[u8; 20],
) -> ([u8; 20], [u8; 20]) {
    let zero = vdupq_n_u64(0);
    let pad16 = vdupq_n_u64(0x8000_0000_0000_0000);
    let i0 = vdupq_n_u64(nd_base[0]);
    let i1 = vdupq_n_u64(nd_base[1]);
    let i2 = vdupq_n_u64(nd_base[2]);
    let i3 = vdupq_n_u64(nd_base[3]);
    let l4_lo = nd_base[4] & 0xffff_ffff;
    let h = u64::from(height);

    let pack_lr = |l: &[u8; 20], r: &[u8; 20]| -> [u64; 6] {
        let l0 = u64::from_le_bytes(l[0..8].try_into().unwrap());
        let l1 = u64::from_le_bytes(l[8..16].try_into().unwrap());
        let l2 = u32::from_le_bytes(l[16..20].try_into().unwrap()) as u64;
        let r0 = u64::from_le_bytes(r[0..8].try_into().unwrap());
        let r1 = u64::from_le_bytes(r[8..16].try_into().unwrap());
        let r2 = u32::from_le_bytes(r[16..20].try_into().unwrap()) as u64;
        [
            h | (l0 << 16),
            (l0 >> 48) | (l1 << 16),
            (l1 >> 48) | (l2 << 16) | (r0 << 48),
            (r0 >> 16) | (r1 << 48),
            (r1 >> 16) | (r2 << 48),
            (r2 >> 16) | (0x01u64 << 16),
        ]
    };
    let p0 = pack_lr(left0, right0);
    let p1 = pack_lr(left1, right1);
    let b0 = u32::from_le_bytes(par0.to_be_bytes()) as u64;
    let b1 = u32::from_le_bytes(par1.to_be_bytes()) as u64;

    // SAFETY: neon,sha3 enabled.
    unsafe {
        let i4 = pair_u64(l4_lo | (b0 << 32), l4_lo | (b1 << 32));
        let i5 = pair_u64(p0[0], p1[0]);
        let i6 = pair_u64(p0[1], p1[1]);
        let i7 = pair_u64(p0[2], p1[2]);
        let i8 = pair_u64(p0[3], p1[3]);
        let i9 = pair_u64(p0[4], p1[4]);
        let i10 = pair_u64(p0[5], p1[5]);
        let (o0, o1, o2) =
            permute_sparse11_out3(i0, i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, pad16, zero);
        unpack_20(o0, o1, o2)
    }
}

/// Hash a slice of pre-derived PORS leaf secrets (`secrets.len() == out.len()`,
/// even) using 5-lane super-interleaved Keccak (2 x 2x NEON + 1 x Scalar GPR)
/// with a 2-lane tail for the final `< 5` even remainder.
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn pors_leaf_slice_2x(
    lf_base: &[u64; 5],
    first_idx: u32,
    secrets: &[[u8; 20]],
    out: &mut [[u8; 20]],
) {
    assert_eq!(secrets.len(), out.len());
    assert!(out.len().is_multiple_of(2));
    let l4_lo = lf_base[4] & 0xffff_ffff;
    let pad01 = 0x01u64 << 48;
    let pack_sk = |sk: &[u8; 20]| -> [u64; 3] {
        let s0 = u64::from_le_bytes(sk[0..8].try_into().unwrap());
        let s1 = u64::from_le_bytes(sk[8..16].try_into().unwrap());
        let s2 = u32::from_le_bytes(sk[16..20].try_into().unwrap()) as u64;
        [
            s0 << 16,
            (s0 >> 48) | (s1 << 16),
            (s1 >> 48) | (s2 << 16) | pad01,
        ]
    };

    let n5 = (out.len() / 10) * 2;
    let mut pos = 0usize;
    if n5 > 0 {
        unsafe {
            pors_leaf_slice_5x_asm(lf_base, first_idx, secrets, out, n5 as u64);
        }
        pos = n5 * 5;
    }

    let zero = vdupq_n_u64(0);
    let pad16 = vdupq_n_u64(0x8000_0000_0000_0000);
    let pad01_v = vdupq_n_u64(pad01);
    let lf0 = vdupq_n_u64(lf_base[0]);
    let lf1 = vdupq_n_u64(lf_base[1]);
    let lf2 = vdupq_n_u64(lf_base[2]);
    let lf3 = vdupq_n_u64(lf_base[3]);
    while pos < out.len() {
        let i0 = first_idx + pos as u32;
        let i1 = i0 + 1;
        let p0 = pack_sk(&secrets[pos]);
        let p1 = pack_sk(&secrets[pos + 1]);
        let b0 = u32::from_le_bytes(i0.to_be_bytes()) as u64;
        let b1 = u32::from_le_bytes(i1.to_be_bytes()) as u64;
        // SAFETY: neon,sha3 enabled.
        let (o0, o1) = unsafe {
            let lf4 = pair_u64(l4_lo | (b0 << 32), l4_lo | (b1 << 32));
            let lf5 = pair_u64(p0[0], p1[0]);
            let lf6 = pair_u64(p0[1], p1[1]);
            let lf7 = vorrq_u64(pair_u64(p0[2], p1[2]), pad01_v);
            let (l0, l1, l2) =
                permute_sparse8_out3(lf0, lf1, lf2, lf3, lf4, lf5, lf6, lf7, pad16, zero);
            unpack_20(l0, l1, l2)
        };
        out[pos] = o0;
        out[pos + 1] = o1;
        pos += 2;
    }
}

/// Hash a slice of Merkle parent pairs (`children.len() == 2 * parents.len()`,
/// `parents.len()` even) using 5-lane super-interleaved Keccak with a 2-lane tail.
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn merkle_node_slice_2x(
    nd_base: &[u64; 5],
    height: u8,
    first_parent: u32,
    children: &[[u8; 20]],
    parents: &mut [[u8; 20]],
) {
    assert_eq!(children.len(), 2 * parents.len());
    assert!(parents.len().is_multiple_of(2));
    let l4_lo = nd_base[4] & 0xffff_ffff;
    let h = u64::from(height);
    let pack_lr = |l: &[u8; 20], r: &[u8; 20]| -> [u64; 6] {
        let l0 = u64::from_le_bytes(l[0..8].try_into().unwrap());
        let l1 = u64::from_le_bytes(l[8..16].try_into().unwrap());
        let l2 = u32::from_le_bytes(l[16..20].try_into().unwrap()) as u64;
        let r0 = u64::from_le_bytes(r[0..8].try_into().unwrap());
        let r1 = u64::from_le_bytes(r[8..16].try_into().unwrap());
        let r2 = u32::from_le_bytes(r[16..20].try_into().unwrap()) as u64;
        [
            h | (l0 << 16),
            (l0 >> 48) | (l1 << 16),
            (l1 >> 48) | (l2 << 16) | (r0 << 48),
            (r0 >> 16) | (r1 << 48),
            (r1 >> 16) | (r2 << 48),
            (r2 >> 16) | (0x01u64 << 16),
        ]
    };

    let n5 = (parents.len() / 10) * 2;
    let mut pos = 0usize;
    if n5 > 0 {
        unsafe {
            merkle_node_slice_5x_asm(nd_base, height, first_parent, children, parents, n5 as u64);
        }
        pos = n5 * 5;
    }

    let zero = vdupq_n_u64(0);
    let pad16 = vdupq_n_u64(0x8000_0000_0000_0000);
    let i0 = vdupq_n_u64(nd_base[0]);
    let i1 = vdupq_n_u64(nd_base[1]);
    let i2 = vdupq_n_u64(nd_base[2]);
    let i3 = vdupq_n_u64(nd_base[3]);
    while pos < parents.len() {
        let j0 = pos;
        let j1 = pos + 1;
        let p0 = pack_lr(&children[2 * j0], &children[2 * j0 + 1]);
        let p1 = pack_lr(&children[2 * j1], &children[2 * j1 + 1]);
        let b0 = u32::from_le_bytes((first_parent + j0 as u32).to_be_bytes()) as u64;
        let b1 = u32::from_le_bytes((first_parent + j1 as u32).to_be_bytes()) as u64;
        // SAFETY: neon,sha3 enabled.
        let (o0, o1) = unsafe {
            let i4 = pair_u64(l4_lo | (b0 << 32), l4_lo | (b1 << 32));
            let i5 = pair_u64(p0[0], p1[0]);
            let i6 = pair_u64(p0[1], p1[1]);
            let i7 = pair_u64(p0[2], p1[2]);
            let i8 = pair_u64(p0[3], p1[3]);
            let i9 = pair_u64(p0[4], p1[4]);
            let i10 = pair_u64(p0[5], p1[5]);
            let (v0, v1, v2) =
                permute_sparse11_out3(i0, i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, pad16, zero);
            unpack_20(v0, v1, v2)
        };
        parents[j0] = o0;
        parents[j1] = o1;
        pos += 2;
    }
}

// ============================================================================
// 5-Lane Super-Interleaved Keccak-f[1600] (2 x 2x NEON FEAT_SHA3 + 1 x Scalar)
// ============================================================================

macro_rules! asm_k5_neon_theta {
    () => {
        "eor3 v25.16b, v0.16b, v5.16b, v10.16b\n\
         eor3 v26.16b, v1.16b, v6.16b, v11.16b\n\
         eor3 v27.16b, v2.16b, v7.16b, v12.16b\n\
         eor3 v28.16b, v3.16b, v8.16b, v13.16b\n\
         eor3 v29.16b, v4.16b, v9.16b, v14.16b\n\
         eor3 v25.16b, v25.16b, v15.16b, v20.16b\n\
         eor3 v26.16b, v26.16b, v16.16b, v21.16b\n\
         eor3 v27.16b, v27.16b, v17.16b, v22.16b\n\
         eor3 v28.16b, v28.16b, v18.16b, v23.16b\n\
         eor3 v29.16b, v29.16b, v19.16b, v24.16b\n\
         rax1 v30.2d, v29.2d, v26.2d\n\
         rax1 v31.2d, v25.2d, v27.2d\n\
         rax1 v25.2d, v28.2d, v25.2d\n\
         rax1 v28.2d, v26.2d, v28.2d\n\
         rax1 v26.2d, v27.2d, v29.2d\n"
    };
}

macro_rules! asm_k5_neon_rhopi {
    () => {
        "eor  v0.16b, v0.16b, v30.16b\n\
         xar  v27.2d, v6.2d,  v31.2d, #20\n\
         xar  v6.2d,  v9.2d,  v25.2d, #44\n\
         xar  v9.2d,  v22.2d, v28.2d, #3\n\
         xar  v22.2d, v14.2d, v25.2d, #25\n\
         xar  v14.2d, v20.2d, v30.2d, #46\n\
         xar  v20.2d, v2.2d,  v28.2d, #2\n\
         xar  v2.2d,  v12.2d, v28.2d, #21\n\
         xar  v12.2d, v13.2d, v26.2d, #39\n\
         xar  v13.2d, v19.2d, v25.2d, #56\n\
         xar  v19.2d, v23.2d, v26.2d, #8\n\
         xar  v23.2d, v15.2d, v30.2d, #23\n\
         xar  v15.2d, v4.2d,  v25.2d, #37\n\
         xar  v4.2d,  v24.2d, v25.2d, #50\n\
         xar  v24.2d, v21.2d, v31.2d, #62\n\
         xar  v21.2d, v8.2d,  v26.2d, #9\n\
         xar  v8.2d,  v16.2d, v31.2d, #19\n\
         xar  v16.2d, v5.2d,  v30.2d, #28\n\
         xar  v5.2d,  v3.2d,  v26.2d, #36\n\
         xar  v3.2d,  v18.2d, v26.2d, #43\n\
         xar  v18.2d, v17.2d, v28.2d, #49\n\
         xar  v17.2d, v11.2d, v31.2d, #54\n\
         xar  v11.2d, v7.2d,  v28.2d, #58\n\
         xar  v7.2d,  v10.2d, v30.2d, #61\n\
         xar  v10.2d, v1.2d,  v31.2d, #63\n"
    };
}

macro_rules! asm_k5_neon_chi {
    () => {
        "ld1r {{v31.2d}}, [x22], #8\n\
         mov  v25.16b, v0.16b\n\
         bcax v0.16b,  v25.16b, v2.16b,  v27.16b\n\
         bcax v1.16b,  v27.16b, v3.16b,  v2.16b\n\
         bcax v2.16b,  v2.16b,  v4.16b,  v3.16b\n\
         bcax v3.16b,  v3.16b,  v25.16b, v4.16b\n\
         bcax v4.16b,  v4.16b,  v27.16b, v25.16b\n\
         eor  v0.16b,  v0.16b,  v31.16b\n\
         mov  v25.16b, v5.16b\n mov v26.16b, v6.16b\n\
         bcax v5.16b,  v25.16b, v7.16b,  v26.16b\n\
         bcax v6.16b,  v26.16b, v8.16b,  v7.16b\n\
         bcax v7.16b,  v7.16b,  v9.16b,  v8.16b\n\
         bcax v8.16b,  v8.16b,  v25.16b, v9.16b\n\
         bcax v9.16b,  v9.16b,  v26.16b, v25.16b\n\
         mov  v25.16b, v10.16b\n mov v26.16b, v11.16b\n\
         bcax v10.16b, v25.16b, v12.16b, v26.16b\n\
         bcax v11.16b, v26.16b, v13.16b, v12.16b\n\
         bcax v12.16b, v12.16b, v14.16b, v13.16b\n\
         bcax v13.16b, v13.16b, v25.16b, v14.16b\n\
         bcax v14.16b, v14.16b, v26.16b, v25.16b\n\
         mov  v25.16b, v15.16b\n mov v26.16b, v16.16b\n\
         bcax v15.16b, v25.16b, v17.16b, v26.16b\n\
         bcax v16.16b, v26.16b, v18.16b, v17.16b\n\
         bcax v17.16b, v17.16b, v19.16b, v18.16b\n\
         bcax v18.16b, v18.16b, v25.16b, v19.16b\n\
         bcax v19.16b, v19.16b, v26.16b, v25.16b\n\
         mov  v25.16b, v20.16b\n mov v26.16b, v21.16b\n\
         bcax v20.16b, v25.16b, v22.16b, v26.16b\n\
         bcax v21.16b, v26.16b, v23.16b, v22.16b\n\
         bcax v22.16b, v22.16b, v24.16b, v23.16b\n\
         bcax v23.16b, v23.16b, v25.16b, v24.16b\n\
         bcax v24.16b, v24.16b, v26.16b, v25.16b\n"
    };
}

macro_rules! asm_k5_super_round {
    () => {
        concat!(
            asm_k5_neon_theta!(),
            "ldr x28,      [x21, #0]\n\
             ldp x23, x24, [x21, #8]\n\
             ldp x25, x26, [x21, #24]\n\
             ldr x27,      [x21, #40]\n\
             eor x23, x23, x0\n  eor x23, x23, x5\n  eor x23, x23, x10\n eor x23, x23, x15\n\
             eor x24, x24, x1\n  eor x24, x24, x6\n  eor x24, x24, x11\n eor x24, x24, x16\n\
             eor x25, x25, x2\n  eor x25, x25, x7\n  eor x25, x25, x12\n eor x25, x25, x17\n\
             eor x26, x26, x3\n  eor x26, x26, x8\n  eor x26, x26, x13\n eor x26, x26, x20\n\
             eor x27, x27, x4\n  eor x27, x27, x9\n  eor x27, x27, x14\n eor x27, x27, x28\n",
            asm_k5_neon_rhopi!(),
            "eor x28, x27, x24, ror #63\n\
             eor x0, x0, x28\n eor x5, x5, x28\n eor x10, x10, x28\n eor x15, x15, x28\n\
             str x28, [x21, #48]\n\
             eor x28, x23, x25, ror #63\n\
             eor x1, x1, x28\n eor x6, x6, x28\n eor x11, x11, x28\n eor x16, x16, x28\n\
             str x28, [x21, #56]\n\
             eor x28, x24, x26, ror #63\n\
             eor x2, x2, x28\n eor x7, x7, x28\n eor x12, x12, x28\n eor x17, x17, x28\n\
             str x28, [x21, #64]\n\
             eor x28, x25, x27, ror #63\n\
             eor x3, x3, x28\n eor x8, x8, x28\n eor x13, x13, x28\n eor x20, x20, x28\n\
             ldr x25, [x21, #32]\n eor x25, x25, x28\n",
            asm_k5_neon_chi!(),
            "eor x28, x26, x23, ror #63\n\
             eor x4, x4, x28\n eor x9, x9, x28\n eor x14, x14, x28\n\
             ldr x27, [x21, #0]\n  eor x27, x27, x28\n str x27, [x21, #0]\n\
             ldr x26, [x21, #40]\n eor x26, x26, x28\n\
             ldp x23, x24, [x21, #8]\n ldp x27, x28, [x21, #48]\n\
             eor x23, x23, x27\n eor x24, x24, x28\n\
             ldr x27, [x21, #24]\n ldr x28, [x21, #64]\n eor x27, x27, x28\n\
             ror x28, x6,  #20\n ror x6,  x9,  #44\n ror x9,  x27, #3\n\
             ror x27, x14, #25\n ror x14, x23, #46\n ror x23, x2,  #2\n",
            asm_k5_neon_theta!(),
            "ror x2,  x12, #21\n ror x12, x13, #39\n ldr x13, [x21, #0]\n ror x13, x13, #56\n\
             ror x25, x25, #8\n  str x25, [x21, #0]\n ror x25, x15, #23\n ror x15, x4,  #37\n\
             ror x4,  x26, #50\n ror x26, x24, #62\n ror x24, x8,  #9\n  ror x8,  x16, #19\n\
             ror x16, x5,  #28\n ror x5,  x3,  #36\n ror x3,  x20, #43\n ror x20, x17, #49\n\
             ror x17, x11, #54\n ror x11, x7,  #58\n ror x7,  x10, #61\n ror x10, x1,  #63\n\
             mov x1,  x28\n",
            asm_k5_neon_rhopi!(),
            "bic x28, x27, x24\n eor x28, x28, x23\n str x28, [x21, #8]\n\
             bic x28, x25, x27\n eor x28, x28, x24\n str x28, [x21, #16]\n\
             bic x28, x26, x25\n eor x28, x28, x27\n str x28, [x21, #24]\n\
             bic x28, x23, x26\n eor x28, x28, x25\n str x28, [x21, #32]\n\
             bic x28, x24, x23\n eor x28, x28, x26\n str x28, [x21, #40]\n\
             bic x23, x2, x1\n bic x24, x3, x2\n bic x25, x4, x3\n bic x26, x0, x4\n bic x27, x1, x0\n\
             ldr x28, [x21, #96]\n\
             eor x0, x0, x23\n eor x1, x1, x24\n eor x2, x2, x25\n eor x3, x3, x26\n eor x4, x4, x27\n\
             ldr x23, [x28], #8\n str x28, [x21, #96]\n eor x0, x0, x23\n",
            asm_k5_neon_chi!(),
            "bic x23, x7, x6\n bic x24, x8, x7\n bic x25, x9, x8\n bic x26, x5, x9\n bic x27, x6, x5\n\
             eor x5, x5, x23\n eor x6, x6, x24\n eor x7, x7, x25\n eor x8, x8, x26\n eor x9, x9, x27\n\
             bic x23, x12, x11\n bic x24, x13, x12\n bic x25, x14, x13\n bic x26, x10, x14\n bic x27, x11, x10\n\
             eor x10, x10, x23\n eor x11, x11, x24\n eor x12, x12, x25\n eor x13, x13, x26\n eor x14, x14, x27\n\
             ldr x28, [x21, #0]\n\
             bic x23, x17, x16\n bic x24, x20, x17\n bic x25, x28, x20\n bic x26, x15, x28\n bic x27, x16, x15\n\
             eor x15, x15, x23\n eor x16, x16, x24\n eor x17, x17, x25\n eor x20, x20, x26\n eor x28, x28, x27\n\
             str x28, [x21, #0]\n",
        )
    };
}

#[inline(always)]
fn pack_out20(o0: u64, o1: u64, o2: u64) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..8].copy_from_slice(&o0.to_le_bytes());
    out[8..16].copy_from_slice(&o1.to_le_bytes());
    out[16..20].copy_from_slice(&o2.to_le_bytes()[..4]);
    out
}

/// Complete NEON Sparse-11 Round 0:
/// `v0..v10` = inputs `0..10`, `v16` = `pad16`. Leaves `B[1]` in `v27` for `asm_k5_neon_chi!()`.
macro_rules! asm_k5_neon_r0_sp11_full {
    () => {
        "eor3 v25.16b, v0.16b, v5.16b, v10.16b\n\
         eor3 v26.16b, v1.16b, v6.16b, v16.16b\n\
         eor  v27.16b, v2.16b, v7.16b\n\
         eor  v28.16b, v3.16b, v8.16b\n\
         eor  v29.16b, v4.16b, v9.16b\n\
         rax1 v30.2d,  v29.2d, v26.2d\n\
         rax1 v31.2d,  v25.2d, v27.2d\n\
         rax1 v25.2d,  v28.2d, v25.2d\n\
         rax1 v28.2d,  v26.2d, v28.2d\n\
         rax1 v26.2d,  v27.2d, v29.2d\n\
         xar  v20.2d,  v2.2d,  v28.2d, #2\n\
         xar  v21.2d,  v8.2d,  v26.2d, #9\n\
         xar  v15.2d,  v4.2d,  v25.2d, #37\n\
         xar  v8.2d,   v16.2d, v31.2d, #19\n\
         xar  v16.2d,  v5.2d,  v30.2d, #28\n\
         xar  v5.2d,   v3.2d,  v26.2d, #36\n\
         xar  v11.2d,  v7.2d,  v28.2d, #58\n\
         xar  v7.2d,   v10.2d, v30.2d, #61\n\
         xar  v10.2d,  v1.2d,  v31.2d, #63\n\
         xar  v27.2d,  v6.2d,  v31.2d, #20\n\
         xar  v6.2d,   v9.2d,  v25.2d, #44\n\
         eor  v0.16b,  v0.16b, v30.16b\n\
         eor  v29.16b, v29.16b, v29.16b\n\
         xar  v17.2d,  v29.2d, v31.2d, #54\n\
         xar  v2.2d,   v29.2d, v28.2d, #21\n\
         xar  v12.2d,  v29.2d, v26.2d, #39\n\
         xar  v22.2d,  v29.2d, v25.2d, #25\n\
         xar  v23.2d,  v29.2d, v30.2d, #23\n\
         xar  v18.2d,  v29.2d, v28.2d, #49\n\
         xar  v3.2d,   v29.2d, v26.2d, #43\n\
         xar  v13.2d,  v29.2d, v25.2d, #56\n\
         xar  v14.2d,  v29.2d, v30.2d, #46\n\
         xar  v24.2d,  v29.2d, v31.2d, #62\n\
         xar  v9.2d,   v29.2d, v28.2d, #3\n\
         xar  v19.2d,  v29.2d, v26.2d, #8\n\
         xar  v4.2d,   v29.2d, v25.2d, #50\n"
    };
}

/// Complete NEON Sparse-8 Round 0 (`v0..v7` = inputs, `v16` = `pad16`, `v8..v15, v17..v24 == 0`).
/// Leaves `B[1]` in `v27` so `asm_k5_neon_chi!()` completes Chi + Iota(RC[0]).
macro_rules! asm_k5_neon_r0_sp8_full {
    () => {
        "eor  v25.16b, v0.16b, v5.16b\n\
         eor3 v26.16b, v1.16b, v6.16b, v16.16b\n\
         eor  v27.16b, v2.16b, v7.16b\n\
         mov  v28.16b, v3.16b\n\
         mov  v29.16b, v4.16b\n\
         rax1 v30.2d,  v29.2d, v26.2d\n\
         rax1 v31.2d,  v25.2d, v27.2d\n\
         rax1 v25.2d,  v28.2d, v25.2d\n\
         rax1 v28.2d,  v26.2d, v28.2d\n\
         rax1 v26.2d,  v27.2d, v29.2d\n\
         xar  v20.2d,  v2.2d,  v28.2d, #2\n\
         xar  v15.2d,  v4.2d,  v25.2d, #37\n\
         xar  v8.2d,   v16.2d, v31.2d, #19\n\
         xar  v16.2d,  v5.2d,  v30.2d, #28\n\
         xar  v5.2d,   v3.2d,  v26.2d, #36\n\
         xar  v11.2d,  v7.2d,  v28.2d, #58\n\
         xar  v10.2d,  v1.2d,  v31.2d, #63\n\
         xar  v27.2d,  v6.2d,  v31.2d, #20\n\
         eor  v0.16b,  v0.16b, v30.16b\n\
         eor  v29.16b, v29.16b, v29.16b\n\
         xar  v21.2d,  v29.2d, v26.2d, #9\n\
         xar  v6.2d,   v29.2d, v25.2d, #44\n\
         xar  v7.2d,   v29.2d, v30.2d, #61\n\
         xar  v17.2d,  v29.2d, v31.2d, #54\n\
         xar  v2.2d,   v29.2d, v28.2d, #21\n\
         xar  v12.2d,  v29.2d, v26.2d, #39\n\
         xar  v22.2d,  v29.2d, v25.2d, #25\n\
         xar  v23.2d,  v29.2d, v30.2d, #23\n\
         xar  v18.2d,  v29.2d, v28.2d, #49\n\
         xar  v3.2d,   v29.2d, v26.2d, #43\n\
         xar  v13.2d,  v29.2d, v25.2d, #56\n\
         xar  v14.2d,  v29.2d, v30.2d, #46\n\
         xar  v24.2d,  v29.2d, v31.2d, #62\n\
         xar  v9.2d,   v29.2d, v28.2d, #3\n\
         xar  v19.2d,  v29.2d, v26.2d, #8\n\
         xar  v4.2d,   v29.2d, v25.2d, #50\n"
    };
}

/// Scalar Round 0 Sparse-11 (`x0..x10` = inputs `0..10`, `x16` = `pad16`, all others 0).
/// Advances scalar RC cursor `[x21, #96]` by 8 and leaves Round-0 state in `x0..x17, x20, [x21, #0..40]`.
macro_rules! asm_k5_scalar_r0_sp11 {
    () => {
        "eor x23, x0, x5\n  eor x23, x23, x10\n\
         eor x24, x1, x6\n  eor x24, x24, x16\n\
         eor x25, x2, x7\n\
         eor x26, x3, x8\n\
         eor x27, x4, x9\n\
         eor x11, x27, x24, ror #63\n\
         eor x12, x23, x25, ror #63\n\
         eor x13, x24, x26, ror #63\n\
         eor x14, x25, x27, ror #63\n\
         eor x15, x26, x23, ror #63\n\
         eor x23, x2, x13\n  ror x23, x23, #2\n\
         eor x24, x8, x14\n  ror x24, x24, #9\n\
         ror x25, x15, #25\n\
         ror x26, x11, #23\n\
         ror x27, x12, #62\n\
         bic x28, x25, x24\n eor x28, x28, x23\n str x28, [x21, #8]\n\
         bic x28, x26, x25\n eor x28, x28, x24\n str x28, [x21, #16]\n\
         bic x28, x27, x26\n eor x28, x28, x25\n str x28, [x21, #24]\n\
         bic x28, x23, x27\n eor x28, x28, x26\n str x28, [x21, #32]\n\
         bic x28, x24, x23\n eor x28, x28, x27\n str x28, [x21, #40]\n\
         eor x23, x0, x11\n\
         eor x24, x6, x12\n  ror x24, x24, #20\n\
         eor x25, x3, x14\n  ror x25, x25, #36\n\
         eor x26, x9, x15\n  ror x26, x26, #44\n\
         eor x27, x10, x11\n ror x27, x27, #61\n\
         eor x28, x16, x12\n ror x28, x28, #19\n\
         eor x16, x5, x11\n  ror x16, x16, #28\n\
         eor x10, x1, x12\n  ror x10, x10, #63\n\
         eor x0,  x7, x13\n  ror x0,  x0,  #58\n\
         eor x1,  x4, x15\n  ror x1,  x1,  #37\n\
         ror x2,  x13, #21\n\
         ror x3,  x14, #43\n\
         ror x4,  x15, #50\n\
         ror x9,  x13, #3\n\
         ror x17, x12, #54\n\
         ror x20, x13, #49\n\
         ror x6,  x14, #8\n  str x6, [x21, #0]\n\
         ror x7,  x14, #39\n\
         ror x8,  x15, #56\n\
         ror x5,  x11, #46\n\
         mov x11, x0\n  mov x15, x1\n\
         mov x12, x7\n  mov x13, x8\n  mov x14, x5\n\
         mov x0,  x23\n mov x1,  x24\n\
         mov x5,  x25\n mov x6,  x26\n mov x7,  x27\n mov x8,  x28\n\
         bic x23, x2, x1\n  bic x24, x3, x2\n  bic x25, x4, x3\n  bic x26, x0, x4\n  bic x27, x1, x0\n\
         ldr x28, [x21, #96]\n\
         eor x0, x0, x23\n  eor x1, x1, x24\n  eor x2, x2, x25\n  eor x3, x3, x26\n  eor x4, x4, x27\n\
         ldr x23, [x28], #8\n str x28, [x21, #96]\n eor x0, x0, x23\n\
         bic x23, x7, x6\n  bic x24, x8, x7\n  bic x25, x9, x8\n  bic x26, x5, x9\n  bic x27, x6, x5\n\
         eor x5, x5, x23\n  eor x6, x6, x24\n  eor x7, x7, x25\n  eor x8, x8, x26\n  eor x9, x9, x27\n\
         bic x23, x12, x11\n bic x24, x13, x12\n bic x25, x14, x13\n bic x26, x10, x14\n bic x27, x11, x10\n\
         eor x10, x10, x23\n eor x11, x11, x24\n eor x12, x12, x25\n eor x13, x13, x26\n eor x14, x14, x27\n\
         ldr x28, [x21, #0]\n\
         bic x23, x17, x16\n bic x24, x20, x17\n bic x25, x28, x20\n bic x26, x15, x28\n bic x27, x16, x15\n\
         eor x15, x15, x23\n eor x16, x16, x24\n eor x17, x17, x25\n eor x20, x20, x26\n eor x28, x28, x27\n\
         str x28, [x21, #0]\n"
    };
}

/// NEON Row-0-only Round 23 producing `(v0, v1, v2, v3)` using `RC[23]` at `[x22]`.
macro_rules! asm_k5_neon_r23_out4 {
    () => {
        concat!(
            asm_k5_neon_theta!(),
            "eor  v4.16b, v0.16b,  v30.16b\n\
             xar  v5.2d,  v6.2d,   v31.2d, #20\n\
             xar  v6.2d,  v12.2d,  v28.2d, #21\n\
             xar  v7.2d,  v18.2d,  v26.2d, #43\n\
             xar  v8.2d,  v24.2d,  v25.2d, #50\n\
             ld1r {{v31.2d}}, [x22]\n\
             bcax v0.16b, v4.16b, v6.16b, v5.16b\n\
             eor  v0.16b, v0.16b, v31.16b\n\
             bcax v1.16b, v5.16b, v7.16b, v6.16b\n\
             bcax v2.16b, v6.16b, v8.16b, v7.16b\n\
             bcax v3.16b, v7.16b, v4.16b, v8.16b\n"
        )
    };
}

/// NEON Row-0-only Round 23 producing `(v0, v1, v2)` using `RC[23]` at `[x22]`.
macro_rules! asm_k5_neon_r23_out3 {
    () => {
        concat!(
            asm_k5_neon_theta!(),
            "eor  v4.16b, v0.16b,  v30.16b\n\
             xar  v5.2d,  v6.2d,   v31.2d, #20\n\
             xar  v6.2d,  v12.2d,  v28.2d, #21\n\
             xar  v7.2d,  v18.2d,  v26.2d, #43\n\
             xar  v8.2d,  v24.2d,  v25.2d, #50\n\
             ld1r {{v31.2d}}, [x22]\n\
             bcax v0.16b, v4.16b, v6.16b, v5.16b\n\
             eor  v0.16b, v0.16b, v31.16b\n\
             bcax v1.16b, v5.16b, v7.16b, v6.16b\n\
             bcax v2.16b, v6.16b, v8.16b, v7.16b\n"
        )
    };
}

/// Scalar Row-0-only Round 23 producing `(x0, x1, x2, x3)` using `RC[23]` at `[[x21, #96]]`.
macro_rules! asm_k5_scalar_r23_out4 {
    () => {
        "ldr x28,      [x21, #0]\n\
         ldp x23, x24, [x21, #8]\n\
         ldp x25, x26, [x21, #24]\n\
         ldr x27,      [x21, #40]\n\
         eor x23, x23, x0\n  eor x23, x23, x5\n  eor x23, x23, x10\n eor x23, x23, x15\n\
         eor x24, x24, x1\n  eor x24, x24, x6\n  eor x24, x24, x11\n eor x24, x24, x16\n\
         eor x25, x25, x2\n  eor x25, x25, x7\n  eor x25, x25, x12\n eor x25, x25, x17\n\
         eor x26, x26, x3\n  eor x26, x26, x8\n  eor x26, x26, x13\n eor x26, x26, x20\n\
         eor x27, x27, x4\n  eor x27, x27, x9\n  eor x27, x27, x14\n eor x27, x27, x28\n\
         eor x28, x27, x24, ror #63\n\
         eor x4,  x0,  x28\n\
         eor x28, x23, x25, ror #63\n\
         eor x5,  x6,  x28\n ror x5, x5, #20\n\
         eor x28, x24, x26, ror #63\n\
         eor x6,  x12, x28\n ror x6, x6, #21\n\
         eor x28, x25, x27, ror #63\n\
         eor x7,  x20, x28\n ror x7, x7, #43\n\
         eor x28, x26, x23, ror #63\n\
         ldr x8,  [x21, #40]\n eor x8, x8, x28\n ror x8, x8, #50\n\
         ldr x28, [x21, #96]\n ldr x23, [x28]\n\
         bic x0, x6, x5\n eor x0, x0, x4\n eor x0, x0, x23\n\
         bic x1, x7, x6\n eor x1, x1, x5\n\
         bic x2, x8, x7\n eor x2, x2, x6\n\
         bic x3, x4, x8\n eor x3, x3, x7\n"
    };
}

/// 5-lane super-interleaved Keccak-f[1600] for sparse inputs (`lanes 0..11`
/// arbitrary, `lane 16 = 0x8000_0000_0000_0000`, all others zero), using
/// Sparse Round 0 + 11+11 super-rounds + Row-0-only Round 23 on all 5 lanes.
#[inline(never)]
#[target_feature(enable = "neon,sha3")]
unsafe fn permute_5x_sparse11_out4(
    va_in: &[[u64; 2]; 11],
    vb_in: &[[u64; 2]; 11],
    s_in: &[u64; 11],
) -> [[u64; 4]; 5] {
    let mut out_va = [[0u64; 2]; 4];
    let mut out_vb = [[0u64; 2]; 4];
    let mut out_s = [0u64; 4];
    let mut scratch = [0u64; 20];
    scratch[9] = s_in.as_ptr() as u64; // #72
    scratch[10] = va_in.as_ptr() as u64; // #80
    scratch[11] = vb_in.as_ptr() as u64; // #88
    scratch[12] = RC.as_ptr() as u64; // #96 (scalar RC cursor)
    scratch[13] = 11; // #104 (loop cnt: 11 super-rounds = 22 NEON / 11 Scalar)
    scratch[14] = RC.as_ptr() as u64; // #112 (RC base)
    scratch[15] = out_va.as_mut_ptr() as u64; // #120
    scratch[16] = out_vb.as_mut_ptr() as u64; // #128
    scratch[17] = out_s.as_mut_ptr() as u64; // #136
    scratch[18] = 0x8000_0000_0000_0000; // #144 (pad16)
    unsafe {
        asm!(
            // Load scalar s_in[0..11] + pad16 -> Sparse Round 0 (advances scalar RC to RC[1])
            "ldr x23, [x21, #72]",
            "ldp x0,  x1,  [x23, #0]",
            "ldp x2,  x3,  [x23, #16]",
            "ldp x4,  x5,  [x23, #32]",
            "ldp x6,  x7,  [x23, #48]",
            "ldp x8,  x9,  [x23, #64]",
            "ldr x10,      [x23, #80]",
            "ldr x16, [x21, #144]",
            // Load va_in[0..11] + pad16 -> Sparse Round 0 (advances NEON RC x22 to RC[1])
            "ldr x24, [x21, #80]",
            "ldp q0,  q1,  [x24, #0]",
            "ldp q2,  q3,  [x24, #32]",
            "ldp q4,  q5,  [x24, #64]",
            "ldp q6,  q7,  [x24, #96]",
            "ldp q8,  q9,  [x24, #128]",
            "ldr q10,      [x24, #160]",
            "dup v16.2d,  x16",
            asm_k5_neon_r0_sp11_full!(),
            asm_k5_neon_chi!(),
            asm_k5_scalar_r0_sp11!(),
            // 11 super-rounds: va rounds 1..=22, scalar rounds 1..=11
            "1:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 1b",
            // Finish va Row-0 Round 23 -> store out_va[0..4]
            asm_k5_neon_r23_out4!(),
            "ldr x24, [x21, #120]",
            "stp q0,  q1,  [x24, #0]",
            "stp q2,  q3,  [x24, #32]",
            // Load vb_in[0..11] + pad16 -> Sparse Round 0 (resets NEON RC x22 to RC[1])
            "ldr x24, [x21, #88]",
            "ldp q0,  q1,  [x24, #0]",
            "ldp q2,  q3,  [x24, #32]",
            "ldp q4,  q5,  [x24, #64]",
            "ldp q6,  q7,  [x24, #96]",
            "ldp q8,  q9,  [x24, #128]",
            "ldr q10,      [x24, #160]",
            "ldr x28, [x21, #144]",
            "dup v16.2d,  x28",
            "ldr x22, [x21, #112]",
            asm_k5_neon_r0_sp11_full!(),
            asm_k5_neon_chi!(),
            // 11 super-rounds: vb rounds 1..=22, scalar rounds 12..=22
            "mov x28, #11",
            "str x28, [x21, #104]",
            "2:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 2b",
            // Finish vb and scalar Row-0 Round 23 -> store out_vb[0..4] and out_s[0..4]
            asm_k5_neon_r23_out4!(),
            "ldr x24, [x21, #128]",
            "stp q0,  q1,  [x24, #0]",
            "stp q2,  q3,  [x24, #32]",
            asm_k5_scalar_r23_out4!(),
            "ldr x23, [x21, #136]",
            "stp x0,  x1,  [x23, #0]",
            "stp x2,  x3,  [x23, #16]",
            in("x21") scratch.as_mut_ptr(),
            inout("x22") RC.as_ptr() => _,
            out("x0") _, out("x1") _, out("x2") _, out("x3") _,
            out("x4") _, out("x5") _, out("x6") _, out("x7") _,
            out("x8") _, out("x9") _, out("x10") _, out("x11") _,
            out("x12") _, out("x13") _, out("x14") _, out("x15") _,
            out("x16") _, out("x17") _, out("x20") _,
            out("x23") _, out("x24") _, out("x25") _, out("x26") _,
            out("x27") _, out("x28") _,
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
    [
        [out_va[0][0], out_va[1][0], out_va[2][0], out_va[3][0]],
        [out_va[0][1], out_va[1][1], out_va[2][1], out_va[3][1]],
        [out_vb[0][0], out_vb[1][0], out_vb[2][0], out_vb[3][0]],
        [out_vb[0][1], out_vb[1][1], out_vb[2][1], out_vb[3][1]],
        out_s,
    ]
}

/// In-asm exact equivalent of `v2_top6_passes_u64` on a NEON lane `v0..v3.d[$lane]`.
/// Clobbers `x23..x28` and `v28..v29` only (preserves scalar state `x0..x17, x20`).
/// Branches to `$fail` if rejected; falls through if accepted.
macro_rules! asm_k5_v2_top6_neon {
    ($lane:literal, $fail:literal) => {
        concat!(
            "mov  x25, #1\n",
            "umov x24, v3.d[",
            $lane,
            "]\n",
            "rev  x24, x24\n",
            "lsr  x26, x24, #14\n",
            "lsl  x27, x25, x26\n",
            "lsr  x26, x24, #32\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "lsr  x26, x24, #50\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "umov x24, v2.d[",
            $lane,
            "]\n",
            "rev  x24, x24\n",
            "lsr  x26, x24, #4\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "lsr  x26, x24, #22\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "lsr  x26, x24, #40\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "lsr  x26, x24, #58\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "umov x24, v1.d[",
            $lane,
            "]\n",
            "rev  x24, x24\n",
            "lsr  x26, x24, #12\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "lsr  x26, x24, #30\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "lsr  x26, x24, #48\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "umov x24, v0.d[",
            $lane,
            "]\n",
            "rev  x24, x24\n",
            "lsr  x26, x24, #2\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "fmov d28, x27\n",
            "cnt  v28.8b, v28.8b\n",
            "addv b28, v28.8b\n",
            "umov w23, v28.b[0]\n",
            "cmp  w23, #10\n",
            "b.hs ",
            $fail,
            "\n",
            "orr  x24, x27, x27, lsr #1\n",
            "and  x24, x24, #0x5555555555555555\n",
            "orr  x25, x24, x24, lsr #2\n",
            "and  x25, x25, #0x1111111111111111\n",
            "orr  x26, x25, x25, lsr #4\n",
            "and  x26, x26, #0x0101010101010101\n",
            "orr  x27, x26, x26, lsr #8\n",
            "and  x27, x27, #0x0001000100010001\n",
            "orr  x28, x27, x27, lsr #16\n",
            "and  x28, x28, #0x0000000100000001\n",
            "fmov d28, x24\n",
            "ins  v28.d[1], x25\n",
            "fmov d29, x26\n",
            "ins  v29.d[1], x27\n",
            "cnt  v28.16b, v28.16b\n",
            "cnt  v29.16b, v29.16b\n",
            "add  v28.16b, v28.16b, v29.16b\n",
            "addv b28, v28.16b\n",
            "umov w24, v28.b[0]\n",
            "add  x28, x28, x28, lsr #32\n",
            "and  w28, w28, #3\n",
            "add  w23, w23, w23, lsl #1\n",
            "add  w24, w24, w23, lsl #2\n",
            "add  w24, w24, w28\n",
            "cmp  w24, #130\n",
            "b.hi ",
            $fail,
            "\n",
        )
    };
}

/// In-asm exact equivalent of `v2_top6_passes_u64` on scalar `x0..x3`.
/// Branches to `$fail` if rejected; falls through if accepted.
macro_rules! asm_k5_v2_top6_scalar {
    ($fail:literal) => {
        concat!(
            "mov  x25, #1\n",
            "rev  x24, x3\n",
            "lsr  x26, x24, #14\n",
            "lsl  x27, x25, x26\n",
            "lsr  x26, x24, #32\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "lsr  x26, x24, #50\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "rev  x24, x2\n",
            "lsr  x26, x24, #4\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "lsr  x26, x24, #22\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "lsr  x26, x24, #40\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "lsr  x26, x24, #58\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "rev  x24, x1\n",
            "lsr  x26, x24, #12\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "lsr  x26, x24, #30\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "lsr  x26, x24, #48\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "rev  x24, x0\n",
            "lsr  x26, x24, #2\n",
            "lsl  x28, x25, x26\n",
            "orr  x27, x27, x28\n",
            "fmov d28, x27\n",
            "cnt  v28.8b, v28.8b\n",
            "addv b28, v28.8b\n",
            "umov w23, v28.b[0]\n",
            "cmp  w23, #10\n",
            "b.hs ",
            $fail,
            "\n",
            "orr  x24, x27, x27, lsr #1\n",
            "and  x24, x24, #0x5555555555555555\n",
            "orr  x25, x24, x24, lsr #2\n",
            "and  x25, x25, #0x1111111111111111\n",
            "orr  x26, x25, x25, lsr #4\n",
            "and  x26, x26, #0x0101010101010101\n",
            "orr  x27, x26, x26, lsr #8\n",
            "and  x27, x27, #0x0001000100010001\n",
            "orr  x28, x27, x27, lsr #16\n",
            "and  x28, x28, #0x0000000100000001\n",
            "fmov d28, x24\n",
            "ins  v28.d[1], x25\n",
            "fmov d29, x26\n",
            "ins  v29.d[1], x27\n",
            "cnt  v28.16b, v28.16b\n",
            "cnt  v29.16b, v29.16b\n",
            "add  v28.16b, v28.16b, v29.16b\n",
            "addv b28, v28.16b\n",
            "umov w24, v28.b[0]\n",
            "add  x28, x28, x28, lsr #32\n",
            "and  w28, w28, #3\n",
            "add  w23, w23, w23, lsl #1\n",
            "add  w24, w24, w23, lsl #2\n",
            "add  w24, w24, w28\n",
            "cmp  w24, #130\n",
            "b.hi ",
            $fail,
            "\n",
        )
    };
}

/// Zero-Rust-call 5-lane `ctrF` scanner in ARMv8.2-SHA3 + Scalar assembly.
/// Reuses the 14 precomputed Round-0 constant NEON lanes (`consts[0..22]`) for
/// BOTH `va` and `vb`, Sparse Round 0 for `s`, 11+11 super-rounds, `out3`-first
/// Row-0 Round 23 `z`-tail early rejection, and optional in-asm V2 top-6-bit
/// occupancy filter across all 5 lanes.
#[inline(never)]
#[target_feature(enable = "neon,sha3")]
unsafe fn ctr_f_scan_5x_asm(
    consts: &[uint64x2_t; 22],
    s_base: &[u64; 10],
    first: u32,
    n5: u64,
    z_mask: u32,
    v2_n12_filter: bool,
    hit_outs: &mut [[u64; 4]; 5],
) -> (u64, u32, u64) {
    if n5 == 0 {
        return (0, first, 0);
    }
    let mut out_va = [[0u64; 2]; 4];
    let mut out_vb = [[0u64; 2]; 4];
    let mut out_s = [0u64; 4];
    let mut scratch = [0u64; 24];
    scratch[9] = s_base.as_ptr() as u64; // #72
    scratch[10] = consts.as_ptr() as u64; // #80
    scratch[11] = u64::from(first); // #88 (cur_ctr)
    scratch[12] = RC.as_ptr() as u64; // #96 (scalar RC cursor)
    scratch[13] = 11; // #104 (round loop cnt)
    scratch[14] = RC.as_ptr() as u64; // #112 (RC base)
    scratch[15] = out_va.as_mut_ptr() as u64; // #120
    scratch[16] = out_vb.as_mut_ptr() as u64; // #128
    scratch[17] = out_s.as_mut_ptr() as u64; // #136
    scratch[18] = 0x8000_0000_0000_0000; // #144 (pad16)
    scratch[19] = n5; // #152 (outer batch cnt)
    scratch[20] = u64::from(z_mask); // #160 (z_mask)
    scratch[21] = 0; // #168 (hit_mask)
    scratch[22] = u64::from(v2_n12_filter); // #176 (v2_n12_filter flag)
    scratch[23] = 0; // #184 (temp z_bits)
    unsafe {
        asm!(
            "3:",
            // Reset RC cursors and hit_mask
            "ldr x22, [x21, #112]",
            "str x22, [x21, #96]",
            "str xzr, [x21, #168]",
            // Build va Round 0 from consts + (ctr, ctr+1)
            "ldr x24, [x21, #80]",
            "ldr x23, [x21, #72]",
            "ldr x25, [x23, #72]",          // lane9_keep
            "ldr w26, [x21, #88]",          // ctr
            "rev w27, w26",
            "add w28, w26, #1",
            "rev w28, w28",
            "orr x27, x25, x27, lsl #16",
            "orr x28, x25, x28, lsl #16",
            "fmov d6, x27",
            "ins v6.d[1], x28",
            "ldr  q25, [x24, #256]",
            "ldp  q26, q27, [x24, #304]",
            "ldr  q28, [x24, #336]",
            "eor  v29.16b, v25.16b, v6.16b",
            "rax1 v30.2d,  v29.2d,  v26.2d",
            "rax1 v31.2d,  v27.2d,  v29.2d",
            "xar  v6.2d,   v6.2d,   v28.2d, #44",
            "ldp  q0,  q5,  [x24, #224]",
            "ldp  q16, q21, [x24, #272]",
            "eor  v0.16b,  v0.16b,  v30.16b",
            "xar  v16.2d,  v16.2d,  v30.2d, #28",
            "xar  v5.2d,   v5.2d,   v31.2d, #36",
            "xar  v21.2d,  v21.2d,  v31.2d, #9",
            "eor  v27.16b, v27.16b, v27.16b",
            "xar  v7.2d,   v27.2d,  v30.2d, #61",
            "xar  v23.2d,  v27.2d,  v30.2d, #23",
            "xar  v14.2d,  v27.2d,  v30.2d, #46",
            "xar  v12.2d,  v27.2d,  v31.2d, #39",
            "xar  v3.2d,   v27.2d,  v31.2d, #43",
            "xar  v19.2d,  v27.2d,  v31.2d, #8",
            "ldp  q10, q27, [x24, #0]",     // k10, k1 -> v27!
            "ldp  q17, q8,  [x24, #32]",
            "ldp  q24, q20, [x24, #64]",
            "ldp  q11, q2,  [x24, #96]",
            "ldp  q18, q9,  [x24, #128]",
            "ldp  q15, q22, [x24, #160]",
            "ldp  q13, q4,  [x24, #192]",
            asm_k5_neon_chi!(),
            // Load scalar s_base[0..9] + ctr+4 + pad16 -> Sparse Round 0
            "ldr x23, [x21, #72]",
            "ldp x0,  x1,  [x23, #0]",
            "ldp x2,  x3,  [x23, #16]",
            "ldp x4,  x5,  [x23, #32]",
            "ldp x6,  x7,  [x23, #48]",
            "ldp x8,  x9,  [x23, #64]",
            "ldr w26, [x21, #88]",
            "add w26, w26, #4",
            "rev w26, w26",
            "orr x9,  x9,  x26, lsl #16",
            "mov x10, #0",
            "ldr x16, [x21, #144]",
            asm_k5_scalar_r0_sp11!(),
            // 11 super-rounds: va rounds 1..=22, scalar rounds 1..=11
            "mov x28, #11",
            "str x28, [x21, #104]",
            "1:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 1b",
            // va Round 23: out3 first for fast z-tail reject
            asm_k5_neon_theta!(),
            "eor  v4.16b, v0.16b,  v30.16b",
            "xar  v7.2d,  v18.2d,  v26.2d, #43",
            "xar  v8.2d,  v24.2d,  v25.2d, #50",
            "bcax v3.16b, v7.16b,  v4.16b, v8.16b",
            "ldr  w25, [x21, #160]",
            "umov x26, v3.d[0]",
            "umov x27, v3.d[1]",
            "lsr  x26, x26, #48",
            "lsr  x27, x27, #48",
            "rev16 w26, w26",
            "rev16 w27, w27",
            "tst  w26, w25",
            "cset x28, eq",
            "tst  w27, w25",
            "cset x24, eq",
            "orr  x28, x28, x24, lsl #1",
            "cbz  x28, 4f",
            "str  x28, [x21, #184]",        // temp z_bits
            "xar  v5.2d,  v6.2d,   v31.2d, #20",
            "xar  v6.2d,  v12.2d,  v28.2d, #21",
            "ld1r {{v31.2d}}, [x22]",
            "bcax v0.16b, v4.16b, v6.16b, v5.16b",
            "eor  v0.16b, v0.16b, v31.16b",
            "bcax v1.16b, v5.16b, v7.16b, v6.16b",
            "bcax v2.16b, v6.16b, v8.16b, v7.16b",
            "ldr  x24, [x21, #176]",        // v2_n12_filter?
            "cbnz x24, 11f",
            "ldr  x28, [x21, #184]",
            "str  x28, [x21, #168]",
            "b    13f",
            "11:",
            "ldr  x24, [x21, #184]",
            "tbz  x24, #0, 12f",
            asm_k5_v2_top6_neon!(0, "12f"),
            "mov  x24, #1",
            "str  x24, [x21, #168]",
            "12:",
            "ldr  x24, [x21, #184]",
            "tbz  x24, #1, 14f",
            asm_k5_v2_top6_neon!(1, "14f"),
            "ldr  x24, [x21, #168]",
            "orr  x24, x24, #2",
            "str  x24, [x21, #168]",
            "14:",
            "ldr  x24, [x21, #168]",
            "cbz  x24, 4f",
            "13:",
            "ldr  x24, [x21, #120]",
            "stp  q0,  q1, [x24, #0]",
            "stp  q2,  q3, [x24, #32]",
            "4:",
            // Build vb Round 0 from consts + (ctr+2, ctr+3)
            "ldr x22, [x21, #112]",
            "ldr x24, [x21, #80]",
            "ldr x23, [x21, #72]",
            "ldr x25, [x23, #72]",
            "ldr w26, [x21, #88]",
            "add w27, w26, #2",
            "add w28, w26, #3",
            "rev w27, w27",
            "rev w28, w28",
            "orr x27, x25, x27, lsl #16",
            "orr x28, x25, x28, lsl #16",
            "fmov d6, x27",
            "ins v6.d[1], x28",
            "ldr  q25, [x24, #256]",
            "ldp  q26, q27, [x24, #304]",
            "ldr  q28, [x24, #336]",
            "eor  v29.16b, v25.16b, v6.16b",
            "rax1 v30.2d,  v29.2d,  v26.2d",
            "rax1 v31.2d,  v27.2d,  v29.2d",
            "xar  v6.2d,   v6.2d,   v28.2d, #44",
            "ldp  q0,  q5,  [x24, #224]",
            "ldp  q16, q21, [x24, #272]",
            "eor  v0.16b,  v0.16b,  v30.16b",
            "xar  v16.2d,  v16.2d,  v30.2d, #28",
            "xar  v5.2d,   v5.2d,   v31.2d, #36",
            "xar  v21.2d,  v21.2d,  v31.2d, #9",
            "eor  v27.16b, v27.16b, v27.16b",
            "xar  v7.2d,   v27.2d,  v30.2d, #61",
            "xar  v23.2d,  v27.2d,  v30.2d, #23",
            "xar  v14.2d,  v27.2d,  v30.2d, #46",
            "xar  v12.2d,  v27.2d,  v31.2d, #39",
            "xar  v3.2d,   v27.2d,  v31.2d, #43",
            "xar  v19.2d,  v27.2d,  v31.2d, #8",
            "ldp  q10, q27, [x24, #0]",
            "ldp  q17, q8,  [x24, #32]",
            "ldp  q24, q20, [x24, #64]",
            "ldp  q11, q2,  [x24, #96]",
            "ldp  q18, q9,  [x24, #128]",
            "ldp  q15, q22, [x24, #160]",
            "ldp  q13, q4,  [x24, #192]",
            asm_k5_neon_chi!(),
            // 11 super-rounds: vb rounds 1..=22, scalar rounds 12..=22
            "mov x28, #11",
            "str x28, [x21, #104]",
            "2:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 2b",
            // vb Round 23: out3 first for fast z-tail reject
            asm_k5_neon_theta!(),
            "eor  v4.16b, v0.16b,  v30.16b",
            "xar  v7.2d,  v18.2d,  v26.2d, #43",
            "xar  v8.2d,  v24.2d,  v25.2d, #50",
            "bcax v3.16b, v7.16b,  v4.16b, v8.16b",
            "ldr  w25, [x21, #160]",
            "umov x26, v3.d[0]",
            "umov x27, v3.d[1]",
            "lsr  x26, x26, #48",
            "lsr  x27, x27, #48",
            "rev16 w26, w26",
            "rev16 w27, w27",
            "tst  w26, w25",
            "cset x28, eq",
            "tst  w27, w25",
            "cset x24, eq",
            "orr  x28, x28, x24, lsl #1",
            "cbz  x28, 5f",
            "str  x28, [x21, #184]",
            "xar  v5.2d,  v6.2d,   v31.2d, #20",
            "xar  v6.2d,  v12.2d,  v28.2d, #21",
            "ld1r {{v31.2d}}, [x22]",
            "bcax v0.16b, v4.16b, v6.16b, v5.16b",
            "eor  v0.16b, v0.16b, v31.16b",
            "bcax v1.16b, v5.16b, v7.16b, v6.16b",
            "bcax v2.16b, v6.16b, v8.16b, v7.16b",
            "ldr  x24, [x21, #176]",
            "cbnz x24, 15f",
            "ldr  x28, [x21, #184]",
            "ldr  x24, [x21, #168]",
            "orr  x24, x24, x28, lsl #2",
            "str  x24, [x21, #168]",
            "b    17f",
            "15:",
            "ldr  x24, [x21, #184]",
            "tbz  x24, #0, 16f",
            asm_k5_v2_top6_neon!(0, "16f"),
            "ldr  x24, [x21, #168]",
            "orr  x24, x24, #4",
            "str  x24, [x21, #168]",
            "16:",
            "ldr  x24, [x21, #184]",
            "tbz  x24, #1, 18f",
            asm_k5_v2_top6_neon!(1, "18f"),
            "ldr  x24, [x21, #168]",
            "orr  x24, x24, #8",
            "str  x24, [x21, #168]",
            "18:",
            "ldr  x24, [x21, #168]",
            "tst  x24, #12",
            "b.eq 5f",
            "17:",
            "ldr  x24, [x21, #128]",
            "stp  q0,  q1, [x24, #0]",
            "stp  q2,  q3, [x24, #32]",
            "5:",
            // Scalar Round 23: compute out3 first, finish out0..out2 only on hit
            "ldr x28,      [x21, #0]",
            "ldp x23, x24, [x21, #8]",
            "ldp x25, x26, [x21, #24]",
            "ldr x27,      [x21, #40]",
            "eor x23, x23, x0",  "eor x23, x23, x5",  "eor x23, x23, x10", "eor x23, x23, x15",
            "eor x24, x24, x1",  "eor x24, x24, x6",  "eor x24, x24, x11", "eor x24, x24, x16",
            "eor x25, x25, x2",  "eor x25, x25, x7",  "eor x25, x25, x12", "eor x25, x25, x17",
            "eor x26, x26, x3",  "eor x26, x26, x8",  "eor x26, x26, x13", "eor x26, x26, x20",
            "eor x27, x27, x4",  "eor x27, x27, x9",  "eor x27, x27, x14", "eor x27, x27, x28",
            "eor x28, x27, x24, ror #63",
            "eor x4,  x0,  x28",
            "eor x28, x25, x27, ror #63",
            "eor x7,  x20, x28", "ror x7, x7, #43",
            "eor x28, x26, x23, ror #63",
            "ldr x8,  [x21, #40]", "eor x8, x8, x28", "ror x8, x8, #50",
            "bic x3,  x4,  x8", "eor x3, x3, x7",
            "lsr x28, x3,  #48",
            "rev16 w28, w28",
            "ldr w20, [x21, #160]",
            "tst w28, w20",
            "b.ne 6f",
            // Scalar hit: finish out0..out2
            "eor x28, x23, x25, ror #63",
            "eor x5,  x6,  x28", "ror x5, x5, #20",
            "eor x28, x24, x26, ror #63",
            "eor x6,  x12, x28", "ror x6, x6, #21",
            "ldr x28, [x21, #96]", "ldr x23, [x28]",
            "bic x0, x6, x5", "eor x0, x0, x4", "eor x0, x0, x23",
            "bic x1, x7, x6", "eor x1, x1, x5",
            "bic x2, x8, x7", "eor x2, x2, x6",
            "ldr x24, [x21, #176]",
            "cbz x24, 19f",
            asm_k5_v2_top6_scalar!("6f"),
            "19:",
            "ldr x23, [x21, #136]",
            "stp x0, x1, [x23, #0]",
            "stp x2, x3, [x23, #16]",
            "ldr x24, [x21, #168]",
            "orr x24, x24, #16",
            "str x24, [x21, #168]",
            "6:",
            "ldr x24, [x21, #168]",
            "cbnz x24, 7f",
            "ldr w26, [x21, #88]",
            "add w26, w26, #5",
            "str w26, [x21, #88]",
            "ldr x28, [x21, #152]",
            "subs x28, x28, #1",
            "str x28, [x21, #152]",
            "b.ne 3b",
            "b 8f",
            "7:",
            "ldr x28, [x21, #152]",
            "sub x28, x28, #1",
            "str x28, [x21, #152]",
            "8:",
            in("x21") scratch.as_mut_ptr(),
            out("x0") _, out("x1") _, out("x2") _, out("x3") _,
            out("x4") _, out("x5") _, out("x6") _, out("x7") _,
            out("x8") _, out("x9") _, out("x10") _, out("x11") _,
            out("x12") _, out("x13") _, out("x14") _, out("x15") _,
            out("x16") _, out("x17") _, out("x20") _, out("x22") _,
            out("x23") _, out("x24") _, out("x25") _, out("x26") _,
            out("x27") _, out("x28") _,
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
    let hit_mask = scratch[21];
    if (hit_mask & 3) != 0 {
        hit_outs[0] = [out_va[0][0], out_va[1][0], out_va[2][0], out_va[3][0]];
        hit_outs[1] = [out_va[0][1], out_va[1][1], out_va[2][1], out_va[3][1]];
    }
    if (hit_mask & 12) != 0 {
        hit_outs[2] = [out_vb[0][0], out_vb[1][0], out_vb[2][0], out_vb[3][0]];
        hit_outs[3] = [out_vb[0][1], out_vb[1][1], out_vb[2][1], out_vb[3][1]];
    }
    if (hit_mask & 16) != 0 {
        hit_outs[4] = out_s;
    }
    (hit_mask, scratch[11] as u32, scratch[19])
}

/// In-asm SWAR 27-digit sum check on `(x23=o0, x24=o1, x25=o2)` using `x22..x28`.
/// Expects `[x21, #160] = target_s`, `[x21, #176] = lane2_or_mask`,
/// `[x21, #184] = SWAR_D`, `[x21, #192] = SWAR_L`. Sets `NZCV` from `cmp sum, target_s`.
macro_rules! asm_k5_swar_sum_27 {
    () => {
        "ldr x22, [x21, #176]\n\
         orr x25, x25, x22\n\
         rev x23, x23\n\
         rev x24, x24\n\
         rev x25, x25\n\
         ldr x22, [x21, #184]\n\
         lsr x28, x23, #4\n\
         and x27, x28, x22\n\
         lsr x28, x28, #6\n\
         and x28, x28, x22\n\
         add x27, x27, x28\n\
         lsr x28, x24, #2\n\
         and x26, x28, x22\n\
         lsr x28, x28, #6\n\
         and x28, x28, x22\n\
         add x27, x27, x26\n\
         add x27, x27, x28\n\
         lsr x28, x25, #30\n\
         and x28, x28, #0x3fffffff\n\
         and x26, x28, x22\n\
         lsr x28, x28, #6\n\
         and x28, x28, x22\n\
         add x27, x27, x26\n\
         add x27, x27, x28\n\
         ldr x22, [x21, #192]\n\
         mul x27, x27, x22\n\
         lsr x27, x27, #48\n\
         and x27, x27, #0xfff\n\
         and x28, x23, #0xf\n\
         lsl x28, x28, #2\n\
         orr x28, x28, x24, lsr #62\n\
         add x27, x27, x28\n\
         and x28, x24, #0x3\n\
         lsl x28, x28, #4\n\
         orr x28, x28, x25, lsr #60\n\
         add x27, x27, x28\n\
         ldr w26, [x21, #160]\n\
         cmp w27, w26\n"
    };
}

/// Build `ctrW` NEON Round 0 from `consts[0..14]` and `(ctr + $off0, ctr + $off1)`.
/// Leaves `B[1]` in `v27` so `asm_k5_neon_chi!()` finishes Round 0.
macro_rules! asm_k5_ctrw_neon_r0 {
    ($off0:literal, $off1:literal) => {
        concat!(
            "ldr x24, [x21, #80]\n",
            "ldr x23, [x21, #72]\n",
            "ldp x22, x25, [x23, #56]\n",
            "ldr w26, [x21, #88]\n",
            "add w27, w26, #",
            $off0,
            "\n",
            "add w28, w26, #",
            $off1,
            "\n",
            "lsr w23, w27, #8\n",
            "rev16 w23, w23\n",
            "and x23, x23, #0xffff\n",
            "orr x23, x22, x23, lsl #48\n",
            "and w27, w27, #0xff\n",
            "orr x27, x25, x27\n",
            "lsr w26, w28, #8\n",
            "rev16 w26, w26\n",
            "and x26, x26, #0xffff\n",
            "orr x26, x22, x26, lsl #48\n",
            "and w28, w28, #0xff\n",
            "orr x28, x25, x28\n",
            "fmov d11, x23\n",
            "ins  v11.d[1], x26\n",
            "fmov d21, x27\n",
            "ins  v21.d[1], x28\n",
            "ldr  x22, [x21, #112]\n",
            "ldp  q10, q20, [x24, #80]\n",
            "ldp  q5,  q15, [x24, #112]\n",
            "ldp  q1,  q25, [x24, #144]\n",
            "ldp  q26, q8,  [x24, #176]\n",
            "eor  v27.16b, v20.16b, v11.16b\n",
            "eor  v28.16b, v5.16b,  v21.16b\n",
            "rax1 v31.2d,  v25.2d,  v27.2d\n",
            "rax1 v29.2d,  v26.2d,  v28.2d\n",
            "rax1 v30.2d,  v27.2d,  v15.2d\n",
            "rax1 v24.2d,  v28.2d,  v25.2d\n",
            "xar  v10.2d,  v10.2d,  v31.2d, #63\n",
            "xar  v20.2d,  v20.2d,  v29.2d, #2\n",
            "xar  v5.2d,   v5.2d,   v30.2d, #36\n",
            "xar  v15.2d,  v15.2d,  v24.2d, #37\n",
            "xar  v27.2d,  v1.2d,   v31.2d, #20\n",
            "xar  v11.2d,  v11.2d,  v29.2d, #58\n",
            "xar  v21.2d,  v21.2d,  v30.2d, #9\n",
            "xar  v8.2d,   v8.2d,   v31.2d, #19\n",
            "eor  v28.16b, v28.16b, v28.16b\n",
            "xar  v6.2d,   v28.2d,  v24.2d, #44\n",
            "xar  v17.2d,  v28.2d,  v31.2d, #54\n",
            "xar  v2.2d,   v28.2d,  v29.2d, #21\n",
            "xar  v12.2d,  v28.2d,  v30.2d, #39\n",
            "xar  v22.2d,  v28.2d,  v24.2d, #25\n",
            "xar  v18.2d,  v28.2d,  v29.2d, #49\n",
            "xar  v3.2d,   v28.2d,  v30.2d, #43\n",
            "xar  v13.2d,  v28.2d,  v24.2d, #56\n",
            "xar  v9.2d,   v28.2d,  v29.2d, #3\n",
            "xar  v19.2d,  v28.2d,  v30.2d, #8\n",
            "xar  v4.2d,   v28.2d,  v24.2d, #50\n",
            "xar  v24.2d,  v28.2d,  v31.2d, #62\n",
            "ldp  q0,  q16, [x24, #0]\n",
            "ldp  q7,  q23, [x24, #32]\n",
            "ldr  q14,      [x24, #64]\n",
        )
    };
}

/// Zero-Rust-call 5-lane `ctrW` scanner in ARMv8.2-SHA3 + Scalar assembly.
/// Reuses the 5 precomputed Round-0 constant NEON lanes (`consts[0..14]`) for
/// BOTH `va` and `vb`, Sparse Round 0 for `s`, 11+11 super-rounds, Row-0
/// `out3` Round 23, and in-asm 64-bit SWAR 27-digit sum filtering across all 5 lanes.
#[inline(never)]
#[target_feature(enable = "neon,sha3")]
unsafe fn ctr_w_scan_5x_asm(
    consts: &[uint64x2_t; 14],
    s_base: &[u64; 9],
    first: u32,
    n5: u64,
    target_s: u16,
    lane2_or_mask: u64,
    hit_outs: &mut [[u64; 3]; 5],
) -> (u64, u32, u64) {
    if n5 == 0 {
        return (0, first, 0);
    }
    let mut out_va = [[0u64; 2]; 3];
    let mut out_vb = [[0u64; 2]; 3];
    let mut out_s = [0u64; 3];
    let mut scratch = [0u64; 26];
    scratch[9] = s_base.as_ptr() as u64; // #72
    scratch[10] = consts.as_ptr() as u64; // #80
    scratch[11] = u64::from(first); // #88 (cur_ctr)
    scratch[12] = RC.as_ptr() as u64; // #96 (scalar RC cursor)
    scratch[13] = 11; // #104 (round loop cnt)
    scratch[14] = RC.as_ptr() as u64; // #112 (RC base)
    scratch[15] = out_va.as_mut_ptr() as u64; // #120
    scratch[16] = out_vb.as_mut_ptr() as u64; // #128
    scratch[17] = out_s.as_mut_ptr() as u64; // #136
    scratch[18] = 0x8000_0000_0000_0000; // #144 (pad16)
    scratch[19] = n5; // #152 (outer batch cnt)
    scratch[20] = u64::from(target_s); // #160 (target_s)
    scratch[21] = 0; // #168 (hit_mask)
    scratch[22] = lane2_or_mask; // #176
    scratch[23] = 0x003f_03f0_3f03_f03f; // #184 (SWAR_D)
    scratch[24] = 0x0001_0010_0100_1001; // #192 (SWAR_L)
    unsafe {
        asm!(
            "3:",
            "ldr x22, [x21, #112]",
            "str x22, [x21, #96]",
            "str xzr, [x21, #168]",
            // va Round 0
            asm_k5_ctrw_neon_r0!(0, 1),
            asm_k5_neon_chi!(),
            // Scalar Round 0 Sparse-11 (x7/x8 get ctr+4, x9=x10=0, x16=pad16)
            "ldr x23, [x21, #72]",
            "ldp x0,  x1,  [x23, #0]",
            "ldp x2,  x3,  [x23, #16]",
            "ldp x4,  x5,  [x23, #32]",
            "ldp x6,  x7,  [x23, #48]",
            "ldr x8,       [x23, #64]",
            "ldr w26, [x21, #88]",
            "add w26, w26, #4",
            "lsr w27, w26, #8",
            "rev16 w27, w27",
            "and x27, x27, #0xffff",
            "orr x7,  x7,  x27, lsl #48",
            "and w26, w26, #0xff",
            "orr x8,  x8,  x26",
            "mov x9,  #0",
            "mov x10, #0",
            "ldr x16, [x21, #144]",
            asm_k5_scalar_r0_sp11!(),
            // 11 super-rounds: va rounds 1..=22, scalar rounds 1..=11
            "mov x28, #11",
            "str x28, [x21, #104]",
            "1:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 1b",
            // va Row-0 Round 23 -> SWAR sum check on lane 0 & lane 1
            asm_k5_neon_r23_out3!(),
            "umov x23, v0.d[0]",
            "umov x24, v1.d[0]",
            "umov x25, v2.d[0]",
            asm_k5_swar_sum_27!(),
            "b.ne 11f",
            "mov x24, #1",
            "str x24, [x21, #168]",
            "11:",
            "umov x23, v0.d[1]",
            "umov x24, v1.d[1]",
            "umov x25, v2.d[1]",
            asm_k5_swar_sum_27!(),
            "b.ne 12f",
            "ldr x24, [x21, #168]",
            "orr x24, x24, #2",
            "str x24, [x21, #168]",
            "12:",
            "ldr x24, [x21, #168]",
            "cbz x24, 4f",
            "ldr x24, [x21, #120]",
            "stp q0,  q1, [x24, #0]",
            "str q2,      [x24, #32]",
            "4:",
            // vb Round 0
            asm_k5_ctrw_neon_r0!(2, 3),
            asm_k5_neon_chi!(),
            // 11 super-rounds: vb rounds 1..=22, scalar rounds 12..=22
            "mov x28, #11",
            "str x28, [x21, #104]",
            "2:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 2b",
            // vb Row-0 Round 23 -> SWAR sum check on lane 0 & lane 1
            asm_k5_neon_r23_out3!(),
            "umov x23, v0.d[0]",
            "umov x24, v1.d[0]",
            "umov x25, v2.d[0]",
            asm_k5_swar_sum_27!(),
            "b.ne 13f",
            "ldr x24, [x21, #168]",
            "orr x24, x24, #4",
            "str x24, [x21, #168]",
            "13:",
            "umov x23, v0.d[1]",
            "umov x24, v1.d[1]",
            "umov x25, v2.d[1]",
            asm_k5_swar_sum_27!(),
            "b.ne 14f",
            "ldr x24, [x21, #168]",
            "orr x24, x24, #8",
            "str x24, [x21, #168]",
            "14:",
            "ldr x24, [x21, #168]",
            "tst x24, #12",
            "b.eq 5f",
            "ldr x24, [x21, #128]",
            "stp q0,  q1, [x24, #0]",
            "str q2,      [x24, #32]",
            "5:",
            // Scalar Row-0 Round 23 -> SWAR sum check
            asm_k5_scalar_r23_out4!(),
            "mov x23, x0",
            "mov x24, x1",
            "mov x25, x2",
            asm_k5_swar_sum_27!(),
            "b.ne 6f",
            "ldr x23, [x21, #136]",
            "stp x0,  x1, [x23, #0]",
            "str x2,      [x23, #16]",
            "ldr x24, [x21, #168]",
            "orr x24, x24, #16",
            "str x24, [x21, #168]",
            "6:",
            "ldr x24, [x21, #168]",
            "cbnz x24, 7f",
            "ldr w26, [x21, #88]",
            "add w26, w26, #5",
            "str w26, [x21, #88]",
            "ldr x28, [x21, #152]",
            "subs x28, x28, #1",
            "str x28, [x21, #152]",
            "b.ne 3b",
            "b 8f",
            "7:",
            "ldr x28, [x21, #152]",
            "sub x28, x28, #1",
            "str x28, [x21, #152]",
            "8:",
            in("x21") scratch.as_mut_ptr(),
            out("x0") _, out("x1") _, out("x2") _, out("x3") _,
            out("x4") _, out("x5") _, out("x6") _, out("x7") _,
            out("x8") _, out("x9") _, out("x10") _, out("x11") _,
            out("x12") _, out("x13") _, out("x14") _, out("x15") _,
            out("x16") _, out("x17") _, out("x20") _, out("x22") _,
            out("x23") _, out("x24") _, out("x25") _, out("x26") _,
            out("x27") _, out("x28") _,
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
    let hit_mask = scratch[21];
    if (hit_mask & 3) != 0 {
        hit_outs[0] = [out_va[0][0], out_va[1][0], out_va[2][0]];
        hit_outs[1] = [out_va[0][1], out_va[1][1], out_va[2][1]];
    }
    if (hit_mask & 12) != 0 {
        hit_outs[2] = [out_vb[0][0], out_vb[1][0], out_vb[2][0]];
        hit_outs[3] = [out_vb[0][1], out_vb[1][1], out_vb[2][1]];
    }
    if (hit_mask & 16) != 0 {
        hit_outs[4] = out_s;
    }
    (hit_mask, scratch[11] as u32, scratch[19])
}

/// NEON Rows-0..2 Round 23 (15 output lanes written to `[x24, #0..#240]`, skipping Rows 3..4).
/// Non-source scratch registers `{v2, v4, v5, v8, v11, v14, v15, v17, v21, v23}` avoid all collisions.
macro_rules! asm_k5_neon_r23_store15 {
    () => {
        concat!(
            asm_k5_neon_theta!(),
            "ld1r {{v27.2d}}, [x22]\n",
            // Row 0 -> v2, v4, v5, v8, v11
            "eor  v2.16b,  v0.16b,  v30.16b\n",
            "xar  v4.2d,   v6.2d,   v31.2d, #20\n",
            "xar  v5.2d,   v12.2d,  v28.2d, #21\n",
            "xar  v8.2d,   v18.2d,  v26.2d, #43\n",
            "xar  v11.2d,  v24.2d,  v25.2d, #50\n",
            "bcax v14.16b, v2.16b,  v5.16b,  v4.16b\n",
            "eor  v14.16b, v14.16b, v27.16b\n",
            "bcax v15.16b, v4.16b,  v8.16b,  v5.16b\n",
            "bcax v17.16b, v5.16b,  v11.16b, v8.16b\n",
            "bcax v21.16b, v8.16b,  v2.16b,  v11.16b\n",
            "bcax v23.16b, v11.16b, v4.16b,  v2.16b\n",
            "stp  q14, q15, [x24, #0]\n",
            "stp  q17, q21, [x24, #32]\n",
            "str  q23,      [x24, #64]\n",
            // Row 1 -> v2, v4, v5, v8, v11
            "xar  v2.2d,   v3.2d,   v26.2d, #36\n",
            "xar  v4.2d,   v9.2d,   v25.2d, #44\n",
            "xar  v5.2d,   v10.2d,  v30.2d, #61\n",
            "xar  v8.2d,   v16.2d,  v31.2d, #19\n",
            "xar  v11.2d,  v22.2d,  v28.2d, #3\n",
            "bcax v14.16b, v2.16b,  v5.16b,  v4.16b\n",
            "bcax v15.16b, v4.16b,  v8.16b,  v5.16b\n",
            "bcax v17.16b, v5.16b,  v11.16b, v8.16b\n",
            "bcax v21.16b, v8.16b,  v2.16b,  v11.16b\n",
            "bcax v23.16b, v11.16b, v4.16b,  v2.16b\n",
            "stp  q14, q15, [x24, #80]\n",
            "stp  q17, q21, [x24, #112]\n",
            "str  q23,      [x24, #144]\n",
            // Row 2 -> v2, v4, v5, v8, v11
            "xar  v2.2d,   v1.2d,   v31.2d, #63\n",
            "xar  v4.2d,   v7.2d,   v28.2d, #58\n",
            "xar  v5.2d,   v13.2d,  v26.2d, #39\n",
            "xar  v8.2d,   v19.2d,  v25.2d, #56\n",
            "xar  v11.2d,  v20.2d,  v30.2d, #46\n",
            "bcax v14.16b, v2.16b,  v5.16b,  v4.16b\n",
            "bcax v15.16b, v4.16b,  v8.16b,  v5.16b\n",
            "bcax v17.16b, v5.16b,  v11.16b, v8.16b\n",
            "bcax v21.16b, v8.16b,  v2.16b,  v11.16b\n",
            "bcax v23.16b, v11.16b, v4.16b,  v2.16b\n",
            "stp  q14, q15, [x24, #160]\n",
            "stp  q17, q21, [x24, #192]\n",
            "str  q23,      [x24, #224]\n",
        )
    };
}

/// Scalar Rows-0..2 Round 23 (15 output lanes written to `[x23, #0..#120]`).
/// Uses non-source registers `x2, x4, x5, x8, x11, x14, x15, x17` for Row 0..2 staging.
macro_rules! asm_k5_scalar_r23_store15 {
    () => {
        "ldr x28,      [x21, #0]\n\
         ldp x23, x24, [x21, #8]\n\
         ldp x25, x26, [x21, #24]\n\
         ldr x27,      [x21, #40]\n\
         eor x23, x23, x0\n  eor x23, x23, x5\n  eor x23, x23, x10\n eor x23, x23, x15\n\
         eor x24, x24, x1\n  eor x24, x24, x6\n  eor x24, x24, x11\n eor x24, x24, x16\n\
         eor x25, x25, x2\n  eor x25, x25, x7\n  eor x25, x25, x12\n eor x25, x25, x17\n\
         eor x26, x26, x3\n  eor x26, x26, x8\n  eor x26, x26, x13\n eor x26, x26, x20\n\
         eor x27, x27, x4\n  eor x27, x27, x9\n  eor x27, x27, x14\n eor x27, x27, x28\n\
         eor x28, x27, x24, ror #63\n str x28, [x21, #48]\n\
         eor x28, x23, x25, ror #63\n str x28, [x21, #56]\n\
         eor x28, x24, x26, ror #63\n str x28, [x21, #64]\n\
         eor x27, x25, x27, ror #63\n\
         eor x28, x26, x23, ror #63\n\
         ldr x23, [x21, #136]\n\
         // Row 0: s0^d0, s6^d1@20, s12^d2@21, s18(x20)^d3@43, s24([x21,#40])^d4@50
         ldp x24, x25, [x21, #48]\n\
         ldr x26, [x21, #64]\n\
         eor x2,  x0,  x24\n\
         eor x4,  x6,  x25\n ror x4,  x4,  #20\n\
         eor x5,  x12, x26\n ror x5,  x5,  #21\n\
         eor x8,  x20, x27\n ror x8,  x8,  #43\n\
         ldr x11, [x21, #40]\n eor x11, x11, x28\n ror x11, x11, #50\n\
         ldr x14, [x21, #96]\n ldr x14, [x14]\n\
         bic x15, x5,  x4\n  eor x15, x15, x2\n eor x15, x15, x14\n\
         bic x17, x8,  x5\n  eor x17, x17, x4\n\
         stp x15, x17, [x23, #0]\n\
         bic x15, x11, x8\n  eor x15, x15, x5\n\
         bic x17, x2,  x11\n eor x17, x17, x8\n\
         stp x15, x17, [x23, #16]\n\
         bic x15, x4,  x2\n  eor x15, x15, x11\n\
         str x15,      [x23, #32]\n\
         // Row 1: s3^d3@36, s9^d4@44, s10^d0@61, s16^d1@19, s22([x21,#24])^d2@3
         eor x2,  x3,  x27\n ror x2,  x2,  #36\n\
         eor x4,  x9,  x28\n ror x4,  x4,  #44\n\
         eor x5,  x10, x24\n ror x5,  x5,  #61\n\
         eor x8,  x16, x25\n ror x8,  x8,  #19\n\
         ldr x11, [x21, #24]\n eor x11, x11, x26\n ror x11, x11, #3\n\
         bic x15, x5,  x4\n  eor x15, x15, x2\n\
         bic x17, x8,  x5\n  eor x17, x17, x4\n\
         stp x15, x17, [x23, #40]\n\
         bic x15, x11, x8\n  eor x15, x15, x5\n\
         bic x17, x2,  x11\n eor x17, x17, x8\n\
         stp x15, x17, [x23, #56]\n\
         bic x15, x4,  x2\n  eor x15, x15, x11\n\
         str x15,      [x23, #72]\n\
         // Row 2: s1^d1@63, s7^d2@58, s13^d3@39, s19([x21,#0])^d4@56, s20([x21,#8])^d0@46
         eor x2,  x1,  x25\n ror x2,  x2,  #63\n\
         eor x4,  x7,  x26\n ror x4,  x4,  #58\n\
         eor x5,  x13, x27\n ror x5,  x5,  #39\n\
         ldr x8,  [x21, #0]\n  eor x8,  x8,  x28\n ror x8,  x8,  #56\n\
         ldr x11, [x21, #8]\n  eor x11, x11, x24\n ror x11, x11, #46\n\
         bic x15, x5,  x4\n  eor x15, x15, x2\n\
         bic x17, x8,  x5\n  eor x17, x17, x4\n\
         stp x15, x17, [x23, #80]\n\
         bic x15, x11, x8\n  eor x15, x15, x5\n\
         bic x17, x2,  x11\n eor x17, x17, x8\n\
         stp x15, x17, [x23, #96]\n\
         bic x15, x4,  x2\n  eor x15, x15, x11\n\
         str x15,      [x23, #112]\n"
    };
}

/// 5-lane super-interleaved `SK_PORS_BATCH` (`0x14`) SHAKE256 sponge:
/// derives 5 batches = 30 x 20-byte PORS secrets per call using Sparse-10
/// Round 0 + 11+11 super-rounds + Rows-0..2 Round 23.
#[inline(never)]
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn pors_secret_batch_5x(
    base: &[u64; 10],
    batches: [u32; 5],
) -> [[[u8; 20]; 6]; 5] {
    let mut va_in = [[0u64; 2]; 10];
    let mut vb_in = [[0u64; 2]; 10];
    let mut s_in = [0u64; 10];
    for k in 0..10 {
        va_in[k] = [base[k], base[k]];
        vb_in[k] = [base[k], base[k]];
        s_in[k] = base[k];
    }
    let b = |i: usize| base[8] | (u64::from(u32::from_le_bytes(batches[i].to_be_bytes())) << 32);
    va_in[8] = [b(0), b(1)];
    vb_in[8] = [b(2), b(3)];
    s_in[8] = b(4);

    let mut out_va = [[0u64; 2]; 15];
    let mut out_vb = [[0u64; 2]; 15];
    let mut out_s = [0u64; 15];
    let mut scratch = [0u64; 20];
    scratch[9] = s_in.as_ptr() as u64;
    scratch[10] = va_in.as_ptr() as u64;
    scratch[11] = vb_in.as_ptr() as u64;
    scratch[12] = RC.as_ptr() as u64;
    scratch[13] = 11;
    scratch[14] = RC.as_ptr() as u64;
    scratch[15] = out_va.as_mut_ptr() as u64;
    scratch[16] = out_vb.as_mut_ptr() as u64;
    scratch[17] = out_s.as_mut_ptr() as u64;
    scratch[18] = 0x8000_0000_0000_0000;
    unsafe {
        asm!(
            "ldr x23, [x21, #72]",
            "ldp x0,  x1,  [x23, #0]",
            "ldp x2,  x3,  [x23, #16]",
            "ldp x4,  x5,  [x23, #32]",
            "ldp x6,  x7,  [x23, #48]",
            "ldp x8,  x9,  [x23, #64]",
            "mov x10, #0",
            "ldr x16, [x21, #144]",
            "ldr x24, [x21, #80]",
            "ldp q0,  q1,  [x24, #0]",
            "ldp q2,  q3,  [x24, #32]",
            "ldp q4,  q5,  [x24, #64]",
            "ldp q6,  q7,  [x24, #96]",
            "ldp q8,  q9,  [x24, #128]",
            "eor v10.16b, v10.16b, v10.16b",
            "dup v16.2d,  x16",
            asm_k5_neon_r0_sp11_full!(),
            asm_k5_neon_chi!(),
            asm_k5_scalar_r0_sp11!(),
            "1:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 1b",
            "ldr x24, [x21, #120]",
            asm_k5_neon_r23_store15!(),
            "ldr x24, [x21, #88]",
            "ldp q0,  q1,  [x24, #0]",
            "ldp q2,  q3,  [x24, #32]",
            "ldp q4,  q5,  [x24, #64]",
            "ldp q6,  q7,  [x24, #96]",
            "ldp q8,  q9,  [x24, #128]",
            "eor v10.16b, v10.16b, v10.16b",
            "ldr x28, [x21, #144]",
            "dup v16.2d,  x28",
            "ldr x22, [x21, #112]",
            asm_k5_neon_r0_sp11_full!(),
            asm_k5_neon_chi!(),
            "mov x28, #11",
            "str x28, [x21, #104]",
            "2:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 2b",
            "ldr x24, [x21, #128]",
            asm_k5_neon_r23_store15!(),
            asm_k5_scalar_r23_store15!(),
            in("x21") scratch.as_mut_ptr(),
            inout("x22") RC.as_ptr() => _,
            out("x0") _, out("x1") _, out("x2") _, out("x3") _,
            out("x4") _, out("x5") _, out("x6") _, out("x7") _,
            out("x8") _, out("x9") _, out("x10") _, out("x11") _,
            out("x12") _, out("x13") _, out("x14") _, out("x15") _,
            out("x16") _, out("x17") _, out("x20") _,
            out("x23") _, out("x24") _, out("x25") _, out("x26") _,
            out("x27") _, out("x28") _,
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
    let mut res = [[[0u8; 20]; 6]; 5];
    for (idx, dst) in res[0]
        .as_flattened_mut()
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .enumerate()
    {
        *dst = out_va[idx][0].to_le_bytes();
    }
    for (idx, dst) in res[1]
        .as_flattened_mut()
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .enumerate()
    {
        *dst = out_va[idx][1].to_le_bytes();
    }
    for (idx, dst) in res[2]
        .as_flattened_mut()
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .enumerate()
    {
        *dst = out_vb[idx][0].to_le_bytes();
    }
    for (idx, dst) in res[3]
        .as_flattened_mut()
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .enumerate()
    {
        *dst = out_vb[idx][1].to_le_bytes();
    }
    for (idx, dst) in res[4]
        .as_flattened_mut()
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .enumerate()
    {
        *dst = out_s[idx].to_le_bytes();
    }
    res
}

/// Zero-Rust-call 5-lane super-interleaved WOTS+C chain walk for five
/// independent chains. Keeps all 5 chains in a single assembly loop across all
/// `steps` with Sparse-8 Round 0 + 11+11 super-rounds + Row-0 Round 23.
#[inline(never)]
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn wots_chain_5x(
    bases: &[[u64; 6]; 5],
    vals: &mut [[u64; 3]; 5],
    starts: &[u8; 5],
    steps: u8,
) {
    assert!(
        starts
            .iter()
            .all(|&st| usize::from(st) + usize::from(steps) <= 63),
        "WOTS chain step overflow"
    );
    if steps == 0 {
        return;
    }
    // va_hc[0..5] = i0..i4, [5] = l5_hdr (incremented by 1<<8 per step),
    // [6..9] = cur (o0, o1, o2)
    let mut va_hc: [[u64; 2]; 9] = [
        [bases[0][0], bases[1][0]],
        [bases[0][1], bases[1][1]],
        [bases[0][2], bases[1][2]],
        [bases[0][3], bases[1][3]],
        [bases[0][4], bases[1][4]],
        [
            (bases[0][5] & 0xff) | (u64::from(starts[0]) << 8),
            (bases[1][5] & 0xff) | (u64::from(starts[1]) << 8),
        ],
        [vals[0][0], vals[1][0]],
        [vals[0][1], vals[1][1]],
        [vals[0][2] & 0xffff_ffff, vals[1][2] & 0xffff_ffff],
    ];
    let mut vb_hc: [[u64; 2]; 9] = [
        [bases[2][0], bases[3][0]],
        [bases[2][1], bases[3][1]],
        [bases[2][2], bases[3][2]],
        [bases[2][3], bases[3][3]],
        [bases[2][4], bases[3][4]],
        [
            (bases[2][5] & 0xff) | (u64::from(starts[2]) << 8),
            (bases[3][5] & 0xff) | (u64::from(starts[3]) << 8),
        ],
        [vals[2][0], vals[3][0]],
        [vals[2][1], vals[3][1]],
        [vals[2][2] & 0xffff_ffff, vals[3][2] & 0xffff_ffff],
    ];
    let mut s_hc: [u64; 9] = [
        bases[4][0],
        bases[4][1],
        bases[4][2],
        bases[4][3],
        bases[4][4],
        (bases[4][5] & 0xff) | (u64::from(starts[4]) << 8),
        vals[4][0],
        vals[4][1],
        vals[4][2] & 0xffff_ffff,
    ];
    let neon_consts: [[u64; 2]; 4] = [
        [0x8000_0000_0000_0000, 0x8000_0000_0000_0000], // pad16
        [0x01u64 << 48, 0x01u64 << 48],                 // pad01
        [0xffff_ffff, 0xffff_ffff],                     // mask32
        [1u64 << 8, 1u64 << 8],                         // step_inc
    ];
    let mut scratch = [0u64; 22];
    scratch[9] = s_hc.as_mut_ptr() as u64; // #72
    scratch[10] = va_hc.as_mut_ptr() as u64; // #80
    scratch[11] = vb_hc.as_mut_ptr() as u64; // #88
    scratch[12] = RC.as_ptr() as u64; // #96 (scalar RC cursor)
    scratch[13] = 11; // #104 (round loop cnt)
    scratch[14] = RC.as_ptr() as u64; // #112 (RC base)
    scratch[15] = neon_consts.as_ptr() as u64; // #120
    scratch[16] = u64::from(steps); // #128 (outer steps)
    scratch[18] = 0x8000_0000_0000_0000; // #144 (pad16)
    scratch[19] = 0x01u64 << 48; // #152 (pad01)
    unsafe {
        asm!(
            "3:",
            // Reset RC cursors
            "ldr x22, [x21, #112]",
            "str x22, [x21, #96]",
            // Build va Sparse-8 inputs into v0..v7, v16 = pad16
            "ldr x24, [x21, #80]",
            "ldr x25, [x21, #120]",
            "ldp q0,  q1,  [x24, #0]",
            "ldp q2,  q3,  [x24, #32]",
            "ldp q4,  q25, [x24, #64]",     // v4=i4, v25=l5_hdr
            "ldp q28, q29, [x24, #96]",     // o0, o1
            "ldr q30,      [x24, #128]",    // o2
            "ldp q16, q22, [x25, #0]",      // pad16, pad01
            "ldp q23, q21, [x25, #32]",     // mask32, step_inc
            "shl  v26.2d,  v28.2d, #16",
            "orr  v5.16b,  v25.16b, v26.16b",
            "add  v25.2d,  v25.2d,  v21.2d",
            "str  q25,     [x24, #80]",
            "ushr v26.2d,  v28.2d, #48",
            "shl  v27.2d,  v29.2d, #16",
            "orr  v6.16b,  v26.16b, v27.16b",
            "ushr v26.2d,  v29.2d, #48",
            "and  v27.16b, v30.16b, v23.16b",
            "shl  v27.2d,  v27.2d, #16",
            "orr  v7.16b,  v26.16b, v27.16b",
            "orr  v7.16b,  v7.16b,  v22.16b",
            asm_k5_neon_r0_sp8_full!(),
            asm_k5_neon_chi!(),
            // Build scalar Sparse-8 inputs into x0..x7, x8..x10=0, x16=pad16
            "ldr x23, [x21, #72]",
            "ldp x0,  x1,  [x23, #0]",
            "ldp x2,  x3,  [x23, #16]",
            "ldp x4,  x5,  [x23, #32]",     // x5 = l5_hdr
            "ldp x6,  x7,  [x23, #48]",     // s0, s1
            "ldr x8,       [x23, #64]",     // s2
            "add x24, x5,  #256",
            "str x24, [x23, #40]",
            "orr x5,  x5,  x6, lsl #16",
            "lsr x24, x6,  #48",
            "orr x6,  x24, x7, lsl #16",
            "lsr x24, x7,  #48",
            "and x8,  x8,  #0xffffffff",
            "orr x7,  x24, x8, lsl #16",
            "ldr x24, [x21, #152]",
            "orr x7,  x7,  x24",
            "mov x8,  #0",
            "mov x9,  #0",
            "mov x10, #0",
            "ldr x16, [x21, #144]",
            asm_k5_scalar_r0_sp11!(),
            // 11 super-rounds: va rounds 1..=22, scalar rounds 1..=11
            "mov x28, #11",
            "str x28, [x21, #104]",
            "1:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 1b",
            // Finish va Row-0 Round 23 -> store back into va_hc[6..9]
            asm_k5_neon_r23_out3!(),
            "ldr x24, [x21, #80]",
            "stp q0,  q1,  [x24, #96]",
            "str q2,       [x24, #128]",
            // Build vb Sparse-8 inputs into v0..v7, v16 = pad16
            "ldr x22, [x21, #112]",
            "ldr x24, [x21, #88]",
            "ldr x25, [x21, #120]",
            "ldp q0,  q1,  [x24, #0]",
            "ldp q2,  q3,  [x24, #32]",
            "ldp q4,  q25, [x24, #64]",
            "ldp q28, q29, [x24, #96]",
            "ldr q30,      [x24, #128]",
            "ldp q16, q22, [x25, #0]",
            "ldp q23, q21, [x25, #32]",
            "shl  v26.2d,  v28.2d, #16",
            "orr  v5.16b,  v25.16b, v26.16b",
            "add  v25.2d,  v25.2d,  v21.2d",
            "str  q25,     [x24, #80]",
            "ushr v26.2d,  v28.2d, #48",
            "shl  v27.2d,  v29.2d, #16",
            "orr  v6.16b,  v26.16b, v27.16b",
            "ushr v26.2d,  v29.2d, #48",
            "and  v27.16b, v30.16b, v23.16b",
            "shl  v27.2d,  v27.2d, #16",
            "orr  v7.16b,  v26.16b, v27.16b",
            "orr  v7.16b,  v7.16b,  v22.16b",
            asm_k5_neon_r0_sp8_full!(),
            asm_k5_neon_chi!(),
            // 11 super-rounds: vb rounds 1..=22, scalar rounds 12..=22
            "mov x28, #11",
            "str x28, [x21, #104]",
            "2:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 2b",
            // Finish vb and scalar Row-0 Round 23 -> store back into vb_hc[6..9] and s_hc[6..9]
            asm_k5_neon_r23_out3!(),
            "ldr x24, [x21, #88]",
            "stp q0,  q1,  [x24, #96]",
            "str q2,       [x24, #128]",
            asm_k5_scalar_r23_out4!(),
            "ldr x23, [x21, #72]",
            "stp x0,  x1,  [x23, #48]",
            "str x2,       [x23, #64]",
            "ldr x28, [x21, #128]",
            "subs x28, x28, #1",
            "str x28, [x21, #128]",
            "b.ne 3b",
            in("x21") scratch.as_mut_ptr(),
            out("x0") _, out("x1") _, out("x2") _, out("x3") _,
            out("x4") _, out("x5") _, out("x6") _, out("x7") _,
            out("x8") _, out("x9") _, out("x10") _, out("x11") _,
            out("x12") _, out("x13") _, out("x14") _, out("x15") _,
            out("x16") _, out("x17") _, out("x20") _, out("x22") _,
            out("x23") _, out("x24") _, out("x25") _, out("x26") _,
            out("x27") _, out("x28") _,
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
    vals[0] = [va_hc[6][0], va_hc[7][0], va_hc[8][0] & 0xffff_ffff];
    vals[1] = [va_hc[6][1], va_hc[7][1], va_hc[8][1] & 0xffff_ffff];
    vals[2] = [vb_hc[6][0], vb_hc[7][0], vb_hc[8][0] & 0xffff_ffff];
    vals[3] = [vb_hc[6][1], vb_hc[7][1], vb_hc[8][1] & 0xffff_ffff];
    vals[4] = [s_hc[6], s_hc[7], s_hc[8] & 0xffff_ffff];
}

/// Zero-Rust-call 5-lane multi-batch PORS leaf hasher (`secrets[0..5*n5]` -> `out[0..5*n5]`).
/// Uses Sparse-8 Round 0 + 11+11 super-rounds + Row-0 `out3` Round 23.
#[inline(never)]
#[target_feature(enable = "neon,sha3")]
unsafe fn pors_leaf_slice_5x_asm(
    lf_base: &[u64; 5],
    first_idx: u32,
    secrets: &[[u8; 20]],
    out: &mut [[u8; 20]],
    n5: u64,
) {
    if n5 == 0 {
        return;
    }
    let need = usize::try_from(n5)
        .ok()
        .and_then(|v| v.checked_mul(5))
        .expect("pors leaf batch count overflow");
    assert!(secrets.len() >= need && out.len() >= need);

    let lf_neon: [[u64; 2]; 4] = [
        [lf_base[0], lf_base[0]],
        [lf_base[1], lf_base[1]],
        [lf_base[2], lf_base[2]],
        [lf_base[3], lf_base[3]],
    ];
    let mut scratch = [0u64; 24];
    scratch[9] = lf_base.as_ptr() as u64; // #72
    scratch[10] = lf_neon.as_ptr() as u64; // #80
    scratch[11] = u64::from(first_idx); // #88
    scratch[12] = RC.as_ptr() as u64; // #96
    scratch[13] = 11; // #104
    scratch[14] = RC.as_ptr() as u64; // #112
    scratch[15] = secrets.as_ptr() as u64; // #120 (src)
    scratch[16] = out.as_mut_ptr() as u64; // #128 (dst)
    scratch[17] = n5; // #136
    scratch[18] = 0x8000_0000_0000_0000; // #144 (pad16)
    scratch[19] = 0x01u64 << 48; // #152 (pad01)
    scratch[20] = lf_base[4] & 0xffff_ffff; // #160 (l4_lo)
    unsafe {
        asm!(
            "3:",
            "ldr x22, [x21, #112]",
            "str x22, [x21, #96]",
            // Build va Sparse-8 inputs (lanes 0 & 1 from src+0, src+20)
            "ldr x24, [x21, #80]",
            "ldp q0,  q1,  [x24, #0]",
            "ldp q2,  q3,  [x24, #32]",
            "ldr x25, [x21, #160]",
            "ldr w26, [x21, #88]",
            "rev w27, w26",
            "add w28, w26, #1",
            "rev w28, w28",
            "orr x27, x25, x27, lsl #32",
            "orr x28, x25, x28, lsl #32",
            "fmov d4, x27",
            "ins  v4.d[1], x28",
            "ldr x22, [x21, #120]",         // src
            "ldr x25, [x21, #152]",         // pad01
            "ldp x23, x24, [x22, #0]",
            "ldr w26,      [x22, #16]",
            "lsl x27, x23, #16",
            "fmov d5, x27",
            "lsr x27, x23, #48",
            "orr x27, x27, x24, lsl #16",
            "fmov d6, x27",
            "lsr x27, x24, #48",
            "orr x27, x27, x26, lsl #16",
            "orr x27, x27, x25",
            "fmov d7, x27",
            "add x22, x22, #20",
            "ldp x23, x24, [x22, #0]",
            "ldr w26,      [x22, #16]",
            "lsl x27, x23, #16",
            "ins v5.d[1], x27",
            "lsr x27, x23, #48",
            "orr x27, x27, x24, lsl #16",
            "ins v6.d[1], x27",
            "lsr x27, x24, #48",
            "orr x27, x27, x26, lsl #16",
            "orr x27, x27, x25",
            "ins v7.d[1], x27",
            "ldr x28, [x21, #144]",
            "dup v16.2d, x28",
            "ldr x22, [x21, #112]",
            asm_k5_neon_r0_sp8_full!(),
            asm_k5_neon_chi!(),
            // Build scalar Sparse-8 inputs (lane 4 from src+80)
            "ldr x23, [x21, #72]",
            "ldp x0,  x1,  [x23, #0]",
            "ldp x2,  x3,  [x23, #16]",
            "ldr x4,  [x21, #160]",
            "ldr w26, [x21, #88]",
            "add w26, w26, #4",
            "rev w26, w26",
            "orr x4,  x4,  x26, lsl #32",
            "ldr x24, [x21, #120]",
            "ldp x25, x26, [x24, #80]",
            "ldr w27,      [x24, #96]",
            "lsl x5,  x25, #16",
            "lsr x28, x25, #48",
            "orr x6,  x28, x26, lsl #16",
            "lsr x28, x26, #48",
            "orr x7,  x28, x27, lsl #16",
            "ldr x28, [x21, #152]",
            "orr x7,  x7,  x28",
            "mov x8,  #0",
            "mov x9,  #0",
            "mov x10, #0",
            "ldr x16, [x21, #144]",
            asm_k5_scalar_r0_sp11!(),
            // 11 super-rounds: va R1..22, scalar R1..11
            "mov x28, #11",
            "str x28, [x21, #104]",
            "1:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 1b",
            // va Row-0 Round 23 -> store lanes 0 & 1 to dst+0, dst+20
            asm_k5_neon_r23_out3!(),
            "ldr  x24, [x21, #128]",
            "umov x25, v0.d[0]",
            "umov x26, v1.d[0]",
            "umov w27, v2.s[0]",
            "stp  x25, x26, [x24, #0]",
            "str  w27,      [x24, #16]",
            "add  x24, x24, #20",
            "umov x25, v0.d[1]",
            "umov x26, v1.d[1]",
            "umov w27, v2.s[2]",
            "stp  x25, x26, [x24, #0]",
            "str  w27,      [x24, #16]",
            // Build vb Sparse-8 inputs (lanes 2 & 3 from src+40, src+60)
            "ldr x24, [x21, #80]",
            "ldp q0,  q1,  [x24, #0]",
            "ldp q2,  q3,  [x24, #32]",
            "ldr x25, [x21, #160]",
            "ldr w26, [x21, #88]",
            "add w27, w26, #2",
            "add w28, w26, #3",
            "rev w27, w27",
            "rev w28, w28",
            "orr x27, x25, x27, lsl #32",
            "orr x28, x25, x28, lsl #32",
            "fmov d4, x27",
            "ins  v4.d[1], x28",
            "ldr x22, [x21, #120]",
            "ldr x25, [x21, #152]",
            "ldp x23, x24, [x22, #40]",
            "ldr w26,      [x22, #56]",
            "lsl x27, x23, #16",
            "fmov d5, x27",
            "lsr x27, x23, #48",
            "orr x27, x27, x24, lsl #16",
            "fmov d6, x27",
            "lsr x27, x24, #48",
            "orr x27, x27, x26, lsl #16",
            "orr x27, x27, x25",
            "fmov d7, x27",
            "add x22, x22, #60",
            "ldp x23, x24, [x22, #0]",
            "ldr w26,      [x22, #16]",
            "lsl x27, x23, #16",
            "ins v5.d[1], x27",
            "lsr x27, x23, #48",
            "orr x27, x27, x24, lsl #16",
            "ins v6.d[1], x27",
            "lsr x27, x24, #48",
            "orr x27, x27, x26, lsl #16",
            "orr x27, x27, x25",
            "ins v7.d[1], x27",
            "ldr x28, [x21, #144]",
            "dup v16.2d, x28",
            "ldr x22, [x21, #112]",
            asm_k5_neon_r0_sp8_full!(),
            asm_k5_neon_chi!(),
            // 11 super-rounds: vb R1..22, scalar R12..22
            "mov x28, #11",
            "str x28, [x21, #104]",
            "2:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 2b",
            // vb & scalar Row-0 Round 23 -> store lanes 2, 3, 4 to dst+40, +60, +80
            asm_k5_neon_r23_out3!(),
            "ldr  x24, [x21, #128]",
            "umov x25, v0.d[0]",
            "umov x26, v1.d[0]",
            "umov w27, v2.s[0]",
            "stp  x25, x26, [x24, #40]",
            "str  w27,      [x24, #56]",
            "add  x24, x24, #60",
            "umov x25, v0.d[1]",
            "umov x26, v1.d[1]",
            "umov w27, v2.s[2]",
            "stp  x25, x26, [x24, #0]",
            "str  w27,      [x24, #16]",
            asm_k5_scalar_r23_out4!(),
            "ldr  x24, [x21, #128]",
            "stp  x0,  x1,  [x24, #80]",
            "str  w2,       [x24, #96]",
            // Advance src (+100), dst (+100), idx (+5)
            "ldr  x25, [x21, #120]",
            "add  x25, x25, #100",
            "str  x25, [x21, #120]",
            "add  x24, x24, #100",
            "str  x24, [x21, #128]",
            "ldr  w26, [x21, #88]",
            "add  w26, w26, #5",
            "str  w26, [x21, #88]",
            "ldr  x28, [x21, #136]",
            "subs x28, x28, #1",
            "str  x28, [x21, #136]",
            "b.ne 3b",
            in("x21") scratch.as_mut_ptr(),
            out("x0") _, out("x1") _, out("x2") _, out("x3") _,
            out("x4") _, out("x5") _, out("x6") _, out("x7") _,
            out("x8") _, out("x9") _, out("x10") _, out("x11") _,
            out("x12") _, out("x13") _, out("x14") _, out("x15") _,
            out("x16") _, out("x17") _, out("x20") _, out("x22") _,
            out("x23") _, out("x24") _, out("x25") _, out("x26") _,
            out("x27") _, out("x28") _,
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

/// Zero-Rust-call 5-lane multi-batch Merkle node hasher (`children[0..10*n5]` -> `parents[0..5*n5]`).
/// Uses Sparse-11 Round 0 + 11+11 super-rounds + Row-0 `out3` Round 23.
#[inline(never)]
#[target_feature(enable = "neon,sha3")]
unsafe fn merkle_node_slice_5x_asm(
    nd_base: &[u64; 5],
    height: u8,
    first_parent: u32,
    children: &[[u8; 20]],
    parents: &mut [[u8; 20]],
    n5: u64,
) {
    if n5 == 0 {
        return;
    }
    let need_parents = usize::try_from(n5)
        .ok()
        .and_then(|v| v.checked_mul(5))
        .expect("merkle node batch count overflow");
    let need_children = need_parents
        .checked_mul(2)
        .expect("merkle child count overflow");
    assert!(parents.len() >= need_parents && children.len() >= need_children);

    let nd_neon: [[u64; 2]; 4] = [
        [nd_base[0], nd_base[0]],
        [nd_base[1], nd_base[1]],
        [nd_base[2], nd_base[2]],
        [nd_base[3], nd_base[3]],
    ];
    let mut scratch = [0u64; 24];
    scratch[9] = nd_base.as_ptr() as u64; // #72
    scratch[10] = nd_neon.as_ptr() as u64; // #80
    scratch[11] = u64::from(first_parent); // #88
    scratch[12] = RC.as_ptr() as u64; // #96
    scratch[13] = 11; // #104
    scratch[14] = RC.as_ptr() as u64; // #112
    scratch[15] = children.as_ptr() as u64; // #120 (src, +200/iter)
    scratch[16] = parents.as_mut_ptr() as u64; // #128 (dst, +100/iter)
    scratch[17] = n5; // #136
    scratch[18] = 0x8000_0000_0000_0000; // #144 (pad16)
    scratch[19] = u64::from(height); // #152 (h)
    scratch[20] = nd_base[4] & 0xffff_ffff; // #160 (l4_lo)
    unsafe {
        asm!(
            "3:",
            "ldr x22, [x21, #112]",
            "str x22, [x21, #96]",
            // Build va Sparse-11 inputs (pairs 0 & 1 from src+0, src+40)
            "ldr x24, [x21, #80]",
            "ldp q0,  q1,  [x24, #0]",
            "ldp q2,  q3,  [x24, #32]",
            "ldr x25, [x21, #160]",
            "ldr w26, [x21, #88]",
            "rev w27, w26",
            "add w28, w26, #1",
            "rev w28, w28",
            "orr x27, x25, x27, lsl #32",
            "orr x28, x25, x28, lsl #32",
            "fmov d4, x27",
            "ins  v4.d[1], x28",
            // Pair 0 at src+0
            "ldr x22, [x21, #120]",
            "ldp x23, x24, [x22, #0]",      // l0, l1
            "ldr w25,      [x22, #16]",     // l2
            "add x22, x22, #20",
            "ldp x26, x27, [x22, #0]",      // r0, r1
            "ldr w28,      [x22, #16]",     // r2
            "ldr x22, [x21, #152]",         // h
            "orr x22, x22, x23, lsl #16",
            "fmov d5, x22",
            "lsr x22, x23, #48",
            "orr x22, x22, x24, lsl #16",
            "fmov d6, x22",
            "lsr x22, x24, #48",
            "orr x22, x22, x25, lsl #16",
            "orr x22, x22, x26, lsl #48",
            "fmov d7, x22",
            "lsr x22, x26, #16",
            "orr x22, x22, x27, lsl #48",
            "fmov d8, x22",
            "lsr x22, x27, #16",
            "orr x22, x22, x28, lsl #48",
            "fmov d9, x22",
            "lsr x22, x28, #16",
            "orr x22, x22, #0x10000",
            "fmov d10, x22",
            // Pair 1 at src+40
            "ldr x22, [x21, #120]",
            "ldp x23, x24, [x22, #40]",
            "ldr w25,      [x22, #56]",
            "add x22, x22, #60",
            "ldp x26, x27, [x22, #0]",
            "ldr w28,      [x22, #16]",
            "ldr x22, [x21, #152]",
            "orr x22, x22, x23, lsl #16",
            "ins v5.d[1], x22",
            "lsr x22, x23, #48",
            "orr x22, x22, x24, lsl #16",
            "ins v6.d[1], x22",
            "lsr x22, x24, #48",
            "orr x22, x22, x25, lsl #16",
            "orr x22, x22, x26, lsl #48",
            "ins v7.d[1], x22",
            "lsr x22, x26, #16",
            "orr x22, x22, x27, lsl #48",
            "ins v8.d[1], x22",
            "lsr x22, x27, #16",
            "orr x22, x22, x28, lsl #48",
            "ins v9.d[1], x22",
            "lsr x22, x28, #16",
            "orr x22, x22, #0x10000",
            "ins v10.d[1], x22",
            "ldr x28, [x21, #144]",
            "dup v16.2d, x28",
            "ldr x22, [x21, #112]",
            asm_k5_neon_r0_sp11_full!(),
            asm_k5_neon_chi!(),
            // Build scalar Sparse-11 inputs (pair 4 at src+160)
            "ldr x23, [x21, #72]",
            "ldp x0,  x1,  [x23, #0]",
            "ldp x2,  x3,  [x23, #16]",
            "ldr x4,  [x21, #160]",
            "ldr w26, [x21, #88]",
            "add w26, w26, #4",
            "rev w26, w26",
            "orr x4,  x4,  x26, lsl #32",
            "ldr x28, [x21, #120]",
            "ldp x23, x24, [x28, #160]",
            "ldr w25,      [x28, #176]",
            "add x28, x28, #180",
            "ldp x26, x27, [x28, #0]",
            "ldr w28,      [x28, #16]",
            "ldr x5,  [x21, #152]",
            "orr x5,  x5,  x23, lsl #16",
            "lsr x6,  x23, #48",
            "orr x6,  x6,  x24, lsl #16",
            "lsr x7,  x24, #48",
            "orr x7,  x7,  x25, lsl #16",
            "orr x7,  x7,  x26, lsl #48",
            "lsr x8,  x26, #16",
            "orr x8,  x8,  x27, lsl #48",
            "lsr x9,  x27, #16",
            "orr x9,  x9,  x28, lsl #48",
            "lsr x10, x28, #16",
            "orr x10, x10, #0x10000",
            "ldr x16, [x21, #144]",
            asm_k5_scalar_r0_sp11!(),
            // 11 super-rounds: va R1..22, scalar R1..11
            "mov x28, #11",
            "str x28, [x21, #104]",
            "1:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 1b",
            // va Row-0 Round 23 -> store lanes 0 & 1 to dst+0, dst+20
            asm_k5_neon_r23_out3!(),
            "ldr  x24, [x21, #128]",
            "umov x25, v0.d[0]",
            "umov x26, v1.d[0]",
            "umov w27, v2.s[0]",
            "stp  x25, x26, [x24, #0]",
            "str  w27,      [x24, #16]",
            "add  x24, x24, #20",
            "umov x25, v0.d[1]",
            "umov x26, v1.d[1]",
            "umov w27, v2.s[2]",
            "stp  x25, x26, [x24, #0]",
            "str  w27,      [x24, #16]",
            // Build vb Sparse-11 inputs (pairs 2 & 3 at src+80, src+120)
            "ldr x24, [x21, #80]",
            "ldp q0,  q1,  [x24, #0]",
            "ldp q2,  q3,  [x24, #32]",
            "ldr x25, [x21, #160]",
            "ldr w26, [x21, #88]",
            "add w27, w26, #2",
            "add w28, w26, #3",
            "rev w27, w27",
            "rev w28, w28",
            "orr x27, x25, x27, lsl #32",
            "orr x28, x25, x28, lsl #32",
            "fmov d4, x27",
            "ins  v4.d[1], x28",
            // Pair 2 at src+80
            "ldr x22, [x21, #120]",
            "ldp x23, x24, [x22, #80]",
            "ldr w25,      [x22, #96]",
            "add x22, x22, #100",
            "ldp x26, x27, [x22, #0]",
            "ldr w28,      [x22, #16]",
            "ldr x22, [x21, #152]",
            "orr x22, x22, x23, lsl #16",
            "fmov d5, x22",
            "lsr x22, x23, #48",
            "orr x22, x22, x24, lsl #16",
            "fmov d6, x22",
            "lsr x22, x24, #48",
            "orr x22, x22, x25, lsl #16",
            "orr x22, x22, x26, lsl #48",
            "fmov d7, x22",
            "lsr x22, x26, #16",
            "orr x22, x22, x27, lsl #48",
            "fmov d8, x22",
            "lsr x22, x27, #16",
            "orr x22, x22, x28, lsl #48",
            "fmov d9, x22",
            "lsr x22, x28, #16",
            "orr x22, x22, #0x10000",
            "fmov d10, x22",
            // Pair 3 at src+120
            "ldr x22, [x21, #120]",
            "ldp x23, x24, [x22, #120]",
            "ldr w25,      [x22, #136]",
            "add x22, x22, #140",
            "ldp x26, x27, [x22, #0]",
            "ldr w28,      [x22, #16]",
            "ldr x22, [x21, #152]",
            "orr x22, x22, x23, lsl #16",
            "ins v5.d[1], x22",
            "lsr x22, x23, #48",
            "orr x22, x22, x24, lsl #16",
            "ins v6.d[1], x22",
            "lsr x22, x24, #48",
            "orr x22, x22, x25, lsl #16",
            "orr x22, x22, x26, lsl #48",
            "ins v7.d[1], x22",
            "lsr x22, x26, #16",
            "orr x22, x22, x27, lsl #48",
            "ins v8.d[1], x22",
            "lsr x22, x27, #16",
            "orr x22, x22, x28, lsl #48",
            "ins v9.d[1], x22",
            "lsr x22, x28, #16",
            "orr x22, x22, #0x10000",
            "ins v10.d[1], x22",
            "ldr x28, [x21, #144]",
            "dup v16.2d, x28",
            "ldr x22, [x21, #112]",
            asm_k5_neon_r0_sp11_full!(),
            asm_k5_neon_chi!(),
            // 11 super-rounds: vb R1..22, scalar R12..22
            "mov x28, #11",
            "str x28, [x21, #104]",
            "2:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 2b",
            // vb & scalar Row-0 Round 23 -> store lanes 2, 3, 4 to dst+40, +60, +80
            asm_k5_neon_r23_out3!(),
            "ldr  x24, [x21, #128]",
            "umov x25, v0.d[0]",
            "umov x26, v1.d[0]",
            "umov w27, v2.s[0]",
            "stp  x25, x26, [x24, #40]",
            "str  w27,      [x24, #56]",
            "add  x24, x24, #60",
            "umov x25, v0.d[1]",
            "umov x26, v1.d[1]",
            "umov w27, v2.s[2]",
            "stp  x25, x26, [x24, #0]",
            "str  w27,      [x24, #16]",
            asm_k5_scalar_r23_out4!(),
            "ldr  x24, [x21, #128]",
            "stp  x0,  x1,  [x24, #80]",
            "str  w2,       [x24, #96]",
            // Advance src (+200), dst (+100), idx (+5)
            "ldr  x25, [x21, #120]",
            "add  x25, x25, #200",
            "str  x25, [x21, #120]",
            "add  x24, x24, #100",
            "str  x24, [x21, #128]",
            "ldr  w26, [x21, #88]",
            "add  w26, w26, #5",
            "str  w26, [x21, #88]",
            "ldr  x28, [x21, #136]",
            "subs x28, x28, #1",
            "str  x28, [x21, #136]",
            "b.ne 3b",
            in("x21") scratch.as_mut_ptr(),
            out("x0") _, out("x1") _, out("x2") _, out("x3") _,
            out("x4") _, out("x5") _, out("x6") _, out("x7") _,
            out("x8") _, out("x9") _, out("x10") _, out("x11") _,
            out("x12") _, out("x13") _, out("x14") _, out("x15") _,
            out("x16") _, out("x17") _, out("x20") _, out("x22") _,
            out("x23") _, out("x24") _, out("x25") _, out("x26") _,
            out("x27") _, out("x28") _,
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

/// Fused 5-lane `SkWots` + WOTS+C chain walk for five independent chains
/// (`sk_bases[0..5]`, `ch_bases[0..5]`) in a single assembly invocation.
#[inline(never)]
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn wots_sk_and_chain_5x_multi(
    sk_bases: &[[u64; 10]; 5],
    ch_bases: &[[u64; 6]; 5],
    start: u8,
    steps: u8,
) -> [[u8; 20]; 5] {
    assert!(usize::from(start) + usize::from(steps) <= 63);
    let va_sk: [[u64; 2]; 10] = std::array::from_fn(|k| [sk_bases[0][k], sk_bases[1][k]]);
    let vb_sk: [[u64; 2]; 10] = std::array::from_fn(|k| [sk_bases[2][k], sk_bases[3][k]]);
    let s_sk: [u64; 10] = sk_bases[4];
    let mut va_hc: [[u64; 2]; 9] = [
        [ch_bases[0][0], ch_bases[1][0]],
        [ch_bases[0][1], ch_bases[1][1]],
        [ch_bases[0][2], ch_bases[1][2]],
        [ch_bases[0][3], ch_bases[1][3]],
        [ch_bases[0][4], ch_bases[1][4]],
        [
            (ch_bases[0][5] & 0xff) | (u64::from(start) << 8),
            (ch_bases[1][5] & 0xff) | (u64::from(start) << 8),
        ],
        [0, 0],
        [0, 0],
        [0, 0],
    ];
    let mut vb_hc: [[u64; 2]; 9] = [
        [ch_bases[2][0], ch_bases[3][0]],
        [ch_bases[2][1], ch_bases[3][1]],
        [ch_bases[2][2], ch_bases[3][2]],
        [ch_bases[2][3], ch_bases[3][3]],
        [ch_bases[2][4], ch_bases[3][4]],
        [
            (ch_bases[2][5] & 0xff) | (u64::from(start) << 8),
            (ch_bases[3][5] & 0xff) | (u64::from(start) << 8),
        ],
        [0, 0],
        [0, 0],
        [0, 0],
    ];
    let mut s_hc: [u64; 9] = [
        ch_bases[4][0],
        ch_bases[4][1],
        ch_bases[4][2],
        ch_bases[4][3],
        ch_bases[4][4],
        (ch_bases[4][5] & 0xff) | (u64::from(start) << 8),
        0,
        0,
        0,
    ];
    let neon_consts: [[u64; 2]; 4] = [
        [0x8000_0000_0000_0000, 0x8000_0000_0000_0000],
        [0x01u64 << 48, 0x01u64 << 48],
        [0xffff_ffff, 0xffff_ffff],
        [1u64 << 8, 1u64 << 8],
    ];
    let mut scratch = [0u64; 26];
    scratch[9] = s_hc.as_mut_ptr() as u64; // #72
    scratch[10] = va_hc.as_mut_ptr() as u64; // #80
    scratch[11] = vb_hc.as_mut_ptr() as u64; // #88
    scratch[12] = RC.as_ptr() as u64; // #96
    scratch[13] = 11; // #104
    scratch[14] = RC.as_ptr() as u64; // #112
    scratch[15] = neon_consts.as_ptr() as u64; // #120
    scratch[16] = u64::from(steps); // #128
    scratch[18] = 0x8000_0000_0000_0000; // #144
    scratch[19] = 0x01u64 << 48; // #152
    scratch[20] = s_sk.as_ptr() as u64; // #160
    scratch[21] = va_sk.as_ptr() as u64; // #168
    scratch[22] = vb_sk.as_ptr() as u64; // #176
    unsafe {
        asm!(
            // Phase 0: SkWots (Sparse-10 R0 + 11+11 super-rounds + Row-0 R23 -> va_hc/vb_hc/s_hc[6..9])
            "ldr x22, [x21, #112]",
            "str x22, [x21, #96]",
            "ldr x24, [x21, #168]",         // va_sk
            "ldp q0,  q1,  [x24, #0]",
            "ldp q2,  q3,  [x24, #32]",
            "ldp q4,  q5,  [x24, #64]",
            "ldp q6,  q7,  [x24, #96]",
            "ldp q8,  q9,  [x24, #128]",
            "eor v10.16b, v10.16b, v10.16b",
            "ldr x28, [x21, #144]",
            "dup v16.2d, x28",
            asm_k5_neon_r0_sp11_full!(),
            asm_k5_neon_chi!(),
            "ldr x23, [x21, #160]",         // s_sk
            "ldp x0,  x1,  [x23, #0]",
            "ldp x2,  x3,  [x23, #16]",
            "ldp x4,  x5,  [x23, #32]",
            "ldp x6,  x7,  [x23, #48]",
            "ldp x8,  x9,  [x23, #64]",
            "mov x10, #0",
            "ldr x16, [x21, #144]",
            asm_k5_scalar_r0_sp11!(),
            "mov x28, #11",
            "str x28, [x21, #104]",
            "11:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 11b",
            asm_k5_neon_r23_out3!(),
            "ldr x24, [x21, #80]",
            "stp q0,  q1,  [x24, #96]",
            "str q2,       [x24, #128]",
            "ldr x22, [x21, #112]",
            "ldr x24, [x21, #176]",         // vb_sk
            "ldp q0,  q1,  [x24, #0]",
            "ldp q2,  q3,  [x24, #32]",
            "ldp q4,  q5,  [x24, #64]",
            "ldp q6,  q7,  [x24, #96]",
            "ldp q8,  q9,  [x24, #128]",
            "eor v10.16b, v10.16b, v10.16b",
            "ldr x28, [x21, #144]",
            "dup v16.2d, x28",
            asm_k5_neon_r0_sp11_full!(),
            asm_k5_neon_chi!(),
            "mov x28, #11",
            "str x28, [x21, #104]",
            "12:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 12b",
            asm_k5_neon_r23_out3!(),
            "ldr x24, [x21, #88]",
            "stp q0,  q1,  [x24, #96]",
            "str q2,       [x24, #128]",
            asm_k5_scalar_r23_out4!(),
            "ldr x23, [x21, #72]",
            "stp x0,  x1,  [x23, #48]",
            "str x2,       [x23, #64]",
            "ldr x28, [x21, #128]",
            "cbz x28, 4f",
            // Phase 1: `steps` WOTS+C chain hashes
            "3:",
            "ldr x22, [x21, #112]",
            "str x22, [x21, #96]",
            "ldr x24, [x21, #80]",
            "ldr x25, [x21, #120]",
            "ldp q0,  q1,  [x24, #0]",
            "ldp q2,  q3,  [x24, #32]",
            "ldp q4,  q25, [x24, #64]",
            "ldp q28, q29, [x24, #96]",
            "ldr q30,      [x24, #128]",
            "ldp q16, q22, [x25, #0]",
            "ldp q23, q21, [x25, #32]",
            "shl  v26.2d,  v28.2d, #16",
            "orr  v5.16b,  v25.16b, v26.16b",
            "add  v25.2d,  v25.2d,  v21.2d",
            "str  q25,     [x24, #80]",
            "ushr v26.2d,  v28.2d, #48",
            "shl  v27.2d,  v29.2d, #16",
            "orr  v6.16b,  v26.16b, v27.16b",
            "ushr v26.2d,  v29.2d, #48",
            "and  v27.16b, v30.16b, v23.16b",
            "shl  v27.2d,  v27.2d, #16",
            "orr  v7.16b,  v26.16b, v27.16b",
            "orr  v7.16b,  v7.16b,  v22.16b",
            asm_k5_neon_r0_sp8_full!(),
            asm_k5_neon_chi!(),
            "ldr x23, [x21, #72]",
            "ldp x0,  x1,  [x23, #0]",
            "ldp x2,  x3,  [x23, #16]",
            "ldp x4,  x5,  [x23, #32]",
            "ldp x6,  x7,  [x23, #48]",
            "ldr x8,       [x23, #64]",
            "add x24, x5,  #256",
            "str x24, [x23, #40]",
            "orr x5,  x5,  x6, lsl #16",
            "lsr x24, x6,  #48",
            "orr x6,  x24, x7, lsl #16",
            "lsr x24, x7,  #48",
            "and x8,  x8,  #0xffffffff",
            "orr x7,  x24, x8, lsl #16",
            "ldr x24, [x21, #152]",
            "orr x7,  x7,  x24",
            "mov x8,  #0",
            "mov x9,  #0",
            "mov x10, #0",
            "ldr x16, [x21, #144]",
            asm_k5_scalar_r0_sp11!(),
            "mov x28, #11",
            "str x28, [x21, #104]",
            "1:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 1b",
            asm_k5_neon_r23_out3!(),
            "ldr x24, [x21, #80]",
            "stp q0,  q1,  [x24, #96]",
            "str q2,       [x24, #128]",
            "ldr x22, [x21, #112]",
            "ldr x24, [x21, #88]",
            "ldr x25, [x21, #120]",
            "ldp q0,  q1,  [x24, #0]",
            "ldp q2,  q3,  [x24, #32]",
            "ldp q4,  q25, [x24, #64]",
            "ldp q28, q29, [x24, #96]",
            "ldr q30,      [x24, #128]",
            "ldp q16, q22, [x25, #0]",
            "ldp q23, q21, [x25, #32]",
            "shl  v26.2d,  v28.2d, #16",
            "orr  v5.16b,  v25.16b, v26.16b",
            "add  v25.2d,  v25.2d,  v21.2d",
            "str  q25,     [x24, #80]",
            "ushr v26.2d,  v28.2d, #48",
            "shl  v27.2d,  v29.2d, #16",
            "orr  v6.16b,  v26.16b, v27.16b",
            "ushr v26.2d,  v29.2d, #48",
            "and  v27.16b, v30.16b, v23.16b",
            "shl  v27.2d,  v27.2d, #16",
            "orr  v7.16b,  v26.16b, v27.16b",
            "orr  v7.16b,  v7.16b,  v22.16b",
            asm_k5_neon_r0_sp8_full!(),
            asm_k5_neon_chi!(),
            "mov x28, #11",
            "str x28, [x21, #104]",
            "2:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 2b",
            asm_k5_neon_r23_out3!(),
            "ldr x24, [x21, #88]",
            "stp q0,  q1,  [x24, #96]",
            "str q2,       [x24, #128]",
            asm_k5_scalar_r23_out4!(),
            "ldr x23, [x21, #72]",
            "stp x0,  x1,  [x23, #48]",
            "str x2,       [x23, #64]",
            "ldr x28, [x21, #128]",
            "subs x28, x28, #1",
            "str x28, [x21, #128]",
            "b.ne 3b",
            "4:",
            in("x21") scratch.as_mut_ptr(),
            out("x0") _, out("x1") _, out("x2") _, out("x3") _,
            out("x4") _, out("x5") _, out("x6") _, out("x7") _,
            out("x8") _, out("x9") _, out("x10") _, out("x11") _,
            out("x12") _, out("x13") _, out("x14") _, out("x15") _,
            out("x16") _, out("x17") _, out("x20") _, out("x22") _,
            out("x23") _, out("x24") _, out("x25") _, out("x26") _,
            out("x27") _, out("x28") _,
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
    [
        pack_out20(va_hc[6][0], va_hc[7][0], va_hc[8][0]),
        pack_out20(va_hc[6][1], va_hc[7][1], va_hc[8][1]),
        pack_out20(vb_hc[6][0], vb_hc[7][0], vb_hc[8][0]),
        pack_out20(vb_hc[6][1], vb_hc[7][1], vb_hc[8][1]),
        pack_out20(s_hc[6], s_hc[7], s_hc[8]),
    ]
}

/// 5-lane full 24-round in-place Keccak-f[1600] over five independent states
/// (used to compress 5 multi-block WOTS+C public keys simultaneously).
#[inline(never)]
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn permute_5x_states(states: &mut [[u64; 25]; 5]) {
    let mut va: [[u64; 2]; 25] = std::array::from_fn(|k| [states[0][k], states[1][k]]);
    let mut vb: [[u64; 2]; 25] = std::array::from_fn(|k| [states[2][k], states[3][k]]);
    let s: &mut [u64; 25] = &mut states[4];
    let mut scratch = [0u64; 20];
    scratch[0] = s[19];
    scratch[1] = s[20];
    scratch[2] = s[21];
    scratch[3] = s[22];
    scratch[4] = s[23];
    scratch[5] = s[24];
    scratch[9] = s.as_mut_ptr() as u64; // #72
    scratch[10] = va.as_mut_ptr() as u64; // #80
    scratch[11] = vb.as_mut_ptr() as u64; // #88
    scratch[12] = RC.as_ptr() as u64; // #96
    scratch[13] = 12; // #104
    scratch[14] = RC.as_ptr() as u64; // #112
    unsafe {
        asm!(
            "ldr x23, [x21, #72]",
            "ldp x0,  x1,  [x23, #0]",
            "ldp x2,  x3,  [x23, #16]",
            "ldp x4,  x5,  [x23, #32]",
            "ldp x6,  x7,  [x23, #48]",
            "ldp x8,  x9,  [x23, #64]",
            "ldp x10, x11, [x23, #80]",
            "ldp x12, x13, [x23, #96]",
            "ldp x14, x15, [x23, #112]",
            "ldp x16, x17, [x23, #128]",
            "ldr x20,      [x23, #144]",
            "ldr x24, [x21, #80]",
            "ldp q0,  q1,  [x24, #0]",
            "ldp q2,  q3,  [x24, #32]",
            "ldp q4,  q5,  [x24, #64]",
            "ldp q6,  q7,  [x24, #96]",
            "ldp q8,  q9,  [x24, #128]",
            "ldp q10, q11, [x24, #160]",
            "ldp q12, q13, [x24, #192]",
            "ldp q14, q15, [x24, #224]",
            "ldp q16, q17, [x24, #256]",
            "ldp q18, q19, [x24, #288]",
            "ldp q20, q21, [x24, #320]",
            "ldp q22, q23, [x24, #352]",
            "ldr q24,      [x24, #384]",
            "1:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 1b",
            "ldr x24, [x21, #80]",
            "stp q0,  q1,  [x24, #0]",
            "stp q2,  q3,  [x24, #32]",
            "stp q4,  q5,  [x24, #64]",
            "stp q6,  q7,  [x24, #96]",
            "stp q8,  q9,  [x24, #128]",
            "stp q10, q11, [x24, #160]",
            "stp q12, q13, [x24, #192]",
            "stp q14, q15, [x24, #224]",
            "stp q16, q17, [x24, #256]",
            "stp q18, q19, [x24, #288]",
            "stp q20, q21, [x24, #320]",
            "stp q22, q23, [x24, #352]",
            "str q24,      [x24, #384]",
            "ldr x24, [x21, #88]",
            "ldp q0,  q1,  [x24, #0]",
            "ldp q2,  q3,  [x24, #32]",
            "ldp q4,  q5,  [x24, #64]",
            "ldp q6,  q7,  [x24, #96]",
            "ldp q8,  q9,  [x24, #128]",
            "ldp q10, q11, [x24, #160]",
            "ldp q12, q13, [x24, #192]",
            "ldp q14, q15, [x24, #224]",
            "ldp q16, q17, [x24, #256]",
            "ldp q18, q19, [x24, #288]",
            "ldp q20, q21, [x24, #320]",
            "ldp q22, q23, [x24, #352]",
            "ldr q24,      [x24, #384]",
            "ldr x22, [x21, #112]",
            "mov x28, #12",
            "str x28, [x21, #104]",
            "2:",
            asm_k5_super_round!(),
            "ldr x28, [x21, #104]",
            "subs x28, x28, #1",
            "str x28, [x21, #104]",
            "b.ne 2b",
            "ldr x24, [x21, #88]",
            "stp q0,  q1,  [x24, #0]",
            "stp q2,  q3,  [x24, #32]",
            "stp q4,  q5,  [x24, #64]",
            "stp q6,  q7,  [x24, #96]",
            "stp q8,  q9,  [x24, #128]",
            "stp q10, q11, [x24, #160]",
            "stp q12, q13, [x24, #192]",
            "stp q14, q15, [x24, #224]",
            "stp q16, q17, [x24, #256]",
            "stp q18, q19, [x24, #288]",
            "stp q20, q21, [x24, #320]",
            "stp q22, q23, [x24, #352]",
            "str q24,      [x24, #384]",
            "ldr x23, [x21, #72]",
            "stp x0,  x1,  [x23, #0]",
            "stp x2,  x3,  [x23, #16]",
            "stp x4,  x5,  [x23, #32]",
            "stp x6,  x7,  [x23, #48]",
            "stp x8,  x9,  [x23, #64]",
            "stp x10, x11, [x23, #80]",
            "stp x12, x13, [x23, #96]",
            "stp x14, x15, [x23, #112]",
            "stp x16, x17, [x23, #128]",
            "str x20,      [x23, #144]",
            in("x21") scratch.as_mut_ptr(),
            inout("x22") RC.as_ptr() => _,
            out("x0") _, out("x1") _, out("x2") _, out("x3") _,
            out("x4") _, out("x5") _, out("x6") _, out("x7") _,
            out("x8") _, out("x9") _, out("x10") _, out("x11") _,
            out("x12") _, out("x13") _, out("x14") _, out("x15") _,
            out("x16") _, out("x17") _, out("x20") _,
            out("x23") _, out("x24") _, out("x25") _, out("x26") _,
            out("x27") _, out("x28") _,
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
    s[19] = scratch[0];
    s[20] = scratch[1];
    s[21] = scratch[2];
    s[22] = scratch[3];
    s[23] = scratch[4];
    s[24] = scratch[5];
    for k in 0..25 {
        states[0][k] = va[k][0];
        states[1][k] = va[k][1];
        states[2][k] = vb[k][0];
        states[3][k] = vb[k][1];
    }
}

/// Fused 5-lane `SkWots` + WOTS+C chain walk for five consecutive chains
/// (`first_chain..first_chain+5`) of one XMSS leaf.
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn wots_sk_and_chain_5x(
    sk_base: &[u64; 10],
    ch_base: &[u64; 6],
    first_chain: u32,
    start: u8,
    steps: u8,
) -> [[u8; 20]; 5] {
    let sk8_lo = sk_base[8] & 0xffff_ffff;
    let ch4_lo = ch_base[4] & 0xffff_ffff;
    let idx = |off: u32| u64::from(u32::from_le_bytes((first_chain + off).to_be_bytes())) << 32;
    let sk_bases: [[u64; 10]; 5] = std::array::from_fn(|i| {
        let mut s = *sk_base;
        s[8] = sk8_lo | idx(i as u32);
        s
    });
    let ch_bases: [[u64; 6]; 5] = std::array::from_fn(|i| {
        let mut c = *ch_base;
        c[4] = ch4_lo | idx(i as u32);
        c
    });
    unsafe { wots_sk_and_chain_5x_multi(&sk_bases, &ch_bases, start, steps) }
}

/// Hash five arbitrary PORS leaf secrets (`idxs[i], sks[i]`) in parallel using
/// 5-lane super-interleaved Keccak.
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn pors_leaf_5x(
    lf_base: &[u64; 5],
    idxs: [u32; 5],
    sks: &[[u8; 20]; 5],
) -> [[u8; 20]; 5] {
    let l4_lo = lf_base[4] & 0xffff_ffff;
    let pad01 = 0x01u64 << 48;
    let mut va_in = [[0u64; 2]; 11];
    let mut vb_in = [[0u64; 2]; 11];
    let mut s_in = [0u64; 11];
    for k in 0..4 {
        va_in[k] = [lf_base[k], lf_base[k]];
        vb_in[k] = [lf_base[k], lf_base[k]];
        s_in[k] = lf_base[k];
    }
    let b = |i: usize| l4_lo | (u64::from(u32::from_le_bytes(idxs[i].to_be_bytes())) << 32);
    let pack = |sk: &[u8; 20]| -> [u64; 3] {
        let s0 = u64::from_le_bytes(sk[0..8].try_into().unwrap());
        let s1 = u64::from_le_bytes(sk[8..16].try_into().unwrap());
        let s2 = u32::from_le_bytes(sk[16..20].try_into().unwrap()) as u64;
        [
            s0 << 16,
            (s0 >> 48) | (s1 << 16),
            (s1 >> 48) | (s2 << 16) | pad01,
        ]
    };
    let p: [[u64; 3]; 5] = std::array::from_fn(|i| pack(&sks[i]));
    va_in[4] = [b(0), b(1)];
    vb_in[4] = [b(2), b(3)];
    s_in[4] = b(4);
    for k in 0..3 {
        va_in[5 + k] = [p[0][k], p[1][k]];
        vb_in[5 + k] = [p[2][k], p[3][k]];
        s_in[5 + k] = p[4][k];
    }
    let outs = unsafe { permute_5x_sparse11_out4(&va_in, &vb_in, &s_in) };
    std::array::from_fn(|i| pack_out20(outs[i][0], outs[i][1], outs[i][2]))
}

/// Hash five arbitrary Merkle parent nodes at `height` in parallel using 5-lane
/// super-interleaved Keccak.
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn merkle_node_5x(
    nd_base: &[u64; 5],
    height: u8,
    jobs: &[(u32, [u8; 20], [u8; 20]); 5],
) -> [[u8; 20]; 5] {
    let l4_lo = nd_base[4] & 0xffff_ffff;
    let h = u64::from(height);
    let mut va_in = [[0u64; 2]; 11];
    let mut vb_in = [[0u64; 2]; 11];
    let mut s_in = [0u64; 11];
    for k in 0..4 {
        va_in[k] = [nd_base[k], nd_base[k]];
        vb_in[k] = [nd_base[k], nd_base[k]];
        s_in[k] = nd_base[k];
    }
    let b = |i: usize| l4_lo | (u64::from(u32::from_le_bytes(jobs[i].0.to_be_bytes())) << 32);
    let pack = |l: &[u8; 20], r: &[u8; 20]| -> [u64; 6] {
        let l0 = u64::from_le_bytes(l[0..8].try_into().unwrap());
        let l1 = u64::from_le_bytes(l[8..16].try_into().unwrap());
        let l2 = u32::from_le_bytes(l[16..20].try_into().unwrap()) as u64;
        let r0 = u64::from_le_bytes(r[0..8].try_into().unwrap());
        let r1 = u64::from_le_bytes(r[8..16].try_into().unwrap());
        let r2 = u32::from_le_bytes(r[16..20].try_into().unwrap()) as u64;
        [
            h | (l0 << 16),
            (l0 >> 48) | (l1 << 16),
            (l1 >> 48) | (l2 << 16) | (r0 << 48),
            (r0 >> 16) | (r1 << 48),
            (r1 >> 16) | (r2 << 48),
            (r2 >> 16) | (0x01u64 << 16),
        ]
    };
    let p: [[u64; 6]; 5] = std::array::from_fn(|i| pack(&jobs[i].1, &jobs[i].2));
    va_in[4] = [b(0), b(1)];
    vb_in[4] = [b(2), b(3)];
    s_in[4] = b(4);
    for k in 0..6 {
        va_in[5 + k] = [p[0][k], p[1][k]];
        vb_in[5 + k] = [p[2][k], p[3][k]];
        s_in[5 + k] = p[4][k];
    }
    let outs = unsafe { permute_5x_sparse11_out4(&va_in, &vb_in, &s_in) };
    std::array::from_fn(|i| pack_out20(outs[i][0], outs[i][1], outs[i][2]))
}

#[cfg(all(
    test,
    target_arch = "aarch64",
    target_endian = "little",
    target_pointer_width = "64",
))]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(not(target_feature = "sha3"), ignore = "requires SHA3")]
    #[should_panic(expected = "assertion `left == right` failed")]
    fn pors_leaf_slice_rejects_mismatched_lengths() {
        // SAFETY: SHA3 is available and both buffers hold two complete batches.
        unsafe { pors_leaf_slice_2x(&[0; 5], 0, &[[0; 20]; 12], &mut [[0; 20]; 10]) };
    }

    #[test]
    #[cfg_attr(not(target_feature = "sha3"), ignore = "requires SHA3")]
    #[should_panic(expected = "assertion `left == right` failed")]
    fn merkle_node_slice_rejects_mismatched_lengths() {
        // SAFETY: SHA3 is available and both buffers hold two complete batches.
        unsafe { merkle_node_slice_2x(&[0; 5], 0, 0, &[[0; 20]; 22], &mut [[0; 20]; 10]) };
    }

    #[test]
    fn zero_batches_leave_outputs_and_counters_unchanged() {
        if !std::arch::is_aarch64_feature_detected!("sha3") {
            return;
        }
        let first = 41;
        let mut leaves = [[0xff; 20]; 5];
        let mut parents = [[0xff; 20]; 5];
        let mut f_hits = [[u64::MAX; 4]; 5];
        let mut w_hits = [[u64::MAX; 3]; 5];
        // SAFETY: SHA3 is available and the buffers can hold one batch.
        unsafe {
            let zero = vdupq_n_u64(0);
            pors_leaf_slice_5x_asm(&[0; 5], first, &[[0; 20]; 5], &mut leaves, 0);
            merkle_node_slice_5x_asm(&[0; 5], 0, first, &[[0; 20]; 10], &mut parents, 0);
            assert_eq!(
                ctr_f_scan_5x_asm(&[zero; 22], &[0; 10], first, 0, 0, false, &mut f_hits),
                (0, first, 0)
            );
            assert_eq!(
                ctr_w_scan_5x_asm(&[zero; 14], &[0; 9], first, 0, 0, 0, &mut w_hits),
                (0, first, 0)
            );
        }
        assert_eq!(leaves, [[0xff; 20]; 5]);
        assert_eq!(parents, [[0xff; 20]; 5]);
        assert_eq!(f_hits, [[u64::MAX; 4]; 5]);
        assert_eq!(w_hits, [[u64::MAX; 3]; 5]);
    }
}
