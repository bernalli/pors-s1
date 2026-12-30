// SPDX-License-Identifier: MIT
//! EVM wire-compatible Keccak-256 PORS-S1 engine accelerated with two-lane
//! ARMv8.2-SHA3 (`FEAT_SHA3`) NEON and Streaming Octopus.
//!
//! Produces byte-identical roots and signatures to `rust` and
//! `PorsS1Account.sol` for `S1-20-160` (`paramId = 1`) and `S1-20-160-V2`
//! (`paramId = 8`).

use crate::keccak::{
    KeccakBackend, RATE, absorb_single_block, absorb_single_block_with_suffix,
    keccak256_2x_single_20, keccak256_on, permute_1x, permute_2x, squeeze20, squeeze32,
};
use crate::layout::{N, P_LEN};
use crate::parallel::{Workers, fill_ranges, find_chunked, map_indices, split_bits};
use crate::params::{CTR_W_MAX, MAX_K, MAX_L, R_LEN, SIGNATURE_HEADER_LEN};
use crate::wire::{Call, Rekey};
use crate::{Error, HashCounter};

const ADRS_LEN: usize = 22;
const PREFIX_LEN: usize = P_LEN + ADRS_LEN;
const MICRO_H: u8 = 6;
const SK_PORS_BATCH: u8 = 0x14;
const PORS_SECRETS_PER_BATCH: u32 = 6;
type PorsBatch = [[u8; N]; PORS_SECRETS_PER_BATCH as usize];
const _: () = assert!(size_of::<PorsBatch>() <= RATE);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvmParams {
    pub(crate) name: &'static str,
    pub(crate) id: u8,
    pub(crate) xmss_height: u8,
    pub(crate) pors_height: u8,
    pub(crate) k: usize,
    pub(crate) z: u8,
    pub(crate) w: u8,
    pub(crate) l: usize,
    pub(crate) s: u16,
    pub(crate) top_digit_cap: usize,
    pub(crate) short_chains: usize,
    pub(crate) m_max: usize,
}

impl EvmParams {
    pub const fn name(self) -> &'static str {
        self.name
    }

    pub const fn id(self) -> u8 {
        self.id
    }

    pub const fn xmss_height(self) -> u8 {
        self.xmss_height
    }

    pub const fn pors_height(self) -> u8 {
        self.pors_height
    }

    pub const fn k(self) -> usize {
        self.k
    }

    pub const fn z(self) -> u8 {
        self.z
    }

    pub const fn w(self) -> u8 {
        self.w
    }

    pub const fn l(self) -> usize {
        self.l
    }

    pub const fn s(self) -> u16 {
        self.s
    }

    pub const fn top_digit_cap(self) -> usize {
        self.top_digit_cap
    }

    pub const fn short_chains(self) -> usize {
        self.short_chains
    }

    pub const fn m_max(self) -> usize {
        self.m_max
    }

    pub const fn max_sig_bytes(self) -> usize {
        SIGNATURE_HEADER_LEN + N * (self.k + self.m_max + self.l + self.xmss_height as usize)
    }

    pub const fn keygen_perms(self) -> u64 {
        let pk_blocks = (PREFIX_LEN + self.l * N).div_ceil(RATE) as u64;
        let per_leaf = self.l as u64 * self.w as u64 - 32 * self.short_chains as u64 + pk_blocks;
        let leaves = 1u64 << self.xmss_height;
        leaves * per_leaf + (leaves - 1)
    }

    #[inline]
    pub const fn chain_start(self, chain_idx: usize) -> u8 {
        if chain_idx >= self.l - self.short_chains {
            self.w / 2
        } else {
            0
        }
    }

    /// Little-endian mask OR-ed into Keccak output lane 2 (bytes 16..24 of `D_w`)
    /// so digits 25 and 26 have bit 5 forced (BE bytes 18 |= 0x02, 19 |= 0x08).
    #[inline]
    pub const fn digest_lane2_or_mask(self) -> u64 {
        assert!(self.l == 27 && self.w == 64);
        match self.short_chains {
            0 => 0,
            2 => 0x0000_0000_0802_0000,
            _ => panic!("unsupported short_chains for 27-chain SWAR digest mask"),
        }
    }
}

pub const EVM_S1_20_160: EvmParams = EvmParams {
    name: "S1-20-160",
    id: 1,
    xmss_height: 15,
    pors_height: 16,
    k: 12,
    z: 14,
    w: 64,
    l: 27,
    s: 1210,
    top_digit_cap: 27,
    short_chains: 0,
    m_max: 131,
};

pub const EVM_S1_20_160_V2: EvmParams = EvmParams {
    name: "S1-20-160-V2",
    id: 8,
    xmss_height: 15,
    pors_height: 18,
    k: 11,
    z: 2,
    w: 64,
    l: 27,
    s: 1215,
    top_digit_cap: 3,
    short_chains: 2,
    m_max: 121,
};

const _: () = {
    assert!(EVM_S1_20_160.l == 27);
    assert!(EVM_S1_20_160_V2.digest_lane2_or_mask() != 0);
};

#[allow(clippy::too_many_arguments)]
#[inline]
fn write_prefix(
    buf: &mut [u8],
    p: &[u8; P_LEN],
    domain: u8,
    param_id: u8,
    key_tag: u32,
    instance: u32,
    node_idx: u32,
    height: u8,
    step: u8,
) {
    buf[..20].copy_from_slice(p);
    buf[20] = domain;
    buf[21] = 0; // lane = daily
    buf[22] = param_id;
    buf[23] = 0; // layer = 0
    buf[24..28].copy_from_slice(&key_tag.to_be_bytes());
    buf[28..32].copy_from_slice(&instance.to_be_bytes());
    buf[32..36].copy_from_slice(&0u32.to_be_bytes()); // tree = 0
    buf[36..40].copy_from_slice(&node_idx.to_be_bytes());
    buf[40] = height;
    buf[41] = step;
}

#[derive(Clone)]
pub struct EvmKeypair {
    pub(crate) params: EvmParams,
    pub(crate) p: [u8; P_LEN],
    pub(crate) key_tag: u32,
    pub(crate) seed: [u8; 32],
    pub(crate) root: [u8; N],
    pub(crate) backend: KeccakBackend,
    levels: Vec<Vec<[u8; N]>>,
}

impl EvmKeypair {
    pub const fn params(&self) -> EvmParams {
        self.params
    }

    pub const fn p(&self) -> [u8; P_LEN] {
        self.p
    }

    pub const fn key_tag(&self) -> u32 {
        self.key_tag
    }

    pub const fn root(&self) -> [u8; N] {
        self.root
    }

    pub const fn backend(&self) -> KeccakBackend {
        self.backend
    }
}

impl Drop for EvmKeypair {
    fn drop(&mut self) {
        self.seed = [0; 32];
        std::hint::black_box(&self.seed);
    }
}

#[inline]
fn bytes20_to_u64_3(b: &[u8; N]) -> [u64; 3] {
    [
        u64::from_le_bytes(b[0..8].try_into().unwrap()),
        u64::from_le_bytes(b[8..16].try_into().unwrap()),
        u32::from_le_bytes(b[16..20].try_into().unwrap()) as u64,
    ]
}

#[inline]
fn u64_3_to_bytes20(v: [u64; 3]) -> [u8; N] {
    let mut out = [0u8; N];
    out[0..8].copy_from_slice(&v[0].to_le_bytes());
    out[8..16].copy_from_slice(&v[1].to_le_bytes());
    out[16..20].copy_from_slice(&v[2].to_le_bytes()[..4]);
    out
}

#[inline]
fn prefix_lanes6(buf: &[u8]) -> [u64; 6] {
    debug_assert!(buf.len() >= 48);
    [
        u64::from_le_bytes(buf[0..8].try_into().unwrap()),
        u64::from_le_bytes(buf[8..16].try_into().unwrap()),
        u64::from_le_bytes(buf[16..24].try_into().unwrap()),
        u64::from_le_bytes(buf[24..32].try_into().unwrap()),
        u64::from_le_bytes(buf[32..40].try_into().unwrap()),
        u64::from_le_bytes(buf[40..48].try_into().unwrap()),
    ]
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn run_wots_chain_2x(
    backend: KeccakBackend,
    base0: &[u64; 6],
    base1: &[u64; 6],
    v0: &mut [u64; 3],
    v1: &mut [u64; 3],
    start0: u8,
    start1: u8,
    steps: u8,
) {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
    ))]
    if backend.use_arm_sha3() {
        // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
        #[allow(unsafe_code)]
        unsafe {
            crate::keccak::arm::wots_chain_2x(base0, base1, v0, v1, start0, start1, steps);
        }
        return;
    }
    assert!(usize::from(start0.max(start1)) + usize::from(steps) <= 63);
    let lane5_lo0 = base0[5] & 0xff;
    let lane5_lo1 = base1[5] & 0xff;
    for off in 0..steps {
        let mut st0 = [0u64; 25];
        let mut st1 = [0u64; 25];
        st0[..5].copy_from_slice(&base0[..5]);
        st1[..5].copy_from_slice(&base1[..5]);
        st0[16] = 0x8000_0000_0000_0000;
        st1[16] = 0x8000_0000_0000_0000;
        st0[5] = lane5_lo0 | (u64::from(start0 + off) << 8) | (v0[0] << 16);
        st1[5] = lane5_lo1 | (u64::from(start1 + off) << 8) | (v1[0] << 16);
        st0[6] = (v0[0] >> 48) | (v0[1] << 16);
        st1[6] = (v1[0] >> 48) | (v1[1] << 16);
        st0[7] = (v0[1] >> 48) | ((v0[2] & 0xffff_ffff) << 16) | (0x01u64 << 48);
        st1[7] = (v1[1] >> 48) | ((v1[2] & 0xffff_ffff) << 16) | (0x01u64 << 48);
        permute_2x(backend, &mut st0, &mut st1);
        *v0 = [st0[0], st0[1], st0[2] & 0xffff_ffff];
        *v1 = [st1[0], st1[1], st1[2] & 0xffff_ffff];
    }
}

/// Walk `L` variable-length WOTS+C chains using Longest-Processing-Time (LPT)
/// dynamic 2-lane scheduling. A final unpaired chain uses a discarded dummy lane.
#[allow(clippy::too_many_arguments)]
fn walk_wots_chains_lpt(
    backend: KeccakBackend,
    ch_template: &[u8; PREFIX_LEN + N],
    l: usize,
    starts: &[u8],
    rems: &[u8],
    vals: &mut [[u64; 3]; MAX_L],
    hashes: &mut HashCounter,
) {
    let mut bases = [[0u64; 6]; MAX_L];
    let mut active: [(usize, u8, u8); MAX_L] = [(0, 0, 0); MAX_L];
    let mut n_active = 0usize;
    let mut ch = *ch_template;
    for i in 0..l {
        if rems[i] > 0 {
            ch[36..40].copy_from_slice(&(i as u32).to_be_bytes());
            bases[i] = prefix_lanes6(&ch);
            active[n_active] = (i, starts[i], rems[i]);
            n_active += 1;
        }
    }
    // Longest remaining chains first minimizes the final tail.
    active[..n_active].sort_unstable_by_key(|a| std::cmp::Reverse(a.2));
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
    ))]
    if backend.use_arm_sha3() && n_active >= 5 {
        let mut slots = [active[0], active[1], active[2], active[3], active[4]];
        let mut next_idx = 5usize;
        loop {
            let steps = slots.iter().map(|s| s.2).min().unwrap();
            let b5: [[u64; 6]; 5] = std::array::from_fn(|j| bases[slots[j].0]);
            let mut v5: [[u64; 3]; 5] = std::array::from_fn(|j| vals[slots[j].0]);
            let st5: [u8; 5] = std::array::from_fn(|j| slots[j].1);
            // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
            #[allow(unsafe_code)]
            unsafe {
                crate::keccak::arm::wots_chain_5x(&b5, &mut v5, &st5, steps);
            }
            for j in 0..5 {
                vals[slots[j].0] = v5[j];
                slots[j].1 += steps;
                slots[j].2 -= steps;
            }
            hashes.add(5 * u64::from(steps));
            let mut live = 0usize;
            for slot in &mut slots {
                if slot.2 == 0 {
                    if next_idx < n_active {
                        *slot = active[next_idx];
                        next_idx += 1;
                        live += 1;
                    }
                } else {
                    live += 1;
                }
            }
            if live < 5 {
                let mut rem_count = 0usize;
                for slot in slots {
                    if slot.2 > 0 {
                        active[rem_count] = slot;
                        rem_count += 1;
                    }
                }
                n_active = rem_count;
                active[..n_active].sort_unstable_by_key(|a| std::cmp::Reverse(a.2));
                break;
            }
        }
    }
    if n_active == 0 {
        return;
    }
    if n_active == 1 {
        let (idx, st, rem) = active[0];
        let mut dummy = [0u64; 3];
        run_wots_chain_2x(
            backend,
            &bases[idx],
            &bases[idx],
            &mut vals[idx],
            &mut dummy,
            st,
            st,
            rem,
        );
        hashes.add(u64::from(rem));
        return;
    }
    let mut slot_a = active[0];
    let mut slot_b = active[1];
    let mut next_idx = 2usize;
    loop {
        let steps = slot_a.2.min(slot_b.2);
        let mut va = vals[slot_a.0];
        let mut vb = vals[slot_b.0];
        run_wots_chain_2x(
            backend,
            &bases[slot_a.0],
            &bases[slot_b.0],
            &mut va,
            &mut vb,
            slot_a.1,
            slot_b.1,
            steps,
        );
        vals[slot_a.0] = va;
        vals[slot_b.0] = vb;
        hashes.add(2 * u64::from(steps));
        slot_a.1 += steps;
        slot_a.2 -= steps;
        slot_b.1 += steps;
        slot_b.2 -= steps;

        if slot_a.2 == 0 {
            if next_idx < n_active {
                slot_a = active[next_idx];
                next_idx += 1;
            } else {
                if slot_b.2 > 0 {
                    let mut dummy = [0u64; 3];
                    run_wots_chain_2x(
                        backend,
                        &bases[slot_b.0],
                        &bases[slot_b.0],
                        &mut vals[slot_b.0],
                        &mut dummy,
                        slot_b.1,
                        slot_b.1,
                        slot_b.2,
                    );
                    hashes.add(u64::from(slot_b.2));
                }
                break;
            }
        }
        if slot_b.2 == 0 {
            if next_idx < n_active {
                slot_b = active[next_idx];
                next_idx += 1;
            } else {
                if slot_a.2 > 0 {
                    let mut dummy = [0u64; 3];
                    run_wots_chain_2x(
                        backend,
                        &bases[slot_a.0],
                        &bases[slot_a.0],
                        &mut vals[slot_a.0],
                        &mut dummy,
                        slot_a.1,
                        slot_a.1,
                        slot_a.2,
                    );
                    hashes.add(u64::from(slot_a.2));
                }
                break;
            }
        }
    }
}

/// Compute two adjacent WOTS+C public keys (`inst0` and `inst1`) simultaneously
/// in two NEON FEAT_SHA3 lanes (100% two-lane utilization across all L chains).
#[allow(clippy::too_many_arguments)]
fn wots_pk_pair(
    params: EvmParams,
    p: &[u8; P_LEN],
    key_tag: u32,
    seed: &[u8; 32],
    inst0: u32,
    inst1: u32,
    backend: KeccakBackend,
    hashes: &mut HashCounter,
) -> ([u8; N], [u8; N]) {
    let mut sk0 = [0u8; 32 + PREFIX_LEN];
    let mut sk1 = [0u8; 32 + PREFIX_LEN];
    sk0[..32].copy_from_slice(seed);
    sk1[..32].copy_from_slice(seed);
    write_prefix(&mut sk0[32..], p, 0x12, params.id, key_tag, inst0, 0, 0, 0);
    write_prefix(&mut sk1[32..], p, 0x12, params.id, key_tag, inst1, 0, 0, 0);

    let mut ch0 = [0u8; PREFIX_LEN + N];
    let mut ch1 = [0u8; PREFIX_LEN + N];
    write_prefix(&mut ch0, p, 0x04, params.id, key_tag, inst0, 0, 0, 0);
    write_prefix(&mut ch1, p, 0x04, params.id, key_tag, inst1, 0, 0, 0);

    let pk_len = PREFIX_LEN + params.l * N;
    let mut pk0 = [0u8; PREFIX_LEN + MAX_L * N];
    let mut pk1 = [0u8; PREFIX_LEN + MAX_L * N];
    write_prefix(&mut pk0, p, 0x05, params.id, key_tag, inst0, 0, 0, 0);
    write_prefix(&mut pk1, p, 0x05, params.id, key_tag, inst1, 0, 0, 0);

    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
    ))]
    if backend.use_arm_sha3() {
        let sk_b0: [u64; 10] = absorb_single_block(&sk0)[..10].try_into().unwrap();
        let sk_b1: [u64; 10] = absorb_single_block(&sk1)[..10].try_into().unwrap();
        let ch_b0 = prefix_lanes6(&ch0);
        let ch_b1 = prefix_lanes6(&ch1);
        let full_chains = params.l - params.short_chains;
        let full_5 = (full_chains / 5) * 5;
        let mut i = 0usize;
        while i < full_5 {
            let start = params.chain_start(i);
            let steps = (params.w - 1) - start;
            // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
            #[allow(unsafe_code)]
            let (e0, e1) = unsafe {
                (
                    crate::keccak::arm::wots_sk_and_chain_5x(
                        &sk_b0, &ch_b0, i as u32, start, steps,
                    ),
                    crate::keccak::arm::wots_sk_and_chain_5x(
                        &sk_b1, &ch_b1, i as u32, start, steps,
                    ),
                )
            };
            hashes.add(10 * (1 + u64::from(steps)));
            for k in 0..5 {
                let off = PREFIX_LEN + (i + k) * N;
                pk0[off..off + N].copy_from_slice(&e0[k]);
                pk1[off..off + N].copy_from_slice(&e1[k]);
            }
            i += 5;
        }
        while i < params.l {
            let start = params.chain_start(i);
            let steps = (params.w - 1) - start;
            // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
            #[allow(unsafe_code)]
            let (e0, e1) = unsafe {
                crate::keccak::arm::wots_sk_and_chain_2x(
                    &sk_b0, &sk_b1, &ch_b0, &ch_b1, i as u32, start, steps,
                )
            };
            hashes.add(2 * (1 + u64::from(steps)));
            let off = PREFIX_LEN + i * N;
            pk0[off..off + N].copy_from_slice(&e0);
            pk1[off..off + N].copy_from_slice(&e1);
            i += 1;
        }
    } else {
        for i in 0..params.l {
            let idx_be = (i as u32).to_be_bytes();
            sk0[32 + 36..32 + 40].copy_from_slice(&idx_be);
            sk1[32 + 36..32 + 40].copy_from_slice(&idx_be);
            let (v0, v1) = keccak256_2x_single_20(backend, &sk0, &sk1);
            hashes.add(2);

            ch0[36..40].copy_from_slice(&idx_be);
            ch1[36..40].copy_from_slice(&idx_be);
            let base0 = prefix_lanes6(&ch0);
            let base1 = prefix_lanes6(&ch1);
            let mut s0_out = bytes20_to_u64_3(&v0);
            let mut s1_out = bytes20_to_u64_3(&v1);
            let start = params.chain_start(i);
            let steps = (params.w - 1) - start;
            run_wots_chain_2x(
                backend,
                &base0,
                &base1,
                &mut s0_out,
                &mut s1_out,
                start,
                start,
                steps,
            );
            hashes.add(2 * u64::from(steps));
            let off = PREFIX_LEN + i * N;
            pk0[off..off + N].copy_from_slice(&u64_3_to_bytes20(s0_out));
            pk1[off..off + N].copy_from_slice(&u64_3_to_bytes20(s1_out));
        }
    }
    #[cfg(not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
    )))]
    for i in 0..params.l {
        let idx_be = (i as u32).to_be_bytes();
        sk0[32 + 36..32 + 40].copy_from_slice(&idx_be);
        sk1[32 + 36..32 + 40].copy_from_slice(&idx_be);
        let (v0, v1) = keccak256_2x_single_20(backend, &sk0, &sk1);
        hashes.add(2);

        ch0[36..40].copy_from_slice(&idx_be);
        ch1[36..40].copy_from_slice(&idx_be);
        let base0 = prefix_lanes6(&ch0);
        let base1 = prefix_lanes6(&ch1);
        let mut s0_out = bytes20_to_u64_3(&v0);
        let mut s1_out = bytes20_to_u64_3(&v1);
        let start = params.chain_start(i);
        let steps = (params.w - 1) - start;
        run_wots_chain_2x(
            backend,
            &base0,
            &base1,
            &mut s0_out,
            &mut s1_out,
            start,
            start,
            steps,
        );
        hashes.add(2 * u64::from(steps));
        let off = PREFIX_LEN + i * N;
        pk0[off..off + N].copy_from_slice(&u64_3_to_bytes20(s0_out));
        pk1[off..off + N].copy_from_slice(&u64_3_to_bytes20(s1_out));
    }

    // Compress both WOTS+C public keys together (5 blocks each) in 2-lane NEON!
    let mut st0 = [0u64; 25];
    let mut st1 = [0u64; 25];
    let (blocks0, rest0) = pk0[..pk_len].as_chunks::<RATE>();
    let (blocks1, rest1) = pk1[..pk_len].as_chunks::<RATE>();
    for (b0, b1) in blocks0.iter().zip(blocks1.iter()) {
        for (lane, bytes) in st0.iter_mut().zip(b0.as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*bytes);
        }
        for (lane, bytes) in st1.iter_mut().zip(b1.as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*bytes);
        }
        permute_2x(backend, &mut st0, &mut st1);
    }
    let mut last0 = [0u8; RATE];
    let mut last1 = [0u8; RATE];
    last0[..rest0.len()].copy_from_slice(rest0);
    last0[rest0.len()] = 0x01;
    last0[RATE - 1] |= 0x80;
    last1[..rest1.len()].copy_from_slice(rest1);
    last1[rest1.len()] = 0x01;
    last1[RATE - 1] |= 0x80;
    for (lane, bytes) in st0.iter_mut().zip(last0.as_chunks::<8>().0) {
        *lane ^= u64::from_le_bytes(*bytes);
    }
    for (lane, bytes) in st1.iter_mut().zip(last1.as_chunks::<8>().0) {
        *lane ^= u64::from_le_bytes(*bytes);
    }
    permute_2x(backend, &mut st0, &mut st1);
    hashes.add(2 * (1 + (pk_len / RATE) as u64));
    (squeeze20(&st0), squeeze20(&st1))
}

#[allow(clippy::too_many_arguments)]
fn hash_node_pairs(
    params: EvmParams,
    p: &[u8; P_LEN],
    key_tag: u32,
    domain: u8,
    instance: u32,
    height: u8,
    first_parent: u32,
    children: &[[u8; N]],
    parents: &mut [[u8; N]],
    backend: KeccakBackend,
    hashes: &mut HashCounter,
) {
    let mut b0 = [0u8; PREFIX_LEN + 2 * N];
    let mut b1 = [0u8; PREFIX_LEN + 2 * N];
    write_prefix(
        &mut b0, p, domain, params.id, key_tag, instance, 0, height, 0,
    );
    write_prefix(
        &mut b1, p, domain, params.id, key_tag, instance, 0, height, 0,
    );

    let pairs = parents.len() / 2;
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
    ))]
    if backend.use_arm_sha3() {
        let nd_base: [u64; 5] =
            std::array::from_fn(|k| u64::from_le_bytes(b0[8 * k..8 * k + 8].try_into().unwrap()));
        let even = 2 * pairs;
        if even > 0 {
            // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
            #[allow(unsafe_code)]
            unsafe {
                crate::keccak::arm::merkle_node_slice_2x(
                    &nd_base,
                    height,
                    first_parent,
                    &children[..2 * even],
                    &mut parents[..even],
                );
            }
            hashes.add(even as u64);
        }
        if parents.len() % 2 == 1 {
            let j = parents.len() - 1;
            let idx = first_parent + j as u32;
            // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
            #[allow(unsafe_code)]
            let (p0, _) = unsafe {
                crate::keccak::arm::merkle_node_pair_2x(
                    &nd_base,
                    height,
                    idx,
                    &children[2 * j],
                    &children[2 * j + 1],
                    idx,
                    &children[2 * j],
                    &children[2 * j + 1],
                )
            };
            parents[j] = p0;
            hashes.add(1);
        }
        return;
    }

    for i in 0..pairs {
        let j0 = 2 * i;
        let j1 = j0 + 1;
        b0[36..40].copy_from_slice(&(first_parent + j0 as u32).to_be_bytes());
        b0[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&children[2 * j0]);
        b0[PREFIX_LEN + N..].copy_from_slice(&children[2 * j0 + 1]);
        b1[36..40].copy_from_slice(&(first_parent + j1 as u32).to_be_bytes());
        b1[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&children[2 * j1]);
        b1[PREFIX_LEN + N..].copy_from_slice(&children[2 * j1 + 1]);
        let (p0, p1) = keccak256_2x_single_20(backend, &b0, &b1);
        parents[j0] = p0;
        parents[j1] = p1;
        hashes.add(2);
    }
    if parents.len() % 2 == 1 {
        let j = parents.len() - 1;
        b0[36..40].copy_from_slice(&(first_parent + j as u32).to_be_bytes());
        b0[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&children[2 * j]);
        b0[PREFIX_LEN + N..].copy_from_slice(&children[2 * j + 1]);
        let d = keccak256_on(backend, &b0);
        parents[j].copy_from_slice(&d[..N]);
        hashes.add(1);
    }
}

/// Compute five consecutive WOTS+C public keys (`inst0..inst0+5`) simultaneously
/// using 100% 5-lane super-interleaved ARMv8.2-SHA3 + Scalar kernels (zero 2-lane
/// tail on short chains and 5-lane WOTS_PK multi-block compression).
#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_pointer_width = "64",
))]
#[allow(clippy::too_many_arguments)]
fn wots_pk_5(
    params: EvmParams,
    p: &[u8; P_LEN],
    key_tag: u32,
    seed: &[u8; 32],
    inst0: u32,
    hashes: &mut HashCounter,
) -> [[u8; N]; 5] {
    let mut sk_bases = [[0u64; 10]; 5];
    let mut ch_bases = [[0u64; 6]; 5];
    let pk_len = PREFIX_LEN + params.l * N;
    let mut pks = [[0u8; PREFIX_LEN + MAX_L * N]; 5];
    for leaf in 0..5 {
        let inst = inst0 + leaf as u32;
        let mut sk = [0u8; 32 + PREFIX_LEN];
        sk[..32].copy_from_slice(seed);
        write_prefix(&mut sk[32..], p, 0x12, params.id, key_tag, inst, 0, 0, 0);
        sk_bases[leaf] = absorb_single_block(&sk)[..10].try_into().unwrap();
        let mut ch = [0u8; PREFIX_LEN + N];
        write_prefix(&mut ch, p, 0x04, params.id, key_tag, inst, 0, 0, 0);
        ch_bases[leaf] = prefix_lanes6(&ch);
        write_prefix(&mut pks[leaf], p, 0x05, params.id, key_tag, inst, 0, 0, 0);
    }

    let full_chains = params.l - params.short_chains;
    let full_5 = (full_chains / 5) * 5;
    let mut i = 0usize;
    while i < full_5 {
        let start = params.chain_start(i);
        let steps = (params.w - 1) - start;
        for leaf in 0..5 {
            // SAFETY: caller verified `backend.use_arm_sha3()`.
            #[allow(unsafe_code)]
            let ep = unsafe {
                crate::keccak::arm::wots_sk_and_chain_5x(
                    &sk_bases[leaf],
                    &ch_bases[leaf],
                    i as u32,
                    start,
                    steps,
                )
            };
            for (k, endpoint) in ep.iter().enumerate() {
                let off = PREFIX_LEN + (i + k) * N;
                pks[leaf][off..off + N].copy_from_slice(endpoint);
            }
        }
        hashes.add(25 * (1 + u64::from(steps)));
        i += 5;
    }
    while i < params.l {
        let start = params.chain_start(i);
        let steps = (params.w - 1) - start;
        let idx_le = u64::from(u32::from_le_bytes((i as u32).to_be_bytes())) << 32;
        let sk_i: [[u64; 10]; 5] = std::array::from_fn(|leaf| {
            let mut s = sk_bases[leaf];
            s[8] = (s[8] & 0xffff_ffff) | idx_le;
            s
        });
        let ch_i: [[u64; 6]; 5] = std::array::from_fn(|leaf| {
            let mut c = ch_bases[leaf];
            c[4] = (c[4] & 0xffff_ffff) | idx_le;
            c
        });
        // SAFETY: caller verified `backend.use_arm_sha3()`.
        #[allow(unsafe_code)]
        let ep =
            unsafe { crate::keccak::arm::wots_sk_and_chain_5x_multi(&sk_i, &ch_i, start, steps) };
        let off = PREFIX_LEN + i * N;
        for leaf in 0..5 {
            pks[leaf][off..off + N].copy_from_slice(&ep[leaf]);
        }
        hashes.add(5 * (1 + u64::from(steps)));
        i += 1;
    }

    let mut states = [[0u64; 25]; 5];
    let n_full = pk_len / RATE;
    for b_idx in 0..n_full {
        let off = b_idx * RATE;
        for leaf in 0..5 {
            let blk = &pks[leaf][off..off + RATE];
            for (lane, bytes) in states[leaf].iter_mut().zip(blk.as_chunks::<8>().0) {
                *lane ^= u64::from_le_bytes(*bytes);
            }
        }
        // SAFETY: caller verified `backend.use_arm_sha3()`.
        #[allow(unsafe_code)]
        unsafe {
            crate::keccak::arm::permute_5x_states(&mut states);
        }
    }
    let rest_off = n_full * RATE;
    let rest_len = pk_len - rest_off;
    for leaf in 0..5 {
        let mut last = [0u8; RATE];
        last[..rest_len].copy_from_slice(&pks[leaf][rest_off..pk_len]);
        last[rest_len] = 0x01;
        last[RATE - 1] |= 0x80;
        for (lane, bytes) in states[leaf].iter_mut().zip(last.as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*bytes);
        }
    }
    // SAFETY: caller verified `backend.use_arm_sha3()`.
    #[allow(unsafe_code)]
    unsafe {
        crate::keccak::arm::permute_5x_states(&mut states);
    }
    hashes.add(5 * (1 + n_full as u64));
    std::array::from_fn(|leaf| squeeze20(&states[leaf]))
}

pub fn keygen(
    params: EvmParams,
    seed: [u8; 32],
    p: [u8; P_LEN],
    key_tag: u32,
    workers: Workers,
    backend: KeccakBackend,
    hashes: &mut HashCounter,
) -> EvmKeypair {
    assert!(params.xmss_height >= 1);
    let total_leaves = 1usize << params.xmss_height;
    // Workers write adjacent leaf groups straight into the bottom level.
    let mut leaves = vec![[0u8; N]; total_leaves];
    fill_ranges(&mut leaves, workers, 2, hashes, |start, nodes, local| {
        let mut pos = 0usize;
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_pointer_width = "64",
        ))]
        if backend.use_arm_sha3() {
            while pos + 10 <= nodes.len() {
                let a = wots_pk_5(params, &p, key_tag, &seed, (start + pos) as u32, local);
                nodes[pos..pos + 5].copy_from_slice(&a);
                let b = wots_pk_5(params, &p, key_tag, &seed, (start + pos + 5) as u32, local);
                nodes[pos + 5..pos + 10].copy_from_slice(&b);
                pos += 10;
            }
        }
        while pos + 2 <= nodes.len() {
            let i0 = (start + pos) as u32;
            let (a, b) = wots_pk_pair(params, &p, key_tag, &seed, i0, i0 + 1, backend, local);
            nodes[pos] = a;
            nodes[pos + 1] = b;
            pos += 2;
        }
    });
    let mut levels = Vec::with_capacity(usize::from(params.xmss_height) + 1);
    levels.push(leaves);
    for height in 1..=params.xmss_height {
        let prev = levels.last().unwrap();
        let mut parents = vec![[0u8; N]; prev.len() / 2];
        hash_node_pairs(
            params,
            &p,
            key_tag,
            0x06,
            0,
            height,
            0,
            prev,
            &mut parents,
            backend,
            hashes,
        );
        levels.push(parents);
    }
    let root = levels.last().unwrap()[0];
    EvmKeypair {
        params,
        p,
        key_tag,
        seed,
        root,
        backend,
        levels,
    }
}

#[inline]
fn lsb_bits(digest: &[u8; 32], offset: usize, width: u8) -> u32 {
    let end = digest.len() - offset / 8;
    let bytes = &digest[end.saturating_sub(4)..end];
    let mut word = [0u8; 4];
    word[4 - bytes.len()..].copy_from_slice(bytes);
    (u32::from_be_bytes(word) >> (offset % 8)) & ((1u32 << width) - 1)
}

#[derive(Clone, Copy)]
struct Selection {
    leaf: u32,
    indices: [u32; MAX_K],
}

/// Optimal 35-comparator branchless sorting network for 11 `u32` elements
/// (Knuth TAOCP Vol. 3 / Green's network; verified exhaustively over all 2^11
/// 0-1 inputs by the Zero-One Principle).
#[cfg(any(
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
    ),
    test
))]
#[inline(always)]
fn sort11_network(a: &mut [u32; 11]) {
    macro_rules! cswap {
        ($i:literal, $j:literal) => {{
            let x = a[$i];
            let y = a[$j];
            a[$i] = x.min(y);
            a[$j] = x.max(y);
        }};
    }
    cswap!(0, 9);
    cswap!(1, 6);
    cswap!(2, 4);
    cswap!(3, 7);
    cswap!(5, 8);
    cswap!(0, 1);
    cswap!(3, 5);
    cswap!(4, 10);
    cswap!(6, 9);
    cswap!(7, 8);
    cswap!(1, 3);
    cswap!(2, 5);
    cswap!(4, 7);
    cswap!(8, 10);
    cswap!(0, 4);
    cswap!(1, 2);
    cswap!(3, 7);
    cswap!(5, 9);
    cswap!(6, 8);
    cswap!(0, 1);
    cswap!(2, 6);
    cswap!(4, 5);
    cswap!(7, 8);
    cswap!(9, 10);
    cswap!(2, 4);
    cswap!(3, 6);
    cswap!(5, 7);
    cswap!(8, 9);
    cswap!(1, 2);
    cswap!(3, 4);
    cswap!(5, 6);
    cswap!(7, 8);
    cswap!(2, 3);
    cswap!(4, 5);
    cswap!(6, 7);
}

#[cfg(any(
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
    ),
    test
))]
#[inline]
fn select_and_count_u64(params: EvmParams, out4: [u64; 4]) -> Result<(Selection, usize), Error> {
    let w0 = out4[0].swap_bytes();
    let w1 = out4[1].swap_bytes();
    let w2 = out4[2].swap_bytes();
    let w3 = out4[3].swap_bytes();
    let lo = (u128::from(w2) << 64) | u128::from(w3);
    let hi = (u128::from(w0) << 64) | u128::from(w1);
    let z = usize::from(params.z);
    if (lo as u32) & ((1u32 << z) - 1) != 0 {
        return Err(Error::NonzeroTail);
    }
    if params.z == 2 && params.pors_height == 18 && params.k == 11 {
        let m6 = (1u64 << (((lo >> 14) as u32) & 63))
            | (1u64 << (((lo >> 32) as u32) & 63))
            | (1u64 << (((lo >> 50) as u32) & 63))
            | (1u64 << (((lo >> 68) as u32) & 63))
            | (1u64 << (((lo >> 86) as u32) & 63))
            | (1u64 << (((lo >> 104) as u32) & 63))
            | (1u64 << (((lo >> 122) as u32) & 63))
            | (1u64 << (((hi >> 12) as u32) & 63))
            | (1u64 << (((hi >> 30) as u32) & 63))
            | (1u64 << (((hi >> 48) as u32) & 63))
            | (1u64 << (((hi >> 66) as u32) & 63));
        let n12 = m6.count_ones();
        if params.m_max == 121 && n12 >= 10 {
            return Err(Error::TooManyAuthNodes);
        }
        let m5 = (m6 | (m6 >> 1)) & 0x5555_5555_5555_5555;
        let m4 = (m5 | (m5 >> 2)) & 0x1111_1111_1111_1111;
        let m3 = (m4 | (m4 >> 4)) & 0x0101_0101_0101_0101;
        let m2 = (m3 | (m3 >> 8)) & 0x0001_0001_0001_0001;
        let m1 = (m2 | (m2 >> 16)) & 0x0000_0001_0000_0001;
        if 12 * n12
            + m5.count_ones()
            + m4.count_ones()
            + m3.count_ones()
            + m2.count_ones()
            + m1.count_ones()
            > params.m_max as u32 + 9
        {
            return Err(Error::TooManyAuthNodes);
        }
        let mut arr = [
            ((lo >> 2) as u32) & 0x3ffff,
            ((lo >> 20) as u32) & 0x3ffff,
            ((lo >> 38) as u32) & 0x3ffff,
            ((lo >> 56) as u32) & 0x3ffff,
            ((lo >> 74) as u32) & 0x3ffff,
            ((lo >> 92) as u32) & 0x3ffff,
            ((lo >> 110) as u32) & 0x3ffff,
            (hi as u32) & 0x3ffff,
            ((hi >> 18) as u32) & 0x3ffff,
            ((hi >> 36) as u32) & 0x3ffff,
            ((hi >> 54) as u32) & 0x3ffff,
        ];
        sort11_network(&mut arr);
        let mut count = 18usize + 2;
        for i in 0..10 {
            if arr[i] >= arr[i + 1] {
                return Err(Error::DuplicateIndex);
            }
            count += (32 - (arr[i] ^ arr[i + 1]).leading_zeros()) as usize;
        }
        count -= 22;
        if count > params.m_max {
            return Err(Error::TooManyAuthNodes);
        }
        let mut indices = [0u32; MAX_K];
        indices[..11].copy_from_slice(&arr);
        let leaf = ((hi >> 72) as u32) & ((1u32 << params.xmss_height) - 1);
        return Ok((Selection { leaf, indices }, count));
    }
    let stride = usize::from(params.pors_height);
    let mask = (1u32 << stride) - 1;
    let get_bits = |offset: usize, width: u8| -> u32 {
        let m = (1u32 << width) - 1;
        if offset + usize::from(width) <= 128 {
            ((lo >> offset) as u32) & m
        } else if offset >= 128 {
            ((hi >> (offset - 128)) as u32) & m
        } else {
            let low_bits = 128 - offset;
            (((lo >> offset) as u32) | ((hi as u32) << low_bits)) & m
        }
    };
    let mut indices = [0u32; MAX_K];
    let sorted = &mut indices[..params.k];
    for (i, slot) in sorted.iter_mut().enumerate() {
        let off = z + i * stride;
        *slot = if off + stride <= 128 {
            ((lo >> off) as u32) & mask
        } else if off >= 128 {
            ((hi >> (off - 128)) as u32) & mask
        } else {
            let low_bits = 128 - off;
            (((lo >> off) as u32) | ((hi as u32) << low_bits)) & mask
        };
    }
    for i in 1..sorted.len() {
        let v = sorted[i];
        let mut j = i;
        while j > 0 && sorted[j - 1] > v {
            sorted[j] = sorted[j - 1];
            j -= 1;
        }
        sorted[j] = v;
    }
    let m = crate::pors::count_sorted(params.pors_height, sorted, params.m_max)?;
    let leaf = get_bits(z + params.k * stride, params.xmss_height);
    Ok((Selection { leaf, indices }, m))
}

#[inline]
fn select_and_count(params: EvmParams, digest: &[u8; 32]) -> Result<(Selection, usize), Error> {
    if lsb_bits(digest, 0, params.z) != 0 {
        return Err(Error::NonzeroTail);
    }
    let mut indices = [0u32; MAX_K];
    let start = usize::from(params.z);
    let stride = usize::from(params.pors_height);
    let sorted = &mut indices[..params.k];
    for (i, slot) in sorted.iter_mut().enumerate() {
        *slot = lsb_bits(digest, start + i * stride, params.pors_height);
    }
    sorted.sort_unstable();
    let m = crate::pors::count_sorted(params.pors_height, sorted, params.m_max)?;
    let leaf = lsb_bits(digest, start + params.k * stride, params.xmss_height);
    Ok((Selection { leaf, indices }, m))
}

#[inline]
fn swar_wots_sum_27(digest: &[u8; 32]) -> u16 {
    const DIGIT: u128 = 0x03f0_3f03_f03f_03f0_3f03_f03f;
    const LANES: u128 = 0x0010_0100_1001_0010_0100_1001;
    let sum16 = |x: u128| -> u32 {
        let pairs = (x & DIGIT) + ((x >> 6) & DIGIT);
        ((pairs.wrapping_mul(LANES) >> 84) & 0xfff) as u32
    };
    let w0 = u64::from_be_bytes(digest[0..8].try_into().unwrap());
    let w1 = u64::from_be_bytes(digest[8..16].try_into().unwrap());
    let w2 = u64::from_be_bytes(digest[16..24].try_into().unwrap());
    let g0 = (u128::from(w0) << 32) | u128::from(w1 >> 32);
    let g1 = (u128::from(w1 & 0xffff_ffff) << 34) | u128::from(w2 >> 30);
    (sum16(g0) + sum16(g1)) as u16
}

#[inline]
fn digest_words(digest: &[u8; 32]) -> [u64; 3] {
    std::array::from_fn(|i| u64::from_be_bytes(digest[8 * i..8 * i + 8].try_into().unwrap()))
}

#[inline]
pub(crate) fn within_top_digit_cap(cap: usize, words: [u64; 3]) -> bool {
    cap >= 27 || crate::wots::top_digit_count_27(words) <= cap
}

pub(crate) fn check_ctr_w_range(first: u32, count: u32) {
    assert!(
        first
            .checked_add(count)
            .is_some_and(|end| end <= CTR_W_MAX + 1)
    );
    assert!(count.is_multiple_of(2));
}

type CtrWHit = Option<(u32, [u64; 3])>;

fn ctr_w_scan_2x(
    backend: KeccakBackend,
    wd_base: &[u64; 25],
    first: u32,
    count: u32,
    params: EvmParams,
) -> (CtrWHit, u64) {
    assert_eq!(params.l, 27);
    let lane2_mask = params.digest_lane2_or_mask();
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
    ))]
    if backend.use_arm_sha3() {
        // SAFETY: the backend detected SHA3 and NEON at run time.
        #[allow(unsafe_code)]
        return unsafe {
            crate::keccak::arm::ctr_w_scan_2x(
                wd_base[..9].try_into().unwrap(),
                first,
                count,
                params.s,
                params.top_digit_cap,
                lane2_mask,
            )
        };
    }

    check_ctr_w_range(first, count);
    let wd_lane7_keep = wd_base[7] & 0x0000_ffff_ffff_ffff;
    let wd_lane8_keep = wd_base[8] & 0xffff_ffff_ffff_ff00; // byte 65 = 0x01
    let mut off = 0;
    while off < count {
        let c0 = first + off;
        let c1 = c0 + 1;
        let cb0 = c0.to_be_bytes();
        let cb1 = c1.to_be_bytes();
        let mut s0 = *wd_base;
        let mut s1 = *wd_base;
        s0[7] = wd_lane7_keep | (u64::from(cb0[1]) << 48) | (u64::from(cb0[2]) << 56);
        s0[8] = wd_lane8_keep | u64::from(cb0[3]);
        s1[7] = wd_lane7_keep | (u64::from(cb1[1]) << 48) | (u64::from(cb1[2]) << 56);
        s1[8] = wd_lane8_keep | u64::from(cb1[3]);
        permute_2x(backend, &mut s0, &mut s1);
        off += 2;
        s0[2] |= lane2_mask;
        let d0 = squeeze32(&s0);
        if swar_wots_sum_27(&d0) == params.s
            && within_top_digit_cap(params.top_digit_cap, digest_words(&d0))
        {
            return (Some((c0, [s0[0], s0[1], s0[2]])), u64::from(off));
        }
        s1[2] |= lane2_mask;
        let d1 = squeeze32(&s1);
        if swar_wots_sum_27(&d1) == params.s
            && within_top_digit_cap(params.top_digit_cap, digest_words(&d1))
        {
            return (Some((c1, [s1[0], s1[1], s1[2]])), u64::from(off));
        }
    }
    (None, u64::from(count))
}

#[inline]
fn extract_digits(params: EvmParams, dw: &[u8; 32]) -> [u8; MAX_L] {
    let mut out = [0u8; MAX_L];
    let short_from = params.l - params.short_chains;
    for (i, digit) in out[..params.l].iter_mut().enumerate() {
        let bit = 6 * i;
        let byte = bit / 8;
        let word = u16::from_be_bytes([dw[byte], dw[byte + 1]]);
        let mut d = ((word >> (10 - bit % 8)) & 63) as u8;
        if i >= short_from {
            d |= params.w / 2;
        }
        *digit = d;
    }
    out
}

struct PorsSecretBatches {
    base: [u64; 25],
    backend: KeccakBackend,
    // Batches shared across chunk boundaries or needed as signature openings.
    cached: Vec<(u32, PorsBatch)>,
}

impl PorsSecretBatches {
    fn new(
        key: &EvmKeypair,
        instance: u32,
        openings: &[u32],
        split: u8,
        chunk_height: u8,
        hashes: &mut HashCounter,
    ) -> Self {
        let mut input = [0; 32 + PREFIX_LEN];
        input[..32].copy_from_slice(&key.seed);
        write_prefix(
            &mut input[32..],
            &key.p,
            SK_PORS_BATCH,
            key.params.id,
            key.key_tag,
            instance,
            0,
            0,
            0,
        );
        let mut batches = Self {
            base: absorb_single_block_with_suffix(&input, 0x1f),
            backend: key.backend,
            cached: Vec::new(),
        };
        let mut indices: Vec<_> = (1..(1u32 << split))
            .map(|chunk| chunk << chunk_height)
            .filter(|leaf| !leaf.is_multiple_of(PORS_SECRETS_PER_BATCH))
            .chain(openings.iter().copied())
            .map(|leaf| leaf / PORS_SECRETS_PER_BATCH)
            .collect();
        indices.sort_unstable();
        indices.dedup();
        for &[a, b] in indices.as_chunks::<2>().0 {
            let (first, second) = batches.pair(a, b);
            batches.cached.extend([(a, first), (b, second)]);
        }
        if let &[a] = indices.as_chunks::<2>().1 {
            batches.cached.push((a, batches.single(a)));
        }
        hashes.add(indices.len() as u64);
        batches
    }

    fn state(&self, batch: u32) -> [u64; 25] {
        let mut state = self.base;
        // ADRS.node_idx is at input bytes 68..72.
        state[8] |= u64::from(u32::from_le_bytes(batch.to_be_bytes())) << 32;
        state
    }

    fn squeeze(state: &[u64; 25]) -> PorsBatch {
        let mut batch = [[0; N]; PORS_SECRETS_PER_BATCH as usize];
        for (out, lane) in batch
            .as_flattened_mut()
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(state)
        {
            *out = lane.to_le_bytes();
        }
        batch
    }

    fn pair(&self, a: u32, b: u32) -> (PorsBatch, PorsBatch) {
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_pointer_width = "64",
        ))]
        if self.backend.use_arm_sha3() {
            // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
            #[allow(unsafe_code)]
            return unsafe {
                crate::keccak::arm::pors_secret_batch_2x(self.base[..10].try_into().unwrap(), a, b)
            };
        }
        let mut first = self.state(a);
        let mut second = self.state(b);
        permute_2x(self.backend, &mut first, &mut second);
        (Self::squeeze(&first), Self::squeeze(&second))
    }

    fn single(&self, batch: u32) -> PorsBatch {
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_pointer_width = "64",
        ))]
        if self.backend.use_arm_sha3() {
            // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
            #[allow(unsafe_code)]
            return unsafe {
                crate::keccak::arm::pors_secret_batch_2x(
                    self.base[..10].try_into().unwrap(),
                    batch,
                    batch,
                )
                .0
            };
        }
        let mut state = self.state(batch);
        permute_1x(self.backend, &mut state);
        Self::squeeze(&state)
    }

    fn opening(&self, leaf: u32) -> &[u8; N] {
        let batch = leaf / PORS_SECRETS_PER_BATCH;
        let pos = self
            .cached
            .binary_search_by_key(&batch, |&(index, _)| index)
            .unwrap();
        &self.cached[pos].1[(leaf % PORS_SECRETS_PER_BATCH) as usize]
    }

    fn stream(
        &self,
        first_leaf: u32,
        end_leaf: u32,
        hashes: &mut HashCounter,
    ) -> impl Iterator<Item = [u8; N]> + use<'_> {
        let mut batch = first_leaf / PORS_SECRETS_PER_BATCH;
        let end_batch = end_leaf.div_ceil(PORS_SECRETS_PER_BATCH);
        let cache_start = self.cached.partition_point(|&(index, _)| index < batch);
        let cache_end = self.cached.partition_point(|&(index, _)| index < end_batch);
        let mut cached = self.cached[cache_start..cache_end].iter().peekable();
        hashes.add(u64::from(end_batch - batch) - (cache_end - cache_start) as u64);
        let mut pending = [[[0u8; N]; PORS_SECRETS_PER_BATCH as usize]; 4];
        let mut pending_head = 0usize;
        let mut pending_tail = 0usize;
        // Keep the remaining slices and extra lanes live across microblocks.
        std::iter::from_fn(move || {
            if batch == end_batch {
                return None;
            }
            let index = batch;
            batch += 1;
            if pending_head < pending_tail {
                let out = pending[pending_head];
                pending_head += 1;
                return Some(out);
            }
            if cached.peek().is_some_and(|&&(c, _)| c == index) {
                return cached.next().map(|&(_, output)| output);
            }
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
            ))]
            if self.backend.use_arm_sha3()
                && index + 5 <= end_batch
                && !cached.peek().is_some_and(|&&(c, _)| c < index + 5)
            {
                // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
                #[allow(unsafe_code)]
                let five = unsafe {
                    crate::keccak::arm::pors_secret_batch_5x(
                        self.base[..10].try_into().unwrap(),
                        [index, index + 1, index + 2, index + 3, index + 4],
                    )
                };
                pending.copy_from_slice(&five[1..5]);
                pending_head = 0;
                pending_tail = 4;
                return Some(five[0]);
            }
            if batch < end_batch && !cached.peek().is_some_and(|&&(c, _)| c == batch) {
                let (first, second) = self.pair(index, batch);
                pending[0] = second;
                pending_head = 0;
                pending_tail = 1;
                Some(first)
            } else {
                Some(self.single(index))
            }
        })
        .flatten()
        .skip((first_leaf % PORS_SECRETS_PER_BATCH) as usize)
    }
}

fn pors_stream_chunk(
    key: &EvmKeypair,
    instance: u32,
    chunk: u32,
    height: u8,
    needed: &[Vec<(u32, usize)>],
    batches: Option<&PorsSecretBatches>,
    hashes: &mut HashCounter,
) -> ([u8; N], Vec<(usize, [u8; N])>) {
    let params = key.params;
    let first_leaf = chunk << height;
    let mut captured = Vec::new();
    let capture = |lvl: u8, idx: u32, node: &[u8; N], out: &mut Vec<(usize, [u8; N])>| {
        if let Some(targets) = needed.get(usize::from(lvl))
            && let Ok(pos) = targets.binary_search_by_key(&idx, |&(t_idx, _)| t_idx)
        {
            out.push((targets[pos].1, *node));
        }
    };

    let micro_h = height.min(MICRO_H);
    let micro_leaves = 1usize << micro_h;
    let num_micros = 1u32 << (height - micro_h);
    let mut stack = [[0u8; N]; 24];
    let mut leaf_buf = [[0u8; N]; 1 << MICRO_H];
    let mut parent_buf = [[0u8; N]; 1 << (MICRO_H - 1)];

    let mut sk0 = [0u8; 32 + PREFIX_LEN];
    let mut sk1 = [0u8; 32 + PREFIX_LEN];
    sk0[..32].copy_from_slice(&key.seed);
    sk1[..32].copy_from_slice(&key.seed);
    write_prefix(
        &mut sk0[32..],
        &key.p,
        0x11,
        params.id,
        key.key_tag,
        instance,
        0,
        0,
        0,
    );
    write_prefix(
        &mut sk1[32..],
        &key.p,
        0x11,
        params.id,
        key.key_tag,
        instance,
        0,
        0,
        0,
    );

    let mut lf0 = [0u8; PREFIX_LEN + N];
    let mut lf1 = [0u8; PREFIX_LEN + N];
    write_prefix(
        &mut lf0,
        &key.p,
        0x01,
        params.id,
        key.key_tag,
        instance,
        0,
        0,
        0,
    );
    write_prefix(
        &mut lf1,
        &key.p,
        0x01,
        params.id,
        key.key_tag,
        instance,
        0,
        0,
        0,
    );

    let mut nd = [0u8; PREFIX_LEN + 2 * N];
    write_prefix(
        &mut nd,
        &key.p,
        0x02,
        params.id,
        key.key_tag,
        instance,
        0,
        0,
        0,
    );

    let mut secrets =
        batches.map(|batches| batches.stream(first_leaf, first_leaf + (1 << height), hashes));
    if micro_leaves == 1 {
        sk0[32 + 36..32 + 40].copy_from_slice(&first_leaf.to_be_bytes());
        let secret = match &mut secrets {
            Some(secrets) => secrets.next().unwrap(),
            None => {
                hashes.add(1);
                keccak256_on(key.backend, &sk0)[..N].try_into().unwrap()
            }
        };
        lf0[36..40].copy_from_slice(&first_leaf.to_be_bytes());
        lf0[PREFIX_LEN..].copy_from_slice(&secret);
        let node: [u8; N] = keccak256_on(key.backend, &lf0)[..N].try_into().unwrap();
        hashes.add(1);
        capture(0, first_leaf, &node, &mut captured);
        return (node, captured);
    }

    let sk_base_full = absorb_single_block(&sk0);
    let sk_base: [u64; 10] = sk_base_full[..10].try_into().unwrap();
    let lf_base: [u64; 5] =
        std::array::from_fn(|k| u64::from_le_bytes(lf0[8 * k..8 * k + 8].try_into().unwrap()));
    let nd_base: [u64; 5] =
        std::array::from_fn(|k| u64::from_le_bytes(nd[8 * k..8 * k + 8].try_into().unwrap()));

    for m_idx in 0..num_micros {
        let base_leaf = first_leaf + (m_idx << micro_h);
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_pointer_width = "64",
        ))]
        let arm_leaves = key.backend.use_arm_sha3();
        #[cfg(not(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_pointer_width = "64",
        )))]
        let arm_leaves = false;
        if let Some(secrets) = &mut secrets {
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
            ))]
            if arm_leaves {
                let mut sec_buf = [[0u8; N]; 1 << MICRO_H];
                for dst in &mut sec_buf[..micro_leaves] {
                    *dst = secrets.next().unwrap();
                }
                // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
                #[allow(unsafe_code)]
                unsafe {
                    crate::keccak::arm::pors_leaf_slice_2x(
                        &lf_base,
                        base_leaf,
                        &sec_buf[..micro_leaves],
                        &mut leaf_buf[..micro_leaves],
                    );
                }
                hashes.add(micro_leaves as u64);
            } else {
                for (pair, out) in leaf_buf[..micro_leaves]
                    .as_chunks_mut::<2>()
                    .0
                    .iter_mut()
                    .enumerate()
                {
                    let i0 = base_leaf + (2 * pair) as u32;
                    let i1 = i0 + 1;
                    let s0 = secrets.next().unwrap();
                    let s1 = secrets.next().unwrap();
                    lf0[36..40].copy_from_slice(&i0.to_be_bytes());
                    lf1[36..40].copy_from_slice(&i1.to_be_bytes());
                    lf0[PREFIX_LEN..].copy_from_slice(&s0);
                    lf1[PREFIX_LEN..].copy_from_slice(&s1);
                    let (l0, l1) = keccak256_2x_single_20(key.backend, &lf0, &lf1);
                    *out = [l0, l1];
                }
                hashes.add(micro_leaves as u64);
            }
            #[cfg(not(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
            )))]
            {
                for (pair, out) in leaf_buf[..micro_leaves]
                    .as_chunks_mut::<2>()
                    .0
                    .iter_mut()
                    .enumerate()
                {
                    let i0 = base_leaf + (2 * pair) as u32;
                    let i1 = i0 + 1;
                    let s0 = secrets.next().unwrap();
                    let s1 = secrets.next().unwrap();
                    lf0[36..40].copy_from_slice(&i0.to_be_bytes());
                    lf1[36..40].copy_from_slice(&i1.to_be_bytes());
                    lf0[PREFIX_LEN..].copy_from_slice(&s0);
                    lf1[PREFIX_LEN..].copy_from_slice(&s1);
                    let (l0, l1) = keccak256_2x_single_20(key.backend, &lf0, &lf1);
                    *out = [l0, l1];
                }
                hashes.add(micro_leaves as u64);
            }
        } else if arm_leaves {
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
            ))]
            {
                // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
                #[allow(unsafe_code)]
                unsafe {
                    crate::keccak::arm::pors_leaf_batch_2x(
                        &sk_base,
                        &lf_base,
                        base_leaf,
                        &mut leaf_buf[..micro_leaves],
                    );
                }
            }
            hashes.add(2 * micro_leaves as u64);
        } else {
            for pair in 0..(micro_leaves / 2) {
                let i0 = base_leaf + (2 * pair) as u32;
                let i1 = i0 + 1;
                sk0[32 + 36..32 + 40].copy_from_slice(&i0.to_be_bytes());
                sk1[32 + 36..32 + 40].copy_from_slice(&i1.to_be_bytes());
                let (s0, s1) = keccak256_2x_single_20(key.backend, &sk0, &sk1);
                lf0[36..40].copy_from_slice(&i0.to_be_bytes());
                lf1[36..40].copy_from_slice(&i1.to_be_bytes());
                lf0[PREFIX_LEN..].copy_from_slice(&s0);
                lf1[PREFIX_LEN..].copy_from_slice(&s1);
                let (l0, l1) = keccak256_2x_single_20(key.backend, &lf0, &lf1);
                leaf_buf[2 * pair] = l0;
                leaf_buf[2 * pair + 1] = l1;
                hashes.add(4);
            }
        }
        for (i, node) in leaf_buf[..micro_leaves].iter().enumerate() {
            capture(0, base_leaf + i as u32, node, &mut captured);
        }

        let mut width = micro_leaves;
        for lvl in 1..=micro_h {
            let half = width / 2;
            let first_parent = base_leaf >> lvl;
            hash_node_pairs(
                params,
                &key.p,
                key.key_tag,
                0x02,
                instance,
                lvl,
                first_parent,
                &leaf_buf[..width],
                &mut parent_buf[..half],
                key.backend,
                hashes,
            );
            for (i, node) in parent_buf[..half].iter().enumerate() {
                capture(lvl, first_parent + i as u32, node, &mut captured);
            }
            leaf_buf[..half].copy_from_slice(&parent_buf[..half]);
            width = half;
        }

        let mut node = leaf_buf[0];
        let merges = m_idx.trailing_ones() as usize;
        for (step, left) in stack[..merges].iter().enumerate() {
            let lvl = micro_h + step as u8 + 1;
            let parent_idx = (first_leaf + (m_idx << micro_h)) >> lvl;
            if arm_leaves {
                #[cfg(all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_pointer_width = "64",
                ))]
                {
                    // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
                    #[allow(unsafe_code)]
                    let (p0, _) = unsafe {
                        crate::keccak::arm::merkle_node_pair_2x(
                            &nd_base, lvl, parent_idx, left, &node, parent_idx, left, &node,
                        )
                    };
                    node = p0;
                }
            } else {
                nd[36..40].copy_from_slice(&parent_idx.to_be_bytes());
                nd[40] = lvl;
                nd[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(left);
                nd[PREFIX_LEN + N..].copy_from_slice(&node);
                let d = keccak256_on(key.backend, &nd);
                node.copy_from_slice(&d[..N]);
            }
            hashes.add(1);
            capture(lvl, parent_idx, &node, &mut captured);
        }
        if merges == usize::from(height - micro_h) {
            return (node, captured);
        }
        stack[merges] = node;
    }
    let _ = (&sk_base, &lf_base, &nd_base);
    unreachable!()
}

fn action_fields_call(call: &Call<'_>) -> Vec<u8> {
    let mut fields = Vec::with_capacity(76 + call.data.len());
    fields.extend_from_slice(&call.chain_id.to_be_bytes());
    fields.extend_from_slice(&call.account);
    fields.extend_from_slice(&call.nonce.to_be_bytes());
    fields.extend_from_slice(&call.valid_until.to_be_bytes());
    fields.extend_from_slice(&call.to);
    fields.extend_from_slice(&call.value.to_be_bytes());
    fields.extend_from_slice(call.data);
    fields
}

fn action_fields_rekey(rekey: &Rekey) -> Vec<u8> {
    let mut fields = Vec::with_capacity(128);
    fields.extend_from_slice(&0u64.to_be_bytes());
    fields.extend_from_slice(&rekey.account);
    fields.extend_from_slice(&rekey.new_epoch.to_be_bytes());
    for slot in &rekey.config {
        fields.extend_from_slice(&slot.root);
        fields.extend_from_slice(&slot.key_tag.to_be_bytes());
    }
    fields
}

fn sign_fields(
    key: &EvmKeypair,
    domain: u8,
    fields: &[u8],
    workers: Workers,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    let params = key.params;
    assert_eq!(params.l, 27);

    // 1. R = PRF_R(seed || P || ADRS{0x10} || domain || root || fields)[0..16]
    let mut r_in = Vec::with_capacity(32 + PREFIX_LEN + 1 + N + fields.len());
    r_in.extend_from_slice(&key.seed);
    let mut pref = [0u8; PREFIX_LEN];
    write_prefix(&mut pref, &key.p, 0x10, params.id, key.key_tag, 0, 0, 0, 0);
    r_in.extend_from_slice(&pref);
    r_in.push(domain);
    r_in.extend_from_slice(&key.root);
    r_in.extend_from_slice(fields);
    let r_full = keccak256_on(key.backend, &r_in);
    hashes.add(1 + (r_in.len() / RATE) as u64);
    let mut r = [0u8; R_LEN];
    r.copy_from_slice(&r_full[..R_LEN]);

    // 2. mu = keccak(P || ADRS{domain} || root || R || fields)
    let mut mu_in = Vec::with_capacity(PREFIX_LEN + N + R_LEN + fields.len());
    write_prefix(
        &mut pref,
        &key.p,
        domain,
        params.id,
        key.key_tag,
        0,
        0,
        0,
        0,
    );
    mu_in.extend_from_slice(&pref);
    mu_in.extend_from_slice(&key.root);
    mu_in.extend_from_slice(&r);
    mu_in.extend_from_slice(fields);
    let mu = keccak256_on(key.backend, &mu_in);
    hashes.add(1 + (mu_in.len() / RATE) as u64);

    // 3. Two-lane ctrF grind with precomputed Round-0 invariants & a[3]-first Round 23
    let mut hm_in = [0u8; PREFIX_LEN + 32 + 4];
    hm_in[..20].copy_from_slice(&key.p);
    hm_in[PREFIX_LEN..PREFIX_LEN + 32].copy_from_slice(&mu);
    let hm_base = absorb_single_block(&hm_in);
    let hm_base10: [u64; 10] = hm_base[..10].try_into().unwrap();
    let hm_lane9_keep = hm_base[9] & 0xffff_0000_0000_ffff;
    let z_mask_u16 = (1u32 << params.z) - 1;
    let (ctr_f, selection) = find_chunked(
        u32::MAX,
        1024,
        false,
        workers,
        hashes,
        |first, count, local| {
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
            ))]
            if key.backend.use_arm_sha3() {
                let mut hit: Option<(u32, Selection)> = None;
                let v2_n12_filter = params.z == 2
                    && params.pors_height == 18
                    && params.k == 11
                    && params.m_max == 121;
                // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
                #[allow(unsafe_code)]
                let (_, perms) = unsafe {
                    crate::keccak::arm::ctr_f_scan_2x(
                        &hm_base10,
                        first,
                        count,
                        z_mask_u16,
                        v2_n12_filter,
                        &mut |ctr, out4| {
                            if let Ok((sel, _)) = select_and_count_u64(params, out4) {
                                hit = Some((ctr, sel));
                                true
                            } else {
                                false
                            }
                        },
                    )
                };
                local.add(perms);
                return hit;
            }
            let _ = &hm_base10;
            let mut off = 0u32;
            while off < count {
                let c0 = first.wrapping_add(off);
                let c1 = c0.wrapping_add(1);
                let mut s0 = hm_base;
                let mut s1 = hm_base;
                let b0 = u32::from_le_bytes(c0.to_be_bytes()) as u64;
                let b1 = u32::from_le_bytes(c1.to_be_bytes()) as u64;
                s0[9] = hm_lane9_keep | (b0 << 16);
                s1[9] = hm_lane9_keep | (b1 << 16);
                permute_2x(key.backend, &mut s0, &mut s1);
                local.add(2);
                let tail0 = u16::from_be_bytes([(s0[3] >> 48) as u8, (s0[3] >> 56) as u8]) as u32;
                if (tail0 & z_mask_u16) == 0 {
                    let d0 = squeeze32(&s0);
                    if let Ok((sel, _)) = select_and_count(params, &d0) {
                        return Some((c0, sel));
                    }
                }
                let tail1 = u16::from_be_bytes([(s1[3] >> 48) as u8, (s1[3] >> 56) as u8]) as u32;
                if (tail1 & z_mask_u16) == 0 {
                    let d1 = squeeze32(&s1);
                    if let Ok((sel, _)) = select_and_count(params, &d1) {
                        return Some((c1, sel));
                    }
                }
                off += 2;
            }
            None
        },
    )
    .ok_or(Error::PorsGrindExhausted)?;

    // 4. Plan Octopus coordinates (zero hashing)
    let height = params.pors_height;
    let mut needed: Vec<Vec<(u32, usize)>> = vec![Vec::new(); usize::from(height)];
    let mut total_m = 0usize;
    let mut q = selection.indices;
    let mut count = params.k;
    for lvl in 0..height {
        let (mut i, mut out) = (0, 0);
        while i < count {
            let ix = q[i];
            let paired = ix & 1 == 0 && i + 1 < count && q[i + 1] == (ix | 1);
            if !paired {
                needed[usize::from(lvl)].push((ix ^ 1, total_m));
                total_m += 1;
            }
            q[out] = ix >> 1;
            out += 1;
            i += if paired { 2 } else { 1 };
        }
        count = out;
    }
    for targets in &mut needed {
        targets.sort_unstable_by_key(|&(idx, _)| idx);
    }

    // 5. Two-lane Streaming Octopus PORS tree
    // The two-lane leaf loop needs at least one pair in every chunk.
    let split = split_bits(workers, height.saturating_sub(1));
    let chunk_height = height - split;
    let batches = (params.id == EVM_S1_20_160_V2.id).then(|| {
        PorsSecretBatches::new(
            key,
            selection.leaf,
            &selection.indices[..params.k],
            split,
            chunk_height,
            hashes,
        )
    });
    let chunks = map_indices(1 << split, workers, hashes, |chunk, local| {
        pors_stream_chunk(
            key,
            selection.leaf,
            chunk as u32,
            chunk_height,
            &needed,
            batches.as_ref(),
            local,
        )
    });
    let mut auth_nodes = vec![[0u8; N]; total_m];
    let mut cur = Vec::with_capacity(chunks.len());
    for (root, captured) in chunks {
        cur.push(root);
        for (slot, node) in captured {
            auth_nodes[slot] = node;
        }
    }
    for level in 1..=split {
        let abs_level = chunk_height + level;
        let mut parents = vec![[0u8; N]; cur.len() / 2];
        hash_node_pairs(
            params,
            &key.p,
            key.key_tag,
            0x02,
            selection.leaf,
            abs_level,
            0,
            &cur,
            &mut parents,
            key.backend,
            hashes,
        );
        if let Some(targets) = needed.get(usize::from(abs_level)) {
            for &(idx, slot) in targets {
                auth_nodes[slot] = parents[idx as usize];
            }
        }
        cur = parents;
    }
    let pors_root = cur[0];

    // 6. Two-lane ctrW grind with precomputed Round-0 invariants & zero-division SWAR sum
    let mut wd_in = [0u8; PREFIX_LEN + N + 3];
    write_prefix(
        &mut wd_in,
        &key.p,
        0x03,
        params.id,
        key.key_tag,
        selection.leaf,
        0,
        0,
        0,
    );
    wd_in[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&pors_root);
    let wd_base = absorb_single_block(&wd_in);
    let (ctr_w, digits) = find_chunked(
        CTR_W_MAX,
        1024,
        false,
        workers,
        hashes,
        |first, count, local| {
            let (hit, perms) = ctr_w_scan_2x(key.backend, &wd_base, first, count, params);
            local.add(perms);
            hit.map(|(ctr, out3)| {
                let mut digest = [0u8; 32];
                for (bytes, word) in digest[..24].as_chunks_mut::<8>().0.iter_mut().zip(out3) {
                    bytes.copy_from_slice(&word.to_le_bytes());
                }
                (ctr, extract_digits(params, &digest))
            })
        },
    )
    .ok_or(Error::WotsGrindExhausted)?;

    // 7. Assemble signature: R || ctrF || ctrW || PORS secrets || Octopus || WOTS || XMSS path
    let mut sig = Vec::with_capacity(
        SIGNATURE_HEADER_LEN
            + N * (params.k + total_m + params.l + usize::from(params.xmss_height)),
    );
    sig.extend_from_slice(&r);
    sig.extend_from_slice(&ctr_f.to_be_bytes());
    sig.extend_from_slice(&ctr_w.to_be_bytes()[1..]);

    let mut sk = [0u8; 32 + PREFIX_LEN];
    sk[..32].copy_from_slice(&key.seed);
    write_prefix(
        &mut sk[32..],
        &key.p,
        0x11,
        params.id,
        key.key_tag,
        selection.leaf,
        0,
        0,
        0,
    );
    let mut sk1 = sk;
    let mut idx_i = 0;
    if let Some(batches) = &batches {
        for &leaf in &selection.indices[..params.k] {
            sig.extend_from_slice(batches.opening(leaf));
        }
        idx_i = params.k;
    }
    while idx_i + 1 < params.k {
        sk[32 + 36..32 + 40].copy_from_slice(&selection.indices[idx_i].to_be_bytes());
        sk1[32 + 36..32 + 40].copy_from_slice(&selection.indices[idx_i + 1].to_be_bytes());
        let (d0, d1) = keccak256_2x_single_20(key.backend, &sk, &sk1);
        hashes.add(2);
        sig.extend_from_slice(&d0);
        sig.extend_from_slice(&d1);
        idx_i += 2;
    }
    if idx_i < params.k {
        sk[32 + 36..32 + 40].copy_from_slice(&selection.indices[idx_i].to_be_bytes());
        let d = keccak256_on(key.backend, &sk);
        hashes.add(1);
        sig.extend_from_slice(&d[..N]);
    }
    for node in &auth_nodes {
        sig.extend_from_slice(node);
    }

    // WOTS+C signing chains (2-lane secret derivation + dynamic LPT 2-lane NEON chains)
    let mut ch = [0u8; PREFIX_LEN + N];
    write_prefix(
        &mut sk[32..],
        &key.p,
        0x12,
        params.id,
        key.key_tag,
        selection.leaf,
        0,
        0,
        0,
    );
    sk1 = sk;
    write_prefix(
        &mut ch,
        &key.p,
        0x04,
        params.id,
        key.key_tag,
        selection.leaf,
        0,
        0,
        0,
    );
    let mut wots_vals = [[0u64; 3]; MAX_L];
    let mut ci = 0;
    while ci + 1 < params.l {
        sk[32 + 36..32 + 40].copy_from_slice(&(ci as u32).to_be_bytes());
        sk1[32 + 36..32 + 40].copy_from_slice(&((ci + 1) as u32).to_be_bytes());
        let (v0, v1) = keccak256_2x_single_20(key.backend, &sk, &sk1);
        hashes.add(2);
        wots_vals[ci] = bytes20_to_u64_3(&v0);
        wots_vals[ci + 1] = bytes20_to_u64_3(&v1);
        ci += 2;
    }
    if ci < params.l {
        sk[32 + 36..32 + 40].copy_from_slice(&(ci as u32).to_be_bytes());
        let d = keccak256_on(key.backend, &sk);
        hashes.add(1);
        let mut v = [0u8; N];
        v.copy_from_slice(&d[..N]);
        wots_vals[ci] = bytes20_to_u64_3(&v);
    }
    let mut starts = [0u8; MAX_L];
    let mut rems = [0u8; MAX_L];
    for i in 0..params.l {
        starts[i] = params.chain_start(i);
        rems[i] = digits[i] - starts[i];
    }
    walk_wots_chains_lpt(
        key.backend,
        &ch,
        params.l,
        &starts[..params.l],
        &rems[..params.l],
        &mut wots_vals,
        hashes,
    );
    for val in &wots_vals[..params.l] {
        sig.extend_from_slice(&u64_3_to_bytes20(*val));
    }

    // XMSS path
    for lvl in 0..params.xmss_height {
        let sib = (selection.leaf >> lvl) ^ 1;
        sig.extend_from_slice(&key.levels[usize::from(lvl)][sib as usize]);
    }
    Ok(sig)
}

pub fn sign_call(
    key: &EvmKeypair,
    call: &Call<'_>,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    crate::wire::call_data_len(call)?;
    sign_fields(key, 0x0c, &action_fields_call(call), workers, hashes)
}

pub fn sign_rekey(
    key: &EvmKeypair,
    rekey: &Rekey,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    crate::wire::check_config(&rekey.config)?;
    sign_fields(key, 0x0d, &action_fields_rekey(rekey), workers, hashes)
}

#[allow(clippy::too_many_arguments)]
pub fn verify_fields(
    params: EvmParams,
    p: &[u8; P_LEN],
    key_tag: u32,
    root: &[u8; N],
    domain: u8,
    fields: &[u8],
    sig: &[u8],
    hashes: &mut HashCounter,
) -> Result<(), Error> {
    verify_fields_on(
        params,
        p,
        key_tag,
        root,
        domain,
        fields,
        sig,
        KeccakBackend::Auto,
        hashes,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn verify_fields_on(
    params: EvmParams,
    p: &[u8; P_LEN],
    key_tag: u32,
    root: &[u8; N],
    domain: u8,
    fields: &[u8],
    sig: &[u8],
    backend: KeccakBackend,
    hashes: &mut HashCounter,
) -> Result<(), Error> {
    if sig.len() < SIGNATURE_HEADER_LEN {
        return Err(Error::WrongLength);
    }
    let r = &sig[..16];
    let ctr_f = &sig[16..20];
    let ctr_w = &sig[20..23];

    let mut pref = [0u8; PREFIX_LEN];
    write_prefix(&mut pref, p, domain, params.id, key_tag, 0, 0, 0, 0);
    let mu_len = PREFIX_LEN + N + R_LEN + fields.len();
    let mu = if mu_len <= 256 {
        let mut stack_buf = [0u8; 256];
        stack_buf[..PREFIX_LEN].copy_from_slice(&pref);
        stack_buf[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(root);
        stack_buf[PREFIX_LEN + N..PREFIX_LEN + N + R_LEN].copy_from_slice(r);
        stack_buf[PREFIX_LEN + N + R_LEN..mu_len].copy_from_slice(fields);
        keccak256_on(backend, &stack_buf[..mu_len])
    } else {
        let mut mu_in = Vec::with_capacity(mu_len);
        mu_in.extend_from_slice(&pref);
        mu_in.extend_from_slice(root);
        mu_in.extend_from_slice(r);
        mu_in.extend_from_slice(fields);
        keccak256_on(backend, &mu_in)
    };
    hashes.add(1 + (mu_len / RATE) as u64);

    let mut hm = [0u8; PREFIX_LEN + 32 + 4];
    hm[..20].copy_from_slice(p);
    hm[PREFIX_LEN..PREFIX_LEN + 32].copy_from_slice(&mu);
    hm[PREFIX_LEN + 32..].copy_from_slice(ctr_f);
    let d = keccak256_on(backend, &hm);
    hashes.add(1);

    let (selection, m) = select_and_count(params, &d)?;
    let expected_len =
        SIGNATURE_HEADER_LEN + N * (params.k + m + params.l + usize::from(params.xmss_height));
    if sig.len() != expected_len {
        return Err(Error::WrongLength);
    }
    let mut off = SIGNATURE_HEADER_LEN;

    // PORS leaf hashes (2-lane ARMv8.2-SHA3)
    let mut queue = [(0u32, [0u8; N]); MAX_K];
    let mut lf = [0u8; PREFIX_LEN + N];
    write_prefix(
        &mut lf,
        p,
        0x01,
        params.id,
        key_tag,
        selection.leaf,
        0,
        0,
        0,
    );
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
    ))]
    let use_arm = backend.use_arm_sha3();
    #[cfg(not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
    )))]
    let use_arm = false;
    let lf_base: [u64; 5] =
        std::array::from_fn(|k| u64::from_le_bytes(lf[8 * k..8 * k + 8].try_into().unwrap()));
    let mut ki = 0;
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
    ))]
    while use_arm && ki + 5 <= params.k {
        let idxs: [u32; 5] = std::array::from_fn(|t| selection.indices[ki + t]);
        let sks: [[u8; N]; 5] =
            std::array::from_fn(|t| sig[off + t * N..off + (t + 1) * N].try_into().unwrap());
        off += 5 * N;
        // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
        #[allow(unsafe_code)]
        let hs = unsafe { crate::keccak::arm::pors_leaf_5x(&lf_base, idxs, &sks) };
        hashes.add(5);
        for t in 0..5 {
            queue[ki + t] = (idxs[t], hs[t]);
        }
        ki += 5;
    }
    while ki + 1 < params.k {
        let ix0 = selection.indices[ki];
        let ix1 = selection.indices[ki + 1];
        let sk0: [u8; N] = sig[off..off + N].try_into().unwrap();
        let sk1: [u8; N] = sig[off + N..off + 2 * N].try_into().unwrap();
        off += 2 * N;
        let (h0, h1) = if use_arm {
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
            ))]
            {
                // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
                #[allow(unsafe_code)]
                unsafe {
                    crate::keccak::arm::pors_leaf_pair_2x(&lf_base, ix0, &sk0, ix1, &sk1)
                }
            }
            #[cfg(not(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
            )))]
            unreachable!()
        } else {
            let mut lf1 = lf;
            lf[36..40].copy_from_slice(&ix0.to_be_bytes());
            lf[PREFIX_LEN..].copy_from_slice(&sk0);
            lf1[36..40].copy_from_slice(&ix1.to_be_bytes());
            lf1[PREFIX_LEN..].copy_from_slice(&sk1);
            keccak256_2x_single_20(backend, &lf, &lf1)
        };
        hashes.add(2);
        queue[ki] = (ix0, h0);
        queue[ki + 1] = (ix1, h1);
        ki += 2;
    }
    if ki < params.k {
        let ix = selection.indices[ki];
        let sk0: [u8; N] = sig[off..off + N].try_into().unwrap();
        off += N;
        let h0 = if use_arm {
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
            ))]
            {
                // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
                #[allow(unsafe_code)]
                unsafe {
                    crate::keccak::arm::pors_leaf_pair_2x(&lf_base, ix, &sk0, ix, &sk0).0
                }
            }
            #[cfg(not(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
            )))]
            unreachable!()
        } else {
            lf[36..40].copy_from_slice(&ix.to_be_bytes());
            lf[PREFIX_LEN..].copy_from_slice(&sk0);
            let mut h = [0u8; N];
            h.copy_from_slice(&keccak256_on(backend, &lf)[..N]);
            h
        };
        hashes.add(1);
        queue[ki] = (ix, h0);
    }

    // Octopus fold (2-lane batched per level)
    let mut count = params.k;
    let mut nd = [0u8; PREFIX_LEN + 2 * N];
    write_prefix(
        &mut nd,
        p,
        0x02,
        params.id,
        key_tag,
        selection.leaf,
        0,
        0,
        0,
    );
    let nd_base: [u64; 5] =
        std::array::from_fn(|k| u64::from_le_bytes(nd[8 * k..8 * k + 8].try_into().unwrap()));
    let mut jobs: [(u32, [u8; N], [u8; N]); MAX_K] = [(0, [0u8; N], [0u8; N]); MAX_K];
    for lvl in 0..params.pors_height {
        let (mut i, mut n_jobs) = (0, 0);
        while i < count {
            let (ix, val) = queue[i];
            let paired = ix & 1 == 0 && i + 1 < count && queue[i + 1].0 == (ix | 1);
            let (left, right) = if paired {
                i += 2;
                (val, queue[i - 1].1)
            } else {
                let mut sib = [0u8; N];
                sib.copy_from_slice(&sig[off..off + N]);
                off += N;
                i += 1;
                if ix & 1 == 0 { (val, sib) } else { (sib, val) }
            };
            jobs[n_jobs] = (ix >> 1, left, right);
            n_jobs += 1;
        }
        let h_lvl = lvl + 1;
        let mut j = 0;
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_pointer_width = "64",
        ))]
        while use_arm && j + 5 <= n_jobs {
            let batch: [(u32, [u8; N], [u8; N]); 5] = std::array::from_fn(|t| jobs[j + t]);
            // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
            #[allow(unsafe_code)]
            let outs = unsafe { crate::keccak::arm::merkle_node_5x(&nd_base, h_lvl, &batch) };
            hashes.add(5);
            for t in 0..5 {
                queue[j + t] = (batch[t].0, outs[t]);
            }
            j += 5;
        }
        while j + 1 < n_jobs {
            let (par0, l0, r0) = jobs[j];
            let (par1, l1, r1) = jobs[j + 1];
            let (o0, o1) = if use_arm {
                #[cfg(all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_pointer_width = "64",
                ))]
                {
                    // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
                    #[allow(unsafe_code)]
                    unsafe {
                        crate::keccak::arm::merkle_node_pair_2x(
                            &nd_base, h_lvl, par0, &l0, &r0, par1, &l1, &r1,
                        )
                    }
                }
                #[cfg(not(all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_pointer_width = "64",
                )))]
                unreachable!()
            } else {
                let mut nd1 = nd;
                nd[36..40].copy_from_slice(&par0.to_be_bytes());
                nd[40] = h_lvl;
                nd[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&l0);
                nd[PREFIX_LEN + N..].copy_from_slice(&r0);
                nd1[36..40].copy_from_slice(&par1.to_be_bytes());
                nd1[40] = h_lvl;
                nd1[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&l1);
                nd1[PREFIX_LEN + N..].copy_from_slice(&r1);
                keccak256_2x_single_20(backend, &nd, &nd1)
            };
            hashes.add(2);
            queue[j] = (par0, o0);
            queue[j + 1] = (par1, o1);
            j += 2;
        }
        if j < n_jobs {
            let (par0, l0, r0) = jobs[j];
            let o0 = if use_arm {
                #[cfg(all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_pointer_width = "64",
                ))]
                {
                    // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
                    #[allow(unsafe_code)]
                    unsafe {
                        crate::keccak::arm::merkle_node_pair_2x(
                            &nd_base, h_lvl, par0, &l0, &r0, par0, &l0, &r0,
                        )
                        .0
                    }
                }
                #[cfg(not(all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_pointer_width = "64",
                )))]
                unreachable!()
            } else {
                nd[36..40].copy_from_slice(&par0.to_be_bytes());
                nd[40] = h_lvl;
                nd[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&l0);
                nd[PREFIX_LEN + N..].copy_from_slice(&r0);
                let mut h = [0u8; N];
                h.copy_from_slice(&keccak256_on(backend, &nd)[..N]);
                h
            };
            hashes.add(1);
            queue[j] = (par0, o0);
        }
        count = n_jobs;
    }
    let pors_root = queue[0].1;

    // WOTS+C verify (dynamic LPT 2-lane NEON chains)
    let mut wd = [0u8; PREFIX_LEN + N + 3];
    write_prefix(
        &mut wd,
        p,
        0x03,
        params.id,
        key_tag,
        selection.leaf,
        0,
        0,
        0,
    );
    wd[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&pors_root);
    wd[PREFIX_LEN + N..].copy_from_slice(ctr_w);
    let mut dw = keccak256_on(backend, &wd);
    hashes.add(1);
    assert_eq!(params.l, 27);
    let mask = params.digest_lane2_or_mask().to_le_bytes();
    dw[18] |= mask[2];
    dw[19] |= mask[3];
    if swar_wots_sum_27(&dw) != params.s {
        return Err(Error::WrongWotsSum);
    }
    if !within_top_digit_cap(params.top_digit_cap, digest_words(&dw)) {
        return Err(Error::TooManyTopDigits);
    }
    let digits = extract_digits(params, &dw);

    let pk_len = PREFIX_LEN + params.l * N;
    let mut pk = [0u8; PREFIX_LEN + MAX_L * N];
    write_prefix(
        &mut pk,
        p,
        0x05,
        params.id,
        key_tag,
        selection.leaf,
        0,
        0,
        0,
    );
    let mut ch = [0u8; PREFIX_LEN + N];
    write_prefix(
        &mut ch,
        p,
        0x04,
        params.id,
        key_tag,
        selection.leaf,
        0,
        0,
        0,
    );
    let mut wots_vals = [[0u64; 3]; MAX_L];
    let mut rems = [0u8; MAX_L];
    for i in 0..params.l {
        let val: [u8; N] = sig[off..off + N].try_into().unwrap();
        off += N;
        wots_vals[i] = bytes20_to_u64_3(&val);
        rems[i] = params.w - 1 - digits[i];
    }
    walk_wots_chains_lpt(
        backend,
        &ch,
        params.l,
        &digits[..params.l],
        &rems[..params.l],
        &mut wots_vals,
        hashes,
    );
    for (i, val) in wots_vals[..params.l].iter().enumerate() {
        pk[PREFIX_LEN + i * N..PREFIX_LEN + (i + 1) * N].copy_from_slice(&u64_3_to_bytes20(*val));
    }
    let mut node = [0u8; N];
    node.copy_from_slice(&keccak256_on(backend, &pk[..pk_len])[..N]);
    hashes.add(1 + (pk_len / RATE) as u64);

    // XMSS climb
    write_prefix(&mut nd, p, 0x06, params.id, key_tag, 0, 0, 0, 0);
    let xmss_base: [u64; 5] =
        std::array::from_fn(|k| u64::from_le_bytes(nd[8 * k..8 * k + 8].try_into().unwrap()));
    let mut idx = selection.leaf;
    for lvl in 1..=params.xmss_height {
        let sib: [u8; N] = sig[off..off + N].try_into().unwrap();
        off += N;
        let (left, right) = if idx & 1 == 0 {
            (node, sib)
        } else {
            (sib, node)
        };
        idx >>= 1;
        if use_arm {
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_pointer_width = "64",
            ))]
            {
                // SAFETY: `use_arm_sha3()` verified `sha3` + `neon` at run time.
                #[allow(unsafe_code)]
                let (o0, _) = unsafe {
                    crate::keccak::arm::merkle_node_pair_2x(
                        &xmss_base, lvl, idx, &left, &right, idx, &left, &right,
                    )
                };
                node = o0;
            }
        } else {
            nd[36..40].copy_from_slice(&idx.to_be_bytes());
            nd[40] = lvl;
            nd[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&left);
            nd[PREFIX_LEN + N..].copy_from_slice(&right);
            node.copy_from_slice(&keccak256_on(backend, &nd)[..N]);
        }
        hashes.add(1);
    }
    let _ = (&lf_base, &nd_base, &xmss_base);
    if node != *root {
        return Err(Error::WrongRoot);
    }
    Ok(())
}

pub fn verify_call(
    key: &EvmKeypair,
    call: &Call<'_>,
    sig: &[u8],
    hashes: &mut HashCounter,
) -> Result<(), Error> {
    crate::wire::call_data_len(call)?;
    let fields_len = 76 + call.data.len();
    if fields_len <= 176 {
        let mut buf = [0u8; 176];
        buf[0..8].copy_from_slice(&call.chain_id.to_be_bytes());
        buf[8..28].copy_from_slice(&call.account);
        buf[28..32].copy_from_slice(&call.nonce.to_be_bytes());
        buf[32..40].copy_from_slice(&call.valid_until.to_be_bytes());
        buf[40..60].copy_from_slice(&call.to);
        buf[60..76].copy_from_slice(&call.value.to_be_bytes());
        buf[76..fields_len].copy_from_slice(call.data);
        return verify_fields_on(
            key.params,
            &key.p,
            key.key_tag,
            &key.root,
            0x0c,
            &buf[..fields_len],
            sig,
            key.backend,
            hashes,
        );
    }
    verify_fields_on(
        key.params,
        &key.p,
        key.key_tag,
        &key.root,
        0x0c,
        &action_fields_call(call),
        sig,
        key.backend,
        hashes,
    )
}

pub fn verify_rekey(
    key: &EvmKeypair,
    rekey: &Rekey,
    sig: &[u8],
    hashes: &mut HashCounter,
) -> Result<(), Error> {
    let mut buf = [0u8; 128];
    buf[8..28].copy_from_slice(&rekey.account);
    buf[28..32].copy_from_slice(&rekey.new_epoch.to_be_bytes());
    for (i, slot) in rekey.config.iter().enumerate() {
        let off = 32 + 24 * i;
        buf[off..off + 20].copy_from_slice(&slot.root);
        buf[off + 20..off + 24].copy_from_slice(&slot.key_tag.to_be_bytes());
    }
    verify_fields_on(
        key.params,
        &key.p,
        key.key_tag,
        &key.root,
        0x0d,
        &buf,
        sig,
        key.backend,
        hashes,
    )?;
    crate::wire::check_config(&rekey.config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::{derive_p, key_tag};

    const TEST_EVM: EvmParams = EvmParams {
        name: "test-evm",
        id: 8,
        xmss_height: 4,
        pors_height: 8,
        k: 4,
        z: 2,
        w: 64,
        l: 27,
        s: 882,
        top_digit_cap: 27,
        short_chains: 2,
        m_max: 24,
    };

    const _: () = assert!(TEST_EVM.digest_lane2_or_mask() != 0);

    #[test]
    fn arm_sha3_and_portable_evm_keccak_are_bit_identical() {
        let p = derive_p(&[0x11; 20], &[0x42; 32]);
        let seed: [u8; 32] = std::array::from_fn(|i| 0x51 + 3 * i as u8);
        let kt = key_tag(1, 0).unwrap();
        let mut h_a = HashCounter::new();
        let mut h_p = HashCounter::new();
        let k_a = keygen(
            TEST_EVM,
            seed,
            p,
            kt,
            Workers::Four,
            KeccakBackend::Auto,
            &mut h_a,
        );
        let k_p = keygen(
            TEST_EVM,
            seed,
            p,
            kt,
            Workers::One,
            KeccakBackend::Portable,
            &mut h_p,
        );
        assert_eq!(k_a.root, k_p.root);
        assert_eq!(h_a.blocks(), TEST_EVM.keygen_perms());
        assert_eq!(h_p.blocks(), TEST_EVM.keygen_perms());

        let call = Call {
            chain_id: 1,
            account: [0x22; 20],
            nonce: 0x0102_0304,
            valid_until: 1_800_003_600,
            to: [0x33; 20],
            value: 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00,
            data: &[0xde, 0xad, 0, 0xbe, 0xef, 0x01],
        };
        let s_a = sign_call(&k_a, &call, Workers::Four, &mut HashCounter::new()).unwrap();
        let s_p = sign_call(&k_p, &call, Workers::One, &mut HashCounter::new()).unwrap();
        assert_eq!(s_a, s_p);
        verify_call(&k_a, &call, &s_a, &mut HashCounter::new()).unwrap();

        // Only the first 162 bits contribute to the 27 big-endian digits.
        assert_eq!(swar_wots_sum_27(&[0xff; 32]), 27 * 63);
        for bit in 0..256 {
            let mut dw = [0; 32];
            dw[bit / 8] = 0x80 >> (bit % 8);
            let expected = if bit < 162 { 32 >> (bit % 6) } else { 0 };
            assert_eq!(swar_wots_sum_27(&dw), expected);
        }

        // Differential test for SWAR 27-digit sum across 1,000 pseudorandom digests.
        let mut x = 0x1234_5678_9abc_def0u64;
        for _ in 0..1000 {
            let mut dw = [0u8; 32];
            for chunk in dw.as_chunks_mut::<8>().0 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                chunk.copy_from_slice(&x.to_le_bytes());
            }
            let exact: u16 = extract_digits(EVM_S1_20_160, &dw)
                .iter()
                .map(|&d| u16::from(d))
                .sum();
            assert_eq!(swar_wots_sum_27(&dw), exact);
            const _: () = assert!(EVM_S1_20_160_V2.l == 27 && EVM_S1_20_160_V2.w == 64);
            let mut dw_v2 = dw;
            dw_v2[18] |= 0x02;
            dw_v2[19] |= 0x08;
            let exact_v2: u16 = extract_digits(EVM_S1_20_160_V2, &dw)
                .iter()
                .map(|&d| u16::from(d))
                .sum();
            assert_eq!(swar_wots_sum_27(&dw_v2), exact_v2);
        }
    }

    #[test]
    fn swar_sum_handles_every_digit_with_empty_and_full_neighbors() {
        for fill in [0u8, 0xff] {
            for i in 0..27 {
                for digit in 0..64u8 {
                    let mut d = [fill; 32];
                    for j in 0..6 {
                        let bit = 6 * i + j;
                        let mask = 0x80 >> (bit % 8);
                        d[bit / 8] &= !mask;
                        if digit & (32 >> j) != 0 {
                            d[bit / 8] |= mask;
                        }
                    }
                    let expected = u16::from(digit) + if fill == 0 { 0 } else { 26 * 63 };
                    assert_eq!(swar_wots_sum_27(&d), expected);
                    #[cfg(all(
                        target_arch = "aarch64",
                        target_endian = "little",
                        target_pointer_width = "64",
                    ))]
                    {
                        let words = d.as_chunks::<8>().0;
                        let lane = |k: usize| u64::from_le_bytes(words[k]);
                        assert_eq!(
                            crate::keccak::arm::swar_wots_sum_27_u64(lane(0), lane(1), lane(2)),
                            expected
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn sort11_network_passes_zero_one_principle() {
        for mask in 0u32..(1 << 11) {
            let mut arr: [u32; 11] = std::array::from_fn(|i| (mask >> i) & 1);
            sort11_network(&mut arr);
            assert!(
                arr.windows(2).all(|w| w[0] <= w[1]),
                "failed mask {mask:#x}"
            );
        }
    }

    #[test]
    fn lane_selector_matches_byte_selector_across_word_boundaries() {
        // Keep the lane decoder testable even on hosts without the ARM scanner.
        for profile in [EVM_S1_20_160, EVM_S1_20_160_V2] {
            let params = EvmParams {
                m_max: 256,
                ..profile
            };
            let mut digest = std::array::from_fn(|i| (7 * i + 1) as u8);
            digest[30..].fill(0);
            assert!(select_and_count(params, &digest).is_ok());
            for bit in 0..256 {
                let mut d = digest;
                d[31 - bit / 8] ^= 1 << (bit % 8);
                let lanes = std::array::from_fn(|i| {
                    u64::from_le_bytes(d[8 * i..8 * i + 8].try_into().unwrap())
                });
                let unpack = |(s, m): (Selection, usize)| (s.indices, s.leaf, m);
                assert_eq!(
                    select_and_count_u64(params, lanes).map(unpack),
                    select_and_count(params, &d).map(unpack),
                    "{} bit {bit}",
                    profile.name
                );
            }
        }
    }

    #[test]
    fn production_index_boundaries() {
        for (middle, expected) in [
            (512, Ok(121)),
            (1024, Err(Error::TooManyAuthNodes)),
            (256, Err(Error::DuplicateIndex)),
        ] {
            let indices = [
                262143u32, 0, 64, 128, 256, middle, 2048, 4096, 8192, 16384, 65536,
            ];
            let mut digest = [0; 32];
            for (i, index) in indices.into_iter().enumerate() {
                for bit in 0..18 {
                    let pos = 2 + 18 * i + bit;
                    digest[31 - pos / 8] |= (((index >> bit) & 1) as u8) << (pos % 8);
                }
            }
            digest[..7].fill(0xff);
            let result = select_and_count(EVM_S1_20_160_V2, &digest);
            let out4: [u64; 4] = std::array::from_fn(|k| {
                u64::from_le_bytes(digest[8 * k..8 * k + 8].try_into().unwrap())
            });
            let result_u64 = select_and_count_u64(EVM_S1_20_160_V2, out4);
            assert_eq!(
                result.map(|(sel, m)| {
                    assert_eq!(sel.leaf, 0x7fff);
                    assert_eq!(sel.indices[10], 262143);
                    m
                }),
                expected
            );
            assert_eq!(
                result_u64.map(|(sel, m)| {
                    assert_eq!(sel.leaf, 0x7fff);
                    assert_eq!(sel.indices[10], 262143);
                    m
                }),
                expected
            );
        }
    }

    #[test]
    fn chain_kernel_agrees_at_62_and_63() {
        let base = [0; 6];
        for (start0, start1, steps) in [(61, 60, 1), (62, 61, 1), (63, 62, 0), (0, 0, 63)] {
            let run = |backend| {
                let (mut a, mut b) = ([1, 2, 3], [4, 5, 6]);
                run_wots_chain_2x(backend, &base, &base, &mut a, &mut b, start0, start1, steps);
                (a, b)
            };
            assert_eq!(run(KeccakBackend::Auto), run(KeccakBackend::Portable));
        }
    }

    fn invalid_chain_step(backend: KeccakBackend) {
        run_wots_chain_2x(
            backend,
            &[0; 6],
            &[0; 6],
            &mut [0; 3],
            &mut [0; 3],
            61,
            62,
            2,
        );
    }

    #[test]
    #[should_panic]
    fn portable_chain_rejects_step_64() {
        invalid_chain_step(KeccakBackend::Portable);
    }

    #[test]
    #[should_panic]
    fn selected_chain_rejects_step_64() {
        invalid_chain_step(KeccakBackend::Auto);
    }

    #[test]
    fn ctr_w_scan_stops_at_the_24_bit_boundary() {
        let base = absorb_single_block(&[0; PREFIX_LEN + N + 3]);
        let params = EvmParams {
            s: u16::MAX,
            ..EVM_S1_20_160_V2
        };
        for backend in [KeccakBackend::Auto, KeccakBackend::Portable] {
            assert_eq!(
                ctr_w_scan_2x(backend, &base, CTR_W_MAX - 1, 2, params),
                (None, 2)
            );
            assert_eq!(
                ctr_w_scan_2x(backend, &base, CTR_W_MAX + 1, 0, params),
                (None, 0)
            );
            for (first, count) in [(0xffff00, 0x200), (u32::MAX, 2)] {
                assert!(
                    std::panic::catch_unwind(|| ctr_w_scan_2x(
                        backend, &base, first, count, params
                    ))
                    .is_err()
                );
            }
        }
    }

    #[test]
    fn ctr_w_scan_applies_cap_after_matching_sum() {
        let mut input = [0; PREFIX_LEN + N + 3];
        let (counter, sum) = (0u32..4096)
            .find_map(|counter| {
                input[PREFIX_LEN + N..].copy_from_slice(&counter.to_be_bytes()[1..]);
                let dw = keccak256_on(KeccakBackend::Portable, &input);
                let digits = extract_digits(EVM_S1_20_160_V2, &dw);
                (digits.iter().filter(|&&d| d == 63).count() > 3)
                    .then(|| (counter, digits.iter().map(|&d| u16::from(d)).sum()))
            })
            .expect("fixture contains a four-top-digit digest");
        let base = absorb_single_block(&input);
        let capped = EvmParams {
            s: sum,
            ..EVM_S1_20_160_V2
        };
        let uncapped = EvmParams {
            top_digit_cap: 27,
            ..capped
        };
        for backend in [KeccakBackend::Auto, KeccakBackend::Portable] {
            let (hit, _) = ctr_w_scan_2x(backend, &base, counter, 2, uncapped);
            assert_eq!(hit.unwrap().0, counter);
            let (hit, _) = ctr_w_scan_2x(backend, &base, counter, 2, capped);
            assert_ne!(hit.map(|(found, _)| found), Some(counter));
        }
    }

    const V2_KAT: &str = include_str!("../../vectors/pors_s1_v2_kats.json");

    fn kat_line(key: &str) -> &str {
        V2_KAT
            .lines()
            .find(|line| line.trim_start().starts_with(key))
            .unwrap()
    }

    fn decode_kat_hex(value: &str) -> Vec<u8> {
        value
            .split('"')
            .next()
            .unwrap()
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn kat_wire(section: &str, field: &str) -> Vec<u8> {
        let marker = format!(r#""{field}":"0x"#);
        decode_kat_hex(kat_line(section).split_once(&marker).unwrap().1)
    }

    #[test]
    fn evm_roots_and_signatures_match_the_reference_kat() {
        let p = derive_p(&[0x11; 20], &[0x42; 32]);
        let mut keys: Vec<_> = kat_line(r#""keys""#)
            .split(r#""root":"0x"#)
            .skip(1)
            .enumerate()
            .map(|(slot, root)| {
                let seed = std::array::from_fn(|i| {
                    0x51u8
                        .wrapping_add(3 * i as u8)
                        .wrapping_add(slot as u8 * 29)
                });
                let key = keygen(
                    EVM_S1_20_160_V2,
                    seed,
                    p,
                    key_tag(1, slot as u8).unwrap(),
                    Workers::Eight,
                    KeccakBackend::Auto,
                    &mut HashCounter::new(),
                );
                assert_eq!(key.root.as_slice(), decode_kat_hex(root));
                key
            })
            .collect();
        assert_eq!(keys.len(), 4);

        let call = kat_wire(r#""call_t0""#, "calldata");
        let rekey = kat_wire(r#""rekey""#, "calldata");
        let call_rekey = kat_wire(r#""call_rekey""#, "call_rekey_03");
        let carry = kat_wire(r#""call_rekey""#, "carry_04");
        let over_cap = kat_wire(r#""call_t0_over_top_digit_cap""#, "calldata");
        let invalid_sig_len: usize = V2_KAT
            .split_once(r#""first_sig_bytes":"#)
            .unwrap()
            .1
            .split(',')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let call_fields = |wire: &[u8]| {
            let data_len = usize::from(u16::from_be_bytes(wire[50..52].try_into().unwrap()));
            let end = 52 + data_len;
            let mut fields = Vec::from(1u64.to_be_bytes());
            fields.extend_from_slice(&[0x22; 20]);
            fields.extend_from_slice(&wire[2..50]);
            fields.extend_from_slice(&wire[52..end]);
            (fields, end)
        };
        let (call_fields_valid, call_end) = call_fields(&call);
        let (invalid_fields, invalid_end) = call_fields(&over_cap);
        let rekey_fields_prefix = [0; 8].into_iter().chain([0x22; 20]);
        let mut rekey_fields: Vec<_> = rekey_fields_prefix.clone().collect();
        rekey_fields.extend_from_slice(&rekey[2..102]);
        let mut call_rekey_fields: Vec<_> = rekey_fields_prefix.collect();
        call_rekey_fields.extend_from_slice(&call_rekey[call_end..call_end + 100]);
        call_rekey_fields.extend_from_slice(&call_fields_valid[..8]);
        call_rekey_fields.extend_from_slice(&call_fields_valid[28..]);
        assert_eq!(carry[call_end + 108..], call_rekey[call_end + 100..]);

        for backend in [KeccakBackend::Auto, KeccakBackend::Portable] {
            keys[0].backend = backend;
            keys[3].backend = backend;
            for (domain, fields, mut expected) in [
                (0x0c, &call_fields_valid, &call[call_end..]),
                (0x0d, &rekey_fields, &rekey[102..]),
                (0x0e, &call_rekey_fields, &call_rekey[call_end + 100..]),
            ] {
                for key in [&keys[0], &keys[3]] {
                    let sig =
                        sign_fields(key, domain, fields, Workers::Four, &mut HashCounter::new())
                            .unwrap();
                    assert_eq!(sig, expected[..sig.len()]);
                    expected = &expected[sig.len()..];
                }
                assert!(expected.is_empty());
            }
            assert_eq!(
                verify_fields_on(
                    EVM_S1_20_160_V2,
                    &p,
                    keys[0].key_tag,
                    &keys[0].root,
                    0x0c,
                    &invalid_fields,
                    &over_cap[invalid_end..invalid_end + invalid_sig_len],
                    backend,
                    &mut HashCounter::new()
                ),
                Err(Error::TooManyTopDigits)
            );
        }
    }

    #[test]
    fn micro_tree_uses_every_leaf_at_small_heights() {
        let mut key = test_key(1);
        for height in 0..=MICRO_H + 1 {
            let mut reference: Vec<[u8; N]> = Vec::new();
            for index in 0..1u32 << height {
                let mut sk = [0; 32 + PREFIX_LEN];
                sk[..32].copy_from_slice(&key.seed);
                write_prefix(
                    &mut sk[32..],
                    &key.p,
                    0x11,
                    key.params.id,
                    key.key_tag,
                    3,
                    index,
                    0,
                    0,
                );
                let mut leaf = [0; PREFIX_LEN + N];
                write_prefix(
                    &mut leaf,
                    &key.p,
                    0x01,
                    key.params.id,
                    key.key_tag,
                    3,
                    index,
                    0,
                    0,
                );
                leaf[PREFIX_LEN..]
                    .copy_from_slice(&keccak256_on(KeccakBackend::Portable, &sk)[..N]);
                reference.push(
                    keccak256_on(KeccakBackend::Portable, &leaf)[..N]
                        .try_into()
                        .unwrap(),
                );
            }
            for level in 1..=height {
                reference = reference
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .enumerate()
                    .map(|(index, pair)| {
                        let mut node = [0; PREFIX_LEN + 2 * N];
                        write_prefix(
                            &mut node,
                            &key.p,
                            0x02,
                            key.params.id,
                            key.key_tag,
                            3,
                            index as u32,
                            level,
                            0,
                        );
                        node[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&pair[0]);
                        node[PREFIX_LEN + N..].copy_from_slice(&pair[1]);
                        keccak256_on(KeccakBackend::Portable, &node)[..N]
                            .try_into()
                            .unwrap()
                    })
                    .collect();
            }
            for backend in [KeccakBackend::Auto, KeccakBackend::Portable] {
                key.backend = backend;
                let mut hashes = HashCounter::new();
                let (root, _) = pors_stream_chunk(&key, 3, 0, height, &[], None, &mut hashes);
                assert_eq!(root, reference[0]);
                assert_eq!(hashes.blocks(), (3 << height) - 1);
            }
        }
    }

    #[test]
    fn pors_secret_batches_are_shared_across_chunks_and_openings() {
        let key = test_key(8);
        let openings = [0, 5, 6, 15, 16, 31, 32, 255];
        let mut serial_hashes = HashCounter::new();
        let serial = PorsSecretBatches::new(&key, 3, &openings, 0, 8, &mut serial_hashes);
        let expected: Vec<_> = serial
            .stream(0, 256, &mut serial_hashes)
            .take(256)
            .collect();
        assert_eq!(serial_hashes.blocks(), 43);
        for split in [1, 3, 6] {
            let mut hashes = HashCounter::new();
            let chunk_height = 8 - split;
            let chunk_len = 1 << chunk_height;
            let batches =
                PorsSecretBatches::new(&key, 3, &openings, split, chunk_height, &mut hashes);
            for first in (0..256).step_by(chunk_len as usize) {
                let actual: Vec<_> = batches
                    .stream(first, first + chunk_len, &mut hashes)
                    .take(chunk_len as usize)
                    .collect();
                assert_eq!(
                    actual,
                    expected[first as usize..(first + chunk_len) as usize]
                );
            }
            assert_eq!(hashes.blocks(), 43);
            for leaf in openings {
                assert_eq!(batches.opening(leaf), &expected[leaf as usize]);
            }
        }
    }

    fn test_key(height: u8) -> EvmKeypair {
        keygen(
            EvmParams {
                pors_height: height,
                ..TEST_EVM
            },
            [5; 32],
            [7; 20],
            4,
            Workers::One,
            KeccakBackend::Auto,
            &mut HashCounter::new(),
        )
    }

    fn test_call(data: &[u8]) -> Call<'_> {
        Call {
            chain_id: 1,
            account: [1; 20],
            nonce: 0,
            valid_until: 123,
            to: [2; 20],
            value: 0,
            data,
        }
    }

    #[test]
    fn small_tree_matches_serial_for_all_workers() {
        let key = test_key(5);
        let call = test_call(&[]);
        let serial = sign_call(&key, &call, Workers::One, &mut HashCounter::new()).unwrap();
        for workers in [Workers::Four, Workers::Eight] {
            let parallel = sign_call(&key, &call, workers, &mut HashCounter::new()).unwrap();
            assert!(parallel == serial);
            verify_call(&key, &call, &parallel, &mut HashCounter::new()).unwrap();
        }
    }

    #[test]
    fn typed_actions_match_reference_wire_checks() {
        let key = test_key(8);
        let mut hashes = HashCounter::new();
        let data = vec![0; usize::from(u16::MAX) + 1];
        let call = test_call(&data);
        let rekey = Rekey {
            account: call.account,
            new_epoch: 2,
            config: [crate::Slot {
                root: [1; 20],
                key_tag: 4,
            }; 4],
        };
        // Exercise the typed verifier independently of the typed signer.
        let raw_call = sign_fields(
            &key,
            0x0c,
            &action_fields_call(&call),
            Workers::One,
            &mut hashes,
        )
        .unwrap();
        let raw_rekey = sign_fields(
            &key,
            0x0d,
            &action_fields_rekey(&rekey),
            Workers::One,
            &mut hashes,
        )
        .unwrap();
        let actual = [
            sign_call(&key, &call, Workers::One, &mut hashes).map(|_| ()),
            verify_call(&key, &call, &raw_call, &mut hashes),
            sign_rekey(&key, &rekey, Workers::One, &mut hashes).map(|_| ()),
            verify_rekey(&key, &rekey, &raw_rekey, &mut hashes),
        ];
        assert_eq!(
            actual,
            [
                Err(Error::WrongLength),
                Err(Error::WrongLength),
                Err(Error::InvalidConfig),
                Err(Error::InvalidConfig)
            ]
        );
    }

    #[test]
    fn v2_top6_filter_and_slice_kernels_match_portable() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let params = EVM_S1_20_160_V2;
        let mut accepted = 0usize;
        for _ in 0..30_000 {
            let mut out4: [u64; 4] = std::array::from_fn(|_| next());
            // Clear z=2 LSB bits of digest byte 31 (top byte of out4[3]).
            out4[3] &= !(0x03u64 << 56);
            if (next() & 7) == 0 {
                // Cluster prefix bits so accepted selections are well represented.
                out4[0] &= 0x0f0f_0f0f_0f0f_0f0f;
                out4[1] &= 0x0f0f_0f0f_0f0f_0f0f;
                out4[2] &= 0x0f0f_0f0f_0f0f_0f0f;
            }
            let mut digest = [0u8; 32];
            for (dst, word) in digest.as_chunks_mut::<8>().0.iter_mut().zip(out4) {
                *dst = word.to_le_bytes();
            }
            let expected = select_and_count(params, &digest);
            let fast = select_and_count_u64(params, out4);
            match (expected, fast) {
                (Ok((s0, m0)), Ok((s1, m1))) => {
                    assert_eq!(s0.leaf, s1.leaf);
                    assert_eq!(s0.indices[..params.k], s1.indices[..params.k]);
                    assert_eq!(m0, m1);
                    accepted += 1;
                }
                (
                    Err(Error::DuplicateIndex),
                    Err(Error::TooManyAuthNodes | Error::DuplicateIndex),
                ) => {}
                (Err(e0), Err(e1)) => assert_eq!(e0, e1),
                (e0, e1) => panic!(
                    "mismatch: expected ok={}, got ok={}",
                    e0.is_ok(),
                    e1.is_ok()
                ),
            }
        }
        assert!(accepted > 0);

        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_pointer_width = "64",
        ))]
        if KeccakBackend::Auto.use_arm_sha3() {
            // Use the first call_t0 signature to exercise a known valid V2 selection.
            let call = kat_wire(r#""call_t0""#, "calldata");
            let call_end = 52 + usize::from(u16::from_be_bytes(call[50..52].try_into().unwrap()));
            let sig = &call[call_end..];
            let kat_ctr_f = u32::from_be_bytes(sig[R_LEN..R_LEN + 4].try_into().unwrap());
            assert_eq!(kat_ctr_f, 94_998);

            let kat_value = |key| kat_line(key).split_once(": ").unwrap().1;
            let p: [u8; P_LEN] =
                decode_kat_hex(kat_value(r#""public_seed_p""#).trim_start_matches("\"0x"))
                    .try_into()
                    .unwrap();
            let account = decode_kat_hex(kat_value(r#""account""#).trim_start_matches("\"0x"));
            let chain_id: u64 = kat_value(r#""chain_id""#)
                .trim_end_matches(',')
                .parse()
                .unwrap();
            let root = kat_wire(r#""keys""#, "root");
            let mut prefix = [0u8; PREFIX_LEN];
            write_prefix(
                &mut prefix,
                &p,
                0x0c,
                params.id,
                key_tag(1, 0).unwrap(),
                0,
                0,
                0,
                0,
            );
            let mut mu_in = prefix.to_vec();
            mu_in.extend_from_slice(&root);
            mu_in.extend_from_slice(&sig[..R_LEN]);
            mu_in.extend_from_slice(&chain_id.to_be_bytes());
            mu_in.extend_from_slice(&account);
            mu_in.extend_from_slice(&call[2..50]);
            mu_in.extend_from_slice(&call[52..call_end]);
            let mu = keccak256_on(KeccakBackend::Portable, &mu_in);
            let mut hm_in = [0u8; PREFIX_LEN + 32 + 4];
            hm_in[..P_LEN].copy_from_slice(&p);
            hm_in[PREFIX_LEN..PREFIX_LEN + 32].copy_from_slice(&mu);
            let hm_base = absorb_single_block(&hm_in);
            let hm_base10: [u64; 10] = hm_base[..10].try_into().unwrap();
            let mut hits_unfiltered = Vec::new();
            let mut hits_filtered = Vec::new();
            let mut unfiltered_callbacks = 0;
            let mut filtered_callbacks = 0;
            #[allow(unsafe_code)]
            unsafe {
                crate::keccak::arm::ctr_f_scan_2x(
                    &hm_base10,
                    94_208,
                    4_096,
                    3,
                    false,
                    &mut |ctr, out4| {
                        unfiltered_callbacks += 1;
                        if let Ok((sel, m)) = select_and_count_u64(params, out4) {
                            hits_unfiltered.push((
                                ctr,
                                sel.leaf,
                                sel.indices[..params.k].to_vec(),
                                m,
                            ));
                        }
                        false
                    },
                );
                crate::keccak::arm::ctr_f_scan_2x(
                    &hm_base10,
                    94_208,
                    4_096,
                    3,
                    true,
                    &mut |ctr, out4| {
                        filtered_callbacks += 1;
                        if let Ok((sel, m)) = select_and_count_u64(params, out4) {
                            hits_filtered.push((
                                ctr,
                                sel.leaf,
                                sel.indices[..params.k].to_vec(),
                                m,
                            ));
                        }
                        false
                    },
                );
            }
            assert!(!hits_unfiltered.is_empty());
            assert!(hits_unfiltered.iter().any(|hit| hit.0 == kat_ctr_f));
            assert_eq!(hits_filtered, hits_unfiltered);
            assert!(unfiltered_callbacks > filtered_callbacks);

            // Verify pors_leaf_slice_2x and merkle_node_slice_2x against portable Keccak-256.
            let p = [0x42u8; P_LEN];
            let mut lf = [0u8; PREFIX_LEN + N];
            write_prefix(&mut lf, &p, 0x01, params.id, 7, 19, 0, 0, 0);
            let lf_base: [u64; 5] = std::array::from_fn(|k| {
                u64::from_le_bytes(lf[8 * k..8 * k + 8].try_into().unwrap())
            });
            let secrets: [[u8; N]; 16] =
                std::array::from_fn(|i| std::array::from_fn(|j| ((i * 23 + j * 7) & 0xff) as u8));
            let mut got_leaves = [[0u8; N]; 16];
            #[allow(unsafe_code)]
            unsafe {
                crate::keccak::arm::pors_leaf_slice_2x(&lf_base, 100, &secrets, &mut got_leaves);
            }
            for (i, sec) in secrets.iter().enumerate() {
                lf[36..40].copy_from_slice(&(100 + i as u32).to_be_bytes());
                lf[PREFIX_LEN..].copy_from_slice(sec);
                let exp: [u8; N] = keccak256_on(KeccakBackend::Portable, &lf)[..N]
                    .try_into()
                    .unwrap();
                assert_eq!(got_leaves[i], exp, "leaf {i}");
            }

            let mut nd = [0u8; PREFIX_LEN + 2 * N];
            write_prefix(&mut nd, &p, 0x02, params.id, 7, 19, 0, 3, 0);
            let nd_base: [u64; 5] = std::array::from_fn(|k| {
                u64::from_le_bytes(nd[8 * k..8 * k + 8].try_into().unwrap())
            });
            let mut got_parents = [[0u8; N]; 8];
            #[allow(unsafe_code)]
            unsafe {
                crate::keccak::arm::merkle_node_slice_2x(
                    &nd_base,
                    3,
                    50,
                    &got_leaves,
                    &mut got_parents,
                );
            }
            for i in 0..8 {
                nd[36..40].copy_from_slice(&(50 + i as u32).to_be_bytes());
                nd[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&got_leaves[2 * i]);
                nd[PREFIX_LEN + N..].copy_from_slice(&got_leaves[2 * i + 1]);
                let exp: [u8; N] = keccak256_on(KeccakBackend::Portable, &nd)[..N]
                    .try_into()
                    .unwrap();
                assert_eq!(got_parents[i], exp, "parent {i}");
            }
        }
    }

    #[test]
    fn super_interleaved_5x_kernels_match_portable() {
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_pointer_width = "64",
        ))]
        if KeccakBackend::Auto.use_arm_sha3() {
            let p = [0x37u8; P_LEN];
            let seed: [u8; 32] = std::array::from_fn(|i| 0x11u8.wrapping_add(5 * i as u8));
            let params = EVM_S1_20_160_V2;

            // 1. wots_sk_and_chain_5x
            let mut sk = [0u8; 32 + PREFIX_LEN];
            sk[..32].copy_from_slice(&seed);
            write_prefix(&mut sk[32..], &p, 0x12, params.id, 9, 41, 0, 0, 0);
            let mut ch = [0u8; PREFIX_LEN + N];
            write_prefix(&mut ch, &p, 0x04, params.id, 9, 41, 0, 0, 0);
            let sk_b: [u64; 10] = absorb_single_block(&sk)[..10].try_into().unwrap();
            let ch_b = prefix_lanes6(&ch);
            let [got_ep, ..] =
                [(5, 0, 63), (20, 32, 31), (0, 62, 1)].map(|(first, start, steps)| {
                    #[allow(unsafe_code)]
                    let endpoints = unsafe {
                        crate::keccak::arm::wots_sk_and_chain_5x(&sk_b, &ch_b, first, start, steps)
                    };
                    for (k, actual) in endpoints.iter().enumerate() {
                        let cidx = first + k as u32;
                        sk[32 + 36..32 + 40].copy_from_slice(&cidx.to_be_bytes());
                        let mut v: [u8; N] = keccak256_on(KeccakBackend::Portable, &sk)[..N]
                            .try_into()
                            .unwrap();
                        ch[36..40].copy_from_slice(&cidx.to_be_bytes());
                        for step in start..start + steps {
                            ch[41] = step;
                            ch[PREFIX_LEN..].copy_from_slice(&v);
                            v = keccak256_on(KeccakBackend::Portable, &ch)[..N]
                                .try_into()
                                .unwrap();
                        }
                        assert_eq!(*actual, v, "wots_sk_and_chain_5x start {start} lane {k}");
                    }
                    endpoints
                });

            // 2. pors_secret_batch_5x
            let mut sb_in = [0u8; 32 + PREFIX_LEN];
            sb_in[..32].copy_from_slice(&seed);
            write_prefix(
                &mut sb_in[32..],
                &p,
                SK_PORS_BATCH,
                params.id,
                9,
                41,
                0,
                0,
                0,
            );
            let sb_base = absorb_single_block_with_suffix(&sb_in, 0x1f);
            let batch_ids = [0u32, 7, 13, 128, 43_690];
            #[allow(unsafe_code)]
            let got_sb = unsafe {
                crate::keccak::arm::pors_secret_batch_5x(
                    sb_base[..10].try_into().unwrap(),
                    batch_ids,
                )
            };
            for (k, &bid) in batch_ids.iter().enumerate() {
                let mut st = sb_base;
                st[8] |= u64::from(u32::from_le_bytes(bid.to_be_bytes())) << 32;
                permute_1x(KeccakBackend::Portable, &mut st);
                assert_eq!(
                    got_sb[k],
                    PorsSecretBatches::squeeze(&st),
                    "pors_secret_batch_5x lane {k}"
                );
            }

            // 3. pors_leaf_5x and merkle_node_5x
            let mut lf = [0u8; PREFIX_LEN + N];
            write_prefix(&mut lf, &p, 0x01, params.id, 9, 41, 0, 0, 0);
            let lf_base: [u64; 5] = std::array::from_fn(|k| {
                u64::from_le_bytes(lf[8 * k..8 * k + 8].try_into().unwrap())
            });
            let idxs = [3u32, 17, 1024, 65_535, 262_143];
            let sks: [[u8; N]; 5] = std::array::from_fn(|i| got_sb[i][0]);
            #[allow(unsafe_code)]
            let got_lf = unsafe { crate::keccak::arm::pors_leaf_5x(&lf_base, idxs, &sks) };
            for k in 0..5 {
                lf[36..40].copy_from_slice(&idxs[k].to_be_bytes());
                lf[PREFIX_LEN..].copy_from_slice(&sks[k]);
                let exp: [u8; N] = keccak256_on(KeccakBackend::Portable, &lf)[..N]
                    .try_into()
                    .unwrap();
                assert_eq!(got_lf[k], exp, "pors_leaf_5x lane {k}");
            }

            let mut nd = [0u8; PREFIX_LEN + 2 * N];
            write_prefix(&mut nd, &p, 0x02, params.id, 9, 41, 0, 7, 0);
            let nd_base: [u64; 5] = std::array::from_fn(|k| {
                u64::from_le_bytes(nd[8 * k..8 * k + 8].try_into().unwrap())
            });
            let jobs: [(u32, [u8; N], [u8; N]); 5] =
                std::array::from_fn(|i| (idxs[i] >> 1, got_lf[i], got_ep[i]));
            #[allow(unsafe_code)]
            let got_nd = unsafe { crate::keccak::arm::merkle_node_5x(&nd_base, 7, &jobs) };
            for k in 0..5 {
                nd[36..40].copy_from_slice(&jobs[k].0.to_be_bytes());
                nd[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&jobs[k].1);
                nd[PREFIX_LEN + N..].copy_from_slice(&jobs[k].2);
                let exp: [u8; N] = keccak256_on(KeccakBackend::Portable, &nd)[..N]
                    .try_into()
                    .unwrap();
                assert_eq!(got_nd[k], exp, "merkle_node_5x lane {k}");
            }

            // Zero-step chain boundary (`steps == 0`): `wots_sk_and_chain_2x` must return the
            // raw `SkWots` secret immediately, matching `wots_sk_and_chain_5x` and Portable.
            let mut sk0 = [0u8; 32 + PREFIX_LEN];
            sk0[..32].copy_from_slice(&seed);
            write_prefix(&mut sk0[32..], &p, 0x12, params.id, 9, 41, 0, 0, 0);
            let mut sk1 = sk0;
            write_prefix(&mut sk1[32..], &p, 0x12, params.id, 9, 42, 0, 0, 0);
            let sk_b0: [u64; 10] = absorb_single_block(&sk0)[..10].try_into().unwrap();
            let sk_b1: [u64; 10] = absorb_single_block(&sk1)[..10].try_into().unwrap();
            let mut ch0 = [0u8; 48];
            write_prefix(&mut ch0, &p, 0x04, params.id, 9, 41, 0, 0, 0);
            let mut ch1 = [0u8; 48];
            write_prefix(&mut ch1, &p, 0x04, params.id, 9, 42, 0, 0, 0);
            let ch_b0 = prefix_lanes6(&ch0);
            let ch_b1 = prefix_lanes6(&ch1);
            #[allow(unsafe_code)]
            let (z0, z1) = unsafe {
                crate::keccak::arm::wots_sk_and_chain_2x(&sk_b0, &sk_b1, &ch_b0, &ch_b1, 25, 32, 0)
            };
            #[allow(unsafe_code)]
            let z5 = unsafe { crate::keccak::arm::wots_sk_and_chain_5x(&sk_b0, &ch_b0, 25, 32, 0) };
            sk0[32 + 36..32 + 40].copy_from_slice(&25u32.to_be_bytes());
            sk1[32 + 36..32 + 40].copy_from_slice(&25u32.to_be_bytes());
            let exp_z0: [u8; N] = keccak256_on(KeccakBackend::Portable, &sk0)[..N]
                .try_into()
                .unwrap();
            let exp_z1: [u8; N] = keccak256_on(KeccakBackend::Portable, &sk1)[..N]
                .try_into()
                .unwrap();
            assert_eq!(z0, exp_z0, "wots_sk_and_chain_2x zero-step lane 0");
            assert_eq!(z1, exp_z1, "wots_sk_and_chain_2x zero-step lane 1");
            assert_eq!(z5[0], exp_z0, "wots_sk_and_chain_5x zero-step lane 0");
        }
    }

    #[test]
    fn digest_lane2_or_mask_rejects_unmasked_short_chains_mismatch() {
        for valid_sc in [0usize, 2] {
            let p = EvmParams {
                short_chains: valid_sc,
                ..TEST_EVM
            };
            let mask = p.digest_lane2_or_mask().to_le_bytes();
            let mut dw = [0u8; 32];
            dw[18] |= mask[2];
            dw[19] |= mask[3];
            let swar = swar_wots_sum_27(&dw);
            let extracted: u16 = extract_digits(p, &dw)[..p.l]
                .iter()
                .map(|&d| u16::from(d))
                .sum();
            assert_eq!(swar, extracted, "SWAR sum must match extracted digits");
        }
        for invalid_sc in [1usize, 3, 28] {
            let bad = EvmParams {
                short_chains: invalid_sc,
                ..TEST_EVM
            };
            assert!(
                std::panic::catch_unwind(|| bad.digest_lane2_or_mask()).is_err(),
                "digest_lane2_or_mask must fail closed for short_chains={invalid_sc}"
            );
        }
    }
}
