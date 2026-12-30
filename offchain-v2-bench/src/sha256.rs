// SPDX-License-Identifier: MIT
//! FIPS 180-4 SHA-256 on big-endian word blocks.
//!
//! Every hot path hands over whole 64-byte blocks as sixteen `u32` words, so
//! the ARMv8 kernel never swaps bytes. [`Backend::Portable`] runs the same
//! schedule in plain Rust and is the reference for the differential tests.

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_pointer_width = "64"
))]
mod arm;
#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_pointer_width = "64"
))]
mod arm18;

pub(crate) type State = [u32; 8];
/// One 64-byte block as sixteen big-endian words.
pub(crate) type Block = [u32; 16];

pub(crate) const IV: State = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Bit length of `B0 ‖ ADRS(12) ‖ value(20)`, the message of one WOTS chain step.
pub(crate) const CHAIN_BITS: u32 = 8 * (64 + 12 + 20);

/// Selects the SHA-256 compressor. Both produce identical bytes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Backend {
    /// ARMv8 SHA2 instructions when the CPU reports them, otherwise portable.
    #[default]
    Auto,
    /// Always the portable FIPS 180-4 compressor.
    Portable,
}

impl Backend {
    pub fn name(self) -> &'static str {
        if self.hardware() {
            "ARMv8 SHA2"
        } else {
            "portable Rust"
        }
    }

    #[inline]
    fn hardware(self) -> bool {
        self == Self::Auto && hardware_available()
    }
}

#[inline]
fn hardware_available() -> bool {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    {
        std::arch::is_aarch64_feature_detected!("sha2")
    }
    #[cfg(not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    )))]
    {
        false
    }
}

#[inline(always)]
fn round(work: &mut State, k: u32, w: u32) {
    let [a, b, c, d, e, f, g, h] = *work;
    let sigma1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
    let choose = (e & f) ^ (!e & g);
    let t1 = h
        .wrapping_add(sigma1)
        .wrapping_add(choose)
        .wrapping_add(k)
        .wrapping_add(w);
    let sigma0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
    let majority = (a & b) ^ (a & c) ^ (b & c);
    let t2 = sigma0.wrapping_add(majority);
    *work = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
}

fn schedule(block: &Block) -> [u32; 64] {
    let mut w = [0u32; 64];
    w[..16].copy_from_slice(block);
    for i in 16..64 {
        let x = w[i - 15];
        let y = w[i - 2];
        let sigma0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let sigma1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        w[i] = sigma1
            .wrapping_add(w[i - 7])
            .wrapping_add(sigma0)
            .wrapping_add(w[i - 16]);
    }
    w
}

fn add_words(mut chain: State, work: State) -> State {
    for (word, value) in chain.iter_mut().zip(work) {
        *word = word.wrapping_add(value);
    }
    chain
}

fn compress_portable(state: &mut State, block: &Block) {
    let w = schedule(block);
    let mut work = *state;
    for (k, w) in K.iter().zip(&w) {
        round(&mut work, *k, *w);
    }
    *state = add_words(*state, work);
}

/// One compression of `block` into `state`.
#[inline]
#[allow(unsafe_code)]
#[cfg_attr(
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    )),
    allow(unused_variables)
)]
pub(crate) fn compress(backend: Backend, state: &mut State, block: &Block) {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    if backend.hardware() {
        // SAFETY: The run-time detector confirmed SHA2 support on this CPU.
        unsafe { arm::compress_many(std::array::from_mut(state), std::array::from_ref(block)) };
        return;
    }
    compress_portable(state, block);
}

/// `LANES` independent compressions, interleaved on ARMv8 so the SHA units
/// stay busy while each lane waits on its own round dependency chain.
#[inline]
#[allow(unsafe_code)]
#[cfg_attr(
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    )),
    allow(unused_variables)
)]
pub(crate) fn compress_many<const LANES: usize>(
    backend: Backend,
    states: &mut [State; LANES],
    blocks: &[Block; LANES],
) {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    if backend.hardware() {
        // SAFETY: The run-time detector confirmed SHA2 support on this CPU.
        unsafe { arm::compress_many(states, blocks) };
        return;
    }
    for (state, block) in states.iter_mut().zip(blocks) {
        compress_portable(state, block);
    }
}

/// Working variables after the first eight rounds of a block whose first
/// eight words are fixed. Grinding loops reuse it for every counter.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Prefix8 {
    chain: State,
    work: State,
}

/// Runs rounds 0..8 of `block` from the chaining value `chain`.
pub(crate) fn prefix8(chain: &State, block: &Block) -> Prefix8 {
    let mut work = *chain;
    for (k, w) in K.iter().zip(block).take(8) {
        round(&mut work, *k, *w);
    }
    Prefix8 {
        chain: *chain,
        work,
    }
}

fn finish_portable(prefix: &Prefix8, block: &Block) -> State {
    let w = schedule(block);
    let mut work = prefix.work;
    for (k, w) in K.iter().zip(&w).skip(8) {
        round(&mut work, *k, *w);
    }
    add_words(prefix.chain, work)
}

/// Completes rounds 8..64 for `LANES` blocks that share `prefix`. The first
/// eight words of every block must equal the block given to [`prefix8`].
#[inline]
#[allow(unsafe_code)]
#[cfg_attr(
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    )),
    allow(unused_variables)
)]
pub(crate) fn finish_many<const LANES: usize>(
    backend: Backend,
    prefix: &Prefix8,
    blocks: &[Block; LANES],
) -> [State; LANES] {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    if backend.hardware() {
        // SAFETY: The run-time detector confirmed SHA2 support on this CPU.
        return unsafe { arm::finish_many(prefix, blocks) };
    }
    std::array::from_fn(|lane| finish_portable(prefix, &blocks[lane]))
}

/// Scans `count` (a multiple of 4) consecutive `ctrF` values in 4-lane ARMv8
/// SHA2 registers, calling `on_hit` whenever `state[7] & tail_mask == 0`.
#[inline]
#[allow(unsafe_code, clippy::too_many_arguments)]
pub(crate) fn ctr_f_scan_4x(
    backend: Backend,
    prefix: &Prefix8,
    template: &Block,
    first: u32,
    count: u32,
    tail_mask: u32,
    v2_top6_filter: bool,
    on_hit: &mut impl FnMut(u32, State) -> bool,
) -> (bool, u64) {
    assert!(count.is_multiple_of(4));
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    if backend.hardware() {
        // SAFETY: The run-time detector confirmed SHA2 support on this CPU.
        return unsafe {
            arm::ctr_f_scan_4x(
                prefix,
                template,
                first,
                count,
                tail_mask,
                v2_top6_filter,
                on_hit,
            )
        };
    }
    let _ = v2_top6_filter;
    let mut off = 0u32;
    let mut blocks = 0u64;
    while off < count {
        let base = first + off;
        let blks: [Block; 4] = std::array::from_fn(|lane| {
            let mut block = *template;
            block[11] = base + lane as u32;
            block
        });
        let states = finish_many(backend, prefix, &blks);
        blocks += 4;
        for (lane, state) in states.into_iter().enumerate() {
            if (state[7] & tail_mask) == 0 && on_hit(base + lane as u32, state) {
                return (true, blocks);
            }
        }
        off += 4;
    }
    (false, blocks)
}

/// Scans `count` (a multiple of 4) consecutive `ctrW` values in 4-lane ARMv8
/// SHA2 registers, OR-ing `state4_mask` into `state[4]` before calling `on_state`.
#[inline]
#[allow(unsafe_code, clippy::too_many_arguments)]
pub(crate) fn ctr_w_scan_4x(
    backend: Backend,
    prefix: &Prefix8,
    template: &Block,
    first: u32,
    count: u32,
    state4_mask: u32,
    swar_target_27: Option<u32>,
    on_state: &mut impl FnMut(u32, State) -> bool,
) -> (bool, u64) {
    assert!(count.is_multiple_of(4));
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    if backend.hardware() {
        // SAFETY: The run-time detector confirmed SHA2 support on this CPU.
        return unsafe {
            arm::ctr_w_scan_4x(
                prefix,
                template,
                first,
                count,
                state4_mask,
                swar_target_27,
                on_state,
            )
        };
    }
    let _ = swar_target_27;
    let mut off = 0u32;
    let mut blocks = 0u64;
    while off < count {
        let base = first + off;
        let blks: [Block; 4] = std::array::from_fn(|lane| {
            let mut block = *template;
            block[8] = ((base + lane as u32) << 8) | 0x80;
            block
        });
        let mut states = finish_many(backend, prefix, &blks);
        blocks += 4;
        for (lane, state) in states.iter_mut().enumerate() {
            state[4] |= state4_mask;
            if on_state(base + lane as u32, *state) {
                return (true, blocks);
            }
        }
        off += 4;
    }
    (false, blocks)
}

#[inline]
fn assert_chain_range(first_steps: &[u32], steps: u32) {
    let last = crate::params::WOTS_MAX_STEPS;
    assert!(steps <= last && first_steps.iter().all(|&start| start <= last - steps));
}

fn chains_at_portable<const LANES: usize>(
    midstate: &State,
    adrs: &[[u32; 3]; LANES],
    values: &mut [[u32; 5]; LANES],
    first_steps: &[u32; LANES],
    steps: u32,
) {
    assert_chain_range(first_steps, steps);
    for ((adrs, value), &first_step) in adrs.iter().zip(values.iter_mut()).zip(first_steps) {
        let mut block = [0u32; 16];
        block[..2].copy_from_slice(&adrs[..2]);
        block[8] = 0x8000_0000;
        block[15] = CHAIN_BITS;
        for step in first_step..first_step + steps {
            block[2] = adrs[2] | step;
            block[3..8].copy_from_slice(value);
            let mut state = *midstate;
            compress_portable(&mut state, &block);
            value.copy_from_slice(&state[..5]);
        }
    }
}

#[cfg(test)]
fn chains_portable<const LANES: usize>(
    midstate: &State,
    adrs: &[[u32; 3]; LANES],
    values: &mut [[u32; 5]; LANES],
    first_step: u32,
    steps: u32,
) {
    chains_at_portable(midstate, adrs, values, &[first_step; LANES], steps);
}

/// Advances `LANES` WOTS chains by `steps` steps with independent per-lane
/// starting steps `first_steps[lane]`.
#[inline]
#[allow(unsafe_code)]
#[cfg_attr(
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    )),
    allow(unused_variables)
)]
pub(crate) fn chains_at<const LANES: usize>(
    backend: Backend,
    midstate: &State,
    adrs: &[[u32; 3]; LANES],
    values: &mut [[u32; 5]; LANES],
    first_steps: &[u32; LANES],
    steps: u32,
) {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    if backend.hardware() {
        // SAFETY: The run-time detector confirmed SHA2 support on this CPU.
        unsafe { arm::chains_at(midstate, adrs, values, first_steps, steps) };
        return;
    }
    chains_at_portable(midstate, adrs, values, first_steps, steps);
}

/// Hashes adjacent child pairs into parents in 13-lane super-interleaved
/// batches when ARMv8 SHA2 is active. Returns the number of parents written.
#[inline]
#[allow(unsafe_code)]
#[cfg_attr(
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    )),
    allow(unused_variables)
)]
pub(crate) fn parents_13_hw(
    backend: Backend,
    midstate: &State,
    adrs_base: [u32; 3],
    first: u32,
    children: &[[u32; 5]],
    parents: &mut [[u32; 5]],
) -> usize {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    if backend.hardware() && parents.len() >= 13 {
        // SAFETY: The run-time detector confirmed SHA2 support on this CPU.
        return unsafe { arm::parents_13(midstate, adrs_base, first, children, parents) };
    }
    0
}

/// Walks the `>= 13` longest WOTS+C chains in `queue[..*qlen]` using the
/// 13-lane super-interleaved ARMv8 SHA2 + Scalar kernel when hardware SHA2
/// is active. Returns the number of SHA-256 blocks executed (0 if fallback).
#[inline]
#[allow(unsafe_code)]
#[cfg_attr(
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    )),
    allow(unused_variables)
)]
pub(crate) fn walk_chains_lpt13_hw(
    backend: Backend,
    midstate: &State,
    adrs_all: &[[u32; 3]],
    values: &mut [[u32; 5]],
    queue: &mut [(usize, u8, u8)],
    qlen: &mut usize,
) -> u64 {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    if backend.hardware() && *qlen >= 13 {
        // SAFETY: The run-time detector confirmed SHA2 support on this CPU.
        return unsafe { arm::walk_chains_lpt13(midstate, adrs_all, values, queue, qlen) };
    }
    0
}

/// Advances 13 WOTS chains in parallel using the 13-lane super-interleaved
/// ARMv8 SHA2 + Scalar kernel when hardware SHA2 is active.
#[cfg(test)]
#[inline]
#[allow(unsafe_code)]
#[cfg_attr(
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    )),
    allow(unused_variables)
)]
pub(crate) fn chains_at_13_hw(
    backend: Backend,
    midstate: &State,
    adrs: &[[u32; 3]; 13],
    values: &mut [[u32; 5]; 13],
    first_steps: &[u32; 13],
    steps: u32,
) -> bool {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    if backend.hardware() {
        // SAFETY: The run-time detector confirmed SHA2 support on this CPU.
        unsafe { arm::chains_at_13(midstate, adrs, values, first_steps, steps) };
        return true;
    }
    false
}

/// Advances `LANES` WOTS chains by `steps` steps starting at `first_step`.
///
/// Step `j` hashes `ADRS(step = j) ‖ value` from `midstate` and keeps the
/// first five output words. `adrs[lane]` holds the three ADRS words with a
/// zero step byte, and `first_step + steps` must be at most 63.
#[inline]
#[allow(unsafe_code)]
#[cfg_attr(
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    )),
    allow(unused_variables)
)]
pub(crate) fn chains<const LANES: usize>(
    backend: Backend,
    midstate: &State,
    adrs: &[[u32; 3]; LANES],
    values: &mut [[u32; 5]; LANES],
    first_step: u32,
    steps: u32,
) {
    chains_at(backend, midstate, adrs, values, &[first_step; LANES], steps);
}

/// Fused 4-lane `SkWots` + WOTS+C chain walk for four adjacent XMSS leaves.
/// Returns `true` if handled in hardware, `false` to fall back to generic path.
#[inline]
#[allow(unsafe_code, clippy::too_many_arguments)]
#[cfg_attr(
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    )),
    allow(unused_variables)
)]
pub(crate) fn wots_endpoints_4x_hw(
    backend: Backend,
    midstate: &State,
    sk_adrs: &[[u32; 3]; 4],
    ch_adrs: &[[u32; 3]; 4],
    seed: &[u32; 8],
    l: usize,
    short_chains: usize,
    w: u32,
    out: &mut [[[u32; 5]; 27]; 4],
) -> bool {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    if backend.hardware() {
        // SAFETY: The run-time detector confirmed SHA2 support on this CPU.
        unsafe {
            arm::wots_endpoints_4x(midstate, sk_adrs, ch_adrs, seed, l, short_chains, w, out);
        }
        return true;
    }
    false
}

/// Streaming 18-leaf `SkWots` + WOTS+C chain walk + `WOTS_PK` compression.
/// Returns `true` if handled in hardware, `false` to fall back to generic path.
#[inline]
#[allow(unsafe_code, clippy::too_many_arguments)]
#[cfg_attr(
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    )),
    allow(unused_variables)
)]
pub(crate) fn wots_public_key_18x_hw(
    backend: Backend,
    midstate: &State,
    sk_adrs: &[[u32; 3]; 18],
    ch_adrs: &[[u32; 3]; 18],
    pk_adrs: &[[u32; 3]; 18],
    seed: &[u32; 8],
    l: usize,
    short_chains: usize,
    w: u32,
    out: &mut [[u32; 5]; 18],
) -> bool {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    if backend.hardware() {
        // SAFETY: The run-time detector confirmed SHA2 support on this CPU.
        unsafe {
            arm::wots_public_key_18x(
                midstate,
                sk_adrs,
                ch_adrs,
                pk_adrs,
                seed,
                l,
                short_chains,
                w,
                out,
            );
        }
        return true;
    }
    false
}

/// 13-lane super-interleaved SHA-256 compression sharing one `midstate`.
#[inline]
#[allow(unsafe_code)]
#[cfg_attr(
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    )),
    allow(unused_variables)
)]
pub(crate) fn compress_13x_hw(
    backend: Backend,
    midstate: &State,
    blocks: &[Block; 13],
    out: &mut [State; 13],
) -> bool {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    if backend.hardware() {
        // SAFETY: The run-time detector confirmed SHA2 support on this CPU.
        unsafe { arm::compress_13x_fine_asm(midstate, blocks, out) };
        return true;
    }
    false
}

/// Fused 4-lane `SkPors` + `PorsLeaf` batch when ARMv8 SHA2 is active.
/// Returns `true` if handled in hardware, `false` to fall back to generic path.
#[inline]
#[allow(unsafe_code)]
#[cfg_attr(
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    )),
    allow(unused_variables)
)]
pub(crate) fn pors_leaves_4x_hw(
    backend: Backend,
    midstate: &State,
    sk_adrs_base: [u32; 3],
    lf_adrs_base: [u32; 3],
    seed: &[u32; 8],
    first_leaf: u32,
    out: &mut [[u32; 5]],
) -> bool {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    if backend.hardware() && out.len().is_multiple_of(4) {
        // SAFETY: The run-time detector confirmed SHA2 support on this CPU.
        unsafe {
            arm::pors_leaves_4x(midstate, sk_adrs_base, lf_adrs_base, seed, first_leaf, out);
        }
        return true;
    }
    false
}

pub(crate) fn words(bytes: &[u8; 64]) -> Block {
    let mut block = [0u32; 16];
    for (word, chunk) in block.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*chunk);
    }
    block
}

pub(crate) fn state_bytes(state: &State) -> [u8; 32] {
    let mut output = [0u8; 32];
    for (chunk, word) in output.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *chunk = word.to_be_bytes();
    }
    output
}

/// Absorbs `input` with FIPS 180-4 padding into `state`, which has already
/// consumed `absorbed` bytes (a multiple of 64). Returns the final state and
/// the number of compressions.
pub(crate) fn absorb(
    backend: Backend,
    mut state: State,
    absorbed: usize,
    input: &[u8],
) -> (State, u64) {
    debug_assert_eq!(absorbed % 64, 0);
    let mut count = 0;
    let (full, tail) = input.as_chunks::<64>();
    for bytes in full {
        compress(backend, &mut state, &words(bytes));
        count += 1;
    }
    let mut last = [0u8; 64];
    last[..tail.len()].copy_from_slice(tail);
    last[tail.len()] = 0x80;
    if tail.len() >= 56 {
        compress(backend, &mut state, &words(&last));
        count += 1;
        last = [0u8; 64];
    }
    let bits = 8 * (absorbed + input.len()) as u64;
    last[56..].copy_from_slice(&bits.to_be_bytes());
    compress(backend, &mut state, &words(&last));
    (state, count + 1)
}

/// Plain SHA-256 of `input`.
#[cfg(test)]
pub(crate) fn digest(backend: Backend, input: &[u8]) -> [u8; 32] {
    state_bytes(&absorb(backend, IV, 0, input).0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn blocks(len: usize) -> u64 {
        (len / 64) as u64 + 1 + (len % 64 >= 56) as u64
    }

    fn xorshift(seed: u32) -> impl FnMut() -> u32 {
        let mut x = seed;
        move || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        }
    }

    #[test]
    fn nist_known_answers() {
        // NIST CAVP SHA256ShortMsg (0 bits) and the NIST SHA-256 examples.
        let million = vec![b'a'; 1_000_000];
        let cases: [(&[u8], &str); 4] = [
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                &million,
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            ),
        ];
        for (input, expected) in cases {
            for backend in [Backend::Auto, Backend::Portable] {
                let hex: String = digest(backend, input)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                assert_eq!(hex, expected, "{backend:?}");
            }
        }
    }

    #[test]
    fn differential_blocks_and_padding() {
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_pointer_width = "64",
            target_feature = "sha2"
        ))]
        assert!(Backend::Auto.hardware());
        assert!(!Backend::Portable.hardware());
        let mut next = xorshift(0x7bb5_32df);
        for length in 0..=1024usize {
            let block: Block = std::array::from_fn(|_| next());
            let mut reference: State = std::array::from_fn(|_| next());
            let mut selected = reference;
            compress_portable(&mut reference, &block);
            compress(Backend::Auto, &mut selected, &block);
            assert_eq!(reference, selected, "compression case {length}");

            let input: Vec<u8> = (0..length).map(|_| next() as u8).collect();
            let (expected, count) = absorb(Backend::Portable, IV, 0, &input);
            assert_eq!(count, blocks(length), "length {length}");
            assert_eq!(
                absorb(Backend::Auto, IV, 0, &input),
                (expected, count),
                "length {length}"
            );
        }
    }

    #[test]
    fn interleaved_lanes_match_portable() {
        fn check<const LANES: usize>(next: &mut dyn FnMut() -> u32) {
            let blocks: [Block; LANES] = std::array::from_fn(|_| std::array::from_fn(|_| next()));
            let states: [State; LANES] = std::array::from_fn(|_| std::array::from_fn(|_| next()));
            let mut expected = states;
            for (state, block) in expected.iter_mut().zip(&blocks) {
                compress_portable(state, block);
            }
            for backend in [Backend::Auto, Backend::Portable] {
                let mut selected = states;
                compress_many(backend, &mut selected, &blocks);
                assert_eq!(selected, expected, "{LANES} lanes on {backend:?}");
            }
        }
        let mut next = xorshift(0x1234_5678);
        for _ in 0..64 {
            check::<1>(&mut next);
            check::<2>(&mut next);
            check::<3>(&mut next);
            check::<4>(&mut next);
        }
    }

    #[test]
    fn eight_round_prefix_matches_full_compression() {
        let mut next = xorshift(0x0bad_cafe);
        for _ in 0..64 {
            let chain: State = std::array::from_fn(|_| next());
            let base: Block = std::array::from_fn(|_| next());
            let prefix = prefix8(&chain, &base);
            let blocks: [Block; 4] = std::array::from_fn(|_| {
                let mut block = base;
                for word in &mut block[8..] {
                    *word = next();
                }
                block
            });
            let expected = blocks.map(|block| {
                let mut state = chain;
                compress_portable(&mut state, &block);
                state
            });
            for backend in [Backend::Auto, Backend::Portable] {
                assert_eq!(finish_many(backend, &prefix, &blocks), expected);
                let single = finish_many(backend, &prefix, &[blocks[2]]);
                assert_eq!(single, [expected[2]]);
            }
        }
    }

    fn invalid_chain_step(backend: Backend) {
        chains(backend, &[0; 8], &[[0; 3]; 4], &mut [[0; 5]; 4], 62, 2);
    }

    #[test]
    #[should_panic]
    fn portable_chain_rejects_step_64() {
        invalid_chain_step(Backend::Portable);
    }

    #[test]
    #[should_panic]
    fn selected_chain_rejects_step_64() {
        invalid_chain_step(Backend::Auto);
    }

    #[test]
    fn chain_kernel_matches_portable_steps() {
        fn check<const LANES: usize>(next: &mut dyn FnMut() -> u32) {
            let midstate: State = std::array::from_fn(|_| next());
            let adrs: [[u32; 3]; LANES] = std::array::from_fn(|_| [next(), next(), next() & !0xff]);
            let start: [[u32; 5]; LANES] = std::array::from_fn(|_| std::array::from_fn(|_| next()));
            for (first_step, steps) in
                [(0, 0), (0, 1), (0, 63), (17, 46), (61, 1), (62, 1), (63, 0)]
            {
                let mut expected = start;
                chains_portable(&midstate, &adrs, &mut expected, first_step, steps);
                let mut selected = start;
                chains(
                    Backend::Auto,
                    &midstate,
                    &adrs,
                    &mut selected,
                    first_step,
                    steps,
                );
                assert_eq!(selected, expected, "{LANES} lanes, {first_step}+{steps}");
            }

            // One portable step is one ordinary compression of the padded
            // 96-byte message `B0 ‖ ADRS ‖ value`.
            let mut block = [0u32; 16];
            block[..3].copy_from_slice(&[adrs[0][0], adrs[0][1], adrs[0][2] | 5]);
            block[3..8].copy_from_slice(&start[0]);
            block[8] = 0x8000_0000;
            block[15] = CHAIN_BITS;
            let mut state = midstate;
            compress_portable(&mut state, &block);
            let mut stepped = [start[0]];
            chains_portable(&midstate, &[adrs[0]], &mut stepped, 5, 1);
            assert_eq!(stepped[0][..], state[..5]);

            // Heterogeneous per-lane starting steps match portable reference.
            let starts: [u32; LANES] = std::array::from_fn(|i| (7 * i as u32 + 3) % 50);
            let mut mixed_auto = start;
            let mut mixed_port = start;
            chains_at(
                Backend::Auto,
                &midstate,
                &adrs,
                &mut mixed_auto,
                &starts,
                11,
            );
            chains_at_portable(&midstate, &adrs, &mut mixed_port, &starts, 11);
            assert_eq!(mixed_auto, mixed_port);
        }
        let mut next = xorshift(0x5eed_1e55);
        for _ in 0..8 {
            check::<1>(&mut next);
            check::<2>(&mut next);
            check::<3>(&mut next);
            check::<4>(&mut next);
        }
    }

    #[test]
    fn in_asm_v2_ctr_f_and_ctr_w_filters_match_portable() {
        let mut next = xorshift(0x2026_1228);
        let chain: State = std::array::from_fn(|_| next());
        let mut tmpl_f: Block = std::array::from_fn(|_| next());
        tmpl_f[11] = 0;
        let pref_f = prefix8(&chain, &tmpl_f);

        let mut port_all = Vec::new();
        let (_, pb_f) = ctr_f_scan_4x(
            Backend::Portable,
            &pref_f,
            &tmpl_f,
            0,
            4096,
            0x3,
            true,
            &mut |c, st| {
                port_all.push((c, st));
                false
            },
        );
        let port_filtered: Vec<_> = port_all
            .iter()
            .copied()
            .filter(|(_, st)| {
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
            })
            .collect();
        let mut auto_hits = Vec::new();
        let (_, ab_f) = ctr_f_scan_4x(
            Backend::Auto,
            &pref_f,
            &tmpl_f,
            0,
            4096,
            0x3,
            true,
            &mut |c, st| {
                auto_hits.push((c, st));
                false
            },
        );
        assert_eq!(pb_f, 4096);
        assert_eq!(ab_f, 4096);
        if Backend::Auto.hardware() {
            assert_eq!(auto_hits, port_filtered, "ctr_f_scan_4x V2 filter parity");
            // Non-vacuous: z=2 admits ~1024 hits out of 4096, while top6_auth_lb <= 130 keeps < 200.
            assert!(port_all.len() > 800 && !auto_hits.is_empty() && auto_hits.len() < 200);
        } else {
            assert_eq!(auto_hits, port_all);
        }

        // Also check ctr_w_scan_4x SWAR 27-digit sum filter with short_chains=2 mask.
        let mut tmpl_w: Block = std::array::from_fn(|_| next());
        tmpl_w[8] = 0x80;
        let pref_w = prefix8(&chain, &tmpl_w);
        let s4_mask = 0x0000_0208u32;
        let target_sum = 882u32;
        let mut port_w_all = Vec::new();
        let (_, pb_w) = ctr_w_scan_4x(
            Backend::Portable,
            &pref_w,
            &tmpl_w,
            0,
            4096,
            s4_mask,
            Some(target_sum),
            &mut |c, st| {
                port_w_all.push((c, st));
                false
            },
        );
        let port_w_filtered: Vec<_> = port_w_all
            .iter()
            .copied()
            .filter(|(_, st)| {
                let mut bytes = [0u8; 32];
                for (i, w) in st.iter().enumerate() {
                    bytes[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
                }
                let mut sum = 0u32;
                for i in 0..27usize {
                    let bit = 6 * i;
                    let byte = bit / 8;
                    let shift = bit % 8;
                    let word = u16::from_be_bytes([bytes[byte], bytes[byte + 1]]);
                    sum += u32::from((word >> (10 - shift)) & 63);
                }
                sum == target_sum
            })
            .collect();
        let mut auto_w = Vec::new();
        let (_, ab_w) = ctr_w_scan_4x(
            Backend::Auto,
            &pref_w,
            &tmpl_w,
            0,
            4096,
            s4_mask,
            Some(target_sum),
            &mut |c, st| {
                auto_w.push((c, st));
                false
            },
        );
        assert_eq!(pb_w, 4096);
        assert_eq!(ab_w, 4096);
        if Backend::Auto.hardware() {
            assert_eq!(
                auto_w, port_w_filtered,
                "ctr_w_scan_4x SWAR sum filter parity"
            );
            assert!(port_w_all.len() == 4096 && !auto_w.is_empty() && auto_w.len() < 100);
        } else {
            assert_eq!(auto_w, port_w_all);
        }
    }

    #[test]
    fn super_interleaved_13x_kernels_match_portable() {
        let mut next = xorshift(0x1313_2026);
        let mid: State = std::array::from_fn(|_| next());
        let seed: [u32; 8] = std::array::from_fn(|_| next());

        // 1. chains_at_13_hw vs portable
        let adrs13: [[u32; 3]; 13] = std::array::from_fn(|i| [next(), next(), (i as u32) << 16]);
        let mut starts13: [u32; 13] = std::array::from_fn(|i| (i as u32 * 3) % 40);
        starts13[12] = 44;
        let init13: [[u32; 5]; 13] = std::array::from_fn(|_| std::array::from_fn(|_| next()));
        let mut got13 = init13;
        let mut exp13 = init13;
        chains_at_portable(&mid, &adrs13, &mut exp13, &starts13, 19);
        let used_hardware =
            chains_at_13_hw(Backend::Auto, &mid, &adrs13, &mut got13, &starts13, 19);
        assert_eq!(used_hardware, Backend::Auto.hardware());
        if used_hardware {
            assert_eq!(got13, exp13, "chains_at_13_hw parity");
        }

        // 2. PORS leaf parity with a 4-lane tail, without a tail, and with only 4-lane batches.
        let sk_base = [0x1100_0000, 0x0001_0000, 0];
        let lf_base = [0x0100_0000, 0x0001_0000, 0];
        let exp_leaves: [[u32; 5]; 64] = std::array::from_fn(|i| {
            const SEED_BITS: u32 = 8 * (64 + 12 + 32);
            let idx = 128 + i as u32;
            let mut sb = [0u32; 16];
            sb[0] = sk_base[0];
            sb[1] = sk_base[1] | (idx >> 16);
            sb[2] = sk_base[2] | ((idx & 0xffff) << 16);
            sb[3..11].copy_from_slice(&seed);
            sb[11] = 0x8000_0000;
            sb[15] = SEED_BITS;
            let mut st = mid;
            compress_portable(&mut st, &sb);
            let mut lb = [0u32; 16];
            lb[0] = lf_base[0];
            lb[1] = lf_base[1] | (idx >> 16);
            lb[2] = lf_base[2] | ((idx & 0xffff) << 16);
            lb[3..8].copy_from_slice(&st[..5]);
            lb[8] = 0x8000_0000;
            lb[15] = CHAIN_BITS;
            let mut lf_st = mid;
            compress_portable(&mut lf_st, &lb);
            lf_st[..5].try_into().unwrap()
        });
        for len in [64, 52, 4, 16] {
            let mut got_leaves = [[0u32; 5]; 64];
            let used_hardware = pors_leaves_4x_hw(
                Backend::Auto,
                &mid,
                sk_base,
                lf_base,
                &seed,
                128,
                &mut got_leaves[..len],
            );
            assert_eq!(used_hardware, Backend::Auto.hardware(), "leaf count {len}");
            if used_hardware {
                assert_eq!(got_leaves[..len], exp_leaves[..len], "leaf count {len}");
            }
        }
        assert!(!pors_leaves_4x_hw(
            Backend::Auto,
            &mid,
            sk_base,
            lf_base,
            &seed,
            128,
            &mut [[0u32; 5]; 5],
        ));

        // 3. wots_endpoints_4x_hw for both short_chains = 2 and short_chains = 0
        let sk_adrs: [[u32; 3]; 4] = std::array::from_fn(|l| [0x1200_0000, l as u32, 0]);
        let ch_adrs: [[u32; 3]; 4] = std::array::from_fn(|l| [0x0400_0000, l as u32, 0]);
        for short_chains in [2usize, 0] {
            let mut got_ep = [[[0u32; 5]; 27]; 4];
            if wots_endpoints_4x_hw(
                Backend::Auto,
                &mid,
                &sk_adrs,
                &ch_adrs,
                &seed,
                27,
                short_chains,
                64,
                &mut got_ep,
            ) {
                const SEED_BITS: u32 = 8 * (64 + 12 + 32);
                let short_from = 27 - short_chains;
                for (lane, lane_ep) in got_ep.iter().enumerate() {
                    for (cidx, actual) in lane_ep.iter().enumerate() {
                        let start = if cidx >= short_from { 32u32 } else { 0 };
                        let steps = 63 - start;
                        let mut sb = [0u32; 16];
                        sb[0] = sk_adrs[lane][0];
                        sb[1] = sk_adrs[lane][1];
                        sb[2] = sk_adrs[lane][2] | ((cidx as u32) << 16);
                        sb[3..11].copy_from_slice(&seed);
                        sb[11] = 0x8000_0000;
                        sb[15] = SEED_BITS;
                        let mut st = mid;
                        compress_portable(&mut st, &sb);
                        let mut val = [[st[0], st[1], st[2], st[3], st[4]]];
                        let ca = [[
                            ch_adrs[lane][0],
                            ch_adrs[lane][1],
                            ch_adrs[lane][2] | ((cidx as u32) << 16),
                        ]];
                        chains_at_portable(&mid, &ca, &mut val, &[start], steps);
                        assert_eq!(
                            *actual, val[0],
                            "wots_endpoints_4x_hw short={short_chains} lane={lane} chain={cidx}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn super_interleaved_18x_kernels_match_portable() {
        let mut next = xorshift(0x1818_2026);
        let mid: State = std::array::from_fn(|_| next());
        let seed: [u32; 8] = std::array::from_fn(|_| next());

        // 1. compress_13x_hw parity against portable
        let blks13: [Block; 13] = std::array::from_fn(|_| std::array::from_fn(|_| next()));
        let mut got13 = [[0u32; 8]; 13];
        let mut exp13 = [mid; 13];
        for (st, blk) in exp13.iter_mut().zip(&blks13) {
            compress_portable(st, blk);
        }
        let used_hw13 = compress_13x_hw(Backend::Auto, &mid, &blks13, &mut got13);
        assert_eq!(used_hw13, Backend::Auto.hardware());
        if used_hw13 {
            assert_eq!(got13, exp13, "compress_13x_hw parity");
        }

        // 2. wots_public_key_18x_hw for both short_chains = 2 and short_chains = 0
        let sk_adrs: [[u32; 3]; 18] = std::array::from_fn(|l| [0x1200_0000, l as u32, 0]);
        let ch_adrs: [[u32; 3]; 18] = std::array::from_fn(|l| [0x0400_0000, l as u32, 0]);
        let pk_adrs: [[u32; 3]; 18] = std::array::from_fn(|l| [0x0500_0000, l as u32, 0]);
        for short_chains in [2usize, 0] {
            let mut got_pk = [[0u32; 5]; 18];
            let used_hw = wots_public_key_18x_hw(
                Backend::Auto,
                &mid,
                &sk_adrs,
                &ch_adrs,
                &pk_adrs,
                &seed,
                27,
                short_chains,
                64,
                &mut got_pk,
            );
            assert_eq!(used_hw, Backend::Auto.hardware());
            if used_hw {
                const SEED_BITS: u32 = 8 * (64 + 12 + 32);
                let short_from = 27 - short_chains;
                let body: usize = 3 + 5 * 27;
                let blocks = (body + 3).div_ceil(16);
                let total_bits = 32 * (16 + body) as u32;
                for (lane, actual) in got_pk.iter().enumerate() {
                    let mut words = [0u32; 16 * 9];
                    words[..3].copy_from_slice(&pk_adrs[lane]);
                    for cidx in 0..27 {
                        let start = if cidx >= short_from { 32u32 } else { 0 };
                        let steps = 63 - start;
                        let mut sb = [0u32; 16];
                        sb[0] = sk_adrs[lane][0];
                        sb[1] = sk_adrs[lane][1];
                        sb[2] = sk_adrs[lane][2] | ((cidx as u32) << 16);
                        sb[3..11].copy_from_slice(&seed);
                        sb[11] = 0x8000_0000;
                        sb[15] = SEED_BITS;
                        let mut st = mid;
                        compress_portable(&mut st, &sb);
                        let mut val = [[st[0], st[1], st[2], st[3], st[4]]];
                        let ca = [[
                            ch_adrs[lane][0],
                            ch_adrs[lane][1],
                            ch_adrs[lane][2] | ((cidx as u32) << 16),
                        ]];
                        chains_at_portable(&mid, &ca, &mut val, &[start], steps);
                        let off = 3 + 5 * cidx;
                        words[off..off + 5].copy_from_slice(&val[0]);
                    }
                    words[body] = 0x8000_0000;
                    words[16 * blocks - 1] = total_bits;
                    let mut pk_st = mid;
                    for blk in words[..16 * blocks].as_chunks::<16>().0 {
                        compress_portable(&mut pk_st, blk);
                    }
                    assert_eq!(
                        *actual,
                        pk_st[..5],
                        "wots_public_key_18x_hw short={short_chains} lane={lane}"
                    );
                }
            }
        }

        // 3. parents_13_hw across batch boundaries and mixed tails.
        const TWO_NODE_BITS: u32 = 8 * (64 + 12 + 40);
        let adrs_base = [0x0200_0000, 0x0003_0000, 0x0000_0500];
        let children: [[u32; 5]; 80] = std::array::from_fn(|_| std::array::from_fn(|_| next()));
        for n_par in [0, 12, 13, 17, 18, 31, 36, 40] {
            let mut got = [[0u32; 5]; 40];
            let done = parents_13_hw(
                Backend::Auto,
                &mid,
                adrs_base,
                100,
                &children[..2 * n_par],
                &mut got[..n_par],
            );
            if Backend::Auto.hardware() {
                let expected_done = (n_par / 18) * 18 + usize::from((n_par % 18) >= 13) * 13;
                assert_eq!(done, expected_done, "parents_13_hw count for {n_par}");
                for i in 0..done {
                    let idx = 100 + i as u32;
                    let mut blk = [0u32; 16];
                    blk[0] = adrs_base[0];
                    blk[1] = adrs_base[1] | (idx >> 16);
                    blk[2] = adrs_base[2] | ((idx & 0xffff) << 16);
                    blk[3..8].copy_from_slice(&children[2 * i]);
                    blk[8..13].copy_from_slice(&children[2 * i + 1]);
                    blk[13] = 0x8000_0000;
                    blk[15] = TWO_NODE_BITS;
                    let mut st = mid;
                    compress_portable(&mut st, &blk);
                    assert_eq!(got[i], st[..5], "parents_13_hw node {i} of {n_par}");
                }
            } else {
                assert_eq!(done, 0);
            }
            assert!(got[done..].iter().all(|node| *node == [0; 5]));
        }

        // 4. ctr_f_scan_4x and ctr_w_scan_4x with mixed batches and early stops.
        let mut tpl_f: Block = std::array::from_fn(|_| next());
        tpl_f[11] = 0;
        let p8_f = prefix8(&mid, &tpl_f);
        for count in [0u32, 4, 36, 40, 52, 72, 108] {
            let mut hw_hits = Vec::new();
            let mut ref_hits = Vec::new();
            let (f_hw, b_hw) = ctr_f_scan_4x(
                Backend::Auto,
                &p8_f,
                &tpl_f,
                7,
                count,
                0,
                false,
                &mut |c, s| {
                    hw_hits.push((c, s));
                    false
                },
            );
            let (f_ref, b_ref) = ctr_f_scan_4x(
                Backend::Portable,
                &p8_f,
                &tpl_f,
                7,
                count,
                0,
                false,
                &mut |c, s| {
                    ref_hits.push((c, s));
                    false
                },
            );
            assert_eq!((f_ref, b_ref), (false, u64::from(count)));
            assert_eq!((f_hw, b_hw), (f_ref, b_ref), "ctrF count={count}");
            assert_eq!(hw_hits, ref_hits, "ctrF hits count={count}");
            if count == 52 {
                for stop_at in [1, 2] {
                    let mut hits = Vec::new();
                    let stopped = ctr_f_scan_4x(
                        Backend::Auto,
                        &p8_f,
                        &tpl_f,
                        7,
                        count,
                        0,
                        false,
                        &mut |c, s| {
                            hits.push((c, s));
                            hits.len() == stop_at
                        },
                    );
                    assert_eq!(
                        stopped,
                        (true, if Backend::Auto.hardware() { 18 } else { 4 })
                    );
                    assert_eq!(hits, ref_hits[..stop_at]);
                }
            }
        }

        // SHA-256 of 32 zero bytes followed by a three-byte counter.
        // This fixture hits at offsets 4 and 12, then 39 and 40 in the tail.
        let mut tpl_w = [0; 16];
        tpl_w[8] = 0x80;
        tpl_w[15] = 35 * 8;
        let p8_w = prefix8(&IV, &tpl_w);
        let first = 1234;
        let s4_mask = 0x0000_0208;
        let tgt = 923;
        let hardware = Backend::Auto.hardware();
        for count in [0u32, 4, 36, 40, 52, 72, 108] {
            let mut hw_hits = Vec::new();
            let mut ref_hits = Vec::new();
            let (w_hw, bw_hw) = ctr_w_scan_4x(
                Backend::Auto,
                &p8_w,
                &tpl_w,
                first,
                count,
                s4_mask,
                Some(tgt),
                &mut |c, s| {
                    if hardware || crate::wots::digit_sum(&s, 27) == tgt {
                        hw_hits.push((c, s));
                    }
                    false
                },
            );
            let (w_ref, bw_ref) = ctr_w_scan_4x(
                Backend::Portable,
                &p8_w,
                &tpl_w,
                first,
                count,
                s4_mask,
                Some(tgt),
                &mut |c, s| {
                    if crate::wots::digit_sum(&s, 27) == tgt {
                        ref_hits.push((c, s));
                    }
                    false
                },
            );
            assert_eq!((w_ref, bw_ref), (false, u64::from(count)));
            assert_eq!((w_hw, bw_hw), (w_ref, bw_ref), "ctrW count={count}");
            assert_eq!(hw_hits, ref_hits, "ctrW hits count={count}");
            if count >= 36 {
                assert!(!hw_hits.is_empty());
            }
            if count == 52 {
                assert_eq!(
                    ref_hits
                        .iter()
                        .map(|(ctr, _)| ctr - first)
                        .collect::<Vec<_>>(),
                    [4, 12, 39, 40]
                );
                for (stop_at, portable_blocks) in [(1, 8), (2, 16)] {
                    let mut hits = Vec::new();
                    let stopped = ctr_w_scan_4x(
                        Backend::Auto,
                        &p8_w,
                        &tpl_w,
                        first,
                        count,
                        s4_mask,
                        Some(tgt),
                        &mut |c, s| {
                            if hardware || crate::wots::digit_sum(&s, 27) == tgt {
                                hits.push((c, s));
                            }
                            hits.len() == stop_at
                        },
                    );
                    assert_eq!(stopped, (true, if hardware { 18 } else { portable_blocks }));
                    assert_eq!(hits, ref_hits[..stop_at]);
                }
            }
        }
    }
}
