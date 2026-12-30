// SPDX-License-Identifier: MIT
//! WOTS+C base-64 chains (SPEC §4.3 and §4.5) on the single-block layout.

use crate::layout::{
    Adrs, Domain, KeyContext, N, Node, block_seed, node_bytes, node_from_bytes, node_of,
};
use crate::parallel;
#[cfg(test)]
use crate::parallel::BATCH;
use crate::params::{CTR_W_MAX, MAX_L, Params};
use crate::sha256::{self, Block, State};
use crate::{Error, HashCounter, Signer};

type Digits = [u8; MAX_L];

/// Bit length of `B0 ‖ ADRS ‖ root ‖ ctrW`.
const DIGEST_BITS: u32 = 8 * (64 + 12 + 20 + 3);
const PK_MAX_BLOCKS: usize = (3 + 5 * MAX_L + 3).div_ceil(16);

/// Base-64 digits `a_i = (dw >> (250 − 6i)) & 63`, with bit 5 forced on
/// trailing short chains (`params.short_chains()`).
pub(crate) fn digits(params: &Params, dw: &[u8; 32]) -> Digits {
    let mut digits = [0; MAX_L];
    let short_from = params.l - params.short_chains();
    for (i, digit) in digits[..params.l].iter_mut().enumerate() {
        let bit = 6 * i;
        let byte = bit / 8;
        let word = u16::from_be_bytes([dw[byte], dw[byte + 1]]);
        let mut d = ((word >> (10 - bit % 8)) & 63) as u8;
        if i >= short_from {
            d |= params.w / 2;
        }
        *digit = d;
    }
    digits
}

/// Sum of the sixteen 6-bit digits in the low 96 bits of `x`.
#[inline]
fn sum16(x: u128) -> u32 {
    // Eight 12-bit lanes, each selecting one 6-bit digit.
    const DIGIT: u128 = 0x03f0_3f03_f03f_03f0_3f03_f03f;
    const LANES: u128 = 0x0010_0100_1001_0010_0100_1001;
    // Each lane now holds the sum of two digits (at most 126). Multiplying by
    // the lane ones adds all eight lanes into the top lane without carries.
    let pairs = (x & DIGIT) + ((x >> 6) & DIGIT);
    ((pairs.wrapping_mul(LANES) >> 84) & 0xfff) as u32
}

/// Sum of the first `l` base-64 digits of a digest state. The grinding loop
/// uses it to reject a counter without materializing the digits.
#[inline]
pub(crate) fn digit_sum(state: &State, l: usize) -> u32 {
    let pack =
        |a: u32, b: u32, c: u32| (u128::from(a) << 64) | (u128::from(b) << 32) | u128::from(c);
    // Keeps the `count` most significant digits of a 16-digit group.
    let keep = |x: u128, count: usize| x & !((1u128 << (6 * (16 - count))) - 1);
    let mut sum = sum16(keep(pack(state[0], state[1], state[2]), l.min(16)));
    if l > 16 {
        sum += sum16(keep(pack(state[3], state[4], state[5]), l - 16));
    }
    sum
}

/// Counts 63s among the first 162 bits of a big-endian WOTS+C digest.
#[inline]
pub(crate) fn top_digit_count_27([w0, w1, w2]: [u64; 3]) -> usize {
    let count = |x: u128| {
        const ONES: u128 = 0x0410_4104_1041_0410_4104_1041;
        let triples = x & (x >> 3);
        (triples & (triples >> 1) & (triples >> 2) & ONES).count_ones() as usize
    };
    let first = (u128::from(w0) << 32) | u128::from(w1 >> 32);
    let last = (u128::from(w1 as u32) << 34) | u128::from(w2 >> 30);
    count(first) + count(last)
}

#[inline]
fn within_top_digit_cap(params: Params, state: &State) -> bool {
    let cap = params.top_digit_cap();
    if cap >= params.l {
        return true;
    }
    assert_eq!(params.l, 27);
    let words =
        std::array::from_fn(|i| (u64::from(state[2 * i]) << 32) | u64::from(state[2 * i + 1]));
    top_digit_count_27(words) <= cap
}

fn grind(
    backend: crate::Backend,
    params: Params,
    template: &Block,
    prefix: &sha256::Prefix8,
    first: u32,
    count: u32,
    hashes: &mut HashCounter,
) -> Option<(u32, State)> {
    let target = u32::from(params.s);
    let state4_mask = params.digest_state4_mask();
    let swar_target_27 = (params.l == 27).then_some(target);
    let mut hit: Option<(u32, State)> = None;
    let (_, blocks) = sha256::ctr_w_scan_4x(
        backend,
        prefix,
        template,
        first,
        count,
        state4_mask,
        swar_target_27,
        &mut |ctr, state| {
            if digit_sum(&state, params.l) == target && within_top_digit_cap(params, &state) {
                hit = Some((ctr, state));
                true
            } else {
                false
            }
        },
    );
    hashes.add(blocks);
    hit
}

/// The grinding block `ADRS ‖ root ‖ ctrW` (35 bytes). Only word 8 depends
/// on the counter, so the first eight rounds are shared by every attempt.
pub(crate) fn digest_block(adrs: [u32; 3], root: &Node, ctr_w: u32) -> Block {
    let mut block = [0u32; 16];
    block[..3].copy_from_slice(&adrs);
    block[3..8].copy_from_slice(root);
    block[8] = (ctr_w << 8) | 0x80;
    block[15] = DIGEST_BITS;
    block
}

/// `H(B0 ‖ ADRS{WOTS_PK} ‖ v_0 … v_{l−1})`, hashed as whole word blocks.
pub(crate) fn compress(
    ctx: &KeyContext,
    layer: u8,
    instance: u32,
    endpoints: &[Node],
    hashes: &mut HashCounter,
) -> Node {
    debug_assert!(endpoints.len() <= MAX_L);
    let mut words = [0u32; 16 * PK_MAX_BLOCKS];
    let body = 3 + 5 * endpoints.len();
    words[..3].copy_from_slice(&Adrs::new(Domain::WotsPk, layer, instance).words());
    for (chunk, endpoint) in words[3..body]
        .as_chunks_mut::<5>()
        .0
        .iter_mut()
        .zip(endpoints)
    {
        *chunk = *endpoint;
    }
    words[body] = 0x8000_0000;
    let blocks = (body + 3).div_ceil(16);
    words[16 * blocks - 1] = 32 * (16 + body) as u32;
    let mut state = ctx.midstate;
    for block in words[..16 * blocks].as_chunks::<16>().0 {
        sha256::compress(ctx.backend, &mut state, block);
    }
    hashes.add(blocks as u64);
    node_of(&state)
}

/// Derives `LANES` chain secrets and walks their chains to the end,
/// interleaved. `at` carries the layer and instance.
fn lanes<const LANES: usize>(
    ctx: &KeyContext,
    seed: &[u32; 8],
    at: Adrs,
    first: u32,
    out: &mut [Node; LANES],
    hashes: &mut HashCounter,
) {
    let steps = u32::from(ctx.params.w) - 1;
    let chain = |domain: Domain, lane: usize| {
        Adrs {
            domain,
            node_idx: first + lane as u32,
            ..at
        }
        .words()
    };
    let seeds: [Block; LANES] =
        std::array::from_fn(|lane| block_seed(chain(Domain::SkWots, lane), seed));
    let mut states = [ctx.midstate; LANES];
    sha256::compress_many(ctx.backend, &mut states, &seeds);
    *out = states.map(|state| node_of(&state));
    let adrs: [[u32; 3]; LANES] = std::array::from_fn(|lane| chain(Domain::WotsHash, lane));
    sha256::chains(ctx.backend, &ctx.midstate, &adrs, out, 0, steps);
    hashes.add(LANES as u64 * (1 + u64::from(steps)));
}

/// The WOTS+C public key of one XMSS leaf: the keygen hot loop.
pub(crate) fn public_key(
    ctx: &KeyContext,
    seed: &[u32; 8],
    layer: u8,
    instance: u32,
    hashes: &mut HashCounter,
) -> Node {
    let mut endpoints = [[0u32; 5]; MAX_L];
    let endpoints = &mut endpoints[..ctx.params.l];
    let at = Adrs::new(Domain::SkWots, layer, instance);
    let (quads, rest) = endpoints.as_chunks_mut::<4>();
    for (q, quad) in quads.iter_mut().enumerate() {
        lanes(ctx, seed, at, 4 * q as u32, quad, hashes);
    }
    // At most three chains remain; walk them together as well.
    let first = 4 * quads.len() as u32;
    let short_chains = ctx.params.short_chains();
    if short_chains == 2 && ctx.params.l == 27 && rest.len() == 3 {
        // Chains 24 (63 steps from 0), 25 (31 steps from 32), 26 (31 steps from 32).
        let chain = |domain: Domain, idx: u32| {
            Adrs {
                domain,
                node_idx: idx,
                ..at
            }
            .words()
        };
        let seeds: [Block; 3] = std::array::from_fn(|lane| {
            block_seed(chain(Domain::SkWots, first + lane as u32), seed)
        });
        let mut states = [ctx.midstate; 3];
        sha256::compress_many(ctx.backend, &mut states, &seeds);
        let mut vals = states.map(|state| node_of(&state));
        let adrs3: [[u32; 3]; 3] =
            std::array::from_fn(|lane| chain(Domain::WotsHash, first + lane as u32));
        // Walk all 3 chains for 31 steps (lane 0: 0..31, lanes 1..2: 32..63), then finish lane 0 (31..63).
        sha256::chains_at(
            ctx.backend,
            &ctx.midstate,
            &adrs3,
            &mut vals,
            &[0, 32, 32],
            31,
        );
        let mut tail = [vals[0]];
        sha256::chains_at(
            ctx.backend,
            &ctx.midstate,
            &[adrs3[0]],
            &mut tail,
            &[31],
            32,
        );
        vals[0] = tail[0];
        rest.copy_from_slice(&vals);
        hashes.add(3 + 3 * 31 + 32);
    } else {
        let (triples, rest) = rest.as_chunks_mut::<3>();
        if let [triple] = triples {
            lanes(ctx, seed, at, first, triple, hashes);
        }
        let (pairs, rest) = rest.as_chunks_mut::<2>();
        if let [pair] = pairs {
            lanes(ctx, seed, at, first, pair, hashes);
        }
        if let [single] = rest.as_chunks_mut::<1>().0 {
            lanes(ctx, seed, at, first, single, hashes);
        }
    }
    compress(ctx, layer, instance, endpoints, hashes)
}

/// Computes four adjacent WOTS+C public keys (`instances[0..4]`) in parallel
/// at 100% 4-lane ARMv8 SHA-256 utilization across every chain (zero 3-lane/1-lane
/// tails) AND 4-lane WOTS_PK compression (replacing 1-lane serial compression).
pub(crate) fn public_key_4x(
    ctx: &KeyContext,
    seed: &[u32; 8],
    layer: u8,
    instances: [u32; 4],
    hashes: &mut HashCounter,
) -> [Node; 4] {
    let params = ctx.params;
    let l = params.l;
    let mut pk_words = [[0u32; 16 * PK_MAX_BLOCKS]; 4];
    let body = 3 + 5 * l;
    let blocks = (body + 3).div_ceil(16);
    let total_bits = 32 * (16 + body) as u32;
    for lane in 0..4 {
        pk_words[lane][..3]
            .copy_from_slice(&Adrs::new(Domain::WotsPk, layer, instances[lane]).words());
        pk_words[lane][body] = 0x8000_0000;
        pk_words[lane][16 * blocks - 1] = total_bits;
    }

    let sk_adrs: [[u32; 3]; 4] =
        std::array::from_fn(|lane| Adrs::new(Domain::SkWots, layer, instances[lane]).words());
    let ch_adrs: [[u32; 3]; 4] =
        std::array::from_fn(|lane| Adrs::new(Domain::WotsHash, layer, instances[lane]).words());
    let mut endpoints = [[[0u32; 5]; MAX_L]; 4];
    if sha256::wots_endpoints_4x_hw(
        ctx.backend,
        &ctx.midstate,
        &sk_adrs,
        &ch_adrs,
        seed,
        l,
        params.short_chains(),
        u32::from(params.w),
        &mut endpoints,
    ) {
        let per_leaf = l as u64 * u64::from(params.w) - 32 * params.short_chains() as u64;
        hashes.add(4 * per_leaf);
        for lane in 0..4 {
            for (chain_idx, ep) in endpoints[lane][..l].iter().enumerate() {
                let off = 3 + 5 * chain_idx;
                pk_words[lane][off..off + 5].copy_from_slice(ep);
            }
        }
    } else {
        for chain_idx in 0..l {
            let start = u32::from(params.chain_start(chain_idx));
            let steps = (u32::from(params.w) - 1) - start;
            let sk_blocks: [Block; 4] = std::array::from_fn(|lane| {
                let at = Adrs {
                    node_idx: chain_idx as u32,
                    ..Adrs::new(Domain::SkWots, layer, instances[lane])
                };
                block_seed(at.words(), seed)
            });
            let mut states = [ctx.midstate; 4];
            sha256::compress_many(ctx.backend, &mut states, &sk_blocks);
            let mut vals: [Node; 4] = states.map(|st| node_of(&st));
            let c_adrs: [[u32; 3]; 4] = std::array::from_fn(|lane| {
                Adrs {
                    node_idx: chain_idx as u32,
                    ..Adrs::new(Domain::WotsHash, layer, instances[lane])
                }
                .words()
            });
            sha256::chains(ctx.backend, &ctx.midstate, &c_adrs, &mut vals, start, steps);
            hashes.add(4 * (1 + u64::from(steps)));
            let off = 3 + 5 * chain_idx;
            for lane in 0..4 {
                pk_words[lane][off..off + 5].copy_from_slice(&vals[lane]);
            }
        }
    }

    let mut pk_states = [ctx.midstate; 4];
    for blk_idx in 0..blocks {
        let base = 16 * blk_idx;
        let blks: [Block; 4] =
            std::array::from_fn(|lane| pk_words[lane][base..base + 16].try_into().unwrap());
        sha256::compress_many(ctx.backend, &mut pk_states, &blks);
    }
    hashes.add(4 * blocks as u64);
    pk_states.map(|st| node_of(&st))
}

/// Computes eighteen adjacent WOTS+C public keys (`instances[0..18]`) using
/// streaming 18-lane ARMv8 SHA-256 (~4 KiB stack, zero `endpoints` / `pk_words`
/// buffers).
pub(crate) fn public_key_18x(
    ctx: &KeyContext,
    seed: &[u32; 8],
    layer: u8,
    instances: [u32; 18],
    hashes: &mut HashCounter,
) -> [Node; 18] {
    let params = ctx.params;
    let l = params.l;
    let sk_adrs: [[u32; 3]; 18] =
        std::array::from_fn(|lane| Adrs::new(Domain::SkWots, layer, instances[lane]).words());
    let ch_adrs: [[u32; 3]; 18] =
        std::array::from_fn(|lane| Adrs::new(Domain::WotsHash, layer, instances[lane]).words());
    let pk_adrs: [[u32; 3]; 18] =
        std::array::from_fn(|lane| Adrs::new(Domain::WotsPk, layer, instances[lane]).words());
    let mut out = [[0u32; 5]; 18];
    if sha256::wots_public_key_18x_hw(
        ctx.backend,
        &ctx.midstate,
        &sk_adrs,
        &ch_adrs,
        &pk_adrs,
        seed,
        l,
        params.short_chains(),
        u32::from(params.w),
        &mut out,
    ) {
        let body = 3 + 5 * l;
        let blocks = (body + 3).div_ceil(16) as u64;
        let per_leaf = l as u64 * u64::from(params.w) - 32 * params.short_chains() as u64 + blocks;
        hashes.add(18 * per_leaf);
        return out;
    }

    for chunk in 0..4 {
        let base = 4 * chunk;
        let quad = public_key_4x(
            ctx,
            seed,
            layer,
            [
                instances[base],
                instances[base + 1],
                instances[base + 2],
                instances[base + 3],
            ],
            hashes,
        );
        out[base..base + 4].copy_from_slice(&quad);
    }
    out[16] = public_key(ctx, seed, layer, instances[16], hashes);
    out[17] = public_key(ctx, seed, layer, instances[17], hashes);
    out
}

/// Walks `l` variable-length WOTS+C chains using Longest-Processing-Time (LPT)
/// dynamic 4-lane scheduling on ARMv8 SHA-256 with zero wasted compressions.
#[allow(clippy::too_many_arguments)]
fn walk_chains_lpt4(
    ctx: &KeyContext,
    layer: u8,
    instance: u32,
    l: usize,
    starts: &[u8],
    rems: &[u8],
    values: &mut [Node; MAX_L],
    hashes: &mut HashCounter,
) {
    let base = Adrs::new(Domain::WotsHash, layer, instance);
    let mut adrs_all = [[0u32; 3]; MAX_L];
    let mut queue: [(usize, u8, u8); MAX_L] = [(0, 0, 0); MAX_L];
    let mut qlen = 0usize;
    for i in 0..l {
        if rems[i] > 0 {
            adrs_all[i] = Adrs {
                node_idx: i as u32,
                ..base
            }
            .words();
            queue[qlen] = (i, starts[i], rems[i]);
            qlen += 1;
        }
    }
    queue[..qlen].sort_unstable_by_key(|item| std::cmp::Reverse(item.2));
    if qlen >= 13 {
        let done = sha256::walk_chains_lpt13_hw(
            ctx.backend,
            &ctx.midstate,
            &adrs_all[..l],
            &mut values[..l],
            &mut queue[..],
            &mut qlen,
        );
        hashes.add(done);
    }
    let mut next_q = 0usize;
    let mut active: [(usize, u8, u8); 4] = [(0, 0, 0); 4];
    let mut n_act = 0usize;
    while n_act < 4 && next_q < qlen {
        active[n_act] = queue[next_q];
        n_act += 1;
        next_q += 1;
    }

    macro_rules! run_lanes {
        ($k:literal) => {{
            let steps = active[..$k].iter().map(|slot| slot.2).min().unwrap();
            let lane_adrs: [[u32; 3]; $k] = std::array::from_fn(|s| adrs_all[active[s].0]);
            let mut lane_vals: [Node; $k] = std::array::from_fn(|s| values[active[s].0]);
            let lane_starts: [u32; $k] = std::array::from_fn(|s| u32::from(active[s].1));
            sha256::chains_at(
                ctx.backend,
                &ctx.midstate,
                &lane_adrs,
                &mut lane_vals,
                &lane_starts,
                u32::from(steps),
            );
            hashes.add(($k as u64) * u64::from(steps));
            for s in 0..$k {
                values[active[s].0] = lane_vals[s];
                active[s].1 += steps;
                active[s].2 -= steps;
            }
        }};
    }

    while n_act > 0 {
        match n_act {
            4 => run_lanes!(4),
            3 => run_lanes!(3),
            2 => run_lanes!(2),
            _ => run_lanes!(1),
        }
        // Compact finished slots and refill from queue.
        let mut out = 0usize;
        for s in 0..n_act {
            if active[s].2 > 0 {
                active[out] = active[s];
                out += 1;
            }
        }
        n_act = out;
        while n_act < 4 && next_q < qlen {
            active[n_act] = queue[next_q];
            n_act += 1;
            next_q += 1;
        }
    }
}

/// Grinds `ctrW` for the target sum and top-digit cap, then reveals chain value
/// `a_i` of every chain. Returns the lowest valid counter.
pub(crate) fn sign(
    signer: Signer<'_>,
    layer: u8,
    instance: u32,
    root: &Node,
    signature: &mut Vec<u8>,
    hashes: &mut HashCounter,
) -> Result<[u8; 3], Error> {
    let ctx = signer.ctx;
    let params = ctx.params;
    let template = digest_block(
        Adrs::new(Domain::WotsDigest, layer, instance).words(),
        root,
        0,
    );
    let prefix = sha256::prefix8(&ctx.midstate, &template);
    let (ctr_w, state) = parallel::find_chunked(
        CTR_W_MAX,
        1024,
        true,
        signer.workers,
        hashes,
        |first, count, local| grind(ctx.backend, params, &template, &prefix, first, count, local),
    )
    .ok_or(Error::WotsGrindExhausted)?;

    let digits = digits(&params, &sha256::state_bytes(&state));
    let secret = Adrs::new(Domain::SkWots, layer, instance);
    let mut values = [[0u32; 5]; MAX_L];
    let mut ci = 0usize;
    while ci + 4 <= params.l {
        let blocks: [Block; 4] = std::array::from_fn(|lane| {
            let at = Adrs {
                node_idx: (ci + lane) as u32,
                ..secret
            };
            block_seed(at.words(), signer.seed)
        });
        let quad = ctx.hash4(&blocks, hashes);
        values[ci..ci + 4].copy_from_slice(&quad);
        ci += 4;
    }
    let rem = params.l - ci;
    if rem == 3 {
        let blocks: [Block; 3] = std::array::from_fn(|lane| {
            let at = Adrs {
                node_idx: (ci + lane) as u32,
                ..secret
            };
            block_seed(at.words(), signer.seed)
        });
        let mut st = [ctx.midstate; 3];
        sha256::compress_many(ctx.backend, &mut st, &blocks);
        hashes.add(3);
        for lane in 0..3 {
            values[ci + lane] = node_of(&st[lane]);
        }
    } else {
        for (offset, value) in values[ci..params.l].iter_mut().enumerate() {
            let at = Adrs {
                node_idx: (ci + offset) as u32,
                ..secret
            };
            *value = ctx.secret(at, signer.seed, hashes);
        }
    }
    let mut starts = [0u8; MAX_L];
    let mut rems = [0u8; MAX_L];
    for i in 0..params.l {
        starts[i] = params.chain_start(i);
        rems[i] = digits[i] - starts[i];
    }
    walk_chains_lpt4(
        ctx,
        layer,
        instance,
        params.l,
        &starts[..params.l],
        &rems[..params.l],
        &mut values,
        hashes,
    );
    for value in &values[..params.l] {
        signature.extend_from_slice(&node_bytes(value));
    }
    let [_, b0, b1, b2] = ctr_w.to_be_bytes();
    Ok([b0, b1, b2])
}

/// Recomputes the WOTS+C public key from a signature over `root`.
pub(crate) fn verify(
    ctx: &KeyContext,
    layer: u8,
    instance: u32,
    root: &Node,
    ctr_w: [u8; 3],
    values: &[u8],
    hashes: &mut HashCounter,
) -> Result<Node, Error> {
    let params = ctx.params;
    let counter = u32::from_be_bytes([0, ctr_w[0], ctr_w[1], ctr_w[2]]);
    let block = digest_block(
        Adrs::new(Domain::WotsDigest, layer, instance).words(),
        root,
        counter,
    );
    let mut state = ctx.hash_state(&block, hashes);
    state[4] |= params.digest_state4_mask();
    if digit_sum(&state, params.l) != u32::from(params.s) {
        return Err(Error::WrongWotsSum);
    }
    if !within_top_digit_cap(params, &state) {
        return Err(Error::TooManyTopDigits);
    }
    let digits = digits(&params, &sha256::state_bytes(&state));
    let chains = values.as_chunks::<N>().0;
    debug_assert_eq!(chains.len(), params.l);
    let mut endpoints = [[0u32; 5]; MAX_L];
    let mut rems = [0u8; MAX_L];
    for (chain, (endpoint, value)) in endpoints.iter_mut().zip(chains).enumerate() {
        *endpoint = node_from_bytes(value);
        rems[chain] = params.w - 1 - digits[chain];
    }
    walk_chains_lpt4(
        ctx,
        layer,
        instance,
        params.l,
        &digits[..params.l],
        &rems[..params.l],
        &mut endpoints,
        hashes,
    );
    Ok(compress(
        ctx,
        layer,
        instance,
        &endpoints[..params.l],
        hashes,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{S1_20_160, S1_20_160_V2_D2C, TEST};
    use crate::{Backend, Workers};

    #[test]
    fn extracts_msb_digits_across_bytes() {
        let digest = [0b1011_0010, 0b0100_1111, 0b0101_0110, 0xff];
        let mut dw = [0xff; 32];
        dw[..digest.len()].copy_from_slice(&digest);
        let long = digits(&S1_20_160, &dw);
        assert_eq!(long[..4], [44u8, 36, 61, 22][..]);
        assert!(long[4..].iter().all(|&a| a == 63));
        let short = digits(&TEST, &dw);
        assert_eq!(short[..4], [44u8, 36, 61, 22][..]);
        assert!(short[4..].iter().all(|&a| a == 0));
    }

    #[test]
    fn swar_digit_sum_matches_digit_extraction() {
        let mut x = 0x2545_f491u32;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        for _ in 0..2000 {
            let state: State = std::array::from_fn(|_| next());
            let bytes = sha256::state_bytes(&state);
            for l in [1, 4, 15, 16, 17, 22, 27] {
                let params = Params { l, ..S1_20_160 };
                let expected: u32 = digits(&params, &bytes)[..l]
                    .iter()
                    .map(|&a| u32::from(a))
                    .sum();
                assert_eq!(digit_sum(&state, l), expected, "l = {l}");
            }
        }
        assert_eq!(digit_sum(&[u32::MAX; 8], 27), 27 * 63);
        assert_eq!(digit_sum(&[0; 8], 27), 0);
    }

    #[test]
    fn four_lane_grind_rejects_an_over_cap_sum_match() {
        let params = crate::params::S1_20_160_V2_SHA2;
        let key = KeyContext::new(params, [2; 20], 4, Backend::Portable);
        let root = [4, 5, 6, 7, 8];
        let adrs = Adrs::new(Domain::WotsDigest, 0, 3).words();
        let template = digest_block(adrs, &root, 0);
        let prefix = sha256::prefix8(&key.midstate, &template);
        let (counter, sum) = (0u32..4096)
            .find_map(|counter| {
                let state =
                    key.hash_state(&digest_block(adrs, &root, counter), &mut HashCounter::new());
                let bytes = sha256::state_bytes(&state);
                let ds = digits(&params, &bytes);
                (ds.iter().filter(|&&d| d == 63).count() > 3)
                    .then(|| (counter, ds.iter().map(|&d| u16::from(d)).sum()))
            })
            .expect("fixture contains a four-top-digit digest");
        let capped = Params { s: sum, ..params };
        let uncapped = Params { id: 9, ..capped };
        let run = |backend, params| {
            grind(
                backend,
                params,
                &template,
                &prefix,
                counter,
                BATCH as u32,
                &mut HashCounter::new(),
            )
        };
        let expected = run(Backend::Portable, capped);
        assert_ne!(expected.map(|(found, _)| found), Some(counter));
        for backend in [Backend::Auto, Backend::Portable] {
            assert_eq!(run(backend, uncapped).unwrap().0, counter);
            assert_eq!(run(backend, capped), expected);
            let ctx = KeyContext::new(capped, [2; 20], 4, backend);
            assert_eq!(
                verify(
                    &ctx,
                    0,
                    3,
                    &root,
                    counter.to_be_bytes()[1..].try_into().unwrap(),
                    &[],
                    &mut HashCounter::new()
                ),
                Err(Error::TooManyTopDigits)
            );
        }
    }

    #[test]
    fn champion_wots_signature_matches_across_sha256_backends() {
        let params = crate::params::S1_20_160_V2_SHA2;
        let root = [4, 5, 6, 7, 8];
        let seed = [0x0707_0707; 8];
        let run = |backend| {
            let ctx = KeyContext::new(params, [2; 20], 4, backend);
            let signer = Signer {
                ctx: &ctx,
                seed: &seed,
                workers: Workers::Four,
            };
            let mut hashes = HashCounter::new();
            let mut values = Vec::new();
            let ctr = sign(signer, 0, 3, &root, &mut values, &mut hashes).unwrap();
            assert_eq!(
                verify(&ctx, 0, 3, &root, ctr, &values, &mut hashes),
                Ok(public_key(&ctx, &seed, 0, 3, &mut hashes))
            );
            (ctr, values)
        };
        assert_eq!(run(Backend::Auto), run(Backend::Portable));
    }

    #[test]
    fn interleaved_public_key_matches_single_lane_chains() {
        for params in [S1_20_160, TEST] {
            for backend in [Backend::Auto, Backend::Portable] {
                let p = std::array::from_fn(|i| (3 * i) as u8);
                let ctx = KeyContext::new(params, p, 0x9abc_def0, backend);
                let seed: [u32; 8] = std::array::from_fn(|i| 0x0101_0101 * (7 * i as u32 + 1));
                let (layer, instance) = (1, 0x000a_5678);

                let mut reference = HashCounter::new();
                let mut endpoints = Vec::new();
                for chain in 0..params.l as u32 {
                    let at = Adrs {
                        node_idx: chain,
                        ..Adrs::new(Domain::SkWots, layer, instance)
                    };
                    let sk = ctx.secret(at, &seed, &mut reference);
                    let hash = Adrs {
                        domain: Domain::WotsHash,
                        ..at
                    };
                    endpoints.push(ctx.chain(hash, sk, 0, params.w - 1, &mut reference));
                }
                let expected = compress(&ctx, layer, instance, &endpoints, &mut reference);

                let mut selected = HashCounter::new();
                assert_eq!(
                    public_key(&ctx, &seed, layer, instance, &mut selected),
                    expected
                );
                assert_eq!(selected, reference);
                assert_eq!(selected.blocks(), params.wots_leaf_blocks());
            }
        }
        assert_eq!(S1_20_160.wots_leaf_blocks(), 1737);
    }

    #[test]
    fn public_key_18x_matches_single_and_four_lane_keys() {
        let seed = [0x1020_3040; 8];
        let instances = std::array::from_fn(|i| 0x0001_fffa + i as u32);
        for params in [
            S1_20_160,
            S1_20_160_V2_D2C,
            // 63 words before padding places the marker at word 15.
            Params { l: 12, ..S1_20_160 },
        ] {
            let portable = KeyContext::new(params, [0x91; 20], 17, Backend::Portable);
            let auto = KeyContext::new(params, [0x91; 20], 17, Backend::Auto);
            let mut reference = HashCounter::new();
            let expected = instances.map(|i| public_key(&portable, &seed, 1, i, &mut reference));
            assert_eq!(reference.blocks(), 18 * params.wots_leaf_blocks());

            let mut four_lane = HashCounter::new();
            let (quads, tail) = instances.as_chunks::<4>();
            for (i, &quad) in quads.iter().enumerate() {
                assert_eq!(
                    public_key_4x(&auto, &seed, 1, quad, &mut four_lane),
                    expected[4 * i..4 * i + 4]
                );
            }
            for (&i, &node) in tail.iter().zip(&expected[16..]) {
                assert_eq!(public_key(&auto, &seed, 1, i, &mut four_lane), node);
            }
            assert_eq!(four_lane, reference);

            let mut eighteen_lane = HashCounter::new();
            assert_eq!(
                public_key_18x(&auto, &seed, 1, instances, &mut eighteen_lane),
                expected
            );
            assert_eq!(eighteen_lane, reference);
        }
    }

    #[test]
    fn lpt_chain_queue_boundaries_match_portable() {
        let portable = KeyContext::new(S1_20_160, [0x31; 20], 5, Backend::Portable);
        let auto = KeyContext::new(S1_20_160, [0x31; 20], 5, Backend::Auto);
        let initial: [Node; MAX_L] = std::array::from_fn(|i| [i as u32; 5]);
        let base = Adrs::new(Domain::WotsHash, 1, 0x0001_2345);
        for qlen in [0, 12, 13, 17, 18, 27] {
            let rems: [u8; MAX_L] =
                std::array::from_fn(|i| if i < qlen { 1 + (i % 7) as u8 } else { 0 });
            let starts = rems.map(|r| 63 - r);
            let mut expected = initial;
            let mut reference = HashCounter::new();
            for (i, value) in expected[..qlen].iter_mut().enumerate() {
                let at = Adrs {
                    node_idx: i as u32,
                    ..base
                };
                *value = portable.chain(at, *value, starts[i], rems[i], &mut reference);
            }
            let mut actual = initial;
            let mut selected = HashCounter::new();
            walk_chains_lpt4(
                &auto,
                base.layer,
                base.instance,
                MAX_L,
                &starts,
                &rems,
                &mut actual,
                &mut selected,
            );
            assert_eq!(
                (actual, selected),
                (expected, reference),
                "queue length {qlen}"
            );
        }
    }

    #[test]
    fn exact_sum_lowest_counter_and_endpoints() {
        for workers in [Workers::One, Workers::Four] {
            let ctx = KeyContext::new(TEST, [2; 20], 5, Backend::Auto);
            let seed = [0x0707_0707; 8];
            let signer = Signer {
                ctx: &ctx,
                seed: &seed,
                workers,
            };
            let root: Node = [4, 5, 6, 7, 8];
            let hashes = &mut HashCounter::new();
            let mut values = Vec::new();
            let ctr_w = sign(signer, 1, 3, &root, &mut values, hashes).unwrap();
            assert_eq!(values.len(), TEST.l * N);

            let expected = public_key(&ctx, &seed, 1, 3, hashes);
            let mut count = HashCounter::new();
            assert_eq!(
                verify(&ctx, 1, 3, &root, ctr_w, &values, &mut count),
                Ok(expected)
            );
            assert_eq!(
                count.blocks(),
                1 + u64::from(TEST.w - 1) * TEST.l as u64 - u64::from(TEST.s)
                    + TEST.wots_pk_blocks()
            );

            // The search returns the lowest valid counter.
            let counter = u32::from_be_bytes([0, ctr_w[0], ctr_w[1], ctr_w[2]]);
            for lower in 0..counter {
                let [_, b0, b1, b2] = lower.to_be_bytes();
                assert_eq!(
                    verify(&ctx, 1, 3, &root, [b0, b1, b2], &values, hashes),
                    Err(Error::WrongWotsSum)
                );
            }
            // A different message or position changes the digits.
            let other: Node = [4, 5, 6, 7, 9];
            assert_ne!(
                verify(&ctx, 1, 3, &other, ctr_w, &values, hashes),
                Ok(expected)
            );
            assert_ne!(
                verify(&ctx, 0, 3, &root, ctr_w, &values, hashes),
                Ok(expected)
            );
        }
    }
}
