// SPDX-License-Identifier: MIT
//! PORS+FP trees and the level-order Octopus multiproof of SPEC §4.5.

use crate::layout::{
    Adrs, Domain, KeyContext, N, Node, block_one, block_seed, block_two, node_bytes,
    node_from_bytes, node_of,
};
use crate::parallel::{Workers, map_indices, split_bits};
use crate::params::{MAX_K, Params};
use crate::sha256::{self, Block};
use crate::{Error, HashCounter, Signer, read_node};

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Selection {
    /// Hypertree leaf: `tree << h_bottom | leaf`.
    pub(crate) leaf: u32,
    pub(crate) indices: [u32; MAX_K],
}

/// Splits `D` from its least significant bit: `z` zero bits, `k` indices of
/// `H` bits, then the `h`-bit hypertree leaf.
#[cfg(test)]
pub(crate) fn select(params: &Params, digest: &[u8; 32]) -> Result<Selection, Error> {
    if lsb_bits(digest, 0, params.z) != 0 {
        return Err(Error::NonzeroTail);
    }
    let mut indices = [0; MAX_K];
    let start = usize::from(params.z);
    let stride = usize::from(params.pors_height);
    let sorted = &mut indices[..params.k];
    for (i, index) in sorted.iter_mut().enumerate() {
        *index = lsb_bits(digest, start + i * stride, params.pors_height);
    }
    sorted.sort_unstable();
    ensure_distinct(sorted)?;
    Ok(Selection {
        leaf: lsb_bits(digest, start + params.k * stride, params.total_height()),
        indices,
    })
}

/// Optimal 35-comparator branchless sorting network for 11 `u32` elements.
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

/// Branchless Batcher odd-even sorting network for 12 `u32` elements (41 comparators).
#[inline(always)]
fn sort12_network(a: &mut [u32; 12]) {
    macro_rules! cswap {
        ($i:literal, $j:literal) => {{
            let x = a[$i];
            let y = a[$j];
            a[$i] = x.min(y);
            a[$j] = x.max(y);
        }};
    }
    cswap!(0, 1);
    cswap!(2, 3);
    cswap!(0, 2);
    cswap!(1, 3);
    cswap!(1, 2);
    cswap!(4, 5);
    cswap!(6, 7);
    cswap!(4, 6);
    cswap!(5, 7);
    cswap!(5, 6);
    cswap!(0, 4);
    cswap!(2, 6);
    cswap!(2, 4);
    cswap!(1, 5);
    cswap!(3, 7);
    cswap!(3, 5);
    cswap!(1, 2);
    cswap!(3, 4);
    cswap!(5, 6);
    cswap!(8, 9);
    cswap!(10, 11);
    cswap!(8, 10);
    cswap!(9, 11);
    cswap!(9, 10);
    cswap!(0, 8);
    cswap!(4, 8);
    cswap!(2, 10);
    cswap!(6, 10);
    cswap!(2, 4);
    cswap!(6, 8);
    cswap!(1, 9);
    cswap!(5, 9);
    cswap!(3, 11);
    cswap!(7, 11);
    cswap!(3, 5);
    cswap!(7, 9);
    cswap!(1, 2);
    cswap!(3, 4);
    cswap!(5, 6);
    cswap!(7, 8);
    cswap!(9, 10);
}

/// Branchless Batcher odd-even sorting network for 13 `u32` elements (48 comparators).
#[inline(always)]
fn sort13_network(a: &mut [u32; 13]) {
    macro_rules! cswap {
        ($i:literal, $j:literal) => {{
            let x = a[$i];
            let y = a[$j];
            a[$i] = x.min(y);
            a[$j] = x.max(y);
        }};
    }
    cswap!(0, 1);
    cswap!(2, 3);
    cswap!(0, 2);
    cswap!(1, 3);
    cswap!(1, 2);
    cswap!(4, 5);
    cswap!(6, 7);
    cswap!(4, 6);
    cswap!(5, 7);
    cswap!(5, 6);
    cswap!(0, 4);
    cswap!(2, 6);
    cswap!(2, 4);
    cswap!(1, 5);
    cswap!(3, 7);
    cswap!(3, 5);
    cswap!(1, 2);
    cswap!(3, 4);
    cswap!(5, 6);
    cswap!(8, 9);
    cswap!(10, 11);
    cswap!(8, 10);
    cswap!(9, 11);
    cswap!(9, 10);
    cswap!(8, 12);
    cswap!(10, 12);
    cswap!(9, 10);
    cswap!(11, 12);
    cswap!(0, 8);
    cswap!(4, 12);
    cswap!(4, 8);
    cswap!(2, 10);
    cswap!(6, 10);
    cswap!(2, 4);
    cswap!(6, 8);
    cswap!(10, 12);
    cswap!(1, 9);
    cswap!(5, 9);
    cswap!(3, 11);
    cswap!(7, 11);
    cswap!(3, 5);
    cswap!(7, 9);
    cswap!(1, 2);
    cswap!(3, 4);
    cswap!(5, 6);
    cswap!(7, 8);
    cswap!(9, 10);
    cswap!(11, 12);
}

/// Branchless Batcher odd-even sorting network for 15 `u32` elements (59 comparators).
#[inline(always)]
fn sort15_network(a: &mut [u32; 15]) {
    macro_rules! cswap {
        ($i:literal, $j:literal) => {{
            let x = a[$i];
            let y = a[$j];
            a[$i] = x.min(y);
            a[$j] = x.max(y);
        }};
    }
    cswap!(0, 1);
    cswap!(2, 3);
    cswap!(0, 2);
    cswap!(1, 3);
    cswap!(1, 2);
    cswap!(4, 5);
    cswap!(6, 7);
    cswap!(4, 6);
    cswap!(5, 7);
    cswap!(5, 6);
    cswap!(0, 4);
    cswap!(2, 6);
    cswap!(2, 4);
    cswap!(1, 5);
    cswap!(3, 7);
    cswap!(3, 5);
    cswap!(1, 2);
    cswap!(3, 4);
    cswap!(5, 6);
    cswap!(8, 9);
    cswap!(10, 11);
    cswap!(8, 10);
    cswap!(9, 11);
    cswap!(9, 10);
    cswap!(12, 13);
    cswap!(12, 14);
    cswap!(13, 14);
    cswap!(8, 12);
    cswap!(10, 14);
    cswap!(10, 12);
    cswap!(9, 13);
    cswap!(11, 13);
    cswap!(9, 10);
    cswap!(11, 12);
    cswap!(13, 14);
    cswap!(0, 8);
    cswap!(4, 12);
    cswap!(4, 8);
    cswap!(2, 10);
    cswap!(6, 14);
    cswap!(6, 10);
    cswap!(2, 4);
    cswap!(6, 8);
    cswap!(10, 12);
    cswap!(1, 9);
    cswap!(5, 13);
    cswap!(5, 9);
    cswap!(3, 11);
    cswap!(7, 11);
    cswap!(3, 5);
    cswap!(7, 9);
    cswap!(11, 13);
    cswap!(1, 2);
    cswap!(3, 4);
    cswap!(5, 6);
    cswap!(7, 8);
    cswap!(9, 10);
    cswap!(11, 12);
    cswap!(13, 14);
}

/// Exact lower bound on `m_auth + k - 2` from the 64-bit occupancy bitmask `m6`
/// of the top 6 index bits (`x_i >> shift`), using `N_l >= N_{shift}` for `1 <= l <= shift`
/// and exact `N_{shift+1}..N_{H-1}` via prefix folding of `m6`. Zero false negatives.
#[inline(always)]
fn top6_auth_lb_exceeds(m6: u64, shift: u32, limit_plus_k_minus_2: u32) -> bool {
    let n0 = m6.count_ones();
    let m5 = (m6 | (m6 >> 1)) & 0x5555_5555_5555_5555;
    let m4 = (m5 | (m5 >> 2)) & 0x1111_1111_1111_1111;
    let m3 = (m4 | (m4 >> 4)) & 0x0101_0101_0101_0101;
    let m2 = (m3 | (m3 >> 8)) & 0x0001_0001_0001_0001;
    let m1 = (m2 | (m2 >> 16)) & 0x0000_0001_0000_0001;
    shift * n0
        + m5.count_ones()
        + m4.count_ones()
        + m3.count_ones()
        + m2.count_ones()
        + m1.count_ones()
        > limit_plus_k_minus_2
}

/// Zero-copy `select` + `auth_count` directly on a SHA-256 `State` (`[u32; 8]`),
/// avoiding `[u8; 32]` serialization and using a sound top-6-bit prefix-bucket
/// early reject before branchless sorting networks on production profiles.
#[inline(always)]
pub(crate) fn select_and_count_state(
    params: &Params,
    state: &sha256::State,
) -> Result<(Selection, usize), Error> {
    select_and_count_state_inner::<true>(params, state)
}

/// Same as `select_and_count_state` without the grinding-only early-reject filter,
/// avoiding redundant occupancy checks on valid signatures during verification.
#[inline]
pub(crate) fn select_and_count_state_verify(
    params: &Params,
    state: &sha256::State,
) -> Result<(Selection, usize), Error> {
    select_and_count_state_inner::<false>(params, state)
}

#[inline(always)]
fn select_and_count_state_inner<const EARLY_REJECT: bool>(
    params: &Params,
    state: &sha256::State,
) -> Result<(Selection, usize), Error> {
    let lo = (u128::from(state[4]) << 96)
        | (u128::from(state[5]) << 64)
        | (u128::from(state[6]) << 32)
        | u128::from(state[7]);
    let hi = (u128::from(state[0]) << 96)
        | (u128::from(state[1]) << 64)
        | (u128::from(state[2]) << 32)
        | u128::from(state[3]);
    let z = usize::from(params.z);
    if (lo as u32) & ((1u32 << z) - 1) != 0 {
        return Err(Error::NonzeroTail);
    }
    if params.z == 2 && params.pors_height == 18 && params.k == 11 {
        if EARLY_REJECT {
            // Sound top-6-bit occupancy filter: rejects ~96.6% of z-tail hits without sorting.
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
            if params.m_max == 121 && m6.count_ones() >= 10 {
                return Err(Error::TooManyAuthNodes);
            }
            if top6_auth_lb_exceeds(m6, 12, params.m_max as u32 + 9) {
                return Err(Error::TooManyAuthNodes);
            }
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
        let leaf = ((hi >> 72) as u32) & ((1u32 << params.total_height()) - 1);
        return Ok((Selection { leaf, indices }, count));
    }
    if params.z == 4 && params.pors_height == 15 && params.k == 15 {
        if EARLY_REJECT {
            let m6 = (1u64 << (((lo >> 13) as u32) & 63))
                | (1u64 << (((lo >> 28) as u32) & 63))
                | (1u64 << (((lo >> 43) as u32) & 63))
                | (1u64 << (((lo >> 58) as u32) & 63))
                | (1u64 << (((lo >> 73) as u32) & 63))
                | (1u64 << (((lo >> 88) as u32) & 63))
                | (1u64 << (((lo >> 103) as u32) & 63))
                | (1u64 << (((lo >> 118) as u32) & 63))
                | (1u64 << (((hi >> 5) as u32) & 63))
                | (1u64 << (((hi >> 20) as u32) & 63))
                | (1u64 << (((hi >> 35) as u32) & 63))
                | (1u64 << (((hi >> 50) as u32) & 63))
                | (1u64 << (((hi >> 65) as u32) & 63))
                | (1u64 << (((hi >> 80) as u32) & 63))
                | (1u64 << (((hi >> 95) as u32) & 63));
            if top6_auth_lb_exceeds(m6, 9, params.m_max as u32 + 13) {
                return Err(Error::TooManyAuthNodes);
            }
        }
        let mut arr = [
            ((lo >> 4) as u32) & 0x7fff,
            ((lo >> 19) as u32) & 0x7fff,
            ((lo >> 34) as u32) & 0x7fff,
            ((lo >> 49) as u32) & 0x7fff,
            ((lo >> 64) as u32) & 0x7fff,
            ((lo >> 79) as u32) & 0x7fff,
            ((lo >> 94) as u32) & 0x7fff,
            ((lo >> 109) as u32) & 0x7fff,
            (((lo >> 124) as u32) | ((hi as u32) << 4)) & 0x7fff,
            ((hi >> 11) as u32) & 0x7fff,
            ((hi >> 26) as u32) & 0x7fff,
            ((hi >> 41) as u32) & 0x7fff,
            ((hi >> 56) as u32) & 0x7fff,
            ((hi >> 71) as u32) & 0x7fff,
            ((hi >> 86) as u32) & 0x7fff,
        ];
        sort15_network(&mut arr);
        let mut count = 15usize + 2;
        for i in 0..14 {
            if arr[i] >= arr[i + 1] {
                return Err(Error::DuplicateIndex);
            }
            count += (32 - (arr[i] ^ arr[i + 1]).leading_zeros()) as usize;
        }
        count -= 30;
        if count > params.m_max {
            return Err(Error::TooManyAuthNodes);
        }
        let mut indices = [0u32; MAX_K];
        indices[..15].copy_from_slice(&arr);
        let leaf = ((hi >> 101) as u32) & ((1u32 << params.total_height()) - 1);
        return Ok((Selection { leaf, indices }, count));
    }
    if params.z == 6 && params.pors_height == 16 && params.k == 13 {
        if EARLY_REJECT {
            let m6 = (1u64 << (((lo >> 16) as u32) & 63))
                | (1u64 << (((lo >> 32) as u32) & 63))
                | (1u64 << (((lo >> 48) as u32) & 63))
                | (1u64 << (((lo >> 64) as u32) & 63))
                | (1u64 << (((lo >> 80) as u32) & 63))
                | (1u64 << (((lo >> 96) as u32) & 63))
                | (1u64 << (((lo >> 112) as u32) & 63))
                | (1u64 << ((hi as u32) & 63))
                | (1u64 << (((hi >> 16) as u32) & 63))
                | (1u64 << (((hi >> 32) as u32) & 63))
                | (1u64 << (((hi >> 48) as u32) & 63))
                | (1u64 << (((hi >> 64) as u32) & 63))
                | (1u64 << (((hi >> 80) as u32) & 63));
            if top6_auth_lb_exceeds(m6, 10, params.m_max as u32 + 11) {
                return Err(Error::TooManyAuthNodes);
            }
        }
        let mut arr = [
            ((lo >> 6) as u32) & 0xffff,
            ((lo >> 22) as u32) & 0xffff,
            ((lo >> 38) as u32) & 0xffff,
            ((lo >> 54) as u32) & 0xffff,
            ((lo >> 70) as u32) & 0xffff,
            ((lo >> 86) as u32) & 0xffff,
            ((lo >> 102) as u32) & 0xffff,
            (((lo >> 118) as u32) | ((hi as u32) << 10)) & 0xffff,
            ((hi >> 6) as u32) & 0xffff,
            ((hi >> 22) as u32) & 0xffff,
            ((hi >> 38) as u32) & 0xffff,
            ((hi >> 54) as u32) & 0xffff,
            ((hi >> 70) as u32) & 0xffff,
        ];
        sort13_network(&mut arr);
        let mut count = 16usize + 2;
        for i in 0..12 {
            if arr[i] >= arr[i + 1] {
                return Err(Error::DuplicateIndex);
            }
            count += (32 - (arr[i] ^ arr[i + 1]).leading_zeros()) as usize;
        }
        count -= 26;
        if count > params.m_max {
            return Err(Error::TooManyAuthNodes);
        }
        let mut indices = [0u32; MAX_K];
        indices[..13].copy_from_slice(&arr);
        let leaf = ((hi >> 86) as u32) & ((1u32 << params.total_height()) - 1);
        return Ok((Selection { leaf, indices }, count));
    }
    if params.z == 14 && params.pors_height == 16 && params.k == 12 {
        let mut arr = [
            ((lo >> 14) as u32) & 0xffff,
            ((lo >> 30) as u32) & 0xffff,
            ((lo >> 46) as u32) & 0xffff,
            ((lo >> 62) as u32) & 0xffff,
            ((lo >> 78) as u32) & 0xffff,
            ((lo >> 94) as u32) & 0xffff,
            ((lo >> 110) as u32) & 0xffff,
            (((lo >> 126) as u32) | ((hi as u32) << 2)) & 0xffff,
            ((hi >> 14) as u32) & 0xffff,
            ((hi >> 30) as u32) & 0xffff,
            ((hi >> 46) as u32) & 0xffff,
            ((hi >> 62) as u32) & 0xffff,
        ];
        sort12_network(&mut arr);
        let mut count = 16usize + 2;
        for i in 0..11 {
            if arr[i] >= arr[i + 1] {
                return Err(Error::DuplicateIndex);
            }
            count += (32 - (arr[i] ^ arr[i + 1]).leading_zeros()) as usize;
        }
        count -= 24;
        if count > params.m_max {
            return Err(Error::TooManyAuthNodes);
        }
        let mut indices = [0u32; MAX_K];
        indices[..12].copy_from_slice(&arr);
        let leaf = ((hi >> 78) as u32) & ((1u32 << params.total_height()) - 1);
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
    let m = count_sorted(params.pors_height, sorted, params.m_max)?;
    let leaf = get_bits(z + params.k * stride, params.total_height());
    Ok((Selection { leaf, indices }, m))
}

/// Reads `width <= 25` bits at bit `offset`, counted from the least
/// significant bit of the last digest byte.
#[cfg(test)]
fn lsb_bits(digest: &[u8; 32], offset: usize, width: u8) -> u32 {
    let end = digest.len() - offset / 8;
    let bytes = &digest[end.saturating_sub(4)..end];
    let mut word = [0; 4];
    word[4 - bytes.len()..].copy_from_slice(bytes);
    (u32::from_be_bytes(word) >> (offset % 8)) & ((1u32 << width) - 1)
}

#[cfg(test)]
fn ensure_distinct(indices: &[u32]) -> Result<(), Error> {
    if indices.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(Error::DuplicateIndex);
    }
    Ok(())
}

/// Fold a strictly ascending queue in place. The same schedule drives
/// extraction and verification, including the orientation of odd nodes.
fn fold<T: Copy>(
    mut queue: [(u32, T); MAX_K],
    mut count: usize,
    height: u8,
    m_max: usize,
    mut parent: impl FnMut(u8, u32, T, Option<T>) -> Result<T, Error>,
) -> Result<(T, usize), Error> {
    let mut m = 0;
    for level in 0..height {
        let (mut i, mut out) = (0, 0);
        while i < count {
            let (ix, value) = queue[i];
            let paired = ix & 1 == 0 && i + 1 < count && queue[i + 1].0 == ix | 1;
            let right = paired.then(|| queue[i + 1].1);
            if !paired {
                m += 1;
                if m > m_max {
                    return Err(Error::TooManyAuthNodes);
                }
            }
            queue[out] = (ix >> 1, parent(level, ix, value, right)?);
            out += 1;
            i += if paired { 2 } else { 1 };
        }
        count = out;
    }
    if count != 1 || queue[0].0 != 0 {
        return Err(Error::InvalidOctopus);
    }
    Ok((queue[0].1, m))
}

#[cfg(test)]
pub(crate) fn auth_count(params: &Params, selection: &Selection) -> Result<usize, Error> {
    count_sorted(
        params.pors_height,
        &selection.indices[..params.k],
        params.m_max,
    )
}

pub(crate) fn count_sorted(height: u8, indices: &[u32], m_max: usize) -> Result<usize, Error> {
    if indices.is_empty() || indices[indices.len() - 1] >= 1u32 << height {
        return Err(Error::InvalidOctopus);
    }
    // H + 2 - 2k can be negative. Accumulate all merge heights first.
    let mut count = usize::from(height) + 2;
    for pair in indices.windows(2) {
        if pair[0] >= pair[1] {
            return Err(Error::DuplicateIndex);
        }
        count += (32 - (pair[0] ^ pair[1]).leading_zeros()) as usize;
    }
    count -= 2 * indices.len();
    if count > m_max {
        return Err(Error::TooManyAuthNodes);
    }
    Ok(count)
}

/// Micro-subtree height built in 18-lane batches on the stack (128 leaves = 2,560 B).
const MICRO_H: u8 = 7;

/// Streaming Octopus extraction over a `2^height`-leaf subtree with `O(height)`
/// stack memory per worker (zero full-tree heap allocation) while keeping
/// 4-lane ARMv8 SHA-256 batching on all leaves and the bottom `MICRO_H` levels.
fn stream_chunk(
    signer: Signer<'_>,
    instance: u32,
    chunk: u32,
    height: u8,
    needed_by_level: &[Vec<(u32, usize)>],
    hashes: &mut HashCounter,
) -> (Node, Vec<(usize, Node)>) {
    let ctx = signer.ctx;
    let first_leaf = chunk << height;
    let mut captured: Vec<(usize, Node)> = Vec::new();
    let capture = |lvl: u8, idx: u32, node: &Node, out: &mut Vec<(usize, Node)>| {
        if let Some(targets) = needed_by_level.get(usize::from(lvl))
            && let Ok(pos) = targets.binary_search_by_key(&idx, |&(t_idx, _)| t_idx)
        {
            out.push((targets[pos].1, *node));
        }
    };

    let micro_h = height.min(MICRO_H);
    let micro_leaves = 1usize << micro_h;
    let num_micros = 1u32 << (height - micro_h);
    let mut stack = [[0u32; 5]; 24];
    let mut leaf_buf = [[0u32; 5]; 1 << MICRO_H];
    let mut parent_buf = [[0u32; 5]; 1 << (MICRO_H - 1)];

    for m_idx in 0..num_micros {
        let base_leaf = first_leaf + (m_idx << micro_h);
        fill_leaves(
            signer,
            instance,
            base_leaf,
            &mut leaf_buf[..micro_leaves],
            hashes,
        );
        for (i, node) in leaf_buf[..micro_leaves].iter().enumerate() {
            capture(0, base_leaf + i as u32, node, &mut captured);
        }

        // Fold the micro-subtree bottom-up in 4-lane batches on stack.
        let mut width = micro_leaves;
        for lvl in 1..=micro_h {
            let half = width / 2;
            let adrs = Adrs {
                height: lvl,
                ..Adrs::new(Domain::PorsNode, 0, instance)
            };
            let first_parent = base_leaf >> lvl;
            ctx.parents(
                adrs,
                first_parent,
                &leaf_buf[..width],
                &mut parent_buf[..half],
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
            let adrs = Adrs {
                height: lvl,
                node_idx: parent_idx,
                ..Adrs::new(Domain::PorsNode, 0, instance)
            };
            node = ctx.th2(adrs, left, &node, hashes);
            capture(lvl, parent_idx, &node, &mut captured);
        }
        if merges == usize::from(height - micro_h) {
            return (node, captured);
        }
        stack[merges] = node;
    }
    unreachable!("a complete chunk produces one root")
}

/// Derives secrets and hashes leaves four at a time: two interleaved
/// single-block batches per four leaves.
fn fill_leaves(
    signer: Signer<'_>,
    instance: u32,
    first: u32,
    leaves: &mut [Node],
    hashes: &mut HashCounter,
) {
    let ctx = signer.ctx;
    let secret = Adrs::new(Domain::SkPors, 0, instance);
    let leaf = Adrs::new(Domain::PorsLeaf, 0, instance);
    if sha256::pors_leaves_4x_hw(
        ctx.backend,
        &ctx.midstate,
        secret.words(),
        leaf.words(),
        signer.seed,
        first,
        leaves,
    ) {
        hashes.add(2 * leaves.len() as u64);
        return;
    }
    let at = |adrs: Adrs, node_idx: u32| Adrs { node_idx, ..adrs };
    let (quads, rest) = leaves.as_chunks_mut::<4>();
    for (q, quad) in quads.iter_mut().enumerate() {
        let base = first + 4 * q as u32;
        let secrets = ctx.hash4(
            &std::array::from_fn(|lane| {
                block_seed(at(secret, base + lane as u32).words(), signer.seed)
            }),
            hashes,
        );
        *quad = ctx.hash4(
            &std::array::from_fn(|lane| {
                block_one(at(leaf, base + lane as u32).words(), &secrets[lane])
            }),
            hashes,
        );
    }
    let base = first + 4 * quads.len() as u32;
    for (offset, node) in rest.iter_mut().enumerate() {
        let ix = base + offset as u32;
        let sk = ctx.secret(at(secret, ix), signer.seed, hashes);
        *node = ctx.th1(at(leaf, ix), &sk, hashes);
    }
}

pub(crate) struct PorsPlan {
    pub(crate) needed_by_level: Vec<Vec<(u32, usize)>>,
    pub(crate) total_m: usize,
    pub(crate) split: u8,
    pub(crate) chunk_height: u8,
}

pub(crate) fn plan_open(
    params: &Params,
    workers: Workers,
    selection: &Selection,
) -> Result<PorsPlan, Error> {
    let height = params.pors_height;
    let mut needed_by_level: Vec<Vec<(u32, usize)>> = vec![Vec::new(); usize::from(height)];
    let mut total_m = 0usize;
    fold(
        selection.indices.map(|ix| (ix, ())),
        params.k,
        height,
        params.m_max,
        |level, ix, _, sibling| {
            if sibling.is_none() {
                needed_by_level[usize::from(level)].push((ix ^ 1, total_m));
                total_m += 1;
            }
            Ok(())
        },
    )?;
    for targets in &mut needed_by_level {
        targets.sort_unstable_by_key(|&(idx, _)| idx);
    }
    let split = split_bits(workers, height);
    let chunk_height = height - split;
    Ok(PorsPlan {
        needed_by_level,
        total_m,
        split,
        chunk_height,
    })
}

pub(crate) fn run_stream_chunk(
    signer: Signer<'_>,
    instance: u32,
    plan: &PorsPlan,
    chunk: u32,
    hashes: &mut HashCounter,
) -> (Node, Vec<(usize, Node)>) {
    stream_chunk(
        signer,
        instance,
        chunk,
        plan.chunk_height,
        &plan.needed_by_level,
        hashes,
    )
}

pub(crate) fn finish_open(
    signer: Signer<'_>,
    selection: &Selection,
    plan: &PorsPlan,
    chunks: Vec<(Node, Vec<(usize, Node)>)>,
    signature: &mut Vec<u8>,
    hashes: &mut HashCounter,
) -> Node {
    let ctx = signer.ctx;
    let params = ctx.params;
    let instance = selection.leaf;
    let mut auth_nodes = vec![[0u32; 5]; plan.total_m];
    let mut roots = Vec::with_capacity(chunks.len());
    for (root, captured) in chunks {
        roots.push(root);
        for (slot, node) in captured {
            auth_nodes[slot] = node;
        }
    }

    let mut cur = roots;
    for level in 1..=plan.split {
        let abs_level = plan.chunk_height + level;
        let mut parents = vec![[0u32; 5]; cur.len() / 2];
        let adrs = Adrs {
            height: abs_level,
            ..Adrs::new(Domain::PorsNode, 0, instance)
        };
        ctx.parents(adrs, 0, &cur, &mut parents, hashes);
        if let Some(targets) = plan.needed_by_level.get(usize::from(abs_level)) {
            for &(idx, slot) in targets {
                auth_nodes[slot] = parents[idx as usize];
            }
        }
        cur = parents;
    }

    let sk_base = Adrs::new(Domain::SkPors, 0, instance);
    let mut ki = 0usize;
    if params.k == 13 {
        let blocks: [Block; 13] = std::array::from_fn(|lane| {
            let adrs = Adrs {
                node_idx: selection.indices[lane],
                ..sk_base
            };
            block_seed(adrs.words(), signer.seed)
        });
        let mut st13 = [[0u32; 8]; 13];
        if sha256::compress_13x_hw(ctx.backend, &ctx.midstate, &blocks, &mut st13) {
            hashes.add(13);
            for st in &st13 {
                signature.extend_from_slice(&node_bytes(&node_of(st)));
            }
            ki = 13;
        }
    }
    while ki + 4 <= params.k {
        let blocks: [Block; 4] = std::array::from_fn(|lane| {
            let adrs = Adrs {
                node_idx: selection.indices[ki + lane],
                ..sk_base
            };
            block_seed(adrs.words(), signer.seed)
        });
        for sk in ctx.hash4(&blocks, hashes) {
            signature.extend_from_slice(&node_bytes(&sk));
        }
        ki += 4;
    }
    for &ix in &selection.indices[ki..params.k] {
        let adrs = Adrs {
            node_idx: ix,
            ..sk_base
        };
        let sk = ctx.secret(adrs, signer.seed, hashes);
        signature.extend_from_slice(&node_bytes(&sk));
    }
    for node in &auth_nodes {
        signature.extend_from_slice(&node_bytes(node));
    }
    cur[0]
}

/// Streams the PORS tree of `selection.leaf` with `O(H)` stack memory per
/// worker (Streaming Octopus), appends the `k` revealed secrets and the
/// exact Octopus authentication nodes, and returns the root.
pub(crate) fn open(
    signer: Signer<'_>,
    selection: &Selection,
    signature: &mut Vec<u8>,
    hashes: &mut HashCounter,
) -> Result<Node, Error> {
    let plan = plan_open(&signer.ctx.params, signer.workers, selection)?;
    let chunks = map_indices(1 << plan.split, signer.workers, hashes, |chunk, local| {
        run_stream_chunk(signer, selection.leaf, &plan, chunk as u32, local)
    });
    Ok(finish_open(
        signer, selection, &plan, chunks, signature, hashes,
    ))
}

/// Recomputes the PORS root from the revealed secrets and Octopus nodes
/// using 4-lane ARMv8 SHA-256 batching for leaves and every Octopus level.
pub(crate) fn verify(
    ctx: &KeyContext,
    selection: &Selection,
    secrets: &[u8],
    mut auth: &[u8],
    hashes: &mut HashCounter,
) -> Result<Node, Error> {
    let params = ctx.params;
    let instance = selection.leaf;
    let mut queue = [(0u32, [0u32; 5]); MAX_K];
    let sk_chunks = secrets.as_chunks::<N>().0;
    let leaf_base = Adrs::new(Domain::PorsLeaf, 0, instance);
    let mut ki = 0usize;
    if params.k == 13 {
        let blocks: [Block; 13] = std::array::from_fn(|lane| {
            let adrs = Adrs {
                node_idx: selection.indices[lane],
                ..leaf_base
            };
            block_one(adrs.words(), &node_from_bytes(&sk_chunks[lane]))
        });
        let mut st13 = [[0u32; 8]; 13];
        if sha256::compress_13x_hw(ctx.backend, &ctx.midstate, &blocks, &mut st13) {
            hashes.add(13);
            for lane in 0..13 {
                queue[lane] = (selection.indices[lane], node_of(&st13[lane]));
            }
            ki = 13;
        }
    }
    while ki + 4 <= params.k {
        let blocks: [Block; 4] = std::array::from_fn(|lane| {
            let adrs = Adrs {
                node_idx: selection.indices[ki + lane],
                ..leaf_base
            };
            block_one(adrs.words(), &node_from_bytes(&sk_chunks[ki + lane]))
        });
        let leaves = ctx.hash4(&blocks, hashes);
        for lane in 0..4 {
            queue[ki + lane] = (selection.indices[ki + lane], leaves[lane]);
        }
        ki += 4;
    }
    let rem = params.k - ki;
    if rem == 3 {
        let blocks: [Block; 3] = std::array::from_fn(|lane| {
            let adrs = Adrs {
                node_idx: selection.indices[ki + lane],
                ..leaf_base
            };
            block_one(adrs.words(), &node_from_bytes(&sk_chunks[ki + lane]))
        });
        let mut st = [ctx.midstate; 3];
        sha256::compress_many(ctx.backend, &mut st, &blocks);
        hashes.add(3);
        for lane in 0..3 {
            queue[ki + lane] = (selection.indices[ki + lane], node_of(&st[lane]));
        }
    } else if rem == 2 {
        let blocks: [Block; 2] = std::array::from_fn(|lane| {
            let adrs = Adrs {
                node_idx: selection.indices[ki + lane],
                ..leaf_base
            };
            block_one(adrs.words(), &node_from_bytes(&sk_chunks[ki + lane]))
        });
        let mut st = [ctx.midstate; 2];
        sha256::compress_many(ctx.backend, &mut st, &blocks);
        hashes.add(2);
        for lane in 0..2 {
            queue[ki + lane] = (selection.indices[ki + lane], node_of(&st[lane]));
        }
    } else if rem == 1 {
        let adrs = Adrs {
            node_idx: selection.indices[ki],
            ..leaf_base
        };
        queue[ki] = (
            selection.indices[ki],
            ctx.th1(adrs, &node_from_bytes(&sk_chunks[ki]), hashes),
        );
    }

    let node_base = Adrs::new(Domain::PorsNode, 0, instance);
    let mut count = params.k;
    let mut m = 0usize;
    let mut job_pars = [0u32; MAX_K];
    let mut job_blks = [[0u32; 16]; MAX_K];
    for level in 0..params.pors_height {
        let (mut i, mut n_jobs) = (0, 0);
        while i < count {
            let (ix, value) = queue[i];
            let paired = ix & 1 == 0 && i + 1 < count && queue[i + 1].0 == (ix | 1);
            let (left, right) = if paired {
                i += 2;
                (value, queue[i - 1].1)
            } else {
                m += 1;
                if m > params.m_max {
                    return Err(Error::TooManyAuthNodes);
                }
                let other = read_node(&mut auth)?;
                i += 1;
                if ix & 1 == 0 {
                    (value, other)
                } else {
                    (other, value)
                }
            };
            let par = ix >> 1;
            let adrs = Adrs {
                node_idx: par,
                height: level + 1,
                ..node_base
            };
            job_pars[n_jobs] = par;
            job_blks[n_jobs] = block_two(adrs.words(), &left, &right);
            n_jobs += 1;
        }
        let mut j = 0usize;
        if n_jobs == 13 {
            let blocks: &[Block; 13] = job_blks[..13].try_into().unwrap();
            let mut st13 = [[0u32; 8]; 13];
            if sha256::compress_13x_hw(ctx.backend, &ctx.midstate, blocks, &mut st13) {
                hashes.add(13);
                for lane in 0..13 {
                    queue[lane] = (job_pars[lane], node_of(&st13[lane]));
                }
                j = 13;
            }
        }
        while j + 4 <= n_jobs {
            let blocks: &[Block; 4] = job_blks[j..j + 4].try_into().unwrap();
            let nodes = ctx.hash4(blocks, hashes);
            for lane in 0..4 {
                queue[j + lane] = (job_pars[j + lane], nodes[lane]);
            }
            j += 4;
        }
        let rem = n_jobs - j;
        if rem == 3 {
            let blocks: &[Block; 3] = job_blks[j..j + 3].try_into().unwrap();
            let mut st = [ctx.midstate; 3];
            sha256::compress_many(ctx.backend, &mut st, blocks);
            hashes.add(3);
            for lane in 0..3 {
                queue[j + lane] = (job_pars[j + lane], node_of(&st[lane]));
            }
        } else if rem == 2 {
            let blocks: &[Block; 2] = job_blks[j..j + 2].try_into().unwrap();
            let mut st = [ctx.midstate; 2];
            sha256::compress_many(ctx.backend, &mut st, blocks);
            hashes.add(2);
            for lane in 0..2 {
                queue[j + lane] = (job_pars[j + lane], node_of(&st[lane]));
            }
        } else if rem == 1 {
            let st = ctx.hash_state(&job_blks[j], hashes);
            queue[j] = (job_pars[j], node_of(&st));
        }
        count = n_jobs;
    }
    if count != 1 || queue[0].0 != 0 {
        return Err(Error::InvalidOctopus);
    }
    if !auth.is_empty() {
        return Err(Error::WrongLength);
    }
    Ok(queue[0].1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{S1_20_160, S1_20_160_BALANCED, S1_20_160_D2, TEST};
    use crate::{Backend, Workers};

    fn write(digest: &mut [u8; 32], offset: usize, width: usize, value: u32) {
        for bit in 0..width {
            let pos = offset + bit;
            digest[31 - pos / 8] |= (((value >> bit) & 1) as u8) << (pos % 8);
        }
    }

    #[test]
    fn production_bit_positions_and_sort() {
        let indices = [65535, 18, 123, 4523, 0, 76, 65534, 431, 13, 14, 1, 21];
        let mut digest = [0; 32];
        for (i, index) in indices.into_iter().enumerate() {
            write(&mut digest, 14 + 16 * i, 16, index);
        }
        write(&mut digest, 14 + 16 * 12, 15, 0x4567);
        let selection = select(&S1_20_160, &digest).unwrap();
        assert_eq!(selection.leaf, 0x4567);
        assert_eq!(
            selection.indices[..S1_20_160.k],
            [0u32, 1, 13, 14, 18, 21, 76, 123, 431, 4523, 65534, 65535][..]
        );
        assert_eq!(select(&S1_20_160, &[0; 32]), Err(Error::DuplicateIndex));
        digest[31] |= 1;
        assert_eq!(select(&S1_20_160, &digest), Err(Error::NonzeroTail));
    }

    #[test]
    fn two_layer_leaf_is_twenty_bits_above_the_indices() {
        // S1-20-160-D2: z = 14, twelve 16-bit indices, then a 20-bit leaf.
        let mut digest = [0; 32];
        for i in 0..12 {
            write(&mut digest, 14 + 16 * i, 16, 1000 + i as u32);
        }
        write(&mut digest, 14 + 16 * 12, 20, 0xabcde);
        // Bits above the leaf are ignored.
        write(&mut digest, 14 + 16 * 12 + 20, 30, 0x3fff_ffff);
        let selection = select(&S1_20_160_D2, &digest).unwrap();
        assert_eq!(selection.leaf, 0xabcde);
        assert_eq!(selection.leaf >> S1_20_160_D2.xmss_height, 0xabc);
        assert_eq!(selection.indices[0], 1000);
        assert_eq!(selection.indices[11], 1011);
    }

    #[test]
    fn index_widths_and_leaf_at_digest_boundary() {
        let widths = (8..=16).map(|pors_height| Params {
            pors_height,
            ..S1_20_160_BALANCED
        });
        let at_boundary = Params {
            z: 16,
            k: 16,
            pors_height: 14,
            ..S1_20_160_BALANCED
        };
        for params in widths.chain([at_boundary]) {
            let mut digest = [0; 32];
            let width = usize::from(params.pors_height);
            let max_index = (1 << width) - 1;
            for i in 0..params.k {
                write(
                    &mut digest,
                    usize::from(params.z) + i * width,
                    width,
                    max_index - i as u32,
                );
            }
            let leaf = 0xfedc;
            write(
                &mut digest,
                usize::from(params.z) + params.k * width,
                16,
                leaf,
            );
            let selection = select(&params, &digest).unwrap();
            let expected: Vec<_> = (max_index + 1 - params.k as u32..=max_index).collect();
            assert_eq!(selection.indices[..params.k], expected[..]);
            assert_eq!(selection.leaf, leaf);
        }
    }

    #[test]
    fn parity_and_level_order() {
        let mut queue = [(0, ()); MAX_K];
        for (entry, ix) in queue.iter_mut().zip([0, 1, 3, 6]) {
            entry.0 = ix;
        }
        let mut auth_order = Vec::new();
        let (_, count) = fold(queue, 4, 3, 3, |level, ix, _, sibling| {
            if sibling.is_none() {
                auth_order.push((level, ix ^ 1));
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(auth_order, [(0, 2), (0, 7), (1, 2)]);
        assert_eq!(count, 3);
    }

    #[test]
    fn count_accepts_exact_cap_and_rejects_one_over() {
        let mut selection = Selection {
            leaf: 0,
            indices: [0; MAX_K],
        };
        selection.indices[..4].copy_from_slice(&[0, 64, 128, 192]);
        let params = Params { m_max: 24, ..TEST };
        assert_eq!(auth_count(&params, &selection), Ok(24));
        let tight = Params {
            m_max: 23,
            ..params
        };
        assert_eq!(auth_count(&tight, &selection), Err(Error::TooManyAuthNodes));
        assert_eq!(ensure_distinct(&[2, 2]), Err(Error::DuplicateIndex));
        assert_eq!(ensure_distinct(&[3, 2]), Err(Error::DuplicateIndex));
    }

    #[test]
    fn micro_tree_uses_every_leaf_at_small_heights() {
        let seed = [0x1357_9bdf; 8];
        let instance = 3;
        let portable = KeyContext::new(TEST, [9; 20], 6, Backend::Portable);
        for height in 0..=MICRO_H + 1 {
            let mut reference_hashes = HashCounter::new();
            let mut reference: Vec<Node> = (0..1u32 << height)
                .map(|node_idx| {
                    let sk = Adrs {
                        node_idx,
                        ..Adrs::new(Domain::SkPors, 0, instance)
                    };
                    let leaf = Adrs {
                        node_idx,
                        ..Adrs::new(Domain::PorsLeaf, 0, instance)
                    };
                    let secret = portable.secret(sk, &seed, &mut reference_hashes);
                    portable.th1(leaf, &secret, &mut reference_hashes)
                })
                .collect();
            for level in 1..=height {
                reference = reference
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .enumerate()
                    .map(|(index, pair)| {
                        let node = Adrs {
                            height: level,
                            node_idx: index as u32,
                            ..Adrs::new(Domain::PorsNode, 0, instance)
                        };
                        portable.th2(node, &pair[0], &pair[1], &mut reference_hashes)
                    })
                    .collect();
            }
            for backend in [Backend::Auto, Backend::Portable] {
                let ctx = KeyContext::new(TEST, [9; 20], 6, backend);
                let signer = Signer {
                    ctx: &ctx,
                    seed: &seed,
                    workers: Workers::One,
                };
                let mut hashes = HashCounter::new();
                let (root, _) = stream_chunk(signer, instance, 0, height, &[], &mut hashes);
                assert_eq!(root, reference[0], "height {height}, {backend:?}");
                assert_eq!(hashes.blocks(), (3 << height) - 1);
            }
        }
    }

    #[test]
    fn batched_tree_matches_verifier_for_every_worker_count() {
        let ctx = KeyContext::new(TEST, [9; 20], 6, Backend::Auto);
        let seed = [0x1357_9bdf; 8];
        let mut selection = Selection {
            leaf: 11,
            indices: [0; MAX_K],
        };
        selection.indices[..4].copy_from_slice(&[3, 77, 78, 255]);
        let mut expected = None;
        for workers in [Workers::One, Workers::Four, Workers::Eight] {
            let signer = Signer {
                ctx: &ctx,
                seed: &seed,
                workers,
            };
            let mut hashes = HashCounter::new();
            let mut opening = Vec::new();
            let root = open(signer, &selection, &mut opening, &mut hashes).unwrap();
            // A secret and a leaf hash per leaf, the internal nodes, and the
            // k revealed secrets derived once more.
            assert_eq!(hashes.blocks(), TEST.pors_tree_blocks() + TEST.k as u64);
            let (secrets, auth) = opening.split_at(TEST.k * N);
            assert_eq!(auth.len(), N * auth_count(&TEST, &selection).unwrap());
            assert_eq!(
                verify(&ctx, &selection, secrets, auth, &mut hashes),
                Ok(root)
            );
            let run = (root, opening.clone());
            assert_eq!(*expected.get_or_insert(run.clone()), run);

            let mut tampered = opening.clone();
            tampered[0] ^= 1;
            let (secrets, auth) = tampered.split_at(TEST.k * N);
            assert_ne!(
                verify(&ctx, &selection, secrets, auth, &mut hashes),
                Ok(root)
            );
        }
    }

    #[test]
    fn thirteen_leaf_opening_and_verification_match_portable() {
        let params = Params {
            pors_height: 6,
            k: 13,
            m_max: 40,
            ..TEST
        };
        let mut selection = Selection {
            leaf: 17,
            indices: [0; MAX_K],
        };
        // Distinct parents at the bottom two levels force 13 verification jobs.
        for (i, index) in selection.indices[..params.k].iter_mut().enumerate() {
            *index = 4 * i as u32;
        }
        let run = |backend| {
            let ctx = KeyContext::new(params, [9; 20], 6, backend);
            let signer = Signer {
                ctx: &ctx,
                seed: &[0x1357_9bdf; 8],
                workers: Workers::Four,
            };
            let mut opened = HashCounter::new();
            let mut opening = Vec::new();
            let root = open(signer, &selection, &mut opening, &mut opened).unwrap();
            assert_eq!(opened.blocks(), params.pors_tree_blocks() + 13);
            let mut verified = HashCounter::new();
            let (secrets, auth) = opening.split_at(13 * N);
            assert_eq!(
                verify(&ctx, &selection, secrets, auth, &mut verified),
                Ok(root)
            );
            (root, opening, opened, verified)
        };
        assert_eq!(run(Backend::Auto), run(Backend::Portable));
    }

    #[test]
    fn production_auth_count_boundaries() {
        let params = &crate::params::S1_20_160_V2_SHA2;
        let mut selection = Selection {
            leaf: 0,
            indices: [0; MAX_K],
        };
        selection.indices[..11]
            .copy_from_slice(&[0, 64, 128, 256, 512, 2048, 4096, 8192, 16384, 65536, 262143]);
        assert_eq!(auth_count(params, &selection), Ok(121));
        selection.indices[4] = 1024;
        assert_eq!(auth_count(params, &selection), Err(Error::TooManyAuthNodes));
        selection.indices[4] = 512;
        selection.indices[10] = 1 << 18;
        assert_eq!(auth_count(params, &selection), Err(Error::InvalidOctopus));
        selection.indices[10] = 65536;
        assert_eq!(auth_count(params, &selection), Err(Error::DuplicateIndex));
        selection.indices[10] = 65535;
        assert_eq!(auth_count(params, &selection), Err(Error::DuplicateIndex));
    }

    #[test]
    fn branchless_sorting_networks_pass_zero_one_principle() {
        for mask in 0u32..(1 << 11) {
            let mut a: [u32; 11] = std::array::from_fn(|i| (mask >> i) & 1);
            sort11_network(&mut a);
            assert!(a.windows(2).all(|w| w[0] <= w[1]));
        }
        for mask in 0u32..(1 << 12) {
            let mut a: [u32; 12] = std::array::from_fn(|i| (mask >> i) & 1);
            sort12_network(&mut a);
            assert!(a.windows(2).all(|w| w[0] <= w[1]));
        }
        for mask in 0u32..(1 << 13) {
            let mut a: [u32; 13] = std::array::from_fn(|i| (mask >> i) & 1);
            sort13_network(&mut a);
            assert!(a.windows(2).all(|w| w[0] <= w[1]));
        }
        for mask in 0u32..(1 << 15) {
            let mut a: [u32; 15] = std::array::from_fn(|i| (mask >> i) & 1);
            sort15_network(&mut a);
            assert!(a.windows(2).all(|w| w[0] <= w[1]));
        }
    }

    #[test]
    fn specialized_state_selectors_match_byte_selector_every_bit() {
        for profile in [
            S1_20_160,
            S1_20_160_D2,
            crate::params::S1_20_160_V2_SHA2,
            crate::params::S1_20_160_V2_D2,
            crate::params::S1_20_160_V2_D2C,
        ] {
            let params = Params {
                m_max: 256,
                ..profile
            };
            let mut digest = std::array::from_fn(|i| (11 * i + 3) as u8);
            digest[30..].fill(0);
            for bit in 0..256 {
                let mut d = digest;
                d[31 - bit / 8] ^= 1 << (bit % 8);
                let state: sha256::State = std::array::from_fn(|i| {
                    u32::from_be_bytes(d[4 * i..4 * i + 4].try_into().unwrap())
                });
                let expected = select(&params, &d).and_then(|s| {
                    let m = auth_count(&params, &s)?;
                    Ok((s, m))
                });
                assert_eq!(
                    select_and_count_state(&params, &state),
                    expected,
                    "{} bit {bit}",
                    profile.name()
                );
            }
        }
    }

    #[test]
    fn top6_auth_lb_has_zero_false_negatives_across_v2_profiles() {
        let mut x = 0x517c_c1b7_2722_0a95u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for profile in [
            crate::params::S1_20_160_V2_SHA2,
            crate::params::S1_20_160_V2_D2,
            crate::params::S1_20_160_V2_D2C,
        ] {
            let z_mask = (1u32 << profile.z) - 1;
            let mut accepted = 0usize;
            for iter in 0..30_000usize {
                let mut state: sha256::State = std::array::from_fn(|_| next() as u32);
                // Force z-tail match and occasionally pack clustered indices near the m_max boundary.
                state[7] &= !z_mask;
                if (iter & 15) == 0 {
                    let base = (next() as u32) & ((1u32 << profile.pors_height) - 1);
                    let mut lo = 0u128;
                    let mut hi = 0u128;
                    let stride = usize::from(profile.pors_height);
                    let mask = (1u32 << stride) - 1;
                    for i in 0..profile.k {
                        let off = usize::from(profile.z) + i * stride;
                        let ix = (base ^ (((next() as u32) & 0x3ff) + i as u32)) & mask;
                        if off + stride <= 128 {
                            lo |= u128::from(ix) << off;
                        } else if off >= 128 {
                            hi |= u128::from(ix) << (off - 128);
                        } else {
                            lo |= u128::from(ix) << off;
                            hi |= u128::from(ix) >> (128 - off);
                        }
                    }
                    state = [
                        (hi >> 96) as u32,
                        (hi >> 64) as u32,
                        (hi >> 32) as u32,
                        hi as u32,
                        (lo >> 96) as u32,
                        (lo >> 64) as u32,
                        (lo >> 32) as u32,
                        lo as u32,
                    ];
                }
                let bytes = sha256::state_bytes(&state);
                let expected = select(&profile, &bytes).and_then(|s| {
                    let m = auth_count(&profile, &s)?;
                    Ok((s, m))
                });
                let fast = select_and_count_state(&profile, &state);
                let verify = select_and_count_state_verify(&profile, &state);
                assert_eq!(verify, expected, "{} verify mismatch", profile.name());
                match (&expected, &fast) {
                    (Ok(e), Ok(f)) => assert_eq!(f, e, "{} fast Ok mismatch", profile.name()),
                    (
                        Err(Error::DuplicateIndex),
                        Err(Error::TooManyAuthNodes | Error::DuplicateIndex),
                    ) => {}
                    (Err(e), Err(f)) => assert_eq!(f, e, "{} fast Err mismatch", profile.name()),
                    _ => panic!(
                        "{} fast accept/reject mismatch: expected {:?}, got {:?}",
                        profile.name(),
                        expected,
                        fast
                    ),
                }
                if expected.is_ok() {
                    accepted += 1;
                }
            }
            assert!(
                accepted > 0,
                "{} exercised no accepted cases",
                profile.name()
            );
        }
    }
}
