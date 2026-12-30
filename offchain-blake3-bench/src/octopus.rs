// SPDX-License-Identifier: MIT
//! PORS Merkle trees and the level-order Octopus multiproof of SPEC §4.5.

use crate::adrs::{Adrs, Domain};
use crate::params::MAX_K;
use crate::{
    Backend, Error, HashCounter, KeyContext, MerkleTree, Params, Workers, generate_nodes, read_node,
};

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Selection {
    pub(crate) leaf: u32,
    pub(crate) indices: [u32; MAX_K],
}

pub(crate) fn select<const N: usize>(
    params: Params<N>,
    digest: &[u8; 32],
) -> Result<Selection, Error> {
    if lsb_bits(digest, 0, (1 << params.z) - 1) != 0 {
        return Err(Error::NonzeroTail);
    }
    let mut indices = [0; MAX_K];
    let start = usize::from(params.z);
    let stride = usize::from(params.pors_height);
    let mask = (1u32 << params.pors_height) - 1;
    let leaf_bit_offset = start + params.k * stride;
    let sorted = &mut indices[..params.k];
    for (i, index) in sorted.iter_mut().enumerate() {
        *index = lsb_bits(digest, start + i * stride, mask);
    }
    sorted.sort_unstable();
    ensure_distinct(sorted)?;
    Ok(Selection {
        leaf: lsb_bits(digest, leaf_bit_offset, (1 << params.xmss_height) - 1),
        indices,
    })
}

fn lsb_bits(digest: &[u8; 32], offset: usize, mask: u32) -> u32 {
    // Read up to three bytes, including fields at the high end of the digest.
    let end = digest.len() - offset / 8;
    let bytes = &digest[end.saturating_sub(3)..end];
    let mut word = [0; 4];
    word[4 - bytes.len()..].copy_from_slice(bytes);
    (u32::from_be_bytes(word) >> (offset % 8)) & mask
}

fn ensure_distinct(indices: &[u32]) -> Result<(), Error> {
    if indices.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(Error::DuplicateIndex);
    }
    Ok(())
}

/// Fold a strictly ascending queue in place. The same schedule drives the
/// count, extraction, and verifier, including the orientation of odd nodes.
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

pub(crate) fn auth_count<const N: usize>(
    params: Params<N>,
    selection: &Selection,
) -> Result<usize, Error> {
    let (_, count) = fold(
        selection.indices.map(|ix| (ix, ())),
        params.k,
        params.pors_height,
        params.m_max,
        |_, _, _, _| Ok(()),
    )?;
    Ok(count)
}

fn secret<const N: usize, H: Backend>(
    ctx: KeyContext<N>,
    seed: &[u8; 32],
    instance: u32,
    ix: u32,
    hashes: &mut HashCounter<H>,
) -> [u8; N] {
    let address = Adrs {
        node_idx: ix,
        ..ctx.address(Domain::SkPors, instance)
    };
    ctx.secret(seed, address, hashes)
}

fn leaf_hash<const N: usize, H: Backend>(
    ctx: KeyContext<N>,
    instance: u32,
    ix: u32,
    value: &[u8; N],
    hashes: &mut HashCounter<H>,
) -> [u8; N] {
    let address = Adrs {
        node_idx: ix,
        ..ctx.address(Domain::PorsLeaf, instance)
    };
    ctx.node_hash(address, value, None, hashes)
}

pub(crate) fn open<const N: usize, H: Backend>(
    ctx: KeyContext<N>,
    seed: &[u8; 32],
    selection: &Selection,
    signature: &mut Vec<u8>,
    workers: Workers,
    hashes: &mut HashCounter<H>,
) -> Result<[u8; N], Error> {
    let params = ctx.params;
    let instance = selection.leaf;
    let leaves = generate_nodes(
        1 << params.pors_height,
        workers,
        hashes,
        |ix, hashes| {
            let sk = secret(ctx, seed, instance, ix, hashes);
            leaf_hash(ctx, instance, ix, &sk, hashes)
        },
        |indices, hashes| {
            let addresses = indices.map(|node_idx| Adrs {
                node_idx,
                ..ctx.address(Domain::PorsLeaf, instance)
            });
            let secrets = ctx.secret4(
                seed,
                addresses.map(|address| Adrs {
                    domain: Domain::SkPors,
                    ..address
                }),
                hashes,
            );
            ctx.node_hash4(addresses, secrets.each_ref(), None, hashes)
        },
    );
    let tree = MerkleTree::build(
        leaves,
        params.pors_height,
        ctx.address(Domain::PorsNode, instance),
        ctx,
        workers,
        hashes,
    );
    for &ix in &selection.indices[..params.k] {
        signature.extend_from_slice(&secret(ctx, seed, instance, ix, hashes));
    }
    fold(
        selection.indices.map(|ix| (ix, ())),
        params.k,
        params.pors_height,
        params.m_max,
        |level, ix, _, sibling| {
            if sibling.is_none() {
                signature.extend_from_slice(&tree.at(level, ix ^ 1));
            }
            Ok(())
        },
    )?;
    Ok(tree.root())
}

pub(crate) fn verify<const N: usize, H: Backend>(
    ctx: KeyContext<N>,
    selection: &Selection,
    secrets: &[u8],
    mut auth: &[u8],
    hashes: &mut HashCounter<H>,
) -> Result<[u8; N], Error> {
    let params = ctx.params;
    let instance = selection.leaf;
    let mut queue = [(0, [0; N]); MAX_K];
    for ((entry, &ix), sk) in queue
        .iter_mut()
        .zip(&selection.indices)
        .zip(secrets.as_chunks::<N>().0)
    {
        *entry = (ix, leaf_hash(ctx, instance, ix, sk, hashes));
    }
    let (root, _) = fold(
        queue,
        params.k,
        params.pors_height,
        params.m_max,
        |level, ix, value, sibling| {
            let (left, right) = match sibling {
                Some(right) => (value, right),
                None => {
                    let other = read_node(&mut auth)?;
                    if ix & 1 == 0 {
                        (value, other)
                    } else {
                        (other, value)
                    }
                }
            };
            let address = Adrs {
                node_idx: ix >> 1,
                height: level + 1,
                ..ctx.address(Domain::PorsNode, instance)
            };
            Ok(ctx.node_hash(address, &left, Some(&right), hashes))
        },
    )?;
    if !auth.is_empty() {
        return Err(Error::WrongLength);
    }
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{S1_20_160, TEST};

    #[test]
    fn production_bit_positions_and_sort() {
        let indices = [65535, 18, 123, 4523, 0, 76, 65534, 431, 13, 14, 1, 21];
        let mut digest = [0; 32];
        let mut write = |offset, width, value: u32| {
            for bit in 0..width {
                let pos: usize = offset + bit;
                digest[31 - pos / 8] |= (((value >> bit) & 1) as u8) << (pos % 8);
            }
        };
        for (i, index) in indices.into_iter().enumerate() {
            write(14 + 16 * i, 16, index);
        }
        write(14 + 16 * 12, 15, 0x4567);
        let selection = select(S1_20_160, &digest).unwrap();
        assert_eq!(selection.leaf, 0x4567);
        assert_eq!(
            selection.indices[..S1_20_160.k],
            [0, 1, 13, 14, 18, 21, 76, 123, 431, 4523, 65534, 65535]
        );
        assert_eq!(select(S1_20_160, &[0; 32]), Err(Error::DuplicateIndex));
        digest[31] |= 1;
        assert_eq!(select(S1_20_160, &digest), Err(Error::NonzeroTail));
    }

    #[test]
    fn index_widths_and_leaf_at_digest_boundary() {
        use crate::params::S1_20_160_BALANCED;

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
            let mut write = |offset: usize, width: usize, value: u32| {
                for bit in 0..width {
                    let pos = offset + bit;
                    digest[31 - pos / 8] |= (((value >> bit) & 1) as u8) << (pos % 8);
                }
            };
            let max_index = (1 << width) - 1;
            for i in 0..params.k {
                write(
                    usize::from(params.z) + i * width,
                    width,
                    max_index - i as u32,
                );
            }
            let leaf = 0xfedc;
            write(usize::from(params.z) + params.k * width, 16, leaf);
            let selection = select(params, &digest).unwrap();
            let expected: Vec<_> = (max_index + 1 - params.k as u32..=max_index).collect();
            assert_eq!(selection.indices[..params.k], expected);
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
        assert_eq!(auth_count(params, &selection), Ok(24));
        assert_eq!(
            auth_count(
                Params {
                    m_max: 23,
                    ..params
                },
                &selection
            ),
            Err(Error::TooManyAuthNodes)
        );
        assert_eq!(ensure_distinct(&[2, 2]), Err(Error::DuplicateIndex));
        assert_eq!(ensure_distinct(&[3, 2]), Err(Error::DuplicateIndex));
    }
}
