// SPDX-License-Identifier: MIT
//! XMSS trees: streaming treehash, the tiered top-tree cache, and cache
//! blobs that are authenticated against the public root.

use std::sync::Arc;

use crate::layout::{Adrs, Domain, KeyContext, N, Node, node_bytes, node_from_bytes};
use crate::parallel::{Workers, fill_ranges, map_indices, split_bits};
use crate::{Error, HashCounter, Signer, wots};

/// One XMSS tree of the hypertree.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TreeId {
    pub(crate) layer: u8,
    pub(crate) tree: u32,
    pub(crate) height: u8,
}

impl TreeId {
    /// WOTS+C instance of a leaf: its global index on this layer.
    pub(crate) fn instance(self, leaf: u32) -> u32 {
        (self.tree << self.height) | leaf
    }

    pub(crate) fn node(self) -> Adrs {
        Adrs::new(Domain::XmssNode, self.layer, self.tree)
    }
}

/// How much of the cached tree the signer keeps (brief 08 §2.4).
///
/// A tier with cut height `t` stores every node at heights `t..h−1`. Signing
/// rebuilds the `2^t`-leaf subtree below the cache for each signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheTier {
    /// Every node: no recomputation at signing time.
    Full,
    /// The largest top-tree cache within 512 KiB.
    Kb512,
    /// The largest top-tree cache within 64 KiB.
    Kb64,
    /// Nothing but the root: every signature rebuilds the tree with an
    /// `O(h)` stack per worker.
    RootOnly,
}

impl CacheTier {
    pub const ALL: [Self; 4] = [Self::Full, Self::Kb512, Self::Kb64, Self::RootOnly];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Kb512 => "512KB",
            Self::Kb64 => "64KB",
            Self::RootOnly => "root-only",
        }
    }

    /// Byte budget for the stored nodes.
    pub const fn budget(self) -> usize {
        match self {
            Self::Full => usize::MAX,
            Self::Kb512 => 512 * 1024,
            Self::Kb64 => 64 * 1024,
            Self::RootOnly => 0,
        }
    }

    /// Lowest cut height whose stored nodes fit the budget.
    pub const fn cut(self, height: u8) -> u8 {
        let mut cut = 0;
        while cut < height && stored_len(height, cut) > self.budget() {
            cut += 1;
        }
        cut
    }
}

/// Bytes of the nodes at heights `cut..height−1`: `(2^(h−t+1) − 2)·n`.
pub const fn stored_len(height: u8, cut: u8) -> usize {
    ((1usize << (height - cut + 1)) - 2) * N
}

#[derive(Clone, Copy)]
struct Span {
    /// Absolute index of the first input node at height `base`.
    first: u32,
    /// The span covers `2^height` input nodes.
    height: u8,
    base: u8,
}

/// Streaming treehash with an `O(height)` stack.
///
/// `visit(height, index, node)` sees every node in absolute tree
/// coordinates, including the inputs and the span root.
fn treehash(
    ctx: &KeyContext,
    adrs: Adrs,
    span: Span,
    hashes: &mut HashCounter,
    mut input: impl FnMut(u32, &mut HashCounter) -> Node,
    mut visit: impl FnMut(u8, u32, &Node),
) -> Node {
    let mut stack = [[0u32; 5]; 32];
    for offset in 0..(1u32 << span.height) {
        let index = span.first + offset;
        let mut node = input(index, hashes);
        visit(span.base, index, &node);
        let merges = offset.trailing_ones() as usize;
        for (level, left) in stack[..merges].iter().enumerate() {
            let parent = Adrs {
                height: span.base + level as u8 + 1,
                node_idx: index >> (level + 1),
                ..adrs
            };
            node = ctx.th2(parent, left, &node, hashes);
            visit(parent.height, parent.node_idx, &node);
        }
        if merges == usize::from(span.height) {
            return node;
        }
        stack[merges] = node;
    }
    unreachable!("a complete span produces one root")
}

/// Streaming treehash over WOTS+C leaves using 18-leaf `wots::public_key_18x`
/// (and 4-leaf `wots::public_key_4x` for tails), keeping an `O(height)` stack.
fn treehash_wots(
    signer: Signer<'_>,
    id: TreeId,
    span: Span,
    hashes: &mut HashCounter,
    mut visit: impl FnMut(u8, u32, &Node),
) -> Node {
    let ctx = signer.ctx;
    if span.height < 2 {
        return treehash(
            ctx,
            id.node(),
            span,
            hashes,
            |leaf, counter| {
                wots::public_key(ctx, signer.seed, id.layer, id.instance(leaf), counter)
            },
            visit,
        );
    }
    if span.height >= 5 {
        let adrs = id.node();
        let total = 1u32 << span.height;
        let mut stack = [[0u32; 5]; 32];
        let mut offset = 0u32;
        let mut push_leaf =
            |offset: u32, mut node: Node, hashes: &mut HashCounter| -> Option<Node> {
                let index = span.first + offset;
                visit(0, index, &node);
                let merges = offset.trailing_ones() as usize;
                for (level, left) in stack[..merges].iter().enumerate() {
                    let parent = Adrs {
                        height: level as u8 + 1,
                        node_idx: index >> (level + 1),
                        ..adrs
                    };
                    node = ctx.th2(parent, left, &node, hashes);
                    visit(parent.height, parent.node_idx, &node);
                }
                if merges == usize::from(span.height) {
                    return Some(node);
                }
                stack[merges] = node;
                None
            };
        while offset + 18 <= total {
            let base_leaf = span.first + offset;
            let insts: [u32; 18] = std::array::from_fn(|k| id.instance(base_leaf + k as u32));
            let leaves = wots::public_key_18x(ctx, signer.seed, id.layer, insts, hashes);
            for (k, node) in leaves.into_iter().enumerate() {
                if let Some(root) = push_leaf(offset + k as u32, node, hashes) {
                    return root;
                }
            }
            offset += 18;
        }
        while offset + 4 <= total {
            let base_leaf = span.first + offset;
            let insts = [
                id.instance(base_leaf),
                id.instance(base_leaf + 1),
                id.instance(base_leaf + 2),
                id.instance(base_leaf + 3),
            ];
            let leaves = wots::public_key_4x(ctx, signer.seed, id.layer, insts, hashes);
            for (k, node) in leaves.into_iter().enumerate() {
                if let Some(root) = push_leaf(offset + k as u32, node, hashes) {
                    return root;
                }
            }
            offset += 4;
        }
        while offset < total {
            let node = wots::public_key(
                ctx,
                signer.seed,
                id.layer,
                id.instance(span.first + offset),
                hashes,
            );
            if let Some(root) = push_leaf(offset, node, hashes) {
                return root;
            }
            offset += 1;
        }
        unreachable!("a complete span produces one root");
    }
    let adrs = id.node();
    let mut stack = [[0u32; 5]; 32];
    let quads = 1u32 << (span.height - 2);
    for q in 0..quads {
        let base_leaf = span.first + (q << 2);
        let insts = [
            id.instance(base_leaf),
            id.instance(base_leaf + 1),
            id.instance(base_leaf + 2),
            id.instance(base_leaf + 3),
        ];
        let leaves = wots::public_key_4x(ctx, signer.seed, id.layer, insts, hashes);
        for (i, node) in leaves.iter().enumerate() {
            visit(0, base_leaf + i as u32, node);
        }
        // Fold the 4 leaves into height 1 (2 nodes) and height 2 (1 node).
        let p0_idx = base_leaf >> 1;
        let a0 = Adrs {
            height: 1,
            node_idx: p0_idx,
            ..adrs
        };
        let a1 = Adrs {
            height: 1,
            node_idx: p0_idx + 1,
            ..adrs
        };
        let mut st2 = [ctx.midstate; 2];
        let blks2 = [
            crate::layout::block_two(a0.words(), &leaves[0], &leaves[1]),
            crate::layout::block_two(a1.words(), &leaves[2], &leaves[3]),
        ];
        crate::sha256::compress_many(ctx.backend, &mut st2, &blks2);
        hashes.add(2);
        let p0 = crate::layout::node_of(&st2[0]);
        let p1 = crate::layout::node_of(&st2[1]);
        visit(1, p0_idx, &p0);
        visit(1, p0_idx + 1, &p1);
        let mut node = ctx.th2(
            Adrs {
                height: 2,
                node_idx: base_leaf >> 2,
                ..adrs
            },
            &p0,
            &p1,
            hashes,
        );
        visit(2, base_leaf >> 2, &node);

        let merges = q.trailing_ones() as usize;
        for (level, left) in stack[..merges].iter().enumerate() {
            let h = 3 + level as u8;
            let parent = Adrs {
                height: h,
                node_idx: (base_leaf >> h),
                ..adrs
            };
            node = ctx.th2(parent, left, &node, hashes);
            visit(parent.height, parent.node_idx, &node);
        }
        if merges == usize::from(span.height - 2) {
            return node;
        }
        stack[merges] = node;
    }
    unreachable!("a complete span produces one root")
}

/// Root of the `2^height`-leaf subtree starting at leaf `first`.
fn subtree_root(
    signer: Signer<'_>,
    id: TreeId,
    first: u32,
    height: u8,
    hashes: &mut HashCounter,
) -> Node {
    let span = Span {
        first,
        height,
        base: 0,
    };
    treehash_wots(signer, id, span, hashes, |_, _, _| {})
}

pub(crate) struct SubtreePlan {
    pub(crate) id: TreeId,
    pub(crate) leaf: u32,
    pub(crate) height: u8,
    pub(crate) split: u8,
    pub(crate) chunk_height: u8,
    pub(crate) first: u32,
}

pub(crate) fn plan_subtree_auth(
    workers: Workers,
    id: TreeId,
    leaf: u32,
    height: u8,
) -> SubtreePlan {
    let workers = if height < 4 { Workers::One } else { workers };
    // Keep at least 4 leaves per chunk when height >= 2 so `treehash_wots`
    // always runs 4-lane `wots::public_key_4x` instead of 1-leaf fallback.
    let max_split = if height >= 2 { height - 2 } else { height };
    let split = split_bits(workers, max_split);
    let chunk_height = height - split;
    let first = (leaf >> height) << height;
    SubtreePlan {
        id,
        leaf,
        height,
        split,
        chunk_height,
        first,
    }
}

pub(crate) fn run_subtree_chunk(
    signer: Signer<'_>,
    plan: &SubtreePlan,
    chunk: usize,
    hashes: &mut HashCounter,
) -> (Node, Vec<(u8, Node)>) {
    let on_path = |node_height: u8, index: u32| {
        node_height < plan.height && index == ((plan.leaf >> node_height) ^ 1)
    };
    let span = Span {
        first: plan.first + ((chunk as u32) << plan.chunk_height),
        height: plan.chunk_height,
        base: 0,
    };
    let mut found = Vec::new();
    let root = treehash_wots(signer, plan.id, span, hashes, |node_height, index, node| {
        if on_path(node_height, index) {
            found.push((node_height, *node));
        }
    });
    (root, found)
}

pub(crate) fn finish_subtree_auth(
    ctx: &KeyContext,
    plan: &SubtreePlan,
    chunks: Vec<(Node, Vec<(u8, Node)>)>,
    hashes: &mut HashCounter,
) -> (Node, Vec<Node>) {
    let on_path = |node_height: u8, index: u32| {
        node_height < plan.height && index == ((plan.leaf >> node_height) ^ 1)
    };
    let mut auth = vec![[0u32; 5]; usize::from(plan.height)];
    let mut roots = Vec::with_capacity(chunks.len());
    for (root, found) in chunks {
        roots.push(root);
        for (node_height, node) in found {
            auth[usize::from(node_height)] = node;
        }
    }
    let span = Span {
        first: plan.first >> plan.chunk_height,
        height: plan.split,
        base: plan.chunk_height,
    };
    let root = treehash(
        ctx,
        plan.id.node(),
        span,
        hashes,
        |index, _| roots[(index - span.first) as usize],
        |node_height, index, node| {
            if on_path(node_height, index) {
                auth[usize::from(node_height)] = *node;
            }
        },
    );
    (root, auth)
}

/// Rebuilds the `2^height`-leaf subtree that contains `leaf` and returns its
/// root with the authentication path of `leaf` inside it.
///
/// Workers each stream a few chunks with an `O(height)` stack, so memory
/// stays independent of the subtree size.
pub(crate) fn subtree_auth(
    signer: Signer<'_>,
    id: TreeId,
    leaf: u32,
    height: u8,
    hashes: &mut HashCounter,
) -> (Node, Vec<Node>) {
    let workers = if height < 4 {
        Workers::One
    } else {
        signer.workers
    };
    let plan = plan_subtree_auth(workers, id, leaf, height);
    let chunks = map_indices(1 << plan.split, workers, hashes, |chunk, local| {
        run_subtree_chunk(signer, &plan, chunk, local)
    });
    finish_subtree_auth(signer.ctx, &plan, chunks, hashes)
}

/// Nodes of one XMSS tree at heights `cut..=height`. Public data.
#[derive(Clone, Debug)]
pub(crate) struct TreeCache {
    height: u8,
    cut: u8,
    /// `levels[i]` holds the immutable nodes at height `cut + i`; the last is the root.
    levels: Vec<Arc<[Node]>>,
}

const CACHE_MAGIC: &[u8; 4] = b"PS1C";
const CACHE_VERSION: u8 = 2;
/// magic(4) ‖ version ‖ paramId ‖ height ‖ cut ‖ keyTag(4).
pub(crate) const CACHE_HEADER_LEN: usize = 12;

impl TreeCache {
    /// Builds the tree and keeps the nodes at heights `cut..=height`.
    ///
    /// Workers stream subtrees of `2^cut` leaves, or smaller ones when that
    /// would leave fewer than eight subtrees per worker, and the levels
    /// above are hashed in place. Several subtrees per worker let
    /// performance cores take more of them than efficiency cores. The
    /// compression count is the same for every cut and worker count.
    pub(crate) fn build(signer: Signer<'_>, id: TreeId, cut: u8, hashes: &mut HashCounter) -> Self {
        let ctx = signer.ctx;
        let split = split_bits(signer.workers, id.height);
        // When streaming at height 0, process leaves in 4-leaf quads via `public_key_4x`
        // (height >= 2) to keep 100% 4-lane utilization across WOTS chains and WOTS_PK.
        let stream = cut.min(id.height - split);
        let len = 1usize << (id.height - stream);
        let mut level: Arc<[Node]> = std::iter::repeat_n([0u32; 5], len).collect();
        let level_slice = Arc::get_mut(&mut level).expect("fresh Arc is unique");
        if stream == 0 && level_slice.len() >= 4 {
            fill_ranges(
                level_slice,
                signer.workers,
                4,
                hashes,
                |start, nodes, local| {
                    let (chunks18, tail18) = nodes.as_chunks_mut::<18>();
                    for (c, chunk) in chunks18.iter_mut().enumerate() {
                        let base = (start + 18 * c) as u32;
                        let insts: [u32; 18] =
                            std::array::from_fn(|k| id.instance(base + k as u32));
                        *chunk = wots::public_key_18x(ctx, signer.seed, id.layer, insts, local);
                    }
                    let done18 = 18 * chunks18.len();
                    let (quads, rest) = tail18.as_chunks_mut::<4>();
                    for (q, quad) in quads.iter_mut().enumerate() {
                        let base = (start + done18 + 4 * q) as u32;
                        let insts = [
                            id.instance(base),
                            id.instance(base + 1),
                            id.instance(base + 2),
                            id.instance(base + 3),
                        ];
                        *quad = wots::public_key_4x(ctx, signer.seed, id.layer, insts, local);
                    }
                    let done = done18 + 4 * quads.len();
                    for (offset, node) in rest.iter_mut().enumerate() {
                        let leaf = (start + done + offset) as u32;
                        *node =
                            wots::public_key(ctx, signer.seed, id.layer, id.instance(leaf), local);
                    }
                },
            );
        } else {
            fill_ranges(
                level_slice,
                signer.workers,
                1,
                hashes,
                |start, nodes, local| {
                    for (offset, node) in nodes.iter_mut().enumerate() {
                        let first = ((start + offset) as u32) << stream;
                        *node = subtree_root(signer, id, first, stream, local);
                    }
                },
            );
        }
        let mut levels: Vec<Arc<[Node]>> = vec![level];
        for height in stream + 1..=id.height {
            let children = &levels[levels.len() - 1];
            let mut parents: Arc<[Node]> =
                std::iter::repeat_n([0u32; 5], children.len() / 2).collect();
            let adrs = Adrs {
                height,
                ..id.node()
            };
            ctx.parents(
                adrs,
                0,
                children,
                Arc::get_mut(&mut parents).expect("fresh Arc is unique"),
                hashes,
            );
            levels.push(parents);
        }
        // Levels below the requested cut only existed to feed the workers.
        let levels = levels.split_off(usize::from(cut - stream));
        Self {
            height: id.height,
            cut,
            levels,
        }
    }

    pub(crate) fn cut(&self) -> u8 {
        self.cut
    }

    pub(crate) fn root(&self) -> Node {
        self.levels[self.levels.len() - 1][0]
    }

    pub(crate) fn first_leaf(&self) -> Option<Node> {
        (self.cut == 0).then(|| self.levels[0][0])
    }

    pub(crate) fn stored_bytes(&self) -> usize {
        stored_len(self.height, self.cut)
    }

    /// The same cache cut at a greater height, if this one contains it.
    pub(crate) fn retier(&self, cut: u8) -> Option<Self> {
        if cut < self.cut || cut > self.height {
            return None;
        }
        Some(Self {
            height: self.height,
            cut,
            levels: self.levels[usize::from(cut - self.cut)..].to_vec(),
        })
    }

    /// Appends the authentication path of `leaf`, bottom-up.
    ///
    /// The part below the cut is rebuilt from the seed, and the rebuilt
    /// subtree root must equal the cached node. A stale or corrupt cache is
    /// therefore reported instead of producing an invalid signature.
    pub(crate) fn auth_path(
        &self,
        signer: Signer<'_>,
        id: TreeId,
        leaf: u32,
        signature: &mut Vec<u8>,
        hashes: &mut HashCounter,
    ) -> Result<(), Error> {
        if self.cut > 0 {
            let (root, path) = subtree_auth(signer, id, leaf, self.cut, hashes);
            if root != self.levels[0][(leaf >> self.cut) as usize] {
                return Err(Error::CacheMismatch);
            }
            for node in &path {
                signature.extend_from_slice(&node_bytes(node));
            }
        }
        let stored = &self.levels[..self.levels.len() - 1];
        for (level, nodes) in stored.iter().enumerate() {
            let sibling = (leaf >> (usize::from(self.cut) + level)) ^ 1;
            signature.extend_from_slice(&node_bytes(&nodes[sibling as usize]));
        }
        Ok(())
    }

    /// Serializes the header and the stored nodes, lowest height first.
    pub(crate) fn encode(&self, ctx: &KeyContext) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(CACHE_HEADER_LEN + self.stored_bytes());
        bytes.extend_from_slice(CACHE_MAGIC);
        bytes.extend_from_slice(&[CACHE_VERSION, ctx.params.id(), self.height, self.cut]);
        bytes.extend_from_slice(&ctx.key_tag.to_be_bytes());
        for nodes in &self.levels[..self.levels.len() - 1] {
            for node in nodes.iter() {
                bytes.extend_from_slice(&node_bytes(node));
            }
        }
        bytes
    }

    /// Parses a cache blob and authenticates every stored node.
    ///
    /// Each stored node is a child in exactly one recomputed parent, and the
    /// two highest nodes must hash to the public `root`. Any altered byte
    /// fails with `CacheMismatch`. The check costs `2^(h−t) − 1`
    /// compressions and needs no secret.
    pub(crate) fn decode(
        ctx: &KeyContext,
        id: TreeId,
        root: &Node,
        bytes: &[u8],
        hashes: &mut HashCounter,
    ) -> Result<Self, Error> {
        let (header, body) = bytes
            .split_first_chunk::<CACHE_HEADER_LEN>()
            .ok_or(Error::InvalidCache)?;
        let cut = header[7];
        if header[..4] != CACHE_MAGIC[..]
            || header[4] != CACHE_VERSION
            || header[5] != ctx.params.id()
            || header[6] != id.height
            || cut > id.height
            || header[8..] != ctx.key_tag.to_be_bytes()[..]
            || body.len() != stored_len(id.height, cut)
        {
            return Err(Error::InvalidCache);
        }

        let mut levels: Vec<Arc<[Node]>> = Vec::with_capacity(usize::from(id.height - cut) + 1);
        let mut rest = body.as_chunks::<N>().0;
        for height in cut..id.height {
            let (level, tail) = rest.split_at(1 << (id.height - height));
            levels.push(level.iter().map(node_from_bytes).collect::<Arc<[Node]>>());
            rest = tail;
        }
        levels.push(Arc::from([*root]));

        // Verify each parent level in fixed L1D-sized stack chunks (zero temporary heap).
        let mut buf = [[0u32; 5]; 65];
        for level in 1..levels.len() {
            let children = &levels[level - 1];
            let expected = &levels[level];
            let adrs = Adrs {
                height: cut + level as u8,
                ..id.node()
            };
            let mut off = 0usize;
            while off < expected.len() {
                let n = (expected.len() - off).min(buf.len());
                ctx.parents(
                    adrs,
                    off as u32,
                    &children[2 * off..2 * (off + n)],
                    &mut buf[..n],
                    hashes,
                );
                if buf[..n] != expected[off..off + n] {
                    return Err(Error::CacheMismatch);
                }
                off += n;
            }
        }
        Ok(Self {
            height: id.height,
            cut,
            levels,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Backend, params::S1_20_160_V2_D2C};

    #[test]
    fn height_five_stream_and_full_cache_match_portable() {
        let params = S1_20_160_V2_D2C;
        let id = TreeId {
            layer: 1,
            tree: 3,
            height: 5,
        };
        let span = Span {
            first: 0,
            height: 5,
            base: 0,
        };
        let seed = [0x1020_3040; 8];
        let portable = KeyContext::new(params, [9; 20], 6, Backend::Portable);
        let auto = KeyContext::new(params, [9; 20], 6, Backend::Auto);
        let signer = Signer {
            ctx: &auto,
            seed: &seed,
            workers: Workers::One,
        };
        let mut reference = HashCounter::new();
        let expected = treehash(
            &portable,
            id.node(),
            span,
            &mut reference,
            |i, hashes| wots::public_key(&portable, &seed, id.layer, id.instance(i), hashes),
            |_, _, _| {},
        );
        assert_eq!(reference.blocks(), params.tree_blocks(id.height));

        let mut stream = HashCounter::new();
        assert_eq!(
            treehash_wots(signer, id, span, &mut stream, |_, _, _| {}),
            expected
        );
        assert_eq!(stream, reference);

        let mut cached = HashCounter::new();
        assert_eq!(
            TreeCache::build(signer, id, 0, &mut cached).root(),
            expected
        );
        assert_eq!(cached, reference);
    }

    #[test]
    fn tier_cuts_match_the_brief() {
        // (height, [full, 512 KB, 64 KB, root-only]) cut heights.
        for (height, cuts) in [
            (16, [0, 3, 6, 16]),
            (15, [0, 2, 5, 15]),
            (12, [0, 0, 2, 12]),
        ] {
            for (tier, cut) in CacheTier::ALL.into_iter().zip(cuts) {
                assert_eq!(tier.cut(height), cut, "{} at h = {height}", tier.name());
                assert!(stored_len(height, cut) <= tier.budget());
            }
        }
        assert_eq!(stored_len(16, 0), 2_621_400);
        assert_eq!(stored_len(15, 0), 1_310_680);
        assert_eq!(stored_len(16, 3), 327_640);
        assert_eq!(stored_len(15, 2), 327_640);
        assert_eq!(stored_len(16, 6), 40_920);
        assert_eq!(stored_len(12, 0), 163_800);
        assert_eq!(stored_len(16, 16), 0);
    }
}
