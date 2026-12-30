// SPDX-License-Identifier: MIT
//! Off-chain PORS-S1 signatures on the SHA-256 single-block layout v2.
//!
//! Three things differ from `offchain-sha256-bench`:
//!
//! 1. Every chain step, leaf, Merkle node, and grinding attempt is one
//!    SHA-256 compression from a cached per-key midstate (see [`layout`]).
//! 2. The signer keeps a tiered, root-authenticated cache of the outer XMSS
//!    tree and grinds both counters four lanes at a time from a shared
//!    eight-round prefix state.
//! 3. A two-layer profile (`S1-20-160-D2`) certifies bottom trees with a top
//!    tree, for `Q = 65,536` signatures with no state and no ledger.
//!
//! Signing takes `&Keypair` and derives everything from the seed and the
//! message, so it writes no state.

#![deny(unsafe_code)]

pub mod keccak;
pub mod keccak_evm;
pub mod layout;
mod parallel;
pub mod params;
mod pors;
mod sha256;
mod tree;
mod wire;
mod wots;

use layout::{Adrs, Domain, KeyContext, N, Node, P_LEN, node_bytes, node_from_bytes};
use params::{R_LEN, SIGNATURE_HEADER_LEN};
use sha256::{Block, State};
use tree::{TreeCache, TreeId};

pub use parallel::Workers;
pub use params::{
    Params, S1_20_160, S1_20_160_BALANCED, S1_20_160_D2, S1_20_160_V2_D2, S1_20_160_V2_D2C,
    S1_20_160_V2_SHA2,
};
pub use sha256::Backend;
pub use tree::CacheTier;
pub use wire::{Call, Rekey, Slot};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Error {
    WrongLength,
    InvalidConfig,
    NonzeroTail,
    DuplicateIndex,
    TooManyAuthNodes,
    InvalidOctopus,
    WrongWotsSum,
    TooManyTopDigits,
    WrongRoot,
    PorsGrindExhausted,
    WotsGrindExhausted,
    InvalidCache,
    CacheMismatch,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::WrongLength => "incorrect calldata or signature length",
            Self::InvalidConfig => "noncanonical REKEY configuration",
            Self::NonzeroTail => "nonzero H_msg tail",
            Self::DuplicateIndex => "PORS indices must be distinct",
            Self::TooManyAuthNodes => "Octopus authentication nodes exceed m_max",
            Self::InvalidOctopus => "invalid Octopus queue",
            Self::WrongWotsSum => "incorrect WOTS+C digit sum",
            Self::TooManyTopDigits => "WOTS+C top digits exceed the profile cap",
            Self::WrongRoot => "incorrect XMSS root",
            Self::PorsGrindExhausted => "PORS+FP exhausted the 32-bit counter",
            Self::WotsGrindExhausted => "WOTS+C exhausted the 24-bit counter",
            Self::InvalidCache => "tree cache header or length does not match this key",
            Self::CacheMismatch => "tree cache does not authenticate against the public root",
        })
    }
}

impl std::error::Error for Error {}

/// Counts SHA-256 compressions. Each worker accumulates its own count.
///
/// A grinding attempt counts as one compression although it runs 56 of the
/// 64 rounds. The one-off compression of the key-context block is counted
/// by keygen only.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HashCounter {
    blocks: u64,
}

impl HashCounter {
    pub const fn new() -> Self {
        Self { blocks: 0 }
    }

    pub const fn blocks(self) -> u64 {
        self.blocks
    }

    #[inline]
    pub(crate) fn add(&mut self, blocks: u64) {
        self.blocks += blocks;
    }

    #[cfg(test)]
    pub(crate) fn merge(&mut self, other: Self) {
        self.blocks += other.blocks;
    }
}

/// Everything the secret-key operations need, passed by value.
#[derive(Clone, Copy)]
pub(crate) struct Signer<'a> {
    pub(crate) ctx: &'a KeyContext,
    pub(crate) seed: &'a [u32; 8],
    pub(crate) workers: Workers,
}

/// Identifies one key: profile, 32-byte secret seed, Birth-Salt public seed
/// `P`, and `keyTag = (gen << 2) | slot`.
#[derive(Clone, Copy)]
pub struct KeySpec {
    pub params: Params,
    pub seed: [u8; 32],
    pub p: [u8; P_LEN],
    pub key_tag: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct PublicKey {
    ctx: KeyContext,
    root: Node,
}

impl PublicKey {
    pub fn new(params: Params, p: [u8; P_LEN], key_tag: u32, root: [u8; N]) -> Self {
        Self {
            ctx: KeyContext::new(params, p, key_tag, Backend::Auto),
            root: node_from_bytes(&root),
        }
    }

    pub fn root(&self) -> [u8; N] {
        node_bytes(&self.root)
    }

    pub const fn params(&self) -> Params {
        self.ctx.params
    }

    pub const fn p(&self) -> [u8; P_LEN] {
        self.ctx.p
    }

    pub const fn key_tag(&self) -> u32 {
        self.ctx.key_tag
    }
}

/// A signing key: the seed plus a public cache of the outer XMSS tree.
pub struct Keypair {
    public: PublicKey,
    seed_bytes: [u8; 32],
    seed: [u32; 8],
    cache: TreeCache,
}

impl Keypair {
    pub fn public_key(&self) -> PublicKey {
        self.public
    }

    /// Cut height `t` of the cache: nodes at heights `t..h−1` are stored.
    pub fn cache_cut(&self) -> u8 {
        self.cache.cut()
    }

    /// Bytes of the stored cache nodes.
    pub fn cache_bytes(&self) -> usize {
        self.cache.stored_bytes()
    }

    /// The same key with its cache cut at height `cut`, or `None` when the
    /// current cache does not contain those levels.
    pub fn with_cache_cut(&self, cut: u8) -> Option<Self> {
        let cache = self.cache.retier(cut)?;
        Some(Self {
            public: self.public,
            seed_bytes: self.seed_bytes,
            seed: self.seed,
            cache,
        })
    }

    /// The same key on a smaller memory tier.
    pub fn retier(&self, tier: CacheTier) -> Option<Self> {
        self.with_cache_cut(tier.cut(self.public.ctx.params.outer_height()))
    }

    /// Serializes the cache. The blob is public data: it holds XMSS nodes
    /// only, and [`restore`] authenticates it against the root.
    pub fn export_cache(&self) -> Vec<u8> {
        self.cache.encode(&self.public.ctx)
    }
}

impl Drop for Keypair {
    fn drop(&mut self) {
        // Best-effort wipe of the only secret. The cache is public data.
        self.seed_bytes = [0; 32];
        self.seed = [0; 8];
        std::hint::black_box((&self.seed_bytes, &self.seed));
    }
}

fn seed_words(seed: &[u8; 32]) -> [u32; 8] {
    let mut words = [0u32; 8];
    for (word, chunk) in words.iter_mut().zip(seed.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*chunk);
    }
    words
}

/// The tree keygen builds: the only tree for `d = 1`, the top tree for `d = 2`.
fn outer_tree(params: &Params) -> TreeId {
    TreeId {
        layer: params.layers() - 1,
        tree: 0,
        height: params.outer_height(),
    }
}

/// Generates a key and keeps the cache tier `tier` of its outer tree.
///
/// The compression count is `params.keygen_blocks()` for every tier and
/// worker count. `CacheTier::RootOnly` streams with an `O(h)` stack per
/// worker.
pub fn keygen(
    spec: &KeySpec,
    tier: CacheTier,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Keypair {
    let cut = tier.cut(spec.params.outer_height());
    keygen_on(spec, cut, workers, Backend::Auto, hashes)
}

/// [`keygen`] with an explicit cache cut height and SHA-256 backend.
pub fn keygen_on(
    spec: &KeySpec,
    cut: u8,
    workers: Workers,
    backend: Backend,
    hashes: &mut HashCounter,
) -> Keypair {
    let params = spec.params;
    let ctx = KeyContext::new(params, spec.p, spec.key_tag, backend);
    hashes.add(1);
    let seed = seed_words(&spec.seed);
    let signer = Signer {
        ctx: &ctx,
        seed: &seed,
        workers,
    };
    let cut = cut.min(params.outer_height());
    let cache = TreeCache::build(signer, outer_tree(&params), cut, hashes);
    let root = cache.root();
    Keypair {
        public: PublicKey { ctx, root },
        seed_bytes: spec.seed,
        seed,
        cache,
    }
}

/// Rebuilds a signing key from the seed, the public root, and a cache blob,
/// with no keygen.
///
/// Every node of the blob is authenticated against `root`, which costs
/// `2^(h−t) − 1` compressions. With a full cache, one WOTS+C public key
/// additionally binds the seed to the first leaf. Other tiers check the
/// rebuilt subtree against the cache when signing.
pub fn restore(
    spec: &KeySpec,
    root: [u8; N],
    cache: &[u8],
    hashes: &mut HashCounter,
) -> Result<Keypair, Error> {
    let params = spec.params;
    let ctx = KeyContext::new(params, spec.p, spec.key_tag, Backend::Auto);
    let root = node_from_bytes(&root);
    let outer = outer_tree(&params);
    let cache = TreeCache::decode(&ctx, outer, &root, cache, hashes)?;
    let seed = seed_words(&spec.seed);
    if let Some(first_leaf) = cache.first_leaf()
        && wots::public_key(&ctx, &seed, outer.layer, outer.instance(0), hashes) != first_leaf
    {
        return Err(Error::CacheMismatch);
    }
    Ok(Keypair {
        public: PublicKey { ctx, root },
        seed_bytes: spec.seed,
        seed,
        cache,
    })
}

/// XORs `blob` with the keystream `SHA-256(K_cache ‖ u64 counter)`, where
/// `K_cache = H(B0 ‖ ADRS{0x13} ‖ sk_seed)`. Applying it twice restores the
/// input.
///
/// This hides the tree nodes, and so the account root, from the backup
/// provider. It is privacy only: integrity comes from the root check in
/// [`restore`], and a production app should use an AEAD under `K_cache`.
pub fn cache_cipher(spec: &KeySpec, blob: &mut [u8]) {
    let ctx = KeyContext::new(spec.params, spec.p, spec.key_tag, Backend::Auto);
    let adrs = Adrs::new(Domain::CacheKey, 0, 0).words();
    let key = ctx.hash_state(
        &layout::block_seed(adrs, &seed_words(&spec.seed)),
        &mut HashCounter::new(),
    );
    // One block per 32 keystream bytes: the 32-byte key, a 64-bit counter,
    // and the padding of a 40-byte message.
    let mut block: Block = [0; 16];
    block[..8].copy_from_slice(&key);
    block[10] = 0x8000_0000;
    block[15] = 8 * 40;
    for (counter, chunk) in blob.chunks_mut(32).enumerate() {
        block[8] = (counter as u64 >> 32) as u32;
        block[9] = counter as u32;
        let mut state = sha256::IV;
        sha256::compress(ctx.backend, &mut state, &block);
        for (byte, pad) in chunk.iter_mut().zip(sha256::state_bytes(&state)) {
            *byte ^= pad;
        }
    }
}

#[derive(Clone, Copy)]
enum Action<'a> {
    Call(&'a Call<'a>),
    Rekey(&'a Rekey),
}

impl Action<'_> {
    fn domain(self) -> Domain {
        match self {
            Self::Call(_) => Domain::MuCall,
            Self::Rekey(_) => Domain::MuRekey,
        }
    }

    fn with_fields<T>(self, f: impl FnOnce(&[u8]) -> T) -> T {
        match self {
            Self::Call(call) => {
                let len = 76 + call.data.len();
                if len <= 192 {
                    let mut buf = [0u8; 192];
                    buf[0..8].copy_from_slice(&call.chain_id.to_be_bytes());
                    buf[8..28].copy_from_slice(&call.account);
                    buf[28..32].copy_from_slice(&call.nonce.to_be_bytes());
                    buf[32..40].copy_from_slice(&call.valid_until.to_be_bytes());
                    buf[40..60].copy_from_slice(&call.to);
                    buf[60..76].copy_from_slice(&call.value.to_be_bytes());
                    buf[76..len].copy_from_slice(call.data);
                    f(&buf[..len])
                } else {
                    f(&self.fields())
                }
            }
            Self::Rekey(rekey) => {
                let mut buf = [0u8; 128];
                buf[8..28].copy_from_slice(&rekey.account);
                buf[28..32].copy_from_slice(&rekey.new_epoch.to_be_bytes());
                for (i, slot) in rekey.config.iter().enumerate() {
                    let off = 32 + 24 * i;
                    buf[off..off + 20].copy_from_slice(&slot.root);
                    buf[off + 20..off + 24].copy_from_slice(&slot.key_tag.to_be_bytes());
                }
                f(&buf)
            }
        }
    }

    fn fields(self) -> Vec<u8> {
        let mut fields = Vec::new();
        match self {
            Self::Call(call) => {
                fields.extend_from_slice(&call.chain_id.to_be_bytes());
                fields.extend_from_slice(&call.account);
                fields.extend_from_slice(&call.nonce.to_be_bytes());
                fields.extend_from_slice(&call.valid_until.to_be_bytes());
                fields.extend_from_slice(&call.to);
                fields.extend_from_slice(&call.value.to_be_bytes());
                fields.extend_from_slice(call.data);
            }
            Self::Rekey(rekey) => {
                fields.extend_from_slice(&0u64.to_be_bytes());
                fields.extend_from_slice(&rekey.account);
                fields.extend_from_slice(&rekey.new_epoch.to_be_bytes());
                for slot in &rekey.config {
                    slot.append_to(&mut fields);
                }
            }
        }
        fields
    }
}

/// `R = H(B0 ‖ ADRS{PRF_R} ‖ sk_seed ‖ domain ‖ root ‖ fields)[0..16]`.
fn randomizer(
    key: &Keypair,
    domain: Domain,
    fields: &[u8],
    hashes: &mut HashCounter,
) -> [u8; R_LEN] {
    let root = node_bytes(&key.public.root);
    let state = key.public.ctx.digest(
        Adrs::new(Domain::PrfR, 0, 0),
        &[&key.seed_bytes[..], &[domain as u8][..], &root[..], fields],
        hashes,
    );
    let mut r = [0u8; R_LEN];
    r.copy_from_slice(&sha256::state_bytes(&state)[..R_LEN]);
    r
}

/// `μ = H(B0 ‖ ADRS{MU_*} ‖ root ‖ R ‖ fields)`. `R` precedes the raw
/// action fields, which keeps the message hash above the 128-bit collision
/// cap of a pre-hashed digest (SPEC §4.3).
fn mu(
    public: &PublicKey,
    domain: Domain,
    r: &[u8; R_LEN],
    fields: &[u8],
    hashes: &mut HashCounter,
) -> State {
    let root = node_bytes(&public.root);
    public.ctx.digest(
        Adrs::new(domain, 0, 0),
        &[&root[..], &r[..], fields],
        hashes,
    )
}

/// Bit length of `B0 ‖ ADRS ‖ μ ‖ ctrF`.
const H_MSG_BITS: u32 = 8 * (64 + 12 + 32 + 4);

/// The grinding block `ADRS{H_MSG} ‖ μ ‖ ctrF` (48 bytes). Only word 11
/// depends on the counter, so the first eight rounds are shared.
fn h_msg_block(mu: &State, ctr_f: u32) -> Block {
    let mut block = [0u32; 16];
    block[..3].copy_from_slice(&Adrs::new(Domain::HMsg, 0, 0).words());
    block[3..11].copy_from_slice(mu);
    block[11] = ctr_f;
    block[12] = 0x8000_0000;
    block[15] = H_MSG_BITS;
    block
}

pub fn sign_call(
    key: &Keypair,
    call: &Call<'_>,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    wire::call_data_len(call)?;
    sign(key, Action::Call(call), workers, hashes)
}

pub fn sign_rekey(
    key: &Keypair,
    rekey: &Rekey,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    wire::check_config(&rekey.config)?;
    sign(key, Action::Rekey(rekey), workers, hashes)
}

fn sign(
    key: &Keypair,
    action: Action<'_>,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    let ctx = &key.public.ctx;
    let params = ctx.params;
    let signer = Signer {
        ctx,
        seed: &key.seed,
        workers,
    };
    let domain = action.domain();
    let (r, mu) = action.with_fields(|fields| {
        let r = randomizer(key, domain, fields, hashes);
        let mu = mu(&key.public, domain, &r, fields, hashes);
        (r, mu)
    });

    // ctrF grind: one compression per attempt from the key midstate, minus
    // the eight rounds that do not depend on the counter.
    let template = h_msg_block(&mu, 0);
    let prefix = sha256::prefix8(&ctx.midstate, &template);
    let tail_mask = (1u32 << params.z) - 1;
    let chunk = if params.top_height == 0 { 1024 } else { 512 };
    let v2_top6_filter =
        params.z == 2 && params.pors_height == 18 && params.k == 11 && params.m_max == 121;
    let (ctr_f, (selection, auth_count)) = parallel::find_chunked(
        u32::MAX,
        chunk,
        false,
        workers,
        hashes,
        |first, count, local| {
            let mut hit: Option<(u32, (pors::Selection, usize))> = None;
            let (_, blocks) = sha256::ctr_f_scan_4x(
                ctx.backend,
                &prefix,
                &template,
                first,
                count,
                tail_mask,
                v2_top6_filter,
                &mut |ctr, state| {
                    if let Ok(found) = pors::select_and_count_state(&params, &state) {
                        hit = Some((ctr, found));
                        true
                    } else {
                        false
                    }
                },
            );
            local.add(blocks);
            hit
        },
    )
    .ok_or(Error::PorsGrindExhausted)?;

    let mut signature = Vec::with_capacity(params.signature_len(auth_count));
    signature.extend_from_slice(&r);
    signature.extend_from_slice(&ctr_f.to_be_bytes());
    signature.extend_from_slice(&[0; 3]);
    let leaf = selection.leaf;
    let outer = outer_tree(&params);
    if params.top_height == 0 {
        let pors_root = pors::open(signer, &selection, &mut signature, hashes)?;
        let ctr_w = wots::sign(signer, 0, leaf, &pors_root, &mut signature, hashes)?;
        signature[R_LEN + 4..SIGNATURE_HEADER_LEN].copy_from_slice(&ctr_w);
        key.cache
            .auth_path(signer, outer, leaf, &mut signature, hashes)?;
    } else {
        // In d = 2, PORS opening and bottom-XMSS subtree rebuild are independent:
        // fuse both chunk queues into a single parallel dispatch to save a thread spawn
        // and balance work across all workers.
        let bottom = TreeId {
            layer: 0,
            tree: leaf >> params.xmss_height,
            height: params.xmss_height,
        };
        let local = leaf & ((1 << params.xmss_height) - 1);
        let (pors_root, bottom_root, path) = if workers == Workers::One {
            let pors_root = pors::open(signer, &selection, &mut signature, hashes)?;
            let (bottom_root, path) =
                tree::subtree_auth(signer, bottom, local, bottom.height, hashes);
            (pors_root, bottom_root, path)
        } else {
            let p_plan = pors::plan_open(&params, workers, &selection)?;
            let b_plan = tree::plan_subtree_auth(workers, bottom, local, bottom.height);
            let n_pors = 1usize << p_plan.split;
            let n_bot = 1usize << b_plan.split;
            enum ChunkOut {
                Pors((Node, Vec<(usize, Node)>)),
                Bot((Node, Vec<(u8, Node)>)),
            }
            // Schedule heavier bottom-XMSS chunks first (LPT) so workers do not
            // stall on a late bottom-tree chunk after smaller PORS chunks finish.
            let combined =
                parallel::map_indices(n_bot + n_pors, workers, hashes, |idx, local_h| {
                    if idx < n_bot {
                        ChunkOut::Bot(tree::run_subtree_chunk(signer, &b_plan, idx, local_h))
                    } else {
                        ChunkOut::Pors(pors::run_stream_chunk(
                            signer,
                            leaf,
                            &p_plan,
                            (idx - n_bot) as u32,
                            local_h,
                        ))
                    }
                });
            let mut p_chunks = Vec::with_capacity(n_pors);
            let mut b_chunks = Vec::with_capacity(n_bot);
            for item in combined {
                match item {
                    ChunkOut::Pors(v) => p_chunks.push(v),
                    ChunkOut::Bot(v) => b_chunks.push(v),
                }
            }
            let pors_root = pors::finish_open(
                signer,
                &selection,
                &p_plan,
                p_chunks,
                &mut signature,
                hashes,
            );
            let (bottom_root, path) = tree::finish_subtree_auth(ctx, &b_plan, b_chunks, hashes);
            (pors_root, bottom_root, path)
        };
        let ctr_w = wots::sign(signer, 0, leaf, &pors_root, &mut signature, hashes)?;
        signature[R_LEN + 4..SIGNATURE_HEADER_LEN].copy_from_slice(&ctr_w);
        for node in &path {
            signature.extend_from_slice(&node_bytes(node));
        }
        let ctr_at = signature.len();
        signature.extend_from_slice(&[0; 3]);
        let ctr_w = wots::sign(signer, 1, bottom.tree, &bottom_root, &mut signature, hashes)?;
        signature[ctr_at..ctr_at + 3].copy_from_slice(&ctr_w);
        key.cache
            .auth_path(signer, outer, bottom.tree, &mut signature, hashes)?;
    }
    debug_assert_eq!(signature.len(), params.signature_len(auth_count));
    Ok(signature)
}

pub fn verify_call(
    public: &PublicKey,
    call: &Call<'_>,
    signature: &[u8],
    hashes: &mut HashCounter,
) -> Result<(), Error> {
    wire::call_data_len(call)?;
    verify(public, Action::Call(call), signature, hashes)
}

pub fn verify_rekey(
    public: &PublicKey,
    rekey: &Rekey,
    signature: &[u8],
    hashes: &mut HashCounter,
) -> Result<(), Error> {
    verify(public, Action::Rekey(rekey), signature, hashes)?;
    wire::check_config(&rekey.config)
}

fn read_bytes<const LEN: usize>(input: &mut &[u8]) -> Result<[u8; LEN], Error> {
    let (head, rest) = input.split_first_chunk().ok_or(Error::WrongLength)?;
    *input = rest;
    Ok(*head)
}

fn read_node(input: &mut &[u8]) -> Result<Node, Error> {
    Ok(node_from_bytes(&read_bytes(input)?))
}

/// Climbs an XMSS authentication path from `leaf` to the tree root.
fn climb(
    ctx: &KeyContext,
    id: TreeId,
    leaf: u32,
    mut node: Node,
    path: &mut &[u8],
    hashes: &mut HashCounter,
) -> Result<Node, Error> {
    for level in 0..id.height {
        let sibling = read_node(path)?;
        let (left, right) = if (leaf >> level) & 1 == 0 {
            (node, sibling)
        } else {
            (sibling, node)
        };
        let adrs = Adrs {
            node_idx: leaf >> (level + 1),
            height: level + 1,
            ..id.node()
        };
        node = ctx.th2(adrs, &left, &right, hashes);
    }
    Ok(node)
}

fn verify(
    public: &PublicKey,
    action: Action<'_>,
    signature: &[u8],
    hashes: &mut HashCounter,
) -> Result<(), Error> {
    let ctx = &public.ctx;
    let params = ctx.params;
    let mut input = signature;
    let r: [u8; R_LEN] = read_bytes(&mut input)?;
    let ctr_f = u32::from_be_bytes(read_bytes(&mut input)?);
    let ctr_w: [u8; 3] = read_bytes(&mut input)?;
    let mu = action.with_fields(|fields| mu(public, action.domain(), &r, fields, hashes));
    let digest = ctx.hash_state(&h_msg_block(&mu, ctr_f), hashes);
    let (selection, m) = pors::select_and_count_state_verify(&params, &digest)?;
    if input.len() != params.signature_len(m) - SIGNATURE_HEADER_LEN {
        return Err(Error::WrongLength);
    }

    let (secrets, rest) = input.split_at(params.k * N);
    let (auth, rest) = rest.split_at(m * N);
    let (chains, mut rest) = rest.split_at(params.l * N);
    let leaf = selection.leaf;
    let pors_root = pors::verify(ctx, &selection, secrets, auth, hashes)?;
    let mut node = wots::verify(ctx, 0, leaf, &pors_root, ctr_w, chains, hashes)?;

    // With one layer the hypertree leaf is below 2^xmss_height, so `tree` is 0.
    let bottom = TreeId {
        layer: 0,
        tree: leaf >> params.xmss_height,
        height: params.xmss_height,
    };
    let local = leaf & ((1 << params.xmss_height) - 1);
    node = climb(ctx, bottom, local, node, &mut rest, hashes)?;
    if params.top_height > 0 {
        let ctr_w: [u8; 3] = read_bytes(&mut rest)?;
        let (chains, path) = rest.split_at(params.l * N);
        rest = path;
        node = wots::verify(ctx, 1, bottom.tree, &node, ctr_w, chains, hashes)?;
        node = climb(
            ctx,
            outer_tree(&params),
            bottom.tree,
            node,
            &mut rest,
            hashes,
        )?;
    }
    if !rest.is_empty() {
        return Err(Error::WrongLength);
    }
    if node != public.root {
        return Err(Error::WrongRoot);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
