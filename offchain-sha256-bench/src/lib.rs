// SPDX-License-Identifier: MIT
//! Offline benchmark implementation of standalone PORS-S1 signatures.

#![deny(unsafe_code)]

pub mod adrs;
mod keccak;
mod octopus;
mod parallel;
pub mod params;
mod sha256;
mod wire;
mod wots;

use adrs::{ADRS_LEN, Adrs, Domain, P_LEN, PREFIX_LEN};
use parallel::{fill_ranges, generate_nodes};
use params::{R_LEN, SIGNATURE_HEADER_LEN};

pub use parallel::Workers;
pub use params::{Params, S1_16_128, S1_20_160, S1_20_160_BALANCED, S1_20_160_STARK};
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
    WrongRoot,
    PorsGrindExhausted,
    WotsGrindExhausted,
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
            Self::WrongRoot => "incorrect XMSS root",
            Self::PorsGrindExhausted => "PORS+FP exhausted the 32-bit counter",
            Self::WotsGrindExhausted => "WOTS+C exhausted the 24-bit counter",
        })
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HashAlgorithm {
    #[default]
    Sha256,
    Keccak256,
}

impl HashAlgorithm {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Keccak256 => "Keccak-256",
        }
    }

    pub fn backend(self) -> &'static str {
        match self {
            Self::Sha256 if sha256::hardware_available() => "ARMv8 SHA2",
            Self::Sha256 => "portable Rust",
            Self::Keccak256 => "portable Rust",
        }
    }

    #[inline]
    fn digest(self, input: &[u8]) -> [u8; 32] {
        match self {
            Self::Sha256 => sha256::digest(input),
            Self::Keccak256 => keccak::keccak256(input),
        }
    }
}

/// Counts hash calls and SHA-256 compression blocks or Keccak-f permutations.
/// Each worker accumulates its own counts.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HashCounter {
    algorithm: HashAlgorithm,
    calls: u64,
    units: u64,
}

impl HashCounter {
    pub const fn new(algorithm: HashAlgorithm) -> Self {
        Self {
            algorithm,
            calls: 0,
            units: 0,
        }
    }

    pub const fn calls(self) -> u64 {
        self.calls
    }

    pub const fn units(self) -> u64 {
        self.units
    }

    fn merge(&mut self, local: Self) {
        debug_assert_eq!(self.algorithm, local.algorithm);
        self.calls += local.calls;
        self.units += local.units;
    }

    #[inline]
    fn hash(&mut self, input: &[u8]) -> [u8; 32] {
        self.calls += 1;
        self.units += match self.algorithm {
            HashAlgorithm::Sha256 => sha256::blocks(input.len()),
            HashAlgorithm::Keccak256 => 1 + (input.len() / keccak::RATE) as u64,
        };
        self.algorithm.digest(input)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct KeyContext<const N: usize> {
    p: [u8; P_LEN],
    params: Params<N>,
    key_tag: u32,
}

impl<const N: usize> KeyContext<N> {
    fn address(self, domain: Domain, instance: u32) -> Adrs {
        Adrs {
            instance,
            ..Adrs::daily(domain, self.params.id, self.key_tag)
        }
    }

    #[inline]
    fn write_prefix(self, out: &mut [u8], address: Adrs) {
        out[..P_LEN].copy_from_slice(&self.p);
        out[P_LEN..PREFIX_LEN].copy_from_slice(&address.to_bytes());
    }

    #[inline]
    fn secret(self, seed: &[u8; 32], address: Adrs, hashes: &mut HashCounter) -> [u8; N] {
        let mut input = [0; 32 + PREFIX_LEN];
        input[..32].copy_from_slice(seed);
        self.write_prefix(&mut input[32..], address);
        hashes.hash(&input)[..N].try_into().unwrap()
    }

    #[inline]
    fn node_hash(
        self,
        address: Adrs,
        left: &[u8; N],
        right: Option<&[u8; N]>,
        hashes: &mut HashCounter,
    ) -> [u8; N] {
        let mut input = [0; PREFIX_LEN + 40];
        self.write_prefix(&mut input, address);
        let mut end = PREFIX_LEN + N;
        input[PREFIX_LEN..end].copy_from_slice(left);
        if let Some(right) = right {
            input[end..end + N].copy_from_slice(right);
            end += N;
        }
        hashes.hash(&input[..end])[..N].try_into().unwrap()
    }

    fn parent(
        self,
        address: Adrs,
        height: u8,
        node_idx: u32,
        left: &[u8; N],
        right: &[u8; N],
        hashes: &mut HashCounter,
    ) -> [u8; N] {
        self.node_hash(
            Adrs {
                height,
                node_idx,
                ..address
            },
            left,
            Some(right),
            hashes,
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKey<const N: usize> {
    ctx: KeyContext<N>,
    root: [u8; N],
}

impl<const N: usize> PublicKey<N> {
    pub const fn new(params: Params<N>, p: [u8; P_LEN], key_tag: u32, root: [u8; N]) -> Self {
        Self {
            ctx: KeyContext { p, params, key_tag },
            root,
        }
    }

    pub const fn root(&self) -> &[u8; N] {
        &self.root
    }

    pub const fn key_tag(&self) -> u32 {
        self.ctx.key_tag
    }
}

pub struct Keypair<const N: usize> {
    public: PublicKey<N>,
    seed: [u8; 32],
    xmss: MerkleTree<N>,
}

impl<const N: usize> Keypair<N> {
    pub const fn public_key(&self) -> PublicKey<N> {
        self.public
    }
}

/// Generate a key from a caller-supplied secret seed and cache its XMSS nodes.
pub fn keygen<const N: usize>(
    params: Params<N>,
    seed: [u8; 32],
    p: [u8; P_LEN],
    key_tag: u32,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Keypair<N> {
    let ctx = KeyContext { p, params, key_tag };
    // XMSS leaves are WOTS public keys. PORS trees are built during signing.
    let leaves = generate_nodes(1 << params.xmss_height, workers, hashes, |ix, hashes| {
        wots::public_key(ctx, &seed, ix, hashes)
    });
    let xmss = MerkleTree::build(
        leaves,
        params.xmss_height,
        ctx.address(Domain::XmssNode, 0),
        ctx,
        workers,
        hashes,
    );
    Keypair {
        public: PublicKey {
            ctx,
            root: xmss.root(),
        },
        seed,
        xmss,
    }
}

/// Compute the public key without caching the XMSS authentication paths.
/// Each worker retains at most one pending node per subtree level.
pub fn keygen_root<const N: usize>(
    params: Params<N>,
    seed: [u8; 32],
    p: [u8; P_LEN],
    key_tag: u32,
    workers: Workers,
    hashes: &mut HashCounter,
) -> PublicKey<N> {
    let ctx = KeyContext { p, params, key_tag };
    let top_height = params.xmss_height.min(workers.count().ilog2() as u8);
    let subtree_height = params.xmss_height - top_height;
    let mut roots = vec![[0; N]; 1 << top_height];
    fill_ranges(&mut roots, workers, 1, hashes, |start, roots, local| {
        for (i, root) in roots.iter_mut().enumerate() {
            let first_leaf = ((start + i) as u32) << subtree_height;
            *root = treehash(ctx, first_leaf, subtree_height, 0, local, |index, local| {
                wots::public_key(ctx, &seed, index, local)
            });
        }
    });
    let root = treehash(ctx, 0, top_height, subtree_height, hashes, |index, _| {
        roots[index as usize]
    });
    PublicKey { ctx, root }
}

fn treehash<const N: usize>(
    ctx: KeyContext<N>,
    start: u32,
    height: u8,
    base_height: u8,
    hashes: &mut HashCounter,
    leaf: impl Fn(u32, &mut HashCounter) -> [u8; N],
) -> [u8; N] {
    let address = ctx.address(Domain::XmssNode, 0);
    let mut stack = vec![[0; N]; usize::from(height)];
    for offset in 0..(1u32 << height) {
        let index = start + offset;
        let mut node = leaf(index, hashes);
        let merges = offset.trailing_ones() as usize;
        for (level, left) in stack[..merges].iter().enumerate() {
            node = ctx.parent(
                address,
                base_height + (level + 1) as u8,
                index >> (level + 1),
                left,
                &node,
                hashes,
            );
        }
        if merges == stack.len() {
            return node;
        }
        stack[merges] = node;
    }
    unreachable!("a complete subtree produces one root")
}

struct MerkleTree<const N: usize> {
    levels: Vec<Vec<[u8; N]>>,
}

impl<const N: usize> MerkleTree<N> {
    fn build(
        leaves: Vec<[u8; N]>,
        height: u8,
        address: Adrs,
        ctx: KeyContext<N>,
        workers: Workers,
        hashes: &mut HashCounter,
    ) -> Self {
        let mut levels = Vec::with_capacity(usize::from(height) + 1);
        levels.push(leaves);
        for height in 1..=height {
            let children = levels.last().unwrap();
            #[cfg(target_arch = "aarch64")]
            if address.domain == Domain::XmssNode
                && hashes.algorithm == HashAlgorithm::Sha256
                && matches!(N, 16 | 20)
                && sha256::hardware_available()
            {
                let mut parents = vec![[0; N]; children.len() / 2];
                let tier_workers = if parents.len() < 128 {
                    Workers::One
                } else {
                    workers
                };
                let mut prefix = [0; PREFIX_LEN];
                ctx.write_prefix(&mut prefix, Adrs { height, ..address });
                fill_ranges(
                    &mut parents,
                    tier_workers,
                    2,
                    hashes,
                    |start, parents, local| {
                        let children = &children[2 * start..2 * (start + parents.len())];
                        sha256::arm::merkle_parents(&prefix, start, children, parents);
                        local.calls += parents.len() as u64;
                        local.units += 2 * parents.len() as u64;
                    },
                );
                levels.push(parents);
                continue;
            }
            let parents =
                generate_nodes(children.len() / 2, workers, hashes, |node_idx, hashes| {
                    let left = &children[node_idx as usize * 2];
                    let right = &children[node_idx as usize * 2 + 1];
                    ctx.parent(address, height, node_idx, left, right, hashes)
                });
            levels.push(parents);
        }
        Self { levels }
    }

    fn at(&self, level: u8, ix: u32) -> [u8; N] {
        self.levels[level as usize][ix as usize]
    }

    fn root(&self) -> [u8; N] {
        self.levels.last().unwrap()[0]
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

fn mu<const N: usize>(
    public: &PublicKey<N>,
    domain: Domain,
    r: &[u8; R_LEN],
    fields: &[u8],
    hashes: &mut HashCounter,
) -> [u8; 32] {
    let mut input = vec![0; PREFIX_LEN];
    public
        .ctx
        .write_prefix(&mut input, public.ctx.address(domain, 0));
    input.extend_from_slice(&public.root);
    input.extend_from_slice(r);
    input.extend_from_slice(fields);
    hashes.hash(&input)
}

fn randomizer<const N: usize>(
    key: &Keypair<N>,
    domain: Domain,
    fields: &[u8],
    hashes: &mut HashCounter,
) -> [u8; R_LEN] {
    let mut input = vec![0; 32 + PREFIX_LEN];
    input[..32].copy_from_slice(&key.seed);
    let ctx = key.public.ctx;
    ctx.write_prefix(&mut input[32..], ctx.address(Domain::PrfR, 0));
    // The reference PRF suffix binds the domain, root, and raw action fields.
    input.push(domain as u8);
    input.extend_from_slice(key.public.root());
    input.extend_from_slice(fields);
    hashes.hash(&input)[..R_LEN].try_into().unwrap()
}

fn h_msg(p: &[u8; P_LEN], mu: &[u8; 32], ctr_f: [u8; 4], hashes: &mut HashCounter) -> [u8; 32] {
    let mut input = [0; P_LEN + ADRS_LEN + 32 + 4];
    // ADRS{0x00} from §4.3. The key context is bound through mu.
    input[..P_LEN].copy_from_slice(p);
    input[PREFIX_LEN..PREFIX_LEN + 32].copy_from_slice(mu);
    input[PREFIX_LEN + 32..].copy_from_slice(&ctr_f);
    hashes.hash(&input)
}

pub fn sign_call<const N: usize>(
    key: &Keypair<N>,
    call: &Call<'_>,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    wire::call_data_len(call)?;
    sign(key, Action::Call(call), workers, hashes)
}

pub fn sign_rekey<const N: usize>(
    key: &Keypair<N>,
    rekey: &Rekey,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    wire::check_config::<N>(&rekey.config)?;
    sign(key, Action::Rekey(rekey), workers, hashes)
}

fn sign<const N: usize>(
    key: &Keypair<N>,
    action: Action<'_>,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    let ctx = key.public.ctx;
    let domain = action.domain();
    let fields = action.fields();
    let r = randomizer(key, domain, &fields, hashes);
    let mu = mu(&key.public, domain, &r, &fields, hashes);
    let (ctr_f, (selection, auth_count)) =
        parallel::find(u32::MAX, workers, hashes, |ctr_f, local| {
            let digest = h_msg(&ctx.p, &mu, ctr_f.to_be_bytes(), local);
            let selection = octopus::select(ctx.params, &digest).ok()?;
            let count = octopus::auth_count(ctx.params, &selection).ok()?;
            Some((selection, count))
        })
        .ok_or(Error::PorsGrindExhausted)?;

    let mut signature = Vec::with_capacity(ctx.params.signature_len(auth_count));
    signature.extend_from_slice(&r);
    signature.extend_from_slice(&ctr_f.to_be_bytes());
    signature.extend_from_slice(&[0; 3]);
    let root = octopus::open(ctx, &key.seed, &selection, &mut signature, workers, hashes)?;
    let ctr_w = wots::sign(
        ctx,
        &key.seed,
        selection.leaf,
        &root,
        &mut signature,
        workers,
        hashes,
    )?;
    signature[20..SIGNATURE_HEADER_LEN].copy_from_slice(&ctr_w);
    for level in 0..ctx.params.xmss_height {
        signature.extend_from_slice(&key.xmss.at(level, (selection.leaf >> level) ^ 1));
    }
    debug_assert_eq!(signature.len(), ctx.params.signature_len(auth_count));
    Ok(signature)
}

pub fn verify_call<const N: usize>(
    public: &PublicKey<N>,
    call: &Call<'_>,
    signature: &[u8],
    hashes: &mut HashCounter,
) -> Result<(), Error> {
    wire::call_data_len(call)?;
    verify(public, Action::Call(call), signature, hashes)
}

pub fn verify_rekey<const N: usize>(
    public: &PublicKey<N>,
    rekey: &Rekey,
    signature: &[u8],
    hashes: &mut HashCounter,
) -> Result<(), Error> {
    verify(public, Action::Rekey(rekey), signature, hashes)?;
    wire::check_config::<N>(&rekey.config)
}

fn verify<const N: usize>(
    public: &PublicKey<N>,
    action: Action<'_>,
    signature: &[u8],
    hashes: &mut HashCounter,
) -> Result<(), Error> {
    let mut rest = signature;
    verify_prefix(public, action, &mut rest, hashes)?;
    if !rest.is_empty() {
        return Err(Error::WrongLength);
    }
    Ok(())
}

fn read_node<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let (node, rest) = input.split_first_chunk().ok_or(Error::WrongLength)?;
    *input = rest;
    Ok(*node)
}

fn verify_prefix<const N: usize>(
    public: &PublicKey<N>,
    action: Action<'_>,
    input: &mut &[u8],
    hashes: &mut HashCounter,
) -> Result<(), Error> {
    let ctx = public.ctx;
    let params = ctx.params;
    let r = read_node(input)?;
    let ctr_f = read_node(input)?;
    let ctr_w = read_node(input)?;
    let mu = mu(public, action.domain(), &r, &action.fields(), hashes);
    let digest = h_msg(&ctx.p, &mu, ctr_f, hashes);
    let selection = octopus::select(params, &digest)?;
    let m = octopus::auth_count(params, &selection)?;

    let body_len = params.signature_len(m) - SIGNATURE_HEADER_LEN;
    let (body, remaining) = input.split_at_checked(body_len).ok_or(Error::WrongLength)?;
    let (secrets, rest) = body.split_at(params.k * N);
    let (auth, rest) = rest.split_at(m * N);
    let (wots, path) = rest.split_at(params.l * N);
    let pors_root = octopus::verify(ctx, &selection, secrets, auth, hashes)?;
    let mut root = wots::verify(ctx, selection.leaf, &pors_root, ctr_w, wots, hashes)?;
    for (level, sibling) in path.as_chunks::<N>().0.iter().enumerate() {
        let (left, right) = if (selection.leaf >> level) & 1 == 0 {
            (&root, sibling)
        } else {
            (sibling, &root)
        };
        let address = Adrs {
            node_idx: selection.leaf >> (level + 1),
            height: (level + 1) as u8,
            ..ctx.address(Domain::XmssNode, 0)
        };
        root = ctx.node_hash(address, left, Some(right), hashes);
    }
    if root != public.root {
        return Err(Error::WrongRoot);
    }
    *input = remaining;
    Ok(())
}

#[cfg(test)]
mod tests;
