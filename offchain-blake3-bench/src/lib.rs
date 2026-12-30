// SPDX-License-Identifier: MIT
//! Standalone PORS-S1 daily-lane signature benchmark core.

#![deny(unsafe_code)]

pub mod adrs;
mod blake3;
pub mod hash;
mod keccak;
mod octopus;
mod parallel;
pub mod params;
#[allow(unsafe_code)]
mod sha256;
mod wire;
mod wots;

use adrs::{ADRS_LEN, Adrs, Domain, P_LEN, PREFIX_LEN};
pub use hash::{Backend, HashCounter};
pub use parallel::Workers;
use parallel::{generate_nodes, grind};
use params::{R_LEN, SIGNATURE_HEADER_LEN};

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
    fn secret_input(self, seed: &[u8; 32], address: Adrs) -> [u8; 32 + PREFIX_LEN] {
        let mut input = [0; 32 + PREFIX_LEN];
        input[..32].copy_from_slice(seed);
        self.write_prefix(&mut input[32..], address);
        input
    }

    #[inline]
    fn secret<H: Backend>(
        self,
        seed: &[u8; 32],
        address: Adrs,
        hashes: &mut HashCounter<H>,
    ) -> [u8; N] {
        hashes.hash(&self.secret_input(seed, address))[..N]
            .try_into()
            .unwrap()
    }

    #[inline]
    fn secret4<H: Backend>(
        self,
        seed: &[u8; 32],
        addresses: [Adrs; 4],
        hashes: &mut HashCounter<H>,
    ) -> [[u8; N]; 4] {
        let inputs = addresses.map(|address| self.secret_input(seed, address));
        hashes
            .hash4(inputs.each_ref().map(|input| input.as_slice()))
            .map(|digest| digest[..N].try_into().unwrap())
    }

    #[inline]
    fn node_input(
        self,
        address: Adrs,
        left: &[u8; N],
        right: Option<&[u8; N]>,
    ) -> [u8; PREFIX_LEN + 40] {
        let mut input = [0; PREFIX_LEN + 40];
        self.write_prefix(&mut input, address);
        input[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(left);
        if let Some(right) = right {
            input[PREFIX_LEN + N..PREFIX_LEN + 2 * N].copy_from_slice(right);
        }
        input
    }

    #[inline]
    fn node_hash<H: Backend>(
        self,
        address: Adrs,
        left: &[u8; N],
        right: Option<&[u8; N]>,
        hashes: &mut HashCounter<H>,
    ) -> [u8; N] {
        let end = PREFIX_LEN + N * (1 + usize::from(right.is_some()));
        let input = self.node_input(address, left, right);
        hashes.hash(&input[..end])[..N].try_into().unwrap()
    }

    #[inline]
    fn node_hash4<H: Backend>(
        self,
        addresses: [Adrs; 4],
        lefts: [&[u8; N]; 4],
        rights: Option<[&[u8; N]; 4]>,
        hashes: &mut HashCounter<H>,
    ) -> [[u8; N]; 4] {
        let end = PREFIX_LEN + N * (1 + usize::from(rights.is_some()));
        let inputs = std::array::from_fn(|i| {
            self.node_input(addresses[i], lefts[i], rights.map(|right| right[i]))
        });
        hashes
            .hash4(inputs.each_ref().map(|input| &input[..end]))
            .map(|digest| digest[..N].try_into().unwrap())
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
pub fn keygen<const N: usize, H: Backend>(
    params: Params<N>,
    seed: [u8; 32],
    p: [u8; P_LEN],
    key_tag: u32,
    workers: Workers,
    hashes: &mut HashCounter<H>,
) -> Keypair<N> {
    let ctx = KeyContext { p, params, key_tag };
    // The XMSS leaves are WOTS public keys.
    let leaves = generate_nodes(
        1 << params.xmss_height,
        workers,
        hashes,
        |ix, hashes| wots::public_key(ctx, &seed, ix, hashes),
        |indices, hashes| wots::public_key4(ctx, &seed, indices, hashes),
    );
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

struct MerkleTree<const N: usize> {
    levels: Vec<Vec<[u8; N]>>,
}

impl<const N: usize> MerkleTree<N> {
    fn build<H: Backend>(
        leaves: Vec<[u8; N]>,
        height: u8,
        address: Adrs,
        ctx: KeyContext<N>,
        workers: Workers,
        hashes: &mut HashCounter<H>,
    ) -> Self {
        let mut levels = Vec::with_capacity(usize::from(height) + 1);
        levels.push(leaves);
        for height in 1..=height {
            let children = levels.last().unwrap().as_chunks::<2>().0;
            let parent_address = |node_idx| Adrs {
                node_idx,
                height,
                ..address
            };
            let parents = generate_nodes(
                children.len(),
                workers,
                hashes,
                |index, hashes| {
                    let [left, right] = &children[index as usize];
                    ctx.node_hash(parent_address(index), left, Some(right), hashes)
                },
                |indices, hashes| {
                    let pairs = indices.map(|index| &children[index as usize]);
                    ctx.node_hash4(
                        indices.map(parent_address),
                        pairs.map(|pair| &pair[0]),
                        Some(pairs.map(|pair| &pair[1])),
                        hashes,
                    )
                },
            );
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

fn mu<const N: usize, H: Backend>(
    public: &PublicKey<N>,
    domain: Domain,
    r: &[u8; R_LEN],
    fields: &[u8],
    hashes: &mut HashCounter<H>,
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

fn randomizer<const N: usize, H: Backend>(
    key: &Keypair<N>,
    domain: Domain,
    fields: &[u8],
    hashes: &mut HashCounter<H>,
) -> [u8; R_LEN] {
    let mut input = vec![0; 32 + PREFIX_LEN];
    input[..32].copy_from_slice(&key.seed);
    let ctx = key.public.ctx;
    ctx.write_prefix(&mut input[32..], ctx.address(Domain::PrfR, 0));
    // The PRF suffix binds the action domain, root, and raw action fields.
    input.push(domain as u8);
    input.extend_from_slice(key.public.root());
    input.extend_from_slice(fields);
    hashes.hash(&input)[..R_LEN].try_into().unwrap()
}

fn h_msg_input(p: &[u8; P_LEN], mu: &[u8; 32]) -> [u8; PREFIX_LEN + 32 + 4] {
    let mut input = [0; P_LEN + ADRS_LEN + 32 + 4];
    // The all-zero address is specified by §4.3. mu carries the key context.
    input[..P_LEN].copy_from_slice(p);
    input[PREFIX_LEN..PREFIX_LEN + 32].copy_from_slice(mu);
    input
}

pub fn sign_call<const N: usize, H: Backend>(
    key: &Keypair<N>,
    call: &Call<'_>,
    workers: Workers,
    hashes: &mut HashCounter<H>,
) -> Result<Vec<u8>, Error> {
    wire::call_data_len(call)?;
    sign(key, Action::Call(call), workers, hashes)
}

pub fn sign_rekey<const N: usize, H: Backend>(
    key: &Keypair<N>,
    rekey: &Rekey,
    workers: Workers,
    hashes: &mut HashCounter<H>,
) -> Result<Vec<u8>, Error> {
    wire::check_config::<N>(&rekey.config)?;
    sign(key, Action::Rekey(rekey), workers, hashes)
}

fn sign<const N: usize, H: Backend>(
    key: &Keypair<N>,
    action: Action<'_>,
    workers: Workers,
    hashes: &mut HashCounter<H>,
) -> Result<Vec<u8>, Error> {
    let ctx = key.public.ctx;
    let domain = action.domain();
    let fields = action.fields();
    let r = randomizer(key, domain, &fields, hashes);
    let mu = mu(&key.public, domain, &r, &fields, hashes);
    let input = h_msg_input(&ctx.p, &mu);
    let (ctr_f, selection, auth_count) = grind(
        u32::MAX,
        workers,
        hashes,
        input,
        PREFIX_LEN + 32..input.len(),
        |ctr_f, digest| {
            let selection = octopus::select(ctx.params, digest).ok()?;
            let count = octopus::auth_count(ctx.params, &selection).ok()?;
            Some((ctr_f.to_be_bytes(), selection, count))
        },
    )
    .ok_or(Error::PorsGrindExhausted)?;

    let mut signature = Vec::with_capacity(ctx.params.signature_len(auth_count));
    signature.extend_from_slice(&r);
    signature.extend_from_slice(&ctr_f);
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

pub fn verify_call<const N: usize, H: Backend>(
    public: &PublicKey<N>,
    call: &Call<'_>,
    signature: &[u8],
    hashes: &mut HashCounter<H>,
) -> Result<(), Error> {
    wire::call_data_len(call)?;
    verify(public, Action::Call(call), signature, hashes)
}

pub fn verify_rekey<const N: usize, H: Backend>(
    public: &PublicKey<N>,
    rekey: &Rekey,
    signature: &[u8],
    hashes: &mut HashCounter<H>,
) -> Result<(), Error> {
    verify(public, Action::Rekey(rekey), signature, hashes)?;
    wire::check_config::<N>(&rekey.config)
}

fn verify<const N: usize, H: Backend>(
    public: &PublicKey<N>,
    action: Action<'_>,
    signature: &[u8],
    hashes: &mut HashCounter<H>,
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

fn verify_prefix<const N: usize, H: Backend>(
    public: &PublicKey<N>,
    action: Action<'_>,
    input: &mut &[u8],
    hashes: &mut HashCounter<H>,
) -> Result<(), Error> {
    let ctx = public.ctx;
    let params = ctx.params;
    let r = read_node(input)?;
    let ctr_f = read_node::<4>(input)?;
    let ctr_w = read_node(input)?;
    let mu = mu(public, action.domain(), &r, &action.fields(), hashes);
    let mut message = h_msg_input(&ctx.p, &mu);
    message[PREFIX_LEN + 32..].copy_from_slice(&ctr_f);
    let digest = hashes.hash(&message);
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
