// SPDX-License-Identifier: MIT
//! Offline reference for the PORS-S1 daily lane and its two-of-four calldata.

#![forbid(unsafe_code)]

pub mod adrs;
pub mod keccak;
mod octopus;
mod parallel;
pub mod params;
mod wire;
mod wots;

use adrs::{ADRS_LEN, Adrs, Domain, P_LEN, PREFIX_LEN};
use parallel::generate_nodes;
use params::{R_LEN, SIGNATURE_HEADER_LEN};
use wots::Grind;

pub use parallel::Workers;
pub use params::{
    Params, S1_16_128, S1_20_134, S1_20_160, S1_20_160_BALANCED, S1_20_160_M123, S1_20_160_M124,
    S1_20_160_M125, S1_20_160_M127, S1_20_160_STARK, S1_20_160_V2, S1_20_160L_FAST,
    S1_20_160L_TIGHT,
};
pub use wire::{
    AccountContext, Call, CallRekey, Rekey, Slot, call_rekey_to_carry, encode_activate_cache,
    encode_cached_call, encode_cached_call_rekey, encode_cached_carry, encode_cached_rekey,
    encode_call, encode_call_rekey, encode_carry, encode_rekey, strip_signature_xmss_top,
    verify_cached_call_envelope, verify_cached_call_rekey_envelope, verify_cached_carry_envelope,
    verify_cached_rekey_envelope, verify_call_envelope, verify_call_rekey_envelope,
    verify_carry_envelope, verify_rekey_envelope,
};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Error {
    WrongLength,
    WrongOperation,
    WrongChain,
    InvalidCache,
    InvalidMask,
    InvalidKeySet,
    InvalidConfig,
    InvalidNonce,
    Expired,
    InvalidEpoch,
    NonzeroTail,
    DuplicateIndex,
    TooManyAuthNodes,
    InvalidOctopus,
    WrongWotsSum,
    TooManyTopDigits,
    WrongRoot,
    PorsGrindExhausted,
    WotsGrindExhausted,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::WrongLength => "incorrect calldata or signature length",
            Self::WrongOperation => "unexpected calldata operation",
            Self::WrongChain => "invalid or home-chain relay chain ID",
            Self::InvalidCache => "invalid XMSS top-t public cache",
            Self::InvalidMask => "mask must select exactly two of four slots",
            Self::InvalidKeySet => {
                "keys must use the same public seed and profile and match their slots"
            }
            Self::InvalidConfig => "noncanonical REKEY configuration",
            Self::InvalidNonce => "incorrect CALL nonce",
            Self::Expired => "CALL expired",
            Self::InvalidEpoch => "REKEY epoch must increase",
            Self::NonzeroTail => "nonzero H_msg tail",
            Self::DuplicateIndex => "PORS indices must be distinct",
            Self::TooManyAuthNodes => "Octopus authentication nodes exceed m_max",
            Self::InvalidOctopus => "invalid Octopus queue",
            Self::WrongWotsSum => "incorrect WOTS+C digit sum",
            Self::TooManyTopDigits => "WOTS+C top digits exceed the profile cap",
            Self::WrongRoot => "incorrect XMSS root",
            Self::PorsGrindExhausted => "PORS+FP exhausted the 32-bit counter",
            Self::WotsGrindExhausted => "WOTS+C exhausted the 24-bit counter",
        })
    }
}

impl std::error::Error for Error {}

/// Counts Keccak-256 and SHAKE256 calls and the Keccak-f permutations they perform.
/// Parallel signing includes any speculative counter checks performed by workers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HashCounter {
    calls: u64,
    permutations: u64,
}

impl HashCounter {
    pub const fn calls(self) -> u64 {
        self.calls
    }

    pub const fn permutations(self) -> u64 {
        self.permutations
    }

    fn merge(&mut self, local: Self) {
        self.calls += local.calls;
        self.permutations += local.permutations;
    }

    #[inline]
    fn hash(&mut self, input: &[u8]) -> [u8; 32] {
        self.calls += 1;
        self.permutations += 1 + (input.len() / keccak::RATE) as u64;
        keccak::keccak256(input)
    }

    fn shake256<const N: usize>(&mut self, input: &[u8]) -> [u8; N] {
        self.calls += 1;
        self.permutations +=
            1 + (input.len() / keccak::RATE) as u64 + (N.saturating_sub(1) / keccak::RATE) as u64;
        keccak::shake256(input)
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

    pub const fn with_m_max(mut self, name: &'static str, m_max: usize) -> Self {
        self.ctx.params = self.ctx.params.with_m_max(name, m_max);
        self
    }
}

#[derive(Clone)]
pub struct Keypair<const N: usize> {
    public: PublicKey<N>,
    seed: [u8; 32],
    xmss: MerkleTree<N>,
}

impl<const N: usize> Drop for Keypair<N> {
    fn drop(&mut self) {
        self.seed = [0; 32];
        std::hint::black_box(&self.seed);
    }
}

impl<const N: usize> Keypair<N> {
    pub const fn public_key(&self) -> PublicKey<N> {
        self.public
    }

    /// Rebind the signer's Octopus `m_max` cap without recomputing the XMSS public tree.
    pub fn with_m_max(&self, name: &'static str, m_max: usize) -> Self {
        let mut cloned = self.clone();
        cloned.public = cloned.public.with_m_max(name, m_max);
        cloned
    }

    /// Export the `2^t` public subtree roots at height `h - t` (`4 <= t <= 8`).
    pub fn xmss_top_nodes(&self, t: u8) -> Result<Vec<u8>, Error> {
        let h = self.public.ctx.params.xmss_height;
        if !(4..=8).contains(&t) || t >= h {
            return Err(Error::InvalidCache);
        }
        let level = usize::from(h - t);
        let nodes = &self.xmss.levels[level];
        let mut out = Vec::with_capacity(nodes.len() * N);
        for node in nodes {
            out.extend_from_slice(node);
        }
        Ok(out)
    }
}

/// Build a 4-slot public XMSS top-`t` cache payload (`4 * 2^t * N` bytes) and verify all 4 roots.
pub fn build_xmss_cache_payload<const N: usize>(
    keys: &[Keypair<N>; 4],
    t: u8,
) -> Result<Vec<u8>, Error> {
    let public = keys.each_ref().map(Keypair::public_key);
    wire::check_account_keys(&public)?;
    let h = keys[0].public.ctx.params.xmss_height;
    if !(4..=8).contains(&t) || t >= h {
        return Err(Error::InvalidCache);
    }
    let mut out = Vec::with_capacity(4 * (1usize << t) * N);
    for key in keys {
        out.extend_from_slice(&key.xmss_top_nodes(t)?);
    }
    verify_xmss_cache_payload(&public, t, &out)?;
    Ok(out)
}

/// Verify a `4 * 2^t * N`-byte public XMSS top-`t` cache payload against 4 stored account roots.
pub fn verify_xmss_cache_payload<const N: usize>(
    keys: &[PublicKey<N>; 4],
    t: u8,
    cache_nodes: &[u8],
) -> Result<(), Error> {
    verify_xmss_cache_payload_with_counter(keys, t, cache_nodes, &mut HashCounter::default())
}

fn verify_xmss_cache_payload_with_counter<const N: usize>(
    keys: &[PublicKey<N>; 4],
    t: u8,
    cache_nodes: &[u8],
    hashes: &mut HashCounter,
) -> Result<(), Error> {
    wire::check_account_keys(keys)?;
    let h = keys[0].ctx.params.xmss_height;
    if !(4..=8).contains(&t) || t >= h {
        return Err(Error::InvalidCache);
    }
    let leaves_per_slot = 1usize << t;
    let slot_bytes = leaves_per_slot * N;
    if cache_nodes.len() != 4 * slot_bytes {
        return Err(Error::InvalidCache);
    }
    for (slot, key) in keys.iter().enumerate() {
        let slice = &cache_nodes[slot * slot_bytes..(slot + 1) * slot_bytes];
        let mut buf: Vec<[u8; N]> = slice.as_chunks::<N>().0.to_vec();
        let base_adrs = key.ctx.address(Domain::XmssNode, 0);
        for height in (h - t + 1)..=h {
            let half = buf.len() / 2;
            let mut next = Vec::with_capacity(half);
            for j in 0..half {
                let adrs = Adrs {
                    node_idx: j as u32,
                    height,
                    ..base_adrs
                };
                next.push(
                    key.ctx
                        .node_hash(adrs, &buf[2 * j], Some(&buf[2 * j + 1]), hashes),
                );
            }
            buf = next;
        }
        if buf[0] != key.root {
            return Err(Error::WrongRoot);
        }
    }
    Ok(())
}

/// Generate a key from a caller-supplied secret seed and cache its XMSS nodes.
pub fn keygen<const N: usize>(
    params: Params<N>,
    seed: [u8; 32],
    p: [u8; P_LEN],
    key_tag: u32,
    hashes: &mut HashCounter,
) -> Keypair<N> {
    keygen_with_workers(params, seed, p, key_tag, Workers::One, hashes)
}

/// Generate a key and cache its XMSS nodes using the selected worker count.
pub fn keygen_with_workers<const N: usize>(
    params: Params<N>,
    seed: [u8; 32],
    p: [u8; P_LEN],
    key_tag: u32,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Keypair<N> {
    let ctx = KeyContext { p, params, key_tag };
    // Le foglie XMSS sono le chiavi pubbliche WOTS. Il PORS non serve al keygen.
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

#[derive(Clone)]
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
            let parents =
                generate_nodes(children.len() / 2, workers, hashes, |node_idx, hashes| {
                    let left = &children[node_idx as usize * 2];
                    let right = &children[node_idx as usize * 2 + 1];
                    ctx.node_hash(
                        Adrs {
                            node_idx,
                            height,
                            ..address
                        },
                        left,
                        Some(right),
                        hashes,
                    )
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
    CallRekey(&'a CallRekey<'a>),
}

impl Action<'_> {
    fn domain(self) -> Domain {
        match self {
            Self::Call(_) => Domain::MuCall,
            Self::Rekey(_) => Domain::MuRekey,
            Self::CallRekey(_) => Domain::MuCallRekey,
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
            Self::CallRekey(cr) => {
                fields.extend_from_slice(&0u64.to_be_bytes());
                fields.extend_from_slice(&cr.call.account);
                fields.extend_from_slice(&cr.new_epoch.to_be_bytes());
                for slot in &cr.config {
                    slot.append_to(&mut fields);
                }
                fields.extend_from_slice(&cr.call.chain_id.to_be_bytes());
                fields.extend_from_slice(&cr.call.nonce.to_be_bytes());
                fields.extend_from_slice(&cr.call.valid_until.to_be_bytes());
                fields.extend_from_slice(&cr.call.to);
                fields.extend_from_slice(&cr.call.value.to_be_bytes());
                fields.extend_from_slice(cr.call.data);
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
    // Il suffisso PRF di riferimento lega dominio, root e campi grezzi.
    input.push(domain as u8);
    input.extend_from_slice(key.public.root());
    input.extend_from_slice(fields);
    hashes.hash(&input)[..R_LEN].try_into().unwrap()
}

fn h_msg(p: &[u8; P_LEN], mu: &[u8; 32], ctr_f: [u8; 4], hashes: &mut HashCounter) -> [u8; 32] {
    let mut input = [0; P_LEN + ADRS_LEN + 32 + 4];
    // ADRS{0x00} di §4.3. Il contesto della chiave entra tramite mu.
    input[..P_LEN].copy_from_slice(p);
    input[PREFIX_LEN..PREFIX_LEN + 32].copy_from_slice(mu);
    input[PREFIX_LEN + 32..].copy_from_slice(&ctr_f);
    hashes.hash(&input)
}

pub fn sign_call<const N: usize>(
    key: &Keypair<N>,
    call: &Call<'_>,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    sign_call_with_workers(key, call, Workers::One, hashes)
}

/// Sign a CALL using the selected worker count.
pub fn sign_call_with_workers<const N: usize>(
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
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    sign_rekey_with_workers(key, rekey, Workers::One, hashes)
}

/// Sign a REKEY using the selected worker count.
pub fn sign_rekey_with_workers<const N: usize>(
    key: &Keypair<N>,
    rekey: &Rekey,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    wire::check_config::<N>(&rekey.config)?;
    sign(key, Action::Rekey(rekey), workers, hashes)
}

pub fn sign_call_rekey<const N: usize>(
    key: &Keypair<N>,
    cr: &CallRekey<'_>,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    sign_call_rekey_with_workers(key, cr, Workers::One, hashes)
}

/// Sign a piggybacked `0x03` `CALLREKEY` / `0x04` `CARRY` using the selected worker count.
pub fn sign_call_rekey_with_workers<const N: usize>(
    key: &Keypair<N>,
    cr: &CallRekey<'_>,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    if cr.call.chain_id == 0 {
        return Err(Error::WrongChain);
    }
    wire::call_data_len(&cr.call)?;
    wire::check_config::<N>(&cr.config)?;
    sign(key, Action::CallRekey(cr), workers, hashes)
}

/// Raw signing entry point without config validation (used by negative-KAT fixture generators).
#[doc(hidden)]
pub fn sign_call_rekey_unchecked<const N: usize>(
    key: &Keypair<N>,
    cr: &CallRekey<'_>,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    wire::call_data_len(&cr.call)?;
    sign(key, Action::CallRekey(cr), workers, hashes)
}

/// Signs a CALL whose WOTS+C digits reach the target sum with more top digits
/// than the profile cap (used by negative-KAT fixture generators).
///
/// Every other part of the signature is honest, so the cap is the only check
/// a verifier can reject it on. Fails with `WotsGrindExhausted` when no
/// counter qualifies, which is certain for profiles without a cap.
#[doc(hidden)]
pub fn sign_call_over_top_digit_cap<const N: usize>(
    key: &Keypair<N>,
    call: &Call<'_>,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    wire::call_data_len(call)?;
    sign_with(
        key,
        Action::Call(call),
        workers,
        Grind::OverCap,
        octopus::select,
        hashes,
    )
}

/// Produce a fixture with a nonzero H_msg tail and an otherwise valid CALL signature.
#[cfg(test)]
fn sign_call_nonzero_tail<const N: usize>(
    key: &Keypair<N>,
    call: &Call<'_>,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    wire::call_data_len(call)?;
    if key.public.ctx.params.z == 0 {
        return Err(Error::PorsGrindExhausted);
    }
    sign_with(
        key,
        Action::Call(call),
        workers,
        Grind::Valid,
        select_nonzero_tail,
        hashes,
    )
}

#[cfg(test)]
fn select_nonzero_tail<const N: usize>(
    params: Params<N>,
    digest: &[u8; 32],
) -> Result<octopus::Selection, Error> {
    let mut cleared = *digest;
    let low = u32::from_be_bytes(digest[28..].try_into().unwrap());
    let mask = (1u32 << params.z) - 1;
    if low & mask == 0 {
        return Err(Error::PorsGrindExhausted);
    }
    // Only the discarded bits change. The indices and XMSS leaf are unchanged.
    cleared[28..].copy_from_slice(&(low & !mask).to_be_bytes());
    octopus::select(params, &cleared)
}

fn sign<const N: usize>(
    key: &Keypair<N>,
    action: Action<'_>,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    sign_with(key, action, workers, Grind::Valid, octopus::select, hashes)
}

fn sign_with<const N: usize>(
    key: &Keypair<N>,
    action: Action<'_>,
    workers: Workers,
    grind: Grind,
    select: impl Fn(Params<N>, &[u8; 32]) -> Result<octopus::Selection, Error> + Sync,
    hashes: &mut HashCounter,
) -> Result<Vec<u8>, Error> {
    let ctx = key.public.ctx;
    let domain = action.domain();
    let fields = action.fields();
    let r = randomizer(key, domain, &fields, hashes);
    let mu = mu(&key.public, domain, &r, &fields, hashes);
    let (ctr_f, (selection, auth_count)) =
        parallel::find(u32::MAX, workers, hashes, |ctr_f, hashes| {
            let digest = h_msg(&ctx.p, &mu, ctr_f.to_be_bytes(), hashes);
            let selection = select(ctx.params, &digest).ok()?;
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
        grind,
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

pub fn verify_call_rekey<const N: usize>(
    public: &PublicKey<N>,
    cr: &CallRekey<'_>,
    signature: &[u8],
    hashes: &mut HashCounter,
) -> Result<(), Error> {
    if cr.call.chain_id == 0 {
        return Err(Error::WrongChain);
    }
    wire::call_data_len(&cr.call)?;
    verify(public, Action::CallRekey(cr), signature, hashes)?;
    wire::check_config::<N>(&cr.config)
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
    verify_body(public, selection, ctr_w, input, hashes)
}

fn verify_body<const N: usize>(
    public: &PublicKey<N>,
    selection: octopus::Selection,
    ctr_w: [u8; 3],
    input: &mut &[u8],
    hashes: &mut HashCounter,
) -> Result<(), Error> {
    let ctx = public.ctx;
    let params = ctx.params;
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

fn verify_prefix_cached<const N: usize>(
    public: &PublicKey<N>,
    slot_cache: &[u8],
    cache_t: u8,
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

    let body_len = params.cached_signature_len(m, cache_t) - SIGNATURE_HEADER_LEN;
    let (body, remaining) = input.split_at_checked(body_len).ok_or(Error::WrongLength)?;
    let (secrets, rest) = body.split_at(params.k * N);
    let (auth, rest) = rest.split_at(m * N);
    let (wots, path) = rest.split_at(params.l * N);
    let pors_root = octopus::verify(ctx, &selection, secrets, auth, hashes)?;
    let mut node = wots::verify(ctx, selection.leaf, &pors_root, ctr_w, wots, hashes)?;
    let wire_levels = usize::from(params.xmss_height - cache_t);
    for (level, sibling) in path.as_chunks::<N>().0.iter().enumerate() {
        let (left, right) = if (selection.leaf >> level) & 1 == 0 {
            (&node, sibling)
        } else {
            (sibling, &node)
        };
        let address = Adrs {
            node_idx: selection.leaf >> (level + 1),
            height: (level + 1) as u8,
            ..ctx.address(Domain::XmssNode, 0)
        };
        node = ctx.node_hash(address, left, Some(right), hashes);
    }
    let idx = (selection.leaf as usize) >> wire_levels;
    let expected = &slot_cache[idx * N..(idx + 1) * N];
    if node.as_slice() != expected {
        return Err(Error::WrongRoot);
    }
    *input = remaining;
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
extern crate self as pors_s1;
#[cfg(test)]
mod bad_rekey_kats;
#[cfg(test)]
mod fixtures;
