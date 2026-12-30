// SPDX-License-Identifier: MIT
//! Calldata framing and account-level verification (SPEC §4.4 and §4.6).

use crate::params::SIGNATURE_HEADER_LEN;
use crate::{
    Action, Error, HashCounter, PublicKey, read_node, verify_prefix, verify_prefix_cached,
    verify_xmss_cache_payload_with_counter,
};

const OP_CALL: u8 = 0x01;
const OP_REKEY: u8 = 0x02;
const OP_CALL_REKEY: u8 = 0x03;
const OP_CARRY: u8 = 0x04;
const OP_ACTIVATE_CACHE: u8 = 0x05;
const MASK_CACHE_BIT: u8 = 0x80;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Call<'a> {
    pub chain_id: u64,
    pub account: [u8; 20],
    pub nonce: u32,
    pub valid_until: u64,
    pub to: [u8; 20],
    pub value: u128,
    pub data: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Slot {
    pub root: [u8; 20],
    pub key_tag: u32,
}

impl Slot {
    /// Store the high N bytes, with trailing zeros up to the 20-byte wire field.
    pub fn from_public<const N: usize>(key: &PublicKey<N>) -> Self {
        let mut root = [0; 20];
        root[..N].copy_from_slice(key.root());
        Self {
            root,
            key_tag: key.key_tag(),
        }
    }

    pub(crate) fn append_to(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&self.root);
        bytes.extend_from_slice(&self.key_tag.to_be_bytes());
    }

    fn parse(input: &mut &[u8]) -> Result<Self, Error> {
        Ok(Self {
            root: read_node(input)?,
            key_tag: u32::from_be_bytes(read_node(input)?),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rekey {
    pub account: [u8; 20],
    pub new_epoch: u32,
    pub config: [Slot; 4],
}

/// Piggybacked home-chain spend + epoch rekey (op `0x03` CALLREKEY / `0x04` CARRY, Doc 09 §A.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallRekey<'a> {
    pub call: Call<'a>,
    pub new_epoch: u32,
    pub config: [Slot; 4],
}

/// Current on-chain values used by the pure calldata verifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountContext {
    pub chain_id: u64,
    pub account: [u8; 20],
    pub nonce: u32,
    pub epoch: u32,
    pub timestamp: u64,
}

fn slots(mask: u8) -> Result<[usize; 2], Error> {
    if mask > 0x0f {
        return Err(Error::InvalidMask);
    }
    let pair = ((0x000e_0dc0_0980_4000u64 >> (4 * mask)) & 0x0f) as usize;
    if pair == 0 {
        return Err(Error::InvalidMask);
    }
    Ok([pair & 3, pair >> 2])
}

pub(crate) fn call_data_len(call: &Call<'_>) -> Result<u16, Error> {
    u16::try_from(call.data.len()).map_err(|_| Error::WrongLength)
}

pub(crate) fn check_config<const N: usize>(config: &[Slot; 4]) -> Result<(), Error> {
    for (i, slot) in config.iter().enumerate() {
        if slot.root == [0; 20]
            || slot.root[N..].iter().any(|&byte| byte != 0)
            || slot.key_tag == 0
            || slot.key_tag & 3 != i as u32
            || config[..i]
                .iter()
                .any(|other| other.key_tag == slot.key_tag || other.root == slot.root)
        {
            return Err(Error::InvalidConfig);
        }
    }
    Ok(())
}

/// Serialize a CALL with the signatures in ascending mask-slot order.
pub fn encode_call(call: &Call<'_>, mask: u8, signatures: [&[u8]; 2]) -> Result<Vec<u8>, Error> {
    slots(mask)?;
    let mut bytes = vec![OP_CALL, mask];
    bytes.extend_from_slice(&call.nonce.to_be_bytes());
    bytes.extend_from_slice(&call.valid_until.to_be_bytes());
    bytes.extend_from_slice(&call.to);
    bytes.extend_from_slice(&call.value.to_be_bytes());
    bytes.extend_from_slice(&call_data_len(call)?.to_be_bytes());
    bytes.extend_from_slice(call.data);
    for signature in signatures {
        bytes.extend_from_slice(signature);
    }
    Ok(bytes)
}

/// Serialize a REKEY with the signatures in ascending mask-slot order.
pub fn encode_rekey(rekey: &Rekey, mask: u8, signatures: [&[u8]; 2]) -> Result<Vec<u8>, Error> {
    slots(mask)?;
    let mut bytes = vec![OP_REKEY, mask];
    bytes.extend_from_slice(&rekey.new_epoch.to_be_bytes());
    for slot in &rekey.config {
        slot.append_to(&mut bytes);
    }
    for signature in signatures {
        bytes.extend_from_slice(signature);
    }
    Ok(bytes)
}

/// Strip the top `t` XMSS sibling nodes from a full-path signature without re-signing.
pub fn strip_signature_xmss_top<const N: usize>(
    key: &PublicKey<N>,
    signature: &[u8],
    t: u8,
) -> Result<Vec<u8>, Error> {
    let h = key.ctx.params.xmss_height;
    if !(4..=8).contains(&t) || t >= h {
        return Err(Error::InvalidCache);
    }
    let strip_bytes = usize::from(t) * N;
    let min_len = SIGNATURE_HEADER_LEN + N * (key.ctx.params.k + key.ctx.params.l + usize::from(h));
    if signature.len() < min_len {
        return Err(Error::WrongLength);
    }
    Ok(signature[..signature.len() - strip_bytes].to_vec())
}

/// Serialize a cached CALL (`mask | 0x80`) by stripping the top `t` XMSS levels from both full signatures.
pub fn encode_cached_call<const N: usize>(
    keys: &[PublicKey<N>; 4],
    call: &Call<'_>,
    mask: u8,
    t: u8,
    full_signatures: [&[u8]; 2],
) -> Result<Vec<u8>, Error> {
    encode_cached(keys, mask, t, full_signatures, |signatures| {
        encode_call(call, mask, signatures)
    })
}

/// Serialize a cached REKEY (`mask | 0x80`) by stripping the top `t` XMSS levels from both full signatures.
pub fn encode_cached_rekey<const N: usize>(
    keys: &[PublicKey<N>; 4],
    rekey: &Rekey,
    mask: u8,
    t: u8,
    full_signatures: [&[u8]; 2],
) -> Result<Vec<u8>, Error> {
    encode_cached(keys, mask, t, full_signatures, |signatures| {
        encode_rekey(rekey, mask, signatures)
    })
}

/// Serialize a cached CALLREKEY (`mask | 0x80`) by stripping the top `t` XMSS levels from both full signatures.
pub fn encode_cached_call_rekey<const N: usize>(
    keys: &[PublicKey<N>; 4],
    cr: &CallRekey<'_>,
    mask: u8,
    t: u8,
    full_signatures: [&[u8]; 2],
) -> Result<Vec<u8>, Error> {
    encode_cached(keys, mask, t, full_signatures, |signatures| {
        encode_call_rekey(cr, mask, signatures)
    })
}

/// Serialize a cached CARRY (`mask | 0x80`) by stripping the receiving chain's active `t` XMSS levels.
pub fn encode_cached_carry<const N: usize>(
    keys: &[PublicKey<N>; 4],
    cr: &CallRekey<'_>,
    mask: u8,
    t: u8,
    full_signatures: [&[u8]; 2],
) -> Result<Vec<u8>, Error> {
    encode_cached(keys, mask, t, full_signatures, |signatures| {
        encode_carry(cr, mask, signatures)
    })
}

fn encode_cached<const N: usize>(
    keys: &[PublicKey<N>; 4],
    mask: u8,
    t: u8,
    full_signatures: [&[u8]; 2],
    encode: impl FnOnce([&[u8]; 2]) -> Result<Vec<u8>, Error>,
) -> Result<Vec<u8>, Error> {
    check_account_keys(keys)?;
    let [lo, hi] = slots(mask)?;
    let stripped_lo = strip_signature_xmss_top(&keys[lo], full_signatures[0], t)?;
    let stripped_hi = strip_signature_xmss_top(&keys[hi], full_signatures[1], t)?;
    let mut bytes = encode([&stripped_lo, &stripped_hi])?;
    bytes[1] |= MASK_CACHE_BIT;
    Ok(bytes)
}

/// Encode permissionless `0x05` `ACTIVATE_CACHE` calldata (`0x05 || cacheAddr[20]`).
pub fn encode_activate_cache(cache_address: [u8; 20]) -> [u8; 21] {
    let mut out = [0u8; 21];
    out[0] = OP_ACTIVATE_CACHE;
    out[1..].copy_from_slice(&cache_address);
    out
}

/// Serialize a home-chain `0x03` `CALLREKEY` envelope.
pub fn encode_call_rekey(
    cr: &CallRekey<'_>,
    mask: u8,
    signatures: [&[u8]; 2],
) -> Result<Vec<u8>, Error> {
    slots(mask)?;
    let mut bytes = vec![OP_CALL_REKEY, mask];
    bytes.extend_from_slice(&cr.call.nonce.to_be_bytes());
    bytes.extend_from_slice(&cr.call.valid_until.to_be_bytes());
    bytes.extend_from_slice(&cr.call.to);
    bytes.extend_from_slice(&cr.call.value.to_be_bytes());
    bytes.extend_from_slice(&call_data_len(&cr.call)?.to_be_bytes());
    bytes.extend_from_slice(cr.call.data);
    bytes.extend_from_slice(&cr.new_epoch.to_be_bytes());
    for slot in &cr.config {
        slot.append_to(&mut bytes);
    }
    for signature in signatures {
        bytes.extend_from_slice(signature);
    }
    Ok(bytes)
}

/// Serialize a cross-chain `0x04` `CARRY` relay envelope (embeds `cr.call.chain_id` as `u64 homeChainId`).
pub fn encode_carry(
    cr: &CallRekey<'_>,
    mask: u8,
    signatures: [&[u8]; 2],
) -> Result<Vec<u8>, Error> {
    slots(mask)?;
    if cr.call.chain_id == 0 {
        return Err(Error::WrongChain);
    }
    let mut bytes = vec![OP_CARRY, mask];
    bytes.extend_from_slice(&cr.call.nonce.to_be_bytes());
    bytes.extend_from_slice(&cr.call.valid_until.to_be_bytes());
    bytes.extend_from_slice(&cr.call.to);
    bytes.extend_from_slice(&cr.call.value.to_be_bytes());
    bytes.extend_from_slice(&call_data_len(&cr.call)?.to_be_bytes());
    bytes.extend_from_slice(cr.call.data);
    bytes.extend_from_slice(&cr.new_epoch.to_be_bytes());
    for slot in &cr.config {
        slot.append_to(&mut bytes);
    }
    bytes.extend_from_slice(&cr.call.chain_id.to_be_bytes());
    for signature in signatures {
        bytes.extend_from_slice(signature);
    }
    Ok(bytes)
}

/// Convert an existing `0x03` `CALLREKEY` wire payload into a `0x04` `CARRY` relay payload with zero re-signing.
/// A cached payload requires the same active cache depth on the receiving account.
pub fn call_rekey_to_carry(call_rekey_wire: &[u8], home_chain_id: u64) -> Result<Vec<u8>, Error> {
    if home_chain_id == 0 {
        return Err(Error::WrongChain);
    }
    if call_rekey_wire.len() < 152 || call_rekey_wire[0] != OP_CALL_REKEY {
        return Err(Error::WrongOperation);
    }
    slots(call_rekey_wire[1] & !MASK_CACHE_BIT)?;
    let data_len = usize::from(u16::from_be_bytes([
        call_rekey_wire[50],
        call_rekey_wire[51],
    ]));
    let sig_off = 152usize.checked_add(data_len).ok_or(Error::WrongLength)?;
    if call_rekey_wire.len() <= sig_off {
        return Err(Error::WrongLength);
    }
    let mut out = Vec::with_capacity(call_rekey_wire.len() + 8);
    out.push(OP_CARRY);
    out.extend_from_slice(&call_rekey_wire[1..sig_off]);
    out.extend_from_slice(&home_chain_id.to_be_bytes());
    out.extend_from_slice(&call_rekey_wire[sig_off..]);
    Ok(out)
}

/// Decode and verify a CALL envelope against the current account context.
pub fn verify_call_envelope<'a, const N: usize>(
    keys: &[PublicKey<N>; 4],
    account: &AccountContext,
    input: &'a [u8],
    hashes: &mut HashCounter,
) -> Result<Call<'a>, Error> {
    verify_call_wire(keys, account, input, None, hashes)
}

/// Verify a cached CALL using the account's active depth and root-authenticated cache payload.
pub fn verify_cached_call_envelope<'a, const N: usize>(
    keys: &[PublicKey<N>; 4],
    cache_nodes: &[u8],
    cache_t: u8,
    account: &AccountContext,
    input: &'a [u8],
    hashes: &mut HashCounter,
) -> Result<Call<'a>, Error> {
    let cache = XmssCache::authenticate(keys, cache_nodes, cache_t, hashes)?;
    verify_call_wire(keys, account, input, Some(cache), hashes)
}

fn verify_call_wire<'a, const N: usize>(
    keys: &[PublicKey<N>; 4],
    account: &AccountContext,
    mut input: &'a [u8],
    cache: Option<XmssCache<'_>>,
    hashes: &mut HashCounter,
) -> Result<Call<'a>, Error> {
    let mask_slots = parse_header(&mut input, OP_CALL, cache.is_some())?;
    let call = parse_call(&mut input, account)?;
    verify_pair(keys, mask_slots, Action::Call(&call), input, cache, hashes)?;
    check_call(&call, account)?;
    Ok(call)
}

/// Decode and verify a REKEY envelope under the current keys.
pub fn verify_rekey_envelope<const N: usize>(
    keys: &[PublicKey<N>; 4],
    account: &AccountContext,
    input: &[u8],
    hashes: &mut HashCounter,
) -> Result<Rekey, Error> {
    verify_rekey_wire(keys, account, input, None, hashes)
}

/// Verify a cached REKEY using the account's active depth and root-authenticated cache payload.
pub fn verify_cached_rekey_envelope<const N: usize>(
    keys: &[PublicKey<N>; 4],
    cache_nodes: &[u8],
    cache_t: u8,
    account: &AccountContext,
    input: &[u8],
    hashes: &mut HashCounter,
) -> Result<Rekey, Error> {
    let cache = XmssCache::authenticate(keys, cache_nodes, cache_t, hashes)?;
    verify_rekey_wire(keys, account, input, Some(cache), hashes)
}

fn verify_rekey_wire<const N: usize>(
    keys: &[PublicKey<N>; 4],
    account: &AccountContext,
    mut input: &[u8],
    cache: Option<XmssCache<'_>>,
    hashes: &mut HashCounter,
) -> Result<Rekey, Error> {
    let mask_slots = parse_header(&mut input, OP_REKEY, cache.is_some())?;
    let rekey = parse_rekey(&mut input, account)?;
    verify_pair(
        keys,
        mask_slots,
        Action::Rekey(&rekey),
        input,
        cache,
        hashes,
    )?;
    check_rotation::<N>(rekey.new_epoch, &rekey.config, account)?;
    Ok(rekey)
}

/// Decode and verify a `0x03` `CALLREKEY` envelope on the home chain.
pub fn verify_call_rekey_envelope<'a, const N: usize>(
    keys: &[PublicKey<N>; 4],
    account: &AccountContext,
    input: &'a [u8],
    hashes: &mut HashCounter,
) -> Result<CallRekey<'a>, Error> {
    verify_call_rekey_wire(keys, account, input, OP_CALL_REKEY, None, hashes)
}

/// Verify a cached CALLREKEY using the home account's active depth and cache payload.
pub fn verify_cached_call_rekey_envelope<'a, const N: usize>(
    keys: &[PublicKey<N>; 4],
    cache_nodes: &[u8],
    cache_t: u8,
    account: &AccountContext,
    input: &'a [u8],
    hashes: &mut HashCounter,
) -> Result<CallRekey<'a>, Error> {
    let cache = XmssCache::authenticate(keys, cache_nodes, cache_t, hashes)?;
    verify_call_rekey_wire(keys, account, input, OP_CALL_REKEY, Some(cache), hashes)
}

/// Decode and verify a `0x04` `CARRY` relay-only rekey envelope (refused on the home chain).
pub fn verify_carry_envelope<'a, const N: usize>(
    keys: &[PublicKey<N>; 4],
    account: &AccountContext,
    input: &'a [u8],
    hashes: &mut HashCounter,
) -> Result<CallRekey<'a>, Error> {
    verify_call_rekey_wire(keys, account, input, OP_CARRY, None, hashes)
}

/// Verify a cached CARRY using the receiving account's active depth and cache payload.
pub fn verify_cached_carry_envelope<'a, const N: usize>(
    keys: &[PublicKey<N>; 4],
    cache_nodes: &[u8],
    cache_t: u8,
    account: &AccountContext,
    input: &'a [u8],
    hashes: &mut HashCounter,
) -> Result<CallRekey<'a>, Error> {
    let cache = XmssCache::authenticate(keys, cache_nodes, cache_t, hashes)?;
    verify_call_rekey_wire(keys, account, input, OP_CARRY, Some(cache), hashes)
}

fn verify_call_rekey_wire<'a, const N: usize>(
    keys: &[PublicKey<N>; 4],
    account: &AccountContext,
    mut input: &'a [u8],
    op: u8,
    cache: Option<XmssCache<'_>>,
    hashes: &mut HashCounter,
) -> Result<CallRekey<'a>, Error> {
    if op == OP_CALL_REKEY && account.chain_id == 0 {
        return Err(Error::WrongChain);
    }
    let mask_slots = parse_header(&mut input, op, cache.is_some())?;
    let mut call = parse_call(&mut input, account)?;
    let Rekey {
        new_epoch, config, ..
    } = parse_rekey(&mut input, account)?;
    if op == OP_CARRY {
        let home_chain_id = u64::from_be_bytes(read_node(&mut input)?);
        if home_chain_id == 0 || home_chain_id == account.chain_id {
            return Err(Error::WrongChain);
        }
        call.chain_id = home_chain_id;
    }
    let cr = CallRekey {
        call,
        new_epoch,
        config,
    };
    verify_pair(
        keys,
        mask_slots,
        Action::CallRekey(&cr),
        input,
        cache,
        hashes,
    )?;
    if op == OP_CALL_REKEY {
        check_call(&cr.call, account)?;
    }
    check_rotation::<N>(new_epoch, &config, account)?;
    Ok(cr)
}

fn check_call(call: &Call<'_>, account: &AccountContext) -> Result<(), Error> {
    if call.nonce != account.nonce || call.nonce == u32::MAX {
        return Err(Error::InvalidNonce);
    }
    if call.valid_until != 0 && account.timestamp > call.valid_until {
        return Err(Error::Expired);
    }
    Ok(())
}

fn check_rotation<const N: usize>(
    new_epoch: u32,
    config: &[Slot; 4],
    account: &AccountContext,
) -> Result<(), Error> {
    if new_epoch <= account.epoch {
        return Err(Error::InvalidEpoch);
    }
    check_config::<N>(config)
}

fn parse_call<'a>(input: &mut &'a [u8], account: &AccountContext) -> Result<Call<'a>, Error> {
    let nonce = u32::from_be_bytes(read_node(input)?);
    let valid_until = u64::from_be_bytes(read_node(input)?);
    let to = read_node(input)?;
    let value = u128::from_be_bytes(read_node(input)?);
    let data_len = u16::from_be_bytes(read_node(input)?);
    let (data, tail) = input
        .split_at_checked(data_len.into())
        .ok_or(Error::WrongLength)?;
    *input = tail;
    Ok(Call {
        chain_id: account.chain_id,
        account: account.account,
        nonce,
        valid_until,
        to,
        value,
        data,
    })
}

fn parse_rekey(input: &mut &[u8], account: &AccountContext) -> Result<Rekey, Error> {
    Ok(Rekey {
        account: account.account,
        new_epoch: u32::from_be_bytes(read_node(input)?),
        config: [
            Slot::parse(input)?,
            Slot::parse(input)?,
            Slot::parse(input)?,
            Slot::parse(input)?,
        ],
    })
}

fn parse_header(input: &mut &[u8], expected_op: u8, cached: bool) -> Result<[usize; 2], Error> {
    let [op, mask] = read_node(input)?;
    if op != expected_op {
        return Err(Error::WrongOperation);
    }
    if (mask & MASK_CACHE_BIT != 0) != cached {
        return Err(Error::InvalidMask);
    }
    slots(mask & !MASK_CACHE_BIT)
}

struct XmssCache<'a> {
    nodes: &'a [u8],
    depth: u8,
    slot_bytes: usize,
}

impl<'a> XmssCache<'a> {
    fn authenticate<const N: usize>(
        keys: &[PublicKey<N>; 4],
        nodes: &'a [u8],
        depth: u8,
        hashes: &mut HashCounter,
    ) -> Result<Self, Error> {
        // Check all four current roots, as Solidity does at cache activation.
        verify_xmss_cache_payload_with_counter(keys, depth, nodes, hashes)?;
        Ok(Self {
            nodes,
            depth,
            slot_bytes: (1usize << depth) * N,
        })
    }
}

pub(crate) fn check_account_keys<const N: usize>(keys: &[PublicKey<N>; 4]) -> Result<(), Error> {
    for (i, key) in keys.iter().enumerate() {
        if key.root == [0; N]
            || key.key_tag() == 0
            || key.key_tag() & 3 != i as u32
            || key.ctx.p != keys[0].ctx.p
            || key.ctx.params != keys[0].ctx.params
            || keys[..i].iter().any(|other| other.root == key.root)
        {
            return Err(Error::InvalidKeySet);
        }
    }
    Ok(())
}

fn check_key_set<const N: usize>(keys: &[PublicKey<N>; 4]) -> Result<(), Error> {
    check_account_keys(keys)
}

fn verify_pair<const N: usize>(
    keys: &[PublicKey<N>; 4],
    slots: [usize; 2],
    action: Action<'_>,
    mut signatures: &[u8],
    cache: Option<XmssCache<'_>>,
    hashes: &mut HashCounter,
) -> Result<(), Error> {
    check_key_set(keys)?;
    for slot in slots {
        if let Some(cache) = &cache {
            verify_prefix_cached(
                &keys[slot],
                &cache.nodes[slot * cache.slot_bytes..(slot + 1) * cache.slot_bytes],
                cache.depth,
                action,
                &mut signatures,
                hashes,
            )?;
        } else {
            verify_prefix(&keys[slot], action, &mut signatures, hashes)?;
        }
    }
    if !signatures.is_empty() {
        return Err(Error::WrongLength);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_lookup_is_exact_for_all_bytes() {
        for mask in 0..=u8::MAX {
            let expected: Vec<_> = (0..4).filter(|i| (mask >> i) & 1 == 1).collect();
            if mask < 16 && expected.len() == 2 {
                assert_eq!(slots(mask).unwrap().as_slice(), expected);
            } else {
                assert_eq!(slots(mask), Err(Error::InvalidMask));
            }
        }
    }
}
