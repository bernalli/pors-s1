// SPDX-License-Identifier: MIT
//! WOTS+C base-64 chains (SPEC §4.3 and §4.5).

use crate::adrs::{Adrs, Domain, PREFIX_LEN};
use crate::params::{CTR_W_MAX, MAX_L};
use crate::{Backend, Error, HashCounter, KeyContext, Params, Workers, grind};

type Digits = [u8; MAX_L];
const CHAIN_CAP: usize = PREFIX_LEN + 20;
const PK_CAP: usize = PREFIX_LEN + 20 * MAX_L;

pub(crate) fn digits<const N: usize>(params: Params<N>, dw: &[u8; 32]) -> Digits {
    let mut digits = [0; MAX_L];
    for (i, digit) in digits[..params.l].iter_mut().enumerate() {
        let bit = 6 * i;
        let byte = bit / 8;
        let word = u16::from_be_bytes([dw[byte], dw[byte + 1]]);
        *digit = ((word >> (10 - bit % 8)) & 63) as u8;
    }
    digits
}

fn has_target_sum<const N: usize>(params: Params<N>, digits: &Digits) -> bool {
    digits.iter().map(|&a| u16::from(a)).sum::<u16>() == params.s
}

fn digest_input<const N: usize>(
    ctx: KeyContext<N>,
    instance: u32,
    root: &[u8; N],
) -> [u8; PREFIX_LEN + 20 + 3] {
    let mut input = [0; PREFIX_LEN + 20 + 3];
    ctx.write_prefix(&mut input, ctx.address(Domain::WotsDigest, instance));
    input[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(root);
    input
}

fn digest<const N: usize, H: Backend>(
    ctx: KeyContext<N>,
    instance: u32,
    root: &[u8; N],
    ctr_w: [u8; 3],
    hashes: &mut HashCounter<H>,
) -> Digits {
    let mut input = digest_input(ctx, instance, root);
    input[PREFIX_LEN + N..PREFIX_LEN + N + 3].copy_from_slice(&ctr_w);
    digits(ctx.params, &hashes.hash(&input[..PREFIX_LEN + N + 3]))
}

fn chain_address<const N: usize>(ctx: KeyContext<N>, instance: u32, chain_idx: usize) -> Adrs {
    Adrs {
        node_idx: chain_idx as u32,
        ..ctx.address(Domain::WotsHash, instance)
    }
}

fn secret_address(address: Adrs) -> Adrs {
    Adrs {
        domain: Domain::SkWots,
        ..address
    }
}

#[inline]
fn chain_input<const N: usize>(
    ctx: KeyContext<N>,
    address: Adrs,
    value: [u8; N],
) -> [u8; CHAIN_CAP] {
    let mut input = [0; CHAIN_CAP];
    ctx.write_prefix(&mut input, address);
    input[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&value);
    input
}

// Keep the scalar loop separate from tree construction. Inlining it slowed
// 20-byte Keccak keygen on the M1 Pro.
#[inline(never)]
fn chain<const N: usize, H: Backend>(
    ctx: KeyContext<N>,
    address: Adrs,
    steps: std::ops::Range<u8>,
    value: [u8; N],
    hashes: &mut HashCounter<H>,
) -> [u8; N] {
    let mut input = chain_input(ctx, address, value);
    for step in steps {
        input[PREFIX_LEN - 1] = step;
        let next = hashes.hash(&input[..PREFIX_LEN + N]);
        input[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&next[..N]);
    }
    input[PREFIX_LEN..PREFIX_LEN + N].try_into().unwrap()
}

#[inline]
fn chain4<const N: usize, H: Backend>(
    ctx: KeyContext<N>,
    addresses: [Adrs; 4],
    ends: [u8; 4],
    values: [[u8; N]; 4],
    hashes: &mut HashCounter<H>,
) -> [[u8; N]; 4] {
    let mut inputs = std::array::from_fn(|i| chain_input(ctx, addresses[i], values[i]));
    let common = ends.into_iter().min().unwrap();
    for step in 0..common {
        for input in &mut inputs {
            input[PREFIX_LEN - 1] = step;
        }
        let next = hashes.hash4(inputs.each_ref().map(|input| &input[..PREFIX_LEN + N]));
        for (input, digest) in inputs.iter_mut().zip(next) {
            input[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&digest[..N]);
        }
    }
    std::array::from_fn(|i| {
        let value = inputs[i][PREFIX_LEN..PREFIX_LEN + N].try_into().unwrap();
        if common == ends[i] {
            value
        } else {
            chain(ctx, addresses[i], common..ends[i], value, hashes)
        }
    })
}

fn public_key_input<const N: usize>(ctx: KeyContext<N>, instance: u32) -> [u8; PK_CAP] {
    let mut input = [0; PK_CAP];
    ctx.write_prefix(&mut input, ctx.address(Domain::WotsPk, instance));
    input
}

fn compress<const N: usize, H: Backend>(
    ctx: KeyContext<N>,
    instance: u32,
    mut endpoint: impl FnMut(usize, &mut HashCounter<H>) -> [u8; N],
    hashes: &mut HashCounter<H>,
) -> [u8; N] {
    let mut input = public_key_input(ctx, instance);
    let end = PREFIX_LEN + ctx.params.l * N;
    for (i, output) in input[PREFIX_LEN..end]
        .as_chunks_mut::<N>()
        .0
        .iter_mut()
        .enumerate()
    {
        output.copy_from_slice(&endpoint(i, hashes));
    }
    hashes.hash(&input[..end])[..N].try_into().unwrap()
}

pub(crate) fn public_key<const N: usize, H: Backend>(
    ctx: KeyContext<N>,
    seed: &[u8; 32],
    instance: u32,
    hashes: &mut HashCounter<H>,
) -> [u8; N] {
    compress(
        ctx,
        instance,
        |i, hashes| {
            let address = chain_address(ctx, instance, i);
            let sk = ctx.secret(seed, secret_address(address), hashes);
            chain(ctx, address, 0..ctx.params.w - 1, sk, hashes)
        },
        hashes,
    )
}

pub(crate) fn public_key4<const N: usize, H: Backend>(
    ctx: KeyContext<N>,
    seed: &[u8; 32],
    instances: [u32; 4],
    hashes: &mut HashCounter<H>,
) -> [[u8; N]; 4] {
    let mut inputs = instances.map(|instance| public_key_input(ctx, instance));
    for i in 0..ctx.params.l {
        let addresses = instances.map(|instance| chain_address(ctx, instance, i));
        let secrets = ctx.secret4(seed, addresses.map(secret_address), hashes);
        let endpoints = chain4(ctx, addresses, [ctx.params.w - 1; 4], secrets, hashes);
        let start = PREFIX_LEN + i * N;
        for (input, endpoint) in inputs.iter_mut().zip(endpoints) {
            input[start..start + N].copy_from_slice(&endpoint);
        }
    }
    let end = PREFIX_LEN + ctx.params.l * N;
    hashes
        .hash4(inputs.each_ref().map(|input| &input[..end]))
        .map(|digest| digest[..N].try_into().unwrap())
}

pub(crate) fn sign<const N: usize, H: Backend>(
    ctx: KeyContext<N>,
    seed: &[u8; 32],
    instance: u32,
    root: &[u8; N],
    signature: &mut Vec<u8>,
    workers: Workers,
    hashes: &mut HashCounter<H>,
) -> Result<[u8; 3], Error> {
    let (ctr_w, digits) = grind(
        CTR_W_MAX,
        workers,
        hashes,
        digest_input(ctx, instance, root),
        PREFIX_LEN + N..PREFIX_LEN + N + 3,
        |counter, digest| {
            let ctr_w = counter.to_be_bytes()[1..].try_into().unwrap();
            let digits = digits(ctx.params, digest);
            has_target_sum(ctx.params, &digits).then_some((ctr_w, digits))
        },
    )
    .ok_or(Error::WotsGrindExhausted)?;

    let mut remaining = &digits[..ctx.params.l];
    if H::batches_four() {
        let (groups, tail) = remaining.as_chunks::<4>();
        for (i, &ends) in groups.iter().enumerate() {
            let addresses = std::array::from_fn(|lane| chain_address(ctx, instance, i * 4 + lane));
            let secrets = ctx.secret4(seed, addresses.map(secret_address), hashes);
            for value in chain4(ctx, addresses, ends, secrets, hashes) {
                signature.extend_from_slice(&value);
            }
        }
        remaining = tail;
    }
    for (i, &a) in (ctx.params.l - remaining.len()..).zip(remaining) {
        let address = chain_address(ctx, instance, i);
        let sk = ctx.secret(seed, secret_address(address), hashes);
        signature.extend_from_slice(&chain(ctx, address, 0..a, sk, hashes));
    }
    Ok(ctr_w)
}

pub(crate) fn verify<const N: usize, H: Backend>(
    ctx: KeyContext<N>,
    instance: u32,
    root: &[u8; N],
    ctr_w: [u8; 3],
    values: &[u8],
    hashes: &mut HashCounter<H>,
) -> Result<[u8; N], Error> {
    let digits = digest(ctx, instance, root, ctr_w, hashes);
    if !has_target_sum(ctx.params, &digits) {
        return Err(Error::WrongWotsSum);
    }
    Ok(compress(
        ctx,
        instance,
        |i, hashes| {
            let address = chain_address(ctx, instance, i);
            let value = values[i * N..(i + 1) * N].try_into().unwrap();
            chain(ctx, address, digits[i]..ctx.params.w - 1, value, hashes)
        },
        hashes,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Keccak256;
    use crate::params::{S1_16_128, S1_20_160, TEST};

    #[test]
    fn extracts_msb_digits_across_bytes() {
        let digest = [0b1011_0010, 0b0100_1111, 0b0101_0110, 0xff];
        let mut dw = [0xff; 32];
        dw[..digest.len()].copy_from_slice(&digest);
        for (digits, len) in [(digits(S1_20_160, &dw), 27), (digits(S1_16_128, &dw), 22)] {
            assert_eq!(&digits[..4], &[44, 36, 61, 22]);
            assert!(digits[4..len].iter().all(|&a| a == 63));
            assert!(digits[len..].iter().all(|&a| a == 0));
        }
    }

    #[test]
    fn exact_sum_and_endpoints() {
        let ctx = KeyContext {
            p: [2; 20],
            params: TEST,
            key_tag: 5,
        };
        let root = [4; 16];
        let seed = [7; 32];
        let hashes = &mut HashCounter::<Keccak256>::default();
        let mut values = Vec::new();
        let ctr_w = sign(ctx, &seed, 3, &root, &mut values, Workers::One, hashes).unwrap();
        let expected = public_key(ctx, &seed, 3, hashes);
        let mut count = HashCounter::<Keccak256>::default();
        assert_eq!(
            verify(ctx, 3, &root, ctr_w, &values, &mut count),
            Ok(expected)
        );
        assert_eq!(
            count.calls(),
            2 + u64::from(TEST.w - 1) * TEST.l as u64 - u64::from(TEST.s)
        );
        let bad = (0..=CTR_W_MAX)
            .map(|i| i.to_be_bytes()[1..].try_into().unwrap())
            .find(|&c| !has_target_sum(TEST, &digest(ctx, 3, &root, c, hashes)))
            .unwrap();
        assert_eq!(
            verify(ctx, 3, &root, bad, &values, hashes),
            Err(Error::WrongWotsSum)
        );
    }
}
