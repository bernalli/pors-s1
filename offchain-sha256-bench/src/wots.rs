// SPDX-License-Identifier: MIT
//! WOTS+C base-64 chains (SPEC §4.3 and §4.5).

use crate::adrs::{Adrs, Domain, PREFIX_LEN};
use crate::params::{CTR_W_MAX, MAX_L};
use crate::{Error, HashCounter, KeyContext, Params, Workers, parallel};

type Digits = [u8; MAX_L];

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

fn digest<const N: usize>(
    ctx: KeyContext<N>,
    instance: u32,
    root: &[u8; N],
    ctr_w: [u8; 3],
    hashes: &mut HashCounter,
) -> Digits {
    let mut input = [0; PREFIX_LEN + 20 + 3];
    ctx.write_prefix(&mut input, ctx.address(Domain::WotsDigest, instance));
    input[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(root);
    input[PREFIX_LEN + N..PREFIX_LEN + N + 3].copy_from_slice(&ctr_w);
    digits(ctx.params, &hashes.hash(&input[..PREFIX_LEN + N + 3]))
}

fn secret_and_address<const N: usize>(
    ctx: KeyContext<N>,
    seed: &[u8; 32],
    instance: u32,
    chain_idx: usize,
    hashes: &mut HashCounter,
) -> ([u8; N], Adrs) {
    let address = Adrs {
        node_idx: chain_idx as u32,
        ..ctx.address(Domain::SkWots, instance)
    };
    (
        ctx.secret(seed, address, hashes),
        Adrs {
            domain: Domain::WotsHash,
            ..address
        },
    )
}

fn chain<const N: usize>(
    ctx: KeyContext<N>,
    address: Adrs,
    steps: std::ops::Range<u8>,
    value: [u8; N],
    hashes: &mut HashCounter,
) -> [u8; N] {
    let mut input = [0; PREFIX_LEN + 20];
    ctx.write_prefix(&mut input, address);
    input[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&value);
    for step in steps {
        input[PREFIX_LEN - 1] = step;
        let next = hashes.hash(&input[..PREFIX_LEN + N]);
        input[PREFIX_LEN..PREFIX_LEN + N].copy_from_slice(&next[..N]);
    }
    input[PREFIX_LEN..PREFIX_LEN + N].try_into().unwrap()
}

fn compress<const N: usize>(
    ctx: KeyContext<N>,
    instance: u32,
    fill: impl FnOnce(&mut [[u8; N]], &mut HashCounter),
    hashes: &mut HashCounter,
) -> [u8; N] {
    let mut input = [0; PREFIX_LEN + 20 * MAX_L];
    ctx.write_prefix(&mut input, ctx.address(Domain::WotsPk, instance));
    let end = PREFIX_LEN + ctx.params.l * N;
    fill(input[PREFIX_LEN..end].as_chunks_mut::<N>().0, hashes);
    hashes.hash(&input[..end])[..N].try_into().unwrap()
}

pub(crate) fn public_key<const N: usize>(
    ctx: KeyContext<N>,
    seed: &[u8; 32],
    instance: u32,
    hashes: &mut HashCounter,
) -> [u8; N] {
    compress(
        ctx,
        instance,
        |endpoints, hashes| {
            let steps = ctx.params.w - 1;
            #[cfg(target_arch = "aarch64")]
            if hashes.algorithm == crate::HashAlgorithm::Sha256 {
                let mut secret_prefix = [0; 32 + PREFIX_LEN];
                secret_prefix[..32].copy_from_slice(seed);
                ctx.write_prefix(
                    &mut secret_prefix[32..],
                    ctx.address(Domain::SkWots, instance),
                );
                let mut chain_prefix = [0; PREFIX_LEN];
                ctx.write_prefix(&mut chain_prefix, ctx.address(Domain::WotsHash, instance));
                if crate::sha256::arm::wots_endpoints(
                    &secret_prefix,
                    &chain_prefix,
                    steps,
                    endpoints,
                ) {
                    let chains = endpoints.len() as u64;
                    let steps = chains * u64::from(steps);
                    hashes.calls += chains + steps;
                    hashes.units += 1 + chains + 2 * steps;
                    return;
                }
            }
            for (i, endpoint) in endpoints.iter_mut().enumerate() {
                let (sk, address) = secret_and_address(ctx, seed, instance, i, hashes);
                *endpoint = chain(ctx, address, 0..steps, sk, hashes);
            }
        },
        hashes,
    )
}

pub(crate) fn sign<const N: usize>(
    ctx: KeyContext<N>,
    seed: &[u8; 32],
    instance: u32,
    root: &[u8; N],
    signature: &mut Vec<u8>,
    workers: Workers,
    hashes: &mut HashCounter,
) -> Result<[u8; 3], Error> {
    let (_, (ctr_w, digits)) = parallel::find(CTR_W_MAX, workers, hashes, |counter, local| {
        let ctr_w = counter.to_be_bytes()[1..].try_into().unwrap();
        let digits = digest(ctx, instance, root, ctr_w, local);
        has_target_sum(ctx.params, &digits).then_some((ctr_w, digits))
    })
    .ok_or(Error::WotsGrindExhausted)?;

    for (i, &a) in digits[..ctx.params.l].iter().enumerate() {
        let (sk, address) = secret_and_address(ctx, seed, instance, i, hashes);
        signature.extend_from_slice(&chain(ctx, address, 0..a, sk, hashes));
    }
    Ok(ctr_w)
}

pub(crate) fn verify<const N: usize>(
    ctx: KeyContext<N>,
    instance: u32,
    root: &[u8; N],
    ctr_w: [u8; 3],
    values: &[u8],
    hashes: &mut HashCounter,
) -> Result<[u8; N], Error> {
    let digits = digest(ctx, instance, root, ctr_w, hashes);
    if !has_target_sum(ctx.params, &digits) {
        return Err(Error::WrongWotsSum);
    }
    Ok(compress(
        ctx,
        instance,
        |endpoints, hashes| {
            for (i, endpoint) in endpoints.iter_mut().enumerate() {
                let address = Adrs {
                    node_idx: i as u32,
                    ..ctx.address(Domain::WotsHash, instance)
                };
                let value = values[i * N..(i + 1) * N].try_into().unwrap();
                *endpoint = chain(ctx, address, digits[i]..ctx.params.w - 1, value, hashes);
            }
        },
        hashes,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{S1_16_128, S1_20_160, TEST};

    #[test]
    fn keygen_leaves_match_scalar_chains() {
        fn check<const N: usize>(params: Params<N>) {
            let ctx = KeyContext {
                p: std::array::from_fn(|i| (3 * i) as u8),
                params,
                key_tag: 0x9abc_def0,
            };
            let seed = std::array::from_fn(|i| (7 * i) as u8);
            let mut reference = HashCounter::default();
            let mut selected = HashCounter::default();
            let instance = 0x1234_5678;
            let expected = compress(
                ctx,
                instance,
                |endpoints, hashes| {
                    for (i, endpoint) in endpoints.iter_mut().enumerate() {
                        let (sk, address) = secret_and_address(ctx, &seed, instance, i, hashes);
                        *endpoint = chain(ctx, address, 0..params.w - 1, sk, hashes);
                    }
                },
                &mut reference,
            );
            assert_eq!(public_key(ctx, &seed, instance, &mut selected), expected);
            assert_eq!(selected.calls(), reference.calls());
            let reused = if crate::sha256::hardware_available() {
                params.l as u64 - 1
            } else {
                0
            };
            assert_eq!(selected.units(), reference.units() - reused);
        }
        check(S1_20_160);
        check(S1_16_128);
    }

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
        let hashes = &mut HashCounter::default();
        let mut values = Vec::new();
        let ctr_w = sign(ctx, &seed, 3, &root, &mut values, Workers::One, hashes).unwrap();
        let expected = public_key(ctx, &seed, 3, hashes);
        let mut count = HashCounter::default();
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
