// SPDX-License-Identifier: MIT
//! WOTS+C base-64 chains (SPEC §4.3 and §4.5).

use crate::adrs::{Adrs, Domain, PREFIX_LEN};
use crate::params::{CTR_W_MAX, MAX_L};
use crate::{Error, HashCounter, KeyContext, Params, Workers, parallel};

type Digits = [u8; MAX_L];

pub(crate) fn digits<const N: usize>(params: Params<N>, dw: &[u8; 32]) -> Digits {
    let mut digits = [0; MAX_L];
    let short_from = params.l - params.short_chains();
    for (i, digit) in digits[..params.l].iter_mut().enumerate() {
        let bit = 6 * i;
        let byte = bit / 8;
        let word = u16::from_be_bytes([dw[byte], dw[byte + 1]]);
        let mut d = ((word >> (10 - bit % 8)) & 63) as u8;
        if i >= short_from {
            d |= params.w / 2;
        }
        *digit = d;
    }
    digits
}

fn has_target_sum<const N: usize>(params: Params<N>, digits: &Digits) -> bool {
    digits.iter().map(|&a| u16::from(a)).sum::<u16>() == params.s
}

/// At most `top_digit_cap` digits equal `w - 1`. Those chains need no
/// verifier step, so the cap bounds the zero-step chains of a signature.
fn within_top_digit_cap<const N: usize>(params: Params<N>, digits: &Digits) -> bool {
    if params.top_digit_cap() >= params.l {
        return true;
    }
    let top = params.w - 1;
    let count = digits[..params.l].iter().filter(|&&a| a == top).count();
    count <= params.top_digit_cap()
}

/// The digit vectors a signer grinds for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Grind {
    /// The acceptance predicate of the profile.
    Valid,
    /// The target sum with more top digits than the cap. Every verifier
    /// rejects such a signature. Only negative test vectors use it, and it
    /// exhausts the counter on profiles without a cap.
    OverCap,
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
    mut endpoint: impl FnMut(usize, &mut HashCounter) -> [u8; N],
    hashes: &mut HashCounter,
) -> [u8; N] {
    let mut input = [0; PREFIX_LEN + 20 * MAX_L];
    ctx.write_prefix(&mut input, ctx.address(Domain::WotsPk, instance));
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

pub(crate) fn public_key<const N: usize>(
    ctx: KeyContext<N>,
    seed: &[u8; 32],
    instance: u32,
    hashes: &mut HashCounter,
) -> [u8; N] {
    compress(
        ctx,
        instance,
        |i, hashes| {
            let (sk, address) = secret_and_address(ctx, seed, instance, i, hashes);
            chain(
                ctx,
                address,
                ctx.params.chain_start(i)..ctx.params.w - 1,
                sk,
                hashes,
            )
        },
        hashes,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sign<const N: usize>(
    ctx: KeyContext<N>,
    seed: &[u8; 32],
    instance: u32,
    root: &[u8; N],
    signature: &mut Vec<u8>,
    workers: Workers,
    grind: Grind,
    hashes: &mut HashCounter,
) -> Result<[u8; 3], Error> {
    let (_, (ctr_w, digits)) = parallel::find(CTR_W_MAX, workers, hashes, |counter, hashes| {
        let ctr_w = counter.to_be_bytes()[1..].try_into().unwrap();
        let digits = digest(ctx, instance, root, ctr_w, hashes);
        let accepted = has_target_sum(ctx.params, &digits)
            && within_top_digit_cap(ctx.params, &digits) == (grind == Grind::Valid);
        accepted.then_some((ctr_w, digits))
    })
    .ok_or(Error::WotsGrindExhausted)?;

    for (i, &a) in digits[..ctx.params.l].iter().enumerate() {
        let (sk, address) = secret_and_address(ctx, seed, instance, i, hashes);
        signature.extend_from_slice(&chain(
            ctx,
            address,
            ctx.params.chain_start(i)..a,
            sk,
            hashes,
        ));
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
    if !within_top_digit_cap(ctx.params, &digits) {
        return Err(Error::TooManyTopDigits);
    }
    Ok(compress(
        ctx,
        instance,
        |i, hashes| {
            let address = Adrs {
                node_idx: i as u32,
                ..ctx.address(Domain::WotsHash, instance)
            };
            let value = values[i * N..(i + 1) * N].try_into().unwrap();
            chain(ctx, address, digits[i]..ctx.params.w - 1, value, hashes)
        },
        hashes,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{S1_16_128, S1_20_160, TEST, TEST_CAPPED_ID};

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
        let ctr_w = sign(
            ctx,
            &seed,
            3,
            &root,
            &mut values,
            Workers::One,
            Grind::Valid,
            hashes,
        )
        .unwrap();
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

    #[test]
    fn top_digit_cap_binds_only_for_v2() {
        use crate::params::S1_20_160_V2;

        assert_eq!(
            (
                S1_20_160_V2.id(),
                S1_20_160_V2.s(),
                S1_20_160_V2.top_digit_cap()
            ),
            (8, 1215, 3)
        );
        assert_eq!(S1_20_160.top_digit_cap(), 27);
        assert_eq!(S1_16_128.top_digit_cap(), 22);
        assert_eq!(TEST.top_digit_cap(), TEST.l);

        let mut digits = [0u8; MAX_L];
        assert!(within_top_digit_cap(S1_20_160_V2, &digits));
        digits[..2].fill(63);
        digits[13] = 63;
        assert!(within_top_digit_cap(S1_20_160_V2, &digits));
        // 62 is not the top digit.
        digits[20] = 62;
        assert!(within_top_digit_cap(S1_20_160_V2, &digits));
        digits[26] = 63;
        assert!(!within_top_digit_cap(S1_20_160_V2, &digits));
        assert!(within_top_digit_cap(S1_20_160, &digits));
        assert!(within_top_digit_cap(S1_20_160, &[63; MAX_L]));
        assert!(!within_top_digit_cap(S1_20_160_V2, &[63; MAX_L]));
    }

    #[test]
    fn capped_signer_and_verifier_agree() {
        // The test-only id caps the top digits at zero, so both sides of the
        // predicate are reachable with a few thousand hashes.
        let params = Params {
            id: TEST_CAPPED_ID,
            ..TEST
        };
        assert_eq!(params.top_digit_cap(), 0);
        let ctx = KeyContext {
            p: [2; 20],
            params,
            key_tag: 5,
        };
        let (root, seed) = ([4; 16], [7; 32]);
        let hashes = &mut HashCounter::default();
        let expected = public_key(ctx, &seed, 3, hashes);

        let mut values = Vec::new();
        let ctr_w = sign(
            ctx,
            &seed,
            3,
            &root,
            &mut values,
            Workers::Four,
            Grind::Valid,
            hashes,
        )
        .unwrap();
        let digits = digest(ctx, 3, &root, ctr_w, hashes);
        assert!(has_target_sum(params, &digits));
        assert!(!digits[..params.l].contains(&63));
        let verified = verify(ctx, 3, &root, ctr_w, &values, hashes);
        assert_eq!(verified, Ok(expected));

        let mut over_values = Vec::new();
        let over = sign(
            ctx,
            &seed,
            3,
            &root,
            &mut over_values,
            Workers::Four,
            Grind::OverCap,
            hashes,
        )
        .unwrap();
        let digits = digest(ctx, 3, &root, over, hashes);
        assert!(has_target_sum(params, &digits));
        assert!(digits[..params.l].contains(&63));
        assert_eq!(
            verify(ctx, 3, &root, over, &over_values, hashes),
            Err(Error::TooManyTopDigits)
        );
        // The cap is the only failed check: the revealed values are honest
        // and complete to the public key.
        let rebuilt = compress(
            ctx,
            3,
            |i, hashes| {
                let address = Adrs {
                    node_idx: i as u32,
                    ..ctx.address(Domain::WotsHash, 3)
                };
                let value = over_values[i * 16..(i + 1) * 16].try_into().unwrap();
                chain(ctx, address, digits[i]..63, value, hashes)
            },
            hashes,
        );
        assert_eq!(rebuilt, expected);
    }
}
