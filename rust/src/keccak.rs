// SPDX-License-Identifier: MIT
//! Dependency-free Ethereum Keccak-256 (padding 0x01) reused from the CS23-M reference implementation.
//! Lanes are little-endian, indexed by x + 5*y.

pub(crate) const RATE: usize = 136;

#[inline]
fn permute(a: &mut [u64; 25]) {
    const ROT: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56,
        14,
    ];
    const RC: [u64; 24] = [
        0x0000000000000001,
        0x0000000000008082,
        0x800000000000808a,
        0x8000000080008000,
        0x000000000000808b,
        0x0000000080000001,
        0x8000000080008081,
        0x8000000000008009,
        0x000000000000008a,
        0x0000000000000088,
        0x0000000080008009,
        0x000000008000000a,
        0x000000008000808b,
        0x800000000000008b,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x000000000000800a,
        0x800000008000000a,
        0x8000000080008081,
        0x8000000000008080,
        0x0000000080000001,
        0x8000000080008008,
    ];
    for rc in RC {
        let c = [0, 1, 2, 3, 4].map(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
        let mut b = [0u64; 25];
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                let i = x + 5 * y;
                b[y + 5 * ((2 * x + 3 * y) % 5)] = (a[i] ^ d).rotate_left(ROT[i]);
            }
        }
        for (row, old) in a
            .as_chunks_mut::<5>()
            .0
            .iter_mut()
            .zip(b.as_chunks::<5>().0)
        {
            for x in 0..5 {
                row[x] = old[x] ^ (!old[(x + 1) % 5] & old[(x + 2) % 5]);
            }
        }
        a[0] ^= rc;
    }
}

pub fn keccak256(input: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    sponge(input, 0x01, &mut out);
    out
}

pub fn keccak256_trunc20(input: &[u8]) -> [u8; 20] {
    let h = keccak256(input);
    let mut out = [0u8; 20];
    out.copy_from_slice(&h[..20]);
    out
}

pub(crate) fn shake256<const N: usize>(input: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    sponge(input, 0x1f, &mut out);
    out
}

fn sponge(input: &[u8], suffix: u8, out: &mut [u8]) {
    let mut state = [0u64; 25];
    let mut absorb = |block: &[u8]| {
        for (lane, bytes) in state.iter_mut().zip(block.as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*bytes);
        }
        permute(&mut state);
    };
    let (blocks, rest) = input.as_chunks::<RATE>();
    for block in blocks {
        absorb(block);
    }
    let mut last = [0u8; RATE];
    last[..rest.len()].copy_from_slice(rest);
    last[rest.len()] = suffix;
    last[RATE - 1] |= 0x80;
    absorb(&last);

    for (i, block) in out.chunks_mut(RATE).enumerate() {
        if i != 0 {
            permute(&mut state);
        }
        for (bytes, lane) in block.chunks_mut(8).zip(state) {
            bytes.copy_from_slice(&lane.to_le_bytes()[..bytes.len()]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ethereum_padding_boundaries() {
        for (n, expected) in [
            (
                0,
                "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
            ),
            (
                135,
                "29e3704feeca7fb9ba229f0fa04d9b36449cf3ad6e1d85d9cfff3a10df9abc3e",
            ),
            (
                136,
                "3a5912a7c5faa06ee4fe906253e339467a9ce87d533c65be3c15cb231cdb25f9",
            ),
            (
                137,
                "bee7fbb405cb0d91a8775e338c4a5e4b5d6b2d051f687fa942043cffdc73bd28",
            ),
        ] {
            let digest = keccak256(&vec![0u8; n]);
            let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(actual, expected);
        }
    }
}
