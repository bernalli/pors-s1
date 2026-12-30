// SPDX-License-Identifier: MIT
//! Unkeyed BLAKE3 with standard tree hashing and extendable output.

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
mod neon;

pub(crate) const BLOCK: usize = 64;
pub(crate) const CHUNK: usize = 1024;

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const PARENT: u32 = 4;
const ROOT: u32 = 8;
const SCHEDULE: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];

#[inline(always)]
fn mix(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(x);
    s[d] = (s[d] ^ s[a]).rotate_right(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(y);
    s[d] = (s[d] ^ s[a]).rotate_right(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(7);
}

#[inline(always)]
fn round<const R: usize>(s: &mut [u32; 16], m: &[u32; 16]) {
    let [a, b, c, d, e, f, g, h, i, j, k, l, n, o, p, q] = SCHEDULE[R];
    mix(s, 0, 4, 8, 12, m[a], m[b]);
    mix(s, 1, 5, 9, 13, m[c], m[d]);
    mix(s, 2, 6, 10, 14, m[e], m[f]);
    mix(s, 3, 7, 11, 15, m[g], m[h]);
    mix(s, 0, 5, 10, 15, m[i], m[j]);
    mix(s, 1, 6, 11, 12, m[k], m[l]);
    mix(s, 2, 7, 8, 13, m[n], m[o]);
    mix(s, 3, 4, 9, 14, m[p], m[q]);
}

struct Output {
    cv: [u32; 8],
    block: [u32; 16],
    counter: u64,
    len: u32,
    flags: u32,
}

impl Output {
    #[inline]
    fn compress(&self, counter: u64, flags: u32) -> [u32; 16] {
        let mut s = [0; 16];
        s[..8].copy_from_slice(&self.cv);
        s[8..12].copy_from_slice(&IV[..4]);
        s[12..].copy_from_slice(&[counter as u32, (counter >> 32) as u32, self.len, flags]);

        round::<0>(&mut s, &self.block);
        round::<1>(&mut s, &self.block);
        round::<2>(&mut s, &self.block);
        round::<3>(&mut s, &self.block);
        round::<4>(&mut s, &self.block);
        round::<5>(&mut s, &self.block);
        round::<6>(&mut s, &self.block);

        for i in 0..8 {
            s[i] ^= s[i + 8];
            s[i + 8] ^= self.cv[i];
        }
        s
    }

    fn chaining_value(&self) -> [u32; 8] {
        self.compress(self.counter, self.flags)[..8]
            .try_into()
            .unwrap()
    }
}

fn words(bytes: &[u8; BLOCK]) -> [u32; 16] {
    std::array::from_fn(|i| u32::from_le_bytes(bytes.as_chunks::<4>().0[i]))
}

#[inline]
fn block_words(bytes: &[u8]) -> [u32; 16] {
    let mut padded = [0; BLOCK];
    padded[..bytes.len()].copy_from_slice(bytes);
    words(&padded)
}

fn chunk_output(input: &[u8], counter: u64) -> Output {
    // Leave the last block intact even when the chunk ends on a block boundary.
    let (full, last) = input.split_at(input.len().saturating_sub(1) / BLOCK * BLOCK);
    let mut cv = IV;
    let mut flags = CHUNK_START;
    for block in full.as_chunks::<BLOCK>().0 {
        cv = Output {
            cv,
            block: words(block),
            counter,
            len: BLOCK as u32,
            flags,
        }
        .chaining_value();
        flags = 0;
    }

    Output {
        cv,
        block: block_words(last),
        counter,
        len: last.len() as u32,
        flags: flags | CHUNK_END,
    }
}

fn root_output(input: &[u8], counter: u64) -> Output {
    if input.len() <= CHUNK {
        return chunk_output(input, counter);
    }
    // The left subtree uses the largest power of two strictly below the chunk count.
    let left_chunks = left_chunks(input.len());
    let (left, right) = input.split_at(left_chunks * CHUNK);
    let mut block = [0; 16];
    block[..8].copy_from_slice(&root_output(left, counter).chaining_value());
    block[8..].copy_from_slice(&root_output(right, counter + left_chunks as u64).chaining_value());
    Output {
        cv: IV,
        block,
        counter: 0,
        len: BLOCK as u32,
        flags: PARENT,
    }
}

fn left_chunks(len: usize) -> usize {
    1 << ((len - 1) / CHUNK).ilog2()
}

fn write_words(out: &mut [u8], words: [u32; 16]) {
    for (bytes, word) in out.chunks_mut(4).zip(words) {
        bytes.copy_from_slice(&word.to_le_bytes()[..bytes.len()]);
    }
}

pub(crate) fn xof(input: &[u8], out: &mut [u8]) {
    let root = root_output(input, 0);
    for (counter, block) in out.chunks_mut(BLOCK).enumerate() {
        write_words(block, root.compress(counter as u64, root.flags | ROOT));
    }
}

pub(crate) fn simd_available() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        neon::available()
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        false
    }
}

#[inline]
pub(crate) fn digest4(inputs: [&[u8]; 4]) -> [[u8; 32]; 4] {
    #[cfg(target_arch = "aarch64")]
    if let Some(digests) = neon::try_digest4(inputs) {
        return digests;
    }
    inputs.map(|input| {
        let mut out = [0; 32];
        xof(input, &mut out);
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::hex;

    pub(super) fn next_word(state: &mut u64) -> u32 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state as u32
    }

    #[test]
    fn official_unkeyed_vectors() {
        // BLAKE3/test_vectors/test_vectors.json, input byte i = i % 251.
        // The empty-input case exercises the full published 131-byte XOF.
        for (len, expected) in [
            (
                0,
                concat!(
                    "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
                    "e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a",
                    "26f5487789e8f660afe6c99ef9e0c52b92e7393024a80459cf91f476f9ffdbda",
                    "7001c22e159b402631f277ca96f2defdf1078282314e763699a31c5363165421cce14d",
                ),
            ),
            (
                1,
                "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
            ),
            (
                64,
                "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
            ),
            (
                65,
                "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
            ),
            (
                1024,
                "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
            ),
            (
                1025,
                "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
            ),
            (
                2048,
                "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
            ),
        ] {
            let input: Vec<_> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut out = vec![0; expected.len() / 2];
            xof(&input, &mut out);
            assert_eq!(hex(&out), expected, "input length {len}");
            let digests = digest4([&input; 4]);
            let first: [u8; 32] = out[..32].try_into().unwrap();
            assert_eq!(digests, [first; 4], "input length {len}");
            #[cfg(target_arch = "aarch64")]
            if neon::available() {
                let mut batched = std::array::from_fn(|_| vec![0; out.len()]);
                neon::xof4_equal([&input; 4], &mut batched);
                assert_eq!(
                    batched,
                    std::array::from_fn(|_| out.clone()),
                    "input length {len}"
                );
            }
        }
    }

    #[test]
    fn different_messages_in_each_lane_match_scalar() {
        let mut rng = 0xa39b_91d1_10ee_38e9;
        let boundaries = [
            0, 1, 58, 61, 62, 63, 64, 65, 74, 78, 82, 127, 128, 129, 481, 582, 1023, 1024, 1025,
            2048, 2049, 3072, 3073, 8193,
        ];
        let random: [usize; 128] = std::array::from_fn(|_| next_word(&mut rng) as usize % 4096);
        for len in boundaries.into_iter().chain(random) {
            let inputs: [Vec<u8>; 4] =
                std::array::from_fn(|_| (0..len).map(|_| next_word(&mut rng) as u8).collect());
            let inputs = inputs.each_ref().map(Vec::as_slice);
            let expected = inputs.map(|input| {
                let mut out = [0; 32];
                xof(input, &mut out);
                out
            });
            assert_eq!(digest4(inputs), expected, "input length {len}");
        }

        let inputs = [b"a".as_slice(), b"ab", b"abc", b""];
        assert_eq!(
            digest4(inputs),
            inputs.map(|input| {
                let mut out = [0; 32];
                xof(input, &mut out);
                out
            })
        );
    }
}
