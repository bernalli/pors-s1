// SPDX-License-Identifier: MIT
//! SHA-256 using the ARMv8 SHA2 instructions for rounds and message scheduling.

#![cfg(target_arch = "aarch64")]

use std::arch::aarch64::*;

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[target_feature(enable = "sha2")]
fn compress(state: &mut [uint32x4_t; 2], block: &[u8; 64]) {
    // SAFETY: Each load reads one 16-byte group within its input array.
    let mut schedule: [_; 4] = std::array::from_fn(|i| unsafe {
        let bytes = vld1q_u8(block.as_chunks::<16>().0[i].as_ptr());
        let bytes = if cfg!(target_endian = "little") {
            vrev32q_u8(bytes)
        } else {
            bytes
        };
        vreinterpretq_u32_u8(bytes)
    });
    let [mut abcd, mut efgh] = *state;
    for (i, constants) in K.as_chunks::<4>().0.iter().enumerate() {
        let slot = i % 4;
        // SAFETY: constants contains exactly four u32 words.
        let wk = vaddq_u32(schedule[slot], unsafe { vld1q_u32(constants.as_ptr()) });
        let previous = abcd;
        abcd = vsha256hq_u32(abcd, efgh, wk);
        efgh = vsha256h2q_u32(efgh, previous, wk);

        if i < 12 {
            let partial = vsha256su0q_u32(schedule[slot], schedule[(slot + 1) % 4]);
            schedule[slot] =
                vsha256su1q_u32(partial, schedule[(slot + 2) % 4], schedule[(slot + 3) % 4]);
        }
    }
    state[0] = vaddq_u32(state[0], abcd);
    state[1] = vaddq_u32(state[1], efgh);
}

#[target_feature(enable = "sha2")]
fn hash(input: &[u8]) -> [u8; 32] {
    // SAFETY: The loads each read exactly four u32s within IV.
    let mut state = unsafe { [vld1q_u32(IV.as_ptr()), vld1q_u32(IV[4..].as_ptr())] };
    let (blocks, tail) = input.as_chunks::<64>();
    for block in blocks {
        compress(&mut state, block);
    }

    let mut block = [0; 64];
    block[..tail.len()].copy_from_slice(tail);
    block[tail.len()] = 0x80;
    if tail.len() >= 56 {
        compress(&mut state, &block);
        block = [0; 64];
    }
    block[56..].copy_from_slice(&(input.len() as u64 * 8).to_be_bytes());
    compress(&mut state, &block);

    let mut words = [0u32; 8];
    // SAFETY: Each store writes exactly four u32s within words.
    unsafe {
        vst1q_u32(words.as_mut_ptr(), state[0]);
        vst1q_u32(words[4..].as_mut_ptr(), state[1]);
    }
    let mut bytes = [0; 32];
    for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *chunk = word.to_be_bytes();
    }
    bytes
}

#[inline]
pub(crate) fn digest(input: &[u8]) -> [u8; 32] {
    assert!(std::arch::is_aarch64_feature_detected!("sha2"));
    // SAFETY: The feature check above guarantees the SHA2 instructions are available.
    unsafe { hash(input) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Backend, hash::Sha256Arm, tests::hex};

    #[test]
    fn hardware_sha256_vectors_and_padding() {
        if !Sha256Arm::available() {
            return;
        }
        for (input, expected, blocks) in [
            (&b""[..], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 1),
            (&b"abc"[..], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 1),
            (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", 2),
            (b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1", 2),
        ] {
            assert_eq!(hex(&digest(input)), expected);
            assert_eq!(Sha256Arm::compressions(input.len()), blocks);
        }
    }
}
