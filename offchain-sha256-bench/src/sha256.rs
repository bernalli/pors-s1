// SPDX-License-Identifier: MIT
//! FIPS 180-4 SHA-256 with a portable compressor and ARMv8 SHA2 dispatch.

#[cfg(target_arch = "aarch64")]
pub(crate) mod arm;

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

type State = [u32; 8];
type Block = [u8; 64];

pub(crate) const fn blocks(len: usize) -> u64 {
    (len / 64) as u64 + 1 + (len % 64 >= 56) as u64
}

pub(crate) fn hardware_available() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("sha2")
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        false
    }
}

#[inline]
pub(crate) fn digest(input: &[u8]) -> [u8; 32] {
    digest_with(input, compress)
}

#[inline]
fn digest_with(input: &[u8], compress: impl Fn(&mut State, &Block)) -> [u8; 32] {
    let mut state = IV;
    let (full, tail) = input.as_chunks::<64>();
    for block in full {
        compress(&mut state, block);
    }
    let mut last = [0; 64];
    last[..tail.len()].copy_from_slice(tail);
    last[tail.len()] = 0x80;
    if tail.len() >= 56 {
        compress(&mut state, &last);
        last = [0; 64];
    }
    last[56..].copy_from_slice(&(input.len() as u64 * 8).to_be_bytes());
    compress(&mut state, &last);

    state_bytes(state)
}

fn state_bytes(state: State) -> [u8; 32] {
    let mut output = [0; 32];
    for (bytes, word) in output.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *bytes = word.to_be_bytes();
    }
    output
}

#[inline]
#[allow(unsafe_code)]
fn compress(state: &mut State, block: &Block) {
    #[cfg(target_arch = "aarch64")]
    if hardware_available() {
        // SAFETY: Rust's feature detector confirms SHA2 support on this CPU.
        unsafe { compress_sha2(state, block) };
        return;
    }
    compress_portable(state, block);
}

#[cfg(target_arch = "aarch64")]
#[inline]
#[allow(unsafe_code)]
#[target_feature(enable = "sha2")]
fn compress_sha2(state: &mut State, block: &Block) {
    use std::arch::aarch64::*;

    // SAFETY: NEON loads/stores accept unaligned pointers. Each vector accesses
    // exactly 16 bytes within state, block, or the four-word K chunk.
    unsafe {
        let initial_hi = vld1q_u32(state.as_ptr());
        let initial_lo = vld1q_u32(state.as_ptr().add(4));
        let (mut hi, mut lo) = (initial_hi, initial_lo);
        let [mut w0, mut w1, mut w2, mut w3] = std::array::from_fn(|i| {
            let bytes = vld1q_u8(block.as_ptr().add(16 * i));
            let words = if cfg!(target_endian = "little") {
                vrev32q_u8(bytes)
            } else {
                bytes
            };
            vreinterpretq_u32_u8(words)
        });
        for (i, k) in K.as_chunks::<4>().0.iter().enumerate() {
            let wk = vaddq_u32(w0, vld1q_u32(k.as_ptr()));
            let old_hi = hi;
            hi = vsha256hq_u32(hi, lo, wk);
            lo = vsha256h2q_u32(lo, old_hi, wk);
            let next = if i < 12 {
                vsha256su1q_u32(vsha256su0q_u32(w0, w1), w2, w3)
            } else {
                w0
            };
            (w0, w1, w2, w3) = (w1, w2, w3, next);
        }
        vst1q_u32(state.as_mut_ptr(), vaddq_u32(hi, initial_hi));
        vst1q_u32(state.as_mut_ptr().add(4), vaddq_u32(lo, initial_lo));
    }
}

fn compress_portable(state: &mut State, block: &Block) {
    let mut w = [0u32; 64];
    for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    for i in 16..64 {
        let x = w[i - 15];
        let y = w[i - 2];
        let sigma0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let sigma1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        w[i] = sigma1
            .wrapping_add(w[i - 7])
            .wrapping_add(sigma0)
            .wrapping_add(w[i - 16]);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (k, word) in K.into_iter().zip(w) {
        let sigma1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choose = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(sigma1)
            .wrapping_add(choose)
            .wrapping_add(k)
            .wrapping_add(word);
        let sigma0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let t2 = sigma0.wrapping_add(majority);
        [a, b, c, d, e, f, g, h] = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_known_answers() {
        // NIST CAVP SHA256ShortMsg (0 bits) and NIST SHA-256 examples.
        for (input, expected) in [
            (
                &b""[..],
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                &b"abc"[..],
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                &b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"[..],
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                &vec![b'a'; 1_000_000],
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            ),
        ] {
            for output in [digest(input), digest_with(input, compress_portable)] {
                let hex: String = output.iter().map(|b| format!("{b:02x}")).collect();
                assert_eq!(hex, expected);
            }
        }
    }

    #[test]
    fn differential_blocks_and_padding() {
        #[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
        assert!(hardware_available());
        let mut rng = 0x7bb5_32df_u32;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            rng
        };
        for length in 0..=1024 {
            let block = std::array::from_fn(|_| next() as u8);
            let mut reference = std::array::from_fn(|_| next());
            let mut selected = reference;
            compress_portable(&mut reference, &block);
            compress(&mut selected, &block);
            assert_eq!(reference, selected, "compression case {length}");

            let input: Vec<u8> = (0..length).map(|_| next() as u8).collect();
            let calls = std::cell::Cell::new(0);
            let expected = digest_with(&input, |state, block| {
                calls.set(calls.get() + 1);
                compress_portable(state, block);
            });
            assert_eq!(blocks(length), calls.get(), "length {length}");
            assert_eq!(digest(&input), expected, "length {length}");
        }
    }
}
