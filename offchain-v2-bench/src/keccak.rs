// SPDX-License-Identifier: MIT
//! Dependency-free Ethereum Keccak-256 (padding 0x01) with optional two-lane
//! ARMv8.2-SHA3 (`FEAT_SHA3`) NEON acceleration and portable scalar fallback.

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_pointer_width = "64",
))]
pub(crate) mod arm;

pub(crate) const RATE: usize = 136;

pub(crate) const RC: [u64; 24] = [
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeccakBackend {
    Auto,
    Portable,
}

impl KeccakBackend {
    pub fn name(self) -> &'static str {
        if self.use_arm_sha3() {
            "ARMv8.2-SHA3 2x NEON"
        } else {
            "portable scalar"
        }
    }

    #[inline]
    pub(crate) fn use_arm_sha3(self) -> bool {
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_pointer_width = "64",
        ))]
        {
            matches!(self, Self::Auto) && std::arch::is_aarch64_feature_detected!("sha3")
        }
        #[cfg(not(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_pointer_width = "64",
        )))]
        {
            let _ = self;
            false
        }
    }
}

#[inline]
pub(crate) fn permute(a: &mut [u64; 25]) {
    const ROT: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56,
        14,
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

/// Permute two independent Keccak-f[1600] states in parallel.
#[inline]
pub(crate) fn permute_2x(backend: KeccakBackend, s0: &mut [u64; 25], s1: &mut [u64; 25]) {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
    ))]
    if backend.use_arm_sha3() {
        // SAFETY: `use_arm_sha3()` verified `sha3` (which implies NEON) at run time.
        #[allow(unsafe_code)]
        unsafe {
            arm::permute_2x(s0, s1);
        }
        return;
    }
    let _ = backend;
    permute(s0);
    permute(s1);
}

#[inline]
pub(crate) fn absorb_single_block(input: &[u8]) -> [u64; 25] {
    absorb_single_block_with_suffix(input, 0x01)
}

#[inline]
pub(crate) fn absorb_single_block_with_suffix(input: &[u8], suffix: u8) -> [u64; 25] {
    debug_assert!(input.len() < RATE);
    let mut last = [0u8; RATE];
    last[..input.len()].copy_from_slice(input);
    last[input.len()] = suffix;
    last[RATE - 1] |= 0x80;
    let mut state = [0u64; 25];
    for (lane, bytes) in state.iter_mut().zip(last.as_chunks::<8>().0) {
        *lane = u64::from_le_bytes(*bytes);
    }
    state
}

#[inline]
pub(crate) fn squeeze32(state: &[u64; 25]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (dst, &lane) in out.as_chunks_mut::<8>().0.iter_mut().zip(&state[..4]) {
        *dst = lane.to_le_bytes();
    }
    out
}

#[inline]
pub(crate) fn squeeze20(state: &[u64; 25]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..8].copy_from_slice(&state[0].to_le_bytes());
    out[8..16].copy_from_slice(&state[1].to_le_bytes());
    out[16..20].copy_from_slice(&state[2].to_le_bytes()[..4]);
    out
}

/// Two independent single-block (`< 136` B) truncated 20-byte Keccak-256 outputs.
#[inline]
pub(crate) fn keccak256_2x_single_20(
    backend: KeccakBackend,
    in0: &[u8],
    in1: &[u8],
) -> ([u8; 20], [u8; 20]) {
    let mut s0 = absorb_single_block(in0);
    let mut s1 = absorb_single_block(in1);
    permute_2x(backend, &mut s0, &mut s1);
    (squeeze20(&s0), squeeze20(&s1))
}

/// Permute one Keccak-f[1600] state, using ARMv8.2-SHA3 when available.
#[inline]
pub(crate) fn permute_1x(backend: KeccakBackend, s: &mut [u64; 25]) {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
    ))]
    if backend.use_arm_sha3() {
        // SAFETY: `use_arm_sha3()` verified `sha3` (which implies NEON) at run time.
        #[allow(unsafe_code)]
        unsafe {
            arm::permute_1x(s);
        }
        return;
    }
    let _ = backend;
    permute(s);
}

/// Single-lane Keccak-256 using `backend` (ARMv8.2-SHA3 when available).
pub(crate) fn keccak256_on(backend: KeccakBackend, input: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let (blocks, rest) = input.as_chunks::<RATE>();
    for block in blocks {
        for (lane, bytes) in state.iter_mut().zip(block.as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*bytes);
        }
        permute_1x(backend, &mut state);
    }
    let mut last = [0u8; RATE];
    last[..rest.len()].copy_from_slice(rest);
    last[rest.len()] = 0x01;
    last[RATE - 1] |= 0x80;
    for (lane, bytes) in state.iter_mut().zip(last.as_chunks::<8>().0) {
        *lane ^= u64::from_le_bytes(*bytes);
    }
    permute_1x(backend, &mut state);
    squeeze32(&state)
}

pub(crate) fn keccak256(input: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    sponge(input, 0x01, &mut out);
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

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn ethereum_known_answers_and_padding_boundaries() {
        assert_eq!(
            hex(&keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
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
            assert_eq!(hex(&keccak256(&vec![0u8; n])), expected);
        }
        let input = [0x5a; RATE - 1];
        let (a, b) = keccak256_2x_single_20(KeccakBackend::Auto, &input, &[]);
        assert_eq!(a, keccak256(&input)[..20]);
        assert_eq!(b, keccak256(&[])[..20]);
    }

    #[test]
    fn arm_sha3_two_lane_matches_portable_on_1025_states() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..1025 {
            let mut s0_a: [u64; 25] = std::array::from_fn(|_| next());
            let mut s1_a: [u64; 25] = std::array::from_fn(|_| next());
            let mut s0_p = s0_a;
            let mut s1_p = s1_a;
            permute_2x(KeccakBackend::Auto, &mut s0_a, &mut s1_a);
            permute_2x(KeccakBackend::Portable, &mut s0_p, &mut s1_p);
            assert_eq!(s0_a, s0_p);
            assert_eq!(s1_a, s1_p);
        }
        let (d0, d1) = keccak256_2x_single_20(KeccakBackend::Auto, b"abc", b"hello world");
        assert_eq!(d0, keccak256(b"abc")[..20]);
        assert_eq!(d1, keccak256(b"hello world")[..20]);
    }
}
