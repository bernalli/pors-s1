// SPDX-License-Identifier: MIT
//! Compile-time backend selection and per-worker primitive counts.

use std::marker::PhantomData;

use crate::{blake3, keccak};

pub trait Backend: Send + Sync {
    const NAME: &'static str;
    fn digest(input: &[u8]) -> [u8; 32];
    fn compressions(len: usize) -> u64;

    fn batches_four() -> bool {
        false
    }

    fn digest4(inputs: [&[u8]; 4]) -> [[u8; 32]; 4] {
        inputs.map(Self::digest)
    }
}

pub struct Blake3;

impl Backend for Blake3 {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    const NAME: &'static str = "BLAKE3 NEON 4x";
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    const NAME: &'static str = "BLAKE3";

    #[inline]
    fn digest(input: &[u8]) -> [u8; 32] {
        let mut out = [0; 32];
        blake3::xof(input, &mut out);
        out
    }

    #[inline]
    fn compressions(len: usize) -> u64 {
        // One compression per message block (including empty input), plus each
        // parent node. The final block or parent already carries the ROOT flag.
        (len.div_ceil(blake3::BLOCK).max(1) + len.div_ceil(blake3::CHUNK).saturating_sub(1)) as u64
    }

    #[inline]
    fn batches_four() -> bool {
        blake3::simd_available()
    }

    #[inline]
    fn digest4(inputs: [&[u8]; 4]) -> [[u8; 32]; 4] {
        blake3::digest4(inputs)
    }
}

pub struct Keccak256;

impl Backend for Keccak256 {
    const NAME: &'static str = "Keccak-256";

    #[inline]
    fn digest(input: &[u8]) -> [u8; 32] {
        keccak::keccak256(input)
    }

    #[inline]
    fn compressions(len: usize) -> u64 {
        (len / keccak::RATE + 1) as u64
    }
}

#[cfg(target_arch = "aarch64")]
pub struct Sha256Arm;

#[cfg(target_arch = "aarch64")]
impl Sha256Arm {
    pub fn available() -> bool {
        std::arch::is_aarch64_feature_detected!("sha2")
    }
}

#[cfg(target_arch = "aarch64")]
impl Backend for Sha256Arm {
    const NAME: &'static str = "ARMv8-SHA-256";

    #[inline]
    fn digest(input: &[u8]) -> [u8; 32] {
        crate::sha256::digest(input)
    }

    #[inline]
    fn compressions(len: usize) -> u64 {
        (len / 64 + 1 + usize::from(len % 64 >= 56)) as u64
    }
}

pub struct HashCounter<H> {
    calls: u64,
    compressions: u64,
    backend: PhantomData<H>,
}

impl<H> Default for HashCounter<H> {
    fn default() -> Self {
        Self {
            calls: 0,
            compressions: 0,
            backend: PhantomData,
        }
    }
}

impl<H: Backend> HashCounter<H> {
    pub const fn calls(&self) -> u64 {
        self.calls
    }

    pub const fn compressions(&self) -> u64 {
        self.compressions
    }

    #[inline]
    pub(crate) fn hash(&mut self, input: &[u8]) -> [u8; 32] {
        self.calls += 1;
        self.compressions += H::compressions(input.len());
        H::digest(input)
    }

    #[inline]
    pub(crate) fn hash4(&mut self, inputs: [&[u8]; 4]) -> [[u8; 32]; 4] {
        self.calls += 4;
        self.compressions += inputs
            .map(|input| H::compressions(input.len()))
            .into_iter()
            .sum::<u64>();
        H::digest4(inputs)
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.calls += other.calls;
        self.compressions += other.compressions;
    }
}
