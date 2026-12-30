// SPDX-License-Identifier: MIT
//! Four independent BLAKE3 compressions, one message per NEON lane.

use std::arch::aarch64::*;

use super::{BLOCK, CHUNK, CHUNK_END, CHUNK_START, IV, Output, PARENT, ROOT, SCHEDULE};

pub(super) fn available() -> bool {
    std::arch::is_aarch64_feature_detected!("neon")
}

#[inline]
#[target_feature(enable = "neon")]
fn transpose([a, b, c, d]: [uint32x4_t; 4]) -> [uint32x4_t; 4] {
    let ac0 = vzip1q_u32(a, c);
    let bd0 = vzip1q_u32(b, d);
    let ac1 = vzip2q_u32(a, c);
    let bd1 = vzip2q_u32(b, d);
    [
        vzip1q_u32(ac0, bd0),
        vzip2q_u32(ac0, bd0),
        vzip1q_u32(ac1, bd1),
        vzip2q_u32(ac1, bd1),
    ]
}

#[inline]
#[target_feature(enable = "neon")]
fn load_words<const N: usize>(lanes: [&[u32; N]; 4]) -> [uint32x4_t; N] {
    let mut vectors = [vdupq_n_u32(0); N];
    for (i, group) in vectors.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        // SAFETY: Each offset is the start of a complete four-word group.
        *group = transpose(lanes.map(|lane| unsafe { vld1q_u32(lane.as_ptr().add(4 * i)) }));
    }
    vectors
}

#[inline]
#[target_feature(enable = "neon")]
fn mix<const A: usize, const B: usize, const C: usize, const D: usize>(
    s: &mut [uint32x4_t; 16],
    x: uint32x4_t,
    y: uint32x4_t,
) {
    let (mut a, mut b, mut c, mut d) = (s[A], s[B], s[C], s[D]);
    a = vaddq_u32(vaddq_u32(a, b), x);
    d = vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(veorq_u32(d, a))));
    c = vaddq_u32(c, d);
    b = veorq_u32(b, c);
    b = vsriq_n_u32::<12>(vshlq_n_u32::<20>(b), b);
    a = vaddq_u32(vaddq_u32(a, b), y);
    d = veorq_u32(d, a);
    d = vsriq_n_u32::<8>(vshlq_n_u32::<24>(d), d);
    c = vaddq_u32(c, d);
    b = veorq_u32(b, c);
    b = vsriq_n_u32::<7>(vshlq_n_u32::<25>(b), b);
    (s[A], s[B], s[C], s[D]) = (a, b, c, d);
}

#[inline]
#[target_feature(enable = "neon")]
fn round<const R: usize>(s: &mut [uint32x4_t; 16], m: &[uint32x4_t; 16]) {
    let [a, b, c, d, e, f, g, h, i, j, k, l, n, o, p, q] = SCHEDULE[R];
    mix::<0, 4, 8, 12>(s, m[a], m[b]);
    mix::<1, 5, 9, 13>(s, m[c], m[d]);
    mix::<2, 6, 10, 14>(s, m[e], m[f]);
    mix::<3, 7, 11, 15>(s, m[g], m[h]);
    mix::<0, 5, 10, 15>(s, m[i], m[j]);
    mix::<1, 6, 11, 12>(s, m[k], m[l]);
    mix::<2, 7, 8, 13>(s, m[n], m[o]);
    mix::<3, 4, 9, 14>(s, m[p], m[q]);
}

/// Compress one block per lane. Chaining values and 32-byte digests use
/// the first eight words. A full XOF block also uses the last eight.
#[inline]
#[target_feature(enable = "neon")]
pub(super) fn blake3_compress_4x_neon<const N: usize>(inputs: &[Output; 4]) -> [[u32; N]; 4] {
    let lanes = inputs.each_ref();
    let m = load_words(lanes.map(|lane| &lane.block));
    let cv = load_words(lanes.map(|lane| &lane.cv));
    let mut s = [vdupq_n_u32(0); 16];
    s[..8].copy_from_slice(&cv);
    for (i, iv) in IV[..4].iter().enumerate() {
        s[8 + i] = vdupq_n_u32(*iv);
    }
    let params = [
        lanes.map(|lane| lane.counter as u32),
        lanes.map(|lane| (lane.counter >> 32) as u32),
        lanes.map(|lane| lane.len),
        lanes.map(|lane| lane.flags),
    ];
    for (word, param) in s[12..].iter_mut().zip(&params) {
        // SAFETY: Each parameter array contains four words.
        *word = unsafe { vld1q_u32(param.as_ptr()) };
    }

    round::<0>(&mut s, &m);
    round::<1>(&mut s, &m);
    round::<2>(&mut s, &m);
    round::<3>(&mut s, &m);
    round::<4>(&mut s, &m);
    round::<5>(&mut s, &m);
    round::<6>(&mut s, &m);

    for i in 0..8 {
        s[i] = veorq_u32(s[i], s[i + 8]);
        if N == 16 {
            s[i + 8] = veorq_u32(s[i + 8], cv[i]);
        }
    }
    let mut out = [[0; N]; 4];
    for (i, &group) in s[..N].as_chunks::<4>().0.iter().enumerate() {
        for (lane, vector) in out.iter_mut().zip(transpose(group)) {
            // SAFETY: The loop only writes complete four-word groups in each lane.
            unsafe { vst1q_u32(lane.as_mut_ptr().add(4 * i), vector) };
        }
    }
    out
}

#[inline]
#[target_feature(enable = "neon")]
fn chunk_output4(inputs: [&[u8]; 4], counter: u64) -> [Output; 4] {
    let len = inputs[0].len();
    let last = len.saturating_sub(1) / BLOCK * BLOCK;
    let mut cvs = [IV; 4];
    let mut flags = CHUNK_START;
    for offset in (0..last).step_by(BLOCK) {
        let blocks = std::array::from_fn(|i| Output {
            cv: cvs[i],
            block: super::words(inputs[i][offset..offset + BLOCK].try_into().unwrap()),
            counter,
            len: BLOCK as u32,
            flags,
        });
        cvs = blake3_compress_4x_neon(&blocks);
        flags = 0;
    }
    std::array::from_fn(|i| Output {
        cv: cvs[i],
        block: super::block_words(&inputs[i][last..]),
        counter,
        len: (len - last) as u32,
        flags: flags | CHUNK_END,
    })
}

#[target_feature(enable = "neon")]
fn root_output4(inputs: [&[u8]; 4], counter: u64) -> [Output; 4] {
    let len = inputs[0].len();
    if len <= CHUNK {
        return chunk_output4(inputs, counter);
    }
    let left_chunks = super::left_chunks(len);
    let mid = left_chunks * CHUNK;
    let left: [[u32; 8]; 4] =
        blake3_compress_4x_neon(&root_output4(inputs.map(|input| &input[..mid]), counter));
    let right: [[u32; 8]; 4] = blake3_compress_4x_neon(&root_output4(
        inputs.map(|input| &input[mid..]),
        counter + left_chunks as u64,
    ));
    std::array::from_fn(|i| {
        let mut block = [0; 16];
        block[..8].copy_from_slice(&left[i]);
        block[8..].copy_from_slice(&right[i]);
        Output {
            cv: IV,
            block,
            counter: 0,
            len: BLOCK as u32,
            flags: PARENT,
        }
    })
}

#[inline]
pub(super) fn try_digest4(inputs: [&[u8]; 4]) -> Option<[[u8; 32]; 4]> {
    #[target_feature(enable = "neon")]
    fn digest(inputs: [&[u8]; 4]) -> [[u8; 32]; 4] {
        let mut roots = if inputs[0].len() <= CHUNK {
            chunk_output4(inputs, 0)
        } else {
            root_output4(inputs, 0)
        };
        for root in &mut roots {
            root.counter = 0;
            root.flags |= ROOT;
        }
        blake3_compress_4x_neon::<8>(&roots).map(|words| {
            words
                .map(u32::to_le_bytes)
                .as_flattened()
                .try_into()
                .unwrap()
        })
    }

    if !available() || inputs.iter().any(|input| input.len() != inputs[0].len()) {
        return None;
    }
    // SAFETY: The runtime check above guarantees NEON support.
    Some(unsafe { digest(inputs) })
}

#[cfg(test)]
pub(super) fn xof4_equal(inputs: [&[u8]; 4], out: &mut [Vec<u8>; 4]) {
    #[target_feature(enable = "neon")]
    fn write(inputs: [&[u8]; 4], out: &mut [Vec<u8>; 4]) {
        let mut roots = root_output4(inputs, 0);
        for offset in (0..out[0].len()).step_by(BLOCK) {
            for root in &mut roots {
                root.counter = (offset / BLOCK) as u64;
                root.flags |= ROOT;
            }
            let blocks = blake3_compress_4x_neon::<16>(&roots);
            for (lane, block) in out.iter_mut().zip(blocks) {
                let end = (offset + BLOCK).min(lane.len());
                super::write_words(&mut lane[offset..end], block);
            }
        }
    }

    assert!(available());
    // SAFETY: NEON support was checked above.
    unsafe { write(inputs, out) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blake3::tests::next_word;

    #[test]
    fn arbitrary_compression_states_match_scalar() {
        if !available() {
            return;
        }
        let mut rng = 0x4d59_5df4_d0f3_3173;
        for _ in 0..256 {
            let inputs = std::array::from_fn(|_| Output {
                cv: std::array::from_fn(|_| next_word(&mut rng)),
                block: std::array::from_fn(|_| next_word(&mut rng)),
                counter: u64::from(next_word(&mut rng)) << 32 | u64::from(next_word(&mut rng)),
                len: next_word(&mut rng) % 65,
                flags: next_word(&mut rng) & 127,
            });
            let scalar = inputs
                .each_ref()
                .map(|lane| lane.compress(lane.counter, lane.flags));
            // SAFETY: NEON support was checked above.
            unsafe {
                assert_eq!(blake3_compress_4x_neon::<16>(&inputs), scalar);
                assert_eq!(
                    blake3_compress_4x_neon::<8>(&inputs),
                    scalar.map(|words| <[u32; 8]>::try_from(&words[..8]).unwrap())
                );
            }
        }
    }
}
