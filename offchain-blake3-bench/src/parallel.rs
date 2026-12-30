// SPDX-License-Identifier: MIT

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::thread;

use crate::{Backend, HashCounter};

#[derive(Clone, Copy, Debug)]
pub enum Workers {
    One,
    Four,
}

impl Workers {
    pub const fn count(self) -> usize {
        match self {
            Self::One => 1,
            Self::Four => 4,
        }
    }
}

pub(crate) fn generate_nodes<const N: usize, H: Backend>(
    nodes: usize,
    workers: Workers,
    hashes: &mut HashCounter<H>,
    build: impl Fn(u32, &mut HashCounter<H>) -> [u8; N] + Sync,
    build4: impl Fn([u32; 4], &mut HashCounter<H>) -> [[u8; N]; 4] + Sync,
) -> Vec<[u8; N]> {
    let mut results = vec![[0; N]; nodes];
    let chunk_len = nodes.div_ceil(workers.count());
    let fill = |mut index: u32, mut entries: &mut [[u8; N]], counter: &mut HashCounter<H>| {
        if H::batches_four() {
            let (groups, tail) = entries.as_chunks_mut::<4>();
            for group in groups {
                *group = build4(std::array::from_fn(|lane| index + lane as u32), counter);
                index += 4;
            }
            entries = tail;
        }
        for (i, node) in entries.iter_mut().enumerate() {
            *node = build(index + i as u32, counter);
        }
    };
    if matches!(workers, Workers::One) || nodes < 128 {
        fill(0, &mut results, hashes);
        return results;
    }

    thread::scope(|scope| {
        let mut chunks = results.chunks_mut(chunk_len);
        let first = chunks.next().unwrap();
        let jobs: Vec<_> = chunks
            .enumerate()
            .map(|(i, chunk)| {
                scope.spawn(move || {
                    let mut local = HashCounter::default();
                    fill(((i + 1) * chunk_len) as u32, chunk, &mut local);
                    local
                })
            })
            .collect();

        fill(0, first, hashes);
        for job in jobs {
            hashes.merge(job.join().unwrap());
        }
    });
    results
}

pub(crate) fn grind<const CAP: usize, H: Backend, T: Send>(
    max: u32,
    workers: Workers,
    hashes: &mut HashCounter<H>,
    input: [u8; CAP],
    suffix: std::ops::Range<usize>,
    check: impl Fn(u32, &[u8; 32]) -> Option<T> + Sync,
) -> Option<T> {
    let message = |counter: u32| {
        let mut bytes = input;
        bytes[suffix.clone()].copy_from_slice(&counter.to_be_bytes()[4 - suffix.len()..]);
        bytes
    };
    let end = suffix.end;
    let trial = |i, hashes: &mut HashCounter<H>| check(i, &hashes.hash(&message(i)[..end]));
    let trial4 = |counters: [u32; 4], hashes: &mut HashCounter<H>| {
        let messages = counters.map(message);
        let digests = hashes.hash4(messages.each_ref().map(|message| &message[..end]));
        counters
            .into_iter()
            .zip(&digests)
            .find_map(|(i, digest)| check(i, digest).map(|value| (u64::from(i), value)))
    };
    if matches!(workers, Workers::One) && !H::batches_four() {
        return (0..=max).find_map(|i| trial(i, hashes));
    }

    // Strided shards visit their own counters in ascending order. The shared
    // bound only falls after a hit, so every smaller counter is still tested.
    // u64 leaves room for a sentinel above u32::MAX and for the final stride.
    let best = AtomicU64::new(u64::from(max) + 1);
    let stride = workers.count() as u64;
    let search = |start, counter: &mut HashCounter<H>| {
        let mut i = start;
        loop {
            let bound = best.load(Relaxed);
            if i >= bound {
                return None;
            }
            // Only fill lanes with legal candidates below the current bound.
            if H::batches_four() && i + 3 * stride < bound {
                let candidates = std::array::from_fn(|lane| (i + lane as u64 * stride) as u32);
                if let Some((index, value)) = trial4(candidates, counter) {
                    best.fetch_min(index, Relaxed);
                    return Some((index, value));
                }
                i += 4 * stride;
            } else {
                if let Some(value) = trial(i as u32, counter) {
                    best.fetch_min(i, Relaxed);
                    return Some((i, value));
                }
                i += stride;
            }
        }
    };

    if matches!(workers, Workers::One) {
        return search(0, hashes).map(|(_, value)| value);
    }

    thread::scope(|scope| {
        let jobs: Vec<_> = (1..stride)
            .map(|start| {
                scope.spawn(move || {
                    let mut local = HashCounter::default();
                    (search(start, &mut local), local)
                })
            })
            .collect();

        let mut winner = search(0, hashes);
        for job in jobs {
            let (candidate, local) = job.join().unwrap();
            hashes.merge(local);
            if let Some((i, _)) = &candidate
                && winner.as_ref().is_none_or(|(j, _)| i < j)
            {
                winner = candidate;
            }
        }
        winner.map(|(_, value)| value)
    })
}
