// SPDX-License-Identifier: MIT

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::thread;

use crate::HashCounter;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Workers {
    One,
    Four,
    Eight,
}

impl Workers {
    pub const fn count(self) -> usize {
        match self {
            Self::One => 1,
            Self::Four => 4,
            Self::Eight => 8,
        }
    }
}

pub(crate) fn generate_nodes<const N: usize>(
    nodes: usize,
    workers: Workers,
    hashes: &mut HashCounter,
    build: impl Fn(u32, &mut HashCounter) -> [u8; N] + Sync,
) -> Vec<[u8; N]> {
    if workers == Workers::One || nodes < 128 {
        return (0..nodes).map(|ix| build(ix as u32, hashes)).collect();
    }

    let mut results = vec![[0; N]; nodes];
    fill_ranges(&mut results, workers, 1, hashes, |start, values, local| {
        for (i, value) in values.iter_mut().enumerate() {
            *value = build((start + i) as u32, local);
        }
    });
    results
}

pub(crate) fn fill_ranges<T: Send>(
    results: &mut [T],
    workers: Workers,
    alignment: usize,
    hashes: &mut HashCounter,
    fill: impl Fn(usize, &mut [T], &mut HashCounter) + Sync,
) {
    let chunk_len = results.len().div_ceil(workers.count() * alignment) * alignment;
    if chunk_len >= results.len() {
        fill(0, results, hashes);
        return;
    }

    let algorithm = hashes.algorithm;
    thread::scope(|scope| {
        let mut chunks = results.chunks_mut(chunk_len).enumerate();
        let run = |(chunk, values): (usize, &mut [T])| {
            let mut local = HashCounter::new(algorithm);
            fill(chunk * chunk_len, values, &mut local);
            local
        };
        let first = chunks.next().unwrap();
        let handles: Vec<_> = chunks
            .map(|chunk| scope.spawn(move || run(chunk)))
            .collect();
        hashes.merge(run(first));
        for handle in handles {
            hashes.merge(handle.join().unwrap());
        }
    });
}

/// Search in ascending chunks and return the lowest accepted counter.
pub(crate) fn find<T: Send>(
    max: u32,
    workers: Workers,
    hashes: &mut HashCounter,
    check: impl Fn(u32, &mut HashCounter) -> Option<T> + Sync,
) -> Option<(u32, T)> {
    if workers == Workers::One {
        return (0..=max).find_map(|i| check(i, hashes).map(|value| (i, value)));
    }

    const CHUNK: u64 = 128;
    let next = AtomicU64::new(0);
    // The exclusive upper bound can be one past u32::MAX.
    let best = AtomicU64::new(u64::from(max) + 1);
    let algorithm = hashes.algorithm;
    let search = || {
        let mut local = HashCounter::new(algorithm);
        loop {
            let start = next.fetch_add(CHUNK, Relaxed);
            if start >= best.load(Relaxed) {
                return (None, local);
            }
            for i in start..start + CHUNK {
                if i >= best.load(Relaxed) {
                    return (None, local);
                }
                if let Some(value) = check(i as u32, &mut local) {
                    best.fetch_min(i, Relaxed);
                    return (Some((i as u32, value)), local);
                }
            }
        }
    };

    thread::scope(|scope| {
        let handles: Vec<_> = (1..workers.count()).map(|_| scope.spawn(search)).collect();
        let caller = search();
        // A worker that already owns a lower chunk can still find a lower match.
        // Joining every worker also accounts for all speculative hash calls.
        std::iter::once(caller)
            .chain(handles.into_iter().map(|handle| handle.join().unwrap()))
            .filter_map(|(found, local)| {
                hashes.merge(local);
                found
            })
            .min_by_key(|(i, _)| *i)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_search_keeps_lowest_match_and_counts_attempts() {
        let mut hashes = HashCounter::default();
        let found = find(u32::MAX, Workers::Four, &mut hashes, |i, local| {
            local.hash(&[]);
            (i == 300 || i == 513 || i == 1024).then_some(i)
        });
        assert_eq!(found, Some((300, 300)));
        assert!(hashes.calls() >= 301);
        assert_eq!(hashes.calls(), hashes.units());

        let mut hashes = HashCounter::default();
        let found = find(130, Workers::Four, &mut hashes, |_, local| {
            local.hash(&[]);
            None::<()>
        });
        assert_eq!(found, None);
        assert_eq!(hashes.calls(), 131);
    }

    #[test]
    fn parallel_node_generation_orders_nodes_and_merges_counters() {
        let mut hashes = HashCounter::default();
        let values = generate_nodes(131, Workers::Four, &mut hashes, |i, local| {
            local.hash(&[0; 56]);
            i.to_be_bytes()
        });
        assert!(values.iter().copied().map(u32::from_be_bytes).eq(0..131));
        assert_eq!(hashes.calls(), 131);
        assert_eq!(hashes.units(), 262);
    }
}
