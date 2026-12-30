// SPDX-License-Identifier: MIT
//! Scoped worker threads: dynamic range filling and lowest-counter search.

#![allow(unsafe_code)]

use std::cell::UnsafeCell;
use std::hint::spin_loop;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::*};
use std::sync::{Condvar, Mutex, OnceLock};
use std::thread;

use crate::HashCounter;

const MAX_HELPERS: usize = 7;
const SPIN_ITERS: u32 = 8192;

type ErasedTask = (*const (), unsafe fn(*const ()));

struct WorkerPool {
    busy: AtomicBool,
    /// Packed `(epoch << 8) | active_helpers` so every helper observes a single
    /// atomic snapshot of the epoch and its participating worker count.
    state: AtomicU64,
    done_helpers: AtomicUsize,
    parked: AtomicUsize,
    panicked: AtomicBool,
    task: UnsafeCell<Option<ErasedTask>>,
    park_mu: Mutex<()>,
    park_cv: Condvar,
}

// SAFETY: `task` is only written while `busy == true` before `state` is updated
// with `SeqCst`, and only read by helpers whose `tid < active_helpers` in that
// exact `Acquire`-loaded `state` snapshot, before incrementing `done_helpers`
// with `Release`.
unsafe impl Sync for WorkerPool {}
unsafe impl Send for WorkerPool {}

fn global_pool() -> &'static WorkerPool {
    static POOL: OnceLock<WorkerPool> = OnceLock::new();
    POOL.get_or_init(|| WorkerPool {
        busy: AtomicBool::new(false),
        state: AtomicU64::new(0),
        done_helpers: AtomicUsize::new(0),
        parked: AtomicUsize::new(0),
        panicked: AtomicBool::new(false),
        task: UnsafeCell::new(None),
        park_mu: Mutex::new(()),
        park_cv: Condvar::new(),
    })
}

// Detached helpers survive a later spawn failure. Retrying the whole loop
// would duplicate earlier tids and let done_helpers reach its target early.
fn start_helpers(started: &[OnceLock<()>; MAX_HELPERS], mut spawn: impl FnMut(usize)) {
    for (tid, slot) in started.iter().enumerate() {
        slot.get_or_init(|| spawn(tid));
    }
}

fn ensure_spawned() -> &'static WorkerPool {
    static SPAWNED: [OnceLock<()>; MAX_HELPERS] = [const { OnceLock::new() }; MAX_HELPERS];
    let pool = global_pool();
    start_helpers(&SPAWNED, |tid| {
        thread::Builder::new()
            .name(format!("pors-s1-w{}", tid + 1))
            .spawn(move || worker_loop(pool, tid))
            .expect("failed to spawn worker thread");
    });
    pool
}

fn worker_loop(pool: &WorkerPool, tid: usize) {
    let mut seen = 0u64;
    loop {
        let mut cur = pool.state.load(Acquire);
        if (cur >> 8) == seen {
            for _ in 0..SPIN_ITERS {
                spin_loop();
                cur = pool.state.load(Acquire);
                if (cur >> 8) != seen {
                    break;
                }
            }
        }
        if (cur >> 8) == seen {
            pool.parked.fetch_add(1, SeqCst);
            let mut guard = pool.park_mu.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                cur = pool.state.load(SeqCst);
                if (cur >> 8) != seen {
                    break;
                }
                guard = pool.park_cv.wait(guard).unwrap_or_else(|e| e.into_inner());
            }
            drop(guard);
            pool.parked.fetch_sub(1, SeqCst);
        }
        seen = cur >> 8;
        let active_helpers = (cur & 0xff) as usize;
        if tid < active_helpers {
            // SAFETY: Dispatcher published `task` before publishing this
            // `(epoch, active_helpers)` snapshot with `SeqCst` and waits until
            // `done_helpers == active_helpers` before returning.
            let (data, func) = unsafe { (*pool.task.get()).expect("missing pool task") };
            run_helper_task(|| unsafe { func(data) }, &pool.panicked);
            pool.done_helpers.fetch_add(1, Release);
        }
    }
}

fn run_helper_task(task: impl FnOnce(), panicked: &AtomicBool) {
    if let Err(payload) = catch_unwind(AssertUnwindSafe(task)) {
        panicked.store(true, Relaxed);
        // A payload destructor can itself panic. Keep the helper alive
        // and avoid recursively dropping a second panic payload.
        if let Err(nested) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
            std::mem::forget(nested);
        }
    }
}

/// Runs `f` concurrently on `threads` threads (the caller plus `threads - 1`
/// pool helpers), returning only after every thread has finished.
fn run_scoped<F: Fn() + Sync>(threads: usize, f: &F) {
    if threads <= 1 {
        f();
        return;
    }
    let helpers = threads - 1;
    let pool = ensure_spawned();
    if helpers > MAX_HELPERS
        || pool
            .busy
            .compare_exchange(false, true, Acquire, Relaxed)
            .is_err()
    {
        thread::scope(|scope| {
            let handles: Vec<_> = (0..helpers).map(|_| scope.spawn(f)).collect();
            f();
            for handle in handles {
                handle.join().expect("worker thread panicked");
            }
        });
        return;
    }

    unsafe fn invoke<F: Fn() + Sync>(ptr: *const ()) {
        // SAFETY: `ptr` points to a live `&F` for the entire scope.
        let f = unsafe { &*(ptr as *const F) };
        f();
    }

    // SAFETY: Exclusive ownership is held via `pool.busy == true`.
    unsafe {
        *pool.task.get() = Some((f as *const F as *const (), invoke::<F>));
    }
    pool.done_helpers.store(0, Relaxed);
    pool.panicked.store(false, Relaxed);
    let next_epoch = (pool.state.load(Relaxed) >> 8) + 1;
    pool.state
        .store((next_epoch << 8) | (helpers as u64), SeqCst);
    if pool.parked.load(SeqCst) > 0 {
        let _guard = pool.park_mu.lock().unwrap_or_else(|e| e.into_inner());
        pool.park_cv.notify_all();
    }

    let caller_res = catch_unwind(AssertUnwindSafe(f));

    let mut spins = 0u32;
    while pool.done_helpers.load(Acquire) < helpers {
        if spins < 4096 {
            spin_loop();
            spins += 1;
        } else {
            thread::yield_now();
        }
    }
    let helper_panicked = pool.panicked.load(Relaxed);
    // SAFETY: All helpers have finished reading `task`.
    unsafe {
        *pool.task.get() = None;
    }
    pool.busy.store(false, Release);

    if let Err(payload) = caller_res {
        resume_unwind(payload);
    }
    if helper_panicked {
        panic!("worker thread panicked");
    }
}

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

    pub const fn from_count(count: usize) -> Option<Self> {
        match count {
            1 => Some(Self::One),
            4 => Some(Self::Four),
            8 => Some(Self::Eight),
            _ => None,
        }
    }
}

/// Counters tested per grinding call: one interleaved four-lane batch.
#[cfg(test)]
pub(crate) const BATCH: usize = 4;
/// Counters a search worker claims at a time.
#[cfg(test)]
const CHUNK: u64 = 128;
/// Work grains per worker. Workers pull grains from a shared queue, so
/// performance cores take more of them than efficiency cores.
const GRAINS_PER_WORKER: usize = 16;

/// Number of tree levels to split off so each worker gets several subtrees.
pub(crate) fn split_bits(workers: Workers, height: u8) -> u8 {
    match workers {
        Workers::One => 0,
        _ => (workers.count().ilog2() as u8 + 3).min(height),
    }
}

struct SendPtr<T>(*mut T);

impl<T> SendPtr<T> {
    fn as_ptr(&self) -> *mut T {
        self.0
    }
}

// SAFETY: Sharing the wrapper only exposes a raw pointer. In fill_ranges each
// worker accesses its own disjoint slice of Send elements.
unsafe impl<T: Send> Sync for SendPtr<T> {}

/// Fills `results` on up to `workers` threads. `fill(start, slice, counter)`
/// receives disjoint slices whose lengths, except possibly the last, are
/// multiples of `alignment`.
pub(crate) fn fill_ranges<T: Send>(
    results: &mut [T],
    workers: Workers,
    alignment: usize,
    hashes: &mut HashCounter,
    fill: impl Fn(usize, &mut [T], &mut HashCounter) + Sync,
) {
    let threads = workers.count();
    if threads == 1 || results.len() < 2 * alignment {
        fill(0, results, hashes);
        return;
    }

    let grain = results
        .len()
        .div_ceil(threads * GRAINS_PER_WORKER)
        .next_multiple_of(alignment);
    let len = results.len();
    let num_grains = len.div_ceil(grain);
    let base_ptr = SendPtr(results.as_mut_ptr());
    let next = AtomicUsize::new(0);
    let total_blocks = AtomicU64::new(0);
    let run = || {
        let mut local = HashCounter::new();
        loop {
            let index = next.fetch_add(1, Relaxed);
            if index >= num_grains {
                total_blocks.fetch_add(local.blocks(), Relaxed);
                return;
            }
            let start = index * grain;
            let count = (len - start).min(grain);
            // SAFETY: Each `index` is claimed by at most one thread via
            // `AtomicUsize::fetch_add`, yielding disjoint mutable sub-slices
            // within `results` for the duration of `run_scoped`.
            let values =
                unsafe { std::slice::from_raw_parts_mut(base_ptr.as_ptr().add(start), count) };
            fill(start, values, &mut local);
        }
    };
    run_scoped(threads, &run);
    hashes.add(total_blocks.load(Relaxed));
}

/// Computes `map(i, counter)` for `i` in `0..count` on up to `workers` threads.
pub(crate) fn map_indices<T: Send>(
    count: usize,
    workers: Workers,
    hashes: &mut HashCounter,
    map: impl Fn(usize, &mut HashCounter) -> T + Sync,
) -> Vec<T> {
    let mut slots: Vec<Option<T>> = (0..count).map(|_| None).collect();
    fill_ranges(&mut slots, workers, 1, hashes, |start, slots, local| {
        for (offset, slot) in slots.iter_mut().enumerate() {
            *slot = Some(map(start + offset, local));
        }
    });
    slots.into_iter().flatten().collect()
}

/// Searches counters `0..=max` in chunks of `chunk` counters and returns the
/// lowest accepted one, independent of the worker count.
///
/// When `inline_first` is true, the first chunk `[0..chunk)` is searched on
/// the calling thread before spawning workers, avoiding OS thread-creation
/// latency when expected trials are small (e.g., modal mixed-radix WOTS+C `E[ctrW] ≈ 235`).
pub(crate) fn find_chunked<T: Send>(
    max: u32,
    chunk: u64,
    inline_first: bool,
    workers: Workers,
    hashes: &mut HashCounter,
    scan: impl Fn(u32, u32, &mut HashCounter) -> Option<(u32, T)> + Sync,
) -> Option<(u32, T)> {
    let total = u64::from(max) + 1;
    debug_assert_eq!(total % chunk, 0);
    if workers == Workers::One {
        let mut start = 0u64;
        while start < total {
            if let Some(hit) = scan(start as u32, chunk as u32, hashes) {
                return Some(hit);
            }
            start += chunk;
        }
        return None;
    }

    let start_offset = if inline_first {
        if let Some(hit) = scan(0, chunk as u32, hashes) {
            return Some(hit);
        }
        if chunk >= total {
            return None;
        }
        chunk
    } else {
        0
    };

    let next = AtomicU64::new(start_offset);
    let best = AtomicU64::new(total);
    let total_blocks = AtomicU64::new(0);
    let winner: Mutex<Option<(u32, T)>> = Mutex::new(None);
    let search = || {
        let mut local = HashCounter::new();
        let mut hit: Option<(u32, T)> = None;
        loop {
            let start = next.fetch_add(chunk, Relaxed);
            if start >= best.load(Relaxed) {
                break;
            }
            if let Some((found, value)) = scan(start as u32, chunk as u32, &mut local) {
                best.fetch_min(u64::from(found), Relaxed);
                hit = Some((found, value));
                break;
            }
        }
        total_blocks.fetch_add(local.blocks(), Relaxed);
        if let Some((found, value)) = hit {
            let mut guard = winner.lock().expect("winner mutex poisoned");
            if guard.as_ref().is_none_or(|(cur, _)| found < *cur) {
                *guard = Some((found, value));
            }
        }
    };

    run_scoped(workers.count(), &search);
    hashes.add(total_blocks.load(Relaxed));
    winner.into_inner().expect("winner mutex poisoned")
}

/// Searches counters `0..=max` in ascending batches and returns the lowest
/// accepted one, independent of the worker count.
///
/// `check(first, counter)` tests the `BATCH` counters starting at `first`
/// and returns the lowest accepted counter of that batch. `max + 1` must be
/// a multiple of the 128-counter chunk.
#[cfg(test)]
pub(crate) fn find<T: Send>(
    max: u32,
    workers: Workers,
    hashes: &mut HashCounter,
    check: impl Fn(u32, &mut HashCounter) -> Option<(u32, T)> + Sync,
) -> Option<(u32, T)> {
    debug_assert_eq!((u64::from(max) + 1) % CHUNK, 0);
    if workers == Workers::One {
        return (0..=max)
            .step_by(BATCH)
            .find_map(|first| check(first, hashes));
    }

    let next = AtomicU64::new(0);
    // The exclusive upper bound can be one past u32::MAX.
    let best = AtomicU64::new(u64::from(max) + 1);
    let search = || {
        let mut local = HashCounter::new();
        loop {
            let start = next.fetch_add(CHUNK, Relaxed);
            if start >= best.load(Relaxed) {
                return (None, local);
            }
            for first in (start..start + CHUNK).step_by(BATCH) {
                if first >= best.load(Relaxed) {
                    return (None, local);
                }
                if let Some((found, value)) = check(first as u32, &mut local) {
                    best.fetch_min(u64::from(found), Relaxed);
                    return (Some((found, value)), local);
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
            .chain(
                handles
                    .into_iter()
                    .map(|handle| handle.join().expect("search thread panicked")),
            )
            .filter_map(|(found, local)| {
                hashes.merge(local);
                found
            })
            .min_by_key(|(counter, _)| *counter)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn batch(first: u32, accepted: &[u32]) -> Option<(u32, u32)> {
        (first..first + BATCH as u32)
            .find(|counter| accepted.contains(counter))
            .map(|counter| (counter, counter))
    }

    #[test]
    fn search_keeps_lowest_match_and_counts_attempts() {
        for workers in [Workers::One, Workers::Four, Workers::Eight] {
            let mut hashes = HashCounter::new();
            let found = find(u32::MAX, workers, &mut hashes, |first, local| {
                local.add(BATCH as u64);
                batch(first, &[301, 302, 513, 1024])
            });
            assert_eq!(found, Some((301, 301)));
            assert!(hashes.blocks() >= 304);
            assert_eq!(hashes.blocks() % BATCH as u64, 0);

            let mut hashes = HashCounter::new();
            let found = find(255, workers, &mut hashes, |_, local| {
                local.add(BATCH as u64);
                None::<(u32, ())>
            });
            assert_eq!(found, None);
            assert_eq!(hashes.blocks(), 256);

            // Chunked search with inline_first matches lowest counter both inside
            // and beyond the first chunk.
            for target in [13u32, 515u32] {
                let mut hashes = HashCounter::new();
                let found = find_chunked(
                    1023,
                    256,
                    true,
                    workers,
                    &mut hashes,
                    |first, count, local| {
                        local.add(u64::from(count));
                        (first..first + count)
                            .find(|&c| c == target || c == target + 17)
                            .map(|c| (c, c))
                    },
                );
                assert_eq!(found, Some((target, target)));
            }
        }
    }

    #[test]
    fn range_filling_covers_every_index_once_and_merges_counters() {
        for workers in [Workers::One, Workers::Four, Workers::Eight] {
            for (len, alignment) in [(0, 1), (1, 1), (7, 4), (131, 1), (1000, 4), (4096, 4)] {
                let mut hashes = HashCounter::new();
                let mut values = vec![u32::MAX; len];
                fill_ranges(
                    &mut values,
                    workers,
                    alignment,
                    &mut hashes,
                    |start, slice, local| {
                        assert_eq!(start % alignment, 0);
                        for (offset, value) in slice.iter_mut().enumerate() {
                            *value = (start + offset) as u32;
                            local.add(2);
                        }
                    },
                );
                assert!(values.iter().copied().eq(0..len as u32));
                assert_eq!(hashes.blocks(), 2 * len as u64);
            }
            let mut hashes = HashCounter::new();
            let squares = map_indices(37, workers, &mut hashes, |i, local| {
                local.add(1);
                i * i
            });
            assert!(squares.iter().copied().eq((0..37).map(|i| i * i)));
            assert_eq!(hashes.blocks(), 37);
        }
    }

    #[test]
    fn worker_counts_and_tree_splits() {
        assert_eq!(Workers::from_count(4), Some(Workers::Four));
        assert_eq!(Workers::from_count(3), None);
        assert_eq!(split_bits(Workers::One, 16), 0);
        assert_eq!(split_bits(Workers::Four, 16), 5);
        assert_eq!(split_bits(Workers::Eight, 16), 6);
        assert_eq!(split_bits(Workers::Eight, 2), 2);
    }

    #[test]
    fn helper_survives_panicking_payload_destructor() {
        struct Payload;
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        impl Drop for Payload {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Relaxed);
                panic!("payload destructor");
            }
        }

        let panicked = AtomicBool::new(false);
        run_helper_task(|| std::panic::panic_any(Payload), &panicked);
        assert!(panicked.load(Relaxed));
        assert_eq!(DROPS.load(Relaxed), 1);
        panicked.store(false, Relaxed);
        let mut ran = false;
        run_helper_task(|| ran = true, &panicked);
        assert!(ran && !panicked.load(Relaxed));
    }

    #[test]
    fn retry_after_partial_startup_never_duplicates_a_helper() {
        for failed in 1..MAX_HELPERS {
            let started = [const { OnceLock::new() }; MAX_HELPERS];
            let mut ids = Vec::new();
            let result = catch_unwind(AssertUnwindSafe(|| {
                start_helpers(&started, |tid| {
                    assert_ne!(tid, failed, "simulated spawn failure");
                    ids.push(tid);
                });
            }));
            assert!(result.is_err());
            assert!(ids.iter().copied().eq(0..failed));
            start_helpers(&started, |tid| ids.push(tid));
            assert!(ids.into_iter().eq(0..MAX_HELPERS));
        }
    }

    #[test]
    fn worker_count_transitions_execute_each_helper_once_and_never_return_early() {
        run_scoped(Workers::Four.count(), &|| {});
        for iteration in 0..2_000 {
            for workers in [Workers::Eight, Workers::Four] {
                let entered = AtomicUsize::new(0);
                let completed = AtomicUsize::new(0);
                let active = AtomicUsize::new(0);
                let ids = Mutex::new(Vec::new());
                run_scoped(workers.count(), &|| {
                    active.fetch_add(1, SeqCst);
                    entered.fetch_add(1, SeqCst);
                    for _ in 0..128 {
                        spin_loop();
                    }
                    ids.lock().unwrap().push(thread::current().id());
                    completed.fetch_add(1, SeqCst);
                    active.fetch_sub(1, SeqCst);
                });

                let count = workers.count();
                assert_eq!(active.load(SeqCst), 0, "{iteration} {workers:?}");
                assert_eq!(entered.load(SeqCst), count, "{iteration} {workers:?}");
                assert_eq!(completed.load(SeqCst), count, "{iteration} {workers:?}");
                let ids = ids.into_inner().unwrap();
                for (i, id) in ids.iter().enumerate() {
                    assert!(!ids[..i].contains(id), "duplicate worker {id:?}");
                }
            }
        }
    }
}
