// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use pors_s1_offchain_bench::adrs::{derive_p, key_tag};
use pors_s1_offchain_bench::{
    Call, Error, HashAlgorithm, HashCounter, Params, Rekey, S1_16_128, S1_20_160,
    S1_20_160_BALANCED, S1_20_160_STARK, Slot, Workers, keygen, keygen_root, sign_call, sign_rekey,
    verify_call, verify_rekey,
};

// The same public fixtures used by the local Keccak reference benchmark.
const CALL: Call<'_> = Call {
    chain_id: 1,
    account: [0x22; 20],
    nonce: 0x0102_0304,
    valid_until: 1_800_003_600,
    to: [0x33; 20],
    value: 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00,
    data: &[0xde, 0xad, 0, 0xbe, 0xef, 0x01],
};

struct Measurement {
    elapsed: Duration,
    hashes: HashCounter,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Full,
    Keygen,
    Root,
}

fn measure<T>(
    algorithm: HashAlgorithm,
    run: impl FnOnce(&mut HashCounter) -> T,
) -> (T, Measurement) {
    let mut hashes = HashCounter::new(algorithm);
    let start = Instant::now();
    let result = run(&mut hashes);
    let elapsed = start.elapsed();
    (result, Measurement { elapsed, hashes })
}

fn report(
    algorithm: HashAlgorithm,
    profile: &str,
    workers: Workers,
    operation: &str,
    measurement: &Measurement,
    bytes: Option<usize>,
) {
    let bytes = bytes.map_or_else(|| "-".into(), |len| len.to_string());
    println!(
        "{}\t{}\t{}\t{}\t{:.3}\t{}\t{}\t{bytes}",
        algorithm.name(),
        profile,
        workers.count(),
        operation,
        measurement.elapsed.as_secs_f64() * 1_000_000.0,
        measurement.hashes.calls(),
        measurement.hashes.units(),
    );
}

fn bench_profile<const N: usize>(
    algorithm: HashAlgorithm,
    params: Params<N>,
    worker_counts: &[Workers],
    mode: Mode,
) -> Result<(), Error> {
    let public_seed = derive_p(algorithm, &[0x11; 20], &[0x42; 32]);
    let signing_seed = std::array::from_fn(|i| 0x51 + 3 * i as u8);
    let rekey = Rekey {
        account: CALL.account,
        new_epoch: 3,
        config: std::array::from_fn(|i| {
            let mut root = [0; 20];
            root[..N].fill(0xa0 + i as u8);
            Slot {
                root,
                key_tag: key_tag(3, i as u8).unwrap(),
            }
        }),
    };
    let mut serial = None;
    for &workers in worker_counts {
        if mode == Mode::Root {
            let (public, stats) = measure(algorithm, |hashes| {
                keygen_root(params, signing_seed, public_seed, 4, workers, hashes)
            });
            std::hint::black_box(public);
            report(
                algorithm,
                params.name(),
                workers,
                "keygen_root",
                &stats,
                None,
            );
            continue;
        }
        let (key, keygen_stats) = measure(algorithm, |hashes| {
            keygen(params, signing_seed, public_seed, 4, workers, hashes)
        });
        report(
            algorithm,
            params.name(),
            workers,
            "keygen",
            &keygen_stats,
            None,
        );
        if mode == Mode::Keygen {
            std::hint::black_box(key);
            continue;
        }

        let public = key.public_key();
        let (call, sign_call_stats) =
            measure(algorithm, |hashes| sign_call(&key, &CALL, workers, hashes));
        let call = call?;
        let (verified, verify_call_stats) = measure(algorithm, |hashes| {
            verify_call(&public, &CALL, &call, hashes)
        });
        verified?;
        report(
            algorithm,
            params.name(),
            workers,
            "sign_call",
            &sign_call_stats,
            Some(call.len()),
        );
        report(
            algorithm,
            params.name(),
            workers,
            "verify_call",
            &verify_call_stats,
            Some(call.len()),
        );

        let (rotation, sign_rekey_stats) = measure(algorithm, |hashes| {
            sign_rekey(&key, &rekey, workers, hashes)
        });
        let rotation = rotation?;
        let (verified, verify_rekey_stats) = measure(algorithm, |hashes| {
            verify_rekey(&public, &rekey, &rotation, hashes)
        });
        verified?;
        report(
            algorithm,
            params.name(),
            workers,
            "sign_rekey",
            &sign_rekey_stats,
            Some(rotation.len()),
        );
        report(
            algorithm,
            params.name(),
            workers,
            "verify_rekey",
            &verify_rekey_stats,
            Some(rotation.len()),
        );

        let round = (
            public,
            call,
            rotation,
            keygen_stats.hashes,
            verify_call_stats.hashes,
            verify_rekey_stats.hashes,
        );
        if let Some(expected) = &serial {
            assert_eq!(
                &round,
                expected,
                "parallel output differs for {}",
                params.name()
            );
        } else {
            serial = Some(round);
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if cfg!(debug_assertions) {
        return Err("run this benchmark with cargo run --offline --release".into());
    }
    let sha = HashAlgorithm::Sha256;
    println!(
        "# {} / {} / SHA-256 backend: {}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        sha.backend(),
    );
    println!(
        "hash\tprofile\tworkers\toperation\ttime_us\thash_calls\tblocks_or_permutations\tsig_bytes"
    );
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [profile, count, mode] = args.as_slice() {
        let workers = [match count.as_str() {
            "1" => Workers::One,
            "4" => Workers::Four,
            "8" => Workers::Eight,
            _ => return Err("worker count must be 1, 4, or 8".into()),
        }];
        let mode = match mode.as_str() {
            "full" => Mode::Full,
            "keygen" => Mode::Keygen,
            "root" => Mode::Root,
            _ => return Err("mode must be full, keygen, or root".into()),
        };
        match profile.as_str() {
            "S1-20-160" => bench_profile(sha, S1_20_160, &workers, mode)?,
            "S1-20-160-STARK" => bench_profile(sha, S1_20_160_STARK, &workers, mode)?,
            "S1-20-160-BALANCED" => bench_profile(sha, S1_20_160_BALANCED, &workers, mode)?,
            "S1-16-128" => bench_profile(sha, S1_16_128, &workers, mode)?,
            _ => return Err("unknown profile".into()),
        }
        return Ok(());
    }
    if !args.is_empty() {
        return Err("usage: pors-s1-offchain-bench [PROFILE {1|4|8} {full|keygen|root}]".into());
    }
    let workers = [Workers::One, Workers::Four];
    for algorithm in [sha, HashAlgorithm::Keccak256] {
        bench_profile(algorithm, S1_20_160, &workers, Mode::Full)?;
        bench_profile(algorithm, S1_20_160_STARK, &workers, Mode::Full)?;
        bench_profile(algorithm, S1_20_160_BALANCED, &workers, Mode::Full)?;
        bench_profile(algorithm, S1_16_128, &workers, Mode::Full)?;
    }
    Ok(())
}
