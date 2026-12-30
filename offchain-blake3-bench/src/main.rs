// SPDX-License-Identifier: MIT

use std::hint::black_box;
use std::time::{Duration, Instant};

use offchain_blake3_bench::adrs::{derive_p, key_tag};
use offchain_blake3_bench::hash::{Blake3, Keccak256};
use offchain_blake3_bench::{
    Backend, Call, Error, HashCounter, Params, PublicKey, Rekey, S1_16_128, S1_20_160,
    S1_20_160_BALANCED, S1_20_160_STARK, Slot, Workers, keygen, sign_call, sign_rekey, verify_call,
    verify_rekey,
};

const VERIFY_SAMPLES: usize = 101;
const CALL: Call<'static> = Call {
    chain_id: 1,
    account: [0x22; 20],
    nonce: 0x0102_0304,
    valid_until: 1_800_003_600,
    to: [0x33; 20],
    value: 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00,
    data: &[0xde, 0xad, 0, 0xbe, 0xef, 0x01],
};

fn rekey<const N: usize>() -> Rekey {
    Rekey {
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
    }
}

struct Sample<H> {
    time: Duration,
    hashes: HashCounter<H>,
}

fn measure<H, T>(op: impl FnOnce(&mut HashCounter<H>) -> T) -> (T, Sample<H>) {
    let mut hashes = HashCounter::default();
    let start = Instant::now();
    let value = op(&mut hashes);
    (
        value,
        Sample {
            time: start.elapsed(),
            hashes,
        },
    )
}

fn verify_median<H: Backend>(
    mut op: impl FnMut(&mut HashCounter<H>) -> Result<(), Error>,
) -> Result<Sample<H>, Error> {
    let mut samples = Vec::with_capacity(VERIFY_SAMPLES);
    for _ in 0..VERIFY_SAMPLES {
        let (result, sample) = measure(&mut op);
        result?;
        samples.push(sample);
    }
    samples.sort_unstable_by_key(|sample| sample.time);
    Ok(samples.swap_remove(VERIFY_SAMPLES / 2))
}

fn report<const N: usize, H: Backend>(
    params: Params<N>,
    workers: Workers,
    operation: &str,
    sample: Sample<H>,
    signature: Option<&[u8]>,
) {
    let (bytes, ctr_f, ctr_w) = signature.map_or((0, 0, 0), |sig| {
        (
            sig.len(),
            u32::from_be_bytes(sig[16..20].try_into().unwrap()),
            u32::from_be_bytes([0, sig[20], sig[21], sig[22]]),
        )
    });
    println!(
        "{}\t{}\t{}\t{}\t{}\t{:.3}\t{}\t{}\t{}\t{}\t{}",
        H::NAME,
        params.name(),
        params.s(),
        workers.count(),
        operation,
        sample.time.as_secs_f64() * 1_000_000.0,
        sample.hashes.calls(),
        sample.hashes.compressions(),
        bytes,
        ctr_f,
        ctr_w,
    );
}

fn bench_profile<const N: usize, H: Backend>(params: Params<N>) -> Result<(), Error> {
    let p = derive_p::<H>(&[0x11; 20], &[0x42; 32]);
    let seed = std::array::from_fn(|i| 0x51 + 3 * i as u8);
    let tag = key_tag(1, 0).unwrap();
    let rekey = rekey::<N>();

    let run = |workers| -> Result<(PublicKey<N>, Vec<u8>, Vec<u8>), Error> {
        let (key, sample) = measure(|hashes| keygen(params, seed, p, tag, workers, hashes));
        report::<N, H>(params, workers, "keygen", sample, None);

        let (call, sample) = measure(|hashes| sign_call(&key, &CALL, workers, hashes));
        let call = call?;
        report::<N, H>(params, workers, "sign_call", sample, Some(&call));

        let (sig, sample) = measure(|hashes| sign_rekey(&key, &rekey, workers, hashes));
        let sig = sig?;
        report::<N, H>(params, workers, "sign_rekey", sample, Some(&sig));
        Ok((key.public_key(), call, sig))
    };

    let (public, call, sig) = run(Workers::One)?;
    assert_eq!(
        run(Workers::Four)?,
        (public, call.clone(), sig.clone()),
        "{} {} one- and four-worker outputs",
        H::NAME,
        params.name(),
    );

    let sample = verify_median(|hashes| verify_call(&public, &CALL, black_box(&call), hashes))?;
    report::<N, H>(params, Workers::One, "verify_call", sample, Some(&call));

    let sample = verify_median(|hashes| verify_rekey(&public, &rekey, black_box(&sig), hashes))?;
    report::<N, H>(params, Workers::One, "verify_rekey", sample, Some(&sig));
    Ok(())
}

fn bench<H: Backend>() -> Result<(), Error> {
    bench_profile::<20, H>(S1_20_160)?;
    bench_profile::<20, H>(S1_20_160_STARK)?;
    bench_profile::<20, H>(S1_20_160_BALANCED)?;
    bench_profile::<16, H>(S1_16_128)
}

fn main() -> Result<(), Error> {
    println!(
        "backend\tprofile\tS\tworkers\toperation\tus\thash_calls\tcompressions\tsig_bytes\tctrF\tctrW"
    );
    bench::<Blake3>()?;
    bench::<Keccak256>()?;
    #[cfg(target_arch = "aarch64")]
    {
        use offchain_blake3_bench::hash::Sha256Arm;
        if Sha256Arm::available() {
            return bench::<Sha256Arm>();
        }
    }
    eprintln!("ARMv8 SHA-256 requires the AArch64 SHA2 extension. Skipping those rows.");
    Ok(())
}
