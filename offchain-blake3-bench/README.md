# Off-chain PORS-S1 hash benchmark

This standalone Rust crate compares standard unkeyed BLAKE3, Ethereum
Keccak-256, and hardware SHA-256 using the same PORS-S1 signature code and
fixtures. It has zero external Rust dependencies. On AArch64 with NEON,
BLAKE3 uses `std::arch::aarch64` to compress one block from each of four
independent messages in parallel. Other targets use the portable scalar
implementation, which also handles single digests. The SHA-256 backend uses
the ARMv8 SHA2 round and message-schedule instructions when available.

```sh
cargo test --offline --release
cargo clippy --offline --all-targets -- -D warnings
cargo run --offline --release
```

The tests cover seven official BLAKE3 unkeyed vectors from
[BLAKE3's test vector suite](https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json),
including a 131-byte XOF and inputs at block and chunk boundaries. On NEON
targets, they also compare all compression words against scalar BLAKE3 for
randomized lane inputs and check that one- and four-worker keygen and signing
produce the same public keys and full signatures as scalar BLAKE3. The tests
verify all 12 published Keccak CALL and REKEY signatures and check that all
four signed malformed REKEY fixtures are rejected.
[PORS-S1 KATs](../vectors/pors_s1_kats.json) · [Malformed REKEY KATs](../vectors/pors_s1_bad_rekey_kats.json)

The signature core follows the [Rust reference](../rust) and [PORS-S1 spec](../SPEC.md).
Each backend derives `P` from the same factory and birth salt, keeps the
22-byte ADRS and existing domain tags, truncates tree nodes to the first
`n` bytes, and keeps the full 32-byte digests for `μ`, `H_msg`, and the WOTS+C
digit input. It preserves the reference's seed-derived `R`, raw CALL and REKEY
message fields, Octopus proof ordering, base-64 WOTS+C chains, and XMSS paths.
The timings cover individual daily signatures.

| Profile | n (bytes) | XMSS h | PORS H | k | z | WOTS+C L | WOTS+C S | Octopus cap |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| S1-20-160 | 20 | 15 | 16 | 12 | 14 | 27 | 1210 | 131 |
| S1-20-160-STARK | 20 | 15 | 16 | 12 | 14 | 27 | 1243 | 131 |
| S1-20-160-BALANCED | 20 | 16 | 15 | 14 | 12 | 27 | 1250 | 134 |
| S1-16-128 | 16 | 14 | 16 | 10 | 14 | 22 | 1000 | 107 |

The BALANCED row uses `S=1250` for all three backends, matching the updated
reference crate.

## Apple M1 Pro results

Measured on a MacBookPro18,3 with Apple M1 Pro (6 performance cores and
2 efficiency cores), Rust 1.100.1, and `cargo run --offline --release`.
The scalar BLAKE3 rows come from the baseline benchmark. The other rows
come from the optimized implementation. Keygen and signing columns show one
worker followed by four workers.

| Backend | Profile | Keygen 1 / 4 (s) | Sign CALL 1 / 4 (ms) | Sign REKEY 1 / 4 (ms) | Verify CALL / REKEY (µs) |
| --- | --- | ---: | ---: | ---: | ---: |
| ARMv8 SHA-256 | S1-20-160 | 5.68 / 1.47 | 141.8 / 38.4 | 28.6 / 8.5 | 64.3 / 65.0 |
| ARMv8 SHA-256 | S1-20-160-STARK | 5.68 / 1.47 | 337.6 / 88.4 | 77.5 / 20.9 | 61.0 / 61.3 |
| ARMv8 SHA-256 | S1-20-160-BALANCED | 11.31 / 3.00 | 30.0 / 9.3 | 145.2 / 38.2 | 61.8 / 62.0 |
| ARMv8 SHA-256 | S1-16-128 | 2.26 / 0.59 | 179.1 / 50.9 | 477.2 / 125.3 | 53.5 / 52.4 |
| BLAKE3 scalar (before) | S1-20-160 | 6.04 / 1.81 | 101.5 / 44.3 | 41.3 / 15.8 | 85.1 / 84.8 |
| BLAKE3 scalar (before) | S1-20-160-STARK | 6.01 / 1.62 | 175.5 / 54.3 | 152.7 / 44.7 | 81.7 / 81.6 |
| BLAKE3 scalar (before) | S1-20-160-BALANCED | 12.78 / 5.64 | 886.7 / 305.2 | 389.8 / 134.3 | 79.2 / 77.5 |
| BLAKE3 scalar (before) | S1-16-128 | 2.36 / 0.61 | 104.3 / 28.1 | 320.0 / 82.8 | 65.7 / 67.0 |
| BLAKE3 NEON 4× | S1-20-160 | 3.55 / 0.98 | 68.3 / 18.8 | 28.3 / 8.3 | 82.6 / 85.1 |
| BLAKE3 NEON 4× | S1-20-160-STARK | 3.55 / 1.02 | 117.5 / 47.6 | 104.2 / 43.8 | 81.9 / 82.0 |
| BLAKE3 NEON 4× | S1-20-160-BALANCED | 7.76 / 2.05 | 612.4 / 150.9 | 276.5 / 67.4 | 79.2 / 81.0 |
| BLAKE3 NEON 4× | S1-16-128 | 1.42 / 0.52 | 74.5 / 37.2 | 237.6 / 94.5 | 67.9 / 69.2 |
| Keccak-256 | S1-20-160 | 13.70 / 3.50 | 192.7 / 56.8 | 93.0 / 24.6 | 160.3 / 160.0 |
| Keccak-256 | S1-20-160-STARK | 13.13 / 3.43 | 405.5 / 108.4 | 221.1 / 60.4 | 151.0 / 147.9 |
| Keccak-256 | S1-20-160-BALANCED | 26.26 / 6.85 | 1089.6 / 280.7 | 157.9 / 44.8 | 147.5 / 152.2 |
| Keccak-256 | S1-16-128 | 5.32 / 1.36 | 57.4 / 16.0 | 207.9 / 55.0 | 125.3 / 125.0 |

Compared with scalar BLAKE3, NEON keygen was 1.65–1.70× as fast with
one worker and 1.17–2.75× as fast with four. One-worker signing was
1.35–1.49× as fast across the CALL and REKEY fixtures. In this run,
four-worker S1-16-128 signing took longer for both fixtures. Signing
times depend on the counter search length and, with multiple workers,
the scheduling of speculative work.

## Measurement method

The binary prints one tab-separated row per backend, profile, worker count, and
operation. Times are wall-clock microseconds. Keygen and each sign operation
use one sample per worker count, including scoped thread creation and joins.
Verify is serial and reports the median of 101 samples per signature. The
operating system schedules the workers. Keygen caches the XMSS tree, signing
builds the selected PORS tree, and verification consumes the serialized
signature. Public seed derivation and fixture setup occur outside the timed
operations.

The four-worker configuration uses the calling thread plus three scoped
workers for tree work and both counter searches. Each BLAKE3 worker can batch
four XMSS leaves in keygen, four WOTS+C chains when signing, four Merkle leaves
or parents, and four `ctrF` or `ctrW` candidates. Uneven WOTS+C chains use
scalar steps after the shared steps finish. Verification uses single digests.

The binary compares public keys and full signatures across worker counts.
Each search returns the lowest valid counter. Signature lengths and counter
values can differ by backend because the hash changes which candidates pass.
Hash counts include every SIMD lane computed, including candidates after the
winner in its batch. Across workers, the counts also include work done before
the winning bound propagates and can vary between runs.
