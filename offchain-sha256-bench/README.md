# PORS-S1 off-chain benchmark

This standalone Rust crate benchmarks the single-layer daily PORS-S1 CALL and
REKEY signatures with SHA-256 and Ethereum Keccak-256. It has zero Cargo
dependencies and builds offline.

```sh
cargo test --offline --release
cargo run --offline --release
```

The implementation follows [the PORS-S1 specification](../SPEC.md) and
[Rust reference](../rust/README.md) for the 22-byte ADRS, Octopus multiproof,
base-64 WOTS+C, XMSS, and serialized signature layout. The selected hash
also derives the 20-byte public seed `P`. Tree nodes, chain values, and
derived per-node secrets use the first `N` digest bytes. The message
randomizer `R` uses the reference secret-seeded PRF and stays 16 bytes.
The randomized message digest `μ`, `H_msg`, and the WOTS+C digit digest
retain 32 bytes as in the reference.

The four profiles use the reference parameter sets and IDs, including the
BALANCED sum of 1250. Both hash algorithms use the same parameters here.

| Profile | ID | N (bytes) | XMSS height | PORS height | k | z | WOTS+C sum | Octopus cap |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| S1-20-160 | 1 | 20 | 15 | 16 | 12 | 14 | 1210 | 131 |
| S1-20-160-STARK | 4 | 20 | 15 | 16 | 12 | 14 | 1243 | 131 |
| S1-20-160-BALANCED | 5 | 20 | 16 | 15 | 14 | 12 | 1250 | 134 |
| S1-16-128 | 3 | 16 | 14 | 16 | 10 | 14 | 1000 | 107 |

SHA-256 uses the ARMv8 SHA2 round and schedule intrinsics on supported
AArch64 CPUs and the portable FIPS 180-4 compressor elsewhere. Tests check
both implementations against NIST known answers and compare their
compression outputs and padded digests, including 55/56-byte and
63/64-byte boundaries.

On ARMv8 SHA2, XMSS keygen steps four independent WOTS+C chains at a time
and finishes the remaining chains in pairs or singly. It compresses the
common 64-byte `seed || P || ADRS[..12]` block once per WOTS+C leaf.
`P || ADRS` itself is 42 bytes. Each chain step reuses its first eight
rounds from the shared 32-byte prefix and uses a precomputed schedule for
the second, padding-only block. Cached XMSS construction also hashes
independent parent nodes in pairs.

The `keygen` API returns a signing key with its cached XMSS tree.
`keygen_root` returns the public key for callers that only need the root.
It builds contiguous subtrees with an O(h) stack per worker and then
combines their roots using the same node addresses as cached keygen.

Run an isolated SHA-256 sample with a profile, a worker count (1, 4, or 8),
and a mode. `full` also signs and verifies CALL and REKEY messages.
`keygen` times cached keygen alone, and `root` times streaming keygen.

```sh
cargo build --offline --release
target/release/pors-s1-offchain-bench S1-20-160 4 full
/usr/bin/time -l target/release/pors-s1-offchain-bench S1-20-160 4 keygen
/usr/bin/time -l target/release/pors-s1-offchain-bench S1-20-160 4 root
```

## Apple M1 Pro before and after

Measured on 2026-12-28 on a MacBookPro18,3 with an Apple M1 Pro
(six performance cores and two efficiency cores), macOS 27.3 arm64,
and Rust 1.100.1 in release mode. Baseline figures come from the
pre-optimization benchmark (cached keygen at one and four workers). Optimized
figures were measured directly via `/usr/bin/time -l` on both `keygen`
(full cached XMSS tree) and `root` (streaming `O(h)` stack).

| Profile | Workers | Mode | Baseline (ms) | Optimized (ms) | Speedup | Peak RSS (MiB) | Peak Footprint (MiB) |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| S1-20-160 | 1 | `keygen` (cached) | 3,579.3 | **2,338.1** | `1.53×` | 3.11 | 2.47 |
| S1-20-160 | 1 | `root` (streaming) | — | **2,340.8** | — | **1.75** | **1.11** |
| S1-20-160 | 4 | `keygen` (cached) | 943.8 | **601.7** | `1.57×` | 3.23 | 2.56 |
| S1-20-160 | 4 | `root` (streaming) | — | **629.9** | — | **1.80** | **1.16** |
| S1-20-160 | 8 | `keygen` (cached) | — | **516.2** | — | 3.34 | 2.69 |
| S1-20-160 | 8 | `root` (streaming) | — | **483.1** | — | **1.86** | **1.25** |
| S1-20-160-BALANCED | 1 | `keygen` (cached) | 7,086.0 | **4,664.8** | `1.52×` | 4.31 | 3.67 |
| S1-20-160-BALANCED | 1 | `root` (streaming) | — | **4,592.2** | — | **1.75** | **1.11** |
| S1-20-160-BALANCED | 4 | `keygen` (cached) | 1,858.3 | **1,191.6** | `1.56×` | 4.52 | 3.84 |
| S1-20-160-BALANCED | 4 | `root` (streaming) | — | **1,255.7** | — | **1.80** | **1.16** |
| S1-20-160-BALANCED | 8 | `keygen` (cached) | — | **843.7** | — | 4.59 | 3.94 |
| S1-20-160-BALANCED | 8 | `root` (streaming) | — | **786.4** | — | **1.86** | **1.23** |

All 15 release unit tests (including NIST SHA-256 KATs, differential ARMv8 vs
portable checks, 4-way WOTS+C vs scalar leaf parity, and `streaming_root_matches_cached_tree`)
and `cargo clippy --offline --all-targets -- -D warnings` pass with zero warnings.

## Baseline SHA-256 and Keccak-256 comparison

### Measurement method

- Each setting is one release-mode wall-clock sample per operation, using
  the reference benchmark's public fixture seed and messages. Public-seed
  derivation happens before timing. Keygen caches the XMSS tree, and sign
  includes building the selected PORS tree, both counter searches, and
  serializing the signature. Verify consumes the serialized signature.
- The worker counts are one or four unpinned OS threads including the
  caller. Four workers share tree-node work and both counter searches
  through `std::thread::scope`. Each search chooses the lowest valid
  counter. Scheduling can change the number of speculative trials, and all
  executed trials count toward the totals. Verification is serial in both
  settings and is timed on each signature. The binary checks for identical
  roots and signatures across worker counts and aborts on verification
  failure.
- SHA-256 work is counted in 64-byte compression blocks, including
  FIPS 180-4 padding. Keccak work is counted in Keccak-f permutations.
  The binary prints both hash calls and block or permutation counts.
  Each hash function changes the counter-search inputs, so its signing
  sample reflects its own search length as well as primitive speed.

### Apple M1 Pro results

Measured on 2026-12-28 on a 14-inch 2021 MacBook Pro (Apple M1 Pro),
macOS 27.3 arm64, and Rust 1.100.1 in release mode. The binary selected
the ARMv8 SHA2 backend. Every signature verified.

Paired cells show the one-worker and four-worker runs, in that order.
Each verification was serial. A single work count indicates that the
two runs had the same count.

#### SHA-256

| Profile | Keygen (ms) | Sign CALL (ms) | Sign REKEY (ms) | Verify CALL (µs) | Verify REKEY (µs) |
| --- | ---: | ---: | ---: | ---: | ---: |
| S1-20-160 | 3,579.282542 / 943.770917 | 98.054625 / 28.052875 | 18.368541 / 6.342791 | 46.875 / 46.208 | 41.417 / 42.875 |
| S1-20-160-STARK | 3,563.541625 / 929.817875 | 232.263084 / 62.600792 | 52.425458 / 15.301875 | 43.208 / 41.875 | 39.792 / 41.625 |
| S1-20-160-BALANCED | 7,086.011583 / 1,858.256667 | 19.114959 / 6.196125 | 102.966500 / 28.324042 | 40.834 / 42.584 | 54.667 / 41.416 |
| S1-16-128 | 1,431.126875 / 372.920708 | 108.421167 / 29.495375 | 277.904958 / 76.069542 | 36.625 / 36.042 | 37.792 / 41.042 |

Exact compression blocks per operation.

| Profile | Keygen | Sign CALL | Sign REKEY | Verify CALL | Verify REKEY | CALL / REKEY bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| S1-20-160 | 113,639,422 | 3,003,914 / 3,004,044 | 628,554 | 1,323 | 1,334 | 3,583 / 3,683 |
| S1-20-160-STARK | 113,639,422 | 7,007,278 / 7,007,366 | 1,657,674 / 1,657,952 | 1,269 | 1,272 | 3,703 / 3,723 |
| S1-20-160-BALANCED | 227,278,846 | 678,712 / 679,178 | 2,995,386 / 2,995,582 | 1,271 | 1,274 | 3,823 / 3,843 |
| S1-16-128 | 46,284,798 | 4,222,058 / 4,222,096 | 11,157,422 / 11,157,500 | 1,064 | 1,055 | 2,455 / 2,375 |

#### Keccak-256

| Profile | Keygen (ms) | Sign CALL (ms) | Sign REKEY (ms) | Verify CALL (µs) | Verify REKEY (µs) |
| --- | ---: | ---: | ---: | ---: | ---: |
| S1-20-160 | 12,780.360208 / 3,339.467125 | 184.849750 / 48.846917 | 89.321000 / 24.967000 | 160.417 / 155.542 | 167.500 / 162.292 |
| S1-20-160-STARK | 12,774.167333 / 3,366.916667 | 388.494166 / 104.127750 | 202.148917 / 55.228042 | 147.875 / 145.875 | 146.167 / 149.834 |
| S1-20-160-BALANCED | 26,994.413000 / 6,670.173167 | 1,143.883209 / 285.339917 | 163.474917 / 43.109708 | 149.041 / 148.209 | 153.125 / 146.500 |
| S1-16-128 | 5,202.036459 / 1,349.891292 | 57.032833 / 16.056583 | 204.430083 / 52.724500 | 124.292 / 124.000 | 134.500 / 123.500 |

Exact Keccak-f permutations per operation.

| Profile | Keygen | Sign CALL | Sign REKEY | Verify CALL | Verify REKEY | CALL / REKEY bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| S1-20-160 | 56,819,711 | 788,899 / 788,964 | 383,485 / 383,714 | 669 | 668 | 3,723 / 3,703 |
| S1-20-160-STARK | 56,819,711 | 1,671,379 / 1,671,518 | 919,270 / 919,630 | 628 | 634 | 3,563 / 3,683 |
| S1-20-160-BALANCED | 113,639,423 | 4,481,545 / 4,481,588 | 659,415 / 659,551 | 634 | 634 | 3,783 / 3,783 |
| S1-16-128 | 23,134,207 | 245,218 / 245,250 | 878,190 / 878,317 | 532 | 531 | 2,455 / 2,439 |

#### Comparison

On these fixtures, ARMv8 SHA-256 was about 3.5–3.8× faster for
keygen than the matched Keccak-256 implementation. SHA-256 verified
CALL in 36.042–46.875 µs, versus 124.000–160.417 µs for Keccak-256.
SHA-256 signed CALL and REKEY faster on the three 20-byte profiles.
For S1-16-128, Keccak-256 signed both messages faster. Its serial CALL
needed 245,216 hash calls, compared with 2,111,028 for SHA-256.

Against the supplied SLH-DSA-SHA2-128s baseline of approximately
451 ms signing and 689 µs verification, the four-worker SHA-256 CALL
samples were about 7.2–72.8× faster to sign, and the serial SHA-256 CALL
samples about 14.7–19.1× faster to verify.
