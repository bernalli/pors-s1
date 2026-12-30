# PORS-S1 Benchmarks

PORS-S1 is an unaudited research implementation. This report covers packed 2-of-4 EVM
transactions and individual off-chain signatures. The macOS measurements use
Apple Silicon (arm64). A dash indicates missing or inapplicable data.

## Executive Comparison Table

| Scheme / profile | PORS hash | Signature bytes | Prague gas, two signatures | Keygen, 4 workers (ms) | Sign CALL, 4 workers (ms) | Verify CALL, serial (µs) |
| --- | --- | --- | --- | --- | --- | --- |
| PORS-S1 EVM · S1-20-160-V2 | Keccak-256 / SHAKE256 | 3,503 | 302,720 (uncached CALL), 289,920 (CALL at t = 8) | 895.6 | 29.57 | 46.54 |
| PORS-S1 off-chain · S1-20-160-V2-SHA2 | SHA-256 | 3,503 | — | 259.6 | 12.98 | 14.38 |
| PORS-S1 off-chain · S1-20-160-V2-D2 | SHA-256 | 4,406 | — | 130.0 | 1.497 | 36.71 |
| PORS-S1 off-chain · S1-20-160-V2-D2C | SHA-256 | 4,346 | — | 65.4 | 2.713 | 36.67 |
| PORS-S1 EVM · S1-20-160 | Keccak-256 | 3,723 | 319,527 (modeled); 319,130 (measured CALL) | 3,369.646042 | 49.256375 | 160.166 |
| PORS-S1 EVM · S1-20-134 | Keccak-256 | 3,183 | 276,453.9048 (modeled) | 1,703.541500 | 128.154459 | 145.458 |
| PORS-S1 EVM · S1-16-128 | Keccak-256 | 2,471 | 219,660.7976 (modeled) | 1,465.621417 | 16.340291 | 121.042 |
| PORS-S1 off-chain · S1-20-160-BALANCED | ARMv8 SHA-256 | 3,843 | — | 1,191.6 | 6.196125 | 42.584 |
| PORS-S1 off-chain · S1-20-160 | BLAKE3 NEON 4× | 3,723 | — | 980.00 | 18.8 | 82.6 |
| SLH-DSA-SHA2-128s | — | 7,856 | 1,987,058 (modeled direct approvals) | — | — | — |
| leanSPHINCS-160 | — | 6,772 | 565,960 (modeled direct approvals) | — | — | — |
| Falcon-512 | — | 666 | 1,734,636 (modeled direct approvals) | — | — | — |
| ML-DSA-65 | — | 3,309 | 12,308,082 (modeled direct approvals) | — | — | — |
| Ed25519 | — | — | — | — | — | — |

## Historical baselines

PORS-S1 byte counts are uncached profile maxima, and modeled gas assumes them. Measured gas
is for the published CALL vector. Falcon-512 uses the Round-3 KAT 0 signature.
The four direct-approval baselines use published verifier execution inputs and two
all-nonzero packed public-key/signature payloads. PORS-S1 uses packed transfers,
so the transaction layouts differ. The source set gives no verified timings
for those baselines and no Ed25519 measurement.
[Baseline inputs](PARETO_VERIFIED.md#baselines) ·
[Profile sizes](README.md#parameter-sets-and-security)

Historical PORS-S1 keygen and signing cells are single samples. Signing time depends on
the counter search length, so one fixture can be unusually fast or slow. EVM rows
use the Rust reference. The ARMv8 SHA-256 row combines optimized cached keygen with
signing and verification from the pre-optimization baseline. Its verify cell is a
single sample. The other verify cells are medians of 101 samples.

## On-Chain EVM Gas Breakdown

The account requires two signatures for CALL, REKEY, CALLREKEY and CARRY.
The receipt harness checks Prague and Osaka gas parity. The runtime check requires
Prague == Osaka bytecode and zero CLZ opcodes. The proposed single-signature
fast lane is a separate design. [Account rules](SPEC.md#123-calldata-envelopes-and-state-transitions) ·
[Runtime check](contracts/check_runtime.py) ·
[Fast-lane design](analysis/09-auto-rekey-and-device-bound-fastlane.md)

For a concrete transaction, let `N` be nonzero calldata bytes and `Z` zero bytes.
Then `T = 4N + Z` and EIP-7623 charges `21,000 + max(4T + E, 10T)`, where
`E` is execution gas from the trace. The calldata floor binds at `E ≤ 6T`.
[Receipt and trace accounting](contracts/bench_anvil.py)

### Historical packed transfer model

| Profile | Signatures | Modeled T | Standard calldata 4T | Execution E | Floor calldata 10T | Headroom 6T − E | Prague modeled total gas |
| --- | --- | --- | --- | --- | --- | --- | --- |
| S1-20-160 | 2-of-4 | — | — | — | — | — | 319,527 |
| S1-20-134 | 2-of-4 | 25,545.39048 | 102,181.56192 | 136,728 | 255,453.90480 | 16,544.34288 | 276,453.9048 |
| S1-16-128 | 2-of-4 | 19,866.07976 | 79,464.31904 | 116,568 | 198,660.79760 | 2,628.47856 | 219,660.7976 |

Fractional tokens and gas reflect the committed packed-size model. The two rows
with a full breakdown are floor-bound. The S1-20-160 total is published separately.
[Prague model](PARETO_VERIFIED.md#prague-and-calldata-pricing) ·
[S1-20-160 modeled total](analysis/06-t3-montecarlo-and-q-degradation.md)

### Transaction receipts

| Workload | Fork | Calldata bytes | Nonzero N | Zero Z | T | Standard calldata 4T | Trace E | Floor total 21,000 + 10T | Headroom 6T − E | Receipt gas |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1-signature account spend | Prague / Osaka | Unsupported | — | — | — | — | — | — | — | — |
| 2-of-4 CALL · S1-20-160 | Prague / Osaka | 7,484 | 7,443 | 41 | 29,813 | 119,252 | 150,393 | 319,130 | 28,485 | 319,130 |
| 2-of-4 REKEY · S1-20-160 | Prague / Osaka | — | — | — | — | — | — | — | — | Pending committed receipts |
| 2-of-4 CALL · S1-20-134 | Prague / Osaka | — | — | — | — | — | — | — | — | Pending committed receipts |
| 2-of-4 REKEY · S1-20-134 | Prague / Osaka | — | — | — | — | — | — | — | — | Pending committed receipts |
| 2-of-4 CALL · S1-16-128 | Prague / Osaka | — | — | — | — | — | — | — | — | Pending committed receipts |
| 2-of-4 REKEY · S1-16-128 | Prague / Osaka | — | — | — | — | — | — | — | — | Pending committed receipts |

Without an imported receipt, the S1-20-160 CALL row uses the published
measurement. `N`, `Z` and `E` follow from its calldata size, token count and
headroom. The raw receipt JSON is not committed.
[Published measurement](analysis/07-eip7623-calldata-compression-brief.md) ·
[Fork parity](SECURITY.md#build-and-conformance)

### Keccak V2 transaction receipts

Prague and Osaka runtimes are byte-identical with zero executable CLZ opcodes. [Runtime check](contracts/check_runtime.py)

| Contract | Runtime | Bytes below 24,576 B |
| --- | --- | --- |
| `PorsS1Account` | 9,808 B | 14,768 |
| `PorsS1Factory` | 10,340 B | 14,236 |
| `PorsS1XmssCache` | 229 B | 24,347 |

Each signed operation uses two signatures. Cached CALL receipts exclude one-time deployment and activation. Activation gas includes storing the cache code hash. Cached CALL trace gas includes checking it. [Receipt harness](contracts/bench_v2_anvil.py)

| Operation | Calldata | Zero bytes | Trace execution gas | Floor headroom | Receipt gas, Prague = Osaka |
| --- | --- | --- | --- | --- | --- |
| `CALL`, `t = 0` | 7,064 B | 28 | 148,213 | +20,819 | **302,720** |
| `CALL`, `t = 4` | 6,904 B | 28 | 152,390 | +12,802 | **296,320** |
| `CALL`, `t = 6` | 6,824 B | 28 | 151,834 | +11,438 | **293,120** |
| `CALL`, `t = 8` | 6,744 B | 28 | 151,278 | +10,074 | **289,920** |
| `REKEY`, `t = 0` | 7,068 B | 43 | 155,924 | +12,934 | **302,430** |
| `CALLREKEY`, `t = 0` | 7,164 B | 62 | 165,191 | +5,629 | **305,700** |
| `CARRY`, `t = 0` | 7,172 B | 69 | 155,704 | +15,182 | **305,810** |
| `ACTIVATE`, `t = 4` | 21 B | 0 | 45,714 | -45,210 | **67,050** |
| `ACTIVATE`, `t = 6` | 21 B | 0 | 63,653 | -63,149 | **84,989** |
| `ACTIVATE`, `t = 8` | 21 B | 0 | 136,417 | -135,913 | **157,753** |

| Deployment | Gas, Prague = Osaka |
| --- | --- |
| PorsS1Account (v2) | 2,268,497 |
| PorsS1XmssCache deployer | 102,961 |
| XmssCache t=4 | 334,545 |
| XmssCache t=6 | 1,166,925 |
| XmssCache t=8 | 4,497,979 |

## Apple Silicon / Off-Chain Benchmarks

### Apple M1 Pro three-run release series

The [published series](README.md#off-chain-cpu-benchmarks) summarizes three independent release-build runs on macOS arm64. Peak RSS is reported to 0.01 MiB. [Benchmark engine](offchain-v2-bench/)

| Profile | Keygen 1 / 4 / 8 workers (ms) | Four-worker CALL sign p50 / p95 (ms) | Serial CALL / REKEY verify (µs) | Peak RSS |
| --- | --- | --- | --- | --- |
| `S1-20-160-V2` | 3,425.2 / 895.6 / 587.5 | 29.57 / 75.99 | 46.54 / 46.42 | 5.98 MiB |
| `S1-20-160-V2-SHA2` | 991.5 / 259.6 / 168.1 | 12.98 / 38.31 | 14.38 / 14.58 | 7.89 MiB |
| `S1-20-160-V2-D2` | 493.4 / 130.0 / 84.1 | 1.497 / 2.931 | 36.71 / 37.13 | 5.55 MiB |
| `S1-20-160-V2-D2C` | 247.3 / 65.4 / 41.1 | 2.713 / 4.688 | 36.67 / 36.75 | 4.69 MiB |

### Rust reference Keccak-256

Keygen and signing cells are single release samples. Verification is serial and
reports the median of 101 samples. Paired values show the 1 / 4 worker settings.
[Reference benchmark](rust/README.md)

| Profile | Keygen (ms) | Sign CALL (ms) | Sign REKEY (ms) | Verify CALL (µs) | Verify REKEY (µs) |
| --- | --- | --- | --- | --- | --- |
| S1-20-160 | 13073.350541 / 3369.646042 | 183.986209 / 49.256375 | 88.494958 / 25.088083 | 150.375 / 160.166 | 154.667 / 159.333 |
| S1-20-134 | 6602.577875 / 1703.541500 | 476.365125 / 128.154459 | 514.657083 / 134.481208 | 147.166 / 145.458 | 147.292 / 147.084 |
| S1-16-128 | 5332.840458 / 1465.621417 | 57.746708 / 16.340291 | 207.377500 / 54.764000 | 121.167 / 121.042 | 120.875 / 120.958 |
| S1-20-160-STARK | 13619.386375 / 3351.292750 | 400.131750 / 106.133334 | 207.172709 / 57.941125 | 150.416 / 141.250 | 142.500 / 142.541 |
| S1-20-160-BALANCED | 28411.469500 / 9077.054000 | 1526.492000 / 442.008417 | 165.998583 / 87.931334 | 147.000 / 149.083 | 151.667 / 147.291 |
| S1-20-160L-FAST | 34402.146750 / 11331.439125 | 2377.333708 / 1084.534833 | 977.961625 / 368.221708 | 143.250 / 143.458 | 143.167 / 143.084 |
| S1-20-160L-TIGHT | 34164.159583 / 13024.405083 | 511.437958 / 147.076417 | 306.402875 / 119.087291 | 143.084 / 143.084 | 142.958 / 143.042 |

### Rust standalone SHA-256 and Keccak-256

Each value, including verification, is a single wall-clock sample from a
pre-optimization release build. Paired values show 1 / 4 workers.
Verification is serial in each run. Optimized keygen is in the next table.
[Standalone benchmark and methodology](offchain-sha256-bench/README.md#measurement-method)

| Backend | Profile | Keygen (ms) | Sign CALL (ms) | Sign REKEY (ms) | Verify CALL (µs) | Verify REKEY (µs) |
| --- | --- | --- | --- | --- | --- | --- |
| ARMv8 SHA-256 | S1-20-160 | 3,579.282542 / 943.770917 | 98.054625 / 28.052875 | 18.368541 / 6.342791 | 46.875 / 46.208 | 41.417 / 42.875 |
| ARMv8 SHA-256 | S1-20-160-STARK | 3,563.541625 / 929.817875 | 232.263084 / 62.600792 | 52.425458 / 15.301875 | 43.208 / 41.875 | 39.792 / 41.625 |
| ARMv8 SHA-256 | S1-20-160-BALANCED | 7,086.011583 / 1,858.256667 | 19.114959 / 6.196125 | 102.966500 / 28.324042 | 40.834 / 42.584 | 54.667 / 41.416 |
| ARMv8 SHA-256 | S1-16-128 | 1,431.126875 / 372.920708 | 108.421167 / 29.495375 | 277.904958 / 76.069542 | 36.625 / 36.042 | 37.792 / 41.042 |
| Keccak-256 | S1-20-160 | 12,780.360208 / 3,339.467125 | 184.849750 / 48.846917 | 89.321000 / 24.967000 | 160.417 / 155.542 | 167.500 / 162.292 |
| Keccak-256 | S1-20-160-STARK | 12,774.167333 / 3,366.916667 | 388.494166 / 104.127750 | 202.148917 / 55.228042 | 147.875 / 145.875 | 146.167 / 149.834 |
| Keccak-256 | S1-20-160-BALANCED | 26,994.413000 / 6,670.173167 | 1,143.883209 / 285.339917 | 163.474917 / 43.109708 | 149.041 / 148.209 | 153.125 / 146.500 |
| Keccak-256 | S1-16-128 | 5,202.036459 / 1,349.891292 | 57.032833 / 16.056583 | 204.430083 / 52.724500 | 124.292 / 124.000 | 134.500 / 123.500 |

### Optimized ARMv8 SHA-256 keygen

Cached keygen builds and retains the XMSS tree. Streaming keygen returns the root.
The binary times one sample per run. Peak memory comes from `/usr/bin/time -l`.
[Cached and streaming measurements](offchain-sha256-bench/README.md)

| Profile | Workers | Mode | Optimized (ms) | Peak RSS (MiB) | Peak Footprint (MiB) |
| --- | --- | --- | --- | --- | --- |
| S1-20-160 | 1 | keygen (cached) | 2,338.1 | 3.11 | 2.47 |
| S1-20-160 | 1 | root (streaming) | 2,340.8 | 1.75 | 1.11 |
| S1-20-160 | 4 | keygen (cached) | 601.7 | 3.23 | 2.56 |
| S1-20-160 | 4 | root (streaming) | 629.9 | 1.80 | 1.16 |
| S1-20-160 | 8 | keygen (cached) | 516.2 | 3.34 | 2.69 |
| S1-20-160 | 8 | root (streaming) | 483.1 | 1.86 | 1.25 |
| S1-20-160-BALANCED | 1 | keygen (cached) | 4,664.8 | 4.31 | 3.67 |
| S1-20-160-BALANCED | 1 | root (streaming) | 4,592.2 | 1.75 | 1.11 |
| S1-20-160-BALANCED | 4 | keygen (cached) | 1,191.6 | 4.52 | 3.84 |
| S1-20-160-BALANCED | 4 | root (streaming) | 1,255.7 | 1.80 | 1.16 |
| S1-20-160-BALANCED | 8 | keygen (cached) | 843.7 | 4.59 | 3.94 |
| S1-20-160-BALANCED | 8 | root (streaming) | 786.4 | 1.86 | 1.23 |

### Rust matched hash implementations

Keygen and signing use one release wall-clock sample per worker count. Verification
is serial and reports the median of 101 samples. NEON batches four independent
compressions per worker. Hash choice and worker scheduling change the search
work observed in each sample. [Matched benchmark](offchain-blake3-bench/README.md)

| Backend | Profile | Keygen 1 / 4 (s) | Sign CALL 1 / 4 (ms) | Sign REKEY 1 / 4 (ms) | Verify CALL / REKEY (µs) |
| --- | --- | --- | --- | --- | --- |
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

### Swift macOS

Release measurements use 3 warmups and 30 signing and verification samples per
configuration. Worker counts describe signing. Keygen is a single sample with six
workers, shared by both signing rows of each profile. The source run records
nominal thermal state, Low Power Mode off, and successful verification.
[Swift macOS baseline](iphone-pors-s1-bench/README.md)

| Hash | Profile | Signing workers | Keygen, 6 workers (ms) | Sign median (ms) | Sign p95 (ms) | Sign min / max (ms) | Verify median (ms) | Signature median (B) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SHA-256 (CryptoKit) | S1-20-160 | 1c | 3,873.1 | 198.52 | 603.94 | 79.68 / 659.19 | 0.228 | 3,683 |
| SHA-256 (CryptoKit) | S1-20-160 | 6c | 3,873.1 | 45.26 | 130.13 | 21.16 / 143.98 | 0.225 | 3,683 |
| SHA-256 (CryptoKit) | S1-20-160-STARK | 1c | 4,284.2 | 383.63 | 1,442.02 | 124.31 / 1,777.36 | 0.223 | 3,703 |
| SHA-256 (CryptoKit) | S1-20-160-STARK | 6c | 4,284.2 | 93.19 | 315.10 | 31.06 / 392.49 | 0.219 | 3,703 |
| SHA-256 (CryptoKit) | S1-20-160-BALANCED | 1c | 9,105.6 | 439.22 | 1,906.59 | 90.62 / 2,505.48 | 0.219 | 3,793 |
| SHA-256 (CryptoKit) | S1-20-160-BALANCED | 6c | 9,105.6 | 91.18 | 367.56 | 22.14 / 573.19 | 0.216 | 3,793 |
| SHA-256 (CryptoKit) | S1-16-128 | 1c | 1,771.8 | 352.73 | 853.75 | 94.39 / 980.83 | 0.186 | 2,455 |
| SHA-256 (CryptoKit) | S1-16-128 | 6c | 1,771.8 | 81.95 | 182.15 | 25.26 / 203.61 | 0.183 | 2,455 |
| Keccak-256 (Swift) | S1-20-160 | 1c | 3,807.5 | 210.29 | 457.68 | 64.14 / 697.80 | 0.188 | 3,683 |
| Keccak-256 (Swift) | S1-20-160 | 6c | 3,807.5 | 47.47 | 98.61 | 17.29 / 137.74 | 0.185 | 3,683 |
| Keccak-256 (Swift) | S1-20-160-STARK | 1c | 3,597.3 | 516.06 | 1,315.46 | 123.86 / 1,468.41 | 0.182 | 3,683 |
| Keccak-256 (Swift) | S1-20-160-STARK | 6c | 3,597.3 | 115.34 | 299.39 | 29.89 / 378.45 | 0.179 | 3,683 |
| Keccak-256 (Swift) | S1-20-160-BALANCED | 1c | 7,241.5 | 454.97 | 1,283.45 | 99.28 / 1,479.41 | 0.181 | 3,803 |
| Keccak-256 (Swift) | S1-20-160-BALANCED | 6c | 7,241.5 | 91.11 | 256.88 | 21.37 / 302.71 | 0.179 | 3,803 |
| Keccak-256 (Swift) | S1-16-128 | 1c | 1,547.4 | 332.57 | 788.34 | 65.54 / 1,167.94 | 0.151 | 2,455 |
| Keccak-256 (Swift) | S1-16-128 | 6c | 1,547.4 | 70.44 | 159.87 | 23.17 / 225.54 | 0.148 | 2,455 |

### Physical iPhone

| Algorithm | Profile | Workers | Median sign (ms) | Median verify (µs) | Keygen (ms) | Peak RSS (MiB) | Sign speedup | Verify speedup |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SLH-DSA-SHA2-128s | — | 1 | 329.1 | 336 | 78.8 | 45.47 | 1.00× | 1.00× |
| PORS-S1 Keccak-256 | S1-20-160-V2 | 1 | 658.7 | 203 | 3,724.3 | 77.23 | 0.50× | 1.66× |
| PORS-S1 Keccak-256 | S1-20-160-V2 | 6 | 169.5 | 218 | 3,724.3 | 77.23 | 1.94× | 1.54× |
| PORS-S1 SHA-256 | S1-20-160-V2 | 1 | 864.1 | 193 | 4,455.7 | 70.17 | 0.38× | 1.74× |
| PORS-S1 SHA-256 | S1-20-160-V2 | 6 | 309.3 | 310 | 4,455.7 | 70.25 | 1.06× | 1.08× |
| PORS-S1 Keccak-256 | S1-20-160 | 1 | 175.4 | 150 | 4,141.3 | 70.25 | 1.88× | 2.24× |
| PORS-S1 Keccak-256 | S1-20-160 | 6 | 57.9 | 200 | 4,141.3 | 70.25 | 5.68× | 1.68× |
| PORS-S1 SHA-256 | S1-20-160 | 1 | 155.4 | 176 | 4,009.9 | 57.81 | 2.12× | 1.91× |
| PORS-S1 SHA-256 | S1-20-160 | 6 | 46.9 | 181 | 4,009.9 | 57.81 | 7.01× | 1.85× |
| PORS-S1 Keccak-256 | S1-20-160-STARK | 1 | 427.0 | 148 | 4,293.8 | 70.25 | 0.77× | 2.27× |
| PORS-S1 Keccak-256 | S1-20-160-STARK | 6 | 156.0 | 324 | 4,293.8 | 70.25 | 2.11× | 1.04× |
| PORS-S1 SHA-256 | S1-20-160-STARK | 1 | 298.1 | 165 | 4,102.6 | 57.81 | 1.10× | 2.04× |
| PORS-S1 SHA-256 | S1-20-160-STARK | 6 | 92.4 | 186 | 4,102.6 | 57.81 | 3.56× | 1.81× |
| PORS-S1 Keccak-256 | S1-20-160-BALANCED | 1 | 372.6 | 151 | 8,763.6 | 70.25 | 0.88× | 2.22× |
| PORS-S1 Keccak-256 | S1-20-160-BALANCED | 6 | 110.6 | 178 | 8,763.6 | 70.25 | 2.98× | 1.89× |
| PORS-S1 SHA-256 | S1-20-160-BALANCED | 1 | 342.0 | 168 | 9,016.8 | 57.81 | 0.96× | 2.00× |
| PORS-S1 SHA-256 | S1-20-160-BALANCED | 6 | 106.8 | 192 | 9,016.8 | 57.81 | 3.08× | 1.75× |
| PORS-S1 Keccak-256 | S1-16-128 | 1 | 338.4 | 147 | 1,727.7 | 70.25 | 0.97× | 2.29× |
| PORS-S1 Keccak-256 | S1-16-128 | 6 | 82.1 | 147 | 1,727.7 | 70.25 | 4.01× | 2.28× |
| PORS-S1 SHA-256 | S1-16-128 | 1 | 270.8 | 140 | 1,951.9 | 57.81 | 1.22× | 2.40× |
| PORS-S1 SHA-256 | S1-16-128 | 6 | 87.9 | 163 | 1,951.9 | 57.81 | 3.74× | 2.06× |

## Historical modeled widths

The pre-release parameter model uses S = 1,231 at w = 64. The current V2 implementation uses S = 1,215.

| Width | Chains | Signature change (B) | Keygen work | Minimum sum |
| --- | --- | --- | --- | --- |
| 16 | 40 | 260 | 0.37× | 300 |
| 32 | 32 | 100 | 0.59× | 520 |
| 48 | 29 | 40 | 0.81× | 892 |
| 64 | 27 | 0 | 1.00× | 1,231 |
| 80 | 26 | -20 | 1.20× | 1,585 |
| 96 | 25 | -40 | 1.39× | 1,905 |
| 128 | 23 | -80 | 1.70× | 2,450 |
| 256 | 20 | -140 | 2.96× | 4,628 |

## Portable ISO C99 Reference

Mean CPU time for 10,000 single-signature CALL verifications per profile with Clang and `-O2`. [C99 harness](reference_c/)

| Profile | Mean verification (µs) |
| --- | --- |
| S1-20-160 | 186.66 |
| S1-20-160-V2 | 180.84 |

## Exact Security Margin & Graceful Degradation

`Q_max` is the normative per-key limit on signing attempts. The legacy v1 and
V2 rows show classical occupancy-model bits and Grover-heuristic bits,
rounded as published. Parentheses give the uncapped classical estimate
where the hash cap applies. The last column compares the classical
occupancy estimate with 128 bits at four times the budget. The `16 B`
randomizer is 128 bits: the accompanying paper reports a 128-bit limit
for the individual message-query term and a 129.00-bit ceiling for the
single-user interleaved coefficient under the combined public-query
budget.
[Legacy estimates](analysis/06-t3-montecarlo-and-q-degradation.md) ·
[V2 estimates](README.md#occupancy-model-estimates) ·
[Proof scope](SPEC.md#131-scope-of-the-model)

| Profile | Q_max | 1× Q_max | 2× Q_max | 4× Q_max | 8× Q_max | 128-bit margin at 4× |
| --- | --- | --- | --- | --- | --- | --- |
| S1-20-160 | 2,048 | 160.00 / 80.00 (160.47) | 156.75 / 78.37 | 152.55 / 76.28 | 147.77 / 73.89 | PASS (+24.55b) |
| S1-20-134 | 4,096 | 134.21 / 67.10 | 130.00 / 65.00 | 125.18 / 62.59 | 119.63 / 59.81 | FAIL (-2.82b) |
| S1-16-128 | 4,096 | 128.00 / 64.00 (134.21) | 128.00 / 64.00 (130.00) | 125.18 / 62.59 | 119.63 / 59.81 | FAIL (-2.82b) |
| S1-20-160-STARK | 2,048 | 160.00 / 80.00 (160.47) | 156.75 / 78.37 | 152.55 / 76.28 | 147.77 / 73.89 | PASS (+24.55b) |
| S1-20-160-BALANCED | 4,096 | 160.00 / 80.00 (162.86) | 158.71 / 79.36 | 154.03 / 77.02 | 148.70 / 74.35 | PASS (+26.03b) |
| S1-20-160L-FAST | 4,096 | 160.00 / 80.00 (162.49) | 157.93 / 78.96 | 152.78 / 76.39 | 146.91 / 73.45 | PASS (+24.78b) |
| S1-20-160L-TIGHT | 4,096 | 160.00 / 80.00 (160.47) | 156.75 / 78.37 | 152.55 / 76.28 | 147.77 / 73.89 | PASS (+24.55b) |
| S1-20-160-V2 | 2,048 | 160.00 / 80.00 (160.95) | 157.45 / 78.72 | 153.50 / 76.75 | 149.00 / 74.50 | PASS (+25.50b) |
| S1-20-160-V2-SHA2 | 2,048 | 160.00 / 80.00 (160.95) | 157.45 / 78.72 | 153.50 / 76.75 | 149.00 / 74.50 | PASS (+25.50b) |
| S1-20-160-V2-D2 | 65,536 | 160.00 / 80.00 (162.76) | 158.41 / 79.20 | 153.49 / 76.75 | 147.89 / 73.95 | PASS (+25.49b) |
| S1-20-160-V2-D2C | 65,536 | 160.00 / 80.00 (161.77) | 157.83 / 78.92 | 153.39 / 76.70 | 148.34 / 74.17 | PASS (+25.39b) |

## Exact Reproduction Commands & Methodology

Run from the repository root. Rendering uses Python 3 and the checked-in
source tables. The default `benchmarks/v2-release.json` contains V2 receipts,
runtime checks, desktop measurements, historical width estimates and scalar C99
means, plus the paired physical iPhone measurements.
Rendering performs no benchmark runs. The
[`python-dp` CI job](.github/workflows/pors-s1-ci.yml) runs `--check` to verify
the checked-in report byte for byte.

```sh
python3 scripts/render_benchmarks_md.py
python3 scripts/render_benchmarks_md.py --check
python3 -m pytest scripts/test_render_benchmarks_md.py -q
ruff check --no-cache scripts/render_benchmarks_md.py scripts/test_render_benchmarks_md.py
```

With Foundry and the Solidity compiler pinned in the contract configs, build
both targets and compare runtime bytecode before collecting receipts. Anvil must
support both hardforks. The harness uses committed CALL and REKEY test vectors,
resets state per test and checks both receipt accounting and parity.

```sh
(
  cd contracts
  forge build
  forge test -vv
  FOUNDRY_CONFIG=foundry.osaka.toml forge build
  FOUNDRY_CONFIG=foundry.osaka.toml forge test -vv
  python3 -B check_runtime.py
  python3 -B bench_anvil.py --no-build --json-out ../anvil-bench.json
)
python3 scripts/render_benchmarks_md.py --evm-json anvil-bench.json --output benchmarks-preview.md
(cd contracts && python3 -B bench_v2_anvil.py --json-out ../anvil-v2-bench.json)
python3 scripts/render_benchmarks_md.py --evm-v2-json anvil-v2-bench.json --output benchmarks-preview.md
```

Run the desktop V2 commands three times on the same host. The scalar C99
benchmark reports mean CPU time for a single signature.

```sh
(cd offchain-v2-bench && cargo run --offline --release -- --keccak S1-20-160-V2)
(cd offchain-v2-bench && cargo run --offline --release -- S1-20-160-V2-SHA2)
(cd offchain-v2-bench && cargo run --offline --release -- S1-20-160-V2-D2)
(cd offchain-v2-bench && cargo run --offline --release -- S1-20-160-V2-D2C)
make -C reference_c CC=clang test sanitize bench
```

For timing comparisons, use release builds on the same machine with the same
worker counts. The commands below measure the current implementations.
The standalone Rust baseline and the matched crate's scalar BLAKE3 rows
come from the archived pre-promotion series. In the single-commit export,
the renderer reads these historical measurements from the two crates' README
tables and V2 results from the committed [JSON](benchmarks/v2-release.json).
Regenerating the report requires no earlier commits.

```sh
(cd rust && cargo test --offline --release && cargo run --offline --release -- --bench)
(cd offchain-sha256-bench && cargo test --offline --release && cargo run --offline --release)
(cd offchain-blake3-bench && cargo test --offline --release && cargo run --offline --release)
(
  cd iphone-pors-s1-bench
  swift test
  swift build -c release
  .build/release/pors-s1-bench bench --warmup 3 --iterations 30 --workers 1,6 --json > mac-pors-s1.json
)
```

For the optimized keygen table, build the standalone SHA-256 crate and run
one sample per profile, worker count and mode.

```sh
(
  cd offchain-sha256-bench
  cargo build --offline --release
  for profile in S1-20-160 S1-20-160-BALANCED; do
    for workers in 1 4 8; do
      /usr/bin/time -l target/release/pors-s1-offchain-bench "$profile" "$workers" keygen
      /usr/bin/time -l target/release/pors-s1-offchain-bench "$profile" "$workers" root
    done
  done
)
```

The paired iPhone table reports median signing and verification speedups as the
single-worker SLH-DSA-SHA2-128s latency divided by the PORS-S1 latency. PORS-S1
key generation uses six workers for both signing configurations.

Peak RSS is the app process high-water mark at the end of each run. It never
resets between runs, so each value is an upper bound that can include memory
from earlier configurations. The committed export runs SHA-256 before
Keccak-256, so the Keccak-256 rows include the SHA-256 peak.

Run the ingester against the two raw exports. Place the resulting JSON object
in the `iphone` field of `benchmarks/v2-release.json` and rerun the renderer.

```sh
python3 scripts/ingest_iphone_bench.py benchmarks/iphone_pors_s1.json benchmarks/iphone_slh_dsa_128s.json --format json
```

Use a physical device and a Release build of the SwiftUI host. Disable Low
Power Mode, start at nominal thermal state, use 3 warmups and 30 samples, then
save **Copy JSON Results** as `iphone-pors-s1.json`. Passing `--iphone-json`
identifies the export as a physical run. The report includes verification-gated
timing summaries rounded to three decimal places, thermal state, Low Power
Mode and peak RSS. The original JSON retains the raw samples.
[Physical device setup](iphone-pors-s1-bench/README.md#run-on-physical-iphone)

```sh
python3 scripts/render_benchmarks_md.py --iphone-json iphone-pors-s1.json --output benchmarks-preview.md
```

Use `--data` to select a release JSON file. The default uses schema version 2.
Legacy inputs contain `schema_version` set to `1` and an `offchain` array. Each row has a lowercase Git `revision`,
`profile`, `backend` (`Keccak-256`, `ARMv8 SHA-256`, `BLAKE3 NEON 4×`,
`SHA-256 (CryptoKit)` or `Keccak-256 (Swift)`),
`workers`, `iterations`, `warmup_iterations`, `keygen_ms`,
`sign_call_median_ms`, `sign_call_p95_ms` and `verify_call_median_ms`.
Use measured values in milliseconds. Imports can be combined in any order.
Pass the same inputs and output to `--check` to validate an imported report.

```sh
python3 scripts/render_benchmarks_md.py --data release-benchmarks.json --output benchmarks-preview.md
python3 scripts/render_benchmarks_md.py --data release-benchmarks.json --output benchmarks-preview.md --check
```

The legacy budget estimates come from the occupancy and degradation analysis.
The V2 rows use the published release estimates. [Legacy analysis reproduction](analysis/06-t3-montecarlo-and-q-degradation.md) ·
[V2 estimates](README.md#occupancy-model-estimates)

```sh
python3 -B scripts/pors_s1_t3_degradation.py
```

