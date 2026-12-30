# iPhone PORS-S1 Benchmark

Standalone, zero-dependency pure Swift implementation and latency/thermal/RSS benchmark for
`PORS-S1` supporting both **Apple CryptoKit SHA-256** (hardware-accelerated ARMv8
SHA2 on Apple Silicon and iPhone) and **Pure Swift Keccak-256** (EVM profile).

> **Research benchmark only.** Unaudited, not constant-time, and not hardened against side
> channels. Never use generated keys for real funds or production authentication.

## Supported Profiles

| Profile | `N` (B) | `h` (XMSS) | `H` (PORS) | `k` | `z` | `w` | `L` | `S` | `m_max` | Max sig (B) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `S1-20-160` | `20` | `15` | `16` | `12` | `14` | `64` | `27` | `1210` | `131` | `3,723` |
| `S1-20-160-STARK` | `20` | `15` | `16` | `12` | `14` | `64` | `27` | `1243` | `131` | `3,723` |
| `S1-20-160-BALANCED` | `20` | `16` | `15` | `14` | `12` | `64` | `27` | `1250` | `134` | `3,843` |
| `S1-16-128` | `16` | `14` | `16` | `10` | `14` | `64` | `22` | `1000` | `107` | `2,471` |
| `S1-20-160-V2` | `20` | `15` | `18` | `11` | `2` | `64` | `27` | `1215` | `121` | `3,503` |

`S1-20-160-V2` (paramId 8) follows the Layout v1 WOTS+C rules. At most three digits may
equal 63. The digest sets `D_w[18] |= 0x02` and `D_w[19] |= 0x08` so chains 25 and 26
(zero-based) start at step 32 and end after step 62. The Keccak signer expands six
20-byte PORS secrets at a time with SHAKE256 under the `SkPorsBatch` address domain
(`0x14`). The SHA-256 benchmark uses the same WOTS+C rules with per-leaf SHA-256 PORS
secrets and the benchmark's existing hash input layout.

The five profiles in the table are the profiles accepted by the iPhone UI and JSON
ingester. The Rust off-chain `S1-20-160-D2` profile also uses paramId 8, but it has a
two-layer tree and a different hash and signature layout, so the two are not
interchangeable.

## Hash Engines & Concurrency

- **SHA-256 (`CryptoKit.SHA256`)**: uses Apple's built-in CryptoKit framework backed by `corecrypto`
  ARMv8 SHA2 instructions on Apple Silicon and iPhone. Per-worker 64-byte prefix states avoid
  re-compressing block 0 during PORS+FP and `N=20` WOTS+C grinding without cross-core CoW refcount
  contention. Verified against NIST FIPS 180-4 SHA-256 KATs.
- **Keccak-256 (Pure Swift)**: dependency-free Ethereum Keccak-256 (`0x01` domain padding,
  rate `136` B) with stack-allocated sponge state and register-resident Keccak-f\[1600\].
  Cross-verified against Ethereum padding boundary KATs and PORS-S1 CALL vectors for
  `S1-20-160`, `S1-16-128`, and `S1-20-160-V2`. The V2 test compares the generated
  root, counters, and complete signature against an embedded copy of the slot 0
  `call_t0` signature in `../vectors/pors_s1_v2_kats.json`.
- **Parallelism (`DispatchQueue.concurrentPerform`)**: parallelizes XMSS key generation, PORS+FP
  counter grinding, PORS Merkle tree construction, and WOTS+C counter grinding. Grinding uses a
  deterministic chunk scheduler that always selects the lowest valid counter so 1-core and
  multi-core runs emit bit-for-bit identical signatures.

## Package Layout

`Package.swift` targets **macOS 14+** and **iOS 17+** (Swift tools 6.1, zero external packages):

| Product / Target | Kind | Purpose |
|---|---|---|
| `PorsS1BenchCore` | Library | Parameters, `Keccak256`, `CryptoKit.SHA256` engine, PORS-S1 keygen/sign/verify, and `PorsS1Benchmark` runner |
| `PorsS1BenchUI` | Library (depends on Core) | Drop-in SwiftUI `PorsS1BenchView` with profile/hash/N/warmup controls, live thermal & Low Power Mode indicators, and **Copy JSON Results** button |
| `pors-s1-bench` | macOS CLI executable | Command-line benchmark runner (`--hash`, `--profile`, `--iterations`, `--warmup`, `--workers`, `--json`, `--tsv`) |
| `PorsS1BenchTests` | XCTest target | NIST SHA-256 KATs, Ethereum Keccak-256 KATs, `../vectors/pors_s1_kats.json` cross-verification, roundtrips, 1c == multi-core equivalence, and corrupted-signature rejection |

## Run on macOS

Requires a Swift 6.1 or later toolchain on macOS 14+.

```bash
swift test
swift build -c release
.build/release/pors-s1-bench bench --warmup 3 --iterations 30
```

Useful CLI flags:

```bash
# Full ePrint-ready JSON report (includes per-sample latencies, thermalState, isLowPowerModeEnabled, RSS)
.build/release/pors-s1-bench bench --warmup 3 --iterations 30 --json > mac_pors_s1.json

# Single hash engine or specific profile
.build/release/pors-s1-bench bench --hash sha256 --profile S1-20-160,S1-20-160-BALANCED --warmup 3 --iterations 30
.build/release/pors-s1-bench bench --hash keccak256 --profile S1-20-160-V2 --workers 1,4 --tsv
```

## Measured macOS Baseline (Apple M1 Pro, Release)

Measured with `.build/release/pors-s1-bench bench --warmup 3 --iterations 30` on **Apple M1 Pro**
(`MacBookPro18,3`, `arm64`, 8 logical cores / 6 P-cores, `workers=[1, 6]`, `thermal: nominal -> nominal`,
`Low Power Mode: off`, peak RSS `16.56 MiB`, `allVerified: true`):

| Hash | Profile | Cores | KeyGen (ms) | Sign med (ms) | Sign p95 (ms) | Sign min / max (ms) | Verify med (ms) | Sig med (B) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| SHA-256 (CryptoKit) | `S1-20-160` | 1c | 3,873.1 | 198.52 | 603.94 | 79.68 / 659.19 | 0.228 | 3,683 |
| SHA-256 (CryptoKit) | `S1-20-160` | 6c | 3,873.1 | **45.26** | 130.13 | 21.16 / 143.98 | 0.225 | 3,683 |
| SHA-256 (CryptoKit) | `S1-20-160-STARK` | 1c | 4,284.2 | 383.63 | 1,442.02 | 124.31 / 1,777.36 | 0.223 | 3,703 |
| SHA-256 (CryptoKit) | `S1-20-160-STARK` | 6c | 4,284.2 | **93.19** | 315.10 | 31.06 / 392.49 | 0.219 | 3,703 |
| SHA-256 (CryptoKit) | `S1-20-160-BALANCED` | 1c | 9,105.6 | 439.22 | 1,906.59 | 90.62 / 2,505.48 | 0.219 | 3,793 |
| SHA-256 (CryptoKit) | `S1-20-160-BALANCED` | 6c | 9,105.6 | **91.18** | 367.56 | 22.14 / 573.19 | 0.216 | 3,793 |
| SHA-256 (CryptoKit) | `S1-16-128` | 1c | 1,771.8 | 352.73 | 853.75 | 94.39 / 980.83 | 0.186 | 2,455 |
| SHA-256 (CryptoKit) | `S1-16-128` | 6c | 1,771.8 | **81.95** | 182.15 | 25.26 / 203.61 | 0.183 | 2,455 |
| Keccak-256 (Swift) | `S1-20-160` | 1c | 3,807.5 | 210.29 | 457.68 | 64.14 / 697.80 | 0.188 | 3,683 |
| Keccak-256 (Swift) | `S1-20-160` | 6c | 3,807.5 | **47.47** | 98.61 | 17.29 / 137.74 | 0.185 | 3,683 |
| Keccak-256 (Swift) | `S1-20-160-STARK` | 1c | 3,597.3 | 516.06 | 1,315.46 | 123.86 / 1,468.41 | 0.182 | 3,683 |
| Keccak-256 (Swift) | `S1-20-160-STARK` | 6c | 3,597.3 | **115.34** | 299.39 | 29.89 / 378.45 | 0.179 | 3,683 |
| Keccak-256 (Swift) | `S1-20-160-BALANCED` | 1c | 7,241.5 | 454.97 | 1,283.45 | 99.28 / 1,479.41 | 0.181 | 3,803 |
| Keccak-256 (Swift) | `S1-20-160-BALANCED` | 6c | 7,241.5 | **91.11** | 256.88 | 21.37 / 302.71 | 0.179 | 3,803 |
| Keccak-256 (Swift) | `S1-16-128` | 1c | 1,547.4 | 332.57 | 788.34 | 65.54 / 1,167.94 | 0.151 | 2,455 |
| Keccak-256 (Swift) | `S1-16-128` | 6c | 1,547.4 | **70.44** | 159.87 | 23.17 / 225.54 | 0.148 | 2,455 |

*Note on Swift CryptoKit vs. pure Swift Keccak-256:* For short 62–82 B tree hashes, `CryptoKit.SHA256`
allocates a stateful Swift wrapper per call while register-resident Keccak-256 runs entirely on the
stack with zero heap allocations, so both engines land in the same ~45–115 ms multi-core signing
band in pure Swift. Direct C/Rust ARMv8 `vsha256hq_u32` intrinsics remove that per-call wrapper
overhead and widen the SHA-256 advantage further.

## Run on Physical iPhone

Requires **iOS 17.0+** and Xcode with Swift 6.1+.

A Swift package is not an installable iOS app by itself; attach it to a tiny Xcode iOS host app:

1. In Xcode, create a new **iOS App** project (SwiftUI interface) saved **outside** this directory.
2. Close any Xcode window that has this package open, then choose
   `File -> Add Package Dependencies... -> Add Local...`, select `iphone-pors-s1-bench/`, and add
   the **`PorsS1BenchUI`** product to your app target.
3. In your `*App.swift`, import `PorsS1BenchUI` and render `PorsS1BenchView()`:

```swift
import PorsS1BenchUI
import SwiftUI

@main
struct PQBenchHostApp: App {
    var body: some Scene {
        WindowGroup {
            PorsS1BenchView()
        }
    }
}
```

   `PorsS1BenchView` is a plain SwiftUI `View`, so it can also be placed inside your own
   `TabView` next to other benchmark views. No SLH-DSA package ships in this repository.

4. In the app target's **General -> Minimum Deployments**, set iOS to **17.0** and select your
   signing team and physical iPhone.
5. Set `Product -> Scheme -> Edit Scheme -> Run -> Build Configuration` to **Release** (never
   benchmark in Debug).
6. For clean, reproducible measurements: disable Low Power Mode, wait until the thermal banner
   shows `Thermal: nominal`, keep `N=30` and `W=3` (so `p95 != max`), tap **Run PORS-S1 Benchmark**,
   then tap **Copy JSON Results** to export the full JSON report including `thermalStateBefore`,
   `thermalStateAfter`, `isLowPowerModeEnabled`, `peakRssBytes`, and raw `samplesMs`.

Exports from earlier revisions of this package can carry a different top-level
`suite` value. For a trusted export of that kind, keep the original and set only
`suite` to `"PORS-S1"` in a copy before passing it to `ingest_iphone_bench.py` or
`render_benchmarks_md.py`.
