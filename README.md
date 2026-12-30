# PORS-S1

Stateful hash-based signatures such as XMSS and LMS rely on a strict one-time leaf counter: restoring a backup, rolling back a snapshot, or signing from a replicated HSM can reuse a leaf and break security catastrophically. Stateless SLH-DSA-SHA2-128s removes the counter at `7,856 B` per signature.

PORS-S1 is a universal, stateless, post-quantum hash-based digital signature scheme (`KeyGen`, `Sign`, `Verify`) for keys with bounded lifetimes (`2,048` to `65,536` signing attempts per key). Built on standard hash functions (`SHA-256`, `Keccak-256`, and `SHAKE256` for V2 secret batching in profile ID `8`) with no lattices, no floating-point arithmetic, and no synchronized leaf counter, PORS-S1 produces **40 B public keys** and compact signatures across two layouts:

- **Single-layer (`d = 1`, `2,048` signing attempts per key):** at most **3,503 B** (`55%` smaller than SLH-DSA-SHA2-128s), available in both `SHA-256` (`S1-20-160-V2-SHA2`) and `Keccak-256` (`S1-20-160-V2`).
- **Two-layer (`d = 2`, `65,536` signing attempts per key, `SHA-256`):** at most **4,346 B** (`S1-20-160-V2-D2C`) and **4,406 B** (`S1-20-160-V2-D2`). On Apple M1 Pro, `S1-20-160-V2-D2` measures **1.497 ms** median four-worker signing and **36.71 µs** median serial verification. [Benchmarks](BENCHMARKS.md)

## Where PORS-S1 fits

- **Firmware signing, Secure Boot, and software update roots (TUF):** long-lived root and release keys typically issue hundreds to a few thousand signatures over their lifetime while fitting inside constrained bootloaders and update manifests.
- **Replicated HSMs and multi-site signing:** active-active signing clusters and disaster-recovery replicas can sign from a shared key without leaf-index synchronization; replicas must still share the durable `Q_max` signing-budget accounting.
- **Air-gapped hardware custody over QR or NFC:** `40 B` public keys and `3.5–4.4 kB` (`3,503–4,406 B`) stateless signatures keep offline payloads compact while eliminating the backup-restore failure mode of stateful hash trees.
- **Rare high-impact approvals and recovery paths:** key rotations, governance approvals, and emergency recovery authorities whose lifetime volume stays comfortably within the profile’s limit of `2,048–65,536` signing attempts.
- **Constrained verifiers:** pure hash-based verification maps directly onto embedded runtimes and constrained verification environments without lattice arithmetic or floating-point instructions.

## How it works

PORS-S1 combines three hash-based components into a single stateless signature:

1. **PORS+FP with a canonical Octopus multiproof.** A message digest selects an XMSS leaf and `k` strictly distinct leaves inside a height-`H` PORS Merkle tree. The signer grinds a 32-bit counter `ctrF` until the digest satisfies distinctness, a `z`-bit zero tail, and the authentication-node cap `m_auth ≤ m_max`. The Octopus multiproof transmits each shared authentication node once in canonical order.
2. **Fixed-sum WOTS+C (`w = 64`).** A 24-bit counter `ctrW` selects a base-64 digit vector matching the registered sum `S` (and, where configured, a cap on digits equal to `63`), replacing explicit checksum chains. WOTS+C certifies the PORS root and, in two-layer profiles, the bottom XMSS root.
3. **Single- or two-layer XMSS (`d = 1` or `d = 2`).** Authentication paths link the reconstructed WOTS+C public key to the public root: one path of height `h` for `d = 1`, or bottom and top paths of height `h_top + h_bot` for `d = 2`.

Deterministic signing derives a `16 B` randomizer `R` from the secret seed and signed message fields (`PRF_R`, `0x10`) and picks the lowest valid counters. When two distinct transcripts select the same XMSS leaf, that leaf's WOTS+C key certifies the exact same PORS root. Additional secret disclosures come only from the few-time PORS tree, and the occupancy model tracks security smoothly as signing volume grows. [Specification](SPEC.md)

The specification defines two wire layouts:

- **Layout v2 (`SHA-256`, 12-byte `ADRS`).** Uses a per-key 64-byte context block `B0` whose cached SHA-256 midstate fits every core tree hash, chain step, secret derivation, and grind trial into a single post-`B0` compression. Supports `d = 1` and `d = 2` profiles and includes `CACHE_KEY` (`0x13`) for off-chain outer-tree caches authenticated against the public root.
- **Layout v1 (`Keccak-256`, 22-byte `ADRS`, `d = 1`).** Uses `Keccak-256` for its core hashes. Profile ID `8` (`S1-20-160-V2`) uses `SK_PORS_BATCH` (`0x14`) to derive six `20 B` PORS secrets per `120 B` `SHAKE256` call.

The current shipped Layout v1 reference signers and verifiers implement four account-action envelopes (`CALL`, `REKEY`, `CALLREKEY`, and `CARRY`) across domains `0x0C`–`0x0E`. The standalone draft reserves direct arbitrary-message signing (`MU_MESSAGE`, `0x0F`) and optional hedged randomization (`HEDGE_R`, `0x15`). Both are outside current [SPEC.md](SPEC.md) conformance and absent from the Rust and C99 domain enums.

## Parameter sets and security

Profile identifiers are scoped by `(layout_id, hash_function, paramId)`. Public keys for all `n = 20` profiles consist of **40 B** of raw key material (`20 B` root plus `20 B` public seed; `36 B` for `n = 16`). Contexts that share a public seed require `20 B` per additional root. The **49 B** framed standalone public key is defined in the standalone draft (not yet implemented in the reference crates). It adds a `5 B` profile tuple and a `4 B` key tag to the raw `40 B` key.

### Layout v2 · SHA-256, `n = 20`, `w = 64`, `L = 27`

| ID | Profile | XMSS height | `H` | `k` | `z` | Packed `S` | `m_max` | `Q_max` | Max signature |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **9** | **`S1-20-160-V2-D2`** | `14 + 6` | 15 | 15 | 4 | **882** | 130 | **65,536** | **4,406 B** |
| **10** | **`S1-20-160-V2-D2C`** | `13 + 7` | 16 | 13 | 6 | **882** | 129 | **65,536** | **4,346 B** |
| 11 | `S1-20-160-V2-SHA2` | `15` | 18 | 11 | 2 | **1,215** | 121 | **2,048** | **3,503 B** |

`S1-20-160-V2-D2` and `S1-20-160-V2-D2C` use `short_chains = 2` and packed `S = 882` at each layer (`818` after subtracting the short-chain offsets) with no top-digit cap. `S1-20-160-V2-SHA2` uses `short_chains = 2` and `top_digit_cap = 3`.

### Layout v1 · Keccak-256, `d = 1`, `w = 64`

In `S1-20-160-V2`, `V2` denotes the profile revision within Layout v1. The specification also defines research profiles `4–7`. [Specification](SPEC.md)

| ID | Profile | `n` | `h` | `H` | `k` | `z` | `L` | `S` | `m_max` | `Q_max` | Max signature | Cached max `t = 8` | Keccak-f slots |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **8** | **`S1-20-160-V2`** | 20 | 15 | 18 | 11 | 2 | 27 | **1,215** | 121 | **2,048** | **3,503 B** | **3,343 B** | **655** |
| 1 | `S1-20-160` | 20 | 15 | 16 | 12 | 14 | 27 | 1,210 | 131 | 2,048 | 3,723 B | 3,563 B | 688 |
| 2 | `S1-20-134` | 20 | 14 | 16 | 10 | 14 | 27 | 1,210 | 107 | 4,096 | 3,183 B | 3,023 B | 659 |
| 3 | `S1-16-128` | 16 | 14 | 16 | 10 | 14 | 22 | 1,000 | 107 | 4,096 | 2,471 B | 2,343 B | 548 |

Profile ID `8` uses `short_chains = 2` and `top_digit_cap = 3`. Cached max `t = 8` omits the top eight XMSS path siblings when verified against a root-authenticated subtree cache.

### Occupancy-model estimates

The accompanying paper (not included in this repository) presents author-checked single-user and multi-user classical ROM reductions; independent peer review remains pending, and full QROM EUF-CMA security remains open. The 16 B randomizer is 128 bits: the paper reports a 128-bit limit for the individual message-query term and a 129.00-bit ceiling for the single-user interleaved coefficient under the combined public-query budget.

Each entry reports the classical occupancy-model estimate in bits followed by the generic Grover-halving heuristic. Parentheses at `1× Q_max` show the uncapped classical estimate before the `160`-bit hash cap. The `2×`, `4×`, and `8×` columns only estimate security degradation beyond the normative limit `Q_max`. They do not extend the budget. Exhaustion values are independent-trial heuristics for the deterministic `ctrW` search. [Occupancy model](SPEC.md#13-occupancy-model-and-signature-budget)

| Profile | `Q_max` | `1× Q_max` | `2× Q_max` | `4× Q_max` | `8× Q_max` | `ctrW` exhaustion heuristic |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `S1-20-160-V2` | 2,048 | 160.00 / 80.00 (160.95) | 157.45 / 78.72 | 153.50 / 76.75 | 149.00 / 74.50 | `≈ 1.6056e-44` per instance |
| `S1-20-160-V2-SHA2` | 2,048 | 160.00 / 80.00 (160.95) | 157.45 / 78.72 | 153.50 / 76.75 | 149.00 / 74.50 | `≈ 1.6056e-44` per instance |
| `S1-20-160-V2-D2` | 65,536 | 160.00 / 80.00 (162.76) | 158.41 / 79.20 | 153.49 / 76.75 | 147.89 / 73.95 | `< 1e-30800` per layer |
| `S1-20-160-V2-D2C` | 65,536 | 160.00 / 80.00 (161.77) | 157.83 / 78.92 | 153.39 / 76.70 | 148.34 / 74.17 | `< 1e-30800` per layer |

At `1× Q_max`, `S1-20-134` models `134.21 / 67.10` bits and `S1-16-128` models `128.00 / 64.00` bits; both model `125.18 / 62.59` bits at `4× Q_max`.

## Implementations and benchmarks

### Portable ISO C99 reference

The ISO C99 implementation uses only standard C99 headers and covers Layout v1 IDs `1`, `2`, `3`, and `8`. It provides deterministic key generation, signing, single-signature verification across all four signed envelopes, and authenticated XMSS cache import, export, and shortened-path verification at depths `4` through `8`.

**1,105/1,105 known-answer and negative checks passed** in both the `-O2` build and the AddressSanitizer / UndefinedBehaviorSanitizer (ASan/UBSan) build, covering roots, signature bytes, cache payloads, malformed inputs, and the V2 short-chain and SHAKE256 batch boundaries. Over 10,000 single-signature verifications compiled with Clang `-O2`, mean CPU time is **180.84 µs** for `S1-20-160-V2` and **186.66 µs** for `S1-20-160`. [C99 reference](reference_c/) · [Test vectors](vectors/)

### Off-chain CPU benchmarks

The repository includes a dependency-free Rust reference (`rust/`, `#![forbid(unsafe_code)]`) and a native Rust benchmark engine (`offchain-v2-bench/`) with portable paths, ARM NEON Keccak-256, and ARMv8 SHA-2 acceleration. The table summarizes three independent release-build runs on Apple M1 Pro (macOS arm64); verification pairs report serial medians across the two benchmark action workloads. [Benchmark engine](offchain-v2-bench/) · [Benchmarks](BENCHMARKS.md)

| Profile | Keygen 1 / 4 / 8 workers (ms) | 4-worker sign p50 / p95 (ms) | Serial verify (µs) | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `S1-20-160-V2-D2` | 493.4 / 130.0 / 84.1 | **1.497 / 2.931** | **36.71 / 37.13** | 5.55 MiB |
| `S1-20-160-V2-D2C` | 247.3 / 65.4 / 41.1 | **2.713 / 4.688** | **36.67 / 36.75** | 4.69 MiB |
| `S1-20-160-V2-SHA2` | 991.5 / 259.6 / 168.1 | 12.98 / 38.31 | **14.38 / 14.58** | 7.89 MiB |
| `S1-20-160-V2` | 3,425.2 / 895.6 / 587.5 | 29.57 / 75.99 | 46.54 / 46.42 | 5.98 MiB |

Two sequential four-worker Keccak V2 key rebuilds on a smartphone are extrapolated at **about 2.0–2.4 s** from M1 Pro native Rust throughput (assuming 75–90% scaling); measured pure-Swift key generation on iPhone 15 Pro takes about 7.4 s for two Keccak V2 keys (`3.72 s` per key). [Cache rebuild model](THREAT_MODEL.md#49-adv8-cache-griefing)

### Swift implementation and mobile benchmarks

The Swift package targets macOS 14+ and iOS 17+ using CryptoKit SHA-256 and pure-Swift Keccak-256, providing key generation, signing, verification, a CLI, and a SwiftUI benchmark view recording latency, thermal state, and peak RSS. **23/23 `swift test` tests passed** (including Keccak V2 reference parity), **29/29 `pytest` tests passed** for benchmark ingestion and validation, and the SwiftUI target built for arm64 iOS 17. [Swift package](iphone-pors-s1-bench/) · [Benchmark ingestion tests](scripts/test_ingest_iphone_bench.py)

The physical mobile measurements ran on an **iPhone 15 Pro (iOS 27.3)** with 30 measured messages and 3 warmups per configuration, nominal thermal state at start and end, and 6-worker PORS-S1 key generation. Speedups compare median latencies against single-threaded Swift/CryptoKit `SLH-DSA-SHA2-128s`. The comparison is **not like-for-like**. PORS-S1 signing used one or six workers. The SLH-DSA run did not reuse a `PK.seed` midstate. The PORS-S1 SHA-256 suites have no `B0` block and reuse a CryptoKit prefix state only during counter grinding. Peak RSS is the monotonic app-process high-water mark at the end of each run and never resets between runs. Because SHA-256 ran before Keccak-256, Keccak-256 rows include the SHA-256 peak.

| Scheme / profile | Hash | Signing workers | Median sign (ms) | Median verify (µs) | Keygen (ms) | Peak RSS (MiB) | Sign speedup | Verify speedup |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SLH-DSA-SHA2-128s | SHA-256 | 1 | 329.1 | 336 | 78.8 | 45.47 | 1.00× | 1.00× |
| PORS-S1 `S1-20-160-V2` | Keccak-256 | 1 | 658.7 | 203 | 3,724.3 | 77.23 | 0.50× | 1.66× |
| PORS-S1 `S1-20-160-V2` | Keccak-256 | 6 | 169.5 | 218 | 3,724.3 | 77.23 | 1.94× | 1.54× |
| PORS-S1 `S1-20-160-V2` | SHA-256 | 1 | 864.1 | 193 | 4,455.7 | 70.17 | 0.38× | 1.74× |
| PORS-S1 `S1-20-160-V2` | SHA-256 | 6 | 309.3 | 310 | 4,455.7 | 70.25 | 1.06× | 1.08× |
| PORS-S1 `S1-20-160` | Keccak-256 | 1 | 175.4 | 150 | 4,141.3 | 70.25 | 1.88× | 2.24× |
| PORS-S1 `S1-20-160` | Keccak-256 | 6 | 57.9 | 200 | 4,141.3 | 70.25 | 5.68× | 1.68× |
| PORS-S1 `S1-20-160` | SHA-256 | 1 | 155.4 | 176 | 4,009.9 | 57.81 | 2.12× | 1.91× |
| PORS-S1 `S1-20-160` | SHA-256 | 6 | 46.9 | 181 | 4,009.9 | 57.81 | 7.01× | 1.85× |

Both six-worker V2 suites are slower at p95 than single-threaded SLH-DSA-SHA2-128s (`652.7 ms` for SHA-256 and `531.3 ms` for Keccak-256, versus `343.0 ms` for SLH-DSA). The PORS-S1 SHA-256 rows, including V2, use benchmark-only Swift suite variants outside Layout v2. In the Swift V2 runs, each SHA-256 grinding input spans two blocks. The code reuses a CryptoKit prefix state for the first block, while the exported hash-unit counts charge both. Across 30 messages, median total signing hash calls (dominated by grinding) were `2.46M` for CryptoKit SHA-256 and `1.71M` for pure-Swift Keccak-256.

### Post-quantum signature comparison

**[A]** denotes an exact analytical parameter, wire size, or deterministic resource count; **[U]** denotes an unsimulated measurement; **[E]** denotes a projection; `—` marks a cell with no verified comparable value.

Signature sizes exclude protocol envelopes, and PORS-S1 public keys count the `40 B` raw key material. PORS-S1 timings are four-worker M1 Pro medians from the series above; SLH-DSA timings come from a separate Swift/CryptoKit M1 Pro benchmark, and remaining timings come from optimized Rust implementations on Darwin arm64. These figures provide cross-implementation context rather than a controlled single-harness benchmark. [PORS-S1 benchmarks](BENCHMARKS.md) · [Comparator implementations and methods](https://github.com/glaux-eth/pq-stark-prover/blob/v1.2.0/docs/pq-signature-comparison.md)

| Scheme | Assumption | Stateless / signing budget | Sig B [A] | PK B [A] | Keygen ms [U] | Sign ms [U] | Verify µs [U] | STARK L0 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| **PORS-S1 V2-D2 · `d = 2`** | Hash · SHA-256 | Yes · 65,536 | **≤4,406** | 40 | **130.0** | **1.497** | **36.71** | 1,860 equivalent¹ [A] |
| **PORS-S1 V2-D2C · `d = 2`** | Hash · SHA-256 | Yes · 65,536 | **≤4,346** | 40 | **65.4** | **2.713** | **36.67** | 1,855 equivalent¹ [A] |
| **PORS-S1 V2-SHA2 · `d = 1`** | Hash · SHA-256 | Yes · 2,048 | **≤3,503** | 40 | **259.6** | **12.98** | **14.38** | 655 equivalent¹ [A] |
| **PORS-S1 V2 · `d = 1`** | Hash · Keccak-256 / SHAKE256 | Yes · 2,048 | **≤3,503** | 40 | **895.6** | **29.57** | **46.54** | **655/655 slots [A]** |
| SLH-DSA-SHA2-128s · FIPS 205 | Hash · SHA-256 | Yes · 2⁶⁴ | 7,856 | 32 | 60.0 | 450.9 | 450 | 2,124 SHA-256 blocks [A] |
| SLH-DSA-128-24 · SP 800-230 draft | Hash · SHA2 / SHAKE | Yes · 2²⁴ | 3,856 | 32 | — | — | — | 388 SHAKE slots² [E] |
| leanSPHINCS-160 | Hash · Keccak-256 | Yes · 130,687³ | 6,772 | 40 | — | — | 789.996 | 920 Keccak slots [A] |
| ML-DSA-44 · FIPS 204 | Module lattices · MLWE / SelfTargetMSIS | Yes | 2,420 | 1,312 | — | — | — | — |
| ML-DSA-65 · FIPS 204 | Module lattices · MLWE / SelfTargetMSIS | Yes | 3,309 | 1,952 | — | — | 120.300 | 1,024 rows⁴ [A] |
| FN-DSA / Falcon-512⁵ | NTRU lattices | Yes | 666 | 897 | — | — | 18.605 | 512 rows⁴ [A] |
| XMSS-SHA2_10_256 | Hash · SHA-256 | No · 2¹⁰ | 2,500 | 68 | — | — | — | — |
| LMS SHA256_M32_H10 / W8 | Hash · SHA-256 | No · 2¹⁰ | 1,452 | 56 | — | — | — | — |
| leanXMSS · `H = 32` | Hash · Poseidon2-W12 | No · 2³² epochs⁶ | 2,524 | 56 | — | — | 630.417 | 203 Poseidon2 permutations [A] |

1. The PORS-S1 L0 reference reserves 25 rows per Keccak-f[1600] slot in a `2^14`-row trace. The SHA-256 rows report exact structural reservations under a hypothetical Keccak slot model. Native SHA-256 AIR costs require separate analysis.
2. Draft SHAKE-128-24 projection assumes an 85-byte formatted message and conservative WOTS chain allocation. [NIST SP 800-230 initial public draft](https://csrc.nist.gov/pubs/sp/800/230/ipd)
3. The leanSPHINCS-160 budget applies to the original `STANDARD` configuration; Balanced FORS alters signing discipline and capacity. [Balanced FORS capacity](https://github.com/glaux-eth/pq-stark-prover/blob/v1.2.0/crates/balanced-fors/README.md#capacity)
4. ML-DSA and Falcon use distinct arithmetic circuits; compare trace geometry within each circuit. [Comparator trace geometry](https://github.com/glaux-eth/pq-stark-prover/blob/v1.2.0/docs/pq-signature-comparison.md#4-goldilocks-l0-stark-trace-geometry-all-6-implemented--measured)
5. Falcon sizes and timings refer to the Round-3 padded Falcon-512 implementation. [Falcon reference](https://falcon-sign.info/)
6. The leanXMSS budget describes the full epoch namespace; the measured implementation uses windowed key generation. [leanXMSS AIR documentation](https://github.com/glaux-eth/pq-stark-prover/blob/v1.2.0/docs/lean-xmss-poseidon-l0-air.md)

Standard encodings and parameter sets are defined in [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [RFC 8391](https://www.rfc-editor.org/rfc/rfc8391.html), and [RFC 8554](https://www.rfc-editor.org/rfc/rfc8554.html).

## Reference application: constrained-VM verification (EVM & STARK)

For Layout v1 (`S1-20-160-V2`, `paramId = 8`), the repository includes a standalone 2-of-4 EVM smart account in Solidity and documents the L0 STARK arithmetic slot budget (a separate local STARK prototype implements the AIR and exercises direct and quorum verification; end-to-end aggregation costs remain unmeasured).

### EVM 2-of-4 smart account

`PorsS1Factory` deploys deterministic `CREATE2` instances of `PorsS1Account`, accepting Layout v1 IDs `1`, `2`, `3`, and `8` through five raw-calldata operations. `CALL` and `REKEY` bind `MU_CALL` (`0x0C`) and `MU_REKEY` (`0x0D`), while `CALLREKEY` and `CARRY` share `MU_CALLREKEY` (`0x0E`) so both envelopes represent one canonical signed action with identical deterministic randomizer inputs and message bindings. [Contracts](contracts/) · [Specification](SPEC.md#123-calldata-envelopes-and-state-transitions)

| Opcode | Operation | Purpose |
| --- | --- | --- |
| `0x01` | `CALL` | Authorize an account call. |
| `0x02` | `REKEY` | Authorize a new key configuration. |
| `0x03` | `CALLREKEY` | Execute a call and rotate keys atomically on the home chain. |
| `0x04` | `CARRY` | Relay the signed rotation to another chain using the existing signatures. |
| `0x05` | `ACTIVATE_CACHE` | Activate a root-authenticated XMSS subtree cache at depth `4` through `8` and pin its code hash. |

Under `solc 0.8.28`, `via_ir = false`, `optimizer_runs = 10000`, `bytecode_hash = "none"`, and `cbor_metadata = false`, Prague and Osaka produce byte-identical runtime bytecode with zero executable `CLZ` opcodes. `PorsS1Account` deploys for **2,268,497 gas** on either fork. [Benchmarks](BENCHMARKS.md) · [EIP-170](https://eips.ethereum.org/EIPS/eip-170)

| Contract | Runtime | Bytes below the `24,576 B` limit |
| --- | ---: | ---: |
| `PorsS1Account` | **9,808 B** | 14,768 |
| `PorsS1Factory` | **10,340 B** | 14,236 |
| `PorsS1XmssCache` deployer | **229 B** | 24,347 |

The Anvil receipts below measure Keccak V2 (`paramId = 8`) with two signatures per operation. Every fixture hits the EIP-7623 calldata floor: for `N` calldata bytes, `Z` zero bytes, and trace execution gas `E`, calldata tokens are `T = 4N − 3Z`, the receipt is `21,000 + max(10T, 4T + E)`, and floor headroom is `6T − E`. Cached `CALL` receipts exclude one-time cache deployment and activation. [Benchmarks](BENCHMARKS.md) · [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623)

| Operation | Calldata | Zero bytes | Trace execution gas | Floor headroom | Receipt gas, Prague = Osaka |
| --- | ---: | ---: | ---: | ---: | ---: |
| `CALL`, `t = 0` | 7,064 B | 28 | 148,213 | +20,819 | **302,720** |
| `CALL`, `t = 4` | 6,904 B | 28 | 152,390 | +12,802 | **296,320** |
| `CALL`, `t = 6` | 6,824 B | 28 | 151,834 | +11,438 | **293,120** |
| `CALL`, `t = 8` | 6,744 B | 28 | 151,278 | +10,074 | **289,920** |
| `REKEY`, `t = 0` | 7,068 B | 43 | 155,924 | +12,934 | **302,430** |
| `CALLREKEY`, `t = 0` | 7,164 B | 62 | 165,191 | **+5,629** | **305,700** |
| `CARRY`, `t = 0` | 7,172 B | 69 | 155,704 | +15,182 | **305,810** |

The `CALL` fixtures carry a 6-byte action payload and reach the registered proof cap for both signatures at every listed depth; `CALLREKEY` and `CARRY` also reach the cap. Holding zero bytes fixed, a full-path `REKEY` at the cap would add `40 B` to the measured envelope and raise the projected calldata floor to `304,030` gas.

For direct on-chain context under EIP-7623 (Prague = Osaka), the table below pairs live Anvil receipts from the native 2-of-4 `PorsS1Account` with ERC-8569 adapter fixtures for comparator schemes. The live ERC-8569 adapter fixtures underlying the two-signature comparator figures use different framing and call paths from the standalone models in [BENCHMARKS.md](BENCHMARKS.md), yielding `1,926,370` versus `1,987,058` gas for SLH-DSA-SHA2-128s. Cached PORS-S1 rows exclude one-time cache deployment and activation. [Direct Solidity comparison](https://github.com/glaux-eth/pq-stark-prover/blob/v1.2.0/docs/pq-signature-comparison.md#2-direct-solidity-verification-1-sig-and-2-sig-prague--osaka)

| Scheme / verification path | Cryptographic precompiles | 1-signature gas | 2-signature gas | Evidence |
| --- | --- | ---: | ---: | --- |
| **PORS-S1 V2 · `CALL`, `t = 0`** | None | — | **302,720** | [U] |
| **PORS-S1 V2 · `CALL`, `t = 4`** | None | — | **296,320** | [U] |
| **PORS-S1 V2 · `CALL`, `t = 6`** | None | — | **293,120** | [U] |
| **PORS-S1 V2 · `CALL`, `t = 8`** | None | — | **289,920** | [U] |
| leanSPHINCS-160 | None | 305,580 | 584,870 | [U] / [A] |
| Falcon-512 · dense Round-3 keys | None | 942,996 | 1,763,354 | [U] / [A] |
| ML-DSA-65 | None | 6,181,349 | 12,277,943 | [U] / [A] |
| leanXMSS · `H = 32` | None | 7,553,067 | 15,078,005 | [U] / [A] |
| **Existing-precompile reference** | | | | |
| SLH-DSA-SHA2-128s | SHA-256 (`0x02`) | 1,013,025 | 1,926,370 | [U] / [A] |

Because `PorsS1Account` requires two signatures, halving its receipt does not yield a one-signature figure. Falcon fixtures use dense Round-3 keys; leanXMSS rows use the quorum adapter's `k = 1` and `k = 2` fixtures. Direct EVM receipts remain unverified here for `V2-SHA2`, `V2-D2`, `V2-D2C`, draft `SLH-DSA-128-24`, XMSS, and LMS. [Dense-key Falcon and quorum fixtures](https://github.com/glaux-eth/pq-stark-prover/pull/113) · [SLH-DSA verifier](https://github.com/glaux-eth/slh-dsa-verifier)

### L0 STARK slot budget

For Keccak-based STARK verification, `S1-20-160-V2` reserves **489 WOTS+C slots** (**486 active chain steps** plus up to **3 zero-step reservations** via `short_chains = 2` and `top_digit_cap = 3`). Combined with a full XMSS path and two-block `μ` accounting, a signature reserves **655/655 Keccak-f[1600] slots** at 25 rows each, occupying **16,375 of 16,384 rows** in a `2^14`-row L0 STARK trace. Two-block `μ` accounting covers `CALL` payloads up to `117 B`, every `REKEY`, and `CALLREKEY` or `CARRY` payloads up to `9 B`. [L0 STARK slot reservation](SPEC.md#64-l0-stark-air-slot-reservation)

## Quickstart and verification

Run `make check` from the repository root. It requires Rust with `clippy` and `rustfmt`, a C99 compiler, Python 3 with `pytest`, `ruff` and `pycryptodome`, and Foundry. Swift checks require macOS 14+ and Swift 6.1 or later. [Contributing](CONTRIBUTING.md)

The offline Forge commands in `make check` and below require `solc 0.8.28` cached in Foundry's compiler store. If it is missing, omit `--offline` on the first Forge run. For example, run `(cd contracts && forge build --skip test)` before `make check`.

```sh
make check
```

Run the Rust sign-and-verify walkthrough with the public example fixture:

```sh
(cd rust && cargo run --offline --release --example quickstart)
```

Run individual implementation suites:

```sh
(cd reference_c && make test && make sanitize)
(cd rust && cargo test --offline)
(cd iphone-pors-s1-bench && swift test)
python3 -m pytest -q scripts/test_ingest_iphone_bench.py
(cd contracts && forge test --offline)
(cd contracts && FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline)
```

## Repository layout

| Path | Purpose |
| --- | --- |
| [`SPEC.md`](SPEC.md) | Parameter sets, hash layouts, signing and verification, account wire format, and occupancy model |
| [`BENCHMARKS.md`](BENCHMARKS.md) | CPU, mobile, C99, bytecode, and gas measurements with reproduction commands |
| [`SECURITY.md`](SECURITY.md) | Private vulnerability reporting, invariants, and limitations |
| [`THREAT_MODEL.md`](THREAT_MODEL.md) | Budget accounting, key rotation, and cache behavior |
| [`reference_c/`](reference_c/) | Portable ISO C99 reference, known-answer tests, and sanitizer builds |
| [`rust/`](rust/) | Dependency-free Rust reference (`#![forbid(unsafe_code)]`), fixture generator, and quickstart |
| [`offchain-v2-bench/`](offchain-v2-bench/) | Native Rust benchmark engine for SHA-256 and Keccak-256 profiles |
| [`iphone-pors-s1-bench/`](iphone-pors-s1-bench/) | Swift implementation, CLI, and SwiftUI benchmark view |
| [`contracts/`](contracts/) | Reference Solidity 2-of-4 EVM account, factory, cache deployer, and fork-parity tests |
| [`vectors/`](vectors/) | Known-answer fixtures for signed actions, malformed inputs, and cached verification |
| [`scripts/`](scripts/) | Parameter and fixture checks, benchmark ingestion, and repository hygiene |
| [`analysis/`](analysis/) | Parameter studies and security-model reports |
| [`Makefile`](Makefile) | Root verification targets |

## Status and limitations

This repository contains experimental, unaudited research software and must not be used to secure real funds or production assets.

- **Durable signing-budget accounting.** The signer or application must enforce the normative lifetime budget `Q` off-chain across all copies of each key. Atomically charge one unit before every signing attempt, including failed attempts, retries, and re-signing the same action. Re-sending a stored, byte-identical signature on the same message costs nothing. The security analysis counts distinct emitted transcripts, so charging per attempt is conservative. Initiate rotation before reaching the profile limit `Q_max`. Retire the key if prior usage cannot be established after a restore. [Lifetime signature budget](SPEC.md#132-lifetime-signature-budget) · [Threat model](THREAT_MODEL.md)
- **Proof status and security bounds.** The classical ROM reductions await independent peer review, and full QROM EUF-CMA security remains open ([proof status and randomizer bounds](#occupancy-model-estimates)). Classical occupancy-model estimates use a binomial model, and quantum estimates apply a generic Grover-halving heuristic. [Occupancy model](SPEC.md#13-occupancy-model-and-signature-budget)
- **Reference conformance.** The current shipped Layout v1 reference signers and verifiers implement four account-action envelopes (`CALL`, `REKEY`, `CALLREKEY`, and `CARRY`) across domains `0x0C`–`0x0E`. The standalone draft reserves direct arbitrary-message signing (`MU_MESSAGE`, `0x0F`) and optional hedged randomization (`HEDGE_R`, `0x15`). Both are outside current [SPEC.md](SPEC.md) conformance and absent from the Rust and C99 domain enums.
- **Reference signer side channels.** Counter grinding has message-dependent variable runtime, and the reference signers do not provide constant-time execution or comprehensive memory-zeroization guarantees. [Security](SECURITY.md)

## Author, security, and license

Authored by **Samuele Martinalli (@bernalli)**. See [AUTHORS](AUTHORS) and [`CITATION.cff`](CITATION.cff) for citation metadata.

Report suspected vulnerabilities privately to `bernalli@proton.me` rather than opening public issues. [Reporting procedure](SECURITY.md)

Copyright (c) 2026 Samuele Martinalli. Released under the [MIT License](LICENSE).

AI tools assisted with implementation and review.
