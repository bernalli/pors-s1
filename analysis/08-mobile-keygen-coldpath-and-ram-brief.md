# 08 — Mobile keygen, cold path and RAM: engineering brief

> **Historical snapshot.** The BALANCED SHA-256 keygen times of 1.86 s (4 workers)
> and 7.09 s (1 worker) come from the pre-optimization benchmark. They motivated
> the optimized ARMv8 SHA-256 and NEON BLAKE3 implementations, along with the Swift
> iPhone benchmark. Optimized SHA-256 cached keygen at 4 workers takes 1.19 s for
> BALANCED and 0.60 s for S1-20-160. The streaming root at 8 workers takes 0.79 s
> and 0.48 s, respectively. See [BENCHMARKS.md](../BENCHMARKS.md).

> Scope: **S1-20-160** (id 1, Keccak-256, EVM / L0 STARK) and **S1-20-160-BALANCED** (id 5, SHA-256, off-chain / Apple Silicon).
> Tags follow [SPEC.md](../SPEC.md): **[A]** exact from first principles · **[U]** measured on M1 Pro (single wall-clock sample, 2026-12-28) · **[E]** estimate · **[D]** pending exact DP.
> Sources: [`rust/src/params.rs`](../rust/src/params.rs), [`rust/src/lib.rs`](../rust/src/lib.rs), [`rust/README.md`](../rust/README.md) (Keccak [U]), [`offchain-sha256-bench/README.md`](../offchain-sha256-bench/README.md) (SHA-256 [U]). The BLAKE3 bench was run under concurrent host load, so it is not used.

## 0. Bottom line

1. **The cold path is the only latency problem.** With zero cache, the first signature has to rebuild the whole XMSS tree, which costs exactly one keygen: **56,819,711 Keccak-f** for S1-20-160 or **227,278,846 SHA-256 blocks** for BALANCED [A]. On M1 Pro that is 13.26 s or 7.11 s on 1 core [U]. The iPhone estimate is **≈13 s / ≈7 s on one P-core and ≈5.3 s / ≈2.8 s on all cores** [E]. A warm signature takes 19–184 ms.
2. **RAM is not the constraint.** The reference signer peaks at **3,932,120 B (3.75 MiB)** on *both* profiles: XMSS cache plus one PORS tree. Streaming treehash and streaming Octopus bring the working set down to **≈3.3 KB plus whatever cache tier is chosen**, with zero extra hashes [A].
3. **Caching the full tree is the right default.** It costs 1,310,680 B (h=15) or 2,621,400 B (h=16) per key. It is non-secret and checked against the root, so it can be safely restored from iCloud Backup. It makes the cold signature **73× (S1-20-160) / 336× (BALANCED) faster** than a rebuild [A on U].
4. **The secret footprint is 32 B per key and `sign()` writes no key state.** It takes `&Keypair` under `#![forbid(unsafe_code)]`. The leaf is derived from the message, so there is no leaf counter to store [A]. The signer or application must separately charge a durable budget record before every signing attempt ([SPEC §13.2](../SPEC.md#132-lifetime-signature-budget)).
5. **"P‖ADRS midstate caching" does nothing as currently formulated.** P‖ADRS is 42 B, which is less than one 64 B SHA block, and ADRS changes on every call. Two variants do work:
   - A midstate over the constant **grind prefix**, with no wire change: −35% to −47% of BALANCED signing work [A on U].
   - A **SHA-profile layout v2** with no wire change for the EVM: BALANCED keygen drops from 227.3M to 114.0M blocks (**1.994×**) [A].

## 1. Unit costs (exact) [A]

In the table, n=20, P(20)‖ADRS(22) = 42 B prefix. Keccak-f count = `1 + ⌊len/136⌋`. SHA-256 blocks = `⌊len/64⌋ + 1 + [len mod 64 ≥ 56]`.

| Hash | Input bytes | Keccak-f | SHA-256 blocks | Note |
|---|---:|---:|---:|---|
| SK_PORS / SK_WOTS `seed‖P‖ADRS` | 74 | 1 | 2 | |
| WOTS_HASH chain step `P‖ADRS‖v` | 62 | 1 | **2** | 62 ≥ 56, so the padding spills into a constant 2nd block |
| PORS_LEAF `P‖ADRS‖sk` | 62 | 1 | 2 | |
| PORS / XMSS node `P‖ADRS‖L‖R` | 82 | 1 | 2 | |
| WOTS_PK compress `P‖ADRS‖v₀..v₂₆` | 582 | 5 | 10 | |
| H_msg grind `P‖ADRS₀‖μ‖ctrF` | 78 | 1 | 2 | first 64 B are **constant** across ctrF |
| WOTS digest grind `P‖ADRS‖root‖ctrW` | 65 | 1 | 2 | first 64 B change only every 256 ctrW |
| **One WOTS public key** (27 sk + 27·63 steps + 1 compress) | — | **1,733** (1,729 calls) | **3,466** | |

| Profile | h | H | k | z | m_max | L / S | Max sig B | Hash |
|---|---:|---:|---:|---:|---:|---|---:|---|
| S1-20-160 | 15 | 16 | 12 | 14 | 131 | 27 / 1210 | 3,723 | Keccak-256 |
| S1-20-160-BALANCED | 16 | 15 | 14 | 12 | 134 | 27 / 1250 | 3,843 | SHA-256 (ARMv8 SHA2) |

## 2. Keygen architecture and peak RAM

### 2.1 Keygen work: analytical count matches measurement exactly

| | S1-20-160 (Keccak) | BALANCED (SHA-256) |
|---|---:|---:|
| WOTS leaves 2^h + XMSS nodes 2^h−1 | 32,768 + 32,767 | 65,536 + 65,535 |
| Hash calls [A] | 56,688,639 | 113,377,279 |
| Units [A] | **56,819,711 perms** | **227,278,846 blocks** |
| Units measured [U] | 56,819,711 ✓ | 227,278,846 ✓ |
| M1 Pro 1 core / 4 cores [U] | 13.07 s / 3.37 s (3.88×) | 7.09 s / 1.86 s (3.81×) |
| Throughput per core [U] | 4.346 M perms/s | 32.07 M blocks/s (≈100 cycles/block at 3.2 GHz) |

### 2.2 Peak RAM by keygen strategy [A]

| Strategy | S1-20-160 (h=15) | BALANCED (h=16) | Hash delta |
|---|---:|---:|---|
| Naive leaves only, 2^h·n | 655,360 B | 1,310,720 B | 0 |
| **Reference: full tree, (2^(h+1)−1)·n** (`MerkleTree.levels`) | **1,310,700 B** | **2,621,420 B** | 0 |
| Streaming treehash stack, (h+1)·n | 320 B | 340 B | 0 |
| + WOTS working set (582 + 62 + 74 B buffers) | +718 B → **1,038 B** | +718 B → **1,058 B** | 0 |
| Streaming with 4 workers (4 subtrees of height h−2, plus a 3-node merge) | ≈4.2 KB | ≈4.3 KB | 0 |
| Streaming that also emits a cache tier (nodes at heights ≥ t written as they are produced) | tier + 1,038 B | tier + 1,058 B | 0 |

**BDS does not apply.** BDS amortises authentication paths when leaves are used *sequentially*. PORS-S1 picks the leaf uniformly from `D` (bits `z+kH…`). The right model is therefore a static top-tree cache plus on-demand recomputation of the subtree. There is no traversal state, which keeps the signer stateless.

### 2.3 Sign-time RAM [A]

| Component | S1-20-160 | BALANCED |
|---|---:|---:|
| PORS tree, reference (2^(H+1)−1)·n | 2,621,420 B (H=16) | 1,310,700 B (H=15) |
| XMSS full cache, reference | 1,310,700 B | 2,621,420 B |
| **Reference peak** | **3,932,120 B** | **3,932,120 B** |
| Streaming Octopus: stack (H+1)n + m_max·n + k·n | 340 + 2,620 + 240 = **3,200 B** | 320 + 2,680 + 280 = **3,280 B** |
| Signature buffer (max) | 3,723 B | 3,843 B |
| **Optimised peak** (recommended tier from §2.4) | 1,310,680 + 6,923 = **1,317,603 B** | 2,621,400 + 7,123 = **2,628,523 B** |

Streaming Octopus works in two steps. First run `fold()` with no hashing to get the ≤ m_max needed positions. Then make one treehash pass that keeps only those nodes and the k secrets. It adds 0 hashes and removes 2.6 MB / 1.3 MB from the signing heap.

### 2.4 Tiered top-tree cache → exact sign-time cost

The cache stores every XMSS node at heights t…h−1, which is (2^(h−t+1)−2)·20 B. On a miss, the signer recomputes the 2^t-leaf subtree, which costs 2^t WOTS PKs + (2^t−1) nodes. The warm baselines are the [U] CALL samples: 788,899 perms / 183.99 ms (S1-20-160) and 678,712 blocks / 19.11 ms (BALANCED).

| Budget | S1-20-160: t, stored bytes | Recompute perms | Sign 1c (M1 Pro) | Speedup vs 0 KB | Overhead vs full cache |
|---|---|---:|---:|---:|---:|
| 0 KB | t=15, 0 B | 56,819,711 | 13.26 s | 1× | +7,202% |
| 64 KB | t=5, 40,920 B | 55,487 | 196.8 ms | **68.2×** | +7.0% |
| 512 KB | t=2, 327,640 B | 6,935 | 185.6 ms | **72.4×** | +0.88% |
| 2 MB | t=0 (full), 1,310,680 B | 0 | 184.0 ms | **73.0×** | 0 |

| Budget | BALANCED: t, stored bytes | Recompute blocks | Sign 1c (M1 Pro) | Speedup vs 0 KB | Overhead vs full cache |
|---|---|---:|---:|---:|---:|
| 0 KB | t=16, 0 B | 227,278,846 | 7.105 s | 1× | +33,487% |
| 64 KB | t=6, 40,920 B | 221,950 | 26.0 ms | **253.1×** | +32.7% |
| 512 KB | t=3, 327,640 B | 27,742 | 20.0 ms | **322.7×** | +4.09% |
| 2 MB | t=1, 1,310,680 B | 6,934 | 19.3 ms | **332.5×** | +1.02% |
| 2.5 MiB (full) | t=0, 2,621,400 B | 0 | 19.1 ms | **335.9×** | 0 |

- **Frontier-only variant:** store only level t and rebuild the top on each signature with 2^(h−t)−1 extra node hashes. At 64 KB on h=15 this gives t=4, 40,960 B, 29,790 perms (6.9 ms instead of 12.8 ms). It is better per byte at small budgets and worse at ≥512 KB.
- **Recommendation:** full cache (t=0) for both profiles. If disk or backup size matters, use t=1, which halves storage at a cost of 3,467 perms (0.8 ms) or 6,934 blocks (0.22 ms).

## 3. Cold-path iPhone signing (zero cache)

**iPhone model [E]:** A17 Pro / A18-class phone with 2 P-cores and 4 E-cores. One sustained P-core is assumed to be **1.0×** an M1 Pro P-core (range 0.8–1.3×). Using all cores is assumed to give **2.5×** one P-core, per SPEC §5 (2.5–3×); M1 Pro measured 3.81–3.88× on 4 cores. FEAT_SHA2 is always present. FEAT_SHA3 should be detected at runtime via `hw.optional.armv8_2_sha3`.

| Cold first signature, 1 key | S1-20-160, ARMv8 portable Keccak | BALANCED, ARMv8 SHA-256 |
|---|---:|---:|
| Hashes: rebuild + warm CALL sample [A+U] | 56,819,711 + 788,899 = **57,608,610 perms** | 227,278,846 + 678,712 = **227,957,558 blocks** |
| M1 Pro 1 core / 4 cores [U] | 13.26 s / 3.42 s | 7.11 s / 1.86 s |
| iPhone, 1 P-core [E] | **13.3 s** (10.2–16.6) | **7.1 s** (5.5–8.9) |
| iPhone, all cores [E] | **5.3 s** (4.1–6.6) | **2.8 s** (2.2–3.6) |
| iPhone warm signature, 1P / all cores [E] | 184 / 74 ms | 19–103 / 8–41 ms (CALL–REKEY samples) |
| Same scheme with SHA-256 instead of Keccak (reference only, does not verify on EVM) [U] | 3.58 s for 1c keygen | — |

| Scenario | Seeds present | Cache present | First signature |
|---|---|---|---|
| Cold boot / app relaunch, cache on disk | A, B (after first unlock) | yes | warm + reading 1.3–2.6 MB (≈ms) [E] |
| iCloud restore, cache in backup (recommended) | B only (A is device-only) | yes, for B | warm + load |
| iCloud restore with cache excluded, or Keychain sync to a new device | B | no | **one rebuild** (table above) |
| `Library/Caches` purged under storage pressure | A, B | no | **two rebuilds** (A+B for one confirmation): 26.5 s 1P / 10.6 s all cores for S1-20-160 [E] |

| Mitigation | Payload per key | First-signature latency | Trust / CONSTRAINTS |
|---|---:|---|---|
| **M1. Cache in Application Support, included in iCloud Backup**, AES-GCM under `K_cache = H(seed‖P‖ADRS{type 0x13})` (proposed, unassigned off-chain domain) | 1,310,708 B / 2,621,428 B (+28 B nonce and tag) | warm + ~ms; restored before the app first launches | Perf-only. A bad cache makes the signature fail local verification and never enables forgery. Encryption hides the account root from Apple (privacy). ✓ |
| M2. Same blob in a CloudKit private DB as a `CKAsset` | as M1 | warm + download: 1.05 s / 2.10 s at 10 Mbit/s; 0.21 s / 0.42 s at 50 Mbit/s | Perf-only. Safety does not rely on CloudKit. ✓ Use only if Backup is disabled. |
| M3. Foreground prewarm on first launch after restore (all cores, progress UI) | 0 | hides 5.3 s / 2.8 s behind onboarding [E] | ✓ Mandatory fallback |
| M4. `BGProcessingTask` prewarm after first unlock | 0 | same CPU work (one keygen); start time is chosen by the OS, so it cannot be relied on for UX | ✓ Opportunistic only |
| M5. Speculative signing while the user reviews the transaction | 0 | hides the 19–184 ms warm signature | ✓ No leaf counter. Each speculative attempt costs one budget unit, even if the signature is discarded |

**Required in every case:** verify each signature locally before broadcasting it. That costs 669 perms / 0.16 ms (Keccak) or 1,271 blocks / 0.04 ms (SHA) [U]. It turns any cache corruption into a retry, never into a bad transaction. Key A's cache stays device-local, because A is never restored.

## 4. Seed and backup footprint (CONSTRAINTS §3)

| Item (per key) | Bytes | Secret? | Storage | Restorable | Writes per signature |
|---|---:|---|---|---|---:|
| `sk_seed` | **32** | **yes** | A: Keychain `…WhenUnlockedThisDeviceOnly` (no backup, no sync). B: Keychain `kSecAttrSynchronizable` (iCloud Keychain) | A no / B yes | **0** |
| `birthSalt` | 32 | no (in CREATE2 salt / initCode) | app metadata, backed up | yes | 0 |
| `factory` | 20 | no (protocol constant) | app binary | — | 0 |
| `P = keccak256("CALSHRINCS:P"‖factory‖birthSalt)[0..20]` | 20 | no (contract immutable) | **derived**: 64 B input → 1 Keccak-f | derived | 0 |
| `keyTag = (gen<<2)\|slot`, `paramId` | 4 + 1 | no | metadata, also on chain | yes | 0 |
| `root` | 20 | no | on chain, or re-derive via keygen | yes | 0 |
| Account address | 20 | no | CREATE2-derived | yes | 0 |
| nonce / epoch | — | no | **on chain only** | — | 0 |
| XMSS cache (optional) | 0–2,621,428 | no (integrity checked against root) | see M1/M2 | yes | 0 (written once per key generation) |
| Signing-budget record | — | no | durable record shared by all copies of the key | must survive restore, otherwise retire the key | 1 per signing attempt |

- **iCloud payload for B:** 32 B secret in iCloud Keychain, plus ≈97 B public metadata (birthSalt, factory, account, keyTag, paramId, root) and an optional encrypted cache. **A contributes 0 B to iCloud.**
- **`sign()` writes no key state. Budget accounting is separate:**
  1. `fn sign(key: &Keypair<N>, …)` (`rust/src/lib.rs:398`) takes an immutable borrow. `Keypair` holds `{public, seed, xmss}` with no `Cell`, `RefCell` or atomic fields, and `#![forbid(unsafe_code)]` is set (`lib.rs:4`). So the type system rules out any mutation of key state during signing.
  2. The leaf is chosen from `D = H(P‖ADRS₀‖μ‖ctrF)`. `μ` absorbs `R = PRF(seed, msg)`, so the leaf is a pure function of (seed, msg) and needs no counter.
  3. Re-signing the same message is byte-identical, but every signing attempt costs one unit of the lifetime budget Q ([SPEC §13.2](../SPEC.md#132-lifetime-signature-budget)). Re-sending a stored signature costs nothing. The security analysis counts distinct emitted transcripts. The occupancy model gives 160 bits at Q_max = 2,048 and 156.7 bits at 2Q for S1-20-160, and 160 bits at 4,096 and >158.5 bits at 2Q for BALANCED. The 2Q figures estimate degradation and grant no extra capacity.
  4. The `mask` byte in on-chain CALL history gives only a lower bound on Q usage, because failed attempts and dropped or withheld signatures are not on chain. It cannot replace the durable record.
- **Observation:** [`offchain-sha256-bench`](../offchain-sha256-bench/README.md) derives `P` with SHA-256. For one backup format and one account identity, `P` should **always** be derived with Keccak (the constructor formula), even in the SHA profile.

## 5. Prioritised optimisation levers

M1 Pro numbers are [U] or [A on U]. iPhone numbers are [E] with f = 1.0. S1-20-160's wire format is frozen (EVM, KATs). Levers marked "wire" apply only to the off-chain SHA profile.

**Measured breakdown of signing work [A on U].**
- Fixed work per signature:
  - S1-20-160: 197,860 perms (PORS 196,607 + WOTS 1,237 + 12 secrets + PRF/μ 4).
  - BALANCED: 199,194 blocks (PORS 196,606 + WOTS 2,554 + 28 + PRF/μ ~6).
- Grind is the remainder:

| Profile / sample | Grind attempts | Share of signing work |
|---|---:|---:|
| S1-20-160 CALL | 591,039 (2^19.17) | 74.9% |
| S1-20-160 REKEY | 185,625 (2^17.50) | 48.4% |
| BALANCED CALL | 239,759 (2^17.87) | 70.7% |
| BALANCED REKEY | 1,398,095 (2^20.42) | **93.4%** |

| # | Lever | Profiles | Wire change? | Latency impact | RAM impact | Basis |
|---:|---|---|---|---|---|---|
| 1 | **Top-tree cache + restore strategy (M1+M3)** | both | no | Cold signature 13.26 s → 184 ms (**73.0×**) and 7.11 s → 19.1 ms (**335.9×**). The 512 KB tier costs +0.88% / +4.09%. | +0.33–2.62 MB per key | [A on U]; iPhone [E] |
| 2a | **SHA-256 midstate over the grind prefix** (H_msg: constant 64 B; ctrW: changes every 256) | BALANCED | **no** | Grind goes from 2 to 1 (resp. 1+1/256) blocks per attempt. Signing work −35.3% (CALL, 1.55×) to −46.7% (REKEY, 1.88×). | +32 B state | [A on U] |
| 2b | **SHA layout v2:** pad P to a 64 B block and cache its midstate, so `ADRS‖payload` ≤ 55 B fits in 1 block | BALANCED | **yes** (new SHA KATs) | WOTS PK 3,466 → 1,737 blocks. Keygen/cold path 227,278,846 → 113,967,102 blocks (**1.994×**, 7.09 s → 3.55 s on 1c). PORS tree 196,606 → 131,070 (1.5×). | 0 | [A] |
| 3 | **2-way / 4-way interleaved SHA-256** (independent WOTS chains, tree siblings, grind counters); for Keccak, 2-way NEON plus FEAT_SHA3 (EOR3/RAX1/XAR/BCAX) | both | no | Single-stream SHA is latency-bound at ≈100 cycles/block, so expect **1.3–1.8×** on every hash. Keccak gain is unknown; measure it. | +1 state per lane | [E], to measure |
| 4 | **Streaming O(h) keygen + streaming Octopus** | both | no | ≈0% (same hash count; small locality gain) | Keygen 1.31 / 2.62 MB → **1,038 / 1,058 B** + tier. Signing peak 3,932,120 B → tier + ≈6.9–7.1 KB. | [A] |
| 5 | **Keep hashing inside the Rust core, one C-ABI call per keygen/sign**; never one CryptoKit or `CC_SHA256` call per hash | both | no | Sensitivity: **+10 ns per hash call = +1.13 s** on BALANCED keygen (113.4M calls), +0.57 s on S1-20-160 keygen, +7.9 ms on an S1-20-160 warm signature. Swift CryptoKit per-call overhead (Data, ARC) has to be measured with an XCTest microbenchmark; it is expected to be ≥100 ns, i.e. ≥ +11 s. | 0 | [A] sensitivity; overhead [E] |

- **Stacked BALANCED cold path [E]:** 2b + 3 → 113.97M blocks at 1.3–1.8× → **≈2.0–2.7 s on 1 P-core, ≈0.8–1.1 s on all cores**.
- **Not a lever here:** the WOTS+C target `S` and `m_max`. Both are protocol constants fixed by the L0 2^14-row budget, even though they set the grind cost.

### 5.1 Stop criterion and gates

- **Metric per lever:**
  - Cold-sign p50 and warm-sign p50 for each profile.
  - Median of 30 runs after warmup on the iPhone XCTest harness (SPEC §5), plus one thermally throttled run.
  - Primitive levers (2, 3, 5) are also reported in ns per block and ns per perm.
- **Fixtures:** signing is deterministic for a given (seed, msg), so A/B comparisons must use **identical fixtures**. That gives identical hash counts and no grind noise. Expected and p95/p99 latency come from a separate sweep over ≥1,000 messages. For a geometric grind, p95 ≈ 3.0× mean and p99 ≈ 4.6× mean.
- **Stop rule:** stop iterating on a lever when Δᵢ = (Tᵢ₋₁ − Tᵢ)/Tᵢ₋₁ **< 2% for 3 consecutive iterations**. Also stop if Δ falls inside the run-to-run noise (95% CI).
- **Hard gates on every iteration:**
  - Measured hash counts within 1% of [A] (exact for keygen).
  - S1-20-160 KATs byte-identical (`cmp ../vectors/pors_s1_kats.json`).
  - Verifier hash counts unchanged (669 / 634 Keccak-f).

## 6. Open items before implementation [D]

| Item | Why it matters | How to resolve |
|---|---|---|
| Exact p_fp = Pr[m ≤ m_max] for (H16,k12,131) and (H15,k14,134) | Expected H_msg grind is 2^z/p_fp. Mean-based estimates give 2^18–2^19 (S1-20-160) and 2^18–2^21 (BALANCED). | `python3 -B scripts/pors_s1_security_dp.py`. The S1-20-160-STARK row has the same H, k, z and m_max as S1-20-160. |
| Exact Pr[Σaᵢ = S] for (64,27,1210) and (64,27,1250) | Expected ctrW grind. Normal plus Edgeworth estimates give ≈2^18.0–2^18.4 and ≈2^20.4–2^21.1 attempts [E]. | Same script, "WOTS+C expected attempts" line |
| BALANCED expected / p99 warm signature | The two [U] samples differ by 4.4× (19.1 vs 103 ms). The 19.1 ms headline is probably a favourable draw. | Sweep over 1,000 fixtures |
| iPhone factors f₁P and all-core | Every iPhone number in this brief scales with them | On-device XCTest with an `aarch64-apple-ios` staticlib |
