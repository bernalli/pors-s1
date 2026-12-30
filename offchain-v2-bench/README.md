# PORS-S1 off-chain v2: single-block SHA-256, tiered cache, two-layer profile

> PORS-S1 is a general stateless hash-based signature scheme. This research
> crate implements the SHA-256 v2 wire format for standalone off-chain CALL
> and REKEY messages. The EVM verifier and `offchain-sha256-bench` use separate
> formats.
>
> Tags follow [`SPEC.md`](../SPEC.md): **[A]** analytical · **[E]** estimate ·
> **[U]** measured · **[D]** pending exact DP.

Zero dependencies, offline build, `#![deny(unsafe_code)]` with explicit
exceptions for the Arm kernels (`src/keccak/arm.rs`, `src/sha256/arm.rs`,
`src/sha256/arm18.rs`), marked sites in `src/keccak.rs`, `src/keccak_evm.rs`
and `src/sha256.rs`, and the worker pool in `src/parallel.rs`.

This document describes the original SHA-256 profiles, IDs `1`, `5`, and `8`.
The crate also implements Layout v2 IDs `9`, `10`, and `11` and a Keccak-256
engine for `S1-20-160-V2`. [`SPEC.md`](../SPEC.md#32-layout-v2-registry) lists
their parameters and [`BENCHMARKS.md`](../BENCHMARKS.md) their measurements.

```sh
cargo test --offline --release
cargo clippy --offline --all-targets -- -D warnings
cargo fmt --check
cargo run --offline --release                         # all profiles, TSV then Markdown
cargo run --offline --release -- S1-20-160-D2         # one profile
cargo run --offline --release -- --messages 101       # more messages per signing median
/usr/bin/time -l target/release/pors-s1-offchain-v2-bench S1-20-160-BALANCED 4 root
```

## 0. Bottom line

| # | Change | Result | Tag |
| --- | --- | --- | --- |
| 1 | Compact layout: `SHA-256(B0 ‖ ADRS(12) ‖ payload)` with a cached midstate of `B0` | Every chain step, leaf, secret, Merkle node, and grind attempt is **1 compression** (was 2). BALANCED keygen **227,278,846 → 113,901,568** compressions (**1.9954×**) | [A] |
| 2 | Grinding from the key midstate plus an 8-round prefix state, four lanes per batch | `ctrF` and `ctrW` attempts cost 1 compression of 56 rounds (was 2 of 64): **2.29× fewer rounds per attempt** | [A] |
| 3 | Tiered top-tree cache, authenticated against the public root | 0 B to 2.62 MB per key; public node checks use ≤ 65,535 compressions. Full-cache restore also binds the seed with one WOTS+C public key | [A] |
| 4 | `S1-20-160-D2` (`h = 12 + 8`) | **Q = 65,536**, stateless, keygen **7,118,848** compressions, signature **≤ 4,366 B (+643)** | [A] |
| 5 | `P` derived with Keccak-256 in every profile | Same account identity and backup format as the EVM profile (KAT `99fb6154…6417`) | [A] |

The optimized v1 kernel skips the message schedule of its padding-only
second block and eight rounds of its first. Per chain step, v1 executes 60
round and 24 schedule instructions, and v2 executes 32 and 24. See §7 for
measured times.

## 1. Layout v2

### 1.1 Key-context block `B0` (64 bytes, compressed once per key)

| Bytes | Field |
| --- | --- |
| 0..20 | `P = keccak256("CALSHRINCS:P" ‖ factory ‖ birthSalt)[0..20]` |
| 20..24 | `keyTag = (gen << 2) \| slot`, big-endian |
| 24 | `paramId` |
| 25 | lane (0 = daily) |
| 26..32 | zero |
| 32..60 | ASCII `CALSHRINCS:PORS-S1:SHA256:V2` |
| 60..64 | zero |

The signer and the verifier keep the 32-byte midstate `SHA-256-compress(IV,
B0)`. Every hash below continues from it, and the FIPS 180-4 length covers
`B0`, so each value is the standard SHA-256 digest of a byte string.

### 1.2 Compact address (12 bytes, big-endian)

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 1 | type (values of SPEC §5.2) |
| 1 | 1 | layer (0 = trees that sign PORS roots, 1 = top tree) |
| 2 | 4 | instance: hypertree leaf `tree << h_bottom \| leaf` for PORS and WOTS types; tree index for `XMSS_NODE` |
| 6 | 4 | nodeIdx (node index, PORS index, or WOTS chain) |
| 10 | 1 | height |
| 11 | 1 | step |

Compared with the 22-byte SPEC address, `lane`, `paramId`, and `keyTag` moved
into `B0`, and `tree` merged into `instance`. Nothing was dropped: all of
them are still hashed in every call.

### 1.3 Hash inputs and exact cost

| Type | Use | Bytes after `B0` | Compressions v1 → v2 |
| --- | --- | ---: | ---: |
| 0x00 | `H_msg`: `ADRS ‖ μ(32) ‖ ctrF(4)` | 48 | 2 → **1** |
| 0x01 | PORS leaf: `ADRS ‖ sk(20)` | 32 | 2 → **1** |
| 0x02 / 0x06 | PORS / XMSS node: `ADRS ‖ L ‖ R` | 52 | 2 → **1** |
| 0x03 | WOTS+C digest: `ADRS ‖ root(20) ‖ ctrW(3)` | 35 | 2 → **1** |
| 0x04 | WOTS chain step: `ADRS ‖ v(20)` | 32 | 2 → **1** |
| 0x05 | WOTS public key: `ADRS ‖ v₀…v₂₆` | 552 | 10 → 9 |
| 0x11 / 0x12 / 0x13 | Secrets and cache key: `ADRS ‖ sk_seed(32)` | 44 | 2 → **1** |
| 0x0C / 0x0D | `μ = H(B0 ‖ ADRS ‖ root ‖ R ‖ fields)` | variable | −1 or equal |
| 0x10 | `R = H(B0 ‖ ADRS ‖ sk_seed ‖ type ‖ root ‖ fields)[0..16]` | variable | −1 or equal |
| — | **One WOTS+C public key** (27 secrets, 1,701 steps, 1 hash) | — | 3,466 → **1,737** |

The single-block limit is 55 bytes. The largest fixed input, a Merkle node,
uses 52. Twelve address bytes are three words and a 20-byte value is five,
so every field sits on a word boundary and blocks are built from native
`u32` words with no byte swaps.

### 1.4 Encoding and domain separation

1. **Injective encoding.** The type byte comes first and fixes the payload
   length for every type except `μ` and `PRF_R`, whose variable tail is last.
   Two different `(type, layer, instance, nodeIdx, height, step, payload)`
   tuples never give the same message. `instance = tree·2^h_bottom + leaf` is
   injective because `leaf < 2^h_bottom`.
2. **Birth-Salt and key separation.** `P`, `keyTag` (generation and slot),
   and `paramId` are in `B0`, so they are inputs to every hash. This keeps the
   within-account key separation of SPEC §4.2. A profile, slot, or generation
   change gives an unrelated midstate (tested).
3. **Output widths.** Nodes, chain values, and secrets keep the first 160
   bits; `R` keeps 128; `μ` and the two grinding digests keep 256. The
   occupancy-model estimates of SPEC §13 are untouched.
4. **Secret derivation.** `H(B0 ‖ ADRS ‖ sk_seed)` is the SLH-DSA-SHA2 form
   `PRF(PK.seed, ADRS, SK.seed)` with the public seed padded to a block. The
   seed is the last input and outputs are truncated, so length extension does
   not apply.
5. **Message hash.** `μ` still absorbs `R` before the raw action fields, so
   the 128-bit collision cap of a pre-hashed digest does not return.
6. **v1 separation.** A v1 input starts with `P ‖ ADRS(22)`, which puts
   `tree ‖ nodeIdx ‖ height ‖ step` at bytes 32..42. A v2 input has the first ten bytes of
   `CALSHRINCS:PORS-S1:SHA256:V2` there. They cannot be equal: v1 `tree` is always 0, and the
   tag bytes at that position are nonzero.

The PORS+FP, Octopus, and WOTS+C parameters are the published ones, so the
bounds of [`analysis/06`](../analysis/06-t3-montecarlo-and-q-degradation.md)
apply as they stand.

## 2. Profiles

| ID | Profile | d | h (top + bottom) | Q (soft) | H | k | z | S | m_max | Max sig B | Classical / Grover at Q; at 2Q |
| ---: | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 1 | S1-20-160 | 1 | 15 | 2,048 | 16 | 12 | 14 | 1210 | 131 | 3,723 | 160 / 80 (160.47 raw); 156.75 |
| 5 | S1-20-160-BALANCED | 1 | 16 | 4,096 | 15 | 14 | 12 | 1250 | 134 | 3,843 | 160 / 80 (162.86 raw); 158.71 |
| 8 | **S1-20-160-D2** | 2 | 20 (12 + 8) | **65,536** | 16 | 12 | 14 | 1210 | 131 | **4,366** | 160 / 80 (160.47 raw); 156.75 [E] |

IDs 1 and 5 reuse the published constants on the new hash layout. ID 8 is
new and follows design note 09 §A.4. Its security estimate uses the
S1-20-160 row at the same leaf load `Q / 2^h = 1/16` [E]. The exact DP at
`h = 20` is pending [D].

## 3. Exact work [A]

### 3.1 Keygen

`blocks = 1 + 2^h·1,737 + (2^h − 1)` for the cached tree of height `h`. The
count is the same for every cache tier and worker count, and the benchmark
aborts if a run differs.

| Profile | v1 compressions | v2 compressions | Ratio |
| --- | ---: | ---: | ---: |
| S1-20-160 | 113,639,422 [U] | **56,950,784** | 1.9954× |
| S1-20-160-BALANCED | 227,278,846 [U] | **113,901,568** | 1.9954× |
| S1-20-160-D2 (top tree, `h = 12`) | 14,204,926 (same tree on v1) | **7,118,848** | 1.9954× |

Brief 08 lever 2b predicted 113,967,102 for BALANCED with two-block nodes.
The 12-byte address also brings nodes to one block, which saves 65,534 more.

### 3.2 Signing

| Component | S1-20-160 | BALANCED | D2 | Tag |
| --- | ---: | ---: | ---: | --- |
| `R` and `μ` (CALL fixture) | 6 | 6 | 6 | [A] |
| PORS tree, `3·2^H − 1` | 196,607 | 98,303 | 196,607 | [A] |
| `k` revealed secrets | 12 | 14 | 12 | [A] |
| WOTS+C chains, `L + S`, per layer | 1,237 | 1,277 | 2 × 1,237 | [A] |
| Bottom tree rebuild, `2^8·1,737 + 255` | — | — | 444,927 | [A] |
| **Fixed total** | **197,862** | **99,600** | **644,026** | [A] |
| `ctrF` grind, expected attempts | 296,222 | 169,156 | 296,222 | [A] (analysis 06 §4) |
| `ctrW` grind, expected attempts, per layer | ≈2^18.0–2^18.4 | ≈2^20.4–2^21.1 | 2 × ≈2^18.0–2^18.4 | [E], exact DP [D] |
| **Expected total** | ≈0.76–0.84 M | ≈1.7–2.5 M | ≈1.47–1.63 M | [E] |

One attempt is one compression, counted as such although it runs 56 rounds.
A batch tests four counters, so up to three attempts past the winning counter
are counted. With several workers the speculative chunks above the winning
counter are counted too, so four-worker block counts are slightly higher than
one-worker counts for the same signature.

BALANCED signing is dominated by the `ctrW` grind: `S = 1250` sits 4.16σ
above the mean digit sum, against 3.75σ for `S = 1210`. That constant was
chosen for the L0 STARK row budget. It buys nothing off chain (see §8, R6).

### 3.3 Verification (CALL fixture, `m` Octopus nodes)

| Profile | Compressions | Maximum | v1 sample [U] |
| --- | ---: | ---: | ---: |
| S1-20-160 | `543 + m` | 674 | 1,323 |
| S1-20-160-BALANCED | `508 + m` | 642 | 1,271 |
| S1-20-160-D2 | `1,049 + m` | 1,180 | — |

## 4. SHA-256 kernel (`src/sha256.rs`, `src/sha256/arm.rs`)

- **One interface, two backends.** `compress`, `compress_many::<LANES>`,
  `finish_many::<LANES>`, and `chains::<LANES>` take word blocks and dispatch
  on `Backend`. `Auto` uses `std::arch::aarch64` SHA2 intrinsics when
  `is_aarch64_feature_detected!("sha2")` is true. `Portable` is plain
  FIPS 180-4 Rust and is the reference for every differential test.
- **Chain kernel.** A chain step is `ADRS(3 words) ‖ value(5 words) ‖ 0x80 ‖
  0… ‖ length`, and the next value is the first five output words. The kernel
  keeps `LANES` chains in registers: two `vext` operations rebuild the first
  two message vectors from the previous state, the other two vectors are
  constants, and the step counter is a vector add. The 27 chains of a leaf
  run as six groups of four and one group of three.
- **Batches of four** for PORS secrets, PORS leaves, and Merkle parents.
- **Grinding.** `prefix8` runs the eight rounds that do not depend on the
  counter once per signature. `finish_many::<4>` then runs rounds 8..64 for
  four counters at a time. The `ctrF` loop rejects on the `z` low bits of the
  last state word before any further work. The `ctrW` loop sums the 27
  six-bit digits with two masked 128-bit multiplies.
- **Workers.** Ranges are cut into 16 grains per worker and pulled from a
  shared queue, so performance cores take more grains than efficiency cores.
  Counter searches claim 128-counter chunks and return the lowest valid
  counter, so signatures are identical for 1, 4, and 8 workers.

## 5. Memory tiers and the restorable cache (`src/tree.rs`)

A tier with cut height `t` stores the nodes at heights `t..h−1`,
`(2^(h−t+1) − 2)·20` bytes. Signing takes the path above `t` from the cache
and rebuilds the `2^t`-leaf subtree below it from the seed with an `O(t)`
stack per worker.

| Cached tree | Tier | t | Stored bytes | Rebuild per signature | Restore check |
| --- | --- | ---: | ---: | ---: | ---: |
| S1-20-160 (`h = 15`) | full | 0 | 1,310,680 | 0 | 34,504 |
| | 512 KB | 2 | 327,640 | 6,951 | 8,191 |
| | 64 KB | 5 | 40,920 | 55,615 | 1,023 |
| | root-only | 15 | 0 | 56,950,783 | 0 |
| BALANCED (`h = 16`) | full | 0 | 2,621,400 | 0 | 67,272 |
| | 512 KB | 3 | 327,640 | 13,903 | 8,191 |
| | 64 KB | 6 | 40,920 | 111,231 | 1,023 |
| | root-only | 16 | 0 | 113,901,567 | 0 |
| D2 top tree (`h = 12`) | full (fits 512 KB) | 0 | 163,800 | 0 | 5,832 |
| | 64 KB | 2 | 40,920 | 6,951 | 1,023 |
| | root-only | 12 | 0 | 7,118,847 | 0 |

All figures are compressions [A]. Keygen at any tier streams subtrees and
keeps only that tier in memory; `root-only` holds one `O(h)` stack per worker
and at most 64 subtree roots.

**Restore from backup.** `Keypair::export_cache()` writes a 12-byte header
(magic, version, `paramId`, height, cut, `keyTag`) and the stored nodes.
`restore(spec, root, blob)` rebuilds a signing key with no keygen:

1. The header must match the key and the length must match the cut.
2. Every stored node is a child in exactly one recomputed parent, and the two
   highest nodes must hash to the public root. One altered byte fails with
   `CacheMismatch` (tested for every byte at every cut).
3. Full-cache restore derives the first WOTS+C public key from the seed and
   checks it against the authenticated first leaf. This adds 1,737
   compressions to the public node check.
4. For the other tiers, signing compares the rebuilt subtree root to the
   corresponding cached node. In root-only mode this is the check of the
   supplied public root and seed.

The blob holds public tree nodes. `cache_cipher` XORs the blob with
`SHA-256(K_cache ‖ counter)`, `K_cache = H(B0 ‖ ADRS{0x13} ‖ sk_seed)`, to
hide the account root from the backup provider. It is a stand-in for the
AES-GCM of brief 08 M1 and carries no integrity claim.

**Signing RAM.** The cache tier plus one PORS tree (1.31 MB for `H = 15`,
2.62 MB for `H = 16`), which is still built in memory (§8, R5).

## 6. Two-layer profile `S1-20-160-D2`

The top tree has `2^12` WOTS+C leaves. Leaf `T` signs the root of bottom tree
`T`, which has `2^8` WOTS+C leaves that sign PORS roots. `H_msg` yields a
20-bit hypertree leaf (`14 + 12·16 + 20 = 226 ≤ 256` bits).

```
R(16) ‖ ctrF(4) ‖ ctrW₀(3) ‖ k·n secrets ‖ m·n Octopus ‖ L·n WOTS₀ ‖ 8·n path₀
      ‖ ctrW₁(3) ‖ L·n WOTS₁ ‖ 12·n path₁
```

- **Stateless.** The bottom tree, its root, `ctrW₁`, and the top signature
  are functions of `(seed, T)`. Each top WOTS+C key signs one fixed message
  for life, so the one-time property holds with no counter and no ledger.
  Re-signing a message gives the same bytes (tested).
- **Size.** `+543` for `ctrW₁` and 27 chain values, `+100` for five more path
  nodes: **+643 B**, as in design note 09.
- **Cost per signature.** One bottom-tree rebuild (444,927) and a second
  `ctrW` grind on top of an S1-20-160 signature.
- **Keygen.** 7,118,848 compressions: 8× fewer than S1-20-160 and 16× fewer
  than BALANCED on this layout.

The split is a parameter. With SHA-256 the keygen budget of note 09 buys a
much taller top tree, which cuts the per-signature rebuild [A]:

| `h_top / h_bottom` | Keygen | Full top cache | Rebuild per signature |
| --- | ---: | ---: | ---: |
| **12 / 8** (shipped, note 09) | 7,118,848 | 163,800 B | 444,927 |
| 14 / 6 | 28,475,392 | 655,320 B | 111,231 |
| 15 / 5 | 56,950,784 | 1,310,680 B | 55,615 |

## 7. Benchmark results

Measured on 2026-12-28 on an Apple M1 Pro (6 performance cores, 2 efficiency
cores, 16 GB RAM), macOS 27.3, Rust 1.100.1, release build with the ARMv8 SHA2
backend [U]. Counts marked `1c`, `4c`, and `8c` refer to benchmark workers.

- Keygen: one sample per worker count (1, 4, 8) with the full cache. The
  compression count must equal §3.1 and the roots must match.
- Signing: median, minimum, and maximum over **31 distinct CALL and 31
  distinct REKEY messages** (`--messages N`) for 1 and 4 workers, with median
  and mean compressions. The four-worker signatures must equal the
  one-worker signatures byte for byte.
- Verification: serial, **median of 101** per action, rotating over the
  signed messages.
- Tiers: each distinct cut is exported and restored against the root. Signing
  with fewer cached nodes must produce the full-cache signature bytes.
  The root-only tier signs 3 messages (`--cold N`), because each one is a
  full rebuild.

| Profile | Keygen 1c / 4c / 8c | Sign CALL 1c / 4c (median) | Sign REKEY 1c / 4c (median) | Verify CALL / REKEY (median of 101) | Keygen compressions [A] |
| --- | ---: | ---: | ---: | ---: | ---: |
| S1-20-160 | 1.203 s / 308.057 ms / 265.056 ms | 14.517 ms / 4.109 ms | 15.176 ms / 4.368 ms | 20.625 µs / 20.250 µs | 56,950,784 |
| S1-20-160-BALANCED | 2.418 s / 617.653 ms / 441.757 ms | 29.406 ms / 9.103 ms | 60.007 ms / 16.549 ms | 19.375 µs / 19.458 µs | 113,901,568 |
| S1-20-160-D2 | 150.553 ms / 38.711 ms / 25.252 ms | 29.343 ms / 8.737 ms | 30.461 ms / 8.732 ms | 36.667 µs / 36.375 µs | 7,118,848 |

Peak RSS covers a separate four-worker keygen process for each tier,
measured from the child `wait4` `ru_maxrss` peak (in bytes). All 12
isolated runs matched the full-cache fixture root and compression count
for their profile.

| Profile | Tier | Sign CALL 1c / 4c (median) | Restore (µs) | Peak keygen RSS (B) |
| --- | --- | ---: | ---: | ---: |
| S1-20-160 | full | 14.517 ms / 4.109 ms | 1,001.750 | 3,342,336 |
| S1-20-160 | 512 KB | 14.766 ms / 5.413 ms | 215.000 | 2,326,528 |
| S1-20-160 | 64 KB | 15.980 ms / 7.664 ms | 30.167 | 2,015,232 |
| S1-20-160 | root-only | 1.239 s / 317.475 ms | 0.583 | 1,982,464 |
| S1-20-160-BALANCED | full | 29.406 ms / 9.103 ms | 1,902.708 | 4,620,288 |
| S1-20-160-BALANCED | 512 KB | 30.269 ms / 9.934 ms | 214.583 | 2,326,528 |
| S1-20-160-BALANCED | 64 KB | 31.791 ms / 8.937 ms | 30.667 | 2,015,232 |
| S1-20-160-BALANCED | root-only | 2.443 s / 643.686 ms | 0.417 | 1,982,464 |
| S1-20-160-D2 | full | 29.343 ms / 8.737 ms | 152.250 | 2,162,688 |
| S1-20-160-D2 | 512 KB (same cut as full) | 29.343 ms / 8.737 ms | 152.250 | 2,162,688 |
| S1-20-160-D2 | 64 KB | 29.952 ms / 8.937 ms | 28.125 | 2,031,616 |
| S1-20-160-D2 | root-only | 168.764 ms / 44.241 ms | 0.375 | 1,982,464 |

The [historical v1 benchmark](../offchain-sha256-bench/README.md) reported
BALANCED full-cache keygen at 4,664.8 / 1,191.6 / 843.7 ms with 1 / 4 / 8
workers and single-sample one-worker signing at 19.1 ms (CALL) and 103.0 ms
(REKEY).

## 8. Optimization log and stop criterion

Applied, in order:

| # | Lever | Expected effect |
| --- | --- | --- |
| 1 | Single-block layout with cached `B0` midstate | 1.9954× fewer keygen compressions; 2× fewer per attempt and per PORS hash [A] |
| 2 | Word-domain chain kernel, three-lane remainder instead of a pair and a single | Removes all byte swaps and the latency-bound single lane [E] |
| 3 | Grind: midstate, 8-round prefix, four-lane batches, early reject | 2.29× fewer rounds per attempt [A] |
| 4 | Grain queue instead of equal static ranges | Better 8-worker scaling on 6P + 2E cores (v1: 1,192 → 844 ms from 4 to 8 workers) [E] |
| 5 | Tiered cache with root-authenticated restore | Restore uses at most 67,272 counted compressions, including the full-cache seed check [A] |
| 6 | Two-layer profile | Q = 65,536 with a 7.1 M-compression keygen [A] |

Evaluated and not applied:

| # | Lever | Expected gain | Why not |
| --- | --- | --- | --- |
| R1 | Move the WOTS step byte out of the first 16 bytes so the first four rounds of a chain step are constant per chain | 3.6–4.5 % of keygen only [E] | Needs a WOTS-specific address layout, which breaks the uniform 12-byte encoding. A layout decision to take with measurements |
| R2 | Reuse the counter-independent `su0` schedule terms in the grinds | 1.4–2.7 % of signing [E] | Below threshold |
| R3 | Persistent worker pool instead of one scoped spawn per signing phase | ≤ 3 % of four-worker signing [E] | Needs `unsafe` or `'static` closures without dependencies |
| R4 | Four-lane WOTS chains in the verifier | ≈ 10–20 % of a ≈ 20 µs verification, 0 elsewhere [E] | No headline effect |
| R5 | Streaming Octopus (brief 08 §2.3) | 0 % time; −1.3 / −2.6 MB signing RSS [A] | RAM only; next if RSS matters |
| R6 | Off-chain `S` for BALANCED (for example 1210) | ≈ 3–4× less expected BALANCED signing work [E] | A parameter change, not a code lever; needs a new `paramId` and the exact WOTS+C DP |

**Stop.** R2, R3, and R4 are three consecutive code-only candidates below
≈ 3 % on any headline metric, so iteration stops here. R1 is the one
candidate above 2 %, and it is a wire-format choice. R6 is the largest
remaining win and is a protocol decision.

## 9. Tests (34)

| Area | Coverage |
| --- | --- |
| SHA-256 | NIST known answers on both backends; ARMv8 against portable for 1,025 random compressions and every padding length 0..1024; 1–4 interleaved lanes; the 8-round prefix path; the chain kernel for 1–4 lanes |
| Keccak / `P` | Ethereum known answers; `P` equals the reference KAT `99fb615433d6d559d53811d909f92ab0fdae6417` and differs from the SHA-256 derivation |
| Layout | Every single-block builder equals plain SHA-256 of `B0 ‖ ADRS ‖ payload` computed by the byte-oriented portable digest, with the compression count checked; address and `B0` byte offsets |
| Reference root | Keygen equals a byte-level reference that makes one generic SHA-256 call per hash, for `d = 1` and `d = 2` |
| Backends | Portable and ARMv8 give identical roots, signatures, and compression counts, and verify each other |
| Workers | 1, 4, and 8 workers give identical roots and signatures; keygen counts are exact |
| Cache | Every cut signs identical bytes; export, seal, unseal, restore; every altered node byte and header byte is rejected; wrong seed and wrong root are caught on load or at signing |
| Two-layer | Round trips over 24 messages and several bottom trees; every single-byte change, truncation, extension, wrong message, wrong action, and wrong key is rejected |
| PORS / WOTS+C | Bit positions including the 20-bit leaf; Octopus order and cap; digit extraction; the SWAR digit sum; lowest counter; batched trees against the verifier |

## 10. Open items

| Item | Type | How to close |
| --- | --- | --- |
| Exact `Pr[Σ = S]` for (64, 27, 1210) and (64, 27, 1250) | [D] | `scripts/pors_s1_security_dp.py` |
| Exact security DP at `h = 20`, `Q = 65,536` | [D] | Same script with the D2 row |
| v2 KAT vectors | pending | Freeze after the first run; the binary prints each fixture root |
| Seed hygiene | limitation | `Keypair` zeroes its seed on drop, best effort: safe Rust has no volatile write. `KeySpec` is a plain `Copy` value that the caller owns and must clear |
| Timings on additional hosts | [E] | Run the release benchmark on each host |
