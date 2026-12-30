<!-- SPDX-License-Identifier: MIT -->

# Unified PORS-S1 v2 Candidate — Co-Design, Exact Security DP, EVM Verifier, and Off-Chain Engine

> **Historical snapshot.** This unaudited Round 2 candidate includes Apple M1 Pro timings, Prague/Osaka Forge execution traces, and Prague/Osaka Anvil receipts (`bench_v2_anvil.py` and `bench_anvil.py`, 0 failures). The Round 2 account measured `18,951 B` of runtime bytecode and `4,246,051` deployment gas. The current implementation, which pins the cache code hash in storage slot `5`, measures `9,808 B` and `2,268,497` deployment gas. [Current release measurements](../BENCHMARKS.md#keccak-v2-transaction-receipts)
>
> **Evidence tags** (following [`SPEC.md`](../SPEC.md)):
> - **[A]** Analytical / exact arbitrary-precision arithmetic (`int`, `fractions.Fraction`, `decimal.Decimal` at 55-digit precision).
> - **[U]** Unsimulated live measurement on this host (Apple M1 Pro macOS arm64, Rust 1.100.1, Foundry 1.7.1, `solc 0.8.28`, Anvil Prague & Osaka).
> - **[E]** Extrapolation or smartphone estimate derived explicitly from exact hash counts.

---

## 1. Executive Summary

Prior v2 investigations improved single dimensions in isolation: S1-20-160 m125 tightened `S1-20-160` on-chain (`m_max = 125` + `t = 8` XMSS cache) to `295,280` gas at `682` L0 STARK slots (27 slots over the `2^14`-row L0 AIR limit) while pushing `E[ctrF]` to `2.92M`; `analysis/10` achieved smaller EVM signatures only by inflating `h = 18` (27–107 s M1 Pro keygen, violating `CONSTRAINTS.md §4`) or dropping `8×Q` security below 128 bits; and `offchain-v2-bench` accelerated SHA-256 without solving the EVM/L0-STARK/Keccak path or closing the `h = 20` exact DP.

This work delivers a **unified PORS-S1 v2 architecture** across all layers simultaneously, strictly inside `CONSTRAINTS.md`:

1. **Core Unified On-Chain EVM + L0 STARK + Mobile Profile — `S1-20-160-V2` (`paramId = 8`, `d = 1`):**
   - **Parameters:** `n = 20`, `h = 15` (`Q_max = 2,048`), `H = 18`, `k = 11`, `z = 2`, `m_max = 121`, `w = 64`, `L = 27` (25 full chains and 2 short chains that run steps `32..62`, `25 × 6 + 2 × 5 = 160` digest bits), `S = 1,215`, top-digit cap `#{i : a_i = 63} <= 3` (`486` chain steps + `3` zero-step slots = `489` WOTS slots).
   - **Signature size [A]:** `<= 3,503 B` (`t = 0`, `-220 B` vs v1 `3,723 B`) and `<= 3,343 B` (`t = 8`, `-220 B` vs v1 `t = 8`, `-100 B` vs S1-20-160 m125 `m_max = 125`).
   - **L0 STARK AIR compatibility [A]:** **Exact `655 / 655` Keccak-f[1600] slots** including 2-block `mu` (`CALL <= 117 B` and `REKEY`), fitting a `2^14`-row L0 AIR table where v1 `S1-20-160` (`688`) and S1-20-160 m125 (`682`) both overflow.
   - **Exact security [A]:** `160.00 / 80.00` bits at `1×Q` (`160.95` uncapped), **`157.45 / 78.72`** at `2×Q`, **`153.50 / 76.75`** at `4×Q`, **`149.00 / 74.50`** at `8×Q` — strictly beating v1 `S1-20-160` at every degradation point (`+0.70` / `+0.95` / `+1.23` bits) and beating v1 at `r = 4, 8, 16` repeated leaf hits (`+0.77`, `+1.88`, `+2.92` bits).
   - **24-bit `ctrW` reliability [A]:** Exact 24-bit exhaustion probability `≈1.61e-44`, about `10^39×` lower than v1 `S1-20-160-STARK` (`S = 1,243`, `1.56e-5`). `E[ctrW]` is `89.0%` lower (`166,374` vs `1,516,180`), and `E[ctrF]` is `31.1%` lower than S1-20-160 m125 (`2,013,599` vs `2,923,828`).
   - **Round 2 EVM 2-of-4 CALL [U]**. On the fused fixtures, live Prague and Osaka Anvil receipts are `302,720` gas at `t = 0` and `289,920` gas at `t = 8` (`PorsS1Account` deploy `4,246,051` gas). All seven signed cases fit the EIP-7623 floor (`CALLREKEY 0x03` headroom `+1,105` gas). See §2.3 for live Anvil receipts and traces.
   - **Round 2 contract bytecode [U]**. The account is `18,951 B` and the factory is `20,493 B`. Prague and Osaka produce identical deployed bytecode with zero CLZ.
   - **Historical off-chain EVM-compatible Keccak-256 acceleration (`ARMv8.2-SHA3 2× NEON` + precomputed base states + Streaming Octopus) [U]:**
     - Keygen `1c / 4c / 8c`: **`4,506 / 1,174 / 762.3 ms`** (**`2.87×`** faster at 4c than `main` scalar `13,073 / 3,370 ms`, **`23.0–24.6×`** faster than the 4c `analysis/10` `EVM-V2` range of 27.0–28.9 s; measured at `56,819,711` Keccak-f, identical to v1; the two short chains lower the current count to `54,722,559`).
     - Sign `CALL 4c`: **`75.97 ms` median** (`175.21 ms` p95); `REKEY 4c`: **`61.22 ms` median**; verify: **`54.79 µs` CALL / `54.92 µs` REKEY**. Peak RSS was `6.55 MiB` (`5.86 MiB` footprint) in the earlier run, despite `2^18` PORS leaves.

2. **Unified Off-Chain High-Budget Two-Layer Profiles (`Q = 65,536`, `d = 2`, Single-Block SHA-256 v2):**
   - **`S1-20-160-V2-D2` (`h = 14 + 6`, `H = 15`, `k = 15`, `z = 4`, `m_max = 130`, packed `S = 882`):** Modal mixed-radix WOTS+C sum (`E[ctrW] ≈ 235` vs `340,022`, **about `1,446×` fewer `ctrW` trials**, exhaustion `< 10^-30,000`) + `4×` smaller bottom subtree (`64` leaves) cuts M1 Pro 4c `sign CALL` median from `8.32 ms` to **`1.736 ms` (`4.79×` faster)** and p95 from `17.05 ms` to **`3.138 ms` (`5.43×` faster)**, with `160.00 / 153.49 / 147.89` exact DP security at `1× / 4× / 8× Q` (`Q = 65,536`), `161.5 ms` 4c / `104.3 ms` 8c keygen, and `5.83 MiB` peak RSS in the earlier run (`2.19 MiB` in `512KB` keygen tier).
   - **`S1-20-160-V2-D2C` (`h = 13 + 7`, `H = 16`, `k = 13`, `z = 6`, `m_max = 129`, packed `S = 882`):** Strictly smaller than `main` `S1-20-160-D2` (`4,346 B` vs `4,366 B`), `79.7 ms` 4c / `47.3 ms` 8c keygen, **`3.098 ms` median / `4.410 ms` p95** 4c sign CALL (`2.69×` faster med, `3.87×` faster p95), `160.00 / 153.39 / 148.34` exact DP security, `4.23 MiB` peak RSS in the earlier run.

---

## 2. Unified Before/After Comparison vs `main` Baselines

### 2.1 Parameter, Size, Security, and L0 STARK Matrix [A]

Expected trial counts are rounded to the nearest integer here. The JSON summary truncates them. The `S1-20-160-V2` `E[ctrW]` cell is the truncated value pinned by the unit test. Its `S` accepts at most 3 digits equal to 63. The three v2 profiles use 25 full and 2 short chains. Their `S` is the packed sum, in which each short digit lies in `32..63`. Probability bounds in the table are rounded to three significant figures. The `d = 2` bounds are stated as the power of ten that the unit-test bound `E[ctrW] < 236.1` guarantees. ID 4 is a reference/L0 profile. The EVM account accepts IDs 1, 2, 3 and 8.

*(All security bounds, grinding expectations, and exhaustion probabilities computed with exact arbitrary-precision arithmetic in [`pors_s1_v2_unified_dp.py`](../scripts/pors_s1_v2_unified_dp.py) and tested in [`test_pors_s1_v2_unified_dp.py`](../scripts/test_pors_s1_v2_unified_dp.py).)*

| Candidate | Track | `d` | `h` | `Q_max` | `(H, k, z)` | `m_max` | `S` | Max B (`t=0` / `t=8`) | 2-blk `mu` L0 slots | `1×Q` (uncapped) | `2×Q` | `4×Q` | `8×Q` | `E[ctrF]` | `E[ctrW]` | `Pr[ctrW >= 2^24]` UB |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | --- | --- | --- | --- | ---: | ---: | ---: |
| `S1-20-160` (`main` v1, id 1) | Core EVM | 1 | 15 | 2,048 | `(16, 12, 14)` | 131 | 1,210 | `3,723 / 3,563` | 688 (OVER) | `160.00/80.00 (160.47)` | `156.75/78.37` | `152.55/76.28` | `147.77/73.89` | 296,222 | 340,022 | `3.73e-22` |
| `S1-20-160-STARK` (`main` v1, id 4) | Core L0 | 1 | 15 | 2,048 | `(16, 12, 14)` | 131 | 1,243 | `3,723 / 3,563` | **655** | `160.00/80.00 (160.47)` | `156.75/78.37` | `152.55/76.28` | `147.77/73.89` | 296,222 | 1,516,180 | `1.56e-5` |
| `S1-20-160 m125` | Core EVM | 1 | 15 | 2,048 | `(16, 12, 14)` | 125 | 1,210 | `3,603 / 3,443` | 682 (OVER) | `160.00/80.00 (160.47)` | `156.75/78.37` | `152.55/76.28` | `147.77/73.89` | 2,923,828 | 340,022 | `3.73e-22` |
| `S1-20-160-D2` (`main` off-chain) | Off-chain | 2 | `12+8` | 65,536 | `(16, 12, 14)` | 131 | 1,210 | `4,366 / 4,206` | 1,209 | `160.00/80.00 (160.47)` | `156.75/78.37` | `152.55/76.28` | `147.77/73.89` | 296,222 | 340,022 | `3.73e-22` |
| **`S1-20-160-V2` (v2 winner, id 8)** | **Core EVM + L0** | **1** | **15** | **2,048** | **`(18, 11, 2)`** | **121** | **1,215** (cap 3) | **`3,503 / 3,343`** | **655** | **`160.00/80.00 (160.95)`** | **`157.45/78.72`** | **`153.50/76.75`** | **`149.00/74.50`** | **2,013,599** | **166,374** | **`1.61e-44`** |
| **`S1-20-160-V2-D2` (v2 fast D2)** | **Off-chain `d=2`** | **2** | **`14+6`** | **65,536** | **`(15, 15, 4)`** | **130** | **882** | **`4,406 / 4,246`** | 1,860 | **`160.00/80.00 (162.76)`** | **`158.41/79.20`** | **`153.49/76.75`** | **`147.89/73.95`** | **117,097** | **235** | **`< 1e-30800`** |
| **`S1-20-160-V2-D2C` (v2 compact D2)** | **Off-chain `d=2`** | **2** | **`13+7`** | **65,536** | **`(16, 13, 6)`** | **129** | **882** | **`4,346 / 4,186`** | 1,855 | **`160.00/80.00 (161.77)`** | **`157.83/78.92`** | **`153.39/76.70`** | **`148.34/74.17`** | **127,581** | **235** | **`< 1e-30800`** |

### 2.2 Exact Per-Leaf Repeated-Invocation Security (`r = 1, 2, 4, 8, 16`) [A]

Required explicitly by [`CONSTRAINTS.md §4`](../CONSTRAINTS.md). Values are `classical / Grover` bits for conditional PORS+FP forgery given `r` signatures on the same leaf:

| Candidate | `r = 1` | `r = 2` | `r = 4` | `r = 8` | `r = 16` |
| --- | --- | --- | --- | --- | --- |
| `S1-20-160` (`main` v1, `(16,12,14)`) | `160.00 / 80.00` | `155.80 / 77.90` | `141.14 / 70.57` | `128.01 / 64.01` | `115.49 / 57.74` |
| **`S1-20-160-V2` (`(18,11,2)`)** | **`160.00 / 80.00`** | `155.32 / 77.66` | **`141.91 / 70.96`** | **`129.89 / 64.94`** | **`118.41 / 59.20`** |
| **`S1-20-160-V2-D2` (`(15,15,4)`)** | **`160.00 / 80.00`** | **`160.00 / 80.00`** | **`143.15 / 71.57`** | `126.71 / 63.35` | `111.04 / 55.52` |
| **`S1-20-160-V2-D2C` (`(16,13,6)`)** | **`160.00 / 80.00`** | **`158.15 / 79.08`** | **`142.25 / 71.13`** | **`128.02 / 64.01`** | `114.44 / 57.22` |

### 2.3 Historical Round 2 EVM Verification Gas and EIP Projections [U] / [A]

Live Anvil receipts (`bench_v2_anvil.py` and `bench_anvil.py`, 0 failures) and isolated Forge traces were verified on both Prague and Osaka using the regenerated KATs. The caller and cache start each signed case with fresh access tracking, and the CALL destination is a funded EOA. Every live Anvil receipt matches `21,000 + max(10T, 4T + E)` identically across Prague and Osaka (`PorsS1Account` deploy `4,246,051` gas). The v1 and S1-20-160 m125 reference rows retain their historical Anvil measurements.

Both forks produce the same traces and identical runtime bytecode with `solc 0.8.28`, 10,000 optimizer runs, `via_ir = false` and zero CLZ. The account is `18,951 B`, the factory `20,493 B`, and the cache `1,297 B`. USD assumes 3 gwei and $3,000/ETH.

| Workload | Calldata B (`N` / `Z`) | Trace `E` [U] | `6T - E` Headroom [A] | Receipt Gas [A] or Historical [U] | USD @ `3 gwei` | Delta vs `main` | Uniform `64 gas/B` (`EIP-7976`) [A] | `EIP-8141` (`9k + 64B`) [A] | `EIP-8563` Impact [A] |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `main` v1 `S1-20-160` `CALL t=0` | `7,484` (`7,443/41`) | `150,393` | `+28,485` | `319,130` | `$2.8722` | baseline | `499,976` (`$4.50`) | `487,976` (`$4.39`) | `0` gas (floor-bound) |
| `S1-20-160 m125` `t=8` `CALL` | `6,884` (`6,848/36`) | `156,443` | `+7,877` | `295,280` | `$2.6575` | `-7.47%` | `461,576` (`$4.15`) | `449,576` (`$4.05`) | `0` gas (floor-bound) |
| **`S1-20-160-V2` `CALL t=0`** | `7,064` (`7,036/28`) | `152,033` | `+16,999` | `302,720` | `$2.7245` | `-5.14%` | `473,096` (`$4.26`) | `461,096` (`$4.15`) | `0` gas (floor-bound) |
| **`S1-20-160-V2` `CALL t=4`** | `6,904` (`6,876/28`) | `156,157` | `+9,035` | `296,320` | `$2.6669` | `-7.15%` | `462,856` (`$4.17`) | `450,856` (`$4.06`) | `0` gas (floor-bound) |
| **`S1-20-160-V2` `CALL t=6`** | `6,824` (`6,796/28`) | `155,247` | `+8,025` | `293,120` | `$2.6381` | `-8.15%` | `457,736` (`$4.12`) | `445,736` (`$4.01`) | `0` gas (floor-bound) |
| **`S1-20-160-V2` `CALL t=8`** | `6,744` (`6,716/28`) | `154,359` | `+6,993` | `289,920` | `$2.6093` | `-9.15%` | `452,616` (`$4.07`) | `440,616` (`$3.97`) | `0` gas (floor-bound) |
| **`S1-20-160-V2` `REKEY 0x02`** | `7,068` (`7,025/43`) | `160,157` | `+8,701` | `302,430` | `$2.7219` | `-4.64%` | `473,352` (`$4.26`) | `461,352` (`$4.15`) | `0` gas (floor-bound) |
| **`S1-20-160-V2` `CALLREKEY 0x03`** | `7,164` (`7,102/62`) | `169,715` | `+1,105` | `305,700` | `$2.7513` | `-3.28%` | `479,496` (`$4.32`) | `467,496` (`$4.21`) | `0` gas (floor-bound) |
| **`S1-20-160-V2` `CARRY 0x04`** | `7,172` (`7,103/69`) | `160,251` | `+10,635` | `305,810` | `$2.7523` | — | `480,008` (`$4.32`) | `468,008` (`$4.21`) | `0` gas (floor-bound) |

The fused CALL fixture uses `m_auth = 121` and `121` in its two signatures. The proof size can vary within the existing wire format. CALLREKEY has the narrowest margin at `+1,105` gas.

### 2.4 Off-Chain CPU, RAM/RSS & Mobile Performance (Apple M1 Pro, Live Measurements) [U] / [E]

The historical table below uses **31 distinct messages** per signing row (median and p95 reported); verify uses **101 samples** (serial); peak RSS & memory footprint measured live with `/usr/bin/time -l`. The four v2 rows were re-measured for the `S = 1,215`, cap-3 revision. Cells marked † come from the earlier run and were not re-measured; this includes every RSS cell and the `S1-20-160` `ARMv8.2-SHA3` row. A verify cell with two values lists `CALL / REKEY`.

| Hash Engine | Profile | Keygen `1c / 4c / 8c` (ms) [U] | Sign `CALL 1c` med / p95 (ms) [U] | Sign `CALL 4c` med / p95 (ms) [U] | Sign `REKEY 4c` med (ms) [U] | Verify `CALL` (µs) [U] | Peak RSS / Footprint [U] | Mobile 2-Key Cold Rebuild Est. (A17/A18) [E] |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Keccak scalar (`main` ref) | `S1-20-160` | `13,073 / 3,370 / —` | `184.0 / —` (1 sample) | `49.3 / —` (1 sample) | `25.1` (1 sample) | `160.2` | — | `~6.7 s` (scalar) |
| **Keccak `ARMv8.2-SHA3 2×`** † | `S1-20-160` | **`4,794 / 1,262 / 862`** | `65.6 / 141.5` | **`17.29 / 36.39`** | `16.59` | `143.5` | `6.55 / 5.86 MiB` (combined) | `~2.5–3.2 s` (4c–6c) |
| **Keccak `ARMv8.2-SHA3 2×`** | **`S1-20-160-V2`** | **`4,506 / 1,174 / 762.3`** | `286.1 / 665.7` | **`75.97 / 175.21`** | **`61.22`** | **`54.79 / 54.92`** | `6.55 / 5.86 MiB` † | **`~2.5–3.2 s` (2 keys)** |
| SHA-256 v2 (`main` base) | `S1-20-160` | `1,191 / 306 / 265` | `18.3 / —` | `4.84 / —` | — | `20.7` | `3.13 / 2.42 MiB` (kg) | `~0.7–0.9 s` (2 keys) |
| SHA-256 v2 (`main` base) | `S1-20-160-D2` | `153.2 / 38.6 / 27.7` | `28.66 / 58.02` | `8.32 / 17.05` | — | `35.7` | `3.55 / 2.84 MiB` (full) | `~0.10 s` (2 keys) |
| **SHA-256 v2 + Streaming** | **`S1-20-160-V2-D2`** | **`623.4 / 161.5 / 104.3`** | `5.67 / 11.22` † | **`1.736 / 3.138`** | `2.12` † | **`42.1 / 41.6`** | `5.83 / 5.11 MiB` (full); `1.83 MiB` (root kg) † | **`~0.35–0.45 s` (2 keys)** |
| **SHA-256 v2 + Streaming** | **`S1-20-160-V2-D2C`** | **`306.4 / 79.7 / 47.3`** | `11.17 / 16.36` † | **`3.098 / 4.410`** | `3.61` † | **`41.5 / 41.4`** | `4.23 / 3.53 MiB` (full); `1.83 MiB` (root kg) † | **`~0.18–0.25 s` (2 keys)** |
| **SHA-256 v2 + Streaming** | **`S1-20-160-V2-SHA2`** | **`1,220 / 317.4 / 218.9`** | `145.7 / 411.0` † | **`34.92 / 89.21`** | **`32.00`** | **`15.71 / 15.83`** | `8.20 / 7.52 MiB` (full); `1.81 MiB` (root kg) † | **`~0.75–0.95 s` (2 keys)** |
| BLAKE3 NEON `4×` (`main` ref) | `S1-20-160` | `3,550 / 980 / —` | `68.3 / —` | `18.8 / —` | `8.3` | `82.6` | — | `~2.2–2.8 s` (2 keys) |
| BLAKE3 NEON `4×` (modeled) [E] | `S1-20-160-V2` | `~3,550 / ~980` (`h=15`) | `~270 / ~600` | `~75 / ~165` | `~70` | `~79` | `< 6 MiB` (streaming) | `~2.2–2.8 s` (2 keys) |

*Mobile estimation basis [E]:* Apple A17 Pro / A18 Pro ship the same `FEAT_SHA256` and `FEAT_SHA3` (`EOR3`/`RAX1`/`XAR`/`BCAX`) ISA with 2 P-cores + 4 E-cores (~`0.75×–0.90×` of M1 Pro 4c sustained throughput on 1–2 s bursts before thermal throttling). A 2-key recovery rebuild (`2 × 54.7M` Keccak-f for `S1-20-160-V2`) therefore completes in **`~2.5–3.2 s`** using `ARMv8.2-SHA3 2× NEON`, well inside smartphone UX budgets (`CONSTRAINTS.md §4`), compared with `~55–215 s` for `analysis/10`'s `h = 18` candidates.

---

## 3. Cryptographic Proofs & Composition Soundness [A]

### 3.1 Exact `O(k)` Closed-Form Octopus Node Count
For strictly ascending distinct leaf indices `0 <= x_0 < x_1 < ... < x_{k-1} < 2^H`, each adjacent pair `(x_i, x_{i+1})` merges in the binary tree at height `h_i = bit_length(x_i ^ x_{i+1})`. Merging eliminates `2` sibling nodes at level `h_i - 1` and `1` node on each of the `H - h_i` levels above it, saving `H - h_i + 2` nodes per merge. Subtracting from `k * H` gives:

```text
m_auth(x_0, ..., x_{k-1}) = H + 2 - 2*k + sum_{i=0}^{k-2} bit_length(x_i ^ x_{i+1})
```

Verified exhaustively across all `C(32, 4) = 35,960` sorted 4-tuples at `H = 5` against `octopus_distribution` and across random 11–15-tuples at `H = 15..18` in Python (`test_pors_s1_v2_unified_dp.py`). Rust checks an 18-bit fixture against the level-order fold and tests both sides of the 121-node cap. This cuts `ctrF` rejection work from `O(k * H)` tree-level allocation to `k - 1` `XOR` + `leading_zeros` instructions.

### 3.2 `S1-20-160-V2` (`d = 1`, `H = 18, k = 11, z = 2, m_max = 121, S = 1215`, top-digit cap 3) Soundness
1. **Non-overlapping 256-bit `H_msg` slice:** `z + k * H + h = 2 + 11 * 18 + 15 = 215 <= 256` bits. Bit offsets: `[0..2)` = `z`-tail zero check; `[2..200)` = eleven 18-bit PORS indices; `[200..215)` = 15-bit XMSS leaf index `leafIdx`. Zero overlap between `z`, indices, and `leafIdx`.
2. **No grinding bias on `m_max` or `WOTS+C`:**
   - The `m_max <= 121` Octopus cap and `z = 2` zero-tail check reject candidate `ctrF` values uniformly before any secret leaf is revealed; conditional on passing `ctrF`, the `k = 11` indices are drawn uniformly from `{subset S of [2^18] : |S| = 11, m_auth(S) <= 121}` and the security DP (`pors_s1_security_dp.py`) does **not** credit the `m_max` filter (`z_eff = z = 2`, conservative lower bound on security).
   - Strict ascending deduplication (`selectIndicesV2` writes ranked lanes and `planV2` requires each adjacent pair to be strictly increasing) prevents index collapse.
   - `WOTS+C` (`w = 64, L = 27, S = 1215`) enforces constant chain sum `sum(d_i) = S` on `D_w = H(ADRS_WOTS_DIGEST || porsRoot || ctrW)` with `ctrW` bound only to `porsRoot` and `ADRS` (containing `P, keyTag, paramId, leafIdx`). Changing any digit down forces another digit up, preserving one-wayness under `160`-bit preimage resistance (`25 * 6 + 2 * 5 = 160 >= 160` bits). The last two chains are short: the digest bits 99 and 105 are forced to one, so digits 25 and 26 lie in `32..63`, and each chain runs only steps `32..62`.
   - The top-digit cap rejects `D_w` with more than 3 digits equal to 63. Such chains need no verifier step, so the cap bounds the zero-step slots at 3 and leaves `486` executed steps. The acceptance probability is `mixed_capped_sum_prob((64,) * 25 + (32,) * 2, 1215 - 64, 3)`, which gives `E[ctrW] = 166,374` (truncated). The Rust reference, both off-chain engines and the EVM verifier (`topDigitCap`, `paramId = 8` only) apply the same predicate over all 27 digits.
3. **2-Block `mu` Exact L0 STARK AIR Accounting:**
   - The common prefix is `42 (P + ADRS) + 20 (root) + 16 (R) + 28 (chain and account) = 106 B`. `CALL` absorbs `154 + |data| <= 271 B` for up to 117 data bytes. `REKEY` absorbs `206 B`. `CALLREKEY` and `CARRY` absorb `262 + |data|` bytes, so their two-block limit is 9 data bytes. Keccak padding requires `1 + floor(bytes / 136)` blocks, including at exact rate multiples.
   - The worst-case L0 slot count is `2 (mu) + 1 (H_msg) + 11 (PORS leaves) + 121 (unpaired parents) + 10 (paired merges) + 1 (D_w) + 486 (WOTS steps) + 3 (zero-step slots) + 5 (WOTS PK compression) + 15 (XMSS) = 655`. The 3 skip slots reserve trace space and do not execute Keccak. At 118 CALL data bytes or 10 CALLREKEY/CARRY data bytes the count reaches 656. See `l0_stark_slots_for_action()`.
4. **Scope of the `w = 128, L = 23` comparison.** The unified profile code supports only `w = 64`. The separate test evaluates expected trials at `S = 2,321` for `w = 128`. That single point does not establish a minimum sum for either the execution budget or the AIR limit, or prove a unique optimum.

### 3.3 `d = 2` Hypertree Composition Soundness (`S1-20-160-V2-D2` & `S1-20-160-V2-D2C`)
The following discussion combines design assumptions with the structural checks in `composition_soundness_checks()` in [`pors_s1_v2_unified_dp.py`](../scripts/pors_s1_v2_unified_dp.py).
1. **Randomizer binding:** `R = PRF_R(B0 || ADRS || sk_seed || action_type || root || fields)[0..16]` is absorbed into `mu = H(B0 || ADRS_MU || root || R || fields)` before any `ctrF` or `ctrW` search, binding `mu` to the full message and preventing offline birthday collisions across `Q = 65,536` signatures.
2. **Disjoint `H_msg` bit slices:**
   - `V2-D2`: `z + k*H + h = 4 + 15*15 + 20 = 249 <= 256` bits.
   - `V2-D2C`: `z + k*H + h = 6 + 13*16 + 20 = 234 <= 256` bits.
3. **Injective `instance` & strict layer separation:** `ADRS` carries explicit 1-byte `layer` (`0` = bottom XMSS trees signing PORS roots; `1` = top XMSS tree signing bottom tree roots) and 4-byte `instance = (tree << h_bot) | leaf` (`h = 20 <= 32`). Because `leaf < 2^{h_bot}`, `(tree, leaf) -> instance` is bijective; no `layer = 0` WOTS+C key or XMSS node can replay at `layer = 1` or across subtrees `tree != tree'`.
4. **Deterministic child root:** Given `(B0, sk_seed, tree)`, the bottom XMSS subtree root `bot_root(tree)` is uniquely determined by its `2^{h_bot}` deterministic WOTS+C public keys (`layer = 0, instance = (tree << h_bot) | leaf`). The top-layer WOTS+C signature at `(layer = 1, instance = tree)` signs `bot_root(tree)` with its own domain-separated `ADRS_WOTS_DIGEST(layer = 1, instance = tree, ctrW_top)`.
5. **Exact `h = 20, Q = 65,536` DP (closing `[D]` from `main`):** Exact multinomial/Poisson-DP evaluation at `h = 20, Q = 65,536` (same load `Q / 2^h = 1/16`) confirms `160.00 / 80.00` at `1×Q`, `153.49 / 153.39` at `4×Q`, and `147.89 / 148.34` at `8×Q` — well above `128` classical bits even under `8×` restore overuse (`524,288` signatures).
6. **24-bit `ctrW` per layer.** Both profiles use 25 full and 2 short chains. The packed sum `S = 882` is modal: the effective sum over the digit ranges `25 × [0, 63] + 2 × [0, 31]` is `818`, and the mean is `818.5`. `E[ctrW] = 1 / mixed_capped_sum_prob((64,) * 25 + (32,) * 2, 818)` is about `235`. The unit test bounds it below `236.1`, so the upper bound `exp(-2^24 / E[ctrW])` is below `10^-30,800` per layer, and below `2 × 10^-30,800` for either of the two layers.

---

## 4. `CONSTRAINTS.md` Compliance Matrix

| `CONSTRAINTS.md` Requirement | `S1-20-160-V2` (Core EVM + L0 + Mobile) | `S1-20-160-V2-D2` / `V2-D2C` (Off-Chain `d=2`) | Verification Source |
| --- | --- | --- | --- |
| **§1.1** `2-of-3` / `2-of-4` symmetric keys, identical format/authority | **PASS** — 4 identical `paramId = 8` slots, zero roles/tiers | **PASS** — identical symmetric key format | `PorsS1Account.sol`, `PorsS1V2.t.sol` |
| **§1.2** Min 2 real signatures on every state-changing op (no fast lane/delays) | **PASS** — `CALL`, `REKEY`, `CALLREKEY`, `CARRY` require 2 distinct keys | **PASS** — same 2-of-4 wire semantics | `PorsS1Account.sol`, `PorsS1V2.t.sol` |
| **§1.3** Individual keys only (no MPC/DKG), single user confirmation | **PASS** | **PASS** | `SPEC.md`, `rust/src/lib.rs` |
| **§2.1** Same chain-agnostic `CREATE2` address on all EVM chains | **PASS** — `P = keccak256("CALSHRINCS:P" \|\| factory \|\| birthSalt)[0..20]` | **PASS** — identical Keccak-256 `P` derivation | `PorsS1V2.t.sol::test_v2_factoryCreate2AndInvalidParamRejection` |
| **§2.2** Sign-once multichain `REKEY` (no per-chain maintenance signing) | **PASS** — `0x02 / 0x03 / 0x04` chain-agnostic `REKEY` verified live | **PASS** — chain-agnostic `REKEY` verified | `PorsS1V2.t.sol`, `bench_v2_anvil.py` |
| **§2.3** Core contract immutability (no mandatory upgrades) | **PASS** — immutable `PorsS1Account`, optional permissionless `XmssCache` | N/A (off-chain track) | `PorsS1Account.sol` |
| **§3.1–3.4** Safe under iCloud backup restore + pending/reorged tx + dishonest RPC, `>= 128b` classical, zero TTP, zero OS lock-in | **PASS** — stateless `160.00b` (`1×Q`), `153.50b` (`4×Q`), `149.00b` (`8×Q`), `129.89b` (`r=8`) | **PASS** — stateless `Q=65,536`, `160.00b` (`1×Q`), `153.49/153.39b` (`4×Q`), `147.89/148.34b` (`8×Q`) | `pors_s1_v2_unified_dp.py` |
| **§4.1** PQ hash-based with exact `r=1,2,4,8,16` bounds + lifetime budget | **PASS** — exact `Fraction` DP in §2.1 & §2.2 | **PASS** — exact `Fraction` DP in §2.1 & §2.2 | `test_pors_s1_v2_unified_dp.py` (19 tests) |
| **§4.2** EVM Prague == Osaka, `solc 0.8.28`, `via_ir=false`, `<= 24,576 B`, `0 CLZ`, EIP-7623 + 7976/8141/8563 + USD | **PASS** — `18,951 B` Account / `20,493 B` Factory (`4,246,051` deploy gas), `0 CLZ`, live Anvil Prague == Osaka receipts (`289,920` gas `t=8`, `302,720` gas `t=0`, `CALLREKEY +1,105` floor headroom) | **Off-chain track** (`d=2` SHA-256 v2; not deployed on EVM L1 due to `~537k` Keccak gas) | `check_runtime.py`, `forge test`, `bench_v2_anvil.py` |
| **§4.3** Practical smartphone keygen, signing, RAM/cache | **PASS** — `762.3 ms` 8c M1 Pro (`~2.5–3.2 s` 2-key phone), `75.97 ms` sign 4c, `6.55 MiB` RSS | **PASS** — `47–104 ms` 8c keygen, `1.74–3.10 ms` sign 4c (`3.14–4.41 ms` p95), `4.2–5.8 MiB` RSS | `offchain-v2-bench` + `/usr/bin/time -l` |
| **§4.4–4.5** Zero proprietary backend / zero mandatory bundler / MIT license | **PASS** — MIT SPDX everywhere, direct tx tested on Anvil | **PASS** — MIT SPDX, zero external Rust deps | `check_pors_s1_hygiene.py` |

*Track boundary note:* `S1-20-160-V2` (`paramId = 8`, Keccak-256 on EVM / pluggable SHA-256 or BLAKE3 off-chain) is the **recommended core unified profile**. `S1-20-160-V2-D2` and `S1-20-160-V2-D2C` belong to the **off-chain / high-budget (`Q = 65,536`) single-block SHA-256 track** (not EVM L1, since two WOTS+C layers push L1 gas above 530k). No relaxed or single-sig experimental variant was needed or recommended.

---

## 5. Iterative Optimization Log & Stop-Rule Proof

**Stop Rule:** Stop when 3 consecutive optimization iterations each yield `< 2%` net improvement across primary metrics (on-chain gas/bytes, off-chain keygen/sign/verify latency, signature size, or security-per-byte efficiency), or hit a proven hard boundary.

| Round / Iter | Hypothesis & Change | Measured Delta vs Previous Best | Decision | Consecutive `< 2%` Count |
| --- | --- | --- | --- | ---: |
| **Round 1** | Co-design `(H, k, z, m_max, S)` at `h = 15` (`Q = 2,048`) to fit 2-block `mu` `655`-slot L0 AIR while minimizing bytes & improving `4×/8×Q` security; sample `w=128` grinding cost; design `d=2` modal `S = 850` (`h=14+6`, `13+7`). | `S1-20-160-V2`: `-220 B` (`-5.91%`) vs v1 `3,723 B`; L0 slots `688 -> 655` (`-4.80%`, now fits `2^14` AIR); `ctrW` exhaustion `1.56e-5 -> 3.62e-9` (`4,300×` safer); `8×Q` security `+1.23 b`. `V2-D2`: `E[ctrW]` `340,022 -> 242` (`-99.93%`). | **KEPT** | `0 / 3` |
| **Round 2a** | Naive level-by-level `octopusV2` + `runChains` loop in `PorsS1Account.sol`. | `Trace E = 248,349` (`+97,956` gas, broke EIP-7623 floor by `+89k` gas). | **DISCARDED** | — |
| **Round 2b** | Depth-first planned `planV2`/`octopusV2`/`climb20` (`H=18`) + 11-lane 20-bit SWAR rank-sort (`selectIndicesV2`) + hybrid 4/8-step suffix table (`chain0..63`) in `PorsS1Account.sol` + Rust ref KATs. | Live Anvil Prague == Osaka: `CALL t=0` **`299,430` gas** (`-6.17%` vs `main` `319,130`), `CALL t=8` **`286,630` gas** (`-10.18%` vs `main`, **`-2.93%`** vs S1-20-160 m125 `295,280`), `Trace E` `-94,911` gas vs 2a; `PorsS1Account` **`-3,263 B` (`-14.30%`)**, `PorsS1Factory` **`-3,257 B` (`-13.37%`)**. | **KEPT** | `0 / 3` |
| **Round 3** | Streaming Octopus (`O(H)` ~1.5 KB stack) + `O(k)` closed-form `auth_count` + `ARMv8.2-SHA3 2× NEON` Keccak-f[1600] + EVM-compatible 2-lane Keccak engine + `V2-D2` / `V2-D2C` in `offchain-v2-bench`. | Keccak `S1-20-160-V2` keygen **`-65.1%`** (`3,370 -> 1,177 ms` 4c; `1,003 ms` 8c); `V2-D2` SHA-256 4c sign CALL **`-76.6%` median** (`8.32 -> 1.95 ms`), **`-80.8%` p95** (`17.05 -> 3.28 ms`); `H=18` peak RSS kept at `6.55–8.20 MiB`. | **KEPT** | `0 / 3` |
| **Round 4 (Iter A)** | Precomputed `[u64; 25]` base Keccak states in `wots_pk_pair`, `ctrF` grind (with zero-copy `z`-tail reject before `squeeze32`), and `ctrW` grind in `keccak.rs` / `keccak_evm.rs`. | Live 31-msg benchmark: `S1-20-160-V2` keygen 8c `1,003 -> 871.3 ms` (**`-13.1%`**), sign CALL 4c `108.5 -> 99.97 ms` (**`-7.85%`**), sign REKEY 4c `102.6 -> 90.28 ms` (**`-12.0%`**); `S1-20-160` keygen 8c `945 -> 861.8 ms` (**`-8.8%`**). | **KEPT** | `0 / 3` |
| **Round 5 (Stop-Probe 1)** | Tighten Octopus cap `m_max = 121 -> 120` on `S1-20-160-V2`. | Max sig `-20 B` (**`-0.57%`**), modeled `t=8` gas `289,216 -> 287,621` (**`-0.55%`**, `< 2%`), while `E[ctrF]` jumps `2,013,599 -> 3,486,652` (`+73.2%` signing latency). | **DISCARDED** (`< 2%`) | **`1 / 3`** |
| **Round 6 (Stop-Probe 2)** | Push `H = 18 -> 19` (`k = 10, z = 3, m_max = 121 / 120`, `h = 15`). | Max sig `-20 B / -40 B` (**`-0.57% / -1.14%`**), modeled `t=8` gas **`-0.55% / -1.10%`** (`< 2%`), while PORS tree doubles `786k -> 1.57M` hashes (`+100%` fixed sign cost) and `r=2` / `4×Q` security regresses (`155.32 -> 153.71`, `153.50 -> 153.21`). | **DISCARDED** (`< 2%`) | **`2 / 3`** |
| **Round 7 (Stop-Probe 3)** | Further EVM `Trace E` optimization + deeper `t = 9` XMSS cache (`512` nodes = `10,240 B`, `~9M` deploy gas). | **Hard proven EIP-7623 boundary:** `CALL t=0..8`, `REKEY 0x02`, and `CARRY 0x04` are all floor-bound (`E <= 6T` by `+3,658..+13,620` gas), so **any** `Trace E` reduction yields **`0.00%`** gas gain (`<= 0.85%` max theoretical on `0x03`, `2,593 / 305,693`). Increasing cache to `t = 9` saves only `40 B` = `-1,600` gas (**`-0.56%`**, `< 2%`) while doubling cache deployment cost. | **DISCARDED** (`< 2%`, hard boundary) | **`3 / 3` -> STOP** |

Three consecutive optimization iterations (Rounds 5, 6, and 7) each yielded strictly `< 2%` net improvement (`-0.55%`, `-1.10%`, `-0.56% / 0.00%`) for the modeled or measured workloads. The selected profile uses `655 / 655` L0 AIR slots for two-block messages.

---

## 6. Open Cryptographic Assumptions & Security Notes

1. **Random-oracle / preimage modeling:** As in `SPEC.md`, the `160`-bit classical / `80`-bit Grover bounds assume Keccak-256 (and SHA-256 / BLAKE3 for off-chain instantiations) behave as ideal pseudorandom/one-way functions with domain separation via `P || ADRS` (EVM) or `B0 || ADRS` (SHA-256 v2).
2. **Conservative `m_max` accounting:** Neither `S1-20-160-V2` nor `V2-D2`/`V2-D2C` takes security credit for the `m_max` Octopus filter; tightening the formal reduction for `m_max`-conditioned PORS+FP subsets could only increase (never decrease) the security margin.
3. **24-bit `ctrW` exhaustion tail.** The model gives `≈ 1.61e-44` per instance for `S1-20-160-V2` (`S = 1,215`, top-digit cap 3) and `< 1e-30800` per layer for `V2-D2` and `V2-D2C` (packed `S = 882`). If any required layer exhausts the search, the signer MUST return `WotsGrindExhausted` and end the operation without emitting a signature. The signer MUST NOT skip to another XMSS leaf, retry with a different `ctrF`, reroll `R`, or wrap or extend a counter space. The caller aborts the signing request and handles key rotation separately as needed. [Deterministic signing](../SPEC.md#101-randomizer-and-first-success-counters) · [Counter exhaustion model](../SPEC.md#134-counter-exhaustion-model) · [Wallet response](../THREAT_MODEL.md#412-adv11-signer-counter-exhaustion)
4. **`paramId` namespace note:** In the canonical EVM/Rust reference (`PorsS1Account.sol`, `rust/src/params.rs`), `paramId = 8` is assigned to `S1-20-160-V2`. In the standalone `offchain-v2-bench` crate, `paramId = 8` was already bound to `S1-20-160-D2` on `main`, so the new off-chain profiles use `9` (`S1-20-160-V2-D2`), `10` (`S1-20-160-V2-D2C`), and `11` (`S1-20-160-V2-SHA2`) to preserve existing `offchain-v2-bench` KAT compatibility.
5. **Unaudited research code:** Neither the Solidity verifier (`PorsS1Account.sol`) nor the `ARMv8.2-SHA3` / `ARMv8 SHA2` assembly intrinsics have undergone an external cryptographic or smart-contract audit.

---

## 7. Exact Reproduction Commands & Verified Outputs

Run from the repository root:

```sh
# 1. Python suite and the existing parameter checks
python3 -B -m pytest -q scripts
PYTHONPATH=scripts python3 -B -m unittest scripts/test_pors_s1_v2_unified_dp.py -v
PYTHONPATH=scripts python3 -B scripts/pors_s1_v2_unified_dp.py
ruff check --no-cache scripts/pors_s1_v2_unified_dp.py \
  scripts/test_pors_s1_v2_unified_dp.py contracts/bench_v2_anvil.py

# 2. Safe Rust reference crate and deterministic V2 fixtures
(cd rust && cargo test --offline --release && \
  cargo clippy --offline --all-targets -- -D warnings && cargo fmt --check && \
  cargo run --offline --release -- --gen-v2-kats target/v2.json && \
  cmp target/v2.json ../vectors/pors_s1_v2_kats.json)

# 3. EVM contracts, runtime parity and Anvil receipt checks
(cd contracts && \
  forge build --offline && \
  FOUNDRY_CONFIG=foundry.osaka.toml forge build --offline --out out-osaka --cache-path cache-osaka && \
  python3 -B check_runtime.py && \
  forge test --offline --summary && \
  FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --out out-osaka --cache-path cache-osaka --summary)
(cd contracts && python3 -B bench_v2_anvil.py)
(cd contracts && python3 -B bench_anvil.py --no-build)

# 4. Off-chain v2 engine
(cd offchain-v2-bench && \
  cargo test --offline --release && \
  cargo clippy --offline --all-targets -- -D warnings && \
  cargo fmt --check && \
  cargo build --offline --release)
bin=offchain-v2-bench/target/release/pors-s1-offchain-v2-bench
"$bin" --keccak --messages 45 --verify 101 --cold 1 S1-20-160-V2
for profile in V2-SHA2 V2-D2 V2-D2C; do
  "$bin" --messages 45 --verify 101 --cold 1 "S1-20-160-$profile"
done

# 5. Repository hygiene gate
python3 -B scripts/check_pors_s1_hygiene.py
```
