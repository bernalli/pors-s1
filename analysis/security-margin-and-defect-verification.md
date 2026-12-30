# PORS-S1 Security Margin Optimality Proof & Full-Stack Defect Verification

- **Evaluated baseline:** Pre-release implementation.
- **Integrated candidate verification:** All `12/12` checks PASS (`66/66` Forge Prague & Osaka, `20/20` Osaka artifacts `<= 24,576 B`, `0 B` EVM diff `9,777 B / 10,309 B / 229 B`, live Anvil V2 + `58/58` V1 `0` regressions, `37 + 75 + 15 + 18` Rust, `12/12` Swift, `320` pytest / `1,433` subtests, `11/11` cross-language KATs, `2/2` zero-tail mutation ablation RED, `gitleaks` clean, hygiene PASS).
- **Parameter study outcome:** Exhaustive arbitrary-precision dynamic programming across **69,856** feasible configurations (`3,006` WOTS+C digit-sum/cap designs, `8,026` single-layer `d = 1` tuples, `32,522` two-layer `S1-20-160-V2-D2` tuples, and `26,302` two-layer `S1-20-160-V2-D2C` tuples) proves that **zero strictly dominating security-margin upgrades exist** within the hard signature-size, L1 gas/EIP-7623-floor, L0 STARK `655`-slot, off-chain latency/RSS, and `CONSTRAINTS.md` constraints. All four sealed profile parameter sets (`S1-20-160-V2`, `S1-20-160-V2-SHA2`, `S1-20-160-V2-D2`, `S1-20-160-V2-D2C`) remain unchanged.
- **Implementation audit outcome:** **`defects_consolidated = 6` (`2 P0, 4 P1, 0 P2`)**. All deployed EVM contracts (`PorsS1Account.sol`, `PorsS1Factory.sol`, `PorsS1XmssCache.sol`), inline Yul kernels, and ARMv8.2-SHA3 / ARMv8-SHA2 inline assembly kernels verified sound on all canonical profiles. Six consolidated implementation and verification-harness remediations (`B-01` through `B-06`) cover the Rust parallel worker pool (`offchain-v2-bench/src/parallel.rs`), the Swift benchmark core (`PorsS1BenchCore`), the Rust reference crate (`pors-s1`), the `keccak_evm` / `sha256` / CLI layers of `pors-s1-offchain-v2-bench`, and the EVM zero-tail / Anvil harness test coverage, with zero parameter changes and zero EVM bytecode or gas regression. Final post-integration verification results appear in §4.
- **Later account change:** This report is a snapshot of the integrated candidate. It did not identify that a cache contract destroyed under EIP-6780 could be replaced through `CREATE2` with different nodes after activation. The account now pins `EXTCODEHASH(cacheAddr)` in storage slot `5` at activation and checks it on every cached `0x01`–`0x04` operation. The defect counts, the statements that the contracts are sound and unmodified, and the outputs in §§1.1, 1.2, 3, and 4 describe the snapshot. §1.4 gives the EVM values measured with the pin.

---

## 1. Baseline Reproduction & Post-Fix Non-Regression

PORS-S1 is a platform-agnostic few-time and hypertree hash-based signature and 2-of-4 threshold key-rotation scheme built from unpartitioned PORS+FP with Octopus level-order multiproofs, constant-sum mixed-radix WOTS+C chains, and fixed-height XMSS trees. The tables below record measurements on two evaluated targets: Ethereum L1 EVM (`solc 0.8.28`, Prague and Osaka hardforks, isolated Forge traces and live Anvil receipts) and Apple M1 Pro (`aarch64-apple-darwin`, ARMv8.2-SHA3 2-lane/5-lane NEON and ARMv8-SHA2 4-lane/18-lane engines).

### 1.1 EVM Bytecode, Creation Size, Deployment Gas, and Fork Identity

All EVM contracts were compiled from scratch on both Prague and Osaka (`solc 0.8.28`, `optimizer_runs = 10,000`, `via_ir = false`). No production `.sol` file was modified; integrated candidate bytecode and deploy gas reproduced the baseline bit-for-bit (SHA-256 `caf0f270c8c9f9c4`, `823e1412ff2088fe`, `df4abf9883a5ba9f`).

| Contract | Runtime (B) | Creation (B) | EIP-170 Headroom (`24,576 - B`) | Deploy / Call Gas (Live Anvil) | Decoded `CLZ` | `Prague == Osaka` Runtime | Baseline vs Integrated |
| --- | ---: | ---: | ---: | ---: | ---: | :---: | :---: |
| `PorsS1Account` | `9,777` | `10,076` | `14,799` | `2,261,827` | `0` | Exact match | `0 B / 0 gas` (SHA-256 `caf0f270c8c9f9c4`) |
| `PorsS1Factory` | `10,309` | `10,337` | `14,267` | — | `0` | Exact match | `0 B / 0 gas` (SHA-256 `823e1412ff2088fe`) |
| `PorsS1XmssCache` (deployer) | `229` | `256` | `24,347` | `102,961` | `0` | Exact match | `0 B / 0 gas` (SHA-256 `df4abf9883a5ba9f`) |
| `PorsS1XmssCache.deploy(t=4)` (`1,280 B` nodes) | `1,282` | `1,292` | `23,294` | `334,545` | `0` | Exact match | `0 B / 0 gas` |
| `PorsS1XmssCache.deploy(t=6)` (`5,120 B` nodes) | `5,122` | `5,132` | `19,454` | `1,166,925` | `0` | Exact match | `0 B / 0 gas` |
| `PorsS1XmssCache.deploy(t=8)` (`20,480 B` nodes) | `20,482` | `20,492` | `4,094` | `4,497,979` | `0` | Exact match | `0 B / 0 gas` |
| Compiled artifacts (20 total: contracts + test suites incl. `PorsS1ZeroTailTest` `13,460 B`) | max `24,365` | — | min `211` (`20/20 <= 24,576`) | — | `0` | `20/20` identical | PASS (`20/20 <= 24,576 B`) |

### 1.2 EVM Signed & Cache Operations (`S1-20-160-V2`, `paramId = 8`, Prague == Osaka)

Notation follows EIP-7623: `N` is total calldata bytes, `Z` is zero calldata bytes, `T = 4N - 3Z` is standard calldata tokens, `E` is isolated execution gas (`Trace E`), `6T - E` is EIP-7623 floor headroom (`E <= 6T` implies `gasUsed = 21,000 + 10T`), USD assumes `3 gwei` and `$3,000/ETH` (`1 gas = $0.000009`), Uniform `64 gas/B` (EIP-7976) is `21,000 + max(4T + E, 64N)`, and the `EIP-8141` frame-floor proxy is `9,000 + 64N`. Every cell reproduced the sealed baseline identically on both Prague and Osaka.

| Operation | `N` (B) | `Z` (B) | `T = 4N - 3Z` | `Trace E` | `6T` | Headroom `6T - E` | Floor Binds | Anvil `gasUsed` | USD (`3 gwei`, `$3k`) | Uniform `64 gas/B` (USD) | `EIP-8141` Proxy (USD) | `EIP-8563` Sensitivity |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | --- |
| `CALL 0x01 (t=0)` | `7,064` | `28` | `28,172` | `148,213` | `169,032` | `+20,819` | `YES` | `302,720` | `$2.7245` | `473,096` (`$4.2579`) | `461,096` (`$4.1499`) | `0 gas` (`0.00%`, floor-bound) |
| `CALL 0x01 (t=4)` | `6,904` | `28` | `27,532` | `150,166` | `165,192` | `+15,026` | `YES` | `296,320` | `$2.6669` | `462,856` (`$4.1657`) | `450,856` (`$4.0577`) | `0 gas` (`0.00%`, floor-bound) |
| `CALL 0x01 (t=6)` | `6,824` | `28` | `27,212` | `149,610` | `163,272` | `+13,662` | `YES` | `293,120` | `$2.6381` | `457,736` (`$4.1196`) | `445,736` (`$4.0116`) | `0 gas` (`0.00%`, floor-bound) |
| `CALL 0x01 (t=8)` | `6,744` | `28` | `26,892` | `149,054` | `161,352` | `+12,298` | `YES` | `289,920` | `$2.6093` | `452,616` (`$4.0735`) | `440,616` (`$3.9655`) | `0 gas` (`0.00%`, floor-bound) |
| `REKEY 0x02 (t=0)` | `7,068` | `43` | `28,143` | `155,924` | `168,858` | `+12,934` | `YES` | `302,430` | `$2.7219` | `473,352` (`$4.2602`) | `461,352` (`$4.1522`) | `0 gas` (`0.00%`, floor-bound) |
| `CALLREKEY 0x03 (t=0)` | `7,164` | `62` | `28,470` | `165,191` | `170,820` | `+5,629` | `YES` | `305,700` | `$2.7513` | `479,496` (`$4.3155`) | `467,496` (`$4.2075`) | `0 gas` (`0.00%`, floor-bound) |
| `CARRY 0x04 (t=0)` | `7,172` | `69` | `28,481` | `155,704` | `170,886` | `+15,182` | `YES` | `305,810` | `$2.7523` | `480,008` (`$4.3201`) | `468,008` (`$4.2121`) | `0 gas` (`0.00%`, floor-bound) |
| `ACTIVATE 0x05 (t=4)` | `21` | `0` | `84` | `23,378` | `504` | `-22,874` | `NO` (unsigned) | `44,714` | `$0.4024` | `44,714` (`$0.4024`) | `23,378 + S` | `-60 * dK` (`60` Keccaks) |
| `ACTIVATE 0x05 (t=6)` | `21` | `0` | `84` | `41,317` | `504` | `-40,813` | `NO` (unsigned) | `62,653` | `$0.5639` | `62,653` (`$0.5639`) | `41,317 + S` | `-252 * dK` (`252` Keccaks) |
| `ACTIVATE 0x05 (t=8)` | `21` | `0` | `84` | `114,081` | `504` | `-113,577` | `NO` (unsigned) | `135,417` | `$1.2188` | `135,417` (`$1.2188`) | `114,081 + S` | `-1,020 * dK` (`1,020` Keccaks) |

All `7 / 7` signed operations are strictly EIP-7623 floor-bound (`+5,629` to `+20,819` execution-gas headroom), so any reduction in `KECCAK256` gas pricing under `EIP-8563` leaves signed transaction receipts completely unchanged under EIP-7623, EIP-7976 (`64 gas/B`), and EIP-8141 (`9,000 + 64N`), while reducing one-time permissionless `0x05` cache activation linearly with the `60 / 252 / 1,020` root-authentication hashes (`dK` gas saved per 82-byte `KECCAK256` call).

### 1.3 M1 Pro Off-Chain Performance & Memory (Baseline vs Individual Component Runs vs Integrated Candidate)

Benchmarks were run with `--messages 45 --verify 101 --cold 1` under `/usr/bin/time -l` on Apple M1 Pro (`macos / aarch64`). Pre-fix reproduction took the median across 3 independent runs; component post-fix rows show the verified single-fix measurements prior to full consolidation. Minor host `ru_maxrss` differences (`0.0–1.5 MiB`) reflect macOS dyld shared-page accounting across OS versions while deterministic tree-cache allocations (`0 B`, `1,310,680 B`, `655,320 B`, `327,640 B`) and hash block counts remain identical.

| Target Profile & KAT Root | Stage | Keygen `1 / 4 / 8`w (ms) | `sign_call` `4`w `p50 / p95` (ms) | `sign_rekey` `4`w `p50 / p95` (ms) | Verify `call / rekey` `p50` (µs) | Restore `full / 512K / 64K` (ms) | Peak RSS / Footprint (MiB) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `S1-20-160-V2` (`82a681a91b17b692662850078a20bbb3cd735f03`) | Reference baseline | `3,446.4 / 895.4 / 583.9` | `29.40 / 77.09` | — | `46.58 / 46.38` | — | `5.70` / — |
| `S1-20-160-V2` (`54,722,559` Keccak-f) | Reproduced pre-fix (3x med) | `3,481.1 / 899.6 / 657.3` | `31.17 / 75.90` | `44.23 / 109.76` | `47.13 / 46.88` | — | `6.12 / 5.20` |
| `S1-20-160-V2` (`54,722,559` Keccak-f) | Pre-merge component fix (`B-02..B-05` set) | `3,468.6 / 892.3 / 584.6` | `29.58 / 75.73` | `44.21 / 109.21` | `46.92 / 46.75` | — | `6.30 / 5.39` |
| `S1-20-160-V2` (`54,722,559` Keccak-f) | Pre-merge component fix (`B-01` parallel pool, 3x med) | `3,493.4 / 941.0 / 705.3` | `30.73 / 77.68` | — | `46.88 / 46.92` | — | `6.20` / — |
| `S1-20-160-V2` (`54,722,559` Keccak-f) | Integrated candidate (3x med) | `3,425.2 / 895.6 / 587.5` | `29.57 / 75.99` | `44.05 / 111.00` | `46.54 / 46.42` | — | `5.98` / — |
| `S1-20-160-V2-SHA2` (`93b15d9d7935e5d528cbf5a283e094243c138af6`) | Reference baseline | `987.9 / 259.2 / 162.5` | `12.96 / 38.36` | — | `14.50 / 14.54` | `0.909 / 0.192 / 0.028` | `7.28` / — |
| `S1-20-160-V2-SHA2` (`54,853,632` SHA-256 blk) | Reproduced pre-fix (3x med) | `1,007.5 / 260.7 / 203.1` | `12.93 / 38.24` | `11.81 / 42.67` | `15.21 / 14.92` | `0.881 / 0.189 / 0.028` | `8.80 / 7.80` (min `7.20`) |
| `S1-20-160-V2-SHA2` (`54,853,632` SHA-256 blk) | Pre-merge component fix (`B-02..B-05` set) | `988.1 / 259.0 / 164.3` | `12.93 / 39.64` | `11.75 / 40.32` | `14.83 / 14.25` | `0.883 / 0.186 / 0.028` | `7.17 / 6.17` |
| `S1-20-160-V2-SHA2` (`54,853,632` SHA-256 blk) | Pre-merge component fix (`B-01` parallel pool, 3x med) | `1,006.8 / 265.8 / 184.7` | `14.01 / 39.86` | — | `14.62 / 14.88` | `0.977 / 0.212 / 0.028` | `7.25` / — |
| `S1-20-160-V2-SHA2` (`54,853,632` SHA-256 blk) | Integrated candidate (3x med) | `991.5 / 259.6 / 168.1` | `12.98 / 38.31` | `11.80 / 40.79` | `14.38 / 14.58` | `0.862 / 0.187 / 0.033` | `7.89` / — |
| `S1-20-160-V2-D2` (`55c0cb8cb24868c2d891ae0e890d2aa2777af6cd`) | Reference baseline | `493.2 / 129.7 / 84.8` | `1.455 / 2.849` | — | `36.63 / 36.63` | `0.449 / 0.185 / 0.027` | `5.75` / — |
| `S1-20-160-V2-D2` (`27,426,816` SHA-256 blk) | Reproduced pre-fix (3x med) | `504.8 / 129.7 / 90.1` | `1.504 / 2.866` | `1.569 / 3.457` | `37.88 / 38.46` | `0.477 / 0.190 / 0.027` | `5.77 / 4.74` |
| `S1-20-160-V2-D2` (`27,426,816` SHA-256 blk) | Pre-merge component fix (`B-02..B-05` set) | `497.9 / 131.2 / 94.3` | `1.446 / 2.867` | `1.526 / 3.322` | `37.96 / 37.67` | `0.481 / 0.194 / 0.026` | `5.73 / 4.72` |
| `S1-20-160-V2-D2` (`27,426,816` SHA-256 blk) | Pre-merge component fix (`B-01` parallel pool, 3x med) | `503.6 / 130.3 / 98.6` | `1.450 / 2.960` | — | `37.92 / 37.88` | `0.501 / 0.203 / 0.032` | `5.80` / — |
| `S1-20-160-V2-D2` (`27,426,816` SHA-256 blk) | Integrated candidate (3x med) | `493.4 / 130.0 / 84.1` | `1.497 / 2.931` | `1.542 / 3.376` | `36.71 / 37.13` | `0.472 / 0.188 / 0.029` | `5.55` / — |
| `S1-20-160-V2-D2C` (`b359829703bb1f4ba18c35ab1433f3be7b7be3b5`) | Reference baseline | `247.7 / 65.2 / 41.0` | `2.728 / 4.709` | — | `36.46 / 36.42` | `0.280 / — / 0.032` | `4.44` / — |
| `S1-20-160-V2-D2C` (`13,713,408` SHA-256 blk) | Reproduced pre-fix (3x med) | `251.8 / 65.2 / 44.2` | `2.771 / 4.762` | `2.607 / 4.140` | `37.17 / 37.54` | `0.251 / — / 0.028` | `4.44 / 3.44` |
| `S1-20-160-V2-D2C` (`13,713,408` SHA-256 blk) | Pre-merge component fix (`B-02..B-05` set) | `244.3 / 64.9 / 42.1` | `2.805 / 4.676` | `2.599 / 3.812` | `39.00 / 37.54` | `0.256 / — / 0.033` | `4.47 / 3.47` |
| `S1-20-160-V2-D2C` (`13,713,408` SHA-256 blk) | Pre-merge component fix (`B-01` parallel pool, 3x med) | `254.8 / 65.7 / 45.4` | `2.740 / 4.698` | — | `37.50 / 37.50` | `0.268 / — / 0.031` | `4.48` / — |
| `S1-20-160-V2-D2C` (`13,713,408` SHA-256 blk) | Integrated candidate (3x med) | `247.3 / 65.4 / 41.1` | `2.713 / 4.688` | `2.572 / 3.463` | `36.67 / 36.75` | `0.254 / — / 0.027` | `4.69` / — |

**Note on `B-01` parallel-pool timing:** During the standalone `B-01` 3x benchmark window, macOS Spotlight indexing (`mds` at ~84% CPU, `mds_stores`/`mdsync`/`mdworker_shared` at ~65% combined) plus an unrelated host process contended for CPU cores, adding ~12–20% wall-clock preemption noise on 8-worker saturation runs (`keygen 8w` on an 8-performance-core host). Structurally, the `B-01` packed-`AtomicU64` fix removes one atomic store (`active_helpers.store`) on dispatch and one atomic load (`active_helpers.load`) per worker wake-up, shrinking `WorkerPool` by 8 bytes with zero algorithmic or block-count change.

### 1.4 EVM Values After the Cache Code-Hash Pin

These values were measured on Prague and Osaka after the account began storing and checking the cache code hash. Both forks give identical bytecode and gas, with zero `CLZ` opcodes. Forge passes `68/68` tests per fork, and the Anvil harness unit tests pass `4/4`. [Current measurements](../BENCHMARKS.md#keccak-v2-transaction-receipts)

| Contract | Snapshot runtime (B) | Current runtime (B) | Current EIP-170 headroom (B) | Current runtime SHA-256 |
| --- | ---: | ---: | ---: | --- |
| `PorsS1Account` | `9,777` | `9,808` | `14,768` | `429a0f9ebab1bcbdd342d3e13d9154f4ae6c03d0d4e72a41c04c3a44334aaa5f` |
| `PorsS1Factory` | `10,309` | `10,340` | `14,236` | `cc8650be098a52d927fea2696e1a275e57ffce90979f8f8c61052faf8419e618` |
| `PorsS1XmssCache` (deployer) | `229` | `229` | `24,347` | `df4abf9883a5ba9f1053708e353c6b0b8206e6972adc8774c82d499b4e56f0d5` |

`PorsS1Account` deployment uses `2,268,497` gas, up from `2,261,827`. The cache deployer and cache data contracts keep the deployment gas in §1.1.

| Operation | Snapshot `Trace E` | Current `Trace E` | Current headroom `6T - E` | Current `gasUsed` | USD (`3 gwei`, `$3k`) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `CALL 0x01 (t=4)` | `150,166` | `152,390` | `+12,802` | `296,320` | `$2.6669` |
| `CALL 0x01 (t=6)` | `149,610` | `151,834` | `+11,438` | `293,120` | `$2.6381` |
| `CALL 0x01 (t=8)` | `149,054` | `151,278` | `+10,074` | `289,920` | `$2.6093` |
| `ACTIVATE 0x05 (t=4)` | `23,378` | `45,714` | `-45,210` | `67,050` | `$0.6035` |
| `ACTIVATE 0x05 (t=6)` | `41,317` | `63,653` | `-63,149` | `84,989` | `$0.7649` |
| `ACTIVATE 0x05 (t=8)` | `114,081` | `136,417` | `-135,913` | `157,753` | `$1.4198` |

The measured uncached `CALL`, `REKEY`, `CALLREKEY`, and `CARRY` rows are unchanged from §1.2. All seven signed operations remain floor-bound, so their receipts are also unchanged.

---

## 2. Quantitative Exact-DP Optimality Proof

### 2.1 Search Space Covered & Arbitrary-Precision Methodology

Every candidate across the design space was evaluated with exact rational (`fractions.Fraction`) and 55-digit arbitrary-precision decimal (`decimal.Decimal`) dynamic programming — never Normal, Chernoff, or asymptotic approximations:

1. **Exact Octopus multiproof distribution:** Bottom-up tree convolution over `2^H` leaves computing exact integer subset counts `N(H, j, m)` for `j in [0, k]` and `m` authentication siblings, yielding exact `Pr[distinct_k and m <= m_max]` and exact `E[ctrF] = 2^z / Pr[distinct_k and m <= m_max]`.
2. **Exact mixed-radix capped WOTS+C distribution:** Exact 2D polynomial convolution `DP[j][s]` tracking both digit sum `s` and top-digit count `j = #{i : a_i = w - 1}` across heterogeneous chain radices `(w_0, ..., w_{L-1})`, giving exact `Pr[sum = S and j <= top_digit_cap]`, exact `E[ctrW]`, and exact `(1 - p)^{2^{24}}` 24-bit counter-exhaustion probability.
3. **Exact multi-target / multi-signature forgery probability:** Exact binomial leaf-occupancy distribution `Binomial(Q, 2^{-h_total})` summed over all `r >= 1` (`Pr[forge at leaf | r] = 2^{-z} * C(min(r * k, 2^H), k) / C(2^H, k)`), capped at `8n = 160` classical bits (`4n = 80` Grover-heuristic bits) from 160-bit node/second-preimage resistance, alongside exact fixed-`r` margins for both adaptive disjoint-subset union (`|U| = min(r * k, 2^H)`) and i.i.d. random-subset union (`E[C(|U_r|, k) / C(2^H, k)]`).
4. **Total configurations evaluated (`69,856`):**
   - `3,006` feasible WOTS+C `(w, L, short_chains, S_packed, top_digit_cap)` configurations for `160`-bit digests within the `655`-slot L0 STARK AIR ceiling;
   - `8,026` single-layer (`d = 1`) `(h, H, k, z)` tuples (`h in [13, 18], H in [13, 21], k in [6, 16], z in [0, 24], z + k*H + h <= 256`) paired with exact `m_max` and WOTS+C slot/size optimization;
   - `32,522` two-layer (`d = 2`) `(h_top, h_bot, H, k, z, m_max)` tuples against `S1-20-160-V2-D2`;
   - `26,302` two-layer (`d = 2`) `(h_top, h_bot, H, k, z, m_max)` tuples against `S1-20-160-V2-D2C`.

### 2.2 Exact Security Margins of All Four Sealed Profiles

| Metric | `S1-20-160-V2` (`d=1` Keccak) | `S1-20-160-V2-SHA2` (`d=1` SHA-256) | `S1-20-160-V2-D2` (`d=2`, `14+6`) | `S1-20-160-V2-D2C` (`d=2`, `13+7`) |
| --- | ---: | ---: | ---: | ---: |
| Tree & PORS `(h, Q_max, H, k, z, m_max)` | `(15, 2048, 18, 11, 2, 121)` | `(15, 2048, 18, 11, 2, 121)` | `(14+6, 65536, 15, 15, 4, 130)` | `(13+7, 65536, 16, 13, 6, 129)` |
| WOTS+C `(w, L, short_chains, S, cap)` | `(64, 27, 2, 1215, 3)` | `(64, 27, 2, 1215, 3)` | `(64, 27, 2, 882, none)` | `(64, 27, 2, 882, none)` |
| `H_msg` bits consumed / `256` | `215 / 256` | `215 / 256` | `249 / 256` | `234 / 256` |
| Max signature bytes (`t = 0`) | `3,503 B` | `3,503 B` | `4,406 B` | `4,346 B` |
| L0 STARK Keccak-f[1600] slots (2-blk `mu`) | `655 / 655` | `655 / 655` (wire equiv.) | `1,860` (off-chain track) | `1,855` (off-chain track) |
| Exact `E[ctrF]` / `Pr[ctrF >= 2^32]` | `2,013,599.12` / `2.65e-927` | `2,013,599.12` / `2.65e-927` | `117,096.88` / `< 10^{-15900}` | `127,580.77` / `< 10^{-14600}` |
| Exact `E[ctrW]` / `Pr[ctrW >= 2^24]` | `166,374.71` / `1.606e-44` | `166,374.71` / `1.606e-44` | `235.20` / `5.187e-31046` | `235.20` / `5.187e-31046` |
| `1x Q_max` classical / Grover (uncapped) | `160.0000 / 80.0000` (`160.9530`) | `160.0000 / 80.0000` (`160.9530`) | `160.0000 / 80.0000` (`162.7643`) | `160.0000 / 80.0000` (`161.7654`) |
| `2x Q_max` classical / Grover | `157.4473 / 78.7237` | `157.4473 / 78.7237` | `158.4078 / 79.2039` | `157.8305 / 78.9153` |
| **`4x Q_max` classical / Grover** | **`153.4985 / 76.7492`** | **`153.4985 / 76.7492`** | **`153.4931 / 76.7466`** | **`153.3925 / 76.6962`** |
| **`8x Q_max` classical / Grover** | **`149.0033 / 74.5017`** | **`149.0033 / 74.5017`** | **`147.8923 / 73.9462`** | **`148.3360 / 74.1680`** |
| `r = 1` classical / Grover (uncapped) | `160.0000 / 80.0000` (`174.7492`) | `160.0000 / 80.0000` (`174.7492`) | `160.0000 / 80.0000` (`188.7452`) | `160.0000 / 80.0000` (`181.4624`) |
| **`r = 2` worst-case / i.i.d. (Grover)** | **`155.3211 / 155.3214` (`77.6605`)** | **`155.3211 / 155.3214` (`77.6605`)** | **`160.0000 / 160.0000` (`80.0000`, raw `161.54`)** | **`158.1522 / 158.1541` (`79.0761`)** |
| **`r = 4` worst-case / i.i.d. (Grover)** | **`141.9127 / 141.9137` (`70.9564`)** | **`141.9127 / 141.9137` (`70.9564`)** | **`143.1489 / 143.1638` (`71.5745`)** | **`142.2544 / 142.2600` (`71.1272`)** |
| **`r = 8` worst-case / i.i.d. (Grover)** | **`129.8858 / 129.8881` (`64.9429`)** | **`129.8858 / 129.8881` (`64.9429`)** | **`126.7085 / 126.7432` (`63.3543`)** | **`128.0207 / 128.0338` (`64.0104`)** |
| **`r = 16` worst-case / i.i.d. (Grover)** | **`118.4060 / 118.4110` (`59.2030`)** | **`118.4060 / 118.4110` (`59.2030`)** | **`111.0363 / 111.1106` (`55.5182`)** | **`114.4448 / 114.4727` (`57.2224`)** |

### 2.3 Structural Dominance of Unpartitioned PORS+FP over Partitioned FORS

Replacing unpartitioned PORS (`k` distinct indices drawn without replacement from a single `2^H`-leaf tree, forgery probability `2^{-z} * C(r*k, k) / C(2^H, k)`) with partitioned FORS (`k` trees of height `H - log2(k)`, forgery probability `2^{-z} * (r*k / 2^H)^k`) strictly **degrades** exact security at every `r >= 1` by Jensen's / falling-factorial inequality (`C(rk, k) / C(2^H, k) < (rk / 2^H)^k` for all `1 <= r < 2^H / k`), while forfeiting bottom-tree sibling coalescing in the Octopus multiproof:

| Reuse `r` | `V2` / `V2-SHA2` PORS vs FORS (Uncapped Classical Bits) | `V2-D2` PORS vs FORS (Uncapped Classical Bits) | `V2-D2C` PORS vs FORS (Uncapped Classical Bits) |
| :---: | :---: | :---: | :---: |
| `r = 1` | `174.7492` vs `161.9463` (**`+12.8030 b`**) | `188.7452` vs `170.3966` (**`+18.3486 b`**) | `181.4624` vs `165.8943` (**`+15.5681 b`**) |
| `r = 2` | `155.3211` vs `150.9463` (**`+4.3748 b`**) | `161.5364` vs `155.3966` (**`+6.1398 b`**) | `158.1522` vs `152.8943` (**`+5.2579 b`**) |
| `r = 4` | `141.9127` vs `139.9463` (**`+1.9665 b`**) | `143.1489` vs `140.3966` (**`+2.7523 b`**) | `142.2544` vs `139.8943` (**`+2.3601 b`**) |
| `r = 8` | `129.8858` vs `128.9463` (**`+0.9395 b`**) | `126.7085` vs `125.3966` (**`+1.3119 b`**) | `128.0207` vs `126.8943` (**`+1.1265 b`**) |
| `r = 16` | `118.4060` vs `117.9463` (**`+0.4598 b`**) | `111.0363` vs `110.3966` (**`+0.6397 b`**) | `114.4448` vs `113.8943` (**`+0.5505 b`**) |

### 2.4 Global Optimality of Mixed-Radix Capped WOTS+C (`3,006` Configurations)

For `n = 20` (`160`-bit WOTS+C digest security), changing Winternitz base `w`:
- `w = 16` (`4` bits/chain) requires `L = 40` chains (`+13 * 20 = +260 B` signature size), violating `B_sig <= 3,503 B`.
- `w = 32` (`5` bits/chain) requires `L = 32` chains (`+5 * 20 = +100 B` signature size), violating `B_sig <= 3,503 B`.
- `w = 128` (`7` bits/chain, `L = 23`) doubles keygen chain length (`23 * 127 = 2,921` vs `1,669` permutations/leaf, **`+75.0%` slower keygen**), violating Constraint 4.

At `(w = 64, L = 27)`:
- `27 * 6 = 162` raw bits exceed `160` by `2` bits. Narrowing `short_chains = 2` trailing chains to radix `32` (`steps 32..62`, forcing bit `5` of `a_{25}` and `a_{26}` to `1`) gives **`25 * 6 + 2 * 5 = 160` exact digest bits** while saving `64` keygen permutations per leaf (`2,097,152` permutations per keygen at `h = 15`).
- Setting `short_chains >= 3` reduces digest entropy to `<= 159 < 160` bits (security loss). Using `26 x 64 + 1 x 16` (`156 + 4 = 160` bits) saves only `48 < 64` keygen permutations/leaf (regressing keygen) and raises `E[ctrW]` to `201,341.5` (`+21.0%` slower WOTS grinding).
- Under the L0 STARK `655`-slot ceiling (`4` input/digest slots + `11` PORS leaf slots + `131` PORS node slots + `486` WOTS chain steps + `3` WOTS zero-step endpoint skip slots + `5` `WOTS_PK` sponge blocks + `15` XMSS climb slots `= 655`), `486 + cap <= 489` forces `L * 63 - S_packed + cap <= 489`. Across all `3,006` feasible WOTS+C configurations, **`(short_chains = 2, S_packed = 1,215, top_digit_cap = 3)` is the unique global minimum** of both `E[ctrW]` and `Pr[ctrW >= 2^24]`:

| WOTS+C Candidate (`w=64, L=27`) | Digest Bits | `S_packed` | `top_digit_cap` | L0 Slots | Keygen Perms/Leaf | Verifier Chain Steps | Exact `E[ctrW]` | `Pr[ctrW >= 2^24]` | Status vs Sealed Baseline |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | ---: | ---: | --- |
| **`short=2` (sealed `V2` / `V2-SHA2`)** | **`160`** | **`1,215`** | **`3`** | **`655 / 655`** | **`1,669`** | **`486`** | **`166,374.71`** | **`1.606e-44`** | **Global optimum** |
| `short=2` runner-up A | `160` | `1,216` | `4` | `655 / 655` | `1,669` | `485` | `169,844.95` (`+2.09%`) | `1.261e-43` (`7.85x` worse) | Strictly slower signing |
| `short=2` runner-up B | `160` | `1,216` | `3` | `654 / 655` | `1,669` | `485` | `173,488.69` (`+4.28%`) | `1.004e-42` (`62.5x` worse) | Strictly slower signing |
| `short=2` runner-up C | `160` | `1,214` | `2` | `655 / 655` | `1,669` | `487` | `174,551.84` (`+4.91%`) | `1.809e-42` (`113x` worse) | Strictly slower sign + verify |
| `26x64 + 1x16` (`160` bits) | `160` | `1,215` | `3` | `655 / 655` | `1,685` (`+16`) | `486` | `201,341.50` (`+21.02%`) | `2.658e-37` | Regresses keygen & signing |
| `short=0` (`27x64`, uncapped v1 STARK) | `162` | `1,243` | `27` | `655` (1-blk `mu`) / `656` (2-blk) | `1,733` (`+64`) | `458` | `1,516,180.93` (`+811%`) | `2.369e-05` | Exceeds 2-blk L0 & `9.1x` slower WOTS |
| **`short=2` modal peak (sealed `V2-D2` / `D2C`)** | **`160`** | **`882`** | **`27` (none)** | Off-chain `d=2` | **`1,669`** | **`819`** | **`235.20`** | **`5.187e-31046`** | **Exact modal peak (`S_eff = 818`)** |

### 2.5 Pareto Trade-Off Curves & Quantitative Boundary Proof (`d = 1` and `d = 2`)

In **every** single-layer (`8,026` tuples) and two-layer (`32,522 + 26,302` tuples) sweep, **zero** non-baseline tuples strictly improve security at `(4x Q_max, 8x Q_max, r in {2, 4, 8, 16})` without violating at least one hard constraint:

| Candidate Shape (`h, H, k, z, m_max, S, cap`) | `B_sig` (B) | L0 Slots | `4x Q_max` (b) | `8x Q_max` (b) | `r = 2 / 4 / 8 / 16` (b) | Keygen Ratio | Sign Work Ratio (Keccak / SHA2) | Violated Hard Constraint |
| --- | ---: | :---: | ---: | ---: | :---: | ---: | ---: | --- |
| **`d=1` baseline `(15, 18, 11, 2, 121, 1215, 3)`** | **`3,503`** | **`655`** | **`153.4985`** | **`149.0033`** | **`155.32 / 141.91 / 129.89 / 118.41`** | **`1.000x`** | **`1.0000x / 1.0000x`** | **None (Pareto-optimal)** |
| `d=1` `(15, 18, 11, 3, 121, 1215, 3)` (`z + 1`) | `3,503` | `655` | `154.4985` | `150.0033` | `156.32 / 142.91 / 130.89 / 119.41` | `1.000x` | `1.7328x / 1.6788x` | **Constraint 4:** `+73.3% / +67.9%` slower signing |
| `d=1` `(15, 19, 10, 5, 122, 1214, 3)` (`H + 1, k - 1`) | `3,503` | `655` | `155.2097` | `151.0033` | `155.71 / 143.55 / 132.63 / 122.19` | `1.000x` | `1.9639x / 1.9666x` | **Constraint 4:** `+96.4% / +96.7%` slower signing |
| `d=1` `(15, 18, 11, 2, 122, 1216, 3)` (`m_max + 1`) | `3,523` | `655` | `153.4985` | `149.0033` | `155.32 / 141.91 / 129.89 / 118.41` | `1.000x` | `0.812x / 0.825x` | **Constraint 1:** `+20 B` sig (`+40 B` calldata, `+1,600` gas) & `0 b` security gain |
| `d=1` `(16, 18, 11, 2, 120, 1215, 3)` (`h + 1`) | `3,503` | `655` | `158.0268` | `153.4985` | `155.32 / 141.91 / 129.89 / 118.41` | `2.000x` | `1.531x / 1.492x` | **Constraint 4:** `2.00x` slower keygen & `2.00x` SHA2 tree RSS + `+53%` slower sign |
| `d=1` `(14, 20, 9, 11, 124, 1213, 3)` (`h - 1`) | `3,503` | `655` | `153.7531` | `149.2734` | `156.96 / 146.04 / 136.22 / 126.84` | `0.500x` | `5.8636x / 5.7264x` | **Constraint 4:** `5.86x / 5.73x` slower signing (`~173 ms` Keccak / `~74 ms` SHA2) |
| **`V2-D2` baseline `(14+6, 15, 15, 4, 130, 882)`** | **`4,406`** | `1,860` | **`153.4931`** | **`147.8923`** | **`160.00 / 143.15 / 126.71 / 111.04`** | **`1.000x`** | **`1.0000x`** (`323,005` blk) | **None (Pareto-optimal)** |
| `V2-D2` `(14+6, 15, 15, 5, 130, 882)` (`z + 1`) | `4,406` | `1,860` | `154.4931` | `148.8923` | `160.00 / 144.15 / 127.71 / 112.04` | `1.000x` | `1.3625x` (`440,102` blk) | **Constraint 4:** `+36.25%` slower signing |
| `V2-D2` `(14+6, 16, 13, 7, 130, 882)` (`H + 1`) | `4,366` | `1,858` | `154.3925` | `149.3360` | `159.15 / 143.25 / 129.02 / 115.44` | `1.000x` | `1.4428x` (`466,118` blk) | **Constraint 4:** `+44.28%` slower signing & `-0.85 b` at `r = 2` |
| `V2-D2` `(11+8, 17, 13, 0, 133, 882)` (`h_top = 11`) | `4,406` | `1,859` | `155.3369` | `149.5272` | `160.00 / 149.26 / 135.02 / 121.45` | `0.125x` | `3.0049x` (`970,595` blk) | **Constraint 4:** `3.00x` slower signing (`~4.5 ms` vs `1.45 ms`) |
| **`V2-D2C` baseline `(13+7, 16, 13, 6, 129, 882)`** | **`4,346`** | `1,855` | **`153.3925`** | **`148.3360`** | **`158.15 / 142.25 / 128.02 / 114.44`** | **`1.000x`** | **`1.0000x`** (`538,929` blk) | **None (Pareto-optimal)** |
| `V2-D2C` `(13+7, 16, 13, 7, 129, 882)` (`z + 1`) | `4,346` | `1,855` | `154.3925` | `149.3360` | `159.15 / 143.25 / 129.02 / 115.44` | `1.000x` | `1.2367x` (`666,510` blk) | **Constraint 4:** `+23.67%` slower signing |
| `V2-D2C` `(13+7, 17, 12, 6, 129, 882)` (`H + 1`) | `4,326` | `1,854` | `156.5522` | `151.7741` | `159.80 / 145.14 / 132.01 / 119.49` | `1.000x` | `1.8803x` (`1,013,596` blk) | **Constraint 4:** `+88.03%` slower signing |
| `V2-D2C` `(11+9, 16, 13, 7, 129, 882)` (`h_top = 11`) | `4,346` | `1,855` | `154.3925` | `149.3360` | `159.15 / 143.25 / 129.02 / 115.44` | `0.250x` | `2.4295x` (`1,309,325` blk) | **Constraint 4:** `2.43x` slower signing (`~6.8 ms` vs `2.80 ms`) |

### 2.6 Domain-Assignment & `CONSTRAINTS.md` Compliance Check

Domain-separation tags (`0x00 H_MSG`, `0x01 PORS_LEAF`, `0x02 PORS_NODE`, `0x03 WOTS_DIGEST`, `0x04 WOTS_HASH`, `0x05 WOTS_PK`, `0x06 XMSS_NODE`, `0x07 TOP`, `0x0c MU_CALL`, `0x0d MU_REKEY`, `0x0e MU_CALLREKEY`, `0x10 PRF_R`, `0x11 SK_PORS`, `0x12 SK_WOTS`, `0x13 CACHE_KEY`, `0x14 SK_PORS_BATCH`) are pairwise disjoint, fixed-offset inside the 22-byte `ADRS` (`B0` context block in SHA-256 v2), and injectively bind `(P, paramId, layer, keyTag, instance, tree, nodeIdx, height, step)`. Because the 160-bit node width (`8n = 160`) and exact PORS subset-collision bound already determine every multi-target security figure without loss from domain collisions, renumbering domain tags yields `0.0000` bits of security gain.

All `CONSTRAINTS.md` requirements hold without exception:
- **Symmetric `2-of-3` / `2-of-4` threshold signing:** `mask` lookup `0x000e0dc009804000 >> (4 * mask)` accepts solely the `C(4, 2) = 6` two-bit masks and requires two distinct authenticated slot signatures in ascending slot order (`lo < hi`).
- **Chain-independent `CREATE2` identity:** `P = Keccak256("CALSHRINCS:P" || factory || birthSalt)[0..20]` and account `init_code` depend exclusively on `(birthSalt, paramId, roots[4], keyTags[4])`, with zero `chainid` dependency.
- **Sign-once multichain key changes:** `REKEY` (`0x02`, `chainId = 0` in `mu`) and `CALLREKEY` (`0x03`, home-chain spend + rotation) convert zero-resign into `CARRY` (`0x04`, embedding `u64 homeChainId` and refused on `homeChainId == block.chainid`), governed by strictly increasing `newEpoch > epoch` and clearing any active XMSS cache on rotation.
- **Stateless backup safety under pending/dropped/reorged transactions & hostile RPCs:** Deterministically randomized `R = PRF(sk_seed, P, ADRS{0x10}, domain, root, fields)[0..16]` derives leaf and PORS subsets from the full action transcript `(chainId, account, nonce/newEpoch, ...)` rather than local mutable leaf counters; a stale or dishonest RPC suggesting a repeated nonce either replays the identical deterministic signature on the identical payload or lands on an independent pseudorandom leaf `(leaf, I)` on a distinct payload, governed by the exact `1x..8x Q_max` multi-signature bounds in §2.2.
- **Zero TTP, zero external Rust runtime dependencies, portable scalar fallbacks, practical mobile latency/RSS, and permissive `MIT` licensing:** All crates and packages preserve these properties across every fix.

---

## 3. Exhaustive Protocol & Implementation Audit + Consolidated Fixes

### 3.1 Layer-by-Layer Audit Coverage Matrix

| Layer / Path | Scope Audited | Result |
| --- | --- | --- |
| Specifications & docs (`SPEC.md`, `THREAT_MODEL.md`, `SECURITY.md`, `DESIGN_RATIONALE.md`, `BENCHMARKS.md`, `analysis/09..12`) | Transcript injectivity, `ADRS` layout, `H_msg` bit slicing, WOTS+C sum/cap rules, multichain `0x01..0x05` semantics, `CONSTRAINTS.md` parity | **Sound** (non-defect doc-layering note recorded in §3.4) |
| Python exact-DP, KAT & hygiene scripts (`scripts/`, `vectors/`) | Arbitrary-precision DP recurrences, Octopus convolution, mixed-radix WOTS+C convolution, cross-language KAT runner, hygiene gate | **Sound** on baseline; extended in `B-06` with zero-tail KATs and fail-closed harness assertions |
| Solidity & inline Yul (`PorsS1Account.sol`, `PorsS1Factory.sol`, `PorsS1XmssCache.sol`, `contracts/test/`, `contracts/bench_*.py`) | Constructor `0x1e0` ABI tail & dirty-padding checks, scratch layout `[0x00..0x1a40)`, `selectIndicesV2`, `plan`, `octopus`/`octopusV2`, `wotsDigest`, `topDigitCap`, `chains20`, `climb20`, `xmss20`, `foldFour20`, `activateCache`, CEI nonce update before external `call`, revert bubbling, `CREATE2` address prediction, Anvil harness assertions | **0 production contract defects** identified in this audit (§1.4 covers the later cache code-hash pin); **`1 P1` test & harness hardening item (`B-06`)** integrated |
| Rust reference crate (`rust/src/`) | Keccak-256 / SHAKE256 sponge padding, `ADRS`, Octopus selection/fold/open/verify, WOTS+C short chains & top-digit cap, `0x01..0x05` wire envelopes, `Params` builders, XMSS top-`t` cache authentication, `Keypair` zeroization & fixture visibility | **`1 P1` confirmed & consolidated (`B-04`)** |
| Rust V2 SIMD/parallel engine (`offchain-v2-bench/src/`) | `WorkerPool` atomics & lifetime safety (`parallel.rs`), all `unsafe` ARMv8.2-SHA3 (`keccak/arm.rs`) and ARMv8-SHA2 (`sha256/arm18.rs`) `asm!` blocks (register clobbers, zero `x18`/`x19`/`x29` corruption, `nostack`/`readonly` discipline, zero-trip guards, scalar fallback bit-identity), `TreeCache` authentication, `keccak_evm` / `sha256` / `main` encapsulation and target guards | **`1 P0` (`B-01`) + `1 P1` (`B-05`) confirmed & consolidated**; all `asm!` blocks verified sound |
| Legacy off-chain benches (`offchain-sha256-bench/`, `offchain-blake3-bench/`) | `Params` visibility (`pub(crate)` fields, `width <= 16` across all constants), ARMv8 SHA-256 / BLAKE3 NEON parity with portable fallback | **Sound** (24-bit `lsb_bits` window documented as non-defect in §3.4) |
| C99 reference implementation (`reference_c/`) | Not present at the evaluated baseline commit | **Outside this audit** |
| Swift package (`iphone-pors-s1-bench/`) | Pure Swift Keccak-256, CryptoKit SHA-256 prefix caching, `CounterBox` / `SearchState` concurrency (`os_unfair_lock`, disjoint raw slots), `PorsS1Params` `Codable` & public API bounds, raw `UnsafePointer`/`UnsafeMutablePointer` scratch discipline, `lsbBits` bit-field extraction | **`1 P0` (`B-02`) + `1 P1` (`B-03`) confirmed & consolidated** |

### 3.2 Consolidated Defect Matrix (`2 P0, 4 P1, 0 P2`)

| ID | Severity | Location(s) | Affected Layer / Profiles | Root Cause & Concrete Trigger | Integrated Fix & Regression Test |
| --- | :---: | --- | --- | --- | --- |
| **`B-01`** | **`P0`** | [parallel.rs](../offchain-v2-bench/src/parallel.rs#L20-L29), [parallel.rs](../offchain-v2-bench/src/parallel.rs#L54-L122), [parallel.rs](../offchain-v2-bench/src/parallel.rs#L140-L185) | `pors-s1-offchain-v2-bench` — all 4 V2 profiles (`S1-20-160-V2`, `V2-SHA2`, `V2-D2`, `V2-D2C`) | Split-atomic race between `epoch: AtomicU64` and `active_helpers: AtomicUsize` in `WorkerPool`, plus shared `OnceLock<()>` startup allowing duplicate `tid` registration on retry after partial spawn failure, could let `done_helpers` reach its target early while another helper still accessed the caller's stack closure (stack UAF / UB). | Packed `(epoch << 8) \| active_helpers` into a single `state: AtomicU64` snapshot loaded once with `Acquire`; tracked helper startup per slot via `[OnceLock<()>; MAX_HELPERS]` (`start_helpers`); isolated panic payload dropping inside `run_helper_task` before `done_helpers.fetch_add(1, Release)`. Tests: `worker_count_transitions_execute_each_helper_once_and_never_return_early` (`2,000` `4 <-> 8` transitions), `retry_after_partial_startup_never_duplicates_a_helper`, `helper_survives_panicking_payload_destructor`. |
| **`B-02`** | **`P0`** | [Params.swift](../iphone-pors-s1-bench/Sources/PorsS1BenchCore/Params.swift#L20-L109), [PorsS1.swift](../iphone-pors-s1-bench/Sources/PorsS1BenchCore/PorsS1.swift#L154-L177), [PorsS1.swift](../iphone-pors-s1-bench/Sources/PorsS1BenchCore/PorsS1.swift#L383-L532) | Swift library `PorsS1BenchCore` (`Codable` & `public init` callers) | `PorsS1Params` exposed unvalidated `public init` and synthesized `Codable` decoding while `PorsS1.swift` performs unchecked raw `UnsafeMutablePointer.update(from:count: n)` writes into fixed `maxN = 20` (`82 B` / `62 B`) heap buffers and unchecked `UnsafePointer` reads on `32 B` `dw`/`digest` buffers (`n = 32` overflows `scratch` by `24` signature bytes; `l >= 43` reads `dw[32..]`; `z < 0` reads `digest[32..]`), and accepted unimplemented V2 `id == 8` without V2 WOTS+C semantics. | Added `PorsS1Params.validate()` enforcing `id != 8` and all protocol/buffer bounds, wired into custom `Codable` `init(from:)` and all public `PorsS1` entry points (`keygen`, `signCall`, `signRekey`, `verifyCall`, `verifyRekey`). Tests: `testRejectsOutOfBoundsParamsInCodableAndPublicEntryPoints`, `testRejectsUnimplementedV2ProfileId`. |
| **`B-03`** | **`P1`** | [PorsS1.swift](../iphone-pors-s1-bench/Sources/PorsS1BenchCore/PorsS1.swift#L991-L1005) | Swift library `PorsS1BenchCore` (`17..24`-bit `porsHeight` / `xmssHeight` profiles spanning 4 bytes; wider alignments) | `PorsS1.lsbBits` read at most `3` bytes (`max(0, end - 3)`, 24 bits) into `UInt32` before right-shifting by `offset & 7`. Whenever `(offset & 7) + width > 24` (e.g., `width = 18, offset = 7` with `digest[28] = 0x01`), bit `17` in `digest[end - 4]` was silently truncated to `0`, violating [SPEC §6.3](../SPEC.md#63-digest-selection) and diverging from `rust/src/octopus.rs`. | Widened `PorsS1.lsbBits` to accumulate up to `5` bytes (`max(0, end - 5)`) in `UInt64` with `0 <= offset < 256` bounds guard, supporting every `1..32`-bit field at any bit alignment `0..7`. Test: `testLsbBitsFourByteSpanMatchesSpec`. |
| **`B-04`** | **`P1`** | [wire.rs](../rust/src/wire.rs#L213-L229), [wire.rs](../rust/src/wire.rs#L575-L595), [lib.rs](../rust/src/lib.rs#L258-L266), [params.rs](../rust/src/params.rs#L110-L152) | Rust reference crate `pors-s1` (all active & legacy profiles `1..8`, custom `with_v2_shape` / `with_m_max`, cache builder, `Keypair` lifecycle, fixture signers) | (1) `wire::check_key_set` checked `key_tag & 3 == slot` without rejecting forbidden `key_tag == 0` (`0 & 3 == 0` on slot `0`), zero roots, or duplicate roots in inactive slots; (2) `verify_xmss_cache_payload` skipped key-set validation (`[k0; 4]` with `[c0; 4]` returned `Ok(())`, and mixed-height keys folded at `keys[0]`'s height); (3) `build_xmss_cache_payload` lacked a pre-shift check before height shifting; (4) `pub const fn with_v2_shape` / `with_m_max` lacked bounds assertions; (5) `Keypair` lacked `Drop` seed zeroization; (6) fixture signer helpers were publicly documented without `#[doc(hidden)]`. | Added `wire::check_account_keys` across `check_key_set`, `verify_xmss_cache_payload`, and `encode_cached`; added pre-shift check in `build_xmss_cache_payload`; added `const` bounds assertions in `with_v2_shape` and `with_m_max`; implemented `Drop` seed zeroization on `Keypair`; marked fixture signers `#[doc(hidden)]`. Tests: `account_key_set_and_cache_reject_noncanonical_slots`, `with_v2_shape_and_with_m_max_reject_out_of_bounds_shapes`, `cache_builder_checks_depth_and_slots_before_allocation` (`37 passed, 0 failed`). |
| **`B-05`** | **`P1`** | [keccak_evm.rs](../offchain-v2-bench/src/keccak_evm.rs#L28-L127), [keccak_evm.rs](../offchain-v2-bench/src/keccak_evm.rs#L186-L225), [main.rs](../offchain-v2-bench/src/main.rs#L428-L452), [sha256.rs](../offchain-v2-bench/src/sha256.rs) | `pors-s1-offchain-v2-bench` (`keccak_evm::EvmParams` & `EvmKeypair`, `main.rs`, `sha256.rs`) | `EvmParams::digest_lane2_or_mask` silently returned `0` for any `short_chains != 2` while `extract_digits` and `chain_start` applied `short_chains` generically (`d \|= 32`). Combined with raw `pub` fields on `EvmParams` and `EvmKeypair`, setting `short_chains = 1` accepted WOTS+C signatures with two distinct digit sums (`S` and `S + 32`), breaking the constant-sum WOTS+C invariant, and post-keygen `EvmKeypair.params` mutation could desynchronize `xmss_height` from `levels`. Unchecked endianness/pointer-width assumptions also lacked compile-time guards. | Made `digest_lane2_or_mask` fail-closed via exhaustive `match self.short_chains { 0 => 0, 2 => 0x0000_0000_0802_0000, _ => panic!(...) }`; sealed `EvmParams` and `EvmKeypair` fields to `pub(crate)` with `const fn` accessors (updating callers in `main.rs`); added `Drop` seed zeroization on `EvmKeypair`; added compile-time `target_endian = "little"` and `target_pointer_width = "64"` `cfg` guards in `sha256.rs` (matching `keccak.rs` and `keccak_evm.rs`). Test: `digest_lane2_or_mask_rejects_unmasked_short_chains_mismatch` (`75 passed, 0 failed`). |
| **`B-06`** | **`P1`** *(Test & Harness)* | [PorsS1ZeroTail.t.sol](../contracts/test/PorsS1ZeroTail.t.sol), [pors_s1_bad_tail_kats.json](../vectors/pors_s1_bad_tail_kats.json), [bench_v2_anvil.py](../contracts/bench_v2_anvil.py), [bench_anvil.py](../contracts/bench_anvil.py), [test_bench_anvil.py](../contracts/test_bench_anvil.py) | EVM test suites, cross-language vectors, and Anvil gas/receipt benchmark harnesses (V2 `z=2` & legacy `z=14`) | Missing isolated negative KAT/Forge coverage for non-zero PORS trailing bits (`z=2` V2 and `z=14` legacy zero-tail checks), and benchmark harness scripts lacked strict post-transaction storage/balance/EIP-170/`chainId` assertions (`bench_v2_anvil.py`), `exec_gas_E` parity checks, upfront `PROFILES`/`PACKAGES` completeness validation (`bench_anvil.py`), and negative oracle tests. | Added `contracts/test/PorsS1ZeroTail.t.sol` and `vectors/pors_s1_bad_tail_kats.json` covering isolated `z=2` V2 and `z=14` legacy zero-tail rejections; added post-tx storage, balance, EIP-170, and `chainId` assertions in `bench_v2_anvil.py`, `exec_gas_E` parity checking and upfront `PROFILES`/`PACKAGES` completeness validation in `bench_anvil.py`, and negative unit tests in `contracts/test_bench_anvil.py` wired into `Makefile` and CI. Post-integration verification: `66/66` Forge per fork, `2/2` mutation ablation RED, live Anvil V2 + `58/58` V1 + `3/3` (`11` subtests) harness unit tests PASS. |

---

### 3.3 Detailed Defect Proofs & Red-Then-Green Evidence

#### Defect `B-01` (`P0`) — Split-Atomic Data Race & Stack Use-After-Free in `WorkerPool` (`offchain-v2-bench/src/parallel.rs`)

- **Locations:** `offchain-v2-bench/src/parallel.rs:20-29` (`WorkerPool`), `65-103` (`worker_loop`), `135-169` (`run_scoped`).
- **Root Cause & Invariant Violation:**
  Before the fix, `WorkerPool` stored `epoch: AtomicU64` and `active_helpers: AtomicUsize` in **two separate atomics**. In `run_scoped`, the dispatcher wrote `active_helpers.store(helpers, Relaxed)` before `epoch.fetch_add(1, SeqCst)`. Meanwhile, idle helpers `tid in 3..7` (inactive during a prior `Workers::Four` dispatch) could still be waking up on the earlier epoch `E`, read the **newly overwritten** `active_helpers == 7` (from epoch `E + 1`) while still handling epoch `E`, and immediately execute the epoch `E + 1` task pointer **before** advancing `seen` to `E + 1`:
  1. That helper incremented `done_helpers` prematurely for epoch `E + 1`, allowing `run_scoped` to observe `done_helpers == helpers`, clear `pool.task`, release `pool.busy`, and **return while another helper was still executing against the caller's stack-allocated closure `&F`** (stack use-after-free / UB).
  2. On the next loop iteration, the same helper saw `epoch == E + 1 != E` and executed the task a **second time** (including after `pool.task` was cleared to `None`, triggering a panic or reading the next dispatch's task).
- **Integrated Remediation:**
  Replaced the two separate atomics (`epoch: AtomicU64`, `active_helpers: AtomicUsize`) with a single `state: AtomicU64` packing `(epoch << 8) | active_helpers`. Every helper loads `cur = pool.state.load(Acquire)` once per iteration, extracts both `seen = cur >> 8` and `active_helpers = (cur & 0xff) as usize` from that single atomic snapshot, and participates only if `tid < active_helpers` for that exact epoch. Additionally, the integrated candidate executes `drop(res)` before `done_helpers.fetch_add` so any borrowed task state is released before the dispatcher wakes and returns.
- **RED Baseline Output (pre-release implementation, `cargo test --offline --release worker_count_transitions`):**
  ```text
  thread 'parallel::tests::worker_count_transitions_execute_each_helper_once_and_never_return_early' panicked at src/parallel.rs:549:13:
  assertion `left == right` failed: round 62: run_scoped returned while a helper was still executing
    left: 1
   right: 0
  ```
- **Post-Fix Verification:**
  - Standalone packed-atomic fix: `72 passed; 0 failed` (including `2,000` back-to-back `Workers::Four -> Workers::Eight` iterations).
  - Integrated candidate (with per-helper `start_helpers`, `run_helper_task`, and bidirectional `4 <-> 8` stress test): `75 passed; 0 failed`.

#### Defect `B-02` (`P0`) — Heap Out-of-Bounds Read & Write via Unvalidated Public `PorsS1Params` / `Codable` in Swift `PorsS1BenchCore`

- **Locations:** `iphone-pors-s1-bench/Sources/PorsS1BenchCore/Params.swift:20-56` (pre-fix; `:20-105` post-fix) and `PorsS1.swift:154-177, 241, 766, 958-992, 1039, 1174, 1270, 1278-1298`.
- **Algebraic & Memory Bounds Proof:**
  - `PorsS1BenchCore` is an exported library product in `Package.swift`. Unlike all four Rust crates (which keep `Params` fields `pub(crate)`), `PorsS1Params` declared `public struct PorsS1Params: Sendable, Equatable, Hashable, Codable` with an unvalidated `public init` and compiler-synthesized `init(from: Decoder)`.
  - Inside `PorsS1.verify` (`PorsS1.swift:766`) and `PorsS1.octopusVerify` (`PorsS1.swift:1174`), `scratch` is allocated on the heap with fixed byte count `PorsS1Constants.prefixLen + 2 * PorsS1Constants.maxN = 42 + 2 * 20 = 82`. `PorsS1KeyContext.nodeHash` (`PorsS1.swift:168-175`) then executes raw `UnsafeMutablePointer<UInt8>.update(from:count:)` using `params.n`:
    - `scratch[0..<42]` receives `P || ADRS`;
    - `scratch.advanced(by: 42).update(from: left, count: n)` writes `[42, 42 + n)`;
    - `scratch.advanced(by: 42 + n).update(from: right, count: n)` writes `[42 + n, 42 + 2n)`.
  - For any `n >= 21` (e.g., `n = 32` decoded via `JSONDecoder().decode(PorsS1Params.self, from: untrustedData)`), `42 + 2n = 106 > 82`, writing `24` attacker-controlled bytes from `signature` (`otherPtr = auth.advanced(by: authUsed * n)`) out of bounds on the malloc heap (`UnsafeMutablePointer.update` performs zero bounds checks in Swift Debug and Release builds). Similarly, `l >= 43` reads `dw[32..]` past the 32-byte `digestBuf` allocation in `wotsDigitsSum` / `wotsExtractDigits`, and `z < 0` reads `digest[32..]` past the 32-byte `digest` allocation in `lsbBits`.
- **RED Baseline Output (`cd iphone-pors-s1-bench && swift test` before fix):**
  ```text
  PorsS1BenchTests.swift:469: error: -[PorsS1BenchTests.PorsS1BenchTests testRejectsOutOfBoundsParamsInCodableAndPublicEntryPoints] : XCTAssertThrowsError failed: did not throw an error - Codable decoder must reject out-of-bounds PorsS1Params: {"name":"bad-n32","id":9,"n":32,"xmssHeight":4,"porsHeight":8,"k":4,"z":4,"w":64,"l":4,"s":126,"mMax":20}
  ... (8/8 out-of-bounds JSON configs accepted without error; verifyCall proceeded to H_msg instead of throwing PorsS1Error.invalidConfig)
  ```
- **Post-Fix Verification:**
  - Standalone fix: `testRejectsOutOfBoundsParamsInCodableAndPublicEntryPoints` passed (`11 tests, 0 failures` in `0.700 s`).
  - Integrated candidate: `Executed 12 tests, with 0 failures` (including `testRejectsUnimplementedV2ProfileId`).

#### Defect `B-03` (`P1`) — 24-Bit Window Truncation in `PorsS1.lsbBits` (`PorsS1.swift`)

- **Location:** `iphone-pors-s1-bench/Sources/PorsS1BenchCore/PorsS1.swift:958-968` (pre-fix; `:991-1005` post-fix).
- **Proof:** [SPEC §6.3](../SPEC.md#63-digest-selection) defines bit-field extraction on the 256-bit big-endian digest `D = H_msg` as `floor(int256(D) / 2^offset) mod 2^width`. When `width in [17, 24]` and `(offset & 7) + width > 24` (for example `width = 18, offset = 7`, which spans bits `7..24` across `4` bytes `D[28..31]`), `start = max(0, end - 3)` starts at `D[29]` and drops `D[28]`. Setting `D[28] = 0x01` (bit `24` of `D`, which is bit `17` of the extracted 18-bit index) yields `0` on the baseline instead of `1 << 17 = 131,072` (`0x20000`), diverging from `rust/src/octopus.rs` (`end.saturating_sub(4)`) and `PorsS1Account.sol` (`shr(offset, hMsg)`). The integrated fix widens the window to `5` bytes (`max(0, end - 5)`) in `UInt64` with `0 <= offset < 256` bounds guard, cleanly covering every `1..32`-bit field at any bit alignment `0..7` (superset of a 4-byte `UInt32` window).
- **RED Baseline Output:**
  ```text
  PorsS1BenchTests.swift:434: error: -[PorsS1BenchTests.PorsS1BenchTests testLsbBitsFourByteSpanMatchesSpec] : XCTAssertEqual failed: ("0") is not equal to ("131072") - 18-bit field spanning 4 bytes must retain bit 17
  PorsS1BenchTests.swift:450: error: -[PorsS1BenchTests.PorsS1BenchTests testLsbBitsFourByteSpanMatchesSpec] : XCTAssertEqual failed: ("75079") is not equal to ("206151") - lsbBits mismatch at width=18, offset=7
  ```
- **Post-Fix Verification:**
  - Standalone fix: `testLsbBitsFourByteSpanMatchesSpec` passed (`0.004 s`).
  - Integrated candidate: `Executed 12 tests, with 0 failures` (including `testRejectsUnimplementedV2ProfileId`).

#### Defect `B-04` (`P1`) — Non-Canonical 4-Slot Key-Set Acceptance, Cache Shift Check, Shape Builders, Seed Zeroization & Fixture Visibility in `rust`

- **Locations:** `rust/src/wire.rs:574-589`, `rust/src/lib.rs:250-297`, and `rust/src/params.rs:110-136` (pre-fix).
- **Proof:**
  1. `PorsS1Account.sol` (`lines 50-67` at deployment and `writeRekeySlots` on every rotation) enforces across all four slots `i in 0..4`: `root != 0`, `keyTag != 0`, `(keyTag & 3) == i`, identical account `P` and `paramId`, and pairwise distinct roots across all four slots. In `rust/src/wire.rs`, `check_key_set` tested `key.key_tag() & 3 != i as u32` without `key.key_tag() != 0`, `key.root != [0; N]`, or 4-slot root distinctness; since `0 & 3 == 0`, `verify_call_envelope` accepted envelopes signed by slot `0` with forbidden `key_tag = 0` (`Ok(Call)`), as well as key sets containing duplicate or all-zero inactive roots.
  2. `verify_xmss_cache_payload` (`rust/src/lib.rs`) omitted key-set validation altogether and used `keys[0].ctx.params.xmss_height` for all four slots, returning `Ok(())` on `[k0, k0, k0, k0]` paired with four copies of slot `0`'s subtree and returning `Err(Error::WrongRoot)` instead of `Err(Error::InvalidKeySet)` when `verify_cached_call_envelope` received mixed-profile keys.
  3. `build_xmss_cache_payload` required an explicit pre-shift bounds check on cache depth `t` / height before bit shifting.
  4. Public `Params::with_v2_shape` and `Params::with_m_max` accepted inconsistent combinations (`S1_16_128` with `id = 8`, `k = 17 > MAX_K`, `z + k*H + h > 256`, `m_max = usize::MAX`) that subsequently panicked on slice indexing or arithmetic underflow/overflow.
  5. `rust/src/lib.rs` `Keypair` derived `Clone` without a `Drop` zeroization implementation for `sk_seed`, and test fixture signers were exposed without `#[doc(hidden)]`.
- **RED Baseline Output (`cd rust && cargo test --offline --release` before fix):**
  ```text
  thread 'tests::account_key_set_and_cache_reject_noncanonical_slots' panicked at src/tests.rs:738:5:
  assertion `left == right` failed
    left: Ok(Call { chain_id: 72623859790382856, ... })
   right: Err(InvalidKeySet)

  thread 'tests::with_v2_shape_and_with_m_max_reject_out_of_bounds_shapes' panicked at src/tests.rs:793:5:
  assertion failed: std::panic::catch_unwind(|| { S1_16_128.with_v2_shape("bad-n16-id8", 8, (18, 11, 2), 1215, 121) }).is_err()
  ```
- **Post-Fix Verification:**
  - Standalone fix for items (1), (2), (4): `34 passed; 0 failed; 1 ignored` (`0.02 s`).
  - Integrated candidate (adding `build_xmss_cache_payload` pre-shift check, `Drop` seed zeroization, and `#[doc(hidden)]` on fixture signers): `37 passed; 0 failed; 2 ignored` (`0.02 s`, clippy `0` warnings, `fmt` clean).

#### Defect `B-05` (`P1`) — Unmasked `short_chains` Constant-Sum Violation, Unencapsulated `EvmParams` / `EvmKeypair` & Target Architecture Guards in `pors-s1-offchain-v2-bench`

- **Locations:** `offchain-v2-bench/src/keccak_evm.rs:28-41, 65-72, 139-147` (pre-fix; `:28-127, 186-225` post-fix), `offchain-v2-bench/src/main.rs:428-452`, and `offchain-v2-bench/src/sha256.rs`.
- **Proof:** In `keccak_evm.rs`, `EvmParams::digest_lane2_or_mask` checked `if self.short_chains == 2 { ... } else { 0 }` without rejecting unsupported non-zero `short_chains`, whereas `extract_digits` (`i >= params.l - params.short_chains`) and `chain_start` applied `d |= 32` for arbitrary `short_chains`. Because `EvmParams` and `EvmKeypair` exposed all struct fields as `pub` (unlike `params::Params` and `Keypair` in `offchain-v2-bench`), a safe caller setting `short_chains = 1` caused `ctr_w_scan_2x` and `verify_fields_on` to enforce `swar_wots_sum_27(&dw) == S` on the unmasked digest while `extract_digits` opened chains summing to either `S` (when raw digit `26` had bit `5` set) or `S + 32` (when raw digit `26` had bit `5` clear), breaking the constant-sum WOTS+C unforgeability invariant. Additionally, `EvmKeypair` lacked `Drop` seed zeroization, and little-endian / 64-bit layout assumptions in `keccak_evm.rs`, `main.rs`, and `sha256.rs` lacked compile-time `target_endian = "little"` and `target_pointer_width = "64"` `cfg` guards.
- **RED Baseline Output (`cd offchain-v2-bench && cargo test --offline --release` before fix):**
  ```text
  thread 'keccak_evm::tests::digest_lane2_or_mask_rejects_unmasked_short_chains_mismatch' panicked at src/keccak_evm.rs:3629:13:
  digest_lane2_or_mask must fail closed for short_chains=1
  ```
- **Post-Fix Verification:**
  - Standalone `keccak_evm` fix: `72 passed; 0 failed` (`3.27 s`).
  - Integrated candidate (with `target_endian = "little"` and `target_pointer_width = "64"` `cfg` guards in `sha256.rs`, matching `keccak.rs` and `keccak_evm.rs`): `75 passed; 0 failed` (clippy `0` warnings, `fmt` clean).

#### Defect `B-06` (`P1`, Test & Harness) — Zero-Tail Negative Coverage & Fail-Closed Anvil Benchmark Assertions

- **Locations:** `contracts/test/PorsS1ZeroTail.t.sol`, `vectors/pors_s1_bad_tail_kats.json`, `contracts/bench_v2_anvil.py`, `contracts/bench_anvil.py`.
- **Gap & Remediation:**
  - Added dedicated negative KAT vectors (`vectors/pors_s1_bad_tail_kats.json`) and an isolated Forge suite (`contracts/test/PorsS1ZeroTail.t.sol`) explicitly verifying rejection of malformed non-zero trailing bits for both `z = 2` (V2 `S1-20-160-V2`) and `z = 14` (legacy) profiles.
  - Hardened `bench_v2_anvil.py` with post-transaction storage, balance, EIP-170 runtime-size, and `chainId` assertions.
  - Hardened `bench_anvil.py` with `exec_gas_E` parity checking against isolated traces and fail-closed fixture validation.
- **Post-Fix Verification:** `66 passed, 0 failed` across 15 suites on both Prague and Osaka (`PorsS1ZeroTailTest` runtime `13,460 B <= 24,576 B`). Mutation ablation proved both guards directly: commenting out `PorsS1Account.sol:761` (`V2 z=2`) caused `test_v2RejectsNonzeroTail` to fail RED (`nonzero H_msg tail accepted`); commenting out `PorsS1Account.sol:506` (`Legacy z=14`) caused `test_legacyRejectsNonzeroTail` to fail RED (`nonzero H_msg tail accepted`). Live Anvil `bench_v2_anvil.py` and `bench_anvil.py` passed with `0` failures (`58/58` V1 rows, `0` regressions).

---

### 3.4 Unconfirmed Observations (Non-Defects Excluded from Defect Counts)

1. **24-bit `lsb_bits` window (`end.saturating_sub(3)`) in `offchain-sha256-bench/src/octopus.rs:40-46` and `offchain-blake3-bench/src/octopus.rs:40-46`:** Unlike Swift `PorsS1Params` (`B-02` / `B-03`), `Params<N>` in both legacy Rust benchmark crates has private `pub(crate)` fields and exposes only four v1 profile constants (`S1_20_160`, `S1_16_128`, `S1_20_160_STARK`, `S1_20_160_BALANCED`), every one of which satisfies `pors_height <= 16` and `xmss_height <= 16`. Hence `(offset % 8) + width <= 7 + 16 = 23 <= 24` holds unconditionally for every reachable call. In addition, `scripts/pors_s1_pareto_v2.py` and `test_pors_s1_pareto_v2.py` intentionally pin `end.saturating_sub(3)` in `offchain-sha256-bench/src/octopus.rs` to test the script's fail-closed source-patching guard. Classified as **False Positive (unreachable under encapsulated `Params<N>`)** and left untouched.
2. **Historical v1 scope observation.** The current specification registers the Keccak-256 `S1-20-160-V2` profile as Layout v1 ID `8` and defines the EVM envelopes through `0x05 ACTIVATE_CACHE`. The current threat model covers the same account surface. [SPEC §3.1](../SPEC.md#31-layout-v1-registry) · [SPEC §12.3](../SPEC.md#123-calldata-envelopes-and-state-transitions) · [Threat model §1.1](../THREAT_MODEL.md#11-implemented-evm-account-surface)
3. **WOTS+C short-chain specialization in `offchain-v2-bench/src/wots.rs:212`:** `public_key` special-cases `short_chains == 2 && l == 27`. Because `Params` fields are `pub(crate)` and all defined profiles satisfy this shape, no caller can trigger a mismatch today; future short-chain parameterizations should generalize that branch.

---

## 4. Mandatory Live Verification Outputs (Integrated Candidate)

All mandatory verification suites were executed live on the integrated candidate:

```text
1. (cd rust && cargo test --offline --release && cargo clippy --offline --all-targets -- -D warnings && cargo fmt --check)
   -> test result: ok. 37 passed; 0 failed; 2 ignored (0.02s, clippy 0 warnings, fmt clean)

2. (cd offchain-v2-bench && cargo test --offline --release && cargo clippy --offline --all-targets -- -D warnings && cargo fmt --check)
   -> test result: ok. 75 passed; 0 failed; 0 ignored (clippy 0 warnings, fmt clean)

3. (cd offchain-sha256-bench && cargo test --offline --release) && (cd offchain-blake3-bench && cargo test --offline --release)
   -> offchain-sha256-bench: 15 passed, 0 failed (0.03s) | offchain-blake3-bench: 18 passed, 0 failed (1.39s)

4. (cd contracts && forge fmt --check && forge build --offline --force && FOUNDRY_CONFIG=foundry.osaka.toml forge build --offline --force --out out-osaka --cache-path cache-osaka && python3 -B check_runtime.py && forge test --offline --summary && FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --out out-osaka --cache-path cache-osaka --summary)
   -> PorsS1Account: 9,777 B runtime / 10,076 B creation (sha256 caf0f270c8c9f9c4); PorsS1Factory: 10,309 B / 10,337 B (823e1412ff2088fe); PorsS1XmssCache: 229 B / 256 B (df4abf9883a5ba9f)
   -> Prague == Osaka byte-for-byte identical, 0 CLZ, 20/20 Osaka artifacts <= 24,576 B (max 24,365 B; PorsS1ZeroTailTest 13,460 B)
   -> Prague: 66 passed, 0 failed across 15 suites | Osaka: 66 passed, 0 failed across 15 suites (2/2 zero-tail mutation ablation RED)

5. (cd contracts && python3 -B bench_v2_anvil.py && python3 -B bench_anvil.py --no-build)
   -> Live Anvil V2 Prague == Osaka: deploy 2,261,827 gas (account) / 102,961 gas (cache deployer); 7/7 signed ops EIP-7623 Floor YES (+5,629 to +20,819 headroom); post-tx storage, balance, EIP-170, and relay chainId assertions PASS
   -> Live Anvil V1 Prague == Osaka: 58/58 rows compared, 0 regressions, 0 errors

6. pytest scripts -q -rs
   -> 320 passed, 1,433 subtests passed (including 3/3 + 11 subtests in contracts/test_bench_anvil.py)

7. PYTHONPATH=scripts python3 -B scripts/pors_s1_v2_unified_dp.py
   -> Exact match with sealed baseline: S1-20-160-V2 (3,503 B, 655/655 slots, 153.50 / 149.00 bits at 4x / 8x Q_max), V2-D2 (4,406 B, 153.49 / 147.89), V2-D2C (4,346 B, 153.39 / 148.34)

8. python3 -B scripts/verify_cross_lang_kats.py --check --offline
   -> Summary: 11 passed, 0 skipped, 0 failed

9. (cd iphone-pors-s1-bench && swift test)
   -> Executed 12 tests, with 0 failures (0 unexpected)

10. python3 -B scripts/check_pors_s1_hygiene.py
    -> PORS-S1 hygiene checks passed (Markdown links and tables, tracked files, profiles 1-8); gitleaks 15/15 files clean
```
