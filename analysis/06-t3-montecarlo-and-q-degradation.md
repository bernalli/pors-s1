# PORS-S1 Empirical T3 Occupancy Audit & Exact Q-Degradation Curves

> **Status.** Active, unaudited research analysis. Do not use with real funds.

This report provides three quantitative checks for the PORS-S1 parameter sets:

1. **Exact graceful degradation curves (`0.5x` to `8x Q_max`)** computed with
   arbitrary-precision rational arithmetic from
   [`scripts/pors_s1_security_dp.py`](../scripts/pors_s1_security_dp.py)
   across all seven canonical profiles, identifying which profiles stay
   `>= 128` classical bits under `4x` accidental budget multiplication
   (e.g. unsynchronized multi-device signing or cloud backup restore).
2. **Empirical T3 occupancy verification** using real Ethereum Keccak-256
   (`H_msg` / `ctrF` rejection sampling under [SPEC §6.3](../SPEC.md#63-digest-selection)
   and [§10.1](../SPEC.md#101-randomizer-and-first-success-counters), bit-verified
   against checked-in KATs) compared directly against the exact combinatorial
   `octopus_distribution()` DP and uniform leaf-index marginals.
3. **Honest baseline comparison** against standardized FIPS 205
   `SLH-DSA-128s`, `SLH-DSA-128f`, and NIST SP 800-230 Initial Public Draft
   limited-use SLH-DSA.

Reproduce every table in this document with:

```sh
python3 -B scripts/pors_s1_t3_degradation.py
python3 -m pytest -q scripts
```

---

## 1. Exact Graceful Degradation Curve (`0.5x`, `1x`, `2x`, `4x`, `8x Q_max`)

All values below are exact arbitrary-precision outputs of
`pors_ht_security_bits(Q, h, H, k, z, n)` (no floats, no Stirling
approximations). Each cell shows **effective (hash-capped) classical /
quantum bits** `min(8n, -log2 eps) / min(4n, -log2(eps)/2)`. Where the
underlying PORS+HT bound exceeds the `8n`-bit hash ceiling (`160` or `128`),
the uncapped PORS+HT classical bit security is shown in parentheses.

| ID | Profile | n | h | Q_max | H | k | z | 0.5x Q_max | 1x Q_max | 2x Q_max | 4x Q_max | 8x Q_max | `>=128b` @ 4x? |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- | --- | --- | --- |
| 1 | `S1-20-160` | 20 | 15 | 2,048 | 16 | 12 | 14 | 160.00 / 80.00 (163.81) | 160.00 / 80.00 (160.47) | 156.75 / 78.37 | 152.55 / 76.28 | 147.77 / 73.89 | **PASS** (+24.55b) |
| 2 | `S1-20-134` | 20 | 14 | 4,096 | 16 | 10 | 14 | 137.91 / 68.95 | 134.21 / 67.10 | 130.00 / 65.00 | 125.18 / 62.59 | 119.63 / 59.81 | **FAIL** (-2.82b) |
| 3 | `S1-16-128` | 16 | 14 | 4,096 | 16 | 10 | 14 | 128.00 / 64.00 (137.91) | 128.00 / 64.00 (134.21) | 128.00 / 64.00 (130.00) | 125.18 / 62.59 | 119.63 / 59.81 | **FAIL** (-2.82b) |
| 4 | `S1-20-160-STARK` | 20 | 15 | 2,048 | 16 | 12 | 14 | 160.00 / 80.00 (163.81) | 160.00 / 80.00 (160.47) | 156.75 / 78.37 | 152.55 / 76.28 | 147.77 / 73.89 | **PASS** (+24.55b) |
| 5 | `S1-20-160-BALANCED` | 20 | 16 | 4,096 | 15 | 14 | 12 | 160.00 / 80.00 (166.58) | 160.00 / 80.00 (162.86) | 158.71 / 79.36 | 154.03 / 77.02 | 148.70 / 74.35 | **PASS** (+26.03b) |
| 6 | `S1-20-160L-FAST` | 20 | 16 | 4,096 | 14 | 16 | 12 | 160.00 / 80.00 (166.58) | 160.00 / 80.00 (162.49) | 157.93 / 78.96 | 152.78 / 76.39 | 146.91 / 73.45 | **PASS** (+24.78b) |
| 7 | `S1-20-160L-TIGHT` | 20 | 16 | 4,096 | 16 | 12 | 14 | 160.00 / 80.00 (163.81) | 160.00 / 80.00 (160.47) | 156.75 / 78.37 | 152.55 / 76.28 | 147.77 / 73.89 | **PASS** (+24.55b) |

### Operational takeaway for multi-device / backup-restore budget multiplication

- **5 of 7 profiles remain well above 128 classical bits at `4x Q_max`** (and even at `8x Q_max`): `S1-20-160`, `S1-20-160-STARK`, `S1-20-160-BALANCED`, `S1-20-160L-FAST`, `S1-20-160L-TIGHT`.
  - `S1-20-160-BALANCED` (`h=16, Q_max=4,096, H=15, k=14, z=12`) has the
    highest degradation floor across the entire matrix: **154.03 classical / 77.02 quantum bits at `4x Q_max` (16,384 signatures)** and **148.70 classical bits at `8x Q_max` (32,768 signatures)**.
  - `S1-20-160`, `S1-20-160-STARK`, and `S1-20-160L-TIGHT` all share expected
    leaf load `Q_max / 2^h = 1/16` (`E[r] = 0.25` at `4x Q_max`, `0.50` at `8x`)
    and hold **152.55 classical bits at `4x`** and **147.77 bits at `8x`**.
  - `S1-20-160L-FAST` (`H=14, k=16, z=12`) holds **152.78 bits at `4x`** and **146.91 bits at `8x`**.
- **2 of 7 profiles drop below 128 classical bits at `4x Q_max`**: `S1-20-134`, `S1-16-128` (`h=14, Q_max=4,096`, leaf load
  `Q_max / 2^h = 1/4`, rising to `E[r] = 1.0` at `4x` and `2.0` at `8x`).
  - Both hold at `2x Q_max` (8,192 signatures: `130.00` uncapped; `S1-16-128` stays at its `128.00`-bit cap), but fall to **125.18 classical / 62.59 quantum bits at `4x Q_max`** and **119.63 classical bits at `8x Q_max`**.
  - For any deployment exposed to unsynchronized multi-device signing or
    cloud backup restores, the five 160-bit profiles provide a `>= +24.5`-bit
    classical buffer above 128 bits even under `4x` budget overrun.

---

## 2. Empirical T3 Occupancy Distribution Check (Real Keccak-256 vs Exact DP)

### 2.1 Bit-exact parity with checked-in KATs

Before sampling, the Python Keccak-256 `H_msg` extractor and Octopus counter
were verified against all **6 CALL signatures** in
`vectors/pors_s1_kats.json`:

| Profile | Slot | Checked-in `ctrF` | Verified `m_auth` |
| --- | ---: | ---: | ---: |
| `S1-20-160` | 0 | 453,947 | 131 |
| `S1-20-160` | 3 | 180,561 | 130 |
| `S1-20-134` | 0 | 1,765,076 | 104 |
| `S1-20-134` | 3 | 3,199,254 | 107 |
| `S1-16-128` | 0 | 1,305 | 106 |
| `S1-16-128` | 3 | 3,015,096 | 102 |

### 2.2 Why leaf-index marginals remain uniform under `|Octopus| <= m_max`

Two independent mechanisms guarantee flat marginal leaf occupancy even after
`ctrF` rejection sampling (items 1–2); item 3 describes the matching test design:

1. **XMSS leaf index (`leaf in [0, 2^h)`):** occupies disjoint digest bits
   `[z + k*H, z + k*H + h)` of `D = H_msg(P, mu, ctrF)`. Filtering on the
   `z`-bit zero tail and `|Octopus(indices)| <= m_max` never reads the leaf
   bits, so under Keccak-256 modeled as a random oracle, `leaf` is strictly
   independent of the filter and `Bin(Q, 2^-h)` holds identically.
2. **PORS leaf index (`idx_j in [0, 2^H)`):** conditioning on
   `|Octopus(S)| <= m_max` *clusters* the `k` indices inside a single signature
   relative to each other, **but** the complete binary tree automorphism group
   `Aut(T_H)` acts transitively on the `2^H` leaves while preserving
   `|Octopus(S)|` identically for every subset `S`. Hence the marginal
   distribution of any leaf coordinate `x_j` remains **exactly uniform**
   `1 / 2^H`.
3. **Statistical test discipline:** because the `k` indices *within* one
   accepted signature are positively correlated in tree-prefix buckets due to
   Octopus clustering, pooling all `N * k` hits into coarse subtree buckets
   would artificially inflate a naive i.i.d. multinomial chi-squared statistic.
   The exact Pearson chi-squared test uses the **first unsorted
   extracted index `idx_0`** from each of the `N` independent signatures
   (strictly i.i.d. draws from the true marginal by coordinate exchangeability).
   The analysis reports the pooled all-`k` TVD and max relative bucket deviation
   separately.

### 2.3 Exact Full-Bin Toy Check (`H=8, k=4, h=6, z=4, m_max=20`)

With `2^8 = 256` PORS leaves and `2^6 = 64` XMSS leaves, every individual
leaf index receives its own unbucketed bin:

- **Unfiltered full-support run (`N_raw = 100,000`, `N_distinct = 97,716`):**
  - Full Octopus `[6, 24]` vs exact `octopus_distribution(8, 4)`: `TVD = 0.00400`, `max_bin_err = 0.00289` (at `m=23`), `chi2 = 14.39` (`df=14`, `p = 0.4210`), mean `21.3512` vs exact `21.3526`.
  - Tail acceptance rate `Pr[m <= 20 | distinct]`: empirical `0.29235` vs exact `0.29212` (`z = +0.16`).
- **End-to-end `ctrF` rejection run with active `z=4` zero-tail + `m <= 20` (`N = 10,000` accepted signatures, `557,877` Keccak-256 hashes):**
  - Conditional Octopus `m <= 20` vs exact conditional DP: `TVD = 0.00614`, `max_bin_err = 0.00323` (at `m=16`), `chi2 = 6.35` (`df=9`, `p = 0.7042`), mean `18.6841` vs exact `18.6750`.
  - **Exact 256-bin PORS leaf marginal uniformity** (`idx_0`, zero bucketing): `chi2 = 288.79` (`df=255`, `p = 0.0716`), `TVD = 0.06897`; pooled all-4 leaves (`40,000` hits): `TVD = 0.03421`, `max_rel_dev = 0.2352`.
  - **Exact 64-bin XMSS leaf marginal uniformity** (zero bucketing): `chi2 = 67.74` (`df=63`, `p = 0.3188`), `TVD = 0.03392`.
  - Geometric `ctrF` attempts/signature: empirical `55.79` vs exact `56.08` (`z = -0.52`).

### 2.4 Production-Width Real Keccak-256 Checks (`S1-20-160` & `S1-20-160-BALANCED`)

#### A. Full-support & conditional `m <= m_max` distribution (`z = 0` ablation)

| Profile | Raw draws | Distinct | Accepted (`m <= m_max`) | Emp / Exact `Pr[m<=m_max]` (`z`) | Full TVD / Max err / `chi2` `p` | Tail TVD / Max err / `chi2` `p` | Emp / Exact `E[m|<=]` |
| --- | ---: | ---: | ---: | --- | --- | --- | --- |
| `S1-20-160` | 100,000 | 99,901 | 5,512 | 0.05517 / 0.05537 (-0.26) | 0.00734 / 0.00224 (m=141) / p=0.1298 (df=32) | 0.01150 / 0.00553 (m=128) / p=0.8071 (df=15) | 128.807 / 128.802 |
| `S1-20-160-BALANCED` | 120,000 | 119,642 | 2,832 | 0.02367 / 0.02428 (-1.37) | 0.00446 / 0.00112 (m=147) / p=0.9803 (df=35) | 0.01508 / 0.00639 (m=134) / p=0.8646 (df=13) | 131.873 / 131.879 |

#### B. Real `ctrF` rejection sampling with active zero-tail (`z = 4`, `N = 2,500` accepted draws each)

| Profile | Accepted `N` | Total Keccak-256 | Emp / Exact `E[ctrF]` (`z`) | Tail TVD / `chi2` `p` | PORS 64-bucket `idx_0` `chi2` `p` (pooled TVD) | XMSS 64-bucket `chi2` `p` |
| --- | ---: | ---: | --- | --- | --- | --- |
| `S1-20-160` | 2,500 | 722,762 | 289.1 / 289.3 (-0.03) | 0.02846 / p=0.3269 (df=13) | p=0.6168 (df=63; pooled TVD=0.02048) | p=0.2859 (df=63) |
| `S1-20-160-BALANCED` | 2,500 | 1,655,122 | 662.0 / 660.8 (+0.10) | 0.02115 / p=0.3385 (df=13) | p=0.8602 (df=63; pooled TVD=0.01789) | p=0.2074 (df=63) |

#### C. Full production `z` (`z=14` / `z=12`) end-to-end `ctrF` spot-check

| Profile | `z` | `m_max` | Accepted `N` | Total Keccak-256 | Empirical mean attempts | Exact expected attempts | `z`-score |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `S1-20-160` | 14 | 131 | 16 | 6,433,584 | 402,099.0 | 296,221.8 | +1.43 |
| `S1-20-160-BALANCED` | 12 | 134 | 16 | 2,670,142 | 166,883.9 | 169,156.3 | -0.05 |

#### D. Leaf-index uniformity summary on full-width accepted tails (`z=0` ablation)

| Profile | Accepted `N` | PORS `idx_0` 64-bucket `chi2` / `p` | PORS pooled all-`k` TVD / max rel dev | XMSS 64-bucket `chi2` / `p` |
| --- | ---: | --- | --- | --- |
| `S1-20-160` | 5,512 | 72.79 / p=0.1869 | 0.01449 / 0.1069 | 79.73 / p=0.0758 |
| `S1-20-160-BALANCED` | 2,832 | 52.61 / p=0.8217 | 0.02109 / 0.1429 | 48.86 / p=0.9046 |

**Empirical verdict:** across all real Keccak-256 experiments (toy full-bin
with `N=10,000`, production `S1-20-160` and `S1-20-160-BALANCED` full-support,
conditional tail, active `z=4` rejection, and full-`z` production spot-checks),
empirical Octopus distributions match `octopus_distribution()` within normal
sampling noise (`TVD = 0.0040–0.0285` across all full-support and conditional-tail runs; all goodness-of-fit and uniformity
p-values non-significant), and neither PORS leaf marginals nor XMSS leaf
marginals exhibit any measurable skew.

---

## 3. Honest Baseline Comparison (PORS-S1 vs FIPS 205 & NIST SP 800-230 IPD)

All PORS-S1 numbers come from verified repository artifacts
([`README.md`](../README.md),
[`rust/README.md`](../rust/README.md),
[`offchain-sha256-bench/README.md`](../offchain-sha256-bench/README.md),
[`PARETO_VERIFIED.md`](../PARETO_VERIFIED.md)) and Section 1 above.
Standard FIPS 205 figures come from NIST FIPS 205 Table 2 and the repo's
documented baselines. NIST SP 800-230 figures are explicitly marked as
**Initial Public Draft (IPD, April 2026) draft specification bounds**; no
repository artifact pins them, so confirm them against the published NIST draft
before citing. PORS-S1 metrics that have not been locally benchmarked on
Apple M1 Pro or Anvil are marked `n/a` rather than estimated. The SLH-DSA timing
cells marked `‡` are an externally supplied reference, not M1 Pro measurements.

| Scheme / Profile | Status | Hash / Mode | Sig budget `Q_max` | Classical / Grover @ `1x` (`@ 4x`) | PK bytes | Max sig bytes | M1 Pro Keygen (4c) | M1 Pro Sign CALL (4c)† | M1 Pro Verify (serial) | 2-of-4 EVM Prague gas |
| --- | --- | --- | --- | --- | ---: | ---: | --- | --- | --- | --- |
| `PORS-S1: S1-20-160` | Research (unaudited) | Keccak-256 (on-chain) | 2,048 (soft) | 160.0 / 80.0 (152.55 / 76.28) | 20 (+20 shared `P`) | 3,723 | 3.37 s | 49.3 ms | 160.2 µs | 319,527 (modeled) |
| `PORS-S1: S1-20-160` | Research (unaudited) | ARMv8 SHA-256 (off-chain) | 2,048 (soft) | 160.0 / 80.0 (152.55 / 76.28) | 20 (+20 shared `P`) | 3,723 | 0.60 s | 28.1 ms | 46.9 µs | n/a (off-chain) |
| `PORS-S1: S1-20-160-STARK` | Research (unaudited) | Keccak-256 (on-chain / 2^14 AIR) | 2,048 (soft) | 160.0 / 80.0 (152.55 / 76.28) | 20 (+20 shared `P`) | 3,723 | 3.35 s | 106.1 ms | 141.3 µs | 319,527 (modeled) |
| `PORS-S1: S1-20-160-BALANCED` | Research (unaudited) | Keccak-256 (on-chain / 2^14 AIR) | 4,096 (soft) | 160.0 / 80.0 (154.03 / 77.02) | 20 (+20 shared `P`) | 3,843 | 9.08 s | 442.0 ms | 149.1 µs | 329,099 (modeled) |
| `PORS-S1: S1-20-160-BALANCED` | Research (unaudited) | ARMv8 SHA-256 (off-chain) | 4,096 (soft) | 160.0 / 80.0 (154.03 / 77.02) | 20 (+20 shared `P`) | 3,843 | 1.19 s | 6.20 ms | 40.8 µs | n/a (off-chain) |
| `PORS-S1: S1-16-128` | Research (unaudited) | Keccak-256 (on-chain) | 4,096 (soft) | 128.0 / 64.0 (**125.18** / 62.59) | 16 (+20 shared `P`) | 2,471 | 1.47 s | 16.3 ms | 121.0 µs | 219,661 (modeled) |
| `SLH-DSA-SHA2-128s` | **FIPS 205 (Standard)** | SHA-256 | `2^64` (stateless) | 128 / 64 (128 / 64) | 32 | 7,856 | n/a (not locally timed) | ~451 ms‡ | ~689 µs‡ | 1,987,058 (modeled) |
| `SLH-DSA-SHA2-128f` | **FIPS 205 (Standard)** | SHA-256 | `2^64` (stateless) | 128 / 64 (128 / 64) | 32 | 17,088 | n/a (not locally timed) | n/a (faster than `128s`) | n/a (slower than `128s`) | >1.38M (EIP-7623 calldata floor alone; not modeled in full) |
| `SLH-DSA-128-24` (SHA2/SHAKE) | **NIST SP 800-230 IPD (Draft)** | SHA-256 / SHAKE | `2^24` (strict limit) | 128 / 64 (128 / 64 within `2^24`) | 32 (draft) | 3,856 (draft) | n/a (draft spec) | n/a (draft spec) | n/a (draft spec) | n/a (draft spec) |

Notes on the baseline table:
- The S1-20-160 and S1-20-160-BALANCED SHA-256 keygen times come from the
  optimized cached build (`offchain-sha256-bench/README.md`). Their
  signing and verification times come from the earlier baseline.
- Verify (serial) values for the four Keccak-256 rows are the 101-sample
  medians for CALL signatures from the `4c` column of
  `rust/README.md` (lines 76–80): `160.166`, `141.250`, `149.083`,
  and `121.042` µs (rounded half-up to one decimal place).
- `†` PORS-S1 signing numbers from `rust/README.md` and
  `offchain-sha256-bench/README.md` are **single-fixture wall-clock
  samples**. Because `ctrF` and `ctrW` are geometric random variables, single
  runs exhibit high variance (for example, `S1-20-160-BALANCED` drew an
  unusually lucky SHA-256 CALL search at 6.20 ms and an unlucky Keccak CALL
  search at 442.0 ms). Verification time is deterministic modulo `m_auth`.
- `‡` `SLH-DSA-SHA2-128s` off-chain baseline (~451 ms sign, ~689 µs verify)
  is the externally supplied reference figure cited in `README.md` and
  `offchain-sha256-bench/README.md`; its platform and worker count are
  not stated and it was not re-measured on the M1 Pro. The EVM gas
  (`1,987,058`) is the `PARETO_VERIFIED.md` *direct-approvals* two-signature
  model, a different transaction configuration from the packed PORS-S1 model.
- **Honest trade-offs vs standards:**
  - Compared to FIPS 205 `SLH-DSA-128s` (7,856 B, ~1.99M gas for 2-of-4),
    PORS-S1 cuts signature size by `2.0x–3.2x` and modeled 2-of-4 EVM Prague
    gas by `6.0x–9.0x`, while reaching 160-bit classical / 80-bit Grover
    security on the `n=20` profiles. In exchange, PORS-S1 is **unaudited**,
    has a **soft budget of `2,048–4,096` signatures** (vs `2^64`), and incurs
    a one-time keygen of `0.60–9.08 s` on 4 cores.
  - Compared to NIST SP 800-230 IPD `SLH-DSA-128-24` (draft: `3,856 B`,
    Category 1 / `n=16`, strict `2^24` limit), `S1-20-160` (`3,723 B`) and
    `S1-20-160-BALANCED` (`3,843 B`) achieve comparable byte size while
    offering `n=20` (160/80-bit) security and native single-layer Keccak EVM
    + `2^14`-row STARK compatibility, whereas SP 800-230 IPD offers a
    `4,096x–8,192x` larger signature limit (`2^24` vs `2,048–4,096`) and a NIST
    standardization track.

---

## 4. Exact Octopus Tail Parameters Reference

| Profile | `H` | `k` | `z` | `m_max` | Exact `Pr[m <= m_max]` | `E[m | m <= m_max]` | Exact `E[ctrF]` (`2^z / (Pr[distinct]*Pr[m<=m_max])`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `S1-20-160` | 16 | 12 | 14 | 131 | 0.055366 | 128.8018 | 296,221.8 |
| `S1-20-134` | 16 | 10 | 14 | 107 | 0.010393 | 105.2373 | 1,577,515.7 |
| `S1-16-128` | 16 | 10 | 14 | 107 | 0.010393 | 105.2373 | 1,577,515.7 |
| `S1-20-160-STARK` | 16 | 12 | 14 | 131 | 0.055366 | 128.8018 | 296,221.8 |
| `S1-20-160-BALANCED` | 15 | 14 | 12 | 134 | 0.024282 | 131.8786 | 169,156.3 |
| `S1-20-160L-FAST` | 14 | 16 | 12 | 135 | 0.024074 | 132.8102 | 171,395.6 |
| `S1-20-160L-TIGHT` | 16 | 12 | 14 | 129 | 0.027152 | 126.9554 | 604,024.8 |
