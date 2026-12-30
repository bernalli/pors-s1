<!-- SPDX-License-Identifier: MIT -->

# 10 — PORS-S1 v2 Pareto sweep and M1 Pro release results

Research candidates only. The gas winners trade substantially longer key generation for fewer bytes. **The two-layer SHA2 profile has the strongest measured case for further work.** All four target budgets stayed below 30 ms in every measured two-layer signing run. The EVM candidate met 200 ms on average, with four slower samples. No v2 Solidity execution or deployment was measured. **None of the three candidates is CONSTRAINTS core-track compliant as measured** (see [CONSTRAINTS status](#constraints-status)): the two Keccak winners relax the §4 phone-performance constraint through their h18 / h20 key generation, and the SHA2 profile has no EVM verifier or EIP-7623 pricing.

## Recommendations

| Candidate | Q per key | Top + bottom | H, k, z, m_max | n, L, S | Max B/sig | L0 slots | Keygen work |
| --- | ---: | --- | --- | --- | ---: | ---: | ---: |
| PORS-S1-160-EVM-V2 | 2,048 | 18 + 0 | 18, 10, 5, 118 | 20, 27, 1229 | 3,483 | 655 | 454,557,695 Keccak-f |
| PORS-S1-160-SHA2-V2 | 65,536 | 9 + 10 | 15, 15, 7, 135 | 20, 27, 850 | 4,486 | 1,926 equivalent | 1,762,302 ARM SHA2 blocks |
| PORS-S1-128-V2 | 4,096 | 20 + 0 | 16, 9, 6, 86 | 16, 22, 1038 | 2,215 | 494 | 1,480,589,311 Keccak-f |

- **EVM** saves 240 B/sig and 6.0% modeled uncached gas versus v1 STARK. Use the full path by default. A verified t4 cache crosses the 295k target under the model. Use t8 for the lowest recurring gas if repeated use pays for deployment and activation. Retain the full path for the prover and as a per-chain fallback.
- **SHA2** uses 9 + 10 for minimum keygen work at 65,536. At equal total height, 10 + 9 doubles top-tree work and cuts measured median signing to 14.62 ms. Keep d=1 h18 when signature size matters more than key generation. The 623 B difference includes a 543 B second WOTS+C section and 80 B from different PORS and height choices.
- **Compact** restores the 128/64 cap through 4Q and saves 256 B/sig and 9.3% modeled uncached gas versus S1-16-128. Its h20 tree makes it an expensive restore. Use it only where key generation can run in advance. The cap no longer holds at 8Q: 125.89 bits there is below the CONSTRAINTS §3 floor of 128 classical bits, so over-use past 4Q after a restore breaks that floor. Its modeled gas also has no execution headroom (see [two-of-four gas](#two-of-four-gas-at-the-cap)).

### CONSTRAINTS status

[CONSTRAINTS](../CONSTRAINTS.md) §4 requires practical key generation, signing latency and RAM on a modern smartphone. Its preamble requires any variant that relaxes a constraint to declare it and stay on an experimental track.

- **EVM-V2 and 128-V2 relax §4 (phone performance). Treat both as experimental-track candidates.** A cold path costs one full keygen per key. That happens on first use, after a restore, or after `Library/Caches` is purged ([08](08-mobile-keygen-coldpath-and-ram-brief.md)). Measured four-worker M1 Pro keygen is 27.0–28.9 s for EVM-V2 and 97.8–107.2 s for 128-V2. Scale by the 08 ratio from M1 Pro four cores to iPhone all cores (3.42 s → ≈5.3 s, [E]). That gives about 42–45 s and 152–166 s per key. One confirmation that must rebuild both A and B doubles this to about 84–90 s and 5.0–5.5 min. For comparison, 08 hides about 5.3 s for v1 S1-20-160 behind onboarding (M3). The warm signing times below assume the full top tree stays resident: 10.5 MB per key for EVM-V2 and 33.6 MB for 128-V2, twice that for A and B on one phone. Smaller 08-style level caches trade that RAM for a subtree rebuild on every signature. No iPhone keygen was measured for v2.
- **SHA2-V2 (9+10) meets the measured phone latency.** Keygen takes 9 ms and two-layer signing stays under 30 ms on M1 Pro. However, it has no EVM verifier, gas or EIP-7623 pricing, so it does not meet the §4 EVM-viability constraint as stated. It remains a research profile.
- The 128-V2 8Q dip below 128 bits conflicts with the §3 restore-safety floor, as noted above.

Keep [CONSTRAINTS](../CONSTRAINTS.md) key symmetry, two distinct full signatures, generation and slot binding, chain-independent rekey, independent randomizers, raw-action μ and strict index checks. Count distinct signed actions globally per key across chains, backups and pending requests. Q is a soft per-generation signing budget. No tier, trusted service or mandatory cache enters the design.

## Security gates and search

The [reference DP](../scripts/pors_s1_security_dp.py) and [SPEC §1](../SPEC.md) define the eligibility test. These are hash-capped classical / Grover **bounds in the project model**. They assume uniform disjoint leaf bits, deterministic signing and one fixed child root per top WOTS key. The d=2 claim uses the total height and separately addressed layers and subtrees. It still needs an independent composition review.

**Composition convention.** Every cell reports `min(8n, PORS bits)`, as in the reference DP and v1. It is not a union bound. With unique ADRS, the WOTS+C and XMSS layers add no subset term: a constant-sum digit vector cannot dominate another one. Their forgery cost reduces to the generic n-byte second-preimage term, which [SPEC §3](../SPEC.md) writes as `ε ≈ ε_PORS + q·2^-8n`. The integer gate guarantees PORS bits ≥ 8n at 1×Q, and also at 4×Q for compact. Summing the two terms instead therefore gives a value in [8n−1, 8n) for those cells, e.g. ≥ 159 rather than "160.00" and ≥ 127 rather than "128.00" for compact at 1× and 4×. The uncapped cells barely move under the sum: the EVM 4× cell drops from 155.13 to about 155.08, and the SHA2 d=2 4× cell drops from 150.89 by about 0.003. No n=16 profile can show 128.00 under the additive form. Read "128.00" as "the PORS term is not the bottleneck".

The explorer evaluates the same binomial sum through r=64 and charges the entire remaining tail at unit coverage before z. It factors the common power out of the binomial coefficients. Integer arithmetic encloses that power with outward rounding, doubling precision until the integer gate and both 55-digit logs agree. The tests compare to the original routine and an independent 10,485,760-bit denominator calculation at 524,288 draws. Tables round only for display. At high load, especially h15 and 8×65,536, the conservative tail dominates. Treat those cells as bounds.

### Selected profiles at each budget

The first seven rows reproduce v1. The SHA2 rows report Keccak-equivalent slots for comparison only. The SHA2 benchmark uses a different primitive and has no EVM deployment.

| Profile | Q | Top+bot | H/k/z/m/L/S | 1× | 2× | 4× | 8× | B/sig | Slots |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| S1-20-160 | 2048 | 15+0 | 16/12/14/131/27/1210 | 160.00/80.00 | 156.75/78.37 | 152.55/76.28 | 147.77/73.89 | 3723 | 688 |
| S1-20-134 | 4096 | 14+0 | 16/10/14/107/27/1210 | 134.21/67.10 | 130.00/65.00 | 125.18/62.59 | 119.63/59.81 | 3183 | 659 |
| S1-16-128 | 4096 | 14+0 | 16/10/14/107/22/1000 | 128.00/64.00 | 128.00/64.00 | 125.18/62.59 | 119.63/59.81 | 2471 | 548 |
| S1-20-160-STARK | 2048 | 15+0 | 16/12/14/131/27/1243 | 160.00/80.00 | 156.75/78.37 | 152.55/76.28 | 147.77/73.89 | 3723 | 655 |
| S1-20-160-BALANCED | 4096 | 16+0 | 15/14/12/134/27/1250 | 160.00/80.00 | 158.71/79.36 | 154.03/77.02 | 148.70/74.35 | 3843 | 656 |
| S1-20-160L-FAST | 4096 | 16+0 | 14/16/12/135/27/1255 | 160.00/80.00 | 157.93/78.96 | 152.78/76.39 | 146.91/73.45 | 3903 | 656 |
| S1-20-160L-TIGHT | 4096 | 16+0 | 16/12/14/129/27/1241 | 160.00/80.00 | 156.75/78.37 | 152.55/76.28 | 147.77/73.89 | 3703 | 656 |
| EVM | 2048 | 18+0 | 18/10/5/118/27/1229 | 160.00/80.00 | 157.78/78.89 | 155.13/77.56 | 152.19/76.09 | 3483 | 655 |
| EVM | 4096 | 19+0 | 18/10/5/118/27/1230 | 160.00/80.00 | 157.78/78.89 | 155.13/77.56 | 152.19/76.09 | 3503 | 655 |
| EVM | 16384 | 20+0 | 17/11/7/118/27/1233 | 160.00/80.00 | 158.09/79.05 | 154.95/77.47 | 151.45/75.72 | 3543 | 655 |
| EVM | 32768 | 20+0 | 17/11/9/121/27/1236 | 160.00/80.00 | 156.95/78.47 | 153.45/76.72 | 149.50/74.75 | 3603 | 655 |
| EVM | 65536 | 20+0 | 17/12/2/124/27/1241 | 160.00/80.00 | 156.75/78.37 | 152.55/76.28 | 147.77/73.89 | 3683 | 655 |
| SHA2 | 2048 | 15+0 | 14/16/10/135/27/850 | 160.00/80.00 | 155.93/77.96 | 150.78/75.39 | 144.91/72.45 | 3883 | 1054 |
| SHA2 | 2048 | 5+10 | 14/16/10/135/27/850 | 160.00/80.00 | 155.93/77.96 | 150.78/75.39 | 144.91/72.45 | 4426 | 1924 |
| SHA2 | 4096 | 15+0 | 15/15/7/135/27/850 | 160.00/80.00 | 156.50/78.25 | 150.89/75.45 | 144.45/72.23 | 3863 | 1052 |
| SHA2 | 4096 | 5+10 | 15/15/7/135/27/850 | 160.00/80.00 | 156.50/78.25 | 150.89/75.45 | 144.45/72.23 | 4406 | 1922 |
| SHA2 | 16384 | 16+0 | 17/12/10/135/27/850 | 160.00/80.00 | 155.77/77.89 | 150.29/75.14 | 143.96/71.98 | 3823 | 1047 |
| SHA2 | 16384 | 7+10 | 15/15/7/135/27/850 | 160.00/80.00 | 156.49/78.25 | 150.89/75.45 | 144.45/72.23 | 4446 | 1924 |
| SHA2 | 32768 | 17+0 | 17/12/10/135/27/850 | 160.00/80.00 | 155.77/77.89 | 150.29/75.14 | 143.96/71.98 | 3843 | 1048 |
| SHA2 | 32768 | 8+10 | 15/15/7/135/27/850 | 160.00/80.00 | 156.49/78.25 | 150.89/75.45 | 144.45/72.23 | 4466 | 1925 |
| SHA2 | 65536 | 18+0 | 17/12/10/135/27/850 | 160.00/80.00 | 155.77/77.89 | 150.29/75.14 | 143.96/71.98 | 3863 | 1049 |
| SHA2 | 65536 | 9+10 | 15/15/7/135/27/850 | 160.00/80.00 | 156.49/78.25 | 150.89/75.45 | 144.45/72.23 | 4486 | 1926 |
| compact | 4096 | 20+0 | 16/9/6/86/22/1038 | 128.00/64.00 | 128.00/64.00 | 128.00/64.00 | 125.89/62.94 | 2215 | 494 |

### Controlled height comparison

Fix H16, k12, z14, m131, n20, L27 and S1210. Each cell gives classical bits at 1× / 2× / 4× / 8×. Grover bits are half before rounding. The CLI emits both for every cell, with d=1 and d=2 bottom height 8 as in [09 §A.4](09-auto-rekey-and-device-bound-fastlane.md). Splits with the same total h have identical occupancy.

| Q | h15 | h16 | h17 | h18 | h19 | h20 |
| --- | --- | --- | --- | --- | --- | --- |
| 2048 | 160.00 / 156.75 / 152.55 / 147.77 | 160.00 / 160.00 / 156.75 / 152.55 | 160.00 / 160.00 / 160.00 / 156.75 | 160.00 / 160.00 / 160.00 / 160.00 | 160.00 / 160.00 / 160.00 / 160.00 | 160.00 / 160.00 / 160.00 / 160.00 |
| 4096 | 156.75 / 152.55 / 147.77 / 142.29 | 160.00 / 156.75 / 152.55 / 147.77 | 160.00 / 160.00 / 156.75 / 152.55 | 160.00 / 160.00 / 160.00 / 156.75 | 160.00 / 160.00 / 160.00 / 160.00 | 160.00 / 160.00 / 160.00 / 160.00 |
| 16384 | 147.77 / 142.29 / 135.96 / 128.66 | 152.55 / 147.77 / 142.29 / 135.96 | 156.75 / 152.55 / 147.77 / 142.29 | 160.00 / 156.75 / 152.55 / 147.77 | 160.00 / 160.00 / 156.75 / 152.55 | 160.00 / 160.00 / 160.00 / 156.75 |
| 32768 | 142.29 / 135.96 / 128.66 / 120.32 | 147.77 / 142.29 / 135.96 / 128.66 | 152.55 / 147.77 / 142.29 / 135.96 | 156.75 / 152.55 / 147.77 / 142.29 | 160.00 / 156.75 / 152.55 / 147.77 | 160.00 / 160.00 / 156.75 / 152.55 |
| 65536 | 135.96 / 128.66 / 120.32 / 78.71 | 142.29 / 135.96 / 128.66 / 120.32 | 147.77 / 142.29 / 135.96 / 128.66 | 152.55 / 147.77 / 142.29 / 135.96 | 156.75 / 152.55 / 147.77 / 142.29 | 160.00 / 156.75 / 152.55 / 147.77 |

### Repeated invocations on one position

These conditional bounds use the SPEC subset term with z, capped at 8n and 4n. They answer a different question from the occupancy-weighted Q table. In particular 4×Q does not force four invocations on each position.

| Profile | r=1 | r=2 | r=4 | r=8 | r=16 |
| --- | --- | --- | --- | --- | --- |
| EVM 2,048 | 160/80 | 145.71/72.86 | 133.55/66.77 | 122.63/61.31 | 112.19/56.10 |
| SHA2 9+10 | 160/80 | 160/80 | 146.15/73.07 | 129.71/64.85 | 114.04/57.02 |
| Compact | 128/64 | 115.96/57.98 | 105.04/52.52 | 95.22/47.61 | 85.84/42.92 |

### Search domain and stop log

- All five Q values and h15–20. Compact uses Q=4,096 to match v1. The 160-bit gate requires 160/80 at Q and at least 150 classical at 4Q. Compact requires 128/64 through 4Q. The sweep takes the least integer z meeting both gates. Higher z at a fixed shape increases expected work. It rejects digest usage above 256 bits, z above 21 and at least 3M F draws, which already exceed the timing model.
- w=64, L=27 or 28 for n20, L=22 or 23 for n16. Search m=118–135 for n20. Compact extends down to 80 because v1 already uses 107. A cap of 118 with h15, L22 and even k7 already costs 2,615 B/sig. For EVM use monotone search for the smallest S meeting AIR, then increase S as needed to reach the target floor within the signer budget. SHA2 uses the modal sum and tests every positive layer split until increasing bottom work exceeds the time limit.
- Screening uses expected signing below 200 ms for both Keccak tracks and below 30 ms for SHA2. These are model choices. The estimate adds 2 ms, charges 15k Keccak or 40k SHA2 logical hashes/ms, weights serial chain work by four, adds 10 or 24 hash equivalents per zero-tail pass, and charges 105 or 19 µs per cold bottom leaf respectively. The measured samples below take precedence.
- Within each budget and layer count, `--frontier` filters dominated vectors. EVM minimizes t8 gas, then uncached gas, time and keygen. Compact prioritizes uncached gas, then time, t8 and keygen. SHA2 minimizes keygen blocks, then signing time and bytes. The stopping criterion tracks the largest relative improvement in any primary objective across these groups. Secondary trade-offs can still change. Counts are feasible track/profile rows after pruning.

| Iteration | Additional grid | Rows | Best primary gain |
| --- | --- | ---: | ---: |
| Base | H14–18, k7–16 | 72,399 | Initial |
| 1 | H14–18, k17–18 | 1,143 | 0.000% |
| 2 | H13, k7–19 | 11,683 | 0.000% |
| 3 | H19, k7–13 | 1,555 | 0.000% |

**Stopped after iteration 3** with 86,780 feasible rows and three consecutive gains below 2%. H12 and H20 PORS expansions were skipped. XMSS h20 was included throughout. The recommendations are grid winners, with no global optimality claim.

## Exact counts and EIP-7623

### Octopus and WOTS+C

For H16 k12 z14 the [07](07-eip7623-calldata-compression-brief.md) estimate of 4.7M draws at m125 becomes **2,923,828**. At m127 the exact expectation rounds to **1,297,765**. The CDF conditions on distinct indices. The expected number of raw ctrF attempts is `2^z / (Pr[distinct] × CDF)`, including the successful draw. For each WOTS layer use `1 / wotsc_sum_prob(64,L,S)`. These unbounded geometric means describe work before finite-counter truncation. No Gaussian approximation enters the filter.

| m | CDF | F draws | m | CDF | F draws |
| --- | --- | --- | --- | --- | --- |
| 118 | 0.000236916 | 69224943 | 127 | 0.012637499 | 1297765 |
| 119 | 0.000382800 | 42843525 | 128 | 0.018639113 | 879898 |
| 120 | 0.000613134 | 26748649 | 129 | 0.027152048 | 604025 |
| 121 | 0.000973256 | 16851184 | 130 | 0.039039028 | 420105 |
| 122 | 0.001530548 | 10715452 | 131 | 0.055365632 | 296222 |
| 123 | 0.002383840 | 6879869 | 132 | 0.077385075 | 211934 |
| 124 | 0.003675792 | 4461762 | 133 | 0.106519042 | 153968 |
| 125 | 0.005609259 | 2923828 | 134 | 0.144238856 | 113704 |
| 126 | 0.008467185 | 1936950 | 135 | 0.191967804 | 85434 |

| Profile | E[F] | E[W] per layer | E[F+dW] | Logical keygen hashes | Retained top-tree B |
| --- | ---: | ---: | ---: | ---: | ---: |
| S1-16-128 14+0 | 1577516 | 144026 | 1721542 | 23101439 | 524272 |
| S1-20-160-STARK 15+0 | 296222 | 1516180 | 1812402 | 56688639 | 1310700 |
| S1-20-160-BALANCED 16+0 | 169156 | 2128657 | 2297814 | 113377279 | 2621420 |
| EVM 18+0 | 191449 | 787614 | 979063 | 453509119 | 10485740 |
| SHA2 18+0 | 413342 | 242 | 413584 | 453509119 | 10485740 |
| SHA2 9+10 | 98301 | 242 | 98785 | 885759 | 20460 |
| compact 20+0 | 1567051 | 922799 | 2489849 | 1478492159 | 33554416 |

A cached top tree has `2^(top+1)−1` nodes. Logical keygen uses `(64L+2)·2^top−1` hashes. Keccak-f adds `floor((42+Ln)/136)` per leaf for WOTS_PK. The ARM block counter includes one shared secret-prefix compression per leaf, L suffixes, 126L chain blocks, padded WOTS_PK and two blocks per parent. A cold d=2 signing operation also builds one bottom tree, e.g. 3,524,606 ARM blocks at bottom height 10. RAM figures exclude transient trees and allocator overhead.

Counters occupy 32 and 24 bits. The probability of exhausting W for one fixed root is `(1−1/E[W])^(2^24)`, approximately 5.61×10⁻¹⁰ for EVM and 1.27×10⁻⁸ for compact. A deterministic retry on that root repeats the same search. Production adoption needs an explicit exhaustion policy. No overflow or retry was observed in the benchmark.

### Bytes and slots

Each maximum signature uses `20+3d+n(k+m_max+dL+h−t)` bytes. A two-signature CALL adds 52 bytes and the payload. The prover retains t=0 paths. The six-byte fixture CALL absorbs `134 + n + 6` bytes for `μ`, or 160 B at n20 and 156 B at n16 ([SPEC §6.2](../SPEC.md#62-keccak-256-rate-boundaries)). That CALL and REKEY therefore each use two μ blocks. Two blocks cover CALL payloads up to 117 B at n20 and 121 B at n16. Longer payloads add one slot per extra 136-byte block and are not counted here. The second block adds one slot to the default one-block convention in [06](06-t3-montecarlo-and-q-degradation.md). Under this accounting, v1 S1-20-160L-TIGHT, BALANCED and FAST need 656 slots, which exceeds the 655-slot (2^14-row) budget. Among the 160-bit profiles, only S1-20-160-STARK and the v2 EVM profiles fit (the n=16 profiles also fit at 548 and 494 slots). The EVM profile uses 16,375 of 16,384 rows per signature. A second layer adds a digest, active steps, maximum skips and padded public-key blocks. These are counts for the specified AIR model. They do not certify a compiled circuit or an entire quorum in a single trace.

### Two-of-four gas at the cap

The following is the [repository model](../PARETO_VERIFIED.md) at maximum signature length with 156 header tokens and 3.98828 tokens per signature byte. E uses 15,000 + 192 times the verifier permutations per signature, excluding skip slots. The 192 is 2 signatures × 96 gas, per the [SPEC](../SPEC.md) `E = 2·Keccaks·96 + 15k` convention. Add 2,700 − 180t for nonzero cache depths per [07 §7a](07-eip7623-calldata-compression-brief.md). USD throughout uses 3 gwei and $3,000/ETH. Model values are rounded to the nearest gas. Cached v1 columns are counterfactual.

| Profile | Q | B/sig t0 | t0 gas/USD | t4 gas/USD | t6 gas/USD | t8 gas/USD |
| --- | --- | --- | --- | --- | --- | --- |
| S1-20-160 | 2048 | 3723 | 319527/$2.88 | 313146/$2.82 | 309955/$2.79 | 306765/$2.76 |
| S1-20-134 | 4096 | 3183 | 276454/$2.49 | 270073/$2.43 | 266882/$2.40 | 263691/$2.37 |
| S1-16-128 | 4096 | 2471 | 219661/$1.98 | 217738/$1.96 | 216357/$1.95 | 214976/$1.93 |
| S1-20-160-STARK | 2048 | 3723 | 319527/$2.88 | 313146/$2.82 | 309955/$2.79 | 306765/$2.76 |
| S1-20-160-BALANCED | 4096 | 3843 | 329099/$2.96 | 322718/$2.90 | 319527/$2.88 | 316337/$2.85 |
| S1-20-160L-FAST | 4096 | 3903 | 333885/$3.00 | 327504/$2.95 | 324313/$2.92 | 321123/$2.89 |
| S1-20-160L-TIGHT | 4096 | 3703 | 317932/$2.86 | 311551/$2.80 | 308360/$2.78 | 305170/$2.75 |
| EVM | 2048 | 3483 | 300384/$2.70 | 294002/$2.65 | 290812/$2.62 | 287621/$2.59 |
| EVM | 4096 | 3503 | 301979/$2.72 | 295598/$2.66 | 292407/$2.63 | 289216/$2.60 |
| EVM | 16384 | 3543 | 305170/$2.75 | 298788/$2.69 | 295598/$2.66 | 292407/$2.63 |
| EVM | 32768 | 3603 | 309955/$2.79 | 303574/$2.73 | 300384/$2.70 | 297193/$2.67 |
| EVM | 65536 | 3683 | 316337/$2.85 | 309955/$2.79 | 306765/$2.76 | 303574/$2.73 |
| compact | 4096 | 2215 | 199241/$1.79 | 199010/$1.79 | 197629/$1.78 | 196248/$1.77 |

Cache t4/6/8 stores 1,280/5,120/20,480 public bytes per four-key configuration at n20. Validate against all roots, clear on rekey, never mandate activation and omit only the top siblings on activated chains. Deployment and activation are excluded from recurring costs. At Q=32,768 and 65,536 the primary EVM rows miss the cached 295k target. The last row of the 160-bit EVM series also misses 310k uncached.

**Unmodeled execution.** The 15,000 base is a convention. It does not itemize the account's fixed CALL costs in the v1 [account](../contracts/src/PorsS1Account.sol) layout:

- three cold SLOADs (two key slots and slot 4): 6,300
- the nonce SSTORE: 2,900, or 20,000 on the first CALL from a zero slot
- the cold `to` access: 2,600, plus 9,000 for a nonzero value and another 25,000 if the value goes to an empty account
- memory expansion to about 7.4 KB: about 0.8k

That is about 12.6k before hashing without value and about 21.6k with an ETH value, excluding callee execution. Any slack must come from the 96 gas charged per permutation per signature, which is above 07 §8's ≈65 gas per chain step. That slack is unmeasured. The EVM rows are insensitive to this: the floor binds with ≈30.5k modeled headroom (6T − E at t0) and ≈29.9k in the signed fixture, so the total stays at the floor until unmodeled E exceeds that. **The compact rows are not.** Modeled headroom is only ≈168 gas at t0, and the fixture already exceeds 6T. Every unmodeled gas unit adds 1:1 to 199,241 and to the cached compact cells. Treat those cells as estimates with no floor cushion until a v2 receipt exists.

### Exact signed-fixture accounting

The Rust driver signed the same nonce-1 six-byte CALL with two different fixture keys and verified both full signatures. Each cache scenario strips t nodes per path and sets the proposed mask flag. For measured length N and zero count Z, [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623) gives `T=4N−3Z` and **exact total gas = floor + max(0, E−6T)**. E is net execution. The floor is the exact charge when E ≤ 6T. Each row supplies the complete piecewise cost. The estimated E column uses the conservative cap model above even when realized m is smaller.

| Profile | Cache | N | Z | T | Floor gas/USD | 6T | E estimate | Gas/USD at estimated E | 64/B gas/USD | 8141 proxy gas/USD |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| EVM | t0 | 7004 | 59 | 27839 | 299390 / $2.69 | 167034 | 137112 | 299390 / $2.69 | 469256 / $4.22 | 457256 / $4.12 |
| EVM | t4 | 6844 | 59 | 27199 | 292990 / $2.64 | 163194 | 139092 | 292990 / $2.64 | 459016 / $4.13 | 447016 / $4.02 |
| EVM | t6 | 6764 | 59 | 26879 | 289790 / $2.61 | 161274 | 138732 | 289790 / $2.61 | 453896 / $4.09 | 441896 / $3.98 |
| EVM | t8 | 6684 | 59 | 26559 | 286590 / $2.58 | 159354 | 138372 | 286590 / $2.58 | 448776 / $4.04 | 436776 / $3.93 |
| compact | t0 | 4440 | 47 | 17619 | 197190 / $1.77 | 105714 | 106776 | 198252 / $1.78 | 305160 / $2.75 | 293160 / $2.64 |
| compact | t4 | 4312 | 47 | 17107 | 192070 / $1.73 | 102642 | 108756 | 198184 / $1.78 | 296968 / $2.67 | 284968 / $2.56 |
| compact | t6 | 4248 | 47 | 16851 | 189510 / $1.71 | 101106 | 108396 | 196800 / $1.77 | 292872 / $2.64 | 280872 / $2.53 |
| compact | t8 | 4184 | 46 | 16598 | 186980 / $1.68 | 99588 | 108036 | 195428 / $1.76 | 288776 / $2.60 | 276776 / $2.49 |

The compact fixture exceeds the modeled floor threshold even uncached. Its floor alone would understate the model charge. The 64/B column is the uniform-floor scenario and the 8141 column uses N as a frame-length proxy at 9,000 + 64N. For the CONSTRAINTS EIP-8563 sensitivity, if cheaper Keccak reduces E by Δ, substitute E−Δ above. Maximum savings at modeled E are zero for EVM and the excess over 6T for compact. No opcode price is assumed.

**Release boundary.** The checked-in [account](../contracts/src/PorsS1Account.sol) implements fixed v1 index lanes, sums, tree paths and masks. It cannot execute these v2 fixtures or the proposed cache. There is no measured v2 E, receipt, bytecode size or Prague/Osaka parity claim here. Validate those gates before deploying. The tests reproduce the v1 KAT floor of 319,130 gas ($2.87) from its 7,484 bytes, check both sides of the pricing kink and test unequal proof lengths.

## Live four-worker release measurements

Apple M1 Pro, six performance and two efficiency cores, Darwin arm64, rustc 1.100.1, opt-level 3 and one codegen unit. Four unpinned workers include the caller. The release driver uses the [offline reference](../offchain-sha256-bench/README.md) with its ARMv8 SHA2 and portable Keccak backends. It runs in a temporary directory, widens the index reader to cover unaligned fields through 20 bits and threads layer/tree fields through ADRS. The committed reference stays unchanged. Two-layer signing rebuilds the bottom XMSS tree on every call, signs its fixed root with the top WOTS key, serializes both paths and verifies the entire signature back to the public root. This is a benchmark prototype with local test IDs.

Each key gets a warmup CALL. For Keccak the driver times 15 more actions per key on two keys. For SHA2 it times 30 on one key. Times cover one signature including both searches, tree work and serialization. Verification is serial. All timed signatures verified. Columns report wall-clock samples, median of the middle two and nearest-rank p95. Keygen has just one sample per key. A pair of keygen values denotes separate keys. The first 32-leaf SHA2 tree used the serial small-tree path, so its elapsed time exceeds that of the 128-leaf tree despite its lower hash count.

| Profile | Q | Keygen ms | Mean sign ms | Median ms | p95 ms | Below limit /30 | Median verify µs | Actual B/sig |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | --- |
| v1 STARK Keccak | 2,048 | 3471.796 / 3945.459 | 115.765 | 86.946 | 408.947 | 28 | 157.40 | 3523–3723 |
| EVM v2 | 2,048 | 28907.760 / 26996.102 | 118.056 | 111.058 | 248.219 | 26 | 154.08 | 3383–3483 |
| v1 S1-16-128 | 4,096 | 1615.583 / 1639.106 | 103.343 | 72.723 | 236.639 | 24 | 126.42 | 2311–2471 |
| Compact v2 | 4,096 | 97832.022 / 107156.792 | 145.601 | 131.208 | 276.912 | 23 | 116.77 | 2135–2215 |
| v1 BALANCED SHA2 | 4,096 | 1221.926 | 38.880 | 25.217 | 166.929 | 17 | 43.90 | 3723–3843 |
| SHA2 h16 | 16,384 | 1390.783 | 18.754 | 16.436 | 46.892 | 27 | 73.00 | 3663–3823 |
| SHA2 h17 | 32,768 | 2536.093 | 12.675 | 10.876 | 22.181 | 29 | 67.42 | 3703–3843 |
| SHA2 h18 | 65,536 | 4801.129 | 15.069 | 12.596 | 29.031 | 29 | 72.31 | 3743–3863 |
| SHA2 5+10 | 4,096 | 4.061 | 23.144 | 22.525 | 27.079 | 30 | 122.15 | 4286–4406 |
| SHA2 7+10 | 16,384 | 2.434 | 22.374 | 21.915 | 24.743 | 30 | 121.33 | 4306–4446 |
| SHA2 8+10 | 32,768 | 4.610 | 23.160 | 22.857 | 25.377 | 30 | 122.04 | 4346–4466 |
| SHA2 9+10 | 65,536 | 9.137 | 22.943 | 22.619 | 25.410 | 30 | 123.77 | 4306–4486 |
| SHA2 10+9 | 65,536 | 18.102 | 15.901 | 14.624 | 24.445 | 30 | 129.87 | 4366–4486 |

Limits are 200 ms Keccak and 30 ms SHA2. Treat the Keccak target as a mean constraint. If every signature or p95 must stay below 200 ms, **neither measured Keccak v2 candidate qualifies**. No finite sample guarantees a hard bound on geometric searches. The SHA2 choice exchanges longer signatures and slower verification for a roughly 525× reduction in measured keygen time versus h18 at the same Q. M1 Pro results give no iPhone timing guarantee.

## Reproduction

Run at repository root. The environment settings keep temporary files inside the scripts directory and disable Python/pytest caches. The release builds use the local Rust sources and fixed synthetic inputs. They emit only aggregate statistics, lengths and costs.

```sh
export TMPDIR="$PWD/scripts"
export PYTHONDONTWRITEBYTECODE=1
export PYTEST_ADDOPTS="-p no:cacheprovider"
python3 scripts/pors_s1_pareto_v2.py
python3 scripts/pors_s1_pareto_v2.py --frontier
python3 scripts/pors_s1_pareto_v2.py --bench sha
python3 scripts/pors_s1_pareto_v2.py --bench evm
python3 scripts/pors_s1_pareto_v2.py --bench compact
python3 scripts/pors_s1_pareto_v2.py --bench v1
python3 scripts/pors_s1_pareto_v2.py --tx 7004 59 137112
python3 -m pytest -q \
  scripts/test_pors_s1_dp.py \
  scripts/test_pors_s1_security_dp.py \
  scripts/test_pors_s1_t3_degradation.py \
  scripts/test_pors_s1_pareto_v2.py
ruff check --no-cache scripts
```

The measured run used the v2 suite followed by v1. The final `--bench all` includes v1 as well. Use `--bench sha`, `--bench evm`, `--bench compact` or `--bench v1` for separate runs. Use `--all` for every feasible sweep row. The three arguments of `--tx` are N, Z and net E. The example uses modeled E.

At commit time, the DP and Pareto suite listed above passed **111 tests and 8 subtests**. Ruff and `rustfmt --edition 2024 --check scripts/pareto_v2_bench.rs` also passed.
