# 07 — EIP-7623 calldata-byte compression brief (S1-20-160, 2-of-4 CALL)

> **Historical snapshot.** Exact dynamic programming superseded the Gaussian
> Octopus tail estimates in this brief. See [analysis 06](06-t3-montecarlo-and-q-degradation.md)
> and [`pors_s1_security_dp.py`](../scripts/pors_s1_security_dp.py).

> Tags follow [SPEC.md](../SPEC.md): **[U]** measured · **[A]** analytic/exact · **[E]** estimate · **[D]** needs the exact DP in `scripts/pors_s1_security_dp.py` before it can be relied on.
> Scope: shrink calldata without dropping below 160/80 bits, without signer state, without secrets leaving the device, and without a mandatory bundler.

## 0. Bottom line

1. **The headroom is a ceiling, not something you can spend.** At the floor, each nonzero byte removed saves 40 gas but also **cuts headroom by 24 gas**, because 6T falls. No mechanism found here buys calldata with execution at < 16 gas/B except **public-data caching**.
2. **Two mechanisms are worth doing. Together they get below 300k at full 160/80 security:**
   - **Tighter Octopus `m_max`** through more `ctrF` grinding. Security is unchanged, by the zero-credit bound in SPEC §1.
   - **An on-chain XMSS top-t cache** holding public nodes, stored as a CREATE2 data contract.

   P3 (m127 + t8) lands at **≈299,986 gas (−6.0%)**. P4 (m125 + t8) lands at **≈296,796 gas (−7.0%)**.
3. **Rejected:**
   - **n=19:** 152/76 bits.
   - **Shared R:** drops to 128 bits if one key is compromised.
   - **WOTS w=128 or w=256:** execution blows past the kink.
   - **Zero-byte grinding** and **wire nits:** each < 0.2%.
4. **Raw wire is already done.** It avoids ≈3.5k gas of ABI overhead. What's left in wire packing is ≤ 150 gas.

## 1. Baseline decomposition (KAT `S1-20-160` CALL, mask=9, realized m = 131 / 130)

`gas = 21,000 + max(10T, 4T + E)`, with `T = 4N + Z`. The measured 319,130 sits on the floor, so **T = 29,813** and 6T = 178,878 [U].
The wire length 52 + 6 + 3,723 + 3,703 = **7,484 B** gives `Z = (4·7,484 − T)/3 = 41` and **N = 7,443** [A].

| Section (×2 sigs) | Bytes | Share | ≈ floor gas (39.9 gas/B) | Compressible? |
|---|---:|---:|---:|---|
| Octopus auth nodes (131+130)·20 | 5,220 | 69.7% | ≈208.2k | **yes**: via m (§4) |
| WOTS+C chains 2·27·20 | 1,080 | 14.4% | ≈43.1k | only via L (§3) |
| XMSS path 2·15·20 | 600 | 8.0% | ≈23.9k | **yes**: cache (§7) |
| PORS leaf secrets 2·12·20 | 480 | 6.4% | ≈19.1k | no (secret, k fixed by security) |
| Header 52 + data 6 (7 zero bytes) | 58 | 0.8% | ≈2.1k | ≤ 150 gas (§2) |
| R 2·16 | 32 | 0.4% | ≈1.3k | no (§6) |
| ctrF 2·4 + ctrW 2·3 (3 zero bytes) | 14 | 0.2% | ≈0.5k | ≤ 20 gas (§2) |
| **Total** | **7,484** | | **298,130 = 10T** | |

### Exchange-rate law [A]

For b nonzero bytes removed and ΔE extra execution gas:

| Regime | Condition | Δgas |
|---|---|---|
| Floor binds (today) | `ΔE ≤ 28,485 − 24·b` | **−40·b**, and ΔE is free |
| Past the kink | `ΔE > 28,485 − 24·b` | −16·b + ΔE (1:1 penalty) |

- **To reach ≤ 300,000:** need `10T ≤ 279,000`, i.e. ΔT ≥ 1,913, i.e. **b ≥ 479 B/tx (≈240 B/sig)**. That leaves **16,989 gas** of execution budget.
- **With ΔE = 0,** up to **1,186 B/tx** can be removed before the kink, so the floor regime holds for everything in this brief.

## 2. Mechanism 1: wire/ABI packing

The account already uses a raw `fallback` with no selector, no ABI words, and variable-length m (exact `calldatasize` check). Gains already banked relative to ABI encoding [A]:

| Avoided ABI overhead | Bytes (mostly zero) | Gas avoided |
|---|---:|---:|
| selector + 3 offsets + 3 lengths + tail padding (3 dynamic `bytes`) | ≈244 | ≈2.9k |
| header fields as 32-byte words (nonce, validUntil, to, value, dataLen) | ≈108 | ≈1.0k |
| fixed-length signatures (pad to m_max with zeros) | 20·(m_max−m) | 200–600 per sig |

Remaining options (total ≤ 0.05%):

| Change | ΔB/sig | Δgas/tx | Note |
|---|---:|---:|---|
| ctrF 4→3 B | −1 (zero byte) | −20 | Expected ctrF ≈ 2^18–2^22. Pr[no hit in 2^24] = e^−64 at p = 2^−18. On exhaustion, re-derive R = PRF(sk, M, j). Stays deterministic and stateless. |
| ctrW stays 3 B | 0 | 0 | Expected ≈ 2^18 [E]. The top byte is often nonzero. |
| op+mask merged into 1 B | — | −40 | 12 legal values |
| varint value / validUntil | — | ≈ −40…−80 | Leading zeros already cost only 10 gas each |
| dataLen u16 | 0 | 0 | Required. m depends on μ, which depends on data, so length can't be inferred. |

**Verdict:** noise. Only fold these in if the wire is changing for other reasons.

## 3. Mechanism 2: WOTS+C (w, L) trade-off

- **Forgery bound.** With a target sum, any dominating digit vector with the same sum is the identical vector, so security = `L·log2 w` bits. That has to be ≥ 160, which rules out **w=64, L=26 (156 bits)**.
- **Verifier cost.** `V = L(w−1) − S` chain steps at ≈65 gas/step [E, opcode count of `chainN` bodies]. The signer grinds ctrW at `1/p_S`.
- **How S is chosen.** S is placed so p_S ≈ 2^−18, matching today's S=1210 (Gaussian estimate, 3.74σ [E]). Bounded-uniform tails are lighter than Gaussian, so the real S is lower and V higher. That only makes the rejection stronger.

| w | L | bits | chain B | ΔB/sig | S | V/sig | ΔE/tx | Headroom after bytes | Tx gas | Keygen × | Verdict |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 64 | 27 | 162 | 540 | 0 | 1210 | 491 | 0 | 28,485 | 319,130 | 1.00 | baseline |
| 64 | 26 | 156 | 520 | −20 | — | — | — | — | — | — | ✗ < 160 |
| 128 | 23 | 161 | 460 | −80 | ≈2,061 | ≈860 | **+48.0k** | 24,645 | ≈336.1k (+17.0k) | 1.72 | ✗ past kink |
| 128 @ p_S=2^−24 | 23 | 161 | 460 | −80 | ≈2,274 | ≈647 | +20.3k | 24,645 | ≈312.8k (−6.4k) | 1.72 | ✗ dominated: 16.7M H/sig ≈ 3.9 s on 1 core |
| 256 | 20 | 160 | 400 | −140 | ≈3,671 | ≈1,429 | **+122k** | 21,765 | ≈408k | 3.00 | ✗ |

**Verdict: REJECT.** The only point that doesn't cross the kink (w=128 at 2^−24) saves the same −80 B/sig as m_max=127 (§4) but costs **10× the signer hashing**, plus 1.72× keygen and **+369 AIR slots**.

## 4. Mechanism 3: PORS+FP (H, k, z, m_max)

### 4a. Tighter m_max through ctrF grinding (recommended)

Security does not depend on m_max. The forger is given `m_auth ≤ m_max` for free (SPEC §1), and the leaf bits stay uniform.

The distribution model:
- `E[m_auth | H16, k12]` = **139.0** [A, level-sum closed form].
- σ ≈ 5.2 [E], fitted to p_fp(131) ≈ 2^−4 [D]. This agrees with the k10 case (σ ≈ 4.9).
- KAT cross-checks:
  - S1-20-160 has mean ctrF ≈ 2^17.6, which matches 2^14/2^−4.
  - S1-20-134 has mean ctrF ≈ 2^20.9, which confirms SPEC erratum (a).
- Realized m clusters about 0.5–1.5 below m_max (KAT values: 131/130/130/127), so ΔB ≈ 20·Δm_max.

| m_max | p_fp [E→D] | Trials 2^14/p | ≥ grind time (1 core / 4 cores / iPhone) | ΔB/sig | Δgas/tx | ΔE/tx | AIR Δslots |
|---:|---:|---:|---|---:|---:|---:|---:|
| 131 | 2^−4.0 | 2^18.0 (0.26M) | 0.06 / 0.015 / ≈0.02 s | 0 | 0 | 0 | 0 |
| 129 | 2^−5.2 | 2^19.2 (0.6M) | 0.14 / 0.035 / ≈0.05 s | −40 | −3.2k | −0.4k | −2 |
| **127** | 2^−6.6 | 2^20.6 (1.6M) | **0.37 / 0.09 / ≈0.13 s** | **−80** | **−6.4k** | −0.8k | −4 |
| **125** | 2^−8.2 | 2^22.2 (4.7M) | **1.08 / 0.27 / ≈0.39 s** | **−120** | **−9.6k** | −1.1k | −6 |
| 123 | 2^−9.9 | 2^23.9 (15.6M) | 3.6 / 0.9 / ≈1.3 s | −160 | −12.8k | −1.5k | −8 |
| 121 | 2^−11.9 | 2^25.9 (62M) | 14 / 3.6 / ≈5 s | −200 | −16.0k | −1.9k | −10 |

Notes on the table:
- Times assume 4.35M H/s per core. Each trial also costs index extraction and m evaluation, roughly ×1.3 [E].
- Grinding is embarrassingly parallel.
- The 4-byte ctrF is never exhausted for m_max ≥ 121.
- Contract change: one constant (`maxAuth` in `setParams`), plus signer parameters and regenerated KATs.

### 4b. Reshaping (H, k, z) at Q=2048, h=15 (aggregate via Poisson λ = 2^−4, verify with `pors_ht_security_bits`)

| (H, k, z) | Digest bits | Per-leaf r=1 | Aggregate @Q [E] | E[m] | m_max @ 2^18 trials | k+m | ΔB/sig | PORS tree/sign | Verdict |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 16, 12, 14 (base) | 221 | 177.2 | 160.5 [A] | 139.0 | 131 | 143 | 0 | 2^17.6 | — |
| 17, 11, 13 | 215 | 174.8 | ≈160.9 | ≈139.9 | ≈130.5 | ≈141.5 | ≈−30 | 2^18.6 (+45 ms) | defer |
| 18, 10, 14 | 209 | 172.2 | ≈161.2 | ≈138.6 | ≈131 | ≈141 | ≈−40 | 2^19.6 (+135 ms) | defer |
| 16, 11, 24 | 215 | 174.8 | ≈160.1 | 128.9 | z alone needs 2^24 | — | — | — | ✗ grind |
| 16, 11, 21, h=16 | 213 | 171.8 | ≈161.1 | 128.9 | ≥ 2^22 for ≤ −40 B | — | ≤ −40 | — | ✗ (+20 B XMSS, 2× keygen) |

Why reshaping doesn't pay:
- Dropping one unit of k costs about 10 bits of z, which is 2^10 more grinding. E[m] grows by about k per extra level of H.
- The best reshape saves ≤ 2 nodes (≈ 1%) and needs 17- or 18-bit index lanes plus 17- or 18-level `climb20`.
- This matches the README sweep (BALANCED/FAST/TIGHT): none of those beat H16 k12 on bytes.
- **Verdict:** defer. It falls below the stop threshold.

## 5. Mechanism 4: node truncation n=19

| | n=20 | n=19 |
|---|---:|---:|
| Generic tweakable-hash 2nd-preimage cap (ADRS removes multi-target) | 160 / 80 | **152 / 76** |
| Nodes/sig (k+m+L+h = 12+131+27+15) | 185 | 185 |
| ΔB/sig · Δgas/tx | — | −185 · −14.8k (−4.6%) |

- Every node class is on the critical path, so truncating any single class (for example only the XMSS path, −15 B/sig) still caps security at 152.
- Each byte of n is worth exactly 8 bits of security. There is no free byte.
- **Verdict: REJECT.** It violates the 160/80 target.

## 6. Mechanism 5: sharing per-tx fields across the 2 signatures

| Field | Already shared? | If shared | Security impact | Verdict |
|---|---|---|---|---|
| op, mask, nonce, validUntil, to, value, data | **yes**: one header, one μ action suffix | — | — | done |
| chainid, account, epoch | not on the wire (derived or stored) | — | — | done |
| R (16 B) | no | −16 B/tx, −0.64k (0.2%) | Signer B would use R_A. If key A is compromised (the threat 2-of-4 exists to tolerate), the attacker chooses B's R, finds a collision μ_B(M1) = μ_B(M2) in 2^128 work, gets B to sign M1, and replays it as M2. Result: **128 bits with one key compromised**. Mixing (R_B = H(R_A‖tag)) doesn't help. | ✗ REJECT |
| ctrF, ctrW | no | — | Each depends on its own root, keyTag and R, or on its own leaf | impossible |
| PORS / WOTS / XMSS nodes | no | — | Distinct keys mean disjoint trees | impossible |

**Verdict:** the bundle is already optimal. Nothing is left to share safely.

## 7. Mechanism 6: Octopus dedup, sibling compression, zero bytes

| Sub-mechanism | Result | ΔB/sig | Δgas/tx | Verdict |
|---|---|---:|---:|---|
| Octopus dedup within a signature | Already minimal: auth set = nodes that can't be computed. Node hashes = m+k−1 [A]. | 0 | 0 | done |
| Dedup across the 2 signatures | Disjoint key trees | 0 | 0 | impossible |
| Zero-byte exploitation | Hash outputs are uniform, so Z_sig = 34 of 7,426 B (≈1/256). Best-of-16 token grinding: σ ≈ 11 tokens/sig, so about −20 tokens/sig. | 0 | ≈ −0.4k | ✗ (needs 16× grind) |
| Force zero bytes in secrets or keys | Each zero byte costs 8 bits of entropy | — | — | ✗ |
| **XMSS top-t cache** (public nodes on chain) | Strip the top t path nodes. Verify against cache[slot][leaf ≫ (15−t)]. | **−20·t** | **−1.6k·t** | **ACCEPT** |

### 7a. XMSS top-t cache: design and cost [A unless marked]

**What it is:**
- The cache is a CREATE2 data contract (SSTORE2-style) holding 4 × 2^t level-(15−t) nodes.
- **Activation is permissionless.** Anyone can call activate. The account EXTCODECOPYs the cache, hashes 4·(2^t−1) nodes, checks them against roots 0–3, and stores the address in the 24 free bytes of slot 4. Slot 4 is already SLOADed, so reading it earlier costs no extra gas.
- **REKEY clears the address.**

**Per-chain, post-signing mode.**
- Signers always emit the full path. The relayer sets mask bit 7 and strips t nodes only on chains where the cache is active.
- μ doesn't cover path bytes, so nothing needs re-signing.
- Signing stays stateless, and the cache holds only public data derived from keygen.

**Security:** unchanged only if the code at the cache address stays fixed after activation. The root check rejects a wrong cache at activation, but it does not stop a cache contract that is destroyed under EIP-6780 from being replaced through CREATE2. The shipped account therefore stores `EXTCODEHASH(cacheAddr)` in slot 5 at activation and checks it on every cached operation. If the cache is destroyed, full-path signatures still verify and a valid cache can be activated again. The estimates below predate this check, which adds 2,224 gas of execution per cached `S1-20-160-V2` CALL and 22,336 gas per activation [U]. [Current rules](../SPEC.md#122-signer-mask-and-cache-bit) · [Current measurements](../BENCHMARKS.md#keccak-v2-transaction-receipts)

| t | Cache B | Deploy gas (53k + 16·D + 200·D) | Activation exec | ΔB/sig | Δgas/tx | ΔE/tx (+2.7k cold EXTCODECOPY − 2t·90 XMSS hashes) [E] | Breakeven tx / chain / epoch |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 4 | 1,280 | ≈0.33M | ≈10k | −80 | −6.4k | +2.0k | ≈53 |
| 6 | 5,120 | ≈1.16M | ≈26k | −120 | −9.6k | +1.6k | ≈124 |
| 8 | 20,480 | ≈4.48M | ≈95k | −160 | −12.8k | +1.3k | ≈357 |

Limits and side effects:
- Max t is 8 in one contract (24,576 B limit) or 10 with one contract per key, at the cost of +2.6k cold access per signature.
- AIR impact is **0 slots**: the prover still has the full path.
- A variant stores the birth-config cache as account immutables: CODECOPY at ≈ +30 gas, no deploy step. REKEY makes it stale, so it falls back to the data contract.

## 8. Ranked recommendation

Assumptions behind the [E] columns:
- Chain step ≈ 65 gas, Octopus node ≈ 95 gas, XMSS node ≈ 90 gas.
- Signer: 4.35M Keccak/s per core.
- AIR budget is 655 slots. Base IDs: 1 → 687 slots (already above 655), 4 → 654.

| Rank | Mechanism | ΔB/sig | 2-sig Δgas (EIP-7623) | ΔE vs 28.5k headroom | Signer Δ | Security | 2^14 AIR | Decision |
|---:|---|---:|---:|---:|---|---|---:|---|
| 1 | m_max 131→**127** (4a) | −80 | **−6.4k (−2.0%)** | −0.8k (gains headroom) | 1.6M trials: +0.3 s on 1 core / +0.08 s on 4 cores | **160/80, unchanged** (zero-credit) | −4 | **ACCEPT** |
| 2 | XMSS cache **t=4** (7a) | −80 | **−6.4k (−2.0%)** | +2.0k | 0. One-time 0.33M gas per chain per epoch. | **unchanged** | 0 | **ACCEPT** |
| 3 | XMSS cache t=4→**8** | −80 more | −6.4k more | −0.7k vs t=4 | 0. One-time 4.48M gas. | unchanged | 0 | ACCEPT if ≥ 357 tx per chain per epoch |
| 4 | m_max 127→**125** | −40 more | −3.2k more | −0.3k | +3.1M trials: +0.7 s on 1 core / +0.18 s on 4 cores | unchanged | −2 | ACCEPT if signing budget allows |
| 5 | (H, k, z) = 18, 10, 14 (4b) | ≈−40 | ≈−3.2k (≈1.0%) | ≈0 | PORS tree ×4: +0.13 s on 1 core | ≈161.2 [D] | ≈−2 | DEFER (< 2%) |
| 6 | Wire nits (§2) | −1 to −3 | ≤ −0.15k | 0 | 0 | unchanged | 0 | REJECT (noise) |
| 7 | Zero-byte token grinding | 0 | ≈ −0.4k | 0 | 16× grind | unchanged | 0 | REJECT |
| 8 | Shared R | −8 | −0.64k | 0 | coordination round | **✗ 128 bits with 1 key compromised** | 0 | REJECT |
| 9 | WOTS w=128, L=23 | −80 | **+17.0k** (p_S 2^−18) | **+48.0k ✗** | keygen ×1.72 | 161 ✓ | **+369 ✗** | REJECT |
| 10 | WOTS w=256, L=20 | −140 | **+89k** | **+122k ✗** | keygen ×3.0 | 160 ✓ | ✗ | REJECT |
| 11 | n=19 | −185 | −14.8k (−4.6%) | ≈0 | ≈0 | **✗ 152/76** | 0 | REJECT |

### Packages [A from the byte counts; ΔT = −3.988·ΔB]

| Package | ΔB/tx | T | Tx gas | Δ | Headroom 6T−E [E] |
|---|---:|---:|---:|---:|---:|
| Baseline [U] | 0 | 29,813 | 319,130 | — | 28,485 |
| P1 = m127 | −160 | 29,175 | 312,749 | −2.0% | ≈25.5k |
| P2 = m127 + t4 | −320 | 28,537 | 306,368 | −4.0% | ≈19.6k |
| P3 = m127 + t8 | −480 | 27,899 | **299,986** | −6.0% | ≈16.5k |
| **P4 = m125 + t8** | −560 | 27,580 | **296,796** | **−7.0%** | ≈14.9k |

- P3 hits 300k exactly in expectation, ±1.6k from realized-m variance. **P4 is the robust < 300k point.**
- All four packages stay floor-bound, so every saved byte is worth the full 40 gas.

## 9. Iteration plan and stop criterion

Each iteration goes through the same steps:
1. Implement the change in the Rust signer and the contract.
2. Regenerate the KATs.
3. Run `bench_anvil.py` on Prague and Osaka.
4. Record receipt gas g_i, along with T, E and 6T.

| Iter | Change | Forecast g_i | Gain vs previous |
|---:|---|---:|---:|
| 1 | m_max 131→127 | 312.7k | 2.0% |
| 2 | + XMSS cache t=4 | 306.4k | 2.0% |
| 3 | t=4→8 | 300.0k | 2.1% |
| 4 | m_max 127→125 | 296.8k | 1.1% |
| 5 | (H, k, z) reshape | ≈293.6k | ≈1.1% |
| 6 | wire nits | ≈293.5k | < 0.1% |

**Stop rule:** stop when `(g_{i−3} − g_i) / g_{i−3} < 2%`, i.e. less than ≈6k gas, or ≈150 nonzero B/tx, over the last 3 iterations.

- **Forecast:** after iteration 4, the remaining pool (iterations 5–6 plus zero-grind) adds up to ≈1.2% < 2%, so the rule triggers. **Ship P4 and stop.**

**Hard gates.** Any failure aborts the iteration and reverts it:
- `pors_ht_security_bits` ≥ 160.00 / 80.00 at Q_max.
- Measured trace E ≤ 6T, so the floor still binds.
- `Model ok` and identical Prague/Osaka bytecode and gas.
- Runtime ≤ 24,576 B.
- STARK profile ≤ 655 slots.
- Signer budget (proposed: ≤ 300 ms on 4 Mac cores, ≤ 1 s on iPhone).
- No signer state, and no secret material in caches.
