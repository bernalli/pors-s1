<!-- SPDX-License-Identifier: MIT -->

# 11 — EVM Calldata Compression (`m_max = 125` + XMSS Top-`t` Cache) and Piggybacked Auto-Rekey (`0x03` / `0x04`) — Live Anvil Results

> Status: implemented and measured on `anvil` (`prague` and `osaka`), unaudited. Tags follow [SPEC.md](../SPEC.md): **[U]** measured receipt / trace / benchmark · **[A]** exact DP / analytical formula · **[E]** estimate. USD priced at `3 gwei` and `$3,000/ETH` (`1 gas = $0.000009`).
>
> **Historical snapshot.** Runtime sizes, activation gas, and execution traces in this document describe an earlier account build that did not pin the cache code hash. [Current release measurements](../BENCHMARKS.md#keccak-v2-transaction-receipts)

## 0. Executive Summary

1. **2-of-4 `S1-20-160` `CALL` reaches `295,280` gas (`$2.6575`) [U] on both Prague and Osaka** (`-23,850` gas / `-7.47%` vs the `319,130` gas baseline, beating both the `< 300,000` ceiling and the `<= 296,800` target) with **zero relaxation of 160/80-bit security, 100% statelessness, zero OS/vendor lock-in, and 100% `CONSTRAINTS.md` compliance**:
   - **Exact Octopus DP (`scripts/pors_s1_security_dp.py`):** security at `Q_max = 2,048` is unchanged at **`160.0000` classical / `80.0000` quantum bits** (`160.5284` uncapped PORS+HT bound; `156.7484 / 78.3742` bits at `2Q = 4,096`) [A]. Moreover, the exact DP tail probability `Pr[m <= 125] = 2^-7.4780` (`E[grind] = 2^21.4780 = 2,920,885` trials) is **`1.65x` faster** than Brief `07`'s `2^-8.2` (`4.7M` trials) Gaussian estimate: both `S1-20-160-m125` KAT signatures sign in **`51.5 ms` and `69.2 ms` on 4 cores** (`120.7 ms` combined, well below the `300 ms` 4-core budget) [U].
   - **Permissionless public XMSS top-`t` cache (`PorsS1XmssCache.sol` + `op 0x05` + `mask | 0x80`):** deployed as an immutable `STOP`-prefixed `CREATE2` data contract (`1,282 B` at `t = 4` up to `20,482 B <= 24,576 B` at `t = 8`) and activated permissionlessly after full on-chain Merkle verification against all four stored roots. Cache stripping is a **pure post-signing operation** (`P0_m131_t8` strips `320 B` from the unmodified baseline KAT signatures with zero re-signing, saving `12,770` gas immediately), and fresh/uncached chains fall back automatically to full-path `mask` (`P4_m125_t0` = `308,080` gas) so multichain `CREATE2` identity and `CONSTRAINTS.md` §2 remain 100% intact.
   - **Worst-case `m_max = 125` bound:** even if both signatures simultaneously hit the hard cap `m = (125, 125)` (`+3` nodes = `+60 B` above the KAT's realized `125 + 122 = 247` nodes, vs exact DP expectation `2 * 123.19 = 246.38` nodes), `P4_m125_t8` caps at **`<= 297,680` gas (`< 300,000` guaranteed)** [A/U], with `+12,512` gas of EIP-7623 execution headroom (`6T - E`) still remaining [U].
2. **Piggybacked Auto-Rekey (`op 0x03` `CALLREKEY` + `op 0x04` `CARRY`, Brief `09` §A.2) is live in `PorsS1Account.sol`:**
   - Both operations share domain `0x0E` (`MU_CR`), enabling **sign-once multichain propagation**: `0x03` executes spend + rekey atomically (CEI order) on the home chain, while `0x04` appends `u64 homeChainId`, is **refused on the home chain** (preventing front-run call-dropping), and applies only the rekey on lagging or future chains regardless of remote `nonce` or `validUntil` expiry.
   - Measured execution overhead on `S1-20-160` is **`ΔE = +11,704` gas** (`151,503 -> 163,207`, matching Brief `09`'s `~11.1k` estimate within `604` gas and staying inside the `+13,835` remaining EIP-7623 floor headroom) [U]. At matched signature length (`+100 B` config payload), `0x03` adds **`+3,550` to `+3,670` gas/epoch** (`$0.0320–$0.0330`, or **`1.73–2.39` gas/tx** amortized across `1,536–2,048` spends) [A/U].
   - Live measurement also surfaces an exact kink boundary on `S1-20-134`: because real `Trace E` (`141,518`) is `4.8k` above the linear `15k + 192K` model, `S1-20-134` `0x03` (`Trace E = 153,351` vs `6T = 151,890`) crosses the EIP-7623 floor kink by `1,461` gas (`275,611` gas total, still only `~1.63` gas/tx amortized over `3,072` spends) [U].
3. **EVM Hard Gates (`solc 0.8.28`, `via_ir = false`, `optimizer_runs = 10,000`, `0 CLZ`, `Prague == Osaka`):**
   - `PorsS1Account`: **`22,818` B** (`<= 24,576` B EIP-170, `1,758` B margin), `Prague == Osaka`, `0 CLZ` [U].
   - `PorsS1Factory`: **`24,354` B** (`<= 24,576` B EIP-170, `222` B margin), `Prague == Osaka`, `0 CLZ` [U].
   - `PorsS1XmssCache`: **`1,297` B** (`<= 24,576` B EIP-170; deployed data contracts `1,282 B` at `t=4`, `5,122 B` at `t=6`, `20,482 B` at `t=8`), `Prague == Osaka`, `0 CLZ` [U].
   - **Test suites:** `29/29` Foundry tests (`19` existing baseline tests unmodified + `10` new extension tests) pass on both Prague and Osaka; `24/24` active Rust unit tests (`1` further fixture generator is ignored by default) and `clippy -D warnings` pass [U].

---

## 1. Exact Octopus DP & Signer Grinding Profile (`S1-20-160`, `H = 16, k = 12, z = 14, h = 15`)

Under the zero-credit bound ([SPEC.md §1](../SPEC.md)), tightening `m_max` only filters honest `ctrF` grinding trials and leaves `pors_ht_security_bits(Q=2048, h=15, H=16, k=12, z=14, n=20)` invariant at **`160.0000 / 80.0000` bits** (`156.7484 / 78.3742` bits at `2Q = 4,096`) [A]. Because `PorsS1Account` derives `m` directly from `D = H_msg(P, mu, ctrF)` on-chain and `ADRS` depends only on `paramId = 1`, tighter `m_max` profiles (`S1_20_160_M127`, `S1_20_160_M125`) require **zero key rotation, zero `CREATE2` address change, and zero wire break** against existing `paramId = 1` accounts.

| Profile (`id = 1`) | `m_max` | Exact `Pr[m <= m_max]` [A] | `E[m \| m <= m_max]` [A] | `E[grind]` (`z = 14`) [A] | L0 AIR slots (`S=1210` / `S=1243`) [A] | KAT `m_auth` `(s0, s3)` [U] | Rust sign 1c `(s0, s3)` [U] | Rust sign 4c `(s0, s3)` [U] |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `S1-20-160` (base) | 131 | `2^-4.1749` | `128.8018` | `2^18.1749` (`295,924`) | `687` / `654` | `(131, 130)` | `175.3 / 89.1 ms` | `49.1 / 25.7 ms` |
| `S1-20-160-m129` | 129 | `2^-5.2028` | `126.9554` | `2^19.2028` (`603,417`) | `685` / `652` | — | — | — |
| `S1-20-160-m127` | 127 | `2^-6.3061` | `125.0821` | `2^20.3061` (`1,296,459`) | `683` / `650` | `(125, 122)` | `187.1 / 260.3 ms` | `51.9 / 70.7 ms` |
| **`S1-20-160-m125`** | **125** | **`2^-7.4780`** | **`123.1885`** | **`2^21.4780` (`2,920,885`)** | **`681` / `648`** | **`(125, 122)`** | **`187.1 / 256.1 ms`** | **`51.5 / 69.2 ms`** |
| `S1-20-160-m124` | 124 | `2^-8.0879` | `122.2363` | `2^22.0879` (`4,457,270`) | `680` / `647` | `(124, 122)` | `2,986.5 / 269.8 ms` | `781.0 / 71.1 ms` |
| `S1-20-160-m123` | 123 | `2^-8.7125` | `121.2793` | `2^22.7125` (`6,872,944`) | `679` / `646` | `(119, 122)` | `4,058.4 / 259.5 ms` | `1,102.8 / 69.3 ms` |

---

## 2. Permissionless On-Chain XMSS Top-`t` Cache (`PorsS1XmssCache.sol` + `op 0x05`)

### 2.1 Security & `CONSTRAINTS.md` Design

- **Immutable `STOP`-prefixed data contract:** `PorsS1XmssCache.deploy(t, nodes)` (`4 <= t <= 8`) deploys runtime bytecode `0x00 (STOP) || uint8(t) || nodes` (`2 + 4 * 2^t * n` bytes) via content-addressed `CREATE2` (`salt = 0` over initcode committing to `t` and `nodes`). Contracts created by this deployer have no `SELFDESTRUCT` path, because its init code only returns the runtime and the runtime starts with `STOP` (`0x00`). `PorsS1Account` also accepts data contracts from other deployers, where the leading `STOP` does not guarantee fixed code: init code can `DELEGATECALL` a `SELFDESTRUCT` helper and still return a valid runtime, EIP-6780 deletes the contract at the end of that transaction, and `CREATE2` can place different nodes at the same address. The current account therefore pins `EXTCODEHASH(cacheAddr)` in slot `5` on activation and checks it on every cached `0x01`–`0x04` operation. [Activation rules](../SPEC.md#123-calldata-envelopes-and-state-transitions)
- **Permissionless cryptographic activation (`op 0x05`):** `0x05 || cacheAddr[20]` (`21` bytes, `msg.value == 0`) reads `cacheAddr` via `EXTCODECOPY`, enforces `4 <= t <= 8` and `t > currentCacheT` (monotone upgrade within an epoch, blocking `t`-downgrade griefing; the current account treats `currentCacheT` as `0` if the active cache's code no longer matches its pinned hash), reduces all `4 * 2^t` subtrees under the exact `P || ADRS{XMSS_NODE=0x06, paramId, keyTag_s, nodeIdx, height}` tweakable hash, and requires equality with all 4 stored account roots before packing `(cacheAddr << 96) | (t << 64)` into the free upper 192 bits of slot `4`.
- **Automatic Epoch Invalidation & Stateless Fallback:**
  - Every rekey path (`0x02` `REKEY`, `0x03` `CALLREKEY`, `0x04` `CARRY`) clears bits `64..255` of slot `4` to zero when writing `newEpoch`, making stale caches immediately unusable.
  - Signers always produce standard full-path signatures. Any relayer or wallet targeting a chain with an active depth-`t` cache sets `mask | 0x80` and strips the trailing `t * n` bytes from each signature (`μ` does not hash signature bytes, so zero re-signing is needed). On fresh or uncached chains, `mask & 0x7f` verifies against the 4 stored roots directly (`0` extra `SLOAD`s).

### 2.2 Measured Cache Deployment & `0x05` Activation Costs (`anvil` Prague == Osaka) [U]

| Depth `t` | Data Contract Bytes | `PorsS1XmssCache.deploy` Gas (USD) | `0x05` `ACTIVATE_CACHE` Gas (`Trace E`) (USD) | Total One-Time Setup Gas (USD) | Per-Tx `CALL` Saving | Breakeven Txs / Chain / Epoch |
|---:|---:|---:|---:|---:|---:|---:|
| `t = 4` | `1,282` B | `335,659` (`$3.0209`) | `55,427` (`34,091`) (`$0.4988`) | `391,086` (`$3.5198`) | `-6,400` gas | **`62` txs** (`3.0%` of `Q`) |
| `t = 6` | `5,122` B | `1,168,162` (`$10.5135`) | `98,022` (`76,686`) (`$0.8822`) | `1,266,184` (`$11.3957`) | `-9,600` gas | **`132` txs** (`6.4%` of `Q`) |
| **`t = 8`** | **`20,482` B** | **`4,499,372` (`$40.4943`)** | **`266,517` (`245,181`) (`$2.3987`)** | **`4,765,889` (`$42.8930`)** | **`-12,800` gas** | **`373` txs** (`18.2%` of `Q`) |

---

## 3. Measured `S1-20-160` 2-of-4 `CALL` Gas & Stop-Criterion Log (`anvil` Prague == Osaka)

All rows below were measured from real transaction receipts and `debug_traceTransaction` traces on both `anvil --hardfork prague` and `anvil --hardfork osaka`; Prague and Osaka produced bit-identical runtime bytecode and identical gas on every row (`failures = []`) [U].

### 3.1 Measured `anvil` Receipt Table (Prague == Osaka) [U]

| Package | `m_max` | `cache_t` | Bytes | `N` | `Z` | `T = 4N+Z` | `gasUsed` (Prague == Osaka) | Δ vs Base | `Trace E` | `6T` | `6T - E` | Floor Binds | USD (`3 gwei`, `$3k`) | `21k + 64B` (EIP-7976) | EIP-8141 Floor (`9k + 64B`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|---:|---:|---:|
| `P0_m131_t0` (Baseline) | 131 | 0 | `7,484` | `7,443` | `41` | `29,813` | **`319,130`** | `0` (`0.00%`) | `151,503` | `178,878` | `+27,375` | yes | `$2.8722` | `499,976` | `487,976` |
| `P0_m131_t8` (Zero-resign strip) | 131 | 8 | `7,164` | `7,124` | `40` | `28,536` | **`306,360`** | `-12,770` (`-4.00%`) | `153,785` | `171,216` | `+17,431` | yes | `$2.7572` | `479,496` | `467,496` |
| `P1_m127_t0` | 127 | 0 | `7,204` | `7,168` | `36` | `28,708` | **`308,080`** | `-11,050` (`-3.46%`) | `149,752` | `172,248` | `+22,496` | yes | `$2.7727` | `482,056` | `470,056` |
| `P2_m127_t4` | 127 | 4 | `7,044` | `7,008` | `36` | `28,068` | **`301,680`** | `-17,450` (`-5.47%`) | `153,854` | `168,408` | `+14,554` | yes | `$2.7151` | `471,816` | `459,816` |
| `P3_m127_t8` | 127 | 8 | `6,884` | `6,848` | `36` | `27,428` | **`295,280`** | `-23,850` (`-7.47%`) | `152,056` | `164,568` | `+12,512` | yes | `$2.6575` | `461,576` | `449,576` |
| `P4_m125_t0` (Uncached fallback) | 125 | 0 | `7,204` | `7,168` | `36` | `28,708` | **`308,080`** | `-11,050` (`-3.46%`) | `149,752` | `172,248` | `+22,496` | yes | `$2.7727` | `482,056` | `470,056` |
| `P4_m125_t4` | 125 | 4 | `7,044` | `7,008` | `36` | `28,068` | **`301,680`** | `-17,450` (`-5.47%`) | `153,854` | `168,408` | `+14,554` | yes | `$2.7151` | `471,816` | `459,816` |
| `P4_m125_t6` | 125 | 6 | `6,964` | `6,928` | `36` | `27,748` | **`298,480`** | `-20,650` (`-6.47%`) | `152,988` | `166,488` | `+13,500` | yes | `$2.6863` | `466,696` | `454,696` |
| **`P4_m125_t8` (SHIPPED)** | **125** | **8** | **`6,884`** | **`6,848`** | **`36`** | **`27,428`** | **`295,280`** | **`-23,850` (`-7.47%`)** | **`152,056`** | **`164,568`** | **`+12,512`** | **yes** | **`$2.6575`** | **`461,576`** | **`449,576`** |
| `P5_m124_t8` (Stop probe) | 124 | 8 | `6,864` | `6,832` | `32` | `27,360` | `294,600` | `-24,530` (`-7.69%`) | `151,780` | `164,160` | `+12,380` | yes | `$2.6514` | `460,296` | `448,296` |
| `P6_m123_t8` (Diagnostic) | 123 | 8 | `6,764` | `6,734` | `30` | `26,966` | `290,660` | `-28,470` (`-8.92%`) | `151,276` | `161,796` | `+10,520` | yes | `$2.6159` | `453,896` | `441,896` |

*Note on single-KAT sample vs population expectation:* On the pinned deterministic KAT message, the first counter satisfying `m <= 127` on slot `0` (`ctrF = 549,086`) already landed at `m = 125` (and slot `3` at `m = 122`, sum `247` nodes), so `P1..P3` (`m127`) and `P4` (`m125`) share the same single-message receipt (`295,280` gas at `t = 8`). Across uniform random messages, exact DP (`§1`) separates them cleanly: `m127 + t8` averages `2 * 125.08 = 250.16` nodes (**`297,874` gas** [A], worst-case `127+127` = `300,880` gas), whereas **`P4` (`m125 + t8`)** averages `2 * 123.19 = 246.38` nodes (**`294,853` gas** [A]) and strictly guarantees **`<= 297,680` gas (`< 300,000`) even at the `125 + 125` worst-case cap**!

### 3.2 Optimization Iteration & Stop-Criterion Log

Stop rule: halt and lock the shipped configuration once 3 consecutive optimization iterations improve total transaction gas by `< 2%` (and preserve `<= 300 ms` 4-core signing budget, `<= 24,576 B` single-contract EIP-170 cache size, and `160/80`-bit security).

| Iter | Lever Applied | KAT Receipt Gas [U] | KAT Step Gain [U] | Exact DP Mean Gas [A] | DP Mean Step Gain [A] | Signer / Protocol Side Effect | Decision |
|---:|---|---:|---:|---:|---:|---|---|
| 0 | Baseline (`m_max = 131, t = 0`) | `319,130` | — | `316,571` | — | `74.8 ms` combined 4c sign [U] | Baseline |
| 1 | `P1`: `m_max 131 -> 127` | `308,080` | **`-3.46%`** | `310,637` | `-1.87%` | `1.30M` DP trials (`122.5 ms` 4c [U]) | **KEEP** |
| 2 | `P2`: `+ XMSS public cache t = 4` | `301,680` | **`-2.08%`** | `304,255` | **`-2.05%`** | `0` signer cost; `391k` 1-time chain setup | **KEEP** |
| 3 | `P3`: `XMSS public cache t = 4 -> 8` | `295,280` | **`-2.12%`** | `297,874` | **`-2.10%`** | `20,482 B` data contract (max `t` in 1 EIP-170 contract) | **KEEP** |
| 4 | **`P4`: `m_max 127 -> 125` + `t = 8`** | **`295,280`** (cap `297,680`) | `0.00%` (cap **`-1.06%`**) | **`294,853`** | **`-1.01%`** (`< 2%` #1) | `2.92M` DP trials (`120.7 ms` 4c [U]); worst-case `< 300k` | **SHIP `P4`** |
| 5 | `m_max 125 -> 124` + `t = 8` | `294,600` | **`-0.23%`** (`< 2%` #2) | `293,333` | **`-0.52%`** (`< 2%` #2) | `4.46M` DP trials; KAT 4c sign spikes to **`852.1 ms`** (`> 300 ms`) | **STOP / REJECT** |
| 6 | Reshape `(H,k,z) = (18,10,14)` + `t = 8` | — | — | `~291,738` [E] | **`~-0.54%`** (`< 2%` #3) | `4x` larger PORS tree (`2^18` leaves, `+135 ms` 1c) + new wire lanes | **STOP / REJECT** |
| 7 | Header micro-packing (`op\|mask` 1 B, `ctrF` 3 B) | — | — | `~291,658` [A] | **`-0.03%`** | Breaks wire compatibility for `-80` gas | **STOP / REJECT** |

Both the per-iteration criterion (`1.01%`, `0.52%`, `0.54%`, `0.03%` — three consecutive `< 2%` steps) and Brief `07` §9's 3-step cumulative window (`(g_4 - g_7) / g_4 = 1.08% < 2%`) trigger immediately after **`P4` (`m_max = 125, t = 8`)**.

---

## 4. Piggybacked Auto-Rekey (`op 0x03` `CALLREKEY` & `op 0x04` `CARRY`)

### 4.1 Wire Format & Invariants Implemented in `PorsS1Account.sol`

- **`CALLREKEY (0x03)` (home chain):** `0x03 | mask | nonce u32 | validUntil u64 | to[20] | value u128 | dataLen u16 | data | newEpoch u32 | cfg[96] | sig_lo | sig_hi`
- **`CARRY (0x04)` (any non-home chain):** `0x04 | mask | nonce u32 | validUntil u64 | to[20] | value u128 | dataLen u16 | data | newEpoch u32 | cfg[96] | homeChainId u64 | sig_lo | sig_hi`
- **Shared Sign-Once Message Digest (`domain = 0x0E`):**
  `μ_CR = keccak256(P || ADRS{0x0E, paramId, keyTag} || root || R || u64(0) || address(this) || newEpoch || cfg[96] || u64(homeChainId) || nonce || validUntil || to || value || data)`
  - On `0x03`, `homeChainId` is read from `chainid()`, both signatures are verified against the current slots, `nonce` and `validUntil` are checked, `newEpoch > epoch` and 4 distinct non-zero roots/tags are validated, `slots[0..3]` and `slot 4 = ((nonce + 1) << 32) | newEpoch` (clearing any cached XMSS address) are written **before** the external `CALL` (strict CEI), and any target revert bubbles up atomically.
  - On `0x04`, `callvalue() == 0` and `homeChainId != 0 && homeChainId != chainid()` are enforced (refusing `0x04` on the home chain so no relayer can front-run `0x03` and drop the user's call). Only the rekey is applied (`slots[0..3]` updated, `epoch := newEpoch`, active XMSS cache cleared, remote `nonce` untouched, `validUntil` ignored so historical epoch certificates remain relayable forever on lagging or future chains).

### 4.2 Measured `anvil` Receipts (`0x03` Home Chain `1` & `0x04` Relay Chain `42161`, Prague == Osaka) [U]

| Profile | Op | Bytes | `Nonzero B` | `Zero B` | `T = 4N+Z` | `gasUsed` (Prague == Osaka) | `Trace E` | `6T` | `6T - E` | Floor Binds | USD | `0x01` `Trace E` | Measured `ΔE (0x03 - 0x01)` | Matched-Sig Envelope `Δgas` (`+100 B`) [A/U] |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|:---:|---:|---:|---:|---:|
| `S1-20-160` | `CALLREKEY_03` | `7,424` | `7,361` | `63` | `29,507` | **`316,070`** | `163,207` | `177,042` | `+13,835` | **yes** | `$2.8446` | `151,503` | **`+11,704`** | **`+3,550` .. `+3,670`** (`$0.032–$0.033`) |
| `S1-20-160` | `CARRY_04` | `7,432` | `7,362` | `70` | `29,518` | **`316,180`** | `153,743` | `177,108` | `+23,365` | **yes** | `$2.8456` | — | — | Standalone relay (`0` new sigs) |
| `S1-20-134` | `CALLREKEY_03` | `6,364` | `6,317` | `47` | `25,315` | **`275,611`** | `153,351` | `151,890` | `-1,461` | **no** | `$2.4805` | `141,518` | **`+11,833`** | `~+5,011` (`+1,461` past kink) |
| `S1-20-134` | `CARRY_04` | `6,372` | `6,318` | `54` | `25,326` | **`274,260`** | `143,887` | `151,956` | `+8,069` | **yes** | `$2.4683` | — | — | Standalone relay (`0` new sigs) |
| `S1-16-128` | `CALLREKEY_03` | `5,068` | `5,005` | `63` | `20,083` | **`240,759`** | `139,427` | `120,498` | `-18,929` | **no** | `$2.1668` | `126,459` | **`+12,968`** | `+14,388` (execution-bound) |
| `S1-16-128` | `CARRY_04` | `5,076` | `5,006` | `70` | `20,094` | **`231,339`** | `129,963` | `120,564` | `-9,399` | **no** | `$2.0821` | — | — | Standalone relay (`0` new sigs) |

*Note on raw KAT byte difference vs matched-signature structural overhead:* Because `0x03` hashes `μ_CR` (distinct from `μ_CALL`), its deterministic `R = PRF(M)` samples an independent `(m_lo, m_hi)` pair (`251` nodes on `S1-20-160` `0x03` vs `261` nodes on `0x01`, making raw KAT `0x03` `160 B` shorter in signature bytes while adding `+100 B` of config bytes = `-60 B` net). Holding `(m_lo, m_hi)` constant isolates the true structural cost of `0x03` over `0x01`:
- **Execution delta (`ΔE`):** `+11,704` gas on `S1-20-160` (2 warm `SSTORE`s for rotated slots `0, 3` + 2 cold same-value `SSTORE` checks for unrotated slots `1, 2` + config uniqueness checks + 4 extra `μ_CR` Keccak words), leaving `+13,835` gas of EIP-7623 floor headroom (`+1,300`+ gas of floor headroom even when combined with `P4_m125_t8`!).
- **Receipt gas delta (`Δgas` on floor-bound `S1-20-160`):** `10 * ΔT` over the `+100 B` (`newEpoch u32 || cfg[96]`) suffix = **`+3,550` gas** (`15` zero bytes at 1-byte epochs) to **`+3,670` gas** (`11` zero bytes at 2-byte epochs), confirming Brief `09` §A.2's **`~3,670` gas/epoch** (`1.8` gas/tx over `2,048` spends; `2.4` gas/tx at `τ = 0.75` `1,536` spends) [U/A].

---

## 5. Runtime Bytecode Sizes & Reproducibility

| Contract | Runtime Bytes (Prague) | Runtime Bytes (Osaka) | EIP-170 Limit (`24,576` B) | Parity & `CLZ` Gate (`check_runtime.py`) |
|---|---:|---:|---:|---|
| `PorsS1Account` | `22,818` B | `22,818` B | `-1,758` B (`92.8%`) | `Prague == Osaka, 0 CLZ` [U] |
| `PorsS1Factory` | `24,354` B | `24,354` B | `-222` B (`99.1%`) | `Prague == Osaka, 0 CLZ` [U] |
| `PorsS1XmssCache` | `1,297` B | `1,297` B | `-23,279` B (`5.3%`) | `Prague == Osaka, 0 CLZ` [U] |

### Verification Commands

```sh
cd rust
cargo test --offline
cargo clippy --offline --all-targets -- -D warnings

cd ../contracts
forge build --offline
FOUNDRY_CONFIG=foundry.osaka.toml forge build --offline --out out-osaka --cache-path cache-osaka
python3 -B check_runtime.py
forge test --offline -vv
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --out out-osaka --cache-path cache-osaka -vv
python3 -B bench_anvil.py --no-build
```
