<!-- SPDX-License-Identifier: MIT -->

# 09 — Zero-UX Epoch Auto-Rekey and Device-Bound Fast Lane over a PORS-S1 Backbone

> Status: design note, unaudited, no code. Tags as in `../SPEC.md`: **[U]** measured in this repo · **[A]** analytical · **[E]** estimate · **[D]** pending exact DP/measurement.
> PORS-S1 sources include the [constraints](../CONSTRAINTS.md), [specification](../SPEC.md), [README](../README.md), [Rust reference](../rust/README.md), and [operational cost model](../PARETO_VERIFIED.md). The Candidate B figures in §1 are historical fast-lane comparison inputs. USD assumes 3 gwei and $3,000/ETH (`1 gas = $0.000009`).

## 0. Verdicts

| Track | Verdict | Reason (one line) |
|---|---|---|
| A1–A3 deterministic epochs + piggybacked REKEY + sign-once certificates | **GO** | Stateless, chain-agnostic, monotone; ≈3.7k gas/epoch [E]; meets every CONSTRAINTS constraint (§3) |
| A4 off-chain high budget (`Q = 32,768..65,536`) | **GO**: `d = 2` on phones, `d = 1`, large `h` on desktop/HSM | +643 B and 1.6 s keygen versus +100 B and 108 s keygen (§A.4) |
| B Tier-2 PORS-S1 backbone | **GO** | Already the CONSTRAINTS core track; the only lane that is chain-universal and vendor-free |
| B Tier-1 device-bound rolling tree **as core** | **NO-GO** | Breaks §1 "no tiers" and §3 "no OS/vendor lock-in" by construction |
| B Tier-1 **as declared optional per-chain module** | **CONDITIONAL-GO** | 126,611 gas [U] vs Falcon-pc ≈139–159k [E], if conditions C1–C7 (§B.6) hold |
| "1-sig 62,850 / 83,276 gas beats Falcon" | **NO-GO** | Single-signature spend is forbidden by CONSTRAINTS §1 (min. 2 real signatures) |

## 1. Inputs used

| Quantity | Value | Tag |
|---|---|---|
| Candidate B sig / `verifyFast` / `executeHot` (1-sig) / `executeTwoDeviceHot` (2-sig) | 926 B / 62,850 / 83,276 / **126,611** gas ($1.14) | [U] |
| Candidate B keygen / sign / verify; leaf reuse r=2 / r=8 | 4.4 ms / 0.64 ms / 55.1 µs; **54.67 / 17.37 bits** | [U] |
| S1-20-160 (h15, Q 2,048): sig, tx, bits @Q/@2Q | 3,723 B, ~319.5k ($2.88), 160.5 / 156.7 | [E]/[A] |
| S1-20-134 (h14, Q 4,096): sig, tx, bits @Q/@2Q | 3,183 B, 276,454 ($2.49), 134.2 / 130.00 ([exact DP](06-t3-montecarlo-and-q-degradation.md)) | [E]/[A] |
| S1-20-160 / -134 keygen 1c/4c, M1 Pro; sign REKEY 1c (160) | 13.07 / 3.37 s; 6.60 / 1.70 s; 88 ms | [U] |
| Keygen Keccak-f = `1,734·2^h − 1` (L=27), verify CALL Keccak-f 669 / 637 | exact fit to 56,819,711 and 113,639,423 | [U]→[A] |
| Shipped account: ops `0x01 CALL`, `0x02 REKEY`; `μ_REKEY` uses chain sentinel 0; `newEpoch > epoch`; 4 distinct roots/tags | `PorsS1Account.sol` | [U] |
| Falcon-512 with EIP-7885/8052 precompile (premise): 1-sig 80–90k; 2-sig ≈ `2·(80..90k) − 21k` | **≈139–159k** ($1.25–1.43) | [E] |

---

## Part A — Zero-UX automatic epoch auto-rekey

### A.1 Deterministic epoch hierarchy (backup seed never changes)

```
seed_s        32 B per slot s ∈ {A,B,C,D}  (A: device-only · B: iCloud Keychain · C/D: external)
gen_s(e,c)    = c(14 bit custody) ‖ e(16 bit qEpoch, e ≥ 1)      // fills the 30-bit gen of SPEC §2/§4.2
keyTag_s      = (gen_s << 2) | s                                   // nonzero because e ≥ 1
sk_seed_{s,e} = keccak256("PORS-S1:EPK1" ‖ seed_s ‖ P ‖ paramId ‖ keyTag_s)
root_{s,e}    = PORS-S1.keygen(sk_seed_{s,e}, P, keyTag_s)         // keyTag is also inside every ADRS
```

| Property | Mechanism | Cost / bound |
|---|---|---|
| Backup is constant | Only `seed_s` is stored; every epoch key is re-derivable | 0 extra backup bytes |
| Epoch separation | `keyTag` is in both the KDF and ADRS, which closes the multi-target gap of SPEC §2 | 2 independent separators |
| Cross-account separation | `P = f(factory, birthSalt)` is in the KDF | — |
| Restore safety | No per-epoch secret state; signing stays stateless (`R = PRF(M)`) | — |
| Next-root precompute (background, on charger) | 1 keygen per rotated slot | 13.07 s / 3.37 s (160), 6.60 s / 1.70 s (134) on M1 Pro [U]; iPhone ≈2.5–3× from 4 workers |
| Retained tree (n · (2^{h+1}−1)) | Cached for auth paths | 1.31 MB (h15) / 655 KB (h14) |
| Lifetime per key | 2^16 qEpochs × Q_max | 134M (160) / 268M (134) signatures |

**Budget accounting is global per key.** A signature under `(s, e)` on *any* chain consumes the same Q. The wallet tracks `count_{s,e} = max(local counter, landed txs with s ∈ mask summed over all chains)`. Re-broadcasts and fee bumps cost no budget, because `μ_CALL` excludes gas fields and `R = PRF(M)` makes re-signing byte-identical (SPEC §1).

### A.2 Piggybacked rekey inside a normal 2-of-4 spend

A bare `nextEpochRoot` is not enough: SPEC §2 requires every REKEY to carry the **full config**. The design adds two ops and one μ type (`0x0E`, currently unused):

```
CALLREKEY (0x03): op|mask|nonce u32|validUntil u64|to|value u128|dataLen u16|data|newEpoch u32|cfg 4×(root‖keyTag)|sig_lo|sig_hi
CARRY     (0x04): same bytes, plus the u64 chainid of the home chain
μ_CR = keccak(P‖ADRS{0x0E,keyTag}‖root‖R‖u64 0‖account‖u32 newEpoch‖cfg[96]‖u64 chainid‖u32 nonce‖u64 validUntil‖to‖u128 value‖data)
```

- **0x03 (home chain):** require `chainid == chainid()` → verify both signatures under the current cfg → `nonce == stored`, store `nonce+1` → require `newEpoch > epoch` and 4 distinct non-zero roots/tags → write the cfg → `CALL` (CEI order). Raw fields go into μ (no pre-hash), so there is **no 128-bit collision cap**.
- **0x04 (any other chain, permissionless):** require `chainid ≠ chainid()` → verify both signatures → apply **only** the rekey; the call is never executed and the nonce is untouched. Refusing 0x04 on the home chain stops anyone from front-running the user's own 0x03 with a rekey-only replay that would drop the call.
- **Canonical content:** routine epoch `e → e+1` rotates exactly the slots whose seeds the confirming device holds (A, B on the phone), each to `root_{s,e+1}`. C and D are copied unchanged. The rekey rides on a spend the user is already confirming (CONSTRAINTS §1, single confirmation), and the confirmation screen discloses "includes key refresh".

| Per-epoch rekey cost | Extra bytes / tokens | Extra tx gas | USD | gas/tx over 1,536 · 2,048 · 3,072 txs |
|---|---|---|---|---|
| 0x03, floor-bound (both S1-20 sets) | 100 B / 367 (≈11 zero bytes) | **3,670** [E] | $0.033 | 2.4 · 1.8 · 1.2 |
| 0x03, worst case if it leaves the floor | 100 / 367 | ≤ 1,468 + 16,000 = 17,468 [E] | $0.157 | 11.4 · 8.5 · 5.7 |
| Standalone op 0x02, S1-20-134 | full tx | 276,454 [E] | $2.49 | 180 · 135 · 90 |
| Standalone op 0x02, S1-20-160 | full tx | ~319,500 [E] | $2.88 | 208 · 156 · 104 |
| 0x03 under 64 gas/B (EIP-7976) / EIP-8141 | 100 B | +6,400 (+ΔE if additive) | $0.058 | 4.2 · 3.1 · 2.1 |

ΔE [E] = 2 warm SSTOREs (A, B) 5,800 + 2 cold same-value checks for C, D 4,200 + epoch write into the dirty slot 4 (100) + checks and 4 μ words (~1,000) ≈ **11.1k (budget ≤ 16k)**. The 2-sig CALL is floor-bound with `6T − E = 16,544` (S1-20-134, `PARETO_VERIFIED.md`). That headroom grows by `6·367 = 2,202` to 18,746 ≥ 16k, so the tx stays on the floor and pays only `10·367`. The epoch length is `τ·Q_max` (τ = 0.75): 1,536 txs (160) / 3,072 txs (134). **The gain over op 0x02 is UX (no extra operation), not gas:** the standalone REKEY is already only ≤ 208 gas/tx amortized.

**Wallet policy.** Precompute `root_{s,e+1}` at 50 % of Q. Attach 0x03 to the next user spend at τ = 75 %. Never sign a CALL with a key whose `count ≥ Q_max`; relay or jump first (§A.3), which needs 0 or 2 signatures. The 25 % headroom (512 / 1,024 signatures) absorbs in-flight use on other chains and post-restore undercount. At 2Q, the estimates are 156.7 bits for S1-20-160 and 130.00 bits for S1-20-134 [A].

### A.3 Multichain: chain A at epoch 3, chain B at epoch 1

The certificate log is `C_e` = the 0x02, 0x03 or 0x04 payload that moved the account from `e−1` to `e`. It is cached locally, in B's iCloud copy, and permanently in chain A's calldata. **Certs are self-verifying:** the wallet checks them with PORS-S1 verify (~160 µs/signature [U]), so neither RPC nor cloud is trusted for authenticity.

| Situation on chain B (epoch 1) | Action | New signatures | Gas on B | Result |
|---|---|---|---|---|
| Spend; `count_{s,1} < Q_max` | **Lazy:** sign CALL with the epoch-1 keys (they are still valid there) | 2 (charged to epoch-1 Q) | 276k / 319.5k [E] | ✓ no relay needed |
| `count_{s,1} ≥ Q_max`, or the user is idle | Relay `C_2`, then `C_3` via 0x02/0x04; anyone may submit | **0** | 2 × hop ≈ 2 × 276k / 319.5k [E] | B reaches epoch 3 |
| Log lost or many hops | Sign a **jump cert** `J(1→3)` once under the epoch-1 keys (contract already allows epoch gaps) | 2, **once globally**, valid on every chain at e=1 | 1 hop | B reaches epoch 3 |
| Future chain Z (birth cfg₀) | Factory `CREATE2` (same address), then `J(0→head)` or the full log | 0 or 2 | 1 hop + deploy | Z at head |
| Replay of `C_2` after `C_3`; reorder; replay of 0x03 call on B | Reverts on `newEpoch ≤ epoch`, signature mismatch under the current cfg, or `chainid` | — | revert | ✓ |
| Withholding RPC / relayer | Wallet sees an older epoch and signs with older keys | — | — | liveness only; soft Q |

**Invariants and proof sketches** (EUF-CMA of PORS-S1 ≥ 134.2 / 160.5 bits [A]):

- **I1 Authenticity.** Any cfg change on any chain carries 2 valid signatures under that chain's current cfg. Forging one needs 2 keys, or a break of PORS-S1.
- **I2 No replay.** The accept condition is `newEpoch > epoch`, and afterwards `epoch := newEpoch`. So each cert applies at most once per chain, and older certs are inert. Cross-chain replay *is* propagation, and its effect is the same cfg everywhere.
  - `address(this)` in μ blocks cross-account replay. The type bytes 0x0D/0x0E/0x0C block cross-op replay.
  - The call inside `μ_CR` executes only where `chainid()` equals the signed field.
- **I3 Convergence.** Routine certs are a fixed function `F`: rotate A and B to `root_{s,e+1}`, copy C and D. So two honest routine certs from the same parent are byte-identical in cfg. A phone restore or a second iCloud device that re-issues `e → e+1` **cannot equivocate**; this closes the SPEC §2 hazard without coordination.
  - A non-canonical (custody) cert can race a routine one. C and D are never touched by `F`, so both branches still share 2 keys. One sign-once cert at `e* > max` signed by those 2 keys reunites every chain (SPEC §2 lemma).
  - **Residual:** two concurrent custody changes that each replace C or D can leave fewer than 2 common keys. Each branch is then resolved by its own keys. This is a user-conflict event and cannot be reached by restore or rollback alone.
- **I4 No lock-out.** Every cfg that can be reached on any chain consists of roots derived from seeds the user holds. Any lagging chain can therefore always sign a CALL or `J(e→head)` after a stateless re-keygen (13.07 s 1c / 3.37 s 4c). The log is a cache, not a dependency.
- **I5 Lying RPC.** It can withhold certs but cannot forge them (I1). The worst case is extra signatures on old keys, with S1-20-134 at 130.00 bits at 2Q.
- **Declared (inherent, SPEC §2).**
  - Routine epochs renew budget only. They give **no compromise recovery**, because the seed is the same.
  - Future chains start at cfg₀, so any 2 compromised *birth* keys can race the relay there. This holds for every design that keeps one `CREATE2` address.

### A.4 Off-chain, no ledger tracking epochs (`Q = 32,768..65,536`)

Keep `λ = Q·2^{−h}` fixed. `Bin(Q, 2^{−h})` is then the same in the Poisson limit, so 160.5 / 134.2 bits are preserved [A]; exact re-run of `pors_s1_security_dp.py` is [D]. `d = 2` is the ledger-free analogue of Part A: the top tree pre-commits 2^{h₁} "epochs" (bottom trees), each signed once by a top WOTS+C over a fixed root.

| S1-20-160 variant | Q | h (d) | Sig B (Δ) | Keygen Keccak-f | Keygen 1c / 4c [E] | Cache | Sign extra (1c) [E] | Verify Keccak-f |
|---|---|---|---|---|---|---|---|---|
| Baseline | 2,048 | 15 (1) | 3,723 (0) | 56.8M | 13.1 / 3.4 s [U] | 1.31 MB | — | 669 [U] |
| Large h | 32,768 | 19 (1) | 3,803 (**+80**) | 909.1M | 209 / 54 s | 21.0 MB | 0 | 673 |
| Large h | 65,536 | 20 (1) | 3,823 (**+100**) | 1,818.2M | 418 / 108 s | 41.9 MB | 0 | 674 |
| d=2, h₁ 11 / h₀ 8 | 32,768 | 19 (2) | 4,346 (**+623**) | 3.55M | **0.82 s** / 0.2 s | 82 KB | bottom tree 0.44M ≈ 0.10 s + ctrW grind ≈2^18 trials ≈ 0.06 s | ≈1,170 |
| d=2, h₁ 12 / h₀ 8 | 65,536 | 20 (2) | 4,366 (**+643**) | 7.10M | **1.63 s** / 0.4 s | 164 KB | same ≈ 0.16 s | ≈1,171 |

- **Deltas.** Each XMSS level adds `n = 20` B and 1 Keccak-f. `d = 2` adds `L·n + ctrW = 540 + 3 = 543` B and `63L − S + 1 + 5 = 497` verify Keccak-f.
- **H_msg fits.** It needs `h + 16k + z ≤ 226 ≤ 256` bits.
- **S1-20-134.** h17 / h18 cost +60 / +80 B with keygen 52.8 / 105.6 s 1c. With d = 2 it costs +543 B.
- **Pick:** on phones and after any restore, **d = 2** (keygen < 2 s, sign +0.16 s). For desktop/HSM where bytes matter, **d = 1, h = 20** (+100 B, 108 s keygen once).

---

## Part B — Post-precompile Falcon-512 defense

### B.1 Cost landscape (2-of-4 ETH transfer; CONSTRAINTS require 2 signatures)

| Path | Bytes (sigs) | Tx gas | USD | Stateless | Works on every EVM chain | Assumptions |
|---|---|---|---|---|---|---|
| Falcon-512, pure EVM (modeled) | 2×666 | 1,734,636 | $15.61 | ✓ | ✓ | lattice + FP sampler |
| Falcon-512 + precompile (premise) | 2×666 | ≈139–159k [E] | $1.25–1.43 | ✓ | **✗ only chains that ship it** | lattice |
| **Tier-1** A_dev + B_dev (Candidate B SPEND2) | 2×926 | **126,611** [U] | **$1.14** | ✗ (device state) | ✓ | hash + **hardware** |
| Tier-1 mixed: A_dev + B on S1-20-134 | 926 + 3,183 | ≈190k [E] | $1.71 | half | ✓ | hash + hardware for A |
| **Tier-2** S1-20-134 / S1-20-160 | 2×3,183 / 2×3,723 | 276,454 / ~319.5k [E] | $2.49 / $2.88 | ✓ | ✓ | **hash only** |

Tier-1 beats Falcon-pc by **9–20 %** at today's pricing. Under a 64 gas/B floor, Tier-1 becomes 160,520 [A], and Falcon's 28 % smaller signatures erode the lead. **The lead is not robust to EIP-7976.** The durable defense is Tier-2: hash-only, vendor-free and chain-universal. It does not win on gas against a precompile (1.7–2.3×).

### B.2 Tier-1 construction (slot-symmetric, so every slot may enroll one)

| Element | Rule |
|---|---|
| Storage | `t1[s] = root ‖ gen ‖ minLeaf ‖ window ‖ custody(14 bit)`: Candidate B §7 slot plus a custody binding |
| Per-chain separation | `P_T1 = keccak("PORS-S1:T1" ‖ P ‖ u64 chainid)[0..20]`. Tree secrets also absorb `chainid` to address cross-chain leaf reuse. |
| Leaf secrets | `sk, rand_i = PRF(K_dev, seed_s ‖ P_T1 ‖ s ‖ gen ‖ leaf)`, where `K_dev` is a non-exportable SE/StrongBox key used via ECDH/HMAC |
| Enrollment | A field inside the user's first Tier-2 2-sig CALL μ on that chain: no extra signature or confirmation |
| Spend | `SPEND2` by Tier-1 subkeys of 2 distinct slots (A_dev + B_dev on one phone, one confirmation) |
| Rotation | Piggybacked in `SPEND2`: both leaves sign `nextRoot₀ ‖ nextRoot₁`, ≈ +1–2k gas every 31 spends [E]. **The 1-sig `rotateDeviceTree` and 1-sig `executeHot` are removed** |
| Revocation (sign-once) | `t1[s]` is valid only while `custody` equals slot s's custody in cfg. A Tier-2 custody REKEY relayed per §A.3 kills Tier-1 on every chain. Routine qEpoch rekeys leave Tier-1 alive |
| `CREATE2` | Tier-1 roots live only in storage, never in initCode, so the address stays chain-independent |

### B.3 Theorem: backup restore never causes Tier-1 leaf reuse (conditional)

**Hypotheses.**
- **H1 (non-export).** `K_dev` is generated inside SE/StrongBox/HW-SE and is usable only as an oracle.
- **H2 (non-backup).** `K_dev` is in no backup (iCloud, encrypted Finder, Google, BIP-39). A restore, even onto the same device, produces a `K_dev`-less device.
- **H3 (fate-sharing).** The leaf cursor cannot be rolled back while `K_dev` survives. Hardening: one hardware key per leaf, deleted with rollback resistance before the signature is released (32 keys per generation).

**Claim.** Under H1–H3 plus write-before-release (Candidate B §10.1), every Tier-1 leaf signs at most one message (`r ≤ 1`), so each Tier-1 key holds 160/80 bits.

**Proof.**
1. Leaf secrets are PRF outputs under `K_dev`. Producing any leaf signature therefore requires `K_dev` oracle access, or a PRF break or 160-bit preimage.
2. By H1 only the original hardware has that access. By H2 a restored phone derives `K'_dev`, so its roots differ from the enrolled ones. Sync fails with `RootMismatch` (Candidate B scenario 1). The phone has *zero* signing ability under the old root, falls back to Tier-2, and re-enrolls through the piggyback (§B.2). The key is simply absent.
3. On the original hardware, the cursor is reserved durably before release, and sync only raises it. Pending, dropped or reorged txs and lying RPCs can burn leaves (DoS) but can never lower the cursor. By H3 no rollback is possible while `K_dev` lives. ∎

| Platform | H1 | H2 | H3 | Note |
|---|---|---|---|---|
| iOS SE P-256 key (ECDH → `K_dev`) | ✓ | ✓ SE keys are never backed up; restore implies erase | ⚠ a jailbreak filesystem rollback can restore the wrapped blob; no app-level anti-replay counter | **Never** store `K_dev` as a `…ThisDeviceOnly` keychain item: encrypted local backups can restore those to the *same* device (verify on the target iOS) |
| Android StrongBox / KeyMint | ✓ | ✓ | ✓ only with `ROLLBACK_RESISTANCE` (device-dependent) | Refuse Tier-1 when the tag is unsupported |
| Hardware wallet | ✓ | ✗ on most: everything derives from BIP-39 | ⚠ | Unsupported unless firmware keeps entropy that is not derived from the mnemonic |

**Consequence.** Tier-1 safety rests on H1–H3, which are vendor properties. That is the §3 vendor lock-in tension (T3 below). If the vendor fails silently, both A_dev and B_dev reuse leaves together (54.67 bits), and the account can be drained on every chain where Tier-1 is live. Containment options:
- Allow at most 1 Tier-1 signature per op (the mixed row, ≈190k): this loses to Falcon-pc.
- Use cross-vendor pairs: this needs 2 confirmations, which breaks §1.
- A per-chain value cap is defense in depth only: it counts native value only (Candidate B §11.6).

### B.4 Tier-2 duties (PORS-S1, stateless, iCloud-safe)

Tier-2 covers every operation Tier-1 must not:
- enroll Tier-1 (piggybacked);
- custody REKEY / recovery (sign-once, §A.3, also revokes Tier-1);
- routine qEpoch auto-rekey (§A.2);
- first spend on any new chain;
- every spend on chains, platforms or devices that fail H1–H3;
- every spend after a restore, until re-enrollment.

### B.5 CONSTRAINTS audit (✓ pass · ⚠ tension, mitigated/declared · ✗ violation · n/a)

| # | CONSTRAINTS constraint | A1–A3 auto-rekey | A4 off-chain | B Tier-2 | B Tier-1 (A_dev+B_dev) |
|---|---|---|---|---|---|
| 1.1 | Identical keys, no tiers | ✓ same hierarchy in all slots | ✓ | ✓ | **✗ T1**: 2 signature types; slot-symmetric, but tiers exist in protocol |
| 1.2 | ≥ 2 real signatures on every state change | ✓ 0x03/0x04 verify 2 | n/a | ✓ | ✓ **only** with `executeHot` and 1-sig rotation removed (as shipped: ✗) |
| 1.3 | No MPC/DKG | ✓ | ✓ | ✓ | ✓ |
| 1.4 | Single confirmation | ✓ rekey rides on the confirmed spend | n/a | ✓ | ✓ same phone (cross-vendor pair: ✗) |
| 2.1 | Same `CREATE2` everywhere | ✓ cfg₀ in initCode | n/a | ✓ | ✓ Tier-1 only in storage |
| 2.2 | Sign-once key changes | ✓ chain-agnostic rekey part, jump certs | n/a | ✓ | ✓ revocation via custody binding |
| 2.3 | No per-chain mandatory enrollment/maintenance | ✓ relay is signature-free and lazy | n/a | ✓ | **⚠ T2**: per-chain state is intrinsic (stateful leaves); optional, piggybacked, 0 extra signatures |
| 2.4 | Core immutability | ⚠ ops 0x03/0x04 must be in v1 bytecode (today only 0x01/0x02; 0x02 alone suffices) | n/a | ✓ | ⚠ both verifiers in v1; combined size [D] |
| 3.1 | A local, B cloud, C/D external | ✓ | ✓ | ✓ | ✓ B_dev is a device subkey of the cloud key B |
| 3.2 | Safe under restore / pending / reorg / lying RPC (≥ 128) | ✓ stateless; I3–I5; 130.00 bits at 2Q | ✓ | ✓ | ⚠ ✓ under H1–H3 (§B.3), otherwise 54.67 bits |
| 3.3 | Zero TTP | ✓ certs self-verify; log is a cache | ✓ | ✓ | ⚠ no server, but trust in hardware vendor |
| 3.4 | No OS/vendor lock-in | ✓ | ✓ | ✓ | **✗ T3**: safety depends on SE/StrongBox; liveness survives via Tier-2 |
| 3.5 | Cloud single-point rule | ✓ | ✓ | ✓ | ⚠ A_dev + B_dev are one vendor domain (as A + B already are) |
| 4.1 | PQ, bits at r = 1/2/4/8/16, lifetime | ✓ 160: 177.2/155.8/141.1/128.0/115.5; 134: 152.2/134.7/122.6/111.6/101.2; 2^16·Q per key | ✓ λ-invariant [D] | ✓ | ⚠ 160 / 54.67 / [D] / 17.37 / [D]; 31 spends per generation per chain |
| 4.2 | solc 0.8.28, ≤ 24,576 B, Prague = Osaka, no CLZ, honest EIP-7623 | ✓ ≈ +1 KB [E]; floor-bound math in §A.2 | n/a | ✓ [U] | ✓ Candidate B 4,987 B verifier [U]; combined ≈15–17 KB [E] |
| 4.3 | USD reported | ✓ | n/a | ✓ | ✓ |
| 4.4 | Phone performance | ✓ background keygen 3.4 s on 4 cores | ✓ d=2 < 2 s | ✓ sign 25–128 ms (4c) [U] | ✓ 4.4 ms / 0.64 ms |
| 4.5 | No backend/bundler | ✓ anyone relays with native gas | ✓ | ✓ | ✓ |
| 4.6 | Open license | ✓ | ✓ | ✓ | ⚠ platform SDK glue only; protocol MIT |

### B.6 Conditions for Tier-1 CONDITIONAL-GO (all required)

1. **C1.** Ship Tier-1 as a **declared optional module** that relaxes §1.1 (T1), §2.3 (T2) and §3.4 (T3). The account must be fully operational with Tier-2 alone on every chain.
2. **C2.** Every state change takes 2 signatures. Delete `executeHot` and 1-sig `rotateDeviceTree`; rotate only inside `SPEND2`.
3. **C3.** `K_dev` must be an SE/StrongBox key, never a keychain blob. The wallet refuses Tier-1 on platforms that fail H1–H3, which today includes most HW wallets and Android without `ROLLBACK_RESISTANCE`.
4. **C4.** Use per-chain `P_T1` and custody-bound `t1[s]`, so revocation is sign-once.
5. **C5.** Gas gate: the combined account's `SPEND2` must measure ≤ 139,000 tx gas on Prague = Osaka (anvil receipts). Otherwise the Falcon-pc advantage is gone → NO-GO.
6. **C6.** Size gate: the combined runtime must be ≤ 24,576 B with no CLZ.
7. **C7.** Re-evaluate when EIP-7976 ships: at 64 gas/B the Tier-1 lead may vanish (§B.1).

## 2. Open items

| Item | Type | Where |
|---|---|---|
| Exact ε for h17–h20 at constant λ | [D] | `scripts/pors_s1_security_dp.py` |
| Measured ΔE and floor status of 0x03/0x04 | [D] | `contracts/bench_anvil.py` |
| Layer-1 WOTS+C `ctrW` grind cost (`S = 1210`, L = 27) | [D] (≈2^18 is a normal approximation) | WOTS+C target-sum DP |
| Tier-1 exact bits at r = 4, 16 | [D] | Candidate B forgery DP |
| iOS same-device restore behavior of SE keys versus keychain blobs | [D] device test | XCTest harness |
| Real Falcon-512 precompile gas once EIP-7885/8052 is final | [U] pending | external |
