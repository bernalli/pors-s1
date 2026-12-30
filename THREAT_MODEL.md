<!-- SPDX-License-Identifier: MIT -->

# PORS-S1 Threat Model

> **Status: unaudited research.** PORS-S1 has had no independent cryptographic review or smart-contract audit. The classical ROM reductions in the accompanying paper still await independent peer review, and full QROM EUF-CMA security remains open ([§5.1](#51-reductions-and-bounds)). Do not use PORS-S1 to protect real funds.

PORS-S1 is a stateless hash-based signature scheme with two fixed hash suites. It targets smaller signatures than SLH-DSA and avoids the fragile leaf-counter synchronization of stateful XMSS across backups and multiple devices.

On a physical iPhone 15 Pro (D83AP, iOS 27.3), median signing latency was `329.13 ms` for single-threaded Swift/CryptoKit SLH-DSA-SHA2-128s. With six workers, PORS-S1 medians were `169.54 ms` for V2 Keccak-256, `309.26 ms` for V2 SHA-256, and `46.94 ms` for `S1-20-160` SHA-256. The comparison is not like-for-like. Worker counts differ. The SLH-DSA run did not reuse a `PK.seed` midstate. The PORS-S1 SHA-256 suites have no `B0` block and reuse a CryptoKit prefix state only during counter grinding. Both V2 suites were slower than SLH-DSA at p95 (§5.4).

This threat model covers four artifacts:

1. **Layout v1 (`PORS-S1-L1-KECCAK`).** Keccak-256 with a 22-byte `ADRS`. The EVM account accepts `paramId ∈ {1, 2, 3, 8}`. The flagship is `S1-20-160-V2` (ID `8`).
2. **Layout v2 (`PORS-S1-L2-SHA256`).** Standalone, off-chain SHA-256 with a 64-byte key-context block `B0` and a 12-byte `ADRS`. The profiles are `S1-20-160-V2-D2` (ID `9`), `S1-20-160-V2-D2C` (ID `10`), and the single-layer shape `S1-20-160-V2-SHA2` (ID `11`).
3. **The C99 reference (`reference_c/`).** A verified active implementation of Layout v1 IDs `1`, `2`, `3`, and `8`, with 1,105/1,105 checks passing under `-O2` and ASan/UBSan. Its coverage limits are listed in §6.
4. **The Swift implementation (`iphone-pors-s1-bench/`).** A verified active implementation with 23/23 `swift test` and 29/29 `pytest` tests passing, `S1-20-160-V2` byte parity with the Rust reference, and physical iPhone 15 Pro measurements.

Profiles are identified by `(layout_id, hash_function, paramId)`. The same `paramId` can mean different profiles in different namespaces. For example, ID `8` is `S1-20-160-V2` in Layout v1 and `S1-20-160-D2` in Layout v2 ([SPEC §3.3](SPEC.md#33-profile-namespaces)).

The model has two layers:

1. **Cryptographic scheme.** Unforgeability under the occupancy model, domain separation, deterministic stateless signing, signer exhaustion, and the `1×–8× Q_max` degradation curves. The figures are suite-specific. Nothing here is hash-agnostic.
2. **Reference deployment.** The Keccak-256 `PorsS1Account` 2-of-4 smart account, `CREATE2` birth-salt `P`, multichain rotation, the optional on-chain XMSS cache, and the custody layout in [`CONSTRAINTS.md`](CONSTRAINTS.md#3-backup-restore-and-mobile-custody).

It complements [`SECURITY.md`](SECURITY.md) (reporting rules, contract invariants, known limitations), [`DESIGN_RATIONALE.md`](DESIGN_RATIONALE.md), and the normative [`SPEC.md`](SPEC.md). Evidence tags are:

- **[U]** measured
- **[A]** analytical or exact
- **[H]** heuristic (Grover figures)
- **[E]** estimate
- **[D]** pending

Mechanisms that are designed but not implemented are labeled **Proposal**.

## Scope

| In scope | Out of scope |
| --- | --- |
| **Layout v1** (`PORS-S1-L1-KECCAK`): the EVM account, factory, and optional cache contract for IDs `1`, `2`, `3`, and `8`, with ID `8` as the flagship | Research IDs `4`–`7`, which the account contract does not accept, and reserved or test IDs `0`, `0xFC`–`0xFF` |
| **Layout v2** (`PORS-S1-L2-SHA256`): standalone off-chain signing and verification for `D2`, `D2C`, and `SHA2`, plus root-authenticated signer-side cache restore ([SPEC §11.5](SPEC.md#115-standalone-outer-tree-cache-restore)) | Benchmark-only suites `PORS-S1-L1-SHA256-BENCH` and `PORS-S1-L1-BLAKE3-BENCH` (22-byte `ADRS`), and production hardening of any benchmark crate |
| **C99** (`reference_c/`) and **Swift** (`iphone-pors-s1-bench/`): verified active implementations. Coverage limits are tracked in §6 and [SPEC §15.2](SPEC.md#152-reference-coverage-and-pending-alignments). | End-to-end STARK aggregation and the unimplemented Dual-Lane extension ([SPEC §16](SPEC.md#16-informative-appendix-a--dual-lane-extension)) |
| Reference custody profile ([`CONSTRAINTS.md` §3](CONSTRAINTS.md#3-backup-restore-and-mobile-custody)): device-local key `A`, cloud-restorable key `B`, external keys `C` and `D` | The device-bound fast lane, excluded from the core track ([`DESIGN_RATIONALE.md`](DESIGN_RATIONALE.md)) |
| Client behavior the deployment depends on: local signature verification, rotation relaying, per-attempt budget enforcement, envelope re-encoding | Side channels, seed generation, and other key management ([`SECURITY.md`](SECURITY.md)) |

A separate local STARK prototype implements the AIR and exercises direct and quorum verification. End-to-end aggregation costs remain unmeasured.

---

## 1. System model and trust boundaries

The diagram shows the reference EVM 2-of-4 deployment under the custody profile in [`CONSTRAINTS.md` §3](CONSTRAINTS.md#3-backup-restore-and-mobile-custody). The phone and cloud-backup grouping illustrates one vendor trust domain. Any other OS, cloud backup, or host maps to the same boundaries TB1–TB3. Layout v2 signers run off chain and cross only TB1–TB3.

```text
+------------ Primary device & cloud vendor domain ----------+
|  Device: seed A (device only), seed B (cloud-synced),      |     External custody:
|          public XMSS cache                                 |     seed C, seed D
|  Cloud:  seed B, public metadata, encrypted cache          |
+-----------------------------+------------------------------+
                              | TB2: backup and restore
                              | TB3: signed envelopes (public)
                              v
          RPC nodes, relayers, mempools, block builders (untrusted)
                              |
                              | TB4: on-chain verification is the only authority
                              v
   EVM chain 1 ... chain N, and future chains (TB5: state is per chain)
   PorsS1Factory -> PorsS1Account (same address only if the deployment
   inputs are identical, SPEC §4.1)
                              |
                              | TB6: optional components
                              v
   PorsS1XmssCache data contract (ACTIVATE_CACHE)

   Separate local STARK prototype: AIR, direct and quorum verification
```

| Boundary | Between | What crosses it | Trust placed in the other side |
| --- | --- | --- | --- |
| TB1 | Secure storage and the signing process | Seeds | Full. Process-level isolation and side channels are out of scope. |
| TB2 | Device and cloud backup | Seed `B`, public metadata, public or encrypted cache | **None for safety.** The design assumes snapshots can be rolled back or duplicated. |
| TB3 | Wallet and network | Signed envelopes, chain state | **None.** RPCs may lie, and relayers may withhold, reorder, replay, re-encode, or choose gas. |
| TB4 | Off chain and on chain | Calldata | The contract checks everything and trusts no caller. |
| TB5 | One chain and another | Signed rotations (`REKEY`, `CALLREKEY`, `CARRY`), relayed without new signatures | **None.** Each chain checks every rotation against its own state. |
| TB6 | Account and optional components | Cache data contracts | **None for safety.** `ACTIVATE_CACHE` (`0x05`) authenticates the cache against the current roots and stores its `EXTCODEHASH` in slot `5`. Every cached `0x01`–`0x04` operation requires the same code hash before it reads a node, so code replaced after activation is rejected. If the cache contract is destroyed, full-path signatures still verify and a valid cache can be activated again. |

### 1.1 Implemented EVM account surface

`PorsS1Account` accepts raw operation calldata through `fallback()` and plain ETH through `receive()`. The two-signature quorum applies to operations `0x01`–`0x04`. Operation `0x05` is permissionless ([SPEC §12](SPEC.md#12-smart-account-wire-format-state-and-cache)).

| Op | Name | Quorum | Effect | Rules that matter for threats |
| --- | --- | --- | --- | --- |
| `0x01` | `CALL` | 2 of 4 | Executes `to`, `value`, `data` | Nonce must match and not equal `u32::MAX`. The nonce is stored before the external call. `validUntil` is checked in the same revert scope. |
| `0x02` | `REKEY` | 2 of 4 | Replaces all four slots | `newEpoch > epoch`, gaps allowed. Signed with chain sentinel `0`. No expiry field. Keeps the nonce and clears the active cache. |
| `0x03` | `CALLREKEY` | 2 of 4 | Rotation plus `CALL` | Binds `homeChainId = chainid()`. Writes the new configuration and nonce before the call. A failed call rolls everything back. Clears the active cache. |
| `0x04` | `CARRY` | 2 of 4 | Applies a signed `CALLREKEY` rotation on another chain | Requires `msg.value == 0`, `homeChainId != 0`, `homeChainId != chainid()`. Home-chain nonce, expiry, `to`, `value`, and `data` are signed fields only, and no external call is made. Keeps the destination nonce and clears its cache. |
| `0x05` | `ACTIVATE_CACHE` | None | Sets `activeT`, `cacheAddr`, and `cacheCodeHash` | `4 <= t <= 8` and `t > activeT`, where `activeT` counts as `0` if the active cache's code no longer matches `cacheCodeHash`. Folds the cache's subtree roots against all four current slot roots. |

Other properties of the surface:

- **Shared domain.** `CALLREKEY` and `CARRY` share the `0x0E` message-digest domain and an identical `μ`. Only the `homeChainId` rule separates them ([SPEC §6.1](SPEC.md#61-message-digest-μ)). Relaying converts one into the other without re-signing.
- **Signed-op mask.** `slotMask = rawMask & 0x7F` must be one of `{0x03, 0x05, 0x06, 0x09, 0x0A, 0x0C}`, with the lower slot's signature first. Bit `0x80` selects a shortened path of `h − activeT` siblings that is authenticated against the active cache ([SPEC §12.2](SPEC.md#122-signer-mask-and-cache-bit)). The path bytes are not covered by `μ`.
- **Cache compatibility.** A shortened signature needs a compatible active cache on the executing chain, with the code hash pinned at activation. A full-path encoding works on any chain, whatever its `activeT`.
- **Measured status of the flagship [U].** Gas receipts for the `S1-20-160-V2` Anvil fixture are identical on Prague and Osaka. The fixture has `m_auth = 121` per signer and a 6-byte `CALL` payload ([`BENCHMARKS.md`](BENCHMARKS.md)).

  | Operation | Measured receipt gas |
  | --- | ---: |
  | `CALL`, `t = 0` | `302,720` |
  | `CALL`, `t = 4` | `296,320` |
  | `CALL`, `t = 6` | `293,120` |
  | `CALL`, `t = 8` | `289,920` |
  | `REKEY` | `302,430` |
  | `CALLREKEY` | `305,700` |
  | `CARRY` | `305,810` |

  All seven signed fixtures are EIP-7623 floor-bound, with `+5,629` to `+20,819` gas of execution headroom. Runtime sizes are `9,808 B` for `PorsS1Account`, `10,340 B` for `PorsS1Factory`, and `229 B` for the `PorsS1XmssCache` deployer, against the `24,576 B` EIP-170 limit. The account deploys for `2,268,497` gas. The maximum signature is `3,503 B` at `t = 0` and `3,343 B` at `t = 8`. [SPEC §14.3](SPEC.md#143-measured-receipts-and-pricing-scenarios) distinguishes measured receipts from projections.

---

## 2. Assets

| Asset | Property | Location | If lost |
| --- | --- | --- | --- |
| `sk_seed`, 32 B per slot | Confidentiality | Reference profile: `A` device-only, `B` cloud-synced, `C` and `D` external | Signing power for that slot |
| Spending authority | Integrity: two distinct slots must sign | Account contract | Funds and configuration |
| Account configuration: 4 roots, 4 key tags, epoch | Integrity, and convergence across chains | Contract storage on each chain | Wrong keys accepted, or chains that disagree |
| CALL nonce and rotation epoch | Monotonic. Both are terminal at `u32::MAX`. | Contract storage on each chain | Replays, or a permanently frozen account |
| Address identity: `P` and the `CREATE2` address | Equal on two chains only if factory address, creation code, and constructor arguments (including `birthSalt`) are identical ([SPEC §4.1](SPEC.md#41-standalone-provisioning-and-evm-birth-salt-derivation)) | Init code, immutables | Funds sent to an address whose configuration differs from the wallet's expectation |
| Normative lifetime budget `Q` per key context | One durable charge before each signing attempt across all copies ([SPEC §13.2](SPEC.md#132-lifetime-signature-budget)) | Signer or application, off-chain | Unknown consumption requires key retirement (§4.5) |
| Signed but unbroadcast operations | Bearer authorizations, valid until superseded | Wallet, relayers, mempools | Unwanted rotations applied later |
| On-chain cache state: `activeT`, `cacheAddr`, `cacheCodeHash` | Integrity. Cached verification trusts nodes only under the pinned code hash. | Contract slots `4` and `5` | Rejected cached envelopes if the cache code changes or disappears. Full-path envelopes still work. |
| Signer-side `PS1C` blobs | Integrity, for liveness only | Device, backup | Slower signing |
| Rotation log | Availability only. Signed rotations verify themselves. | Device, cloud backup, earlier calldata | Extra relay work |

On-chain activity, signatures, and roots are public. Their privacy is not a goal.

## 3. Security goals

Goals G1 and G5 hold **under the occupancy model of [SPEC §13](SPEC.md#13-occupancy-model-and-signature-budget) and the assumptions in §6**. They are not unconditional.

| Goal | Statement |
| --- | --- |
| G1 Unforgeability (model) | Each key resists forgery at the occupancy-model bit levels in §5.2 under the model's assumptions (independent uniform digest, fixed exposed sets). Reduction status and open limits are in [§5.1](#51-reductions-and-bounds). |
| G2 Quorum | No state change from operations `0x01`–`0x04` happens without valid signatures from two distinct slots under the current configuration. |
| G3 Replay resistance | A CALL executes at most once and only on its signed chain. A rotation is applied at most once per chain and only forward in epoch. A signed rotation has no expiry. |
| G4 Convergence (conditional) | Chains that accept the same rotation history hold the same configuration. A rotation at a higher epoch reconciles diverged branches only if both accept its two signing slots and its configuration. |
| G5 Restore safety (model) | Under the model assumptions, enforcing `Q_max` across all copies bounds leaf reuse even after restores, device duplication, or retries prompted by a lying RPC (§4.7). |
| G6 No trusted party | Safety relies on no server, vendor primitive, or Ethereum light client. |

Non-goals are censorship resistance, liveness against a hostile network, privacy of on-chain activity, side-channel resistance, and protection against operations the quorum signed (L1–L5).

---

## 4. Adversaries

### 4.1 Summary

| ID | Adversary | Worst outcome if the mechanisms hold |
| --- | --- | --- |
| ADV1 | Passive observer, classical or quantum | None beyond the model bound in §5 |
| ADV2 | Passive or active RPC | Lost liveness. Extra signatures on older keys. |
| ADV3 | Hostile relayer or block builder | Delay, censorship, stale configuration, gas control, cache ratchet |
| ADV4 | Snapshot rollback or duplication | More transcripts per key, priced in §5.2 |
| ADV5 | Compromise of one key, or of two keys in one vendor domain | One key: no quorum. Two keys: full control. |
| ADV6 | Signing beyond `Q_max` | The occupancy model estimates 119.63 bits (IDs `2`, `3`) or at least 147.77 bits (160-bit profiles) at `8× Q_max` (§5.2). |
| ADV7 | Cross-chain, cross-account, or cross-operation replay | None for CALL. Rotation propagation is intended but non-expiring. |
| ADV8 | Cache griefing | Latency, or a reverted transaction. Never a forgery. |
| ADV9 | Deployment front-running or address hijack | None where deployment inputs are identical. A different configuration gets a different address. |
| ADV10 | Local device attacker using side channels | Out of scope |
| ADV11 | Signer counter exhaustion | A specific action cannot be signed. No forgery. |

The design-level threats L1–L5 are in §4.13.

### 4.2 ADV1: Passive observer

**Capabilities.** Reads every signature, root, and calldata byte on every chain. Collects all revealed PORS leaves per XMSS leaf. Has a quantum computer that can run Grover search.

**Mechanisms.** The forgery bound counts every revealed index set ([SPEC §13.1](SPEC.md#131-scope-of-the-model)). The classical figure is capped at `8n` bits, and the Grover figure is that capped value halved as a generic-search convention [H]. This gives `160 / 80` for the `n = 20` profiles other than `S1-20-134`, `134.21 / 67.10` for `S1-20-134` (§5.2), and `128 / 64` for `S1-16-128`.

**Residual risk.**

- The Grover figure is a **heuristic**, not a QROM reduction.
- The classical ROM reductions await peer review, and full QROM security is open ([§5.1](#51-reductions-and-bounds)).
- Account slots share `P`. Key tags separate them in addressed domains.
- The margin is 80 Grover-heuristic bits for the `n = 20` profiles other than `S1-20-134`, 67.10 for `S1-20-134`, and 64 for `S1-16-128`.

### 4.3 ADV2: Passive or active RPC

**Capabilities.** Reports a stale nonce, epoch, or configuration. Withholds rotations. Hides pending or dropped transactions, returns false receipts, and misreports `activeT` or cache state.

**Cannot.** Forge a signed rotation. The wallet verifies each signature locally before relaying or broadcasting. The table reports median verification on Apple M1 Pro from three independent runs of 101 serial samples each. Physical iPhone verification medians are in §5.4 ([`BENCHMARKS.md`](BENCHMARKS.md)).

| Profile | Suite | Verify `CALL` | Verify `REKEY` |
| --- | --- | ---: | ---: |
| `S1-20-160-V2` (ID `8`) | Keccak | `46.54 µs` | `46.42 µs` |
| `S1-20-160-V2-D2` | SHA-256 | `36.71 µs` | `37.13 µs` |
| `S1-20-160-V2-D2C` | SHA-256 | `36.67 µs` | `36.75 µs` |
| `S1-20-160-V2-SHA2` | SHA-256 | `14.38 µs` | `14.58 µs` |

**Effects and mechanisms.**

- A stale nonce makes the CALL revert. The signing charge still stands.
- If a dropped transaction is hidden, the wallet may re-send the stored, byte-identical signature at no cost. Re-signing costs another unit even if the same key and parameters reproduce the original transcript ([SPEC §10.1](SPEC.md#101-randomizer-and-first-success-counters)).
- A stale epoch leads the wallet to sign with older keys. Those keys are still valid on the lagging chain, so the cost is extra use of their budget.
- A false `activeT` causes a reverted cached envelope. Re-encode against on-chain state after a revert.

**Residual risk.** Retries can exhaust the budget and interrupt signing. For a hypothetical overrun at `2× Q_max`, the weakest EVM profile, `S1-16-128`, keeps `128.00` model bits, and `S1-20-134` keeps `130.00`.

### 4.4 ADV3: Hostile relayer or block builder

**Capabilities.** Decides whether and when a transaction lands, reorders transactions, holds a transaction until shortly before `validUntil`, refuses to relay rotations, replays any public envelope on any chain, front-runs, **chooses transaction gas**, **activates caches**, and converts `CALLREKEY` to `CARRY`.

**Mechanisms** ([SPEC §12.3](SPEC.md#123-calldata-envelopes-and-state-transitions), [`SECURITY.md`](SECURITY.md)):

| Attack | Stopped by |
| --- | --- |
| Changing any CALL field | `μ_CALL` binds the chain ID, account, nonce, expiry, recipient, value, and **raw** data. |
| Truncating or padding calldata | Exact-length check, including the derived signature lengths |
| Executing a CALL twice | Nonce check. The new nonce is stored before the external call. |
| Executing a CALL late | `validUntil` is checked against `block.timestamp`. It does not exist for `REKEY` or `CARRY`. |
| Moving a signature to another slot | `μ` contains that slot's key tag and unpadded root. The mask must select two distinct slots, and the lower slot signs first. |
| Landing different same-epoch rotations on different chains | Possible. Each chain accepts the first valid rotation that raises its epoch. A later rotation at an epoch above both branches reconciles them only if both accept its signing slots and configuration (§4.5, G4). |
| Re-encoding a signed rotation as `CARRY` on another chain | **Allowed by design.** The signed fields are identical, and `CARRY` is refused on the home chain and for `homeChainId = 0`. |
| Stripping or adding cached siblings | A shortened path reverts unless a compatible cache is active. A full-path envelope is always valid. Path bytes are not in `μ`, so anyone can re-encode without new signatures and without a new transcript. |
| Changing the signer mask or cache bit | The mask is validated, and invalid pairs and reserved bits revert. A changed signer set or length changes the derived signature length or the verification result. |

Replay protection rests on the nonce and the epoch, not on signature uniqueness.

**Residual risk.**

- Censorship and delay.
- A chain keeps its old configuration until someone relays the rotation history to it. Relaying needs no signature, and the wallet should relay before it uses a chain.
- Gas control and cache ratcheting.
- Branches that diverge at the same epoch cannot be reconciled on chain if no pair of slots has an identical `(root, keyTag)` in both configurations.

### 4.5 ADV4: Snapshot rollback and duplication

**Capabilities.** Restores an older snapshot of the phone, restores onto a new device, runs `B` on two devices at once, and rolls back or corrupts the cached XMSS tree, the rotation log, and the durable record of signing attempts.

**Mechanisms.**

- **The backed-up secret never changes.** Rolling back `seed_B` restores the same seed.
- **Signing is stateless.** Restoring the seed does not reset the budget. Concurrent attempts on two devices each require a separate charge against the same key.
- **On-chain history is only a lower bound.** It misses failed attempts and dropped, withheld, or unbroadcast signatures. Recover the durable record or a preallocated allowance with known prior consumption. If consumption cannot be established, retire the key from signing ([SPEC §13.2](SPEC.md#132-lifetime-signature-budget)).
- **Same-epoch rotations can fork chains.** The strict `newEpoch > epoch` rule orders rotations on one chain but does not choose between same-epoch rotations on different chains. A higher-epoch rotation reconciles branches under the conditions in G4. Backup rollback therefore does not by itself equivocate (a restored seed re-signs deterministically). A second quorum signing a different same-epoch rotation does.
- **Cache restore is authenticated.**
  - The EVM cache is checked against all four current roots at activation, and its pinned code hash is checked on every cached operation.
  - A standalone Layout v2 `PS1C` blob is checked against its header, exact length, and every stored parent hash up to a trusted root ([SPEC §11.5](SPEC.md#115-standalone-outer-tree-cache-restore)).
  - With `cut = 0`, leaf `0` is also checked against the seed. For `0 < cut < outerHeight`, the rebuilt subtree is checked against the cached node before a signature is emitted.
  - A header-only blob (`cut = outerHeight`) restores without checking the body. A wrong seed is caught at the first signing attempt with `CacheMismatch`, and no signature is emitted.
  - A blob that is self-consistent under an attacker-chosen root restores. Its signatures then fail public verification, so the caller must supply the trusted root.
- **Key `A` is never restored** in the reference custody profile. After a restore the phone holds only `B`, so the next quorum needs `C` or `D`.

**Residual risk.** In the occupancy model for overruns between `2×` and `4× Q_max`, `S1-20-134` and `S1-16-128` drop below 128 model bits, reaching `125.18` at `4×`. Deployments exposed to restores should prefer a 160-bit profile. Cache corruption is a recoverable liveness fault. It is separate from signer exhaustion (ADV11), which has no recovery by rebuilding.

**Rollback vs. vendor possession.** Backup rollback or duplication is not the same as a vendor holding two keys. Rollback restores seeds the owner already holds. A vendor domain that holds two keys can meet the quorum (ADV5).

### 4.6 ADV5: Compromise of one key, or of a vendor domain

**Capabilities.** Knows one seed. Can sign any message for that slot and use up that key's budget.

**Cannot.**

- Reach the quorum, because every state change needs a second slot.
- Weaken the other keys. Each key derives its own `R` from its own seed.
- Collide with keys in other slots or generations, because the key tag in the hashed address domain separates them.

**Response.** A rotation signed once by two honest keys, then relayed to every chain. Replace a compromised slot with a new seed and a strictly higher generation ([SPEC §4.2](SPEC.md#42-key-tags)).

**Residual risk.**

- A chain that has not yet received the rotation still accepts the compromised key. That key alone is not a quorum.
- If two keys are compromised, the attacker controls the account. Routine epochs do not help, because they keep the same seeds. On a future chain, the account starts from its birth configuration, so two compromised *birth* keys can race the relay there.
- **Vendor domain.** In the reference custody profile, `A` (device) and `B` (that vendor's cloud backup) share one vendor domain. An adversary that controls both holds two keys and meets the quorum. `C` and `D` keep the account alive if that domain is *lost*. They do not stop a *hostile* one. This follows from the 2-of-4 custody layout, not from PORS-S1.
- **Same seed in two slots.** One seed under two key tags passes configuration validation, because the roots differ. It collapses the 2-of-4 quorum toward 1-of-4. The contract cannot detect this, so the wallet must check it.

### 4.7 ADV6: Signing over budget

**Cause.** The signer or application must enforce the normative lifetime budget `Q` off-chain. The reference signing routine and account contract keep no lifetime counter. Unsynchronized devices, stale backups, or reliance on transaction history can lead to undercounting ([SPEC §13.2](SPEC.md#132-lifetime-signature-budget)).

**Enforcement.** All copies of a key share the profile limit `Q_max` across devices, chains, and restores. The limit is `65,536` for each of D2 and D2C.

- Atomically charge one unit to a durable record before every signing attempt, including failed attempts, retries, and re-signing the same action.
- Re-sending a stored, byte-identical signature on the same message costs nothing. This includes `CARRY` relays and cache re-encodings that reuse the stored signature.
- Initiate rotation before reaching `Q_max`. Once the budget is exhausted, stop signing with that key.

**Residual risk.** The security analysis counts distinct emitted transcripts, so charging per attempt is conservative. The analysis treats every extra transcript as chosen by the adversary. Reuse follows `Bin(Q, 2^-h)` in the occupancy model. The following estimates describe security degradation if enforcement fails (§5.2).

- `S1-20-134` and `S1-16-128` fall below 128 model bits at `4×` and reach `119.63` at `8×`.
- The flagship stays at `149.00 / 74.50` (classical / Grover heuristic) at `8×`.
- D2 and D2C stay at `147.89` and `148.34` classical bits.
- These figures quantify the occupancy-model margins. §5.1 gives the status of the classical reductions.

### 4.8 ADV7: Cross-chain, cross-account, and cross-operation replay

| Replay | Result | Mechanism |
| --- | --- | --- |
| CALL on another chain | Rejected | `μ_CALL` binds the `u64` chain ID, and the account must have `chainid() <= u64::MAX`. |
| `REKEY` on another chain | **Accepted by design, with no expiry.** This is how a key change propagates. | `μ_REKEY` uses chain sentinel `0`. It carries no `validUntil`. Acceptance needs `newEpoch > epoch` and that the two signing slots still hold their `(root, keyTag)` on that chain. |
| `CALLREKEY` signed on its home chain, carried to another chain | **Accepted by design, with no expiry and no proof that the home call ran.** | `CARRY` reuses the `0x0E` `μ`. It checks only the signature, `newEpoch > epoch`, the configuration, and the `homeChainId` rules. |
| `CALLREKEY` `CARRY` conversion back to the home chain | Rejected | `CARRY` reverts if `homeChainId == chainid()` or `0`. |
| Old rotation after a newer one | Rejected, **unless** its epoch still exceeds the chain's epoch | `newEpoch ≤ epoch` rejects only stale epochs. An abandoned rotation at a higher epoch stays valid. |
| Any signature on another account | Rejected | `μ` binds `address(this)`. `P` and `B0` separate the hash domains of each key context. A `DELEGATECALL` or an EIP-7702 delegation to the runtime runs against the caller's own storage and `address(this)`, so the canonical account's signatures do not verify. |
| CALL signature used as a REKEY, or the reverse | Rejected | Domain bytes `MU_CALL` (`0x0C`) and `MU_REKEY` (`0x0D`) separate preimages that can have equal length (a `CALL` with a 52-byte payload and a `REKEY`, for `n = 20`). The Layout v2 verifier accepts only domains in `{0x00–0x06, 0x0C–0x0D, 0x10–0x13}`. |

**Residual risk.** Chains not yet synced, future chains, and signed rotations that outlive the intent that created them.

### 4.9 ADV8: Cache griefing

| Target | Attack | Outcome |
| --- | --- | --- |
| Signer-side public XMSS cache, device or backup | Tamper with it, roll it back, or purge it | Restore fails with `InvalidCache`, or the first signing attempt fails with `CacheMismatch` and emits no signature (§4.5). A rebuild from the seed recovers it. The cache is public and checked against a trusted root, so it cannot enable a forgery. |
| On-chain `PorsS1XmssCache` | Activate a wrong cache | Activation folds the subtree roots against all four current slot roots and requires the exact runtime length `2 + 4·2^t·n`. A wrong cache is rejected. |
| Active on-chain cache | Replace its code after activation. Init code can `DELEGATECALL` a `SELFDESTRUCT` helper and still return a valid cache that starts with `STOP`. EIP-6780 deletes that contract at the end of its creation transaction, and `CREATE2` can then place other nodes at the same address. | Rejected. Activation pins `EXTCODEHASH(cacheAddr)` in slot `5`, and every cached `0x01`–`0x04` operation requires a match before it reads a node. No external call runs between the check and the node reads. |
| Active on-chain cache | Activate a valid cache whose contract is then destroyed | Cached envelopes revert. Full-path envelopes still verify. The pinned hash no longer matches, so `ACTIVATE_CACHE` accepts any valid depth in `4..8`, including a lower one. |
| Active on-chain cache | Raise `activeT` with a valid, public higher-`t` cache | Permissionless. In-flight envelopes encoded for the old `t` revert until re-encoded. Safety is unaffected, and liveness is addressed in L4. |
| On-chain cache | Strip path nodes where the cache is inactive | The transaction reverts. The signer holds the full path, and path bytes are not in `μ`, so anyone can resubmit the full envelope. |
| Rotation log | Delete or roll back | The log is a cache. Signatures in it are self-verifying and the account state is authoritative. |

**Timing evidence.** Rebuild times for the signer-side cache are estimates, and the Swift row is an on-device key-generation measurement. All are labeled by profile and method and are not comparable with one another.

| Profile | Figure | Evidence |
| --- | --- | --- |
| Legacy `S1-20-160` (ID `1`), earlier iPhone scaling | About `13.3 s` per rebuild on one performance core, `5.3 s` on all cores. A purge forces two rebuilds: about `26.5 s` / `10.6 s`. | [E], extrapolated from an earlier M1 Pro measurement |
| Flagship `S1-20-160-V2` (ID `8`), two-key cold rebuild | About `2.0–2.4 s` | [E], two sequential four-worker rebuilds using `895.6 ms` per key on M1 Pro [U] and assuming 75–90% of that throughput |
| Flagship `S1-20-160-V2` (ID `8`), Swift key generation on iPhone 15 Pro, per key | `3.72 s` (Keccak-256, pure Swift), `4.46 s` (SHA-256), 6 workers | [U], physical device |

The `2.0–2.4 s` estimate rests on the M1 Pro Rust engine. The measured Swift implementation is slower: two sequential Keccak-256 key generations take about `7.4 s` at the measured rate [E]. A full purge-and-rebuild on a phone was not timed.

**Residual risk.** Latency and liveness only. A purge-forced rebuild is a delay, not a loss of keys.

### 4.10 ADV9: Deployment front-running and address hijack

- The account address is `Keccak256(0xff ‖ factory ‖ birthSalt ‖ Keccak256(initCode))[12..32]`. The init code contains the genesis roots and key tags. A different configuration therefore yields a different address.
- **Address equality across chains requires identical deployment inputs.** These are the same factory address, creation code, and constructor arguments, including `birthSalt` ([SPEC §4.1](SPEC.md#41-standalone-provisioning-and-evm-birth-salt-derivation)). Runtime bytecode equality between Prague and Osaka is a separate check ([SPEC §14.1](SPEC.md#141-compiler-and-bytecode-identity)).
- Front-running a deployment with the same inputs creates the same account. The second `CREATE2` reverts, which is harmless.
- `P` is derived from the constructor's `msg.sender` and `birthSalt`. An account created by an EOA directly, instead of by the factory, has `P` derived from that EOA. **Wallets must confirm that an account and its `P` were created through the expected factory.**
- Chains that change the `CREATE2` formula are out of reach for any design that relies on one address.

### 4.11 ADV10: Local device attacker

Out of scope. The reference signers lack constant-time and comprehensive memory-zeroization guarantees. Timing, cache, power, and fault attacks are outside their hardening guarantees. Signing time varies with the counter searches. [Security policy](SECURITY.md)

### 4.12 ADV11: Signer counter exhaustion

**Rule.** A signer searches `ctrF` over `0..2^32−1` and `ctrW` over `0..2^24−1`, each in ascending order, and takes the first success ([SPEC §10.1](SPEC.md#101-randomizer-and-first-success-counters)). A `ctrW` trial succeeds when the masked digit vector passes the profile’s sum and, where applicable, the top-digit cap in [SPEC §8.1](SPEC.md#81-wotsc-digest-and-constant-sum). If the `ctrF` search has no success, the signer returns **`PorsGrindExhausted`**. If any required WOTS+C layer has no success, it returns **`WotsGrindExhausted`** and ends the signing operation.

**There is no dead-leaf retry.** A signer MUST NOT:

- skip to another XMSS leaf,
- reroll `R`, or
- wrap or extend a counter space.

Parallel implementations MUST return the same lowest successful counters as the serial search.

**Why it is leaf-specific.** At a fixed PORS instance the WOTS+C target is fixed, so every successful operation opens the same WOTS+C signature ([SPEC §13.1](SPEC.md#131-scope-of-the-model)). A `ctrW` failure is therefore a property of the leaf, not of one action.

**Model bounds [A]** ([SPEC §13.4](SPEC.md#134-counter-exhaustion-model)):

| Profile | Bound |
| --- | --- |
| Flagship `ctrF` exhaustion | `≤ exp(−2133)` |
| Layout v1 ID `8` and Layout v2 ID `11` `ctrW`, per instance | `≈ 1.6056e-44` |
| Same profiles, key-wide union over `2^15` instances | `≈ 5.26e-40` |
| D2 and D2C `ctrW`, per layer | `< 1e-30800` |

**Wallet response.** Treat the error as a hard failure for that operation.

- Do not retry silently or mutate the action to dodge the error.
- Report it, and plan a slot rotation if it recurs.
- Cache or restore errors (`InvalidCache`, `CacheMismatch`) are a different class. They are recovered by rebuilding the cache from the seed, and exhaustion is never recovered that way.

### 4.13 Design-level account threats L1–L5

These threats follow from the normative account rules ([SPEC §12.3](SPEC.md#123-calldata-envelopes-and-state-transitions)). Each has wallet-side mitigations that are part of the deployment’s safety argument.

| ID | Threat | Impact | Contract behavior | Wallet mitigation (summary) |
| --- | --- | --- | --- | --- |
| L1 | Non-expiring `REKEY` and `CARRY` | An abandoned signed rotation applies later, on any chain | No `validUntil` for `REKEY` or `CARRY`. `μ_REKEY` binds chain `0`. | Epoch burn and slot rotation |
| L2 | `CARRY` independent of the home `CALLREKEY` | A chain rotates though the home call never executed | The destination checks only the signature, epoch, configuration, and `homeChainId` | Treat every signed `CALLREKEY` as a global rotation |
| L3 | Relayer-controlled gas under EIP-150 | The nonce burns while the inner action degrades | `call(gas(), …)`, no signed gas floor | Gas-guarded callees, own submission |
| L4 | `ACTIVATE_CACHE` ratchet | In-flight cached envelopes revert | Permissionless, `t` only rises while the active cache keeps its pinned code | Re-encode without re-signing |
| L5 | Terminal `u32::MAX` counters | Permanent loss of spend or rotation | `nonce` and `epoch` never wrap | Retire the account early, never sign extreme epochs |

#### L1: Non-expiring `REKEY` and `CARRY`

**Scenario.**

1. The quorum signs rotation `R_X` (epoch 9, configuration X) and does not broadcast it.
2. The wallet later lands `R_Y` (epoch 5), keeping the two signing slots `s0` and `s1`.
3. `R_X` is still valid: its epoch exceeds the chain's epoch, and `s0` and `s1` still hold their `(root, keyTag)`.
4. Anyone who holds `R_X` can apply it, and the configuration rolls to X.

The same holds on every chain where the condition is met, because `REKEY` signs chain `0`.

**Mitigations.**

- **Treat every signed rotation as a bearer authorization** until it is superseded on every chain where the account is live. Never sign a rotation you would not accept being applied later.
- **Epoch burn.** After abandoning or superseding a signed rotation, land a rotation whose epoch is at or above the abandoned `newEpoch` on every live chain. The abandoned rotation is then rejected by the strict-increase rule.
- **Slot rotation.** Alternatively, change `(root, keyTag)` for at least one signing slot of every pair that signed the abandoned rotation. Increase that slot's generation ([SPEC §4.2](SPEC.md#42-key-tags)). Without the old `(root, keyTag)`, the signatures can no longer verify.
- **Keep the charge for unbroadcast operations.** Withholding a signed rotation does not restore the units spent by its signers (§4.5).
- **Choose epochs deliberately.** Use consecutive epochs, and do not skip far ahead.

#### L2: `CARRY` independence from home `CALLREKEY` execution

**Scenario.** A home-chain `CALLREKEY` reverts (the inner call fails), expires, or carries a stale nonce. A relayer then submits its `CARRY` form to chain B. The destination ignores the home nonce and expiry, so chain B rotates while the home chain does not.

**Mitigations.**

- **A home-chain revert is not a cancellation.** Treat every signed `CALLREKEY` as authorization to rotate every chain.
- **Never sign a `CALLREKEY` without being ready for the rotation to apply everywhere**, with or without the call's side effect.
- **If the home call fails, converge at once.** Land a `REKEY` that reaches the same configuration at the same or a higher epoch on the home chain, and burn the epoch as in L1 where needed.
- **Verify the signed fields before relaying.** `CARRY` is refused on the home chain, so the home chain can only converge through `CALLREKEY` or `REKEY`.

#### L3: Relayer gas control under EIP-150 (63/64)

**Scenario.** The account calls `to` with `call(gas(), …)`, and no gas floor is signed. Under EIP-150, the callee receives at most `63/64` of the remaining gas. A relayer picks transaction gas so that a callee with an internal `try/catch` fails its inner action while the outer call succeeds. The nonce is then spent with the intended action skipped.

**Mitigations.**

- **Only sign calls to callees that revert on insufficient gas** and that do not swallow failures. Prefer a gas-checking wrapper such as `require(gasleft() >= x)` before the sensitive step.
- **Submit through a trusted path** with an explicit gas limit when the callee has partial-failure semantics.
- **Simulate with `eth_call` and enough headroom** before broadcast.
- **Recovery.** Re-sign at `nonce + 1`, which is a new transcript.

Only the relayer's or sender's gas is at risk. No forged action is possible. A reverting inner call still rolls back the nonce, so the harm is limited to degraded success.

#### L4: `ACTIVATE_CACHE` monotonic ratchet

**Scenario.** Activation is permissionless, and `t` only increases while the active cache keeps its pinned code. Cache nodes are public, and activation accepts a valid data contract from any deployer. A griefer can activate a higher `t` while the owner's cached envelope (encoded for `activeT = 6`, for example) is in flight, and that envelope reverts. A `t = 8` activation stays until the next rotation clears the cache or the cache contract is destroyed.

**Mitigations.**

- **Re-encode, do not re-sign.** The path bytes are not in `μ`, so re-encoding a stored full-path signature costs nothing.
  - The wallet keeps the full-path signature. If it is lost, deterministic signing reproduces the same transcript, but that is a new signing attempt and costs one budget unit (§4.7).
  - After a revert, it reads `activeT` and `cacheAddr` from slot `4` and checks `EXTCODEHASH(cacheAddr)` against slot `5`. If they match, it re-encodes at that `t`. Otherwise it uses the full path or activates another valid cache.
  - A full-path envelope (clear cache bit) is always valid, whatever `activeT` is.
- **Fall back to the full path** at the gas cost (`302,720` vs. `289,920` at `t = 8` for the fixture).
- **Pre-simulate.** Check `activeT` and the cache code hash just before broadcast.
- **Pick your own `t`.** If a lower `t` is wanted, the next rotation resets the cache.

Only liveness and gas are affected, and safety holds.

#### L5: Terminal `u32::MAX` counters

**Scenario.**

- At `nonce == 0xffffffff`, `CALL` and `CALLREKEY` are rejected forever. `REKEY` and `CARRY` keep the nonce, so no spending path remains, including the ETH exit.
- At `epoch == 0xffffffff`, no `newEpoch > epoch` exists, so rotation is dead forever.
- Epoch gaps are allowed. A signed rotation with a huge `newEpoch`, if it is ever applied (for example through L1), freezes rotation permanently.

**Mitigations.**

- **Retire early.** Migrate to a successor account well before either counter approaches `u32::MAX`, and set a wallet-side ceiling.
- **Never sign an epoch far above the current one.** Prefer `epoch + 1`. Refuse to sign an epoch close to the maximum.
- **Never sign a nonce beyond the wallet's ceiling.**
- **Keep exit funds off an account near its ceiling.**

The counters are reachable only by the quorum's own signed operations, so an outsider cannot advance them. L1 is the route by which an old, huge epoch could be applied by a third party.

---

## 5. Security arguments

### 5.1 Reductions and bounds

The occupancy-model calculations apply under the assumptions stated below. The accompanying paper presents author-checked single-user and multi-user classical ROM reductions. Independent peer review remains pending. Full QROM EUF-CMA security remains open. The 16 B randomizer is 128 bits. The paper reports a 128-bit limit for the individual message-query term and a 129.00-bit ceiling for the single-user interleaved coefficient under the combined public-query budget. [SPEC §13.1](SPEC.md#131-scope-of-the-model)

| Component | Claim | Basis |
| --- | --- | --- |
| PORS+FP | For an independently sampled uniform digest and a fixed exposed set, the forgery probability is `2^-z · (u)_k / M^k` with `M = 2^H`. `ε_PORS(Q)` averages the coverage over `r ~ Bin(Q, 2^-h)`. The `m_max` filter gets zero credit. | [SPEC §13.1](SPEC.md#131-scope-of-the-model) [A], occupancy model. The paper addresses adaptive coverage in its classical ROM reductions. |
| Distinct indices | The verifier rejects duplicates with `DuplicateIndex`. In an illustrative relaxed model that allows repeats, the cost would be `11.43` bits for `k = 10` and `12.80` bits for `k = 11` (`k^k / k!`). | [SPEC §6.3](SPEC.md#63-digest-selection) [A], illustrative only |
| WOTS+C | The effective WOTS+C digit input is `160` bits for `short_chains = 2`, `162` bits for 27 full chains, and `132` bits for 22 full chains. These sizes describe the digit encoding. Security estimates are reported separately in §5.2. At a fixed instance, every successful operation opens the same WOTS+C signature on the same PORS root. | [SPEC §8](SPEC.md#8-wotsc-and-xmss), [§13.1](SPEC.md#131-scope-of-the-model) [A] |
| Tweakable hash | Address and key-context separation (22-byte `ADRS` in Layout v1, `B0` plus a 12-byte `ADRS` in Layout v2) separates hash domains. Layout v1 ID `8` uses `SkPorsBatch` (`0x14`) and the SHAKE256 suffix `0x1F` for PORS secret derivation. Layout v2 retains its SHA-256 domains. | [SPEC §§5, 11](SPEC.md#5-layout-v1-addressing-and-hash-domains) |
| Message hashing | `μ` absorbs `R` and the raw action fields. `R` is a deterministic PRF output over those fields. The accompanying paper treats message hashing in its classical ROM reductions. | [SPEC §6.1](SPEC.md#61-message-digest-μ), [§10.1](SPEC.md#101-randomizer-and-first-success-counters) |
| Multi-user and multi-target | Within an account, the key tag in the addressed domain separates generations and slots. Across accounts, a 160-bit `P` collides only after about `2^80` accounts under generic birthday reasoning [H]. The accompanying paper presents an author-checked multi-user classical ROM reduction with independent peer review pending. | [SPEC §13.1](SPEC.md#131-scope-of-the-model) |
| Account state machine | Two signatures under the current configuration are required. Epochs strictly increase. Branches converge only if a higher-epoch rotation is accepted by both. | [SPEC §12.3](SPEC.md#123-calldata-envelopes-and-state-transitions) |

### 5.2 Occupancy-model estimates from `1×` to `8×` `Q_max`

Figures are **classical model / Grover heuristic** bits, capped at `8n` and halved for the Grover heuristic [H]. Each multiplier applies to the profile's `Q_max`. They are exact outputs of the occupancy calculation in [SPEC §13.3](SPEC.md#133-occupancy-model-estimates), with the sources in [`scripts/pors_s1_security_dp.py`](scripts/pors_s1_security_dp.py) and the [legacy occupancy analysis](analysis/06-t3-montecarlo-and-q-degradation.md). Parentheses show the uncapped classical value where it exceeds the cap. `E[ctrF]` and `E[ctrW]` are expected untruncated trials.

| Namespace and ID | Profile | `h` (`Q_max`) | `1×` | `2×` | `4×` | `8×` | `E[ctrF]` | `E[ctrW]` |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| L1 `8` | **`S1-20-160-V2`** | `15` (2,048) | 160.00 / 80.00 (160.95) | 157.45 / 78.72 | 153.50 / 76.75 | 149.00 / 74.50 | 2,013,599 | 166,375 |
| L1 `1` | `S1-20-160` | `15` (2,048) | 160.00 / 80.00 (160.47) | 156.75 / 78.37 | 152.55 / 76.28 | 147.77 / 73.89 | 296,222 | 340,022 |
| L1 `2` | `S1-20-134` | `14` (4,096) | 134.21 / 67.10 | 130.00 / 65.00 | 125.18 / 62.59 | 119.63 / 59.81 | 1,577,516 | 340,022 |
| L1 `3` | `S1-16-128` | `14` (4,096) | 128.00 / 64.00 (134.21) | 128.00 / 64.00 | 125.18 / 62.59 | 119.63 / 59.81 | 1,577,516 | 144,026 |
| L2 `9` | **`S1-20-160-V2-D2`** | `14+6` (65,536) | 160.00 / 80.00 (162.76) | 158.41 / 79.20 | 153.49 / 76.75 | 147.89 / 73.95 | 117,097 | 235 |
| L2 `10` | **`S1-20-160-V2-D2C`** | `13+7` (65,536) | 160.00 / 80.00 (161.77) | 157.83 / 78.92 | 153.39 / 76.70 | 148.34 / 74.17 | 127,581 | 235 |
| L2 `8` | `S1-20-160-D2` (legacy) | `12+8` (65,536) | 160.00 / 80.00 (160.47) | 156.75 / 78.37 | 152.55 / 76.28 | 147.77 / 73.89 | 296,222 | 340,022 |

Research IDs `4`–`7` have no refreshed figures here. Earlier figures for them are not repeated. `S1-20-134` and `S1-16-128` fall below 128 model bits at `4×`. The 160-bit profiles stay at or above 147.77 classical model bits at `8×`.

Per-leaf classical / Grover-heuristic bits conditional on `r` openings at one leaf, before averaging over the occupancy distribution ([SPEC §13.3](SPEC.md#133-occupancy-model-estimates)). These replace the earlier uncapped, legacy-parameter figures:

| Profile | `r = 1` | `r = 2` | `r = 4` | `r = 8` | `r = 16` |
| --- | --- | --- | --- | --- | --- |
| `S1-20-160-V2` | 160.00 / 80.00 | 155.32 / 77.66 | 141.91 / 70.96 | 129.89 / 64.94 | 118.41 / 59.20 |
| `S1-20-160` | 160.00 / 80.00 | 155.80 / 77.90 | 141.14 / 70.57 | 128.01 / 64.01 | 115.49 / 57.74 |
| `S1-16-128` | 128.00 / 64.00 | 128.00 / 64.00 | 122.55 / 61.27 | 111.63 / 55.81 | 101.19 / 50.60 |
| `S1-20-160-V2-D2` | 160.00 / 80.00 | 160.00 / 80.00 | 143.15 / 71.57 | 126.71 / 63.35 | 111.04 / 55.52 |
| `S1-20-160-V2-D2C` | 160.00 / 80.00 | 158.15 / 79.08 | 142.25 / 71.13 | 128.02 / 64.01 | 114.44 / 57.22 |

The aggregate model averages these terms over the binomial leaf load.

**Reading the tables.**

- Grover figures halve the capped classical value as a **generic-search convention [H]**. They are not QROM proofs.
- The tables describe degradation inside the model. They do not bound adaptive signing, multiple users, or an adversary outside the model.
- The `2×`, `4×`, and `8×` columns estimate security degradation beyond the normative limit `Q_max`. None sets an operational threshold or authorizes additional attempts (§4.7).

### 5.3 Empirical occupancy check

The Octopus dynamic program and the uniformity of leaf indices were tested against real Keccak-256 output. **The check covered legacy Layout v1 profiles `S1-20-160` and `S1-20-160-BALANCED` only.** [Legacy occupancy analysis](analysis/06-t3-montecarlo-and-q-degradation.md)

- **Bit-exact parity.** The extractor and Octopus counter reproduced all six checked-in CALL signatures of the time.
- **Toy check with every leaf in its own bin.** `TVD = 0.00400` against the DP, `p = 0.4210`.
- **Production widths.** Goodness-of-fit and uniformity p-values were non-significant, with `TVD = 0.0040–0.0285`.

**What it shows.** The DP is consistent with real Keccak-256 output at those widths, within the power of the tests.

**What it does not show.** It is not a proof and does not replace the random-oracle assumption. The full-`z` production spot check had only 16 accepted signatures per profile.

### 5.4 Measured performance used in this model

Apple M1 Pro, macOS arm64, release builds: three independent runs, each with `45` distinct signing messages and one cold sample [U]. These figures are host-specific. Physical iPhone figures follow the table, and no x86 measurement is claimed ([`BENCHMARKS.md`](BENCHMARKS.md)).

| Profile | Operation | Median / p95 |
| --- | --- | --- |
| `S1-20-160-V2` (Keccak) | Sign `CALL`, 4 cores | `29.57 / 75.99 ms` |
| `S1-20-160-V2` (Keccak) | Keygen, `1 / 4 / 8` cores | `3,425.2 / 895.6 / 587.5 ms` |
| `S1-20-160-V2-D2` | Sign `CALL`, 4 cores | `1.497 / 2.931 ms` |
| `S1-20-160-V2-D2C` | Sign `CALL`, 4 cores | `2.713 / 4.688 ms` |
| `S1-20-160-V2-SHA2` | Sign `CALL`, 4 cores | `12.98 / 38.31 ms` |

Physical iPhone 15 Pro (D83AP), iOS 27.3, Swift, `30` samples after `3` warm-ups [U]. The comparison is **not like-for-like**. PORS-S1 signing used six workers. Swift/CryptoKit SLH-DSA-SHA2-128s was single-threaded. The SLH-DSA run did not reuse a `PK.seed` midstate. The PORS-S1 SHA-256 suites have no `B0` block and reuse a CryptoKit prefix state only during counter grinding. Speedup is SLH-DSA-SHA2-128s median latency divided by PORS-S1 median latency.

| Scheme and hash | Sign median / p95 | Median sign speedup | Verify median |
| --- | ---: | ---: | ---: |
| SLH-DSA-SHA2-128s | `329.13 / 342.96 ms` | — | `336 µs` |
| PORS-S1 V2 Keccak-256 | `169.54 / 531.28 ms` | `1.94x` | `218 µs` |
| PORS-S1 V2 SHA-256 | `309.26 / 652.70 ms` | `1.06x` | `310 µs` |
| PORS-S1 `S1-20-160` SHA-256 | `46.94 / 133.08 ms` | `7.01x` | `181 µs` |

Both PORS-S1 V2 suites (Keccak-256 and SHA-256) are slower than SLH-DSA-SHA2-128s at p95. PORS-S1 Keccak-256 runs in pure Swift. PORS-S1 SHA-256 uses Apple CryptoKit with ARMv8 SHA2 and belongs to benchmark-only suites. [Swift benchmark package](iphone-pors-s1-bench/)

---

## 6. Assumptions and open items

| Item | Type | Consequence if it fails | Tracking |
| --- | --- | --- | --- |
| No independent cryptographic review or contract audit | Status | Unknown defects | [`SECURITY.md`](SECURITY.md) |
| Classical ROM reductions not yet peer reviewed, and full QROM EUF-CMA security open | Status | The tables quantify occupancy-model margins. | §5.1 |
| The instantiated hash (Keccak-256 in Layout v1, SHA-256 in Layout v2) behaves as a random oracle for `H_msg` and the PRF, and as a tweakable hash at `8n` bits | Assumption | All model bounds fail. | §5.1 |
| The signer or application enforces `Q_max` off-chain across all copies and initiates rotation before reaching it ([SPEC §13.2](SPEC.md#132-lifetime-signature-budget)). | Design | Gradual loss of model bits | §4.7 |
| Signer exhaustion is terminal for the operation (`PorsGrindExhausted`, `WotsGrindExhausted`, no next-leaf retry) | Design | A specific action cannot be signed | §4.12 |
| Design-level account threats L1–L5 rely on wallet-side mitigations | Design | Unwanted rotations, burned nonces, frozen counters | §4.13 |
| Contract invariants are covered by tests and known-answer vectors, but are not formally verified | Open | Acceptance bugs | [`CONTRIBUTING.md`](CONTRIBUTING.md) |
| **C99 reference scope.** `reference_c/` is a verified active implementation (Layout v1 IDs `1`, `2`, `3`, `8`, covering single-signature `CALL`, `REKEY`, `CALLREKEY`, and `CARRY`, with 1,105/1,105 checks under `-O2` and ASan/UBSan). It does not implement Layout v2 SHA-256 profiles (`V2-D2`, `V2-D2C`). | Scope | Layout v2 off-chain profiles remain Rust-only | [SPEC §15.2](SPEC.md#152-reference-coverage-and-pending-alignments) |
| Full cross-language wire conformance, including Swift `0x0E` parity. Swift flagship parity is verified (23/23 `swift test`, 29/29 `pytest`). | [D] | Cross-language accept/reject divergence | [SPEC §15.2](SPEC.md#152-reference-coverage-and-pending-alignments) |
| Layout v1 ID `8` (`S1-20-160-V2`) vectors are generated by the Rust reference, exercised by the Solidity tests (`vectors/pors_s1_v2_kats.json`), and reproduced by the C99 and Swift implementations. Layout v2 (SHA-256 standalone) has no independent second implementation yet. | [D] | Shared-bug risk | [SPEC §15](SPEC.md#15-conformance-and-test-vectors) |
| M1 Pro and iPhone 15 Pro latency figures each come from one device. Rebuild-time projections are estimates, x86 is unmeasured, and sweeps on other hardware are pending. | [D] / [E] | Latency variance only | §4.3, §4.9, §5.4 |
| The high-budget profiles (`h_top + h_bot = 20`) have occupancy-model estimates at `65,536` signatures per key. | Occupancy model | Off-chain high-budget profiles | [SPEC §13](SPEC.md#13-occupancy-model-and-signature-budget) |
| Hash-count and sign-time optimality of the flagship and D2/D2C parameters is shown inside the model and does not extend to adaptive security | [A] | None for safety | [`BENCHMARKS.md`](BENCHMARKS.md) |
| Alternate `P` derivation: the legacy benchmark suites (`PORS-S1-L1-SHA256-BENCH`, `PORS-S1-L1-BLAKE3-BENCH`) derive `P` with the benchmarked hash, not Keccak. The standalone Layout v2 suite uses a directly provisioned `P` or the Keccak birth-salt convention ([SPEC §4.1](SPEC.md#41-standalone-provisioning-and-evm-birth-salt-derivation)). | Deviation | Two identities for one key context | [`DESIGN_RATIONALE.md`](DESIGN_RATIONALE.md) |
| Using one `sk_seed` under both Layout v1 and Layout v2 | Not analyzed | Unknown cross-suite interaction. Do not share seeds across suites. | [`DESIGN_RATIONALE.md`](DESIGN_RATIONALE.md) |
| Rebuild-time scaling factors for phones | [E] | Rebuild-time figures in §4.9 | [`analysis/08-mobile-keygen-coldpath-and-ram-brief.md`](analysis/08-mobile-keygen-coldpath-and-ram-brief.md) |
| The paired mobile comparison used one iPhone 15 Pro. A separate Swift/CryptoKit SLH-DSA baseline was measured on Apple M1 Pro. | [U] | Baseline comparison only | [Benchmarks](BENCHMARKS.md) |
| Side-channel resistance | Not addressed | Seed recovery on a hostile device | ADV10 |
| STARK aggregation statement and AIR (`2^14` rows is a slot budget: `655` slots for the flagship, including `486` active and up to `3` idle WOTS+C chain slots). A separate local STARK prototype implements the AIR and exercises direct and quorum verification. | Prototype | End-to-end aggregation costs remain unmeasured; nothing can rely on the lane yet. | [SPEC §6.4](SPEC.md#64-l0-stark-air-slot-reservation) |

## 7. Residual risk and deployment guidance

1. **Treat the figures in §5.2 as model figures.** They are neither proofs nor guarantees against adaptive, quantum, or multi-user adversaries.
2. **Prefer the flagship or a 160-bit Layout v2 profile wherever restores or several devices are possible.** In the occupancy model for overruns, the V2 160-bit profiles stay at or above 153.39 classical model bits at `4× Q_max`. `S1-20-134` and `S1-16-128` fall to 125.18.
3. **Charge one unit before every signing attempt** across all copies of the key, including failures, retries, and re-signing the same action. Re-sending a stored, byte-identical signature costs nothing. Initiate rotation before reaching `Q_max`.
4. **Handle exhaustion as a hard error.** On `PorsGrindExhausted` or `WotsGrindExhausted`, do not retry on another leaf. Treat cache and restore errors as a separate, recoverable class.
5. **Verify every signature locally before broadcasting it.** This turns cache corruption into a retry.
6. **Verify every signed rotation locally, and relay the history before using a chain.** RPCs and the cloud are untrusted, and future chains start at the birth configuration.
7. **Treat every signed rotation as a bearer authorization**. After abandoning one, burn the epoch or rotate the signing slots on every live chain. A home-chain `CALLREKEY` revert is not a cancellation.
8. **Control gas for calls with partial-failure semantics**. Call only gas-guarded callees, or submit directly with an explicit limit.
9. **Keep the full-path signature and re-encode on cache changes**. Never depend on a cached encoding alone.
10. **Never sign extreme epochs or nonces, and retire accounts early**.
11. **Treat any device-local key and cloud backup controlled by the same vendor as one trust domain.** Losing that domain is survivable through `C` and `D`. A hostile domain controls two keys and meets the quorum.
12. **Never use one seed in two slots**, and confirm that an account and its `P` came from the expected factory.
13. **Respond to a single compromised key with a rotation** signed by two honest keys, relayed to every chain.
14. **Do not deploy PORS-S1 for real value until the items in §6 are closed and it has been independently reviewed.**

## 8. Reporting

Report suspected vulnerabilities privately, as described in [`SECURITY.md`](SECURITY.md). Errors in the security calculations that overstate the security of a parameter set are in scope.
