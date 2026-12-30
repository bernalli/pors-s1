<!-- SPDX-License-Identifier: MIT -->

# PORS-S1 Design Rationale

> **Status.** PORS-S1 is experimental, unaudited research. Use public fixtures and test environments only. Keep real funds and production assets outside its scope. [Security policy](SECURITY.md)

PORS-S1 uses deterministic message-driven leaf selection to support signing across devices and backup restores without a persistent leaf counter. PORS+FP and its Octopus multiproof limit the authentication data sent with each signature. WOTS+C authenticates the PORS root, and XMSS authenticates the WOTS+C public key. The scheme defines two suites with distinct hash inputs, profile namespaces, and verification contexts. [Normative specification](SPEC.md#1-scope-and-architecture)

| Suite | Design | Primary profiles |
| --- | --- | --- |
| `PORS-S1-L1-KECCAK` | Layout v1, Keccak-256, 22-byte address, one XMSS layer | `S1-20-160-V2`, Layout v1 ID `8`, for the EVM and L0 STARK accounting |
| `PORS-S1-L2-SHA256` | Layout v2, SHA-256, 64-byte key-context block, 12-byte address, one or two XMSS layers | `S1-20-160-V2-D2` and `S1-20-160-V2-D2C`, Layout v2 IDs `9` and `10`, for standalone signing |

The `V2` in the EVM flagship name identifies the profile revision. Its wire layout is Layout v1. A profile is identified by its layout, hash function, and parameter ID together. Layout v2 ID `8`, for example, identifies the earlier standalone `S1-20-160-D2` profile. The older 22-byte SHA-256 and BLAKE3 implementations have benchmark-only namespaces. [Profile registry and namespaces](SPEC.md#3-parameter-registry-and-namespaces) · [Parameter sets and security](README.md#parameter-sets-and-security)

The spec governs hash inputs, wire encodings, and acceptance rules. The compatibility constraints describe design requirements, and the threat model describes the assumptions behind them. Measurements below name their build or benchmark, and projections state their pricing or workload assumptions. [Specification](SPEC.md) · [Compatibility constraints](CONSTRAINTS.md) · [Threat model](THREAT_MODEL.md) · [Benchmarks](BENCHMARKS.md)

## 1. Deterministic signing and backup restore

### 1.1 Why signing avoids a leaf counter

A stateful one-time-leaf scheme requires all copies of a key to agree on which leaves have been used. A snapshot can restore an old counter, and two devices can advance separate copies. Server arbitration adds a trusted service. Hardware counters move the rollback assumption into the device. PORS-S1 instead derives its leaf from the signing context and handles repeated PORS openings within an explicitly bounded occupancy model. [Backup-restore and mobile custody constraints](CONSTRAINTS.md#3-backup-restore-and-mobile-custody) · [Backup design](analysis/08-mobile-keygen-coldpath-and-ram-brief.md)

### 1.2 Signing context and first success

The signer derives the 16-byte `R` from `sk_seed`, the suite's key context, the action domain, the unpadded signer root, and the canonical action fields. The suite's message hash `μ` binds that `R`, the signer root, and the raw action fields. In Layout v1, the addressed `PRF_R` and `μ` domains carry `paramId` and `keyTag`. Layout v2 binds them in `B0`. Each signer in a quorum derives its own `R`. Raw action binding avoids introducing a separate public payload digest into the signed encoding. [Message digest](SPEC.md#61-message-digest-μ) · [Randomizer and first-success counters](SPEC.md#101-randomizer-and-first-success-counters)

The signer searches the 32-bit `ctrF` space in ascending order. The first digest with the required zero tail, distinct PORS indices, and an Octopus proof within the selected cap fixes the PORS indices and XMSS leaf. The signer then searches the 24-bit `ctrW` space at that instance for the first counter that passes the registered WOTS+C digit checks. A two-layer signature also searches for the first valid top-layer `ctrW`. Parallel search returns the same lowest successful counters as serial search. [Digest selection](SPEC.md#63-digest-selection) · [Deterministic signing](SPEC.md#10-deterministic-signing)

An exhausted `ctrF` search returns `PorsGrindExhausted`. An exhausted `ctrW` search at either required layer returns `WotsGrindExhausted` and ends signing at the selected leaf. Advancing to another leaf would change the prescribed first-success procedure. Cache recovery restores computation data for the current key. Counter exhaustion ends the signing operation even with an intact cache. [Signing procedure](SPEC.md#92-key-generation-signing-and-verification) · [Counter exhaustion model](SPEC.md#134-counter-exhaustion-model)

At a fixed PORS instance, the PORS root is determined by the key context and the leaf. The deterministic WOTS+C procedure therefore opens the same chain values for that root on each successful signing operation at that instance. In the two-layer suite, each top-layer instance likewise authenticates one fixed bottom-tree root. Repeating an action under the same key and signing parameters yields the same transcript. The secret backup material is 32 bytes per key, with the public key context available separately for reconstruction. [PORS tree construction](SPEC.md#71-pors-tree-construction) · [Occupancy model](SPEC.md#131-scope-of-the-model) · [Backup footprint](analysis/08-mobile-keygen-coldpath-and-ram-brief.md)

### 1.3 What the occupancy model supports

The occupancy calculation assumes independently sampled signing leaves and an independent trial leaf. It bounds PORS coverage under that model and takes zero security credit for the Octopus cap. The reported classical figure is capped at `8n` bits. The Grover column halves the unrounded capped figure as a generic-search heuristic. The accompanying paper presents author-checked single-user and multi-user classical ROM reductions. Independent peer review remains pending. Full QROM EUF-CMA security remains open. The `16 B` randomizer is 128 bits. The paper reports a 128-bit limit for the individual message-query term and a 129.00-bit ceiling for the single-user interleaved coefficient under the combined public-query budget. [Scope of the model](SPEC.md#131-scope-of-the-model) · [Occupancy-model estimates](SPEC.md#133-occupancy-model-estimates)

The signer or application must enforce the normative per-key lifetime budget `Q` off-chain. The profile limit `Q_max` is `2,048` for the Keccak flagship and `65,536` for each of D2 and D2C. All devices, chains, and restored copies share a durable record. Atomically charge one unit before every signing attempt, including failed attempts, retries, and re-signing the same action. Re-sending a stored, byte-identical signature on the same message costs nothing. The security analysis counts distinct emitted transcripts, so charging per attempt is conservative. On-chain history provides only a lower bound on consumption. Initiate rotation before reaching `Q_max`. [Lifetime signature budget](SPEC.md#132-lifetime-signature-budget)

## 2. Account identity, rotation, and cache

### 2.1 Birth-salt public seed

The EVM factory derives the 20-byte public seed `P` using this exact domain literal (`CALSHRINCS:P` is a fixed legacy ASCII wire tag, kept for vector and contract compatibility).

```text
P = Trunc_20(Keccak256("CALSHRINCS:P" || factory[20] || birthSalt[32]))
```

Deriving `P` from the factory and birth salt lets the signer compute the genesis roots before the account address is known. The factory deploys using `CREATE2` with `birthSalt` as salt and binds the profile, roots, and key tags in the constructor arguments. Cross-chain address equality requires the same factory address, creation code, and constructor arguments, including the birth salt. Prague and Osaka runtime identity is a separate build property. [Birth-salt derivation](SPEC.md#41-standalone-provisioning-and-evm-birth-salt-derivation) · [Multichain identity constraints](CONSTRAINTS.md#2-multichain-identity-and-key-changes)

The four account slots share `P`. Addressed domains distinguish the slots and their generations with `keyTag = (generation << 2) | slot`. Layout v1 `H_msg` binds the signing key indirectly through `μ`. These encodings define the inputs that a domain-separation argument must cover. The accompanying paper presents an author-checked multi-user classical ROM reduction with independent peer review pending. Standalone applications may provision `P` directly. Applications adopting the EVM birth-salt convention use Keccak-256 for that derivation in either suite. The older 22-byte benchmark suites derive their own fixture seeds with the selected benchmark backend. [Key tags](SPEC.md#42-key-tags) · [Public seed and key tags](SPEC.md#4-public-seed-and-key-tags) · [Public backup context](analysis/08-mobile-keygen-coldpath-and-ram-brief.md)

### 2.2 Shipped account operations

The four signed operations use the same 2-of-4 quorum. The signer mask names exactly two distinct slots, and signatures appear in slot order. `CALL` binds the current chain, nonce, and expiry. `REKEY` carries the complete replacement configuration and requires an epoch above the current one. A higher epoch can reconcile diverged branches if it exceeds both current epochs and both branches accept the signing quorum, proposed configuration, and signature encoding. [Signer mask and cache bit](SPEC.md#122-signer-mask-and-cache-bit) · [Account state transitions](SPEC.md#123-calldata-envelopes-and-state-transitions)

`CALLREKEY` binds the replacement configuration together with the home-chain call, nonce, and expiry. The account updates the configuration and nonce before the external call, and a revert rolls both back. `CARRY` reuses those signed fields and the `0x0E` domain to apply the rotation on another chain. The destination refuses the home chain, validates the signatures against its own current configuration, preserves its local nonce, and performs no spend. Shortened signatures require a compatible authenticated cache on the destination. [Message binding](SPEC.md#61-message-digest-μ) · [Account state transitions](SPEC.md#123-calldata-envelopes-and-state-transitions)

`ACTIVATE_CACHE` is permissionless and signature-free. It authenticates the supplied subtree roots against the current slot roots and activates a strictly greater cache depth in `4..8`. A signature with the cache bit set carries `h − t` XMSS siblings and terminates at the authenticated subtree root for its slot and leaf. Every rotation clears the active cache.

Authenticating the nodes once is sufficient only if the code at the cache address cannot change. A leading `STOP` byte does not guarantee that. Init code can `DELEGATECALL` a helper that executes `SELFDESTRUCT` and still return valid nodes. EIP-6780 then deletes the contract at the end of its creation transaction, and `CREATE2` can place different nodes at the same address. Activation therefore stores `EXTCODEHASH(cacheAddr)` in slot `5`, and every cached operation requires a match before it reads a node. The check adds `2,224` gas of execution to each measured cached `CALL` and leaves the receipts unchanged, because those transactions are floor-bound. If the cache contract is destroyed, full-path signatures keep working and any valid cache depth can be activated again. [Account state transitions](SPEC.md#123-calldata-envelopes-and-state-transitions) · [EVM cache format and lookup](SPEC.md#124-evm-xmss-cache-format-and-lookup)

### 2.3 Historical proposals

The deterministic epoch auto-rekey proposal derives routine epoch keys from a constant backup seed. `PORS-S1:EPK1` is a **proposal-only** derivation label. Its key hierarchy and deterministic rotation policy remain outside the shipped protocol. The shipped `CALLREKEY`, `CARRY`, and `ACTIVATE_CACHE` operations follow the specified state transitions. Recovery from compromise of a backup seed requires independent replacement key material. [Historical auto-rekey proposal](analysis/09-auto-rekey-and-device-bound-fastlane.md#a1-deterministic-epoch-hierarchy-backup-seed-never-changes)

The account keeps all four slots symmetric. A separate device-bound fast-lane study recorded a `126,611`-gas two-device spend for its historical prototype. Its rolling leaf state required non-exportable keys and rollback-resistant cursors tied to the device. Those assumptions conflict with using the lane as the core account path. The custody design aims to retain a quorum when a vendor domain is unavailable. Compromise of two keys in that domain grants a signing quorum. [Key symmetry and threshold](CONSTRAINTS.md#1-key-symmetry-and-quorum) · [Backup-restore and mobile custody constraints](CONSTRAINTS.md#3-backup-restore-and-mobile-custody) · [Historical fast-lane comparison](analysis/09-auto-rekey-and-device-bound-fastlane.md)

## 3. Signature size and verification work

### 3.1 Forced pruning and the Octopus multiproof

PORS selects `k` strictly distinct indices in a tree of height `H`. The Octopus proof carries only the sibling nodes needed to fold those openings to the PORS root. The verifier derives `m_auth` from the sorted indices and consumes the proof in canonical order. Rejecting duplicate indices preserves the distinct-index rule. Forced pruning lets the signer spend additional search work to reduce the wire size. A signer may use a fixed local cap at or below `m_max`, and the verifier enforces the registered cap. [Parameter registry](SPEC.md#31-layout-v1-registry) · [Canonical Octopus multiproof](SPEC.md#7-porsfp-and-canonical-octopus-multiproof)

Discrete tail probabilities govern that trade-off. The parameter scripts compute the Octopus-node distribution and the WOTS+C digit-sum distribution with exact arithmetic, avoiding Gaussian extrapolation at the selected cutoffs. With the flagship's registered caps, the model gives `2,013,599` expected `ctrF` trials and `166,375` expected `ctrW` trials, including the successful trial in each untruncated search. These are modeled work counts. [Parameter calculations](scripts/pors_s1_security_dp.py) · [Occupancy-model estimates](SPEC.md#133-occupancy-model-estimates)

### 3.2 Constant-sum WOTS+C and tree depth

WOTS+C replaces explicit checksum chains with the requirement that the selected base-64 digits sum to `S`. A componentwise increase at a fixed sum is possible only when the vectors are identical. This is the reason for the constant-sum rule. The chain encoding, digit selection, and first-success procedure remain part of the proof obligations for the full scheme. [WOTS+C digest and constant sum](SPEC.md#81-wotsc-digest-and-constant-sum) · [Scope of the model](SPEC.md#131-scope-of-the-model)

The flagship uses `w = 64`, `L = 27`, `S = 1,215`, `top_digit_cap = 3`, and `short_chains = 2`. The 25 full chains and two short chains use `25 × 6 + 2 × 5 = 160` digest bits. Modeled `ctrW` exhaustion is approximately `1.6056e-44` per instance. The historical width sweep over `w ∈ {16, 32, 48, 64, 80, 96, 128, 256}` predates both the top-digit cap and the short chains. Larger widths needed higher target sums to fit the same L0 budget, raising modeled exhaustion in the 24-bit counter space. This comparison fixes the flagship's non-WOTS geometry and uses the independent-trial exhaustion model. [Benchmarks](BENCHMARKS.md) · [Counter exhaustion model](SPEC.md#134-counter-exhaustion-model)

The EVM flagship uses one XMSS layer. For 20-byte nodes and `L = 27`, a second WOTS+C opening adds `543 B` for chain values and its counter, before any changes to the PORS proof or path lengths. One layer keeps those bytes off the EVM wire. Its key generation builds all `2^h` WOTS+C leaves. Streaming can limit working memory, while a static public-node cache accelerates subsequent signing. [Single-layer procedures](SPEC.md#92-key-generation-signing-and-verification) · [Two-layer wire format](SPEC.md#114-two-layer-wire-format)

For Layout v1 ID `8`, `SkPorsBatch` (`0x14`) derives six PORS secrets in one SHAKE256 call. At `H = 18`, this saves `218,453` permutations per PORS tree. Tree construction and signature openings use the same mapping. [PORS tree construction](SPEC.md#71-pors-tree-construction)

### 3.3 Standalone Layout v2

Layout v2 compresses the 64-byte key-context block `B0` once per key and reuses the resulting SHA-256 midstate. The 12-byte address leaves room for up to 43 payload bytes plus padding in one further compression. This covers the fixed-input leaf and parent hashes, chain steps, and counter trials. The spec defines separate counts for longer inputs and the full message length used in padding. [Layout v2 hash inputs](SPEC.md#112-hash-inputs)

D2 divides height `20` into `14 + 6` with a `4,406 B` full-path cap. D2C divides it into `13 + 7` with a `4,346 B` cap. A signer generates the outer tree at key creation and reconstructs the selected bottom subtree from the seed as needed. D2C halves the outer leaf count and doubles the size of the bottom subtree. Both profiles carry two WOTS+C openings and two full paths. Both WOTS+C layers use `short_chains = 2` and packed `S = 882`, with about `235` expected `ctrW` trials per layer. ID `11` uses `short_chains = 2`, `S = 1,215`, and `top_digit_cap = 3`. `S1-20-160-V2-SHA2`, Layout v2 ID `11`, provides the single-layer shape. [Layout v2 registry](SPEC.md#32-layout-v2-registry) · [Tree addressing and signing](SPEC.md#113-tree-addressing-and-signing)

The standalone outer-tree cache is signer-side public data. Restore validates the header and exact length, folds stored nodes to a separately trusted public root, and checks a seed-derived leaf when the cache includes the leaf level. Signing also checks any subtree rebuilt below the cache cutoff against its cached node. A missing cache can be rebuilt from the seed and key context. Standalone signatures always carry full paths. [Standalone outer-tree cache restore](SPEC.md#115-standalone-outer-tree-cache-restore)

### 3.4 Two-block `μ` and the L0 STARK budget

The specified AIR reserves 25 rows per Keccak-f slot. A `2^14`-row trace therefore fits `655` slots per signature. At the maximum proof length and with a full XMSS path, the flagship reserves `2` slots for `μ`, `1` for `H_msg`, `11` for PORS leaves, `121 + 10` for Octopus folds, `1` for the WOTS+C digest, `486` for active chain steps, `3` for zero-step chain reservations, `5` for WOTS+C public-key compression, and `15` for XMSS. That is `655` slots or `16,375` rows, leaving nine rows free. Reserved zero-step slots account for rows without executing Keccak. The two short-digit load constraints use `32 + low5`, within the existing row and column budget. [L0 STARK AIR slot reservation](SPEC.md#64-l0-stark-air-slot-reservation)

| Layout v1 ID | Profile | Slots with two-block `μ` |
| ---: | --- | ---: |
| `1` | `S1-20-160` | 688 |
| `4` | `S1-20-160-STARK` | 655 |
| `5` | `S1-20-160-BALANCED` | 656 |
| `6` | `S1-20-160L-FAST` | 656 |
| `7` | `S1-20-160L-TIGHT` | 656 |
| `8` | `S1-20-160-V2` | 655 |

For ID `8`, two-block `μ` covers `CALL` payloads through `117 B`, every `REKEY`, and `CALLREKEY` or `CARRY` payloads through `9 B`. At `118 B` and `10 B`, respectively, a third `μ` permutation raises the full reservation to `656` slots. This is a trace-budget boundary. The account's calldata rules are specified separately. Direct EVM verification is the baseline, and STARK aggregation remains research. [Keccak rate boundaries](SPEC.md#62-keccak-256-rate-boundaries) · [Cryptography and EVM constraints](CONSTRAINTS.md#4-cryptography-evm-and-practical-acceptance-criteria)

## 4. Measurements and trade-offs

### 4.1 EVM receipts

`S1-20-160-V2` caps each signature at **3,503 B** with a full path and **3,343 B** at authenticated depth `t = 8`. The measured `CALL` fixture uses `121` Octopus nodes per signer and a six-byte action payload. The calldata column is the size of the complete two-signature envelope. The receipt and trace columns came from Anvil runs on Prague and Osaka. [Single-layer wire format](SPEC.md#91-wire-format) · [Benchmarks](BENCHMARKS.md)

| Layout v1 ID `8` workload | Fixture calldata | Trace execution gas | Receipt gas |
| --- | ---: | ---: | ---: |
| `CALL`, `t = 0` | 7,064 B | 148,213 | **302,720** |
| `CALL`, `t = 8` | 6,744 B | 151,278 | **289,920** |
| `CALLREKEY`, `t = 0` | 7,164 B | 165,191 | **305,700** |
| `CARRY`, `t = 0` | 7,172 B | 155,704 | **305,810** |

For `T = 4 × nonzeroBytes + zeroBytes` and traced execution gas `E`, the EIP-7623 model charges `21,000 + max(4T + E, 10T)`. The release's measured signed-operation fixtures are floor-bound. In that regime, removing a nonzero byte saves 40 gas and reduces execution headroom by 24 gas. This is why the Octopus proof, which accounts for most of the fixture bytes, is a priority. Uniform `64 gas/B` and `9,000 + 64 × calldataBytes` frame pricing are projections. [Benchmarks](BENCHMARKS.md)

`CALLREKEY` measures `305,700` gas with `5,629` gas of execution headroom. Runtimes are `9,808 B` for `PorsS1Account`, `10,340 B` for `PorsS1Factory`, and `229 B` for the `PorsS1XmssCache` deployer. The account deploys for `2,268,497` gas and has `14,768 B` of EIP-170 headroom. The pinned compiler produces byte-identical Prague and Osaka runtimes with zero `CLZ` opcodes. [Compiler and bytecode identity](SPEC.md#141-compiler-and-bytecode-identity) · [Benchmarks](BENCHMARKS.md)

The **319,130-gas** `CALL` receipt and **3,723 B** full-path cap refer to historical **Layout v1 ID `1`**, `S1-20-160`. That receipt carried `7,484 B` of actual calldata. Historical comparisons also include the compact ID `3` packed-transfer model at `219,661` gas and the `7,856 B` SLH-DSA-SHA2-128s signature with about `1.99M` gas modeled for two direct approvals. The direct-approval model and the packed transfers use different transaction layouts. [Historical baselines](BENCHMARKS.md)

### 4.2 Off-chain CPU benchmarks

The Apple M1 Pro results below come from release builds on macOS arm64 and summarize three independent runs, each with 45 distinct signing messages, 101 serial verification samples, and one cold sample. Signing uses four workers. [Benchmarks](BENCHMARKS.md)

| Profile | Engine | `CALL` sign median / p95 | `CALL` verify median |
| --- | --- | ---: | ---: |
| `S1-20-160-V2` | Layout v1 Keccak-256, ARMv8.2 SHA3 | 29.57 / 75.99 ms | **46.54 µs** |
| `S1-20-160-V2-D2` | Layout v2 SHA-256, ARMv8 SHA2 | **1.497 / 2.931 ms** | 36.71 µs |
| `S1-20-160-V2-D2C` | Layout v2 SHA-256, ARMv8 SHA2 | 2.713 / 4.688 ms | 36.67 µs |
| `S1-20-160-V2-SHA2` | Layout v2 SHA-256, ARMv8 SHA2 | 12.98 / 38.31 ms | 14.38 µs |

Flagship key generation measures `3,425.2 / 895.6 / 587.5 ms` with one, four, and eight workers. [Timing evidence](THREAT_MODEL.md#49-adv8-cache-griefing)

The older Keccak reference measured ID `1` key generation at `13.07 / 3.37 s` with one and four workers. Its one-worker `CALL` signing samples were about `184 ms` for ID `1` and `400 ms` for ID `4`. These were single runs on Apple M1 Pro. The older SHA-256 and BLAKE3 timing tables cover the 22-byte benchmark suites. The native Layout v2 SHA-256 timings above use the compact address and per-key midstate. [Historical Rust reference timings](BENCHMARKS.md#rust-reference-keccak-256) · [Historical off-chain benchmarks](BENCHMARKS.md#apple-silicon--off-chain-benchmarks)

### 4.3 Physical iPhone 15 Pro measurements

The Swift package in `iphone-pors-s1-bench/` was measured on a physical iPhone 15 Pro (D83AP) with iOS 27.3 (Build 24C69), using 30 samples, 3 warm-ups, and Low Power Mode off. The comparison is **not like-for-like**. PORS-S1 signing used six workers. Swift/CryptoKit SLH-DSA-SHA2-128s was single-threaded. The SLH-DSA run did not reuse a `PK.seed` midstate. The PORS-S1 SHA-256 suites have no `B0` block and reuse a CryptoKit prefix state only during counter grinding. Speedup is SLH-DSA-SHA2-128s latency divided by PORS-S1 latency, so a value below `1.00x` is slower.

| Scheme and hash | Sign median / p95 | Sign speedup, median / p95 | Verify median |
| --- | ---: | ---: | ---: |
| SLH-DSA-SHA2-128s | 329.13 / 342.96 ms | — | 336 µs |
| PORS-S1 V2 Keccak-256, 6 workers | 169.54 / 531.28 ms | 1.94x / 0.65x | 218 µs |
| PORS-S1 V2 SHA-256, 6 workers | 309.26 / 652.70 ms | 1.06x / 0.53x | 310 µs |
| PORS-S1 `S1-20-160` SHA-256, 6 workers | 46.94 / 133.08 ms | 7.01x / 2.58x | 181 µs |

Both V2 rows trail SLH-DSA-SHA2-128s at p95. The PORS-S1 Keccak-256 engine is pure Swift, and the PORS-S1 SHA-256 engine uses Apple CryptoKit with ARMv8 SHA2. The PORS-S1 SHA-256 rows are benchmark-only suites outside the Layout v2 namespace. The per-key signing budget in §1.3 applies. [Swift package](iphone-pors-s1-bench/README.md)

## 5. Implementation and conformance

| Implementation | Scope |
| --- | --- |
| Rust reference and Solidity | Layout v1 account IDs `1`, `2`, `3`, and `8`, with Rust-generated flagship fixtures exercised by Solidity. Solidity implements the four signed operations and authenticated cache activation. |
| Standalone Rust | Layout v2 `CALL` and `REKEY`, single-layer and two-layer signatures, and authenticated outer-tree cache restore. |
| Portable ISO C99 reference (`reference_c/`) | **Verified active implementation.** Layout v1 IDs `1`, `2`, `3`, and `8`, with 1,105/1,105 checks passing under `-O2` and ASan/UBSan. Covers single-signature `CALL`, `REKEY`, `CALLREKEY`, and `CARRY`. The full account surface and Layout v2 are outside its coverage. |
| Swift (`iphone-pors-s1-bench/`) | **Verified active implementation.** `S1-20-160-V2` matches the Rust reference byte for byte. 23/23 `swift test` and 29/29 `pytest` tests pass, and signing and verification are measured on a physical iPhone 15 Pro (§4.3). `0x0E` parity is pending. |
| Cross-language manifest | Published legacy coverage. Full cross-language wire conformance remains pending. |

Conformance follows the declared suite and tier. A passing fixture demonstrates the behavior exercised by that fixture. [Conformance tiers](SPEC.md#151-conformance-tiers) · [Reference coverage](SPEC.md#152-reference-coverage-and-pending-alignments) · [C99 reference](reference_c/README.md) · [Swift package](iphone-pors-s1-bench/README.md) · [Contributor checks](CONTRIBUTING.md)
