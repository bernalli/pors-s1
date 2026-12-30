# Security Policy

> **Status — unaudited research code.** PORS-S1 awaits independent cryptographic review and a smart contract audit. Do not use it to protect real funds, production accounts, or long-lived keys.

Security fixes target the current `main` branch.

## Reporting a vulnerability

Email [bernalli@proton.me](mailto:bernalli@proton.me) directly to report a suspected vulnerability. Keep vulnerability details out of public issues and pull requests.

Include the commit hash, affected component, suite and parameter ID, expected behavior, and observed behavior. If available, attach a minimal example using public seeds from [`vectors/`](vectors/) or fresh test keys. Keep private keys and production signing material out of the report.

Reports are handled on a best-effort basis, with no bug bounty or guaranteed response time. Please keep details private until a fix or advisory is published.

## In scope

[`SPEC.md`](SPEC.md) defines the wire formats, hash inputs, and acceptance rules. Keccak-256 Layout v1 uses the 22-byte address and domain rules in §5. Standalone SHA-256 Layout v2 uses the key-context block `B0`, the 12-byte address, and the domain rules in §11. The suite, hash function, and parameter ID together identify a profile. Benchmarks and example memory layouts are informative.

### Signature verification

| Invariant | Requirement |
| --- | --- |
| Digest selection | Reject a nonzero `z`-bit tail in `H_msg` and any duplicate PORS index. The sorted indices must be strictly increasing. |
| Octopus proof | Derive the authentication node count from the indices, enforce `m_max`, and consume the canonical proof exactly. |
| WOTS+C | Require the base-64 digits to sum to the profile’s `S` at each applicable layer. For `short_chains = 2`, digits `25` and `26` are in `32..63` after masking. Layout v1 ID `8` and Layout v2 ID `11` use `S = 1,215` and allow at most three digits equal to `63`. Layout v2 IDs `9` and `10` use packed `S = 882`. |
| XMSS authentication | A full path must reach the applicable public root. A shortened account path must reach the authenticated cache entry for the current signing slot and selected leaf. |
| Domain separation | Use the suite-specific hash preimages, domain tags, and address fields, including the all-zero `H_msg` address. Layout v1 ID `8` signers derive PORS secrets using `SkPorsBatch` (`0x14`) with the SHAKE256 suffix `0x1F`. [SPEC §5.2](SPEC.md#52-hash-domains-and-preimages) |
| Message binding | `CALL` binds the chain ID, account, nonce, expiry, recipient, value, and raw data. `REKEY` binds the account, new epoch, and complete configuration using a zero chain field. `CALLREKEY` binds the account, new epoch, complete configuration, home chain ID, nonce, expiry, recipient, value, and raw data. `CARRY` reuses the same signed fields and `0x0E` domain as `CALLREKEY`. See [SPEC.md §6.1](SPEC.md#61-message-digest-μ). |

Acceptance of a signature for the wrong key or message is always in scope.

### Account contract

The state transitions and exact envelope lengths are defined in [SPEC.md §12.3](SPEC.md#123-calldata-envelopes-and-state-transitions).

| Invariant | Requirement |
| --- | --- |
| Signed-operation quorum | `CALL`, `REKEY`, `CALLREKEY`, and `CARRY` require signatures from exactly two distinct current slots, lower slot first. Mask bits 4–6 must be zero. Bit 7 selects shortened paths for both signatures and requires an active authenticated cache whose `EXTCODEHASH` matches the hash pinned at activation. |
| Exact envelope | Reject unknown operations, truncated fields or proofs, and trailing bytes. |
| Nonce and expiry | `CALL` and `CALLREKEY` require the current nonce below `u32::MAX` and increment it before the external call. A nonzero `validUntil` is inclusive. A failed external call reverts the entire operation. |
| Rotation | `REKEY`, `CALLREKEY`, and `CARRY` require a strictly higher epoch and clear the active cache. Roots and key tags must be nonzero and pairwise distinct within their respective sets. Each tag’s low two bits must identify its slot, and roots for `n = 16` must have zero padding. |
| Destination checks | `CARRY` requires a nonzero home chain ID different from the destination chain ID, zero `msg.value`, and two valid signatures under the destination’s current configuration. It preserves the destination nonce and performs only the rotation. Shortened paths require a compatible destination cache. |
| Cache activation | `ACTIVATE_CACHE` is permissionless and signature-free, with zero `msg.value`. It accepts a strictly higher depth in `4..8` only after authenticating the supplied cache against all four current roots, and pins the cache's `EXTCODEHASH` in slot `5`. If the active cache's code no longer matches its pinned hash, any valid depth in `4..8` is accepted. |

### Build and conformance

- **Build invariants.** The pinned Prague and Osaka builds must produce identical `PorsS1Account` runtime bytecode and matching gas for the published fixtures. The runtime must fit within 24,576 bytes and contain zero `CLZ` opcodes. [Runtime check](contracts/check_runtime.py) · [EIP-170](https://eips.ethereum.org/EIPS/eip-170) · [EIP-7939](https://eips.ethereum.org/EIPS/eip-7939)
- **Rust and Solidity parity.** The EVM conformance scope is Layout v1 IDs `1`, `2`, `3`, and `8`. The verified Layout v1 ID `8` (`S1-20-160-V2`) coverage is specific to the published fixtures generated by Rust and exercised by the Solidity tests. The legacy cross-language manifest covers primitive hashing and `CALL` and `REKEY` for IDs `1`, `2`, and `3`, including malformed rotation configurations. Vector generators should reproduce their checked-in outputs byte for byte. [v2 known-answer tests](vectors/pors_s1_v2_kats.json) · [Solidity v2 tests](contracts/test/PorsS1V2.t.sol) · [Legacy cross-language vectors](vectors/kat_cross_lang.json)
- **Verified active implementations.** The portable ISO C99 reference (`reference_c/`) covers Layout v1 IDs `1`, `2`, `3`, and `8`, with 1,105/1,105 checks passing under `-O2` and ASan/UBSan. The Swift package (`iphone-pors-s1-bench/`) matches the Rust reference byte for byte on `S1-20-160-V2`, passes 23/23 `swift test` and 29/29 `pytest` tests, and is measured on a physical iPhone 15 Pro (D83AP, iOS 27.3).
- **Pending coverage.** `0x0E` (`CALLREKEY` and `CARRY`) support in the Swift implementation and full cross-language wire parity remain pending. The spec defines the expected behavior where fixture coverage or reference implementations differ. [SPEC.md §15](SPEC.md#15-conformance-and-test-vectors) · [Contributor checks](CONTRIBUTING.md)

Errors in the [occupancy-model calculations](scripts/) that overstate a profile’s estimates are also in scope.

## Wallet integration notes

- **Non-expiring rotation authorizations.** A signed `REKEY` or `CARRY` can be accepted on an eligible chain while its epoch is ahead of that chain’s current epoch and its two authorizing slots still match. Record and burn issued epochs across wallet copies, including those from abandoned signing flows. To invalidate an outstanding authorization, apply a rotation on each affected chain that advances the epoch past the outstanding epoch or replaces at least one of its authorizing slots with a fresh key and a strictly increased generation. Reconcile divergent branches with a higher epoch and a quorum and configuration accepted by each branch. [SPEC.md §12.3](SPEC.md#123-calldata-envelopes-and-state-transitions)
- **Home-chain independence.** `CARRY` can apply even if the home-chain `CALLREKEY` was never submitted, reverted, expired, or had a stale nonce. The destination treats the home nonce and expiry as signed data and verifies against destination state. Wallets that want home execution to precede destination rotation should retain the signed authorization until home success is confirmed. Once released, any holder can relay it. [SPEC.md §12.3](SPEC.md#123-calldata-envelopes-and-state-transitions)
- **Relayer gas.** `CALL` and `CALLREKEY` sign no minimum forwarded gas. A relayer chooses the transaction gas limit, and the EIP-150 rule caps forwarding at `g - floor(g / 64)` of the gas available after call costs, before any value-transfer stipend. A callee that catches a failed subcall and returns success can consume the nonce and, for `CALLREKEY`, commit the rotation. Gas-sensitive callees should revert unless the intended action completes. [EIP-150](https://eips.ethereum.org/EIPS/eip-150)
- **Cache depth changes.** Permissionless activation can increase `activeT` between encoding and inclusion, invalidating an in-flight shortened envelope. Depth only increases between rotations while the active cache keeps its pinned code. If that code is destroyed or replaced, cached envelopes revert until another valid cache is activated. Retain the full paths so any relayer with the proof data can re-encode at the current authenticated depth or send the full-path envelope. Both options reuse the original signatures. [SPEC.md §12](SPEC.md#12-smart-account-wire-format-state-and-cache)
- **Terminal counters.** At nonce `u32::MAX`, `CALL` and `CALLREKEY` are permanently disabled for that account. `REKEY` and `CARRY` preserve the nonce and cannot restore spending. At epoch `u32::MAX`, all rotation is permanently disabled. Monitor both counters, reserve epoch headroom, and complete any required migration while spending is still available. [SPEC.md §12.3](SPEC.md#123-calldata-envelopes-and-state-transitions)

## Known limitations and exclusions

- **Signer hardening and exhaustion.** The reference signers lack constant-time and comprehensive memory-zeroization guarantees. Side-channel and fault resistance are outside their hardening guarantees. Signing latency varies with the counter searches. If the prescribed first-success search is exhausted, signing stops with `PorsGrindExhausted` or `WotsGrindExhausted` and emits no signature. The signer must not retry at another leaf. [SPEC.md §10](SPEC.md#10-deterministic-signing)
- **Per-key lifetime budget.** The signer or application must enforce the normative lifetime budget `Q` off-chain. `Q_max` is 2,048 or 4,096 for Layout v1, depending on the profile, and 65,536 for each standalone SHA-256 D2 and D2C profile. Across all devices, chains, and restored copies, atomically charge one unit to a durable record before every signing attempt, including failed attempts, retries, and re-signing the same action. Re-sending a stored, byte-identical signature on the same message costs nothing, as do `CARRY` relays and cache re-encodings that reuse it. The security analysis counts distinct emitted transcripts, so charging per attempt is conservative. Initiate rotation before reaching `Q_max`. [SPEC.md §13.2](SPEC.md#132-lifetime-signature-budget)
- **Security estimates.** At `4 × Q_max`, the legacy occupancy model estimated 125.18 classical bits for `S1-20-134` and `S1-16-128`, and more than 152 classical bits for each of the five legacy 160-bit profiles. SPEC §13 gives the current occupancy-model estimates and Grover heuristics. The accompanying paper presents author-checked single-user and multi-user classical ROM reductions. Independent peer review remains pending. Full QROM EUF-CMA security remains open. The 16 B randomizer is 128 bits. The paper reports a 128-bit limit for the individual message-query term and a 129.00-bit ceiling for the single-user interleaved coefficient under the combined public-query budget. [Legacy degradation analysis](analysis/06-t3-montecarlo-and-q-degradation.md) · [SPEC §13](SPEC.md#13-occupancy-model-and-signature-budget)
- **Suite boundaries.** The account accepts Keccak-256 Layout v1 IDs `1`, `2`, `3`, and `8` only. Standalone SHA-256 Layout v2 uses complete paths and authenticates restored signer cache data against a trusted public root. Layout v1 IDs `4`–`7` are research profiles, and Dual-Lane is an unimplemented extension. Older SHA-256 and BLAKE3 packages, and the SHA-256 suites in the iPhone package, are benchmark artifacts. [SPEC.md §3](SPEC.md#3-parameter-registry-and-namespaces) · [SPEC.md §11](SPEC.md#11-layout-v2-and-the-two-layer-hypertree)
- **Key custody and fixtures.** Integrators are responsible for seed generation, storage, backup, and accounting for each signing attempt. Keys derived from public fixtures must be treated as compromised.
- **Proposals and third-party software.** Unimplemented proposals under [`analysis/`](analysis/) are open for public discussion. Report bugs in compilers, Foundry, or EVM clients to their respective maintainers.
