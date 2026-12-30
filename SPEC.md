<!-- SPDX-License-Identifier: MIT -->

# PORS-S1 v2 — Normative Specification

> **Status:** Experimental, unaudited research specification and reference architecture. **MUST NOT** be used to secure real funds or production assets. The on-chain profiles and cryptographic implementations await independent cryptographic and smart-contract review.
>
> **Specification version:** `2.0`
>
> **Conventions:** The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** are interpreted as described in RFC 2119 and RFC 8174.

## Table of Contents

1. [Scope and Architecture](#1-scope-and-architecture)
2. [Notation and Primitives](#2-notation-and-primitives)
3. [Parameter Registry and Namespaces](#3-parameter-registry-and-namespaces)
4. [Public Seed and Key Tags](#4-public-seed-and-key-tags)
5. [Layout v1 Addressing and Hash Domains](#5-layout-v1-addressing-and-hash-domains)
6. [Message Hashing, Digest Selection, and L0 Accounting](#6-message-hashing-digest-selection-and-l0-accounting)
7. [PORS+FP and Canonical Octopus Multiproof](#7-porsfp-and-canonical-octopus-multiproof)
8. [WOTS+C and XMSS](#8-wotsc-and-xmss)
9. [Single-Layer Signature Wire Format and Procedures](#9-single-layer-signature-wire-format-and-procedures)
10. [Deterministic Signing](#10-deterministic-signing)
11. [Layout v2 and the Two-Layer Hypertree](#11-layout-v2-and-the-two-layer-hypertree)
12. [Smart Account Wire Format, State, and Cache](#12-smart-account-wire-format-state-and-cache)
13. [Occupancy Model and Signature Budget](#13-occupancy-model-and-signature-budget)
14. [EVM Compiler Pins, Runtime Sizes, and Gas](#14-evm-compiler-pins-runtime-sizes-and-gas)
15. [Conformance and Test Vectors](#15-conformance-and-test-vectors)
16. [Informative Appendix A — Dual-Lane Extension](#16-informative-appendix-a--dual-lane-extension)
17. [Informative Appendix B — EVM Implementation Notes](#17-informative-appendix-b--evm-implementation-notes)

## 1. Scope and Architecture

**PORS-S1** is a stateless, hash-based signature scheme with two hash suites and an optional 2-of-4 EVM smart account, `PorsS1Account`.

1. **PORS+FP** uses a height-`H` Merkle tree as a few-time signature scheme. The signer grinds a 32-bit counter to select `k` strictly distinct leaf indices with a `z`-bit zero tail and an Octopus proof of at most `m_max` authentication nodes.
2. **WOTS+C** is a `w = 64` Winternitz one-time signature scheme. A 24-bit grinding counter fixes the sum of the base-64 digits at `S`, replacing explicit checksum chains. WOTS+C signs the PORS root and, in a two-layer hypertree, the bottom XMSS root.
3. **XMSS** authenticates the WOTS+C public keys. Layout v1 uses a single tree of height `h`. Layout v2 supports a single tree or a two-layer hypertree of total height `h = h_top + h_bot`.

Conformance is defined by the declared suite and its applicable vectors. The repository supplies Rust, Python, Swift, Solidity, and portable ISO C99 artifacts with the coverage described in §15.

- **Layout v1** uses Keccak-256 and a 22-byte address (`ADRS`). It supports `n ∈ {16, 20}` and `d = 1`. The primary EVM and L0 STARK profile is `S1-20-160-V2`, with `paramId = 8`.
- **Layout v2** uses SHA-256 with a 64-byte key-context block `B0`, a 12-byte `ADRS`, and `n = 20`. It reuses the per-key SHA-256 midstate for every invocation and needs one compression after `B0` when the address, payload, and padding fit in one block. The two primary `d = 2` profiles are `S1-20-160-V2-D2` and `S1-20-160-V2-D2C`, each with `Q_max = 65,536`.

## 2. Notation and Primitives

- `X[a..b]` is the zero-based byte slice beginning at `a` and ending immediately before `b`. `A || B` denotes concatenation. `zero[m]` denotes `m` zero bytes. Integers and digests interpreted as integers use unsigned big-endian encoding unless explicitly stated otherwise. `u24_be` encodes a three-byte integer.
- An LSB-counted field of width `width` at `offset` in a 32-byte digest `D` is `(D >> offset) & ((1 << width) - 1)`. Bit 0 is the least significant bit of `D[31]`. An MSB-counted field starts at the most significant bit of `D[0]`.
- For `v > 0`, `bit_length(v) = floor(log2(v)) + 1`. The operator `^` denotes bitwise XOR in index expressions.
- `Keccak256(M)` uses the original Keccak-256 suffix and padding `0x01 ... 0x80` (`pad10*1`), with a rate of 136 bytes, as in the EVM `KECCAK256` opcode. SHA3-256 uses a different suffix. A `len`-byte input takes `1 + floor(len / 136)` Keccak-f[1600] permutations.
- `SHAKE256(M, outLen)` uses a 136-byte rate, the `0x1F` delimited suffix, and the final rate-byte bit `0x80`. It returns the first `outLen` output bytes.
- `SHA256(M)` uses FIPS 180-4 padding, consisting of `0x80`, zero bytes, and the 64-bit big-endian bit length of the entire message.
- `Trunc_n(X) = X[0..n]`. A node or root is `n` bytes. Account configuration stores each root in a 20-byte field. For `n = 16`, bytes `0..16` contain the root and bytes `16..20` MUST be zero. `μ` and `PRF_R` use the unpadded `n`-byte signer root.

## 3. Parameter Registry and Namespaces

### 3.1 Layout v1 Registry

All Layout v1 profiles use `d = 1` and `w = 64`. `Q_max` is the profile’s normative lifetime budget `Q` in signing attempts per key. `Q_max / 2^h` is `1/16` for `h ∈ {15, 16}` and `1/4` for `h = 14`. The signer or application MUST enforce the budget under §13.2. The account contract has no lifetime signature counter.

| `paramId` | Profile | Scope | `n` | `h` | `H` | `k` | `z` | `L` | `S` | `m_max` | `Q_max` | Maximum signature (`t=0` / `t=8`) | L0 slots with two-block `μ` |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **8** | **`S1-20-160-V2`** | EVM and L0 STARK v2 | 20 | 15 | 18 | 11 | 2 | 27 | 1215 | 121 | 2,048 | **3,503 B / 3,343 B** | **655** |
| 1 | `S1-20-160` | EVM v1 | 20 | 15 | 16 | 12 | 14 | 27 | 1210 | 131 | 2,048 | 3,723 B / 3,563 B | 688 |
| 2 | `S1-20-134` | EVM v1 | 20 | 14 | 16 | 10 | 14 | 27 | 1210 | 107 | 4,096 | 3,183 B / 3,023 B | 659 |
| 3 | `S1-16-128` | Compact EVM v1 | 16 | 14 | 16 | 10 | 14 | 22 | 1000 | 107 | 4,096 | 2,471 B / 2,343 B | 548 |
| 4 | `S1-20-160-STARK` | L0 research | 20 | 15 | 16 | 12 | 14 | 27 | 1243 | 131 | 2,048 | 3,723 B / 3,563 B | 655 |
| 5 | `S1-20-160-BALANCED` | Off-chain research | 20 | 16 | 15 | 14 | 12 | 27 | 1250 | 134 | 4,096 | 3,843 B / 3,683 B | 656 |
| 6 | `S1-20-160L-FAST` | Off-chain research | 20 | 16 | 14 | 16 | 12 | 27 | 1255 | 135 | 4,096 | 3,903 B / 3,743 B | 656 |
| 7 | `S1-20-160L-TIGHT` | Off-chain research | 20 | 16 | 16 | 12 | 14 | 27 | 1241 | 129 | 4,096 | 3,703 B / 3,543 B | 656 |

Layout v1 ID `8` uses `short_chains = 2` and `top_digit_cap = 3`. All other Layout v1 profiles use `short_chains = 0` and have no additional top-digit cap.

The `PorsS1Account` constructor MUST accept `paramId ∈ {1, 2, 3, 8}` and MUST revert for all other parameter IDs. New experimental EVM and L0 STARK deployments SHOULD select `paramId = 8`. IDs `4` through `7` are research profiles. ID `0` and IDs `0xFC` through `0xFF` are reserved. IDs `0xFD`, `0xFE`, and `0xFF` are used in unit-test fixtures and MUST NOT be accepted by production verifiers.

A signer MAY use a fixed local Octopus cap `m_signer <= m_max` without changing the profile ID. Deterministic reference vectors use `m_max` unless the vector explicitly supplies a stricter cap. Verifiers MUST enforce the registered `m_max` and accept otherwise valid signatures for every `m_auth <= m_max`.

### 3.2 Layout v2 Registry

All Layout v2 profiles use SHA-256, `n = 20`, `w = 64`, and `L = 27`. Maximum signature lengths include complete XMSS paths.

| `paramId` | Profile | Scope | `d` | `h_top + h_bot` | `H` | `k` | `z` | `S` | `m_max` | `Q_max` | Maximum signature |
|---:|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| **9** | **`S1-20-160-V2-D2`** | Off-chain v2 | 2 | `14 + 6` | 15 | 15 | 4 | 882 | 130 | 65,536 | **4,406 B** |
| **10** | **`S1-20-160-V2-D2C`** | Compact off-chain v2 | 2 | `13 + 7` | 16 | 13 | 6 | 882 | 129 | 65,536 | **4,346 B** |
| 11 | `S1-20-160-V2-SHA2` | Single-layer v2 shape | 1 | `15 + 0` | 18 | 11 | 2 | 1215 | 121 | 2,048 | 3,503 B |
| 8 | `S1-20-160-D2` | Legacy off-chain two-layer profile | 2 | `12 + 8` | 16 | 12 | 14 | 1210 | 131 | 65,536 | 4,366 B |
| 1 | `S1-20-160` | Single-layer v1 shape | 1 | `15 + 0` | 16 | 12 | 14 | 1210 | 131 | 2,048 | 3,723 B |
| 5 | `S1-20-160-BALANCED` | Balanced single-layer shape | 1 | `16 + 0` | 15 | 14 | 12 | 1250 | 134 | 4,096 | 3,843 B |

Layout v2 IDs `9`, `10`, and `11` use `short_chains = 2` at each applicable layer. IDs `9` and `10` use packed `S = 882`, equivalent to `818` after subtracting the two short-chain offsets, with no additional top-digit cap. ID `11` uses `top_digit_cap = 3`. Other Layout v2 profiles use full chains and have no additional top-digit cap.

### 3.3 Profile Namespaces

Protocol envelopes, key stores, and benchmark manifests MUST identify profiles by `(layout_id, hash_function, paramId)`. This identification MAY be supplied by an enclosing protocol or fixed suite context.

| `layout_id` | Hash function | Scope |
|---|---|---|
| `PORS-S1-L1-KECCAK` | `Keccak256` | Layout v1, EVM and L0 STARK |
| `PORS-S1-L2-SHA256` | `SHA256` | Layout v2, standalone off-chain |
| `PORS-S1-L1-SHA256-BENCH` | `SHA256` | Benchmark-only 22-byte ADRS |
| `PORS-S1-L1-BLAKE3-BENCH` | `BLAKE3` | Benchmark-only 22-byte ADRS |

In Layout v1, `paramId = 8` identifies `S1-20-160-V2`. In Layout v2, it identifies `S1-20-160-D2`. IDs `1` and `5` also appear in multiple namespaces. The defined suites bind their hash contexts through the respective prefixes in §§5 and 11.

## 4. Public Seed and Key Tags

### 4.1 Standalone Provisioning and EVM Birth-Salt Derivation

A standalone key in either suite MAY be provisioned directly with a 20-byte public seed `P`. The signer and verifier MUST use the same `P` for that key. The EVM account convention derives `P` from the 20-byte deploying factory address and a random 32-byte `birthSalt`.

```text
P = Trunc_20(Keccak256("CALSHRINCS:P" || factory[20] || birthSalt[32]))
```

The fixed ASCII prefix `"CALSHRINCS:P"` is 12 bytes (`0x43414c534852494e43533a50`). The complete input is 64 bytes. A standalone application adopting this convention uses Keccak-256 for `deriveP`, including when the signature suite uses SHA-256. The 22-byte SHA-256 and BLAKE3 benchmark profiles have their own derivation using the selected benchmark backend.

The factory MUST deploy the account via `CREATE2` with `salt = birthSalt`. The genesis roots and key tags MUST be bound in the constructor arguments.

```text
args = abi.encode(birthSalt, paramId, roots, keyTags)
initCode = creationCode || args
account = Keccak256(0xff || factory[20] || birthSalt[32] ||
                    Keccak256(initCode))[12..32]
```

Cross-chain address equality requires the same factory address, creation code, and constructor arguments, including `birthSalt`. Runtime bytecode equality between Prague and Osaka is a separate conformance check (§14.1).

### 4.2 Key Tags

Account slots share `P`. Each addressed key binds a 32-bit `keyTag` that identifies its slot and generation.

```text
keyTag = (generation << 2) | slot
```

`slot ∈ {0, 1, 2, 3}` and `0 <= generation < 2^30`. The low-level encoding permits `keyTag = 0`. Account configurations require nonzero tags, so slot `0` MUST use `generation >= 1`. At genesis, all four slots SHOULD use `generation >= 1`. Wallet software MUST increase the generation of a slot strictly whenever it replaces that slot's key material.

## 5. Layout v1 Addressing and Hash Domains

Layout v1 hashes use `P[20] || ADRS[22]` as a prefix. `PRF_R`, `SK_PORS`, `SK_WOTS`, and `SK_PORS_BATCH` prepend `sk_seed[32]` before that prefix.

### 5.1 Canonical 22-Byte ADRS

| Offset | Bytes | Field | Encoding and use |
|---:|---:|---|---|
| `0` | 1 | `domain` | `u8` domain tag from §5.2 |
| `1` | 1 | `lane` | `0x00` for every profile in this revision |
| `2` | 1 | `paramId` | Layout v1 ID, or `0x00` for `H_msg` |
| `3` | 1 | `layer` | `0x00` |
| `4..8` | 4 | `keyTag` | Big-endian key tag, or `0` for `H_msg` |
| `8..12` | 4 | `instance` | XMSS leaf for PORS and WOTS+C. Zero for `H_msg`, `MU_*`, `PRF_R`, and `XMSS_NODE` |
| `12..16` | 4 | `tree` | `0` |
| `16..20` | 4 | `nodeIdx` | Merkle output index, PORS leaf index, WOTS+C chain index, or PORS secret batch index as applicable |
| `20` | 1 | `height` | Merkle output height |
| `21` | 1 | `step` | WOTS+C chain step `0..62` |

Fields without a value specified for the current domain MUST be zero. The `H_msg` address MUST be all zero bytes. Layout v1 `H_msg` binds the key context indirectly through `μ`.

### 5.2 Hash Domains and Preimages

Layout v1 invocations use `Keccak256`, except `SK_PORS_BATCH`, which uses `SHAKE256`. Layout v2 preimages are given in §11.2. `MU_MESSAGE` and `HEDGE_R` record standalone draft assignments outside this specification's conformance profile. The SHAKE256 suffix `0x1F` belongs to a separate namespace from ADRS tags. `left` precedes `right` in every parent hash.

| Domain | Name | ADRS fields besides domain | Preimage | Input bytes | Output |
|---:|---|---|---|---|---|
| `0x00` | `H_msg` | All zero | `P[20] \|\| zero[22] \|\| μ[32] \|\| u32_be(ctrF)` | `78` | `D[32]` |
| `0x01` | `PORS_LEAF` | `paramId`, `keyTag`, `instance=leaf`, `nodeIdx=ix` | `P \|\| ADRS \|\| sk[n]` | `42 + n` | `Trunc_n` |
| `0x02` | `PORS_NODE` | `paramId`, `keyTag`, `instance=leaf`, `nodeIdx=parent`, `height=1..H` | `P \|\| ADRS \|\| left[n] \|\| right[n]` | `42 + 2n` | `Trunc_n` |
| `0x03` | `WOTS_DIGEST` | `paramId`, `keyTag`, `instance=leaf` | `P \|\| ADRS \|\| porsRoot[n] \|\| u24_be(ctrW)` | `45 + n` | `D_w[32]` |
| `0x04` | `WOTS_HASH` | `paramId`, `keyTag`, `instance=leaf`, `nodeIdx=chain_i`, `step=0..62` | `P \|\| ADRS \|\| val[n]` | `42 + n` | `Trunc_n` |
| `0x05` | `WOTS_PK` | `paramId`, `keyTag`, `instance=leaf` | `P \|\| ADRS \|\| v_0[n] \|\| ... \|\| v_{L-1}[n]` | `42 + nL` | `Trunc_n` |
| `0x06` | `XMSS_NODE` | `paramId`, `keyTag`, `nodeIdx=parent`, `height=1..h` | `P \|\| ADRS \|\| left[n] \|\| right[n]` | `42 + 2n` | `Trunc_n` |
| `0x07` | `TOP` | Reserved for Appendix A | `P \|\| ADRS \|\| daily[n] \|\| control[n]` | `42 + 2n` | `Trunc_n` |
| `0x08`–`0x0B` | Unassigned | — | — | — | — |
| `0x0C` | `MU_CALL` | `paramId`, `keyTag` | §6.1 | `134 + n + dataLen` | `μ[32]` |
| `0x0D` | `MU_REKEY` | `paramId`, `keyTag` | §6.1 | `186 + n` | `μ[32]` |
| `0x0E` | `MU_CALLREKEY` | `paramId`, `keyTag` | §6.1 | `242 + n + dataLen` | `μ[32]` |
| `0x0F` | `MU_MESSAGE` | Standalone draft, both layouts | Direct-message binding | Variable | `μ[32]` |
| `0x10` | `PRF_R` | `paramId`, `keyTag` | `sk_seed[32] \|\| P \|\| ADRS \|\| u8(action_domain) \|\| root[n] \|\| fields` | Variable | `Trunc_16` |
| `0x11` | `SK_PORS` | `paramId`, `keyTag`, `instance=leaf`, `nodeIdx=ix` | `sk_seed[32] \|\| P \|\| ADRS` | `74` | `Trunc_n` |
| `0x12` | `SK_WOTS` | `paramId`, `keyTag`, `instance=leaf`, `nodeIdx=chain_i` | `sk_seed[32] \|\| P \|\| ADRS` | `74` | `Trunc_n` |
| `0x13` | `CACHE_KEY` | Layout v2 only | §11.2 | `108` | Full 32 B |
| `0x14` | `SK_PORS_BATCH` | Layout v1 ID `8`, `paramId`, `keyTag`, `instance=leaf`, `nodeIdx=batch` | `sk_seed[32] \|\| P[20] \|\| ADRS[22]` | `74` | 120 B via `SHAKE256` |
| `0x15` | `HEDGE_R` | Optional standalone draft extension, both layouts | Hedged randomizer | Variable | `Trunc_16` |
| `0x16`–`0x1F` | Unassigned | — | — | — | — |

For each XMSS path step `lvl ∈ [0, h - 1]`, `XMSS_NODE` uses `instance = 0`, `tree = 0`, `nodeIdx = leaf >> (lvl + 1)`, and `height = lvl + 1`.

## 6. Message Hashing, Digest Selection, and L0 Accounting

### 6.1 Message Digest `μ`

The message digest binds the raw action encoding together with `R`. Message identity is the action domain and its canonical fields. Both `ADRS_MU` and `ADRS_PRF_R` carry the signing key's `paramId` and `keyTag`. Layout v1 MUST compute `μ` as follows.

```text
μ_CALL =
  Keccak256(
    P[20] || ADRS_MU_CALL[22] || root[n] || R[16] ||
    u64_be(chainId) || account[20] || u32_be(nonce) || u64_be(validUntil) ||
    to[20] || u128_be(value) || data[dataLen]
  )

μ_REKEY =
  Keccak256(
    P[20] || ADRS_MU_REKEY[22] || root[n] || R[16] ||
    u64_be(0) || account[20] || u32_be(newEpoch) || cfg[96]
  )

μ_CALLREKEY =
  Keccak256(
    P[20] || ADRS_MU_CALLREKEY[22] || root[n] || R[16] ||
    u64_be(0) || account[20] || u32_be(newEpoch) || cfg[96] ||
    u64_be(homeChainId) || u32_be(nonce) || u64_be(validUntil) ||
    to[20] || u128_be(value) || data[dataLen]
  )
```

`ADRS_MU_CALL`, `ADRS_MU_REKEY`, and `ADRS_MU_CALLREKEY` use domains `0x0C`, `0x0D`, and `0x0E`, respectively. `CALLREKEY` and `CARRY` use the same `0x0E` encoding. In each formula, `fields` denotes the exact concatenation after `R[16]`. The wire `dataLen` prefix is omitted from `fields`. `cfg[96]` concatenates `root_i[20] || u32_be(keyTag_i)` for slots `i = 0, 1, 2, 3`. The signer `root[n]` immediately after `ADRS_MU` uses the unpadded root encoding.

The distinct domain bytes distinguish the three canonical action field encodings. For a fixed signing context, each encoding is injective in its signed fields. In `0x0E`, the first 184 bytes of `fields` have fixed offsets. The remaining bytes determine `data` and its length. `CALLREKEY` and `CARRY` are two envelopes for the same signed action. `CALLREKEY` takes the nonzero home chain from the execution context. `CARRY` takes it from the eight-byte wire field, which MUST encode a nonzero chain different from the destination chain. For the same signing context and signed fields, both envelopes yield identical deterministic `PRF_R` inputs and, given the same `R`, identical `μ` preimages. See §12.3 for envelope acceptance.

### 6.2 Keccak-256 Rate Boundaries

With Keccak padding, `b` permutations absorb at most `136b - 1` bytes. Inputs of `0..135`, `136..271`, and `272..407` bytes require one, two, and three permutations, respectively.

| Operation | Exact preimage bytes | Two-block range for `n=20` | Two-block range for `n=16` | First three-block payload (`n=20` / `n=16`) |
|---|---:|---|---|---|
| `CALL` | `134 + n + dataLen` | `dataLen = 0..117` | `dataLen = 0..121` | `118 B / 122 B` |
| `REKEY` | `186 + n` | `206 B` preimage | `202 B` preimage | — |
| `CALLREKEY` / `CARRY` | `242 + n + dataLen` | `dataLen = 0..9` | `dataLen = 0..13` | `10 B / 14 B` |

`H_msg` in Layout v1 always uses one permutation on its 78-byte preimage.

### 6.3 Digest Selection

Given the 32-byte `D` from `H_msg`, the following rules apply to both layouts. For Layout v2, `H_msg` uses §11.2. Every registered profile MUST satisfy `z + kH + h <= 256`.

1. Require `(D & ((1 << z) - 1)) == 0`. A verifier MUST reject a nonzero tail with `NonzeroTail`.
2. Compute `raw_idx[j] = (D >> (z + j*H)) & ((1 << H) - 1)` for `j = 0..k-1`. The stride and mask MUST come from `H`. For `S1-20-160-V2`, the eleven 18-bit fields occupy bits `[2, 200)`.
3. Compute `leaf = (D >> (z + kH)) & ((1 << h) - 1)`. Ignore bits at or above `z + kH + h`.
4. Sort `raw_idx` in ascending order to obtain `x_0, ..., x_{k-1}`. Require `x_0 < ... < x_{k-1}`. A verifier MUST reject duplicates with `DuplicateIndex`.

For an equivalent bytewise extraction of any field up to 25 bits wide, let `end = 32 - floor(offset/8)`. Read up to four bytes ending immediately before `end`, as `D[max(0, end - 4)..end]`, and left-pad with zeros to four bytes. Interpret the result as big-endian, shift right by `offset % 8`, and apply the field mask.

Under an illustrative relaxed sampling model with independent draws with replacement, the ratio for hitting a fixed set of `k` indices when repeats are allowed, relative to hitting each set member exactly once, is `k^k / k!`. Its base-2 logarithm is `11.43 bits` for `k = 10` and `12.80 bits` for `k = 11`.

### 6.4 L0 STARK AIR Slot Reservation

In the specified AIR model, each Keccak-f[1600] slot reserves 25 rows. A `2^14 = 16,384`-row table has room for `655` slots. For a `d = 1`, `w = 64` Layout v1 signature and a full XMSS path, the worst-case slot reservation in the specified AIR model is

```text
L0_slots =
    mu_blocks
  + 1                            // H_msg
  + k                            // PORS leaf hashes
  + m_max                        // unpaired PORS parent hashes
  + (k - 1)                      // paired PORS parent hashes
  + 1                            // WOTS digest
  + (63*L - S)                    // active chain steps
  + zero_step_bound              // maximum number of zero-step chain slots
  + (1 + floor((42 + n*L) / 136)) // padded WOTS public-key input
  + h                            // XMSS parent hashes
```

The WOTS public-key term includes the padding block at an exact rate multiple. A zero-step chain slot reserves rows without executing Keccak. Use `zero_step_bound = floor(S / 63)` for uncapped Layout v1 profiles and `min(floor(S / 63), top_digit_cap)` where a cap applies.

| Flagship component with two-block `μ` | Slots |
|---|---:|
| `μ` | 2 |
| `H_msg` | 1 |
| PORS leaf hashes | 11 |
| Unpaired PORS parent hashes | 121 |
| Paired PORS parent hashes | 10 |
| WOTS digest | 1 |
| Active WOTS chain steps | 486 |
| Zero-step WOTS chain slots | 3 |
| WOTS public-key blocks | 5 |
| XMSS parent hashes | 15 |
| **Total** | **655** |

The flagship reserves `16,375` rows and leaves `9` spare. Its two-block `μ` case covers `CALL` payloads up to `117 B`, every `REKEY`, and `CALLREKEY` or `CARRY` payloads up to `9 B`. The first additional payload byte on `CALL`, `CALLREKEY`, or `CARRY` raises the reservation to `656` slots. With two-block `μ`, Layout v1 IDs `4` and `8` each reserve `655` slots, while IDs `5`, `6`, and `7` each reserve `656`. Relative to ID `4`, ID `8` reduces the maximum full-path signature by `220 B` and lowers the modeled WOTS+C exhaustion bound from approximately `1.56e-5` to approximately `1.6056e-44` per instance under the independent-trial model.

For comparison, applying the two-block Keccak accounting to both WOTS+C layers gives **hypothetical Keccak AIR counts** of `1,860` slots for D2 and `1,855` for D2C. The implemented D2 and D2C suites use SHA-256.

## 7. PORS+FP and Canonical Octopus Multiproof

### 7.1 PORS Tree Construction

For each global XMSS leaf `leaf`, the PORS tree depends on the suite, parameters, `sk_seed`, `P`, `keyTag`, and `leaf`. These inputs determine a single PORS root for that instance, independent of the action and `R`.

```text
sk_ix       = SK_PORS(sk_seed, leaf, ix)
node(0, ix) = PORS_LEAF(leaf, ix, sk_ix)

node(lvl, p) =
  PORS_NODE(leaf, p, lvl, node(lvl-1, 2*p), node(lvl-1, 2*p+1))

porsRoot = node(H, 0)
```

The range for `ix` is `0..2^H-1`. Internal levels are `lvl = 1..H`, with `p = 0..2^(H-lvl)-1`. The hash calls use the selected layout and its address rules.

For Layout v1 ID `8`, replace `SK_PORS(sk_seed, leaf, ix)` above with the `20 B` slice at offset `20 * (ix mod 6)` in `SK_PORS_BATCH(sk_seed, leaf, floor(ix / 6))`. The batch address uses the XMSS leaf as `instance` and the batch index as `nodeIdx`. `PORS_LEAF` uses the original PORS leaf index `ix`. The signer uses this mapping for both tree construction and openings. Other profiles use `SK_PORS` as defined by their suite.

### 7.2 Authentication Node Count

Let `1 <= k <= 2^H` and `0 <= x_0 < ... < x_{k-1} < 2^H`. When adding the path for `x_{i+1}`, its lowest shared ancestor with any earlier path is its lowest common ancestor with `x_i`, at height `bit_length(x_i ^ x_{i+1})`. The union of root paths has `H + 1 + sum_i bit_length(x_i ^ x_{i+1})` nodes. It has `k - 1` binary parents, and each unary parent contributes one authentication node. Counting edges gives `m_auth + 2(k - 1)` edges, one fewer than the number of nodes. Thus

```text
m_auth = H + 2 - 2*k + sum_{i=0}^{k-2} bit_length(x_i ^ x_{i+1})
```

The sum is empty for `k = 1`. The evaluation takes `O(k)` time for already sorted, fixed-width indices. The signer rejects a candidate counter if `m_auth` exceeds its selected cap. A verifier MUST reject `m_auth > m_max` with `TooManyAuthNodes`.

### 7.3 Canonical Octopus Wire Order

The fold uses the signing key's `P` and addressed key context, the selected XMSS instance, and a queue `Q_0` of `(index, value)` entries. Initialize `Q_0` in ascending index order with the leaf hashes derived from the revealed secrets. Initialize the authentication cursor and count to zero.

For each level `lvl = 0..H-1`, scan `Q_lvl` from left to right and append parents to an initially empty `Q_{lvl+1}`.

1. If the current index `ix` is even and the next entry has index `ix + 1`, take the current entry as the left child and the next entry as the right child. Advance past both entries. This parent consumes no authentication node.
2. Otherwise, the next authentication node is the sibling at `(lvl, ix ^ 1)`. The signer emits it and the verifier consumes it. A verifier MUST reject a short read. If `ix` is even, the proof node is the right child. If `ix` is odd, it is the left child. Advance past the current entry.
3. In both cases, append the parent at index `ix >> 1` with value `PORS_NODE(leaf, ix >> 1, lvl + 1, left, right)`.

At level `H` there MUST be exactly one entry, at index `0`. Its value is `porsRoot`. The verifier MUST consume exactly `m_auth * n` authentication bytes. For fixed `D` and cache mode, the verifier determines one wire length and one ordered sequence of authentication positions. Any internal traversal MUST preserve these positions and the resulting acceptance rules.

## 8. WOTS+C and XMSS

### 8.1 WOTS+C Digest and Constant Sum

For the given layer and instance, hash the target root `M_root[n]` and three-byte `ctrW` with `WOTS_DIGEST`. `M_root` is `porsRoot` at layer `0` and the bottom XMSS root at layer `1`. The digest `D_w` is 32 bytes. For `short_chains = 2`, require `L = 27` and `w = 64`. Before digit extraction, set `D_w[18] |= 0x02` and `D_w[19] |= 0x08` using zero-based byte offsets. The resulting digits `a_25` and `a_26` lie in `32..63`. Extract `L` base-64 digits from its most significant end.

```text
a_i = (D_w >> (250 - 6*i)) & 63   for i = 0..L-1
```

Use the same resulting digit vector for the sum, top-digit count, and chain steps. A verifier MUST reject unless `sum_i a_i == S` and, where a top-digit cap applies, `#{i : a_i = 63} <= top_digit_cap`. Signing applies these same checks under §10.1.

### 8.2 Chains and WOTS+C Public Keys

For each `i = 0..L-1`, derive `sk_i = SK_WOTS(sk_seed, instance, i)`. Define `chain(val, start, end)` for this addressed chain by applying `WOTS_HASH(instance, nodeIdx=i, step, val)` with `step` ascending from `start` through `end - 1`, replacing `val` at each step. The range is `0 <= start <= end <= 63`. If `start == end`, return the input.

- Let `start_i = 32` for chains `25` and `26` when `short_chains = 2`, and `start_i = 0` otherwise.
- For key generation, compute `pk_i = chain(sk_i, start_i, 63)`. For signing, emit `sig_i = chain(sk_i, start_i, a_i)` in chain order.
- For verification, compute `pk_i = chain(sig_i, a_i, 63)` using the digit vector that passed §8.1.

Compress the chain endpoints as `WOTS_PK(instance, pk_0 || ... || pk_{L-1})` to obtain the `n`-byte XMSS leaf value. In Layout v2, each invocation also uses the applicable layer and instance from §11.

### 8.3 Single-Layer XMSS

The XMSS leaves are `xmss(0, leaf) = wots_pk(leaf)` for `leaf = 0..2^h-1`. For `lvl = 1..h`, compute

```text
xmss(lvl, p) =
  XMSS_NODE(nodeIdx=p, height=lvl, xmss(lvl-1, 2*p), xmss(lvl-1, 2*p+1))

root = xmss(h, 0)
```

An authentication path carries sibling values `xmss(lvl, (leaf >> lvl) ^ 1)` in ascending `lvl` order. Starting at the reconstructed WOTS+C public key, the verifier combines the current node with each sibling at the next level. If `(leaf >> lvl) & 1` is zero, the current node is the left child. Otherwise it is the right child. The parent address uses index `leaf >> (lvl + 1)` and height `lvl + 1`.

A full path has `h` siblings and ends at the public root. A shortened Layout v1 account path of cache depth `t` has `h - t` siblings and ends at the authenticated cache entry for the slot and index `leaf >> (h - t)` (§12.4).

## 9. Single-Layer Signature Wire Format and Procedures

### 9.1 Wire Format

`m_auth` is derived from `D` and is omitted from the wire. Let `wireLevels = h` for a full path and `wireLevels = h - t` for a shortened Layout v1 account path.

| Offset | Bytes | Field | Encoding |
|---:|---:|---|---|
| `0` | `16` | `R` | Randomizer bytes |
| `16` | `4` | `ctrF` | `u32_be` |
| `20` | `3` | `ctrW` | `u24_be` |
| `23` | `kn` | `pors_secrets` | Leaf secrets in ascending selected-index order |
| `23 + kn` | `m_auth*n` | `octopus_auth` | §7.3 order |
| `23 + (k + m_auth)n` | `Ln` | `wots_chains` | Revealed chain values in ascending chain order |
| `23 + (k + m_auth + L)n` | `wireLevels*n` | `xmss_path` | Siblings in ascending level order |

The exact length is `23 + n(k + m_auth + L + wireLevels)` bytes. Apply `m_auth = m_max` to obtain the profile's maximum length. Layout v1 ID `8` has a maximum of `3,503 B` for a full path and `3,343 B` at `t = 8`. ID `1` has maxima of `3,723 B` and `3,563 B`. ID `3` has maxima of `2,471 B` and `2,343 B`.

### 9.2 Key Generation, Signing, and Verification

**Key generation.** Given the suite, parameters, `sk_seed[32]`, `P[20]`, and `keyTag`, compute all `2^h` WOTS+C public keys and fold the XMSS tree to obtain `root[n]`. PORS trees are built during signing. The public key context includes the suite, `paramId`, `keyTag`, `P`, and `root`. The root plus public seed totals `40 B` for `n = 20` and `36 B` for `n = 16`, with suite, parameter ID, and key tag supplied by context.

**Signing.**

1. Derive `R` by §10.1 and compute `μ` for the action.
2. Select `ctrF` and its indices under §10.1. Return `PorsGrindExhausted` if the complete search fails.
3. Build or stream the PORS tree at the selected XMSS leaf, obtaining `porsRoot`, the `k` leaf secrets, and the `m_auth` authentication nodes.
4. At that instance, select `ctrW` under §10.1. Return `WotsGrindExhausted` if the complete search fails. Otherwise compute the `L` WOTS+C signature values and the full XMSS path.
5. Emit the full-path signature in §9.1 order. An account encoder MAY shorten both paths as specified in §12.2.

**Verification.**

1. Parse `R`, `ctrF`, and `ctrW`, compute `μ` and `D`, and enforce the tail, distinctness, and Octopus-cap checks.
2. Determine `wireLevels` from the verification context. For a Layout v1 account envelope, use its cache flag. Require the exact signature length from §9.1. When parsing a pair of signatures in an account envelope, advance by the derived length of the first signature and require that the second ends at the end of calldata.
3. Reconstruct `porsRoot` using §7.3 and the WOTS+C public key using §8. Reject on any truncated component or a failed WOTS+C digit check.
4. Climb the path and compare the result with the public root in full-path mode or the corresponding authenticated cache entry in shortened-path mode.

## 10. Deterministic Signing

### 10.1 Randomizer and First-Success Counters

For Layout v1, `action_domain ∈ {0x0C, 0x0D, 0x0E}`. Use the exact `fields` from §6.1 and `ADRS_PRF_R` from §5.

```text
R = Trunc_16(Keccak256(
      sk_seed[32] || P[20] || ADRS_PRF_R[22] ||
      u8(action_domain) || root[n] || fields
    ))
```

For Layout v2, `action_domain ∈ {0x0C, 0x0D}`. Use the corresponding `CALL` or `REKEY` fields from §6.1.

```text
R = Trunc_16(SHA256(
      B0[64] || ADRS_PRF_R[12] || sk_seed[32] ||
      u8(action_domain) || root[20] || fields
    ))
```

The Layout v2 `ADRS_PRF_R` has domain `0x10` and all remaining fields zero.

The signer MUST search `ctrF` in ascending order over `0..2^32-1`. Select the lowest `ctrF` satisfying the tail, distinctness, and Octopus-cap checks. If none exists, return `PorsGrindExhausted`. At the selected instance, search the full 24-bit `ctrW` space in ascending order, selecting the first counter satisfying the WOTS+C digit checks in §8.1. In `d = 2`, apply the same search to the top WOTS+C instance and its target root. If any required layer exhausts the search, return `WotsGrindExhausted` and end the signing operation. Parallel implementations MUST return the same lowest successful counters as serial search.

The deterministic signing algorithm keeps no persistent leaf counter. Re-signing the same action under the same key and signing parameters yields the same transcript byte for byte but costs another budget unit (§13.2).

### 10.2 Conformance Profile

Conforming signers use the deterministic procedure in §10.1. Hedged signing is outside this revision's conformance profile.

## 11. Layout v2 and the Two-Layer Hypertree

### 11.1 Key-Context Block and Compact ADRS

Every Layout v2 key hash is `SHA256(B0 || ADRS || payload)`. Compute the midstate after the first 64-byte block `B0` once per key and reuse it for every invocation. The padding length field includes `B0`.

| `B0` offset | Bytes | Field | Value |
|---:|---:|---|---|
| `0..20` | 20 | `P` | Public seed provisioned under §4.1 |
| `20..24` | 4 | `keyTag` | `u32_be(keyTag)` |
| `24` | 1 | `paramId` | Layout v2 ID |
| `25` | 1 | `lane` | `0x00` |
| `26..32` | 6 | Reserved | Zero |
| `32..60` | 28 | `contextTag` | Fixed ASCII `"CALSHRINCS:PORS-S1:SHA256:V2"` |
| `60..64` | 4 | Reserved | Zero |

| ADRS offset | Bytes | Field | Value |
|---:|---:|---|---|
| `0` | 1 | `domain` | `0x00..0x06`, `0x0C..0x0D`, `0x10..0x12`, or `0x13` (`CACHE_KEY`) |
| `1` | 1 | `layer` | `0` for bottom-layer or single-layer operations, `1` for top-layer operations in `d = 2` |
| `2..6` | 4 | `instance` | Global leaf for layer-0 PORS and WOTS+C. Bottom-tree number `tree` for layer-1 WOTS+C and `d = 2` layer-0 `XMSS_NODE`. Zero for outer `XMSS_NODE`, `H_msg`, `MU_*`, `PRF_R`, and `CACHE_KEY` |
| `6..10` | 4 | `nodeIdx` | Output Merkle node index, PORS leaf index, or WOTS+C chain index per domain |
| `10` | 1 | `height` | Merkle output height |
| `11` | 1 | `step` | WOTS+C chain step `0..62` |

Addresses use unsigned big-endian fields. Unused fields MUST be zero, including all fields other than `domain` for `MU_*`, `PRF_R`, and `CACHE_KEY`. `H_msg` uses an all-zero compact address. The `CACHE_KEY` address is `0x13 || zero[11]`.

### 11.2 Hash Inputs

The 12-byte address and the minimum 9 bytes of SHA-256 padding leave 43 bytes for the payload in one compression block after `B0`. A payload longer than 43 bytes uses additional blocks. The general number of compressions following `B0` is `ceil((12 + payloadLen + 9) / 64)`.

| Invocation | Payload after `B0 \|\| ADRS` | Output | Post-`B0` compressions |
|---|---|---|---:|
| `PORS_LEAF` | `sk[20]` | `Trunc_20` | 1 |
| `WOTS_HASH` | `val[20]` | `Trunc_20` | 1 |
| `PORS_NODE`, `XMSS_NODE` | `left[20] \|\| right[20]` | `Trunc_20` | 1 |
| `SK_PORS`, `SK_WOTS` | `sk_seed[32]` | `Trunc_20` | 1 |
| `CACHE_KEY` | `sk_seed[32]` | Full 32 B | 1 |
| `WOTS_DIGEST` | `M_root[20] \|\| u24_be(ctrW)` | Full `D_w[32]` | 1 |
| `H_msg` | `μ[32] \|\| u32_be(ctrF)` | Full `D[32]` | 1 |
| `WOTS_PK` | `v_0[20] \|\| ... \|\| v_{L-1}[20]` | `Trunc_20` | 9 for `L = 27` |
| `MU_CALL`, `MU_REKEY` | `root[20] \|\| R[16] \|\| fields` | Full `μ[32]` | Variable |
| `PRF_R` | `sk_seed[32] \|\| u8(action_domain) \|\| root[20] \|\| fields` | `Trunc_16` | Variable |

`MU_CALL` and `MU_REKEY` take the fields in §6.1. The allowed Layout v2 action domains are `0x0C` and `0x0D`.

### 11.3 Tree Addressing and Signing

For the single-layer Layout v2 profiles, the layer is `0`, PORS and WOTS+C use `instance = leaf`, and XMSS parent hashes use `instance = 0`. Use the full-path signature in §9.1 with the Layout v2 hash inputs.

For `d = 2`, the selected global leaf lies in `0..2^(h_top+h_bot)-1`. Split it as

```text
tree       = leaf >> h_bot
local_leaf = leaf & ((1 << h_bot) - 1)
```

1. **Bottom layer.** PORS and bottom WOTS+C use `layer = 0`, `instance = leaf`. The bottom WOTS+C signature authenticates `porsRoot` using `ctrW_bot`. The `h_bot` bottom XMSS steps use `layer = 0`, `instance = tree`, `nodeIdx = local_leaf >> (lvl + 1)`, and `height = lvl + 1`. They produce `bottom_root[20]`.
2. **Top layer.** The top WOTS+C signature authenticates `bottom_root` using `layer = 1`, `instance = tree`, and `ctrW_top`. The `h_top` top XMSS steps use `layer = 1`, `instance = 0`, `nodeIdx = tree >> (lvl + 1)`, and `height = lvl + 1`. They produce the public root.

Key generation for `d = 2` computes the outer tree of `2^h_top` top-layer WOTS+C leaves. Signing reconstructs the selected bottom subtree from the seed. A D2 bottom subtree has `64` leaves and a D2C bottom subtree has `128`. Apply §10.1 to select `ctrF` and each required WOTS+C counter. Verification reconstructs both WOTS+C public keys and climbs both complete paths, comparing the final root with the supplied public key.

### 11.4 Two-Layer Wire Format

```text
R || ctrF || ctrW_bot || PORS_secrets || Octopus_auth ||
WOTS_bot || XMSS_bot || ctrW_top || WOTS_top || XMSS_top
```

| Offset | Bytes | Field |
|---:|---:|---|
| `0` | `16` | `R` |
| `16` | `4` | `ctrF` |
| `20` | `3` | `ctrW_bot` |
| `23` | `20k` | `PORS_secrets` |
| `23 + 20k` | `20m_auth` | `Octopus_auth` |
| `23 + 20(k + m_auth)` | `20L` | `WOTS_bot` |
| `23 + 20(k + m_auth + L)` | `20h_bot` | `XMSS_bot` |
| `23 + 20(k + m_auth + L + h_bot)` | `3` | `ctrW_top` |
| `26 + 20(k + m_auth + L + h_bot)` | `20L` | `WOTS_top` |
| `26 + 20(k + m_auth + 2L + h_bot)` | `20h_top` | `XMSS_top` |

Counters are big-endian. PORS secrets, Octopus nodes, chain values, and path siblings follow the orders in §§7–9. The verifier MUST consume both complete paths and require exactly `26 + 20(k + m_auth + 2L + h_bot + h_top)` bytes. The implemented maximum sizes are `4,406 B` for D2 and `4,346 B` for D2C. Values of `4,246 B` and `4,186 B` would assume hypothetical eight-level path shortening.

### 11.5 Standalone Outer-Tree Cache Restore

The Layout v2 cache is a signer-side cache of public XMSS nodes. The outer tree is the only XMSS tree for `d = 1` and the top tree for `d = 2`. Its height is `outerHeight = h_top`. The canonical plaintext restore format is

```text
"PS1C" || u8(2) || u8(paramId) || u8(outerHeight) ||
u8(cut) || u32_be(keyTag) || nodes
```

The header is 12 bytes. Require `0 <= cut <= outerHeight`. Serialize the 20-byte nodes by increasing height from `cut` through `outerHeight - 1` and by increasing index within each height. Height `j` contributes `2^(outerHeight-j)` nodes. The root is supplied separately. The exact length of `nodes` is `20 * (2^(outerHeight-cut+1)-2)` bytes. For `cut = outerHeight`, the cache is header-only and restore uses the supplied root.

Restore MUST validate the header and exact byte length against the declared key context. For every stored level, hash each adjacent pair using the outer-tree address to compute its parent. Require each computed parent to match the corresponding stored parent, up to and including the comparison with the separately supplied trusted public root. Reject a mismatch. When `cut = 0`, restore MUST also compare cached leaf `0` with `WotsPK(outer_layer, 0)` computed from `sk_seed`. When reconstructing a path below `cut` from the seed, verify the rebuilt subtree root against the corresponding cache node before emitting a signature. The cache leaves the signature wire format unchanged.

Encrypted storage is an application format. Applications using it supply the decrypted canonical blob to the restore procedure. The `CACHE_KEY` domain in §11.2 defines a 32-byte key derivation for applications that use it.

## 12. Smart Account Wire Format, State, and Cache

The two-signature quorum applies to operations `0x01`–`0x04`. Cache activation (`0x05`) is permissionless. `PorsS1Account` accepts raw operation calldata through `fallback()` and plain ETH transfers through `receive()`.

### 12.1 Immutables and Storage

`P` is a `bytes20` immutable derived by §4.1 using the constructor's `msg.sender` as the factory. `PARAM_ID` is a `uint8` immutable in `{1, 2, 3, 8}`. The constructor validates and initializes the four key slots. State slots `4` and `5` start at zero.

```text
slot[i] = (uint256(uint160(root_i)) << 32) | uint256(keyTag_i)

slot[4] = (uint256(uint160(cacheAddr)) << 96)
        | (uint256(activeT) << 64)
        | (uint256(nonce) << 32)
        |  uint256(epoch)

slot[5] = cacheCodeHash
```

| Slot | Bits | Field |
|---|---|---|
| `0..3` | `0..31` | `keyTag_i` |
| `0..3` | `32..191` | `root_i[20]` with the padding specified in §2 |
| `0..3` | `192..255` | Zero |
| `4` | `0..31` | `epoch`, initially `0` |
| `4` | `32..63` | `nonce`, initially `0` |
| `4` | `64..71` | `activeT`, `0` or `4..8` |
| `4` | `72..95` | Zero |
| `4` | `96..255` | `cacheAddr`, zero when `activeT = 0` |
| `5` | `0..255` | `cacheCodeHash`, the `EXTCODEHASH` authenticated by the last activation. Ignored when `activeT = 0`, and not cleared by rotations |

### 12.2 Signer Mask and Cache Bit

For every signed operation, calldata byte `1` is `rawMask`. Require `slotMask = rawMask & 0x7F` to be in `{0x03, 0x05, 0x06, 0x09, 0x0A, 0x0C}`. These masks select exactly two slots and clear bits `4..6`. Write the signature for the lower slot `s0` first, followed by the signature for the higher slot `s1`.

Bit `7` (`0x80`) MAY be set on any of `CALL`, `REKEY`, `CALLREKEY`, and `CARRY`.

- With the bit clear, both signatures MUST carry `h` XMSS siblings and verify against their current public roots.
- With the bit set, the account MUST have `activeT != 0` and `EXTCODEHASH(cacheAddr) == cacheCodeHash`. Both signatures MUST carry `h - activeT` XMSS siblings and verify against their corresponding authenticated cache entries (§12.4).

See §15.2 for reference implementation status.

### 12.3 Calldata Envelopes and State Transitions

Each operation MUST consume exactly its calldata. Reject unknown operations, short fields, invalid signatures, and trailing data. In the envelope layouts below, `L = dataLen` is a byte length. All typed integers are unsigned big-endian. Successful operations return empty data.

#### `0x01` — `CALL`

```text
[0]           op = 0x01
[1]           rawMask
[2..6]        nonce       u32
[6..14]       validUntil  u64
[14..34]      to          address
[34..50]      value       u128, in wei
[50..52]      dataLen     u16
[52..52+L]    data
[52+L..]      sig_lo || sig_hi
```

1. Require `chainid() <= u64::MAX`. Verify both signatures under the current key configuration using `μ_CALL`, `chainId = chainid()`, and `account = address(this)`.
2. Require `nonce == storedNonce` and `nonce != u32::MAX`.
3. Store `nonce + 1` before the external call, preserving the epoch and cache fields.
4. If `validUntil != 0`, require `block.timestamp <= validUntil`.
5. Call `to` with `value` and raw `data`. If the call fails, revert with its exact returndata. A revert rolls back the nonce update.

#### `0x02` — `REKEY`

```text
[0]           op = 0x02
[1]           rawMask
[2..6]        newEpoch    u32
[6..102]      cfg         96 bytes
[102..]       sig_lo || sig_hi
```

1. Verify both signatures under the current key configuration using `μ_REKEY` with `account = address(this)`.
2. Require `newEpoch > currentEpoch` and validate `cfg` under the configuration rules below. Epoch gaps are allowed.
3. Write the four new key entries. Write slot `4` as `(uint256(storedNonce) << 32) | uint256(newEpoch)`, preserving the nonce and clearing the active cache.

A higher-epoch rotation can reconcile branches if both branches accept the two signing slots and the proposed configuration. Its epoch must exceed both current epochs.

#### `0x03` — `CALLREKEY`

```text
[0]               op = 0x03
[1]               rawMask
[2..6]            nonce       u32
[6..14]           validUntil  u64
[14..34]          to          address
[34..50]          value       u128, in wei
[50..52]          dataLen     u16
[52..52+L]        data
[52+L..56+L]      newEpoch    u32
[56+L..152+L]     cfg         96 bytes
[152+L..]         sig_lo || sig_hi
```

1. Require `1 <= chainid() <= u64::MAX`. Verify both signatures under the current key configuration using `μ_CALLREKEY` with `homeChainId = chainid()` and `account = address(this)`.
2. Require `nonce == storedNonce`, `nonce != u32::MAX`, and `newEpoch > currentEpoch`. Validate `cfg`.
3. Before any external call, write the four new key entries and set slot `4` to `(uint256(nonce + 1) << 32) | uint256(newEpoch)`. This increments the nonce, sets the epoch, and clears the active cache.
4. If `validUntil != 0`, require `block.timestamp <= validUntil`. Call `to` with `value` and raw `data`. If it fails, revert with its exact returndata. A revert rolls back the rotation and nonce update.

#### `0x04` — `CARRY`

```text
[0]               op = 0x04
[1]               rawMask
[2..6]            nonce       u32, home-chain field
[6..14]           validUntil  u64, home-chain field
[14..34]          to          address, home-chain field
[34..50]          value       u128, home-chain field
[50..52]          dataLen     u16
[52..52+L]        data
[52+L..56+L]      newEpoch    u32
[56+L..152+L]     cfg         96 bytes
[152+L..160+L]    homeChainId u64
[160+L..]         sig_lo || sig_hi
```

1. Require `msg.value == 0`, `homeChainId != 0`, and `homeChainId != chainid()`.
2. Verify both signatures under the destination's current key configuration using `μ_CALLREKEY` with the supplied `homeChainId` and `account = address(this)`.
3. Require `newEpoch > currentEpoch` and validate `cfg`. Write all four new key entries. Set slot `4` to `(uint256(storedNonce) << 32) | uint256(newEpoch)`, preserving the destination nonce and clearing its active cache.

The destination uses the home-chain nonce and expiry only as signed fields and performs no external spend. A relayer can convert `CALLREKEY` to `CARRY` by changing byte `0` to `0x04` and inserting `u64_be(homeChainId)` immediately before `sig_lo`. The signed fields stay the same. A shortened signature requires a compatible active cache on the destination. A full-path encoding uses a clear cache bit and carries both complete paths.

#### `0x05` — `ACTIVATE_CACHE`

```text
[0]           op = 0x05
[1..21]       cacheAddr   address
```

1. Require `calldatasize() == 21` and `msg.value == 0`.
2. Read the cache contract's runtime code size and require at least two bytes. Require byte `0` to be `0x00` (`STOP`). A call to the data contract executes `STOP`, ending successfully with empty returndata. Byte `1` is the cache depth `t`.
3. Require `4 <= t <= 8`, `t > activeT`, and exact runtime code length `2 + 4 * (1 << t) * n`. For this comparison only, treat `activeT` as `0` if `EXTCODEHASH` of the active `cacheAddr` differs from `cacheCodeHash`.
4. For each slot `s = 0..3`, read the `2^t` subtree roots from code offset `2 + s * (1 << t) * n`. Fold them using `XMSS_NODE` from output height `h - t + 1` through `h`. At each height use the slot's current key tag, `instance = 0`, and the corresponding parent index. Require the resulting root to equal the slot's current root.
5. Set `activeT = t`, `cacheAddr` to the supplied address, and `cacheCodeHash = EXTCODEHASH(cacheAddr)`, preserving `nonce` and `epoch`.

The supplied address need not come from `PorsS1XmssCache`, and a leading `STOP` does not make its code permanent. Init code can `DELEGATECALL` a helper that executes `SELFDESTRUCT` and still return a valid runtime. The contract is then deleted at the end of that transaction (EIP-6780), after which `CREATE2` can place different code at the same address. The code-hash check in §12.2 prevents replaced code from authenticating signatures.

#### Configuration Validation

The constructor and operations `0x02`, `0x03`, and `0x04` MUST require the following for `cfg`, in slot order.

1. Each `root_i[20]` is nonzero.
2. For `paramId = 3`, each root's last four bytes are zero.
3. Each `keyTag_i` is nonzero and `(keyTag_i & 3) == i`.
4. For distinct slots, the roots are pairwise distinct and the key tags are pairwise distinct.

The account checks the new configuration and epoch. Wallet software enforces generation increases for replaced keys under §4.2. Slots that keep the same key may retain the existing root and key tag.

### 12.4 EVM XMSS Cache Format and Lookup

`PorsS1XmssCache` deploys immutable data contracts via `CREATE2` with `salt = bytes32(0)`. The creation code starts with a 10-byte prefix and is followed by the runtime bytes.

```text
0x61 || u16_be(runtimeLen) || 0x80600a5f395ff3 ||
0x00 || u8(t) || nodes[4 * 2^t * n]
```

`runtimeLen = 2 + 4 * 2^t * n`, at most `20,482 B` within the `24,576 B` EIP-170 limit. The nodes are grouped by ascending slot, then ascending subtree-root index at height `h - t`. Activation authenticates this data against the current configuration. For a signature with the cache bit set, climb `wireLevels = h - activeT` levels and compare the result with the `n` bytes at

```text
codeOffset = 2 + ((slot << activeT) + (leaf >> wireLevels)) * n
```

## 13. Occupancy Model and Signature Budget

### 13.1 Scope of the Model

For an independently sampled uniform digest and a fixed set `U` of exposed PORS indices, write `M = 2^H` and `u = |U|`. The probability that the tail is zero and all `k` sampled indices are distinct and in `U` is `2^-z * (u)_k / M^k`, where `(u)_k` is the falling factorial and is zero for `u < k`. Conditional on distinctness, the set coverage factor is `C(u,k) / C(M,k)`. The model uses that factor, takes zero credit for the Octopus cap, and bounds `u` by `min(r*k, M)` for `r` exposures at the selected instance.

In the occupancy model, `Q` independently sampled signing leaves and an independent trial leaf give `r ~ Bin(Q, 2^-h)`. Averaging the fixed-set coverage bound gives the model quantity `ε_PORS(Q)`. This calculation assumes independent sampling. The accompanying paper addresses adaptive, interleaved signing in the classical ROM.

```text
B ~ Bin(Q, 2^-h)
R = min(Q, 64)    // summation cutoff, local to this equation

ε_PORS(Q) =
  2^-z * sum_{r=1}^{R} Pr[B = r] * C(min(r*k, 2^H), k) / C(2^H, k)
  + 2^-z * Pr[B > R]
```

Here `C(a,k) = 0` for `a < k`. The occupancy-averaged coverage bound is nondecreasing in `Q` because binomial occupancy is stochastically increasing and the charged coverage is nondecreasing in `r`. The model reports `min(8n, -log2(ε_PORS(Q)))` as its capped classical bit figure. The Grover heuristic halves that unrounded, capped figure as a generic-search convention.

The accompanying paper presents author-checked single-user and multi-user classical ROM reductions. Independent peer review remains pending. Full QROM EUF-CMA security remains open. The paper is not included in this repository. The 16 B randomizer is 128 bits. The paper reports a 128-bit limit for the individual message-query term and a 129.00-bit ceiling for the single-user interleaved coefficient under the combined public-query budget. Account slots share `P` and bind different key tags in addressed domains. Layout v1 `H_msg` binds key context indirectly through `μ`. The tables in §13.3 present occupancy-model estimates.

At a fixed PORS instance, every successful deterministic signing operation opens the same WOTS+C signature on the same PORS root. In `d = 2`, the top WOTS+C target is likewise fixed for each bottom tree.

### 13.2 Lifetime Signature Budget

The signer or application MUST enforce the normative lifetime budget `Q` for each key context. The profile sets the limit `Q_max`. The reference signing routine keeps no usage record, and the on-chain account has no lifetime counter. All devices, chains, replicas, and restored backups share one budget.

Before every signing attempt, the signer or application MUST atomically charge one unit to a durable record for the key. Failed attempts, retries, concurrent invocations, and re-signing the same action each cost one unit. The charge stands even if delivery is uncertain or the transaction is pending, dropped, reorged, withheld, or never broadcast. Once `Q_max` units have been charged, no further attempt is permitted.

Re-sending a stored, byte-identical signature on the same message costs nothing. A `CARRY` relay or a cache re-encoding that reuses the stored opening requires no new signing attempt. The security analysis counts distinct emitted transcripts. Charging per attempt is conservative because a failed attempt can emit nothing and deterministic re-signing can repeat a transcript.

Initiate rotation before reaching `Q_max` so the old key can still authorize its replacement. Retire the key if prior consumption cannot be established after a restore. The `2×`, `4×`, and `8×` columns in §13.3 only estimate security degradation beyond `Q_max`. They grant no additional signing capacity.

### 13.3 Occupancy-Model Estimates

The occupancy calculation uses exact integer and rational quantities with a 55-digit logarithm evaluation. The entries are rounded to two decimals after capping and, for the Grover heuristic, after halving the unrounded capped value. Parentheses in the `1×` column show the uncapped classical model value when it exceeds the cap.

**Classical model / Grover heuristic, in bits.** Each multiplier applies to the profile's `Q_max`. `E[ctrF]` and `E[ctrW]` are expected untruncated trials, including the successful trial, rounded to the nearest integer. The expected zero-based counter is one less.

| Profile | `h` (`Q_max`) | `(H,k,z)` | `1×` | `2×` | `4×` | `8×` | `E[ctrF]` | `E[ctrW]` |
|---|---|---|---|---|---|---|---:|---:|
| **`S1-20-160-V2`** (Layout v1 ID `8`) | `15` (2,048) | `(18,11,2)` | **160.00 / 80.00** (160.95) | **157.45 / 78.72** | **153.50 / 76.75** | **149.00 / 74.50** | 2,013,599 | 166,375 |
| `S1-20-160` (Layout v1 ID `1`) | `15` (2,048) | `(16,12,14)` | 160.00 / 80.00 (160.47) | 156.75 / 78.37 | 152.55 / 76.28 | 147.77 / 73.89 | 296,222 | 340,022 |
| `S1-20-134` (Layout v1 ID `2`) | `14` (4,096) | `(16,10,14)` | 134.21 / 67.10 | 130.00 / 65.00 | 125.18 / 62.59 | 119.63 / 59.81 | 1,577,516 | 340,022 |
| `S1-16-128` (Layout v1 ID `3`) | `14` (4,096) | `(16,10,14)` | 128.00 / 64.00 (134.21) | 128.00 / 64.00 | 125.18 / 62.59 | 119.63 / 59.81 | 1,577,516 | 144,026 |
| **`S1-20-160-V2-D2`** (Layout v2 ID `9`) | `14+6` (65,536) | `(15,15,4)` | **160.00 / 80.00** (162.76) | **158.41 / 79.20** | **153.49 / 76.75** | **147.89 / 73.95** | 117,097 | 235 |
| **`S1-20-160-V2-D2C`** (Layout v2 ID `10`) | `13+7` (65,536) | `(16,13,6)` | **160.00 / 80.00** (161.77) | **157.83 / 78.92** | **153.39 / 76.70** | **148.34 / 74.17** | 127,581 | 235 |
| `S1-20-160-D2` (Layout v2 ID `8`) | `12+8` (65,536) | `(16,12,14)` | 160.00 / 80.00 (160.47) | 156.75 / 78.37 | 152.55 / 76.28 | 147.77 / 73.89 | 296,222 | 340,022 |

**Classical model / Grover heuristic, in bits, conditional on `r` openings at one leaf.** This table uses the coverage charge before averaging over the occupancy distribution.

| Profile | `r = 1` | `r = 2` | `r = 4` | `r = 8` | `r = 16` |
|---|---|---|---|---|---|
| `S1-20-160-V2` | 160.00 / 80.00 | 155.32 / 77.66 | 141.91 / 70.96 | 129.89 / 64.94 | 118.41 / 59.20 |
| `S1-20-160` | 160.00 / 80.00 | 155.80 / 77.90 | 141.14 / 70.57 | 128.01 / 64.01 | 115.49 / 57.74 |
| `S1-16-128` | 128.00 / 64.00 | 128.00 / 64.00 | 122.55 / 61.27 | 111.63 / 55.81 | 101.19 / 50.60 |
| `S1-20-160-V2-D2` | 160.00 / 80.00 | 160.00 / 80.00 | 143.15 / 71.57 | 126.71 / 63.35 | 111.04 / 55.52 |
| `S1-20-160-V2-D2C` | 160.00 / 80.00 | 158.15 / 79.08 | 142.25 / 71.13 | 128.02 / 64.01 | 114.44 / 57.22 |

### 13.4 Counter Exhaustion Model

For independently sampled `ctrF` trials with trial success probability `p_F`, exhaustion is `(1 - p_F)^(2^32) <= exp(-2^32 * p_F)`, about `exp(-2133)` for the flagship profile. A trial succeeds if it passes the tail, distinctness, and Octopus-cap checks.

For independently sampled `ctrW` trials, let `p_W` be the probability that a digest passes the profile’s WOTS+C digit checks in §8.1. Exhaustion is `(1 - p_W)^(2^24) <= exp(-2^24 * p_W)`. For Layout v1 ID `8` and Layout v2 ID `11`, the modeled per-instance exhaustion is approximately `1.6056e-44`. The corresponding union bound over `2^15` instances is approximately `5.26e-40`. For Layout v2 IDs `9` and `10`, the upper bound is `< 1e-30800` per layer and `< 2e-30800` for either layer of a signature.

## 14. EVM Compiler Pins, Runtime Sizes, and Gas

### 14.1 Compiler and Bytecode Identity

The EVM reference build uses `solc 0.8.28`, `via_ir = false`, `optimizer = true`, `optimizer_runs = 10000`, `bytecode_hash = "none"`, and `cbor_metadata = false`.

The Prague and Osaka builds MUST produce byte-identical runtime bytecode and MUST contain zero `CLZ` (`0x1e`) opcodes. The reference check is `contracts/check_runtime.py`. Cross-chain `CREATE2` address equality additionally requires the deployment inputs in §4.1.

### 14.2 Runtime Sizes

These sizes apply to the pinned Prague and Osaka builds.

| Contract | Runtime bytes | EIP-170 limit | Remaining bytes |
|---|---:|---:|---:|
| `PorsS1Account` | 9,808 | 24,576 | 14,768 |
| `PorsS1Factory` | 10,340 | 24,576 | 14,236 |
| `PorsS1XmssCache` | 229 | 24,576 | 24,347 |

Measured `PorsS1Account` deployment uses `2,268,497` gas on both forks. The `229 B` runtime belongs to the cache deployer. Its deployed data contracts use the format in §12.4.

### 14.3 Measured Receipts and Pricing Scenarios

The `S1-20-160-V2` Anvil fixture receipt gas matched on Prague and Osaka. The `CALL` fixtures carry a 6-byte action payload and have `m_auth = 121` per signer. USD figures use `3 gwei` and `$3,000/ETH`.

Let `N` be total calldata bytes, `NZ` nonzero bytes, `Z` zero bytes, `T = 4*NZ + Z`, and `E` the traced execution gas. The fixture charge under the EIP-7623 model is `21,000 + max(4T + E, 10T)`. The final two columns are pricing scenarios for uniform `64 gas/B` and for a `9,000`-gas frame with that byte price.

| Workload | Calldata bytes (`NZ / Z`) | Trace `E` | `6T - E` | Measured receipt gas | `21k + 64N` scenario | `9k + 64N` frame scenario |
|---|---:|---:|---:|---:|---:|---:|
| `0x01 CALL`, `t=0` | 7,064 (7,036 / 28) | 148,213 | +20,819 | **302,720** ($2.72) | 473,096 | 461,096 |
| `0x01 CALL`, `t=4` | 6,904 (6,876 / 28) | 152,390 | +12,802 | **296,320** ($2.67) | 462,856 | 450,856 |
| `0x01 CALL`, `t=6` | 6,824 (6,796 / 28) | 151,834 | +11,438 | **293,120** ($2.64) | 457,736 | 445,736 |
| `0x01 CALL`, `t=8` | 6,744 (6,716 / 28) | 151,278 | +10,074 | **289,920** ($2.61) | 452,616 | 440,616 |
| `0x02 REKEY`, `t=0` | 7,068 (7,025 / 43) | 155,924 | +12,934 | **302,430** ($2.72) | 473,352 | 461,352 |
| `0x03 CALLREKEY`, `t=0` | 7,164 (7,102 / 62) | 165,191 | +5,629 | **305,700** ($2.75) | 479,496 | 467,496 |
| `0x04 CARRY`, `t=0` | 7,172 (7,103 / 69) | 155,704 | +15,182 | **305,810** ($2.75) | 480,008 | 468,008 |

All seven signed fixtures are EIP-7623 floor-bound. With a 6-byte action payload, the measured `CALL` fixtures already use the registered proof cap for both signatures at every listed depth. `CALLREKEY` and `CARRY` also use the cap for both signatures. Holding its zero-byte count fixed, a full-path `REKEY` at the cap would add `40 B` to the measured `7,068 B` envelope and have a projected calldata floor of `304,030` gas.

## 15. Conformance and Test Vectors

### 15.1 Conformance Tiers

An implementation claiming conformance MUST declare its suite and tier, meet the applicable normative rules, and pass the corresponding vectors.

1. **Core EVM and Layout v1 (`PORS-S1-L1-KECCAK`).** Implement IDs `1`, `2`, `3`, and `8`, all five account operations, and authenticated cache depths `4..8`.
   - Positive vectors MUST cover `CALL`, `REKEY`, `CALLREKEY`, `CARRY`, `ACTIVATE_CACHE`, cached `CALL` at depths `4`, `6`, and `8`, and cached rotations for `0x02`–`0x04`. Include full-path and compatible shortened-path `CALLREKEY` to `CARRY` conversion. ID `8` signer vectors MUST use the `SK_PORS_BATCH` derivation in §7.1.
   - `μ` rate-boundary vectors MUST exercise both sides of each applicable two-block to three-block transition, using the following byte lengths.

     | Operation | `n = 20` | `n = 16` |
     |---|---:|---:|
     | `CALL` | `117 / 118 B` | `121 / 122 B` |
     | `CALLREKEY` | `9 / 10 B` | `13 / 14 B` |
     | `CARRY` | `9 / 10 B` | `13 / 14 B` |

   - Negative vectors MUST cover a nonzero tail, duplicate PORS indices, `m_auth > m_max`, wrong WOTS+C sum, a WOTS+C digit vector exceeding the registered top-digit cap, short or trailing bytes, wrong chain ID, `CALL` and `CALLREKEY` at `u32::MAX`, non-increasing epoch, and malformed configurations. Configuration cases include a zero root, a zero key tag, a slot mismatch, duplicate roots or tags, and invalid `n = 16` padding. Envelope and cache cases include invalid masks, reserved mask bits, cache mode without an active cache, an incompatible shortened path, `CARRY` on its home chain or with `homeChainId = 0`, and non-increasing cache depth or corrupt cache data.
2. **Research Layout v1.** Implement the declared IDs from `{4, 5, 6, 7}` and verify cross-profile digest extraction, including the `H ∈ {14, 15, 16}` strides.
3. **Standalone Layout v2 (`PORS-S1-L2-SHA256`).** Implement `B0`, compact addressing, the applicable `CALL` and `REKEY` encodings, full-path signatures for `d = 1` (IDs `1`, `5`, `11`) and `d = 2` (IDs `8`, `9`, `10`), and root-authenticated cache restore. Cache restore vectors MUST cover valid stored levels, a header-only cache, invalid headers or lengths, and node tampering.

### 15.2 Reference Coverage and Pending Alignments

`vectors/pors_s1_v2_kats.json` contains the v2 Solidity/Rust fixtures generated by the Rust reference and exercised by the Solidity v2 tests. The older `vectors/kat_cross_lang.json` covers primitive hashing and Layout v1 `CALL` and `REKEY` for IDs `1`, `2`, and `3`, together with malformed rotation configurations. The older manifest and its Python verification script provide legacy cross-language coverage. [`PorsS1CacheCodePin.t.sol`](contracts/test/PorsS1CacheCodePin.t.sol) covers rejection of replaced and destroyed cache code, and re-activation at a lower depth after the active cache is destroyed.

The current Rust reference rejects `nonce == u32::MAX` in both `CALL` verification paths and supports cached `REKEY`, `CALLREKEY`, and `CARRY` verification under §12.3. The current `vectors/pors_s1_v2_kats.json` fixtures exercise Layout v1 ID `8`.

- **Swift — VERIFIED against the current Layout v1 fixtures.** `swift test` passed 23/23 tests, including ID `8` signing parity. `pytest` passed 29/29 benchmark ingestion and validation tests.
- **Portable ISO C99 — VERIFIED against the current Layout v1 fixtures.** `reference_c/` covers IDs `1`, `2`, `3`, and `8`. The `-O2` and ASan/UBSan builds each passed 1,105/1,105 checks.

Layout v2 D2 and D2C remain in Rust `offchain-v2-bench`. The 20 verified PORS-S1 configuration runs on a physical iPhone 15 Pro (D83AP) used iOS 27.3, 30 measured iterations after 3 warmups per run, and nominal thermal state at both start and end. [BENCHMARKS.md](BENCHMARKS.md) reports the separate SLH-DSA-SHA2-128s baseline. Full cross-language wire conformance remains pending, including expansion of the manifest with the applicable v2 account operations and the `μ` boundaries in §15.1.

## 16. Informative Appendix A — Dual-Lane Extension

Dual-Lane is an unimplemented extension. The implemented profiles fix the lane to `0x00`. A future extension could combine the daily lane with a control lane under one account slot root.

```text
slot_root = Trunc_n(Keccak256(
  P[20] || ADRS_TOP[22] || daily_root[n] || control_root[n]
))
```

In this illustration, `ADRS_TOP` uses domain `0x07`, lane `0`, the slot's `paramId` and `keyTag`, and zeros elsewhere. The illustrative `d = 0` control-lane shape with `H = 20`, `k = 14`, and `z = 18` requires 298 output bits and a separately specified digest expansion and analysis. A possible wire format prefixes a lane byte and appends the other lane's root. A future revision would specify rotation authorization for the control lane and define its own conformance vectors.

## 17. Informative Appendix B — EVM Implementation Notes

The reference verifier uses the following implementation techniques. Conforming implementations may choose their own algorithms and internal layouts while preserving wire acceptance and state transitions.

- **Signer mask decoding.** After masking off the cache bit, the EVM implementation uses `pair = (0x000e0dc009804000 >> (4 * slotMask)) & 0x0F`. A zero `pair` causes a revert. Otherwise `s0 = pair & 3` and `s1 = pair >> 2`.
- **SWAR rank sort.** For the flagship profile, `selectIndicesV2` packs eleven 18-bit indices into 20-bit lanes with a guard bit and ranks them using parallel borrowless subtraction. The planner checks strict ascending order.
- **Depth-first Octopus traversal.** The reference planner computes per-level offsets using `bit_length(x_i ^ x_{i+1})`. This lets the verifier traverse depth-first while consuming the authentication nodes in the canonical positions defined by §7.3.
- **WOTS+C dispatch.** The account selects the chain suffix from each validated digit and applies the remaining steps through step `62`. Section 14 gives the measured execution gas and runtime sizes.
