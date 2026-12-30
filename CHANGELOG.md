# Changelog

All notable changes to PORS-S1 are documented in this file. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

PORS-S1 is a stateless, hash-based, post-quantum signature scheme. It combines
PORS+FP with an Octopus multiproof, WOTS+C one-time signatures, and one or two
XMSS layers. Layout v1 and the on-chain verifier use Keccak-256. Layout v2 is a
standalone SHA-256 suite. The older 22-byte-address SHA-256 variant and the
BLAKE3 variant are off-chain benchmarks.

This is unaudited research code. Do not use it to protect real funds. See the
[security policy](SECURITY.md) for invariants and known limitations.

### Added

#### Scheme and specification

- [Specification](SPEC.md) of the soundness analysis, 22-byte domain-separated
  address layout, randomized message hashing over raw action data, signature and
  calldata encoding, verifier check order, and 2-of-4 account rules for CALL and
  REKEY, plus cache activation, CALLREKEY and CARRY.
- [Parameter profiles](README.md#parameter-sets-and-security) for Layout v1
  and Layout v2. The account accepts Layout v1 IDs 1, 2, 3 and 8.

#### Security and cost analysis

- [Exact security calculations](scripts/pors_s1_security_dp.py) using dynamic
  programming and exact arithmetic for forgery bounds, Octopus proof size
  distributions, and WOTS+C target-sum probabilities.
- [Degradation analysis](analysis/06-t3-montecarlo-and-q-degradation.md) from
  0.5× to 8× the signature budget, with Monte Carlo occupancy checks.
- [Transaction cost and throughput arithmetic](scripts/pors_s1_dp.py),
  including calldata floor pricing.
- [Pareto v2 parameter explorer](scripts/pors_s1_pareto_v2.py) with a
  release benchmark driver, and [its results](analysis/10-pareto-v2-optimization-results.md).
  The three recommended v2 parameter sets are research candidates: the account
  contract does not implement them.
- Design notes on [calldata compression](analysis/07-eip7623-calldata-compression-brief.md),
  [mobile key generation and memory](analysis/08-mobile-keygen-coldpath-and-ram-brief.md),
  and [automatic rekeying](analysis/09-auto-rekey-and-device-bound-fastlane.md).
  See the [extension measurements](analysis/11-evm-calldata-and-auto-rekey.md)
  and the [unified V2 study](analysis/12-unified-v2-candidate.md).

#### Rust implementations

- [Reference crate](rust/README.md) with no external dependencies and no unsafe
  code, covering eight Layout v1 profiles. It provides seeded key generation, CALL and
  REKEY signing, 2-of-4 envelope encoding and verification, one- or four-worker
  execution with identical signatures, a benchmark runner, and a known-answer
  test generator. The optional Dual-Lane format is specified but not implemented.
- [V2 benchmark crate](offchain-v2-bench/) with Keccak-256 and SHA-256 paths.
- [SHA-256 benchmark crate](offchain-sha256-bench/README.md) with ARMv8 SHA2
  acceleration, a portable fallback, and cached or streaming key generation. It
  has no external dependencies and covers four profiles.
- [BLAKE3 benchmark crate](offchain-blake3-bench/README.md) with four-way NEON
  compression and a scalar fallback, compared against Keccak-256 and ARMv8
  SHA-256 on four profiles. It has no external Rust dependencies.

#### On-chain reference

- [Reference account](contracts/src/PorsS1Account.sol) in Solidity 0.8.28 for
  parameter IDs 1–3 and 8, verifying two of four keys per CALL, REKEY, CALLREKEY
  or CARRY, with a [CREATE2 factory](contracts/src/PorsS1Factory.sol) and
  [Forge tests](contracts/test/PorsS1.t.sol).
- [Runtime check](contracts/check_runtime.py) requiring identical Prague and
  Osaka bytecode, no `CLZ` opcode, and compliance with the EIP-170 size limit.
- [Legacy](contracts/bench_anvil.py) and [V2](contracts/bench_v2_anvil.py)
  Anvil benchmarks comparing transaction receipts on both forks.

#### Swift benchmarks

- [Swift package](iphone-pors-s1-bench/README.md) for macOS 14+ and iOS 17+,
  built with Swift tools 6.1 and no external packages. It provides a core
  library, a command-line runner, and a SwiftUI view, with CryptoKit SHA-256 and
  Swift Keccak-256 engines on five profiles.
- [Offline validator and comparison tool](scripts/ingest_iphone_bench.py) for
  iPhone benchmark JSON exports.

#### Test vectors and verification

- [CALL and REKEY vectors](vectors/pors_s1_kats.json) for parameter IDs 1–3, and
  [signed malformed REKEY vectors](vectors/pors_s1_bad_rekey_kats.json).
- [V2 vectors](vectors/pors_s1_v2_kats.json) and
  [extension fixtures](vectors/pors_s1_extensions_kats.json) for the
  [cache and automatic rekey tests](analysis/11-evm-calldata-and-auto-rekey.md).
- [Portable C99 reference](reference_c/) with known-answer tests and sanitizer builds.
- [Cross-language manifest](vectors/kat_cross_lang.json) and
  [offline verifier](scripts/verify_cross_lang_kats.py) checking Keccak-256,
  SHA-256, BLAKE3, and signature envelopes against the Rust, Solidity, and Swift
  code, as applicable to each. It reports unavailable toolchains as skipped
  checks and exits with a nonzero status.

#### Benchmarks, documentation, and CI

- [Benchmark report](BENCHMARKS.md) covering gas, sizes, timings, and security
  margins, generated by a [renderer](scripts/render_benchmarks_md.py) that can
  check the committed file byte for byte. The V2 release data includes the
  physical iPhone 15 Pro exports for the 20-run PORS-S1 matrix and its paired
  SLH-DSA-SHA2-128s baseline. The report renders both. [V2 release data](benchmarks/v2-release.json)
  · [Physical iPhone results](BENCHMARKS.md#physical-iphone)
- [Contribution guide](CONTRIBUTING.md) with required checks and the benchmark
  method.
- [Repository hygiene check](scripts/check_pors_s1_hygiene.py) for links,
  parameter tables, and accidental disclosure of local or personal data.
- [CI workflow](.github/workflows/pors-s1-ci.yml) running Python lint and
  tests, the hygiene and benchmark report checks, Rust tests and Clippy,
  CALL and REKEY vector reproduction, Prague and Osaka contract tests with runtime
  and gas parity, Swift tests, cross-language verification, C99 tests under GCC
  and Clang, and root `make check` on Linux and macOS.

### Security

- Pinned the authenticated XMSS cache code in the
  [reference account](contracts/src/PorsS1Account.sol). A cache contract deleted
  under EIP-6780 at the end of its creation transaction could be replaced through
  `CREATE2` with different nodes after activation. `ACTIVATE_CACHE` now stores
  `EXTCODEHASH(cacheAddr)` in storage slot 5, and every cached CALL, REKEY,
  CALLREKEY and CARRY requires a match. If the cache contract is destroyed,
  full-path signatures still verify and any valid cache depth can be activated.
  [State layout](SPEC.md#121-immutables-and-storage) ·
  [Tests](contracts/test/PorsS1CacheCodePin.t.sol)
- With the pin, the account runtime is 9,808 B (from 9,777 B), the factory runtime
  is 10,340 B (from 10,309 B), and account deployment uses 2,268,497 gas (from
  2,261,827). Activation at depths 4, 6 and 8 uses 67,050, 84,989 and 157,753 gas,
  an increase of 22,336 at each depth. Cached CALL execution rises by 2,224 gas,
  and signed-operation receipts are unchanged because they remain floor-bound.
  [Receipts](BENCHMARKS.md#keccak-v2-transaction-receipts)
