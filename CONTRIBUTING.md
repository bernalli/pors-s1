<!-- SPDX-License-Identifier: MIT -->

# Contributing to PORS-S1

PORS-S1 is unaudited research code. Keep changes small, reproducible, and consistent with the normative specification. Use the private channel in the security policy for vulnerability reports. [Specification](SPEC.md) · [Security policy](SECURITY.md)

## Ground rules

- Update the specification, affected implementations, and applicable vectors in the same pull request when changing wire encodings, hash inputs, domain tags, or acceptance rules.
- Keep the Rust reference crate dependency-free and retain `#![forbid(unsafe_code)]`. Test hash implementations against published known answers.
- Add rejection tests for new acceptance rules. Name the layout, hash suite, and profile ID when a change affects protocol behavior. [Conformance tiers](SPEC.md#151-conformance-tiers)
- Use the existing public fixture seeds. Keep credentials, private keys, personal data, and machine-specific paths out of the repository.

## Required checks

Run the commands below from the repository root. Install Rust 1.88 or later with `rustfmt` and Clippy, Foundry with Prague and Osaka support, `solc 0.8.28`, Python 3.10 or later with the workflow's test dependencies, GNU Make, and a C99 compiler with AddressSanitizer and UndefinedBehaviorSanitizer. Swift checks require macOS and an installed Swift toolchain. See the workflow for CI toolchain pins. Once toolchains and dependencies are installed, the checks run offline. Anvil requires a local loopback port. [CI workflow](.github/workflows/pors-s1-ci.yml)

```sh
make check
python3 scripts/render_benchmarks_md.py --check
```

The promoted root `make check` runs Python, Rust reference and off-chain, C99, Solidity, both Anvil runners, and hygiene checks. It also runs Swift tests and a release build on macOS. To inspect the target commands, run `make -n check hygiene bench-check`.

### Layout v1 reference and account fixtures

The Rust quickstart uses public fixture data to sign and verify standalone `CALL` and `REKEY` with `S1-16-128`, Layout v1 ID `3`. It also checks that changing the signed `CALL` invalidates the signature. [Quickstart source](rust/examples/quickstart.rs)

```sh
(cd rust && cargo run --offline --release --locked --example quickstart)
make test-rust
```

`--gen-kats` covers legacy Layout v1 IDs `1`, `2`, and `3`. Its one- and four-worker outputs must match the same checked-in fixture. `--gen-v2-kats` produces the **Layout v1 ID `8`** flagship account fixtures, including full and cached `CALL` and the rotation envelopes used by the Solidity tests. These fixtures use `S = 1,215`, `short_chains = 2`, `top_digit_cap = 3`, and `SkPorsBatch` for signer secret derivation. Check the three-versus-four top-digit boundary, the `32..63` digit range on both short chains, and byte-for-byte regeneration of the batch-derived fixtures. The `--gen-extensions-kats` command produces the legacy account extension fixture in format `pors-s1-extensions-v1`. Run the following comparisons when changing fixture generation or the covered signing and verification paths.

```sh
(
  set -e
  cd rust
  mkdir -p target

  cargo run --offline --release --locked -- --gen-kats target/pors-s1-kats-1.json 1
  cargo run --offline --release --locked -- --gen-kats target/pors-s1-kats-4.json 4
  cmp ../vectors/pors_s1_kats.json target/pors-s1-kats-1.json
  cmp ../vectors/pors_s1_kats.json target/pors-s1-kats-4.json

  cargo run --offline --release --locked -- --gen-v2-kats target/pors-s1-v2-kats.json
  cmp ../vectors/pors_s1_v2_kats.json target/pors-s1-v2-kats.json

  cargo run --offline --release --locked -- --gen-extensions-kats target/pors-s1-extensions-kats.json
  cmp ../vectors/pors_s1_extensions_kats.json target/pors-s1-extensions-kats.json

  cargo test --offline --release --locked generate_bad_rekey_kats -- --ignored --nocapture
  git diff --exit-code -- ../vectors/pors_s1_bad_rekey_kats.json
)
```

For intentional fixture changes, regenerate and review the checked-in bytes in the same pull request. The legacy cross-language check consumes the manifest in `vectors/`. Run it on macOS with Rust, Swift, and Foundry installed.

```sh
python3 scripts/verify_cross_lang_kats.py --check --offline
```

### Standalone Layout v2

Use the standalone target for the SHA-256 suite. It checks the Rust crate with Clippy and runs release tests covering single-layer and two-layer profiles, including D2 and D2C, and authenticated cache restore.

```sh
make test-offchain-v2
```

For changes in the older SHA-256 or BLAKE3 benchmark crates, run `cargo test --offline --release --locked` and `cargo clippy --offline --locked --all-targets -- -D warnings` in the affected crate. For changes to the Swift package, run `make test-swift` on macOS.

### Active C99 and Swift implementations

The ISO C99 reference in `reference_c/` is verified for Layout v1 IDs `1`, `2`, `3`, and `8`, with 1,105/1,105 checks passing in each build (`-O2` and ASan/UBSan). [C99 reference](reference_c/README.md)

Portable ISO C99 conformance requires parity against the current Layout v1 vectors, including the ID `8` digit checks and batch-derived signer fixtures for any implementation that provides signing. [Conformance coverage](SPEC.md#152-reference-coverage-and-pending-alignments)

```sh
(cd reference_c && make test && make sanitize)
```

`make test-c99` runs the same checks from the root. CI tests both GCC and Clang. To select a compiler explicitly, pass `CC` on the Make command line, as in `make -C reference_c CC=clang test` and `make -C reference_c CC=clang sanitize`.

The Swift implementation in `iphone-pors-s1-bench/` is verified with 23/23 `swift test` and 29/29 `pytest` checks passing. Benchmarks were measured live on a physical iPhone 15 Pro (`D83AP`) running iOS 27.3.

### Prague and Osaka parity

Contract changes must pass Forge tests on both EVM targets. Build both artifact sets before checking bytecode and recording receipts.

```sh
(
  set -e
  cd contracts
  forge build --offline
  forge test --offline -vv
  FOUNDRY_CONFIG=foundry.osaka.toml forge build --offline
  FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline -vv
  python3 -B check_runtime.py
  python3 -B bench_anvil.py --no-build
  python3 -B bench_v2_anvil.py
)
```

`check_runtime.py` checks the two artifact sets for identical runtime bytecode, zero `CLZ` opcodes, and compliance with the 24,576-byte EIP-170 limit. Both Anvil scripts exercise Prague and Osaka. `bench_anvil.py` covers the legacy IDs and extension fixtures. `bench_v2_anvil.py` covers the ID `8` flagship, including cached calls, rotations, and cache activation. The promoted root target invokes both runners.

### Secret scan

Use Gitleaks 8.25 or later with the configuration at the repository root.

```sh
gitleaks dir . --config .gitleaks.toml
```

Limit allowlist entries to public test values and explain each new entry in the pull request.

## Benchmarks

### Timing

- Build in release mode. Run on an idle host on AC power with low-power mode disabled.
- Discard warm-up runs. For signing and verification, collect at least 30 samples per operation and configuration, and report median, p95, and sample count. Use a distinct message for each signing sample so the measurement includes variation in search length.
- Record the commit, exact command, CPU, OS, compiler, suite, profile, and worker count. Use the same host, settings, and sample count for comparisons.
- Preserve the sampling labels on historical results. The reference Rust `--bench` command is a smoke measurement with one key generation and signing sample per setting and a 101-sample verification median.

The Swift runner supports warm-up and repeated sampling.

```sh
(
  set -e
  cd iphone-pors-s1-bench
  swift build -c release
  .build/release/pors-s1-bench bench --warmup 3 --iterations 30 --json
)
```

For the C99 scalar verification benchmark, use `make -C reference_c bench CC=clang` from a fresh build. Record the compiler and flags, host, and mean CPU time over 10,000 calls. [Benchmark report](BENCHMARKS.md)

### Gas and size

Use receipts from `contracts/bench_v2_anvil.py` for Layout v1 ID `8` and from `contracts/bench_anvil.py` for legacy IDs. Both runners accept `--json-out`. Forge test gas is useful for execution diagnostics. Transaction receipts include intrinsic gas and the applicable calldata floor.

Report actual fixture calldata, per-signature caps, trace execution gas, receipt gas, and runtime bytes in their respective units. State the opcode, profile, cache depth, fork, and build revision. Label alternate gas schedules and price conversions as models. Include hash or permutation counts alongside timings where available. Regenerate the benchmark report from its tracked inputs and run the renderer's `--check` before submitting. [Benchmark report](BENCHMARKS.md)

## Commits and pull requests

Use Conventional Commits. Mark wire-format or verifier changes as breaking with `!` or a `BREAKING CHANGE:` footer. [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/)

```text
fix(contracts): reject duplicate key tags in REKEY
perf(rust): reuse the ADRS prefix during leaf hashing
docs(spec): clarify the Octopus node order
```

Keep each pull request to one topic. State what changed, why it changed, and which checks ran. Identify any skipped checks. Contributions are licensed under the MIT License. [License](LICENSE)
