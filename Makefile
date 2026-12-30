# SPDX-License-Identifier: MIT
# Run make check from the repository root.
MAKEFLAGS += --no-print-directory
PYTHON ?= python3

.PHONY: check test-python test-rust test-offchain test-offchain-v2 test-c99 test-contracts test-swift hygiene bench-check clean

# test-rust rewrites a vector file that test-offchain and test-contracts read.
.NOTPARALLEL:

check: test-python test-rust test-offchain test-c99 test-contracts test-swift hygiene

test-python:
	ruff check --no-cache scripts contracts/bench_anvil.py contracts/bench_v2_anvil.py
	$(PYTHON) -m pytest -q scripts

test-rust:
	cd rust && cargo test --offline --release --locked
	cd rust && cargo run --offline --release --locked --example quickstart
	cd rust && cargo clippy --offline --locked --all-targets -- -D warnings
	cd rust && cargo fmt --check
	cd rust && mkdir -p target
	cd rust && cargo run --offline --release --locked -- --gen-kats target/pors-s1-kats-1.json 1
	cd rust && cargo run --offline --release --locked -- --gen-kats target/pors-s1-kats-4.json 4
	cd rust && cmp ../vectors/pors_s1_kats.json target/pors-s1-kats-1.json
	cd rust && cmp ../vectors/pors_s1_kats.json target/pors-s1-kats-4.json
	cd rust && cargo run --offline --release --locked -- --gen-v2-kats target/pors-s1-v2-kats.json
	cd rust && cmp ../vectors/pors_s1_v2_kats.json target/pors-s1-v2-kats.json
	cd rust && cargo run --offline --release --locked -- --gen-extensions-kats target/pors-s1-extensions-kats.json
	cd rust && cmp ../vectors/pors_s1_extensions_kats.json target/pors-s1-extensions-kats.json
	cd rust && cargo test --offline --release --locked generate_bad_rekey_kats -- --ignored --nocapture
	cd rust && git diff --exit-code -- ../vectors/pors_s1_bad_rekey_kats.json

# Include the non-test library. Outside aarch64 only tests use the lane selector.
test-offchain-v2:
	cd offchain-v2-bench && cargo fmt --check
	cd offchain-v2-bench && cargo clippy --offline --locked --all-targets -- -D warnings
	cd offchain-v2-bench && cargo test --offline --release --locked

test-offchain: test-offchain-v2
	cd offchain-sha256-bench && cargo test --offline --release --locked
	cd offchain-sha256-bench && cargo clippy --offline --locked --all-targets -- -D warnings
	cd offchain-blake3-bench && cargo test --offline --release --locked
	cd offchain-blake3-bench && cargo clippy --offline --locked --all-targets -- -D warnings

test-c99:
	$(MAKE) -C reference_c CC="$(CC)" test
	$(MAKE) -C reference_c CC="$(CC)" sanitize

test-contracts:
	cd contracts && forge build --offline
	cd contracts && forge test --offline -vv
	cd contracts && FOUNDRY_CONFIG=foundry.osaka.toml forge build --offline
	cd contracts && FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline -vv
	cd contracts && $(PYTHON) -B check_runtime.py
	cd contracts && $(PYTHON) -B -m unittest -v test_bench_anvil
	cd contracts && $(PYTHON) -B bench_anvil.py --no-build
	cd contracts && $(PYTHON) -B bench_v2_anvil.py

test-swift:
ifeq ($(shell uname -s),Darwin)
	cd iphone-pors-s1-bench && swift test
	cd iphone-pors-s1-bench && swift build -c release
endif

hygiene:
	$(PYTHON) scripts/check_pors_s1_hygiene.py
	$(PYTHON) scripts/render_benchmarks_md.py --check

bench-check:
	cd rust && cargo run --offline --release --locked -- --bench
ifeq ($(shell uname -s),Darwin)
	cd iphone-pors-s1-bench && swift build -c release
	cd iphone-pors-s1-bench && .build/release/pors-s1-bench bench --warmup 3 --iterations 30 --json
endif

clean:
	$(MAKE) -C reference_c clean
	rm -rf rust/target offchain-sha256-bench/target offchain-blake3-bench/target offchain-v2-bench/target
	rm -rf contracts/out contracts/out-osaka contracts/cache contracts/cache-osaka
	rm -rf iphone-pors-s1-bench/.build .pytest_cache scripts/__pycache__
