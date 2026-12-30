# PORS-S1 Rust reference

This crate implements the eight single-layer Layout v1 profiles in
[SPEC.md](../SPEC.md#31-layout-v1-registry). It exposes seeded key generation,
standalone CALL, REKEY and CALLREKEY signatures, and two-of-four calldata
encoding and verification, including CARRY and cached envelopes. The envelope verifiers return
the decoded operation after checking both signatures and the supplied account
state. The optional Dual-Lane format uses a separate control profile.

Run from this directory:

```sh
cargo test --offline --release
cargo clippy --offline --all-targets -- -D warnings
cargo run --offline --release -- --bench
cargo run --offline --release -- --gen-kats target/pors-s1-kats-1.json 1
cargo run --offline --release -- --gen-kats target/pors-s1-kats-4.json 4
cmp ../vectors/pors_s1_kats.json target/pors-s1-kats-1.json
cmp ../vectors/pors_s1_kats.json target/pors-s1-kats-4.json
cargo test --offline --release generate_bad_rekey_kats -- --ignored --nocapture
```

The crate needs no registry packages. `keygen`, `sign_call`, and
`sign_rekey` run on the caller thread. Their `_with_workers` variants accept
`Workers::One` or `Workers::Four`. Four-worker runs use the caller and three
scoped threads for tree construction and both counter searches. Every search
returns the lowest accepted counter, so both modes produce identical signatures.

Benchmark rows report wall-clock microseconds, signature sizes, Keccak-256 calls,
and Keccak-f permutations. Keygen and signing use single samples. Verification
reports the median of 101 samples per profile, operation, and worker setting.
Keygen retains the XMSS tree, signing builds the selected PORS tree, and
verification consumes the serialized signature. Birth-salt derivation and the
cross-mode signature comparison run outside the timed operations.

## Reference conventions

- The `paramId` values are `1`, `2`, and `3` for S1-20-160, S1-20-134, and
  S1-16-128, respectively. IDs `4`, `5`, `6`, and `7` identify S1-20-160-STARK,
  S1-20-160-BALANCED, S1-20-160L-FAST, and S1-20-160L-TIGHT. ID `8` identifies
  S1-20-160-V2. All eight profiles use lane, layer, and tree zero.
- For `PRF_R`, the suffix after `sk_seed(32) || P || ADRS` is the action's `MU_CALL`,
  `MU_REKEY` or `MU_CALLREKEY` domain byte, the `n`-byte root, and the action fields
  that follow `R` in [SPEC §6.1](../SPEC.md#61-message-digest-μ). The first 16 digest
  bytes make `R`. Repeated signing with the same key and action is deterministic.
- Message hashing uses the `n`-byte root. A 16-byte root occupies the high
  16 bytes of its 20-byte configuration slot, followed by four zero bytes.
  The entire 96-byte configuration is hashed into `μ_REKEY`.
- `H_msg` uses the all-zero `ADRS{0x00}` from [SPEC §5.2](../SPEC.md#52-hash-domains-and-preimages).
  The key tag and parameter ID are carried by the address in `μ`.

The original KAT JSON contains CALL and REKEY calldata for IDs 1–3, with
public test seeds for signing slots 0 and 3. Other current slot roots are
deterministic fixture values.

The `generate_bad_rekey_kats` test writes [four signed REKEY cases](../vectors/pors_s1_bad_rekey_kats.json)
with the current and proposed configurations, expected error, and complete
calldata. Each case lists the byte lengths of the signatures from slots 0 and 3
in wire order. The generator verifies each signature over the malformed
configuration and checks that Rust rejects the envelope with `InvalidConfig`.
Duplicate key tags necessarily share the same slot parity. The separate parity
case uses a unique key tag.

## Apple M1 Pro benchmark

Measured on 2026-12-28 with macOS 27.3 (arm64), Rust 1.100.1, and the
release `--bench` command above. The host has six performance cores and two
efficiency cores. Keygen and signing timings are single samples from the original
run. Verification timings are medians from a fresh release run. Timing cells are
in 1c / 4c order, where 1c and 4c are the worker counts used for keygen and
signing. Both verification columns measure serial verification of the signatures
produced by each worker setting.

| Profile | S | Keygen (ms) | Sign CALL (ms) | Sign REKEY (ms) | Verify CALL (µs) | Verify REKEY (µs) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| S1-20-160 | 1210 | 13073.350541 / 3369.646042 | 183.986209 / 49.256375 | 88.494958 / 25.088083 | 150.375 / 160.166 | 154.667 / 159.333 |
| S1-20-134 | 1210 | 6602.577875 / 1703.541500 | 476.365125 / 128.154459 | 514.657083 / 134.481208 | 147.166 / 145.458 | 147.292 / 147.084 |
| S1-16-128 | 1000 | 5332.840458 / 1465.621417 | 57.746708 / 16.340291 | 207.377500 / 54.764000 | 121.167 / 121.042 | 120.875 / 120.958 |
| S1-20-160-STARK | 1243 | 13619.386375 / 3351.292750 | 400.131750 / 106.133334 | 207.172709 / 57.941125 | 150.416 / 141.250 | 142.500 / 142.541 |
| S1-20-160-BALANCED | 1250 | 28411.469500 / 9077.054000 | 1526.492000 / 442.008417 | 165.998583 / 87.931334 | 147.000 / 149.083 | 151.667 / 147.291 |
| S1-20-160L-FAST | 1255 | 34402.146750 / 11331.439125 | 2377.333708 / 1084.534833 | 977.961625 / 368.221708 | 143.250 / 143.458 | 143.167 / 143.084 |
| S1-20-160L-TIGHT | 1241 | 34164.159583 / 13024.405083 | 511.437958 / 147.076417 | 306.402875 / 119.087291 | 143.084 / 143.084 | 142.958 / 143.042 |

Signature sizes and the permutation counts for keygen and verification matched
across modes. Parallel signing can evaluate counters beyond the winning value,
so its measured permutation counts can vary with thread scheduling.

| Profile | Signature bytes (CALL / REKEY) | Keygen Keccak-f | Sign CALL Keccak-f (1c / 4c) | Sign REKEY Keccak-f (1c / 4c) | Verify CALL Keccak-f | Verify REKEY Keccak-f |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| S1-20-160 | 3723 / 3703 | 56,819,711 | 788,899 / 789,036 | 383,485 / 383,778 | 669 | 668 |
| S1-20-134 | 3123 / 3123 | 28,409,855 | 2,113,662 / 2,113,845 | 2,268,423 / 2,268,621 | 637 | 637 |
| S1-16-128 | 2455 / 2439 | 23,134,207 | 245,218 / 245,321 | 878,190 / 878,209 | 532 | 531 |
| S1-20-160-STARK | 3563 / 3683 | 56,819,711 | 1,671,379 / 1,671,462 | 919,270 / 919,740 | 628 | 634 |
| S1-20-160-BALANCED | 3783 / 3783 | 113,639,423 | 4,481,545 / 4,481,585 | 659,415 / 659,624 | 634 | 634 |
| S1-20-160L-FAST | 3903 / 3883 | 113,639,423 | 9,351,211 / 9,351,288 | 3,877,384 / 3,877,487 | 637 | 636 |
| S1-20-160L-TIGHT | 3703 / 3683 | 113,639,423 | 1,720,297 / 1,720,520 | 951,481 / 951,481 | 637 | 636 |
