# PORS-S1 C99 reference

This implementation covers single-signature CALL, REKEY, CALLREKEY, and CARRY
for S1-20-160, S1-20-134, S1-16-128, and S1-20-160-V2.

The Keccak V2 profile matches the Rust reference in `rust/`. Its packed
WOTS+C digest uses 25 six-bit digits and two five-bit digits. The digest mask
sets `D_w[18] |= 0x02` and `D_w[19] |= 0x08`, placing the final two digits
in the range 32 through 63. Those chains use steps 32 through 62. The packed
sum is 1215, with at most three digits equal to 63. V1 chains use the full
base-64 digit range and start at step 0. S1-16-128 uses
`n=16, h=14, H=16, k=10, z=14, w=64, L=22, m_max=107, S=1000`.

V2 derives six 20-byte PORS secrets per 120-byte SHAKE256 output. The input
is the secret seed, public seed, and encoded `SkPorsBatch` address with
domain byte `0x14` and batch number `leaf / 6`. The slice at `leaf % 6`
belongs to that leaf. The final batch supplies four leaves. V1 derives
each PORS secret separately with Keccak-256. This C code does not implement
the off-chain SHA-256 D2 and D2C profiles. Their reference form is in the Rust
off-chain benchmark (`offchain-v2-bench/`), with a packed sum of 882, two short chains,
and a digest word mask of `0x0000_0208`. Earlier revisions of
`offchain-v2-bench` use a sum of 850 and no short chains.

Build and run from this directory.

```sh
make test
make sanitize
make bench
```

The test targets use C99, `-O2 -Wall -Wextra -Werror -Wpedantic`, and add
AddressSanitizer and UndefinedBehaviorSanitizer for `make sanitize`.
They compare seeded public keys, signatures, V2 cache payloads, and stripped
signatures byte for byte with the checked-in
[V1 vectors](../vectors/pors_s1_kats.json),
[Extensions auto-REKEY vectors](../vectors/pors_s1_extensions_kats.json), and
[V2 vectors](../vectors/pors_s1_v2_kats.json).
They also check [malformed REKEY](../vectors/pors_s1_bad_rekey_kats.json) and
[nonzero tail](../vectors/pors_s1_bad_tail_kats.json) rejection.
The benchmark reports mean CPU time per single-signature CALL verification.
Full tests include serial XMSS key generation and can take several minutes
with sanitizers enabled.

The [C API](pors_s1.h) takes a caller-supplied 32-byte secret seed and a public
seed from `pors_s1_derive_p`. Key generation retains the XMSS tree for signing.
Key generation returns `PORS_S1_WRONG_ROOT` if the computed root is all zero
and clears the output pointer on failure.
Call `pors_s1_keypair_free` to release it. Signature buffers of
`PORS_S1_MAX_SIGNATURE_LEN` bytes fit every supported profile.
Buffers and hash contexts that hold secrets are overwritten after use. This is
best effort: Keccak permutation scratch space, registers, and compiler
temporaries are not cleared, and the signer is not constant-time.

CALL accepts raw calldata and a 16-byte big-endian value. REKEY takes four
stored roots and their key tags. CALLREKEY and CARRY both use the
`PORS_S1_CALL_REKEY` domain and `action.call_rekey`, and require a non-zero
`call.chain_id`. For CARRY, set
`is_carry` and use the envelope's home chain ID as `call.chain_id`.
CALL and CALLREKEY require `nonce < UINT32_MAX`. CARRY accepts the full
32-bit nonce range. S1-16-128 stored roots occupy 20 bytes with four
zero padding bytes. Signatures use the compact `n`-byte node representation.
PORS indices and the authentication node count are derived from the signature
header and message. Leaf secrets follow ascending index order.

Use `pors_s1_export_cache` to obtain the ordered subtree roots for one key
at depth 4 through 8. `pors_s1_import_cache` checks them against the public
root and owns a copy. `pors_s1_strip_signature` authenticates a full signature
and returns the length of the prefix to pass to `pors_s1_verify_cached`.
For an account with four slots, import each slot's segment of
`(1 << t) * n` bytes using that slot's public key and keep the returned
`pors_s1_cache` in the corresponding slot. Use the account's active depth
and signature mask to select and verify the stripped signatures in slot order.
The caller tracks the active depth and replaces cache objects when their keys
or depth change. Free each imported cache with `pors_s1_cache_free`.

The C99 signature profiles use Ethereum Keccak-256 for tree hashes.
The SHA-256 implementation is available as a standalone hash function. Hash tests include
[Keccak short-message inputs](https://github.com/XKCP/XKCP/blob/master/tests/TestVectors/ShortMsgKAT.txt)
with Ethereum digests cross-checked against OpenSSL and
[NIST SHA-256 short-message vectors](https://csrc.nist.gov/Projects/cryptographic-algorithm-validation-program/Secure-Hashing).
The library uses only ISO C99 headers. The test executable uses the standard
`<time.h>` header for its benchmark.
