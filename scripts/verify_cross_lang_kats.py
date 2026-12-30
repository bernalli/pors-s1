#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify the PORS-S1 KAT manifest using only Python and local toolchains.

Run with --check [--offline]. Both modes use local compilers and never install
dependencies. Exit 0 means every check passed, 1 means a check failed, and 2 means
at least one check was skipped. Envelope counts use one CALL or REKEY per
profile (each with two signatures), or one named malformed REKEY. The
manifest pins the published envelope files by SHA-256 and stores the hash KAT
inputs and outputs directly.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from functools import partial
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POSITIVE = "pors_s1_kats.json"
NEGATIVE = "pors_s1_bad_rekey_kats.json"
PROFILES = ("S1-20-160", "S1-20-134", "S1-16-128")
ACTIONS = ("call", "rekey")
BAD_CASES = (
    "duplicate_root",
    "duplicate_key_tag",
    "bad_slot_parity",
    "nonzero_root_padding",
)
# Inputs are fixed here so that a manifest edit cannot keep a vector's name while
# dropping the padding or tree boundary it covers.
REQUIRED = {
    "keccak256": {
        "empty": b"",
        "abc": b"abc",
        "zero-135": bytes(135),
        "zero-136": bytes(136),
        "zero-137": bytes(137),
    },
    "sha256": {
        "empty": b"",
        "abc": b"abc",
        "nist-56": b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "million-a": b"a" * 1_000_000,
    },
    "blake3": {
        f"official-{length}": bytes(i % 251 for i in range(length))
        for length in (0, 1, 64, 65, 1024, 1025, 2048)
    },
}
ENVELOPES = tuple(f"{profile}/{action}" for profile in PROFILES for action in ACTIONS)


class CheckError(Exception):
    pass


class Unavailable(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CheckError(message)


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def read_json(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def decode_hex(value, length=None):
    require(
        isinstance(value, str) and re.fullmatch(r"(?:[0-9a-f]{2})*", value),
        "expected lowercase, byte-aligned hex",
    )
    raw = bytes.fromhex(value)
    require(length is None or len(raw) == length, f"expected {length} bytes")
    return raw


def read_input(spec):
    require(isinstance(spec, dict) and len(spec) == 1, "invalid input encoding")
    encoding, value = next(iter(spec.items()))
    if encoding == "hex":
        return decode_hex(value)
    if encoding == "repeat":
        byte, length = value
        require(type(byte) is int and 0 <= byte <= 255, "invalid repeated byte")
        pattern = bytes([byte])
    else:
        require(encoding == "mod251", "unknown input encoding")
        length, pattern = value, bytes(range(251))
    require(type(length) is int and 0 <= length <= 1_000_000, "invalid input length")
    return (pattern * (length // len(pattern) + 1))[:length]


@dataclass(frozen=True)
class Vector:
    id: str
    data: bytes
    output: bytes


def load_manifest(folder):
    manifest = read_json((folder / "kat_cross_lang.json").read_bytes())
    require(
        type(manifest["version"]) is int and manifest["version"] == 1,
        "unsupported manifest version",
    )
    require(
        manifest["hashes"].keys() == REQUIRED.keys(), "missing or unexpected hash suite"
    )
    require(
        manifest["fixtures"].keys() == {POSITIVE, NEGATIVE},
        "missing or unexpected fixture",
    )
    suites = {}
    for algorithm, inputs in REQUIRED.items():
        rows = manifest["hashes"][algorithm]
        require(
            [row["id"] for row in rows] == list(inputs),
            f"{algorithm}: missing, duplicate, reordered or unexpected vector (expected {len(inputs)})",
        )
        vectors = []
        for (id_, data), row in zip(inputs.items(), rows, strict=True):
            require(
                read_input(row["input"]) == data,
                f"{algorithm}/{id_}: input differs from the required vector",
            )
            length = 131 if algorithm == "blake3" and id_ == "official-0" else 32
            vectors.append(Vector(id_, data, decode_hex(row["output"], length)))
        suites[algorithm] = vectors
    return suites, manifest["fixtures"]


def fixture(folder, manifest, filename):
    entry = manifest[filename]
    raw = (folder / filename).read_bytes()
    expected_hash = decode_hex(entry["sha256"], 32)
    require(
        hashlib.sha256(raw).digest() == expected_hash,
        f"{filename}: fixture bytes differ from the manifest",
    )
    document = read_json(raw)
    if filename == POSITIVE:
        require(
            tuple(entry["profiles"]) == PROFILES and tuple(entry["actions"]) == ACTIONS,
            f"{filename}: expected {len(ENVELOPES)} CALL/REKEY vectors",
        )
        require(
            tuple(profile["profile"] for profile in document["profiles"]) == PROFILES,
            f"{filename}: profile coverage differs",
        )
        for profile in document["profiles"]:
            for action in ACTIONS:
                row = profile[action]
                require(
                    len(row["signatures"]) == 2 and row["calldata"].startswith("0x"),
                    f"{profile['profile']}/{action}: expected two signatures and calldata",
                )
    else:
        require(
            tuple(entry["cases"]) == BAD_CASES,
            f"{filename}: expected {len(BAD_CASES)} cases",
        )
        require(
            tuple(case["case"] for case in document["cases"]) == BAD_CASES,
            f"{filename}: case coverage differs",
        )
        require(
            all(
                case["expected_error"] == "InvalidConfig" for case in document["cases"]
            ),
            f"{filename}: expected InvalidConfig for all cases",
        )
    return raw, document


class Coverage:
    def __init__(self, ids):
        self.ids = set(ids)
        self.checked = set()

    def confirm(self, id_):
        require(
            id_ in self.ids and id_ not in self.checked,
            "unexpected or duplicate result",
        )
        self.checked.add(id_)

    def finish(self):
        missing = sorted(self.ids - self.checked)
        require(not missing, f"missing results for {', '.join(missing)}")


def compare_outputs(coverage, stdout, expected):
    for line in stdout.splitlines():
        if not line.startswith("KAT "):
            continue
        fields = line.split()
        require(len(fields) == 3, "malformed native result")
        _, id_, actual = fields
        require(
            id_ in expected and id_ not in coverage.checked,
            "unexpected or duplicate native result",
        )
        wanted = expected[id_]
        require(
            actual == wanted,
            f"{id_}: byte mismatch (expected {len(wanted) // 2} bytes)",
        )
        coverage.confirm(id_)
    coverage.finish()


def run_check(label, ids, operation):
    coverage = Coverage(ids)
    try:
        operation(coverage)
        coverage.finish()
    except Unavailable as error:
        status, detail = "SKIP", f" ({error})"
    except CheckError as error:
        status, detail = "FAIL", f" ({error})"
    except (OSError, ValueError, LookupError, TypeError, AttributeError) as error:
        status, detail = "FAIL", f" (invalid or missing data: {type(error).__name__})"
    else:
        status, detail = "PASS", ""
    print(
        f"{status} {label}: {len(coverage.checked)}/{len(coverage.ids)} vectors{detail}",
        flush=True,
    )
    return status


def command(label, args, folder, *, compiler=False):
    tool = shutil.which(args[0] if not args[0].startswith("./") else folder / args[0])
    if tool is None:
        if compiler:
            raise Unavailable(f"{args[0]} unavailable")
        raise CheckError(f"{label}: executable missing")
    try:
        result = subprocess.run(
            [tool, *args[1:]],
            cwd=folder,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
            check=False,
            env={**os.environ, "TMPDIR": str(folder), "NO_COLOR": "1"},
        )
    except subprocess.TimeoutExpired:
        raise CheckError(f"{label}: timed out") from None
    if result.returncode:
        if args[0] == "forge" and re.search(
            r"can't install missing solc|solc .* not installed",
            result.stderr,
            re.IGNORECASE,
        ):
            raise Unavailable("pinned solc 0.8.28 unavailable locally")
        # rustup and Xcode install launchers that exist without a toolchain.
        if args[0] in ("cargo", "rustc") and re.search(
            r"rustup could not choose a version|toolchain '[^']+' is not installed",
            result.stderr,
        ):
            raise Unavailable("Rust toolchain unavailable")
        if args[0] == "swiftc" and re.search(
            r'unable to find utility "swiftc"|invalid active developer path'
            r"|no developer tools were found",
            result.stderr,
            re.IGNORECASE,
        ):
            raise Unavailable("Swift SDK unavailable")
        raise CheckError(f"{label}: exit {result.returncode}")
    return result.stdout


def copy_sources(source, target, *names):
    for name in names:
        src, dst = source / name, target / name
        if src.is_dir():
            shutil.copytree(src, dst)
        else:
            shutil.copyfile(src, dst)


def rust_hashes(coverage, folder, vectors, algorithm, neon=False):
    source = folder / "probe.rs"
    imports = RUST_HEX
    copies = 1
    if algorithm == "keccak256":
        digests = []
        for index, crate in enumerate(
            ("rust", "offchain-sha256-bench", "offchain-blake3-bench")
        ):
            module = f"keccak{index}"
            shutil.copyfile(ROOT / crate / "src/keccak.rs", folder / f"{module}.rs")
            imports += f"\nmod {module};\n"
            digests.append(f"{module}::keccak256(input)")
        copies = len(digests)
        expression = "hex(&[" + ", ".join(digests) + "].concat())"
    elif algorithm == "sha256":
        copy_sources(ROOT / "offchain-sha256-bench", folder, "src")
        source = folder / "src/lib.rs"
        expression = "hex(&HashAlgorithm::Sha256.digest(input))"
    else:
        copy_sources(ROOT / "offchain-blake3-bench/src", folder, "blake3.rs", "blake3")
        imports += "\nmod blake3;\nmod tests { pub(crate) use crate::hex; }\n"
        expression = (
            "blake3::kat_neon(input, size)"
            if neon
            else "{ let mut out = vec![0; size]; blake3::xof(input, &mut out); hex(&out) }"
        )
        if neon:
            # The repository's full-XOF NEON entry point is test-only.
            with (folder / "blake3.rs").open("a", encoding="utf-8") as file:
                file.write(RUST_NEON)
    statements = []
    for vector in vectors:
        (source.parent / vector.id).write_bytes(vector.data)
        size = f"let size = {len(vector.output)};\n" if algorithm == "blake3" else ""
        statements.append(
            f'let input = include_bytes!("{vector.id}");\n{size}'
            f'println!("KAT {vector.id} {{}}", {expression});'
        )
    availability = (
        'if !blake3::simd_available() { println!("NO_NEON"); return; }' if neon else ""
    )
    with source.open("a", encoding="utf-8") as file:
        # With one test thread, libtest leaves "test cross_lang ... " unterminated.
        # The blank println keeps the first result at the start of a line.
        file.write(
            f"\n{imports}\n#[test]\nfn cross_lang() {{\nprintln!();\n{availability}\n"
        )
        file.write("\n".join(statements) + "\n}\n")
    command(
        "Rust probe build",
        [
            "rustc",
            "--edition=2024",
            "-O",
            "--test",
            str(source.relative_to(folder)),
            "-o",
            "probe",
        ],
        folder,
        compiler=True,
    )
    output = command(
        "Rust probe", ["./probe", "--exact", "cross_lang", "--nocapture"], folder
    )
    if neon and "NO_NEON" in output.splitlines():
        raise Unavailable("AArch64 NEON unavailable")
    compare_outputs(
        coverage,
        output,
        {v.id: v.output.hex() * (4 if neon else copies) for v in vectors},
    )


RUST_HEX = """
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut output, b| {
        write!(output, "{b:02x}").unwrap();
        output
    })
}
"""

RUST_NEON = """
pub(crate) fn kat_neon(input: &[u8], size: usize) -> String {
    #[cfg(target_arch = "aarch64")]
    {
        // Place the KAT input in each lane in turn. The other lanes hold different
        // messages (unless it is empty), so swapped or mixed lanes change the output.
        let selected: [Vec<u8>; 4] = std::array::from_fn(|lane| {
            let messages: [Vec<u8>; 4] = std::array::from_fn(|i| {
                input.iter().map(|byte| *byte ^ ((i ^ lane) as u8)).collect()
            });
            let inputs = messages.each_ref().map(Vec::as_slice);
            let digests = neon::try_digest4(inputs).expect("equal-length NEON batch");
            let mut output: [Vec<u8>; 4] = std::array::from_fn(|_| vec![0; size]);
            neon::xof4_equal(inputs, &mut output);
            for (digest, xof) in digests.iter().zip(&output) {
                assert_eq!(digest, &xof[..32]);
            }
            output[lane].clone()
        });
        crate::hex(&selected.concat())
    }
    #[cfg(not(target_arch = "aarch64"))]
    unreachable!("NEON capability checked before invoking this probe")
}
"""


def rust_fixtures(coverage, folder, filename, reference):
    crate = folder / "rust"
    crate.mkdir()
    copy_sources(ROOT / "rust", crate, "src", "Cargo.toml", "Cargo.lock")
    vectors = folder / "vectors"
    vectors.mkdir()
    output = vectors / filename
    if filename == POSITIVE:
        args = [
            "run",
            "--offline",
            "--locked",
            "--release",
            "--",
            "--gen-kats",
            f"../vectors/{filename}",
            "1",
        ]
    else:
        args = [
            "test",
            "--offline",
            "--locked",
            "--release",
            "--lib",
            "bad_rekey_kats::generate_bad_rekey_kats",
            "--",
            "--ignored",
            "--exact",
        ]
    command("Rust fixture regeneration", ["cargo", *args], crate, compiler=True)
    require(output.is_file(), f"{filename}: generator omitted output")
    require(
        output.read_bytes() == reference,
        f"{filename}: regenerated fixture differs byte-for-byte",
    )
    for id_ in sorted(coverage.ids):
        coverage.confirm(id_)


def swift_build(folder, body, sources):
    core = ROOT / "iphone-pors-s1-bench/Sources/PorsS1BenchCore"
    (folder / "main.swift").write_text(body, encoding="utf-8")
    command(
        "Swift probe build",
        [
            "swiftc",
            "-O",
            "-module-cache-path",
            "modules",
            *(str(core / name) for name in sources),
            "main.swift",
            "-o",
            "probe",
        ],
        folder,
        compiler=True,
    )
    return command("Swift probe", ["./probe"], folder)


SWIFT_HEX = """
import Foundation
func hex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}
"""


def swift_hashes(coverage, folder, vectors, algorithm):
    sources = ["Keccak256.swift"]
    digest = "Keccak256.hash"
    if algorithm == "sha256":
        if sys.platform != "darwin":
            raise Unavailable("Apple CryptoKit unavailable")
        sources.append("HashEngine.swift")
        digest = "PorsS1HashAlgorithm.sha256.hash"
    statements = []
    for vector in vectors:
        (folder / vector.id).write_bytes(vector.data)
        variable = "input_" + vector.id.replace("-", "_")
        statements.append(
            f'let {variable} = try Data(contentsOf: URL(fileURLWithPath: "{vector.id}"))'
            f'\nprint("KAT {vector.id} " + hex({digest}(Array({variable}))))'
        )
    output = swift_build(folder, SWIFT_HEX + "\n".join(statements), sources)
    compare_outputs(coverage, output, {v.id: v.output.hex() for v in vectors})


def solidity(coverage, folder, references, vectors=None):
    project = folder / "contracts"
    project.mkdir()
    copy_sources(ROOT / "contracts", project, "src", "test", "foundry.toml")
    fixture_dir = folder / "vectors"
    fixture_dir.mkdir()
    for name, raw in references.items():
        (fixture_dir / name).write_bytes(raw)
    if vectors is None:
        tests = {
            "test_kats_matchWireFormat": (),
            "test_callThenRekey_allProfiles": ENVELOPES,
            "test_rejects_signedBadRekeyConfigs": BAD_CASES,
        }
    else:
        tests = {"test_" + v.id.replace("-", "_"): (v.id,) for v in vectors}
        methods = [
            f"function {name}() external view {{ "
            f'require(this.digest(hex"{v.data.hex()}") == hex"{v.output.hex()}", "digest mismatch"); }}'
            for name, v in zip(tests, vectors, strict=True)
        ]
        (project / "test/CrossLangKats.t.sol").write_text(
            "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.28;\ncontract CrossLangKats {\n"
            "function digest(bytes calldata input) external pure returns (bytes32) "
            "{ return keccak256(input); }\n" + "\n".join(methods) + "\n}\n",
            encoding="utf-8",
        )
    # Foundry can report per-test results in JSON even when a test fails.
    output = command(
        "Foundry KAT tests",
        [
            "forge",
            "test",
            "--root",
            ".",
            "--offline",
            "--json",
            "--allow-failure",
            "--match-test",
            "^(" + "|".join(tests) + r")(?:\(\))?$",
        ],
        project,
        compiler=True,
    )
    results = {}
    for suite in read_json(output).values():
        for signature, result in suite["test_results"].items():
            name = signature.removesuffix("()")
            require(
                name not in results and name in tests,
                "unexpected or duplicate Foundry test",
            )
            results[name] = result["status"]
    require(results.keys() == tests.keys(), "missing Foundry test results")
    # CALL/REKEY transactions and wire format must both agree.
    if vectors is None and results["test_kats_matchWireFormat"] != "Success":
        tests["test_callThenRekey_allProfiles"] = ()
    for name, ids in tests.items():
        if results[name] == "Success":
            for id_ in ids:
                coverage.confirm(id_)
    failed = [name for name in tests if results[name] != "Success"]
    require(not failed, f"failed Foundry tests: {', '.join(failed)}")


SWIFT_SIGNATURES = """
func bytes(_ value: String) -> [UInt8] {
    let chars = Array(value.utf8)
    func nibble(_ c: UInt8) -> UInt8 { c < 58 ? c - 48 : c - 87 }
    return stride(from: 0, to: chars.count, by: 2).map {
        nibble(chars[$0]) * 16 + nibble(chars[$0 + 1])
    }
}

func sign(_ params: PorsS1Params, _ p: [UInt8], _ call: PorsS1Call,
          _ rekey: PorsS1Rekey, _ signers: [(UInt32, [UInt8])]) throws {
    var counter = PorsS1HashCounter(algorithm: .keccak256)
    var calls: [UInt8] = []
    var rekeys: [UInt8] = []
    for (tag, seed) in signers {
        let key = PorsS1.keygen(params: params, algorithm: .keccak256, seed: seed,
                                p: p, keyTag: tag, workers: 4, counter: &counter)
        let c = try PorsS1.signCall(keypair: key, call: call, workers: 4, counter: &counter)
        let r = try PorsS1.signRekey(keypair: key, rekey: rekey, workers: 4, counter: &counter)
        try PorsS1.verifyCall(publicKey: key.publicKey, call: call, signature: c, counter: &counter)
        try PorsS1.verifyRekey(publicKey: key.publicKey, rekey: rekey, signature: r, counter: &counter)
        calls += key.publicKey.root + c
        rekeys += key.publicKey.root + r
    }
    print("KAT \\(params.name)/call " + hex(p + calls))
    print("KAT \\(params.name)/rekey " + hex(p + rekeys))
}

func reject(_ id: String, _ params: PorsS1Params, _ p: [UInt8], _ rekey: PorsS1Rekey,
            _ signers: [(UInt32, [UInt8], [UInt8])]) throws {
    var counter = PorsS1HashCounter(algorithm: .keccak256)
    for (tag, root, sig) in signers {
        let key = PorsS1PublicKey(params: params, algorithm: .keccak256, p: p, keyTag: tag, root: root)
        do {
            try PorsS1.verifyRekey(publicKey: key, rekey: rekey, signature: sig, counter: &counter)
            print("KAT \\(id) 00")
            return
        } catch PorsS1Error.invalidConfig {
            continue
        }
    }
    print("KAT \\(id) 01")
}
"""


def unprefixed(value):
    require(
        isinstance(value, str) and value.startswith("0x"), "missing fixture hex prefix"
    )
    return decode_hex(value[2:]).hex()


def swift_bytes(value):
    return f'bytes("{unprefixed(value)}")'


def swift_number(value, bits=32):
    require(
        type(value) is int and 0 <= value < 1 << bits,
        f"invalid UInt{bits} fixture field",
    )
    return str(value)


def swift_call(header, call):
    number = swift_number
    value = int(call["value"])
    hi, lo = number(value >> 64, 64), number(value & ((1 << 64) - 1), 64)
    return (
        f"PorsS1Call(chainId: {number(header['chain_id'], 64)}, account: {swift_bytes(header['account'])},"
        f" nonce: {number(call['nonce'])}, validUntil: {number(call['valid_until'], 64)},"
        f" to: {swift_bytes(call['to'])}, value: PorsS1UInt128(hi: {hi}, lo: {lo}),"
        f" data: {swift_bytes(call['data'])})"
    )


def swift_rekey(header, rekey):
    slots = ", ".join(
        f"PorsS1Slot(root: {swift_bytes(slot['root'])}, keyTag: {swift_number(slot['key_tag'])})"
        for slot in rekey["config"]
    )
    return (
        f"PorsS1Rekey(account: {swift_bytes(header['account'])},"
        f" newEpoch: {swift_number(rekey['new_epoch'])}, config: [{slots}])"
    )


def signer_slots(header):
    slots = [slot for slot in range(4) if header["mask"] & (1 << slot)]
    require(len(slots) == 2, "expected two signer slots")
    return slots


def swift_params(profile):
    name = profile["profile"]
    if name != "S1-20-134":
        return f'PorsS1Params.fromName("{name}")!'
    # The legacy profile has no predefined constant in Swift.
    params = ", ".join(
        f"{swift}: {swift_number(profile[field])}"
        for swift, field in (
            ("id", "param_id"),
            ("n", "n"),
            ("xmssHeight", "h"),
            ("porsHeight", "H"),
            ("k", "k"),
            ("z", "z"),
            ("w", "w"),
            ("l", "L"),
            ("s", "S"),
            ("mMax", "m_max"),
        )
    )
    return f'PorsS1Params(name: "{name}", {params})'


def swift_fixtures(coverage, folder, positive, negative):
    if sys.platform != "darwin":
        raise Unavailable("Swift PORS-S1 requires Apple CryptoKit")
    expected = {}
    statements = [SWIFT_HEX, SWIFT_SIGNATURES]
    profile_variables = {}
    for profile in positive["profiles"]:
        name = profile["profile"]
        idx = swift_number(profile["param_id"], 8)
        var = profile_variables[name] = f"profile{idx}"
        statements.append(f"let {var} = {swift_params(profile)}")
        keys = [profile["keys"][slot] for slot in signer_slots(positive)]
        signers = ", ".join(
            f"({swift_number(key['key_tag'])}, {swift_bytes(key['seed'])})"
            for key in keys
        )
        statements.append(
            f"try sign({var}, p, {swift_call(positive, profile['call'])}, "
            f"{swift_rekey(positive, profile['rekey'])}, [{signers}])"
        )
        for action in ACTIONS:
            expected[f"{name}/{action}"] = unprefixed(positive["p"]) + "".join(
                unprefixed(key["root"]) + unprefixed(sig["bytes"])
                for key, sig in zip(keys, profile[action]["signatures"], strict=True)
            )
    statements.insert(
        2,
        "let p = PorsS1.deriveP(algorithm: .keccak256,"
        f" factory: {swift_bytes(positive['factory'])},"
        f" birthSalt: {swift_bytes(positive['birth_salt'])})",
    )
    statements.append(
        "let badP = PorsS1.deriveP(algorithm: .keccak256,"
        f" factory: {swift_bytes(negative['factory'])},"
        f" birthSalt: {swift_bytes(negative['birth_salt'])})"
    )
    for case in negative["cases"]:
        # REKEY calldata begins with opcode, mask, epoch and four stored slots.
        data = bytes.fromhex(unprefixed(case["calldata"]))
        offset = 2 + 4 + 4 * (20 + 4)
        signers = []
        for slot, length in zip(
            signer_slots(negative), case["signature_lengths"], strict=True
        ):
            key = case["current_config"][slot]
            root = unprefixed(key["root"])[: 2 * case["n"]]
            tag = swift_number(key["key_tag"])
            signature = data[offset : offset + length].hex()
            signers.append(f'({tag}, bytes("{root}"), bytes("{signature}"))')
            offset += length
        require(offset == len(data), "malformed fixture signature lengths")
        name = case["case"]
        statements.append(
            f'try reject("{name}", {profile_variables[case["profile"]]}, badP, '
            f"{swift_rekey(negative, case)}, [{', '.join(signers)}])"
        )
        expected[name] = "01"
    output = swift_build(
        folder,
        "\n".join(statements),
        ["Keccak256.swift", "HashEngine.swift", "Params.swift", "PorsS1.swift"],
    )
    compare_outputs(coverage, output, expected)


def verify(work, suites, references, documents):
    checks = [
        (
            "Rust Keccak-256 (3 crates)",
            REQUIRED["keccak256"],
            partial(rust_hashes, vectors=suites["keccak256"], algorithm="keccak256"),
        ),
        (
            "Solidity Keccak-256",
            REQUIRED["keccak256"],
            partial(solidity, references=references, vectors=suites["keccak256"]),
        ),
        (
            "Swift Keccak-256",
            REQUIRED["keccak256"],
            partial(swift_hashes, vectors=suites["keccak256"], algorithm="keccak256"),
        ),
        (
            "Rust SHA-256",
            REQUIRED["sha256"],
            partial(rust_hashes, vectors=suites["sha256"], algorithm="sha256"),
        ),
        (
            "Swift SHA-256",
            REQUIRED["sha256"],
            partial(swift_hashes, vectors=suites["sha256"], algorithm="sha256"),
        ),
        (
            "Rust BLAKE3 scalar",
            REQUIRED["blake3"],
            partial(rust_hashes, vectors=suites["blake3"], algorithm="blake3"),
        ),
        (
            "Rust BLAKE3 NEON",
            REQUIRED["blake3"],
            partial(
                rust_hashes, vectors=suites["blake3"], algorithm="blake3", neon=True
            ),
        ),
        (
            "Rust Keccak CALL/REKEY",
            ENVELOPES,
            partial(rust_fixtures, filename=POSITIVE, reference=references[POSITIVE]),
        ),
        (
            "Rust Keccak malformed REKEY",
            BAD_CASES,
            partial(rust_fixtures, filename=NEGATIVE, reference=references[NEGATIVE]),
        ),
        (
            "Solidity Keccak envelopes",
            ENVELOPES + BAD_CASES,
            partial(solidity, references=references),
        ),
        (
            "Swift Keccak envelopes",
            ENVELOPES + BAD_CASES,
            partial(
                swift_fixtures,
                positive=documents[POSITIVE],
                negative=documents[NEGATIVE],
            ),
        ),
    ]
    results = []
    for index, (label, ids, operation) in enumerate(checks):
        folder = work / str(index)
        folder.mkdir()
        results.append(run_check(label, ids, partial(operation, folder=folder)))
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="verify the canonical manifest (default)"
    )
    parser.add_argument(
        "--offline", action="store_true", help="use only installed toolchains (default)"
    )
    parser.parse_args(argv)
    vectors = ROOT / "vectors"
    try:
        suites, manifest = load_manifest(vectors)
        references, documents = {}, {}
        for name in (POSITIVE, NEGATIVE):
            references[name], documents[name] = fixture(vectors, manifest, name)
    except CheckError as error:
        print(f"FAIL manifest: 0 vectors verified ({error})")
        return 1
    except (OSError, ValueError, LookupError, TypeError, AttributeError) as error:
        print(
            f"FAIL manifest: 0 vectors verified (invalid or missing data: {type(error).__name__})"
        )
        return 1
    print(
        f"PASS manifest: {sum(map(len, suites.values()))} hash vectors loaded, "
        f"{len(ENVELOPES) + len(BAD_CASES)} envelope vectors pinned",
        flush=True,
    )
    try:
        scratch = tempfile.TemporaryDirectory(prefix="pors-s1-kat-")
    except OSError:
        scratch = tempfile.TemporaryDirectory(prefix="pors-s1-kat-", dir=ROOT)
    with scratch as work:
        results = verify(Path(work).resolve(), suites, references, documents)
    print(
        f"Summary: {results.count('PASS')} passed, {results.count('SKIP')} skipped, "
        f"{results.count('FAIL')} failed"
    )
    if "FAIL" in results:
        return 1
    return 2 if "SKIP" in results else 0


if __name__ == "__main__":
    sys.exit(main())
