# SPDX-License-Identifier: MIT
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest
import verify_cross_lang_kats as kat


@pytest.fixture
def manifest_copy(tmp_path):
    source = kat.ROOT / "vectors/kat_cross_lang.json"
    data = json.loads(source.read_bytes())
    return tmp_path, data


def write_manifest(folder, manifest):
    (folder / "kat_cross_lang.json").write_text(json.dumps(manifest), encoding="utf-8")


@pytest.fixture
def package(tmp_path, monkeypatch):
    """Package root with real sources, editable vectors and no toolchains."""
    root = tmp_path / "package"
    shutil.copytree(kat.ROOT / "vectors", root / "vectors")
    for name in (
        "contracts",
        "iphone-pors-s1-bench",
        "offchain-blake3-bench",
        "offchain-sha256-bench",
        "rust",
    ):
        (root / name).symlink_to(kat.ROOT / name, target_is_directory=True)
    monkeypatch.setattr(kat, "ROOT", root)
    monkeypatch.setattr(kat.shutil, "which", lambda _: None)
    return root


def test_missing_toolchains_exit_2(package, capsys):
    assert kat.main(["--check", "--offline"]) == 2
    output = capsys.readouterr().out
    assert output.endswith("Summary: 0 passed, 11 skipped, 0 failed\n")


@pytest.mark.parametrize("name", ["kat_cross_lang.json", kat.POSITIVE, kat.NEGATIVE])
@pytest.mark.parametrize("tamper", ["changed", "missing"])
def test_bad_vector_files_exit_1(package, capsys, name, tamper):
    path = package / "vectors" / name
    if tamper == "missing":
        path.unlink()
    elif name == "kat_cross_lang.json":
        manifest = json.loads(path.read_bytes())
        manifest["hashes"]["keccak256"].pop()
        write_manifest(path.parent, manifest)
    else:
        path.write_bytes(path.read_bytes() + b"\n")
    assert kat.main(["--check", "--offline"]) == 1
    assert capsys.readouterr().out.startswith("FAIL manifest: 0 vectors verified")


@pytest.mark.parametrize(
    ("case", "code", "report"),
    [
        ("honest", 2, "PASS Rust SHA-256: 4/4 vectors\n"),
        ("tampered digest", 1, "FAIL Rust SHA-256: 1/4 vectors (abc: byte mismatch"),
        ("empty output", 1, "FAIL Rust SHA-256: 0/4 vectors (missing results"),
    ],
)
def test_native_digests_decide_exit_code(
    package, monkeypatch, capsys, case, code, report
):
    if case == "tampered digest":
        folder = package / "vectors"
        manifest = json.loads((folder / "kat_cross_lang.json").read_bytes())
        manifest["hashes"]["sha256"][1]["output"] = "00" * 32
        write_manifest(folder, manifest)

    def command(label, args, folder, *, compiler=False):
        # Only the Rust SHA-256 probe stores its inputs under src/.
        if not (folder / "src/million-a").is_file():
            raise kat.Unavailable("not simulated")
        if compiler or case == "empty output":
            return ""
        return "".join(
            f"KAT {id_} {hashlib.sha256((folder / 'src' / id_).read_bytes()).hexdigest()}\n"
            for id_ in kat.REQUIRED["sha256"]
        )

    monkeypatch.setattr(kat, "command", command)
    assert kat.main(["--check", "--offline"]) == code
    assert report in capsys.readouterr().out


def test_renamed_input_fails_even_with_matching_digest(manifest_copy):
    folder, manifest = manifest_copy
    rows = manifest["hashes"]["keccak256"]
    rows[3] = {**rows[0], "id": "zero-136"}
    write_manifest(folder, manifest)
    with pytest.raises(kat.CheckError, match="keccak256/zero-136: input differs"):
        kat.load_manifest(folder)


def test_probe_must_exist_and_exit_zero(tmp_path):
    with pytest.raises(kat.CheckError, match="executable missing"):
        kat.command("probe", ["./probe"], tmp_path)
    probe = tmp_path / "probe"
    probe.write_text("#!/bin/sh\necho 'KAT abc ff'\nexit 3\n", encoding="utf-8")
    probe.chmod(0o755)
    with pytest.raises(kat.CheckError, match="exit 3"):
        kat.command("probe", ["./probe"], tmp_path)


@pytest.mark.parametrize(
    ("stdout", "expected"),
    [
        ('{"s": {"test_results": {"test_abc()": {"status": "Success"}}}}', "PASS"),
        ('{"s": {"test_results": {"test_abc()": {"status": "Failure"}}}}', "FAIL"),
        ('{"s": {"test_results": {"test_abc()": {"status": "Skipped"}}}}', "FAIL"),
        ('{"s": {"test_results": {}}}', "FAIL"),
        ("{}", "FAIL"),
        ("", "FAIL"),
    ],
)
def test_foundry_needs_an_explicit_success(monkeypatch, tmp_path, stdout, expected):
    monkeypatch.setattr(kat, "command", lambda *args, **kwargs: stdout)
    vectors = [kat.Vector("abc", b"abc", bytes(32))]
    outcome = kat.run_check(
        "example",
        ["abc"],
        lambda coverage: kat.solidity(coverage, tmp_path, {}, vectors),
    )
    assert outcome == expected


def test_published_manifest():
    folder = kat.ROOT / "vectors"
    suites, references = kat.load_manifest(folder)
    assert {name: len(vectors) for name, vectors in suites.items()} == {
        "keccak256": 5,
        "sha256": 4,
        "blake3": 7,
    }
    for vector in suites["sha256"]:
        assert hashlib.sha256(vector.data).digest() == vector.output
    _, positive = kat.fixture(folder, references, kat.POSITIVE)
    _, negative = kat.fixture(folder, references, kat.NEGATIVE)
    assert len(positive["profiles"]) == 3
    assert len(negative["cases"]) == 4
    assert len(suites["blake3"][0].output) == 131


@pytest.mark.parametrize("algorithm", ["keccak256", "sha256", "blake3"])
def test_removed_manifest_vector_fails(manifest_copy, algorithm):
    folder, manifest = manifest_copy
    manifest["hashes"][algorithm].pop()
    write_manifest(folder, manifest)
    with pytest.raises(kat.CheckError, match=f"{algorithm}: missing"):
        kat.load_manifest(folder)


def test_duplicate_json_keys_fail():
    with pytest.raises(kat.CheckError, match="duplicate JSON key"):
        kat.read_json('{"sha256": [], "sha256": []}')


def test_invalid_expected_digest_length(manifest_copy):
    folder, manifest = manifest_copy
    manifest["hashes"]["sha256"][0]["output"] = "00"
    write_manifest(folder, manifest)
    with pytest.raises(kat.CheckError, match="expected 32 bytes"):
        kat.load_manifest(folder)


@pytest.mark.parametrize("name", [kat.POSITIVE, kat.NEGATIVE])
def test_missing_or_changed_fixture_fails(manifest_copy, name):
    folder, manifest = manifest_copy
    with pytest.raises(FileNotFoundError):
        kat.fixture(folder, manifest["fixtures"], name)
    original = (kat.ROOT / "vectors" / name).read_bytes()
    (folder / name).write_bytes(original + b"\n")
    with pytest.raises(kat.CheckError, match="fixture bytes differ"):
        kat.fixture(folder, manifest["fixtures"], name)


def test_removed_signed_case_fails_even_with_updated_pin(manifest_copy):
    folder, manifest = manifest_copy
    name = kat.NEGATIVE
    document = json.loads((kat.ROOT / "vectors" / name).read_bytes())
    document["cases"].pop()
    raw = json.dumps(document).encode()
    (folder / name).write_bytes(raw)
    manifest["fixtures"][name]["sha256"] = hashlib.sha256(raw).hexdigest()
    with pytest.raises(kat.CheckError, match="case coverage differs"):
        kat.fixture(folder, manifest["fixtures"], name)


@pytest.mark.parametrize(
    ("stdout", "message"),
    [
        ("", "missing results for abc"),
        ("KAT abc fe", "abc: byte mismatch"),
        ("KAT abc FF", "abc: byte mismatch"),
        ("KAT abc", "malformed native result"),
        ("KAT different ff", "unexpected or duplicate"),
        ("KAT abc ff\nKAT abc ff", "unexpected or duplicate"),
    ],
)
def test_bad_native_result_fails(stdout, message):
    coverage = kat.Coverage(["abc"])
    with pytest.raises(kat.CheckError, match=message):
        kat.compare_outputs(coverage, stdout, {"abc": "ff"})


def test_failed_check_reports_exact_progress(capsys):
    expected = {"empty": "aa", "abc": "bb"}
    outcome = kat.run_check(
        "example",
        expected,
        lambda coverage: kat.compare_outputs(
            coverage, "KAT empty aa\nKAT abc ff", expected
        ),
    )
    assert outcome == "FAIL"
    assert capsys.readouterr().out == (
        "FAIL example: 1/2 vectors (abc: byte mismatch (expected 1 bytes))\n"
    )


def test_missing_tool_is_an_explicit_skip(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(kat.shutil, "which", lambda _: None)
    outcome = kat.run_check(
        "example",
        ["empty"],
        lambda _: kat.command("Rust probe build", ["rustc"], tmp_path, compiler=True),
    )
    assert outcome == "SKIP"
    assert capsys.readouterr().out == "SKIP example: 0/1 vectors (rustc unavailable)\n"


@pytest.mark.parametrize(
    ("tool", "diagnostic", "expected"),
    [
        ("forge", "can't install missing solc 0.8.28 in offline mode", kat.Unavailable),
        ("forge", "compilation failed", kat.CheckError),
        ("rustc", "error: rustup could not choose a version of rustc", kat.Unavailable),
        ("cargo", "error: toolchain 'stable' is not installed", kat.Unavailable),
        ("rustc", "error[E0308]: mismatched types", kat.CheckError),
        ("swiftc", "xcrun: error: invalid active developer path", kat.Unavailable),
        ("swiftc", "error: cannot find 'hash' in scope", kat.CheckError),
    ],
)
def test_unavailable_compiler_differs_from_failed_build(
    monkeypatch,
    tmp_path,
    tool,
    diagnostic,
    expected,
):
    monkeypatch.setattr(kat.shutil, "which", lambda name: name)
    monkeypatch.setattr(
        kat.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args, 1, "", diagnostic),
    )
    with pytest.raises(expected):
        kat.command("build", [tool], tmp_path, compiler=True)


@pytest.mark.parametrize(
    ("statuses", "code", "summary"),
    [
        (["PASS"], 0, "1 passed, 0 skipped, 0 failed"),
        (["PASS", "SKIP"], 2, "1 passed, 1 skipped, 0 failed"),
        (["SKIP", "FAIL"], 1, "0 passed, 1 skipped, 1 failed"),
    ],
)
def test_exit_status(monkeypatch, capsys, tmp_path, statuses, code, summary):
    class Scratch:
        def __enter__(self):
            return str(tmp_path)

        def __exit__(self, *_):
            return False

    monkeypatch.setattr(kat.tempfile, "TemporaryDirectory", lambda **_: Scratch())
    monkeypatch.setattr(
        kat, "verify", lambda work, *args: statuses if isinstance(work, Path) else []
    )
    assert kat.main(["--check", "--offline"]) == code
    assert capsys.readouterr().out.endswith(f"Summary: {summary}\n")
