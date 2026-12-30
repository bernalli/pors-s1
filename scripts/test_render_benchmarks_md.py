# SPDX-License-Identifier: MIT

import json
import re
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from ingest_iphone_bench import load_export, summarize
from render_benchmarks_md import ROOT, main, measured_call, render
from test_ingest_iphone_bench import synthetic_exports


@pytest.fixture
def output_dir():
    with TemporaryDirectory() as directory:
        yield Path(directory)


@pytest.fixture
def release():
    # Synthetic data exercises the input format without adding benchmark results.
    return {
        "schema_version": 1,
        "offchain": [
            {
                "revision": "0000000",
                "profile": "S1-20-160",
                "backend": "ARMv8 SHA-256",
                "workers": 4,
                "iterations": 2,
                "warmup_iterations": 1,
                "keygen_ms": 10,
                "sign_call_median_ms": 2.5,
                "sign_call_p95_ms": 3,
                "verify_call_median_ms": 0.125,
            },
        ],
    }


@pytest.fixture
def iphone():
    return {
        "suite": "PORS-S1",
        "hardwareModel": "iPhone" + "0,0",
        "cpuBrand": "private hardware metadata",
        "architecture": "arm64",
        "allVerified": True,
        "runs": [
            {
                "algorithm": "SHA-256",
                "profile": "S1-20-160",
                "workers": 4,
                "keyGenWorkers": 4,
                "warmupIterations": 1,
                "iterations": 2,
                "keyGenMs": 20,
                "sign": {"medianMs": 2.5, "p95Ms": 3, "samplesMs": [2, 3]},
                "verify": {"medianMs": 0.125, "samplesMs": [0.125, 0.125]},
                "signatureBytesMedian": 3000,
                "allVerified": True,
                "thermalStateBefore": "nominal",
                "thermalStateAfter": "fair",
                "isLowPowerModeEnabled": False,
                "peakRssBytes": 1_000_000,
            },
        ],
    }


@pytest.fixture
def receipts():
    return {
        "failures": [],
        "rows": [
            {
                "profile": "S1-20-160",
                "hardfork": fork,
                "op": "CALL",
                "calldata_bytes": 100,
                "nonzero_bytes_N": 90,
                "zero_bytes_Z": 10,
                "tokens_T": 370,
                "exec_gas_E": 1000,
                "receipt_gas_used": 24_700,
            }
            for fork in ("prague", "osaka")
        ],
    }


def test_committed_report():
    report = (ROOT / "BENCHMARKS.md").read_text(encoding="utf-8")
    assert main(["--check"]) == 0
    for heading in (
        "## Historical baselines",
        "### Rust reference Keccak-256",
        "## Apple Silicon / Off-Chain Benchmarks",
    ):
        assert heading in report
    assert "Apple M1 Pro" in report
    assert "3,425.2 / 895.6 / 587.5" in report
    assert "302,720 (uncached CALL), 289,920 (CALL at t = 8)" in report
    assert "10,000 single-signature CALL" in report
    assert "pors_s1" + "/" not in report
    assert (
        "[`python-dp` CI job](.github/workflows/pors-s1-ci.yml) runs `--check` to verify\n"
        "the checked-in report byte for byte."
    ) in report
    for scheme in (
        "SLH-DSA-SHA2-128s",
        "leanSPHINCS-160",
        "Falcon-512",
        "ML-DSA-65",
        "Ed25519",
    ):
        assert f"| {scheme} |" in report
    assert "1,987,058 (modeled direct approvals)" in report
    assert "| Ed25519 | — | — | — | — | — | — |" in report
    assert "| 1-signature account spend | Prague / Osaka | Unsupported |" in report
    assert "25,545.39048 | 102,181.56192 | 136,728 | 255,453.90480" in report
    assert "| 2-of-4 REKEY · S1-20-160 | Prague / Osaka |" in report
    assert "Pending committed receipts" in report
    assert "Pending hardware run" not in report
    assert "Peak RSS is the app process high-water mark" in report
    assert "319,527 (modeled); 319,130 (measured CALL) | 3,369.646042 |" in report
    assert "| 3,183 | 276,453.9048 (modeled) | 1,703.541500 |" in report
    assert "| ARMv8 SHA-256 | 3,843 | — | 1,191.6 | 6.196125 | 42.584 |" in report
    assert "| S1-20-160 | 4 | keygen (cached) | 601.7 |" in report
    assert "134.21 / 67.10 | 130.00 / 65.00 | 125.18 / 62.59 | 119.63 / 59.81" in report
    degradation = report.split("## Exact Security Margin & Graceful Degradation\n", 1)[1]
    degradation = degradation.split("\n## ", 1)[0]
    for profile, budget, at_2x, at_4x, margin in (
        ("S1-20-160-V2", "2,048", "157.45 / 78.72", "153.50 / 76.75", "+25.50b"),
        ("S1-20-160-V2-SHA2", "2,048", "157.45 / 78.72", "153.50 / 76.75", "+25.50b"),
        ("S1-20-160-V2-D2", "65,536", "158.41 / 79.20", "153.49 / 76.75", "+25.49b"),
        ("S1-20-160-V2-D2C", "65,536", "157.83 / 78.92", "153.39 / 76.70", "+25.39b"),
    ):
        (row,) = (line for line in degradation.splitlines() if line.startswith(f"| {profile} |"))
        assert f"| {profile} | {budget} |" in row
        assert f"| {at_2x} | {at_4x} |" in row
        assert row.endswith(f"| PASS ({margin}) |")
    assert "128-bit limit" in degradation
    assert "129.00-bit ceiling" in degradation
    assert "direct reprogramming proof coefficient" not in degradation
    assert not re.search(
        r"[/]Users[/]|\b[DF]-\d+\b|[\w.+-]+@[\w.-]+\.[a-z]{2,}|macbook|apple-m\d+-",
        report,
        re.IGNORECASE,
    )


def test_measured_call_matches_committed_vector():
    kat = json.loads((ROOT / "vectors/pors_s1_kats.json").read_text(encoding="utf-8"))
    profile = next(row for row in kat["profiles"] if row["profile"] == "S1-20-160")
    calldata = bytes.fromhex(profile["call"]["calldata"].removeprefix("0x"))
    zero = calldata.count(0)
    nonzero = len(calldata) - zero
    size, *counts, tokens = measured_call()[:4]
    assert (size, *counts) == (len(calldata), nonzero, zero)
    assert tokens == 4 * nonzero + zero
    assert measured_call()[-1] == 21_000 + 10 * tokens == 319_130


def test_check_missing_current_and_stale(output_dir, capsys):
    output = output_dir / "report.md"
    args = ["--output", str(output)]
    assert main([*args, "--check"]) == 1
    assert not output.exists()
    assert "missing or out of date" in capsys.readouterr().err
    assert main(args) == 0
    assert main([*args, "--check"]) == 0
    assert "up to date" in capsys.readouterr().out
    stale = output.read_bytes().replace(b"\n", b"\r\n")
    output.write_bytes(stale)
    assert main([*args, "--check"]) == 1
    assert output.read_bytes() == stale


def test_imports_combine_and_keep_unmeasured_cells(
    output_dir, release, iphone, receipts
):
    output = output_dir / "report.md"
    args = ["--output", str(output)]
    for flag, data in (
        ("--data", release),
        ("--iphone-json", iphone),
        ("--evm-json", receipts),
    ):
        source = output_dir / f"{flag[2:]}.json"
        source.write_text(json.dumps(data), encoding="utf-8")
        args.extend([flag, str(source)])
    assert main(args) == 0
    assert main([*args, "--check"]) == 0
    report = output.read_text(encoding="utf-8")
    assert (
        "| 0000000 | S1-20-160 | ARMv8 SHA-256 | 4 | 2 | 1 | 10.000 | 2.500 | 3.000 | 0.125 |"
        in report
    )
    assert (
        "| SHA-256 (CryptoKit) | S1-20-160 | 4 | 4 | 2 | 1 | 20.000 | 2.500 | 3.000 | 0.125 |"
        in report
    )
    assert (
        "| 2-of-4 CALL · S1-20-160 | Osaka | 100 | 90 | 10 | 370 | 1,480 | 1,000 | 24,700 | 1,220 | 24,700 |"
        in report
    )
    assert "24,700 (receipt)" in report
    assert "319,130" not in report
    assert (
        "Keccak-256 (Swift) | S1-20-160 | — | — | — | — | Pending hardware run"
        in report
    )
    assert "private hardware metadata" not in report
    assert iphone["hardwareModel"] not in report
    assert main(["--output", str(output), "--check"]) == 1


def test_invalid_release_does_not_replace_report(output_dir, release, capsys):
    release["offchain"][0]["sign_call_median_ms"] = -1
    source = output_dir / "release.json"
    source.write_text(json.dumps(release), encoding="utf-8")
    output = output_dir / "report.md"
    output.write_text("existing report", encoding="utf-8")
    assert main(["--output", str(output), "--data", str(source)]) == 2
    assert "finite, nonnegative duration" in capsys.readouterr().err
    assert output.read_text(encoding="utf-8") == "existing report"


def test_unverified_or_nonphysical_swift_export_is_rejected(iphone):
    iphone["runs"][0]["allVerified"] = False
    with pytest.raises(ValueError, match="successful verification"):
        render(iphone=iphone)
    iphone["runs"][0]["allVerified"] = True
    iphone["hardwareModel"] = "Generic desktop"
    with pytest.raises(ValueError, match="hardware export"):
        render(iphone=iphone)


def test_receipt_must_match_formula_and_forks(receipts):
    osaka = receipts["rows"][1]
    osaka["receipt_gas_used"] += 1
    with pytest.raises(ValueError, match="EIP-7623 accounting"):
        render(evm=receipts)
    osaka.update(exec_gas_E=3000, receipt_gas_used=25_480)
    with pytest.raises(ValueError, match="Prague and Osaka parity"):
        render(evm=receipts)


@pytest.fixture
def release_v2():
    return json.loads((ROOT / "benchmarks/v2-release.json").read_text(encoding="utf-8"))


def test_committed_iphone_summary_matches_exports(release_v2: dict) -> None:
    benchmarks = ROOT / "benchmarks"
    pors = load_export(benchmarks / "iphone_pors_s1.json", "PORS-S1")
    baseline = load_export(benchmarks / "iphone_slh_dsa_128s.json", "SLH-DSA-SHA2-128s")
    paired = release_v2["iphone"]
    assert paired == summarize(pors, baseline)
    assert len(paired["porsS1"]["runs"]) == 20


def test_v2_default_and_previews(release_v2, receipts, output_dir):
    release_v2["modeled_widths"].reverse()
    release_v2["c99"] = None
    release_v2["iphone"] = None
    report = render(data=release_v2)
    assert "Pending C99 scalar benchmark (10,000 iterations)" in report
    assert "Pending hardware run" in report
    assert report.index("| 16 | 40 |") < report.index("| 256 | 20 |")
    output = output_dir / "preview.md"
    args = ["--output", str(output)]
    for flag, data in (
        ("--evm-json", receipts),
        ("--evm-v2-json", release_v2["evm_v2"]),
    ):
        path = output_dir / (flag + ".json")
        path.write_text(json.dumps(data), encoding="utf-8")
        args.extend([flag, str(path)])
    assert main(args) == 0
    preview = output.read_text(encoding="utf-8")
    assert "24,700 (receipt)" in preview
    assert "302,720 (uncached CALL)" in preview
    assert "Runtime metadata pending" in preview


@pytest.mark.parametrize(
    "bad",
    [
        "schema",
        "receipt",
        "trace",
        "deploy",
        "fork",
        "duplicate",
        "missing",
        "failures",
        "floor",
        "width",
        "desktop",
        "runtime",
        "c99",
        "phone",
    ],
)
def test_bad_v2_preserves_destination(bad, release_v2, output_dir, monkeypatch):
    import render_benchmarks_md as renderer

    native = release_v2["evm_v2"]
    first = native["rows"][0]
    if bad == "schema":
        release_v2["schema_version"] = 2.0
    elif bad == "receipt":
        first["receipt_gas_used"] += 1
    elif bad == "trace":
        first["exec_gas_E"] += 1
        first["headroom_6T_minus_E"] -= 1
    elif bad == "deploy":
        native["deploy_rows"][0]["gasUsed"] += 1
    elif bad == "fork":
        first["hardfork"] = "other"
    elif bad == "duplicate":
        native["rows"].append(first)
    elif bad == "missing":
        native["rows"].pop()
    elif bad == "failures":
        native["failures"].append("failed")
    elif bad == "floor":
        first["eip7623_floor"] += 1
    elif bad == "width":
        release_v2["modeled_widths"].pop()
    elif bad == "desktop":
        release_v2["offchain"][0]["hardware"] = "Apple M2 Pro"
    elif bad == "runtime":
        release_v2["runtime"]["clz"] = 1
    elif bad == "c99":
        release_v2["c99"]["iterations"] = 10
    else:
        release_v2["iphone"] = {"suite": "PORS-S1"}
    source = output_dir / "default.json"
    monkeypatch.setattr(renderer, "RELEASE", source)
    output = output_dir / "report.md"
    output.write_bytes(b"keep")
    args = ["--output", str(output)]
    assert main(args) == 2
    source.write_text(json.dumps(release_v2), encoding="utf-8")
    assert main(args) == 2
    assert output.read_bytes() == b"keep"


@pytest.mark.parametrize("full_matrix", [False, True], ids=["8-runs", "20-runs"])
def test_v2_phones_are_normalized_and_raw_preview_is_separate(
    release_v2: dict, iphone: dict, full_matrix: bool
) -> None:
    profiles = [("S1-20-160-V2", 8), ("S1-20-160", 1)]
    if full_matrix:
        profiles += [
            ("S1-20-160-STARK", 4),
            ("S1-20-160-BALANCED", 5),
            ("S1-16-128", 3),
        ]
    suite, baseline = synthetic_exports(workers=(1, 6))
    suite["runs"] = [
        {**run, "profile": profile, "paramId": number}
        for profile, number in reversed(profiles)
        for run in reversed(suite["runs"])
    ]
    paired = summarize(suite, baseline)
    release_v2["iphone"] = paired
    report = render(data=release_v2)
    phone_section = report.split("### Physical iPhone\n", 1)[1].split("\n## ", 1)[0]
    rows = [
        line.removeprefix("| ").split(" | ", 3)[:3]
        for line in phone_section.splitlines()
        if line.startswith(("| SLH-DSA-SHA2-128s |", "| PORS-S1 "))
    ]
    assert rows == [["SLH-DSA-SHA2-128s", "—", "1"]] + [
        [f"PORS-S1 {algorithm}", profile, str(workers)]
        for profile, algorithm, workers in product(
            (profile for profile, _ in profiles), ("Keccak-256", "SHA-256"), (1, 6)
        )
    ]
    assert "Pending hardware run" not in report
    iphone["runs"][0]["profile"] = "S1-20-160-V2"
    assert "SHA-256 (CryptoKit) | S1-20-160-V2 | 4 |" in render(
        data=release_v2, iphone=iphone
    )
    with pytest.raises(ValueError, match="Swift benchmark suite"):
        render(iphone=paired)
    paired["sameHardwareModel"] = False
    with pytest.raises(ValueError, match="Phone hardware"):
        render(data=release_v2)
    paired["sameHardwareModel"] = True
    runs = paired["porsS1"]["runs"]
    missing = runs.pop()
    with pytest.raises(ValueError, match="Incomplete phone"):
        render(data=release_v2)
    runs.append(runs[0])
    with pytest.raises(ValueError, match="Invalid phone configuration"):
        render(data=release_v2)
    runs[-1] = missing
    missing["profile"] = "S1-20-134"
    with pytest.raises(ValueError, match="Incomplete phone"):
        render(data=release_v2)


@pytest.mark.parametrize(
    "suffix", [" /" + "Users" + "/demo", " M2 Max", " apple M1 Pro"]
)
def test_hardware_exception_does_not_hide_other_leaks(suffix, monkeypatch):
    import render_benchmarks_md as renderer

    monkeypatch.setattr(renderer, "REPRODUCTION", "Apple M1 Pro" + suffix)
    with pytest.raises(ValueError, match="private path"):
        render()


def test_v2_receipts_match_committed_calldata(release_v2):
    kat = json.loads(
        (ROOT / "vectors/pors_s1_v2_kats.json").read_text(encoding="utf-8")
    )
    fixtures = {
        f"CALL_t{depth}": kat[f"call_t{depth}"]["calldata"] for depth in (0, 4, 6, 8)
    }
    fixtures.update(
        REKEY_02=kat["rekey"]["calldata"],
        CALLREKEY_03=kat["call_rekey"]["call_rekey_03"],
        CARRY_04=kat["call_rekey"]["carry_04"],
    )
    for row in release_v2["evm_v2"]["rows"]:
        if row["op"].startswith("ACTIVATE_"):
            continue
        calldata = bytes.fromhex(fixtures[row["op"]].removeprefix("0x"))
        assert row["calldata_bytes"] == len(calldata)
        assert row["zero_bytes_Z"] == calldata.count(0)
        assert row["floor_binds"] is True
