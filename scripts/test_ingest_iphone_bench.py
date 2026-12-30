# SPDX-License-Identifier: MIT
"""Synthetic in-memory fixtures shaped like the Swift Codable exports."""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ingest_iphone_bench import (
    ValidationError,
    load_export,
    main,
    render_markdown,
    summarize,
)


def synthetic_timings(samples):
    ordered = sorted(samples)
    count = len(ordered)
    return {
        "samplesMs": samples,
        "minMs": ordered[0],
        "medianMs": (ordered[(count - 1) // 2] + ordered[count // 2]) / 2,
        "p95Ms": ordered[(95 * count - 1) // 100],
        "maxMs": ordered[-1],
        "meanMs": sum(ordered) / count,
    }


def synthetic_exports(count=30, workers=(1,)):
    # All device metadata and latency/RSS values are fabricated.
    device = {
        "hardwareModel": "Synthetic iPhone fixture",
        "architecture": "arm64",
        "osVersion": "Synthetic OS fixture",
        "timestampIso8601": "2000-01-01T00:00:00Z",
    }
    common = {
        "allVerified": True,
        "iterations": count,
        "warmupIterations": 3,
        "isLowPowerModeEnabled": False,
        "currentRssBytes": 32 * 1024**2,
        "peakRssBytes": 48 * 1024**2,
    }
    conditions = {"thermalStateBefore": "nominal", "thermalStateAfter": "nominal"}
    samples = list(range(count, 0, -1))
    runs = []
    for algorithm, scale, backend in (
        ("Keccak-256", 1, "Pure Swift Keccak-256"),
        ("SHA-256", 0.5, "Apple CryptoKit SHA256 (ARMv8 SHA2)"),
    ):
        for index, worker_count in enumerate(workers):
            run = {
                **common,
                **conditions,
                "algorithm": algorithm,
                "hashBackend": backend,
                "profile": "S1-16-128",
                "paramId": 3,
                "n": 16,
                "xmssHeight": 14,
                "porsHeight": 16,
                "k": 10,
                "z": 14,
                "l": 22,
                "s": 1000,
                "mMax": 107,
                "workers": worker_count,
                "keyGenMs": 1.25,
                "keyGenWorkers": max(workers),
                "keyGenHashCalls": 20,
                "keyGenHashUnits": 20,
                "sign": synthetic_timings([sample * scale for sample in samples]),
                "verify": synthetic_timings([sample * scale / 8 for sample in samples]),
                "signHashCallsMedian": 10,
                "signHashUnitsMedian": 10,
                "verifyHashCallsMedian": 5,
                "verifyHashUnitsMedian": 5,
                "signatureBytesMin": 1600,
                "signatureBytesMedian": 1800,
                "signatureBytesMax": 2000,
            }
            if index:
                run["parallelMatchesSerial"] = True
            runs.append(run)
    pors = {
        **device,
        **common,
        "suite": "PORS-S1",
        "cpuBrand": "Synthetic CPU fixture",
        "activeProcessorCount": 6,
        "physicalMemoryBytes": 2 * 1024**3,
        "thermalStateStart": "nominal",
        "thermalStateEnd": "nominal",
        "workerCounts": list(workers),
        "runs": runs,
    }
    baseline = {
        **device,
        **common,
        **conditions,
        "algorithm": "SLH-DSA-SHA2-128s",
        "mode": "pure-hedged",
        "messageBytes": 32,
        "signatureBytes": 7856,
        "keyGenMs": 2.5,
        "sign": synthetic_timings([4 * sample for sample in samples]),
        "verify": synthetic_timings([sample / 4 for sample in samples]),
    }
    return pors, baseline


class BenchSummaryTests(unittest.TestCase):
    def test_ingests_v2_alongside_existing_profile(self):
        pors, baseline = synthetic_exports(workers=(1, 4))
        pors["runs"] += [
            {
                **run,
                "profile": "S1-20-160-V2",
                "paramId": 8,
                "n": 20,
                "xmssHeight": 15,
                "porsHeight": 18,
                "k": 11,
                "z": 2,
                "l": 27,
                "s": 1231,
                "mMax": 121,
                "signatureBytesMin": 3423,
                "signatureBytesMedian": 3463,
                "signatureBytesMax": 3503,
            }
            for run in pors["runs"]
        ]
        summary = summarize(pors, baseline)
        self.assertEqual(
            [run["profile"] for run in summary["porsS1"]["runs"]],
            ["S1-16-128"] * 4 + ["S1-20-160-V2"] * 4,
        )
        self.assertEqual(summary["warnings"], [])
        self.assertIn("S1-20-160-V2, 4 workers", render_markdown(summary))

        pors["runs"][-1]["paramId"] = 1
        with self.assertRaisesRegex(ValidationError, "paramId does not match profile"):
            summarize(pors, baseline)

    def test_exact_statistics_and_both_hash_speedups(self):
        pors, baseline = synthetic_exports()
        baseline["sign"] = synthetic_timings([300, 200, *range(112, 0, -4)])
        summary = summarize(pors, baseline)
        keccak, sha = summary["porsS1"]["runs"]

        self.assertEqual(
            keccak["sign"], {"minMs": 1, "medianMs": 15.5, "p95Ms": 29, "maxMs": 30}
        )
        self.assertEqual(
            sha["verify"],
            {"minMs": 0.0625, "medianMs": 0.96875, "p95Ms": 1.8125, "maxMs": 1.875},
        )
        self.assertEqual(
            summary["baseline"]["sign"],
            {"minMs": 4, "medianMs": 62, "p95Ms": 200, "maxMs": 300},
        )
        self.assertEqual(
            keccak["speedupVsBaseline"]["sign"], {"median": 4, "p95": 200 / 29}
        )
        self.assertEqual(
            sha["speedupVsBaseline"]["sign"], {"median": 8, "p95": 400 / 29}
        )
        self.assertEqual(keccak["speedupVsBaseline"]["verify"], {"median": 2, "p95": 2})
        self.assertEqual(sha["speedupVsBaseline"]["verify"], {"median": 4, "p95": 4})
        self.assertEqual(summary["warnings"], [])

    def test_odd_median_and_nearest_rank_on_percentile_boundary(self):
        summary = summarize(*synthetic_exports(count=31))
        self.assertEqual(summary["porsS1"]["runs"][0]["sign"]["medianMs"], 16)
        summary = summarize(*synthetic_exports(count=40))
        self.assertEqual(summary["porsS1"]["runs"][0]["sign"]["p95Ms"], 38)

    def test_keeps_each_worker_configuration_in_export_order(self):
        summary = summarize(*synthetic_exports(workers=(4, 1)))
        runs = summary["porsS1"]["runs"]
        self.assertEqual([run["workers"] for run in runs], [4, 1, 4, 1])
        self.assertEqual(
            [run["parallelMatchesSerial"] for run in runs], [None, True, None, True]
        )

    def test_warns_about_thermal_throttling_and_low_power_at_each_level(self):
        pors, baseline = synthetic_exports()
        pors["thermalStateEnd"] = "fair"
        pors["runs"][1]["thermalStateBefore"] = "serious"
        pors["runs"][1]["isLowPowerModeEnabled"] = True
        baseline["thermalStateAfter"] = "critical"
        baseline["isLowPowerModeEnabled"] = True
        summary = summarize(pors, baseline)
        self.assertEqual(len(summary["warnings"]), 5)
        text = render_markdown(summary)
        for expected in (
            "nominal → fair",
            "serious → nominal",
            "nominal → critical",
            "Low Power Mode",
            "throttling",
        ):
            self.assertIn(expected, text)

    def test_unknown_thermal_state_is_reported_as_warning(self):
        pors, baseline = synthetic_exports()
        baseline["thermalStateBefore"] = "unknown"
        warnings = summarize(pors, baseline)["warnings"]
        self.assertEqual(len(warnings), 1)
        self.assertIn("unknown → nominal", warnings[0])

    def test_small_exports_warn_and_zero_warmups_are_valid(self):
        pors, baseline = synthetic_exports(count=1)
        for report in (pors, baseline, *pors["runs"]):
            report["warmupIterations"] = 0
        summary = summarize(pors, baseline)
        self.assertEqual(len(summary["warnings"]), 2)
        self.assertTrue(all("30" in warning for warning in summary["warnings"]))
        self.assertEqual(summary["baseline"]["warmupIterations"], 0)
        self.assertEqual(summary["baseline"]["sign"]["p95Ms"], 4)

    def test_flags_hardware_and_os_mismatches_without_emitting_metadata(self):
        pors, baseline = synthetic_exports()
        baseline["hardwareModel"] = "Other synthetic device"
        baseline["osVersion"] = "Other synthetic OS"
        summary = summarize(pors, baseline)
        self.assertFalse(summary["sameHardwareModel"])
        self.assertFalse(summary["sameOsVersion"])
        self.assertEqual(len(summary["warnings"]), 2)
        for text in (render_markdown(summary), json.dumps(summary)):
            self.assertNotIn("Synthetic", text)
            self.assertNotIn("Other synthetic", text)

    def test_rejects_missing_swift_fields(self):
        for target, key in (
            ("pors", "hardwareModel"),
            ("pors", "cpuBrand"),
            ("pors", "thermalStateEnd"),
            ("run", "hashBackend"),
            ("run", "peakRssBytes"),
            ("slh", "warmupIterations"),
            ("slh", "thermalStateBefore"),
            ("slh", "isLowPowerModeEnabled"),
            ("slh", "timestampIso8601"),
        ):
            with self.subTest(target=target, key=key):
                pors, baseline = synthetic_exports()
                reports = {"pors": pors, "run": pors["runs"][0], "slh": baseline}
                del reports[target][key]
                with self.assertRaisesRegex(ValidationError, rf"\.{key} is required"):
                    summarize(pors, baseline)

    def test_rejects_missing_timing_fields(self):
        pors, baseline = synthetic_exports()
        del baseline["verify"]["p95Ms"]
        with self.assertRaisesRegex(ValidationError, r"verify\.p95Ms is required"):
            summarize(pors, baseline)

    def test_rejects_failed_or_nonboolean_verification(self):
        for target in ("pors", "run", "slh"):
            for value in (False, 1, "true", None):
                with self.subTest(target=target, value=value):
                    pors, baseline = synthetic_exports()
                    reports = {"pors": pors, "run": pors["runs"][0], "slh": baseline}
                    reports[target]["allVerified"] = value
                    with self.assertRaisesRegex(
                        ValidationError, r"\.allVerified must be"
                    ):
                        summarize(pors, baseline)

    def test_rejects_failed_or_missing_worker_agreement(self):
        for bad_flag in (False, None, 1):
            with self.subTest(bad_flag=bad_flag):
                pors, baseline = synthetic_exports(workers=(1, 4))
                pors["runs"][1]["parallelMatchesSerial"] = bad_flag
                with self.assertRaisesRegex(
                    ValidationError, "parallelMatchesSerial must be"
                ):
                    summarize(pors, baseline)
        del pors["runs"][1]["parallelMatchesSerial"]
        with self.assertRaisesRegex(
            ValidationError, "parallelMatchesSerial is required"
        ):
            summarize(pors, baseline)

    def test_rejects_missing_hash_and_duplicate_configuration(self):
        pors, baseline = synthetic_exports()
        missing = pors["runs"].pop()
        with self.assertRaisesRegex(ValidationError, "must cover both hashes"):
            summarize(pors, baseline)
        pors["runs"].extend([missing, missing])
        with self.assertRaisesRegex(ValidationError, "duplicates an algorithm"):
            summarize(pors, baseline)

    def test_rejects_invalid_device_and_run_metadata(self):
        for key, value in (
            ("hardwareModel", ""),
            ("osVersion", 17),
            ("timestampIso8601", "2000-01-01T00:00:00"),
            ("architecture", "x86_64"),
            ("thermalStateBefore", "hot"),
            ("isLowPowerModeEnabled", "false"),
            ("warmupIterations", -1),
            ("iterations", True),
            ("iterations", 0),
            ("mode", "invalid"),
            ("algorithm", "invalid"),
        ):
            with self.subTest(key=key, value=value):
                pors, baseline = synthetic_exports()
                baseline[key] = value
                with self.assertRaisesRegex(ValidationError, rf"\.{key} "):
                    summarize(pors, baseline)

    def test_rejects_run_counts_that_disagree_with_suite(self):
        for key, value in (("iterations", 29), ("warmupIterations", 0), ("workers", 2)):
            with self.subTest(key=key):
                pors, baseline = synthetic_exports()
                pors["runs"][0][key] = value
                with self.assertRaisesRegex(ValidationError, rf"\.{key} "):
                    summarize(pors, baseline)

    def test_rejects_wrong_sample_count(self):
        pors, baseline = synthetic_exports()
        baseline["verify"]["samplesMs"].pop()
        with self.assertRaisesRegex(
            ValidationError, "verify.samplesMs must contain exactly 30"
        ):
            summarize(pors, baseline)

    def test_rejects_nonpositive_nonfinite_and_non_numeric_latencies(self):
        for value in (0, -1, float("nan"), float("inf"), True, "2", 10**400):
            with self.subTest(value=value):
                pors, baseline = synthetic_exports()
                pors["runs"][1]["sign"]["samplesMs"][0] = value
                with self.assertRaisesRegex(
                    ValidationError, r"sign\.samplesMs\[0\] must be a finite"
                ):
                    summarize(pors, baseline)

    def test_rejects_reported_statistics_that_disagree_with_samples(self):
        pors, baseline = synthetic_exports()
        baseline["sign"]["medianMs"] += 1
        with self.assertRaisesRegex(
            ValidationError, "medianMs does not match samplesMs"
        ):
            summarize(pors, baseline)

    def test_rejects_invalid_keygen_latency(self):
        pors, baseline = synthetic_exports()
        baseline["keyGenMs"] = 0
        with self.assertRaisesRegex(
            ValidationError, "keyGenMs must be a finite positive number"
        ):
            summarize(pors, baseline)

    def test_rejects_invalid_peak_rss(self):
        for value in (0, -1, 80.5, True, 1, 2**64):
            with self.subTest(value=value):
                pors, baseline = synthetic_exports()
                baseline["peakRssBytes"] = value
                with self.assertRaisesRegex(ValidationError, r"\.peakRssBytes "):
                    summarize(pors, baseline)

    def test_rejects_unexpected_export_fields(self):
        pors, baseline = synthetic_exports()
        baseline["unexpected"] = True
        with self.assertRaisesRegex(ValidationError, "contains unexpected fields"):
            summarize(pors, baseline)


class JsonInputTests(unittest.TestCase):
    def test_rejects_malformed_json(self):
        with (
            patch.object(Path, "open", return_value=io.StringIO('{"runs": [}')),
            self.assertRaisesRegex(ValidationError, "malformed JSON at line 1"),
        ):
            load_export(Path("synthetic.json"), "PORS-S1")

    def test_rejects_duplicate_fields(self):
        with (
            patch.object(
                Path, "open", return_value=io.StringIO('{"a": false, "a": true}')
            ),
            self.assertRaisesRegex(ValidationError, "duplicate JSON field"),
        ):
            load_export(Path("synthetic.json"), "PORS-S1")

    def test_rejects_nonstandard_json_numbers(self):
        for token in ("NaN", "Infinity", "-Infinity"):
            with (
                self.subTest(token=token),
                patch.object(
                    Path, "open", return_value=io.StringIO('{"a": ' + token + "}")
                ),
                self.assertRaisesRegex(ValidationError, "non-finite JSON number"),
            ):
                load_export(Path("synthetic.json"), "PORS-S1")

    def test_rejects_non_object_exports(self):
        _, baseline = synthetic_exports()
        with self.assertRaisesRegex(ValidationError, "must be a JSON object"):
            summarize([], baseline)


class CliTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.pors_path = self.directory / "synthetic-pors.json"
        self.slh_path = self.directory / "synthetic-slh.json"
        for path, export in zip((self.pors_path, self.slh_path), synthetic_exports()):
            path.write_text(json.dumps(export), encoding="utf-8")
        self.args = [str(self.pors_path), str(self.slh_path)]

    def test_default_markdown_to_stdout(self):
        with redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(main(self.args), 0)
        markdown = stdout.getvalue()
        self.assertIn("| Peak RSS (MiB) |", markdown)
        self.assertIn("| SLH-DSA-SHA2-128s |", markdown)
        self.assertIn("| PORS-S1 Keccak-256 |", markdown)
        self.assertIn("| PORS-S1 SHA-256 |", markdown)
        self.assertIn("4× / 4×", markdown)

    def test_json_to_output_file(self):
        output = self.directory / "summary.json"
        with redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(
                main(self.args + ["--format", "json", "--out", str(output)]), 0
            )
        self.assertEqual(stdout.getvalue(), "")
        summary = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(summary["baseline"]["iterations"], 30)
        self.assertEqual(summary["porsS1"]["runs"][0]["peakRssBytes"], 48 * 1024**2)
        self.assertTrue(summary["sameHardwareModel"])
        self.assertTrue(summary["sameOsVersion"])

    def test_validation_failure_keeps_output_file_and_stdout_untouched(self):
        output = self.directory / "summary.md"
        output.write_text("existing report", encoding="utf-8")
        self.slh_path.write_text("{", encoding="utf-8")
        with (
            redirect_stderr(io.StringIO()) as stderr,
            redirect_stdout(io.StringIO()) as stdout,
        ):
            self.assertEqual(main(self.args + ["--out", str(output)]), 2)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("SLH-DSA-SHA2-128s contains malformed JSON", stderr.getvalue())
        self.assertNotIn(str(self.directory), stderr.getvalue())
        self.assertEqual(output.read_text(encoding="utf-8"), "existing report")

    def test_output_cannot_overwrite_input_export(self):
        original = self.pors_path.read_bytes()
        with redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(main(self.args + ["--out", str(self.pors_path)]), 2)
        self.assertIn("output must not overwrite an input export", stderr.getvalue())
        self.assertEqual(self.pors_path.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
