# SPDX-License-Identifier: MIT
"""Validate current Swift iPhone benchmark exports and compare measured latencies."""

import argparse
import json
import math
import os
import sys
from collections.abc import Collection
from datetime import datetime
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, NoReturn

PORS_SUITE = "PORS-S1"
BASELINE = "SLH-DSA-SHA2-128s"
HASHES = ("Keccak-256", "SHA-256")
PROFILE_IDS = {
    "S1-20-160": 1,
    "S1-16-128": 3,
    "S1-20-160-STARK": 4,
    "S1-20-160-BALANCED": 5,
    "S1-20-160-V2": 8,
}
THERMAL_STATES = ("nominal", "fair", "serious", "critical", "unknown")
MIN_SAMPLES = 30
MAX_SWIFT_INT = 2**63 - 1
MAX_SWIFT_UINT = 2**64 - 1


class ValidationError(ValueError):
    """A benchmark export is malformed or incomplete."""


class Record:
    def __init__(self, value: Any, location: str):
        if type(value) is not dict:
            raise ValidationError(f"{location} must be a JSON object")
        self.value = value
        self.location = location
        self.remaining = set(value)

    def field(self, key: str) -> Any:
        if key not in self.value:
            raise ValidationError(f"{self.location}.{key} is required")
        self.remaining.remove(key)
        return self.value[key]

    def invalid(self, key: str, requirement: str) -> NoReturn:
        raise ValidationError(f"{self.location}.{key} {requirement}")

    def integer(self, key: str, minimum: int = 0, maximum: int = MAX_SWIFT_INT) -> int:
        value = self.field(key)
        if type(value) is not int or value < minimum:
            self.invalid(key, f"must be an integer >= {minimum}")
        if value > maximum:
            self.invalid(key, "exceeds the Swift integer range")
        return value

    def text(self, key: str) -> str:
        value = self.field(key)
        if type(value) is not str or not value.strip() or not value.isprintable():
            self.invalid(key, "must be a nonempty printable string")
        return value

    def choice(self, key: str, allowed: Collection[str]) -> str:
        value = self.text(key)
        if value not in allowed:
            self.invalid(key, "has an unsupported value")
        return value

    def flag(self, key: str) -> bool:
        value = self.field(key)
        if type(value) is not bool:
            self.invalid(key, "must be a boolean")
        return value

    def passed(self, key: str) -> None:
        if not self.flag(key):
            self.invalid(key, "must be true")

    def finish(self) -> None:
        if self.remaining:
            raise ValidationError(f"{self.location} contains unexpected fields")


def positive_number(value: Any, location: str) -> float:
    if type(value) in (float, int):
        try:
            number = float(value)
            if math.isfinite(number) and number > 0:
                return number
        except OverflowError:
            pass
    raise ValidationError(f"{location} must be a finite positive number")


def timing(report: Record, operation: str, count: int) -> dict[str, float]:
    location = f"{report.location}.{operation}"
    record = Record(report.field(operation), location)
    samples = record.field("samplesMs")
    if type(samples) is not list or len(samples) != count:
        record.invalid("samplesMs", f"must contain exactly {count} samples")
    ordered = sorted(
        positive_number(sample, f"{location}.samplesMs[{index}]")
        for index, sample in enumerate(samples)
    )
    lower, upper = ordered[(count - 1) // 2], ordered[count // 2]
    middle_sum = lower + upper
    median = middle_sum / 2 if math.isfinite(middle_sum) else lower / 2 + upper / 2
    p95_index = (95 * count + 99) // 100 - 1
    maximum = ordered[-1]
    summary = {
        "minMs": ordered[0],
        "medianMs": median,
        "p95Ms": ordered[p95_index],
        "maxMs": maximum,
    }
    mean = maximum * (math.fsum(sample / maximum for sample in ordered) / count)
    for key, computed in {**summary, "meanMs": mean}.items():
        reported = positive_number(record.field(key), f"{location}.{key}")
        if key in ("medianMs", "meanMs"):
            matches = math.isclose(reported, computed, rel_tol=1e-12)
        else:
            matches = reported == computed
        if not matches:
            record.invalid(key, "does not match samplesMs")
    record.finish()
    return summary


def device_metadata(report: Record) -> tuple[str, str]:
    report.choice("architecture", ("arm64",))
    hardware = report.text("hardwareModel")
    os_version = report.text("osVersion")
    for key, value in (("hardwareModel", hardware), ("osVersion", os_version)):
        if value.strip().lower() == "unknown":
            report.invalid(key, "must identify the benchmark environment")
    timestamp = report.text("timestampIso8601")
    try:
        parsed_timestamp = datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%S%z")
    except ValueError:
        report.invalid(
            "timestampIso8601", "must be an ISO 8601 timestamp with a time zone"
        )
    if parsed_timestamp.utcoffset() is None:
        report.invalid("timestampIso8601", "must include a time zone")
    return hardware, os_version


def conditions(
    report: Record, start_key: str, end_key: str, warnings: list[str]
) -> dict[str, Any]:
    before = report.choice(start_key, THERMAL_STATES)
    after = report.choice(end_key, THERMAL_STATES)
    low_power = report.flag("isLowPowerModeEnabled")
    current = report.integer("currentRssBytes", minimum=1, maximum=MAX_SWIFT_UINT)
    peak = report.integer("peakRssBytes", minimum=current, maximum=MAX_SWIFT_UINT)
    if before != "nominal" or after != "nominal":
        warnings.append(
            f"{report.location} thermal state {before} → {after}. Check for throttling."
        )
    if low_power:
        warnings.append(f"{report.location} had Low Power Mode enabled.")
    return {
        "thermalStateBefore": before,
        "thermalStateAfter": after,
        "isLowPowerModeEnabled": low_power,
        "currentRssBytes": current,
        "peakRssBytes": peak,
    }


def measurements(report: Record, iterations: int) -> dict[str, Any]:
    report.passed("allVerified")
    return {
        "allVerified": True,
        "keyGenMs": positive_number(
            report.field("keyGenMs"), f"{report.location}.keyGenMs"
        ),
        "sign": timing(report, "sign", iterations),
        "verify": timing(report, "verify", iterations),
    }


def validate_baseline(value: Any, warnings: list[str]) -> tuple[dict, tuple[str, str]]:
    report = Record(value, BASELINE)
    device = device_metadata(report)
    report.choice("algorithm", (BASELINE,))
    iterations = report.integer("iterations", minimum=1)
    warmups = report.integer("warmupIterations")
    summary = {
        "algorithm": BASELINE,
        "mode": report.choice("mode", ("pure-hedged", "pure-deterministic")),
        "messageBytes": report.integer("messageBytes"),
        "signatureBytes": report.integer("signatureBytes", minimum=1),
        "iterations": iterations,
        "warmupIterations": warmups,
        **conditions(report, "thermalStateBefore", "thermalStateAfter", warnings),
        **measurements(report, iterations),
    }
    report.finish()
    if iterations < MIN_SAMPLES:
        warnings.append(
            f"{BASELINE} has {iterations} samples per operation (minimum recommended: {MIN_SAMPLES})."
        )
    return summary, device


def validate_pors_run(
    report: Record,
    iterations: int,
    warmups: int,
    worker_counts: list[int],
    warnings: list[str],
) -> dict[str, Any]:
    algorithm = report.choice("algorithm", HASHES)
    profile = report.choice("profile", PROFILE_IDS)
    report.text("hashBackend")
    if report.integer("paramId") != PROFILE_IDS[profile]:
        report.invalid("paramId", "does not match profile")
    for key in ("n", "xmssHeight", "porsHeight", "k", "z", "l", "s", "mMax"):
        report.integer(key, minimum=1)
    for key in (
        "keyGenHashCalls",
        "keyGenHashUnits",
        "signHashCallsMedian",
        "signHashUnitsMedian",
        "verifyHashCallsMedian",
        "verifyHashUnitsMedian",
    ):
        report.integer(key, maximum=MAX_SWIFT_UINT)
    workers = report.integer("workers", minimum=1)
    if workers not in worker_counts:
        report.invalid("workers", "is absent from suite workerCounts")
    if report.integer("keyGenWorkers", minimum=1) != max(worker_counts):
        report.invalid("keyGenWorkers", "must match the largest suite worker count")
    if report.integer("iterations", minimum=1) != iterations:
        report.invalid("iterations", "does not match the suite count")
    if report.integer("warmupIterations") != warmups:
        report.invalid("warmupIterations", "does not match the suite count")
    # Swift omits this optional Bool for the first worker count, used as the reference.
    parallel_checked = (
        workers != worker_counts[0] or "parallelMatchesSerial" in report.value
    )
    if parallel_checked:
        report.passed("parallelMatchesSerial")
    sig_min = report.integer("signatureBytesMin", minimum=1)
    sig_median = report.integer("signatureBytesMedian", minimum=sig_min)
    sig_max = report.integer("signatureBytesMax", minimum=sig_median)
    summary = {
        "algorithm": f"PORS-S1 {algorithm}",
        "profile": profile,
        "workers": workers,
        "keyGenWorkers": max(worker_counts),
        "iterations": iterations,
        "warmupIterations": warmups,
        "signatureBytes": {"min": sig_min, "median": sig_median, "max": sig_max},
        "parallelMatchesSerial": True if parallel_checked else None,
        **conditions(report, "thermalStateBefore", "thermalStateAfter", warnings),
        **measurements(report, iterations),
    }
    report.finish()
    return summary


def validate_pors(value: Any, warnings: list[str]) -> tuple[dict, tuple[str, str]]:
    report = Record(value, "PORS-S1")
    device = device_metadata(report)
    report.choice("suite", (PORS_SUITE,))
    report.text("cpuBrand")
    report.integer("activeProcessorCount", minimum=1)
    report.integer("physicalMemoryBytes", minimum=1, maximum=MAX_SWIFT_UINT)
    report.passed("allVerified")
    iterations = report.integer("iterations", minimum=1)
    warmups = report.integer("warmupIterations")
    worker_counts = report.field("workerCounts")
    if (
        type(worker_counts) is not list
        or not worker_counts
        or any(
            type(count) is not int or not 1 <= count <= MAX_SWIFT_INT
            for count in worker_counts
        )
        or len(set(worker_counts)) != len(worker_counts)
    ):
        report.invalid("workerCounts", "must contain distinct positive integers")
    run_values = report.field("runs")
    if type(run_values) is not list or not run_values:
        report.invalid("runs", "must contain at least one benchmark run")
    environment = conditions(report, "thermalStateStart", "thermalStateEnd", warnings)
    runs = []
    configs = set()
    for index, run_value in enumerate(run_values):
        run = Record(run_value, f"PORS-S1.runs[{index}]")
        summary = validate_pors_run(run, iterations, warmups, worker_counts, warnings)
        if summary["peakRssBytes"] > environment["peakRssBytes"]:
            run.invalid("peakRssBytes", "exceeds the suite peak")
        config = (summary["algorithm"], summary["profile"], summary["workers"])
        if config in configs:
            run.invalid(
                "workers", "duplicates an algorithm, profile and worker configuration"
            )
        configs.add(config)
        runs.append(summary)
    profiles = {run["profile"] for run in runs}
    expected = {
        (f"PORS-S1 {algorithm}", profile, workers)
        for algorithm in HASHES
        for profile in profiles
        for workers in worker_counts
    }
    if configs != expected:
        report.invalid(
            "runs", "must cover both hashes for every exported profile and worker count"
        )
    report.finish()
    if iterations < MIN_SAMPLES:
        warnings.append(
            f"PORS-S1 has {iterations} samples per operation (minimum recommended: {MIN_SAMPLES})."
        )
    return {
        "suite": PORS_SUITE,
        "allVerified": True,
        "iterations": iterations,
        "warmupIterations": warmups,
        "workerCounts": worker_counts,
        **environment,
        "runs": runs,
    }, device


def summarize(pors_export: Any, slh_export: Any) -> dict[str, Any]:
    """Produce a normalized report without copying device identifiers or free-form metadata."""
    warnings: list[str] = []
    pors, pors_device = validate_pors(pors_export, warnings)
    baseline, baseline_device = validate_baseline(slh_export, warnings)
    same_hardware = pors_device[0] == baseline_device[0]
    same_os = pors_device[1] == baseline_device[1]
    if not same_hardware:
        warnings.append("Hardware identifiers differ between the exports.")
    if not same_os:
        warnings.append("OS version strings differ between the exports.")
    for index, run in enumerate(pors["runs"]):
        run["speedupVsBaseline"] = {
            operation: {
                statistic: positive_number(
                    baseline[operation][f"{statistic}Ms"]
                    / run[operation][f"{statistic}Ms"],
                    f"PORS-S1.runs[{index}].speedupVsBaseline.{operation}.{statistic}",
                )
                for statistic in ("median", "p95")
            }
            for operation in ("sign", "verify")
        }
    return {
        "baseline": baseline,
        "porsS1": pors,
        "sameHardwareModel": same_hardware,
        "sameOsVersion": same_os,
        "warnings": warnings,
    }


def render_markdown(summary: dict[str, Any]) -> str:
    lines = [
        "# iPhone benchmark comparison",
        "",
        (
            "Latency is in milliseconds (min / median / nearest-rank p95 / max). "
            "Speedup is SLH-DSA latency divided by PORS-S1 latency (median / p95)."
        ),
        "",
        (
            "| Benchmark | Configuration | N | Warmups | Sign (ms) | Verify (ms) | "
            "Sign speedup | Verify speedup | Peak RSS (MiB) |"
        ),
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for run in (summary["baseline"], *summary["porsS1"]["runs"]):
        config = (
            f"{run['profile']}, {run['workers']} workers"
            if "profile" in run
            else run["mode"]
        )
        latencies = [
            " / ".join(
                f"{run[op][key]:.6g}" for key in ("minMs", "medianMs", "p95Ms", "maxMs")
            )
            for op in ("sign", "verify")
        ]
        speedup = run.get("speedupVsBaseline")
        ratios = [
            " / ".join(f"{speedup[op][key]:.4g}×" for key in ("median", "p95"))
            if speedup
            else "—"
            for op in ("sign", "verify")
        ]
        cells = [
            run["algorithm"],
            config,
            str(run["iterations"]),
            str(run["warmupIterations"]),
            *latencies,
            *ratios,
            f"{run['peakRssBytes'] / (1024**2):.2f}",
        ]
        lines.append("| " + " | ".join(cells) + " |")
    if summary["warnings"]:
        lines.extend(
            [
                "",
                "## Warnings",
                "",
                *(f"- {warning}" for warning in summary["warnings"]),
            ]
        )
    return "\n".join(lines) + "\n"


def reject_nonstandard_number(_token: str) -> None:
    raise ValidationError("contains a non-finite JSON number")


def unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError("contains a duplicate JSON field")
        result[key] = value
    return result


def load_export(path: Path, label: str) -> Any:
    try:
        with path.open(encoding="utf-8") as source:
            return json.load(
                source,
                object_pairs_hook=unique_fields,
                parse_constant=reject_nonstandard_number,
            )
    except json.JSONDecodeError as error:
        raise ValidationError(
            f"{label} contains malformed JSON at line {error.lineno}, column {error.colno}"
        ) from None
    except ValidationError as error:
        raise ValidationError(f"{label} {error}") from None
    except (ValueError, RecursionError):
        raise ValidationError(f"{label} contains invalid JSON or UTF-8") from None
    except OSError:
        raise ValidationError(f"could not read the {label} export") from None


def write_report(output: Path, content: str, input_paths: tuple[Path, Path]) -> None:
    temporary = None
    try:
        if output.exists() and any(output.samefile(path) for path in input_paths):
            raise ValidationError("output must not overwrite an input export")
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=output.parent, delete=False
        ) as stream:
            temporary = Path(stream.name)
            stream.write(content)
        os.replace(temporary, output)
    except OSError:
        raise ValidationError("could not write the output report") from None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "pors_json", type=Path, help="PORS-S1 suite export with both hashes"
    )
    parser.add_argument("slh_json", type=Path, help=f"{BASELINE} export")
    parser.add_argument("--format", choices=("md", "json"), default="md")
    parser.add_argument("--out", type=Path, help="output file (default: stdout)")
    args = parser.parse_args(argv)
    try:
        summary = summarize(
            load_export(args.pors_json, "PORS-S1"),
            load_export(args.slh_json, BASELINE),
        )
        if args.format == "json":
            content = json.dumps(summary, indent=2, allow_nan=False) + "\n"
        else:
            content = render_markdown(summary)
        if args.out is None:
            sys.stdout.write(content)
        else:
            write_report(args.out, content, (args.pors_json, args.slh_json))
    except ValidationError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
