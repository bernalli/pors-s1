# SPDX-License-Identifier: MIT
"""Render BENCHMARKS.md from repository tables and optional benchmark JSON."""

from __future__ import annotations

import argparse
import json
import re
import sys
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PARETO = "PARETO_VERIFIED.md"
CURVE = "analysis/06-t3-montecarlo-and-q-degradation.md"
BRIEF = "analysis/07-eip7623-calldata-compression-brief.md"
RUST = "rust/README.md"
SHA = "offchain-sha256-bench/README.md"
BLAKE = "offchain-blake3-bench/README.md"
SWIFT = "iphone-pors-s1-bench/README.md"
FORKS = ("prague", "osaka")
EVM_PROFILES = ("S1-20-160", "S1-20-134", "S1-16-128")
BASELINES = (
    "SLH-DSA-SHA2-128s",
    "leanSPHINCS-160",
    "Falcon-512",
    "ML-DSA-65",
    "Ed25519",
)
PHONE_HASHES = {"SHA-256": "SHA-256 (CryptoKit)", "Keccak-256": "Keccak-256 (Swift)"}
RELEASE_BACKENDS = (
    "Keccak-256",
    "ARMv8 SHA-256",
    "BLAKE3 NEON 4×",
    *PHONE_HASHES.values(),
)
MISSING = "—"
PENDING = "Pending hardware run"
SHA_HEADERS = (
    "Profile",
    "Keygen (ms)",
    "Sign CALL (ms)",
    "Sign REKEY (ms)",
    "Verify CALL (µs)",
    "Verify REKEY (µs)",
)
MATCHED_HEADERS = (
    "Backend",
    "Profile",
    "Keygen 1 / 4 (s)",
    "Sign CALL 1 / 4 (ms)",
    "Sign REKEY 1 / 4 (ms)",
    "Verify CALL / REKEY (µs)",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def source_table(path, *headers, heading=""):
    """Read a specific pipe table, preserving printed precision and units."""
    document = (ROOT / path).read_text(encoding="utf-8")
    if heading:
        _, separator, document = document.partition(f"\n{heading}\n")
        require(separator, f"Missing heading in {path}")
        level = heading.split()[0]
        document = re.split(rf"(?m)^#{{1,{len(level)}}} ", document, maxsplit=1)[0]
    matches = []
    for block in re.findall(r"(?m)(?:^\|.*\|\n?)+", document):
        cells = [
            [
                cell.strip().replace("`", "").replace("**", "")
                for cell in line[1:-1].split("|")
            ]
            for line in block.splitlines()
        ]
        if tuple(cells[0][: len(headers)]) != headers:
            continue
        require(len(cells) >= 3, f"Empty table in {path}")
        require(
            all(len(row) == len(cells[0]) for row in cells[2:]),
            f"Malformed table in {path}",
        )
        matches.append([dict(zip(cells[0], row)) for row in cells[2:]])
    require(len(matches) == 1, f"Expected one {' / '.join(headers)} table in {path}")
    return matches[0]


def markdown(headers, rows, columns=None):
    if columns is not None:
        rows = ([row[column] for column in columns] for row in rows)
    return "\n".join(
        "| " + " | ".join(map(str, row)) + " |"
        for row in (headers, ["---"] * len(headers), *rows)
    )


def read_json(path, label):
    try:
        data = json.loads(path.read_text(encoding="utf-8"), parse_float=Decimal)
    except (OSError, ValueError):
        raise ValueError(f"{label} must be a readable JSON object") from None
    require(isinstance(data, dict), f"{label} must be a JSON object")
    return data


def json_rows(data, key, label):
    rows = data.get(key)
    require(
        isinstance(rows, list) and all(isinstance(row, dict) for row in rows),
        f"Invalid {label} rows",
    )
    return rows


def integer(row, key, minimum=0):
    value = row.get(key)
    require(
        type(value) is int and value >= minimum, f"{key} must be an integer ≥ {minimum}"
    )
    return value


def milliseconds(row, key):
    value = row.get(key)
    require(
        type(value) in (int, float, Decimal) and 0 <= value < 10**12,
        f"{key} must be a finite, nonnegative duration in ms",
    )
    return f"{value:,.3f}"


def measured_call():
    """Return the published S1-20-160 CALL measurement in receipt column order."""
    layout = source_table(BRIEF, "Section (×2 sigs)", "Bytes")
    packages = source_table(BRIEF, "Package", "ΔB/tx", "T")
    total = next(row for row in layout if row["Section (×2 sigs)"] == "Total")
    baseline = next(row for row in packages if row["Package"] == "Baseline [U]")
    size, tokens, gas, headroom = (
        int(value.replace(",", ""))
        for value in (
            total["Bytes"],
            baseline["T"],
            baseline["Tx gas"],
            baseline["Headroom 6T−E [E]"],
        )
    )
    zero, remainder = divmod(4 * size - tokens, 3)
    floor = 21_000 + 10 * tokens
    require(
        remainder == 0 and 0 <= zero <= size and headroom >= 0 and gas == floor,
        "Published CALL measurement disagrees with EIP-7623 accounting",
    )
    return (
        size,
        size - zero,
        zero,
        tokens,
        4 * tokens,
        6 * tokens - headroom,
        floor,
        headroom,
        gas,
    )


def accounting(row):
    size = integer(row, "calldata_bytes", 1)
    nonzero = integer(row, "nonzero_bytes_N")
    zero = integer(row, "zero_bytes_Z")
    tokens = integer(row, "tokens_T")
    execution = integer(row, "exec_gas_E")
    receipt = integer(row, "receipt_gas_used")
    require(
        size == nonzero + zero and tokens == 4 * nonzero + zero,
        "Inconsistent Anvil calldata",
    )
    floor = 21_000 + 10 * tokens
    standard = 21_000 + 4 * tokens + execution
    require(
        receipt == max(standard, floor),
        "Anvil receipt disagrees with EIP-7623 accounting",
    )
    return (
        size,
        nonzero,
        zero,
        tokens,
        4 * tokens,
        execution,
        floor,
        6 * tokens - execution,
        receipt,
    )


V2 = "S1-20-160-V2"
LEGACY_PHONE_PROFILES = (V2, "S1-20-160")
PHONE_PROFILES = (
    *LEGACY_PHONE_PROFILES,
    "S1-20-160-STARK",
    "S1-20-160-BALANCED",
    "S1-16-128",
)
PHONE_WORKERS = (1, 6)
V2_PROFILES = (V2, V2 + "-SHA2", V2 + "-D2", V2 + "-D2C")
V2_OPS = (
    "CALL_t0",
    "CALL_t4",
    "CALL_t6",
    "CALL_t8",
    "REKEY_02",
    "CALLREKEY_03",
    "CARRY_04",
    "ACTIVATE_t4",
    "ACTIVATE_t6",
    "ACTIVATE_t8",
)
DEPLOYS = (
    "PorsS1Account (v2)",
    "PorsS1XmssCache deployer",
    "XmssCache t=4",
    "XmssCache t=6",
    "XmssCache t=8",
)
WIDTHS = (16, 32, 48, 64, 80, 96, 128, 256)
RELEASE = ROOT / "benchmarks/v2-release.json"


def v2_receipt_data(data):
    require(
        isinstance(data, dict) and data.get("failures") == [], "Invalid V2 Anvil report"
    )
    receipts, deployments = {}, {}
    for row in json_rows(data, "rows", "V2 Anvil"):
        op, fork = row.get("op"), row.get("hardfork")
        require(
            row.get("profile") == V2 and op in V2_OPS and fork in FORKS,
            "Unknown V2 workload",
        )
        require((op, fork) not in receipts, "Duplicate V2 workload")
        values = accounting(row)
        tokens, floor, headroom = values[3], values[6], values[7]
        require(
            integer(row, "eip7623_floor") == floor
            and integer(row, "six_T") == 6 * tokens
            and integer(row, "headroom_6T_minus_E", -(2**63)) == headroom
            and row.get("floor_binds") is (headroom >= 0)
            and (op.startswith("ACTIVATE_") or headroom >= 0)
            and row.get("matches_eip7623_model") is True,
            "Inconsistent V2 floor or headroom",
        )
        receipts[op, fork] = values
    for row in json_rows(data, "deploy_rows", "V2 deploy"):
        item, fork = row.get("item"), row.get("hardfork")
        require(item in DEPLOYS and fork in FORKS, "Unknown V2 deployment")
        require((item, fork) not in deployments, "Duplicate V2 deployment")
        deployments[item, fork] = integer(row, "gasUsed", 1)
    for matrix, names in ((receipts, V2_OPS), (deployments, DEPLOYS)):
        for name in names:
            require(
                (name, "prague") in matrix
                and matrix[name, "prague"] == matrix.get((name, "osaka")),
                "Missing V2 row or Prague/Osaka parity failure",
            )
    return (
        {op: receipts[op, "prague"] for op in V2_OPS},
        {name: deployments[name, "prague"] for name in DEPLOYS},
    )


def v2_evm_sections(receipts, deployments, runtime):
    sections = ["### Keccak V2 transaction receipts"]
    if runtime is None:
        sections.append("Runtime metadata pending for this preview.")
    else:
        require(
            isinstance(runtime, dict)
            and runtime.get("parity") is True
            and integer(runtime, "clz") == 0,
            "Invalid runtime parity or CLZ count",
        )
        sizes = runtime.get("bytes")
        require(isinstance(sizes, dict), "Missing runtime sizes")
        rows = []
        for contract in ("PorsS1Account", "PorsS1Factory", "PorsS1XmssCache"):
            size = integer(sizes, contract, 1)
            require(size <= 24576, "Runtime exceeds the contract size limit")
            rows.append((f"`{contract}`", f"{size:,} B", f"{24576 - size:,}"))
        sections += [
            (
                "Prague and Osaka runtimes are byte-identical with zero executable CLZ opcodes. "
                "[Runtime check](contracts/check_runtime.py)"
            ),
            markdown(("Contract", "Runtime", "Bytes below 24,576 B"), rows),
        ]
    rows = []
    for op, (size, _, zeros, _, _, execution, _, headroom, gas) in receipts.items():
        name, suffix = op.split("_")
        depth = suffix.removeprefix("t") if suffix.startswith("t") else "0"
        rows.append(
            (
                f"`{name}`, `t = {depth}`",
                f"{size:,} B",
                zeros,
                f"{execution:,}",
                f"{headroom:+,}",
                f"**{gas:,}**",
            )
        )
    sections += [
        (
            "Each signed operation uses two signatures. Cached CALL receipts exclude one-time "
            "deployment and activation. Activation gas includes storing the cache code hash. "
            "Cached CALL trace gas includes checking it. "
            "[Receipt harness](contracts/bench_v2_anvil.py)"
        ),
        markdown(
            (
                "Operation",
                "Calldata",
                "Zero bytes",
                "Trace execution gas",
                "Floor headroom",
                "Receipt gas, Prague = Osaka",
            ),
            rows,
        ),
        markdown(
            ("Deployment", "Gas, Prague = Osaka"),
            [(name, f"{gas:,}") for name, gas in deployments.items()],
        ),
    ]
    return sections


def positive(row, key):
    require(isinstance(row, dict), f"Invalid {key} summary")
    value = row.get(key)
    require(
        type(value) in (int, float, Decimal) and 0 < value < 10**12, f"Invalid {key}"
    )
    return Decimal(str(value))


def desktop_rows(data, receipts, sizes):
    series = {}
    for row in json_rows(data, "offchain", "desktop"):
        profile = row.get("profile")
        require(
            profile in V2_PROFILES and row.get("hardware") == "Apple M1 Pro",
            "Unknown desktop profile or hardware",
        )
        tier = integer(row, "cache_t") if "cache_t" in row else 0
        require(
            tier in (0, 4, 6, 8) and (profile, tier) not in series,
            "Invalid desktop cache tier",
        )
        series[profile, tier] = row
    require(
        all((profile, 0) in series for profile in V2_PROFILES),
        "Incomplete desktop series",
    )
    executive_rows, rows = [], []
    for profile, tier in sorted(
        series, key=lambda pair: (V2_PROFILES.index(pair[0]), pair[1])
    ):
        row = series[profile, tier]
        keygen = [
            positive(row, key) for key in ("keygen_1_ms", "keygen_ms", "keygen_8_ms")
        ]
        sign = positive(row, "sign_call_median_ms")
        p95 = positive(row, "sign_call_p95_ms")
        require(sign <= p95, "Sign median exceeds p95")
        verify = positive(row, "verify_call_median_us")
        rekey = positive(row, "verify_rekey_median_us")
        rss = positive(row, "peak_rss_mib")
        label = f"`{profile}`" + (f" (t = {tier})" if tier else "")
        rows.append(
            (
                label,
                " / ".join(f"{time:,.1f}" for time in keygen),
                f"{sign} / {p95}",
                f"{verify:.2f} / {rekey:.2f}",
                f"{rss:.2f} MiB",
            )
        )
        if tier:
            continue
        evm = profile == V2
        gas = (
            (
                f"{receipts['CALL_t0'][-1]:,} (uncached CALL), "
                f"{receipts['CALL_t8'][-1]:,} (CALL at t = 8)"
            )
            if evm
            else MISSING
        )
        executive_rows.append(
            (
                f"PORS-S1 {'EVM' if evm else 'off-chain'} · {profile}",
                "Keccak-256 / SHAKE256" if evm else "SHA-256",
                sizes[profile.removesuffix("-SHA2")],
                gas,
                f"{keygen[1]:.1f}",
                sign,
                f"{verify:.2f}",
            )
        )
    return executive_rows, [
        "### Apple M1 Pro three-run release series",
        (
            "The [published series](README.md#off-chain-cpu-benchmarks) summarizes three "
            "independent release-build runs on macOS arm64. Peak RSS is reported to 0.01 MiB. "
            "[Benchmark engine](offchain-v2-bench/)"
        ),
        markdown(
            (
                "Profile",
                "Keygen 1 / 4 / 8 workers (ms)",
                "Four-worker CALL sign p50 / p95 (ms)",
                "Serial CALL / REKEY verify (µs)",
                "Peak RSS",
            ),
            rows,
        ),
    ]


def modeled_sections(data):
    widths = {}
    for row in json_rows(data, "modeled_widths", "width model"):
        width = integer(row, "w")
        require(
            width in WIDTHS
            and width not in widths
            and row.get("revision") == "pre-release parameter set",
            "Invalid modeled width or revision",
        )
        widths[width] = (
            width,
            integer(row, "chains", 1),
            integer(row, "delta_bytes", -10000),
            f"{positive(row, 'keygen_work'):.2f}×",
            f"{integer(row, 'min_sum', 1):,}",
        )
    require(len(widths) == len(WIDTHS), "Incomplete width model")
    sections = [
        "## Historical modeled widths",
        (
            "The pre-release parameter model uses S = 1,231 at w = 64. "
            "The current V2 implementation uses S = 1,215."
        ),
        markdown(
            ("Width", "Chains", "Signature change (B)", "Keygen work", "Minimum sum"),
            [widths[w] for w in WIDTHS],
        ),
        "## Portable ISO C99 Reference",
    ]
    c99 = data.get("c99")
    if c99 is None:
        return [*sections, "Pending C99 scalar benchmark (10,000 iterations)"]
    require(
        isinstance(c99, dict) and integer(c99, "iterations") == 10000,
        "Invalid C99 sample count",
    )
    means = c99.get("mean_verify_us")
    require(
        isinstance(means, dict) and set(means) == {"1", "8"}, "Invalid C99 profiles"
    )
    return [
        *sections,
        (
            "Mean CPU time for 10,000 single-signature CALL verifications per profile "
            "with Clang and `-O2`. [C99 harness](reference_c/)"
        ),
        markdown(
            ("Profile", "Mean verification (µs)"),
            [
                (profile, f"{positive(means, key):.2f}")
                for key, profile in (("1", EVM_PROFILES[0]), ("8", V2))
            ],
        ),
    ]


def paired_phone_table(data: dict) -> str:
    """Render the complete paired phone matrix or its original two-profile subset."""
    require(
        isinstance(data, dict)
        and data.get("sameHardwareModel") is True
        and data.get("sameOsVersion") is True,
        "Phone hardware or OS differs",
    )
    base, suite = data.get("baseline"), data.get("porsS1")
    require(
        isinstance(base, dict)
        and base.get("algorithm") == "SLH-DSA-SHA2-128s"
        and isinstance(suite, dict)
        and suite.get("suite") == "PORS-S1"
        and suite.get("allVerified") is True
        and suite.get("workerCounts") == list(PHONE_WORKERS)
        and all(type(w) is int for w in suite["workerCounts"]),
        "Invalid paired phone summary",
    )
    runs = {}
    for run in json_rows(suite, "runs", "paired phone"):
        key = (run.get("profile"), run.get("algorithm"), integer(run, "workers", 1))
        require(
            key not in runs
            and integer(run, "keyGenWorkers") == PHONE_WORKERS[-1]
            and (key[2] == PHONE_WORKERS[0] or run.get("parallelMatchesSerial") is True)
            and integer(run, "iterations", 1) == integer(suite, "iterations", 1)
            and integer(run, "warmupIterations") == integer(suite, "warmupIterations"),
            "Invalid phone configuration",
        )
        runs[key] = run
    profiles = {profile for profile, _, _ in runs}
    expected = [
        (profile, f"PORS-S1 {algorithm}", workers)
        for profile in PHONE_PROFILES
        if profile in profiles
        for algorithm in ("Keccak-256", "SHA-256")
        for workers in PHONE_WORKERS
    ]
    require(
        profiles in (set(PHONE_PROFILES), set(LEGACY_PHONE_PROFILES))
        and set(expected) == runs.keys(),
        "Incomplete phone workload matrix",
    )
    rows = []
    for run in [base, *(runs[key] for key in expected)]:
        require(run.get("allVerified") is True, "Phone verification failed")
        sign, verify = (positive(run[op], "medianMs") for op in ("sign", "verify"))
        if run is base:
            base_sign, base_verify = sign, verify
        rows.append(
            (
                run["algorithm"],
                MISSING if run is base else run["profile"],
                1 if run is base else run["workers"],
                f"{sign:,.1f}",
                f"{verify * 1000:,.0f}",
                f"{positive(run, 'keyGenMs'):,.1f}",
                f"{integer(run, 'peakRssBytes', 1) / 2**20:.2f}",
                f"{base_sign / sign:.2f}×",
                f"{base_verify / verify:.2f}×",
            )
        )
    return markdown(
        (
            "Algorithm",
            "Profile",
            "Workers",
            "Median sign (ms)",
            "Median verify (µs)",
            "Keygen (ms)",
            "Peak RSS (MiB)",
            "Sign speedup",
            "Verify speedup",
        ),
        rows,
    )


def receipt_data(data):
    require(
        data.get("failures") == [],
        "Anvil report has failures or lacks its failures list",
    )
    result = {}
    for row in json_rows(data, "rows", "Anvil"):
        profile, op, fork = (row.get(key) for key in ("profile", "op", "hardfork"))
        require(
            profile in EVM_PROFILES and op in ("CALL", "REKEY") and fork in FORKS,
            "Unknown Anvil workload",
        )
        key = (profile, op, fork)
        require(key not in result, "Duplicate Anvil workload")
        result[key] = accounting(row)
    require(result, "Anvil report needs receipt rows")
    for (profile, op, fork), values in result.items():
        other = FORKS[1 - FORKS.index(fork)]
        pair = result.get((profile, op, other))
        require(
            pair and pair[-1] == values[-1],
            "Anvil receipts need Prague and Osaka parity",
        )
    return result


def release_rows(data):
    require(
        type(data.get("schema_version")) is int and data["schema_version"] == 1,
        "Expected data schema version 1",
    )
    require(data.keys() <= {"schema_version", "offchain"}, "Unknown release data field")
    result = {}
    for row in json_rows(data, "offchain", "release"):
        revision, profile, backend = (
            row.get(key) for key in ("revision", "profile", "backend")
        )
        require(
            isinstance(revision, str) and re.fullmatch(r"[a-f0-9]{7,40}", revision),
            "Invalid release revision",
        )
        require(
            isinstance(profile, str)
            and re.fullmatch(r"S[12]-[0-9]{2}-[0-9]{3}[A-Z]*(?:-[A-Z0-9]+)*", profile),
            "Invalid release profile",
        )
        require(backend in RELEASE_BACKENDS, "Unknown release backend")
        key = (revision, profile, backend, integer(row, "workers", 1))
        require(key not in result, "Duplicate release workload")
        result[key] = (
            *key,
            integer(row, "iterations", 1),
            integer(row, "warmup_iterations"),
            *(
                milliseconds(row, name)
                for name in (
                    "keygen_ms",
                    "sign_call_median_ms",
                    "sign_call_p95_ms",
                    "verify_call_median_ms",
                )
            ),
        )
    require(result, "Release data needs off-chain rows")
    return [result[key] for key in sorted(result)]


def phone_rows(data, profiles):
    require(
        data.get("suite") == "PORS-S1",
        "Expected a Swift benchmark suite export",
    )
    require(
        data.get("allVerified") is True,
        "Swift suite must report successful verification",
    )
    hardware = data.get("hardwareModel")
    require(
        data.get("architecture") == "arm64"
        and isinstance(hardware, str)
        and re.fullmatch(r"iPhone[0-9]+,[0-9]+|[A-Z][0-9]+[A-Z]+[0-9]*", hardware),
        "Expected an arm64 iPhone hardware export",
    )
    rows = {}
    for row in json_rows(data, "runs", "Swift"):
        algorithm, profile = row.get("algorithm"), row.get("profile")
        require(
            isinstance(algorithm, str) and algorithm in PHONE_HASHES,
            "Unknown Swift algorithm",
        )
        require(profile in profiles, "Unknown Swift profile")
        require(
            row.get("allVerified") is True,
            "Swift run must report successful verification",
        )
        key = (algorithm, profile, integer(row, "workers", 1))
        require(key not in rows, "Duplicate Swift workload")
        iterations = integer(row, "iterations", 1)
        for operation in ("sign", "verify"):
            summary = row.get(operation)
            require(
                isinstance(summary, dict)
                and isinstance(summary.get("samplesMs"), list)
                and len(summary["samplesMs"]) == iterations,
                "Swift timing sample count differs from iterations",
            )
        low_power = row.get("isLowPowerModeEnabled")
        require(type(low_power) is bool, "Invalid Swift low power mode")
        before, after = row.get("thermalStateBefore"), row.get("thermalStateAfter")
        states = ("nominal", "fair", "serious", "critical", "unknown")
        require(before in states and after in states, "Invalid Swift thermal state")
        rows[key] = (
            PHONE_HASHES[algorithm],
            profile,
            key[2],
            integer(row, "keyGenWorkers", 1),
            iterations,
            integer(row, "warmupIterations"),
            milliseconds(row, "keyGenMs"),
            milliseconds(row["sign"], "medianMs"),
            milliseconds(row["sign"], "p95Ms"),
            milliseconds(row["verify"], "medianMs"),
            f"{integer(row, 'signatureBytesMedian', 1):,}",
            f"{before} → {after}",
            "On" if low_power else "Off",
            f"{integer(row, 'peakRssBytes'):,}",
        )
    require(rows, "Swift suite needs timing rows")
    return rows


def profile_sizes():
    sizes = {
        row["Profile"]: row["Max signature"].removesuffix(" B")
        for column in ("n", "XMSS height")
        for row in source_table("README.md", "ID", "Profile", column)
    }
    registry = source_table("SPEC.md", "paramId", "Profile", "Scope", "n")
    balanced = next(row for row in registry if row["Profile"] == "S1-20-160-BALANCED")
    sizes[balanced["Profile"]] = balanced["Maximum signature (t=0 / t=8)"].split()[0]
    return sizes


def executive(
    reference, timing, optimized, matched, models, measured, receipts, sizes, current
):
    keccak = {row["Profile"]: row for row in reference}
    arm = {row["Profile"]: row for row in timing["ARMv8 SHA-256"]}
    neon = next(
        row
        for row in matched
        if row["Backend"] == "BLAKE3 NEON 4×" and row["Profile"] == EVM_PROFILES[0]
    )
    rows = list(current)
    timing_keys = ("Keygen (ms)", "Sign CALL (ms)", "Verify CALL (µs)")
    for profile in EVM_PROFILES:
        receipt = receipts.get((profile, "CALL", "prague"))
        gas = (
            f"{receipt[-1]:,} (receipt)" if receipt else f"{models[profile]} (modeled)"
        )
        if not receipt and profile == EVM_PROFILES[0]:
            gas += f"; {measured[-1]:,} (measured CALL)"
        timings = [
            f"{Decimal(keccak[profile][key].split(' / ')[1]):,}" for key in timing_keys
        ]
        rows.append(
            (f"PORS-S1 EVM · {profile}", "Keccak-256", sizes[profile], gas, *timings)
        )
    profile = "S1-20-160-BALANCED"
    keygen = next(
        row["Optimized (ms)"]
        for row in optimized
        if (row["Profile"], row["Workers"], row["Mode"])
        == (profile, "4", "keygen (cached)")
    )
    rows.append(
        (
            f"PORS-S1 off-chain · {profile}",
            "ARMv8 SHA-256",
            sizes[profile],
            MISSING,
            keygen,
            *(arm[profile][key].split(" / ")[1] for key in timing_keys[1:]),
        )
    )
    rows.append(
        (
            f"PORS-S1 off-chain · {neon['Profile']}",
            "BLAKE3 NEON 4×",
            sizes[neon["Profile"]],
            MISSING,
            f"{Decimal(neon['Keygen 1 / 4 (s)'].split(' / ')[1]) * 1000:g}",
            neon["Sign CALL 1 / 4 (ms)"].split(" / ")[1],
            neon["Verify CALL / REKEY (µs)"].split(" / ")[0],
        )
    )
    baselines = {
        row["Profile"]: row
        for row in source_table(
            PARETO, "Profile", "B/sig", "Two-signature configuration"
        )
    }
    for name in BASELINES:
        row = baselines.get(name)
        gas = f"{row['Prague gas']} (modeled direct approvals)" if row else MISSING
        rows.append(
            (
                name,
                MISSING,
                row["B/sig"] if row else MISSING,
                gas,
                MISSING,
                MISSING,
                MISSING,
            )
        )
    return markdown(
        (
            "Scheme / profile",
            "PORS hash",
            "Signature bytes",
            "Prague gas, two signatures",
            "Keygen, 4 workers (ms)",
            "Sign CALL, 4 workers (ms)",
            "Verify CALL, serial (µs)",
        ),
        rows,
    )


def onchain(pareto, models, measured, receipts):
    modeled = [(EVM_PROFILES[0], "2-of-4", *([MISSING] * 5), models[EVM_PROFILES[0]])]
    for profile, name in zip(EVM_PROFILES[1:], ("PORS-S1-20", "PORS-S1-16")):
        row = pareto[name]
        tokens = Decimal(row["Tokens"].replace(",", ""))
        modeled.append(
            (
                profile,
                "2-of-4",
                row["Tokens"],
                f"{4 * tokens:,}",
                row["Execution gas"],
                f"{10 * tokens:,}",
                row["Headroom"],
                row["Prague gas"],
            )
        )
    receipt_rows = [
        ("1-signature account spend", "Prague / Osaka", "Unsupported", *([MISSING] * 8))
    ]
    for profile in EVM_PROFILES:
        for operation in ("CALL", "REKEY"):
            for fork in FORKS:
                values = receipts.get((profile, operation, fork))
                if values:
                    receipt_rows.append(
                        (
                            f"2-of-4 {operation} · {profile}",
                            fork.title(),
                            *(f"{value:,}" for value in values),
                        )
                    )
            if not receipts.get((profile, operation, "prague")):
                published = (profile, operation) == (EVM_PROFILES[0], "CALL")
                receipt_rows.append(
                    (
                        f"2-of-4 {operation} · {profile}",
                        "Prague / Osaka",
                        *(
                            [f"{value:,}" for value in measured]
                            if published
                            else [*([MISSING] * 8), "Pending committed receipts"]
                        ),
                    )
                )
    return [
        "## On-Chain EVM Gas Breakdown",
        (
            "The account requires two signatures for CALL, REKEY, CALLREKEY and CARRY.\n"
            "The receipt harness checks Prague and Osaka gas parity. The runtime check requires\n"
            "Prague == Osaka bytecode and zero CLZ opcodes. The proposed single-signature\n"
            "fast lane is a separate design. [Account rules](SPEC.md#123-calldata-envelopes-and-state-transitions) ·\n"
            "[Runtime check](contracts/check_runtime.py) ·\n"
            "[Fast-lane design](analysis/09-auto-rekey-and-device-bound-fastlane.md)"
        ),
        (
            "For a concrete transaction, let `N` be nonzero calldata bytes and `Z` zero bytes.\n"
            "Then `T = 4N + Z` and EIP-7623 charges `21,000 + max(4T + E, 10T)`, where\n"
            "`E` is execution gas from the trace. The calldata floor binds at `E ≤ 6T`.\n"
            "[Receipt and trace accounting](contracts/bench_anvil.py)"
        ),
        "### Historical packed transfer model",
        markdown(
            (
                "Profile",
                "Signatures",
                "Modeled T",
                "Standard calldata 4T",
                "Execution E",
                "Floor calldata 10T",
                "Headroom 6T − E",
                "Prague modeled total gas",
            ),
            modeled,
        ),
        (
            "Fractional tokens and gas reflect the committed packed-size model. The two rows\n"
            "with a full breakdown are floor-bound. The S1-20-160 total is published separately.\n"
            "[Prague model](PARETO_VERIFIED.md#prague-and-calldata-pricing) ·\n"
            "[S1-20-160 modeled total](analysis/06-t3-montecarlo-and-q-degradation.md)"
        ),
        "### Transaction receipts",
        markdown(
            (
                "Workload",
                "Fork",
                "Calldata bytes",
                "Nonzero N",
                "Zero Z",
                "T",
                "Standard calldata 4T",
                "Trace E",
                "Floor total 21,000 + 10T",
                "Headroom 6T − E",
                "Receipt gas",
            ),
            receipt_rows,
        ),
        (
            "Without an imported receipt, the S1-20-160 CALL row uses the published\n"
            "measurement. `N`, `Z` and `E` follow from its calldata size, token count and\n"
            "headroom. The raw receipt JSON is not committed.\n"
            "[Published measurement](analysis/07-eip7623-calldata-compression-brief.md) ·\n"
            "[Fork parity](SECURITY.md#build-and-conformance)"
        ),
    ]


def offchain(reference, timing, optimized, matched, iphone, data, desktop, paired):
    swift = source_table(SWIFT, "Hash", "Profile", "Cores", "KeyGen (ms)")
    phones = phone_rows(iphone, PHONE_PROFILES) if iphone is not None else {}
    phone_table = []
    for algorithm, label in PHONE_HASHES.items():
        for profile in PHONE_PROFILES:
            samples = [
                phones[key] for key in sorted(phones) if key[:2] == (algorithm, profile)
            ]
            pending = (
                label,
                profile,
                *([MISSING] * 4),
                *([PENDING] * 4),
                *([MISSING] * 4),
            )
            phone_table.extend(samples or [pending])
    optimized_columns = (
        "Profile",
        "Workers",
        "Mode",
        "Optimized (ms)",
        "Peak RSS (MiB)",
        "Peak Footprint (MiB)",
    )
    sections = [
        "## Apple Silicon / Off-Chain Benchmarks",
        *desktop,
        "### Rust reference Keccak-256",
        (
            "Keygen and signing cells are single release samples. Verification is serial and\n"
            "reports the median of 101 samples. Paired values show the 1 / 4 worker settings.\n"
            "[Reference benchmark](rust/README.md)"
        ),
        markdown(SHA_HEADERS, reference, SHA_HEADERS),
        "### Rust standalone SHA-256 and Keccak-256",
        (
            "Each value, including verification, is a single wall-clock sample from a\n"
            "pre-optimization release build. Paired values show 1 / 4 workers.\n"
            "Verification is serial in each run. Optimized keygen is in the next table.\n"
            "[Standalone benchmark and methodology]"
            "(offchain-sha256-bench/README.md#measurement-method)"
        ),
        markdown(
            ("Backend", *SHA_HEADERS),
            [
                (backend, *(row[header] for header in SHA_HEADERS))
                for backend, rows in timing.items()
                for row in rows
            ],
        ),
        "### Optimized ARMv8 SHA-256 keygen",
        (
            "Cached keygen builds and retains the XMSS tree. Streaming keygen returns the root.\n"
            "The binary times one sample per run. Peak memory comes from `/usr/bin/time -l`.\n"
            "[Cached and streaming measurements](offchain-sha256-bench/README.md)"
        ),
        markdown(optimized_columns, optimized, optimized_columns),
        "### Rust matched hash implementations",
        (
            "Keygen and signing use one release wall-clock sample per worker count. Verification\n"
            "is serial and reports the median of 101 samples. NEON batches four independent\n"
            "compressions per worker. Hash choice and worker scheduling change the search\n"
            "work observed in each sample. [Matched benchmark](offchain-blake3-bench/README.md)"
        ),
        markdown(MATCHED_HEADERS, matched, MATCHED_HEADERS),
        "### Swift macOS",
        (
            "Release measurements use 3 warmups and 30 signing and verification samples per\n"
            "configuration. Worker counts describe signing. Keygen is a single sample with six\n"
            "workers, shared by both signing rows of each profile. The source run records\n"
            "nominal thermal state, Low Power Mode off, and successful verification.\n"
            "[Swift macOS baseline](iphone-pors-s1-bench/README.md)"
        ),
        markdown(
            (
                "Hash",
                "Profile",
                "Signing workers",
                "Keygen, 6 workers (ms)",
                "Sign median (ms)",
                "Sign p95 (ms)",
                "Sign min / max (ms)",
                "Verify median (ms)",
                "Signature median (B)",
            ),
            swift,
            (
                "Hash",
                "Profile",
                "Cores",
                "KeyGen (ms)",
                "Sign med (ms)",
                "Sign p95 (ms)",
                "Sign min / max (ms)",
                "Verify med (ms)",
                "Sig med (B)",
            ),
        ),
        "### Physical iPhone",
        paired
        if paired is not None
        else markdown(
            (
                "Hash",
                "Profile",
                "Signing workers",
                "Keygen workers",
                "Samples",
                "Warmups",
                "Keygen (ms)",
                "Sign median (ms)",
                "Sign p95 (ms)",
                "Verify median (ms)",
                "Signature median (B)",
                "Thermal",
                "Low power",
                "Peak RSS (B)",
            ),
            phone_table,
        ),
    ]
    if data is not None:
        sections.extend(
            [
                "### Supplemental off-chain release measurements",
                markdown(
                    (
                        "Revision",
                        "Profile",
                        "Backend",
                        "Workers",
                        "Samples",
                        "Warmups",
                        "Keygen (ms)",
                        "Sign CALL median (ms)",
                        "Sign CALL p95 (ms)",
                        "Verify CALL median (ms)",
                    ),
                    release_rows(data),
                ),
            ]
        )
    return sections


def degradation_table():
    columns = ("Profile", "Q_max", "1× Q_max", "2× Q_max", "4× Q_max", "8× Q_max")
    legacy_columns = tuple(column.replace("×", "x") for column in columns)
    rows = [
        [*(row[column] for column in legacy_columns), row[">=128b @ 4x?"]]
        for row in source_table(CURVE, "ID", "Profile", "n")
    ]
    for row in source_table("README.md", *columns, heading="### Occupancy-model estimates"):
        classical_bits = Decimal(row["4× Q_max"].split(" / ", 1)[0])
        margin = classical_bits - 128
        result = "PASS" if margin >= 0 else "FAIL"
        rows.append([*(row[column] for column in columns), f"{result} ({margin:+.2f}b)"])
    return markdown((*columns, "128-bit margin at 4×"), rows)


def render(data=None, evm=None, iphone=None, evm_v2=None):
    sizes = profile_sizes()
    current, desktop, onchain_v2, extra = [], [], [], []
    paired = None
    if data is not None:
        require(isinstance(data, dict), "Invalid release data")
        version = data.get("schema_version")
        require(type(version) is int and version in (1, 2), "Unknown release schema")
        if version == 2:
            require(
                data.keys()
                <= {
                    "schema_version",
                    "evm_v2",
                    "runtime",
                    "offchain",
                    "modeled_widths",
                    "c99",
                    "iphone",
                },
                "Unknown release field",
            )
            gas, deploy = v2_receipt_data(data["evm_v2"])
            require(data.get("runtime") is not None, "Missing runtime")
            onchain_v2 = v2_evm_sections(gas, deploy, data["runtime"])
            if evm_v2 is not None:
                gas, deploy = v2_receipt_data(evm_v2)
                onchain_v2 = v2_evm_sections(gas, deploy, None)
            current, desktop = desktop_rows(data, gas, sizes)
            extra = modeled_sections(data)
            if data.get("iphone") is not None:
                normalized = paired_phone_table(data["iphone"])
                if iphone is None:
                    paired = normalized
            data = None
    if evm_v2 is not None and not onchain_v2:
        onchain_v2 = v2_evm_sections(*v2_receipt_data(evm_v2), None)

    pareto = {
        row["Profile"]: row
        for row in source_table(PARETO, "Profile", "B/sig", "Tokens")
    }
    comparison = source_table(CURVE, "Scheme / Profile", "Status")
    recommended = next(
        row for row in comparison if row["Scheme / Profile"] == "PORS-S1: S1-20-160"
    )
    models = {
        EVM_PROFILES[0]: recommended["2-of-4 EVM Prague gas"].split()[0],
        EVM_PROFILES[1]: pareto["PORS-S1-20"]["Prague gas"],
        EVM_PROFILES[2]: pareto["PORS-S1-16"]["Prague gas"],
    }
    timing = {
        backend: source_table(SHA, *SHA_HEADERS, heading=heading)
        for backend, heading in (
            ("ARMv8 SHA-256", "#### SHA-256"),
            ("Keccak-256", "#### Keccak-256"),
        )
    }
    reference = source_table(RUST, "Profile", "S", "Keygen (ms)")
    optimized = source_table(SHA, "Profile", "Workers", "Mode")
    matched = source_table(BLAKE, *MATCHED_HEADERS)
    measured = measured_call()
    receipts = receipt_data(evm) if evm is not None else {}
    sections = [
        "# PORS-S1 Benchmarks",
        (
            "PORS-S1 is an unaudited research implementation. This report covers packed 2-of-4 EVM\n"
            "transactions and individual off-chain signatures. The macOS measurements use\n"
            "Apple Silicon (arm64). A dash indicates missing or inapplicable data."
        ),
        "## Executive Comparison Table",
        executive(
            reference,
            timing,
            optimized,
            matched,
            models,
            measured,
            receipts,
            sizes,
            current,
        ),
        "## Historical baselines",
        (
            "PORS-S1 byte counts are uncached profile maxima, and modeled gas assumes them. Measured gas\n"
            "is for the published CALL vector. Falcon-512 uses the Round-3 KAT 0 signature.\n"
            "The four direct-approval baselines use published verifier execution inputs and two\n"
            "all-nonzero packed public-key/signature payloads. PORS-S1 uses packed transfers,\n"
            "so the transaction layouts differ. The source set gives no verified timings\n"
            "for those baselines and no Ed25519 measurement.\n"
            "[Baseline inputs](PARETO_VERIFIED.md#baselines) ·\n"
            "[Profile sizes](README.md#parameter-sets-and-security)"
        ),
        (
            "Historical PORS-S1 keygen and signing cells are single samples. Signing time depends on\n"
            "the counter search length, so one fixture can be unusually fast or slow. EVM rows\n"
            "use the Rust reference. The ARMv8 SHA-256 row combines optimized cached keygen with\n"
            "signing and verification from the pre-optimization baseline. Its verify cell is a\n"
            "single sample. The other verify cells are medians of 101 samples."
        ),
        *onchain(pareto, models, measured, receipts),
        *onchain_v2,
        *offchain(reference, timing, optimized, matched, iphone, data, desktop, paired),
        *extra,
        "## Exact Security Margin & Graceful Degradation",
        (
            "`Q_max` is the normative per-key limit on signing attempts. The legacy v1 and\n"
            "V2 rows show classical occupancy-model bits and Grover-heuristic bits,\n"
            "rounded as published. Parentheses give the uncapped classical estimate\n"
            "where the hash cap applies. The last column compares the classical\n"
            "occupancy estimate with 128 bits at four times the budget. The `16 B`\n"
            "randomizer is 128 bits: the accompanying paper reports a 128-bit limit\n"
            "for the individual message-query term and a 129.00-bit ceiling for the\n"
            "single-user interleaved coefficient under the combined public-query\n"
            "budget.\n"
            "[Legacy estimates](analysis/06-t3-montecarlo-and-q-degradation.md) ·\n"
            "[V2 estimates](README.md#occupancy-model-estimates) ·\n"
            "[Proof scope](SPEC.md#131-scope-of-the-model)"
        ),
        degradation_table(),
        REPRODUCTION,
    ]
    report = "\n\n".join(sections) + "\n"
    require(
        not re.search(
            r"[/]Users[/]|\b[DF]-\d+\b|[\w.+-]+@[\w.-]+\.[a-z]{2,}"
            r"|\bmacbook\w*|\biphone\d+[,.]\d+|\bm\d+[- ](?:pro|max|ultra)\b",
            re.sub(r"(?<![\w-])Apple M1 Pro(?![\w-])", "", report),
            re.IGNORECASE,
        ),
        "Report contains a private path, identifier, email, or hardware model",
    )
    return report


REPRODUCTION = """## Exact Reproduction Commands & Methodology

Run from the repository root. Rendering uses Python 3 and the checked-in
source tables. The default `benchmarks/v2-release.json` contains V2 receipts,
runtime checks, desktop measurements, historical width estimates and scalar C99
means, plus the paired physical iPhone measurements.
Rendering performs no benchmark runs. The
[`python-dp` CI job](.github/workflows/pors-s1-ci.yml) runs `--check` to verify
the checked-in report byte for byte.

```sh
python3 scripts/render_benchmarks_md.py
python3 scripts/render_benchmarks_md.py --check
python3 -m pytest scripts/test_render_benchmarks_md.py -q
ruff check --no-cache scripts/render_benchmarks_md.py scripts/test_render_benchmarks_md.py
```

With Foundry and the Solidity compiler pinned in the contract configs, build
both targets and compare runtime bytecode before collecting receipts. Anvil must
support both hardforks. The harness uses committed CALL and REKEY test vectors,
resets state per test and checks both receipt accounting and parity.

```sh
(
  cd contracts
  forge build
  forge test -vv
  FOUNDRY_CONFIG=foundry.osaka.toml forge build
  FOUNDRY_CONFIG=foundry.osaka.toml forge test -vv
  python3 -B check_runtime.py
  python3 -B bench_anvil.py --no-build --json-out ../anvil-bench.json
)
python3 scripts/render_benchmarks_md.py --evm-json anvil-bench.json --output benchmarks-preview.md
(cd contracts && python3 -B bench_v2_anvil.py --json-out ../anvil-v2-bench.json)
python3 scripts/render_benchmarks_md.py --evm-v2-json anvil-v2-bench.json --output benchmarks-preview.md
```

Run the desktop V2 commands three times on the same host. The scalar C99
benchmark reports mean CPU time for a single signature.

```sh
(cd offchain-v2-bench && cargo run --offline --release -- --keccak S1-20-160-V2)
(cd offchain-v2-bench && cargo run --offline --release -- S1-20-160-V2-SHA2)
(cd offchain-v2-bench && cargo run --offline --release -- S1-20-160-V2-D2)
(cd offchain-v2-bench && cargo run --offline --release -- S1-20-160-V2-D2C)
make -C reference_c CC=clang test sanitize bench
```

For timing comparisons, use release builds on the same machine with the same
worker counts. The commands below measure the current implementations.
The standalone Rust baseline and the matched crate's scalar BLAKE3 rows
come from the archived pre-promotion series. In the single-commit export,
the renderer reads these historical measurements from the two crates' README
tables and V2 results from the committed [JSON](benchmarks/v2-release.json).
Regenerating the report requires no earlier commits.

```sh
(cd rust && cargo test --offline --release && cargo run --offline --release -- --bench)
(cd offchain-sha256-bench && cargo test --offline --release && cargo run --offline --release)
(cd offchain-blake3-bench && cargo test --offline --release && cargo run --offline --release)
(
  cd iphone-pors-s1-bench
  swift test
  swift build -c release
  .build/release/pors-s1-bench bench --warmup 3 --iterations 30 --workers 1,6 --json > mac-pors-s1.json
)
```

For the optimized keygen table, build the standalone SHA-256 crate and run
one sample per profile, worker count and mode.

```sh
(
  cd offchain-sha256-bench
  cargo build --offline --release
  for profile in S1-20-160 S1-20-160-BALANCED; do
    for workers in 1 4 8; do
      /usr/bin/time -l target/release/pors-s1-offchain-bench "$profile" "$workers" keygen
      /usr/bin/time -l target/release/pors-s1-offchain-bench "$profile" "$workers" root
    done
  done
)
```

The paired iPhone table reports median signing and verification speedups as the
single-worker SLH-DSA-SHA2-128s latency divided by the PORS-S1 latency. PORS-S1
key generation uses six workers for both signing configurations.

Peak RSS is the app process high-water mark at the end of each run. It never
resets between runs, so each value is an upper bound that can include memory
from earlier configurations. The committed export runs SHA-256 before
Keccak-256, so the Keccak-256 rows include the SHA-256 peak.

Run the ingester against the two raw exports. Place the resulting JSON object
in the `iphone` field of `benchmarks/v2-release.json` and rerun the renderer.

```sh
python3 scripts/ingest_iphone_bench.py benchmarks/iphone_pors_s1.json benchmarks/iphone_slh_dsa_128s.json --format json
```

Use a physical device and a Release build of the SwiftUI host. Disable Low
Power Mode, start at nominal thermal state, use 3 warmups and 30 samples, then
save **Copy JSON Results** as `iphone-pors-s1.json`. Passing `--iphone-json`
identifies the export as a physical run. The report includes verification-gated
timing summaries rounded to three decimal places, thermal state, Low Power
Mode and peak RSS. The original JSON retains the raw samples.
[Physical device setup](iphone-pors-s1-bench/README.md#run-on-physical-iphone)

```sh
python3 scripts/render_benchmarks_md.py --iphone-json iphone-pors-s1.json --output benchmarks-preview.md
```

Use `--data` to select a release JSON file. The default uses schema version 2.
Legacy inputs contain `schema_version` set to `1` and an `offchain` array. Each row has a lowercase Git `revision`,
`profile`, `backend` (`Keccak-256`, `ARMv8 SHA-256`, `BLAKE3 NEON 4×`,
`SHA-256 (CryptoKit)` or `Keccak-256 (Swift)`),
`workers`, `iterations`, `warmup_iterations`, `keygen_ms`,
`sign_call_median_ms`, `sign_call_p95_ms` and `verify_call_median_ms`.
Use measured values in milliseconds. Imports can be combined in any order.
Pass the same inputs and output to `--check` to validate an imported report.

```sh
python3 scripts/render_benchmarks_md.py --data release-benchmarks.json --output benchmarks-preview.md
python3 scripts/render_benchmarks_md.py --data release-benchmarks.json --output benchmarks-preview.md --check
```

The legacy budget estimates come from the occupancy and degradation analysis.
The V2 rows use the published release estimates. [Legacy analysis reproduction](analysis/06-t3-montecarlo-and-q-degradation.md) ·
[V2 estimates](README.md#occupancy-model-estimates)

```sh
python3 -B scripts/pors_s1_t3_degradation.py
```
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data",
        type=Path,
        default=RELEASE,
        help="versioned supplemental release measurements",
    )
    parser.add_argument(
        "--evm-json", type=Path, help="native bench_anvil.py JSON report"
    )
    parser.add_argument(
        "--evm-v2-json", type=Path, help="native bench_v2_anvil.py JSON report"
    )
    parser.add_argument(
        "--iphone-json",
        type=Path,
        help="native SwiftUI JSON export from a physical iPhone",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "BENCHMARKS.md",
        help="destination Markdown file",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="fail if the destination does not match the render",
    )
    args = parser.parse_args(argv)
    try:
        expected = render(
            read_json(args.data, "Release data"),
            read_json(args.evm_json, "Anvil data") if args.evm_json else None,
            read_json(args.iphone_json, "iPhone data") if args.iphone_json else None,
            read_json(args.evm_v2_json, "V2 Anvil data") if args.evm_v2_json else None,
        ).encode("utf-8")
        if args.check:
            if not args.output.is_file() or args.output.read_bytes() != expected:
                print(
                    "Benchmark report is missing or out of date. Rerun without --check.",
                    file=sys.stderr,
                )
                return 1
            print("Benchmark report is up to date.")
        else:
            args.output.write_bytes(expected)
            print("Benchmark report rendered.")
        return 0
    except (
        KeyError,
        OSError,
        ValueError,
        ArithmeticError,
        StopIteration,
        TypeError,
        AttributeError,
    ) as error:
        safe_message = (
            str(error)
            if isinstance(error, ValueError)
            else "Unable to read or render benchmark data."
        )
        print(f"Benchmark report error: {safe_message}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
