#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exact WOTS+C signer trial counts and two-layer PORS-S1 comparisons."""

import argparse
import json
from dataclasses import replace
from decimal import Decimal

from pors_s1_pareto_v2 import Profile, tree_work, trials_w
from pors_s1_security_dp import PARAM_SETS, wotsc_sum_prob

W = 64
LENGTHS = range(27, 31)
TARGETS = range(1150, 1261)
LOW_TARGET, HIGH_TARGET = 1210, 1250
PROFILE_NAMES = ("S1-20-160", "S1-20-160-BALANCED")
SPLITS = ((12, 8), (14, 6), (9, 10), (10, 9))
MULTIPLES = (1, 2, 4, 8)

# The fixed-height control in the Pareto v2 report, with both paths included.
CONTROL = Profile(n=20, q=65536, h=20, H=16, k=12, z=14, m=131, L=27, S=1210, bot=8)


def target_stats(length: int, target: int) -> dict:
    """Return exact counts and reduced ratios for one reachable target."""
    probability = wotsc_sum_prob(W, length, target)
    trials = trials_w(length, target)
    matching = probability * W**length
    return {
        "L": length,
        "S": target,
        "matching_vectors": matching.numerator,
        "probability": str(probability),
        "expected_ctrW_trials": str(trials),
    }


def split_stats(top: int, bottom: int) -> dict:
    """Compare one split under the Pareto conventions and one block per hash."""
    if top < 1 or bottom < 1:
        raise ValueError("both layer heights must be positive")
    profile = replace(CONTROL, h=top + bottom, bot=bottom)
    # tree_work's logical hash count charges one unit for each secret,
    # chain step, WOTS public-key compression and XMSS parent.
    margins = []
    for multiple in MULTIPLES:
        classical, quantum = profile.bits(multiple)
        margins.append(
            {
                "multiple": multiple,
                "q": multiple * profile.q,
                "classical_bits": str(classical),
                "quantum_bits": str(quantum),
            }
        )
    return {
        "h_top": top,
        "h_bot": bottom,
        "keygen_blocks": profile.work[0],
        "bottom_rebuild_blocks": tree_work(bottom, profile.n, profile.L)[0],
        "max_signature_bytes": profile.wire(),
        "margins": margins,
    }


def build_report() -> dict:
    profiles = [param for param in PARAM_SETS if param.name in PROFILE_NAMES]
    return {
        "w": W,
        "distribution": [
            target_stats(length, target) for target in TARGETS for length in LENGTHS
        ],
        "offchain_profiles": [
            {"name": param.name, "L": param.L, "profile_S": param.S}
            for param in profiles
        ],
        "target_comparison": [
            {
                "L": length,
                "targets": [target_stats(length, s) for s in (LOW_TARGET, HIGH_TARGET)],
                "speedup_1250_to_1210": str(
                    trials_w(length, HIGH_TARGET) / trials_w(length, LOW_TARGET)
                ),
            }
            for length in sorted({param.L for param in profiles})
        ],
        "two_layer": {
            "q_max": CONTROL.q,
            "fixed": {
                "n": CONTROL.n,
                "H": CONTROL.H,
                "k": CONTROL.k,
                "z": CONTROL.z,
                "m_max": CONTROL.m,
                "L": CONTROL.L,
                "S": CONTROL.S,
            },
            "block_model": "one SHA-256 block per logical hash",
            "margin_model": "Pareto v2 capped classical and quantum bits",
            "margin_precision_digits": 55,
            "splits": [split_stats(top, bottom) for top, bottom in SPLITS],
        },
    }


def print_table(headers, rows) -> None:
    print("| " + " | ".join(headers) + " |")
    print("| " + " | ".join("---" for _ in headers) + " |")
    for row in rows:
        print("| " + " | ".join(map(str, row)) + " |")


def print_markdown(report: dict) -> None:
    two_layer = report["two_layer"]
    print(f"## Two-layer splits at Q_max = {two_layer['q_max']:,}\n")
    fixed = ", ".join(f"{key}={value}" for key, value in two_layer["fixed"].items())
    print(f"Fixed parameters are {fixed}. Both authentication paths are included.")
    print(
        "The block model charges one SHA-256 block per logical hash. Keygen builds "
        "the top tree and each cold signature rebuilds one bottom tree."
    )
    print("Margins are capped classical / quantum bits, rounded here to 2 decimals.\n")
    rows = []
    for split in two_layer["splits"]:
        bits = [
            f"{Decimal(m['classical_bits']):.2f}/{Decimal(m['quantum_bits']):.2f}"
            for m in split["margins"]
        ]
        rows.append(
            (
                f"{split['h_top']}+{split['h_bot']}",
                f"{split['keygen_blocks']:,}",
                f"{split['bottom_rebuild_blocks']:,}",
                f"{split['max_signature_bytes']:,}",
                *bits,
            )
        )
    print_table(
        (
            "Top+bottom",
            "Keygen blocks",
            "Bottom rebuild blocks/signature",
            "Max signature bytes",
            *(f"{m}×" for m in MULTIPLES),
        ),
        rows,
    )

    print("\n## WOTS+C off-chain target comparison\n")
    print_table(
        ("Profile", "L", "Profile S"),
        ((p["name"], p["L"], p["profile_S"]) for p in report["offchain_profiles"]),
    )
    print(
        "\nExpected ctrW trials are the unbounded geometric mean per WOTS+C layer, "
        "including the successful trial.\n"
    )
    print_table(
        ("L", "S", "Exact probability", "Exact expected ctrW trials"),
        (
            (r["L"], r["S"], r["probability"], r["expected_ctrW_trials"])
            for c in report["target_comparison"]
            for r in c["targets"]
        ),
    )
    print()
    print_table(
        ("L", f"Exact ctrW speedup ({HIGH_TARGET} → {LOW_TARGET})"),
        ((c["L"], c["speedup_1250_to_1210"]) for c in report["target_comparison"]),
    )

    print(f"\n## WOTS+C target-sum distribution at w = {report['w']}\n")
    print(
        f"Cells count digit vectors with sum S. Divide by {report['w']}^L for the "
        "exact probability. Invert that ratio for expected ctrW trials.\n"
    )
    counts = {(r["S"], r["L"]): r["matching_vectors"] for r in report["distribution"]}
    print_table(
        ("S", *(f"L={length}" for length in LENGTHS)),
        ((s, *(counts[s, length] for length in LENGTHS)) for s in TARGETS),
    )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("md", "json"), default="md")
    args = parser.parse_args(argv)
    report = build_report()
    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print_markdown(report)


if __name__ == "__main__":
    main()
