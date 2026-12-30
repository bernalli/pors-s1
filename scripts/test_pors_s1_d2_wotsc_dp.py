# SPDX-License-Identifier: MIT
"""Verify exact target probabilities, split accounting and both CLI formats."""

import json
import subprocess
import sys
import unittest
from decimal import Decimal
from fractions import Fraction
from itertools import product
from math import comb
from pathlib import Path

from pors_s1_d2_wotsc_dp import build_report, split_stats, target_stats
from pors_s1_security_dp import pors_ht_security_bits


def bounded_compositions(length: int, target: int) -> int:
    """Count base-64 vectors using inclusion-exclusion."""
    return sum(
        (-1) ** j * comb(length, j) * comb(target - 64 * j + length - 1, length - 1)
        for j in range(min(length, target // 64) + 1)
    )


def run_cli(*args: str) -> str:
    script = Path(__file__).with_name("pors_s1_d2_wotsc_dp.py")
    return subprocess.run(
        [sys.executable, script, *args], check=True, capture_output=True, text=True
    ).stdout


class WotsTargetTests(unittest.TestCase):
    def test_small_vectors_and_unreachable_target(self):
        counts = [0] * 127
        for digits in product(range(64), repeat=2):
            counts[sum(digits)] += 1
        for target, count in enumerate(counts):
            with self.subTest(target=target):
                stats = target_stats(2, target)
                self.assertEqual(stats["matching_vectors"], count)
                self.assertEqual(Fraction(stats["probability"]), Fraction(count, 64**2))
        with self.assertRaises(ValueError):
            target_stats(2, 127)

    def test_full_grid_against_inclusion_exclusion(self):
        grid = build_report()["distribution"]
        keys = [(row["S"], row["L"]) for row in grid]
        self.assertEqual(keys, list(product(range(1150, 1261), range(27, 31))))
        for row in grid:
            length, target = row["L"], row["S"]
            with self.subTest(length=length, target=target):
                count = bounded_compositions(length, target)
                probability = Fraction(count, 64**length)
                self.assertEqual(row["matching_vectors"], count)
                self.assertEqual(Fraction(row["probability"]), probability)
                self.assertEqual(Fraction(row["expected_ctrW_trials"]), 1 / probability)

    def test_offchain_profiles_share_exact_speedup(self):
        report = build_report()
        self.assertEqual(
            report["offchain_profiles"],
            [
                {"name": "S1-20-160", "L": 27, "profile_S": 1210},
                {"name": "S1-20-160-BALANCED", "L": 27, "profile_S": 1250},
            ],
        )
        (comparison,) = report["target_comparison"]
        low_count, high_count = (bounded_compositions(27, s) for s in (1210, 1250))
        self.assertEqual(
            Fraction(comparison["speedup_1250_to_1210"]),
            Fraction(low_count, high_count),
        )
        self.assertEqual([row["S"] for row in comparison["targets"]], [1210, 1250])


class SplitTests(unittest.TestCase):
    def test_exact_keygen_rebuild_and_wire_counts(self):
        splits = build_report()["two_layer"]["splits"]
        self.assertEqual(
            [
                (
                    s["h_top"],
                    s["h_bot"],
                    s["keygen_blocks"],
                    s["bottom_rebuild_blocks"],
                    s["max_signature_bytes"],
                )
                for s in splits
            ],
            [
                (12, 8, 7_086_079, 442_879, 4_366),
                (14, 6, 28_344_319, 110_719, 4_366),
                (9, 10, 885_759, 1_771_519, 4_346),
                (10, 9, 1_771_519, 885_759, 4_346),
            ],
        )

    def test_both_layers_required(self):
        for top, bottom in ((0, 8), (12, 0), (12, -1)):
            with self.subTest(top=top, bottom=bottom), self.assertRaises(ValueError):
                split_stats(top, bottom)

    def test_margins_use_total_height_and_budget_multiples(self):
        first, second, third, fourth = build_report()["two_layer"]["splits"]
        self.assertEqual(first["margins"], second["margins"])
        self.assertEqual(third["margins"], fourth["margins"])
        for split, expected in (
            (first, ["160.00/80.00", "156.75/78.37", "152.55/76.28", "147.77/73.89"]),
            (third, ["156.75/78.37", "152.55/76.28", "147.77/73.89", "142.29/71.14"]),
        ):
            margins = split["margins"]
            self.assertEqual([m["multiple"] for m in margins], [1, 2, 4, 8])
            self.assertEqual([m["q"] for m in margins], [65536, 131072, 262144, 524288])
            displayed = [
                f"{Decimal(m['classical_bits']):.2f}/{Decimal(m['quantum_bits']):.2f}"
                for m in margins
            ]
            self.assertEqual(displayed, expected)
            for margin in margins:
                self.assertEqual(
                    Fraction(margin["quantum_bits"]),
                    Fraction(margin["classical_bits"]) / 2,
                )

    def test_margin_matches_reference_dp(self):
        margin = split_stats(9, 10)["margins"][0]
        classical, quantum = pors_ht_security_bits(65536, 19, 16, 12, 14, 20)
        self.assertLess(
            abs(Decimal(margin["classical_bits"]) - classical), Decimal("1e-50")
        )
        self.assertLess(
            abs(Decimal(margin["quantum_bits"]) - quantum), Decimal("1e-50")
        )


class CliTests(unittest.TestCase):
    def test_json_round_trip(self):
        self.assertEqual(json.loads(run_cli("--format", "json")), build_report())

    def test_markdown_default_and_explicit_format(self):
        markdown = run_cli()
        self.assertEqual(markdown, run_cli("--format", "md"))
        self.assertIn("| 12+8 | 7,086,079 | 442,879 | 4,366 |", markdown)
        self.assertIn("| S1-20-160-BALANCED | 27 | 1250 |", markdown)
        self.assertIn(
            "| 27 | 1210 | 268641030124158508890335139276475201370013/", markdown
        )
        self.assertIn("| 27 | 1372367969982929802760332767695914183244/", markdown)
        distribution_header = "| S | L=27 | L=28 | L=29 | L=30 |\n"
        self.assertIn(distribution_header, markdown)
        distribution_table = markdown.split(distribution_header, 1)[1]
        _, *distribution_rows = distribution_table.split("\n\n", 1)[0].splitlines()
        self.assertEqual(
            [int(row.split("|")[1]) for row in distribution_rows],
            list(range(1150, 1261)),
        )


if __name__ == "__main__":
    unittest.main()
