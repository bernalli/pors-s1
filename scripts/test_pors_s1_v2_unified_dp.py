#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exact unit tests for PORS-S1 v2 unified DP, closed-form Octopus, and soundness bounds."""

from __future__ import annotations

import json
import random
import re
import unittest
from dataclasses import replace
from decimal import Decimal
from itertools import combinations, product
from pathlib import Path

from pors_s1_security_dp import (
    L0_STARK_MAX_SLOTS,
    _wots_counts,
    capped_sum_count,
    capped_sum_prob,
    l0_slots_capped,
    mixed_capped_sum_count,
    mixed_capped_sum_prob,
    octopus_distribution,
    wotsc_sum_prob,
)
from pors_s1_v2_unified_dp import (
    PROFILES_V2,
    octopus_auth_closed_form,
    summarize_profile,
)


def _octopus_level_sim(H: int, indices: list[int]) -> int:
    """Reference level-by-level Octopus auth-node counter."""
    cur = list(indices)
    m = 0
    for _ in range(H):
        nxt: list[int] = []
        i = 0
        while i < len(cur):
            if (cur[i] & 1) == 0 and i + 1 < len(cur) and cur[i + 1] == cur[i] + 1:
                nxt.append(cur[i] >> 1)
                i += 2
            else:
                m += 1
                nxt.append(cur[i] >> 1)
                i += 1
        cur = nxt
    return m


class TestOctopusClosedForm(unittest.TestCase):
    def test_exhaustive_small_tree_matches_dp_and_sim(self) -> None:
        H, k = 5, 4
        counts: dict[int, int] = {}
        for subset in combinations(range(1 << H), k):
            m = octopus_auth_closed_form(H, subset)
            self.assertEqual(m, _octopus_level_sim(H, list(subset)))
            counts[m] = counts.get(m, 0) + 1
        self.assertEqual(counts, octopus_distribution(H, k))

    def test_random_production_heights_match_sim(self) -> None:
        rng = random.Random(20261228)
        for H, k in ((15, 15), (16, 12), (16, 13), (17, 12), (18, 11)):
            for _ in range(500):
                idxs = sorted(rng.sample(range(1 << H), k))
                self.assertEqual(
                    octopus_auth_closed_form(H, idxs),
                    _octopus_level_sim(H, idxs),
                )

    def test_rejects_duplicate_and_unsorted_indices(self) -> None:
        with self.assertRaises(ValueError):
            octopus_auth_closed_form(16, [1, 5, 5, 9])
        with self.assertRaises(ValueError):
            octopus_auth_closed_form(16, [1, 9, 5])
        with self.assertRaises(ValueError):
            octopus_auth_closed_form(16, [1, 1 << 16])


class TestV2Accounting(unittest.TestCase):
    root = Path(__file__).resolve().parents[1]

    def test_mu_rate_boundary(self) -> None:
        p = next(p for p in PROFILES_V2 if p.name == "S1-20-160-V2")
        # H_msg, leaves, unpaired + paired parents, D_w, steps, skips, PK, XMSS.
        fixed = 1 + 11 + 121 + 10 + 1 + 470 + 19 + 5 + 15
        self.assertEqual(p.l0_stark_slots_2block_mu(), fixed + 2)
        for opcode, fields in [(1, 76), (2, 128), (3, 184), (4, 184)]:
            for size in ([0] if opcode == 2 else [0, 9, 10, 117, 118, 65535]):
                with self.subTest(opcode=opcode, size=size):
                    length = 20 + 22 + 20 + 16 + fields + size
                    self.assertEqual(
                        p.l0_stark_slots_for_action(opcode, size), fixed + 1 + length // 136
                    )
        for args in [(0, 0), (1, -1), (1, 65536), (2, 1)]:
            with self.assertRaises(ValueError):
                p.l0_stark_slots_for_action(*args)

    def test_report_gas_rows_match_wire_bytes(self) -> None:
        report = (self.root / "analysis/12-unified-v2-candidate.md").read_text()
        kat = json.loads((self.root / "vectors/pors_s1_v2_kats.json").read_text())
        rows = {f"CALL t={t}": kat[f"call_t{t}"]["calldata"] for t in (0, 4, 6, 8)}
        rows["REKEY 0x02"] = kat["rekey"]["calldata"]
        rows["CALLREKEY 0x03"] = kat["call_rekey"]["call_rekey_03"]
        rows["CARRY 0x04"] = kat["call_rekey"]["carry_04"]
        for label, calldata in rows.items():
            with self.subTest(label=label):
                line = next(
                    line for line in report.splitlines()
                    if line.startswith("| ") and f"`S1-20-160-V2` `{label}`" in line
                )
                cells = line.replace(",", "").split("|")
                data = bytes.fromhex(calldata.removeprefix("0x"))
                n, z = len(data), data.count(0)
                self.assertEqual(list(map(int, re.findall(r"\d+", cells[2]))), [n, n - z, z])
                execution, headroom, receipt, uniform, frame = (
                    int(re.search(r"-?\d+", cells[i])[0]) for i in (3, 4, 5, 8, 9)
                )
                tokens = 4 * (n - z) + z
                self.assertEqual(headroom, 6 * tokens - execution)
                self.assertEqual(receipt, 21000 + max(10 * tokens, 4 * tokens + execution))
                self.assertEqual((uniform, frame), (21000 + 64 * n, 9000 + 64 * n))


class TestCappedCount(unittest.TestCase):
    def test_matches_exhaustive_enumeration(self) -> None:
        for w, L in ((4, 5), (5, 4), (3, 7)):
            table: dict[tuple[int, int], int] = {}
            for digits in product(range(w), repeat=L):
                key = (sum(digits), digits.count(w - 1))
                table[key] = table.get(key, 0) + 1
            for S in range((w - 1) * L + 1):
                for cap in range(L + 2):
                    expected = sum(
                        count for (s, tops), count in table.items() if s == S and tops <= cap
                    )
                    self.assertEqual(capped_sum_count(w, L, S, cap), expected, (w, L, S, cap))

    def test_vacuous_cap_is_the_constant_sum_layer(self) -> None:
        for S in (0, 1, 63, 850, 1210, 1215, 1231, 1243, 1700, 1701):
            self.assertEqual(capped_sum_prob(64, 27, S, 27), wotsc_sum_prob(64, 27, S))
        self.assertEqual(capped_sum_count(64, 27, 1702, 27), 0)
        self.assertEqual(capped_sum_count(64, 27, -1, 27), 0)

    def test_zero_cap_excludes_the_top_digit(self) -> None:
        for S in (0, 850, 1215, 1674):
            self.assertEqual(capped_sum_count(64, 27, S, 0), _wots_counts(63, 27)[S])
        # With every digit at most 62 the sum cannot exceed 62 * 27.
        self.assertEqual(capped_sum_count(64, 27, 62 * 27 + 1, 0), 0)

    def test_monotone_in_cap_and_bounded_by_layer(self) -> None:
        for S in (1212, 1215, 1231):
            counts = [capped_sum_count(64, 27, S, cap) for cap in range(28)]
            self.assertEqual(counts, sorted(counts))
            self.assertLess(counts[0], counts[3])
            self.assertEqual(counts[S // 63], counts[27])

    def test_mixed_radix_matches_exhaustive_enumeration(self) -> None:
        for radices in ((4, 4, 2, 2), (5, 3, 3), (4, 4, 4, 4)):
            table: dict[tuple[int, int], int] = {}
            for digits in product(*(range(w) for w in radices)):
                tops = sum(d == w - 1 for d, w in zip(digits, radices))
                key = (sum(digits), tops)
                table[key] = table.get(key, 0) + 1
            for S in range(sum(w - 1 for w in radices) + 1):
                for cap in range(len(radices) + 1):
                    expected = sum(
                        count for (s, tops), count in table.items() if s == S and tops <= cap
                    )
                    self.assertEqual(
                        mixed_capped_sum_count(radices, S, cap), expected, (radices, S, cap)
                    )
        # Uniform 27x64 matches capped_sum_prob identically.
        self.assertEqual(
            mixed_capped_sum_prob((64,) * 27, 1215, 3),
            capped_sum_prob(64, 27, 1215, 3),
        )

    def test_rejects_invalid_arguments(self) -> None:
        for args in ((1, 5, 0, 0), (64, -1, 0, 0), (64, 27, 0, -1)):
            with self.assertRaises(ValueError):
                capped_sum_count(*args)
        with self.assertRaises(ValueError):
            l0_slots_capped(20, 15, 11, 27, 1215, 121, -1)


class TestCappedSlots(unittest.TestCase):
    def test_skip_reservation_uses_the_smaller_bound(self) -> None:
        for mu_blocks in (1, 2):
            for cap in range(28):
                self.assertEqual(
                    l0_slots_capped(20, 15, 11, 27, 1215, 121, cap, mu_blocks=mu_blocks),
                    650 + mu_blocks + min(cap, 19),
                )


class TestUnifiedV2Profiles(unittest.TestCase):
    def _by_name(self, name: str):
        for p in PROFILES_V2:
            if p.name == name:
                return p
        raise KeyError(name)

    def test_all_soundness_invariants_hold(self) -> None:
        for p in PROFILES_V2:
            checks = p.composition_soundness_checks()
            for check_name, ok in checks.items():
                if (
                    check_name == "ctr_w_exhaustion_below_1e_minus_8"
                    and not p.track.startswith("unified-")
                ):
                    continue
                self.assertTrue(ok, f"{p.name} failed {check_name}")

    def test_v2_reduces_ctrw_exhaustion_vs_v1_stark(self) -> None:
        stark_v1 = self._by_name("S1-20-160-STARK (v1 id4)")
        v2 = self._by_name("S1-20-160-V2")
        self.assertGreater(stark_v1.ctr_w_exhaustion_upper_bound(), Decimal("1e-5"))
        self.assertLess(v2.ctr_w_exhaustion_upper_bound(), Decimal("4e-9"))
        self.assertGreater(
            stark_v1.ctr_w_exhaustion_upper_bound() / v2.ctr_w_exhaustion_upper_bound(),
            Decimal(4000),
        )

    def test_unified_evm_core_meets_every_hard_gate(self) -> None:
        v1 = self._by_name("S1-20-160 (v1 base)")
        baseline_m125 = self._by_name("S1-20-160 m125")
        v2 = self._by_name("S1-20-160-V2")

        # Mobile keygen improves on v1 via 25*64 + 2*32 mixed-radix WOTS+C (-3.69%)
        self.assertEqual(v2.h, 15)
        self.assertEqual(v2.keygen_keccak_perms(), 54_722_559)
        self.assertLess(v2.keygen_keccak_perms(), v1.keygen_keccak_perms())
        self.assertEqual(v2.top_cache_bytes(), v1.top_cache_bytes())

        # Exact 2-block mu L0 STARK fit (<= 655 slots)
        self.assertEqual(v2.l0_stark_slots_2block_mu(), L0_STARK_MAX_SLOTS)
        self.assertGreater(v1.l0_stark_slots_2block_mu(), L0_STARK_MAX_SLOTS)
        self.assertGreater(baseline_m125.l0_stark_slots_2block_mu(), L0_STARK_MAX_SLOTS)

        # Strictly smaller signatures & lower modeled gas than both v1 and S1-20-160 m125
        self.assertEqual(v2.max_sig_bytes(0), 3503)
        self.assertEqual(v2.max_sig_bytes(8), 3343)
        self.assertLess(v2.modeled_evm_gas(0).gas, baseline_m125.modeled_evm_gas(0).gas)
        self.assertLess(v2.modeled_evm_gas(8).gas, baseline_m125.modeled_evm_gas(8).gas)
        self.assertLess(v2.modeled_evm_gas(8).gas, Decimal(290_000))
        # The cap lowers S to 1,215, so the linear model gives 19,485.84.
        self.assertGreater(v2.modeled_evm_gas(8).execution_headroom, Decimal(19_000))

        # Strictly stronger graceful degradation at 2x, 4x, 8x Q_max
        for mult in (2, 4, 8):
            self.assertGreater(v2.security_bits(mult)[0], v1.security_bits(mult)[0])

        # Lower ctrF expectation than S1-20-160 m125 m125 and lower ctrW than v1 STARK
        stark_v1 = self._by_name("S1-20-160-STARK (v1 id4)")
        self.assertLess(v2.expected_ctr_f(), baseline_m125.expected_ctr_f())
        self.assertLess(v2.expected_ctr_w(), stark_v1.expected_ctr_w())

    def test_fused_wots_accounting(self) -> None:
        v2 = self._by_name("S1-20-160-V2")
        r1 = replace(v2, short_chains=0)
        self.assertEqual(int(r1.expected_ctr_w()), 433_357)
        self.assertEqual(f"{r1.ctr_w_exhaustion_probability():.3e}", "1.536e-17")
        self.assertEqual((v2.param_id, v2.S, v2.top_digit_cap, v2.short_chains), (8, 1215, 3, 2))
        self.assertEqual(v2.l0_stark_slots_2block_mu(), 655)
        self.assertEqual(int(v2.expected_ctr_w()), 166_374)
        self.assertEqual(f"{v2.ctr_w_exhaustion_probability():.3e}", "1.606e-44")
        self.assertEqual(v2.pors_tree_hashes(), 567_978)
        self.assertEqual(int(v2.expected_sign_hashes()), 2_747_951)
        self.assertEqual(v2.modeled_evm_execution(), r1.modeled_evm_execution())

    def test_unified_offchain_d2_dominates_main_d2(self) -> None:
        base_d2 = self._by_name("S1-20-160-D2 (main offchain)")
        v2_d2 = self._by_name("S1-20-160-V2-D2")
        v2_d2c = self._by_name("S1-20-160-V2-D2C")

        # Mixed-radix 25x64 + 2x32 modal packed S=882 (eff 818) gives >1440x lower expected ctrW trials
        self.assertEqual((v2_d2.S, v2_d2.short_chains), (882, 2))
        self.assertEqual((v2_d2c.S, v2_d2c.short_chains), (882, 2))
        self.assertGreater(base_d2.expected_ctr_w() / v2_d2.expected_ctr_w(), 1440)

        # Both d=2 v2 profiles beat base_d2 on 4x and 8x security and total signing blocks
        for cand in (v2_d2, v2_d2c):
            self.assertEqual(cand.q_max, 65536)
            self.assertEqual(cand.d, 2)
            self.assertGreater(cand.security_bits(4)[0], base_d2.security_bits(4)[0])
            self.assertGreater(cand.security_bits(8)[0], base_d2.security_bits(8)[0])
            cand_sign = (
                cand.bottom_rebuild_sha256_v2_blocks()
                + cand.pors_tree_hashes()
                + int(cand.expected_ctr_f())
                + 2 * int(cand.expected_ctr_w())
            )
            base_sign = (
                base_d2.bottom_rebuild_sha256_v2_blocks()
                + base_d2.pors_tree_hashes()
                + int(base_d2.expected_ctr_f())
                + 2 * int(base_d2.expected_ctr_w())
            )
            self.assertLess(cand_sign * 2, base_sign)

        # Compact d=2 variant is strictly smaller than main D2
        self.assertLess(v2_d2c.max_sig_bytes(0), base_d2.max_sig_bytes(0))

    def test_w128_infeasibility_bound(self) -> None:
        # w=128, L=23 requires S >= 2321 even just for E <= 6T, which is >1.8e8 ctrW trials.
        p_evm = wotsc_sum_prob(128, 23, 2321)
        self.assertGreater(1 / p_evm, 180_000_000)

    def test_summary_serializes_cleanly(self) -> None:
        for p in PROFILES_V2:
            row = summarize_profile(p)
            self.assertEqual(row["param_id"], p.param_id)
            if p.track.startswith("unified-"):
                self.assertTrue(all(row["soundness_checks"].values()))


if __name__ == "__main__":
    unittest.main()
