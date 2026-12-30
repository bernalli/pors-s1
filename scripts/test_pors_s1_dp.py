# SPDX-License-Identifier: MIT

import unittest
from fractions import Fraction

from pors_s1_dp import (
    PragueCost,
    calldata_tokens,
    eip8141_floor,
    eip8141_gas,
    gas_usd,
    keccak_ms,
    modeled_tokens,
)


class PragueCostTests(unittest.TestCase):
    def test_tokens_count_zero_and_nonzero_bytes(self):
        self.assertEqual(calldata_tokens(b""), 0)
        self.assertEqual(calldata_tokens(b"\x00\x00\x01\xff"), 10)

    def test_modeled_tokens_preserve_the_supplied_decimal_coefficient(self):
        self.assertEqual(modeled_tokens(0), 156)
        self.assertEqual(modeled_tokens(1), Fraction("163.97656"))
        size = 10**80
        self.assertEqual(modeled_tokens(size), 156 + 797_656 * 10**75)

    def test_execution_floor_boundary(self):
        for execution_gas, expected_gas in [(59, 21_100), (60, 21_100), (61, 21_101)]:
            with self.subTest(execution_gas=execution_gas):
                cost = PragueCost(10, execution_gas)
                self.assertEqual(cost.execution_ceiling, 60)
                self.assertEqual(cost.execution_headroom, 60 - execution_gas)
                self.assertEqual(cost.gas, expected_gas)
                self.assertIsInstance(cost.gas, int)

    def test_modeled_floor_preserves_fractional_gas(self):
        cost = PragueCost(modeled_tokens(1), 0)
        self.assertEqual(cost.execution_ceiling, Fraction("983.85936"))
        self.assertEqual(cost.gas, Fraction("22639.7656"))

    def test_repo_measured_packed_transfers(self):
        samples = [(36_999, 171_338, 390_990, 50_656), (43_097, 229_307, 451_970, 29_275)]
        for tokens, execution_gas, total_gas, headroom in samples:
            with self.subTest(total_gas=total_gas):
                cost = PragueCost(tokens, execution_gas)
                self.assertEqual(cost.gas, total_gas)
                self.assertEqual(cost.execution_headroom, headroom)

    def test_uniform_floor_counts_zero_bytes_at_the_full_floor_rate(self):
        self.assertEqual(PragueCost(10, 0).uniform_64_gas(4), 21_256)
        self.assertEqual(PragueCost(10, 216).uniform_64_gas(4), 21_256)
        self.assertEqual(PragueCost(10, 217).uniform_64_gas(4), 21_257)
        with self.assertRaises(ValueError):
            PragueCost(10, 0).uniform_64_gas(2)

    def test_exact_usd_and_configurable_prices(self):
        self.assertEqual(gas_usd(390_990), Fraction("3.51891"))
        self.assertEqual(gas_usd(451_970), Fraction("4.06773"))
        self.assertEqual(gas_usd(1_000_000, Fraction(3, 2), 4_000), 6)
        self.assertEqual(gas_usd(Fraction(1, 2)), Fraction(9, 2_000_000))

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            modeled_tokens(-1)
        with self.assertRaises(ValueError):
            PragueCost(Fraction(-1, 2), 0)
        with self.assertRaises(ValueError):
            PragueCost(1, -1)
        with self.assertRaises(ValueError):
            gas_usd(1, -1)
        with self.assertRaises(TypeError):
            PragueCost(True, 0)
        with self.assertRaises(TypeError):
            modeled_tokens("16")


class FrameGasTests(unittest.TestCase):
    def test_floor_rates(self):
        self.assertEqual(eip8141_floor(125), 17_000)
        self.assertEqual(eip8141_floor(125, protocol_proof_bytes=75), 15_800)
        self.assertEqual(eip8141_floor(125, protocol_proof_bytes=125), 15_000)

    def test_state_gas_is_charged_at_and_above_the_floor(self):
        for execution_gas, expected in [(15_799, 18_800), (15_800, 18_800), (15_801, 18_801)]:
            with self.subTest(execution_gas=execution_gas):
                cost = eip8141_gas(125, execution_gas, 3_000, protocol_proof_bytes=75)
                self.assertEqual(cost, expected)

    def test_invalid_frame_inputs(self):
        with self.assertRaises(ValueError):
            eip8141_floor(125, protocol_proof_bytes=126)
        with self.assertRaises(ValueError):
            eip8141_gas(125, 9_000, -1)


class ThroughputTests(unittest.TestCase):
    def test_exact_milliseconds_on_one_and_four_cores(self):
        self.assertEqual(keccak_ms(0), 0)
        self.assertEqual(keccak_ms(4_350_000), 1_000)
        self.assertEqual(keccak_ms(4_350_000, 4), 250)
        self.assertEqual(keccak_ms(1), Fraction(1, 4_350))
        self.assertEqual(keccak_ms(1, 4), Fraction(1, 17_400))

    def test_invalid_workload(self):
        with self.assertRaises(ValueError):
            keccak_ms(-1)
        with self.assertRaises(ValueError):
            keccak_ms(1, 0)


if __name__ == "__main__":
    unittest.main()
