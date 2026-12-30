#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Evaluate the Yul `topDigitCap` of PorsS1Account against a digit-wise count.

The test reads the function from the contract source and runs it in a small
Yul evaluator, so it checks the deployed SWAR code without a signing key.
"""

from __future__ import annotations

import random
import re
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "contracts/src/PorsS1Account.sol"
WORD = (1 << 256) - 1
L, W, CAP = 27, 64, 3
TOKEN = re.compile(r"\s*(0x[0-9a-fA-F]+|\d+|[A-Za-z_]\w*|:=|[(),{}])")
OPS = {
    "byte": lambda i, v: (v >> (8 * (31 - i))) & 0xFF if i < 32 else 0,
    "shr": lambda s, v: v >> s if s < 256 else 0,
    "shl": lambda s, v: (v << s) & WORD if s < 256 else 0,
    "and": lambda a, b: a & b,
    "or": lambda a, b: a | b,
    "xor": lambda a, b: a ^ b,
    "add": lambda a, b: (a + b) & WORD,
    "sub": lambda a, b: (a - b) & WORD,
    "mul": lambda a, b: (a * b) & WORD,
    "mod": lambda a, b: a % b if b else 0,
    "gt": lambda a, b: int(a > b),
    "lt": lambda a, b: int(a < b),
    "eq": lambda a, b: int(a == b),
    "iszero": lambda a: int(a == 0),
    "not": lambda a: WORD ^ a,
}


def function_body(source: str, name: str) -> tuple[str, str]:
    """Return the parameter and the brace-balanced body of a Yul function."""
    match = re.search(rf"function {name}\((\w+)\)\s*\{{", source)
    if match is None:
        raise ValueError(f"{name} not found")
    depth, start = 1, match.end()
    for end in range(start, len(source)):
        depth += {"{": 1, "}": -1}.get(source[end], 0)
        if depth == 0:
            return match[1], source[start:end]
    raise ValueError(f"{name} is not closed")


class Yul:
    """Evaluate straight-line assignments and `if c { revert(0, 0) }`."""

    def __init__(self, body: str) -> None:
        body = re.sub(r"//[^\n]*", "", body)
        self.tokens = TOKEN.findall(body)
        if "".join(self.tokens) != re.sub(r"\s+", "", body):
            raise ValueError("unsupported Yul token")

    def run(self, param: str, value: int) -> bool:
        """Return False when the body reverts."""
        env = {param: value}
        pos = 0

        def take(expected: str | None = None) -> str:
            nonlocal pos
            token = self.tokens[pos]
            if expected is not None and token != expected:
                raise ValueError(f"expected {expected!r}, found {token!r}")
            pos += 1
            return token

        def expr() -> int:
            token = take()
            if token[0].isdigit():
                return int(token, 0)
            if pos < len(self.tokens) and self.tokens[pos] == "(":
                take("(")
                args = [expr()]
                while self.tokens[pos] == ",":
                    take(",")
                    args.append(expr())
                take(")")
                return OPS[token](*args)
            return env[token]

        while pos < len(self.tokens):
            token = take()
            if token == "let":
                name = take()
                take(":=")
                env[name] = expr()
            elif token == "if":
                condition = expr()
                take("{")
                take("revert")
                take("(")
                expr()
                take(",")
                expr()
                take(")")
                take("}")
                if condition:
                    return False
            elif token in env:
                take(":=")
                env[token] = expr()
            else:
                raise ValueError(f"unsupported statement at {token!r}")
        return True


def digest_from(digits: list[int], tail: int) -> int:
    """Pack base-64 digits most significant first, as `chains20` reads them."""
    value = 0
    for digit in digits:
        value = (value << 6) | digit
    return (value << (256 - 6 * L)) | tail


def top_count(digest: int) -> int:
    """Match `wots::digits` in the Rust reference crate."""
    return sum((digest >> (250 - 6 * i)) & 63 == W - 1 for i in range(L))


class TestEvmTopDigitCap(unittest.TestCase):
    source = SOURCE.read_text(encoding="utf-8")

    def setUp(self) -> None:
        param, body = function_body(self.source, "topDigitCap")
        self.param, self.body = param, body
        self.cap = Yul(body)
        self.rng = random.Random(20261228)

    def accepts(self, digest: int, yul: Yul | None = None) -> bool:
        return (yul or self.cap).run(self.param, digest)

    def digest(self, tops: set[int]) -> int:
        digits = [W - 1 if i in tops else self.rng.randrange(W - 1) for i in range(L)]
        return digest_from(digits, self.rng.getrandbits(256 - 6 * L))

    def test_every_position_and_count(self) -> None:
        for first in range(L):
            for count in range(L + 1):
                tops = {(first + j) % L for j in range(count)}
                with self.subTest(first=first, count=count):
                    self.assertEqual(self.accepts(self.digest(tops)), count <= CAP)

    def test_four_top_digits_including_the_leading_pair(self) -> None:
        for tops in ({0, 1, 2, 3}, {0, 1, 25, 26}, {0, 9, 18, 26}, {1, 5, 6, 7}):
            with self.subTest(tops=sorted(tops)):
                self.assertFalse(self.accepts(self.digest(tops)))
                self.assertTrue(self.accepts(self.digest(set(sorted(tops)[:CAP]))))

    def test_random_digests_match_digit_count(self) -> None:
        for _ in range(3000):
            tops = {i for i in range(L) if self.rng.random() < 0.12}
            digest = self.digest(tops)
            self.assertEqual(top_count(digest), len(tops))
            self.assertEqual(self.accepts(digest), len(tops) <= CAP)

    def test_digits_below_the_top_never_count(self) -> None:
        # 62 and the other five-ones patterns share five bits with 63.
        for near in (62, 61, 59, 55, 47, 31):
            digest = digest_from([near] * L, (1 << (256 - 6 * L)) - 1)
            self.assertEqual(top_count(digest), 0)
            self.assertTrue(self.accepts(digest), near)

    def test_missing_mask_lanes_are_detected(self) -> None:
        # The mask before this fix covered lanes 0..24 only (digits 2..26).
        narrow = self.body.replace(
            "0x1041041041041041041041041041041041041041",
            "0x01041041041041041041041041041041041041",
        )
        self.assertNotEqual(narrow, self.body)
        self.assertTrue(self.accepts(self.digest({0, 1, 2, 3}), Yul(narrow)))
        self.assertFalse(self.accepts(self.digest({0, 1, 2, 3})))

    def test_only_param_id_8_applies_the_cap(self) -> None:
        self.assertEqual(self.source.count("topDigitCap("), 2)
        dispatch = re.search(
            r"switch id\s*case 8 \{(?P<v2>.*?)\}\s*default \{(?P<v1>.*?)\}", self.source, re.DOTALL
        )
        self.assertIsNotNone(dispatch)
        self.assertIn("topDigitCap(digits)", dispatch["v2"])
        self.assertNotIn("topDigitCap", dispatch["v1"])

    def test_mixed_radix_wots_mask_targets_only_digits_25_and_26_for_v2(self) -> None:
        match = re.search(r"let wotsMask := ([^\n]+)", self.source)
        self.assertIsNotNone(match)
        mask = (1 << 105) | (1 << 99)
        for param_id in range(256):
            expected = mask if param_id == 8 else 0
            check = Yul(f"let wotsMask := {match[1]} if xor(wotsMask, {expected}) {{ revert(0, 0) }}")
            for other_bits in (0, WORD ^ (0xFF << 152)):
                self.assertTrue(check.run("_base", other_bits | (param_id << 152)), param_id)
        self.assertNotIn("WOTS_MASK", self.source)
        self.assertIn("or(keccak256(SCR, add(45, n)), wotsMask)", self.source)


    def test_all_64_chain_helpers_cover_exact_step_ranges(self) -> None:
        funcs: dict[str, tuple[list[int], int | None, str | None]] = {}
        for match in re.finditer(r"function (chain\d+)\(\) private pure \{([^\n]*)\}", self.source):
            name, body = match.group(1), match.group(2)
            steps = [int(x) for x in re.findall(r"mstore8\(41, (\d+)\)", body)]
            low = re.search(r"chainLow\((\d+)\)", body)
            tail = re.search(r"\}\s*(chain\d+)\(\);", body)
            funcs[name] = (steps, int(low.group(1)) if low else None, tail.group(1) if tail else None)
        self.assertEqual(len(funcs), W)
        for start in range(W):
            seq: list[int] = []
            cur: str | None = f"chain{start}"
            visited: set[str] = set()
            while cur is not None:
                self.assertNotIn(cur, visited)
                visited.add(cur)
                steps, low, tail = funcs[cur]
                if low is not None:
                    seq.extend(range(low, 8))
                    cur = "chain8"
                else:
                    seq.extend(steps)
                    cur = tail
            self.assertEqual(seq, list(range(start, W - 1)), f"chain{start}")


if __name__ == "__main__":
    unittest.main()
