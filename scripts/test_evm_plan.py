#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check the account's Yul planner against level-by-level Octopus counts."""

import random
import re
from itertools import accumulate, pairwise

import pytest
from test_evm_top_digit_cap import OPS, SOURCE, TOKEN, WORD

SOURCE_TEXT = SOURCE.read_text(encoding="utf-8")
CONSTANTS = {
    name: int(re.search(rf"\bconstant {name} = (0x[0-9a-fA-F]+);", SOURCE_TEXT)[1], 16)
    for name in ("MERGE_SHIFT", "QB", "NODE_LEN", "MESSAGE_END", "CACHE_T", "TABLE", "MESSAGE")
}
QB = CONSTANTS["QB"]
SENTINEL = 0x10000
PLAN = re.search(
    r"function plan\(([^)]*)\) -> ([^\n]+) \{\n(.*?)\n {12}\}", SOURCE_TEXT, re.DOTALL
)


class Revert(Exception):
    """Yul reverted."""


class Yul:
    """Parse the planner's expressions and statements once for repeated execution."""

    def __init__(self, source):
        source = re.sub(r"//[^\n]*", "", source)
        tokens = TOKEN.findall(source)
        assert "".join(tokens) == re.sub(r"\s+", "", source)
        self.tokens = iter([*tokens, ""])
        self.token = next(self.tokens)

    def take(self, expected=None):
        token = self.token
        if expected is not None:
            assert token == expected, (token, expected)
        self.token = next(self.tokens)
        return token

    def expression(self):
        name = self.take()
        if name[0].isdigit():
            return int(name, 0)
        if self.token != "(":
            return name
        self.take("(")
        args = [self.expression()]
        while self.token == ",":
            self.take(",")
            args.append(self.expression())
        self.take(")")
        return name, args

    def block(self):
        self.take("{")
        statements = self.statements("}")
        self.take("}")
        return statements

    def statements(self, end=""):
        statements = []
        while self.token != end:
            match self.token:
                case "{":
                    statements.append(("block", self.block()))
                case "for":
                    self.take()
                    start = self.block()
                    condition = self.expression()
                    step = self.block()
                    statements.append(("for", (start, condition, step, self.block())))
                case "if":
                    self.take()
                    condition = self.expression()
                    statements.append(("if", (condition, self.block())))
                case "mstore" | "revert":
                    name, args = self.expression()
                    statements.append((name, args))
                case _:
                    if self.token == "let":
                        self.take()
                    name = self.take()
                    self.take(":=")
                    statements.append(("assign", (name, self.expression())))
        return statements


def evaluate(expr, env, memory):
    if isinstance(expr, int):
        return expr
    if isinstance(expr, str):
        return env[expr]
    op, args = expr
    values = [evaluate(arg, env, memory) for arg in args]
    if op == "mload":
        return memory.get(values[0], 0)
    return OPS[op](*values)


def execute(statements, env, memory):
    for name, args in statements:
        match name:
            case "assign":
                target, expr = args
                env[target] = evaluate(expr, env, memory)
            case "block":
                execute(args, env, memory)
            case "mstore":
                address, value = (evaluate(arg, env, memory) for arg in args)
                memory[address] = value
            case "if":
                condition, body = args
                if evaluate(condition, env, memory):
                    execute(body, env, memory)
            case "for":
                start, condition, step, body = args
                execute(start, env, memory)
                for _ in range(7):
                    if not evaluate(condition, env, memory):
                        break
                    execute(body, env, memory)
                    execute(step, env, memory)
                else:
                    raise AssertionError("planner exceeded its loop bound")
            case "revert":
                assert [evaluate(arg, env, memory) for arg in args] == [0, 0]
                raise Revert
            case _:
                raise AssertionError(name)


PARAMS = PLAN[1].split(", ")
STATEMENTS = Yul(PLAN[3]).statements()
LOOP_INDEX = next(i for i, (op, _) in enumerate(STATEMENTS) if op == "for")


def octopus_oracle(indices, height):
    active = set(indices)
    counts = []
    for _ in range(height):
        counts.append(sum((node ^ 1) not in active for node in active))
        active = {node // 2 for node in active}
    return counts


def pack(lanes):
    return sum(value << (8 * i) for i, value in enumerate(lanes))


def plan(indices, height, n, sentinel=SENTINEL):
    entries = [*indices, sentinel] if height == 16 else indices
    auth_slot = 1280 // n
    env = dict(CONSTANTS, end=QB + 32 * len(entries), count=len(indices), lane=32 - height)
    if "authSlot" in PARAMS:
        env["authSlot"] = auth_slot
    memory = {QB + 32 * i: value for i, value in enumerate(entries)}
    execute(STATEMENTS, env, memory)
    if "authSlot" not in PARAMS:
        env["positions"] += (auth_slot - 64) * env["ones"]
    return env, memory


def test_every_legacy_final_leaf_with_sentinel():
    # Evaluate the second comparison, including the final limit store and count subtraction.
    # Values 0 through k-2 cannot end a sorted k-leaf list.
    _, (_, _, _, comparisons) = STATEMENTS[LOOP_INDEX]
    assert [op for op, _ in comparisons] == ["assign", "block", "block"]
    _, second_pair = comparisons[2]
    sums = STATEMENTS[LOOP_INDEX + 1 :]
    off = QB + 32
    limit_addr = off + 0xCE0
    mask = (1 << 128) - 1
    env = dict(CONSTANTS, count=12, lane=16, authSlot=64)
    memory = {off + 32: SENTINEL}
    execute(STATEMENTS[:LOOP_INDEX], env, memory)
    env["off"] = off
    counts = pack(octopus_oracle([0], 16))
    env["counts"] = counts
    execute(sums, env, memory)
    expected = env["m"], env["positions"] & mask
    for leaf in range(SENTINEL):
        # Load the last real leaf through the same instruction as the paired planner.
        memory[off] = leaf
        env["counts"] = counts
        execute(comparisons[:1], env, memory)
        execute(second_pair, env, memory)
        assert env["prev"] == SENTINEL
        execute(sums, env, memory)
        assert memory[limit_addr] == 128, leaf
        assert env["counts"] & mask == counts, leaf
        assert (env["m"], env["positions"] & mask) == expected, leaf


@pytest.mark.parametrize("k", [10, 12])
def test_legacy_rejects_sentinel_collision_and_non_16_bit_leaves(k):
    prefix = list(range(k - 1))
    plan([*prefix, 0xFFFF], 16, 20)
    with pytest.raises(Revert):
        plan([*prefix, 0xFFFF], 16, 20, sentinel=0xFFFF)
    for bad in (SENTINEL, SENTINEL + 1, 0x3FFFF, WORD):
        with pytest.raises(Revert):
            plan([*prefix, bad], 16, 20)


@pytest.mark.parametrize("height,k", [(16, 10), (18, 11), (16, 12)])
def test_duplicate_and_descending_leaves_at_each_pair(height, k):
    indices = list(range(2, 2 * k + 1, 2))
    for i in range(k - 1):
        for invalid in (indices[i], indices[i] - 1):
            malformed = indices[:]
            malformed[i + 1] = invalid
            with pytest.raises(Revert):
                plan(malformed, height, 20)


@pytest.mark.parametrize("height,k,n", [(16, 10, 20), (16, 10, 16), (16, 12, 20), (18, 11, 20)])
def test_agrees_with_octopus_oracle(height, k, n):
    rng = random.Random(0x5EED)
    mask = (1 << (8 * height)) - 1
    auth_slot = 1280 // n
    samples = [list(range(k)), [*range(k - 1), (1 << height) - 1]]
    samples.extend(sorted(rng.sample(range(1 << height), k)) for _ in range(256))
    for indices in samples:
        env, memory = plan(indices, height, n)
        counts = octopus_oracle(indices, height)
        offsets = [auth_slot, *(auth_slot + size for size in list(accumulate(counts))[:-1])]
        limits = [8 * ((x ^ y).bit_length() - 1) for x, y in pairwise(indices)]
        if height == 16:
            limits.append(128)
        assert [memory[QB + 0xCE0 + 32 * i] for i in range(len(limits))] == limits
        assert env["counts"] & mask == pack(counts)
        assert env["m"] == sum(counts)
        assert env["positions"] & mask == pack(offsets)
        assert max(slot + max(count - 1, 0) for slot, count in zip(offsets, counts)) <= 255


def test_legacy_parameter_rows():
    fields = ("NODE_LEN", "NODE_SHIFT", "PORS_K", "XMSS_H", "WOTS_L", "WOTS_SUM", "MAX_AUTH")
    body = SOURCE_TEXT.split("function setParams(", 1)[1].split("default", 1)[1]
    decoder = Yul(body.split("}", 1)[0] + "}").block()
    for profile, expected in enumerate((
        (20, 96, 12, 15, 27, 1210, 131),
        (20, 96, 10, 14, 27, 1210, 107),
        (16, 128, 10, 14, 22, 1000, 107),
    ), 1):
        memory = {}
        execute(decoder, dict(zip(fields, range(7)), _id=profile), memory)
        assert memory == dict(enumerate(expected))


def test_v2_ranks_match_strictly_smaller_count():
    # Start with the freshly cleared QB region and execute the actual rank writes.
    body = SOURCE_TEXT.split("function selectIndicesV2(", 1)[1].split("calldatacopy(QB, calldatasize(), 352)", 1)
    ranks = Yul(body[0].split("{", 1)[1] + body[1].split("\n            }", 1)[0]).statements()
    rng = random.Random(0x18_11)
    size = 1 << 18
    cases = [list(range(11)), [size - 1 - i for i in range(11)], [0] * 11, [size - 1] * 11]
    for i in range(11):
        values = list(range(11))
        values[i] = values[(i + 1) % 11]
        cases.append(values)
    cases.extend(rng.sample(range(size), 11) for _ in range(512))
    for values in cases:
        bits = sum(x << (18 * i) for i, x in enumerate(values))
        digest = (rng.getrandbits(56) << 200) | (bits << 2)
        memory = {}
        execute(ranks, {"digest": digest, "QB": QB}, memory)
        assert memory == {QB + 32 * sum(y < x for y in values): x for x in values}


def test_cache_depth_guard_and_header():
    act = SOURCE_TEXT.split("function activateCache(", 1)[1]
    depth = Yul(re.search(r"gt\(sub\((?:8, t|t, 4)\), 4\)", act)[0]).expression()
    for t in (*range(65536), WORD):
        expected = int(((t - 4) & WORD) > 4)
        assert evaluate(depth, {"t": t}, {}) == expected == int(((8 - t) & WORD) > 4)

    init = Yul(re.search(r"\{\s+let id := and\(_seedAndId, 0xff\).*?\}", act, re.DOTALL)[0]).block()
    rng = random.Random(0xCA5E)
    for param_id, height in ((1, 15), (2, 14), (3, 14), (8, 15)):
        for t in range(4, 9):
            for seed in (0, (1 << 160) - 1, rng.getrandbits(160)):
                env = {"_seedAndId": (seed << 96) | param_id, "t": t}
                execute(init, env, {})
                level = height + 1 - t
                header = (seed << 176 | (0x060000 | param_id) << 152 | level << 8) & WORD
                assert (env["restLvl"], env["hdr"]) == (level, header)


def test_climb20_direction_bytes():
    # Compare the contract's packed offsets with scalar left/right placement.
    body = SOURCE_TEXT.split("function climb20(", 1)[1].split("\n            }", 1)[0]
    setup = Yul(body.split("{", 1)[1].split("if iszero(gt(limit", 1)[0]).statements()
    for x in range(1 << 15):
        env = {"x": x}
        execute(setup, env, {})
        lanes = env["offsets"].to_bytes(32, "little")
        for h in range(15):
            right = (x >> h) & 1
            assert lanes[2 * h] == (42 if right else 62)  # sibling
            assert lanes[2 * h + 1] == (62 if right else 42)  # path node

    # A partial climb must finish in the left buffer even with high bits set.
    # Place a pair across every possible split, including two adjacent leaves.
    for h in range(15):
        x = (1 << 18) - 1 - (1 << h)
        indices = [*range(9), x, x + 1]
        _, memory = plan(indices, 18, 20)
        limit = memory[QB + 0xCE0 + 9 * 32]
        assert limit == h * 8
        env = {"x": x}
        execute(setup, env, {})
        assert OPS["byte"](30 - 2 * h, env["offsets"]) == 42

    # The upper three levels use the remaining bits of the 18-bit index.
    sides = int(re.search(r"let sides := (0x[0-9a-f]+)", body)[1], 16)
    copies = re.findall(r"mcopy\((byte\(.*?, sides\)), mul\(byte", body)
    assert len(copies) == 3
    for bit, expr in enumerate(copies, 15):
        dest = Yul(expr).expression()
        for top in range(8):
            for low in (0, 0x7fff):
                x = (top << 15) | low
                assert evaluate(dest, {"x": x, "sides": sides}, {}) == (42 if x & (1 << bit) else 62)


def test_memory_layout():
    assert QB + 12 * 32 == 0x500
    assert 0x4E0 + 0xCE0 + 32 == CONSTANTS["CACHE_T"]
    assert 0x3A0 + 0xCC0 == CONSTANTS["MESSAGE_END"] + 32
    assert 0x500 + 131 * 20 <= CONSTANTS["NODE_LEN"]
    assert CONSTANTS["TABLE"] + 0x800 == CONSTANTS["MESSAGE"]
