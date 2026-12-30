#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check PorsS1Account runtime size, opcode policy, and build parity."""

import json
import sys
from pathlib import Path


def load_runtime(path):
    artifact = json.loads(path.read_text(encoding="utf-8"))
    return bytes.fromhex(artifact["deployedBytecode"]["object"].removeprefix("0x"))


def check_runtime(code):
    if not 0 < len(code) <= 24_576:
        raise ValueError(f"runtime size {len(code):,} outside 1..24,576 bytes")

    pc = 0
    while pc < len(code):
        opcode = code[pc]
        if opcode == 0x1E:
            raise ValueError(f"CLZ at byte offset {pc:#x}")
        # PUSH1 through PUSH32 carry operands. PUSH0 has no operand.
        pc += 1 + (opcode - 0x5F if 0x60 <= opcode <= 0x7F else 0)


def main():
    root = Path(__file__).resolve().parent
    targets = (
        ("PorsS1Account", Path("PorsS1Account.sol/PorsS1Account.json")),
        ("PorsS1Factory", Path("PorsS1Factory.sol/PorsS1Factory.json")),
        ("PorsS1XmssCache", Path("PorsS1XmssCache.sol/PorsS1XmssCache.json")),
    )
    for label, artifact in targets:
        try:
            prague = load_runtime(root / "out" / artifact)
            osaka = load_runtime(root / "out-osaka" / artifact)
            check_runtime(prague)
            check_runtime(osaka)
            if prague != osaka:
                raise ValueError("Prague and Osaka runtimes differ")
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            print(f"{label}: {error}", file=sys.stderr)
            return 1
        print(f"{label}: {len(prague):,} bytes, Prague == Osaka, 0 CLZ")
    return 0


if __name__ == "__main__":
    sys.exit(main())
