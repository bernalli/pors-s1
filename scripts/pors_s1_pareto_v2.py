#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""PORS-S1 parameter and cost explorer. Run with --help for output options."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from decimal import Decimal, localcontext
from fractions import Fraction
from functools import cache
from math import comb, perm

from pors_s1_dp import (
    PragueCost,
    calldata_tokens,
    eip8141_floor,
    gas_usd,
    modeled_tokens,
)
from pors_s1_security_dp import (
    _TAIL_R,
    L0_STARK_MAX_SLOTS,
    _log2,
    digest_bits,
    l0_stark_slots,
    octopus_tail,
    wotsc_sum_prob,
)
from pors_s1_t3_degradation import PROFILES_7

BUDGETS = (2048, 4096, 16384, 32768, 65536)
CACHES = (0, 4, 6, 8)
HEIGHTS = range(15, 21)


@cache
def occupancy(q, h, precision):
    """Factor the reference binomial numerators by (2**h-1)**(q-R).

    Return exact small coefficients and enclosing binary rationals for
    (1-2**-h)**(q-R). Round outwards after each multiplication. Once
    precision >= h*q even the endpoints coincide.
    """
    if q <= 0 or h <= 0:
        raise ValueError("positive budget and height required")
    r = min(_TAIL_R, q)
    base = (1 << h) - 1
    coeff = tuple(comb(q, i) * base ** (r - i) for i in range(r + 1))
    unit = 1 << precision
    a = b = base << (precision - h)
    lo = hi = unit
    exponent = q - r
    while exponent:
        if exponent & 1:
            lo, hi = lo * a >> precision, (hi * b + unit - 1) >> precision
        a, b = a * a >> precision, (b * b + unit - 1) >> precision
        exponent >>= 1
    return coeff, lo, hi, unit << (h * r)


@cache
def bound(q: int, h: int, H: int, k: int) -> tuple[int, Decimal]:
    """Integer gate and bits of the existing zero-credit bound before z and n.

    Use the complement, including the whole r>64 tail as in the reference.
    Both integer gates and rounded logs must agree at the ends.
    """
    if H < 0 or not 1 <= k <= 1 << H:
        raise ValueError("invalid subset")
    leaves = 1 << H
    total = comb(leaves, k)
    precision = max(512, h)
    while True:
        coeff, lo, hi, scale = occupancy(q, h, precision)
        mass = sum(
            c * (total - comb(min(i * k, leaves), k)) for i, c in enumerate(coeff)
        )
        den = scale * total
        low, high = den - hi * mass, den - lo * mass
        if low > 0:
            floor = (den // high).bit_length() - 1
            if (den // low).bit_length() - 1 == floor:
                with localcontext() as ctx:
                    ctx.prec = 55
                    a, b = (-_log2(Fraction(num, den)) for num in (low, high))
                    if a == b:
                        return floor, a
        precision *= 2


@cache
def trials_f(H: int, k: int, m: int, z: int) -> Fraction:
    # octopus_tail conditions on a k-subset. The sampler draws with replacement.
    distinct = Fraction(perm(1 << H, k), 1 << (H * k))
    return octopus_tail(H, k, m, z)[2] / distinct


@cache
def trials_w(L: int, S: int) -> Fraction:
    probability = wotsc_sum_prob(64, L, S)
    if not probability:
        raise ValueError("unreachable WOTS sum")
    return 1 / probability


def tree_work(height: int, n: int, L: int) -> tuple[int, int, int]:
    """Logical hashes, Keccak-f permutations, optimized ARM SHA2 blocks."""
    leaves = 1 << height
    pk = 42 + L * n
    return (
        leaves * (64 * L + 2) - 1,
        leaves * (64 * L + 2 + pk // 136) - 1,
        leaves * (1 + L + 126 * L + (pk + 72) // 64 + 2) - 2,
    )


@dataclass(frozen=True)
class Profile:
    n: int
    q: int
    h: int
    H: int
    k: int
    z: int
    m: int
    L: int
    S: int
    bot: int = 0

    def __post_init__(self):
        if not (
            self.n in (16, 20)
            and self.q > 0
            and 0 <= self.bot < self.h
            and self.H > 0
            and 1 <= self.k <= 1 << self.H
            and self.z >= 0
            and 0 <= self.m
            and 8 * self.n <= 6 * self.L <= 256
            and 0 <= self.S <= 63 * self.L
            and digest_bits(self.h, self.H, self.k, self.z) <= 256
        ):
            raise ValueError("invalid profile or digest width")

    @property
    def d(self):
        return 1 + bool(self.bot)

    @property
    def top(self):
        return self.h - self.bot

    def bits(self, multiple: int):
        with localcontext() as ctx:
            ctx.prec = 55
            c = min(
                Decimal(8 * self.n),
                bound(self.q * multiple, self.h, self.H, self.k)[1] + self.z,
            )
            return c, c / 2

    def repeated(self, r: int):
        if r < 1:
            raise ValueError("positive r required")
        N = 1 << self.H
        raw = self.z + _log2(
            Fraction(comb(N, self.k), comb(min(r * self.k, N), self.k))
        )
        c = min(8 * self.n, raw)
        return c, Decimal(c) / 2

    @property
    def f(self):
        return trials_f(self.H, self.k, self.m, self.z)

    @property
    def w(self):
        return trials_w(self.L, self.S)

    @property
    def work(self):
        return tree_work(self.top, self.n, self.L)

    def wire(self, t=0):
        if not 0 <= t <= self.top:
            raise ValueError("cache exceeds top tree")
        return (
            20 + 3 * self.d + self.n * (self.k + self.m + self.d * self.L + self.h - t)
        )

    @property
    def slots(self):
        # Both SPEC CALL (six-byte payload) and REKEY consume two mu blocks.
        first = l0_stark_slots(
            self.n, self.h, self.k, self.L, self.S, self.m, mu_blocks=2
        )
        extra = (
            1 + 63 * self.L - self.S + self.S // 63 + 1 + (42 + self.n * self.L) // 136
        )
        return first + (self.d - 1) * extra

    def execution(self, t):
        """SPEC verifier model + doc 07 cold copy less omitted levels."""
        return (
            15000
            + 192 * (self.slots - self.d * (self.S // 63))
            + (2700 - 180 * t if t else 0)
        )

    def gas(self, t=0):
        return PragueCost(modeled_tokens(self.wire(t)), self.execution(t)).gas

    def tx_cost(self, t, zeros, net_execution, *, payload=6, auth=None):
        """Exact two-signature CALL given measured Z, E and both actual m values."""
        left, right = auth if auth is not None else (self.m, self.m)
        if not (0 <= left <= self.m and 0 <= right <= self.m and 0 <= payload < 65536):
            raise ValueError("invalid proof or payload length")
        size = 52 + payload + 2 * self.wire(t) - self.n * (2 * self.m - left - right)
        return priced(size, zeros, net_execution)

    def sign_ms(self, sha=False):
        """Four-worker estimates, including cold bottom XMSS construction."""
        tree = 3 * (1 << self.H) - 1 + self.k
        draws = self.f * (1 + Fraction(24 if sha else 10, 1 << self.z))
        total = tree + draws + self.d * (self.w + 4 * (self.S + self.L))
        bottom = Fraction(19 if sha else 105, 1000) * (1 << self.bot) if self.bot else 0
        return 2 + total / (40000 if sha else 15000) + bottom


def exact_cost(calldata: bytes, net_execution: int) -> PragueCost:
    """Exact EIP-7623 for a non-creation tx given its bytes and net E."""
    return PragueCost(calldata_tokens(calldata), net_execution)


def priced(size: int, zeros: int, net_execution: int) -> PragueCost:
    if not 0 <= zeros <= size:
        raise ValueError("impossible zero-byte count")
    return PragueCost(4 * size - 3 * zeros, net_execution)


def v1():
    for item in PROFILES_7:
        p = item.params
        yield p.name, Profile(p.n, p.q_max, p.h, p.H, p.k, p.z, item.m_max, p.L, p.S)


def minimum_z(n, q, h, H, k):
    targets = (160, 150) if n == 20 else (128, 128)
    return max(
        0,
        *(
            target - bound(mult * q, h, H, k)[0]
            for mult, target in zip((1, 4), targets)
        ),
    )


def evm_candidate(n, q, h, H, k, z, m, L):
    """Smallest S on the upper half meeting AIR and the target floor if possible."""

    def make(s):
        return Profile(n, q, h, H, k, z, m, L, s)

    low, high = 63 * L // 2, 63 * L
    while low < high:
        mid = (low + high) // 2
        if make(mid).slots <= L0_STARK_MAX_SLOTS:
            high = mid
        else:
            low = mid + 1
    p = make(low)
    if p.sign_ms() >= 200:
        return None
    # More S lowers execution until the selected floor binds. Preserve practical signing.
    t = 8 if n == 20 else 0
    if p.execution(t) > 6 * modeled_tokens(p.wire(t)):
        high = 63 * L
        while low < high:
            mid = (low + high + 1) // 2
            test = make(mid)
            if test.sign_ms() < 200 and make(mid - 1).execution(t) > 6 * modeled_tokens(
                p.wire(t)
            ):
                low = mid
            else:
                high = mid - 1
        p = make(low)
    return p


def sweep(H_values, k_values, lengths=(0,)):
    """Generate feasible points. Higher z only increases signer work at fixed shape."""
    for H in H_values:
        for k in k_values:
            for n in (20, 16):
                for h in HEIGHTS:
                    if H * k + h > 256:
                        continue
                    for q in BUDGETS if n == 20 else (4096,):
                        z = minimum_z(n, q, h, H, k)
                        if z > 21 or digest_bits(h, H, k, z) > 256:
                            continue
                        for m in range(118 if n == 20 else 80, 136):
                            if trials_f(H, k, m, z) >= 3000000:
                                continue
                            for offset in lengths:
                                L = (8 * n + 5) // 6 + offset
                                evm = evm_candidate(n, q, h, H, k, z, m, L)
                                if evm:
                                    yield "EVM" if n == 20 else "compact", evm
                                if n == 20:
                                    for bot in range(h):
                                        p = Profile(
                                            n, q, h, H, k, z, m, L, 63 * L // 2, bot
                                        )
                                        if p.sign_ms(True) >= 30:
                                            break
                                        yield "SHA2", p


def score(track, p):
    if track == "SHA2":
        return p.work[2], p.sign_ms(True), p.wire()
    if track == "compact":
        return p.gas(), p.sign_ms(), p.gas(8), p.work[1]
    return p.gas(8), p.gas(), p.sign_ms(), p.work[1]


def frontier(points, track):
    """Non-dominated objective vectors within a fixed budget and layer count."""
    kept = []
    for p in sorted(points, key=lambda p: score(track, p)):
        costs = score(track, p)
        if not any(all(a <= b for a, b in zip(prev, costs)) for prev, _ in kept):
            kept.append((costs, p))
    return [p for _, p in kept]


def optimize():
    """Track primary endpoints by budget and depth, retaining all feasible rows."""
    groups = {}
    best = {}
    history = []
    streak = 0
    stages = [
        ("base", range(14, 19), range(7, 17), (0, 1)),
        ("wider k", range(14, 19), range(17, 19), (0, 1)),
        ("H13", (13,), range(7, 20), (0, 1)),
        ("H19", (19,), range(7, 14), (0, 1)),
        ("H12", (12,), range(8, 21), (0,)),
        ("H20", (20,), range(8, 13), (0,)),
    ]
    for name, heights, ks, lengths in stages:
        old = best.copy()
        count = 0
        for track, p in sweep(heights, ks, lengths):
            key = track, p.q, p.d
            groups.setdefault(key, []).append(p)
            count += 1
            rank = score(track, p)
            if key not in best or rank < best[key]:
                best[key] = rank
        gain = max(
            (
                Fraction(old[key][0] - rank[0], old[key][0])
                if key in old
                else Fraction(1)
            )
            for key, rank in best.items()
        )
        history.append((name, count, gain))
        streak = streak + 1 if gain < Fraction(1, 50) else 0
        if streak == 3:
            break
    return groups, history


def pair(bits):
    return "/".join(f"{v:.2f}" for v in bits)


def price(g):
    return f"{round(g)}/${float(gas_usd(g)):.2f}"


def row(label, p):
    gas = " ".join(price(p.gas(t)) if t <= p.top else "-" for t in CACHES)
    levels = " ".join(pair(p.bits(x)) for x in (1, 2, 4, 8))
    print(
        label,
        p.q,
        f"{p.top}+{p.bot}",
        p.H,
        p.k,
        p.z,
        p.m,
        p.L,
        p.S,
        levels,
        p.wire(),
        p.slots,
        round(p.f),
        round(p.w),
        round(p.f + p.d * p.w),
        *p.work,
        f"{float(p.sign_ms(label == 'SHA2')):.2f}",
        gas,
    )


def _patch_source(text: str, old: str, new: str) -> str:
    # A silent no-op would drop the layer/tree ADRS split in d=2 fixtures.
    if old not in text:
        raise RuntimeError(f"reference source changed: {old!r}")
    return text.replace(old, new)


def _prepare_bench_dir(src, target, driver_src):
    for module in (
        "adrs.rs",
        "keccak.rs",
        "parallel.rs",
        "params.rs",
        "sha256.rs",
        "sha256",
        "wire.rs",
        "wots.rs",
    ):
        (target / module).symlink_to(src / module)
    # v1 reads only 24 bits. A non-byte-aligned 18-20 bit field may need four bytes.
    reader = (src / "octopus.rs").read_text()
    (target / "octopus.rs").write_text(
        _patch_source(reader, "end.saturating_sub(3)", "end.saturating_sub(4)")
    )
    lib = (src / "lib.rs").read_text()
    # Thread the two SPEC address fields through the scratch build only.
    lib = _patch_source(
        lib,
        "struct KeyContext<const N: usize> {",
        "struct KeyContext<const N: usize> { layer:u8, tree:u32,",
    )
    lib = _patch_source(
        lib,
        "KeyContext { p, params, key_tag }",
        "KeyContext { p, params, key_tag, layer:0, tree:0 }",
    )
    lib = _patch_source(
        lib,
        "..Adrs::daily(domain,",
        "layer:self.layer,tree:self.tree,..Adrs::daily(domain,",
    )
    (target / "driver.rs").write_text(lib + "\n" + driver_src.read_text())


def benchmark(track):
    """Compile the local, dependency-free reference with an isolated test driver."""
    import os
    import subprocess
    from pathlib import Path
    from tempfile import TemporaryDirectory

    scripts = Path(__file__).resolve().parent
    src = scripts.parent / "offchain-sha256-bench" / "src"
    with TemporaryDirectory(dir=scripts) as tmp:
        target = Path(tmp)
        _prepare_bench_dir(src, target, scripts / "pareto_v2_bench.rs")
        subprocess.run(
            [
                "rustc",
                "--edition=2024",
                "-Copt-level=3",
                "-Ccodegen-units=1",
                "driver.rs",
            ],
            cwd=tmp,
            env=dict(os.environ, TMPDIR=tmp),
            check=True,
        )
        subprocess.run([target / "driver", track if track != "all" else ""], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--tx",
        type=int,
        nargs=3,
        metavar=("N", "Z", "E"),
        help="price actual bytes, zeros and net execution gas",
    )
    parser.add_argument(
        "--frontier", action="store_true", help="also print non-dominated rows"
    )
    parser.add_argument(
        "--all", action="store_true", help="also print every feasible row"
    )
    parser.add_argument(
        "--bench",
        choices=("all", "v1", "sha", "evm", "compact"),
        help="run four-worker release fixtures",
    )
    args = parser.parse_args()
    if args.tx:
        n, z, e = args.tx
        tx = priced(n, z, e)
        print(
            "T",
            tx.tokens,
            "6T",
            tx.execution_ceiling,
            "gas/USD",
            price(tx.gas),
            "64/B",
            price(tx.uniform_64_gas(n)),
            "frame proxy",
            price(eip8141_floor(n)),
        )
        return
    if args.bench:
        benchmark(args.bench)
        return
    groups, history = optimize()
    for name, count, gain in history:
        print(name, count, f"{float(gain):.3%}")
    print(
        "track Q top+bot H k z m L S 1x 2x 4x 8x bytes slots F W F+dW calls Kf SHAblocks ms modeled-gas/USD(t0,4,6,8)"
    )
    for name, p in v1():
        row(name, p)
    for (track, q, d), points in sorted(groups.items()):
        winner = min(points, key=lambda p: score(track, p))
        row(track, winner)
        print("r=1,2,4,8,16", *(pair(winner.repeated(r)) for r in (1, 2, 4, 8, 16)))
        if args.all or args.frontier:
            for p in points if args.all else frontier(points, track):
                row(track, p)
    print("Fixed H16 k12 z14 m131 L27 S1210 by budget and total h, d=1 or d=2")
    for q in BUDGETS:
        for h in HEIGHTS:
            for bot in (0, 8):
                row("control", Profile(20, q, h, 16, 12, 14, 131, 27, 1210, bot))
    print("H16 k12 z14: m, conditional CDF, expected raw ctrF trials")
    for m in range(118, 136):
        print(
            m,
            f"{float(octopus_tail(16, 12, m)[0]):.9f}",
            round(trials_f(16, 12, m, 14)),
        )


if __name__ == "__main__":
    main()
