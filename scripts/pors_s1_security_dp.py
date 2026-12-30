#!/usr/bin/env python3
"""Exact security DPs for PORS-S1 (pure stdlib, no floats, no Stirling).

Three memoized exact functions:

* ``octopus_distribution`` -- exact distribution of the authentication-set
  ("octopus") size over all C(2^H, k) leaf subsets of a height-H binary tree.
* ``wotsc_sum_prob`` -- exact probability that a uniform vector in
  [0, w-1]^L has digit sum S (WOTS+C constant-sum grinding).
* ``pors_ht_security_bits`` -- exact PORS+HT forgery bound as classical and
  quantum security bits.

Run as a script to print the verified parameter table.
"""

from __future__ import annotations

import dataclasses
from decimal import Context, Decimal, localcontext
from fractions import Fraction
from functools import cache
from math import comb

_PREC = 80  # Decimal digits used only for logarithms / display
_SECURITY_CONTEXT = Context(prec=_PREC)
_GUARD_BITS = 400  # fixed-point guard bits when converting Fractions
_TAIL_R = 64  # explicit binomial terms before the conservative tail bound


# --------------------------------------------------------------------------
# Exact helpers (no floats)
# --------------------------------------------------------------------------


def _mantissa_exp(x: Fraction) -> tuple[Decimal, int]:
    """Return (y, e) with x = y * 2^e and y in (1/2, 2), to ~2^-400 error.

    Only bounded-size integers reach ``Decimal``, so Python's int->str digit
    limit is never hit even when x has tens of thousands of bits.
    """
    if x <= 0:
        raise ValueError("x must be positive")
    num, den = x.numerator, x.denominator
    e = num.bit_length() - den.bit_length()
    if e >= 0:
        den <<= e
    else:
        num <<= -e
    q = (num << _GUARD_BITS) // den
    with localcontext(_SECURITY_CONTEXT):
        y = Decimal(q) / Decimal(1 << _GUARD_BITS)
    return y, e


def _log2(x: Fraction) -> Decimal:
    """Arbitrary-precision log2 of a positive Fraction."""
    y, e = _mantissa_exp(x)
    with localcontext(_SECURITY_CONTEXT):
        return e + y.ln() / Decimal(2).ln()


def _to_decimal(x: Fraction) -> Decimal:
    """Positive Fraction -> Decimal (for display only)."""
    y, e = _mantissa_exp(x)
    with localcontext(_SECURITY_CONTEXT) as ctx:
        ctx.Emin = -(10**9)
        ctx.Emax = 10**9
        return y * Decimal(2) ** e


def _convolve(a: tuple[int, ...], b: tuple[int, ...]) -> list[int]:
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                out[i + j] += x * y
    return out


def _add_into(acc: list[int], poly: tuple[int, ...] | list[int]) -> None:
    if len(acc) < len(poly):
        acc.extend([0] * (len(poly) - len(acc)))
    for i, c in enumerate(poly):
        acc[i] += c


# --------------------------------------------------------------------------
# 1. Octopus (authentication set) size distribution
# --------------------------------------------------------------------------


@cache
def _octopus_poly(t: int, j: int) -> tuple[int, ...]:
    """Dense counts (index = #auth nodes) for j leaves in a height-t subtree.

    The subtree root itself is not counted; the +1 terms are the roots of
    empty sibling subtrees that must be supplied.
    """
    if j == 0:
        return (1,)
    if j > (1 << t):
        return ()  # impossible: more leaves than the subtree holds
    if t == 0:
        return (1,)
    n_half = 1 << (t - 1)
    acc: list[int] = []
    for i in range(max(0, j - n_half), min(j, n_half) + 1):
        if i == 0:
            poly: tuple[int, ...] | list[int] = (0, *_octopus_poly(t - 1, j))
        elif i == j:
            poly = (0, *_octopus_poly(t - 1, i))
        else:
            poly = _convolve(_octopus_poly(t - 1, i), _octopus_poly(t - 1, j - i))
        _add_into(acc, poly)
    return tuple(acc)


def octopus_distribution(H: int, k: int) -> dict[int, int]:
    """Exact count of k-leaf subsets of a height-H tree by octopus size.

    Returns ``{m: count}`` (zero counts omitted); the counts are verified to
    sum to ``comb(2**H, k)``.
    """
    if H < 0 or k < 0 or k > (1 << H):
        raise ValueError("require H >= 0 and 0 <= k <= 2**H")
    dist = {m: c for m, c in enumerate(_octopus_poly(H, k)) if c}
    if sum(dist.values()) != comb(1 << H, k):
        raise RuntimeError("octopus DP failed the C(2^H, k) total check")
    return dist


def octopus_tail(
    H: int, k: int, m_max: int, z: int = 0
) -> tuple[Fraction, Fraction, Fraction]:
    """Exact statistics of the event ``m_auth <= m_max``.

    Returns ``(prob, expected_m_given_le, expected_grind_attempts_with_z)``:
    ``Pr[m <= m_max]``, ``E[m | m <= m_max]`` and ``2^z / prob`` (expected
    signing attempts when a z-bit grind must also succeed on each attempt).
    """
    if z < 0:
        raise ValueError("require z >= 0")
    dist = octopus_distribution(H, k)
    count = sum(c for m, c in dist.items() if m <= m_max)
    if count == 0:
        raise ValueError(f"Pr[m <= {m_max}] is zero")
    weighted = sum(m * c for m, c in dist.items() if m <= m_max)
    prob = Fraction(count, comb(1 << H, k))
    return prob, Fraction(weighted, count), Fraction(1 << z) / prob


def closest_m_max(dist: dict[int, int], target: Fraction) -> int:
    """m_max whose Pr[m <= m_max] is closest to ``target`` (ties: smaller)."""
    total = sum(dist.values())
    best_m = -1
    best_diff: Fraction | None = None
    cum = 0
    for m in sorted(dist):
        cum += dist[m]
        diff = abs(Fraction(cum, total) - target)
        if best_diff is None or diff < best_diff:
            best_m, best_diff = m, diff
    return best_m


# --------------------------------------------------------------------------
# 2. WOTS+C constant-sum probability
# --------------------------------------------------------------------------


@cache
def _wots_counts(w: int, L: int) -> tuple[int, ...]:
    """counts[s] = #vectors in [0, w-1]^L with digit sum s."""
    counts = [1]
    for _ in range(L):
        prefix = [0]
        for c in counts:
            prefix.append(prefix[-1] + c)
        size = len(counts) + w - 1
        counts = [
            prefix[min(s + 1, len(counts))] - prefix[max(0, s - w + 1)]
            for s in range(size)
        ]
    return tuple(counts)


@cache
def wotsc_sum_prob(w: int, L: int, S: int) -> Fraction:
    """Exact Pr[sum of L uniform digits in [0, w-1] equals S]."""
    if w < 1 or L < 0:
        raise ValueError("require w >= 1 and L >= 0")
    counts = _wots_counts(w, L)
    if not 0 <= S < len(counts):
        return Fraction(0)
    return Fraction(counts[S], w**L)


def capped_sum_count(w: int, L: int, S: int, cap: int) -> int:
    """Vectors in ``[0, w-1]^L`` with digit sum ``S`` and at most ``cap`` top digits."""
    if w < 2 or L < 0 or cap < 0:
        raise ValueError("require w >= 2, L >= 0, cap >= 0")
    top = w - 1
    total = 0
    for j in range(min(cap, L) + 1):
        rest = S - top * j
        if rest < 0:
            break
        counts = _wots_counts(top, L - j)
        if rest < len(counts):
            total += comb(L, j) * counts[rest]
    return total


def capped_sum_prob(w: int, L: int, S: int, cap: int) -> Fraction:
    """Exact Pr[sum = S and #top <= cap] for ``L`` uniform digits in ``[0, w-1]``."""
    return Fraction(capped_sum_count(w, L, S, cap), w**L)


def mixed_capped_sum_count(
    radices: tuple[int, ...] | list[int], S: int, cap: int | None = None
) -> int:
    """Exact count of vectors in prod_i [0, w_i - 1] with sum ``S`` and
    at most ``cap`` digits at their respective chain top ``w_i - 1``.
    """
    L = len(radices)
    if any(w < 2 for w in radices):
        raise ValueError("require every radix w_i >= 2")
    if S < 0:
        return 0
    max_cap = L if cap is None else cap
    if max_cap < 0:
        raise ValueError("require cap >= 0")
    dp: list[list[int]] = [[1]]
    for w in radices:
        top = w - 1
        new_max_j = min(len(dp), max_cap)
        new_dp: list[list[int]] = [[] for _ in range(new_max_j + 1)]
        for j, row in enumerate(dp):
            if not row:
                continue
            prefix = [0]
            for c in row:
                prefix.append(prefix[-1] + c)
            non_top_len = len(row) + top - 1
            if len(new_dp[j]) < non_top_len:
                new_dp[j].extend([0] * (non_top_len - len(new_dp[j])))
            for s in range(non_top_len):
                lo = max(0, s - (top - 1))
                hi = min(s + 1, len(row))
                new_dp[j][s] += prefix[hi] - prefix[lo]
            if j + 1 <= max_cap:
                top_len = len(row) + top
                if len(new_dp[j + 1]) < top_len:
                    new_dp[j + 1].extend([0] * (top_len - len(new_dp[j + 1])))
                for s, c in enumerate(row):
                    if c:
                        new_dp[j + 1][s + top] += c
        dp = new_dp
    return sum(row[S] for row in dp if S < len(row))


def mixed_capped_sum_prob(
    radices: tuple[int, ...] | list[int], S: int, cap: int | None = None
) -> Fraction:
    """Exact Pr[sum = S and #top <= cap] for independent uniform digits in [0, w_i - 1]."""
    total = 1
    for w in radices:
        total *= w
    return Fraction(mixed_capped_sum_count(radices, S, cap), total)


def l0_slots_capped(
    n: int, h: int, k: int, L: int, S: int, m_max: int, cap: int, *, mu_blocks: int = 1
) -> int:
    """Worst-case L0 STARK Keccak-f slots when at most ``cap`` digits equal 63.

    ``l0_stark_slots`` reserves ``floor(S / 63)`` skip slots. The verifier
    predicate bounds the zero-step chains by ``cap``, so the reservation is
    ``min(cap, floor(S / 63))``.
    """
    if cap < 0:
        raise ValueError("require cap >= 0")
    uncapped = S // _WOTS_MAX_STEPS
    return (
        l0_stark_slots(n, h, k, L, S, m_max, mu_blocks=mu_blocks)
        - uncapped
        + min(cap, uncapped)
    )


# --------------------------------------------------------------------------
# 3. PORS + hypertree security
# --------------------------------------------------------------------------


@cache
def pors_ht_security_bits(
    Q_max: int, h: int, H: int, k: int, z: int, n_bytes: int
) -> tuple[Decimal, Decimal]:
    """Exact PORS+HT forgery bound, as (classical_bits, quantum_bits).

    eps = sum_{r=1..R} Pr[Bin(Q_max, 2^-h) = r]
                        * min(1, C(min(r*k, 2^H), k) / C(2^H, k)) * 2^-z
          + Pr[Bin(Q_max, 2^-h) > R] * 2^-z,           R = min(Q_max, 64),

    where the last term is the conservative tail (coverage probability <= 1).
    Returns (min(8n, -log2 eps), min(4n, -log2(eps) / 2)).
    """
    if H < 0:
        raise ValueError("require H >= 0")
    n_leaves = 1 << H
    if not 0 < k <= n_leaves:
        raise ValueError("require 0 < k <= 2**H")
    if Q_max < 1 or h < 0 or z < 0 or n_bytes < 1:
        raise ValueError("require Q_max >= 1, h >= 0, z >= 0, n_bytes >= 1")
    r_top = min(Q_max, _TAIL_R)
    total_k = comb(n_leaves, k)
    # Pr[Bin = r] = C(Q, r) (2^h - 1)^(Q-r) / 2^(h Q): share the denominator.
    base = (1 << h) - 1
    denom = 1 << (h * Q_max)
    num = 0
    pmf_sum = 0  # sum_{r=0..R} of pmf numerators
    for r in range(r_top + 1):
        pmf = comb(Q_max, r) * base ** (Q_max - r)
        pmf_sum += pmf
        if r >= 1:
            num += pmf * min(total_k, comb(min(r * k, n_leaves), k))
    num += (denom - pmf_sum) * total_k  # tail: Pr[Bin > R] * 1
    cap_c, cap_q = Decimal(8 * n_bytes), Decimal(4 * n_bytes)
    if num == 0:
        return cap_c, cap_q
    eps = Fraction(num, denom * total_k * (1 << z))
    with localcontext(_SECURITY_CONTEXT):
        bits = -_log2(eps)
        half = bits / 2
    return min(cap_c, bits), min(cap_q, half)


# --------------------------------------------------------------------------
# 4. L0 STARK slot accounting (2^14-row AIR)
# --------------------------------------------------------------------------

L0_STARK_ROWS_PER_SLOT = 25  # one Keccak-f slot = 25 AIR rows
L0_STARK_MAX_ROWS = 1 << 14  # 16,384
L0_STARK_MAX_SLOTS = L0_STARK_MAX_ROWS // L0_STARK_ROWS_PER_SLOT  # 655
_KECCAK_RATE = 136  # Keccak-256 rate in bytes
_WOTS_PK_PREFIX = 42  # P(20) || ADRS(22) before the L chain-end values
_WOTS_MAX_STEPS = 63  # w - 1 for w = 64


def l0_stark_slots(
    n: int, h: int, k: int, L: int, S: int, m_max: int, *, mu_blocks: int = 1
) -> int:
    """Exact worst-case Keccak-f slot count of the L0 STARK verifier trace (w=64).

    mu_blocks (default 1: 1-block digest mu, 110 B < 136 B)
    + 1 (H_msg)
    + k (PORS_LEAF)
    + (m_max + k - 1) (PORS_NODE: m_max unpaired auth nodes + k - 1 paired merges)
    + 1 (WOTS_DIGEST)
    + (L*63 - S) (WOTS_HASH active chain steps)
    + (S // 63) (WOTS_HASH max zero-step skip slots: at most floor(S / 63) chains at 63)
    + ceil((42 + L*n) / 136) (WOTS_PK compression blocks)
    + h (XMSS climb).

    The REKEY mu (P || ADRS || root || R || u64 || account || u32 || cfg[96],
    206 B > 135 B) absorbs 2 Keccak blocks: pass ``mu_blocks=2`` (+1 slot).
    Only profiles with slots <= 654 at ``mu_blocks=1`` also fit REKEY in 2^14.
    """
    for name, value in (("n", n), ("h", h), ("k", k), ("L", L), ("S", S)):
        if value < 0:
            raise ValueError(f"require {name} >= 0")
    if m_max < 0:
        raise ValueError("require m_max >= 0")
    if mu_blocks < 1:
        raise ValueError("require mu_blocks >= 1")
    if n < 1:
        raise ValueError("require n >= 1")
    if k < 1:
        raise ValueError("require k >= 1")
    chain_steps = L * _WOTS_MAX_STEPS - S
    if chain_steps < 0:
        raise ValueError("require S <= L*63")
    skip_slots = S // _WOTS_MAX_STEPS
    pk_blocks = (_WOTS_PK_PREFIX + L * n + _KECCAK_RATE - 1) // _KECCAK_RATE
    return (
        mu_blocks
        + 1
        + k
        + (m_max + k - 1)
        + 1
        + chain_steps
        + skip_slots
        + pk_blocks
        + h
    )


def l0_stark_rows(
    n: int, h: int, k: int, L: int, S: int, m_max: int, *, mu_blocks: int = 1
) -> int:
    """AIR rows used by the L0 STARK: 25 * l0_stark_slots."""
    return L0_STARK_ROWS_PER_SLOT * l0_stark_slots(
        n, h, k, L, S, m_max, mu_blocks=mu_blocks
    )


def digest_bits(h: int, H: int, k: int, z: int) -> int:
    """Bits of the Keccak digest D consumed: k*H + z + h (must be <= 256)."""
    return k * H + z + h


# --------------------------------------------------------------------------
# CLI table
# --------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ParamSet:
    name: str
    n: int
    h: int
    q_max: int
    H: int
    k: int
    z: int
    w: int
    L: int
    S: int
    check_m_max: int | None = None


_S1_20_160 = ParamSet("S1-20-160", 20, 15, 2048, 16, 12, 14, 64, 27, 1210)
PARAM_SETS = (
    _S1_20_160,
    ParamSet("S1-20-160L", 20, 16, 4096, 16, 12, 14, 64, 27, 1210),
    ParamSet("S1-20-134", 20, 14, 4096, 16, 10, 14, 64, 27, 1210, 107),
    ParamSet("S1-16-128", 16, 14, 4096, 16, 10, 14, 64, 22, 1000),
    dataclasses.replace(_S1_20_160, name="S1-20-160-w32", w=32, L=32, S=690),
    # 2^14-row STARK L0 AIR profiles (exact slots <= L0_STARK_MAX_SLOTS = 655).
    ParamSet("S1-20-160-STARK", 20, 15, 2048, 16, 12, 14, 64, 27, 1243, 131),
    ParamSet("S1-20-160L-TIGHT", 20, 16, 4096, 16, 12, 14, 64, 27, 1241, 129),
    ParamSet("S1-20-160-BALANCED", 20, 16, 4096, 15, 14, 12, 64, 27, 1250, 134),
    ParamSet("S1-20-160L-FAST", 20, 16, 4096, 14, 16, 12, 64, 27, 1255, 135),
)


def _fmt_tail(ps: ParamSet, m_max: int) -> str:
    prob, e_m, grind = octopus_tail(ps.H, ps.k, m_max, ps.z)
    return (
        f"m_max={m_max:<4d} Pr[m<=m_max]={_to_decimal(prob):.6e} "
        f"(log2={_log2(prob):.4f})  E[m|<=]={_to_decimal(e_m):.4f}  "
        f"E[grind, z={ps.z}]=2^{_log2(grind):.4f}"
    )


def _report(ps: ParamSet) -> None:
    print(f"== {ps.name} ==")
    print(
        f"  n={ps.n} h={ps.h} Q_max={ps.q_max} H={ps.H} k={ps.k} z={ps.z} "
        f"w={ps.w} L={ps.L} S={ps.S}"
    )

    dist = octopus_distribution(ps.H, ps.k)
    total = comb(1 << ps.H, ps.k)
    mean = Fraction(sum(m * c for m, c in dist.items()), total)
    print(
        f"  octopus: sum(counts)==C(2^{ps.H},{ps.k})={total} verified; "
        f"m in [{min(dist)}, {max(dist)}]; mean={_to_decimal(mean):.4f}"
    )
    for exp in (4, 5):
        m_max = closest_m_max(dist, Fraction(1, 1 << exp))
        print(f"  closest to 2^-{exp}: {_fmt_tail(ps, m_max)}")
    if ps.check_m_max is not None:
        print(f"  check m_max={ps.check_m_max}: {_fmt_tail(ps, ps.check_m_max)}")

    p_sum = wotsc_sum_prob(ps.w, ps.L, ps.S)
    if p_sum:
        print(
            f"  WOTS+C: Pr[sum={ps.S}]={_to_decimal(p_sum):.6e} "
            f"(log2={_log2(p_sum):.4f}); expected attempts=2^{-_log2(p_sum):.4f}"
        )
    else:
        print(f"  WOTS+C: Pr[sum={ps.S}]=0 (S out of range)")

    classical, quantum = pors_ht_security_bits(
        ps.q_max, ps.h, ps.H, ps.k, ps.z, ps.n
    )
    print(f"  PORS+HT security bits: classical={classical:.4f} quantum={quantum:.4f}")
    print(f"  bits_D=k*H+z+h={digest_bits(ps.h, ps.H, ps.k, ps.z)} (limit 256)")
    if ps.check_m_max is not None and ps.w == 64:
        slots = l0_stark_slots(ps.n, ps.h, ps.k, ps.L, ps.S, ps.check_m_max)
        rekey = l0_stark_slots(
            ps.n, ps.h, ps.k, ps.L, ps.S, ps.check_m_max, mu_blocks=2
        )
        print(
            f"  L0 STARK: slots={slots} rows={L0_STARK_ROWS_PER_SLOT * slots} "
            f"fits 2^14: {slots <= L0_STARK_MAX_SLOTS}; "
            f"REKEY (2-block mu) slots={rekey} "
            f"fits 2^14: {rekey <= L0_STARK_MAX_SLOTS}"
        )
    print()


def main() -> None:
    for ps in PARAM_SETS:
        _report(ps)


if __name__ == "__main__":
    main()
