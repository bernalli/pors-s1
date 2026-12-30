"""Unit tests for pors_s1_security_dp (exact DPs)."""

from __future__ import annotations

from collections import Counter
from decimal import ROUND_UP, Decimal, Inexact, localcontext
from fractions import Fraction
from itertools import combinations
from math import comb

import pytest
from pors_s1_dp import PragueCost, modeled_tokens
from pors_s1_security_dp import (
    L0_STARK_MAX_ROWS,
    L0_STARK_MAX_SLOTS,
    PARAM_SETS,
    ParamSet,
    _log2,
    _to_decimal,
    closest_m_max,
    digest_bits,
    l0_stark_rows,
    l0_stark_slots,
    octopus_distribution,
    octopus_tail,
    pors_ht_security_bits,
    wotsc_sum_prob,
)


def _brute_auth_size(H: int, leaves: tuple[int, ...]) -> int:
    """Authentication-set size via explicit heap-indexed tree traversal."""
    path: set[int] = set()
    for leaf in leaves:
        node = (1 << H) + leaf
        while node >= 1:
            path.add(node)
            node >>= 1
    return sum(1 for node in path if node > 1 and (node ^ 1) not in path)


def _brute_distribution(H: int, k: int) -> dict[int, int]:
    counter = Counter(
        _brute_auth_size(H, subset) for subset in combinations(range(1 << H), k)
    )
    return dict(counter)


def _exact_octopus_mean(H: int, k: int) -> Fraction:
    """Closed-form E[m_auth] by linearity of expectation over non-root nodes."""
    n_leaves = 1 << H
    total = comb(n_leaves, k)
    num = 0
    for level in range(H):
        nodes = 1 << (H - level)
        c1 = comb(n_leaves - (1 << level), k) if n_leaves - (1 << level) >= k else 0
        c2 = (
            comb(n_leaves - (1 << (level + 1)), k)
            if n_leaves - (1 << (level + 1)) >= k
            else 0
        )
        num += nodes * (c1 - c2)
    return Fraction(num, total)


def _wotsc_inclusion_exclusion(w: int, length: int, target: int) -> Fraction:
    """Independent closed-form WOTS+C sum probability via inclusion-exclusion."""
    total = 0
    for j in range(target // w + 1):
        term = comb(length, j) * comb(target - j * w + length - 1, length - 1)
        total += -term if (j & 1) else term
    return Fraction(total, w**length)


@pytest.mark.parametrize("k", [1, 2, 3, 4])
def test_octopus_matches_brute_force_h4(k: int) -> None:
    assert octopus_distribution(4, k) == _brute_distribution(4, k)


def test_octopus_boundary_cases() -> None:
    assert octopus_distribution(0, 0) == {0: 1}
    assert octopus_distribution(0, 1) == {0: 1}
    assert octopus_distribution(4, 0) == {0: 1}
    assert octopus_distribution(4, 16) == {0: 1}
    assert octopus_distribution(4, 15) == {1: 16}


def test_octopus_single_leaf_is_height() -> None:
    assert octopus_distribution(16, 1) == {16: 1 << 16}


def test_octopus_total_and_exact_mean_h16_k12() -> None:
    dist = octopus_distribution(16, 12)
    total = comb(1 << 16, 12)
    assert sum(dist.values()) == total
    assert min(dist) == 13
    assert max(dist) == 148
    dp_mean = Fraction(sum(m * c for m, c in dist.items()), total)
    assert dp_mean == _exact_octopus_mean(16, 12)


def test_octopus_tail_consistent_with_distribution() -> None:
    dist = octopus_distribution(4, 3)
    # H=4, k=3 spans m in [3, 7]; m_max=5 is a strict interior point in dist.
    m_max = 5
    assert m_max in dist
    assert min(dist) < m_max < max(dist)
    prob, e_m, grind = octopus_tail(4, 3, m_max, z=3)
    count = sum(c for m, c in dist.items() if m <= m_max)
    assert 0 < prob < 1
    assert prob == Fraction(count, comb(16, 3))
    assert e_m == Fraction(sum(m * c for m, c in dist.items() if m <= m_max), count)
    assert grind == Fraction(8) / prob
    full_prob, _, _ = octopus_tail(4, 3, max(dist))
    assert full_prob == 1
    with pytest.raises(ValueError):
        octopus_tail(4, 3, min(dist) - 1)
    with pytest.raises(ValueError, match="z >= 0"):
        octopus_tail(4, 3, max(dist), z=-1)


def test_closest_m_max_and_tie_breaking() -> None:
    dist = {1: 1, 2: 2, 3: 1}  # CDF: {1: 1/4, 2: 3/4, 3: 1}
    assert closest_m_max(dist, Fraction(1, 2)) == 1  # tie between 1/4 and 3/4 -> smaller
    assert closest_m_max(dist, Fraction(4, 5)) == 2


def test_wotsc_sums_to_one_small() -> None:
    w, length = 4, 3
    total = sum(wotsc_sum_prob(w, length, s) for s in range(length * (w - 1) + 1))
    assert total == 1
    assert wotsc_sum_prob(w, length, -1) == 0
    assert wotsc_sum_prob(w, length, length * (w - 1) + 1) == 0
    assert wotsc_sum_prob(w, length, 0) == Fraction(1, w**length)
    assert wotsc_sum_prob(1, 5, 0) == 1
    assert wotsc_sum_prob(64, 0, 0) == 1


def test_wotsc_matches_brute_force() -> None:
    w, length = 4, 3
    counter = Counter(
        a + b + c for a in range(w) for b in range(w) for c in range(w)
    )
    for s, count in counter.items():
        assert wotsc_sum_prob(w, length, s) == Fraction(count, w**length)


def test_wotsc_matches_inclusion_exclusion_production() -> None:
    for w, length, target in [(64, 27, 1210), (64, 22, 1000), (32, 32, 690)]:
        assert wotsc_sum_prob(w, length, target) == _wotsc_inclusion_exclusion(
            w, length, target
        )


def test_pors_ht_exact_small_closed_form() -> None:
    # Q_max=2, h=1 (p=1/2), H=3 (8 leaves), k=2, z=3, uncapped (n_bytes=32)
    # Pr[Bin(2, 1/2)=1] = 2/4, cov(1) = C(2,2)/C(8,2) = 1/28
    # Pr[Bin(2, 1/2)=2] = 1/4, cov(2) = C(4,2)/C(8,2) = 6/28
    # eps = ((2/4)*(1/28) + (1/4)*(6/28)) * 2^-3 = (8 / 112) / 8 = 1 / 112
    classical, quantum = pors_ht_security_bits(2, 1, 3, 2, 3, 32)
    with localcontext() as ctx:
        ctx.prec = 80
        expected_c = Decimal(112).ln() / Decimal(2).ln()
        expected_q = expected_c / 2
        assert abs(classical - expected_c) < Decimal("1e-70")
        assert abs(quantum - expected_q) < Decimal("1e-70")


def test_pors_ht_conservative_tail_and_h0() -> None:
    # h=0, Q_max=64: exact (all 64 signatures on single tree, tail == 0).
    c64, q64 = pors_ht_security_bits(64, 0, 20, 14, 18, 64)
    assert Decimal("160.844") < c64 < Decimal("160.845")
    assert Decimal("80.422") < q64 < Decimal("80.423")

    # h=0, Q_max=65 > _TAIL_R=64: Pr[Bin(65, 1) > 64] = 1, so tail gives eps = 2^-z.
    c65, q65 = pors_ht_security_bits(65, 0, 20, 14, 18, 64)
    assert c65 == Decimal(18)
    assert q65 == Decimal(9)


def test_s1_20_160_meets_160_bits() -> None:
    uncapped_c, uncapped_q = pors_ht_security_bits(2048, 15, 16, 12, 14, 64)
    assert Decimal("160.470") < uncapped_c < Decimal("160.472")
    assert Decimal("80.235") < uncapped_q < Decimal("80.236")
    classical, quantum = pors_ht_security_bits(2048, 15, 16, 12, 14, 20)
    assert classical == Decimal(160)
    assert quantum == Decimal(80)


def test_s1_20_134_meets_134_bits() -> None:
    classical, quantum = pors_ht_security_bits(4096, 14, 16, 10, 14, 20)
    assert Decimal("134.209") < classical < Decimal("134.211")
    with localcontext() as ctx:
        ctx.prec = 80
        assert abs(quantum - classical / 2) < Decimal("1e-75")


def test_security_bits_are_capped_by_hash_size() -> None:
    classical, quantum = pors_ht_security_bits(2, 15, 16, 12, 14, 4)
    assert classical == Decimal(32)
    assert quantum == Decimal(16)


def test_pors_ht_isolated_from_ambient_decimal_context() -> None:
    args = (4096, 14, 16, 10, 14, 20)
    pors_ht_security_bits.cache_clear()
    expected = pors_ht_security_bits(*args)
    pors_ht_security_bits.cache_clear()
    with localcontext() as ctx:
        ctx.prec = 4
        ctx.rounding = ROUND_UP
        ctx.traps[Inexact] = True
        assert pors_ht_security_bits(*args) == expected
    c_cached, q_cached = pors_ht_security_bits(*args)
    assert (c_cached, q_cached) == expected
    assert len(c_cached.as_tuple().digits) >= 75
    assert len(q_cached.as_tuple().digits) >= 75


def test_decimal_helpers_isolated_from_ambient_context() -> None:
    sample = Fraction(3, 7)
    expected_log2 = _log2(sample)
    expected_dec = _to_decimal(sample)
    with localcontext() as ctx:
        ctx.prec = 4
        ctx.rounding = ROUND_UP
        ctx.traps[Inexact] = True
        assert _log2(sample) == expected_log2
        assert _to_decimal(sample) == expected_dec


def test_log2_large_fraction_above_str_digit_limit() -> None:
    # Numerator and denominator exceed Python's 4300-digit int->str limit (>6000 digits).
    huge = Fraction((3 << 20_000) + 1, (1 << 20_000) + 1)
    with localcontext() as ctx:
        ctx.prec = 80
        expected = Decimal(3).ln() / Decimal(2).ln()
        assert abs(_log2(huge) - expected) < Decimal("1e-70")


def test_pors_ht_input_validation() -> None:
    with pytest.raises(ValueError, match="H >= 0"):
        pors_ht_security_bits(1, 0, -1, 1, 0, 20)
    with pytest.raises(ValueError, match="z >= 0"):
        pors_ht_security_bits(1, 0, 4, 1, -1, 20)
    with pytest.raises(ValueError, match="n_bytes >= 1"):
        pors_ht_security_bits(1, 0, 4, 1, 0, 0)


# --------------------------------------------------------------------------
# 2^14-row STARK L0 AIR profiles
# --------------------------------------------------------------------------

_PROFILES_BY_NAME = {ps.name: ps for ps in PARAM_SETS}
_NEW_NAMES = (
    "S1-20-160-STARK",
    "S1-20-160L-TIGHT",
    "S1-20-160-BALANCED",
    "S1-20-160L-FAST",
)
_TIGHT_NAMES = ("S1-20-160L-TIGHT", "S1-20-160-BALANCED", "S1-20-160L-FAST")
_NEW_PROFILES = [_PROFILES_BY_NAME[name] for name in _NEW_NAMES]

# name -> (bits_D, B_sig, N, 64 gas/B Prague gas, 2*Q_max lower bound, exact slots)
_EXPECTED = {
    "S1-20-160-STARK": (221, 3723, 7509, 501_576, Decimal("156.5"), 654),
    "S1-20-160L-TIGHT": (222, 3703, 7469, 499_016, Decimal("156.5"), 655),
    "S1-20-160-BALANCED": (238, 3843, 7749, 516_936, Decimal("158.5"), 655),
    "S1-20-160L-FAST": (252, 3903, 7869, 524_616, Decimal("156.5"), 655),
}


def _m_max(ps: ParamSet) -> int:
    assert ps.check_m_max is not None
    return ps.check_m_max


def _slots(ps: ParamSet) -> int:
    return l0_stark_slots(ps.n, ps.h, ps.k, ps.L, ps.S, _m_max(ps))


def _b_sig(ps: ParamSet) -> int:
    """Signature bytes: R(16) + ctrF(4) + ctrW(3) + (k + m + L + h) * n."""
    return 23 + (ps.k + _m_max(ps) + ps.L + ps.h) * ps.n


def test_l0_stark_slots_formula_terms() -> None:
    # S1-20-160-STARK:
    # 1(mu) + 1(H_msg) + 12(PORS_LEAF) + (131 + 12 - 1)(PORS_NODE) + 1(WOTS_DIGEST)
    # + (27*63 - 1243)(WOTS_HASH) + (1243 // 63)(skip) + ceil(582/136)(WOTS_PK) + 15(XMSS)
    assert l0_stark_slots(20, 15, 12, 27, 1243, 131) == (
        1 + 1 + 12 + (131 + 12 - 1) + 1 + (27 * 63 - 1243) + (1243 // 63) + 5 + 15
    )
    assert l0_stark_slots(20, 15, 12, 27, 1243, 131) == 654
    assert l0_stark_rows(20, 15, 12, 27, 1243, 131) == 25 * 654 == 16_350

    # S1-20-160L-TIGHT:
    assert l0_stark_slots(20, 16, 12, 27, 1241, 129) == (
        1 + 1 + 12 + (129 + 12 - 1) + 1 + (27 * 63 - 1241) + (1241 // 63) + 5 + 16
    )
    assert l0_stark_rows(20, 16, 12, 27, 1241, 129) == 25 * 655 == 16_375

    # WOTS_PK block count is an exact ceiling: 42 + 27*20 = 582 -> 5 blocks
    # (4 * 136 = 544 < 582 <= 680); 42 + 2*47 = 136 -> exactly 1 block.
    # For k=1, m_max=0, h=0, L=2, S=126: 1(mu)+1(H_msg)+1(leaf)+0(node)+1(dig)+0(act)+2(skip)+pk+0
    assert l0_stark_slots(47, 0, 1, 2, 126, 0) == 1 + 1 + 1 + 0 + 1 + 0 + 2 + 1 + 0
    assert l0_stark_slots(48, 0, 1, 2, 126, 0) == 1 + 1 + 1 + 0 + 1 + 0 + 2 + 2 + 0

    # Zero-step skip term (S // 63) creates a 1-step plateau at every multiple of 63:
    # going from S=1259 (skip=19) to S=1260 (skip=20) drops active by 1 and raises skip by 1.
    assert l0_stark_slots(20, 16, 12, 27, 1259, 129) == l0_stark_slots(
        20, 16, 12, 27, 1260, 129
    )
    assert (
        l0_stark_slots(20, 16, 12, 27, 1261, 129)
        == l0_stark_slots(20, 16, 12, 27, 1260, 129) - 1
    )

    # S1-20-134 (m_max=107) under exact formula is 658 slots (> 655).
    s134 = _PROFILES_BY_NAME["S1-20-134"]
    assert _slots(s134) == 658 > L0_STARK_MAX_SLOTS


def test_l0_stark_row_budget_constants() -> None:
    assert L0_STARK_MAX_ROWS == 16_384
    assert L0_STARK_MAX_SLOTS == 655
    assert 25 * 655 <= 16_384 < 25 * 656


def test_l0_stark_slots_input_validation() -> None:
    with pytest.raises(ValueError, match="S <= L"):
        l0_stark_slots(20, 16, 12, 27, 27 * 63 + 1, 129)
    with pytest.raises(ValueError, match="m_max >= 0"):
        l0_stark_slots(20, 16, 12, 27, 1241, -1)
    with pytest.raises(ValueError, match="n >= 1"):
        l0_stark_slots(0, 16, 12, 27, 1241, 129)
    with pytest.raises(ValueError, match="k >= 1"):
        l0_stark_slots(20, 16, 0, 27, 1241, 129)
    with pytest.raises(ValueError, match="k >= 0"):
        l0_stark_slots(20, 16, -1, 27, 1241, 129)
    with pytest.raises(ValueError, match="h >= 0"):
        l0_stark_slots(20, -1, 12, 27, 1241, 129)
    with pytest.raises(ValueError, match="L >= 0"):
        l0_stark_slots(20, 16, 12, -1, 0, 129)
    with pytest.raises(ValueError, match="S >= 0"):
        l0_stark_slots(20, 16, 12, 27, -1, 129)
    with pytest.raises(ValueError, match="mu_blocks >= 1"):
        l0_stark_slots(20, 16, 12, 27, 1241, 129, mu_blocks=0)


# REKEY mu = P(20)+ADRS(22)+root(20)+R(16)+u64(8)+account(20)+u32(4)+cfg(96).
_REKEY_MU_BYTES = 20 + 22 + 20 + 16 + 8 + 20 + 4 + 96


@pytest.mark.parametrize("name", _NEW_NAMES)
def test_new_profile_rekey_two_block_mu_adds_one_slot(name: str) -> None:
    assert _REKEY_MU_BYTES == 206
    assert 136 <= _REKEY_MU_BYTES <= 2 * 136 - 1  # exactly 2 Keccak-256 blocks
    ps = _PROFILES_BY_NAME[name]
    args = (ps.n, ps.h, ps.k, ps.L, ps.S, _m_max(ps))
    one_block = l0_stark_slots(*args)
    assert l0_stark_slots(*args, mu_blocks=1) == one_block == _EXPECTED[name][5]
    rekey = l0_stark_slots(*args, mu_blocks=2)
    assert rekey == one_block + 1
    assert l0_stark_rows(*args, mu_blocks=2) == 25 * rekey
    # Only S1-20-160-STARK (654 + 1 = 655) also fits the 2^14 trace for REKEY;
    # the three 655-slot Pareto profiles overflow to 656 with a 2-block mu.
    assert (rekey <= L0_STARK_MAX_SLOTS) == (name == "S1-20-160-STARK")


def test_new_profiles_registered_and_existing_untouched() -> None:
    assert [ps.name for ps in PARAM_SETS[:5]] == [
        "S1-20-160",
        "S1-20-160L",
        "S1-20-134",
        "S1-16-128",
        "S1-20-160-w32",
    ]
    assert len(_PROFILES_BY_NAME) == len(PARAM_SETS)  # names are unique
    # (n, h, Q_max, H, k, z) per profile.
    expected_shape = {
        "S1-20-160-STARK": (20, 15, 2048, 16, 12, 14),
        "S1-20-160L-TIGHT": (20, 16, 4096, 16, 12, 14),
        "S1-20-160-BALANCED": (20, 16, 4096, 15, 14, 12),
        "S1-20-160L-FAST": (20, 16, 4096, 14, 16, 12),
    }
    for ps in _NEW_PROFILES:
        shape = (ps.n, ps.h, ps.q_max, ps.H, ps.k, ps.z)
        assert shape == expected_shape[ps.name]
        assert (ps.w, ps.L) == (64, 27)
    assert [(ps.S, ps.check_m_max) for ps in _NEW_PROFILES] == [
        (1243, 131),
        (1241, 129),
        (1250, 134),
        (1255, 135),
    ]


@pytest.mark.parametrize("name", _NEW_NAMES)
def test_new_profile_digest_fits_one_keccak_block(name: str) -> None:
    ps = _PROFILES_BY_NAME[name]
    bits = digest_bits(ps.h, ps.H, ps.k, ps.z)
    assert bits == ps.k * ps.H + ps.z + ps.h == _EXPECTED[name][0]
    assert bits <= 256


@pytest.mark.parametrize("name", _NEW_NAMES)
def test_new_profile_security_at_q_max(name: str) -> None:
    ps = _PROFILES_BY_NAME[name]
    classical, quantum = pors_ht_security_bits(
        ps.q_max, ps.h, ps.H, ps.k, ps.z, ps.n
    )
    assert classical >= Decimal("160.00")
    assert quantum >= Decimal("80.00")
    # Uncapped (32-byte hash) value shows the PORS term itself reaches 160.
    raw_c, raw_q = pors_ht_security_bits(ps.q_max, ps.h, ps.H, ps.k, ps.z, 32)
    assert raw_c >= Decimal("160.00")
    assert raw_q >= Decimal("80.00")


@pytest.mark.parametrize("name", _NEW_NAMES)
def test_new_profile_security_at_double_q_max(name: str) -> None:
    ps = _PROFILES_BY_NAME[name]
    bound = _EXPECTED[name][4]
    classical, _ = pors_ht_security_bits(2 * ps.q_max, ps.h, ps.H, ps.k, ps.z, 32)
    assert classical > bound


@pytest.mark.parametrize("name", _NEW_NAMES)
def test_new_profile_fits_2p14_stark_rows(name: str) -> None:
    ps = _PROFILES_BY_NAME[name]
    expected_slots = _EXPECTED[name][5]
    slots = _slots(ps)
    assert slots == expected_slots
    assert slots <= L0_STARK_MAX_SLOTS
    rows = l0_stark_rows(ps.n, ps.h, ps.k, ps.L, ps.S, _m_max(ps))
    assert rows == 25 * expected_slots
    assert rows <= L0_STARK_MAX_ROWS


@pytest.mark.parametrize("name", _TIGHT_NAMES)
def test_tight_pareto_profiles_have_exact_minimum_s(name: str) -> None:
    ps = _PROFILES_BY_NAME[name]
    assert _slots(ps) == L0_STARK_MAX_SLOTS
    # Decreasing S by 1 or increasing m_max by 1 overflows the 2^14 AIR trace.
    assert (
        l0_stark_slots(ps.n, ps.h, ps.k, ps.L, ps.S - 1, _m_max(ps))
        == L0_STARK_MAX_SLOTS + 1
    )
    assert (
        l0_stark_rows(ps.n, ps.h, ps.k, ps.L, ps.S, _m_max(ps) + 1)
        > L0_STARK_MAX_ROWS
    )


def test_s1_20_160_stark_headroom_and_boundary() -> None:
    ps = _PROFILES_BY_NAME["S1-20-160-STARK"]
    assert _slots(ps) == 654
    assert l0_stark_slots(ps.n, ps.h, ps.k, ps.L, ps.S - 1, _m_max(ps)) == 655
    assert l0_stark_slots(ps.n, ps.h, ps.k, ps.L, ps.S - 2, _m_max(ps)) == 656
    assert l0_stark_rows(ps.n, ps.h, ps.k, ps.L, ps.S, _m_max(ps) + 1) == 16_375
    assert (
        l0_stark_rows(ps.n, ps.h, ps.k, ps.L, ps.S, _m_max(ps) + 2)
        > L0_STARK_MAX_ROWS
    )


@pytest.mark.parametrize("name", _NEW_NAMES)
def test_new_profile_wotsc_probability_exact(name: str) -> None:
    ps = _PROFILES_BY_NAME[name]
    prob = wotsc_sum_prob(ps.w, ps.L, ps.S)
    assert prob == _wotsc_inclusion_exclusion(ps.w, ps.L, ps.S)
    assert 0 < prob < 1
    assert prob.denominator <= ps.w**ps.L


def test_new_profile_wotsc_probability_monotone_in_tail() -> None:
    # All four sums lie above the mean 27*63/2 = 850.5, so Pr falls with S:
    # TIGHT (1241) < STARK (1243) < BALANCED (1250) < FAST (1255).
    stark, tight, balanced, fast = _NEW_PROFILES
    p_tight, p_stark, p_bal, p_fast = (
        wotsc_sum_prob(ps.w, ps.L, ps.S) for ps in (tight, stark, balanced, fast)
    )
    assert p_tight > p_stark > p_bal > p_fast > 0


@pytest.mark.parametrize("name", _NEW_NAMES)
def test_new_profile_octopus_tail_valid(name: str) -> None:
    ps = _PROFILES_BY_NAME[name]
    prob, e_m, grind = octopus_tail(ps.H, ps.k, _m_max(ps), ps.z)
    assert 0 < prob < 1
    assert e_m <= _m_max(ps)
    assert grind == Fraction(1 << ps.z) / prob


@pytest.mark.parametrize("name", _NEW_NAMES)
def test_new_profile_signature_bytes_and_gas(name: str) -> None:
    ps = _PROFILES_BY_NAME[name]
    _, b_sig, packed, floor_gas, _, _ = _EXPECTED[name]
    assert _b_sig(ps) == b_sig
    assert 63 + 2 * b_sig == packed

    tokens = modeled_tokens(b_sig)
    # Verifier Keccak-f count excludes the zero-step WOTS_HASH skip slots.
    keccaks = _slots(ps) - (ps.S // 63)
    cost = PragueCost(tokens, 15_000 + 192 * keccaks)

    # EIP-7623 (Prague): 21,000 + max(4T + E, 10T).
    assert cost.gas == 21_000 + max(4 * tokens + cost.execution_gas, 10 * tokens)
    # 64 gas/B uniform floor: 21,000 + max(4T + E, 64N); the data floor binds.
    assert 64 * packed > 4 * tokens + cost.execution_gas
    assert cost.uniform_64_gas(packed) == floor_gas == 21_000 + 64 * packed
