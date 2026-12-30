# SPDX-License-Identifier: MIT
"""Unit and empirical statistical tests for pors_s1_t3_degradation."""

from __future__ import annotations

import math
from decimal import Decimal, localcontext
from fractions import Fraction
from itertools import combinations
from pathlib import Path

import pytest
from pors_s1_t3_degradation import (
    PROFILES_7,
    PROFILES_BY_NAME,
    Q_MULTIPLIERS,
    chi2_survival,
    compute_all_degradations,
    compute_profile_degradation,
    derive_p,
    evaluate_distribution_fit,
    evaluate_uniformity,
    exact_octopus_probs,
    octopus_auth_count,
    parse_h_msg,
    run_ctrf_rejection_experiment,
    run_full_width_keccak_experiment,
    verify_kat_h_msg_parity,
)


def _brute_auth_size(H: int, leaves: tuple[int, ...]) -> int:
    path: set[int] = set()
    for leaf in leaves:
        node = (1 << H) + leaf
        while node >= 1:
            path.add(node)
            node >>= 1
    return sum(1 for node in path if node > 1 and (node ^ 1) not in path)


# --------------------------------------------------------------------------
# 1. Canonical profiles & Q-degradation curve
# --------------------------------------------------------------------------


def test_canonical_seven_profiles_match_readme() -> None:
    expected = [
        (1, "S1-20-160", 131, 3723, 687),
        (2, "S1-20-134", 107, 3183, 658),
        (3, "S1-16-128", 107, 2471, 547),
        (4, "S1-20-160-STARK", 131, 3723, 654),
        (5, "S1-20-160-BALANCED", 134, 3843, 655),
        (6, "S1-20-160L-FAST", 135, 3903, 655),
        (7, "S1-20-160L-TIGHT", 129, 3703, 655),
    ]
    assert len(PROFILES_7) == 7
    for prof, (pid, name, m_max, sig_bytes, slots) in zip(
        PROFILES_7, expected, strict=True
    ):
        assert prof.profile_id == pid
        assert prof.name == name
        assert prof.m_max == m_max
        assert prof.max_sig_bytes == sig_bytes
        assert prof.l0_slots == slots


def test_q_degradation_monotonic_and_4x_survivors() -> None:
    # Compute up to 4x on all 7 profiles (plus 8x on S1-20-160 & S1-16-128 & BALANCED).
    mults_4x = Q_MULTIPLIERS[:4]  # 0.5x, 1x, 2x, 4x
    degs = compute_all_degradations(PROFILES_7, mults_4x)

    survivors = {d.profile.name for d in degs if d.survives_128_at_4x}
    assert survivors == {
        "S1-20-160",
        "S1-20-160-STARK",
        "S1-20-160-BALANCED",
        "S1-20-160L-FAST",
        "S1-20-160L-TIGHT",
    }

    with localcontext() as ctx:
        ctx.prec = 80
        for deg in degs:
            n_bits = Decimal(8 * deg.profile.params.n)
            for i, pt in enumerate(deg.points):
                assert pt.classical_bits <= n_bits
                assert abs(pt.quantum_bits - pt.classical_bits / 2) < Decimal("1e-75")
                assert pt.uncapped_classical_bits >= pt.classical_bits
                if i > 0:
                    prev = deg.points[i - 1]
                    assert pt.classical_bits <= prev.classical_bits
                    assert pt.uncapped_classical_bits < prev.uncapped_classical_bits

    # Verify exact 4x floors for key profiles.
    by_name = {d.profile.name: d for d in degs}
    assert Decimal("154.0") < by_name["S1-20-160-BALANCED"].at("4x").classical_bits < Decimal("154.1")
    assert Decimal("152.5") < by_name["S1-20-160"].at("4x").classical_bits < Decimal("152.6")
    assert Decimal("152.7") < by_name["S1-20-160L-FAST"].at("4x").classical_bits < Decimal("152.9")
    assert Decimal("125.1") < by_name["S1-20-134"].at("4x").classical_bits < Decimal("125.3")
    assert Decimal("125.1") < by_name["S1-16-128"].at("4x").classical_bits < Decimal("125.3")
    # Both h=14 profiles still meet >=128 bits at 2x Q_max.
    assert by_name["S1-20-134"].at("2x").classical_bits >= Decimal(128)
    assert by_name["S1-16-128"].at("2x").classical_bits == Decimal(128)


def test_q_degradation_8x_representative_profiles() -> None:
    bal = compute_profile_degradation(
        PROFILES_BY_NAME["S1-20-160-BALANCED"], (("8x", Fraction(8, 1)),)
    )
    assert bal.at("8x").q == 32_768
    assert Decimal("148.6") < bal.at("8x").classical_bits < Decimal("148.8")

    s160 = compute_profile_degradation(
        PROFILES_BY_NAME["S1-20-160"], (("8x", Fraction(8, 1)),)
    )
    assert s160.at("8x").q == 16_384
    assert Decimal("147.7") < s160.at("8x").classical_bits < Decimal("147.9")

    s128 = compute_profile_degradation(
        PROFILES_BY_NAME["S1-16-128"], (("8x", Fraction(8, 1)),)
    )
    assert s128.at("8x").q == 32_768
    assert Decimal("119.5") < s128.at("8x").classical_bits < Decimal("119.8")


# --------------------------------------------------------------------------
# 2. Pure-stdlib chi2_survival accuracy
# --------------------------------------------------------------------------


@pytest.mark.parametrize("x", [0.05, 0.5, 1.0, 2.5, 5.0, 12.0, 30.0])
def test_chi2_survival_matches_closed_forms(x: float) -> None:
    # df = 1: erfc(sqrt(x / 2))
    assert math.isclose(chi2_survival(x, 1), math.erfc(math.sqrt(x / 2.0)), rel_tol=1e-12, abs_tol=1e-15)
    # df = 2: exp(-x / 2)
    assert math.isclose(chi2_survival(x, 2), math.exp(-x / 2.0), rel_tol=1e-12, abs_tol=1e-15)
    # df = 4: (1 + x/2) * exp(-x / 2)
    assert math.isclose(
        chi2_survival(x, 4), (1.0 + x / 2.0) * math.exp(-x / 2.0), rel_tol=1e-12, abs_tol=1e-15
    )
    # df = 6: (1 + x/2 + (x/2)^2 / 2) * exp(-x / 2)
    h = x / 2.0
    assert math.isclose(
        chi2_survival(x, 6), (1.0 + h + 0.5 * h * h) * math.exp(-h), rel_tol=1e-12, abs_tol=1e-15
    )


def test_chi2_survival_edge_and_validation() -> None:
    assert chi2_survival(0.0, 10) == 1.0
    with pytest.raises(ValueError, match="df must be >= 1"):
        chi2_survival(1.0, 0)
    with pytest.raises(ValueError, match="nonnegative"):
        chi2_survival(-0.1, 2)
    # NaN must never be clamped into a "perfect fit" p = 1.0.
    with pytest.raises(ValueError, match="NaN"):
        chi2_survival(math.nan, 5)
    assert chi2_survival(math.inf, 5) == 0.0


def test_distribution_fit_flags_zero_probability_support_violation() -> None:
    # A single observation outside the exact support must not be diluted by
    # tail pooling into a neighbouring bin.
    exact = exact_octopus_probs(8, 4, m_max=None)
    counts = {m: round(10_000 * float(p)) for m, p in exact.items()}
    assert max(exact) == 24
    counts[25] = 1  # impossible Octopus size for H=8, k=4
    fit = evaluate_distribution_fit(counts, exact)
    assert math.isinf(fit.chi2_stat)
    assert fit.chi2_p_value == 0.0


def test_baseline_gas_ratio_claims_match_model() -> None:
    # Section 3 claims a `6.0x–9.0x` modeled gas reduction vs SLH-DSA-128s.
    slh_dsa_128s_gas = 1_987_058
    ratios = [
        slh_dsa_128s_gas / float(PROFILES_BY_NAME[name].modeled_prague_gas)
        for name in ("S1-20-160", "S1-20-160-STARK", "S1-20-160-BALANCED", "S1-16-128")
    ]
    assert f"{min(ratios):.1f}" == "6.0"
    assert f"{max(ratios):.1f}" == "9.0"


# --------------------------------------------------------------------------
# 3. SPEC §6.3 H_msg parsing, Octopus fold, and KAT parity
# --------------------------------------------------------------------------


def test_parse_h_msg_matches_spec_bit_layout() -> None:
    indices = [65535, 18, 123, 4523, 0, 76, 65534, 431, 13, 14, 1, 21]
    val = 0
    for i, idx in enumerate(indices):
        val |= idx << (14 + 16 * i)
    val |= 0x4567 << (14 + 16 * 12)
    digest = val.to_bytes(32, "big")

    parsed = parse_h_msg(digest, H=16, k=12, z=14, h=15)
    assert parsed is not None
    leaf, sorted_idx, first_unsorted = parsed
    assert leaf == 0x4567
    assert first_unsorted == 65535
    assert sorted_idx == tuple(sorted(indices))

    # Non-zero tail is rejected.
    bad_tail = (val | 1).to_bytes(32, "big")
    assert parse_h_msg(bad_tail, H=16, k=12, z=14, h=15) is None
    # All-zero digest has duplicate indices and is rejected.
    assert parse_h_msg(bytes(32), H=16, k=12, z=14, h=15) is None


def test_octopus_auth_count_matches_brute_force() -> None:
    for subset in combinations(range(16), 3):
        assert octopus_auth_count(4, subset) == _brute_auth_size(4, subset)


def test_python_keccak_matches_checked_in_kats() -> None:
    kat_path = Path(__file__).resolve().parent.parent / "vectors" / "pors_s1_kats.json"
    verified = verify_kat_h_msg_parity(kat_path)
    assert len(verified) == 6
    assert verified[0] == ("S1-20-160", 0, 453_947, 131)
    assert verified[1] == ("S1-20-160", 3, 180_561, 130)


# --------------------------------------------------------------------------
# 4. Empirical T3 Monte Carlo checks & negative controls
# --------------------------------------------------------------------------


def test_toy_full_bin_ctrf_rejection_matches_exact_dp_and_uniformity() -> None:
    p_seed = derive_p()
    exp = run_ctrf_rejection_experiment(
        "TOY-TEST",
        H=8,
        k=4,
        h=6,
        z=4,
        m_max=20,
        n_accepted=2_000,
        pors_buckets=256,
        xmss_buckets=64,
        p_seed=p_seed,
        workers=1,
    )
    assert exp.tail_fit is not None
    assert exp.pors_marginal_fit is not None
    assert exp.xmss_marginal_fit is not None

    assert exp.tail_fit.tvd < 0.03
    assert exp.tail_fit.chi2_p_value > 0.001
    assert exp.pors_marginal_fit.chi2_p_value > 0.001
    assert exp.xmss_marginal_fit.chi2_p_value > 0.001
    assert abs(exp.attempts_z_score) < 3.5


def test_s1_20_160_full_width_keccak_matches_exact_dp() -> None:
    prof = PROFILES_BY_NAME["S1-20-160"]
    ps = prof.params
    exp = run_full_width_keccak_experiment(
        prof.name,
        H=ps.H,
        k=ps.k,
        h=ps.h,
        m_max=prof.m_max,
        n_raw=25_000,
        pors_buckets=64,
        xmss_buckets=64,
        p_seed=derive_p(),
    )
    assert exp.n_accepted > 1_000
    assert abs(exp.accept_z_score) < 3.5
    assert exp.full_fit.tvd < 0.02
    assert exp.full_fit.chi2_p_value > 0.001
    assert exp.tail_fit.tvd < 0.05
    assert exp.tail_fit.chi2_p_value > 0.001
    assert exp.pors_marginal_fit.chi2_p_value > 0.001
    assert exp.xmss_marginal_fit.chi2_p_value > 0.001


def test_negative_control_detects_biased_octopus_and_leaf_skew() -> None:
    # 1) Corrupted Octopus counts: shift 10% of total mass from m=20 into m=19.
    exact_tail = exact_octopus_probs(8, 4, m_max=20)
    n = 10_000
    biased_counts = {m: round(n * float(p)) for m, p in exact_tail.items()}
    shift = 1_000
    biased_counts[20] -= shift
    biased_counts[19] += shift
    bad_fit = evaluate_distribution_fit(biased_counts, exact_tail)
    assert bad_fit.tvd >= 0.09
    assert bad_fit.chi2_p_value < 1e-10

    # 2) Corrupted leaf buckets: 20% excess in lower half, 20% deficit in upper half.
    skewed_buckets = [120] * 32 + [80] * 32
    bad_unif = evaluate_uniformity(skewed_buckets)
    assert bad_unif.chi2_p_value < 1e-10
    assert bad_unif.max_rel_dev == pytest.approx(0.20)
