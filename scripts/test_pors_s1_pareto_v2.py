# SPDX-License-Identifier: MIT
"""Cross-check the sweep against independent counts and checked-in fixtures."""

import json
from dataclasses import replace
from decimal import Decimal
from fractions import Fraction
from itertools import pairwise, product
from math import comb
from pathlib import Path

import pytest
from pors_s1_pareto_v2 import (
    BUDGETS,
    CACHES,
    Profile,
    _prepare_bench_dir,
    bound,
    exact_cost,
    frontier,
    minimum_z,
    optimize,
    score,
    tree_work,
    trials_f,
    trials_w,
    v1,
)
from pors_s1_security_dp import _log2, octopus_tail, pors_ht_security_bits
from pors_s1_t3_degradation import octopus_auth_count

EVM = Profile(20, 2048, 18, 18, 10, 5, 118, 27, 1229)
SHA = Profile(20, 65536, 19, 15, 15, 7, 135, 27, 850, 10)
COMPACT = Profile(16, 4096, 20, 16, 9, 6, 86, 22, 1038)


@pytest.mark.parametrize(
    "q,h,H,k",
    [
        (3, 2, 2, 2),
        (64, 3, 4, 4),
        (65, 5, 4, 3),
        (2048, 15, 16, 12),
        (4096, 14, 16, 10),
    ],
)
def test_reference(q, h, H, k):
    whole, display = bound(q, h, H, k)
    reference, _ = pors_ht_security_bits(q, h, H, k, 0, 64)
    assert whole == int(reference)
    assert abs(display - reference) < Decimal("1e-50")


def test_largest_budget_exact_integer_reference():
    # Build full-size integers independently of the sweep's interval arithmetic.
    q, h, H, k = 8 * 65536, 20, 16, 12
    base = (1 << h) - 1
    total = comb(1 << H, k)
    pmf = [comb(q, r) * base ** (64 - r) for r in range(65)]
    den = total << (h * q)
    num = den + base ** (q - 64) * sum(
        c * (comb(i * k, k) - total) for i, c in enumerate(pmf)
    )
    shift = num.bit_length() - 500
    expected = -_log2(Fraction(num >> shift, den >> shift))
    assert abs(bound(q, h, H, k)[1] - expected) < Decimal("1e-25")


def test_v1_profiles():
    results = [(p.wire(), p.slots, f"{p.bits(4)[0]:.2f}") for _, p in v1()]
    assert results == [
        (3723, 688, "152.55"),
        (3183, 659, "125.18"),
        (2471, 548, "125.18"),
        (3723, 655, "152.55"),
        (3843, 656, "154.03"),
        (3903, 656, "152.78"),
        (3703, 656, "152.55"),
    ]


def test_trials_include_repeated_draws():
    accepted = sum(
        len(set(s)) == 3 and octopus_auth_count(3, sorted(s)) <= 4
        for s in product(range(8), repeat=3)
    )
    assert trials_f(3, 3, 4, 2) == Fraction(4 * 8**3, accepted)
    assert trials_w(2, 63) == 64
    assert trials_f(16, 12, 131, 14) > octopus_tail(16, 12, 131, 14)[2]
    assert round(trials_f(16, 12, 131, 14)) == 296222
    assert round(trials_w(27, 1210)) == 340022
    curve = [trials_f(16, 12, m, 14) for m in range(118, 136)]
    assert all(x > y for x, y in pairwise(curve))


def test_gas_fixture_and_kink():
    data = json.loads(
        (Path(__file__).parents[1] / "vectors/pors_s1_kats.json").read_text()
    )
    raw = bytes.fromhex(data["profiles"][0]["call"]["calldata"][2:])
    assert len(raw) == 7484
    cost = exact_cost(raw, 0)
    assert cost.tokens == 29813
    assert cost.gas == 319130
    assert exact_cost(raw, 6 * cost.tokens + 1).gas == 319131
    assert [EVM.wire(t) for t in CACHES] == [3483, 3403, 3363, 3323]
    assert [round(EVM.gas(t)) for t in CACHES] == [300384, 294002, 290812, 287621]
    assert COMPACT.gas() < 220000


def test_layers_and_slots():
    one = replace(SHA, bot=0)
    assert one.wire() + 543 == SHA.wire() == 4486
    assert SHA.slots - one.slots == 1 + 851 + 13 + 5
    assert SHA.work == tree_work(9, 20, 27) == (885759, 887807, 1762302)
    assert EVM.work[1] == 454557695
    assert EVM.slots == 655 and replace(EVM, S=1228).slots == 656
    assert EVM.slots * 25 <= 16384
    assert one.sign_ms(True) < SHA.sign_ms(True) < 30
    assert one.bits(8) == SHA.bits(8)
    assert SHA.f + 2 * SHA.w > one.f + one.w


def test_pair_with_different_auth_lengths_and_cache():
    for t, floor in zip(CACHES, (299390, 292990, 289790, 286590), strict=True):
        tx = EVM.tx_cost(t, 59, EVM.execution(t), auth=(117, 118))
        assert tx.gas == floor
        assert (
            EVM.tx_cost(t, 59, tx.execution_ceiling + 1, auth=(117, 118)).gas
            == floor + 1
        )
    with pytest.raises(ValueError):
        EVM.tx_cost(0, 0, 0, auth=(119, 118))
    with pytest.raises(ValueError):
        EVM.tx_cost(0, 10000, 0)


@pytest.mark.parametrize("p", [EVM, SHA, COMPACT])
def test_thresholds(p):
    assert p.z == minimum_z(p.n, p.q, p.h, p.H, p.k)
    assert p.bits(1) == (8 * p.n, 4 * p.n)
    assert p.bits(4)[0] >= (150 if p.n == 20 else 128)
    assert all(p.bits(x) >= p.bits(2 * x) for x in (1, 2, 4))
    assert all(p.repeated(r) >= p.repeated(2 * r) for r in (1, 2, 4, 8))


def test_validation():
    for field in ({"bot": 18}, {"L": 26}, {"S": 1702}, {"k": 14}, {"z": -1}):
        with pytest.raises(ValueError):
            replace(EVM, **field)
    with pytest.raises(ValueError):
        SHA.wire(10)
    with pytest.raises(ValueError):
        trials_w(27, -1)


def test_pareto_and_stopping():
    groups, history = optimize()
    assert len(history) >= 4
    assert all(gain < Fraction(1, 50) for _, _, gain in history[-3:])
    for q in BUDGETS:
        assert all(
            (name, q, d) in groups for name, d in (("SHA2", 1), ("SHA2", 2), ("EVM", 1))
        )
    for track, p in (("SHA2", SHA), ("EVM", EVM), ("compact", COMPACT)):
        assert min(groups[track, p.q, p.d], key=lambda pt: score(track, pt)) == p
    slower = replace(SHA, S=900)
    smaller = replace(SHA, m=134)
    assert frontier([slower, smaller, SHA, SHA], "SHA2") == [SHA, smaller]


def test_bench_source_patching_and_fail_closed(tmp_path):
    scripts = Path(__file__).resolve().parent
    src = scripts.parent / "offchain-sha256-bench" / "src"
    driver = scripts / "pareto_v2_bench.rs"

    out = tmp_path / "ok"
    out.mkdir()
    _prepare_bench_dir(src, out, driver)
    patched_octopus = (out / "octopus.rs").read_text()
    assert "end.saturating_sub(4)" in patched_octopus
    assert "end.saturating_sub(3)" not in patched_octopus
    patched_driver = (out / "driver.rs").read_text()
    assert "struct KeyContext<const N: usize> { layer:u8, tree:u32," in patched_driver
    assert patched_driver.count("KeyContext { p, params, key_tag, layer:0, tree:0 }") == 3
    assert "layer:self.layer,tree:self.tree,..Adrs::daily(domain," in patched_driver

    needles = (
        ("octopus.rs", "end.saturating_sub(3)"),
        ("lib.rs", "struct KeyContext<const N: usize> {"),
        ("lib.rs", "KeyContext { p, params, key_tag }"),
        ("lib.rs", "..Adrs::daily(domain,"),
    )
    for idx, (filename, needle) in enumerate(needles):
        broken_src = tmp_path / f"broken_src_{idx}"
        broken_src.mkdir()
        for child in src.iterdir():
            if child.name == filename:
                (broken_src / filename).write_text(child.read_text().replace(needle, "MISSING"))
            else:
                (broken_src / child.name).symlink_to(child)
        broken_out = tmp_path / f"broken_out_{idx}"
        broken_out.mkdir()
        with pytest.raises(RuntimeError, match="reference source changed"):
            _prepare_bench_dir(broken_src, broken_out, driver)
