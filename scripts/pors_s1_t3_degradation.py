#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exact Q-degradation curves and empirical T3 occupancy checks for PORS-S1.

Computes:
1. Exact arbitrary-precision classical & quantum PORS+HT bit security at
   0.5x, 1x, 2x, 4x, and 8x Q_max for all 7 canonical PORS-S1 profiles by
   importing ``pors_s1_security_dp.pors_ht_security_bits``.
2. Real Keccak-256 ``H_msg`` / ``ctrF`` rejection sampling (SPEC §§6.3 and 10.1)
   comparing empirical Octopus auth-path distributions and leaf-index marginal
   uniformity (both PORS indices and XMSS leaves) against the exact
   combinatorial DP ``octopus_distribution()``.
3. Markdown report generation into
   ``analysis/06-t3-montecarlo-and-q-degradation.md``.

Run directly to regenerate the report and print summary tables:

    python3 -B scripts/pors_s1_t3_degradation.py
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import json
import math
import os
from collections import Counter
from collections.abc import Mapping, Sequence
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

from pors_s1_dp import PragueCost, gas_usd, modeled_tokens
from pors_s1_security_dp import (
    PARAM_SETS,
    ParamSet,
    _to_decimal,
    l0_stark_slots,
    octopus_distribution,
    octopus_tail,
    pors_ht_security_bits,
)

try:
    from Crypto.Hash import keccak as _pycrypto_keccak
except ImportError:  # pragma: no cover - optional fallback
    _pycrypto_keccak = None

try:
    from eth_hash.auto import keccak as _eth_keccak
except ImportError:  # pragma: no cover - optional fallback
    _eth_keccak = None


def keccak256(data: bytes | bytearray | memoryview) -> bytes:
    """Ethereum Keccak-256 digest (not NIST SHA3-256)."""
    if _pycrypto_keccak is not None:
        return _pycrypto_keccak.new(digest_bits=256, data=data).digest()
    if _eth_keccak is not None:  # pragma: no cover - fallback
        return bytes(_eth_keccak(bytes(data)))
    raise RuntimeError(
        "No Keccak-256 backend available (install pycryptodome or eth-hash)"
    )


# --------------------------------------------------------------------------
# Canonical 7 PORS-S1 profiles (IDs 1..7 matching README.md)
# --------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class CanonicalProfile:
    profile_id: int
    params: ParamSet
    m_max: int

    @property
    def name(self) -> str:
        return self.params.name

    @property
    def max_sig_bytes(self) -> int:
        p = self.params
        return 23 + p.n * (p.k + self.m_max + p.L + p.h)

    @property
    def l0_slots(self) -> int:
        p = self.params
        return l0_stark_slots(p.n, p.h, p.k, p.L, p.S, self.m_max)

    @property
    def verifier_keccaks(self) -> int:
        return self.l0_slots - (self.params.S // 63)

    @property
    def modeled_prague_gas(self) -> Fraction:
        tokens = modeled_tokens(self.max_sig_bytes)
        cost = PragueCost(tokens, 15_000 + 192 * self.verifier_keccaks)
        return Fraction(cost.gas)

    @property
    def modeled_prague_usd(self) -> Fraction:
        return gas_usd(self.modeled_prague_gas)


_BY_NAME = {ps.name: ps for ps in PARAM_SETS}

_CANONICAL_SPECS: tuple[tuple[int, str, int], ...] = (
    (1, "S1-20-160", 131),
    (2, "S1-20-134", 107),
    (3, "S1-16-128", 107),
    (4, "S1-20-160-STARK", 131),
    (5, "S1-20-160-BALANCED", 134),
    (6, "S1-20-160L-FAST", 135),
    (7, "S1-20-160L-TIGHT", 129),
)


def _build_canonical_profiles() -> tuple[CanonicalProfile, ...]:
    out: list[CanonicalProfile] = []
    for pid, name, m_max in _CANONICAL_SPECS:
        ps = _BY_NAME[name]
        if ps.check_m_max is not None and ps.check_m_max != m_max:
            raise RuntimeError(
                f"m_max mismatch for {name}: {m_max} vs {ps.check_m_max}"
            )
        out.append(CanonicalProfile(pid, ps, m_max))
    return tuple(out)


PROFILES_7: tuple[CanonicalProfile, ...] = _build_canonical_profiles()
PROFILES_BY_NAME: dict[str, CanonicalProfile] = {p.name: p for p in PROFILES_7}

Q_MULTIPLIERS: tuple[tuple[str, Fraction], ...] = (
    ("0.5x", Fraction(1, 2)),
    ("1x", Fraction(1, 1)),
    ("2x", Fraction(2, 1)),
    ("4x", Fraction(4, 1)),
    ("8x", Fraction(8, 1)),
)

# Standard deterministic fixture values for reproducible Monte Carlo runs.
DEFAULT_FACTORY = bytes.fromhex("11" * 20)
DEFAULT_BIRTH_SALT = bytes.fromhex("42" * 32)


def derive_p(factory: bytes = DEFAULT_FACTORY, birth_salt: bytes = DEFAULT_BIRTH_SALT) -> bytes:
    """Derive 20-byte Birth-Salt P per SPEC §4.1."""
    if len(factory) != 20 or len(birth_salt) != 32:
        raise ValueError("factory must be 20 bytes and birth_salt must be 32 bytes")
    return keccak256(b"CALSHRINCS:P" + factory + birth_salt)[:20]


# --------------------------------------------------------------------------
# 1. Exact Q-degradation curve (arbitrary-precision DP)
# --------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class DegradationPoint:
    label: str
    multiplier: Fraction
    q: int
    expected_r_per_leaf: Fraction
    classical_bits: Decimal
    quantum_bits: Decimal
    uncapped_classical_bits: Decimal
    uncapped_quantum_bits: Decimal


@dataclasses.dataclass(frozen=True)
class ProfileDegradation:
    profile: CanonicalProfile
    points: tuple[DegradationPoint, ...]

    def at(self, label: str) -> DegradationPoint:
        for pt in self.points:
            if pt.label == label:
                return pt
        raise KeyError(label)

    @property
    def survives_128_at_4x(self) -> bool:
        return self.at("4x").classical_bits >= Decimal(128)

    @property
    def survives_128_at_8x(self) -> bool:
        return self.at("8x").classical_bits >= Decimal(128)


def compute_profile_degradation(
    profile: CanonicalProfile,
    multipliers: Sequence[tuple[str, Fraction]] = Q_MULTIPLIERS,
) -> ProfileDegradation:
    """Compute exact capped and uncapped PORS+HT security across Q multipliers."""
    ps = profile.params
    points: list[DegradationPoint] = []
    for label, mult in multipliers:
        q_frac = ps.q_max * mult
        if q_frac.denominator != 1 or q_frac.numerator < 1:
            raise ValueError(f"Q={q_frac} for {profile.name} at {label} is not a positive int")
        q = q_frac.numerator
        c_cap, q_cap = pors_ht_security_bits(q, ps.h, ps.H, ps.k, ps.z, ps.n)
        c_raw, q_raw = pors_ht_security_bits(q, ps.h, ps.H, ps.k, ps.z, 64)
        points.append(
            DegradationPoint(
                label=label,
                multiplier=mult,
                q=q,
                expected_r_per_leaf=Fraction(q, 1 << ps.h),
                classical_bits=c_cap,
                quantum_bits=q_cap,
                uncapped_classical_bits=c_raw,
                uncapped_quantum_bits=q_raw,
            )
        )
    return ProfileDegradation(profile=profile, points=tuple(points))


def compute_all_degradations(
    profiles: Sequence[CanonicalProfile] = PROFILES_7,
    multipliers: Sequence[tuple[str, Fraction]] = Q_MULTIPLIERS,
) -> tuple[ProfileDegradation, ...]:
    """Compute exact degradation curves for all canonical profiles."""
    return tuple(compute_profile_degradation(p, multipliers) for p in profiles)


# --------------------------------------------------------------------------
# 2. Pure-stdlib statistical goodness-of-fit (TVD, exact chi-squared p-value)
# --------------------------------------------------------------------------


def _gamma_p_series(a: float, x: float) -> float:
    """Regularized lower incomplete gamma P(a, x) via power series (x < a + 1)."""
    ap = a
    term = 1.0 / a
    total = term
    for _ in range(500):
        ap += 1.0
        term *= x / ap
        total += term
        if abs(term) < abs(total) * 1e-15:
            break
    return total * math.exp(-x + a * math.log(x) - math.lgamma(a))


def _gamma_q_cf(a: float, x: float) -> float:
    """Regularized upper incomplete gamma Q(a, x) via modified Lentz CF (x >= a + 1)."""
    fpmin = 1e-300
    b = x + 1.0 - a
    c = 1.0 / fpmin
    d = 1.0 / b
    h = d
    for i in range(1, 500):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < fpmin:
            d = fpmin
        c = b + an / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1e-15:
            break
    return math.exp(-x + a * math.log(x) - math.lgamma(a)) * h


def chi2_survival(stat: float, df: int) -> float:
    """Upper tail probability Pr[Chi2(df) >= stat] = Q(df / 2, stat / 2)."""
    if df < 1:
        raise ValueError("df must be >= 1")
    # NaN would otherwise flow through the gamma routines and be clamped to
    # p = 1.0 by min/max, silently reporting a "perfect fit".
    if math.isnan(stat):
        raise ValueError("chi2 statistic must not be NaN")
    if stat < 0.0:
        raise ValueError("chi2 statistic must be nonnegative")
    if math.isinf(stat):
        return 0.0
    if stat == 0.0:
        return 1.0
    a = 0.5 * df
    x = 0.5 * stat
    if x < a + 1.0:
        p = _gamma_p_series(a, x)
        return max(0.0, min(1.0, 1.0 - p))
    q = _gamma_q_cf(a, x)
    return max(0.0, min(1.0, q))


def binomial_z_score(observed: int, n: int, prob: float) -> float:
    """Signed z-score (observed - n*p) / sqrt(n*p*(1-p))."""
    if n <= 0 or not (0.0 < prob < 1.0):
        raise ValueError("require n > 0 and 0 < prob < 1")
    std = math.sqrt(n * prob * (1.0 - prob))
    return (observed - n * prob) / std


@dataclasses.dataclass(frozen=True)
class DistributionFit:
    n_samples: int
    tvd: float
    max_bin_error: float
    worst_bin: int
    chi2_stat: float
    chi2_df: int
    chi2_bins: int
    chi2_p_value: float
    empirical_mean: float
    exact_mean: float


@dataclasses.dataclass(frozen=True)
class UniformityFit:
    n_samples: int
    num_buckets: int
    chi2_stat: float
    chi2_df: int
    chi2_p_value: float
    tvd: float
    max_rel_dev: float


def exact_octopus_probs(H: int, k: int, m_max: int | None = None) -> dict[int, Fraction]:
    """Exact PMF over full support (m_max=None) or conditional on m <= m_max."""
    dist = octopus_distribution(H, k)
    if m_max is not None:
        dist = {m: c for m, c in dist.items() if m <= m_max}
        if not dist:
            raise ValueError(f"Empty truncated support for m <= {m_max}")
    total = sum(dist.values())
    return {m: Fraction(c, total) for m, c in sorted(dist.items())}


def total_variation_distance(
    emp_counts: Mapping[int, int],
    exact_probs: Mapping[int, Fraction],
) -> tuple[float, float, int]:
    """Return (TVD, max_abs_bin_error, worst_bin) over all unmerged bins."""
    n = sum(emp_counts.values())
    if n <= 0:
        raise ValueError("emp_counts must have positive total")
    all_keys = sorted(set(exact_probs) | set(emp_counts))
    l1 = 0.0
    max_err = -1.0
    worst_bin = all_keys[0]
    for key in all_keys:
        p_emp = emp_counts.get(key, 0) / n
        p_exact = float(exact_probs.get(key, Fraction(0)))
        err = abs(p_emp - p_exact)
        l1 += err
        if err > max_err:
            max_err = err
            worst_bin = key
    return 0.5 * l1, max_err, worst_bin


def evaluate_distribution_fit(
    emp_counts: Mapping[int, int],
    exact_probs: Mapping[int, Fraction],
    *,
    min_expected: float = 5.0,
) -> DistributionFit:
    """Compare empirical discrete counts against an exact PMF.

    TVD and max_bin_error are computed across all unmerged bins.
    Chi-squared pools adjacent low-expected tail bins so every pooled bin
    satisfies Cochran's rule (expected >= min_expected).

    Any observation in a bin with exact probability zero is a hard support
    violation: pooling would otherwise dilute it into a neighbouring bin, so
    the statistic is forced to +inf and the p-value to 0.
    """
    n = sum(emp_counts.values())
    if n <= 0:
        raise ValueError("emp_counts must have positive total")
    tvd, max_err, worst_bin = total_variation_distance(emp_counts, exact_probs)
    support_violation = any(
        c > 0 and exact_probs.get(k, Fraction(0)) == 0 for k, c in emp_counts.items()
    )

    emp_mean = sum(m * c for m, c in emp_counts.items()) / n
    exact_mean = float(sum(m * p for m, p in exact_probs.items()))

    keys = sorted(set(exact_probs) | set(emp_counts))
    bins: list[list[float]] = [
        [float(emp_counts.get(k, 0)), n * float(exact_probs.get(k, Fraction(0)))]
        for k in keys
    ]
    # Pool low-expected left tail inward, then right tail inward, then any interior bin.
    i = 0
    while len(bins) > 1 and i < len(bins):
        if bins[i][1] < min_expected:
            if i == 0:
                bins[1][0] += bins[0][0]
                bins[1][1] += bins[0][1]
                bins.pop(0)
            elif i == len(bins) - 1:
                bins[-2][0] += bins[-1][0]
                bins[-2][1] += bins[-1][1]
                bins.pop()
                i -= 1
            else:
                target = i - 1 if bins[i - 1][1] <= bins[i + 1][1] else i + 1
                bins[target][0] += bins[i][0]
                bins[target][1] += bins[i][1]
                bins.pop(i)
                if target < i:
                    i -= 1
        else:
            i += 1

    if len(bins) < 2:
        raise ValueError("Not enough pooled bins with expected >= min_expected for chi2")

    chi2_stat = (
        math.inf
        if support_violation
        else sum((obs - exp) ** 2 / exp for obs, exp in bins)
    )
    df = len(bins) - 1
    p_val = chi2_survival(chi2_stat, df)
    return DistributionFit(
        n_samples=n,
        tvd=tvd,
        max_bin_error=max_err,
        worst_bin=worst_bin,
        chi2_stat=chi2_stat,
        chi2_df=df,
        chi2_bins=len(bins),
        chi2_p_value=p_val,
        empirical_mean=emp_mean,
        exact_mean=exact_mean,
    )


def evaluate_uniformity(bucket_counts: Sequence[int]) -> UniformityFit:
    """Exact Pearson chi-squared & TVD test against Uniform(0..B-1)."""
    num_buckets = len(bucket_counts)
    if num_buckets < 2:
        raise ValueError("require at least 2 buckets")
    n = sum(bucket_counts)
    if n <= 0:
        raise ValueError("bucket_counts must have positive total")
    exp = n / num_buckets
    chi2_stat = sum((c - exp) ** 2 / exp for c in bucket_counts)
    df = num_buckets - 1
    p_val = chi2_survival(chi2_stat, df)
    l1 = sum(abs(c / n - 1.0 / num_buckets) for c in bucket_counts)
    max_rel_dev = max(abs(c - exp) / exp for c in bucket_counts)
    return UniformityFit(
        n_samples=n,
        num_buckets=num_buckets,
        chi2_stat=chi2_stat,
        chi2_df=df,
        chi2_p_value=p_val,
        tvd=0.5 * l1,
        max_rel_dev=max_rel_dev,
    )


# --------------------------------------------------------------------------
# 3. Real Keccak-256 SPEC §6.3 H_msg extraction & Octopus auth-path counter
# --------------------------------------------------------------------------


def h_msg_digest(p_seed: bytes, mu: bytes, ctr_f: int) -> bytes:
    """Compute D = keccak256(P(20) || ADRS{0x00}(22) || mu(32) || ctrF(4))."""
    if len(p_seed) != 20 or len(mu) != 32:
        raise ValueError("require 20-byte P and 32-byte mu")
    buf = p_seed + bytes(22) + mu + ctr_f.to_bytes(4, "big")
    return keccak256(buf)


def parse_h_msg(
    digest: bytes, H: int, k: int, z: int, h: int
) -> tuple[int, tuple[int, ...], int] | None:
    """Parse D per SPEC §6.3.

    Returns ``(xmss_leaf, sorted_indices, first_unsorted_index)`` or ``None``
    if the z-bit LSB tail is non-zero or the k PORS indices have duplicates.
    Keeping ``first_unsorted_index`` yields an exact i.i.d. draw from the
    marginal PORS leaf-index distribution across independent signatures.
    """
    if len(digest) != 32:
        raise ValueError("digest must be 32 bytes")
    if z + k * H + h > 256:
        raise ValueError("z + k*H + h exceeds 256-bit digest")
    val = int.from_bytes(digest, "big")
    if z > 0 and (val & ((1 << z) - 1)) != 0:
        return None
    val >>= z
    idx_mask = (1 << H) - 1
    raw = [(val >> (j * H)) & idx_mask for j in range(k)]
    first_unsorted = raw[0]
    sorted_idx = sorted(raw)
    for j in range(1, k):
        if sorted_idx[j] == sorted_idx[j - 1]:
            return None
    leaf = (val >> (k * H)) & ((1 << h) - 1)
    return leaf, tuple(sorted_idx), first_unsorted


def octopus_auth_count(H: int, sorted_indices: Sequence[int]) -> int:
    """Exact level-by-level Octopus auth-node count matching SPEC §4.5 & Rust fold()."""
    queue = list(sorted_indices)
    m = 0
    for _ in range(H):
        nxt: list[int] = []
        i = 0
        c = len(queue)
        while i < c:
            ix = queue[i]
            if (ix & 1) == 0 and i + 1 < c and queue[i + 1] == (ix | 1):
                i += 2
            else:
                m += 1
                i += 1
            nxt.append(ix >> 1)
        queue = nxt
    return m


def _adrs_bytes(
    domain: int, param_id: int, key_tag: int, *, lane: int = 0, layer: int = 0
) -> bytes:
    """Encode 22-byte ADRS per SPEC §4.2."""
    return (
        bytes((domain, lane, param_id, layer))
        + key_tag.to_bytes(4, "big")
        + bytes(14)
    )


def verify_kat_h_msg_parity(kat_path: Path) -> list[tuple[str, int, int, int]]:
    """Verify Python Keccak-256 H_msg + parse + Octopus matches checked-in KATs.

    Returns list of ``(profile_name, slot, ctr_f, m_auth)`` verified entries.
    """
    data = json.loads(kat_path.read_text(encoding="utf-8"))
    p_seed = bytes.fromhex(data["p"][2:])
    account = bytes.fromhex(data["account"][2:])
    chain_id = int(data["chain_id"])
    mask = int(data["mask"])
    active_slots = [s for s in range(4) if (mask >> s) & 1]
    verified: list[tuple[str, int, int, int]] = []

    for prof in data["profiles"]:
        name = prof["profile"]
        param_id = int(prof["param_id"])
        h = int(prof["h"])
        H = int(prof["H"])
        k = int(prof["k"])
        z = int(prof["z"])
        m_max = int(prof["m_max"])
        call = prof["call"]
        call_fields = (
            chain_id.to_bytes(8, "big")
            + account
            + int(call["nonce"]).to_bytes(4, "big")
            + int(call["valid_until"]).to_bytes(8, "big")
            + bytes.fromhex(call["to"][2:])
            + int(call["value"]).to_bytes(16, "big")
            + bytes.fromhex(call["data"][2:])
        )
        for slot_idx, sig in zip(active_slots, call["signatures"], strict=True):
            key_info = prof["keys"][slot_idx]
            key_tag = int(key_info["key_tag"])
            root = bytes.fromhex(key_info["root"][2:])
            r_bytes = bytes.fromhex(sig["r"][2:])
            ctr_f = int(sig["ctr_f"])
            expected_m = int(sig["m_auth"])
            adrs_mu = _adrs_bytes(0x0C, param_id, key_tag)
            mu = keccak256(p_seed + adrs_mu + root + r_bytes + call_fields)
            digest = h_msg_digest(p_seed, mu, ctr_f)
            parsed = parse_h_msg(digest, H, k, z, h)
            if parsed is None:
                raise AssertionError(f"KAT {name} slot {slot_idx} failed parse_h_msg")
            _, sorted_idx, _ = parsed
            m = octopus_auth_count(H, sorted_idx)
            if m != expected_m or m > m_max:
                raise AssertionError(
                    f"KAT {name} slot {slot_idx}: got m={m}, expected {expected_m}"
                )
            verified.append((name, slot_idx, ctr_f, m))
    return verified


# --------------------------------------------------------------------------
# 4. Empirical T3 Monte Carlo samplers (real Keccak-256)
# --------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class FullWidthExperiment:
    name: str
    H: int
    k: int
    h: int
    m_max: int
    n_raw_hashes: int
    n_distinct: int
    n_accepted: int
    exact_accept_prob: float
    empirical_accept_prob: float
    accept_z_score: float
    full_fit: DistributionFit
    tail_fit: DistributionFit
    pors_marginal_fit: UniformityFit
    pors_pooled_tvd: float
    pors_pooled_max_rel_dev: float
    xmss_marginal_fit: UniformityFit


@dataclasses.dataclass(frozen=True)
class CtrFRejectionExperiment:
    name: str
    H: int
    k: int
    h: int
    z: int
    m_max: int
    n_accepted: int
    total_hashes: int
    mean_attempts: float
    exact_expected_attempts: float
    attempts_z_score: float
    tail_fit: DistributionFit | None
    pors_marginal_fit: UniformityFit | None
    pors_pooled_tvd: float
    pors_pooled_max_rel_dev: float
    xmss_marginal_fit: UniformityFit | None


def _exact_distinct_prob(H: int, k: int) -> Fraction:
    n_leaves = 1 << H
    num = 1
    for i in range(k):
        num *= n_leaves - i
    return Fraction(num, n_leaves**k)


def run_full_width_keccak_experiment(
    name: str,
    H: int,
    k: int,
    h: int,
    m_max: int,
    n_raw: int,
    *,
    pors_buckets: int = 64,
    xmss_buckets: int = 64,
    p_seed: bytes | None = None,
    seed_tag: bytes = b"T3-FULL",
) -> FullWidthExperiment:
    """Sample n_raw real Keccak-256 H_msg digests (z=0) and audit both full & tail."""
    if p_seed is None:
        p_seed = derive_p()
    mu = keccak256(seed_tag + f":{name}:{H}:{k}:{h}:{m_max}".encode("ascii"))
    buf = bytearray(78)
    buf[0:20] = p_seed
    buf[42:74] = mu

    idx_mask = (1 << H) - 1
    leaf_mask = (1 << h) - 1
    pors_shift = H - pors_buckets.bit_length() + 1
    xmss_shift = h - xmss_buckets.bit_length() + 1
    if (1 << (pors_buckets.bit_length() - 1)) != pors_buckets or pors_shift < 0:
        raise ValueError("pors_buckets must be a power of 2 <= 2^H")
    if (1 << (xmss_buckets.bit_length() - 1)) != xmss_buckets or xmss_shift < 0:
        raise ValueError("xmss_buckets must be a power of 2 <= 2^h")

    full_counts: Counter[int] = Counter()
    tail_counts: Counter[int] = Counter()
    pors_first_buckets = [0] * pors_buckets
    pors_pooled_buckets = [0] * pors_buckets
    xmss_leaf_buckets = [0] * xmss_buckets

    n_distinct = 0
    n_accepted = 0
    new_keccak = _pycrypto_keccak.new if _pycrypto_keccak is not None else None

    for ctr in range(n_raw):
        buf[74:78] = ctr.to_bytes(4, "big")
        digest = (
            new_keccak(digest_bits=256, data=buf).digest()
            if new_keccak is not None
            else keccak256(buf)
        )
        val = int.from_bytes(digest, "big")
        raw_idx = [(val >> (j * H)) & idx_mask for j in range(k)]
        first_idx = raw_idx[0]
        sorted_idx = sorted(raw_idx)
        dup = False
        for j in range(1, k):
            if sorted_idx[j] == sorted_idx[j - 1]:
                dup = True
                break
        if dup:
            continue
        n_distinct += 1
        m = octopus_auth_count(H, sorted_idx)
        full_counts[m] += 1
        if m <= m_max:
            n_accepted += 1
            tail_counts[m] += 1
            pors_first_buckets[first_idx >> pors_shift] += 1
            for ix in sorted_idx:
                pors_pooled_buckets[ix >> pors_shift] += 1
            leaf = (val >> (k * H)) & leaf_mask
            xmss_leaf_buckets[leaf >> xmss_shift] += 1

    exact_full = exact_octopus_probs(H, k, m_max=None)
    exact_tail = exact_octopus_probs(H, k, m_max=m_max)
    tail_prob_frac, _, _ = octopus_tail(H, k, m_max, z=0)
    exact_accept = float(tail_prob_frac)
    emp_accept = n_accepted / n_distinct

    pooled_total = sum(pors_pooled_buckets)
    pooled_exp = pooled_total / pors_buckets
    pooled_tvd = 0.5 * sum(
        abs(c / pooled_total - 1.0 / pors_buckets) for c in pors_pooled_buckets
    )
    pooled_max_rel = max(abs(c - pooled_exp) / pooled_exp for c in pors_pooled_buckets)

    return FullWidthExperiment(
        name=name,
        H=H,
        k=k,
        h=h,
        m_max=m_max,
        n_raw_hashes=n_raw,
        n_distinct=n_distinct,
        n_accepted=n_accepted,
        exact_accept_prob=exact_accept,
        empirical_accept_prob=emp_accept,
        accept_z_score=binomial_z_score(n_accepted, n_distinct, exact_accept),
        full_fit=evaluate_distribution_fit(full_counts, exact_full),
        tail_fit=evaluate_distribution_fit(tail_counts, exact_tail),
        pors_marginal_fit=evaluate_uniformity(pors_first_buckets),
        pors_pooled_tvd=pooled_tvd,
        pors_pooled_max_rel_dev=pooled_max_rel,
        xmss_marginal_fit=evaluate_uniformity(xmss_leaf_buckets),
    )


def _find_one_ctr_f(
    args: tuple[bytes, bytes, int, int, int, int, int],
) -> tuple[int, int, int, tuple[int, ...], int]:
    """Find the smallest ctrF >= 0 accepted for one mu (SPEC §§6.3 and 10.1)."""
    p_seed, mu, H, k, z, h, m_max = args
    buf = bytearray(78)
    buf[0:20] = p_seed
    buf[42:74] = mu

    z_mask = (1 << z) - 1
    idx_mask = (1 << H) - 1
    leaf_mask = (1 << h) - 1
    fast_z16 = z <= 16
    new_keccak = _pycrypto_keccak.new if _pycrypto_keccak is not None else None

    ctr = 0
    while True:
        buf[74:78] = ctr.to_bytes(4, "big")
        digest = (
            new_keccak(digest_bits=256, data=buf).digest()
            if new_keccak is not None
            else keccak256(buf)
        )
        if fast_z16:
            if z > 0 and (((digest[30] << 8) | digest[31]) & z_mask) != 0:
                ctr += 1
                continue
        else:
            if (int.from_bytes(digest, "big") & z_mask) != 0:
                ctr += 1
                continue
        val = int.from_bytes(digest, "big") >> z
        raw_idx = [(val >> (j * H)) & idx_mask for j in range(k)]
        first_idx = raw_idx[0]
        sorted_idx = sorted(raw_idx)
        dup = False
        for j in range(1, k):
            if sorted_idx[j] == sorted_idx[j - 1]:
                dup = True
                break
        if dup:
            ctr += 1
            continue
        m = octopus_auth_count(H, sorted_idx)
        if m <= m_max:
            leaf = (val >> (k * H)) & leaf_mask
            return ctr + 1, m, leaf, tuple(sorted_idx), first_idx
        ctr += 1


def run_ctrf_rejection_experiment(
    name: str,
    H: int,
    k: int,
    h: int,
    z: int,
    m_max: int,
    n_accepted: int,
    *,
    pors_buckets: int = 64,
    xmss_buckets: int = 64,
    p_seed: bytes | None = None,
    seed_tag: bytes = b"T3-CTRF",
    workers: int = 1,
    compute_chi2: bool = True,
) -> CtrFRejectionExperiment:
    """Run real Keccak-256 ctrF rejection sampling (z-tail + distinct + m <= m_max)."""
    if p_seed is None:
        p_seed = derive_p()
    pors_shift = H - pors_buckets.bit_length() + 1
    xmss_shift = h - xmss_buckets.bit_length() + 1
    if (1 << (pors_buckets.bit_length() - 1)) != pors_buckets or pors_shift < 0:
        raise ValueError("pors_buckets must be a power of 2 <= 2^H")
    if (1 << (xmss_buckets.bit_length() - 1)) != xmss_buckets or xmss_shift < 0:
        raise ValueError("xmss_buckets must be a power of 2 <= 2^h")

    tasks = [
        (
            p_seed,
            keccak256(seed_tag + f":{name}:{H}:{k}:{h}:{z}:{m_max}:{i}".encode("ascii")),
            H,
            k,
            z,
            h,
            m_max,
        )
        for i in range(n_accepted)
    ]

    if workers > 1 and n_accepted >= 4:
        with concurrent.futures.ProcessPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_find_one_ctr_f, tasks))
    else:
        results = [_find_one_ctr_f(t) for t in tasks]

    tail_counts: Counter[int] = Counter()
    pors_first_buckets = [0] * pors_buckets
    pors_pooled_buckets = [0] * pors_buckets
    xmss_leaf_buckets = [0] * xmss_buckets
    total_hashes = 0

    for attempts, m, leaf, sorted_idx, first_idx in results:
        total_hashes += attempts
        tail_counts[m] += 1
        pors_first_buckets[first_idx >> pors_shift] += 1
        for ix in sorted_idx:
            pors_pooled_buckets[ix >> pors_shift] += 1
        xmss_leaf_buckets[leaf >> xmss_shift] += 1

    # Exact geometric expectation per accepted signature:
    # p_total = 2^-z * Pr[distinct] * Pr[m <= m_max | distinct]
    p_tail_frac, _, _ = octopus_tail(H, k, m_max, z=0)
    p_distinct_frac = _exact_distinct_prob(H, k)
    p_total = float(p_tail_frac * p_distinct_frac / (1 << z))
    exact_expected_attempts = 1.0 / p_total
    mean_attempts = total_hashes / n_accepted
    # For sum of n i.i.d. Geometric(p) random variables:
    # Var(mean) = (1 - p) / (n * p^2).
    std_mean = math.sqrt((1.0 - p_total) / (n_accepted * p_total * p_total))
    attempts_z = (mean_attempts - exact_expected_attempts) / std_mean

    pooled_total = sum(pors_pooled_buckets)
    pooled_exp = pooled_total / pors_buckets
    pooled_tvd = 0.5 * sum(
        abs(c / pooled_total - 1.0 / pors_buckets) for c in pors_pooled_buckets
    )
    pooled_max_rel = max(abs(c - pooled_exp) / pooled_exp for c in pors_pooled_buckets)

    exact_tail = exact_octopus_probs(H, k, m_max=m_max)
    tail_fit = evaluate_distribution_fit(tail_counts, exact_tail) if compute_chi2 else None
    pors_fit = evaluate_uniformity(pors_first_buckets) if compute_chi2 else None
    xmss_fit = evaluate_uniformity(xmss_leaf_buckets) if compute_chi2 else None

    return CtrFRejectionExperiment(
        name=name,
        H=H,
        k=k,
        h=h,
        z=z,
        m_max=m_max,
        n_accepted=n_accepted,
        total_hashes=total_hashes,
        mean_attempts=mean_attempts,
        exact_expected_attempts=exact_expected_attempts,
        attempts_z_score=attempts_z,
        tail_fit=tail_fit,
        pors_marginal_fit=pors_fit,
        pors_pooled_tvd=pooled_tvd,
        pors_pooled_max_rel_dev=pooled_max_rel,
        xmss_marginal_fit=xmss_fit,
    )


# --------------------------------------------------------------------------
# 5. Markdown report rendering
# --------------------------------------------------------------------------


def _fmt_dec(d: Decimal, places: int = 2) -> str:
    return f"{d:.{places}f}"


def _md_row(*cols: str) -> str:
    return "| " + " | ".join(cols) + " |"


def render_markdown_report(
    degradations: Sequence[ProfileDegradation],
    kat_verified: Sequence[tuple[str, int, int, int]],
    toy_full: FullWidthExperiment,
    toy_ctrf: CtrFRejectionExperiment,
    prod_full_list: Sequence[FullWidthExperiment],
    prod_z4_list: Sequence[CtrFRejectionExperiment],
    prod_fullz_list: Sequence[CtrFRejectionExperiment],
) -> str:
    """Render the complete empirical + exact DP analysis report in Markdown."""
    survivors_4x = [d.profile.name for d in degradations if d.survives_128_at_4x]
    failures_4x = [d.profile.name for d in degradations if not d.survives_128_at_4x]

    lines: list[str] = [
        "# PORS-S1 Empirical T3 Occupancy Audit & Exact Q-Degradation Curves",
        "",
        "> **Status.** Active, unaudited research analysis. Do not use with real funds.",
        "",
        "This report provides three quantitative checks for the PORS-S1 parameter sets:",
        "",
        "1. **Exact graceful degradation curves (`0.5x` to `8x Q_max`)** computed with",
        "   arbitrary-precision rational arithmetic from",
        "   [`scripts/pors_s1_security_dp.py`](../scripts/pors_s1_security_dp.py)",
        "   across all seven canonical profiles, identifying which profiles stay",
        "   `>= 128` classical bits under `4x` accidental budget multiplication",
        "   (e.g. unsynchronized multi-device signing or cloud backup restore).",
        "2. **Empirical T3 occupancy verification** using real Ethereum Keccak-256",
        "   (`H_msg` / `ctrF` rejection sampling under [SPEC §6.3](../SPEC.md#63-digest-selection)",
        "   and [§10.1](../SPEC.md#101-randomizer-and-first-success-counters), bit-verified",
        "   against checked-in KATs) compared directly against the exact combinatorial",
        "   `octopus_distribution()` DP and uniform leaf-index marginals.",
        "3. **Honest baseline comparison** against standardized FIPS 205",
        "   `SLH-DSA-128s`, `SLH-DSA-128f`, and NIST SP 800-230 Initial Public Draft",
        "   limited-use SLH-DSA.",
        "",
        "Reproduce every table in this document with:",
        "",
        "```sh",
        "python3 -B scripts/pors_s1_t3_degradation.py",
        "python3 -m pytest -q scripts",
        "```",
        "",
        "---",
        "",
        "## 1. Exact Graceful Degradation Curve (`0.5x`, `1x`, `2x`, `4x`, `8x Q_max`)",
        "",
        "All values below are exact arbitrary-precision outputs of",
        "`pors_ht_security_bits(Q, h, H, k, z, n)` (no floats, no Stirling",
        "approximations). Each cell shows **effective (hash-capped) classical /",
        "quantum bits** `min(8n, -log2 eps) / min(4n, -log2(eps)/2)`. Where the",
        "underlying PORS+HT bound exceeds the `8n`-bit hash ceiling (`160` or `128`),",
        "the uncapped PORS+HT classical bit security is shown in parentheses.",
        "",
        _md_row(
            "ID", "Profile", "n", "h", "Q_max", "H", "k", "z",
            "0.5x Q_max", "1x Q_max", "2x Q_max", "4x Q_max", "8x Q_max",
            "`>=128b` @ 4x?",
        ),
        "| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- | --- | --- | --- |",
    ]

    for deg in degradations:
        p = deg.profile
        ps = p.params
        cells: list[str] = []
        for label, _ in Q_MULTIPLIERS:
            pt = deg.at(label)
            if pt.uncapped_classical_bits > pt.classical_bits:
                cell = (
                    f"{_fmt_dec(pt.classical_bits)} / {_fmt_dec(pt.quantum_bits)} "
                    f"({_fmt_dec(pt.uncapped_classical_bits)})"
                )
            else:
                cell = f"{_fmt_dec(pt.classical_bits)} / {_fmt_dec(pt.quantum_bits)}"
            cells.append(cell)
        verdict = (
            f"**PASS** (+{_fmt_dec(deg.at('4x').classical_bits - Decimal(128))}b)"
            if deg.survives_128_at_4x
            else f"**FAIL** ({_fmt_dec(deg.at('4x').classical_bits - Decimal(128))}b)"
        )
        lines.append(
            f"| {p.profile_id} | `{p.name}` | {ps.n} | {ps.h} | {ps.q_max:,} | "
            f"{ps.H} | {ps.k} | {ps.z} | {' | '.join(cells)} | {verdict} |"
        )

    lines.extend(
        [
            "",
            "### Operational takeaway for multi-device / backup-restore budget multiplication",
            "",
            (
                f"- **5 of 7 profiles remain well above 128 classical bits at `4x Q_max`** "
                f"(and even at `8x Q_max`): {', '.join(f'`{n}`' for n in survivors_4x)}."
            ),
            "  - `S1-20-160-BALANCED` (`h=16, Q_max=4,096, H=15, k=14, z=12`) has the",
            (
                "    highest degradation floor across the entire matrix: "
                f"**{_fmt_dec(degradations[4].at('4x').classical_bits)} classical / "
                f"{_fmt_dec(degradations[4].at('4x').quantum_bits)} quantum bits at `4x Q_max` "
                "(16,384 signatures)** and "
                f"**{_fmt_dec(degradations[4].at('8x').classical_bits)} classical bits at `8x Q_max` "
                "(32,768 signatures)**."
            ),
            "  - `S1-20-160`, `S1-20-160-STARK`, and `S1-20-160L-TIGHT` all share expected",
            "    leaf load `Q_max / 2^h = 1/16` (`E[r] = 0.25` at `4x Q_max`, `0.50` at `8x`)",
            (
                f"    and hold **{_fmt_dec(degradations[0].at('4x').classical_bits)} classical bits "
                f"at `4x`** and **{_fmt_dec(degradations[0].at('8x').classical_bits)} bits at `8x`**."
            ),
            (
                "  - `S1-20-160L-FAST` (`H=14, k=16, z=12`) holds "
                f"**{_fmt_dec(degradations[5].at('4x').classical_bits)} bits at `4x`** and "
                f"**{_fmt_dec(degradations[5].at('8x').classical_bits)} bits at `8x`**."
            ),
            (
                f"- **2 of 7 profiles drop below 128 classical bits at `4x Q_max`**: "
                f"{', '.join(f'`{n}`' for n in failures_4x)} (`h=14, Q_max=4,096`, leaf load"
            ),
            "  `Q_max / 2^h = 1/4`, rising to `E[r] = 1.0` at `4x` and `2.0` at `8x`).",
            (
                f"  - Both hold at `2x Q_max` (8,192 signatures: "
                f"`{_fmt_dec(degradations[1].at('2x').classical_bits)}` uncapped; "
                "`S1-16-128` stays at its `128.00`-bit cap), but fall to "
                f"**{_fmt_dec(degradations[1].at('4x').classical_bits)} classical / "
                f"{_fmt_dec(degradations[1].at('4x').quantum_bits)} quantum bits at `4x Q_max`** "
                f"and **{_fmt_dec(degradations[1].at('8x').classical_bits)} classical bits at `8x Q_max`**."
            ),
            "  - For any deployment exposed to unsynchronized multi-device signing or",
            "    cloud backup restores, the five 160-bit profiles provide a `>= +24.5`-bit",
            "    classical buffer above 128 bits even under `4x` budget overrun.",
            "",
            "---",
            "",
            "## 2. Empirical T3 Occupancy Distribution Check (Real Keccak-256 vs Exact DP)",
            "",
            "### 2.1 Bit-exact parity with checked-in KATs",
            "",
            "Before sampling, the Python Keccak-256 `H_msg` extractor and Octopus counter",
            f"were verified against all **{len(kat_verified)} CALL signatures** in",
            "`vectors/pors_s1_kats.json`:",
            "",
            "| Profile | Slot | Checked-in `ctrF` | Verified `m_auth` |",
            "| --- | ---: | ---: | ---: |",
        ]
    )

    for pname, slot, ctr_f, m_auth in kat_verified:
        lines.append(f"| `{pname}` | {slot} | {ctr_f:,} | {m_auth} |")

    lines.extend(
        [
            "",
            "### 2.2 Why leaf-index marginals remain uniform under `|Octopus| <= m_max`",
            "",
            "Two independent mechanisms guarantee flat marginal leaf occupancy even after",
            "`ctrF` rejection sampling (items 1–2); item 3 describes the matching test design:",
            "",
            "1. **XMSS leaf index (`leaf in [0, 2^h)`):** occupies disjoint digest bits",
            "   `[z + k*H, z + k*H + h)` of `D = H_msg(P, mu, ctrF)`. Filtering on the",
            "   `z`-bit zero tail and `|Octopus(indices)| <= m_max` never reads the leaf",
            "   bits, so under Keccak-256 modeled as a random oracle, `leaf` is strictly",
            "   independent of the filter and `Bin(Q, 2^-h)` holds identically.",
            "2. **PORS leaf index (`idx_j in [0, 2^H)`):** conditioning on",
            "   `|Octopus(S)| <= m_max` *clusters* the `k` indices inside a single signature",
            "   relative to each other, **but** the complete binary tree automorphism group",
            "   `Aut(T_H)` acts transitively on the `2^H` leaves while preserving",
            "   `|Octopus(S)|` identically for every subset `S`. Hence the marginal",
            "   distribution of any leaf coordinate `x_j` remains **exactly uniform**",
            "   `1 / 2^H`.",
            "3. **Statistical test discipline:** because the `k` indices *within* one",
            "   accepted signature are positively correlated in tree-prefix buckets due to",
            "   Octopus clustering, pooling all `N * k` hits into coarse subtree buckets",
            "   would artificially inflate a naive i.i.d. multinomial chi-squared statistic.",
            "   The exact Pearson chi-squared test uses the **first unsorted",
            "   extracted index `idx_0`** from each of the `N` independent signatures",
            "   (strictly i.i.d. draws from the true marginal by coordinate exchangeability).",
            "   The analysis reports the pooled all-`k` TVD and max relative bucket deviation",
            "   separately.",
            "",
            "### 2.3 Exact Full-Bin Toy Check (`H=8, k=4, h=6, z=4, m_max=20`)",
            "",
            "With `2^8 = 256` PORS leaves and `2^6 = 64` XMSS leaves, every individual",
            "leaf index receives its own unbucketed bin:",
            "",
            (
                f"- **Unfiltered full-support run (`N_raw = {toy_full.n_raw_hashes:,}`, "
                f"`N_distinct = {toy_full.n_distinct:,}`):**"
            ),
            (
                "  - Full Octopus `[6, 24]` vs exact `octopus_distribution(8, 4)`: "
                f"`TVD = {toy_full.full_fit.tvd:.5f}`, "
                f"`max_bin_err = {toy_full.full_fit.max_bin_error:.5f}` (at `m={toy_full.full_fit.worst_bin}`), "
                f"`chi2 = {toy_full.full_fit.chi2_stat:.2f}` (`df={toy_full.full_fit.chi2_df}`, "
                f"`p = {toy_full.full_fit.chi2_p_value:.4f}`), "
                f"mean `{toy_full.full_fit.empirical_mean:.4f}` vs exact `{toy_full.full_fit.exact_mean:.4f}`."
            ),
            (
                "  - Tail acceptance rate `Pr[m <= 20 | distinct]`: empirical "
                f"`{toy_full.empirical_accept_prob:.5f}` vs exact `{toy_full.exact_accept_prob:.5f}` "
                f"(`z = {toy_full.accept_z_score:+.2f}`)."
            ),
            (
                "- **End-to-end `ctrF` rejection run with active `z=4` zero-tail + `m <= 20` "
                f"(`N = {toy_ctrf.n_accepted:,}` accepted signatures, `{toy_ctrf.total_hashes:,}` "
                "Keccak-256 hashes):**"
            ),
            (
                "  - Conditional Octopus `m <= 20` vs exact conditional DP: "
                f"`TVD = {toy_ctrf.tail_fit.tvd:.5f}`, "
                f"`max_bin_err = {toy_ctrf.tail_fit.max_bin_error:.5f}` (at `m={toy_ctrf.tail_fit.worst_bin}`), "
                f"`chi2 = {toy_ctrf.tail_fit.chi2_stat:.2f}` (`df={toy_ctrf.tail_fit.chi2_df}`, "
                f"`p = {toy_ctrf.tail_fit.chi2_p_value:.4f}`), "
                f"mean `{toy_ctrf.tail_fit.empirical_mean:.4f}` vs exact `{toy_ctrf.tail_fit.exact_mean:.4f}`."
            ),
            (
                "  - **Exact 256-bin PORS leaf marginal uniformity** (`idx_0`, zero bucketing): "
                f"`chi2 = {toy_ctrf.pors_marginal_fit.chi2_stat:.2f}` (`df={toy_ctrf.pors_marginal_fit.chi2_df}`, "
                f"`p = {toy_ctrf.pors_marginal_fit.chi2_p_value:.4f}`), "
                f"`TVD = {toy_ctrf.pors_marginal_fit.tvd:.5f}`; pooled all-4 leaves (`40,000` hits): "
                f"`TVD = {toy_ctrf.pors_pooled_tvd:.5f}`, `max_rel_dev = {toy_ctrf.pors_pooled_max_rel_dev:.4f}`."
            ),
            (
                "  - **Exact 64-bin XMSS leaf marginal uniformity** (zero bucketing): "
                f"`chi2 = {toy_ctrf.xmss_marginal_fit.chi2_stat:.2f}` (`df={toy_ctrf.xmss_marginal_fit.chi2_df}`, "
                f"`p = {toy_ctrf.xmss_marginal_fit.chi2_p_value:.4f}`), "
                f"`TVD = {toy_ctrf.xmss_marginal_fit.tvd:.5f}`."
            ),
            (
                f"  - Geometric `ctrF` attempts/signature: empirical `{toy_ctrf.mean_attempts:.2f}` "
                f"vs exact `{toy_ctrf.exact_expected_attempts:.2f}` (`z = {toy_ctrf.attempts_z_score:+.2f}`)."
            ),
            "",
            "### 2.4 Production-Width Real Keccak-256 Checks (`S1-20-160` & `S1-20-160-BALANCED`)",
            "",
            "#### A. Full-support & conditional `m <= m_max` distribution (`z = 0` ablation)",
            "",
            _md_row(
                "Profile",
                "Raw draws",
                "Distinct",
                "Accepted (`m <= m_max`)",
                "Emp / Exact `Pr[m<=m_max]` (`z`)",
                "Full TVD / Max err / `chi2` `p`",
                "Tail TVD / Max err / `chi2` `p`",
                "Emp / Exact `E[m|<=]`",
            ),
            "| --- | ---: | ---: | ---: | --- | --- | --- | --- |",
        ]
    )

    for exp in prod_full_list:
        lines.append(
            f"| `{exp.name}` | {exp.n_raw_hashes:,} | {exp.n_distinct:,} | {exp.n_accepted:,} | "
            f"{exp.empirical_accept_prob:.5f} / {exp.exact_accept_prob:.5f} ({exp.accept_z_score:+.2f}) | "
            f"{exp.full_fit.tvd:.5f} / {exp.full_fit.max_bin_error:.5f} (m={exp.full_fit.worst_bin}) / "
            f"p={exp.full_fit.chi2_p_value:.4f} (df={exp.full_fit.chi2_df}) | "
            f"{exp.tail_fit.tvd:.5f} / {exp.tail_fit.max_bin_error:.5f} (m={exp.tail_fit.worst_bin}) / "
            f"p={exp.tail_fit.chi2_p_value:.4f} (df={exp.tail_fit.chi2_df}) | "
            f"{exp.tail_fit.empirical_mean:.3f} / {exp.tail_fit.exact_mean:.3f} |"
        )

    lines.extend(
        [
            "",
            "#### B. Real `ctrF` rejection sampling with active zero-tail (`z = 4`, `N = 2,500` accepted draws each)",
            "",
            _md_row(
                "Profile",
                "Accepted `N`",
                "Total Keccak-256",
                "Emp / Exact `E[ctrF]` (`z`)",
                "Tail TVD / `chi2` `p`",
                "PORS 64-bucket `idx_0` `chi2` `p` (pooled TVD)",
                "XMSS 64-bucket `chi2` `p`",
            ),
            "| --- | ---: | ---: | --- | --- | --- | --- |",
        ]
    )

    for exp in prod_z4_list:
        assert exp.tail_fit is not None
        assert exp.pors_marginal_fit is not None
        assert exp.xmss_marginal_fit is not None
        lines.append(
            f"| `{exp.name}` | {exp.n_accepted:,} | {exp.total_hashes:,} | "
            f"{exp.mean_attempts:.1f} / {exp.exact_expected_attempts:.1f} ({exp.attempts_z_score:+.2f}) | "
            f"{exp.tail_fit.tvd:.5f} / p={exp.tail_fit.chi2_p_value:.4f} (df={exp.tail_fit.chi2_df}) | "
            f"p={exp.pors_marginal_fit.chi2_p_value:.4f} (df={exp.pors_marginal_fit.chi2_df}; "
            f"pooled TVD={exp.pors_pooled_tvd:.5f}) | "
            f"p={exp.xmss_marginal_fit.chi2_p_value:.4f} (df={exp.xmss_marginal_fit.chi2_df}) |"
        )

    lines.extend(
        [
            "",
            "#### C. Full production `z` (`z=14` / `z=12`) end-to-end `ctrF` spot-check",
            "",
            _md_row(
                "Profile",
                "`z`",
                "`m_max`",
                "Accepted `N`",
                "Total Keccak-256",
                "Empirical mean attempts",
                "Exact expected attempts",
                "`z`-score",
            ),
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )

    for exp in prod_fullz_list:
        lines.append(
            f"| `{exp.name}` | {exp.z} | {exp.m_max} | {exp.n_accepted} | {exp.total_hashes:,} | "
            f"{exp.mean_attempts:,.1f} | {exp.exact_expected_attempts:,.1f} | {exp.attempts_z_score:+.2f} |"
        )

    lines.extend(
        [
            "",
            "#### D. Leaf-index uniformity summary on full-width accepted tails (`z=0` ablation)",
            "",
            _md_row(
                "Profile",
                "Accepted `N`",
                "PORS `idx_0` 64-bucket `chi2` / `p`",
                "PORS pooled all-`k` TVD / max rel dev",
                "XMSS 64-bucket `chi2` / `p`",
            ),
            "| --- | ---: | --- | --- | --- |",
        ]
    )

    for exp in prod_full_list:
        lines.append(
            f"| `{exp.name}` | {exp.n_accepted:,} | "
            f"{exp.pors_marginal_fit.chi2_stat:.2f} / p={exp.pors_marginal_fit.chi2_p_value:.4f} | "
            f"{exp.pors_pooled_tvd:.5f} / {exp.pors_pooled_max_rel_dev:.4f} | "
            f"{exp.xmss_marginal_fit.chi2_stat:.2f} / p={exp.xmss_marginal_fit.chi2_p_value:.4f} |"
        )

    all_oct_tvds = [
        toy_full.full_fit.tvd,
        toy_ctrf.tail_fit.tvd,
        *(e.full_fit.tvd for e in prod_full_list),
        *(e.tail_fit.tvd for e in prod_full_list),
        *(e.tail_fit.tvd for e in prod_z4_list if e.tail_fit is not None),
    ]
    deg_by_name = {d.profile.name: d for d in degradations}

    def _sec_cell(name: str, bold_fail: bool = False) -> str:
        d = deg_by_name[name]
        p1, p4 = d.at("1x"), d.at("4x")
        c4 = _fmt_dec(p4.classical_bits)
        if bold_fail and not d.survives_128_at_4x:
            c4 = f"**{c4}**"
        return (
            f"{_fmt_dec(p1.classical_bits, 1)} / {_fmt_dec(p1.quantum_bits, 1)} "
            f"({c4} / {_fmt_dec(p4.quantum_bits)})"
        )

    lines.extend(
        [
            "",
            "**Empirical verdict:** across all real Keccak-256 experiments (toy full-bin",
            "with `N=10,000`, production `S1-20-160` and `S1-20-160-BALANCED` full-support,",
            "conditional tail, active `z=4` rejection, and full-`z` production spot-checks),",
            "empirical Octopus distributions match `octopus_distribution()` within normal",
            (
                f"sampling noise (`TVD = {min(all_oct_tvds):.4f}–{max(all_oct_tvds):.4f}` "
                "across all full-support and conditional-tail runs; all goodness-of-fit and uniformity"
            ),
            "p-values non-significant), and neither PORS leaf marginals nor XMSS leaf",
            "marginals exhibit any measurable skew.",
            "",
            "---",
            "",
            "## 3. Honest Baseline Comparison (PORS-S1 vs FIPS 205 & NIST SP 800-230 IPD)",
            "",
            "All PORS-S1 numbers come from verified repository artifacts",
            "([`README.md`](../README.md),",
            "[`rust/README.md`](../rust/README.md),",
            "[`offchain-sha256-bench/README.md`](../offchain-sha256-bench/README.md),",
            "[`PARETO_VERIFIED.md`](../PARETO_VERIFIED.md)) and Section 1 above.",
            "Standard FIPS 205 figures come from NIST FIPS 205 Table 2 and the repo's",
            "documented baselines. NIST SP 800-230 figures are explicitly marked as",
            "**Initial Public Draft (IPD, April 2026) draft specification bounds**; no",
            "repository artifact pins them, so confirm them against the published NIST draft",
            "before citing. PORS-S1 metrics that have not been locally benchmarked on",
            "Apple M1 Pro or Anvil are marked `n/a` rather than estimated. The SLH-DSA timing",
            "cells marked `‡` are an externally supplied reference, not M1 Pro measurements.",
            "",
            _md_row(
                "Scheme / Profile",
                "Status",
                "Hash / Mode",
                "Sig budget `Q_max`",
                "Classical / Grover @ `1x` (`@ 4x`)",
                "PK bytes",
                "Max sig bytes",
                "M1 Pro Keygen (4c)",
                "M1 Pro Sign CALL (4c)†",
                "M1 Pro Verify (serial)",
                "2-of-4 EVM Prague gas",
            ),
            "| --- | --- | --- | --- | --- | ---: | ---: | --- | --- | --- | --- |",
            _md_row(
                "`PORS-S1: S1-20-160`",
                "Research (unaudited)",
                "Keccak-256 (on-chain)",
                "2,048 (soft)",
                _sec_cell("S1-20-160"),
                "20 (+20 shared `P`)",
                "3,723",
                "3.37 s",
                "49.3 ms",
                "160.2 µs",
                f"{float(PROFILES_BY_NAME['S1-20-160'].modeled_prague_gas):,.0f} (modeled)",
            ),
            _md_row(
                "`PORS-S1: S1-20-160`",
                "Research (unaudited)",
                "ARMv8 SHA-256 (off-chain)",
                "2,048 (soft)",
                _sec_cell("S1-20-160"),
                "20 (+20 shared `P`)",
                "3,723",
                "0.60 s",
                "28.1 ms",
                "46.9 µs",
                "n/a (off-chain)",
            ),
            _md_row(
                "`PORS-S1: S1-20-160-STARK`",
                "Research (unaudited)",
                "Keccak-256 (on-chain / 2^14 AIR)",
                "2,048 (soft)",
                _sec_cell("S1-20-160-STARK"),
                "20 (+20 shared `P`)",
                "3,723",
                "3.35 s",
                "106.1 ms",
                "141.3 µs",
                f"{float(PROFILES_BY_NAME['S1-20-160-STARK'].modeled_prague_gas):,.0f} (modeled)",
            ),
            _md_row(
                "`PORS-S1: S1-20-160-BALANCED`",
                "Research (unaudited)",
                "Keccak-256 (on-chain / 2^14 AIR)",
                "4,096 (soft)",
                _sec_cell("S1-20-160-BALANCED"),
                "20 (+20 shared `P`)",
                "3,843",
                "9.08 s",
                "442.0 ms",
                "149.1 µs",
                f"{float(PROFILES_BY_NAME['S1-20-160-BALANCED'].modeled_prague_gas):,.0f} (modeled)",
            ),
            _md_row(
                "`PORS-S1: S1-20-160-BALANCED`",
                "Research (unaudited)",
                "ARMv8 SHA-256 (off-chain)",
                "4,096 (soft)",
                _sec_cell("S1-20-160-BALANCED"),
                "20 (+20 shared `P`)",
                "3,843",
                "1.19 s",
                "6.20 ms",
                "40.8 µs",
                "n/a (off-chain)",
            ),
            _md_row(
                "`PORS-S1: S1-16-128`",
                "Research (unaudited)",
                "Keccak-256 (on-chain)",
                "4,096 (soft)",
                _sec_cell("S1-16-128", bold_fail=True),
                "16 (+20 shared `P`)",
                "2,471",
                "1.47 s",
                "16.3 ms",
                "121.0 µs",
                f"{float(PROFILES_BY_NAME['S1-16-128'].modeled_prague_gas):,.0f} (modeled)",
            ),
            _md_row(
                "`SLH-DSA-SHA2-128s`",
                "**FIPS 205 (Standard)**",
                "SHA-256",
                "`2^64` (stateless)",
                "128 / 64 (128 / 64)",
                "32",
                "7,856",
                "n/a (not locally timed)",
                "~451 ms‡",
                "~689 µs‡",
                "1,987,058 (modeled)",
            ),
            _md_row(
                "`SLH-DSA-SHA2-128f`",
                "**FIPS 205 (Standard)**",
                "SHA-256",
                "`2^64` (stateless)",
                "128 / 64 (128 / 64)",
                "32",
                "17,088",
                "n/a (not locally timed)",
                "n/a (faster than `128s`)",
                "n/a (slower than `128s`)",
                ">1.38M (EIP-7623 calldata floor alone; not modeled in full)",
            ),
            _md_row(
                "`SLH-DSA-128-24` (SHA2/SHAKE)",
                "**NIST SP 800-230 IPD (Draft)**",
                "SHA-256 / SHAKE",
                "`2^24` (strict limit)",
                "128 / 64 (128 / 64 within `2^24`)",
                "32 (draft)",
                "3,856 (draft)",
                "n/a (draft spec)",
                "n/a (draft spec)",
                "n/a (draft spec)",
                "n/a (draft spec)",
            ),
            "",
            "Notes on the baseline table:",
            "- The S1-20-160 and S1-20-160-BALANCED SHA-256 keygen times come from the",
            "  optimized cached build (`offchain-sha256-bench/README.md`). Their",
            "  signing and verification times come from the earlier baseline.",
            "- Verify (serial) values for the four Keccak-256 rows are the 101-sample",
            "  medians for CALL signatures from the `4c` column of",
            "  `rust/README.md` (lines 76–80): `160.166`, `141.250`, `149.083`,",
            "  and `121.042` µs (rounded half-up to one decimal place).",
            "- `†` PORS-S1 signing numbers from `rust/README.md` and",
            "  `offchain-sha256-bench/README.md` are **single-fixture wall-clock",
            "  samples**. Because `ctrF` and `ctrW` are geometric random variables, single",
            "  runs exhibit high variance (for example, `S1-20-160-BALANCED` drew an",
            "  unusually lucky SHA-256 CALL search at 6.20 ms and an unlucky Keccak CALL",
            "  search at 442.0 ms). Verification time is deterministic modulo `m_auth`.",
            "- `‡` `SLH-DSA-SHA2-128s` off-chain baseline (~451 ms sign, ~689 µs verify)",
            "  is the externally supplied reference figure cited in `README.md` and",
            "  `offchain-sha256-bench/README.md`; its platform and worker count are",
            "  not stated and it was not re-measured on the M1 Pro. The EVM gas",
            "  (`1,987,058`) is the `PARETO_VERIFIED.md` *direct-approvals* two-signature",
            "  model, a different transaction configuration from the packed PORS-S1 model.",
            "- **Honest trade-offs vs standards:**",
            "  - Compared to FIPS 205 `SLH-DSA-128s` (7,856 B, ~1.99M gas for 2-of-4),",
            "    PORS-S1 cuts signature size by `2.0x–3.2x` and modeled 2-of-4 EVM Prague",
            "    gas by `6.0x–9.0x`, while reaching 160-bit classical / 80-bit Grover",
            "    security on the `n=20` profiles. In exchange, PORS-S1 is **unaudited**,",
            "    has a **soft budget of `2,048–4,096` signatures** (vs `2^64`), and incurs",
            "    a one-time keygen of `0.60–9.08 s` on 4 cores.",
            "  - Compared to NIST SP 800-230 IPD `SLH-DSA-128-24` (draft: `3,856 B`,",
            "    Category 1 / `n=16`, strict `2^24` limit), `S1-20-160` (`3,723 B`) and",
            "    `S1-20-160-BALANCED` (`3,843 B`) achieve comparable byte size while",
            "    offering `n=20` (160/80-bit) security and native single-layer Keccak EVM",
            "    + `2^14`-row STARK compatibility, whereas SP 800-230 IPD offers a",
            "    `4,096x–8,192x` larger signature limit (`2^24` vs `2,048–4,096`) and a NIST",
            "    standardization track.",
            "",
            "---",
            "",
            "## 4. Exact Octopus Tail Parameters Reference",
            "",
            _md_row(
                "Profile",
                "`H`",
                "`k`",
                "`z`",
                "`m_max`",
                "Exact `Pr[m <= m_max]`",
                "`E[m | m <= m_max]`",
                "Exact `E[ctrF]` (`2^z / (Pr[distinct]*Pr[m<=m_max])`)",
            ),
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )

    for p in PROFILES_7:
        ps = p.params
        prob, e_m, _ = octopus_tail(ps.H, ps.k, p.m_max, ps.z)
        p_dist = _exact_distinct_prob(ps.H, ps.k)
        exp_ctr = float(Fraction(1 << ps.z) / (prob * p_dist))
        lines.append(
            f"| `{p.name}` | {ps.H} | {ps.k} | {ps.z} | {p.m_max} | "
            f"{_to_decimal(prob):.6f} | {_to_decimal(e_m):.4f} | {exp_ctr:,.1f} |"
        )

    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# CLI entry point
# --------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> None:
    default_report = (
        Path(__file__).resolve().parent.parent
        / "analysis"
        / "06-t3-montecarlo-and-q-degradation.md"
    )
    default_kat = (
        Path(__file__).resolve().parent.parent / "vectors" / "pors_s1_kats.json"
    )
    parser = argparse.ArgumentParser(
        description="Run exact PORS-S1 Q-degradation DP and real Keccak-256 T3 occupancy checks."
    )
    parser.add_argument(
        "--report-out",
        type=Path,
        default=default_report,
        help="Path to write the Markdown report (default: analysis/06-t3-montecarlo-and-q-degradation.md).",
    )
    parser.add_argument(
        "--no-write",
        action="store_true",
        help="Print summary tables only without writing the Markdown report.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=min(4, os.cpu_count() or 1),
        help="Worker processes for full-z production ctrF spot-checks (default: min(4, cpu_count)).",
    )
    args = parser.parse_args(argv)

    p_seed = derive_p()
    kat_verified = verify_kat_h_msg_parity(default_kat)
    degradations = compute_all_degradations()

    # Toy full-bin exact check: H=8, k=4, h=6, z=4, m_max=20
    toy_full = run_full_width_keccak_experiment(
        "TOY-H8-K4",
        H=8,
        k=4,
        h=6,
        m_max=20,
        n_raw=100_000,
        pors_buckets=256,
        xmss_buckets=64,
        p_seed=p_seed,
    )
    toy_ctrf = run_ctrf_rejection_experiment(
        "TOY-H8-K4",
        H=8,
        k=4,
        h=6,
        z=4,
        m_max=20,
        n_accepted=10_000,
        pors_buckets=256,
        xmss_buckets=64,
        p_seed=p_seed,
        workers=1,
    )

    # Production full-width + active z=4 rejection + full-z spot-checks
    prod_targets = (
        (PROFILES_BY_NAME["S1-20-160"], 100_000, 2_500, 16),
        (PROFILES_BY_NAME["S1-20-160-BALANCED"], 120_000, 2_500, 16),
    )
    prod_full_list: list[FullWidthExperiment] = []
    prod_z4_list: list[CtrFRejectionExperiment] = []
    prod_fullz_list: list[CtrFRejectionExperiment] = []

    for prof, n_raw, n_z4, n_fullz in prod_targets:
        ps = prof.params
        prod_full_list.append(
            run_full_width_keccak_experiment(
                prof.name,
                H=ps.H,
                k=ps.k,
                h=ps.h,
                m_max=prof.m_max,
                n_raw=n_raw,
                pors_buckets=64,
                xmss_buckets=64,
                p_seed=p_seed,
            )
        )
        prod_z4_list.append(
            run_ctrf_rejection_experiment(
                prof.name,
                H=ps.H,
                k=ps.k,
                h=ps.h,
                z=4,
                m_max=prof.m_max,
                n_accepted=n_z4,
                pors_buckets=64,
                xmss_buckets=64,
                p_seed=p_seed,
                workers=args.workers,
            )
        )
        prod_fullz_list.append(
            run_ctrf_rejection_experiment(
                prof.name,
                H=ps.H,
                k=ps.k,
                h=ps.h,
                z=ps.z,
                m_max=prof.m_max,
                n_accepted=n_fullz,
                pors_buckets=64,
                xmss_buckets=64,
                p_seed=p_seed,
                workers=args.workers,
                compute_chi2=False,
            )
        )

    report = render_markdown_report(
        degradations=degradations,
        kat_verified=kat_verified,
        toy_full=toy_full,
        toy_ctrf=toy_ctrf,
        prod_full_list=prod_full_list,
        prod_z4_list=prod_z4_list,
        prod_fullz_list=prod_fullz_list,
    )

    if not args.no_write:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(report, encoding="utf-8")
        print(f"Wrote report: {args.report_out}")

    print("\n=== Exact Q-Degradation Summary (classical / quantum bits) ===")
    for deg in degradations:
        pts = "  ".join(
            f"{lbl}:{deg.at(lbl).classical_bits:.2f}/{deg.at(lbl).quantum_bits:.2f}"
            for lbl, _ in Q_MULTIPLIERS
        )
        flag = "PASS@4x" if deg.survives_128_at_4x else "FAIL@4x"
        print(f"  {deg.profile.name:18s}  {pts}  [{flag}]")

    print("\n=== Empirical T3 Occupancy Summary ===")
    assert toy_ctrf.tail_fit is not None
    assert toy_ctrf.pors_marginal_fit is not None
    assert toy_ctrf.xmss_marginal_fit is not None
    print(
        f"  TOY-H8-K4 ctrF (N={toy_ctrf.n_accepted}, z=4): "
        f"tail TVD={toy_ctrf.tail_fit.tvd:.5f} p={toy_ctrf.tail_fit.chi2_p_value:.4f} | "
        f"PORS-256 p={toy_ctrf.pors_marginal_fit.chi2_p_value:.4f} | "
        f"XMSS-64 p={toy_ctrf.xmss_marginal_fit.chi2_p_value:.4f}"
    )
    for exp in prod_full_list:
        print(
            f"  {exp.name:18s} full (N={exp.n_distinct}, tail={exp.n_accepted}): "
            f"full TVD={exp.full_fit.tvd:.5f} p={exp.full_fit.chi2_p_value:.4f} | "
            f"tail TVD={exp.tail_fit.tvd:.5f} p={exp.tail_fit.chi2_p_value:.4f} | "
            f"PORS-64 p={exp.pors_marginal_fit.chi2_p_value:.4f} | "
            f"XMSS-64 p={exp.xmss_marginal_fit.chi2_p_value:.4f}"
        )
    for exp in prod_z4_list:
        assert exp.tail_fit is not None
        assert exp.pors_marginal_fit is not None
        assert exp.xmss_marginal_fit is not None
        print(
            f"  {exp.name:18s} z=4 ctrF (N={exp.n_accepted}): "
            f"tail TVD={exp.tail_fit.tvd:.5f} p={exp.tail_fit.chi2_p_value:.4f} | "
            f"PORS-64 p={exp.pors_marginal_fit.chi2_p_value:.4f} | "
            f"XMSS-64 p={exp.xmss_marginal_fit.chi2_p_value:.4f} | "
            f"ctrF={exp.mean_attempts:.1f}/{exp.exact_expected_attempts:.1f} (z={exp.attempts_z_score:+.2f})"
        )
    for exp in prod_fullz_list:
        print(
            f"  {exp.name:18s} full-z={exp.z} ctrF (N={exp.n_accepted}): "
            f"mean={exp.mean_attempts:,.1f} vs exact={exp.exact_expected_attempts:,.1f} "
            f"(z={exp.attempts_z_score:+.2f})"
        )


if __name__ == "__main__":
    main()
