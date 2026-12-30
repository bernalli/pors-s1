#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exact arbitrary-precision DP and parameter verification for PORS-S1 v2 unified profiles.

All security bounds, Octopus tail probabilities, WOTS+C sum probabilities,
exhaustion probabilities, and compression counts use exact Python integers,
``fractions.Fraction``, and high-precision ``decimal.Decimal`` (zero floats in
any security or count calculation).
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from decimal import Decimal, localcontext
from fractions import Fraction
from math import comb, perm

from pors_s1_dp import (
    SIGNATURE_TOKENS_PER_BYTE,
    PragueCost,
    eip8141_floor,
    gas_usd,
    modeled_tokens,
)
from pors_s1_pareto_v2 import bound, trials_f
from pors_s1_security_dp import (
    L0_STARK_MAX_SLOTS,
    _log2,
    capped_sum_prob,
    digest_bits,
    l0_slots_capped,
    mixed_capped_sum_prob,
    octopus_tail,
    wotsc_sum_prob,
)

# Standard 2-of-4 CALL overhead: 52 B header + 6 B fixture payload.
CALL_HEADER_BYTES = 52
FIXTURE_PAYLOAD_BYTES = 6
CTR_W_SPACE = 1 << 24


def octopus_auth_closed_form(H: int, indices: list[int] | tuple[int, ...]) -> int:
    """Exact O(k) Octopus authentication-node count for strictly ascending indices.

    For sorted distinct leaves x_0 < x_1 < ... < x_{k-1} in a height-H tree:
        m_auth = H + 2 - 2k + sum_{i=0}^{k-2} bit_length(x_i ^ x_{i+1}).

    Each adjacent pair merges at height h_i = bit_length(x_i ^ x_{i+1}),
    eliminating 2 auth nodes at level h_i - 1 and 1 node on each of the
    H - h_i levels above it: total saved = sum_i (H - h_i + 2).
    Subtracting from k*H yields the closed form.
    """
    k = len(indices)
    if H < 1 or k < 1 or k > (1 << H):
        raise ValueError("invalid H or k")
    for i, x in enumerate(indices):
        if x < 0 or x >= (1 << H):
            raise ValueError("index out of range")
        if i > 0 and x <= indices[i - 1]:
            raise ValueError("indices must be strictly ascending")
    return H + 2 - 2 * k + sum((indices[i] ^ indices[i + 1]).bit_length() for i in range(k - 1))


@dataclass(frozen=True)
class UnifiedV2Profile:
    """Exact specification of a PORS-S1 v2 candidate profile."""

    name: str
    param_id: int
    n: int
    h_top: int
    h_bot: int
    q_max: int
    H: int
    k: int
    z: int
    m_max: int
    w: int
    L: int
    S: int
    track: str
    top_digit_cap: int | None = None
    short_chains: int = 0

    def __post_init__(self) -> None:
        if self.n not in (16, 20):
            raise ValueError("n must be 16 or 20")
        if self.h_top < 1 or self.h_bot < 0:
            raise ValueError("invalid tree heights")
        if self.w != 64:
            raise ValueError("only w=64 is supported by this verifier")
        if self.q_max < 1 or self.H < 1 or not (1 <= self.k <= (1 << self.H)):
            raise ValueError("invalid Q, H, or k")
        if self.z < 0 or self.m_max < 0:
            raise ValueError("invalid z or m_max")
        if not 0 <= self.short_chains <= self.L:
            raise ValueError("short_chains out of range")
        wots_bits = 6 * (self.L - self.short_chains) + 5 * self.short_chains
        if not (8 * self.n <= wots_bits <= 256):
            raise ValueError("L out of valid WOTS+C range")
        if not (32 * self.short_chains <= self.S <= 63 * self.L):
            raise ValueError("S out of valid WOTS+C range")
        if self.top_digit_cap is not None and not 0 <= self.top_digit_cap <= self.L:
            raise ValueError("top-digit cap out of range")
        if self.digest_bit_width() > 256:
            raise ValueError("D bit width exceeds 256 bits")

    @property
    def d(self) -> int:
        return 2 if self.h_bot > 0 else 1

    @property
    def h(self) -> int:
        return self.h_top + self.h_bot

    def digest_bit_width(self) -> int:
        return digest_bits(self.h, self.H, self.k, self.z)

    def max_sig_bytes(self, cache_t: int = 0) -> int:
        if not (0 <= cache_t <= self.h_top):
            raise ValueError("cache_t exceeds top tree height")
        return 20 + 3 * self.d + self.n * (self.k + self.m_max + self.d * self.L + self.h - cache_t)

    def l0_stark_slots_2block_mu(self) -> int:
        """Exact worst-case Keccak-f slots with 2-block mu (CALL <= 117 B and REKEY)."""
        return self._l0_stark_slots(2)

    def l0_stark_slots_for_action(self, opcode: int, data_len: int = 0) -> int:
        """Count slots for the signed message assembled by prepareAction in Solidity."""
        if not 0 <= data_len <= 0xFFFF or (opcode == 2 and data_len):
            raise ValueError("invalid action data length")
        # Chain and account precede the payload. CALL omits its wire length.
        payload = {1: 48, 2: 100, 3: 100 + 8 + 48, 4: 100 + 8 + 48}
        if opcode not in payload:
            raise ValueError("unsupported signed action")
        mu_bytes = 42 + self.n + 16 + 28 + payload[opcode] + data_len
        return self._l0_stark_slots(1 + mu_bytes // 136)

    def _skip_slots(self) -> int:
        cap = self.L if self.top_digit_cap is None else self.top_digit_cap
        return min(cap, self.S // 63)

    def _l0_stark_slots(self, mu_blocks: int) -> int:
        first = l0_slots_capped(
            self.n, self.h, self.k, self.L, self.S, self.m_max, self._skip_slots(),
            mu_blocks=mu_blocks,
        )
        if self.d == 1:
            return first
        extra_layer = (
            1
            + (63 * self.L - self.S)
            + self._skip_slots()
            + ((42 + self.n * self.L + 135) // 136)
        )
        return first + extra_layer

    def security_bits(self, multiple: int) -> tuple[Decimal, Decimal, Decimal]:
        """Return (capped_classical, capped_grover, uncapped_classical) at multiple * Q_max."""
        with localcontext() as ctx:
            ctx.prec = 55
            raw = bound(self.q_max * multiple, self.h, self.H, self.k)[1] + self.z
            cap_c = min(Decimal(8 * self.n), raw)
            return cap_c, cap_c / 2, raw

    def repeated_position_bits(self, r: int) -> tuple[Decimal, Decimal]:
        """Exact per-leaf conditional security (classical, Grover) at r invocations."""
        if r < 1:
            raise ValueError("r must be >= 1")
        leaves = 1 << self.H
        raw = self.z + _log2(Fraction(comb(leaves, self.k), comb(min(r * self.k, leaves), self.k)))
        with localcontext() as ctx:
            ctx.prec = 55
            cap_c = min(Decimal(8 * self.n), raw)
            return cap_c, cap_c / 2

    def expected_ctr_f(self) -> Fraction:
        return trials_f(self.H, self.k, self.m_max, self.z)

    def expected_m_given_cap(self) -> Fraction:
        return octopus_tail(self.H, self.k, self.m_max, self.z)[1]

    def octopus_pass_prob(self) -> Fraction:
        return octopus_tail(self.H, self.k, self.m_max, self.z)[0]

    def wots_accept_prob(self) -> Fraction:
        if self.short_chains > 0:
            radices = (self.w,) * (self.L - self.short_chains) + (self.w // 2,) * self.short_chains
            eff_s = self.S - (self.w // 2) * self.short_chains
            return mixed_capped_sum_prob(radices, eff_s, self.top_digit_cap)
        if self.top_digit_cap is None:
            return wotsc_sum_prob(self.w, self.L, self.S)
        return capped_sum_prob(self.w, self.L, self.S, self.top_digit_cap)

    def expected_ctr_w(self) -> Fraction:
        return 1 / self.wots_accept_prob()

    def expected_sign_hashes(self) -> Fraction:
        """PORS tree build plus grinding at one hash per trial."""
        return self.pors_tree_hashes() + self.expected_ctr_f() + self.d * self.expected_ctr_w()

    def ctr_w_exhaustion_probability(self) -> Decimal:
        """Geometric exhaustion probability evaluated at 55-digit precision."""
        p = self.wots_accept_prob()
        with localcontext() as ctx:
            ctx.prec = 55
            return (1 - Decimal(p.numerator) / Decimal(p.denominator)) ** CTR_W_SPACE

    def ctr_w_exhaustion_upper_bound(self) -> Decimal:
        """Exact upper bound on Pr[ctrW exhausts 2^24 trials] = (1 - p)^(2^24) <= exp(-2^24 * p)."""
        p = self.wots_accept_prob()
        with localcontext() as ctx:
            ctx.prec = 55
            # Exact via Decimal exp(-2^24 * p), since (1 - p)^N <= exp(-N * p).
            p_dec = Decimal(p.numerator) / Decimal(p.denominator)
            return (-Decimal(CTR_W_SPACE) * p_dec).exp()

    def keygen_keccak_perms(self) -> int:
        """Exact Keccak-f permutations for top-tree keygen (d=1 or d=2)."""
        pk_blocks = (42 + self.n * self.L + 135) // 136
        per_leaf = self.L * (1 + 63) - 32 * self.short_chains + pk_blocks
        leaves = 1 << self.h_top
        return leaves * per_leaf + (leaves - 1)

    def keygen_sha256_v2_blocks(self) -> int:
        """Exact single-block SHA-256 v2 compressions for top-tree keygen (incl. B0)."""
        pk_blocks = (3 + 5 * self.L + 3 + 15) // 16
        per_leaf = self.L * 64 - 32 * self.short_chains + pk_blocks
        leaves = 1 << self.h_top
        return 1 + leaves * per_leaf + (leaves - 1)

    def bottom_rebuild_sha256_v2_blocks(self) -> int:
        if self.h_bot == 0:
            return 0
        pk_blocks = (3 + 5 * self.L + 3 + 15) // 16
        per_leaf = self.L * 64 - 32 * self.short_chains + pk_blocks
        leaves = 1 << self.h_bot
        return leaves * per_leaf + (leaves - 1)

    def pors_tree_hashes(self) -> int:
        leaves = 1 << self.H
        if self.param_id == 8 and self.h_bot == 0:
            # Keccak SK_PORS_BATCH (0x14) derives up to six secrets per hash.
            return (leaves + 5) // 6 + 2 * leaves - 1
        return 3 * leaves - 1

    def top_cache_bytes(self) -> int:
        """Bytes to store all internal + leaf nodes of the top tree (excluding root)."""
        return ((1 << (self.h_top + 1)) - 2) * self.n

    def modeled_evm_execution(self, cache_t: int = 0) -> int:
        """SPEC verifier execution model + cache copy overhead."""
        verif_perms = self.l0_stark_slots_2block_mu() - self.d * self._skip_slots()
        return 15_000 + 192 * verif_perms + (2_700 - 180 * cache_t if cache_t else 0)

    def modeled_evm_gas(self, cache_t: int = 0) -> PragueCost:
        return PragueCost(
            modeled_tokens(self.max_sig_bytes(cache_t)),
            self.modeled_evm_execution(cache_t),
        )

    def modeled_evm_avg_gas(self, cache_t: int = 0) -> Decimal:
        """Expected 2-of-4 CALL floor gas using exact E[m | m <= m_max]."""
        em = self.expected_m_given_cap()
        avg_sig = Decimal(self.max_sig_bytes(cache_t)) - Decimal(self.n) * (
            Decimal(self.m_max) - Decimal(em.numerator) / Decimal(em.denominator)
        )
        # Same token density as pors_s1_dp.modeled_tokens: 156 header + 2 * 3.98828 * sig_bytes.
        tokens = Decimal(156) + Decimal(2) * avg_sig * (
            Decimal(SIGNATURE_TOKENS_PER_BYTE.numerator)
            / Decimal(SIGNATURE_TOKENS_PER_BYTE.denominator)
        )
        floor_gas = Decimal(21_000) + Decimal(10) * tokens
        exec_gas = Decimal(21_000) + Decimal(4) * tokens + Decimal(self.modeled_evm_execution(cache_t))
        return max(floor_gas, exec_gas)

    def composition_soundness_checks(self) -> dict[str, bool]:
        """Machine-checkable structural invariants for d=1 and d=2 composition."""
        distinct_prob = Fraction(perm(1 << self.H, self.k), 1 << (self.H * self.k))
        return {
            "digest_fits_256_bits": self.digest_bit_width() <= 256,
            "leaf_slice_disjoint_from_z_and_indices": (
                self.z + self.k * self.H + self.h <= 256
            ),
            "instance_encoding_injective_u32": self.h <= 32,
            "distinct_index_prob_positive": distinct_prob > 0,
            "wots_constant_sum_nontrivial": self.wots_accept_prob() > 0,
            "wots_digest_entropy_at_least_8n": (
                6 * (self.L - self.short_chains) + 5 * self.short_chains >= 8 * self.n
            ),
            "ctr_w_exhaustion_below_1e_minus_8": self.ctr_w_exhaustion_upper_bound() < Decimal("1e-8"),
            "security_1x_meets_160": self.security_bits(1)[0] >= Decimal(160),
            "security_4x_meets_152_5": self.security_bits(4)[0] >= Decimal("152.5"),
            "security_8x_meets_147_5": self.security_bits(8)[0] >= Decimal("147.5"),
        }


# Baselines from main + Unified v2 candidates.
PROFILES_V2: tuple[UnifiedV2Profile, ...] = (
    # Baselines
    UnifiedV2Profile(
        name="S1-20-160 (v1 base)",
        param_id=1,
        n=20,
        h_top=15,
        h_bot=0,
        q_max=2048,
        H=16,
        k=12,
        z=14,
        m_max=131,
        w=64,
        L=27,
        S=1210,
        track="baseline-evm",
    ),
    UnifiedV2Profile(
        name="S1-20-160-STARK (v1 id4)",
        param_id=4,
        n=20,
        h_top=15,
        h_bot=0,
        q_max=2048,
        H=16,
        k=12,
        z=14,
        m_max=131,
        w=64,
        L=27,
        S=1243,
        track="baseline-stark",
    ),
    UnifiedV2Profile(
        name="S1-20-160 m125",
        param_id=1,
        n=20,
        h_top=15,
        h_bot=0,
        q_max=2048,
        H=16,
        k=12,
        z=14,
        m_max=125,
        w=64,
        L=27,
        S=1210,
        track="baseline-m125",
    ),
    UnifiedV2Profile(
        name="S1-20-160-D2 (main offchain)",
        param_id=8,
        n=20,
        h_top=12,
        h_bot=8,
        q_max=65536,
        H=16,
        k=12,
        z=14,
        m_max=131,
        w=64,
        L=27,
        S=1210,
        track="baseline-offchain-d2",
    ),
    # Iteration 1-4 EVM + L0 STARK mobile-feasible v2 candidates
    UnifiedV2Profile(
        name="V2-Iter1-H17-k12-m121",
        param_id=8,
        n=20,
        h_top=15,
        h_bot=0,
        q_max=2048,
        H=17,
        k=12,
        z=2,
        m_max=121,
        w=64,
        L=27,
        S=1233,
        track="candidate-evm-iter",
    ),
    UnifiedV2Profile(
        name="V2-Iter2-H18-k11-m122",
        param_id=8,
        n=20,
        h_top=15,
        h_bot=0,
        q_max=2048,
        H=18,
        k=11,
        z=2,
        m_max=122,
        w=64,
        L=27,
        S=1232,
        track="candidate-evm-iter",
    ),
    UnifiedV2Profile(
        name="S1-20-160-V2",
        param_id=8,
        n=20,
        h_top=15,
        h_bot=0,
        q_max=2048,
        H=18,
        k=11,
        z=2,
        m_max=121,
        w=64,
        L=27,
        S=1215,
        track="unified-evm-core",
        top_digit_cap=3,
        short_chains=2,
    ),
    UnifiedV2Profile(
        name="V2-StopProbe-H18-k11-m120",
        param_id=8,
        n=20,
        h_top=15,
        h_bot=0,
        q_max=2048,
        H=18,
        k=11,
        z=2,
        m_max=120,
        w=64,
        L=27,
        S=1230,
        track="stop-probe-evm",
    ),
    UnifiedV2Profile(
        name="V2-StopProbe-H19-k10-m121",
        param_id=8,
        n=20,
        h_top=15,
        h_bot=0,
        q_max=2048,
        H=19,
        k=10,
        z=3,
        m_max=121,
        w=64,
        L=27,
        S=1229,
        track="stop-probe-evm",
    ),
    # Unified Off-Chain High-Budget d=2 v2 profiles (mixed-radix 25x64 + 2x32, modal packed S=882 / eff 818)
    UnifiedV2Profile(
        name="S1-20-160-V2-D2",
        param_id=9,
        n=20,
        h_top=14,
        h_bot=6,
        q_max=65536,
        H=15,
        k=15,
        z=4,
        m_max=130,
        w=64,
        L=27,
        S=882,
        track="unified-offchain-d2",
        short_chains=2,
    ),
    UnifiedV2Profile(
        name="S1-20-160-V2-D2C",
        param_id=10,
        n=20,
        h_top=13,
        h_bot=7,
        q_max=65536,
        H=16,
        k=13,
        z=6,
        m_max=129,
        w=64,
        L=27,
        S=882,
        track="unified-offchain-d2-compact",
        short_chains=2,
    ),
)


def summarize_profile(p: UnifiedV2Profile) -> dict:
    c1, q1, r1 = p.security_bits(1)
    c2, q2, _ = p.security_bits(2)
    c4, q4, _ = p.security_bits(4)
    c8, q8, _ = p.security_bits(8)
    g0 = p.modeled_evm_gas(0)
    g8 = p.modeled_evm_gas(8) if p.h_top >= 8 else None
    t0_bytes = CALL_HEADER_BYTES + FIXTURE_PAYLOAD_BYTES + 2 * p.max_sig_bytes(0)
    t8_bytes = (
        CALL_HEADER_BYTES + FIXTURE_PAYLOAD_BYTES + 2 * p.max_sig_bytes(8)
        if p.h_top >= 8
        else None
    )
    return {
        "name": p.name,
        "param_id": p.param_id,
        "track": p.track,
        "d": p.d,
        "h_top": p.h_top,
        "h_bot": p.h_bot,
        "q_max": p.q_max,
        "H": p.H,
        "k": p.k,
        "z": p.z,
        "m_max": p.m_max,
        "L": p.L,
        "S": p.S,
        "top_digit_cap": p.top_digit_cap,
        "short_chains": p.short_chains,
        "digest_bits": p.digest_bit_width(),
        "max_sig_bytes_t0": p.max_sig_bytes(0),
        "max_sig_bytes_t8": p.max_sig_bytes(8) if p.h_top >= 8 else None,
        "l0_stark_slots_2block_mu": p.l0_stark_slots_2block_mu(),
        "fits_2_14_stark": p.l0_stark_slots_2block_mu() <= L0_STARK_MAX_SLOTS,
        "security_1x": f"{c1:.2f}/{q1:.2f} (raw {r1:.2f})",
        "security_2x": f"{c2:.2f}/{q2:.2f}",
        "security_4x": f"{c4:.2f}/{q4:.2f}",
        "security_8x": f"{c8:.2f}/{q8:.2f}",
        "repeated_r": {
            str(r): f"{p.repeated_position_bits(r)[0]:.2f}/{p.repeated_position_bits(r)[1]:.2f}"
            for r in (1, 2, 4, 8, 16)
        },
        "expected_m_given_cap": f"{Decimal(p.expected_m_given_cap().numerator) / Decimal(p.expected_m_given_cap().denominator):.4f}",
        "expected_ctr_f": int(p.expected_ctr_f()),
        "expected_ctr_w": int(p.expected_ctr_w()),
        "expected_sign_hashes": int(p.expected_sign_hashes()) if p.top_digit_cap is not None else None,
        "ctr_w_exhaustion_probability": f"{p.ctr_w_exhaustion_probability():.3e}",
        "ctr_w_exhaustion_ub": f"{p.ctr_w_exhaustion_upper_bound():.3e}",
        "keygen_keccak_perms": p.keygen_keccak_perms(),
        "keygen_sha256_v2_blocks": p.keygen_sha256_v2_blocks(),
        "bottom_rebuild_sha256_v2_blocks": p.bottom_rebuild_sha256_v2_blocks(),
        "pors_tree_hashes": p.pors_tree_hashes(),
        "top_cache_bytes": p.top_cache_bytes(),
        "modeled_evm_t0_gas": int(g0.gas),
        "modeled_evm_t0_usd": f"{gas_usd(g0.gas):.4f}",
        "modeled_evm_t0_eip7976_gas": 21_000 + 64 * t0_bytes,
        "modeled_evm_t0_eip8141_gas": eip8141_floor(t0_bytes),
        "modeled_evm_t8_cap_gas": int(g8.gas) if g8 else None,
        "modeled_evm_t8_avg_gas": int(p.modeled_evm_avg_gas(8)) if g8 else None,
        "modeled_evm_t8_usd": f"{gas_usd(g8.gas):.4f}" if g8 else None,
        "modeled_evm_t8_headroom": int(g8.execution_headroom) if g8 else None,
        "modeled_evm_t8_eip7976_gas": (21_000 + 64 * t8_bytes) if t8_bytes else None,
        "modeled_evm_t8_eip8141_gas": eip8141_floor(t8_bytes) if t8_bytes else None,
        "soundness_checks": p.composition_soundness_checks(),
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Output full JSON report")
    args = parser.parse_args(argv)
    rows = [summarize_profile(p) for p in PROFILES_V2]
    if args.json:
        print(json.dumps(rows, indent=2))
        return
    print(
        f"{'Profile':<28} {'d':>1} {'h':>5} {'H/k/z/m/S':<17} {'B_sig':>5} "
        f"{'Slots':>5} {'t0_gas':>7} {'t8_cap':>7} {'t8_avg':>7} {'E[F]':>9} {'E[W]':>9} "
        f"{'4xQ':>6} {'8xQ':>6}"
    )
    for r in rows:
        h_str = f"{r['h_top']}+{r['h_bot']}" if r["h_bot"] else f"{r['h_top']}"
        shape = f"{r['H']}/{r['k']}/{r['z']}/{r['m_max']}/{r['S']}"
        t8c = str(r["modeled_evm_t8_cap_gas"]) if r["modeled_evm_t8_cap_gas"] else "-"
        t8a = str(r["modeled_evm_t8_avg_gas"]) if r["modeled_evm_t8_avg_gas"] else "-"
        s4 = r["security_4x"].split("/")[0]
        s8 = r["security_8x"].split("/")[0]
        print(
            f"{r['name']:<28} {r['d']:1d} {h_str:>5} {shape:<17} {r['max_sig_bytes_t0']:5d} "
            f"{r['l0_stark_slots_2block_mu']:5d} {r['modeled_evm_t0_gas']:7d} "
            f"{t8c:>7} {t8a:>7} {r['expected_ctr_f']:9d} {r['expected_ctr_w']:9d} "
            f"{s4:>6} {s8:>6}"
        )


if __name__ == "__main__":
    main()
