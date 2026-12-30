# SPDX-License-Identifier: MIT
"""Exact transaction cost and throughput arithmetic for PORS-S1 inputs."""

from dataclasses import dataclass
from fractions import Fraction

SIGNATURE_TOKENS_PER_BYTE = Fraction("3.98828")
KECCAK_PER_SECOND_PER_CORE = 4_350_000


def _nonnegative_int(value: int, name: str) -> None:
    if type(value) is not int:
        raise TypeError(f"{name} must be an integer")
    if value < 0:
        raise ValueError(f"{name} must be nonnegative")


def calldata_tokens(calldata: bytes) -> int:
    """Count EIP-7623 tokens in the actual transaction calldata."""
    return 4 * len(calldata) - 3 * calldata.count(b"\x00")


def modeled_tokens(signature_bytes: int) -> Fraction:
    """Return the PORS model for a 156-token header and two signatures."""
    _nonnegative_int(signature_bytes, "signature_bytes")
    return 156 + 2 * SIGNATURE_TOKENS_PER_BYTE * signature_bytes


@dataclass(frozen=True)
class PragueCost:
    tokens: int | Fraction
    execution_gas: int

    def __post_init__(self) -> None:
        if type(self.tokens) is not Fraction:
            _nonnegative_int(self.tokens, "tokens")
        elif self.tokens < 0:
            raise ValueError("tokens must be nonnegative")
        _nonnegative_int(self.execution_gas, "execution_gas")

    @property
    def execution_ceiling(self) -> int | Fraction:
        return 6 * self.tokens

    @property
    def execution_headroom(self) -> int | Fraction:
        return self.execution_ceiling - self.execution_gas

    @property
    def gas(self) -> int | Fraction:
        """Return EIP-7623 gas for a non-creation transaction."""
        return 21_000 + max(4 * self.tokens + self.execution_gas, 10 * self.tokens)

    def uniform_64_gas(self, calldata_bytes: int) -> int | Fraction:
        """Apply EIP-7976's uniform data floor and weighted standard branch."""
        _nonnegative_int(calldata_bytes, "calldata_bytes")
        if not calldata_bytes <= self.tokens <= 4 * calldata_bytes:
            raise ValueError("tokens must be consistent with calldata_bytes")
        return 21_000 + max(4 * self.tokens + self.execution_gas, 64 * calldata_bytes)


def gas_usd(
    gas: int | Fraction, gwei: int | Fraction = 3, usd_per_eth: int | Fraction = 3_000
) -> Fraction:
    """Convert gas to dollars using exact price inputs."""
    for name, value in (("gas", gas), ("gwei", gwei), ("usd_per_eth", usd_per_eth)):
        if type(value) not in (int, Fraction):
            raise TypeError(f"{name} must be an integer or Fraction")
        if value < 0:
            raise ValueError(f"{name} must be nonnegative")
    return Fraction(gas * gwei * usd_per_eth, 10**9)


def eip8141_floor(encoded_frame_bytes: int, *, protocol_proof_bytes: int = 0) -> int:
    """Compute the draft EIP-8141 floor over RLP-encoded frames.

    Count protocol proof bytes within the encoded frame total. Only proofs
    that qualify for the draft's 48-gas rate belong in protocol_proof_bytes.
    """
    _nonnegative_int(encoded_frame_bytes, "encoded_frame_bytes")
    _nonnegative_int(protocol_proof_bytes, "protocol_proof_bytes")
    if protocol_proof_bytes > encoded_frame_bytes:
        raise ValueError("protocol proof bytes exceed encoded frame bytes")
    return 9_000 + 64 * encoded_frame_bytes - 16 * protocol_proof_bytes


def eip8141_gas(
    encoded_frame_bytes: int,
    net_execution_gas: int,
    net_state_gas: int,
    *,
    protocol_proof_bytes: int = 0,
) -> int:
    """Settle draft EIP-8141 gas from net execution and state usage.

    The execution input includes the transaction and frame intrinsic charges
    and accounts for the capped storage refund. State usage includes refills.
    """
    _nonnegative_int(net_execution_gas, "net_execution_gas")
    _nonnegative_int(net_state_gas, "net_state_gas")
    floor = eip8141_floor(encoded_frame_bytes, protocol_proof_bytes=protocol_proof_bytes)
    return max(net_execution_gas, floor) + net_state_gas


def keccak_ms(hashes: int, cores: int = 1) -> Fraction:
    """Project keygen or signing time for a supplied Keccak count.

    The throughput assumption is 4.35 million Keccak calls per second per
    core with ideal scaling across the specified cores.
    """
    _nonnegative_int(hashes, "hashes")
    _nonnegative_int(cores, "cores")
    if not cores:
        raise ValueError("cores must be positive")
    return Fraction(1_000 * hashes, KECCAK_PER_SECOND_PER_CORE * cores)
