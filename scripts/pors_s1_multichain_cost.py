#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Price published PORS-S1 workloads and configurable EVM fee scenarios offline."""

import argparse
import json
from dataclasses import asdict, dataclass, replace
from decimal import Decimal, localcontext
from fractions import Fraction
from math import ceil

BASE_GAS = 21_000
GWEI_PER_ETH = 10**9
HEADER_BYTES = 63
HEADER_TOKENS = 156
SIGNATURE_TOKENS_PER_BYTE = Fraction("3.98828")
REKEY_BYTES = 100
REKEY_ZEROS = 11
ROOT_SLOT_BYTES = 20
ACTIVATION_GAS = {4: 10_000, 6: 26_000, 8: 95_000}
MAX_INPUT = 10**18

BENCHMARKS = "BENCHMARKS.md"
PARETO = "PARETO_VERIFIED.md"
BUDGETS = "analysis/06-t3-montecarlo-and-q-degradation.md"
CACHE_DESIGN = "analysis/07-eip7623-calldata-compression-brief.md"
REKEY_DESIGN = "analysis/09-auto-rekey-and-device-bound-fastlane.md"
V2_RESULTS = "analysis/10-pareto-v2-optimization-results.md"
SPEC = "SPEC.md"
SOURCES = (
    BENCHMARKS,
    PARETO,
    BUDGETS,
    CACHE_DESIGN,
    REKEY_DESIGN,
    V2_RESULTS,
    SPEC,
    "README.md",
)

NOTES = (
    (
        "Ethereum uses 21,000 + max(4T + E, 10T), with T = 4 × calldata bytes "
        "− 3 × zero bytes and E equal to net execution gas. The floor binds at E ≤ 6T."
    ),
    (
        "The published EVM measurements come from local Prague/Osaka benchmarks. "
        "The 1-signature fast lane uses a separate account. PORS-S1 CALL requires two signatures."
    ),
    (
        "The v1 cap model uses a 63-byte, 156-token header and 3.98828 tokens per signature byte. "
        "The v2 fixtures have measured signed bytes and estimated execution. The signature "
        "column shows each profile's maximum size before caching."
    ),
    (
        "Fee rates, ETH/USD, data ratios, L2 gas schedules and calldata caps are scenario assumptions. "
        "No L2 receipt was measured. L2 presets default to standard gas. Use --l2-eip7623 for "
        "chains that charge the calldata floor. "
        "L2 adds a blob or posting fee proxy equal to calldata bytes × data ratio × data price. "
        "The proxy excludes envelope and chain-specific overheads and operator fees. The cap checks raw calldata."
    ),
    (
        "Auto-Rekey 0x03 adds the published 100 bytes and 367 tokens to a CALL with 20-byte roots. "
        "S1-16-128 pads each 16-byte root with four zero bytes, so it adds 319 tokens. "
        "One CALL consumes one signing slot per active key. Amortization uses Q_max or the 75% trigger."
    ),
    (
        "Cache setup uses the published estimate 53,000 + 216 × cache bytes plus activation execution. "
        "Activation intrinsic gas and calldata are outside that estimate. The L2 data proxy prices "
        "the deployed cache bytes. Cache comparisons use analysis 10's execution estimates for both "
        "paths. Breakeven is ceil(setup fee / fee saved per CALL), per chain per key generation. "
        "A count above Q_max cannot be reached by one signing pair before a rekey clears the cache."
    ),
    (
        "Baseline lower bounds use the same modeled header and two all-nonzero payloads with zero verifier execution. "
        "The published direct-approval totals are modeled from measured verifier execution and "
        "use a separate layout."
    ),
)

# Cap sizes, original execution estimates, Q_max, node widths and analysis 10 verifier counts.
V1_PROFILES = (
    ("S1-20-160", 3_723, 15_000 + 192 * 669, 2_048, 20, 669),
    ("S1-20-134", 3_183, 136_728, 4_096, 20, 640),
    ("S1-16-128", 2_471, 116_568, 4_096, 16, 533),
)

# Analysis 10's Q_max, signed fixture bytes, zero counts and cap-model E at depths 0, 4, 6 and 8.
V2_FIXTURES = (
    (
        "EVM v2",
        3_483,
        2_048,
        20,
        (
            (7_004, 59, 137_112),
            (6_844, 59, 139_092),
            (6_764, 59, 138_732),
            (6_684, 59, 138_372),
        ),
    ),
    (
        "compact v2",
        2_215,
        4_096,
        16,
        (
            (4_440, 47, 106_776),
            (4_312, 47, 108_756),
            (4_248, 47, 108_396),
            (4_184, 46, 108_036),
        ),
    ),
)

BASELINES = (
    ("SLH-DSA-SHA2-128s", "signature", 7_856, 1_987_058, PARETO),
    ("ML-DSA-65", "signature", 3_309, 12_308_082, PARETO),
    ("ML-DSA-65", "public key + signature", 1_952 + 3_309, None, "FIPS 204, Table 2"),
    ("Falcon-512", "signature, Round-3 KAT 0", 666, 1_734_636, PARETO),
    ("leanSPHINCS-160", "signature", 6_772, 565_960, PARETO),
)


def calldata_tokens(total_bytes: int, zero_bytes: int) -> int:
    if not 0 <= zero_bytes <= total_bytes:
        raise ValueError("zero bytes must lie between 0 and total calldata bytes")
    return 4 * total_bytes - 3 * zero_bytes


def eip7623_gas(tokens: int | Fraction, execution_gas: int) -> int | Fraction:
    return BASE_GAS + max(4 * tokens + execution_gas, 10 * tokens)


@dataclass(frozen=True)
class Transaction:
    calldata_bytes: int
    tokens: int | Fraction
    execution_gas: int
    zero_bytes: int | None = None

    @classmethod
    def counted(cls, total_bytes: int, zero_bytes: int, execution_gas: int):
        return cls(
            total_bytes,
            calldata_tokens(total_bytes, zero_bytes),
            execution_gas,
            zero_bytes,
        )

    @property
    def standard_gas(self):
        return BASE_GAS + 4 * self.tokens + self.execution_gas

    @property
    def prague_gas(self):
        return eip7623_gas(self.tokens, self.execution_gas)


def packed_call(signature_bytes: int, execution_gas: int) -> Transaction:
    return Transaction(
        HEADER_BYTES + 2 * signature_bytes,
        HEADER_TOKENS + 2 * signature_bytes * SIGNATURE_TOKENS_PER_BYTE,
        execution_gas,
    )


@dataclass(frozen=True)
class FeePreset:
    name: str
    execution_gwei: Fraction
    data_kind: str | None = None
    data_gwei_per_byte: Fraction = Fraction(0)
    data_ratio: Fraction = Fraction(1)
    calldata_limit_bytes: int | None = None
    eip7623: bool = True

    def data_fee(self, calldata_bytes):
        return calldata_bytes * self.data_ratio * self.data_gwei_per_byte

    def quote(self, tx, eth_usd):
        limit = self.calldata_limit_bytes
        fits = limit is None or tx.calldata_bytes <= limit
        gas = tx.prague_gas if self.eip7623 else tx.standard_gas
        execution = gas * self.execution_gwei
        data = self.data_fee(tx.calldata_bytes)
        total = execution + data if fits else None
        eth = total / GWEI_PER_ETH if fits else None
        return {
            "fits_calldata_limit": fits,
            "execution_gas_charged": gas,
            "execution_gwei": execution,
            "data_gwei": data,
            "total_gwei": total,
            "total_eth": eth,
            "total_usd": eth * eth_usd if fits else None,
        }


L2_PRESETS = {
    "base": FeePreset(
        "Base",
        Fraction("0.005"),
        "blob",
        Fraction("0.04"),
        Fraction("0.8"),
        eip7623=False,
    ),
    "op": FeePreset(
        "OP Mainnet",
        Fraction("0.01"),
        "blob",
        Fraction("0.04"),
        Fraction("0.8"),
        eip7623=False,
    ),
    "arbitrum": FeePreset(
        "Arbitrum Nitro",
        Fraction("0.01"),
        "poster",
        Fraction("0.04"),
        Fraction("0.8"),
        95_000,
        eip7623=False,
    ),
    "linea": FeePreset(
        "Linea",
        Fraction("0.05"),
        "posting",
        Fraction("0.04"),
        Fraction("0.8"),
        60_000,
        eip7623=False,
    ),
}


def fee_presets(args):
    chains = args.chain or ("ethereum", *L2_PRESETS)
    if "ethereum" in chains:
        for rate in dict.fromkeys(args.l1_gwei or map(Fraction, ("0.5", "3", "20"))):
            yield FeePreset(f"Ethereum {decimal_text(rate)} gwei", rate)
    overrides = {
        key: value
        for key, value in {
            "execution_gwei": args.l2_execution_gwei,
            "data_gwei_per_byte": args.l2_data_gwei_per_byte,
            "data_ratio": args.l2_data_ratio,
        }.items()
        if value is not None
    }
    for key in dict.fromkeys(chains):
        if key in L2_PRESETS:
            yield replace(L2_PRESETS[key], eip7623=args.l2_eip7623, **overrides)


def transaction_row(tx, presets, eth_usd):
    return {
        **asdict(tx),
        "standard_gas": tx.standard_gas,
        "floor_gas": BASE_GAS + 10 * tx.tokens,
        "prague_gas": tx.prague_gas,
        "floor_binds": tx.execution_gas <= 6 * tx.tokens,
        "fees": {preset.name: preset.quote(tx, eth_usd) for preset in presets},
    }


def cache_row(call, depth, width, uncached_tx, cached_tx, presets, eth_usd):
    cache_bytes = 4 * 2**depth * width
    deployment = 53_000 + 216 * cache_bytes
    activation = ACTIVATION_GAS[depth]
    row = transaction_row(cached_tx, presets, eth_usd)
    breakeven = {}
    for preset in presets:
        original = preset.quote(uncached_tx, eth_usd)["total_gwei"]
        cached = row["fees"][preset.name]["total_gwei"]
        saving = (
            original - cached if original is not None and cached is not None else None
        )
        setup = (deployment + activation) * preset.execution_gwei + preset.data_fee(
            cache_bytes
        )
        count = ceil(setup / saving) if saving is not None and saving > 0 else None
        breakeven[preset.name] = {
            "setup_gwei": setup,
            "saving_gwei_per_call": saving,
            "transactions": count,
            "within_q_max": count <= call["q_max"] if count is not None else None,
        }
    return {
        "workload": call["workload"],
        "evidence": call["evidence"] + ", estimated cache setup",
        "depth": depth,
        "cache_bytes": cache_bytes,
        "deployment_gas_estimate": deployment,
        "activation_execution_gas_estimate": activation,
        "uncached_execution_gas": uncached_tx.execution_gas,
        "uncached_prague_gas": uncached_tx.prague_gas,
        "prague_gas_saved_per_call": uncached_tx.prague_gas - cached_tx.prague_gas,
        "breakeven": breakeven,
        **row,
    }


def rekey_row(call, tx, width, extra_execution, presets, eth_usd):
    # Roots occupy 20 wire bytes, and the account requires zero padding after shorter ones.
    added_zeros = REKEY_ZEROS + 4 * (ROOT_SLOT_BYTES - width)
    added_tokens = calldata_tokens(REKEY_BYTES, added_zeros)
    rekey = Transaction(
        tx.calldata_bytes + REKEY_BYTES,
        tx.tokens + added_tokens,
        tx.execution_gas + extra_execution,
    )
    q_max = call["q_max"]
    trigger = q_max * 3 // 4
    row = transaction_row(rekey, presets, eth_usd)
    delta = rekey.prague_gas - tx.prague_gas
    for name, fee in row["fees"].items():
        original = call["fees"][name]["total_gwei"]
        new = fee["total_gwei"]
        extra = new - original if new is not None and original is not None else None
        fee.update(
            {
                "incremental_gwei": extra,
                "incremental_gwei_per_call_at_q_max": extra / q_max
                if extra is not None
                else None,
                "incremental_gwei_per_call_at_trigger": extra / trigger
                if extra is not None
                else None,
            }
        )
    return {
        "workload": call["workload"],
        "operation": "Auto-Rekey 0x03",
        "evidence": "design estimate",
        "q_max": q_max,
        "trigger_transactions": trigger,
        "added_zero_bytes": added_zeros,
        "added_tokens": added_tokens,
        "incremental_prague_gas": delta,
        "incremental_prague_gas_per_call_at_q_max": Fraction(delta, q_max),
        "incremental_prague_gas_per_call_at_trigger": Fraction(delta, trigger),
        **row,
    }


def baseline_rows(presets, eth_usd):
    for name, payload, size, published_gas, source in BASELINES:
        header_zeros = (4 * HEADER_BYTES - HEADER_TOKENS) // 3
        tx = Transaction.counted(HEADER_BYTES + 2 * size, header_zeros, 0)
        yield {
            "scheme": name,
            "payload": payload,
            "bytes_per_payload": size,
            "source": source,
            "published_direct_approval_prague_gas": published_gas,
            "calldata_only_lower_bound": transaction_row(tx, presets, eth_usd),
        }


def build_report(args):
    presets = tuple(fee_presets(args))
    eth_usd = args.eth_usd

    def call_row(name, size, tx, evidence, sources, q_max=None):
        row = {
            "workload": name,
            "signature_bytes": size,
            "evidence": evidence,
            "sources": sources,
            "q_max": q_max,
            **transaction_row(tx, presets, eth_usd),
        }
        calls.append(row)
        return row

    calls = []
    rekeys = []
    caches = []
    call_row(
        "1-sig fast lane",
        926,
        Transaction.counted(1_156, 201, 46_192),
        "published EVM measurement",
        (REKEY_DESIGN, "README.md"),
    )
    call_row(
        "S1-20-160 2-of-4 CALL fixture",
        3_723,
        Transaction.counted(7_484, 41, 150_393),
        "published EVM measurement",
        (BENCHMARKS,),
    )
    if args.calldata_bytes is not None:
        tx = Transaction.counted(
            args.calldata_bytes, args.zero_bytes, args.execution_gas
        )
        call_row("Custom transaction", None, tx, "user-supplied", ())

    for name, size, execution, q_max, width, cache_keccaks in V1_PROFILES:
        tx = packed_call(size, execution)
        call = call_row(
            f"{name} 2-of-4 CALL cap",
            size,
            tx,
            "modeled cap",
            (BENCHMARKS, PARETO, BUDGETS, REKEY_DESIGN, V2_RESULTS),
            q_max,
        )
        rekeys.append(
            rekey_row(call, tx, width, args.rekey_extra_execution_gas, presets, eth_usd)
        )
        uncached = packed_call(size, 15_000 + 192 * cache_keccaks)
        for depth in ACTIVATION_GAS:
            cached = packed_call(
                size - width * depth, uncached.execution_gas + 2_700 - 180 * depth
            )
            caches.append(cache_row(call, depth, width, uncached, cached, presets, eth_usd))

    for name, size, q_max, width, (counts, *cached) in V2_FIXTURES:
        uncached = Transaction.counted(*counts)
        call = call_row(
            f"{name} 2-of-4 CALL fixture",
            size,
            uncached,
            "measured signed bytes, modeled execution",
            (V2_RESULTS,),
            q_max,
        )
        for depth, counts in zip(ACTIVATION_GAS, cached, strict=True):
            caches.append(
                cache_row(
                    call, depth, width, uncached, Transaction.counted(*counts), presets, eth_usd
                )
            )

    return {
        "fee_input_evidence": "scenario assumptions, not on-chain receipts",
        "eth_usd_assumption": eth_usd,
        "fee_presets": [asdict(preset) for preset in presets],
        "transactions": calls,
        "auto_rekey_assumptions": {
            "source": REKEY_DESIGN,
            "root_bytes": ROOT_SLOT_BYTES,
            "added_bytes": REKEY_BYTES,
            "added_zero_bytes": REKEY_ZEROS,
            "added_tokens": calldata_tokens(REKEY_BYTES, REKEY_ZEROS),
            "added_execution_gas": args.rekey_extra_execution_gas,
        },
        "auto_rekey": rekeys,
        "cache_sources": [CACHE_DESIGN, V2_RESULTS],
        "cache": caches,
        "baselines": list(baseline_rows(presets, eth_usd)),
        "notes": NOTES,
    }


def decimal_text(value, places=None):
    if value is None:
        return "—"
    if isinstance(value, Fraction):
        with localcontext() as context:
            context.prec = max(36, len(str(abs(value.numerator))) + (places or 0))
            value = Decimal(value.numerator) / Decimal(value.denominator)
    if places is not None:
        return f"{value:.{places}f}"
    whole, dot, fractional = (
        format(value, "f").partition(".")
        if isinstance(value, Decimal)
        else (str(value), "", "")
    )
    fractional = fractional.rstrip("0")
    return whole + dot + fractional if fractional else whole


def json_fraction(value):
    if isinstance(value, Fraction):
        return value.numerator if value.denominator == 1 else decimal_text(value)
    raise TypeError(f"Cannot serialize {type(value).__name__}")


def md_table(headers, rows):
    def line(items):
        return "| " + " | ".join(str(item) for item in items) + " |"

    return "\n".join(
        [line(headers), line(["---"] * len(headers)), *(line(row) for row in rows)]
    )


def usd_cells(row, names):
    for name in names:
        quote = row["fees"][name]
        yield (
            decimal_text(quote["total_usd"], 8)
            if quote["fits_calldata_limit"]
            else "Over cap"
        )


def breakeven_cell(quote):
    count = decimal_text(quote["transactions"])
    return f"{count} (> Q_max)" if quote["within_q_max"] is False else count


def render_markdown(report):
    presets = report["fee_presets"]
    names = [preset["name"] for preset in presets]
    transactions = report["transactions"]
    rekeys = report["auto_rekey"]
    sections = [
        "# PORS-S1 multichain cost model",
        (
            f"Fee scenarios assume ${decimal_text(report['eth_usd_assumption'])} per ETH. "
            "Fee rates, data ratios, L2 gas schedules and caps below are scenario assumptions, "
            "not on-chain receipts."
        ),
        md_table(
            [
                "Preset",
                "Gas schedule",
                "Gwei/gas",
                "Data proxy",
                "Gwei/billed B",
                "Billed/raw B",
                "Cap B",
            ],
            (
                [
                    p["name"],
                    "EIP-7623" if p["eip7623"] else "Standard",
                    decimal_text(p["execution_gwei"]),
                    p["data_kind"] or "—",
                    decimal_text(p["data_gwei_per_byte"]),
                    decimal_text(p["data_ratio"]),
                    decimal_text(p["calldata_limit_bytes"]),
                ]
                for p in presets
            ),
        ),
        "## CALL and fast-lane costs",
        md_table(
            [
                "Workload",
                "Evidence",
                "B/sig",
                "Calldata B",
                "Zeros",
                "T",
                "E",
                "L1 gas",
                "Binding term",
            ],
            (
                [
                    r["workload"],
                    r["evidence"],
                    decimal_text(r["signature_bytes"]),
                    r["calldata_bytes"],
                    decimal_text(r["zero_bytes"]),
                    decimal_text(r["tokens"]),
                    r["execution_gas"],
                    decimal_text(r["prague_gas"]),
                    "Floor" if r["floor_binds"] else "Execution",
                ]
                for r in transactions
            ),
        ),
        md_table(
            ["USD/transaction", *names],
            ([r["workload"], *usd_cells(r, names)] for r in transactions),
        ),
        "## Auto-Rekey 0x03",
        f"Added execution budget is {report['auto_rekey_assumptions']['added_execution_gas']:,} gas.",
        md_table(
            [
                "Base CALL",
                "Q_max",
                "75% trigger",
                "0x03 B",
                "0x03 L1 gas",
                "Extra L1 gas",
                "Extra gas/CALL at Q_max",
                "Extra gas/CALL at trigger",
            ],
            (
                [
                    r["workload"],
                    r["q_max"],
                    r["trigger_transactions"],
                    r["calldata_bytes"],
                    decimal_text(r["prague_gas"]),
                    decimal_text(r["incremental_prague_gas"]),
                    decimal_text(r["incremental_prague_gas_per_call_at_q_max"], 6),
                    decimal_text(r["incremental_prague_gas_per_call_at_trigger"], 6),
                ]
                for r in rekeys
            ),
        ),
        md_table(
            ["Extra gwei/CALL at Q_max", *names],
            (
                [
                    r["workload"],
                    *(
                        decimal_text(
                            r["fees"][name]["incremental_gwei_per_call_at_q_max"], 8
                        )
                        for name in names
                    ),
                ]
                for r in rekeys
            ),
        ),
        "## Cache breakeven transaction counts",
        md_table(
            [
                "Workload",
                "Depth",
                "Cache B",
                "Setup gas estimate",
                "Cached L1 gas",
                "L1 gas saved",
                *names,
            ],
            (
                [
                    r["workload"],
                    r["depth"],
                    r["cache_bytes"],
                    r["deployment_gas_estimate"]
                    + r["activation_execution_gas_estimate"],
                    decimal_text(r["prague_gas"]),
                    decimal_text(r["prague_gas_saved_per_call"]),
                    *(breakeven_cell(r["breakeven"][name]) for name in names),
                ]
                for r in report["cache"]
            ),
        ),
        "## Baseline comparison",
        "The chain columns show USD per transaction at the modeled calldata lower bound.",
        md_table(
            [
                "Scheme",
                "Payload",
                "B/payload",
                "Packed CALL B",
                "L1 gas lower bound",
                "Modeled direct-approval gas",
                *names,
            ],
            (
                [
                    r["scheme"],
                    r["payload"],
                    r["bytes_per_payload"],
                    r["calldata_only_lower_bound"]["calldata_bytes"],
                    r["calldata_only_lower_bound"]["prague_gas"],
                    decimal_text(r["published_direct_approval_prague_gas"]),
                    *usd_cells(r["calldata_only_lower_bound"], names),
                ]
                for r in report["baselines"]
            ),
        ),
        "## Assumptions and sources",
        "\n".join(f"- {note}" for note in report["notes"]),
        "\n".join(f"- `{source}`" for source in SOURCES),
        "[FIPS 204, Table 2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=26)",
    ]
    return "\n\n".join(sections)


def nonnegative_number(value):
    message = "expected a number from 0 to 10^18"
    try:
        # Fraction expands powers of ten, so bound the exponent before parsing.
        exponent = value.lower().partition("e")[2]
        if len(value) > 64 or (exponent and abs(int(exponent)) > 30):
            raise ValueError(message)
        rate = Fraction(value)
    except (ValueError, ZeroDivisionError) as error:
        raise argparse.ArgumentTypeError(message) from error
    if not 0 <= rate <= MAX_INPUT:
        raise argparse.ArgumentTypeError(message)
    return rate


def nonnegative_int(value):
    number = int(value)
    if not 0 <= number <= MAX_INPUT:
        raise argparse.ArgumentTypeError("expected an integer from 0 to 10^18")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="JSON uses integers and decimal strings for fractional values. "
        "Repeating fractions are rounded for display.",
    )
    parser.add_argument("--format", choices=("md", "json"), default="md")
    parser.add_argument(
        "--chain",
        choices=("ethereum", *L2_PRESETS),
        action="append",
        help="select a chain, repeatable (default: all)",
    )
    parser.add_argument("--eth-usd", type=nonnegative_number, default=Fraction(3000))
    parser.add_argument(
        "--l1-gwei",
        type=nonnegative_number,
        action="append",
        help="replace the default 0.5/3/20 gwei scenarios, repeatable",
    )
    parser.add_argument(
        "--l2-execution-gwei",
        type=nonnegative_number,
        help="override gas price for the selected L2 presets",
    )
    parser.add_argument(
        "--l2-data-gwei-per-byte",
        type=nonnegative_number,
        help="override data price per billed byte for the selected L2 presets",
    )
    parser.add_argument(
        "--l2-data-ratio",
        type=nonnegative_number,
        help="override billed bytes per calldata byte for the selected L2 presets",
    )
    parser.add_argument(
        "--l2-eip7623",
        action="store_true",
        help="apply the L2 EIP-7623 schedule (default: standard gas)",
    )
    parser.add_argument(
        "--rekey-extra-execution-gas",
        type=nonnegative_int,
        default=16_000,
        help="0x03 execution increment (default: 16000)",
    )
    parser.add_argument(
        "--calldata-bytes", type=nonnegative_int, help="add a custom transaction"
    )
    parser.add_argument(
        "--zero-bytes",
        type=nonnegative_int,
        help="zero bytes in the custom transaction",
    )
    parser.add_argument(
        "--execution-gas", type=nonnegative_int, help="net E for the custom transaction"
    )
    args = parser.parse_args(argv)
    custom = (args.calldata_bytes, args.zero_bytes, args.execution_gas)
    if any(value is not None for value in custom):
        if any(value is None for value in custom):
            parser.error(
                "--calldata-bytes, --zero-bytes and --execution-gas must be supplied together"
            )
        if args.zero_bytes > args.calldata_bytes:
            parser.error("--zero-bytes cannot exceed --calldata-bytes")

    report = build_report(args)
    output = (
        json.dumps(report, indent=2, default=json_fraction)
        if args.format == "json"
        else render_markdown(report)
    )
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
