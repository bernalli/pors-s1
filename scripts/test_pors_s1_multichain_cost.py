# SPDX-License-Identifier: MIT

import json
import subprocess
import sys
from fractions import Fraction
from pathlib import Path

import pytest
from pors_s1_multichain_cost import calldata_tokens, eip7623_gas, main


def json_report(capsys, *args):
    assert main(["--format", "json", *args]) == 0
    return json.loads(capsys.readouterr().out)


@pytest.mark.parametrize(("total", "zeros", "tokens"), [(0, 0, 0), (10, 10, 10), (10, 0, 40), (10, 3, 31)])
def test_token_count(total, zeros, tokens):
    assert calldata_tokens(total, zeros) == tokens


@pytest.mark.parametrize(("execution", "total"), [(185, 21_310), (186, 21_310), (187, 21_311)])
def test_eip7623_on_both_sides_of_floor(execution, total):
    assert eip7623_gas(31, execution) == total


def test_measured_transactions_and_v1_cap_model(capsys):
    report = json_report(capsys)
    rows = {row["workload"]: row for row in report["transactions"]}
    fast = rows["1-sig fast lane"]
    call = rows["S1-20-160 2-of-4 CALL fixture"]
    assert (fast["signature_bytes"], fast["calldata_bytes"], fast["zero_bytes"]) == (926, 1_156, 201)
    assert (fast["tokens"], fast["execution_gas"], fast["floor_binds"], fast["prague_gas"]) == (
        4_021, 46_192, False, 83_276,
    )
    assert (call["calldata_bytes"], call["zero_bytes"], call["tokens"]) == (7_484, 41, 29_813)
    assert (call["execution_gas"], call["floor_binds"], call["prague_gas"]) == (150_393, True, 319_130)
    assert call["evidence"] == fast["evidence"] == "published EVM measurement"
    assert call["fees"]["Ethereum 3 gwei"]["total_usd"] == "2.87217"
    assert [rows[f"{name} 2-of-4 CALL cap"]["prague_gas"] for name in (
        "S1-20-160", "S1-20-134", "S1-16-128"
    )] == ["319527.3288", "276453.9048", "219660.7976"]


def test_rekey_prices_delta_and_amortizes_across_signing_budget(capsys):
    report = json_report(capsys, "--chain", "ethereum", "--l1-gwei", "3")
    assert report["auto_rekey_assumptions"]["added_tokens"] == 367
    first, second, compact = report["auto_rekey"]
    assert first["incremental_prague_gas"] == second["incremental_prague_gas"] == 3_670
    assert (first["q_max"], first["trigger_transactions"], first["calldata_bytes"]) == (2_048, 1_536, 7_609)
    assert first["incremental_prague_gas_per_call_at_q_max"] == "1.7919921875"
    fee = second["fees"]["Ethereum 3 gwei"]
    assert fee["incremental_gwei"] == 11_010
    assert Fraction(fee["incremental_gwei_per_call_at_q_max"]) == Fraction(11_010, 4_096)
    assert not compact["floor_binds"]
    # The account requires four zero bytes after each 16-byte root.
    assert [row["added_tokens"] for row in report["auto_rekey"]] == [367, 367, 319]
    assert compact["added_zero_bytes"] == 27
    assert compact["incremental_prague_gas"] == "14647.52144"


def test_rekey_override_recomputes_the_binding_term(capsys):
    report = json_report(capsys, "--rekey-extra-execution-gas", "50000")
    second = report["auto_rekey"][1]
    assert not second["floor_binds"]
    assert second["incremental_prague_gas"] == "34923.65712"


def test_v1_cache_gas_and_minimum_breakeven_transactions(capsys):
    report = json_report(capsys, "--chain", "ethereum", "--l1-gwei", "3")
    first = report["cache"][:3]
    assert [row["depth"] for row in first] == [4, 6, 8]
    assert [row["cache_bytes"] for row in first] == [1_280, 5_120, 20_480]
    quotes = [row["breakeven"]["Ethereum 3 gwei"] for row in first]
    assert [quote["transactions"] for quote in quotes] == [54, 124, 359]
    for quote in quotes:
        count = quote["transactions"]
        saving = Fraction(quote["saving_gwei_per_call"])
        assert (count - 1) * saving < quote["setup_gwei"] <= count * saving
    small = report["cache"][6:9]
    assert [round(Fraction(row["prague_gas"])) for row in small] == [217_738, 216_357, 214_976]


def test_cache_breakeven_beyond_the_signing_budget_is_flagged(capsys):
    args = ["--chain", "ethereum", "--l1-gwei", "3"]
    report = json_report(capsys, *args)
    quotes = [row["breakeven"]["Ethereum 3 gwei"] for row in report["cache"][-3:]]
    assert [quote["transactions"] for quote in quotes] == [4_180, 664, 1_306]
    assert [quote["within_q_max"] for quote in quotes] == [False, True, True]
    assert main(args) == 0
    assert capsys.readouterr().out.count("4180 (> Q_max)") == 1


def test_v2_fixture_gas_uses_measured_lengths_and_modeled_execution(capsys):
    report = json_report(capsys)
    evm, compact = report["transactions"][-2:]
    assert (evm["calldata_bytes"], evm["zero_bytes"], evm["prague_gas"]) == (7_004, 59, 299_390)
    assert (compact["calldata_bytes"], compact["zero_bytes"], compact["prague_gas"]) == (4_440, 47, 198_252)
    assert compact["floor_gas"] == 197_190
    assert [row["prague_gas"] for row in report["cache"][-6:]] == [
        292_990, 289_790, 286_590, 198_184, 196_800, 195_428,
    ]


def test_l2_fee_components(capsys):
    report = json_report(capsys, "--chain", "base", "--l2-execution-gwei", "0.01",
                         "--l2-data-gwei-per-byte", "0.08", "--l2-data-ratio", "0.5")
    assert report["fee_presets"][0]["data_kind"] == "blob"
    fixture = report["transactions"][1]["fees"]["Base"]
    assert fixture["execution_gas_charged"] == 290_645
    assert fixture["execution_gwei"] == "2906.45"
    assert fixture["data_gwei"] == "299.36"
    assert fixture["total_gwei"] == "3205.81"


def test_cache_has_no_breakeven_when_fee_savings_are_zero(capsys):
    no_savings = json_report(capsys, "--chain", "base", "--l2-execution-gwei", "0",
                             "--l2-data-gwei-per-byte", "0")
    cache = no_savings["cache"][9]["breakeven"]["Base"]
    assert cache["saving_gwei_per_call"] == 0
    assert cache["transactions"] is None
    assert cache["within_q_max"] is None


def test_l2_eip7623_override(capsys):
    report = json_report(capsys, "--chain", "op", "--l2-eip7623", "--l2-data-ratio", "0")
    fee = report["transactions"][1]["fees"]["OP Mainnet"]
    assert fee["execution_gas_charged"] == 319_130
    assert fee["data_gwei"] == 0
    assert fee["total_gwei"] == "3191.3"


@pytest.mark.parametrize(("size", "arbitrum", "linea"), [
    (60_000, True, True), (60_001, True, False), (95_000, True, False), (95_001, False, False),
])
def test_calldata_limits_are_inclusive_and_use_raw_bytes(capsys, size, arbitrum, linea):
    report = json_report(capsys, "--chain", "arbitrum", "--chain", "linea", "--l2-data-ratio", "0",
                         "--calldata-bytes", str(size), "--zero-bytes", str(size), "--execution-gas", "0")
    custom = next(row for row in report["transactions"] if row["workload"] == "Custom transaction")
    assert custom["tokens"] == size
    for name, fits in (("Arbitrum Nitro", arbitrum), ("Linea", linea)):
        quote = custom["fees"][name]
        assert quote["fits_calldata_limit"] is fits
        assert (quote["total_gwei"] is not None) is fits


@pytest.mark.parametrize("args", [
    ["--calldata-bytes", "10"],
    ["--calldata-bytes", "10", "--zero-bytes", "11", "--execution-gas", "0"],
    ["--l1-gwei", "-1"],
    ["--l2-execution-gwei", "NaN"],
    ["--l2-execution-gwei", "Infinity"],
    ["--l2-data-ratio", "1/0"],
    ["--eth-usd", "1e999999999"],
    ["--eth-usd", "1e-999999999"],
    ["--l1-gwei", "1e19"],
    ["--rekey-extra-execution-gas", "9" * 4_000],
])
def test_invalid_cli_inputs_exit_with_usage(capsys, args):
    with pytest.raises(SystemExit) as exc:
        main(args)
    assert exc.value.code == 2
    assert "error:" in capsys.readouterr().err


@pytest.mark.parametrize("output_format", ["json", "md"])
def test_largest_accepted_inputs_render(capsys, output_format):
    limit = str(10**18)
    assert main(["--format", output_format, "--eth-usd", "1e18", "--l1-gwei", limit,
                 "--l2-execution-gwei", limit, "--l2-data-gwei-per-byte", limit, "--l2-data-ratio", limit,
                 "--rekey-extra-execution-gas", limit, "--calldata-bytes", limit,
                 "--zero-bytes", "0", "--execution-gas", limit]) == 0
    assert capsys.readouterr().out


def test_reported_baseline_sizes_and_provenance(capsys):
    report = json_report(capsys)
    assert [
        (row["scheme"], row["bytes_per_payload"], row["published_direct_approval_prague_gas"])
        for row in report["baselines"]
    ] == [
        ("SLH-DSA-SHA2-128s", 7_856, 1_987_058),
        ("ML-DSA-65", 3_309, 12_308_082),
        ("ML-DSA-65", 5_261, None),
        ("Falcon-512", 666, 1_734_636),
        ("leanSPHINCS-160", 6_772, 565_960),
    ]


def test_cli_is_reproducible_without_site_packages():
    root = Path(__file__).resolve().parents[1]
    script = Path("scripts/pors_s1_multichain_cost.py")
    command = [sys.executable, "-S", str(script)]
    json_output = subprocess.check_output([*command, "--format", "json"], cwd=root, text=True)
    assert json_output == subprocess.check_output([*command, "--format", "json"], cwd=root, text=True)
    assert len(json.loads(json_output)["fee_presets"]) == 7
    markdown = subprocess.check_output([*command, "--format", "md"], cwd=root, text=True)
    assert "## Cache breakeven transaction counts" in markdown
    assert "| leanSPHINCS-160 | signature | 6772 |" in markdown
    assert "scenario assumptions, not on-chain receipts" in markdown
