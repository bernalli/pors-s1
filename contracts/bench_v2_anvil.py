#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Real-receipt Anvil gas benchmark (Prague & Osaka) for S1-20-160-V2 (paramId = 8)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from bench_anvil import (
    ARTIFACT,
    CACHE_ARTIFACT,
    CACHE_INTERFACE,
    CODE_LIMIT,
    DEPLOY_GAS,
    GENESIS_LEAD,
    HARDFORKS,
    TX_GAS,
    Anvil,
    check,
    constructor_args,
    execution_gas,
    key_words,
    raw,
    read_state,
    word,
)

ROOT = Path(__file__).resolve().parent
V2_KAT_PATH = ROOT.parent / "vectors" / "pors_s1_v2_kats.json"


def eip7623_row(
    op: str,
    hardfork: str,
    data: bytes,
    gas_used: int,
    exec_e: int,
    gwei: float,
    eth_usd: float,
) -> dict:
    n_bytes = len(data)
    z_bytes = data.count(0)
    nz_bytes = n_bytes - z_bytes
    tokens = 4 * nz_bytes + z_bytes
    floor = 21_000 + 10 * tokens
    std = 21_000 + 4 * tokens + exec_e
    six_t = 6 * tokens
    usd = gas_used * gwei * eth_usd / 1e9
    return {
        "profile": "S1-20-160-V2",
        "op": op,
        "hardfork": hardfork,
        "calldata_bytes": n_bytes,
        "nonzero_bytes_N": nz_bytes,
        "zero_bytes_Z": z_bytes,
        "tokens_T": tokens,
        "eip7623_floor": floor,
        "receipt_gas_used": gas_used,
        "exec_gas_E": exec_e,
        "six_T": six_t,
        "headroom_6T_minus_E": six_t - exec_e,
        "floor_binds": exec_e <= six_t,
        "matches_eip7623_model": gas_used == max(floor, std),
        "usd": round(usd, 4),
        "eip7976_64B": 21_000 + 64 * n_bytes,
        "eip8141_floor": 9_000 + 64 * n_bytes,
    }


def deploy_v2_account(node: Anvil, bytecode: bytes, kat: dict) -> tuple[str, int]:
    factory = kat["factory"]
    slots = [(raw(k["root"]), k["key_tag"]) for k in kat["keys"]]
    data = bytecode + constructor_args(raw(kat["birth_salt"]), kat["param_id"], slots)
    node.rpc("anvil_setBalance", factory, hex(10**21))
    node.rpc("anvil_impersonateAccount", factory)
    try:
        _, receipt = node.transact(
            {"from": factory, "data": "0x" + data.hex(), "gas": hex(DEPLOY_GAS)}
        )
    finally:
        node.rpc("anvil_stopImpersonatingAccount", factory)
    check(int(receipt["status"], 16) == 1, "S1-20-160-V2 deploy reverted")
    code = node.rpc("eth_getCode", receipt["contractAddress"], "latest")
    check(0 < len(raw(code)) <= CODE_LIMIT, "V2 account runtime outside EIP-170 bounds")
    return code, int(receipt["gasUsed"], 16)


def deploy_cache(node: Anvil, cache_bytecode: bytes, t: int, nodes: bytes) -> tuple[str, int, int]:
    sender = node.rpc("eth_accounts")[0]
    _, dep_r = node.transact(
        {"from": sender, "data": "0x" + cache_bytecode.hex(), "gas": hex(DEPLOY_GAS)}
    )
    check(int(dep_r["status"], 16) == 1, "PorsS1XmssCache deployer failed")
    deployer = dep_r["contractAddress"]
    # The deployer dispatches in its fallback, so the interface artifact carries both selectors.
    abi_json = json.loads(CACHE_ARTIFACT.with_name(CACHE_INTERFACE).read_text())
    selector = bytes.fromhex(abi_json["methodIdentifiers"]["deploy(uint8,bytes)"])
    padded = nodes + b"\x00" * ((32 - len(nodes) % 32) % 32)
    calldata = (
        selector
        + t.to_bytes(32, "big")
        + (64).to_bytes(32, "big")
        + len(nodes).to_bytes(32, "big")
        + padded
    )
    _, r = node.transact(
        {"from": sender, "to": deployer, "data": "0x" + calldata.hex(), "gas": hex(DEPLOY_GAS)}
    )
    check(int(r["status"], 16) == 1, f"cache deploy t={t} failed")
    pred_sel = bytes.fromhex(abi_json["methodIdentifiers"]["computeAddress(uint8,bytes)"])
    pred_data = pred_sel + calldata[4:]
    pred = node.rpc("eth_call", {"from": sender, "to": deployer, "data": "0x" + pred_data.hex()}, "latest")
    addr = "0x" + pred[-40:]
    code = raw(node.rpc("eth_getCode", addr, "latest"))
    check(len(code) == 2 + len(nodes), f"cache t={t} unexpected code length")
    check(code[0] == 0 and code[1] == t, f"cache t={t} unexpected code header")
    return addr, int(r["gasUsed"], 16), int(dep_r["gasUsed"], 16)


def reset_v2(node: Anvil, kat: dict, code: str, *, nonce: int | None = None) -> None:
    account = kat["account"]
    slots = [(raw(k["root"]), k["key_tag"]) for k in kat["keys"]]
    cur_nonce = kat["call"]["nonce"] if nonce is None else nonce
    node.rpc("anvil_setCode", account, code)
    for idx, val in enumerate(key_words(slots) + [(cur_nonce << 32) | kat["epoch"], 0]):
        node.rpc("anvil_setStorageAt", account, hex(idx), word(val))
    node.rpc("anvil_setBalance", account, hex(int(kat["call"]["value"]) + 10**30))
    node.rpc("anvil_setBalance", kat["call"]["to"], hex(1))


def run_tx(
    node: Anvil,
    kat: dict,
    data: bytes,
    timestamp: int,
    *,
    nonce: int,
    transfer: bool = False,
    rotation: dict | None = None,
    cache: int = 0,
) -> tuple[int, int]:
    call = kat["call"]
    recipient_before = int(node.rpc("eth_getBalance", call["to"], "latest"), 16)
    sender = node.rpc("eth_accounts")[0]
    node.rpc("evm_setNextBlockTimestamp", timestamp)
    tx_hash, receipt = node.transact(
        {"from": sender, "to": kat["account"], "data": "0x" + data.hex(), "gas": hex(TX_GAS)}
    )
    label = f"op {data[0]:#04x} ({node.hardfork})"
    check(int(receipt["status"], 16) == 1, f"{label}: reverted")

    # Slot 4 packs address << 96 | depth << 64 | nonce << 32 | epoch.
    # A rotation must clear the entire cache prefix.
    after = read_state(node, kat["account"])
    keys = kat["keys"] if rotation is None else rotation["config"]
    epoch = kat["epoch"] if rotation is None else rotation["new_epoch"]
    expected = key_words([(raw(k["root"]), k["key_tag"]) for k in keys])
    check(after[:4] == expected, f"{label}: key slots mismatch")
    state = ((nonce + int(transfer)) << 32) | epoch
    if rotation is None:
        state |= cache
    check(after[4] == state, f"{label}: nonce, epoch or cache mismatch")
    received = int(node.rpc("eth_getBalance", call["to"], "latest"), 16) - recipient_before
    check(received == (int(call["value"]) if transfer else 0), f"{label}: recipient got {received}")
    return int(receipt["gasUsed"], 16), execution_gas(node, tx_hash)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--gas-price-gwei", type=float, default=3.0)
    parser.add_argument("--eth-usd", type=float, default=3000.0)
    args = parser.parse_args()

    kat = json.loads(V2_KAT_PATH.read_text(encoding="utf-8"))
    acct_bytecode = raw(json.loads(ARTIFACT.read_text())["bytecode"]["object"])
    cache_bytecode = raw(json.loads(CACHE_ARTIFACT.read_text())["bytecode"]["object"])

    rows = []
    deploy_rows = []
    codes: dict[str, str] = {}
    ts = kat["timestamp"]
    nonce = kat["call"]["nonce"]

    for fork in HARDFORKS:
        with Anvil("anvil", fork, kat["chain_id"], ts - GENESIS_LEAD) as node:
            code, acct_dep_gas = deploy_v2_account(node, acct_bytecode, kat)
            codes[fork] = code
            deploy_rows.append({"item": "PorsS1Account (v2)", "hardfork": fork, "gasUsed": acct_dep_gas})

            cur_ts = ts
            # 0x01 CALL uncached t=0
            reset_v2(node, kat, code)
            data = raw(kat["call_t0"]["calldata"])
            g, e = run_tx(node, kat, data, cur_ts, nonce=nonce, transfer=True)
            cur_ts += 10
            rows.append(eip7623_row("CALL_t0", fork, data, g, e, args.gas_price_gwei, args.eth_usd))

            # Caches t=4, 6, 8 + 0x05 ACTIVATE_CACHE + 0x01 CALL cached
            deployer_dep_gas = None
            for t in (4, 6, 8):
                c_addr, c_dep_gas, dep_gas = deploy_cache(node, cache_bytecode, t, raw(kat["caches"][f"t{t}"]))
                if deployer_dep_gas is None:
                    deployer_dep_gas = dep_gas
                    deploy_rows.append({"item": "PorsS1XmssCache deployer", "hardfork": fork, "gasUsed": dep_gas})
                else:
                    check(
                        dep_gas == deployer_dep_gas,
                        f"PorsS1XmssCache deployer ({fork}): t={t} gas differs from t=4 "
                        f"({dep_gas} != {deployer_dep_gas})",
                    )
                deploy_rows.append({"item": f"XmssCache t={t}", "hardfork": fork, "gasUsed": c_dep_gas})
                reset_v2(node, kat, code)
                act_data = bytes([0x05]) + raw(c_addr)
                cur_ts += 10
                cache = (int(c_addr, 16) << 96) | (t << 64)
                ag, ae = run_tx(node, kat, act_data, cur_ts, nonce=nonce, cache=cache)
                rows.append(eip7623_row(f"ACTIVATE_t{t}", fork, act_data, ag, ae, args.gas_price_gwei, args.eth_usd))

                cdata = raw(kat[f"call_t{t}"]["calldata"])
                cur_ts += 10
                cg, ce = run_tx(node, kat, cdata, cur_ts, nonce=nonce, transfer=True, cache=cache)
                rows.append(eip7623_row(f"CALL_t{t}", fork, cdata, cg, ce, args.gas_price_gwei, args.eth_usd))

            # 0x02 REKEY
            reset_v2(node, kat, code)
            rdata = raw(kat["rekey"]["calldata"])
            cur_ts += 10
            rg, re_ = run_tx(node, kat, rdata, cur_ts, nonce=nonce, rotation=kat["rekey"])
            rows.append(eip7623_row("REKEY_02", fork, rdata, rg, re_, args.gas_price_gwei, args.eth_usd))

            # 0x03 CALLREKEY
            reset_v2(node, kat, code)
            crdata = raw(kat["call_rekey"]["call_rekey_03"])
            cur_ts += 10
            crg, cre = run_tx(
                node, kat, crdata, cur_ts, nonce=nonce, transfer=True, rotation=kat["call_rekey"]
            )
            rows.append(eip7623_row("CALLREKEY_03", fork, crdata, crg, cre, args.gas_price_gwei, args.eth_usd))

        # 0x04 CARRY on relay chain
        with Anvil("anvil", fork, kat["relay_chain_id"], ts - GENESIS_LEAD) as node:
            check(int(node.rpc("eth_chainId"), 16) == kat["relay_chain_id"], "relay chain id mismatch")
            code_r, _ = deploy_v2_account(node, acct_bytecode, kat)
            relay_nonce = 99
            reset_v2(node, kat, code_r, nonce=relay_nonce)
            cydata = raw(kat["call_rekey"]["carry_04"])
            cyg, cye = run_tx(
                node, kat, cydata, ts + 500_000, nonce=relay_nonce, rotation=kat["call_rekey"]
            )
            rows.append(eip7623_row("CARRY_04", fork, cydata, cyg, cye, args.gas_price_gwei, args.eth_usd))

    failures = []
    if len(set(codes.values())) != 1:
        failures.append("Prague != Osaka runtime bytecode")
    by_item: dict[str, dict[str, int]] = {}
    for row in deploy_rows:
        by_item.setdefault(row["item"], {})[row["hardfork"]] = row["gasUsed"]
    for item, fork_gas in by_item.items():
        prague, osaka = (fork_gas[fork] for fork in HARDFORKS)
        if prague != osaka:
            failures.append(f"{item}: Prague/Osaka deploy gas mismatch ({prague} != {osaka})")

    signed_ops = {"CALL_t0", "CALL_t4", "CALL_t6", "CALL_t8", "REKEY_02", "CALLREKEY_03", "CARRY_04"}
    by_op: dict[str, dict[str, dict]] = {}
    for row in rows:
        op, fork = row["op"], row["hardfork"]
        by_op.setdefault(op, {})[fork] = row
        if not row["matches_eip7623_model"]:
            failures.append(f"{op} ({fork}): EIP-7623 mismatch")
        if op in signed_ops and row["floor_binds"] is not True:
            failures.append(f"{op} ({fork}): EIP-7623 floor must bind")
    for op, fork_rows in by_op.items():
        prague, osaka = (fork_rows[fork] for fork in HARDFORKS)
        if prague["receipt_gas_used"] != osaka["receipt_gas_used"]:
            failures.append(f"{op}: Prague/Osaka receipt gas mismatch")
        if prague["exec_gas_E"] != osaka["exec_gas_E"]:
            failures.append(
                f"{op}: Prague/Osaka execution gas mismatch "
                f"({prague['exec_gas_E']} != {osaka['exec_gas_E']})"
            )

    print("## S1-20-160-V2 (paramId = 8) Live Anvil Receipts (Prague == Osaka)\n")
    print("| Op | Fork | Bytes | N | Z | T | gasUsed | Trace E | 6T | 6T-E | Floor | USD | 64B (7976) | 8141 |")
    print("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: |")
    for r in rows:
        print(
            f"| {r['op']} | {r['hardfork']} | {r['calldata_bytes']} | {r['nonzero_bytes_N']} | "
            f"{r['zero_bytes_Z']} | {r['tokens_T']} | {r['receipt_gas_used']} | {r['exec_gas_E']} | "
            f"{r['six_T']} | {r['headroom_6T_minus_E']} | {'yes' if r['floor_binds'] else 'no'} | "
            f"${r['usd']:.4f} | {r['eip7976_64B']} | {r['eip8141_floor']} |"
        )
    print("\n## Deploy Gas\n")
    for d in deploy_rows:
        print(f"- {d['item']} ({d['hardfork']}): {d['gasUsed']:,} gas")

    out = {"rows": rows, "deploy_rows": deploy_rows, "failures": failures}
    if args.json_out:
        args.json_out.write_text(json.dumps(out, indent=2) + "\n")
    if failures:
        for f in failures:
            print(f"FAIL: {f}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
