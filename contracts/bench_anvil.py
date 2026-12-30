#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Real-receipt gas benchmark for PORS-S1 on anvil (Prague and Osaka).

Sends the exact CALL and REKEY calldata of ../vectors/pors_s1_kats.json as
transactions and reports receipts, EIP-7623 accounting and projections.

    python3 bench_anvil.py                 # runs `forge build`, then benchmarks
    python3 bench_anvil.py --no-build --json-out results.json

Needs `forge` and `anvil` on PATH (anvil with Osaka support). Standard library
only; all RPC traffic stays on 127.0.0.1.

Execution gas E comes from debug_traceTransaction, not from the receipt: when
the EIP-7623 floor binds, `gasUsed - 21000 - 4T` is just 6T and hides E.
"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
KAT_PATH = ROOT.parent / "vectors" / "pors_s1_kats.json"
EXTENSIONS_KAT_PATH = ROOT.parent / "vectors" / "pors_s1_extensions_kats.json"
ARTIFACT = ROOT / "out" / "PorsS1Account.sol" / "PorsS1Account.json"
CACHE_ARTIFACT = ROOT / "out" / "PorsS1XmssCache.sol" / "PorsS1XmssCache.json"
# The deployer dispatches in its fallback. The interface artifact beside it carries the selectors.
CACHE_INTERFACE = "IPorsS1XmssCache.json"

HARDFORKS = ("prague", "osaka")
PROFILES = ("S1-20-160", "S1-20-134", "S1-16-128")
PACKAGES = (
    "P0_m131_t0", "P0_m131_t8", "P1_m127_t0", "P2_m127_t4", "P3_m127_t8",
    "P4_m125_t0", "P4_m125_t4", "P4_m125_t6", "P4_m125_t8", "P5_m124_t8", "P6_m123_t8",
)
CODE_LIMIT = 24_576
GENESIS_LEAD = 10_000  # genesis sits this many seconds before the KAT timestamp
TX_GAS = 3_000_000
DEPLOY_GAS = 10_000_000


class RpcError(RuntimeError):
    pass


class Anvil:
    """One anvil process on an ephemeral localhost port."""

    def __init__(self, binary: str, hardfork: str, chain_id: int, genesis_time: int):
        self.command = [
            binary,
            "--hardfork", hardfork,
            "--chain-id", str(chain_id),
            "--timestamp", str(genesis_time),
            "--host", "127.0.0.1",
            "--steps-tracing",  # needed for debug_traceTransaction structLogs
        ]
        self.hardfork = hardfork
        self.process: subprocess.Popen | None = None
        self.log = None
        self.url = ""
        self.request_id = 0
        # Ignore proxy settings: the node is local.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def __enter__(self) -> Anvil:  # noqa: PYI034
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"
        # A file, not a pipe, so a chatty node can never block.
        self.log = tempfile.TemporaryFile()
        try:
            self.process = subprocess.Popen(
                self.command + ["--port", str(port)], stdout=self.log, stderr=subprocess.STDOUT
            )
            self._wait_ready()
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def close(self) -> None:
        try:
            if self.process is not None and self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()
        finally:
            if self.log is not None:
                self.log.close()
                self.log = None

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                self.log.seek(0)
                tail = self.log.read().decode(errors="replace")[-2000:]
                raise RuntimeError(f"anvil ({self.hardfork}) exited early:\n{tail}")
            try:
                self.rpc("eth_chainId")
                return
            except (urllib.error.URLError, ConnectionError, TimeoutError):
                time.sleep(0.05)
        raise RuntimeError(f"anvil ({self.hardfork}) did not start within 30 s")

    def rpc(self, method: str, *params):
        self.request_id += 1
        body = json.dumps(
            {"jsonrpc": "2.0", "id": self.request_id, "method": method, "params": list(params)}
        ).encode()
        request = urllib.request.Request(self.url, body, {"Content-Type": "application/json"})
        with self.opener.open(request, timeout=120) as response:
            reply = json.load(response)
        if "error" in reply:
            raise RpcError(f"{method}: {reply['error']}")
        return reply.get("result")

    def transact(self, tx: dict) -> tuple[str, dict]:
        tx_hash = self.rpc("eth_sendTransaction", tx)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            receipt = self.rpc("eth_getTransactionReceipt", tx_hash)
            if receipt is not None:
                return tx_hash, receipt
            time.sleep(0.02)
        raise RuntimeError(f"no receipt for {tx_hash}")


def check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def raw(hex_string: str) -> bytes:
    return bytes.fromhex(hex_string.removeprefix("0x"))


def word(value: int) -> str:
    return "0x" + value.to_bytes(32, "big").hex()


def key_words(slots: list[tuple[bytes, int]]) -> list[int]:
    """Storage slots 0..3: root (20 bytes) << 32 | keyTag."""
    return [(int.from_bytes(root, "big") << 32) | tag for root, tag in slots]


def constructor_args(salt: bytes, param_id: int, slots: list[tuple[bytes, int]]) -> bytes:
    """ABI encoding of (bytes32, uint8, bytes20[4], uint32[4]); all static."""
    out = salt + param_id.to_bytes(32, "big")
    out += b"".join(root.ljust(32, b"\0") for root, _ in slots)
    out += b"".join(tag.to_bytes(32, "big") for _, tag in slots)
    return out


def load_bytecode(artifact: Path, forge: str, build: bool) -> bytes:
    if build:
        subprocess.run([forge, "build", "--root", str(ROOT), "--skip", "test"], check=True, stdout=sys.stderr)
    check(artifact.is_file(), f"missing artifact {artifact}; run `forge build` or pass --artifact")
    bytecode = json.loads(artifact.read_text())["bytecode"]["object"]
    return raw(bytecode)


def deploy_runtime(node: Anvil, bytecode: bytes, kat: dict, profile: dict) -> str:
    """Deploy from the KAT factory, so P and PARAM_ID are baked in correctly."""
    factory = kat["factory"]
    slots = [(raw(key["stored_root"]), key["key_tag"]) for key in profile["keys"]]
    data = bytecode + constructor_args(raw(kat["birth_salt"]), profile["param_id"], slots)

    node.rpc("anvil_setBalance", factory, hex(10**21))
    node.rpc("anvil_impersonateAccount", factory)
    try:
        _, receipt = node.transact({"from": factory, "data": "0x" + data.hex(), "gas": hex(DEPLOY_GAS)})
    finally:
        node.rpc("anvil_stopImpersonatingAccount", factory)
    check(int(receipt["status"], 16) == 1, f"{profile['profile']}: deployment reverted")

    code = node.rpc("eth_getCode", receipt["contractAddress"], "latest")
    size = len(raw(code))
    check(0 < size <= CODE_LIMIT, f"{profile['profile']}: runtime size {size} outside (0, {CODE_LIMIT}]")
    return code


def read_state(node: Anvil, account: str) -> list[int]:
    return [int(node.rpc("eth_getStorageAt", account, hex(i), "latest"), 16) for i in range(5)]


def reset_state(node: Anvil, kat: dict, profile: dict, code: str) -> None:
    account = kat["account"]
    call = profile["call"]
    slots = [(raw(key["stored_root"]), key["key_tag"]) for key in profile["keys"]]
    node.rpc("anvil_setCode", account, code)
    for index, value in enumerate(key_words(slots) + [(call["nonce"] << 32) | kat["epoch"], 0]):
        node.rpc("anvil_setStorageAt", account, hex(index), word(value))
    node.rpc("anvil_setBalance", account, hex(int(call["value"]) + 10**30))
    # An existing recipient: an empty one would add 25,000 new-account gas.
    node.rpc("anvil_setBalance", call["to"], hex(1))


def execution_gas(node: Anvil, tx_hash: str) -> int:
    """Gas spent by EVM execution, excluding intrinsic gas and the floor."""
    trace = node.rpc(
        "debug_traceTransaction",
        tx_hash,
        {"disableStack": True, "disableStorage": True, "enableMemory": False},
    )
    check(not trace["failed"], f"trace of {tx_hash} failed")
    logs = trace["structLogs"]
    check(bool(logs), f"empty trace for {tx_hash}")
    top = logs[0]["depth"]
    last = next(log for log in reversed(logs) if log["depth"] == top)
    return logs[0]["gas"] - (last["gas"] - last["gasCost"])


def bench_op(node: Anvil, kat: dict, profile: dict, code: str, op: str, timestamp: int) -> dict:
    account = kat["account"]
    name = profile["profile"]
    call = profile["call"]
    data = raw(profile["call" if op == "CALL" else "rekey"]["calldata"])
    reset_state(node, kat, profile, code)
    before = read_state(node, account)
    recipient_before = int(node.rpc("eth_getBalance", call["to"], "latest"), 16)

    sender = node.rpc("eth_accounts")[0]
    node.rpc("evm_setNextBlockTimestamp", timestamp)
    tx_hash, receipt = node.transact(
        {"from": sender, "to": account, "data": "0x" + data.hex(), "gas": hex(TX_GAS)}
    )
    label = f"{name} {op} ({node.hardfork})"
    check(int(receipt["status"], 16) == 1, f"{label}: transaction reverted")

    # A successful receipt alone would also come from an empty account.
    after = read_state(node, account)
    if op == "CALL":
        check(after[:4] == before[:4], f"{label}: key slots changed")
        check(after[4] == ((call["nonce"] + 1) << 32) | kat["epoch"], f"{label}: nonce/epoch wrong")
        received = int(node.rpc("eth_getBalance", call["to"], "latest"), 16) - recipient_before
        check(received == int(call["value"]), f"{label}: recipient got {received}")
    else:
        rekey = profile["rekey"]
        new_slots = [(raw(slot["root"]).ljust(20, b"\0"), slot["key_tag"]) for slot in rekey["config"]]
        check(after[:4] == key_words(new_slots), f"{label}: key slots not updated")
        check(after[4] == (call["nonce"] << 32) | rekey["new_epoch"], f"{label}: nonce/epoch wrong")

    total = len(data)
    zero = data.count(0)
    nonzero = total - zero
    tokens = 4 * nonzero + zero
    used = int(receipt["gasUsed"], 16)
    exec_gas = execution_gas(node, tx_hash)
    floor = 21_000 + 10 * tokens
    standard = 21_000 + 4 * tokens + exec_gas
    return {
        "profile": name,
        "op": op,
        "hardfork": node.hardfork,
        "calldata_bytes": total,
        "nonzero_bytes_N": nonzero,
        "zero_bytes_Z": zero,
        "tokens_T": tokens,
        "eip7623_floor": floor,
        "receipt_gas_used": used,
        "implied_E": used - 21_000 - 4 * tokens,
        "exec_gas_E": exec_gas,
        "six_T": 6 * tokens,
        "headroom_6T_minus_E": 6 * tokens - exec_gas,
        "floor_binds": floor >= standard,
        "matches_eip7623_model": used == max(floor, standard),
        "runtime_code_bytes": len(raw(code)),
    }


def make_receipt_row(
    node: Anvil,
    profile: str,
    op: str,
    data: bytes,
    tx_hash: str,
    receipt: dict,
    code_bytes: int,
) -> dict:
    total = len(data)
    zero = data.count(0)
    nonzero = total - zero
    tokens = 4 * nonzero + zero
    used = int(receipt["gasUsed"], 16)
    exec_gas = execution_gas(node, tx_hash)
    floor = 21_000 + 10 * tokens
    standard = 21_000 + 4 * tokens + exec_gas
    return {
        "profile": profile,
        "op": op,
        "hardfork": node.hardfork,
        "calldata_bytes": total,
        "nonzero_bytes_N": nonzero,
        "zero_bytes_Z": zero,
        "tokens_T": tokens,
        "eip7623_floor": floor,
        "receipt_gas_used": used,
        "implied_E": used - 21_000 - 4 * tokens,
        "exec_gas_E": exec_gas,
        "six_T": 6 * tokens,
        "headroom_6T_minus_E": 6 * tokens - exec_gas,
        "floor_binds": floor >= standard,
        "matches_eip7623_model": used == max(floor, standard),
        "runtime_code_bytes": code_bytes,
    }


def encode_cache_call(selector_hex: str, t: int, nodes: bytes) -> bytes:
    pad = (-len(nodes)) % 32
    return (
        raw(selector_hex)
        + t.to_bytes(32, "big")
        + (64).to_bytes(32, "big")
        + len(nodes).to_bytes(32, "big")
        + nodes
        + (b"\x00" * pad)
    )


def deploy_xmss_caches(
    node: Anvil, cache_artifact_path: Path, extensions: dict
) -> tuple[dict[int, str], list[dict]]:
    art = json.loads(cache_artifact_path.read_text())
    deployer_code = raw(art["bytecode"]["object"])
    selectors = json.loads(cache_artifact_path.with_name(CACHE_INTERFACE).read_text())["methodIdentifiers"]
    deploy_sel = selectors["deploy(uint8,bytes)"]
    compute_sel = selectors["computeAddress(uint8,bytes)"]

    sender = node.rpc("eth_accounts")[0]
    _, d_rcpt = node.transact(
        {"from": sender, "data": "0x" + deployer_code.hex(), "gas": hex(DEPLOY_GAS)}
    )
    check(int(d_rcpt["status"], 16) == 1, "PorsS1XmssCache factory deployment failed")
    deployer_addr = d_rcpt["contractAddress"]

    cache_addrs: dict[int, str] = {}
    deploy_rows: list[dict] = []
    for t in (4, 6, 8):
        nodes = raw(extensions["caches"][f"t{t}"])
        pred_data = encode_cache_call(compute_sel, t, nodes)
        pred_res = node.rpc("eth_call", {"to": deployer_addr, "data": "0x" + pred_data.hex()}, "latest")
        predicted = "0x" + raw(pred_res)[-20:].hex()

        call_data = encode_cache_call(deploy_sel, t, nodes)
        _, rcpt = node.transact(
            {"from": sender, "to": deployer_addr, "data": "0x" + call_data.hex(), "gas": hex(DEPLOY_GAS)}
        )
        check(int(rcpt["status"], 16) == 1, f"PorsS1XmssCache deploy(t={t}) reverted")
        deployed_code = raw(node.rpc("eth_getCode", predicted, "latest"))
        check(
            len(deployed_code) == 2 + len(nodes) and deployed_code[0] == 0 and deployed_code[1] == t,
            f"cache t={t} deployed code mismatch",
        )
        cache_addrs[t] = predicted
        deploy_rows.append({
            "t": t,
            "hardfork": node.hardfork,
            "data_contract_bytes": len(deployed_code),
            "deploy_gas_used": int(rcpt["gasUsed"], 16),
        })
    return cache_addrs, deploy_rows


def reset_custom_account(
    node: Anvil,
    account: str,
    code: str,
    slots: list[tuple[bytes, int]],
    nonce: int,
    epoch: int,
    recipient: str,
    value: int,
    cache_addr: str | None = None,
    cache_t: int = 0,
) -> None:
    node.rpc("anvil_setCode", account, code)
    slot4 = (nonce << 32) | epoch
    slot5 = word(0)
    if cache_addr is not None and cache_t > 0:
        slot4 |= (int(cache_addr, 16) << 96) | (cache_t << 64)
        # Slot 5 pins the code hash that ACTIVATE_CACHE would have stored.
        slot5 = node.rpc("eth_getProof", cache_addr, [], "latest")["codeHash"]
    for idx, val in enumerate(key_words(slots) + [slot4]):
        node.rpc("anvil_setStorageAt", account, hex(idx), word(val))
    node.rpc("anvil_setStorageAt", account, hex(5), slot5)
    node.rpc("anvil_setBalance", account, hex(value + 10**30))
    node.rpc("anvil_setBalance", recipient, hex(1))


def bench_extensions_on_fork(
    node: Anvil,
    kat: dict,
    extensions: dict,
    codes_for_fork: dict[str, str],
    cache_artifact_path: Path,
    timestamp: int,
    gas_price_gwei: float,
    eth_usd: float,
) -> tuple[list[dict], list[dict], list[dict], list[dict], int]:
    sender = node.rpc("eth_accounts")[0]
    account = extensions["account"]
    call0 = kat["profiles"][0]["call"]
    recipient = call0["to"]
    value = int(call0["value"])
    nonce = call0["nonce"]
    epoch = extensions["epoch"]
    s120_code = codes_for_fork["S1-20-160"]
    s120_code_len = len(raw(s120_code))
    s120_slots = [(raw(s["root"]), s["key_tag"]) for s in extensions["s1_20_160_keys"]]

    cache_addrs, cache_deploy_rows = deploy_xmss_caches(node, cache_artifact_path, extensions)
    activation_rows: list[dict] = []
    for t in (4, 6, 8):
        reset_custom_account(node, account, s120_code, s120_slots, nonce, epoch, recipient, value)
        act_data = bytes([0x05]) + raw(cache_addrs[t])
        timestamp += 1
        node.rpc("evm_setNextBlockTimestamp", timestamp)
        tx_hash, rcpt = node.transact(
            {"from": sender, "to": account, "data": "0x" + act_data.hex(), "gas": hex(TX_GAS)}
        )
        check(int(rcpt["status"], 16) == 1, f"0x05 ACTIVATE_CACHE t={t} reverted ({node.hardfork})")
        after4 = read_state(node, account)[4]
        expected4 = (int(cache_addrs[t], 16) << 96) | (t << 64) | (nonce << 32) | epoch
        check(after4 == expected4, f"0x05 ACTIVATE_CACHE t={t} slot4 mismatch")
        row = make_receipt_row(node, f"S1-20-160 (t={t})", "ACTIVATE_05", act_data, tx_hash, rcpt, s120_code_len)
        add_projections(row, gas_price_gwei, eth_usd)
        activation_rows.append(row)

    pkg_rows: list[dict] = []
    for pkg in extensions["packages"]:
        cache_t = pkg["cache_t"]
        c_addr = cache_addrs[cache_t] if cache_t > 0 else None
        reset_custom_account(
            node, account, s120_code, s120_slots, nonce, epoch, recipient, value, c_addr, cache_t
        )
        rec_before = int(node.rpc("eth_getBalance", recipient, "latest"), 16)
        data = raw(pkg["calldata"])
        timestamp += 1
        node.rpc("evm_setNextBlockTimestamp", timestamp)
        tx_hash, rcpt = node.transact(
            {"from": sender, "to": account, "data": "0x" + data.hex(), "gas": hex(TX_GAS)}
        )
        label = f"{pkg['package']} ({node.hardfork})"
        check(int(rcpt["status"], 16) == 1, f"{label}: reverted")
        received = int(node.rpc("eth_getBalance", recipient, "latest"), 16) - rec_before
        check(received == value, f"{label}: recipient got {received}")
        expected4 = ((nonce + 1) << 32) | epoch
        if c_addr is not None:
            expected4 |= (int(c_addr, 16) << 96) | (cache_t << 64)
        check(read_state(node, account)[4] == expected4, f"{label}: slot4 mismatch")
        row = make_receipt_row(node, pkg["package"], f"CALL_t{cache_t}", data, tx_hash, rcpt, s120_code_len)
        add_projections(row, gas_price_gwei, eth_usd)
        pkg_rows.append(row)

    ar_rows: list[dict] = []
    for entry in extensions["auto_rekey"]:
        prof_name = entry["profile"]
        code = codes_for_fork[prof_name]
        code_len = len(raw(code))
        cur_slots = [(raw(s["root"]), s["key_tag"]) for s in entry["current_keys"]]
        new_slots = [(raw(s["root"]), s["key_tag"]) for s in entry["new_config"]]
        new_epoch = entry["new_epoch"]

        # 1. Home-chain 0x03 CALLREKEY
        reset_custom_account(node, account, code, cur_slots, nonce, epoch, recipient, value)
        rec_before = int(node.rpc("eth_getBalance", recipient, "latest"), 16)
        data_03 = raw(entry["call_rekey_03"])
        timestamp += 1
        node.rpc("evm_setNextBlockTimestamp", timestamp)
        tx_hash, rcpt = node.transact(
            {"from": sender, "to": account, "data": "0x" + data_03.hex(), "gas": hex(TX_GAS)}
        )
        check(int(rcpt["status"], 16) == 1, f"{prof_name} CALLREKEY_03 ({node.hardfork}) reverted")
        after = read_state(node, account)
        check(after[:4] == key_words(new_slots), f"{prof_name} 0x03 slots mismatch")
        check(after[4] == ((nonce + 1) << 32) | new_epoch, f"{prof_name} 0x03 nonce/epoch mismatch")
        received = int(node.rpc("eth_getBalance", recipient, "latest"), 16) - rec_before
        check(received == value, f"{prof_name} 0x03 recipient value mismatch")
        row03 = make_receipt_row(node, prof_name, "CALLREKEY_03", data_03, tx_hash, rcpt, code_len)
        add_projections(row03, gas_price_gwei, eth_usd)
        ar_rows.append(row03)

    return cache_deploy_rows, activation_rows, pkg_rows, ar_rows, timestamp


def bench_carry04_on_relay_fork(
    anvil_bin: str,
    hardfork: str,
    kat: dict,
    extensions: dict,
    codes_for_fork: dict[str, str],
    gas_price_gwei: float,
    eth_usd: float,
) -> list[dict]:
    relay_chain_id = extensions["relay_chain_id"]
    call0 = kat["profiles"][0]["call"]
    recipient = call0["to"]
    value = int(call0["value"])
    remote_nonce = call0["nonce"] + 77
    epoch = extensions["epoch"]
    account = extensions["account"]
    # Start relay chain past CALL validUntil to prove 0x04 CARRY stays valid indefinitely on lagging chains.
    far_future_ts = call0["valid_until"] + 86_400

    out_rows: list[dict] = []
    with Anvil(anvil_bin, hardfork, relay_chain_id, far_future_ts - GENESIS_LEAD) as node:
        check(int(node.rpc("eth_chainId"), 16) == relay_chain_id, "relay chain id mismatch")
        sender = node.rpc("eth_accounts")[0]
        ts = far_future_ts
        for entry in extensions["auto_rekey"]:
            prof_name = entry["profile"]
            code = codes_for_fork[prof_name]
            code_len = len(raw(code))
            cur_slots = [(raw(s["root"]), s["key_tag"]) for s in entry["current_keys"]]
            new_slots = [(raw(s["root"]), s["key_tag"]) for s in entry["new_config"]]
            new_epoch = entry["new_epoch"]

            reset_custom_account(node, account, code, cur_slots, remote_nonce, epoch, recipient, value)
            rec_before = int(node.rpc("eth_getBalance", recipient, "latest"), 16)
            data_04 = raw(entry["carry_04"])
            ts += 1
            node.rpc("evm_setNextBlockTimestamp", ts)
            tx_hash, rcpt = node.transact(
                {"from": sender, "to": account, "data": "0x" + data_04.hex(), "gas": hex(TX_GAS)}
            )
            check(int(rcpt["status"], 16) == 1, f"{prof_name} CARRY_04 ({hardfork}) reverted")
            after = read_state(node, account)
            check(after[:4] == key_words(new_slots), f"{prof_name} 0x04 slots mismatch")
            check(after[4] == (remote_nonce << 32) | new_epoch, f"{prof_name} 0x04 must keep remote nonce")
            received = int(node.rpc("eth_getBalance", recipient, "latest"), 16) - rec_before
            check(received == 0, f"{prof_name} 0x04 must not move ETH")
            row04 = make_receipt_row(node, prof_name, "CARRY_04", data_04, tx_hash, rcpt, code_len)
            add_projections(row04, gas_price_gwei, eth_usd)
            out_rows.append(row04)
    return out_rows


def add_projections(row: dict, gas_price_gwei: float, eth_usd: float) -> None:
    tokens, total, exec_gas = row["tokens_T"], row["calldata_bytes"], row["exec_gas_E"]
    standard = 21_000 + 4 * tokens + exec_gas
    floor_16t = 21_000 + 16 * tokens
    floor_64b = 21_000 + 64 * total
    frame = 9_000 + 64 * total
    row.update(
        usd=row["receipt_gas_used"] * gas_price_gwei * 1e-9 * eth_usd,
        floor64_16T=floor_16t,
        tx_gas_floor64_16T=max(standard, floor_16t),
        floor64_per_byte=floor_64b,
        tx_gas_floor64_per_byte=max(standard, floor_64b),
        eip8141_floor=frame,
        eip8141_floor_plus_E=frame + exec_gas,
    )


def markdown_table(rows: list[dict], columns: list[tuple[str, str]]) -> str:
    def cell(key: str, value) -> str:
        if isinstance(value, bool):
            return "yes" if value else "no"
        if key == "usd":
            return f"${value:.4f}"
        if isinstance(value, int):
            return f"{value:,}"
        return str(value)

    lines = [
        "| " + " | ".join(title for title, _ in columns) + " |",
        "|" + "|".join("---" for _ in columns) + "|",
    ]
    lines += ["| " + " | ".join(cell(key, row[key]) for _, key in columns) + " |" for row in rows]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--anvil", default="anvil")
    parser.add_argument("--forge", default="forge")
    parser.add_argument("--artifact", type=Path, default=ARTIFACT)
    parser.add_argument("--no-build", action="store_true", help="use the existing artifact")
    parser.add_argument("--gas-price-gwei", type=float, default=3.0)
    parser.add_argument("--eth-usd", type=float, default=3000.0)
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()

    kat = json.loads(KAT_PATH.read_text())
    extensions = json.loads(EXTENSIONS_KAT_PATH.read_text())
    # Fork parity alone cannot detect a case omitted from both runs.
    check(sorted(p["profile"] for p in kat["profiles"]) == sorted(PROFILES), "unexpected KAT profiles")
    check(
        sorted(p["profile"] for p in extensions["auto_rekey"]) == sorted(PROFILES),
        "incomplete or unexpected auto_rekey profiles",
    )
    check(
        sorted((p["package"], p["cache_t"]) for p in extensions["packages"])
        == sorted((name, int(name.rsplit("_t", 1)[1])) for name in PACKAGES),
        "incomplete or unexpected extensions packages",
    )
    bytecode = load_bytecode(args.artifact, args.forge, not args.no_build)
    cache_artifact_path = args.artifact.parent.parent / "PorsS1XmssCache.sol" / "PorsS1XmssCache.json"
    check(cache_artifact_path.is_file(), f"missing cache artifact: {cache_artifact_path}")

    rows: list[dict] = []
    cache_deploy_rows: list[dict] = []
    activation_rows: list[dict] = []
    pkg_rows: list[dict] = []
    ar_rows: list[dict] = []
    codes: dict[str, dict[str, str]] = {}
    for hardfork in HARDFORKS:
        with Anvil(args.anvil, hardfork, kat["chain_id"], kat["timestamp"] - GENESIS_LEAD) as node:
            check(int(node.rpc("eth_chainId"), 16) == kat["chain_id"], "chain id mismatch")
            timestamp = kat["timestamp"]
            # Deploy everything first: a deploy block mined after a pinned
            # timestamp could overtake the next one we ask for.
            deployed = [(profile, deploy_runtime(node, bytecode, kat, profile)) for profile in kat["profiles"]]
            fork_codes: dict[str, str] = {}
            for profile, code in deployed:
                codes.setdefault(profile["profile"], {})[hardfork] = code
                fork_codes[profile["profile"]] = code
                for op in ("CALL", "REKEY"):
                    # Strictly increasing and still within validUntil.
                    timestamp += 1
                    row = bench_op(node, kat, profile, code, op, timestamp)
                    add_projections(row, args.gas_price_gwei, args.eth_usd)
                    rows.append(row)
            c_dep, c_act, c_pkg, c_ar, timestamp = bench_extensions_on_fork(
                node,
                kat,
                extensions,
                fork_codes,
                cache_artifact_path,
                timestamp,
                args.gas_price_gwei,
                args.eth_usd,
            )
            cache_deploy_rows.extend(c_dep)
            activation_rows.extend(c_act)
            pkg_rows.extend(c_pkg)
            ar_rows.extend(c_ar)
        ar_rows.extend(
            bench_carry04_on_relay_fork(
                args.anvil, hardfork, kat, extensions, fork_codes, args.gas_price_gwei, args.eth_usd
            )
        )

    failures = []
    for name, by_fork in codes.items():
        if len(set(by_fork.values())) != 1:
            failures.append(f"{name}: runtime bytecode differs between hardforks")
    all_tx_rows = rows + activation_rows + pkg_rows + ar_rows
    by_key: dict[tuple[str, str], dict[str, dict]] = {}
    for row in all_tx_rows:
        key = row["profile"], row["op"]
        forks = by_key.setdefault(key, {})
        check(row["hardfork"] not in forks, f"{key}: duplicate row for {row['hardfork']}")
        forks[row["hardfork"]] = row
        if not row["matches_eip7623_model"]:
            failures.append(
                f"{row['profile']} {row['op']} ({row['hardfork']}): receipt differs from "
                "max(21000+4T+E, 21000+10T)"
            )
    for (profile, op), forks in by_key.items():
        check(set(forks) == set(HARDFORKS), f"{profile} {op}: missing hardfork row")
        prague, osaka = (forks[fork] for fork in HARDFORKS)
        for metric in ("receipt_gas_used", "exec_gas_E"):
            if prague[metric] != osaka[metric]:
                failures.append(
                    f"{profile} {op}: {metric} differs between hardforks "
                    f"({prague[metric]} != {osaka[metric]})"
                )

    dep_by_t: dict[int, set[int]] = {}
    for drow in cache_deploy_rows:
        dep_by_t.setdefault(drow["t"], set()).add(drow["deploy_gas_used"])
    failures += [f"cache deploy t={t}: gas differs between hardforks" for t, g in dep_by_t.items() if len(g) != 1]

    ident = [("Profile", "profile"), ("Op", "op"), ("Fork", "hardfork")]
    tx_cols = ident + [
        ("Bytes", "calldata_bytes"),
        ("N", "nonzero_bytes_N"),
        ("Z", "zero_bytes_Z"),
        ("T=4N+Z", "tokens_T"),
        ("Floor 21k+10T", "eip7623_floor"),
        ("gasUsed", "receipt_gas_used"),
        ("Implied E", "implied_E"),
        ("Trace E", "exec_gas_E"),
        ("6T", "six_T"),
        ("6T-E", "headroom_6T_minus_E"),
        ("Floor binds", "floor_binds"),
        ("Model ok", "matches_eip7623_model"),
        ("USD", "usd"),
    ]
    print(f"## PORS-S1 receipts ({args.gas_price_gwei:g} gwei, ${args.eth_usd:,.0f}/ETH)\n")
    print(markdown_table(rows, tx_cols))
    print("\n## Projections (arithmetic only; no EVM here runs these schedules)\n")
    print(markdown_table(rows, ident + [
        ("21k+16T", "floor64_16T"),
        ("max(std, 21k+16T)", "tx_gas_floor64_16T"),
        ("21k+64B", "floor64_per_byte"),
        ("max(std, 21k+64B)", "tx_gas_floor64_per_byte"),
        ("EIP-8141 9k+64B", "eip8141_floor"),
        ("EIP-8141 +E", "eip8141_floor_plus_E"),
    ]))

    if pkg_rows:
        print("\n## S1-20-160 Calldata Compression & XMSS Top-t Cache Packages\n")
        print(markdown_table(pkg_rows, tx_cols))
        print("\n## XMSS Cache Data-Contract Deployment & Permissionless 0x05 Activation\n")
        print(markdown_table(cache_deploy_rows, [
            ("t", "t"),
            ("Fork", "hardfork"),
            ("Data Contract B", "data_contract_bytes"),
            ("Deploy gasUsed", "deploy_gas_used"),
        ]))
        print()
        print(markdown_table(activation_rows, tx_cols))

    if ar_rows:
        base_call_gas = {
            (r["profile"], r["hardfork"]): r["receipt_gas_used"]
            for r in rows
            if r["op"] == "CALL"
        }
        for r in ar_rows:
            if r["op"] == "CALLREKEY_03":
                r["delta_vs_call_01"] = r["receipt_gas_used"] - base_call_gas[(r["profile"], r["hardfork"])]
            else:
                r["delta_vs_call_01"] = 0
        print("\n## Piggybacked Auto-Rekey (0x03 CALLREKEY home chain & 0x04 CARRY relay chain)\n")
        print(markdown_table(ar_rows, tx_cols + [("Δ vs 0x01", "delta_vs_call_01")]))

    report = {
        "gas_price_gwei": args.gas_price_gwei,
        "eth_usd": args.eth_usd,
        "rows": rows,
        "cache_deploy_rows": cache_deploy_rows,
        "activation_rows": activation_rows,
        "package_rows": pkg_rows,
        "auto_rekey_rows": ar_rows,
        "failures": failures,
    }
    text = json.dumps(report, indent=2)
    print("\n```json\n" + text + "\n```")
    if args.json_out:
        args.json_out.write_text(text + "\n")

    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
