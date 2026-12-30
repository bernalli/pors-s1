# SPDX-License-Identifier: MIT
import io
import json
import unittest
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from unittest.mock import Mock, patch

import bench_anvil as bench
import bench_v2_anvil as v2


class FixtureCoverageTests(unittest.TestCase):
    def test_equal_floor_receipts_do_not_hide_different_execution_gas(self):
        def node(_binary, fork, chain, _timestamp):
            instance = Mock(hardfork=fork)
            instance.rpc.return_value = hex(chain)
            return nullcontext(instance)

        def measure(instance, _kat, profile, _code, op, _timestamp):
            # One nonzero byte gives 4 tokens. Both E=1 and E=2 are below 6T.
            receipt = {"gasUsed": hex(21040)}
            return bench.make_receipt_row(instance, profile["profile"], op, b"\x01", "tx", receipt, 1)

        errors = io.StringIO()
        with (
            patch.object(bench.sys, "argv", ["bench_anvil.py"]),
            patch.object(bench, "Anvil", node),
            patch.object(bench, "load_bytecode", return_value=b"\x01"),
            patch.object(bench.Path, "is_file", return_value=True),
            patch.object(bench, "deploy_runtime", return_value="0x01"),
            patch.object(bench, "bench_op", measure),
            patch.object(bench, "execution_gas", side_effect=lambda n, _: 1 if n.hardfork == "prague" else 2),
            patch.object(bench, "bench_extensions_on_fork", return_value=([], [], [], [], 0)),
            patch.object(bench, "bench_carry04_on_relay_fork", return_value=[]),
            redirect_stdout(io.StringIO()),
            redirect_stderr(errors),
        ):
            self.assertEqual(bench.main(), 1)
        self.assertIn("exec_gas_E differs between hardforks", errors.getvalue())

    def test_incomplete_extensions_fails_before_build_or_rpc(self):
        for field in ("packages", "auto_rekey"):
            for change in ("empty", "missing", "duplicate"):
                with self.subTest(field=field, change=change):
                    extensions = json.loads(bench.EXTENSIONS_KAT_PATH.read_text())
                    rows = extensions[field]
                    if change == "empty":
                        rows.clear()
                    elif change == "missing":
                        rows.pop()
                    else:
                        rows[-1] = rows[0]
                    path = Mock()
                    path.read_text.return_value = json.dumps(extensions)
                    with (
                        patch.object(bench, "EXTENSIONS_KAT_PATH", path),
                        patch.object(bench.sys, "argv", ["bench_anvil.py"]),
                        patch.object(bench, "load_bytecode", side_effect=AssertionError("started build")),
                        self.assertRaisesRegex(RuntimeError, field),
                    ):
                        bench.main()

    def test_v2_success_receipt_requires_correct_state_and_transfer(self):
        kat = json.loads(v2.V2_KAT_PATH.read_text())
        call = kat["call"]
        keys = [int(k["root"], 16) * 2**32 + k["key_tag"] for k in kat["keys"]]
        state = (call["nonce"] + 1) * 2**32 + kat["epoch"]
        paid = int(call["value"])
        for key_delta, state_delta, received, error in (
            (0, 0, paid, None),
            (1, 0, paid, "key slots"),
            (0, -(1 << 32), paid, "nonce"),
            (0, 1 << 64, paid, "cache"),
            (0, 0, 0, "recipient"),
        ):
            with self.subTest(error=error):
                node = Mock(hardfork="prague")
                node.transact.return_value = ("tx", {"status": "0x1", "gasUsed": hex(302720)})
                node.rpc.side_effect = [hex(1), ["sender"], None, hex(1 + received)]
                after = [keys[0] + key_delta, *keys[1:], state + state_delta]
                with (
                    patch.object(v2, "read_state", return_value=after),
                    patch.object(v2, "execution_gas", return_value=148213),
                ):
                    args = node, kat, bench.raw(kat["call_t0"]["calldata"]), kat["timestamp"]
                    if error is None:
                        result = v2.run_tx(*args, nonce=call["nonce"], transfer=True)
                        self.assertEqual(result, (302720, 148213))
                    else:
                        with self.assertRaisesRegex(RuntimeError, error):
                            v2.run_tx(*args, nonce=call["nonce"], transfer=True)

    def test_account_resets_clear_slot5_when_uncached(self):
        kat = json.loads(v2.V2_KAT_PATH.read_text())
        slots = [(bench.raw(k["root"]), k["key_tag"]) for k in kat["keys"]]
        zero_word = bench.word(0)
        pin_hash = "0x" + "ab" * 32

        base_kat = json.loads(bench.KAT_PATH.read_text())
        node_base = Mock()
        bench.reset_state(node_base, base_kat, base_kat["profiles"][0], "0x01")
        node_base.rpc.assert_any_call("anvil_setStorageAt", base_kat["account"], hex(5), zero_word)

        node_uncached = Mock()
        bench.reset_custom_account(node_uncached, kat["account"], "0x01", slots, 1, 2, kat["call"]["to"], 0)
        storage_writes = {
            call.args[2]: call.args[3]
            for call in node_uncached.rpc.call_args_list
            if call.args[0] == "anvil_setStorageAt"
        }
        self.assertEqual(storage_writes.get(hex(5)), zero_word)

        node_cached = Mock()
        node_cached.rpc.return_value = {"codeHash": pin_hash}
        cache_addr = "0x" + "11" * 20
        bench.reset_custom_account(
            node_cached, kat["account"], "0x01", slots, 1, 2, kat["call"]["to"], 0, cache_addr, 4
        )
        storage_writes = {
            call.args[2]: call.args[3]
            for call in node_cached.rpc.call_args_list
            if call.args[0] == "anvil_setStorageAt"
        }
        self.assertEqual(storage_writes.get(hex(5)), pin_hash)

        node_v2 = Mock()
        v2.reset_v2(node_v2, kat, "0x01")
        storage_writes = {
            call.args[2]: call.args[3]
            for call in node_v2.rpc.call_args_list
            if call.args[0] == "anvil_setStorageAt"
        }
        self.assertEqual(storage_writes.get(hex(5)), zero_word)
