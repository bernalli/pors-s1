// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PorsS1TestFixtures} from "./PorsS1.t.sol";

contract PorsS1ZeroTailTest is PorsS1TestFixtures {
    function test_v2RejectsNonzeroTail() external {
        _checkTail(".v2", 8, 2);
    }

    function test_legacyRejectsNonzeroTail() external {
        _checkTail(".legacy", 1, 14);
    }

    function _checkTail(string memory base, uint8 id, uint256 z) private {
        string memory json = vm.readFile("../vectors/pors_s1_bad_tail_kats.json");
        Fixture memory f;
        _loadHeader(f, json);
        f.name = vm.parseJsonString(json, string.concat(base, ".profile"));
        require(vm.parseJsonUint(json, string.concat(base, ".param_id")) == id, "profile mismatch");
        require(vm.parseJsonUint(json, string.concat(base, ".z")) == z, "tail width mismatch");
        f.paramId = id;
        for (uint256 i; i < 4; ++i) {
            string memory key = string.concat(base, ".keys[", _digit(i), "]");
            f.roots[i] = bytes20(vm.parseJsonBytes(json, string.concat(key, ".root")));
            f.tags[i] = uint32(vm.parseJsonUint(json, string.concat(key, ".key_tag")));
        }
        f.nonce = uint32(vm.parseJsonUint(json, ".call.nonce"));
        f.to = vm.parseJsonAddress(json, ".call.to");
        f.value = vm.parseJsonUint(json, ".call.value");
        f.data = vm.parseJsonBytes(json, ".call.data");
        f.callData = vm.parseJsonBytes(json, string.concat(base, ".valid_call"));
        bytes memory bad = vm.parseJsonBytes(json, string.concat(base, ".nonzero_tail_call"));

        // Exercise both envelopes against the same fresh nonce and balances.
        _install(f);
        uint256 beforeGas = gasleft();
        _rejects(f, bad, "nonzero H_msg tail accepted");
        _check(beforeGas - gasleft() < GAS_CAP, f, "rejection exhausted gas");
        _check(f.to.balance == 0, f, "rejected CALL paid recipient");
        _succeedsCall(f);
    }
}
