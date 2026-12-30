// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPorsS1XmssCache, PorsS1XmssCache} from "../src/PorsS1XmssCache.sol";
import {CallTarget} from "./PorsS1.t.sol";
import {PorsS1V2TestFixtures} from "./PorsS1V2.t.sol";

/// Code at an activated cache address can change: init code may DELEGATECALL a SELFDESTRUCT helper,
/// return valid nodes, and be redeployed with other nodes in a later transaction. `vm.etch` models
/// that replacement because a Forge test runs in a single transaction.
contract PorsS1CacheCodePinTest is PorsS1V2TestFixtures {
    function test_cachedCallRejectsReplacedCacheCode() external {
        string memory json = vm.readFile(V2_KAT_PATH);
        V2Setup memory s = _loadSetup(json);
        IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));
        bytes memory nodes = vm.parseJsonBytes(json, ".caches.t4");
        address cache = deployer.deploy(4, nodes);
        bytes memory original = abi.encodePacked(uint8(0), uint8(4), nodes);
        bytes memory callData = vm.parseJsonBytes(json, ".call_t4.calldata");

        _installAccount(s);
        require(_run(s.account, abi.encodePacked(uint8(5), cache)), "activation failed");

        // The extra byte leaves every node offset intact, so only the code pin can reject it.
        vm.etch(cache, bytes.concat(original, hex"00"));
        require(!_run(s.account, callData), "replaced cache code accepted");
        vm.etch(cache, hex"");
        require(!_run(s.account, callData), "destroyed cache accepted");
        require(CallTarget(payable(s.to)).hits() == 0, "rejected CALL reached target");

        vm.etch(cache, original);
        require(_run(s.account, callData), "authenticated cache rejected");
        require(CallTarget(payable(s.to)).hits() == 1, "target not called");
    }

    function test_destroyedCacheCanBeReplacedAtLowerDepth() external {
        string memory json = vm.readFile(V2_KAT_PATH);
        V2Setup memory s = _loadSetup(json);
        IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));
        address cache4 = deployer.deploy(4, vm.parseJsonBytes(json, ".caches.t4"));
        address cache8 = deployer.deploy(8, vm.parseJsonBytes(json, ".caches.t8"));

        _installAccount(s);
        require(_run(s.account, abi.encodePacked(uint8(5), cache8)), "t8 activation failed");
        require(!_run(s.account, abi.encodePacked(uint8(5), cache4)), "downgrade with a live cache");

        vm.etch(cache8, hex"");
        require(_run(s.account, abi.encodePacked(uint8(5), cache4)), "destroyed cache blocks activation");
        require(!_run(s.account, abi.encodePacked(uint8(5), cache4)), "duplicate activation accepted");
        require(_run(s.account, vm.parseJsonBytes(json, ".call_t4.calldata")), "cached CALL failed after recovery");
    }

    function _run(address account, bytes memory input) private returns (bool ok) {
        (ok,) = account.call{gas: GAS_CAP}(input);
    }
}
