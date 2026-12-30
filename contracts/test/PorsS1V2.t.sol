// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPorsS1Factory} from "../src/PorsS1Factory.sol";
import {IPorsS1XmssCache, PorsS1XmssCache} from "../src/PorsS1XmssCache.sol";
import {CallTarget, Vm, deployFixture} from "./PorsS1.t.sol";

abstract contract PorsS1V2TestFixtures {
    address internal constant HEVM_ADDRESS = address(uint160(uint256(keccak256("hevm cheat code"))));
    Vm internal constant vm = Vm(HEVM_ADDRESS);

    string internal constant V2_KAT_PATH = "../vectors/pors_s1_v2_kats.json";
    string internal constant ACCOUNT_ARTIFACT = "PorsS1Account.sol:PorsS1Account";
    string internal constant FACTORY_ARTIFACT = "PorsS1Factory.sol:PorsS1Factory";
    uint256 internal constant GAS_CAP = 5_000_000;

    struct V2Setup {
        address factory;
        address account;
        address to;
        bytes32 salt;
        uint256 chainId;
        uint256 relayChainId;
        uint256 timestamp;
        uint32 nonce;
        uint256 value;
        bytes data;
        uint32 epoch;
        uint8 paramId;
        bytes20[4] roots;
        uint32[4] tags;
    }

    function _loadSetup(string memory json) internal pure returns (V2Setup memory s) {
        s.factory = vm.parseJsonAddress(json, ".factory");
        s.account = vm.parseJsonAddress(json, ".account");
        s.to = vm.parseJsonAddress(json, ".call.to");
        s.salt = vm.parseJsonBytes32(json, ".birth_salt");
        s.chainId = vm.parseJsonUint(json, ".chain_id");
        s.relayChainId = vm.parseJsonUint(json, ".relay_chain_id");
        s.timestamp = vm.parseJsonUint(json, ".timestamp");
        s.nonce = uint32(vm.parseJsonUint(json, ".call.nonce"));
        s.value = vm.parseJsonUint(json, ".call.value");
        s.data = vm.parseJsonBytes(json, ".call.data");
        s.epoch = uint32(vm.parseJsonUint(json, ".epoch"));
        s.paramId = uint8(vm.parseJsonUint(json, ".param_id"));
        for (uint256 i = 0; i < 4; i++) {
            string memory prefix = string.concat(".keys[", _u(i), "]");
            s.roots[i] = bytes20(vm.parseJsonBytes(json, string.concat(prefix, ".root")));
            s.tags[i] = uint32(vm.parseJsonUint(json, string.concat(prefix, ".key_tag")));
        }
    }

    function _installAccount(V2Setup memory s) internal {
        vm.chainId(s.chainId);
        vm.warp(s.timestamp);
        vm.prank(s.factory);
        address deployed = deployFixture(vm, ACCOUNT_ARTIFACT, abi.encode(s.salt, s.paramId, s.roots, s.tags));
        vm.etch(s.account, deployed.code);
        _resetStorage(s, s.nonce);
        vm.deal(s.account, s.value + 1 ether);
        vm.etch(s.to, type(CallTarget).runtimeCode);
        vm.store(s.to, bytes32(0), bytes32(0));
    }

    function _resetStorage(V2Setup memory s, uint32 nonce) internal {
        for (uint256 i; i < 4; ++i) {
            vm.store(s.account, bytes32(i), bytes32((uint256(uint160(s.roots[i])) << 32) | s.tags[i]));
        }
        vm.store(s.account, bytes32(uint256(4)), bytes32((uint256(nonce) << 32) | s.epoch));
        vm.store(s.account, bytes32(uint256(5)), bytes32(0));
    }

    function _u(uint256 v) private pure returns (string memory) {
        if (v == 0) return "0";
        if (v == 1) return "1";
        if (v == 2) return "2";
        return "3";
    }
}

contract PorsS1V2Test is PorsS1V2TestFixtures {
    function test_v2_activateAndCallCachedT5T7() external {
        string memory json = vm.readFile(V2_KAT_PATH);
        V2Setup memory s = _loadSetup(json);
        IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));
        for (uint8 t = 5; t <= 7; t += 2) {
            bytes memory deeper = vm.parseJsonBytes(json, t == 5 ? ".caches.t6" : ".caches.t8");
            address cache = deployer.deploy(t, _foldCacheLayer(s, deeper, t));
            _installAccount(s);
            (bool ok,) = s.account.call{gas: GAS_CAP}(abi.encodePacked(uint8(0x05), cache));
            require(ok, "odd-depth cache activation failed");

            bytes memory callData = vm.parseJsonBytes(json, t == 5 ? ".call_t4.calldata" : ".call_t6.calldata");
            uint256 headerLen = 52 + s.data.length;
            uint256 auth = vm.parseJsonUint(json, ".m_auth_call[0]");
            // Signature header, PORS leaves and siblings, WOTS chains, then the XMSS path at depth t - 1.
            uint256 split = headerLen + 23 + 20 * (11 + auth + 27 + (16 - t));
            // Drop one 20-byte XMSS sibling from the end of each signed path.
            bytes memory shortened = new bytes(callData.length - 40);
            assembly ("memory-safe") {
                let firstLen := sub(split, 20)
                mcopy(add(shortened, 32), add(callData, 32), firstLen)
                mcopy(add(add(shortened, 32), firstLen), add(add(callData, 32), split), sub(mload(shortened), firstLen))
            }
            (ok,) = s.account.call{gas: GAS_CAP}(shortened);
            require(ok && CallTarget(payable(s.to)).hits() == 1, "odd-depth cached CALL failed");
        }
    }

    function _foldCacheLayer(V2Setup memory s, bytes memory deeper, uint8 t)
        private
        pure
        returns (bytes memory folded)
    {
        uint256 width = 1 << uint256(t);
        folded = new bytes(deeper.length / 2);
        bytes20 seed = bytes20(keccak256(abi.encodePacked("CALSHRINCS:P", s.factory, s.salt)));
        for (uint256 slot; slot < 4; ++slot) {
            // XMSS node domain, daily lane, V2 parameter ID, layer, key tag, instance and tree.
            bytes memory prefix = abi.encodePacked(seed, hex"06000800", s.tags[slot], uint64(0));
            for (uint256 i; i < width; ++i) {
                uint256 offset = (slot * width + i) * 20;
                bytes20 left;
                bytes20 right;
                assembly ("memory-safe") {
                    mcopy(0, add(add(deeper, 32), mul(2, offset)), 40)
                    left := mload(0)
                    right := mload(20)
                }
                bytes32 parent = keccak256(abi.encodePacked(prefix, uint32(i), uint8(15 - t), uint8(0), left, right));
                assembly ("memory-safe") {
                    mstore(0, parent)
                    mcopy(add(add(folded, 32), offset), 0, 20)
                }
            }
        }
    }

    function test_v2_callUncachedAndCachedT4T6T8() external {
        string memory json = vm.readFile(V2_KAT_PATH);
        V2Setup memory s = _loadSetup(json);

        // Uncached t=0 CALL
        {
            _installAccount(s);
            (bool ok0,) = s.account.call{gas: GAS_CAP}(vm.parseJsonBytes(json, ".call_t0.calldata"));
            require(ok0, "v2 CALL t0 failed");
            require(CallTarget(payable(s.to)).hits() == 1, "target not called");
            require(CallTarget(payable(s.to)).lastValue() == s.value, "value mismatch");
            require(keccak256(CallTarget(payable(s.to)).lastData()) == keccak256(s.data), "data mismatch");
        }

        IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));
        address c4 = deployer.deploy(4, vm.parseJsonBytes(json, ".caches.t4"));
        address c6 = deployer.deploy(6, vm.parseJsonBytes(json, ".caches.t6"));
        address c8 = deployer.deploy(8, vm.parseJsonBytes(json, ".caches.t8"));

        // Monotone cache upgrade t4 -> t6 -> t8 + cached CALL t=8
        {
            _installAccount(s);
            (bool ok,) = s.account.call{gas: GAS_CAP}(abi.encodePacked(uint8(0x05), c4));
            require(ok, "v2 activate t4 failed");
            (ok,) = s.account.call{gas: GAS_CAP}(abi.encodePacked(uint8(0x05), c4));
            require(!ok, "v2 duplicate t4 must revert");
            (ok,) = s.account.call{gas: GAS_CAP}(abi.encodePacked(uint8(0x05), c6));
            require(ok, "v2 upgrade t4->t6 failed");
            (ok,) = s.account.call{gas: GAS_CAP}(abi.encodePacked(uint8(0x05), c4));
            require(!ok, "v2 downgrade t6->t4 must revert");
            (ok,) = s.account.call{gas: GAS_CAP}(abi.encodePacked(uint8(0x05), c8));
            require(ok, "v2 upgrade t6->t8 failed");
            (ok,) = s.account.call{gas: GAS_CAP}(vm.parseJsonBytes(json, ".call_t8.calldata"));
            require(ok, "v2 CALL t8 failed");
            require(CallTarget(payable(s.to)).hits() == 1, "t8 target not called");
        }

        // Individual t=4 and t=6 cached CALLs
        {
            _installAccount(s);
            (bool ok,) = s.account.call{gas: GAS_CAP}(abi.encodePacked(uint8(0x05), c4));
            require(ok, "t4 activate failed");
            (ok,) = s.account.call{gas: GAS_CAP}(vm.parseJsonBytes(json, ".call_t4.calldata"));
            require(ok, "v2 CALL t4 failed");
        }
        {
            _installAccount(s);
            (bool ok,) = s.account.call{gas: GAS_CAP}(abi.encodePacked(uint8(0x05), c6));
            require(ok, "t6 activate failed");
            (ok,) = s.account.call{gas: GAS_CAP}(vm.parseJsonBytes(json, ".call_t6.calldata"));
            require(ok, "v2 CALL t6 failed");
        }
    }

    function test_v2_rekeyCallRekeyAndCarrySignOnce() external {
        string memory json = vm.readFile(V2_KAT_PATH);
        V2Setup memory s = _loadSetup(json);

        // 0x02 REKEY clears active cache and advances epoch
        _installAccount(s);
        IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));
        address c8 = deployer.deploy(8, vm.parseJsonBytes(json, ".caches.t8"));
        (bool act8,) = s.account.call{gas: GAS_CAP}(abi.encodePacked(uint8(0x05), c8));
        require(act8, "activate failed");
        (bool okRekey,) = s.account.call{gas: GAS_CAP}(vm.parseJsonBytes(json, ".rekey.calldata"));
        require(okRekey, "v2 REKEY failed");
        uint256 st = uint256(vm.load(s.account, bytes32(uint256(4))));
        require((st & 0xffffffff) == 3, "rekey epoch mismatch");
        require((st >> 64) == 0, "cache not cleared on REKEY");

        // 0x03 CALLREKEY on home chain
        _installAccount(s);
        bytes memory cr03 = vm.parseJsonBytes(json, ".call_rekey.call_rekey_03");
        bytes memory carry04 = vm.parseJsonBytes(json, ".call_rekey.carry_04");
        // 0x04 CARRY MUST be refused on home chain
        (bool carryHome,) = s.account.call{gas: GAS_CAP}(carry04);
        require(!carryHome, "v2 CARRY must revert on home chain");

        (bool okCr,) = s.account.call{gas: GAS_CAP}(cr03);
        require(okCr, "v2 CALLREKEY 0x03 failed");
        require(CallTarget(payable(s.to)).hits() == 1, "CALLREKEY target not called");
        uint256 stCr = uint256(vm.load(s.account, bytes32(uint256(4))));
        require((stCr & 0xffffffff) == 2, "CALLREKEY epoch mismatch");
        require(((stCr >> 32) & 0xffffffff) == uint256(s.nonce) + 1, "CALLREKEY nonce mismatch");

        // 0x04 CARRY on remote chain with different nonce and expired validUntil
        _installAccount(s);
        vm.chainId(s.relayChainId);
        vm.warp(s.timestamp + 1_000_000);
        vm.store(s.account, bytes32(uint256(4)), bytes32((uint256(99) << 32) | uint256(s.epoch)));
        (bool okCarry,) = s.account.call{gas: GAS_CAP}(carry04);
        require(okCarry, "v2 CARRY 0x04 failed on remote chain");
        require(CallTarget(payable(s.to)).hits() == 0, "CARRY must not execute target");
        uint256 stCarry = uint256(vm.load(s.account, bytes32(uint256(4))));
        require((stCarry & 0xffffffff) == 2, "CARRY epoch mismatch");
        require(((stCarry >> 32) & 0xffffffff) == 99, "CARRY must preserve remote nonce");
    }
}

contract PorsS1V2ValidationTest is PorsS1V2TestFixtures {
    function test_v2_factoryCreate2AndInvalidParamRejection() external {
        string memory json = vm.readFile(V2_KAT_PATH);
        V2Setup memory s = _loadSetup(json);
        IPorsS1Factory factory = IPorsS1Factory(deployFixture(vm, FACTORY_ARTIFACT, hex""));
        address predicted = factory.computeAddress(s.salt, 8, s.roots, s.tags);
        address deployed = factory.deploy(s.salt, 8, s.roots, s.tags);
        require(deployed == predicted && deployed.code.length > 0, "CREATE2 v2 deploy mismatch");

        // Unsupported paramIds must still revert in constructor.
        for (uint8 bad = 4; bad <= 7; bad++) {
            (bool ok,) = address(factory).call(abi.encodeCall(IPorsS1Factory.deploy, (s.salt, bad, s.roots, s.tags)));
            require(!ok, "unsupported paramId accepted");
        }
        (bool ok9,) = address(factory).call(abi.encodeCall(IPorsS1Factory.deploy, (s.salt, uint8(9), s.roots, s.tags)));
        require(!ok9, "paramId 9 accepted");
    }

    function test_v2_overTopDigitCapRejected() external {
        string memory json = vm.readFile(V2_KAT_PATH);
        V2Setup memory s = _loadSetup(json);
        _installAccount(s);

        bytes memory overCap = vm.parseJsonBytes(json, ".call_t0_over_top_digit_cap.calldata");
        (bool accepted,) = s.account.call{gas: GAS_CAP}(overCap);
        require(!accepted, "signature over the top-digit cap accepted");
        require(CallTarget(payable(s.to)).hits() == 0, "over-cap CALL reached the target");

        bytes memory valid = vm.parseJsonBytes(json, ".call_t0.calldata");
        (bool ok,) = s.account.call{gas: GAS_CAP}(valid);
        require(ok, "valid CALL failed after the rejected one");
        require(CallTarget(payable(s.to)).hits() == 1, "target not called");
    }

    function test_v2_negativeRejections() external {
        string memory json = vm.readFile(V2_KAT_PATH);
        V2Setup memory s = _loadSetup(json);
        bytes memory callT0 = vm.parseJsonBytes(json, ".call_t0.calldata");

        // 1. Flip a byte in ctrF (sig0 offset 58 + 16 = 74)
        _installAccount(s);
        bytes memory badCtrF = bytes.concat(callT0);
        badCtrF[74] ^= 0x01;
        (bool ok1,) = s.account.call{gas: GAS_CAP}(badCtrF);
        require(!ok1, "flipped ctrF accepted");

        // 2. Flip a byte in ctrW (sig0 offset 58 + 20 = 78)
        bytes memory badCtrW = bytes.concat(callT0);
        badCtrW[78] ^= 0x01;
        (bool ok2,) = s.account.call{gas: GAS_CAP}(badCtrW);
        require(!ok2, "flipped ctrW accepted");

        // 3. Flip a byte in PORS leaf secret (sig0 offset 58 + 23 = 81)
        bytes memory badSecret = bytes.concat(callT0);
        badSecret[81] ^= 0x80;
        (bool ok3,) = s.account.call{gas: GAS_CAP}(badSecret);
        require(!ok3, "flipped PORS secret accepted");

        // 4. Trailing byte rejected
        bytes memory trailing = bytes.concat(callT0, hex"00");
        (bool ok4,) = s.account.call{gas: GAS_CAP}(trailing);
        require(!ok4, "trailing byte accepted");

        // 5. Truncated calldata rejected
        bytes memory truncated = new bytes(callT0.length - 1);
        for (uint256 i = 0; i < truncated.length; i++) {
            truncated[i] = callT0[i];
        }
        (bool ok5,) = s.account.call{gas: GAS_CAP}(truncated);
        require(!ok5, "truncated calldata accepted");

        // 6. Wrong chainId rejected on 0x01 CALL
        vm.chainId(s.relayChainId);
        (bool ok6,) = s.account.call{gas: GAS_CAP}(callT0);
        require(!ok6, "wrong chainId accepted");
    }

    function test_v2_factoryDeployAndComputeAddress() external {
        string memory json = vm.readFile(V2_KAT_PATH);
        V2Setup memory s = _loadSetup(json);
        IPorsS1Factory factory = IPorsS1Factory(deployFixture(vm, FACTORY_ARTIFACT, hex""));

        uint256 compWord;
        {
            // Exact 32-byte zero-padded ABI return word for computeAddress.
            (bool okComp, bytes memory retComp) = address(factory)
                .staticcall(abi.encodeCall(IPorsS1Factory.computeAddress, (s.salt, s.paramId, s.roots, s.tags)));
            require(okComp && retComp.length == 32, "computeAddress return shape");
            compWord = abi.decode(retComp, (uint256));
            require(compWord >> 160 == 0, "computeAddress upper bits dirty");

            bytes32 expectedInitHash = keccak256(
                abi.encodePacked(vm.getCode(ACCOUNT_ARTIFACT), abi.encode(s.salt, s.paramId, s.roots, s.tags))
            );
            address expected = address(
                uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(factory), s.salt, expectedInitHash))))
            );
            require(abi.decode(retComp, (address)) == expected, "computeAddress mismatch");
        }
        {
            (bool okDep, bytes memory retDep) =
                address(factory).call(abi.encodeCall(IPorsS1Factory.deploy, (s.salt, s.paramId, s.roots, s.tags)));
            require(okDep && retDep.length == 32, "deploy return shape");
            uint256 depWord = abi.decode(retDep, (uint256));
            require(depWord == compWord, "deploy address mismatch");
            require(abi.decode(retDep, (address)).code.length > 0, "deployed account empty");
        }
        {
            // Duplicate deploy reverts.
            (bool okDup,) =
                address(factory).call(abi.encodeCall(IPorsS1Factory.deploy, (s.salt, s.paramId, s.roots, s.tags)));
            require(!okDup, "duplicate deploy accepted");
        }
        // Invalid paramIds revert via bubbled constructor failure.
        uint8[5] memory badIds = [uint8(0), uint8(4), uint8(7), uint8(9), uint8(255)];
        for (uint256 i = 0; i < badIds.length; i++) {
            (bool okBad,) = address(factory)
                .call(abi.encodeCall(IPorsS1Factory.deploy, (bytes32(uint256(i + 1)), badIds[i], s.roots, s.tags)));
            require(!okBad, "invalid paramId accepted");
        }
        // Use an unused salt so a duplicate deployment cannot mask a decoder failure.
        {
            bytes32 unusedSalt = bytes32(uint256(s.salt) ^ 1);
            bytes memory compute =
                abi.encodeCall(IPorsS1Factory.computeAddress, (unusedSalt, s.paramId, s.roots, s.tags));
            bytes memory deploy = abi.encodeCall(IPorsS1Factory.deploy, (unusedSalt, s.paramId, s.roots, s.tags));
            // Padding offsets for paramId and all four roots and key tags.
            uint256[9] memory offsets = [uint256(36), 99, 131, 163, 195, 196, 228, 260, 292];
            for (uint256 i = 0; i < offsets.length; i++) {
                uint256 offset = offsets[i];
                compute[offset] = 0x01;
                deploy[offset] = 0x01;
                (bool okCompute,) = address(factory).staticcall(compute);
                (bool okDeploy,) = address(factory).call(deploy);
                require(!okCompute, "computeAddress accepted dirty ABI padding");
                require(!okDeploy, "deploy accepted dirty ABI padding");
                compute[offset] = 0;
                deploy[offset] = 0;
            }

            bytes memory truncated = new bytes(323);
            for (uint256 i = 0; i < truncated.length; i++) {
                truncated[i] = compute[i];
            }
            (bool okShortCompute,) = address(factory).staticcall(truncated);
            require(!okShortCompute, "computeAddress accepted truncated calldata");
            for (uint256 i = 0; i < 4; i++) {
                truncated[i] = deploy[i];
            }
            (bool okShortDeploy,) = address(factory).call(truncated);
            require(!okShortDeploy, "deploy accepted truncated calldata");

            (bool okCleanDeploy,) = address(factory).call(deploy);
            require(okCleanDeploy, "clean deploy with unused salt failed");
        }
    }

    function test_v2_factoryFallbackDecoderBounds() external {
        require(IPorsS1Factory.deploy.selector == bytes4(0xb4a9fa05), "factory deploy selector");
        require(IPorsS1Factory.computeAddress.selector == bytes4(0x2ac4995e), "factory compute selector");
        string memory json = vm.readFile(V2_KAT_PATH);
        V2Setup memory s = _loadSetup(json);
        IPorsS1Factory factory = IPorsS1Factory(deployFixture(vm, FACTORY_ARTIFACT, hex""));
        bytes32 unusedSalt = bytes32(uint256(s.salt) ^ 2);
        bytes memory compute = abi.encodeCall(IPorsS1Factory.computeAddress, (unusedSalt, s.paramId, s.roots, s.tags));
        bytes memory deploy = abi.encodeCall(IPorsS1Factory.deploy, (unusedSalt, s.paramId, s.roots, s.tags));
        require(compute.length == 324 && deploy.length == 324, "canonical factory calldata length");

        // Trailing bytes are accepted by static ABI decoders and yield the same predicted address.
        (bool okClean, bytes memory wantRet) = address(factory).staticcall(compute);
        require(okClean && wantRet.length == 32, "canonical computeAddress failed");
        (bool okTrail, bytes memory trailRet) = address(factory).staticcall(bytes.concat(compute, hex"ff"));
        require(okTrail && keccak256(trailRet) == keccak256(wantRet), "trailing byte mismatch");

        // Empty calldata, short selector, and unknown selector revert with empty data.
        (bool ok, bytes memory ret) = address(factory).staticcall(hex"");
        require(!ok && ret.length == 0, "empty calldata accepted");
        (ok, ret) = address(factory).staticcall(hex"b4a9fa");
        require(!ok && ret.length == 0, "short selector accepted");
        bytes memory badSel = bytes.concat(compute);
        badSel[0] = 0xde;
        (ok, ret) = address(factory).staticcall(badSel);
        require(!ok && ret.length == 0, "unknown selector accepted");

        // Neither selector accepts ETH value.
        vm.deal(address(this), 1);
        require(_rejects(address(factory), hex"", 1), "empty calldata with value");
        (ok, ret) = address(factory).call{value: 1}(compute);
        require(!ok && ret.length == 0, "computeAddress accepted value");
        (ok, ret) = address(factory).call{value: 1}(deploy);
        require(!ok && ret.length == 0, "deploy accepted value");

        // Non-static call to computeAddress must never deploy code.
        (ok, ret) = address(factory).call(compute);
        require(ok && keccak256(ret) == keccak256(wantRet), "call computeAddress failed");
        require(abi.decode(wantRet, (address)).code.length == 0, "computeAddress created code");

        // Dirty padding boundary bytes across paramId, all 4 roots, and all 4 keyTags.
        uint256[18] memory dirtyOffsets =
            [uint256(36), 66, 88, 99, 120, 131, 152, 163, 184, 195, 196, 223, 228, 255, 260, 287, 292, 319];
        for (uint256 i = 0; i < dirtyOffsets.length; i++) {
            uint256 off = dirtyOffsets[i];
            compute[off] = 0x01;
            deploy[off] = 0x01;
            (ok, ret) = address(factory).staticcall(compute);
            require(!ok && ret.length == 0, "computeAddress accepted dirty padding byte");
            (ok, ret) = address(factory).call(deploy);
            require(!ok && ret.length == 0, "deploy accepted dirty padding byte");
            compute[off] = 0;
            deploy[off] = 0;
        }

        // Trailing bytes on deploy also succeed and match the predicted address.
        (ok, ret) = address(factory).call(bytes.concat(deploy, hex"aa"));
        require(ok && keccak256(ret) == keccak256(wantRet), "deploy with trailing byte failed");
        require(abi.decode(ret, (address)).code.length > 0, "deployed code empty");
    }

    function _rejects(address target, bytes memory input, uint256 value) private returns (bool) {
        (bool ok, bytes memory ret) = target.call{value: value}(input);
        return !ok && ret.length == 0;
    }
}

contract PorsS1V2GasTest is PorsS1V2TestFixtures {
    // Run with --isolate -vvvv to read cold account frames, as in bench_v2_anvil.py.
    // The transfer target is a funded EOA. CallTarget would charge for recording the call.
    function test_v2_receiptFixtures() external {
        _measureFixtures(_direct);
    }

    function test_v2_executionFixtures() external {
        _measureFixtures(_nested);
    }

    function _measureFixtures(function(address, bytes memory) internal run) private {
        string memory json = vm.readFile(V2_KAT_PATH);
        V2Setup memory s = _loadSetup(json);
        _installAccount(s);
        vm.etch(s.to, hex"");
        _resetFixture(s, s.nonce);
        run(s.account, vm.parseJsonBytes(json, ".call_t0.calldata"));
        uint256 timestamp = s.timestamp + 10;
        for (uint8 t = 4; t <= 8; t += 2) {
            string memory depth = string(abi.encodePacked(bytes1(48 + t)));
            IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));
            // Match the default Anvil sender's CREATE nonces 1, 5 and 9.
            address sender = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;
            address at = address(uint160(uint256(keccak256(abi.encodePacked(hex"d694", sender, uint8(2 * t - 7))))));
            vm.etch(at, address(deployer).code);
            address cache = IPorsS1XmssCache(at).deploy(t, vm.parseJsonBytes(json, string.concat(".caches.t", depth)));
            _resetFixture(s, s.nonce);
            vm.warp(timestamp += 10);
            run(s.account, abi.encodePacked(uint8(5), cache));
            vm.warp(timestamp += 10);
            run(s.account, vm.parseJsonBytes(json, string.concat(".call_t", depth, ".calldata")));
        }
        _resetFixture(s, s.nonce);
        vm.warp(timestamp += 10);
        run(s.account, vm.parseJsonBytes(json, ".rekey.calldata"));
        _resetFixture(s, s.nonce);
        vm.warp(timestamp + 10);
        run(s.account, vm.parseJsonBytes(json, ".call_rekey.call_rekey_03"));
        _resetFixture(s, 99);
        vm.chainId(s.relayChainId);
        vm.warp(s.timestamp + 500_000);
        run(s.account, vm.parseJsonBytes(json, ".call_rekey.carry_04"));
    }

    function _resetFixture(V2Setup memory s, uint32 nonce) private {
        _resetStorage(s, nonce);
        vm.deal(s.account, s.value + 10 ** 30);
        vm.deal(s.to, 1);
    }

    // Only the outer frame pays intrinsic gas and the floor under --isolate.
    function _nested(address account, bytes memory data) private {
        this.traceExecution(account, data);
    }

    function traceExecution(address account, bytes calldata data) external {
        _direct(account, data);
    }

    function _direct(address account, bytes memory data) private {
        (bool success,) = account.call{gas: 3_000_000}(data);
        require(success, "receipt fixture failed");
    }
}
