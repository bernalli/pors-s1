// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPorsS1XmssCache, PorsS1XmssCache} from "../src/PorsS1XmssCache.sol";
import {CallTarget, RevertingTarget, Vm, deployFixture} from "./PorsS1.t.sol";

abstract contract PorsS1ExtensionsTestFixtures {
    address internal constant HEVM_ADDRESS = address(uint160(uint256(keccak256("hevm cheat code"))));
    Vm internal constant vm = Vm(HEVM_ADDRESS);

    string internal constant KAT_PATH = "../vectors/pors_s1_kats.json";
    string internal constant EXTENSIONS_KAT_PATH = "../vectors/pors_s1_extensions_kats.json";
    string internal constant ACCOUNT_ARTIFACT = "PorsS1Account.sol:PorsS1Account";
    uint256 internal constant GAS_CAP = 5_000_000;

    struct AccountSetup {
        address factory;
        address account;
        address to;
        bytes32 salt;
        uint256 chainId;
        uint256 relayChainId;
        uint256 timestamp;
        uint32 nonce;
        uint64 validUntil;
        uint256 value;
        bytes data;
        uint32 epoch;
        uint8 paramId;
        bytes20[4] roots;
        uint32[4] tags;
    }

    function _verifyCacheDeploy(IPorsS1XmssCache deployer, uint8 t, bytes memory nodes) internal {
        address predicted = deployer.computeAddress(t, nodes);
        // Check the original CREATE2 preimage independently of both deployer entry points.
        bytes32 initHash =
            keccak256(abi.encodePacked(hex"61", uint16(nodes.length + 2), hex"80600a5f395ff300", t, nodes));
        bytes32 digest = keccak256(abi.encodePacked(hex"ff", address(deployer), bytes32(0), initHash));
        require(predicted == address(uint160(uint256(digest))), "cache address changed");
        require(predicted.code.length == 0, "cache already deployed");
        address actual = deployer.deploy(t, nodes);
        require(actual == predicted, "cache CREATE2 address mismatch");
        bytes memory code = actual.code;
        require(code.length == 2 + nodes.length, "cache runtime length");
        require(code[0] == 0x00 && uint8(code[1]) == t, "cache header STOP||t");
        require(keccak256(code) == keccak256(abi.encodePacked(uint8(0), t, nodes)), "cache payload");
        // Idempotent second call returns existing contract.
        require(deployer.deploy(t, nodes) == predicted, "idempotent cache deploy");
    }

    function _activateCache(address account, address cache, uint8 t, uint32 nonce, uint32 epoch) internal {
        (bool ok,) = account.call{gas: GAS_CAP}(abi.encodePacked(uint8(0x05), cache));
        require(ok, "valid 0x05 cache activation rejected");
        require(vm.load(account, bytes32(uint256(4))) == _slot4(cache, t, nonce, epoch), "slot 4 cache state mismatch");
    }

    function _expectCallSuccess(AccountSetup memory s, bytes memory payload, address cache, uint8 cacheT) internal {
        uint256 balBefore = s.account.balance;
        uint256 hitsBefore = CallTarget(payable(s.to)).hits();
        uint256 toBalBefore = s.to.balance;
        uint32 curNonce = uint32(uint256(vm.load(s.account, bytes32(uint256(4))) >> 32));

        (bool ok,) = s.account.call{gas: GAS_CAP}(payload);
        require(ok, "expected CALL to succeed");

        CallTarget target = CallTarget(payable(s.to));
        require(target.hits() == hitsBefore + 1, "target hit count");
        require(target.lastValue() == s.value, "forwarded value");
        require(keccak256(target.lastData()) == keccak256(s.data), "forwarded data");
        require(s.to.balance == toBalBefore + s.value, "target balance");
        require(s.account.balance == balBefore - s.value, "account balance");
        require(
            vm.load(s.account, bytes32(uint256(4))) == _slot4(cache, cacheT, curNonce + 1, s.epoch),
            "slot 4 after CALL must increment nonce and preserve cache"
        );
    }

    function _rejectsCall(AccountSetup memory s, bytes memory payload, string memory reason) internal {
        bytes32 stateBefore = _stateHash(s.account);
        uint256 balBefore = s.account.balance;
        uint256 hitsBefore = CallTarget(payable(s.to)).hits();

        (bool ok,) = s.account.call{gas: GAS_CAP}(payload);
        require(!ok, reason);
        require(_stateHash(s.account) == stateBefore, "rejected call mutated account storage");
        require(s.account.balance == balBefore, "rejected call moved ETH");
        require(CallTarget(payable(s.to)).hits() == hitsBefore, "rejected call reached target");
    }

    function _rejectsRaw(address account, bytes memory payload, string memory reason) internal {
        bytes32 stateBefore = _stateHash(account);
        (bool ok,) = account.call{gas: GAS_CAP}(payload);
        require(!ok, reason);
        require(_stateHash(account) == stateBefore, "rejected raw call mutated storage");
    }

    function _gasToReject(address account, bytes memory input) internal returns (uint256 spent) {
        bool ok;
        assembly {
            let start := gas()
            ok := call(GAS_CAP, account, 0, add(input, 32), mload(input), 0, 0)
            spent := sub(start, gas())
        }
        require(!ok, "gas probe unexpectedly succeeded");
    }

    function _installAccount(AccountSetup memory s) internal {
        vm.chainId(s.chainId);
        vm.warp(s.timestamp);
        vm.prank(s.factory);
        address deployed = deployFixture(vm, ACCOUNT_ARTIFACT, abi.encode(s.salt, s.paramId, s.roots, s.tags));
        bytes memory code = deployed.code;
        require(code.length != 0 && code.length <= 24_576, "account EIP-170 runtime size");

        vm.etch(s.account, code);
        for (uint256 slot; slot < 4; ++slot) {
            vm.store(s.account, bytes32(slot), _keyWord(s.roots[slot], s.tags[slot]));
        }
        vm.store(s.account, bytes32(uint256(4)), _slot4(address(0), 0, s.nonce, s.epoch));
        vm.deal(s.account, s.value * 4 + 1e30);

        vm.etch(s.to, type(CallTarget).runtimeCode);
        for (uint256 slot; slot < 3; ++slot) {
            vm.store(s.to, bytes32(slot), bytes32(0));
        }
        vm.deal(s.to, 0);
    }

    function _extensionsS120Setup(string memory kjson, string memory sjson) internal pure returns (AccountSetup memory s) {
        s.factory = vm.parseJsonAddress(sjson, ".factory");
        s.account = vm.parseJsonAddress(sjson, ".account");
        s.salt = vm.parseJsonBytes32(sjson, ".birth_salt");
        s.chainId = vm.parseJsonUint(sjson, ".chain_id");
        s.relayChainId = vm.parseJsonUint(sjson, ".relay_chain_id");
        s.timestamp = vm.parseJsonUint(sjson, ".timestamp");
        s.epoch = uint32(vm.parseJsonUint(sjson, ".epoch"));
        s.paramId = 1;
        (s.roots, s.tags) = _parseConfig(sjson, ".s1_20_160_keys");
        s.nonce = uint32(vm.parseJsonUint(kjson, ".profiles[0].call.nonce"));
        s.validUntil = uint64(vm.parseJsonUint(kjson, ".profiles[0].call.valid_until"));
        s.to = vm.parseJsonAddress(kjson, ".profiles[0].call.to");
        s.value = vm.parseJsonUint(kjson, ".profiles[0].call.value");
        s.data = vm.parseJsonBytes(kjson, ".profiles[0].call.data");
    }

    function _autoRekeySetup(string memory kjson, string memory sjson, uint256 idx)
        internal
        pure
        returns (AccountSetup memory s)
    {
        s = _extensionsS120Setup(kjson, sjson);
        string memory base = string.concat(".auto_rekey[", _uintStr(idx), "]");
        s.paramId = uint8(vm.parseJsonUint(sjson, string.concat(base, ".param_id")));
        (s.roots, s.tags) = _parseConfig(sjson, string.concat(base, ".current_keys"));
    }

    function _parseConfig(string memory json, string memory prefix)
        internal
        pure
        returns (bytes20[4] memory roots, uint32[4] memory tags)
    {
        for (uint256 slot; slot < 4; ++slot) {
            string memory key = string.concat(prefix, "[", _uintStr(slot), "]");
            roots[slot] = bytes20(vm.parseJsonBytes(json, string.concat(key, ".root")));
            tags[slot] = uint32(vm.parseJsonUint(json, string.concat(key, ".key_tag")));
        }
    }

    function _keyWord(bytes20 root, uint32 tag) internal pure returns (bytes32) {
        return bytes32((uint256(uint160(root)) << 32) | uint256(tag));
    }

    function _slot4(address cache, uint8 cacheT, uint32 nonce, uint32 epoch) internal pure returns (bytes32) {
        return
            bytes32((uint256(uint160(cache)) << 96) | (uint256(cacheT) << 64) | (uint256(nonce) << 32) | uint256(epoch));
    }

    function _stateHash(address account) internal view returns (bytes32 digest) {
        for (uint256 slot; slot < 5; ++slot) {
            digest = keccak256(abi.encode(digest, vm.load(account, bytes32(slot))));
        }
    }

    function _truncate(bytes memory input, uint256 len) internal pure returns (bytes memory out) {
        out = abi.encodePacked(input);
        assembly {
            mstore(out, len)
        }
    }

    function _flipLast(bytes memory input) internal pure returns (bytes memory out) {
        out = abi.encodePacked(input);
        out[out.length - 1] = out[out.length - 1] ^ bytes1(uint8(1));
    }

    function _uintStr(uint256 v) internal pure returns (string memory) {
        bytes memory digits = "0123456789";
        if (v < 10) {
            return string(abi.encodePacked(digits[v]));
        }
        return string(abi.encodePacked(digits[v / 10], digits[v % 10]));
    }
}

contract PorsS1CacheDeployTest is PorsS1ExtensionsTestFixtures {
    function test_xmssCache_deployDeterminismAndValidation() external {
        string memory sjson = vm.readFile(EXTENSIONS_KAT_PATH);
        IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));

        bytes memory nodes4 = vm.parseJsonBytes(sjson, ".caches.t4");
        bytes memory nodes6 = vm.parseJsonBytes(sjson, ".caches.t6");
        bytes memory nodes8 = vm.parseJsonBytes(sjson, ".caches.t8");

        _verifyCacheDeploy(deployer, 4, nodes4);
        _verifyCacheDeploy(deployer, 6, nodes6);
        _verifyCacheDeploy(deployer, 8, nodes8);

        _expectCacheDeployError(deployer, 0, nodes4, PorsS1XmssCache.InvalidCacheDepth.selector);
        _expectCacheDeployError(deployer, 3, nodes4, PorsS1XmssCache.InvalidCacheDepth.selector);
        _expectCacheDeployError(deployer, 9, nodes8, PorsS1XmssCache.InvalidCacheDepth.selector);
        _expectCacheDeployError(deployer, type(uint8).max, nodes8, PorsS1XmssCache.InvalidCacheDepth.selector);
        _expectCacheDeployError(deployer, 4, nodes6, PorsS1XmssCache.InvalidCacheNodesLength.selector);
    }

    function _expectCacheDeployError(IPorsS1XmssCache deployer, uint8 t, bytes memory nodes, bytes4 selector) private {
        (bool ok, bytes memory ret) = address(deployer).call(abi.encodeCall(IPorsS1XmssCache.deploy, (t, nodes)));
        require(!ok && keccak256(ret) == keccak256(abi.encodePacked(selector)), "unexpected cache deploy error");
        (ok, ret) = address(deployer).staticcall(abi.encodeCall(IPorsS1XmssCache.computeAddress, (t, nodes)));
        require(!ok && keccak256(ret) == keccak256(abi.encodePacked(selector)), "unexpected cache prediction error");
    }

    function test_xmssCache_invalidDepthPriorityAndLengthBoundary() external {
        IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));
        bytes memory empty = new bytes(0);
        bytes memory invalidLength = new bytes(16 << 4);
        bytes4 badDepth = PorsS1XmssCache.InvalidCacheDepth.selector;
        uint8[3] memory invalidDepths = [uint8(3), 9, type(uint8).max];
        for (uint256 i; i < invalidDepths.length; ++i) {
            _expectCacheDeployError(deployer, invalidDepths[i], empty, badDepth);
            _expectCacheDeployError(deployer, invalidDepths[i], invalidLength, badDepth);
        }
        _expectCacheDeployError(deployer, 3, new bytes(64 << 3), badDepth);
        _expectCacheDeployError(deployer, 3, new bytes(80 << 3), badDepth);

        bytes4 badLength = PorsS1XmssCache.InvalidCacheNodesLength.selector;
        for (uint8 t = 4; t <= 8; ++t) {
            _expectCacheDeployError(deployer, t, empty, badLength);
            _expectCacheDeployError(deployer, t, new bytes(16 << t), badLength);
        }
    }

    function test_xmssCache_deploymentFailureSelector() external {
        IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));
        bytes memory nodes = new bytes(80 << 4);
        address cache = deployer.deploy(4, nodes);
        // Keep the nonzero nonce but remove the code so CREATE2 must fail.
        vm.etch(cache, hex"");
        (bool ok, bytes memory ret) =
            address(deployer).call{gas: GAS_CAP}(abi.encodeCall(IPorsS1XmssCache.deploy, (4, nodes)));
        require(
            !ok && keccak256(ret) == keccak256(abi.encodePacked(PorsS1XmssCache.CacheDeployFailed.selector)),
            "unexpected cache creation error"
        );
    }

    function test_xmssCache_exactAddressReturnWord() external {
        IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));
        bytes memory nodes = new bytes(80 << 5);
        nodes[0] = 0xff;
        nodes[nodes.length - 1] = 0xab;
        bytes memory request = abi.encodeCall(IPorsS1XmssCache.deploy, (5, nodes));
        (bool ok, bytes memory prediction) =
            address(deployer).staticcall(abi.encodeCall(IPorsS1XmssCache.computeAddress, (5, nodes)));
        require(ok && prediction.length == 32, "prediction length");
        address expected = abi.decode(prediction, (address));
        require(keccak256(prediction) == keccak256(abi.encode(expected)), "prediction padding");
        for (uint256 i; i < 2; ++i) {
            (bool success, bytes memory result) = address(deployer).call(request);
            require(success && keccak256(result) == keccak256(prediction), "deployment return word");
        }
        require(expected.code.length == nodes.length + 2, "cache missing");
    }

    function test_xmssCache_allDepthsAndNodeWidths() external {
        IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));
        bytes4 badLength = PorsS1XmssCache.InvalidCacheNodesLength.selector;
        for (uint8 t = 4; t <= 8; ++t) {
            for (uint256 width = 16; width <= 20; width += 4) {
                uint256 len = 4 * (2 ** uint256(t)) * width;
                bytes memory nodes = new bytes(len);
                nodes[len - 1] = 0xff;
                _verifyCacheDeploy(deployer, t, nodes);
                _expectCacheDeployError(deployer, t, new bytes(len - 1), badLength);
                _expectCacheDeployError(deployer, t, new bytes(len + 1), badLength);
            }
        }
    }

    function test_xmssCache_failedCreateReturnsCacheDeployFailed() external {
        IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));
        // 1,000,000 gas reaches CREATE2 but cannot pay the 200 gas per byte deposit of a
        // 20,482-byte runtime. The init frame runs out of gas and the retained 1/64 pays
        // for the revert.
        bytes memory nodes = new bytes(80 << 8);
        (bool ok, bytes memory ret) =
            address(deployer).call{gas: 1_000_000}(abi.encodeCall(IPorsS1XmssCache.deploy, (uint8(8), nodes)));
        require(
            !ok && keccak256(ret) == keccak256(abi.encodePacked(PorsS1XmssCache.CacheDeployFailed.selector)),
            "unexpected failed-create error"
        );
        require(deployer.computeAddress(8, nodes).code.length == 0, "failed create left code");
    }
}

contract PorsS1CacheDecoderTest is PorsS1ExtensionsTestFixtures {
    function test_xmssCache_sharedDecoderRevertsBeforeCacheErrors() external {
        require(IPorsS1XmssCache.deploy.selector == bytes4(0xb1d9e594), "deploy selector");
        require(IPorsS1XmssCache.computeAddress.selector == bytes4(0x70c6696d), "compute selector");
        address deployer = address(new PorsS1XmssCache());
        bytes memory nodes = new bytes(80 << 4);
        bytes memory request = abi.encodeCall(IPorsS1XmssCache.deploy, (4, nodes));
        // Both pass the preliminary range check. The full tail must still fit.
        (bool ok, bytes memory ret) = deployer.call(_withWord(request, 36, request.length));
        require(!ok && ret.length == 0, "offset equals size");
        (ok, ret) = deployer.call(_withWord(request, 68, request.length));
        require(!ok && ret.length == 0, "length equals size");

        vm.deal(address(this), 2);
        (ok, ret) = deployer.call{value: 2}(_withWord(request, 4, 3));
        require(!ok && ret.length == 0, "value precedes depth error");
        request = abi.encodeCall(IPorsS1XmssCache.computeAddress, (5, nodes));
        (ok, ret) = deployer.call{value: 2}(request);
        require(!ok && ret.length == 0, "value precedes length error");
    }

    // The deployer decodes (uint8, bytes) in its fallback. These cases pin the acceptance set of
    // the compiler's decoder: malformed requests revert with no data before any cache error.
    function test_xmssCache_fallbackDecoderBounds() external {
        IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));
        bytes memory nodes = new bytes(80 << 4);
        nodes[0] = 0x11;
        nodes[nodes.length - 1] = 0x22;
        bytes memory good = abi.encodeCall(IPorsS1XmssCache.computeAddress, (4, nodes));
        require(good.length == 100 + nodes.length, "canonical request length");
        bytes32 want = _cacheCall(deployer, good);
        require(want != bytes32(0), "canonical request rejected");

        // A relocated tail and trailing bytes decode to the same nodes.
        bytes memory relocated = abi.encodePacked(
            IPorsS1XmssCache.computeAddress.selector, uint256(4), uint256(96), bytes32(0), nodes.length, nodes
        );
        require(_cacheCall(deployer, relocated) == want, "relocated tail");
        require(_cacheCall(deployer, abi.encodePacked(good, hex"ff")) == want, "trailing byte");

        require(_cacheCall(deployer, hex"") == bytes32(0), "empty calldata");
        require(_cacheCall(deployer, _withWord(good, 0, 0xdeadbeef << 224)) == bytes32(0), "unknown selector");
        require(_cacheCall(deployer, _truncate(good, 3)) == bytes32(0), "selector prefix");
        require(_cacheCall(deployer, _truncate(good, 67)) == bytes32(0), "short head");
        require(_cacheCall(deployer, _truncate(good, good.length - 1)) == bytes32(0), "short tail");
        require(_cacheCall(deployer, _withWord(good, 4, 0x104)) == bytes32(0), "dirty depth byte");
        require(_cacheCall(deployer, _withWord(good, 4, 1 << 255)) == bytes32(0), "high bit in depth");
        require(_cacheCall(deployer, _withWord(good, 36, 65)) == bytes32(0), "shifted offset");
        require(_cacheCall(deployer, _withWord(good, 36, 1 << 64)) == bytes32(0), "offset above 64 bits");
        require(_cacheCall(deployer, _withWord(good, 36, type(uint256).max - 3)) == bytes32(0), "wrapping offset");
        require(_cacheCall(deployer, _withWord(good, 68, nodes.length + 1)) == bytes32(0), "length past calldata");
        require(_cacheCall(deployer, _withWord(good, 68, 1 << 64)) == bytes32(0), "length at 64-bit boundary");
        require(_cacheCall(deployer, _withWord(good, 68, 1 << 255)) == bytes32(0), "length above 64 bits");
        require(_cacheCall(deployer, _withWord(good, 68, type(uint256).max - 99)) == bytes32(0), "wrapping tail end");

        // The zero length word begins 31 bytes before the end, one byte too late.
        bytes memory pastEnd = abi.encodePacked(good, bytes32(0));
        pastEnd = _withWord(pastEnd, 36, pastEnd.length - 35);
        require(_cacheCall(deployer, pastEnd) == bytes32(0), "length word past calldata");

        // Offset zero reads the depth word as the length, so cache validation rejects length four.
        (bool called, bytes memory ret) = address(deployer).staticcall(_truncate(_withWord(good, 36, 0), 68));
        require(
            !called && keccak256(ret) == keccak256(abi.encodePacked(IPorsS1XmssCache.InvalidCacheNodesLength.selector)),
            "overlapping head length error"
        );

        bytes memory deployRequest = abi.encodeCall(IPorsS1XmssCache.deploy, (4, nodes));
        (called, ret) = address(deployer).call(_withWord(deployRequest, 4, 0x104));
        require(!called && ret.length == 0, "deploy dirty depth byte");
        (called, ret) = address(deployer).call(_withWord(deployRequest, 68, nodes.length + 1));
        require(!called && ret.length == 0, "deploy length past calldata");

        // The prediction selector never creates the cache, and neither selector accepts value.
        (called,) = address(deployer).call(good);
        require(called && deployer.computeAddress(4, nodes).code.length == 0, "prediction created code");
        vm.deal(address(this), 1);
        (called, ret) = address(deployer).call{value: 1}(deployRequest);
        require(!called && ret.length == 0, "deploy value revert");
        (called, ret) = address(deployer).call{value: 1}(good);
        require(!called && ret.length == 0, "prediction value revert");
    }

    // Returns the hash of a 32-byte result, or zero for a revert that carries no data.
    function _cacheCall(IPorsS1XmssCache deployer, bytes memory request) private view returns (bytes32) {
        (bool ok, bytes memory ret) = address(deployer).staticcall(request);
        if (!ok) {
            require(ret.length == 0, "decoder revert carried data");
            return bytes32(0);
        }
        require(ret.length == 32, "return shape");
        return keccak256(ret);
    }

    function _withWord(bytes memory input, uint256 at, uint256 value) private pure returns (bytes memory out) {
        out = abi.encodePacked(input);
        assembly {
            mstore(add(add(out, 32), at), value)
        }
    }
}

contract PorsS1ExtensionsTest is PorsS1ExtensionsTestFixtures {
    function test_xmssCache_postSigningZeroResignOnBaselineKat() external {
        string memory kjson = vm.readFile(KAT_PATH);
        string memory sjson = vm.readFile(EXTENSIONS_KAT_PATH);
        AccountSetup memory s = _extensionsS120Setup(kjson, sjson);
        _installAccount(s);

        IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));
        address cache8 = deployer.deploy(8, vm.parseJsonBytes(sjson, ".caches.t8"));
        _activateCache(s.account, cache8, 8, s.nonce, s.epoch);

        // Take the literal baseline S1-20-160 CALL signatures from pors_s1_kats.json,
        // strip 8 * 20 = 160 bytes off each tail, set mask = 0x89, and execute with zero re-signing.
        bytes memory sigLo = vm.parseJsonBytes(kjson, ".profiles[0].call.signatures[0].bytes");
        bytes memory sigHi = vm.parseJsonBytes(kjson, ".profiles[0].call.signatures[1].bytes");
        bytes memory strippedLo = _truncate(sigLo, sigLo.length - 160);
        bytes memory strippedHi = _truncate(sigHi, sigHi.length - 160);
        bytes memory cachedCall = abi.encodePacked(
            uint8(0x01),
            uint8(0x89),
            s.nonce,
            s.validUntil,
            s.to,
            uint128(s.value),
            uint16(s.data.length),
            s.data,
            strippedLo,
            strippedHi
        );

        _expectCallSuccess(s, cachedCall, cache8, 8);
    }

    function test_xmssCache_allPackagesMonotoneUpgradeAndFullPathFallback() external {
        string memory kjson = vm.readFile(KAT_PATH);
        string memory sjson = vm.readFile(EXTENSIONS_KAT_PATH);
        AccountSetup memory s = _extensionsS120Setup(kjson, sjson);
        IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));
        address cache4 = deployer.deploy(4, vm.parseJsonBytes(sjson, ".caches.t4"));
        address cache6 = deployer.deploy(6, vm.parseJsonBytes(sjson, ".caches.t6"));
        address cache8 = deployer.deploy(8, vm.parseJsonBytes(sjson, ".caches.t8"));

        // Verify monotone t upgrade: 4 -> 6 -> 8 succeeds, while same-t or downgrade reverts.
        _installAccount(s);
        _activateCache(s.account, cache4, 4, s.nonce, s.epoch);
        _rejectsRaw(s.account, abi.encodePacked(uint8(0x05), cache4), "duplicate t=4 activation");
        _activateCache(s.account, cache6, 6, s.nonce, s.epoch);
        _rejectsRaw(s.account, abi.encodePacked(uint8(0x05), cache4), "downgrade t=6 -> t=4");
        _activateCache(s.account, cache8, 8, s.nonce, s.epoch);
        _rejectsRaw(s.account, abi.encodePacked(uint8(0x05), cache6), "downgrade t=8 -> t=6");
        _rejectsRaw(s.account, abi.encodePacked(uint8(0x05), cache8), "duplicate t=8 activation");

        // Full-path fallback (mask = 0x09) still succeeds even while t=8 cache is active!
        bytes memory p4Uncached = vm.parseJsonBytes(sjson, ".packages[5].calldata");
        _expectCallSuccess(s, p4Uncached, cache8, 8);

        // Test every generated package (P0..P6 across t=0, 4, 6, 8) from clean state.
        for (uint256 i; i < 11; ++i) {
            string memory base = string.concat(".packages[", _uintStr(i), "]");
            uint8 cacheT = uint8(vm.parseJsonUint(sjson, string.concat(base, ".cache_t")));
            bytes memory payload = vm.parseJsonBytes(sjson, string.concat(base, ".calldata"));

            _installAccount(s);
            address expectedCache = address(0);
            if (cacheT == 4) {
                expectedCache = cache4;
                _activateCache(s.account, cache4, 4, s.nonce, s.epoch);
            } else if (cacheT == 6) {
                expectedCache = cache6;
                _activateCache(s.account, cache6, 6, s.nonce, s.epoch);
            } else if (cacheT == 8) {
                expectedCache = cache8;
                _activateCache(s.account, cache8, 8, s.nonce, s.epoch);
            }
            _expectCallSuccess(s, payload, expectedCache, cacheT);
        }
    }

    function test_xmssCache_s1_16_128_16byteNodesAndFallback() external {
        string memory kjson = vm.readFile(KAT_PATH);
        string memory sjson = vm.readFile(EXTENSIONS_KAT_PATH);
        AccountSetup memory s = _extensionsS120Setup(kjson, sjson);
        s.paramId = 3;
        for (uint256 slot; slot < 4; ++slot) {
            string memory key = string.concat(".s1_16_128_cached.keys[", _uintStr(slot), "]");
            s.roots[slot] = bytes20(vm.parseJsonBytes(sjson, string.concat(key, ".root")));
            s.tags[slot] = uint32(vm.parseJsonUint(sjson, string.concat(key, ".key_tag")));
        }

        IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));
        bytes memory nodes = vm.parseJsonBytes(sjson, ".s1_16_128_cached.cache_nodes");
        address cache16 = deployer.deploy(4, nodes);

        // Fresh/uncached chain: full-path succeeds, cached reverts.
        _installAccount(s);
        bytes memory uncached = vm.parseJsonBytes(sjson, ".s1_16_128_cached.uncached_calldata");
        bytes memory cached = vm.parseJsonBytes(sjson, ".s1_16_128_cached.cached_calldata");
        _rejectsCall(s, cached, "cached 16B CALL before activation");
        _expectCallSuccess(s, uncached, address(0), 0);

        // Activated chain: cached 16B CALL succeeds and preserves slot 4 cache fields.
        _installAccount(s);
        nodes[15] ^= bytes1(uint8(1));
        address badCache = deployer.deploy(4, nodes);
        _rejectsRaw(s.account, abi.encodePacked(uint8(0x05), badCache), "tampered 16B cache node");
        _activateCache(s.account, cache16, 4, s.nonce, s.epoch);
        _expectCallSuccess(s, cached, cache16, 4);
    }
}

contract PorsS1ExtensionsRekeyTest is PorsS1ExtensionsTestFixtures {
    function test_xmssCache_rejectsMalformedActivationAndClearsOnAllRekeyOps() external {
        string memory kjson = vm.readFile(KAT_PATH);
        string memory sjson = vm.readFile(EXTENSIONS_KAT_PATH);
        AccountSetup memory s = _extensionsS120Setup(kjson, sjson);
        _installAccount(s);

        IPorsS1XmssCache deployer = IPorsS1XmssCache(address(new PorsS1XmssCache()));
        bytes memory validNodes4 = vm.parseJsonBytes(sjson, ".caches.t4");
        address cache4 = deployer.deploy(4, validNodes4);

        // Cached CALL rejected before activation.
        bytes memory p2Cached = vm.parseJsonBytes(sjson, ".packages[3].calldata");
        _rejectsCall(s, p2Cached, "cached CALL without active cache");

        // Malformed op 0x05 envelopes rejected.
        _rejectsRaw(s.account, abi.encodePacked(uint8(0x05)), "truncated 0x05");
        _rejectsRaw(s.account, abi.encodePacked(uint8(0x05), cache4, uint8(0)), "trailing byte 0x05");
        _rejectsRaw(s.account, abi.encodePacked(uint8(0x05), address(0)), "zero address cache");
        _rejectsRaw(s.account, abi.encodePacked(uint8(0x05), s.account), "non-STOP executable contract as cache");

        vm.deal(address(this), 1 wei);
        (bool okVal,) = s.account.call{value: 1 wei, gas: GAS_CAP}(abi.encodePacked(uint8(0x05), cache4));
        require(!okVal, "0x05 with nonzero ETH value must revert");

        // Wrong Merkle node inside properly framed cache contract rejected by on-chain root check.
        bytes memory tamperedNodes = abi.encodePacked(validNodes4);
        tamperedNodes[17] = tamperedNodes[17] ^ bytes1(uint8(0x01));
        address badCache = deployer.deploy(4, tamperedNodes);
        _rejectsRaw(s.account, abi.encodePacked(uint8(0x05), badCache), "tampered Merkle subtree cache");

        // Valid activation succeeds, and corrupted cached signature reverts.
        _activateCache(s.account, cache4, 4, s.nonce, s.epoch);
        bytes memory corruptedCached = abi.encodePacked(p2Cached);
        corruptedCached[corruptedCached.length - 1] = corruptedCached[corruptedCached.length - 1] ^ bytes1(uint8(1));
        _rejectsCall(s, corruptedCached, "corrupted cached XMSS sibling");

        _assertAllRekeyOpsClearCache(kjson, sjson, cache4);
    }

    function _assertAllRekeyOpsClearCache(string memory kjson, string memory sjson, address cache4) private {
        AccountSetup memory ar = _autoRekeySetup(kjson, sjson, 0);
        bytes memory rekey02 = vm.parseJsonBytes(kjson, ".profiles[0].rekey.calldata");
        bytes memory callRekey03 = vm.parseJsonBytes(sjson, ".auto_rekey[0].call_rekey_03");
        bytes memory carry04 = vm.parseJsonBytes(sjson, ".auto_rekey[0].carry_04");

        // Case A: op 0x02 clears cache bits in slot 4.
        _installAccount(ar);
        vm.store(ar.account, bytes32(uint256(4)), _slot4(cache4, 4, ar.nonce, ar.epoch));
        (bool ok02,) = ar.account.call{gas: GAS_CAP}(rekey02);
        require(ok02, "REKEY 0x02 failed");
        require(vm.load(ar.account, bytes32(uint256(4))) == _slot4(address(0), 0, ar.nonce, 3), "0x02 left stale cache");

        // Case B: op 0x03 clears cache bits in slot 4.
        _installAccount(ar);
        vm.store(ar.account, bytes32(uint256(4)), _slot4(cache4, 4, ar.nonce, ar.epoch));
        (bool ok03,) = ar.account.call{gas: GAS_CAP}(callRekey03);
        require(ok03, "CALLREKEY 0x03 failed");
        require(
            vm.load(ar.account, bytes32(uint256(4))) == _slot4(address(0), 0, ar.nonce + 1, 3), "0x03 left stale cache"
        );

        // Case C: op 0x04 on relay chain clears cache bits in slot 4 without touching nonce.
        _installAccount(ar);
        vm.chainId(ar.relayChainId);
        vm.store(ar.account, bytes32(uint256(4)), _slot4(cache4, 4, ar.nonce, ar.epoch));
        (bool ok04,) = ar.account.call{gas: GAS_CAP}(carry04);
        require(ok04, "CARRY 0x04 failed");
        require(vm.load(ar.account, bytes32(uint256(4))) == _slot4(address(0), 0, ar.nonce, 3), "0x04 left stale cache");
    }

    function test_callRekey03_spendAndRekeyHomeChain_allProfiles() external {
        string memory kjson = vm.readFile(KAT_PATH);
        string memory sjson = vm.readFile(EXTENSIONS_KAT_PATH);
        for (uint256 i; i < 3; ++i) {
            _checkCallRekey03Profile(kjson, sjson, i);
        }
    }

    function _checkCallRekey03Profile(string memory kjson, string memory sjson, uint256 i) private {
        AccountSetup memory s = _autoRekeySetup(kjson, sjson, i);
        string memory base = string.concat(".auto_rekey[", _uintStr(i), "]");
        bytes memory cr03 = vm.parseJsonBytes(sjson, string.concat(base, ".call_rekey_03"));
        uint32 newEpoch = uint32(vm.parseJsonUint(sjson, string.concat(base, ".new_epoch")));
        (bytes20[4] memory newRoots, uint32[4] memory newTags) = _parseConfig(sjson, string.concat(base, ".new_config"));

        // Target revert bubbles up and atomically rolls back BOTH spend AND rekey.
        _installAccount(s);
        vm.etch(s.to, type(RevertingTarget).runtimeCode);
        bytes32 beforeHash = _stateHash(s.account);
        uint256 beforeBal = s.account.balance;
        (bool revOk, bytes memory revData) = s.account.call{gas: GAS_CAP}(cr03);
        require(!revOk, "0x03 must bubble target revert");
        require(
            keccak256(revData) == keccak256(abi.encodeWithSelector(RevertingTarget.TargetFailed.selector, s.value)),
            "0x03 revert payload mismatch"
        );
        require(_stateHash(s.account) == beforeHash, "0x03 mutated state on target revert");
        require(s.account.balance == beforeBal, "0x03 moved ETH on target revert");

        // Positive execution on home chain: transfers ETH, forwards data, increments nonce, writes new config + epoch.
        _installAccount(s);
        uint256 bal0 = s.account.balance;
        (bool ok,) = s.account.call{gas: GAS_CAP}(cr03);
        require(ok, "valid 0x03 rejected");

        CallTarget target = CallTarget(payable(s.to));
        require(target.hits() == 1, "0x03 target hits");
        require(target.lastValue() == s.value, "0x03 target value");
        require(keccak256(target.lastData()) == keccak256(s.data), "0x03 target data");
        require(s.account.balance == bal0 - s.value, "0x03 account balance");
        require(
            vm.load(s.account, bytes32(uint256(4))) == _slot4(address(0), 0, s.nonce + 1, newEpoch),
            "0x03 slot4 nonce/epoch"
        );
        _assertConfigSlots(s.account, newRoots, newTags);
    }

    function test_carry04_homeChainRefusalAndLaggingChainRelay_allProfiles() external {
        string memory kjson = vm.readFile(KAT_PATH);
        string memory sjson = vm.readFile(EXTENSIONS_KAT_PATH);
        for (uint256 i; i < 3; ++i) {
            _checkCarry04Profile(kjson, sjson, i);
        }
    }

    function _checkCarry04Profile(string memory kjson, string memory sjson, uint256 i) private {
        AccountSetup memory s = _autoRekeySetup(kjson, sjson, i);
        string memory base = string.concat(".auto_rekey[", _uintStr(i), "]");
        bytes memory cr03 = vm.parseJsonBytes(sjson, string.concat(base, ".call_rekey_03"));
        bytes memory carry04 = vm.parseJsonBytes(sjson, string.concat(base, ".carry_04"));
        uint32 newEpoch = uint32(vm.parseJsonUint(sjson, string.concat(base, ".new_epoch")));
        (bytes20[4] memory newRoots, uint32[4] memory newTags) = _parseConfig(sjson, string.concat(base, ".new_config"));

        _installAccount(s);
        // 1. MUST refuse 0x04 on home chain (anti-front-running guard: prevents dropping user's 0x03 spend).
        _rejectsCall(s, carry04, "0x04 CARRY accepted on home chain");

        // 2. Switch to lagging/remote chain with different nonce AND long past validUntil expiry:
        //    0x03 MUST fail (wrong chainId), while 0x04 MUST apply ONLY the rekey (no spend, nonce untouched!).
        uint32 remoteNonce = s.nonce + 42;
        vm.chainId(s.relayChainId);
        vm.warp(uint256(s.validUntil) + 365 days);
        vm.store(s.account, bytes32(uint256(4)), _slot4(address(0), 0, remoteNonce, s.epoch));
        _rejectsCall(s, cr03, "0x03 accepted on remote chain");

        // Nonzero msg.value on 0x04 must also be rejected so relayers cannot trap ETH.
        vm.deal(address(this), 1 wei);
        (bool valOk,) = s.account.call{value: 1 wei, gas: GAS_CAP}(carry04);
        require(!valOk, "0x04 with ETH value must revert");

        uint256 balBefore = s.account.balance;
        (bool ok,) = s.account.call{gas: GAS_CAP}(carry04);
        require(ok, "valid 0x04 CARRY rejected on remote chain");

        require(CallTarget(payable(s.to)).hits() == 0, "0x04 must never execute external CALL");
        require(s.account.balance == balBefore, "0x04 must never transfer ETH");
        require(
            vm.load(s.account, bytes32(uint256(4))) == _slot4(address(0), 0, remoteNonce, newEpoch),
            "0x04 must update epoch and keep remote nonce untouched"
        );
        _assertConfigSlots(s.account, newRoots, newTags);

        // 3. Replaying 0x04 on the synced remote chain reverts.
        _rejectsCall(s, carry04, "replayed 0x04 CARRY accepted");
    }

    function _assertConfigSlots(address account, bytes20[4] memory roots, uint32[4] memory tags) private view {
        for (uint256 slot; slot < 4; ++slot) {
            require(vm.load(account, bytes32(slot)) == _keyWord(roots[slot], tags[slot]), "updated key slot mismatch");
        }
    }
}

contract PorsS1ExtensionsInvalidRekeyTest is PorsS1ExtensionsTestFixtures {
    function test_callRekeyAndCarry_replayNonceExpiryAndStrictlyIncreasingEpoch() external {
        string memory kjson = vm.readFile(KAT_PATH);
        string memory sjson = vm.readFile(EXTENSIONS_KAT_PATH);
        for (uint256 i; i < 3; ++i) {
            AccountSetup memory s = _autoRekeySetup(kjson, sjson, i);
            string memory base = string.concat(".auto_rekey[", _uintStr(i), "]");
            bytes memory cr03 = vm.parseJsonBytes(sjson, string.concat(base, ".call_rekey_03"));
            bytes memory carry04 = vm.parseJsonBytes(sjson, string.concat(base, ".carry_04"));
            uint32 newEpoch = uint32(vm.parseJsonUint(sjson, string.concat(base, ".new_epoch")));

            // Wrong nonce & expiry on 0x03.
            _installAccount(s);
            vm.store(s.account, bytes32(uint256(4)), _slot4(address(0), 0, s.nonce + 1, s.epoch));
            _rejectsCall(s, cr03, "0x03 stale nonce");
            vm.store(s.account, bytes32(uint256(4)), _slot4(address(0), 0, 0xffffffff, s.epoch));
            _rejectsCall(s, cr03, "0x03 u32::MAX nonce");
            vm.store(s.account, bytes32(uint256(4)), _slot4(address(0), 0, s.nonce, s.epoch));
            vm.warp(uint256(s.validUntil) + 1);
            _rejectsCall(s, cr03, "0x03 expired");
            vm.warp(s.timestamp);

            // Strictly increasing epoch rule on 0x03 (signing keys intact, so only epoch rule rejects).
            vm.store(s.account, bytes32(uint256(4)), _slot4(address(0), 0, s.nonce, newEpoch));
            _rejectsCall(s, cr03, "0x03 newEpoch == epoch");
            vm.store(s.account, bytes32(uint256(4)), _slot4(address(0), 0, s.nonce, newEpoch + 1));
            _rejectsCall(s, cr03, "0x03 newEpoch < epoch");
            // Positive control at newEpoch - 1:
            vm.store(s.account, bytes32(uint256(4)), _slot4(address(0), 0, s.nonce, newEpoch - 1));
            (bool ok03,) = s.account.call{gas: GAS_CAP}(cr03);
            require(ok03, "0x03 positive control at newEpoch - 1 failed");
            _rejectsCall(s, cr03, "0x03 immediate replay");

            // Strictly increasing epoch rule on 0x04 (remote chain).
            _installAccount(s);
            vm.chainId(s.relayChainId);
            vm.store(s.account, bytes32(uint256(4)), _slot4(address(0), 0, s.nonce, newEpoch));
            _rejectsCall(s, carry04, "0x04 newEpoch == epoch");
            vm.store(s.account, bytes32(uint256(4)), _slot4(address(0), 0, s.nonce, newEpoch + 1));
            _rejectsCall(s, carry04, "0x04 newEpoch < epoch");
            vm.store(s.account, bytes32(uint256(4)), _slot4(address(0), 0, s.nonce, newEpoch - 1));
            (bool ok04,) = s.account.call{gas: GAS_CAP}(carry04);
            require(ok04, "0x04 positive control at newEpoch - 1 failed");
        }
    }

    function test_callRekeyAndCarry_rejectsSignedMalformedConfigsAfterSigVerify() external {
        string[4] memory expectedCases =
            ["duplicate_root", "duplicate_key_tag", "bad_slot_parity", "nonzero_root_padding"];
        string memory kjson = vm.readFile(KAT_PATH);
        string memory sjson = vm.readFile(EXTENSIONS_KAT_PATH);

        for (uint256 i; i < 4; ++i) {
            string memory base = string.concat(".bad_call_rekey[", _uintStr(i), "]");
            string memory caseName = vm.parseJsonString(sjson, string.concat(base, ".case"));
            require(keccak256(bytes(caseName)) == keccak256(bytes(expectedCases[i])), "bad_call_rekey case order");

            uint8 paramId = uint8(vm.parseJsonUint(sjson, string.concat(base, ".param_id")));
            AccountSetup memory s = _autoRekeySetup(kjson, sjson, paramId == 1 ? 0 : 2);
            (s.roots, s.tags) = _parseConfig(sjson, string.concat(base, ".current_keys"));

            bytes memory bad03 = vm.parseJsonBytes(sjson, string.concat(base, ".call_rekey_03"));
            bytes memory bad04 = vm.parseJsonBytes(sjson, string.concat(base, ".carry_04"));

            // Home chain: bad03 rejected AFTER both signatures verify.
            _installAccount(s);
            _rejectsCall(s, bad03, caseName);
            require(
                _gasToReject(s.account, bad03) > _gasToReject(s.account, _flipLast(bad03)),
                "0x03 rejected before config validation"
            );

            // Relay chain: bad04 rejected AFTER both signatures verify.
            _installAccount(s);
            vm.chainId(s.relayChainId);
            _rejectsCall(s, bad04, caseName);
            require(
                _gasToReject(s.account, bad04) > _gasToReject(s.account, _flipLast(bad04)),
                "0x04 rejected before config validation"
            );
        }
    }

    function test_constructor_rejectsAnyNonzeroRootPaddingForParamId3() external {
        string memory kjson = vm.readFile(KAT_PATH);
        string memory sjson = vm.readFile(EXTENSIONS_KAT_PATH);
        AccountSetup memory s = _extensionsS120Setup(kjson, sjson);
        s.paramId = 3;
        (s.roots, s.tags) = _parseConfig(sjson, ".s1_16_128_cached.keys");

        // Control: canonical zero-padded 16-byte roots deploy.
        vm.prank(s.factory);
        deployFixture(vm, ACCOUNT_ARTIFACT, abi.encode(s.salt, s.paramId, s.roots, s.tags));

        // Nonzero padding in any of the 4 trailing bytes must revert, including
        // values with bit 0 clear (a bitwise and(eq(..), ..) only tested bit 0).
        for (uint256 b; b < 4; ++b) {
            bytes20[4] memory bad = [s.roots[0], s.roots[1], s.roots[2], s.roots[3]];
            bad[1] = bad[1] | bytes20(uint160(uint256(0x02) << (8 * b)));
            vm.prank(s.factory);
            vm.expectRevert();
            deployFixture(vm, ACCOUNT_ARTIFACT, abi.encode(s.salt, s.paramId, bad, s.tags));
        }
    }
}
