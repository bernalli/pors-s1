// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// Dependency-free Foundry suite for PORS-S1 (SPEC §4.4, §4.6).
// The Foundry project must grant read access to the KATs:
//   fs_permissions = [{ access = "read", path = "../vectors" }]

import {IPorsS1Factory} from "../src/PorsS1Factory.sol";

interface Vm {
    function getCode(string calldata artifact) external view returns (bytes memory);
    function readFile(string calldata path) external view returns (string memory);
    function parseJsonUint(string calldata json, string calldata key) external pure returns (uint256);
    function parseJsonAddress(string calldata json, string calldata key) external pure returns (address);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonBytes32(string calldata json, string calldata key) external pure returns (bytes32);
    function parseJsonString(string calldata json, string calldata key) external pure returns (string memory);
    function prank(address sender) external;
    function etch(address target, bytes calldata code) external;
    function chainId(uint256 id) external;
    function warp(uint256 timestamp) external;
    function deal(address account, uint256 balance) external;
    function store(address target, bytes32 slot, bytes32 value) external;
    function load(address target, bytes32 slot) external view returns (bytes32);
    function expectRevert() external;
}

// Load creation code from artifacts to keep test runtimes below EIP-170.
function deployFixture(Vm vm, string memory artifact, bytes memory args) returns (address deployed) {
    bytes memory init = bytes.concat(vm.getCode(artifact), args);
    assembly {
        deployed := create(0, add(init, 32), mload(init))
    }
    require(deployed != address(0), "fixture deployment failed");
}

/// @dev Etched at `call.to`. Records what the account forwarded.
contract CallTarget {
    uint256 public hits; // slot 0
    uint256 public lastValue; // slot 1
    bytes public lastData; // slot 2

    /// @dev Plain transfers are not recorded. Every KAT CALL carries data.
    receive() external payable {}

    fallback() external payable {
        ++hits;
        lastValue = msg.value;
        lastData = msg.data;
    }
}

/// @dev Etched at `call.to` to check that the account bubbles up reverts.
contract RevertingTarget {
    error TargetFailed(uint256 value);

    fallback() external payable {
        revert TargetFailed(msg.value);
    }
}

abstract contract PorsS1TestFixtures {
    address internal constant HEVM_ADDRESS = address(uint160(uint256(keccak256("hevm cheat code"))));
    Vm internal constant vm = Vm(HEVM_ADDRESS);

    string internal constant KAT_PATH = "../vectors/pors_s1_kats.json";
    string internal constant BAD_REKEY_KAT_PATH = "../vectors/pors_s1_bad_rekey_kats.json";
    string internal constant ACCOUNT_ARTIFACT = "PorsS1Account.sol:PorsS1Account";
    uint256 internal constant PROFILES = 3;
    /// @dev Bounds each account call, so one bad input cannot drain the test's gas.
    uint256 internal constant GAS_CAP = 5_000_000;
    /// @dev Bounds each factory deploy: a CREATE2 collision burns all forwarded gas.
    uint256 internal constant DEPLOY_GAS_CAP = 10_000_000;
    uint256 internal constant CALL_HEADER = 52; // up to `data`
    uint256 internal constant REKEY_HEADER = 102; // up to `sig_lo`

    struct Fixture {
        string name;
        address factory;
        address account;
        address to;
        bytes32 salt;
        uint256 chainId;
        uint256 timestamp;
        uint8 mask;
        uint8 paramId;
        uint32 epoch;
        bytes20[4] roots;
        uint32[4] tags;
        uint32 nonce;
        uint64 validUntil;
        uint256 value;
        bytes data;
        bytes callData;
        bytes callSigLo;
        bytes callSigHi;
        uint32 newEpoch;
        bytes20[4] newRoots;
        uint32[4] newTags;
        bytes rekeyData;
        bytes rekeySigLo;
        bytes rekeySigHi;
    }

    // ------------------------------------------------------------------
    // Setup and state
    // ------------------------------------------------------------------

    /// @dev Deploy as the KAT factory, then move the runtime and state to the KAT account address.
    function _install(Fixture memory f) internal {
        vm.chainId(f.chainId);
        vm.warp(f.timestamp);

        vm.prank(f.factory);
        address deployed = deployFixture(vm, ACCOUNT_ARTIFACT, abi.encode(f.salt, f.paramId, f.roots, f.tags));
        bytes memory code = deployed.code;
        _check(code.length != 0 && code.length <= 24_576, f, "runtime code size");
        _checkInitialSlots(f, deployed);

        vm.etch(f.account, code);
        _storeKeys(f, f.roots, f.tags);
        _setCounters(f, f.nonce, f.epoch);
        // The KAT value (~2.3e37 wei) exceeds 1e30, so fund on top of it.
        vm.deal(f.account, f.value + 1e30);

        vm.etch(f.to, type(CallTarget).runtimeCode);
        // All profiles share `to`: clear the previous profile's records.
        for (uint256 slot; slot < 3; ++slot) {
            vm.store(f.to, bytes32(slot), bytes32(0));
        }
        vm.deal(f.to, 0);
    }

    /// @dev Checks the state left by the constructor: the four keys, then zero counters.
    function _checkInitialSlots(Fixture memory f, address deployed) internal view {
        for (uint256 slot; slot < 4; ++slot) {
            _check(
                vm.load(deployed, bytes32(slot)) == _slotWord(f.roots[slot], f.tags[slot]), f, "constructor key slot"
            );
        }
        _check(vm.load(deployed, bytes32(uint256(4))) == bytes32(0), f, "constructor counters");
    }

    function _storeKeys(Fixture memory f, bytes20[4] memory roots, uint32[4] memory tags) internal {
        for (uint256 slot; slot < 4; ++slot) {
            vm.store(f.account, bytes32(slot), _slotWord(roots[slot], tags[slot]));
        }
    }

    function _setCounters(Fixture memory f, uint32 nonce, uint32 epoch) internal {
        vm.store(f.account, bytes32(uint256(4)), _counterWord(nonce, epoch));
    }

    function _slotWord(bytes20 root, uint32 tag) private pure returns (bytes32) {
        return bytes32((uint256(uint160(root)) << 32) | uint256(tag));
    }

    function _counterWord(uint32 nonce, uint32 epoch) private pure returns (bytes32) {
        return bytes32((uint256(nonce) << 32) | uint256(epoch));
    }

    function _stateHash(Fixture memory f) internal view returns (bytes32 digest) {
        for (uint256 slot; slot < 5; ++slot) {
            digest = keccak256(abi.encode(digest, vm.load(f.account, bytes32(slot))));
        }
    }

    // ------------------------------------------------------------------
    // Calls and assertions
    // ------------------------------------------------------------------

    function _exec(Fixture memory f, bytes memory input) internal returns (bool ok, bytes memory result) {
        (ok, result) = f.account.call{gas: GAS_CAP}(input);
    }

    function _succeedsCall(Fixture memory f) internal {
        uint256 beforeBalance = f.account.balance;
        bytes32[4] memory keys;
        for (uint256 slot; slot < 4; ++slot) {
            keys[slot] = vm.load(f.account, bytes32(slot));
        }

        (bool ok,) = _exec(f, f.callData);

        _check(ok, f, "valid CALL rejected");
        CallTarget target = CallTarget(payable(f.to));
        _check(target.hits() == 1, f, "target hit count");
        _check(target.lastValue() == f.value, f, "forwarded value");
        _check(keccak256(target.lastData()) == keccak256(f.data), f, "forwarded data");
        _check(f.to.balance == f.value, f, "target balance");
        _check(f.account.balance == beforeBalance - f.value, f, "account balance");
        _check(
            vm.load(f.account, bytes32(uint256(4))) == _counterWord(f.nonce + 1, f.epoch),
            f,
            "nonce must increment and epoch stay"
        );
        for (uint256 slot; slot < 4; ++slot) {
            _check(vm.load(f.account, bytes32(slot)) == keys[slot], f, "CALL changed a key slot");
        }
    }

    function _succeedsRekey(Fixture memory f, uint32 expectedNonce) internal {
        (bool ok,) = _exec(f, f.rekeyData);

        _check(ok, f, "valid REKEY rejected");
        for (uint256 slot; slot < 4; ++slot) {
            _check(vm.load(f.account, bytes32(slot)) == _slotWord(f.newRoots[slot], f.newTags[slot]), f, "rekeyed slot");
        }
        _check(
            vm.load(f.account, bytes32(uint256(4))) == _counterWord(expectedNonce, f.newEpoch),
            f,
            "epoch must update and nonce stay"
        );
    }

    function _rejects(Fixture memory f, bytes memory input, string memory what) internal {
        bytes32 beforeState = _stateHash(f);
        uint256 beforeBalance = f.account.balance;
        uint256 beforeHits = CallTarget(payable(f.to)).hits();

        (bool ok,) = _exec(f, input);

        _check(!ok, f, what);
        _check(_stateHash(f) == beforeState, f, "rejected input changed state");
        _check(f.account.balance == beforeBalance, f, "rejected input moved ETH");
        _check(CallTarget(payable(f.to)).hits() == beforeHits, f, "rejected input reached target");
    }

    /// @dev Gas used by a rejected call. Reads `input` in place, so the result
    /// excludes the caller's memory expansion.
    function _gasToReject(Fixture memory f, bytes memory input) internal returns (uint256 spent) {
        address account = f.account;
        bool ok;
        assembly {
            let start := gas()
            ok := call(GAS_CAP, account, 0, add(input, 32), mload(input), 0, 0)
            spent := sub(start, gas())
        }
        _check(!ok, f, "gas probe accepted");
    }

    /// @dev Flips one bit in each signature region of both signatures.
    function _rejectsFlippedSignatures(Fixture memory f, bytes memory input, uint256 lo, uint256 loLength) internal {
        uint256 hi = lo + loLength;
        _rejects(f, _flip(input, lo), "sig_lo R");
        _rejects(f, _flip(input, lo + 16), "sig_lo ctrF");
        _rejects(f, _flip(input, lo + 20), "sig_lo ctrW");
        _rejects(f, _flip(input, lo + 23), "sig_lo PORS secret");
        _rejects(f, _flip(input, hi - 1), "sig_lo XMSS path");
        _rejects(f, _flip(input, hi + 23), "sig_hi PORS secret");
        _rejects(f, _flip(input, input.length - 1), "sig_hi XMSS path");
    }

    function _constructorReverts(Fixture memory f, uint8 paramId, bytes20[4] memory roots) internal {
        vm.prank(f.factory);
        vm.expectRevert();
        deployFixture(vm, ACCOUNT_ARTIFACT, abi.encode(f.salt, paramId, roots, f.tags));
    }

    function _check(bool condition, Fixture memory f, string memory what) internal pure {
        if (!condition) revert(string.concat(f.name, ": ", what));
    }

    // ------------------------------------------------------------------
    // Byte helpers (each returns a fresh copy)
    // ------------------------------------------------------------------

    function _truncate(bytes memory input, uint256 length) internal pure returns (bytes memory out) {
        require(length <= input.length, "truncate");
        out = abi.encodePacked(input);
        assembly {
            mstore(out, length)
        }
    }

    function _flip(bytes memory input, uint256 offset) internal pure returns (bytes memory out) {
        out = abi.encodePacked(input);
        out[offset] = out[offset] ^ bytes1(uint8(1));
    }

    function _setByte(bytes memory input, uint256 offset, uint8 value) internal pure returns (bytes memory out) {
        out = abi.encodePacked(input);
        out[offset] = bytes1(value);
    }

    /// @dev Overwrites `out` in place.
    function _put(bytes memory out, uint256 offset, bytes memory patch) internal pure {
        for (uint256 i; i < patch.length; ++i) {
            out[offset + i] = patch[i];
        }
    }

    // ------------------------------------------------------------------
    // KAT loading
    // ------------------------------------------------------------------

    function _fixture(string memory json, uint256 i) internal pure returns (Fixture memory f) {
        string memory base = string.concat(".profiles[", _digit(i), "]");
        _loadHeader(f, json);
        _loadKeys(f, json, base);
        _loadCall(f, json, string.concat(base, ".call"));
        _loadRekey(f, json, string.concat(base, ".rekey"));
    }

    /// @dev Uses the account context and current config of a bad-REKEY case. The
    /// main KATs of the same profile supply the nonce and the valid control REKEY.
    function _badRekeyFixture(string memory json, string memory badJson, string memory base)
        internal
        pure
        returns (Fixture memory f)
    {
        uint256 paramId = vm.parseJsonUint(badJson, string.concat(base, ".param_id"));
        f = _fixture(json, paramId - 1);
        require(f.paramId == paramId, "KAT profile order");
        _loadHeader(f, badJson);
        f.name = vm.parseJsonString(badJson, string.concat(base, ".case"));
        for (uint256 slot; slot < 4; ++slot) {
            string memory key = string.concat(base, ".current_config[", _digit(slot), "]");
            f.roots[slot] = bytes20(vm.parseJsonBytes(badJson, string.concat(key, ".root")));
            f.tags[slot] = uint32(vm.parseJsonUint(badJson, string.concat(key, ".key_tag")));
        }
    }

    function _loadHeader(Fixture memory f, string memory json) internal pure {
        f.factory = vm.parseJsonAddress(json, ".factory");
        f.account = vm.parseJsonAddress(json, ".account");
        f.salt = vm.parseJsonBytes32(json, ".birth_salt");
        f.chainId = vm.parseJsonUint(json, ".chain_id");
        f.timestamp = vm.parseJsonUint(json, ".timestamp");
        f.mask = uint8(vm.parseJsonUint(json, ".mask"));
        f.epoch = uint32(vm.parseJsonUint(json, ".epoch"));
    }

    function _loadKeys(Fixture memory f, string memory json, string memory base) private pure {
        f.name = vm.parseJsonString(json, string.concat(base, ".profile"));
        f.paramId = uint8(vm.parseJsonUint(json, string.concat(base, ".param_id")));
        for (uint256 slot; slot < 4; ++slot) {
            string memory key = string.concat(base, ".keys[", _digit(slot), "]");
            require(vm.parseJsonUint(json, string.concat(key, ".slot")) == slot, "KAT slot order");
            f.tags[slot] = uint32(vm.parseJsonUint(json, string.concat(key, ".key_tag")));
            // `stored_root` is always 20 bytes (16-byte roots are zero padded).
            f.roots[slot] = bytes20(vm.parseJsonBytes(json, string.concat(key, ".stored_root")));
        }
    }

    function _loadCall(Fixture memory f, string memory json, string memory base) private pure {
        f.nonce = uint32(vm.parseJsonUint(json, string.concat(base, ".nonce")));
        f.validUntil = uint64(vm.parseJsonUint(json, string.concat(base, ".valid_until")));
        f.to = vm.parseJsonAddress(json, string.concat(base, ".to"));
        // Stored as a decimal string in the JSON.
        f.value = vm.parseJsonUint(json, string.concat(base, ".value"));
        f.data = vm.parseJsonBytes(json, string.concat(base, ".data"));
        f.callData = vm.parseJsonBytes(json, string.concat(base, ".calldata"));
        f.callSigLo = vm.parseJsonBytes(json, string.concat(base, ".signatures[0].bytes"));
        f.callSigHi = vm.parseJsonBytes(json, string.concat(base, ".signatures[1].bytes"));
    }

    function _loadRekey(Fixture memory f, string memory json, string memory base) private pure {
        f.newEpoch = uint32(vm.parseJsonUint(json, string.concat(base, ".new_epoch")));
        for (uint256 slot; slot < 4; ++slot) {
            string memory key = string.concat(base, ".config[", _digit(slot), "]");
            f.newRoots[slot] = bytes20(vm.parseJsonBytes(json, string.concat(key, ".root")));
            f.newTags[slot] = uint32(vm.parseJsonUint(json, string.concat(key, ".key_tag")));
        }
        f.rekeyData = vm.parseJsonBytes(json, string.concat(base, ".calldata"));
        f.rekeySigLo = vm.parseJsonBytes(json, string.concat(base, ".signatures[0].bytes"));
        f.rekeySigHi = vm.parseJsonBytes(json, string.concat(base, ".signatures[1].bytes"));
    }

    function _encodeCall(Fixture memory f) internal pure returns (bytes memory) {
        require(f.value <= type(uint128).max && f.data.length <= type(uint16).max, "KAT range");
        bytes memory head = abi.encodePacked(uint8(1), f.mask, f.nonce, f.validUntil, f.to);
        bytes memory body = abi.encodePacked(uint128(f.value), uint16(f.data.length), f.data);
        return abi.encodePacked(head, body, f.callSigLo, f.callSigHi);
    }

    function _encodeRekey(Fixture memory f) internal pure returns (bytes memory out) {
        out = abi.encodePacked(uint8(2), f.mask, f.newEpoch);
        for (uint256 slot; slot < 4; ++slot) {
            out = abi.encodePacked(out, f.newRoots[slot], f.newTags[slot]);
        }
        out = abi.encodePacked(out, f.rekeySigLo, f.rekeySigHi);
    }

    struct Sizes {
        uint256 n;
        uint256 fixedNodes; // k + L + h
        uint256 mMax;
    }

    function _checkSignatureLengths(string memory json, uint256 i, Fixture memory f) internal pure {
        string memory base = string.concat(".profiles[", _digit(i), "]");
        Sizes memory s;
        s.n = vm.parseJsonUint(json, string.concat(base, ".n"));
        s.fixedNodes = vm.parseJsonUint(json, string.concat(base, ".k"));
        s.fixedNodes += vm.parseJsonUint(json, string.concat(base, ".L"));
        s.fixedNodes += vm.parseJsonUint(json, string.concat(base, ".h"));
        s.mMax = vm.parseJsonUint(json, string.concat(base, ".m_max"));

        string memory callSigs = string.concat(base, ".call.signatures");
        string memory rekeySigs = string.concat(base, ".rekey.signatures");
        _checkSignature(f, s, f.callSigLo, vm.parseJsonUint(json, string.concat(callSigs, "[0].m_auth")));
        _checkSignature(f, s, f.callSigHi, vm.parseJsonUint(json, string.concat(callSigs, "[1].m_auth")));
        _checkSignature(f, s, f.rekeySigLo, vm.parseJsonUint(json, string.concat(rekeySigs, "[0].m_auth")));
        _checkSignature(f, s, f.rekeySigHi, vm.parseJsonUint(json, string.concat(rekeySigs, "[1].m_auth")));
    }

    /// @dev Signature length is 23 + n * (k + m + L + h).
    function _checkSignature(Fixture memory f, Sizes memory s, bytes memory signature, uint256 m) private pure {
        _check(m <= s.mMax, f, "m_auth > m_max");
        _check(signature.length == 23 + s.n * (s.fixedNodes + m), f, "signature length");
    }

    function _digit(uint256 value) internal pure returns (string memory) {
        require(value < 10, "digit");
        return string(abi.encodePacked(bytes("0123456789")[value]));
    }
}

contract PorsS1Test is PorsS1TestFixtures {
    function test_kats_matchWireFormat() external view {
        string memory json = vm.readFile(KAT_PATH);
        bytes20 expectedP = bytes20(vm.parseJsonBytes(json, ".p"));
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            _check(
                bytes20(keccak256(abi.encodePacked("CALSHRINCS:P", f.factory, f.salt))) == expectedP, f, "P derivation"
            );
            _check(f.paramId == i + 1, f, "paramId order");
            _check(keccak256(_encodeCall(f)) == keccak256(f.callData), f, "CALL encoding");
            _check(keccak256(_encodeRekey(f)) == keccak256(f.rekeyData), f, "REKEY encoding");
            _checkSignatureLengths(json, i, f);
        }
    }

    // ------------------------------------------------------------------
    // Positive paths
    // ------------------------------------------------------------------

    function test_callThenRekey_allProfiles() external {
        string memory json = vm.readFile(KAT_PATH);
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            _install(f);
            _succeedsCall(f);
            _succeedsRekey(f, f.nonce + 1);
        }
    }

    function test_wotsMaskUsesAccountProfileAfterOctopus() external {
        Fixture memory legacy = _fixture(vm.readFile(KAT_PATH), 0);
        require(legacy.paramId == 1, "expected the legacy twelve-leaf profile");
        _install(legacy);
        _succeedsCall(legacy);

        string memory json = vm.readFile("../vectors/pors_s1_v2_kats.json");
        Fixture memory v2;
        _loadHeader(v2, json);
        v2.name = vm.parseJsonString(json, ".profile");
        v2.paramId = uint8(vm.parseJsonUint(json, ".param_id"));
        require(v2.paramId == 8, "expected the V2 profile");
        for (uint256 slot; slot < 4; ++slot) {
            string memory key = string.concat(".keys[", _digit(slot), "]");
            v2.roots[slot] = bytes20(vm.parseJsonBytes(json, string.concat(key, ".root")));
            v2.tags[slot] = uint32(vm.parseJsonUint(json, string.concat(key, ".key_tag")));
        }
        v2.to = vm.parseJsonAddress(json, ".call.to");
        v2.nonce = uint32(vm.parseJsonUint(json, ".call.nonce"));
        v2.value = vm.parseJsonUint(json, ".call.value");
        v2.data = vm.parseJsonBytes(json, ".call.data");
        v2.callData = vm.parseJsonBytes(json, ".call_t0.calldata");
        _install(v2);
        _succeedsCall(v2);

        _install(legacy);
        _succeedsCall(legacy);
    }

    function test_rekey_isChainAgnostic() external {
        string memory json = vm.readFile(KAT_PATH);
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            _install(f);
            vm.chainId(f.chainId + 1);
            _succeedsRekey(f, f.nonce);
        }
    }

    function test_receive_acceptsEth() external {
        string memory json = vm.readFile(KAT_PATH);
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            _install(f);
            bytes32 beforeState = _stateHash(f);
            uint256 beforeBalance = f.account.balance;
            vm.deal(address(this), 1 ether);
            (bool ok,) = f.account.call{value: 1 ether}("");
            _check(ok, f, "receive failed");
            _check(f.account.balance == beforeBalance + 1 ether, f, "receive balance");
            _check(_stateHash(f) == beforeState, f, "receive changed state");
        }
    }

    function test_factory_create2AddressMatchesDeploy() external {
        string memory json = vm.readFile(KAT_PATH);
        IPorsS1Factory factory = IPorsS1Factory(deployFixture(vm, "PorsS1Factory.sol:PorsS1Factory", hex""));
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            address predicted = factory.computeAddress(f.salt, f.paramId, f.roots, f.tags);
            _check(predicted.code.length == 0, f, "address used before deploy");

            f.account = factory.deploy{gas: DEPLOY_GAS_CAP}(f.salt, f.paramId, f.roots, f.tags);
            _check(f.account == predicted, f, "computeAddress != deploy");
            _check(f.account.code.length != 0, f, "no code deployed");
            _checkInitialSlots(f, f.account);

            vm.deal(address(this), 1 ether);
            (bool ok,) = f.account.call{value: 1 ether}("");
            _check(ok, f, "deployed account rejected ETH");
            _check(f.account.balance == 1 ether, f, "deployed account balance");

            // Same gas as the successful deploy, so only the collision can fail it.
            bool redeployed;
            try factory.deploy{gas: DEPLOY_GAS_CAP}(f.salt, f.paramId, f.roots, f.tags) returns (address) {
                redeployed = true;
            } catch {}
            _check(!redeployed, f, "same salt and config deployed twice");
            _checkInitialSlots(f, f.account);
        }
    }
}

contract PorsS1InvalidCallTest is PorsS1TestFixtures {
    function test_call_targetRevertBubblesAndKeepsNonce() external {
        string memory json = vm.readFile(KAT_PATH);
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            _install(f);
            vm.etch(f.to, type(RevertingTarget).runtimeCode);
            bytes32 beforeState = _stateHash(f);
            uint256 beforeBalance = f.account.balance;

            (bool ok, bytes memory result) = _exec(f, f.callData);

            _check(!ok, f, "reverting target must fail the CALL");
            _check(
                keccak256(result) == keccak256(abi.encodeWithSelector(RevertingTarget.TargetFailed.selector, f.value)),
                f,
                "revert data not bubbled"
            );
            _check(_stateHash(f) == beforeState, f, "state changed on reverted CALL");
            _check(f.account.balance == beforeBalance, f, "balance changed on reverted CALL");
        }
    }

    function test_rejects_trailingByte() external {
        string memory json = vm.readFile(KAT_PATH);
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            _install(f);
            _rejects(f, abi.encodePacked(f.callData, uint8(0)), "CALL + 0x00");
            _rejects(f, abi.encodePacked(f.callData, uint8(1)), "CALL + 0x01");
            _rejects(f, abi.encodePacked(f.rekeyData, uint8(0)), "REKEY + 0x00");
            _succeedsCall(f);
            _succeedsRekey(f, f.nonce + 1);
        }
    }

    function test_rejects_truncated() external {
        string memory json = vm.readFile(KAT_PATH);
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            _install(f);
            _rejects(f, _truncate(f.callData, f.callData.length - 1), "CALL - 1 byte");
            _rejects(f, _truncate(f.rekeyData, f.rekeyData.length - 1), "REKEY - 1 byte");
            _rejects(f, _truncate(f.callData, CALL_HEADER + f.data.length), "CALL without signatures");
            _rejects(f, _truncate(f.rekeyData, REKEY_HEADER), "REKEY without signatures");
            _rejects(f, _truncate(f.callData, 1), "opcode only");
            _succeedsCall(f);
        }
    }

    function test_rejects_unknownOpcode() external {
        string memory json = vm.readFile(KAT_PATH);
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            _install(f);
            _rejects(f, _setByte(f.callData, 0, 0x00), "op 0x00");
            _rejects(f, _setByte(f.callData, 0, 0x02), "CALL body as REKEY");
            _rejects(f, _setByte(f.callData, 0, 0x03), "op 0x03");
            _rejects(f, _setByte(f.rekeyData, 0, 0x01), "REKEY body as CALL");
            _succeedsCall(f);
        }
    }

    function test_rejects_wrongChainId() external {
        string memory json = vm.readFile(KAT_PATH);
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            _install(f);
            vm.chainId(f.chainId + 1);
            _rejects(f, f.callData, "chainId + 1");
            vm.chainId(f.chainId);
            _succeedsCall(f);
        }
    }

    function test_rejects_expired() external {
        string memory json = vm.readFile(KAT_PATH);
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            _install(f);
            _check(f.validUntil != 0, f, "KAT must carry an expiry");
            vm.warp(uint256(f.validUntil) + 1);
            _rejects(f, f.callData, "validUntil + 1");
            // The expiry is inclusive.
            vm.warp(f.validUntil);
            _succeedsCall(f);
        }
    }

    function test_rejects_wrongNonce() external {
        string memory json = vm.readFile(KAT_PATH);
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            _install(f);
            _setCounters(f, f.nonce - 1, f.epoch);
            _rejects(f, f.callData, "future nonce");
            _setCounters(f, f.nonce + 1, f.epoch);
            _rejects(f, f.callData, "stale nonce");
            _setCounters(f, f.nonce, f.epoch);
            _succeedsCall(f);
            _rejects(f, f.callData, "replayed CALL");
        }
    }

    function test_rejects_corruptedSignature() external {
        string memory json = vm.readFile(KAT_PATH);
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            _install(f);
            _rejectsFlippedSignatures(f, f.callData, CALL_HEADER + f.data.length, f.callSigLo.length);
            _rejectsFlippedSignatures(f, f.rekeyData, REKEY_HEADER, f.rekeySigLo.length);
            _rejects(
                f,
                abi.encodePacked(_truncate(f.callData, CALL_HEADER + f.data.length), f.callSigHi, f.callSigLo),
                "swapped signatures"
            );
            _succeedsCall(f);
            _succeedsRekey(f, f.nonce + 1);
        }
    }

    function test_rejects_tamperedCallFields() external {
        string memory json = vm.readFile(KAT_PATH);
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            _install(f);
            _rejects(f, _flip(f.callData, 13), "validUntil"); // low byte of validUntil
            _rejects(f, _flip(f.callData, 33), "to");
            _rejects(f, _flip(f.callData, 49), "value");
            _rejects(f, _flip(f.callData, CALL_HEADER), "data");
            _succeedsCall(f);
        }
    }

    function test_rejects_invalidMask() external {
        // 0x00, 0x01, 0x07, 0x0f, 0x13 are malformed. The others select two
        // slots, but not the two that signed.
        uint8[10] memory masks = [0x00, 0x01, 0x07, 0x0f, 0x13, 0x03, 0x05, 0x06, 0x0a, 0x0c];
        string memory json = vm.readFile(KAT_PATH);
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            _install(f);
            for (uint256 j; j < masks.length; ++j) {
                _check(masks[j] != f.mask, f, "negative mask equals KAT mask");
                _rejects(f, _setByte(f.callData, 1, masks[j]), "CALL with bad mask");
                _rejects(f, _setByte(f.rekeyData, 1, masks[j]), "REKEY with bad mask");
            }
            _succeedsCall(f);
        }
    }
}

contract PorsS1InvalidRekeyTest is PorsS1TestFixtures {
    function test_rejects_rekeyEpochNotIncreasing() external {
        string memory json = vm.readFile(KAT_PATH);
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            _install(f);
            _succeedsRekey(f, f.nonce);
            _rejects(f, f.rekeyData, "replayed REKEY");

            // Restore the signing keys, so only the epoch rule can reject.
            _storeKeys(f, f.roots, f.tags);
            _setCounters(f, f.nonce, f.newEpoch);
            _rejects(f, f.rekeyData, "newEpoch == epoch");
            _setCounters(f, f.nonce, f.newEpoch + 1);
            _rejects(f, f.rekeyData, "newEpoch < epoch");

            // Control: the same state one epoch below accepts the REKEY.
            _setCounters(f, f.nonce, f.newEpoch - 1);
            _succeedsRekey(f, f.nonce);
        }
    }

    /// @dev Both signatures of each envelope are valid over its malformed config,
    /// so only the config checks in `executeRekey` can reject it.
    function test_rejects_signedBadRekeyConfigs() external {
        string[4] memory cases = ["duplicate_root", "duplicate_key_tag", "bad_slot_parity", "nonzero_root_padding"];
        string memory json = vm.readFile(KAT_PATH);
        string memory badJson = vm.readFile(BAD_REKEY_KAT_PATH);
        for (uint256 i; i < cases.length; ++i) {
            string memory base = string.concat(".cases[", _digit(i), "]");
            Fixture memory f = _badRekeyFixture(json, badJson, base);
            _check(keccak256(bytes(f.name)) == keccak256(bytes(cases[i])), f, "unexpected KAT case");
            bytes memory bad = vm.parseJsonBytes(badJson, string.concat(base, ".calldata"));
            // Same opcode, mask and newEpoch as the control below.
            _check(keccak256(_truncate(bad, 6)) == keccak256(_truncate(f.rekeyData, 6)), f, "REKEY header != control");

            _install(f);
            _rejects(f, bad, "signed malformed config accepted");

            // All reverts are empty, so use gas to locate this one. Flipping the
            // last byte fails at the final root comparison of sig_hi. Spending
            // more than that means both signatures verified before the revert.
            _check(
                _gasToReject(f, bad) > _gasToReject(f, _flip(bad, bad.length - 1)),
                f,
                "rejected before the config checks"
            );

            // Control: the same state accepts a well-formed REKEY.
            _succeedsRekey(f, f.nonce);
        }
    }

    /// @dev Each mutation also breaks both signatures, so this shows rejection
    /// only. `test_rejects_signedBadRekeyConfigs` covers the config checks.
    function test_rejects_mutatedRekeyConfig() external {
        string memory json = vm.readFile(KAT_PATH);
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            _install(f);

            bytes memory bad = abi.encodePacked(f.rekeyData);
            _put(bad, 30, abi.encodePacked(f.newRoots[0]));
            _rejects(f, bad, "duplicate root");

            bad = abi.encodePacked(f.rekeyData);
            _put(bad, 50, abi.encodePacked(f.newTags[0]));
            _rejects(f, bad, "duplicate keyTag");

            _rejects(f, _flip(f.rekeyData, 29), "keyTag & 3 != slot");

            bad = abi.encodePacked(f.rekeyData);
            _put(bad, 54, abi.encodePacked(bytes20(0)));
            _rejects(f, bad, "zero root");

            if (f.paramId == 3) {
                _rejects(f, _flip(f.rekeyData, 25), "non-zero padding after a 16-byte root");
            }
            _succeedsRekey(f, f.nonce);
        }
    }

    function test_constructor_rejectsInvalidInputs() external {
        string memory json = vm.readFile(KAT_PATH);
        for (uint256 i; i < PROFILES; ++i) {
            Fixture memory f = _fixture(json, i);
            // Control: the unmodified arguments deploy.
            _install(f);

            _constructorReverts(f, 0, f.roots);
            _constructorReverts(f, 4, f.roots);
            _constructorReverts(f, f.paramId, [f.roots[0], f.roots[0], f.roots[2], f.roots[3]]);
            _constructorReverts(f, f.paramId, [f.roots[0], f.roots[1], f.roots[2], f.roots[0]]);
        }
    }
}
