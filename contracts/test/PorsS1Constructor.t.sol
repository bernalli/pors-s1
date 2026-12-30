// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "./PorsS1.t.sol";

contract PorsS1ConstructorTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string private constant ACCOUNT_ARTIFACT = "PorsS1Account.sol:PorsS1Account";
    bytes32 private constant BIRTH_SALT = keccak256("constructor fixture");

    error DirtyPaddingAccepted(uint256 offset);
    error BadArgumentLengthAccepted(uint256 length, uint256 start);

    function test_constructorStoresKeysAndRejectsDirtyPaddingId1() external {
        checkPadding(1);
    }

    function test_constructorStoresKeysAndRejectsDirtyPaddingId2() external {
        checkPadding(2);
    }

    function test_constructorStoresKeysAndRejectsDirtyPaddingId3() external {
        checkPadding(3);
    }

    function test_constructorStoresKeysAndRejectsDirtyPaddingId8() external {
        checkPadding(8);
    }

    function test_constructorRejectsBadArgumentLengths() external {
        (bytes20[4] memory roots, uint32[4] memory tags) = keys(1);
        bytes memory args = abi.encode(BIRTH_SALT, uint8(1), roots, tags);
        bytes memory creationCode = vm.getCode(ACCOUNT_ARTIFACT);
        uint256[4] memory prefixLengths = [uint256(0), 287, 288, 319];
        for (uint256 i; i < prefixLengths.length; ++i) {
            uint256 length = prefixLengths[i];
            assertBadLength(creationCode, slice(args, 0, length), 0);
        }
        assertBadLength(creationCode, bytes.concat(args, hex"00"), 0);
        assertBadLength(creationCode, slice(args, 32, 320), 32);
        assertBadLength(creationCode, slice(args, 1, 320), 1);
    }

    function test_constructorRejectsNonPayableValue() external {
        (bytes20[4] memory roots, uint32[4] memory tags) = keys(1);
        bytes memory args = abi.encode(BIRTH_SALT, uint8(1), roots, tags);
        bytes memory creationCode = vm.getCode(ACCOUNT_ARTIFACT);
        vm.deal(address(this), 1);
        require(deployRaw(bytes.concat(creationCode, args), 1) == address(0), "constructor accepted value");
        require(address(this).balance == 1, "failed creation changed balance");
    }

    function checkPadding(uint8 id) private {
        (bytes20[4] memory roots, uint32[4] memory tags) = keys(id);
        bytes memory args = abi.encode(BIRTH_SALT, id, roots, tags);
        bytes memory creationCode = vm.getCode(ACCOUNT_ARTIFACT);
        assertKeys(deployRaw(bytes.concat(creationCode, args), 0), roots, tags);

        uint256[18] memory offsets =
            [uint256(32), 62, 84, 95, 116, 127, 148, 159, 180, 191, 192, 219, 224, 251, 256, 283, 288, 315];
        for (uint256 i; i < offsets.length; ++i) {
            uint256 offset = offsets[i];
            bytes1 clean = args[offset];
            args[offset] = 0x01;
            if (deployRaw(bytes.concat(creationCode, args), 0) != address(0)) revert DirtyPaddingAccepted(offset);
            args[offset] = clean;
        }

        assertKeys(deployRaw(bytes.concat(creationCode, args), 0), roots, tags);
    }

    function keys(uint8 id) private pure returns (bytes20[4] memory roots, uint32[4] memory tags) {
        uint160 rootPrefix = 0x102030405060708090a0b0c0d0e0f010;
        uint32 suffix = id == 3 ? 0 : 0x11223344;
        for (uint32 slot; slot < 4; ++slot) {
            roots[slot] = bytes20(((rootPrefix + slot) << 32) | suffix);
            tags[slot] = 0x10203040 + slot;
        }
    }

    function assertKeys(address account, bytes20[4] memory roots, uint32[4] memory tags) private view {
        require(account != address(0), "clean constructor failed");
        for (uint256 slot; slot < 4; ++slot) {
            bytes32 expected = bytes32((uint256(uint160(roots[slot])) << 32) | tags[slot]);
            require(vm.load(account, bytes32(slot)) == expected, "constructor key slot mismatch");
        }
        require(vm.load(account, bytes32(uint256(4))) == bytes32(0), "constructor state slot mismatch");
    }

    function assertBadLength(bytes memory creationCode, bytes memory args, uint256 start) private {
        if (deployRaw(bytes.concat(creationCode, args), 0) != address(0)) {
            revert BadArgumentLengthAccepted(args.length, start);
        }
    }

    function slice(bytes memory args, uint256 start, uint256 end) private pure returns (bytes memory result) {
        result = new bytes(end - start);
        assembly ("memory-safe") {
            mcopy(add(result, 32), add(add(args, 32), start), mload(result))
        }
    }

    function deployRaw(bytes memory initCode, uint256 value) private returns (address deployed) {
        assembly ("memory-safe") {
            deployed := create(value, add(initCode, 32), mload(initCode))
        }
    }
}
