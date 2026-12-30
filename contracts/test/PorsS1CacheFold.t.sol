// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, deployFixture} from "./PorsS1.t.sol";

/// Compare activation with a level-by-level fold for every supported ID and depth.
contract PorsS1CacheFoldTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function test_cacheFoldId1() external {
        checkDepths(1);
    }

    function test_cacheFoldId2() external {
        checkDepths(2);
    }

    function test_cacheFoldId3() external {
        checkDepths(3);
    }

    function test_cacheFoldId8() external {
        checkDepths(8);
    }

    function checkDepths(uint8 id) private {
        bytes32 salt = keccak256("cache fold");
        bytes20 seed = bytes20(keccak256(abi.encodePacked("CALSHRINCS:P", address(this), salt)));
        uint32[4] memory tags = [uint32(4), 5, 6, 7];
        uint256 n = id == 3 ? 16 : 20;
        for (uint8 t = 4; t <= 8; ++t) {
            bytes memory nodes = new bytes((4 * n) << t);
            bytes20[4] memory roots;
            for (uint256 slot; slot < 4; ++slot) {
                bytes memory prefix = abi.encodePacked(seed, hex"0600", id, uint8(0), tags[slot], uint64(0));
                roots[slot] = fold(nodes, slot, prefix, id, t);
            }
            address account = deployFixture(vm, "PorsS1Account.sol:PorsS1Account", abi.encode(salt, id, roots, tags));
            address cache = address(0xcace);
            vm.etch(cache, abi.encodePacked(uint8(0), t, nodes));
            (bool ok,) = account.call(abi.encodePacked(uint8(5), cache));
            require(ok, "activation failed");
            uint256 expected = (uint256(uint160(cache)) << 96) | (uint256(t) << 64);
            require(uint256(vm.load(account, bytes32(uint256(4)))) == expected, "cache state mismatch");
        }
    }

    function fold(bytes memory nodes, uint256 slot, bytes memory prefix, uint8 id, uint8 t)
        private
        pure
        returns (bytes20)
    {
        uint256 width = 1 << uint256(t);
        uint256 n = id == 3 ? 16 : 20;
        bytes20[] memory layer = new bytes20[](width);
        for (uint256 i; i < width; ++i) {
            bytes20 leaf = bytes20(keccak256(abi.encode(slot, i)));
            layer[i] = leaf;
            uint256 offset = (slot * width + i) * n;
            assembly ("memory-safe") {
                mstore(0, leaf)
                mcopy(add(add(nodes, 32), offset), 0, n)
            }
        }
        uint8 height = id == 1 || id == 8 ? 15 : 14;
        for (uint8 lvl = height - t + 1; lvl <= height; ++lvl) {
            width /= 2;
            for (uint32 i; i < width; ++i) {
                bytes20 left = layer[2 * i];
                bytes20 right = layer[2 * i + 1];
                bytes memory children =
                    id == 3 ? abi.encodePacked(bytes16(left), bytes16(right)) : abi.encodePacked(left, right);
                layer[i] = bytes20(keccak256(abi.encodePacked(prefix, i, lvl, uint8(0), children)));
            }
        }
        return id == 3 ? bytes20(bytes16(layer[0])) : layer[0];
    }
}
