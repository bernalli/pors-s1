// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {PorsS1Account} from "./PorsS1Account.sol";

/// @notice Typed entry points of `PorsS1Factory`. The factory serves both selectors from its
/// fallback, so callers and tooling take the function ABI from this interface.
interface IPorsS1Factory {
    function deploy(bytes32 birthSalt, uint8 paramId, bytes20[4] calldata roots, uint32[4] calldata keyTags)
        external
        returns (address);

    function computeAddress(bytes32 birthSalt, uint8 paramId, bytes20[4] calldata roots, uint32[4] calldata keyTags)
        external
        view
        returns (address);
}

contract PorsS1Factory {
    uint256 private constant DEPLOY_SELECTOR = 0xb4a9fa05; // IPorsS1Factory.deploy.selector
    uint256 private constant COMPUTE_SELECTOR = 0x2ac4995e; // IPorsS1Factory.computeAddress.selector

    /// @dev Dispatches `deploy` and `computeAddress` of `IPorsS1Factory`. Both validate the
    /// 320-byte static ABI arguments, copy `PorsS1Account` creation code once, append `[4..324)`
    /// directly from calldata, and return the CREATE2 account address.
    fallback() external payable {
        uint256 isDeploy;
        assembly {
            let sel := shr(224, calldataload(0))
            isDeploy := eq(sel, DEPLOY_SELECTOR)
            let dirty :=
                or(
                    or(callvalue(), iszero(or(isDeploy, eq(sel, COMPUTE_SELECTOR)))),
                    or(lt(calldatasize(), 324), shr(8, calldataload(36)))
                )
            for { let i := 68 } lt(i, 196) { i := add(i, 32) } {
                dirty := or(dirty, or(shl(160, calldataload(i)), shr(32, calldataload(add(i, 128)))))
            }
            if dirty { revert(0, 0) }
        }
        bytes memory code = type(PorsS1Account).creationCode;
        assembly {
            let codeLen := mload(code)
            let ptr := add(code, 32)
            calldatacopy(add(ptr, codeLen), 4, 320)
            let len := add(codeLen, 320)
            let birthSalt := calldataload(4)
            if isDeploy {
                let addr := create2(0, ptr, len, birthSalt)
                if iszero(addr) {
                    returndatacopy(0, 0, returndatasize())
                    revert(0, returndatasize())
                }
                mstore(0x00, addr)
                return(0x00, 0x20)
            }
            mstore(0x00, address())
            mstore8(0x0b, 0xff)
            mstore(0x20, birthSalt)
            mstore(0x40, keccak256(ptr, len))
            // [0x60, 0x80) is untouched zero memory and `code` at 0x80 is no longer needed.
            // Writing at 0x6c places the 20-byte address at [0x6c, 0x80) with clean zero padding.
            mstore(0x6c, shl(96, keccak256(0x0b, 0x55)))
            return(0x60, 0x20)
        }
    }
}
