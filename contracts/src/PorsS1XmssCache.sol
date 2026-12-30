// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Typed entry points of `PorsS1XmssCache`. The deployer serves both selectors from its
/// fallback, so callers and tooling take the function ABI from this interface.
interface IPorsS1XmssCache {
    error InvalidCacheDepth();
    error InvalidCacheNodesLength();
    error CacheDeployFailed();

    function deploy(uint8 t, bytes calldata nodes) external returns (address);

    function computeAddress(uint8 t, bytes calldata nodes) external view returns (address);
}

/// @notice Deterministic SSTORE2-style deployer for cached XMSS upper layers (`0x00 || uint8(t) || nodes`).
contract PorsS1XmssCache {
    error InvalidCacheDepth();
    error InvalidCacheNodesLength();
    error CacheDeployFailed();

    uint256 private constant DEPLOY_SELECTOR = 0xb1d9e594; // IPorsS1XmssCache.deploy.selector
    uint256 private constant COMPUTE_SELECTOR = 0x70c6696d; // IPorsS1XmssCache.computeAddress.selector
    uint256 private constant ERR_LENGTH = 0x88bf3d55; // InvalidCacheNodesLength.selector
    // InvalidCacheDepth.selector (0xf09f5cd7) XOR InvalidCacheNodesLength.selector.
    uint256 private constant ERR_DEPTH_XOR_LENGTH = 0x78206182;
    uint256 private constant ERR_DEPLOY = 0x1c3655a5; // CacheDeployFailed.selector
    uint256 private constant PREFIX_LEN = 12;

    /// @dev Dispatches `deploy` and `computeAddress` of `IPorsS1XmssCache`. Both validate the inputs,
    /// write the SSTORE2 init code at `0x60` and return the predicted CREATE2 address from `0x20`.
    /// Only `deploy` creates the cache.
    fallback() external payable {
        assembly {
            let selector := shr(224, calldataload(0))
            let isDeploy := eq(selector, DEPLOY_SELECTOR)
            let size := calldatasize()
            let t := calldataload(4)
            let offset := calldataload(36)
            // A wrapped position reads an arbitrary word, and the bounds below reject that offset.
            let length := calldataload(add(offset, 4))
            // This accepts exactly what the compiler's (uint8, bytes) decoder accepts: zero ETH
            // value, a head of at least 64 bytes, a clean uint8, and offset + 36 + length within
            // the calldata. Calldata is far shorter than 2^64 bytes, so or(offset, length) <= size
            // covers both 64-bit range checks and keeps the sum from wrapping. If either operand
            // equals size, the 36-byte overhead fails the end check.
            if or(
                or(callvalue(), or(iszero(or(isDeploy, eq(selector, COMPUTE_SELECTOR))), lt(size, 68))),
                or(or(gt(t, 0xff), gt(or(offset, length), size)), gt(add(add(offset, length), 36), size))
            ) { revert(0, 0) }

            // Depths below four wrap past the accepted range.
            let badDepth := gt(sub(t, 4), 4)
            // Four slots of 20-byte or 16-byte nodes. The length is 80 << t or 64 << t exactly
            // when setting bit t + 4 gives 80 << t. One branch covers both checks, and the
            // depth error keeps priority over the length error.
            if iszero(gt(eq(or(length, shl(t, 16)), shl(t, 80)), badDepth)) {
                mstore(0, xor(ERR_LENGTH, mul(badDepth, ERR_DEPTH_XOR_LENGTH)))
                revert(0x1c, 4)
            }

            // PUSH2 runtimeLen | DUP1 | PUSH1 10 | PUSH0 | CODECOPY | PUSH0 | RETURN | STOP | t
            // The PUSH2 immediate starts at 2 for STOP and t, so adding the length gives runtimeLen.
            mstore(0x4c, or(add(0x61000280600a5f395ff30000, shl(72, length)), t))
            calldatacopy(0x6c, add(offset, 36), length)
            // CREATE2 hashes 0xff || deployer || zero salt || init code hash in 0x0b..0x5f,
            // strictly disjoint from the init code starting at 0x60.
            mstore(0, address())
            mstore8(11, 0xff)
            let initLen := add(length, PREFIX_LEN)
            mstore(0x40, keccak256(0x60, initLen))
            // Nothing above writes [0x20, 0x40), so that word is still zero. The shifted digest
            // writes the low 20 bytes at [0x2c, 0x40) and zeros through 0x4b. The ABI padding at
            // [0x20, 0x2c) and init code at [0x60, ...) stay intact.
            mstore(0x2c, shl(96, keccak256(11, 85)))
            if isDeploy {
                let deployed := mload(0x20)
                if iszero(extcodesize(deployed)) {
                    // A successful CREATE2 returns the predicted address and deposits exactly the
                    // bytes the fixed init code returns, so one comparison covers every failure.
                    if xor(create2(0, 0x60, initLen, 0), deployed) {
                        mstore(0, ERR_DEPLOY)
                        revert(0x1c, 4)
                    }
                }
            }
            return(0x20, 0x20)
        }
    }
}
