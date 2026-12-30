// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

contract PorsS1Account {
    // Top 20 bytes hold public seed P; low byte holds paramId.
    uint256 private immutable SEED_AND_ID;

    // The fallback owns all memory and never returns to the ABI encoder.
    // Hash scratch [0,106) includes the usual free pointer. PKB is reused
    // for pending left children during the Octopus traversal.
    uint256 private constant SCR = 0;
    // The in-place activation nodes follow four 96-byte hash buffers.
    uint256 private constant CACHE_NODES = 0x180;
    uint256 private constant PKB = 0x80;
    uint256 private constant QB = 0x380;
    uint256 private constant NODE_LEN = 0x0f40;
    uint256 private constant NODE_SHIFT = 0x0f60;
    uint256 private constant PORS_K = 0x0f80;
    uint256 private constant XMSS_H = 0x0fa0;
    uint256 private constant WOTS_L = 0x0fc0;
    uint256 private constant WOTS_SUM = 0x0fe0;
    uint256 private constant MAX_AUTH = 0x1000;
    uint256 private constant P_TAIL = 0x1020;
    uint256 private constant MESSAGE_END = 0x1040;
    uint256 private constant CACHE_T = 0x11e0;
    uint256 private constant CACHE_ADDR = 0x1200;
    uint256 private constant XMSS_WIRE = 0x1220;
    uint256 private constant TABLE = 0x1240;
    uint256 private constant MESSAGE = 0x1a40;
    // Byte i holds 8 * floor(log2(i)) for 1 <= i <= 31.
    uint256 private constant MERGE_SHIFT = 0x0000080810101010181818181818181820202020202020202020202020202020;

    // Reads (uint8 paramId, bytes20[4] roots, uint32[4] keyTags) directly from the
    // constructor's 320-byte ABI tail copied to [0xa0, 0x1e0) by solc 0.8.28 (via_ir=false).
    // Slot [0x80, 0xa0) is reserved for the immutable SEED_AND_ID staging word.
    constructor(bytes32 birthSalt) payable {
        uint256 seedAndId;
        assembly {
            // Exact tail length guard: 0xa0 + 320 = 0x1e0 (solc does not round dataSize).
            // Full-word check rejects any nonzero upper padding byte in paramId as well as invalid IDs.
            let paramId := mload(0xc0)
            if or(or(callvalue(), xor(mload(0x40), 0x1e0)), iszero(or(lt(sub(paramId, 1), 3), eq(paramId, 8)))) {
                revert(0, 0)
            }
            mstore(0x00, "CALSHRINCS:P")
            mstore(0x0c, shl(96, caller()))
            mstore(0x20, birthSalt)
            seedAndId := or(shl(96, shr(96, keccak256(0x00, 0x40))), paramId)

            let id3Mask := mul(eq(paramId, 3), 0xffffffff)
            for { let i := 0 } lt(i, 4) { i := add(i, 1) } {
                let off := shl(5, i)
                let rawRoot := mload(add(0xe0, off))
                let root := shr(96, rawRoot)
                let tag := mload(add(0x160, off))
                // Reject zero root/tag, wrong slot lane, id=3 low-32-bit violation,
                // nonzero bytes 20..31 of root, or nonzero bytes 0..27 of tag.
                let bad :=
                    or(
                        or(or(iszero(root), iszero(tag)), or(xor(and(tag, 3), i), and(root, id3Mask))),
                        or(shl(160, rawRoot), shr(32, tag))
                    )
                // Safe to compare full 32-byte rawRoot since low 12 bytes are verified zero.
                for { let jOff := 0 } lt(jOff, off) { jOff := add(jOff, 32) } {
                    bad := or(bad, eq(mload(add(0xe0, jOff)), rawRoot))
                }
                if bad { revert(0, 0) }
                sstore(i, or(shl(32, root), tag))
            }
        }
        SEED_AND_ID = seedAndId;
    }

    receive() external payable {}

    fallback() external payable {
        uint256 seedAndId = SEED_AND_ID;
        uint256 paramId;
        uint256 op;
        uint256 pair;
        uint256 sigStart;
        uint256 domain;
        uint256 state;
        assembly {
            function setParams(_id) {
                switch _id
                case 8 {
                    mstore(NODE_LEN, 20)
                    mstore(NODE_SHIFT, 96)
                    mstore(XMSS_H, 15)
                    mstore(WOTS_SUM, 1215)
                }
                default {
                    // Constructor restricts this branch to IDs 1, 2, 3 (left to right).
                    // Each 64-bit row holds n, shift, k, h, L, big-endian uint16 S and m_max.
                    let params := shr(shl(6, sub(3, _id)), 0x14600c0f1b04ba8314600a0e1b04ba6b10800a0e1603e86b)
                    mstore(NODE_LEN, byte(24, params))
                    mstore(NODE_SHIFT, byte(25, params))
                    mstore(PORS_K, byte(26, params))
                    mstore(XMSS_H, byte(27, params))
                    mstore(WOTS_L, byte(28, params))
                    mstore(WOTS_SUM, and(shr(8, params), 0xffff))
                    mstore(MAX_AUTH, byte(31, params))
                }
            }

            function foldFour20(last, w) {
                // One word per buffer sets the key tag, a zero index, and levels lvl..lvl+3.
                mstore(10, w)
                mstore(0x6a, add(w, 0x100))
                mstore(0xca, add(w, 0x200))
                mstore(0x12a, add(w, 0x300))
                let src := CACHE_NODES
                let dst := CACHE_NODES
                let k82 := 82
                let i0 := 0
                // Each group consumes 16 nodes. On entry the four index bytes hold the group's
                // first indices i0, i0/2, i0/4 and i0/8, so a group writes only the later ones.
                for { let i1 := 0 } 1 {} {
                    mcopy(42, src, 40)
                    mstore(0x8a, keccak256(0, k82))
                    mstore8(39, add(i0, 1))
                    mcopy(42, add(src, 40), 40)
                    mstore(0x9e, keccak256(0, k82))
                    mstore(0xea, keccak256(0x60, k82))

                    mstore8(39, add(i0, 2))
                    mcopy(42, add(src, 80), 40)
                    mstore(0x8a, keccak256(0, k82))
                    mstore8(39, add(i0, 3))
                    mcopy(42, add(src, 120), 40)
                    mstore(0x9e, keccak256(0, k82))
                    mstore8(0x87, add(i1, 1))
                    mstore(0xfe, keccak256(0x60, k82))

                    mstore(0x14a, keccak256(0xc0, k82))

                    mstore8(39, add(i0, 4))
                    mcopy(42, add(src, 160), 40)
                    mstore(0x8a, keccak256(0, k82))
                    mstore8(39, add(i0, 5))
                    mcopy(42, add(src, 200), 40)
                    mstore(0x9e, keccak256(0, k82))
                    mstore8(0x87, add(i1, 2))
                    mstore(0xea, keccak256(0x60, k82))

                    mstore8(39, add(i0, 6))
                    mcopy(42, add(src, 240), 40)
                    mstore(0x8a, keccak256(0, k82))
                    mstore8(39, add(i0, 7))
                    mcopy(42, add(src, 280), 40)
                    mstore(0x9e, keccak256(0, k82))
                    mstore8(0x87, add(i1, 3))
                    mstore(0xfe, keccak256(0x60, k82))

                    mstore8(0xe7, add(shr(2, i0), 1))
                    mstore(0x15e, keccak256(0xc0, k82))

                    mstore(dst, keccak256(0x120, k82))

                    if eq(src, last) { leave }
                    i0 := add(i0, 8)
                    i1 := shr(1, i0)
                    mstore8(39, i0)
                    mstore8(0x87, i1)
                    mstore8(0xe7, shr(2, i0))
                    mstore8(0x147, shr(3, i0))
                    src := add(src, 320)
                    dst := add(dst, 20)
                }
            }

            // Activation derives its parameters before the signature path expands memory.
            function activateCache(_seedAndId, _state) {
                let cache := shr(96, calldataload(1))
                let slotBytes
                let t
                let n := sub(20, shl(2, eq(and(_seedAndId, 0xff), 3)))
                {
                    let size := extcodesize(cache)
                    // The two-byte header starts at CACHE_NODES - 2, just past the hash buffers.
                    slotBytes := shr(2, size)
                    extcodecopy(cache, 0x17e, 0, add(2, slotBytes))
                    // Activation branches before signature scratch writes. The first 30 bytes
                    // of [0x160, CACHE_NODES) are fresh zeros, so this word is STOP || t.
                    // A nonzero magic byte makes t at least 256.
                    t := mload(0x160)
                    // The active depth counts only while its cache still has the pinned code. A cache
                    // destroyed after activation can therefore be replaced at any valid depth.
                    let activeDepth := mul(byte(23, _state), eq(extcodehash(shr(96, _state)), sload(5)))
                    let bad := or(or(xor(calldatasize(), 21), callvalue()), iszero(gt(t, activeDepth)))
                    if or(or(bad, gt(sub(8, t), 4)), xor(size, add(2, shl(add(t, 2), n)))) { revert(0, 0) }
                }
                mstore(0x60, _seedAndId)
                mstore(0xc0, _seedAndId)
                mstore(0x120, _seedAndId)
                let restLvl
                let hdr
                {
                    let id := and(_seedAndId, 0xff)
                    restLvl := sub(sub(16, and(shr(1, id), 1)), t)
                    hdr := or(shl(152, or(shr(72, _seedAndId), or(0x060000, id))), shl(8, restLvl))
                }
                let nodeShift := shl(3, sub(32, n))
                let codeOff := 2
                for { let s := 0 } 1 {} {
                    {
                        let packed := sload(s)
                        let w := or(shl(112, and(packed, 0xffffffff)), hdr)
                        // Only 20-byte nodes give these slot sizes. Each group consumes 320 bytes,
                        // so its last source starts at CACHE_NODES + slotBytes - 320 = slotBytes + 64.
                        switch slotBytes
                        case 1280 {
                            // Depth 6 leaves four nodes. Reset both indices and advance the two levels.
                            foldFour20(1344, w)
                            mstore(10, add(w, 0x400))
                            mstore(0x6a, add(w, 0x500))
                            mcopy(42, CACHE_NODES, 40)
                            mstore(0x8a, keccak256(0, 82))
                            mstore8(39, 1)
                            mcopy(42, add(CACHE_NODES, 40), 40)
                            mstore(0x9e, keccak256(0, 82))
                            mstore(CACHE_NODES, keccak256(0x60, 82))
                        }
                        case 320 { foldFour20(CACHE_NODES, w) }
                        case 5120 {
                            foldFour20(5184, w)
                            foldFour20(CACHE_NODES, add(w, 0x400))
                        }
                        default {
                            // Depths 5 and 7 leave one or four pairs. ID 3 starts at full width.
                            let lvl := restLvl
                            let width := shl(sub(t, 1), 1)
                            if eq(n, 20) {
                                foldFour20(add(64, slotBytes), w)
                                lvl := add(lvl, 4)
                                width := shr(4, width)
                            }
                            mstore(10, w)
                            let stride := shl(1, n)
                            let length := add(42, stride)
                            // Width is a power of two. Consume two pairs until only the root remains.
                            // The first 32-byte store ends before the second pair even at n = 16.
                            for {} gt(width, 1) { width := shr(1, width) } {
                                mstore8(40, lvl)
                                for { let i := 0 } lt(i, width) { i := add(i, 2) } {
                                    let dst := add(CACHE_NODES, mul(i, n))
                                    let src := add(CACHE_NODES, mul(i, stride))
                                    mstore8(39, i)
                                    mcopy(42, src, stride)
                                    mstore(dst, keccak256(0, length))
                                    mstore8(39, add(i, 1))
                                    mcopy(42, add(src, stride), stride)
                                    mstore(add(dst, n), keccak256(0, length))
                                }
                                lvl := add(lvl, 1)
                            }
                            mstore8(40, lvl)
                            mstore8(39, 0)
                            mcopy(42, CACHE_NODES, stride)
                            mstore(CACHE_NODES, keccak256(0, length))
                        }
                        if shr(nodeShift, xor(mload(CACHE_NODES), shl(64, packed))) { revert(0, 0) }
                    }
                    s := add(s, 1)
                    if gt(s, 3) { break }
                    codeOff := add(codeOff, slotBytes)
                    extcodecopy(cache, CACHE_NODES, codeOff, slotBytes)
                }
                // Pin the authenticated code. The leading STOP does not make the address immutable:
                // init code can DELEGATECALL a SELFDESTRUCT helper and still return this runtime. The
                // account is then deleted at the end of the transaction (EIP-6780), and CREATE2 can
                // place different nodes at the same address.
                sstore(5, extcodehash(cache))
                // calldataload(1) is the 20-byte cache address followed by zero padding.
                sstore(4, or(or(calldataload(1), shl(64, t)), shr(192, shl(192, _state))))
                return(0, 0)
            }

            function prepareAction(_op) -> _sigStart, _domain {
                // μ uses a shared action suffix after the per-signature root and R.
                let n := mload(NODE_LEN)
                let fields := add(n, add(MESSAGE, 58))
                let payload := add(fields, 28)
                let chain := mul(eq(_op, 1), chainid())
                if shr(64, chain) { revert(0, 0) }
                mstore(fields, shl(192, chain))
                mstore(add(fields, 8), shl(96, address()))
                switch _op
                case 1 {
                    // _sigStart >= 52, so this check also rejects a truncated header.
                    let dataLen := shr(240, calldataload(50))
                    _sigStart := add(52, dataLen)
                    if gt(_sigStart, calldatasize()) { revert(0, 0) }
                    calldatacopy(payload, 2, 48)
                    calldatacopy(add(payload, 48), 52, dataLen)
                    mstore(MESSAGE_END, add(add(n, 134), dataLen))
                    _domain := 12
                }
                case 2 {
                    _sigStart := 102
                    if gt(_sigStart, calldatasize()) { revert(0, 0) }
                    calldatacopy(payload, 2, 100)
                    mstore(MESSAGE_END, add(n, 186))
                    _domain := 13
                }
                case 3 {
                    let homeChain := chainid()
                    if or(iszero(homeChain), shr(64, homeChain)) { revert(0, 0) }
                    _sigStart := prepareCallRekey(payload, n, homeChain)
                    _domain := 14
                }
                case 4 {
                    if callvalue() { revert(0, 0) }
                    _sigStart := prepareCallRekey(payload, n, 0)
                    _domain := 14
                }
                default { revert(0, 0) }
            }

            function prepareCallRekey(payload, n, homeChain) -> _sigStart {
                // _sigStart >= 152, so the bounds check below also rejects a truncated header.
                // A carried home chain read past the calldata is zero and reverts first.
                let dataLen := shr(240, calldataload(50))
                let rekeyOff := add(52, dataLen)
                _sigStart := add(rekeyOff, 100)
                if iszero(homeChain) {
                    homeChain := shr(192, calldataload(_sigStart))
                    _sigStart := add(_sigStart, 8)
                    if or(iszero(homeChain), eq(homeChain, chainid())) { revert(0, 0) }
                }
                if gt(_sigStart, calldatasize()) { revert(0, 0) }
                calldatacopy(payload, rekeyOff, 100)
                mstore(add(payload, 100), shl(192, homeChain))
                calldatacopy(add(payload, 108), 2, 48)
                calldatacopy(add(payload, 156), 52, dataLen)
                mstore(MESSAGE_END, add(add(n, 242), dataLen))
            }

            let header := calldataload(0)
            op := byte(0, header)
            mstore(SCR, seedAndId)
            state := sload(4)
            // Dispatch activation before any parameter word is written above the node buffer.
            if eq(op, 5) { activateCache(seedAndId, state) }
            paramId := and(seedAndId, 0xff)
            setParams(paramId)
            mstore(P_TAIL, shl(176, shr(96, seedAndId)))
            mstore(MESSAGE, seedAndId)

            let rawMask := byte(1, header)
            pair := and(shr(shl(2, and(rawMask, 0x7f)), 0x000e0dc009804000), 0xf)
            if iszero(pair) { revert(0, 0) }
            let activeT := 0
            if shr(7, rawMask) {
                activeT := byte(23, state)
                // The cache must still have the code that activation authenticated. No external call
                // runs before the node lookups, so the code cannot change between check and use.
                if or(iszero(activeT), xor(extcodehash(shr(96, state)), sload(5))) { revert(0, 0) }
                mstore(CACHE_T, activeT)
                mstore(CACHE_ADDR, shr(96, state))
            }
            mstore(XMSS_WIRE, sub(mload(XMSS_H), activeT))

            sigStart, domain := prepareAction(op)
            domain := shl(168, domain)
            mstore(0x40, TABLE)
        }
        // Only compiler-provided internal function pointers enter the table.
        function() internal pure[64] memory table = [
            chain0,
            chain1,
            chain2,
            chain3,
            chain4,
            chain5,
            chain6,
            chain7,
            chain8,
            chain9,
            chain10,
            chain11,
            chain12,
            chain13,
            chain14,
            chain15,
            chain16,
            chain17,
            chain18,
            chain19,
            chain20,
            chain21,
            chain22,
            chain23,
            chain24,
            chain25,
            chain26,
            chain27,
            chain28,
            chain29,
            chain30,
            chain31,
            chain32,
            chain33,
            chain34,
            chain35,
            chain36,
            chain37,
            chain38,
            chain39,
            chain40,
            chain41,
            chain42,
            chain43,
            chain44,
            chain45,
            chain46,
            chain47,
            chain48,
            chain49,
            chain50,
            chain51,
            chain52,
            chain53,
            chain54,
            chain55,
            chain56,
            chain57,
            chain58,
            chain59,
            chain60,
            chain61,
            chain62,
            chain63
        ];
        assembly {
            if xor(table, TABLE) { revert(0, 0) }
        }
        unchecked {
            uint256 second = verifySignature(sigStart, pair & 3, paramId, domain);
            uint256 end = verifySignature(second, pair >> 2, paramId, domain);
            assembly {
                if xor(end, calldatasize()) { revert(0, 0) }
            }
        }
        assembly {
            function writeRekeySlots(cfgOff, epoch, _state, _id) {
                // The low 32 bits of the state word hold the current epoch.
                if iszero(gt(epoch, and(_state, 0xffffffff))) { revert(0, 0) }
                let id3Mask := mul(eq(_id, 3), 0xffffffff)
                let dst := QB
                for { let i := 0 } lt(i, 4) {
                    i := add(i, 1)
                    cfgOff := add(cfgOff, 24)
                    dst := add(dst, 32)
                } {
                    let packed := shr(64, calldataload(cfgOff))
                    let _root := shr(32, packed)
                    let tag := and(packed, 0xffffffff)
                    let bad := or(or(iszero(_root), iszero(tag)), or(xor(and(tag, 3), i), and(_root, id3Mask)))
                    for { let j := QB } lt(j, dst) { j := add(j, 32) } {
                        bad := or(bad, eq(mload(j), _root))
                    }
                    if bad { revert(0, 0) }
                    mstore(dst, _root)
                    sstore(i, packed)
                }
            }

            if iszero(and(op, 1)) {
                let rekeyOff := sub(sigStart, add(100, shl(3, eq(op, 4))))
                let newEpoch := shr(224, calldataload(rekeyOff))
                writeRekeySlots(add(rekeyOff, 4), newEpoch, state, paramId)
                sstore(4, or(and(state, 0xffffffff00000000), newEpoch))
                return(0, 0)
            }
            let counter := shr(224, calldataload(2))
            if or(xor(counter, shr(224, shl(192, state))), eq(counter, 0xffffffff)) { revert(0, 0) }
            let callEnd := sigStart
            let callBase := 134
            switch op
            case 1 { sstore(4, add(state, 0x100000000)) }
            default {
                let rekeyOff := sub(sigStart, 100)
                let newEpoch := shr(224, calldataload(rekeyOff))
                writeRekeySlots(add(rekeyOff, 4), newEpoch, state, paramId)
                sstore(4, or(shl(32, add(counter, 1)), newEpoch))
                callEnd := rekeyOff
                callBase := 242
            }
            let validUntil := shr(192, calldataload(6))
            if mul(validUntil, gt(timestamp(), validUntil)) { revert(0, 0) }
            let to := shr(96, calldataload(14))
            let value := shr(128, calldataload(34))
            if iszero(call(gas(), to, value, add(mload(NODE_LEN), add(MESSAGE, callBase)), sub(callEnd, 52), 0, 0)) {
                returndatacopy(0, 0, returndatasize())
                revert(0, returndatasize())
            }
            return(0, 0)
        }
    }

    function verifySignature(uint256 sig, uint256 slot, uint256 id, uint256 domain)
        private
        view
        returns (uint256 next)
    {
        uint256 base;
        uint256 leaf;
        uint256 root;
        uint256 digits;
        assembly {
            // Forward insertion-sort legacy 16-bit indices into QB (no negative stride).
            // Duplicates remain adjacent and are rejected by octopus()'s strict ascending check.
            function selectIndices(digest, count) -> _leaf {
                if and(digest, 0x3fff) { revert(0, 0) }
                let bits := shr(14, digest)
                _leaf := and(shr(shl(4, count), bits), sub(shl(mload(XMSS_H), 1), 1))
                let end := add(QB, shl(5, count))
                for { let p := QB } lt(p, end) { p := add(p, 0x20) } {
                    let x := and(bits, 0xffff)
                    bits := shr(16, bits)
                    for { let q := QB } lt(q, p) { q := add(q, 0x20) } {
                        let cur := mload(q)
                        if gt(cur, x) {
                            mstore(q, x)
                            x := cur
                        }
                    }
                    mstore(p, x)
                }
            }

            function climb20(prefix, x, limit, slots) {
                // limit = 8 * h. For adjacent sorted leaves, bit h (the highest
                // difference) is zero in x. At full height x also has a zero
                // bit there. So the final store always goes to 42 without
                // masking the direction lanes above the path.
                let laneMask := 0x100010001000100010001000100010001000100010001000100010001
                let spread :=
                    and(mul(and(x, 0x7fff), 0x40008001000200040008001000200040008001000200040008001), laneMask)
                let offsets := xor(mul(0x2a3e, laneMask), mul(spread, 0x1414))
                // Inclusive bounds let solc branch on the inverse condition with a single comparison.
                // Short paths consume two 16-bit offset lanes and two 8-bit proof
                // slots per iteration. Check for an odd tail before the second hash.
                if iszero(gt(limit, 63)) {
                    if iszero(limit) { leave }
                    mstore(62, mload(42))
                    let end := shr(3, limit)
                    for { let lvl := 1 } 1 { lvl := add(lvl, 1) } {
                        mstore(8, or(prefix, shr(lvl, x)))
                        mstore8(40, lvl)
                        mcopy(byte(31, offsets), mul(byte(31, slots), 20), 20)
                        mstore(byte(28, offsets), keccak256(0, 82))
                        if eq(lvl, end) { leave }
                        lvl := add(lvl, 1)
                        mstore(8, or(prefix, shr(lvl, x)))
                        mstore8(40, lvl)
                        mcopy(byte(29, offsets), mul(byte(30, slots), 20), 20)
                        mstore(byte(26, offsets), keccak256(0, 82))
                        if eq(lvl, end) { leave }
                        offsets := shr(32, offsets)
                        slots := shr(16, slots)
                    }
                }
                mstore(62, mload(42))
                mstore(8, or(prefix, shr(1, x)))
                mstore8(40, 1)
                mcopy(byte(31, offsets), mul(byte(31, slots), 20), 20)
                mstore(byte(28, offsets), keccak256(0, 82))
                mstore(8, or(prefix, shr(2, x)))
                mstore8(40, 2)
                mcopy(byte(29, offsets), mul(byte(30, slots), 20), 20)
                mstore(byte(26, offsets), keccak256(0, 82))
                mstore(8, or(prefix, shr(3, x)))
                mstore8(40, 3)
                mcopy(byte(27, offsets), mul(byte(29, slots), 20), 20)
                mstore(byte(24, offsets), keccak256(0, 82))
                mstore(8, or(prefix, shr(4, x)))
                mstore8(40, 4)
                mcopy(byte(25, offsets), mul(byte(28, slots), 20), 20)
                mstore(byte(22, offsets), keccak256(0, 82))
                mstore(8, or(prefix, shr(5, x)))
                mstore8(40, 5)
                mcopy(byte(23, offsets), mul(byte(27, slots), 20), 20)
                mstore(byte(20, offsets), keccak256(0, 82))
                mstore(8, or(prefix, shr(6, x)))
                mstore8(40, 6)
                mcopy(byte(21, offsets), mul(byte(26, slots), 20), 20)
                mstore(byte(18, offsets), keccak256(0, 82))
                mstore(8, or(prefix, shr(7, x)))
                mstore8(40, 7)
                mcopy(byte(19, offsets), mul(byte(25, slots), 20), 20)
                mstore(byte(16, offsets), keccak256(0, 82))
                mstore(8, or(prefix, shr(8, x)))
                mstore8(40, 8)
                mcopy(byte(17, offsets), mul(byte(24, slots), 20), 20)
                mstore(byte(14, offsets), keccak256(0, 82))
                // On both branches level 10 writes the full prefix and an index
                // of at most 255 (18 bits >> 10). Later levels only change byte 39
                // of that word. Child writes start at byte 42.
                if iszero(gt(limit, 95)) {
                    if eq(limit, 64) { leave }
                    mstore(8, or(prefix, shr(9, x)))
                    mstore8(40, 9)
                    mcopy(byte(15, offsets), mul(byte(23, slots), 20), 20)
                    mstore(byte(12, offsets), keccak256(0, 82))
                    if eq(limit, 72) { leave }
                    mstore(8, or(prefix, shr(10, x)))
                    mstore8(40, 10)
                    mcopy(byte(13, offsets), mul(byte(22, slots), 20), 20)
                    mstore(byte(10, offsets), keccak256(0, 82))
                    if eq(limit, 80) { leave }
                    mstore8(39, shr(11, x))
                    mstore8(40, 11)
                    mcopy(byte(11, offsets), mul(byte(21, slots), 20), 20)
                    mstore(byte(8, offsets), keccak256(0, 82))
                    leave
                }
                mstore(8, or(prefix, shr(9, x)))
                mstore8(40, 9)
                mcopy(byte(15, offsets), mul(byte(23, slots), 20), 20)
                mstore(byte(12, offsets), keccak256(0, 82))
                mstore(8, or(prefix, shr(10, x)))
                mstore8(40, 10)
                mcopy(byte(13, offsets), mul(byte(22, slots), 20), 20)
                mstore(byte(10, offsets), keccak256(0, 82))
                mstore8(39, shr(11, x))
                mstore8(40, 11)
                mcopy(byte(11, offsets), mul(byte(21, slots), 20), 20)
                mstore(byte(8, offsets), keccak256(0, 82))
                mstore8(39, shr(12, x))
                mstore8(40, 12)
                mcopy(byte(9, offsets), mul(byte(20, slots), 20), 20)
                mstore(byte(6, offsets), keccak256(0, 82))
                if eq(limit, 96) { leave }
                mstore8(39, shr(13, x))
                mstore8(40, 13)
                mcopy(byte(7, offsets), mul(byte(19, slots), 20), 20)
                mstore(byte(4, offsets), keccak256(0, 82))
                if eq(limit, 104) { leave }
                mstore8(39, shr(14, x))
                mstore8(40, 14)
                mcopy(byte(5, offsets), mul(byte(18, slots), 20), 20)
                mstore(byte(2, offsets), keccak256(0, 82))
                if eq(limit, 112) { leave }
                mstore8(39, shr(15, x))
                mstore8(40, 15)
                mcopy(byte(3, offsets), mul(byte(17, slots), 20), 20)
                mstore(42, keccak256(0, 82))
                if eq(limit, 120) { leave }
                // x is at most 18 bits. The remaining 0..7 select bytes 24..31,
                // alternating sibling offsets 62 (even) and 42 (odd).
                let sides := 0x3e2a3e2a3e2a3e2a
                mstore(62, mload(42))
                mstore8(39, shr(16, x))
                mstore8(40, 16)
                mcopy(byte(add(24, shr(15, x)), sides), mul(byte(16, slots), 20), 20)
                mstore(42, keccak256(0, 82))
                if iszero(lt(limit, 129)) {
                    mstore(62, mload(42))
                    mstore8(39, shr(17, x))
                    mstore8(40, 17)
                    mcopy(byte(add(24, shr(16, x)), sides), mul(byte(15, slots), 20), 20)
                    mstore(42, keccak256(0, 82))
                    if iszero(lt(limit, 137)) {
                        mstore(62, mload(42))
                        mstore8(39, 0)
                        mstore8(40, 18)
                        mcopy(byte(add(24, shr(17, x)), sides), mul(byte(14, slots), 20), 20)
                        mstore(42, keccak256(0, 82))
                    }
                }
            }

            // Read the wire's breadth-first proof into consecutive n-byte
            // slots. Walk the sorted leaves depth-first. A pending bit
            // substitutes a saved left child for the next auth node at
            // that height. Only the other visited lanes advance.
            function octopus(cursor, count, _base) -> _node, _next {
                let slots, ones
                let endOff := add(QB, shl(5, count))
                let n := mload(NODE_LEN)
                {
                    let m
                    // The sentinel sets the last climb limit to 128 without changing the low 16 count lanes.
                    // Planning reads the sentinel before the auth copy can overwrite it.
                    mstore(endOff, 0x10000)
                    slots, m, ones := plan(add(endOff, 32), count, 16)
                    if gt(m, mload(MAX_AUTH)) { revert(0, 0) }
                    if eq(n, 16) { slots := add(slots, mul(16, ones)) }
                    let auth := add(cursor, mul(count, n))
                    _next := add(auth, mul(m, n))
                    if gt(add(_next, mul(n, add(mload(WOTS_L), mload(XMSS_WIRE)))), calldatasize()) {
                        revert(0, 0)
                    }
                    calldatacopy(1280, auth, mul(m, n))
                }
                mstore(10, or(_base, shl(168, 2)))
                let prefix := mload(8)
                _base := or(_base, shl(168, 1))
                let pending := 0
                for { let off := QB } xor(off, endOff) { off := add(off, 0x20) } {
                    let limit := mload(add(off, 0xce0))
                    let x := mload(off)
                    mstore(10, or(_base, shl(16, x)))
                    mstore(42, calldataload(cursor))
                    mstore(42, keccak256(0, add(42, n)))
                    cursor := add(cursor, n)
                    let boundary := shl(limit, 1)
                    let below := sub(boundary, 1)
                    let used := and(pending, below)
                    {
                        let effSlots := xor(slots, and(mul(used, 255), xor(slots, 0x262422201e1c1a18161412100e0c0a08)))
                        switch n
                        case 20 { climb20(prefix, x, limit, effSlots) }
                        default {
                            let levels := shr(3, limit)
                            for { let lvl := 1 } iszero(gt(lvl, levels)) { lvl := add(lvl, 1) } {
                                mstore(8, or(prefix, shr(lvl, x)))
                                mstore8(40, lvl)
                                mstore(58, mload(42))
                                mcopy(
                                    sub(58, shl(4, and(shr(sub(lvl, 1), x), 1))),
                                    shl(4, byte(sub(32, lvl), effSlots)),
                                    16
                                )
                                mstore(42, keccak256(0, 74))
                            }
                        }
                    }
                    slots := add(slots, sub(and(below, ones), used))
                    pending := or(xor(pending, used), boundary)
                    if iszero(gt(limit, 127)) {
                        mstore(mul(n, add(8, shr(2, limit))), mload(42))
                    }
                }
                _node := mload(42)
            }

            function wotsDigest(_base, _root, _sig, shift) -> _digits {
                let n := mload(NODE_LEN)
                mstore(add(SCR, 10), _base)
                mstore8(20, 0x03)
                mstore(add(SCR, 42), _root)
                // ctrW is the three bytes at signature offset 20.
                mstore(add(add(SCR, 42), n), calldataload(add(_sig, 20)))
                // The profile byte in ADRS selects the two shortened chains (bits 105 and 99).
                let wotsMask := mul(eq(byte(12, _base), 8), 0x208000000000000000000000000)
                _digits := or(keccak256(SCR, add(45, n)), wotsMask)
                // Fold pairs of base-64 digits into 12-bit lanes. Each lane is <=126 and total <4095.
                let x := shr(shift, _digits)
                let mask := 0x03f03f03f03f03f03f03f03f03f03f03f03f03f03f
                if xor(mod(add(and(x, mask), and(shr(6, x), mask)), 4095), mload(WOTS_SUM)) { revert(0, 0) }
            }

            function topDigitCap(_digits) {
                // AND the six bits of each digit into its low bit. Their
                // base-64 residue mod 63 counts all 27 top-digit lanes. The
                // mask has 27 bits, at 6j for j = 0..26. Bit 156 is digit 0.
                let x := shr(94, _digits)
                x := and(x, shr(3, x))
                x := and(and(x, shr(1, x)), shr(2, x))
                x := and(x, 0x1041041041041041041041041041041041041041)
                if iszero(lt(mod(x, 63), 4)) { revert(0, 0) }
            }

            function selectIndicesV2(digest) -> _leaf {
                // S1-20-160-V2 (paramId = 8): z = 2, k = 11 indices of H = 18 bits, h = 15 leaf.
                // Rank-sort all 11 18-bit indices in 11 20-bit SWAR lanes (guard bit 18 = 0x40000).
                if and(digest, 3) { revert(0, 0) }
                let bits := shr(2, digest)
                _leaf := and(shr(198, bits), 0x7fff)
                let spread := 0x100001000010000100001000010000100001000010000100001
                let guards := shl(18, spread)
                // Scatter 11 packed 18-bit lanes to 20-bit lanes in 4 SWAR steps (+16, +8, +4, +2).
                let lanes := or(shr(112, shl(112, bits)), shl(160, shr(202, shl(58, bits))))
                let t := and(lanes, shl(72, 0xffffffffffffffffff))
                lanes := add(lanes, mul(t, 255))
                t := and(lanes, 0x3ffff00000000000fffffffff00000000000fffffffff000000000)
                lanes := add(lanes, mul(t, 15))
                t := and(lanes, 0xffffc00000ffffc00000ffffc00000ffffc00000ffffc0000)
                // In 256-bit arithmetic ~(lanes - x*spread) = x*spread - (lanes + 1).
                // Bias once for all eleven ranks. Bits 220..255 of the difference are all ones,
                // so injecting QB << 233 adds QB inside mod(shr(13, ...), m20).
                lanes := add(or(add(lanes, mul(t, 3)), guards), 1)
                calldatacopy(QB, calldatasize(), 352)
                guards := or(guards, shl(233, QB))
                let m18 := 0x3ffff
                let m20 := 0xfffff
                {
                    let x := and(bits, m18)
                    mstore(mod(shr(13, and(sub(mul(x, spread), lanes), guards)), m20), x)
                }
                {
                    let x := and(shr(18, bits), m18)
                    mstore(mod(shr(13, and(sub(mul(x, spread), lanes), guards)), m20), x)
                }
                {
                    let x := and(shr(36, bits), m18)
                    mstore(mod(shr(13, and(sub(mul(x, spread), lanes), guards)), m20), x)
                }
                {
                    let x := and(shr(54, bits), m18)
                    mstore(mod(shr(13, and(sub(mul(x, spread), lanes), guards)), m20), x)
                }
                {
                    let x := and(shr(72, bits), m18)
                    mstore(mod(shr(13, and(sub(mul(x, spread), lanes), guards)), m20), x)
                }
                {
                    let x := and(shr(90, bits), m18)
                    mstore(mod(shr(13, and(sub(mul(x, spread), lanes), guards)), m20), x)
                }
                {
                    let x := and(shr(108, bits), m18)
                    mstore(mod(shr(13, and(sub(mul(x, spread), lanes), guards)), m20), x)
                }
                {
                    let x := and(shr(126, bits), m18)
                    mstore(mod(shr(13, and(sub(mul(x, spread), lanes), guards)), m20), x)
                }
                {
                    let x := and(shr(144, bits), m18)
                    mstore(mod(shr(13, and(sub(mul(x, spread), lanes), guards)), m20), x)
                }
                {
                    let x := and(shr(162, bits), m18)
                    mstore(mod(shr(13, and(sub(mul(x, spread), lanes), guards)), m20), x)
                }
                {
                    let x := and(shr(180, bits), m18)
                    mstore(mod(shr(13, and(sub(mul(x, spread), lanes), guards)), m20), x)
                }
            }

            // Each iteration processes two adjacent comparisons. The exclusive end is
            // QB + 32 * (1 + 2j) for both the padded legacy list and V2's eleven leaves.
            // Only the low H bytes of positions and ones are used. lane = 32 - H
            // selects the last prefix sum from the product without reading higher bytes.
            function plan(end, count, lane) -> positions, m, ones {
                ones := 0x010101010101010101010101010101010101
                let lut := MERGE_SHIFT
                let subMask := add(ones, 1)
                let counts := mul(count, ones)
                let prev := mload(0x380)
                // Compare prev < mid < next, carrying only next into the following pair.
                // The second shift belongs to (off + 0x20) + 0xcc0.
                for { let off := 0x3a0 } xor(off, end) { off := add(off, 0x40) } {
                    let mid := mload(off)
                    {
                        if iszero(gt(mid, prev)) { revert(0, 0) }
                        let d := xor(prev, mid)
                        let s8 := shl(3, gt(d, 0xff))
                        let d1 := shr(s8, d)
                        let s5 := mul(5, gt(d1, 31))
                        let shift := add(shl(3, add(s8, s5)), byte(shr(s5, d1), lut))
                        mstore(add(off, 0xcc0), shift)
                        counts := sub(counts, shl(shift, subMask))
                    }
                    {
                        prev := mload(add(off, 0x20))
                        if iszero(gt(prev, mid)) { revert(0, 0) }
                        let d := xor(mid, prev)
                        let s8 := shl(3, gt(d, 0xff))
                        let d1 := shr(s8, d)
                        let s5 := mul(5, gt(d1, 31))
                        let shift := add(shl(3, add(s8, s5)), byte(shr(s5, d1), lut))
                        mstore(add(off, 0xce0), shift)
                        counts := sub(counts, shl(shift, subMask))
                    }
                }
                let sums := mul(counts, ones)
                m := byte(lane, sums)
                positions := add(shl(8, sums), mul(64, ones))
            }

            function octopusV2(cursor, _base) -> _node, _next {
                let slots, m, ones := plan(0x4e0, 11, 14)
                if iszero(lt(m, 122)) { revert(0, 0) }
                let auth := add(cursor, 220)
                let authBytes := mul(m, 20)
                _next := add(auth, authBytes)
                if gt(add(_next, mul(20, add(27, mload(XMSS_WIRE)))), calldatasize()) { revert(0, 0) }
                calldatacopy(1280, auth, authBytes)

                mstore(10, or(_base, shl(168, 2)))
                let prefix := mload(8)
                let leafBase := or(_base, shl(168, 1))
                let pendSlots := 0x2a28262422201e1c1a18161412100e0c0a08
                let pending
                {
                    let limit := mload(0x1060)
                    let x := mload(0x380)
                    mstore(10, or(leafBase, shl(16, x)))
                    mstore(42, calldataload(cursor))
                    mstore(42, keccak256(0, 62))
                    climb20(prefix, x, limit, slots)
                    let boundary := shl(limit, 1)
                    slots := add(slots, and(sub(boundary, 1), ones))
                    pending := boundary
                    mstore(add(160, mul(5, limit)), mload(42))
                }
                cursor := add(cursor, 20)
                for { let off := 0x3a0 } xor(off, 0x4c0) {
                    off := add(off, 0x20)
                    cursor := add(cursor, 20)
                } {
                    let limit := mload(add(off, 0xce0))
                    let x := mload(off)
                    mstore(10, or(leafBase, shl(16, x)))
                    mstore(42, calldataload(cursor))
                    mstore(42, keccak256(0, 62))
                    let boundary := shl(limit, 1)
                    let below := sub(boundary, 1)
                    let used := and(pending, below)
                    climb20(prefix, x, limit, xor(slots, and(mul(used, 255), xor(slots, pendSlots))))
                    slots := add(slots, sub(and(below, ones), used))
                    pending := or(xor(pending, used), boundary)
                    mstore(add(160, mul(5, limit)), mload(42))
                }
                {
                    let x := mload(0x4c0)
                    mstore(10, or(leafBase, shl(16, x)))
                    mstore(42, calldataload(cursor))
                    mstore(42, keccak256(0, 62))
                    climb20(prefix, x, 144, xor(slots, and(mul(pending, 255), xor(slots, pendSlots))))
                }
                _node := mload(42)
            }

            // Reads past the calldata load zeros. Both Octopus plans bound the whole
            // signature, which starts 23 bytes before the first leaf, before any copy.
            next := add(sig, 23)
            let packed := sload(slot)
            root := shl(64, packed)
            base := or(mload(P_TAIL), or(shl(152, id), shl(112, and(packed, 0xffffffff))))
            let digest
            {
                mstore(add(MESSAGE, 10), or(base, domain))
                mstore(add(MESSAGE, 42), root)
                // R follows the n-byte root. The shared action suffix follows R.
                calldatacopy(add(mload(NODE_LEN), add(MESSAGE, 42)), sig, 16)
                let mu := keccak256(MESSAGE, mload(MESSAGE_END))

                // H_msg has an all-zero ADRS, including paramId and keyTag.
                mstore(add(SCR, 10), mload(P_TAIL))
                mstore(add(SCR, 42), mu)
                mstore(add(SCR, 74), calldataload(add(sig, 16)))
                digest := keccak256(SCR, 78)
            }
            let instance
            let node
            switch id
            case 8 {
                leaf := selectIndicesV2(digest)
                instance := or(base, shl(80, leaf))
                node, next := octopusV2(next, instance)
                digits := wotsDigest(instance, node, sig, 94)
                topDigitCap(digits)
            }
            default {
                let count := mload(PORS_K)
                leaf := selectIndices(digest, count)
                instance := or(base, shl(80, leaf))
                node, next := octopus(next, count, instance)
                digits := wotsDigest(instance, node, sig, sub(256, mul(6, mload(WOTS_L))))
            }
            // wotsDigest already wrote `instance` to SCR[10..42) with domain 0x03 at byte 20.
            mcopy(PKB, 0, 42)
            mstore8(add(PKB, 20), 5)
            mstore8(20, 4)
        }
        uint256 node;
        unchecked {
            if (id == 3) {
                assembly {
                    let dst := 170
                    let d := digits
                    for { let i := 0 } lt(i, 22) { i := add(i, 1) } {
                        mstore8(39, i)
                        mstore(42, calldataload(next))
                        let s := shr(250, d)
                        d := shl(6, d)
                        for {} lt(s, 63) { s := add(s, 1) } {
                            mstore8(41, s)
                            mstore(42, keccak256(0, 58))
                        }
                        mstore(dst, mload(42))
                        next := add(next, 16)
                        dst := add(dst, 16)
                    }
                    node := keccak256(PKB, 394)
                }
            } else {
                node = chains20(next, digits);
                next += 540;
            }
        }
        assembly {
            mstore(42, node)
            function xmss20(at, prefix, x, wireLevels) {
                // Spread the low wireLevels direction bits (6..15) into 16-bit lanes so the
                // final level always writes to slot 42.
                let laneMask := 0x100010001000100010001000100010001000100010001000100010001
                let spread :=
                    and(
                        mul(
                            and(x, shr(sub(15, wireLevels), 0x7fff)),
                            0x40008001000200040008001000200040008001000200040008001
                        ),
                        laneMask
                    )
                let offsets := xor(mul(0x2a3e, laneMask), mul(spread, 0x1414))
                mstore(62, mload(42))
                mstore(8, or(prefix, shr(1, x)))
                mstore8(40, 1)
                calldatacopy(byte(31, offsets), at, 20)
                mstore(byte(28, offsets), keccak256(0, 82))
                mstore(8, or(prefix, shr(2, x)))
                mstore8(40, 2)
                calldatacopy(byte(29, offsets), add(at, 20), 20)
                mstore(byte(26, offsets), keccak256(0, 82))
                mstore(8, or(prefix, shr(3, x)))
                mstore8(40, 3)
                calldatacopy(byte(27, offsets), add(at, 40), 20)
                mstore(byte(24, offsets), keccak256(0, 82))
                mstore(8, or(prefix, shr(4, x)))
                mstore8(40, 4)
                calldatacopy(byte(25, offsets), add(at, 60), 20)
                mstore(byte(22, offsets), keccak256(0, 82))
                mstore(8, or(prefix, shr(5, x)))
                mstore8(40, 5)
                calldatacopy(byte(23, offsets), add(at, 80), 20)
                mstore(byte(20, offsets), keccak256(0, 82))
                mstore(8, or(prefix, shr(6, x)))
                mstore8(40, 6)
                calldatacopy(byte(21, offsets), add(at, 100), 20)
                mstore(byte(18, offsets), keccak256(0, 82))
                if eq(wireLevels, 6) { leave }
                mstore(8, or(prefix, shr(7, x)))
                mstore8(40, 7)
                calldatacopy(byte(19, offsets), add(at, 120), 20)
                mstore(byte(16, offsets), keccak256(0, 82))
                if eq(wireLevels, 7) { leave }
                // Level 7 cleared the upper index bytes even for a 15-bit leaf.
                mstore8(39, shr(8, x))
                mstore8(40, 8)
                calldatacopy(byte(17, offsets), add(at, 140), 20)
                mstore(byte(14, offsets), keccak256(0, 82))
                if eq(wireLevels, 8) { leave }
                mstore8(39, shr(9, x))
                mstore8(40, 9)
                calldatacopy(byte(15, offsets), add(at, 160), 20)
                mstore(byte(12, offsets), keccak256(0, 82))
                if eq(wireLevels, 9) { leave }
                mstore8(39, shr(10, x))
                mstore8(40, 10)
                calldatacopy(byte(13, offsets), add(at, 180), 20)
                mstore(byte(10, offsets), keccak256(0, 82))
                if eq(wireLevels, 10) { leave }
                mstore8(39, shr(11, x))
                mstore8(40, 11)
                calldatacopy(byte(11, offsets), add(at, 200), 20)
                mstore(byte(8, offsets), keccak256(0, 82))
                if eq(wireLevels, 11) { leave }
                mstore8(39, shr(12, x))
                mstore8(40, 12)
                calldatacopy(byte(9, offsets), add(at, 220), 20)
                mstore(byte(6, offsets), keccak256(0, 82))
                mstore8(39, shr(13, x))
                mstore8(40, 13)
                calldatacopy(byte(7, offsets), add(at, 240), 20)
                mstore(byte(4, offsets), keccak256(0, 82))
                mstore8(39, shr(14, x))
                mstore8(40, 14)
                calldatacopy(byte(5, offsets), add(at, 260), 20)
                mstore(byte(2, offsets), keccak256(0, 82))
                if eq(wireLevels, 14) { leave }
                mstore8(39, 0)
                mstore8(40, 15)
                calldatacopy(byte(3, offsets), add(at, 280), 20)
                mstore(42, keccak256(0, 82))
            }

            let wireLevels := mload(XMSS_WIRE)
            let end := add(next, mul(wireLevels, mload(NODE_LEN)))
            mstore(10, base)
            mstore8(20, 6)
            base := mload(8)
            switch id
            case 3 {
                let at := next
                for { let lvl := 1 } iszero(gt(lvl, wireLevels)) { lvl := add(lvl, 1) } {
                    mstore(8, or(base, shr(lvl, leaf)))
                    mstore8(40, lvl)
                    mstore(58, mload(42))
                    calldatacopy(sub(58, shl(4, and(shr(sub(lvl, 1), leaf), 1))), at, 16)
                    mstore(42, keccak256(0, 74))
                    at := add(at, 16)
                }
            }
            default { xmss20(next, base, leaf, wireLevels) }
            let expected := root
            let cacheT := mload(CACHE_T)
            if cacheT {
                let n := mload(NODE_LEN)
                let cacheOff := add(2, mul(add(shl(cacheT, slot), shr(wireLevels, leaf)), n))
                extcodecopy(mload(CACHE_ADDR), 96, cacheOff, n)
                expected := mload(96)
            }
            if shr(mload(NODE_SHIFT), xor(mload(42), expected)) { revert(0, 0) }
            next := end
        }
    }

    function chains20(uint256 cursor, uint256 digits) private pure returns (uint256 result) {
        // Start with the empty suffix to omit the unused uninitialized-function panic.
        // Every call still loads its entry from the compiler-built table.
        function() internal pure run = chain63;
        uint256 tbl = TABLE;
        uint256 mask = 2016;
        uint256 dst = 170;
        uint256 idx;
        for (;;) {
            assembly {
                mstore8(39, idx)
                mstore(42, calldataload(cursor))
                run := mload(add(tbl, and(shr(245, digits), mask)))
            }
            run();
            assembly {
                mstore(dst, mload(42))
                mstore8(39, add(idx, 1))
                mstore(42, calldataload(add(cursor, 20)))
                run := mload(add(tbl, and(shr(239, digits), mask)))
            }
            run();
            assembly {
                mstore(add(dst, 20), mload(42))
                mstore8(39, add(idx, 2))
                mstore(42, calldataload(add(cursor, 40)))
                run := mload(add(tbl, and(shr(233, digits), mask)))
            }
            run();
            assembly {
                mstore(add(dst, 40), mload(42))
                mstore8(39, add(idx, 3))
                mstore(42, calldataload(add(cursor, 60)))
                run := mload(add(tbl, and(shr(227, digits), mask)))
            }
            run();
            assembly {
                mstore(add(dst, 60), mload(42))
                mstore8(39, add(idx, 4))
                mstore(42, calldataload(add(cursor, 80)))
                run := mload(add(tbl, and(shr(221, digits), mask)))
            }
            run();
            assembly {
                mstore(add(dst, 80), mload(42))
                mstore8(39, add(idx, 5))
                mstore(42, calldataload(add(cursor, 100)))
                run := mload(add(tbl, and(shr(215, digits), mask)))
            }
            run();
            assembly {
                mstore(add(dst, 100), mload(42))
                mstore8(39, add(idx, 6))
                mstore(42, calldataload(add(cursor, 120)))
                run := mload(add(tbl, and(shr(209, digits), mask)))
            }
            run();
            assembly {
                mstore(add(dst, 120), mload(42))
                mstore8(39, add(idx, 7))
                mstore(42, calldataload(add(cursor, 140)))
                run := mload(add(tbl, and(shr(203, digits), mask)))
            }
            run();
            assembly {
                mstore(add(dst, 140), mload(42))
                mstore8(39, add(idx, 8))
                mstore(42, calldataload(add(cursor, 160)))
                run := mload(add(tbl, and(shr(197, digits), mask)))
            }
            run();
            assembly {
                mstore(add(dst, 160), mload(42))
                idx := add(idx, 9)
                cursor := add(cursor, 180)
                dst := add(dst, 180)
                digits := shl(54, digits)
            }
            if (idx == 27) break;
        }
        assembly {
            result := keccak256(PKB, 582)
        }
    }

    function chainLow(uint256 s) private pure {
        assembly {
            for {} lt(s, 8) { s := add(s, 1) } {
                mstore8(41, s)
                mstore(42, keccak256(0, 62))
            }
        }
        chain8();
    }

    // Entries 34 and 52 reuse the suffixes starting at 36 and 54 after two steps.
    // forgefmt: disable-start
    function chain0() private pure { chainLow(0); }
    function chain1() private pure { chainLow(1); }
    function chain2() private pure { chainLow(2); }
    function chain3() private pure { chainLow(3); }
    function chain4() private pure { chainLow(4); }
    function chain5() private pure { chainLow(5); }
    function chain6() private pure { chainLow(6); }
    function chain7() private pure { chainLow(7); }
    function chain8() private pure { assembly { let l := 62 mstore8(41, 8) mstore(42, keccak256(0, l)) mstore8(41, 9) mstore(42, keccak256(0, l)) mstore8(41, 10) mstore(42, keccak256(0, l)) mstore8(41, 11) mstore(42, keccak256(0, l)) } chain12(); }
    function chain9() private pure { assembly { mstore8(41, 9) mstore(42, keccak256(0, 62)) } chain10(); }
    function chain10() private pure { assembly { mstore8(41, 10) mstore(42, keccak256(0, 62)) mstore8(41, 11) mstore(42, keccak256(0, 62)) } chain12(); }
    function chain11() private pure { assembly { mstore8(41, 11) mstore(42, keccak256(0, 62)) } chain12(); }
    function chain12() private pure { assembly { let l := 62 mstore8(41, 12) mstore(42, keccak256(0, l)) mstore8(41, 13) mstore(42, keccak256(0, l)) mstore8(41, 14) mstore(42, keccak256(0, l)) mstore8(41, 15) mstore(42, keccak256(0, l)) } chain16(); }
    function chain13() private pure { assembly { mstore8(41, 13) mstore(42, keccak256(0, 62)) } chain14(); }
    function chain14() private pure { assembly { mstore8(41, 14) mstore(42, keccak256(0, 62)) mstore8(41, 15) mstore(42, keccak256(0, 62)) } chain16(); }
    function chain15() private pure { assembly { mstore8(41, 15) mstore(42, keccak256(0, 62)) } chain16(); }
    function chain16() private pure { assembly { let l := 62 mstore8(41, 16) mstore(42, keccak256(0, l)) mstore8(41, 17) mstore(42, keccak256(0, l)) mstore8(41, 18) mstore(42, keccak256(0, l)) mstore8(41, 19) mstore(42, keccak256(0, l)) mstore8(41, 20) mstore(42, keccak256(0, l)) mstore8(41, 21) mstore(42, keccak256(0, l)) mstore8(41, 22) mstore(42, keccak256(0, l)) mstore8(41, 23) mstore(42, keccak256(0, l)) } chain24(); }
    function chain17() private pure { assembly { mstore8(41, 17) mstore(42, keccak256(0, 62)) } chain18(); }
    function chain18() private pure { assembly { mstore8(41, 18) mstore(42, keccak256(0, 62)) mstore8(41, 19) mstore(42, keccak256(0, 62)) } chain20(); }
    function chain19() private pure { assembly { mstore8(41, 19) mstore(42, keccak256(0, 62)) } chain20(); }
    function chain20() private pure { assembly { let l := 62 mstore8(41, 20) mstore(42, keccak256(0, l)) mstore8(41, 21) mstore(42, keccak256(0, l)) mstore8(41, 22) mstore(42, keccak256(0, l)) mstore8(41, 23) mstore(42, keccak256(0, l)) } chain24(); }
    function chain21() private pure { assembly { mstore8(41, 21) mstore(42, keccak256(0, 62)) } chain22(); }
    function chain22() private pure { assembly { mstore8(41, 22) mstore(42, keccak256(0, 62)) mstore8(41, 23) mstore(42, keccak256(0, 62)) } chain24(); }
    function chain23() private pure { assembly { mstore8(41, 23) mstore(42, keccak256(0, 62)) } chain24(); }
    function chain24() private pure { assembly { let l := 62 mstore8(41, 24) mstore(42, keccak256(0, l)) mstore8(41, 25) mstore(42, keccak256(0, l)) mstore8(41, 26) mstore(42, keccak256(0, l)) mstore8(41, 27) mstore(42, keccak256(0, l)) mstore8(41, 28) mstore(42, keccak256(0, l)) mstore8(41, 29) mstore(42, keccak256(0, l)) mstore8(41, 30) mstore(42, keccak256(0, l)) mstore8(41, 31) mstore(42, keccak256(0, l)) } chain32(); }
    function chain25() private pure { assembly { mstore8(41, 25) mstore(42, keccak256(0, 62)) } chain26(); }
    function chain26() private pure { assembly { mstore8(41, 26) mstore(42, keccak256(0, 62)) mstore8(41, 27) mstore(42, keccak256(0, 62)) } chain28(); }
    function chain27() private pure { assembly { mstore8(41, 27) mstore(42, keccak256(0, 62)) } chain28(); }
    function chain28() private pure { assembly { let l := 62 mstore8(41, 28) mstore(42, keccak256(0, l)) mstore8(41, 29) mstore(42, keccak256(0, l)) mstore8(41, 30) mstore(42, keccak256(0, l)) mstore8(41, 31) mstore(42, keccak256(0, l)) } chain32(); }
    function chain29() private pure { assembly { mstore8(41, 29) mstore(42, keccak256(0, 62)) } chain30(); }
    function chain30() private pure { assembly { mstore8(41, 30) mstore(42, keccak256(0, 62)) mstore8(41, 31) mstore(42, keccak256(0, 62)) } chain32(); }
    function chain31() private pure { assembly { mstore8(41, 31) mstore(42, keccak256(0, 62)) } chain32(); }
    function chain32() private pure { assembly { let l := 62 mstore8(41, 32) mstore(42, keccak256(0, l)) mstore8(41, 33) mstore(42, keccak256(0, l)) mstore8(41, 34) mstore(42, keccak256(0, l)) mstore8(41, 35) mstore(42, keccak256(0, l)) mstore8(41, 36) mstore(42, keccak256(0, l)) mstore8(41, 37) mstore(42, keccak256(0, l)) mstore8(41, 38) mstore(42, keccak256(0, l)) mstore8(41, 39) mstore(42, keccak256(0, l)) } chain40(); }
    function chain33() private pure { assembly { mstore8(41, 33) mstore(42, keccak256(0, 62)) } chain34(); }
    function chain34() private pure { assembly { let l := 62 mstore8(41, 34) mstore(42, keccak256(0, l)) mstore8(41, 35) mstore(42, keccak256(0, l)) } chain36(); }
    function chain35() private pure { assembly { mstore8(41, 35) mstore(42, keccak256(0, 62)) } chain36(); }
    function chain36() private pure { assembly { let l := 62 mstore8(41, 36) mstore(42, keccak256(0, l)) mstore8(41, 37) mstore(42, keccak256(0, l)) mstore8(41, 38) mstore(42, keccak256(0, l)) mstore8(41, 39) mstore(42, keccak256(0, l)) } chain40(); }
    function chain37() private pure { assembly { mstore8(41, 37) mstore(42, keccak256(0, 62)) } chain38(); }
    function chain38() private pure { assembly { mstore8(41, 38) mstore(42, keccak256(0, 62)) mstore8(41, 39) mstore(42, keccak256(0, 62)) } chain40(); }
    function chain39() private pure { assembly { mstore8(41, 39) mstore(42, keccak256(0, 62)) } chain40(); }
    function chain40() private pure { assembly { let l := 62 mstore8(41, 40) mstore(42, keccak256(0, l)) mstore8(41, 41) mstore(42, keccak256(0, l)) mstore8(41, 42) mstore(42, keccak256(0, l)) mstore8(41, 43) mstore(42, keccak256(0, l)) mstore8(41, 44) mstore(42, keccak256(0, l)) mstore8(41, 45) mstore(42, keccak256(0, l)) mstore8(41, 46) mstore(42, keccak256(0, l)) mstore8(41, 47) mstore(42, keccak256(0, l)) mstore8(41, 48) mstore(42, keccak256(0, l)) mstore8(41, 49) mstore(42, keccak256(0, l)) mstore8(41, 50) mstore(42, keccak256(0, l)) mstore8(41, 51) mstore(42, keccak256(0, l)) mstore8(41, 52) mstore(42, keccak256(0, l)) mstore8(41, 53) mstore(42, keccak256(0, l)) mstore8(41, 54) mstore(42, keccak256(0, l)) mstore8(41, 55) mstore(42, keccak256(0, l)) mstore8(41, 56) mstore(42, keccak256(0, l)) mstore8(41, 57) mstore(42, keccak256(0, l)) mstore8(41, 58) mstore(42, keccak256(0, l)) mstore8(41, 59) mstore(42, keccak256(0, l)) mstore8(41, 60) mstore(42, keccak256(0, l)) mstore8(41, 61) mstore(42, keccak256(0, l)) mstore8(41, 62) mstore(42, keccak256(0, l)) } }
    function chain41() private pure { assembly { mstore8(41, 41) mstore(42, keccak256(0, 62)) } chain42(); }
    function chain42() private pure { assembly { mstore8(41, 42) mstore(42, keccak256(0, 62)) mstore8(41, 43) mstore(42, keccak256(0, 62)) } chain44(); }
    function chain43() private pure { assembly { mstore8(41, 43) mstore(42, keccak256(0, 62)) } chain44(); }
    function chain44() private pure { assembly { let l := 62 mstore8(41, 44) mstore(42, keccak256(0, l)) mstore8(41, 45) mstore(42, keccak256(0, l)) mstore8(41, 46) mstore(42, keccak256(0, l)) mstore8(41, 47) mstore(42, keccak256(0, l)) } chain48(); }
    function chain45() private pure { assembly { mstore8(41, 45) mstore(42, keccak256(0, 62)) } chain46(); }
    function chain46() private pure { assembly { mstore8(41, 46) mstore(42, keccak256(0, 62)) mstore8(41, 47) mstore(42, keccak256(0, 62)) } chain48(); }
    function chain47() private pure { assembly { mstore8(41, 47) mstore(42, keccak256(0, 62)) } chain48(); }
    function chain48() private pure { assembly { let l := 62 mstore8(41, 48) mstore(42, keccak256(0, l)) mstore8(41, 49) mstore(42, keccak256(0, l)) mstore8(41, 50) mstore(42, keccak256(0, l)) mstore8(41, 51) mstore(42, keccak256(0, l)) mstore8(41, 52) mstore(42, keccak256(0, l)) mstore8(41, 53) mstore(42, keccak256(0, l)) mstore8(41, 54) mstore(42, keccak256(0, l)) mstore8(41, 55) mstore(42, keccak256(0, l)) mstore8(41, 56) mstore(42, keccak256(0, l)) mstore8(41, 57) mstore(42, keccak256(0, l)) mstore8(41, 58) mstore(42, keccak256(0, l)) mstore8(41, 59) mstore(42, keccak256(0, l)) mstore8(41, 60) mstore(42, keccak256(0, l)) mstore8(41, 61) mstore(42, keccak256(0, l)) mstore8(41, 62) mstore(42, keccak256(0, l)) } }
    function chain49() private pure { assembly { mstore8(41, 49) mstore(42, keccak256(0, 62)) } chain50(); }
    function chain50() private pure { assembly { mstore8(41, 50) mstore(42, keccak256(0, 62)) mstore8(41, 51) mstore(42, keccak256(0, 62)) } chain52(); }
    function chain51() private pure { assembly { mstore8(41, 51) mstore(42, keccak256(0, 62)) } chain52(); }
    function chain52() private pure { assembly { let l := 62 mstore8(41, 52) mstore(42, keccak256(0, l)) mstore8(41, 53) mstore(42, keccak256(0, l)) } chain54(); }
    function chain53() private pure { assembly { mstore8(41, 53) mstore(42, keccak256(0, 62)) } chain54(); }
    function chain54() private pure { assembly { let l := 62 mstore8(41, 54) mstore(42, keccak256(0, l)) mstore8(41, 55) mstore(42, keccak256(0, l)) mstore8(41, 56) mstore(42, keccak256(0, l)) mstore8(41, 57) mstore(42, keccak256(0, l)) mstore8(41, 58) mstore(42, keccak256(0, l)) mstore8(41, 59) mstore(42, keccak256(0, l)) mstore8(41, 60) mstore(42, keccak256(0, l)) mstore8(41, 61) mstore(42, keccak256(0, l)) mstore8(41, 62) mstore(42, keccak256(0, l)) } }
    function chain55() private pure { assembly { mstore8(41, 55) mstore(42, keccak256(0, 62)) } chain56(); }
    function chain56() private pure { assembly { let l := 62 mstore8(41, 56) mstore(42, keccak256(0, l)) mstore8(41, 57) mstore(42, keccak256(0, l)) mstore8(41, 58) mstore(42, keccak256(0, l)) mstore8(41, 59) mstore(42, keccak256(0, l)) mstore8(41, 60) mstore(42, keccak256(0, l)) mstore8(41, 61) mstore(42, keccak256(0, l)) mstore8(41, 62) mstore(42, keccak256(0, l)) } }
    function chain57() private pure { assembly { mstore8(41, 57) mstore(42, keccak256(0, 62)) } chain58(); }
    function chain58() private pure { assembly { let l := 62 mstore8(41, 58) mstore(42, keccak256(0, l)) mstore8(41, 59) mstore(42, keccak256(0, l)) mstore8(41, 60) mstore(42, keccak256(0, l)) mstore8(41, 61) mstore(42, keccak256(0, l)) mstore8(41, 62) mstore(42, keccak256(0, l)) } }
    function chain59() private pure { assembly { mstore8(41, 59) mstore(42, keccak256(0, 62)) } chain60(); }
    function chain60() private pure { assembly { mstore8(41, 60) mstore(42, keccak256(0, 62)) mstore8(41, 61) mstore(42, keccak256(0, 62)) mstore8(41, 62) mstore(42, keccak256(0, 62)) } }
    function chain61() private pure { assembly { mstore8(41, 61) mstore(42, keccak256(0, 62)) mstore8(41, 62) mstore(42, keccak256(0, 62)) } }
    function chain62() private pure { assembly { mstore8(41, 62) mstore(42, keccak256(0, 62)) } }
    function chain63() private pure {}
    // forgefmt: disable-end
}
