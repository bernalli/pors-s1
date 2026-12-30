// SPDX-License-Identifier: MIT
// Pure Swift Ethereum Keccak-256 (0x01 sponge padding, rate = 136 bytes).
// Zero external dependencies; register-resident Keccak-f[1600] with unaligned LE64 loads.

import Foundation

public enum Keccak256 {
    public static let rate = 136

    @inline(__always)
    private static func rotl(_ x: UInt64, _ n: UInt64) -> UInt64 {
        (x &<< n) | (x &>> (64 &- n))
    }

    @inline(__always)
    private static func loadLE64(_ raw: UnsafeRawPointer, _ offset: Int) -> UInt64 {
        UInt64(littleEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt64.self))
    }

    @inline(__always)
    private static func storeLE64(_ value: UInt64, _ raw: UnsafeMutableRawPointer, _ offset: Int) {
        raw.storeBytes(of: value.littleEndian, toByteOffset: offset, as: UInt64.self)
    }

    /// 24-round Keccak-f[1600] using a flat loop and local register lanes (no closures or heap allocs).
    @inline(__always)
    private static func permute(
        _ a0: inout UInt64, _ a1: inout UInt64, _ a2: inout UInt64, _ a3: inout UInt64, _ a4: inout UInt64,
        _ a5: inout UInt64, _ a6: inout UInt64, _ a7: inout UInt64, _ a8: inout UInt64, _ a9: inout UInt64,
        _ a10: inout UInt64, _ a11: inout UInt64, _ a12: inout UInt64, _ a13: inout UInt64, _ a14: inout UInt64,
        _ a15: inout UInt64, _ a16: inout UInt64, _ a17: inout UInt64, _ a18: inout UInt64, _ a19: inout UInt64,
        _ a20: inout UInt64, _ a21: inout UInt64, _ a22: inout UInt64, _ a23: inout UInt64, _ a24: inout UInt64
    ) {
        let rc: (
            UInt64, UInt64, UInt64, UInt64, UInt64, UInt64,
            UInt64, UInt64, UInt64, UInt64, UInt64, UInt64,
            UInt64, UInt64, UInt64, UInt64, UInt64, UInt64,
            UInt64, UInt64, UInt64, UInt64, UInt64, UInt64
        ) = (
            0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
            0x0000_0000_0000_808b, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
            0x0000_0000_0000_008a, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
            0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
            0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
            0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008
        )

        withUnsafeBytes(of: rc) { rcBytes in
            let rcPtr = rcBytes.bindMemory(to: UInt64.self).baseAddress!
            var r = 0
            while r < 24 {
                // Theta
                let c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20
                let c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21
                let c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22
                let c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23
                let c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24

                let d0 = c4 ^ rotl(c1, 1)
                let d1 = c0 ^ rotl(c2, 1)
                let d2 = c1 ^ rotl(c3, 1)
                let d3 = c2 ^ rotl(c4, 1)
                let d4 = c3 ^ rotl(c0, 1)

                // Rho + Pi
                let b0 = a0 ^ d0
                let b10 = rotl(a1 ^ d1, 1)
                let b20 = rotl(a2 ^ d2, 62)
                let b5 = rotl(a3 ^ d3, 28)
                let b15 = rotl(a4 ^ d4, 27)

                let b16 = rotl(a5 ^ d0, 36)
                let b1 = rotl(a6 ^ d1, 44)
                let b11 = rotl(a7 ^ d2, 6)
                let b21 = rotl(a8 ^ d3, 55)
                let b6 = rotl(a9 ^ d4, 20)

                let b7 = rotl(a10 ^ d0, 3)
                let b17 = rotl(a11 ^ d1, 10)
                let b2 = rotl(a12 ^ d2, 43)
                let b12 = rotl(a13 ^ d3, 25)
                let b22 = rotl(a14 ^ d4, 39)

                let b23 = rotl(a15 ^ d0, 41)
                let b8 = rotl(a16 ^ d1, 45)
                let b18 = rotl(a17 ^ d2, 15)
                let b3 = rotl(a18 ^ d3, 21)
                let b13 = rotl(a19 ^ d4, 8)

                let b14 = rotl(a20 ^ d0, 18)
                let b24 = rotl(a21 ^ d1, 2)
                let b9 = rotl(a22 ^ d2, 61)
                let b19 = rotl(a23 ^ d3, 56)
                let b4 = rotl(a24 ^ d4, 14)

                // Chi + Iota
                a0 = b0 ^ (~b1 & b2) ^ rcPtr[r]
                a1 = b1 ^ (~b2 & b3)
                a2 = b2 ^ (~b3 & b4)
                a3 = b3 ^ (~b4 & b0)
                a4 = b4 ^ (~b0 & b1)

                a5 = b5 ^ (~b6 & b7)
                a6 = b6 ^ (~b7 & b8)
                a7 = b7 ^ (~b8 & b9)
                a8 = b8 ^ (~b9 & b5)
                a9 = b9 ^ (~b5 & b6)

                a10 = b10 ^ (~b11 & b12)
                a11 = b11 ^ (~b12 & b13)
                a12 = b12 ^ (~b13 & b14)
                a13 = b13 ^ (~b14 & b10)
                a14 = b14 ^ (~b10 & b11)

                a15 = b15 ^ (~b16 & b17)
                a16 = b16 ^ (~b17 & b18)
                a17 = b17 ^ (~b18 & b19)
                a18 = b18 ^ (~b19 & b15)
                a19 = b19 ^ (~b15 & b16)

                a20 = b20 ^ (~b21 & b22)
                a21 = b21 ^ (~b22 & b23)
                a22 = b22 ^ (~b23 & b24)
                a23 = b23 ^ (~b24 & b20)
                a24 = b24 ^ (~b20 & b21)

                r &+= 1
            }
        }
    }

    /// Compute Keccak-256 directly into a 32-byte output buffer without heap allocation.
    public static func hash(
        _ input: UnsafePointer<UInt8>,
        count: Int,
        into out: UnsafeMutablePointer<UInt8>
    ) {
        sponge(input, count: count, suffix: 0x01, squeezeBatch: false, into: out)
    }

    /// Squeeze the first 120 bytes of SHAKE256 into the caller's PORS batch buffer.
    static func shake256PorsBatch(
        _ input: UnsafePointer<UInt8>,
        count: Int,
        into out: UnsafeMutablePointer<UInt8>
    ) {
        sponge(input, count: count, suffix: 0x1f, squeezeBatch: true, into: out)
    }

    @inline(__always)
    private static func sponge(
        _ input: UnsafePointer<UInt8>,
        count: Int,
        suffix: UInt8,
        squeezeBatch: Bool,
        into out: UnsafeMutablePointer<UInt8>
    ) {
        var a0: UInt64 = 0, a1: UInt64 = 0, a2: UInt64 = 0, a3: UInt64 = 0, a4: UInt64 = 0
        var a5: UInt64 = 0, a6: UInt64 = 0, a7: UInt64 = 0, a8: UInt64 = 0, a9: UInt64 = 0
        var a10: UInt64 = 0, a11: UInt64 = 0, a12: UInt64 = 0, a13: UInt64 = 0, a14: UInt64 = 0
        var a15: UInt64 = 0, a16: UInt64 = 0, a17: UInt64 = 0, a18: UInt64 = 0, a19: UInt64 = 0
        var a20: UInt64 = 0, a21: UInt64 = 0, a22: UInt64 = 0, a23: UInt64 = 0, a24: UInt64 = 0

        var offset = 0
        while count - offset >= rate {
            let blk = UnsafeRawPointer(input.advanced(by: offset))
            a0 ^= loadLE64(blk, 0)
            a1 ^= loadLE64(blk, 8)
            a2 ^= loadLE64(blk, 16)
            a3 ^= loadLE64(blk, 24)
            a4 ^= loadLE64(blk, 32)
            a5 ^= loadLE64(blk, 40)
            a6 ^= loadLE64(blk, 48)
            a7 ^= loadLE64(blk, 56)
            a8 ^= loadLE64(blk, 64)
            a9 ^= loadLE64(blk, 72)
            a10 ^= loadLE64(blk, 80)
            a11 ^= loadLE64(blk, 88)
            a12 ^= loadLE64(blk, 96)
            a13 ^= loadLE64(blk, 104)
            a14 ^= loadLE64(blk, 112)
            a15 ^= loadLE64(blk, 120)
            a16 ^= loadLE64(blk, 128)
            permute(
                &a0, &a1, &a2, &a3, &a4,
                &a5, &a6, &a7, &a8, &a9,
                &a10, &a11, &a12, &a13, &a14,
                &a15, &a16, &a17, &a18, &a19,
                &a20, &a21, &a22, &a23, &a24
            )
            offset += rate
        }

        // Stack-allocated 136-byte final block (zero heap allocation).
        var tail: (
            UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64,
            UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64,
            UInt64
        ) = (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)

        let rem = count - offset
        withUnsafeMutableBytes(of: &tail) { rawBuf in
            let blk = rawBuf.baseAddress!.assumingMemoryBound(to: UInt8.self)
            if rem > 0 {
                blk.update(from: input.advanced(by: offset), count: rem)
            }
            blk[rem] = suffix
            blk[rate - 1] |= 0x80
        }

        a0 ^= UInt64(littleEndian: tail.0)
        a1 ^= UInt64(littleEndian: tail.1)
        a2 ^= UInt64(littleEndian: tail.2)
        a3 ^= UInt64(littleEndian: tail.3)
        a4 ^= UInt64(littleEndian: tail.4)
        a5 ^= UInt64(littleEndian: tail.5)
        a6 ^= UInt64(littleEndian: tail.6)
        a7 ^= UInt64(littleEndian: tail.7)
        a8 ^= UInt64(littleEndian: tail.8)
        a9 ^= UInt64(littleEndian: tail.9)
        a10 ^= UInt64(littleEndian: tail.10)
        a11 ^= UInt64(littleEndian: tail.11)
        a12 ^= UInt64(littleEndian: tail.12)
        a13 ^= UInt64(littleEndian: tail.13)
        a14 ^= UInt64(littleEndian: tail.14)
        a15 ^= UInt64(littleEndian: tail.15)
        a16 ^= UInt64(littleEndian: tail.16)
        permute(
            &a0, &a1, &a2, &a3, &a4,
            &a5, &a6, &a7, &a8, &a9,
            &a10, &a11, &a12, &a13, &a14,
            &a15, &a16, &a17, &a18, &a19,
            &a20, &a21, &a22, &a23, &a24
        )

        let outRaw = UnsafeMutableRawPointer(out)
        storeLE64(a0, outRaw, 0)
        storeLE64(a1, outRaw, 8)
        storeLE64(a2, outRaw, 16)
        storeLE64(a3, outRaw, 24)
        if squeezeBatch {
            storeLE64(a4, outRaw, 32)
            storeLE64(a5, outRaw, 40)
            storeLE64(a6, outRaw, 48)
            storeLE64(a7, outRaw, 56)
            storeLE64(a8, outRaw, 64)
            storeLE64(a9, outRaw, 72)
            storeLE64(a10, outRaw, 80)
            storeLE64(a11, outRaw, 88)
            storeLE64(a12, outRaw, 96)
            storeLE64(a13, outRaw, 104)
            storeLE64(a14, outRaw, 112)
        }
    }

    public static func hash(_ bytes: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 32)
        bytes.withUnsafeBufferPointer { src in
            out.withUnsafeMutableBufferPointer { dst in
                if let base = src.baseAddress {
                    hash(base, count: src.count, into: dst.baseAddress!)
                } else {
                    var dummy: UInt8 = 0
                    hash(&dummy, count: 0, into: dst.baseAddress!)
                }
            }
        }
        return out
    }

    public static func hash(_ data: Data) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 32)
        data.withUnsafeBytes { raw in
            out.withUnsafeMutableBufferPointer { dst in
                if let base = raw.bindMemory(to: UInt8.self).baseAddress {
                    hash(base, count: raw.count, into: dst.baseAddress!)
                } else {
                    var dummy: UInt8 = 0
                    hash(&dummy, count: 0, into: dst.baseAddress!)
                }
            }
        }
        return out
    }
}
