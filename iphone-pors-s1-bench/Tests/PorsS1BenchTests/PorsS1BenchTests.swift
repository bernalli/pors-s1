// SPDX-License-Identifier: MIT
// Unit, KAT, and negative tests for PORS-S1 (CryptoKit SHA-256 & Pure Swift Keccak-256).

import CryptoKit
import Foundation
@testable import PorsS1BenchCore
import XCTest

final class PorsS1BenchTests: XCTestCase {
    private func hexToBytes(_ raw: String) -> [UInt8] {
        var clean = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if clean.hasPrefix("0x") || clean.hasPrefix("0X") {
            clean.removeFirst(2)
        }
        precondition(clean.count % 2 == 0)
        var out = [UInt8]()
        out.reserveCapacity(clean.count / 2)
        var idx = clean.startIndex
        while idx < clean.endIndex {
            let next = clean.index(idx, offsetBy: 2)
            out.append(UInt8(clean[idx..<next], radix: 16)!)
            idx = next
        }
        return out
    }

    private func bytesToHex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Hash Engine KATs

    func testKeccak256EthereumPaddingBoundaries() {
        let cases: [(Int, String)] = [
            (0, "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
            (135, "29e3704feeca7fb9ba229f0fa04d9b36449cf3ad6e1d85d9cfff3a10df9abc3e"),
            (136, "3a5912a7c5faa06ee4fe906253e339467a9ce87d533c65be3c15cb231cdb25f9"),
            (137, "bee7fbb405cb0d91a8775e338c4a5e4b5d6b2d051f687fa942043cffdc73bd28"),
        ]
        for (len, expected) in cases {
            let digest = Keccak256.hash([UInt8](repeating: 0, count: len))
            XCTAssertEqual(bytesToHex(digest), expected, "Keccak-256 zero-byte length \(len)")
        }
        XCTAssertEqual(
            bytesToHex(Keccak256.hash(Array("abc".utf8))),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        )
    }

    /// Textbook FIPS 202 sponge with derived round constants and rotations, sharing no code or
    /// tables with the unrolled production permutation.
    private func referenceSponge(_ input: [UInt8], suffix: UInt8, outputCount: Int) -> [UInt8] {
        let rate = 136
        precondition(outputCount <= rate)
        var padded = input + [suffix]
        while padded.count % rate != 0 { padded.append(0) }
        padded[padded.count - 1] |= 0x80

        var lanes = [UInt64](repeating: 0, count: 25) // lanes[x + 5 * y]
        for block in stride(from: 0, to: padded.count, by: rate) {
            for i in 0..<rate {
                lanes[i / 8] ^= UInt64(padded[block + i]) << UInt64(8 * (i % 8))
            }
            var lfsr: UInt8 = 1
            for _ in 0..<24 {
                // Theta
                var parity = [UInt64](repeating: 0, count: 5)
                for i in 0..<25 { parity[i % 5] ^= lanes[i] }
                for i in 0..<25 {
                    let right = parity[(i % 5 + 1) % 5]
                    let rotated = (right << 1) | (right >> 63)
                    lanes[i] ^= parity[(i % 5 + 4) % 5] ^ rotated
                }
                // Rho + Pi
                var x = 1
                var y = 0
                var current = lanes[1]
                for t in 0..<24 {
                    let nextY = (2 * x + 3 * y) % 5
                    x = y
                    y = nextY
                    let shift = UInt64(((t + 1) * (t + 2) / 2) % 64)
                    let displaced = lanes[x + 5 * y]
                    lanes[x + 5 * y] = (current << shift) | (current >> (64 - shift))
                    current = displaced
                }
                // Chi
                for rowIndex in 0..<5 {
                    let row = Array(lanes[(5 * rowIndex)..<(5 * rowIndex + 5)])
                    for column in 0..<5 {
                        let mask = ~row[(column + 1) % 5] & row[(column + 2) % 5]
                        lanes[5 * rowIndex + column] = row[column] ^ mask
                    }
                }
                // Iota
                for j in 0..<7 {
                    if lfsr & 1 == 1 {
                        lanes[0] ^= UInt64(1) << UInt64((1 << j) - 1)
                    }
                    let carry = lfsr & 0x80 != 0
                    lfsr = lfsr << 1
                    if carry { lfsr ^= 0x71 }
                }
            }
        }
        return (0..<outputCount).map { i in
            UInt8(truncatingIfNeeded: lanes[i / 8] >> UInt64(8 * (i % 8)))
        }
    }

    func testShake256PorsBatchPaddingAndRateBoundaries() {
        // Anchor the reference sponge to published digests before comparing against it.
        XCTAssertEqual(
            bytesToHex(referenceSponge([UInt8](repeating: 0, count: 135), suffix: 0x01, outputCount: 32)),
            "29e3704feeca7fb9ba229f0fa04d9b36449cf3ad6e1d85d9cfff3a10df9abc3e"
        )
        XCTAssertEqual(
            bytesToHex(referenceSponge([UInt8](repeating: 0, count: 136), suffix: 0x01, outputCount: 32)),
            "3a5912a7c5faa06ee4fe906253e339467a9ce87d533c65be3c15cb231cdb25f9"
        )
        XCTAssertEqual(
            bytesToHex(referenceSponge([], suffix: 0x1f, outputCount: 64)),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
                + "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
        )

        // At 135 bytes the suffix and final padding bit share one byte (0x9f); at 136 bytes
        // the padding occupies a block of its own.
        for length in [0, 74, 134, 135, 136, 137, 271, 272] {
            let input = (0..<length).map { UInt8(truncatingIfNeeded: 7 * $0 + 3) }
            let backing = input + [0xff] // Must not be absorbed.
            var output = [UInt8](repeating: 0xa5, count: 128)
            backing.withUnsafeBufferPointer { src in
                output.withUnsafeMutableBufferPointer { dst in
                    Keccak256.shake256PorsBatch(src.baseAddress!, count: length, into: dst.baseAddress!)
                }
            }
            XCTAssertEqual(
                bytesToHex(Array(output[0..<120])),
                bytesToHex(referenceSponge(input, suffix: 0x1f, outputCount: 120)),
                "SHAKE256 input length \(length)"
            )
            XCTAssertEqual(
                Array(output[120..<128]), [UInt8](repeating: 0xa5, count: 8),
                "SHAKE256 wrote past its 120-byte batch at input length \(length)"
            )
        }
    }

    func testCryptoKitSha256NistKats() {
        let cases: [([UInt8], String)] = [
            ([], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            (Array("abc".utf8), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (
                Array("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".utf8),
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
            ),
            (
                [UInt8](repeating: UInt8(ascii: "a"), count: 1_000_000),
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
            ),
        ]
        for (input, expected) in cases {
            let digest = PorsS1HashAlgorithm.sha256.hash(input)
            XCTAssertEqual(bytesToHex(digest), expected)
        }
    }

    func testAdrsEncodingAndKeyTag() {
        let adrs = PorsS1Adrs(
            domain: .skWots,
            lane: 1,
            paramId: 2,
            layer: 3,
            keyTag: 0x0405_0607,
            instance: 0x0809_0a0b,
            tree: 0x0c0d_0e0f,
            nodeIdx: 0x1011_1213,
            height: 20,
            step: 21
        )
        let expected: [UInt8] = (0..<22).map { $0 == 0 ? 0x12 : UInt8($0) }
        XCTAssertEqual(adrs.toBytes(), expected)
        XCTAssertEqual(porsS1KeyTag(generation: 0x102, slot: 3), 0x40b)
        XCTAssertEqual(porsS1KeyTag(generation: UInt32.max >> 2, slot: 3), UInt32.max)
        XCTAssertNil(porsS1KeyTag(generation: (UInt32.max >> 2) + 1, slot: 0))
        XCTAssertNil(porsS1KeyTag(generation: 0, slot: 4))
    }

    func testProfileDefinitions() {
        XCTAssertEqual(PorsS1Params.s1_20_160.id, 1)
        XCTAssertEqual(PorsS1Params.s1_20_160.s, 1210)
        XCTAssertEqual(PorsS1Params.s1_20_160_stark.id, 4)
        XCTAssertEqual(PorsS1Params.s1_20_160_stark.s, 1243)
        XCTAssertEqual(PorsS1Params.s1_20_160_balanced.id, 5)
        XCTAssertEqual(PorsS1Params.s1_20_160_balanced.porsHeight, 15)
        XCTAssertEqual(PorsS1Params.s1_20_160_balanced.xmssHeight, 16)
        XCTAssertEqual(PorsS1Params.s1_20_160_balanced.k, 14)
        XCTAssertEqual(PorsS1Params.s1_20_160_balanced.z, 12)
        XCTAssertEqual(PorsS1Params.s1_20_160_balanced.s, 1250)
        XCTAssertEqual(PorsS1Params.s1_16_128.id, 3)
        XCTAssertEqual(PorsS1Params.s1_16_128.n, 16)

        let v2 = PorsS1Params.s1_20_160_v2
        XCTAssertEqual(PorsS1Params.fromName("S1-20-160-V2"), v2)
        XCTAssertEqual(PorsS1Params.allBenchmarkProfiles.count, 5)
        XCTAssertTrue(PorsS1Params.allBenchmarkProfiles.contains(v2))
        XCTAssertEqual(v2.id, 8)
        XCTAssertEqual(v2.n, 20)
        XCTAssertEqual(v2.xmssHeight, 15)
        XCTAssertEqual(v2.porsHeight, 18)
        XCTAssertEqual(v2.k, 11)
        XCTAssertEqual(v2.z, 2)
        XCTAssertEqual(v2.w, 64)
        XCTAssertEqual(v2.l, 27)
        XCTAssertEqual(v2.s, 1215)
        XCTAssertEqual(v2.shortChains, 2)
        XCTAssertEqual(v2.topDigitCap, 3)
        XCTAssertEqual(v2.mMax, 121)
        XCTAssertEqual(v2.qMax, 2_048)
        XCTAssertEqual(v2.maxSignatureLen, 3_503)
        for v1 in PorsS1Params.allBenchmarkProfiles where v1.id != v2.id {
            XCTAssertEqual(v1.shortChains, 0)
            XCTAssertNil(v1.topDigitCap)
        }
    }

    func testParamsValidateAndDecode() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()
        for params in PorsS1Params.allBenchmarkProfiles + [.testProfile] {
            try params.validate()
            XCTAssertEqual(try decoder.decode(PorsS1Params.self, from: encoder.encode(params)), params)
        }

        let v2 = PorsS1Params.s1_20_160_v2
        let invalid = PorsS1Params(
            name: v2.name, id: v2.id, n: v2.n, xmssHeight: v2.xmssHeight, porsHeight: v2.porsHeight,
            k: v2.k, z: v2.z, w: v2.w, l: v2.l, s: 1231, mMax: v2.mMax
        )
        XCTAssertThrowsError(try invalid.validate()) { XCTAssertEqual($0 as? PorsS1Error, .invalidConfig) }

        let key = PorsS1PublicKey(
            params: invalid, algorithm: .keccak256, p: [UInt8](repeating: 0, count: 20), keyTag: 4,
            root: [UInt8](repeating: 0, count: v2.n)
        )
        var counter = PorsS1HashCounter(algorithm: .keccak256)
        XCTAssertThrowsError(
            try PorsS1.verifyCall(publicKey: key, call: v2Call(), signature: [], counter: &counter)
        ) { XCTAssertEqual($0 as? PorsS1Error, .invalidConfig) }
        XCTAssertEqual(counter.calls, 0)

        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: encoder.encode(v2)) as? [String: Any])
        let invalidFields = [
            "n": 16, "xmssHeight": Int.max, "porsHeight": 24, "k": 16, "z": -1,
            "w": 32, "l": 26, "s": 1231, "mMax": -1,
        ]
        for (field, value) in invalidFields {
            var modified = json
            modified[field] = value
            let data = try JSONSerialization.data(withJSONObject: modified)
            XCTAssertThrowsError(try decoder.decode(PorsS1Params.self, from: data), field) { error in
                guard case DecodingError.dataCorrupted = error else {
                    return XCTFail("Expected invalid protocol bounds for \(field), got \(error)")
                }
            }
        }
    }

    func testLsbBitsUsesFiveBytesAndRejectsOutOfRangeOffsets() {
        var digest = [UInt8](repeating: 0, count: 32)
        digest[0] = 0x80
        digest.replaceSubrange(27..<32, with: [0x81, 0x23, 0x45, 0x67, 0x89])
        digest.withUnsafeBufferPointer { buf in
            let bytes = buf.baseAddress!
            XCTAssertEqual(PorsS1.lsbBits(bytes, offset: 7, mask: .max), 0x0246_8acf)
            XCTAssertEqual(PorsS1.lsbBits(bytes, offset: 248, mask: .max), 0x80)
            XCTAssertEqual(PorsS1.lsbBits(bytes, offset: 255, mask: .max), 1)
            for offset in [Int.min, -1, 256, Int.max] {
                XCTAssertEqual(PorsS1.lsbBits(bytes, offset: offset, mask: .max), 0)
            }
        }
    }

    func testDerivePKnownAnswer() {
        let p = PorsS1.deriveP(
            algorithm: .keccak256,
            factory: [UInt8](repeating: 0x11, count: 20),
            birthSalt: [UInt8](repeating: 0x42, count: 32)
        )
        XCTAssertEqual(bytesToHex(p), "99fb615433d6d559d53811d909f92ab0fdae6417")
    }

    // MARK: - Cross-Verification Against ../vectors/pors_s1_kats.json

    func testCrossVerifyKeccakAgainstPorsS1KatsFileAndEmbeddedChecks() throws {
        let factory = [UInt8](repeating: 0x11, count: 20)
        let birthSalt = [UInt8](repeating: 0x42, count: 32)
        let p = PorsS1.deriveP(algorithm: .keccak256, factory: factory, birthSalt: birthSalt)
        XCTAssertEqual(bytesToHex(p), "99fb615433d6d559d53811d909f92ab0fdae6417")

        let seed = hexToBytes("0x5154575a5d606366696c6f7275787b7e8184878a8d909396999c9fa2a5a8abae")
        let call = PorsS1Call(
            chainId: 1,
            account: [UInt8](repeating: 0x22, count: 20),
            nonce: 16_909_060,
            validUntil: 1_800_003_600,
            to: [UInt8](repeating: 0x33, count: 20),
            value: PorsS1UInt128(hi: 0x1122_3344_5566_7788, lo: 0x99aa_bbcc_ddee_ff00),
            data: hexToBytes("0xdead00beef01")
        )

        // Embedded KAT cross-check for S1-16-128 (fast: ctr_f = 1305, ctr_w = 46268)
        let pk128 = PorsS1PublicKey(
            params: .s1_16_128,
            algorithm: .keccak256,
            p: p,
            keyTag: 4,
            root: hexToBytes("0x245b5f2376c428e03ad0627e0af33495")
        )
        var counter1c = PorsS1HashCounter(algorithm: .keccak256)
        let res1c = try PorsS1.signCallPrefixForTesting(
            publicKey: pk128,
            seed: seed,
            call: call,
            workers: 1,
            counter: &counter1c
        )
        XCTAssertEqual(bytesToHex(Array(res1c.prefixBytes[0..<16])), "7c0a6b2691fce153cdb4459c5cc9ac4c")
        XCTAssertEqual(res1c.ctrF, 1305)
        XCTAssertEqual(res1c.ctrW, 46_268)
        XCTAssertEqual(res1c.mAuth, 106)
        XCTAssertEqual(
            bytesToHex(Array(res1c.prefixBytes[0..<32])),
            "7c0a6b2691fce153cdb4459c5cc9ac4c0000051900b4bcfd4ddfb6108a36fd40"
        )

        var counterMc = PorsS1HashCounter(algorithm: .keccak256)
        let resMc = try PorsS1.signCallPrefixForTesting(
            publicKey: pk128,
            seed: seed,
            call: call,
            workers: 4,
            counter: &counterMc
        )
        XCTAssertEqual(resMc.prefixBytes, res1c.prefixBytes, "multi-core signing must match 1-core byte-for-byte")

        // If ../vectors/pors_s1_kats.json is present in the repository layout, verify FULL signatures
        // for S1-20-160 and S1-16-128 directly against the JSON vector file.
        let testsFile = URL(fileURLWithPath: #filePath)
        let packageRoot = testsFile
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let katURL = packageRoot
            .deletingLastPathComponent()
            .appendingPathComponent("vectors/pors_s1_kats.json")

        if FileManager.default.fileExists(atPath: katURL.path) {
            let data = try Data(contentsOf: katURL)
            let rootObj = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
            let profilesArr = try XCTUnwrap(rootObj["profiles"] as? [[String: Any]])
            var verifiedProfiles = 0

            for entry in profilesArr {
                guard let name = entry["profile"] as? String,
                      let params = PorsS1Params.fromName(name),
                      let keys = entry["keys"] as? [[String: Any]],
                      let key0 = keys.first,
                      let rootHex = key0["root"] as? String,
                      let keyTagNum = key0["key_tag"] as? Int,
                      let callDict = entry["call"] as? [String: Any],
                      let sigs = callDict["signatures"] as? [[String: Any]],
                      let sig0 = sigs.first,
                      let sigHex = sig0["bytes"] as? String
                else {
                    continue
                }

                let pk = PorsS1PublicKey(
                    params: params,
                    algorithm: .keccak256,
                    p: p,
                    keyTag: UInt32(keyTagNum),
                    root: hexToBytes(rootHex)
                )
                let sigBytes = hexToBytes(sigHex)
                var vCounter = PorsS1HashCounter(algorithm: .keccak256)
                XCTAssertNoThrow(
                    try PorsS1.verifyCall(publicKey: pk, call: call, signature: sigBytes, counter: &vCounter),
                    "KAT verifyCall failed for \(name)"
                )

                // Exact byte-for-byte prefix check on S1-16-128 against full KAT signature
                if params == .s1_16_128 {
                    let expectedPrefix = Array(sigBytes[0..<res1c.prefixBytes.count])
                    XCTAssertEqual(res1c.prefixBytes, expectedPrefix, "Full S1-16-128 signature prefix must match KAT byte-for-byte")
                }

                // Mutating any byte in the KAT signature must fail verification
                var tampered = sigBytes
                tampered[sigBytes.count - 1] ^= 0x01
                var badCounter = PorsS1HashCounter(algorithm: .keccak256)
                XCTAssertThrowsError(
                    try PorsS1.verifyCall(publicKey: pk, call: call, signature: tampered, counter: &badCounter),
                    "Corrupted KAT signature must be rejected for \(name)"
                )
                verifiedProfiles += 1
            }
            XCTAssertGreaterThanOrEqual(verifiedProfiles, 2, "Expected to verify at least S1-20-160 and S1-16-128 KATs")
        }
    }

    // MARK: - S1-20-160-V2 Keccak-256 CALL KAT

    private func v2Call(valueLow: UInt64 = 0x99aa_bbcc_ddee_ff00) -> PorsS1Call {
        PorsS1Call(
            chainId: 1,
            account: [UInt8](repeating: 0x22, count: 20),
            nonce: 16_909_060,
            validUntil: 1_800_003_600,
            to: [UInt8](repeating: 0x33, count: 20),
            value: PorsS1UInt128(hi: 0x1122_3344_5566_7788, lo: valueLow),
            data: hexToBytes("dead00beef01")
        )
    }

    private var v2KeccakPublicKey: PorsS1PublicKey {
        PorsS1PublicKey(
            params: .s1_20_160_v2,
            algorithm: .keccak256,
            p: hexToBytes("99fb615433d6d559d53811d909f92ab0fdae6417"),
            keyTag: 4,
            root: hexToBytes("82a681a91b17b692662850078a20bbb3cd735f03")
        )
    }

    private func v2KeccakCallSignature() throws -> [UInt8] {
        // Slot 0 of call_t0.calldata from vectors/pors_s1_v2_kats.json,
        // including the complete XMSS authentication path.
        let encoded = """
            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
            """
        return Array(try XCTUnwrap(Data(base64Encoded: encoded, options: .ignoreUnknownCharacters)))
    }

    func testV2KeccakCallMatchesReference() throws {
        let expectedKey = v2KeccakPublicKey
        let expectedSignature = try v2KeccakCallSignature()
        let call = v2Call()
        let seed = (0..<32).map { UInt8(0x51 + 3 * $0) }
        let p = PorsS1.deriveP(
            algorithm: .keccak256,
            factory: [UInt8](repeating: 0x11, count: 20),
            birthSalt: [UInt8](repeating: 0x42, count: 32)
        )
        var counter = PorsS1HashCounter(algorithm: .keccak256)
        let keypair = PorsS1.keygen(
            params: expectedKey.context.params, algorithm: .keccak256, seed: seed, p: p,
            keyTag: expectedKey.keyTag, workers: 4, counter: &counter
        )
        XCTAssertEqual(keypair.publicKey, expectedKey)
        let signature = try PorsS1.signCall(keypair: keypair, call: call, workers: 4, counter: &counter)
        XCTAssertEqual(signature.count, 3_503)
        XCTAssertEqual(signature[16..<20].reduce(0) { ($0 << 8) | Int($1) }, 94_998)
        XCTAssertEqual(signature[20..<23].reduce(0) { ($0 << 8) | Int($1) }, 107_164)
        XCTAssertEqual(Data(signature), Data(expectedSignature))
        try PorsS1.verifyCall(publicKey: expectedKey, call: call, signature: signature, counter: &counter)
    }

    func testV2KeccakSerialSigningMatchesReferenceAndHashCount() throws {
        let expected = try v2KeccakCallSignature()
        let params = PorsS1Params.s1_20_160_v2
        var counter = PorsS1HashCounter(algorithm: .keccak256)
        let result = try PorsS1.signCallPrefixForTesting(
            publicKey: v2KeccakPublicKey,
            seed: (0..<32).map { UInt8(0x51 + 3 * $0) },
            call: v2Call(),
            workers: 1,
            counter: &counter
        )
        XCTAssertEqual(result.prefixBytes, Array(expected.dropLast(params.xmssHeight * params.n)))
        XCTAssertEqual(result.ctrF, 94_998)
        XCTAssertEqual(result.ctrW, 107_164)
        XCTAssertEqual(result.mAuth, 121)

        let expectedCalls: [UInt64] = [
            2, // randomizer and mu
            94_999, // PORS+FP counters 0...94_998
            43_691, // SHAKE256 batches: 43_690 full batches and one with four leaves
            262_144, // PORS leaves
            262_143, // PORS internal nodes
            107_165, // WOTS+C counters 0...107_164
            27, // WOTS+C secrets
            1_151, // chain steps: the digit sum (1215) less two 32-step short-chain starts
        ]
        XCTAssertEqual(counter.calls, expectedCalls.reduce(0, +))
    }

    func testV2RejectsMalformedSignatures() throws {
        let publicKey = v2KeccakPublicKey
        let signature = try v2KeccakCallSignature()
        let call = v2Call()
        var counter = PorsS1HashCounter(algorithm: .keccak256)

        var mutated = signature
        mutated[mutated.count - 1] ^= 1
        XCTAssertThrowsError(
            try PorsS1.verifyCall(publicKey: publicKey, call: call, signature: mutated, counter: &counter)
        ) { XCTAssertEqual($0 as? PorsS1Error, .wrongRoot) }

        let cases: [([UInt8], PorsS1Error)] = [
            ([0, 0, 0, 4], .tooManyAuthNodes),
            ([0, 0, 0x0d, 0x81], .duplicateIndex),
        ]
        for (ctrF, expectedError) in cases {
            var invalid = signature
            invalid.replaceSubrange(16..<20, with: ctrF)
            XCTAssertThrowsError(
                try PorsS1.verifyCall(publicKey: publicKey, call: call, signature: invalid, counter: &counter)
            ) { XCTAssertEqual($0 as? PorsS1Error, expectedError) }
        }
    }

    func testV2KeccakRejectsWotsTopDigitCapExceeded() throws {
        // Slot 0 of call_t0_over_top_digit_cap.calldata from the sealed Rust vector.
        let encoded = """
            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
            """
        let signature = Array(try XCTUnwrap(Data(base64Encoded: encoded, options: .ignoreUnknownCharacters)))
        var counter = PorsS1HashCounter(algorithm: .keccak256)
        XCTAssertThrowsError(
            try PorsS1.verifyCall(
                publicKey: v2KeccakPublicKey, call: v2Call(valueLow: 0x99aa_bbcc_ddee_ff01),
                signature: signature, counter: &counter
            )
        ) { XCTAssertEqual($0 as? PorsS1Error, .wotsTopDigitCapExceeded) }
    }

    func testV2Sha256CachedPrefixSigningSkipsOverCapDigest() throws {
        let params = PorsS1Params.s1_20_160_v2
        let context = PorsS1KeyContext(
            p: [UInt8](repeating: 0x42, count: PorsS1Constants.pLen), params: params, keyTag: 4, algorithm: .sha256
        )
        let instance: UInt32 = 28
        let root = [UInt8](repeating: 0, count: params.n)
        // The first counter with the masked target sum has four top digits.
        let overCapCounter: [UInt8] = [0x00, 0xb8, 0xb0]
        let address = context.address(.wotsDigest, instance: instance)
        var digest = Array(SHA256.hash(data: context.p + address.toBytes() + root + overCapCounter))
        digest.withUnsafeMutableBufferPointer { bytes in
            let dw = bytes.baseAddress!
            PorsS1.applyWotsDigestMask(params: params, dw: dw)
            XCTAssertEqual(PorsS1.wotsDigitsSum(params: params, dw: dw), 1215)
            XCTAssertEqual(PorsS1.wotsExtractDigits(params: params, dw: dw).filter { $0 == 63 }.count, 4)
        }

        var counter = PorsS1HashCounter(algorithm: .sha256)
        var values: [UInt8] = []
        let ctrW = try PorsS1.wotsSign(
            context: context, seed: [UInt8](repeating: 0x77, count: 32), instance: instance,
            root: root, signature: &values, workers: 1, counter: &counter
        )
        XCTAssertEqual(ctrW, 0x07_36_e5)

        // Parallel workers must skip the same over-cap counter and return the same lowest valid one.
        var parallelCounter = PorsS1HashCounter(algorithm: .sha256)
        var parallelValues: [UInt8] = []
        let parallelCtrW = try PorsS1.wotsSign(
            context: context, seed: [UInt8](repeating: 0x77, count: 32), instance: instance,
            root: root, signature: &parallelValues, workers: 4, counter: &parallelCounter
        )
        XCTAssertEqual(parallelCtrW, ctrW)
        XCTAssertEqual(parallelValues, values)

        try values.withUnsafeBufferPointer { bytes in
            let signature = try XCTUnwrap(bytes.baseAddress)
            XCTAssertThrowsError(
                try PorsS1.wotsVerify(
                    context: context, instance: instance, root: root, ctrWBytes: overCapCounter,
                    values: signature, counter: &counter
                )
            ) { XCTAssertEqual($0 as? PorsS1Error, .wotsTopDigitCapExceeded) }
        }
    }

    /// Pack base-64 digits most significant bit first, as in `a_i = (dw >> (250 - 6i)) & 63`.
    private func packWotsDigits(_ digits: [UInt8]) -> [UInt8] {
        var digest = [UInt8](repeating: 0, count: 32)
        for (index, digit) in digits.enumerated() {
            for bit in 0..<6 where (digit >> UInt8(5 - bit)) & 1 == 1 {
                let position = 6 * index + bit
                digest[position / 8] |= UInt8(0x80) >> UInt8(position % 8)
            }
        }
        return digest
    }

    func testTopDigitCapBoundaryAndV1Isolation() {
        let v2 = PorsS1Params.s1_20_160_v2
        let cases: [([Int], Bool)] = [
            ([], true),
            ([0, 13, 26], true),
            ([0, 13, 25, 26], false),
            ([0, 1, 2, 3], false),
            (Array(0..<27), false),
        ]
        for (topIndices, expected) in cases {
            var digits = [UInt8](repeating: 62, count: v2.l)
            for index in topIndices { digits[index] = 63 }
            let digest = packWotsDigits(digits)
            digest.withUnsafeBufferPointer { buf in
                let dw = buf.baseAddress!
                XCTAssertEqual(PorsS1.wotsExtractDigits(params: v2, dw: dw), digits)
                XCTAssertEqual(PorsS1.wotsTopDigitsWithinCap(params: v2, dw: dw), expected, "\(topIndices)")
            }
        }
        XCTAssertEqual((0..<v2.l).map { v2.wotsChainStart($0) }, [Int](repeating: 0, count: 25) + [32, 32])

        // V1 profiles have no cap, no digest mask, and full-length chains.
        for v1 in PorsS1Params.allBenchmarkProfiles where v1.id != v2.id {
            var allTop = [UInt8](repeating: 0xff, count: 32)
            var zero = [UInt8](repeating: 0, count: 32)
            allTop.withUnsafeMutableBufferPointer { buf in
                XCTAssertTrue(PorsS1.wotsTopDigitsWithinCap(params: v1, dw: buf.baseAddress!), v1.name)
            }
            zero.withUnsafeMutableBufferPointer { buf in
                PorsS1.applyWotsDigestMask(params: v1, dw: buf.baseAddress!)
            }
            XCTAssertEqual(zero, [UInt8](repeating: 0, count: 32), v1.name)
            XCTAssertTrue((0..<v1.l).allSatisfy { v1.wotsChainStart($0) == 0 }, v1.name)
        }
    }

    func testV2RejectsUnmaskedShortDigits() throws {
        let params = PorsS1Params.s1_20_160_v2
        var digest = [UInt8](repeating: 0, count: 32)
        let digits = digest.withUnsafeMutableBufferPointer { buf in
            let dw = buf.baseAddress!
            PorsS1.applyWotsDigestMask(params: params, dw: dw)
            return PorsS1.wotsExtractDigits(params: params, dw: dw)
        }
        XCTAssertEqual(digest[18], 0x02)
        XCTAssertEqual(digest[19], 0x08)
        XCTAssertEqual(Array(digits.suffix(2)), [32, 32])
        try PorsS1.validateWotsShortDigits(params: params, digits: digits)
        for index in 25...26 {
            var unmasked = digits
            unmasked[index] &= 31
            XCTAssertThrowsError(try PorsS1.validateWotsShortDigits(params: params, digits: unmasked)) {
                XCTAssertEqual($0 as? PorsS1Error, .wotsShortDigitOutOfRange)
            }
        }
    }

    func testV2Sha256RoundTrip() throws {
        let call = v2Call()
        let seed = (0..<32).map { UInt8(0x51 + 3 * $0) }
        let p = PorsS1.deriveP(
            algorithm: .sha256,
            factory: [UInt8](repeating: 0x11, count: 20),
            birthSalt: [UInt8](repeating: 0x42, count: 32)
        )
        var counter = PorsS1HashCounter(algorithm: .sha256)
        let keypair = PorsS1.keygen(
            params: .s1_20_160_v2, algorithm: .sha256, seed: seed, p: p, keyTag: 4, workers: 4, counter: &counter
        )
        let signature = try PorsS1.signCall(keypair: keypair, call: call, workers: 4, counter: &counter)
        XCTAssertLessThanOrEqual(signature.count, keypair.params.maxSignatureLen)
        try PorsS1.verifyCall(publicKey: keypair.publicKey, call: call, signature: signature, counter: &counter)
    }

    // MARK: - Full Roundtrip & Negative Tests (Keccak-256 & CryptoKit SHA-256, 1-core & Multi-core)

    func testRoundtripAndParallelEquivalenceForBothHashes() throws {
        let factory = [UInt8](repeating: 0x11, count: 20)
        let birthSalt = [UInt8](repeating: 0x42, count: 32)
        let seed: [UInt8] = (0..<32).map { UInt8(truncatingIfNeeded: 0x51 &+ 3 &* $0) }
        let call = PorsS1Call(
            chainId: 1,
            account: [UInt8](repeating: 0x22, count: 20),
            nonce: 7,
            validUntil: 1_800_003_600,
            to: [UInt8](repeating: 0x33, count: 20),
            value: PorsS1UInt128(hi: 0, lo: 123_456),
            data: [0xca, 0xfe, 0xba, 0xbe]
        )

        for algorithm in PorsS1HashAlgorithm.allCases {
            let p = PorsS1.deriveP(algorithm: algorithm, factory: factory, birthSalt: birthSalt)

            var kg1Counter = PorsS1HashCounter(algorithm: algorithm)
            let kp1 = PorsS1.keygen(
                params: .testProfile,
                algorithm: algorithm,
                seed: seed,
                p: p,
                keyTag: 4,
                workers: 1,
                counter: &kg1Counter
            )

            var kg4Counter = PorsS1HashCounter(algorithm: algorithm)
            let kp4 = PorsS1.keygen(
                params: .testProfile,
                algorithm: algorithm,
                seed: seed,
                p: p,
                keyTag: 4,
                workers: 4,
                counter: &kg4Counter
            )

            XCTAssertEqual(kp1.publicKey, kp4.publicKey, "\(algorithm): 1c vs 4c keygen root mismatch")
            XCTAssertEqual(kg1Counter, kg4Counter, "\(algorithm): 1c vs 4c keygen hash counter mismatch")

            var s1Counter = PorsS1HashCounter(algorithm: algorithm)
            let sig1 = try PorsS1.signCall(keypair: kp1, call: call, workers: 1, counter: &s1Counter)

            var s4Counter = PorsS1HashCounter(algorithm: algorithm)
            let sig4 = try PorsS1.signCall(keypair: kp4, call: call, workers: 4, counter: &s4Counter)

            XCTAssertEqual(sig1, sig4, "\(algorithm): 1c vs 4c signCall mismatch")

            var vCounter = PorsS1HashCounter(algorithm: algorithm)
            XCTAssertNoThrow(try PorsS1.verifyCall(publicKey: kp1.publicKey, call: call, signature: sig1, counter: &vCounter))

            // Rekey roundtrip
            let slots: [PorsS1Slot] = (0..<4).map { i in
                var root = [UInt8](repeating: 0, count: 20)
                for b in 0..<PorsS1Params.testProfile.n { root[b] = UInt8(0xa0 + i) }
                return PorsS1Slot(root: root, keyTag: porsS1KeyTag(generation: 3, slot: UInt8(i))!)
            }
            let rekey = PorsS1Rekey(account: call.account, newEpoch: 3, config: slots)
            var sr1 = PorsS1HashCounter(algorithm: algorithm)
            let rsig1 = try PorsS1.signRekey(keypair: kp1, rekey: rekey, workers: 1, counter: &sr1)
            var sr4 = PorsS1HashCounter(algorithm: algorithm)
            let rsig4 = try PorsS1.signRekey(keypair: kp4, rekey: rekey, workers: 4, counter: &sr4)
            XCTAssertEqual(rsig1, rsig4)
            var vr = PorsS1HashCounter(algorithm: algorithm)
            XCTAssertNoThrow(try PorsS1.verifyRekey(publicKey: kp1.publicKey, rekey: rekey, signature: rsig1, counter: &vr))

            // Negative tests: corruption across every section of the signature
            let mutationOffsets = [
                0, // r
                16, // ctr_f
                20, // ctr_w
                23, // PORS secret
                23 + PorsS1Params.testProfile.k * PorsS1Params.testProfile.n, // Octopus auth node
                sig1.count - PorsS1Params.testProfile.xmssHeight * PorsS1Params.testProfile.n - 1, // WOTS chain
                sig1.count - 1, // XMSS auth path
            ]
            for offset in mutationOffsets {
                var bad = sig1
                bad[offset] ^= 0x80
                var vc = PorsS1HashCounter(algorithm: algorithm)
                XCTAssertThrowsError(
                    try PorsS1.verifyCall(publicKey: kp1.publicKey, call: call, signature: bad, counter: &vc),
                    "\(algorithm): flipped byte at offset \(offset) must fail verification"
                )
            }

            // Truncated & overlong signatures
            var vcShort = PorsS1HashCounter(algorithm: algorithm)
            XCTAssertThrowsError(
                try PorsS1.verifyCall(publicKey: kp1.publicKey, call: call, signature: Array(sig1.dropLast()), counter: &vcShort)
            )
            var vcLong = PorsS1HashCounter(algorithm: algorithm)
            XCTAssertThrowsError(
                try PorsS1.verifyCall(publicKey: kp1.publicKey, call: call, signature: sig1 + [0x00], counter: &vcLong)
            )

            // Wrong call nonce
            let wrongCall = PorsS1Call(
                chainId: call.chainId,
                account: call.account,
                nonce: call.nonce + 1,
                validUntil: call.validUntil,
                to: call.to,
                value: call.value,
                data: call.data
            )
            var vcWrongCall = PorsS1HashCounter(algorithm: algorithm)
            XCTAssertThrowsError(
                try PorsS1.verifyCall(publicKey: kp1.publicKey, call: wrongCall, signature: sig1, counter: &vcWrongCall)
            )
        }
    }

    func testSha256PrefixOptimizationMatchesDirectHash() throws {
        // Test N=20 WOTS grind (65-byte input) under SHA-256 to ensure the 64-byte prefix cache
        // produces a valid signature accepted by the direct unoptimized verifier.
        let params20 = PorsS1Params(
            name: "test-n20",
            id: 0xfe,
            n: 20,
            xmssHeight: 3,
            porsHeight: 8,
            k: 4,
            z: 4,
            w: 64,
            l: 6,
            s: 189,
            mMax: 24
        )
        let p = PorsS1.deriveP(
            algorithm: .sha256,
            factory: [UInt8](repeating: 0x11, count: 20),
            birthSalt: [UInt8](repeating: 0x42, count: 32)
        )
        let seed = [UInt8](repeating: 0x77, count: 32)
        var kgCounter = PorsS1HashCounter(algorithm: .sha256)
        let kp = PorsS1.keygen(
            params: params20,
            algorithm: .sha256,
            seed: seed,
            p: p,
            keyTag: 4,
            workers: 2,
            counter: &kgCounter
        )
        let call = PorsS1Call(
            chainId: 1,
            account: [UInt8](repeating: 0x22, count: 20),
            nonce: 42,
            validUntil: 1_800_003_600,
            to: [UInt8](repeating: 0x33, count: 20),
            value: PorsS1UInt128(hi: 0, lo: 1),
            data: []
        )
        var s1 = PorsS1HashCounter(algorithm: .sha256)
        let sig1 = try PorsS1.signCall(keypair: kp, call: call, workers: 1, counter: &s1)
        var s4 = PorsS1HashCounter(algorithm: .sha256)
        let sig4 = try PorsS1.signCall(keypair: kp, call: call, workers: 4, counter: &s4)
        XCTAssertEqual(sig1, sig4)

        var vc = PorsS1HashCounter(algorithm: .sha256)
        XCTAssertNoThrow(try PorsS1.verifyCall(publicKey: kp.publicKey, call: call, signature: sig1, counter: &vc))
    }

    func testBenchmarkRunnerReportsThermalAndStats() throws {
        let report = try PorsS1Benchmark.runSuite(
            algorithms: [.sha256, .keccak256],
            profiles: [.testProfile],
            workerCounts: [1, 2],
            warmupIterations: 1,
            iterations: 5
        )
        XCTAssertTrue(report.allVerified)
        XCTAssertEqual(report.runs.count, 4)
        XCTAssertEqual(report.warmupIterations, 1)
        XCTAssertEqual(report.iterations, 5)
        XCTAssertFalse(report.thermalStateStart.isEmpty)
        XCTAssertFalse(report.thermalStateEnd.isEmpty)
        for run in report.runs {
            XCTAssertTrue(run.allVerified)
            XCTAssertEqual(run.sign.samplesMs.count, 5)
            XCTAssertEqual(run.verify.samplesMs.count, 5)
            if run.workers > 1 {
                XCTAssertEqual(run.parallelMatchesSerial, true)
            }
        }
    }
}
