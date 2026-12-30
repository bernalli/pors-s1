// SPDX-License-Identifier: MIT
// PORS-S1 parameter sets, domain separation, and wire types.
// Research benchmark only — unaudited, not constant-time, never use with real keys or funds.

import Foundation

public enum PorsS1Constants {
    public static let pLen = 20
    public static let adrsLen = 22
    public static let prefixLen = pLen + adrsLen
    public static let rLen = 16
    public static let signatureHeaderLen = rLen + 4 + 3 // 23 bytes: r || ctr_f || ctr_w
    public static let maxK = 16
    public static let maxL = 27
    public static let maxN = 20
    public static let ctrWMax: UInt32 = 0x00ff_ffff
}

/// PORS-S1 profile parameters.
public struct PorsS1Params: Sendable, Equatable, Hashable, Codable {
    public let name: String
    public let id: UInt8
    public let n: Int
    public let xmssHeight: Int
    public let porsHeight: Int
    public let k: Int
    public let z: Int
    public let w: Int
    public let l: Int
    public let s: Int
    public let mMax: Int
    /// Soft signature budget per key.
    public let qMax: Int?

    public var shortChains: Int { id == Self.s1_20_160_v2.id ? 2 : 0 }
    public var topDigitCap: Int? { id == Self.s1_20_160_v2.id ? 3 : nil }

    private enum CodingKeys: String, CodingKey {
        case name, id, n, xmssHeight, porsHeight, k, z, w, l, s, mMax, qMax
    }

    public init(
        name: String,
        id: UInt8,
        n: Int,
        xmssHeight: Int,
        porsHeight: Int,
        k: Int,
        z: Int,
        w: Int,
        l: Int,
        s: Int,
        mMax: Int,
        qMax: Int? = nil
    ) {
        self.name = name
        self.id = id
        self.n = n
        self.xmssHeight = xmssHeight
        self.porsHeight = porsHeight
        self.k = k
        self.z = z
        self.w = w
        self.l = l
        self.s = s
        self.mMax = mMax
        self.qMax = qMax
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            name: try c.decode(String.self, forKey: .name),
            id: try c.decode(UInt8.self, forKey: .id),
            n: try c.decode(Int.self, forKey: .n),
            xmssHeight: try c.decode(Int.self, forKey: .xmssHeight),
            porsHeight: try c.decode(Int.self, forKey: .porsHeight),
            k: try c.decode(Int.self, forKey: .k),
            z: try c.decode(Int.self, forKey: .z),
            w: try c.decode(Int.self, forKey: .w),
            l: try c.decode(Int.self, forKey: .l),
            s: try c.decode(Int.self, forKey: .s),
            mMax: try c.decode(Int.self, forKey: .mMax),
            qMax: try c.decodeIfPresent(Int.self, forKey: .qMax)
        )
        do {
            try validate()
        } catch {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "PorsS1Params failed protocol bounds validation",
                    underlyingError: error
                )
            )
        }
    }

    /// Validate that all profile parameters stay within protocol and scratch-buffer bounds.
    public func validate() throws {
        guard n >= 1, n <= PorsS1Constants.maxN,
              w == 64,
              l >= 1, l <= PorsS1Constants.maxL,
              k >= 1, k <= PorsS1Constants.maxK,
              xmssHeight >= 1, xmssHeight <= 24,
              porsHeight >= 1, porsHeight <= 24,
              z >= 0, z <= 31,
              z + k * porsHeight + xmssHeight <= 256,
              s >= shortChains * w / 2, s <= l * (w - 1),
              mMax >= 0, mMax <= k * porsHeight
        else {
            throw PorsS1Error.invalidConfig
        }

        if id == Self.s1_20_160_v2.id {
            let v2 = Self.s1_20_160_v2
            guard n == v2.n, xmssHeight == v2.xmssHeight, porsHeight == v2.porsHeight,
                  k == v2.k, z == v2.z, l == v2.l, s == v2.s, mMax == v2.mMax
            else {
                throw PorsS1Error.invalidConfig
            }
        }
    }

    @inline(__always)
    func wotsChainStart(_ index: Int) -> Int {
        index >= l - shortChains ? w / 2 : 0
    }

    public func signatureLen(authNodes: Int) -> Int {
        PorsS1Constants.signatureHeaderLen + n * (k + authNodes + l + xmssHeight)
    }

    public var maxSignatureLen: Int {
        signatureLen(authNodes: mMax)
    }

    public static let s1_20_160 = PorsS1Params(
        name: "S1-20-160",
        id: 1,
        n: 20,
        xmssHeight: 15,
        porsHeight: 16,
        k: 12,
        z: 14,
        w: 64,
        l: 27,
        s: 1210,
        mMax: 131,
        qMax: 2_048
    )

    public static let s1_16_128 = PorsS1Params(
        name: "S1-16-128",
        id: 3,
        n: 16,
        xmssHeight: 14,
        porsHeight: 16,
        k: 10,
        z: 14,
        w: 64,
        l: 22,
        s: 1000,
        mMax: 107,
        qMax: 4_096
    )

    public static let s1_20_160_stark = PorsS1Params(
        name: "S1-20-160-STARK",
        id: 4,
        n: 20,
        xmssHeight: 15,
        porsHeight: 16,
        k: 12,
        z: 14,
        w: 64,
        l: 27,
        s: 1243,
        mMax: 131,
        qMax: 2_048
    )

    public static let s1_20_160_balanced = PorsS1Params(
        name: "S1-20-160-BALANCED",
        id: 5,
        n: 20,
        xmssHeight: 16,
        porsHeight: 15,
        k: 14,
        z: 12,
        w: 64,
        l: 27,
        s: 1250,
        mMax: 134,
        qMax: 4_096
    )

    public static let s1_20_160_v2 = PorsS1Params(
        name: "S1-20-160-V2",
        id: 8,
        n: 20,
        xmssHeight: 15,
        porsHeight: 18,
        k: 11,
        z: 2,
        w: 64,
        l: 27,
        s: 1215,
        mMax: 121,
        qMax: 2_048
    )

    /// Production benchmark profiles in canonical order.
    public static let allBenchmarkProfiles: [PorsS1Params] = [
        .s1_20_160,
        .s1_20_160_stark,
        .s1_20_160_balanced,
        .s1_16_128,
        .s1_20_160_v2,
    ]

    /// Fast toy profile used only for unit tests.
    public static let testProfile = PorsS1Params(
        name: "test",
        id: 0xff,
        n: 16,
        xmssHeight: 4,
        porsHeight: 8,
        k: 4,
        z: 4,
        w: 64,
        l: 4,
        s: 126,
        mMax: 20
    )

    public static func fromName(_ name: String) -> PorsS1Params? {
        let lower = name.lowercased()
        return allBenchmarkProfiles.first { $0.name.lowercased() == lower }
    }
}

public enum PorsS1Domain: UInt8, Sendable {
    case hMsg = 0x00
    case porsLeaf = 0x01
    case porsNode = 0x02
    case wotsDigest = 0x03
    case wotsHash = 0x04
    case wotsPk = 0x05
    case xmssNode = 0x06
    case top = 0x07
    case muCall = 0x0c
    case muRekey = 0x0d
    case prfR = 0x10
    case skPors = 0x11
    case skWots = 0x12
    case skPorsBatch = 0x14
}

/// 22-byte PORS-S1 address (SPEC §4.1–4.2).
public struct PorsS1Adrs: Sendable, Equatable {
    public var domain: PorsS1Domain
    public var lane: UInt8
    public var paramId: UInt8
    public var layer: UInt8
    public var keyTag: UInt32
    public var instance: UInt32
    public var tree: UInt32
    public var nodeIdx: UInt32
    public var height: UInt8
    public var step: UInt8

    public init(
        domain: PorsS1Domain,
        lane: UInt8 = 0,
        paramId: UInt8,
        layer: UInt8 = 0,
        keyTag: UInt32,
        instance: UInt32 = 0,
        tree: UInt32 = 0,
        nodeIdx: UInt32 = 0,
        height: UInt8 = 0,
        step: UInt8 = 0
    ) {
        self.domain = domain
        self.lane = lane
        self.paramId = paramId
        self.layer = layer
        self.keyTag = keyTag
        self.instance = instance
        self.tree = tree
        self.nodeIdx = nodeIdx
        self.height = height
        self.step = step
    }

    public static func daily(
        domain: PorsS1Domain,
        paramId: UInt8,
        keyTag: UInt32,
        instance: UInt32 = 0,
        nodeIdx: UInt32 = 0,
        height: UInt8 = 0,
        step: UInt8 = 0
    ) -> PorsS1Adrs {
        PorsS1Adrs(
            domain: domain,
            lane: 0,
            paramId: paramId,
            layer: 0,
            keyTag: keyTag,
            instance: instance,
            tree: 0,
            nodeIdx: nodeIdx,
            height: height,
            step: step
        )
    }

    @inline(__always)
    public func write(to dst: UnsafeMutablePointer<UInt8>) {
        dst[0] = domain.rawValue
        dst[1] = lane
        dst[2] = paramId
        dst[3] = layer
        writeBE32(dst, 4, keyTag)
        writeBE32(dst, 8, instance)
        writeBE32(dst, 12, tree)
        writeBE32(dst, 16, nodeIdx)
        dst[20] = height
        dst[21] = step
    }

    public func toBytes() -> [UInt8] {
        var out = [UInt8](repeating: 0, count: PorsS1Constants.adrsLen)
        out.withUnsafeMutableBufferPointer { buf in
            write(to: buf.baseAddress!)
        }
        return out
    }
}

public func porsS1KeyTag(generation: UInt32, slot: UInt8) -> UInt32? {
    guard generation <= (UInt32.max >> 2), slot < 4 else { return nil }
    return (generation << 2) | UInt32(slot)
}

/// 128-bit unsigned big-endian value for EVM call `value` fields.
public struct PorsS1UInt128: Sendable, Equatable {
    public let hi: UInt64
    public let lo: UInt64

    public init(hi: UInt64, lo: UInt64) {
        self.hi = hi
        self.lo = lo
    }

    public func appendBigEndian(to out: inout [UInt8]) {
        appendBE64(hi, to: &out)
        appendBE64(lo, to: &out)
    }
}

public struct PorsS1Call: Sendable, Equatable {
    public let chainId: UInt64
    public let account: [UInt8] // 20 bytes
    public let nonce: UInt32
    public let validUntil: UInt64
    public let to: [UInt8] // 20 bytes
    public let value: PorsS1UInt128
    public let data: [UInt8]

    public init(
        chainId: UInt64,
        account: [UInt8],
        nonce: UInt32,
        validUntil: UInt64,
        to: [UInt8],
        value: PorsS1UInt128,
        data: [UInt8]
    ) {
        precondition(account.count == 20, "account must be 20 bytes")
        precondition(to.count == 20, "to must be 20 bytes")
        self.chainId = chainId
        self.account = account
        self.nonce = nonce
        self.validUntil = validUntil
        self.to = to
        self.value = value
        self.data = data
    }

    public func serializeFields() -> [UInt8] {
        var fields = [UInt8]()
        fields.reserveCapacity(8 + 20 + 4 + 8 + 20 + 16 + data.count)
        appendBE64(chainId, to: &fields)
        fields.append(contentsOf: account)
        appendBE32(nonce, to: &fields)
        appendBE64(validUntil, to: &fields)
        fields.append(contentsOf: to)
        value.appendBigEndian(to: &fields)
        fields.append(contentsOf: data)
        return fields
    }
}

public struct PorsS1Slot: Sendable, Equatable {
    public let root: [UInt8] // 20 bytes (high N bytes + trailing zeros)
    public let keyTag: UInt32

    public init(root: [UInt8], keyTag: UInt32) {
        precondition(root.count == 20, "slot root must be 20 bytes")
        self.root = root
        self.keyTag = keyTag
    }

    public func append(to out: inout [UInt8]) {
        out.append(contentsOf: root)
        appendBE32(keyTag, to: &out)
    }
}

public struct PorsS1Rekey: Sendable, Equatable {
    public let account: [UInt8] // 20 bytes
    public let newEpoch: UInt32
    public let config: [PorsS1Slot] // 4 slots

    public init(account: [UInt8], newEpoch: UInt32, config: [PorsS1Slot]) {
        precondition(account.count == 20, "account must be 20 bytes")
        precondition(config.count == 4, "config must contain 4 slots")
        self.account = account
        self.newEpoch = newEpoch
        self.config = config
    }

    public func serializeFields() -> [UInt8] {
        var fields = [UInt8]()
        fields.reserveCapacity(8 + 20 + 4 + 4 * 24)
        appendBE64(0, to: &fields)
        fields.append(contentsOf: account)
        appendBE32(newEpoch, to: &fields)
        for slot in config {
            slot.append(to: &fields)
        }
        return fields
    }
}

public enum PorsS1Error: Error, Sendable, Equatable, CustomStringConvertible {
    case wrongLength
    case invalidConfig
    case nonzeroTail
    case duplicateIndex
    case tooManyAuthNodes
    case invalidOctopus
    case wrongWotsSum
    case wotsTopDigitCapExceeded
    case wotsShortDigitOutOfRange
    case wrongRoot
    case porsGrindExhausted
    case wotsGrindExhausted

    public var description: String {
        switch self {
        case .wrongLength: return "incorrect calldata or signature length"
        case .invalidConfig: return "invalid PORS-S1 parameters or noncanonical REKEY configuration"
        case .nonzeroTail: return "nonzero H_msg tail"
        case .duplicateIndex: return "PORS indices must be distinct"
        case .tooManyAuthNodes: return "Octopus authentication nodes exceed m_max"
        case .invalidOctopus: return "invalid Octopus queue"
        case .wrongWotsSum: return "incorrect WOTS+C digit sum"
        case .wotsTopDigitCapExceeded: return "WOTS+C top digits exceed the profile cap"
        case .wotsShortDigitOutOfRange: return "WOTS+C digit is below the shortened chain start"
        case .wrongRoot: return "incorrect XMSS root"
        case .porsGrindExhausted: return "PORS+FP exhausted the 32-bit counter"
        case .wotsGrindExhausted: return "WOTS+C exhausted the 24-bit counter"
        }
    }
}

@inline(__always)
func writeBE32(_ dst: UnsafeMutablePointer<UInt8>, _ offset: Int, _ value: UInt32) {
    dst[offset] = UInt8(truncatingIfNeeded: value >> 24)
    dst[offset + 1] = UInt8(truncatingIfNeeded: value >> 16)
    dst[offset + 2] = UInt8(truncatingIfNeeded: value >> 8)
    dst[offset + 3] = UInt8(truncatingIfNeeded: value)
}

@inline(__always)
func appendBE32(_ value: UInt32, to out: inout [UInt8]) {
    out.append(UInt8(truncatingIfNeeded: value >> 24))
    out.append(UInt8(truncatingIfNeeded: value >> 16))
    out.append(UInt8(truncatingIfNeeded: value >> 8))
    out.append(UInt8(truncatingIfNeeded: value))
}

@inline(__always)
func appendBE64(_ value: UInt64, to out: inout [UInt8]) {
    out.append(UInt8(truncatingIfNeeded: value >> 56))
    out.append(UInt8(truncatingIfNeeded: value >> 48))
    out.append(UInt8(truncatingIfNeeded: value >> 40))
    out.append(UInt8(truncatingIfNeeded: value >> 32))
    out.append(UInt8(truncatingIfNeeded: value >> 24))
    out.append(UInt8(truncatingIfNeeded: value >> 16))
    out.append(UInt8(truncatingIfNeeded: value >> 8))
    out.append(UInt8(truncatingIfNeeded: value))
}
