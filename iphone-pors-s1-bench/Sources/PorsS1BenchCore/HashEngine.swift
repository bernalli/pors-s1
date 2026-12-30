// SPDX-License-Identifier: MIT
// Dual hash engine for PORS-S1: Apple CryptoKit hardware SHA-256 and pure Swift Keccak-256.

import CryptoKit
import Foundation

public enum PorsS1HashAlgorithm: String, Sendable, CaseIterable, Codable {
    case sha256 = "SHA-256"
    case keccak256 = "Keccak-256"

    public var displayName: String { rawValue }

    public var backendDescription: String {
        switch self {
        case .sha256:
            #if arch(arm64)
            return "Apple CryptoKit SHA256 (ARMv8 SHA2)"
            #else
            return "Apple CryptoKit SHA256"
            #endif
        case .keccak256:
            return "Pure Swift Keccak-256"
        }
    }

    public static func fromCLI(_ raw: String) -> PorsS1HashAlgorithm? {
        switch raw.lowercased() {
        case "sha256", "sha-256", "sha2":
            return .sha256
        case "keccak256", "keccak-256", "keccak":
            return .keccak256
        default:
            return nil
        }
    }

    @inline(__always)
    public func units(forInputLength len: Int) -> UInt64 {
        switch self {
        case .sha256:
            return UInt64(len / 64) + 1 + (len % 64 >= 56 ? 1 : 0)
        case .keccak256:
            return 1 + UInt64(len / Keccak256.rate)
        }
    }

    @inline(__always)
    public func hash(
        _ input: UnsafePointer<UInt8>,
        count: Int,
        into out: UnsafeMutablePointer<UInt8>
    ) {
        switch self {
        case .sha256:
            var hasher = SHA256()
            hasher.update(bufferPointer: UnsafeRawBufferPointer(start: input, count: count))
            let digest = hasher.finalize()
            digest.withUnsafeBytes { raw in
                out.update(from: raw.bindMemory(to: UInt8.self).baseAddress!, count: 32)
            }
        case .keccak256:
            Keccak256.hash(input, count: count, into: out)
        }
    }

    public func hash(_ bytes: [UInt8]) -> [UInt8] {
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
}

/// Counts hash invocations and compression blocks (SHA-256) or Keccak-f permutations (Keccak-256).
public struct PorsS1HashCounter: Sendable, Equatable {
    public let algorithm: PorsS1HashAlgorithm
    public private(set) var calls: UInt64
    public private(set) var units: UInt64

    public init(algorithm: PorsS1HashAlgorithm) {
        self.algorithm = algorithm
        self.calls = 0
        self.units = 0
    }

    @inline(__always)
    public mutating func merge(_ other: PorsS1HashCounter) {
        precondition(algorithm == other.algorithm)
        calls &+= other.calls
        units &+= other.units
    }

    @inline(__always)
    public mutating func record(inputLength: Int) {
        calls &+= 1
        units &+= algorithm.units(forInputLength: inputLength)
    }

    @inline(__always)
    public mutating func hash(
        _ input: UnsafePointer<UInt8>,
        count: Int,
        into out: UnsafeMutablePointer<UInt8>
    ) {
        record(inputLength: count)
        algorithm.hash(input, count: count, into: out)
    }

    public mutating func hash(_ bytes: [UInt8]) -> [UInt8] {
        record(inputLength: bytes.count)
        return algorithm.hash(bytes)
    }
}
