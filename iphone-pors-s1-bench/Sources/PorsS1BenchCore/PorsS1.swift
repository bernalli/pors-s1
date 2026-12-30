// SPDX-License-Identifier: MIT
// Pure Swift PORS-S1 signer, verifier, and parallel engine.
// Research benchmark only — unaudited, not constant-time, never use with real keys or funds.

import CryptoKit
import Dispatch
import Foundation

#if canImport(os)
import os
#endif

// MARK: - Concurrency Helpers (macOS 14+ / iOS 17+ / Swift 6)

private struct SendablePtr<T>: @unchecked Sendable {
    let raw: UnsafePointer<T>
}

private struct SendableMutPtr<T>: @unchecked Sendable {
    let raw: UnsafeMutablePointer<T>
}

private final class UnfairLockBox: @unchecked Sendable {
    #if canImport(os)
    private let lockPtr: UnsafeMutablePointer<os_unfair_lock>
    init() {
        lockPtr = .allocate(capacity: 1)
        lockPtr.initialize(to: os_unfair_lock())
    }
    deinit {
        lockPtr.deinitialize(count: 1)
        lockPtr.deallocate()
    }
    @inline(__always)
    func lock() { os_unfair_lock_lock(lockPtr) }
    @inline(__always)
    func unlock() { os_unfair_lock_unlock(lockPtr) }
    #else
    private let nsLock = NSLock()
    @inline(__always)
    func lock() { nsLock.lock() }
    @inline(__always)
    func unlock() { nsLock.unlock() }
    #endif
}

private final class SearchState<T>: @unchecked Sendable {
    let lock = UnfairLockBox()
    var next: UInt64 = 0
    var best: UInt64
    var foundCounter: UInt32 = 0
    var foundValue: T?

    init(exclusiveUpperBound: UInt64) {
        self.best = exclusiveUpperBound
    }
}

/// Per-worker hash counter slots backed by a fixed raw allocation.
///
/// Each `concurrentPerform` iteration writes only its own slot through a stable pointer, so there is
/// no concurrent `modify` access to a shared Swift `Array` (which would be a formal exclusivity
/// violation / data race under the Swift 6 memory model, even with disjoint indices). Reads happen
/// only after `concurrentPerform` returns, which is a full barrier.
private final class CounterBox: @unchecked Sendable {
    private let slots: UnsafeMutablePointer<PorsS1HashCounter>
    let count: Int

    init(count: Int, algorithm: PorsS1HashAlgorithm) {
        precondition(count > 0)
        self.count = count
        self.slots = .allocate(capacity: count)
        self.slots.initialize(repeating: PorsS1HashCounter(algorithm: algorithm), count: count)
    }

    deinit {
        slots.deinitialize(count: count)
        slots.deallocate()
    }

    @inline(__always)
    func store(_ value: PorsS1HashCounter, at index: Int) {
        precondition(index >= 0 && index < count)
        slots[index] = value
    }

    func mergeAll(into counter: inout PorsS1HashCounter) {
        for i in 0..<count {
            counter.merge(slots[i])
        }
    }
}

// MARK: - Public Key, Merkle Tree, Keypair

public struct PorsS1KeyContext: Sendable, Equatable {
    public let p: [UInt8] // 20 bytes
    public let params: PorsS1Params
    public let keyTag: UInt32
    public let algorithm: PorsS1HashAlgorithm

    public init(p: [UInt8], params: PorsS1Params, keyTag: UInt32, algorithm: PorsS1HashAlgorithm) {
        precondition(p.count == PorsS1Constants.pLen, "p must be 20 bytes")
        self.p = p
        self.params = params
        self.keyTag = keyTag
        self.algorithm = algorithm
    }

    @inline(__always)
    func address(
        _ domain: PorsS1Domain,
        instance: UInt32 = 0,
        nodeIdx: UInt32 = 0,
        height: UInt8 = 0,
        step: UInt8 = 0
    ) -> PorsS1Adrs {
        PorsS1Adrs.daily(
            domain: domain,
            paramId: params.id,
            keyTag: keyTag,
            instance: instance,
            nodeIdx: nodeIdx,
            height: height,
            step: step
        )
    }

    @inline(__always)
    func writePrefix(to dst: UnsafeMutablePointer<UInt8>, address: PorsS1Adrs) {
        p.withUnsafeBufferPointer { pBuf in
            dst.update(from: pBuf.baseAddress!, count: PorsS1Constants.pLen)
        }
        address.write(to: dst.advanced(by: PorsS1Constants.pLen))
    }

    @inline(__always)
    func secret(
        seed: UnsafePointer<UInt8>,
        address: PorsS1Adrs,
        scratch: UnsafeMutablePointer<UInt8>,
        digestBuf: UnsafeMutablePointer<UInt8>,
        out: UnsafeMutablePointer<UInt8>,
        counter: inout PorsS1HashCounter
    ) {
        // 32-byte seed || 20-byte p || 22-byte adrs = 74 bytes
        scratch.update(from: seed, count: 32)
        writePrefix(to: scratch.advanced(by: 32), address: address)
        counter.hash(scratch, count: 32 + PorsS1Constants.prefixLen, into: digestBuf)
        out.update(from: digestBuf, count: params.n)
    }

    @inline(__always)
    func nodeHash(
        address: PorsS1Adrs,
        left: UnsafePointer<UInt8>,
        right: UnsafePointer<UInt8>?,
        scratch: UnsafeMutablePointer<UInt8>,
        digestBuf: UnsafeMutablePointer<UInt8>,
        out: UnsafeMutablePointer<UInt8>,
        counter: inout PorsS1HashCounter
    ) {
        let n = params.n
        writePrefix(to: scratch, address: address)
        scratch.advanced(by: PorsS1Constants.prefixLen).update(from: left, count: n)
        var total = PorsS1Constants.prefixLen + n
        if let right {
            scratch.advanced(by: total).update(from: right, count: n)
            total += n
        }
        counter.hash(scratch, count: total, into: digestBuf)
        out.update(from: digestBuf, count: n)
    }
}

public struct PorsS1PublicKey: Sendable, Equatable {
    public let context: PorsS1KeyContext
    public let root: [UInt8] // N bytes

    public init(
        params: PorsS1Params,
        algorithm: PorsS1HashAlgorithm,
        p: [UInt8],
        keyTag: UInt32,
        root: [UInt8]
    ) {
        precondition(root.count == params.n, "root length must match params.n")
        self.context = PorsS1KeyContext(p: p, params: params, keyTag: keyTag, algorithm: algorithm)
        self.root = root
    }

    public var keyTag: UInt32 { context.keyTag }
}

/// Flat contiguous Merkle tree storage: level `l` has `2^(height - l)` nodes of `n` bytes each.
struct FlatMerkleTree: Sendable {
    let n: Int
    let height: Int
    let levelOffsets: [Int] // byte offset of each level in `storage`
    let storage: [UInt8]

    static func build(
        leaves: [UInt8],
        n: Int,
        height: Int,
        baseAddress: PorsS1Adrs,
        context: PorsS1KeyContext,
        workers: Int,
        counter: inout PorsS1HashCounter
    ) -> FlatMerkleTree {
        let leafCount = 1 << height
        precondition(leaves.count == leafCount * n)

        var offsets = [Int]()
        offsets.reserveCapacity(height + 1)
        var totalNodes = 0
        for lvl in 0...height {
            offsets.append(totalNodes * n)
            totalNodes += leafCount >> lvl
        }

        var storage = [UInt8](repeating: 0, count: totalNodes * n)
        storage.withUnsafeMutableBufferPointer { dstBuf in
            leaves.withUnsafeBufferPointer { srcBuf in
                dstBuf.baseAddress!.update(from: srcBuf.baseAddress!, count: leaves.count)
            }
        }

        for lvl in 1...height {
            let parentCount = leafCount >> lvl
            let childBaseOffset = offsets[lvl - 1]
            let parentBaseOffset = offsets[lvl]
            let lvlU8 = UInt8(lvl)

            if workers <= 1 || parentCount < 128 {
                storage.withUnsafeMutableBufferPointer { buf in
                    let base = buf.baseAddress!
                    var scratch = [UInt8](repeating: 0, count: PorsS1Constants.prefixLen + 2 * PorsS1Constants.maxN)
                    var digest = [UInt8](repeating: 0, count: 32)
                    scratch.withUnsafeMutableBufferPointer { sBuf in
                        digest.withUnsafeMutableBufferPointer { dBuf in
                            let sPtr = sBuf.baseAddress!
                            let dPtr = dBuf.baseAddress!
                            for nodeIdx in 0..<parentCount {
                                let leftPtr = base.advanced(by: childBaseOffset + (nodeIdx * 2) * n)
                                let rightPtr = leftPtr.advanced(by: n)
                                let outPtr = base.advanced(by: parentBaseOffset + nodeIdx * n)
                                var adrs = baseAddress
                                adrs.nodeIdx = UInt32(nodeIdx)
                                adrs.height = lvlU8
                                context.nodeHash(
                                    address: adrs,
                                    left: leftPtr,
                                    right: rightPtr,
                                    scratch: sPtr,
                                    digestBuf: dPtr,
                                    out: outPtr,
                                    counter: &counter
                                )
                            }
                        }
                    }
                }
            } else {
                let effectiveWorkers = min(workers, parentCount)
                let chunkLen = (parentCount + effectiveWorkers - 1) / effectiveWorkers
                let counterBox = CounterBox(count: effectiveWorkers, algorithm: counter.algorithm)

                storage.withUnsafeMutableBufferPointer { buf in
                    let baseBox = SendableMutPtr(raw: buf.baseAddress!)
                    DispatchQueue.concurrentPerform(iterations: effectiveWorkers) { workerIdx in
                        let start = workerIdx * chunkLen
                        let end = min(parentCount, start + chunkLen)
                        guard start < end else { return }

                        var localCounter = PorsS1HashCounter(algorithm: context.algorithm)
                        var scratch = [UInt8](repeating: 0, count: PorsS1Constants.prefixLen + 2 * PorsS1Constants.maxN)
                        var digest = [UInt8](repeating: 0, count: 32)
                        scratch.withUnsafeMutableBufferPointer { sBuf in
                            digest.withUnsafeMutableBufferPointer { dBuf in
                                let sPtr = sBuf.baseAddress!
                                let dPtr = dBuf.baseAddress!
                                let base = baseBox.raw
                                for nodeIdx in start..<end {
                                    let leftPtr = base.advanced(by: childBaseOffset + (nodeIdx * 2) * n)
                                    let rightPtr = leftPtr.advanced(by: n)
                                    let outPtr = base.advanced(by: parentBaseOffset + nodeIdx * n)
                                    var adrs = baseAddress
                                    adrs.nodeIdx = UInt32(nodeIdx)
                                    adrs.height = lvlU8
                                    context.nodeHash(
                                        address: adrs,
                                        left: leftPtr,
                                        right: rightPtr,
                                        scratch: sPtr,
                                        digestBuf: dPtr,
                                        out: outPtr,
                                        counter: &localCounter
                                    )
                                }
                            }
                        }
                        counterBox.store(localCounter, at: workerIdx)
                    }
                }
                counterBox.mergeAll(into: &counter)
            }
        }

        return FlatMerkleTree(n: n, height: height, levelOffsets: offsets, storage: storage)
    }

    @inline(__always)
    func appendNode(level: Int, index: UInt32, to out: inout [UInt8]) {
        let start = levelOffsets[level] + Int(index) * n
        out.append(contentsOf: storage[start..<(start + n)])
    }

    var root: [UInt8] {
        let start = levelOffsets[height]
        return Array(storage[start..<(start + n)])
    }
}

public struct PorsS1Keypair: Sendable {
    public let publicKey: PorsS1PublicKey
    let seed: [UInt8] // 32 bytes
    let xmss: FlatMerkleTree

    public var params: PorsS1Params { publicKey.context.params }
    public var algorithm: PorsS1HashAlgorithm { publicKey.context.algorithm }
}

// MARK: - Core PORS-S1 Protocol

public enum PorsS1 {
    private struct Selection: Sendable, Equatable {
        let leaf: UInt32
        let indices: [UInt32] // sorted ascending, length == params.k
    }

    private enum Action {
        case call(PorsS1Call)
        case rekey(PorsS1Rekey)

        var domain: PorsS1Domain {
            switch self {
            case .call: return .muCall
            case .rekey: return .muRekey
            }
        }

        func serializeFields() -> [UInt8] {
            switch self {
            case let .call(c): return c.serializeFields()
            case let .rekey(r): return r.serializeFields()
            }
        }
    }

    /// Derive the 20-byte public seed `P = H("CALSHRINCS:P" || factory || birthSalt)[0..<20]`.
    public static func deriveP(
        algorithm: PorsS1HashAlgorithm,
        factory: [UInt8],
        birthSalt: [UInt8]
    ) -> [UInt8] {
        precondition(factory.count == 20, "factory must be 20 bytes")
        precondition(birthSalt.count == 32, "birthSalt must be 32 bytes")
        var input = [UInt8]()
        input.reserveCapacity(64)
        input.append(contentsOf: "CALSHRINCS:P".utf8)
        input.append(contentsOf: factory)
        input.append(contentsOf: birthSalt)
        return Array(algorithm.hash(input)[0..<PorsS1Constants.pLen])
    }

    /// Generate a PORS-S1 keypair and cache its XMSS tree.
    public static func keygen(
        params: PorsS1Params,
        algorithm: PorsS1HashAlgorithm,
        seed: [UInt8],
        p: [UInt8],
        keyTag: UInt32,
        workers: Int = 1,
        counter: inout PorsS1HashCounter
    ) -> PorsS1Keypair {
        precondition(seed.count == 32, "seed must be 32 bytes")
        precondition(p.count == PorsS1Constants.pLen, "p must be 20 bytes")
        precondition(counter.algorithm == algorithm)
        precondition((try? params.validate()) != nil, "invalid PorsS1Params")

        let ctx = PorsS1KeyContext(p: p, params: params, keyTag: keyTag, algorithm: algorithm)
        let leafCount = 1 << params.xmssHeight
        let n = params.n
        let workerCount = max(1, workers)

        var leaves = [UInt8](repeating: 0, count: leafCount * n)
        if workerCount == 1 || leafCount < 128 {
            leaves.withUnsafeMutableBufferPointer { lBuf in
                seed.withUnsafeBufferPointer { seedBuf in
                    let lPtr = lBuf.baseAddress!
                    let seedPtr = seedBuf.baseAddress!
                    var scratch = WotsScratch(params: params)
                    for ix in 0..<leafCount {
                        wotsPublicKey(
                            context: ctx,
                            seed: seedPtr,
                            instance: UInt32(ix),
                            scratch: &scratch,
                            out: lPtr.advanced(by: ix * n),
                            counter: &counter
                        )
                    }
                }
            }
        } else {
            let effectiveWorkers = min(workerCount, leafCount)
            let chunkLen = (leafCount + effectiveWorkers - 1) / effectiveWorkers
            let counterBox = CounterBox(count: effectiveWorkers, algorithm: algorithm)

            leaves.withUnsafeMutableBufferPointer { lBuf in
                seed.withUnsafeBufferPointer { seedBuf in
                    let lBox = SendableMutPtr(raw: lBuf.baseAddress!)
                    let seedBox = SendablePtr(raw: seedBuf.baseAddress!)
                    DispatchQueue.concurrentPerform(iterations: effectiveWorkers) { workerIdx in
                        let start = workerIdx * chunkLen
                        let end = min(leafCount, start + chunkLen)
                        guard start < end else { return }

                        var localCounter = PorsS1HashCounter(algorithm: algorithm)
                        var scratch = WotsScratch(params: params)
                        for ix in start..<end {
                            wotsPublicKey(
                                context: ctx,
                                seed: seedBox.raw,
                                instance: UInt32(ix),
                                scratch: &scratch,
                                out: lBox.raw.advanced(by: ix * n),
                                counter: &localCounter
                            )
                        }
                        counterBox.store(localCounter, at: workerIdx)
                    }
                }
            }
            counterBox.mergeAll(into: &counter)
        }

        let xmss = FlatMerkleTree.build(
            leaves: leaves,
            n: n,
            height: params.xmssHeight,
            baseAddress: ctx.address(.xmssNode, instance: 0),
            context: ctx,
            workers: workerCount,
            counter: &counter
        )

        let publicKey = PorsS1PublicKey(
            params: params,
            algorithm: algorithm,
            p: p,
            keyTag: keyTag,
            root: xmss.root
        )
        return PorsS1Keypair(publicKey: publicKey, seed: seed, xmss: xmss)
    }

    public static func signCall(
        keypair: PorsS1Keypair,
        call: PorsS1Call,
        workers: Int = 1,
        counter: inout PorsS1HashCounter
    ) throws -> [UInt8] {
        precondition(counter.algorithm == keypair.algorithm, "counter algorithm must match key algorithm")
        try keypair.params.validate()
        guard call.data.count <= Int(UInt16.max) else { throw PorsS1Error.wrongLength }
        return try sign(keypair: keypair, action: .call(call), workers: max(1, workers), counter: &counter)
    }

    public static func signRekey(
        keypair: PorsS1Keypair,
        rekey: PorsS1Rekey,
        workers: Int = 1,
        counter: inout PorsS1HashCounter
    ) throws -> [UInt8] {
        precondition(counter.algorithm == keypair.algorithm, "counter algorithm must match key algorithm")
        try keypair.params.validate()
        try checkConfig(rekey.config, n: keypair.params.n)
        return try sign(keypair: keypair, action: .rekey(rekey), workers: max(1, workers), counter: &counter)
    }

    public static func verifyCall(
        publicKey: PorsS1PublicKey,
        call: PorsS1Call,
        signature: [UInt8],
        counter: inout PorsS1HashCounter
    ) throws {
        precondition(counter.algorithm == publicKey.context.algorithm, "counter algorithm must match key algorithm")
        try publicKey.context.params.validate()
        guard call.data.count <= Int(UInt16.max) else { throw PorsS1Error.wrongLength }
        try verify(publicKey: publicKey, action: .call(call), signature: signature, counter: &counter)
    }

    public static func verifyRekey(
        publicKey: PorsS1PublicKey,
        rekey: PorsS1Rekey,
        signature: [UInt8],
        counter: inout PorsS1HashCounter
    ) throws {
        precondition(counter.algorithm == publicKey.context.algorithm, "counter algorithm must match key algorithm")
        try publicKey.context.params.validate()
        try verify(publicKey: publicKey, action: .rekey(rekey), signature: signature, counter: &counter)
        try checkConfig(rekey.config, n: publicKey.context.params.n)
    }

    /// Internal helper used by KAT unit tests to verify the entire signing pipeline
    /// (`r`, `ctr_f`, `ctr_w`, PORS secrets, Octopus auth nodes, WOTS chains) against
    /// a known XMSS root without generating 2^15 XMSS leaves during unit tests.
    static func signCallPrefixForTesting(
        publicKey: PorsS1PublicKey,
        seed: [UInt8],
        call: PorsS1Call,
        workers: Int = 1,
        counter: inout PorsS1HashCounter
    ) throws -> (prefixBytes: [UInt8], leaf: UInt32, mAuth: Int, ctrF: UInt32, ctrW: UInt32) {
        precondition(counter.algorithm == publicKey.context.algorithm, "counter algorithm must match key algorithm")
        precondition(seed.count == 32, "seed must be 32 bytes")
        try publicKey.context.params.validate()
        let ctx = publicKey.context
        let params = ctx.params
        let fields = call.serializeFields()
        let r = computeRandomizer(seed: seed, publicKey: publicKey, domain: .muCall, fields: fields, counter: &counter)
        let mu = computeMu(publicKey: publicKey, domain: .muCall, r: r, fields: fields, counter: &counter)

        guard let (ctrF, selection, authCount) = grindPors(
            params: params,
            algorithm: ctx.algorithm,
            p: ctx.p,
            mu: mu,
            workers: max(1, workers),
            counter: &counter
        ) else {
            throw PorsS1Error.porsGrindExhausted
        }

        var sig = [UInt8]()
        sig.reserveCapacity(params.signatureLen(authNodes: authCount) - params.xmssHeight * params.n)
        sig.append(contentsOf: r)
        appendBE32(ctrF, to: &sig)
        sig.append(contentsOf: [0, 0, 0])

        let porsRoot = try octopusOpen(
            context: ctx,
            seed: seed,
            selection: selection,
            signature: &sig,
            workers: max(1, workers),
            counter: &counter
        )
        let ctrW = try wotsSign(
            context: ctx,
            seed: seed,
            instance: selection.leaf,
            root: porsRoot,
            signature: &sig,
            workers: max(1, workers),
            counter: &counter
        )
        sig[20] = UInt8(truncatingIfNeeded: ctrW >> 16)
        sig[21] = UInt8(truncatingIfNeeded: ctrW >> 8)
        sig[22] = UInt8(truncatingIfNeeded: ctrW)
        return (sig, selection.leaf, authCount, ctrF, ctrW)
    }

    // MARK: - Internal Sign & Verify

    private static func checkConfig(_ config: [PorsS1Slot], n: Int) throws {
        guard config.count == 4 else { throw PorsS1Error.invalidConfig }
        for i in 0..<4 {
            let slot = config[i]
            let allZero = slot.root.allSatisfy { $0 == 0 }
            let trailingNonzero = slot.root[n..<20].contains { $0 != 0 }
            if allZero || trailingNonzero || slot.keyTag == 0 || (slot.keyTag & 3) != UInt32(i) {
                throw PorsS1Error.invalidConfig
            }
            for j in 0..<i {
                if config[j].keyTag == slot.keyTag || config[j].root == slot.root {
                    throw PorsS1Error.invalidConfig
                }
            }
        }
    }

    private static func computeRandomizer(
        seed: [UInt8],
        publicKey: PorsS1PublicKey,
        domain: PorsS1Domain,
        fields: [UInt8],
        counter: inout PorsS1HashCounter
    ) -> [UInt8] {
        let ctx = publicKey.context
        var input = [UInt8](repeating: 0, count: 32 + PorsS1Constants.prefixLen)
        input.withUnsafeMutableBufferPointer { buf in
            seed.withUnsafeBufferPointer { sBuf in
                buf.baseAddress!.update(from: sBuf.baseAddress!, count: 32)
            }
            ctx.writePrefix(to: buf.baseAddress!.advanced(by: 32), address: ctx.address(.prfR, instance: 0))
        }
        input.append(domain.rawValue)
        input.append(contentsOf: publicKey.root)
        input.append(contentsOf: fields)
        let digest = counter.hash(input)
        return Array(digest[0..<PorsS1Constants.rLen])
    }

    private static func computeMu(
        publicKey: PorsS1PublicKey,
        domain: PorsS1Domain,
        r: [UInt8],
        fields: [UInt8],
        counter: inout PorsS1HashCounter
    ) -> [UInt8] {
        let ctx = publicKey.context
        var input = [UInt8](repeating: 0, count: PorsS1Constants.prefixLen)
        input.withUnsafeMutableBufferPointer { buf in
            ctx.writePrefix(to: buf.baseAddress!, address: ctx.address(domain, instance: 0))
        }
        input.append(contentsOf: publicKey.root)
        input.append(contentsOf: r)
        input.append(contentsOf: fields)
        return counter.hash(input)
    }

    private static func sign(
        keypair: PorsS1Keypair,
        action: Action,
        workers: Int,
        counter: inout PorsS1HashCounter
    ) throws -> [UInt8] {
        let ctx = keypair.publicKey.context
        let params = ctx.params
        let domain = action.domain
        let fields = action.serializeFields()

        let r = computeRandomizer(
            seed: keypair.seed,
            publicKey: keypair.publicKey,
            domain: domain,
            fields: fields,
            counter: &counter
        )
        let mu = computeMu(
            publicKey: keypair.publicKey,
            domain: domain,
            r: r,
            fields: fields,
            counter: &counter
        )

        guard let (ctrF, selection, authCount) = grindPors(
            params: params,
            algorithm: ctx.algorithm,
            p: ctx.p,
            mu: mu,
            workers: workers,
            counter: &counter
        ) else {
            throw PorsS1Error.porsGrindExhausted
        }

        var signature = [UInt8]()
        signature.reserveCapacity(params.signatureLen(authNodes: authCount))
        signature.append(contentsOf: r)
        appendBE32(ctrF, to: &signature)
        signature.append(contentsOf: [0, 0, 0])

        let porsRoot = try octopusOpen(
            context: ctx,
            seed: keypair.seed,
            selection: selection,
            signature: &signature,
            workers: workers,
            counter: &counter
        )

        let ctrW = try wotsSign(
            context: ctx,
            seed: keypair.seed,
            instance: selection.leaf,
            root: porsRoot,
            signature: &signature,
            workers: workers,
            counter: &counter
        )
        signature[20] = UInt8(truncatingIfNeeded: ctrW >> 16)
        signature[21] = UInt8(truncatingIfNeeded: ctrW >> 8)
        signature[22] = UInt8(truncatingIfNeeded: ctrW)

        for level in 0..<params.xmssHeight {
            keypair.xmss.appendNode(level: level, index: (selection.leaf >> level) ^ 1, to: &signature)
        }

        assert(signature.count == params.signatureLen(authNodes: authCount))
        return signature
    }

    private static func verify(
        publicKey: PorsS1PublicKey,
        action: Action,
        signature: [UInt8],
        counter: inout PorsS1HashCounter
    ) throws {
        let ctx = publicKey.context
        let params = ctx.params
        let n = params.n
        guard signature.count >= PorsS1Constants.signatureHeaderLen else {
            throw PorsS1Error.wrongLength
        }

        let r = Array(signature[0..<16])
        let ctrFBytes = Array(signature[16..<20])
        let ctrWBytes = Array(signature[20..<23])

        let mu = computeMu(
            publicKey: publicKey,
            domain: action.domain,
            r: r,
            fields: action.serializeFields(),
            counter: &counter
        )

        // h_msg = H(p || 0^22 || mu || ctr_f)
        var hMsgInput = [UInt8](repeating: 0, count: PorsS1Constants.prefixLen + 32 + 4)
        for i in 0..<PorsS1Constants.pLen { hMsgInput[i] = ctx.p[i] }
        for i in 0..<32 { hMsgInput[PorsS1Constants.prefixLen + i] = mu[i] }
        for i in 0..<4 { hMsgInput[PorsS1Constants.prefixLen + 32 + i] = ctrFBytes[i] }
        let digest = counter.hash(hMsgInput)

        let selection = try digest.withUnsafeBufferPointer { buf in
            try octopusSelect(params: params, digest: buf.baseAddress!)
        }
        let mAuth = try octopusAuthCount(params: params, selection: selection)

        let expectedLen = params.signatureLen(authNodes: mAuth)
        guard signature.count == expectedLen else {
            throw PorsS1Error.wrongLength
        }

        let porsLeavesStart = PorsS1Constants.signatureHeaderLen
        let authStart = porsLeavesStart + params.k * n
        let wotsStart = authStart + mAuth * n
        let pathStart = wotsStart + params.l * n

        let porsRoot = try signature.withUnsafeBufferPointer { sigBuf in
            let base = sigBuf.baseAddress!
            return try octopusVerify(
                context: ctx,
                selection: selection,
                secrets: base.advanced(by: porsLeavesStart),
                auth: base.advanced(by: authStart),
                authCount: mAuth,
                counter: &counter
            )
        }

        var root = try signature.withUnsafeBufferPointer { sigBuf in
            let base = sigBuf.baseAddress!
            return try wotsVerify(
                context: ctx,
                instance: selection.leaf,
                root: porsRoot,
                ctrWBytes: ctrWBytes,
                values: base.advanced(by: wotsStart),
                counter: &counter
            )
        }

        var scratch = [UInt8](repeating: 0, count: PorsS1Constants.prefixLen + 2 * PorsS1Constants.maxN)
        var digestBuf = [UInt8](repeating: 0, count: 32)
        var nextRoot = [UInt8](repeating: 0, count: n)

        signature.withUnsafeBufferPointer { sigBuf in
            scratch.withUnsafeMutableBufferPointer { sBuf in
                digestBuf.withUnsafeMutableBufferPointer { dBuf in
                    let pathBase = sigBuf.baseAddress!.advanced(by: pathStart)
                    let sPtr = sBuf.baseAddress!
                    let dPtr = dBuf.baseAddress!
                    for level in 0..<params.xmssHeight {
                        let siblingPtr = pathBase.advanced(by: level * n)
                        let adrs = ctx.address(
                            .xmssNode,
                            instance: 0,
                            nodeIdx: selection.leaf >> UInt32(level + 1),
                            height: UInt8(level + 1)
                        )
                        root.withUnsafeBufferPointer { rBuf in
                            nextRoot.withUnsafeMutableBufferPointer { nBuf in
                                if ((selection.leaf >> UInt32(level)) & 1) == 0 {
                                    ctx.nodeHash(
                                        address: adrs,
                                        left: rBuf.baseAddress!,
                                        right: siblingPtr,
                                        scratch: sPtr,
                                        digestBuf: dPtr,
                                        out: nBuf.baseAddress!,
                                        counter: &counter
                                    )
                                } else {
                                    ctx.nodeHash(
                                        address: adrs,
                                        left: siblingPtr,
                                        right: rBuf.baseAddress!,
                                        scratch: sPtr,
                                        digestBuf: dPtr,
                                        out: nBuf.baseAddress!,
                                        counter: &counter
                                    )
                                }
                            }
                        }
                        swap(&root, &nextRoot)
                    }
                }
            }
        }

        var diff: UInt8 = 0
        for i in 0..<n {
            diff |= root[i] ^ publicKey.root[i]
        }
        if diff != 0 {
            throw PorsS1Error.wrongRoot
        }
    }

    // MARK: - PORS+FP Grind (1-core & Parallel DispatchQueue.concurrentPerform)

    private static func grindPors(
        params: PorsS1Params,
        algorithm: PorsS1HashAlgorithm,
        p: [UInt8],
        mu: [UInt8],
        workers: Int,
        counter: inout PorsS1HashCounter
    ) -> (UInt32, Selection, Int)? {
        // 78-byte input: p[20] || 0[22] || mu[32] || ctr_f[4]
        var template = [UInt8](repeating: 0, count: 78)
        for i in 0..<PorsS1Constants.pLen { template[i] = p[i] }
        for i in 0..<32 { template[PorsS1Constants.prefixLen + i] = mu[i] }

        let zMask = UInt32((1 << params.z) - 1)

        @Sendable
        @inline(__always)
        func checkRange(
            start: UInt64,
            end: UInt64,
            localTemplate: UnsafeMutablePointer<UInt8>,
            digestPtr: UnsafeMutablePointer<UInt8>,
            localShaPrefix: SHA256?,
            localCounter: inout PorsS1HashCounter
        ) -> (UInt32, Selection, Int)? {
            if let localShaPrefix {
                let tailPtr = localTemplate.advanced(by: 64)
                let tailBuf = UnsafeRawBufferPointer(start: tailPtr, count: 14)
                for i in start..<end {
                    let c = UInt32(truncatingIfNeeded: i)
                    writeBE32(localTemplate, 74, c)
                    localCounter.record(inputLength: 78)
                    var h = localShaPrefix
                    h.update(bufferPointer: tailBuf)
                    let d = h.finalize()
                    d.withUnsafeBytes { raw in
                        digestPtr.update(from: raw.bindMemory(to: UInt8.self).baseAddress!, count: 32)
                    }
                    if lsbBits(digestPtr, offset: 0, mask: zMask) != 0 { continue }
                    if let sel = try? octopusSelect(params: params, digest: digestPtr),
                       let auth = try? octopusAuthCount(params: params, selection: sel) {
                        return (c, sel, auth)
                    }
                }
            } else {
                for i in start..<end {
                    let c = UInt32(truncatingIfNeeded: i)
                    writeBE32(localTemplate, 74, c)
                    localCounter.record(inputLength: 78)
                    Keccak256.hash(localTemplate, count: 78, into: digestPtr)
                    if lsbBits(digestPtr, offset: 0, mask: zMask) != 0 { continue }
                    if let sel = try? octopusSelect(params: params, digest: digestPtr),
                       let auth = try? octopusAuthCount(params: params, selection: sel) {
                        return (c, sel, auth)
                    }
                }
            }
            return nil
        }

        let upperBound: UInt64 = UInt64(UInt32.max) + 1
        if workers <= 1 {
            var localTemplate = template
            var digest = [UInt8](repeating: 0, count: 32)
            let localShaPrefix: SHA256? = {
                guard algorithm == .sha256 else { return nil }
                var h = SHA256()
                localTemplate.withUnsafeBytes { raw in
                    h.update(bufferPointer: UnsafeRawBufferPointer(start: raw.baseAddress!, count: 64))
                }
                return h
            }()
            return localTemplate.withUnsafeMutableBufferPointer { tBuf in
                digest.withUnsafeMutableBufferPointer { dBuf in
                    checkRange(
                        start: 0,
                        end: upperBound,
                        localTemplate: tBuf.baseAddress!,
                        digestPtr: dBuf.baseAddress!,
                        localShaPrefix: localShaPrefix,
                        localCounter: &counter
                    )
                }
            }
        }

        let chunk: UInt64 = 256
        let state = SearchState<(Selection, Int)>(exclusiveUpperBound: upperBound)
        let counterBox = CounterBox(count: workers, algorithm: algorithm)
        let baseTemplate = template

        DispatchQueue.concurrentPerform(iterations: workers) { workerIdx in
            var localCounter = PorsS1HashCounter(algorithm: algorithm)
            var localTemplate = baseTemplate
            var digest = [UInt8](repeating: 0, count: 32)
            // Build per-worker SHA256 prefix state to avoid cross-core CoW refcount contention.
            let localShaPrefix: SHA256? = {
                guard algorithm == .sha256 else { return nil }
                var h = SHA256()
                localTemplate.withUnsafeBytes { raw in
                    h.update(bufferPointer: UnsafeRawBufferPointer(start: raw.baseAddress!, count: 64))
                }
                return h
            }()

            localTemplate.withUnsafeMutableBufferPointer { tBuf in
                digest.withUnsafeMutableBufferPointer { dBuf in
                    let tPtr = tBuf.baseAddress!
                    let dPtr = dBuf.baseAddress!

                    while true {
                        state.lock.lock()
                        let start = state.next
                        let curBest = state.best
                        if start >= curBest {
                            state.lock.unlock()
                            break
                        }
                        state.next = start + chunk
                        state.lock.unlock()

                        let end = min(start + chunk, curBest)
                        if let (c, sel, auth) = checkRange(
                            start: start,
                            end: end,
                            localTemplate: tPtr,
                            digestPtr: dPtr,
                            localShaPrefix: localShaPrefix,
                            localCounter: &localCounter
                        ) {
                            state.lock.lock()
                            let c64 = UInt64(c)
                            if c64 < state.best {
                                state.best = c64
                                state.foundCounter = c
                                state.foundValue = (sel, auth)
                            }
                            state.lock.unlock()
                            break
                        }
                    }
                }
            }
            counterBox.store(localCounter, at: workerIdx)
        }

        counterBox.mergeAll(into: &counter)
        guard let found = state.foundValue else { return nil }
        return (state.foundCounter, found.0, found.1)
    }

    // MARK: - Octopus Selection, Folding, Open & Verify

    @inline(__always)
    static func lsbBits(_ digest: UnsafePointer<UInt8>, offset: Int, mask: UInt32) -> UInt32 {
        // Offsets start at the least significant bit of the final byte of the big-endian digest.
        guard offset >= 0 && offset < 256 else { return 0 }
        let end = 32 - (offset >> 3)
        let start = max(0, end - 5)
        var word: UInt64 = 0
        var idx = start
        while idx < end {
            word = (word << 8) | UInt64(digest[idx])
            idx += 1
        }
        return UInt32(truncatingIfNeeded: word >> UInt64(offset & 7)) & mask
    }

    private static func octopusSelect(params: PorsS1Params, digest: UnsafePointer<UInt8>) throws -> Selection {
        let zMask = UInt32((1 << params.z) - 1)
        if lsbBits(digest, offset: 0, mask: zMask) != 0 {
            throw PorsS1Error.nonzeroTail
        }

        let start = params.z
        let stride = params.porsHeight
        let mask = UInt32((1 << stride) - 1)
        var indices = [UInt32](repeating: 0, count: params.k)
        for i in 0..<params.k {
            indices[i] = lsbBits(digest, offset: start + i * stride, mask: mask)
        }
        indices.sort()
        for i in 1..<params.k {
            if indices[i - 1] >= indices[i] {
                throw PorsS1Error.duplicateIndex
            }
        }
        let leafBitOffset = start + params.k * stride
        let leafMask = UInt32((1 << params.xmssHeight) - 1)
        let leaf = lsbBits(digest, offset: leafBitOffset, mask: leafMask)
        return Selection(leaf: leaf, indices: indices)
    }

    private static func octopusAuthCount(params: PorsS1Params, selection: Selection) throws -> Int {
        var queue = selection.indices
        var count = params.k
        var m = 0
        for _ in 0..<params.porsHeight {
            var i = 0
            var out = 0
            while i < count {
                let ix = queue[i]
                let paired = (ix & 1 == 0) && (i + 1 < count) && (queue[i + 1] == (ix | 1))
                if !paired {
                    m += 1
                    if m > params.mMax {
                        throw PorsS1Error.tooManyAuthNodes
                    }
                }
                queue[out] = ix >> 1
                out += 1
                i += paired ? 2 : 1
            }
            count = out
        }
        guard count == 1 && queue[0] == 0 else {
            throw PorsS1Error.invalidOctopus
        }
        return m
    }

    private static func octopusOpen(
        context: PorsS1KeyContext,
        seed: [UInt8],
        selection: Selection,
        signature: inout [UInt8],
        workers: Int,
        counter: inout PorsS1HashCounter
    ) throws -> [UInt8] {
        let params = context.params
        let n = params.n
        let instance = selection.leaf
        let leafCount = 1 << params.porsHeight

        // The sealed Keccak profile expands six 20-byte PORS secrets per SHAKE256 call.
        // Partition by whole batches so workers can share the openings without rehashing.
        let useBatches = params.shortChains == 2 && context.algorithm == .keccak256
        let batchWidth = useBatches ? 6 : 1
        let batchCount = (leafCount + batchWidth - 1) / batchWidth
        let batchBytes = batchWidth * n
        var batchSecrets = [UInt8](repeating: 0, count: useBatches ? batchCount * batchBytes : 0)
        var leaves = [UInt8](repeating: 0, count: leafCount * n)

        @Sendable
        func generateLeaves(
            batches: Range<Int>,
            seedPtr: UnsafePointer<UInt8>,
            leavesPtr: UnsafeMutablePointer<UInt8>,
            secretsPtr: UnsafeMutablePointer<UInt8>?,
            localCounter: inout PorsS1HashCounter
        ) {
            let inputLen = 32 + PorsS1Constants.prefixLen
            withUnsafeTemporaryAllocation(of: UInt8.self, capacity: inputLen) { scratch in
                withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 32) { digest in
                    withUnsafeTemporaryAllocation(of: UInt8.self, capacity: n) { secret in
                        let scPtr = scratch.baseAddress!
                        let dPtr = digest.baseAddress!
                        let skPtr = secret.baseAddress!
                        for batch in batches {
                            let firstLeaf = batch * batchWidth
                            let endLeaf = min(firstLeaf + batchWidth, leafCount)
                            let secrets: UnsafePointer<UInt8>
                            if let secretsPtr {
                                let output = secretsPtr.advanced(by: batch * batchBytes)
                                scPtr.update(from: seedPtr, count: 32)
                                context.writePrefix(
                                    to: scPtr.advanced(by: 32),
                                    address: context.address(.skPorsBatch, instance: instance, nodeIdx: UInt32(batch))
                                )
                                localCounter.record(inputLength: inputLen)
                                Keccak256.shake256PorsBatch(scPtr, count: inputLen, into: output)
                                secrets = UnsafePointer(output)
                            } else {
                                context.secret(
                                    seed: seedPtr,
                                    address: context.address(.skPors, instance: instance, nodeIdx: UInt32(firstLeaf)),
                                    scratch: scPtr,
                                    digestBuf: dPtr,
                                    out: skPtr,
                                    counter: &localCounter
                                )
                                secrets = UnsafePointer(skPtr)
                            }
                            for ix in firstLeaf..<endLeaf {
                                context.nodeHash(
                                    address: context.address(.porsLeaf, instance: instance, nodeIdx: UInt32(ix)),
                                    left: secrets.advanced(by: (ix - firstLeaf) * n),
                                    right: nil,
                                    scratch: scPtr,
                                    digestBuf: dPtr,
                                    out: leavesPtr.advanced(by: ix * n),
                                    counter: &localCounter
                                )
                            }
                        }
                    }
                }
            }
        }

        leaves.withUnsafeMutableBufferPointer { leavesBuf in
            batchSecrets.withUnsafeMutableBufferPointer { secretsBuf in
                seed.withUnsafeBufferPointer { seedBuf in
                    let lBox = SendableMutPtr(raw: leavesBuf.baseAddress!)
                    let seedBox = SendablePtr(raw: seedBuf.baseAddress!)
                    let secretsBox = useBatches ? SendableMutPtr(raw: secretsBuf.baseAddress!) : nil
                    let effectiveWorkers = min(workers, batchCount)
                    if effectiveWorkers <= 1 || leafCount < 128 {
                        generateLeaves(
                            batches: 0..<batchCount,
                            seedPtr: seedBox.raw,
                            leavesPtr: lBox.raw,
                            secretsPtr: secretsBox?.raw,
                            localCounter: &counter
                        )
                    } else {
                        let chunkLen = (batchCount + effectiveWorkers - 1) / effectiveWorkers
                        let counterBox = CounterBox(count: effectiveWorkers, algorithm: context.algorithm)
                        DispatchQueue.concurrentPerform(iterations: effectiveWorkers) { workerIdx in
                            let start = workerIdx * chunkLen
                            let end = min(batchCount, start + chunkLen)
                            guard start < end else { return }
                            var localCounter = PorsS1HashCounter(algorithm: context.algorithm)
                            generateLeaves(
                                batches: start..<end,
                                seedPtr: seedBox.raw,
                                leavesPtr: lBox.raw,
                                secretsPtr: secretsBox?.raw,
                                localCounter: &localCounter
                            )
                            counterBox.store(localCounter, at: workerIdx)
                        }
                        counterBox.mergeAll(into: &counter)
                    }
                }
            }
        }

        let tree = FlatMerkleTree.build(
            leaves: leaves,
            n: n,
            height: params.porsHeight,
            baseAddress: context.address(.porsNode, instance: instance),
            context: context,
            workers: workers,
            counter: &counter
        )

        if useBatches {
            for ix in selection.indices {
                let start = Int(ix) * n
                signature.append(contentsOf: batchSecrets[start..<(start + n)])
            }
        } else {
            // Derive the individual openings as in the unbatched reference path.
            var scratch = [UInt8](repeating: 0, count: 32 + PorsS1Constants.prefixLen)
            var digest = [UInt8](repeating: 0, count: 32)
            var sk = [UInt8](repeating: 0, count: n)
            seed.withUnsafeBufferPointer { sBuf in
                scratch.withUnsafeMutableBufferPointer { scBuf in
                    digest.withUnsafeMutableBufferPointer { dBuf in
                        sk.withUnsafeMutableBufferPointer { skBuf in
                            for ix in selection.indices {
                                context.secret(
                                    seed: sBuf.baseAddress!,
                                    address: context.address(.skPors, instance: instance, nodeIdx: ix),
                                    scratch: scBuf.baseAddress!,
                                    digestBuf: dBuf.baseAddress!,
                                    out: skBuf.baseAddress!,
                                    counter: &counter
                                )
                                signature.append(contentsOf: UnsafeBufferPointer(start: skBuf.baseAddress!, count: n))
                            }
                        }
                    }
                }
            }
        }

        // Emit Octopus level-order auth sibling nodes
        var queue = selection.indices
        var count = params.k
        var m = 0
        for level in 0..<params.porsHeight {
            var i = 0
            var out = 0
            while i < count {
                let ix = queue[i]
                let paired = (ix & 1 == 0) && (i + 1 < count) && (queue[i + 1] == (ix | 1))
                if !paired {
                    m += 1
                    if m > params.mMax {
                        throw PorsS1Error.tooManyAuthNodes
                    }
                    tree.appendNode(level: level, index: ix ^ 1, to: &signature)
                }
                queue[out] = ix >> 1
                out += 1
                i += paired ? 2 : 1
            }
            count = out
        }
        guard count == 1 && queue[0] == 0 else {
            throw PorsS1Error.invalidOctopus
        }
        return tree.root
    }

    private static func octopusVerify(
        context: PorsS1KeyContext,
        selection: Selection,
        secrets: UnsafePointer<UInt8>,
        auth: UnsafePointer<UInt8>,
        authCount: Int,
        counter: inout PorsS1HashCounter
    ) throws -> [UInt8] {
        let params = context.params
        let n = params.n
        let instance = selection.leaf

        var indices = selection.indices
        var values = [UInt8](repeating: 0, count: params.k * n)
        var scratch = [UInt8](repeating: 0, count: PorsS1Constants.prefixLen + 2 * PorsS1Constants.maxN)
        var digest = [UInt8](repeating: 0, count: 32)
        var parentNode = [UInt8](repeating: 0, count: n)

        var authUsed = 0
        try values.withUnsafeMutableBufferPointer { vBuf in
            try scratch.withUnsafeMutableBufferPointer { sBuf in
                try digest.withUnsafeMutableBufferPointer { dBuf in
                    try parentNode.withUnsafeMutableBufferPointer { pBuf in
                        let vPtr = vBuf.baseAddress!
                        let sPtr = sBuf.baseAddress!
                        let dPtr = dBuf.baseAddress!
                        let pPtr = pBuf.baseAddress!

                        for i in 0..<params.k {
                            let ix = indices[i]
                            context.nodeHash(
                                address: context.address(.porsLeaf, instance: instance, nodeIdx: ix),
                                left: secrets.advanced(by: i * n),
                                right: nil,
                                scratch: sPtr,
                                digestBuf: dPtr,
                                out: vPtr.advanced(by: i * n),
                                counter: &counter
                            )
                        }

                        var count = params.k
                        for level in 0..<params.porsHeight {
                            var i = 0
                            var out = 0
                            let heightU8 = UInt8(level + 1)
                            while i < count {
                                let ix = indices[i]
                                let paired = (ix & 1 == 0) && (i + 1 < count) && (indices[i + 1] == (ix | 1))
                                let adrs = context.address(
                                    .porsNode,
                                    instance: instance,
                                    nodeIdx: ix >> 1,
                                    height: heightU8
                                )
                                let valPtr = vPtr.advanced(by: i * n)
                                if paired {
                                    let rightPtr = vPtr.advanced(by: (i + 1) * n)
                                    context.nodeHash(
                                        address: adrs,
                                        left: valPtr,
                                        right: rightPtr,
                                        scratch: sPtr,
                                        digestBuf: dPtr,
                                        out: pPtr,
                                        counter: &counter
                                    )
                                } else {
                                    guard authUsed < authCount else {
                                        throw PorsS1Error.wrongLength
                                    }
                                    let otherPtr = auth.advanced(by: authUsed * n)
                                    authUsed += 1
                                    if (ix & 1) == 0 {
                                        context.nodeHash(
                                            address: adrs,
                                            left: valPtr,
                                            right: otherPtr,
                                            scratch: sPtr,
                                            digestBuf: dPtr,
                                            out: pPtr,
                                            counter: &counter
                                        )
                                    } else {
                                        context.nodeHash(
                                            address: adrs,
                                            left: otherPtr,
                                            right: valPtr,
                                            scratch: sPtr,
                                            digestBuf: dPtr,
                                            out: pPtr,
                                            counter: &counter
                                        )
                                    }
                                }
                                indices[out] = ix >> 1
                                vPtr.advanced(by: out * n).update(from: pPtr, count: n)
                                out += 1
                                i += paired ? 2 : 1
                            }
                            count = out
                        }
                        guard count == 1 && indices[0] == 0 else {
                            throw PorsS1Error.invalidOctopus
                        }
                    }
                }
            }
        }
        guard authUsed == authCount else {
            throw PorsS1Error.wrongLength
        }
        return Array(values[0..<n])
    }

    // MARK: - WOTS+C (Base-64 Constant-Sum Chains)

    private struct WotsScratch {
        var secretBuf: [UInt8]
        var chainBuf: [UInt8]
        var pkBuf: [UInt8]
        var digestBuf: [UInt8]
        var skBuf: [UInt8]

        init(params: PorsS1Params) {
            self.secretBuf = [UInt8](repeating: 0, count: 32 + PorsS1Constants.prefixLen)
            self.chainBuf = [UInt8](repeating: 0, count: PorsS1Constants.prefixLen + PorsS1Constants.maxN)
            self.pkBuf = [UInt8](repeating: 0, count: PorsS1Constants.prefixLen + params.l * params.n)
            self.digestBuf = [UInt8](repeating: 0, count: 32)
            self.skBuf = [UInt8](repeating: 0, count: params.n)
        }
    }

    @inline(__always)
    static func applyWotsDigestMask(params: PorsS1Params, dw: UnsafeMutablePointer<UInt8>) {
        if params.shortChains == 2 {
            // Set the high bit of digits 25 and 26 in the big-endian digest.
            dw[18] |= 0x02
            dw[19] |= 0x08
        }
    }

    @inline(__always)
    private static func wotsDigit(_ dw: UnsafePointer<UInt8>, at index: Int) -> UInt8 {
        let bit = 6 * index
        let byte = bit >> 3
        let word = (UInt16(dw[byte]) << 8) | UInt16(dw[byte + 1])
        return UInt8((word >> UInt16(10 - (bit & 7))) & 63)
    }

    @inline(__always)
    static func wotsDigitsSum(params: PorsS1Params, dw: UnsafePointer<UInt8>) -> Int {
        var sum = 0
        for i in 0..<params.l {
            sum += Int(wotsDigit(dw, at: i))
        }
        return sum
    }

    @inline(__always)
    static func wotsExtractDigits(params: PorsS1Params, dw: UnsafePointer<UInt8>) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: params.l)
        for i in 0..<params.l {
            out[i] = wotsDigit(dw, at: i)
        }
        return out
    }

    @inline(__always)
    static func wotsTopDigitsWithinCap(params: PorsS1Params, dw: UnsafePointer<UInt8>) -> Bool {
        guard let cap = params.topDigitCap else { return true }
        let top = UInt8(params.w - 1)
        var count = 0
        for i in 0..<params.l where wotsDigit(dw, at: i) == top {
            count += 1
            if count > cap { return false }
        }
        return true
    }

    static func validateWotsShortDigits(params: PorsS1Params, digits: [UInt8]) throws {
        guard digits.suffix(params.shortChains).allSatisfy({ Int($0) >= params.w / 2 }) else {
            throw PorsS1Error.wotsShortDigitOutOfRange
        }
    }

    @inline(__always)
    private static func wotsChain(
        context: PorsS1KeyContext,
        address: PorsS1Adrs,
        startStep: Int,
        endStep: Int,
        value: UnsafePointer<UInt8>,
        chainBuf: UnsafeMutablePointer<UInt8>,
        digestBuf: UnsafeMutablePointer<UInt8>,
        out: UnsafeMutablePointer<UInt8>,
        counter: inout PorsS1HashCounter
    ) {
        let n = context.params.n
        let inputLen = PorsS1Constants.prefixLen + n
        context.writePrefix(to: chainBuf, address: address)
        let valSlot = chainBuf.advanced(by: PorsS1Constants.prefixLen)
        valSlot.update(from: value, count: n)
        if startStep < endStep {
            for step in startStep..<endStep {
                chainBuf[PorsS1Constants.prefixLen - 1] = UInt8(step)
                counter.hash(chainBuf, count: inputLen, into: digestBuf)
                valSlot.update(from: digestBuf, count: n)
            }
        }
        out.update(from: valSlot, count: n)
    }

    private static func wotsPublicKey(
        context: PorsS1KeyContext,
        seed: UnsafePointer<UInt8>,
        instance: UInt32,
        scratch: inout WotsScratch,
        out: UnsafeMutablePointer<UInt8>,
        counter: inout PorsS1HashCounter
    ) {
        let params = context.params
        let n = params.n
        let l = params.l
        let wMinus1 = params.w - 1
        let pkLen = PorsS1Constants.prefixLen + l * n

        scratch.secretBuf.withUnsafeMutableBufferPointer { secBuf in
            scratch.chainBuf.withUnsafeMutableBufferPointer { chBuf in
                scratch.pkBuf.withUnsafeMutableBufferPointer { pkBuf in
                    scratch.digestBuf.withUnsafeMutableBufferPointer { dBuf in
                        scratch.skBuf.withUnsafeMutableBufferPointer { skBuf in
                            let secPtr = secBuf.baseAddress!
                            let chPtr = chBuf.baseAddress!
                            let pkPtr = pkBuf.baseAddress!
                            let dPtr = dBuf.baseAddress!
                            let skPtr = skBuf.baseAddress!

                            context.writePrefix(to: pkPtr, address: context.address(.wotsPk, instance: instance))

                            for i in 0..<l {
                                let skAdrs = context.address(.skWots, instance: instance, nodeIdx: UInt32(i))
                                context.secret(
                                    seed: seed,
                                    address: skAdrs,
                                    scratch: secPtr,
                                    digestBuf: dPtr,
                                    out: skPtr,
                                    counter: &counter
                                )
                                var hashAdrs = skAdrs
                                hashAdrs.domain = .wotsHash
                                wotsChain(
                                    context: context,
                                    address: hashAdrs,
                                    startStep: params.wotsChainStart(i),
                                    endStep: wMinus1,
                                    value: skPtr,
                                    chainBuf: chPtr,
                                    digestBuf: dPtr,
                                    out: pkPtr.advanced(by: PorsS1Constants.prefixLen + i * n),
                                    counter: &counter
                                )
                            }

                            counter.hash(pkPtr, count: pkLen, into: dPtr)
                            out.update(from: dPtr, count: n)
                        }
                    }
                }
            }
        }
    }

    static func wotsSign(
        context: PorsS1KeyContext,
        seed: [UInt8],
        instance: UInt32,
        root: [UInt8],
        signature: inout [UInt8],
        workers: Int,
        counter: inout PorsS1HashCounter
    ) throws -> UInt32 {
        let params = context.params
        let n = params.n
        let inputLen = PorsS1Constants.prefixLen + n + 3

        var template = [UInt8](repeating: 0, count: inputLen)
        template.withUnsafeMutableBufferPointer { buf in
            context.writePrefix(to: buf.baseAddress!, address: context.address(.wotsDigest, instance: instance))
        }
        for i in 0..<n {
            template[PorsS1Constants.prefixLen + i] = root[i]
        }

        let targetSum = params.s
        let algorithm = context.algorithm

        @Sendable
        @inline(__always)
        func checkChunk(
            start: UInt64,
            end: UInt64,
            localTemplate: UnsafeMutablePointer<UInt8>,
            digestPtr: UnsafeMutablePointer<UInt8>,
            localCounter: inout PorsS1HashCounter
        ) -> (UInt32, [UInt8])? {
            let ctrOffset = PorsS1Constants.prefixLen + n
            // For SHA-256 with N=20 (inputLen=65), bytes 0..<64 depend only on (counter >> 8).
            // Pre-compressing block 0 whenever (counter >> 8) changes cuts SHA-256 work nearly in half.
            if algorithm == .sha256 && inputLen == 65 {
                var i = start
                while i < end {
                    let hi = i >> 8
                    let groupEnd = min(end, (hi + 1) << 8)
                    localTemplate[ctrOffset] = UInt8(truncatingIfNeeded: hi >> 8)
                    localTemplate[ctrOffset + 1] = UInt8(truncatingIfNeeded: hi)
                    var baseHasher = SHA256()
                    baseHasher.update(bufferPointer: UnsafeRawBufferPointer(start: localTemplate, count: 64))
                    var lastByte: UInt8 = 0
                    while i < groupEnd {
                        lastByte = UInt8(truncatingIfNeeded: i)
                        localCounter.record(inputLength: 65)
                        var h = baseHasher
                        withUnsafeBytes(of: &lastByte) { h.update(bufferPointer: $0) }
                        let d = h.finalize()
                        d.withUnsafeBytes { raw in
                            digestPtr.update(from: raw.bindMemory(to: UInt8.self).baseAddress!, count: 32)
                        }
                        applyWotsDigestMask(params: params, dw: digestPtr)
                        if wotsDigitsSum(params: params, dw: digestPtr) == targetSum,
                           wotsTopDigitsWithinCap(params: params, dw: digestPtr) {
                            return (UInt32(truncatingIfNeeded: i), wotsExtractDigits(params: params, dw: digestPtr))
                        }
                        i += 1
                    }
                }
                return nil
            }

            for i in start..<end {
                let c = UInt32(truncatingIfNeeded: i)
                localTemplate[ctrOffset] = UInt8(truncatingIfNeeded: c >> 16)
                localTemplate[ctrOffset + 1] = UInt8(truncatingIfNeeded: c >> 8)
                localTemplate[ctrOffset + 2] = UInt8(truncatingIfNeeded: c)
                localCounter.hash(localTemplate, count: inputLen, into: digestPtr)
                applyWotsDigestMask(params: params, dw: digestPtr)
                if wotsDigitsSum(params: params, dw: digestPtr) == targetSum,
                   wotsTopDigitsWithinCap(params: params, dw: digestPtr) {
                    return (c, wotsExtractDigits(params: params, dw: digestPtr))
                }
            }
            return nil
        }

        let upperBound: UInt64 = UInt64(PorsS1Constants.ctrWMax) + 1
        let found: (UInt32, [UInt8])?

        if workers <= 1 {
            var localTemplate = template
            var digest = [UInt8](repeating: 0, count: 32)
            found = localTemplate.withUnsafeMutableBufferPointer { tBuf in
                digest.withUnsafeMutableBufferPointer { dBuf in
                    checkChunk(
                        start: 0,
                        end: upperBound,
                        localTemplate: tBuf.baseAddress!,
                        digestPtr: dBuf.baseAddress!,
                        localCounter: &counter
                    )
                }
            }
        } else {
            let chunk: UInt64 = 256
            let state = SearchState<[UInt8]>(exclusiveUpperBound: upperBound)
            let counterBox = CounterBox(count: workers, algorithm: algorithm)
            let baseTemplate = template

            DispatchQueue.concurrentPerform(iterations: workers) { workerIdx in
                var localCounter = PorsS1HashCounter(algorithm: algorithm)
                var localTemplate = baseTemplate
                var digest = [UInt8](repeating: 0, count: 32)
                localTemplate.withUnsafeMutableBufferPointer { tBuf in
                    digest.withUnsafeMutableBufferPointer { dBuf in
                        let tPtr = tBuf.baseAddress!
                        let dPtr = dBuf.baseAddress!

                        while true {
                            state.lock.lock()
                            let start = state.next
                            let curBest = state.best
                            if start >= curBest {
                                state.lock.unlock()
                                break
                            }
                            state.next = start + chunk
                            state.lock.unlock()

                            let end = min(start + chunk, curBest)
                            if let (c, digits) = checkChunk(
                                start: start,
                                end: end,
                                localTemplate: tPtr,
                                digestPtr: dPtr,
                                localCounter: &localCounter
                            ) {
                                state.lock.lock()
                                let c64 = UInt64(c)
                                if c64 < state.best {
                                    state.best = c64
                                    state.foundCounter = c
                                    state.foundValue = digits
                                }
                                state.lock.unlock()
                                break
                            }
                        }
                    }
                }
                counterBox.store(localCounter, at: workerIdx)
            }

            counterBox.mergeAll(into: &counter)
            if let digits = state.foundValue {
                found = (state.foundCounter, digits)
            } else {
                found = nil
            }
        }

        guard let (ctrW, digits) = found else {
            throw PorsS1Error.wotsGrindExhausted
        }

        var scratch = WotsScratch(params: params)
        var chainOut = [UInt8](repeating: 0, count: n)
        seed.withUnsafeBufferPointer { seedBuf in
            scratch.secretBuf.withUnsafeMutableBufferPointer { secBuf in
                scratch.chainBuf.withUnsafeMutableBufferPointer { chBuf in
                    scratch.digestBuf.withUnsafeMutableBufferPointer { dBuf in
                        scratch.skBuf.withUnsafeMutableBufferPointer { skBuf in
                            chainOut.withUnsafeMutableBufferPointer { outBuf in
                                let seedPtr = seedBuf.baseAddress!
                                let secPtr = secBuf.baseAddress!
                                let chPtr = chBuf.baseAddress!
                                let dPtr = dBuf.baseAddress!
                                let skPtr = skBuf.baseAddress!
                                let outPtr = outBuf.baseAddress!
                                for i in 0..<params.l {
                                    let skAdrs = context.address(.skWots, instance: instance, nodeIdx: UInt32(i))
                                    context.secret(
                                        seed: seedPtr,
                                        address: skAdrs,
                                        scratch: secPtr,
                                        digestBuf: dPtr,
                                        out: skPtr,
                                        counter: &counter
                                    )
                                    var hashAdrs = skAdrs
                                    hashAdrs.domain = .wotsHash
                                    wotsChain(
                                        context: context,
                                        address: hashAdrs,
                                        startStep: params.wotsChainStart(i),
                                        endStep: Int(digits[i]),
                                        value: skPtr,
                                        chainBuf: chPtr,
                                        digestBuf: dPtr,
                                        out: outPtr,
                                        counter: &counter
                                    )
                                    signature.append(contentsOf: UnsafeBufferPointer(start: outPtr, count: n))
                                }
                            }
                        }
                    }
                }
            }
        }
        return ctrW
    }

    static func wotsVerify(
        context: PorsS1KeyContext,
        instance: UInt32,
        root: [UInt8],
        ctrWBytes: [UInt8],
        values: UnsafePointer<UInt8>,
        counter: inout PorsS1HashCounter
    ) throws -> [UInt8] {
        let params = context.params
        let n = params.n
        let l = params.l
        let wMinus1 = params.w - 1

        var wotsDigInput = [UInt8](repeating: 0, count: PorsS1Constants.prefixLen + n + 3)
        wotsDigInput.withUnsafeMutableBufferPointer { buf in
            context.writePrefix(to: buf.baseAddress!, address: context.address(.wotsDigest, instance: instance))
        }
        for i in 0..<n { wotsDigInput[PorsS1Constants.prefixLen + i] = root[i] }
        for i in 0..<3 { wotsDigInput[PorsS1Constants.prefixLen + n + i] = ctrWBytes[i] }
        var dw = counter.hash(wotsDigInput)

        let digits: [UInt8] = try dw.withUnsafeMutableBufferPointer { buf in
            let digest = buf.baseAddress!
            applyWotsDigestMask(params: params, dw: digest)
            guard wotsDigitsSum(params: params, dw: digest) == params.s else {
                throw PorsS1Error.wrongWotsSum
            }
            guard wotsTopDigitsWithinCap(params: params, dw: digest) else {
                throw PorsS1Error.wotsTopDigitCapExceeded
            }
            return wotsExtractDigits(params: params, dw: digest)
        }
        try validateWotsShortDigits(params: params, digits: digits)

        let pkLen = PorsS1Constants.prefixLen + l * n
        var pkBuf = [UInt8](repeating: 0, count: pkLen)
        var chainBuf = [UInt8](repeating: 0, count: PorsS1Constants.prefixLen + n)
        var digestBuf = [UInt8](repeating: 0, count: 32)
        var outRoot = [UInt8](repeating: 0, count: n)

        pkBuf.withUnsafeMutableBufferPointer { pBuf in
            chainBuf.withUnsafeMutableBufferPointer { cBuf in
                digestBuf.withUnsafeMutableBufferPointer { dBuf in
                    outRoot.withUnsafeMutableBufferPointer { oBuf in
                        let pPtr = pBuf.baseAddress!
                        let cPtr = cBuf.baseAddress!
                        let dPtr = dBuf.baseAddress!
                        let oPtr = oBuf.baseAddress!

                        context.writePrefix(to: pPtr, address: context.address(.wotsPk, instance: instance))
                        for i in 0..<l {
                            let adrs = context.address(.wotsHash, instance: instance, nodeIdx: UInt32(i))
                            wotsChain(
                                context: context,
                                address: adrs,
                                startStep: Int(digits[i]),
                                endStep: wMinus1,
                                value: values.advanced(by: i * n),
                                chainBuf: cPtr,
                                digestBuf: dPtr,
                                out: pPtr.advanced(by: PorsS1Constants.prefixLen + i * n),
                                counter: &counter
                            )
                        }
                        counter.hash(pPtr, count: pkLen, into: dPtr)
                        oPtr.update(from: dPtr, count: n)
                    }
                }
            }
        }
        return outRoot
    }
}
