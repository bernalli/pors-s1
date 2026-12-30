// SPDX-License-Identifier: MIT
// Latency, thermal state, Low Power Mode, and RSS benchmark runner for PORS-S1.
// Research benchmark only — unaudited, test use only.

import Dispatch
import Foundation

#if canImport(Darwin)
import Darwin
#endif

public struct PorsS1TimingSummary: Codable, Sendable {
    public let minMs: Double
    public let medianMs: Double
    public let p95Ms: Double
    public let maxMs: Double
    public let meanMs: Double
    public let samplesMs: [Double]

    public init(samplesMs: [Double]) {
        let sorted = samplesMs.sorted()
        let count = sorted.count
        self.samplesMs = samplesMs
        self.minMs = sorted.first ?? 0
        self.maxMs = sorted.last ?? 0
        if count == 0 {
            self.medianMs = 0
            self.p95Ms = 0
            self.meanMs = 0
        } else {
            let mid = count / 2
            self.medianMs = count % 2 == 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2.0
            let p95Index = min(count - 1, max(0, Int(ceil(0.95 * Double(count))) - 1))
            self.p95Ms = sorted[p95Index]
            self.meanMs = sorted.reduce(0, +) / Double(count)
        }
    }
}

public struct PorsS1RunReport: Codable, Sendable {
    public let algorithm: String
    public let hashBackend: String
    public let profile: String
    public let paramId: UInt8
    public let n: Int
    public let xmssHeight: Int
    public let porsHeight: Int
    public let k: Int
    public let z: Int
    public let l: Int
    public let s: Int
    public let mMax: Int
    public let workers: Int
    public let warmupIterations: Int
    public let iterations: Int
    public let keyGenMs: Double
    public let keyGenWorkers: Int
    public let keyGenHashCalls: UInt64
    public let keyGenHashUnits: UInt64
    public let sign: PorsS1TimingSummary
    public let verify: PorsS1TimingSummary
    public let signHashCallsMedian: UInt64
    public let signHashUnitsMedian: UInt64
    public let verifyHashCallsMedian: UInt64
    public let verifyHashUnitsMedian: UInt64
    public let signatureBytesMin: Int
    public let signatureBytesMedian: Int
    public let signatureBytesMax: Int
    public let allVerified: Bool
    public let parallelMatchesSerial: Bool?
    public let thermalStateBefore: String
    public let thermalStateAfter: String
    public let isLowPowerModeEnabled: Bool
    public let currentRssBytes: UInt64
    public let peakRssBytes: UInt64
}

public struct PorsS1BenchmarkSuiteReport: Codable, Sendable {
    public let suite: String
    public let hardwareModel: String
    public let cpuBrand: String
    public let architecture: String
    public let osVersion: String
    public let activeProcessorCount: Int
    public let physicalMemoryBytes: UInt64
    public let thermalStateStart: String
    public let thermalStateEnd: String
    public let isLowPowerModeEnabled: Bool
    public let warmupIterations: Int
    public let iterations: Int
    public let workerCounts: [Int]
    public let currentRssBytes: UInt64
    public let peakRssBytes: UInt64
    public let allVerified: Bool
    public let timestampIso8601: String
    public let runs: [PorsS1RunReport]
}

public struct PorsS1ProgressUpdate: Sendable {
    public let completedUnits: Int
    public let totalUnits: Int
    public let phaseDescription: String
    public let lastSignMs: Double?
    public let thermalState: String
    public let isLowPowerModeEnabled: Bool
}

public enum PorsS1Benchmark {
    public static func currentThermalStateString() -> String {
        switch ProcessInfo.processInfo.thermalState {
        case .nominal: return "nominal"
        case .fair: return "fair"
        case .serious: return "serious"
        case .critical: return "critical"
        @unknown default: return "unknown"
        }
    }

    public static func isLowPowerModeEnabled() -> Bool {
        ProcessInfo.processInfo.isLowPowerModeEnabled
    }

    public static func defaultMultiCoreWorkers() -> Int {
        max(1, min(ProcessInfo.processInfo.activeProcessorCount, 6))
    }

    public static func currentAndPeakRssBytes() -> (current: UInt64, peak: UInt64) {
        #if canImport(Darwin)
        var info = mach_task_basic_info()
        var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size / MemoryLayout<natural_t>.size)
        let status = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), intPtr, &count)
            }
        }
        guard status == KERN_SUCCESS else { return (0, 0) }
        return (info.resident_size, info.resident_size_max)
        #else
        return (0, 0)
        #endif
    }

    private static func sysctlString(_ name: String) -> String {
        #if canImport(Darwin)
        var size: Int = 0
        guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return "unknown" }
        var buf = [UInt8](repeating: 0, count: size)
        guard sysctlbyname(name, &buf, &size, nil, 0) == 0 else { return "unknown" }
        return String(decoding: buf.prefix(while: { $0 != 0 }), as: UTF8.self)
        #else
        return "unknown"
        #endif
    }

    @inline(__always)
    private static func monotonicMs(since start: UInt64) -> Double {
        let elapsedNs = DispatchTime.now().uptimeNanoseconds - start
        return Double(elapsedNs) / 1_000_000.0
    }

    private static func medianUInt64(_ values: [UInt64]) -> UInt64 {
        guard !values.isEmpty else { return 0 }
        let sorted = values.sorted()
        let mid = sorted.count / 2
        if sorted.count % 2 == 1 {
            return sorted[mid]
        }
        return (sorted[mid - 1] / 2) + (sorted[mid] / 2) + ((sorted[mid - 1] % 2 + sorted[mid] % 2) / 2)
    }

    private static func medianInt(_ values: [Int]) -> Int {
        guard !values.isEmpty else { return 0 }
        let sorted = values.sorted()
        let mid = sorted.count / 2
        return sorted.count % 2 == 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2
    }

    private static func makeCall(nonce: UInt32) -> PorsS1Call {
        PorsS1Call(
            chainId: 1,
            account: [UInt8](repeating: 0x22, count: 20),
            nonce: nonce,
            validUntil: 1_800_003_600,
            to: [UInt8](repeating: 0x33, count: 20),
            value: PorsS1UInt128(hi: 0x1122_3344_5566_7788, lo: 0x99aa_bbcc_ddee_ff00),
            data: [0xde, 0xad, 0x00, 0xbe, 0xef, 0x01]
        )
    }

    public static func runSuite(
        algorithms: [PorsS1HashAlgorithm] = [.sha256, .keccak256],
        profiles: [PorsS1Params] = PorsS1Params.allBenchmarkProfiles,
        workerCounts: [Int]? = nil,
        warmupIterations: Int = 3,
        iterations: Int = 30,
        onProgress: (@Sendable (PorsS1ProgressUpdate) -> Void)? = nil
    ) throws -> PorsS1BenchmarkSuiteReport {
        let warmup = max(0, warmupIterations)
        let measured = max(1, iterations)
        let resolvedWorkers: [Int] = {
            if let wc = workerCounts, !wc.isEmpty {
                var unique = [Int]()
                for w in wc {
                    let clamped = max(1, w)
                    if !unique.contains(clamped) { unique.append(clamped) }
                }
                return unique
            }
            let multi = defaultMultiCoreWorkers()
            return multi > 1 ? [1, multi] : [1]
        }()

        let keyGenWorkers = resolvedWorkers.max() ?? 1
        let thermalStart = currentThermalStateString()

        let signingSeed: [UInt8] = (0..<32).map { UInt8(truncatingIfNeeded: 0x51 &+ 3 &* $0) }
        let factory = [UInt8](repeating: 0x11, count: 20)
        let birthSalt = [UInt8](repeating: 0x42, count: 32)
        let baseNonce: UInt32 = 0x0102_0304

        let totalUnits = algorithms.count * profiles.count * resolvedWorkers.count * (warmup + measured)
        var completedUnits = 0
        var runs = [PorsS1RunReport]()
        var overallVerified = true

        for algorithm in algorithms {
            let publicSeed = PorsS1.deriveP(algorithm: algorithm, factory: factory, birthSalt: birthSalt)

            for profile in profiles {
                onProgress?(PorsS1ProgressUpdate(
                    completedUnits: completedUnits,
                    totalUnits: totalUnits,
                    phaseDescription: "\(algorithm.displayName) · \(profile.name) · KeyGen (\(keyGenWorkers)c)...",
                    lastSignMs: nil,
                    thermalState: currentThermalStateString(),
                    isLowPowerModeEnabled: isLowPowerModeEnabled()
                ))

                var kgCounter = PorsS1HashCounter(algorithm: algorithm)
                let kgStart = DispatchTime.now().uptimeNanoseconds
                let keypair = PorsS1.keygen(
                    params: profile,
                    algorithm: algorithm,
                    seed: signingSeed,
                    p: publicSeed,
                    keyTag: 4,
                    workers: keyGenWorkers,
                    counter: &kgCounter
                )
                let kgMs = monotonicMs(since: kgStart)

                var referenceFirstSig: [UInt8]?

                for workers in resolvedWorkers {
                    let thermalBefore = currentThermalStateString()

                    // Warmup iterations (excluded from timing summary)
                    for wIdx in 0..<warmup {
                        let call = makeCall(nonce: baseNonce &+ UInt32(10_000 + wIdx))
                        var sCounter = PorsS1HashCounter(algorithm: algorithm)
                        let sig = try PorsS1.signCall(
                            keypair: keypair,
                            call: call,
                            workers: workers,
                            counter: &sCounter
                        )
                        var vCounter = PorsS1HashCounter(algorithm: algorithm)
                        try PorsS1.verifyCall(
                            publicKey: keypair.publicKey,
                            call: call,
                            signature: sig,
                            counter: &vCounter
                        )
                        completedUnits += 1
                        onProgress?(PorsS1ProgressUpdate(
                            completedUnits: completedUnits,
                            totalUnits: totalUnits,
                            phaseDescription: "\(algorithm.displayName) · \(profile.name) · \(workers)c · warmup \(wIdx + 1)/\(warmup)",
                            lastSignMs: nil,
                            thermalState: currentThermalStateString(),
                            isLowPowerModeEnabled: isLowPowerModeEnabled()
                        ))
                    }

                    var signSamples = [Double]()
                    var verifySamples = [Double]()
                    var signCalls = [UInt64]()
                    var signUnits = [UInt64]()
                    var verifyCalls = [UInt64]()
                    var verifyUnits = [UInt64]()
                    var sigBytes = [Int]()
                    signSamples.reserveCapacity(measured)
                    verifySamples.reserveCapacity(measured)

                    var runVerified = true
                    var parallelMatchesSerial: Bool?

                    for idx in 0..<measured {
                        let call = makeCall(nonce: baseNonce &+ UInt32(idx))

                        var sCounter = PorsS1HashCounter(algorithm: algorithm)
                        let sStart = DispatchTime.now().uptimeNanoseconds
                        let sig = try PorsS1.signCall(
                            keypair: keypair,
                            call: call,
                            workers: workers,
                            counter: &sCounter
                        )
                        let sMs = monotonicMs(since: sStart)
                        signSamples.append(sMs)
                        signCalls.append(sCounter.calls)
                        signUnits.append(sCounter.units)
                        sigBytes.append(sig.count)

                        if idx == 0 {
                            if let ref = referenceFirstSig {
                                parallelMatchesSerial = (sig == ref)
                            } else {
                                referenceFirstSig = sig
                            }
                        }

                        var vCounter = PorsS1HashCounter(algorithm: algorithm)
                        let vStart = DispatchTime.now().uptimeNanoseconds
                        do {
                            try PorsS1.verifyCall(
                                publicKey: keypair.publicKey,
                                call: call,
                                signature: sig,
                                counter: &vCounter
                            )
                        } catch {
                            runVerified = false
                        }
                        let vMs = monotonicMs(since: vStart)
                        verifySamples.append(vMs)
                        verifyCalls.append(vCounter.calls)
                        verifyUnits.append(vCounter.units)

                        completedUnits += 1
                        onProgress?(PorsS1ProgressUpdate(
                            completedUnits: completedUnits,
                            totalUnits: totalUnits,
                            phaseDescription: "\(algorithm.displayName) · \(profile.name) · \(workers)c · \(idx + 1)/\(measured)",
                            lastSignMs: sMs,
                            thermalState: currentThermalStateString(),
                            isLowPowerModeEnabled: isLowPowerModeEnabled()
                        ))
                    }

                    if parallelMatchesSerial == false {
                        runVerified = false
                    }
                    overallVerified = overallVerified && runVerified

                    let rss = currentAndPeakRssBytes()
                    let thermalAfter = currentThermalStateString()

                    runs.append(PorsS1RunReport(
                        algorithm: algorithm.displayName,
                        hashBackend: algorithm.backendDescription,
                        profile: profile.name,
                        paramId: profile.id,
                        n: profile.n,
                        xmssHeight: profile.xmssHeight,
                        porsHeight: profile.porsHeight,
                        k: profile.k,
                        z: profile.z,
                        l: profile.l,
                        s: profile.s,
                        mMax: profile.mMax,
                        workers: workers,
                        warmupIterations: warmup,
                        iterations: measured,
                        keyGenMs: kgMs,
                        keyGenWorkers: keyGenWorkers,
                        keyGenHashCalls: kgCounter.calls,
                        keyGenHashUnits: kgCounter.units,
                        sign: PorsS1TimingSummary(samplesMs: signSamples),
                        verify: PorsS1TimingSummary(samplesMs: verifySamples),
                        signHashCallsMedian: medianUInt64(signCalls),
                        signHashUnitsMedian: medianUInt64(signUnits),
                        verifyHashCallsMedian: medianUInt64(verifyCalls),
                        verifyHashUnitsMedian: medianUInt64(verifyUnits),
                        signatureBytesMin: sigBytes.min() ?? 0,
                        signatureBytesMedian: medianInt(sigBytes),
                        signatureBytesMax: sigBytes.max() ?? 0,
                        allVerified: runVerified,
                        parallelMatchesSerial: parallelMatchesSerial,
                        thermalStateBefore: thermalBefore,
                        thermalStateAfter: thermalAfter,
                        isLowPowerModeEnabled: isLowPowerModeEnabled(),
                        currentRssBytes: rss.current,
                        peakRssBytes: rss.peak
                    ))
                }
            }
        }

        let rss = currentAndPeakRssBytes()
        #if arch(arm64)
        let arch = "arm64"
        #elseif arch(x86_64)
        let arch = "x86_64"
        #else
        let arch = "unknown"
        #endif

        let hwModel: String = {
            let model = sysctlString("hw.model")
            if model != "unknown" { return model }
            return sysctlString("hw.machine")
        }()

        let cpuBrand: String = {
            let brand = sysctlString("machdep.cpu.brand_string")
            if brand != "unknown" { return brand }
            return hwModel
        }()

        let formatter = ISO8601DateFormatter()
        return PorsS1BenchmarkSuiteReport(
            suite: "PORS-S1",
            hardwareModel: hwModel,
            cpuBrand: cpuBrand,
            architecture: arch,
            osVersion: ProcessInfo.processInfo.operatingSystemVersionString,
            activeProcessorCount: ProcessInfo.processInfo.activeProcessorCount,
            physicalMemoryBytes: ProcessInfo.processInfo.physicalMemory,
            thermalStateStart: thermalStart,
            thermalStateEnd: currentThermalStateString(),
            isLowPowerModeEnabled: isLowPowerModeEnabled(),
            warmupIterations: warmup,
            iterations: measured,
            workerCounts: resolvedWorkers,
            currentRssBytes: rss.current,
            peakRssBytes: rss.peak,
            allVerified: overallVerified,
            timestampIso8601: formatter.string(from: Date()),
            runs: runs
        )
    }
}
