// SPDX-License-Identifier: MIT
// macOS CLI runner for PORS-S1 (CryptoKit SHA-256 & Pure Swift Keccak-256).
// Research benchmark only — unaudited, test use only.

import Foundation
import PorsS1BenchCore

private func parseFlagValue(_ args: [String], _ flag: String) -> String? {
    guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
    return args[idx + 1]
}

private func die(_ message: String) -> Never {
    FileHandle.standardError.write(Data("error: \(message)\n".utf8))
    exit(1)
}

private func parsePositiveInt(_ args: [String], _ flag: String, defaultValue: Int, minimum: Int) -> Int {
    guard args.contains(flag) else { return defaultValue }
    guard let raw = parseFlagValue(args, flag), let value = Int(raw), value >= minimum else {
        die("\(flag) requires an integer >= \(minimum)")
    }
    return value
}

private func printUsage() {
    let profileOptions = (["all"] + PorsS1Params.allBenchmarkProfiles.map(\.name)).joined(separator: "|")
    let usage = """
    Usage: pors-s1-bench [bench] [options]
      --hash <both|sha256|keccak256>            Hash engine(s) (default: both)
      --profile <\(profileOptions)>
                                                Profile(s) to benchmark (default: all)
      --iterations <N>                          Measured signatures per config (default: 30)
      --warmup <W>                              Warmup signatures per config (default: 3)
      --workers <1,4|auto|N>                    Comma-separated worker counts (default: 1,<auto>)
      --json                                    Emit full Codable JSON report
      --tsv                                     Emit tab-separated summary rows
      --help                                    Show this help
    """
    print(usage)
}

let rawArgs = Array(CommandLine.arguments.dropFirst())
if rawArgs.contains("--help") || rawArgs.contains("-h") {
    printUsage()
    exit(0)
}

let args: [String]
if let first = rawArgs.first, !first.hasPrefix("-") {
    guard first == "bench" else {
        die("unknown command '\(first)' (expected 'bench')")
    }
    args = Array(rawArgs.dropFirst())
} else {
    args = rawArgs
}

let algorithms: [PorsS1HashAlgorithm] = {
    guard let raw = parseFlagValue(args, "--hash") else {
        return [.sha256, .keccak256]
    }
    if raw.lowercased() == "both" {
        return [.sha256, .keccak256]
    }
    guard let alg = PorsS1HashAlgorithm.fromCLI(raw) else {
        die("invalid --hash '\(raw)' (expected both, sha256, or keccak256)")
    }
    return [alg]
}()

let profiles: [PorsS1Params] = {
    guard let raw = parseFlagValue(args, "--profile") else {
        return PorsS1Params.allBenchmarkProfiles
    }
    if raw.lowercased() == "all" {
        return PorsS1Params.allBenchmarkProfiles
    }
    let parts = raw.split(separator: ",").map(String.init)
    var list = [PorsS1Params]()
    for part in parts {
        guard let p = PorsS1Params.fromName(part) else {
            die("unknown profile '\(part)'")
        }
        list.append(p)
    }
    return list
}()

let workerCounts: [Int]? = {
    guard let raw = parseFlagValue(args, "--workers") else { return nil }
    if raw.lowercased() == "auto" { return nil }
    let parts = raw.split(separator: ",").map(String.init)
    var list = [Int]()
    for part in parts {
        guard let w = Int(part), w >= 1 else {
            die("invalid --workers value '\(part)'")
        }
        list.append(w)
    }
    return list
}()

let iterations = parsePositiveInt(args, "--iterations", defaultValue: 30, minimum: 1)
let warmup = parsePositiveInt(args, "--warmup", defaultValue: 3, minimum: 0)
let asJson = args.contains("--json")
let asTsv = args.contains("--tsv")

do {
    let report = try PorsS1Benchmark.runSuite(
        algorithms: algorithms,
        profiles: profiles,
        workerCounts: workerCounts,
        warmupIterations: warmup,
        iterations: iterations
    )

    if asJson {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(report)
        print(String(data: data, encoding: .utf8)!)
    } else if asTsv {
        print("hash\tprofile\tworkers\tkeygen_ms\tsign_min_ms\tsign_med_ms\tsign_p95_ms\tsign_max_ms\tverify_med_ms\tsig_bytes_med\tsign_hashes_med\tthermal\tverified")
        for r in report.runs {
            print(String(
                format: "%@\t%@\t%d\t%.2f\t%.2f\t%.2f\t%.2f\t%.2f\t%.3f\t%d\t%llu\t%@->%@\t%@",
                r.algorithm,
                r.profile,
                r.workers,
                r.keyGenMs,
                r.sign.minMs,
                r.sign.medianMs,
                r.sign.p95Ms,
                r.sign.maxMs,
                r.verify.medianMs,
                r.signatureBytesMedian,
                r.signHashCallsMedian,
                r.thermalStateBefore,
                r.thermalStateAfter,
                r.allVerified ? "true" : "false"
            ))
        }
    } else {
        let peakMiB = Double(report.peakRssBytes) / (1024.0 * 1024.0)
        print("Suite:        \(report.suite)")
        print("Hardware:     \(report.cpuBrand) / \(report.hardwareModel) (\(report.architecture), \(report.activeProcessorCount) logical cores)")
        print("OS:           \(report.osVersion)")
        print("Thermal:      \(report.thermalStateStart) -> \(report.thermalStateEnd)  (Low Power Mode: \(report.isLowPowerModeEnabled ? "ON" : "off"))")
        print("Config:       warmup=\(report.warmupIterations), iterations=\(report.iterations), workers=\(report.workerCounts)")
        print(String(format: "Peak RSS:     %.2f MiB", peakMiB))
        print("")
        func pad(_ s: String, _ width: Int) -> String {
            s.count >= width ? s : s + String(repeating: " ", count: width - s.count)
        }
        print("Hash        Profile             Cores   KeyGen(ms)  Sign med(ms)  Sign p95(ms)  Sign min/max(ms)    Verify med(ms)  Sig(B)  OK")
        print(String(repeating: "-", count: 126))
        for r in report.runs {
            let line = "\(pad(r.algorithm, 11)) \(pad(r.profile, 19)) " + String(
                format: "%2dc     %9.1f    %9.2f     %9.2f     %7.2f / %-7.2f    %9.3f       %5d  %@",
                r.workers,
                r.keyGenMs,
                r.sign.medianMs,
                r.sign.p95Ms,
                r.sign.minMs,
                r.sign.maxMs,
                r.verify.medianMs,
                r.signatureBytesMedian,
                r.allVerified ? "yes" : "NO"
            )
            print(line)
        }
        print("")
        print("All verified: \(report.allVerified)")
    }

    if !report.allVerified {
        exit(2)
    }
} catch {
    die("\(error)")
}
