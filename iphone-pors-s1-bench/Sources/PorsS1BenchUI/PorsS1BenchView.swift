// SPDX-License-Identifier: MIT
// Drop-in SwiftUI benchmark view for PORS-S1 on iOS and macOS.
// Pair with PorsS1BenchCore (via the PorsS1BenchUI SwiftPM product).
// Zero third-party dependencies.

#if canImport(SwiftUI)
import Foundation
import PorsS1BenchCore
import SwiftUI

#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

@MainActor
final class PorsS1IdleTimerController {
    private let setDisabled: @MainActor (Bool) -> Void
    private(set) var isHoldingAssertion = false

    init(setDisabled: @escaping @MainActor (Bool) -> Void = PorsS1IdleTimerController.systemSetDisabled) {
        self.setDisabled = setDisabled
    }

    static func systemSetDisabled(_ disabled: Bool) {
        #if canImport(UIKit)
        UIApplication.shared.isIdleTimerDisabled = disabled
        #endif
    }

    func beginBenchmark() {
        isHoldingAssertion = true
        setDisabled(true)
    }

    func endBenchmark() {
        guard isHoldingAssertion else { return }
        isHoldingAssertion = false
        setDisabled(false)
    }

    func handleDisappear() {
        endBenchmark()
    }
}

@MainActor
enum PorsS1BenchLifecycle {
    static func execute<T: Sendable>(
        idleTimer: PorsS1IdleTimerController,
        work: @escaping @Sendable () throws -> T,
        onComplete: @escaping @MainActor (Result<T, Error>) -> Void
    ) -> Task<Void, Never> {
        idleTimer.beginBenchmark()
        return Task.detached(priority: .userInitiated) {
            let result = Result { try work() }
            await MainActor.run {
                defer {
                    idleTimer.endBenchmark()
                }
                onComplete(result)
            }
        }
    }
}

@MainActor
public struct PorsS1BenchView: View {
    private enum HashSelection: String, CaseIterable, Identifiable {
        case both = "Both"
        case sha256 = "SHA-256"
        case keccak256 = "Keccak-256"

        var id: String { rawValue }

        var algorithms: [PorsS1HashAlgorithm] {
            switch self {
            case .both: return [.sha256, .keccak256]
            case .sha256: return [.sha256]
            case .keccak256: return [.keccak256]
            }
        }
    }

    private enum ProfileSelection: String, CaseIterable, Identifiable {
        case all = "All 5 Profiles"
        case s1_20_160 = "S1-20-160"
        case s1_20_160_stark = "S1-20-160-STARK"
        case s1_20_160_balanced = "S1-20-160-BALANCED"
        case s1_16_128 = "S1-16-128"
        case s1_20_160_v2 = "S1-20-160-V2"

        var id: String { rawValue }

        var profiles: [PorsS1Params] {
            switch self {
            case .all: return PorsS1Params.allBenchmarkProfiles
            case .s1_20_160: return [.s1_20_160]
            case .s1_20_160_stark: return [.s1_20_160_stark]
            case .s1_20_160_balanced: return [.s1_20_160_balanced]
            case .s1_16_128: return [.s1_16_128]
            case .s1_20_160_v2: return [.s1_20_160_v2]
            }
        }
    }

    @State private var hashSelection: HashSelection = .both
    @State private var profileSelection: ProfileSelection = .all
    @State private var iterations: Int = 30
    @State private var warmupIterations: Int = 3
    @State private var isRunning = false
    @State private var completed = 0
    @State private var total = 1
    @State private var lastSignMs: Double?
    @State private var thermalState = PorsS1Benchmark.currentThermalStateString()
    @State private var lowPowerMode = PorsS1Benchmark.isLowPowerModeEnabled()
    @State private var statusText = "Ready — CryptoKit SHA-256 & Pure Swift Keccak-256"
    @State private var jsonOutput = ""
    @State private var copied = false
    @State private var idleTimer = PorsS1IdleTimerController()

    public init() {}

    public var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                Text("PORS-S1")
                    .font(.title2.bold())
                Text("CryptoKit ARMv8 SHA-256 & Pure Swift Keccak-256 · 1c & multi-core")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)

                HStack(spacing: 12) {
                    Label("Thermal: \(thermalState)", systemImage: "thermometer.medium")
                    Label("Low Power: \(lowPowerMode ? "ON" : "off")", systemImage: "battery.50")
                }
                .font(.caption.monospaced())
                .foregroundStyle(thermalState == "nominal" && !lowPowerMode ? Color.secondary : Color.orange)

                Picker("Hash", selection: $hashSelection) {
                    ForEach(HashSelection.allCases) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .disabled(isRunning)

                HStack {
                    Picker("Profile", selection: $profileSelection) {
                        ForEach(ProfileSelection.allCases) { item in
                            Text(item.rawValue).tag(item)
                        }
                    }
                    .disabled(isRunning)

                    Spacer()

                    Picker("N", selection: $iterations) {
                        Text("N=10").tag(10)
                        Text("N=30").tag(30)
                        Text("N=50").tag(50)
                    }
                    .disabled(isRunning)

                    Picker("Warmup", selection: $warmupIterations) {
                        Text("W=0").tag(0)
                        Text("W=3").tag(3)
                        Text("W=5").tag(5)
                    }
                    .disabled(isRunning)
                }
                .font(.caption)

                Button {
                    runBenchmark()
                } label: {
                    Text(isRunning ? "Running \(completed)/\(total)..." : "Run PORS-S1 Benchmark (N=\(iterations), W=\(warmupIterations))")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 8)
                }
                .buttonStyle(.borderedProminent)
                .disabled(isRunning)

                if isRunning {
                    ProgressView(value: Double(completed), total: Double(max(1, total)))
                }

                Text(statusText)
                    .font(.callout.monospaced())
                    .multilineTextAlignment(.center)

                if let lastSignMs {
                    Text(String(format: "Last signature: %.2f ms", lastSignMs))
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }

                if !jsonOutput.isEmpty {
                    ScrollView {
                        Text(jsonOutput)
                            .font(.caption2.monospaced())
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(8)
                    }
                    .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 8))

                    Button(copied ? "Copied!" : "Copy JSON Results") {
                        copyToClipboard(jsonOutput)
                        copied = true
                    }
                    .buttonStyle(.bordered)
                }

                Spacer(minLength: 0)
            }
            .padding()
            .navigationTitle("PORS-S1 Bench")
        }
        .onDisappear {
            idleTimer.handleDisappear()
        }
    }

    private func copyToClipboard(_ text: String) {
        #if canImport(UIKit)
        UIPasteboard.general.string = text
        #elseif canImport(AppKit)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #endif
    }

    private func runBenchmark() {
        let selectedAlgorithms = hashSelection.algorithms
        let selectedProfiles = profileSelection.profiles
        let selectedIterations = iterations
        let selectedWarmup = warmupIterations

        isRunning = true
        copied = false
        completed = 0
        total = max(1, selectedAlgorithms.count * selectedProfiles.count * 2 * (selectedWarmup + selectedIterations))
        lastSignMs = nil
        jsonOutput = ""
        thermalState = PorsS1Benchmark.currentThermalStateString()
        lowPowerMode = PorsS1Benchmark.isLowPowerModeEnabled()
        statusText = "Starting keygen & \(selectedIterations) measured signatures per config..."

        _ = PorsS1BenchLifecycle.execute(idleTimer: idleTimer) {
            let report = try PorsS1Benchmark.runSuite(
                algorithms: selectedAlgorithms,
                profiles: selectedProfiles,
                warmupIterations: selectedWarmup,
                iterations: selectedIterations
            ) { update in
                Task { @MainActor in
                    self.completed = update.completedUnits
                    self.total = update.totalUnits
                    self.statusText = update.phaseDescription
                    if let ms = update.lastSignMs {
                        self.lastSignMs = ms
                    }
                    self.thermalState = update.thermalState
                    self.lowPowerMode = update.isLowPowerModeEnabled
                }
            }

            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            let data = try encoder.encode(report)
            let text = String(data: data, encoding: .utf8) ?? "{}"
            let peakMiB = Double(report.peakRssBytes) / (1024.0 * 1024.0)
            let summary = String(
                format: "Done (%d runs) · thermal=%@->%@ · peak RSS %.1f MiB · ok=%@",
                report.runs.count,
                report.thermalStateStart,
                report.thermalStateEnd,
                peakMiB,
                report.allVerified ? "true" : "false"
            )
            return (report, text, summary)
        } onComplete: { result in
            defer {
                self.isRunning = false
            }

            switch result {
            case .success(let (report, text, summary)):
                self.jsonOutput = text
                self.statusText = summary
                self.thermalState = report.thermalStateEnd
                self.lowPowerMode = report.isLowPowerModeEnabled
            case .failure(let error):
                self.statusText = "Error: \(error)"
            }
        }
    }
}
#endif
