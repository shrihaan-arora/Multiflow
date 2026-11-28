import SwiftUI
import MultiflowCore
import MultiflowTransport

/// Isolated experimental telemetry panel for the Milestone 7 multipath proof of concept.
/// Strictly opt-in (`disabled` by default) and explicitly separated from Phase 1 OS network telemetry.
public struct ExperimentalTransportPanel: View {
    @Bindable public var appState: MultiflowAppState

    public init(appState: MultiflowAppState) {
        self.appState = appState
    }

    private var metrics: TransportMetricsSnapshot {
        appState.experimentalTransportMetrics
    }

    public var body: some View {
        MultiflowCard(highlighted: appState.isExperimentalTransportEnabled) {
            VStack(alignment: .leading, spacing: MultiflowTheme.Spacing.sm) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 8) {
                            Text("Experimental Multipath Transport PoC")
                                .font(.headline)
                            StatusBadge("Experimental • Isolated", color: MultiflowTheme.Colors.violetAccent)
                            StatusBadge(metrics.origin.displayLabel, color: MultiflowTheme.Colors.cyanAccent)
                        }
                        Text(metrics.experimentalNotice)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    Toggle("Enable Lab", isOn: Binding(
                        get: { appState.isExperimentalTransportEnabled },
                        set: { enabled in Task { await appState.setExperimentalTransportEnabled(enabled) } }
                    ))
                    .toggleStyle(.switch)
                    .controlSize(.small)
                }

                if appState.isExperimentalTransportEnabled {
                    HStack(spacing: MultiflowTheme.Spacing.md) {
                        statTile("Session State", metrics.sessionState.label, MultiflowTheme.Colors.cyanAccent)
                        statTile("Relay Status", metrics.relayStatus, MultiflowTheme.Colors.violetAccent)
                        statTile("Frames (Sent / Rx)", "\(metrics.totalFramesSent) / \(metrics.totalFramesReceived)", .primary)
                        statTile("Reordered / Buffer", "\(metrics.outOfOrderFramesReordered) / \(metrics.reassemblyBufferOccupancy)", MultiflowTheme.Colors.warningAmber)
                        statTile("Sim Aggregate Rate", MultiflowFormatter.formatRate(bytesPerSecond: metrics.aggregateThroughputBytesPerSecond), MultiflowTheme.Colors.healthyGreen)
                    }

                    if !metrics.paths.isEmpty {
                        VStack(spacing: 6) {
                            ForEach(metrics.paths) { path in
                                HStack {
                                    Text("Path \(path.pathId): \(path.label)")
                                        .font(.caption.weight(.medium))
                                        .frame(width: 150, alignment: .leading)
                                    StatusBadge(path.health.rawValue.capitalized, color: path.health == .active ? MultiflowTheme.Colors.healthyGreen : MultiflowTheme.Colors.warningAmber)
                                    Text(String(format: "RTT %.1f ms", path.ewmaRTTMilliseconds))
                                        .font(.caption.monospacedDigit())
                                    Text("Delivered: \(path.framesDelivered) (\(MultiflowFormatter.formatBytes(path.bytesDelivered)))")
                                        .font(.caption.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    Text(MultiflowFormatter.formatRate(bytesPerSecond: path.observedThroughputBytesPerSecond))
                                        .font(.caption.weight(.semibold).monospacedDigit())
                                        .foregroundStyle(MultiflowTheme.Colors.cyanAccent)
                                }
                                .padding(8)
                                .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
                            }
                        }
                    }

                    HStack(spacing: 10) {
                        Button {
                            Task { await appState.runSimulatedMultipathExperiment() }
                        } label: {
                            Label(appState.isRunningExperimentalTransfer ? "Running Transfer…" : "Run Simulated Dual-Path Transfer", systemImage: "play.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(appState.isRunningExperimentalTransfer)

                        Button {
                            Task { await appState.runSimulatedBenchmarkSuite() }
                        } label: {
                            Label("Run Comparison Benchmark", systemImage: "speedometer")
                        }
                        .buttonStyle(.bordered)
                        .disabled(appState.isRunningExperimentalTransfer)

                        Spacer()

                        if let lastMatch = appState.lastExperimentByteMatch {
                            StatusBadge(lastMatch ? "Byte-for-Byte Verified" : "Integrity Mismatch", color: lastMatch ? MultiflowTheme.Colors.healthyGreen : MultiflowTheme.Colors.criticalRed)
                        }
                    }

                    if !appState.experimentalBenchmarkResults.isEmpty {
                        Divider().opacity(0.3)
                        Text("Simulated Benchmark Comparison (NOT real internet speed)")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        ForEach(appState.experimentalBenchmarkResults) { item in
                            HStack {
                                Text(item.scenarioName)
                                    .font(.caption)
                                    .frame(width: 260, alignment: .leading)
                                Text(String(format: "%.1f ms", item.completionTimeMilliseconds))
                                    .font(.caption.monospacedDigit())
                                    .frame(width: 70, alignment: .trailing)
                                Text(MultiflowFormatter.formatRate(bytesPerSecond: item.aggregateSimulatedThroughputBytesPerSecond))
                                    .font(.caption.weight(.semibold).monospacedDigit())
                                    .foregroundStyle(MultiflowTheme.Colors.cyanAccent)
                                    .frame(width: 95, alignment: .trailing)
                                Text("Reordered: \(item.outOfOrderFramesReordered)")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                                Spacer()
                                StatusBadge(item.verifiedByteForByteMatch ? "Exact Match" : "Mismatch", color: item.verifiedByteForByteMatch ? MultiflowTheme.Colors.healthyGreen : MultiflowTheme.Colors.criticalRed)
                            }
                        }
                    }
                } else {
                    Text("Disabled by default. Enable to inspect Milestone 7 simulated multipath framing, ChaCha20-Poly1305 AEAD, sequence reordering, and local relay reassembly without affecting real network traffic.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private func statTile(_ title: String, _ value: String, _ color: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.caption.weight(.semibold).monospacedDigit())
                .foregroundStyle(color)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(8)
        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
    }
}
