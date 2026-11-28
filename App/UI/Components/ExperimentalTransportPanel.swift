import SwiftUI
import MultiflowCore
import MultiflowTransport

/// Isolated experimental telemetry panel for Milestones 7–10 multipath proof of concept.
/// Displays relay connection status, session authentication, active paths, per-path & aggregate
/// lab throughput, packet loss, reordering/reassembly telemetry, recovery state, and transport errors.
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
                            Text("Experimental Multipath Transport Lab")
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
                    // Row 1: Connection, Authentication, Recovery & Aggregate Rate
                    HStack(spacing: MultiflowTheme.Spacing.sm) {
                        statTile("Session State", metrics.sessionState.label, MultiflowTheme.Colors.cyanAccent)
                        statTile("Relay Status", metrics.relayStatus, MultiflowTheme.Colors.violetAccent)
                        statTile(
                            "Session Auth",
                            authDisplayText,
                            metrics.authenticationStatus == .failedAuthentication ? MultiflowTheme.Colors.criticalRed : MultiflowTheme.Colors.healthyGreen
                        )
                        statTile("Recovery State", metrics.recoveryState, MultiflowTheme.Colors.warningAmber)
                        statTile(
                            "Lab Aggregate Rate",
                            MultiflowFormatter.formatRate(bytesPerSecond: metrics.aggregateThroughputBytesPerSecond),
                            MultiflowTheme.Colors.healthyGreen
                        )
                    }

                    // Row 2: Loss, Reordering, Reassembly Delay & Replay Defense
                    HStack(spacing: MultiflowTheme.Spacing.sm) {
                        statTile("Frames (Sent / Rx)", "\(metrics.totalFramesSent) / \(metrics.totalFramesReceived)", .primary)
                        statTile("Dropped / Replay Rej", "\(metrics.totalFramesDropped) / \(metrics.replayFramesRejected)", metrics.totalFramesDropped > 0 ? MultiflowTheme.Colors.warningAmber : .secondary)
                        statTile("Reordered / Dups", "\(metrics.outOfOrderFramesReordered) / \(metrics.duplicateFramesDropped)", MultiflowTheme.Colors.cyanAccent)
                        statTile("Reassembly Buf / Delay", String(format: "%d / %.1f ms", metrics.reassemblyBufferOccupancy, metrics.reassemblyDelayMilliseconds), MultiflowTheme.Colors.violetAccent)
                    }

                    // Active Transport Paths Breakdown
                    if !metrics.paths.isEmpty {
                        VStack(spacing: 6) {
                            ForEach(metrics.paths) { path in
                                HStack(spacing: 8) {
                                    Text("Path \(path.pathId): \(path.label)")
                                        .font(.caption.weight(.medium))
                                        .frame(width: 135, alignment: .leading)
                                    StatusBadge(
                                        path.health.rawValue.capitalized,
                                        color: path.health == .active ? MultiflowTheme.Colors.healthyGreen : MultiflowTheme.Colors.warningAmber
                                    )
                                    Text(String(format: "RTT %.1fms (Q %.1fms)", path.ewmaRTTMilliseconds, path.queuingDelayMilliseconds))
                                        .font(.caption2.monospacedDigit())
                                    Text("cwnd \(path.congestionWindow) | Loss \(path.framesDropped)")
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    Text("\(path.framesDelivered) pkts • " + MultiflowFormatter.formatRate(bytesPerSecond: path.observedThroughputBytesPerSecond))
                                        .font(.caption.weight(.semibold).monospacedDigit())
                                        .foregroundStyle(MultiflowTheme.Colors.cyanAccent)
                                }
                                .padding(8)
                                .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
                            }
                        }
                    }

                    // Transport & Security Errors
                    if !metrics.recentErrors.isEmpty {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("Transport Errors & Rejections (\(metrics.recentErrors.count))")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(MultiflowTheme.Colors.warningAmber)
                            ForEach(metrics.recentErrors.suffix(3), id: \.self) { err in
                                Text("• \(err)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(MultiflowTheme.Colors.criticalRed.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
                    }

                    // Actions
                    HStack(spacing: 10) {
                        Button {
                            Task { await appState.runSimulatedMultipathExperiment() }
                        } label: {
                            Label(appState.isRunningExperimentalTransfer ? "Running Transfer…" : "Run Authenticated Dual-Path Lab", systemImage: "play.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(appState.isRunningExperimentalTransfer)

                        Button {
                            Task { await appState.runSimulatedBenchmarkSuite() }
                        } label: {
                            Label("Simulated Benchmark", systemImage: "speedometer")
                        }
                        .buttonStyle(.bordered)
                        .disabled(appState.isRunningExperimentalTransfer)

                        Button {
                            Task { await appState.runMultipathValidationReadinessCheck() }
                        } label: {
                            Label("Check Physical Readiness", systemImage: "checkmark.shield")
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

                    if let report = appState.experimentalMultipathReport {
                        Divider().opacity(0.3)
                        Text("Physical Multipath Readiness (Wi-Fi: \(report.wifiInterfaceBSD ?? "None") | USB: \(report.usbTetherInterfaceBSD ?? "None"))")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        ForEach(report.scenarios) { item in
                            HStack {
                                StatusBadge(item.status.rawValue, color: item.status == .pass ? MultiflowTheme.Colors.healthyGreen : MultiflowTheme.Colors.warningAmber)
                                Text(item.scenarioName)
                                    .font(.caption)
                                Spacer()
                                Text(item.notes)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                    }
                } else {
                    Text("Disabled by default. Enable to inspect Milestone 7–10 authenticated multipath framing (Ed25519 + X25519 + ChaCha20-Poly1305), unequal-path congestion scheduling, replay defense, and physical relay readiness without modifying OS routing.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private var authDisplayText: String {
        if let fp = metrics.relayIdentityFingerprint {
            return "\(metrics.authenticationStatus.label) • \(fp)"
        }
        return metrics.authenticationStatus.label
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
