import SwiftUI
import MultiflowCore
import MultiflowTransport

/// Isolated experimental telemetry panel for Milestones 7–13 multipath lab.
/// Displays relay endpoint/health, authenticated session state, active physical network interfaces,
/// per-path RTT/throughput/queuing delay/loss, lab aggregate goodput (never labeled OS internet speed),
/// recovery events, session errors, repeatable benchmark metrics, and physical readiness.
/// Strictly opt-in (`disabled` by default) and explicitly separated from Phase 1 OS network telemetry.
public struct ExperimentalTransportPanel: View {
    @Bindable public var appState: MultiflowAppState

    public init(appState: MultiflowAppState) {
        self.appState = appState
    }

    private var metrics: TransportMetricsSnapshot {
        appState.experimentalTransportMetrics
    }

    private var activePhysicalSummary: String {
        let active = appState.state.interfaces.filter {
            $0.info.isUp && !$0.info.kind.isExternalUplinkCandidate == false && ($0.info.primaryIPv4Address != nil || !$0.info.addresses.filter { !$0.isLinkLocal }.isEmpty)
        }
        if active.isEmpty { return "None Detected" }
        return active.map { "\($0.info.displayName) (\($0.info.bsdName))" }.joined(separator: ", ")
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
                    // Row 1: Relay Target/Health, Auth State, Physical Uplinks, Lab Goodput
                    HStack(spacing: MultiflowTheme.Spacing.sm) {
                        statTile("Remote Relay", appState.configuredRemoteRelayLabel, MultiflowTheme.Colors.violetAccent)
                        statTile("Relay Health", metrics.relayStatus, metrics.sessionState == .active ? MultiflowTheme.Colors.healthyGreen : MultiflowTheme.Colors.cyanAccent)
                        statTile(
                            "Session Auth",
                            authDisplayText,
                            metrics.authenticationStatus == .failedAuthentication ? MultiflowTheme.Colors.criticalRed : MultiflowTheme.Colors.healthyGreen
                        )
                        statTile("Physical Uplinks", activePhysicalSummary, .primary)
                        statTile(
                            "Lab Aggregate Goodput",
                            MultiflowFormatter.formatRate(bytesPerSecond: metrics.aggregateThroughputBytesPerSecond),
                            MultiflowTheme.Colors.healthyGreen
                        )
                    }

                    // Row 2: Transient Drops, Recovered Frames, Application Loss, Reassembly Delay & Recovery
                    HStack(spacing: MultiflowTheme.Spacing.sm) {
                        statTile("Session State", metrics.sessionState.label, MultiflowTheme.Colors.cyanAccent)
                        statTile("Recovery State", metrics.recoveryState, MultiflowTheme.Colors.warningAmber)
                        statTile("Frames (Sent / Rx)", "\(metrics.totalFramesSent) / \(metrics.totalFramesReceived)", .primary)
                        statTile("Transient Drop / Recov", "\(metrics.totalFramesDropped) / \(metrics.recoveredFrames)", metrics.totalFramesDropped > 0 ? MultiflowTheme.Colors.warningAmber : .secondary)
                        statTile("App Loss / Reassembly", String(format: "%.1f%% / %.1f ms", metrics.applicationLossRatio * 100.0, metrics.reassemblyDelayMilliseconds), metrics.applicationLossRatio == 0 ? MultiflowTheme.Colors.healthyGreen : MultiflowTheme.Colors.criticalRed)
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
                                    Text(String(format: "RTT %.1fms | Queue %.1fms", path.ewmaRTTMilliseconds, path.queuingDelayMilliseconds))
                                        .font(.caption2.monospacedDigit())
                                    Text(String(format: "cwnd %d | Loss %.1f%%", path.congestionWindow, path.frameLossRatio * 100.0))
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

                    // Recovery Events & Session Errors
                    if !appState.experimentalRecoveryEvents.isEmpty || !metrics.recentErrors.isEmpty {
                        HStack(alignment: .top, spacing: MultiflowTheme.Spacing.sm) {
                            if !appState.experimentalRecoveryEvents.isEmpty {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text("Recovery & Event Log")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(MultiflowTheme.Colors.cyanAccent)
                                    ForEach(appState.experimentalRecoveryEvents.suffix(3), id: \.self) { ev in
                                        Text("• \(ev)")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                .padding(8)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
                            }

                            if !metrics.recentErrors.isEmpty {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text("Session Errors & Rejections (\(metrics.recentErrors.count))")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(MultiflowTheme.Colors.criticalRed)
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
                        }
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
                            Label("Run 7-Scenario Benchmark", systemImage: "speedometer")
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
                        Text("Repeatable Simulated Benchmark Suite (Prototype Lab Goodput — NOT system-wide internet speed)")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        ForEach(appState.experimentalBenchmarkResults) { item in
                            HStack(spacing: 8) {
                                Text(item.scenarioName)
                                    .font(.caption)
                                    .frame(width: 245, alignment: .leading)
                                Text(String(format: "mean %.1fms | p95 %.1fms", item.completionTimeMilliseconds, item.p95TransferDelayMilliseconds))
                                    .font(.caption2.monospacedDigit())
                                    .frame(width: 155, alignment: .trailing)
                                Text("med " + MultiflowFormatter.formatRate(bytesPerSecond: item.medianSimulatedThroughputBytesPerSecond))
                                    .font(.caption.weight(.semibold).monospacedDigit())
                                    .foregroundStyle(MultiflowTheme.Colors.cyanAccent)
                                    .frame(width: 110, alignment: .trailing)
                                Text(String(format: "appLoss %.1f%% | drop %.1f%% | cpu %.1fms", item.applicationLossRatio * 100.0, item.lossRatio * 100.0, item.cpuTimeMilliseconds))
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
                    Text("Disabled by default. Enable to inspect authenticated multipath framing, sluggish-path suppression scheduler metrics, Keychain-ready relay readiness, and simulated prototype goodput benchmarks without modifying OS routing.")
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
