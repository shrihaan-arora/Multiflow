import SwiftUI
import MultiflowCore

/// Focused connection-health panel summarizing RTT, jitter, packet loss, probe status,
/// metered restrictions, and explicit measurement origin across external uplinks.
public struct ConnectionHealthPanel: View {
    public let interfaces: [ManagedInterfaceState]
    public let isProbing: Bool
    public let onProbeUnmetered: () -> Void
    public let onProbeInterface: (_ bsdName: String, _ optIn: Bool) -> Void

    public init(
        interfaces: [ManagedInterfaceState],
        isProbing: Bool,
        onProbeUnmetered: @escaping () -> Void,
        onProbeInterface: @escaping (_ bsdName: String, _ optIn: Bool) -> Void
    ) {
        self.interfaces = interfaces
        self.isProbing = isProbing
        self.onProbeUnmetered = onProbeUnmetered
        self.onProbeInterface = onProbeInterface
    }

    private var primaryFocus: ManagedInterfaceState? {
        interfaces.first(where: { $0.info.isDefaultRoute })
            ?? interfaces.first(where: { $0.info.kind.isExternalUplinkCandidate && $0.health.health != .disconnected })
            ?? interfaces.first(where: { $0.info.kind.isExternalUplinkCandidate })
    }

    public var body: some View {
        MultiflowCard {
            VStack(alignment: .leading, spacing: MultiflowTheme.Spacing.sm) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Connection Health")
                            .font(.headline)
                        Text(primaryFocus.map { "\($0.info.displayName) (\($0.info.bsdName))" } ?? "No active uplink")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    Button {
                        onProbeUnmetered()
                    } label: {
                        Label(isProbing ? "Probing…" : "Probe", systemImage: "dot.radiowaves.left.and.right")
                            .font(.caption.weight(.medium))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(isProbing || primaryFocus == nil)
                    .help("Runs a lightweight TCP handshake probe on unmetered active interfaces")
                }

                if let focus = primaryFocus {
                    let probe = focus.metrics?.probe
                    let origin = probe?.origin ?? .unavailable
                    let healthColor = MultiflowTheme.Colors.healthColor(for: focus.health.health)

                    HStack(spacing: 6) {
                        StatusBadge(focus.health.health.displayLabel, color: healthColor)
                        StatusBadge(probeStatusLabel(probe?.status), color: probeStatusColor(probe?.status))
                        StatusBadge(origin.rawValue.capitalized, color: origin == .measured ? MultiflowTheme.Colors.cyanAccent : .secondary)
                        if focus.isMetered {
                            StatusBadge("Metered", color: MultiflowTheme.Colors.warningAmber, systemImage: "exclamationmark.triangle")
                        }
                    }

                    VStack(spacing: 8) {
                        metricRow(
                            title: "Latency (Avg RTT)",
                            value: MultiflowFormatter.formatMilliseconds(probe?.averageRTTMilliseconds ?? probe?.lastRTTMilliseconds),
                            indicatorColor: rttIndicatorColor(probe?.averageRTTMilliseconds ?? probe?.lastRTTMilliseconds),
                            origin: origin
                        )
                        metricRow(
                            title: "Jitter (RFC 3550)",
                            value: MultiflowFormatter.formatMilliseconds(probe?.smoothedJitterMilliseconds),
                            indicatorColor: jitterIndicatorColor(probe?.smoothedJitterMilliseconds),
                            origin: origin
                        )
                        metricRow(
                            title: "Packet Loss",
                            value: probe.map { $0.totalProbes > 0 ? String(format: "%.1f%% (%d/%d ok)", $0.packetLossPercent, $0.successfulProbes, $0.totalProbes) : "Unavailable" } ?? "Unavailable",
                            indicatorColor: lossIndicatorColor(probe),
                            origin: (probe?.totalProbes ?? 0) > 0 ? .measured : .unavailable
                        )
                    }

                    Text(focus.health.summaryText)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)

                    if focus.isMetered && focus.metrics?.probe.status == .optInRequiredForCellular {
                        Button("Run Opt-In Cellular Probe (\(focus.info.bsdName))") {
                            onProbeInterface(focus.info.bsdName, true)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                } else {
                    VStack(spacing: 6) {
                        Image(systemName: "wifi.slash")
                            .font(.title3)
                            .foregroundStyle(.secondary)
                        Text("No external uplink interfaces detected.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, minHeight: 130)
                }
            }
        }
    }

    private func metricRow(title: String, value: String, indicatorColor: Color, origin: MetricOrigin) -> some View {
        HStack {
            Circle()
                .fill(indicatorColor)
                .frame(width: 8, height: 8)
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.caption.weight(.semibold))
                .monospacedDigit()
                .foregroundStyle(origin == .unavailable ? .secondary : .primary)
        }
        .padding(.vertical, 4)
        .padding(.horizontal, 8)
        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
    }

    private func probeStatusLabel(_ status: ProbeHealthStatus?) -> String {
        guard let status else { return "Idle" }
        switch status {
        case .idle: return "Not Probed"
        case .healthy: return "Probe OK"
        case .degraded: return "Probe Degraded"
        case .unreachable: return "Unreachable"
        case .optInRequiredForCellular: return "Cellular Opt-In"
        case .failed: return "Probe Failed"
        }
    }

    private func probeStatusColor(_ status: ProbeHealthStatus?) -> Color {
        guard let status else { return .secondary }
        switch status {
        case .healthy: return MultiflowTheme.Colors.healthyGreen
        case .degraded, .optInRequiredForCellular: return MultiflowTheme.Colors.warningAmber
        case .unreachable, .failed: return MultiflowTheme.Colors.criticalRed
        case .idle: return .secondary
        }
    }

    private func rttIndicatorColor(_ rtt: Double?) -> Color {
        guard let rtt else { return .secondary.opacity(0.5) }
        if rtt <= 60 { return MultiflowTheme.Colors.healthyGreen }
        if rtt <= 150 { return MultiflowTheme.Colors.warningAmber }
        return MultiflowTheme.Colors.criticalRed
    }

    private func jitterIndicatorColor(_ jitter: Double?) -> Color {
        guard let jitter else { return .secondary.opacity(0.5) }
        if jitter <= 15 { return MultiflowTheme.Colors.healthyGreen }
        if jitter <= 40 { return MultiflowTheme.Colors.warningAmber }
        return MultiflowTheme.Colors.criticalRed
    }

    private func lossIndicatorColor(_ probe: ProbeMetrics?) -> Color {
        guard let probe, probe.totalProbes > 0 else { return .secondary.opacity(0.5) }
        if probe.packetLossPercent == 0 { return MultiflowTheme.Colors.healthyGreen }
        if probe.packetLossPercent < 15 { return MultiflowTheme.Colors.warningAmber }
        return MultiflowTheme.Colors.criticalRed
    }
}
