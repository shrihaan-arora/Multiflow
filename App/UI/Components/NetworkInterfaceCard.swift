import SwiftUI
import MultiflowCore

/// Interactive expandable card displaying a dynamically discovered network interface.
public struct NetworkInterfaceCard: View {
    public let item: ManagedInterfaceState
    public let showInBits: Bool
    public let isProbing: Bool
    public let onRunProbe: (_ explicitOptIn: Bool) -> Void

    @State private var isExpanded: Bool = false

    public init(
        item: ManagedInterfaceState,
        showInBits: Bool = false,
        isProbing: Bool = false,
        onRunProbe: @escaping (_ explicitOptIn: Bool) -> Void
    ) {
        self.item = item
        self.showInBits = showInBits
        self.isProbing = isProbing
        self.onRunProbe = onRunProbe
    }

    private var healthColor: Color {
        MultiflowTheme.Colors.healthColor(for: item.health.health)
    }

    private var tp: ThroughputMeasurement? { item.metrics?.throughput }
    private var probe: ProbeMetrics? { item.metrics?.probe }

    public var body: some View {
        MultiflowCard(highlighted: item.info.isDefaultRoute, padding: MultiflowTheme.Spacing.sm, enableHover: true) {
            VStack(alignment: .leading, spacing: 10) {
                Button {
                    withAnimation(.easeInOut(duration: 0.18)) {
                        isExpanded.toggle()
                    }
                } label: {
                    headerRow
                }
                .buttonStyle(.plain)

                // Compact live throughput & latency strip
                HStack(spacing: MultiflowTheme.Spacing.md) {
                    compactStat(
                        label: "Down",
                        value: formattedRate(tp?.downloadBytesPerSecond),
                        color: MultiflowTheme.Colors.cyanAccent
                    )
                    compactStat(
                        label: "Up",
                        value: formattedRate(tp?.uploadBytesPerSecond),
                        color: MultiflowTheme.Colors.violetAccent
                    )
                    compactStat(
                        label: "RTT",
                        value: MultiflowFormatter.formatMilliseconds(probe?.averageRTTMilliseconds ?? probe?.lastRTTMilliseconds),
                        color: .primary
                    )
                    compactStat(
                        label: "Loss",
                        value: (probe?.totalProbes ?? 0) > 0 ? String(format: "%.0f%%", probe?.packetLossPercent ?? 0) : "—",
                        color: .primary
                    )

                    Spacer()

                    StatusBadge(item.health.health.displayLabel, color: healthColor)
                }

                if isExpanded {
                    Divider()
                        .opacity(0.4)
                    expandedDetails
                        .transition(.opacity.combined(with: .move(edge: .top)))
                }
            }
        }
    }

    private var headerRow: some View {
        HStack(spacing: 10) {
            Image(systemName: MultiflowFormatter.sfSymbol(for: item.info.kind))
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(healthColor)
                .frame(width: 34, height: 34)
                .background(healthColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(item.info.displayName)
                        .font(.headline)
                    Text(item.info.bsdName)
                        .font(.caption.monospaced())
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Color.primary.opacity(0.08), in: RoundedRectangle(cornerRadius: 4))
                }
                Text("\(item.info.kind.displayLabel) • \(item.info.primaryIPv4Address ?? item.info.primaryIPv6Address ?? "No IP Assigned")")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            HStack(spacing: 6) {
                if item.info.isDefaultRoute {
                    StatusBadge("Default Route", color: MultiflowTheme.Colors.healthyGreen)
                } else if item.info.hasScopedDefaultRoute {
                    StatusBadge("Scoped Route", color: MultiflowTheme.Colors.cyanAccent)
                }
                if item.isMetered {
                    StatusBadge("Metered", color: MultiflowTheme.Colors.warningAmber)
                }
                Image(systemName: isExpanded ? "chevron.up" : "chevron.down")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
        }
        .contentShape(Rectangle())
    }

    private var expandedDetails: some View {
        VStack(alignment: .leading, spacing: 8) {
            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
                GridRow {
                    detailField("Status", item.info.status.rawValue.uppercased())
                    detailField("IPv4", item.info.primaryIPv4Address ?? "Unavailable")
                    detailField("IPv4 Gateway", item.info.ipv4Gateway ?? "Unavailable")
                }
                GridRow {
                    detailField("IPv6", item.info.primaryIPv6Address ?? "Unavailable")
                    detailField("DNS", item.info.dnsServers.isEmpty ? "Unavailable" : item.info.dnsServers.prefix(2).joined(separator: ", "))
                    detailField("MTU / Link", "\(item.info.mtu.map(String.init) ?? "—") • \(MultiflowFormatter.formatNominalLinkSpeed(item.info.nominalSpeedBitsPerSecond))")
                }
                if let wifi = item.info.wifiDetails {
                    GridRow {
                        detailField("SSID", wifi.ssid ?? "Redacted (Location Off)")
                        detailField("Wi-Fi PHY", wifi.transmitRateMbps.map { String(format: "%.0f Mbps", $0) } ?? "Unavailable")
                        detailField("RSSI", wifi.rssiDbm.map { "\($0) dBm" } ?? "Unavailable")
                    }
                }
                if let tp {
                    GridRow {
                        detailField("Total Rx", MultiflowFormatter.formatBytes(tp.totalBytesReceived))
                        detailField("Total Tx", MultiflowFormatter.formatBytes(tp.totalBytesSent))
                        detailField("Errors (In/Out)", "\(tp.inputErrors) / \(tp.outputErrors)")
                    }
                }
            }

            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Assessment: \(item.health.summaryText)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Text("Probe State: \(probeSummaryText)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if item.info.kind.isExternalUplinkCandidate && item.info.status == .up {
                    Button(item.isMetered ? "Probe (Opt-In)" : "Probe Link") {
                        onRunProbe(item.isMetered)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(isProbing)
                }
            }
        }
        .padding(.top, 2)
    }

    private func compactStat(label: String, value: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.caption.weight(.semibold))
                .monospacedDigit()
                .foregroundStyle(color)
        }
    }

    private func detailField(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.caption.monospaced())
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var probeSummaryText: String {
        guard let probe else { return "Unavailable" }
        switch probe.status {
        case .idle: return "Idle (unprobed)"
        case .healthy: return "Healthy (\(probe.successfulProbes)/\(probe.totalProbes), jitter \(MultiflowFormatter.formatMilliseconds(probe.smoothedJitterMilliseconds)))"
        case .degraded: return "Degraded (\(String(format: "%.1f%%", probe.packetLossPercent)) loss)"
        case .unreachable: return "Unreachable"
        case .optInRequiredForCellular: return "Blocked until cellular probe opt-in"
        case .failed(let msg): return "Failed: \(msg)"
        }
    }

    private func formattedRate(_ bytesPerSec: Double?) -> String {
        guard let tp, !tp.isBaselineOnly, tp.origin == .measured else { return "—" }
        return showInBits
            ? MultiflowFormatter.formatBitsRate(bytesPerSecond: bytesPerSec)
            : MultiflowFormatter.formatRate(bytesPerSecond: bytesPerSec)
    }
}
