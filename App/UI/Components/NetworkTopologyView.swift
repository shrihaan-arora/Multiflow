import SwiftUI
import MultiflowCore

/// Dynamic visual network topology displaying this Mac, detected uplinks,
/// primary default vs scoped routes, health, and live observed interface rates.
public struct NetworkTopologyView: View {
    public let state: MultiflowState
    public let showInBits: Bool
    public let compact: Bool

    public init(state: MultiflowState, showInBits: Bool = false, compact: Bool = true) {
        self.state = state
        self.showInBits = showInBits
        self.compact = compact
    }

    private var uplinks: [ManagedInterfaceState] {
        state.interfaces.filter { item in
            let info = item.info
            guard info.kind.isExternalUplinkCandidate else { return false }
            if info.kind == .wifi || info.kind == .iPhoneUSB || info.kind == .cellular {
                return true
            }
            return info.primaryIPv4Address != nil || info.primaryIPv6Address != nil || info.isDefaultRoute || info.hasScopedDefaultRoute
        }
    }

    public var body: some View {
        MultiflowCard {
            VStack(alignment: .leading, spacing: MultiflowTheme.Spacing.sm) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Network Topology")
                            .font(.headline)
                        Text("Live Mac interface & kernel route mapping")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    HStack(spacing: 10) {
                        legendItem("Primary Route", color: MultiflowTheme.Colors.healthyGreen, dashed: false)
                        legendItem("Scoped Route", color: MultiflowTheme.Colors.cyanAccent, dashed: true)
                    }
                }

                if uplinks.isEmpty {
                    VStack(spacing: 6) {
                        Image(systemName: "laptopcomputer.trianglebadge.exclamationmark")
                            .font(.title2)
                            .foregroundStyle(.secondary)
                        Text("MacBook • No external network uplinks active")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, minHeight: compact ? 150 : 220)
                } else {
                    HStack(spacing: 16) {
                        // Left node: MacBook Host
                        hostNode

                        // Center branches & Right uplink nodes
                        VStack(spacing: 12) {
                            ForEach(uplinks) { uplink in
                                uplinkBranchRow(uplink)
                            }
                        }
                    }
                    .padding(.vertical, 6)
                }
            }
        }
    }

    private var hostNode: some View {
        VStack(spacing: 6) {
            Image(systemName: "macbook")
                .font(.system(size: compact ? 26 : 32))
                .foregroundStyle(MultiflowTheme.Colors.cyanAccent)
                .frame(width: compact ? 52 : 64, height: compact ? 52 : 64)
                .background(MultiflowTheme.Colors.cyanAccent.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .stroke(MultiflowTheme.Colors.cyanAccent.opacity(0.35), lineWidth: 1)
                )
            Text("MacBook")
                .font(.caption.weight(.semibold))
            Text("\(state.activeExternalInterfaces.count) active")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .frame(width: 90)
    }

    private func uplinkBranchRow(_ uplink: ManagedInterfaceState) -> some View {
        let color = routeLineColor(for: uplink)
        let isDashed = !uplink.info.isDefaultRoute
        let tp = uplink.metrics?.throughput
        let isMeasured = (tp != nil && !(tp?.isBaselineOnly ?? true) && tp?.origin == .measured)

        return HStack(spacing: 10) {
            // Dynamic connector stroke
            GeometryReader { geo in
                Path { path in
                    let midY = geo.size.height / 2
                    path.move(to: CGPoint(x: 0, y: midY))
                    path.addLine(to: CGPoint(x: geo.size.width, y: midY))
                }
                .stroke(
                    color,
                    style: StrokeStyle(
                        lineWidth: uplink.info.isDefaultRoute ? 2.5 : 1.75,
                        lineCap: .round,
                        dash: isDashed ? [5, 4] : []
                    )
                )
            }
            .frame(width: compact ? 36 : 56, height: 14)

            HStack(spacing: 10) {
                Image(systemName: MultiflowFormatter.sfSymbol(for: uplink.info.kind))
                    .foregroundStyle(MultiflowTheme.Colors.healthColor(for: uplink.health.health))
                    .frame(width: 24)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(uplink.info.displayName)
                            .font(.subheadline.weight(.medium))
                        Text("(\(uplink.info.bsdName))")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Text(routeSummary(for: uplink))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                VStack(alignment: .trailing, spacing: 2) {
                    if isMeasured {
                        let rx = showInBits
                            ? MultiflowFormatter.formatBitsRate(bytesPerSecond: tp?.downloadBytesPerSecond)
                            : MultiflowFormatter.formatRate(bytesPerSecond: tp?.downloadBytesPerSecond)
                        Text("↓ \(rx)")
                            .font(.caption2.weight(.semibold).monospacedDigit())
                            .foregroundStyle(MultiflowTheme.Colors.cyanAccent)
                    } else {
                        Text("↓ —")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    StatusBadge(uplink.health.health.displayLabel, color: MultiflowTheme.Colors.healthColor(for: uplink.health.health))
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .stroke(color.opacity(0.3), lineWidth: 1)
            )
        }
    }

    private func routeLineColor(for uplink: ManagedInterfaceState) -> Color {
        if uplink.health.health == .disconnected || uplink.health.health == .unreachable {
            return MultiflowTheme.Colors.criticalRed.opacity(0.75)
        }
        if uplink.info.isDefaultRoute {
            return MultiflowTheme.Colors.healthyGreen
        }
        if uplink.info.hasScopedDefaultRoute {
            return MultiflowTheme.Colors.cyanAccent
        }
        return MultiflowTheme.Colors.warningAmber
    }

    private func routeSummary(for uplink: ManagedInterfaceState) -> String {
        if uplink.info.isDefaultRoute {
            return "Primary Default Route • GW \(uplink.info.ipv4Gateway ?? "—")"
        } else if uplink.info.hasScopedDefaultRoute {
            return "Scoped Secondary Route • GW \(uplink.info.ipv4Gateway ?? "—")"
        } else if let ip = uplink.info.primaryIPv4Address {
            return "IP \(ip) • No default route"
        }
        return "Disconnected / Unconfigured"
    }

    private func legendItem(_ label: String, color: Color, dashed: Bool) -> some View {
        HStack(spacing: 4) {
            Path { p in
                p.move(to: CGPoint(x: 0, y: 4))
                p.addLine(to: CGPoint(x: 14, y: 4))
            }
            .stroke(color, style: StrokeStyle(lineWidth: 2, dash: dashed ? [3, 2] : []))
            .frame(width: 14, height: 8)
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }
}
