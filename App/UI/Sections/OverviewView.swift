import SwiftUI
import MultiflowCore

/// Primary Overview dashboard combining top KPI cards, live traffic & health,
/// interactive interface cards, analytical scheduling, topology, and timeline summary.
public struct OverviewView: View {
    @Bindable public var appState: MultiflowAppState

    public init(appState: MultiflowAppState) {
        self.appState = appState
    }

    private var activeExternalCount: Int {
        appState.state.activeExternalInterfaces.count
    }

    private var preferredLabel: String {
        if let preferredBSD = appState.state.scheduleReport.preferredInterfaceBSD,
           let match = appState.state.interfaces.first(where: { $0.info.bsdName == preferredBSD }) {
            return "\(match.info.displayName) (\(preferredBSD))"
        }
        if appState.state.scheduleReport.outcome == .cellularPermissionRequired {
            return "Needs Cellular Permission"
        }
        return "None"
    }

    private var observedExternalDownloadRate: Double? {
        guard appState.hasMeasuredThroughput else { return nil }
        return appState.state.interfaces
            .filter { $0.info.kind.isExternalUplinkCandidate }
            .reduce(0.0) { $0 + ($1.metrics?.throughput?.downloadBytesPerSecond ?? 0.0) }
    }

    private var observedExternalUploadRate: Double? {
        guard appState.hasMeasuredThroughput else { return nil }
        return appState.state.interfaces
            .filter { $0.info.kind.isExternalUplinkCandidate }
            .reduce(0.0) { $0 + ($1.metrics?.throughput?.uploadBytesPerSecond ?? 0.0) }
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: MultiflowTheme.Spacing.md) {
                if let banner = appState.statusBannerMessage {
                    MultiflowCard(padding: MultiflowTheme.Spacing.sm) {
                        HStack {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(MultiflowTheme.Colors.warningAmber)
                            Text(banner)
                                .font(.caption)
                            Spacer()
                        }
                    }
                }

                // 1. Top Section — Compact 5-card Network Overview
                summaryRow

                // 2. Middle Section — Live Observed Traffic Chart + Connection Health Panel
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .top, spacing: MultiflowTheme.Spacing.md) {
                        trafficCard
                            .frame(minWidth: 420)
                        healthCard
                            .frame(width: 310)
                    }

                    VStack(spacing: MultiflowTheme.Spacing.md) {
                        trafficCard
                        healthCard
                    }
                }

                // 3. Network Interfaces Grid
                VStack(alignment: .leading, spacing: MultiflowTheme.Spacing.xs) {
                    HStack {
                        Text("Network Interfaces")
                            .font(.headline)
                        Spacer()
                        Toggle("Show System/Virtual", isOn: $appState.showSystemInterfaces)
                            .toggleStyle(.switch)
                            .controlSize(.small)
                            .font(.caption)
                    }

                    if appState.visibleInterfaces.isEmpty {
                        MultiflowCard {
                            Text("No matching network interfaces discovered.")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    } else {
                        LazyVGrid(
                            columns: [GridItem(.adaptive(minimum: 340), spacing: MultiflowTheme.Spacing.sm)],
                            spacing: MultiflowTheme.Spacing.sm
                        ) {
                            ForEach(appState.visibleInterfaces.filter { $0.info.linkReady }) { iface in
                                NetworkInterfaceCard(
                                    item: iface,
                                    showInBits: appState.showTrafficInBits,
                                    isProbing: appState.isProbing
                                ) { optIn in
                                    Task {
                                        await appState.probeInterface(bsdName: iface.info.bsdName, explicitOptIn: optIn)
                                    }
                                }
                            }
                        }
                    }
                    InactiveAdapters(appState: appState)
                }

                // 4. Scheduling Intelligence + Visual Topology
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .top, spacing: MultiflowTheme.Spacing.md) {
                        SchedulerRecommendationView(report: appState.state.scheduleReport)
                        NetworkTopologyView(state: appState.state, showInBits: appState.showTrafficInBits, compact: true)
                    }

                    VStack(spacing: MultiflowTheme.Spacing.md) {
                        SchedulerRecommendationView(report: appState.state.scheduleReport)
                        NetworkTopologyView(state: appState.state, showInBits: appState.showTrafficInBits, compact: true)
                    }
                }

                // 5. Bottom Section — Observed Traffic Timeline Summary
                TrafficHistoryTimelineView(
                    history: appState.aggregateTrafficHistory,
                    showInBits: appState.showTrafficInBits
                )
            }
            .padding(MultiflowTheme.Spacing.lg)
        }
    }

    private var summaryRow: some View {
        LazyVGrid(
            columns: [GridItem(.adaptive(minimum: 155), spacing: MultiflowTheme.Spacing.sm)],
            spacing: MultiflowTheme.Spacing.sm
        ) {
            SummaryMetricCard(
                title: "Network Status",
                value: appState.overallHealthSummary.displayLabel,
                subtitle: appState.state.isMonitoring ? "Monitoring Active" : "Paused",
                systemImage: "shield.checkered",
                accentColor: MultiflowTheme.Colors.healthColor(for: appState.overallHealthSummary)
            )

            SummaryMetricCard(
                title: "Active Interfaces",
                value: "\(activeExternalCount)",
                subtitle: appState.state.hasMeteredConnectionActive ? "Includes Metered Link" : "Unmetered Only",
                systemImage: "cable.connector",
                accentColor: activeExternalCount > 0 ? MultiflowTheme.Colors.cyanAccent : MultiflowTheme.Colors.criticalRed
            )

            SummaryMetricCard(
                title: "Observed Down",
                value: formattedRate(observedExternalDownloadRate),
                subtitle: appState.hasMeasuredThroughput ? "Measured (if_mib)" : "Awaiting delta",
                systemImage: "arrow.down.circle",
                accentColor: MultiflowTheme.Colors.cyanAccent
            )

            SummaryMetricCard(
                title: "Observed Up",
                value: formattedRate(observedExternalUploadRate),
                subtitle: appState.hasMeasuredThroughput ? "Measured (if_mib)" : "Awaiting delta",
                systemImage: "arrow.up.circle",
                accentColor: MultiflowTheme.Colors.violetAccent
            )

            SummaryMetricCard(
                title: "Preferred Path",
                value: preferredLabel,
                subtitle: "Default route: \(appState.state.primaryDefaultRoute?.interfaceName ?? "None")",
                systemImage: "arrow.triangle.branch",
                accentColor: MultiflowTheme.Colors.healthyGreen
            )
        }
    }

    private var trafficCard: some View {
        ThroughputChart(
            history: appState.aggregateTrafficHistory,
            showInBits: appState.showTrafficInBits,
            currentDownloadBytesPerSec: observedExternalDownloadRate,
            currentUploadBytesPerSec: observedExternalUploadRate,
            isMeasured: appState.hasMeasuredThroughput
        )
    }

    private var healthCard: some View {
        ConnectionHealthPanel(
            interfaces: appState.state.interfaces,
            isProbing: appState.isProbing,
            onProbeUnmetered: {
                Task { await appState.probeAllEligible(includeMeteredOptIn: false) }
            },
            onProbeInterface: { bsd, optIn in
                Task { await appState.probeInterface(bsdName: bsd, explicitOptIn: optIn) }
            }
        )
    }

    private func formattedRate(_ bytesPerSec: Double?) -> String {
        guard let bytesPerSec else { return "—" }
        return appState.showTrafficInBits
            ? MultiflowFormatter.formatBitsRate(bytesPerSecond: bytesPerSec)
            : MultiflowFormatter.formatRate(bytesPerSecond: bytesPerSec)
    }
}
