import SwiftUI
import MultiflowCore

/// Dedicated Connections screen listing all dynamically detected interfaces with expandable diagnostics.
public struct ConnectionsView: View {
    @Bindable public var appState: MultiflowAppState

    public init(appState: MultiflowAppState) {
        self.appState = appState
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: MultiflowTheme.Spacing.md) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Connections")
                            .font(.title2.bold())
                        Text("Dynamically discovered network interfaces via Network, SystemConfiguration, CoreWLAN, IOKit & getifaddrs")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Toggle("Include System / Virtual", isOn: $appState.showSystemInterfaces)
                        .toggleStyle(.switch)
                        .controlSize(.small)
                }

                if appState.visibleInterfaces.isEmpty {
                    MultiflowCard {
                        Text("No interfaces currently visible.")
                            .foregroundStyle(.secondary)
                    }
                } else {
                    VStack(spacing: MultiflowTheme.Spacing.sm) {
                        ForEach(appState.visibleInterfaces.filter { $0.info.linkReady }) { item in
                            NetworkInterfaceCard(
                                item: item,
                                showInBits: appState.showTrafficInBits,
                                isProbing: appState.isProbing
                            ) { optIn in
                                Task {
                                    await appState.probeInterface(bsdName: item.info.bsdName, explicitOptIn: optIn)
                                }
                            }
                        }
                    }
                    InactiveAdapters(appState: appState)
                }
            }
            .padding(MultiflowTheme.Spacing.lg)
        }
    }
}

/// Dedicated Traffic monitor screen offering aggregate or per-interface Swift Charts inspection
/// and raw `if_mib` byte/packet/error tables.
public struct TrafficView: View {
    @Bindable public var appState: MultiflowAppState
    @State private var selectedScopeBSD: String? = nil // nil = All External Observed

    public init(appState: MultiflowAppState) {
        self.appState = appState
    }

    private var externalInterfaces: [ManagedInterfaceState] {
        appState.state.interfaces.filter { $0.info.kind.isExternalUplinkCandidate }
    }

    private var selectedHistory: [TrafficHistoryPoint] {
        if let bsd = selectedScopeBSD {
            return appState.perInterfaceHistory[bsd] ?? []
        }
        return appState.aggregateTrafficHistory
    }

    private var selectedCurrentDown: Double? {
        if let bsd = selectedScopeBSD {
            guard let tp = appState.state.interfaces.first(where: { $0.info.bsdName == bsd })?.metrics?.throughput,
                  !tp.isBaselineOnly, tp.origin == .measured else { return nil }
            return tp.downloadBytesPerSecond
        }
        guard appState.hasMeasuredThroughput else { return nil }
        return externalInterfaces.reduce(0.0) { $0 + ($1.metrics?.throughput?.downloadBytesPerSecond ?? 0) }
    }

    private var selectedCurrentUp: Double? {
        if let bsd = selectedScopeBSD {
            guard let tp = appState.state.interfaces.first(where: { $0.info.bsdName == bsd })?.metrics?.throughput,
                  !tp.isBaselineOnly, tp.origin == .measured else { return nil }
            return tp.uploadBytesPerSecond
        }
        guard appState.hasMeasuredThroughput else { return nil }
        return externalInterfaces.reduce(0.0) { $0 + ($1.metrics?.throughput?.uploadBytesPerSecond ?? 0) }
    }

    private var selectedMeasured: Bool {
        if let bsd = selectedScopeBSD {
            guard let tp = appState.state.interfaces.first(where: { $0.info.bsdName == bsd })?.metrics?.throughput else { return false }
            return !tp.isBaselineOnly && tp.origin == .measured
        }
        return appState.hasMeasuredThroughput
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: MultiflowTheme.Spacing.md) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Live Traffic & Counter Telemetry")
                            .font(.title2.bold())
                        Text("Zero-overhead passive interface counters (`IFMIB_IFDATA` 64-bit deltas)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    Picker("Scope", selection: $selectedScopeBSD) {
                        Text("All Observed Uplinks").tag(String?.none)
                        ForEach(externalInterfaces) { item in
                            Text("\(item.info.displayName) (\(item.info.bsdName))").tag(String?.some(item.info.bsdName))
                        }
                    }
                    .frame(width: 240)
                }

                ThroughputChart(
                    title: selectedScopeBSD.map { "Observed Traffic • \($0)" } ?? "Total Observed External Interface Traffic",
                    subtitle: "Measured OS counter activity — not aggregated single-connection bandwidth",
                    history: selectedHistory,
                    showInBits: appState.showTrafficInBits,
                    currentDownloadBytesPerSec: selectedCurrentDown,
                    currentUploadBytesPerSec: selectedCurrentUp,
                    isMeasured: selectedMeasured,
                    height: 260
                )

                TrafficHistoryTimelineView(history: selectedHistory, showInBits: appState.showTrafficInBits)

                MultiflowCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Per-Interface MIB Counter Breakdown")
                            .font(.headline)

                        if externalInterfaces.isEmpty {
                            Text("No external interfaces present.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(externalInterfaces) { iface in
                                let tp = iface.metrics?.throughput
                                HStack {
                                    Text("\(iface.info.displayName) (\(iface.info.bsdName))")
                                        .font(.subheadline.weight(.medium))
                                        .frame(width: 190, alignment: .leading)
                                    Text("Rx: \(tp.map { MultiflowFormatter.formatBytes($0.totalBytesReceived) } ?? "—")")
                                        .font(.caption.monospacedDigit())
                                        .frame(width: 110, alignment: .leading)
                                    Text("Tx: \(tp.map { MultiflowFormatter.formatBytes($0.totalBytesSent) } ?? "—")")
                                        .font(.caption.monospacedDigit())
                                        .frame(width: 110, alignment: .leading)
                                    Text("Pkts/s: \(tp.map { String(format: "%.0f/%.0f", $0.packetsReceivedPerSecond, $0.packetsSentPerSecond) } ?? "—")")
                                        .font(.caption.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    StatusBadge(
                                        tp?.counterResetDetected == true ? "Counter Reset" : (tp?.origin.rawValue.capitalized ?? "Unavailable"),
                                        color: tp?.origin == .measured ? MultiflowTheme.Colors.cyanAccent : .secondary
                                    )
                                }
                                .padding(.vertical, 4)
                            }
                        }
                    }
                }
            }
            .padding(MultiflowTheme.Spacing.lg)
        }
    }
}

struct InactiveAdapters: View {
    let appState: MultiflowAppState

    var body: some View {
        let inactive = appState.visibleInterfaces.filter { !$0.info.linkReady }
        if !inactive.isEmpty {
            DisclosureGroup("Inactive adapters (\(inactive.count))") {
                ForEach(inactive) { item in
                    LabeledContent("\(item.info.displayName) · \(item.id)", value: item.info.linkLabel)
                }
            }
            .font(.callout)
            .foregroundStyle(.secondary)
        }
    }
}
