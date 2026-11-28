import SwiftUI
import MultiflowCore

/// Dedicated Topology & Read-Only Kernel Routing Table inspector.
public struct TopologyView: View {
    @Bindable public var appState: MultiflowAppState

    public init(appState: MultiflowAppState) {
        self.appState = appState
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: MultiflowTheme.Spacing.md) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Topology & Routing Table (Read-Only)")
                        .font(.title2.bold())
                    Text("Live Mac interfaces mapped against kernel RIB (`sysctl NET_RT_DUMP`)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                NetworkTopologyView(state: appState.state, showInBits: appState.showTrafficInBits, compact: false)

                MultiflowCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Kernel Default Routes Summary")
                            .font(.headline)

                        routeSummaryRow(
                            label: "Primary Unscoped IPv4 Default",
                            route: appState.state.primaryDefaultRoute,
                            accent: MultiflowTheme.Colors.healthyGreen
                        )
                        routeSummaryRow(
                            label: "Primary Unscoped IPv6 Default",
                            route: appState.state.primaryIPv6DefaultRoute,
                            accent: MultiflowTheme.Colors.healthyGreen
                        )

                        if appState.state.scopedSecondaryRoutes.isEmpty {
                            Text("No scoped (`RTF_IFSCOPE`) secondary default routes currently active.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(appState.state.scopedSecondaryRoutes) { route in
                                routeSummaryRow(
                                    label: "Scoped Secondary (\(route.family.rawValue.uppercased()))",
                                    route: route,
                                    accent: MultiflowTheme.Colors.cyanAccent
                                )
                            }
                        }
                    }
                }
            }
            .padding(MultiflowTheme.Spacing.lg)
        }
    }

    private func routeSummaryRow(label: String, route: RouteEntry?, accent: Color) -> some View {
        HStack {
            Text(label)
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)
                .frame(width: 220, alignment: .leading)

            if let route {
                StatusBadge(route.interfaceName, color: accent)
                Text("Gateway: \(route.gateway ?? "Direct")")
                    .font(.caption.monospaced())
                if route.isScoped {
                    StatusBadge("RTF_IFSCOPE", color: MultiflowTheme.Colors.violetAccent)
                }
            } else {
                Text("None")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(.vertical, 4)
    }
}

/// Dedicated Analytical Scheduling page.
public struct SchedulingView: View {
    @Bindable public var appState: MultiflowAppState

    public init(appState: MultiflowAppState) {
        self.appState = appState
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: MultiflowTheme.Spacing.md) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Scheduling Intelligence")
                            .font(.title2.bold())
                        Text("Transparent, read-only path scoring honoring cellular/metered policies")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()

                    Picker("Cellular Policy", selection: Binding(
                        get: { appState.cellularPolicy },
                        set: { newVal in Task { await appState.updateCellularPolicy(newVal) } }
                    )) {
                        Text("Disallowed (Default)").tag(CellularDataPolicy.disallowed)
                        Text("Failover Only").tag(CellularDataPolicy.failoverOnly)
                        Text("Allow Balanced").tag(CellularDataPolicy.allowBalanced)
                    }
                    .frame(width: 210)
                }

                SchedulerRecommendationView(report: appState.state.scheduleReport)

                ExperimentalTransportPanel(appState: appState)

                MultiflowCard {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("How Scoring Works")
                            .font(.headline)
                        Text("Each eligible uplink is evaluated transparently across Latency (30%), Jitter (20%), Probe Packet Loss (25%), Link Headroom (10%), and Health Stability (15%), with configurable metered penalties and deterministic tie-breaking. Missing or unprobed metrics receive neutral placeholders and are explicitly reported—OS routing tables are never modified in Phase 1.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .padding(MultiflowTheme.Spacing.lg)
        }
    }
}

/// Dedicated Connection Transitions & Event Log stream.
public struct LogsView: View {
    @Bindable public var appState: MultiflowAppState

    public init(appState: MultiflowAppState) {
        self.appState = appState
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: MultiflowTheme.Spacing.md) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Connection Transitions & Event Log")
                            .font(.title2.bold())
                        Text("Recent interface, USB tether, default-route, and health state changes recorded by ConnectionManager")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text("\(appState.state.recentTransitions.count) events")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                MultiflowCard {
                    if appState.state.recentTransitions.isEmpty {
                        Text("No transitions recorded yet since monitoring started. Attach/detach an interface or change networks to inspect live transitions.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .padding(.vertical, 16)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    } else {
                        VStack(alignment: .leading, spacing: 8) {
                            ForEach(appState.state.recentTransitions) { event in
                                HStack(spacing: 10) {
                                    StatusBadge(event.kind.rawValue, color: badgeColor(for: event.kind))
                                    Text(event.description)
                                        .font(.subheadline)
                                    Spacer()
                                    Text(event.timestamp, format: .dateTime.hour().minute().second())
                                        .font(.caption.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                }
                                .padding(.vertical, 4)
                                Divider().opacity(0.25)
                            }
                        }
                    }
                }
            }
            .padding(MultiflowTheme.Spacing.lg)
        }
    }

    private func badgeColor(for kind: ConnectionTransition.Kind) -> Color {
        switch kind {
        case .usbTetherAttached, .interfaceAppeared:
            return MultiflowTheme.Colors.healthyGreen
        case .usbTetherDetached, .interfaceDisappeared:
            return MultiflowTheme.Colors.criticalRed
        case .primaryRouteChanged:
            return MultiflowTheme.Colors.cyanAccent
        case .healthChanged:
            return MultiflowTheme.Colors.warningAmber
        }
    }
}
