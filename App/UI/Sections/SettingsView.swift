import SwiftUI
import MultiflowCore

/// Functional Settings screen wired directly to `MultiflowAppState`, `ConnectionManager`, and `NetworkMonitorService`.
public struct SettingsView: View {
    @AppStorage("checkVisiblePaths") private var checkVisiblePaths = true
    @Bindable public var appState: MultiflowAppState

    public init(appState: MultiflowAppState) {
        self.appState = appState
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: MultiflowTheme.Spacing.md) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Settings")
                        .font(.title2.bold())
                    Text("Changes immediately update ConnectionManager, NetworkMonitorService, and TrafficScheduler policies.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                // 1. Cellular & Metered Data Policy
                MultiflowCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Label("Cellular & Metered Policy", systemImage: "iphone.and.arrow.forward")
                            .font(.headline)

                        Picker("Scheduling Policy", selection: Binding(
                            get: { appState.cellularPolicy },
                            set: { newVal in Task { await appState.updateCellularPolicy(newVal) } }
                        )) {
                            Text("Disallowed — Strictly Opt-In (Default)").tag(CellularDataPolicy.disallowed)
                            Text("Failover Only — Backup When Wi-Fi Fails").tag(CellularDataPolicy.failoverOnly)
                            Text("Allow Balanced — Score With Metered Penalty").tag(CellularDataPolicy.allowBalanced)
                        }
                        .pickerStyle(.radioGroup)

                        Divider().opacity(0.3)

                        Toggle(
                            "Allow Lightweight Active Probes on Metered / iPhone USB Links",
                            isOn: Binding(
                                get: { appState.probePolicy.allowMeteredProbing },
                                set: { enabled in Task { await appState.updateAllowMeteredProbing(enabled) } }
                            )
                        )
                        .disabled(appState.cellularPolicy == .disallowed)

                        Text("Cellular probing remains disabled by default. Multiflow never executes background cellular speed tests or bulk downloads.")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }

                // 2. Probing & Passive Monitoring Settings
                MultiflowCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Label("Monitoring & Active Probes", systemImage: "waveform.path.ecg")
                            .font(.headline)

                        Toggle("Check unmetered routes while viewing Overview, Connections or Ballistic", isOn: $checkVisiblePaths)
                        Text("Every 30 seconds using the selected IPv4 target or Cloudflare HTTPS on IPv6-only paths.")
                            .font(.caption).foregroundStyle(.secondary)
                        Toggle(
                            "Enable Periodic Lightweight Unmetered Probing",
                            isOn: Binding(
                                get: { appState.probePolicy.activeProbingEnabled },
                                set: { enabled in Task { await appState.updateActiveProbingEnabled(enabled) } }
                            )
                        )

                        HStack {
                            Text("Probe Target Endpoint")
                            Spacer()
                            Picker("", selection: Binding(
                                get: { appState.probePolicy.target },
                                set: { target in Task { await appState.updateProbeTarget(target) } }
                            )) {
                                Text("Cloudflare (1.1.1.1:443)").tag(ProbeTarget.cloudflareHTTPS)
                                Text("Quad9 (9.9.9.9:443)").tag(ProbeTarget.quad9HTTPS)
                            }
                            .frame(width: 220)
                        }

                        HStack {
                            Text("Probe Interval")
                            Spacer()
                            Picker("", selection: Binding(
                                get: { appState.probePolicy.probeIntervalSeconds },
                                set: { interval in Task { await appState.updateProbeInterval(interval) } }
                            )) {
                                Text("3 seconds").tag(3.0)
                                Text("5 seconds").tag(5.0)
                                Text("10 seconds").tag(10.0)
                                Text("30 seconds").tag(30.0)
                            }
                            .frame(width: 160)
                        }

                        HStack {
                            Text("Passive Counter Interval (`if_mib`)")
                            Spacer()
                            Picker("", selection: Binding(
                                get: { appState.passiveSamplingIntervalSeconds },
                                set: { interval in Task { await appState.updatePassiveSamplingInterval(interval) } }
                            )) {
                                Text("0.5 seconds").tag(0.5)
                                Text("1.0 second").tag(1.0)
                                Text("2.0 seconds").tag(2.0)
                            }
                            .frame(width: 160)
                        }
                    }
                }

                // 3. Display Preferences
                MultiflowCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Label("Display & Dashboard Preferences", systemImage: "slider.horizontal.3")
                            .font(.headline)

                        HStack {
                            Text("Appearance")
                            Spacer()
                            Picker("", selection: $appState.appearanceMode) {
                                ForEach(AppearanceMode.allCases) { mode in
                                    Text(mode.rawValue).tag(mode)
                                }
                            }
                            .pickerStyle(.segmented)
                            .frame(width: 260)
                        }

                        Toggle("Show Traffic Units in Bits/sec (Mbps / Kbps)", isOn: $appState.showTrafficInBits)
                        Toggle("Show System & Internal Interfaces (awdl0, lo0, utun*)", isOn: $appState.showSystemInterfaces)

                        HStack {
                            Text("Traffic History Window")
                            Spacer()
                            Picker("", selection: Binding(
                                get: { appState.historyWindowLimit },
                                set: { appState.updateHistoryLimit($0) }
                            )) {
                                Text("60 samples").tag(60)
                                Text("90 samples").tag(90)
                                Text("180 samples").tag(180)
                            }
                            .frame(width: 160)
                        }
                    }
                }

                // 4. Experimental Features (Disabled by Default)
                MultiflowCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Label("Experimental Multipath Transport Lab (Milestones 7–10)", systemImage: "flask")
                            .font(.headline)

                        Toggle(
                            "Enable Isolated Multipath Transport Proof of Concept",
                            isOn: Binding(
                                get: { appState.isExperimentalTransportEnabled },
                                set: { enabled in Task { await appState.setExperimentalTransportEnabled(enabled) } }
                            )
                        )

                        Text("Disabled by default. Runs isolated authenticated multipath framing, Ed25519 relay pinning, replay defense, and physical readiness checks inside Scheduling without modifying macOS routing tables or system traffic.")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }

                // 5. System Packet Tunnel Foundation Status
                MultiflowCard {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Label("Packet Tunnel Foundation", systemImage: "lock.shield")
                                .font(.headline)
                            Spacer()
                            Text(appState.tunnelStatusManager.status.label)
                                .font(.caption.weight(.semibold))
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color.secondary.opacity(0.15), in: Capsule())
                        }

                        Text(appState.tunnelStatusManager.statusDetail)
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        Text("Configuration: \(appState.tunnelStatusManager.configurationSummary)")
                            .font(.caption2)
                            .foregroundStyle(.secondary)

                        if appState.tunnelStatusManager.refreshFailureCount > 0 {
                            Text("Failures: \(appState.tunnelStatusManager.refreshFailureCount) • Retries: \(appState.tunnelStatusManager.retryCount)")
                                .font(.caption2)
                                .foregroundStyle(.orange)
                        }

                        HStack {
                            Button("Refresh Tunnel Status") {
                                Task { await appState.tunnelStatusManager.refreshStatus() }
                            }
                            .disabled(appState.tunnelStatusManager.isRefreshing)

                            Button("Disconnect Tunnel") {
                                appState.tunnelStatusManager.safeDisconnect()
                            }
                            .disabled(!appState.tunnelStatusManager.canDisconnectTunnel)

                            Spacer()
                        }
                    }
                }
            }
            .padding(MultiflowTheme.Spacing.lg)
        }
    }
}
