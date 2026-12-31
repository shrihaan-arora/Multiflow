import SwiftUI
import MultiflowCore

/// Root macOS NavigationSplitView dashboard featuring a persistent left sidebar
/// and dark graphite / blue-violet atmosphere.
public struct DashboardView: View {
    @AppStorage("checkVisiblePaths") private var checkVisiblePaths = true
    @Environment(\.scenePhase) private var phase
    @Environment(\.colorScheme) private var colorScheme
    @Bindable public var appState: MultiflowAppState

    public init(appState: MultiflowAppState) {
        self.appState = appState
    }

    public var body: some View {
        NavigationSplitView {
            sidebarContent
                .navigationSplitViewColumnWidth(min: 205, ideal: 220, max: 250)
        } detail: {
            ZStack {
                backgroundCanvas
                detailView
            }
            .task(id: "\(appState.selectedSection)-\(phase)-\(appState.state.isMonitoring)") {
                guard phase != .background, appState.state.isMonitoring, checkVisiblePaths,
                      ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil,
                      [.overview, .connections, .ballistic].contains(appState.selectedSection),
                      !ProcessInfo.processInfo.arguments.contains("--snapshot") else { return }
                while !Task.isCancelled {
                    await appState.refreshVisiblePaths()
                    do { try await Task.sleep(for: .seconds(30)) } catch { return }
                }
            }
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    Button {
                        Task { await appState.probeAllEligible(includeMeteredOptIn: false) }
                    } label: {
                        Label(appState.isProbing ? "Probing…" : "Probe Unmetered", systemImage: "dot.radiowaves.left.and.right")
                    }
                    .disabled(appState.isProbing)

                    Button {
                        Task { await appState.refreshNow() }
                    } label: {
                        Label("Refresh", systemImage: "arrow.clockwise")
                    }
                    .disabled(appState.isRefreshing)
                }
            }
        }
    }

    private var sidebarContent: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Image(systemName: "arrow.triangle.branch")
                        .font(.system(size: 16, weight: .bold))
                        .foregroundStyle(MultiflowTheme.Colors.cyanAccent)
                    Text("Multiflow")
                        .font(.title3.bold())
                }
                HStack(spacing: 6) {
                    Circle()
                        .fill(appState.state.isMonitoring ? MultiflowTheme.Colors.healthyGreen : MultiflowTheme.Colors.warningAmber)
                        .frame(width: 7, height: 7)
                    Text(appState.state.isMonitoring ? "Live Telemetry Active" : "Paused")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 14)
            .padding(.bottom, 10)

            List(SidebarSection.allCases) { section in
                let isSelected = appState.selectedSection == section
                Button {
                    appState.selectedSection = section
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: section.systemImage)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(isSelected ? MultiflowTheme.Colors.cyanAccent : .secondary)
                            .frame(width: 18)
                        Text(section.rawValue)
                            .font(.body.weight(isSelected ? .semibold : .regular))
                            .foregroundStyle(isSelected ? Color.primary : Color.primary.opacity(0.85))
                        Spacer()
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(isSelected ? MultiflowTheme.Colors.cyanAccent.opacity(0.16) : Color.clear)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .stroke(isSelected ? MultiflowTheme.Colors.cyanAccent.opacity(0.35) : Color.clear, lineWidth: 1)
                    )
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets(top: 2, leading: 8, bottom: 2, trailing: 8))
            }
            .listStyle(.sidebar)
            .scrollContentBackground(.hidden)
            .background(MultiflowTheme.Colors.surfaceDark.opacity(colorScheme == .dark ? 0.9 : 0.0))

            Divider().opacity(0.3)

            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text(appState.state.isMonitoring ? "Pause Monitor" : "Start Monitor")
                        .font(.caption.weight(.medium))
                    Spacer()
                    Button {
                        Task {
                            if appState.state.isMonitoring {
                                await appState.stop()
                            } else {
                                await appState.start()
                            }
                        }
                    } label: {
                        Image(systemName: appState.state.isMonitoring ? "pause.circle.fill" : "play.circle.fill")
                            .foregroundStyle(MultiflowTheme.Colors.cyanAccent)
                    }
                    .buttonStyle(.plain)
                }
                Text("Phase 1 Read-Only Mode")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            .padding(14)
        }
    }

    private var backgroundCanvas: some View {
        ZStack {
            MultiflowTheme.Colors.canvas(for: colorScheme)
                .ignoresSafeArea()

            if colorScheme == .dark {
                RadialGradient(
                    colors: [MultiflowTheme.Colors.cyanAccent.opacity(0.06), Color.clear],
                    center: .topLeading,
                    startRadius: 20,
                    endRadius: 520
                )
                .ignoresSafeArea()

                RadialGradient(
                    colors: [MultiflowTheme.Colors.violetAccent.opacity(0.07), Color.clear],
                    center: .bottomTrailing,
                    startRadius: 20,
                    endRadius: 560
                )
                .ignoresSafeArea()
            }
        }
    }

    @ViewBuilder
    private var detailView: some View {
        switch appState.selectedSection {
        case .ballistic:
            BallisticView(appState: appState)
        case .overview:
            OverviewView(appState: appState)
        case .connections:
            ConnectionsView(appState: appState)
        case .traffic:
            TrafficView(appState: appState)
        case .topology:
            TopologyView(appState: appState)
        case .scheduling:
            SchedulingView(appState: appState)
        case .logs:
            LogsView(appState: appState)
        case .settings:
            SettingsView(appState: appState)
        }
    }
}
