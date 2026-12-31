import Foundation
import SwiftUI
import Observation
import MultiflowCore
import MultiflowTransport

/// Persistent sidebar destinations for the Multiflow macOS application.
public enum SidebarSection: String, CaseIterable, Identifiable, Sendable {
    case overview = "Overview"
    case connections = "Connections"
    case traffic = "Traffic"
    case topology = "Topology"
    case scheduling = "Scheduling"
    case ballistic = "Ballistic"
    case logs = "Logs"
    case settings = "Settings"

    public var id: String { rawValue }

    public var systemImage: String {
        switch self {
        case .overview: return "square.grid.2x2"
        case .connections: return "network"
        case .traffic: return "chart.xyaxis.line"
        case .topology: return "point.3.connected.trianglepath.dotted"
        case .scheduling: return "slider.horizontal.3"
        case .ballistic: return "server.rack"
        case .logs: return "list.bullet.rectangle"
        case .settings: return "gearshape"
        }
    }
}

/// Appearance preference stored in UI settings.
public enum AppearanceMode: String, CaseIterable, Identifiable, Sendable {
    case darkGraphite = "Dark Graphite"
    case system = "System"
    case light = "Light"

    public var id: String { rawValue }

    public var colorScheme: ColorScheme? {
        switch self {
        case .darkGraphite: return .dark
        case .system: return nil
        case .light: return .light
        }
    }
}

/// Bounded historical traffic sample point derived strictly from measured OS MIB counters.
public struct TrafficHistoryPoint: Identifiable, Sendable, Equatable {
    public let id = UUID()
    public let timestamp: Date
    public let downloadBytesPerSecond: Double
    public let uploadBytesPerSecond: Double
    public let isMeasured: Bool

    public init(
        timestamp: Date,
        downloadBytesPerSecond: Double,
        uploadBytesPerSecond: Double,
        isMeasured: Bool
    ) {
        self.timestamp = timestamp
        self.downloadBytesPerSecond = downloadBytesPerSecond
        self.uploadBytesPerSecond = uploadBytesPerSecond
        self.isMeasured = isMeasured
    }
}

/// Main-actor observable state container bridging `ConnectionManager` (`MultiflowCore`)
/// into the SwiftUI presentation layer without duplicating networking logic.
@MainActor
@Observable
public final class MultiflowAppState {
    let ballistic = BallisticConnection()
    public private(set) var state: MultiflowState = MultiflowState()
    public var selectedSection: SidebarSection = .overview
    public private(set) var aggregateTrafficHistory: [TrafficHistoryPoint] = []
    public private(set) var perInterfaceHistory: [String: [TrafficHistoryPoint]] = [:]

    // User-configurable preferences synchronized with core services
    public var cellularPolicy: CellularDataPolicy = .disallowed
    public var probePolicy: ProbePolicy = .passiveDefault
    public var showSystemInterfaces: Bool = false
    public var showTrafficInBits: Bool = false
    public var appearanceMode: AppearanceMode = .darkGraphite
    public var historyWindowLimit: Int = 90
    public var passiveSamplingIntervalSeconds: Double = 1.0

    public private(set) var isRefreshing: Bool = false
    public private(set) var isProbing: Bool = false
    public private(set) var statusBannerMessage: String?
    public let tunnelStatusManager = TunnelStatusManager()

    // Experimental Milestones 7-13 Multipath Transport Lab (strictly opt-in, disabled by default)
    public var isExperimentalTransportEnabled: Bool = false
    public var configuredRemoteRelayLabel: String = "In-Process Simulated Relay (No Remote Host Configured)"
    public private(set) var isRunningExperimentalTransfer: Bool = false
    public private(set) var experimentalTransportMetrics: TransportMetricsSnapshot = TransportMetricsSnapshot()
    public private(set) var experimentalBenchmarkResults: [SimulatedBenchmarkScenarioResult] = []
    public private(set) var experimentalMultipathReport: RealMultipathValidationReport?
    public private(set) var experimentalRecoveryEvents: [String] = []
    public private(set) var lastExperimentByteMatch: Bool?

    private let connectionManager: ConnectionManager
    private var subscriptionTask: Task<Void, Never>?
    private var experimentalRelay: TransportRelay?
    private var experimentalClient: TransportClient?

    public init(connectionManager: ConnectionManager = ConnectionManager()) {
        self.connectionManager = connectionManager
    }

    // MARK: - Lifecycle

    /// Starts `ConnectionManager` monitoring and subscribes to `stateUpdates()` exactly once.
    public func start() async {
        guard subscriptionTask == nil else { return }

        await connectionManager.setCellularPolicy(cellularPolicy)
        await connectionManager.setProbePolicy(probePolicy)
        await connectionManager.startMonitoring(
            passiveSamplingIntervalSeconds: passiveSamplingIntervalSeconds,
            enablePeriodicSampling: true
        )
        apply(snapshot: await connectionManager.snapshot())
        await tunnelStatusManager.refreshStatus()

        subscriptionTask = Task { [weak self, connectionManager] in
            for await snapshot in connectionManager.stateUpdates() {
                if Task.isCancelled { break }
                self?.apply(snapshot: snapshot)
            }
        }
    }

    /// Cancels UI stream subscription and stops `ConnectionManager` background loops cleanly.
    public func stop() async {
        ballistic.stop()
        subscriptionTask?.cancel()
        subscriptionTask = nil
        await connectionManager.stopMonitoring()
    }

    // MARK: - Manual Actions & Policy Configuration

    public func refreshNow() async {
        guard !isRefreshing else { return }
        isRefreshing = true
        defer { isRefreshing = false }

        do {
            let snapshot = try await connectionManager.refreshState(runEligibleProbes: false)
            apply(snapshot: snapshot)
            statusBannerMessage = nil
        } catch {
            statusBannerMessage = "Refresh error: \(error.localizedDescription)"
        }
    }

    public func probeInterface(bsdName: String, explicitOptIn: Bool = false) async {
        guard !isProbing else { return }
        isProbing = true
        defer { isProbing = false }

        do {
            let snapshot = try await connectionManager.probeInterface(bsdName: bsdName, explicitOptIn: explicitOptIn)
            apply(snapshot: snapshot)
            statusBannerMessage = nil
        } catch {
            statusBannerMessage = "Probe failed for \(bsdName): \(error.localizedDescription)"
        }
    }

    public func probeAllEligible(includeMeteredOptIn: Bool = false) async {
        guard !isProbing else { return }
        isProbing = true
        defer { isProbing = false }

        // Re-check the current interface identity instead of passing an old BSD name as consent.
        if !includeMeteredOptIn {
            do {
                try await connectionManager.checkVisiblePaths()
                apply(snapshot: await connectionManager.snapshot())
                statusBannerMessage = nil
            } catch {
                statusBannerMessage = "Probing failed: \(error.localizedDescription)"
            }
            return
        }
        let currentInterfaces = state.interfaces.isEmpty ? (await connectionManager.snapshot()).interfaces : state.interfaces
        let explicitTargets: Set<String> = Set(
            currentInterfaces
                .filter { $0.info.kind.isExternalUplinkCandidate && (!$0.isMetered || includeMeteredOptIn) }
                .map(\.info.bsdName)
        )

        do {
            let snapshot = try await connectionManager.refreshState(
                runEligibleProbes: true,
                explicitOptInInterfaces: explicitTargets
            )
            apply(snapshot: snapshot)
            statusBannerMessage = nil
        } catch {
            statusBannerMessage = "Probing failed: \(error.localizedDescription)"
        }
    }

    public func updateCellularPolicy(_ newPolicy: CellularDataPolicy) async {
        self.cellularPolicy = newPolicy
        if newPolicy == .disallowed && probePolicy.allowMeteredProbing {
            probePolicy.allowMeteredProbing = false
            await connectionManager.setProbePolicy(probePolicy)
        }
        await connectionManager.setCellularPolicy(newPolicy)
    }

    public func updateActiveProbingEnabled(_ enabled: Bool) async {
        var updated = probePolicy
        updated.activeProbingEnabled = enabled
        self.probePolicy = updated
        await connectionManager.setProbePolicy(updated)
    }

    public func updateAllowMeteredProbing(_ allowed: Bool) async {
        var updated = probePolicy
        updated.allowMeteredProbing = allowed
        self.probePolicy = updated
        await connectionManager.setProbePolicy(updated)
        await refreshNow()
    }

    public func updateProbeInterval(_ seconds: Double) async {
        var updated = probePolicy
        updated.probeIntervalSeconds = max(2.0, seconds)
        self.probePolicy = updated
        await connectionManager.setProbePolicy(updated)
    }

    public func updateProbeTarget(_ target: ProbeTarget) async {
        var updated = probePolicy
        updated.target = target
        self.probePolicy = updated
        await connectionManager.setProbePolicy(updated)
    }

    public func updatePassiveSamplingInterval(_ seconds: Double) async {
        self.passiveSamplingIntervalSeconds = max(0.5, seconds)
        if state.isMonitoring {
            await connectionManager.stopMonitoring()
            await connectionManager.startMonitoring(
                passiveSamplingIntervalSeconds: passiveSamplingIntervalSeconds,
                enablePeriodicSampling: true
            )
        }
    }

    public func updateHistoryLimit(_ newLimit: Int) {
        self.historyWindowLimit = max(30, min(300, newLimit))
        trimHistories()
    }

    // MARK: - Experimental Multipath Transport Lab (Milestone 7, Opt-In)

    public func setExperimentalTransportEnabled(_ enabled: Bool) async {
        isExperimentalTransportEnabled = enabled
        if !enabled {
            await experimentalClient?.closeSession()
            experimentalClient = nil
            experimentalRelay = nil
            experimentalTransportMetrics = TransportMetricsSnapshot()
            experimentalBenchmarkResults = []
            experimentalMultipathReport = nil
            experimentalRecoveryEvents = []
            lastExperimentByteMatch = nil
        } else {
            let relay = TransportRelay(configuration: .simulatedLabDefault)
            let clientConfig = TransportConfiguration(
                mode: .simulatedMultipathLab,
                schedulingMode: .latencyWeightedAggregate,
                relayIdentityPublicKey: relay.identityPublicKeyRaw,
                requireRelayAuthentication: true,
                allowMeteredPaths: true
            )
            let client = TransportClient(configuration: clientConfig, origin: .simulated, relay: relay)
            let wifiSim = SimulatedTransportPath(
                pathId: 1,
                label: "Simulated Wi-Fi",
                interfaceName: "sim-wifi",
                isMetered: false,
                profile: SimulatedPathProfile(baseLatencyMilliseconds: 20, jitterSpanMilliseconds: 4, throughputBytesPerSecond: 2_200_000, maxInflight: 24),
                delayScale: 0.2
            )
            let usbSim = SimulatedTransportPath(
                pathId: 2,
                label: "Simulated USB",
                interfaceName: "sim-usb",
                isMetered: true,
                profile: SimulatedPathProfile(baseLatencyMilliseconds: 55, jitterSpanMilliseconds: 9, throughputBytesPerSecond: 1_200_000, maxInflight: 16),
                delayScale: 0.2
            )
            await client.registerPath(wifiSim)
            await client.registerPath(usbSim)
            self.experimentalRelay = relay
            self.experimentalClient = client
            self.experimentalTransportMetrics = await client.snapshot()
        }
    }

    public func runSimulatedMultipathExperiment() async {
        guard isExperimentalTransportEnabled, !isRunningExperimentalTransfer else { return }
        if experimentalClient == nil {
            await setExperimentalTransportEnabled(true)
        }
        guard let client = experimentalClient, let relay = experimentalRelay else { return }

        isRunningExperimentalTransfer = true
        defer { isRunningExperimentalTransfer = false }

        do {
            let payload = MultipathBenchmarkRunner.deterministicPayload(byteCount: 24_000)
            let sid = try await client.establishSession()
            let metrics = try await client.sendPayload(payload, maxRetriesPerFrame: 4)
            let reconstructed = await relay.reconstructedData(for: sid)
            experimentalTransportMetrics = metrics
            lastExperimentByteMatch = (reconstructed == payload)
            experimentalRecoveryEvents.append("[\(DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium))] Auth=\(metrics.authenticationStatus.label) | Recovery=\(metrics.recoveryState)")
            if experimentalRecoveryEvents.count > 8 {
                experimentalRecoveryEvents.removeFirst(experimentalRecoveryEvents.count - 8)
            }
        } catch {
            statusBannerMessage = "Experimental transfer failed: \(error.localizedDescription)"
        }
    }

    public func runSimulatedBenchmarkSuite() async {
        guard isExperimentalTransportEnabled, !isRunningExperimentalTransfer else { return }
        isRunningExperimentalTransfer = true
        defer { isRunningExperimentalTransfer = false }

        do {
            experimentalBenchmarkResults = try await MultipathBenchmarkRunner.runSimulatedComparisonSuite(payloadSizeBytes: 36_000)
        } catch {
            statusBannerMessage = "Benchmark failed: \(error.localizedDescription)"
        }
    }

    public func runMultipathValidationReadinessCheck() async {
        guard isExperimentalTransportEnabled, !isRunningExperimentalTransfer else { return }
        isRunningExperimentalTransfer = true
        defer { isRunningExperimentalTransfer = false }

        experimentalMultipathReport = await RealMultipathValidator.runValidation(
            target: nil,
            allowCellularOptIn: cellularPolicy != .disallowed && probePolicy.allowMeteredProbing,
            payloadBytes: 24_000,
            includeSimulatedBaseline: false
        )
    }

    // MARK: - Computed View Helpers

    public var visibleInterfaces: [ManagedInterfaceState] {
        state.interfaces.filter { showSystemInterfaces || $0.info.kind.isExternalUplinkCandidate }
    }

    func refreshVisiblePaths() async {
        guard !isProbing, !probePolicy.activeProbingEnabled else { return }
        isProbing = true
        defer { isProbing = false }
        do { try await connectionManager.checkVisiblePaths() }
        catch where !Task.isCancelled { statusBannerMessage = error.localizedDescription }
        catch {}
    }

    public var overallHealthSummary: ConnectionHealth {
        if let preferredBSD = state.scheduleReport.preferredInterfaceBSD,
           let preferred = state.interfaces.first(where: { $0.info.bsdName == preferredBSD }) {
            return preferred.health.health
        }
        if let defaultBSD = state.primaryDefaultRoute?.interfaceName,
           let primary = state.interfaces.first(where: { $0.info.bsdName == defaultBSD }) {
            return primary.health.health
        }
        if state.activeExternalInterfaces.isEmpty {
            return .disconnected
        }
        return .connectingOrUnknown
    }

    public var hasMeasuredThroughput: Bool {
        state.interfaces.contains { item in
            guard let t = item.metrics?.throughput else { return false }
            return !t.isBaselineOnly && t.origin == .measured
        }
    }

    // MARK: - State Ingestion & Bounded History

    private func apply(snapshot: MultiflowState) {
        self.state = snapshot
        recordHistory(from: snapshot)
    }

    private func recordHistory(from snapshot: MultiflowState) {
        let externalInterfaces = snapshot.interfaces.filter { $0.info.kind.isExternalUplinkCandidate }
        let anyMeasured = externalInterfaces.contains {
            guard let tp = $0.metrics?.throughput else { return false }
            return !tp.isBaselineOnly && tp.origin == .measured
        }

        // Only sum observed throughput across external uplinks when measured counters are available.
        let externalRxSum = externalInterfaces.reduce(0.0) { partial, item in
            guard let tp = item.metrics?.throughput, !tp.isBaselineOnly, tp.origin == .measured else { return partial }
            return partial + tp.downloadBytesPerSecond
        }
        let externalTxSum = externalInterfaces.reduce(0.0) { partial, item in
            guard let tp = item.metrics?.throughput, !tp.isBaselineOnly, tp.origin == .measured else { return partial }
            return partial + tp.uploadBytesPerSecond
        }

        let point = TrafficHistoryPoint(
            timestamp: snapshot.lastUpdatedAt,
            downloadBytesPerSecond: externalRxSum,
            uploadBytesPerSecond: externalTxSum,
            isMeasured: anyMeasured
        )
        if let last = aggregateTrafficHistory.last,
           last.isMeasured == point.isMeasured,
           point.timestamp.timeIntervalSince(last.timestamp) < 0.45 {
            aggregateTrafficHistory[aggregateTrafficHistory.count - 1] = point
        } else {
            aggregateTrafficHistory.append(point)
        }

        let activeBSDs = Set(snapshot.interfaces.map(\.info.bsdName))
        for iface in snapshot.interfaces where iface.info.kind.isExternalUplinkCandidate || iface.info.kind == .virtualVPN {
            let tp = iface.metrics?.throughput
            let measured = (tp != nil && !(tp?.isBaselineOnly ?? true) && tp?.origin == .measured)
            let ifacePoint = TrafficHistoryPoint(
                timestamp: snapshot.lastUpdatedAt,
                downloadBytesPerSecond: measured ? (tp?.downloadBytesPerSecond ?? 0) : 0,
                uploadBytesPerSecond: measured ? (tp?.uploadBytesPerSecond ?? 0) : 0,
                isMeasured: measured
            )
            var series = perInterfaceHistory[iface.info.bsdName] ?? []
            series.append(ifacePoint)
            perInterfaceHistory[iface.info.bsdName] = series
        }

        // Prune vanished interfaces to keep per-interface history bounded.
        perInterfaceHistory = perInterfaceHistory.filter { activeBSDs.contains($0.key) }
        trimHistories()
    }

    private func trimHistories() {
        if aggregateTrafficHistory.count > historyWindowLimit {
            aggregateTrafficHistory.removeFirst(aggregateTrafficHistory.count - historyWindowLimit)
        }
        for (key, series) in perInterfaceHistory where series.count > historyWindowLimit {
            perInterfaceHistory[key] = Array(series.suffix(historyWindowLimit))
        }
    }
}
