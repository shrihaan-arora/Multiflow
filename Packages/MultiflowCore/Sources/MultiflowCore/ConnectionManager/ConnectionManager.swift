import Foundation

/// Swift 6 concurrency-safe actor integrating interface discovery, read-only routing state,
/// passive/active network monitoring, health classification, and analytical path scheduling.
public actor ConnectionManager {
    private let discoveryService: InterfaceDiscoveryService
    private let routingManager: RoutingManager
    private let monitorService: NetworkMonitorService
    private var scheduler: TrafficScheduler
    private var cellularPolicy: CellularDataPolicy
    private var healthThresholds: HealthThresholds

    private var currentState = MultiflowState()
    private var previousInterfacesByBSD: [String: NetworkInterfaceInfo] = [:]
    private var previousPrimaryRouteBSD: String?
    private var previousHealthByBSD: [String: ConnectionHealth] = [:]
    private var captiveEvidenceByBSD: [String: CaptivePortalEvidence] = [:]
    private var transitions: [ConnectionTransition] = []

    private var pathWatchTask: Task<Void, Never>?
    private var periodicSampleTask: Task<Void, Never>?
    private var streamContinuations: [UUID: AsyncStream<MultiflowState>.Continuation] = [:]
    private var terminatedBeforeRegistration: Set<UUID> = []

    private let maxTransitionHistory = 50

    public init(
        discoveryService: InterfaceDiscoveryService,
        routingManager: RoutingManager,
        monitorService: NetworkMonitorService,
        scheduler: TrafficScheduler = TrafficScheduler(),
        cellularPolicy: CellularDataPolicy = .disallowed,
        healthThresholds: HealthThresholds = .standard
    ) {
        self.discoveryService = discoveryService
        self.routingManager = routingManager
        self.monitorService = monitorService
        self.scheduler = scheduler
        self.cellularPolicy = cellularPolicy
        self.healthThresholds = healthThresholds
    }

    /// Convenience initializer using live macOS providers on a single shared `RoutingManager`.
    public init(
        probePolicy: ProbePolicy = .passiveDefault,
        cellularPolicy: CellularDataPolicy = .disallowed,
        scheduler: TrafficScheduler = TrafficScheduler(),
        healthThresholds: HealthThresholds = .standard
    ) {
        let sharedRouting = RoutingManager()
        self.discoveryService = InterfaceDiscoveryService(routingManager: sharedRouting)
        self.routingManager = sharedRouting
        self.monitorService = NetworkMonitorService(policy: probePolicy)
        self.scheduler = scheduler
        self.cellularPolicy = cellularPolicy
        self.healthThresholds = healthThresholds
    }

    // MARK: - Lifecycle Control

    /// Starts event-driven interface/route observation plus optional periodic counter/probe sampling.
    public func startMonitoring(
        passiveSamplingIntervalSeconds: TimeInterval = 1.0,
        enablePeriodicSampling: Bool = true
    ) async {
        // Guard against duplicate start calls while already monitoring.
        if pathWatchTask != nil {
            return
        }

        // Load initial snapshot immediately before background loops spin.
        _ = try? await refreshState(runEligibleProbes: false)

        pathWatchTask = Task { [weak self] in
            guard let self else { return }
            let updates = self.discoveryService.discoveryUpdates()
            for await snapshot in updates {
                if Task.isCancelled { break }
                await self.handleDiscoverySnapshot(snapshot, runEligibleProbes: false)
            }
        }

        if enablePeriodicSampling {
            let intervalNanos = UInt64(max(0.25, passiveSamplingIntervalSeconds) * 1_000_000_000)
            periodicSampleTask = Task { [weak self] in
                var tickCount = 0
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: intervalNanos)
                    if Task.isCancelled { break }
                    guard let self else { break }

                    tickCount += 1
                    let probePolicy = await self.monitorService.currentPolicy()
                    let ticksPerProbe = max(1, Int(round(probePolicy.probeIntervalSeconds / max(0.25, passiveSamplingIntervalSeconds))))
                    let shouldProbe = probePolicy.activeProbingEnabled && (tickCount % ticksPerProbe == 0)

                    _ = try? await self.refreshState(runEligibleProbes: shouldProbe)
                }
            }
        }

        currentState = rebuildState(
            interfaces: currentState.interfaces,
            routing: RoutingSnapshot(
                routes: [], // preserve routes in currentState unless refreshed
                capturedAt: currentState.lastUpdatedAt
            ),
            monitorSnapshot: await monitorService.latestSnapshot(),
            isMonitoring: true,
            preserveExistingRouting: true
        )
        broadcastState()
    }

    /// Cancels background discovery and sampling tasks cleanly.
    public func stopMonitoring() {
        pathWatchTask?.cancel()
        pathWatchTask = nil
        periodicSampleTask?.cancel()
        periodicSampleTask = nil

        currentState = MultiflowState(
            interfaces: currentState.interfaces,
            primaryDefaultRoute: currentState.primaryDefaultRoute,
            primaryIPv6DefaultRoute: currentState.primaryIPv6DefaultRoute,
            scopedSecondaryRoutes: currentState.scopedSecondaryRoutes,
            totalObservedDownloadBytesPerSecond: currentState.totalObservedDownloadBytesPerSecond,
            totalObservedUploadBytesPerSecond: currentState.totalObservedUploadBytesPerSecond,
            recentTransitions: currentState.recentTransitions,
            scheduleReport: currentState.scheduleReport,
            isMonitoring: false,
            lastUpdatedAt: Date()
        )
        broadcastState()
    }

    // MARK: - On-Demand Refresh, Probing & Policy Updates

    /// Performs a coordinated discovery, routing, passive counter, optional probing, and scheduler pass.
    @discardableResult
    public func refreshState(
        runEligibleProbes: Bool = false,
        explicitOptInInterfaces: Set<String> = []
    ) async throws -> MultiflowState {
        let discoverySnapshot = try await discoveryService.discoverSnapshot()
        return await handleDiscoverySnapshot(
            discoverySnapshot,
            runEligibleProbes: runEligibleProbes,
            explicitOptInInterfaces: explicitOptInInterfaces
        )
    }

    public func checkVisiblePaths() async throws {
        let snapshot = try await discoveryService.discoverSnapshot()
        try Task.checkCancellation()
        let paths = snapshot.interfaces.map { PathReadiness($0, routes: snapshot.routing.routes, host: "") }
        await monitorService.checkVisiblePaths(paths)
        try Task.checkCancellation()
        _ = try await refreshState()
    }

    /// Triggers an on-demand probe for one interface (requiring opt-in if metered).
    @discardableResult
    public func probeInterface(bsdName: String, explicitOptIn: Bool = false) async throws -> MultiflowState {
        let discoverySnapshot = try await discoveryService.discoverSnapshot()
        if let target = discoverySnapshot.interfaces.first(where: { $0.bsdName == bsdName }) {
            _ = await monitorService.probeInterface(target, explicitOptIn: explicitOptIn || target.unmeteredCandidate)
        }
        return await handleDiscoverySnapshot(discoverySnapshot, runEligibleProbes: false)
    }

    /// Updates cellular scheduling policy and immediately recomputes analytical recommendations.
    public func setCellularPolicy(_ policy: CellularDataPolicy) async {
        self.cellularPolicy = policy
        let currentProbe = await monitorService.currentPolicy()
        var updatedProbe = currentProbe
        updatedProbe.allowMeteredProbing = (policy != .disallowed) && currentProbe.allowMeteredProbing
        await monitorService.updatePolicy(updatedProbe)

        let report = scheduler.evaluate(interfaces: currentState.interfaces, policy: policy)
        currentState = MultiflowState(
            interfaces: currentState.interfaces,
            primaryDefaultRoute: currentState.primaryDefaultRoute,
            primaryIPv6DefaultRoute: currentState.primaryIPv6DefaultRoute,
            scopedSecondaryRoutes: currentState.scopedSecondaryRoutes,
            totalObservedDownloadBytesPerSecond: currentState.totalObservedDownloadBytesPerSecond,
            totalObservedUploadBytesPerSecond: currentState.totalObservedUploadBytesPerSecond,
            recentTransitions: transitions,
            scheduleReport: report,
            isMonitoring: pathWatchTask != nil,
            lastUpdatedAt: Date()
        )
        broadcastState()
    }

    public func setProbePolicy(_ policy: ProbePolicy) async {
        await monitorService.updatePolicy(policy)
    }

    public func setSchedulerWeights(_ weights: SchedulerWeights) {
        self.scheduler = TrafficScheduler(weights: weights)
        let report = scheduler.evaluate(interfaces: currentState.interfaces, policy: cellularPolicy)
        currentState = MultiflowState(
            interfaces: currentState.interfaces,
            primaryDefaultRoute: currentState.primaryDefaultRoute,
            primaryIPv6DefaultRoute: currentState.primaryIPv6DefaultRoute,
            scopedSecondaryRoutes: currentState.scopedSecondaryRoutes,
            totalObservedDownloadBytesPerSecond: currentState.totalObservedDownloadBytesPerSecond,
            totalObservedUploadBytesPerSecond: currentState.totalObservedUploadBytesPerSecond,
            recentTransitions: transitions,
            scheduleReport: report,
            isMonitoring: pathWatchTask != nil,
            lastUpdatedAt: Date()
        )
        broadcastState()
    }

    /// Supplies corroborating captive portal evidence (or clears it when nil).
    public func recordCaptivePortalEvidence(_ evidence: CaptivePortalEvidence?, for bsdName: String) {
        captiveEvidenceByBSD[bsdName] = evidence
    }

    public func snapshot() -> MultiflowState {
        currentState
    }

    /// Count of active `stateUpdates()` subscribers (useful for lifecycle/cancellation verification).
    public func activeStreamSubscriberCount() -> Int {
        streamContinuations.count
    }

    /// Returns a cancellable stream of `MultiflowState` updates for SwiftUI or observers.
    public nonisolated func stateUpdates() -> AsyncStream<MultiflowState> {
        let id = UUID()
        return AsyncStream { continuation in
            Task {
                await self.registerStream(id: id, continuation: continuation)
            }
            continuation.onTermination = { [weak self] _ in
                Task {
                    await self?.unregisterStream(id: id)
                }
            }
        }
    }

    // MARK: - Internal Integration Pipeline

    @discardableResult
    private func handleDiscoverySnapshot(
        _ discoverySnapshot: NetworkDiscoverySnapshot,
        runEligibleProbes: Bool,
        explicitOptInInterfaces: Set<String> = []
    ) async -> MultiflowState {
        if runEligibleProbes {
            _ = await monitorService.probeEligibleInterfaces(
                discoverySnapshot.interfaces,
                explicitOptInInterfaces: explicitOptInInterfaces
            )
        }

        let monitorSnapshot = try? await monitorService.samplePassiveThroughput(for: discoverySnapshot.interfaces)
        let now = Date()

        // Build ManagedInterfaceStates with explainable health assessments
        let managedInterfaces: [ManagedInterfaceState] = discoverySnapshot.interfaces.map { iface in
            let metrics = monitorSnapshot?.metricsByInterface[iface.bsdName]
            let assessment = ConnectionHealthClassifier.classify(
                interface: iface,
                metrics: metrics,
                captiveEvidence: captiveEvidenceByBSD[iface.bsdName],
                thresholds: healthThresholds,
                now: now
            )
            return ManagedInterfaceState(info: iface, metrics: metrics, health: assessment)
        }

        // Detect & record lifecycle transitions cleanly
        detectTransitions(
            newInterfaces: managedInterfaces,
            routing: discoverySnapshot.routing,
            timestamp: now
        )

        // Clean stale captive evidence for disconnected/removed interfaces
        let activeBSDs = Set(managedInterfaces.filter { $0.health.health != .disconnected }.map(\.info.bsdName))
        captiveEvidenceByBSD = captiveEvidenceByBSD.filter { activeBSDs.contains($0.key) }

        let state = rebuildState(
            interfaces: managedInterfaces,
            routing: discoverySnapshot.routing,
            monitorSnapshot: monitorSnapshot,
            isMonitoring: pathWatchTask != nil,
            preserveExistingRouting: false,
            timestamp: now
        )
        self.currentState = state
        broadcastState()
        return state
    }

    private func rebuildState(
        interfaces: [ManagedInterfaceState],
        routing: RoutingSnapshot,
        monitorSnapshot: NetworkMonitorSnapshot?,
        isMonitoring: Bool,
        preserveExistingRouting: Bool,
        timestamp: Date = Date()
    ) -> MultiflowState {
        let report = scheduler.evaluate(interfaces: interfaces, policy: cellularPolicy)
        let primaryV4 = preserveExistingRouting ? currentState.primaryDefaultRoute : routing.primaryIPv4DefaultRoute
        let primaryV6 = preserveExistingRouting ? currentState.primaryIPv6DefaultRoute : routing.primaryIPv6DefaultRoute
        let scoped = preserveExistingRouting ? currentState.scopedSecondaryRoutes : routing.scopedDefaultRoutes

        return MultiflowState(
            interfaces: interfaces,
            primaryDefaultRoute: primaryV4,
            primaryIPv6DefaultRoute: primaryV6,
            scopedSecondaryRoutes: scoped,
            totalObservedDownloadBytesPerSecond: monitorSnapshot?.totalObservedDownloadBytesPerSecond ?? currentState.totalObservedDownloadBytesPerSecond,
            totalObservedUploadBytesPerSecond: monitorSnapshot?.totalObservedUploadBytesPerSecond ?? currentState.totalObservedUploadBytesPerSecond,
            recentTransitions: transitions,
            scheduleReport: report,
            isMonitoring: isMonitoring,
            lastUpdatedAt: timestamp
        )
    }

    private func detectTransitions(
        newInterfaces: [ManagedInterfaceState],
        routing: RoutingSnapshot,
        timestamp: Date
    ) {
        let newByBSD = Dictionary(uniqueKeysWithValues: newInterfaces.map { ($0.info.bsdName, $0) })

        // First observation seeds baselines without noisy synthetic transitions unless USB attached later
        if !previousInterfacesByBSD.isEmpty {
            // Appeared interfaces
            for (bsd, state) in newByBSD where previousInterfacesByBSD[bsd] == nil {
                if state.info.kind == .iPhoneUSB {
                    appendTransition(.usbTetherAttached, interfaceName: bsd, description: "iPhone USB tethering attached (\(bsd))", at: timestamp)
                } else if state.info.kind.isExternalUplinkCandidate {
                    appendTransition(.interfaceAppeared, interfaceName: bsd, description: "\(state.info.displayName) (\(bsd)) appeared", at: timestamp)
                }
            }

            // Disappeared interfaces
            for (bsd, prev) in previousInterfacesByBSD where newByBSD[bsd] == nil {
                if prev.kind == .iPhoneUSB {
                    appendTransition(.usbTetherDetached, interfaceName: bsd, description: "iPhone USB tethering detached (\(bsd))", at: timestamp)
                } else if prev.kind.isExternalUplinkCandidate {
                    appendTransition(.interfaceDisappeared, interfaceName: bsd, description: "\(prev.displayName) (\(bsd)) disappeared", at: timestamp)
                }
            }

            // Health transitions
            for (bsd, state) in newByBSD {
                if let prevHealth = previousHealthByBSD[bsd], prevHealth != state.health.health {
                    appendTransition(
                        .healthChanged,
                        interfaceName: bsd,
                        description: "\(state.info.displayName) (\(bsd)) health: \(prevHealth.displayLabel) → \(state.health.health.displayLabel)",
                        at: timestamp
                    )
                }
            }

            // Primary default route change
            let newPrimaryBSD = routing.primaryIPv4DefaultRoute?.interfaceName
            if newPrimaryBSD != previousPrimaryRouteBSD {
                appendTransition(
                    .primaryRouteChanged,
                    interfaceName: newPrimaryBSD,
                    description: "Primary IPv4 default route: \(previousPrimaryRouteBSD ?? "None") → \(newPrimaryBSD ?? "None")",
                    at: timestamp
                )
            }
        }

        previousInterfacesByBSD = newByBSD.mapValues(\.info)
        previousHealthByBSD = newByBSD.mapValues(\.health.health)
        previousPrimaryRouteBSD = routing.primaryIPv4DefaultRoute?.interfaceName
    }

    private func appendTransition(
        _ kind: ConnectionTransition.Kind,
        interfaceName: String?,
        description: String,
        at timestamp: Date
    ) {
        transitions.insert(
            ConnectionTransition(timestamp: timestamp, kind: kind, interfaceName: interfaceName, description: description),
            at: 0
        )
        if transitions.count > maxTransitionHistory {
            transitions.removeLast(transitions.count - maxTransitionHistory)
        }
    }

    private func registerStream(id: UUID, continuation: AsyncStream<MultiflowState>.Continuation) {
        if terminatedBeforeRegistration.remove(id) != nil {
            continuation.finish()
            return
        }
        streamContinuations[id] = continuation
        continuation.yield(currentState)
    }

    private func unregisterStream(id: UUID) {
        if streamContinuations.removeValue(forKey: id) == nil {
            terminatedBeforeRegistration.insert(id)
        }
    }

    private func broadcastState() {
        for cont in streamContinuations.values {
            cont.yield(currentState)
        }
    }
}

private extension RoutingSnapshot {
    init(routes: [RouteEntry], capturedAt: Date) {
        self.init(capturedAt: capturedAt, routes: routes)
    }
}
