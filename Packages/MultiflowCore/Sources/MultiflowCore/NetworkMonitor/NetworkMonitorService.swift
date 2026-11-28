import Foundation

/// Actor coordinating passive per-interface throughput monitoring (`MIBCounterSource`)
/// and optional interface-pinned latency/jitter/loss probing (`PathProber`).
public actor NetworkMonitorService {
    private let counterSource: any MIBCounterSource
    private let pathProber: any PathProber
    private var throughputCalculator = ThroughputCalculator()
    private var probeCalculator = ProbeStatisticsCalculator()
    private var policy: ProbePolicy
    private var lastMonitorSnapshot: NetworkMonitorSnapshot?

    public init(
        counterSource: any MIBCounterSource = SystemMIBCounterReader(),
        pathProber: any PathProber = InterfacePinnedPathProber(),
        policy: ProbePolicy = .passiveDefault
    ) {
        self.counterSource = counterSource
        self.pathProber = pathProber
        self.policy = policy
    }

    /// Updates probe policy safely (e.g., enabling opt-in probing).
    public func updatePolicy(_ newPolicy: ProbePolicy) {
        self.policy = newPolicy
    }

    public func currentPolicy() -> ProbePolicy {
        policy
    }

    /// Samples passive OS interface byte/packet counters and prunes disconnected interfaces.
    /// Consumes zero network bandwidth.
    public func samplePassiveThroughput(for interfaces: [NetworkInterfaceInfo]) async throws -> NetworkMonitorSnapshot {
        let rawSamples = try await counterSource.readCounters()
        let ratesByBSD = throughputCalculator.process(samples: rawSamples)

        let trackedNames = Set(interfaces.map(\.bsdName))
        probeCalculator.pruneMissingInterfaces(keeping: trackedNames)

        var combined: [String: InterfaceMetricsSnapshot] = [:]
        for iface in interfaces {
            let isMetered = iface.isExpensive || iface.isConstrained || iface.kind == .iPhoneUSB || iface.kind == .cellular
            let optInRequired = isMetered && !policy.allowMeteredProbing
            let probeMetrics = probeCalculator.metrics(for: iface.bsdName, optInRequired: optInRequired)

            combined[iface.bsdName] = InterfaceMetricsSnapshot(
                bsdName: iface.bsdName,
                throughput: ratesByBSD[iface.bsdName],
                probe: probeMetrics
            )
        }

        let snapshot = NetworkMonitorSnapshot(capturedAt: Date(), metricsByInterface: combined)
        self.lastMonitorSnapshot = snapshot
        return snapshot
    }

    /// Executes an explicit interface-pinned probe against a single interface, enforcing cellular opt-in rules.
    public func probeInterface(
        _ interface: NetworkInterfaceInfo,
        explicitOptIn: Bool = false
    ) async -> ProbeMetrics {
        guard policy.isProbingAllowed(for: interface, explicitOptIn: explicitOptIn) else {
            let isMetered = interface.isExpensive || interface.isConstrained || interface.kind == .iPhoneUSB || interface.kind == .cellular
            return probeCalculator.metrics(for: interface.bsdName, optInRequired: isMetered && !policy.allowMeteredProbing)
        }

        let result = await pathProber.probe(
            interface: interface,
            target: policy.target,
            timeoutSeconds: policy.probeTimeoutSeconds
        )
        return probeCalculator.record(result)
    }

    /// Probes all eligible active external uplinks in parallel according to `ProbePolicy`.
    public func probeEligibleInterfaces(
        _ interfaces: [NetworkInterfaceInfo],
        explicitOptInInterfaces: Set<String> = []
    ) async -> [String: ProbeMetrics] {
        let eligible = interfaces.filter { iface in
            policy.isProbingAllowed(for: iface, explicitOptIn: explicitOptInInterfaces.contains(iface.bsdName))
        }

        let target = policy.target
        let timeout = policy.probeTimeoutSeconds
        let prober = self.pathProber

        var outcomes: [ProbeResult] = []
        await withTaskGroup(of: ProbeResult.self) { group in
            for iface in eligible {
                group.addTask {
                    await prober.probe(interface: iface, target: target, timeoutSeconds: timeout)
                }
            }
            for await result in group {
                outcomes.append(result)
            }
        }

        for result in outcomes {
            probeCalculator.record(result)
        }

        var metricsMap: [String: ProbeMetrics] = [:]
        for iface in interfaces {
            let isMetered = iface.isExpensive || iface.isConstrained || iface.kind == .iPhoneUSB || iface.kind == .cellular
            let optInRequired = isMetered && !policy.allowMeteredProbing && !explicitOptInInterfaces.contains(iface.bsdName)
            metricsMap[iface.bsdName] = probeCalculator.metrics(for: iface.bsdName, optInRequired: optInRequired)
        }
        return metricsMap
    }

    public func latestSnapshot() -> NetworkMonitorSnapshot? {
        lastMonitorSnapshot
    }

    public func reset() {
        throughputCalculator.reset()
        probeCalculator.reset()
        lastMonitorSnapshot = nil
    }
}
