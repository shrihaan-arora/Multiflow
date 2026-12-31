import Foundation

/// Actor coordinating passive per-interface throughput monitoring (`MIBCounterSource`)
/// and optional interface-pinned latency/jitter/loss probing (`PathProber`).
public actor NetworkMonitorService {
    private let counterSource: any MIBCounterSource
    private let pathProber: any PathProber
    private var throughputCalculator = ThroughputCalculator()
    private var probeCalculator = ProbeStatisticsCalculator()
    private var identities: [String: LinkIdentity] = [:]

    private struct LinkIdentity: Equatable {
        let index: UInt32
        let kind: InterfaceKind
        let addresses: [IPAddressInfo]
        let gateway4: String?
        let gateway6: String?
        let primary: Bool
        let scoped: Bool

        init(_ info: NetworkInterfaceInfo) {
            index = info.index
            kind = info.kind
            addresses = info.addresses.sorted { $0.address < $1.address }
            gateway4 = info.ipv4Gateway
            gateway6 = info.ipv6Gateway
            primary = info.isDefaultRoute
            scoped = info.hasScopedDefaultRoute
        }
    }

    /// Separate from background policy. Never opt in metered links on the user's behalf.
    public func checkVisiblePaths(_ paths: [PathReadiness]) async {
        let prober = pathProber
        let timeout = policy.probeTimeoutSeconds
        await withTaskGroup(of: (NetworkInterfaceInfo, ProbeResult).self) { group in
            for path in paths {
                guard let available = path.probeTarget else { continue }
                let target = path.default4 && path.info.hasIPv4 ? policy.target : available
                group.addTask {
                    let result = await prober.probe(interface: path.info, target: target, timeoutSeconds: timeout)
                    return (path.info, result)
                }
            }
            for await (info, result) in group where !Task.isCancelled {
                if identities[info.bsdName] == LinkIdentity(info) {
                    probeCalculator.record(result)
                }
            }
        }
    }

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

        let current = Dictionary(uniqueKeysWithValues: interfaces.filter(\.linkReady).map { ($0.bsdName, LinkIdentity($0)) })
        let unchanged = current.keys.filter { identities[$0] == nil || current[$0] == identities[$0] }
        probeCalculator.pruneMissingInterfaces(keeping: Set(unchanged))
        identities = current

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
