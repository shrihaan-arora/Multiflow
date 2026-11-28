import Foundation
import Network

/// Policy governing passive monitoring vs. lightweight active interface probing.
/// Cellular/expensive interfaces (`.iPhoneUSB`, `.cellular`) are strictly opt-in for active probing.
public struct ProbePolicy: Codable, Sendable, Equatable {
    public var passiveIntervalSeconds: TimeInterval
    public var activeProbingEnabled: Bool
    public var allowMeteredProbing: Bool
    public var probeIntervalSeconds: TimeInterval
    public var probeTimeoutSeconds: TimeInterval
    public var target: ProbeTarget

    public init(
        passiveIntervalSeconds: TimeInterval = 1.0,
        activeProbingEnabled: Bool = false,
        allowMeteredProbing: Bool = false,
        probeIntervalSeconds: TimeInterval = 5.0,
        probeTimeoutSeconds: TimeInterval = 2.0,
        target: ProbeTarget = .cloudflareHTTPS
    ) {
        self.passiveIntervalSeconds = passiveIntervalSeconds
        self.activeProbingEnabled = activeProbingEnabled
        self.allowMeteredProbing = allowMeteredProbing
        self.probeIntervalSeconds = probeIntervalSeconds
        self.probeTimeoutSeconds = probeTimeoutSeconds
        self.target = target
    }

    /// Default privacy & cellular-safe policy: passive OS counters only, zero network bytes spent.
    public static let passiveDefault = ProbePolicy()

    /// Lightweight active probes on unmetered interfaces (e.g., Wi-Fi), keeping cellular/iPhone USB opt-in.
    public static let lightweightUnmetered = ProbePolicy(
        passiveIntervalSeconds: 1.0,
        activeProbingEnabled: true,
        allowMeteredProbing: false,
        probeIntervalSeconds: 5.0,
        probeTimeoutSeconds: 2.0,
        target: .cloudflareHTTPS
    )

    /// Evaluates whether active probing is permitted for a given interface.
    public func isProbingAllowed(for interface: NetworkInterfaceInfo, explicitOptIn: Bool = false) -> Bool {
        guard interface.kind.isExternalUplinkCandidate,
              interface.status == .up,
              (interface.primaryIPv4Address != nil || interface.primaryIPv6Address != nil) else {
            return false
        }

        let isMetered = interface.isExpensive || interface.isConstrained || interface.kind == .iPhoneUSB || interface.kind == .cellular
        if isMetered {
            return explicitOptIn || allowMeteredProbing
        }
        return explicitOptIn || activeProbingEnabled
    }
}

/// Protocol abstracting interface-pinned active latency/reachability probes.
public protocol PathProber: Sendable {
    func probe(
        interface: NetworkInterfaceInfo,
        target: ProbeTarget,
        timeoutSeconds: TimeInterval
    ) async -> ProbeResult
}

/// Live macOS prober binding each `NWConnection` strictly to the target `NWInterface`
/// via `NWParameters.requiredInterface`. Never silently falls back to the default route.
public final class InterfacePinnedPathProber: PathProber, @unchecked Sendable {
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "com.multiflow.pathprober", qos: .utility)
    private var interfacesByBSD: [String: NWInterface] = [:]
    private var monitors: [NWPathMonitor] = []

    public init() {
        startMonitors()
    }

    deinit {
        lock.withLock {
            for monitor in monitors {
                monitor.cancel()
            }
            monitors.removeAll()
        }
    }

    private func startMonitors() {
        // Maintain general + interface-type monitors so secondary (scoped) interfaces such as
        // iPhone USB (`wiredEthernet`) and Wi-Fi (`wifi`) expose their concrete `NWInterface` objects.
        let generalMonitor = NWPathMonitor()
        let wifiMonitor = NWPathMonitor(requiredInterfaceType: .wifi)
        let wiredMonitor = NWPathMonitor(requiredInterfaceType: .wiredEthernet)
        let cellularMonitor = NWPathMonitor(requiredInterfaceType: .cellular)

        let created = [generalMonitor, wifiMonitor, wiredMonitor, cellularMonitor]
        for monitor in created {
            monitor.pathUpdateHandler = { [weak self] path in
                self?.recordInterfaces(from: path)
            }
            monitor.start(queue: queue)
            recordInterfaces(from: monitor.currentPath)
        }

        lock.withLock {
            self.monitors = created
        }
    }

    private func recordInterfaces(from path: NWPath) {
        lock.withLock {
            for iface in path.availableInterfaces {
                interfacesByBSD[iface.name] = iface
            }
        }
    }

    private func resolveNWInterface(named bsdName: String) -> NWInterface? {
        lock.withLock {
            if let existing = interfacesByBSD[bsdName] {
                return existing
            }
            for monitor in monitors {
                if let match = monitor.currentPath.availableInterfaces.first(where: { $0.name == bsdName }) {
                    interfacesByBSD[bsdName] = match
                    return match
                }
            }
            return nil
        }
    }

    public func probe(
        interface: NetworkInterfaceInfo,
        target: ProbeTarget,
        timeoutSeconds: TimeInterval
    ) async -> ProbeResult {
        // Resolve the concrete NWInterface; never fall back to `requiredInterface = nil`.
        var resolved = resolveNWInterface(named: interface.bsdName)
        if resolved == nil {
            // Brief yield in case NWPathMonitor just started asynchronously.
            try? await Task.sleep(nanoseconds: 50_000_000)
            resolved = resolveNWInterface(named: interface.bsdName)
        }

        guard let nwInterface = resolved else {
            return ProbeResult(
                interfaceName: interface.bsdName,
                target: target,
                succeeded: false,
                timedOut: false,
                failureReason: "NWInterface handle unavailable for \(interface.bsdName); refused to fall back to default route"
            )
        }

        guard let nwPort = NWEndpoint.Port(rawValue: target.port) else {
            return ProbeResult(
                interfaceName: interface.bsdName,
                target: target,
                succeeded: false,
                timedOut: false,
                failureReason: "Invalid probe port \(target.port)"
            )
        }

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.connectionTimeout = max(1, Int(ceil(timeoutSeconds)))
        let parameters = NWParameters(tls: nil, tcp: tcpOptions)
        parameters.requiredInterface = nwInterface
        parameters.allowLocalEndpointReuse = true

        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(target.host), port: nwPort)
        let connection = NWConnection(to: endpoint, using: parameters)

        return await withCheckedContinuation { continuation in
            let resumeGuard = ProbeResumeGuard()
            let clock = ContinuousClock()
            let startInstant = clock.now

            queue.asyncAfter(deadline: .now() + timeoutSeconds) {
                if resumeGuard.tryClaim() {
                    connection.cancel()
                    continuation.resume(returning: ProbeResult(
                        interfaceName: interface.bsdName,
                        target: target,
                        succeeded: false,
                        timedOut: true,
                        failureReason: "Probe timed out after \(String(format: "%.1f", timeoutSeconds))s on \(interface.bsdName)"
                    ))
                }
            }

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    let duration = startInstant.duration(to: clock.now)
                    let rttMs = Double(duration.components.seconds) * 1000.0 +
                        Double(duration.components.attoseconds) / 1e15
                    let verifiedName = connection.currentPath?.availableInterfaces.first?.name

                    // Fail closed if OS reported a different interface than requested.
                    if let verifiedName, verifiedName != interface.bsdName {
                        if resumeGuard.tryClaim() {
                            connection.cancel()
                            continuation.resume(returning: ProbeResult(
                                interfaceName: interface.bsdName,
                                target: target,
                                succeeded: false,
                                timedOut: false,
                                failureReason: "Path interface mismatch: expected \(interface.bsdName), got \(verifiedName)",
                                verifiedInterfaceName: verifiedName
                            ))
                        }
                        return
                    }

                    if resumeGuard.tryClaim() {
                        connection.cancel()
                        continuation.resume(returning: ProbeResult(
                            interfaceName: interface.bsdName,
                            target: target,
                            succeeded: true,
                            rttMilliseconds: rttMs,
                            timedOut: false,
                            verifiedInterfaceName: verifiedName ?? interface.bsdName
                        ))
                    }

                case .failed(let error):
                    if resumeGuard.tryClaim() {
                        connection.cancel()
                        continuation.resume(returning: ProbeResult(
                            interfaceName: interface.bsdName,
                            target: target,
                            succeeded: false,
                            timedOut: false,
                            failureReason: error.localizedDescription
                        ))
                    }

                case .waiting(let error):
                    // Waiting immediately with POSIX ENETDOWN/EHOSTUNREACH can persist until timeout;
                    // allow bounded wait up to `timeoutSeconds` in case interface link completes.
                    _ = error

                case .cancelled:
                    if resumeGuard.tryClaim() {
                        continuation.resume(returning: ProbeResult(
                            interfaceName: interface.bsdName,
                            target: target,
                            succeeded: false,
                            timedOut: false,
                            failureReason: "Probe cancelled"
                        ))
                    }

                default:
                    break
                }
            }

            connection.start(queue: queue)
        }
    }
}

private final class ProbeResumeGuard: @unchecked Sendable {
    private let lock = NSLock()
    private var claimed = false

    func tryClaim() -> Bool {
        lock.withLock {
            guard !claimed else { return false }
            claimed = true
            return true
        }
    }
}

/// Pure sliding-window statistics calculator for per-interface RTT, RFC 3550 smoothed jitter,
/// packet loss percentage, and health classification.
public struct ProbeStatisticsCalculator: Sendable {
    private struct InterfaceHistory: Sendable {
        var results: [ProbeResult] = []
        var smoothedJitterMs: Double?
        var previousSuccessRTTMs: Double?
        var lastSuccessfulAt: Date?
    }

    private let windowSize: Int
    private var historyByInterface: [String: InterfaceHistory] = [:]

    public init(windowSize: Int = 20) {
        self.windowSize = max(1, windowSize)
    }

    /// Records a new probe result for an interface and returns updated aggregated `ProbeMetrics`.
    @discardableResult
    public mutating func record(_ result: ProbeResult) -> ProbeMetrics {
        var entry = historyByInterface[result.interfaceName] ?? InterfaceHistory()
        entry.results.append(result)
        if entry.results.count > windowSize {
            entry.results.removeFirst(entry.results.count - windowSize)
        }

        if result.succeeded, let rtt = result.rttMilliseconds {
            entry.lastSuccessfulAt = result.timestamp
            if let prevRTT = entry.previousSuccessRTTMs {
                let deviation = abs(rtt - prevRTT)
                let prevJitter = entry.smoothedJitterMs ?? 0.0
                // RFC 3550 smoothed jitter: J = J + (|D| - J) / 16
                entry.smoothedJitterMs = prevJitter + (deviation - prevJitter) / 16.0
            } else {
                entry.smoothedJitterMs = entry.smoothedJitterMs ?? 0.0
            }
            entry.previousSuccessRTTMs = rtt
        }

        historyByInterface[result.interfaceName] = entry
        return metrics(for: result.interfaceName)
    }

    /// Returns current aggregated metrics for the requested interface.
    public func metrics(for bsdName: String, optInRequired: Bool = false) -> ProbeMetrics {
        guard let entry = historyByInterface[bsdName], !entry.results.isEmpty else {
            return ProbeMetrics(
                interfaceName: bsdName,
                status: optInRequired ? .optInRequiredForCellular : .idle,
                origin: .unavailable
            )
        }

        let total = entry.results.count
        let successes = entry.results.filter(\.succeeded)
        let rtts = successes.compactMap(\.rttMilliseconds)
        let successCount = successes.count
        let failedCount = total - successCount
        let lossPercent = (Double(failedCount) / Double(total)) * 100.0

        let lastResult = entry.results.last
        let avgRTT = rtts.isEmpty ? nil : (rtts.reduce(0.0, +) / Double(rtts.count))
        let minRTT = rtts.min()

        let status: ProbeHealthStatus
        if optInRequired {
            status = .optInRequiredForCellular
        } else if successCount == 0 {
            if let reason = lastResult?.failureReason, !(lastResult?.timedOut ?? false) {
                status = .failed(reason)
            } else {
                status = .unreachable
            }
        } else if lossPercent >= 15.0 || (entry.smoothedJitterMs ?? 0.0) > 40.0 || (lastResult?.succeeded == false) {
            status = .degraded
        } else {
            status = .healthy
        }

        return ProbeMetrics(
            interfaceName: bsdName,
            status: status,
            lastRTTMilliseconds: lastResult?.rttMilliseconds,
            averageRTTMilliseconds: avgRTT,
            minRTTMilliseconds: minRTT,
            smoothedJitterMilliseconds: entry.smoothedJitterMs,
            packetLossPercent: lossPercent,
            successfulProbes: successCount,
            totalProbes: total,
            lastSuccessfulAt: entry.lastSuccessfulAt,
            lastFailureReason: lastResult?.succeeded == true ? nil : lastResult?.failureReason,
            origin: .measured
        )
    }

    /// Prunes metrics for interfaces that have disappeared from the system.
    public mutating func pruneMissingInterfaces(keeping activeNames: Set<String>) {
        historyByInterface = historyByInterface.filter { activeNames.contains($0.key) }
    }

    public mutating func reset() {
        historyByInterface.removeAll()
    }
}
