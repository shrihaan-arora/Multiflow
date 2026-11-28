import Foundation

/// High-level connectivity & health classification for an interface.
public enum ConnectionHealth: String, Codable, Sendable, Equatable {
    case disconnected
    case connectingOrUnknown
    case healthy
    case degraded
    case unreachable
    case captivePortalSuspected

    public var displayLabel: String {
        switch self {
        case .disconnected: return "Disconnected"
        case .connectingOrUnknown: return "Connecting / Unknown"
        case .healthy: return "Healthy"
        case .degraded: return "Degraded"
        case .unreachable: return "Unreachable"
        case .captivePortalSuspected: return "Captive Portal Suspected"
        }
    }
}

/// Explainable reason supporting a `ConnectionHealth` assessment.
public enum HealthReason: Codable, Sendable, Equatable, Hashable {
    case interfaceDisconnected
    case interfaceInactive
    case noValidAddress
    case routeUnavailable
    case awaitingProbe
    case passiveMonitoringOnly
    case highLatency(milliseconds: Double)
    case highJitter(milliseconds: Double)
    case repeatedProbeFailures(failedCount: Int, totalCount: Int)
    case probeError(String)
    case captivePortalEvidence(String)
    case healthyMeasurements

    public var description: String {
        switch self {
        case .interfaceDisconnected:
            return "Interface is disconnected or down"
        case .interfaceInactive:
            return "Interface is up but link is not running"
        case .noValidAddress:
            return "No valid IPv4 or non-link-local IPv6 address assigned"
        case .routeUnavailable:
            return "No default route or gateway associated with interface"
        case .awaitingProbe:
            return "Link is up; awaiting interface-pinned reachability probes"
        case .passiveMonitoringOnly:
            return "Passive monitoring active; cellular/metered probing requires opt-in"
        case .highLatency(let ms):
            return String(format: "High latency (%.0f ms)", ms)
        case .highJitter(let ms):
            return String(format: "High jitter (%.1f ms)", ms)
        case .repeatedProbeFailures(let failed, let total):
            return "Repeated probe failures (\(failed)/\(total) failed)"
        case .probeError(let details):
            return "Probe failure: \(details)"
        case .captivePortalEvidence(let detail):
            return "Captive portal suspected: \(detail)"
        case .healthyMeasurements:
            return "All reachability, latency, and stability checks within thresholds"
        }
    }
}

/// Captive portal signal injected only when corroborating evidence exists (never a single failed probe).
public struct CaptivePortalEvidence: Codable, Sendable, Equatable {
    public let reason: String
    public let observedAt: Date

    public init(reason: String, observedAt: Date = Date()) {
        self.reason = reason
        self.observedAt = observedAt
    }
}

/// Transparent classification result combining health state and supporting reasons.
public struct ConnectionHealthAssessment: Codable, Sendable, Equatable {
    public let health: ConnectionHealth
    public let reasons: [HealthReason]
    public let evaluatedAt: Date

    public init(
        health: ConnectionHealth,
        reasons: [HealthReason],
        evaluatedAt: Date = Date()
    ) {
        self.health = health
        self.reasons = reasons
        self.evaluatedAt = evaluatedAt
    }

    public var summaryText: String {
        reasons.map(\.description).joined(separator: "; ")
    }
}

/// Auditable lifecycle event recorded by `ConnectionManager` when interfaces, routes, or health change.
public struct ConnectionTransition: Identifiable, Codable, Sendable, Equatable {
    public enum Kind: String, Codable, Sendable, Equatable {
        case interfaceAppeared
        case interfaceDisappeared
        case usbTetherAttached
        case usbTetherDetached
        case primaryRouteChanged
        case healthChanged
    }

    public let id: UUID
    public let timestamp: Date
    public let kind: Kind
    public let interfaceName: String?
    public let description: String

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        kind: Kind,
        interfaceName: String? = nil,
        description: String
    ) {
        self.id = id
        self.timestamp = timestamp
        self.kind = kind
        self.interfaceName = interfaceName
        self.description = description
    }
}

/// Complete managed state for a single discovered network interface.
public struct ManagedInterfaceState: Identifiable, Codable, Sendable, Equatable {
    public var id: String { info.bsdName }
    public let info: NetworkInterfaceInfo
    public let metrics: InterfaceMetricsSnapshot?
    public let health: ConnectionHealthAssessment
    public let isMetered: Bool

    public init(
        info: NetworkInterfaceInfo,
        metrics: InterfaceMetricsSnapshot?,
        health: ConnectionHealthAssessment
    ) {
        self.info = info
        self.metrics = metrics
        self.health = health
        self.isMetered = info.isExpensive || info.isConstrained || info.kind == .iPhoneUSB || info.kind == .cellular
    }
}

/// Unified system state produced by `ConnectionManager`.
public struct MultiflowState: Sendable, Equatable {
    public let interfaces: [ManagedInterfaceState]
    public let primaryDefaultRoute: RouteEntry?
    public let primaryIPv6DefaultRoute: RouteEntry?
    public let scopedSecondaryRoutes: [RouteEntry]
    public let totalObservedDownloadBytesPerSecond: Double
    public let totalObservedUploadBytesPerSecond: Double
    public let recentTransitions: [ConnectionTransition]
    public let scheduleReport: TrafficScheduleReport
    public let isMonitoring: Bool
    public let lastUpdatedAt: Date

    public init(
        interfaces: [ManagedInterfaceState] = [],
        primaryDefaultRoute: RouteEntry? = nil,
        primaryIPv6DefaultRoute: RouteEntry? = nil,
        scopedSecondaryRoutes: [RouteEntry] = [],
        totalObservedDownloadBytesPerSecond: Double = 0,
        totalObservedUploadBytesPerSecond: Double = 0,
        recentTransitions: [ConnectionTransition] = [],
        scheduleReport: TrafficScheduleReport = .empty,
        isMonitoring: Bool = false,
        lastUpdatedAt: Date = Date()
    ) {
        self.interfaces = interfaces
        self.primaryDefaultRoute = primaryDefaultRoute
        self.primaryIPv6DefaultRoute = primaryIPv6DefaultRoute
        self.scopedSecondaryRoutes = scopedSecondaryRoutes
        self.totalObservedDownloadBytesPerSecond = totalObservedDownloadBytesPerSecond
        self.totalObservedUploadBytesPerSecond = totalObservedUploadBytesPerSecond
        self.recentTransitions = recentTransitions
        self.scheduleReport = scheduleReport
        self.isMonitoring = isMonitoring
        self.lastUpdatedAt = lastUpdatedAt
    }

    /// Connected external internet candidate interfaces (e.g., Wi-Fi, iPhone USB, Ethernet).
    public var activeExternalInterfaces: [ManagedInterfaceState] {
        interfaces.filter {
            $0.info.kind.isExternalUplinkCandidate &&
            $0.health.health != .disconnected &&
            ($0.info.primaryIPv4Address != nil || $0.info.primaryIPv6Address != nil)
        }
    }

    public var hasMeteredConnectionActive: Bool {
        activeExternalInterfaces.contains(where: \.isMetered)
    }
}
