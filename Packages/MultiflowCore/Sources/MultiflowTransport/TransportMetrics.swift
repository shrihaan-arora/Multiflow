import Foundation

/// Explicitly distinguishes simulated / local loopback telemetry from real physical paths.
public enum TransportEnvironmentOrigin: String, Codable, Sendable, Equatable {
    case simulated
    case localLoopbackRelay
    case physicalInterfacePinned

    public var displayLabel: String {
        switch self {
        case .simulated: return "Simulated Harness"
        case .localLoopbackRelay: return "Local Loopback Relay (127.0.0.1)"
        case .physicalInterfacePinned: return "Physical Interface-Pinned"
        }
    }
}

/// Lifecycle state of one transport path inside `TransportClient`.
public enum TransportPathHealth: String, Codable, Sendable, Equatable {
    case initializing
    case active
    case degraded
    case congested
    case recovering
    case failed
    case disconnected
}

/// Live telemetry for a single path inside an experimental multipath session.
public struct TransportPathMetrics: Identifiable, Codable, Sendable, Equatable {
    public var id: UInt8 { pathId }
    public let pathId: UInt8
    public let label: String
    public let interfaceName: String
    public let osBindingConfirmed: Bool
    public let isMetered: Bool
    public let health: TransportPathHealth
    public let ewmaRTTMilliseconds: Double
    public let jitterMilliseconds: Double
    public let framesSent: UInt64
    public let framesDelivered: UInt64
    public let framesDropped: UInt64
    public let bytesSent: UInt64
    public let bytesDelivered: UInt64
    public let observedThroughputBytesPerSecond: Double
    public let inflightCount: Int
    public let lastActivityAt: Date?

    public var frameLossRatio: Double {
        let total = framesDelivered + framesDropped
        guard total > 0 else { return 0 }
        return Double(framesDropped) / Double(total)
    }

    public init(
        pathId: UInt8,
        label: String,
        interfaceName: String,
        osBindingConfirmed: Bool = false,
        isMetered: Bool,
        health: TransportPathHealth,
        ewmaRTTMilliseconds: Double,
        jitterMilliseconds: Double = 0,
        framesSent: UInt64 = 0,
        framesDelivered: UInt64 = 0,
        framesDropped: UInt64 = 0,
        bytesSent: UInt64 = 0,
        bytesDelivered: UInt64 = 0,
        observedThroughputBytesPerSecond: Double = 0,
        inflightCount: Int = 0,
        lastActivityAt: Date? = nil
    ) {
        self.pathId = pathId
        self.label = label
        self.interfaceName = interfaceName
        self.osBindingConfirmed = osBindingConfirmed
        self.isMetered = isMetered
        self.health = health
        self.ewmaRTTMilliseconds = ewmaRTTMilliseconds
        self.jitterMilliseconds = jitterMilliseconds
        self.framesSent = framesSent
        self.framesDelivered = framesDelivered
        self.framesDropped = framesDropped
        self.bytesSent = bytesSent
        self.bytesDelivered = bytesDelivered
        self.observedThroughputBytesPerSecond = observedThroughputBytesPerSecond
        self.inflightCount = inflightCount
        self.lastActivityAt = lastActivityAt
    }
}

/// Overall session state for `TransportClient` / `TransportRelay`.
public enum TransportSessionState: Codable, Sendable, Equatable {
    case idle
    case handshaking
    case active
    case degraded
    case failed(String)
    case closed

    public var label: String {
        switch self {
        case .idle: return "Idle"
        case .handshaking: return "Handshaking"
        case .active: return "Active"
        case .degraded: return "Degraded"
        case .failed(let msg): return "Failed: \(msg)"
        case .closed: return "Closed"
        }
    }
}

/// Complete snapshot of an experimental multipath transport session.
public struct TransportMetricsSnapshot: Codable, Sendable, Equatable {
    public let sessionId: UInt64?
    public let sessionState: TransportSessionState
    public let origin: TransportEnvironmentOrigin
    public let relayStatus: String
    public let paths: [TransportPathMetrics]
    public let totalFramesSent: UInt64
    public let totalFramesReceived: UInt64
    public let totalBytesDelivered: UInt64
    public let duplicateFramesDropped: UInt64
    public let missingFramesSkipped: UInt64
    public let outOfOrderFramesReordered: UInt64
    public let aggregateThroughputBytesPerSecond: Double
    public let reassemblyBufferOccupancy: Int
    public let lastTransferDurationMilliseconds: Double?
    public let updatedAt: Date
    public let experimentalNotice: String

    public init(
        sessionId: UInt64? = nil,
        sessionState: TransportSessionState = .idle,
        origin: TransportEnvironmentOrigin = .simulated,
        relayStatus: String = "Disconnected",
        paths: [TransportPathMetrics] = [],
        totalFramesSent: UInt64 = 0,
        totalFramesReceived: UInt64 = 0,
        totalBytesDelivered: UInt64 = 0,
        duplicateFramesDropped: UInt64 = 0,
        missingFramesSkipped: UInt64 = 0,
        outOfOrderFramesReordered: UInt64 = 0,
        aggregateThroughputBytesPerSecond: Double = 0,
        reassemblyBufferOccupancy: Int = 0,
        lastTransferDurationMilliseconds: Double? = nil,
        updatedAt: Date = Date(),
        experimentalNotice: String = "Experimental isolated prototype — does not modify OS routing or normal internet traffic."
    ) {
        self.sessionId = sessionId
        self.sessionState = sessionState
        self.origin = origin
        self.relayStatus = relayStatus
        self.paths = paths
        self.totalFramesSent = totalFramesSent
        self.totalFramesReceived = totalFramesReceived
        self.totalBytesDelivered = totalBytesDelivered
        self.duplicateFramesDropped = duplicateFramesDropped
        self.missingFramesSkipped = missingFramesSkipped
        self.outOfOrderFramesReordered = outOfOrderFramesReordered
        self.aggregateThroughputBytesPerSecond = aggregateThroughputBytesPerSecond
        self.reassemblyBufferOccupancy = reassemblyBufferOccupancy
        self.lastTransferDurationMilliseconds = lastTransferDurationMilliseconds
        self.updatedAt = updatedAt
        self.experimentalNotice = experimentalNotice
    }
}
