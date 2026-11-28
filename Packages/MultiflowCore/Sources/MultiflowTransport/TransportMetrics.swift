import Foundation

/// Explicitly distinguishes simulated / local loopback telemetry from real remote relay transfers.
public enum TransportEnvironmentOrigin: String, Codable, Sendable, Equatable {
    case simulated
    case localLoopbackRelay
    case remoteRelayInterfacePinned

    public var displayLabel: String {
        switch self {
        case .simulated: return "Simulated Harness"
        case .localLoopbackRelay: return "Local Loopback Relay (127.0.0.1)"
        case .remoteRelayInterfacePinned: return "Remote Relay • Interface-Pinned"
        }
    }
}

/// Cryptographic identity & handshake authentication status of the session.
public enum TransportAuthenticationStatus: String, Codable, Sendable, Equatable {
    case unauthenticated
    case authenticatedPinnedRelay
    case mutualAuthenticated
    case failedAuthentication

    public var label: String {
        switch self {
        case .unauthenticated: return "Unauthenticated"
        case .authenticatedPinnedRelay: return "Verified (Ed25519 Pinned + X25519)"
        case .mutualAuthenticated: return "Mutual Auth (Ed25519 + PSK + X25519)"
        case .failedAuthentication: return "Authentication Failed"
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
    public let minRTTMilliseconds: Double
    public let ewmaRTTMilliseconds: Double
    public let queuingDelayMilliseconds: Double
    public let jitterMilliseconds: Double
    public let congestionWindow: Int
    public let consecutiveFailures: Int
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
        minRTTMilliseconds: Double? = nil,
        ewmaRTTMilliseconds: Double,
        queuingDelayMilliseconds: Double = 0,
        jitterMilliseconds: Double = 0,
        congestionWindow: Int = 32,
        consecutiveFailures: Int = 0,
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
        let baselineMin = minRTTMilliseconds ?? ewmaRTTMilliseconds
        self.minRTTMilliseconds = baselineMin
        self.ewmaRTTMilliseconds = ewmaRTTMilliseconds
        self.queuingDelayMilliseconds = max(0, queuingDelayMilliseconds > 0 ? queuingDelayMilliseconds : (ewmaRTTMilliseconds - baselineMin))
        self.jitterMilliseconds = jitterMilliseconds
        self.congestionWindow = max(1, congestionWindow)
        self.consecutiveFailures = consecutiveFailures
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
    case recovering
    case failed(String)
    case closed

    public var label: String {
        switch self {
        case .idle: return "Idle"
        case .handshaking: return "Handshaking"
        case .active: return "Active"
        case .degraded: return "Degraded"
        case .recovering: return "Recovering"
        case .failed(let msg): return "Failed: \(msg)"
        case .closed: return "Closed"
        }
    }
}

/// Complete snapshot of an experimental multipath transport session.
public struct TransportMetricsSnapshot: Codable, Sendable, Equatable {
    public let sessionId: UInt64?
    public let sessionState: TransportSessionState
    public let authenticationStatus: TransportAuthenticationStatus
    public let relayIdentityFingerprint: String?
    public let origin: TransportEnvironmentOrigin
    public let relayStatus: String
    public let recoveryState: String
    public let paths: [TransportPathMetrics]
    public let totalFramesSent: UInt64
    public let totalFramesReceived: UInt64
    public let totalFramesDropped: UInt64
    public let initialFramesPlanned: UInt64
    public let retransmittedFrames: UInt64
    public let recoveredFrames: UInt64
    public let unrecoverableFrames: UInt64
    public let totalBytesDelivered: UInt64
    public let duplicateFramesDropped: UInt64
    public let replayFramesRejected: UInt64
    public let invalidFramesRejected: UInt64
    public let missingFramesSkipped: UInt64
    public let outOfOrderFramesReordered: UInt64
    public let aggregateThroughputBytesPerSecond: Double
    public let reassemblyBufferOccupancy: Int
    public let reassemblyDelayMilliseconds: Double
    public let lastTransferDurationMilliseconds: Double?
    public let recentErrors: [String]
    public let updatedAt: Date
    public let experimentalNotice: String

    public var transientDropRatio: Double {
        totalFramesSent > 0 ? Double(totalFramesDropped) / Double(totalFramesSent) : 0
    }

    public var applicationLossRatio: Double {
        initialFramesPlanned > 0 ? Double(unrecoverableFrames) / Double(initialFramesPlanned) : 0
    }

    public init(
        sessionId: UInt64? = nil,
        sessionState: TransportSessionState = .idle,
        authenticationStatus: TransportAuthenticationStatus = .unauthenticated,
        relayIdentityFingerprint: String? = nil,
        origin: TransportEnvironmentOrigin = .simulated,
        relayStatus: String = "Disconnected",
        recoveryState: String = "Nominal",
        paths: [TransportPathMetrics] = [],
        totalFramesSent: UInt64 = 0,
        totalFramesReceived: UInt64 = 0,
        totalFramesDropped: UInt64 = 0,
        initialFramesPlanned: UInt64 = 0,
        retransmittedFrames: UInt64 = 0,
        recoveredFrames: UInt64 = 0,
        unrecoverableFrames: UInt64 = 0,
        totalBytesDelivered: UInt64 = 0,
        duplicateFramesDropped: UInt64 = 0,
        replayFramesRejected: UInt64 = 0,
        invalidFramesRejected: UInt64 = 0,
        missingFramesSkipped: UInt64 = 0,
        outOfOrderFramesReordered: UInt64 = 0,
        aggregateThroughputBytesPerSecond: Double = 0,
        reassemblyBufferOccupancy: Int = 0,
        reassemblyDelayMilliseconds: Double = 0,
        lastTransferDurationMilliseconds: Double? = nil,
        recentErrors: [String] = [],
        updatedAt: Date = Date(),
        experimentalNotice: String = "Experimental isolated prototype — does not modify OS routing or represent system-wide internet speed."
    ) {
        self.sessionId = sessionId
        self.sessionState = sessionState
        self.authenticationStatus = authenticationStatus
        self.relayIdentityFingerprint = relayIdentityFingerprint
        self.origin = origin
        self.relayStatus = relayStatus
        self.recoveryState = recoveryState
        self.paths = paths
        self.totalFramesSent = totalFramesSent
        self.totalFramesReceived = totalFramesReceived
        self.totalFramesDropped = totalFramesDropped
        self.initialFramesPlanned = initialFramesPlanned
        self.retransmittedFrames = retransmittedFrames
        self.recoveredFrames = recoveredFrames
        self.unrecoverableFrames = unrecoverableFrames
        self.totalBytesDelivered = totalBytesDelivered
        self.duplicateFramesDropped = duplicateFramesDropped
        self.replayFramesRejected = replayFramesRejected
        self.invalidFramesRejected = invalidFramesRejected
        self.missingFramesSkipped = missingFramesSkipped
        self.outOfOrderFramesReordered = outOfOrderFramesReordered
        self.aggregateThroughputBytesPerSecond = aggregateThroughputBytesPerSecond
        self.reassemblyBufferOccupancy = reassemblyBufferOccupancy
        self.reassemblyDelayMilliseconds = reassemblyDelayMilliseconds
        self.lastTransferDurationMilliseconds = lastTransferDurationMilliseconds
        self.recentErrors = recentErrors
        self.updatedAt = updatedAt
        self.experimentalNotice = experimentalNotice
    }
}
