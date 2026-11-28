import Foundation
import CryptoKit

/// Execution mode for the experimental multipath transport subsystem.
public enum TransportExperimentMode: String, Codable, Sendable, Equatable, CaseIterable {
    /// Default disabled state: zero experimental transport tasks or sockets run.
    case disabled
    /// In-process deterministic multipath simulation with configurable path latency/loss.
    case simulatedMultipathLab
    /// Local loopback UDP relay harness on 127.0.0.1 for local protocol validation only.
    case localLoopbackRelay
    /// Interface-pinned UDP client targeting an external / Linux `multiflow-relay` process.
    case remoteRelayUDP
}

/// Scheduling strategy used by `TransportPathScheduler` (data plane, distinct from Phase 1 analytical `TrafficScheduler`).
public enum TransportSchedulingMode: String, Codable, Sendable, Equatable, CaseIterable {
    case unmeteredPrimaryOnly
    case failoverOnly
    case latencyWeightedAggregate
    case redundantCritical
}

/// Configuration for an experimental multipath transport session.
public struct TransportConfiguration: Sendable, Equatable {
    public var mode: TransportExperimentMode
    public var schedulingMode: TransportSchedulingMode
    public var maxPayloadPerFrame: Int
    public var reorderTimeoutMilliseconds: Double
    public var maxReorderWindowFrames: Int
    public var maxBufferedBytes: Int
    public var maxActiveRelaySessions: Int
    public var maxInflightFramesPerPath: Int
    public var heartbeatIntervalMilliseconds: Double
    public var consecutiveLossesBeforeDown: Int
    public var pathRecoveryProbeIntervalSeconds: TimeInterval
    public var sessionTimeoutSeconds: TimeInterval
    public var handshakeTimestampToleranceSeconds: TimeInterval
    /// Pinned Ed25519 32-byte public key of the target relay. Strongly enforced when `requireRelayAuthentication == true`.
    public var relayIdentityPublicKey: Data?
    /// Rejects handshakes lacking a verified pinned Ed25519 relay identity key when true.
    public var requireRelayAuthentication: Bool
    /// Optional Pre-Shared Key (32 bytes recommended) required by relay when configured.
    public var preSharedKey: Data?
    /// Optional client Ed25519 private signing key for mutual authentication with remote Linux relay.
    public var clientSigningPrivateKey: Curve25519.Signing.PrivateKey?
    /// Cellular/metered paths are strictly off by default and require explicit opt-in.
    public var allowMeteredPaths: Bool
    /// Upper bound fraction of frames assigned to metered paths when `allowMeteredPaths == true`.
    public var maxMeteredTrafficShare: Double

    public init(
        mode: TransportExperimentMode = .disabled,
        schedulingMode: TransportSchedulingMode = .latencyWeightedAggregate,
        maxPayloadPerFrame: Int = 1200,
        reorderTimeoutMilliseconds: Double = 120.0,
        maxReorderWindowFrames: Int = 512,
        maxBufferedBytes: Int = 2 * 1024 * 1024,
        maxActiveRelaySessions: Int = 64,
        maxInflightFramesPerPath: Int = 64,
        heartbeatIntervalMilliseconds: Double = 400.0,
        consecutiveLossesBeforeDown: Int = 3,
        pathRecoveryProbeIntervalSeconds: TimeInterval = 1.0,
        sessionTimeoutSeconds: TimeInterval = 30.0,
        handshakeTimestampToleranceSeconds: TimeInterval = 300.0,
        relayIdentityPublicKey: Data? = nil,
        requireRelayAuthentication: Bool = true,
        preSharedKey: Data? = nil,
        clientSigningPrivateKey: Curve25519.Signing.PrivateKey? = nil,
        allowMeteredPaths: Bool = false,
        maxMeteredTrafficShare: Double = 0.35
    ) {
        self.mode = mode
        self.schedulingMode = schedulingMode
        self.maxPayloadPerFrame = max(64, min(FrameEncoder.maxAllowedPayloadBytes, maxPayloadPerFrame))
        self.reorderTimeoutMilliseconds = max(10.0, reorderTimeoutMilliseconds)
        self.maxReorderWindowFrames = max(16, min(4096, maxReorderWindowFrames))
        self.maxBufferedBytes = max(64 * 1024, maxBufferedBytes)
        self.maxActiveRelaySessions = max(1, maxActiveRelaySessions)
        self.maxInflightFramesPerPath = max(1, maxInflightFramesPerPath)
        self.heartbeatIntervalMilliseconds = max(50.0, heartbeatIntervalMilliseconds)
        self.consecutiveLossesBeforeDown = max(1, consecutiveLossesBeforeDown)
        self.pathRecoveryProbeIntervalSeconds = max(0.1, pathRecoveryProbeIntervalSeconds)
        self.sessionTimeoutSeconds = max(2.0, sessionTimeoutSeconds)
        self.handshakeTimestampToleranceSeconds = max(5.0, handshakeTimestampToleranceSeconds)
        self.relayIdentityPublicKey = relayIdentityPublicKey
        self.requireRelayAuthentication = requireRelayAuthentication
        self.preSharedKey = preSharedKey
        self.clientSigningPrivateKey = clientSigningPrivateKey
        self.allowMeteredPaths = allowMeteredPaths
        self.maxMeteredTrafficShare = max(0.0, min(1.0, maxMeteredTrafficShare))
    }

    public static func == (lhs: TransportConfiguration, rhs: TransportConfiguration) -> Bool {
        lhs.mode == rhs.mode &&
        lhs.schedulingMode == rhs.schedulingMode &&
        lhs.maxPayloadPerFrame == rhs.maxPayloadPerFrame &&
        lhs.reorderTimeoutMilliseconds == rhs.reorderTimeoutMilliseconds &&
        lhs.maxReorderWindowFrames == rhs.maxReorderWindowFrames &&
        lhs.maxBufferedBytes == rhs.maxBufferedBytes &&
        lhs.maxActiveRelaySessions == rhs.maxActiveRelaySessions &&
        lhs.maxInflightFramesPerPath == rhs.maxInflightFramesPerPath &&
        lhs.heartbeatIntervalMilliseconds == rhs.heartbeatIntervalMilliseconds &&
        lhs.consecutiveLossesBeforeDown == rhs.consecutiveLossesBeforeDown &&
        lhs.pathRecoveryProbeIntervalSeconds == rhs.pathRecoveryProbeIntervalSeconds &&
        lhs.sessionTimeoutSeconds == rhs.sessionTimeoutSeconds &&
        lhs.handshakeTimestampToleranceSeconds == rhs.handshakeTimestampToleranceSeconds &&
        lhs.relayIdentityPublicKey == rhs.relayIdentityPublicKey &&
        lhs.requireRelayAuthentication == rhs.requireRelayAuthentication &&
        lhs.preSharedKey == rhs.preSharedKey &&
        lhs.clientSigningPrivateKey?.rawRepresentation == rhs.clientSigningPrivateKey?.rawRepresentation &&
        lhs.allowMeteredPaths == rhs.allowMeteredPaths &&
        lhs.maxMeteredTrafficShare == rhs.maxMeteredTrafficShare
    }

    public static let disabledDefault = TransportConfiguration()

    public static let simulatedLabDefault = TransportConfiguration(
        mode: .simulatedMultipathLab,
        schedulingMode: .latencyWeightedAggregate,
        allowMeteredPaths: true
    )
}
