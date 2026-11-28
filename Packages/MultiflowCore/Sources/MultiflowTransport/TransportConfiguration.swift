import Foundation

/// Execution mode for the experimental Milestone 7 multipath transport proof of concept.
public enum TransportExperimentMode: String, Codable, Sendable, Equatable, CaseIterable {
    /// Default disabled state: zero experimental transport tasks or sockets run.
    case disabled
    /// In-process deterministic multipath simulation with configurable path latency/loss.
    case simulatedMultipathLab
    /// Local loopback UDP relay harness on 127.0.0.1 for local protocol validation only.
    case localLoopbackRelay
}

/// Scheduling strategy used by `TransportPathScheduler` (data plane, distinct from Phase 1 analytical `TrafficScheduler`).
public enum TransportSchedulingMode: String, Codable, Sendable, Equatable, CaseIterable {
    case unmeteredPrimaryOnly
    case failoverOnly
    case latencyWeightedAggregate
    case redundantCritical
}

/// Configuration for an experimental multipath transport session.
public struct TransportConfiguration: Codable, Sendable, Equatable {
    public var mode: TransportExperimentMode
    public var schedulingMode: TransportSchedulingMode
    public var maxPayloadPerFrame: Int
    public var reorderTimeoutMilliseconds: Double
    public var maxReorderWindowFrames: Int
    public var maxInflightFramesPerPath: Int
    public var heartbeatIntervalMilliseconds: Double
    public var consecutiveLossesBeforeDown: Int
    public var sessionTimeoutSeconds: TimeInterval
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
        maxInflightFramesPerPath: Int = 64,
        heartbeatIntervalMilliseconds: Double = 400.0,
        consecutiveLossesBeforeDown: Int = 3,
        sessionTimeoutSeconds: TimeInterval = 30.0,
        allowMeteredPaths: Bool = false,
        maxMeteredTrafficShare: Double = 0.35
    ) {
        self.mode = mode
        self.schedulingMode = schedulingMode
        self.maxPayloadPerFrame = max(64, min(1360, maxPayloadPerFrame))
        self.reorderTimeoutMilliseconds = max(10.0, reorderTimeoutMilliseconds)
        self.maxReorderWindowFrames = max(16, min(4096, maxReorderWindowFrames))
        self.maxInflightFramesPerPath = max(1, maxInflightFramesPerPath)
        self.heartbeatIntervalMilliseconds = max(50.0, heartbeatIntervalMilliseconds)
        self.consecutiveLossesBeforeDown = max(1, consecutiveLossesBeforeDown)
        self.sessionTimeoutSeconds = max(2.0, sessionTimeoutSeconds)
        self.allowMeteredPaths = allowMeteredPaths
        self.maxMeteredTrafficShare = max(0.0, min(1.0, maxMeteredTrafficShare))
    }

    public static let disabledDefault = TransportConfiguration()

    public static let simulatedLabDefault = TransportConfiguration(
        mode: .simulatedMultipathLab,
        schedulingMode: .latencyWeightedAggregate,
        allowMeteredPaths: true
    )
}
