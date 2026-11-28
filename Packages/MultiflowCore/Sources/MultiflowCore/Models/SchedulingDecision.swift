import Foundation

/// Governs how the analytical scheduler treats cellular / metered interfaces (e.g., iPhone USB).
public enum CellularDataPolicy: String, Codable, Sendable, Equatable, CaseIterable {
    /// Cellular/metered paths remain strictly opt-in and are never recommended for traffic.
    case disallowed
    /// Cellular/metered paths may be recommended as a secondary backup or failover when Wi-Fi is down/degraded.
    case failoverOnly
    /// Cellular/metered paths may be scored alongside unmetered paths (subject to configurable penalty).
    case allowBalanced
}

/// Configurable scoring weights used by `TrafficScheduler`.
public struct SchedulerWeights: Codable, Sendable, Equatable {
    public var latencyWeight: Double
    public var jitterWeight: Double
    public var lossWeight: Double
    public var throughputWeight: Double
    public var stabilityWeight: Double
    public var meteredPenaltyFailoverMode: Double
    public var meteredPenaltyBalancedMode: Double

    public init(
        latencyWeight: Double = 0.30,
        jitterWeight: Double = 0.20,
        lossWeight: Double = 0.25,
        throughputWeight: Double = 0.10,
        stabilityWeight: Double = 0.15,
        meteredPenaltyFailoverMode: Double = 25.0,
        meteredPenaltyBalancedMode: Double = 10.0
    ) {
        self.latencyWeight = latencyWeight
        self.jitterWeight = jitterWeight
        self.lossWeight = lossWeight
        self.throughputWeight = throughputWeight
        self.stabilityWeight = stabilityWeight
        self.meteredPenaltyFailoverMode = meteredPenaltyFailoverMode
        self.meteredPenaltyBalancedMode = meteredPenaltyBalancedMode
    }

    public static let standard = SchedulerWeights()
}

/// Actionable analytical recommendation for a single evaluated interface.
public enum PathRecommendation: String, Codable, Sendable, Equatable {
    case preferredPath
    case secondaryPath
    case avoidPath
    case cellularUsageRequiresPermission
    case noReliablePathAvailable

    public var displayLabel: String {
        switch self {
        case .preferredPath: return "Preferred Path"
        case .secondaryPath: return "Secondary Path"
        case .avoidPath: return "Avoid Path"
        case .cellularUsageRequiresPermission: return "Cellular Usage Requires Permission"
        case .noReliablePathAvailable: return "No Reliable Path Available"
        }
    }
}

/// Transparent numeric breakdown of each factor contributing to an interface score (0–100 scale).
public struct ScoreBreakdown: Codable, Sendable, Equatable {
    public let latencyScore: Double
    public let jitterScore: Double
    public let lossScore: Double
    public let throughputScore: Double
    public let stabilityScore: Double
    public let meteredPenalty: Double
    public let healthPenalty: Double
    public let finalScore: Double

    public init(
        latencyScore: Double,
        jitterScore: Double,
        lossScore: Double,
        throughputScore: Double,
        stabilityScore: Double,
        meteredPenalty: Double,
        healthPenalty: Double,
        finalScore: Double
    ) {
        self.latencyScore = latencyScore
        self.jitterScore = jitterScore
        self.lossScore = lossScore
        self.throughputScore = throughputScore
        self.stabilityScore = stabilityScore
        self.meteredPenalty = meteredPenalty
        self.healthPenalty = healthPenalty
        self.finalScore = finalScore
    }
}

/// Analytical evaluation of one network interface.
public struct InterfaceScheduleEvaluation: Identifiable, Codable, Sendable, Equatable {
    public var id: String { bsdName }
    public let bsdName: String
    public let displayName: String
    public let kind: InterfaceKind
    public let recommendation: PathRecommendation
    public let score: Double
    public let breakdown: ScoreBreakdown
    public let reasons: [String]
    public let isEligibleCandidate: Bool

    public init(
        bsdName: String,
        displayName: String,
        kind: InterfaceKind,
        recommendation: PathRecommendation,
        score: Double,
        breakdown: ScoreBreakdown,
        reasons: [String],
        isEligibleCandidate: Bool
    ) {
        self.bsdName = bsdName
        self.displayName = displayName
        self.kind = kind
        self.recommendation = recommendation
        self.score = score
        self.breakdown = breakdown
        self.reasons = reasons
        self.isEligibleCandidate = isEligibleCandidate
    }
}

/// Overall analytical recommendation state across all evaluated uplinks.
public enum OverallSchedulingOutcome: String, Codable, Sendable, Equatable {
    case preferredAndSecondaryAvailable
    case singlePreferredPath
    case cellularPermissionRequired
    case noReliablePathAvailable
}

/// Complete read-only output from `TrafficScheduler`.
public struct TrafficScheduleReport: Codable, Sendable, Equatable {
    public let generatedAt: Date
    public let policy: CellularDataPolicy
    public let outcome: OverallSchedulingOutcome
    public let preferredInterfaceBSD: String?
    public let secondaryInterfaceBSD: String?
    public let evaluations: [InterfaceScheduleEvaluation]
    public let summary: String
    public let disclaimer: String

    public init(
        generatedAt: Date = Date(),
        policy: CellularDataPolicy = .disallowed,
        outcome: OverallSchedulingOutcome = .noReliablePathAvailable,
        preferredInterfaceBSD: String? = nil,
        secondaryInterfaceBSD: String? = nil,
        evaluations: [InterfaceScheduleEvaluation] = [],
        summary: String = "No evaluated uplinks yet",
        disclaimer: String = "Analytical recommendation only — OS routing tables and live packet flows remain unmodified."
    ) {
        self.generatedAt = generatedAt
        self.policy = policy
        self.outcome = outcome
        self.preferredInterfaceBSD = preferredInterfaceBSD
        self.secondaryInterfaceBSD = secondaryInterfaceBSD
        self.evaluations = evaluations
        self.summary = summary
        self.disclaimer = disclaimer
    }

    public static let empty = TrafficScheduleReport()
}
