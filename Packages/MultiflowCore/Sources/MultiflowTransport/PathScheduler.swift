import Foundation

/// Data-plane multipath frame scheduler (distinct from Phase 1's read-only `TrafficScheduler`).
/// Accounts for unequal RTT, measured throughput, packet loss, congestion window (`cwnd`),
/// queuing/buffering delay, reordering skew across heterogeneous links, backpressure,
/// and cautious recovery ramps.
public struct TransportPathScheduler: Sendable {
    private var weightedDispatchCounts: [UInt8: UInt64] = [:]
    private var totalDispatched: UInt64 = 0

    public init() {}

    /// Chooses one (or multiple, for redundant critical frames) path ID(s) to transmit the next frame.
    public mutating func selectPaths(
        from paths: [TransportPathMetrics],
        configuration: TransportConfiguration,
        isCriticalControlFrame: Bool = false
    ) -> [UInt8] {
        // 1. Filter by cellular policy, operational health, and combined inflight/congestion backpressure
        let eligible = paths.filter { path in
            if path.isMetered && !configuration.allowMeteredPaths {
                return false
            }
            guard path.health == .active || path.health == .degraded || path.health == .recovering else {
                return false
            }
            let effectiveLimit = min(configuration.maxInflightFramesPerPath, max(1, path.congestionWindow))
            guard path.inflightCount < effectiveLimit else {
                return false
            }
            return true
        }

        guard !eligible.isEmpty else { return [] }

        let minActiveRTT = eligible.map { max(1.0, $0.ewmaRTTMilliseconds) }.min() ?? 10.0

        switch configuration.schedulingMode {
        case .unmeteredPrimaryOnly:
            let unmetered = eligible.filter { !$0.isMetered }
            if let best = bestPath(from: unmetered, fastestRTT: minActiveRTT, configuration: configuration) {
                recordDispatch(pathId: best.pathId)
                return [best.pathId]
            }
            return []

        case .failoverOnly:
            let unmeteredHealthy = eligible.filter { !$0.isMetered && $0.health == .active }
            if let primary = bestPath(from: unmeteredHealthy, fastestRTT: minActiveRTT, configuration: configuration) {
                recordDispatch(pathId: primary.pathId)
                return [primary.pathId]
            }
            if let fallback = bestPath(from: eligible, fastestRTT: minActiveRTT, configuration: configuration) {
                recordDispatch(pathId: fallback.pathId)
                return [fallback.pathId]
            }
            return []

        case .redundantCritical:
            if isCriticalControlFrame && eligible.count >= 2 {
                let ordered = eligible.sorted {
                    pathScore($0, fastestRTT: minActiveRTT, configuration: configuration) >
                    pathScore($1, fastestRTT: minActiveRTT, configuration: configuration)
                }
                let selected = Array(ordered.prefix(2).map(\.pathId))
                selected.forEach { recordDispatch(pathId: $0) }
                return selected
            }
            fallthrough

        case .latencyWeightedAggregate:
            // Enforce metered share ceiling when unmetered headroom exists
            let unmeteredEligible = eligible.filter { !$0.isMetered }
            let meteredEligible = eligible.filter { $0.isMetered }

            if !unmeteredEligible.isEmpty && !meteredEligible.isEmpty {
                let meteredTotal = meteredEligible.reduce(UInt64(0)) { $0 + (weightedDispatchCounts[$1.pathId] ?? 0) }
                let currentMeteredShare = totalDispatched > 0 ? Double(meteredTotal) / Double(totalDispatched) : 0.0
                if currentMeteredShare >= configuration.maxMeteredTrafficShare,
                   let unmeteredBest = bestWeightedDeficitPath(from: unmeteredEligible, fastestRTT: minActiveRTT, configuration: configuration) {
                    recordDispatch(pathId: unmeteredBest.pathId)
                    return [unmeteredBest.pathId]
                }
            }

            if let selected = bestWeightedDeficitPath(from: eligible, fastestRTT: minActiveRTT, configuration: configuration) {
                recordDispatch(pathId: selected.pathId)
                return [selected.pathId]
            }
            return []
        }
    }

    /// Computes instantaneous fitness incorporating earliest estimated completion time,
    /// throughput capacity, queuing bufferbloat penalty, reorder skew guard, loss, and health ramp.
    public func pathScore(
        _ path: TransportPathMetrics,
        fastestRTT: Double = 10.0,
        configuration: TransportConfiguration = .simulatedLabDefault
    ) -> Double {
        let serializationDelayMs = (Double(path.inflightCount + 1) * Double(configuration.maxPayloadPerFrame) / max(50_000.0, path.observedThroughputBytesPerSecond)) * 1000.0
        let queuePenaltyMs = path.queuingDelayMilliseconds * 1.5
        let estimatedCompletionMs = max(2.0, path.ewmaRTTMilliseconds + queuePenaltyMs + serializationDelayMs)

        // Throughput reward (normalized around 2 MB/s baseline, bounded to avoid drowning RTT awareness)
        let throughputBps = max(100_000.0, path.observedThroughputBytesPerSecond)
        let throughputFactor = min(3.0, max(0.35, sqrt(throughputBps / 1_500_000.0)))

        // Loss & failure backoff
        let lossPenalty = pow(max(0.05, 1.0 - path.frameLossRatio), 3.0)
        let failurePenalty = 1.0 / (1.0 + Double(path.consecutiveFailures) * 0.8)

        // Jitter & congestion headroom
        let jitterPenalty = 1.0 / (1.0 + (path.jitterMilliseconds / 40.0))
        let cwndHeadroom = max(0.05, 1.0 - (Double(path.inflightCount) / Double(max(1, path.congestionWindow))))

        // Reorder skew protection: attenuate paths whose arrival lag risks exhausting reorder timeout
        let arrivalSkewMs = max(0.0, estimatedCompletionMs - fastestRTT)
        let skewBudgetMs = max(20.0, configuration.reorderTimeoutMilliseconds * 0.7)
        let reorderPenalty = arrivalSkewMs > skewBudgetMs
            ? max(0.12, skewBudgetMs / arrivalSkewMs)
            : 1.0

        // Recovery cautious ramp & health multiplier
        let healthFactor: Double = switch path.health {
        case .active: 1.0
        case .recovering: 0.30
        case .degraded: 0.35
        case .congested: 0.10
        default: 0.0
        }

        return (1000.0 / estimatedCompletionMs) * throughputFactor * lossPenalty * failurePenalty * jitterPenalty * cwndHeadroom * reorderPenalty * healthFactor
    }

    private func bestPath(
        from candidates: [TransportPathMetrics],
        fastestRTT: Double,
        configuration: TransportConfiguration
    ) -> TransportPathMetrics? {
        candidates.max { lhs, rhs in
            let lScore = pathScore(lhs, fastestRTT: fastestRTT, configuration: configuration)
            let rScore = pathScore(rhs, fastestRTT: fastestRTT, configuration: configuration)
            if abs(lScore - rScore) > 0.0001 {
                return lScore < rScore
            }
            return lhs.pathId > rhs.pathId
        }
    }

    private func bestWeightedDeficitPath(
        from candidates: [TransportPathMetrics],
        fastestRTT: Double,
        configuration: TransportConfiguration
    ) -> TransportPathMetrics? {
        let totalScore = max(0.0001, candidates.reduce(0.0) {
            $0 + pathScore($1, fastestRTT: fastestRTT, configuration: configuration)
        })
        return candidates.min { lhs, rhs in
            let lTarget = pathScore(lhs, fastestRTT: fastestRTT, configuration: configuration) / totalScore
            let rTarget = pathScore(rhs, fastestRTT: fastestRTT, configuration: configuration) / totalScore
            let lActual = totalDispatched > 0 ? Double(weightedDispatchCounts[lhs.pathId] ?? 0) / Double(totalDispatched) : 0
            let rActual = totalDispatched > 0 ? Double(weightedDispatchCounts[rhs.pathId] ?? 0) / Double(totalDispatched) : 0
            let lDeficit = lActual - lTarget
            let rDeficit = rActual - rTarget
            if abs(lDeficit - rDeficit) > 0.0001 {
                return lDeficit < rDeficit
            }
            return lhs.pathId < rhs.pathId
        }
    }

    private mutating func recordDispatch(pathId: UInt8) {
        weightedDispatchCounts[pathId, default: 0] += 1
        totalDispatched += 1
    }
}
