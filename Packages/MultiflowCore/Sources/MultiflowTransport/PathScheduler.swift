import Foundation

/// Data-plane multipath frame scheduler (distinct from Phase 1's read-only `TrafficScheduler`).
/// Selects target path(s) strictly from live measured transport RTT, loss, inflight backpressure,
/// health state, and cellular/metered opt-in policies.
public struct TransportPathScheduler: Sendable {
    private var weightedDispatchCounts: [UInt8: UInt64] = [:]
    private var totalDispatched: UInt64 = 0

    public init() {}

    /// Chooses one (or multiple, for redundant mode) path IDs to transmit the next frame.
    public mutating func selectPaths(
        from paths: [TransportPathMetrics],
        configuration: TransportConfiguration,
        isCriticalControlFrame: Bool = false
    ) -> [UInt8] {
        // 1. Filter by operational health, inflight backpressure, and cellular opt-in rules
        let eligible = paths.filter { path in
            if path.isMetered && !configuration.allowMeteredPaths {
                return false
            }
            guard path.health == .active || path.health == .degraded || path.health == .recovering else {
                return false
            }
            guard path.inflightCount < configuration.maxInflightFramesPerPath else {
                return false
            }
            return true
        }

        guard !eligible.isEmpty else { return [] }

        switch configuration.schedulingMode {
        case .unmeteredPrimaryOnly:
            let unmetered = eligible.filter { !$0.isMetered }
            if let best = bestPath(from: unmetered) {
                recordDispatch(pathId: best.pathId)
                return [best.pathId]
            }
            return []

        case .failoverOnly:
            let unmeteredHealthy = eligible.filter { !$0.isMetered && $0.health == .active }
            if let primary = bestPath(from: unmeteredHealthy) {
                recordDispatch(pathId: primary.pathId)
                return [primary.pathId]
            }
            if let fallback = bestPath(from: eligible) {
                recordDispatch(pathId: fallback.pathId)
                return [fallback.pathId]
            }
            return []

        case .redundantCritical:
            if isCriticalControlFrame && eligible.count >= 2 {
                let ordered = eligible.sorted { pathScore($0) > pathScore($1) }
                let selected = Array(ordered.prefix(2).map(\.pathId))
                selected.forEach { recordDispatch(pathId: $0) }
                return selected
            }
            fallthrough

        case .latencyWeightedAggregate:
            // Respect metered share ceiling when both unmetered & metered paths are active
            let unmeteredEligible = eligible.filter { !$0.isMetered }
            let meteredEligible = eligible.filter { $0.isMetered }

            if !unmeteredEligible.isEmpty && !meteredEligible.isEmpty {
                let meteredTotal = meteredEligible.reduce(UInt64(0)) { $0 + (weightedDispatchCounts[$1.pathId] ?? 0) }
                let currentMeteredShare = totalDispatched > 0 ? Double(meteredTotal) / Double(totalDispatched) : 0.0
                if currentMeteredShare >= configuration.maxMeteredTrafficShare,
                   let unmeteredBest = bestWeightedDeficitPath(from: unmeteredEligible) {
                    recordDispatch(pathId: unmeteredBest.pathId)
                    return [unmeteredBest.pathId]
                }
            }

            if let selected = bestWeightedDeficitPath(from: eligible) {
                recordDispatch(pathId: selected.pathId)
                return [selected.pathId]
            }
            return []
        }
    }

    /// Computes normalized instantaneous fitness score using measured RTT, jitter, loss, and inflight load.
    public func pathScore(_ path: TransportPathMetrics) -> Double {
        let rttTerm = 1.0 / max(5.0, path.ewmaRTTMilliseconds)
        let lossFactor = max(0.05, 1.0 - path.frameLossRatio)
        let jitterPenalty = 1.0 / (1.0 + (path.jitterMilliseconds / 50.0))
        let inflightPenalty = 1.0 / (1.0 + Double(path.inflightCount) * 0.25)
        let healthFactor: Double = switch path.health {
        case .active: 1.0
        case .recovering: 0.45
        case .degraded: 0.35
        default: 0.0
        }
        return rttTerm * lossFactor * jitterPenalty * inflightPenalty * healthFactor * 1000.0
    }

    private func bestPath(from candidates: [TransportPathMetrics]) -> TransportPathMetrics? {
        candidates.max { lhs, rhs in
            let lScore = pathScore(lhs)
            let rScore = pathScore(rhs)
            if abs(lScore - rScore) > 0.0001 {
                return lScore < rScore
            }
            return lhs.pathId > rhs.pathId
        }
    }

    private func bestWeightedDeficitPath(from candidates: [TransportPathMetrics]) -> TransportPathMetrics? {
        let totalScore = max(0.0001, candidates.reduce(0.0) { $0 + pathScore($1) })
        // Smooth weighted selection: minimize (dispatched_fraction - target_weight_fraction)
        return candidates.min { lhs, rhs in
            let lTarget = pathScore(lhs) / totalScore
            let rTarget = pathScore(rhs) / totalScore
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
