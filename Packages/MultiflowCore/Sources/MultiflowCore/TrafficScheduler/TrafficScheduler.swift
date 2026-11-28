import Foundation

/// Read-only analytical path scheduler evaluating discovered interfaces using
/// transparent weights, health assessments, and cellular data policy.
/// Never alters OS routing tables or steers actual packet flows.
public struct TrafficScheduler: Sendable {
    public let weights: SchedulerWeights

    public init(weights: SchedulerWeights = .standard) {
        self.weights = weights
    }

    /// Evaluates candidate interfaces and produces an explainable scheduling report.
    public func evaluate(
        interfaces: [ManagedInterfaceState],
        policy: CellularDataPolicy
    ) -> TrafficScheduleReport {
        let externalCandidates = interfaces.filter { $0.info.kind.isExternalUplinkCandidate }

        if externalCandidates.isEmpty {
            return TrafficScheduleReport(
                generatedAt: Date(),
                policy: policy,
                outcome: .noReliablePathAvailable,
                preferredInterfaceBSD: nil,
                secondaryInterfaceBSD: nil,
                evaluations: [],
                summary: "No external network interfaces discovered."
            )
        }

        var scoredCandidates: [(state: ManagedInterfaceState, score: Double, breakdown: ScoreBreakdown, reasons: [String], eligible: Bool, restrictedByCellularPolicy: Bool)] = []

        for candidate in externalCandidates {
            let evaluation = evaluateSingle(candidate, policy: policy)
            scoredCandidates.append(evaluation)
        }

        // Separate eligible candidates sorted deterministically:
        // 1. Higher score
        // 2. Unmetered preferred over metered on exact score tie
        // 3. Healthier status
        // 4. Default route first
        // 5. Lower RTT
        // 6. Lexical BSD name
        let eligibleSorted = scoredCandidates
            .filter(\.eligible)
            .sorted { lhs, rhs in
                if abs(lhs.score - rhs.score) > 0.0001 {
                    return lhs.score > rhs.score
                }
                if lhs.state.isMetered != rhs.state.isMetered {
                    return !lhs.state.isMetered
                }
                if lhs.state.info.isDefaultRoute != rhs.state.info.isDefaultRoute {
                    return lhs.state.info.isDefaultRoute
                }
                let lhsRTT = lhs.state.metrics?.probe.averageRTTMilliseconds ?? Double.greatestFiniteMagnitude
                let rhsRTT = rhs.state.metrics?.probe.averageRTTMilliseconds ?? Double.greatestFiniteMagnitude
                if abs(lhsRTT - rhsRTT) > 0.0001 {
                    return lhsRTT < rhsRTT
                }
                return lhs.state.info.bsdName < rhs.state.info.bsdName
            }

        let preferredBSD = eligibleSorted.first?.state.info.bsdName
        let secondaryBSD: String? = {
            guard eligibleSorted.count >= 2 else { return nil }
            let second = eligibleSorted[1]
            // In failoverOnly mode, still designate a cellular link as secondary backup if score > 25,
            // while never choosing it ahead of a healthy unmetered Wi-Fi primary.
            return second.state.info.bsdName
        }()

        let finalEvaluations: [InterfaceScheduleEvaluation] = scoredCandidates.map { item in
            let bsd = item.state.info.bsdName
            let recommendation: PathRecommendation
            if item.restrictedByCellularPolicy {
                recommendation = .cellularUsageRequiresPermission
            } else if !item.eligible {
                recommendation = item.state.health.health == .disconnected ? .noReliablePathAvailable : .avoidPath
            } else if bsd == preferredBSD {
                recommendation = .preferredPath
            } else if bsd == secondaryBSD {
                recommendation = .secondaryPath
            } else {
                recommendation = .avoidPath
            }

            return InterfaceScheduleEvaluation(
                bsdName: bsd,
                displayName: item.state.info.displayName,
                kind: item.state.info.kind,
                recommendation: recommendation,
                score: item.score,
                breakdown: item.breakdown,
                reasons: item.reasons,
                isEligibleCandidate: item.eligible
            )
        }
        .sorted { lhs, rhs in
            if lhs.bsdName == preferredBSD { return true }
            if rhs.bsdName == preferredBSD { return false }
            if lhs.bsdName == secondaryBSD { return true }
            if rhs.bsdName == secondaryBSD { return false }
            return lhs.score > rhs.score
        }

        let outcome: OverallSchedulingOutcome
        let summary: String
        let hasPermissionBlockedCellular = scoredCandidates.contains(where: \.restrictedByCellularPolicy)

        if let pref = preferredBSD, let sec = secondaryBSD {
            outcome = .preferredAndSecondaryAvailable
            summary = "Recommended primary: \(pref); secondary backup: \(sec)."
        } else if let pref = preferredBSD {
            outcome = .singlePreferredPath
            summary = "Recommended primary: \(pref) (no secondary eligible uplink)."
        } else if hasPermissionBlockedCellular {
            outcome = .cellularPermissionRequired
            summary = "Unmetered paths unavailable; cellular/USB tether requires user permission under current policy."
        } else {
            outcome = .noReliablePathAvailable
            summary = "No reliable uplink path currently available."
        }

        return TrafficScheduleReport(
            generatedAt: Date(),
            policy: policy,
            outcome: outcome,
            preferredInterfaceBSD: preferredBSD,
            secondaryInterfaceBSD: secondaryBSD,
            evaluations: finalEvaluations,
            summary: summary
        )
    }

    // MARK: - Single Interface Scoring

    private func evaluateSingle(
        _ state: ManagedInterfaceState,
        policy: CellularDataPolicy
    ) -> (state: ManagedInterfaceState, score: Double, breakdown: ScoreBreakdown, reasons: [String], eligible: Bool, restrictedByCellularPolicy: Bool) {
        var reasons: [String] = []

        // Enforce strict cellular policy before scoring
        if state.isMetered && policy == .disallowed {
            reasons.append("Metered/cellular interface blocked by user data policy (opt-in disabled)")
            let zero = ScoreBreakdown(
                latencyScore: 0,
                jitterScore: 0,
                lossScore: 0,
                throughputScore: 0,
                stabilityScore: 0,
                meteredPenalty: 100,
                healthPenalty: 0,
                finalScore: 0
            )
            return (state, 0, zero, reasons, false, true)
        }

        // Disconnected, unreachable, captive portal, or unconfigured (no usable IP / route) interfaces are ineligible
        let health = state.health.health
        let hasUsableIP = state.info.addresses.contains { !$0.isLinkLocal }
        let lacksL3Connectivity = !hasUsableIP || state.health.reasons.contains(.noValidAddress) || state.health.reasons.contains(.routeUnavailable) || state.health.reasons.contains(.interfaceInactive)

        if health == .disconnected || health == .unreachable || health == .captivePortalSuspected || lacksL3Connectivity {
            let detail = lacksL3Connectivity && (health != .disconnected && health != .unreachable)
                ? "Interface lacks usable IP address or route: \(state.health.summaryText)"
                : "Interface is \(health.displayLabel.lowercased()): \(state.health.summaryText)"
            reasons.append(detail)
            let zero = ScoreBreakdown(
                latencyScore: 0,
                jitterScore: 0,
                lossScore: 0,
                throughputScore: 0,
                stabilityScore: 0,
                meteredPenalty: 0,
                healthPenalty: 100,
                finalScore: 0
            )
            return (state, 0, zero, reasons, false, false)
        }

        let probe = state.metrics?.probe
        let throughput = state.metrics?.throughput

        // 1. Latency sub-score (0..100): <= 15ms -> 100, 250ms+ -> 0; unprobed -> neutral 55
        let latencyScore: Double
        if let rtt = probe?.averageRTTMilliseconds ?? probe?.lastRTTMilliseconds {
            latencyScore = clamp((250.0 - rtt) / (250.0 - 15.0) * 100.0, min: 0, max: 100)
            reasons.append(String(format: "RTT %.1f ms (score %.0f)", rtt, latencyScore))
        } else {
            latencyScore = 55.0
            reasons.append("Probe latency unavailable (neutral score 55)")
        }

        // 2. Jitter sub-score (0..100): <= 2ms -> 100, 60ms+ -> 0; unprobed -> neutral 55
        let jitterScore: Double
        if let jitter = probe?.smoothedJitterMilliseconds {
            jitterScore = clamp((60.0 - jitter) / (60.0 - 2.0) * 100.0, min: 0, max: 100)
            reasons.append(String(format: "Jitter %.1f ms (score %.0f)", jitter, jitterScore))
        } else {
            jitterScore = 55.0
        }

        // 3. Packet loss sub-score (0..100): 0% loss -> 100, 50%+ loss -> 0; unprobed -> neutral 60
        let lossScore: Double
        if let probe, probe.totalProbes > 0 {
            lossScore = clamp((50.0 - probe.packetLossPercent) / 50.0 * 100.0, min: 0, max: 100)
            if probe.packetLossPercent > 0 {
                reasons.append(String(format: "Probe loss %.1f%%", probe.packetLossPercent))
            }
        } else {
            lossScore = 60.0
        }

        // 4. Throughput / nominal headroom score (0..100)
        let throughputScore: Double
        if let nominalBps = state.info.nominalSpeedBitsPerSecond, nominalBps > 0 {
            let nominalBytesPerSec = Double(nominalBps) / 8.0
            let observedBytes = (throughput?.downloadBytesPerSecond ?? 0) + (throughput?.uploadBytesPerSecond ?? 0)
            let utilization = min(1.0, observedBytes / max(1.0, nominalBytesPerSec))
            let linkBonus = min(40.0, log10(max(1.0, Double(nominalBps) / 1_000_000.0)) * 13.0)
            throughputScore = clamp((1.0 - utilization * 0.5) * 60.0 + linkBonus, min: 0, max: 100)
        } else if let observed = throughput, !observed.isBaselineOnly {
            throughputScore = 65.0
        } else {
            throughputScore = 50.0
            reasons.append("Nominal link speed/throughput baseline unavailable (neutral 50)")
        }

        // 5. Connection stability score (0..100)
        let stabilityScore: Double
        switch health {
        case .healthy:
            stabilityScore = 100.0
        case .connectingOrUnknown:
            stabilityScore = 65.0
            reasons.append("Connection health unverified (\(state.health.summaryText))")
        case .degraded:
            stabilityScore = 30.0
            reasons.append("Connection degraded (\(state.health.summaryText))")
        default:
            stabilityScore = 0.0
        }

        // Normalize weights cleanly
        let weightSum = max(0.0001, weights.latencyWeight + weights.jitterWeight + weights.lossWeight + weights.throughputWeight + weights.stabilityWeight)
        let weightedRaw = (
            latencyScore * weights.latencyWeight +
            jitterScore * weights.jitterWeight +
            lossScore * weights.lossWeight +
            throughputScore * weights.throughputWeight +
            stabilityScore * weights.stabilityWeight
        ) / weightSum

        let meteredPenalty: Double
        if state.isMetered {
            meteredPenalty = (policy == .failoverOnly) ? weights.meteredPenaltyFailoverMode : weights.meteredPenaltyBalancedMode
            reasons.append("Metered interface penalty (-\(Int(meteredPenalty))) under \(policy.rawValue) policy")
        } else {
            meteredPenalty = 0
        }

        let healthPenalty: Double = (health == .degraded) ? 20.0 : 0.0
        let finalScore = clamp(weightedRaw - meteredPenalty - healthPenalty, min: 0, max: 100)

        let breakdown = ScoreBreakdown(
            latencyScore: latencyScore,
            jitterScore: jitterScore,
            lossScore: lossScore,
            throughputScore: throughputScore,
            stabilityScore: stabilityScore,
            meteredPenalty: meteredPenalty,
            healthPenalty: healthPenalty,
            finalScore: finalScore
        )

        return (state, finalScore, breakdown, reasons, true, false)
    }

    private func clamp(_ value: Double, min minVal: Double, max maxVal: Double) -> Double {
        Swift.max(minVal, Swift.min(maxVal, value))
    }
}
