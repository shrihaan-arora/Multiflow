import Foundation

/// Thresholds controlling transparent connection health classification.
public struct HealthThresholds: Codable, Sendable, Equatable {
    public var highLatencyMilliseconds: Double
    public var highJitterMilliseconds: Double
    public var degradedLossPercent: Double
    public var minimumProbesForCaptiveHeuristic: Int

    public init(
        highLatencyMilliseconds: Double = 150.0,
        highJitterMilliseconds: Double = 40.0,
        degradedLossPercent: Double = 15.0,
        minimumProbesForCaptiveHeuristic: Int = 3
    ) {
        self.highLatencyMilliseconds = highLatencyMilliseconds
        self.highJitterMilliseconds = highJitterMilliseconds
        self.degradedLossPercent = degradedLossPercent
        self.minimumProbesForCaptiveHeuristic = max(2, minimumProbesForCaptiveHeuristic)
    }

    public static let standard = HealthThresholds()
}

/// Pure classifier deriving an explainable `ConnectionHealthAssessment` from discovery, routing, and probe state.
public enum ConnectionHealthClassifier {
    public static func classify(
        interface info: NetworkInterfaceInfo,
        metrics: InterfaceMetricsSnapshot?,
        captiveEvidence: CaptivePortalEvidence? = nil,
        thresholds: HealthThresholds = .standard,
        now: Date = Date()
    ) -> ConnectionHealthAssessment {
        // 1. Disconnected / Down
        guard info.isUp && info.status != .down else {
            return ConnectionHealthAssessment(
                health: .disconnected,
                reasons: [.interfaceDisconnected],
                evaluatedAt: now
            )
        }

        // 2. Inactive (e.g., UP flag set without RUNNING carrier)
        guard info.isRunning && info.status == .up else {
            return ConnectionHealthAssessment(
                health: .connectingOrUnknown,
                reasons: [.interfaceInactive],
                evaluatedAt: now
            )
        }

        // 3. Valid IP address presence (exclude link-local-only states for external uplinks)
        let hasUsableIPv4 = info.addresses.contains { $0.family == .ipv4 && !$0.isLinkLocal }
        let hasUsableIPv6 = info.addresses.contains { $0.family == .ipv6 && !$0.isLinkLocal }
        if info.kind.isExternalUplinkCandidate && !hasUsableIPv4 && !hasUsableIPv6 {
            return ConnectionHealthAssessment(
                health: .connectingOrUnknown,
                reasons: [.noValidAddress],
                evaluatedAt: now
            )
        }

        // 4. Route / gateway presence check for external uplinks
        let hasRoute = info.isDefaultRoute || info.hasScopedDefaultRoute || info.ipv4Gateway != nil || info.ipv6Gateway != nil
        if info.kind.isExternalUplinkCandidate && !hasRoute {
            return ConnectionHealthAssessment(
                health: .unreachable,
                reasons: [.routeUnavailable],
                evaluatedAt: now
            )
        }

        let probe = metrics?.probe

        // 5. Captive portal requires corroborating evidence and must never trigger on a single failed probe
        if let evidence = captiveEvidence {
            let failedCount = (probe?.totalProbes ?? 0) - (probe?.successfulProbes ?? 0)
            let hasMultiProbeSupport = (probe?.totalProbes ?? 0) >= thresholds.minimumProbesForCaptiveHeuristic &&
                (probe?.successfulProbes ?? 0) == 0
            let isExplicitRedirectEvidence = evidence.reason.lowercased().contains("redirect") ||
                evidence.reason.lowercased().contains("captive") ||
                evidence.reason.lowercased().contains("http")

            if hasMultiProbeSupport || (isExplicitRedirectEvidence && failedCount != 1) {
                return ConnectionHealthAssessment(
                    health: .captivePortalSuspected,
                    reasons: [.captivePortalEvidence(evidence.reason)],
                    evaluatedAt: now
                )
            }
        }

        guard let probe else {
            return ConnectionHealthAssessment(
                health: .connectingOrUnknown,
                reasons: [.awaitingProbe],
                evaluatedAt: now
            )
        }

        // 6. Probe idle or awaiting cellular opt-in
        switch probe.status {
        case .idle:
            return ConnectionHealthAssessment(
                health: .connectingOrUnknown,
                reasons: [.awaitingProbe],
                evaluatedAt: now
            )

        case .optInRequiredForCellular:
            return ConnectionHealthAssessment(
                health: .connectingOrUnknown,
                reasons: [.passiveMonitoringOnly],
                evaluatedAt: now
            )

        case .unreachable:
            let failures = max(1, probe.totalProbes - probe.successfulProbes)
            return ConnectionHealthAssessment(
                health: .unreachable,
                reasons: [.repeatedProbeFailures(failedCount: failures, totalCount: max(1, probe.totalProbes))],
                evaluatedAt: now
            )

        case .failed(let reason):
            return ConnectionHealthAssessment(
                health: .unreachable,
                reasons: [.probeError(reason)],
                evaluatedAt: now
            )

        case .healthy, .degraded:
            break
        }

        // 7. Evaluate latency, jitter, and loss thresholds for Degraded vs Healthy
        var degradedReasons: [HealthReason] = []
        let avgOrLastRTT = probe.averageRTTMilliseconds ?? probe.lastRTTMilliseconds
        if let rtt = avgOrLastRTT, rtt > thresholds.highLatencyMilliseconds {
            degradedReasons.append(.highLatency(milliseconds: rtt))
        }
        if let jitter = probe.smoothedJitterMilliseconds, jitter > thresholds.highJitterMilliseconds {
            degradedReasons.append(.highJitter(milliseconds: jitter))
        }
        let failedProbes = probe.totalProbes - probe.successfulProbes
        if probe.packetLossPercent >= thresholds.degradedLossPercent || probe.status == .degraded {
            if failedProbes > 0 {
                degradedReasons.append(.repeatedProbeFailures(failedCount: failedProbes, totalCount: probe.totalProbes))
            } else if degradedReasons.isEmpty {
                degradedReasons.append(.highJitter(milliseconds: probe.smoothedJitterMilliseconds ?? 0))
            }
        }

        if !degradedReasons.isEmpty {
            return ConnectionHealthAssessment(
                health: .degraded,
                reasons: degradedReasons,
                evaluatedAt: now
            )
        }

        return ConnectionHealthAssessment(
            health: .healthy,
            reasons: [.healthyMeasurements],
            evaluatedAt: now
        )
    }
}
