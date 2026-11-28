import SwiftUI
import MultiflowCore

/// Dedicated panel surfacing explainable analytical scheduling decisions from `TrafficScheduler`.
public struct SchedulerRecommendationView: View {
    public let report: TrafficScheduleReport
    @State private var expandedInterfaceID: String?

    public init(report: TrafficScheduleReport) {
        self.report = report
    }

    public var body: some View {
        MultiflowCard {
            VStack(alignment: .leading, spacing: MultiflowTheme.Spacing.sm) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 8) {
                            Text("Scheduling Intelligence")
                                .font(.headline)
                            StatusBadge("Read-Only Analysis", color: MultiflowTheme.Colors.violetAccent)
                        }
                        Text(report.summary)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    StatusBadge(
                        "Policy: \(policyLabel(report.policy))",
                        color: report.policy == .disallowed ? MultiflowTheme.Colors.warningAmber : MultiflowTheme.Colors.cyanAccent
                    )
                }

                if report.evaluations.isEmpty {
                    Text("No external uplink paths evaluated yet.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 8)
                } else {
                    VStack(spacing: 8) {
                        ForEach(report.evaluations) { eval in
                            evaluationRow(eval)
                        }
                    }
                }

                HStack(spacing: 6) {
                    Image(systemName: "info.circle")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Text(report.disclaimer)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .padding(.top, 2)
            }
        }
    }

    private func evaluationRow(_ eval: InterfaceScheduleEvaluation) -> some View {
        let color = MultiflowTheme.Colors.recommendationColor(for: eval.recommendation)
        let isExpanded = expandedInterfaceID == eval.id

        return VStack(alignment: .leading, spacing: 6) {
            Button {
                withAnimation(.easeInOut(duration: 0.16)) {
                    expandedInterfaceID = isExpanded ? nil : eval.id
                }
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: MultiflowFormatter.sfSymbol(for: eval.kind))
                        .foregroundStyle(color)
                        .frame(width: 20)

                    VStack(alignment: .leading, spacing: 1) {
                        HStack(spacing: 6) {
                            Text(eval.displayName)
                                .font(.subheadline.weight(.medium))
                            Text(eval.bsdName)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        if let firstReason = eval.reasons.first {
                            Text(firstReason)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }

                    Spacer()

                    VStack(alignment: .trailing, spacing: 2) {
                        StatusBadge(eval.recommendation.displayLabel, color: color)
                        Text(String(format: "Score %.0f/100", eval.score))
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            // Subtle score progress bar
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(Color.primary.opacity(0.08))
                    Capsule()
                        .fill(color.opacity(0.85))
                        .frame(width: max(4, geo.size.width * CGFloat(max(0, min(100, eval.score)) / 100.0)))
                }
            }
            .frame(height: 4)

            if isExpanded {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 12) {
                        factorPill("Latency", eval.breakdown.latencyScore)
                        factorPill("Jitter", eval.breakdown.jitterScore)
                        factorPill("Loss", eval.breakdown.lossScore)
                        factorPill("Link", eval.breakdown.throughputScore)
                        factorPill("Stability", eval.breakdown.stabilityScore)
                        if eval.breakdown.meteredPenalty > 0 {
                            factorPill("Metered", -eval.breakdown.meteredPenalty)
                        }
                    }
                    ForEach(eval.reasons, id: \.self) { reason in
                        Text("• \(reason)")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.top, 4)
            }
        }
        .padding(10)
        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    private func factorPill(_ name: String, _ val: Double) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(name)
                .font(.system(size: 10))
                .foregroundStyle(.secondary)
            Text(String(format: "%.0f", val))
                .font(.caption2.weight(.semibold).monospacedDigit())
        }
    }

    private func policyLabel(_ policy: CellularDataPolicy) -> String {
        switch policy {
        case .disallowed: return "Cellular Disallowed"
        case .failoverOnly: return "Failover Only"
        case .allowBalanced: return "Balanced (Opt-In)"
        }
    }
}
