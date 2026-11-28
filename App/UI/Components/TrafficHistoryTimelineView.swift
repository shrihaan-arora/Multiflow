import SwiftUI
import MultiflowCore

/// Compact historical traffic summary explicitly distinguishing observed OS interface counters
/// from true bonded bandwidth.
public struct TrafficHistoryTimelineView: View {
    public let history: [TrafficHistoryPoint]
    public let showInBits: Bool

    public init(history: [TrafficHistoryPoint], showInBits: Bool = false) {
        self.history = history
        self.showInBits = showInBits
    }

    private var measuredSamples: [TrafficHistoryPoint] {
        history.filter(\.isMeasured)
    }

    private var peakDown: Double? {
        measuredSamples.map(\.downloadBytesPerSecond).max()
    }

    private var peakUp: Double? {
        measuredSamples.map(\.uploadBytesPerSecond).max()
    }

    private var avgDown: Double? {
        guard !measuredSamples.isEmpty else { return nil }
        return measuredSamples.map(\.downloadBytesPerSecond).reduce(0, +) / Double(measuredSamples.count)
    }

    private var avgUp: Double? {
        guard !measuredSamples.isEmpty else { return nil }
        return measuredSamples.map(\.uploadBytesPerSecond).reduce(0, +) / Double(measuredSamples.count)
    }

    public var body: some View {
        MultiflowCard(padding: MultiflowTheme.Spacing.sm) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("Observed Traffic Timeline Summary")
                        .font(.headline)
                    Spacer()
                    Text("\(measuredSamples.count) measured samples")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                HStack(spacing: MultiflowTheme.Spacing.lg) {
                    summaryStat("Avg Observed Down", formatted(avgDown), MultiflowTheme.Colors.cyanAccent)
                    summaryStat("Peak Observed Down", formatted(peakDown), MultiflowTheme.Colors.cyanAccent)
                    summaryStat("Avg Observed Up", formatted(avgUp), MultiflowTheme.Colors.violetAccent)
                    summaryStat("Peak Observed Up", formatted(peakUp), MultiflowTheme.Colors.violetAccent)
                    Spacer()
                }

                Text("Note: Summed OS interface counters reflect observed local interface activity across active links — NOT bonded internet bandwidth.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func summaryStat(_ title: String, _ value: String, _ color: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.subheadline.weight(.semibold))
                .monospacedDigit()
                .foregroundStyle(value == "—" ? Color.secondary : color)
        }
    }

    private func formatted(_ rate: Double?) -> String {
        guard let rate else { return "—" }
        return showInBits
            ? MultiflowFormatter.formatBitsRate(bytesPerSecond: rate)
            : MultiflowFormatter.formatRate(bytesPerSecond: rate)
    }
}
