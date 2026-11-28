import SwiftUI
import Charts
import MultiflowCore

/// Prominent live traffic chart backed strictly by observed `if_mib` counter measurements.
public struct ThroughputChart: View {
    public let title: String
    public let subtitle: String
    public let history: [TrafficHistoryPoint]
    public let showInBits: Bool
    public let currentDownloadBytesPerSec: Double?
    public let currentUploadBytesPerSec: Double?
    public let isMeasured: Bool
    public let height: CGFloat

    public init(
        title: String = "Observed Interface Traffic",
        subtitle: String = "Measured OS counter rates (not bonded internet speed)",
        history: [TrafficHistoryPoint],
        showInBits: Bool = false,
        currentDownloadBytesPerSec: Double?,
        currentUploadBytesPerSec: Double?,
        isMeasured: Bool,
        height: CGFloat = 210
    ) {
        self.title = title
        self.subtitle = subtitle
        self.history = history
        self.showInBits = showInBits
        self.currentDownloadBytesPerSec = currentDownloadBytesPerSec
        self.currentUploadBytesPerSec = currentUploadBytesPerSec
        self.isMeasured = isMeasured
        self.height = height
    }

    private var measuredPoints: [TrafficHistoryPoint] {
        history.filter(\.isMeasured)
    }

    private var scaleFactor: Double { showInBits ? 8.0 : 1.0 }

    public var body: some View {
        MultiflowCard {
            VStack(alignment: .leading, spacing: MultiflowTheme.Spacing.sm) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 8) {
                            Text(title)
                                .font(.headline)
                            StatusBadge(
                                isMeasured ? "Measured" : "Unavailable / Baseline",
                                color: isMeasured ? MultiflowTheme.Colors.healthyGreen : MultiflowTheme.Colors.warningAmber
                            )
                        }
                        Text(subtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    HStack(spacing: MultiflowTheme.Spacing.md) {
                        legendMetric(
                            label: "Download",
                            value: formattedRate(currentDownloadBytesPerSec),
                            color: MultiflowTheme.Colors.cyanAccent
                        )
                        legendMetric(
                            label: "Upload",
                            value: formattedRate(currentUploadBytesPerSec),
                            color: MultiflowTheme.Colors.violetAccent
                        )
                    }
                }

                if measuredPoints.isEmpty {
                    emptyStateView
                } else {
                    chartBody
                }
            }
        }
    }

    private var chartBody: some View {
        Chart {
            ForEach(measuredPoints) { point in
                AreaMark(
                    x: .value("Time", point.timestamp),
                    y: .value("Rate", point.downloadBytesPerSecond * scaleFactor),
                    series: .value("Series", "Download")
                )
                .interpolationMethod(.linear)
                .foregroundStyle(
                    LinearGradient(
                        colors: [
                            MultiflowTheme.Colors.cyanAccent.opacity(0.28),
                            MultiflowTheme.Colors.cyanAccent.opacity(0.02)
                        ],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                )

                LineMark(
                    x: .value("Time", point.timestamp),
                    y: .value("Rate", point.downloadBytesPerSecond * scaleFactor),
                    series: .value("Series", "Download")
                )
                .interpolationMethod(.linear)
                .lineStyle(StrokeStyle(lineWidth: 2))
                .foregroundStyle(MultiflowTheme.Colors.cyanAccent)

                AreaMark(
                    x: .value("Time", point.timestamp),
                    y: .value("Rate", point.uploadBytesPerSecond * scaleFactor),
                    series: .value("Series", "Upload")
                )
                .interpolationMethod(.linear)
                .foregroundStyle(
                    LinearGradient(
                        colors: [
                            MultiflowTheme.Colors.violetAccent.opacity(0.22),
                            MultiflowTheme.Colors.violetAccent.opacity(0.02)
                        ],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                )

                LineMark(
                    x: .value("Time", point.timestamp),
                    y: .value("Rate", point.uploadBytesPerSecond * scaleFactor),
                    series: .value("Series", "Upload")
                )
                .interpolationMethod(.linear)
                .lineStyle(StrokeStyle(lineWidth: 2))
                .foregroundStyle(MultiflowTheme.Colors.violetAccent)
            }
        }
        .chartYScale(domain: .automatic(includesZero: true))
        .chartPlotStyle { plot in
            plot.clipped()
        }
        .chartXAxis {
            AxisMarks(values: .automatic(desiredCount: 4)) { _ in
                AxisGridLine(stroke: StrokeStyle(lineWidth: 0.5, dash: [2, 3]))
                    .foregroundStyle(Color.secondary.opacity(0.25))
                AxisValueLabel(format: .dateTime.minute().second())
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
        .chartYAxis {
            AxisMarks(position: .leading, values: .automatic(desiredCount: 4)) { value in
                AxisGridLine(stroke: StrokeStyle(lineWidth: 0.5, dash: [2, 3]))
                    .foregroundStyle(Color.secondary.opacity(0.25))
                AxisValueLabel {
                    if let raw = value.as(Double.self) {
                        Text(formatAxisRate(raw))
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
        .frame(height: height)
    }

    private var emptyStateView: some View {
        VStack(spacing: 8) {
            Image(systemName: "waveform.path.ecg")
                .font(.title2)
                .foregroundStyle(.secondary)
            Text("Waiting for Counter Samples")
                .font(.subheadline.weight(.medium))
            Text("Collecting initial kernel byte deltas (`if_mib`). Zero fabricated placeholder traffic is shown.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .frame(height: height)
    }

    private func legendMetric(label: String, value: String, color: Color) -> some View {
        VStack(alignment: .trailing, spacing: 2) {
            HStack(spacing: 5) {
                Circle()
                    .fill(color)
                    .frame(width: 7, height: 7)
                Text(label)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            Text(value)
                .font(.callout.weight(.semibold))
                .monospacedDigit()
        }
    }

    private func formattedRate(_ bytesPerSec: Double?) -> String {
        guard isMeasured else { return "—" }
        return showInBits
            ? MultiflowFormatter.formatBitsRate(bytesPerSecond: bytesPerSec)
            : MultiflowFormatter.formatRate(bytesPerSecond: bytesPerSec)
    }

    private func formatAxisRate(_ rawValue: Double) -> String {
        if showInBits {
            return MultiflowFormatter.formatBitsRate(bytesPerSecond: rawValue / 8.0)
        }
        return MultiflowFormatter.formatRate(bytesPerSecond: rawValue)
    }
}
