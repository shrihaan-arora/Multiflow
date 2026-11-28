import SwiftUI

/// Compact top-row summary metric card used in the Overview dashboard.
public struct SummaryMetricCard: View {
    public let title: String
    public let value: String
    public let subtitle: String
    public let systemImage: String
    public let accentColor: Color
    public let badgeText: String?

    public init(
        title: String,
        value: String,
        subtitle: String,
        systemImage: String,
        accentColor: Color,
        badgeText: String? = nil
    ) {
        self.title = title
        self.value = value
        self.subtitle = subtitle
        self.systemImage = systemImage
        self.accentColor = accentColor
        self.badgeText = badgeText
    }

    public var body: some View {
        MultiflowCard(padding: MultiflowTheme.Spacing.sm, enableHover: true) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: systemImage)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(accentColor)
                        .frame(width: 24, height: 24)
                        .background(accentColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 6, style: .continuous))

                    Text(title)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)

                    Spacer()

                    if let badgeText {
                        StatusBadge(badgeText, color: accentColor)
                    }
                }

                Text(value)
                    .font(.title3.weight(.semibold))
                    .monospacedDigit()
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)

                Text(subtitle)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
