import SwiftUI
import MultiflowCore

/// Design system for Multiflow: refined dark charcoal/graphite palette with subtle cyan & violet accents.
public enum MultiflowTheme {
    public enum Colors {
        public static let canvasDark = Color(red: 0.071, green: 0.082, blue: 0.106)       // #12151B
        public static let surfaceDark = Color(red: 0.098, green: 0.114, blue: 0.145)      // #191D25
        public static let surfaceElevatedDark = Color(red: 0.125, green: 0.145, blue: 0.188) // #202530

        public static let cyanAccent = Color(red: 0.133, green: 0.827, blue: 0.933)       // #22D3EE
        public static let violetAccent = Color(red: 0.545, green: 0.361, blue: 0.965)     // #8B5CF6
        public static let healthyGreen = Color(red: 0.133, green: 0.773, blue: 0.369)     // #22C55E
        public static let warningAmber = Color(red: 0.961, green: 0.620, blue: 0.043)     // #F59E0B
        public static let criticalRed = Color(red: 0.937, green: 0.267, blue: 0.267)      // #EF4444

        public static func canvas(for scheme: ColorScheme) -> Color {
            scheme == .dark ? canvasDark : Color(nsColor: .windowBackgroundColor)
        }

        public static func cardBackground(for scheme: ColorScheme) -> Color {
            scheme == .dark ? surfaceDark : Color(nsColor: .controlBackgroundColor)
        }

        public static func elevatedBackground(for scheme: ColorScheme) -> Color {
            scheme == .dark ? surfaceElevatedDark : Color(nsColor: .underPageBackgroundColor)
        }

        public static func border(for scheme: ColorScheme, highlighted: Bool = false) -> Color {
            if highlighted {
                return cyanAccent.opacity(scheme == .dark ? 0.45 : 0.6)
            }
            return scheme == .dark ? Color.white.opacity(0.08) : Color.black.opacity(0.08)
        }

        public static func healthColor(for health: ConnectionHealth) -> Color {
            switch health {
            case .healthy:
                return healthyGreen
            case .degraded, .connectingOrUnknown:
                return warningAmber
            case .disconnected, .unreachable, .captivePortalSuspected:
                return criticalRed
            }
        }

        public static func recommendationColor(for recommendation: PathRecommendation) -> Color {
            switch recommendation {
            case .preferredPath:
                return healthyGreen
            case .secondaryPath:
                return cyanAccent
            case .cellularUsageRequiresPermission:
                return warningAmber
            case .avoidPath, .noReliablePathAvailable:
                return criticalRed
            }
        }
    }

    public enum Spacing {
        public static let xxs: CGFloat = 4
        public static let xs: CGFloat = 8
        public static let sm: CGFloat = 12
        public static let md: CGFloat = 16
        public static let lg: CGFloat = 20
        public static let xl: CGFloat = 24
    }

    public enum Radius {
        public static let sm: CGFloat = 8
        public static let md: CGFloat = 12
        public static let lg: CGFloat = 16
    }
}

/// Restrained native card container with dark graphite surface, hairline border, and optional hover lift.
public struct MultiflowCard<Content: View>: View {
    @Environment(\.colorScheme) private var colorScheme
    @State private var isHovered = false

    private let highlighted: Bool
    private let padding: CGFloat
    private let enableHover: Bool
    private let content: Content

    public init(
        highlighted: Bool = false,
        padding: CGFloat = MultiflowTheme.Spacing.md,
        enableHover: Bool = false,
        @ViewBuilder content: () -> Content
    ) {
        self.highlighted = highlighted
        self.padding = padding
        self.enableHover = enableHover
        self.content = content()
    }

    public var body: some View {
        content
            .padding(padding)
            .background(
                RoundedRectangle(cornerRadius: MultiflowTheme.Radius.md, style: .continuous)
                    .fill(MultiflowTheme.Colors.cardBackground(for: colorScheme))
            )
            .overlay(
                RoundedRectangle(cornerRadius: MultiflowTheme.Radius.md, style: .continuous)
                    .stroke(
                        MultiflowTheme.Colors.border(for: colorScheme, highlighted: highlighted || (enableHover && isHovered)),
                        lineWidth: highlighted ? 1.25 : 1
                    )
            )
            .shadow(color: Color.black.opacity(colorScheme == .dark ? 0.24 : 0.06), radius: 8, x: 0, y: 3)
            .onHover { hovering in
                if enableHover {
                    withAnimation(.easeInOut(duration: 0.15)) {
                        isHovered = hovering
                    }
                }
            }
    }
}

/// Compact pill displaying connection health, metric origin, or interface capabilities.
public struct StatusBadge: View {
    public let text: String
    public let color: Color
    public let systemImage: String?

    public init(_ text: String, color: Color, systemImage: String? = nil) {
        self.text = text
        self.color = color
        self.systemImage = systemImage
    }

    public var body: some View {
        HStack(spacing: 4) {
            if let systemImage {
                Image(systemName: systemImage)
                    .font(.system(size: 10, weight: .semibold))
            }
            Text(text)
                .font(.caption2.weight(.semibold))
                .lineLimit(1)
        }
        .fixedSize(horizontal: true, vertical: false)
        .foregroundStyle(color)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(color.opacity(0.14), in: Capsule())
        .overlay(
            Capsule()
                .stroke(color.opacity(0.28), lineWidth: 0.75)
        )
    }
}

/// Formatting utilities for network speeds, byte totals, and probe latencies.
public enum MultiflowFormatter {
    public static func formatRate(bytesPerSecond: Double?) -> String {
        guard let bytesPerSecond, bytesPerSecond.isFinite, bytesPerSecond >= 0 else {
            return "—"
        }
        if bytesPerSecond < 1024 {
            return String(format: "%.0f B/s", bytesPerSecond)
        } else if bytesPerSecond < 1024 * 1024 {
            return String(format: "%.1f KB/s", bytesPerSecond / 1024.0)
        } else if bytesPerSecond < 1024 * 1024 * 1024 {
            return String(format: "%.2f MB/s", bytesPerSecond / (1024.0 * 1024.0))
        } else {
            return String(format: "%.2f GB/s", bytesPerSecond / (1024.0 * 1024.0 * 1024.0))
        }
    }

    public static func formatBitsRate(bytesPerSecond: Double?) -> String {
        guard let bytesPerSecond, bytesPerSecond.isFinite, bytesPerSecond >= 0 else {
            return "—"
        }
        let bits = bytesPerSecond * 8.0
        if bits < 1_000 {
            return String(format: "%.0f bps", bits)
        } else if bits < 1_000_000 {
            return String(format: "%.1f Kbps", bits / 1_000.0)
        } else if bits < 1_000_000_000 {
            return String(format: "%.2f Mbps", bits / 1_000_000.0)
        } else {
            return String(format: "%.2f Gbps", bits / 1_000_000_000.0)
        }
    }

    public static func formatBytes(_ totalBytes: UInt64) -> String {
        let formatter = ByteCountFormatter()
        formatter.countStyle = .binary
        return formatter.string(fromByteCount: Int64(min(totalBytes, UInt64(Int64.max))))
    }

    public static func formatNominalLinkSpeed(_ bitsPerSecond: UInt64?) -> String {
        guard let bps = bitsPerSecond, bps > 0 else { return "Unavailable" }
        if bps >= 1_000_000_000 {
            return String(format: "%.1f Gbps", Double(bps) / 1_000_000_000.0)
        } else if bps >= 1_000_000 {
            return String(format: "%.0f Mbps", Double(bps) / 1_000_000.0)
        } else {
            return String(format: "%.0f Kbps", Double(bps) / 1_000.0)
        }
    }

    public static func formatMilliseconds(_ ms: Double?) -> String {
        guard let ms, ms.isFinite else { return "Unavailable" }
        return String(format: "%.1f ms", ms)
    }

    public static func sfSymbol(for kind: InterfaceKind) -> String {
        switch kind {
        case .wifi: return "wifi"
        case .iPhoneUSB: return "iphone.and.arrow.forward"
        case .wiredEthernet: return "cable.connector"
        case .cellular: return "antenna.radiowaves.left.and.right"
        case .virtualVPN: return "lock.shield"
        case .loopback: return "arrow.triangle.2.circlepath"
        case .systemInternal: return "cpu"
        case .other: return "network"
        }
    }
}
