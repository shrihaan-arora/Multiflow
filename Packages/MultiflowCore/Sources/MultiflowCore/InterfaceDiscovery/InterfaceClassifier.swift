import Foundation
import SystemConfiguration

/// Pure classifier determining `InterfaceKind` and clean display names
/// dynamically from system metadata—never by hardcoding BSD names such as `en0` or `en5`.
public enum InterfaceClassifier {
    private static let internalPrefixes = [
        "awdl", "llw", "bridge", "anpi", "ap", "stf", "gif", "xhc", "vhc", "feth"
    ]

    private static let virtualTunnelPrefixes = [
        "utun", "ipsec", "ppp", "tun", "tap"
    ]

    private static let vpnSCInterfaceTypes: Set<String> = [
        kSCNetworkInterfaceTypeIPSec as String,
        kSCNetworkInterfaceTypeL2TP as String,
        kSCNetworkInterfaceTypePPP as String,
        kSCNetworkInterfaceType6to4 as String
    ]

    /// Classifies an interface using `SystemConfiguration`, `Network.framework`, IOKit, and BSD flags.
    public static func classify(_ raw: RawInterfaceData) -> InterfaceKind {
        let lowerBSD = raw.bsdName.lowercased()
        let lowerDisplay = (raw.localizedDisplayName ?? "").lowercased()

        // 1. Loopback
        if raw.isLoopback || lowerBSD.hasPrefix("lo") || raw.pathHint == .loopback {
            return .loopback
        }

        // 2. macOS internal peer-to-peer / virtualization / bridge interfaces
        if internalPrefixes.contains(where: { lowerBSD.hasPrefix($0) }) {
            return .systemInternal
        }

        // 3. Virtual tunnels & VPNs
        if virtualTunnelPrefixes.contains(where: { lowerBSD.hasPrefix($0) }) ||
            (raw.scInterfaceType.map { vpnSCInterfaceTypes.contains($0) } ?? false) {
            return .virtualVPN
        }

        // 4. Wi-Fi (IEEE 802.11)
        if raw.scInterfaceType == (kSCNetworkInterfaceTypeIEEE80211 as String) ||
            raw.pathHint == .wifi ||
            raw.wifiDetails != nil {
            return .wifi
        }

        // 5. Native Cellular (WWAN)
        if raw.scInterfaceType == (kSCNetworkInterfaceTypeWWAN as String) ||
            raw.pathHint == .cellular {
            return .cellular
        }

        // 6. iPhone USB Tethering
        // Over USB-C, macOS exposes iPhone NCM/CDC as Ethernet; classify via hardware identity, not BSD name.
        if isIPhoneUSBInterface(raw, lowerDisplay: lowerDisplay) {
            return .iPhoneUSB
        }

        // 7. Generic Wired Ethernet / USB-Ethernet Adapters
        if raw.scInterfaceType == (kSCNetworkInterfaceTypeEthernet as String) ||
            raw.pathHint == .wiredEthernet {
            return .wiredEthernet
        }

        return .other
    }

    /// Resolves a readable name for UI display.
    public static func resolvedDisplayName(for raw: RawInterfaceData, kind: InterfaceKind) -> String {
        if let localized = raw.localizedDisplayName, !localized.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return localized
        }
        switch kind {
        case .wifi: return "Wi-Fi"
        case .iPhoneUSB: return "iPhone USB"
        case .wiredEthernet: return "Ethernet"
        case .cellular: return "Cellular"
        case .virtualVPN: return "VPN Tunnel (\(raw.bsdName))"
        case .loopback: return "Loopback"
        case .systemInternal: return "System (\(raw.bsdName))"
        case .other: return raw.bsdName
        }
    }

    private static func isIPhoneUSBInterface(_ raw: RawInterfaceData, lowerDisplay: String) -> Bool {
        if lowerDisplay.contains("iphone") && lowerDisplay.contains("usb") {
            return true
        }
        if raw.isAppleUSBDevice && (lowerDisplay.contains("iphone") || lowerDisplay.contains("ipad")) {
            return true
        }
        // Apple NCM/CDC USB tether reported by IOKit without localized SC name yet
        if raw.isAppleUSBDevice && (raw.scInterfaceType == (kSCNetworkInterfaceTypeEthernet as String) || raw.pathHint == .wiredEthernet) {
            return true
        }
        return false
    }
}
