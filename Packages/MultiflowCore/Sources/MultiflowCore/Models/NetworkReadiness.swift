import Foundation
import Network

public enum RelayScope: String, Sendable {
    case lan = "Private IPv4"
    case internet4 = "External IPv4"
    case internet6 = "Global IPv6"
    case tailscaleOverlay = "Trusted Tailscale IPv4"
    case invalid = "Invalid endpoint"

    /// Classifies an endpoint host while keeping arbitrary CGNAT (100.64.0.0/10) invalid.
    public init(_ host: String) {
        self.init(host, trustedTailscaleHosts: [])
    }

    /// Permits 100.64.0.0/10 **only** when explicitly listed in `trustedTailscaleHosts`.
    public init(_ host: String, trustedTailscaleHosts: Set<String>) {
        if let ip = IPv4Address(host), ip.interface == nil, ip.debugDescription == host {
            let b = ip.rawValue
            if b[0] == 10 || (b[0] == 172 && (16...31).contains(b[1])) || (b[0] == 192 && b[1] == 168) {
                self = .lan
            } else if b[0] == 100 && (64...127).contains(b[1]) {
                self = trustedTailscaleHosts.contains(host) ? .tailscaleOverlay : .invalid
            } else if b[0] == 0 || b[0] == 127 || b[0] >= 224 || ip.isLinkLocal {
                self = .invalid
            } else { self = .internet4 }
        } else if let ip = IPv6Address(host), ip.interface == nil, ip.rawValue[0] & 0xe0 == 0x20 {
            self = .internet6
        } else { self = .invalid }
    }
}

extension NetworkInterfaceInfo {
    public var hasIPv4: Bool {
        addresses.contains { address in
            guard address.family == .ipv4, !address.isLinkLocal, let ip = IPv4Address(address.address) else { return false }
            let first = ip.rawValue[0]
            return first > 0 && first < 224 && first != 127 && !ip.isLinkLocal
        }
    }

    public var hasGlobalIPv6: Bool {
        addresses.contains { $0.family == .ipv6 && !$0.isLinkLocal && RelayScope($0.address) == .internet6 }
    }

    public var linkReady: Bool { isUp && isRunning && status == .up && (hasIPv4 || hasGlobalIPv6) }

    public var linkLabel: String {
        if !isUp { return "Administratively down" }
        if !isRunning { return "No active link" }
        if !linkReady { return "No usable address" }
        return "Link active"
    }

    public var unmeteredCandidate: Bool {
        linkReady && (kind == .wifi || kind == .wiredEthernet) && !isExpensive && !isConstrained
    }

    public func sharesSubnet(with host: String) -> Bool {
        guard let remote = IPv4Address(host) else { return false }
        return addresses.contains { address in
            guard let local = IPv4Address(address.address), let bits = address.prefixLength,
                  (1...32).contains(bits), local != remote else { return false }
            return (0..<bits).allSatisfy { i in
                let mask = UInt8(128 >> (i % 8))
                return local.rawValue[i / 8] & mask == remote.rawValue[i / 8] & mask
            }
        }
    }
}

/// Topology only. No packet, Internet or authentication success is inferred from routes.
public struct PathReadiness: Sendable, Identifiable {
    public let info: NetworkInterfaceInfo
    public var id: String { info.bsdName }
    public let default4: Bool
    public let default6: Bool
    public let compatible: Bool
    public let limitation: String?
    public var candidate: Bool { limitation == nil }
    public var consentRequired: Bool { info.kind == .iPhoneUSB }
    public var probeTarget: ProbeTarget? {
        guard info.unmeteredCandidate else { return nil }
        if info.hasIPv4 && default4 { return .cloudflareHTTPS }
        if info.hasGlobalIPv6 && default6 {
            return ProbeTarget(host: "2606:4700:4700::1111", port: 443, label: "Cloudflare IPv6")
        }
        return nil
    }

    public init(_ info: NetworkInterfaceInfo, routes: [RouteEntry], host: String, trustedTailscaleHosts: Set<String> = []) {
        self.info = info
        let defaults = routes.filter {
            $0.interfaceName == info.bsdName && UInt32($0.interfaceIndex) == info.index && $0.isUp && $0.isDefaultRoute
        }
        default4 = defaults.contains { $0.family == .ipv4 }
        default6 = defaults.contains { $0.family == .ipv6 }
        let scope = RelayScope(host, trustedTailscaleHosts: trustedTailscaleHosts)
        compatible = scope == .internet6 ? info.hasGlobalIPv6 : scope != .invalid && info.hasIPv4
        if !info.linkReady { limitation = info.linkLabel }
        else if ![.wifi, .wiredEthernet, .iPhoneUSB].contains(info.kind) { limitation = "Unsupported adapter" }
        else if !info.unmeteredCandidate && info.kind != .iPhoneUSB { limitation = "Expensive or constrained" }
        else if !compatible { limitation = "No compatible relay address family" }
        else if scope == .lan && (info.kind == .iPhoneUSB || !info.sharesSubnet(with: host)) {
            limitation = "Private relay outside this local network"
        } else if scope == .tailscaleOverlay {
            limitation = "Trusted Tailscale overlay uses separate management route (excluded from physical bonding)"
        } else if scope == .internet6 && !default6 { limitation = "Missing IPv6 default route" }
        else if scope == .internet4 && !default4 { limitation = "Missing IPv4 default route" }
        else { limitation = nil }
    }
}

extension ManagedInterfaceState {
    public var evidenceLabel: String {
        guard info.linkReady else { return info.linkLabel }
        if health.health == .connectingOrUnknown { return "Active · Internet unchecked" }
        return health.health.displayLabel
    }
}
