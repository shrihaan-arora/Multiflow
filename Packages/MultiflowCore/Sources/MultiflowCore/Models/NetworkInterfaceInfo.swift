import Foundation

/// High-level classification of a discovered macOS network interface.
public enum InterfaceKind: String, Codable, Sendable, Equatable, CaseIterable {
    case wifi
    case iPhoneUSB
    case wiredEthernet
    case cellular
    case virtualVPN
    case loopback
    case systemInternal
    case other

    /// Human-readable label suitable for UI presentation.
    public var displayLabel: String {
        switch self {
        case .wifi: return "Wi-Fi"
        case .iPhoneUSB: return "iPhone USB Tethering"
        case .wiredEthernet: return "Ethernet"
        case .cellular: return "Cellular"
        case .virtualVPN: return "Virtual / VPN"
        case .loopback: return "Loopback"
        case .systemInternal: return "System Internal"
        case .other: return "Other"
        }
    }

    /// Indicates whether this interface kind can carry external internet traffic directly.
    public var isExternalUplinkCandidate: Bool {
        switch self {
        case .wifi, .iPhoneUSB, .wiredEthernet, .cellular:
            return true
        case .virtualVPN, .loopback, .systemInternal, .other:
            return false
        }
    }
}

/// Operational status of a network interface.
public enum InterfaceStatus: String, Codable, Sendable, Equatable {
    case up
    case inactive
    case down
}

/// IP address family.
public enum IPAddressFamily: String, Codable, Sendable, Equatable {
    case ipv4
    case ipv6
}

/// Represents a single IPv4 or IPv6 address bound to an interface.
public struct IPAddressInfo: Codable, Sendable, Equatable, Hashable {
    public let address: String
    public let netmask: String?
    public let prefixLength: Int?
    public let family: IPAddressFamily
    public let isLinkLocal: Bool

    public init(
        address: String,
        netmask: String? = nil,
        prefixLength: Int? = nil,
        family: IPAddressFamily,
        isLinkLocal: Bool = false
    ) {
        self.address = address
        self.netmask = netmask
        self.prefixLength = prefixLength
        self.family = family
        self.isLinkLocal = isLinkLocal
    }
}

/// Wi-Fi PHY metadata sourced from CoreWLAN when available.
public struct WiFiLinkDetails: Codable, Sendable, Equatable, Hashable {
    public let ssid: String?
    public let transmitRateMbps: Double?
    public let rssiDbm: Int?

    public init(
        ssid: String? = nil,
        transmitRateMbps: Double? = nil,
        rssiDbm: Int? = nil
    ) {
        self.ssid = ssid
        self.transmitRateMbps = transmitRateMbps
        self.rssiDbm = rssiDbm
    }
}

/// Complete phase-1 immutable snapshot of a discovered network interface.
public struct NetworkInterfaceInfo: Identifiable, Codable, Sendable, Equatable {
    public var id: String { bsdName }
    public let bsdName: String
    public let displayName: String
    public let hardwareAddress: String?
    public let index: UInt32
    public let kind: InterfaceKind
    public let status: InterfaceStatus
    public let isUp: Bool
    public let isRunning: Bool
    public let isExpensive: Bool
    public let isConstrained: Bool
    public let isDefaultRoute: Bool
    public let hasScopedDefaultRoute: Bool
    public let addresses: [IPAddressInfo]
    public let ipv4Gateway: String?
    public let ipv6Gateway: String?
    public let dnsServers: [String]
    public let nominalSpeedBitsPerSecond: UInt64?
    public let mtu: Int?
    public let wifiDetails: WiFiLinkDetails?

    public init(
        bsdName: String,
        displayName: String,
        hardwareAddress: String? = nil,
        index: UInt32,
        kind: InterfaceKind,
        status: InterfaceStatus,
        isUp: Bool,
        isRunning: Bool,
        isExpensive: Bool = false,
        isConstrained: Bool = false,
        isDefaultRoute: Bool = false,
        hasScopedDefaultRoute: Bool = false,
        addresses: [IPAddressInfo] = [],
        ipv4Gateway: String? = nil,
        ipv6Gateway: String? = nil,
        dnsServers: [String] = [],
        nominalSpeedBitsPerSecond: UInt64? = nil,
        mtu: Int? = nil,
        wifiDetails: WiFiLinkDetails? = nil
    ) {
        self.bsdName = bsdName
        self.displayName = displayName
        self.hardwareAddress = hardwareAddress
        self.index = index
        self.kind = kind
        self.status = status
        self.isUp = isUp
        self.isRunning = isRunning
        self.isExpensive = isExpensive
        self.isConstrained = isConstrained
        self.isDefaultRoute = isDefaultRoute
        self.hasScopedDefaultRoute = hasScopedDefaultRoute
        self.addresses = addresses
        self.ipv4Gateway = ipv4Gateway
        self.ipv6Gateway = ipv6Gateway
        self.dnsServers = dnsServers
        self.nominalSpeedBitsPerSecond = nominalSpeedBitsPerSecond
        self.mtu = mtu
        self.wifiDetails = wifiDetails
    }

    /// Primary non-link-local IPv4 address if assigned.
    public var primaryIPv4Address: String? {
        addresses.first(where: { $0.family == .ipv4 && !$0.isLinkLocal })?.address
            ?? addresses.first(where: { $0.family == .ipv4 })?.address
    }

    /// Primary non-link-local IPv6 address if assigned, falling back to link-local.
    public var primaryIPv6Address: String? {
        addresses.first(where: { $0.family == .ipv6 && !$0.isLinkLocal })?.address
            ?? addresses.first(where: { $0.family == .ipv6 })?.address
    }
}

/// Combined discovery and read-only routing snapshot captured at a single point in time.
public struct NetworkDiscoverySnapshot: Sendable, Equatable {
    public let capturedAt: Date
    public let interfaces: [NetworkInterfaceInfo]
    public let routing: RoutingSnapshot

    public init(
        capturedAt: Date = Date(),
        interfaces: [NetworkInterfaceInfo],
        routing: RoutingSnapshot
    ) {
        self.capturedAt = capturedAt
        self.interfaces = interfaces
        self.routing = routing
    }

    /// External uplink interfaces that currently appear connected with an IP address.
    public var activeExternalUplinks: [NetworkInterfaceInfo] {
        interfaces.filter {
            $0.kind.isExternalUplinkCandidate &&
            $0.status == .up &&
            ($0.primaryIPv4Address != nil || $0.primaryIPv6Address != nil)
        }
    }
}
