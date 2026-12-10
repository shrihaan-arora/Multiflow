import Foundation
import NetworkExtension
import Darwin

/// Explicit routing policy for `NEPacketTunnelNetworkSettings`.
public enum TunnelRoutingPolicy: Sendable, Equatable {
    case fullTunnel(allowLinkLocalDiscovery: Bool = false)
    case splitTunnel(ipv4Routes: [IPv4RouteSpec], ipv6Routes: [IPv6RouteSpec])

    public struct IPv4RouteSpec: Sendable, Equatable {
        public let address: String
        public let subnetMask: String

        public init(address: String, subnetMask: String) {
            self.address = address
            self.subnetMask = subnetMask
        }
    }

    public struct IPv6RouteSpec: Sendable, Equatable {
        public let address: String
        public let prefixLength: Int

        public init(address: String, prefixLength: Int) {
            self.address = address
            self.prefixLength = prefixLength
        }
    }
}

/// Failure policy when the tunnel loses all consented paths or encounters a fatal transport error.
public enum TunnelDisconnectBehavior: String, Sendable, Equatable {
    /// Fail closed: do not fall back to un-tunneled traffic; tear down tunnel routes cleanly.
    case failClosedTeardown
}

/// Errors raised when constructing `NEPacketTunnelNetworkSettings`.
public enum TunnelNetworkSettingsError: Error, LocalizedError, Equatable, Sendable {
    case invalidTunnelRemoteAddress(String)
    case invalidRelayEndpointIP(String)
    case relayEndpointConflictsWithInnerAddress(String)
    case invalidMTU(Int)
    case invalidDNSServer(String)
    case missingDNSServersForFullTunnel
    case emptySplitTunnelRoutes
    case invalidSplitTunnelRoute(String)

    public var errorDescription: String? {
        switch self {
        case .invalidTunnelRemoteAddress(let addr):
            return "Invalid tunnel remote address: \(addr)"
        case .invalidRelayEndpointIP(let ip):
            return "Invalid relay endpoint IP address: \(ip)"
        case .relayEndpointConflictsWithInnerAddress(let ip):
            return "Relay endpoint IP \(ip) conflicts with assigned inner tunnel address (routing loop risk)"
        case .invalidMTU(let mtu):
            return "Tunnel MTU must be between 576 and \(PacketValidator.defaultMaxPacketBytes), got \(mtu)"
        case .invalidDNSServer(let server):
            return "Invalid DNS server IP address: \(server)"
        case .missingDNSServersForFullTunnel:
            return "Full-tunnel policy requires at least one DNS server to prevent DNS leaks"
        case .emptySplitTunnelRoutes:
            return "Split-tunnel policy requires at least one validated IPv4 or IPv6 route"
        case .invalidSplitTunnelRoute(let detail):
            return "Invalid split-tunnel route: \(detail)"
        }
    }
}

/// Input parameters for constructing `NEPacketTunnelNetworkSettings`.
public struct TunnelNetworkSettingsConfiguration: Sendable, Equatable {
    public let tunnelRemoteAddress: String
    public let relayEndpointIP: String
    public let addressAssignment: InnerAddressAssignment
    public let routingPolicy: TunnelRoutingPolicy
    public let disconnectBehavior: TunnelDisconnectBehavior
    public let mtu: Int
    public let dnsServers: [String]
    public let searchDomains: [String]

    public init(
        tunnelRemoteAddress: String,
        relayEndpointIP: String,
        addressAssignment: InnerAddressAssignment,
        routingPolicy: TunnelRoutingPolicy = .fullTunnel(allowLinkLocalDiscovery: false),
        disconnectBehavior: TunnelDisconnectBehavior = .failClosedTeardown,
        mtu: Int = PacketValidator.defaultMaxPacketBytes,
        dnsServers: [String] = ["1.1.1.1", "2606:4700:4700::1111"],
        searchDomains: [String] = []
    ) {
        self.tunnelRemoteAddress = tunnelRemoteAddress
        self.relayEndpointIP = relayEndpointIP
        self.addressAssignment = addressAssignment
        self.routingPolicy = routingPolicy
        self.disconnectBehavior = disconnectBehavior
        self.mtu = mtu
        self.dnsServers = dnsServers
        self.searchDomains = searchDomains
    }
}

/// Builds validated `NEPacketTunnelNetworkSettings` without activating live OS routing.
public struct TunnelNetworkSettingsBuilder: Sendable {
    public static let encapsulationOverheadBytes: Int = 88

    public init() {}

    public func build(from config: TunnelNetworkSettingsConfiguration) throws -> NEPacketTunnelNetworkSettings {
        guard config.mtu >= 576, config.mtu <= PacketValidator.defaultMaxPacketBytes else {
            throw TunnelNetworkSettingsError.invalidMTU(config.mtu)
        }

        guard Self.isValidIPv4(config.tunnelRemoteAddress) || Self.isValidIPv6(config.tunnelRemoteAddress) else {
            throw TunnelNetworkSettingsError.invalidTunnelRemoteAddress(config.tunnelRemoteAddress)
        }

        let relayIsIPv4 = Self.isValidIPv4(config.relayEndpointIP)
        let relayIsIPv6 = Self.isValidIPv6(config.relayEndpointIP)
        guard relayIsIPv4 || relayIsIPv6 else {
            throw TunnelNetworkSettingsError.invalidRelayEndpointIP(config.relayEndpointIP)
        }

        if config.relayEndpointIP == config.addressAssignment.ipv4Address ||
            config.relayEndpointIP == config.addressAssignment.ipv6Address {
            throw TunnelNetworkSettingsError.relayEndpointConflictsWithInnerAddress(config.relayEndpointIP)
        }

        if case .fullTunnel = config.routingPolicy, config.dnsServers.isEmpty {
            throw TunnelNetworkSettingsError.missingDNSServersForFullTunnel
        }

        for dns in config.dnsServers {
            guard Self.isValidIPv4(dns) || Self.isValidIPv6(dns) else {
                throw TunnelNetworkSettingsError.invalidDNSServer(dns)
            }
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: config.tunnelRemoteAddress)
        settings.mtu = NSNumber(value: config.mtu)

        if let ipv4Address = config.addressAssignment.ipv4Address {
            let ipv4 = NEIPv4Settings(addresses: [ipv4Address], subnetMasks: ["255.255.255.255"])
            var included: [NEIPv4Route] = []
            var excluded: [NEIPv4Route] = []

            switch config.routingPolicy {
            case .fullTunnel(let allowLinkLocalDiscovery):
                included = [NEIPv4Route.default()]
                if allowLinkLocalDiscovery {
                    excluded.append(NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"))
                }
            case .splitTunnel(let ipv4Routes, let ipv6Routes):
                if ipv4Routes.isEmpty && ipv6Routes.isEmpty {
                    throw TunnelNetworkSettingsError.emptySplitTunnelRoutes
                }
                for route in ipv4Routes {
                    guard Self.isValidIPv4(route.address), Self.isValidIPv4(route.subnetMask) else {
                        throw TunnelNetworkSettingsError.invalidSplitTunnelRoute("\(route.address)/\(route.subnetMask)")
                    }
                    included.append(NEIPv4Route(destinationAddress: route.address, subnetMask: route.subnetMask))
                }
            }

            if relayIsIPv4 {
                excluded.append(NEIPv4Route(destinationAddress: config.relayEndpointIP, subnetMask: "255.255.255.255"))
            }

            ipv4.includedRoutes = included
            ipv4.excludedRoutes = excluded
            settings.ipv4Settings = ipv4
        }

        if let ipv6Address = config.addressAssignment.ipv6Address {
            let ipv6 = NEIPv6Settings(
                addresses: [ipv6Address],
                networkPrefixLengths: [NSNumber(value: config.addressAssignment.ipv6PrefixLength)]
            )
            var included: [NEIPv6Route] = []
            var excluded: [NEIPv6Route] = []

            switch config.routingPolicy {
            case .fullTunnel(let allowLinkLocalDiscovery):
                included = [NEIPv6Route.default()]
                if allowLinkLocalDiscovery {
                    excluded.append(NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10))
                }
            case .splitTunnel(let ipv4Routes, let ipv6Routes):
                if ipv4Routes.isEmpty && ipv6Routes.isEmpty {
                    throw TunnelNetworkSettingsError.emptySplitTunnelRoutes
                }
                for route in ipv6Routes {
                    guard Self.isValidIPv6(route.address), (0...128).contains(route.prefixLength) else {
                        throw TunnelNetworkSettingsError.invalidSplitTunnelRoute("\(route.address)/\(route.prefixLength)")
                    }
                    included.append(NEIPv6Route(destinationAddress: route.address, networkPrefixLength: NSNumber(value: route.prefixLength)))
                }
            }

            if relayIsIPv6 {
                excluded.append(NEIPv6Route(destinationAddress: config.relayEndpointIP, networkPrefixLength: 128))
            }

            ipv6.includedRoutes = included
            ipv6.excludedRoutes = excluded
            settings.ipv6Settings = ipv6
        }

        if !config.dnsServers.isEmpty {
            let dns = NEDNSSettings(servers: config.dnsServers)
            dns.searchDomains = config.searchDomains
            if case .fullTunnel = config.routingPolicy {
                // Intercept all DNS queries inside the tunnel when operating as a full tunnel.
                dns.matchDomains = [""]
            }
            settings.dnsSettings = dns
        }

        return settings
    }

    private static func isValidIPv4(_ address: String) -> Bool {
        var addr = in_addr()
        return address.withCString { inet_pton(AF_INET, $0, &addr) == 1 }
    }

    private static func isValidIPv6(_ address: String) -> Bool {
        var addr = in6_addr()
        return address.withCString { inet_pton(AF_INET6, $0, &addr) == 1 }
    }
}

/// Abstract settings applier so tests can verify apply + fail-closed teardown route restoration
/// without activating live NetworkExtension routing.
public protocol TunnelNetworkSettingsApplying: Sendable {
    func applyTunnelNetworkSettings(_ settings: NEPacketTunnelNetworkSettings?) async throws
}
