import Foundation

/// Address family for a kernel routing table entry.
public enum RouteAddressFamily: String, Codable, Sendable, Equatable {
    case ipv4
    case ipv6
}

/// Read-only representation of a single entry in the macOS kernel routing table (RIB).
public struct RouteEntry: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let family: RouteAddressFamily
    public let destination: String
    public let netmask: String
    public let gateway: String?
    public let interfaceIndex: UInt16
    public let interfaceName: String
    public let flags: Int32
    public let isDefaultRoute: Bool
    public let isScoped: Bool
    public let isGatewayRoute: Bool
    public let isUp: Bool

    public init(
        id: String? = nil,
        family: RouteAddressFamily,
        destination: String,
        netmask: String,
        gateway: String?,
        interfaceIndex: UInt16,
        interfaceName: String,
        flags: Int32,
        isDefaultRoute: Bool,
        isScoped: Bool,
        isGatewayRoute: Bool,
        isUp: Bool
    ) {
        self.family = family
        self.destination = destination
        self.netmask = netmask
        self.gateway = gateway
        self.interfaceIndex = interfaceIndex
        self.interfaceName = interfaceName
        self.flags = flags
        self.isDefaultRoute = isDefaultRoute
        self.isScoped = isScoped
        self.isGatewayRoute = isGatewayRoute
        self.isUp = isUp
        self.id = id ?? "\(family.rawValue)-\(destination)-\(netmask)-\(interfaceName)-\(gateway ?? "direct")-\(isScoped ? "scoped" : "global")"
    }
}

/// Read-only snapshot of kernel routing entries and resolved default routes.
public struct RoutingSnapshot: Codable, Sendable, Equatable {
    public let capturedAt: Date
    public let routes: [RouteEntry]
    public let primaryIPv4DefaultRoute: RouteEntry?
    public let primaryIPv6DefaultRoute: RouteEntry?
    public let scopedDefaultRoutes: [RouteEntry]

    public init(
        capturedAt: Date = Date(),
        routes: [RouteEntry]
    ) {
        self.capturedAt = capturedAt
        self.routes = routes
        self.primaryIPv4DefaultRoute = routes.first {
            $0.family == .ipv4 && $0.isDefaultRoute && !$0.isScoped && $0.isUp
        }
        self.primaryIPv6DefaultRoute = routes.first {
            $0.family == .ipv6 && $0.isDefaultRoute && !$0.isScoped && $0.isUp
        }
        self.scopedDefaultRoutes = routes.filter {
            $0.isDefaultRoute && $0.isScoped && $0.isUp
        }
    }

    public static let empty = RoutingSnapshot(routes: [])
}
