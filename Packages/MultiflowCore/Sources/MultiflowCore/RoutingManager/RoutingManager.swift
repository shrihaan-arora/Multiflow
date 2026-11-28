import Foundation

/// Read-only coordinator for inspecting macOS kernel routing state and identifying
/// which network interface holds the primary default route versus scoped secondary routes.
/// Does NOT modify the system routing table.
public actor RoutingManager {
    private let reader: any RouteTableReader
    private var lastSnapshot: RoutingSnapshot?

    public init(reader: any RouteTableReader = SysctlRouteTableReader()) {
        self.reader = reader
    }

    /// Captures a fresh read-only routing snapshot from the system (or injected reader).
    public func captureSnapshot() async throws -> RoutingSnapshot {
        let routes = try await reader.readRoutes()
        let snapshot = RoutingSnapshot(capturedAt: Date(), routes: routes)
        self.lastSnapshot = snapshot
        return snapshot
    }

    /// Returns the most recently captured snapshot, if any.
    public func currentSnapshot() -> RoutingSnapshot? {
        lastSnapshot
    }

    /// Returns the BSD interface name currently holding the unscoped IPv4 default route.
    public func preferredIPv4InterfaceName() async throws -> String? {
        let snapshot = try await captureSnapshot()
        return snapshot.primaryIPv4DefaultRoute?.interfaceName
    }
}
