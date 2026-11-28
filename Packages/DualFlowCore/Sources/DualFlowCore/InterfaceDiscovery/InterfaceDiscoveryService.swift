import Foundation

/// Thread-safe actor coordinating native network interface discovery and read-only routing correlation.
public actor InterfaceDiscoveryService {
    private let dataSource: any InterfaceDataSource
    private let routingManager: RoutingManager

    public init(
        dataSource: any InterfaceDataSource = SystemInterfaceDiscovery(),
        routingManager: RoutingManager = RoutingManager()
    ) {
        self.dataSource = dataSource
        self.routingManager = routingManager
    }

    /// Discovers all system network interfaces and correlates them with kernel default/scoped routes.
    public func discoverSnapshot() async throws -> NetworkDiscoverySnapshot {
        async let rawInterfacesTask = dataSource.fetchRawInterfaces()
        async let routingTask = routingManager.captureSnapshot()

        let rawInterfaces = await rawInterfacesTask
        let routing = try await routingTask

        let primaryV4BSD = routing.primaryIPv4DefaultRoute?.interfaceName
        let primaryV6BSD = routing.primaryIPv6DefaultRoute?.interfaceName
        let scopedDefaultBSDs = Set(routing.scopedDefaultRoutes.map(\.interfaceName))

        let enriched: [NetworkInterfaceInfo] = rawInterfaces.map { raw in
            let kind = InterfaceClassifier.classify(raw)
            let displayName = InterfaceClassifier.resolvedDisplayName(for: raw, kind: kind)
            let status: InterfaceStatus
            if raw.isUp && raw.isRunning {
                status = .up
            } else if raw.isUp {
                status = .inactive
            } else {
                status = .down
            }

            let isDefault = (raw.bsdName == primaryV4BSD) || (raw.bsdName == primaryV6BSD)
            let hasScoped = scopedDefaultBSDs.contains(raw.bsdName)

            let v4Gw = raw.ipv4Gateway ?? routing.routes.first(where: {
                $0.family == .ipv4 && $0.interfaceName == raw.bsdName && $0.isDefaultRoute
            })?.gateway
            let v6Gw = raw.ipv6Gateway ?? routing.routes.first(where: {
                $0.family == .ipv6 && $0.interfaceName == raw.bsdName && $0.isDefaultRoute
            })?.gateway

            return NetworkInterfaceInfo(
                bsdName: raw.bsdName,
                displayName: displayName,
                hardwareAddress: raw.hardwareAddress,
                index: raw.index,
                kind: kind,
                status: status,
                isUp: raw.isUp,
                isRunning: raw.isRunning,
                isExpensive: raw.isExpensive,
                isConstrained: raw.isConstrained,
                isDefaultRoute: isDefault,
                hasScopedDefaultRoute: hasScoped,
                addresses: raw.addresses,
                ipv4Gateway: v4Gw,
                ipv6Gateway: v6Gw,
                dnsServers: raw.dnsServers,
                nominalSpeedBitsPerSecond: raw.nominalSpeedBitsPerSecond,
                mtu: raw.mtu,
                wifiDetails: raw.wifiDetails
            )
        }
        .sorted { lhs, rhs in
            if lhs.isDefaultRoute != rhs.isDefaultRoute { return lhs.isDefaultRoute }
            if lhs.kind.isExternalUplinkCandidate != rhs.kind.isExternalUplinkCandidate {
                return lhs.kind.isExternalUplinkCandidate
            }
            return lhs.bsdName < rhs.bsdName
        }

        return NetworkDiscoverySnapshot(
            capturedAt: Date(),
            interfaces: enriched,
            routing: routing
        )
    }

    /// Emits discovery snapshots whenever underlying OS network path notifications arrive.
    public nonisolated func discoveryUpdates() -> AsyncStream<NetworkDiscoverySnapshot> {
        let source = dataSource
        return AsyncStream { continuation in
            let task = Task {
                if let initial = try? await self.discoverSnapshot() {
                    continuation.yield(initial)
                }
                for await _ in source.watchPathChanges() {
                    if let updated = try? await self.discoverSnapshot() {
                        continuation.yield(updated)
                    }
                }
                continuation.finish()
            }
            continuation.onTermination = { _ in
                task.cancel()
            }
        }
    }
}
