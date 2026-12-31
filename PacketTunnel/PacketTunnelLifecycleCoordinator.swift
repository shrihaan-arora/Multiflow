import Foundation
import NetworkExtension
import OSLog

/// Errors surfaced during packet tunnel lifecycle transitions.
public enum PacketTunnelError: Error, LocalizedError, Equatable, Sendable {
    case invalidConfiguration(String)
    case routingDisabledInFoundation

    public var errorDescription: String? {
        switch self {
        case .invalidConfiguration(let detail):
            return "Invalid packet tunnel configuration: \(detail)"
        case .routingDisabledInFoundation:
            return "Traffic routing is disabled in the Phase 2 foundation build."
        }
    }
}

/// Lifecycle states for the macOS packet tunnel extension.
public enum PacketTunnelLifecycleState: Equatable, Sendable {
    case stopped
    case starting
    case activeStandby
    case activeBridged
    case stopping
    case failed(String)

    public var wireStateLabel: String {
        switch self {
        case .stopped: return "stopped"
        case .starting: return "starting"
        case .activeStandby: return "active_standby"
        case .activeBridged: return "active_bridged"
        case .stopping: return "stopping"
        case .failed: return "failed"
        }
    }
}

/// Configuration validated by `PacketTunnelLifecycleCoordinator` before starting.
public struct PacketTunnelStartConfiguration: Equatable, Sendable {
    public let serverAddress: String?
    public let allowMeteredPaths: Bool
    public let enablePacketBridge: Bool

    public init(
        serverAddress: String? = nil,
        allowMeteredPaths: Bool = false,
        enablePacketBridge: Bool = false
    ) {
        self.serverAddress = serverAddress
        self.allowMeteredPaths = allowMeteredPaths
        self.enablePacketBridge = enablePacketBridge
    }
}

/// Coordinates startup, duplicate start/stop protection, network/transport failure teardown,
/// and resource cleanup for `PacketTunnelProvider`.
public actor PacketTunnelLifecycleCoordinator {
    private static let logger = Logger(subsystem: "com.multiflow.app.packet-tunnel", category: "LifecycleCoordinator")

    public private(set) var state: PacketTunnelLifecycleState = .stopped
    public private(set) var startCount: Int = 0
    public private(set) var stopCount: Int = 0
    public private(set) var lastStopReason: String?

    private var activeBridge: PacketFlowBridge?
    private let bridgeFactory: (@Sendable () -> PacketFlowBridge)?

    public init(bridgeFactory: (@Sendable () -> PacketFlowBridge)? = nil) {
        self.bridgeFactory = bridgeFactory
    }

    public func start(configuration: PacketTunnelStartConfiguration) async throws {
        switch state {
        case .starting, .activeStandby, .activeBridged:
            // Idempotent duplicate start protection
            return
        case .stopping:
            throw PacketTunnelError.invalidConfiguration("Tunnel is currently stopping")
        case .stopped, .failed:
            break
        }

        state = .starting

        if let server = configuration.serverAddress,
           server.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let err = PacketTunnelError.invalidConfiguration("serverAddress cannot be empty when specified")
            state = .failed(err.localizedDescription)
            throw err
        }

        startCount &+= 1

        if configuration.enablePacketBridge {
            guard let bridgeFactory else {
                let err = PacketTunnelError.routingDisabledInFoundation
                state = .failed(err.localizedDescription)
                throw err
            }
            let bridge = bridgeFactory()
            activeBridge = bridge
            await bridge.start()
            state = .activeBridged
            Self.logger.info("PacketTunnelLifecycleCoordinator entered activeBridged state")
        } else {
            state = .activeStandby
            Self.logger.info("PacketTunnelLifecycleCoordinator entered activeStandby state (routing disabled)")
        }
    }

    public func stop(reasonLabel: String) async {
        switch state {
        case .stopped, .stopping:
            return
        case .starting, .activeStandby, .activeBridged, .failed:
            break
        }

        state = .stopping
        lastStopReason = reasonLabel
        stopCount &+= 1

        if let bridge = activeBridge {
            await bridge.stop()
            activeBridge = nil
        }

        state = .stopped
        Self.logger.info("PacketTunnelLifecycleCoordinator stopped cleanly reason=\(reasonLabel, privacy: .public)")
    }

    public func handleNetworkDisconnected() async {
        await stop(reasonLabel: "network_disconnected")
    }

    public func handleTransportFailure(_ error: Error) async {
        Self.logger.error("Transport failure triggered tunnel teardown: \(error.localizedDescription, privacy: .public)")
        if let bridge = activeBridge {
            await bridge.stop()
            activeBridge = nil
        }
        stopCount &+= 1
        lastStopReason = "transport_failure"
        state = .failed(error.localizedDescription)
    }

    public func isRoutingActive() -> Bool {
        state == .activeBridged
    }
}
