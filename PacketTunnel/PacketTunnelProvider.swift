import Foundation
import NetworkExtension
import OSLog

/// IPC response payload returned to the host app via `handleAppMessage`.
private struct TunnelFoundationStatusPayload: Codable {
    let state: String
    let routingEnabled: Bool
    let protocolVersion: Int
}

/// `NEPacketTunnelProvider` delegating start, stop, sleep/wake, and IPC status to
/// `PacketTunnelLifecycleCoordinator`. Live OS route capture remains disabled until
/// Apple NetworkExtension provisioning and relay TUN integration are enabled.
public final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.multiflow.app.packet-tunnel", category: "Lifecycle")
    private let coordinator = PacketTunnelLifecycleCoordinator()

    public override func startTunnel(
        options: [String: NSObject]? = nil,
        completionHandler: @escaping (Error?) -> Void
    ) {
        Self.logger.info("PacketTunnelProvider startTunnel requested (foundation mode, routing disabled)")
        let serverAddress = (protocolConfiguration as? NETunnelProviderProtocol)?.serverAddress
        let config = PacketTunnelStartConfiguration(
            serverAddress: serverAddress,
            allowMeteredPaths: false,
            enablePacketBridge: false
        )

        nonisolated(unsafe) let finish = completionHandler
        let coordinator = self.coordinator
        Task {
            do {
                try await coordinator.start(configuration: config)
                finish(nil)
            } catch {
                Self.logger.error("startTunnel rejected: \(error.localizedDescription, privacy: .public)")
                finish(error)
            }
        }
    }

    public override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        let reasonLabel = String(describing: reason)
        Self.logger.info("PacketTunnelProvider stopTunnel reason=\(reasonLabel, privacy: .public)")
        nonisolated(unsafe) let finish = completionHandler
        let coordinator = self.coordinator
        Task {
            await coordinator.stop(reasonLabel: reasonLabel)
            self.setTunnelNetworkSettings(nil) { error in
                if let error {
                    Self.logger.error("Failed to clear tunnel settings on stop: \(error.localizedDescription, privacy: .public)")
                }
                finish()
            }
        }
    }

    public override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        let message = String(data: messageData, encoding: .utf8) ?? ""
        Self.logger.debug("handleAppMessage received: \(message, privacy: .public)")
        nonisolated(unsafe) let reply = completionHandler
        let coordinator = self.coordinator
        Task {
            let state = await coordinator.state
            let routing = await coordinator.isRoutingActive()
            let payload = TunnelFoundationStatusPayload(
                state: state.wireStateLabel,
                routingEnabled: routing,
                protocolVersion: 2
            )
            let encoded = try? JSONEncoder().encode(payload)
            reply?(encoded)
        }
    }

    public override func sleep(completionHandler: @escaping () -> Void) {
        Self.logger.info("PacketTunnelProvider entering sleep")
        completionHandler()
    }

    public override func wake() {
        Self.logger.info("PacketTunnelProvider waking from sleep")
    }
}
