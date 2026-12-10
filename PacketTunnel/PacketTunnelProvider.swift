import Foundation
import NetworkExtension
import OSLog

/// Errors surfaced by `PacketTunnelProvider` during foundation lifecycle transitions.
public enum PacketTunnelError: Error, LocalizedError, Sendable {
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

/// IPC response payload returned to the host app via `handleAppMessage`.
private struct TunnelFoundationStatusPayload: Codable {
    let state: String
    let routingEnabled: Bool
    let protocolVersion: Int
}

/// Minimal `NEPacketTunnelProvider` foundation handling start, stop, sleep/wake, and IPC status.
/// Traffic interception (`setTunnelNetworkSettings` / `packetFlow`) is intentionally deferred until
/// Apple NetworkExtension provisioning and relay TUN integration are enabled.
public final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.multiflow.app.packet-tunnel", category: "Lifecycle")
    private let stateLock = NSLock()
    private var isTunnelActive = false

    public override func startTunnel(
        options: [String: NSObject]? = nil,
        completionHandler: @escaping (Error?) -> Void
    ) {
        Self.logger.info("PacketTunnelProvider startTunnel requested (foundation mode, routing disabled)")

        if let proto = protocolConfiguration as? NETunnelProviderProtocol,
           let server = proto.serverAddress,
           server.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let err = PacketTunnelError.invalidConfiguration("serverAddress cannot be empty when specified")
            Self.logger.error("startTunnel rejected: \(err.localizedDescription, privacy: .public)")
            completionHandler(err)
            return
        }

        setTunnelActive(true)
        Self.logger.info("PacketTunnelProvider started in foundation standby (no OS routes claimed)")
        completionHandler(nil)
    }

    public override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        Self.logger.info("PacketTunnelProvider stopTunnel reason=\(String(describing: reason), privacy: .public)")
        setTunnelActive(false)
        setTunnelNetworkSettings(nil) { error in
            if let error {
                Self.logger.error("Failed to clear tunnel settings on stop: \(error.localizedDescription, privacy: .public)")
            }
            completionHandler()
        }
    }

    public override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        let message = String(data: messageData, encoding: .utf8) ?? ""
        Self.logger.debug("handleAppMessage received: \(message, privacy: .public)")
        let payload = TunnelFoundationStatusPayload(
            state: currentTunnelActive() ? "active_standby" : "stopped",
            routingEnabled: false,
            protocolVersion: 2
        )
        let encoded = try? JSONEncoder().encode(payload)
        completionHandler?(encoded)
    }

    public override func sleep(completionHandler: @escaping () -> Void) {
        Self.logger.info("PacketTunnelProvider entering sleep")
        completionHandler()
    }

    public override func wake() {
        Self.logger.info("PacketTunnelProvider waking from sleep")
    }

    private func setTunnelActive(_ active: Bool) {
        stateLock.lock()
        isTunnelActive = active
        stateLock.unlock()
    }

    private func currentTunnelActive() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return isTunnelActive
    }
}
