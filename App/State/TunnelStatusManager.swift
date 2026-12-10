import Foundation
import NetworkExtension
import Observation

/// Host-side representation of the macOS `NEPacketTunnelProvider` lifecycle and entitlement state.
public enum TunnelLifecycleStatus: Equatable, Sendable {
    case unknown
    case notConfigured
    case disconnected
    case connecting
    case connected
    case reasserting
    case disconnecting
    case provisioningBlocked(String)

    public var label: String {
        switch self {
        case .unknown: return "Checking..."
        case .notConfigured: return "Not Configured"
        case .disconnected: return "Disconnected"
        case .connecting: return "Connecting"
        case .connected: return "Connected"
        case .reasserting: return "Reasserting"
        case .disconnecting: return "Disconnecting"
        case .provisioningBlocked: return "Provisioning Required"
        }
    }
}

/// Manages host-side VPN preference inspection and safe start/stop requests for
/// `com.multiflow.app.packet-tunnel`. Gracefully surfaces macOS NetworkExtension entitlement
/// and provisioning blockers without crashing under ad-hoc local signing.
@MainActor
@Observable
public final class TunnelStatusManager {
    public static let extensionBundleIdentifier = "com.multiflow.app.packet-tunnel"

    public private(set) var status: TunnelLifecycleStatus = .unknown
    public private(set) var statusDetail: String = "Foundation target ready (routing disabled)"
    public private(set) var isRefreshing: Bool = false

    private var activeManager: NETunnelProviderManager?
    nonisolated(unsafe) private var statusObserver: NSObjectProtocol?

    public init() {}

    deinit {
        if let observer = statusObserver {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    public func refreshStatus() async {
        guard !isRefreshing else { return }
        isRefreshing = true
        defer { isRefreshing = false }

        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let matching = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.extensionBundleIdentifier
            }) {
                activeManager = matching
                observeStatusChanges(for: matching)
                applyNEVPNStatus(matching.connection.status)
                statusDetail = "VPN configuration loaded (\(matching.localizedDescription ?? "Multiflow"))"
            } else {
                activeManager = nil
                status = .notConfigured
                statusDetail = "No VPN profile installed yet (foundation mode; routing disabled)"
            }
        } catch {
            activeManager = nil
            status = .provisioningBlocked(error.localizedDescription)
            statusDetail = "NetworkExtension unavailable under current signing: \(error.localizedDescription)"
        }
    }

    public func stopIfActive() {
        activeManager?.connection.stopVPNTunnel()
    }

    private func observeStatusChanges(for manager: NETunnelProviderManager) {
        if let observer = statusObserver {
            NotificationCenter.default.removeObserver(observer)
        }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: manager.connection,
            queue: .main
        ) { [weak self] notification in
            guard let connection = notification.object as? NEVPNConnection else { return }
            let newStatus = connection.status
            Task { @MainActor [weak self] in
                self?.applyNEVPNStatus(newStatus)
            }
        }
    }

    private func applyNEVPNStatus(_ neStatus: NEVPNStatus) {
        switch neStatus {
        case .invalid:
            status = .notConfigured
        case .disconnected:
            status = .disconnected
        case .connecting:
            status = .connecting
        case .connected:
            status = .connected
        case .reasserting:
            status = .reasserting
        case .disconnecting:
            status = .disconnecting
        @unknown default:
            status = .unknown
        }
    }
}
