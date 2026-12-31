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

/// Abstraction over a loaded VPN configuration handle for deterministic unit testing.
@MainActor
public protocol TunnelConfigurationHandling: AnyObject {
    var providerBundleIdentifier: String? { get }
    var localizedDescription: String? { get }
    var connectionStatus: NEVPNStatus { get }
    func observeStatusChanges(handler: @escaping @MainActor (NEVPNStatus) -> Void) -> NSObjectProtocol?
    func startTunnel() throws
    func stopTunnel()
}

private final class SystemTunnelConfigurationHandle: TunnelConfigurationHandling {
    private let manager: NETunnelProviderManager

    init(manager: NETunnelProviderManager) {
        self.manager = manager
    }

    var providerBundleIdentifier: String? {
        (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
    }

    var localizedDescription: String? {
        manager.localizedDescription
    }

    var connectionStatus: NEVPNStatus {
        manager.connection.status
    }

    func observeStatusChanges(handler: @escaping @MainActor (NEVPNStatus) -> Void) -> NSObjectProtocol? {
        NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: manager.connection,
            queue: .main
        ) { notification in
            guard let connection = notification.object as? NEVPNConnection else { return }
            let newStatus = connection.status
            Task { @MainActor in
                handler(newStatus)
            }
        }
    }

    func startTunnel() throws {
        try manager.connection.startVPNTunnel()
    }

    func stopTunnel() {
        manager.connection.stopVPNTunnel()
    }
}

/// Manages host-side VPN preference inspection and safe start/stop requests for
/// `com.multiflow.app.packet-tunnel`. Gracefully surfaces macOS NetworkExtension entitlement
/// and provisioning blockers without crashing under ad-hoc local signing.
@MainActor
@Observable
public final class TunnelStatusManager {
    public static let extensionBundleIdentifier = "com.multiflow.app.packet-tunnel"
    public typealias ConfigurationLoader = @MainActor () async throws -> [any TunnelConfigurationHandling]

    public private(set) var status: TunnelLifecycleStatus = .unknown
    public private(set) var statusDetail: String = "Foundation target ready (routing disabled)"
    public private(set) var configurationSummary: String = "Standby (OS routing disabled)"
    public private(set) var isRefreshing: Bool = false
    public private(set) var lastRefreshError: String?
    public private(set) var refreshFailureCount: Int = 0
    public private(set) var retryCount: Int = 0
    public private(set) var lastCheckedAt: Date?

    /// True only when macOS reports the tunnel is fully established (`.connected`).
    /// Never reports `.connecting` or `.reasserting` as established.
    public var isTunnelActive: Bool {
        status == .connected
    }

    /// True when the user can request a safe tunnel disconnect.
    public var canDisconnectTunnel: Bool {
        switch status {
        case .connected, .connecting, .reasserting:
            return true
        case .unknown, .notConfigured, .disconnected, .disconnecting, .provisioningBlocked:
            return false
        }
    }

    private let loadConfigurations: ConfigurationLoader
    private var activeHandle: (any TunnelConfigurationHandling)?
    nonisolated(unsafe) private var statusObserver: NSObjectProtocol?

    public init(loadConfigurations: ConfigurationLoader? = nil) {
        self.loadConfigurations = loadConfigurations ?? {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            return managers.map { SystemTunnelConfigurationHandle(manager: $0) }
        }
    }

    deinit {
        if let observer = statusObserver {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    public func refreshStatus() async {
        guard !isRefreshing else { return }
        isRefreshing = true
        defer {
            isRefreshing = false
            lastCheckedAt = Date()
        }
        if lastRefreshError != nil {
            retryCount += 1
        }

        do {
            let handles = try await loadConfigurations()
            if let matching = handles.first(where: { $0.providerBundleIdentifier == Self.extensionBundleIdentifier }) {
                activeHandle = matching
                if let observer = statusObserver {
                    NotificationCenter.default.removeObserver(observer)
                }
                statusObserver = matching.observeStatusChanges { [weak self] newStatus in
                    self?.applyNEVPNStatus(newStatus)
                }
                applyNEVPNStatus(matching.connectionStatus)
                lastRefreshError = nil
                configurationSummary = "Profile loaded (\(matching.localizedDescription ?? "Multiflow"))"
                statusDetail = "VPN configuration loaded (\(matching.localizedDescription ?? "Multiflow"))"
            } else {
                clearActiveHandle()
                status = .notConfigured
                lastRefreshError = nil
                configurationSummary = "Not installed (standby; routing disabled)"
                statusDetail = "No VPN profile installed yet (foundation mode; routing disabled)"
            }
        } catch {
            clearActiveHandle()
            status = .provisioningBlocked(error.localizedDescription)
            lastRefreshError = error.localizedDescription
            refreshFailureCount += 1
            configurationSummary = "Provisioning blocked (standby; routing disabled)"
            statusDetail = "NetworkExtension unavailable under current signing: \(error.localizedDescription)"
        }
    }

    public func stopIfActive() {
        safeDisconnect()
    }

    public func requestTunnelStart() {
        guard let activeHandle else {
            status = .notConfigured
            statusDetail = "Cannot start tunnel: no VPN profile installed"
            return
        }
        do {
            try activeHandle.startTunnel()
            statusDetail = "Tunnel start requested"
        } catch {
            lastRefreshError = error.localizedDescription
            refreshFailureCount += 1
            status = .provisioningBlocked(error.localizedDescription)
            statusDetail = "Tunnel start failed: \(error.localizedDescription)"
        }
    }

    public func safeDisconnect() {
        guard let activeHandle else { return }
        activeHandle.stopTunnel()
        statusDetail = "Disconnect requested safely"
    }

    /// Privacy-preserving diagnostic summary excluding secrets, keys, and endpoint IPs.
    public func diagnosticSummary() -> String {
        "status=\(status.label), config=\(configurationSummary), failures=\(refreshFailureCount), retries=\(retryCount)"
    }

    private func clearActiveHandle() {
        activeHandle = nil
        if let observer = statusObserver {
            NotificationCenter.default.removeObserver(observer)
            statusObserver = nil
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
