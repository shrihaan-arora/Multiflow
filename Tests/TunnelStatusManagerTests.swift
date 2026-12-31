import XCTest
import NetworkExtension
@testable import Multiflow

@MainActor
private final class MockTunnelConfigurationHandle: TunnelConfigurationHandling {
    let providerBundleIdentifier: String?
    let localizedDescription: String?
    var connectionStatus: NEVPNStatus
    private var statusHandler: (@MainActor (NEVPNStatus) -> Void)?
    private(set) var stopCallCount: Int = 0

    init(
        providerBundleIdentifier: String? = TunnelStatusManager.extensionBundleIdentifier,
        localizedDescription: String? = "Multiflow Tunnel",
        connectionStatus: NEVPNStatus = .disconnected
    ) {
        self.providerBundleIdentifier = providerBundleIdentifier
        self.localizedDescription = localizedDescription
        self.connectionStatus = connectionStatus
    }

    func observeStatusChanges(handler: @escaping @MainActor (NEVPNStatus) -> Void) -> NSObjectProtocol? {
        statusHandler = handler
        return nil
    }

    func emitStatusChange(_ newStatus: NEVPNStatus) {
        connectionStatus = newStatus
        statusHandler?(newStatus)
    }

    func startTunnel() throws {}

    func stopTunnel() {
        stopCallCount += 1
    }
}

@MainActor
final class TunnelStatusManagerTests: XCTestCase {
    func testMissingEntitlementErrorSetsProvisioningBlocked() async {
        struct EntitlementError: LocalizedError {
            var errorDescription: String? { "Missing com.apple.developer.networking.networkextension entitlement" }
        }

        let manager = TunnelStatusManager {
            throw EntitlementError()
        }

        await manager.refreshStatus()

        XCTAssertEqual(
            manager.status,
            .provisioningBlocked("Missing com.apple.developer.networking.networkextension entitlement")
        )
        XCTAssertEqual(manager.status.label, "Provisioning Required")
        XCTAssertTrue(manager.statusDetail.contains("NetworkExtension unavailable under current signing"))
        XCTAssertFalse(manager.isRefreshing)
    }

    func testUnavailableOrNonMatchingConfigurationSetsNotConfigured() async {
        let unrelated = MockTunnelConfigurationHandle(
            providerBundleIdentifier: "com.example.other-vpn",
            localizedDescription: "Other VPN",
            connectionStatus: .connected
        )
        let manager = TunnelStatusManager {
            [unrelated]
        }

        await manager.refreshStatus()

        XCTAssertEqual(manager.status, .notConfigured)
        XCTAssertEqual(manager.status.label, "Not Configured")
        XCTAssertTrue(manager.statusDetail.contains("No VPN profile installed yet"))
    }

    func testMatchingConfigurationTransitionsAndStopForwarding() async {
        let handle = MockTunnelConfigurationHandle(
            providerBundleIdentifier: TunnelStatusManager.extensionBundleIdentifier,
            localizedDescription: "Multiflow Bonded Tunnel",
            connectionStatus: .disconnected
        )
        let manager = TunnelStatusManager {
            [handle]
        }

        await manager.refreshStatus()
        XCTAssertEqual(manager.status, .disconnected)
        XCTAssertTrue(manager.statusDetail.contains("Multiflow Bonded Tunnel"))

        handle.emitStatusChange(.connecting)
        XCTAssertEqual(manager.status, .connecting)

        handle.emitStatusChange(.connected)
        XCTAssertEqual(manager.status, .connected)

        handle.emitStatusChange(.reasserting)
        XCTAssertEqual(manager.status, .reasserting)

        handle.emitStatusChange(.disconnecting)
        XCTAssertEqual(manager.status, .disconnecting)

        handle.emitStatusChange(.invalid)
        XCTAssertEqual(manager.status, .notConfigured)

        manager.stopIfActive()
        XCTAssertEqual(handle.stopCallCount, 1)
    }
}
