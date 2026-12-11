import XCTest
import CryptoKit
import NetworkExtension
import MultiflowCore
import MultiflowTransport
@testable import Multiflow

final class TunnelNetworkSettingsAndAddressTests: XCTestCase {

    // MARK: - Phase 1: InnerAddressAssignment & Ownership

    func testLocalhostLabAssignmentValidationAndPacketOwnership() throws {
        let assignment = try InnerAddressAssignment.localhostLab(sessionId: 42)
        XCTAssertEqual(assignment.sessionId, 42)
        XCTAssertEqual(assignment.ipv4Address, "10.77.0.2")
        XCTAssertEqual(assignment.ipv4PrefixLength, 32)
        XCTAssertEqual(assignment.ipv6Address, "fd77::2")
        XCTAssertEqual(assignment.ipv6PrefixLength, 128)

        let validator = PacketValidator()
        let validIPv4 = try validator.validate(Self.sampleIPv4Packet(src: [10, 77, 0, 2], dst: [10, 77, 0, 1], payload: Data("ok".utf8)))
        XCTAssertNoThrow(try assignment.validateOutboundSource(of: validIPv4))

        let spoofedIPv4 = try validator.validate(Self.sampleIPv4Packet(src: [10, 77, 0, 99], dst: [10, 77, 0, 1], payload: Data("bad".utf8)))
        XCTAssertThrowsError(try assignment.validateOutboundSource(of: spoofedIPv4)) { error in
            XCTAssertEqual(error as? TunnelAddressConfigError, .unauthorizedSourceAddress(family: .ipv4))
        }

        let validInboundIPv4 = try validator.validate(Self.sampleIPv4Packet(src: [10, 77, 0, 1], dst: [10, 77, 0, 2], payload: Data("r2c".utf8)))
        XCTAssertNoThrow(try assignment.validateInboundDestination(of: validInboundIPv4))

        let wrongDestIPv4 = try validator.validate(Self.sampleIPv4Packet(src: [10, 77, 0, 1], dst: [10, 77, 0, 3], payload: Data("r2c".utf8)))
        XCTAssertThrowsError(try assignment.validateInboundDestination(of: wrongDestIPv4)) { error in
            XCTAssertEqual(error as? TunnelAddressConfigError, .unauthorizedDestinationAddress(family: .ipv4))
        }

        let validIPv6 = try validator.validate(Self.sampleIPv6Packet(
            src: [0xFD, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            dst: [0xFD, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            payload: Data("v6".utf8)
        ))
        XCTAssertNoThrow(try assignment.validateOutboundSource(of: validIPv6))
    }

    func testInvalidInnerAddressConfigurationsRejected() {
        XCTAssertThrowsError(try InnerAddressAssignment(sessionId: 0, ipv4Address: "10.77.0.2")) { error in
            XCTAssertEqual(error as? TunnelAddressConfigError, .invalidSessionId)
        }
        XCTAssertThrowsError(try InnerAddressAssignment(sessionId: 1)) { error in
            XCTAssertEqual(error as? TunnelAddressConfigError, .missingAddresses)
        }
        XCTAssertThrowsError(try InnerAddressAssignment(sessionId: 1, ipv4Address: "10.77.0.2", ipv4PrefixLength: 24)) { error in
            XCTAssertEqual(error as? TunnelAddressConfigError, .invalidPrefixLength(expected: 32, actual: 24))
        }
        XCTAssertThrowsError(try InnerAddressAssignment(sessionId: 1, ipv6Address: "fd77::2", ipv6PrefixLength: 64)) { error in
            XCTAssertEqual(error as? TunnelAddressConfigError, .invalidPrefixLength(expected: 128, actual: 64))
        }
        XCTAssertThrowsError(try InnerAddressAssignment(sessionId: 1, ipv4Address: "127.0.0.1"))
        XCTAssertThrowsError(try InnerAddressAssignment(sessionId: 1, ipv4Address: "0.0.0.0"))
        XCTAssertThrowsError(try InnerAddressAssignment(sessionId: 1, ipv4Address: "224.0.0.1"))
        XCTAssertThrowsError(try InnerAddressAssignment(sessionId: 1, ipv6Address: "::1"))
        XCTAssertThrowsError(try InnerAddressAssignment(sessionId: 1, ipv6Address: "fe80::1"))
        XCTAssertThrowsError(try InnerAddressAssignment(sessionId: 1, ipv4Address: "not-an-ip"))
    }

    func testAdapterEnforcesSessionBoundAddressOwnershipRevocationAndReconnect() async throws {
        let sender = MockSender()
        let key1 = SymmetricKey(size: .bits256)
        let cipher1 = FrameCipherContext(key: key1, nonceSalt: Data([1, 2, 3, 4]))
        let adapter = MultiflowPacketTransportAdapter(
            sender: sender,
            r2cSessionId: 101,
            r2cCipher: cipher1,
            requireInnerAddressOwnership: true
        )

        let validator = PacketValidator()
        let packet = try validator.validate(Self.sampleIPv4Packet(src: [10, 77, 0, 2], dst: [10, 77, 0, 1], payload: Data("ping".utf8)))

        // Fails closed before address assignment.
        do {
            try await adapter.sendPacket(packet)
            XCTFail("Expected noActiveAddressAssignment")
        } catch let error as TunnelAddressConfigError {
            XCTAssertEqual(error, .noActiveAddressAssignment)
        }

        // Mismatched session assignment rejected.
        let wrongSessionAssignment = try InnerAddressAssignment.localhostLab(sessionId: 999)
        await assertThrowsAsync {
            try await adapter.assignInnerAddresses(wrongSessionAssignment)
        }

        // Valid session assignment allows authorized packet.
        try await adapter.assignInnerAddresses(try InnerAddressAssignment.localhostLab(sessionId: 101))
        try await adapter.sendPacket(packet)
        let sentCount = await sender.sentPayloadsCount()
        XCTAssertEqual(sentCount, 1)

        // Spoofed source IP rejected.
        let spoofed = try validator.validate(Self.sampleIPv4Packet(src: [10, 77, 0, 88], dst: [10, 77, 0, 1], payload: Data("bad".utf8)))
        await assertThrowsAsync {
            try await adapter.sendPacket(spoofed)
        }

        // Session replacement clears old session's address ownership.
        let cipher2 = FrameCipherContext(key: SymmetricKey(size: .bits256), nonceSalt: Data([5, 6, 7, 8]))
        await adapter.configureInboundSecurity(sessionId: 202, cipher: cipher2)
        let activeAfterSwitch = await adapter.activeInnerAddresses()
        XCTAssertNil(activeAfterSwitch)

        // Re-assign for session 202 and verify R2C replay window was reset (seq 1 accepted).
        try await adapter.assignInnerAddresses(try InnerAddressAssignment.localhostLab(sessionId: 202))
        let r2cPayload = Self.sampleIPv4Packet(src: [10, 77, 0, 1], dst: [10, 77, 0, 2], payload: Data("pong".utf8))
        let r2cWire = try FrameEncoder.encode(
            frameType: .data,
            flags: .encrypted,
            sessionId: 202,
            pathId: 1,
            packetSequence: 1,
            streamSequence: 1,
            messageId: 1,
            payload: r2cPayload,
            cipher: cipher2
        )
        try await adapter.ingestR2CDatagram(r2cWire, receivedPathId: 1)
        let received = try await adapter.receivePacket()
        XCTAssertEqual(received, r2cPayload)

        // Revoking session clears address ownership and inbound cipher.
        await adapter.revokeSession(202)
        let activeAfterRevoke = await adapter.activeInnerAddresses()
        XCTAssertNil(activeAfterRevoke)
        await assertThrowsAsync {
            try await adapter.sendPacket(packet)
        }
        await adapter.close()
    }

    // MARK: - Phase 2: NEPacketTunnelNetworkSettings Builder

    func testFullTunnelSettingsBuilderProducesLoopSafeSettings() throws {
        let assignment = try InnerAddressAssignment.localhostLab(sessionId: 77)
        let config = TunnelNetworkSettingsConfiguration(
            tunnelRemoteAddress: "198.51.100.10",
            relayEndpointIP: "198.51.100.10",
            addressAssignment: assignment,
            routingPolicy: .fullTunnel(allowLinkLocalDiscovery: false),
            mtu: 1280,
            dnsServers: ["1.1.1.1", "2606:4700:4700::1111"]
        )
        let settings = try TunnelNetworkSettingsBuilder().build(from: config)
        XCTAssertEqual(settings.mtu?.intValue, 1280)
        XCTAssertEqual(settings.ipv4Settings?.addresses, ["10.77.0.2"])
        XCTAssertEqual(settings.ipv4Settings?.subnetMasks, ["255.255.255.255"])
        XCTAssertEqual(settings.ipv4Settings?.includedRoutes?.count, 1)
        XCTAssertEqual(settings.ipv4Settings?.excludedRoutes?.map(\.destinationAddress), ["198.51.100.10"])
        XCTAssertEqual(settings.ipv6Settings?.addresses, ["fd77::2"])
        XCTAssertEqual(settings.ipv6Settings?.networkPrefixLengths, [128])
        XCTAssertEqual(settings.dnsSettings?.servers, ["1.1.1.1", "2606:4700:4700::1111"])
        XCTAssertEqual(settings.dnsSettings?.matchDomains, [""])
    }

    func testSplitTunnelAndLoopPreventionValidation() throws {
        let assignment = try InnerAddressAssignment.localhostLab(sessionId: 78)
        let builder = TunnelNetworkSettingsBuilder()

        // Relay IP conflicting with inner tunnel IP must be rejected.
        let loopConfig = TunnelNetworkSettingsConfiguration(
            tunnelRemoteAddress: "10.77.0.2",
            relayEndpointIP: "10.77.0.2",
            addressAssignment: assignment
        )
        XCTAssertThrowsError(try builder.build(from: loopConfig)) { error in
            XCTAssertEqual(error as? TunnelNetworkSettingsError, .relayEndpointConflictsWithInnerAddress("10.77.0.2"))
        }

        // Empty split-tunnel routes must be rejected.
        let emptySplit = TunnelNetworkSettingsConfiguration(
            tunnelRemoteAddress: "198.51.100.10",
            relayEndpointIP: "198.51.100.10",
            addressAssignment: assignment,
            routingPolicy: .splitTunnel(ipv4Routes: [], ipv6Routes: [])
        )
        XCTAssertThrowsError(try builder.build(from: emptySplit)) { error in
            XCTAssertEqual(error as? TunnelNetworkSettingsError, .emptySplitTunnelRoutes)
        }

        // Valid split-tunnel routes preserve relay exclusion.
        let splitConfig = TunnelNetworkSettingsConfiguration(
            tunnelRemoteAddress: "198.51.100.10",
            relayEndpointIP: "198.51.100.10",
            addressAssignment: assignment,
            routingPolicy: .splitTunnel(
                ipv4Routes: [.init(address: "10.77.0.0", subnetMask: "255.255.255.0")],
                ipv6Routes: [.init(address: "fd77::", prefixLength: 64)]
            )
        )
        let splitSettings = try builder.build(from: splitConfig)
        XCTAssertEqual(splitSettings.ipv4Settings?.includedRoutes?.map(\.destinationAddress), ["10.77.0.0"])
        XCTAssertEqual(splitSettings.ipv6Settings?.includedRoutes?.map(\.destinationAddress), ["fd77::"])
        XCTAssertEqual(splitSettings.ipv4Settings?.excludedRoutes?.map(\.destinationAddress), ["198.51.100.10"])
    }

    // MARK: - Phase 5: Host TunnelStatusManager Diagnostics & Failure Reporting

    @MainActor
    func testTunnelStatusManagerTracksFailureCountsRetriesAndSafeDisconnect() async {
        struct MockError: LocalizedError {
            var errorDescription: String? { "Missing entitlement" }
        }
        var shouldFail = true
        let manager = TunnelStatusManager {
            if shouldFail { throw MockError() }
            return []
        }

        await manager.refreshStatus()
        XCTAssertEqual(manager.refreshFailureCount, 1)
        XCTAssertEqual(manager.retryCount, 0)
        XCTAssertFalse(manager.isTunnelActive)
        XCTAssertTrue(manager.diagnosticSummary().contains("failures=1"))

        shouldFail = false
        await manager.refreshStatus()
        XCTAssertEqual(manager.retryCount, 1)
        XCTAssertEqual(manager.status, .notConfigured)
        XCTAssertNil(manager.lastRefreshError)
        XCTAssertFalse(manager.isTunnelActive)
    }

    func testRevokeSessionDrainsQueuedInboundPackets() async throws {
        let sender = MockSender()
        let cipher = FrameCipherContext(key: SymmetricKey(size: .bits256), nonceSalt: Data([1, 2, 3, 4]))
        let adapter = MultiflowPacketTransportAdapter(
            sender: sender,
            r2cSessionId: 505,
            r2cCipher: cipher,
            requireInnerAddressOwnership: true
        )
        try await adapter.assignInnerAddresses(try InnerAddressAssignment.localhostLab(sessionId: 505))
        let payload = Self.sampleIPv4Packet(src: [10, 77, 0, 1], dst: [10, 77, 0, 2], payload: Data("queued".utf8))
        let wire = try FrameEncoder.encode(
            frameType: .data,
            flags: .encrypted,
            sessionId: 505,
            pathId: 1,
            packetSequence: 1,
            streamSequence: 1,
            messageId: 1,
            payload: payload,
            cipher: cipher
        )
        try await adapter.ingestR2CDatagram(wire, receivedPathId: 1)

        // Revoke before receivePacket() is called: queued stale packet must be drained.
        await adapter.revokeSession(505)

        do {
            try await withThrowingTaskGroup(of: Data.self) { group in
                group.addTask { try await adapter.receivePacket() }
                group.addTask {
                    try await Task.sleep(nanoseconds: 100_000_000)
                    throw CancellationError()
                }
                _ = try await group.next()
                group.cancelAll()
            }
            XCTFail("Expected stale queued packet to be drained on revocation")
        } catch is CancellationError {
            // Expected
        }
        await adapter.close()
    }

    func testFullTunnelRequiresDNSServersAndValidRemoteAddress() throws {
        let assignment = try InnerAddressAssignment.localhostLab(sessionId: 88)
        let builder = TunnelNetworkSettingsBuilder()

        let badRemote = TunnelNetworkSettingsConfiguration(
            tunnelRemoteAddress: "not-an-ip",
            relayEndpointIP: "198.51.100.10",
            addressAssignment: assignment
        )
        XCTAssertThrowsError(try builder.build(from: badRemote)) { error in
            XCTAssertEqual(error as? TunnelNetworkSettingsError, .invalidTunnelRemoteAddress("not-an-ip"))
        }

        let noDNS = TunnelNetworkSettingsConfiguration(
            tunnelRemoteAddress: "198.51.100.10",
            relayEndpointIP: "198.51.100.10",
            addressAssignment: assignment,
            routingPolicy: .fullTunnel(allowLinkLocalDiscovery: false),
            dnsServers: []
        )
        XCTAssertThrowsError(try builder.build(from: noDNS)) { error in
            XCTAssertEqual(error as? TunnelNetworkSettingsError, .missingDNSServersForFullTunnel)
        }
    }

    @MainActor
    func testTunnelStatusManagerConnectingAndReassertingAreNotReportedAsEstablished() async {
        final class MockConfigHandle: TunnelConfigurationHandling {
            let providerBundleIdentifier: String? = TunnelStatusManager.extensionBundleIdentifier
            let localizedDescription: String? = "Multiflow"
            var connectionStatus: NEVPNStatus = .connecting
            var observerHandler: (@MainActor (NEVPNStatus) -> Void)?
            var stopCalled = false
            var startCalled = false
            var startError: Error?

            func observeStatusChanges(handler: @escaping @MainActor (NEVPNStatus) -> Void) -> NSObjectProtocol? {
                observerHandler = handler
                return nil
            }
            func startTunnel() throws {
                startCalled = true
                if let startError { throw startError }
            }
            func stopTunnel() { stopCalled = true }
        }

        let handle = MockConfigHandle()
        let manager = TunnelStatusManager { [handle] }
        await manager.refreshStatus()
        XCTAssertEqual(manager.status, .connecting)
        XCTAssertFalse(manager.isTunnelActive, ".connecting must not be reported as established")
        XCTAssertTrue(manager.canDisconnectTunnel)

        handle.observerHandler?(.reasserting)
        XCTAssertEqual(manager.status, .reasserting)
        XCTAssertFalse(manager.isTunnelActive, ".reasserting must not be reported as established")
        XCTAssertTrue(manager.canDisconnectTunnel)

        handle.observerHandler?(.connected)
        XCTAssertEqual(manager.status, .connected)
        XCTAssertTrue(manager.isTunnelActive)
        XCTAssertTrue(manager.canDisconnectTunnel)

        // Testable start/failure handling without activating live VPN
        manager.requestTunnelStart()
        XCTAssertTrue(handle.startCalled)

        struct StartBlockedError: LocalizedError {
            var errorDescription: String? { "Missing VPN entitlement" }
        }
        handle.startError = StartBlockedError()
        manager.requestTunnelStart()
        XCTAssertEqual(manager.status, .provisioningBlocked("Missing VPN entitlement"))
        XCTAssertEqual(manager.refreshFailureCount, 1)
    }

    // MARK: - Helpers

    private func assertThrowsAsync(_ operation: () async throws -> Void) async {
        do {
            try await operation()
            XCTFail("Expected operation to throw")
        } catch {}
    }

    private static func sampleIPv4Packet(src: [UInt8], dst: [UInt8], payload: Data) -> Data {
        let total = 20 + payload.count
        var bytes = [UInt8](repeating: 0, count: total)
        bytes[0] = 0x45
        bytes[2] = UInt8((total >> 8) & 0xFF)
        bytes[3] = UInt8(total & 0xFF)
        bytes[8] = 64
        bytes[9] = 17
        bytes.replaceSubrange(12..<16, with: src)
        bytes.replaceSubrange(16..<20, with: dst)
        bytes.replaceSubrange(20..<total, with: payload)
        return Data(bytes)
    }

    private static func sampleIPv6Packet(src: [UInt8], dst: [UInt8], payload: Data) -> Data {
        var bytes = [UInt8](repeating: 0, count: 40 + payload.count)
        bytes[0] = 0x60
        bytes[4] = UInt8((payload.count >> 8) & 0xFF)
        bytes[5] = UInt8(payload.count & 0xFF)
        bytes[6] = 17
        bytes[7] = 64
        bytes.replaceSubrange(8..<24, with: src)
        bytes.replaceSubrange(24..<40, with: dst)
        bytes.replaceSubrange(40..<(40 + payload.count), with: payload)
        return Data(bytes)
    }
}

private actor MockSender: OutboundTransportSending {
    private var sent: [Data] = []
    func ensureActiveSession() async throws {}
    func sendSingleMessage(_ payload: Data) async throws { sent.append(payload) }
    func closeSession() async {}
    func sentPayloadsCount() -> Int { sent.count }
}
