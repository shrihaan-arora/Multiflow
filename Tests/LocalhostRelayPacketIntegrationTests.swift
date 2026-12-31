import XCTest
import CryptoKit
import MultiflowTransport

/// True cross-language Swift ↔ Rust UDP interoperability tests against Codex's `localhost_packet_lab`:
/// Swift `MultiflowPacketTransportAdapter` → `TransportClient` → `InterfacePinnedUDPPath` (`lo0`)
/// → encrypted ChaCha20-Poly1305 UDP → real Rust `multiflow-relay` (`localhost_packet_lab` echo)
/// → encrypted R2C DATA → Swift AEAD/Replay/Reassembly/IP validation → Swift encrypted 36-byte ACK → Rust.
///
/// Live VPN activation, Linux TUN, NAT, and system routes remain disabled.
final class LocalhostRelayPacketIntegrationTests: XCTestCase {
    func testRealSwiftRustIPv4AndIPv6RoundTripAndAckAcceptance() async throws {
        let harness = try await StartedRustLab.launch()
        defer { harness.stop() }

        let config = TransportConfiguration(
            mode: .remoteRelayUDP,
            schedulingMode: .latencyWeightedAggregate,
            maxPayloadPerFrame: 1280,
            relayIdentityPublicKey: harness.pinnedPub,
            requireRelayAuthentication: true,
            preSharedKey: harness.pskData,
            allowMeteredPaths: false
        )
        let client = TransportClient(configuration: config, origin: .remoteRelayInterfacePinned, relay: nil)
        let udpPath = InterfacePinnedUDPPath(
            pathId: 1,
            label: "Loopback Lab",
            interfaceName: "lo0",
            isMetered: false,
            relayHost: "127.0.0.1",
            relayPort: harness.port
        )
        try await udpPath.connect(timeoutSeconds: 3.0)
        await client.registerPath(udpPath)

        let adapter = MultiflowPacketTransportAdapter(
            transportClient: client,
            consentPolicy: TransportPathConsentPolicy(allowWiFi: true, allowMeteredUSB: false)
        )

        let validator = PacketValidator(maxPacketBytes: 1280)

        // 1. Real IPv4 round-trip (10.77.0.2 -> 198.51.100.10, echoed as 198.51.100.10 -> 10.77.0.2)
        let srcV4: [UInt8] = [10, 77, 0, 2]
        let dstV4: [UInt8] = [198, 51, 100, 10]
        let v4Packet = try validator.validate(
            Self.sampleIPv4Packet(src: srcV4, dst: dstV4, payload: Data("v4-echo-test".utf8))
        )
        try await adapter.sendPacket(v4Packet)

        let rxV4 = try await Self.receiveWithTimeout(adapter: adapter, timeoutSeconds: 3.0)
        let validatedRxV4 = try validator.validate(rxV4)
        XCTAssertEqual(validatedRxV4.family, .ipv4)
        XCTAssertEqual(Array(rxV4[12..<16]), dstV4, "Echoed IPv4 source must be swapped destination")
        XCTAssertEqual(Array(rxV4[16..<20]), srcV4, "Echoed IPv4 destination must be assigned client IPv4")

        // 2. Real IPv6 round-trip (fd77::2 -> 2001:db8::10, echoed as 2001:db8::10 -> fd77::2)
        let srcV6: [UInt8] = [0xfd, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        let dstV6: [UInt8] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10]
        let v6Packet = try validator.validate(
            Self.sampleIPv6Packet(src: srcV6, dst: dstV6, payload: Data("v6-echo-test".utf8))
        )
        try await adapter.sendPacket(v6Packet)

        let rxV6 = try await Self.receiveWithTimeout(adapter: adapter, timeoutSeconds: 3.0)
        let validatedRxV6 = try validator.validate(rxV6)
        XCTAssertEqual(validatedRxV6.family, .ipv6)
        XCTAssertEqual(Array(rxV6[8..<24]), dstV6, "Echoed IPv6 source must be swapped destination")
        XCTAssertEqual(Array(rxV6[24..<40]), srcV6, "Echoed IPv6 destination must be assigned client IPv6")

        let metrics = await adapter.metricsSnapshot()
        XCTAssertEqual(metrics.outboundSent, 2)
        XCTAssertEqual(metrics.inboundDelivered, 2)
        XCTAssertEqual(metrics.inboundAcksSent, 2)
        XCTAssertEqual(metrics.inboundAckFailures, 0)
        XCTAssertEqual(metrics.inboundAuthFailures, 0)
        XCTAssertEqual(metrics.inboundReplayRejected, 0)

        await adapter.close()
        // Allow Rust relay to process closeSession and emit final metrics/logs without errors
        try await Task.sleep(nanoseconds: 100_000_000)
        let logs = harness.collectStdoutLogs()
        XCTAssertFalse(logs.contains("ack_reject"), "Rust relay must accept Swift's authenticated R2C ACKs: \(logs)")
    }

    func testIncorrectPSKInvalidInnerSourceAndReconnectAgainstRealRustLab() async throws {
        let harness = try await StartedRustLab.launch()
        defer { harness.stop() }

        // 1. Incorrect PSK must fail authentication against real Rust relay
        let wrongPSK = Data(repeating: 0xAA, count: 32)
        let badConfig = TransportConfiguration(
            mode: .remoteRelayUDP,
            maxPayloadPerFrame: 1280,
            relayIdentityPublicKey: harness.pinnedPub,
            requireRelayAuthentication: true,
            preSharedKey: wrongPSK,
            allowMeteredPaths: false
        )
        let badClient = TransportClient(configuration: badConfig, origin: .remoteRelayInterfacePinned, relay: nil)
        let badPath = InterfacePinnedUDPPath(
            pathId: 1,
            label: "Bad PSK Path",
            interfaceName: "lo0",
            isMetered: false,
            relayHost: "127.0.0.1",
            relayPort: harness.port
        )
        try await badPath.connect(timeoutSeconds: 3.0)
        await badClient.registerPath(badPath)
        do {
            _ = try await badClient.establishSession()
            XCTFail("Expected authentication failure with wrong PSK")
        } catch {
            // expected
        }
        await badClient.closeSession()

        // 2. Spoofed inner IPv4 source (10.77.0.99 != 10.77.0.2) must be dropped by Rust lab (no R2C echo)
        let goodConfig = TransportConfiguration(
            mode: .remoteRelayUDP,
            maxPayloadPerFrame: 1280,
            relayIdentityPublicKey: harness.pinnedPub,
            requireRelayAuthentication: true,
            preSharedKey: harness.pskData,
            allowMeteredPaths: false
        )
        let client1 = TransportClient(configuration: goodConfig, origin: .remoteRelayInterfacePinned, relay: nil)
        let path1 = InterfacePinnedUDPPath(
            pathId: 1,
            label: "Session 1",
            interfaceName: "lo0",
            isMetered: false,
            relayHost: "127.0.0.1",
            relayPort: harness.port
        )
        try await path1.connect(timeoutSeconds: 3.0)
        await client1.registerPath(path1)
        let adapter1 = MultiflowPacketTransportAdapter(transportClient: client1)

        let validator = PacketValidator(maxPacketBytes: 1280)
        let spoofedV4 = try validator.validate(
            Self.sampleIPv4Packet(src: [10, 77, 0, 99], dst: [198, 51, 100, 10], payload: Data("spoof".utf8))
        )
        try await adapter1.sendPacket(spoofedV4)

        do {
            _ = try await Self.receiveWithTimeout(adapter: adapter1, timeoutSeconds: 0.35)
            XCTFail("Spoofed inner source IP must not be echoed by Rust lab")
        } catch is CancellationError {
            // Expected timeout cancellation when Rust drops spoofed source
        }

        // Disconnect session 1 -> Rust releases address ownership (10.77.0.2)
        await adapter1.close()
        try await Task.sleep(nanoseconds: 100_000_000)

        // 3. Reconnect fresh session 2 and prove clean IPv4 round-trip succeeds
        let client2 = TransportClient(configuration: goodConfig, origin: .remoteRelayInterfacePinned, relay: nil)
        let path2 = InterfacePinnedUDPPath(
            pathId: 1,
            label: "Session 2",
            interfaceName: "lo0",
            isMetered: false,
            relayHost: "127.0.0.1",
            relayPort: harness.port
        )
        try await path2.connect(timeoutSeconds: 3.0)
        await client2.registerPath(path2)
        let adapter2 = MultiflowPacketTransportAdapter(transportClient: client2)

        let validV4 = try validator.validate(
            Self.sampleIPv4Packet(src: [10, 77, 0, 2], dst: [198, 51, 100, 10], payload: Data("reconnect".utf8))
        )
        try await adapter2.sendPacket(validV4)
        let rxReconnect = try await Self.receiveWithTimeout(adapter: adapter2, timeoutSeconds: 3.0)
        XCTAssertEqual(Array(rxReconnect[16..<20]), [10, 77, 0, 2])
        await adapter2.close()
    }

    func testMockTunWorkerIPv4AndIPv6RoundTripAndAckAcceptance() async throws {
        let harness = try await StartedRustLab.launch(mockTunWorker: true)
        defer { harness.stop() }

        let config = TransportConfiguration(
            mode: .remoteRelayUDP,
            schedulingMode: .latencyWeightedAggregate,
            maxPayloadPerFrame: 1280,
            relayIdentityPublicKey: harness.pinnedPub,
            requireRelayAuthentication: true,
            preSharedKey: harness.pskData,
            allowMeteredPaths: false
        )
        let client = TransportClient(configuration: config, origin: .remoteRelayInterfacePinned, relay: nil)
        let udpPath = InterfacePinnedUDPPath(
            pathId: 1,
            label: "Loopback Mock-TUN Lab",
            interfaceName: "lo0",
            isMetered: false,
            relayHost: "127.0.0.1",
            relayPort: harness.port
        )
        try await udpPath.connect(timeoutSeconds: 3.0)
        await client.registerPath(udpPath)

        let adapter = MultiflowPacketTransportAdapter(
            transportClient: client,
            consentPolicy: TransportPathConsentPolicy(allowWiFi: true, allowMeteredUSB: false)
        )
        let sessionId = try await client.establishSession()
        await adapter.attachLiveSession()
        try await adapter.assignInnerAddresses(try InnerAddressAssignment.localhostLab(sessionId: sessionId))

        let validator = PacketValidator(maxPacketBytes: 1280)

        // 1. IPv4 Swift -> Rust -> ChannelTun mock worker -> Rust -> Swift
        let srcV4: [UInt8] = [10, 77, 0, 2]
        let dstV4: [UInt8] = [198, 51, 100, 20]
        let v4Packet = try validator.validate(
            Self.sampleIPv4Packet(src: srcV4, dst: dstV4, payload: Data("mock-tun-v4".utf8))
        )
        try await adapter.sendPacket(v4Packet)

        let rxV4 = try await Self.receiveWithTimeout(adapter: adapter, timeoutSeconds: 3.0)
        let validatedRxV4 = try validator.validate(rxV4)
        XCTAssertEqual(validatedRxV4.family, .ipv4)
        XCTAssertEqual(Array(rxV4[12..<16]), dstV4)
        XCTAssertEqual(Array(rxV4[16..<20]), srcV4)

        // 2. IPv6 Swift -> Rust -> ChannelTun mock worker -> Rust -> Swift
        let srcV6: [UInt8] = [0xfd, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        let dstV6: [UInt8] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20]
        let v6Packet = try validator.validate(
            Self.sampleIPv6Packet(src: srcV6, dst: dstV6, payload: Data("mock-tun-v6".utf8))
        )
        try await adapter.sendPacket(v6Packet)

        let rxV6 = try await Self.receiveWithTimeout(adapter: adapter, timeoutSeconds: 3.0)
        let validatedRxV6 = try validator.validate(rxV6)
        XCTAssertEqual(validatedRxV6.family, .ipv6)
        XCTAssertEqual(Array(rxV6[8..<24]), dstV6)
        XCTAssertEqual(Array(rxV6[24..<40]), srcV6)

        let metrics = await adapter.metricsSnapshot()
        XCTAssertEqual(metrics.outboundSent, 2)
        XCTAssertEqual(metrics.inboundDelivered, 2)
        XCTAssertEqual(metrics.inboundAcksSent, 2)
        XCTAssertEqual(metrics.inboundAckFailures, 0)
        XCTAssertEqual(metrics.inboundAuthFailures, 0)
        XCTAssertEqual(metrics.inboundReplayRejected, 0)

        await adapter.close()
        try await Task.sleep(nanoseconds: 100_000_000)
        let logs = harness.collectStdoutLogs()
        XCTAssertFalse(logs.contains("ack_reject"), "Rust mock-TUN relay must accept Swift's authenticated R2C ACKs: \(logs)")
    }

    func testMockTunWorkerSecurityRevocationSpoofingReconnectAndCancellation() async throws {
        let harness = try await StartedRustLab.launch(mockTunWorker: true)
        defer { harness.stop() }

        // 1. Wrong PSK rejected by Rust relay
        let wrongConfig = TransportConfiguration(
            mode: .remoteRelayUDP,
            maxPayloadPerFrame: 1280,
            relayIdentityPublicKey: harness.pinnedPub,
            requireRelayAuthentication: true,
            preSharedKey: Data(repeating: 0x55, count: 32),
            allowMeteredPaths: false
        )
        let wrongClient = TransportClient(configuration: wrongConfig, origin: .remoteRelayInterfacePinned, relay: nil)
        let wrongPath = InterfacePinnedUDPPath(
            pathId: 1, label: "Wrong PSK", interfaceName: "lo0", isMetered: false,
            relayHost: "127.0.0.1", relayPort: harness.port
        )
        try await wrongPath.connect(timeoutSeconds: 3.0)
        await wrongClient.registerPath(wrongPath)
        do {
            _ = try await wrongClient.establishSession()
            XCTFail("Expected handshake failure with wrong PSK")
        } catch {}
        await wrongClient.closeSession()

        // 2. Valid session 1: test Swift & Rust spoofed-address rejection, replay, corruption, cancellation, revocation
        let goodConfig = TransportConfiguration(
            mode: .remoteRelayUDP,
            maxPayloadPerFrame: 1280,
            relayIdentityPublicKey: harness.pinnedPub,
            requireRelayAuthentication: true,
            preSharedKey: harness.pskData,
            allowMeteredPaths: false
        )
        let client1 = TransportClient(configuration: goodConfig, origin: .remoteRelayInterfacePinned, relay: nil)
        let path1 = InterfacePinnedUDPPath(
            pathId: 1, label: "Mock-TUN Session 1", interfaceName: "lo0", isMetered: false,
            relayHost: "127.0.0.1", relayPort: harness.port
        )
        try await path1.connect(timeoutSeconds: 3.0)
        await client1.registerPath(path1)

        let adapter1 = MultiflowPacketTransportAdapter(transportClient: client1)
        let validator = PacketValidator(maxPacketBytes: 1280)

        // 2a. Unassigned-ownership adapter sends spoofed IPv4 to Rust -> Rust mock-TUN drops it (no echo)
        let spoofedV4 = try validator.validate(
            Self.sampleIPv4Packet(src: [10, 77, 0, 99], dst: [198, 51, 100, 20], payload: Data("spoof-rust".utf8))
        )
        try await adapter1.sendPacket(spoofedV4)
        do {
            _ = try await Self.receiveWithTimeout(adapter: adapter1, timeoutSeconds: 0.35)
            XCTFail("Rust mock-TUN lab must drop spoofed inner source IP")
        } catch is CancellationError {}

        // 2b. Bind inner address ownership in Swift and verify Swift rejects spoofed source locally
        let ctx1 = await client1.activeSessionSecurityContext()
        let session1Id = try XCTUnwrap(ctx1?.sessionId)
        let r2cCipher1 = try XCTUnwrap(ctx1?.relayToClientCipher)
        try await adapter1.assignInnerAddresses(try InnerAddressAssignment.localhostLab(sessionId: session1Id))
        do {
            try await adapter1.sendPacket(spoofedV4)
            XCTFail("Swift adapter must reject spoofed source IP when inner address ownership is active")
        } catch let err as TunnelAddressConfigError {
            XCTAssertEqual(err, .unauthorizedSourceAddress(family: .ipv4))
        }

        // 2c. Replay & packet corruption rejection on real session cipher
        let validR2CPayload = Self.sampleIPv4Packet(src: [198, 51, 100, 20], dst: [10, 77, 0, 2], payload: Data("r2c-check".utf8))
        let forgedFrame = try FrameEncoder.encode(
            frameType: .data,
            flags: .encrypted,
            sessionId: session1Id,
            pathId: 1,
            packetSequence: 9001,
            streamSequence: 1,
            messageId: 9001,
            payload: validR2CPayload,
            cipher: r2cCipher1
        )
        try await adapter1.ingestR2CDatagram(forgedFrame, receivedPathId: 1)
        _ = try await Self.receiveWithTimeout(adapter: adapter1, timeoutSeconds: 1.0)

        // Replay same packetSequence -> rejected
        do {
            try await adapter1.ingestR2CDatagram(forgedFrame, receivedPathId: 1)
            XCTFail("Expected replay rejection")
        } catch let err as PacketTransportAdapterError {
            XCTAssertEqual(err, .replayedPacketSequence(9001))
        }

        // Corrupt ciphertext byte -> AEAD auth failure
        var corruptedFrame = forgedFrame
        corruptedFrame[corruptedFrame.count - 1] ^= 0xFF
        do {
            try await adapter1.ingestR2CDatagram(corruptedFrame, receivedPathId: 1)
            XCTFail("Expected AEAD failure on corrupted datagram")
        } catch let err as PacketTransportAdapterError {
            if case .authenticationFailed = err {} else {
                XCTFail("Unexpected error: \(err)")
            }
        }

        // 2d. Cancellation of receivePacket() waiter
        let receiveTask = Task {
            try await adapter1.receivePacket()
        }
        try await Task.sleep(nanoseconds: 50_000_000)
        receiveTask.cancel()
        do {
            _ = try await receiveTask.value
            XCTFail("Expected CancellationError")
        } catch is CancellationError {}

        // 2e. Revoke session -> stale queued/outbound packet fails closed
        await adapter1.revokeSession(session1Id)
        let validV4 = try validator.validate(
            Self.sampleIPv4Packet(src: [10, 77, 0, 2], dst: [198, 51, 100, 20], payload: Data("stale".utf8))
        )
        do {
            try await adapter1.sendPacket(validV4)
            XCTFail("Expected stale send after revocation to fail closed")
        } catch let err as TunnelAddressConfigError {
            XCTAssertEqual(err, .noActiveAddressAssignment)
        }

        await adapter1.close()
        try await Task.sleep(nanoseconds: 100_000_000)

        // 3. Reconnect fresh session 2 -> Rust mock-TUN accepts and echoes IPv4 cleanly
        let client2 = TransportClient(configuration: goodConfig, origin: .remoteRelayInterfacePinned, relay: nil)
        let path2 = InterfacePinnedUDPPath(
            pathId: 1, label: "Mock-TUN Session 2", interfaceName: "lo0", isMetered: false,
            relayHost: "127.0.0.1", relayPort: harness.port
        )
        try await path2.connect(timeoutSeconds: 3.0)
        await client2.registerPath(path2)
        let adapter2 = MultiflowPacketTransportAdapter(transportClient: client2)
        let session2Id = try await client2.establishSession()
        await adapter2.attachLiveSession()
        try await adapter2.assignInnerAddresses(try InnerAddressAssignment.localhostLab(sessionId: session2Id))

        let reconnectV4 = try validator.validate(
            Self.sampleIPv4Packet(src: [10, 77, 0, 2], dst: [198, 51, 100, 20], payload: Data("reconnect-ok".utf8))
        )
        try await adapter2.sendPacket(reconnectV4)
        let rx2 = try await Self.receiveWithTimeout(adapter: adapter2, timeoutSeconds: 3.0)
        XCTAssertEqual(Array(rx2[16..<20]), [10, 77, 0, 2])
        await adapter2.close()
    }

    func testLocalhostMockTunLatencyThroughputPathLossAndCancellationMeasurement() async throws {
        let harness = try await StartedRustLab.launch(mockTunWorker: true)
        defer { harness.stop() }

        let config = TransportConfiguration(
            mode: .remoteRelayUDP,
            schedulingMode: .latencyWeightedAggregate,
            maxPayloadPerFrame: 1280,
            relayIdentityPublicKey: harness.pinnedPub,
            requireRelayAuthentication: true,
            preSharedKey: harness.pskData,
            allowMeteredPaths: false
        )
        let client = TransportClient(configuration: config, origin: .remoteRelayInterfacePinned, relay: nil)
        let udpPath = InterfacePinnedUDPPath(
            pathId: 1,
            label: "Loopback Lab Benchmark",
            interfaceName: "lo0",
            isMetered: false,
            relayHost: "127.0.0.1",
            relayPort: harness.port
        )
        try await udpPath.connect(timeoutSeconds: 3.0)
        await client.registerPath(udpPath)

        let adapter = MultiflowPacketTransportAdapter(
            transportClient: client,
            consentPolicy: TransportPathConsentPolicy(allowWiFi: true, allowMeteredUSB: false)
        )
        let sessionId = try await client.establishSession()
        await adapter.attachLiveSession()
        try await adapter.assignInnerAddresses(try InnerAddressAssignment.localhostLab(sessionId: sessionId))

        let validator = PacketValidator(maxPacketBytes: 1280)
        let srcV4: [UInt8] = [10, 77, 0, 2]
        let dstV4: [UInt8] = [198, 51, 100, 30]
        let payloadBytes = Data(repeating: 0xAB, count: 1004) // 20B IPv4 + 1004B = 1024B packet
        let packet = try validator.validate(Self.sampleIPv4Packet(src: srcV4, dst: dstV4, payload: payloadBytes))

        let count = 50
        var rttMillis: [Double] = []
        rttMillis.reserveCapacity(count)

        let totalStart = ContinuousClock.now
        for _ in 0..<count {
            let t0 = ContinuousClock.now
            try await adapter.sendPacket(packet)
            let rx = try await Self.receiveWithTimeout(adapter: adapter, timeoutSeconds: 3.0)
            let elapsed = ContinuousClock.now - t0
            let ms = Double(elapsed.components.seconds) * 1000.0 + Double(elapsed.components.attoseconds) / 1e15
            rttMillis.append(ms)
            XCTAssertEqual(rx.count, 1024)
        }
        let totalElapsed = ContinuousClock.now - totalStart
        let totalSec = max(0.0001, Double(totalElapsed.components.seconds) + Double(totalElapsed.components.attoseconds) / 1e18)

        rttMillis.sort()
        let p50 = rttMillis[count / 2]
        let p95 = rttMillis[min(count - 1, Int(Double(count) * 0.95))]
        let p99 = rttMillis[min(count - 1, Int(Double(count) * 0.99))]
        let kbps = (Double(count * 1024 * 2) / 1024.0) / totalSec

        print(String(
            format: "[Sprint11 Localhost Lab Only - NOT bonded internet] packets=%d loss=0%% p50=%.2fms p95=%.2fms p99=%.2fms loopbackThroughput=%.1f KiB/s",
            count, p50, p95, p99, kbps
        ))

        let metrics = await adapter.metricsSnapshot()
        XCTAssertEqual(metrics.outboundSent, UInt64(count))
        XCTAssertEqual(metrics.inboundDelivered, UInt64(count))
        XCTAssertEqual(metrics.inboundAcksSent, UInt64(count))
        XCTAssertEqual(metrics.inboundAckFailures, 0)

        // Loss of all consented paths must fail closed (never silently fall back to un-tunneled traffic)
        await adapter.updateConsentPolicy(TransportPathConsentPolicy(allowWiFi: false, allowMeteredUSB: false))
        do {
            try await adapter.sendPacket(packet)
            XCTFail("Expected noConsentedPaths when all consented paths are lost")
        } catch let err as PacketTransportAdapterError {
            XCTAssertEqual(err, .noConsentedPaths)
        }

        // Measure cancellation latency of pending receivePacket()
        let cancelStart = ContinuousClock.now
        let pendingTask = Task { try await adapter.receivePacket() }
        try await Task.sleep(nanoseconds: 10_000_000)
        pendingTask.cancel()
        do {
            _ = try await pendingTask.value
            XCTFail("Expected CancellationError")
        } catch is CancellationError {}
        let cancelElapsed = ContinuousClock.now - cancelStart
        let cancelMs = Double(cancelElapsed.components.seconds) * 1000.0 + Double(cancelElapsed.components.attoseconds) / 1e15
        XCTAssertLessThan(cancelMs, 500.0)

        await adapter.close()
    }

    func testMeteredUSBConsentEnforcementAgainstRealRustLab() async throws {
        let harness = try await StartedRustLab.launch(mockTunWorker: true)
        defer { harness.stop() }

        let meteredConfig = TransportConfiguration(
            mode: .remoteRelayUDP,
            schedulingMode: .latencyWeightedAggregate,
            maxPayloadPerFrame: 1280,
            relayIdentityPublicKey: harness.pinnedPub,
            requireRelayAuthentication: true,
            preSharedKey: harness.pskData,
            allowMeteredPaths: true
        )
        let client = TransportClient(configuration: meteredConfig, origin: .remoteRelayInterfacePinned, relay: nil)
        let meteredPath = InterfacePinnedUDPPath(
            pathId: 1,
            label: "Simulated Metered USB",
            interfaceName: "lo0",
            isMetered: true,
            relayHost: "127.0.0.1",
            relayPort: harness.port
        )
        try await meteredPath.connect(timeoutSeconds: 3.0)
        await client.registerPath(meteredPath)

        // With allowMeteredUSB = false, a metered-only path must fail closed (noConsentedPaths).
        let adapter = MultiflowPacketTransportAdapter(
            transportClient: client,
            consentPolicy: TransportPathConsentPolicy(allowWiFi: true, allowMeteredUSB: false)
        )
        let validator = PacketValidator(maxPacketBytes: 1280)
        let packet = try validator.validate(
            Self.sampleIPv4Packet(src: [10, 77, 0, 2], dst: [198, 51, 100, 40], payload: Data("usb-consent".utf8))
        )

        do {
            try await adapter.sendPacket(packet)
            XCTFail("Expected noConsentedPaths when only metered path exists and allowMeteredUSB is false")
        } catch let err as PacketTransportAdapterError {
            XCTAssertEqual(err, .noConsentedPaths)
        }

        // Enabling opt-in metered USB consent permits round trip over the real Rust mock-TUN relay.
        await adapter.updateConsentPolicy(TransportPathConsentPolicy(allowWiFi: false, allowMeteredUSB: true))
        let sessionId = try await client.establishSession()
        await adapter.attachLiveSession()
        try await adapter.assignInnerAddresses(try InnerAddressAssignment.localhostLab(sessionId: sessionId))

        try await adapter.sendPacket(packet)
        let rx = try await Self.receiveWithTimeout(adapter: adapter, timeoutSeconds: 3.0)
        XCTAssertEqual(Array(rx[16..<20]), [10, 77, 0, 2])
        await adapter.close()
    }

    func testDualPathWiFiAndConsentGatedUSBMultipathFailoverAndRecoveryAgainstRealRustLab() async throws {
        let harness = try await StartedRustLab.launch(mockTunWorker: true, allowedPaths: [1, 2])
        defer { harness.stop() }

        let config = TransportConfiguration(
            mode: .remoteRelayUDP,
            schedulingMode: .failoverOnly,
            maxPayloadPerFrame: 1280,
            relayIdentityPublicKey: harness.pinnedPub,
            requireRelayAuthentication: true,
            preSharedKey: harness.pskData,
            allowMeteredPaths: true
        )
        let client = TransportClient(configuration: config, origin: .remoteRelayInterfacePinned, relay: nil)

        let wifiPath = InterfacePinnedUDPPath(
            pathId: 1, label: "Simulated Wi-Fi", interfaceName: "lo0", isMetered: false,
            relayHost: "127.0.0.1", relayPort: harness.port
        )
        let usbPath = InterfacePinnedUDPPath(
            pathId: 2, label: "Simulated iPhone USB", interfaceName: "lo0", isMetered: true,
            relayHost: "127.0.0.1", relayPort: harness.port
        )
        try await wifiPath.connect(timeoutSeconds: 3.0)
        try await usbPath.connect(timeoutSeconds: 3.0)
        await client.registerPath(wifiPath)
        await client.registerPath(usbPath)

        // Start with Wi-Fi consented, metered USB NOT consented.
        let adapter = MultiflowPacketTransportAdapter(
            transportClient: client,
            consentPolicy: TransportPathConsentPolicy(allowWiFi: true, allowMeteredUSB: false)
        )
        let sessionId = try await client.establishSession()
        await adapter.attachLiveSession()
        try await adapter.assignInnerAddresses(try InnerAddressAssignment.localhostLab(sessionId: sessionId))

        let validator = PacketValidator(maxPacketBytes: 1280)
        let packet1 = try validator.validate(
            Self.sampleIPv4Packet(src: [10, 77, 0, 2], dst: [198, 51, 100, 50], payload: Data("wifi-primary".utf8))
        )
        try await adapter.sendPacket(packet1)
        let rx1 = try await Self.receiveWithTimeout(adapter: adapter, timeoutSeconds: 3.0)
        XCTAssertEqual(Array(rx1[16..<20]), [10, 77, 0, 2])

        // Drop Wi-Fi while metered USB consent is still disabled -> must fail closed (noConsentedPaths).
        await wifiPath.setConnected(false)
        do {
            try await adapter.sendPacket(packet1)
            XCTFail("Expected noConsentedPaths when Wi-Fi is down and allowMeteredUSB is false")
        } catch let err as PacketTransportAdapterError {
            XCTAssertEqual(err, .noConsentedPaths)
        }

        // Grant explicit metered USB consent -> fails over seamlessly to pathId 2 on the same session.
        await adapter.updateConsentPolicy(TransportPathConsentPolicy(allowWiFi: true, allowMeteredUSB: true))
        let packet2 = try validator.validate(
            Self.sampleIPv4Packet(src: [10, 77, 0, 2], dst: [198, 51, 100, 51], payload: Data("usb-failover".utf8))
        )
        try await adapter.sendPacket(packet2)
        let rx2 = try await Self.receiveWithTimeout(adapter: adapter, timeoutSeconds: 3.0)
        XCTAssertEqual(Array(rx2[16..<20]), [10, 77, 0, 2])

        // Restore Wi-Fi and verify continued round trip + clean revocation.
        await wifiPath.setConnected(true)
        try await adapter.sendPacket(packet1)
        let rx3 = try await Self.receiveWithTimeout(adapter: adapter, timeoutSeconds: 3.0)
        XCTAssertEqual(Array(rx3[16..<20]), [10, 77, 0, 2])

        await adapter.revokeSession(sessionId)
        await adapter.close()
    }

    // MARK: - Helpers

    private struct StartedRustLab {
        let tempDir: URL
        let process: Process
        let stdoutPipe: Pipe
        let port: UInt16
        let pinnedPub: Data
        let pskData: Data

        static func launch(mockTunWorker: Bool = false, allowedPaths: [Int] = [1]) async throws -> StartedRustLab {
            guard let relayBinaryURL = locateRelayBinary() else {
                throw XCTSkip("multiflow-relay binary not found; build Relay/multiflow-relay first")
            }

            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("multiflow-s6-lab-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

            let keygen = Process()
            keygen.executableURL = relayBinaryURL
            keygen.arguments = ["keygen", "--out-dir", tempDir.path]
            let keygenOut = Pipe()
            keygen.standardOutput = keygenOut
            try keygen.run()
            keygen.waitUntilExit()
            XCTAssertEqual(keygen.terminationStatus, 0)

            let keygenJSON = try XCTUnwrap(
                try JSONSerialization.jsonObject(with: keygenOut.fileHandleForReading.readDataToEndOfFile()) as? [String: Any]
            )
            let pubHex = try XCTUnwrap(keygenJSON["relay_identity_public_key_hex"] as? String)
            let pskPath = try XCTUnwrap(keygenJSON["psk_file"] as? String)
            let cfgPath = try XCTUnwrap(keygenJSON["config_written"] as? String)
            let pinnedPub = try XCTUnwrap(decodeHex(pubHex))
            let pskData = try RelayCredentialStore.loadHexSecretFromProtectedFile(atPath: pskPath)

            // Inject opt-in localhost_packet_lab configuration into the generated relay JSON
            let cfgURL = URL(fileURLWithPath: cfgPath)
            var cfgObj = try XCTUnwrap(
                try JSONSerialization.jsonObject(with: Data(contentsOf: cfgURL)) as? [String: Any]
            )
            cfgObj["ip_forwarding_authorization"] = "verified_credential_only"
            cfgObj["localhost_packet_lab"] = [
                "mock_tun_worker": mockTunWorker,
                "assignments": [
                    [
                        "ipv4": "10.77.0.2",
                        "ipv6": "fd77::2",
                        "allowed_paths": allowedPaths
                    ]
                ]
            ]
            let updatedCfg = try JSONSerialization.data(withJSONObject: cfgObj, options: [.prettyPrinted])
            try updatedCfg.write(to: cfgURL, options: .atomic)

            let relayProc = Process()
            relayProc.executableURL = relayBinaryURL
            relayProc.arguments = ["serve", "--config", cfgPath, "--bind", "127.0.0.1:0", "--metrics-interval", "60"]
            let stdoutPipe = Pipe()
            relayProc.standardOutput = stdoutPipe
            try relayProc.run()

            let port = try await waitForRelayListeningPort(handle: stdoutPipe.fileHandleForReading)
            return StartedRustLab(
                tempDir: tempDir,
                process: relayProc,
                stdoutPipe: stdoutPipe,
                port: port,
                pinnedPub: pinnedPub,
                pskData: pskData
            )
        }

        func collectStdoutLogs() -> String {
            let data = stdoutPipe.fileHandleForReading.availableData
            return String(decoding: data, as: UTF8.self)
        }

        func stop() {
            if process.isRunning {
                process.terminate()
                process.waitUntilExit()
            }
            try? FileManager.default.removeItem(at: tempDir)
        }
    }

    private static func receiveWithTimeout(
        adapter: MultiflowPacketTransportAdapter,
        timeoutSeconds: TimeInterval
    ) async throws -> Data {
        try await withThrowingTaskGroup(of: Data.self) { group in
            group.addTask {
                try await adapter.receivePacket()
            }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(timeoutSeconds * 1_000_000_000))
                throw CancellationError()
            }
            guard let first = try await group.next() else {
                throw CancellationError()
            }
            group.cancelAll()
            return first
        }
    }

    private static func locateRelayBinary() -> URL? {
        if let env = ProcessInfo.processInfo.environment["MULTIFLOW_RELAY_BIN"],
           FileManager.default.isExecutableFile(atPath: env) {
            return URL(fileURLWithPath: env)
        }
        let candidates = [
            "/Users/SHREEHANARORA/dev/programs/MultiFlow-relay-dev/Relay/multiflow-relay/target/debug/multiflow-relay",
            "/Users/SHREEHANARORA/dev/programs/MultiFlow/Relay/multiflow-relay/target/release/multiflow-relay",
            "/Users/SHREEHANARORA/dev/programs/MultiFlow/Relay/multiflow-relay/target/debug/multiflow-relay"
        ]
        for path in candidates where FileManager.default.isExecutableFile(atPath: path) {
            return URL(fileURLWithPath: path)
        }
        return nil
    }

    private static func waitForRelayListeningPort(handle: FileHandle) async throws -> UInt16 {
        let deadline = Date().addingTimeInterval(5.0)
        var buffer = Data()
        while Date() < deadline {
            let chunk = handle.availableData
            if !chunk.isEmpty {
                buffer.append(chunk)
                if let text = String(data: buffer, encoding: .utf8) {
                    for line in text.split(separator: "\n") {
                        if line.contains("relay_listening"),
                           let data = line.data(using: .utf8),
                           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                           let details = obj["details"] as? [String: Any],
                           let bind = details["bind"] as? String,
                           let portStr = bind.split(separator: ":").last,
                           let port = UInt16(portStr) {
                            return port
                        }
                    }
                }
            }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        throw NSError(domain: "LocalhostInterop", code: 1, userInfo: [NSLocalizedDescriptionKey: "Timed out waiting for relay_listening"])
    }

    private static func decodeHex(_ hex: String) -> Data? {
        guard hex.count % 2 == 0 else { return nil }
        var data = Data(capacity: hex.count / 2)
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            guard let byte = UInt8(hex[idx..<next], radix: 16) else { return nil }
            data.append(byte)
            idx = next
        }
        return data
    }

    private static func sampleIPv4Packet(src: [UInt8], dst: [UInt8], payload: Data) -> Data {
        precondition(src.count == 4 && dst.count == 4)
        let total = 20 + payload.count
        var bytes = [UInt8](repeating: 0, count: total)
        bytes[0] = 0x45
        bytes[2] = UInt8((total >> 8) & 0xFF)
        bytes[3] = UInt8(total & 0xFF)
        bytes[8] = 64
        bytes[9] = 17
        bytes[12..<16] = src[0..<4]
        bytes[16..<20] = dst[0..<4]
        bytes.replaceSubrange(20..<total, with: payload)
        return Data(bytes)
    }

    private static func sampleIPv6Packet(src: [UInt8], dst: [UInt8], payload: Data) -> Data {
        precondition(src.count == 16 && dst.count == 16)
        let total = 40 + payload.count
        var bytes = [UInt8](repeating: 0, count: total)
        bytes[0] = 0x60
        bytes[4] = UInt8((payload.count >> 8) & 0xFF)
        bytes[5] = UInt8(payload.count & 0xFF)
        bytes[6] = 17
        bytes[7] = 64
        bytes[8..<24] = src[0..<16]
        bytes[24..<40] = dst[0..<16]
        bytes.replaceSubrange(40..<total, with: payload)
        return Data(bytes)
    }
}
