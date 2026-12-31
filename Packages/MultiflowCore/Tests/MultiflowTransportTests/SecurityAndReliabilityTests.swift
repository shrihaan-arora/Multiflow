import XCTest
import CryptoKit
@testable import MultiflowTransport

final class SecurityAndReliabilityTests: XCTestCase {
    func testReplayWindowRejectsZeroDuplicatesAndStaleSequences() {
        var window = ReplayWindow(windowSizeBits: 128)
        XCTAssertFalse(window.checkAndMark(0))
        XCTAssertTrue(window.checkAndMark(1))
        XCTAssertTrue(window.checkAndMark(5))
        XCTAssertTrue(window.checkAndMark(3))
        XCTAssertFalse(window.checkAndMark(3), "Duplicate within window must be rejected")
        XCTAssertFalse(window.checkAndMark(1), "Duplicate at left edge must be rejected")

        // Advance well beyond window capacity (128 bits)
        XCTAssertTrue(window.checkAndMark(300))
        XCTAssertFalse(window.checkAndMark(10), "Stale sequence older than window must be rejected")
        XCTAssertFalse(window.checkAndMark(300), "Duplicate of new frontier must be rejected")
        XCTAssertEqual(window.rejectedReplayCount, 5)
    }

    func testAuthenticatedHandshakeRejectsMITMWrongKeyBadPSKAndReplay() async throws {
        let legitimateRelayKey = Curve25519.Signing.PrivateKey()
        let rogueRelayKey = Curve25519.Signing.PrivateKey()
        let sharedPSK = Data("test-psk-32-bytes-seed-value-001".utf8)

        let relay = TransportRelay(
            configuration: TransportConfiguration(
                mode: .simulatedMultipathLab,
                relayIdentityPublicKey: legitimateRelayKey.publicKey.rawRepresentation,
                requireRelayAuthentication: true,
                preSharedKey: sharedPSK
            ),
            identityPrivateKey: legitimateRelayKey
        )

        // 1. Wrong pinned relay identity key -> client MUST reject (MITM defense)
        let roguePinnedConfig = TransportConfiguration(
            mode: .simulatedMultipathLab,
            relayIdentityPublicKey: rogueRelayKey.publicKey.rawRepresentation,
            requireRelayAuthentication: true,
            preSharedKey: sharedPSK,
            allowMeteredPaths: true
        )
        let mitmClient = TransportClient(configuration: roguePinnedConfig, origin: .simulated, relay: relay)
        do {
            _ = try await mitmClient.establishSession()
            XCTFail("Expected MITM relay identity mismatch failure")
        } catch let err as HandshakeAuthenticationError {
            XCTAssertEqual(err, .relayIdentityMismatch)
        }

        // 2. Wrong PSK -> relay MUST reject before deriving usable session
        let wrongPSKConfig = TransportConfiguration(
            mode: .simulatedMultipathLab,
            relayIdentityPublicKey: legitimateRelayKey.publicKey.rawRepresentation,
            requireRelayAuthentication: true,
            preSharedKey: Data("wrong-psk".utf8),
            allowMeteredPaths: true
        )
        let badPSKClient = TransportClient(configuration: wrongPSKConfig, origin: .simulated, relay: relay)
        do {
            _ = try await badPSKClient.establishSession()
            XCTFail("Expected PSK rejection from relay")
        } catch let err as HandshakeAuthenticationError {
            XCTAssertEqual(err, .rejectedByRelay(HandshakeStatusCode.invalidPSK.rawValue))
        }

        // 3. Valid mutual handshake succeeds AND replay of identical ClientHello nonce is rejected by relay
        let clientPriv = Curve25519.KeyAgreement.PrivateKey()
        let initMsg = try TransportHandshakeInit.createSigned(
            sessionId: 0xAA01,
            clientEphemeralPublicKeyRaw: clientPriv.publicKey.rawRepresentation,
            preSharedKey: sharedPSK
        )
        let ackTuple = try await relay.acceptHandshake(initMsg)
        XCTAssertTrue(ackTuple.ack.accepted)

        do {
            _ = try await relay.acceptHandshake(initMsg)
            XCTFail("Replayed handshakeInit with same clientNonce must fail")
        } catch let err as HandshakeAuthenticationError {
            XCTAssertEqual(err, .replayedNonce)
        }
    }

    func testRelayRejectsReplayedEncryptedDataAndControlFrames() async throws {
        let relayKey = Curve25519.Signing.PrivateKey()
        let relay = TransportRelay(configuration: .simulatedLabDefault, identityPrivateKey: relayKey)

        let clientPriv = Curve25519.KeyAgreement.PrivateKey()
        let initMsg = try TransportHandshakeInit.createSigned(
            sessionId: 0xBB02,
            clientEphemeralPublicKeyRaw: clientPriv.publicKey.rawRepresentation
        )
        let (_, c2rCipher, _) = try await relay.acceptHandshake(initMsg)

        // Build encrypted heartbeat with packetSequence = 10
        let hbWire = try FrameEncoder.encode(
            frameType: .heartbeat,
            flags: [.encrypted],
            sessionId: 0xBB02,
            pathId: 1,
            packetSequence: 10,
            streamSequence: 0,
            messageId: 0,
            payload: TransportHeartbeatPayload(clientTimestampNanos: 12345).encodeBinary(),
            cipher: c2rCipher
        )

        let ack1 = await relay.ingestWireFrame(hbWire, fromPathId: 1)
        XCTAssertNotNil(ack1)

        // Replay exact same encrypted frame -> ReplayWindow must reject it cleanly
        let ackReplay = await relay.ingestWireFrame(hbWire, fromPathId: 1)
        XCTAssertNil(ackReplay)

        let stats = await relay.sessionStats(for: 0xBB02)
        XCTAssertEqual(stats?.replayFramesRejected, 1)
    }

    func testRelayEnforcesActiveSessionCapacityLimit() async throws {
        let relay = TransportRelay(
            configuration: TransportConfiguration(
                mode: .simulatedMultipathLab,
                maxActiveRelaySessions: 2,
                requireRelayAuthentication: true
            )
        )

        for sid in UInt64(1)...2 {
            let priv = Curve25519.KeyAgreement.PrivateKey()
            let initMsg = try TransportHandshakeInit.createSigned(sessionId: sid, clientEphemeralPublicKeyRaw: priv.publicKey.rawRepresentation)
            _ = try await relay.acceptHandshake(initMsg)
        }

        let priv3 = Curve25519.KeyAgreement.PrivateKey()
        let init3 = try TransportHandshakeInit.createSigned(sessionId: 3, clientEphemeralPublicKeyRaw: priv3.publicKey.rawRepresentation)
        do {
            _ = try await relay.acceptHandshake(init3)
            XCTFail("Expected sessionCapacityExceeded")
        } catch let err as HandshakeAuthenticationError {
            XCTAssertEqual(err, .sessionCapacityExceeded)
        }
    }

    func testUnequalPathSchedulerPenalizesQueuingDelaySkewLossAndCongestion() {
        var scheduler = TransportPathScheduler()
        let config = TransportConfiguration(
            mode: .simulatedMultipathLab,
            schedulingMode: .latencyWeightedAggregate,
            reorderTimeoutMilliseconds: 100,
            maxInflightFramesPerPath: 32,
            allowMeteredPaths: true,
            maxMeteredTrafficShare: 0.60
        )

        let fastHealthy = TransportPathMetrics(
            pathId: 1,
            label: "Wi-Fi Fast",
            interfaceName: "en0",
            isMetered: false,
            health: .active,
            minRTTMilliseconds: 15,
            ewmaRTTMilliseconds: 18,
            queuingDelayMilliseconds: 3,
            congestionWindow: 32,
            observedThroughputBytesPerSecond: 4_000_000,
            inflightCount: 2
        )
        let slowLossyQueueing = TransportPathMetrics(
            pathId: 2,
            label: "USB Bloated",
            interfaceName: "en5",
            isMetered: true,
            health: .degraded,
            minRTTMilliseconds: 30,
            ewmaRTTMilliseconds: 140,
            queuingDelayMilliseconds: 110,
            congestionWindow: 8,
            consecutiveFailures: 2,
            framesDelivered: 80,
            framesDropped: 20,
            observedThroughputBytesPerSecond: 500_000,
            inflightCount: 6
        )

        var path1Count = 0
        var path2Count = 0
        for _ in 0..<40 {
            let chosen = scheduler.selectPaths(from: [fastHealthy, slowLossyQueueing], configuration: config)
            if chosen == [1] { path1Count += 1 }
            if chosen == [2] { path2Count += 1 }
        }
        XCTAssertGreaterThan(path1Count, path2Count * 3, "Scheduler must heavily favor fast low-queuing path over bloated/lossy slow path")

        // When slow path's inflight hits cwnd=8, scheduler must respect cwnd backpressure even if maxInflight is 32
        let cwndFull = TransportPathMetrics(
            pathId: 2,
            label: "USB Full Cwnd",
            interfaceName: "en5",
            isMetered: true,
            health: .active,
            minRTTMilliseconds: 20,
            ewmaRTTMilliseconds: 20,
            congestionWindow: 4,
            observedThroughputBytesPerSecond: 2_000_000,
            inflightCount: 4
        )
        XCTAssertEqual(scheduler.selectPaths(from: [cwndFull], configuration: config), [])
    }

    func testRealMultipathValidatorMarksMissingPhysicalHardwareBlockedWithoutFabrication() async {
        let report = await RealMultipathValidator.runValidation(
            target: nil,
            allowCellularOptIn: false,
            payloadBytes: 24_000,
            includeSimulatedBaseline: true
        )
        let physicalScenarios = report.scenarios.filter { $0.origin == .remoteRelayInterfacePinned }
        XCTAssertEqual(physicalScenarios.count, 3)
        XCTAssertTrue(physicalScenarios.allSatisfy { $0.status == .blocked })

        let simulatedScenarios = report.scenarios.filter { $0.origin == .simulated }
        XCTAssertEqual(simulatedScenarios.count, 7)
        XCTAssertTrue(simulatedScenarios.allSatisfy { $0.status == .pass })
    }

    func testParseHexPSKAcceptsTrimmedHexAndRejectsMalformedOrInterruptedInputWithoutOverwritingKeychain() throws {
        let validHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        let expectedOriginal = try RelayCredentialStore.parseHexPSK(from: "  \(validHex)  \n")
        XCTAssertEqual(expectedOriginal.count, 32)

        // Malformed, empty, non-hex, odd-length, and interrupted (truncated <32B) inputs must all fail
        XCTAssertThrowsError(try RelayCredentialStore.parseHexPSK(from: "   \n"))
        XCTAssertThrowsError(try RelayCredentialStore.parseHexPSK(from: "sudo: a password is required\n"))
        XCTAssertThrowsError(try RelayCredentialStore.parseHexPSK(from: "123"))
        XCTAssertThrowsError(try RelayCredentialStore.parseHexPSK(from: "zzzz"))
        XCTAssertThrowsError(try RelayCredentialStore.parseHexPSK(from: "00112233")) // interrupted stream (4B != 32B)
        XCTAssertThrowsError(try RelayCredentialStore.parseHexPSK(from: String(repeating: "aa", count: 31))) // 31B != 32B

        // Existing Keychain credential must remain untouched after failed import attempts
        let account = "multiflow-preserve-test-\(UUID().uuidString)"
        try RelayCredentialStore.savePSK(expectedOriginal, account: account)
        defer { try? RelayCredentialStore.deletePSK(account: account) }

        for bad in ["", "sudo: error", "00112233"] {
            XCTAssertThrowsError(try {
                let candidate = try RelayCredentialStore.parseHexPSK(from: bad)
                try RelayCredentialStore.savePSK(candidate, account: account)
            }())
        }

        let afterFailures = try RelayCredentialStore.loadPSK(account: account)
        XCTAssertEqual(afterFailures, expectedOriginal)
    }

    func testSchedulerSuppressesUltraSlowSluggishPathWhileFastPathHasHeadroom() {
        var scheduler = TransportPathScheduler()
        let config = TransportConfiguration(
            mode: .simulatedMultipathLab,
            schedulingMode: .latencyWeightedAggregate,
            maxInflightFramesPerPath: 32,
            allowMeteredPaths: true,
            maxMeteredTrafficShare: 0.50
        )

        let fastWiFi = TransportPathMetrics(
            pathId: 1,
            label: "Fast Wi-Fi",
            interfaceName: "en0",
            isMetered: false,
            health: .active,
            minRTTMilliseconds: 15,
            ewmaRTTMilliseconds: 16,
            congestionWindow: 32,
            observedThroughputBytesPerSecond: 3_000_000,
            inflightCount: 2
        )
        let sluggishCellular = TransportPathMetrics(
            pathId: 2,
            label: "Sluggish 3G USB",
            interfaceName: "en5",
            isMetered: true,
            health: .active,
            minRTTMilliseconds: 120,
            ewmaRTTMilliseconds: 190,
            queuingDelayMilliseconds: 70,
            congestionWindow: 16,
            observedThroughputBytesPerSecond: 200_000,
            inflightCount: 0
        )

        // While fast Wi-Fi has plenty of headroom (<75% cwnd), sluggish >4.5x RTT link must be suppressed
        for _ in 0..<20 {
            XCTAssertEqual(scheduler.selectPaths(from: [fastWiFi, sluggishCellular], configuration: config), [1])
        }

        // Once fast Wi-Fi nears congestion (>= 75% cwnd), scheduler spills traffic onto the secondary path!
        let busyWiFi = TransportPathMetrics(
            pathId: 1,
            label: "Busy Wi-Fi",
            interfaceName: "en0",
            isMetered: false,
            health: .active,
            minRTTMilliseconds: 15,
            ewmaRTTMilliseconds: 25,
            congestionWindow: 32,
            observedThroughputBytesPerSecond: 3_000_000,
            inflightCount: 28
        )
        var pickedSecondary = false
        for _ in 0..<10 {
            if scheduler.selectPaths(from: [busyWiFi, sluggishCellular], configuration: config) == [2] {
                pickedSecondary = true
                break
            }
        }
        XCTAssertTrue(pickedSecondary, "Secondary link should absorb spillover when primary nears cwnd saturation")
    }

    func testTransportClientExposesSessionContextAndSendsAuthenticatedAck() async throws {
        let relayKey = Curve25519.Signing.PrivateKey()
        let psk = Data("test-psk-32-bytes-seed-value-002".utf8)
        let config = TransportConfiguration(
            mode: .simulatedMultipathLab,
            relayIdentityPublicKey: relayKey.publicKey.rawRepresentation,
            requireRelayAuthentication: true,
            preSharedKey: psk
        )
        let relay = TransportRelay(configuration: config, identityPrivateKey: relayKey)
        let client = TransportClient(configuration: config, origin: .simulated, relay: relay)
        let path = SimulatedTransportPath(
            pathId: 1,
            label: "Wi-Fi",
            interfaceName: "en0",
            isMetered: false,
            profile: SimulatedPathProfile()
        )
        await client.registerPath(path)

        let beforeAuth = await client.activeSessionSecurityContext()
        XCTAssertNil(beforeAuth)

        let sessionId = try await client.establishSession()
        let ctx = await client.activeSessionSecurityContext()
        XCTAssertEqual(ctx?.sessionId, sessionId)

        try await client.sendAuthenticatedAck(
            acknowledgedPacketSequence: 7,
            acknowledgedStreamSequence: 3,
            highestContiguousStreamSequence: 3,
            overPathId: 1
        )

        await client.closeSession()
        let afterClose = await client.activeSessionSecurityContext()
        XCTAssertNil(afterClose)
    }
}
