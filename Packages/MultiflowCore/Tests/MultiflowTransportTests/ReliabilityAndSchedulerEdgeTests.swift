import XCTest
import CryptoKit
import Network
@testable import MultiflowTransport

/// Milestone 16.1 & 16.2 verification suite covering failure/recovery loss separation,
/// delayed & duplicate acknowledgments, missing/retransmission timeout exhaustion,
/// reassembly expiration, path restoration, session cleanup, and unequal-path scheduler behaviour.
final class ReliabilityAndSchedulerEdgeTests: XCTestCase {
    func testFailureRecoverySeparatesTransientDropsFromZeroApplicationLoss() async throws {
        let relay = TransportRelay(configuration: .simulatedLabDefault)
        let config = TransportConfiguration(
            mode: .simulatedMultipathLab,
            schedulingMode: .latencyWeightedAggregate,
            maxPayloadPerFrame: 1200,
            maxInflightFramesPerPath: 32,
            relayIdentityPublicKey: relay.identityPublicKeyRaw,
            requireRelayAuthentication: true,
            allowMeteredPaths: true,
            maxMeteredTrafficShare: 0.50
        )

        let client = TransportClient(configuration: config, origin: .simulated, relay: relay)
        let path1 = SimulatedTransportPath(pathId: 1, label: "Wi-Fi", interfaceName: "sim-wifi", isMetered: false, profile: SimulatedPathProfile(baseLatencyMilliseconds: 18, throughputBytesPerSecond: 2_500_000, maxInflight: 32), delayScale: 0.2)
        let path2 = SimulatedTransportPath(pathId: 2, label: "USB", interfaceName: "sim-usb", isMetered: true, profile: SimulatedPathProfile(baseLatencyMilliseconds: 30, throughputBytesPerSecond: 1_500_000, maxInflight: 24), delayScale: 0.2)
        await client.registerPath(path1)
        await client.registerPath(path2)

        let payload = MultipathBenchmarkRunner.deterministicPayload(byteCount: 36_000)
        let sid = try await client.establishSession()

        // Drop Path 2 cleanly mid-transfer, then restore it
        let churnTask = Task {
            try? await Task.sleep(nanoseconds: 6_000_000)
            await path2.setConnected(false)
            try? await Task.sleep(nanoseconds: 8_000_000)
            await path2.setConnected(true)
        }

        let snap = try await client.sendPayload(payload, maxRetriesPerFrame: 4)
        await churnTask.value
        let reconstructed = await relay.reconstructedData(for: sid)

        XCTAssertEqual(reconstructed, payload)
        XCTAssertEqual(snap.unrecoverableFrames, 0)
        XCTAssertEqual(snap.applicationLossRatio, 0.0, accuracy: 0.0001)
        XCTAssertGreaterThan(snap.initialFramesPlanned, 0)
        // Restored path 2 starts in .recovering and transitions back cleanly
        let p2Metrics = await path2.currentMetrics()
        XCTAssertNotEqual(p2Metrics.health, .disconnected)

        await client.closeSession()
        let activeCount = await relay.activeSessionCount()
        XCTAssertEqual(activeCount, 0)
    }

    func testDelayedAckAndDuplicateAckReplayRejection() async throws {
        // Delayed ACK via high-latency path (180ms scaled) should still complete cleanly,
        // and replayed/duplicate ACK from rogue path is rejected by client ReplayWindow.
        let relayKey = Curve25519.Signing.PrivateKey()
        let relay = TransportRelay(configuration: .simulatedLabDefault, identityPrivateKey: relayKey)
        let config = TransportConfiguration(
            mode: .simulatedMultipathLab,
            schedulingMode: .latencyWeightedAggregate,
            maxPayloadPerFrame: 1200,
            reorderTimeoutMilliseconds: 250,
            relayIdentityPublicKey: relayKey.publicKey.rawRepresentation,
            requireRelayAuthentication: true,
            allowMeteredPaths: true
        )

        let client = TransportClient(configuration: config, origin: .simulated, relay: relay)
        let fast = SimulatedTransportPath(pathId: 1, label: "Fast", interfaceName: "sim-1", isMetered: false, profile: SimulatedPathProfile(baseLatencyMilliseconds: 10, maxInflight: 16), delayScale: 0.1)
        let slowDelayedAck = SimulatedTransportPath(pathId: 2, label: "DelayedACK", interfaceName: "sim-2", isMetered: true, profile: SimulatedPathProfile(baseLatencyMilliseconds: 90, jitterSpanMilliseconds: 15, maxInflight: 16), delayScale: 0.1)
        await client.registerPath(fast)
        await client.registerPath(slowDelayedAck)

        let payload = MultipathBenchmarkRunner.deterministicPayload(byteCount: 12_000)
        let sid = try await client.establishSession()
        let snap = try await client.sendPayload(payload, maxRetriesPerFrame: 3)
        let reconstructed = await relay.reconstructedData(for: sid)
        XCTAssertEqual(reconstructed, payload)
        XCTAssertEqual(snap.applicationLossRatio, 0.0)

        // Direct duplicate ACK verification on ReplayWindow via TransportSession
        let cPriv = Curve25519.KeyAgreement.PrivateKey()
        let initMsg = try TransportHandshakeInit.createSigned(sessionId: 0xEE01, clientEphemeralPublicKeyRaw: cPriv.publicKey.rawRepresentation)
        let (ack, _, r2c) = try await relay.acceptHandshake(initMsg)
        _ = ack
        let rttSession = TransportSession(
            sessionId: 0xEE01,
            clientToRelayCipher: r2c,
            relayToClientCipher: r2c,
            relayIdentityPublicKeyRaw: relayKey.publicKey.rawRepresentation,
            isAuthenticated: true
        )
        let firstAccepted = await rttSession.acceptIncomingPacketSequence(1)
        let dupAckAccepted = await rttSession.acceptIncomingPacketSequence(1)
        let rejectedTotal = await rttSession.incomingReplayRejectedCount()
        XCTAssertTrue(firstAccepted)
        XCTAssertFalse(dupAckAccepted)
        XCTAssertEqual(rejectedTotal, 1)
    }

    func testPermanentLossExhaustsRetriesAndReportsIncompleteCleanly() async throws {
        let relay = TransportRelay(configuration: .simulatedLabDefault)
        let config = TransportConfiguration(
            mode: .simulatedMultipathLab,
            relayIdentityPublicKey: relay.identityPublicKeyRaw,
            requireRelayAuthentication: true,
            allowMeteredPaths: false
        )
        let client = TransportClient(configuration: config, origin: .simulated, relay: relay)
        let blackhole = SimulatedTransportPath(
            pathId: 1,
            label: "Blackhole",
            interfaceName: "sim-bh",
            isMetered: false,
            profile: SimulatedPathProfile(baseLatencyMilliseconds: 5, deterministicLossEveryNFrames: 1, maxInflight: 8),
            delayScale: 0.05
        )
        await client.registerPath(blackhole)
        _ = try await client.establishSession()

        do {
            _ = try await client.sendPayload(Data(repeating: 0xAB, count: 2400), maxRetriesPerFrame: 1)
            XCTFail("Expected transferIncomplete when 100% of frames drop")
        } catch let err as TransportClientError {
            if case .transferIncomplete(let missing) = err {
                XCTAssertEqual(missing, 2)
            } else {
                XCTFail("Unexpected TransportClientError: \(err)")
            }
        }
    }

    func testReassemblyOrphanedFragmentCleanupAndExpiration() {
        var buffer = ReassemblyBuffer(maxWindowFrames: 32, maxBufferedBytes: 64 * 1024, reorderTimeoutMilliseconds: 50, maxFragmentAssemblyCount: 8)
        let t0 = Date(timeIntervalSince1970: 5_000)

        // Frame 1 (fragment 0/2) delivers & enters fragment assembly waiting on fragment 1/2
        let f1 = DecodedTransportFrame(
            header: FrameHeader(frameType: .data, flags: [.encrypted], sessionId: 1, pathId: 1, fragmentIndex: 0, fragmentCount: 2, packetSequence: 1, streamSequence: 1, messageId: 50, payloadLength: 4),
            payload: Data("AAAA".utf8)
        )
        let o1 = buffer.insert(f1, now: t0)
        XCTAssertTrue(o1.emittedMessages.isEmpty)
        XCTAssertGreaterThan(buffer.totalAllocatedBufferBytes, 0)

        // Fragment 1/2 (seq 2) permanently lost; seq 3 arrives -> expires after timeout & cleans orphaned fragment memory
        let f3 = DecodedTransportFrame(
            header: FrameHeader(frameType: .data, flags: [.encrypted], sessionId: 1, pathId: 1, fragmentIndex: 0, fragmentCount: 1, packetSequence: 3, streamSequence: 3, messageId: 51, payloadLength: 4),
            payload: Data("BBBB".utf8)
        )
        _ = buffer.insert(f3, now: t0.addingTimeInterval(0.01))
        let flushed = buffer.flushExpiredGaps(now: t0.addingTimeInterval(3.0))
        XCTAssertEqual(flushed.skippedMissingSequences, [2])
        XCTAssertEqual(flushed.emittedMessages, [Data("BBBB".utf8)])
        XCTAssertEqual(buffer.totalAllocatedBufferBytes, 0)
    }

    func testSchedulerBehaviorUnderSymmetricAsymmetricSpikeAndRecovery() {
        var scheduler = TransportPathScheduler()
        let config = TransportConfiguration(
            mode: .simulatedMultipathLab,
            schedulingMode: .latencyWeightedAggregate,
            maxInflightFramesPerPath: 32,
            allowMeteredPaths: true,
            maxMeteredTrafficShare: 0.50
        )

        // 1. Symmetric paths should balance smoothly
        let sym1 = TransportPathMetrics(pathId: 1, label: "S1", interfaceName: "en0", isMetered: false, health: .active, minRTTMilliseconds: 20, ewmaRTTMilliseconds: 20, congestionWindow: 32, observedThroughputBytesPerSecond: 2_000_000)
        let sym2 = TransportPathMetrics(pathId: 2, label: "S2", interfaceName: "en5", isMetered: false, health: .active, minRTTMilliseconds: 20, ewmaRTTMilliseconds: 20, congestionWindow: 32, observedThroughputBytesPerSecond: 2_000_000)
        var s1Count = 0
        var s2Count = 0
        for _ in 0..<20 {
            let pick = scheduler.selectPaths(from: [sym1, sym2], configuration: config)
            if pick == [1] { s1Count += 1 }
            if pick == [2] { s2Count += 1 }
        }
        XCTAssertEqual(s1Count, 10)
        XCTAssertEqual(s2Count, 10)

        // 2. Asymmetric bandwidth & sudden latency spike shifts traffic cleanly away from spiking path
        var asymScheduler = TransportPathScheduler()
        let fastPrimary = TransportPathMetrics(pathId: 1, label: "Fast", interfaceName: "en0", isMetered: false, health: .active, minRTTMilliseconds: 15, ewmaRTTMilliseconds: 18, queuingDelayMilliseconds: 3, congestionWindow: 32, observedThroughputBytesPerSecond: 4_000_000)
        let spikingBackup = TransportPathMetrics(pathId: 2, label: "Spike", interfaceName: "en5", isMetered: true, health: .active, minRTTMilliseconds: 20, ewmaRTTMilliseconds: 75, queuingDelayMilliseconds: 55, congestionWindow: 16, observedThroughputBytesPerSecond: 800_000)
        var fastCount = 0
        var spikeCount = 0
        for _ in 0..<30 {
            let pick = asymScheduler.selectPaths(from: [fastPrimary, spikingBackup], configuration: config)
            if pick == [1] { fastCount += 1 }
            if pick == [2] { spikeCount += 1 }
        }
        XCTAssertGreaterThan(fastCount, spikeCount * 2)

        // 3. Recovering path uses cautious ramp weight < active path
        let recovering = TransportPathMetrics(pathId: 2, label: "Rec", interfaceName: "en5", isMetered: false, health: .recovering, minRTTMilliseconds: 20, ewmaRTTMilliseconds: 20, congestionWindow: 4, observedThroughputBytesPerSecond: 2_000_000)
        XCTAssertGreaterThan(asymScheduler.pathScore(sym1, fastestRTT: 20, configuration: config), asymScheduler.pathScore(recovering, fastestRTT: 20, configuration: config) * 2.0)
    }

    func testInterfacePinnedUDPPathConcurrentTimeoutWaveDoesNotPrematurelyFail() async throws {
        // Bind a UDP socket on 127.0.0.1 and do not reply so ACKs time out cleanly.
        let blackhole = try NWListener(using: .udp, on: .any)
        blackhole.newConnectionHandler = { conn in conn.cancel() }
        let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
            let queue = DispatchQueue(label: "com.multiflow.test.blackhole")
            blackhole.stateUpdateHandler = { state in
                if case .ready = state, let p = blackhole.port?.rawValue {
                    continuation.resume(returning: p)
                } else if case .failed(let err) = state {
                    continuation.resume(throwing: err)
                }
            }
            blackhole.start(queue: queue)
        }
        defer { blackhole.cancel() }

        let path = InterfacePinnedUDPPath(
            pathId: 1,
            label: "Wave Test",
            interfaceName: "lo0",
            isMetered: false,
            relayHost: "127.0.0.1",
            relayPort: port
        )
        try await path.connect(timeoutSeconds: 2.0)

        // Wave 1: 4 concurrent timeouts in one burst count as 1 wave failure (.degraded, NOT .failed).
        await withTaskGroup(of: Void.self) { group in
            for seq in UInt64(1)...4 {
                group.addTask {
                    _ = await path.transmit(wireFrame: Data([0x4d, 0x46, 0x02, 0x01]), packetSequence: seq, forwardToRelay: nil)
                }
            }
        }
        let afterWave1 = await path.currentMetrics()
        XCTAssertEqual(afterWave1.consecutiveFailures, 1)
        XCTAssertEqual(afterWave1.health, .degraded)

        // Wave 2 and Wave 3 (>100ms apart) still transition to .failed once consecutiveFailures reaches 3.
        _ = await path.transmit(wireFrame: Data([0x4d, 0x46, 0x02, 0x01]), packetSequence: 5, forwardToRelay: nil)
        let afterWave2 = await path.currentMetrics()
        XCTAssertEqual(afterWave2.consecutiveFailures, 2)
        XCTAssertEqual(afterWave2.health, .degraded)

        _ = await path.transmit(wireFrame: Data([0x4d, 0x46, 0x02, 0x01]), packetSequence: 6, forwardToRelay: nil)
        let afterWave3 = await path.currentMetrics()
        XCTAssertEqual(afterWave3.consecutiveFailures, 3)
        XCTAssertEqual(afterWave3.health, .failed)

        await path.close()
    }

    func testInterfacePinnedUDPPathImmediateAckDuplicateAckAndShutdownHealthPreservation() async throws {
        let blackhole = try NWListener(using: .udp, on: .any)
        blackhole.newConnectionHandler = { conn in conn.cancel() }
        let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
            let queue = DispatchQueue(label: "com.multiflow.test.ackrace")
            blackhole.stateUpdateHandler = { state in
                if case .ready = state, let p = blackhole.port?.rawValue {
                    continuation.resume(returning: p)
                } else if case .failed(let err) = state {
                    continuation.resume(throwing: err)
                }
            }
            blackhole.start(queue: queue)
        }
        defer { blackhole.cancel() }

        let path = InterfacePinnedUDPPath(
            pathId: 1,
            label: "Immediate ACK Test",
            interfaceName: "lo0",
            isMetered: false,
            relayHost: "127.0.0.1",
            relayPort: port
        )
        try await path.connect(timeoutSeconds: 2.0)

        // Build a minimal v2 ACK header (40 bytes) with magic 0x4d46, type .ack (3), streamSequence=77 at [24..31].
        var ackWire = Data(count: FrameHeader.wireSize)
        ackWire[0] = 0x4d
        ackWire[1] = 0x46
        ackWire[2] = 2
        ackWire[3] = FrameType.ack.rawValue
        for i in 0..<8 {
            ackWire[24 + i] = UInt8((UInt64(77) >> ((7 - i) * 8)) & 0xFF)
        }

        let txTask = Task {
            await path.transmit(wireFrame: Data([0x4d, 0x46, 0x02, 0x01]), packetSequence: 77, forwardToRelay: nil)
        }
        try await Task.sleep(nanoseconds: 5_000_000)
        await path.handleIncomingDatagram(ackWire)
        // Duplicate/late ACK must be safely ignored without double-resuming.
        await path.handleIncomingDatagram(ackWire)

        let outcome = await txTask.value
        if case .delivered = outcome {} else {
            XCTFail("Expected .delivered for immediate ACK, got \(outcome)")
        }

        // Shutdown while transmit is suspended must keep health == .disconnected (never .degraded/.failed).
        let pendingTx = Task {
            await path.transmit(wireFrame: Data([0x4d, 0x46, 0x02, 0x01]), packetSequence: 88, forwardToRelay: nil)
        }
        try await Task.sleep(nanoseconds: 5_000_000)
        await path.close()
        let shutdownOutcome = await pendingTx.value
        if case .pathDisconnected = shutdownOutcome {} else {
            XCTFail("Expected .pathDisconnected on close, got \(shutdownOutcome)")
        }
        let postCloseMetrics = await path.currentMetrics()
        XCTAssertEqual(postCloseMetrics.health, .disconnected)
    }

    func testInterfacePinnedUDPPathReconnectResetsFailureWaveWindow() async throws {
        let blackhole = try NWListener(using: .udp, on: .any)
        blackhole.newConnectionHandler = { conn in conn.cancel() }
        let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
            let queue = DispatchQueue(label: "com.multiflow.test.reconnectwave")
            blackhole.stateUpdateHandler = { state in
                if case .ready = state, let p = blackhole.port?.rawValue {
                    continuation.resume(returning: p)
                } else if case .failed(let err) = state {
                    continuation.resume(throwing: err)
                }
            }
            blackhole.start(queue: queue)
        }
        defer { blackhole.cancel() }

        let path = InterfacePinnedUDPPath(
            pathId: 1,
            label: "Reconnect Wave Test",
            interfaceName: "lo0",
            isMetered: false,
            relayHost: "127.0.0.1",
            relayPort: port
        )
        try await path.connect(timeoutSeconds: 2.0)

        _ = await path.transmit(wireFrame: Data([0x4d, 0x46, 0x02, 0x01]), packetSequence: 1, forwardToRelay: nil)
        let afterFail1 = await path.currentMetrics()
        XCTAssertEqual(afterFail1.consecutiveFailures, 1)

        // Immediately disconnect and reconnect within <100ms; stale lastFailureWaveAt must be cleared.
        await path.setConnected(false)
        await path.setConnected(true)
        _ = await path.transmit(wireFrame: Data([0x4d, 0x46, 0x02, 0x01]), packetSequence: 2, forwardToRelay: nil)
        let afterReconnectFail = await path.currentMetrics()
        XCTAssertEqual(afterReconnectFail.consecutiveFailures, 1)
        XCTAssertEqual(afterReconnectFail.health, .degraded)

        await path.close()
    }

    func testUnmeteredPrimaryOnlyWithOnlyMeteredPathTerminatesPromptlyWithNoEligiblePaths() async throws {
        let relay = TransportRelay(configuration: .simulatedLabDefault)
        let config = TransportConfiguration(
            mode: .simulatedMultipathLab,
            schedulingMode: .unmeteredPrimaryOnly,
            maxPayloadPerFrame: 900,
            relayIdentityPublicKey: relay.identityPublicKeyRaw,
            requireRelayAuthentication: true,
            allowMeteredPaths: true
        )
        let client = TransportClient(configuration: config, origin: .simulated, relay: relay)
        let meteredOnly = SimulatedTransportPath(
            pathId: 1,
            label: "Metered USB",
            interfaceName: "en5",
            isMetered: true,
            profile: SimulatedPathProfile(baseLatencyMilliseconds: 25, throughputBytesPerSecond: 1_000_000)
        )
        let tempUnmetered = SimulatedTransportPath(
            pathId: 2,
            label: "Temp Wi-Fi",
            interfaceName: "en0",
            isMetered: false,
            profile: SimulatedPathProfile(baseLatencyMilliseconds: 15, throughputBytesPerSecond: 2_000_000)
        )
        await client.registerPath(tempUnmetered)
        _ = try await client.establishSession()
        await tempUnmetered.setConnected(false)
        await client.registerPath(meteredOnly)

        do {
            _ = try await client.sendPayload(Data("blocked-by-policy".utf8), maxRetriesPerFrame: 1)
            XCTFail("Expected TransportClientError.noEligiblePaths without spinning")
        } catch let err as TransportClientError {
            XCTAssertEqual(err, .noEligiblePaths)
        }
        await client.closeSession()
    }
}
