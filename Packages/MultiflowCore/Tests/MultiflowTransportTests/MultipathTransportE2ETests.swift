import XCTest
@testable import MultiflowTransport

final class MultipathTransportE2ETests: XCTestCase {
    func testSchedulerRespectsCellularOptInAndBackpressure() {
        var scheduler = TransportPathScheduler()
        let wifi = TransportPathMetrics(pathId: 1, label: "Wi-Fi", interfaceName: "sim-wifi", isMetered: false, health: .active, ewmaRTTMilliseconds: 25, inflightCount: 0)
        let usb = TransportPathMetrics(pathId: 2, label: "USB", interfaceName: "sim-usb", isMetered: true, health: .active, ewmaRTTMilliseconds: 15, inflightCount: 0)

        // Cellular disallowed -> never chooses USB path 2
        let strictConfig = TransportConfiguration(mode: .simulatedMultipathLab, schedulingMode: .latencyWeightedAggregate, maxInflightFramesPerPath: 4, allowMeteredPaths: false)
        for _ in 0..<10 {
            XCTAssertEqual(scheduler.selectPaths(from: [wifi, usb], configuration: strictConfig), [1])
        }

        // Backpressure saturated on Wi-Fi -> skips path 1 cleanly
        let saturatedWiFi = TransportPathMetrics(pathId: 1, label: "Wi-Fi", interfaceName: "sim-wifi", isMetered: false, health: .active, ewmaRTTMilliseconds: 25, congestionWindow: 4, inflightCount: 4)
        XCTAssertTrue(scheduler.selectPaths(from: [saturatedWiFi, usb], configuration: strictConfig).isEmpty)

        // Redundant critical control mode -> uses both when metered allowed
        let redundantConfig = TransportConfiguration(mode: .simulatedMultipathLab, schedulingMode: .redundantCritical, allowMeteredPaths: true)
        XCTAssertEqual(Set(scheduler.selectPaths(from: [wifi, usb], configuration: redundantConfig, isCriticalControlFrame: true)), Set([1, 2]))
    }

    func testMultipathTransferWithUnequalLatencyLossDuplicatesAndCorruption() async throws {
        let config = TransportConfiguration(
            mode: .simulatedMultipathLab,
            schedulingMode: .latencyWeightedAggregate,
            maxPayloadPerFrame: 800,
            reorderTimeoutMilliseconds: 120,
            maxInflightFramesPerPath: 16,
            allowMeteredPaths: true,
            maxMeteredTrafficShare: 0.45
        )
        let relay = TransportRelay(configuration: config)
        let client = TransportClient(configuration: config, origin: .simulated, relay: relay)

        // Unequal simulated paths: Wi-Fi (12ms) + USB (40ms with loss & duplicates)
        let wifiPath = SimulatedTransportPath(
            pathId: 1,
            label: "Wi-Fi Sim",
            interfaceName: "sim-wifi",
            isMetered: false,
            profile: SimulatedPathProfile(baseLatencyMilliseconds: 12, jitterSpanMilliseconds: 3, throughputBytesPerSecond: 2_000_000, deterministicLossEveryNFrames: 7, maxInflight: 16),
            delayScale: 0.2
        )
        let usbPath = SimulatedTransportPath(
            pathId: 2,
            label: "USB Sim",
            interfaceName: "sim-usb",
            isMetered: true,
            profile: SimulatedPathProfile(baseLatencyMilliseconds: 40, jitterSpanMilliseconds: 8, throughputBytesPerSecond: 1_200_000, deterministicLossEveryNFrames: 5, duplicateEveryNFrames: 3, maxInflight: 16),
            delayScale: 0.2
        )
        // Inject corrupted wire frame on path 1 -> AEAD must reject and client must retry cleanly!
        await wifiPath.injectCorruptedFrames(count: 1)

        await client.registerPath(wifiPath)
        await client.registerPath(usbPath)

        let payload = MultipathBenchmarkRunner.deterministicPayload(byteCount: 20_000)
        let sid = try await client.establishSession()
        let metrics = try await client.sendPayload(payload, maxRetriesPerFrame: 5)

        let reconstructed = await relay.reconstructedData(for: sid)
        XCTAssertEqual(reconstructed, payload, "Reassembled payload must match original byte-for-byte")

        let stats = await relay.sessionStats(for: sid)
        XCTAssertNotNil(stats)
        XCTAssertEqual(stats?.observedPaths, Set([1, 2]))
        XCTAssertGreaterThan(stats?.invalidFramesRejected ?? 0, 0)
        XCTAssertGreaterThan((stats?.duplicatesDropped ?? 0) + (stats?.replayFramesRejected ?? 0), 0)
        XCTAssertGreaterThan(metrics.outOfOrderFramesReordered, 0)

        await client.closeSession()
        let activeAfterClose = await relay.activeSessionCount()
        XCTAssertEqual(activeAfterClose, 0)
    }

    func testPathFailureAndRecoveryAndSessionCleanup() async throws {
        let config = TransportConfiguration(mode: .simulatedMultipathLab, schedulingMode: .latencyWeightedAggregate, maxPayloadPerFrame: 1000, sessionTimeoutSeconds: 2.0, allowMeteredPaths: true)
        let relay = TransportRelay(configuration: config)
        let client = TransportClient(configuration: config, origin: .simulated, relay: relay)

        let path1 = SimulatedTransportPath(pathId: 1, label: "Primary Sim", interfaceName: "sim-1", isMetered: false, profile: SimulatedPathProfile(baseLatencyMilliseconds: 10, maxInflight: 16), delayScale: 0.1)
        let path2 = SimulatedTransportPath(pathId: 2, label: "Secondary Sim", interfaceName: "sim-2", isMetered: true, profile: SimulatedPathProfile(baseLatencyMilliseconds: 20, maxInflight: 16), delayScale: 0.1)

        await client.registerPath(path1)
        await client.registerPath(path2)

        let sid = try await client.establishSession()
        await path2.setConnected(false) // Secondary path drops completely

        let payloadA = MultipathBenchmarkRunner.deterministicPayload(byteCount: 10_000)
        _ = try await client.sendPayload(payloadA)

        // Recover path 2 and verify both paths deliver subsequent payload
        await path2.setConnected(true)
        let payloadB = MultipathBenchmarkRunner.deterministicPayload(byteCount: 10_000)
        _ = try await client.sendPayload(payloadB)

        let combined = await relay.reconstructedData(for: sid)
        XCTAssertEqual(combined, payloadA + payloadB)

        // Verify relay session expiration cleanup works cleanly
        let removed = await relay.cleanupExpiredSessions(now: Date().addingTimeInterval(10.0))
        XCTAssertEqual(removed, 1)
        let remainingSessions = await relay.activeSessionCount()
        XCTAssertEqual(remainingSessions, 0)
    }

    func testLocalLoopbackUDPRelayEndToEnd() async throws {
        let relay = TransportRelay(configuration: .simulatedLabDefault)
        let config = TransportConfiguration(
            mode: .localLoopbackRelay,
            schedulingMode: .latencyWeightedAggregate,
            maxPayloadPerFrame: 900,
            relayIdentityPublicKey: relay.identityPublicKeyRaw,
            requireRelayAuthentication: true,
            allowMeteredPaths: true
        )
        let port = try await relay.startLocalLoopbackUDPRelay(port: 0)

        let udpPath1 = InterfacePinnedUDPPath(pathId: 1, label: "Loopback A", interfaceName: "lo0", isMetered: false, relayHost: "127.0.0.1", relayPort: port)
        let udpPath2 = InterfacePinnedUDPPath(pathId: 2, label: "Loopback B", interfaceName: "lo0", isMetered: false, relayHost: "127.0.0.1", relayPort: port)
        try await udpPath1.connect()
        try await udpPath2.connect()

        // Pass `relay: nil` to prove client communicates purely over real UDP datagrams (handshake + data + ACKs)!
        let client = TransportClient(configuration: config, origin: .localLoopbackRelay, relay: nil)
        await client.registerPath(udpPath1)
        await client.registerPath(udpPath2)

        let payload = MultipathBenchmarkRunner.deterministicPayload(byteCount: 18_000)
        let sid = try await client.establishSession()
        let hbRTTs = await client.sendHeartbeats()
        XCTAssertFalse(hbRTTs.isEmpty)

        let snap = try await client.sendPayload(payload, maxRetriesPerFrame: 3)

        let reconstructed = await relay.reconstructedData(for: sid)
        XCTAssertEqual(reconstructed, payload)
        XCTAssertEqual(snap.origin, .localLoopbackRelay)
        XCTAssertEqual(snap.authenticationStatus, .authenticatedPinnedRelay)

        await client.closeSession()
        await relay.stopLocalLoopbackUDPRelay()
    }

    func testSimulatedMultipathBenchmarkComparisonSuite() async throws {
        let results = try await MultipathBenchmarkRunner.runSimulatedComparisonSuite(payloadSizeBytes: 36_000, iterations: 3)
        XCTAssertEqual(results.count, 7)

        print("\n=== Simulated Multipath Benchmark Results (NOT real internet speed) ===")
        for item in results {
            XCTAssertTrue(item.verifiedByteForByteMatch, "Payload mismatch in \(item.scenarioName)")
            XCTAssertTrue(item.isSimulated)
            print(String(format: "• %@ (x%d): mean=%.1fms p95=%.1fms meanAgg=%.0f KB/s medAgg=%.0f KB/s transientDrop=%.1f%% appLoss=%.1f%% recovered=%llu cpu=%.2fms rss=%lluKB",
                         item.scenarioName,
                         item.iterations,
                         item.completionTimeMilliseconds,
                         item.p95TransferDelayMilliseconds,
                         item.aggregateSimulatedThroughputBytesPerSecond / 1024.0,
                         item.medianSimulatedThroughputBytesPerSecond / 1024.0,
                         item.lossRatio * 100.0,
                         item.applicationLossRatio * 100.0,
                         item.recoveredFrames,
                         item.cpuTimeMilliseconds,
                         item.peakMemoryKilobytes))
        }
    }
}
