import Foundation

/// Single scenario output from the deterministic simulated or physical multipath benchmark harness.
public struct SimulatedBenchmarkScenarioResult: Identifiable, Codable, Sendable, Equatable {
    public var id: String { scenarioName }
    public let scenarioName: String
    public let payloadBytes: Int
    public let verifiedByteForByteMatch: Bool
    public let completionTimeMilliseconds: Double
    public let aggregateSimulatedThroughputBytesPerSecond: Double
    public let perPathThroughputBytesPerSecond: [UInt8: Double]
    public let framesSent: UInt64
    public let framesDropped: UInt64
    public let outOfOrderFramesReordered: UInt64
    public let duplicateFramesDropped: UInt64
    public let replayFramesRejected: UInt64
    public let estimatedReassemblyDelayMilliseconds: Double
    public let recoveryTimeMilliseconds: Double?
    public let isSimulated: Bool

    public init(
        scenarioName: String,
        payloadBytes: Int,
        verifiedByteForByteMatch: Bool,
        completionTimeMilliseconds: Double,
        aggregateSimulatedThroughputBytesPerSecond: Double,
        perPathThroughputBytesPerSecond: [UInt8: Double],
        framesSent: UInt64,
        framesDropped: UInt64,
        outOfOrderFramesReordered: UInt64,
        duplicateFramesDropped: UInt64,
        replayFramesRejected: UInt64 = 0,
        estimatedReassemblyDelayMilliseconds: Double,
        recoveryTimeMilliseconds: Double?,
        isSimulated: Bool = true
    ) {
        self.scenarioName = scenarioName
        self.payloadBytes = payloadBytes
        self.verifiedByteForByteMatch = verifiedByteForByteMatch
        self.completionTimeMilliseconds = completionTimeMilliseconds
        self.aggregateSimulatedThroughputBytesPerSecond = aggregateSimulatedThroughputBytesPerSecond
        self.perPathThroughputBytesPerSecond = perPathThroughputBytesPerSecond
        self.framesSent = framesSent
        self.framesDropped = framesDropped
        self.outOfOrderFramesReordered = outOfOrderFramesReordered
        self.duplicateFramesDropped = duplicateFramesDropped
        self.replayFramesRejected = replayFramesRejected
        self.estimatedReassemblyDelayMilliseconds = estimatedReassemblyDelayMilliseconds
        self.recoveryTimeMilliseconds = recoveryTimeMilliseconds
        self.isSimulated = isSimulated
    }
}

/// Deterministic benchmark suite comparing 1-path, 2-path equal, 2-path unequal,
/// and mid-transfer failover scenarios under strictly simulated network conditions.
public enum MultipathBenchmarkRunner {
    public static func runSimulatedComparisonSuite(payloadSizeBytes: Int = 48_000) async throws -> [SimulatedBenchmarkScenarioResult] {
        let payload = deterministicPayload(byteCount: payloadSizeBytes)

        let single = try await runScenario(
            name: "Single Path (Simulated Wi-Fi)",
            payload: payload,
            pathConfigs: [
                (1, "Wi-Fi Sim", "sim-wifi", false, SimulatedPathProfile(baseLatencyMilliseconds: 22, jitterSpanMilliseconds: 3, throughputBytesPerSecond: 2_000_000, maxInflight: 32))
            ],
            delayScale: 0.25,
            failPathIdMidTransfer: nil
        )

        let dualEqual = try await runScenario(
            name: "Dual Symmetric Paths (Simulated)",
            payload: payload,
            pathConfigs: [
                (1, "Wi-Fi Sim", "sim-wifi", false, SimulatedPathProfile(baseLatencyMilliseconds: 22, jitterSpanMilliseconds: 3, throughputBytesPerSecond: 2_000_000, maxInflight: 32)),
                (2, "USB Sim", "sim-usb", true, SimulatedPathProfile(baseLatencyMilliseconds: 24, jitterSpanMilliseconds: 4, throughputBytesPerSecond: 2_000_000, maxInflight: 32))
            ],
            delayScale: 0.25,
            failPathIdMidTransfer: nil
        )

        let dualUnequal = try await runScenario(
            name: "Dual Unequal Paths (Wi-Fi 22ms + USB 65ms)",
            payload: payload,
            pathConfigs: [
                (1, "Wi-Fi Sim", "sim-wifi", false, SimulatedPathProfile(baseLatencyMilliseconds: 22, jitterSpanMilliseconds: 4, throughputBytesPerSecond: 2_500_000, maxInflight: 32)),
                (2, "USB Sim", "sim-usb", true, SimulatedPathProfile(baseLatencyMilliseconds: 65, jitterSpanMilliseconds: 10, throughputBytesPerSecond: 1_200_000, maxInflight: 24))
            ],
            delayScale: 0.25,
            failPathIdMidTransfer: nil
        )

        let midTransferFail = try await runScenario(
            name: "Dual Paths With Mid-Transfer Path Failure",
            payload: payload,
            pathConfigs: [
                (1, "Wi-Fi Sim", "sim-wifi", false, SimulatedPathProfile(baseLatencyMilliseconds: 22, jitterSpanMilliseconds: 4, throughputBytesPerSecond: 2_500_000, maxInflight: 32)),
                (2, "USB Sim", "sim-usb", true, SimulatedPathProfile(baseLatencyMilliseconds: 45, jitterSpanMilliseconds: 8, throughputBytesPerSecond: 1_500_000, maxInflight: 24))
            ],
            delayScale: 0.25,
            failPathIdMidTransfer: 2
        )

        return [single, dualEqual, dualUnequal, midTransferFail]
    }

    public static func runScenario(
        name: String,
        payload: Data,
        pathConfigs: [(UInt8, String, String, Bool, SimulatedPathProfile)],
        delayScale: Double = 0.25,
        failPathIdMidTransfer: UInt8?
    ) async throws -> SimulatedBenchmarkScenarioResult {
        let relay = TransportRelay(configuration: .simulatedLabDefault)
        let config = TransportConfiguration(
            mode: .simulatedMultipathLab,
            schedulingMode: .latencyWeightedAggregate,
            maxPayloadPerFrame: 1200,
            reorderTimeoutMilliseconds: 120,
            maxReorderWindowFrames: 512,
            maxInflightFramesPerPath: 32,
            relayIdentityPublicKey: relay.identityPublicKeyRaw,
            requireRelayAuthentication: true,
            allowMeteredPaths: true,
            maxMeteredTrafficShare: 0.50
        )

        let client = TransportClient(configuration: config, origin: .simulated, relay: relay)

        var simLinks: [UInt8: SimulatedTransportPath] = [:]
        for (id, label, ifName, metered, profile) in pathConfigs {
            let link = SimulatedTransportPath(
                pathId: id,
                label: label,
                interfaceName: ifName,
                isMetered: metered,
                profile: profile,
                delayScale: delayScale
            )
            simLinks[id] = link
            await client.registerPath(link)
        }

        let sid = try await client.establishSession()

        var failTask: Task<Double?, Never>?
        if let targetId = failPathIdMidTransfer, let failingLink = simLinks[targetId] {
            failTask = Task {
                let clock = ContinuousClock()
                let t0 = clock.now
                try? await Task.sleep(nanoseconds: 15_000_000)
                await failingLink.setConnected(false)
                let elapsed = t0.duration(to: clock.now)
                return Double(elapsed.components.seconds) * 1000.0 + Double(elapsed.components.attoseconds) / 1e15
            }
        }

        let metrics = try await client.sendPayload(payload, maxRetriesPerFrame: 4)
        let recoveryElapsed = await failTask?.value
        let reconstructed = await relay.reconstructedData(for: sid)
        let matched = (reconstructed == payload)

        let totalDrops = metrics.paths.reduce(UInt64(0)) { $0 + $1.framesDropped }
        let durationMs = max(0.1, metrics.lastTransferDurationMilliseconds ?? 1.0)
        var perPathRates: [UInt8: Double] = [:]
        for p in metrics.paths {
            perPathRates[p.pathId] = Double(p.bytesDelivered) / (durationMs / 1000.0)
        }

        let measuredDelay = metrics.reassemblyDelayMilliseconds
        let minRTT = metrics.paths.map(\.ewmaRTTMilliseconds).min() ?? 0
        let maxRTT = metrics.paths.map(\.ewmaRTTMilliseconds).max() ?? 0
        let reassemblyDelayEstimate = measuredDelay > 0 ? measuredDelay : max(0, maxRTT - minRTT)

        await client.closeSession()

        return SimulatedBenchmarkScenarioResult(
            scenarioName: name,
            payloadBytes: payload.count,
            verifiedByteForByteMatch: matched,
            completionTimeMilliseconds: durationMs,
            aggregateSimulatedThroughputBytesPerSecond: metrics.aggregateThroughputBytesPerSecond,
            perPathThroughputBytesPerSecond: perPathRates,
            framesSent: metrics.totalFramesSent,
            framesDropped: totalDrops,
            outOfOrderFramesReordered: metrics.outOfOrderFramesReordered,
            duplicateFramesDropped: metrics.duplicateFramesDropped,
            replayFramesRejected: metrics.replayFramesRejected,
            estimatedReassemblyDelayMilliseconds: reassemblyDelayEstimate,
            recoveryTimeMilliseconds: recoveryElapsed
        )
    }

    public static func deterministicPayload(byteCount: Int) -> Data {
        var data = Data(capacity: byteCount)
        for i in 0..<byteCount {
            data.append(UInt8((i * 31 + 17) & 0xFF))
        }
        return data
    }
}
