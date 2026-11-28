import Foundation
import Darwin

/// Repeatable benchmark scenario output capturing mean/median throughput, P95 transfer latency,
/// reassembly delay, loss ratio, CPU time, peak resident memory, and recovery latency.
public struct SimulatedBenchmarkScenarioResult: Identifiable, Codable, Sendable, Equatable {
    public var id: String { scenarioName }
    public let scenarioName: String
    public let payloadBytes: Int
    public let iterations: Int
    public let verifiedByteForByteMatch: Bool
    public let completionTimeMilliseconds: Double
    public let p95TransferDelayMilliseconds: Double
    public let aggregateSimulatedThroughputBytesPerSecond: Double
    public let medianSimulatedThroughputBytesPerSecond: Double
    public let perPathThroughputBytesPerSecond: [UInt8: Double]
    public let framesSent: UInt64
    public let framesDropped: UInt64
    public let initialFramesPlanned: UInt64
    public let retransmittedFrames: UInt64
    public let recoveredFrames: UInt64
    public let unrecoverableFrames: UInt64
    /// Fraction of raw wire attempts dropped transiently before retransmission recovery (`framesDropped / framesSent`).
    public let lossRatio: Double
    /// Final application payload loss ratio after recovery (`unrecoverableFrames / initialFramesPlanned`; 0.0 when matched byte-for-byte).
    public let applicationLossRatio: Double
    public let outOfOrderFramesReordered: UInt64
    public let duplicateFramesDropped: UInt64
    public let replayFramesRejected: UInt64
    public let estimatedReassemblyDelayMilliseconds: Double
    public let recoveryTimeMilliseconds: Double?
    public let cpuTimeMilliseconds: Double
    public let peakMemoryKilobytes: UInt64
    public let isSimulated: Bool

    public init(
        scenarioName: String,
        payloadBytes: Int,
        iterations: Int = 1,
        verifiedByteForByteMatch: Bool,
        completionTimeMilliseconds: Double,
        p95TransferDelayMilliseconds: Double? = nil,
        aggregateSimulatedThroughputBytesPerSecond: Double,
        medianSimulatedThroughputBytesPerSecond: Double? = nil,
        perPathThroughputBytesPerSecond: [UInt8: Double],
        framesSent: UInt64,
        framesDropped: UInt64,
        initialFramesPlanned: UInt64 = 0,
        retransmittedFrames: UInt64 = 0,
        recoveredFrames: UInt64 = 0,
        unrecoverableFrames: UInt64 = 0,
        lossRatio: Double? = nil,
        applicationLossRatio: Double? = nil,
        outOfOrderFramesReordered: UInt64,
        duplicateFramesDropped: UInt64,
        replayFramesRejected: UInt64 = 0,
        estimatedReassemblyDelayMilliseconds: Double,
        recoveryTimeMilliseconds: Double?,
        cpuTimeMilliseconds: Double = 0,
        peakMemoryKilobytes: UInt64 = 0,
        isSimulated: Bool = true
    ) {
        self.scenarioName = scenarioName
        self.payloadBytes = payloadBytes
        self.iterations = max(1, iterations)
        self.verifiedByteForByteMatch = verifiedByteForByteMatch
        self.completionTimeMilliseconds = completionTimeMilliseconds
        self.p95TransferDelayMilliseconds = p95TransferDelayMilliseconds ?? completionTimeMilliseconds
        self.aggregateSimulatedThroughputBytesPerSecond = aggregateSimulatedThroughputBytesPerSecond
        self.medianSimulatedThroughputBytesPerSecond = medianSimulatedThroughputBytesPerSecond ?? aggregateSimulatedThroughputBytesPerSecond
        self.perPathThroughputBytesPerSecond = perPathThroughputBytesPerSecond
        self.framesSent = framesSent
        self.framesDropped = framesDropped
        self.initialFramesPlanned = initialFramesPlanned > 0 ? initialFramesPlanned : framesSent
        self.retransmittedFrames = retransmittedFrames
        self.recoveredFrames = recoveredFrames
        self.unrecoverableFrames = unrecoverableFrames
        self.lossRatio = lossRatio ?? (framesSent > 0 ? Double(framesDropped) / Double(framesSent) : 0)
        self.applicationLossRatio = applicationLossRatio ?? (verifiedByteForByteMatch ? 0.0 : (self.initialFramesPlanned > 0 ? Double(unrecoverableFrames) / Double(self.initialFramesPlanned) : 0.0))
        self.outOfOrderFramesReordered = outOfOrderFramesReordered
        self.duplicateFramesDropped = duplicateFramesDropped
        self.replayFramesRejected = replayFramesRejected
        self.estimatedReassemblyDelayMilliseconds = estimatedReassemblyDelayMilliseconds
        self.recoveryTimeMilliseconds = recoveryTimeMilliseconds
        self.cpuTimeMilliseconds = cpuTimeMilliseconds
        self.peakMemoryKilobytes = peakMemoryKilobytes
        self.isSimulated = isSimulated
    }
}

/// Deterministic Milestone 13.2 benchmark suite comparing 7 simulated network conditions
/// across repeated runs and reporting mean/median throughput, P95 delay, loss, CPU time, and peak RSS memory.
public enum MultipathBenchmarkRunner {
    public static func runSimulatedComparisonSuite(
        payloadSizeBytes: Int = 48_000,
        iterations: Int = 3
    ) async throws -> [SimulatedBenchmarkScenarioResult] {
        let payload = deterministicPayload(byteCount: payloadSizeBytes)

        let scenarios: [(String, [(UInt8, String, String, Bool, SimulatedPathProfile)], UInt8?, Bool)] = [
            (
                "Single Wi-Fi (Simulated)",
                [(1, "Wi-Fi Sim", "sim-wifi", false, SimulatedPathProfile(baseLatencyMilliseconds: 22, jitterSpanMilliseconds: 3, throughputBytesPerSecond: 2_200_000, maxInflight: 32))],
                nil, false
            ),
            (
                "Single USB Tether (Simulated)",
                [(2, "USB Sim", "sim-usb", true, SimulatedPathProfile(baseLatencyMilliseconds: 50, jitterSpanMilliseconds: 8, throughputBytesPerSecond: 1_200_000, maxInflight: 24))],
                nil, false
            ),
            (
                "Dual Symmetric Paths (Simulated)",
                [
                    (1, "Wi-Fi Sim", "sim-wifi", false, SimulatedPathProfile(baseLatencyMilliseconds: 22, jitterSpanMilliseconds: 3, throughputBytesPerSecond: 2_200_000, maxInflight: 32)),
                    (2, "USB Sim", "sim-usb", true, SimulatedPathProfile(baseLatencyMilliseconds: 24, jitterSpanMilliseconds: 4, throughputBytesPerSecond: 2_200_000, maxInflight: 32))
                ],
                nil, false
            ),
            (
                "Dual Asymmetric Paths (Wi-Fi 22ms + USB 65ms)",
                [
                    (1, "Wi-Fi Sim", "sim-wifi", false, SimulatedPathProfile(baseLatencyMilliseconds: 22, jitterSpanMilliseconds: 4, throughputBytesPerSecond: 2_500_000, maxInflight: 32)),
                    (2, "USB Sim", "sim-usb", true, SimulatedPathProfile(baseLatencyMilliseconds: 65, jitterSpanMilliseconds: 10, throughputBytesPerSecond: 1_200_000, maxInflight: 24))
                ],
                nil, false
            ),
            (
                "Dual Paths With Latency Spikes (Simulated)",
                [
                    (1, "Wi-Fi Sim", "sim-wifi", false, SimulatedPathProfile(baseLatencyMilliseconds: 22, jitterSpanMilliseconds: 22, throughputBytesPerSecond: 2_400_000, maxInflight: 32)),
                    (2, "USB Spike Sim", "sim-usb", true, SimulatedPathProfile(baseLatencyMilliseconds: 55, jitterSpanMilliseconds: 35, throughputBytesPerSecond: 1_400_000, maxInflight: 24))
                ],
                nil, false
            ),
            (
                "Dual Paths With Packet Loss (Simulated)",
                [
                    (1, "Wi-Fi Lossy Sim", "sim-wifi", false, SimulatedPathProfile(baseLatencyMilliseconds: 22, jitterSpanMilliseconds: 4, throughputBytesPerSecond: 2_400_000, deterministicLossEveryNFrames: 8, maxInflight: 32)),
                    (2, "USB Lossy Sim", "sim-usb", true, SimulatedPathProfile(baseLatencyMilliseconds: 48, jitterSpanMilliseconds: 8, throughputBytesPerSecond: 1_400_000, deterministicLossEveryNFrames: 6, maxInflight: 24))
                ],
                nil, false
            ),
            (
                "Dual Paths With Failure & Recovery (Simulated)",
                [
                    (1, "Wi-Fi Sim", "sim-wifi", false, SimulatedPathProfile(baseLatencyMilliseconds: 22, jitterSpanMilliseconds: 4, throughputBytesPerSecond: 2_500_000, maxInflight: 32)),
                    (2, "USB Sim", "sim-usb", true, SimulatedPathProfile(baseLatencyMilliseconds: 45, jitterSpanMilliseconds: 8, throughputBytesPerSecond: 1_500_000, maxInflight: 24))
                ],
                2, true
            )
        ]

        var results: [SimulatedBenchmarkScenarioResult] = []
        for (name, pathConfigs, failId, recoverMid) in scenarios {
            let entry = try await runRepeatedScenario(
                name: name,
                payload: payload,
                pathConfigs: pathConfigs,
                iterations: iterations,
                delayScale: 0.20,
                failPathIdMidTransfer: failId,
                recoverAfterFailure: recoverMid
            )
            results.append(entry)
        }
        return results
    }

    public static func runRepeatedScenario(
        name: String,
        payload: Data,
        pathConfigs: [(UInt8, String, String, Bool, SimulatedPathProfile)],
        iterations: Int = 3,
        delayScale: Double = 0.20,
        failPathIdMidTransfer: UInt8? = nil,
        recoverAfterFailure: Bool = false
    ) async throws -> SimulatedBenchmarkScenarioResult {
        let count = max(1, iterations)
        var runs: [SimulatedBenchmarkScenarioResult] = []
        for _ in 0..<count {
            let r = try await runScenario(
                name: name,
                payload: payload,
                pathConfigs: pathConfigs,
                delayScale: delayScale,
                failPathIdMidTransfer: failPathIdMidTransfer,
                recoverAfterFailure: recoverAfterFailure
            )
            runs.append(r)
        }

        let durations = runs.map(\.completionTimeMilliseconds).sorted()
        let throughputs = runs.map(\.aggregateSimulatedThroughputBytesPerSecond).sorted()
        let meanDur = durations.reduce(0, +) / Double(durations.count)
        let meanTP = throughputs.reduce(0, +) / Double(throughputs.count)
        let medianTP = throughputs[throughputs.count / 2]
        let p95Index = min(durations.count - 1, Int(ceil(Double(durations.count) * 0.95)) - 1)
        let p95Delay = durations[max(0, p95Index)]

        let avgReassembly = runs.map(\.estimatedReassemblyDelayMilliseconds).reduce(0, +) / Double(runs.count)
        let recoveryVals = runs.compactMap(\.recoveryTimeMilliseconds)
        let avgRecovery = recoveryVals.isEmpty ? nil : (recoveryVals.reduce(0, +) / Double(recoveryVals.count))

        let last = runs.last!
        let avgCPU = runs.map(\.cpuTimeMilliseconds).reduce(0, +) / Double(runs.count)

        return SimulatedBenchmarkScenarioResult(
            scenarioName: name,
            payloadBytes: payload.count,
            iterations: count,
            verifiedByteForByteMatch: runs.allSatisfy(\.verifiedByteForByteMatch),
            completionTimeMilliseconds: meanDur,
            p95TransferDelayMilliseconds: p95Delay,
            aggregateSimulatedThroughputBytesPerSecond: meanTP,
            medianSimulatedThroughputBytesPerSecond: medianTP,
            perPathThroughputBytesPerSecond: last.perPathThroughputBytesPerSecond,
            framesSent: last.framesSent,
            framesDropped: last.framesDropped,
            initialFramesPlanned: last.initialFramesPlanned,
            retransmittedFrames: last.retransmittedFrames,
            recoveredFrames: last.recoveredFrames,
            unrecoverableFrames: last.unrecoverableFrames,
            lossRatio: last.lossRatio,
            applicationLossRatio: runs.allSatisfy(\.verifiedByteForByteMatch) ? 0.0 : last.applicationLossRatio,
            outOfOrderFramesReordered: last.outOfOrderFramesReordered,
            duplicateFramesDropped: last.duplicateFramesDropped,
            replayFramesRejected: last.replayFramesRejected,
            estimatedReassemblyDelayMilliseconds: avgReassembly,
            recoveryTimeMilliseconds: avgRecovery,
            cpuTimeMilliseconds: avgCPU,
            peakMemoryKilobytes: last.peakMemoryKilobytes,
            isSimulated: true
        )
    }

    public static func runScenario(
        name: String,
        payload: Data,
        pathConfigs: [(UInt8, String, String, Bool, SimulatedPathProfile)],
        delayScale: Double = 0.25,
        failPathIdMidTransfer: UInt8?,
        recoverAfterFailure: Bool = false
    ) async throws -> SimulatedBenchmarkScenarioResult {
        let (cpuBeforeMs, _) = processResourceUsage()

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
                try? await Task.sleep(nanoseconds: 8_000_000)
                await failingLink.setConnected(false)
                if recoverAfterFailure {
                    try? await Task.sleep(nanoseconds: 6_000_000)
                    await failingLink.setConnected(true)
                }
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
        let (cpuAfterMs, rssKB) = processResourceUsage()

        return SimulatedBenchmarkScenarioResult(
            scenarioName: name,
            payloadBytes: payload.count,
            iterations: 1,
            verifiedByteForByteMatch: matched,
            completionTimeMilliseconds: durationMs,
            p95TransferDelayMilliseconds: durationMs,
            aggregateSimulatedThroughputBytesPerSecond: metrics.aggregateThroughputBytesPerSecond,
            medianSimulatedThroughputBytesPerSecond: metrics.aggregateThroughputBytesPerSecond,
            perPathThroughputBytesPerSecond: perPathRates,
            framesSent: metrics.totalFramesSent,
            framesDropped: totalDrops,
            initialFramesPlanned: metrics.initialFramesPlanned,
            retransmittedFrames: metrics.retransmittedFrames,
            recoveredFrames: metrics.recoveredFrames,
            unrecoverableFrames: matched ? 0 : metrics.unrecoverableFrames,
            lossRatio: metrics.totalFramesSent > 0 ? Double(totalDrops) / Double(metrics.totalFramesSent) : 0,
            applicationLossRatio: matched ? 0.0 : metrics.applicationLossRatio,
            outOfOrderFramesReordered: metrics.outOfOrderFramesReordered,
            duplicateFramesDropped: metrics.duplicateFramesDropped,
            replayFramesRejected: metrics.replayFramesRejected,
            estimatedReassemblyDelayMilliseconds: reassemblyDelayEstimate,
            recoveryTimeMilliseconds: recoveryElapsed,
            cpuTimeMilliseconds: max(0, cpuAfterMs - cpuBeforeMs),
            peakMemoryKilobytes: rssKB,
            isSimulated: true
        )
    }

    private static func processResourceUsage() -> (cpuMs: Double, peakRSSKB: UInt64) {
        var usage = rusage()
        guard getrusage(RUSAGE_SELF, &usage) == 0 else {
            return (0, 0)
        }
        let userMs = Double(usage.ru_utime.tv_sec) * 1000.0 + Double(usage.ru_utime.tv_usec) / 1000.0
        let sysMs = Double(usage.ru_stime.tv_sec) * 1000.0 + Double(usage.ru_stime.tv_usec) / 1000.0
        return (userMs + sysMs, UInt64(max(0, usage.ru_maxrss)) / 1024)
    }

    public static func deterministicPayload(byteCount: Int) -> Data {
        var data = Data(capacity: byteCount)
        for i in 0..<byteCount {
            data.append(UInt8((i * 31 + 17) & 0xFF))
        }
        return data
    }
}
