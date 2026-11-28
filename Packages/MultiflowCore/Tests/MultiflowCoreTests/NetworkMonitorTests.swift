import XCTest
@testable import MultiflowCore

final class NetworkMonitorTests: XCTestCase {
    func testPassiveThroughputCalculationAcrossIntervals() async throws {
        // Non-standard BSD names to verify zero hardcoding of en0/en5
        let t0: UInt64 = 1_000_000_000_000
        let t1: UInt64 = t0 + 2_000_000_000 // +2.0 seconds

        let sample0 = [
            InterfaceCounterSample(
                bsdName: "en8",
                interfaceIndex: 10,
                bytesReceived: 1_000_000,
                bytesSent: 200_000,
                packetsReceived: 1_000,
                packetsSent: 400,
                monotonicTimestampNanoseconds: t0
            ),
            InterfaceCounterSample(
                bsdName: "en12",
                interfaceIndex: 15,
                bytesReceived: 500_000,
                bytesSent: 100_000,
                packetsReceived: 500,
                packetsSent: 200,
                monotonicTimestampNanoseconds: t0
            )
        ]

        let sample1 = [
            InterfaceCounterSample(
                bsdName: "en8",
                interfaceIndex: 10,
                bytesReceived: 3_000_000, // +2,000,000 bytes over 2s = 1,000,000 B/s
                bytesSent: 600_000,     // +400,000 bytes over 2s = 200,000 B/s
                packetsReceived: 2_500,
                packetsSent: 900,
                monotonicTimestampNanoseconds: t1
            ),
            InterfaceCounterSample(
                bsdName: "en12",
                interfaceIndex: 15,
                bytesReceived: 1_500_000, // +1,000,000 bytes over 2s = 500,000 B/s
                bytesSent: 300_000,     // +200,000 bytes over 2s = 100,000 B/s
                packetsReceived: 1_200,
                packetsSent: 400,
                monotonicTimestampNanoseconds: t1
            )
        ]

        let counterSource = MockMIBCounterSource(sequence: [sample0, sample1])
        let interfaces = [
            makeInfo(bsdName: "en8", kind: .wifi, isExpensive: false),
            makeInfo(bsdName: "en12", kind: .iPhoneUSB, isExpensive: true)
        ]

        let service = NetworkMonitorService(counterSource: counterSource, pathProber: MockPathProber())

        // 1. Initial baseline sample must report zero rate & isBaselineOnly == true
        let baseline = try await service.samplePassiveThroughput(for: interfaces)
        XCTAssertEqual(baseline.metricsByInterface["en8"]?.throughput?.isBaselineOnly, true)
        XCTAssertEqual(baseline.metricsByInterface["en8"]?.throughput?.downloadBytesPerSecond, 0)
        XCTAssertEqual(baseline.totalObservedDownloadBytesPerSecond, 0)

        // 2. Second sample must compute accurate upload/download rates across 2.0s interval
        let snap1 = try await service.samplePassiveThroughput(for: interfaces)
        let en8 = snap1.metricsByInterface["en8"]?.throughput
        let en12 = snap1.metricsByInterface["en12"]?.throughput

        XCTAssertEqual(en8?.isBaselineOnly, false)
        XCTAssertEqual(en8?.downloadBytesPerSecond ?? -1, 1_000_000, accuracy: 0.1)
        XCTAssertEqual(en8?.uploadBytesPerSecond ?? -1, 200_000, accuracy: 0.1)
        XCTAssertEqual(en8?.packetsReceivedPerSecond ?? -1, 750, accuracy: 0.1)

        XCTAssertEqual(en12?.downloadBytesPerSecond ?? -1, 500_000, accuracy: 0.1)
        XCTAssertEqual(en12?.uploadBytesPerSecond ?? -1, 100_000, accuracy: 0.1)

        XCTAssertEqual(snap1.totalObservedDownloadBytesPerSecond, 1_500_000, accuracy: 0.1)
        XCTAssertEqual(snap1.totalObservedUploadBytesPerSecond, 300_000, accuracy: 0.1)
    }

    func testCounterResetAndInvalidIntervalHandling() {
        var calc = ThroughputCalculator()
        let t0: UInt64 = 10_000_000_000
        let t1: UInt64 = t0 + 1_000_000_000
        let t2: UInt64 = t1 + 1_000_000_000

        // Baseline
        _ = calc.process(samples: [
            InterfaceCounterSample(bsdName: "en0", interfaceIndex: 1, bytesReceived: 5_000_000, bytesSent: 1_000_000, packetsReceived: 500, packetsSent: 100, monotonicTimestampNanoseconds: t0)
        ])

        // Invalid interval (same timestamp) -> unavailable, preserves baseline
        let invalid = calc.process(samples: [
            InterfaceCounterSample(bsdName: "en0", interfaceIndex: 1, bytesReceived: 5_500_000, bytesSent: 1_100_000, packetsReceived: 550, packetsSent: 110, monotonicTimestampNanoseconds: t0)
        ])["en0"]
        XCTAssertEqual(invalid?.origin, .unavailable)
        XCTAssertEqual(invalid?.isBaselineOnly, true)
        XCTAssertEqual(invalid?.downloadBytesPerSecond, 0)

        // Counter reset (bytesReceived dropped from 5_000_000 to 2_000) -> no underflow, reset flag set
        let reset = calc.process(samples: [
            InterfaceCounterSample(bsdName: "en0", interfaceIndex: 1, bytesReceived: 2_000, bytesSent: 500, packetsReceived: 10, packetsSent: 5, monotonicTimestampNanoseconds: t1)
        ])["en0"]
        XCTAssertEqual(reset?.counterResetDetected, true)
        XCTAssertEqual(reset?.isBaselineOnly, true)
        XCTAssertEqual(reset?.downloadBytesPerSecond, 0)

        // Post-reset tick computes clean delta from new baseline (2_000 -> 102_000 in 1.0s)
        let recovered = calc.process(samples: [
            InterfaceCounterSample(bsdName: "en0", interfaceIndex: 1, bytesReceived: 102_000, bytesSent: 20_500, packetsReceived: 110, packetsSent: 25, monotonicTimestampNanoseconds: t2)
        ])["en0"]
        XCTAssertEqual(recovered?.counterResetDetected, false)
        XCTAssertEqual(recovered?.isBaselineOnly, false)
        XCTAssertEqual(recovered?.downloadBytesPerSecond ?? -1, 100_000, accuracy: 0.1)
        XCTAssertEqual(recovered?.uploadBytesPerSecond ?? -1, 20_000, accuracy: 0.1)
    }

    func testInterfaceDisappearanceDuringMonitoringPrunesState() async throws {
        let t0: UInt64 = 1_000_000_000
        let t1: UInt64 = 2_000_000_000
        let t2: UInt64 = 3_000_000_000

        let wifi = makeInfo(bsdName: "en0", kind: .wifi, isExpensive: false)
        let usb = makeInfo(bsdName: "en5", kind: .iPhoneUSB, isExpensive: true)

        let counterSource = MockMIBCounterSource(sequence: [
            [
                InterfaceCounterSample(bsdName: "en0", interfaceIndex: 1, bytesReceived: 100, bytesSent: 100, packetsReceived: 1, packetsSent: 1, monotonicTimestampNanoseconds: t0),
                InterfaceCounterSample(bsdName: "en5", interfaceIndex: 2, bytesReceived: 100, bytesSent: 100, packetsReceived: 1, packetsSent: 1, monotonicTimestampNanoseconds: t0)
            ],
            [
                InterfaceCounterSample(bsdName: "en0", interfaceIndex: 1, bytesReceived: 1100, bytesSent: 600, packetsReceived: 10, packetsSent: 5, monotonicTimestampNanoseconds: t1)
                // en5 unplugged here
            ],
            [
                InterfaceCounterSample(bsdName: "en0", interfaceIndex: 1, bytesReceived: 2100, bytesSent: 1100, packetsReceived: 20, packetsSent: 10, monotonicTimestampNanoseconds: t2),
                // en5 reconnected with fresh baseline
                InterfaceCounterSample(bsdName: "en5", interfaceIndex: 2, bytesReceived: 50, bytesSent: 50, packetsReceived: 1, packetsSent: 1, monotonicTimestampNanoseconds: t2)
            ]
        ])

        let service = NetworkMonitorService(counterSource: counterSource, pathProber: MockPathProber())

        _ = try await service.samplePassiveThroughput(for: [wifi, usb])
        let afterDisconnect = try await service.samplePassiveThroughput(for: [wifi])
        XCTAssertNil(afterDisconnect.metricsByInterface["en5"])
        XCTAssertEqual(afterDisconnect.totalObservedDownloadBytesPerSecond, 1000, accuracy: 0.1)

        // When reconnected, en5 starts as baseline rather than treating 100 -> 50 as stale
        let afterReconnect = try await service.samplePassiveThroughput(for: [wifi, usb])
        XCTAssertEqual(afterReconnect.metricsByInterface["en5"]?.throughput?.isBaselineOnly, true)
        XCTAssertEqual(afterReconnect.metricsByInterface["en5"]?.throughput?.downloadBytesPerSecond, 0)
    }

    func testProbeRTTJitterLossAndTimeoutCalculations() {
        var calc = ProbeStatisticsCalculator(windowSize: 10)
        let target = ProbeTarget.cloudflareHTTPS

        // Sample 1: 20ms -> jitter = 0
        let m1 = calc.record(ProbeResult(interfaceName: "en0", target: target, succeeded: true, rttMilliseconds: 20.0))
        XCTAssertEqual(m1.status, .healthy)
        XCTAssertEqual(m1.smoothedJitterMilliseconds ?? -1, 0.0, accuracy: 0.001)

        // Sample 2: 36ms -> |D| = 16ms -> J = 0 + (16 - 0)/16 = 1.0ms
        let m2 = calc.record(ProbeResult(interfaceName: "en0", target: target, succeeded: true, rttMilliseconds: 36.0))
        XCTAssertEqual(m2.averageRTTMilliseconds ?? -1, 28.0, accuracy: 0.001)
        XCTAssertEqual(m2.minRTTMilliseconds ?? -1, 20.0, accuracy: 0.001)
        XCTAssertEqual(m2.smoothedJitterMilliseconds ?? -1, 1.0, accuracy: 0.001)

        // Sample 3: timeout -> 1/3 loss (33.3%) -> degraded
        let m3 = calc.record(ProbeResult(interfaceName: "en0", target: target, succeeded: false, timedOut: true, failureReason: "Timed out"))
        XCTAssertEqual(m3.status, .degraded)
        XCTAssertEqual(m3.packetLossPercent, 100.0 / 3.0, accuracy: 0.1)
        XCTAssertEqual(m3.successfulProbes, 2)
        XCTAssertEqual(m3.totalProbes, 3)

        // Interface with only failures transitions to unreachable (timeout) or failed (error)
        var failCalc = ProbeStatisticsCalculator()
        let f1 = failCalc.record(ProbeResult(interfaceName: "en5", target: target, succeeded: false, timedOut: true, failureReason: "Timed out"))
        XCTAssertEqual(f1.status, .unreachable)
        XCTAssertEqual(f1.packetLossPercent, 100.0)

        let f2 = failCalc.record(ProbeResult(interfaceName: "en5", target: target, succeeded: false, timedOut: false, failureReason: "ENETDOWN"))
        XCTAssertEqual(f2.status, .failed("ENETDOWN"))
    }

    func testCellularDataProtectionEnforcesOptInForIPhoneUSB() async {
        let wifi = makeInfo(bsdName: "en0", kind: .wifi, isExpensive: false)
        let usb = makeInfo(bsdName: "en5", kind: .iPhoneUSB, isExpensive: true)

        let prober = MockPathProber()
        let service = NetworkMonitorService(
            counterSource: MockMIBCounterSource(),
            pathProber: prober,
            policy: .lightweightUnmetered
        )

        // Background/batch probe with no cellular opt-in must probe Wi-Fi ONLY and skip iPhone USB
        let metrics = await service.probeEligibleInterfaces([wifi, usb])
        XCTAssertEqual(prober.recordedProbedInterfaces(), ["en0"])
        XCTAssertEqual(metrics["en0"]?.status, .healthy)
        XCTAssertEqual(metrics["en5"]?.status, .optInRequiredForCellular)

        // Explicit user opt-in executes probe on iPhone USB without touching default passive policy
        let optInUSB = await service.probeInterface(usb, explicitOptIn: true)
        XCTAssertEqual(prober.recordedProbedInterfaces(), ["en0", "en5"])
        XCTAssertEqual(optInUSB.status, .healthy)
    }

    func testLiveSystemMIBCounterReaderSmokeTest() async throws {
        let reader = SystemMIBCounterReader()
        let samples = try await reader.readCounters()
        XCTAssertFalse(samples.isEmpty)
        XCTAssertTrue(samples.contains(where: { $0.bsdName == "lo0" }))
    }

    private func makeInfo(bsdName: String, kind: InterfaceKind, isExpensive: Bool) -> NetworkInterfaceInfo {
        NetworkInterfaceInfo(
            bsdName: bsdName,
            displayName: kind.displayLabel,
            index: 1,
            kind: kind,
            status: .up,
            isUp: true,
            isRunning: true,
            isExpensive: isExpensive,
            addresses: [IPAddressInfo(address: "10.0.0.2", family: .ipv4)]
        )
    }
}
