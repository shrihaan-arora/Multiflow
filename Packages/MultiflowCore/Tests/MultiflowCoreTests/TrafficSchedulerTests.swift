import XCTest
@testable import MultiflowCore

final class TrafficSchedulerTests: XCTestCase {
    private let scheduler = TrafficScheduler()

    func testCellularDisallowedNeverRecommendsMeteredInterface() {
        let wifi = makeManaged(bsdName: "en0", kind: .wifi, health: .healthy, rttMs: 22, jitterMs: 3, lossPercent: 0, isDefault: true, isMetered: false)
        let usb = makeManaged(bsdName: "en5", kind: .iPhoneUSB, health: .healthy, rttMs: 12, jitterMs: 1, lossPercent: 0, isDefault: false, isMetered: true)

        // Both present under .disallowed -> Wi-Fi preferred, iPhone USB blocked with permission message
        let reportBoth = scheduler.evaluate(interfaces: [wifi, usb], policy: .disallowed)
        XCTAssertEqual(reportBoth.preferredInterfaceBSD, "en0")
        XCTAssertNil(reportBoth.secondaryInterfaceBSD)
        XCTAssertEqual(reportBoth.outcome, .singlePreferredPath)
        XCTAssertEqual(
            reportBoth.evaluations.first(where: { $0.bsdName == "en5" })?.recommendation,
            .cellularUsageRequiresPermission
        )

        // Only USB available while .disallowed -> must STILL refuse recommending cellular
        let reportUSBOnly = scheduler.evaluate(interfaces: [usb], policy: .disallowed)
        XCTAssertNil(reportUSBOnly.preferredInterfaceBSD)
        XCTAssertEqual(reportUSBOnly.outcome, .cellularPermissionRequired)
        XCTAssertEqual(reportUSBOnly.evaluations.first?.recommendation, .cellularUsageRequiresPermission)
    }

    func testFailoverOnlyPrefersCollegeWiFiOverIPhoneUSB() {
        let wifi = makeManaged(bsdName: "en0", kind: .wifi, health: .healthy, rttMs: 35, jitterMs: 4, lossPercent: 0, isDefault: true, isMetered: false)
        let usb = makeManaged(bsdName: "en5", kind: .iPhoneUSB, health: .healthy, rttMs: 30, jitterMs: 3, lossPercent: 0, isDefault: false, isMetered: true)

        let report = scheduler.evaluate(interfaces: [wifi, usb], policy: .failoverOnly)
        XCTAssertEqual(report.preferredInterfaceBSD, "en0")
        XCTAssertEqual(report.secondaryInterfaceBSD, "en5")
        XCTAssertEqual(report.outcome, .preferredAndSecondaryAvailable)

        // If Wi-Fi becomes unreachable, iPhone USB becomes preferred under failoverOnly opt-in
        let deadWiFi = makeManaged(bsdName: "en0", kind: .wifi, health: .unreachable, rttMs: nil, jitterMs: nil, lossPercent: 100, isDefault: true, isMetered: false)
        let failoverReport = scheduler.evaluate(interfaces: [deadWiFi, usb], policy: .failoverOnly)
        XCTAssertEqual(failoverReport.preferredInterfaceBSD, "en5")
        XCTAssertEqual(failoverReport.evaluations.first(where: { $0.bsdName == "en0" })?.recommendation, .avoidPath)
    }

    func testDeterministicTieBreakingAndMissingMetrics() {
        // Two unmetered healthy interfaces with identical metrics (nil probes) -> default route breaks tie
        let ifaceA = makeManaged(bsdName: "en7", kind: .wiredEthernet, health: .connectingOrUnknown, rttMs: nil, jitterMs: nil, lossPercent: 0, isDefault: false, isMetered: false)
        let ifaceB = makeManaged(bsdName: "en9", kind: .wifi, health: .connectingOrUnknown, rttMs: nil, jitterMs: nil, lossPercent: 0, isDefault: true, isMetered: false)

        let report = scheduler.evaluate(interfaces: [ifaceA, ifaceB], policy: .disallowed)
        XCTAssertEqual(report.preferredInterfaceBSD, "en9")
        XCTAssertEqual(report.secondaryInterfaceBSD, "en7")

        // Equal default status & missing metrics -> lexical BSD tie-breaker
        let ifaceC = makeManaged(bsdName: "en3", kind: .wifi, health: .connectingOrUnknown, rttMs: nil, jitterMs: nil, lossPercent: 0, isDefault: false, isMetered: false)
        let tieReport = scheduler.evaluate(interfaces: [ifaceA, ifaceC], policy: .disallowed)
        XCTAssertEqual(tieReport.preferredInterfaceBSD, "en3")
    }

    func testUnconfiguredThunderboltOrEthernetNeverBeatsConnectedWiFi() {
        // Reproduces real Apple Silicon host topology where en1/en2 Thunderbolt interfaces have no IP.
        let unconfiguredThunderbolt = ManagedInterfaceState(
            info: NetworkInterfaceInfo(
                bsdName: "en1",
                displayName: "Thunderbolt 1",
                index: 5,
                kind: .wiredEthernet,
                status: .up,
                isUp: true,
                isRunning: true,
                addresses: []
            ),
            metrics: nil,
            health: ConnectionHealthAssessment(health: .connectingOrUnknown, reasons: [.noValidAddress])
        )
        let degradedWiFi = makeManaged(bsdName: "en0", kind: .wifi, health: .degraded, rttMs: 280, jitterMs: 12, lossPercent: 0, isDefault: true, isMetered: false)

        let report = scheduler.evaluate(interfaces: [unconfiguredThunderbolt, degradedWiFi], policy: .disallowed)
        XCTAssertEqual(report.preferredInterfaceBSD, "en0")
        XCTAssertNil(report.secondaryInterfaceBSD)
        XCTAssertEqual(report.evaluations.first(where: { $0.bsdName == "en1" })?.recommendation, .avoidPath)
        XCTAssertEqual(report.evaluations.first(where: { $0.bsdName == "en1" })?.score, 0)
    }

    private func makeManaged(
        bsdName: String,
        kind: InterfaceKind,
        health: ConnectionHealth,
        rttMs: Double?,
        jitterMs: Double?,
        lossPercent: Double,
        isDefault: Bool,
        isMetered: Bool
    ) -> ManagedInterfaceState {
        let info = NetworkInterfaceInfo(
            bsdName: bsdName,
            displayName: kind.displayLabel,
            index: 1,
            kind: kind,
            status: health == .disconnected ? .down : .up,
            isUp: health != .disconnected,
            isRunning: health != .disconnected,
            isExpensive: isMetered,
            isDefaultRoute: isDefault,
            addresses: [IPAddressInfo(address: "10.0.0.10", family: .ipv4)],
            ipv4Gateway: "10.0.0.1",
            nominalSpeedBitsPerSecond: 500_000_000
        )

        let probeStatus: ProbeHealthStatus = {
            switch health {
            case .healthy: return .healthy
            case .degraded: return .degraded
            case .unreachable, .captivePortalSuspected: return .unreachable
            case .connectingOrUnknown: return .idle
            case .disconnected: return .idle
            }
        }()

        let metrics = InterfaceMetricsSnapshot(
            bsdName: bsdName,
            throughput: nil,
            probe: ProbeMetrics(
                interfaceName: bsdName,
                status: probeStatus,
                lastRTTMilliseconds: rttMs,
                averageRTTMilliseconds: rttMs,
                minRTTMilliseconds: rttMs,
                smoothedJitterMilliseconds: jitterMs,
                packetLossPercent: lossPercent,
                successfulProbes: rttMs == nil ? 0 : 10,
                totalProbes: rttMs == nil ? 0 : 10,
                origin: rttMs == nil ? .unavailable : .measured
            )
        )

        let reasons: [HealthReason] = health == .healthy ? [.healthyMeasurements] : [.awaitingProbe]
        return ManagedInterfaceState(
            info: info,
            metrics: metrics,
            health: ConnectionHealthAssessment(health: health, reasons: reasons)
        )
    }
}
