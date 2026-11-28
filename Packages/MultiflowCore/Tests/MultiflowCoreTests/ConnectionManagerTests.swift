import XCTest
@testable import MultiflowCore

final class ConnectionManagerTests: XCTestCase {
    func testInterfaceLifecycleWiFiToUSBTransitionAndDisconnection() async throws {
        let wifi = NetworkTestFixtures.wifiInterface(bsdName: "en0", index: 11)
        let usb = NetworkTestFixtures.iPhoneUSBInterface(bsdName: "en5", index: 19)

        let dataSource = MockInterfaceDataSource(interfaces: [wifi])
        let routeReader = MockRouteTableReader(routes: [
            makeDefaultRoute(bsdName: "en0", index: 11, gateway: "10.42.0.1", scoped: false)
        ])
        let counterSource = MockMIBCounterSource(sequence: [
            [InterfaceCounterSample(bsdName: "en0", interfaceIndex: 11, bytesReceived: 1_000, bytesSent: 500, packetsReceived: 10, packetsSent: 5, monotonicTimestampNanoseconds: 1_000_000_000)],
            [
                InterfaceCounterSample(bsdName: "en0", interfaceIndex: 11, bytesReceived: 51_000, bytesSent: 10_500, packetsReceived: 60, packetsSent: 15, monotonicTimestampNanoseconds: 2_000_000_000),
                InterfaceCounterSample(bsdName: "en5", interfaceIndex: 19, bytesReceived: 2_000, bytesSent: 1_000, packetsReceived: 10, packetsSent: 5, monotonicTimestampNanoseconds: 2_000_000_000)
            ],
            [
                InterfaceCounterSample(bsdName: "en5", interfaceIndex: 19, bytesReceived: 102_000, bytesSent: 21_000, packetsReceived: 110, packetsSent: 25, monotonicTimestampNanoseconds: 3_000_000_000)
            ],
            []
        ])

        let prober = MockPathProber(scriptedResults: [
            "en0": [ProbeResult(interfaceName: "en0", target: .cloudflareHTTPS, succeeded: true, rttMilliseconds: 18.0)],
            "en5": [ProbeResult(interfaceName: "en5", target: .cloudflareHTTPS, succeeded: true, rttMilliseconds: 42.0)]
        ])

        let routingManager = RoutingManager(reader: routeReader)
        let discovery = InterfaceDiscoveryService(dataSource: dataSource, routingManager: routingManager)
        let monitor = NetworkMonitorService(counterSource: counterSource, pathProber: prober, policy: .lightweightUnmetered)
        let manager = ConnectionManager(
            discoveryService: discovery,
            routingManager: routingManager,
            monitorService: monitor,
            cellularPolicy: .failoverOnly
        )

        // 1. Initial load: Wi-Fi only
        let s1 = try await manager.refreshState(runEligibleProbes: true)
        XCTAssertEqual(s1.interfaces.map(\.info.bsdName), ["en0"])
        XCTAssertEqual(s1.interfaces.first?.health.health, .healthy)
        XCTAssertEqual(s1.primaryDefaultRoute?.interfaceName, "en0")
        XCTAssertFalse(s1.hasMeteredConnectionActive)

        // 2. Attach iPhone USB alongside Wi-Fi (USB holds scoped default route)
        dataSource.update(interfaces: [wifi, usb])
        routeReader.update(routes: [
            makeDefaultRoute(bsdName: "en0", index: 11, gateway: "10.42.0.1", scoped: false),
            makeDefaultRoute(bsdName: "en5", index: 19, gateway: "172.20.10.1", scoped: true)
        ])

        let s2 = try await manager.refreshState(runEligibleProbes: true, explicitOptInInterfaces: ["en5"])
        XCTAssertEqual(Set(s2.interfaces.map(\.info.bsdName)), Set(["en0", "en5"]))
        XCTAssertEqual(s2.scopedSecondaryRoutes.map(\.interfaceName), ["en5"])
        XCTAssertTrue(s2.hasMeteredConnectionActive)
        XCTAssertEqual(s2.totalObservedDownloadBytesPerSecond, 50_000, accuracy: 0.1)
        XCTAssertTrue(s2.recentTransitions.contains(where: { $0.kind == .usbTetherAttached && $0.interfaceName == "en5" }))

        // 3. Wi-Fi disappears; route switches to iPhone USB
        dataSource.update(interfaces: [usb])
        routeReader.update(routes: [
            makeDefaultRoute(bsdName: "en5", index: 19, gateway: "172.20.10.1", scoped: false)
        ])

        let s3 = try await manager.refreshState(runEligibleProbes: true, explicitOptInInterfaces: ["en5"])
        XCTAssertEqual(s3.primaryDefaultRoute?.interfaceName, "en5")
        XCTAssertEqual(s3.scheduleReport.preferredInterfaceBSD, "en5")
        XCTAssertTrue(s3.recentTransitions.contains(where: { $0.kind == .primaryRouteChanged }))
        XCTAssertTrue(s3.recentTransitions.contains(where: { $0.kind == .interfaceDisappeared && $0.interfaceName == "en0" }))

        // 4. USB disconnects too
        dataSource.update(interfaces: [])
        routeReader.update(routes: [])
        let s4 = try await manager.refreshState()
        XCTAssertTrue(s4.interfaces.isEmpty)
        XCTAssertEqual(s4.scheduleReport.outcome, .noReliablePathAvailable)
        XCTAssertTrue(s4.recentTransitions.contains(where: { $0.kind == .usbTetherDetached && $0.interfaceName == "en5" }))
    }

    func testHealthClassificationAndCaptivePortalSafetyRules() {
        let wifi = NetworkInterfaceInfo(
            bsdName: "en0",
            displayName: "Wi-Fi",
            index: 11,
            kind: .wifi,
            status: .up,
            isUp: true,
            isRunning: true,
            isDefaultRoute: true,
            addresses: [IPAddressInfo(address: "10.0.0.5", family: .ipv4)],
            ipv4Gateway: "10.0.0.1"
        )

        // Single failed probe MUST NOT classify as captive portal even if generic evidence exists
        let singleFailureMetrics = InterfaceMetricsSnapshot(
            bsdName: "en0",
            throughput: nil,
            probe: ProbeMetrics(
                interfaceName: "en0",
                status: .unreachable,
                packetLossPercent: 100,
                successfulProbes: 0,
                totalProbes: 1,
                lastFailureReason: "Timeout",
                origin: .measured
            )
        )
        let singleFailAssessment = ConnectionHealthClassifier.classify(
            interface: wifi,
            metrics: singleFailureMetrics,
            captiveEvidence: CaptivePortalEvidence(reason: "External probes timed out")
        )
        XCTAssertEqual(singleFailAssessment.health, .unreachable)
        XCTAssertNotEqual(singleFailAssessment.health, .captivePortalSuspected)

        // Multiple consecutive failures (>=3) + captive evidence classifies as captivePortalSuspected
        let multiFailureMetrics = InterfaceMetricsSnapshot(
            bsdName: "en0",
            throughput: nil,
            probe: ProbeMetrics(
                interfaceName: "en0",
                status: .unreachable,
                packetLossPercent: 100,
                successfulProbes: 0,
                totalProbes: 3,
                lastFailureReason: "Blocked",
                origin: .measured
            )
        )
        let captiveAssessment = ConnectionHealthClassifier.classify(
            interface: wifi,
            metrics: multiFailureMetrics,
            captiveEvidence: CaptivePortalEvidence(reason: "HTTP portal redirect detected")
        )
        XCTAssertEqual(captiveAssessment.health, .captivePortalSuspected)

        // High latency + high jitter -> degraded with both explainable reasons
        let degradedMetrics = InterfaceMetricsSnapshot(
            bsdName: "en0",
            throughput: nil,
            probe: ProbeMetrics(
                interfaceName: "en0",
                status: .degraded,
                lastRTTMilliseconds: 210,
                averageRTTMilliseconds: 210,
                smoothedJitterMilliseconds: 52,
                packetLossPercent: 5,
                successfulProbes: 19,
                totalProbes: 20,
                origin: .measured
            )
        )
        let degradedAssessment = ConnectionHealthClassifier.classify(interface: wifi, metrics: degradedMetrics)
        XCTAssertEqual(degradedAssessment.health, .degraded)
        XCTAssertTrue(degradedAssessment.reasons.contains(.highLatency(milliseconds: 210)))
        XCTAssertTrue(degradedAssessment.reasons.contains(.highJitter(milliseconds: 52)))
    }

    func testStateStreamSubscriptionAndCancellationCleanup() async throws {
        let wifi = NetworkTestFixtures.wifiInterface(bsdName: "en0", index: 11)
        let dataSource = MockInterfaceDataSource(interfaces: [wifi])
        let routeReader = MockRouteTableReader(routes: [
            makeDefaultRoute(bsdName: "en0", index: 11, gateway: "10.42.0.1", scoped: false)
        ])
        let routingManager = RoutingManager(reader: routeReader)
        let discovery = InterfaceDiscoveryService(dataSource: dataSource, routingManager: routingManager)
        let monitor = NetworkMonitorService(counterSource: MockMIBCounterSource(), pathProber: MockPathProber())
        let manager = ConnectionManager(discoveryService: discovery, routingManager: routingManager, monitorService: monitor)

        await manager.startMonitoring(passiveSamplingIntervalSeconds: 0.5, enablePeriodicSampling: false)

        let consumerTask = Task { () -> Int in
            var received = 0
            for await state in manager.stateUpdates() {
                received += 1
                if received >= 2 || Task.isCancelled {
                    break
                }
                _ = state
            }
            return received
        }

        // Trigger path change event to deliver second snapshot
        try await Task.sleep(nanoseconds: 50_000_000)
        dataSource.update(interfaces: [wifi, NetworkTestFixtures.iPhoneUSBInterface(bsdName: "en5", index: 19)])
        let count = await consumerTask.value
        XCTAssertGreaterThanOrEqual(count, 2)

        // Allow termination handler to unregister cleanly
        try await Task.sleep(nanoseconds: 50_000_000)
        let subscribers = await manager.activeStreamSubscriberCount()
        XCTAssertEqual(subscribers, 0)

        await manager.stopMonitoring()
        let stoppedState = await manager.snapshot()
        XCTAssertFalse(stoppedState.isMonitoring)
    }

    private func makeDefaultRoute(bsdName: String, index: UInt16, gateway: String, scoped: Bool) -> RouteEntry {
        let flags = Int32(RTF_UP | RTF_GATEWAY) | (scoped ? Int32(RTF_IFSCOPE) : 0)
        return RouteEntry(
            family: .ipv4,
            destination: "0.0.0.0",
            netmask: "0.0.0.0",
            gateway: gateway,
            interfaceIndex: index,
            interfaceName: bsdName,
            flags: flags,
            isDefaultRoute: true,
            isScoped: scoped,
            isGatewayRoute: true,
            isUp: true
        )
    }
}
