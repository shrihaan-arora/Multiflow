import XCTest
import MultiflowCore
@testable import MultiflowTransport

private actor Reports {
    var latest: RelayMeasurement?
    func record(_ sample: RelayMeasurement) { latest = sample }
}

final class ReadinessTests: XCTestCase, @unchecked Sendable {
    private func path(_ kind: InterfaceKind, _ host: String = "2606:4700::1",
                      route: Bool = true, active: Bool = true, index: UInt32 = 11,
                      v6: String = "2405:abcd::12") -> PathReadiness {
        let name = "en\(index)"
        let info = NetworkInterfaceInfo(bsdName: name, displayName: name, index: index, kind: kind,
            status: active ? .up : .inactive, isUp: true, isRunning: active, addresses: [
                .init(address: "192.168.86.44", prefixLength: 24, family: .ipv4),
                .init(address: v6, prefixLength: 64, family: .ipv6)
            ])
        let entry = RouteEntry(family: .ipv6, destination: "::", netmask: "::", gateway: "fe80::1",
                               interfaceIndex: UInt16(index), interfaceName: name, flags: 0,
                               isDefaultRoute: true, isScoped: true, isGatewayRoute: true, isUp: true)
        return PathReadiness(info, routes: route ? [entry] : [], host: host)
    }

    func testAddressFamiliesAndScope() {
        for address in ["10.0.0.1", "172.16.1.1", "172.31.255.1", "192.168.86.23"] {
            XCTAssertEqual(RelayScope(address), .lan)
        }
        XCTAssertEqual(RelayScope("172.32.0.1"), .internet4)
        XCTAssertEqual(RelayScope("fe80::1"), .invalid)
        XCTAssertEqual(RelayScope("fd00::1"), .invalid)
        XCTAssertEqual(RelayScope("100.64.5.1"), .invalid)
        XCTAssertEqual(RelayScope("2606:4700::1"), .internet6)
        XCTAssertTrue(BallisticProfile(host: "2606:4700::1", port: 5895).validEndpoint)
        XCTAssertTrue(path(.wifi, BallisticProfile.lan.host).candidate)
        XCTAssertFalse(path(.wifi, "192.168.10.1").candidate)
        XCTAssertFalse(path(.iPhoneUSB, BallisticProfile.lan.host).candidate)
        XCTAssertFalse(path(.wifi, "8.8.8.8").candidate)
        XCTAssertFalse(path(.wifi, route: false).candidate)
        XCTAssertFalse(path(.wifi, v6: "fe80::1").compatible)
        XCTAssertFalse(path(.wifi, v6: "fd00::1").compatible)
        XCTAssertTrue(path(.wifi).candidate)
        XCTAssertTrue(path(.wifi).info.hasIPv4)
        XCTAssertTrue(path(.wifi).info.hasGlobalIPv6)
    }

    func testSelectionAndHotPlug() {
        let wifi = path(.wifi)
        let usb = path(.iPhoneUSB, index: 17)
        let both = [wifi, usb]
        XCTAssertTrue(PhysicalMode.wifi.ready([wifi]))
        XCTAssertNil(usb.probeTarget)
        XCTAssertNotNil(wifi.probeTarget)
        XCTAssertNil(path(.wiredEthernet, active: false).probeTarget)
        XCTAssertNil(path(.virtualVPN).probeTarget)
        XCTAssertTrue(PhysicalMode.dual.select(both, consent: false).isEmpty)
        XCTAssertTrue(PhysicalMode.usb.select(both, consent: false).isEmpty)
        XCTAssertFalse(PhysicalMode.dual.ready([wifi, path(.iPhoneUSB)]))
        XCTAssertTrue(PhysicalMode.dual.ready(both))
        XCTAssertFalse(PhysicalMode.dual.ready([wifi]))
        XCTAssertEqual(PhysicalMode.dual.select([usb], consent: true).map(\.id), ["en17"])
        XCTAssertTrue(PhysicalMode.dual.ready([wifi, path(.iPhoneUSB, index: 29)]))
    }

    func testDeniedBeforeCredentialLookup() async {
        let reports = Reports()
        await PhysicalBenchmark.run(profile: .lan, mode: .dual, consent: false, seconds: 5, mebibytes: 1) {
            await reports.record($0)
        }
        let sample = await reports.latest
        XCTAssertEqual(sample?.bytes, 0)
        XCTAssertTrue(sample?.status.contains("consent") == true)
    }

    func testMeterDoesNotCountDuplicatesAndTracksRecovery() async throws {
        let meter = BenchmarkMeter(seconds: 10, bytes: 9000)
        await meter.live(["wifi", "usb"])
        try await meter.reserve("wifi", bytes: 1200, retry: false)
        try await meter.reserve("usb", bytes: 1200, retry: true)
        await meter.credit("wifi", sequence: 21, bytes: 1144, rtt: 5)
        await meter.live(["usb"])
        await meter.credit("usb", sequence: 21, bytes: 1144, rtt: 12)
        await meter.live(["wifi", "usb"])
        let result = await meter.snapshot("OK")
        XCTAssertEqual(result.useful, 1144)
        XCTAssertEqual(result.paths["usb"]?.retries, 1)
        XCTAssertEqual(result.bytes, 2400)
        XCTAssertNotNil(result.failoverMS)
        XCTAssertTrue(result.established && result.recovered)
        await meter.live([])
        let ended = await meter.snapshot("Closed")
        XCTAssertFalse(ended.established)
        XCTAssertTrue(ended.sawMultipath)
    }

    func testRealDualLoopbackBudgetAndAccounting() async throws {
        let relay = TransportRelay()
        let port = try await relay.startLocalLoopbackUDPRelay()
        let config = TransportConfiguration(mode: .localLoopbackRelay, relayIdentityPublicKey: relay.identityPublicKeyRaw)
        let client = TransportClient(configuration: config, origin: .localLoopbackRelay, relay: nil)
        let meter = BenchmarkMeter(seconds: 10, bytes: 120_000)
        await client.measure(with: meter)
        for id: UInt8 in [1, 2] {
            let link = InterfacePinnedUDPPath(pathId: id, label: "fixture", interfaceName: "lo0", isMetered: false,
                                             relayHost: "127.0.0.1", relayPort: port)
            try await link.connect()
            await client.registerPath(link)
        }
        _ = try await client.establishSession()
        let verified = await client.sendHeartbeats()
        XCTAssertEqual(verified.count, 2)
        _ = try await client.sendPayload(Data(repeating: 0, count: 24000))
        let first = await meter.snapshot("OK")
        XCTAssertEqual(first.useful, 24000)
        XCTAssertGreaterThan(first.bytes, first.useful)
        do {
            _ = try await client.sendPayload(Data(repeating: 0, count: 240000))
            XCTFail("Exceeded the limit")
        } catch RunLimit.reached {}
        await client.closeSession()
        await relay.stopLocalLoopbackUDPRelay()
        let last = await meter.snapshot("OK")
        XCTAssertLessThanOrEqual(last.bytes, 120000)
        XCTAssertEqual(last.paths.count, 1, "Two sockets on lo0 cannot demonstrate physical multipath")
    }

    func testUptimeCapacityAndBoundedHistory() throws {
        let html = """
        <h1>Ballistic</h1><article>Host uptime · min<b>1501</b></article>
        <article>Metric age · s<b>5</b></article><article>Capacity GiB<b>128</b></article>
        """
        let sample = try BallisticMetrics(html: html)
        XCTAssertEqual(sample.display(.hostMinutes), "1d 1h 1m")
        XCTAssertEqual(sample.values[.capacity], 128)
        XCTAssertEqual(sample.display(.free), "—")
        var reading = DashboardReading()
        for _ in 0..<125 { reading.record(.success(sample)) }
        XCTAssertEqual(reading.history.count, 120)
        reading.record(.failure(URLError(.timedOut)))
        XCTAssertEqual(reading.history.count, 120)
    }

    func testLiveLANUpload() async throws {
        guard ProcessInfo.processInfo.environment["MULTIFLOW_LAN_UPLOAD"] == "1" else {
            throw XCTSkip("Owner-authorized unmetered LAN only")
        }
        let reports = Reports()
        await PhysicalBenchmark.run(profile: .lan, mode: .wifi, consent: false, seconds: 5, mebibytes: 1) {
            await reports.record($0)
        }
        let sample = await reports.latest
        let result = try XCTUnwrap(sample)
        XCTAssertGreaterThan(result.useful, 0, result.status)
        XCTAssertLessThanOrEqual(result.bytes, 1_048_576)
        XCTAssertFalse(result.sawMultipath)
        print("LAN benchmark: \(result.useful) useful bytes, \(result.bytes) protocol bytes in \(result.seconds) seconds")
    }
}
