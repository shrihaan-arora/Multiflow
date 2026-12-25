import XCTest
@testable import MultiflowTransport

private actor History {
    var states: [BallisticState] = []
    func append(_ state: BallisticState) { states.append(state) }
}

final class BallisticTests: XCTestCase, @unchecked Sendable {
    func testLiveLAN() async throws {
        guard ProcessInfo.processInfo.environment["MULTIFLOW_LIVE_LAN"] == "1" else {
            throw XCTSkip("Requires local Ballistic Wi-Fi, tunnel and Keychain")
        }
        let history = History()
        await BallisticRelay.run(.lan, testOnly: true) { await history.append($0) }
        let states = await history.states
        guard case .tested = states.last else { return XCTFail("\(states)") }
    }

    func testLiveDashboard() async throws {
        guard ProcessInfo.processInfo.environment["MULTIFLOW_LIVE_LAN"] == "1" else {
            throw XCTSkip("Requires Ballistic SSH tunnel")
        }
        let metrics = try await BallisticMetrics.fetch()
        XCTAssertFalse(metrics.stale(at: Date()))
        XCTAssertNotNil(metrics.values[.cpu])
        XCTAssertNotNil(metrics.values[.sessions])
    }
}

extension BallisticTests {
    // Synthetic fixture matching the deployed scalar cards, including an SVG with a similar label.
    private var fixture: String {
        """
        <h1>Ballistic</h1><article class="">Metric age · s<b>7</b></article>
        <article class="">CPU %<b>8.1</b></article><article class="chart">CPU %<svg/></article>
        <article class="">Relay<b>active</b></article><article class="">Sessions<b>0</b></article>
        <article class="">Restarts<b>1.0</b></article><article class="">Capacity GiB<b>92.5</b></article>
        <article class="">Inbound KiB/s<b>0.29</b></article>
        """
    }

    func testMetricsAndDisconnect() throws {
        let now = Date()
        let sample = try BallisticMetrics(html: fixture, received: now)
        XCTAssertEqual(sample.values, [.age: 7, .cpu: 8.1, .sessions: 0, .restarts: 1, .capacity: 92.5, .inbound: 0.29])
        XCTAssertEqual(sample.service, "active")
        var dashboard = DashboardReading()
        dashboard.record(.failure(URLError(.cannotConnectToHost)))
        XCTAssertNil(dashboard.last)
        dashboard.record(.success(sample))
        XCTAssertEqual(dashboard.status(at: now), "Online")
        XCTAssertTrue(sample.stale(at: now.addingTimeInterval(53)))
        dashboard.record(.failure(URLError(.timedOut)))
        XCTAssertTrue(dashboard.status(at: now).contains("cached"))
        XCTAssertEqual(dashboard.last?.received, now)
    }

    func testMissingAndMalformed() throws {
        XCTAssertThrowsError(try BallisticMetrics(html: "<h1>Ballistic</h1>"))
        for bad in ["Unavailable", "-1", "101", "nan", "inf"] {
            let sample = try BallisticMetrics(html: fixture.replacingOccurrences(of: "8.1", with: bad)
                .replacingOccurrences(of: "Metric age · s", with: "other"))
            XCTAssertNil(sample.values[.cpu])
            XCTAssertNil(sample.values[.ram])
            XCTAssertTrue(sample.stale(at: Date()))
        }
    }

    func testProfileAndConsent() throws {
        XCTAssertTrue(BallisticProfile.lan.valid)
        XCTAssertEqual(RelayCredentialStore.publicFingerprintHex(for: BallisticProfile.pin), "fa82d728ccf48434")
        XCTAssertFalse(BallisticProfile(host: "10.1.1.1", port: 0).valid)
        for host in ["", "example.com", "127.0.0.1", "172.32.0.1", "192.168.1.256", "8.8.8.8"] {
            XCTAssertFalse(BallisticProfile(host: host, port: 5895).valid)
        }
        XCTAssertTrue(BallisticProfile.eligible(.wifi, expensive: false, constrained: false))
        XCTAssertFalse(BallisticProfile.eligible(.iPhoneUSB, expensive: false, constrained: false))
        XCTAssertFalse(BallisticProfile.eligible(.cellular, expensive: false, constrained: false))
        XCTAssertFalse(BallisticProfile.eligible(.wifi, expensive: true, constrained: false))
        XCTAssertFalse(BallisticProfile.eligible(.wifi, expensive: false, constrained: true))
    }

    func testRecoveryAndBound() async {
        for succeeds in [true, false] {
            var delays = [Int]()
            var attempts = 0
            let history = History()
            await BallisticRelay.recover(testOnly: false, update: { await history.append($0) },
                                        sleep: { delays.append($0) }) {
                attempts += 1
                if !succeeds || attempts < 3 { throw URLError(.timedOut) }
            }
            XCTAssertEqual(delays, succeeds ? [2, 4] : [2, 4, 8])
            XCTAssertEqual(attempts, succeeds ? 3 : 4)
            let last = await history.states.last
            if !succeeds, case .failed = last { continue }
            XCTAssertTrue(succeeds)
        }
    }

    func testAuthFailureStopsWithoutRetry() async {
        let history = History()
        await BallisticRelay.recover(testOnly: false, update: { await history.append($0) }) {
            throw HandshakeAuthenticationError.relayIdentityMismatch
        }
        let states = await history.states
        XCTAssertEqual(states.count, 2)
        guard case .failed = states.last else { return XCTFail() }
    }

    func testCancellationDuringBackoff() async {
        let history = History()
        await BallisticRelay.recover(testOnly: false, update: { await history.append($0) },
                                    sleep: { _ in throw CancellationError() }) {
            throw URLError(.timedOut)
        }
        let states = await history.states
        XCTAssertEqual(states.count, 3)
        XCTAssertEqual(states.last, .disconnected)
    }
}

extension BallisticTests {
    func testAuthenticatedLoopbackLifecycle() async throws {
        let secret = Data((0..<32).map { _ in UInt8.random(in: .min ... .max) })
        let relay = TransportRelay(configuration: .init(mode: .localLoopbackRelay, preSharedKey: secret))
        let port = try await relay.startLocalLoopbackUDPRelay()
        for testOnly in [true, false] {
            let config = TransportConfiguration(mode: .localLoopbackRelay, relayIdentityPublicKey: relay.identityPublicKeyRaw,
                                                requireRelayAuthentication: true, preSharedKey: secret)
            let client = TransportClient(configuration: config, origin: .localLoopbackRelay, relay: nil)
            let path = InterfacePinnedUDPPath(pathId: 1, label: "Fixture", interfaceName: "lo0", isMetered: false,
                                              relayHost: "127.0.0.1", relayPort: port)
            let history = History()
            let task = Task {
                await BallisticRelay.recover(testOnly: testOnly, update: { await history.append($0) }) {
                    try await BallisticRelay.maintain(client: client, path: path, testOnly: testOnly) { state in
                        await history.append(state)
                        if case .authenticated = state { withUnsafeCurrentTask { $0?.cancel() } }
                    }
                }
            }
            await task.value
            let states = await history.states
            if testOnly {
                guard case .tested("lo0", _) = states.last else { return XCTFail("\(states)") }
            } else {
                XCTAssertEqual(states.last, .disconnected)
                guard case .authenticated("lo0", _) = states.dropLast().last else { return XCTFail("\(states)") }
            }
            let context = await client.activeSessionSecurityContext()
            XCTAssertNil(context)
        }
        await relay.stopLocalLoopbackUDPRelay()
    }
}
