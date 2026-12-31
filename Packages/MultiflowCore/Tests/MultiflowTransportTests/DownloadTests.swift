import XCTest
@testable import MultiflowTransport

final class DownloadTests: XCTestCase, @unchecked Sendable {
    func testLegacyAckDoesNotClaimDownloadCapability() async throws {
        let secret = Data((0..<32).map { _ in UInt8.random(in: .min ... .max) })
        let relay = TransportRelay(configuration: .init(mode: .localLoopbackRelay, preSharedKey: secret))
        let port = try await relay.startLocalLoopbackUDPRelay()
        let link = InterfacePinnedUDPPath(pathId: 1, label: "Legacy", interfaceName: "lo0", isMetered: false,
                                          relayHost: "127.0.0.1", relayPort: port)
        try await link.connect()
        let config = TransportConfiguration(mode: .localLoopbackRelay, relayIdentityPublicKey: relay.identityPublicKeyRaw,
                                             preSharedKey: secret)
        let client = TransportClient(configuration: config, origin: .localLoopbackRelay, relay: nil)
        let meter = BenchmarkMeter(seconds: 5, bytes: 100_000)
        await client.measure(with: meter)
        await client.registerPath(link)
        _ = try await client.establishSession()
        do {
            _ = try await client.downloadChannels(bytes: 100_000, seconds: 5)
            XCTFail("A generic ACK must not grant downloads")
        } catch DownloadError.unsupported {}
        _ = try await client.sendPayload(Data(repeating: 8, count: 4000))
        await client.closeSession()
        let result = await meter.snapshot("done")
        XCTAssertEqual(result.useful, 4000)
        XCTAssertEqual(result.downloaded, 0)
        XCTAssertFalse(result.downloadConfirmed)
        let timers = await link.pendingTimeoutCount
        XCTAssertEqual(timers, 0)
        let remaining = await relay.activeSessionCount()
        XCTAssertEqual(remaining, 0)
        await relay.stopLocalLoopbackUDPRelay()
    }

    func testWindowRespectsDelayAndCongestion() {
        func path(_ id: UInt8, _ rtt: Double, _ inflight: Int = 0) -> TransportPathMetrics {
            .init(pathId: id, label: "fixture", interfaceName: "lo0", isMetered: false,
                  health: .active, ewmaRTTMilliseconds: rtt, inflightCount: inflight)
        }
        let even = TransportPathScheduler.downloadWindows([path(1, 5), path(2, 5)], limit: 24)
        XCTAssertEqual(even, [1: 12, 2: 12])
        let skew = TransportPathScheduler.downloadWindows([path(1, 5), path(2, 95)], limit: 24)
        XCTAssertEqual(skew[2], 1)
        XCTAssertLessThanOrEqual(skew.values.reduce(0,+), 24)
        let small = TransportPathScheduler.downloadWindows([path(1, 2), path(2, 8)], limit: 1)
        XCTAssertEqual(small.values.reduce(0,+), 1)
        XCTAssertGreaterThan(skew[1] ?? 0, 12)
        XCTAssertEqual(TransportPathScheduler.downloadWindows([path(1, 5, 32)], limit: 24)[1], 0)
    }
}
