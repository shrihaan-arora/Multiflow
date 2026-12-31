import XCTest
import MultiflowCore
@testable import MultiflowTransport

final class RemoteCompatibilityTests: XCTestCase {

    func testArbitraryCGNATRejectedWhileTrustedTailscaleHostAccepted() {
        XCTAssertEqual(RelayScope("100.64.0.1"), .invalid)
        XCTAssertEqual(RelayScope("100.100.100.200"), .invalid)

        let trusted: Set<String> = ["100.75.1.10"]
        XCTAssertEqual(RelayScope("100.75.1.10", trustedTailscaleHosts: trusted), .tailscaleOverlay)
        XCTAssertEqual(RelayScope("100.75.1.11", trustedTailscaleHosts: trusted), .invalid)
        XCTAssertEqual(RelayScope("127.0.0.1", trustedTailscaleHosts: trusted), .invalid)
        XCTAssertEqual(RelayScope("192.168.86.20", trustedTailscaleHosts: trusted), .lan)
    }

    func testVirtualVPNAndTailscaleOverlayExcludedFromPhysicalMultipathScheduling() {
        let vpnInterface = NetworkInterfaceInfo(
            bsdName: "utun3",
            displayName: "VPN Tunnel (utun3)",
            index: 12,
            kind: .virtualVPN,
            status: .up,
            isUp: true,
            isRunning: true,
            isExpensive: false,
            isConstrained: false,
            addresses: [IPAddressInfo(address: "100.75.1.2", netmask: "255.255.255.255", prefixLength: 32, family: .ipv4, isLinkLocal: false)]
        )
        let vpnReadiness = PathReadiness(vpnInterface, routes: [], host: "100.75.1.10", trustedTailscaleHosts: ["100.75.1.10"])
        XCTAssertFalse(vpnReadiness.candidate)
        XCTAssertEqual(vpnReadiness.limitation, "Unsupported adapter")

        let wifiInterface = NetworkInterfaceInfo(
            bsdName: "en0",
            displayName: "Wi-Fi",
            index: 11,
            kind: .wifi,
            status: .up,
            isUp: true,
            isRunning: true,
            isExpensive: false,
            isConstrained: false,
            addresses: [IPAddressInfo(address: "192.168.86.248", netmask: "255.255.255.0", prefixLength: 24, family: .ipv4, isLinkLocal: false)]
        )
        let wifiOverlayReadiness = PathReadiness(wifiInterface, routes: [], host: "100.75.1.10", trustedTailscaleHosts: ["100.75.1.10"])
        XCTAssertFalse(wifiOverlayReadiness.candidate)
        XCTAssertTrue(wifiOverlayReadiness.limitation?.contains("excluded from physical bonding") == true)
    }

    func testConfigurableProfileOverridesHardcodedLanAndEnforcesTailscaleAllowlist() {
        let configured = BallisticProfile.configured(environment: [
            "MULTIFLOW_RELAY_HOST": "192.168.86.20",
            "MULTIFLOW_RELAY_PORT": "6000"
        ])
        XCTAssertEqual(configured.host, "192.168.86.20")
        XCTAssertEqual(configured.port, 6000)
        XCTAssertTrue(configured.validEndpoint)
        XCTAssertFalse(configured.isTrustedTailscaleEndpoint)

        let untrustedTS = BallisticProfile.configured(environment: [
            "MULTIFLOW_RELAY_HOST": "100.75.1.10",
            "MULTIFLOW_RELAY_PORT": "5895"
        ])
        XCTAssertFalse(untrustedTS.validEndpoint)

        let trustedTS = BallisticProfile.configured(environment: [
            "MULTIFLOW_RELAY_HOST": "100.75.1.10",
            "MULTIFLOW_RELAY_PORT": "5895",
            "MULTIFLOW_TRUSTED_TAILSCALE_HOSTS": "100.75.1.10, 100.75.1.11"
        ])
        XCTAssertTrue(trustedTS.validEndpoint)
        XCTAssertTrue(trustedTS.isTrustedTailscaleEndpoint)
    }

    func testBoundedExponentialBackoffNetworkWakeAndFailFast() async {
        XCTAssertEqual(BallisticRelay.backoffDelaySeconds(attemptIndex: 0), 2)
        XCTAssertEqual(BallisticRelay.backoffDelaySeconds(attemptIndex: 1), 4)
        XCTAssertEqual(BallisticRelay.backoffDelaySeconds(attemptIndex: 2), 8)
        XCTAssertEqual(BallisticRelay.backoffDelaySeconds(attemptIndex: 3), 16)
        XCTAssertEqual(BallisticRelay.backoffDelaySeconds(attemptIndex: 4), 32)
        XCTAssertEqual(BallisticRelay.backoffDelaySeconds(attemptIndex: 5), 60)
        XCTAssertEqual(BallisticRelay.backoffDelaySeconds(attemptIndex: 99), 60)

        actor Counter {
            var delays: [Int] = []
            var attempts = 0
            func recordDelay(_ d: Int) { delays.append(d) }
            func nextAttempt() -> Int { attempts += 1; return attempts }
        }
        let counter = Counter()
        await BallisticRelay.recover(
            testOnly: false,
            maxAttempts: 4,
            update: { _ in },
            sleep: { d in await counter.recordDelay(d) },
            attempt: {
                let n = await counter.nextAttempt()
                if n < 3 { throw URLError(.timedOut) }
            }
        )
        let recordedDelays = await counter.delays
        XCTAssertEqual(recordedDelays, [2, 4])

        // Network-change wake interrupts long backoff promptly
        actor WakeState { var attempts = 0; func next() -> Int { attempts += 1; return attempts } }
        let wakeState = WakeState()
        let start = ContinuousClock.now
        await BallisticRelay.recoverWithNetworkWake(
            testOnly: false,
            maxAttempts: 2,
            update: { _ in },
            sleep: { _ in try await Task.sleep(for: .seconds(60)) },
            waitForNetworkChange: { try? await Task.sleep(for: .milliseconds(20)) },
            attempt: {
                if await wakeState.next() == 1 { throw URLError(.networkConnectionLost) }
            }
        )
        XCTAssertLessThan(start.duration(to: .now), .seconds(2))

        // Credential errors fail fast without retrying
        let authCounter = Counter()
        await BallisticRelay.recover(
            testOnly: false,
            maxAttempts: 5,
            update: { _ in },
            sleep: { d in await authCounter.recordDelay(d) },
            attempt: {
                _ = await authCounter.nextAttempt()
                throw CredentialStoreError.invalidKeyLength(expected: 32, actual: 0)
            }
        )
        let authAttempts = await authCounter.attempts
        XCTAssertEqual(authAttempts, 1)
    }

    func testDashboardURLValidationPreservesSSHTunnelAndBlocksRemoteHTTP() throws {
        XCTAssertNoThrow(try BallisticMetrics.validateDashboardURL(BallisticMetrics.defaultLocalURL))
        XCTAssertNoThrow(try BallisticMetrics.validateDashboardURL(URL(string: "http://localhost:8765/")!))
        XCTAssertNoThrow(try BallisticMetrics.validateDashboardURL(URL(string: "http://[::1]:8765/")!))
        XCTAssertNoThrow(try BallisticMetrics.validateDashboardURL(URL(string: "https://ballistic.tailnet.ts.net:8443/")!))

        XCTAssertThrowsError(try BallisticMetrics.validateDashboardURL(URL(string: "http://100.75.1.10:8765/")!))
        XCTAssertThrowsError(try BallisticMetrics.validateDashboardURL(URL(string: "http://192.168.86.20:8765/")!))
        XCTAssertThrowsError(try BallisticMetrics.validateDashboardURL(URL(string: "ftp://127.0.0.1:8765/")!))
    }
}
