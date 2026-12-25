import XCTest
import CryptoKit
@testable import MultiflowTransport

/// Cross-language live UDP wire interoperability test launching the compiled `multiflow-relay`
/// executable as a separate OS process, loading owner-only (`0600`) PSK credentials via
/// `RelayCredentialStore`, exercising macOS Keychain storage, authenticating with pinned Ed25519 + PSK,
/// transferring a fragmented 24 KB payload across two `InterfacePinnedUDPPath` sockets on `lo0`,
/// and verifying structured JSON logs confirm exact reconstruction and forged-credential rejection.
final class LinuxRelayInteropTests: XCTestCase {
    func testSwiftClientInteroperatesWithRealRustRelayProcessOverUDP() async throws {
        try await exerciseRelay(benchmark: false)
    }

    func testRustBidirectionalTrials() async throws {
        try await exerciseRelay(benchmark: true)
    }

    private func exerciseRelay(benchmark: Bool) async throws {
        guard let relayBinaryURL = Self.locateRelayBinary() else {
            throw XCTSkip("multiflow-relay binary not built yet; run cargo build --release inside Relay/multiflow-relay")
        }

        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("multiflow-relay-interop-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // 1. Run `multiflow-relay keygen --out-dir <tempDir>` -> writes 0600 secret files without printing PSK to stdout
        let keygenProc = Process()
        keygenProc.executableURL = relayBinaryURL
        keygenProc.arguments = ["keygen", "--out-dir", tempDir.path]
        let keygenPipe = Pipe()
        keygenProc.standardOutput = keygenPipe
        try keygenProc.run()
        keygenProc.waitUntilExit()
        XCTAssertEqual(keygenProc.terminationStatus, 0)

        let keygenData = keygenPipe.fileHandleForReading.readDataToEndOfFile()
        let keygenString = String(decoding: keygenData, as: UTF8.self)
        let keygenObj = try XCTUnwrap(try JSONSerialization.jsonObject(with: keygenData) as? [String: Any])
        let pubHex = try XCTUnwrap(keygenObj["relay_identity_public_key_hex"] as? String)
        let pskFilePath = try XCTUnwrap(keygenObj["psk_file"] as? String)
        let cfgPath = try XCTUnwrap(keygenObj["config_written"] as? String)

        // Confirm stdout NEVER printed private keys or raw PSK fields
        XCTAssertNil(keygenObj["psk_hex"])
        XCTAssertFalse(keygenString.contains("identity_key_hex"))

        let pinnedRelayPub = try XCTUnwrap(RealMultipathValidator.decodeHex(pubHex))
        let pskData = try RelayCredentialStore.loadHexSecretFromProtectedFile(atPath: pskFilePath)

        // Exercise macOS Keychain save -> load -> delete lifecycle safely with test account
        let testKeychainAccount = "multiflow-test-\(UUID().uuidString)"
        try RelayCredentialStore.savePSK(pskData, account: testKeychainAccount)
        defer { try? RelayCredentialStore.deletePSK(account: testKeychainAccount) }
        let loadedFromKeychain = try RelayCredentialStore.loadPSK(account: testKeychainAccount)
        XCTAssertEqual(loadedFromKeychain, pskData)

        // Verify weak file permissions (0644) are refused by CredentialStore
        let insecureFile = tempDir.appendingPathComponent("weak.key")
        try "0102030405060708".write(to: insecureFile, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: insecureFile.path)
        XCTAssertThrowsError(try RelayCredentialStore.loadHexSecretFromProtectedFile(atPath: insecureFile.path))

        // 2. Start `multiflow-relay serve --config <cfg> --bind 127.0.0.1:0`
        let serverProc = Process()
        serverProc.executableURL = relayBinaryURL
        serverProc.arguments = ["serve", "--config", cfgPath, "--bind", "127.0.0.1:0", "--metrics-interval", "60"]
        let stdoutPipe = Pipe()
        serverProc.standardOutput = stdoutPipe
        let stderrPipe = Pipe()
        serverProc.standardError = stderrPipe
        try serverProc.run()
        defer {
            if serverProc.isRunning {
                serverProc.terminate()
                serverProc.waitUntilExit()
            }
        }

        let logCollector = LineLogCollector(handle: stdoutPipe.fileHandleForReading)
        let listeningLine = try await logCollector.waitForEvent("relay_listening", timeoutSeconds: 5.0)
        let details = try XCTUnwrap(listeningLine["details"] as? [String: Any])
        let bindStr = try XCTUnwrap(details["bind"] as? String)
        let portString = try XCTUnwrap(bindStr.split(separator: ":").last.map(String.init))
        let port = try XCTUnwrap(UInt16(portString))

        // 3. Connect Swift client over TWO real OS UDP sockets (`lo0`) to the external relay process
        let config = TransportConfiguration(
            mode: .remoteRelayUDP,
            schedulingMode: .latencyWeightedAggregate,
            maxPayloadPerFrame: 1000,
            relayIdentityPublicKey: pinnedRelayPub,
            requireRelayAuthentication: true,
            preSharedKey: loadedFromKeychain,
            allowMeteredPaths: true
        )
        if benchmark {
            let start = ContinuousClock.now
            try await runTrials(port: port, configuration: config)
            serverProc.terminate()
            let event = try await logCollector.waitForEvent("relay_shutting_down", timeoutSeconds: 5)
            let resources = try XCTUnwrap(event["details"] as? [String: Any])
            let peak = try XCTUnwrap(resources["max_rss_kb"] as? Int)
            let cpu = try XCTUnwrap(resources["cpu_time_ms"] as? Int)
            XCTAssertEqual(resources["cleared_sessions"] as? Int, 0)
            print("MF17 Rust peak KiB \(peak), CPU ms \(cpu), elapsed \(start.duration(to: .now))")
            return
        }
        let path1 = InterfacePinnedUDPPath(pathId: 1, label: "Interop Path 1", interfaceName: "lo0", isMetered: false, relayHost: "127.0.0.1", relayPort: port)
        let path2 = InterfacePinnedUDPPath(pathId: 2, label: "Interop Path 2", interfaceName: "lo0", isMetered: false, relayHost: "127.0.0.1", relayPort: port)
        try await path1.connect(timeoutSeconds: 3.0)
        try await path2.connect(timeoutSeconds: 3.0)

        let client = TransportClient(configuration: config, origin: .remoteRelayInterfacePinned, relay: nil)
        await client.registerPath(path1)
        await client.registerPath(path2)

        let sid = try await client.establishSession()
        XCTAssertNotEqual(sid, 0)
        let hb = await client.sendHeartbeats()
        XCTAssertEqual(hb.count, 2)

        let payload = MultipathBenchmarkRunner.deterministicPayload(byteCount: 24_000)
        let digest = SHA256.hash(data: payload)
        let expectedShaPrefix = digest.prefix(8).map { String(format: "%02x", $0) }.joined()

        let metrics = try await client.sendPayload(payload, maxRetriesPerFrame: 3)
        XCTAssertEqual(metrics.authenticationStatus, .mutualAuthenticated)
        XCTAssertEqual(metrics.origin, .remoteRelayInterfacePinned)
        XCTAssertEqual(metrics.totalFramesDropped, 0)

        await client.closeSession()

        let closedEvent = try await logCollector.waitForEvent("session_closed", timeoutSeconds: 5.0)
        let closedDetails = try XCTUnwrap(closedEvent["details"] as? [String: Any])
        XCTAssertEqual((closedDetails["reconstructed_bytes"] as? NSNumber)?.intValue, 24_000)
        XCTAssertEqual(closedDetails["reconstructed_sha256_prefix"] as? String, expectedShaPrefix)
        XCTAssertEqual((closedDetails["paths_observed"] as? NSNumber)?.intValue, 2)
        XCTAssertEqual((closedDetails["replayed_frames"] as? NSNumber)?.intValue, 0)
        XCTAssertEqual((closedDetails["invalid_frames"] as? NSNumber)?.intValue, 0)

        // 4. Forged PSK must be rejected by live binary
        let forgedPSKConfig = TransportConfiguration(
            mode: .remoteRelayUDP,
            relayIdentityPublicKey: pinnedRelayPub,
            requireRelayAuthentication: true,
            preSharedKey: Data(repeating: 0xFF, count: 32),
            allowMeteredPaths: true
        )
        let badPSKPath = InterfacePinnedUDPPath(pathId: 4, label: "Forged PSK Test", interfaceName: "lo0", isMetered: false, relayHost: "127.0.0.1", relayPort: port)
        try await badPSKPath.connect(timeoutSeconds: 2.0)
        let forgedPSKClient = TransportClient(configuration: forgedPSKConfig, origin: .remoteRelayInterfacePinned, relay: nil)
        await forgedPSKClient.registerPath(badPSKPath)
        do {
            _ = try await forgedPSKClient.establishSession()
            XCTFail("Expected forged PSK rejection from live relay")
        } catch let err as HandshakeAuthenticationError {
            XCTAssertEqual(err, .rejectedByRelay(HandshakeStatusCode.invalidPSK.rawValue))
        }
        await badPSKPath.close()

        // 5. Wrong relay identity pin must be rejected client-side
        let badPin = Data(repeating: 0xAA, count: 32)
        let badConfig = TransportConfiguration(
            mode: .remoteRelayUDP,
            relayIdentityPublicKey: badPin,
            requireRelayAuthentication: true,
            preSharedKey: loadedFromKeychain,
            allowMeteredPaths: true
        )
        let badPath = InterfacePinnedUDPPath(pathId: 3, label: "Rogue Pin Test", interfaceName: "lo0", isMetered: false, relayHost: "127.0.0.1", relayPort: port)
        try await badPath.connect(timeoutSeconds: 2.0)
        let badClient = TransportClient(configuration: badConfig, origin: .remoteRelayInterfacePinned, relay: nil)
        await badClient.registerPath(badPath)

        do {
            _ = try await badClient.establishSession()
            XCTFail("Expected MITM relayIdentityMismatch failure against live relay")
        } catch let err as HandshakeAuthenticationError {
            XCTAssertEqual(err, .relayIdentityMismatch)
        }
        await badPath.close()

        // 6. Verify graceful SIGTERM shutdown logs
        serverProc.terminate()
        let shutdownEvent = try await logCollector.waitForEvent("relay_shutting_down", timeoutSeconds: 5.0)
        XCTAssertNotNil(shutdownEvent["ts_ms"])
    }

    private static func locateRelayBinary() -> URL? {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        let releaseURL = root.appendingPathComponent("Relay/multiflow-relay/target/release/multiflow-relay")
        if FileManager.default.isExecutableFile(atPath: releaseURL.path) {
            return releaseURL
        }
        let debugURL = root.appendingPathComponent("Relay/multiflow-relay/target/debug/multiflow-relay")
        if FileManager.default.isExecutableFile(atPath: debugURL.path) {
            return debugURL
        }
        return nil
    }
}

private final class LineLogCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var lines: [[String: Any]] = []
    private var partial = Data()

    init(handle: FileHandle) {
        handle.readabilityHandler = { [weak self] fh in
            let chunk = fh.availableData
            guard !chunk.isEmpty, let self else { return }
            self.ingest(chunk)
        }
    }

    private func ingest(_ chunk: Data) {
        lock.withLock {
            partial.append(chunk)
            while let nlRange = partial.firstRange(of: Data([0x0A])) {
                let lineData = partial.subdata(in: partial.startIndex..<nlRange.lowerBound)
                partial.removeSubrange(partial.startIndex...nlRange.lowerBound)
                if let obj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any] {
                    lines.append(obj)
                }
            }
        }
    }

    func waitForEvent(_ eventName: String, timeoutSeconds: TimeInterval) async throws -> [String: Any] {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while Date() < deadline {
            if let match = lock.withLock({ lines.first(where: { ($0["event"] as? String) == eventName }) }) {
                return match
            }
            try? await Task.sleep(nanoseconds: 25_000_000)
        }
        throw NSError(domain: "LinuxRelayInteropTests", code: 1, userInfo: [NSLocalizedDescriptionKey: "Timed out waiting for relay event \(eventName)"])
    }
}

extension LinuxRelayInteropTests {
    private func runTrials(port: UInt16, configuration: TransportConfiguration) async throws {
        let extended = ProcessInfo.processInfo.environment["MULTIFLOW_EXTENDED_LOOPBACK"] == "1"
        let budget = (extended ? 16 : 2) * 1_048_576
        let payload = Data(repeating: 0x51, count: 24_000)
        func connect(_ id: UInt8, to client: TransportClient) async throws {
            let path = InterfacePinnedUDPPath(pathId: id, label: "Loopback \(id)", interfaceName: "lo0",
                                             isMetered: false, relayHost: "127.0.0.1", relayPort: port)
            try await path.connect()
            await client.registerPath(path)
        }
        for trial in 1...3 {
            for direction in BenchmarkDirection.allCases {
                for ids: [UInt8] in [[1], [2], [1, 2]] {
                    let meter = BenchmarkMeter(seconds: 5, bytes: budget)
                    let client = TransportClient(configuration: configuration, origin: .localLoopbackRelay, relay: nil)
                    await client.measure(with: meter)
                    for id in ids { try await connect(id, to: client) }
                    _ = try await client.establishSession()
                    let heartbeats = await client.sendHeartbeats()
                    XCTAssertEqual(heartbeats.count, ids.count)
                    let channels = direction == .upload ? [] : try await client.downloadChannels(bytes: budget, seconds: 5)
                    do {
                        while !(await meter.finished) {
                            try await client.benchmarkBatch(payload, direction: direction, channels: channels)
                        }
                    } catch RunLimit.reached {}
                    await client.closeSession()
                    let result = await meter.snapshot("done")
                    XCTAssertLessThanOrEqual(result.bytes, budget)
                    XCTAssertEqual(result.useful > 0, direction != .download)
                    XCTAssertEqual(result.downloaded > 0, direction != .upload)
                    XCTAssertEqual(result.downloaded % 1200, 0)
                    XCTAssertEqual(result.downloadByID.count, direction == .upload ? 0 : ids.count)
                    XCTAssertEqual(result.paths.count, 1, "Both sockets use the same physical interface")
                    let row = try XCTUnwrap(result.paths["lo0"])
                    print("MF17,\(trial),\(direction.rawValue),\(ids.map(String.init).joined()),\(result.seconds),\(result.useful),\(result.downloaded),\(result.bytes),\(row.rtt ?? -1),\(row.jitter ?? -1),\(row.loss ?? -1),\(row.retries),\(result.cpuPercent ?? -1),\(result.peakRSS ?? -1)")
                }
            }
        }

        let client = TransportClient(configuration: configuration, origin: .localLoopbackRelay, relay: nil)
        let meter = BenchmarkMeter(seconds: 10, bytes: budget)
        await client.measure(with: meter)
        try await connect(1, to: client)
        try await connect(2, to: client)
        _ = try await client.establishSession()
        var channels = try await client.downloadChannels(bytes: budget, seconds: 10)
        try await DownloadChannel.receive(channels)
        await client.removePath(pathId: 1)
        channels = try await client.downloadChannels(bytes: budget, seconds: 10)
        XCTAssertEqual(channels.count, 1)
        try await DownloadChannel.receive(channels)
        let start = ContinuousClock.now
        try await connect(1, to: client)
        channels = try await client.downloadChannels(bytes: budget, seconds: 10)
        let before = await meter.snapshot("before")
        try await DownloadChannel.receive(channels)
        let after = await meter.snapshot("after")
        XCTAssertGreaterThan(after.downloadByID[1] ?? 0, before.downloadByID[1] ?? 0)
        print("MF17 recovery \(start.duration(to: .now))")
        let active = channels
        let task = Task {
            while true {
                try Task.checkCancellation()
                try await DownloadChannel.receive(active)
            }
        }
        // Verify cancellation after the transfer has made progress.
        for _ in 0..<100 {
            if await meter.snapshot("running").downloaded > after.downloaded { break }
            try await Task.sleep(for: .milliseconds(1))
        }
        task.cancel()
        do { try await task.value; XCTFail("Expected cancellation") } catch is CancellationError {}
        let cancelled = await meter.snapshot("cancelled")
        XCTAssertGreaterThan(cancelled.downloaded, after.downloaded)
        await client.closeSession()
        let context = await client.activeSessionSecurityContext()
        XCTAssertNil(context)
    }
}
