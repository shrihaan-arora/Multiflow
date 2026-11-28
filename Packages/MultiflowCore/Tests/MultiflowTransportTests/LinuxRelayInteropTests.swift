import XCTest
import CryptoKit
@testable import MultiflowTransport

/// Cross-language live UDP wire interoperability test launching the real compiled Rust `multiflow-relay`
/// executable as a separate OS process, performing `keygen`, authenticating with pinned Ed25519 + PSK,
/// transferring a fragmented 24 KB payload across two independent `InterfacePinnedUDPPath` sockets on `lo0`,
/// and verifying structured JSON logs from the relay process confirm byte-for-byte reassembly.
final class LinuxRelayInteropTests: XCTestCase {
    func testSwiftClientInteroperatesWithRealRustRelayProcessOverUDP() async throws {
        guard let relayBinaryURL = Self.locateRelayBinary() else {
            throw XCTSkip("multiflow-relay binary not built yet; run cargo build --release inside Relay/multiflow-relay")
        }

        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("multiflow-relay-interop-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // 1. Run `multiflow-relay keygen --out-dir <tempDir>` to provision Ed25519 identity + PSK
        let keygenProc = Process()
        keygenProc.executableURL = relayBinaryURL
        keygenProc.arguments = ["keygen", "--out-dir", tempDir.path]
        let keygenPipe = Pipe()
        keygenProc.standardOutput = keygenPipe
        try keygenProc.run()
        keygenProc.waitUntilExit()
        XCTAssertEqual(keygenProc.terminationStatus, 0)

        let keygenData = keygenPipe.fileHandleForReading.readDataToEndOfFile()
        let keygenObj = try XCTUnwrap(try JSONSerialization.jsonObject(with: keygenData) as? [String: Any])
        let pubHex = try XCTUnwrap(keygenObj["relay_identity_public_key_hex"] as? String)
        let pskHex = try XCTUnwrap(keygenObj["psk_hex"] as? String)
        let cfgPath = try XCTUnwrap(keygenObj["config_written"] as? String)

        let pinnedRelayPub = try XCTUnwrap(RealMultipathValidator.decodeHex(pubHex))
        let pskData = try XCTUnwrap(RealMultipathValidator.decodeHex(pskHex))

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

        // Wait for `relay_listening` JSON log line containing ephemeral OS-assigned port
        let logCollector = LineLogCollector(handle: stdoutPipe.fileHandleForReading)
        let listeningLine = try await logCollector.waitForEvent("relay_listening", timeoutSeconds: 5.0)
        let details = try XCTUnwrap(listeningLine["details"] as? [String: Any])
        let bindStr = try XCTUnwrap(details["bind"] as? String)
        let portString = try XCTUnwrap(bindStr.split(separator: ":").last.map(String.init))
        let port = try XCTUnwrap(UInt16(portString))

        // 3. Connect Swift client over TWO real OS UDP sockets (`lo0`) to the external Rust relay process
        let config = TransportConfiguration(
            mode: .remoteRelayUDP,
            schedulingMode: .latencyWeightedAggregate,
            maxPayloadPerFrame: 1000,
            relayIdentityPublicKey: pinnedRelayPub,
            requireRelayAuthentication: true,
            preSharedKey: pskData,
            allowMeteredPaths: true
        )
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

        // 4. Verify structured JSON telemetry from Rust relay confirms exact byte count, SHA-256 prefix & dual paths
        let closedEvent = try await logCollector.waitForEvent("session_closed", timeoutSeconds: 5.0)
        let closedDetails = try XCTUnwrap(closedEvent["details"] as? [String: Any])
        XCTAssertEqual((closedDetails["reconstructed_bytes"] as? NSNumber)?.intValue, 24_000)
        XCTAssertEqual(closedDetails["reconstructed_sha256_prefix"] as? String, expectedShaPrefix)
        XCTAssertEqual((closedDetails["paths_observed"] as? NSNumber)?.intValue, 2)
        XCTAssertEqual((closedDetails["replayed_frames"] as? NSNumber)?.intValue, 0)
        XCTAssertEqual((closedDetails["invalid_frames"] as? NSNumber)?.intValue, 0)

        // 5. Verify rogue pinned key fails even against live binary!
        let badPin = Data(repeating: 0xAA, count: 32)
        let badConfig = TransportConfiguration(
            mode: .remoteRelayUDP,
            relayIdentityPublicKey: badPin,
            requireRelayAuthentication: true,
            preSharedKey: pskData,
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
    }

    private static func locateRelayBinary() -> URL? {
        // Resolve relative to source tree root: Packages/MultiflowCore/Tests/MultiflowTransportTests/LinuxRelayInteropTests.swift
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
