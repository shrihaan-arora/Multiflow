import XCTest
import CryptoKit
import MultiflowTransport

/// Headless localhost integration harness exercising:
/// Swift `MultiflowPacketTransportAdapter` → `TransportClient` → `InterfacePinnedUDPPath` (`lo0`)
/// → encrypted ChaCha20-Poly1305 UDP → real Rust `multiflow-relay` process → encrypted ACK.
///
/// Note: Per `FORWARDING_CONTRACT.md`, live Rust `serve` ACKs C2R DATA frames but does not yet
/// transmit R2C DATA frames, so this test verifies real C2R UDP + Rust ACK interoperability
/// without claiming live R2C IP forwarding.
final class LocalhostRelayPacketIntegrationTests: XCTestCase {
    func testEncryptedIPv4AndIPv6PacketsOverLocalhostUDPToRustRelay() async throws {
        guard let relayBinaryURL = Self.locateRelayBinary() else {
            throw XCTSkip("multiflow-relay binary not found; build Relay/multiflow-relay first")
        }

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("multiflow-s5-interop-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let keygen = Process()
        keygen.executableURL = relayBinaryURL
        keygen.arguments = ["keygen", "--out-dir", tempDir.path]
        let keygenOut = Pipe()
        keygen.standardOutput = keygenOut
        try keygen.run()
        keygen.waitUntilExit()
        XCTAssertEqual(keygen.terminationStatus, 0)

        let keygenJSON = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: keygenOut.fileHandleForReading.readDataToEndOfFile()) as? [String: Any]
        )
        let pubHex = try XCTUnwrap(keygenJSON["relay_identity_public_key_hex"] as? String)
        let pskPath = try XCTUnwrap(keygenJSON["psk_file"] as? String)
        let cfgPath = try XCTUnwrap(keygenJSON["config_written"] as? String)
        let pinnedPub = try XCTUnwrap(Self.decodeHex(pubHex))
        let pskData = try RelayCredentialStore.loadHexSecretFromProtectedFile(atPath: pskPath)

        let relayProc = Process()
        relayProc.executableURL = relayBinaryURL
        relayProc.arguments = ["serve", "--config", cfgPath, "--bind", "127.0.0.1:0", "--metrics-interval", "60"]
        let stdoutPipe = Pipe()
        relayProc.standardOutput = stdoutPipe
        try relayProc.run()
        defer {
            if relayProc.isRunning {
                relayProc.terminate()
                relayProc.waitUntilExit()
            }
        }

        let port = try await Self.waitForRelayListeningPort(handle: stdoutPipe.fileHandleForReading)

        let config = TransportConfiguration(
            mode: .remoteRelayUDP,
            schedulingMode: .latencyWeightedAggregate,
            maxPayloadPerFrame: 1280,
            relayIdentityPublicKey: pinnedPub,
            requireRelayAuthentication: true,
            preSharedKey: pskData,
            allowMeteredPaths: false
        )
        let client = TransportClient(configuration: config, origin: .remoteRelayInterfacePinned, relay: nil)
        let udpPath = InterfacePinnedUDPPath(
            pathId: 1,
            label: "Loopback Lab",
            interfaceName: "lo0",
            isMetered: false,
            relayHost: "127.0.0.1",
            relayPort: port
        )
        try await udpPath.connect(timeoutSeconds: 3.0)
        await client.registerPath(udpPath)

        let adapter = MultiflowPacketTransportAdapter(
            transportClient: client,
            consentPolicy: TransportPathConsentPolicy(allowWiFi: true, allowMeteredUSB: false)
        )

        let validator = PacketValidator(maxPacketBytes: 1280)
        let v4 = try validator.validate(Self.sampleIPv4Packet(payloadSize: 20))
        let v6 = try validator.validate(Self.sampleIPv6Packet(payloadSize: 24))

        let clock = ContinuousClock()
        let start = clock.now
        try await adapter.sendPacket(v4)
        try await adapter.sendPacket(v6)
        let elapsed = start.duration(to: clock.now)
        let rttMs = Double(elapsed.components.seconds) * 1000.0 + Double(elapsed.components.attoseconds) / 1e15

        let adapterMetrics = await adapter.metricsSnapshot()
        let pathMetrics = await udpPath.currentMetrics()

        XCTAssertEqual(adapterMetrics.outboundSent, 2)
        XCTAssertGreaterThanOrEqual(pathMetrics.framesDelivered, 2)
        XCTAssertEqual(pathMetrics.framesDropped, 0)
        XCTAssertGreaterThan(rttMs, 0)

        await adapter.close()
    }

    private static func locateRelayBinary() -> URL? {
        if let env = ProcessInfo.processInfo.environment["MULTIFLOW_RELAY_BIN"],
           FileManager.default.isExecutableFile(atPath: env) {
            return URL(fileURLWithPath: env)
        }
        let candidates = [
            "/Users/SHREEHANARORA/dev/programs/MultiFlow-relay-dev/Relay/multiflow-relay/target/debug/multiflow-relay",
            "/Users/SHREEHANARORA/dev/programs/MultiFlow/Relay/multiflow-relay/target/release/multiflow-relay",
            "/Users/SHREEHANARORA/dev/programs/MultiFlow/Relay/multiflow-relay/target/debug/multiflow-relay"
        ]
        for path in candidates where FileManager.default.isExecutableFile(atPath: path) {
            return URL(fileURLWithPath: path)
        }
        return nil
    }

    private static func waitForRelayListeningPort(handle: FileHandle) async throws -> UInt16 {
        let deadline = Date().addingTimeInterval(5.0)
        var buffer = Data()
        while Date() < deadline {
            let chunk = handle.availableData
            if !chunk.isEmpty {
                buffer.append(chunk)
                if let text = String(data: buffer, encoding: .utf8) {
                    for line in text.split(separator: "\n") {
                        if line.contains("relay_listening"),
                           let data = line.data(using: .utf8),
                           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                           let details = obj["details"] as? [String: Any],
                           let bind = details["bind"] as? String,
                           let portStr = bind.split(separator: ":").last,
                           let port = UInt16(portStr) {
                            return port
                        }
                    }
                }
            }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        throw NSError(domain: "LocalhostInterop", code: 1, userInfo: [NSLocalizedDescriptionKey: "Timed out waiting for relay_listening"])
    }

    private static func decodeHex(_ hex: String) -> Data? {
        guard hex.count % 2 == 0 else { return nil }
        var data = Data(capacity: hex.count / 2)
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            guard let byte = UInt8(hex[idx..<next], radix: 16) else { return nil }
            data.append(byte)
            idx = next
        }
        return data
    }

    private static func sampleIPv4Packet(payloadSize: Int) -> Data {
        let total = 20 + payloadSize
        var bytes = [UInt8](repeating: 0, count: total)
        bytes[0] = 0x45
        bytes[2] = UInt8((total >> 8) & 0xFF)
        bytes[3] = UInt8(total & 0xFF)
        bytes[8] = 64
        bytes[9] = 17
        return Data(bytes)
    }

    private static func sampleIPv6Packet(payloadSize: Int) -> Data {
        let total = 40 + payloadSize
        var bytes = [UInt8](repeating: 0, count: total)
        bytes[0] = 0x60
        bytes[4] = UInt8((payloadSize >> 8) & 0xFF)
        bytes[5] = UInt8(payloadSize & 0xFF)
        bytes[6] = 17
        bytes[7] = 64
        return Data(bytes)
    }
}
