import Foundation
import MultiflowCore
import Network

/// Saved endpoints share Ballistic's fixed identity and Keychain account.
public struct BallisticProfile: Codable, Hashable, Sendable {
    public static let lan = Self(host: "192.168.86.23", port: 5895)
    public static let pin = RealMultipathValidator.decodeHex(
        "525832b72ca1807b09a01c32e35e20e74e8dbf492d6f8359e37f45cee99c4d21")!
    public let host: String
    public let port: UInt16
    public var endpoint: String { host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)" }

    public init(host: String, port: UInt16) {
        self.host = host
        self.port = port
    }

    /// Original LAN-only profile policy.
    public var valid: Bool { port > 0 && RelayScope(host) == .lan }

    public var validEndpoint: Bool {
        port > 0 && RelayScope(host) != .invalid
    }

    static func eligible(_ kind: InterfaceKind, expensive: Bool, constrained: Bool) -> Bool {
        kind == .wifi && !expensive && !constrained
    }
}

public enum BallisticState: Equatable, Sendable {
    case disconnected, connecting, authenticated(String, Double), tested(String, Double)
    case retry(Int, String), failed(String)
}

private enum ConnectionIssue: String, LocalizedError {
    case invalid = "Enter an IPv4 or global IPv6 address and port 1–65535."
    case wifi = "No compatible unmetered Wi-Fi route."
    case heartbeat = "No authenticated heartbeat ACK."
    var errorDescription: String? { rawValue }
}

public enum BallisticRelay {
    public typealias Update = @Sendable (BallisticState) async -> Void

    public static func run(_ profile: BallisticProfile, testOnly: Bool, update: @escaping Update) async {
        await recover(testOnly: testOnly, update: update) {
            try await session(profile, testOnly: testOnly, update: update)
        }
    }

    static func recover(testOnly: Bool, update: Update,
                        sleep: (Int) async throws -> Void = { try await Task.sleep(for: .seconds($0)) },
                        attempt: () async throws -> Void) async {
        for index in 0...3 {
            guard !Task.isCancelled else { break }
            await update(.connecting)
            do {
                try Task.checkCancellation()
                try await attempt()
                if !Task.isCancelled { return }
                break
            } catch {
                if Task.isCancelled || error is CancellationError { break }
                let message = error is HandshakeAuthenticationError
                    ? "UDP reply received · Authentication failed · " + error.localizedDescription
                    : error.localizedDescription
                if testOnly || index == 3 || error is CredentialStoreError ||
                    error is HandshakeAuthenticationError || error as? ConnectionIssue == .invalid {
                    await update(.failed(message))
                    return
                }
                let delay = 2 << index
                await update(.retry(delay, message))
                do { try await sleep(delay) } catch { break }
            }
        }
        await update(.disconnected)
    }

    private static func session(_ profile: BallisticProfile, testOnly: Bool, update: Update) async throws {
        guard profile.validEndpoint else { throw ConnectionIssue.invalid }
        let snapshot = try await InterfaceDiscoveryService().discoverSnapshot()
        guard let wifi = snapshot.interfaces.first(where: {
            BallisticProfile.eligible($0.kind, expensive: $0.isExpensive, constrained: $0.isConstrained)
                && PathReadiness($0, routes: snapshot.routing.routes, host: profile.host).candidate
        }) else { throw ConnectionIssue.wifi }
        try Task.checkCancellation()
        let psk = try RelayCredentialStore.loadPSK(account: "ballistic-lan")
        guard psk.count == 32 else { throw CredentialStoreError.invalidKeyLength(expected: 32, actual: psk.count) }
        let config = TransportConfiguration(mode: .remoteRelayUDP, relayIdentityPublicKey: BallisticProfile.pin,
                                            requireRelayAuthentication: true, preSharedKey: psk, allowMeteredPaths: false)
        let client = TransportClient(configuration: config, origin: .remoteRelayInterfacePinned, relay: nil)
        let path = InterfacePinnedUDPPath(pathId: 1, label: "Ballistic Wi-Fi", interfaceName: wifi.bsdName,
                                          isMetered: false, relayHost: profile.host, relayPort: profile.port,
                                          allowLoopbackWithoutNWInterface: false, requireUnmeteredWiFi: true,
                                          expectedIndex: wifi.index, expectedKind: .wifi)
        try await maintain(client: client, path: path, testOnly: testOnly, update: update)
    }

    static func maintain(client: TransportClient, path: InterfacePinnedUDPPath,
                         testOnly: Bool, update: Update) async throws {
        do {
            try Task.checkCancellation()
            try await path.connect()
            await client.registerPath(path)
            try Task.checkCancellation()
            _ = try await client.establishSession()
            while true {
                try Task.checkCancellation()
                guard let latency = await client.sendHeartbeats()[1] else { throw ConnectionIssue.heartbeat }
                try Task.checkCancellation()
                if testOnly {
                    await client.closeSession()
                    try Task.checkCancellation()
                    await update(.tested(path.interfaceName, latency))
                    return
                }
                await update(.authenticated(path.interfaceName, latency))
                try await Task.sleep(for: .seconds(10))
            }
        } catch {
            await client.closeSession()
            await path.close()
            throw error
        }
    }
}
