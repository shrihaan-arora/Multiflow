import Foundation
import CryptoKit

/// Session handshake request initiating X25519 key agreement with a Multiflow relay.
public struct TransportHandshakeInit: Codable, Sendable, Equatable {
    public let sessionId: UInt64
    public let clientEphemeralPublicKeyRaw: Data
    public let timestampMilliseconds: Int64

    public init(sessionId: UInt64, clientEphemeralPublicKeyRaw: Data, timestampMilliseconds: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) {
        self.sessionId = sessionId
        self.clientEphemeralPublicKeyRaw = clientEphemeralPublicKeyRaw
        self.timestampMilliseconds = timestampMilliseconds
    }
}

/// Relay handshake acknowledgment completing X25519 key agreement.
public struct TransportHandshakeAck: Codable, Sendable, Equatable {
    public let sessionId: UInt64
    public let relayEphemeralPublicKeyRaw: Data
    public let accepted: Bool

    public init(sessionId: UInt64, relayEphemeralPublicKeyRaw: Data, accepted: Bool = true) {
        self.sessionId = sessionId
        self.relayEphemeralPublicKeyRaw = relayEphemeralPublicKeyRaw
        self.accepted = accepted
    }
}

/// Payload carried inside `FrameType.ack` frames.
public struct TransportAckPayload: Codable, Sendable, Equatable {
    public let acknowledgedSequence: UInt64
    public let highestContiguousSequence: UInt64
    public let echoedTimestampNanos: UInt64

    public init(acknowledgedSequence: UInt64, highestContiguousSequence: UInt64, echoedTimestampNanos: UInt64 = 0) {
        self.acknowledgedSequence = acknowledgedSequence
        self.highestContiguousSequence = highestContiguousSequence
        self.echoedTimestampNanos = echoedTimestampNanos
    }
}

/// Cryptographic session state holding directional X25519-derived ChaCha20-Poly1305 contexts
/// and strictly monotonic sequence counters.
public actor TransportSession {
    public nonisolated let sessionId: UInt64
    public nonisolated let clientToRelayCipher: FrameCipherContext
    public nonisolated let relayToClientCipher: FrameCipherContext

    private var outgoingSequence: UInt64 = 0
    private var outgoingMessageId: UInt32 = 0
    private var lastActivityAt: Date = Date()

    public init(
        sessionId: UInt64,
        clientToRelayCipher: FrameCipherContext,
        relayToClientCipher: FrameCipherContext
    ) {
        self.sessionId = sessionId
        self.clientToRelayCipher = clientToRelayCipher
        self.relayToClientCipher = relayToClientCipher
    }

    public func nextSequence() -> UInt64 {
        outgoingSequence += 1
        lastActivityAt = Date()
        return outgoingSequence
    }

    public func nextMessageId() -> UInt32 {
        outgoingMessageId &+= 1
        if outgoingMessageId == 0 { outgoingMessageId = 1 }
        return outgoingMessageId
    }

    public func touchActivity() {
        lastActivityAt = Date()
    }

    public func isExpired(timeoutSeconds: TimeInterval, now: Date = Date()) -> Bool {
        now.timeIntervalSince(lastActivityAt) > timeoutSeconds
    }

    /// Derives paired Client & Relay `FrameCipherContext` keys via X25519 + HKDF-SHA256.
    public static func deriveSessionCiphers(
        sharedSecret: SharedSecret,
        sessionId: UInt64
    ) -> (clientToRelay: FrameCipherContext, relayToClient: FrameCipherContext) {
        var sessionSalt = Data()
        var sidBE = sessionId.bigEndian
        Swift.withUnsafeBytes(of: &sidBE) { sessionSalt.append(contentsOf: $0) }

        let c2rKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: sessionSalt,
            sharedInfo: Data("Multiflow-v1-C2R-Key".utf8),
            outputByteCount: 32
        )
        let r2cKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: sessionSalt,
            sharedInfo: Data("Multiflow-v1-R2C-Key".utf8),
            outputByteCount: 32
        )

        let c2rSaltKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: sessionSalt,
            sharedInfo: Data("Multiflow-v1-C2R-Salt".utf8),
            outputByteCount: 4
        )
        let r2cSaltKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: sessionSalt,
            sharedInfo: Data("Multiflow-v1-R2C-Salt".utf8),
            outputByteCount: 4
        )

        let c2rSalt = c2rSaltKey.withUnsafeBytes { Data($0) }
        let r2cSalt = r2cSaltKey.withUnsafeBytes { Data($0) }

        return (
            FrameCipherContext(key: c2rKey, nonceSalt: c2rSalt),
            FrameCipherContext(key: r2cKey, nonceSalt: r2cSalt)
        )
    }
}
