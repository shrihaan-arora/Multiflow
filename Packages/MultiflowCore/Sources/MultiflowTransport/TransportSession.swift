import Foundation
import CryptoKit

/// Failures that can occur during authenticated X25519 + Ed25519 + PSK session establishment.
public enum HandshakeAuthenticationError: Error, LocalizedError, Equatable {
    case malformedHandshakePayload
    case expiredTimestamp
    case replayedNonce
    case missingRelayIdentityPin
    case relayIdentityMismatch
    case invalidRelaySignature
    case invalidKeyConfirmationTag
    case invalidClientSignature
    case invalidPreSharedKey
    case rejectedByRelay(UInt8)
    case sessionCapacityExceeded

    public var errorDescription: String? {
        switch self {
        case .malformedHandshakePayload: return "Malformed handshake wire payload"
        case .expiredTimestamp: return "Handshake timestamp outside allowed clock skew window"
        case .replayedNonce: return "Replayed handshake nonce rejected"
        case .missingRelayIdentityPin: return "Strict relay identity verification requested without pinned public key"
        case .relayIdentityMismatch: return "Relay public identity key does not match pinned trust key"
        case .invalidRelaySignature: return "Relay Ed25519 transcript signature verification failed (possible MITM)"
        case .invalidKeyConfirmationTag: return "Relay HMAC key-confirmation tag failed"
        case .invalidClientSignature: return "Client Ed25519 handshake signature invalid"
        case .invalidPreSharedKey: return "Pre-shared authorization key verification failed"
        case .rejectedByRelay(let code): return "Relay rejected session setup (status code \(code))"
        case .sessionCapacityExceeded: return "Relay reached maximum active session limit"
        }
    }
}

/// Relay handshake response code embedded in `TransportHandshakeAck`.
public enum HandshakeStatusCode: UInt8, Sendable, Equatable {
    case ok = 0
    case expiredTimestamp = 1
    case replayedNonce = 2
    case unauthorizedClient = 3
    case invalidPSK = 4
    case capacityExceeded = 5
    case invalidKey = 6
    case other = 7
}

/// Canonical 192-byte session initiation frame signed optionally by client Ed25519 & PSK.
public struct TransportHandshakeInit: Sendable, Equatable {
    public static let wireSize: Int = 192
    public static let prefixBytesCount: Int = 96

    public let sessionId: UInt64
    public let timestampMilliseconds: Int64
    public let clientNonce: Data // 16 bytes
    public let clientEphemeralPublicKeyRaw: Data // 32 bytes X25519
    public let clientIdentityPublicKeyRaw: Data // 32 bytes Ed25519 (or 32 zeros)
    public let clientSignature: Data // 64 bytes Ed25519 (or 64 zeros)
    public let pskMacTag: Data // 32 bytes HMAC-SHA256 (or 32 zeros)

    public init(
        sessionId: UInt64,
        timestampMilliseconds: Int64 = Int64(Date().timeIntervalSince1970 * 1000),
        clientNonce: Data = TransportSession.randomBytes(count: 16),
        clientEphemeralPublicKeyRaw: Data,
        clientIdentityPublicKeyRaw: Data = Data(repeating: 0, count: 32),
        clientSignature: Data = Data(repeating: 0, count: 64),
        pskMacTag: Data = Data(repeating: 0, count: 32)
    ) {
        self.sessionId = sessionId
        self.timestampMilliseconds = timestampMilliseconds
        self.clientNonce = Self.fixedLength(clientNonce, count: 16)
        self.clientEphemeralPublicKeyRaw = Self.fixedLength(clientEphemeralPublicKeyRaw, count: 32)
        self.clientIdentityPublicKeyRaw = Self.fixedLength(clientIdentityPublicKeyRaw, count: 32)
        self.clientSignature = Self.fixedLength(clientSignature, count: 64)
        self.pskMacTag = Self.fixedLength(pskMacTag, count: 32)
    }

    /// Bytes `[0..<96]` authenticated by client signature and PSK MAC.
    public func transcriptPrefix() -> Data {
        var data = Data()
        data.reserveCapacity(Self.prefixBytesCount)
        data.appendBigEndian(sessionId)                  // 0..7 (8)
        data.appendBigEndian(timestampMilliseconds)      // 8..15 (8)
        data.append(clientNonce)                         // 16..31 (16)
        data.append(clientEphemeralPublicKeyRaw)         // 32..63 (32)
        data.append(clientIdentityPublicKeyRaw)          // 64..95 (32)
        assert(data.count == Self.prefixBytesCount)
        return data
    }

    public func encodeBinary() -> Data {
        var data = transcriptPrefix()
        data.reserveCapacity(Self.wireSize)
        data.append(clientSignature)                     // 96..159 (64)
        data.append(pskMacTag)                           // 160..191 (32)
        assert(data.count == Self.wireSize)
        return data
    }

    public static func decodeBinary(from data: Data) throws -> TransportHandshakeInit {
        guard data.count == Self.wireSize else {
            throw HandshakeAuthenticationError.malformedHandshakePayload
        }
        return TransportHandshakeInit(
            sessionId: data.readBigEndianUInt64(at: 0),
            timestampMilliseconds: data.readBigEndianInt64(at: 8),
            clientNonce: Data(data[16..<32]),
            clientEphemeralPublicKeyRaw: Data(data[32..<64]),
            clientIdentityPublicKeyRaw: Data(data[64..<96]),
            clientSignature: Data(data[96..<160]),
            pskMacTag: Data(data[160..<192])
        )
    }

    public static func createSigned(
        sessionId: UInt64,
        clientEphemeralPublicKeyRaw: Data,
        clientSigningKey: Curve25519.Signing.PrivateKey? = nil,
        preSharedKey: Data? = nil,
        timestampMilliseconds: Int64 = Int64(Date().timeIntervalSince1970 * 1000),
        clientNonce: Data = TransportSession.randomBytes(count: 16)
    ) throws -> TransportHandshakeInit {
        let clientPub = clientSigningKey?.publicKey.rawRepresentation ?? Data(repeating: 0, count: 32)
        var draft = TransportHandshakeInit(
            sessionId: sessionId,
            timestampMilliseconds: timestampMilliseconds,
            clientNonce: clientNonce,
            clientEphemeralPublicKeyRaw: clientEphemeralPublicKeyRaw,
            clientIdentityPublicKeyRaw: clientPub
        )

        var sig = Data(repeating: 0, count: 64)
        if let clientSigningKey {
            var authMsg = Data("Multiflow-Client-Auth-v2".utf8)
            authMsg.append(draft.transcriptPrefix())
            sig = try clientSigningKey.signature(for: authMsg)
        }

        var pskTag = Data(repeating: 0, count: 32)
        if let preSharedKey, !preSharedKey.isEmpty {
            let macKey = SymmetricKey(data: SHA256.hash(data: preSharedKey))
            var macMsg = Data("Multiflow-PSK-v2".utf8)
            macMsg.append(draft.transcriptPrefix())
            let code = HMAC<SHA256>.authenticationCode(for: macMsg, using: macKey)
            pskTag = Data(code)
        }

        draft = TransportHandshakeInit(
            sessionId: sessionId,
            timestampMilliseconds: timestampMilliseconds,
            clientNonce: clientNonce,
            clientEphemeralPublicKeyRaw: clientEphemeralPublicKeyRaw,
            clientIdentityPublicKeyRaw: clientPub,
            clientSignature: sig,
            pskMacTag: pskTag
        )
        return draft
    }

    private static func fixedLength(_ input: Data, count: Int) -> Data {
        if input.count == count { return input }
        if input.count > count { return Data(input.prefix(count)) }
        var padded = input
        padded.append(Data(repeating: 0, count: count - input.count))
        return padded
    }
}

/// Canonical 186-byte authenticated relay handshake acknowledgment proving relay identity via Ed25519
/// and shared key possession via HMAC-SHA256 key confirmation.
public struct TransportHandshakeAck: Sendable, Equatable {
    public static let wireSize: Int = 186
    public static let unsignedPrefixBytesCount: Int = 90
    public static let signedPrefixBytesCount: Int = 122

    public let sessionId: UInt64
    public let accepted: Bool
    public let statusCode: HandshakeStatusCode
    public let relayNonce: Data // 16 bytes
    public let relayEphemeralPublicKeyRaw: Data // 32 bytes X25519
    public let relayIdentityPublicKeyRaw: Data // 32 bytes Ed25519
    public let keyConfirmationTag: Data // 32 bytes HMAC-SHA256
    public let relaySignature: Data // 64 bytes Ed25519

    public init(
        sessionId: UInt64,
        accepted: Bool,
        statusCode: HandshakeStatusCode = .ok,
        relayNonce: Data = TransportSession.randomBytes(count: 16),
        relayEphemeralPublicKeyRaw: Data,
        relayIdentityPublicKeyRaw: Data,
        keyConfirmationTag: Data = Data(repeating: 0, count: 32),
        relaySignature: Data = Data(repeating: 0, count: 64)
    ) {
        self.sessionId = sessionId
        self.accepted = accepted
        self.statusCode = statusCode
        self.relayNonce = Self.fixedLength(relayNonce, count: 16)
        self.relayEphemeralPublicKeyRaw = Self.fixedLength(relayEphemeralPublicKeyRaw, count: 32)
        self.relayIdentityPublicKeyRaw = Self.fixedLength(relayIdentityPublicKeyRaw, count: 32)
        self.keyConfirmationTag = Self.fixedLength(keyConfirmationTag, count: 32)
        self.relaySignature = Self.fixedLength(relaySignature, count: 64)
    }

    /// Bytes `[0..<90]` used in key confirmation tag computation.
    public func unsignedPrefix() -> Data {
        var data = Data()
        data.reserveCapacity(Self.unsignedPrefixBytesCount)
        data.appendBigEndian(sessionId)                      // 0..7 (8)
        data.append(accepted ? 1 : 0)                        // 8 (1)
        data.append(statusCode.rawValue)                     // 9 (1)
        data.append(relayNonce)                              // 10..25 (16)
        data.append(relayEphemeralPublicKeyRaw)              // 26..57 (32)
        data.append(relayIdentityPublicKeyRaw)               // 58..89 (32)
        assert(data.count == Self.unsignedPrefixBytesCount)
        return data
    }

    /// Bytes `[0..<122]` signed by the relay Ed25519 identity key.
    public func signedPrefix() -> Data {
        var data = unsignedPrefix()
        data.reserveCapacity(Self.signedPrefixBytesCount)
        data.append(keyConfirmationTag)                      // 90..121 (32)
        assert(data.count == Self.signedPrefixBytesCount)
        return data
    }

    public func encodeBinary() -> Data {
        var data = signedPrefix()
        data.reserveCapacity(Self.wireSize)
        data.append(relaySignature)                          // 122..185 (64)
        assert(data.count == Self.wireSize)
        return data
    }

    public static func decodeBinary(from data: Data) throws -> TransportHandshakeAck {
        guard data.count == Self.wireSize else {
            throw HandshakeAuthenticationError.malformedHandshakePayload
        }
        return TransportHandshakeAck(
            sessionId: data.readBigEndianUInt64(at: 0),
            accepted: data[8] == 1,
            statusCode: HandshakeStatusCode(rawValue: data[9]) ?? .other,
            relayNonce: Data(data[10..<26]),
            relayEphemeralPublicKeyRaw: Data(data[26..<58]),
            relayIdentityPublicKeyRaw: Data(data[58..<90]),
            keyConfirmationTag: Data(data[90..<122]),
            relaySignature: Data(data[122..<186])
        )
    }

    private static func fixedLength(_ input: Data, count: Int) -> Data {
        if input.count == count { return input }
        if input.count > count { return Data(input.prefix(count)) }
        var padded = input
        padded.append(Data(repeating: 0, count: count - input.count))
        return padded
    }
}

/// Cryptographic session state holding directional X25519-derived ChaCha20-Poly1305 contexts,
/// authenticated relay identity metadata, and strictly monotonic wire packet counters.
public actor TransportSession {
    public static let maxSafePacketSequence: UInt64 = UInt64.max - 4096

    public nonisolated let sessionId: UInt64
    public nonisolated let clientToRelayCipher: FrameCipherContext
    public nonisolated let relayToClientCipher: FrameCipherContext
    public nonisolated let relayIdentityPublicKeyRaw: Data
    public nonisolated let relayFingerprintHex: String
    public nonisolated let isAuthenticated: Bool

    private var outgoingPacketSequence: UInt64 = 0
    private var outgoingStreamSequence: UInt64 = 0
    private var outgoingMessageId: UInt32 = 0
    private var incomingReplayWindow = ReplayWindow()
    private var lastActivityAt: Date = Date()

    public init(
        sessionId: UInt64,
        clientToRelayCipher: FrameCipherContext,
        relayToClientCipher: FrameCipherContext,
        relayIdentityPublicKeyRaw: Data,
        isAuthenticated: Bool
    ) {
        self.sessionId = sessionId
        self.clientToRelayCipher = clientToRelayCipher
        self.relayToClientCipher = relayToClientCipher
        self.relayIdentityPublicKeyRaw = relayIdentityPublicKeyRaw
        self.relayFingerprintHex = Self.fingerprintHex(for: relayIdentityPublicKeyRaw)
        self.isAuthenticated = isAuthenticated
    }

    /// Returns a strictly monotonic wire packet counter (for AEAD nonce + replay protection).
    public func nextPacketSequence() throws -> UInt64 {
        guard outgoingPacketSequence < Self.maxSafePacketSequence else {
            throw FrameCodecError.sequenceSpaceExhausted
        }
        outgoingPacketSequence += 1
        lastActivityAt = Date()
        return outgoingPacketSequence
    }

    /// Returns the next logical stream sequence for ordered data delivery across retransmissions.
    public func nextStreamSequence() throws -> UInt64 {
        guard outgoingStreamSequence < Self.maxSafePacketSequence else {
            throw FrameCodecError.sequenceSpaceExhausted
        }
        outgoingStreamSequence += 1
        lastActivityAt = Date()
        return outgoingStreamSequence
    }

    public func nextMessageId() -> UInt32 {
        outgoingMessageId &+= 1
        if outgoingMessageId == 0 { outgoingMessageId = 1 }
        return outgoingMessageId
    }

    public func acceptIncomingPacketSequence(_ packetSequence: UInt64) -> Bool {
        let accepted = incomingReplayWindow.checkAndMark(packetSequence)
        if accepted {
            lastActivityAt = Date()
        }
        return accepted
    }

    public func incomingReplayRejectedCount() -> UInt64 {
        incomingReplayWindow.rejectedReplayCount
    }

    public func touchActivity() {
        lastActivityAt = Date()
    }

    public func isExpired(timeoutSeconds: TimeInterval, now: Date = Date()) -> Bool {
        now.timeIntervalSince(lastActivityAt) > timeoutSeconds
    }

    /// Canonical SHA-256 fingerprint of a 32-byte Ed25519 identity key (first 16 hex chars for readable telemetry).
    public static func fingerprintHex(for publicKeyRaw: Data) -> String {
        let digest = SHA256.hash(data: publicKeyRaw)
        return digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    /// CSPRNG byte generator via Apple `SecRandomCopyBytes`.
    public static func randomBytes(count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        if status == errSecSuccess {
            return Data(bytes)
        }
        return Data((0..<count).map { _ in UInt8.random(in: 0...255) })
    }

    /// Derives paired C2R/R2C ciphers plus an HMAC confirmation key via X25519 + HKDF-SHA256 bound to the
    /// full handshake transcript and optional PSK.
    public static func deriveSessionKeys(
        sharedSecret: SharedSecret,
        handshakeInit: TransportHandshakeInit,
        relayNonce: Data,
        relayEphemeralPublicKeyRaw: Data,
        relayIdentityPublicKeyRaw: Data,
        preSharedKey: Data? = nil
    ) -> (
        clientToRelay: FrameCipherContext,
        relayToClient: FrameCipherContext,
        confirmationKey: SymmetricKey
    ) {
        var transcript = Data("Multiflow-Transcript-v2".utf8)
        transcript.append(handshakeInit.transcriptPrefix())
        transcript.append(relayNonce.prefix(16))
        transcript.append(relayEphemeralPublicKeyRaw.prefix(32))
        transcript.append(relayIdentityPublicKeyRaw.prefix(32))
        if let preSharedKey, !preSharedKey.isEmpty {
            transcript.append(preSharedKey)
        }
        let sessionSalt = Data(SHA256.hash(data: transcript))

        let c2rKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: sessionSalt,
            sharedInfo: Data("Multiflow-v2-C2R-Key".utf8),
            outputByteCount: 32
        )
        let r2cKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: sessionSalt,
            sharedInfo: Data("Multiflow-v2-R2C-Key".utf8),
            outputByteCount: 32
        )

        let c2rSaltKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: sessionSalt,
            sharedInfo: Data("Multiflow-v2-C2R-Salt".utf8),
            outputByteCount: 4
        )
        let r2cSaltKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: sessionSalt,
            sharedInfo: Data("Multiflow-v2-R2C-Salt".utf8),
            outputByteCount: 4
        )

        let confirmKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: sessionSalt,
            sharedInfo: Data("Multiflow-v2-Confirm-Key".utf8),
            outputByteCount: 32
        )

        let c2rSalt = c2rSaltKey.withUnsafeBytes { Data($0) }
        let r2cSalt = r2cSaltKey.withUnsafeBytes { Data($0) }

        return (
            FrameCipherContext(key: c2rKey, nonceSalt: c2rSalt),
            FrameCipherContext(key: r2cKey, nonceSalt: r2cSalt),
            confirmKey
        )
    }

    public static func computeKeyConfirmationTag(
        confirmationKey: SymmetricKey,
        handshakeInit: TransportHandshakeInit,
        ackUnsignedPrefix: Data
    ) -> Data {
        var msg = Data("Multiflow-Confirm-v2".utf8)
        msg.append(handshakeInit.transcriptPrefix())
        msg.append(ackUnsignedPrefix)
        return Data(HMAC<SHA256>.authenticationCode(for: msg, using: confirmationKey))
    }

    public static func signRelayTranscript(
        signingKey: Curve25519.Signing.PrivateKey,
        handshakeInit: TransportHandshakeInit,
        ackSignedPrefix: Data
    ) throws -> Data {
        var msg = Data("Multiflow-Relay-Auth-v2".utf8)
        msg.append(handshakeInit.transcriptPrefix())
        msg.append(ackSignedPrefix)
        return try signingKey.signature(for: msg)
    }

    public static func verifyRelayAck(
        _ ack: TransportHandshakeAck,
        handshakeInit: TransportHandshakeInit,
        clientPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        expectedRelayIdentityPublicKey: Data?,
        requireRelayAuthentication: Bool,
        preSharedKey: Data? = nil
    ) throws -> (
        clientToRelay: FrameCipherContext,
        relayToClient: FrameCipherContext
    ) {
        guard ack.sessionId == handshakeInit.sessionId else {
            throw HandshakeAuthenticationError.malformedHandshakePayload
        }
        guard ack.accepted else {
            throw HandshakeAuthenticationError.rejectedByRelay(ack.statusCode.rawValue)
        }

        if let expectedRelayIdentityPublicKey {
            guard ack.relayIdentityPublicKeyRaw == expectedRelayIdentityPublicKey else {
                throw HandshakeAuthenticationError.relayIdentityMismatch
            }
        } else if requireRelayAuthentication {
            throw HandshakeAuthenticationError.missingRelayIdentityPin
        }

        // Verify Ed25519 signature over canonical client + relay transcript before completing key derivation
        let relaySigningPub = try Curve25519.Signing.PublicKey(rawRepresentation: ack.relayIdentityPublicKeyRaw)
        var signedMsg = Data("Multiflow-Relay-Auth-v2".utf8)
        signedMsg.append(handshakeInit.transcriptPrefix())
        signedMsg.append(ack.signedPrefix())
        guard relaySigningPub.isValidSignature(ack.relaySignature, for: signedMsg) else {
            throw HandshakeAuthenticationError.invalidRelaySignature
        }

        let relayEphemeralPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ack.relayEphemeralPublicKeyRaw)
        let shared = try clientPrivateKey.sharedSecretFromKeyAgreement(with: relayEphemeralPub)

        let derived = deriveSessionKeys(
            sharedSecret: shared,
            handshakeInit: handshakeInit,
            relayNonce: ack.relayNonce,
            relayEphemeralPublicKeyRaw: ack.relayEphemeralPublicKeyRaw,
            relayIdentityPublicKeyRaw: ack.relayIdentityPublicKeyRaw,
            preSharedKey: preSharedKey
        )

        let expectedConfirm = computeKeyConfirmationTag(
            confirmationKey: derived.confirmationKey,
            handshakeInit: handshakeInit,
            ackUnsignedPrefix: ack.unsignedPrefix()
        )
        guard constantTimeEqual(expectedConfirm, ack.keyConfirmationTag) else {
            throw HandshakeAuthenticationError.invalidKeyConfirmationTag
        }

        return (derived.clientToRelay, derived.relayToClient)
    }

    public static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<lhs.count {
            diff |= lhs[i] ^ rhs[i]
        }
        return diff == 0
    }
}
