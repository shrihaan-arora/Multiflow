import Foundation
import Network
import CryptoKit

/// Hardened in-process & local-loopback UDP multipath relay.
/// Authenticates every session with its persistent Ed25519 identity key (plus optional PSK / client Ed25519),
/// enforces timestamp skew & handshake nonce anti-replay, protects all incoming encrypted frames
/// via sliding-bitmap `ReplayWindow`, enforces bounded `ReassemblyBuffer`, and respects session limits.
public actor TransportRelay {
    private struct RelaySessionRecord: Sendable {
        let session: TransportSession
        var reassembly: ReassemblyBuffer
        var incomingReplayWindow: ReplayWindow = ReplayWindow()
        var observedPaths: Set<UInt8> = []
        var receivedFrames: UInt64 = 0
        var invalidFramesRejected: UInt64 = 0
        var replayFramesRejected: UInt64 = 0
        var lastSeenAt: Date
        var outgoingPacketSeq: UInt64 = 0
        var reconstructedPayloads: [Data] = []
        var totalRetainedBytes: Int = 0
    }

    private let configuration: TransportConfiguration
    public nonisolated let identityPrivateKey: Curve25519.Signing.PrivateKey
    public nonisolated let identityPublicKeyRaw: Data
    public nonisolated let identityFingerprintHex: String
    private let maxRetainedBytesPerSession: Int

    private var sessions: [UInt64: RelaySessionRecord] = [:]
    private var seenHandshakeNonces: [Data: Date] = [:]
    private var udpListener: NWListener?
    private let listenerQueue = DispatchQueue(label: "com.multiflow.transport.relay", qos: .userInitiated)

    public private(set) var listeningPort: UInt16?
    public private(set) var totalRejectedHandshakes: UInt64 = 0

    public init(
        configuration: TransportConfiguration = .simulatedLabDefault,
        identityPrivateKey: Curve25519.Signing.PrivateKey = Curve25519.Signing.PrivateKey(),
        maxRetainedBytesPerSession: Int = 8 * 1024 * 1024
    ) {
        self.configuration = configuration
        self.identityPrivateKey = identityPrivateKey
        self.identityPublicKeyRaw = identityPrivateKey.publicKey.rawRepresentation
        self.identityFingerprintHex = TransportSession.fingerprintHex(for: identityPrivateKey.publicKey.rawRepresentation)
        self.maxRetainedBytesPerSession = max(256 * 1024, maxRetainedBytesPerSession)
    }

    // MARK: - Authenticated Handshake

    /// Processes a wire `FrameType.handshakeInit` datagram and returns an encoded `FrameType.handshakeAck` wire datagram.
    public func handleHandshakeWire(_ handshakeFrameWire: Data, now: Date = Date()) -> Data? {
        guard let decoded = try? FrameDecoder.decode(wireData: handshakeFrameWire, cipher: nil, requireEncryption: false),
              decoded.header.frameType == .handshakeInit,
              let initPayload = try? TransportHandshakeInit.decodeBinary(from: decoded.payload) else {
            totalRejectedHandshakes += 1
            return nil
        }

        let ackPayload: TransportHandshakeAck
        do {
            let result = try acceptHandshake(initPayload, now: now)
            ackPayload = result.ack
        } catch let authErr as HandshakeAuthenticationError {
            totalRejectedHandshakes += 1
            let code: HandshakeStatusCode = switch authErr {
            case .expiredTimestamp: .expiredTimestamp
            case .replayedNonce: .replayedNonce
            case .invalidClientSignature: .unauthorizedClient
            case .invalidPreSharedKey: .invalidPSK
            case .sessionCapacityExceeded: .capacityExceeded
            default: .invalidKey
            }
            ackPayload = buildSignedRejectionAck(handshakeInit: initPayload, statusCode: code)
        } catch {
            totalRejectedHandshakes += 1
            ackPayload = buildSignedRejectionAck(handshakeInit: initPayload, statusCode: .invalidKey)
        }

        return try? FrameEncoder.encode(
            frameType: .handshakeAck,
            flags: [],
            sessionId: initPayload.sessionId,
            pathId: decoded.header.pathId,
            packetSequence: 1,
            streamSequence: 0,
            messageId: 0,
            payload: ackPayload.encodeBinary(),
            cipher: nil
        )
    }

    public func acceptHandshake(
        _ handshakeInit: TransportHandshakeInit,
        now: Date = Date()
    ) throws -> (ack: TransportHandshakeAck, clientC2RCipher: FrameCipherContext, clientR2CCipher: FrameCipherContext) {
        // 1. Validate timestamp skew window against replay/stale captures
        let nowMs = Int64(now.timeIntervalSince1970 * 1000)
        let toleranceMs = Int64(configuration.handshakeTimestampToleranceSeconds * 1000)
        if abs(nowMs - handshakeInit.timestampMilliseconds) > toleranceMs {
            throw HandshakeAuthenticationError.expiredTimestamp
        }

        // 2. Enforce anti-replay nonce uniqueness across active window
        pruneExpiredHandshakeNonces(now: now)
        if seenHandshakeNonces[handshakeInit.clientNonce] != nil {
            throw HandshakeAuthenticationError.replayedNonce
        }
        seenHandshakeNonces[handshakeInit.clientNonce] = now

        // 3. Enforce PSK HMAC verification if relay is configured with a Pre-Shared Key
        if let psk = configuration.preSharedKey, !psk.isEmpty {
            let macKey = SymmetricKey(data: SHA256.hash(data: psk))
            var macMsg = Data("Multiflow-PSK-v2".utf8)
            macMsg.append(handshakeInit.transcriptPrefix())
            let expectedMac = Data(HMAC<SHA256>.authenticationCode(for: macMsg, using: macKey))
            guard TransportSession.constantTimeEqual(expectedMac, handshakeInit.pskMacTag) else {
                throw HandshakeAuthenticationError.invalidPreSharedKey
            }
        }

        // 4. Verify optional client Ed25519 signature when client identity key is non-zero
        let allZeroPub = Data(repeating: 0, count: 32)
        if handshakeInit.clientIdentityPublicKeyRaw != allZeroPub {
            let clientSignPub = try Curve25519.Signing.PublicKey(rawRepresentation: handshakeInit.clientIdentityPublicKeyRaw)
            var clientAuthMsg = Data("Multiflow-Client-Auth-v2".utf8)
            clientAuthMsg.append(handshakeInit.transcriptPrefix())
            guard clientSignPub.isValidSignature(handshakeInit.clientSignature, for: clientAuthMsg) else {
                throw HandshakeAuthenticationError.invalidClientSignature
            }
        }

        // 5. Enforce session table capacity limits (cleanup expired first)
        _ = cleanupExpiredSessions(now: now)
        if sessions[handshakeInit.sessionId] == nil && sessions.count >= configuration.maxActiveRelaySessions {
            throw HandshakeAuthenticationError.sessionCapacityExceeded
        }

        // 6. X25519 key agreement & transcript-bound HKDF-SHA256 derivation
        let clientPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: handshakeInit.clientEphemeralPublicKeyRaw)
        let relayPriv = Curve25519.KeyAgreement.PrivateKey()
        let shared = try relayPriv.sharedSecretFromKeyAgreement(with: clientPub)
        let relayNonce = TransportSession.randomBytes(count: 16)

        let derived = TransportSession.deriveSessionKeys(
            sharedSecret: shared,
            handshakeInit: handshakeInit,
            relayNonce: relayNonce,
            relayEphemeralPublicKeyRaw: relayPriv.publicKey.rawRepresentation,
            relayIdentityPublicKeyRaw: identityPublicKeyRaw,
            preSharedKey: configuration.preSharedKey
        )

        let unsignedDraft = TransportHandshakeAck(
            sessionId: handshakeInit.sessionId,
            accepted: true,
            statusCode: .ok,
            relayNonce: relayNonce,
            relayEphemeralPublicKeyRaw: relayPriv.publicKey.rawRepresentation,
            relayIdentityPublicKeyRaw: identityPublicKeyRaw
        )
        let confirmTag = TransportSession.computeKeyConfirmationTag(
            confirmationKey: derived.confirmationKey,
            handshakeInit: handshakeInit,
            ackUnsignedPrefix: unsignedDraft.unsignedPrefix()
        )
        let signedDraft = TransportHandshakeAck(
            sessionId: handshakeInit.sessionId,
            accepted: true,
            statusCode: .ok,
            relayNonce: relayNonce,
            relayEphemeralPublicKeyRaw: relayPriv.publicKey.rawRepresentation,
            relayIdentityPublicKeyRaw: identityPublicKeyRaw,
            keyConfirmationTag: confirmTag
        )
        let signature = try TransportSession.signRelayTranscript(
            signingKey: identityPrivateKey,
            handshakeInit: handshakeInit,
            ackSignedPrefix: signedDraft.signedPrefix()
        )
        let finalAck = TransportHandshakeAck(
            sessionId: handshakeInit.sessionId,
            accepted: true,
            statusCode: .ok,
            relayNonce: relayNonce,
            relayEphemeralPublicKeyRaw: relayPriv.publicKey.rawRepresentation,
            relayIdentityPublicKeyRaw: identityPublicKeyRaw,
            keyConfirmationTag: confirmTag,
            relaySignature: signature
        )

        let session = TransportSession(
            sessionId: handshakeInit.sessionId,
            clientToRelayCipher: derived.clientToRelay,
            relayToClientCipher: derived.relayToClient,
            relayIdentityPublicKeyRaw: identityPublicKeyRaw,
            isAuthenticated: true
        )
        let reassembly = ReassemblyBuffer(
            maxWindowFrames: configuration.maxReorderWindowFrames,
            maxBufferedBytes: configuration.maxBufferedBytes,
            reorderTimeoutMilliseconds: configuration.reorderTimeoutMilliseconds
        )
        sessions[handshakeInit.sessionId] = RelaySessionRecord(
            session: session,
            reassembly: reassembly,
            lastSeenAt: now
        )

        return (finalAck, derived.clientToRelay, derived.relayToClient)
    }

    private func buildSignedRejectionAck(
        handshakeInit: TransportHandshakeInit,
        statusCode: HandshakeStatusCode
    ) -> TransportHandshakeAck {
        let draft = TransportHandshakeAck(
            sessionId: handshakeInit.sessionId,
            accepted: false,
            statusCode: statusCode,
            relayNonce: TransportSession.randomBytes(count: 16),
            relayEphemeralPublicKeyRaw: Data(repeating: 0, count: 32),
            relayIdentityPublicKeyRaw: identityPublicKeyRaw
        )
        let sig = (try? TransportSession.signRelayTranscript(
            signingKey: identityPrivateKey,
            handshakeInit: handshakeInit,
            ackSignedPrefix: draft.signedPrefix()
        )) ?? Data(repeating: 0, count: 64)
        return TransportHandshakeAck(
            sessionId: handshakeInit.sessionId,
            accepted: false,
            statusCode: statusCode,
            relayNonce: draft.relayNonce,
            relayEphemeralPublicKeyRaw: draft.relayEphemeralPublicKeyRaw,
            relayIdentityPublicKeyRaw: identityPublicKeyRaw,
            keyConfirmationTag: Data(repeating: 0, count: 32),
            relaySignature: sig
        )
    }

    private func pruneExpiredHandshakeNonces(now: Date) {
        let cutoff = configuration.handshakeTimestampToleranceSeconds * 2.0
        seenHandshakeNonces = seenHandshakeNonces.filter { now.timeIntervalSince($0.value) <= cutoff }
        if seenHandshakeNonces.count > 4096 {
            let sorted = seenHandshakeNonces.sorted { $0.value < $1.value }.prefix(2048)
            for (nonce, _) in sorted {
                seenHandshakeNonces.removeValue(forKey: nonce)
            }
        }
    }

    // MARK: - Authenticated Frame Ingestion, Replay Protection & Reassembly

    public func ingestWireFrame(_ wireData: Data, fromPathId pathId: UInt8) -> Data? {
        guard wireData.count >= FrameEncoder.headerWireSize,
              wireData.count <= FrameEncoder.maxTargetDatagramBytes else {
            return nil
        }
        let magic = wireData.readBigEndianUInt16(at: 0)
        guard magic == FrameHeader.magic else { return nil }

        // Handle UDP wire handshake datagrams cleanly
        if wireData[3] == FrameType.handshakeInit.rawValue {
            return handleHandshakeWire(wireData)
        }

        let sessionId = wireData.readBigEndianUInt64(at: 8)
        guard var record = sessions[sessionId] else { return nil }

        // Verify ChaCha20-Poly1305 AEAD tag + AAD before mutating session or reassembly state
        let decoded: DecodedTransportFrame
        do {
            decoded = try FrameDecoder.decode(
                wireData: wireData,
                cipher: record.session.clientToRelayCipher,
                requireEncryption: true
            )
        } catch {
            record.invalidFramesRejected += 1
            sessions[sessionId] = record
            return nil
        }

        // Enforce sliding-bitmap replay protection synchronously inside actor turn (zero reentrancy!)
        guard record.incomingReplayWindow.checkAndMark(decoded.header.packetSequence) else {
            record.replayFramesRejected += 1
            sessions[sessionId] = record
            return nil
        }

        let now = Date()
        record.lastSeenAt = now
        record.observedPaths.insert(pathId)
        record.receivedFrames += 1

        var echoedTimestampNanos: UInt64 = 0
        var shouldCloseSession = false

        switch decoded.header.frameType {
        case .data:
            let outcome = record.reassembly.insert(decoded, now: now)
            for msg in outcome.emittedMessages {
                appendRetainedPayload(msg, to: &record)
            }
        case .heartbeat:
            if let hb = try? TransportHeartbeatPayload.decodeBinary(from: decoded.payload) {
                echoedTimestampNanos = hb.clientTimestampNanos
            }
        case .control:
            if let ctrl = try? TransportControlPayload.decodeBinary(from: decoded.payload),
               ctrl.command == .closeSession {
                shouldCloseSession = true
            }
        case .ack, .handshakeInit, .handshakeAck:
            break
        }

        record.outgoingPacketSeq += 1
        let ackPacketSeq = record.outgoingPacketSeq
        let expectedStreamSeq = record.reassembly.currentExpectedSequence
        let highestContiguous = expectedStreamSeq > 1 ? (expectedStreamSeq - 1) : 0
        let r2cCipher = record.session.relayToClientCipher

        if shouldCloseSession {
            sessions.removeValue(forKey: sessionId)
        } else {
            sessions[sessionId] = record
        }

        let ackPayload = TransportAckPayload(
            acknowledgedPacketSequence: decoded.header.packetSequence,
            acknowledgedStreamSequence: decoded.header.streamSequence,
            highestContiguousStreamSequence: highestContiguous,
            receivedPathId: pathId,
            echoedTimestampNanos: echoedTimestampNanos
        )

        // Note: `streamSequence` in ACK header carries `acknowledgedPacketSequence` for pipelined demux!
        return try? FrameEncoder.encode(
            frameType: .ack,
            flags: [.encrypted],
            sessionId: sessionId,
            pathId: pathId,
            packetSequence: ackPacketSeq,
            streamSequence: decoded.header.packetSequence,
            messageId: 0,
            payload: ackPayload.encodeBinary(),
            cipher: r2cCipher
        )
    }

    private func appendRetainedPayload(_ msg: Data, to record: inout RelaySessionRecord) {
        record.reconstructedPayloads.append(msg)
        record.totalRetainedBytes += msg.count
        while record.totalRetainedBytes > maxRetainedBytesPerSession, !record.reconstructedPayloads.isEmpty {
            let removed = record.reconstructedPayloads.removeFirst()
            record.totalRetainedBytes = max(0, record.totalRetainedBytes - removed.count)
        }
    }

    public func flushExpiredGaps(for sessionId: UInt64, now: Date = Date()) {
        guard var record = sessions[sessionId] else { return }
        let outcome = record.reassembly.flushExpiredGaps(now: now)
        for msg in outcome.emittedMessages {
            appendRetainedPayload(msg, to: &record)
        }
        sessions[sessionId] = record
    }

    public func reconstructedData(for sessionId: UInt64) -> Data {
        guard let record = sessions[sessionId] else { return Data() }
        var combined = Data()
        combined.reserveCapacity(record.totalRetainedBytes)
        for chunk in record.reconstructedPayloads {
            combined.append(chunk)
        }
        return combined
    }

    public func sessionStats(for sessionId: UInt64) -> (
        receivedFrames: UInt64,
        invalidFramesRejected: UInt64,
        replayFramesRejected: UInt64,
        duplicatesDropped: UInt64,
        missingSkipped: UInt64,
        outOfOrderFrames: UInt64,
        bufferedCount: Int,
        reassemblyDelayMs: Double,
        observedPaths: Set<UInt8>
    )? {
        guard let record = sessions[sessionId] else { return nil }
        return (
            record.receivedFrames,
            record.invalidFramesRejected,
            record.replayFramesRejected,
            record.reassembly.totalDuplicateFramesDropped,
            record.reassembly.totalMissingFramesSkipped,
            record.reassembly.totalOutOfOrderFrames,
            record.reassembly.bufferedFrameCount,
            record.reassembly.averageReassemblyDelayMilliseconds,
            record.observedPaths
        )
    }

    public func activeSessionCount() -> Int {
        sessions.count
    }

    @discardableResult
    public func cleanupExpiredSessions(now: Date = Date()) -> Int {
        let before = sessions.count
        sessions = sessions.filter { _, rec in
            now.timeIntervalSince(rec.lastSeenAt) <= configuration.sessionTimeoutSeconds
        }
        return before - sessions.count
    }

    public func closeSession(_ sessionId: UInt64) {
        sessions.removeValue(forKey: sessionId)
    }

    // MARK: - Local Loopback UDP Relay Test Harness (127.0.0.1)

    public func startLocalLoopbackUDPRelay(port: UInt16 = 0) async throws -> UInt16 {
        let params = NWParameters.udp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host("127.0.0.1"),
            port: port == 0 ? .any : (NWEndpoint.Port(rawValue: port) ?? .any)
        )

        let listener = try NWListener(using: params)
        self.udpListener = listener

        let assignedPort: UInt16 = try await withCheckedThrowingContinuation { continuation in
            let guardBox = RelayStartGuard()
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if guardBox.claim() {
                        continuation.resume(returning: listener.port?.rawValue ?? port)
                    }
                case .failed(let error):
                    if guardBox.claim() {
                        continuation.resume(throwing: error)
                    }
                default:
                    break
                }
            }
            listener.newConnectionHandler = { [weak self] connection in
                guard let self else {
                    connection.cancel()
                    return
                }
                Task {
                    await self.handleLoopbackConnection(connection)
                }
            }
            listener.start(queue: listenerQueue)
        }

        self.listeningPort = assignedPort
        return assignedPort
    }

    public func stopLocalLoopbackUDPRelay() {
        udpListener?.cancel()
        udpListener = nil
        listeningPort = nil
    }

    private func handleLoopbackConnection(_ connection: NWConnection) {
        connection.start(queue: listenerQueue)
        receiveLoop(on: connection)
    }

    private nonisolated func receiveLoop(on connection: NWConnection) {
        connection.receiveMessage { [weak self] content, _, _, error in
            guard let self else { return }
            if let data = content, !data.isEmpty {
                let pathId = data.count > 5 ? data[5] : 0
                Task {
                    if let ack = await self.ingestWireFrame(data, fromPathId: pathId) {
                        connection.send(content: ack, completion: .contentProcessed { _ in })
                    }
                }
            }
            if error == nil {
                self.receiveLoop(on: connection)
            } else {
                connection.cancel()
            }
        }
    }
}

private final class RelayStartGuard: @unchecked Sendable {
    private let lock = NSLock()
    private var claimed = false

    func claim() -> Bool {
        lock.withLock {
            guard !claimed else { return false }
            claimed = true
            return true
        }
    }
}
