import Foundation
import Network
import CryptoKit

/// Local & future-Linux-compatible multipath relay component.
/// Authenticates client sessions, accepts encrypted frames across multiple independent paths,
/// runs `ReassemblyBuffer` to reconstruct original payloads byte-for-byte, and cleans up expired sessions.
public actor TransportRelay {
    private struct RelaySessionRecord: Sendable {
        let session: TransportSession
        var reassembly: ReassemblyBuffer
        var observedPaths: Set<UInt8> = []
        var receivedFrames: UInt64 = 0
        var invalidFramesRejected: UInt64 = 0
        var lastSeenAt: Date
        var outgoingAckSeq: UInt64 = 0
        var reconstructedPayloads: [Data] = []
    }

    private let configuration: TransportConfiguration
    private var sessions: [UInt64: RelaySessionRecord] = [:]
    private var udpListener: NWListener?
    private let listenerQueue = DispatchQueue(label: "com.multiflow.transport.relay", qos: .userInitiated)

    public private(set) var listeningPort: UInt16?

    public init(configuration: TransportConfiguration = .simulatedLabDefault) {
        self.configuration = configuration
    }

    // MARK: - Handshake & Session Lifecycle

    /// Completes X25519 ephemeral key agreement for a new multipath session and returns relay handshake ack + keys.
    public func acceptHandshake(
        _ handshakeInit: TransportHandshakeInit
    ) throws -> (ack: TransportHandshakeAck, clientC2RCipher: FrameCipherContext, clientR2CCipher: FrameCipherContext) {
        let clientPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: handshakeInit.clientEphemeralPublicKeyRaw)
        let relayPriv = Curve25519.KeyAgreement.PrivateKey()
        let shared = try relayPriv.sharedSecretFromKeyAgreement(with: clientPub)
        let ciphers = TransportSession.deriveSessionCiphers(sharedSecret: shared, sessionId: handshakeInit.sessionId)

        let session = TransportSession(
            sessionId: handshakeInit.sessionId,
            clientToRelayCipher: ciphers.clientToRelay,
            relayToClientCipher: ciphers.relayToClient
        )
        let reassembly = ReassemblyBuffer(
            maxWindowFrames: configuration.maxReorderWindowFrames,
            reorderTimeoutMilliseconds: configuration.reorderTimeoutMilliseconds
        )
        sessions[handshakeInit.sessionId] = RelaySessionRecord(
            session: session,
            reassembly: reassembly,
            lastSeenAt: Date()
        )

        let ack = TransportHandshakeAck(
            sessionId: handshakeInit.sessionId,
            relayEphemeralPublicKeyRaw: relayPriv.publicKey.rawRepresentation,
            accepted: true
        )
        return (ack, ciphers.clientToRelay, ciphers.relayToClient)
    }

    // MARK: - Frame Ingestion, Verification & Reassembly

    /// Validates, decrypts, orders, and reassembles an incoming wire frame from any client path,
    /// returning an authenticated `ACK` frame when valid (or `nil` on corrupted/unauthenticated input).
    public func ingestWireFrame(_ wireData: Data, fromPathId pathId: UInt8) -> Data? {
        guard wireData.count >= FrameEncoder.headerWireSize else { return nil }
        let magic = UInt16(wireData[0]) << 8 | UInt16(wireData[1])
        guard magic == FrameHeader.magic else { return nil }

        var sessionId: UInt64 = 0
        for i in 0..<8 {
            sessionId = (sessionId << 8) | UInt64(wireData[6 + i])
        }

        guard var record = sessions[sessionId] else { return nil }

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

        let now = Date()
        record.lastSeenAt = now
        record.observedPaths.insert(pathId)
        record.receivedFrames += 1

        switch decoded.header.frameType {
        case .data:
            let outcome = record.reassembly.insert(decoded, now: now)
            if !outcome.emittedMessages.isEmpty {
                record.reconstructedPayloads.append(contentsOf: outcome.emittedMessages)
            }
        case .heartbeat:
            // Advance sequence cleanly so heartbeats do not block data sequence expectations if sequenced,
            // or handle control/heartbeat out-of-band without stalling data.
            _ = record.reassembly.insert(decoded, now: now)
        case .control, .ack:
            break
        }

        record.outgoingAckSeq += 1
        let ackSeq = record.outgoingAckSeq
        let expected = record.reassembly.currentExpectedSequence
        sessions[sessionId] = record

        let ackPayload = TransportAckPayload(
            acknowledgedSequence: decoded.header.sequenceNumber,
            highestContiguousSequence: expected > 1 ? (expected - 1) : 0
        )
        guard let ackBytes = try? JSONEncoder().encode(ackPayload) else { return nil }

        return try? FrameEncoder.encode(
            frameType: .ack,
            flags: [.encrypted],
            sessionId: sessionId,
            pathId: pathId,
            sequenceNumber: ackSeq,
            messageId: 0,
            payload: ackBytes,
            cipher: record.session.relayToClientCipher
        )
    }

    /// Flushes expired reorder gaps for a session so partial loss cannot stall remaining frames.
    public func flushExpiredGaps(for sessionId: UInt64, now: Date = Date()) {
        guard var record = sessions[sessionId] else { return }
        let outcome = record.reassembly.flushExpiredGaps(now: now)
        if !outcome.emittedMessages.isEmpty {
            record.reconstructedPayloads.append(contentsOf: outcome.emittedMessages)
        }
        sessions[sessionId] = record
    }

    public func reconstructedData(for sessionId: UInt64) -> Data {
        guard let record = sessions[sessionId] else { return Data() }
        var combined = Data()
        for chunk in record.reconstructedPayloads {
            combined.append(chunk)
        }
        return combined
    }

    public func sessionStats(for sessionId: UInt64) -> (
        receivedFrames: UInt64,
        invalidFramesRejected: UInt64,
        duplicatesDropped: UInt64,
        missingSkipped: UInt64,
        outOfOrderFrames: UInt64,
        bufferedCount: Int,
        observedPaths: Set<UInt8>
    )? {
        guard let record = sessions[sessionId] else { return nil }
        return (
            record.receivedFrames,
            record.invalidFramesRejected,
            record.reassembly.totalDuplicateFramesDropped,
            record.reassembly.totalMissingFramesSkipped,
            record.reassembly.totalOutOfOrderFrames,
            record.reassembly.bufferedFrameCount,
            record.observedPaths
        )
    }

    public func activeSessionCount() -> Int {
        sessions.count
    }

    /// Removes expired sessions to ensure bounded relay resource usage.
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

    /// Starts a real `NWListener` UDP socket bound to `127.0.0.1` for local multi-path loopback validation.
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
                let pathId = data.count > 14 ? data[14] : 0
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
