import Foundation
import CryptoKit
import MultiflowCore
import MultiflowTransport
import OSLog

/// Explicit path-consent policy preserving Wi-Fi primary and opt-in iPhone USB tethering rules.
public struct TransportPathConsentPolicy: Sendable, Equatable {
    public let allowWiFi: Bool
    public let allowMeteredUSB: Bool

    public init(allowWiFi: Bool = true, allowMeteredUSB: Bool = false) {
        self.allowWiFi = allowWiFi
        self.allowMeteredUSB = allowMeteredUSB
    }

    public var hasAnyConsentedPath: Bool {
        allowWiFi || allowMeteredUSB
    }
}

/// Narrow outbound transport contract implemented by `TransportClient` or mock test doubles.
public protocol OutboundTransportSending: Sendable {
    func ensureActiveSession() async throws
    func sendSingleMessage(_ payload: Data) async throws
    func closeSession() async
}

/// Bridges `MultiflowTransport.TransportClient` to `OutboundTransportSending` without modifying shared transport code.
public final class TransportClientSender: OutboundTransportSending, @unchecked Sendable {
    private let client: TransportClient
    private let maxRetriesPerFrame: Int

    public init(client: TransportClient, maxRetriesPerFrame: Int = 3) {
        self.client = client
        self.maxRetriesPerFrame = max(0, maxRetriesPerFrame)
    }

    public func ensureActiveSession() async throws {
        _ = try await client.establishSession()
    }

    public func sendSingleMessage(_ payload: Data) async throws {
        _ = try await client.sendPayload(payload, maxRetriesPerFrame: maxRetriesPerFrame)
    }

    public func closeSession() async {
        await client.closeSession()
    }
}

/// Sends an authenticated 36-byte ACK for a replay-accepted R2C DATA frame without awaiting an ACK back.
public protocol InboundAckSending: Sendable {
    func sendAck(
        acknowledgedPacketSequence: UInt64,
        acknowledgedStreamSequence: UInt64,
        highestContiguousStreamSequence: UInt64,
        overPathId pathId: UInt8
    ) async throws
}

/// Default `InboundAckSending` backed by `MultiflowTransport.TransportClient`.
public final class TransportClientAckSender: InboundAckSending, @unchecked Sendable {
    private let client: TransportClient

    public init(client: TransportClient) {
        self.client = client
    }

    public func sendAck(
        acknowledgedPacketSequence: UInt64,
        acknowledgedStreamSequence: UInt64,
        highestContiguousStreamSequence: UInt64,
        overPathId pathId: UInt8
    ) async throws {
        try await client.sendAuthenticatedAck(
            acknowledgedPacketSequence: acknowledgedPacketSequence,
            acknowledgedStreamSequence: acknowledgedStreamSequence,
            highestContiguousStreamSequence: highestContiguousStreamSequence,
            overPathId: pathId
        )
    }
}

/// Errors emitted by `MultiflowPacketTransportAdapter`.
public enum PacketTransportAdapterError: Error, LocalizedError, Equatable, Sendable {
    case transportClosed
    case noConsentedPaths
    case invalidPacketBoundary(String)
    case missingInboundCipher
    case sessionMismatch(expected: UInt64, actual: UInt64)
    case unsupportedInboundFrameType(FrameType)
    case replayedPacketSequence(UInt64)
    case authenticationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .transportClosed:
            return "Packet transport adapter is closed"
        case .noConsentedPaths:
            return "No consented Wi-Fi or opt-in iPhone USB paths available"
        case .invalidPacketBoundary(let detail):
            return "Packet boundary violation: \(detail)"
        case .missingInboundCipher:
            return "Inbound R2C cipher context is not configured"
        case .sessionMismatch(let expected, let actual):
            return "Inbound frame session \(actual) does not match active session \(expected)"
        case .unsupportedInboundFrameType(let type):
            return "Unsupported inbound frame type \(type.rawValue) for packet bridge"
        case .replayedPacketSequence(let seq):
            return "Rejected replayed R2C packet sequence \(seq)"
        case .authenticationFailed(let detail):
            return "Inbound R2C frame authentication failed: \(detail)"
        }
    }
}

/// Privacy-safe counters for `MultiflowPacketTransportAdapter`.
public struct PacketTransportAdapterMetrics: Sendable, Equatable {
    public var outboundSent: UInt64 = 0
    public var outboundSendFailures: UInt64 = 0
    public var outboundRejectedBoundary: UInt64 = 0
    public var outboundRejectedAddress: UInt64 = 0
    public var inboundDatagramsAccepted: UInt64 = 0
    public var inboundAuthFailures: UInt64 = 0
    public var inboundReplayRejected: UInt64 = 0
    public var inboundDuplicatesDropped: UInt64 = 0
    public var inboundValidationRejected: UInt64 = 0
    public var inboundRejectedAddress: UInt64 = 0
    public var inboundDelivered: UInt64 = 0
    public var inboundAcksSent: UInt64 = 0
    public var inboundAckFailures: UInt64 = 0
    public var reconnectCount: UInt64 = 0

    public init() {}
}

/// Production-oriented `TunnelPacketTransport` adapter aligning with `FORWARDING_CONTRACT.md`:
/// - Enforces exactly one non-empty, <= `maxPacketBytes` validated IPv4/IPv6 packet per C2R DATA message.
/// - Verifies R2C ChaCha20-Poly1305 AEAD before 2048-packet replay marking and ordered stream reassembly.
/// - Preserves Wi-Fi and metered iPhone USB consent checks.
/// - Note: `MultiflowTransport.TransportClient` does not yet expose a live R2C UDP receive loop or
///   inner-IP assignment negotiation, so live R2C datagrams must be fed via `ingestR2CDatagram(_:)`
///   until `TransportClient` exposes inbound DATA delivery.
public actor MultiflowPacketTransportAdapter: TunnelPacketTransport {
    private static let logger = Logger(subsystem: "com.multiflow.app.packet-tunnel", category: "PacketTransportAdapter")

    private let sender: any OutboundTransportSending
    private let ackSender: (any InboundAckSending)?
    private let transportClient: TransportClient?
    private let validator: PacketValidator
    private let maxPacketBytes: Int
    private var consentPolicy: TransportPathConsentPolicy
    private var r2cSessionId: UInt64?
    private var r2cCipher: FrameCipherContext?
    private var highestContiguousStreamSequence: UInt64 = 0
    private var replayWindow = ReplayWindow(windowSizeBits: 2048)
    private var reassemblyBuffer = ReassemblyBuffer(
        maxWindowFrames: 256,
        maxBufferedBytes: 512 * 1024,
        reorderTimeoutMilliseconds: 120.0,
        maxFragmentAssemblyCount: 128
    )
    private let inboundQueue = BoundedPacketQueue<Data>(
        maxPackets: 256,
        maxBytes: 512 * 1024,
        overflowPolicy: .dropOldest
    )
    private var receiveWaiters: [UUID: CheckedContinuation<Data, Error>] = [:]
    private var isClosed: Bool = false
    private var sessionEstablished: Bool = false
    private let addressStore = TunnelAddressStateStore()
    private var requireInnerAddressOwnership: Bool
    private var metrics = PacketTransportAdapterMetrics()

    public init(
        sender: any OutboundTransportSending,
        ackSender: (any InboundAckSending)? = nil,
        consentPolicy: TransportPathConsentPolicy = TransportPathConsentPolicy(),
        maxPacketBytes: Int = PacketValidator.defaultMaxPacketBytes,
        r2cSessionId: UInt64? = nil,
        r2cCipher: FrameCipherContext? = nil,
        requireInnerAddressOwnership: Bool = false
    ) {
        self.sender = sender
        self.ackSender = ackSender
        self.transportClient = nil
        self.consentPolicy = consentPolicy
        self.maxPacketBytes = max(PacketValidator.ipv6HeaderBytes, maxPacketBytes)
        self.validator = PacketValidator(maxPacketBytes: self.maxPacketBytes)
        self.r2cSessionId = r2cSessionId
        self.r2cCipher = r2cCipher
        self.requireInnerAddressOwnership = requireInnerAddressOwnership
    }

    public init(
        transportClient: TransportClient,
        consentPolicy: TransportPathConsentPolicy = TransportPathConsentPolicy(),
        maxPacketBytes: Int = PacketValidator.defaultMaxPacketBytes,
        requireInnerAddressOwnership: Bool = false
    ) {
        self.sender = TransportClientSender(client: transportClient)
        self.ackSender = TransportClientAckSender(client: transportClient)
        self.transportClient = transportClient
        self.consentPolicy = consentPolicy
        self.maxPacketBytes = max(PacketValidator.ipv6HeaderBytes, maxPacketBytes)
        self.validator = PacketValidator(maxPacketBytes: self.maxPacketBytes)
        self.r2cSessionId = nil
        self.r2cCipher = nil
        self.requireInnerAddressOwnership = requireInnerAddressOwnership
    }

    /// Binds live R2C datagram callbacks and session security context from `TransportClient`.
    public func attachLiveSession() async {
        guard let transportClient else { return }
        if let ctx = await transportClient.activeSessionSecurityContext() {
            if r2cSessionId != ctx.sessionId {
                configureInboundSecurity(sessionId: ctx.sessionId, cipher: ctx.relayToClientCipher)
            }
            sessionEstablished = true
        }
        await transportClient.registerInboundDataHandler { [weak self] datagram, pathId in
            try? await self?.ingestR2CDatagram(datagram, receivedPathId: pathId)
        }
    }

    public func updateConsentPolicy(_ policy: TransportPathConsentPolicy) {
        consentPolicy = policy
        if !policy.hasAnyConsentedPath {
            sessionEstablished = false
            addressStore.clear()
        }
    }

    public func configureInboundSecurity(sessionId: UInt64, cipher: FrameCipherContext) {
        if let existing = addressStore.activeAssignment(), existing.sessionId != sessionId {
            addressStore.clear()
        }
        if let previousSessionId = r2cSessionId, previousSessionId != sessionId {
            while inboundQueue.dequeue() != nil {}
        }
        r2cSessionId = sessionId
        r2cCipher = cipher
        highestContiguousStreamSequence = 0
        replayWindow = ReplayWindow(windowSizeBits: 2048)
        reassemblyBuffer = ReassemblyBuffer(
            maxWindowFrames: 256,
            maxBufferedBytes: 512 * 1024,
            reorderTimeoutMilliseconds: 120.0,
            maxFragmentAssemblyCount: 128
        )
    }

    /// Binds validated per-session inner IPv4/IPv6 addresses to the active session.
    public func assignInnerAddresses(
        _ assignment: InnerAddressAssignment,
        enforceOwnership: Bool = true
    ) throws {
        try addressStore.assign(assignment, activeSessionId: r2cSessionId)
        requireInnerAddressOwnership = enforceOwnership
    }

    public func activeInnerAddresses() -> InnerAddressAssignment? {
        addressStore.activeAssignment(forSessionId: r2cSessionId)
    }

    public func clearInnerAddresses() {
        addressStore.clear()
    }

    /// Revokes a session, clearing its security context, replay state, queued inbound packets, and inner address ownership.
    public func revokeSession(_ sessionId: UInt64) {
        addressStore.revoke(sessionId: sessionId)
        if r2cSessionId == sessionId {
            sessionEstablished = false
            r2cSessionId = nil
            r2cCipher = nil
            highestContiguousStreamSequence = 0
            replayWindow = ReplayWindow(windowSizeBits: 2048)
            reassemblyBuffer = ReassemblyBuffer(
                maxWindowFrames: 256,
                maxBufferedBytes: 512 * 1024,
                reorderTimeoutMilliseconds: 120.0,
                maxFragmentAssemblyCount: 128
            )
            while inboundQueue.dequeue() != nil {}
        }
    }

    public func resetForReconnect() {
        metrics.reconnectCount &+= 1
        sessionEstablished = false
        r2cSessionId = nil
        r2cCipher = nil
        addressStore.clear()
        highestContiguousStreamSequence = 0
        replayWindow = ReplayWindow(windowSizeBits: 2048)
        reassemblyBuffer = ReassemblyBuffer(
            maxWindowFrames: 256,
            maxBufferedBytes: 512 * 1024,
            reorderTimeoutMilliseconds: 120.0,
            maxFragmentAssemblyCount: 128
        )
        while inboundQueue.dequeue() != nil {}
        inboundQueue.reopen()
    }

    /// Flushes any out-of-order R2C frames whose reorder gap timer has expired.
    public func flushExpiredInboundGaps(now: Date = Date()) {
        guard !isClosed else { return }
        let outcome = reassemblyBuffer.flushExpiredGaps(now: now)
        if let maxDelivered = outcome.deliveredSequences.max() {
            highestContiguousStreamSequence = max(highestContiguousStreamSequence, maxDelivered)
        }
        emitValidatedInboundMessages(outcome.emittedMessages, sessionId: r2cSessionId)
    }

    public func sendPacket(_ packet: ValidatedIPPacket) async throws {
        guard !isClosed else {
            throw PacketTransportAdapterError.transportClosed
        }
        guard consentPolicy.hasAnyConsentedPath else {
            throw PacketTransportAdapterError.noConsentedPaths
        }
        if let transportClient {
            let eligible = await transportClient.hasEligiblePath(
                allowWiFi: consentPolicy.allowWiFi,
                allowMeteredUSB: consentPolicy.allowMeteredUSB
            )
            guard eligible else {
                throw PacketTransportAdapterError.noConsentedPaths
            }
        }
        guard !packet.rawData.isEmpty, packet.rawData.count <= maxPacketBytes else {
            metrics.outboundRejectedBoundary &+= 1
            throw PacketTransportAdapterError.invalidPacketBoundary(
                "Expected 1...\(maxPacketBytes) bytes, got \(packet.rawData.count)"
            )
        }

        if let transportClient {
            let activeCtx = await transportClient.activeSessionSecurityContext()
            if activeCtx == nil {
                sessionEstablished = false
            } else if let ctx = activeCtx {
                if ctx.sessionId != r2cSessionId {
                    configureInboundSecurity(sessionId: ctx.sessionId, cipher: ctx.relayToClientCipher)
                }
                sessionEstablished = true
            }
        }

        if let assignment = addressStore.activeAssignment(forSessionId: r2cSessionId) {
            do {
                try assignment.validateOutboundSource(of: packet)
            } catch {
                metrics.outboundRejectedAddress &+= 1
                throw error
            }
        } else if requireInnerAddressOwnership {
            metrics.outboundRejectedAddress &+= 1
            throw TunnelAddressConfigError.noActiveAddressAssignment
        }

        if !sessionEstablished {
            do {
                try await sender.ensureActiveSession()
                sessionEstablished = true
                await attachLiveSession()
            } catch {
                metrics.outboundSendFailures &+= 1
                throw error
            }
        }
        do {
            try await sender.sendSingleMessage(packet.rawData)
            metrics.outboundSent &+= 1
        } catch {
            metrics.outboundSendFailures &+= 1
            sessionEstablished = false
            throw error
        }
    }

    /// Verifies AEAD, session binding, 2048-packet replay window, ordered reassembly, and IP packet
    /// validity for an incoming R2C encrypted datagram, sending an authenticated 36-byte ACK on
    /// acceptance without ACKing non-DATA frames.
    public func ingestR2CDatagram(_ datagram: Data, receivedPathId: UInt8 = 0) async throws {
        guard !isClosed else {
            throw PacketTransportAdapterError.transportClosed
        }
        guard let expectedSessionId = r2cSessionId, let cipher = r2cCipher else {
            throw PacketTransportAdapterError.missingInboundCipher
        }

        let decoded: DecodedTransportFrame
        do {
            decoded = try FrameDecoder.decode(wireData: datagram, cipher: cipher, requireEncryption: true)
        } catch {
            metrics.inboundAuthFailures &+= 1
            throw PacketTransportAdapterError.authenticationFailed(error.localizedDescription)
        }

        guard decoded.header.sessionId == expectedSessionId else {
            metrics.inboundAuthFailures &+= 1
            throw PacketTransportAdapterError.sessionMismatch(
                expected: expectedSessionId,
                actual: decoded.header.sessionId
            )
        }

        guard decoded.header.frameType == .data else {
            throw PacketTransportAdapterError.unsupportedInboundFrameType(decoded.header.frameType)
        }

        // Mark replay only after AEAD verification succeeds (FORWARDING_CONTRACT.md §5).
        guard replayWindow.checkAndMark(decoded.header.packetSequence) else {
            metrics.inboundReplayRejected &+= 1
            throw PacketTransportAdapterError.replayedPacketSequence(decoded.header.packetSequence)
        }

        metrics.inboundDatagramsAccepted &+= 1
        let outcome = reassemblyBuffer.insert(decoded)
        if outcome.droppedDuplicate {
            metrics.inboundDuplicatesDropped &+= 1
        }
        if let maxDelivered = outcome.deliveredSequences.max() {
            highestContiguousStreamSequence = max(highestContiguousStreamSequence, maxDelivered)
        }

        if let ackSender {
            let ackPathId = receivedPathId > 0 ? receivedPathId : decoded.header.pathId
            do {
                try await ackSender.sendAck(
                    acknowledgedPacketSequence: decoded.header.packetSequence,
                    acknowledgedStreamSequence: decoded.header.streamSequence,
                    highestContiguousStreamSequence: highestContiguousStreamSequence,
                    overPathId: ackPathId
                )
                metrics.inboundAcksSent &+= 1
            } catch {
                metrics.inboundAckFailures &+= 1
                Self.logger.error("Failed to send R2C ACK: \(error.localizedDescription, privacy: .public)")
            }
        }

        emitValidatedInboundMessages(outcome.emittedMessages, sessionId: expectedSessionId)
    }

    public func receivePacket() async throws -> Data {
        try Task.checkCancellation()
        guard !isClosed else {
            throw PacketTransportAdapterError.transportClosed
        }
        if let queued = inboundQueue.dequeue() {
            metrics.inboundDelivered &+= 1
            return queued
        }

        let waiterId = UUID()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                if isClosed {
                    continuation.resume(throwing: PacketTransportAdapterError.transportClosed)
                    return
                }
                if let queued = inboundQueue.dequeue() {
                    metrics.inboundDelivered &+= 1
                    continuation.resume(returning: queued)
                    return
                }
                receiveWaiters[waiterId] = continuation
            }
        } onCancel: {
            Task { await self.cancelWaiter(id: waiterId) }
        }
    }

    public func close() async {
        guard !isClosed else { return }
        isClosed = true
        sessionEstablished = false
        addressStore.clear()
        r2cSessionId = nil
        r2cCipher = nil
        inboundQueue.close()

        let waiters = receiveWaiters.values
        receiveWaiters.removeAll()
        for waiter in waiters {
            waiter.resume(throwing: PacketTransportAdapterError.transportClosed)
        }

        if let transportClient {
            await transportClient.registerInboundDataHandler(nil)
        }
        await sender.closeSession()
        Self.logger.info("MultiflowPacketTransportAdapter closed cleanly")
    }

    public func metricsSnapshot() -> PacketTransportAdapterMetrics {
        metrics
    }

    private func emitValidatedInboundMessages(_ messages: [Data], sessionId: UInt64?) {
        for message in messages {
            do {
                let validated = try validator.validate(message)
                if let sessionId, let assignment = addressStore.activeAssignment(forSessionId: sessionId) {
                    do {
                        try assignment.validateInboundDestination(of: validated)
                    } catch {
                        metrics.inboundRejectedAddress &+= 1
                        continue
                    }
                } else if requireInnerAddressOwnership {
                    metrics.inboundRejectedAddress &+= 1
                    continue
                }
                deliverInboundPacket(validated.rawData)
            } catch {
                metrics.inboundValidationRejected &+= 1
            }
        }
    }

    private func deliverInboundPacket(_ data: Data) {
        if let firstKey = receiveWaiters.keys.first,
           let waiter = receiveWaiters.removeValue(forKey: firstKey) {
            metrics.inboundDelivered &+= 1
            waiter.resume(returning: data)
            return
        }
        _ = inboundQueue.enqueue(data, byteCount: data.count)
    }

    private func cancelWaiter(id: UUID) {
        if let waiter = receiveWaiters.removeValue(forKey: id) {
            waiter.resume(throwing: CancellationError())
        }
    }
}
