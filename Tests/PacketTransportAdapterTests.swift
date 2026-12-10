import XCTest
import CryptoKit
import MultiflowTransport

private final class MockOutboundSender: OutboundTransportSending, @unchecked Sendable {
    enum MockSendError: Error, LocalizedError {
        case sendFailed
        var errorDescription: String? { "Mock outbound send failure" }
    }

    private let lock = NSLock()
    private(set) var sessionEstablishCount: Int = 0
    private(set) var sentMessages: [Data] = []
    private(set) var closeCount: Int = 0
    var failOnSend: Bool = false

    func ensureActiveSession() async throws {
        lock.withLock {
            sessionEstablishCount += 1
        }
    }

    func sendSingleMessage(_ payload: Data) async throws {
        let shouldFail = lock.withLock { () -> Bool in
            if failOnSend { return true }
            sentMessages.append(payload)
            return false
        }
        if shouldFail {
            throw MockSendError.sendFailed
        }
    }

    func closeSession() async {
        lock.withLock {
            closeCount += 1
        }
    }

    func snapshot() -> (establishCount: Int, messages: [Data], closeCount: Int) {
        lock.withLock {
            (sessionEstablishCount, sentMessages, closeCount)
        }
    }
}

private enum AdapterFixtures {
    static func ipv4(payloadSize: Int = 8) -> Data {
        let total = 20 + payloadSize
        var bytes = [UInt8](repeating: 0, count: total)
        bytes[0] = 0x45
        bytes[2] = UInt8((total >> 8) & 0xFF)
        bytes[3] = UInt8(total & 0xFF)
        bytes[8] = 64
        bytes[9] = 17
        return Data(bytes)
    }

    static func ipv6(payloadSize: Int = 12) -> Data {
        let total = 40 + payloadSize
        var bytes = [UInt8](repeating: 0, count: total)
        bytes[0] = 0x60
        bytes[4] = UInt8((payloadSize >> 8) & 0xFF)
        bytes[5] = UInt8(payloadSize & 0xFF)
        bytes[6] = 17
        bytes[7] = 64
        return Data(bytes)
    }

    static func sealR2CDatagram(
        payload: Data,
        sessionId: UInt64,
        packetSequence: UInt64,
        streamSequence: UInt64,
        messageId: UInt32,
        fragmentIndex: UInt8 = 0,
        fragmentCount: UInt8 = 1,
        pathId: UInt8 = 1,
        cipher: FrameCipherContext
    ) throws -> Data {
        return try FrameEncoder.encode(
            frameType: .data,
            flags: .encrypted,
            sessionId: sessionId,
            pathId: pathId,
            fragmentIndex: fragmentIndex,
            fragmentCount: fragmentCount,
            packetSequence: packetSequence,
            streamSequence: streamSequence,
            messageId: messageId,
            payload: payload,
            cipher: cipher
        )
    }
}

final class PacketTransportAdapterTests: XCTestCase {
    func testOutboundSinglePacketPerDataMessageAndConsentEnforcement() async throws {
        let sender = MockOutboundSender()
        let adapter = MultiflowPacketTransportAdapter(
            sender: sender,
            consentPolicy: TransportPathConsentPolicy(allowWiFi: true, allowMeteredUSB: false)
        )

        let v4 = AdapterFixtures.ipv4(payloadSize: 16)
        let validated = try PacketValidator().validate(v4)
        try await adapter.sendPacket(validated)

        let snap = sender.snapshot()
        XCTAssertEqual(snap.establishCount, 1)
        XCTAssertEqual(snap.messages, [v4])

        // Empty or oversized packet rejected before touching sender
        let oversized = ValidatedIPPacket(family: .ipv4, rawData: Data(repeating: 0x45, count: 1300), declaredLength: 1300)
        do {
            try await adapter.sendPacket(oversized)
            XCTFail("Expected boundary violation")
        } catch let err as PacketTransportAdapterError {
            XCTAssertEqual(err, .invalidPacketBoundary("Expected 1...1280 bytes, got 1300"))
        }

        // Disallowing all consented paths blocks sends cleanly
        await adapter.updateConsentPolicy(TransportPathConsentPolicy(allowWiFi: false, allowMeteredUSB: false))
        do {
            try await adapter.sendPacket(validated)
            XCTFail("Expected noConsentedPaths error")
        } catch let err as PacketTransportAdapterError {
            XCTAssertEqual(err, .noConsentedPaths)
        }
    }

    func testInboundR2CRoundTripReplayProtectionAndDuplicateStreamDrop() async throws {
        let sender = MockOutboundSender()
        let sessionId: UInt64 = 0x1122334455667788
        let cipher = FrameCipherContext(
            key: SymmetricKey(size: .bits256),
            nonceSalt: Data([0xA1, 0xB2, 0xC3, 0xD4])
        )
        let adapter = MultiflowPacketTransportAdapter(
            sender: sender,
            r2cSessionId: sessionId,
            r2cCipher: cipher
        )

        let v4 = AdapterFixtures.ipv4(payloadSize: 10)
        let v6 = AdapterFixtures.ipv6(payloadSize: 14)

        let d1 = try AdapterFixtures.sealR2CDatagram(
            payload: v4,
            sessionId: sessionId,
            packetSequence: 1,
            streamSequence: 1,
            messageId: 100,
            cipher: cipher
        )
        let d2 = try AdapterFixtures.sealR2CDatagram(
            payload: v6,
            sessionId: sessionId,
            packetSequence: 2,
            streamSequence: 2,
            messageId: 101,
            cipher: cipher
        )

        try await adapter.ingestR2CDatagram(d1)
        try await adapter.ingestR2CDatagram(d2)

        let rx1 = try await adapter.receivePacket()
        let rx2 = try await adapter.receivePacket()
        XCTAssertEqual(rx1, v4)
        XCTAssertEqual(rx2, v6)

        // Exact replayed packetSequence is rejected
        do {
            try await adapter.ingestR2CDatagram(d1)
            XCTFail("Expected replay rejection")
        } catch let err as PacketTransportAdapterError {
            XCTAssertEqual(err, .replayedPacketSequence(1))
        }

        // Retransmitted frame with fresh packetSequence=3 but duplicate streamSequence=1 is dropped safely
        let dupStream = try AdapterFixtures.sealR2CDatagram(
            payload: v4,
            sessionId: sessionId,
            packetSequence: 3,
            streamSequence: 1,
            messageId: 100,
            cipher: cipher
        )
        try await adapter.ingestR2CDatagram(dupStream)

        // Tampered datagram fails AEAD authentication
        var tampered = d2
        tampered[tampered.count - 1] ^= 0xFF
        do {
            try await adapter.ingestR2CDatagram(tampered)
            XCTFail("Expected authentication failure")
        } catch let err as PacketTransportAdapterError {
            if case .authenticationFailed = err {
                // expected
            } else {
                XCTFail("Unexpected error \(err)")
            }
        }

        let metrics = await adapter.metricsSnapshot()
        XCTAssertEqual(metrics.inboundDelivered, 2)
        XCTAssertEqual(metrics.inboundReplayRejected, 1)
        XCTAssertEqual(metrics.inboundDuplicatesDropped, 1)
        XCTAssertEqual(metrics.inboundAuthFailures, 1)
    }

    func testCloseCancelsPendingReceiversAndRejectsSubsequentSends() async throws {
        let sender = MockOutboundSender()
        let adapter = MultiflowPacketTransportAdapter(sender: sender)

        let receiveTask = Task {
            try await adapter.receivePacket()
        }
        try await Task.sleep(nanoseconds: 25_000_000)

        await adapter.close()

        do {
            _ = try await receiveTask.value
            XCTFail("Expected transportClosed on close()")
        } catch let err as PacketTransportAdapterError {
            XCTAssertEqual(err, .transportClosed)
        }

        let v4 = try PacketValidator().validate(AdapterFixtures.ipv4())
        do {
            try await adapter.sendPacket(v4)
            XCTFail("Expected transportClosed on send after close")
        } catch let err as PacketTransportAdapterError {
            XCTAssertEqual(err, .transportClosed)
        }

        XCTAssertEqual(sender.snapshot().closeCount, 1)
    }

    func testInboundR2CAckGenerationAndCancellation() async throws {
        final class MockAckSender: InboundAckSending, @unchecked Sendable {
            private let lock = NSLock()
            var acks: [(pkt: UInt64, stream: UInt64, contiguous: UInt64, pathId: UInt8)] = []

            func sendAck(
                acknowledgedPacketSequence: UInt64,
                acknowledgedStreamSequence: UInt64,
                highestContiguousStreamSequence: UInt64,
                overPathId pathId: UInt8
            ) async throws {
                lock.withLock {
                    acks.append((acknowledgedPacketSequence, acknowledgedStreamSequence, highestContiguousStreamSequence, pathId))
                }
            }

            func snapshot() -> [(pkt: UInt64, stream: UInt64, contiguous: UInt64, pathId: UInt8)] {
                lock.withLock { acks }
            }
        }

        let sender = MockOutboundSender()
        let ackSender = MockAckSender()
        let sessionId: UInt64 = 0xAABBCCDDEEFF0011
        let cipher = FrameCipherContext(key: SymmetricKey(size: .bits256), nonceSalt: Data([1, 2, 3, 4]))
        let adapter = MultiflowPacketTransportAdapter(
            sender: sender,
            ackSender: ackSender,
            r2cSessionId: sessionId,
            r2cCipher: cipher
        )

        let v4 = AdapterFixtures.ipv4(payloadSize: 8)
        let d1 = try AdapterFixtures.sealR2CDatagram(
            payload: v4,
            sessionId: sessionId,
            packetSequence: 10,
            streamSequence: 1,
            messageId: 50,
            pathId: 2,
            cipher: cipher
        )
        try await adapter.ingestR2CDatagram(d1, receivedPathId: 2)

        // Non-DATA frame (e.g. .ack) must be rejected and must NOT generate an ACK-on-ACK
        let ackDatagram = try FrameEncoder.encode(
            frameType: .ack,
            flags: [.encrypted],
            sessionId: sessionId,
            pathId: 2,
            packetSequence: 11,
            streamSequence: 10,
            messageId: 0,
            payload: TransportAckPayload(
                acknowledgedPacketSequence: 1,
                acknowledgedStreamSequence: 1,
                highestContiguousStreamSequence: 1,
                receivedPathId: 2
            ).encodeBinary(),
            cipher: cipher
        )
        do {
            try await adapter.ingestR2CDatagram(ackDatagram, receivedPathId: 2)
            XCTFail("Expected unsupportedInboundFrameType for ACK")
        } catch let err as PacketTransportAdapterError {
            XCTAssertEqual(err, .unsupportedInboundFrameType(.ack))
        }

        let sentAcks = ackSender.snapshot()
        XCTAssertEqual(sentAcks.count, 1)
        XCTAssertEqual(sentAcks.first?.pkt, 10)
        XCTAssertEqual(sentAcks.first?.stream, 1)
        XCTAssertEqual(sentAcks.first?.contiguous, 1)
        XCTAssertEqual(sentAcks.first?.pathId, 2)

        let metrics = await adapter.metricsSnapshot()
        XCTAssertEqual(metrics.inboundAcksSent, 1)
        XCTAssertEqual(metrics.inboundAckFailures, 0)

        // Task cancellation unblocks receivePacket() with CancellationError
        _ = try await adapter.receivePacket() // drain v4
        let cancelledTask = Task { try await adapter.receivePacket() }
        try await Task.sleep(nanoseconds: 15_000_000)
        cancelledTask.cancel()
        do {
            _ = try await cancelledTask.value
            XCTFail("Expected CancellationError")
        } catch is CancellationError {
            // expected
        }
    }
}
