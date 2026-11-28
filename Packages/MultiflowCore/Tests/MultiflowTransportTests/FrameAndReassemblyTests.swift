import XCTest
import CryptoKit
@testable import MultiflowTransport

final class FrameAndReassemblyTests: XCTestCase {
    func testChaChaPolyFrameEncodingAndTamperRejection() throws {
        let key = SymmetricKey(size: .bits256)
        let cipher = FrameCipherContext(key: key, nonceSalt: Data([0x11, 0x22, 0x33, 0x44]))
        let payload = Data("Multiflow multipath frame payload".utf8)

        let wire = try FrameEncoder.encode(
            frameType: .data,
            flags: [.encrypted, .endOfMessage],
            sessionId: 0x0102_0304_0506_0708,
            pathId: 1,
            fragmentIndex: 0,
            fragmentCount: 1,
            sequenceNumber: 42,
            messageId: 7,
            payload: payload,
            cipher: cipher
        )

        let decoded = try FrameDecoder.decode(wireData: wire, cipher: cipher, requireEncryption: true)
        XCTAssertEqual(decoded.header.sessionId, 0x0102_0304_0506_0708)
        XCTAssertEqual(decoded.header.pathId, 1)
        XCTAssertEqual(decoded.header.sequenceNumber, 42)
        XCTAssertEqual(decoded.payload, payload)

        // 1. Tamper AAD header (pathId byte at offset 14) -> must fail AEAD authentication
        var headerTampered = wire
        headerTampered[14] = 2
        XCTAssertThrowsError(try FrameDecoder.decode(wireData: headerTampered, cipher: cipher)) { err in
            XCTAssertEqual(err as? FrameCodecError, .authenticationFailed)
        }

        // 2. Tamper ciphertext/tag -> must fail AEAD authentication
        var bodyTampered = wire
        bodyTampered[bodyTampered.count - 1] ^= 0xAA
        XCTAssertThrowsError(try FrameDecoder.decode(wireData: bodyTampered, cipher: cipher)) { err in
            XCTAssertEqual(err as? FrameCodecError, .authenticationFailed)
        }

        // 3. Invalid magic -> must fail fast
        var badMagic = wire
        badMagic[0] = 0x00
        XCTAssertThrowsError(try FrameDecoder.decode(wireData: badMagic, cipher: cipher)) { err in
            XCTAssertEqual(err as? FrameCodecError, .invalidMagic)
        }

        // 4. Oversized payload beyond MTU cap -> rejected cleanly
        let oversized = Data(repeating: 0x42, count: FrameEncoder.maxAllowedPayloadBytes + 1)
        XCTAssertThrowsError(try FrameEncoder.encode(frameType: .data, flags: [], sessionId: 1, pathId: 1, sequenceNumber: 1, messageId: 1, payload: oversized, cipher: cipher))
    }

    func testReassemblyOrderingDuplicatesFragmentsAndMissingGapExpiry() {
        var buffer = ReassemblyBuffer(maxWindowFrames: 32, reorderTimeoutMilliseconds: 80)
        let t0 = Date(timeIntervalSince1970: 1_000)

        let f1 = makeFrame(seq: 1, msgId: 1, fragIdx: 0, fragCnt: 2, text: "Hello ")
        let f2 = makeFrame(seq: 2, msgId: 1, fragIdx: 1, fragCnt: 2, text: "World!")
        let f3 = makeFrame(seq: 3, msgId: 2, fragIdx: 0, fragCnt: 1, text: "Frame3")

        // Deliver out of order: 3, then 2, duplicate 2, then 1
        let o3 = buffer.insert(f3, now: t0)
        XCTAssertTrue(o3.emittedMessages.isEmpty)
        XCTAssertTrue(o3.outOfOrderBuffered)

        let o2 = buffer.insert(f2, now: t0.addingTimeInterval(0.01))
        XCTAssertTrue(o2.emittedMessages.isEmpty)

        let dup2 = buffer.insert(f2, now: t0.addingTimeInterval(0.02))
        XCTAssertTrue(dup2.droppedDuplicate)
        XCTAssertEqual(buffer.totalDuplicateFramesDropped, 1)

        // Arrival of seq 1 drains 1, 2 (assembled fragment block) AND 3 in exact order!
        let o1 = buffer.insert(f1, now: t0.addingTimeInterval(0.03))
        XCTAssertEqual(o1.emittedMessages.map { String(decoding: $0, as: UTF8.self) }, ["Hello World!", "Frame3"])
        XCTAssertEqual(buffer.bufferedFrameCount, 0)

        // Replay seq 1 must also be dropped cleanly
        let replay1 = buffer.insert(f1, now: t0.addingTimeInterval(0.04))
        XCTAssertTrue(replay1.droppedDuplicate)

        // Gap timeout recovery: seq 4 permanently missing, seq 5 arrives -> expires cleanly after 100ms
        let f5 = makeFrame(seq: 5, msgId: 3, fragIdx: 0, fragCnt: 1, text: "AfterGap")
        let o5 = buffer.insert(f5, now: t0.addingTimeInterval(0.05))
        XCTAssertTrue(o5.emittedMessages.isEmpty)

        let flushed = buffer.flushExpiredGaps(now: t0.addingTimeInterval(0.20))
        XCTAssertEqual(flushed.skippedMissingSequences, [4])
        XCTAssertEqual(flushed.emittedMessages.map { String(decoding: $0, as: UTF8.self) }, ["AfterGap"])
    }

    private func makeFrame(seq: UInt64, msgId: UInt32, fragIdx: UInt8, fragCnt: UInt8, text: String) -> DecodedTransportFrame {
        DecodedTransportFrame(
            header: FrameHeader(
                frameType: .data,
                flags: [.encrypted],
                sessionId: 99,
                pathId: 1,
                fragmentIndex: fragIdx,
                fragmentCount: fragCnt,
                sequenceNumber: seq,
                messageId: msgId,
                payloadLength: UInt16(text.utf8.count)
            ),
            payload: Data(text.utf8)
        )
    }
}
