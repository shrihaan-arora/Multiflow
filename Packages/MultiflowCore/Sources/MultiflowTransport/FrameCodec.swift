import Foundation
import CryptoKit

/// Protocol frame type defined in `Documentation/MULTIPATH_PROTOCOL_SPEC.md`.
public enum FrameType: UInt8, Codable, Sendable, Equatable {
    case data = 0x01
    case heartbeat = 0x02
    case ack = 0x03
    case control = 0x04
    case handshakeInit = 0x05
    case handshakeAck = 0x06
}

/// Bitmask flags embedded in every Multiflow wire frame header.
public struct FrameFlags: OptionSet, Codable, Sendable, Equatable {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    public static let encrypted = FrameFlags(rawValue: 0x01)
    public static let duplicate = FrameFlags(rawValue: 0x02)
    public static let endOfMessage = FrameFlags(rawValue: 0x04)
}

/// Fixed 40-byte wire header (v2) bound as AEAD Associated Data (AAD).
/// Separates strictly monotonic wire `packetSequence` (AEAD nonce + replay protection)
/// from logical `streamSequence` (delivery ordering across retransmissions).
public struct FrameHeader: Sendable, Equatable {
    public static let magic: UInt16 = 0x4D46 // "MF"
    public static let version: UInt8 = 0x02
    public static let wireSize: Int = 40

    public let magic: UInt16
    public let version: UInt8
    public let frameType: FrameType
    public let flags: FrameFlags
    public let pathId: UInt8
    public let fragmentIndex: UInt8
    public let fragmentCount: UInt8
    public let sessionId: UInt64
    /// Monotonic per-key wire sequence used for ChaCha20-Poly1305 nonce and replay protection. Never reused on retries.
    public let packetSequence: UInt64
    /// Logical ordering sequence inside the session stream. Preserved across retransmissions.
    public let streamSequence: UInt64
    public let messageId: UInt32
    public let payloadLength: UInt16
    public let reserved: UInt16

    public init(
        frameType: FrameType,
        flags: FrameFlags,
        sessionId: UInt64,
        pathId: UInt8,
        fragmentIndex: UInt8 = 0,
        fragmentCount: UInt8 = 1,
        packetSequence: UInt64,
        streamSequence: UInt64,
        messageId: UInt32,
        payloadLength: UInt16,
        reserved: UInt16 = 0
    ) {
        self.magic = Self.magic
        self.version = Self.version
        self.frameType = frameType
        self.flags = flags
        self.pathId = pathId
        self.fragmentIndex = fragmentIndex
        self.fragmentCount = fragmentCount
        self.sessionId = sessionId
        self.packetSequence = packetSequence
        self.streamSequence = streamSequence
        self.messageId = messageId
        self.payloadLength = payloadLength
        self.reserved = reserved
    }

    /// Single source of truth for canonical 40-byte big-endian wire serialization.
    public func serialize() -> Data {
        var data = Data()
        data.reserveCapacity(Self.wireSize)
        data.appendBigEndian(magic)            // 0..1
        data.append(version)                   // 2
        data.append(frameType.rawValue)        // 3
        data.append(flags.rawValue)            // 4
        data.append(pathId)                    // 5
        data.append(fragmentIndex)             // 6
        data.append(fragmentCount)             // 7
        data.appendBigEndian(sessionId)        // 8..15
        data.appendBigEndian(packetSequence)   // 16..23
        data.appendBigEndian(streamSequence)   // 24..31
        data.appendBigEndian(messageId)        // 32..35
        data.appendBigEndian(payloadLength)    // 36..37
        data.appendBigEndian(reserved)         // 38..39
        assert(data.count == Self.wireSize)
        return data
    }
}

/// Decoded, authenticated transport frame ready for validation and reassembly.
public struct DecodedTransportFrame: Sendable, Equatable {
    public let header: FrameHeader
    public let payload: Data

    public init(header: FrameHeader, payload: Data) {
        self.header = header
        self.payload = payload
    }
}

/// Fixed 36-byte big-endian binary ACK payload carried inside `FrameType.ack`.
public struct TransportAckPayload: Sendable, Equatable {
    public static let wireSize: Int = 36

    public let acknowledgedPacketSequence: UInt64
    public let acknowledgedStreamSequence: UInt64
    public let highestContiguousStreamSequence: UInt64
    public let receivedPathId: UInt8
    public let echoedTimestampNanos: UInt64

    public init(
        acknowledgedPacketSequence: UInt64,
        acknowledgedStreamSequence: UInt64,
        highestContiguousStreamSequence: UInt64,
        receivedPathId: UInt8,
        echoedTimestampNanos: UInt64 = 0
    ) {
        self.acknowledgedPacketSequence = acknowledgedPacketSequence
        self.acknowledgedStreamSequence = acknowledgedStreamSequence
        self.highestContiguousStreamSequence = highestContiguousStreamSequence
        self.receivedPathId = receivedPathId
        self.echoedTimestampNanos = echoedTimestampNanos
    }

    public func encodeBinary() -> Data {
        var data = Data()
        data.reserveCapacity(Self.wireSize)
        data.appendBigEndian(acknowledgedPacketSequence)        // 0..7
        data.appendBigEndian(acknowledgedStreamSequence)        // 8..15
        data.appendBigEndian(highestContiguousStreamSequence)   // 16..23
        data.append(receivedPathId)                             // 24
        data.append(0)                                          // 25 reserved
        data.append(0)                                          // 26 reserved
        data.append(0)                                          // 27 reserved
        data.appendBigEndian(echoedTimestampNanos)              // 28..35
        assert(data.count == Self.wireSize)
        return data
    }

    public static func decodeBinary(from data: Data) throws -> TransportAckPayload {
        guard data.count == Self.wireSize else {
            throw FrameCodecError.malformedControlPayload
        }
        return TransportAckPayload(
            acknowledgedPacketSequence: data.readBigEndianUInt64(at: 0),
            acknowledgedStreamSequence: data.readBigEndianUInt64(at: 8),
            highestContiguousStreamSequence: data.readBigEndianUInt64(at: 16),
            receivedPathId: data[24],
            echoedTimestampNanos: data.readBigEndianUInt64(at: 28)
        )
    }
}

/// Fixed 16-byte heartbeat payload carried inside `FrameType.heartbeat`.
public struct TransportHeartbeatPayload: Sendable, Equatable {
    public static let wireSize: Int = 16

    public let clientTimestampNanos: UInt64
    public let generation: UInt64

    public init(clientTimestampNanos: UInt64, generation: UInt64 = 1) {
        self.clientTimestampNanos = clientTimestampNanos
        self.generation = generation
    }

    public func encodeBinary() -> Data {
        var data = Data()
        data.reserveCapacity(Self.wireSize)
        data.appendBigEndian(clientTimestampNanos)
        data.appendBigEndian(generation)
        return data
    }

    public static func decodeBinary(from data: Data) throws -> TransportHeartbeatPayload {
        guard data.count == Self.wireSize else {
            throw FrameCodecError.malformedControlPayload
        }
        return TransportHeartbeatPayload(
            clientTimestampNanos: data.readBigEndianUInt64(at: 0),
            generation: data.readBigEndianUInt64(at: 8)
        )
    }
}

/// Control opcodes carried inside authenticated `FrameType.control`.
public enum TransportControlCommand: UInt16, Sendable, Equatable {
    case closeSession = 0x0001
    case pathDrain = 0x0002
}

/// Fixed 8-byte control payload carried inside `FrameType.control`.
public struct TransportControlPayload: Sendable, Equatable {
    public static let wireSize: Int = 8

    public let command: TransportControlCommand
    public let targetPathId: UInt8

    public init(command: TransportControlCommand, targetPathId: UInt8 = 0) {
        self.command = command
        self.targetPathId = targetPathId
    }

    public func encodeBinary() -> Data {
        var data = Data()
        data.reserveCapacity(Self.wireSize)
        data.appendBigEndian(command.rawValue)
        data.append(targetPathId)
        data.append(contentsOf: [0, 0, 0, 0, 0])
        return data
    }

    public static func decodeBinary(from data: Data) throws -> TransportControlPayload {
        guard data.count == Self.wireSize,
              let cmd = TransportControlCommand(rawValue: data.readBigEndianUInt16(at: 0)) else {
            throw FrameCodecError.malformedControlPayload
        }
        return TransportControlPayload(command: cmd, targetPathId: data[2])
    }
}

/// Errors emitted while encoding, encrypting, decoding, or verifying frames.
public enum FrameCodecError: Error, LocalizedError, Equatable {
    case frameTooShort
    case invalidMagic
    case unsupportedVersion(UInt8)
    case invalidFrameType(UInt8)
    case invalidFragmentBounds
    case invalidReservedBytes
    case payloadTooLarge(Int)
    case truncatedPayload
    case authenticationFailed
    case missingEncryptionKey
    case emptyPayload
    case malformedControlPayload
    case sequenceSpaceExhausted

    public var errorDescription: String? {
        switch self {
        case .frameTooShort: return "Wire frame shorter than fixed header size"
        case .invalidMagic: return "Wire frame failed Multiflow magic header check"
        case .unsupportedVersion(let v): return "Unsupported protocol version \(v)"
        case .invalidFrameType(let t): return "Unknown frame type \(t)"
        case .invalidFragmentBounds: return "Invalid fragment index or count"
        case .invalidReservedBytes: return "Non-zero reserved bits rejected"
        case .payloadTooLarge(let n): return "Payload length \(n) exceeds MTU limit"
        case .truncatedPayload: return "Wire frame length mismatch against payload + AEAD tag"
        case .authenticationFailed: return "ChaCha20-Poly1305 AEAD tag verification failed"
        case .missingEncryptionKey: return "Encryption requested without session key"
        case .emptyPayload: return "Cannot split an empty payload without control marker"
        case .malformedControlPayload: return "Malformed ACK, heartbeat, or control frame payload"
        case .sequenceSpaceExhausted: return "Monotonic packet sequence limit reached; rekey required"
        }
    }
}

/// Cryptographic key material for sealing and opening frames in one direction.
public struct FrameCipherContext: Sendable {
    public let key: SymmetricKey
    public let nonceSalt: Data // 4 bytes

    public init(key: SymmetricKey, nonceSalt: Data) {
        self.key = key
        if nonceSalt.count >= 4 {
            self.nonceSalt = Data(nonceSalt.prefix(4))
        } else {
            var padded = nonceSalt
            padded.append(Data(repeating: 0, count: 4 - nonceSalt.count))
            self.nonceSalt = padded
        }
    }

    /// 12-byte deterministic ChaChaPoly nonce: 4-byte salt || 8-byte strictly monotonic packetSequence.
    public func makeNonce(packetSequence: UInt64) throws -> ChaChaPoly.Nonce {
        guard packetSequence > 0 else {
            throw FrameCodecError.authenticationFailed
        }
        var bytes = Data()
        bytes.reserveCapacity(12)
        bytes.append(nonceSalt)
        bytes.appendBigEndian(packetSequence)
        return try ChaChaPoly.Nonce(data: bytes)
    }
}

/// Encodes logical payloads into MTU-bounded, authenticated Multiflow wire frames.
public enum FrameEncoder {
    public static let headerWireSize: Int = FrameHeader.wireSize // 40
    public static let aeadTagSize: Int = 16
    /// Guarantees max UDP datagram (40 + 1324 + 16 = 1380 bytes) stays below 1420 cellular / 1500 Ethernet MTUs.
    public static let maxTargetDatagramBytes: Int = 1380
    public static let maxAllowedPayloadBytes: Int = maxTargetDatagramBytes - headerWireSize - aeadTagSize // 1324

    /// Splits a payload into MTU-safe fragment payloads.
    public static func fragment(payload: Data, maxPayloadPerFrame: Int) throws -> [Data] {
        let limit = max(1, min(maxAllowedPayloadBytes, maxPayloadPerFrame))
        if payload.isEmpty {
            return [Data()]
        }
        let fragmentCount = Int(ceil(Double(payload.count) / Double(limit)))
        guard fragmentCount <= Int(UInt8.max) else {
            throw FrameCodecError.payloadTooLarge(payload.count)
        }
        var chunks: [Data] = []
        chunks.reserveCapacity(fragmentCount)
        var offset = 0
        while offset < payload.count {
            let end = min(payload.count, offset + limit)
            chunks.append(payload.subdata(in: offset..<end))
            offset = end
        }
        return chunks
    }

    /// Encodes and seals (ChaCha20-Poly1305) a transport frame. Unencrypted framing is permitted only for handshake frames.
    public static func encode(
        frameType: FrameType,
        flags: FrameFlags,
        sessionId: UInt64,
        pathId: UInt8,
        fragmentIndex: UInt8 = 0,
        fragmentCount: UInt8 = 1,
        packetSequence: UInt64,
        streamSequence: UInt64,
        messageId: UInt32,
        payload: Data,
        cipher: FrameCipherContext?
    ) throws -> Data {
        guard payload.count <= maxAllowedPayloadBytes else {
            throw FrameCodecError.payloadTooLarge(payload.count)
        }
        guard fragmentCount >= 1, fragmentIndex < fragmentCount else {
            throw FrameCodecError.invalidFragmentBounds
        }

        let isHandshake = (frameType == .handshakeInit || frameType == .handshakeAck)
        if !isHandshake && cipher == nil {
            throw FrameCodecError.missingEncryptionKey
        }

        let effectiveFlags: FrameFlags = cipher != nil ? flags.union(.encrypted) : flags.subtracting(.encrypted)
        let header = FrameHeader(
            frameType: frameType,
            flags: effectiveFlags,
            sessionId: sessionId,
            pathId: pathId,
            fragmentIndex: fragmentIndex,
            fragmentCount: fragmentCount,
            packetSequence: packetSequence,
            streamSequence: streamSequence,
            messageId: messageId,
            payloadLength: UInt16(payload.count)
        )
        let headerBytes = header.serialize()

        var wire = Data()
        if let cipher {
            let nonce = try cipher.makeNonce(packetSequence: packetSequence)
            let sealed = try ChaChaPoly.seal(
                payload,
                using: cipher.key,
                nonce: nonce,
                authenticating: headerBytes
            )
            wire.reserveCapacity(headerWireSize + payload.count + aeadTagSize)
            wire.append(headerBytes)
            wire.append(sealed.ciphertext)
            wire.append(sealed.tag)
        } else {
            wire.reserveCapacity(headerWireSize + payload.count)
            wire.append(headerBytes)
            wire.append(payload)
        }
        return wire
    }
}

/// Validates wire headers, enforces encryption/MTU invariants, verifies ChaCha20-Poly1305 tags, and decodes frames.
public enum FrameDecoder {
    public static func decode(
        wireData: Data,
        cipher: FrameCipherContext?,
        requireEncryption: Bool = true
    ) throws -> DecodedTransportFrame {
        guard wireData.count <= FrameEncoder.maxTargetDatagramBytes else {
            throw FrameCodecError.payloadTooLarge(wireData.count)
        }
        guard wireData.count >= FrameEncoder.headerWireSize else {
            throw FrameCodecError.frameTooShort
        }

        let headerBytes = wireData.prefix(FrameEncoder.headerWireSize)
        let magic = wireData.readBigEndianUInt16(at: 0)
        guard magic == FrameHeader.magic else {
            throw FrameCodecError.invalidMagic
        }

        let version = wireData[2]
        guard version == FrameHeader.version else {
            throw FrameCodecError.unsupportedVersion(version)
        }

        guard let frameType = FrameType(rawValue: wireData[3]) else {
            throw FrameCodecError.invalidFrameType(wireData[3])
        }

        let flags = FrameFlags(rawValue: wireData[4])
        let pathId = wireData[5]
        let fragIdx = wireData[6]
        let fragCnt = wireData[7]
        let sessionId = wireData.readBigEndianUInt64(at: 8)
        let packetSeq = wireData.readBigEndianUInt64(at: 16)
        let streamSeq = wireData.readBigEndianUInt64(at: 24)
        let msgId = wireData.readBigEndianUInt32(at: 32)
        let payloadLen = Int(wireData.readBigEndianUInt16(at: 36))
        let reserved = wireData.readBigEndianUInt16(at: 38)

        guard reserved == 0 else {
            throw FrameCodecError.invalidReservedBytes
        }
        guard payloadLen <= FrameEncoder.maxAllowedPayloadBytes else {
            throw FrameCodecError.payloadTooLarge(payloadLen)
        }
        guard fragCnt >= 1, fragIdx < fragCnt else {
            throw FrameCodecError.invalidFragmentBounds
        }

        let isEncrypted = flags.contains(.encrypted)
        let isHandshake = (frameType == .handshakeInit || frameType == .handshakeAck)
        if requireEncryption && !isHandshake && !isEncrypted {
            throw FrameCodecError.authenticationFailed
        }

        let header = FrameHeader(
            frameType: frameType,
            flags: flags,
            sessionId: sessionId,
            pathId: pathId,
            fragmentIndex: fragIdx,
            fragmentCount: fragCnt,
            packetSequence: packetSeq,
            streamSequence: streamSeq,
            messageId: msgId,
            payloadLength: UInt16(payloadLen),
            reserved: reserved
        )

        if isEncrypted {
            guard let cipher else {
                throw FrameCodecError.missingEncryptionKey
            }
            let expectedTotal = FrameEncoder.headerWireSize + payloadLen + FrameEncoder.aeadTagSize
            guard wireData.count == expectedTotal else {
                throw FrameCodecError.truncatedPayload
            }
            let ciphertextStart = FrameEncoder.headerWireSize
            let ciphertextEnd = ciphertextStart + payloadLen
            let ciphertext = wireData[ciphertextStart..<ciphertextEnd]
            let tag = wireData[ciphertextEnd..<expectedTotal]
            let nonce = try cipher.makeNonce(packetSequence: packetSeq)
            let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            do {
                let plaintext = try ChaChaPoly.open(box, using: cipher.key, authenticating: headerBytes)
                return DecodedTransportFrame(header: header, payload: plaintext)
            } catch {
                throw FrameCodecError.authenticationFailed
            }
        } else {
            guard isHandshake else {
                throw FrameCodecError.authenticationFailed
            }
            let expectedTotal = FrameEncoder.headerWireSize + payloadLen
            guard wireData.count == expectedTotal else {
                throw FrameCodecError.truncatedPayload
            }
            let payload = wireData[FrameEncoder.headerWireSize..<expectedTotal]
            return DecodedTransportFrame(header: header, payload: Data(payload))
        }
    }
}

extension Data {
    mutating func appendBigEndian(_ value: UInt16) {
        var v = value.bigEndian
        Swift.withUnsafeBytes(of: &v) { append(contentsOf: $0) }
    }

    mutating func appendBigEndian(_ value: UInt32) {
        var v = value.bigEndian
        Swift.withUnsafeBytes(of: &v) { append(contentsOf: $0) }
    }

    mutating func appendBigEndian(_ value: UInt64) {
        var v = value.bigEndian
        Swift.withUnsafeBytes(of: &v) { append(contentsOf: $0) }
    }

    mutating func appendBigEndian(_ value: Int64) {
        appendBigEndian(UInt64(bitPattern: value))
    }

    func readBigEndianUInt16(at offset: Int) -> UInt16 {
        UInt16(self[offset]) << 8 | UInt16(self[offset + 1])
    }

    func readBigEndianUInt32(at offset: Int) -> UInt32 {
        (UInt32(self[offset]) << 24) |
        (UInt32(self[offset + 1]) << 16) |
        (UInt32(self[offset + 2]) << 8) |
        UInt32(self[offset + 3])
    }

    func readBigEndianUInt64(at offset: Int) -> UInt64 {
        var result: UInt64 = 0
        for i in 0..<8 {
            result = (result << 8) | UInt64(self[offset + i])
        }
        return result
    }

    func readBigEndianInt64(at offset: Int) -> Int64 {
        Int64(bitPattern: readBigEndianUInt64(at: offset))
    }
}
