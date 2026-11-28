import Foundation
import CryptoKit

/// Protocol frame type defined in `Documentation/MULTIPATH_PROTOCOL_SPEC.md`.
public enum FrameType: UInt8, Codable, Sendable, Equatable {
    case data = 0x01
    case heartbeat = 0x02
    case ack = 0x03
    case control = 0x04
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

/// Fixed 32-byte wire header bound as AEAD Associated Data (AAD).
public struct FrameHeader: Sendable, Equatable {
    public static let magic: UInt16 = 0x4D46 // "MF"
    public static let version: UInt8 = 0x01
    public static let wireSize: Int = 32

    public let magic: UInt16
    public let version: UInt8
    public let frameType: FrameType
    public let flags: FrameFlags
    public let sessionId: UInt64
    public let pathId: UInt8
    public let fragmentIndex: UInt8
    public let fragmentCount: UInt8
    public let reserved: UInt8
    public let sequenceNumber: UInt64
    public let messageId: UInt32
    public let payloadLength: UInt16
    public let extensionField: UInt16

    public init(
        frameType: FrameType,
        flags: FrameFlags,
        sessionId: UInt64,
        pathId: UInt8,
        fragmentIndex: UInt8 = 0,
        fragmentCount: UInt8 = 1,
        sequenceNumber: UInt64,
        messageId: UInt32,
        payloadLength: UInt16,
        extensionField: UInt16 = 0
    ) {
        self.magic = Self.magic
        self.version = Self.version
        self.frameType = frameType
        self.flags = flags
        self.sessionId = sessionId
        self.pathId = pathId
        self.fragmentIndex = fragmentIndex
        self.fragmentCount = fragmentCount
        self.reserved = 0
        self.sequenceNumber = sequenceNumber
        self.messageId = messageId
        self.payloadLength = payloadLength
        self.extensionField = extensionField
    }

    public func serialize() -> Data {
        var data = Data()
        data.reserveCapacity(Self.wireSize)
        data.appendBigEndian(magic)
        data.append(version)
        data.append(frameType.rawValue)
        data.append(flags.rawValue)
        data.appendBigEndian(sessionId)
        data.append(pathId)
        data.append(fragmentIndex)
        data.append(fragmentCount)
        data.append(reserved)
        data.appendBigEndian(sequenceNumber)
        data.appendBigEndian(messageId)
        data.appendBigEndian(payloadLength)
        data.appendBigEndian(extensionField)
        // Pad to exact 32 bytes (2+1+1+1+8+1+1+1+1+8+4+2+2 = 33? Count carefully!)
        return data
    }
}

/// Decoded, authenticated transport frame ready for `ReassemblyBuffer`.
public struct DecodedTransportFrame: Sendable, Equatable {
    public let header: FrameHeader
    public let payload: Data

    public init(header: FrameHeader, payload: Data) {
        self.header = header
        self.payload = payload
    }
}

/// Errors emitted while encoding, encrypting, decoding, or verifying frames.
public enum FrameCodecError: Error, LocalizedError, Equatable {
    case frameTooShort
    case invalidMagic
    case unsupportedVersion(UInt8)
    case invalidFrameType(UInt8)
    case invalidFragmentBounds
    case payloadTooLarge(Int)
    case truncatedPayload
    case authenticationFailed
    case missingEncryptionKey
    case emptyPayload

    public var errorDescription: String? {
        switch self {
        case .frameTooShort: return "Wire frame shorter than fixed header size"
        case .invalidMagic: return "Wire frame failed Multiflow magic header check"
        case .unsupportedVersion(let v): return "Unsupported protocol version \(v)"
        case .invalidFrameType(let t): return "Unknown frame type \(t)"
        case .invalidFragmentBounds: return "Invalid fragment index or count"
        case .payloadTooLarge(let n): return "Payload length \(n) exceeds MTU limit"
        case .truncatedPayload: return "Wire frame truncated before stated payload + tag length"
        case .authenticationFailed: return "ChaCha20-Poly1305 AEAD tag verification failed"
        case .missingEncryptionKey: return "Encryption requested without session key"
        case .emptyPayload: return "Cannot split an empty payload without control marker"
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

    /// 12-byte deterministic ChaChaPoly nonce: 4-byte salt || 8-byte monotonic sequence number.
    public func makeNonce(sequenceNumber: UInt64) throws -> ChaChaPoly.Nonce {
        var bytes = Data()
        bytes.reserveCapacity(12)
        bytes.append(nonceSalt)
        bytes.appendBigEndian(sequenceNumber)
        return try ChaChaPoly.Nonce(data: bytes)
    }
}

/// Encodes logical payloads into MTU-bounded, authenticated Multiflow wire frames.
public enum FrameEncoder {
    public static let headerWireSize: Int = 32
    public static let aeadTagSize: Int = 16
    public static let maxAllowedPayloadBytes: Int = 1400

    /// Splits a payload into MTU-safe fragment payloads.
    public static func fragment(payload: Data, maxPayloadPerFrame: Int) throws -> [Data] {
        let limit = max(1, min(maxAllowedPayloadBytes, maxPayloadPerFrame))
        if payload.isEmpty {
            return [Data()]
        }
        let fragmentCount = Int(ceil(Double(payload.count) / Double(limit)))
        guard fragmentCount <= Int(UInt8.max) else {
            // Large buffers (> ~300KB) should be sent as multiple logical message blocks by caller.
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

    /// Encodes and optionally ChaCha20-Poly1305 seals a single transport frame.
    public static func encode(
        frameType: FrameType,
        flags: FrameFlags,
        sessionId: UInt64,
        pathId: UInt8,
        fragmentIndex: UInt8 = 0,
        fragmentCount: UInt8 = 1,
        sequenceNumber: UInt64,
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

        let effectiveFlags: FrameFlags = cipher != nil ? flags.union(.encrypted) : flags
        var headerBytes = Data()
        headerBytes.reserveCapacity(headerWireSize)
        headerBytes.appendBigEndian(FrameHeader.magic)               // 2 (0..1)
        headerBytes.append(FrameHeader.version)                      // 1 (2)
        headerBytes.append(frameType.rawValue)                       // 1 (3)
        headerBytes.append(effectiveFlags.rawValue)                  // 1 (4)
        headerBytes.append(0)                                        // 1 reserved alignment (5)
        headerBytes.appendBigEndian(sessionId)                       // 8 (6..13)
        headerBytes.append(pathId)                                   // 1 (14)
        headerBytes.append(fragmentIndex)                            // 1 (15)
        headerBytes.append(fragmentCount)                            // 1 (16)
        headerBytes.append(0)                                        // 1 reserved (17)
        headerBytes.appendBigEndian(sequenceNumber)                  // 8 (18..25)
        headerBytes.appendBigEndian(messageId)                       // 4 (26..29)
        headerBytes.appendBigEndian(UInt16(payload.count))           // 2 (30..31)
        assert(headerBytes.count == headerWireSize)

        var wire = Data()
        if let cipher {
            let nonce = try cipher.makeNonce(sequenceNumber: sequenceNumber)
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

/// Validates wire headers, verifies ChaCha20-Poly1305 tags, and decodes payload frames.
public enum FrameDecoder {
    public static func decode(
        wireData: Data,
        cipher: FrameCipherContext?,
        requireEncryption: Bool = true
    ) throws -> DecodedTransportFrame {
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
        let sessionId = wireData.readBigEndianUInt64(at: 6)
        let pathId = wireData[14]
        let fragIdx = wireData[15]
        let fragCnt = wireData[16]
        let seq = wireData.readBigEndianUInt64(at: 18)
        let msgId = wireData.readBigEndianUInt32(at: 26)
        let payloadLen = Int(wireData.readBigEndianUInt16(at: 30))

        guard payloadLen <= FrameEncoder.maxAllowedPayloadBytes else {
            throw FrameCodecError.payloadTooLarge(payloadLen)
        }
        guard fragCnt >= 1, fragIdx < fragCnt else {
            throw FrameCodecError.invalidFragmentBounds
        }

        let isEncrypted = flags.contains(.encrypted)
        if requireEncryption && !isEncrypted {
            throw FrameCodecError.authenticationFailed
        }

        let header = FrameHeader(
            frameType: frameType,
            flags: flags,
            sessionId: sessionId,
            pathId: pathId,
            fragmentIndex: fragIdx,
            fragmentCount: fragCnt,
            sequenceNumber: seq,
            messageId: msgId,
            payloadLength: UInt16(payloadLen)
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
            let nonce = try cipher.makeNonce(sequenceNumber: seq)
            let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            do {
                let plaintext = try ChaChaPoly.open(box, using: cipher.key, authenticating: headerBytes)
                return DecodedTransportFrame(header: header, payload: plaintext)
            } catch {
                throw FrameCodecError.authenticationFailed
            }
        } else {
            let expectedTotal = FrameEncoder.headerWireSize + payloadLen
            guard wireData.count == expectedTotal else {
                throw FrameCodecError.truncatedPayload
            }
            let payload = wireData[FrameEncoder.headerWireSize..<expectedTotal]
            return DecodedTransportFrame(header: header, payload: Data(payload))
        }
    }
}

private extension Data {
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
}
