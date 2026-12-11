import Foundation

/// Address family for a validated IP packet.
public enum IPPacketFamily: UInt8, Sendable, Equatable {
    case ipv4 = 4
    case ipv6 = 6

    public var protocolNumber: NSNumber {
        switch self {
        case .ipv4: return NSNumber(value: AF_INET)
        case .ipv6: return NSNumber(value: AF_INET6)
        }
    }
}

/// A validated raw IPv4 or IPv6 packet ready for tunnel transport or `packetFlow` injection.
public struct ValidatedIPPacket: Sendable, Equatable {
    public let family: IPPacketFamily
    public let rawData: Data
    public let declaredLength: Int

    public init(family: IPPacketFamily, rawData: Data, declaredLength: Int) {
        self.family = family
        self.rawData = rawData
        self.declaredLength = declaredLength
    }
}

/// Errors emitted when validating raw IP packets.
public enum PacketValidationError: Error, LocalizedError, Equatable, Sendable {
    case emptyPacket
    case unsupportedIPVersion(UInt8)
    case truncatedHeader(expectedMinimum: Int, actual: Int)
    case invalidIPv4IHL(Int)
    case invalidDeclaredLength(declared: Int, actual: Int)
    case oversizedPacket(actual: Int, maximum: Int)

    public var errorDescription: String? {
        switch self {
        case .emptyPacket:
            return "Packet is empty"
        case .unsupportedIPVersion(let version):
            return "Unsupported IP version \(version)"
        case .truncatedHeader(let expectedMinimum, let actual):
            return "Truncated IP header: expected at least \(expectedMinimum) bytes, got \(actual)"
        case .invalidIPv4IHL(let ihlBytes):
            return "Invalid IPv4 header length \(ihlBytes) bytes"
        case .invalidDeclaredLength(let declared, let actual):
            return "Declared IP packet length \(declared) does not match buffer length \(actual)"
        case .oversizedPacket(let actual, let maximum):
            return "Packet size \(actual) exceeds tunnel maximum \(maximum) bytes"
        }
    }
}

/// Privacy-safe counters for packet validation outcomes (never stores payload bytes or addresses).
public struct PacketValidationMetrics: Sendable, Equatable {
    public var acceptedIPv4: UInt64 = 0
    public var acceptedIPv6: UInt64 = 0
    public var rejectedMalformed: UInt64 = 0
    public var rejectedOversized: UInt64 = 0
    public var bytesAccepted: UInt64 = 0

    public init() {}
}

/// Validates IPv4 and IPv6 packet headers and lengths without logging sensitive payload data.
public struct PacketValidator: Sendable {
    public static let defaultMaxPacketBytes = 1280
    public static let ipv4MinHeaderBytes = 20
    public static let ipv6HeaderBytes = 40

    public let maxPacketBytes: Int

    public init(maxPacketBytes: Int = PacketValidator.defaultMaxPacketBytes) {
        self.maxPacketBytes = max(Self.ipv6HeaderBytes, maxPacketBytes)
    }

    public func validate(_ data: Data) throws -> ValidatedIPPacket {
        guard !data.isEmpty else {
            throw PacketValidationError.emptyPacket
        }
        guard data.count <= maxPacketBytes else {
            throw PacketValidationError.oversizedPacket(actual: data.count, maximum: maxPacketBytes)
        }

        let start = data.startIndex
        let version = (data[start] & 0xF0) >> 4

        switch version {
        case 4:
            guard data.count >= Self.ipv4MinHeaderBytes else {
                throw PacketValidationError.truncatedHeader(
                    expectedMinimum: Self.ipv4MinHeaderBytes,
                    actual: data.count
                )
            }
            let ihlBytes = Int(data[start] & 0x0F) * 4
            guard ihlBytes >= Self.ipv4MinHeaderBytes, ihlBytes <= data.count else {
                throw PacketValidationError.invalidIPv4IHL(ihlBytes)
            }
            let totalLength = (Int(data[start + 2]) << 8) | Int(data[start + 3])
            guard totalLength >= ihlBytes, totalLength == data.count else {
                throw PacketValidationError.invalidDeclaredLength(declared: totalLength, actual: data.count)
            }
            return ValidatedIPPacket(family: .ipv4, rawData: data, declaredLength: totalLength)

        case 6:
            guard data.count >= Self.ipv6HeaderBytes else {
                throw PacketValidationError.truncatedHeader(
                    expectedMinimum: Self.ipv6HeaderBytes,
                    actual: data.count
                )
            }
            let payloadLength = (Int(data[start + 4]) << 8) | Int(data[start + 5])
            let totalLength = Self.ipv6HeaderBytes + payloadLength
            guard totalLength == data.count else {
                throw PacketValidationError.invalidDeclaredLength(declared: totalLength, actual: data.count)
            }
            return ValidatedIPPacket(family: .ipv6, rawData: data, declaredLength: totalLength)

        default:
            throw PacketValidationError.unsupportedIPVersion(version)
        }
    }
}
