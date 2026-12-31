import Foundation
import Darwin

/// Errors raised when validating or enforcing session-bound inner tunnel addresses.
public enum TunnelAddressConfigError: Error, LocalizedError, Equatable, Sendable {
    case invalidSessionId
    case missingAddresses
    case invalidIPv4Address(String)
    case invalidIPv6Address(String)
    case invalidPrefixLength(expected: Int, actual: Int)
    case disallowedAddressRange(String)
    case sessionMismatch(expected: UInt64, actual: UInt64)
    case noActiveAddressAssignment
    case unauthorizedSourceAddress(family: IPPacketFamily)
    case unauthorizedDestinationAddress(family: IPPacketFamily)

    public var errorDescription: String? {
        switch self {
        case .invalidSessionId:
            return "Inner address assignment requires a non-zero authenticated session ID"
        case .missingAddresses:
            return "Inner address assignment requires at least one validated IPv4 or IPv6 address"
        case .invalidIPv4Address(let value):
            return "Invalid IPv4 tunnel address: \(value)"
        case .invalidIPv6Address(let value):
            return "Invalid IPv6 tunnel address: \(value)"
        case .invalidPrefixLength(let expected, let actual):
            return "Tunnel address prefix length must be /\(expected), got /\(actual)"
        case .disallowedAddressRange(let reason):
            return "Disallowed tunnel address range: \(reason)"
        case .sessionMismatch(let expected, let actual):
            return "Inner address assignment belongs to session \(actual), expected \(expected)"
        case .noActiveAddressAssignment:
            return "No active authenticated inner address assignment"
        case .unauthorizedSourceAddress(let family):
            return "Rejected outbound \(family) packet with unauthorized inner source address"
        case .unauthorizedDestinationAddress(let family):
            return "Rejected inbound \(family) packet with unauthorized inner destination address"
        }
    }
}

/// Validated per-session inner IPv4 (/32) and IPv6 (/128) address identity.
public struct InnerAddressAssignment: Sendable, Equatable {
    public let sessionId: UInt64
    public let ipv4Address: String?
    public let ipv4PrefixLength: Int
    public let ipv4Bytes: Data?
    public let ipv6Address: String?
    public let ipv6PrefixLength: Int
    public let ipv6Bytes: Data?

    public init(
        sessionId: UInt64,
        ipv4Address: String? = nil,
        ipv4PrefixLength: Int = 32,
        ipv6Address: String? = nil,
        ipv6PrefixLength: Int = 128
    ) throws {
        guard sessionId != 0 else {
            throw TunnelAddressConfigError.invalidSessionId
        }
        guard ipv4Address != nil || ipv6Address != nil else {
            throw TunnelAddressConfigError.missingAddresses
        }

        if let ipv4Address {
            guard ipv4PrefixLength == 32 else {
                throw TunnelAddressConfigError.invalidPrefixLength(expected: 32, actual: ipv4PrefixLength)
            }
            self.ipv4Bytes = try Self.validateIPv4(ipv4Address)
            self.ipv4Address = ipv4Address
        } else {
            self.ipv4Bytes = nil
            self.ipv4Address = nil
        }

        if let ipv6Address {
            guard ipv6PrefixLength == 128 else {
                throw TunnelAddressConfigError.invalidPrefixLength(expected: 128, actual: ipv6PrefixLength)
            }
            self.ipv6Bytes = try Self.validateIPv6(ipv6Address)
            self.ipv6Address = ipv6Address
        } else {
            self.ipv6Bytes = nil
            self.ipv6Address = nil
        }

        self.sessionId = sessionId
        self.ipv4PrefixLength = ipv4PrefixLength
        self.ipv6PrefixLength = ipv6PrefixLength
    }

    /// Explicit test configuration matching `Relay/multiflow-relay/LOCALHOST_LAB.md`.
    public static func localhostLab(sessionId: UInt64) throws -> InnerAddressAssignment {
        try InnerAddressAssignment(
            sessionId: sessionId,
            ipv4Address: "10.77.0.2",
            ipv4PrefixLength: 32,
            ipv6Address: "fd77::2",
            ipv6PrefixLength: 128
        )
    }

    /// Validates that an outbound C2R packet's source IP matches this session's assigned identity.
    public func validateOutboundSource(of packet: ValidatedIPPacket) throws {
        switch packet.family {
        case .ipv4:
            guard packet.rawData.count >= PacketValidator.ipv4MinHeaderBytes,
                  let expected = ipv4Bytes else {
                throw TunnelAddressConfigError.unauthorizedSourceAddress(family: .ipv4)
            }
            let sourceSlice = packet.rawData[12..<16]
            guard sourceSlice.elementsEqual(expected) else {
                throw TunnelAddressConfigError.unauthorizedSourceAddress(family: .ipv4)
            }
        case .ipv6:
            guard packet.rawData.count >= PacketValidator.ipv6HeaderBytes,
                  let expected = ipv6Bytes else {
                throw TunnelAddressConfigError.unauthorizedSourceAddress(family: .ipv6)
            }
            let sourceSlice = packet.rawData[8..<24]
            guard sourceSlice.elementsEqual(expected) else {
                throw TunnelAddressConfigError.unauthorizedSourceAddress(family: .ipv6)
            }
        }
    }

    /// Validates that an inbound R2C packet's destination IP matches this session's assigned identity.
    public func validateInboundDestination(of packet: ValidatedIPPacket) throws {
        switch packet.family {
        case .ipv4:
            guard packet.rawData.count >= PacketValidator.ipv4MinHeaderBytes,
                  let expected = ipv4Bytes else {
                throw TunnelAddressConfigError.unauthorizedDestinationAddress(family: .ipv4)
            }
            let destSlice = packet.rawData[16..<20]
            guard destSlice.elementsEqual(expected) else {
                throw TunnelAddressConfigError.unauthorizedDestinationAddress(family: .ipv4)
            }
        case .ipv6:
            guard packet.rawData.count >= PacketValidator.ipv6HeaderBytes,
                  let expected = ipv6Bytes else {
                throw TunnelAddressConfigError.unauthorizedDestinationAddress(family: .ipv6)
            }
            let destSlice = packet.rawData[24..<40]
            guard destSlice.elementsEqual(expected) else {
                throw TunnelAddressConfigError.unauthorizedDestinationAddress(family: .ipv6)
            }
        }
    }

    public static func validateIPv4(_ address: String) throws -> Data {
        var addr = in_addr()
        let ok = address.withCString { inet_pton(AF_INET, $0, &addr) }
        guard ok == 1 else {
            throw TunnelAddressConfigError.invalidIPv4Address(address)
        }
        let hostOrder = UInt32(bigEndian: addr.s_addr)
        let firstOctet = UInt8((hostOrder >> 24) & 0xFF)
        let secondOctet = UInt8((hostOrder >> 16) & 0xFF)

        if hostOrder == 0 || hostOrder == 0xFFFF_FFFF {
            throw TunnelAddressConfigError.disallowedAddressRange("Unspecified or broadcast IPv4")
        }
        if firstOctet == 127 {
            throw TunnelAddressConfigError.disallowedAddressRange("Loopback IPv4")
        }
        if firstOctet == 169 && secondOctet == 254 {
            throw TunnelAddressConfigError.disallowedAddressRange("Link-local IPv4")
        }
        if firstOctet >= 224 {
            throw TunnelAddressConfigError.disallowedAddressRange("Multicast or reserved IPv4")
        }

        return withUnsafeBytes(of: &addr) { Data($0) }
    }

    public static func validateIPv6(_ address: String) throws -> Data {
        var addr = in6_addr()
        let ok = address.withCString { inet_pton(AF_INET6, $0, &addr) }
        guard ok == 1 else {
            throw TunnelAddressConfigError.invalidIPv6Address(address)
        }
        let bytes = withUnsafeBytes(of: &addr) { Data($0) }
        if bytes.allSatisfy({ $0 == 0 }) {
            throw TunnelAddressConfigError.disallowedAddressRange("Unspecified IPv6")
        }
        if bytes.dropLast().allSatisfy({ $0 == 0 }) && bytes.last == 1 {
            throw TunnelAddressConfigError.disallowedAddressRange("Loopback IPv6")
        }
        if bytes[0] == 0xFF {
            throw TunnelAddressConfigError.disallowedAddressRange("Multicast IPv6")
        }
        if bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80 {
            throw TunnelAddressConfigError.disallowedAddressRange("Link-local IPv6")
        }
        return bytes
    }
}

/// Manages the active session's inner address ownership, failing closed on disconnect or revocation.
public final class TunnelAddressStateStore: @unchecked Sendable {
    private let lock = NSLock()
    private var currentAssignment: InnerAddressAssignment?

    public init() {}

    public func assign(_ assignment: InnerAddressAssignment, activeSessionId: UInt64? = nil) throws {
        if let activeSessionId, activeSessionId != assignment.sessionId {
            throw TunnelAddressConfigError.sessionMismatch(expected: activeSessionId, actual: assignment.sessionId)
        }
        lock.withLock {
            currentAssignment = assignment
        }
    }

    public func activeAssignment(forSessionId sessionId: UInt64? = nil) -> InnerAddressAssignment? {
        lock.withLock {
            guard let current = currentAssignment else { return nil }
            if let sessionId, current.sessionId != sessionId {
                return nil
            }
            return current
        }
    }

    public func revoke(sessionId: UInt64) {
        lock.withLock {
            if currentAssignment?.sessionId == sessionId {
                currentAssignment = nil
            }
        }
    }

    public func clear() {
        lock.withLock {
            currentAssignment = nil
        }
    }
}
