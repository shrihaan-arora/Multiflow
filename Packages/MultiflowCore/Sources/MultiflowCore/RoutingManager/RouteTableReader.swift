import Foundation
import Darwin

/// Errors emitted while reading the system routing table.
public enum RouteTableError: Error, LocalizedError, Equatable {
    case sysctlFailed(errno: Int32, family: RouteAddressFamily)

    public var errorDescription: String? {
        switch self {
        case .sysctlFailed(let code, let family):
            return "Failed to read kernel routing table for \(family.rawValue) (errno \(code): \(String(cString: strerror(code))))"
        }
    }
}

/// Abstraction for reading kernel routing entries (enables deterministic mock tests).
public protocol RouteTableReader: Sendable {
    func readRoutes() async throws -> [RouteEntry]
}

/// Pure parser for binary `rt_msghdr` buffers returned by `sysctl` (`CTL_NET`, `PF_ROUTE`, `NET_RT_DUMP`).
public enum RouteMessageParser {
    private static let sockAddrAlign = MemoryLayout<UInt32>.size

    /// Parses a raw buffer containing concatenated `rt_msghdr` routing messages.
    public static func parse(
        buffer: Data,
        family: RouteAddressFamily,
        interfaceNameResolver: (UInt16) -> String
    ) -> [RouteEntry] {
        var entries: [RouteEntry] = []
        let headerSize = MemoryLayout<rt_msghdr>.size

        buffer.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var offset = 0

            while offset + headerSize <= rawBuffer.count {
                let msgPtr = base.advanced(by: offset).assumingMemoryBound(to: rt_msghdr.self)
                let msg = msgPtr.pointee
                let msgLen = Int(msg.rtm_msglen)

                guard msgLen >= headerSize, offset + msgLen <= rawBuffer.count else {
                    break
                }

                defer { offset += msgLen }

                // Inspect only actual routing entries (`RTM_GET` / `RTM_ADD` dumped via NET_RT_DUMP).
                guard msg.rtm_version == RTM_VERSION else { continue }

                var cursor = offset + headerSize
                let msgEnd = offset + msgLen

                var dstAddress: String?
                var gatewayAddress: String?
                var netmaskAddress: String?

                for index in 0..<RTAX_MAX {
                    let bit = Int32(1 << index)
                    guard (msg.rtm_addrs & bit) != 0 else { continue }
                    guard cursor + MemoryLayout<sockaddr>.size <= msgEnd else { break }

                    let saPtr = base.advanced(by: cursor).assumingMemoryBound(to: sockaddr.self)
                    let saLen = Int(saPtr.pointee.sa_len)
                    let steppedSize = alignedSockAddrSize(saLen)

                    if index == RTAX_DST {
                        dstAddress = formatSockAddr(saPtr, maxBytes: msgEnd - cursor, isNetmask: false, family: family)
                    } else if index == RTAX_GATEWAY {
                        gatewayAddress = formatSockAddr(saPtr, maxBytes: msgEnd - cursor, isNetmask: false, family: family)
                    } else if index == RTAX_NETMASK {
                        netmaskAddress = formatSockAddr(saPtr, maxBytes: msgEnd - cursor, isNetmask: true, family: family)
                    }

                    guard cursor + steppedSize <= msgEnd else { break }
                    cursor += steppedSize
                }

                guard let destination = dstAddress else { continue }
                let netmask = netmaskAddress ?? ""
                let isDefault = isDefaultDestination(destination, netmask: netmask, family: family)
                let isScoped = (msg.rtm_flags & Int32(RTF_IFSCOPE)) != 0
                let isGateway = (msg.rtm_flags & Int32(RTF_GATEWAY)) != 0
                let isUp = (msg.rtm_flags & Int32(RTF_UP)) != 0
                let ifaceIndex = msg.rtm_index
                let ifaceName = interfaceNameResolver(ifaceIndex)

                entries.append(
                    RouteEntry(
                        family: family,
                        destination: destination,
                        netmask: netmask,
                        gateway: isGateway ? gatewayAddress : nil,
                        interfaceIndex: ifaceIndex,
                        interfaceName: ifaceName,
                        flags: msg.rtm_flags,
                        isDefaultRoute: isDefault,
                        isScoped: isScoped,
                        isGatewayRoute: isGateway,
                        isUp: isUp
                    )
                )
            }
        }

        return entries
    }

    private static func alignedSockAddrSize(_ saLen: Int) -> Int {
        if saLen <= 0 {
            return sockAddrAlign
        }
        return (saLen + sockAddrAlign - 1) & ~(sockAddrAlign - 1)
    }

    private static func isDefaultDestination(_ destination: String, netmask: String, family: RouteAddressFamily) -> Bool {
        switch family {
        case .ipv4:
            return destination == "0.0.0.0" && (netmask.isEmpty || netmask == "0.0.0.0")
        case .ipv6:
            return (destination == "::" || destination == "0:0:0:0:0:0:0:0") &&
                (netmask.isEmpty || netmask == "::" || netmask == "0:0:0:0:0:0:0:0")
        }
    }

    private static func formatSockAddr(
        _ sa: UnsafePointer<sockaddr>,
        maxBytes: Int,
        isNetmask: Bool,
        family: RouteAddressFamily
    ) -> String? {
        let saLen = Int(sa.pointee.sa_len)
        if saLen == 0 {
            return isNetmask ? (family == .ipv4 ? "0.0.0.0" : "::") : nil
        }

        let saFamily = Int32(sa.pointee.sa_family)
        // Netmask sockaddrs in XNU often omit or truncate trailing zero bytes and sometimes leave sa_family == 0.
        let effectiveFamily = (isNetmask && saFamily == 0) ? (family == .ipv4 ? AF_INET : AF_INET6) : saFamily

        if effectiveFamily == AF_INET {
            var addr = in_addr()
            let addrOffset = MemoryLayout<sockaddr_in>.offset(of: \sockaddr_in.sin_addr) ?? 4
            if saLen > addrOffset {
                let copyCount = min(max(0, saLen - addrOffset), MemoryLayout<in_addr>.size, max(0, maxBytes - addrOffset))
                if copyCount > 0 {
                    withUnsafeMutableBytes(of: &addr) { dstBytes in
                        let srcBytes = UnsafeRawBufferPointer(start: UnsafeRawPointer(sa).advanced(by: addrOffset), count: copyCount)
                        dstBytes.copyMemory(from: srcBytes)
                    }
                }
            }
            var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &addr, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil else {
                return nil
            }
            return String(decoding: buffer.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }, as: UTF8.self)
        }

        if effectiveFamily == AF_INET6 {
            var addr = in6_addr()
            let addrOffset = MemoryLayout<sockaddr_in6>.offset(of: \sockaddr_in6.sin6_addr) ?? 8
            if saLen > addrOffset {
                let copyCount = min(max(0, saLen - addrOffset), MemoryLayout<in6_addr>.size, max(0, maxBytes - addrOffset))
                if copyCount > 0 {
                    withUnsafeMutableBytes(of: &addr) { dstBytes in
                        let srcBytes = UnsafeRawBufferPointer(start: UnsafeRawPointer(sa).advanced(by: addrOffset), count: copyCount)
                        dstBytes.copyMemory(from: srcBytes)
                    }
                }
            }
            var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &addr, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil else {
                return nil
            }
            return String(decoding: buffer.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }, as: UTF8.self)
        }

        if effectiveFamily == AF_LINK, saLen >= MemoryLayout<sockaddr_dl>.size {
            let sdl = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_dl.self).pointee
            if sdl.sdl_nlen > 0 {
                let nameStart = UnsafeRawPointer(sa).advanced(by: MemoryLayout<sockaddr_dl>.offset(of: \sockaddr_dl.sdl_data) ?? 8)
                let count = min(Int(sdl.sdl_nlen), max(0, maxBytes - 8))
                let bytes = UnsafeRawBufferPointer(start: nameStart, count: count)
                return "link#\(sdl.sdl_index):\(String(decoding: bytes, as: UTF8.self))"
            }
            return "link#\(sdl.sdl_index)"
        }

        return nil
    }
}

/// Live read-only routing table reader backed by Darwin `sysctl` (`NET_RT_DUMP`).
public struct SysctlRouteTableReader: RouteTableReader {
    public init() {}

    public func readRoutes() async throws -> [RouteEntry] {
        let ipv4 = try dumpRoutes(for: .ipv4)
        let ipv6 = try dumpRoutes(for: .ipv6)
        return ipv4 + ipv6
    }

    private func dumpRoutes(for family: RouteAddressFamily) throws -> [RouteEntry] {
        let af: Int32 = (family == .ipv4) ? AF_INET : AF_INET6
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, af, NET_RT_DUMP, 0]
        var length: size_t = 0

        if sysctl(&mib, UInt32(mib.count), nil, &length, nil, 0) != 0 {
            throw RouteTableError.sysctlFailed(errno: errno, family: family)
        }

        guard length > 0 else { return [] }

        var buffer = Data(count: length)
        let status: Int32 = buffer.withUnsafeMutableBytes { ptr in
            sysctl(&mib, UInt32(mib.count), ptr.baseAddress, &length, nil, 0)
        }
        if status != 0 {
            throw RouteTableError.sysctlFailed(errno: errno, family: family)
        }

        if length < buffer.count {
            buffer = buffer.prefix(length)
        }

        return RouteMessageParser.parse(buffer: buffer, family: family) { index in
            Self.interfaceName(for: index)
        }
    }

    private static func interfaceName(for index: UInt16) -> String {
        guard index > 0 else { return "unknown" }
        var nameBuf = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
        guard if_indextoname(UInt32(index), &nameBuf) != nil else {
            return "if#\(index)"
        }
        return String(decoding: nameBuf.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}
