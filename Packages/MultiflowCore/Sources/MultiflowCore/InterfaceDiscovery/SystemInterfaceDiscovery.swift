import Foundation
import Darwin
import Network
import SystemConfiguration
import CoreWLAN
import IOKit

/// Live macOS `InterfaceDataSource` combining:
/// - `Network.framework` (`NWPathMonitor`, `NWInterface`, gateway endpoints)
/// - `SystemConfiguration` (`SCNetworkInterfaceCopyAll`, `SCDynamicStore`)
/// - Darwin `getifaddrs()` and `<net/if_mib.h>` (`IFMIB_IFDATA`)
/// - `CoreWLAN` (`CWWiFiClient`)
/// - `IOKit` (`IOBSDNameMatching`) for Apple USB tethering detection
public final class SystemInterfaceDiscovery: InterfaceDataSource, @unchecked Sendable {
    private struct PathSnapshot: Sendable {
        var hintsByBSD: [String: PathInterfaceHint] = [:]
        var expensiveBSDs: Set<String> = []
        var constrainedBSDs: Set<String> = []
        var gatewaysByBSD: [String: (ipv4: String?, ipv6: String?)] = [:]
    }

    private let monitorQueue = DispatchQueue(label: "com.multiflow.pathmonitor", qos: .utility)
    private let lock = NSLock()
    private var latestPathSnapshot = PathSnapshot()
    private var pathMonitor: NWPathMonitor?
    private var continuations: [UUID: AsyncStream<Void>.Continuation] = [:]

    public init() {
        startMonitor()
    }

    deinit {
        pathMonitor?.cancel()
    }

    private func startMonitor() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let updated = Self.extractPathSnapshot(from: path)
            self.lock.lock()
            self.latestPathSnapshot = updated
            let activeContinuations = Array(self.continuations.values)
            self.lock.unlock()

            for cont in activeContinuations {
                cont.yield(())
            }
        }
        monitor.start(queue: monitorQueue)

        lock.lock()
        self.pathMonitor = monitor
        self.latestPathSnapshot = Self.extractPathSnapshot(from: monitor.currentPath)
        lock.unlock()
    }

    public func watchPathChanges() -> AsyncStream<Void> {
        let id = UUID()
        return AsyncStream { continuation in
            self.lock.lock()
            self.continuations[id] = continuation
            self.lock.unlock()

            continuation.onTermination = { [weak self] _ in
                guard let self else { return }
                self.lock.lock()
                self.continuations.removeValue(forKey: id)
                self.lock.unlock()
            }
        }
    }

    public func fetchRawInterfaces() async -> [RawInterfaceData] {
        // Run blocking C/SystemConfiguration calls off the cooperative main executor.
        await Task.detached(priority: .utility) { [weak self] () -> [RawInterfaceData] in
            guard let self else { return [] }
            return self.collectAllRawInterfaces()
        }.value
    }

    private func collectAllRawInterfaces() -> [RawInterfaceData] {
        lock.lock()
        let pathSnapshot = latestPathSnapshot
        lock.unlock()

        let scInterfaces = Self.readSCNetworkInterfaces()
        let dynamicConfig = Self.readDynamicStoreMetadata()
        let ifaddrsData = Self.readGetIfAddrs()
        let mibData = Self.readInterfaceMIBs()
        let wifiClient = CWWiFiClient.shared()

        // Collect union of all known BSD interface names across OS subsystems.
        var allBSDNames = Set(ifaddrsData.keys)
        allBSDNames.formUnion(scInterfaces.keys)
        allBSDNames.formUnion(pathSnapshot.hintsByBSD.keys)

        var results: [RawInterfaceData] = []
        for bsdName in allBSDNames.sorted() {
            let addrInfo = ifaddrsData[bsdName]
            let scMeta = scInterfaces[bsdName]
            let dynMeta = dynamicConfig.byInterface[bsdName]
            let pathGateways = pathSnapshot.gatewaysByBSD[bsdName]
            let mib = mibData[bsdName]

            let index = addrInfo?.index ?? UInt32(if_nametoindex(bsdName))
            guard index != 0 else { continue } // Ignore remembered services after unplug.
            let isWifiCandidate = (scMeta?.type == (kSCNetworkInterfaceTypeIEEE80211 as String)) ||
                (pathSnapshot.hintsByBSD[bsdName] == .wifi)

            var wifiDetails: WiFiLinkDetails?
            if isWifiCandidate, let cwIface = wifiClient.interface(withName: bsdName) {
                let tx = cwIface.transmitRate()
                let rssi = cwIface.rssiValue()
                wifiDetails = WiFiLinkDetails(
                    ssid: cwIface.ssid(),
                    transmitRateMbps: tx > 0 ? tx : nil,
                    rssiDbm: rssi != 0 ? rssi : nil
                )
            }

            let isEthernetCandidate = (scMeta?.type == (kSCNetworkInterfaceTypeEthernet as String)) ||
                (pathSnapshot.hintsByBSD[bsdName] == .wiredEthernet)
            let isAppleUSB = isEthernetCandidate ? Self.checkIOKitAppleUSB(bsdName: bsdName) : false

            let ipv4Gw = dynMeta?.ipv4Router ?? pathGateways?.ipv4
            let ipv6Gw = dynMeta?.ipv6Router ?? pathGateways?.ipv6
            let dns = dynMeta?.dnsServers ?? dynamicConfig.globalDNSServers

            let baudRate: UInt64? = {
                if let b = mib?.baudRate, b > 0 { return b }
                if let txMbps = wifiDetails?.transmitRateMbps, txMbps > 0 {
                    return UInt64(txMbps * 1_000_000)
                }
                return nil
            }()

            results.append(
                RawInterfaceData(
                    bsdName: bsdName,
                    index: index,
                    localizedDisplayName: scMeta?.localizedName,
                    scInterfaceType: scMeta?.type,
                    hardwareAddress: addrInfo?.macAddress ?? scMeta?.macAddress,
                    isUp: addrInfo?.isUp ?? false,
                    isRunning: dynamicConfig.linkActive[bsdName] ?? addrInfo?.isRunning ?? false,
                    isLoopback: addrInfo?.isLoopback ?? false,
                    isPointToPoint: addrInfo?.isPointToPoint ?? false,
                    isAppleUSBDevice: isAppleUSB,
                    pathHint: pathSnapshot.hintsByBSD[bsdName],
                    isExpensive: pathSnapshot.expensiveBSDs.contains(bsdName),
                    isConstrained: pathSnapshot.constrainedBSDs.contains(bsdName),
                    addresses: addrInfo?.addresses ?? [],
                    ipv4Gateway: ipv4Gw,
                    ipv6Gateway: ipv6Gw,
                    dnsServers: dns,
                    nominalSpeedBitsPerSecond: baudRate,
                    mtu: mib?.mtu,
                    wifiDetails: wifiDetails
                )
            )
        }

        return results
    }

    // MARK: - NWPath Extraction

    private static func extractPathSnapshot(from path: NWPath) -> PathSnapshot {
        var snap = PathSnapshot()
        for iface in path.availableInterfaces {
            let hint: PathInterfaceHint
            switch iface.type {
            case .wifi: hint = .wifi
            case .wiredEthernet: hint = .wiredEthernet
            case .cellular: hint = .cellular
            case .loopback: hint = .loopback
            case .other: hint = .other
            @unknown default: hint = .other
            }
            snap.hintsByBSD[iface.name] = hint
            if path.isExpensive && path.usesInterfaceType(iface.type) {
                snap.expensiveBSDs.insert(iface.name)
            }
            if path.isConstrained && path.usesInterfaceType(iface.type) {
                snap.constrainedBSDs.insert(iface.name)
            }
        }

        // Capture gateway hints reported by NWPath when associated with an interface.
        var gwV4: String?
        var gwV6: String?
        for endpoint in path.gateways {
            if case .hostPort(let host, _) = endpoint {
                switch host {
                case .ipv4(let addr):
                    gwV4 = gwV4 ?? "\(addr)"
                case .ipv6(let addr):
                    gwV6 = gwV6 ?? "\(addr)"
                default:
                    break
                }
            }
        }
        if let primaryIface = path.availableInterfaces.first {
            snap.gatewaysByBSD[primaryIface.name] = (gwV4, gwV6)
        }

        return snap
    }

    // MARK: - SystemConfiguration Interface Metadata

    private struct SCInterfaceMeta {
        let type: String?
        let localizedName: String?
        let macAddress: String?
    }

    private static func readSCNetworkInterfaces() -> [String: SCInterfaceMeta] {
        guard let list = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] else {
            return [:]
        }
        var map: [String: SCInterfaceMeta] = [:]
        for iface in list {
            guard let bsd = SCNetworkInterfaceGetBSDName(iface) as String? else { continue }
            let type = SCNetworkInterfaceGetInterfaceType(iface) as String?
            let name = SCNetworkInterfaceGetLocalizedDisplayName(iface) as String?
            let mac = SCNetworkInterfaceGetHardwareAddressString(iface) as String?
            map[bsd] = SCInterfaceMeta(type: type, localizedName: name, macAddress: mac)
        }
        return map
    }

    // MARK: - SCDynamicStore (Per-Interface Gateways & DNS)

    private struct DynamicInterfaceConfig {
        var ipv4Router: String?
        var ipv6Router: String?
        var dnsServers: [String] = []
    }

    private struct DynamicStoreMetadata {
        var byInterface: [String: DynamicInterfaceConfig] = [:]
        var linkActive: [String: Bool] = [:]
        var globalDNSServers: [String] = []
    }

    private static func readDynamicStoreMetadata() -> DynamicStoreMetadata {
        var meta = DynamicStoreMetadata()
        guard let store = SCDynamicStoreCreate(nil, "com.multiflow.discovery" as CFString, nil, nil) else {
            return meta
        }

        if let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Interface/[^/]+/Link" as CFString) as? [String] {
            for key in keys {
                let parts = key.split(separator: "/")
                if parts.count == 5, let link = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
                   let active = link["Active"] as? Bool {
                    meta.linkActive[String(parts[3])] = active
                }
            }
        }

        // Global DNS fallback
        if let globalDNS = SCDynamicStoreCopyValue(store, "State:/Network/Global/DNS" as CFString) as? [String: Any],
           let servers = globalDNS[kSCPropNetDNSServerAddresses as String] as? [String] {
            meta.globalDNSServers = servers
        }

        // Service-level configs link InterfaceName -> Router + DNS Servers
        if let serviceKeys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/[^/]+/IPv4" as CFString) as? [String] {
            for key in serviceKeys {
                let parts = key.split(separator: "/")
                guard parts.count >= 4 else { continue }
                let serviceId = String(parts[3])

                let ipv4Dict = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any]
                let ifaceName = ipv4Dict?["InterfaceName"] as? String
                let routerV4 = ipv4Dict?[kSCPropNetIPv4Router as String] as? String

                if let bsd = ifaceName {
                    var cfg = meta.byInterface[bsd] ?? DynamicInterfaceConfig()
                    if let r = routerV4 { cfg.ipv4Router = r }

                    if let dnsDict = SCDynamicStoreCopyValue(store, "State:/Network/Service/\(serviceId)/DNS" as CFString) as? [String: Any],
                       let dnsList = dnsDict[kSCPropNetDNSServerAddresses as String] as? [String] {
                        cfg.dnsServers = dnsList
                    }

                    if let ipv6Dict = SCDynamicStoreCopyValue(store, "State:/Network/Service/\(serviceId)/IPv6" as CFString) as? [String: Any],
                       let r6 = ipv6Dict[kSCPropNetIPv6Router as String] as? String {
                        cfg.ipv6Router = r6
                    }
                    meta.byInterface[bsd] = cfg
                }
            }
        }

        return meta
    }

    // MARK: - Darwin getifaddrs()

    private struct IfAddrsAggregate {
        var index: UInt32 = 0
        var isUp: Bool = false
        var isRunning: Bool = false
        var isLoopback: Bool = false
        var isPointToPoint: Bool = false
        var macAddress: String?
        var addresses: [IPAddressInfo] = []
    }

    private static func readGetIfAddrs() -> [String: IfAddrsAggregate] {
        var firstPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&firstPtr) == 0, let head = firstPtr else {
            return [:]
        }
        defer { freeifaddrs(head) }

        var map: [String: IfAddrsAggregate] = [:]
        var cursor: UnsafeMutablePointer<ifaddrs>? = head

        while let current = cursor {
            let entry = current.pointee
            let bsd = String(cString: entry.ifa_name)
            var agg = map[bsd] ?? IfAddrsAggregate()

            let flags = Int32(entry.ifa_flags)
            agg.isUp = (flags & IFF_UP) != 0
            agg.isRunning = (flags & IFF_RUNNING) != 0
            agg.isLoopback = (flags & IFF_LOOPBACK) != 0
            agg.isPointToPoint = (flags & IFF_POINTOPOINT) != 0

            if let sa = entry.ifa_addr {
                let family = Int32(sa.pointee.sa_family)
                if family == AF_LINK {
                    let sdl = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_dl.self).pointee
                    agg.index = UInt32(sdl.sdl_index)
                    if sdl.sdl_alen == 6 {
                        let dataOffset = (MemoryLayout<sockaddr_dl>.offset(of: \sockaddr_dl.sdl_data) ?? 8) + Int(sdl.sdl_nlen)
                        let macBytes = UnsafeRawBufferPointer(start: UnsafeRawPointer(sa).advanced(by: dataOffset), count: 6)
                        agg.macAddress = macBytes.map { String(format: "%02x", $0) }.joined(separator: ":")
                    }
                } else if family == AF_INET {
                    if let addrStr = numericHostString(sa) {
                        let netmaskStr = entry.ifa_netmask.flatMap { numericHostString($0) }
                        let prefix = netmaskStr.flatMap { ipv4PrefixLength($0) }
                        let isLinkLocal = addrStr.hasPrefix("169.254.")
                        agg.addresses.append(
                            IPAddressInfo(
                                address: addrStr,
                                netmask: netmaskStr,
                                prefixLength: prefix,
                                family: .ipv4,
                                isLinkLocal: isLinkLocal
                            )
                        )
                    }
                } else if family == AF_INET6 {
                    if let addrStr = numericHostString(sa) {
                        let cleanAddr = addrStr.split(separator: "%").first.map(String.init) ?? addrStr
                        let netmaskStr = entry.ifa_netmask.flatMap { numericHostString($0) }
                        let prefix = entry.ifa_netmask.flatMap { ipv6PrefixLength($0) }
                        let isLinkLocal = cleanAddr.lowercased().hasPrefix("fe80:")
                        agg.addresses.append(
                            IPAddressInfo(
                                address: cleanAddr,
                                netmask: netmaskStr,
                                prefixLength: prefix,
                                family: .ipv6,
                                isLinkLocal: isLinkLocal
                            )
                        )
                    }
                }
            }

            if agg.index == 0 {
                agg.index = UInt32(if_nametoindex(bsd))
            }
            map[bsd] = agg
            cursor = entry.ifa_next
        }

        return map
    }

    private static func numericHostString(_ sa: UnsafePointer<sockaddr>) -> String? {
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let res = getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST)
        guard res == 0 else { return nil }
        return String(decoding: host.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    private static func ipv4PrefixLength(_ mask: String) -> Int? {
        var addr = in_addr()
        guard inet_pton(AF_INET, mask, &addr) == 1 else { return nil }
        return UInt32(bigEndian: addr.s_addr).nonzeroBitCount
    }

    private static func ipv6PrefixLength(_ sa: UnsafePointer<sockaddr>) -> Int? {
        guard Int32(sa.pointee.sa_family) == AF_INET6 else { return nil }
        let sin6 = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in6.self).pointee
        return withUnsafeBytes(of: sin6.sin6_addr) { raw in
            raw.reduce(0) { $0 + $1.nonzeroBitCount }
        }
    }

    // MARK: - Darwin <net/if_mib.h> (MTU & Nominal Speed)

    private struct InterfaceMIBStats {
        let mtu: Int
        let baudRate: UInt64
    }

    private static func readInterfaceMIBs() -> [String: InterfaceMIBStats] {
        var countMIB: [Int32] = [CTL_NET, PF_LINK, NETLINK_GENERIC, IFMIB_SYSTEM, IFMIB_IFCOUNT]
        var ifCount: Int32 = 0
        var countSize = MemoryLayout<Int32>.size
        guard sysctl(&countMIB, UInt32(countMIB.count), &ifCount, &countSize, nil, 0) == 0, ifCount > 0 else {
            return [:]
        }

        var map: [String: InterfaceMIBStats] = [:]
        var dataSize = MemoryLayout<ifmibdata>.size

        for row in 1...ifCount {
            var mib: [Int32] = [CTL_NET, PF_LINK, NETLINK_GENERIC, IFMIB_IFDATA, row, IFDATA_GENERAL]
            var ifmib = ifmibdata()
            if sysctl(&mib, UInt32(mib.count), &ifmib, &dataSize, nil, 0) == 0 {
                let name = withUnsafeBytes(of: ifmib.ifmd_name) { bytes in
                    let truncated = bytes.prefix(while: { $0 != 0 })
                    return String(decoding: truncated, as: UTF8.self)
                }
                if !name.isEmpty {
                    map[name] = InterfaceMIBStats(
                        mtu: Int(ifmib.ifmd_data.ifi_mtu),
                        baudRate: ifmib.ifmd_data.ifi_baudrate
                    )
                }
            }
        }
        return map
    }

    // MARK: - IOKit Apple USB Tethering Inspection

    private static func checkIOKitAppleUSB(bsdName: String) -> Bool {
        guard let matching = IOBSDNameMatching(kIOMainPortDefault, 0, bsdName) else {
            return false
        }
        let service = IOServiceGetMatchingService(kIOMainPortDefault, matching)
        guard service != IO_OBJECT_NULL else { return false }
        defer { IOObjectRelease(service) }

        let options = IOOptionBits(kIORegistryIterateRecursively | kIORegistryIterateParents)

        if let productProp = IORegistryEntrySearchCFProperty(
            service,
            kIOServicePlane,
            "USB Product Name" as CFString,
            kCFAllocatorDefault,
            options
        ) as? String {
            let lower = productProp.lowercased()
            if lower.contains("iphone") || lower.contains("ipad") {
                return true
            }
        }

        // Apple USB Vendor ID = 0x05AC (1452) combined with CDC/NCM interface name check
        if let vendorProp = IORegistryEntrySearchCFProperty(
            service,
            kIOServicePlane,
            "idVendor" as CFString,
            kCFAllocatorDefault,
            options
        ) as? Int, vendorProp == 0x05AC {
            if let prodName = IORegistryEntrySearchCFProperty(
                service,
                kIOServicePlane,
                "kUSBProductString" as CFString,
                kCFAllocatorDefault,
                options
            ) as? String {
                let lower = prodName.lowercased()
                return lower.contains("iphone") || lower.contains("ipad")
            }
        }

        return false
    }
}
