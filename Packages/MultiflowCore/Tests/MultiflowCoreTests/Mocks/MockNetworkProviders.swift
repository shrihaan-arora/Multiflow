import Foundation
@testable import MultiflowCore

/// Thread-safe mock `InterfaceDataSource` supporting dynamic topology transitions in unit tests.
public final class MockInterfaceDataSource: InterfaceDataSource, @unchecked Sendable {
    private let lock = NSLock()
    private var currentInterfaces: [RawInterfaceData]
    private var continuations: [UUID: AsyncStream<Void>.Continuation] = [:]

    public init(interfaces: [RawInterfaceData] = []) {
        self.currentInterfaces = interfaces
    }

    public func update(interfaces: [RawInterfaceData]) {
        lock.lock()
        self.currentInterfaces = interfaces
        let active = Array(continuations.values)
        lock.unlock()

        for cont in active {
            cont.yield(())
        }
    }

    public func fetchRawInterfaces() async -> [RawInterfaceData] {
        lock.withLock { currentInterfaces }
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
}

/// Thread-safe mock `RouteTableReader` for testing kernel route evaluation deterministically.
public final class MockRouteTableReader: RouteTableReader, @unchecked Sendable {
    private let lock = NSLock()
    private var routes: [RouteEntry]

    public init(routes: [RouteEntry] = []) {
        self.routes = routes
    }

    public func update(routes: [RouteEntry]) {
        lock.lock()
        self.routes = routes
        lock.unlock()
    }

    public func readRoutes() async throws -> [RouteEntry] {
        lock.withLock { routes }
    }
}

/// Thread-safe mock `MIBCounterSource` returning scripted sequential counter snapshots.
public final class MockMIBCounterSource: MIBCounterSource, @unchecked Sendable {
    private let lock = NSLock()
    private var samplesQueue: [[InterfaceCounterSample]]
    private var fallbackSamples: [InterfaceCounterSample]

    public init(sequence: [[InterfaceCounterSample]] = []) {
        self.samplesQueue = sequence
        self.fallbackSamples = sequence.last ?? []
    }

    public func push(_ samples: [InterfaceCounterSample]) {
        lock.withLock {
            samplesQueue.append(samples)
            fallbackSamples = samples
        }
    }

    public func readCounters() async throws -> [InterfaceCounterSample] {
        lock.withLock {
            if !samplesQueue.isEmpty {
                return samplesQueue.removeFirst()
            }
            return fallbackSamples
        }
    }
}

/// Thread-safe mock `PathProber` allowing scripted per-interface RTT, failures, and timeouts.
public final class MockPathProber: PathProber, @unchecked Sendable {
    private let lock = NSLock()
    private var scriptedResults: [String: [ProbeResult]]
    private(set) var probedInterfaces: [String] = []

    public init(scriptedResults: [String: [ProbeResult]] = [:]) {
        self.scriptedResults = scriptedResults
    }

    public func setResults(for bsdName: String, results: [ProbeResult]) {
        lock.withLock {
            scriptedResults[bsdName] = results
        }
    }

    public func recordedProbedInterfaces() -> [String] {
        lock.withLock { probedInterfaces }
    }

    public func probe(
        interface: NetworkInterfaceInfo,
        target: ProbeTarget,
        timeoutSeconds: TimeInterval
    ) async -> ProbeResult {
        lock.withLock {
            probedInterfaces.append(interface.bsdName)
            if var queue = scriptedResults[interface.bsdName], !queue.isEmpty {
                let next = queue.removeFirst()
                scriptedResults[interface.bsdName] = queue
                return next
            }
            return ProbeResult(
                interfaceName: interface.bsdName,
                target: target,
                succeeded: true,
                rttMilliseconds: 18.0,
                verifiedInterfaceName: interface.bsdName
            )
        }
    }
}

/// Reusable synthetic fixtures representing common macOS multi-link configurations.
public enum NetworkTestFixtures {
    public static func wifiInterface(
        bsdName: String = "en0",
        index: UInt32 = 11,
        ip: String? = "10.42.18.25",
        gateway: String? = "10.42.0.1",
        isUp: Bool = true,
        isRunning: Bool = true
    ) -> RawInterfaceData {
        var addresses: [IPAddressInfo] = []
        if let ip {
            addresses.append(IPAddressInfo(address: ip, netmask: "255.255.0.0", prefixLength: 16, family: .ipv4))
        }
        addresses.append(IPAddressInfo(address: "fe80::1", netmask: "ffff:ffff:ffff:ffff::", prefixLength: 64, family: .ipv6, isLinkLocal: true))

        return RawInterfaceData(
            bsdName: bsdName,
            index: index,
            localizedDisplayName: "Wi-Fi",
            scInterfaceType: "IEEE80211",
            isUp: isUp,
            isRunning: isRunning,
            pathHint: .wifi,
            isExpensive: false,
            isConstrained: false,
            addresses: addresses,
            ipv4Gateway: gateway,
            dnsServers: ["10.42.0.2"],
            nominalSpeedBitsPerSecond: 866_000_000,
            mtu: 1500,
            wifiDetails: WiFiLinkDetails(ssid: "Campus-Net", transmitRateMbps: 866.0, rssiDbm: -54)
        )
    }

    public static func iPhoneUSBInterface(
        bsdName: String = "en5",
        index: UInt32 = 19,
        ip: String? = "172.20.10.4",
        gateway: String? = "172.20.10.1",
        isUp: Bool = true,
        isRunning: Bool = true
    ) -> RawInterfaceData {
        var addresses: [IPAddressInfo] = []
        if let ip {
            addresses.append(IPAddressInfo(address: ip, netmask: "255.255.255.240", prefixLength: 28, family: .ipv4))
        }

        return RawInterfaceData(
            bsdName: bsdName,
            index: index,
            localizedDisplayName: "iPhone USB",
            scInterfaceType: "Ethernet",
            isUp: isUp,
            isRunning: isRunning,
            isAppleUSBDevice: true,
            pathHint: .wiredEthernet,
            isExpensive: true,
            isConstrained: false,
            addresses: addresses,
            ipv4Gateway: gateway,
            dnsServers: ["172.20.10.1"],
            nominalSpeedBitsPerSecond: 480_000_000,
            mtu: 1500
        )
    }

    public static func usbEthernetDongle(bsdName: String = "en7", index: UInt32 = 21) -> RawInterfaceData {
        RawInterfaceData(
            bsdName: bsdName,
            index: index,
            localizedDisplayName: "USB 10/100/1000 LAN",
            scInterfaceType: "Ethernet",
            isUp: true,
            isRunning: true,
            isAppleUSBDevice: false,
            pathHint: .wiredEthernet,
            addresses: [IPAddressInfo(address: "192.168.1.44", netmask: "255.255.255.0", prefixLength: 24, family: .ipv4)],
            ipv4Gateway: "192.168.1.1",
            nominalSpeedBitsPerSecond: 1_000_000_000,
            mtu: 1500
        )
    }

    public static func systemAndVirtualInterfaces() -> [RawInterfaceData] {
        [
            RawInterfaceData(
                bsdName: "lo0",
                index: 1,
                localizedDisplayName: nil,
                isUp: true,
                isRunning: true,
                isLoopback: true,
                pathHint: .loopback,
                addresses: [IPAddressInfo(address: "127.0.0.1", netmask: "255.0.0.0", prefixLength: 8, family: .ipv4)],
                mtu: 16384
            ),
            RawInterfaceData(
                bsdName: "awdl0",
                index: 14,
                isUp: true,
                isRunning: true,
                mtu: 1500
            ),
            RawInterfaceData(
                bsdName: "utun4",
                index: 16,
                isUp: true,
                isRunning: true,
                isPointToPoint: true,
                addresses: [IPAddressInfo(address: "100.64.0.2", family: .ipv4)],
                mtu: 1280
            )
        ]
    }
}
