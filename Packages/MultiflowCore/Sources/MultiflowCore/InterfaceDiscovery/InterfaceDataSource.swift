import Foundation

/// Normalized NWInterface transport hint decoupled from Network.framework types for testability.
public enum PathInterfaceHint: String, Sendable, Equatable {
    case wifi
    case wiredEthernet
    case cellular
    case loopback
    case other
}

/// Raw per-interface system record collected from OS APIs or mock test providers.
public struct RawInterfaceData: Sendable, Equatable {
    public let bsdName: String
    public let index: UInt32
    public let localizedDisplayName: String?
    public let scInterfaceType: String?
    public let hardwareAddress: String?
    public let isUp: Bool
    public let isRunning: Bool
    public let isLoopback: Bool
    public let isPointToPoint: Bool
    public let isAppleUSBDevice: Bool
    public let pathHint: PathInterfaceHint?
    public let isExpensive: Bool
    public let isConstrained: Bool
    public let addresses: [IPAddressInfo]
    public let ipv4Gateway: String?
    public let ipv6Gateway: String?
    public let dnsServers: [String]
    public let nominalSpeedBitsPerSecond: UInt64?
    public let mtu: Int?
    public let wifiDetails: WiFiLinkDetails?

    public init(
        bsdName: String,
        index: UInt32,
        localizedDisplayName: String? = nil,
        scInterfaceType: String? = nil,
        hardwareAddress: String? = nil,
        isUp: Bool,
        isRunning: Bool,
        isLoopback: Bool = false,
        isPointToPoint: Bool = false,
        isAppleUSBDevice: Bool = false,
        pathHint: PathInterfaceHint? = nil,
        isExpensive: Bool = false,
        isConstrained: Bool = false,
        addresses: [IPAddressInfo] = [],
        ipv4Gateway: String? = nil,
        ipv6Gateway: String? = nil,
        dnsServers: [String] = [],
        nominalSpeedBitsPerSecond: UInt64? = nil,
        mtu: Int? = nil,
        wifiDetails: WiFiLinkDetails? = nil
    ) {
        self.bsdName = bsdName
        self.index = index
        self.localizedDisplayName = localizedDisplayName
        self.scInterfaceType = scInterfaceType
        self.hardwareAddress = hardwareAddress
        self.isUp = isUp
        self.isRunning = isRunning
        self.isLoopback = isLoopback
        self.isPointToPoint = isPointToPoint
        self.isAppleUSBDevice = isAppleUSBDevice
        self.pathHint = pathHint
        self.isExpensive = isExpensive
        self.isConstrained = isConstrained
        self.addresses = addresses
        self.ipv4Gateway = ipv4Gateway
        self.ipv6Gateway = ipv6Gateway
        self.dnsServers = dnsServers
        self.nominalSpeedBitsPerSecond = nominalSpeedBitsPerSecond
        self.mtu = mtu
        self.wifiDetails = wifiDetails
    }
}

/// Hardware/OS abstraction for discovering raw network interface properties.
public protocol InterfaceDataSource: Sendable {
    func fetchRawInterfaces() async -> [RawInterfaceData]
    func watchPathChanges() -> AsyncStream<Void>
}
