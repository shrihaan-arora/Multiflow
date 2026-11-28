import XCTest
@testable import MultiflowCore

final class InterfaceDiscoveryTests: XCTestCase {
    func testDynamicClassificationWithoutHardcodedNames() async throws {
        // Use non-standard BSD names (`en8`, `en12`) to ensure zero reliance on `en0`/`en5`.
        let wifi = NetworkTestFixtures.wifiInterface(bsdName: "en8", index: 30)
        let iPhoneUSB = NetworkTestFixtures.iPhoneUSBInterface(bsdName: "en12", index: 31)
        let dongle = NetworkTestFixtures.usbEthernetDongle(bsdName: "en15", index: 32)
        let internals = NetworkTestFixtures.systemAndVirtualInterfaces()

        let dataSource = MockInterfaceDataSource(interfaces: [wifi, iPhoneUSB, dongle] + internals)
        let routeReader = MockRouteTableReader(routes: [
            RouteEntry(
                family: .ipv4,
                destination: "0.0.0.0",
                netmask: "0.0.0.0",
                gateway: "10.42.0.1",
                interfaceIndex: 30,
                interfaceName: "en8",
                flags: Int32(RTF_UP | RTF_GATEWAY),
                isDefaultRoute: true,
                isScoped: false,
                isGatewayRoute: true,
                isUp: true
            ),
            RouteEntry(
                family: .ipv4,
                destination: "0.0.0.0",
                netmask: "0.0.0.0",
                gateway: "172.20.10.1",
                interfaceIndex: 31,
                interfaceName: "en12",
                flags: Int32(RTF_UP | RTF_GATEWAY | RTF_IFSCOPE),
                isDefaultRoute: true,
                isScoped: true,
                isGatewayRoute: true,
                isUp: true
            )
        ])

        let service = InterfaceDiscoveryService(
            dataSource: dataSource,
            routingManager: RoutingManager(reader: routeReader)
        )

        let snapshot = try await service.discoverSnapshot()
        let byBSD = Dictionary(uniqueKeysWithValues: snapshot.interfaces.map { ($0.bsdName, $0) })

        XCTAssertEqual(byBSD["en8"]?.kind, .wifi)
        XCTAssertEqual(byBSD["en8"]?.isDefaultRoute, true)
        XCTAssertEqual(byBSD["en8"]?.hasScopedDefaultRoute, false)
        XCTAssertEqual(byBSD["en8"]?.wifiDetails?.ssid, "Campus-Net")

        XCTAssertEqual(byBSD["en12"]?.kind, .iPhoneUSB)
        XCTAssertEqual(byBSD["en12"]?.isDefaultRoute, false)
        XCTAssertEqual(byBSD["en12"]?.hasScopedDefaultRoute, true)
        XCTAssertEqual(byBSD["en12"]?.isExpensive, true)

        XCTAssertEqual(byBSD["en15"]?.kind, .wiredEthernet)
        XCTAssertEqual(byBSD["lo0"]?.kind, .loopback)
        XCTAssertEqual(byBSD["awdl0"]?.kind, .systemInternal)
        XCTAssertEqual(byBSD["utun4"]?.kind, .virtualVPN)

        XCTAssertEqual(Set(snapshot.activeExternalUplinks.map(\.bsdName)), Set(["en8", "en12", "en15"]))
    }

    func testWiFiOnlyAndUSBOnlyAndDisconnectReconnectTransitions() async throws {
        let wifi = NetworkTestFixtures.wifiInterface(bsdName: "en0", index: 11)
        let usb = NetworkTestFixtures.iPhoneUSBInterface(bsdName: "en6", index: 22)

        let dataSource = MockInterfaceDataSource(interfaces: [wifi])
        let routeReader = MockRouteTableReader(routes: [
            RouteEntry(
                family: .ipv4,
                destination: "0.0.0.0",
                netmask: "0.0.0.0",
                gateway: "10.42.0.1",
                interfaceIndex: 11,
                interfaceName: "en0",
                flags: Int32(RTF_UP | RTF_GATEWAY),
                isDefaultRoute: true,
                isScoped: false,
                isGatewayRoute: true,
                isUp: true
            )
        ])

        let service = InterfaceDiscoveryService(
            dataSource: dataSource,
            routingManager: RoutingManager(reader: routeReader)
        )

        // 1. Wi-Fi only
        var snap = try await service.discoverSnapshot()
        XCTAssertEqual(snap.activeExternalUplinks.map(\.kind), [.wifi])

        // 2. USB plugged in alongside Wi-Fi
        dataSource.update(interfaces: [wifi, usb])
        snap = try await service.discoverSnapshot()
        XCTAssertEqual(Set(snap.activeExternalUplinks.map(\.kind)), Set([.wifi, .iPhoneUSB]))

        // 3. Wi-Fi drops, USB takes primary default route
        dataSource.update(interfaces: [
            NetworkTestFixtures.wifiInterface(bsdName: "en0", index: 11, ip: nil, gateway: nil, isUp: false, isRunning: false),
            usb
        ])
        routeReader.update(routes: [
            RouteEntry(
                family: .ipv4,
                destination: "0.0.0.0",
                netmask: "0.0.0.0",
                gateway: "172.20.10.1",
                interfaceIndex: 22,
                interfaceName: "en6",
                flags: Int32(RTF_UP | RTF_GATEWAY),
                isDefaultRoute: true,
                isScoped: false,
                isGatewayRoute: true,
                isUp: true
            )
        ])

        snap = try await service.discoverSnapshot()
        XCTAssertEqual(snap.activeExternalUplinks.map(\.kind), [.iPhoneUSB])
        XCTAssertEqual(snap.routing.primaryIPv4DefaultRoute?.interfaceName, "en6")
    }

    func testMissingIPExcludesInterfaceFromActiveUplinks() async throws {
        let incompleteUSB = NetworkTestFixtures.iPhoneUSBInterface(bsdName: "en5", index: 19, ip: nil, gateway: nil, isUp: true, isRunning: true)
        let dataSource = MockInterfaceDataSource(interfaces: [incompleteUSB])
        let service = InterfaceDiscoveryService(
            dataSource: dataSource,
            routingManager: RoutingManager(reader: MockRouteTableReader())
        )

        let snapshot = try await service.discoverSnapshot()
        XCTAssertEqual(snapshot.interfaces.first?.kind, .iPhoneUSB)
        XCTAssertTrue(snapshot.activeExternalUplinks.isEmpty)
    }

    func testLiveSystemDiscoverySmokeTest() async throws {
        // Non-destructive verification against local macOS APIs without asserting specific personal IPs or names.
        let service = InterfaceDiscoveryService()
        let snapshot = try await service.discoverSnapshot()
        XCTAssertFalse(snapshot.interfaces.isEmpty)
        XCTAssertTrue(snapshot.interfaces.contains(where: { $0.kind == .loopback }))
    }
}
