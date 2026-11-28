import XCTest
import Darwin
@testable import MultiflowCore

final class RoutingManagerTests: XCTestCase {
    func testIdentifiesPrimaryDefaultAndScopedRoutes() async throws {
        let routes = [
            RouteEntry(
                family: .ipv4,
                destination: "10.42.0.0",
                netmask: "255.255.0.0",
                gateway: nil,
                interfaceIndex: 11,
                interfaceName: "en0",
                flags: Int32(RTF_UP),
                isDefaultRoute: false,
                isScoped: false,
                isGatewayRoute: false,
                isUp: true
            ),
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
            ),
            RouteEntry(
                family: .ipv4,
                destination: "0.0.0.0",
                netmask: "0.0.0.0",
                gateway: "172.20.10.1",
                interfaceIndex: 19,
                interfaceName: "en5",
                flags: Int32(RTF_UP | RTF_GATEWAY | RTF_IFSCOPE),
                isDefaultRoute: true,
                isScoped: true,
                isGatewayRoute: true,
                isUp: true
            )
        ]

        let manager = RoutingManager(reader: MockRouteTableReader(routes: routes))
        let snapshot = try await manager.captureSnapshot()

        XCTAssertEqual(snapshot.primaryIPv4DefaultRoute?.interfaceName, "en0")
        XCTAssertEqual(snapshot.primaryIPv4DefaultRoute?.gateway, "10.42.0.1")
        XCTAssertEqual(snapshot.scopedDefaultRoutes.map(\.interfaceName), ["en5"])
    }

    func testBinaryRouteMessageParserDecodesIPv4DefaultAndScopedMessages() {
        let primaryMsg = makeIPv4RouteMessage(
            dst: "0.0.0.0",
            gateway: "192.168.10.1",
            netmask: "0.0.0.0",
            interfaceIndex: 12,
            flags: Int32(RTF_UP | RTF_GATEWAY)
        )
        let scopedMsg = makeIPv4RouteMessage(
            dst: "0.0.0.0",
            gateway: "172.20.10.1",
            netmask: "0.0.0.0",
            interfaceIndex: 17,
            flags: Int32(RTF_UP | RTF_GATEWAY | RTF_IFSCOPE)
        )

        var buffer = Data()
        buffer.append(primaryMsg)
        buffer.append(scopedMsg)

        let parsed = RouteMessageParser.parse(buffer: buffer, family: .ipv4) { idx in
            switch idx {
            case 12: return "en0"
            case 17: return "en5"
            default: return "unknown"
            }
        }

        XCTAssertEqual(parsed.count, 2)
        XCTAssertEqual(parsed[0].interfaceName, "en0")
        XCTAssertEqual(parsed[0].gateway, "192.168.10.1")
        XCTAssertTrue(parsed[0].isDefaultRoute)
        XCTAssertFalse(parsed[0].isScoped)

        XCTAssertEqual(parsed[1].interfaceName, "en5")
        XCTAssertEqual(parsed[1].gateway, "172.20.10.1")
        XCTAssertTrue(parsed[1].isDefaultRoute)
        XCTAssertTrue(parsed[1].isScoped)
    }

    func testLiveSysctlRouteDumpSmokeTest() async throws {
        // Verifies live Darwin sysctl(NET_RT_DUMP) succeeds on host without logging personal IPs.
        let manager = RoutingManager()
        let snapshot = try await manager.captureSnapshot()
        XCTAssertFalse(snapshot.routes.isEmpty)
    }

    private func makeIPv4RouteMessage(
        dst: String,
        gateway: String,
        netmask: String,
        interfaceIndex: UInt16,
        flags: Int32
    ) -> Data {
        func makeSockaddrIn(_ ip: String) -> Data {
            var sin = sockaddr_in()
            sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sin.sin_family = sa_family_t(AF_INET)
            inet_pton(AF_INET, ip, &sin.sin_addr)
            return withUnsafeBytes(of: sin) { Data($0) }
        }

        let dstData = makeSockaddrIn(dst)
        let gwData = makeSockaddrIn(gateway)
        let maskData = makeSockaddrIn(netmask)

        var rtm = rt_msghdr()
        let headerSize = MemoryLayout<rt_msghdr>.size
        rtm.rtm_msglen = UInt16(headerSize + dstData.count + gwData.count + maskData.count)
        rtm.rtm_version = UInt8(RTM_VERSION)
        rtm.rtm_type = UInt8(RTM_GET)
        rtm.rtm_index = interfaceIndex
        rtm.rtm_flags = flags
        rtm.rtm_addrs = Int32(RTA_DST | RTA_GATEWAY | RTA_NETMASK)

        var data = withUnsafeBytes(of: rtm) { Data($0) }
        data.append(dstData)
        data.append(gwData)
        data.append(maskData)
        return data
    }
}
