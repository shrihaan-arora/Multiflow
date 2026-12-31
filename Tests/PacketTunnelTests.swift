import XCTest
import NetworkExtension

private final class MockPacketFlowEndpoint: PacketFlowEndpoint, @unchecked Sendable {
    private let lock = NSLock()
    private var inboundToRead: [[(data: Data, protocolNumber: NSNumber)]] = []
    private(set) var writtenPackets: [(data: Data, protocolNumber: NSNumber)] = []

    func enqueueReadBatch(_ batch: [(data: Data, protocolNumber: NSNumber)]) {
        lock.lock()
        inboundToRead.append(batch)
        lock.unlock()
    }

    func readPackets() async -> [(data: Data, protocolNumber: NSNumber)] {
        if let batch = lock.withLock({ () -> [(data: Data, protocolNumber: NSNumber)]? in
            guard !inboundToRead.isEmpty else { return nil }
            return inboundToRead.removeFirst()
        }) {
            return batch
        }
        try? await Task.sleep(nanoseconds: 5_000_000)
        return []
    }

    func writePackets(_ packets: [Data], withProtocols protocols: [NSNumber]) -> Bool {
        guard packets.count == protocols.count, !packets.isEmpty else { return false }
        lock.lock()
        for (pkt, proto) in zip(packets, protocols) {
            writtenPackets.append((pkt, proto))
        }
        lock.unlock()
        return true
    }

    func snapshotWritten() -> [(data: Data, protocolNumber: NSNumber)] {
        lock.lock()
        defer { lock.unlock() }
        return writtenPackets
    }
}

private final class MockTunnelTransport: TunnelPacketTransport, @unchecked Sendable {
    enum MockTransportError: Error, LocalizedError {
        case simulatedSendFailure
        case simulatedReceiveFailure

        var errorDescription: String? { "Simulated transport failure" }
    }

    private let lock = NSLock()
    private var sentPackets: [ValidatedIPPacket] = []
    private var inboundQueue: [Data] = []
    private(set) var closeCount: Int = 0
    var failOnSend: Bool = false
    var failOnReceive: Bool = false

    func enqueueInbound(_ data: Data) {
        lock.lock()
        inboundQueue.append(data)
        lock.unlock()
    }

    func sendPacket(_ packet: ValidatedIPPacket) async throws {
        let shouldFail = lock.withLock { () -> Bool in
            let fail = failOnSend
            if !fail {
                sentPackets.append(packet)
            }
            return fail
        }
        if shouldFail {
            throw MockTransportError.simulatedSendFailure
        }
    }

    func receivePacket() async throws -> Data {
        while !Task.isCancelled {
            let nextResult = lock.withLock { () -> Result<Data?, Error> in
                if failOnReceive {
                    return .failure(MockTransportError.simulatedReceiveFailure)
                }
                if !inboundQueue.isEmpty {
                    return .success(inboundQueue.removeFirst())
                }
                return .success(nil)
            }
            switch nextResult {
            case .failure(let err):
                throw err
            case .success(let data?):
                return data
            case .success(nil):
                try? await Task.sleep(nanoseconds: 5_000_000)
            }
        }
        throw CancellationError()
    }

    func close() async {
        lock.withLock {
            closeCount += 1
        }
    }

    func snapshotSent() -> [ValidatedIPPacket] {
        lock.lock()
        defer { lock.unlock() }
        return sentPackets
    }
}

private enum PacketFixtures {
    static func ipv4(payloadSize: Int = 8, ihlWords: UInt8 = 5, declaredLengthOverride: UInt16? = nil) -> Data {
        let headerBytes = Int(ihlWords) * 4
        let total = headerBytes + payloadSize
        var bytes = [UInt8](repeating: 0, count: total)
        bytes[0] = (4 << 4) | (ihlWords & 0x0F)
        let declared = declaredLengthOverride ?? UInt16(total)
        bytes[2] = UInt8((declared >> 8) & 0xFF)
        bytes[3] = UInt8(declared & 0xFF)
        bytes[8] = 64 // TTL
        bytes[9] = 17 // UDP
        return Data(bytes)
    }

    static func ipv6(payloadSize: Int = 12, declaredPayloadOverride: UInt16? = nil) -> Data {
        let total = 40 + payloadSize
        var bytes = [UInt8](repeating: 0, count: total)
        bytes[0] = 0x60 // version 6
        let declaredPayload = declaredPayloadOverride ?? UInt16(payloadSize)
        bytes[4] = UInt8((declaredPayload >> 8) & 0xFF)
        bytes[5] = UInt8(declaredPayload & 0xFF)
        bytes[6] = 17 // Next Header UDP
        bytes[7] = 64 // Hop Limit
        return Data(bytes)
    }
}

final class PacketTunnelTests: XCTestCase {
    func testValidIPv4AndIPv6Packets() throws {
        let validator = PacketValidator(maxPacketBytes: 1280)

        let v4 = PacketFixtures.ipv4(payloadSize: 16)
        let parsedV4 = try validator.validate(v4)
        XCTAssertEqual(parsedV4.family, .ipv4)
        XCTAssertEqual(parsedV4.declaredLength, 36)

        let v4Options = PacketFixtures.ipv4(payloadSize: 4, ihlWords: 6)
        let parsedV4Options = try validator.validate(v4Options)
        XCTAssertEqual(parsedV4Options.family, .ipv4)
        XCTAssertEqual(parsedV4Options.declaredLength, 28)

        let v6 = PacketFixtures.ipv6(payloadSize: 24)
        let parsedV6 = try validator.validate(v6)
        XCTAssertEqual(parsedV6.family, .ipv6)
        XCTAssertEqual(parsedV6.declaredLength, 64)
    }

    func testInvalidVersionsTruncatedDeclaredLengthsAndOversizedPackets() {
        let validator = PacketValidator(maxPacketBytes: 1280)

        XCTAssertThrowsError(try validator.validate(Data())) { err in
            XCTAssertEqual(err as? PacketValidationError, .emptyPacket)
        }

        var badVer = Data([0x50])
        badVer.append(Data(repeating: 0, count: 39))
        XCTAssertThrowsError(try validator.validate(badVer)) { err in
            XCTAssertEqual(err as? PacketValidationError, .unsupportedIPVersion(5))
        }

        let shortV4 = Data([0x45, 0x00, 0x00, 0x14, 0x00])
        XCTAssertThrowsError(try validator.validate(shortV4)) { err in
            XCTAssertEqual(err as? PacketValidationError, .truncatedHeader(expectedMinimum: 20, actual: 5))
        }

        let shortV6 = Data([0x60, 0x00, 0x00, 0x00, 0x00, 0x00])
        XCTAssertThrowsError(try validator.validate(shortV6)) { err in
            XCTAssertEqual(err as? PacketValidationError, .truncatedHeader(expectedMinimum: 40, actual: 6))
        }

        let badIHL = PacketFixtures.ipv4(payloadSize: 4, ihlWords: 4, declaredLengthOverride: 20)
        XCTAssertThrowsError(try validator.validate(badIHL)) { err in
            XCTAssertEqual(err as? PacketValidationError, .invalidIPv4IHL(16))
        }

        let badLenV4 = PacketFixtures.ipv4(payloadSize: 8, declaredLengthOverride: 99)
        XCTAssertThrowsError(try validator.validate(badLenV4)) { err in
            XCTAssertEqual(err as? PacketValidationError, .invalidDeclaredLength(declared: 99, actual: 28))
        }

        let badLenV6 = PacketFixtures.ipv6(payloadSize: 8, declaredPayloadOverride: 30)
        XCTAssertThrowsError(try validator.validate(badLenV6)) { err in
            XCTAssertEqual(err as? PacketValidationError, .invalidDeclaredLength(declared: 70, actual: 48))
        }

        let oversized = PacketFixtures.ipv4(payloadSize: 1270) // 1290 > 1280
        XCTAssertThrowsError(try validator.validate(oversized)) { err in
            XCTAssertEqual(err as? PacketValidationError, .oversizedPacket(actual: 1290, maximum: 1280))
        }
    }

    func testBoundedQueueOverflowPoliciesAndClose() {
        let rejectQueue = BoundedPacketQueue<Int>(maxPackets: 2, maxBytes: 100, overflowPolicy: .rejectNewest)
        XCTAssertTrue(rejectQueue.enqueue(1, byteCount: 40))
        XCTAssertTrue(rejectQueue.enqueue(2, byteCount: 40))
        XCTAssertFalse(rejectQueue.enqueue(3, byteCount: 10))
        XCTAssertEqual(rejectQueue.stats().droppedCount, 1)
        XCTAssertEqual(rejectQueue.dequeue(), 1)
        XCTAssertEqual(rejectQueue.dequeue(), 2)

        let dropOldestQueue = BoundedPacketQueue<Int>(maxPackets: 2, maxBytes: 100, overflowPolicy: .dropOldest)
        XCTAssertTrue(dropOldestQueue.enqueue(10, byteCount: 40))
        XCTAssertTrue(dropOldestQueue.enqueue(20, byteCount: 40))
        XCTAssertTrue(dropOldestQueue.enqueue(30, byteCount: 40))
        XCTAssertEqual(dropOldestQueue.stats().droppedCount, 1)
        XCTAssertEqual(dropOldestQueue.dequeue(), 20)
        XCTAssertEqual(dropOldestQueue.dequeue(), 30)

        dropOldestQueue.close()
        XCTAssertFalse(dropOldestQueue.enqueue(40, byteCount: 10))
        XCTAssertTrue(dropOldestQueue.stats().isClosed)
    }

    func testPacketFlowBridgeForwardingValidationCancellationAndRecovery() async throws {
        let flow = MockPacketFlowEndpoint()
        let transport = MockTunnelTransport()
        let bridge = PacketFlowBridge(packetFlow: flow, transport: transport)

        let v4 = PacketFixtures.ipv4(payloadSize: 8)
        let v6 = PacketFixtures.ipv6(payloadSize: 10)
        let malformed = Data([0x90, 0x00, 0x00, 0x14])

        flow.enqueueReadBatch([
            (v4, NSNumber(value: AF_INET)),
            (malformed, NSNumber(value: AF_INET)),
            (v6, NSNumber(value: AF_INET6))
        ])
        transport.enqueueInbound(v4)
        transport.enqueueInbound(v6)

        await bridge.start()
        try await Task.sleep(nanoseconds: 80_000_000)

        let sent = transport.snapshotSent()
        let written = flow.snapshotWritten()
        let metrics = await bridge.metricsSnapshot()

        XCTAssertEqual(sent.map(\.rawData), [v4, v6])
        XCTAssertEqual(written.map(\.data), [v4, v6])
        XCTAssertEqual(metrics.validation.rejectedMalformed, 1)
        XCTAssertEqual(metrics.outboundForwarded, 2)
        XCTAssertEqual(metrics.inboundForwarded, 2)

        // Duplicate shutdown is safe and idempotent
        await bridge.stop()
        await bridge.stop()
        XCTAssertEqual(transport.closeCount, 1)
        let isRunningAfterStop = await bridge.runningState()
        XCTAssertFalse(isRunningAfterStop)

        // Recovery: restart bridge and process another packet
        let v4Recovery = PacketFixtures.ipv4(payloadSize: 12)
        flow.enqueueReadBatch([(v4Recovery, NSNumber(value: AF_INET))])
        await bridge.start()
        try await Task.sleep(nanoseconds: 60_000_000)
        await bridge.stop()

        XCTAssertEqual(transport.snapshotSent().count, 3)
    }

    func testBridgeTransportFailureTriggersCallbackAndLifecycleCoordinatorHandlesFailure() async throws {
        let flow = MockPacketFlowEndpoint()
        let transport = MockTunnelTransport()
        transport.failOnSend = true

        final class FailureBox: @unchecked Sendable {
            private let lock = NSLock()
            var count = 0
            func inc() {
                lock.lock()
                count += 1
                lock.unlock()
            }
            func get() -> Int {
                lock.lock()
                defer { lock.unlock() }
                return count
            }
        }
        let failures = FailureBox()

        let bridge = PacketFlowBridge(
            packetFlow: flow,
            transport: transport,
            onTransportFailure: { _ in failures.inc() }
        )

        let coordinator = PacketTunnelLifecycleCoordinator {
            bridge
        }

        // Empty serverAddress rejected cleanly
        do {
            try await coordinator.start(configuration: PacketTunnelStartConfiguration(serverAddress: "  "))
            XCTFail("Expected invalidConfiguration error")
        } catch let err as PacketTunnelError {
            XCTAssertEqual(err, .invalidConfiguration("serverAddress cannot be empty when specified"))
        }

        // Standby start + idempotent duplicate start + duplicate stop
        try await coordinator.start(configuration: PacketTunnelStartConfiguration())
        try await coordinator.start(configuration: PacketTunnelStartConfiguration())
        let standbyState = await coordinator.state
        let startCount1 = await coordinator.startCount
        XCTAssertEqual(standbyState, .activeStandby)
        XCTAssertEqual(startCount1, 1)

        await coordinator.stop(reasonLabel: "user_stop")
        await coordinator.stop(reasonLabel: "duplicate_stop")
        let stoppedState = await coordinator.state
        let stopCount1 = await coordinator.stopCount
        XCTAssertEqual(stoppedState, .stopped)
        XCTAssertEqual(stopCount1, 1)

        // Bridged mode + simulated transport failure
        try await coordinator.start(configuration: PacketTunnelStartConfiguration(enablePacketBridge: true))
        flow.enqueueReadBatch([(PacketFixtures.ipv4(payloadSize: 8), NSNumber(value: AF_INET))])
        try await Task.sleep(nanoseconds: 80_000_000)
        XCTAssertGreaterThanOrEqual(failures.get(), 1)

        await coordinator.handleTransportFailure(MockTunnelTransport.MockTransportError.simulatedSendFailure)
        let failedState = await coordinator.state
        XCTAssertEqual(failedState, .failed("Simulated transport failure"))

        await coordinator.handleNetworkDisconnected()
        let finalState = await coordinator.state
        XCTAssertEqual(finalState, .stopped)
    }
}
