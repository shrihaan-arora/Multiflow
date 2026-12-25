import Foundation
import Network
import MultiflowCore

/// Result of attempting to send one wire frame over a single transport path.
public enum PathSendOutcome: Sendable, Equatable {
    case delivered(ackWireData: Data?, rttMilliseconds: Double)
    case droppedInTransit(reason: String)
    case rejectedBackpressure
    case pathDisconnected(reason: String)
}

/// Errors emitted by transport paths.
public enum TransportPathError: Error, LocalizedError, Equatable {
    case interfaceBindingUnavailable(String)
    case pathDisconnected(String)
    case invalidEndpoint
    case handshakeTimedOut

    public var errorDescription: String? {
        switch self {
        case .interfaceBindingUnavailable(let bsd):
            return "OS NWInterface handle unavailable for \(bsd); refused silent fallback"
        case .pathDisconnected(let msg):
            return "Path disconnected: \(msg)"
        case .invalidEndpoint:
            return "Invalid relay UDP endpoint"
        case .handshakeTimedOut:
            return "UDP handshake timed out waiting for relay acknowledgment"
        }
    }
}

/// Protocol unifying simulated transport links and real interface-pinned UDP links.
public protocol TransportPathLink: Sendable {
    var pathId: UInt8 { get }
    var label: String { get }
    var interfaceName: String { get }
    var isMetered: Bool { get }

    func currentMetrics() async -> TransportPathMetrics
    func sendHandshake(
        _ handshakeFrameWire: Data,
        forwardToRelay: (@Sendable (Data, UInt8) async -> Data?)?,
        timeoutSeconds: TimeInterval
    ) async throws -> Data
    func transmit(
        wireFrame: Data,
        packetSequence: UInt64,
        forwardToRelay: (@Sendable (Data, UInt8) async -> Data?)?
    ) async -> PathSendOutcome
    func setConnected(_ connected: Bool) async
    func close() async
}

/// Deterministic fault and performance configuration for `SimulatedTransportPath`.
public struct SimulatedPathProfile: Sendable, Equatable {
    public var baseLatencyMilliseconds: Double
    public var jitterSpanMilliseconds: Double
    public var throughputBytesPerSecond: Double
    public var deterministicLossEveryNFrames: Int?
    public var duplicateEveryNFrames: Int?
    public var maxInflight: Int
    public var isConnected: Bool

    public init(
        baseLatencyMilliseconds: Double = 25.0,
        jitterSpanMilliseconds: Double = 4.0,
        throughputBytesPerSecond: Double = 2_500_000,
        deterministicLossEveryNFrames: Int? = nil,
        duplicateEveryNFrames: Int? = nil,
        maxInflight: Int = 64,
        isConnected: Bool = true
    ) {
        self.baseLatencyMilliseconds = max(0, baseLatencyMilliseconds)
        self.jitterSpanMilliseconds = max(0, jitterSpanMilliseconds)
        self.throughputBytesPerSecond = max(1_000, throughputBytesPerSecond)
        self.deterministicLossEveryNFrames = deterministicLossEveryNFrames
        self.duplicateEveryNFrames = duplicateEveryNFrames
        self.maxInflight = max(1, maxInflight)
        self.isConnected = isConnected
    }
}

/// Deterministic simulated multipath link supporting unequal latency, throughput serialization delay,
/// AIMD congestion windowing, packet loss, duplicate delivery, backpressure, corruption injection,
/// path failure, and cautious recovery ramp.
public actor SimulatedTransportPath: TransportPathLink {
    public nonisolated let pathId: UInt8
    public nonisolated let label: String
    public nonisolated let interfaceName: String
    public nonisolated let isMetered: Bool

    private var profile: SimulatedPathProfile
    private var health: TransportPathHealth
    private var minRTTMs: Double
    private var ewmaRTTMs: Double
    private var smoothedJitterMs: Double = 0
    private var lastRTTMs: Double?
    private var cwnd: Int
    private var recoveryAcksNeeded: Int = 0
    private var framesSent: UInt64 = 0
    private var framesDelivered: UInt64 = 0
    private var framesDropped: UInt64 = 0
    private var bytesSent: UInt64 = 0
    private var bytesDelivered: UInt64 = 0
    private var inflightCount: Int = 0
    private var consecutiveFailures: Int = 0
    private var lastActivityAt: Date?
    private var observedThroughputBps: Double
    private var corruptNextCount: Int = 0
    private var dropNextCount: Int = 0
    private let delayScale: Double
    private var nextSerializationSlot: ContinuousClock.Instant = ContinuousClock.now

    public init(
        pathId: UInt8,
        label: String,
        interfaceName: String,
        isMetered: Bool,
        profile: SimulatedPathProfile,
        delayScale: Double = 1.0
    ) {
        self.pathId = pathId
        self.label = label
        self.interfaceName = interfaceName
        self.isMetered = isMetered
        self.profile = profile
        self.health = profile.isConnected ? .active : .disconnected
        self.minRTTMs = profile.baseLatencyMilliseconds
        self.ewmaRTTMs = profile.baseLatencyMilliseconds
        self.cwnd = min(profile.maxInflight, 24)
        self.observedThroughputBps = profile.throughputBytesPerSecond
        self.delayScale = max(0.0, delayScale)
    }

    public func updateProfile(_ newProfile: SimulatedPathProfile) {
        let wasConnected = self.profile.isConnected
        self.profile = newProfile
        if !newProfile.isConnected {
            self.health = .disconnected
        } else if !wasConnected && newProfile.isConnected {
            self.consecutiveFailures = 0
            self.recoveryAcksNeeded = 3
            self.cwnd = max(4, min(newProfile.maxInflight, self.cwnd))
            self.health = .recovering
        }
    }

    public func setConnected(_ connected: Bool) async {
        let wasConnected = profile.isConnected
        profile.isConnected = connected
        if !connected {
            health = .disconnected
        } else if !wasConnected {
            consecutiveFailures = 0
            recoveryAcksNeeded = 3
            cwnd = 4
            health = .recovering
        } else {
            health = .active
        }
    }

    public func injectCorruptedFrames(count: Int) {
        corruptNextCount = max(0, count)
    }

    public func injectFrameDrops(count: Int) {
        dropNextCount = max(0, count)
    }

    public func currentMetrics() async -> TransportPathMetrics {
        TransportPathMetrics(
            pathId: pathId,
            label: label,
            interfaceName: interfaceName,
            osBindingConfirmed: false,
            isMetered: isMetered,
            health: health,
            minRTTMilliseconds: minRTTMs,
            ewmaRTTMilliseconds: ewmaRTTMs,
            queuingDelayMilliseconds: max(0, ewmaRTTMs - minRTTMs),
            jitterMilliseconds: smoothedJitterMs,
            congestionWindow: cwnd,
            consecutiveFailures: consecutiveFailures,
            framesSent: framesSent,
            framesDelivered: framesDelivered,
            framesDropped: framesDropped,
            bytesSent: bytesSent,
            bytesDelivered: bytesDelivered,
            observedThroughputBytesPerSecond: observedThroughputBps,
            inflightCount: inflightCount,
            lastActivityAt: lastActivityAt
        )
    }

    public func sendHandshake(
        _ handshakeFrameWire: Data,
        forwardToRelay: (@Sendable (Data, UInt8) async -> Data?)?,
        timeoutSeconds: TimeInterval
    ) async throws -> Data {
        guard profile.isConnected else {
            throw TransportPathError.pathDisconnected("\(label) is disconnected")
        }
        guard let forwardToRelay, let response = await forwardToRelay(handshakeFrameWire, pathId) else {
            throw TransportPathError.handshakeTimedOut
        }
        return response
    }

    public func transmit(
        wireFrame: Data,
        packetSequence: UInt64,
        forwardToRelay: (@Sendable (Data, UInt8) async -> Data?)?
    ) async -> PathSendOutcome {
        guard let forwardToRelay else {
            return .pathDisconnected(reason: "Simulated path requires relay forwarding closure")
        }
        guard profile.isConnected else {
            health = .disconnected
            return .pathDisconnected(reason: "\(label) simulated link disconnected")
        }
        guard inflightCount < min(profile.maxInflight, cwnd) else {
            health = .congested
            return .rejectedBackpressure
        }

        inflightCount += 1
        defer {
            inflightCount = max(0, inflightCount - 1)
            if profile.isConnected && health == .congested && inflightCount < min(profile.maxInflight, cwnd) {
                health = consecutiveFailures > 0 ? .degraded : (recoveryAcksNeeded > 0 ? .recovering : .active)
            }
        }

        framesSent += 1
        bytesSent += UInt64(wireFrame.count)
        let attemptNumber = Int(framesSent)

        let clock = ContinuousClock()
        let now = clock.now
        let serializationSec = Double(wireFrame.count) / profile.throughputBytesPerSecond
        let jitterFactor = (attemptNumber % 2 == 0 ? 0.5 : -0.5) * profile.jitterSpanMilliseconds
        let propagationMs = max(0.5, profile.baseLatencyMilliseconds + jitterFactor)

        let slotStart = now > nextSerializationSlot ? now : nextSerializationSlot
        let scaledSerialDuration = Duration.nanoseconds(Int64(serializationSec * delayScale * 1_000_000_000.0))
        let slotEnd = slotStart.advanced(by: scaledSerialDuration)
        nextSerializationSlot = slotEnd

        let propDuration = Duration.nanoseconds(Int64((propagationMs / 1000.0) * delayScale * 1_000_000_000.0))
        let arrivalInstant = slotEnd.advanced(by: propDuration)
        let waitDuration = now.duration(to: arrivalInstant)
        let waitNanos = max(0, Int64(waitDuration.components.seconds) * 1_000_000_000 + Int64(waitDuration.components.attoseconds / 1_000_000_000))
        let queuingDelayAdded = max(0, (Double(waitNanos) / 1_000_000.0 / max(0.05, delayScale)) - propagationMs)
        let simulatedRTTMs = propagationMs + queuingDelayAdded

        if waitNanos > 0 {
            try? await Task.sleep(nanoseconds: UInt64(waitNanos))
        }

        guard profile.isConnected else {
            framesDropped += 1
            consecutiveFailures += 1
            cwnd = max(2, cwnd / 2)
            health = .disconnected
            return .pathDisconnected(reason: "\(label) dropped mid-flight")
        }

        if dropNextCount > 0 {
            dropNextCount -= 1
            return recordDrop(reason: "Injected frame drop")
        }
        if let everyN = profile.deterministicLossEveryNFrames, everyN > 0, (attemptNumber % everyN) == 0 {
            return recordDrop(reason: "Simulated deterministic path packet loss (1/\(everyN))")
        }

        var payloadToRelay = wireFrame
        if corruptNextCount > 0 {
            corruptNextCount -= 1
            if !payloadToRelay.isEmpty {
                payloadToRelay[payloadToRelay.count - 1] ^= 0xFF
            }
        }

        guard let ackData = await forwardToRelay(payloadToRelay, pathId) else {
            return recordDrop(reason: "Relay rejected or dropped unauthenticated/corrupted frame")
        }

        if let dupN = profile.duplicateEveryNFrames, dupN > 0, (attemptNumber % dupN) == 0 {
            _ = await forwardToRelay(payloadToRelay, pathId)
        }

        framesDelivered += 1
        bytesDelivered += UInt64(wireFrame.count)
        consecutiveFailures = 0
        lastActivityAt = Date()

        // AIMD cwnd & cautious recovery ramp
        cwnd = min(profile.maxInflight, cwnd + 1)
        if recoveryAcksNeeded > 0 {
            recoveryAcksNeeded -= 1
            health = recoveryAcksNeeded == 0 ? .active : .recovering
        } else {
            health = .active
        }

        minRTTMs = min(minRTTMs, simulatedRTTMs)
        ewmaRTTMs = ewmaRTTMs * 0.75 + simulatedRTTMs * 0.25
        if let prev = lastRTTMs {
            smoothedJitterMs = smoothedJitterMs + (abs(simulatedRTTMs - prev) - smoothedJitterMs) / 16.0
        }
        lastRTTMs = simulatedRTTMs
        observedThroughputBps = profile.throughputBytesPerSecond

        return .delivered(ackWireData: ackData, rttMilliseconds: simulatedRTTMs)
    }

    private func recordDrop(reason: String) -> PathSendOutcome {
        framesDropped += 1
        consecutiveFailures += 1
        cwnd = max(2, cwnd / 2)
        health = consecutiveFailures >= 3 ? .failed : .degraded
        return .droppedInTransit(reason: reason)
    }

    public func close() async {
        profile.isConnected = false
        health = .disconnected
    }
}

/// Real `Network.framework` UDP path strictly pinned to an OS `NWInterface` (or `lo0` loopback for local harness).
/// Runs a single persistent background receive loop and demultiplexes concurrent pipelined ACKs safely
/// by `acknowledgedPacketSequence` (from `FrameHeader.streamSequence` on `.ack` frames) and `.handshakeAck`.
public actor InterfacePinnedUDPPath: TransportPathLink {
    public nonisolated let pathId: UInt8
    public nonisolated let label: String
    public nonisolated let interfaceName: String
    public nonisolated let isMetered: Bool
    public private(set) var osBindingConfirmed: Bool = false

    private let host: String
    private let port: UInt16
    private let allowLoopbackWithoutNWInterface: Bool
    private let expectedIndex: UInt32?
    private let expectedKind: InterfaceKind?
    private let requireUnmeteredWiFi: Bool
    private var connection: NWConnection?
    private var health: TransportPathHealth = .initializing
    private var minRTTMs: Double = 1000.0
    private var ewmaRTTMs: Double = 15.0
    private var jitterMs: Double = 0
    private var lastRTTMs: Double?
    private var cwnd: Int = 24
    private var consecutiveFailures: Int = 0
    private var lastFailureWaveAt: ContinuousClock.Instant?
    private var framesSent: UInt64 = 0
    private var framesDelivered: UInt64 = 0
    private var framesDropped: UInt64 = 0
    private var bytesSent: UInt64 = 0
    private var bytesDelivered: UInt64 = 0
    private var inflightCount: Int = 0
    private var observedThroughputBps: Double = 1_500_000
    private var lastActivityAt: Date?

    private var ackTimeouts: [UInt64: Task<Void, Never>] = [:]
    var pendingTimeoutCount: Int { ackTimeouts.count }
    private var pendingAckContinuations: [UInt64: CheckedContinuation<Data, Error>] = [:]
    private var pendingHandshakeContinuation: CheckedContinuation<Data, Error>?
    private var inboundDatagramHandler: (@Sendable (Data, UInt8) async -> Void)?
    private var isReceiveLoopRunning = false
    private let queue = DispatchQueue(label: "com.multiflow.transport.udp", qos: .userInitiated)

    public init(
        pathId: UInt8,
        label: String,
        interfaceName: String,
        isMetered: Bool,
        relayHost: String,
        relayPort: UInt16,
        allowLoopbackWithoutNWInterface: Bool = true,
        requireUnmeteredWiFi: Bool = false,
        expectedIndex: UInt32? = nil,
        expectedKind: InterfaceKind? = nil
    ) {
        self.pathId = pathId
        self.label = label
        self.interfaceName = interfaceName
        self.isMetered = isMetered
        self.host = relayHost
        self.port = relayPort
        self.allowLoopbackWithoutNWInterface = allowLoopbackWithoutNWInterface
        self.expectedIndex = expectedIndex
        self.expectedKind = expectedKind
        self.requireUnmeteredWiFi = requireUnmeteredWiFi
    }

    public func connect(timeoutSeconds: TimeInterval = 3.0) async throws {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            health = .failed
            throw TransportPathError.invalidEndpoint
        }

        let params = NWParameters.udp
        params.allowLocalEndpointReuse = true
        if requireUnmeteredWiFi || expectedKind == .wiredEthernet {
            params.prohibitExpensivePaths = true
            params.prohibitConstrainedPaths = true
            params.prohibitedInterfaceTypes = [.cellular]
        }

        if interfaceName == "lo0" && allowLoopbackWithoutNWInterface && !requireUnmeteredWiFi {
            osBindingConfirmed = true
        } else {
            guard let nwInterface = await Self.discoverNWInterface(named: interfaceName, timeoutSeconds: 1.5) else {
                osBindingConfirmed = false
                health = .failed
                throw TransportPathError.interfaceBindingUnavailable(interfaceName)
            }
            if requireUnmeteredWiFi && nwInterface.type != .wifi {
                throw TransportPathError.interfaceBindingUnavailable(interfaceName)
            }
            guard expectedIndex.map({ Int($0) == nwInterface.index }) ?? true,
                  expectedKind.map({ $0 == .wifi ? nwInterface.type == .wifi : nwInterface.type == .wiredEthernet }) ?? true
            else { throw TransportPathError.interfaceBindingUnavailable(interfaceName) }
            params.requiredInterface = nwInterface
        }

        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: nwPort)
        let conn = NWConnection(to: endpoint, using: params)
        self.connection = conn

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let guardBox = UDPConnectGuard()
            let targetBSD = self.interfaceName

            queue.asyncAfter(deadline: .now() + timeoutSeconds) {
                if guardBox.claim() {
                    conn.cancel()
                    continuation.resume(throwing: TransportPathError.pathDisconnected("UDP connect timed out on \(targetBSD)"))
                }
            }

            conn.stateUpdateHandler = { [weak conn] state in
                guard let conn else { return }
                switch state {
                case .ready:
                    let actualBSD = conn.currentPath?.availableInterfaces.first?.name
                    if targetBSD != "lo0", let actualBSD, actualBSD != targetBSD {
                        if guardBox.claim() {
                            conn.cancel()
                            continuation.resume(throwing: TransportPathError.interfaceBindingUnavailable("Expected \(targetBSD), got \(actualBSD)"))
                        }
                        return
                    }
                    if guardBox.claim() {
                        continuation.resume()
                    }
                case .failed(let error):
                    if guardBox.claim() {
                        conn.cancel()
                        continuation.resume(throwing: TransportPathError.pathDisconnected(error.localizedDescription))
                    }
                case .cancelled:
                    if guardBox.claim() {
                        continuation.resume(throwing: TransportPathError.pathDisconnected("Cancelled"))
                    }
                default:
                    break
                }
            }
            conn.start(queue: queue)
        }

        osBindingConfirmed = true
        consecutiveFailures = 0
        lastFailureWaveAt = nil
        health = .active
        startReceiveLoop(on: conn)
    }

    public func setInboundDatagramHandler(_ handler: (@Sendable (Data, UInt8) async -> Void)?) {
        inboundDatagramHandler = handler
    }

    public func sendRawDatagram(_ wireFrame: Data) async throws {
        guard let conn = connection, health != .disconnected else {
            throw TransportPathError.pathDisconnected("UDP path \(interfaceName) not connected")
        }
        try await sendDatagram(wireFrame, over: conn)
    }

    public func setConnected(_ connected: Bool) async {
        if !connected {
            health = .disconnected
            failAllPending(with: TransportPathError.pathDisconnected("Manually disconnected \(interfaceName)"))
        } else if connection != nil {
            consecutiveFailures = 0
            lastFailureWaveAt = nil
            cwnd = 4
            health = .recovering
        }
    }

    public func sendHandshake(
        _ handshakeFrameWire: Data,
        forwardToRelay: (@Sendable (Data, UInt8) async -> Data?)?,
        timeoutSeconds: TimeInterval = 3.0
    ) async throws -> Data {
        guard let conn = connection, health != .disconnected else {
            throw TransportPathError.pathDisconnected("UDP path \(interfaceName) not connected")
        }

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                if let existing = pendingHandshakeContinuation {
                    pendingHandshakeContinuation = nil
                    existing.resume(throwing: TransportPathError.handshakeTimedOut)
                }
                pendingHandshakeContinuation = continuation

                conn.send(content: handshakeFrameWire, completion: .contentProcessed { [weak self] error in
                    if let error {
                        Task {
                            await self?.failPendingHandshake(with: error)
                        }
                    }
                })

                Task { [weak self] in
                    try? await Task.sleep(nanoseconds: UInt64(timeoutSeconds * 1_000_000_000))
                    await self?.expirePendingHandshake()
                }
            }
        } onCancel: {
            Task { [weak self] in
                await self?.failPendingHandshake(with: CancellationError())
            }
        }
    }

    public func currentMetrics() async -> TransportPathMetrics {
        TransportPathMetrics(
            pathId: pathId,
            label: label,
            interfaceName: interfaceName,
            osBindingConfirmed: osBindingConfirmed,
            isMetered: isMetered,
            health: health,
            minRTTMilliseconds: minRTTMs < 999 ? minRTTMs : ewmaRTTMs,
            ewmaRTTMilliseconds: ewmaRTTMs,
            queuingDelayMilliseconds: minRTTMs < 999 ? max(0, ewmaRTTMs - minRTTMs) : 0,
            jitterMilliseconds: jitterMs,
            congestionWindow: cwnd,
            consecutiveFailures: consecutiveFailures,
            framesSent: framesSent,
            framesDelivered: framesDelivered,
            framesDropped: framesDropped,
            bytesSent: bytesSent,
            bytesDelivered: bytesDelivered,
            observedThroughputBytesPerSecond: observedThroughputBps,
            inflightCount: inflightCount,
            lastActivityAt: lastActivityAt
        )
    }

    public func transmit(
        wireFrame: Data,
        packetSequence: UInt64,
        forwardToRelay: (@Sendable (Data, UInt8) async -> Data?)?
    ) async -> PathSendOutcome {
        guard let conn = connection, health != .disconnected else {
            return .pathDisconnected(reason: "UDP path \(interfaceName) not connected")
        }

        inflightCount += 1
        defer { inflightCount = max(0, inflightCount - 1) }

        framesSent += 1
        bytesSent += UInt64(wireFrame.count)

        let clock = ContinuousClock()
        let start = clock.now

        do {
            let ack = try await sendAndAwaitAck(wireFrame: wireFrame, packetSequence: packetSequence, over: conn, timeoutSeconds: 1.5)
            let elapsed = start.duration(to: clock.now)
            let rttMs = max(0.05, Double(elapsed.components.seconds) * 1000.0 + Double(elapsed.components.attoseconds) / 1e15)

            framesDelivered += 1
            bytesDelivered += UInt64(wireFrame.count)
            consecutiveFailures = 0
            lastFailureWaveAt = nil
            cwnd = min(64, cwnd + 1)
            lastActivityAt = Date()
            health = .active
            minRTTMs = min(minRTTMs, rttMs)
            ewmaRTTMs = ewmaRTTMs * 0.75 + rttMs * 0.25
            if let prev = lastRTTMs {
                jitterMs = jitterMs + (abs(rttMs - prev) - jitterMs) / 16.0
            }
            lastRTTMs = rttMs
            // A download control is small, but its encrypted response carries the actual chunk.
            // Avoid replacing a data sample with a heartbeat or overreacting to a single RTT.
            let exchanged = max(wireFrame.count, ack.count)
            if exchanged >= 256 {
                let sample = Double(exchanged) / max(0.0005, rttMs / 1000.0)
                observedThroughputBps = observedThroughputBps * 0.8 + sample * 0.2
            }

            return .delivered(ackWireData: ack, rttMilliseconds: rttMs)
        } catch {
            framesDropped += 1
            guard health != .disconnected, connection != nil else {
                return .pathDisconnected(reason: error.localizedDescription)
            }
            let now = clock.now
            let isNewWave = lastFailureWaveAt.map { $0.duration(to: now) >= .milliseconds(100) } ?? true
            if isNewWave {
                consecutiveFailures += 1
                cwnd = max(2, cwnd / 2)
                lastFailureWaveAt = now
            }
            health = consecutiveFailures >= 3 ? .failed : .degraded
            return .droppedInTransit(reason: error.localizedDescription)
        }
    }

    public func close() async {
        isReceiveLoopRunning = false
        failAllPending(with: TransportPathError.pathDisconnected("Path closed"))
        connection?.cancel()
        connection = nil
        lastFailureWaveAt = nil
        health = .disconnected
    }

    // MARK: - Persistent Multiplexed Receive Loop

    private func startReceiveLoop(on conn: NWConnection) {
        guard !isReceiveLoopRunning else { return }
        isReceiveLoopRunning = true
        scheduleNextReceive(on: conn)
    }

    private nonisolated func scheduleNextReceive(on conn: NWConnection) {
        conn.receiveMessage { [weak self] content, _, _, error in
            guard let self else { return }
            if let data = content, !data.isEmpty {
                Task {
                    await self.handleIncomingDatagram(data)
                }
            }
            if error == nil {
                self.scheduleNextReceive(on: conn)
            } else {
                Task {
                    await self.failAllPending(with: TransportPathError.pathDisconnected(error?.localizedDescription ?? "Receive closed"))
                }
            }
        }
    }

    internal func handleIncomingDatagram(_ data: Data) {
        guard data.count >= FrameHeader.wireSize else { return }
        let magic = data.readBigEndianUInt16(at: 0)
        guard magic == FrameHeader.magic else { return }
        let frameTypeByte = data[3]

        if frameTypeByte == FrameType.handshakeAck.rawValue {
            if let cont = pendingHandshakeContinuation {
                pendingHandshakeContinuation = nil
                cont.resume(returning: data)
            }
            return
        }

        if frameTypeByte == FrameType.ack.rawValue {
            // Relay places the client's acknowledgedPacketSequence in ACK.header.streamSequence [24..31]
            let ackedPktSeq = data.readBigEndianUInt64(at: 24)
            ackTimeouts.removeValue(forKey: ackedPktSeq)?.cancel()
            if let cont = pendingAckContinuations.removeValue(forKey: ackedPktSeq) {
                cont.resume(returning: data)
            }
            return
        }

        if let handler = inboundDatagramHandler {
            let pid = pathId
            Task {
                await handler(data, pid)
            }
        }
    }

    private func sendAndAwaitAck(
        wireFrame: Data,
        packetSequence: UInt64,
        over conn: NWConnection,
        timeoutSeconds: TimeInterval
    ) async throws -> Data {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                if let existing = pendingAckContinuations.removeValue(forKey: packetSequence) {
                    existing.resume(throwing: TransportPathError.pathDisconnected("Superseded ACK waiter for pkt \(packetSequence)"))
                }
                pendingAckContinuations[packetSequence] = continuation

                conn.send(content: wireFrame, completion: .contentProcessed { [weak self] error in
                    if let error {
                        Task {
                            await self?.failPendingAck(packetSequence: packetSequence, with: error)
                        }
                    }
                })

                ackTimeouts.removeValue(forKey: packetSequence)?.cancel()
                ackTimeouts[packetSequence] = Task { [weak self] in
                    do { try await Task.sleep(for: .seconds(timeoutSeconds)) } catch { return }
                    await self?.expirePendingAck(packetSequence: packetSequence)
                }
            }
        } onCancel: {
            Task { [weak self] in
                await self?.failPendingAck(packetSequence: packetSequence, with: CancellationError())
            }
        }
    }

    private func failPendingAck(packetSequence: UInt64, with error: Error) {
        ackTimeouts.removeValue(forKey: packetSequence)?.cancel()
        if let cont = pendingAckContinuations.removeValue(forKey: packetSequence) {
            cont.resume(throwing: error)
        }
    }

    private func failPendingHandshake(with error: Error) {
        if let cont = pendingHandshakeContinuation {
            pendingHandshakeContinuation = nil
            cont.resume(throwing: error)
        }
    }

    private func expirePendingAck(packetSequence: UInt64) {
        ackTimeouts.removeValue(forKey: packetSequence)
        if let cont = pendingAckContinuations.removeValue(forKey: packetSequence) {
            cont.resume(throwing: TransportPathError.pathDisconnected("ACK timeout for pkt \(packetSequence)"))
        }
    }

    private func expirePendingHandshake() {
        if let cont = pendingHandshakeContinuation {
            pendingHandshakeContinuation = nil
            cont.resume(throwing: TransportPathError.handshakeTimedOut)
        }
    }

    private func failAllPending(with error: Error) {
        if let hCont = pendingHandshakeContinuation {
            pendingHandshakeContinuation = nil
            hCont.resume(throwing: error)
        }
        for timer in ackTimeouts.values { timer.cancel() }
        ackTimeouts.removeAll()
        let all = pendingAckContinuations
        pendingAckContinuations.removeAll()
        for (_, cont) in all {
            cont.resume(throwing: error)
        }
    }

    private func sendDatagram(_ data: Data, over conn: NWConnection) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            conn.send(content: data, completion: .contentProcessed { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            })
        }
    }

    private static func discoverNWInterface(named bsdName: String, timeoutSeconds: TimeInterval) async -> NWInterface? {
        let queue = DispatchQueue(label: "com.multiflow.transport.iflookup", qos: .utility)
        let monitors = [
            NWPathMonitor(),
            NWPathMonitor(requiredInterfaceType: .wifi),
            NWPathMonitor(requiredInterfaceType: .wiredEthernet),
            NWPathMonitor(requiredInterfaceType: .cellular)
        ]

        defer {
            for m in monitors { m.cancel() }
        }

        for m in monitors {
            m.start(queue: queue)
        }

        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while Date() < deadline && !Task.isCancelled {
            for m in monitors {
                if let match = m.currentPath.availableInterfaces.first(where: { $0.name == bsdName }) {
                    return match
                }
            }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        return nil
    }
}

private final class UDPConnectGuard: @unchecked Sendable {
    private let lock = NSLock()
    private var claimed = false

    func claim() -> Bool {
        lock.withLock {
            guard !claimed else { return false }
            claimed = true
            return true
        }
    }
}
