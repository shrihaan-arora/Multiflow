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

    public var errorDescription: String? {
        switch self {
        case .interfaceBindingUnavailable(let bsd):
            return "OS NWInterface handle unavailable for \(bsd); refused silent fallback"
        case .pathDisconnected(let msg):
            return "Path disconnected: \(msg)"
        case .invalidEndpoint:
            return "Invalid relay UDP endpoint"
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
    func transmit(
        wireFrame: Data,
        forwardToRelay: @escaping @Sendable (Data, UInt8) async -> Data?
    ) async -> PathSendOutcome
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
/// packet loss, duplicate delivery, backpressure, corruption injection, disconnect, and recovery.
public actor SimulatedTransportPath: TransportPathLink {
    public nonisolated let pathId: UInt8
    public nonisolated let label: String
    public nonisolated let interfaceName: String
    public nonisolated let isMetered: Bool
    public nonisolated let osBindingConfirmed: Bool = false

    private var profile: SimulatedPathProfile
    private var health: TransportPathHealth
    private var ewmaRTTMs: Double
    private var smoothedJitterMs: Double = 0
    private var lastRTTMs: Double?
    private var framesSent: UInt64 = 0
    private var framesDelivered: UInt64 = 0
    private var framesDropped: UInt64 = 0
    private var bytesSent: UInt64 = 0
    private var bytesDelivered: UInt64 = 0
    private var inflightCount: Int = 0
    private var consecutiveFailures: Int = 0
    private var lastActivityAt: Date?
    private var observedThroughputBps: Double = 0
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
        self.ewmaRTTMs = profile.baseLatencyMilliseconds
        self.delayScale = max(0.0, delayScale)
    }

    public func updateProfile(_ newProfile: SimulatedPathProfile) {
        let wasConnected = self.profile.isConnected
        self.profile = newProfile
        if !newProfile.isConnected {
            self.health = .disconnected
        } else if !wasConnected && newProfile.isConnected {
            self.consecutiveFailures = 0
            self.health = .active
        }
    }

    public func setConnected(_ connected: Bool) {
        profile.isConnected = connected
        if !connected {
            health = .disconnected
        } else {
            consecutiveFailures = 0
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
            ewmaRTTMilliseconds: ewmaRTTMs,
            jitterMilliseconds: smoothedJitterMs,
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
        forwardToRelay: @escaping @Sendable (Data, UInt8) async -> Data?
    ) async -> PathSendOutcome {
        guard profile.isConnected else {
            health = .disconnected
            return .pathDisconnected(reason: "\(label) simulated link disconnected")
        }
        guard inflightCount < profile.maxInflight else {
            health = .congested
            return .rejectedBackpressure
        }

        inflightCount += 1
        defer {
            inflightCount = max(0, inflightCount - 1)
            if profile.isConnected && health == .congested && inflightCount < profile.maxInflight {
                health = consecutiveFailures > 0 ? .degraded : .active
            }
        }

        framesSent += 1
        bytesSent += UInt64(wireFrame.count)
        let attemptNumber = Int(framesSent)

        // Serialization pacing + deterministic propagation RTT + pseudo-jitter wave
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
        let simulatedRTTMs = propagationMs + (Double(waitNanos) / 1_000_000.0 / max(0.05, delayScale)) * 0.1

        if waitNanos > 0 {
            try? await Task.sleep(nanoseconds: UInt64(waitNanos))
        }

        guard profile.isConnected else {
            framesDropped += 1
            consecutiveFailures += 1
            health = .disconnected
            return .pathDisconnected(reason: "\(label) dropped mid-flight")
        }

        // Scripted packet drop check
        if dropNextCount > 0 {
            dropNextCount -= 1
            return recordDrop(reason: "Injected frame drop")
        }
        if let everyN = profile.deterministicLossEveryNFrames, everyN > 0, (attemptNumber % everyN) == 0 {
            return recordDrop(reason: "Simulated deterministic path packet loss (1/\(everyN))")
        }

        // Scripted wire corruption check (must be caught by FrameDecoder ChaCha20-Poly1305 AEAD)
        var payloadToRelay = wireFrame
        if corruptNextCount > 0 {
            corruptNextCount -= 1
            if !payloadToRelay.isEmpty {
                payloadToRelay[payloadToRelay.count - 1] ^= 0xFF
            }
        }

        // Optional duplicate frame injection
        if let dupN = profile.duplicateEveryNFrames, dupN > 0, (attemptNumber % dupN) == 0 {
            _ = await forwardToRelay(payloadToRelay, pathId)
        }

        let ackData = await forwardToRelay(payloadToRelay, pathId)

        framesDelivered += 1
        bytesDelivered += UInt64(wireFrame.count)
        consecutiveFailures = 0
        lastActivityAt = Date()
        health = .active

        // EWMA RTT & RFC 3550 smoothed jitter
        ewmaRTTMs = ewmaRTTMs * 0.75 + simulatedRTTMs * 0.25
        if let prev = lastRTTMs {
            let diff = abs(simulatedRTTMs - prev)
            smoothedJitterMs = smoothedJitterMs + (diff - smoothedJitterMs) / 16.0
        }
        lastRTTMs = simulatedRTTMs
        observedThroughputBps = profile.throughputBytesPerSecond

        return .delivered(ackWireData: ackData, rttMilliseconds: simulatedRTTMs)
    }

    private func recordDrop(reason: String) -> PathSendOutcome {
        framesDropped += 1
        consecutiveFailures += 1
        health = consecutiveFailures >= 3 ? .failed : .degraded
        return .droppedInTransit(reason: reason)
    }

    public func close() async {
        profile.isConnected = false
        health = .disconnected
    }
}

/// Real `Network.framework` UDP path strictly pinned to an OS `NWInterface` (or `lo0` loopback for local harness).
/// Refuses to transmit over any interface whose BSD name does not match the requested `interfaceName`.
public actor InterfacePinnedUDPPath: TransportPathLink {
    public nonisolated let pathId: UInt8
    public nonisolated let label: String
    public nonisolated let interfaceName: String
    public nonisolated let isMetered: Bool
    public private(set) var osBindingConfirmed: Bool = false

    private let host: String
    private let port: UInt16
    private let allowLoopbackWithoutNWInterface: Bool
    private var connection: NWConnection?
    private var health: TransportPathHealth = .initializing
    private var ewmaRTTMs: Double = 10.0
    private var jitterMs: Double = 0
    private var lastRTTMs: Double?
    private var framesSent: UInt64 = 0
    private var framesDelivered: UInt64 = 0
    private var framesDropped: UInt64 = 0
    private var bytesSent: UInt64 = 0
    private var bytesDelivered: UInt64 = 0
    private var inflightCount: Int = 0
    private var lastActivityAt: Date?
    private let queue = DispatchQueue(label: "com.multiflow.transport.udp", qos: .userInitiated)

    public init(
        pathId: UInt8,
        label: String,
        interfaceName: String,
        isMetered: Bool,
        relayHost: String,
        relayPort: UInt16,
        allowLoopbackWithoutNWInterface: Bool = true
    ) {
        self.pathId = pathId
        self.label = label
        self.interfaceName = interfaceName
        self.isMetered = isMetered
        self.host = relayHost
        self.port = relayPort
        self.allowLoopbackWithoutNWInterface = allowLoopbackWithoutNWInterface
    }

    /// Resolves and verifies the OS `NWInterface` handle and establishes the UDP `NWConnection`.
    public func connect(timeoutSeconds: TimeInterval = 3.0) async throws {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            health = .failed
            throw TransportPathError.invalidEndpoint
        }

        let params = NWParameters.udp
        params.allowLocalEndpointReuse = true

        if interfaceName == "lo0" && allowLoopbackWithoutNWInterface {
            // Local loopback relay harness (`127.0.0.1`) runs over loopback directly.
            osBindingConfirmed = true
        } else {
            guard let nwInterface = await Self.discoverNWInterface(named: interfaceName, timeoutSeconds: 1.5) else {
                osBindingConfirmed = false
                health = .failed
                throw TransportPathError.interfaceBindingUnavailable(interfaceName)
            }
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

            conn.stateUpdateHandler = { state in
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
        health = .active
    }

    public func currentMetrics() async -> TransportPathMetrics {
        TransportPathMetrics(
            pathId: pathId,
            label: label,
            interfaceName: interfaceName,
            osBindingConfirmed: osBindingConfirmed,
            isMetered: isMetered,
            health: health,
            ewmaRTTMilliseconds: ewmaRTTMs,
            jitterMilliseconds: jitterMs,
            framesSent: framesSent,
            framesDelivered: framesDelivered,
            framesDropped: framesDropped,
            bytesSent: bytesSent,
            bytesDelivered: bytesDelivered,
            observedThroughputBytesPerSecond: ewmaRTTMs > 0 ? (Double(bytesDelivered) / max(0.05, ewmaRTTMs / 1000.0)) : 0,
            inflightCount: inflightCount,
            lastActivityAt: lastActivityAt
        )
    }

    public func transmit(
        wireFrame: Data,
        forwardToRelay: @escaping @Sendable (Data, UInt8) async -> Data?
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
            try await sendDatagram(wireFrame, over: conn)
            let ack = try await receiveDatagram(over: conn, timeoutSeconds: 1.5)
            let elapsed = start.duration(to: clock.now)
            let rttMs = Double(elapsed.components.seconds) * 1000.0 + Double(elapsed.components.attoseconds) / 1e15

            framesDelivered += 1
            bytesDelivered += UInt64(wireFrame.count)
            lastActivityAt = Date()
            health = .active
            ewmaRTTMs = ewmaRTTMs * 0.75 + rttMs * 0.25
            if let prev = lastRTTMs {
                jitterMs = jitterMs + (abs(rttMs - prev) - jitterMs) / 16.0
            }
            lastRTTMs = rttMs

            return .delivered(ackWireData: ack, rttMilliseconds: rttMs)
        } catch {
            framesDropped += 1
            health = .degraded
            return .droppedInTransit(reason: error.localizedDescription)
        }
    }

    public func close() async {
        connection?.cancel()
        connection = nil
        health = .disconnected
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

    private func receiveDatagram(over conn: NWConnection, timeoutSeconds: TimeInterval) async throws -> Data? {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data?, Error>) in
            let guardBox = UDPConnectGuard()
            queue.asyncAfter(deadline: .now() + timeoutSeconds) {
                if guardBox.claim() {
                    continuation.resume(returning: nil)
                }
            }
            conn.receiveMessage { content, _, _, error in
                if guardBox.claim() {
                    if let error {
                        continuation.resume(throwing: error)
                    } else {
                        continuation.resume(returning: content)
                    }
                }
            }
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
        while Date() < deadline {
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
