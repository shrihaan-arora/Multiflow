import Foundation
import NetworkExtension
import OSLog

/// Abstraction over `NEPacketTunnelFlow` for deterministic unit testing without VPN entitlements.
public protocol PacketFlowEndpoint: Sendable {
    func readPackets() async -> [(data: Data, protocolNumber: NSNumber)]
    @discardableResult
    func writePackets(_ packets: [Data], withProtocols protocols: [NSNumber]) -> Bool
}

/// Live `NEPacketTunnelFlow` adapter for macOS 15+ (not activated until relay TUN and signing are ready).
public final class NEPacketTunnelFlowAdapter: PacketFlowEndpoint, @unchecked Sendable {
    private let packetFlow: NEPacketTunnelFlow

    public init(packetFlow: NEPacketTunnelFlow) {
        self.packetFlow = packetFlow
    }

    public func readPackets() async -> [(data: Data, protocolNumber: NSNumber)] {
        await withCheckedContinuation { continuation in
            packetFlow.readPacketObjects { packets in
                let mapped = packets.map { ($0.data, NSNumber(value: $0.protocolFamily)) }
                continuation.resume(returning: mapped)
            }
        }
    }

    public func writePackets(_ packets: [Data], withProtocols protocols: [NSNumber]) -> Bool {
        guard packets.count == protocols.count, !packets.isEmpty else { return false }
        let objects = zip(packets, protocols).map {
            NEPacket(data: $0.0, protocolFamily: sa_family_t($0.1.uint8Value))
        }
        return packetFlow.writePacketObjects(objects)
    }
}

/// Transport-layer contract bridging validated IP packets to/from the encrypted Multiflow transport.
/// Note: `MultiflowTransport.TransportClient` currently transfers discrete application messages and does not
/// yet carry raw IP packet streams without coordinated Linux `tun0` egress in `Relay/`.
public protocol TunnelPacketTransport: Sendable {
    func sendPacket(_ packet: ValidatedIPPacket) async throws
    func receivePacket() async throws -> Data
    func close() async
}

/// Privacy-safe telemetry snapshot for `PacketFlowBridge`.
public struct PacketFlowBridgeMetrics: Sendable, Equatable {
    public var validation: PacketValidationMetrics = PacketValidationMetrics()
    public var outboundEnqueued: UInt64 = 0
    public var outboundForwarded: UInt64 = 0
    public var outboundDropped: UInt64 = 0
    public var inboundForwarded: UInt64 = 0
    public var inboundDropped: UInt64 = 0
    public var transportFailures: UInt64 = 0

    public init() {}
}

/// Transport-independent bridge between `PacketFlowEndpoint` and `TunnelPacketTransport`
/// with bounded queuing, header validation, and clean cancellation.
public actor PacketFlowBridge {
    private static let logger = Logger(subsystem: "com.multiflow.app.packet-tunnel", category: "PacketFlowBridge")

    private let packetFlow: any PacketFlowEndpoint
    private let transport: any TunnelPacketTransport
    private let validator: PacketValidator
    private let outboundQueue: BoundedPacketQueue<ValidatedIPPacket>
    private let inboundQueue: BoundedPacketQueue<ValidatedIPPacket>
    private let onTransportFailure: (@Sendable (Error) -> Void)?

    private var metrics = PacketFlowBridgeMetrics()
    private var outboundReadTask: Task<Void, Never>?
    private var outboundDrainTask: Task<Void, Never>?
    private var inboundTask: Task<Void, Never>?
    private var isRunning = false

    public init(
        packetFlow: any PacketFlowEndpoint,
        transport: any TunnelPacketTransport,
        validator: PacketValidator = PacketValidator(),
        maxQueuedPackets: Int = 256,
        maxQueuedBytes: Int = 512 * 1024,
        onTransportFailure: (@Sendable (Error) -> Void)? = nil
    ) {
        self.packetFlow = packetFlow
        self.transport = transport
        self.validator = validator
        self.outboundQueue = BoundedPacketQueue(
            maxPackets: maxQueuedPackets,
            maxBytes: maxQueuedBytes,
            overflowPolicy: .dropOldest
        )
        self.inboundQueue = BoundedPacketQueue(
            maxPackets: maxQueuedPackets,
            maxBytes: maxQueuedBytes,
            overflowPolicy: .dropOldest
        )
        self.onTransportFailure = onTransportFailure
    }

    public func start() {
        guard !isRunning else { return }
        isRunning = true
        outboundQueue.reopen()
        inboundQueue.reopen()

        outboundReadTask = Task { [weak self] in
            await self?.runOutboundReadLoop()
        }
        outboundDrainTask = Task { [weak self] in
            await self?.runOutboundDrainLoop()
        }
        inboundTask = Task { [weak self] in
            await self?.runInboundLoop()
        }
    }

    public func stop() async {
        guard isRunning else { return }
        isRunning = false

        outboundReadTask?.cancel()
        outboundDrainTask?.cancel()
        inboundTask?.cancel()

        outboundQueue.close()
        inboundQueue.close()
        await transport.close()

        await outboundReadTask?.value
        await outboundDrainTask?.value
        await inboundTask?.value

        outboundReadTask = nil
        outboundDrainTask = nil
        inboundTask = nil
    }

    public func metricsSnapshot() -> PacketFlowBridgeMetrics {
        metrics
    }

    public func runningState() -> Bool {
        isRunning
    }

    public func outboundQueueStats() -> BoundedQueueStats {
        outboundQueue.stats()
    }

    private func runOutboundReadLoop() async {
        while !Task.isCancelled && isRunning {
            let batch = await packetFlow.readPackets()
            if Task.isCancelled || !isRunning { break }
            if batch.isEmpty {
                await Task.yield()
                continue
            }

            for item in batch {
                if Task.isCancelled || !isRunning { break }
                do {
                    let packet = try validator.validate(item.data)
                    recordAccepted(packet)
                    if outboundQueue.enqueue(packet, byteCount: packet.rawData.count) {
                        metrics.outboundEnqueued &+= 1
                    } else {
                        metrics.outboundDropped &+= 1
                    }
                } catch let error as PacketValidationError {
                    recordValidationError(error)
                } catch {
                    metrics.validation.rejectedMalformed &+= 1
                }
            }
        }
    }

    private func runOutboundDrainLoop() async {
        while !Task.isCancelled && isRunning {
            guard let next = outboundQueue.dequeue() else {
                try? await Task.sleep(nanoseconds: 2_000_000)
                continue
            }
            do {
                try await transport.sendPacket(next)
                metrics.outboundForwarded &+= 1
            } catch is CancellationError {
                break
            } catch {
                metrics.transportFailures &+= 1
                Self.logger.error("Outbound packet transport failure: \(error.localizedDescription, privacy: .public)")
                onTransportFailure?(error)
                break
            }
        }
    }

    private func runInboundLoop() async {
        while !Task.isCancelled && isRunning {
            do {
                let raw = try await transport.receivePacket()
                if Task.isCancelled || !isRunning { break }
                let packet = try validator.validate(raw)
                recordAccepted(packet)
                if inboundQueue.enqueue(packet, byteCount: packet.rawData.count) {
                    if let ready = inboundQueue.dequeue() {
                        let wrote = packetFlow.writePackets([ready.rawData], withProtocols: [ready.family.protocolNumber])
                        if wrote {
                            metrics.inboundForwarded &+= 1
                        } else {
                            metrics.inboundDropped &+= 1
                        }
                    }
                } else {
                    metrics.inboundDropped &+= 1
                }
            } catch is CancellationError {
                break
            } catch let error as PacketValidationError {
                recordValidationError(error)
            } catch {
                metrics.transportFailures &+= 1
                Self.logger.error("Inbound packet transport failure: \(error.localizedDescription, privacy: .public)")
                onTransportFailure?(error)
                break
            }
        }
    }

    private func recordAccepted(_ packet: ValidatedIPPacket) {
        switch packet.family {
        case .ipv4: metrics.validation.acceptedIPv4 &+= 1
        case .ipv6: metrics.validation.acceptedIPv6 &+= 1
        }
        metrics.validation.bytesAccepted &+= UInt64(packet.rawData.count)
    }

    private func recordValidationError(_ error: PacketValidationError) {
        switch error {
        case .oversizedPacket:
            metrics.validation.rejectedOversized &+= 1
        case .emptyPacket, .unsupportedIPVersion, .truncatedHeader, .invalidIPv4IHL, .invalidDeclaredLength:
            metrics.validation.rejectedMalformed &+= 1
        }
    }
}
