import Foundation
import CryptoKit

/// Errors emitted by `TransportClient`.
public enum TransportClientError: Error, LocalizedError, Equatable {
    case transportDisabled
    case noEligiblePaths
    case transferIncomplete(missingFrames: Int)

    public var errorDescription: String? {
        switch self {
        case .transportDisabled:
            return "Experimental multipath transport is disabled in configuration"
        case .noEligiblePaths:
            return "No eligible transport paths available under current cellular/health policy"
        case .transferIncomplete(let missing):
            return "Transfer finished with \(missing) unacknowledged/missing frames"
        }
    }
}

/// Experimental multipath transport client orchestrating X25519 session setup,
/// MTU frame splitting, path scheduling, failover/recovery, and telemetry streaming.
public actor TransportClient {
    private var configuration: TransportConfiguration
    private let origin: TransportEnvironmentOrigin
    private let relay: TransportRelay
    private var paths: [UInt8: any TransportPathLink] = [:]
    private var scheduler = TransportPathScheduler()
    private var session: TransportSession?
    private var currentSnapshot: TransportMetricsSnapshot
    private var continuations: [UUID: AsyncStream<TransportMetricsSnapshot>.Continuation] = [:]
    private var terminatedBeforeRegistration: Set<UUID> = []

    public init(
        configuration: TransportConfiguration = .disabledDefault,
        origin: TransportEnvironmentOrigin = .simulated,
        relay: TransportRelay = TransportRelay()
    ) {
        self.configuration = configuration
        self.origin = origin
        self.relay = relay
        self.currentSnapshot = TransportMetricsSnapshot(
            sessionState: .idle,
            origin: origin
        )
    }

    public func registerPath(_ path: any TransportPathLink) async {
        paths[path.pathId] = path
        await refreshTelemetry(lastDurationMs: nil)
    }

    public func removePath(pathId: UInt8) async {
        if let existing = paths.removeValue(forKey: pathId) {
            await existing.close()
        }
        await refreshTelemetry(lastDurationMs: nil)
    }

    public func updateConfiguration(_ newConfig: TransportConfiguration) async {
        self.configuration = newConfig
        await refreshTelemetry(lastDurationMs: nil)
    }

    /// Establishes an X25519 + HKDF-SHA256 authenticated multipath session with the target relay.
    public func establishSession() async throws -> UInt64 {
        guard configuration.mode != .disabled else {
            throw TransportClientError.transportDisabled
        }

        let sid = UInt64.random(in: 1...UInt64.max)
        let clientPriv = Curve25519.KeyAgreement.PrivateKey()
        let handshake = TransportHandshakeInit(
            sessionId: sid,
            clientEphemeralPublicKeyRaw: clientPriv.publicKey.rawRepresentation
        )
        let (ack, _, _) = try await relay.acceptHandshake(handshake)
        let relayPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ack.relayEphemeralPublicKeyRaw)
        let shared = try clientPriv.sharedSecretFromKeyAgreement(with: relayPub)
        let ciphers = TransportSession.deriveSessionCiphers(sharedSecret: shared, sessionId: sid)

        self.session = TransportSession(
            sessionId: sid,
            clientToRelayCipher: ciphers.clientToRelay,
            relayToClientCipher: ciphers.relayToClient
        )
        await refreshTelemetry(lastDurationMs: nil)
        return sid
    }

    /// Transmits a complete payload across available paths, automatically retrying dropped frames
    /// across healthy alternate paths so one path failing does not break the transfer.
    public func sendPayload(
        _ payload: Data,
        maxRetriesPerFrame: Int = 3
    ) async throws -> TransportMetricsSnapshot {
        guard configuration.mode != .disabled else {
            throw TransportClientError.transportDisabled
        }
        if session == nil {
            _ = try await establishSession()
        }
        guard let session else {
            throw TransportClientError.noEligiblePaths
        }

        // Split arbitrarily large payloads into safe message blocks (<= 200 fragments each)
        let maxChunk = configuration.maxPayloadPerFrame
        let maxBlockBytes = maxChunk * 200
        var blocks: [Data] = []
        var offset = 0
        if payload.isEmpty {
            blocks = [Data()]
        } else {
            while offset < payload.count {
                let end = min(payload.count, offset + maxBlockBytes)
                blocks.append(payload.subdata(in: offset..<end))
                offset = end
            }
        }

        // Flatten fragments while assigning strictly monotonic sequence numbers
        struct QueuedFrame: Sendable {
            let sequenceNumber: UInt64
            let messageId: UInt32
            let fragmentIndex: UInt8
            let fragmentCount: UInt8
            let payload: Data
        }

        var workItems: [QueuedFrame] = []
        for block in blocks {
            let fragments = try FrameEncoder.fragment(payload: block, maxPayloadPerFrame: maxChunk)
            let msgId = await session.nextMessageId()
            let count = UInt8(fragments.count)
            for (idx, chunk) in fragments.enumerated() {
                let seq = await session.nextSequence()
                workItems.append(
                    QueuedFrame(
                        sequenceNumber: seq,
                        messageId: msgId,
                        fragmentIndex: UInt8(idx),
                        fragmentCount: count,
                        payload: chunk
                    )
                )
            }
        }

        let clock = ContinuousClock()
        let transferStart = clock.now
        var unacknowledged: Set<UInt64> = Set(workItems.map(\.sequenceNumber))

        // Dispatch concurrently up to available path inflight budgets, draining & retrying drops onto healthy paths.
        var pending = workItems
        var attemptsRemaining: [UInt64: Int] = Dictionary(uniqueKeysWithValues: workItems.map { ($0.sequenceNumber, maxRetriesPerFrame + 1) })

        while !pending.isEmpty {
            let pathMetrics = await collectPathMetrics()
            var nextRound: [QueuedFrame] = []
            var batchAssignments: [(QueuedFrame, [UInt8])] = []

            for item in pending {
                let selected = scheduler.selectPaths(from: pathMetrics, configuration: configuration)
                if selected.isEmpty {
                    // Fail fast if absolutely no eligible paths remain under policy
                    let hasAnyUsable = pathMetrics.contains {
                        ($0.health == .active || $0.health == .degraded || $0.health == .recovering) &&
                        (!$0.isMetered || configuration.allowMeteredPaths)
                    }
                    if !hasAnyUsable {
                        throw TransportClientError.noEligiblePaths
                    }
                    nextRound.append(item)
                } else {
                    batchAssignments.append((item, selected))
                }
            }

            if batchAssignments.isEmpty && !nextRound.isEmpty {
                try? await Task.sleep(nanoseconds: 10_000_000)
                pending = nextRound
                continue
            }

            // Execute selected frames in parallel across independent paths!
            let relayRef = self.relay
            let pathsMap = self.paths
            let c2rCipher = session.clientToRelayCipher
            let r2cCipher = session.relayToClientCipher
            let sid = session.sessionId

            let results: [(QueuedFrame, Bool, Bool)] = await withTaskGroup(of: (QueuedFrame, Bool, Bool).self) { group in
                for (item, pathIds) in batchAssignments {
                    for pid in pathIds {
                        guard let link = pathsMap[pid] else { continue }
                        group.addTask {
                            let isLast = (Int(item.fragmentIndex) + 1) == Int(item.fragmentCount)
                            let flags: FrameFlags = isLast ? [.encrypted, .endOfMessage] : [.encrypted]
                            guard let wire = try? FrameEncoder.encode(
                                frameType: .data,
                                flags: flags,
                                sessionId: sid,
                                pathId: pid,
                                fragmentIndex: item.fragmentIndex,
                                fragmentCount: item.fragmentCount,
                                sequenceNumber: item.sequenceNumber,
                                messageId: item.messageId,
                                payload: item.payload,
                                cipher: c2rCipher
                            ) else {
                                return (item, false, false)
                            }

                            let outcome = await link.transmit(wireFrame: wire) { frameBytes, incomingPathId in
                                await relayRef.ingestWireFrame(frameBytes, fromPathId: incomingPathId)
                            }

                            switch outcome {
                            case .delivered(let ackWire, _):
                                if let ackWire,
                                   let decodedAck = try? FrameDecoder.decode(wireData: ackWire, cipher: r2cCipher, requireEncryption: true),
                                   decodedAck.header.frameType == .ack,
                                   let payload = try? JSONDecoder().decode(TransportAckPayload.self, from: decodedAck.payload),
                                   payload.acknowledgedSequence == item.sequenceNumber {
                                    return (item, true, false)
                                }
                                return (item, false, false)
                            case .rejectedBackpressure:
                                return (item, false, true)
                            case .droppedInTransit, .pathDisconnected:
                                return (item, false, false)
                            }
                        }
                    }
                }

                var collected: [(QueuedFrame, Bool, Bool)] = []
                for await tuple in group {
                    collected.append(tuple)
                }
                return collected
            }

            // Evaluate acknowledgments and queue failed/dropped frames for failover retry
            var batchSuccesses = Set<UInt64>()
            for (item, ok, _) in results where ok {
                batchSuccesses.insert(item.sequenceNumber)
                unacknowledged.remove(item.sequenceNumber)
            }

            var seenInNextRound = Set<UInt64>()
            for (item, ok, wasBackpressure) in results where !ok {
                if batchSuccesses.contains(item.sequenceNumber) || seenInNextRound.contains(item.sequenceNumber) {
                    continue
                }
                if wasBackpressure {
                    seenInNextRound.insert(item.sequenceNumber)
                    nextRound.append(item)
                    continue
                }
                let rem = (attemptsRemaining[item.sequenceNumber] ?? 1) - 1
                attemptsRemaining[item.sequenceNumber] = rem
                if rem > 0 {
                    seenInNextRound.insert(item.sequenceNumber)
                    nextRound.append(item)
                }
            }

            pending = nextRound
        }

        // Flush any remaining reorder window gaps on relay before finalizing
        let flushTime = Date().addingTimeInterval((configuration.reorderTimeoutMilliseconds / 1000.0) + 0.05)
        await relay.flushExpiredGaps(for: session.sessionId, now: flushTime)

        let duration = transferStart.duration(to: clock.now)
        let durationMs = Double(duration.components.seconds) * 1000.0 + Double(duration.components.attoseconds) / 1e15

        let snap = await refreshTelemetry(lastDurationMs: durationMs)
        if !unacknowledged.isEmpty {
            throw TransportClientError.transferIncomplete(missingFrames: unacknowledged.count)
        }
        return snap
    }

    public func closeSession() async {
        if let sid = session?.sessionId {
            await relay.closeSession(sid)
        }
        for link in paths.values {
            await link.close()
        }
        session = nil
        await refreshTelemetry(lastDurationMs: nil, overrideSessionState: .closed)
    }

    public func snapshot() -> TransportMetricsSnapshot {
        currentSnapshot
    }

    public nonisolated func metricsUpdates() -> AsyncStream<TransportMetricsSnapshot> {
        let id = UUID()
        return AsyncStream { continuation in
            Task { await self.registerStream(id: id, continuation: continuation) }
            continuation.onTermination = { [weak self] _ in
                Task { await self?.unregisterStream(id: id) }
            }
        }
    }

    // MARK: - Telemetry Assembly

    private func collectPathMetrics() async -> [TransportPathMetrics] {
        var result: [TransportPathMetrics] = []
        for id in paths.keys.sorted() {
            if let link = paths[id] {
                result.append(await link.currentMetrics())
            }
        }
        return result
    }

    @discardableResult
    private func refreshTelemetry(
        lastDurationMs: Double?,
        overrideSessionState: TransportSessionState? = nil
    ) async -> TransportMetricsSnapshot {
        let pathMetrics = await collectPathMetrics()
        let relayStats: (
            receivedFrames: UInt64,
            invalidFramesRejected: UInt64,
            duplicatesDropped: UInt64,
            missingSkipped: UInt64,
            outOfOrderFrames: UInt64,
            bufferedCount: Int,
            observedPaths: Set<UInt8>
        )?
        if let sid = session?.sessionId {
            relayStats = await relay.sessionStats(for: sid)
        } else {
            relayStats = nil
        }

        let totalSent = pathMetrics.reduce(UInt64(0)) { $0 + $1.framesSent }
        let totalDeliveredBytes = pathMetrics.reduce(UInt64(0)) { $0 + $1.bytesDelivered }
        let activeCount = pathMetrics.filter { $0.health == .active }.count

        let resolvedState: TransportSessionState
        if let overrideSessionState {
            resolvedState = overrideSessionState
        } else if configuration.mode == .disabled {
            resolvedState = .idle
        } else if session == nil {
            resolvedState = .idle
        } else if activeCount == 0 {
            resolvedState = .degraded
        } else {
            resolvedState = .active
        }

        let aggregateBps: Double
        if let durationMs = lastDurationMs, durationMs > 0 {
            aggregateBps = Double(totalDeliveredBytes) / (durationMs / 1000.0)
        } else {
            aggregateBps = pathMetrics.filter { $0.health == .active }.reduce(0.0) { $0 + $1.observedThroughputBytesPerSecond }
        }

        let snapshot = TransportMetricsSnapshot(
            sessionId: session?.sessionId,
            sessionState: resolvedState,
            origin: origin,
            relayStatus: session == nil ? "Disconnected" : (origin == .simulated ? "In-Process Simulated Relay Ready" : "Local Loopback Relay Active"),
            paths: pathMetrics,
            totalFramesSent: totalSent,
            totalFramesReceived: relayStats?.receivedFrames ?? 0,
            totalBytesDelivered: totalDeliveredBytes,
            duplicateFramesDropped: relayStats?.duplicatesDropped ?? 0,
            missingFramesSkipped: relayStats?.missingSkipped ?? 0,
            outOfOrderFramesReordered: relayStats?.outOfOrderFrames ?? 0,
            aggregateThroughputBytesPerSecond: aggregateBps,
            reassemblyBufferOccupancy: relayStats?.bufferedCount ?? 0,
            lastTransferDurationMilliseconds: lastDurationMs
        )
        self.currentSnapshot = snapshot
        for cont in continuations.values {
            cont.yield(snapshot)
        }
        return snapshot
    }

    private func registerStream(id: UUID, continuation: AsyncStream<TransportMetricsSnapshot>.Continuation) {
        if terminatedBeforeRegistration.remove(id) != nil {
            continuation.finish()
            return
        }
        continuations[id] = continuation
        continuation.yield(currentSnapshot)
    }

    private func unregisterStream(id: UUID) {
        if continuations.removeValue(forKey: id) == nil {
            terminatedBeforeRegistration.insert(id)
        }
    }
}
