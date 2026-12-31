import Foundation
import CryptoKit

/// Errors emitted by `TransportClient`.
public enum TransportClientError: Error, LocalizedError, Equatable {
    case transportDisabled
    case noEligiblePaths
    case transferIncomplete(missingFrames: Int)
    case sequenceExhausted
    case handshakeFailed(String)

    public var errorDescription: String? {
        switch self {
        case .transportDisabled:
            return "Experimental multipath transport is disabled in configuration"
        case .noEligiblePaths:
            return "No eligible transport paths available under current cellular/health policy"
        case .transferIncomplete(let missing):
            return "Transfer finished with \(missing) unacknowledged/missing frames"
        case .sequenceExhausted:
            return "Session packet sequence budget reached; establish a new session"
        case .handshakeFailed(let msg):
            return "Authenticated session handshake failed: \(msg)"
        }
    }
}

/// Experimental multipath transport client orchestrating Ed25519-pinned X25519 + HKDF-SHA256
/// session setup, MTU frame splitting, unequal-path scheduling, unique-nonce retransmissions,
/// failover/recovery, and rich telemetry streaming.
/// Works seamlessly against either an in-process `TransportRelay` OR an external UDP relay process.
public actor TransportClient {
    private var meter: BenchmarkMeter?
    func measure(with meter: BenchmarkMeter) { self.meter = meter }

    func downloadChannels(bytes: Int, seconds: Int) async throws -> [DownloadChannel] {
        guard let session, let meter, authStatus == .mutualAuthenticated,
              configuration.preSharedKey != nil, configuration.requireRelayAuthentication,
              configuration.relayIdentityPublicKey != nil else { throw DownloadError.invalid }
        var channels = [DownloadChannel]()
        for id in paths.keys.sorted() {
            guard let link = paths[id], !link.isMetered || configuration.allowMeteredPaths else { continue }
            do {
                let channel = try await DownloadChannel.negotiate(link, session: session, meter: meter,
                                                                  bytes: bytes, seconds: seconds)
                channels.append(channel)
            } catch DownloadError.noResponse {
                // A failed return-route check takes only this socket out of service.
                await removePath(pathId: id)
            }
        }
        guard !channels.isEmpty else { throw DownloadError.noResponse }
        await meter.confirmDownload()
        return channels
    }

    func benchmarkBatch(_ payload: Data, direction: BenchmarkDirection, channels: [DownloadChannel]) async throws {
        switch direction {
        case .upload: _ = try await sendPayload(payload, maxRetriesPerFrame: 2)
        case .download: try await DownloadChannel.receive(channels)
        case .both:
            // A budget stop must drain already admitted packets in both directions.
            try await withThrowingTaskGroup(of: Void.self) { group in
                group.addTask {
                    do { try await DownloadChannel.receive(channels, maxFrames: 12) }
                    catch RunLimit.reached {}
                }
                group.addTask {
                    do { _ = try await self.sendPayload(payload, maxRetriesPerFrame: 2) }
                    catch RunLimit.reached {}
                }
                try await group.waitForAll()
            }
            if await meter?.finished == true { throw RunLimit.reached }
        }
    }

    private var configuration: TransportConfiguration
    private let origin: TransportEnvironmentOrigin
    private let relay: TransportRelay?
    private var paths: [UInt8: any TransportPathLink] = [:]
    private var scheduler = TransportPathScheduler()
    private var session: TransportSession?
    private var authStatus: TransportAuthenticationStatus = .unauthenticated
    private var recentErrors: [String] = []
    private var recoveryStateLabel: String = "Nominal"
    private var currentSnapshot: TransportMetricsSnapshot
    private var continuations: [UUID: AsyncStream<TransportMetricsSnapshot>.Continuation] = [:]
    private var terminatedBeforeRegistration: Set<UUID> = []
    private var inboundDataHandler: (@Sendable (Data, UInt8) async -> Void)?

    public init(
        configuration: TransportConfiguration = .disabledDefault,
        origin: TransportEnvironmentOrigin = .simulated,
        relay: TransportRelay? = TransportRelay()
    ) {
        self.configuration = configuration
        self.origin = origin
        self.relay = relay
        self.currentSnapshot = TransportMetricsSnapshot(
            sessionState: .idle,
            authenticationStatus: .unauthenticated,
            origin: origin
        )
    }

    public func registerPath(_ path: any TransportPathLink) async {
        paths[path.pathId] = path
        if let udpPath = path as? InterfacePinnedUDPPath {
            await udpPath.setInboundDatagramHandler(inboundDataHandler)
        }
        await refreshTelemetry(lastDurationMs: nil)
    }

    public func registerInboundDataHandler(_ handler: (@Sendable (Data, UInt8) async -> Void)?) async {
        inboundDataHandler = handler
        for path in paths.values {
            if let udpPath = path as? InterfacePinnedUDPPath {
                await udpPath.setInboundDatagramHandler(handler)
            }
        }
    }

    private var isSessionAuthenticated: Bool {
        authStatus == .mutualAuthenticated || authStatus == .authenticatedPinnedRelay
    }

    public func activeSessionSecurityContext() -> (
        sessionId: UInt64,
        clientToRelayCipher: FrameCipherContext,
        relayToClientCipher: FrameCipherContext
    )? {
        guard isSessionAuthenticated, let session else { return nil }
        return (session.sessionId, session.clientToRelayCipher, session.relayToClientCipher)
    }

    public func hasEligiblePath(allowWiFi: Bool, allowMeteredUSB: Bool) async -> Bool {
        for link in paths.values {
            let permitted = link.isMetered ? allowMeteredUSB : allowWiFi
            guard permitted else { continue }
            let health = await link.currentMetrics().health
            if health == .active || health == .degraded || health == .recovering || health == .congested {
                return true
            }
        }
        return false
    }

    /// Sends an authenticated 36-byte ACK for a received R2C DATA frame without awaiting an ACK back
    /// (preventing bidirectional ACK loops per `FORWARDING_CONTRACT.md`).
    public func sendAuthenticatedAck(
        acknowledgedPacketSequence: UInt64,
        acknowledgedStreamSequence: UInt64,
        highestContiguousStreamSequence: UInt64,
        overPathId pathId: UInt8
    ) async throws {
        guard isSessionAuthenticated, let session else {
            throw TransportClientError.handshakeFailed("No authenticated session for ACK")
        }
        let targetPath = paths[pathId] ?? paths.values.first
        guard let targetPath else {
            throw TransportClientError.noEligiblePaths
        }
        let ackPayload = TransportAckPayload(
            acknowledgedPacketSequence: acknowledgedPacketSequence,
            acknowledgedStreamSequence: acknowledgedStreamSequence,
            highestContiguousStreamSequence: highestContiguousStreamSequence,
            receivedPathId: targetPath.pathId,
            echoedTimestampNanos: 0
        ).encodeBinary()

        let pktSeq = try await session.nextPacketSequence()
        let ackWire = try FrameEncoder.encode(
            frameType: .ack,
            flags: [.encrypted],
            sessionId: session.sessionId,
            pathId: targetPath.pathId,
            fragmentIndex: 0,
            fragmentCount: 1,
            packetSequence: pktSeq,
            streamSequence: acknowledgedPacketSequence,
            messageId: 0,
            payload: ackPayload,
            cipher: session.clientToRelayCipher
        )

        if let udpPath = targetPath as? InterfacePinnedUDPPath {
            try await udpPath.sendRawDatagram(ackWire)
        } else if let forward = makeForwardClosure() {
            _ = await forward(ackWire, targetPath.pathId)
        }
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

    /// Establishes a cryptographically authenticated session over registered UDP/simulated paths
    /// (verified via pinned Ed25519 relay key + X25519 + HKDF-SHA256 + HMAC confirmation tag).
    public func establishSession() async throws -> UInt64 {
        guard configuration.mode != .disabled else {
            throw TransportClientError.transportDisabled
        }

        let sid = UInt64.random(in: 1...UInt64.max)
        let clientPriv = Curve25519.KeyAgreement.PrivateKey()
        let handshakeInit = try TransportHandshakeInit.createSigned(
            sessionId: sid,
            clientEphemeralPublicKeyRaw: clientPriv.publicKey.rawRepresentation,
            clientSigningKey: configuration.clientSigningPrivateKey,
            preSharedKey: configuration.preSharedKey
        )

        let initFrameWire = try FrameEncoder.encode(
            frameType: .handshakeInit,
            flags: [],
            sessionId: sid,
            pathId: paths.keys.sorted().first ?? 1,
            packetSequence: 1,
            streamSequence: 0,
            messageId: 0,
            payload: handshakeInit.encodeBinary(),
            cipher: nil
        )

        let forwardClosure: (@Sendable (Data, UInt8) async -> Data?)?
        if let relay {
            forwardClosure = { frameBytes, incomingPathId in
                await relay.ingestWireFrame(frameBytes, fromPathId: incomingPathId)
            }
        } else {
            forwardClosure = nil
        }

        // Send handshake wire frame across first eligible path (or direct in-process relay if none registered yet)
        let ackWireData: Data
        if let primaryPath = try? selectHandshakePath() {
            try await meter?.reserve(primaryPath.interfaceName, bytes: initFrameWire.count)
            ackWireData = try await primaryPath.sendHandshake(initFrameWire, forwardToRelay: forwardClosure, timeoutSeconds: 3.0)
            await meter?.reply(primaryPath.interfaceName, bytes: ackWireData.count)
        } else if let forwardClosure, let directAck = await forwardClosure(initFrameWire, 1) {
            ackWireData = directAck
        } else {
            recordError("No eligible path for session handshake")
            authStatus = .failedAuthentication
            await refreshTelemetry(lastDurationMs: nil, overrideSessionState: .failed("No eligible path"))
            throw TransportClientError.noEligiblePaths
        }

        do {
            let decodedAckFrame = try FrameDecoder.decode(wireData: ackWireData, cipher: nil, requireEncryption: false)
            guard decodedAckFrame.header.frameType == .handshakeAck else {
                throw HandshakeAuthenticationError.malformedHandshakePayload
            }
            let ack = try TransportHandshakeAck.decodeBinary(from: decodedAckFrame.payload)

            let expectedPin = configuration.relayIdentityPublicKey ?? relay?.identityPublicKeyRaw
            let ciphers = try TransportSession.verifyRelayAck(
                ack,
                handshakeInit: handshakeInit,
                clientPrivateKey: clientPriv,
                expectedRelayIdentityPublicKey: expectedPin,
                requireRelayAuthentication: configuration.requireRelayAuthentication,
                preSharedKey: configuration.preSharedKey
            )

            let verifiedSession = TransportSession(
                sessionId: sid,
                clientToRelayCipher: ciphers.clientToRelay,
                relayToClientCipher: ciphers.relayToClient,
                relayIdentityPublicKeyRaw: ack.relayIdentityPublicKeyRaw,
                isAuthenticated: true
            )
            self.session = verifiedSession
            self.authStatus = (configuration.preSharedKey != nil || configuration.clientSigningPrivateKey != nil)
                ? .mutualAuthenticated
                : .authenticatedPinnedRelay
            await refreshTelemetry(lastDurationMs: nil)
            return sid
        } catch {
            authStatus = .failedAuthentication
            recordError(error.localizedDescription)
            await refreshTelemetry(lastDurationMs: nil, overrideSessionState: .failed(error.localizedDescription))
            throw error
        }
    }

    private func selectHandshakePath() throws -> any TransportPathLink {
        let sortedIds = paths.keys.sorted()
        for pid in sortedIds {
            if let link = paths[pid], !link.isMetered {
                return link
            }
        }
        if configuration.allowMeteredPaths, let first = sortedIds.first, let link = paths[first] {
            return link
        }
        throw TransportClientError.noEligiblePaths
    }

    /// Sends lightweight encrypted `HEARTBEAT` frames across paths to measure live RTT,
    /// check recovery state, and validate end-to-end encrypted control path continuity.
    public func sendHeartbeats(generation: UInt64 = 1) async -> [UInt8: Double] {
        guard let session else { return [:] }
        let rttsLock = self
        _ = rttsLock
        var rtts: [UInt8: Double] = [:]
        let sid = session.sessionId
        let c2r = session.clientToRelayCipher
        let r2c = session.relayToClientCipher
        let forwardClosure = makeForwardClosure()

        for pid in paths.keys.sorted() {
            guard let link = paths[pid] else { continue }
            let metrics = await link.currentMetrics()
            if metrics.isMetered && !configuration.allowMeteredPaths {
                continue
            }
            guard let pktSeq = try? await session.nextPacketSequence() else { continue }
            let nowNanos = DispatchTime.now().uptimeNanoseconds
            let hb = TransportHeartbeatPayload(clientTimestampNanos: nowNanos, generation: generation)
            guard let wire = try? FrameEncoder.encode(
                frameType: .heartbeat,
                flags: [.encrypted],
                sessionId: sid,
                pathId: pid,
                packetSequence: pktSeq,
                streamSequence: 0,
                messageId: 0,
                payload: hb.encodeBinary(),
                cipher: c2r
            ) else { continue }

            do { try await meter?.reserve(link.interfaceName, bytes: wire.count) } catch { break }
            let outcome = await link.transmit(wireFrame: wire, packetSequence: pktSeq, forwardToRelay: forwardClosure)
            if case .delivered(let ackWire, let rttMs) = outcome,
               let ackWire,
               let decodedAck = try? FrameDecoder.decode(wireData: ackWire, cipher: r2c, requireEncryption: true),
               decodedAck.header.frameType == .ack, decodedAck.header.sessionId == sid,
               let ack = try? TransportAckPayload.decodeBinary(from: decodedAck.payload),
               ack.acknowledgedPacketSequence == pktSeq, ack.receivedPathId == pid,
               await session.acceptIncomingPacketSequence(decodedAck.header.packetSequence) {
                await meter?.reply(link.interfaceName, bytes: ackWire.count)
                rtts[pid] = rttMs
            }
        }
        await refreshTelemetry(lastDurationMs: nil)
        return rtts
    }

    /// Transmits a complete payload across active paths, allocating a **brand-new unique `packetSequence`
    /// (and therefore unique ChaCha20-Poly1305 AEAD nonce)** on every retry while preserving `streamSequence`.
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

        struct QueuedFrame: Sendable {
            let streamSequence: UInt64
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
                let streamSeq = try await session.nextStreamSequence()
                workItems.append(
                    QueuedFrame(
                        streamSequence: streamSeq,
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
        let initialPlannedCount = UInt64(workItems.count)
        var unacknowledged: Set<UInt64> = Set(workItems.map(\.streamSequence))
        var failedAtLeastOnce: Set<UInt64> = []
        var recoveredSet: Set<UInt64> = []
        var retransmittedCount: UInt64 = 0

        var pending = workItems
        var attemptsRemaining: [UInt64: Int] = Dictionary(uniqueKeysWithValues: workItems.map { ($0.streamSequence, maxRetriesPerFrame + 1) })
        var hadFailoverOrRetry = false

        let meter = self.meter
        await meter?.beginBatch()
        while !pending.isEmpty {
            try Task.checkCancellation()
            if await meter?.finished == true { throw RunLimit.reached }
            var projectedMetrics = await collectPathMetrics()
            var nextRound: [QueuedFrame] = []
            var batchAssignments: [(QueuedFrame, [UInt8])] = []

            for item in pending {
                let selected = scheduler.selectPaths(from: projectedMetrics, configuration: configuration)
                if selected.isEmpty {
                    let hasAnyUsable = projectedMetrics.contains {
                        ($0.health == .active || $0.health == .degraded || $0.health == .recovering || $0.health == .congested) &&
                        (!$0.isMetered || (configuration.allowMeteredPaths && configuration.schedulingMode != .unmeteredPrimaryOnly))
                    }
                    if !hasAnyUsable {
                        recoveryStateLabel = "Failed — no eligible paths"
                        recordError("No eligible paths remaining")
                        await refreshTelemetry(lastDurationMs: nil, overrideSessionState: .failed("No eligible paths"))
                        throw TransportClientError.noEligiblePaths
                    }
                    nextRound.append(item)
                } else {
                    batchAssignments.append((item, selected))
                    // Track projected inflight bump within this dispatch wave to avoid burst overshoot past cwnd
                    for pid in selected {
                        if let idx = projectedMetrics.firstIndex(where: { $0.pathId == pid }) {
                            let cur = projectedMetrics[idx]
                            projectedMetrics[idx] = TransportPathMetrics(
                                pathId: cur.pathId,
                                label: cur.label,
                                interfaceName: cur.interfaceName,
                                osBindingConfirmed: cur.osBindingConfirmed,
                                isMetered: cur.isMetered,
                                health: cur.health,
                                minRTTMilliseconds: cur.minRTTMilliseconds,
                                ewmaRTTMilliseconds: cur.ewmaRTTMilliseconds,
                                queuingDelayMilliseconds: cur.queuingDelayMilliseconds,
                                jitterMilliseconds: cur.jitterMilliseconds,
                                congestionWindow: cur.congestionWindow,
                                consecutiveFailures: cur.consecutiveFailures,
                                framesSent: cur.framesSent,
                                framesDelivered: cur.framesDelivered,
                                framesDropped: cur.framesDropped,
                                bytesSent: cur.bytesSent,
                                bytesDelivered: cur.bytesDelivered,
                                observedThroughputBytesPerSecond: cur.observedThroughputBytesPerSecond,
                                inflightCount: cur.inflightCount + 1,
                                lastActivityAt: cur.lastActivityAt
                            )
                        }
                    }
                }
            }

            if batchAssignments.isEmpty && !nextRound.isEmpty {
                try await Task.sleep(nanoseconds: 8_000_000)
                pending = nextRound
                continue
            }

            // Pre-allocate a strictly unique monotonic `packetSequence` per wire transmission
            // so ChaCha20-Poly1305 nonces are NEVER reused even when retrying dropped frames!
            struct ScheduledTransmission: Sendable {
                let item: QueuedFrame
                let pathId: UInt8
                let packetSequence: UInt64
                let isRetry: Bool
            }

            var transmissions: [ScheduledTransmission] = []
            for (item, pathIds) in batchAssignments {
                let remaining = attemptsRemaining[item.streamSequence] ?? 1
                let isRetry = remaining < (maxRetriesPerFrame + 1)
                for pid in pathIds {
                    let pktSeq = try await session.nextPacketSequence()
                    transmissions.append(
                        ScheduledTransmission(item: item, pathId: pid, packetSequence: pktSeq, isRetry: isRetry)
                    )
                }
            }

            let pathsMap = self.paths
            let c2rCipher = session.clientToRelayCipher
            let r2cCipher = session.relayToClientCipher
            let sid = session.sessionId
            let forwardClosure = makeForwardClosure()

            let results: [(QueuedFrame, Bool, Bool, String?)] = await withTaskGroup(of: (QueuedFrame, Bool, Bool, String?).self) { group in
                for tx in transmissions {
                    guard let link = pathsMap[tx.pathId] else { continue }
                    group.addTask {
                        let isLast = (Int(tx.item.fragmentIndex) + 1) == Int(tx.item.fragmentCount)
                        var flags: FrameFlags = isLast ? [.encrypted, .endOfMessage] : [.encrypted]
                        if tx.isRetry {
                            flags.insert(.duplicate)
                        }
                        guard let wire = try? FrameEncoder.encode(
                            frameType: .data,
                            flags: flags,
                            sessionId: sid,
                            pathId: tx.pathId,
                            fragmentIndex: tx.item.fragmentIndex,
                            fragmentCount: tx.item.fragmentCount,
                            packetSequence: tx.packetSequence,
                            streamSequence: tx.item.streamSequence,
                            messageId: tx.item.messageId,
                            payload: tx.item.payload,
                            cipher: c2rCipher
                        ) else {
                            return (tx.item, false, false, "Frame encode error")
                        }

                        do {
                            try await meter?.reserve(link.interfaceName, bytes: wire.count, retry: tx.isRetry)
                        } catch { return (tx.item, false, false, nil) }
                        let outcome = await link.transmit(wireFrame: wire, packetSequence: tx.packetSequence, forwardToRelay: forwardClosure)

                        switch outcome {
                        case .delivered(let ackWire, let latency):
                            guard let ackWire,
                                  let decodedAck = try? FrameDecoder.decode(wireData: ackWire, cipher: r2cCipher, requireEncryption: true),
                                  decodedAck.header.sessionId == sid, decodedAck.header.frameType == .ack else {
                                return (tx.item, false, false, "ACK authentication failed")
                            }
                            guard await session.acceptIncomingPacketSequence(decodedAck.header.packetSequence) else {
                                return (tx.item, false, false, "Replayed ACK packet rejected")
                            }
                            if let payload = try? TransportAckPayload.decodeBinary(from: decodedAck.payload),
                               payload.acknowledgedPacketSequence == tx.packetSequence,
                               payload.receivedPathId == tx.pathId,
                               payload.acknowledgedStreamSequence == tx.item.streamSequence {
                                await meter?.reply(link.interfaceName, bytes: ackWire.count)
                                await meter?.credit(link.interfaceName, sequence: tx.item.streamSequence,
                                                    bytes: tx.item.payload.count, rtt: latency)
                                return (tx.item, true, false, nil)
                            }
                            return (tx.item, false, false, "ACK mismatch")
                        case .rejectedBackpressure:
                            return (tx.item, false, true, nil)
                        case .droppedInTransit(let reason), .pathDisconnected(let reason):
                            return (tx.item, false, false, reason)
                        }
                    }
                }

                var collected: [(QueuedFrame, Bool, Bool, String?)] = []
                for await tuple in group {
                    collected.append(tuple)
                }
                return collected
            }

            try Task.checkCancellation()
            if await meter?.finished == true { throw RunLimit.reached }
            var batchSuccesses = Set<UInt64>()
            for (item, ok, _, _) in results where ok {
                batchSuccesses.insert(item.streamSequence)
                unacknowledged.remove(item.streamSequence)
                if failedAtLeastOnce.contains(item.streamSequence) {
                    recoveredSet.insert(item.streamSequence)
                }
            }

            var seenInNextRound = Set<UInt64>()
            for (item, ok, wasBackpressure, errMsg) in results where !ok {
                if let errMsg {
                    recordError(errMsg)
                }
                if batchSuccesses.contains(item.streamSequence) || seenInNextRound.contains(item.streamSequence) {
                    continue
                }
                hadFailoverOrRetry = true
                if wasBackpressure {
                    seenInNextRound.insert(item.streamSequence)
                    nextRound.append(item)
                    continue
                }
                failedAtLeastOnce.insert(item.streamSequence)
                let rem = (attemptsRemaining[item.streamSequence] ?? 1) - 1
                attemptsRemaining[item.streamSequence] = rem
                if rem > 0 {
                    retransmittedCount += 1
                    seenInNextRound.insert(item.streamSequence)
                    nextRound.append(item)
                }
            }

            recoveryStateLabel = hadFailoverOrRetry ? "Recovered via Alternate Path Retry (\(recoveredSet.count) recovered)" : "Nominal"
            pending = nextRound
        }

        if let relay {
            let flushTime = Date().addingTimeInterval((configuration.reorderTimeoutMilliseconds / 1000.0) + 0.05)
            await relay.flushExpiredGaps(for: session.sessionId, now: flushTime)
        }

        let duration = transferStart.duration(to: clock.now)
        let durationMs = Double(duration.components.seconds) * 1000.0 + Double(duration.components.attoseconds) / 1e15

        let snap = await refreshTelemetry(
            lastDurationMs: durationMs,
            initialFramesPlanned: initialPlannedCount,
            retransmittedFrames: retransmittedCount,
            recoveredFrames: UInt64(recoveredSet.count),
            unrecoverableFrames: UInt64(unacknowledged.count)
        )
        if !unacknowledged.isEmpty {
            recordError("Transfer finished with \(unacknowledged.count) missing frames")
            throw TransportClientError.transferIncomplete(missingFrames: unacknowledged.count)
        }
        return snap
    }

    public func closeSession() async {
        if let session, let forwardTarget = paths.values.first {
            let sid = session.sessionId
            if let pktSeq = try? await session.nextPacketSequence(),
               let closeWire = try? FrameEncoder.encode(
                   frameType: .control,
                   flags: [.encrypted],
                   sessionId: sid,
                   pathId: forwardTarget.pathId,
                   packetSequence: pktSeq,
                   streamSequence: 0,
                   messageId: 0,
                   payload: TransportControlPayload(command: .closeSession).encodeBinary(),
                   cipher: session.clientToRelayCipher
               ) {
                let forwardClosure = makeForwardClosure()
                do {
                    try await meter?.reserve(forwardTarget.interfaceName, bytes: closeWire.count, closing: true)
                    let outcome = await forwardTarget.transmit(wireFrame: closeWire, packetSequence: pktSeq, forwardToRelay: forwardClosure)
                    if case .delivered(let ack?, _) = outcome {
                        await meter?.reply(forwardTarget.interfaceName, bytes: ack.count)
                    }
                } catch { /* Cancellation or exhausted budget: close locally. */ }
            }
        }
        if let sid = session?.sessionId {
            await relay?.closeSession(sid)
        }
        for link in paths.values {
            await link.close()
        }
        session = nil
        authStatus = .unauthenticated
        recoveryStateLabel = "Session Closed"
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

    private func makeForwardClosure() -> (@Sendable (Data, UInt8) async -> Data?)? {
        guard let relayRef = self.relay else { return nil }
        return { bytes, pid in
            await relayRef.ingestWireFrame(bytes, fromPathId: pid)
        }
    }

    private func recordError(_ message: String) {
        if recentErrors.last == message { return }
        recentErrors.append(message)
        if recentErrors.count > 8 {
            recentErrors.removeFirst(recentErrors.count - 8)
        }
    }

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
        overrideSessionState: TransportSessionState? = nil,
        initialFramesPlanned: UInt64 = 0,
        retransmittedFrames: UInt64 = 0,
        recoveredFrames: UInt64 = 0,
        unrecoverableFrames: UInt64 = 0
    ) async -> TransportMetricsSnapshot {
        let pathMetrics = await collectPathMetrics()
        let relayStats = await relayStatsIfAvailable()

        let totalSent = pathMetrics.reduce(UInt64(0)) { $0 + $1.framesSent }
        let totalDropped = pathMetrics.reduce(UInt64(0)) { $0 + $1.framesDropped }
        let totalDeliveredBytes = pathMetrics.reduce(UInt64(0)) { $0 + $1.bytesDelivered }
        let activeCount = pathMetrics.filter { $0.health == .active }.count
        let recoveringCount = pathMetrics.filter { $0.health == .recovering }.count
        let clientReplays = session != nil ? await session!.incomingReplayRejectedCount() : 0

        let resolvedState: TransportSessionState
        if let overrideSessionState {
            resolvedState = overrideSessionState
        } else if configuration.mode == .disabled {
            resolvedState = .idle
        } else if session == nil {
            resolvedState = .idle
        } else if recoveringCount > 0 {
            resolvedState = .recovering
        } else if activeCount == 0 {
            resolvedState = .degraded
        } else {
            resolvedState = .active
        }

        let aggregateBps: Double
        if let durationMs = lastDurationMs, durationMs > 0 {
            aggregateBps = Double(totalDeliveredBytes) / (durationMs / 1000.0)
        } else {
            aggregateBps = pathMetrics.filter { $0.health == .active || $0.health == .recovering }.reduce(0.0) {
                $0 + $1.observedThroughputBytesPerSecond
            }
        }

        let relayDesc: String = if session == nil {
            "Disconnected"
        } else {
            switch origin {
            case .simulated: "In-Process Simulated Relay Verified"
            case .localLoopbackRelay: "Local Loopback UDP Relay Active"
            case .remoteRelayInterfacePinned: "External UDP Relay Connected"
            }
        }

        let snapshot = TransportMetricsSnapshot(
            sessionId: session?.sessionId,
            sessionState: resolvedState,
            authenticationStatus: authStatus,
            relayIdentityFingerprint: session?.relayFingerprintHex,
            origin: origin,
            relayStatus: relayDesc,
            recoveryState: recoveryStateLabel,
            paths: pathMetrics,
            totalFramesSent: totalSent,
            totalFramesReceived: relayStats?.receivedFrames ?? totalSent - totalDropped,
            totalFramesDropped: totalDropped,
            initialFramesPlanned: initialFramesPlanned,
            retransmittedFrames: retransmittedFrames,
            recoveredFrames: recoveredFrames,
            unrecoverableFrames: unrecoverableFrames,
            totalBytesDelivered: totalDeliveredBytes,
            duplicateFramesDropped: relayStats?.duplicatesDropped ?? 0,
            replayFramesRejected: (relayStats?.replayFramesRejected ?? 0) + clientReplays,
            invalidFramesRejected: relayStats?.invalidFramesRejected ?? 0,
            missingFramesSkipped: relayStats?.missingSkipped ?? 0,
            outOfOrderFramesReordered: relayStats?.outOfOrderFrames ?? 0,
            aggregateThroughputBytesPerSecond: aggregateBps,
            reassemblyBufferOccupancy: relayStats?.bufferedCount ?? 0,
            reassemblyDelayMilliseconds: relayStats?.reassemblyDelayMs ?? 0,
            lastTransferDurationMilliseconds: lastDurationMs,
            recentErrors: recentErrors
        )
        self.currentSnapshot = snapshot
        for cont in continuations.values {
            cont.yield(snapshot)
        }
        return snapshot
    }

    private func relayStatsIfAvailable() async -> (
        receivedFrames: UInt64,
        invalidFramesRejected: UInt64,
        replayFramesRejected: UInt64,
        duplicatesDropped: UInt64,
        missingSkipped: UInt64,
        outOfOrderFrames: UInt64,
        bufferedCount: Int,
        reassemblyDelayMs: Double,
        observedPaths: Set<UInt8>
    )? {
        guard let relay, let sid = session?.sessionId else { return nil }
        return await relay.sessionStats(for: sid)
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
