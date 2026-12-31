import Foundation

public enum BenchmarkDirection: String, CaseIterable, Sendable {
    case upload = "Upload", download = "Download", both = "Bidirectional"
}

enum DownloadError: LocalizedError {
    case unsupported, invalid, noResponse

    var errorDescription: String? {
        switch self {
        case .unsupported: "Relay did not grant MFD1 downloads. Upload remains available."
        case .invalid: "Invalid authenticated download response."
        case .noResponse: "No download replies on the selected paths."
        }
    }
}

/// The unmodified v2 ACK prefix lets the existing UDP receive loop match each response.
/// No data is sent until the peer returns a fresh challenge for its specific address.
struct DownloadChannel: Sendable {
    let link: any TransportPathLink
    let session: TransportSession
    let meter: BenchmarkMeter
    let token: Data
    let grant: Int
    let duration: Int

    static func negotiate(_ link: any TransportPathLink, session: TransportSession, meter: BenchmarkMeter,
                          bytes: Int, seconds: Int) async throws -> Self {
        guard bytes > 0, bytes <= 512 * 1024 * 1024, (1...300).contains(seconds) else { throw DownloadError.invalid }
        let hello = Self(link: link, session: session, meter: meter, token: Data(), grant: bytes, duration: seconds)
        let response = try await hello.exchange(operation: 1, count: bytes)
        guard !response.isEmpty else { throw DownloadError.unsupported }
        guard response.count == 27 else { throw DownloadError.invalid }
        let granted = Int(response.readBigEndianUInt32(at: 5))
        let time = Int(response.readBigEndianUInt16(at: 9))
        guard (1...bytes).contains(granted), (1...seconds).contains(time) else { throw DownloadError.invalid }
        return Self(link: link, session: session, meter: meter, token: Data(response.suffix(16)),
                    grant: granted, duration: time)
    }

    private func exchange(operation: UInt8, count: Int) async throws -> Data {
        try Task.checkCancellation()
        var request = Data("MFD1".utf8)
        request.append(operation)
        request.appendBigEndian(UInt32(count))
        request.appendBigEndian(UInt16(duration))
        request.append(token)
        request.append(Data(repeating: 0, count: 64 - request.count))
        let packet = try await session.nextPacketSequence()
        let wire = try FrameEncoder.encode(frameType: .control, flags: [.encrypted],
            sessionId: session.sessionId, pathId: link.pathId, packetSequence: packet, streamSequence: 0,
            messageId: 0, payload: request, cipher: session.clientToRelayCipher)
        let name = link.interfaceName
        try await meter.reserve(name, bytes: wire.count, retry: operation == 2 ? false : nil)
        let outcome = await link.transmit(wireFrame: wire, packetSequence: packet, forwardToRelay: nil)
        try Task.checkCancellation()
        guard case .delivered(let reply?, let latency) = outcome else { throw DownloadError.noResponse }
        let frame = try FrameDecoder.decode(wireData: reply, cipher: session.relayToClientCipher, requireEncryption: true)
        let header = frame.header
        guard header.frameType == .ack, header.sessionId == session.sessionId,
              header.pathId == link.pathId, header.streamSequence == packet,
              let ack = try? TransportAckPayload.decodeBinary(from: frame.payload.prefix(TransportAckPayload.wireSize)),
              ack.receivedPathId == link.pathId, ack.acknowledgedPacketSequence == packet,
              ack.acknowledgedStreamSequence == 0,
              await session.acceptIncomingPacketSequence(header.packetSequence) else { throw DownloadError.invalid }
        await meter.reply(name, bytes: reply.count)
        let extra = Data(frame.payload.dropFirst(TransportAckPayload.wireSize))
        if extra.isEmpty && operation == 1 { return extra }
        guard extra.count >= 5, extra.starts(with: Data("MFD1".utf8)), extra[4] == operation else {
            throw DownloadError.invalid
        }
        if operation == 2 {
            guard extra.count == count + 5 else { throw DownloadError.invalid }
            await meter.credit(name, sequence: packet, bytes: count, rtt: latency, download: true, pathID: link.pathId)
        }
        return extra
    }

    /// A bounded concurrent window per link. Each pull describes fresh benchmark bytes.
    static func receive(_ channels: [Self], maxFrames: Int = 24) async throws {
        guard !channels.isEmpty else { throw DownloadError.noResponse }
        var metrics: [TransportPathMetrics] = []
        for channel in channels { metrics.append(await channel.link.currentMetrics()) }
        let windows = TransportPathScheduler.downloadWindows(metrics, limit: maxFrames)
        if !windows.isEmpty && windows.values.allSatisfy({ $0 == 0 }) {
            // A concurrent upload can occupy the whole flight window temporarily.
            try await Task.sleep(for: .milliseconds(1))
            return
        }
        try await withThrowingTaskGroup(of: Bool.self) { group in
            for channel in channels {
                let count = min(windows[channel.link.pathId] ?? 0, channel.grant / 1200)
                for _ in 0..<count {
                    group.addTask {
                        do {
                            _ = try await channel.exchange(operation: 2, count: 1200)
                            return true
                        } catch DownloadError.noResponse { return false }
                        catch RunLimit.reached { return false }
                    }
                }
            }
            var success = false
            for try await ok in group { success = success || ok }
            if await channels[0].meter.finished { throw RunLimit.reached }
            if !success { throw DownloadError.noResponse }
        }
    }
}

extension TransportPathScheduler {
    /// Avoid waiting on a slow path's entire congestion window when a healthy link has capacity.
    static func downloadWindows(_ paths: [TransportPathMetrics], limit: Int) -> [UInt8: Int] {
        let eligible = paths.filter { [.active, .recovering, .degraded].contains($0.health) }
        let fastest = eligible.map(\.ewmaRTTMilliseconds).min() ?? 1
        let scheduler = Self()
        let config = TransportConfiguration(mode: .remoteRelayUDP)
        let scores = eligible.map { scheduler.pathScore($0, fastestRTT: fastest, configuration: config) }
        let total = max(0.000001, scores.reduce(0, +))
        var windows = [UInt8: Int]()
        var remaining = min(32, max(0, limit))
        // Two paths share one flight budget. Keep a sample slot on the slower healthy path.
        for (index, pair) in zip(eligible, scores).sorted(by: { $0.1 > $1.1 }).enumerated() {
            let (path, score) = pair
            let slots = min(remaining, eligible.count - index)
            let share = slots == 0 ? 0 : 1 + Int((Double(min(32, max(0, limit - eligible.count))) * score / total).rounded())
            let capacity = max(0, path.congestionWindow - path.inflightCount)
            let penalized = path.ewmaRTTMilliseconds > max(45, fastest * 4.5) || path.consecutiveFailures >= 2
            let assigned = min(max(0, remaining - max(0, slots - 1)), capacity,
                               penalized && eligible.count > 1 ? min(1, share) : share)
            windows[path.pathId] = assigned
            remaining -= assigned
        }
        return windows
    }
}
