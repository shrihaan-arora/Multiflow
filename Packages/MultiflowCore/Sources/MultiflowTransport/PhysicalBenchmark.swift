import Foundation
import MultiflowCore

public enum PhysicalMode: String, CaseIterable, Sendable {
    case wifi = "Wi-Fi", ethernet = "Ethernet", usb = "iPhone USB"
    case dual = "Wi-Fi + USB", failover = "Failure & recovery", sustained = "Sustained Wi-Fi"
    public var needsConsent: Bool { self == .usb || self == .dual || self == .failover }
    var kinds: [InterfaceKind] {
        switch self {
        case .wifi, .sustained: [.wifi]
        case .ethernet: [.wiredEthernet]
        case .usb: [.iPhoneUSB]
        case .dual, .failover: [.wifi, .iPhoneUSB]
        }
    }

    public func select(_ candidates: [PathReadiness], consent: Bool) -> [PathReadiness] {
        guard !needsConsent || consent else { return [] }
        var selected = [PathReadiness]()
        for kind in kinds {
            if let path = candidates.first(where: { path in
                path.candidate && path.info.kind == kind &&
                !selected.contains { $0.id == path.id || $0.info.index == path.info.index }
            }) { selected.append(path) }
        }
        return selected
    }

    public func ready(_ paths: [PathReadiness]) -> Bool {
        select(paths, consent: true).count == kinds.count
    }
}

private enum BenchmarkIssue: String, LocalizedError {
    case unavailable = "Required physical routes unavailable."
    case denied = "Explicit cellular consent is required."
    case noAck = "No authenticated heartbeat reply."
    case invalid = "Invalid endpoint, duration or traffic limit."
    var errorDescription: String? { rawValue }
}

/// One authenticated session, distinct OS interfaces, no changes to system routing.
public enum PhysicalBenchmark {
    public typealias Update = @Sendable (RelayMeasurement) async -> Void

    public static func run(profile: BallisticProfile, mode: PhysicalMode, consent: Bool,
                           seconds: Int, mebibytes: Int, direction: BenchmarkDirection = .upload, update: Update) async {
        var initial = RelayMeasurement()
        do {
            guard profile.validEndpoint, (5...300).contains(seconds), (1...512).contains(mebibytes)
            else { throw BenchmarkIssue.invalid }
            guard !mode.needsConsent || consent else { throw BenchmarkIssue.denied }
            let discovery = InterfaceDiscoveryService()
            let initialPaths = try await discover(discovery, host: profile.host)
            guard mode.ready(initialPaths) else { throw BenchmarkIssue.unavailable }
            try Task.checkCancellation()
            let psk = try RelayCredentialStore.loadPSK(account: "ballistic-lan")
            guard psk.count == 32 else { throw CredentialStoreError.invalidKeyLength(expected: 32, actual: psk.count) }
            let config = TransportConfiguration(mode: .remoteRelayUDP, relayIdentityPublicKey: BallisticProfile.pin,
                                                requireRelayAuthentication: true, preSharedKey: psk,
                                                allowMeteredPaths: mode.needsConsent && consent)
            let meter = BenchmarkMeter(seconds: seconds, bytes: mebibytes * 1_048_576)
            var status = "Limit reached"
            for attempt in 0...3 {
                if await meter.finished { break }
                let client = TransportClient(configuration: config, origin: .remoteRelayInterfacePinned, relay: nil)
                await client.measure(with: meter)
                do {
                    try await transfer(profile, mode, consent, seconds, direction, mebibytes * 1_048_576, discovery, client, meter, attempt, update)
                    await client.closeSession()
                    break
                } catch {
                    await client.closeSession()
                    await meter.live([])
                    if Task.isCancelled { status = "Cancelled"; break }
                    if case DownloadError.unsupported = error {
                        status = error.localizedDescription
                        break
                    }
                    if error is RunLimit { break }
                    if await meter.finished { break }
                    if error is HandshakeAuthenticationError || attempt == 3 {
                        status = "Stopped · " + error.localizedDescription
                        break
                    }
                    await update(meter.snapshot("Reconnecting · " + error.localizedDescription))
                    do { try await Task.sleep(for: .seconds(1 << attempt)) }
                    catch { status = "Cancelled"; break }
                }
            }
            await meter.live([])
            let final = await meter.snapshot(status)
            if status == "Limit reached" && final.combined == 0 {
                status = "Limit reached before any confirmed data"
            }
            await update(meter.snapshot(Task.isCancelled ? "Cancelled" : status))
        } catch {
            initial.status = Task.isCancelled ? "Cancelled" : error.localizedDescription
            await update(initial)
        }
    }

    private static func discover(_ service: InterfaceDiscoveryService, host: String) async throws -> [PathReadiness] {
        let snapshot = try await service.discoverSnapshot()
        return snapshot.interfaces.map { PathReadiness($0, routes: snapshot.routing.routes, host: host) }
    }

    private static func transfer(_ profile: BallisticProfile, _ mode: PhysicalMode, _ consent: Bool,
                                 _ seconds: Int, _ direction: BenchmarkDirection, _ bytes: Int,
                                 _ service: InterfaceDiscoveryService, _ client: TransportClient,
                                 _ meter: BenchmarkMeter, _ attempt: Int, _ update: Update) async throws {
        var channels = [DownloadChannel]()
        var bound = [UInt8: PathReadiness]()
        var established = false
        var nextCheck = ContinuousClock.now
        var nextUpdate = nextCheck
        let paced = mode == .failover || mode == .sustained
        let payload = Data(repeating: 0x5a, count: paced ? 9_600 : 48_000)
        while !(await meter.finished) {
            try Task.checkCancellation()
            if ContinuousClock.now >= nextCheck {
                let available = try await discover(service, host: profile.host)
                var selection = mode.select(available, consent: consent)
                let elapsed = await meter.snapshot("").seconds
                // Controlled withdrawal of the Wi-Fi socket only. Never touch OS interface state.
                if mode == .failover && elapsed >= Double(seconds) / 3 && elapsed < Double(seconds) * 2 / 3,
                   selection.contains(where: { $0.info.kind == .iPhoneUSB }) {
                    selection.removeAll { $0.info.kind == .wifi }
                }
                // Alternate the initial handshake on a retry when both links are available.
                if !established && attempt % 2 == 1 && selection.count > 1 {
                    selection.removeAll { !$0.consentRequired }
                }
                if bound.count == 2 && selection.count == 1 { await meter.withdrawing() }
                for (id, old) in bound where !selection.contains(where: { old.sameBinding(as: $0) }) {
                    await client.removePath(pathId: id)
                    bound[id] = nil
                }
                for item in selection {
                    let id: UInt8 = item.consentRequired ? 2 : 1
                    guard bound[id] == nil else { continue }
                    let path = InterfacePinnedUDPPath(pathId: id, label: item.info.kind.displayLabel,
                        interfaceName: item.id, isMetered: item.consentRequired, relayHost: profile.host,
                        relayPort: profile.port, allowLoopbackWithoutNWInterface: false,
                        requireUnmeteredWiFi: item.info.kind == .wifi, expectedIndex: item.info.index,
                        expectedKind: item.info.kind)
                    do {
                        try await path.connect(timeoutSeconds: 2)
                        try Task.checkCancellation()
                        await client.registerPath(path)
                        bound[id] = item
                    } catch {
                        await path.close()
                        try Task.checkCancellation()
                        if bound.isEmpty && selection.count == 1 { throw error }
                    }
                }
                guard !bound.isEmpty else { throw BenchmarkIssue.unavailable }
                if !established {
                    _ = try await client.establishSession()
                    established = true
                }
                let verified = await client.sendHeartbeats()
                for id in bound.keys where verified[id] == nil {
                    await client.removePath(pathId: id)
                    bound[id] = nil
                }
                guard !bound.isEmpty else { throw BenchmarkIssue.noAck }
                if direction != .upload {
                    channels = try await client.downloadChannels(bytes: bytes, seconds: seconds)
                    let granted = Set(channels.map { $0.link.pathId })
                    bound = bound.filter { granted.contains($0.key) }
                }
                await meter.live(bound.values.map(\.id))
                nextCheck = ContinuousClock.now.advanced(by: .seconds(1))
            }
            if ContinuousClock.now >= nextUpdate {
                await update(meter.snapshot(bound.count == mode.kinds.count ? "Authenticated" : "Single-path fallback"))
                nextUpdate = ContinuousClock.now.advanced(by: .milliseconds(250))
            }
            if paced {
                let delay = await meter.pacingDelay()
                if delay > .zero {
                    try await Task.sleep(for: delay)
                    continue
                }
            }
            try await client.benchmarkBatch(payload, direction: direction, channels: channels)
        }
    }
}

private extension PathReadiness {
    func sameBinding(as other: Self) -> Bool {
        id == other.id && info.index == other.info.index && info.kind == other.info.kind &&
        Set(info.addresses) == Set(other.info.addresses) && default4 == other.default4 && default6 == other.default6 &&
        info.ipv4Gateway == other.info.ipv4Gateway && info.ipv6Gateway == other.info.ipv6Gateway
    }
}
