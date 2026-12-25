import SwiftUI
import MultiflowCore
import MultiflowTransport

@MainActor @Observable
final class BallisticConnection {
    private(set) var state = BallisticState.disconnected
    private(set) var task: Task<Void, Never>?
    var dashboard = DashboardReading()

    func start(_ profile: BallisticProfile, test: Bool) {
        guard task == nil else { return }
        state = .connecting
        task = Task { [weak self] in
            await BallisticRelay.run(profile, testOnly: test) { [weak self] value in
                await self?.publish(value)
            }
            self?.task = nil
        }
    }

    private func publish(_ value: BallisticState) {
        if !Task.isCancelled { state = value }
    }

    func stop() {
        task?.cancel()
        state = .disconnected
    }

    var description: String {
        switch state {
        case .disconnected: return "Disconnected"
        case .connecting: return "Checking Wi-Fi and authenticating…"
        case .authenticated(let path, let ms):
            return "Relay reachable · Authenticated · Wi-Fi \(path) · \(MultiflowFormatter.formatMilliseconds(ms))"
        case .tested(let path, let ms):
            return "Test passed · \(path) · \(MultiflowFormatter.formatMilliseconds(ms)) · disconnected"
        case .retry(let seconds, let reason): return "\(reason) Retrying in \(seconds)s."
        case .failed(let reason): return "Connection failed · \(reason)"
        }
    }
}

struct BallisticView: View {
    let appState: MultiflowAppState
    @Environment(\.scenePhase) private var phase
    @AppStorage("ballistic.profiles") private var storage = Data()
    @AppStorage("ballistic.host") private var host = BallisticProfile.lan.host
    @AppStorage("ballistic.port") private var port = String(BallisticProfile.lan.port)
    @State private var refresh = 0
    @State private var refreshing = false

    private var model: BallisticConnection { appState.ballistic }
    private var profile: BallisticProfile { .init(host: host, port: UInt16(port) ?? 0) }
    private var saved: [BallisticProfile] {
        (try? JSONDecoder().decode([BallisticProfile].self, from: storage))?.filter(\.valid) ?? []
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: MultiflowTheme.Spacing.md) {
                HStack {
                    Label("Ballistic", systemImage: "server.rack").font(.title2.bold())
                    Spacer()
                    Button("Refresh", systemImage: "arrow.clockwise") { refresh += 1 }
                        .disabled(refreshing)
                }
                relay
                TimelineView(.periodic(from: .now, by: 5)) { context in
                    monitoring(at: context.date)
                }
                paths
                ThroughputChart(history: appState.aggregateTrafficHistory, showInBits: appState.showTrafficInBits,
                                currentDownloadBytesPerSec: appState.aggregateTrafficHistory.last?.downloadBytesPerSecond,
                                currentUploadBytesPerSec: appState.aggregateTrafficHistory.last?.uploadBytesPerSecond,
                                isMeasured: appState.aggregateTrafficHistory.last?.isMeasured == true, height: 140)
            }
            .padding(MultiflowTheme.Spacing.md)
        }
        .onChange(of: profile) {
            if model.task == nil { model.stop() }
        }
        .task(id: "\(refresh)-\(phase != .background)") {
            guard phase != .background else { return }
            while !Task.isCancelled {
                let next = ContinuousClock.now.advanced(by: .seconds(15))
                refreshing = true
                do {
                    let sample = try await BallisticMetrics.fetch()
                    try Task.checkCancellation()
                    model.dashboard.record(.success(sample))
                } catch {
                    guard !Task.isCancelled else { return }
                    model.dashboard.record(.failure(error))
                }
                refreshing = false
                do { try await Task.sleep(until: next, clock: .continuous) } catch { return }
            }
        }
    }

    private var relay: some View {
        MultiflowCard {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label("UDP relay", systemImage: "lock.shield").font(.headline)
                    Spacer()
                    Text("Pinned · fa82d728ccf48434").font(.caption.monospaced()).foregroundStyle(.secondary)
                }
                HStack {
                    Menu("Profiles") {
                        Button("Ballistic LAN") { select(.lan) }
                        ForEach(saved, id: \.self) { item in
                            Button(item.endpoint) { select(item) }
                        }
                    }.fixedSize()
                    TextField("LAN IPv4", text: $host)
                    TextField("Port", text: $port).frame(width: 72)
                    Button("Save") { storage = (try? JSONEncoder().encode(saved + [profile])) ?? storage }
                        .disabled(!profile.valid || profile == .lan || saved.contains(profile))
                }.disabled(model.task != nil)
                if !profile.valid {
                    Text("Use a private IPv4 address and port 1–65535.").foregroundStyle(.orange)
                }
                HStack {
                    if model.task != nil {
                        Button("Disconnect") { model.stop() }
                    } else {
                        Button("Connect") { model.start(profile, test: false) }.buttonStyle(.borderedProminent)
                            .disabled(!profile.valid)
                        Button("Test") { model.start(profile, test: true) }.disabled(!profile.valid)
                    }
                    Text(model.description).font(.callout).textSelection(.enabled)
                }
                Text("Unmetered Wi-Fi only · Failover off · Multipath inactive · System routing off")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func select(_ item: BallisticProfile) {
        host = item.host
        port = String(item.port)
    }

    private func monitoring(at now: Date) -> some View {
        let reading = model.dashboard
        let status = reading.status(at: now)
        return MultiflowCard {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Label("Server monitor", systemImage: "waveform.path.ecg").font(.headline)
                    Spacer()
                    StatusBadge(status, color: status == "Online" ? MultiflowTheme.Colors.cyanAccent : .orange)
                }
                Text("SSH tunnel · Last refresh \(reading.last?.received.formatted(date: .abbreviated, time: .standard) ?? "—") · Every 15 s")
                    .font(.caption).foregroundStyle(.secondary)
                if let sample = reading.last {
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 137), alignment: .leading)], alignment: .leading, spacing: 16) {
                        metric("Relay service", sample.service ?? "—")
                        ForEach(BallisticMetrics.Field.allCases, id: \.self) { field in
                            metric(field.rawValue, sample.values[field]?.formatted(.number.precision(.fractionLength(0...2))) ?? "—")
                        }
                    }.opacity(status == "Online" ? 1 : 0.65)
                }
            }
        }
    }

    private func metric(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.body.weight(.medium)).monospacedDigit().contentTransition(.numericText())
        }
    }

    private var paths: some View {
        MultiflowCard {
            VStack(alignment: .leading, spacing: 12) {
                Label("Local paths", systemImage: "network").font(.headline)
                Text("Observed interface traffic · Internet checks use the last probe from Connections.")
                    .font(.caption).foregroundStyle(.secondary)
                ForEach([InterfaceKind.wifi, .iPhoneUSB, .wiredEthernet], id: \.self) { kind in
                    let items = appState.state.interfaces.filter { $0.info.kind == kind }
                    if items.isEmpty { Text("\(kind.displayLabel) · Not detected").foregroundStyle(.secondary) }
                    ForEach(items) { item in
                        Divider()
                        Text("\(kind.displayLabel) · \(item.id) · \(item.info.status.rawValue) · \(item.health.health.displayLabel)")
                        Text(probeSummary(item.metrics?.probe)).font(.caption).foregroundStyle(.secondary)
                        Text(rates([item])).monospacedDigit()
                    }
                }
                Divider()
                Text("Aggregate · " + rates(appState.state.interfaces.filter { $0.info.kind.isExternalUplinkCandidate }))
                    .font(.callout.bold())
            }.frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func probeSummary(_ probe: ProbeMetrics?) -> String {
        guard let probe, probe.totalProbes > 0 else { return "Internet reachability unknown · No probe samples" }
        let result = probe.lastRTTMilliseconds == nil ? "No response" : "Reachable"
        return "Internet probe · \(result) · \(MultiflowFormatter.formatMilliseconds(probe.lastRTTMilliseconds)) · \(probe.packetLossPercent.formatted())% loss"
    }

    private func rates(_ items: [ManagedInterfaceState]) -> String {
        let samples = items.compactMap { $0.metrics?.throughput }.filter { $0.origin == .measured && !$0.isBaselineOnly }
        guard !samples.isEmpty else { return "Waiting for counters" }
        let format = appState.showTrafficInBits ? MultiflowFormatter.formatBitsRate : MultiflowFormatter.formatRate
        return "↓ \(format(samples.reduce(0) { $0 + $1.downloadBytesPerSecond }))    ↑ \(format(samples.reduce(0) { $0 + $1.uploadBytesPerSecond }))"
    }
}
