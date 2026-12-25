import SwiftUI
import Charts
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
    @State private var benchmark = BenchmarkController()
    @State private var refresh = 0
    @State private var refreshing = false

    private var model: BallisticConnection { appState.ballistic }
    private var profile: BallisticProfile { .init(host: host, port: UInt16(port) ?? 0) }
    private var saved: [BallisticProfile] {
        (try? JSONDecoder().decode([BallisticProfile].self, from: storage))?.filter(\.validEndpoint) ?? []
    }

    private var historyPreview: Bool {
        #if DEBUG
        ProcessInfo.processInfo.arguments.contains("--history") && ProcessInfo.processInfo.arguments.contains("--snapshot")
        #else
        false
        #endif
    }

    private var candidates: [PathReadiness] {
        let state = appState.state
        let routes = state.scopedSecondaryRoutes + [state.primaryDefaultRoute, state.primaryIPv6DefaultRoute].compactMap { $0 }
        return state.interfaces.filter { $0.info.kind.isExternalUplinkCandidate }.map {
            PathReadiness($0.info, routes: routes, host: host)
        }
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
                overview
                if !historyPreview {
                    relay.disabled(benchmark.running)
                    BenchmarkPanel(controller: benchmark, profile: profile, candidates: candidates)
                        .disabled(model.task != nil)
                }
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
        .onDisappear { benchmark.cancel() }
        .onChange(of: profile) {
            benchmark.result = nil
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
                    Label("Wi-Fi relay session", systemImage: "lock.shield").font(.headline)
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
                    TextField("IPv4 or IPv6", text: $host)
                    TextField("Port", text: $port).frame(width: 72)
                    Button("Save") { storage = (try? JSONEncoder().encode(saved + [profile])) ?? storage }
                        .disabled(!profile.validEndpoint || profile == .lan || saved.contains(profile))
                }.disabled(model.task != nil)
                if !profile.validEndpoint {
                    Text("Use an IPv4 or global IPv6 address and port 1–65535.").foregroundStyle(.orange)
                }
                HStack {
                    if model.task != nil {
                        Button("Disconnect") { model.stop() }
                    } else {
                        Button("Connect") { model.start(profile, test: false) }.buttonStyle(.borderedProminent)
                            .disabled(!profile.validEndpoint)
                        Button("Test") { model.start(profile, test: true) }.disabled(!profile.validEndpoint)
                    }
                    Text(model.description).font(.callout).textSelection(.enabled)
                }
                Text("Single session · Unmetered Wi-Fi only · System routing off")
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
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 140), alignment: .leading)], alignment: .leading, spacing: 8) {
                        metric("Relay service", sample.service ?? "—")
                        ForEach(BallisticMetrics.Field.allCases, id: \.self) { field in
                            metric(field.rawValue.replacingOccurrences(of: " · min", with: ""), sample.display(field))
                        }
                    }.opacity(status == "Online" ? 1 : 0.65)
                    if !reading.history.isEmpty { ServerTrends(samples: reading.history) }
                }
            }
        }
    }

    private func metric(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.body.weight(.medium)).monospacedDigit().contentTransition(.numericText())
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(9)
        .background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 9))
    }

    private var overview: some View {
        let checked = candidates
        let dual = PhysicalMode.dual.ready(checked)
        let live = benchmark.result?.established == true && benchmark.running
        return VStack(alignment: .leading, spacing: 8) {
            LazyVGrid(columns: Array(repeating: GridItem(.flexible()), count: 4)) {
                ForEach([InterfaceKind.wifi, .iPhoneUSB], id: \.self) { kind in
                    let path = checked.first { $0.info.kind == kind }
                    metric(kind == .wifi ? "Wi-Fi" : "iPhone USB", path.map { "\($0.id) · \($0.info.linkLabel)" } ?? "Not detected")
                }
                metric("SSH monitor", model.dashboard.status(at: Date()))
                metric("Multipath", live ? "Established" : dual ? "Route eligible" : "Unavailable")
            }
            if let wifi = appState.state.interfaces.first(where: { $0.info.kind == .wifi && $0.info.linkReady }) {
                Label(probeSummary(wifi.metrics?.probe) + " · " + wifi.id, systemImage: "globe")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if RelayScope(host) == .lan {
                Label("Private IPv4 · Cellular needs a relay reachable outside this LAN.", systemImage: "house")
                    .font(.caption).foregroundStyle(.secondary)
            } else {
                Label("\(RelayScope(host).rawValue) · UDP ingress and any NAT restrictions require a live test.", systemImage: "network")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private var paths: some View {
        MultiflowCard {
            VStack(alignment: .leading, spacing: 12) {
                Label("Local paths", systemImage: "network").font(.headline)
                Text("OS counters include all apps. Internet results reflect the latest pinned TCP check.")
                    .font(.caption).foregroundStyle(.secondary)
                ForEach(candidates.filter { $0.info.linkReady }) { path in
                    if let item = appState.state.interfaces.first(where: { $0.id == path.id }) {
                        Divider()
                        HStack {
                            Label("\(item.info.displayName) · \(item.id)", systemImage: MultiflowFormatter.sfSymbol(for: item.info.kind))
                            Spacer()
                            Text(rates([item])).monospacedDigit()
                        }
                        Text("IPv4 \(path.info.hasIPv4 ? "yes" : "no") · Default v4 \(path.default4 ? "yes" : "no") · Global IPv6 \(path.info.hasGlobalIPv6 ? "yes" : "no") · Default v6 \(path.default6 ? "yes" : "no")")
                        Text(probeSummary(item.metrics?.probe))
                        Text(path.limitation ?? (path.consentRequired ? "Compatible · Requires consent" : "Compatible relay route · Authentication checked separately"))
                    }
                }
                InactiveAdapters(appState: appState)
                Divider()
                Text("Aggregate OS traffic · " + rates(appState.state.activeExternalInterfaces)).font(.callout.bold())
            }.frame(maxWidth: .infinity, alignment: .leading).font(.callout)
        }
    }

    private func probeSummary(_ probe: ProbeMetrics?) -> String {
        guard let probe, probe.totalProbes > 0 else { return "Internet unchecked" }
        let fresh = probe.lastSuccessfulAt.map { Date().timeIntervalSince($0) < 75 } ?? false
        let result = probe.lastRTTMilliseconds == nil ? "No response" : fresh ? "Reachable" : "Stale"
        return "Internet probe · \(result) · \(MultiflowFormatter.formatMilliseconds(probe.lastRTTMilliseconds)) · \(probe.packetLossPercent.formatted())% loss"
    }

    private func rates(_ items: [ManagedInterfaceState]) -> String {
        let samples = items.compactMap { $0.metrics?.throughput }.filter { $0.origin == .measured && !$0.isBaselineOnly }
        guard !samples.isEmpty else { return "Waiting for counters" }
        let format = appState.showTrafficInBits ? MultiflowFormatter.formatBitsRate : MultiflowFormatter.formatRate
        return "↓ \(format(samples.reduce(0) { $0 + $1.downloadBytesPerSecond }))    ↑ \(format(samples.reduce(0) { $0 + $1.uploadBytesPerSecond }))"
    }
}

private struct ServerTrends: View {
    let samples: [BallisticMetrics]
    private let fields: [BallisticMetrics.Field] = [.cpu, .ram, .temperature, .sessions, .inbound, .outbound]

    var body: some View {
        VStack(alignment: .leading) {
            HStack {
                Label("Server history", systemImage: "chart.xyaxis.line").font(.subheadline.bold())
                Spacer()
                if let first = samples.first, let last = samples.last {
                    Text("\(first.received.formatted(date: .omitted, time: .standard)) – \(last.received.formatted(date: .omitted, time: .standard))")
                        .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                }
            }
            LazyVGrid(columns: Array(repeating: GridItem(.flexible()), count: 3), spacing: 12) {
                ForEach(fields, id: \.self) { field in
                    VStack(alignment: .leading) {
                        Text(field.rawValue).font(.caption).foregroundStyle(.secondary)
                        Chart(samples, id: \.received) { sample in
                            if let value = sample.values[field] {
                                if samples.count == 1 {
                                    PointMark(x: .value("Time", sample.received), y: .value("Value", value))
                                } else {
                                    LineMark(x: .value("Time", sample.received), y: .value("Value", value))
                                }
                            }
                        }.frame(height: 68).chartXAxis(.hidden)
                            .foregroundStyle(field == .ram || field == .outbound ? MultiflowTheme.Colors.violetAccent : MultiflowTheme.Colors.cyanAccent)
                    }
                }
            }
        }
    }
}
