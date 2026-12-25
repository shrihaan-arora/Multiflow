import SwiftUI
import Charts
import MultiflowCore
import MultiflowTransport

@MainActor @Observable
final class BenchmarkController {
    private var task: Task<Void, Never>?
    var result: RelayMeasurement?
    var running: Bool { task != nil }

    func start(_ profile: BallisticProfile, mode: PhysicalMode, direction: BenchmarkDirection, consent: Bool, seconds: Int, limit: Int) {
        guard !running else { return }
        result = RelayMeasurement()
        task = Task { [weak self] in
            await PhysicalBenchmark.run(profile: profile, mode: mode, consent: consent,
                                        seconds: seconds, mebibytes: limit, direction: direction) { [weak self] sample in
                await self?.publish(sample)
            }
            self?.task = nil
        }
    }

    private func publish(_ sample: RelayMeasurement) { result = sample }
    func cancel() { task?.cancel() }
}

struct BenchmarkPanel: View {
    let controller: BenchmarkController
    let profile: BallisticProfile
    let candidates: [PathReadiness]
    @State private var direction = BenchmarkDirection.upload
    @State private var mode = PhysicalMode.wifi
    @State private var seconds = 15
    @State private var limit = 8
    @State private var confirming = false

    var body: some View {
        MultiflowCard(padding: 12) {
            VStack(alignment: .leading, spacing: 9) {
                HStack {
                    Label("UDP relay benchmark", systemImage: "speedometer").font(.headline)
                    Spacer()
                    Picker("Direction", selection: $direction) {
                        ForEach(BenchmarkDirection.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                    }
                    .pickerStyle(.segmented).labelsHidden().frame(maxWidth: 340)
                    .disabled(controller.running)
                }
                HStack {
                    Group {
                        Picker("Paths", selection: $mode) {
                            ForEach(PhysicalMode.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                        }.labelsHidden()
                        Picker("Duration", selection: $seconds) {
                            ForEach([5, 15, 30, 60, 120, 300], id: \.self) { Text("\($0) s") }
                        }
                        Picker("Limit", selection: $limit) {
                            ForEach([1, 4, 8, 16, 64, 128, 512], id: \.self) { Text("\($0) MiB") }
                        }
                    }.disabled(controller.running)
                    if controller.running {
                        Button("Cancel", role: .cancel) { controller.cancel() }
                    } else {
                        Button("Run") {
                            if mode.needsConsent { confirming = true } else { start(consent: false) }
                        }.disabled(!mode.ready(candidates) || !profile.validEndpoint)
                    }
                }
                Text(capability).font(.caption).foregroundStyle(.secondary)
                if !mode.ready(candidates) {
                    Text("Required paths unavailable. Check the addresses and routes below.").foregroundStyle(.orange)
                } else if mode == .failover {
                    Text("Withdraws the Wi-Fi socket for the middle third of the run, then restores it. Traffic is paced to the limit.")
                } else if mode == .sustained {
                    Text("Paced to the data limit. Use Wi-Fi mode for an unpaced run.")
                }
                if let result = controller.result { results(result) }
            }.font(.callout)
        }
        .onChange(of: direction) { controller.result = nil }
        .onChange(of: mode) {
            controller.result = nil
            if mode == .sustained { seconds = 120 }
        }
        .confirmationDialog("Use iPhone cellular data for this run?", isPresented: $confirming) {
            Button("Allow this run") { start(consent: true) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("\(profile.endpoint) · Up to \(seconds) s or \(limit) MiB of protocol traffic including retries. Carrier usage may be higher.")
        }
    }

    private var capability: String {
        if direction == .upload { return "Upload uses v2 ACKs · Measures the relay link only" }
        if controller.result?.downloadConfirmed == true { return "Authenticated MFD1 download grant verified" }
        return "Requires an MFD1 relay · Capability checked before payload transfer"
    }

    private func start(consent: Bool) {
        controller.start(profile, mode: mode, direction: direction, consent: consent, seconds: seconds, limit: limit)
    }

    private func results(_ result: RelayMeasurement) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            if !result.active.isEmpty {
                Text("Authenticated paths · " + result.active.joined(separator: " + "))
            }
            Text("\(result.status) · \(number(result.seconds)) s · \(result.bytes) protocol bytes").bold()
            ProgressView(value: result.progress).tint(MultiflowTheme.Colors.violetAccent)
            if result.combined > 0 {
                HStack(spacing: 16) {
                    if direction != .download { Label(rate(result.useful, result.seconds), systemImage: "arrow.up") }
                    if direction != .upload { Label(rate(result.downloaded, result.seconds), systemImage: "arrow.down") }
                    Spacer()
                    Text("Combined · \(rate(result.combined, result.seconds))").bold()
                }
                .font(.callout)
                Text("\(result.combined) useful bytes · \(result.bytes - result.combined) protocol and retry bytes")
                if let cpu = result.cpuPercent, let peak = result.peakRSS {
                    Text("App CPU \(number(cpu))% · Process peak RSS \(number(Double(peak) / 1_048_576)) MiB")
                }
            }
            ForEach(result.paths.values.sorted { $0.id < $1.id }) { path in
                let total = Double(max(1, result.combined))
                let share = 100 * Double(path.useful + path.downloaded) / total
                HStack {
                    Text("\(path.id) · \(number(share))%").bold()
                    Text("↑ \(rate(path.useful, result.seconds))   ↓ \(rate(path.downloaded, result.seconds))")
                    Spacer()
                    Text("\(path.sent + path.received) B · \(path.retries) retries")
                }
                Chart {
                    BarMark(x: .value("Upload", Double(path.useful) / total), y: .value("Path", path.id))
                        .foregroundStyle(MultiflowTheme.Colors.cyanAccent)
                    BarMark(x: .value("Download", Double(path.downloaded) / total), y: .value("Path", path.id))
                        .foregroundStyle(MultiflowTheme.Colors.violetAccent)
                }
                .chartXScale(domain: 0...1).chartXAxis(.hidden).chartYAxis(.hidden).frame(height: 8)
                Text("RTT \(number(path.rtt)) ms · Jitter \(number(path.jitter)) ms · ACK loss \(number(path.loss))%")
                    .foregroundStyle(.secondary)
            }
            Text("Dual verified \(result.sawMultipath ? "yes" : "no") · Failover \(number(result.failoverMS)) ms · Dual restored \(result.recovered ? "yes" : "no")")
        }.font(.caption).monospacedDigit().textSelection(.enabled)
    }

    private func rate(_ bytes: Int, _ seconds: Double) -> String {
        guard seconds > 0 else { return "—" }
        return number(Double(bytes) * 8 / seconds / 1_000_000) + " Mbps"
    }

    private func number(_ value: Double?) -> String {
        value?.formatted(.number.precision(.fractionLength(0...2))) ?? "—"
    }
}
