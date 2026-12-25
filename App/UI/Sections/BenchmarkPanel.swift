import SwiftUI
import MultiflowCore
import MultiflowTransport

@MainActor @Observable
final class BenchmarkController {
    private var task: Task<Void, Never>?
    var result: RelayMeasurement?
    var running: Bool { task != nil }

    func start(_ profile: BallisticProfile, mode: PhysicalMode, consent: Bool, seconds: Int, limit: Int) {
        guard !running else { return }
        result = RelayMeasurement()
        task = Task { [weak self] in
            await PhysicalBenchmark.run(profile: profile, mode: mode, consent: consent,
                                        seconds: seconds, mebibytes: limit) { [weak self] sample in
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
    @State private var mode = PhysicalMode.wifi
    @State private var seconds = 15
    @State private var limit = 8
    @State private var confirming = false

    var body: some View {
        MultiflowCard(padding: 12) {
            VStack(alignment: .leading, spacing: 9) {
                HStack {
                    Label("Relay upload", systemImage: "speedometer").font(.headline)
                    Spacer()
                    Text("UDP · Download unsupported · No Internet speed test").font(.caption).foregroundStyle(.secondary)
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
                if !mode.ready(candidates) {
                    Text("Required paths unavailable. Check the addresses and routes below.").foregroundStyle(.orange)
                } else if mode == .failover {
                    Text("Withdraws the Wi-Fi socket for the middle third of the run, then restores it. Traffic is paced to the limit.")
                } else if mode == .sustained {
                    Text("Paced to the data limit. Use Wi-Fi mode to measure unpaced upload speed.")
                }
                if let result = controller.result { results(result) }
            }.font(.callout)
        }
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

    private func start(consent: Bool) {
        controller.start(profile, mode: mode, consent: consent, seconds: seconds, limit: limit)
    }

    private func results(_ result: RelayMeasurement) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            if !result.active.isEmpty {
                Text("Authenticated paths · " + result.active.joined(separator: " + "))
            }
            Text("\(result.status) · \(number(result.seconds)) s · \(result.bytes) protocol bytes").bold()
            Text("Useful upload · \(rate(result.useful, result.seconds)) · \(result.useful) unique bytes")
            ForEach(result.paths.values.sorted { $0.id < $1.id }) { path in
                let share = result.useful > 0 ? number(100 * Double(path.useful) / Double(result.useful)) + "%" : "—"
                Text("\(path.id) · \(rate(path.useful, result.seconds)) · \(share) · \(path.sent + path.received) B · \(path.retries) retries")
                Text("RTT \(number(path.rtt)) ms · Jitter \(number(path.jitter)) ms · ACK loss \(number(path.loss))%")
                    .foregroundStyle(.secondary)
            }
            Text("Dual verified \(result.sawMultipath ? "yes" : "no") · Failover \(number(result.failoverMS)) ms · Dual restored \(result.recovered ? "yes" : "no")")
        }.font(.caption).monospacedDigit().textSelection(.enabled)
    }

    private func rate(_ bytes: Int, _ seconds: Double) -> String {
        guard seconds > 0 else { return "—" }
        return MultiflowFormatter.formatBitsRate(bytesPerSecond: Double(bytes) / seconds)
    }

    private func number(_ value: Double?) -> String {
        value?.formatted(.number.precision(.fractionLength(0...2))) ?? "—"
    }
}
