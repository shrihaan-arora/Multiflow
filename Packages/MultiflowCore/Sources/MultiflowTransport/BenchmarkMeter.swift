import Foundation
import Darwin

public struct BenchmarkPath: Sendable, Identifiable {
    public let id: String
    public internal(set) var useful = 0
    public internal(set) var downloaded = 0
    public internal(set) var sent = 0
    public internal(set) var received = 0
    public internal(set) var attempts = 0
    public internal(set) var retries = 0
    public internal(set) var acknowledgments = 0
    public internal(set) var rtt: Double?
    public internal(set) var jitter: Double?
    public var loss: Double? {
        attempts > 0 ? 100 * Double(attempts - acknowledgments) / Double(attempts) : nil
    }
}

public struct RelayMeasurement: Sendable {
    public internal(set) var paths: [String: BenchmarkPath] = [:]
    public internal(set) var seconds = 0.0
    public internal(set) var failoverMS: Double?
    public internal(set) var active: [String] = []
    public internal(set) var sawMultipath = false
    public internal(set) var recovered = false
    public internal(set) var status = "Preparing"
    public internal(set) var downloadConfirmed = false
    public internal(set) var downloadByID: [UInt8: Int] = [:]
    public internal(set) var cpuPercent: Double?
    public internal(set) var peakRSS: Int?
    public internal(set) var progress = 0.0
    public var downloaded: Int { paths.values.reduce(0) { $0 + $1.downloaded } }
    public var combined: Int { useful + downloaded }
    public var useful: Int { paths.values.reduce(0) { $0 + $1.useful } }
    public var bytes: Int { paths.values.reduce(0) { $0 + $1.sent + $1.received } }
    public var established: Bool { Set(active).count >= 2 }
    public init() {}
}

enum RunLimit: Error { case reached }

/// Reserve a full protocol reply before dispatch, including during concurrent waves.
/// Missing replies retain their reservation to cover late packets.
actor BenchmarkMeter {
    private let cpuStart = clock()
    private let start = ContinuousClock.now
    private let deadline: ContinuousClock.Instant
    private let maximum: Int
    private var remaining: Int
    private var exhausted = false
    private var result = RelayMeasurement()
    private var credited = Set<UInt64>()
    private var outage: ContinuousClock.Instant?
    private var previous: Set<String> = []

    init(seconds: Int, bytes: Int) {
        deadline = start.advanced(by: .seconds(seconds))
        maximum = bytes
        remaining = bytes
    }

    var finished: Bool { exhausted || remaining < 4 * FrameEncoder.maxTargetDatagramBytes || ContinuousClock.now >= deadline }

    // Spread a limited allowance over the requested exercise, keeping health checks responsive.
    func pacingDelay() -> Duration {
        let fraction = Double(maximum - remaining) / Double(maximum)
        let target = start.advanced(by: .milliseconds(start.duration(to: deadline).millisecondsValue * fraction))
        return min(.milliseconds(250), max(.zero, ContinuousClock.now.duration(to: target)))
    }

    func reserve(_ name: String, bytes: Int, retry: Bool? = nil, closing: Bool = false) throws {
        try Task.checkCancellation()
        let canClose = closing && remaining >= bytes + FrameEncoder.maxTargetDatagramBytes
        guard !finished || canClose else {
            // A concurrent wave can exhaust the budget before earlier ACKs arrive.
            // Once stopped, late refunds must never turn a cap into a transport failure.
            exhausted = true
            throw RunLimit.reached
        }
        remaining -= bytes + FrameEncoder.maxTargetDatagramBytes
        var row = result.paths[name] ?? BenchmarkPath(id: name)
        row.sent += bytes
        if let retry {
            row.attempts += 1
            if retry { row.retries += 1 }
        }
        result.paths[name] = row
    }

    func reply(_ name: String, bytes: Int) {
        remaining += FrameEncoder.maxTargetDatagramBytes - bytes
        result.paths[name]?.received += bytes
    }

    func confirmDownload() { result.downloadConfirmed = true }

    func credit(_ name: String, sequence: UInt64, bytes: Int, rtt: Double, download: Bool = false, pathID: UInt8 = 0) {
        guard var row = result.paths[name] else { return }
        row.acknowledgments += 1
        if let last = row.rtt {
            let delta = abs(last - rtt)
            row.jitter = row.jitter.map { $0 * 0.875 + delta * 0.125 } ?? delta
        }
        row.rtt = rtt
        // Downloads already passed the session replay window and a single-use packet waiter.
        if download {
            row.downloaded += bytes
            result.downloadByID[pathID, default: 0] += bytes
        } else if credited.insert(sequence).inserted { row.useful += bytes }
        result.paths[name] = row
        if let outage, previous.count == 1 && previous.contains(name) {
            result.failoverMS = outage.duration(to: .now).millisecondsValue
            self.outage = nil
        }
    }

    func beginBatch() { credited.removeAll(keepingCapacity: true) }

    func withdrawing() {
        if previous.count > 1 { outage = .now }
    }

    func live(_ names: [String]) {
        let current = Set(names)
        if previous.count > 1 && current.count == 1 && outage == nil {
            outage = .now
        }
        if result.sawMultipath && previous.count == 1 && current.count > 1 { result.recovered = true }
        if current.count != 1 { outage = nil }
        previous = current
        result.active = names.sorted()
        result.sawMultipath = result.sawMultipath || result.established
    }

    func snapshot(_ status: String) -> RelayMeasurement {
        result.status = status
        result.seconds = start.duration(to: .now).millisecondsValue / 1000
        result.progress = min(1, max(Double(maximum - remaining) / Double(maximum),
                                     result.seconds * 1000 / start.duration(to: deadline).millisecondsValue))
        let ticks = clock()
        if ticks >= cpuStart, cpuStart >= 0, result.seconds > 0 {
            result.cpuPercent = 100 * Double(ticks - cpuStart) / Double(CLOCKS_PER_SEC) / result.seconds
        }
        var usage = rusage()
        if getrusage(RUSAGE_SELF, &usage) == 0 { result.peakRSS = usage.ru_maxrss }
        return result
    }
}

private extension Duration {
    var millisecondsValue: Double { Double(components.seconds) * 1000 + Double(components.attoseconds) / 1e15 }
}
