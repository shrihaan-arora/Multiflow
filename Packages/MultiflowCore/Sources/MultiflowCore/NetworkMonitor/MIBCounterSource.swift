import Foundation
import Darwin

/// Errors emitted while polling OS interface MIB counters.
public enum MIBCounterError: Error, LocalizedError, Equatable {
    case sysctlFailed(errno: Int32)

    public var errorDescription: String? {
        switch self {
        case .sysctlFailed(let code):
            return "Failed to read interface MIB counters (errno \(code): \(String(cString: strerror(code))))"
        }
    }
}

/// Raw cumulative kernel byte and packet counter snapshot for a single interface at a monotonic timestamp.
public struct InterfaceCounterSample: Sendable, Equatable {
    public let bsdName: String
    public let interfaceIndex: UInt32
    public let bytesReceived: UInt64
    public let bytesSent: UInt64
    public let packetsReceived: UInt64
    public let packetsSent: UInt64
    public let inputErrors: UInt64
    public let outputErrors: UInt64
    public let monotonicTimestampNanoseconds: UInt64

    public init(
        bsdName: String,
        interfaceIndex: UInt32,
        bytesReceived: UInt64,
        bytesSent: UInt64,
        packetsReceived: UInt64,
        packetsSent: UInt64,
        inputErrors: UInt64 = 0,
        outputErrors: UInt64 = 0,
        monotonicTimestampNanoseconds: UInt64
    ) {
        self.bsdName = bsdName
        self.interfaceIndex = interfaceIndex
        self.bytesReceived = bytesReceived
        self.bytesSent = bytesSent
        self.packetsReceived = packetsReceived
        self.packetsSent = packetsSent
        self.inputErrors = inputErrors
        self.outputErrors = outputErrors
        self.monotonicTimestampNanoseconds = monotonicTimestampNanoseconds
    }
}

/// Protocol abstracting native interface MIB counter reads for hardware-independent unit testing.
public protocol MIBCounterSource: Sendable {
    func readCounters() async throws -> [InterfaceCounterSample]
}

/// Native macOS implementation reading 64-bit `ifmibdata` counters via `<net/if_mib.h>`.
public struct SystemMIBCounterReader: MIBCounterSource {
    public init() {}

    public func readCounters() async throws -> [InterfaceCounterSample] {
        try await Task.detached(priority: .utility) {
            try Self.readCountersSync()
        }.value
    }

    private static func readCountersSync() throws -> [InterfaceCounterSample] {
        var countMIB: [Int32] = [CTL_NET, PF_LINK, NETLINK_GENERIC, IFMIB_SYSTEM, IFMIB_IFCOUNT]
        var ifCount: Int32 = 0
        var countSize = MemoryLayout<Int32>.size

        if sysctl(&countMIB, UInt32(countMIB.count), &ifCount, &countSize, nil, 0) != 0 {
            throw MIBCounterError.sysctlFailed(errno: errno)
        }

        guard ifCount > 0 else { return [] }

        var samples: [InterfaceCounterSample] = []
        samples.reserveCapacity(Int(ifCount))
        var dataSize = MemoryLayout<ifmibdata>.size

        for row in 1...ifCount {
            var mib: [Int32] = [CTL_NET, PF_LINK, NETLINK_GENERIC, IFMIB_IFDATA, row, IFDATA_GENERAL]
            var ifmib = ifmibdata()
            if sysctl(&mib, UInt32(mib.count), &ifmib, &dataSize, nil, 0) == 0 {
                let timestamp = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
                let bsdName = withUnsafeBytes(of: ifmib.ifmd_name) { bytes in
                    let truncated = bytes.prefix(while: { $0 != 0 })
                    return String(decoding: truncated, as: UTF8.self)
                }
                guard !bsdName.isEmpty else { continue }

                samples.append(
                    InterfaceCounterSample(
                        bsdName: bsdName,
                        interfaceIndex: UInt32(row),
                        bytesReceived: ifmib.ifmd_data.ifi_ibytes,
                        bytesSent: ifmib.ifmd_data.ifi_obytes,
                        packetsReceived: ifmib.ifmd_data.ifi_ipackets,
                        packetsSent: ifmib.ifmd_data.ifi_opackets,
                        inputErrors: ifmib.ifmd_data.ifi_ierrors,
                        outputErrors: ifmib.ifmd_data.ifi_oerrors,
                        monotonicTimestampNanoseconds: timestamp
                    )
                )
            }
        }

        return samples
    }
}

/// Pure, testable calculator transforming consecutive `InterfaceCounterSample` snapshots into rates.
/// Handles initial baselines, counter resets/rollovers, invalid time intervals, and vanished interfaces.
public struct ThroughputCalculator: Sendable {
    private var previousSamples: [String: InterfaceCounterSample] = [:]
    private let minimumValidIntervalSeconds: Double

    public init(minimumValidIntervalSeconds: Double = 0.001) {
        self.minimumValidIntervalSeconds = minimumValidIntervalSeconds
    }

    /// Computes throughput measurements for the given batch of raw samples and prunes vanished interfaces.
    public mutating func process(samples: [InterfaceCounterSample]) -> [String: ThroughputMeasurement] {
        var results: [String: ThroughputMeasurement] = [:]
        var nextState: [String: InterfaceCounterSample] = [:]

        for current in samples {
            let previous = previousSamples[current.bsdName]
            let measurement = Self.computeMeasurement(
                previous: previous,
                current: current,
                minimumValidIntervalSeconds: minimumValidIntervalSeconds
            )
            results[current.bsdName] = measurement

            // Only advance baseline if monotonic time moved forward or there was no prior sample;
            // on reset/regression, re-baseline at current sample immediately.
            if let prev = previous,
               current.monotonicTimestampNanoseconds <= prev.monotonicTimestampNanoseconds {
                // Keep prior valid baseline when clock interval is invalid/duplicate.
                nextState[current.bsdName] = prev
            } else {
                nextState[current.bsdName] = current
            }
        }

        // Interfaces absent from `samples` are pruned automatically by replacing `previousSamples`.
        previousSamples = nextState
        return results
    }

    /// Removes all stored baseline samples (e.g., on monitor reset).
    public mutating func reset() {
        previousSamples.removeAll()
    }

    /// Pure delta calculation between an optional previous sample and the current sample.
    public static func computeMeasurement(
        previous: InterfaceCounterSample?,
        current: InterfaceCounterSample,
        minimumValidIntervalSeconds: Double = 0.001
    ) -> ThroughputMeasurement {
        guard let previous else {
            return ThroughputMeasurement(
                bsdName: current.bsdName,
                downloadBytesPerSecond: 0,
                uploadBytesPerSecond: 0,
                packetsReceivedPerSecond: 0,
                packetsSentPerSecond: 0,
                totalBytesReceived: current.bytesReceived,
                totalBytesSent: current.bytesSent,
                inputErrors: current.inputErrors,
                outputErrors: current.outputErrors,
                sampleIntervalSeconds: 0,
                isBaselineOnly: true,
                counterResetDetected: false,
                origin: .measured
            )
        }

        // Guard against clock skew or zero/sub-millisecond intervals.
        guard current.monotonicTimestampNanoseconds > previous.monotonicTimestampNanoseconds else {
            return ThroughputMeasurement(
                bsdName: current.bsdName,
                downloadBytesPerSecond: 0,
                uploadBytesPerSecond: 0,
                packetsReceivedPerSecond: 0,
                packetsSentPerSecond: 0,
                totalBytesReceived: current.bytesReceived,
                totalBytesSent: current.bytesSent,
                inputErrors: current.inputErrors,
                outputErrors: current.outputErrors,
                sampleIntervalSeconds: 0,
                isBaselineOnly: true,
                counterResetDetected: false,
                origin: .unavailable
            )
        }

        let elapsedSeconds = Double(current.monotonicTimestampNanoseconds - previous.monotonicTimestampNanoseconds) / 1_000_000_000.0
        guard elapsedSeconds >= minimumValidIntervalSeconds else {
            return ThroughputMeasurement(
                bsdName: current.bsdName,
                downloadBytesPerSecond: 0,
                uploadBytesPerSecond: 0,
                packetsReceivedPerSecond: 0,
                packetsSentPerSecond: 0,
                totalBytesReceived: current.bytesReceived,
                totalBytesSent: current.bytesSent,
                inputErrors: current.inputErrors,
                outputErrors: current.outputErrors,
                sampleIntervalSeconds: elapsedSeconds,
                isBaselineOnly: true,
                counterResetDetected: false,
                origin: .unavailable
            )
        }

        // Check for counter reset / rollover (prevent UInt64 underflow).
        let rxReset = current.bytesReceived < previous.bytesReceived || current.packetsReceived < previous.packetsReceived
        let txReset = current.bytesSent < previous.bytesSent || current.packetsSent < previous.packetsSent

        if rxReset || txReset {
            return ThroughputMeasurement(
                bsdName: current.bsdName,
                downloadBytesPerSecond: 0,
                uploadBytesPerSecond: 0,
                packetsReceivedPerSecond: 0,
                packetsSentPerSecond: 0,
                totalBytesReceived: current.bytesReceived,
                totalBytesSent: current.bytesSent,
                inputErrors: current.inputErrors,
                outputErrors: current.outputErrors,
                sampleIntervalSeconds: elapsedSeconds,
                isBaselineOnly: true,
                counterResetDetected: true,
                origin: .measured
            )
        }

        let rxDelta = Double(current.bytesReceived - previous.bytesReceived)
        let txDelta = Double(current.bytesSent - previous.bytesSent)
        let rxPktDelta = Double(current.packetsReceived - previous.packetsReceived)
        let txPktDelta = Double(current.packetsSent - previous.packetsSent)

        return ThroughputMeasurement(
            bsdName: current.bsdName,
            downloadBytesPerSecond: rxDelta / elapsedSeconds,
            uploadBytesPerSecond: txDelta / elapsedSeconds,
            packetsReceivedPerSecond: rxPktDelta / elapsedSeconds,
            packetsSentPerSecond: txPktDelta / elapsedSeconds,
            totalBytesReceived: current.bytesReceived,
            totalBytesSent: current.bytesSent,
            inputErrors: current.inputErrors,
            outputErrors: current.outputErrors,
            sampleIntervalSeconds: elapsedSeconds,
            isBaselineOnly: false,
            counterResetDetected: false,
            origin: .measured
        )
    }
}
