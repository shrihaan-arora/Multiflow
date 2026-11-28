import Foundation

/// Distinguishes directly observed OS/probe metrics from inferred or unavailable metrics.
public enum MetricOrigin: String, Codable, Sendable, Equatable {
    case measured
    case estimated
    case unavailable
}

/// Passive throughput rate derived strictly from OS interface byte/packet counters (`if_mib`).
/// Represents observed traffic carried by a single interface—NOT maximum link capacity or bonded speed.
public struct ThroughputMeasurement: Codable, Sendable, Equatable {
    public let bsdName: String
    public let downloadBytesPerSecond: Double
    public let uploadBytesPerSecond: Double
    public let packetsReceivedPerSecond: Double
    public let packetsSentPerSecond: Double
    public let totalBytesReceived: UInt64
    public let totalBytesSent: UInt64
    public let inputErrors: UInt64
    public let outputErrors: UInt64
    public let sampleIntervalSeconds: Double
    public let isBaselineOnly: Bool
    public let counterResetDetected: Bool
    public let origin: MetricOrigin

    public init(
        bsdName: String,
        downloadBytesPerSecond: Double,
        uploadBytesPerSecond: Double,
        packetsReceivedPerSecond: Double,
        packetsSentPerSecond: Double,
        totalBytesReceived: UInt64,
        totalBytesSent: UInt64,
        inputErrors: UInt64 = 0,
        outputErrors: UInt64 = 0,
        sampleIntervalSeconds: Double,
        isBaselineOnly: Bool,
        counterResetDetected: Bool = false,
        origin: MetricOrigin = .measured
    ) {
        self.bsdName = bsdName
        self.downloadBytesPerSecond = downloadBytesPerSecond
        self.uploadBytesPerSecond = uploadBytesPerSecond
        self.packetsReceivedPerSecond = packetsReceivedPerSecond
        self.packetsSentPerSecond = packetsSentPerSecond
        self.totalBytesReceived = totalBytesReceived
        self.totalBytesSent = totalBytesSent
        self.inputErrors = inputErrors
        self.outputErrors = outputErrors
        self.sampleIntervalSeconds = sampleIntervalSeconds
        self.isBaselineOnly = isBaselineOnly
        self.counterResetDetected = counterResetDetected
        self.origin = origin
    }
}

/// Lightweight network endpoint used for interface-pinned TCP handshake RTT probing.
/// Using an explicit IP address avoids mDNSResponder routing DNS queries over the default route.
public struct ProbeTarget: Codable, Sendable, Equatable, Hashable {
    public let host: String
    public let port: UInt16
    public let label: String

    public init(host: String, port: UInt16, label: String) {
        self.host = host
        self.port = port
        self.label = label
    }

    public static let cloudflareHTTPS = ProbeTarget(host: "1.1.1.1", port: 443, label: "1.1.1.1:443")
    public static let quad9HTTPS = ProbeTarget(host: "9.9.9.9", port: 443, label: "9.9.9.9:443")
}

/// Single execution outcome from an interface-pinned probe.
public struct ProbeResult: Codable, Sendable, Equatable {
    public let interfaceName: String
    public let target: ProbeTarget
    public let timestamp: Date
    public let succeeded: Bool
    public let rttMilliseconds: Double?
    public let timedOut: Bool
    public let failureReason: String?
    public let verifiedInterfaceName: String?

    public init(
        interfaceName: String,
        target: ProbeTarget,
        timestamp: Date = Date(),
        succeeded: Bool,
        rttMilliseconds: Double? = nil,
        timedOut: Bool = false,
        failureReason: String? = nil,
        verifiedInterfaceName: String? = nil
    ) {
        self.interfaceName = interfaceName
        self.target = target
        self.timestamp = timestamp
        self.succeeded = succeeded
        self.rttMilliseconds = rttMilliseconds
        self.timedOut = timedOut
        self.failureReason = failureReason
        self.verifiedInterfaceName = verifiedInterfaceName
    }
}

/// Health state derived from recent interface-pinned probes.
public enum ProbeHealthStatus: Codable, Sendable, Equatable {
    case idle
    case healthy
    case degraded
    case unreachable
    case optInRequiredForCellular
    case failed(String)
}

/// Aggregated latency, jitter, and reliability telemetry for a single interface.
public struct ProbeMetrics: Codable, Sendable, Equatable {
    public let interfaceName: String
    public let status: ProbeHealthStatus
    public let lastRTTMilliseconds: Double?
    public let averageRTTMilliseconds: Double?
    public let minRTTMilliseconds: Double?
    public let smoothedJitterMilliseconds: Double?
    public let packetLossPercent: Double
    public let successfulProbes: Int
    public let totalProbes: Int
    public let lastSuccessfulAt: Date?
    public let lastFailureReason: String?
    public let origin: MetricOrigin

    public init(
        interfaceName: String,
        status: ProbeHealthStatus = .idle,
        lastRTTMilliseconds: Double? = nil,
        averageRTTMilliseconds: Double? = nil,
        minRTTMilliseconds: Double? = nil,
        smoothedJitterMilliseconds: Double? = nil,
        packetLossPercent: Double = 0.0,
        successfulProbes: Int = 0,
        totalProbes: Int = 0,
        lastSuccessfulAt: Date? = nil,
        lastFailureReason: String? = nil,
        origin: MetricOrigin = .unavailable
    ) {
        self.interfaceName = interfaceName
        self.status = status
        self.lastRTTMilliseconds = lastRTTMilliseconds
        self.averageRTTMilliseconds = averageRTTMilliseconds
        self.minRTTMilliseconds = minRTTMilliseconds
        self.smoothedJitterMilliseconds = smoothedJitterMilliseconds
        self.packetLossPercent = packetLossPercent
        self.successfulProbes = successfulProbes
        self.totalProbes = totalProbes
        self.lastSuccessfulAt = lastSuccessfulAt
        self.lastFailureReason = lastFailureReason
        self.origin = origin
    }
}

/// Combined passive throughput and optional active probe telemetry for one interface.
public struct InterfaceMetricsSnapshot: Identifiable, Codable, Sendable, Equatable {
    public var id: String { bsdName }
    public let bsdName: String
    public let throughput: ThroughputMeasurement?
    public let probe: ProbeMetrics

    public init(
        bsdName: String,
        throughput: ThroughputMeasurement?,
        probe: ProbeMetrics
    ) {
        self.bsdName = bsdName
        self.throughput = throughput
        self.probe = probe
    }
}

/// Point-in-time monitoring output across all tracked interfaces.
public struct NetworkMonitorSnapshot: Codable, Sendable, Equatable {
    public let capturedAt: Date
    public let metricsByInterface: [String: InterfaceMetricsSnapshot]

    /// Sum of currently observed OS Rx byte rates across active interfaces.
    /// Explicitly represents observed concurrent activity, NOT bonded link capacity.
    public let totalObservedDownloadBytesPerSecond: Double

    /// Sum of currently observed OS Tx byte rates across active interfaces.
    /// Explicitly represents observed concurrent activity, NOT bonded link capacity.
    public let totalObservedUploadBytesPerSecond: Double

    public init(
        capturedAt: Date = Date(),
        metricsByInterface: [String: InterfaceMetricsSnapshot]
    ) {
        self.capturedAt = capturedAt
        self.metricsByInterface = metricsByInterface
        self.totalObservedDownloadBytesPerSecond = metricsByInterface.values.reduce(0.0) { partial, item in
            partial + (item.throughput?.downloadBytesPerSecond ?? 0.0)
        }
        self.totalObservedUploadBytesPerSecond = metricsByInterface.values.reduce(0.0) { partial, item in
            partial + (item.throughput?.uploadBytesPerSecond ?? 0.0)
        }
    }
}
