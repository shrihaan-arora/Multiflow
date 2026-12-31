import Foundation

/// Only parse known scalar cards. Never render remote markup or follow links.
public struct BallisticMetrics: Sendable {
    public enum Field: String, CaseIterable, Sendable {
        case relayMinutes = "Relay uptime · min", hostMinutes = "Host uptime · min"
        case cpu = "CPU %", temperature = "CPU °C", ram = "RAM %"
        case disk = "Disk used %", free = "Free GiB", capacity = "Capacity GiB"
        case sessions = "Sessions", rejected = "Rejected handshakes", restarts = "Restarts"
        case inbound = "Inbound KiB/s", outbound = "Outbound KiB/s", age = "Metric age · s"

        func accepts(_ value: Double) -> Bool {
            guard value.isFinite else { return false }
            switch self {
            case .cpu, .ram, .disk: return (0...100).contains(value)
            case .temperature: return (-100...200).contains(value)
            case .sessions, .rejected, .restarts: return value >= 0 && value.rounded() == value
            default: return value >= 0
            }
        }
    }

    public private(set) var values: [Field: Double] = [:]
    public private(set) var service: String?
    public let received: Date

    public init(html: String, received: Date = Date()) throws {
        self.received = received
        guard html.contains("<h1>Ballistic</h1>") else { throw URLError(.cannotParseResponse) }
        for match in html.matches(of: /<article[^>]*>([^<]+)<b>([^<]+)<\/b>/) {
            let label = match.1.trimmingCharacters(in: .whitespacesAndNewlines)
            let raw = match.2.trimmingCharacters(in: .whitespacesAndNewlines)
            if label == "Relay", ["active", "inactive", "failed", "activating"].contains(raw) {
                service = raw
            }
            if let field = Field(rawValue: label), let number = Double(raw), field.accepts(number) {
                values[field] = number
            }
        }
        guard !values.isEmpty || service != nil else { throw URLError(.cannotParseResponse) }
    }

    public func display(_ field: Field) -> String {
        guard let number = values[field] else { return "—" }
        if field == .relayMinutes || field == .hostMinutes {
            guard number < 1e12 else { return "—" }
            let minutes = Int(number)
            return "\(minutes / 1440)d \((minutes / 60) % 24)h \(minutes % 60)m"
        }
        return number.formatted(.number.precision(.fractionLength(0...2)))
    }

    public func stale(at now: Date) -> Bool {
        guard let age = values[.age] else { return true }
        return age + now.timeIntervalSince(received) >= 60
    }

    public static let defaultLocalURL = URL(string: "http://127.0.0.1:8765/")!

    /// Validates that plaintext HTTP is permitted only on loopback (preserving secure SSH tunnels);
    /// any remote or Tailscale management dashboard URL must use HTTPS.
    public static func validateDashboardURL(_ url: URL) throws -> URL {
        guard let scheme = url.scheme?.lowercased(), let host = url.host?.lowercased(), !host.isEmpty else {
            throw URLError(.unsupportedURL)
        }
        let isLoopback = host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]"
        if scheme == "https" || (scheme == "http" && isLoopback) {
            return url
        }
        throw URLError(.unsupportedURL)
    }

    public static func fetch(baseURL: URL = defaultLocalURL) async throws -> Self {
        let targetURL = try validateDashboardURL(baseURL)
        let config = URLSessionConfiguration.ephemeral
        config.connectionProxyDictionary = [:]
        config.timeoutIntervalForResource = 6
        let session = URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (bytes, response) = try await session.bytes(from: targetURL)
        guard (response as? HTTPURLResponse)?.statusCode == 200, response.mimeType == "text/html"
        else { throw URLError(.badServerResponse) }
        var data = Data()
        for try await byte in bytes {
            guard data.count < 262144 else { throw URLError(.dataLengthExceedsMaximum) }
            data.append(byte)
        }
        return try Self(html: String(decoding: data, as: UTF8.self))
    }
}

private final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

public struct DashboardReading: Sendable {
    public private(set) var history: [BallisticMetrics] = []
    public private(set) var last: BallisticMetrics?
    public private(set) var failure: String?
    public init() {}

    public mutating func record(_ result: Result<BallisticMetrics, Error>) {
        switch result {
        case .success(let sample):
            if !sample.stale(at: sample.received) {
                history.append(sample)
                if history.count > 120 { history.removeFirst() }
            }
            last = sample
            failure = nil
        case .failure(let error):
            failure = (error as? URLError)?.code == .cannotParseResponse
                ? "Unreadable dashboard" : "Offline · check SSH tunnel"
        }
    }

    public func status(at date: Date) -> String {
        if let failure { return last == nil ? failure : failure + " · cached" }
        guard let last else { return "Waiting for dashboard" }
        return last.stale(at: date) ? "Stale or unknown age" : "Online"
    }
}
