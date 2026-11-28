import Foundation
import CryptoKit
import MultiflowCore

/// Connection specification for an external or remote Linux `multiflow-relay` instance.
/// Credentials are supplied strictly as in-memory `Data` (loaded from Keychain or `0600` file), never logged or passed on CLI.
public struct RemoteRelayTargetConfig: Sendable, Equatable {
    public let host: String
    public let port: UInt16
    public let relayIdentityPublicKeyHex: String
    public let preSharedKey: Data?
    public let payloadBytes: Int
    public let allowCellularOptIn: Bool
    public let includeSimulatedBaseline: Bool

    public init(
        host: String,
        port: UInt16,
        relayIdentityPublicKeyHex: String,
        preSharedKey: Data? = nil,
        payloadBytes: Int = 48_000,
        allowCellularOptIn: Bool = false,
        includeSimulatedBaseline: Bool = true
    ) {
        self.host = host
        self.port = port
        self.relayIdentityPublicKeyHex = relayIdentityPublicKeyHex
        self.preSharedKey = preSharedKey
        self.payloadBytes = max(4096, payloadBytes)
        self.allowCellularOptIn = allowCellularOptIn
        self.includeSimulatedBaseline = includeSimulatedBaseline
    }
}

public enum MultipathScenarioStatus: String, Codable, Sendable, Equatable {
    case pass = "PASS"
    case blocked = "BLOCKED"
    case failed = "FAILED"
}

public struct MultipathValidationScenarioEntry: Identifiable, Codable, Sendable, Equatable {
    public var id: String { scenarioName }
    public let scenarioName: String
    public let status: MultipathScenarioStatus
    public let origin: TransportEnvironmentOrigin
    public let pathsUsed: [String]
    public let payloadBytes: Int
    public let completionTimeMilliseconds: Double?
    public let aggregateThroughputBytesPerSecond: Double?
    public let perPathThroughputBytesPerSecond: [String: Double]
    public let interfaceCounterDeltaBytes: [String: UInt64]
    public let averageRTTMilliseconds: Double?
    public let frameLossRatio: Double?
    public let outOfOrderFramesReordered: UInt64?
    public let estimatedReassemblyDelayMilliseconds: Double?
    public let recoveryTimeMilliseconds: Double?
    public let notes: String

    public init(
        scenarioName: String,
        status: MultipathScenarioStatus,
        origin: TransportEnvironmentOrigin,
        pathsUsed: [String] = [],
        payloadBytes: Int,
        completionTimeMilliseconds: Double? = nil,
        aggregateThroughputBytesPerSecond: Double? = nil,
        perPathThroughputBytesPerSecond: [String: Double] = [:],
        interfaceCounterDeltaBytes: [String: UInt64] = [:],
        averageRTTMilliseconds: Double? = nil,
        frameLossRatio: Double? = nil,
        outOfOrderFramesReordered: UInt64? = nil,
        estimatedReassemblyDelayMilliseconds: Double? = nil,
        recoveryTimeMilliseconds: Double? = nil,
        notes: String
    ) {
        self.scenarioName = scenarioName
        self.status = status
        self.origin = origin
        self.pathsUsed = pathsUsed
        self.payloadBytes = payloadBytes
        self.completionTimeMilliseconds = completionTimeMilliseconds
        self.aggregateThroughputBytesPerSecond = aggregateThroughputBytesPerSecond
        self.perPathThroughputBytesPerSecond = perPathThroughputBytesPerSecond
        self.interfaceCounterDeltaBytes = interfaceCounterDeltaBytes
        self.averageRTTMilliseconds = averageRTTMilliseconds
        self.frameLossRatio = frameLossRatio
        self.outOfOrderFramesReordered = outOfOrderFramesReordered
        self.estimatedReassemblyDelayMilliseconds = estimatedReassemblyDelayMilliseconds
        self.recoveryTimeMilliseconds = recoveryTimeMilliseconds
        self.notes = notes
    }
}

public struct RealMultipathValidationReport: Codable, Sendable, Equatable {
    public let timestamp: String
    public let wifiInterfaceBSD: String?
    public let usbTetherInterfaceBSD: String?
    public let cellularOptIn: Bool
    public let relayConfigured: Bool
    public let scenarios: [MultipathValidationScenarioEntry]
    public let remainingUserAction: String
}

/// Milestone 10 repeatable validation runner comparing Wi-Fi alone, iPhone USB alone,
/// and simultaneous Wi-Fi + USB against a remote Linux relay, strictly separating
/// physical measurements from simulated baselines and marking missing physical hardware `BLOCKED`.
public enum RealMultipathValidator {
    public static func runValidation(
        target: RemoteRelayTargetConfig?,
        allowCellularOptIn: Bool = false,
        payloadBytes: Int = 48_000,
        includeSimulatedBaseline: Bool = true
    ) async -> RealMultipathValidationReport {
        let discovery = InterfaceDiscoveryService()
        let snapshot = (try? await discovery.discoverSnapshot())

        let wifiIf = snapshot?.interfaces.first { info in
            info.isUp && info.isRunning && info.kind == .wifi &&
            info.addresses.contains { $0.family == .ipv4 || !$0.isLinkLocal }
        }
        let usbIf = snapshot?.interfaces.first { info in
            info.isUp && info.isRunning && info.kind == .iPhoneUSB &&
            info.addresses.contains { $0.family == .ipv4 || !$0.isLinkLocal }
        }

        let relayConfigured = (target != nil)
        let effectivePayloadBytes = target?.payloadBytes ?? max(4096, payloadBytes)
        let testPayload = MultipathBenchmarkRunner.deterministicPayload(byteCount: effectivePayloadBytes)

        var entries: [MultipathValidationScenarioEntry] = []

        // 1. Optional Simulated Baseline (always explicitly labeled `.simulated`)
        if target?.includeSimulatedBaseline ?? includeSimulatedBaseline {
            if let simResults = try? await MultipathBenchmarkRunner.runSimulatedComparisonSuite(payloadSizeBytes: effectivePayloadBytes) {
                for sim in simResults {
                    entries.append(
                        MultipathValidationScenarioEntry(
                            scenarioName: "Simulated Baseline: \(sim.scenarioName)",
                            status: sim.verifiedByteForByteMatch ? .pass : .failed,
                            origin: .simulated,
                            pathsUsed: sim.perPathThroughputBytesPerSecond.keys.sorted().map { "sim-path-\($0)" },
                            payloadBytes: sim.payloadBytes,
                            completionTimeMilliseconds: sim.completionTimeMilliseconds,
                            aggregateThroughputBytesPerSecond: sim.aggregateSimulatedThroughputBytesPerSecond,
                            perPathThroughputBytesPerSecond: Dictionary(uniqueKeysWithValues: sim.perPathThroughputBytesPerSecond.map { ("path-\($0.key)", $0.value) }),
                            averageRTTMilliseconds: nil,
                            frameLossRatio: sim.framesSent > 0 ? Double(sim.framesDropped) / Double(sim.framesSent) : 0,
                            outOfOrderFramesReordered: sim.outOfOrderFramesReordered,
                            estimatedReassemblyDelayMilliseconds: sim.estimatedReassemblyDelayMilliseconds,
                            recoveryTimeMilliseconds: sim.recoveryTimeMilliseconds,
                            notes: "Deterministic in-process simulation (NOT real internet speed)"
                        )
                    )
                }
            }
        }

        // 2. Physical Scenarios against Remote Linux Relay
        let effectiveCellular = target?.allowCellularOptIn ?? allowCellularOptIn
        let relayKeyData = target.flatMap { decodeHex($0.relayIdentityPublicKeyHex) }
        let pskData = target?.preSharedKey

        // Scenario A: Wi-Fi alone -> Remote Relay
        if let target, let relayKeyData, let wifi = wifiIf {
            let result = await executePhysicalScenario(
                name: "Physical: Wi-Fi Alone -> Remote Relay",
                target: target,
                relayKeyData: relayKeyData,
                pskData: pskData,
                interfaces: [(1, "Wi-Fi", wifi.bsdName, false)],
                payload: testPayload,
                allowMetered: false
            )
            entries.append(result)
        } else {
            let reason: String
            if target == nil {
                reason = "Blocked: No remote Linux relay configured (--relay-host / --relay-port / --relay-key-hex)."
            } else if relayKeyData == nil {
                reason = "Blocked: Invalid or missing pinned Ed25519 relay public key hex."
            } else {
                reason = "Blocked: No active Wi-Fi interface with usable IP discovered."
            }
            entries.append(
                MultipathValidationScenarioEntry(
                    scenarioName: "Physical: Wi-Fi Alone -> Remote Relay",
                    status: .blocked,
                    origin: .remoteRelayInterfacePinned,
                    pathsUsed: wifiIf.map { [$0.bsdName] } ?? [],
                    payloadBytes: effectivePayloadBytes,
                    notes: reason
                )
            )
        }

        // Scenario B: USB Tether Alone -> Remote Relay
        if !effectiveCellular {
            entries.append(
                MultipathValidationScenarioEntry(
                    scenarioName: "Physical: iPhone USB Tether Alone -> Remote Relay",
                    status: .blocked,
                    origin: .remoteRelayInterfacePinned,
                    pathsUsed: usbIf.map { [$0.bsdName] } ?? [],
                    payloadBytes: effectivePayloadBytes,
                    notes: "Blocked by safety default: pass --allow-cellular-probe to opt into cellular/tethered data transfers."
                )
            )
        } else if let target, let relayKeyData, let usb = usbIf {
            let result = await executePhysicalScenario(
                name: "Physical: iPhone USB Tether Alone -> Remote Relay",
                target: target,
                relayKeyData: relayKeyData,
                pskData: pskData,
                interfaces: [(2, "iPhone USB", usb.bsdName, true)],
                payload: testPayload,
                allowMetered: true
            )
            entries.append(result)
        } else {
            entries.append(
                MultipathValidationScenarioEntry(
                    scenarioName: "Physical: iPhone USB Tether Alone -> Remote Relay",
                    status: .blocked,
                    origin: .remoteRelayInterfacePinned,
                    pathsUsed: [],
                    payloadBytes: effectivePayloadBytes,
                    notes: usbIf == nil
                        ? "Blocked: No physical iPhone USB tether attached with active Personal Hotspot IP."
                        : "Blocked: Remote Linux relay not configured (--relay-host / --relay-port / --relay-key-hex)."
                )
            )
        }

        // Scenario C: Wi-Fi + iPhone USB Together -> Remote Relay
        if !effectiveCellular {
            entries.append(
                MultipathValidationScenarioEntry(
                    scenarioName: "Physical: Wi-Fi + iPhone USB Multipath -> Remote Relay",
                    status: .blocked,
                    origin: .remoteRelayInterfacePinned,
                    pathsUsed: [],
                    payloadBytes: effectivePayloadBytes,
                    notes: "Blocked by safety default: requires --allow-cellular-probe AND physical iPhone USB + reachable Linux relay."
                )
            )
        } else if let target, let relayKeyData, let wifi = wifiIf, let usb = usbIf {
            let result = await executePhysicalScenario(
                name: "Physical: Wi-Fi + iPhone USB Multipath -> Remote Relay",
                target: target,
                relayKeyData: relayKeyData,
                pskData: pskData,
                interfaces: [(1, "Wi-Fi", wifi.bsdName, false), (2, "iPhone USB", usb.bsdName, true)],
                payload: testPayload,
                allowMetered: true
            )
            entries.append(result)
        } else {
            entries.append(
                MultipathValidationScenarioEntry(
                    scenarioName: "Physical: Wi-Fi + iPhone USB Multipath -> Remote Relay",
                    status: .blocked,
                    origin: .remoteRelayInterfacePinned,
                    pathsUsed: [],
                    payloadBytes: effectivePayloadBytes,
                    notes: "Blocked: Requires active Wi-Fi, attached iPhone USB Personal Hotspot, and configured reachable Linux relay."
                )
            )
        }

        let formatter = ISO8601DateFormatter()
        let action: String
        if usbIf == nil || target == nil {
            action = "Attach iPhone via USB-C with Personal Hotspot enabled, stream PSK non-interactively via SSH into Keychain (`(set -o pipefail && ssh -T -o BatchMode=yes <SSH_USER>@<HOST> 'sudo -n -u multiflow /bin/cat /etc/multiflow/psk.key' | swift run --package-path Packages/MultiflowCore multiflow-validate --store-psk-keychain <profile> --psk-stdin)`), and run: `swift run --package-path Packages/MultiflowCore multiflow-validate --multipath-lab --relay-host <HOST> --relay-port 5895 --relay-key-hex <PUBHEX> --psk-keychain-account <profile> --allow-cellular-probe`"
        } else {
            action = "Hardware and relay target configured."
        }

        return RealMultipathValidationReport(
            timestamp: formatter.string(from: Date()),
            wifiInterfaceBSD: wifiIf?.bsdName,
            usbTetherInterfaceBSD: usbIf?.bsdName,
            cellularOptIn: effectiveCellular,
            relayConfigured: relayConfigured,
            scenarios: entries,
            remainingUserAction: action
        )
    }

    private static func executePhysicalScenario(
        name: String,
        target: RemoteRelayTargetConfig,
        relayKeyData: Data,
        pskData: Data?,
        interfaces: [(UInt8, String, String, Bool)],
        payload: Data,
        allowMetered: Bool
    ) async -> MultipathValidationScenarioEntry {
        // Strict physical uniqueness check: dual-uplink runs MUST use >= 2 distinct physical OS BSD interfaces.
        if interfaces.count >= 2 && Set(interfaces.map(\.2)).count < 2 {
            return MultipathValidationScenarioEntry(
                scenarioName: name,
                status: .failed,
                origin: .remoteRelayInterfacePinned,
                pathsUsed: interfaces.map(\.2),
                payloadBytes: payload.count,
                notes: "Invalid test: multiple sockets on the same BSD interface do not prove distinct physical uplinks."
            )
        }

        let config = TransportConfiguration(
            mode: .remoteRelayUDP,
            schedulingMode: .latencyWeightedAggregate,
            maxPayloadPerFrame: 1200,
            reorderTimeoutMilliseconds: 150,
            maxReorderWindowFrames: 512,
            maxInflightFramesPerPath: 32,
            relayIdentityPublicKey: relayKeyData,
            requireRelayAuthentication: true,
            preSharedKey: pskData,
            allowMeteredPaths: allowMetered,
            maxMeteredTrafficShare: 0.50
        )

        let mibReader = SystemMIBCounterReader()
        let beforeCounters = (try? await mibReader.readCounters()) ?? []
        let beforeByBSD = Dictionary(uniqueKeysWithValues: beforeCounters.map { ($0.bsdName, $0.bytesSent + $0.bytesReceived) })

        let client = TransportClient(configuration: config, origin: .remoteRelayInterfacePinned, relay: nil)
        do {
            for (pid, label, bsd, metered) in interfaces {
                let path = InterfacePinnedUDPPath(
                    pathId: pid,
                    label: label,
                    interfaceName: bsd,
                    isMetered: metered,
                    relayHost: target.host,
                    relayPort: target.port,
                    allowLoopbackWithoutNWInterface: false
                )
                try await path.connect(timeoutSeconds: 4.0)
                await client.registerPath(path)
            }

            _ = try await client.establishSession()
            _ = await client.sendHeartbeats()
            let snap = try await client.sendPayload(payload, maxRetriesPerFrame: 4)
            await client.closeSession()

            let afterCounters = (try? await mibReader.readCounters()) ?? []
            var counterDeltas: [String: UInt64] = [:]
            for c in afterCounters where interfaces.contains(where: { $0.2 == c.bsdName }) {
                let prev = beforeByBSD[c.bsdName] ?? 0
                let cur = c.bytesSent + c.bytesReceived
                counterDeltas[c.bsdName] = cur >= prev ? (cur - prev) : 0
            }

            let durationMs = max(0.1, snap.lastTransferDurationMilliseconds ?? 1.0)
            var perPathRates: [String: Double] = [:]
            for p in snap.paths {
                perPathRates[p.interfaceName] = Double(p.bytesDelivered) / (durationMs / 1000.0)
            }
            let avgRTT = snap.paths.isEmpty ? nil : (snap.paths.map(\.ewmaRTTMilliseconds).reduce(0, +) / Double(snap.paths.count))
            let totalFrames = snap.totalFramesSent + snap.totalFramesDropped
            let loss = totalFrames > 0 ? Double(snap.totalFramesDropped) / Double(totalFrames) : 0
            let minRTT = snap.paths.map(\.ewmaRTTMilliseconds).min() ?? 0
            let maxRTT = snap.paths.map(\.ewmaRTTMilliseconds).max() ?? 0

            return MultipathValidationScenarioEntry(
                scenarioName: name,
                status: .pass,
                origin: .remoteRelayInterfacePinned,
                pathsUsed: interfaces.map(\.2),
                payloadBytes: payload.count,
                completionTimeMilliseconds: durationMs,
                aggregateThroughputBytesPerSecond: snap.aggregateThroughputBytesPerSecond,
                perPathThroughputBytesPerSecond: perPathRates,
                interfaceCounterDeltaBytes: counterDeltas,
                averageRTTMilliseconds: avgRTT,
                frameLossRatio: loss,
                outOfOrderFramesReordered: snap.outOfOrderFramesReordered,
                estimatedReassemblyDelayMilliseconds: max(0, maxRTT - minRTT),
                recoveryTimeMilliseconds: nil,
                notes: "Authenticated Ed25519+X25519 UDP transfer completed cleanly against remote relay \(target.host):\(target.port)."
            )
        } catch {
            await client.closeSession()
            return MultipathValidationScenarioEntry(
                scenarioName: name,
                status: .failed,
                origin: .remoteRelayInterfacePinned,
                pathsUsed: interfaces.map(\.2),
                payloadBytes: payload.count,
                notes: "Physical validation failed: \(error.localizedDescription)"
            )
        }
    }

    public static func decodeHex(_ hex: String) -> Data? {
        let cleaned = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard cleaned.count % 2 == 0, !cleaned.isEmpty else { return nil }
        var data = Data(capacity: cleaned.count / 2)
        var idx = cleaned.startIndex
        while idx < cleaned.endIndex {
            let next = cleaned.index(idx, offsetBy: 2)
            guard let byte = UInt8(cleaned[idx..<next], radix: 16) else { return nil }
            data.append(byte)
            idx = next
        }
        return data
    }
}
