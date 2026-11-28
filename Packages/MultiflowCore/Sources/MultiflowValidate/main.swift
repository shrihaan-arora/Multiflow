import Foundation
import MultiflowCore
import MultiflowTransport

/// Read-only hardware validation runner (Milestone 5) and opt-in multipath relay validator (Milestones 10–12).
/// Supports human-readable output, `--json`, `--allow-cellular-probe`, `--passive-only`, `--watch <seconds>`,
/// and `--multipath-lab [--relay-host H --relay-port P --relay-key-hex K --psk-keychain-account A|--psk-file F]`.
/// Never accepts raw PSKs directly on the command line.
@main
struct MultiflowValidateCLI {
    struct ValidationCheckReport: Codable, Sendable {
        let name: String
        let status: String      // PASS | FAIL | BLOCKED
        let origin: String      // measured | inferred | unavailable | blocked | failed
        let evidence: String
    }

    struct InterfaceValidationRecord: Codable, Sendable {
        let bsdName: String
        let displayName: String
        let kind: String
        let status: String
        let isMetered: Bool
        let ipv4Status: String
        let ipv6Status: String
        let gatewayStatus: String
        let routeRole: String
        let throughputOrigin: String
        let downloadBytesPerSecond: Double?
        let uploadBytesPerSecond: Double?
        let totalBytesReceived: UInt64?
        let totalBytesSent: UInt64?
        let health: String
        let healthReasons: [String]
        let probeOrigin: String
        let probeStatus: String
        let probeRTTMilliseconds: Double?
        let probeJitterMilliseconds: Double?
        let probePacketLossPercent: Double
        let probeError: String?
    }

    struct StructuredValidationReport: Codable, Sendable {
        let timestamp: String
        let cellularProbeOptIn: Bool
        let activeExternalCount: Int
        let primaryIPv4DefaultInterface: String?
        let primaryIPv6DefaultInterface: String?
        let scopedSecondaryInterfaces: [String]
        let wifiActive: Bool
        let usbTetherActive: Bool
        let interfaces: [InterfaceValidationRecord]
        let schedulerPolicy: String
        let schedulerOutcome: String
        let preferredInterfaceBSD: String?
        let secondaryInterfaceBSD: String?
        let schedulerSummary: String
        let transitionsObserved: [String]
        let checks: [ValidationCheckReport]
        let remainingUserAction: String?
    }

    static func main() async {
        let args = CommandLine.arguments
        let allowCellularProbe = args.contains("--allow-cellular-probe")
        let skipActiveProbes = args.contains("--passive-only")
        let jsonMode = args.contains("--json")
        let watchSeconds = parseWatchSeconds(args: args)

        if args.contains("--multipath-lab") || args.contains("--store-psk-keychain") {
            await runMultipathLabCLI(args: args, allowCellularProbe: allowCellularProbe, jsonMode: jsonMode)
            return
        }

        let probePolicy = ProbePolicy(
            passiveIntervalSeconds: 1.0,
            activeProbingEnabled: !skipActiveProbes,
            allowMeteredProbing: allowCellularProbe,
            probeIntervalSeconds: 5.0,
            probeTimeoutSeconds: 3.0,
            target: .cloudflareHTTPS
        )

        let manager = ConnectionManager(
            probePolicy: probePolicy,
            cellularPolicy: allowCellularProbe ? .failoverOnly : .disallowed
        )

        do {
            // Sample 1: Establish initial baseline counters and discovery state.
            let initial = try await manager.refreshState(runEligibleProbes: false)
            try await Task.sleep(nanoseconds: 1_200_000_000)

            let optInBSDs: Set<String> = allowCellularProbe
                ? Set(initial.interfaces.filter(\.isMetered).map(\.info.bsdName))
                : []

            // Sample 2: Capture passive counter deltas + interface-pinned probes.
            var finalState = try await manager.refreshState(
                runEligibleProbes: !skipActiveProbes,
                explicitOptInInterfaces: optInBSDs
            )

            // Optional watch window for Scenario C lifecycle transition validation.
            if watchSeconds > 0 {
                if !jsonMode {
                    print("Observing interface/route transitions for \(Int(watchSeconds))s...")
                }
                await manager.startMonitoring(passiveSamplingIntervalSeconds: 1.0, enablePeriodicSampling: true)
                try await Task.sleep(nanoseconds: UInt64(watchSeconds * 1_000_000_000))
                finalState = await manager.snapshot()
                await manager.stopMonitoring()
            }

            let report = buildReport(
                state: finalState,
                allowCellularProbe: allowCellularProbe,
                skipActiveProbes: skipActiveProbes
            )

            if jsonMode {
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                let data = try encoder.encode(report)
                print(String(decoding: data, as: UTF8.self))
            } else {
                printHumanReport(report)
            }
        } catch {
            if jsonMode {
                print("{\"error\": \"\(error.localizedDescription)\"}")
            } else {
                print("Validation failed: \(error.localizedDescription)")
            }
        }
    }

    private static func parseArg(_ flag: String, args: [String]) -> String? {
        guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
        return args[idx + 1]
    }

    private static func runMultipathLabCLI(
        args: [String],
        allowCellularProbe: Bool,
        jsonMode: Bool
    ) async {
        // Security check: explicitly forbid raw PSK hex strings in CLI arguments / shell history / ps output
        if args.contains(where: { $0 == "--psk-hex" || $0.hasPrefix("--psk-hex=") }) {
            print("SECURITY ERROR: --psk-hex has been removed. Supply secrets via macOS Keychain (--psk-keychain-account) or an owner-only 0600 file (--psk-file).")
            exit(2)
        }

        if let storeAccount = parseArg("--store-psk-keychain", args: args) {
            let useStdin = args.contains("--psk-stdin")
            let filePath = parseArg("--psk-file", args: args)
            guard useStdin || filePath != nil else {
                print("Usage: multiflow-validate --store-psk-keychain <account> (--psk-stdin | --psk-file <0600-file>)")
                exit(2)
            }
            do {
                let psk: Data
                if useStdin {
                    let rawData = FileHandle.standardInput.readDataToEndOfFile()
                    let rawString = String(decoding: rawData, as: UTF8.self)
                    psk = try RelayCredentialStore.parseHexPSK(from: rawString)
                } else if let filePath {
                    psk = try RelayCredentialStore.loadHexSecretFromProtectedFile(atPath: filePath)
                } else {
                    exit(2)
                }
                try RelayCredentialStore.savePSK(psk, account: storeAccount)
                print("Stored relay PSK securely in macOS Keychain under account '\(storeAccount)'.")
                return
            } catch {
                print("Failed to store PSK in Keychain: \(error.localizedDescription)")
                exit(1)
            }
        }

        let relayHost = parseArg("--relay-host", args: args)
        let relayPort = parseArg("--relay-port", args: args).flatMap(UInt16.init) ?? 5895
        let relayKeyHex = parseArg("--relay-key-hex", args: args)
        let keychainAccount = parseArg("--psk-keychain-account", args: args)
        let pskFile = parseArg("--psk-file", args: args)
        let payloadBytes = parseArg("--payload-bytes", args: args).flatMap(Int.init) ?? 48_000
        let includeSim = !args.contains("--no-simulated-baseline")

        var loadedPSK: Data?
        do {
            if let keychainAccount {
                loadedPSK = try RelayCredentialStore.loadPSK(account: keychainAccount)
            } else if let pskFile {
                loadedPSK = try RelayCredentialStore.loadHexSecretFromProtectedFile(atPath: pskFile)
            } else if let envHex = ProcessInfo.processInfo.environment["MULTIFLOW_RELAY_PSK"] {
                loadedPSK = RealMultipathValidator.decodeHex(envHex)
            }
        } catch {
            print("Credential loading failed: \(error.localizedDescription)")
            exit(1)
        }

        let target: RemoteRelayTargetConfig?
        if let relayHost, let relayKeyHex {
            target = RemoteRelayTargetConfig(
                host: relayHost,
                port: relayPort,
                relayIdentityPublicKeyHex: relayKeyHex,
                preSharedKey: loadedPSK,
                payloadBytes: payloadBytes,
                allowCellularOptIn: allowCellularProbe,
                includeSimulatedBaseline: includeSim
            )
        } else {
            target = nil
        }

        let report = await RealMultipathValidator.runValidation(
            target: target,
            allowCellularOptIn: allowCellularProbe,
            payloadBytes: payloadBytes,
            includeSimulatedBaseline: includeSim
        )

        if jsonMode {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            if let data = try? encoder.encode(report) {
                print(String(decoding: data, as: UTF8.self))
            }
        } else {
            print("=== Multiflow Milestone 10 Multipath Validation Report ===")
            print("Timestamp: \(report.timestamp) | Wi-Fi: \(report.wifiInterfaceBSD ?? "None") | iPhone USB: \(report.usbTetherInterfaceBSD ?? "None")")
            print("Cellular Opt-In: \(report.cellularOptIn) | Remote Relay Configured: \(report.relayConfigured)\n")
            for scenario in report.scenarios {
                let aggStr = scenario.aggregateThroughputBytesPerSecond.map { String(format: "%.0f KB/s", $0 / 1024.0) } ?? "n/a"
                let durStr = scenario.completionTimeMilliseconds.map { String(format: "%.1f ms", $0) } ?? "n/a"
                let rttStr = scenario.averageRTTMilliseconds.map { String(format: "%.1f ms", $0) } ?? "n/a"
                print("[\(scenario.status.rawValue)] (\(scenario.origin.displayLabel)) \(scenario.scenarioName)")
                print("  Duration=\(durStr) Aggregate=\(aggStr) AvgRTT=\(rttStr) | \(scenario.notes)")
            }
            print("\nRemaining User Action: \(report.remainingUserAction)")
        }
    }

    private static func parseWatchSeconds(args: [String]) -> Double {
        guard let idx = args.firstIndex(of: "--watch"), idx + 1 < args.count,
              let value = Double(args[idx + 1]), value > 0 else {
            return 0
        }
        return value
    }

    private static func buildReport(
        state: MultiflowState,
        allowCellularProbe: Bool,
        skipActiveProbes: Bool
    ) -> StructuredValidationReport {
        let external = state.interfaces.filter { $0.info.kind.isExternalUplinkCandidate }
        let wifi = external.first(where: { $0.info.kind == .wifi && $0.info.status == .up && $0.info.primaryIPv4Address != nil })
        let usb = external.first(where: { $0.info.kind == .iPhoneUSB && $0.info.status == .up })

        let records: [InterfaceValidationRecord] = external.map { item in
            let tp = item.metrics?.throughput
            let measuredTP = (tp != nil && !(tp?.isBaselineOnly ?? true) && tp?.origin == .measured)
            let probe = item.metrics?.probe
            let routeRole = item.info.isDefaultRoute
                ? "PRIMARY_DEFAULT"
                : (item.info.hasScopedDefaultRoute ? "SCOPED_DEFAULT" : "NONE")

            return InterfaceValidationRecord(
                bsdName: item.info.bsdName,
                displayName: item.info.displayName,
                kind: item.info.kind.rawValue,
                status: item.info.status.rawValue,
                isMetered: item.isMetered,
                ipv4Status: item.info.primaryIPv4Address != nil ? "present_redacted" : "unavailable",
                ipv6Status: item.info.primaryIPv6Address != nil ? "present_redacted" : "unavailable",
                gatewayStatus: (item.info.ipv4Gateway != nil || item.info.ipv6Gateway != nil) ? "present_redacted" : "unavailable",
                routeRole: routeRole,
                throughputOrigin: measuredTP ? "measured" : "unavailable",
                downloadBytesPerSecond: measuredTP ? tp?.downloadBytesPerSecond : nil,
                uploadBytesPerSecond: measuredTP ? tp?.uploadBytesPerSecond : nil,
                totalBytesReceived: tp?.totalBytesReceived,
                totalBytesSent: tp?.totalBytesSent,
                health: item.health.health.rawValue,
                healthReasons: item.health.reasons.map(\.description),
                probeOrigin: probe?.origin.rawValue ?? "unavailable",
                probeStatus: "\(probe?.status ?? .idle)",
                probeRTTMilliseconds: probe?.lastRTTMilliseconds,
                probeJitterMilliseconds: probe?.smoothedJitterMilliseconds,
                probePacketLossPercent: probe?.packetLossPercent ?? 0.0,
                probeError: probe?.lastFailureReason
            )
        }

        var checks: [ValidationCheckReport] = []

        // 1. Wi-Fi discovery
        if let wifi {
            checks.append(ValidationCheckReport(
                name: "Wi-Fi discovery",
                status: "PASS",
                origin: "measured",
                evidence: "Detected \(wifi.info.bsdName) (\(wifi.info.displayName)), status=up, IPv4/GW present"
            ))
        } else {
            checks.append(ValidationCheckReport(
                name: "Wi-Fi discovery",
                status: "FAIL",
                origin: "failed",
                evidence: "No active Wi-Fi uplink discovered with valid IPv4 address"
            ))
        }

        // 2. USB tether discovery
        if let usb {
            checks.append(ValidationCheckReport(
                name: "USB tether discovery",
                status: "PASS",
                origin: "measured",
                evidence: "Detected \(usb.info.bsdName) (\(usb.info.displayName)), status=\(usb.info.status.rawValue)"
            ))
        } else {
            checks.append(ValidationCheckReport(
                name: "USB tether discovery",
                status: "BLOCKED",
                origin: "blocked",
                evidence: "No physical iPhone USB tether detected on host"
            ))
        }

        // 3. Simultaneous detection
        if let wifi, let usb {
            checks.append(ValidationCheckReport(
                name: "Simultaneous Wi-Fi + USB detection",
                status: "PASS",
                origin: "measured",
                evidence: "Detected \(wifi.info.bsdName) (Wi-Fi) alongside \(usb.info.bsdName) (iPhone USB)"
            ))
        } else {
            checks.append(ValidationCheckReport(
                name: "Simultaneous Wi-Fi + USB detection",
                status: "BLOCKED",
                origin: "blocked",
                evidence: "Requires active Wi-Fi AND physically tethered iPhone Personal Hotspot"
            ))
        }

        // 4. Primary default route
        if let primary = state.primaryDefaultRoute {
            checks.append(ValidationCheckReport(
                name: "Default route detection",
                status: "PASS",
                origin: "measured",
                evidence: "Primary IPv4 default route owned by \(primary.interfaceName)"
            ))
        } else {
            checks.append(ValidationCheckReport(
                name: "Default route detection",
                status: "FAIL",
                origin: "failed",
                evidence: "No unscoped IPv4 default route detected"
            ))
        }

        // 5. Scoped secondary route
        let usbScoped = usb.map { $0.info.hasScopedDefaultRoute } ?? false
        if usb != nil {
            checks.append(ValidationCheckReport(
                name: "Scoped route inspection (USB)",
                status: usbScoped ? "PASS" : "FAIL",
                origin: usbScoped ? "measured" : "failed",
                evidence: usbScoped ? "Secondary RTF_IFSCOPE route present for \(usb!.info.bsdName)" : "No scoped route present for \(usb!.info.bsdName)"
            ))
        } else {
            checks.append(ValidationCheckReport(
                name: "Scoped route inspection (USB)",
                status: state.scopedSecondaryRoutes.isEmpty ? "BLOCKED" : "BLOCKED",
                origin: "blocked",
                evidence: "Observed scoped routes: \(state.scopedSecondaryRoutes.map { "\($0.interfaceName)(\($0.family.rawValue))" }.joined(separator: ", ")); iPhone USB not attached"
            ))
        }

        // 6. Per-interface MIB counters
        if let wifi, let tp = wifi.metrics?.throughput, !tp.isBaselineOnly {
            checks.append(ValidationCheckReport(
                name: "Per-interface counters",
                status: usb == nil ? "PASS (Wi-Fi only)" : "PASS",
                origin: "measured",
                evidence: String(format: "%@: rx=%.0f B/s, tx=%.0f B/s (totalRx=%llu)", wifi.info.bsdName, tp.downloadBytesPerSecond, tp.uploadBytesPerSecond, tp.totalBytesReceived)
            ))
        } else {
            checks.append(ValidationCheckReport(
                name: "Per-interface counters",
                status: "FAIL",
                origin: "unavailable",
                evidence: "Failed to gather measured counter delta"
            ))
        }

        // 7. Interface-pinned Wi-Fi probe
        if skipActiveProbes {
            checks.append(ValidationCheckReport(
                name: "Interface-pinned Wi-Fi probe",
                status: "BLOCKED",
                origin: "blocked",
                evidence: "Skipped due to --passive-only flag"
            ))
        } else if let wifi, let probe = wifi.metrics?.probe, probe.successfulProbes > 0 {
            checks.append(ValidationCheckReport(
                name: "Interface-pinned Wi-Fi probe",
                status: "PASS",
                origin: "measured",
                evidence: String(format: "%@ bound probe succeeded: rtt=%.1fms loss=%.0f%%", wifi.info.bsdName, probe.lastRTTMilliseconds ?? 0, probe.packetLossPercent)
            ))
        } else {
            checks.append(ValidationCheckReport(
                name: "Interface-pinned Wi-Fi probe",
                status: "FAIL",
                origin: "failed",
                evidence: wifi?.metrics?.probe.lastFailureReason ?? "Wi-Fi probe did not succeed"
            ))
        }

        // 8. Interface-pinned USB probe
        if usb == nil {
            checks.append(ValidationCheckReport(
                name: "Interface-pinned USB probe",
                status: "BLOCKED",
                origin: "blocked",
                evidence: "No physical iPhone USB tether connected"
            ))
        } else if !allowCellularProbe {
            checks.append(ValidationCheckReport(
                name: "Interface-pinned USB probe",
                status: "BLOCKED",
                origin: "blocked",
                evidence: "Cellular/metered probing blocked unless --allow-cellular-probe opt-in flag is provided"
            ))
        } else if let probe = usb?.metrics?.probe, probe.successfulProbes > 0 {
            checks.append(ValidationCheckReport(
                name: "Interface-pinned USB probe",
                status: "PASS",
                origin: "measured",
                evidence: String(format: "%@ bound probe succeeded: rtt=%.1fms", usb!.info.bsdName, probe.lastRTTMilliseconds ?? 0)
            ))
        } else {
            checks.append(ValidationCheckReport(
                name: "Interface-pinned USB probe",
                status: "FAIL",
                origin: "failed",
                evidence: usb?.metrics?.probe.lastFailureReason ?? "USB probe failed"
            ))
        }

        let remainingAction = usb == nil
            ? "Connect iPhone via USB-C, trust this Mac, enable Personal Hotspot, and re-run `swift run --package-path Packages/MultiflowCore multiflow-validate --allow-cellular-probe --watch 10`."
            : nil

        return StructuredValidationReport(
            timestamp: ISO8601DateFormatter().string(from: Date()),
            cellularProbeOptIn: allowCellularProbe,
            activeExternalCount: state.activeExternalInterfaces.count,
            primaryIPv4DefaultInterface: state.primaryDefaultRoute?.interfaceName,
            primaryIPv6DefaultInterface: state.primaryIPv6DefaultRoute?.interfaceName,
            scopedSecondaryInterfaces: state.scopedSecondaryRoutes.map { "\($0.interfaceName)(\($0.family.rawValue))" },
            wifiActive: wifi != nil,
            usbTetherActive: usb != nil,
            interfaces: records,
            schedulerPolicy: state.scheduleReport.policy.rawValue,
            schedulerOutcome: state.scheduleReport.outcome.rawValue,
            preferredInterfaceBSD: state.scheduleReport.preferredInterfaceBSD,
            secondaryInterfaceBSD: state.scheduleReport.secondaryInterfaceBSD,
            schedulerSummary: state.scheduleReport.summary,
            transitionsObserved: state.recentTransitions.map { "[\($0.kind.rawValue)] \($0.description)" },
            checks: checks,
            remainingUserAction: remainingAction
        )
    }

    private static func printHumanReport(_ report: StructuredValidationReport) {
        print("=== Multiflow Physical Network Validation (Read-Only) ===")
        print("Timestamp: \(report.timestamp) | Cellular Opt-In: \(report.cellularProbeOptIn)")
        print("\n--- Discovered External Interfaces (\(report.activeExternalCount) active) ---")
        for iface in report.interfaces {
            let rate = (iface.throughputOrigin == "measured")
                ? String(format: "rx=%.0f B/s tx=%.0f B/s (measured)", iface.downloadBytesPerSecond ?? 0, iface.uploadBytesPerSecond ?? 0)
                : "unavailable"
            let rtt = iface.probeRTTMilliseconds.map { String(format: "%.1fms", $0) } ?? "unavailable"
            print("• [\(iface.bsdName)] '\(iface.displayName)' kind=\(iface.kind) status=\(iface.status) metered=\(iface.isMetered) route=\(iface.routeRole)")
            print("  Addresses: IPv4=\(iface.ipv4Status) IPv6=\(iface.ipv6Status) GW=\(iface.gatewayStatus)")
            print("  Counters: \(rate) | Health: \(iface.health) | Probe(\(iface.probeOrigin)): \(iface.probeStatus) rtt=\(rtt)")
        }

        print("\n--- Kernel Route Ownership ---")
        print("Primary IPv4 Default: \(report.primaryIPv4DefaultInterface ?? "None") | Primary IPv6 Default: \(report.primaryIPv6DefaultInterface ?? "None")")
        print("Scoped Secondary: \(report.scopedSecondaryInterfaces.isEmpty ? "None" : report.scopedSecondaryInterfaces.joined(separator: ", "))")

        print("\n--- Scheduler Recommendation (Analytical) ---")
        print("Policy=\(report.schedulerPolicy) Outcome=\(report.schedulerOutcome) Preferred=\(report.preferredInterfaceBSD ?? "None") Secondary=\(report.secondaryInterfaceBSD ?? "None")")
        print("Summary: \(report.schedulerSummary)")

        if !report.transitionsObserved.isEmpty {
            print("\n--- Transitions Observed ---")
            report.transitionsObserved.forEach { print("• \($0)") }
        }

        print("\n--- Milestone 5 Validation Matrix ---")
        for check in report.checks {
            print("[\(check.status)] (\(check.origin)) \(check.name): \(check.evidence)")
        }

        if let action = report.remainingUserAction {
            print("\nRemaining User Action: \(action)")
        }
    }
}
