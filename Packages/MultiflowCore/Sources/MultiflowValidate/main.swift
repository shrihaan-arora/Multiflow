import Foundation
import MultiflowCore

/// Read-only hardware validation runner for Milestone 5.
/// Inspects live macOS interfaces, kernel routing ownership, passive `if_mib` counter deltas,
/// and interface-pinned `NWConnection` probes without modifying OS routes or leaking personal IPs.
@main
struct MultiflowValidateCLI {
    static func main() async {
        let args = CommandLine.arguments
        let allowCellularProbe = args.contains("--allow-cellular-probe")
        let skipActiveProbes = args.contains("--passive-only")

        print("=== Multiflow Physical Network Validation (Read-Only) ===")
        print("Timestamp: \(ISO8601DateFormatter().string(from: Date()))")
        print("Cellular/Metered Probe Opt-In: \(allowCellularProbe)")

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
            // Tick 1: Initial discovery + baseline MIB counters
            let s1 = try await manager.refreshState(runEligibleProbes: false)
            // Wait 1.2s so passive MIB counters measure real traffic deltas
            try await Task.sleep(nanoseconds: 1_200_000_000)

            let optInBSDs: Set<String> = allowCellularProbe
                ? Set(s1.interfaces.filter(\.isMetered).map(\.info.bsdName))
                : []

            // Tick 2: Measure passive throughput + run interface-pinned probes
            let s2 = try await manager.refreshState(
                runEligibleProbes: !skipActiveProbes,
                explicitOptInInterfaces: optInBSDs
            )

            print("\n--- Discovered External Uplink Interfaces (\(s2.activeExternalInterfaces.count) active) ---")
            let external = s2.interfaces.filter { $0.info.kind.isExternalUplinkCandidate }
            if external.isEmpty {
                print("None discovered.")
            } else {
                for iface in external {
                    let ipState = iface.info.primaryIPv4Address != nil ? "IPv4 present" : "No IPv4"
                    let v6State = iface.info.primaryIPv6Address != nil ? "IPv6 present" : "No IPv6"
                    let gwState = iface.info.ipv4Gateway != nil ? "GW present" : "No GW"
                    let routeRole = iface.info.isDefaultRoute
                        ? "PRIMARY_DEFAULT"
                        : (iface.info.hasScopedDefaultRoute ? "SCOPED_DEFAULT" : "NONE")
                    let tp = iface.metrics?.throughput
                    let rateDesc: String
                    if let tp, !tp.isBaselineOnly {
                        rateDesc = String(format: "rx=%.0f B/s tx=%.0f B/s totalRx=%llu totalTx=%llu",
                                          tp.downloadBytesPerSecond, tp.uploadBytesPerSecond,
                                          tp.totalBytesReceived, tp.totalBytesSent)
                    } else {
                        rateDesc = "baseline only"
                    }
                    let probe = iface.metrics?.probe
                    let probeDesc = probe.map {
                        "status=\($0.status) rtt=\($0.lastRTTMilliseconds.map { String(format: "%.1fms", $0) } ?? "nil") loss=\(String(format: "%.0f%%", $0.packetLossPercent)) err=\($0.lastFailureReason ?? "none")"
                    } ?? "none"

                    print("• [\(iface.info.bsdName)] '\(iface.info.displayName)' kind=\(iface.info.kind.rawValue) status=\(iface.info.status.rawValue) metered=\(iface.isMetered) \(ipState) \(v6State) \(gwState) route=\(routeRole)")
                    print("  Counters: \(rateDesc)")
                    print("  Health: \(iface.health.health.rawValue) (\(iface.health.summaryText))")
                    print("  Probe: \(probeDesc)")
                }
            }

            print("\n--- Kernel Route Ownership (Read-Only) ---")
            print("Primary IPv4 Default: \(s2.primaryDefaultRoute?.interfaceName ?? "None")")
            print("Primary IPv6 Default: \(s2.primaryIPv6DefaultRoute?.interfaceName ?? "None")")
            let scopedNames = s2.scopedSecondaryRoutes.map { "\($0.interfaceName)(\($0.family.rawValue))" }
            print("Scoped Secondary Routes: \(scopedNames.isEmpty ? "None" : scopedNames.joined(separator: ", "))")

            print("\n--- Analytical Scheduler Output ---")
            print("Policy: \(s2.scheduleReport.policy.rawValue)")
            print("Outcome: \(s2.scheduleReport.outcome.rawValue)")
            print("Preferred: \(s2.scheduleReport.preferredInterfaceBSD ?? "None"), Secondary: \(s2.scheduleReport.secondaryInterfaceBSD ?? "None")")
            print("Summary: \(s2.scheduleReport.summary)")

            let hasWiFi = external.contains(where: { $0.info.kind == .wifi && $0.info.status == .up })
            let hasUSB = external.contains(where: { $0.info.kind == .iPhoneUSB && $0.info.status == .up })
            print("\n--- Hardware Presence Summary ---")
            print("Wi-Fi Active: \(hasWiFi ? "YES" : "NO")")
            print("iPhone USB Tether Active: \(hasUSB ? "YES" : "NO (Connect iPhone via USB-C and enable Personal Hotspot to validate Scenario B)")")
        } catch {
            print("Validation error: \(error.localizedDescription)")
        }
    }
}
