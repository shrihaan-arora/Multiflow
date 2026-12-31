# Multiflow — Real Multipath Readiness Report

**Branch:** `sprint13/real-multipath-readiness` (branched from `sprint12/ci-reliability-fix` @ `8e8a7fc`)  
**Status:** Dual-path encrypted UDP failover, metered-USB consent gating, and interface discovery are verified in localhost/simulated tests; physical Wi-Fi + iPhone USB bonding and live OS VPN routing remain disabled.

---

## 1. What Works Today
- **Dynamic Interface Discovery & Classification:** `SystemInterfaceDiscovery` (`NWPathMonitor`, `SCNetworkInterfaceCopyAll`, `SCDynamicStore`, `getifaddrs`, `IFMIB_IFDATA`, and `IOKit` Apple USB checks) + `InterfaceClassifier` dynamically classify `.wifi` and `.iPhoneUSB` (including Apple NCM/CDC USB-C Ethernet tethering) without hardcoding BSD names.
- **Interface-Pinned Multipath UDP:** `InterfacePinnedUDPPath` pins `NWConnection` sockets to a target `NWInterface`, tracks RTT/jitter/AIMD `cwnd`, and coalesces concurrent wave timeouts (`100ms` window) so transient bursts degrade without false `.failed` trips.
- **Consent-Gated Failover & Recovery:** `TransportClient.hasEligiblePath(allowWiFi:allowMeteredUSB:)` now verifies live path health (`.active`, `.degraded`, `.recovering`, `.congested`) in addition to metered policy, preventing disconnected Wi-Fi paths from masking unconsented metered USB fallback.
- **Authenticated Packet Adapter & Settings Builder:** `MultiflowPacketTransportAdapter` enforces one validated IPv4/IPv6 packet (`<= 1280` bytes) per C2R DATA frame, ChaCha20-Poly1305 AEAD, 2048-packet replay window, ordered reassembly, 36-byte R2C ACKs, session-bound `/32` + `/128` ownership, and `TunnelNetworkSettingsBuilder` loop/DNS-leak guards.

## 2. Physical Interfaces Detected (Current MacBook Snapshot)
- **Wi-Fi (`en0`):** `status: active`, assigned IPv4 `172.17.76.99/21`, link-local IPv6 `fe80::c5c:ced9:2936:e2d8%en0`.
- **iPhone USB Personal Hotspot:** **Not connected** at test time (`en1`–`en4` and `bridge0` all `status: inactive`; no active Apple USB NCM/CDC interface present). Physical USB tethering tests require connecting an iPhone with Personal Hotspot enabled.

## 3. Test Evidence
- **macOS Xcode Suite (`MultiflowTests`):** **30/30 passed** (`0` failures), including **7/7 real Swift ↔ Rust localhost UDP tests** in `LocalhostRelayPacketIntegrationTests` (`mock_tun_worker: false` and `true`, IPv4/IPv6 round trips, 36-byte ACKs, wrong PSK, spoofed IPs, replay/tamper, revocation + stale queue drain, cancellation, metered USB consent, and dual-path `allowed_paths: [1, 2]` Wi-Fi drop → consent-gated USB failover → Wi-Fi recovery).
- **Swift Package Suites:**
  - `MultiflowTransportTests`: **23/23 passed** (`0` failures; includes `LinuxRelayInteropTests`, `MultipathTransportE2ETests`, `ReliabilityAndSchedulerEdgeTests`, `SecurityAndReliabilityTests`).
  - `MultiflowCoreTests`: **20/20 passed** (`0` failures; includes `InterfaceDiscoveryTests`, `NetworkMonitorTests`, `TrafficSchedulerTests`).
- **Scope Caveat:** Localhost and simulated-path tests prove protocol, scheduler, and consent logic only; they do **not** prove physical Wi-Fi + iPhone USB internet bonding.

## 4. Missing Functionality
- Live `NEPacketTunnelProvider` OS packet capture/injection (`enablePacketBridge` remains `false`).
- Dynamic authenticated inner-address negotiation (current lab uses static `10.77.0.2/32`, `fd77::2/128` grants).
- Production Linux relay `serve`-loop integration with `ChannelTun`/`LinuxTun` and NAT/routing policy.

## 5. Apple Signing & Entitlement Blockers
- Ad-hoc local signing (`Sign to Run Locally`) cannot activate `com.multiflow.app.packet-tunnel` (`NEPacketTunnelProvider` system extension).
- Requires a paid Apple Developer Program Team ID, App + Extension provisioning profiles, `com.apple.developer.networking.networkextension` (`packet-tunnel-provider-systemextension`), `/Applications/` installation, and user approval in macOS System Settings.

## 6. Exact Next Steps for Real Wi-Fi + USB Testing
1. Connect an iPhone via USB-C with Personal Hotspot enabled and verify `SystemInterfaceDiscovery` detects `.iPhoneUSB` with an active IPv4/IPv6 address alongside Wi-Fi (`en0`).
2. Provision `Multiflow` and `MultiflowPacketTunnel` with valid Apple Developer NetworkExtension entitlements and deploy a Linux relay with live TUN forwarding.
3. Enable `enablePacketBridge` and `TunnelNetworkSettingsBuilder` in a controlled test build, then measure real Wi-Fi-only, opt-in USB-only, and dual-path failover/aggregation throughput against an external endpoint.
