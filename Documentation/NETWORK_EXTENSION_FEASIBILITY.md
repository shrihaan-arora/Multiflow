# Multiflow System-Wide Bonding Feasibility & Architecture Proposal (Milestone 13.4)

**Status:** Architecture & Feasibility Proposal Only — **Not Implemented / Not Activated**  
**Scope:** Future transition from isolated `MultiflowTransport` sessions to an opt-in macOS system-wide packet tunnel (`NEPacketTunnelProvider`).

---

## 1. Prerequisites & Gate Criteria Before Enabling `NEPacketTunnelProvider`

System-wide traffic interception must **not** be activated until all three prerequisite gates pass:
1. Authenticated `MultiflowRelay` deployed on a reachable Ubuntu 24.04 Linux host with Ed25519 pinning, macOS Keychain PSK provisioning, and bounded resources (Milestone 11).
2. Reproducible physical dual-uplink validation (`College Wi-Fi` + `iPhone USB-C Personal Hotspot`) showing positive goodput scaling and clean failover recovery without silent default-route fallback (Milestone 12).
3. Explicit Apple Developer Program code-signing & System Extension provisioning ready for notarization.

---

## 2. macOS `NEPacketTunnelProvider` Technical Analysis

### 2.1 Apple Developer Account, Signing & Entitlements
- **Paid Apple Developer Account Required:** Network Extension System Extensions (`com.apple.developer.networking.networkextension` with `packet-tunnel-provider`) cannot be provisioned with free Personal Team ad-hoc signing (`Sign to Run Locally`).
- **Two Separate Targets Required:**
  1. Host app: `Multiflow.app` (contains the SwiftUI dashboard + `OSSystemExtensionManager` activation controller).
  2. Embedded System Extension (`*.systemextension` inside `Contents/Library/SystemExtensions/`): `MultiflowPacketTunnel.systemextension` running as root/privileged network extension daemon containing `NEPacketTunnelProvider`.
- **Required Entitlements:**
  - App & Extension: `com.apple.developer.networking.networkextension` (`["packet-tunnel-provider"]`)
  - App only (for installing System Extension): `com.apple.developer.system-extension.install`
  - Provisioning profiles must be explicitly generated in App Store Connect / Certificates, Identifiers & Profiles for both bundle IDs (`Developer ID Application` + notarization for direct macOS distribution outside Mac App Store).

### 2.2 macOS Deployment Restrictions & User Consent
- macOS blocks unapproved System Extensions via System Integrity Protection (SIP) / EndpointSecurity policy.
- First activation prompts the user to:
  1. Approve the System Extension in **System Settings → Privacy & Security** (requires administrator password).
  2. Approve adding a VPN configuration via macOS NetworkExtension user consent dialog.
- **IPC Boundary:** `Multiflow.app` communicates with `MultiflowPacketTunnel` over `NETunnelProviderSession.sendProviderMessage` / App Group XPC (`NSXPCConnection`), while sharing relay PSKs safely via shared **macOS Keychain Access Group**.

---

## 3. Data-Plane Networking Mechanics Inside `NEPacketTunnelProvider`

### 3.1 Routing & Avoiding Capture Loops (`NEIPv4Settings` / `NEIPv6Settings`)
- When claiming the default route (`includedRoutes = [.default()]`), the extension **must explicitly exclude**:
  1. The **Remote Relay's Public IP (`excludedRoutes`)** per uplink — or even stronger: bind outer UDP sockets inside `NEPacketTunnelProvider` directly using `NWParameters.requiredInterface` (Wi-Fi `en*` / iPhone USB `en*`) and/or `NEProvider.createUDPSessionThroughSystemPath` per scoped interface!
  2. Local LAN subnets (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`), link-local (`169.254.0.0/16`, `fe80::/10`), and college captive-portal gateways (`excludedRoutes`) so local printers, mDNS, and captive portal logins keep working cleanly.
- **Strict Failure Mode Rule:** If outer `NWConnection` sockets bind without `requiredInterface`, OS default-route capture would loop encrypted Multiflow UDP frames right back into `utun*`, deadlocking traffic. Explicit interface pinning prevents tunnel routing loops.

### 3.2 DNS Behaviour
- Under a full VPN tunnel, cleartext DNS sent to local campus resolvers on `172.16.x.x` may fail when tunneled to an external VPS if the campus resolver drops off-campus source IPs.
- **Recommended Strategy:**
  - Configure `NEDNSSettings(servers: ["1.1.1.1", "9.9.9.9"])` forwarded through the encrypted tunnel (`matchDomains = [""]`) **combined** with scoped `matchDomainsNoSearch` exceptions for campus internal suffixes (e.g. `.edu`, `.local`) resolved locally!
  - Always tear down temporary `NEDNSSettings` automatically via `setTunnelNetworkSettings(nil)` on stop so macOS restores campus DNS instantaneously.

### 3.3 Packet MTU Budget (IPv4 & IPv6)
- Ethernet/Wi-Fi MTU is typically `1500` bytes; cellular GTP-U (behind iPhone Personal Hotspot) often drops effective path MTU to `1420`–`1440` bytes.
- Multiflow v2 outer overhead:
  - IPv4 header: `20` bytes (or IPv6 `40` bytes) + UDP header: `8` bytes = `48` bytes max.
  - Multiflow fixed v2 header: `40` bytes + ChaCha20-Poly1305 AEAD tag: `16` bytes = `56` bytes.
  - Total outer encapsulation overhead (over IPv6): `40 + 8 + 56 = 104` bytes.
- Setting virtual `utun` MTU to **`1280` bytes** ensures inner IP packets fit cleanly inside a single `1384`-byte IPv6 (or `1364`-byte IPv4) outer UDP datagram without outer IP fragmentation across LTE/5G USB tethering or Wi-Fi!
- **Dual-Stack IPv4/IPv6:** Read packet family nibble (`version == 4` or `version == 6`) from `packetFlow.readPacketObjects()`, encapsulate both cleanly inside `Multiflow` `DATA` frames with reliable `NAT44`/`NAT64` egress on the Linux relay (`tun0` + `nftables` masquerading).

---

## 4. Fail-Open vs. Fail-Closed & Relay Unavailability Recovery

| Policy Mode | Behavior When Relay Unreachable | Recommendation |
|---|---|---|
| **Fail-Open (Recommended Default for Multiflow)** | Extension immediately removes tunnel default routes (`cancelTunnelWithError(nil)` or `reasserting = true` route bypass) so Campus Wi-Fi resumes normal connectivity within `< 2s`. | Prevents locking the student's Mac offline during classes if the VPS reboots or campus blocks outbound UDP `5895`. |
| **Fail-Closed (Strict Security Mode, Opt-In)** | Drops non-local traffic while `reasserting == true` and probes relay recovery every `2s`–`5s` (unmetered only unless cellular opt-in active). | Optional strict setting only when operator explicitly requests zero un-tunneled leakage. |

### Recovery State Machine
1. Keepalives miss `N` intervals across all active uplinks -> mark relay unreachable.
2. Under Fail-Open default: stop claiming default route cleanly, notify UI (`Relay Unreachable — Reverted to Standard Routing`), retain Keychain credentials, and stop consuming metered USB cellular bytes.
3. Upon user-triggered reconnect (or unmetered network restoration), re-run Ed25519 + X25519 + PSK handshake before restoring `NEPacketTunnelNetworkSettings`.

---

## 5. Concrete Phase 2 Implementation Design (Milestone 16.4 Blueprint — Not Yet Activated)

### 5.1 Bundle Layout & Target Boundaries
```text
Multiflow.app (Unsandboxed Host UI + OSSystemExtensionManager)
 └── Contents/
      └── Library/SystemExtensions/
           └── com.multiflow.packet-tunnel.systemextension
                ├── PacketTunnelProvider.swift (NEPacketTunnelProvider subclass)
                ├── Imports MultiflowTransport (ChaCha20-Poly1305, ReplayWindow, TransportPathScheduler)
                └── Shared Keychain Access Group ("<TEAMID>.com.multiflow.shared")
```

### 5.2 Start / Packet Loop / Stop Lifecycle
1. **`startTunnel(options:completionHandler:)`:**
   - Reads pinned relay public key + remote endpoint `(host, port)` from IPC configuration and loads PSK from shared macOS Keychain (`RelayCredentialStore`, never CLI or AppDefaults).
   - Discovers active physical Wi-Fi (`en*`) and opt-in iPhone USB (`en*`) `NWInterface` handles; refuses metered link usage unless `allowMeteredPaths == true` was explicitly consented in the UI.
   - Binds independent `InterfacePinnedUDPPath` channels, completes Ed25519 + X25519 + PSK handshake **before** installing `NEPacketTunnelNetworkSettings`, and calls `setTunnelNetworkSettings(...)` with `mtu = 1280` and explicit `excludedRoutes` (`relayIP/32`, RFC1918 LANs, link-local).
   - Starts `packetFlow.readPacketObjects()` loop wrapping raw IPv4/IPv6 packets into encrypted v2 `DATA` frames via `TransportPathScheduler`.
2. **`sleep(completionHandler:)` / `wake()` & Interface Churn:**
   - Observes `NWPathMonitor` inside the extension; when Wi-Fi or iPhone USB disappears, immediately marks that `TransportPathLink` `.disconnected` (zero retry stalling), notifies host UI via XPC provider message, and keeps healthy surviving uplink active. When links restore, probes and enters `.recovering` cautious ramp.
3. **`stopTunnel(with:completionHandler:)`:**
   - Sends authenticated `.closeSession` control frame, cancels all UDP connections, removes tunnel network settings cleanly so macOS default route & campus DNS revert instantaneously, and zeroizes session keys in memory.
4. **Activation Policy:** Remains unbuilt/inactive until Milestone 15 passes physical validation across College Wi-Fi + iPhone USB-C Personal Hotspot + Ubuntu 24.04 `multiflow-relay`.
