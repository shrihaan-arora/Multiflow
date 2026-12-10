# Multiflow macOS Packet Tunnel Engineering Guide (Sprint 2)

**Branch:** `feature/macos-packet-tunnel`  
**Status:** Foundation + Packet Processing & Testable Bridge Complete — **Live OS Routing Disabled**

---

## 1. Implemented Packet-Processing Components (`PacketTunnel/`)

- **`PacketValidator.swift`:** Validates raw IPv4 (`version == 4`, `ihl >= 20`, `totalLength == data.count`) and IPv6 (`version == 6`, `40 + payloadLength == data.count`) packets against a bounded `maxPacketBytes` (default `1280` bytes for cellular/Wi-Fi MTU safety). Rejects empty, unknown-version, truncated, mismatched-length, and oversized packets without logging raw payloads or IP addresses.
- **`BoundedPacketQueue.swift`:** Thread-safe, lock-protected FIFO queue bounded by both packet count (`256`) and byte capacity (`512 KiB`) with configurable backpressure (`.rejectNewest` / `.dropOldest`) and clean `close()` teardown.
- **`PacketFlowBridge.swift`:** Transport-independent `actor` connecting `PacketFlowEndpoint` (`NEPacketTunnelFlowAdapter` in production, `MockPacketFlowEndpoint` in tests) to `TunnelPacketTransport` across bounded outbound/inbound queues with structured `Task` cancellation and `onTransportFailure` propagation.
- **`PacketTunnelLifecycleCoordinator.swift` & `PacketTunnelProvider.swift`:** Manages `.stopped`, `.starting`, `.activeStandby`, `.activeBridged`, `.stopping`, and `.failed` states with idempotent duplicate start/stop guards, empty `serverAddress` rejection, and `setTunnelNetworkSettings(nil)` cleanup on stop.

---

## 2. How the Packet Flow Bridge Works

```text
Outbound: NEPacketTunnelFlow ─▶ PacketValidator ─▶ BoundedPacketQueue ─▶ TunnelPacketTransport ─▶ Relay
Inbound:  Relay ─▶ TunnelPacketTransport ─▶ PacketValidator ─▶ BoundedPacketQueue ─▶ NEPacketTunnelFlow
```

- Both directions enforce `1280`-byte MTU validation and bounded queues so congested uplinks cannot cause unbounded memory growth.
- `PacketFlowBridge` separates `NEPacketTunnelFlow` I/O from transport framing, allowing full end-to-end validation in `PacketTunnelTests` without VPN entitlements.

---

## 3. Mocked vs. Operational

| Component | Current Status |
|---|---|
| `PacketValidator`, `BoundedPacketQueue`, `PacketFlowBridge`, `PacketTunnelLifecycleCoordinator` | **Operational & Unit Tested** (real IPv4/IPv6 binary validation, queue bounds, cancellation, and failure recovery) |
| `MultiflowPacketTunnel` (`com.multiflow.app.packet-tunnel.systemextension`) | **Builds & Embeds** inside `Multiflow.app/Contents/Library/SystemExtensions/` (standby-only; does not claim OS routes) |
| `TunnelStatusManager` (`App/State/TunnelStatusManager.swift`) | **Operational** (safely inspects `NETunnelProviderManager` and surfaces `.provisioningBlocked` under ad-hoc signing) |
| `NEPacketTunnelFlow` live routing & `OSSystemExtensionManager` activation | **Deferred / Not Activated** (requires Apple Developer provisioning & relay TUN) |
| `TunnelPacketTransport` ↔ `MultiflowTransport.TransportClient` | **Mocked in Tests** (`TransportClient` currently carries discrete app messages, not raw IP packet streams) |

---

## 4. Integration Contract & Remaining Live Interop Items (`FORWARDING_CONTRACT.md`)

- **Implemented in `MultiflowTransport` & `MultiflowPacketTransportAdapter.swift` (Sprint 4):**
  - **Outbound (C2R):** Enforces **1 non-empty validated IPv4/IPv6 packet (`<= 1280 B`) per complete DATA message** without modifying the v2 wire format, preserving `TransportPathConsentPolicy` (Wi-Fi + opt-in iPhone USB).
  - **Inbound (R2C):** `InterfacePinnedUDPPath` forwards inbound non-ACK/non-handshakeAck frames to `TransportClient.registerInboundDataHandler`, and `MultiflowPacketTransportAdapter.ingestR2CDatagram` verifies ChaCha20-Poly1305 AEAD (`FrameDecoder.decode`) **before** marking a 2048-packet `ReplayWindow`, deduplicates/reassembles via `ReassemblyBuffer`, validates IP headers via `PacketValidator`, and emits an authenticated 36-byte `FrameType.ack` via `TransportClient.sendAuthenticatedAck` (`streamSequence = acknowledgedPacketSequence`, `messageId = 0`, 1 fragment, zero ACK-on-ACK loops).
- **Remaining Items Before Live Swift ↔ Rust Interoperability:**
  1. **Rust Relay `serve` Wiring:** Connect Codex's in-process R2C encoder/ACK tracker and `tun0` + `NAT44`/`NAT64` egress to the live UDP loop.
  2. **Inner Address Assignment:** Provision and authenticate unique inner IPv4 `/32` / IPv6 `/128` addresses per session (`FORWARDING_CONTRACT.md` §6).
  3. **Apple Provisioning & Route Activation:** Paid Developer ID entitlements (`packet-tunnel-provider-systemextension`) before enabling `PacketTunnelProvider.enablePacketBridge`.

---

## 5. Required Apple Signing & Entitlements

1. **Paid Apple Developer Program Account** + **`Developer ID Application`** certificate + notarization (or `Apple Development` with System Extension developer mode).
2. **Host App (`com.multiflow.app`):**
   - `com.apple.developer.system-extension.install` (`true`)
   - `com.apple.developer.networking.networkextension` (`["packet-tunnel-provider-systemextension"]`)
   - `keychain-access-groups` (`["$(AppIdentifierPrefix)com.multiflow.shared"]`)
3. **System Extension (`com.multiflow.app.packet-tunnel`):**
   - `com.apple.developer.networking.networkextension` (`["packet-tunnel-provider-systemextension"]`)
   - `keychain-access-groups` (`["$(AppIdentifierPrefix)com.multiflow.shared"]`)

---

## 6. Remaining Steps Before Real VPN Activation

1. Provision `com.multiflow.app` and `com.multiflow.app.packet-tunnel` with Apple Developer profiles and shared Keychain Access Group (`RelayCredentialStore`).
2. Implement `OSSystemExtensionManager` activation controller + `NETunnelProviderManager.saveToPreferences()` in `App/`.
3. Implement `TransportClientPacketTransport: TunnelPacketTransport` once Codex's Rust relay `tun0` raw-IP framing is ready.
4. Configure `NEPacketTunnelNetworkSettings` (`mtu = 1280`, `excludedRoutes` for relay IP + RFC1918 + link-local, `NEDNSSettings`) with Fail-Open teardown on relay loss.

---

## 7. Security Risks & Edge Cases

- **Routing Loop Deadlock:** All outer UDP sockets in the extension must bind via `NWParameters.requiredInterface` (Wi-Fi / opt-in iPhone USB) and exclude the relay public IP to avoid re-capturing encrypted UDP frames into `utun*`.
- **Metered Cellular Consent:** iPhone USB Personal Hotspot paths must remain opt-in (`allowMeteredPaths == true`) before transmitting tunnel packets.
- **No Payload Logging:** `PacketValidator` and `PacketFlowBridge` only record packet counts and error categories—never IP addresses or packet bytes.

---

## 8. Verification & Localhost Interop Commands

```bash
xcodebuild -project Multiflow.xcodeproj -scheme Multiflow -destination 'platform=macOS' build
xcodebuild -project Multiflow.xcodeproj -scheme Multiflow -destination 'platform=macOS' test
swift test --package-path Packages/MultiflowCore
```

- **Localhost Swift ↔ Rust C2R UDP Interop:** `LocalhostRelayPacketIntegrationTests` launches `multiflow-relay` (`keygen` + `serve --bind 127.0.0.1:0`), sends encrypted IPv4 & IPv6 packets over `InterfacePinnedUDPPath(lo0)`, and verifies real Rust ACK delivery without activating VPN routes.
- **Simulated vs. Live:** C2R handshake, ChaCha20-Poly1305 DATA, and Rust ACK are exercised live against `multiflow-relay`; R2C DATA decoding, replay rejection, and ACK generation are verified in Swift against sealed R2C fixtures (`PacketTransportAdapterTests`) until Rust `serve` wires live R2C DATA sending.
