# Multiflow

**Multiflow** is a native macOS network intelligence and multipath connectivity application built in Swift and SwiftUI for Apple Silicon, paired with a standalone Rust relay (`Relay/multiflow-relay`).

> **Engineering Honesty:** Live system-wide VPN routing (`NEPacketTunnelProvider`) remains **disabled**, Sprint 17 physical Dell server deployment is **in progress**, and real-world simultaneous Wi-Fi + iPhone USB Internet bonding is **not yet physically verified**.

## Architecture

- **macOS Client (`App/`, `Packages/MultiflowCore`):**
  - `MultiflowCore`: Dynamic interface discovery (`Network.framework`, `SystemConfiguration`, `IOKit`, `getifaddrs`), read-only routing table inspection (`NET_RT_DUMP`), passive `IFMIB_IFDATA` counters, interface-pinned probes, and `RelayScope` endpoint policy (including explicit Tailscale allowlist).
  - `MultiflowTransport`: Authenticated Ed25519-pinned + X25519 + HKDF-SHA256 + PSK/HMAC handshake, ChaCha20-Poly1305 AEAD, 2048-bit `ReplayWindow`, memory-bounded `ReassemblyBuffer`, ACK-before-send waiter registration, `100ms` failure-wave coalescing, bounded exponential backoff (`recoverWithNetworkWake`), and consent-gated multipath scheduling.
  - `PacketTunnel`: Standby `NEPacketTunnelProvider` system extension foundation with `PacketValidator` (`1280`-byte MTU), `BoundedPacketQueue`, `MultiflowPacketTransportAdapter`, `InnerAddressAssignment`, and `TunnelNetworkSettingsBuilder`.
- **Ballistic Relay (`Relay/multiflow-relay`):** Standalone Rust UDP relay designed for an Ubuntu Server host (`ballistic`) with `0600` key/PSK provisioning, `systemd` hardening, and read-only diagnostics (`tools/remote-readiness/`).
- **Remote Management Design (Sprint 17–18):**
  - Tailscale overlay management (`100.64.0.0/10`) permitted **only** via explicit `trustedTailscaleHosts` allowlist; arbitrary CGNAT destinations remain `.invalid`, and `.virtualVPN` (`utun*`) interfaces remain excluded from physical multipath scheduling.
  - Ethernet primary (`metric 100`) and optional Wi-Fi fallback (`metric 600`) design with timed rollback on the server (physical failover test still pending).
  - Local dashboard (`BallisticMetrics.fetch(baseURL:)`) preserves secure loopback SSH port-forwarding (`http://127.0.0.1:8765/`) and requires `https://` for any non-loopback host.

## Status Summary (Through Sprint 18)

| Area | Status | Notes |
| --- | --- | --- |
| Core discovery, routing, probes, UI | Implemented & Tested | `MultiflowCoreTests` passing |
| Hardened v2 encrypted transport & ACK/wave reliability | Implemented & Tested | `MultiflowTransportTests` passing |
| Standby `NEPacketTunnelProvider` & settings builder | Implemented & Tested | Live OS routing disabled (Apple entitlements required) |
| Configurable relay endpoints, Tailscale allowlist, dashboard HTTPS policy | Implemented & Tested | Sprint 18 (`sprint18/remote-compatibility`) |
| Read-only server audit utilities (`tools/remote-readiness/`) | Implemented & Tested | Sanitized, zero secrets logged |
| Dell `ballistic` Tailscale / Wi-Fi / lid-close / Cockpit deployment | **Pending / In Progress** | Both Mac and Dell enrolled in Tailscale; remote SSH verification, relay bind fix, Wi-Fi fallback, lid-close, and Cockpit verification remain pending |
| Simultaneous physical Wi-Fi + iPhone USB Internet bonding | **Unverified** | Blocked on physical USB hotspot, live TUN serve, and Apple entitlements |

## Security Model

See [SECURITY.md](SECURITY.md). Highlights: CryptoKit & RustCrypto/Dalek primitives only, pinned Ed25519 relay identity, replay protection, zero embedded secrets, metered-USB opt-in consent, strict loopback-only HTTP for dashboard fetches, and sanitized read-only diagnostics.

## Build & Testing

See [DEVELOPMENT.md](DEVELOPMENT.md). Summary commands:

```bash
# Swift package tests
swift test --package-path Packages/MultiflowCore

# macOS app + system extension build & tests
xcodebuild -project Multiflow.xcodeproj -scheme Multiflow -destination 'platform=macOS' build
xcodebuild -project Multiflow.xcodeproj -scheme Multiflow -destination 'platform=macOS' test
```

## Documentation & Reports

- [CHANGELOG.md](CHANGELOG.md)
- [SECURITY.md](SECURITY.md)
- [CODEX_STATUS.md](CODEX_STATUS.md)
- [MULTIPATH_READINESS_REPORT.md](MULTIPATH_READINESS_REPORT.md)
- [ANTIGRAVITY_REMOTE_AUDIT.md](ANTIGRAVITY_REMOTE_AUDIT.md)
- [ANTIGRAVITY_RELIABILITY_FINDINGS.md](ANTIGRAVITY_RELIABILITY_FINDINGS.md)
- [SPRINT18_HANDOFF_REPORT.md](SPRINT18_HANDOFF_REPORT.md)
- [tools/remote-readiness/README.md](tools/remote-readiness/README.md)
