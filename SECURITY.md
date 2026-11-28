# DualFlow Security & Privacy Policy

## Privacy-First Local Processing

- All interface discovery, routing table inspection, throughput counter reading, and health telemetry remain **100% local** on the user's Mac.
- DualFlow includes zero analytics SDKs, zero cloud telemetry, and zero third-party networking dependencies.
- Never commit or log personal public IP addresses, MAC hardware addresses in shared diagnostics, device UDIDs, Wi-Fi passwords, or credentials.

## Phase 1 Privilege & Sandbox Posture

- **Unsandboxed Development Prototype:** Phase 1 runs as a standard user-space macOS application without root privileges, without kernel extensions, and without modifying system routing tables, DNS settings, or firewall rules.
- **Why Unsandboxed First:** Validating raw Darwin `sysctl` routing table dumps (`NET_RT_DUMP`), interface MIBs (`IFMIB_IFDATA`), `SystemConfiguration` dynamic store keys, and `CoreWLAN` metadata without sandbox entitlement friction first ensures accurate baseline API behavior before introducing App Sandbox (`com.apple.security.app-sandbox`) and hardened entitlements in later phases.

## Cellular Data Protection

- Active bandwidth capacity tests over iPhone USB tethering are **disabled by default** and must only run on explicit user action.
- Passive throughput relies strictly on local kernel byte counters (`if_data64`), consuming zero network bytes.

## Future Bonding Security Requirements (Phase 3+)

When remote-server tunneling (`NEPacketTunnelProvider`) is introduced in future phases, all multi-path tunnel traffic must use authenticated encryption (e.g., ChaCha20-Poly1305 / AES-256-GCM), strict peer identity verification, replay protection, and DNS leak prevention.
