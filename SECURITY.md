# Multiflow Security & Privacy Policy

## Privacy-First Local Processing

- All interface discovery, routing table inspection, throughput counter reading, and health telemetry remain **100% local** on the user's Mac.
- Multiflow includes zero analytics SDKs, zero cloud telemetry, and zero third-party networking dependencies.
- Never commit or log personal public IP addresses, MAC hardware addresses in shared diagnostics, device UDIDs, Wi-Fi passwords, or credentials.

## Phase 1 Privilege & Sandbox Posture

- **Unsandboxed Development Prototype:** Phase 1 runs as a standard user-space macOS application without root privileges, without kernel extensions, and without modifying system routing tables, DNS settings, or firewall rules.
- **Why Unsandboxed First:** Validating raw Darwin `sysctl` routing table dumps (`NET_RT_DUMP`), interface MIBs (`IFMIB_IFDATA`), `SystemConfiguration` dynamic store keys, and `CoreWLAN` metadata without sandbox entitlement friction first ensures accurate baseline API behavior before introducing App Sandbox (`com.apple.security.app-sandbox`) and hardened entitlements in later phases.

## Cellular Data Protection

- Passive monitoring (`IFMIB_IFDATA` local counter polling) is the **default** and consumes zero network bytes.
- Active bandwidth capacity benchmarks over cellular / iPhone USB tethering are **disabled by default** and must never run silently.
- Lightweight interface-pinned probes (`PathProber`) require explicit opt-in for expensive/cellular-backed interfaces (`.iPhoneUSB`, `.cellular`) and have strict bounded timeouts and configurable intervals.

## Future Bonding Security Requirements (Phase 3+)

When remote-server tunneling (`NEPacketTunnelProvider`) is introduced in future phases, all multi-path tunnel traffic must use authenticated encryption (e.g., ChaCha20-Poly1305 / AES-256-GCM), strict peer identity verification, replay protection, and DNS leak prevention.
