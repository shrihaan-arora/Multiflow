# Multiflow

**Multiflow** is a native macOS network intelligence and multipath connectivity application built in Swift and SwiftUI for Apple Silicon.

## What Currently Works (Milestones 0–10)

- **Native Network Discovery & Read-Only Routing (`MultiflowCore`):** Dynamically identifies Wi-Fi, iPhone USB tethering, Ethernet, VPN, and internal system interfaces (`Network`, `SystemConfiguration`, `CoreWLAN`, `IOKit`, `getifaddrs`), alongside kernel default and scoped (`RTF_IFSCOPE`) routes (`sysctl NET_RT_DUMP`).
- **Passive Counters & Interface-Pinned Probes (`MultiflowCore`):** Measures observed OS byte/packet rates (`IFMIB_IFDATA`) and executes interface-bound TCP handshake RTT/jitter/loss probes (`NWParameters.requiredInterface`) with cellular opt-in protection.
- **ConnectionManager, Health Classification & Analytical Scheduler (`MultiflowCore`):** Tracks transitions (`MultiflowState`), avoids false captive-portal alerts, and computes transparent, read-only path recommendations (`TrafficScheduler`).
- **Native macOS Dashboard (`Multiflow.app`):** Dark graphite SwiftUI dashboard with 7 sidebar views, Swift Charts live traffic graphs, expandable interface cards, dynamic topology visualizer, live transition logs, and extended opt-in Experimental Transport Lab (disabled by default).
- **Hardened Multipath Protocol (`MultiflowTransport` — Milestones 6–13):** Authenticated Ed25519-pinned + X25519 + HKDF-SHA256 + PSK/HMAC handshake, Keychain/0600 credential store (`RelayCredentialStore`), v2 40-byte AAD wire header, 2048-bit sliding `ReplayWindow`, ChaCha20-Poly1305 AEAD, memory-bounded `ReassemblyBuffer`, sluggish-path-excluding `TransportPathScheduler`, and 7-scenario repeated benchmark harness (`mean`, `median`, `P95`, `CPU`, `RSS`).
- **Deployable Linux Relay (`Relay/multiflow-relay` — Milestone 11):** Standalone Rust server (`Ubuntu 24.04` Dockerfile + GitHub Actions CI, `0600` key/PSK provisioning, graceful `SIGINT`/`SIGTERM`, RSS/CPU telemetry, `systemd` + `ufw` hardening) verified locally against macOS Swift over live UDP.
- **Physical Readiness & System Integration Proposal (`Milestones 12–13`):** Automated physical vs simulated runner (`multiflow-validate --multipath-lab`) and complete `NEPacketTunnelProvider` feasibility architecture ([`Documentation/NETWORK_EXTENSION_FEASIBILITY.md`](Documentation/NETWORK_EXTENSION_FEASIBILITY.md)).

## What Is Still Experimental or Not Yet Implemented

- **Not Yet System-Wide Bonding:** Multiflow does **not** install a VPN/`NEPacketTunnelProvider`, intercept system app packets, modify OS routing tables, or modify DNS.
- **Physical iPhone USB + Remote Relay Field Run:** Local Wi-Fi monitoring/probing and cross-process Swift ↔ Rust UDP loopback transfers are verified; remote end-to-end Wi-Fi + iPhone USB bonding remains `BLOCKED` until a physical iPhone USB Personal Hotspot and remote Linux relay host are connected together.

> **Engineering Honesty:** Summed interface counters represent observed OS interface activity, and local lab / loopback benchmarks do **not** claim real-world multi-ISP internet bonding until measured simultaneously across independent physical uplinks and a remote relay.

## Build, Test & Validation Commands

See [DEVELOPMENT.md](DEVELOPMENT.md).
