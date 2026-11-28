# Multiflow

**Multiflow** is a native macOS network intelligence and multipath connectivity application built in Swift and SwiftUI for Apple Silicon.

## What Currently Works (Milestones 0–7)

- **Native Network Discovery & Read-Only Routing (`MultiflowCore`):** Dynamically identifies Wi-Fi, iPhone USB tethering, Ethernet, VPN, and internal system interfaces (`Network`, `SystemConfiguration`, `CoreWLAN`, `IOKit`, `getifaddrs`), alongside kernel default and scoped (`RTF_IFSCOPE`) routes (`sysctl NET_RT_DUMP`).
- **Passive Counters & Interface-Pinned Probes (`MultiflowCore`):** Measures observed OS byte/packet rates (`IFMIB_IFDATA`) and executes interface-bound TCP handshake RTT/jitter/loss probes (`NWParameters.requiredInterface`) with cellular opt-in protection.
- **ConnectionManager, Health Classification & Analytical Scheduler (`MultiflowCore`):** Tracks transitions (`MultiflowState`), avoids false captive-portal alerts, and computes transparent, read-only path recommendations (`TrafficScheduler`).
- **Native macOS Dashboard (`Multiflow.app`):** Dark graphite SwiftUI dashboard with 7 sidebar views, Swift Charts live traffic graphs, expandable interface cards, dynamic topology visualizer, live transition logs, and core-wired settings.
- **Multipath Bonding Design (`Milestone 6`):** Full Architecture Decision Record ([`MULTIPATH_BONDING_ARCHITECTURE.md`](Documentation/MULTIPATH_BONDING_ARCHITECTURE.md)) and wire protocol specification ([`MULTIPATH_PROTOCOL_SPEC.md`](Documentation/MULTIPATH_PROTOCOL_SPEC.md)).
- **Experimental Multipath Transport PoC (`MultiflowTransport` — `Milestone 7`):** Isolated X25519 + HKDF-SHA256 + ChaCha20-Poly1305 authenticated multipath frame encoder/decoder, sliding sequence `ReassemblyBuffer`, `TransportPathScheduler`, `TransportClient`, `TransportRelay` (with `127.0.0.1` UDP loopback harness), and opt-in UI telemetry lab (disabled by default).

## What Is Still Experimental or Not Yet Implemented

- **Not Yet System-Wide Bonding:** Multiflow does **not** install a VPN/`NEPacketTunnelProvider`, intercept system app packets, modify OS routing tables, or bond live internet traffic yet.
- **Physical iPhone USB Validation:** Wi-Fi discovery, MIB counters, and Wi-Fi interface-pinned probing are verified on MacBook Air M4; simultaneous Wi-Fi + iPhone USB-C tethering validation remains awaiting an attached iPhone (`multiflow-validate`).
- **Remote Linux Relay Deployment:** Milestone 7 includes an in-process and local loopback (`127.0.0.1`) relay harness. Production internet aggregation requires deploying a remote Linux relay host + `NEPacketTunnelProvider` System Extension in future milestones.

> **Engineering Honesty:** Summed interface counters represent observed OS interface activity, and Milestone 7 benchmark throughput reflects simulated/local-loopback harness results—not real-world internet speed aggregation.

## Build, Test & Validation Commands

See [DEVELOPMENT.md](DEVELOPMENT.md).
