# Multiflow

**Multiflow** is a native macOS network intelligence and multi-connection management application built in Swift and SwiftUI for Apple Silicon.

## Purpose & Scope

Multiflow is designed for scenarios where a Mac has access to multiple internet uplinks—especially:
1. **College / Campus Wi-Fi** connected directly to the MacBook.
2. **iPhone Cellular Internet** connected over USB-C tethering (`iPhone USB`).

Multiflow clearly separates what is happening at each layer of the network stack:
- **Network Monitoring (Phase 1):** Native discovery of physical and virtual interfaces, IP/gateway/DNS inspection, read-only kernel routing table visibility, accurate per-interface passive throughput measurement (`if_mib`), and interface-pinned health probing (`NWParameters.requiredInterface`).
- **Health & Failover Intelligence (Phase 2):** Policy-aware failover recommendations without misleading bandwidth claims.
- **Per-Connection Load Balancing (Phase 2+):** Local proxy / interface-pinned multi-flow scheduling across independent connections.
- **True Multi-Path Bonding (Future):** `NEPacketTunnelProvider` packet encapsulation paired with a remote Multiflow coordination server.

> **Engineering Honesty:** Connecting Wi-Fi and iPhone USB tethering simultaneously on macOS does **not** automatically combine their bandwidth. Multiflow never reports summed idle link capacities or passive OS counter sums as "bonded speed."

## Current Milestone Status

- **Milestone 0:** Repository, engineering documentation, Swift Package (`MultiflowCore`), and native macOS Xcode project (`Multiflow.xcodeproj`).
- **Milestone 1:** Native `InterfaceDiscovery` (`Network`, `SystemConfiguration`, `CoreWLAN`, `IOKit`, `getifaddrs`) and read-only `RoutingManager` (`sysctl` `NET_RT_DUMP`).
- **Milestone 2:** `NetworkMonitor` (`MIBCounterSource`, `SystemMIBCounterReader`, passive byte/packet rate deltas, `PathProber`, interface-pinned `NWConnection` RTT/jitter/loss probing, cellular-safe defaults).

## Build & Test

See [DEVELOPMENT.md](DEVELOPMENT.md) for SwiftPM and Xcode build/test commands.
