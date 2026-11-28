# Multiflow Architecture & Networking Foundations

## 1. System Architecture Overview

Multiflow follows a strict separation between **Core Systems/Networking (`MultiflowCore`)** and **Presentation (`Multiflow` macOS App)**.

```text
Multiflow (SwiftUI App, @MainActor)
   │
   ▼
MultiflowCore (Swift 6 Package, Strict Concurrency)
   ├── InterfaceDiscovery   (NWPathMonitor + SystemConfiguration + getifaddrs + CoreWLAN + IOKit + if_mib)
   ├── RoutingManager       (Read-only BSD sysctl NET_RT_DUMP route table inspection)
   ├── NetworkMonitor       (ifmibdata counter deltas + interface-pinned NWParameters.requiredInterface probes)
   ├── ConnectionManager    (Phase 1 Milestone 3: Interface lifecycle & tether state coordination)
   └── TrafficScheduler     (Phase 1 Milestone 3: Analytical/simulated path score)
```

Hardware/OS interactions sit behind Sendable protocols (`InterfaceDataSource`, `RouteTableReader`, `MIBCounterSource`, `PathProber`) so all classification, route parsing, throughput math, jitter/RTT statistics, and state logic can be verified deterministically in unit tests using mock snapshots without requiring a physical iPhone or specific CI runner hardware.

---

## 2. Core Networking Concepts in Multiflow

### Multihoming & Network Interfaces
A host is **multihomed** when it has two or more active network interfaces with assigned IP addresses (e.g., campus Wi-Fi and an iPhone USB-C CDC/NCM Ethernet gadget). Each interface is represented in the XNU kernel by an `ifnet` entry with an interface index (`if_index`), BSD name (`en*`, `utun*`, `lo0`), link-layer MTU, and flags (`IFF_UP`, `IFF_RUNNING`).

*Important macOS behavior:* iPhone USB tethering presents as a **wired Ethernet (`nw_interface_type_wired` / `kSCNetworkInterfaceTypeEthernet`)** interface rather than `cellular`, though macOS propagates expense/constrained flags and SystemConfiguration/IOKit identifies the Apple USB tether hardware. Multiflow discovers interfaces dynamically rather than hardcoding BSD names like `en0` or `en5`.

### Routing Tables & Default Gateways
The kernel Routing Information Base (RIB) maps destination prefixes and netmasks to next-hop gateways (`RTF_GATEWAY`) and outbound interfaces (`rtm_index`).
- On macOS, when both Wi-Fi and iPhone USB are connected, only the highest-priority service in Network Service Order holds the **unscoped default route** (`0.0.0.0/0` or `::/0` without `RTF_IFSCOPE`).
- Secondary uplinks receive a **scoped default route** (`RTF_IFSCOPE`), meaning ordinary sockets do **not** send traffic over them unless explicitly bound (`IP_BOUND_IF` or `NWParameters.requiredInterface`).

### IP Addressing & NAT
Each uplink receives an independent private/CGNAT IP from its upstream router:
- Campus Wi-Fi sits behind the university NAT/firewall (often subject to captive portals or port filtering).
- iPhone USB tethering sits behind iOS's local USB NAT and the carrier's CGNAT.

### TCP Connection Identity (4-Tuple) & UDP
Every TCP connection is uniquely identified by `(source IP, source port, destination IP, destination port)`. If packets from a single TCP flow were sent across two interfaces with different public source IPs, remote servers would reject or reset the unrecognized packets. Similarly, stateless UDP flows arriving from a changed source IP break NAT state tracking on arbitrary internet servers.

### RTT, Jitter, Packet Loss, Bandwidth vs. Throughput & Congestion Control
- **Bandwidth (Capacity):** Maximum theoretical/achievable bit rate of a link (distinct from PHY rate like Wi-Fi `transmitRate`).
- **Throughput:** Actual payload bytes successfully transferred per unit time. Passive byte counters (`if_data64`) measure *observed interface throughput*, not capacity.
- **RTT (Round-Trip Time):** Time for a packet and its acknowledgment to traverse the path.
- **Jitter:** Statistical variance / smoothed absolute inter-packet delay variation (RFC 3550 EWMA) on an interface.
- **Packet Loss:** Ratio of unacknowledged probes/packets to transmitted probes.
- **Congestion Control:** Algorithms (CUBIC, BBR, NewReno) infer bottleneck capacity from RTT inflation and packet loss; naive packet striping across paths with mismatched RTT/jitter causes out-of-order arrivals that trigger spurious TCP retransmissions and cwnd collapse.

### MTU, Encapsulation, Tunneling, VPN & Multipath TCP
- **MTU:** Maximum Transmission Unit (typically 1500 bytes on Wi-Fi/Ethernet, often lower ~1420–1450 over cellular/tunneled links). Encapsulating packets adds outer IP/UDP/crypto headers and reduces inner payload MTU.
- **Load Balancing vs. Failover vs. True Bonding:**
  - **Failover:** Moving new connections (or re-establishing tunnels) to a healthy backup link when the primary degrades.
  - **Per-Connection Load Balancing:** Assigning *different* 4-tuple flows across different interfaces concurrently (achievable locally without a remote server, e.g., multi-connection downloads).
  - **True Bonding:** Splitting a *single* logical stream or system-wide virtual interface (`utun` via `NEPacketTunnelProvider`) across multiple uplinks, encapsulating over UDP/QUIC tunnels, and reassembling out-of-order packets on a **remote coordination server** with a single stable public IP. *(MPTCP natively solves this at TCP layer via `nw_multipath_service_t`, but requires server-side MPTCP support absent on the general internet.)*

---

## 3. Phase Boundaries

- **Phase 1 (Current):** Unsandboxed prototype for discovery, read-only routing table inspection, passive `if_mib` byte-delta throughput, interface-pinned probes, and an analytical scheduler. Zero system route mutation, zero tunneling, zero packet interception.
- **Phase 2:** Live health scoring, automatic failover advisor, and optional opt-in local proxy for per-connection scheduling.
- **Phase 3+:** Evaluate App Sandbox + `NEPacketTunnelProvider` System Extension paired with a remote Multiflow aggregation server.
