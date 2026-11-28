# Multiflow Architecture & Networking Foundations

## 1. System Architecture Overview

Multiflow separates core telemetry (`MultiflowCore`), isolated multipath framing/transport (`MultiflowTransport`), and native presentation (`Multiflow.app`):

```text
Multiflow (SwiftUI App, @MainActor @Observable)
   ├── MultiflowCore (Phase 1 Monitoring & Read-Only Intelligence)
   │      ├── InterfaceDiscovery   (NWPathMonitor + SystemConfiguration + CoreWLAN + IOKit + getifaddrs)
   │      ├── RoutingManager       (Read-only BSD sysctl NET_RT_DUMP)
   │      ├── NetworkMonitor       (ifmibdata deltas + NWParameters.requiredInterface probes)
   │      ├── ConnectionManager    (Lifecycle transitions, health classifier, MultiflowState stream)
   │      └── TrafficScheduler     (Read-only analytical path scoring)
   ├── MultiflowTransport (Milestones 7–10 Hardened Opt-In Transport & Validation)
   │      ├── FrameEncoder/Decoder  (v2 40-byte AAD header + ChaCha20-Poly1305 via CryptoKit)
   │      ├── ReplayWindow          (2048-bit sliding bitmap anti-replay across all frames)
   │      ├── TransportSession      (Pinned Ed25519 + X25519 + PSK/HMAC-SHA256 + HKDF-SHA256)
   │      ├── ReassemblyBuffer      (Frame/byte-bounded stream ordering & fragment cleanup)
   │      ├── TransportPathScheduler (Earliest-arrival, queuing-delay, skew & cwnd-aware selector)
   │      ├── TransportClient       (Pipelined UDP & unique-nonce retransmission coordinator)
   │      ├── RealMultipathValidator (Physical vs simulated validation runner)
   │      └── TransportRelay        (In-process / 127.0.0.1 UDP test harness)
   └── Relay/multiflow-relay (Milestone 9 Deployable Linux UDP Relay in Rust)
          ├── protocol.rs           (ed25519-dalek, x25519-dalek, chacha20poly1305, hkdf, hmac)
          ├── replay.rs             (2048-bit sliding bitmap anti-replay)
          ├── reassembly.rs         (Byte- and window-bounded fragment/stream reassembler)
          └── main.rs               (Config/CLI, keygen, per-IP rate limiting, structured JSON logs)
```

---

## 2. Multipath Bonding Design (Milestone 6)

Full architecture rationale, alternatives considered (MPTCP vs. native QUIC vs. TCP vs. authenticated multi-path UDP tunnel), Mermaid diagrams, macOS `NEPacketTunnelProvider` entitlement requirements, and wire format specifications live in:

- [`Documentation/MULTIPATH_BONDING_ARCHITECTURE.md`](Documentation/MULTIPATH_BONDING_ARCHITECTURE.md)
- [`Documentation/MULTIPATH_PROTOCOL_SPEC.md`](Documentation/MULTIPATH_PROTOCOL_SPEC.md)
- [`Documentation/NETWORK_EXTENSION_FEASIBILITY.md`](Documentation/NETWORK_EXTENSION_FEASIBILITY.md)

---

## 3. Networking Foundations & macOS Constraints

- **iPhone USB Classification:** macOS surfaces USB-C iPhone tethering as `wiredEthernet` (`kSCNetworkInterfaceTypeEthernet`) with scoped secondary default routes (`RTF_IFSCOPE`) rather than `cellular`. Multiflow identifies it dynamically via SystemConfiguration + IOKit USB properties without hardcoding BSD names like `en0`/`en5`.
- **Single-Stream IP 4-Tuple Constraint:** Standard TCP/UDP sockets bind to one source IP per uplink NAT/CGNAT; combining links without a remote relay cannot accelerate a single TCP flow across arbitrary internet servers.
- **Unconfigured Bridges on Apple Silicon:** Thunderbolt/Ethernet bridge ports (`en1`–`en4`) can appear `IFF_UP | IFF_RUNNING` with zero IP addresses; `TrafficScheduler` explicitly rejects any candidate lacking usable L3 connectivity.

---

## 4. Phase Boundaries

- **Milestones 0–5 (Monitoring & Validation):** Unsandboxed Phase 1 read-only intelligence; zero OS route modification or packet interception.
- **Milestone 6–7 (Architecture & Isolated PoC):** Validated ChaCha20-Poly1305 multipath framing, sequence reordering, and local loopback relay without altering normal OS internet traffic.
- **Future Phases (Not Started):** Paid Apple Developer `NEPacketTunnelProvider` System Extension + remote Linux VPS relay deployment.
