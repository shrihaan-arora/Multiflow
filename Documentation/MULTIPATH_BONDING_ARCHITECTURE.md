# Multiflow Architecture Decision Record: Coordinated Multipath Bonding System

- **Status:** Accepted Architectural Design (Milestone 6) — Not Yet Deployed for System-Wide Traffic
- **Date:** 2026-11-28
- **Target Client:** Apple Silicon macOS (`arm64`, macOS 15+)
- **Target Relay:** Remote Linux host (user-space relay / `TUN` + `nftables` MASQUERADE)

---

## 1. Problem Definition & Core Motivation

Multiflow aims to combine **College Wi-Fi** and **iPhone USB Cellular Tethering** to increase usable single-session throughput and connection resilience. On macOS, connecting both uplinks simultaneously does **not** bond bandwidth:
1. Each uplink receives an independent private IP behind separate NAT/CGNAT gateways (campus NAT vs. mobile carrier CGNAT).
2. A standard TCP connection is bound to its 4-tuple `(srcIP, srcPort, dstIP, dstPort)`; packets arriving at an internet server from a second public IP are rejected or break stateful NAT.
3. macOS assigns the unscoped default route to only one primary service, while secondary uplinks receive scoped (`RTF_IFSCOPE`) default routes.

Therefore, **true bandwidth aggregation across heterogeneous consumer uplinks requires coordinated client-to-relay multipath encapsulation** over independent interface-pinned paths.

---

## 2. System Requirements

- **Functional:** Split a single logical payload/stream across 2+ interface-pinned paths (`Wi-Fi` and `iPhone USB`), tolerate unequal RTT/jitter and asymmetric packet loss, detect path drops quickly, reassemble bytes in-order with zero corruption, and protect metered cellular data via explicit opt-in policies.
- **Security:** Authenticated session handshake, AEAD confidentiality + integrity + replay protection using established primitives (`X25519`, `HKDF-SHA256`, `ChaCha20-Poly1305` / `AES-256-GCM`), and zero embedded secrets in source code.
- **macOS Platform Compatibility:** Zero kernel extensions (KEXTs deprecated on modern macOS); future system-wide packet capture via `NetworkExtension` (`NEPacketTunnelProvider`).
- **Bounded Resources:** Strict sequence reorder buffer limits and bounded timeouts to avoid bufferbloat and memory exhaustion.

---

## 3. Technical Research & Alternatives Evaluated (Checked 2026-11-28)

### Primary Technical Sources Reviewed
1. Apple Developer Documentation — *Network Framework (`NWParameters`, `requiredInterface`, `nw_multipath_service_t`, `NWProtocolQUIC`)*: https://developer.apple.com/documentation/network (checked 2026-11-28)
2. Apple Developer Documentation — *Network Extension (`NEPacketTunnelProvider`, `NETunnelProviderManager`, `com.apple.developer.networking.networkextension`)*: https://developer.apple.com/documentation/networkextension/nepackettunnelprovider (checked 2026-11-28)
3. Apple Developer Documentation — *Apple CryptoKit (`ChaChaPoly`, `Curve25519`, `HKDF`)*: https://developer.apple.com/documentation/cryptokit (checked 2026-11-28)
4. IETF RFC 8684 — *TCP Extensions for Multipath Operation with Multiple Addresses (MPTCP v1)*: https://datatracker.ietf.org/doc/html/rfc8684 (checked 2026-11-28)
5. IETF RFC 9000 — *QUIC: A UDP-Based Multiplexed and Secure Transport*: https://datatracker.ietf.org/doc/html/rfc9000 (checked 2026-11-28)
6. IETF Working Draft — *Multipath Extension for QUIC (`draft-ietf-quic-multipath`)*: https://datatracker.ietf.org/doc/draft-ietf-quic-multipath/ (checked 2026-11-28)
7. IETF RFC 9484 — *Proxying IP in HTTP (MASQUE)*: https://datatracker.ietf.org/doc/html/rfc9484 (checked 2026-11-28)
8. WireGuard / Noise Protocol / ChaCha20-Poly1305 (RFC 8439) & Linux TUN/`rtnetlink` overhead benchmarks: https://www.wireguard.com/protocol/ (checked 2026-11-28)

### Alternatives Matrix

| Approach | Aggregation Control | TCP-over-TCP Risk | macOS Entitlement / OS Friction | Server / Relay Burden | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Apple Native MPTCP (`nw_multipath_service_aggregate`)** | Low (opaque OS subflow control; iPhone USB shows as `wiredEthernet`, not `cellular`) | None at MPTCP layer, but proxy encapsulation breaks transparency | Requires `com.apple.developer.networking.multipath` entitlement + paid Apple Dev account | Requires MPTCP-capable Linux kernel (`CONFIG_MPTCP`) at remote proxy | **Rejected** — insufficient scheduling control & metered-budget awareness |
| **Native `NWProtocolQUIC` (Single Connection)** | Migration only (`RFC 9000`), no public multi-path striping API (`draft-ietf-quic-multipath` still draft) | None | Standard `Network.framework` | HTTP/3 / QUIC server | **Rejected as sole transport** (though two independent QUIC datagram connections could be revisited later) |
| **Multi-Socket TCP Relay Proxy** | Medium (explicit per-socket `requiredInterface`) | **Severe** when tunneling TCP inside TCP (inner/outer retransmit fights) | Low (unsandboxed/sandboxed client) | Custom TCP relay | **Rejected for packet bonding** (viable only for un-tunneled SOCKS5 flow balancing) |
| **Chosen: Authenticated Multi-Path UDP Tunnel (`NWConnection` UDP per interface + `NEPacketTunnelProvider` in future phase)** | **Full** per-frame scheduling, latency weighting, duplication, & cellular caps | **None** (outer UDP datagrams carry inner IP/stream frames cleanly) | Prototype runs unsandboxed user-space; full system VPN requires Developer ID + `packet-tunnel-provider` entitlement | Lightweight Linux UDP + `TUN`/`nftables` relay on standard VPS | **CHOSEN** |

---

## 4. Chosen Architecture

### High-Level Component Diagram

```mermaid
flowchart LR
    Apps["macOS Applications"] -->|"IP Packets (Future Phase)"| Utun["NEPacketTunnelProvider (utun)"]
    Utun -->|"Payload / Packets"| ClientEngine["MultiflowTransport Client"]

    subgraph Client["macOS Multiflow Client"]
        Disc["MultiflowCore Discovery & Health"] --> PathMgr["PathManager (Per-Uplink Lifecycle)"]
        ClientEngine --> Sched["TransportPathScheduler (Weighted / Failover / Redundant)"]
        Sched --> Enc["FrameEncoder + AEAD (ChaCha20-Poly1305)"]
        Enc --> PathA["Path A: UDP Socket (requiredInterface = Wi-Fi)"]
        Enc --> PathB["Path B: UDP Socket (requiredInterface = iPhone USB)"]
        PathMgr --> PathA
        PathMgr --> PathB
        RxBuf["Client ReassemblyBuffer (Reorder + Dedup)"] --> ClientEngine
    end

    PathA -->|"Campus Wi-Fi NAT"| Relay["Remote Linux Multiflow Relay"]
    PathB -->|"iPhone USB + Carrier CGNAT"| Relay

    subgraph Server["Remote Linux Relay"]
        Relay --> Auth["Session Auth & Replay Filter"]
        Auth --> RBuf["Relay ReassemblyBuffer (Sequence Window)"]
        RBuf --> Egress["TUN + NAT / Destination Forwarder"]
        Egress -->|"Single Stable Public IP"| Internet["Destination Internet"]
    end
```

### Handshake, Multi-Path Striping, Reordering & Recovery Sequence

```mermaid
sequenceDiagram
    participant C as Multiflow Client (Mac)
    participant W as Path A (Wi-Fi)
    participant U as Path B (iPhone USB)
    participant R as Remote Relay (Linux)

    Note over C,R: Session Setup (X25519 Ephemeral ECDH + HKDF-SHA256)
    C->>W: SessionInit(clientEphemeralPub, clientIdentitySig)
    W->>R: Forward SessionInit
    R-->>W: SessionAck(sessionId, relayEphemeralPub, relaySig)
    W-->>C: Establish Shared Session Keys

    Note over C,R: Register Secondary Path
    C->>U: PathBind(sessionId, pathId=2, authTag)
    U->>R: PathBind over USB CGNAT IP
    R-->>U: PathAck(pathId=2, active)

    Note over C,R: Striped Data Transfer with Unequal Latency
    C->>W: Frame(seq=10, path=1, payloadA) [RTT ~30ms]
    C->>U: Frame(seq=11, path=2, payloadB) [RTT ~65ms]
    C->>W: Frame(seq=12, path=1, payloadC) [RTT ~30ms]
    W->>R: seq=10 arrives first
    W->>R: seq=12 arrives early (buffered in ReassemblyBuffer)
    U->>R: seq=11 arrives (+35ms later) -> Buffer emits seq=11,12 in order!

    Note over C,R: Path Failure & Recovery
    U--xR: USB unplugged / heartbeat ACK timeout
    C->>C: PathManager marks Path 2 down, Scheduler drains seq to Path 1
```

---

## 5. Scheduler Separation (Analytical vs. Transport)

1. **`MultiflowCore.TrafficScheduler` (Phase 1 Read-Only):**
   Remains strictly analytical—evaluates interface eligibility, cellular policies, and health scores for human visibility without mutating OS routing or sending packets.
2. **`MultiflowTransport.TransportPathScheduler` (Milestone 7+ Data Plane):**
   Operates exclusively on **live measured path telemetry** (EWMA RTT, smoothed jitter, frame loss, inflight queue depth, observed delivery throughput) — never assuming nominal Wi-Fi PHY rate (`transmitRate`) equals actual bottleneck internet throughput.
   - **Modes:** `unmeteredPrimaryOnly`, `failoverOnly`, `latencyWeightedAggregate`, and `redundantControl` (duplicating small control frames across paths with sequence deduplication).
   - **Cellular Guardrail:** Paths tagged `.metered` cannot receive traffic when policy is `.disallowed`, and obey configurable budget share caps (`maxMeteredTrafficShare`) when opted-in.

---

## 6. Security Model & Key Management

- **No Custom Cryptography:** Uses **Apple CryptoKit** (`Curve25519.KeyAgreement`, `Curve25519.Signing` / `P256`, `HKDF<SHA256>`, `ChaChaPoly` = ChaCha20-Poly1305 per RFC 8439) on macOS and standard libsodium / RustCrypto / BoringSSL equivalents on Linux.
- **Per-Packet Authentication:** Every frame authenticates the header (`sessionId`, `pathId`, `sequenceNumber`, `flags`, `fragmentInfo`) as AEAD Associated Data (AAD), preventing silent spoofing across NAT rebinds.
- **Anti-Replay:** 64-bit strictly increasing sender sequence numbers verified against a sliding replay bitmap window (`ReplayWindow`) on both client and relay.
- **Credential Hygiene:** Relay keys/tokens are stored exclusively in macOS Keychain / environment configuration during future remote deployment—never committed to source code.

---

## 7. Performance, MTU & macOS Constraints

- **Recommended Inner Tunnel MTU:** **1380 bytes** (`1500` physical minus `40` IPv6 outer IP / `20` IPv4 outer IP, `8` UDP, `24` Multiflow header, `16` Poly1305 tag, plus cellular CGNAT headroom).
- **Reorder Window & Head-of-Line Mitigation:**
  - When Path A is `30 ms` RTT and Path B is `80 ms` RTT, frames arrive out-of-order by $\Delta \text{RTT} \approx 50\text{ ms}$.
  - Setting `maxReorderHoldMs` (e.g., `120–150 ms`) + `maxWindowFrames` prevents infinite stalling if one frame is lost on UDP: after timeout, the missing sequence gap is flagged so healthy traffic continues or selective NACK triggers fast resend over the healthier path.
- **macOS Entitlements & Deployment Costs for Full System Bonding (Future Phase 8+):**
  - Requires a paid Apple Developer Program account (`com.apple.developer.networking.networkextension` with `packet-tunnel-provider`), System Extension signing/notarization, and user approval in macOS System Settings → Privacy & Security.
  - Requires a remote Linux VPS (public static IPv4/IPv6, low RTT proximity to user's region, monthly VPS bandwidth budget).

---

## 8. Known Risks & Future Work

1. **Campus Firewall UDP Throttling:** Some university networks rate-limit or block high-volume UDP on non-DNS/non-QUIC ports (port `443` QUIC-mimicking UDP or future TCP-fallback tunnel path may be needed).
2. **USB Tether Power/Thermal Throttling:** Prolonged high-throughput tethering heats the iPhone modem; transport telemetry must track RTT inflation and back off gracefully.
3. **Phase Progression:** Milestone 7 proves the isolated frame encoder, AEAD/integrity framing, multipath scheduler, reorder/reassembly buffer, and local relay harness deterministically before introducing `NEPacketTunnelProvider` or public internet VPS deployment in later milestones.
