# Multiflow Sprint 17 — Application Reliability & Remote-Readiness Findings (Sanitized)

Read-only review of the Multiflow Swift codebase conducted in Sprint 17. Mitigations for APP-1 through APP-5 were implemented in Sprint 18 (`sprint18/remote-compatibility`).

## Findings

| ID | Classification | Location | Finding | Status |
| --- | --- | --- | --- | --- |
| APP-1 | **CRITICAL** | `BallisticRelay.swift` | Hardcoded LAN IP drifted when server DHCP lease changed. | **Fixed in Sprint 18** (`BallisticProfile.configured(environment:fallback:)`, keeping `.lan` for compatibility). |
| APP-2 | **HIGH** | `NetworkReadiness.swift` | `RelayScope` rejected all CGNAT `100.64.0.0/10` addresses, blocking Tailscale endpoints. | **Fixed in Sprint 18** (`RelayScope.tailscaleOverlay` allowlist; arbitrary CGNAT remains `.invalid`). |
| APP-3 | **HIGH** | `NetworkReadiness.swift`, `InterfaceClassifier.swift` | `.virtualVPN` (`utun*`) and overlay endpoints cannot be mixed into physical multipath scheduling. | **Preserved by design** in Sprint 18 (excluded from physical bonding; separate management route). |
| APP-4 | **HIGH** | `BallisticRelay.swift` | `recover(...)` retried only `4` times (`14s` total). | **Mitigated in Sprint 18** (`recoverWithNetworkWake(...)` capped at `60s` backoff with network-change wake and cancellation; `recover(...)` kept `maxAttempts = 4` for compatibility). |
| APP-5 | **MEDIUM** | `BallisticDashboard.swift` | Hardcoded `http://127.0.0.1:8765/`. | **Fixed in Sprint 18** (parameterized `fetch(baseURL:)` with `validateDashboardURL(_:)` allowing HTTP only on loopback). |
| APP-6 | **MEDIUM** | `NetworkReadiness.swift` | Private IPv4 relays outside the local subnet are rejected. | **Open / Backlog** (distinguish routed private labs from link-local LAN). |
| APP-7 | **PASS** | `TransportPath.swift`, `TransportClient.swift` | `3.0s` connect/handshake, `1.5s` ACK timeout, `100ms` wave coalescing, ACK-before-send registration. | **Verified**. |
| APP-8 | **PASS** | `BallisticDashboard.swift` | Ephemeral `URLSession`, proxies/redirects disabled, `262144`-byte cap, scalar-only parsing. | **Verified & Preserved**. |
