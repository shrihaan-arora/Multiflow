# Changelog

## Unreleased — Sprint 18 (`sprint18/remote-compatibility`)
- Added `RelayScope.tailscaleOverlay` and `RelayScope(_ host: String, trustedTailscaleHosts: Set<String>)` keeping arbitrary CGNAT (`100.64.0.0/10`) `.invalid` and excluding `.virtualVPN` / overlay routes from physical multipath scheduling.
- Added `BallisticProfile.configured(environment:fallback:)` (`MULTIFLOW_RELAY_HOST`, `MULTIFLOW_RELAY_PORT`, `MULTIFLOW_TRUSTED_TAILSCALE_HOSTS`), `scope`, and `isTrustedTailscaleEndpoint`.
- Added `BallisticRelay.recoverWithNetworkWake(...)` with bounded exponential backoff (`2s -> 60s` cap), network-change wakeup, cancellation, and fail-fast on auth/credential/invalid errors (`recover(...)` keeps `maxAttempts = 4` for compatibility).
- Parameterized `BallisticMetrics.fetch(baseURL:)` (default `http://127.0.0.1:8765/`) with `validateDashboardURL(_:)` permitting plaintext HTTP only on loopback and requiring HTTPS for remote/Tailscale hosts.
- Added `RemoteCompatibilityTests` (5 tests).

## Sprint 17 (`sprint17/bidirectional-transport` + Read-Only Audit)
- Added bounded authenticated relay downloads, concurrent benchmarks, and measured path reporting (`5bb1dce`).
- Completed read-only reliability audit of `ballistic` and Swift codebase (`ANTIGRAVITY_REMOTE_AUDIT.md`, `ANTIGRAVITY_RELIABILITY_FINDINGS.md`, `ANTIGRAVITY_CODEX_HANDOFF.md`).
- Added sanitized read-only diagnostic utilities under `tools/remote-readiness/`.
- Physical Dell server deployment (Tailscale, relay bind fix, Wi-Fi fallback, lid-close, Cockpit) remains **in progress / pending verification**.

## Sprints 14–16
- Sprint 16 (`f3ca7b1`): Pinned relay upload measurements, physical path readiness UI, and live Ballistic history.
- Sprint 15 (`0c9622f`): Ballistic monitoring and pinned Wi-Fi relay session integration.
- Sprint 14 (`0a0df98`): Registered ACK/handshake waiters before `conn.send`, preserved `.disconnected` health on shutdown, reset `lastFailureWaveAt` on reconnect, and guarded `.unmeteredPrimaryOnly` no-progress loop.

## Sprints 8–13
- Session-bound inner addresses (`InnerAddressAssignment`), `NEPacketTunnelNetworkSettings` builder, Sprint 10–12 security audit & IPC log redaction, `100ms` failure-wave coalescing, live `hasEligiblePath` health check, and real Swift ↔ Rust `localhost_packet_lab` / `mock_tun_worker` tests.
