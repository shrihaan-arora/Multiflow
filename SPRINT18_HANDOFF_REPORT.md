# Multiflow Sprint 18 — Remote Compatibility Handoff Report

- **Branch:** `sprint18/remote-compatibility` (branched from `5bb1dce`)
- **Scope:** Swift/macOS remote compatibility only. Dell server, `Relay/`, and deployment scripts were not modified.

## Implemented Changes

1. **Configurable Endpoints & Trusted Tailscale Allowlist**
   - [NetworkReadiness.swift](Packages/MultiflowCore/Sources/MultiflowCore/Models/NetworkReadiness.swift): Added `RelayScope.tailscaleOverlay` and `RelayScope(_ host: String, trustedTailscaleHosts: Set<String>)`. Arbitrary CGNAT (`100.64.0.0/10`) remains `.invalid`. Kept `.virtualVPN` (`utun*`) and `.tailscaleOverlay` **excluded** from physical multipath scheduling in `PathReadiness`.
   - [BallisticRelay.swift](Packages/MultiflowCore/Sources/MultiflowTransport/BallisticRelay.swift): Added `trustedTailscaleHosts`, `scope`, `isTrustedTailscaleEndpoint`, and `BallisticProfile.configured(environment:fallback:)` (`MULTIFLOW_RELAY_HOST`, `MULTIFLOW_RELAY_PORT`, `MULTIFLOW_TRUSTED_TAILSCALE_HOSTS`). Preserved `BallisticProfile.lan` for compatibility.
2. **Resilient Bounded Exponential Reconnection**
   - [BallisticRelay.swift](Packages/MultiflowCore/Sources/MultiflowTransport/BallisticRelay.swift): Added `maxBackoffSeconds = 60`, `backoffDelaySeconds(attemptIndex:maxSeconds:)`, and `recoverWithNetworkWake(...)` (`maxAttempts = 10`, racing sleep vs. network-change wakeup, full cancellation, fail-fast on auth/credential/invalid errors). Kept `recover(...)` default `maxAttempts = 4` for strict backward compatibility with `BallisticTests.testRecoveryAndBound`.
3. **Dashboard URL Validation (SSH Tunnel Preserved)**
   - [BallisticDashboard.swift](Packages/MultiflowCore/Sources/MultiflowTransport/BallisticDashboard.swift): Parameterized `BallisticMetrics.fetch(baseURL: URL = defaultLocalURL)` (default `http://127.0.0.1:8765/`) and added `validateDashboardURL(_:)` permitting plaintext `http` **only** on loopback and requiring `https` for remote/Tailscale hosts.
4. **Regression Tests**
   - [RemoteCompatibilityTests.swift](Packages/MultiflowCore/Tests/MultiflowTransportTests/RemoteCompatibilityTests.swift): 5 tests covering arbitrary CGNAT rejection, trusted Tailscale acceptance, `.virtualVPN`/overlay exclusion, configurable profile parsing, bounded exponential backoff + network wake + fail-fast, and dashboard URL validation.

## Security & Scope Preserved
- No changes to ChaCha20-Poly1305, Ed25519, X25519, HKDF, pinned relay identity, or Keychain PSK handling.
