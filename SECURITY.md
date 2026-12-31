# Multiflow Security & Privacy Policy

## 1. Privacy-First Local Telemetry

- All interface discovery, routing table inspection, `if_mib` counter polling, and health telemetry stay strictly local.
- Zero third-party analytics, zero cloud reporting, and zero embedded credentials or relay secrets in source code.
- Validation tooling (`multiflow-validate`) redacts personal IP addresses (`present_redacted`) and omits UDIDs/MACs by default.

## 2. Cellular Data & Active Control Safeguards

- Passive `IFMIB_IFDATA` counter monitoring consumes zero network bytes and is the default mode.
- Cellular / metered (`iPhone USB`, `.cellular`, `isExpensive`, `isConstrained`) active probes and data-plane path scheduling are **disabled by default (`allowMeteredProbing = false`, `allowMeteredPaths = false`, `CellularDataPolicy = .disallowed`)**.
- Milestone 7 `MultiflowTransport` starts in `.disabled` mode and never redirects normal OS internet traffic.

## 3. Transport Cryptographic & Hardening Standards (Milestones 6–9)

- **Maintained Cryptographic Libraries Only:**
  - macOS client (`MultiflowTransport`): Apple **CryptoKit** (`Curve25519.Signing`, `Curve25519.KeyAgreement`, `HKDF<SHA256>`, `HMAC<SHA256>`, `ChaChaPoly`).
  - Linux relay (`Relay/multiflow-relay`): Maintained RustCrypto & Dalek crates (`ed25519-dalek`, `x25519-dalek`, `chacha20poly1305`, `hkdf`, `hmac`, `sha2`, `subtle`).
- **Authenticated Handshake (MITM & Downgrade Resistance):**
  - Client pins the relay's 32-byte `Ed25519` public identity key (`relayIdentityPublicKey`).
  - Relay signs the canonical transcript (`Multiflow-Relay-Auth-v2 || ClientHello || RelayAck`) and proves key possession via `HMAC-SHA256` key confirmation (`Multiflow-Confirm-v2`), rejecting stale timestamps (`±300s`), replayed `clientNonce` values, and mismatched PSK or client signatures.
- **Unique Nonces & Replay Protection:**
  - Wire v2 headers (`40 bytes`, full header authenticated as AEAD AAD) separate strictly monotonic per-key `packetSequence` (used in `salt(4) || packetSequence(8)` nonces, incremented cleanly on every retransmission) from logical `streamSequence`.
  - Incoming encrypted frames (`data`, `heartbeat`, `ack`, `control`) are verified by AEAD first and filtered through a 2048-bit sliding bitmap `ReplayWindow` before touching stream buffers.
- **DoS & Resource Bounds:**
  - Enforces 1380-byte datagram MTU limit, bounded `ReassemblyBuffer` frame and byte caps (`maxBufferedBytes`), `maxActiveSessions`, per-IP handshake rate limiting on the Linux relay, and automatic idle session expiration.

- **Credential Provisioning Hygiene (Milestone 11+):**
  - **No CLI Secrets:** Both `multiflow-relay` and `multiflow-validate` reject `--psk-hex` CLI flags to prevent exposing credentials in shell history or `ps` listings.
  - **macOS Keychain & Stdin Provisioning:** Client-side relay PSKs are stored in macOS Keychain via `RelayCredentialStore` (`kSecClassGenericPassword`, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) using `--psk-stdin` (preferred, avoiding plaintext disk writes) or loaded strictly from owner-only (`0600`) files. Ordinary `rm -f` on SSD/APFS does not guarantee physical block erasure.
  - **Linux Relay Secrets:** `multiflow-relay keygen --out-dir` writes `identity.key` (`0600`), `psk.key` (`0600`), and `relay.json` (`0600`) owned by `multiflow:multiflow` inside `0700` `/etc/multiflow` and prints only public identity keys and SHA-256 fingerprints to stdout.
- **Future Privileged Networking Requirements (Not Yet Implemented):** See [`Documentation/NETWORK_EXTENSION_FEASIBILITY.md`](Documentation/NETWORK_EXTENSION_FEASIBILITY.md) for the complete `NEPacketTunnelProvider` signing, routing, DNS, MTU, and fail-open design proposal.

## 4. Remote Compatibility & Diagnostic Hygiene (Sprints 17–18)

- **Trusted Overlay Allowlist:** Arbitrary CGNAT (`100.64.0.0/10`) destinations remain `.invalid` in `RelayScope` unless explicitly listed in `trustedTailscaleHosts`. Virtual VPN (`utun*`) and overlay interfaces remain excluded from physical multipath scheduling.
- **Dashboard Transport Security:** `BallisticMetrics.validateDashboardURL(_:)` allows plaintext `http://` **only** on loopback (`127.0.0.1`, `localhost`, `::1`, `[::1]`) for SSH port-forwarded sessions; non-loopback remote/Tailscale endpoints must use `https://`.
- **IPC Logging Redaction:** `PacketTunnelProvider.handleAppMessage(_:completionHandler:)` logs only byte counts, never raw IPC payload contents.
- **Read-Only Diagnostic Utilities:** `tools/remote-readiness/` scripts are strictly read-only, accept placeholders/arguments, and never print private keys, PSKs, passwords, or auth tokens.
