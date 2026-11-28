# Multiflow Security & Privacy Policy

## 1. Privacy-First Local Telemetry

- All interface discovery, routing table inspection, `if_mib` counter polling, and health telemetry stay strictly local.
- Zero third-party analytics, zero cloud reporting, and zero embedded credentials or relay secrets in source code.
- Validation tooling (`multiflow-validate`) redacts personal IP addresses (`present_redacted`) and omits UDIDs/MACs by default.

## 2. Cellular Data & Active Control Safeguards

- Passive `IFMIB_IFDATA` counter monitoring consumes zero network bytes and is the default mode.
- Cellular / metered (`iPhone USB`, `.cellular`, `isExpensive`, `isConstrained`) active probes and data-plane path scheduling are **disabled by default (`allowMeteredProbing = false`, `allowMeteredPaths = false`, `CellularDataPolicy = .disallowed`)**.
- Milestone 7 `MultiflowTransport` starts in `.disabled` mode and never redirects normal OS internet traffic.

## 3. Transport Cryptographic Standards (Milestone 6–7)

- **No Custom Cryptography:** Uses Apple **CryptoKit**:
  - `Curve25519.KeyAgreement` (X25519 ephemeral ECDH session setup)
  - `HKDF<SHA256>` with domain-separated directional keys & nonce salts
  - `ChaChaPoly` (ChaCha20-Poly1305 AEAD, RFC 8439) authenticating the full 32-byte wire header as AAD alongside deterministic sequence-indexed 12-byte nonces
- Replay and duplicate frame resistance via monotonic 64-bit sequence numbers and bounded sliding `ReassemblyBuffer` checks.

## 4. Future Privileged Networking Requirements (Not Yet Implemented)

Introducing system-wide packet interception (`NEPacketTunnelProvider`) in future phases will require:
- Entitlement: `com.apple.developer.networking.networkextension` (`packet-tunnel-provider`)
- System Extension signing/notarization + explicit user approval in macOS Privacy & Security
- Keychain-backed relay key/certificate storage and clean route rollback on extension stop/crash.
