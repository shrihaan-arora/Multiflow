# Multiflow Development Guide

## Requirements

- Apple Silicon Mac (`arm64`, macOS 15+ / tested on macOS 27.0)
- Xcode 27.2+ / Swift 6.0+ (Swift 6.4.2)

## Build & Run Commands

### 1. Build Native macOS Application

```bash
xcodebuild -project Multiflow.xcodeproj -scheme Multiflow -configuration Debug build
```

### 2. Run Full Automated Test Suite (`MultiflowCoreTests` + `MultiflowTransportTests` + `multiflow-relay`)

```bash
cd Relay/multiflow-relay && cargo test && cargo build --release && cd ../..
swift test --package-path Packages/MultiflowCore
```

Runs `MultiflowCoreTests`, `MultiflowTransportTests` (including MITM/PSK/replay security tests and live UDP interop with the compiled `multiflow-relay` binary), and Rust relay unit tests.

### 3. Run Physical Network & Multipath Validation (`multiflow-validate`)

Milestone 5 read-only check (passive counters + unmetered Wi-Fi probe):
```bash
swift run --package-path Packages/MultiflowCore multiflow-validate
```

Milestone 10–12 multipath comparison runner against a deployed Linux relay (never passes PSK on CLI — streams PSK via stdin into macOS Keychain, or loads from an owner-only `0600` file):
```bash
# Preferred (zero plaintext file on Mac disk, requires temporary scoped sudoers rule for <SSH_USER> — see Relay/multiflow-relay/README.md):
(set -o pipefail && \
  ssh -T -o BatchMode=yes <SSH_USER>@<LINUX_RELAY_IP> 'sudo -n -u multiflow /bin/cat /etc/multiflow/psk.key' | \
  swift run --package-path Packages/MultiflowCore multiflow-validate \
    --store-psk-keychain my-relay --psk-stdin)

# Run physical validation with explicit cellular opt-in:
swift run --package-path Packages/MultiflowCore multiflow-validate --multipath-lab \
  --relay-host <LINUX_RELAY_IP> --relay-port 5895 \
  --relay-key-hex <ED25519_PUB_HEX> --psk-keychain-account my-relay \
  --allow-cellular-probe --json
```

### 4. Linux Relay Setup & Local Interoperability

See [`Relay/multiflow-relay/README.md`](Relay/multiflow-relay/README.md) for Linux installation, key generation (`multiflow-relay keygen`), `systemd` service setup, and `ufw`/`nftables` firewall hardening.

- **In-App Opt-In Lab:** Open `Multiflow.app` → **Settings** → toggle **Enable Isolated Multipath Transport Proof of Concept** (or enable inside **Scheduling**) to run isolated lab transfers, comparison benchmarks, and readiness checks.
