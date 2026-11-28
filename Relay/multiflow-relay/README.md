# Multiflow Remote Relay (`multiflow-relay`) — Milestone 11 Production Guide

Standalone, authenticated UDP multipath relay written in Rust for Linux (`Ubuntu Server 24.04 LTS` `x86_64` and `arm64`) and macOS cross-language interoperability testing.

## 1. Security & Provisioning Architecture

- **Relay Identity Authentication:** Ed25519 identity signature (`Multiflow-Relay-Auth-v2`) bound to handshake transcript; clients pin the relay public key (`relay_identity_public_key_hex`) and verify its SHA-256 fingerprint (`relay_fingerprint`).
- **Key Exchange & Forward Secrecy:** Ephemeral X25519 + transcript-bound `HKDF-SHA256` (`C2R`/`R2C` `ChaCha20-Poly1305` keys + salts + `HMAC-SHA256` confirmation).
- **Owner-Only Secret Provisioning (`0600`):**
  - **No CLI PSKs:** Passing secrets on the command line (`--psk-hex`) is explicitly forbidden so credentials never leak into shell history or `ps` output.
  - `multiflow-relay keygen --out-dir /etc/multiflow` writes `identity.key` (`0600`), `psk.key` (`0600`), and `relay.json` (`0600`) without printing raw private keys or PSKs to stdout.
  - On macOS, clients store PSKs in **macOS Keychain** (`RelayCredentialStore`) via `multiflow-validate --store-psk-keychain <profile> --psk-stdin` (preferred, zero disk write) or `--psk-file <0600-file>`.
- **Anti-DoS & Resource Limits:** Timestamp skew (`±300s`), non-reusable client nonces, 2048-bit `ReplayWindow`, per-IP handshake rate limiting, `max_active_sessions`, byte/frame-capped `ReassemblyBuffer`, graceful `SIGINT`/`SIGTERM` teardown, and RSS/CPU metrics.

## 2. Linux Target Compatibility & Build Automation

- **Supported Targets:** Ubuntu Server 24.04 LTS (`x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`) or container runtime via [Dockerfile](Dockerfile) and [GitHub Actions CI](../../.github/workflows/linux-relay-ci.yml).
- **Build Dependencies on Ubuntu 24.04:** `build-essential`, `pkg-config`, Rust stable toolchain (uses pure RustCrypto + `libc`; zero OpenSSL system dependency).

```bash
sudo apt update && sudo apt install -y build-essential pkg-config curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"

cd /path/to/Multiflow/Relay/multiflow-relay
cargo test --locked
cargo build --release --locked
sudo install -m 0755 target/release/multiflow-relay /usr/local/bin/multiflow-relay
```

> **macOS vs Linux Note:** Building `cargo build --release` on macOS produces a Mach-O macOS binary (`aarch64-apple-darwin`), NOT a Linux ELF executable. Use the Linux host build above, Docker (`Dockerfile`), or GitHub Actions (`linux-relay-ci.yml`) to produce verified Linux ELF releases.

## 3. Secure Provisioning, Firewall & Explicit Exposure

`multiflow-relay` defaults `bind_address` to `127.0.0.1:5895`. **Operators must explicitly opt in** before exposing UDP port `5895` publicly:

```bash
sudo useradd --system --home-dir /etc/multiflow --shell /usr/sbin/nologin multiflow || true
sudo mkdir -p /etc/multiflow
sudo multiflow-relay keygen --out-dir /etc/multiflow
sudo chown -R multiflow:multiflow /etc/multiflow
sudo chmod 0700 /etc/multiflow
sudo chmod 0600 /etc/multiflow/identity.key /etc/multiflow/psk.key /etc/multiflow/relay.json

# Verify permissions and default localhost-only config as service user `multiflow`:
sudo -u multiflow ls -la /etc/multiflow
sudo -u multiflow /usr/local/bin/multiflow-relay check-config --config /etc/multiflow/relay.json

# Explicitly set bind_address to "0.0.0.0:5895" and verify require_psk: true (preserving multiflow ownership / 0600):
sudo -u multiflow ${EDITOR:-nano} /etc/multiflow/relay.json
sudo -u multiflow /usr/local/bin/multiflow-relay check-config --config /etc/multiflow/relay.json

# Firewall: expose ONLY UDP/5895 (+ SSH)
sudo ufw allow 5895/udp
sudo cp deploy/multiflow-relay.service /etc/systemd/system/multiflow-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now multiflow-relay
```

### Provisioning the Relay PSK Into macOS Keychain

Because `/etc/multiflow` is `0700` owned by `multiflow:multiflow`, non-privileged SSH users cannot `scp` `/etc/multiflow/psk.key` directly. Choose one of the two supported methods below and record `relay_identity_public_key_hex` + `relay_fingerprint` from `keygen`:

- **Option A — Direct Stdin Pipe Into macOS Keychain (Recommended; Zero Plaintext Disk Write):**
  ```bash
  ssh <SSH_USER>@<RELAY_IP> 'sudo cat /etc/multiflow/psk.key' | \
    swift run --package-path /path/to/Multiflow/Packages/MultiflowCore multiflow-validate \
      --store-psk-keychain my-vps --psk-stdin
  ```

- **Option B — Temporary Owner-Restricted Staging File for SSH Transfer:**
  On the Ubuntu server, stage a short-lived copy accessible only to `<SSH_USER>`:
  ```bash
  sudo install -o <SSH_USER> -g <SSH_USER> -m 0600 /etc/multiflow/psk.key /tmp/psk.transfer.key
  ```
  On macOS, copy over SSH, import into Keychain, and delete both transfer files:
  ```bash
  scp -p <SSH_USER>@<RELAY_IP>:/tmp/psk.transfer.key ~/.config/multiflow/psk.key
  chmod 600 ~/.config/multiflow/psk.key
  ssh <SSH_USER>@<RELAY_IP> 'rm -f /tmp/psk.transfer.key'
  swift run --package-path /path/to/Multiflow/Packages/MultiflowCore multiflow-validate \
    --store-psk-keychain my-vps --psk-file ~/.config/multiflow/psk.key
  rm -f ~/.config/multiflow/psk.key
  ```
  > **Note:** Ordinary file deletion (`rm -f`) on SSD/APFS or Linux flash volumes does **not** guarantee physical erasure of underlying storage blocks due to wear leveling and copy-on-write snapshots. Prefer **Option A (`--psk-stdin`)** so plaintext PSK never lands on local disk.

## 4. Operations: Upgrade, Rollback & Key Rotation

- **Upgrade:** Keep previous binary at `/usr/local/bin/multiflow-relay.prev`, validate config (`sudo -u multiflow multiflow-relay check-config --config /etc/multiflow/relay.json`), install new release binary, `sudo systemctl restart multiflow-relay`, and verify health (`sudo journalctl -u multiflow-relay -n 20` shows `relay_listening` and `relay_metrics`).
- **Health Check & Dependency Audit:** Run `multiflow-relay check-config --config /etc/multiflow/relay.json` to verify config schema and `0600` key permissions before reload, and run `cargo audit` (if installed) to inspect `Cargo.lock` dependencies cleanly without blind upgrades.
- **Rollback:** `sudo cp /usr/local/bin/multiflow-relay.prev /usr/local/bin/multiflow-relay && sudo systemctl restart multiflow-relay`.
- **Key Rotation:** Back up `/etc/multiflow`, run `sudo multiflow-relay keygen --out-dir /etc/multiflow.next`, install new keys atomically, update macOS client Keychain & pinned public key, and `sudo systemctl restart multiflow-relay`.
- **CI Verification Note:** Automated Linux `x86_64` ELF + UDP smoke testing is defined in [`.github/workflows/linux-relay-ci.yml`](../../.github/workflows/linux-relay-ci.yml) and [`scripts/verify_udp_relay.py`](scripts/verify_udp_relay.py); ARM64 Linux builds cleanly with the same locked `Cargo.toml` on `ubuntu-24.04-arm` / `aarch64-unknown-linux-gnu`. CI status remains **Pending** until pushed to GitHub Actions.
