# Multiflow Remote Relay (`multiflow-relay`) — Milestone 11 Production Guide

Standalone, authenticated UDP multipath relay written in Rust for Linux (`Ubuntu Server 24.04 LTS` `x86_64` and `arm64`) and macOS cross-language interoperability testing.

## Linux TUN worker staging

The disabled-by-default cancellable TUN worker and disposable namespace check are described in [LINUX_TUN_WORKER.md](LINUX_TUN_WORKER.md). The [Linux validation and release gates](SPRINT10_LINUX_VALIDATION.md) include an opt-in kernel TUN probe and rollback procedure. No live forwarding or system networking is enabled.

## Loopback packet lab

For unprivileged, authenticated IPv4/IPv6 DATA and R2C ACK round trips, see [LOCALHOST_LAB.md](LOCALHOST_LAB.md). This explicit config mode binds only to loopback and uses an in-memory echo device. It never opens TUN or enables routes, NAT, or public forwarding. The default benchmark serve path is unchanged.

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

Because `/etc/multiflow` is `0700` owned by `multiflow:multiflow`, non-privileged SSH users cannot `scp` `/etc/multiflow/psk.key` directly, and `sudo` in a non-interactive pipe cannot prompt for a TTY password. Choose one of the two supported methods below and record `relay_identity_public_key_hex` + `relay_fingerprint` from `keygen`:

- **Option A — Non-Interactive SSH Stdin Pipe Into macOS Keychain (Preferred; Zero Plaintext Disk Write):**
  1. On the Ubuntu host, install a temporary, narrowly scoped `sudoers` rule permitting `<SSH_USER>` to invoke `/bin/cat /etc/multiflow/psk.key` only as user `multiflow`:
     ```bash
     printf '%s ALL=(multiflow) NOPASSWD: /bin/cat /etc/multiflow/psk.key\n' '<SSH_USER>' | \
       sudo tee /etc/sudoers.d/multiflow-psk-read >/dev/null
     sudo chmod 0440 /etc/sudoers.d/multiflow-psk-read
     sudo visudo -cf /etc/sudoers.d/multiflow-psk-read
     ```
  2. On macOS, pipe SSH output non-interactively with `pipefail` (`--psk-stdin` enforces an exact 32-byte/64-hex key before touching Keychain so failed, malformed, or interrupted streams never overwrite existing credentials):
     ```bash
     (set -o pipefail && \
       ssh -T -o BatchMode=yes <SSH_USER>@<RELAY_IP> 'sudo -n -u multiflow /bin/cat /etc/multiflow/psk.key' | \
       swift run --package-path /path/to/Multiflow/Packages/MultiflowCore multiflow-validate \
         --store-psk-keychain my-vps --psk-stdin)
     ```
  3. On the Ubuntu host, remove the temporary sudoers drop-in immediately after provisioning succeeds:
     ```bash
     sudo rm -f /etc/sudoers.d/multiflow-psk-read
     ```

- **Option B — Unique Owner-Only Staging Directory (`mktemp -d`, No Predictable `/tmp` Path):**
  1. On the Ubuntu server, create a unique owner-only staging directory owned by `<SSH_USER>` with reliable `EXIT` cleanup guidance:
     ```bash
     STAGE_DIR="$(mktemp -d /tmp/mf-psk-stage.XXXXXX)"
     sudo chown <SSH_USER>:<SSH_USER> "$STAGE_DIR" && chmod 0700 "$STAGE_DIR"
     sudo install -o <SSH_USER> -g <SSH_USER> -m 0600 /etc/multiflow/psk.key "$STAGE_DIR/psk.key"
     printf 'STAGE_DIR=%s\n' "$STAGE_DIR"
     ```
  2. On macOS, copy into a unique local `0700` staging directory with an `EXIT` cleanup trap, import into Keychain, and delete the remote staging directory:
     ```bash
     LOCAL_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/mf-psk-local.XXXXXX")"
     chmod 0700 "$LOCAL_STAGE"
     trap 'rm -rf -- "$LOCAL_STAGE"' EXIT
     scp -p "<SSH_USER>@<RELAY_IP>:<STAGE_DIR>/psk.key" "$LOCAL_STAGE/psk.key"
     chmod 0600 "$LOCAL_STAGE/psk.key"
     swift run --package-path /path/to/Multiflow/Packages/MultiflowCore multiflow-validate \
       --store-psk-keychain my-vps --psk-file "$LOCAL_STAGE/psk.key"
     ssh -T <SSH_USER>@<RELAY_IP> "rm -rf -- '<STAGE_DIR>'"
     ```
  > **Note:** Ordinary file deletion (`rm -f` / `rm -rf`) on SSD/APFS or Linux flash volumes does **not** guarantee physical erasure of underlying storage blocks due to wear leveling and copy-on-write snapshots. Prefer **Option A (`--psk-stdin`)** so plaintext PSK never lands on local disk.

## Optional Linux TUN device foundation

The relay continues to run as an authenticated UDP benchmark endpoint by default. To opt in to opening a Linux TUN device, add this field to the relay JSON configuration:

```json
"tun": { "name": "mf_tun0", "mtu": 1280 }
```

`check-config` validates the name (1–15 ASCII letters, digits, `_`, or `-`) and MTU (1280–65535) without opening the device. On `serve`, the relay opens `/dev/net/tun` with `IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL` (refusing to attach to an existing interface) only when `tun` is present. The process needs permission to open that device (typically `CAP_NET_ADMIN`); a missing device or denied permission fails startup with an error. The configured MTU is a packet I/O limit; this code does not set the kernel interface MTU. The module exposes validated IPv4/IPv6 packet reads and single-packet writes, but this foundation does **not** yet forward UDP payloads into TUN, read TUN packets in the serve loop, assign addresses, configure routes, enable forwarding, or change NAT/firewall settings. Do not add traffic routes to this device until the authenticated packet data plane is implemented.

The unit tests use an in-memory packet I/O mock and require neither a TUN device nor elevated privileges.

The opt-in packet forwarding coordinator remains a mock bridge until the bidirectional macOS wire and address contract is agreed. See [FORWARDING_CONTRACT.md](FORWARDING_CONTRACT.md) for the exact v2 fields, security gates, and remaining integration work.

Sprint 3 adds an optional `"ip_forwarding_authorization": "verified_credential_only"` configuration gate. It requires an exact 32-byte PSK or an allowlisted Ed25519 client key and marks only verified sessions as eligible in the test harness. It does **not** enable live packet forwarding; default benchmark behavior is unchanged.

## 4. Operations: Upgrade, Rollback & Key Rotation

- **Upgrade:** Keep previous binary at `/usr/local/bin/multiflow-relay.prev`, validate config (`sudo -u multiflow multiflow-relay check-config --config /etc/multiflow/relay.json`), install new release binary, `sudo systemctl restart multiflow-relay`, and verify health (`sudo journalctl -u multiflow-relay -n 20` shows `relay_listening` and `relay_metrics`).
- **Health Check & Dependency Audit:** Run `multiflow-relay check-config --config /etc/multiflow/relay.json` to verify config schema and `0600` key permissions before reload, and run `cargo audit` (if installed) to inspect `Cargo.lock` dependencies cleanly without blind upgrades.
- **Rollback:** `sudo cp /usr/local/bin/multiflow-relay.prev /usr/local/bin/multiflow-relay && sudo systemctl restart multiflow-relay`.
- **Key Rotation:** Back up `/etc/multiflow`, run `sudo multiflow-relay keygen --out-dir /etc/multiflow.next`, install new keys atomically, update macOS client Keychain & pinned public key, and `sudo systemctl restart multiflow-relay`.
- **CI Verification Note:** Automated Linux `x86_64` ELF + UDP smoke testing is defined in [`.github/workflows/linux-relay-ci.yml`](../../.github/workflows/linux-relay-ci.yml) and [`scripts/verify_udp_relay.py`](scripts/verify_udp_relay.py); ARM64 Linux builds cleanly with the same locked `Cargo.toml` on `ubuntu-24.04-arm` / `aarch64-unknown-linux-gnu`. CI status remains **Pending** until pushed to GitHub Actions.
