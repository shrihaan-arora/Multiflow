# Multiflow Remote Relay (`multiflow-relay`)

Standalone, authenticated UDP multipath relay written in Rust for Linux deployment (Ubuntu / Debian / Alpine) and local macOS cross-language testing.

## 1. Security Features
- **Relay Identity Authentication:** Ed25519 identity signature over the full handshake transcript (`Multiflow-Relay-Auth-v2`) prevents MITM substitution; clients pin the relay's 32-byte public key.
- **Key Exchange & Forward Secrecy:** Ephemeral X25519 + transcript-bound HKDF-SHA256 (`Multiflow-v2-C2R-Key`, `Multiflow-v2-R2C-Key`, deterministic 4-byte nonce salts, plus HMAC-SHA256 key confirmation).
- **Optional Mutual Authentication & DoS Defense:** Supports required Pre-Shared Key (`psk_hex` + `require_psk: true`), allowed client Ed25519 identity keys (`allowed_client_pubkeys_hex`), timestamp skew checks (`handshake_skew_seconds`), non-reusable client nonces, and per-IP handshake rate limiting (`max_handshakes_per_ip_per_minute`).
- **Frame Protection:** Every frame is bounded (`<= 1380` bytes), verified with ChaCha20-Poly1305 AEAD (`40-byte` header AAD) and filtered through a 2048-bit sliding replay window before touching session or reassembly memory.
- **Bounded Resources:** Enforces `max_active_sessions`, `max_reorder_window_frames`, `max_buffered_bytes_per_session`, and automatic idle session cleanup.

## 2. Linux Build Instructions

```bash
# On Ubuntu/Debian Linux (ARM64 or x86_64):
sudo apt update && sudo apt install -y build-essential pkg-config curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"

cd /path/to/Multiflow/Relay/multiflow-relay
cargo test
cargo build --release
sudo install -m 0755 target/release/multiflow-relay /usr/local/bin/multiflow-relay
```

## 3. Generate Keys & Configuration

```bash
sudo useradd --system --home-dir /etc/multiflow --shell /usr/sbin/nologin multiflow || true
sudo mkdir -p /etc/multiflow
sudo multiflow-relay keygen --out-dir /etc/multiflow
sudo chown -R multiflow:multiflow /etc/multiflow
sudo chmod 0700 /etc/multiflow
sudo chmod 0600 /etc/multiflow/relay.json
```

Copy `relay_identity_public_key_hex` and `psk_hex` into the macOS client's experimental relay configuration.

## 4. Firewall & Abuse Prevention (Required Before Public Exposure)

1. Allow only the relay UDP port (`5895/udp` by default):
   ```bash
   sudo ufw allow 5895/udp
   # Optional nftables UDP rate-limiting on port 5895:
   # udp dport 5895 limit rate 5000/second accept
   ```
2. Keep `"require_psk": true` and configure `"allowed_client_pubkeys_hex"` before binding to a public IP (`0.0.0.0:5895`).
3. Leave SSH locked down (`ufw allow ssh` or key-only auth) and run `multiflow-relay` under the hardened `systemd` unit in `deploy/multiflow-relay.service`.

## 5. Systemd Deployment

```bash
sudo cp deploy/multiflow-relay.service /etc/systemd/system/multiflow-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now multiflow-relay
sudo journalctl -u multiflow-relay -f
```
