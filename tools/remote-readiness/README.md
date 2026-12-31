# Multiflow Remote Readiness Utilities

Read-only diagnostic scripts created during Sprint 17 for monitoring the Ubuntu relay host (`ballistic`) and verifying MacBook → server connectivity.

## Safety Guarantees
- Strictly read-only (no installs, restarts, route edits, firewall changes, or reboots).
- Never read, display, or log private keys, PSKs, passwords, or authentication tokens.

## Usage

### 1. Full Read-Only Server Health Audit
```bash
bash tools/remote-readiness/server_health_audit.sh <SSH_KEY_PATH> <SSH_USER>@<RELAY_HOST>
```

### 2. macOS-Side Route, SSH & Reachability Check
```bash
python3 tools/remote-readiness/check_ssh_and_relay.py --host <RELAY_HOST> --user <SSH_USER> --key <SSH_KEY_PATH>
```
