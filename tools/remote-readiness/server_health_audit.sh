#!/usr/bin/env bash
# Read-only server health and remote readiness report for Multiflow relay host.
# Never prints credentials, private keys, or authentication tokens.
set -euo pipefail

SSH_KEY="${1:-$HOME/.ssh/<SSH_KEY_NAME>}"
TARGET="${2:-<SSH_USER>@<RELAY_HOST>}"

if [[ ! -f "$SSH_KEY" ]]; then
  echo "ERROR: SSH key file not found at $SSH_KEY" >&2
  echo "Usage: $0 /path/to/ssh_key <user>@<relay_host>" >&2
  exit 1
fi

ssh -o BatchMode=yes -o ConnectTimeout=8 -i "$SSH_KEY" "$TARGET" '
set -u
echo "=== HOST / OS / UPTIME ==="
hostname
grep -E "^(PRETTY_NAME|VERSION)=" /etc/os-release 2>/dev/null || true
uname -r
uptime

echo "=== CPU / THERMAL ==="
nproc
top -bn1 | head -n 5
for z in /sys/class/thermal/thermal_zone*; do
  [ -f "$z/temp" ] && echo "$(cat "$z/type" 2>/dev/null || basename "$z"): $(cat "$z/temp") mC"
done
if command -v sensors >/dev/null 2>&1; then
  sensors 2>/dev/null | head -n 25
else
  echo "lm-sensors: not installed"
fi

echo "=== MEMORY / SWAP ==="
free -h
swapon --show

echo "=== DISK / SMART ==="
df -h -x tmpfs -x devtmpfs -x squashfs
lsblk -d -o NAME,SIZE,MODEL,TRAN,ROTA
if command -v smartctl >/dev/null 2>&1; then
  echo "smartctl: installed (run with sudo manually for SMART details)"
else
  echo "smartctl: not installed"
fi

echo "=== SYSTEMD HEALTH ==="
systemctl --failed --no-pager
systemctl list-units --type=service --all "*multiflow*" --no-pager 2>/dev/null || true

echo "=== NETWORK / ROUTES ==="
ip -br addr
ip -4 route show
ip -6 route show
systemctl is-enabled systemd-networkd NetworkManager 2>/dev/null || true
systemctl is-active systemd-networkd NetworkManager 2>/dev/null || true

echo "=== SSH / TAILSCALE / UPDATES ==="
echo "ssh.socket enabled=$(systemctl is-enabled ssh.socket 2>/dev/null || echo unknown) active=$(systemctl is-active ssh.socket 2>/dev/null || echo unknown)"
if command -v tailscale >/dev/null 2>&1; then
  echo "tailscaled enabled=$(systemctl is-enabled tailscaled 2>/dev/null || echo unknown) active=$(systemctl is-active tailscaled 2>/dev/null || echo unknown)"
  tailscale status --peers=false 2>&1 | head -n 8 || true
else
  echo "tailscale: not installed"
fi
echo "unattended-upgrades enabled=$(systemctl is-enabled unattended-upgrades 2>/dev/null || echo unknown) active=$(systemctl is-active unattended-upgrades 2>/dev/null || echo unknown)"

echo "=== POWER / LID CLOSE ==="
grep -rnE "HandleLidSwitch|IdleAction|Suspend|Hibernate" /etc/systemd/logind.conf /etc/systemd/logind.conf.d/ 2>/dev/null || true
for p in /sys/class/power_supply/*; do
  [ -d "$p" ] && echo "power $(basename "$p"): type=$(cat "$p/type" 2>/dev/null) online=$(cat "$p/online" 2>/dev/null)"
done
[ -f /var/run/reboot-required ] && echo "reboot-required: yes" || echo "reboot-required: no"
'
