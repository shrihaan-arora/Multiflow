#!/usr/bin/env bash
# Explicit, disposable Linux kernel TUN experiment. Never runs during cargo test.
set -euo pipefail

if [[ "${MULTIFLOW_ALLOW_PRIVILEGED_NAMESPACE_TEST:-}" != "YES" ]]; then
  echo "Set MULTIFLOW_ALLOW_PRIVILEGED_NAMESPACE_TEST=YES to opt in" >&2
  exit 2
fi
if [[ "$(uname -s)" != "Linux" || "${EUID}" -ne 0 ]]; then
  echo "Run only as root on a disposable Linux VM" >&2
  exit 2
fi
for tool in ip python3 diff mktemp; do
  command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 2; }
done
[[ -c /dev/net/tun ]] || { echo "Missing /dev/net/tun" >&2; exit 2; }

namespace="mf-tun-check-$$"
if ip netns list | awk '{print $1}' | grep -Fxq "$namespace"; then
  echo "Namespace already exists: $namespace" >&2
  exit 2
fi
snapshot_dir="$(mktemp -d)"
ip route show table all > "$snapshot_dir/route4.before"
ip -6 route show table all > "$snapshot_dir/route6.before"
created=0
cleanup() {
  result=$?
  trap - EXIT
  if [[ "$created" -eq 1 ]]; then
    ip netns del "$namespace" || result=1
  fi
  ip route show table all > "$snapshot_dir/route4.after"
  ip -6 route show table all > "$snapshot_dir/route6.after"
  diff -u "$snapshot_dir/route4.before" "$snapshot_dir/route4.after" || result=1
  diff -u "$snapshot_dir/route6.before" "$snapshot_dir/route6.after" || result=1
  rm -rf -- "$snapshot_dir"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

ip netns add "$namespace"
created=1
ip -n "$namespace" link set lo up
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ip netns exec "$namespace" python3 "$script_dir/kernel_tun_roundtrip.py"
