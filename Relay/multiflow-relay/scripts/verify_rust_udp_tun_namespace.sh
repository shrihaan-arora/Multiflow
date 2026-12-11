#!/usr/bin/env bash
# Opt-in, disposable end-to-end Rust UDP -> kernel TUN -> UDP experiment.
set -euo pipefail

[[ "${MULTIFLOW_ALLOW_PRIVILEGED_NAMESPACE_TEST:-}" == "YES" ]] || {
  echo "Set MULTIFLOW_ALLOW_PRIVILEGED_NAMESPACE_TEST=YES" >&2; exit 2;
}
[[ "$(uname -s)" == Linux && "$EUID" -eq 0 ]] || {
  echo "Run as root only inside the disposable Ubuntu VM" >&2; exit 2;
}
[[ -c /dev/net/tun ]] || { echo "Missing /dev/net/tun" >&2; exit 2; }
[[ $# -eq 1 && -x "$1" && "$1" == /* ]] || {
  echo "Usage: verify_rust_udp_tun_namespace.sh /absolute/path/to/Rust-test-binary" >&2; exit 2;
}
command -v ip >/dev/null
command -v diff >/dev/null
command -v mktemp >/dev/null
command -v timeout >/dev/null

test_binary="$1"
namespace="mf-rust-relay-$$"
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
timeout --signal=TERM --kill-after=3s 30s \
  ip netns exec "$namespace" env MULTIFLOW_ALLOW_PRIVILEGED_NAMESPACE_TEST=YES \
  "$test_binary" --ignored --exact \
  localhost_lab::tests::namespace_real_udp_tun_udp_round_trip_and_revocation --nocapture
