#!/usr/bin/env python3
"""Read-only macOS-side SSH connectivity, route, and relay-port reachability checker.

Never reads, stores, or prints private keys, credentials, or authentication tokens.
"""
import argparse
import os
import socket
import subprocess
import sys
import time


def check_tcp(host: str, port: int, timeout: float = 3.0) -> tuple[bool, str]:
    start = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            ms = (time.monotonic() - start) * 1000.0
            return True, f"TCP {host}:{port} reachable ({ms:.1f} ms)"
    except OSError as exc:
        return False, f"TCP {host}:{port} unreachable ({exc})"


def check_route(host: str) -> str:
    try:
        out = subprocess.check_output(
            ["route", "-n", "get", host],
            stderr=subprocess.STDOUT,
            text=True,
            timeout=5,
        )
        keep = [
            line.strip()
            for line in out.splitlines()
            if any(k in line for k in ("route to:", "destination:", "gateway:", "interface:", "flags:"))
        ]
        return "\n  ".join(keep) if keep else "no route details"
    except Exception as exc:
        return f"route lookup failed: {exc}"


def check_ssh_batch(target: str, key_path: str, timeout: int = 6) -> tuple[bool, str]:
    if not os.path.isfile(key_path):
        return False, f"SSH key path missing: {key_path}"
    try:
        out = subprocess.check_output(
            [
                "ssh",
                "-o", "BatchMode=yes",
                "-o", f"ConnectTimeout={timeout}",
                "-i", key_path,
                target,
                "hostname && uptime && systemctl is-active multiflow-relay.service || true",
            ],
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout + 4,
        )
        return True, out.strip()
    except subprocess.CalledProcessError as exc:
        return False, (exc.output or str(exc)).strip()
    except Exception as exc:
        return False, str(exc)


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only Multiflow remote readiness check")
    parser.add_argument("--host", required=True, help="Target relay/server IP or hostname")
    parser.add_argument("--user", required=True, help="SSH username")
    parser.add_argument("--ssh-port", type=int, default=22, help="SSH TCP port")
    parser.add_argument("--key", required=True, help="Path to SSH identity file")
    parser.add_argument("--relay-port", type=int, default=5895, help="Configured Multiflow UDP relay port (reported only)")
    parser.add_argument("--skip-ssh", action="store_true", help="Check local route and TCP port only")
    args = parser.parse_args()

    print(f"=== Multiflow Remote Readiness Check ({args.host}) ===")
    print("Route:")
    print("  " + check_route(args.host))

    tcp_ok, tcp_msg = check_tcp(args.host, args.ssh_port)
    print(f"SSH TCP: {'PASS' if tcp_ok else 'FAIL'} - {tcp_msg}")

    if args.skip_ssh:
        return 0 if tcp_ok else 1

    ssh_ok, ssh_msg = check_ssh_batch(f"{args.user}@{args.host}", os.path.expanduser(args.key))
    print(f"SSH Auth (BatchMode): {'PASS' if ssh_ok else 'FAIL'}")
    for line in ssh_msg.splitlines():
        print(f"  {line}")

    print(f"Note: UDP relay port {args.relay_port}/udp requires authenticated Multiflow handshake (not probed unauthenticated).")
    return 0 if (tcp_ok and ssh_ok) else 1


if __name__ == "__main__":
    sys.exit(main())
