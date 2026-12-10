#!/usr/bin/env python3
"""Unprivileged process smoke for the opt-in loopback packet lab.

The Rust localhost_lab::tests perform encrypted DATA/ACK round trips; this
script checks real process startup, config gating, accepted PSK handshake,
and rejection of an unassigned session without third-party Python packages.
"""
import hashlib
import hmac
import json
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


def header(session_id: int, packet_sequence: int = 1) -> bytes:
    return struct.pack("!HBBBBBBQQQIHH", 0x4D46, 2, 5, 0, 1, 0, 1,
                       session_id, packet_sequence, 0, 0, 192, 0)


def handshake(session_id: int, psk: bytes) -> bytes:
    prefix = (struct.pack("!Qq", session_id, int(time.time() * 1000))
              + os.urandom(16) + os.urandom(32) + bytes(32))
    assert len(prefix) == 96
    tag = hmac.new(hashlib.sha256(psk).digest(),
                   b"Multiflow-PSK-v2" + prefix, hashlib.sha256).digest()
    return header(session_id) + prefix + bytes(64) + tag


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: verify_localhost_lab.py <path-to-multiflow-relay>", file=sys.stderr)
        return 2
    binary = os.path.abspath(sys.argv[1])
    with tempfile.TemporaryDirectory(prefix="mf-local-lab-") as directory:
        keygen = subprocess.run([binary, "keygen", "--out-dir", directory],
                                capture_output=True, text=True, check=True)
        metadata = json.loads(keygen.stdout)
        config_path = metadata["config_written"]
        with open(metadata["psk_file"], encoding="ascii") as handle:
            psk = bytes.fromhex(handle.read().strip())
        with open(config_path, encoding="utf-8") as handle:
            config = json.load(handle)
        session_id = 0x10203040
        config["ip_forwarding_authorization"] = "verified_credential_only"
        config["localhost_packet_lab"] = {
            "assignments": [{
                "ipv4": "10.77.0.2",
                "ipv6": "fd77::2",
                "allowed_paths": [1],
            }]
        }
        with open(config_path, "w", encoding="utf-8") as handle:
            json.dump(config, handle)
        os.chmod(config_path, 0o600)
        subprocess.run([binary, "check-config", "--config", config_path],
                       check=True, capture_output=True)
        forbidden = subprocess.run([binary, "serve", "--config", config_path,
                                    "--bind", "0.0.0.0:0"], capture_output=True,
                                   text=True, timeout=5)
        assert forbidden.returncode != 0, "public bind unexpectedly accepted"
        process = subprocess.Popen([binary, "serve", "--config", config_path,
                                    "--bind", "127.0.0.1:0"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True, bufsize=1)
        try:
            assert select.select([process.stdout], [], [], 5)[0], "lab did not start"
            event = json.loads(process.stdout.readline())
            assert event["event"] == "relay_listening"
            assert event["details"]["localhost_packet_lab"] is True
            bind = event["details"]["bind"]
            host, port = bind.rsplit(":", 1)
            assert host == "127.0.0.1"
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(1)
                client.sendto(handshake(session_id, bytes([0xff]) * 32), (host, int(port)))
                rejected, _ = client.recvfrom(1600)
                assert rejected[3] == 6 and rejected[40 + 8] == 0
                assert rejected[40 + 9] == 4, "forged PSK was not rejected"
                client.sendto(handshake(session_id, psk), (host, int(port)))
                response, _ = client.recvfrom(1600)
                assert len(response) == 226 and response[3] == 6
                assert response[40 + 8] == 1, "authenticated handshake rejected"
                client.settimeout(0.2)
                client.sendto(handshake(session_id + 1, psk), (host, int(port)))
                try:
                    client.recvfrom(1600)
                except socket.timeout:
                    pass
                else:
                    raise AssertionError("unassigned session received a response")
        finally:
            process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=5)
            assert process.returncode == 0, stderr
            assert "relay_shutting_down" in stdout
    print("verify_localhost_lab.py: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
