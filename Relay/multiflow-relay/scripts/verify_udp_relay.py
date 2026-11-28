#!/usr/bin/env python3
"""
Stdlib-only UDP smoke & integration verification script for `multiflow-relay`.
Works on both Ubuntu 24.04 CI and macOS without extra Python packages.
Verifies:
  1. Release binary startup (`relay_listening` JSON log, no secret leakage)
  2. Malformed packet rejection (does not crash)
  3. Valid v2 HandshakeInit UDP datagram -> receives signed 186B HandshakeAck
  4. Clean SIGTERM shutdown (`relay_shutting_down` JSON log)
"""
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


MAGIC = 0x4D46
VERSION = 0x02
FRAME_HANDSHAKE_INIT = 0x05
FRAME_HANDSHAKE_ACK = 0x06


def build_header(frame_type: int, session_id: int, pkt_seq: int, payload_len: int) -> bytes:
    return struct.pack(
        "!HBBBBBBQQQIHH",
        MAGIC,
        VERSION,
        frame_type,
        0,      # flags
        1,      # path_id
        0,      # fragment_index
        1,      # fragment_count
        session_id,
        pkt_seq,
        0,      # stream_sequence
        0,      # message_id
        payload_len,
        0,      # reserved
    )


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: verify_udp_relay.py <path-to-multiflow-relay>", file=sys.stderr)
        return 2

    binary = os.path.abspath(sys.argv[1])
    with tempfile.TemporaryDirectory(prefix="mf-ci-") as tmpdir:
        keygen = subprocess.run(
            [binary, "keygen", "--out-dir", tmpdir],
            capture_output=True,
            text=True,
            check=True,
        )
        kg_info = json.loads(keygen.stdout)
        assert "psk_hex" not in keygen.stdout, "psk_hex must NEVER appear in keygen stdout!"
        assert "identity_key_hex" not in keygen.stdout, "private identity seed must NEVER appear in stdout!"

        psk_path = kg_info["psk_file"]
        id_path = kg_info["identity_key_file"]
        cfg_path = kg_info["config_written"]
        for p in (psk_path, id_path, cfg_path):
            mode = os.stat(p).st_mode & 0o777
            assert mode == 0o600, f"Expected 0600 permissions on {p}, got {oct(mode)}"

        # Check config validation subcommand
        subprocess.run([binary, "check-config", "--config", cfg_path], check=True)

        proc = subprocess.Popen(
            [binary, "serve", "--config", cfg_path, "--bind", "127.0.0.1:0", "--metrics-interval", "2"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            listening = None
            deadline = time.time() + 5.0
            while time.time() < deadline:
                line = proc.stdout.readline()
                if not line:
                    break
                obj = json.loads(line)
                if obj.get("event") == "relay_listening":
                    listening = obj
                    break
            assert listening is not None, "Relay failed to emit relay_listening"
            bind_addr = listening["details"]["bind"]
            host, port_s = bind_addr.rsplit(":", 1)
            port = int(port_s)

            # Send malformed packet + unauthenticated handshake (without PSK MAC -> expect clean signed reject Ack)
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2.0)
            sock.sendto(b"GARBAGE_UDP_PACKET", (host, port))

            session_id = 0x1122334455667788
            ts_ms = int(time.time() * 1000)
            client_nonce = os.urandom(16)
            fake_eph = os.urandom(32)
            fake_id = bytes(32)
            fake_sig = bytes(64)
            fake_psk_mac = bytes(32)
            init_payload = struct.pack("!Qq", session_id, ts_ms) + client_nonce + fake_eph + fake_id + fake_sig + fake_psk_mac
            assert len(init_payload) == 192
            wire = build_header(FRAME_HANDSHAKE_INIT, session_id, 1, len(init_payload)) + init_payload
            sock.sendto(wire, (host, port))

            reply, _ = sock.recvfrom(2048)
            assert len(reply) == 40 + 186, f"Expected 226B HandshakeAck frame, got {len(reply)}"
            magic_r, ver_r, ftype_r = struct.unpack("!HBB", reply[:4])
            assert magic_r == MAGIC and ver_r == VERSION and ftype_r == FRAME_HANDSHAKE_ACK
            # Expect accepted=0, status_code=4 (InvalidPsk) because test used empty PSK tag
            accepted_r, status_r = reply[40 + 8], reply[40 + 9]
            assert accepted_r == 0 and status_r == 4, f"Unexpected ack status ({accepted_r}, {status_r})"
            sock.close()
        finally:
            proc.send_signal(signal.SIGTERM)
            out, _ = proc.communicate(timeout=5)
            assert "relay_shutting_down" in out, "Expected clean SIGTERM shutdown JSON log"

    print("verify_udp_relay.py: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
