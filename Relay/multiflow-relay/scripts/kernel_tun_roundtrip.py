#!/usr/bin/env python3
"""Disposable namespace kernel TUN read/write probe; not the relay data plane."""

import fcntl
import os
import select
import socket
import struct
import subprocess
import sys

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
IFF_TUN_EXCL = 0x8000
NAME = "mf-kernel-probe"


def ip(*args):
    subprocess.run(["ip", *args], check=True)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    words = struct.unpack(f"!{len(data) // 2}H", data)
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def response(packet, family):
    answer = bytearray(packet)
    if family == socket.AF_INET:
        header_len = (answer[0] & 0x0F) * 4
        assert header_len == 20 and answer[9] == socket.IPPROTO_UDP
        answer[12:16], answer[16:20] = packet[16:20], packet[12:16]
        offset = header_len
        answer[10:12] = b"\0\0"
        answer[10:12] = struct.pack("!H", checksum(answer[:header_len]))
        answer[offset + 6 : offset + 8] = b"\0\0"  # IPv4 UDP checksum optional.
    else:
        assert answer[0] >> 4 == 6 and answer[6] == socket.IPPROTO_UDP
        answer[8:24], answer[24:40] = packet[24:40], packet[8:24]
        offset = 40
        answer[offset + 6 : offset + 8] = b"\0\0"
    answer[offset : offset + 2], answer[offset + 2 : offset + 4] = (
        packet[offset + 2 : offset + 4],
        packet[offset : offset + 2],
    )
    if family == socket.AF_INET6:
        udp = bytes(answer[offset:])
        pseudo = bytes(answer[8:24] + answer[24:40])
        pseudo += struct.pack("!I", len(udp)) + b"\0\0\0" + bytes([socket.IPPROTO_UDP])
        udp_checksum = checksum(pseudo + udp)
        answer[offset + 6 : offset + 8] = struct.pack("!H", udp_checksum or 0xFFFF)
    return bytes(answer)


def self_test():
    payload = b"probe"
    udp = struct.pack("!HHHH", 12345, 43991, 8 + len(payload), 0) + payload
    ipv4 = bytearray(20)
    ipv4[0] = 0x45
    ipv4[2:4] = struct.pack("!H", 20 + len(udp))
    ipv4[8:10] = bytes([64, socket.IPPROTO_UDP])
    ipv4[12:16] = socket.inet_aton("10.77.0.1")
    ipv4[16:20] = socket.inet_aton("10.77.0.2")
    answer4 = response(bytes(ipv4) + udp, socket.AF_INET)
    assert answer4[12:16] == ipv4[16:20]
    assert answer4[16:20] == ipv4[12:16]
    assert checksum(answer4[:20]) == 0
    assert struct.unpack("!HH", answer4[20:24]) == (43991, 12345)

    ipv6 = bytearray(40)
    ipv6[0] = 0x60
    ipv6[4:6] = struct.pack("!H", len(udp))
    ipv6[6] = socket.IPPROTO_UDP
    ipv6[8:24] = socket.inet_pton(socket.AF_INET6, "fd77::1")
    ipv6[24:40] = socket.inet_pton(socket.AF_INET6, "fd77::2")
    answer6 = response(bytes(ipv6) + udp, socket.AF_INET6)
    assert answer6[8:24] == ipv6[24:40]
    assert answer6[24:40] == ipv6[8:24]
    pseudo = answer6[8:40] + struct.pack("!I", len(udp))
    pseudo += b"\0\0\0" + bytes([socket.IPPROTO_UDP])
    assert checksum(pseudo + answer6[40:]) == 0
    assert struct.unpack("!HH", answer6[40:44]) == (43991, 12345)
    print("kernel TUN packet construction self-test: PASS")


def roundtrip(tun, family, source, target):
    with socket.socket(family, socket.SOCK_DGRAM) as client:
        client.settimeout(2)
        client.bind((source, 0))
        payload = b"multiflow-kernel-tun-probe"
        client.sendto(payload, (target, 43991))
        readable, _, _ = select.select([tun], [], [], 2)
        assert readable, "kernel did not send packet to TUN"
        packet = os.read(tun, 1281)
        assert 0 < len(packet) <= 1280
        assert packet[0] >> 4 == (4 if family == socket.AF_INET else 6)
        assert packet.endswith(payload)
        assert os.write(tun, response(packet, family)) == len(packet)
        received, peer = client.recvfrom(1280)
        assert received == payload and peer[0] == target


def main():
    tun = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    try:
        request = struct.pack("16sH", NAME.encode(), IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL)
        fcntl.ioctl(tun, TUNSETIFF, request)
        ip("link", "set", "dev", NAME, "mtu", "1280")
        ip("addr", "add", "10.77.0.1/32", "dev", NAME)
        ip("-6", "addr", "add", "fd77::1/128", "dev", NAME, "nodad")
        ip("link", "set", "dev", NAME, "up")
        ip("route", "add", "10.77.0.2/32", "dev", NAME)
        ip("-6", "route", "add", "fd77::2/128", "dev", NAME)
        roundtrip(tun, socket.AF_INET, "10.77.0.1", "10.77.0.2")
        roundtrip(tun, socket.AF_INET6, "fd77::1", "fd77::2")
        print("kernel TUN IPv4/IPv6 read/write: PASS")
    finally:
        os.close(tun)


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    elif not sys.argv[1:]:
        main()
    else:
        raise SystemExit("usage: kernel_tun_roundtrip.py [--self-test]")
