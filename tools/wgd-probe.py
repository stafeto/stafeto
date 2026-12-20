#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Isolated Ethernet link between QEMU and a Linux WireGuard peer."""

import base64
import ipaddress
import os
import select
import socket
import struct
import subprocess
import sys
import time

SERVER = socket.inet_aton("10.0.2.15")
GATEWAY = socket.inet_aton("10.0.2.2")
REMOTE = socket.inet_aton("203.0.113.1")
CLIENT = socket.inet_aton("198.51.100.1")
MAC = bytes.fromhex("525400123456")
ROUTER = bytes.fromhex("020000000002")


def linux():
    """Exchange only encrypted UDP payloads with the outside via pipes."""
    def run(*args, data=None):
        subprocess.run(args, input=data, check=True)

    relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    relay.bind(("127.0.0.1", 51821))
    run("ip", "link", "set", "lo", "up")
    run("ip", "link", "add", "wg0", "type", "wireguard")
    run("ip", "address", "add", "192.0.2.1/32", "dev", "wg0")
    run("wg", "set", "wg0", "private-key", "/dev/stdin", "listen-port", "51820",
        "peer", "zo060cy2M+x7cMF4FKXHbs0CloUFDTRHRboFhw5YfVk=",
        "allowed-ips", "203.0.113.1/32", "endpoint", "127.0.0.1:51821",
        data=base64.b64encode(bytes([1])*32)+b"\n")
    run("ip", "link", "set", "wg0", "up")
    run("ip", "route", "add", "203.0.113.1/32", "dev", "wg0")
    app = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    app.connect(("203.0.113.1", 9000))
    challenge = os.urandom(32)
    app.send(challenge)
    stream = None
    sent = False
    received = bytearray()
    while True:
        for ready in select.select([app, relay, sys.stdin], [], [], 20)[0]:
            if ready == app:
                if stream is not None:
                    data = stream.recv(256)
                    if not data:
                        raise RuntimeError("premature TCP EOF")
                    received.extend(data)
                    if received == challenge[::-1]:
                        print("ok", flush=True)
                        return
                    continue
                if app.recv(256) != challenge[::-1]:
                    raise RuntimeError("incorrect echoed bytes")
                app.close()
                stream = socket.socket()
                stream.setblocking(False)
                stream.connect_ex(("203.0.113.1", 9001))
                app = stream
                continue
            if ready == relay:
                print(relay.recv(2048).hex(), flush=True)
            else:
                line = sys.stdin.readline()
                if not line:
                    return
                relay.sendto(bytes.fromhex(line), ("127.0.0.1", 51820))
                if stream and not sent and select.select([], [stream], [], 0.05)[1]:
                    stream.sendall(challenge)
                    sent = True


def checksum(data):
    data += bytes(len(data) % 2)
    total = sum(v for v, in struct.iter_unpack("!H", data))
    while total > 65535:
        total = (total >> 16) + (total & 65535)
    return total ^ 65535


def ipv4(src, proto, segment):
    ip = struct.pack("!BBHHHBBH4s4s", 69, 0, 20 + len(segment), 0, 0,
                     64, proto, 0, src, SERVER)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return MAC + ROUTER + b"\x08\x00" + ip + segment


def udp(src, port, to, body):
    return ipv4(src, 17, struct.pack("!HHHH", port, to, 8 + len(body), 0) + body)


def tcp_reply(segment):
    port, _, seq, ack = struct.unpack("!HHII", segment[:12])
    hlen = (segment[12] >> 4) * 4
    data = segment[hlen:]
    if segment[13] & 2:
        if segment[20:24] != struct.pack("!BBH", 2, 4, 1380):
            raise RuntimeError("unexpected TCP MSS")
        flags, ack, advance = 0x12, 12345, 1
    elif data:
        flags, advance = 0x18, len(data)
    else:
        return None
    response = struct.pack("!HHIIBBHHH", 9001, port, ack, (seq+advance) % 2**32,
                           80, flags, 8192, 0, 0) + data[::-1]
    check = checksum(REMOTE + SERVER + struct.pack("!HH", 6, len(response)) + response)
    return ipv4(REMOTE, 6, response[:16] + struct.pack("!H", check) + response[18:])


def probe():
    image = subprocess.check_output(["docker", "build", "-q", "-"], input=(
        b"FROM alpine:3.22\nRUN apk add --no-cache wireguard-tools iproute2 python3\n"
    )).decode().strip()
    link = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    link.bind(("127.0.0.1", 0))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
        reserve.bind(("127.0.0.1", 0))
        guest = reserve.getsockname()
    link.connect(guest)
    command = ["qemu-system-aarch64", *sys.argv[1:], "-smp", "2", "-netdev",
               f"socket,id=n0,udp=127.0.0.1:{link.getsockname()[1]},localaddr=127.0.0.1:{guest[1]}",
               "-device", "virtio-net-device,netdev=n0,bus=virtio-mmio-bus.7,mac=52:54:00:12:34:56"]
    vm = subprocess.Popen(command, stdin=subprocess.DEVNULL)
    peer = None
    try:
        deadline = time.monotonic() + 60
        echoed = False
        while time.monotonic() < deadline and vm.poll() is None:
            for fd in select.select([link] + ([peer.stdout] if peer else []), [], [], 1)[0]:
                if fd != link:
                    line = fd.readline().strip()
                    if line == b"ok" and echoed:
                        print("wgd: Linux received the translated UDP and TCP replies")
                        return
                    if not line:
                        raise RuntimeError("Linux peer ended")
                    link.send(udp(CLIENT, 51820, 51820, bytes.fromhex(line.decode())))
                    continue
                frame = link.recv(4096)
                if frame[12:14] == b"\x08\x06" and frame[38:42] == GATEWAY:
                    link.send(MAC + ROUTER + frame[12:20] + b"\0\2" + ROUTER + GATEWAY + MAC + SERVER)
                    if peer is None:
                        peer = subprocess.Popen(["docker", "run", "--rm", "-i", "--network", "none",
                            "--cap-add", "NET_ADMIN", "-v", f"{os.path.abspath(__file__)}:/probe.py:ro",
                            image, "python3", "/probe.py", "peer"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
                    continue
                if frame[12:14] != b"\x08\x00" or frame[23] not in (6, 17):
                    continue
                ip = frame[14:14+int.from_bytes(frame[16:18], "big")]
                segment = ip[20:]
                if ip[12:16] != SERVER or checksum(ip[:20]) or checksum(
                    ip[12:20] + struct.pack("!HH", ip[9], len(segment)) + segment
                ):
                    raise RuntimeError("invalid translated IPv4 or transport checksum")
                sport, dport = struct.unpack("!HH", segment[:4])
                if ip[9] == 6 and ip[16:20] == REMOTE and dport == 9001 and sport >= 49152:
                    reply = tcp_reply(segment)
                    if reply:
                        link.send(reply)
                elif ip[16:20] == CLIENT and sport == dport == 51820:
                    if segment[8] not in (2, 3, 4):
                        raise RuntimeError("unexpected responder output")
                    peer.stdin.write(segment[8:].hex().encode()+b"\n")
                    peer.stdin.flush()
                elif ip[16:20] == REMOTE and dport == 9000 and sport >= 49152:
                    link.send(udp(REMOTE, 9000, sport, segment[8:][::-1]))
                    echoed = True
                else:
                    raise RuntimeError(f"unexpected destination {ipaddress.ip_address(ip[16:20])}")
        raise RuntimeError("VPN exchange incomplete")
    finally:
        vm.terminate()
        vm.wait(timeout=10)
        if peer:
            peer.stdin.close()
            peer.wait(timeout=10)
        link.close()


if __name__ == "__main__":
    if sys.argv[1:] == ["peer"]:
        linux()
    else:
        probe()
