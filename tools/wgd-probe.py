#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Isolated Ethernet link between QEMU and a Linux WireGuard peer."""

import base64
import ipaddress
import os
import re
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


def linux(public):
    """Exchange only encrypted UDP payloads with the outside via pipes."""
    def run(*args, data=None):
        subprocess.run(args, input=data, check=True)

    relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    relay.bind(("127.0.0.1", 51821))
    run("ip", "link", "set", "lo", "up")
    run("ip", "link", "add", "wg0", "type", "wireguard")
    run("ip", "address", "add", "192.0.2.1/32", "dev", "wg0")
    run("wg", "set", "wg0", "private-key", "/dev/stdin", "listen-port", "51820",
        "peer", public,
        "allowed-ips", "203.0.113.1/32", "endpoint", "127.0.0.1:51821",
        data=base64.b64encode(bytes([1])*32)+b"\n")
    run("ip", "link", "set", "wg0", "up")
    run("ip", "route", "add", "203.0.113.1/32", "dev", "wg0")
    app = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    app.connect(("203.0.113.1", 9000))
    challenge = os.urandom(32)
    app.send(challenge)
    ping = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    ping.connect(("203.0.113.1", 0))
    request = struct.pack("!HHHH", 0x800, 0, 1234, 42) + challenge
    ping.send(request[:2] + struct.pack("!H", checksum(request)) + request[4:])
    stream = None
    sent = False
    received = bytearray()
    while app or ping:
        readers = [relay, sys.stdin] + [s for s in (app, ping) if s]
        for ready in select.select(readers, [], [], 20)[0]:
            if ready == ping:
                reply = ping.recv(256)[20:]
                if reply[:2] != b"\0\0" or checksum(reply) or reply[4:] != request[4:]:
                    raise RuntimeError("incorrect restored echo reply")
                ping.close()
                ping = None
                continue
            if ready == app:
                if stream is not None:
                    data = stream.recv(256)
                    if not data:
                        raise RuntimeError("premature TCP EOF")
                    received.extend(data)
                    if received == challenge[::-1]:
                        app.close()
                        app = None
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
    print("ok", flush=True)


def checksum(data):
    data += bytes(len(data) % 2)
    total = sum(v for v, in struct.iter_unpack("!H", data))
    while total > 65535:
        total = (total >> 16) + (total & 65535)
    return total ^ 65535


def trace_inner(ip, generation, direction):
    proto = ip[9]
    body = ip[20:]
    detail = ""
    if proto == 1 and len(body) >= 8:
        kind, code, _, ident, seq = struct.unpack_from("!BBHHH", body)
        detail = f"icmp={kind}/{code} id={ident} seq={seq}"
        if kind in (3, 11, 12) and len(body) >= 36:
            quoted = body[8:]
            detail += (f" quoted={ipaddress.ip_address(quoted[12:16])}"
                       f"->{ipaddress.ip_address(quoted[16:20])} proto={quoted[9]}")
            if quoted[9] == 17:
                detail += " ports=%d->%d" % struct.unpack_from("!HH", quoted, 20)
    elif proto in (6, 17) and len(body) >= 4:
        detail = "ports=%d->%d" % struct.unpack_from("!HH", body)
        if proto == 6 and len(body) >= 8:
            detail += f" seq={int.from_bytes(body[4:8], 'big')}"
    print(f"inner t={time.monotonic_ns()} generation={generation} {direction} "
          f"{ipaddress.ip_address(ip[12:16])}->{ipaddress.ip_address(ip[16:20])} "
          f"ip_id={int.from_bytes(ip[4:6], 'big')} proto={proto} len={len(ip)} {detail}",
          flush=True)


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
    restart = sys.argv[1:2] == ["restart"]
    # With WGD_PEER the peer is that user-space program (lib/wg's example `peer`), which needs
    # neither Docker nor privilege. Without it the peer is a Linux interface in a container.
    user = os.environ.get("WGD_PEER")
    timing = os.environ.get("WGD_PORT_PROBE")
    if timing is not None and (not user or not restart or timing not in ("early", "kill", "key", "ready")):
        raise ValueError("WGD_PORT_PROBE=early|kill|key|ready requires net-wgd")
    kind = "user-space peer" if user else "Linux"
    image = None if user else subprocess.check_output(["docker", "build", "-q", "-"], input=(
        b"FROM alpine:3.22\nRUN apk add --no-cache wireguard-tools iproute2 python3\n"
    )).decode().strip()
    link = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    link.bind(("127.0.0.1", 0))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
        reserve.bind(("127.0.0.1", 0))
        guest = reserve.getsockname()
    link.connect(guest)
    command = ["qemu-system-aarch64", *sys.argv[2 if restart else 1:], "-smp", "2", "-netdev",
               f"socket,id=n0,udp=127.0.0.1:{link.getsockname()[1]},localaddr=127.0.0.1:{guest[1]}",
               "-device", "virtio-net-device,netdev=n0,bus=virtio-mmio-bus.7,mac=52:54:00:12:34:56"]
    vm = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, bufsize=0)
    peer = None
    public = None if restart else "zo060cy2M+x7cMF4FKXHbs0CloUFDTRHRboFhw5YfVk="
    retained = completed = announced = refused = closed = 0
    initiated = answered = 0
    prepared = first = None
    killed = gateway = ready_sent = False
    pending = b""
    def send_initiation(packet, event, observed):
        nonlocal initiated
        if len(packet) != 148 or packet[:4] != b"\1\0\0\0":
            raise RuntimeError("expected initiation")
        link.send(udp(CLIENT, 51820, 51820, packet))
        initiated += 1
        print(f"initiation {event} delay_ns={time.monotonic_ns()-observed}", flush=True)

    try:
        deadline = time.monotonic() + 60
        echoed = False
        while time.monotonic() < deadline and vm.poll() is None:
            # The Ethernet socket can become readable before the UART pipe.
            if gateway and public and not peer and (not restart or announced == completed + 1):
                print(f"{kind}: configuring peer for generation {completed + 1}", flush=True)
                command = [user, base64.b64decode(public).hex()] if user else [
                    "docker", "run", "--rm", "-i", "--network", "none",
                    "--cap-add", "NET_ADMIN", "-v", f"{os.path.abspath(__file__)}:/probe.py:ro",
                    image, "python3", "/probe.py", "peer", public]
                peer = subprocess.Popen(command, stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, bufsize=0)
            for fd in select.select([link, vm.stdout] + ([peer.stdout] if peer else []), [], [], 1)[0]:
                if fd == vm.stdout:
                    chunk = fd.read(4096)
                    sys.stdout.buffer.write(chunk)
                    sys.stdout.buffer.flush()
                    pending += chunk
                    while b"\n" in pending:
                        message, pending = pending.split(b"\n", 1)
                        observed = time.monotonic_ns()
                        if timing and message.startswith(b"wgd: prepare "):
                            prepared = message.split()[-1].decode()
                            args = [user, base64.b64decode(prepared, validate=True).hex()]
                            if timing == "kill":
                                # The peer exits 1 on EOF before a handshake.
                                start = subprocess.run(args, input=b"", stdout=subprocess.PIPE)
                                if start.returncode != 1:
                                    raise RuntimeError("unexpected preparation exit")
                                first = bytes.fromhex(start.stdout.decode())
                            else:
                                peer = subprocess.Popen(args, stdin=subprocess.PIPE,
                                                        stdout=subprocess.PIPE, bufsize=0)
                                first = bytes.fromhex(peer.stdout.readline().decode())
                                if timing == "early":
                                    send_initiation(first, timing, observed)
                        if timing == "ready" and not ready_sent and message.rstrip().endswith(b"wgd: ready"):
                            # The first handshake goes out with the ready line, whatever the
                            # load: the answer to JOIN says the membership is in force.
                            ready_sent = True
                            send_initiation(first, timing, observed)
                        if timing == "kill" and b"init: wgd ended: killed" in message:
                            send_initiation(first, timing, observed)
                        retained += int(b"init: retained public VPN snapshot" in message)
                        killed |= b"init: wgd ended: killed" in message
                        refused += int(b"wgd: snapshot write refused" in message)
                        closed += int(b"wgd: session probe closed " in message)
                        if b"wgd: session probe left open" in message:
                            raise RuntimeError("the session of the tunnel service uses a method outside its list")
                        if b"wgd: stopped at writable snapshot" in message:
                            raise RuntimeError("the snapshot of the tunnel can be written")
                        if b"probe survived kill" in message or b"stopped at probe kill" in message:
                            raise RuntimeError("process kill failed")
                        match = re.search(rb"wgd: g([1-9][0-9]{0,9}) ([A-Za-z0-9+/]{43}=)\r?$", message)
                        if match and restart:
                            new = match[2].decode()
                            announced = int(match[1])
                            if announced != completed + 1 or retained != 1:
                                raise RuntimeError("wrong generation or snapshot")
                            if public is not None and new != public:
                                raise RuntimeError("the key of the tunnel changed after a restart of the service")
                            public = new
                            if timing and announced == 1:
                                if prepared != public:
                                    raise RuntimeError("prepared for a different generation")
                                if timing == "key":
                                    send_initiation(first, timing, observed)
                    continue
                if fd != link:
                    line = fd.readline().strip()
                    if line == b"ok" and echoed:
                        print(f"wgd: {kind} received translated {'UDP and ICMP echo' if user else 'UDP, TCP and ICMP echo'} replies", flush=True)
                        completed += 1
                        if not restart or completed == 2:
                            if restart and (not killed or retained != 1 or refused != 2 or closed != 2):
                                raise RuntimeError(f"missing kill, retained snapshot, refused write or closed session: {killed=} {retained=} {refused=} {closed=}")
                            if restart:
                                print("wgd: two generations, one key, one snapshot, write refused twice", flush=True)
                            return
                        try:
                            peer.stdin.close()
                        except BrokenPipeError:
                            pass
                        peer.wait(timeout=10)
                        peer = None
                        echoed = gateway = False
                        continue
                    if not line:
                        raise RuntimeError("Linux peer ended")
                    packet = bytes.fromhex(line.decode())
                    initiated += int(packet[0] == 1)
                    link.send(udp(CLIENT, 51820, 51820, packet))
                    continue
                frame = link.recv(4096)
                if frame[12:14] == b"\x08\x06" and frame[38:42] == GATEWAY:
                    link.send(MAC + ROUTER + frame[12:20] + b"\0\2" + ROUTER + GATEWAY + MAC + SERVER)
                    gateway = True
                    continue
                if frame[12:14] != b"\x08\x00" or frame[23] not in (1, 6, 17):
                    continue
                ip = frame[14:14+int.from_bytes(frame[16:18], "big")]
                segment = ip[20:]
                if ip[9] != 17 or ip[16:20] != CLIENT:
                    trace_inner(ip, announced, "out")
                pseudo = b"" if ip[9] == 1 else ip[12:20] + struct.pack("!HH", ip[9], len(segment))
                if ip[12:16] != SERVER or checksum(ip[:20]) or checksum(pseudo + segment):
                    raise RuntimeError("invalid translated IPv4 or transport checksum")
                if ip[9] == 1:
                    if segment[0] == 3:
                        raise RuntimeError(f"port unreachable after ready: ICMP {segment[0]}/{segment[1]} to {ipaddress.ip_address(ip[16:20])}")
                    if (ip[16:20] != REMOTE or segment[:2] != b"\x08\0"
                            or int.from_bytes(segment[4:6], "big") < 49152):
                        raise RuntimeError("unexpected echo request")
                    reply = bytes(4) + segment[4:]
                    frame = ipv4(REMOTE, 1, bytes(2) + struct.pack("!H", checksum(reply)) + reply[4:])
                    trace_inner(frame[14:], announced, "in")
                    link.send(frame)
                    continue
                sport, dport = struct.unpack("!HH", segment[:4])
                if ip[9] == 6 and ip[16:20] == REMOTE and dport == 9001 and sport >= 49152:
                    reply = tcp_reply(segment)
                    if reply:
                        trace_inner(reply[14:], announced, "in")
                        link.send(reply)
                elif ip[16:20] == CLIENT and sport == dport == 51820:
                    if timing:
                        print(f"responder t={time.monotonic_ns()} type={segment[8]}", flush=True)
                    answered += int(segment[8] == 2)
                    if segment[8] not in (2, 3, 4):
                        raise RuntimeError("unexpected responder output")
                    if peer:
                        try:
                            peer.stdin.write(segment[8:].hex().encode()+b"\n")
                            peer.stdin.flush()
                        except BrokenPipeError:
                            pass  # the user-space peer ends once it has its replies
                elif ip[16:20] == REMOTE and dport == 9000 and sport >= 49152:
                    frame = udp(REMOTE, 9000, sport, segment[8:][::-1])
                    trace_inner(frame[14:], announced, "in")
                    link.send(frame)
                    echoed = True
                else:
                    raise RuntimeError(f"unexpected destination {ipaddress.ip_address(ip[16:20])}")
        raise RuntimeError(f"VPN exchange incomplete: {completed=} {announced=} {initiated=} {answered=} {echoed=}")
    finally:
        vm.terminate()
        vm.wait(timeout=10)
        if peer:
            try:
                peer.stdin.close()
            except BrokenPipeError:
                pass
            peer.wait(timeout=10)
        link.close()


if __name__ == "__main__":
    if sys.argv[1:2] == ["peer"]:
        linux(sys.argv[2])
    else:
        probe()
