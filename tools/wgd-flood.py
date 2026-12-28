#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""A handshake flood on the VPN service in QEMU, paced by the guest's own clock.

The guest (wgd with the feature flood-probe) sends a marker datagram every millisecond of its
clock and a line of sums every second. The flood peer (lib/wg/examples/flood.rs) paces its
datagrams by those markers, so the rates are rates of guest time whatever the speed of the host.
"""

import argparse
import base64
import queue
import re
import select
import socket
import struct
import subprocess
import sys
import threading
import time

SERVER = socket.inet_aton("10.0.2.15")
CLIENT = socket.inet_aton("198.51.100.1")
REMOTE = socket.inet_aton("203.0.113.1")
MARKER = socket.inet_aton("203.0.113.9")
GATEWAY = socket.inet_aton("10.0.2.2")
MAC = bytes.fromhex("525400123456")
ROUTER = bytes.fromhex("020000000002")


def checksum(data):
    data += bytes(len(data) % 2)
    total = sum(v for v, in struct.iter_unpack("!H", data))
    while total > 65535:
        total = (total >> 16) + (total & 65535)
    return total ^ 65535


def udp(src, sport, dport, body):
    segment = struct.pack("!HHHH", sport, dport, 8 + len(body), 0) + body
    ip = struct.pack("!BBHHHBBH4s4s", 69, 0, 20 + len(segment), 0, 0, 64, 17, 0, src, SERVER)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return MAC + ROUTER + b"\x08\x00" + ip + segment


def source(index):
    return bytes([198, 51, 100, 2 + index % 250])


def parse_report(line):
    fields = dict(f.split("=", 1) for f in line.split()[1:] if "=" in f)
    out = {"at": int(fields["at"]), "dmax": int(fields["dmax"]), "bins": {}}
    top, total, count = (int(v) for v in fields["bl"].split("/"))
    out["bl"] = (top, total, count)
    out["tx"] = tuple(int(v) for v in fields["tx"].split("/"))
    for name in "gurhfsta":
        out[name] = [dict(zip(("n", "ns", "max"), (int(v) for v in o.split("/"))))
                     for o in fields[name].split(",")]
    for item in fields.get("bins", "").split(","):
        if item:
            b, c = item.split(":")
            out["bins"][int(b)] = int(c)
    return out


def percentile(bins, per_mille):
    total = sum(bins.values())
    if not total:
        return None
    need, seen = max(1, -(-total * per_mille // 1000)), 0
    for b in sorted(bins):
        seen += bins[b]
        if seen >= need:
            return (b + 1) * 50_000
    return None


def summarize(args, reports, events):
    phases = {}
    for e in events:
        f = e.split()
        if f[1] == "start":
            phases.setdefault(int(f[2]), {})["start"] = int(f[3])
            phases[int(f[2])]["rates"] = " ".join(f[4:])
        elif f[1] == "end":
            p = phases.setdefault(int(f[2]), {})
            p["end"] = int(f[3])
            p["echo"] = dict(x.split("=") for x in f[4:])
        elif f[1] == "hs":
            phases.setdefault(int(f[2]), {})["hs"] = " ".join(f[3:])
    print(f"conditions: icount shift={args.shift}, one CPU, echo {args.echo}/s, sources {args.sources}")
    for i, p in sorted(phases.items()):
        if "end" not in p:
            continue
        mine = [r for r, prev in zip(reports, [0] + [r["at"] for r in reports])
                if prev >= p["start"] + 500_000_000 and r["at"] <= p["end"]]
        span = sum(r["at"] for r in mine[-1:]) - (mine[0]["at"] - 1_000_000_000) if mine else 0
        print(f"phase {i} rates(g:u:r:ms) {p.get('rates')}  lines {len(mine)}")
        for name, label in (("g", "garbage"), ("u", "unknown key"), ("r", "replay"), ("h", "honest hs"), ("f", "wrong MAC2"), ("s", "honest ip no MAC2"), ("t", "honest ip wrong MAC2"), ("a", "8 proven addrs")):
            for k, kind in enumerate(("dropped cheaply", "refused after the heavy work", "cookie reply", "response")):
                n = sum(r[name][k]["n"] for r in mine)
                if not n:
                    continue
                ns = sum(r[name][k]["ns"] for r in mine)
                top = max(r[name][k]["max"] for r in mine)
                print(f"  {label:12} {kind:30} frames {n:7} instr/frame mean {ns / n / 2 ** args.shift:9.0f}"
                      f" max {top / 2 ** args.shift:9.0f}")
        bins = {}
        for r in mine:
            for b, c in r["bins"].items():
                bins[b] = bins.get(b, 0) + c
        dmax = max((r["dmax"] for r in mine), default=0)
        if mine:
            blt = sum(r["bl"][1] for r in mine) / max(1, sum(r["bl"][2] for r in mine))
            print(f"  frames waiting in the ring when the loop takes one: max {max(r['bl'][0] for r in mine)}, mean {blt:.1f}")
        print("  age at processing of honest echo (guest ns, 50 us bins, one way): "
              f"p50 {percentile(bins, 500)} p99 {percentile(bins, 990)} p99.9 {percentile(bins, 999)} max {dmax}")
        print(f"  honest echo round trip: {p.get('echo')}")
        print(f"  honest new handshake: {p.get('hs')}")


def ring_verdict(args, reports):
    """The share of its frames the sending ring of wgd refused, over the whole run. The limit and
    the measured values it lies between are beside `wgd_burst` in xtask/src/net_probe.rs."""
    taken, refused, most = reports[-1]["tx"]
    offered = taken + refused
    share = 100 * refused / max(1, offered)
    text = f"the sending ring refused {refused} of {offered} frames ({share:.2f}%), highest fill {most}"
    if offered < 20_000:
        raise RuntimeError(f"wgd-burst: only {offered} frames reached the sending ring")
    failed = share > args.ring_loss
    if failed:
        text += f", more than {args.ring_loss:g}%"
    if args.verdict:
        with open(args.verdict, "w") as out:
            out.write(text + "\n")
    if failed:
        raise RuntimeError(f"wgd-burst: {text}")
    print(f"wgd-burst: {text}")


def feed(lines, pipe):
    while True:
        try:
            pipe.write(lines.get())
        except (BrokenPipeError, ValueError):
            return


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--peer", required=True)
    ap.add_argument("--phases", required=True)
    ap.add_argument("--echo", type=int, default=200)
    ap.add_argument("--sources", type=int, default=1)
    ap.add_argument("--size", type=int, default=44, help="bytes of the echo's inner packet, 44 to 1420")
    ap.add_argument("--shift", type=int, default=0)
    ap.add_argument("--burst", type=int, default=1, help="echoes the peer sends back to back")
    ap.add_argument("--ring-loss", type=float,
                    help="fail when wgd's sending ring refused more than this percent of its frames")
    ap.add_argument("--log", required=True)
    ap.add_argument("--verdict", help="a file for the line of the sending ring's verdict")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--limit", type=int, default=900)
    ap.add_argument("qemu", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    qemu = args.qemu[1:] if args.qemu[:1] == ["--"] else args.qemu
    link = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    link.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    link.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
    link.bind(("127.0.0.1", 0))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
        reserve.bind(("127.0.0.1", 0))
        guest = reserve.getsockname()
    link.connect(guest)
    command = ["qemu-system-aarch64", *qemu, "-smp", "1", "-icount", f"shift={args.shift},sleep=on",
               "-netdev", f"socket,id=n0,udp=127.0.0.1:{link.getsockname()[1]},localaddr=127.0.0.1:{guest[1]}",
               "-device", "virtio-net-device,netdev=n0,bus=virtio-mmio-bus.7,mac=52:54:00:12:34:56"]
    vm = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, bufsize=0)
    log = open(args.log, "wb", buffering=0)
    peer = None
    public = None
    gateway = False
    pending = b""
    peer_pending = b""
    reports, events, overruns = [], [], []
    seen = dict(cookie_out=0, response_out=0, marker=0, forward=0, back=0)
    done = False
    import collections
    kinds = collections.Counter()
    deadline = time.monotonic() + args.limit
    try:
        while time.monotonic() < deadline and vm.poll() is None and not done:
            if gateway and public and not peer:
                peer = subprocess.Popen([args.peer, base64.b64decode(public).hex(), args.phases,
                                         str(args.echo), str(args.sources), str(args.size), str(args.burst)],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
                # The peer writes a burst while it has lines to read: a thread of its own writes
                # them, so that neither side waits for the other.
                lines = queue.SimpleQueue()
                threading.Thread(target=feed, args=(lines, peer.stdin), daemon=True).start()
                tell = lines.put
            readers = [link, vm.stdout] + ([peer.stdout] if peer else [])
            for fd in select.select(readers, [], [], 1)[0]:
                if fd == vm.stdout:
                    chunk = fd.read(4096)
                    log.write(chunk)
                    pending += chunk
                    while b"\n" in pending:
                        message, pending = pending.split(b"\n", 1)
                        # A long line comes in pieces, each with a header (lib/console-line): a mark, three
                        # bytes of the line's number and one of the length. The headers go, so that the
                        # public key is whole.
                        message = re.sub(rb"[\x1c\x1e\x1f]...[\x40-\x7b]", b"", message)
                        text = message.decode(errors="replace").strip()
                        if args.verbose:
                            print(text, flush=True)
                        if text.startswith("wgd-cost:"):
                            print(text, flush=True)
                        if text.startswith("wgd-flood:"):
                            reports.append(parse_report(text))
                        elif "init: wgd budget" in text:
                            overruns.append((reports[-1]["at"] if reports else 0, text))
                        elif "public key" in text and "wgd: generation" in text:
                            public = text.split()[-1]
                        elif "wgd: stopped" in text or "panic" in text.lower():
                            raise RuntimeError(text)
                elif fd == link:
                    frame = link.recv(4096)
                    kinds[(frame[12:14].hex(), frame[23], frame[30:34].hex() if frame[12:14] == b"\x08\x00" else "")] += 1
                    if frame[12:14] == b"\x08\x06" and frame[38:42] == GATEWAY:
                        link.send(MAC + ROUTER + frame[12:20] + b"\0\2" + ROUTER + GATEWAY + MAC + SERVER)
                        gateway = True
                        continue
                    if frame[12:14] != b"\x08\x00" or frame[23] != 17 or not peer:
                        continue
                    ip = frame[14:14 + int.from_bytes(frame[16:18], "big")]
                    seg, dst = ip[20:], ip[16:20]
                    sport, dport = struct.unpack("!HH", seg[:4])
                    body = seg[8:]
                    if dst == MARKER and dport == 9999:
                        seen["marker"] += 1
                        tell(b"T %d\n" % struct.unpack("!Q", body[:8]))
                    elif sport == 51820 and dst[:3] == bytes([203, 0, 113]) and 100 <= dst[3] < 108:
                        tell(b"E %d " % (dst[3] - 100) + body.hex().encode() + b"\n")
                    elif sport == 51820 and dst == CLIENT:
                        seen["back"] += 1
                        tell(b"D " + body.hex().encode() + b"\n")
                    elif sport == 51820 and body[:1] == b"\x03":
                        seen["cookie_out"] += 1
                    elif sport == 51820 and body[:1] == b"\x02":
                        seen["response_out"] += 1
                    elif dst == REMOTE and dport == 9000:
                        seen["forward"] += 1
                        link.send(udp(REMOTE, 9000, sport, body[::-1]))
                else:
                    peer_pending += fd.read(65536)
                    while b"\n" in peer_pending:
                        line, peer_pending = peer_pending.split(b"\n", 1)
                        fields = line.decode().split()
                        if fields[0] == "H":
                            link.send(udp(CLIENT, 51820, 51820, bytes.fromhex(fields[1])))
                        elif fields[0] == "F":
                            kind = int(fields[1])
                            if kind >= 5:
                                link.send(udp(CLIENT, 40001 + kind, 51820, bytes.fromhex(fields[3])))
                            else:
                                link.send(udp(source(int(fields[2])), 40001 + kind if kind < 4 else 40005, 51820,
                                              bytes.fromhex(fields[3])))
                        elif fields[0] == "A":
                            link.send(udp(bytes([203, 0, 113, 100 + int(fields[1])]), 40008, 51820,
                                          bytes.fromhex(fields[2])))
                        elif fields[0] == "P":
                            print(line.decode(), flush=True)
                            events.append(line.decode())
                            done |= fields[1] == "done"
        if not done:
            raise RuntimeError(f"the run did not finish: {len(reports)} report lines, {seen}, frames {dict(kinds)}")
        print(f"link: cookie replies {seen['cookie_out']} responses {seen['response_out']} to others "
              f"markers {seen['marker']} forwarded {seen['forward']} back {seen['back']}")
        summarize(args, reports, events)
        if args.ring_loss is not None:
            ring_verdict(args, reports)
        print('overrun lines (guest ns of the last report line before, text):')
        for at, text in overruns:
            print(f'  {at} {text}')
    finally:
        vm.terminate()
        vm.wait(timeout=10)
        if peer:
            peer.kill()
        link.close()
        log.close()


if __name__ == "__main__":
    main()
