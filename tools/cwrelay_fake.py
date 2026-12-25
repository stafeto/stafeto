# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""The world outside the guest of `cargo xtask net-cwrelay`: a fake of the instance metadata
service (plain HTTP) and a fake of the three CloudWatch endpoints (HTTPS with a certificate the
probe CA signed), both on loopback. QEMU's `guestfwd` hands each connection of the guest to
`bridge PORT`, which copies it to the fake.

    cwrelay_fake.py serve DIR CA_DIR   run the fakes; DIR holds their settings and their log
    cwrelay_fake.py bridge PORT        one connection of the guest on stdin and stdout

Settings, one file each in DIR, read at every request:
  user-data   the user data of the instance (the file is missing: 404)
  norole      when the file exists the instance has no role (404 on the role path)
  endpoint    `ok` (default), `down` (the connection is closed at once) or `deny` (403)

The metadata fake also serves GET /latest/blob (BLOB zero bytes) and takes POST /latest/sink,
for the check of the network bytes.

DIR/log has one line per request, `kind key=value ...`, the guest's requests only. The endpoints
check the signature of each request with the secret of the fake (services/cwrelay/test.py
`signature`) and that a changed body fails it; the line says `sig=ok` or `sig=BAD`. The bodies
of the requests are kept as DIR/bodies/N.bin."""

import importlib.util
import json
import os
from pathlib import Path
import select
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import http.server

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("cwrelay_unit", ROOT / "services/cwrelay/test.py")
unit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(unit)

LOCK = threading.Lock()
DIR = Path(".")
BATCH = b"\x0a\x12relay-probe-span-1"


def setting(name, default=None, binary=False):
    try:
        return (DIR / name).read_bytes() if binary else (DIR / name).read_text()
    except OSError:
        return default


def log(line):
    with LOCK:
        with open(DIR / "log", "a") as out:
            out.write(line + "\n")


def keep(body):
    with LOCK:
        folder = DIR / "bodies"
        folder.mkdir(exist_ok=True)
        number = len(list(folder.iterdir())) + 1
        (folder / f"{number}.bin").write_bytes(body)
        return number


# The size of the file the guest downloads and uploads for the check of the network bytes.
BLOB = 2 * 1024 * 1024


def fields(data):
    """The fields of a protobuf message: (number, int or bytes). Fixed64 comes as int."""
    at = 0

    def varint():
        nonlocal at
        value = shift = 0
        while True:
            byte = data[at]
            at += 1
            value |= (byte & 127) << shift
            shift += 7
            if byte < 128:
                return value

    while at < len(data):
        tag = varint()
        wire = tag & 7
        if wire == 0:
            yield tag >> 3, varint()
        elif wire == 1:
            yield tag >> 3, int.from_bytes(data[at:at + 8], "little")
            at += 8
        elif wire == 2:
            size = varint()
            yield tag >> 3, data[at:at + size]
            at += size
        else:
            raise ValueError(f"wire type {wire}")


def all_of(data, number):
    return [v for n, v in fields(data) if n == number]


def one(data, number, default=None):
    return next(iter(all_of(data, number)), default)


def label(pair):
    value = one(pair, 2)
    text = one(value, 1)
    return f"{one(pair, 1).decode()}={text.decode() if text is not None else one(value, 3)}"


def decode(body):
    """An ExportMetricsServiceRequest: the labels of its resource and, for each data point,
    (name{labels}, unit, kind, start, time, value)."""
    rm = one(body, 1)
    resource = [label(p) for p in all_of(one(rm, 1), 1)]
    points = []
    for metric in all_of(one(rm, 2), 2):
        name, unit = one(metric, 1).decode(), one(metric, 3, b"").decode() or "-"
        gauge, total = one(metric, 5), one(metric, 7)
        if gauge is not None:
            kind, data = "gauge", gauge
        else:
            kind, data = ("counter" if one(total, 3) == 1 else "sum"), total
            assert one(total, 2) == 2, f"{name} is not cumulative"
        for point in all_of(data, 1):
            bits = one(point, 4)
            value = struct.unpack("<d", bits.to_bytes(8, "little"))[0] if bits is not None else one(point, 6)
            key = name + "{" + ",".join(label(p) for p in all_of(point, 7)) + "}"
            points.append((key, unit, kind, one(point, 2, 0), one(point, 3), value))
    return resource, points


def partial_success(rejected, message):
    """An ExportMetricsServiceResponse with `partial_success` (1): rejected_data_points (1) and
    error_message (2)."""
    def varint(n):
        out = bytearray()
        while n >= 128:
            out.append(n & 127 | 128)
            n >>= 7
        return bytes(out) + bytes([n])
    inside = b"\x08" + varint(rejected) + b"\x12" + varint(len(message)) + message.encode()
    return b"\x0a" + varint(len(inside)) + inside


# This copies an observation on an instance (#1274): CloudWatch answered partial success to each
# report with a cumulative sum that is not monotonic, and no series of those metrics appeared.
# Its reason was not read, so the text here is made up; the ids in it show that the program
# strikes them out.
REASON = ("data points of a non-monotonic cumulative sum are not accepted "
          "(instance i-0123456789abcdef0, account 123456789012)")


def metrics_report(data):
    """The report of one metrics request in DIR/series: a line `report TIME BYTES`, a line
    `resource LABELS` and one line a data point taken, tab separated. The words of the log line
    and the number of data points rejected."""
    try:
        resource, points = decode(data)
        rejected = sum(1 for p in points if p[2] == "sum")
        points = [p for p in points if p[2] != "sum"]
        by = {p[0]: p for p in points}
        lost = by["cwrelay.console_lost{}"][5]
        time_ns = points[0][4]
        with LOCK:
            with open(DIR / "series", "a") as out:
                out.write(f"report\t{time_ns}\t{len(data)}\n")
                out.write("resource\t" + "\t".join(resource) + "\n")
                for key, unit, kind, start, _, value in points:
                    out.write(f"{key}\t{unit}\t{kind}\t{start}\t{value}\n")
        ok = "cwrelay.sent{}" in by and any(r.startswith("service.instance.id=") for r in resource)
        return f" metrics={'ok' if ok else 'BAD'} lost={lost} rejected={rejected} ", rejected
    except (KeyError, ValueError, TypeError, IndexError, AssertionError, AttributeError) as e:
        return f" metrics=BAD ({type(e).__name__} {e}) lost=None ", 0


class Base(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body=b"", extra=()):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)


def slow():
    """The fake answers late while the file `imds-hold` exists (at most 150 s): a slow start of the
    network. The guest's client gives up after a second and asks again."""
    for _ in range(300):
        if not (DIR / "imds-hold").exists():
            return
        time.sleep(0.5)


class Metadata(Base):
    def do_PUT(self):
        slow()
        if self.path != "/latest/api/token":
            log(f"imds PUT {self.path} -> 404")
            return self.reply(404)
        ttl = self.headers.get("X-aws-ec2-metadata-token-ttl-seconds")
        log(f"imds PUT {self.path} ttl={ttl} -> 200")
        self.reply(200, unit.META.encode(), [("X-aws-ec2-metadata-token-ttl-seconds", ttl or "0")])

    def do_GET(self):
        slow()
        if self.path == "/latest/blob":
            log(f"blob GET {BLOB} -> 200")
            return self.reply(200, bytes(BLOB))
        if self.headers.get("X-aws-ec2-metadata-token") != unit.META:
            log(f"imds GET {self.path} token=none -> 401")
            return self.reply(401)
        name = self.path.removeprefix("/latest/")
        doc = dict(Code="Success", AccessKeyId=unit.ID, SecretAccessKey=unit.SECRET, Token=unit.TOKEN,
                   Expiration=time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                           time.gmtime(time.time() + 3600)))
        values = {"meta-data/placement/region": unit.REGION, "meta-data/instance-id": unit.INSTANCE,
                  "meta-data/iam/security-credentials/": "example",
                  "meta-data/iam/security-credentials/example": json.dumps(doc)}
        if name == "user-data":
            body = setting("user-data", None, binary=True)
            code = 404 if body is None else 200
            log(f"imds GET {self.path} -> {code}")
            return self.reply(code, body or b"")
        if name.startswith("meta-data/iam/") and (DIR / "norole").exists():
            log(f"imds GET {self.path} -> 404 (no role)")
            return self.reply(404)
        if name in values:
            log(f"imds GET {self.path} -> 200")
            return self.reply(200, values[name].encode())
        log(f"imds GET {self.path} -> 404")
        self.reply(404)


    def do_POST(self):
        left = length = int(self.headers["Content-Length"])
        while left:
            got = len(self.rfile.read(min(left, 65536)))
            if not got:
                break
            left -= got
        log(f"blob POST {length - left} -> 200")
        self.reply(200)


class Endpoints(Base):
    def setup(self):
        try:
            self.request.do_handshake()
        except (ssl.SSLError, OSError) as e:
            log(f"tls handshake failed: {type(e).__name__}")
            raise
        super().setup()

    def do_POST(self):
        host = self.headers["Host"]
        service = host.split(".")[0]
        length = int(self.headers["Content-Length"])
        data = self.rfile.read(length)
        sig = "ok" if (host == f"{service}.{unit.REGION}.amazonaws.com"
                       and unit.signature(self.headers, self.path, data, service)
                       and not unit.signature(self.headers, self.path, data + b"x", service)) else "BAD"
        mode = (setting("endpoint", "ok")).strip()
        extra = ""
        rejected = 0
        if service == "logs":
            target = self.headers["X-Amz-Target"]
            doc = json.loads(data)
            events = [e["message"] for e in doc.get("logEvents", [])]
            with LOCK:
                with open(DIR / "events", "a") as out:
                    for e in events:
                        out.write(e.rstrip("\r\n").replace("\n", " ") + "\n")
            extra = (f" target={target} group={doc['logGroupName']} stream={doc['logStreamName']}"
                     f" events={json.dumps(events)}")
        elif service == "monitoring":
            extra, rejected = metrics_report(data)
        else:
            extra = (f" group={self.headers.get('x-aws-log-group')} stream={self.headers.get('x-aws-log-stream')}"
                     f" body={'match' if data == BATCH else 'traced' if b'cwrelay-t' in data else 'BAD'}")
        number = keep(data)
        code = 403 if mode == "deny" else 200
        log(f"tls service={service} path={self.path} bytes={length} sig={sig} body#{number}{extra} -> {code}")
        if service == "logs":
            self.reply(code, b"{}")
        elif service == "monitoring":
            self.reply(code, partial_success(rejected, REASON) if rejected and code == 200 else b"")
        else:
            self.reply(code, b"")


class Tls(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def get_request(self):
        sock, address = self.socket.accept()
        if setting("endpoint", "ok").strip() == "down":
            sock.close()
            raise OSError("down")
        return self.context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), address

    def handle_error(self, request, client_address):
        pass


def make_certificate(ca_dir, work):
    names = [f"DNS:{s}.{unit.REGION}.amazonaws.com" for s in ("logs", "monitoring", "xray")]
    (work / "aws.cnf").write_text(
        "[req]\ndistinguished_name = dn\n[dn]\n[aws]\nbasicConstraints = critical,CA:FALSE\n"
        "keyUsage = critical,digitalSignature\nextendedKeyUsage = serverAuth\n"
        f"subjectKeyIdentifier = hash\nsubjectAltName = {','.join(names)}\n")
    run = lambda *a: subprocess.run(["openssl", *a], cwd=work, check=True, capture_output=True)
    run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "aws.key")
    run("req", "-new", "-key", "aws.key", "-subj", "/CN=cwrelay-test", "-config", "aws.cnf", "-out", "aws.csr")
    run("x509", "-req", "-sha256", "-days", "30", "-in", "aws.csr", "-CA", str(ca_dir / "ca.crt"),
        "-CAkey", str(ca_dir / "ca.key"), "-set_serial", "77", "-extfile", "aws.cnf", "-extensions", "aws",
        "-out", "aws.crt")


def serve(directory, ca_dir):
    global DIR
    DIR = Path(directory)
    (DIR / "log").write_text("")
    make_certificate(Path(ca_dir), DIR)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(DIR / "aws.crt", DIR / "aws.key")
    imds = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Metadata)
    tls = Tls(("127.0.0.1", 0), Endpoints)
    tls.context = context
    for server in (imds, tls):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"listening {imds.server_port} {tls.server_port}", flush=True)
    threading.Event().wait()


def bridge(port):
    s = socket.create_connection(("127.0.0.1", int(port)))
    stdin, stdout = sys.stdin.fileno(), sys.stdout.fileno()
    open_ = True
    while open_:
        ready, _, _ = select.select([s, stdin], [], [])
        for source in ready:
            data = os.read(stdin, 65536) if source == stdin else s.recv(65536)
            if not data:
                open_ = False
                break
            if source == stdin:
                s.sendall(data)
            else:
                os.write(stdout, data)


if __name__ == "__main__":
    if sys.argv[1:2] == ["serve"] and len(sys.argv) == 4:
        serve(sys.argv[2], sys.argv[3])
    elif sys.argv[1:2] == ["bridge"] and len(sys.argv) == 3:
        bridge(sys.argv[2])
    else:
        sys.exit(__doc__)
