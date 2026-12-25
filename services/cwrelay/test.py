# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Loopback only. Verify libcurl's signature over the exact bytes received."""

import collections
import hashlib
import hmac
import http.server
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import time


ROOT = Path(__file__).resolve().parent
COUNTS = collections.Counter()
REGION = "eu-central-1"
INSTANCE = "i-0123456789abcdef0"
SECRET = "test-only-signer-value"
TOKEN = "test-only-session-value"
ID = "TESTONLYIDENTIFIER"
META = "local-metadata-value"
# The same end for every answer: the service gives out the old credentials again.
EXPIRES = time.time() + 3600


def signature(headers, path, data, service):
    auth = headers["Authorization"]
    assert auth.startswith("AWS4-HMAC-SHA256 ")
    fields = dict(item.strip().split("=", 1) for item in auth.split(" ", 1)[1].split(","))
    date = headers["X-Amz-Date"]
    scope = f"{date[:8]}/{REGION}/{service}/aws4_request"
    assert fields["Credential"] == f"{ID}/{scope}"
    assert headers["X-Amz-Security-Token"] == TOKEN
    names = fields["SignedHeaders"]
    assert "host" in names.split(";") and "x-amz-date" in names.split(";")
    lines = "".join(f"{key}:{headers[key].strip()}\n" for key in names.split(";"))
    digest = hashlib.sha256(data).hexdigest()
    canonical = f"POST\n{path}\n\n{lines}\n{names}\n{digest}"
    signed = f"AWS4-HMAC-SHA256\n{date}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
    key = ("AWS4" + SECRET).encode()
    for part in scope.split("/"):
        key = hmac.digest(key, part.encode(), "sha256")
    expected = hmac.digest(key, signed.encode(), "sha256").hex()
    return hmac.compare_digest(fields["Signature"], expected)


class Server(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        if code == 429:
            self.send_header("Retry-After", "7")
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        assert self.path == "/latest/api/token"
        assert self.headers["X-aws-ec2-metadata-token-ttl-seconds"] == "21600"
        COUNTS["put"] += 1
        self.reply(200, META.encode())

    def do_GET(self):
        assert self.headers["X-aws-ec2-metadata-token"] == META
        assert self.path.startswith("/latest/meta-data/")
        if COUNTS["put"] == 1:
            self.reply(401)
            return
        doc = dict(Code="Success", AccessKeyId=ID, SecretAccessKey=SECRET, Token=TOKEN,
                   Expiration=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(EXPIRES)))
        value = {"placement/region": REGION, "instance-id": INSTANCE,
                 "iam/security-credentials/": "example", "iam/security-credentials/example": json.dumps(doc)}
        self.reply(200, value[self.path.removeprefix("/latest/meta-data/")].encode())

    def do_POST(self):
        host = self.headers["Host"]
        service = host.split(".")[0]
        assert host == f"{service}.{REGION}.amazonaws.com"
        data = self.rfile.read(int(self.headers["Content-Length"]))
        assert signature(self.headers, self.path, data, service)
        assert not signature(self.headers, self.path, data + b"x", service)
        COUNTS[service] += 1
        n = COUNTS[service]
        if service == "logs":
            assert self.path == "/" and self.headers["Content-Type"] == "application/x-amz-json-1.1"
            assert self.headers["X-Amz-Target"] == "Logs_20140328." + ("CreateLogStream" if n == 1 else "PutLogEvents")
            doc = json.loads(data)
            assert doc["logStreamName"] == INSTANCE and doc["logGroupName"] == "/test"
            if n == 1:
                self.reply(400, b'{"__type":"ResourceAlreadyExistsException"}')
                return
            events = doc["logEvents"]
            if n in (2, 3):
                assert len(events) == 512 and events[0]["message"] == 'line "a"\n'
                assert all(b["timestamp"] > a["timestamp"] for a, b in zip(events, events[1:]))
                if n == 2:
                    Server.first = data
                    self.reply(429)
                    return
                assert data == Server.first
            else:
                assert len(events) == 1 and events[0]["message"] == {4: "after", 5: "earlier"}[n]
            self.reply(200, b"{}")
            return
        assert data == b"\x0a\x00" and self.headers["Content-Type"] == "application/x-protobuf"
        if service == "monitoring":
            assert self.path == "/v1/metrics"
            self.reply({1: 200, 2: 429, 3: 413}[n], b"\x0a\x02\x08\x01")
        else:
            assert service == "xray" and self.path == "/v1/traces"
            assert self.headers["x-aws-log-group"] == "/spans" and self.headers["x-aws-log-stream"] == INSTANCE
            self.reply(200 if n == 2 else 403)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "relay-test"
        # CURL_CONFIG names the libcurl to use: it has to be one built with OpenSSL.
        config = os.environ.get("CURL_CONFIG", "curl-config")
        flags = [f for what in ("--cflags", "--libs")
                 for f in subprocess.check_output([config, what], text=True).split()]
        openssl = os.environ.get("OPENSSL_DIR")
        if openssl:
            flags += [f"-I{openssl}/include", f"-L{openssl}/lib"]
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fno-builtin", "-DRELAY_TEST",
                        "-DFIRST_CONNECT_MS=1500L", "-DFIRST_TOTAL_MS=2000L",
                        "test.c", "config.c", "transport.c", "logs.c", *flags, "-lssl", "-lcrypto", "-o", exe], cwd=ROOT, check=True)
        servers = []
        routes = []
        # The last one has the right name and a certificate that is not in the bundle.
        for n, host in enumerate(("", f"*.{REGION}.amazonaws.com", "wrong.invalid",
                                  f"*.{REGION}.amazonaws.com")):
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
            if host:
                cert = Path(tmp) / ("outside.pem" if n == 3 else
                                    "good.pem" if host.startswith("*") else "wrong.pem")
                key = Path(tmp) / f"key{n}.pem"
                subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                                "-subj", f"/CN={host}", "-addext", f"subjectAltName=DNS:{host}",
                                "-keyout", key, "-out", cert], check=True, stderr=subprocess.DEVNULL)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.load_cert_chain(cert, key)
                server.socket = ctx.wrap_socket(server.socket, server_side=True)
            servers.append(server)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            routes.append(f"::127.0.0.1:{server.server_port}")
        ca = Path(tmp) / "bundle.pem"
        ca.write_bytes((Path(tmp) / "good.pem").read_bytes() + (Path(tmp) / "wrong.pem").read_bytes())
        try:
            run = subprocess.run([exe, *routes[:2], ca, *routes[2:]], cwd=tmp, capture_output=True, timeout=30,
                                 env=dict(os.environ, HTTPS_PROXY="http://127.0.0.1:1"))
            for value in (SECRET, ID, TOKEN, META):
                assert value.encode() not in run.stdout + run.stderr
            assert run.returncode == 0, run.stderr
            assert COUNTS == {"put": 2, "logs": 5, "monitoring": 3, "xray": 4}, COUNTS
            print(run.stdout.decode().strip(), dict(COUNTS))
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    main()
