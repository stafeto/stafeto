#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""A collector for the probes of the live OpenTelemetry export (#952): it accepts
`POST /v1/traces` with `application/x-protobuf` and keeps each body as a file for the host
test, which decodes it with the decoder of lib/otlp (`otlp::decode`). It decodes nothing
itself, so what the test judges is what the guest sent.

    otlp_receiver.py --out DIR [--port N] [--script 503,503,429]

`--script` gives the statuses of the first requests in order (a 503 or 429 carries
`Retry-After: 1`); the later requests get 200. Each body is written to
`DIR/NNNN-STATUS.bin` (NNNN the order of arrival), and `DIR/log.jsonl` has a line for each
request with its number, status, size and the time it came. The first line on the standard
output is `listening HOST:PORT`.
"""

import argparse
import http.server
import json
import socketserver
import sys
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True

PATH = "/v1/traces"
CONTENT_TYPE = "application/x-protobuf"
# One request holds at most 64 KiB of protobuf; the limit leaves room for a wrong sender.
LIMIT = 256 * 1024


class Receiver(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, out, script):
        super().__init__(address, Handler)
        self.out = Path(out)
        self.script = list(script)
        self.count = 0
        self.lock = threading.Lock()

    def server_bind(self):
        # HTTPServer would look the host's name up, which waits for a resolver on an offline machine.
        socketserver.TCPServer.server_bind(self)
        self.server_port = self.server_address[1]

    def take(self, body, metrics=False):
        """The number and status of the request just read, and the bytes kept."""
        with self.lock:
            if metrics:
                (self.out / f"{time.monotonic_ns()}.metrics").write_bytes(body)
                return 200
            self.count += 1
            number = self.count
            status = self.script.pop(0) if self.script else 200
            (self.out / f"{number:04d}-{status}.bin").write_bytes(body)
            with (self.out / "log.jsonl").open("a") as log:
                log.write(
                    json.dumps(
                        {"n": number, "status": status, "bytes": len(body), "at": time.time()}
                    )
                    + "\n"
                )
        return status


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, status, retry=False):
        self.send_response(status)
        if retry:
            self.send_header("Retry-After", "1")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def do_POST(self):
        if self.path not in (PATH, "/v1/metrics"):
            return self.reply(404)
        if self.headers.get("Content-Type") != CONTENT_TYPE:
            return self.reply(415)
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.reply(411)
        if not 0 <= length <= LIMIT:
            return self.reply(413)
        body = self.rfile.read(length)
        if len(body) != length:
            return self.reply(400)
        status = self.server.take(body, self.path == "/v1/metrics")
        self.reply(status, retry=status in (429, 503))

    def do_GET(self):
        self.reply(405)

    def log_message(self, *args):
        pass


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--out", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--script", default="")
    args = parser.parse_args(argv)
    script = [int(s) for s in args.script.split(",") if s]
    Path(args.out).mkdir(parents=True, exist_ok=True)
    server = Receiver((args.host, args.port), args.out, script)
    print(f"listening {args.host}:{server.server_address[1]}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
