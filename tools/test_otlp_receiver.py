#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Tests of tools/otlp_receiver.py: it keeps each POST of /v1/traces, answers from its
script, and refuses what an OTLP/HTTP sender would not send."""

import http.client
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import otlp_receiver  # noqa: E402


class ReceiverTest(unittest.TestCase):
    def start(self, script):
        out = tempfile.mkdtemp()
        server = otlp_receiver.Receiver(("127.0.0.1", 0), out, script)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        return server, Path(out)

    def post(self, server, body, path="/v1/traces", content_type="application/x-protobuf"):
        c = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        c.request("POST", path, body=body, headers={"Content-Type": content_type})
        r = c.getresponse()
        r.read()
        c.close()
        return r

    def test_script_then_ok_and_bodies_kept(self):
        server, out = self.start([503, 429])
        first = self.post(server, b"\x01\x02")
        self.assertEqual((first.status, first.getheader("Retry-After")), (503, "1"))
        self.assertEqual(self.post(server, b"\x03").status, 429)
        last = self.post(server, b"\x04\x05\x06")
        self.assertEqual((last.status, last.getheader("Retry-After")), (200, None))
        self.assertEqual((out / "0001-503.bin").read_bytes(), b"\x01\x02")
        self.assertEqual((out / "0003-200.bin").read_bytes(), b"\x04\x05\x06")
        self.assertEqual(len((out / "log.jsonl").read_text().splitlines()), 3)

    def test_wrong_requests_are_refused_and_not_kept(self):
        server, out = self.start([])
        self.assertEqual(self.post(server, b"x", path="/v1/metrics").status, 404)
        self.assertEqual(self.post(server, b"x", content_type="text/plain").status, 415)
        self.assertEqual(list(out.glob("*.bin")), [])


if __name__ == "__main__":
    unittest.main()
