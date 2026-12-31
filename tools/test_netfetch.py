#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Host tests of tools/netfetch.py against a local server that answers as a
bad network does: `python3 tools/test_netfetch.py`."""

import contextlib
import io
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import netfetch  # noqa: E402

GOOD = b"the wanted file\n" * 512
SUM = sha256(GOOD).hexdigest()
TIMEOUT = 0.3


class Server:
    """One address of 127.0.0.1; `behaviour` says what a request meets."""

    def __init__(self, behaviour: str):
        self.behaviour = behaviour
        self.requests = []
        self.done = threading.Event()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self.listener.getsockname()[1]}/archive.tar"
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while not self.done.is_set():
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.answer, args=(connection,), daemon=True).start()

    def answer(self, connection):
        with connection:
            try:
                self.requests.append(connection.recv(4096))
                if self.behaviour == "silent":
                    self.done.wait()
                    return
                if self.behaviour == "gone":
                    connection.sendall(b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    return
                body = b"another file\n" if self.behaviour == "wrong" else GOOD
                connection.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body))
                if self.behaviour in ("half", "cut"):
                    connection.sendall(body[: len(body) // 2])
                    if self.behaviour == "half":
                        self.done.wait()
                elif self.behaviour == "trickle":
                    for byte in body:
                        if self.done.wait(TIMEOUT / 6):
                            return
                        connection.sendall(bytes([byte]))
                else:
                    connection.sendall(body)
            except OSError:
                return  # the client left

    def close(self):
        self.done.set()
        self.listener.close()


class Netfetch(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "cache" / "archive.tar"
        for name, value in (("PAUSE", 0.0), ("TIMEOUT", TIMEOUT), ("LIMIT", 20.0)):
            self.addCleanup(setattr, netfetch, name, getattr(netfetch, name))
            setattr(netfetch, name, value)
        for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
            if name in os.environ:
                self.addCleanup(os.environ.__setitem__, name, os.environ.pop(name))

    def server(self, behaviour: str) -> Server:
        server = Server(behaviour)
        self.addCleanup(server.close)
        return server

    def download(self, urls, **options) -> str:
        """Runs the download and returns what it said."""
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            netfetch.download(urls, self.path, sha256=SUM, **options)
        return said.getvalue()

    def refused(self, urls, **options) -> netfetch.FetchError:
        with self.assertRaises(netfetch.FetchError) as caught:
            self.download(urls, **options)
        self.assertEqual(list(self.path.parent.iterdir()), [], "no file under either name")
        return caught.exception

    def test_a_good_file_gets_its_name_after_one_line(self):
        server = self.server("good")
        said = self.download(server.url)
        self.assertEqual(self.path.read_bytes(), GOOD)
        self.assertEqual(len(said.splitlines()), 1)
        self.assertIn(f"waiting for {server.url} (try 1 of 3", said)

    def test_a_server_that_accepts_and_stays_silent_is_tried_three_times(self):
        server = self.server("silent")
        began = time.monotonic()
        error = self.refused(server.url)
        self.assertIn("timed out", str(error))
        self.assertEqual(len(server.requests), 3)
        self.assertLess(time.monotonic() - began, 10)

    def test_a_server_that_sends_half_and_stops_meets_the_read_timeout(self):
        server = self.server("half")
        self.assertIn("timed out", str(self.refused(server.url)))
        self.assertEqual(len(server.requests), 3)

    def test_an_answer_cut_short_is_named(self):
        self.assertIn("cut short", str(self.refused(self.server("cut").url)))

    def test_a_wrong_file_never_gets_the_name(self):
        server = self.server("wrong")
        error = self.refused(server.url)
        wrong = b"another file\n"
        self.assertIn(f"unexpected SHA-256: got {sha256(wrong).hexdigest()}, {len(wrong)} bytes, "
                      f"content type 'none', starting {wrong!r}", str(error))
        self.assertIn(SUM, str(error))
        self.assertEqual(len(server.requests), 3)

    def test_the_overall_limit_ends_a_server_that_trickles(self):
        server = self.server("trickle")
        began = time.monotonic()
        self.assertIn("overall limit", str(self.refused(server.url, limit=1.0)))
        self.assertLess(time.monotonic() - began, 4)
        self.assertEqual(len(server.requests), 1)

    def test_the_second_address_serves_when_the_first_fails(self):
        first, second = self.server("wrong"), self.server("good")
        self.download([first.url, second.url])
        self.assertEqual(self.path.read_bytes(), GOOD)
        self.assertEqual((len(first.requests), len(second.requests)), (1, 1))

    def test_the_status_of_the_server_stays_with_the_error(self):
        self.assertEqual(self.refused(self.server("gone").url).status, 404)

    def test_a_file_that_holds_is_used_with_no_network(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_bytes(GOOD)
        server = self.server("silent")
        self.assertEqual(self.download(server.url), "")
        self.assertEqual(server.requests, [])

    def test_a_spoiled_file_is_fetched_again(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_bytes(b"spoiled")
        self.download(self.server("good").url)
        self.assertEqual(self.path.read_bytes(), GOOD)

    def test_clean_keeps_the_archives_alone(self):
        work = self.path.parent
        (work / "source").mkdir(parents=True)
        (work / "source" / "file").write_text("x")
        (work / "stamp").write_text("x")
        self.path.write_bytes(GOOD)
        netfetch.clean(work, self.path)
        self.assertEqual(list(work.iterdir()), [self.path])

    def test_netfetch_alone_opens_addresses(self):
        word = "url" + "open"
        others = [p.name for p in sorted(HERE.glob("*.py"))
                  if p.name != "netfetch.py" and word in p.read_text(errors="replace")]
        self.assertEqual(others, [])


if __name__ == "__main__":
    unittest.main()
