# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Host tests of `cport.fetch_tree`: the digest is that of what the archive holds, whatever
compresses it and whatever its top directory is called."""

import bz2
import gzip
import io
import lzma
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cport  # noqa: E402

FILES = (("a.txt", b"one", 0o644), ("sub/b.sh", b"two", 0o755))


def stream(top: str = "project-1.0", files=FILES, link: str = "a.txt", mtime: int = 1) -> bytes:
    """A tar archive with the files and a symbolic link below `top`."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        def add(name: str, kind: bytes, contents: bytes = b"", mode: int = 0o755, target: str = "") -> None:
            member = tarfile.TarInfo(name)
            member.type, member.size, member.mode = kind, len(contents), mode
            member.linkname, member.mtime = target, mtime
            archive.addfile(member, io.BytesIO(contents))
        add(top, tarfile.DIRTYPE)
        for name, contents, mode in files:
            add(f"{top}/{name}", tarfile.REGTYPE, contents, mode)
        add(f"{top}/link", tarfile.SYMTYPE, target=link)
    return out.getvalue()


DIGEST = cport.archive_digest(stream())


class FetchTree(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def fetch(self, data: bytes) -> Path:
        served = self.dir / "served.tar.gz"
        served.write_bytes(data)
        return cport.fetch_tree(served.as_uri(), DIGEST, self.dir / "cache")

    def test_every_compression_passes(self):
        for pack in (gzip.compress, bz2.compress, lzma.compress, bytes):
            archive = self.fetch(pack(stream()))
            self.assertEqual(cport.tar_bytes(archive.read_bytes()), stream())
            archive.unlink()

    def test_another_top_directory_order_and_time_pass(self):
        for data in (stream("project-1.0-0123abc"), stream(files=FILES[::-1]), stream(mtime=2)):
            self.fetch(data).unlink()

    def test_every_change_of_what_it_holds_is_refused_and_removed(self):
        (a, one, mode), b = FILES
        changed = {
            "contents": stream(files=((a, b"One", mode), b)),
            "name": stream(files=(("c.txt", one, mode), b)),
            "mode": stream(files=((a, one, 0o755), b)),
            "a file more": stream(files=(*FILES, ("c.txt", b"", 0o644))),
            "a file less": stream(files=FILES[:1]),
            "link target": stream(link="sub/b.sh"),
            "a name twice": stream(files=(*FILES, FILES[0])),
            "a file beside the top directory": stream("x", files=(("../y/c", b"", 0o644),)),
            "a cut archive": gzip.compress(stream())[:-9],
            "a page": b"<html>",
            "nothing": b"",
        }
        for what, data in changed.items():
            with self.subTest(what), self.assertRaises(SystemExit):
                self.fetch(data)
            self.assertEqual(list((self.dir / "cache").iterdir()), [], what)

    def test_two_top_directories_are_refused(self):
        two = io.BytesIO()
        with tarfile.open(fileobj=two, mode="w") as archive:
            archive.addfile(tarfile.TarInfo("one/a"))
            archive.addfile(tarfile.TarInfo("two/a"))
        with self.assertRaises(ValueError):
            cport.archive_digest(two.getvalue())

    def test_a_wrong_cached_copy_is_fetched_again(self):
        archive = self.fetch(bz2.compress(stream()))
        archive.write_bytes(b"spoiled")
        self.fetch(gzip.compress(stream()))
        self.assertEqual(cport.tar_bytes(archive.read_bytes()), stream())


if __name__ == "__main__":
    unittest.main()
