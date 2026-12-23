# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Host tests of `cport.fetch_tar`: the digest is that of the tar stream, whatever compresses it."""

import bz2
import gzip
import lzma
import sys
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cport  # noqa: E402

STREAM = b"a tar stream" * 100


class FetchTar(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def fetch(self, data: bytes, digest: str) -> Path:
        served = self.dir / "served.tar.gz"
        served.write_bytes(data)
        return cport.fetch_tar(served.as_uri(), digest, self.dir / "cache")

    def test_every_compression_of_the_stream_passes(self):
        for pack in (gzip.compress, bz2.compress, lzma.compress, bytes):
            data = pack(STREAM)
            archive = self.fetch(data, sha256(STREAM).hexdigest())
            self.assertEqual(cport.tar_bytes(archive.read_bytes()), STREAM)
            archive.unlink()

    def test_another_stream_and_a_cut_archive_are_refused_and_removed(self):
        for data in (gzip.compress(STREAM + b"x"), gzip.compress(STREAM)[:-9], b"<html>"):
            with self.assertRaises(SystemExit):
                self.fetch(data, sha256(STREAM).hexdigest())
            self.assertEqual(list((self.dir / "cache").iterdir()), [])

    def test_a_wrong_cached_copy_is_fetched_again(self):
        archive = self.fetch(bz2.compress(STREAM), sha256(STREAM).hexdigest())
        archive.write_bytes(b"spoiled")
        self.fetch(gzip.compress(STREAM), sha256(STREAM).hexdigest())
        self.assertEqual(cport.tar_bytes(archive.read_bytes()), STREAM)


if __name__ == "__main__":
    unittest.main()
