#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""The check of the release files for paths of the build machine
(tools/check-build-paths.py) and the fixed names that replace them
(tools/build_paths.py)."""

import importlib.util
import io
import lzma
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_paths  # noqa: E402

SPEC = importlib.util.spec_from_file_location("check_build_paths", HERE / "check-build-paths.py")
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


def archive(members: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def found(name: str, data: bytes) -> tuple[int, str]:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / name
        path.write_bytes(data)
        lines: list[str] = []
        return CHECK.check([path], out=lines.append), "\n".join(lines)


class BuildPaths(unittest.TestCase):
    home = str(Path.home()).encode()
    other = b"/Users/" + b"somebody/x.c"

    def test_a_file_with_the_home_or_the_tree_fails_and_the_report_hides_it(self):
        for path in (self.home + b"/x.c", str(build_paths.ROOT).encode() + b"/x.c"):
            count, text = found("image", b"\0" + path + b"\0")
            self.assertEqual(count, 1)
            self.assertNotIn(str(Path.home()), text)

    def test_the_path_of_another_machine_fails(self):
        for path in (self.other, b"/home/" + b"runner/a", b"/private/" + b"tmp/a",
                     b"/opt/.cargo/" + b"registry/src/a"):
            self.assertEqual(found("image", path)[0], 1, path)

    def test_the_fixed_names_and_the_homes_of_stafeto_pass(self):
        data = b"/stafeto/a /cargo/registry/src/a /rust/lib /home/user/.cargo /tmp/a"
        self.assertEqual(found("image", data)[0], 0)

    def test_a_path_ends_and_a_short_one_begins_at_the_edge_of_a_name(self):
        known = [b"/root", b"/root/.cargo", b"/opt/tree"]
        for data in (b"lib/rootfs.rs", b"lib/root/a.rs", b"/opt/trees/a"):
            self.assertEqual(CHECK.scan(data, known, ()), [], data)
        for data in (b"/root", b"\0/root/x", b"=/root:", b"text/root/.cargo/a", b"message/opt/tree/a"):
            self.assertEqual(len(CHECK.scan(data, known, ())), 1, data)

    def test_a_home_of_root_searches_its_tool_folders_alone(self):
        environ = {"HOME": "/root"}
        with mock.patch.dict(os.environ, environ, clear=True):
            known = CHECK.needles()
        self.assertNotIn(b"/root", known)
        self.assertIn(b"/root/.cargo", known)
        self.assertEqual(CHECK.scan(b"root:x:0:0:root:/root:/bin/ash", known, CHECK.SHAPES), [])

    def test_utf_16_text_is_read(self):
        for path in (self.home.decode() + "/x.efi", "/Users/" + "somebody/x.efi"):
            for lead in (b"", b"\x7f"):
                count, text = found("loader", lead + path.encode("utf-16-le") + b"\0\0")
                self.assertEqual(count, 1, path)
                self.assertNotIn(str(Path.home()), text)

    def test_the_cargo_of_root_fails_and_an_example_home_passes(self):
        self.assertEqual(found("image", b"/root/." + b"cargo/x")[0], 1)
        self.assertEqual(found("image", b"/home/" + b"somebody/.bashrc")[0], 0)

    def test_packed_files_are_unpacked(self):
        data = lzma.compress(archive({"a/inner.tar": archive({"file": self.home})}))
        self.assertEqual(found("release.tar.xz", data)[0], 1)

    def test_a_source_archive_reads_no_upstream_archive(self):
        upstream = archive({"upstream.tar": archive({"file": self.home + b"/a"})})
        self.assertEqual(found("x-src.tar.xz", lzma.compress(upstream))[0], 0)
        ours = archive({"README": self.home})
        self.assertEqual(found("x-src.tar.xz", lzma.compress(ours))[0], 1)

    def test_the_tree_comes_last_in_the_maps_of_rustc(self):
        self.assertEqual(build_paths.rust_maps("/sysroot")[-1][1], build_paths.TREE)


if __name__ == "__main__":
    unittest.main()
