#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""The checks of tools/build-libffi.py that need no cross compiler: the pinned
archive, the file list against the archive's Makefile.am (fetched into
target/libffi-src with its SHA-256 checked), the substitutions of ffi.h and the
closure allocator that answers NULL."""

import importlib.util
from pathlib import Path
import re
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import cport  # noqa: E402

spec = importlib.util.spec_from_file_location("build_libffi", HERE / "build-libffi.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)

TMP = tempfile.TemporaryDirectory()
SOURCE = cport.unpack(cport.fetch(builder.URL, builder.SHA256, builder.CACHE), Path(TMP.name))


def assignment(text: str, name: str) -> str:
    """The text of the make variable `name` (its continuation lines joined)."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(f"{name} ="))
    joined = []
    for line in lines[start:]:
        joined.append(line.rstrip("\\"))
        if not line.endswith("\\"):
            break
    return " ".join(joined)


class ArchiveTests(unittest.TestCase):
    def test_the_archive_is_the_pinned_release(self):
        self.assertEqual(builder.VERSION, "3.8.1")
        self.assertEqual(builder.SHA256, "81e879c094cc5ec3186c48510c6385ac6b3e866192e8bc71a35245703757ee40")
        self.assertTrue(builder.URL.endswith("/v3.8.1/libffi-3.8.1.tar.gz"))

    def test_the_list_is_the_one_of_makefile_am(self):
        text = (SOURCE / "Makefile.am").read_text()
        common = assignment(text, "libffi_la_SOURCES")
        names = set(re.findall(r"src/[A-Za-z0-9_/]+\.c", common))
        # The build compiles two of them and replaces closures.c by the port's file;
        # the raw APIs and the static trampolines are left out.
        self.assertEqual(names, {"src/prep_cif.c", "src/types.c", "src/raw_api.c", "src/java_raw_api.c",
                                 "src/closures.c", "src/tramp.c"})
        for name in builder.SOURCES + builder.ASSEMBLY:
            self.assertTrue((SOURCE / name).exists(), name)
        self.assertIn("src/prep_cif.c", builder.SOURCES)
        self.assertIn("src/types.c", builder.SOURCES)
        self.assertNotIn("src/closures.c", builder.SOURCES)
        extra = assignment(text, "EXTRA_libffi_la_SOURCES")
        self.assertIn("src/aarch64/ffi.c", extra)
        self.assertIn("src/aarch64/sysv.S", extra)

    def test_the_header_has_no_placeholder(self):
        header = builder.ffi_header(SOURCE)
        self.assertNotRegex(header, r"@[A-Z_]+@")
        self.assertIn("#define FFI_VERSION_STRING \"3.8.1\"", header)
        self.assertIn("#define FFI_VERSION_NUMBER 30801", header)
        self.assertIn("#ifndef AARCH64", header)

    def test_the_configuration_defines_the_hidden_attribute(self):
        self.assertIn("HAVE_HIDDEN_VISIBILITY_ATTRIBUTE", builder.CONFIG)
        self.assertIn("#define FFI_HIDDEN __attribute__", builder.CONFIG)
        self.assertIn("SIZEOF_LONG_DOUBLE 16", builder.CONFIG)
        self.assertNotIn("FFI_EXEC_STATIC_TRAMP", builder.CONFIG)

    def test_the_closure_allocator_answers_null(self):
        text = (ROOT / "ports" / "libffi" / "closures.c").read_text()
        self.assertRegex(text, r"ffi_closure_alloc[^{]*\{[^}]*return NULL;")
        self.assertIn("*code = NULL", text)


class RecordTests(unittest.TestCase):
    def test_the_record_follows_the_plan(self):
        record = builder.PACKAGE
        self.assertEqual(record["license"], "MIT")
        self.assertEqual(record["files"], [])
        self.assertEqual(record["build"], "tools/build-libffi.py")


if __name__ == "__main__":
    unittest.main()
