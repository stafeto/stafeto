#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""The checks of tools/build-xkbcommon.py that need no cross compiler: the
pinned archives, the file lists against the archive's meson.build (fetched
into target/xkbcommon-src with its SHA-256 checked), config.h for samples of
the C library's names, and the command that makes the rules file of
xkeyboard-config. The run of the host tool and the digest of the keymap are
checked by the build itself."""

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

spec = importlib.util.spec_from_file_location("build_xkbcommon", HERE / "build-xkbcommon.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)

TMP = tempfile.TemporaryDirectory()
SOURCE = cport.unpack(cport.fetch(builder.URL, builder.SHA256, builder.CACHE), Path(TMP.name) / "xkbcommon")
XKC = cport.unpack(cport.fetch_tree(builder.XKC_URL, builder.XKC_SHA256, builder.CACHE), Path(TMP.name) / "xkc")
MESON = (SOURCE / "meson.build").read_text()


class ArchiveTests(unittest.TestCase):
    def test_the_archives_are_the_pinned_releases(self):
        self.assertEqual(builder.VERSION, "1.13.2")
        self.assertEqual(builder.SHA256, "acc4d5f7c3cbba5f9f8d08d8bdbeede84ecede46792f47929aa9321873385528")
        self.assertEqual(builder.XKC_VERSION, "2.49")
        self.assertEqual(builder.XKC_SHA256, "1d06a4be51cd38f13964706c87207c96d9aaee4a276a88a4db30fa1646e164f6")

    def test_the_library_list_is_the_one_of_meson_build(self):
        block = cport.meson_block(MESON, "libxkbcommon_sources = [")
        self.assertEqual(cport.quoted_c_files(block), builder.SOURCES)
        self.assertIn("yacc_gen.process('src/xkbcomp/parser.y')", block)
        for name in builder.SOURCES:
            self.assertTrue((SOURCE / name).exists(), name)
        self.assertTrue((SOURCE / "src" / "xkbcomp" / "parser.y").exists())

    def test_the_parser_is_made_as_meson_build_says(self):
        self.assertIn("'-p', '_xkbcommon_'", MESON)
        self.assertIn("'--defines=@OUTPUT1@', '-o', '@OUTPUT0@'", MESON)

    def test_the_tool_list_is_the_one_of_meson_build(self):
        start = MESON.index("xkbcli_compile_keymap = executable(")
        tool = MESON[start:MESON.index("install: true", start)]
        files = re.findall(r"'((?:tools|src)/[a-z-]+\.c)'", tool)
        self.assertEqual(files, ["tools/compile-keymap.c", "src/keymap-formats.c"])
        # tools_dep adds tools-common.c.
        self.assertIn("'tools/tools-common.c'", MESON)
        self.assertEqual(builder.TOOL_SOURCES, files + ["tools/tools-common.c"])

    def test_the_headers_are_the_installed_ones(self):
        start = MESON.index("install_headers(\n    'include/xkbcommon/xkbcommon.h'")
        block = MESON[start:MESON.index("subdir: 'xkbcommon'", start)]
        self.assertEqual(re.findall(r"'include/xkbcommon/([a-z-]+\.h)'", block), builder.HEADERS)

    def test_the_defaults_are_the_options_defaults(self):
        options = (SOURCE / "meson_options.txt").read_text()
        for name, value in (("default-rules", "evdev"), ("default-model", "pc105"), ("default-layout", "us")):
            self.assertRegex(options, rf"'{name}',\s+type: 'string',\s+value: '{value}'")
        text = builder.config_h(set())
        for line in ('DEFAULT_XKB_RULES "evdev"', 'DEFAULT_XKB_MODEL "pc105"', 'DEFAULT_XKB_LAYOUT "us"'):
            self.assertIn(line, text)


class ConfigTests(unittest.TestCase):
    def test_a_macro_follows_the_c_library(self):
        text = builder.config_h({"mmap", "open_memstream", "strndup"})
        self.assertIn("#define HAVE_MMAP 1", text)
        self.assertIn("#define HAVE_OPEN_MEMSTREAM 1", text)
        self.assertNotIn("HAVE_SECURE_GETENV", text)
        self.assertNotIn("HAVE_MKOSTEMP", text)

    def test_the_funcs_are_the_ones_of_meson_build(self):
        for func in builder.FUNCS.values():
            self.assertRegex(MESON, rf"'{func}'")


class KeymapTests(unittest.TestCase):
    def test_the_rules_file_is_generated_from_the_template(self):
        self.assertTrue((XKC / "rules" / "rules.in").exists())
        self.assertTrue((XKC / "rules" / "generator" / "__main__.py").exists())
        meson = (XKC / "rules" / "meson.build").read_text()
        for word in ("'rules.generator'", "'--ruleset'", "'--version'", "'v2'", "'--compat'"):
            self.assertIn(word, meson)
        for directory in builder.XKC_DIRS:
            self.assertTrue((XKC / directory).is_dir(), directory)

    def test_the_digest_of_the_keymap_is_pinned(self):
        self.assertRegex(builder.KEYMAP_SHA256, r"^[0-9a-f]{64}$")
        self.assertNotEqual(builder.KEYMAP_SHA256, "0" * 64)


if __name__ == "__main__":
    unittest.main()
