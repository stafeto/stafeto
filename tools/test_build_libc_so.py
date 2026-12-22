#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""The host test of the names tools/build-libc-so.py keeps out of libc.so: the
functions of the window library, and of OpenWF Display and Composition. In the
open series 0.6 `cargo xtask abi --check` only prints a change of the libc
part, so a feature of a static library that leaked into the build `shared`
would pass without this check. A planted fault: with the pattern of OpenWF
removed from `leaked_names`, `wfdCreateDevice` is no longer found and the test
of the OpenWF names fails."""

import importlib.util
from pathlib import Path
import tempfile
import unittest


def load():
    path = Path(__file__).resolve().parent / "build-libc-so.py"
    spec = importlib.util.spec_from_file_location("build_libc_so", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULE = load()


class CheckedLink(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.source = Path(work.name) / "alias.s"
        self.obj = self.source.with_suffix(".o")
        self.elf = self.source.with_suffix(".elf")
        self.args = ["-Ttext=0x210000", "--fix-cortex-a53-843419", "--gc-sections",
                     self.obj, "-o", self.elf]

    def assemble(self, prefix):
        self.source.write_text(f""".text
.globl _start
{prefix}
_start:
.space 4092
adrp x8, _start
ldr d8, [x9]
add x20, sp, #48
ldr d9, [x8]
ret
""")
        MODULE.run(MODULE.llvm("clang"), "--target=aarch64-none-elf", "-c",
                   self.source, "-o", self.obj)

    def test_vector_alias_moves_and_the_link_repeats(self):
        self.assemble("")
        MODULE.run(MODULE.lld(), *self.args)
        unsafe_layout = self.elf.read_bytes()
        layouts = []
        for _ in range(2):
            result = MODULE.checked_lld(*self.args, capture=True)
            self.assertIn("843419 pad 8 bytes", result.stdout)
            layouts.append(self.elf.read_bytes())
        self.assertNotEqual(unsafe_layout, layouts[0])
        self.assertEqual(*layouts)

    def test_clean_link_is_unchanged(self):
        self.assemble("nop\nnop")
        MODULE.run(MODULE.lld(), *self.args)
        original = self.elf.read_bytes()
        result = MODULE.checked_lld(*self.args, capture=True)
        self.assertIn("843419 pad 0 bytes", result.stdout)
        self.assertEqual(original, self.elf.read_bytes())

    def test_alignment_defeats_every_pad(self):
        self.assemble(".p2align 12")
        result = MODULE.checked_lld(*self.args, capture=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("erratum 843419 sequences", result.stderr)
        self.assertIn("after 8 retries", result.stderr)
        self.assertIn("0x211ffc", result.stderr)


class LeakedNames(unittest.TestCase):
    def test_the_window_library_passes(self):
        self.assertEqual(
            MODULE.leaked_names({"stafeto_window_open", "stafeto_screen_describe", "malloc"}), [])

    def test_the_wait_across_windows_passes(self):
        self.assertEqual(
            MODULE.leaked_names({"stafeto_windows_wait", "stafeto_window_resize", "malloc"}), [])

    def test_the_managers_calls_pass(self):
        self.assertEqual(
            MODULE.leaked_names({"stafeto_manager_subscribe", "stafeto_manager_link",
                                 "stafeto_window_id", "malloc"}), [])

    def test_the_functions_of_openwf_are_found(self):
        names = {"wfdCreateDevice", "wfdStafetoStream", "wfcCreateContext", "wfcCompose", "write"}
        self.assertEqual(
            MODULE.leaked_names(names),
            ["wfcCompose", "wfcCreateContext", "wfdCreateDevice", "wfdStafetoStream"])

    def test_the_functions_of_egl_and_opengl_es_are_found(self):
        names = {"eglSwapBuffers", "eglGetDisplay", "glDrawElements", "glClear", "glob", "write"}
        self.assertEqual(
            MODULE.leaked_names(names),
            ["eglGetDisplay", "eglSwapBuffers", "glClear", "glDrawElements"])

    def test_names_of_libc_are_not_taken_for_them(self):
        names = {"wfdlike", "wfc", "wf", "stafeto_display_open", "stafeto_input_read", "wcscpy",
                 "glob", "globfree", "glibc_version", "eglobal", "gl", "egl"}
        self.assertEqual(MODULE.leaked_names(names), [])


if __name__ == "__main__":
    unittest.main()
