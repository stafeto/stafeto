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
import unittest


def load():
    path = Path(__file__).resolve().parent / "build-libc-so.py"
    spec = importlib.util.spec_from_file_location("build_libc_so", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULE = load()


class PageAddress(unittest.TestCase):
    def test_fflush_keeps_the_page_under_a_load_bias(self):
        # fflush at 4cde49e66 with relibc first. llvm-objdump decodes the
        # replacement as adr x8, 0x4014000 at the original link address.
        for bias in (0, 0x200000):
            self.assertEqual(MODULE.page_adr(0x4099ffc + bias, 0xf0fffbc8, 0xfd446128),
                             0x10bd0028)

    def test_only_the_vector_alias_at_the_page_end(self):
        for offset, load in ((0xff4, 0xfd400128), (0xffc, 0xfd400127),
                             (0xffc, 0xf9400128), (0xffc, 0xfd000128)):
            self.assertIsNone(MODULE.page_adr(offset, 0x90000008, load))
        # adrp x8, next page; ldr q8, [x9]. The page starts eight bytes ahead.
        self.assertEqual(MODULE.page_adr(0xff8, 0xb0000008, 0x3dc00128), 0x10000048)

    def test_a_page_out_of_adr_range_stays_visible_to_the_checker(self):
        # +257 pages from the page base leaves 1 MiB + 4 bytes from the PC.
        self.assertIsNone(MODULE.page_adr(0xffc, 0xb0000808, 0xfd400128))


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
