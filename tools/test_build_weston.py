#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""The checks of tools/build-weston.py that need no cross compiler: the pinned
archives, every file list against the meson.build files of the archive (fetched
into target/weston-src with its SHA-256 checked), the protocols the sources
include, the patches (they apply, in order, to the archive), the table of
modules and config.h for samples of the C library's names."""

import importlib.util
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import cport  # noqa: E402

spec = importlib.util.spec_from_file_location("build_weston", HERE / "build-weston.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
spec = importlib.util.spec_from_file_location("build_wayland", HERE / "build-wayland.py")
wayland = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wayland)

TMP = tempfile.TemporaryDirectory()
SOURCE = cport.unpack(cport.fetch(builder.URL, builder.SHA256, builder.CACHE), Path(TMP.name) / "weston")
PROTOCOLS = cport.unpack(cport.fetch(wayland.PROTOCOLS_URL, wayland.PROTOCOLS_SHA256, wayland.CACHE),
                         Path(TMP.name) / "protocols")


def meson(path: str) -> str:
    return (SOURCE / path / "meson.build").read_text()


def names(files: list[str]) -> list[str]:
    return [Path(f).stem for f in files]


class ArchiveTests(unittest.TestCase):
    def test_the_archives_are_the_pinned_ones(self):
        self.assertEqual(builder.VERSION, "16.0.2")
        self.assertEqual(builder.SHA256, "49dd87d18cb229384264d2f69cb5a51f14f61a111e9227bfedb91b3ca8c39643")
        self.assertEqual(builder.LIBDRM_VERSION, "2.4.133")
        self.assertEqual(builder.LIBDRM_SHA256,
                         "fc68f9d0ba2ea63c9432a299e14fea09fad7a8a66e8039fcd7802ca59f77b4f5")
        mesa = importlib.util.spec_from_file_location("build_mesa", HERE / "build-mesa.py")
        mesa_module = importlib.util.module_from_spec(mesa)
        mesa.loader.exec_module(mesa_module)
        self.assertEqual(builder.LIBDRM_VERSION, mesa_module.LIBDRM_VERSION)
        self.assertEqual(builder.LIBDRM_SHA256, mesa_module.LIBDRM_SHA256)

    def test_the_code_header_is_the_pinned_one_with_its_licence(self):
        self.assertEqual(builder.INPUT_EVENT_SHA256,
                         "fc9c4946818cefcec359ad3a619d448c4cafffa4f8f9571894516fb980b26142")
        header = cport.fetch(builder.INPUT_EVENT_URL, builder.INPUT_EVENT_SHA256, builder.CACHE,
                             "input-event-codes.h")
        head = "\n".join(header.read_text().splitlines()[:builder.INPUT_EVENT_LICENCE_LINES])
        self.assertIn("Redistribution and use in source and binary forms", head)
        self.assertIn("THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS", head)
        self.assertIn("*/", head.splitlines()[-1])
        self.assertRegex(header.read_text(), r"#define\tKEY_D\t+32\b")


class ListTests(unittest.TestCase):
    def test_the_library_is_the_one_of_libweston_meson_build(self):
        block = cport.meson_block(meson("libweston"), "srcs_libweston = [")
        self.assertEqual(names(cport.quoted_c_files(block)), builder.LIBWESTON)

    def test_the_desktop_files_are_the_ones_of_its_meson_build(self):
        block = cport.meson_block(meson("libweston/desktop"), "srcs_libweston += files(")
        self.assertEqual(names(cport.quoted_c_files(block)), builder.DESKTOP)

    def test_the_shell_utils_are_the_ones_of_its_meson_build(self):
        block = cport.meson_block(meson("libweston/shell-utils"), "srcs_libweston += files(")
        self.assertEqual(names(cport.quoted_c_files(block)), builder.SHELL_UTILS)

    def test_the_shared_files_are_the_ones_of_shared_meson_build(self):
        text = meson("shared")
        block = cport.meson_block(text, "srcs_libshared = [")
        self.assertEqual(names(cport.quoted_c_files(block)), builder.SHARED)
        self.assertIn("sources: 'matrix.c'", text)
        self.assertEqual(builder.MATRIX, "shared/matrix.c")

    def test_the_frontend_is_the_one_of_its_meson_build(self):
        text = meson("frontend")
        block = cport.meson_block(text, "srcs_weston = [")
        self.assertEqual(names(cport.quoted_c_files(block)), builder.FRONTEND)
        self.assertIn(f"'{builder.EXECUTABLE}.c'", text)

    def test_the_headless_backend_and_the_kiosk_shell_are_the_ones_of_their_meson_builds(self):
        block = cport.meson_block(meson("libweston/backend-headless"), "srcs_headless = [")
        self.assertEqual(cport.quoted_c_files(block), ["headless.c"])
        self.assertEqual(builder.HEADLESS, "libweston/backend-headless/headless.c")
        block = cport.meson_block(meson("kiosk-shell"), "srcs_shell_kiosk = [")
        self.assertEqual(names(cport.quoted_c_files(block)), builder.KIOSK)

    def test_the_clients_are_the_ones_of_the_simple_clients_list(self):
        text = meson("clients")
        for name, (path, protocols) in builder.CLIENTS.items():
            entry = text[text.index(f"'{Path(path).name}'") - 200:]
            entry = entry[:entry.index("'dep_objs'")]
            self.assertIn(f"'{Path(path).name}'", entry)
            for protocol in protocols:
                base = protocol.replace("-", "_")
                self.assertIn(f"{base}_protocol_c", entry, f"{name} {protocol}")
            self.assertTrue((SOURCE / path).exists())

    def test_no_file_of_the_parts_left_out_is_compiled(self):
        for group in (builder.LIBWESTON, builder.DESKTOP, builder.FRONTEND, builder.SHARED):
            for name in group:
                self.assertFalse(name.startswith(("libinput", "launcher", "renderer-", "backend-")), name)
        for name in builder.LIBWESTON + builder.SHARED:
            self.assertNotIn("cairo", name)
            self.assertNotIn("lcms", name)


class ProtocolTests(unittest.TestCase):
    def test_every_protocol_has_its_xml_file(self):
        for entry in builder.PROTOCOLS:
            xml, base = builder.protocol_xml(entry, PROTOCOLS, SOURCE)
            self.assertTrue(xml.exists(), f"{entry}: {xml}")

    def test_every_protocol_the_lists_name_is_generated(self):
        """The `*_protocol_c` and `*_server_protocol_h` names in the meson.build files
        of the parts this build compiles are all in the list."""
        texts = [
            cport.meson_block(meson("libweston"), "srcs_libweston = ["),
            meson("libweston/desktop"),
            cport.meson_block(meson("frontend"), "srcs_weston = ["),
            cport.meson_block(meson("kiosk-shell"), "srcs_shell_kiosk = ["),
            cport.meson_block(meson("libweston/backend-headless"), "srcs_headless = ["),
        ]
        wanted = set()
        for text in texts:
            wanted |= set(re.findall(r"\b(\w+?)_protocol_c\b", text))
            wanted |= set(re.findall(r"\b(\w+?)_server_protocol_h\b", text))
        for protocols in (p for _, p in builder.CLIENTS.values()):
            wanted |= {p.replace("-", "_") for p in protocols}
        have = {builder.protocol_xml(e, PROTOCOLS, SOURCE)[1].replace("-", "_") for e in builder.PROTOCOLS}
        # The deprecated xdg-shell v6 files are built only with an option that is off.
        self.assertEqual(wanted - have - {"xdg_shell_unstable_v6"}, set())

    def test_the_list_is_a_subset_of_the_generated_protocols_of_weston(self):
        text = meson("protocol")
        block = cport.meson_block(text, "generated_protocols = [")
        listed = set(re.findall(r"\[\s*'([a-z-]+)',\s*'([a-z]+)'(?:,\s*'(v\d+)')?", block))
        ours = {(n, k, v or "") for n, k, v in builder.PROTOCOLS}
        self.assertEqual(ours - listed, set())


class PatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = Path(TMP.name) / "patched"
        work.mkdir()
        cls.tree = cport.unpack(cport.fetch(builder.URL, builder.SHA256, builder.CACHE), work)
        cls.patches = sorted((builder.PORT / "patches").glob("*.patch"))
        for patch in cls.patches:
            subprocess.run(["patch", "-p1", "-N", "--no-backup-if-mismatch", "-s", "-i", str(patch)],
                           cwd=cls.tree, check=True)

    def test_the_patches_are_the_planned_ones(self):
        self.assertEqual([p.name for p in self.patches],
                         ["frontend.patch", "headless-pixman.patch", "log-scope.patch", "modules.patch"])

    def test_the_head_program_has_the_kind_of_backend_and_no_libinput_outside_drm(self):
        main = (self.tree / "frontend" / "main.c").read_text()
        self.assertIn("load_stafeto_backend", main)
        self.assertIn("WESTON_BACKEND_STAFETO", (self.tree / "include/libweston/libweston.h").read_text())
        self.assertRegex(main, r"#if defined\(BUILD_DRM_COMPOSITOR\)\n#include <libinput\.h>")
        self.assertRegex(main, r"#if defined\(BUILD_DRM_COMPOSITOR\)\n#include <libdisplay-info/info\.h>")
        outside = re.sub(r"#if defined\(BUILD_DRM_COMPOSITOR\)\n.*?(?:#else|#endif)", "", main, flags=re.S)
        self.assertNotIn("libinput_device", outside)
        self.assertNotIn("di_info_get", outside)

    def test_the_load_of_a_module_asks_the_table_first(self):
        compositor = (self.tree / "libweston" / "compositor.c").read_text()
        start = compositor.index("weston_load_module(const char *name")
        body = compositor[start:start + 700]
        self.assertLess(body.index("stafeto_find_module"), compositor[start:].index("dlopen"))

    def test_the_log_scope_uses_no_cookie_stream(self):
        text = (self.tree / "libweston" / "weston-log.c").read_text()
        self.assertNotRegex(text, r"fopencookie\s*\(")
        for name in ("cookie_io_functions_t", "input_stream"):
            self.assertNotIn(name, text)

    def test_the_headless_backend_has_no_cairo_without_egl(self):
        text = (self.tree / "libweston" / "backend-headless" / "headless.c").read_text()
        self.assertRegex(text, r"#if defined\(ENABLE_EGL\)\n#include \"shared/weston-egl-ext\.h\"\n"
                                r"#include \"shared/cairo-util\.h\"\n#endif")


class ModuleTests(unittest.TestCase):
    def test_the_table_names_the_backends_and_the_shell(self):
        text = (builder.PORT / "stafeto" / "modules.c").read_text()
        for entry in ('"headless-backend.so", "weston_backend_init"', '"stafeto-backend.so", "weston_backend_init"',
                      '"kiosk-shell.so", "wet_shell_init"'):
            self.assertIn(entry, text)
        self.assertIn("weston_backend_init_stafeto", text)
        self.assertIn("__attribute__((weak))", text)

    def test_the_entry_points_are_renamed_in_the_build(self):
        self.assertEqual(builder.RENAMES[builder.HEADLESS], ["-Dweston_backend_init=weston_backend_init_headless"])
        self.assertEqual(builder.KIOSK_RENAME, ["-Dwet_shell_init=wet_shell_init_kiosk"])
        self.assertIn("weston_backend_init_headless", (builder.PORT / "stafeto" / "modules.c").read_text())
        self.assertIn("wet_shell_init_kiosk", (builder.PORT / "stafeto" / "modules.c").read_text())

    def test_the_entry_points_of_the_modules_are_the_names_the_build_renames(self):
        headless = (SOURCE / "libweston/backend-headless/headless.c").read_text()
        self.assertRegex(headless, r"\nweston_backend_init\(struct weston_compositor")
        kiosk = (SOURCE / "kiosk-shell/kiosk-shell.c").read_text()
        self.assertRegex(kiosk, r"\nwet_shell_init\(struct weston_compositor")

    def test_the_settings_header_has_the_config_version(self):
        text = (builder.PORT / "stafeto" / "backend-stafeto.h").read_text()
        self.assertIn("WESTON_STAFETO_BACKEND_CONFIG_VERSION 1", text)
        self.assertIn("struct weston_backend_config base;", text)


class ConfigTests(unittest.TestCase):
    def test_a_macro_follows_the_c_library(self):
        text = builder.config_h({"mkostemp", "memfd_create"})
        self.assertIn("#define HAVE_MKOSTEMP 1", text)
        self.assertIn("#define HAVE_MEMFD_CREATE 1", text)
        self.assertNotIn("HAVE_INITGROUPS", text)
        self.assertNotIn("BUILD_DRM_COMPOSITOR", text)
        self.assertIn("#define BUILD_HEADLESS_COMPOSITOR 1", text)

    def test_the_functions_are_the_ones_of_meson_build(self):
        top = (SOURCE / "meson.build").read_text()
        block = cport.meson_block(top, "optional_libc_funcs = [")
        self.assertEqual(set(re.findall(r"'([a-z_]+)'", block)) - {"unreachable"}, set(builder.OPTIONAL_FUNCS))


class RecordTests(unittest.TestCase):
    def test_the_record_names_what_weston_links(self):
        record = builder.PACKAGE
        self.assertEqual(record["build_depends"], ["wayland", "xkbcommon", "pixman", "libffi"])
        self.assertEqual(record["build"], "tools/build-weston.py")
        self.assertIn("BSD-2-Clause", record["license"])


if __name__ == "__main__":
    unittest.main()
