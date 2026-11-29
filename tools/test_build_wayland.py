#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""The checks of tools/build-wayland.py that need no cross compiler: the pinned
archives, the file lists against the archive's src/meson.build (fetched into
target/wayland-src with its SHA-256 checked), the generated headers, the patch
(it applies to the archive), config.h for samples of the C library's names, the
shim of the functions steps 1 and 2 of plan G8v add, and the files of the pair
probe."""

import importlib.util
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import cport  # noqa: E402

spec = importlib.util.spec_from_file_location("build_wayland", HERE / "build-wayland.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)

TMP = tempfile.TemporaryDirectory()
SOURCE = cport.unpack(cport.fetch(builder.URL, builder.SHA256, builder.CACHE), Path(TMP.name) / "wayland")
MESON = (SOURCE / "src" / "meson.build").read_text()


class ArchiveTests(unittest.TestCase):
    def test_the_archives_are_the_pinned_releases(self):
        self.assertEqual(builder.VERSION, "1.26.0")
        self.assertEqual(builder.SHA256, "64176eaa46e4969903e286f8e5ef8331affc17fdf03ac9b58381d2b23162b7a3")
        self.assertEqual(builder.PROTOCOLS_VERSION, "1.50")
        self.assertEqual(builder.PROTOCOLS_SHA256,
                         "4460c20cfcf68b994a5ee206ed15fc19ad312f16c96075186e83b0e3f4aa48a5")

    def test_the_lists_are_the_ones_of_meson_build(self):
        sources = set(re.findall(r"'((?:[a-z-]+)\.c)'", MESON))
        ours = {Path(p).name for p in builder.UTIL + builder.PRIVATE + builder.SERVER + builder.CLIENT}
        # scanner.c is the host program's; wayland-protocol.c is generated.
        self.assertEqual(sources - {"scanner.c", "wayland-protocol.c"}, ours)
        for name in builder.UTIL + builder.PRIVATE + builder.SERVER + builder.CLIENT:
            self.assertTrue((SOURCE / name).exists(), name)

    def test_the_generated_headers_are_the_ones_of_meson_build(self):
        outputs = set(re.findall(r"'output': '([a-z-]+\.h)'", MESON))
        self.assertEqual(outputs, set(builder.GENERATED))
        for output, args in builder.GENERATED.items():
            self.assertEqual(args[0], "server-header" if "server" in output else "client-header")
            self.assertEqual("-c" in args, "core" in output)

    def test_the_headers_programs_include_exist(self):
        for name in builder.HEADERS:
            self.assertTrue((SOURCE / "src" / name).exists(), name)
        installed = re.search(r"install_headers\(\[(.*?)\]\)", MESON, re.S).group(1)
        self.assertEqual(set(re.findall(r"'([a-z-]+\.h)'", installed)), set(builder.HEADERS))

    def test_the_functions_config_h_reports_are_the_ones_of_meson_build(self):
        top = (SOURCE / "meson.build").read_text()
        block = top[top.index("have_funcs = ["):]
        block = block[:block.index("]")]
        self.assertEqual(set(re.findall(r"'([a-z_0-9]+)'", block)), set(builder.HAVE_FUNCS))


class PatchTests(unittest.TestCase):
    def test_the_patches_apply_to_the_archive(self):
        work = Path(TMP.name) / "patched"
        work.mkdir()
        tree = cport.unpack(cport.fetch(builder.URL, builder.SHA256, builder.CACHE), work)
        for patch in sorted((builder.PORT / "patches").glob("*.patch")):
            subprocess.run(["patch", "-p1", "-N", "--no-backup-if-mismatch", "-s", "-i", str(patch)],
                           cwd=tree, check=True)
        text = (tree / "src" / "connection.c").read_text()
        self.assertRegex(text, r"#define MAX_FDS_OUT\t8\n")
        self.assertNotIn("MAX_FDS_OUT\t28", text)


class ConfigTests(unittest.TestCase):
    def test_a_macro_follows_the_c_library(self):
        with_names = builder.config_h({"accept4", "memfd_create", "mremap"})
        self.assertIn("#define HAVE_ACCEPT4 1", with_names)
        self.assertIn("#define HAVE_MEMFD_CREATE 1", with_names)
        self.assertIn("#define HAVE_MREMAP 1", with_names)
        self.assertNotIn("HAVE_MKOSTEMP", with_names)
        without = builder.config_h(set())
        self.assertNotIn("HAVE_MEMFD_CREATE", without)
        self.assertIn('#define PACKAGE_VERSION "1.26.0"', without)

    def test_the_missing_names_are_those_the_c_library_lacks(self):
        provided = {"malloc", "free"}
        self.assertEqual(cport.missing_names(["eventfd", "free", "malloc", "signalfd"], provided),
                         ["eventfd", "signalfd"])


class ShimTests(unittest.TestCase):
    def test_each_shimmed_name_has_its_file_and_header(self):
        for name, (file, _) in builder.SHIMMED.items():
            text = (builder.PORT / "shim" / file).read_text()
            self.assertIn(f"{name} (", text)
            self.assertIn("ENOSYS", text)
            self.assertIn("SHIM, removed in step 2", text)
        for header in ("eventfd", "timerfd", "signalfd"):
            text = (builder.PORT / "include" / "sys" / f"{header}.h").read_text()
            self.assertIn("SHIM, removed in step 2", text)

    def test_the_header_values_are_those_of_linux(self):
        text = (builder.PORT / "include" / "sys" / "signalfd.h").read_text()
        self.assertIn("#define SFD_CLOEXEC 02000000", text)
        self.assertIn("#define SFD_NONBLOCK 04000", text)
        text = (builder.PORT / "include" / "sys" / "timerfd.h").read_text()
        for line in ("TFD_CLOEXEC 02000000", "TFD_NONBLOCK 04000", "TFD_TIMER_ABSTIME 1",
                     "TFD_TIMER_CANCEL_ON_SET 2"):
            self.assertIn(line, text)
        text = (builder.PORT / "include" / "sys" / "eventfd.h").read_text()
        for line in ("EFD_SEMAPHORE 1", "EFD_CLOEXEC 02000000", "EFD_NONBLOCK 04000"):
            self.assertIn(line, text)

    @unittest.skipUnless((cport.RELIBC / "include" / "stdio.h").exists(), "no sysroot of relibc")
    def test_the_signal_record_has_128_bytes(self):
        clang = cport.tool("clang", "llvm")
        cc = cport.target_cc(clang, "-fsyntax-only", "-idirafter", str(builder.PORT / "include"),
                             "-x", "c", "-")
        program = ("#include <sys/signalfd.h>\n"
                   "_Static_assert(sizeof(struct signalfd_siginfo) == 128, \"128 bytes\");\n")
        result = subprocess.run(cc, input=program, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless((cport.RELIBC / "include" / "stdio.h").exists(), "no sysroot of relibc")
    def test_the_flags_agree_with_the_open_flags_of_relibc(self):
        flags = (cport.RELIBC / "include" / "bits" / "open-flags.h").read_text()
        self.assertIn("#define O_CLOEXEC 524288", flags)
        self.assertIn("#define O_NONBLOCK 2048", flags)
        self.assertEqual(0o2000000, 524288)
        self.assertEqual(0o4000, 2048)


class PairTests(unittest.TestCase):
    def test_the_probe_protocol_has_the_interface_both_sides_use(self):
        tree = ET.parse(ROOT / "tests" / "wl-pair" / "probe.xml").getroot()
        interface = tree.find("interface")
        self.assertEqual(interface.get("name"), "wl_pair")
        self.assertEqual([r.get("name") for r in interface.findall("request")], ["submit", "finish"])
        self.assertEqual([e.get("name") for e in interface.findall("event")], ["result"])
        for side in ("server", "client"):
            text = (ROOT / "tests" / "wl-pair" / f"{side}.c").read_text()
            self.assertIn(f"wl-pair-{side}-protocol.h", text)
            self.assertIn("wl_shm", text)

    def test_the_server_runs_the_timer_and_the_signal_source(self):
        text = (ROOT / "tests" / "wl-pair" / "server.c").read_text()
        self.assertIn("#define TICKS 50", text)
        self.assertIn("#define TICK_MS 10", text)
        self.assertIn("wl_event_loop_add_signal(loop, SIGTERM", text)
        self.assertIn("wl_display_add_socket_auto", text)

    def test_the_client_grows_a_pool_and_sends_three_in_one_flush(self):
        text = (ROOT / "tests" / "wl-pair" / "client.c").read_text()
        self.assertIn("wl_shm_pool_resize", text)
        self.assertIn("ftruncate(fd, 2 * BUFFER_BYTES)", text)
        self.assertIn("for (i = 0; i < 3; i++)", text)


if __name__ == "__main__":
    unittest.main()
