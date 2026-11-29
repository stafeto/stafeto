#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Build weston 16.0.2 (plan G8v) from its pinned release archive for programs
on relibc, with no meson: libweston with the pixman renderer, the head program,
the headless backend, the kiosk shell, and the clients weston-simple-shm and
weston-simple-damage.

The root meson.build of weston requires libinput, libevdev, libdrm and
libdisplay-info unconditionally, and the backend of stafeto needs none of them,
so this script takes the file lists of the archive's meson.build files (each
list below names the file and the lines it comes from) and writes config.h
itself. tools/test_build_weston.py compares the lists with the archive.

What the build needs from the other parts of the stack (it stops when one is
missing): target/relibc/sysroot (cargo xtask relibc), target/libffi
(build-libffi.py), target/wayland (build-wayland.py: libwayland, the scanner,
the XML of wayland-protocols), target/xkbcommon (build-xkbcommon.py) and
target/pixman-posix (build-pixman.py --posix).

What it adds:

  - libdrm 2.4.133, the archive Mesa uses (tools/build-mesa.py), for
    drm_fourcc.h, xf86drm.h and xf86drm.c, whose function drmGetFormatModifierName
    names a format modifier in libweston/pixel-formats.c; the header
    generated_static_table_fourcc.h comes from the archive's own script;
  - the codes of the keys: a header of the evdev interface under BSD-2-Clause
    (its origin is named in packages/weston.toml), fetched at the commit
    INPUT_EVENT_COMMIT with its SHA-256 checked, as the sysroot has no
    <linux/input.h>; ports/weston/include/linux
    puts it under that name together with the small headers libweston includes
    (linux/types.h, asm/ioctl.h, linux/limits.h, linux/dma-buf.h);
  - the patches of ports/weston/patches, applied in order: frontend.patch (the
    head program without libinput and libdisplay-info, the kind of backend
    `stafeto`) and modules.patch (weston_load_module reads a table of modules
    linked into the program before it calls dlopen, which the system does not
    have); ports/weston/stafeto/modules.c is that table;
  - ports/weston/stafeto/backend-stafeto.h, the settings of the backend of
    stafeto, copied into include/libweston.

The modules each define an entry point with the name every module of weston
has (weston_backend_init, wet_shell_init); the build gives each object its own
name with -D (the table of modules.c names them), so the program links them all.

The results are in target/weston/: lib/libweston.a, libweston-shared.a,
libweston-protocols.a, libweston-frontend.a (the head program, the table, the
headless backend, the kiosk shell), libweston-clients.a and libdrm.a; and the
joined relocatable objects weston.o, weston-simple-shm.o and
weston-simple-damage.o, each with its libraries resolved (libwayland, libffi,
libxkbcommon, pixman, libdrm) so that what stays undefined is what relibc's
libc.a, libm.a or the local shim of ports/wayland/shim gives. missing-symbols.txt
lists the names libc.a does not define and where weston calls each.

The checks after the build: SHA-256 values of every archive, no path of the
build directory in an object, and every name a joined object leaves undefined
is in libc.a, libm.a or the shim."""

from hashlib import sha256
from pathlib import Path
import os
import re
import shutil
import subprocess
import sys

import cport
import pkgdesc


PACKAGE = pkgdesc.load("weston")
VERSION = PACKAGE["version"]
SHA256 = PACKAGE["sha256"]
URL = PACKAGE["url"]
# The release Mesa's wrap names (tools/build-mesa.py LIBDRM_*).
LIBDRM_VERSION = "2.4.133"
LIBDRM_SHA256 = "fc68f9d0ba2ea63c9432a299e14fea09fad7a8a66e8039fcd7802ca59f77b4f5"
LIBDRM_URL = f"https://dri.freedesktop.org/libdrm/libdrm-{LIBDRM_VERSION}.tar.xz"
INPUT_EVENT_COMMIT = "89aa8a94053fdd22ed716fdf424a2d10e70b3188"
INPUT_EVENT_SHA256 = "fc9c4946818cefcec359ad3a619d448c4cafffa4f8f9571894516fb980b26142"
INPUT_EVENT_URL = ("https://raw.githubusercontent.com/freebsd/freebsd-src/"
                   f"{INPUT_EVENT_COMMIT}/sys/dev/evdev/input-event-codes.h")
# The lines of the header's licence text (the block comment at its top).
INPUT_EVENT_LICENCE_LINES = 26
ROOT = cport.ROOT
WORK = ROOT / "target" / "weston"
CACHE = ROOT / "target" / "weston-src"
PORT = ROOT / "ports" / "weston"
WAYLAND = ROOT / "target" / "wayland"
LIBFFI = ROOT / "target" / "libffi"
XKBCOMMON = ROOT / "target" / "xkbcommon"
PIXMAN = ROOT / "target" / "pixman-posix"
WAYLAND_PORT = ROOT / "ports" / "wayland"

# libweston/meson.build:srcs_libweston (lines 12-70), the files of the library.
LIBWESTON = [
    "alpha-modifier", "animation", "auth", "bindings", "clipboard", "color",
    "color-properties", "color-management", "color-representation", "color-noop",
    "color-operations", "color-profile-param-builder", "compositor", "content-protection",
    "commit-timing", "data-device", "drm-formats", "fifo", "id-number-allocator", "input",
    "linux-dmabuf", "linux-explicit-synchronization", "linux-sync-file", "log",
    "noop-renderer", "output-capture", "pixel-formats", "pixman-renderer",
    "plugin-registry", "surface-state", "timeline", "touch-calibration",
    "weston-log-wayland", "weston-log-file", "weston-log-flight-rec", "weston-log",
    "weston-direct-display",
]
# libweston/desktop/meson.build (lines 1-7): libweston-desktop and its helpers.
DESKTOP = ["libweston-desktop", "client", "seat", "surface", "xwayland", "xdg-shell"]
# libweston/shell-utils/meson.build.
SHELL_UTILS = ["shell-utils"]
# shared/meson.build:srcs_libshared (lines 1-8) and `dep_matrix_c` (line 97).
SHARED = ["config-parser", "option-parser", "file-util", "os-compatibility",
          "process-util", "hash"]
MATRIX = "shared/matrix.c"
# frontend/meson.build:srcs_weston (lines 1-11) and the executable (line 41).
FRONTEND = ["main", "text-backend", "config-helpers", "weston-screenshooter"]
EXECUTABLE = "executable"
# libweston/backend-headless/meson.build (srcs_headless).
HEADLESS = "libweston/backend-headless/headless.c"
# kiosk-shell/meson.build (srcs_shell_kiosk).
KIOSK = ["kiosk-shell", "kiosk-shell-grab"]
# clients/meson.build:simple_clients, the entries 'damage' and 'shm'. The
# protocol code each takes is below.
CLIENTS = {
    "simple-shm": ("clients/simple-shm.c", ["xdg-shell", "ivi-application"]),
    "simple-damage": ("clients/simple-damage.c", ["viewporter", "xdg-shell"]),
}
# protocol/meson.build:generated_protocols for what the files above include:
# (name, kind, version). `internal` XML files are the archive's own protocol/.
PROTOCOLS = [
    ("alpha-modifier", "staging", "v1"), ("color-management", "staging", "v1"),
    ("color-representation", "staging", "v1"), ("commit-timing", "staging", "v1"),
    ("fifo", "staging", "v1"), ("input-method", "unstable", "v1"),
    ("input-timestamps", "unstable", "v1"), ("ivi-application", "internal", None),
    ("linux-dmabuf", "unstable", "v1"),
    ("linux-explicit-synchronization", "unstable", "v1"),
    ("presentation-time", "stable", None), ("pointer-constraints", "unstable", "v1"),
    ("relative-pointer", "unstable", "v1"), ("single-pixel-buffer", "staging", "v1"),
    ("tablet", "unstable", "v2"), ("tearing-control", "staging", "v1"),
    ("text-cursor-position", "internal", None), ("text-input", "unstable", "v1"),
    ("viewporter", "stable", None), ("weston-debug", "internal", None),
    ("weston-output-capture", "internal", None),
    ("weston-content-protection", "internal", None),
    ("weston-touch-calibration", "internal", None),
    ("weston-direct-display", "internal", None), ("xdg-output", "unstable", "v1"),
    ("xdg-shell", "stable", None),
]
# The names the modules give their entry points, so that one program links all
# (the table of ports/weston/stafeto/modules.c uses them).
RENAMES = {
    HEADLESS: ["-Dweston_backend_init=weston_backend_init_headless"],
}
KIOSK_RENAME = ["-Dwet_shell_init=wet_shell_init_kiosk"]
# libdrm: the sources of the library that give xf86drm.c its functions
# (meson.build `libdrm`), and the options that file reads.
LIBDRM_SOURCES = ["xf86drm.c", "xf86drmHash.c", "xf86drmRandom.c"]
LIBDRM_CONFIG = """\
#define _GNU_SOURCE 1
#define HAVE_VISIBILITY 1
#define HAVE_OPEN_MEMSTREAM 1
#define HAVE_SECURE_GETENV 0
#define MAJOR_IN_SYSMACROS 1
"""
# What config.h defines (meson.build lines 61-135 of the archive); the
# functions are those `optional_libc_funcs` tests, set when libc.a defines them.
OPTIONAL_FUNCS = ["mkostemp", "strchrnul", "initgroups", "posix_fallocate", "memfd_create"]
# Weak references: the entry point of the backend of stafeto, which a later
# part of the plan links in (ports/weston/stafeto/modules.c).
WEAK = {"weston_backend_init_stafeto"}
# Where weston calls a function that steps 1 and 2 of plan G8v add (for
# missing-symbols.txt).
USES = {
    "memfd_create": "shared/os-compatibility.c:197 and :319 (anonymous files and the sealed keymap)",
    "eventfd": "libwayland src/wayland-server.c:1306; the module thread of the stafeto backend (plan G8v, decision 8)",
    "timerfd_create": "libweston/compositor.c:10576 (repaint clock); libwayland src/event-loop.c:319",
    "timerfd_settime": "libweston/compositor.c:4290 (repaint clock); libwayland src/event-loop.c:267, :279",
    "signalfd": "frontend/main.c:5356-5362 through wl_event_loop_add_signal; libwayland src/event-loop.c",
    "flock": "libwayland src/wayland-server.c:1871 (the lock of the socket)",
    "mremap": "libwayland src/wayland-shm.c:110 (growth of a pool)",
}


def config_h(provided: set[str]) -> str:
    lines = [
        "#define _FILE_OFFSET_BITS 64", "#define _GNU_SOURCE 1",
        f'#define PACKAGE_STRING "weston {VERSION}"', f'#define PACKAGE_VERSION "{VERSION}"',
        f'#define VERSION "{VERSION}"', '#define PACKAGE_URL "https://wayland.freedesktop.org"',
        '#define PACKAGE_BUGREPORT "https://gitlab.freedesktop.org/wayland/weston/issues/"',
        '#define BINDIR "/usr/bin"', '#define DATADIR "/usr/share"',
        '#define LIBEXECDIR "/usr/libexec"', '#define MODULEDIR "/usr/lib/weston"',
        '#define LIBWESTON_MODULEDIR "/usr/lib/libweston-16"',
        '#define WESTON_NATIVE_BACKEND "headless"',
        "#define BUILD_HEADLESS_COMPOSITOR 1", "#define MAJOR_IN_SYSMACROS 1",
        "#define HAVE_BUILTIN_CLZ 1", "#define HAVE_BUILTIN_BSWAP32 1",
        "#define HAVE_BUILTIN_POPCOUNT 1",
    ]
    for name in OPTIONAL_FUNCS:
        if name in provided:
            lines.append(f"#define HAVE_{name.upper()} 1")
    return "\n".join(lines) + "\n"


def protocol_xml(entry: tuple, protocols: Path, source: Path) -> tuple[Path, str]:
    """The XML file of a protocol and the base of its generated file names
    (protocol/meson.build lines 54-71)."""
    name, kind, version = entry
    if kind == "internal":
        return source / "protocol" / f"{name}.xml", name
    if kind == "stable":
        return protocols / "stable" / name / f"{name}.xml", name
    if kind == "unstable":
        base = f"{name}-unstable-{version}"
        return protocols / "unstable" / name / f"{base}.xml", base
    base = f"{name}-{version}"
    return protocols / "staging" / name / f"{base}.xml", base


def generate_protocols(scanner: Path, source: Path, protocols: Path, out: Path, log: Path) -> list[Path]:
    """The server and client headers and the private code of each protocol; the
    list of the code files."""
    out.mkdir()
    commands = []
    code = []
    for entry in PROTOCOLS:
        xml, base = protocol_xml(entry, protocols, source)
        commands.append([scanner, "client-header", xml, out / f"{base}-client-protocol.h"])
        commands.append([scanner, "server-header", xml, out / f"{base}-server-protocol.h"])
        commands.append([scanner, "private-code", xml, out / f"{base}-protocol.c"])
        code.append(out / f"{base}-protocol.c")
    cport.run_all(log, commands)
    return code


def apply_patches(source: Path, log: Path) -> None:
    for patch in sorted((PORT / "patches").glob("*.patch")):
        cport.run(log, "patch", "-p1", "-N", "--no-backup-if-mismatch", "-s", "-i", patch, cwd=source)


def object_path(objdir: Path, group: str, path: Path | str) -> Path:
    stem = str(path).replace("/", "_")
    return objdir / f"{group}-{stem.removesuffix('.c').removesuffix('.S')}.o"


def main() -> None:
    libc = cport.check_sysroot()
    needed = [LIBFFI / "libffi.a", WAYLAND / "lib" / "libwayland-server.a",
              WAYLAND / "lib" / "libwayland-client.a", XKBCOMMON / "lib" / "libxkbcommon.a",
              PIXMAN / "libpixman.a"]
    for path in needed:
        if not path.exists():
            raise SystemExit(f"{path} is missing; build libffi, wayland, xkbcommon and pixman --posix first")
    script = sha256(Path(__file__).read_bytes()).hexdigest()
    port = cport.tree_digest(PORT)
    inputs = "".join(sha256(p.read_bytes()).hexdigest() for p in needed)
    stamp = WORK / "stamp"
    text = f"{VERSION} {SHA256} {LIBDRM_SHA256} {INPUT_EVENT_SHA256} {script} {port} {sha256(libc.read_bytes()).hexdigest()} {inputs}\n"
    if stamp.exists() and stamp.read_text() == text and (WORK / "weston.o").exists():
        print(f"weston ready: {WORK}")
        return
    archive = cport.fetch(URL, SHA256, CACHE)
    libdrm_archive = cport.fetch(LIBDRM_URL, LIBDRM_SHA256, CACHE)
    codes = cport.fetch(INPUT_EVENT_URL, INPUT_EVENT_SHA256, CACHE, "input-event-codes.h")
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir(parents=True)
    log = WORK / "build.log"
    log.write_text("")
    source = cport.unpack(archive, WORK / "src")
    drm = cport.unpack(libdrm_archive, WORK / "libdrm-src")
    apply_patches(source, log)
    shutil.copy(PORT / "stafeto" / "backend-stafeto.h", source / "include" / "libweston" / "backend-stafeto.h")

    clang, ar = cport.tool("clang", "llvm"), cport.tool("llvm-ar", "llvm")
    nm_tool, lld = cport.tool("llvm-nm", "llvm"), cport.tool("ld.lld", "lld")
    provided = cport.libc_names(nm_tool)
    wayland_provided = provided | set(cport.nm(nm_tool, "-g", "--defined-only", LIBFFI / "libffi.a"))

    # The headers of the key codes under the name of the kernel's.
    include = WORK / "include"
    (include / "linux").mkdir(parents=True)
    shutil.copy(codes, include / "linux" / "input-event-codes.h")
    codes_lines = codes.read_text().splitlines()[:INPUT_EVENT_LICENCE_LINES]
    (WORK / "COPYING.evdev-codes").write_text("\n".join(codes_lines) + "\n")
    shutil.copy(drm / "xf86drm.h", include / "xf86drm.h")
    shutil.copy(drm / "xf86drmMode.h", include / "xf86drmMode.h")
    for header in (drm / "include" / "drm").glob("*.h"):
        shutil.copy(header, include / header.name)
    shutil.copy(drm / "gen_table_fourcc.py", WORK / "gen_table_fourcc.py")
    # libdrm has no COPYING file in its release archive; the licence texts are in the
    # headings of the files, and the notice carries those of the files compiled or read here.
    (WORK / "COPYING.libdrm").write_text(libdrm_licence(drm))

    gen = WORK / "gen"
    gen.mkdir()
    (gen / "config.h").write_text(config_h(provided))
    (gen / "git-version.h").write_text(f'#define BUILD_ID "{VERSION}"\n')
    major, minor, micro = VERSION.split(".")
    version_h = (source / "include" / "libweston" / "version.h.in").read_text()
    for key, value in (("WESTON_VERSION_MAJOR", major), ("WESTON_VERSION_MINOR", minor),
                       ("WESTON_VERSION_MICRO", micro), ("WESTON_VERSION", VERSION)):
        version_h = version_h.replace(f"@{key}@", value)
    (gen / "libweston").mkdir()
    (gen / "libweston" / "version.h").write_text(version_h)
    cport.run(log, sys.executable, "-I", WORK / "gen_table_fourcc.py",
              drm / "include" / "drm" / "drm_fourcc.h", gen / "generated_static_table_fourcc.h")
    (gen / "libdrm-config.h").write_text(LIBDRM_CONFIG)

    scanner = WAYLAND / "host" / "wayland-scanner"
    protocol_code = generate_protocols(scanner, source, WAYLAND / "protocols", gen / "protocols", log)

    common = ["-O2", "-w", "-std=gnu11", "-fno-strict-aliasing", f"-I{gen}", f"-I{gen / 'protocols'}",
              f"-I{source}", f"-I{source / 'include'}", f"-I{source / 'libweston'}", f"-I{WAYLAND / 'include'}",
              f"-I{XKBCOMMON / 'include'}", f"-I{PIXMAN / 'include'}", f"-I{include}",
              f"-I{LIBFFI / 'include'}", "-idirafter", str(PORT / "include"),
              "-idirafter", str(WAYLAND_PORT / "include")]
    cc = cport.target_cc(clang, *common)
    objdir = WORK / "obj"
    objdir.mkdir()
    commands = []
    groups: dict[str, list[Path]] = {}

    def add(group: str, src: Path, *flags: str) -> None:
        obj = object_path(objdir, group, src.relative_to(source) if src.is_relative_to(source) else src.name)
        commands.append([*cc, *flags, "-c", src, "-o", obj])
        groups.setdefault(group, []).append(obj)

    for name in LIBWESTON:
        add("libweston", source / "libweston" / f"{name}.c")
    for name in DESKTOP:
        add("libweston", source / "libweston" / "desktop" / f"{name}.c")
    for name in SHELL_UTILS:
        add("libweston", source / "libweston" / "shell-utils" / f"{name}.c")
    add("libweston", source / MATRIX)
    for name in SHARED:
        add("shared", source / "shared" / f"{name}.c")
    for code in protocol_code:
        add("protocols", code)
    for name in FRONTEND + [EXECUTABLE]:
        add("frontend", source / "frontend" / f"{name}.c")
    add("frontend", source / HEADLESS, *RENAMES[HEADLESS])
    for name in KIOSK:
        add("frontend", source / "kiosk-shell" / f"{name}.c", *KIOSK_RENAME)
    add("frontend", PORT / "stafeto" / "modules.c")
    for path, _ in CLIENTS.values():
        add("clients", source / path)
    cport.run_all(log, commands)

    # libdrm: the three files, with the headers generated for them.
    drm_cc = cport.target_cc(clang, "-O2", "-w", "-std=gnu11", f"-I{drm}", f"-I{drm / 'include' / 'drm'}",
                             f"-I{gen}", "-include", str(gen / "libdrm-config.h"), f"-I{include}",
                             "-idirafter", str(PORT / "include"))
    drm_objects = []
    drm_commands = []
    for name in LIBDRM_SOURCES:
        obj = objdir / f"libdrm-{Path(name).stem}.o"
        drm_commands.append([*drm_cc, "-c", drm / name, "-o", obj])
        drm_objects.append(obj)
    cport.run_all(log, drm_commands)

    lib = WORK / "lib"
    lib.mkdir()
    for group, library in (("libweston", "libweston.a"), ("shared", "libweston-shared.a"),
                           ("protocols", "libweston-protocols.a"), ("frontend", "libweston-frontend.a"),
                           ("clients", "libweston-clients.a")):
        cport.run(log, ar, "rcs", lib / library, *groups[group])
    cport.run(log, ar, "rcs", lib / "libdrm.a", *drm_objects)

    # The joined objects: each program with its libraries resolved.
    server_libs = [WAYLAND / "lib" / "libwayland-server.a", LIBFFI / "libffi.a"]
    client_libs = [WAYLAND / "lib" / "libwayland-client.a", LIBFFI / "libffi.a"]
    shared_libs = [lib / "libweston-shared.a", lib / "libweston-protocols.a"]
    found = cport.build_path_violations([p for objs in groups.values() for p in objs] + drm_objects)
    # program name: (objects, archives, joined object)
    programs = {
        "weston": (groups["frontend"], [lib / "libweston.a", *server_libs, *shared_libs,
                                        XKBCOMMON / "lib" / "libxkbcommon.a",
                                        PIXMAN / "libpixman.a", lib / "libdrm.a"],
                   WORK / "weston.o"),
    }
    for client, (path, _) in CLIENTS.items():
        programs[client] = ([object_path(objdir, "clients", Path(path))], [*client_libs, *shared_libs],
                            WORK / f"weston-{client}.o")
    undefined_all: dict[str, list[str]] = {}
    for program, (objects, libs, joined) in programs.items():
        cport.run(log, lld, "-r", "-o", joined, *objects, *libs)
        undefined = sorted(set(cport.nm(nm_tool, "-u", joined)))
        undefined_all[program] = undefined
        print(f"weston {program}: undefined names: " + " ".join(undefined))
        shim = [WAYLAND / "lib" / "libwayland-shim.a"] if (WAYLAND / "lib" / "libwayland-shim.a").exists() else []
        stray = cport.link_check(log, lld, [joined], shim)
        if stray:
            found.append(f"{program}: a static link leaves {' '.join(stray)} undefined")

    shimmed = set()
    shim_notes = []
    for program, undefined in undefined_all.items():
        for name in cport.missing_names(undefined, wayland_provided):
            if name in WEAK:
                continue
            if name in USES:
                if name not in shimmed:
                    shimmed.add(name)
                    shim_notes.append(f"{name}: not in libc.a, used by {USES[name]}")
            else:
                found.append(f"{name} (left undefined by {program}; libc.a of relibc does not define it)")
    if found:
        raise SystemExit("weston: " + "; ".join(found))
    (WORK / "missing-symbols.txt").write_text("\n".join(sorted(shim_notes)) + ("\n" if shim_notes else ""))
    shutil.copy(source / PACKAGE["license_file"], WORK / "COPYING")
    shutil.rmtree(WORK / "libdrm-src")
    stamp.write_text(text)
    print(f"weston ready: {WORK}")


def libdrm_licence(drm: Path) -> str:
    """The licence texts of the files of libdrm this build compiles or reads
    (the three sources and the headers drm_fourcc.h and xf86drm.h): the comment of each
    that holds the permission notice, the same text once."""
    seen = []
    parts = []
    for name in LIBDRM_SOURCES + ["xf86drm.h", "include/drm/drm_fourcc.h"]:
        text = (drm / name).read_text()
        for match in re.finditer(r"/\*.*?\*/", text, re.S):
            block = match.group(0)
            if "Permission is hereby granted" in block:
                body = re.sub(r"^\s*\* ?", "", block.strip("/*").strip(), flags=re.M)
                key = re.sub(r"\s+", " ", re.sub(r"Copyright[^\n]*\n", "", body))
                if key not in seen:
                    seen.append(key)
                    parts.append(f"=== {name}\n{block}\n")
                break
    return "\n".join(parts)


if __name__ == "__main__":
    main()
