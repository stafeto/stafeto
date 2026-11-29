#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Build libwayland 1.26.0 for programs that talk the Wayland protocol (weston
and its clients, plan G8v) from its pinned release archive, with no meson: the
file lists are those of src/meson.build of the archive, written below with the
line they come from, and config.h is written here.

What the build makes (target/wayland/):

  host/wayland-scanner   the scanner for the machine that builds, compiled from
                         src/scanner.c and src/wayland-util.c with the expat of
                         the host (the SDK's on macOS, libexpat1-dev on Linux);
                         src/embed.py puts the DTD into a header, as meson does
  include/               the headers of the libraries, the generated headers of
                         the core protocol, wayland-version.h
  lib/libwayland-client.a, lib/libwayland-server.a
                         for the target (AArch64 Linux against the sysroot of
                         relibc). The two archives hold the shared files
                         (wayland-util.c, connection.c, wayland-os.c,
                         wayland-protocol.c) each, so a program links one of
                         them and not both
  lib/libwayland-shim.a  only while libc.a lacks eventfd, timerfd_create,
                         timerfd_settime or signalfd (steps 1 and 2 of plan
                         G8v add them): one file of ports/wayland/shim per
                         missing name, each failing with ENOSYS. The archive
                         is no part of libc and goes when step 2 lands
  protocols/             the XML files of wayland-protocols 1.50 (the second
                         pinned archive) and its COPYING
  missing-symbols.txt    the names the libraries need that libc.a does not
                         define, and where each is used
  COPYING, COPYING.protocols

config.h follows the sysroot: a HAVE_ macro is set when libc.a defines the
function (accept4, mkostemp, posix_fallocate, memfd_create, strndup, mremap).
ports/wayland/patches holds the patch of the number of descriptors in one
message. ports/wayland/include has the shim headers <sys/eventfd.h>,
<sys/timerfd.h> and <sys/signalfd.h>, put after the sysroot's headers
(-idirafter) so the real ones win once step 2 adds them.

The checks after the build: the archives' SHA-256 values, no path of the
build directory in an object, and every name left undefined is in libc.a or
libm.a, in the shim or in the list of missing names the script writes."""

from hashlib import sha256
from pathlib import Path
import os
import shutil
import subprocess
import sys

import cport
import pkgdesc


PACKAGE = pkgdesc.load("wayland")
VERSION = PACKAGE["version"]
SHA256 = PACKAGE["sha256"]
URL = PACKAGE["url"]
PROTOCOLS_VERSION = "1.50"
PROTOCOLS_SHA256 = "4460c20cfcf68b994a5ee206ed15fc19ad312f16c96075186e83b0e3f4aa48a5"
PROTOCOLS_URL = ("https://gitlab.freedesktop.org/wayland/wayland-protocols/-/releases/"
                 f"{PROTOCOLS_VERSION}/downloads/wayland-protocols-{PROTOCOLS_VERSION}.tar.xz")
ROOT = cport.ROOT
WORK = ROOT / "target" / "wayland"
CACHE = ROOT / "target" / "wayland-src"
PORT = ROOT / "ports" / "wayland"
LIBFFI = ROOT / "target" / "libffi"

# src/meson.build, `wayland_private` (lines 108-115 of the archive's file).
PRIVATE = ["src/connection.c", "src/wayland-os.c"]
# `wayland_util` (src/meson.build:12-15).
UTIL = ["src/wayland-util.c"]
# `wayland_server` (src/meson.build:179-186); wayland-protocol.c is generated.
SERVER = ["src/wayland-server.c", "src/wayland-shm.c", "src/event-loop.c"]
# `wayland_client` (src/meson.build:222-228).
CLIENT = ["src/wayland-client.c"]
# The headers meson installs (src/meson.build, install_headers and the four
# generated ones) that programs include.
HEADERS = ["wayland-util.h", "wayland-server.h", "wayland-server-core.h",
           "wayland-client.h", "wayland-client-core.h"]
# The generated headers: output name to scanner arguments
# (src/meson.build:140-157, `generated_headers`).
GENERATED = {
    "wayland-server-protocol.h": ["server-header"],
    "wayland-server-protocol-core.h": ["server-header", "-c"],
    "wayland-client-protocol.h": ["client-header"],
    "wayland-client-protocol-core.h": ["client-header", "-c"],
}
# Functions config.h reports (meson.build `have_funcs`): the macro is set when
# libc.a of the sysroot defines the function.
HAVE_FUNCS = ["accept4", "mkostemp", "posix_fallocate", "prctl", "memfd_create", "mremap",
              "strndup", "gettid"]
# What the shim of ports/wayland/shim stands for: the function, the file, and
# the places of the Wayland stack that call it.
SHIMMED = {
    "eventfd": ("eventfd.c", "libwayland src/wayland-server.c:1306 (display terminate)"),
    "timerfd_create": ("timerfd_create.c", "libwayland src/event-loop.c:319 (timers)"),
    "timerfd_settime": ("timerfd_settime.c", "libwayland src/event-loop.c:267 and :279 (timers)"),
    "signalfd": ("signalfd.c", "libwayland src/event-loop.c:733 (signals)"),
}


def host_cc() -> str:
    return os.environ.get("CC") or shutil.which("cc") or "cc"


def config_h(provided: set[str]) -> str:
    lines = [f'#define PACKAGE "wayland"', f'#define PACKAGE_VERSION "{VERSION}"']
    for name in HAVE_FUNCS:
        if name in provided:
            lines.append(f"#define HAVE_{name.upper()} 1")
    # The target has no BSD credentials, no broken MSG_CMSG_CLOEXEC
    # (meson.build:62-77 sets them for the BSD family alone).
    lines += ["#define HAVE_XUCRED_CR_PID 0", "#define HAVE_BROKEN_MSG_CMSG_CLOEXEC 0"]
    return "\n".join(lines) + "\n"


def apply_patches(source: Path, log: Path) -> None:
    for patch in sorted((PORT / "patches").glob("*.patch")):
        cport.run(log, "patch", "-p1", "-N", "--no-backup-if-mismatch", "-s", "-i", patch, cwd=source)


def build_scanner(source: Path, include: Path, log: Path) -> Path:
    """wayland-scanner for the host: src/meson.build `wayland_scanner`."""
    host = WORK / "host"
    host.mkdir()
    (host / "config.h").write_text(f'#define PACKAGE "wayland"\n#define PACKAGE_VERSION "{VERSION}"\n')
    dtd = subprocess.run([sys.executable, "-I", str(source / "src" / "embed.py"),
                          str(source / "protocol" / "wayland.dtd"), "wayland_dtd"],
                         capture_output=True, text=True, check=True).stdout
    (host / "wayland.dtd.h").write_text(dtd)
    scanner = host / "wayland-scanner"
    cport.run(log, host_cc(), "-O1", "-include", host / "config.h", f"-I{host}", f"-I{include}",
              f"-I{source / 'src'}", f"-I{source / 'protocol'}",
              source / "src" / "scanner.c", source / "src" / "wayland-util.c",
              "-lexpat", "-o", scanner)
    return scanner


def generate(scanner: Path, source: Path, include: Path, log: Path) -> Path:
    """The generated headers and wayland-protocol.c of the core protocol."""
    xml = source / "protocol" / "wayland.xml"
    for output, args in GENERATED.items():
        cport.run(log, scanner, "-s", *args, xml, include / output)
    code = WORK / "wayland-protocol.c"
    cport.run(log, scanner, "-s", "public-code", xml, code)
    return code


def compile_all(cc: list, source: Path, sources: list, objdir: Path, log: Path, tag: str) -> list[Path]:
    objects = []
    for src in sources:
        obj = objdir / f"{tag}-{Path(src).stem}.o"
        cport.run(log, *cc, "-c", source / src, "-o", obj)
        objects.append(obj)
    return objects


def pair_test(cc: list, scanner: Path, provided: set, linkable: set, objdir: Path, log: Path,
              lld: Path, nm_tool: Path, lib: Path) -> None:
    """The host check of the pair probe (tests/wl-pair): its protocol goes through the
    scanner, the server and the client compile, and each links, as a relocatable
    object, with its library, libffi and the shim; what stays undefined is what
    libc.a gives. The objects are target/wayland/wl-pair-server.o and
    wl-pair-client.o, which the probe of a later step links into its programs."""
    tests = ROOT / "tests" / "wl-pair"
    gen = WORK / "wl-pair"
    gen.mkdir()
    xml = tests / "probe.xml"
    cport.run(log, scanner, "-s", "server-header", xml, gen / "wl-pair-server-protocol.h")
    cport.run(log, scanner, "-s", "client-header", xml, gen / "wl-pair-client-protocol.h")
    cport.run(log, scanner, "-s", "private-code", xml, gen / "wl-pair-protocol.c")
    flags = ["-DWL_PAIR_HAVE_MEMFD=1"] if "memfd_create" in provided else []
    shim = [lib / "libwayland-shim.a"] if (lib / "libwayland-shim.a").exists() else []
    code = objdir / "wl-pair-protocol.o"
    cport.run(log, *cc, f"-I{gen}", "-c", gen / "wl-pair-protocol.c", "-o", code)
    for side, library in (("server", "libwayland-server.a"), ("client", "libwayland-client.a")):
        obj = objdir / f"wl-pair-{side}.o"
        cport.run(log, *cc, *flags, f"-I{gen}", "-c", tests / f"{side}.c", "-o", obj)
        joined = WORK / f"wl-pair-{side}.o"
        cport.run(log, lld, "-r", "-o", joined, obj, code, lib / library, LIBFFI / "libffi.a")
        undefined = sorted(set(cport.nm(nm_tool, "-u", joined)))
        # The shim is only for the link check: the object keeps eventfd, signalfd and
        # timerfd_* undefined, so the C library's own functions win once they exist.
        shim_names = {n for a in shim for n in cport.nm(nm_tool, "-g", "--defined-only", a)}
        stray = cport.missing_names(undefined, linkable | shim_names)
        if stray:
            raise SystemExit(f"wl-pair {side}: names no library defines: {' '.join(stray)}")
        stray = cport.link_check(log, lld, [joined], shim)
        if stray:
            raise SystemExit(f"wl-pair {side}: a static link leaves {' '.join(stray)} undefined")
        print(f"wl-pair {side}: linked with libc.a; {len(undefined)} names left for it, "
              "and only the layer's names stay undefined")


def main() -> None:
    libc = cport.check_sysroot()
    if not (LIBFFI / "libffi.a").exists():
        raise SystemExit("build libffi first (tools/build-libffi.py)")
    script = sha256(Path(__file__).read_bytes()).hexdigest()
    port = cport.tree_digest(PORT, ROOT / "tests" / "wl-pair")
    ffi = sha256((LIBFFI / "libffi.a").read_bytes()).hexdigest()
    stamp = WORK / "stamp"
    text = (f"{VERSION} {SHA256} {PROTOCOLS_VERSION} {PROTOCOLS_SHA256} {script} {port} "
            f"{sha256(libc.read_bytes()).hexdigest()} {ffi}\n")
    if stamp.exists() and stamp.read_text() == text and (WORK / "lib" / "libwayland-server.a").exists():
        print(f"wayland ready: {WORK / 'lib'}")
        return
    archive = cport.fetch(URL, SHA256, CACHE)
    protocols_archive = cport.fetch(PROTOCOLS_URL, PROTOCOLS_SHA256, CACHE)
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir(parents=True)
    log = WORK / "build.log"
    log.write_text("")
    source = cport.unpack(archive, WORK / "src")
    protocols = cport.unpack(protocols_archive, WORK / "protocols-src")
    apply_patches(source, log)
    clang, ar = cport.tool("clang", "llvm"), cport.tool("llvm-ar", "llvm")
    nm_tool, lld = cport.tool("llvm-nm", "llvm"), cport.tool("ld.lld", "lld")
    provided = cport.libc_names(nm_tool)
    # config.h reports the functions of libc alone; the link check also takes
    # the names libffi.a defines.
    linkable = provided | set(cport.nm(nm_tool, "-g", "--defined-only", LIBFFI / "libffi.a"))

    include = WORK / "include"
    include.mkdir()
    (source / "config.h").write_text(config_h(provided))
    # wayland-version.h from its template (src/meson.build:5-17).
    major, minor, micro = VERSION.split(".")
    version_h = (source / "src" / "wayland-version.h.in").read_text()
    for key, value in (("WAYLAND_VERSION", VERSION), ("WAYLAND_VERSION_MAJOR", major),
                       ("WAYLAND_VERSION_MINOR", minor), ("WAYLAND_VERSION_MICRO", micro)):
        version_h = version_h.replace(f"@{key}@", value)
    (include / "wayland-version.h").write_text(version_h)
    scanner = build_scanner(source, include, log)
    for name in HEADERS:
        shutil.copy(source / "src" / name, include / name)
    protocol_c = generate(scanner, source, include, log)

    cc = cport.target_cc(clang, "-O2", "-w", "-std=c99", "-D_POSIX_C_SOURCE=200809L",
                         "-fvisibility=hidden", f"-I{source}", f"-I{include}",
                         f"-I{source / 'src'}", f"-I{LIBFFI / 'include'}",
                         "-idirafter", str(PORT / "include"))
    objdir = WORK / "obj"
    objdir.mkdir()
    common = compile_all(cc, source, UTIL + PRIVATE, objdir, log, "common")
    obj = objdir / "common-wayland-protocol.o"
    cport.run(log, *cc, "-c", protocol_c, "-o", obj)
    common.append(obj)
    server = compile_all(cc, source, SERVER, objdir, log, "server")
    client = compile_all(cc, source, CLIENT, objdir, log, "client")

    lib = WORK / "lib"
    lib.mkdir()
    cport.run(log, ar, "rcs", lib / "libwayland-server.a", *common, *server)
    cport.run(log, ar, "rcs", lib / "libwayland-client.a", *common, *client)

    found = cport.build_path_violations(common + server + client)
    needed = set()
    for name, members in (("server", common + server), ("client", common + client)):
        undefined = cport.undefined_names(log, lld, nm_tool, members, WORK)
        needed |= set(undefined)
        print(f"wayland {name}: undefined names: " + " ".join(undefined))
    missing = sorted(n for n in cport.missing_names(sorted(needed), linkable))
    shim_objects = []
    notes = []
    for name in missing:
        if name in SHIMMED:
            file, where = SHIMMED[name]
            obj = objdir / f"shim-{name}.o"
            cport.run(log, *cc, "-c", PORT / "shim" / file, "-o", obj)
            shim_objects.append(obj)
            notes.append(f"{name}: not in libc.a, used by {where}; the shim of ports/wayland/shim answers ENOSYS")
        else:
            found.append(f"{name} (not in libc.a and no shim stands for it)")
    if shim_objects:
        cport.run(log, ar, "rcs", lib / "libwayland-shim.a", *shim_objects)
    if found:
        raise SystemExit("wayland: " + "; ".join(found))
    (WORK / "missing-symbols.txt").write_text("\n".join(notes) + ("\n" if notes else ""))
    pair_test(cc, scanner, provided, linkable, objdir, log, lld, nm_tool, lib)

    # The XML files of wayland-protocols and the licence texts.
    shutil.copytree(protocols, WORK / "protocols", ignore=shutil.ignore_patterns("tests", "include"))
    shutil.copy(protocols / "COPYING", WORK / "COPYING.protocols")
    shutil.copy(source / PACKAGE["license_file"], WORK / "COPYING")
    shutil.rmtree(WORK / "protocols-src")
    stamp.write_text(text)
    print(f"wayland ready: {lib}")


if __name__ == "__main__":
    main()
