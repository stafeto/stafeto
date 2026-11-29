#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Build pixman for the composition service (services/compositor) from its
pinned source archive, unchanged, as one static library.

The service is a program with no C library, so the build is freestanding:
pixman with its AArch64 NEON paths (pixman-arm-neon.c and the two assembly
files pixman-arma64-neon-asm.S and pixman-arma64-neon-asm-bilinear.S, which
the meson option `a64-neon` builds) and its portable C paths (no threads,
no timers) behind them, compiled
with the headers of ports/pixman/include standing for a C library's, and
ports/pixman/shim.c, which gives pixman the arena it allocates from and the
few functions of <math.h> and <string.h> it calls. The result is
target/pixman/libpixman.a, which lib/pixman's build script links, and
target/pixman/COPYING, the licence the notices of the package carry.

The NEON paths are the default. STAFETO_PIXMAN_PORTABLE=1 in the environment
(or `--portable` on the command line) builds the portable C paths alone, as
the first version of the service did. pixman picks its implementations when
its tables are built: for a build with USE_ARM_A64_NEON it adds the NEON one
with no test of the CPU (pixman-arm.c: "neon is a part of aarch64"), so the
choice is made here, at build time, and nothing reads /proc or the auxiliary
vector.

`--posix` builds the second variant for the programs that link relibc (weston,
plan G8v): the whole of `pixman_files` of the meson.build (the two files the
service leaves out and pixman-implementation.c as upstream has it), the same
NEON paths, compiled against the sysroot of relibc with threads and
thread-local storage as pixman's meson.build configures them for Linux
(HAVE_PTHREADS, TLS=__thread, the constructor and destructor attributes), into
target/pixman-posix/libpixman.a with the headers in target/pixman-posix/include
and COPYING. The service's build is unchanged.

pixman is under the MIT licence: the archive is fetched at build time with
its SHA-256 checked, as the other C ports are, and the notice of the package
names it. The list of the files pixman compiles is the one of its
meson.build (pixman/meson.build, `pixman_files`) without two files that the
service never reaches, each replaced by its one function in shim.c:
pixman-combine-float.c (the combiners of the wide formats, 45 KB of code) and
pixman-access-accessors.c (the access of images with accessor functions,
33 KB): the windows are 8 bits to the channel, and no image has accessors."""

from hashlib import sha256
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tarfile
from urllib.request import urlopen

import cport
import pkgdesc


PACKAGE = pkgdesc.load("pixman")
VERSION = PACKAGE["version"]
SHA256 = PACKAGE["sha256"]
URL = PACKAGE["url"]
ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "target" / "pixman"
PORT = ROOT / "ports" / "pixman"
OUTPUT = WORK / "libpixman.a"
# The portable C paths alone, with no NEON.
PORTABLE = os.environ.get("STAFETO_PIXMAN_PORTABLE") == "1" or "--portable" in sys.argv[1:]
# The AArch64 NEON paths: meson.build's `simds` entry for have_a64neon.
NEON_C = "pixman-arm-neon"
NEON_ASM = ["pixman-arma64-neon-asm", "pixman-arma64-neon-asm-bilinear"]
# The files of `pixman_files` in pixman/meson.build.
SOURCES = [
    "pixman", "pixman-access", "pixman-arm",
    "pixman-bits-image", "pixman-combine32",
    "pixman-conical-gradient", "pixman-edge", "pixman-edge-accessors",
    "pixman-fast-path", "pixman-filter", "pixman-glyph", "pixman-general",
    "pixman-gradient-walker", "pixman-image",
    "pixman-linear-gradient", "pixman-matrix", "pixman-mips", "pixman-noop",
    "pixman-ppc", "pixman-radial-gradient", "pixman-region16",
    "pixman-region32", "pixman-region64f", "pixman-riscv",
    "pixman-solid-fill", "pixman-timer", "pixman-trap", "pixman-utils",
    "pixman-x86",
]
# Cortex-A53 erratum 835769 (the PinePhone's A64), as the other objects.
A53_ERRATA = "-mfix-cortex-a53-835769"
# The second variant, for programs on relibc (`--posix`).
POSIX = "--posix" in sys.argv[1:]
POSIX_WORK = ROOT / "target" / "pixman-posix"
# The files of `pixman_files` the service build leaves to its shim.
POSIX_EXTRA = ["pixman-access-accessors", "pixman-combine-float", "pixman-implementation"]
# What pixman's meson.build writes into pixman-config.h on aarch64 Linux
# (meson.build:330, 418, 493-505, 536-562, 571-587, 590).
POSIX_CONFIG = """\
#define PACKAGE "pixman"
#define USE_ARM_A64_NEON 1
#define USE_GCC_INLINE_ASM 1
#define HAVE_PTHREADS 1
#define HAVE_SIGACTION 1
#define HAVE_MPROTECT 1
#define HAVE_GETPAGESIZE 1
#define HAVE_MMAP 1
#define HAVE_GETTIMEOFDAY 1
#define HAVE_POSIX_MEMALIGN 1
#define HAVE_SYS_MMAN_H 1
#define HAVE_FENV_H 1
#define HAVE_UNISTD_H 1
#define TLS __thread
#define TOOLCHAIN_SUPPORTS_ATTRIBUTE_CONSTRUCTOR 1
#define TOOLCHAIN_SUPPORTS_ATTRIBUTE_DESTRUCTOR 1
#define HAVE_BUILTIN_CLZ 1
#define HAVE_GCC_VECTOR_EXTENSIONS 1
#define SIZEOF_LONG 8
"""


def tool(name: str, brew_formula: str | None = None) -> Path:
    override = os.environ.get("STAFETO_C_TOOL_DIR")
    if override and (Path(override) / name).exists():
        return Path(override) / name
    if brew_formula:
        path = Path(f"/opt/homebrew/opt/{brew_formula}/bin/{name}")
        if path.exists():
            return path
    found = shutil.which(name)
    if found is None:
        raise SystemExit(f"missing {name}; install LLVM")
    return Path(found).absolute()


def run(log: Path, *args, cwd: Path | None = None) -> None:
    with log.open("a") as out:
        out.write("$ " + " ".join(map(str, args)) + "\n")
        out.flush()
        result = subprocess.run([str(a) for a in args], cwd=cwd, stdout=out,
                                stderr=subprocess.STDOUT)
    if result.returncode:
        print("\n".join(log.read_text(errors="replace").splitlines()[-60:]))
        raise SystemExit(f"command failed: {' '.join(map(str, args))}")


def main_posix() -> None:
    """The second variant: pixman on relibc for POSIX programs."""
    libc = cport.check_sysroot()
    script = sha256(Path(__file__).read_bytes()).hexdigest()
    output = POSIX_WORK / "libpixman.a"
    stamp = POSIX_WORK / "stamp"
    text = f"{VERSION} {SHA256} {script} {sha256(libc.read_bytes()).hexdigest()}\n"
    if stamp.exists() and stamp.read_text() == text and output.exists():
        print(f"pixman (posix) ready: {output}")
        return
    shutil.rmtree(POSIX_WORK, ignore_errors=True)
    POSIX_WORK.mkdir(parents=True)
    log = POSIX_WORK / "build.log"
    log.write_text("")
    archive = cport.fetch(URL, SHA256, ROOT / "target" / "pixman-src")
    source = cport.unpack(archive, POSIX_WORK / "src")
    clang, ar = tool("clang", "llvm"), tool("llvm-ar", "llvm")
    nm_tool, lld = tool("llvm-nm", "llvm"), tool("ld.lld", "lld")
    include = POSIX_WORK / "include"
    include.mkdir()
    major, minor, micro = VERSION.split(".")
    template = (source / "pixman" / "pixman-version.h.in").read_text()
    for key, value in (("MAJOR", major), ("MINOR", minor), ("MICRO", micro)):
        template = template.replace(f"@PIXMAN_VERSION_{key}@", value)
    (include / "pixman-version.h").write_text(template)
    (include / "pixman-config.h").write_text(POSIX_CONFIG)
    shutil.copy(source / "pixman" / "pixman.h", include / "pixman.h")
    shutil.copy(source / "COPYING", POSIX_WORK / "COPYING")
    cc = cport.target_cc(clang, "-O2", "-w", "-DHAVE_CONFIG_H", f"-I{include}",
                         f"-I{source / 'pixman'}")
    (POSIX_WORK / "obj").mkdir()
    objects = []
    for name in SOURCES + POSIX_EXTRA + [NEON_C]:
        obj = POSIX_WORK / "obj" / f"{name}.o"
        run(log, *cc, "-c", source / "pixman" / f"{name}.c", "-o", obj)
        objects.append(obj)
    for name in NEON_ASM:
        obj = POSIX_WORK / "obj" / f"{name}.o"
        run(log, *cc, "-c", source / "pixman" / f"{name}.S", "-o", obj)
        objects.append(obj)
    found = cport.build_path_violations(objects)
    undefined = cport.undefined_names(log, lld, nm_tool, objects, POSIX_WORK)
    print("pixman (posix): undefined names: " + " ".join(undefined))
    found += [f"{n} (libc.a or libm.a of relibc does not define it)"
              for n in cport.missing_names(undefined, cport.libc_names(nm_tool))]
    if found:
        raise SystemExit("pixman (posix): " + "; ".join(found))
    run(log, ar, "rcs", output, *objects)
    stamp.write_text(text)
    print(f"pixman (posix) ready: {output}")


def main() -> None:
    if POSIX:
        main_posix()
        return
    script = sha256(Path(__file__).read_bytes()).hexdigest()
    port = sha256(b"".join(p.read_bytes() for p in sorted(PORT.rglob("*")) if p.is_file())).hexdigest()
    stamp = WORK / "stamp"
    mode = "portable" if PORTABLE else "neon"
    text = f"{VERSION} {SHA256} {script} {port} {mode}\n"
    if stamp.exists() and stamp.read_text() == text and OUTPUT.exists():
        print(f"pixman ready: {OUTPUT}")
        return
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir(parents=True)
    log = WORK / "build.log"
    log.write_text("")
    archive = WORK / f"pixman-{VERSION}.tar.gz"
    with urlopen(URL) as response:
        archive.write_bytes(response.read())
    if sha256(archive.read_bytes()).hexdigest() != SHA256:
        raise SystemExit("the pixman source archive has an unexpected SHA-256")
    with tarfile.open(archive) as members:
        members.extractall(WORK, filter="data")
    source = WORK / f"pixman-{VERSION}"
    clang, ar = tool("clang", "llvm"), tool("llvm-ar", "llvm")
    include = WORK / "include"
    include.mkdir()
    # pixman-version.h from its template, the way meson writes it.
    major, minor, micro = VERSION.split(".")
    template = (source / "pixman" / "pixman-version.h.in").read_text()
    for key, value in (("MAJOR", major), ("MINOR", minor), ("MICRO", micro)):
        template = template.replace(f"@PIXMAN_VERSION_{key}@", value)
    (include / "pixman-version.h").write_text(template)
    shutil.copy(PORT / "pixman-config.h", include / "pixman-config.h")
    if not PORTABLE:
        # What meson's config.set10('USE_ARM_A64_NEON', true) writes.
        with (include / "pixman-config.h").open("a") as config:
            config.write("#define USE_ARM_A64_NEON 1\n")
    shutil.copy(source / "pixman" / "pixman.h", include / "pixman.h")
    shutil.copy(source / "COPYING", WORK / "COPYING")
    resource = subprocess.run([str(clang), "-print-resource-dir"], capture_output=True,
                              text=True, check=True).stdout.strip()
    cc = (str(clang), "--target=aarch64-none-elf", "-ffreestanding", "-nostdinc",
          "-isystem", str(PORT / "include"), "-isystem", f"{resource}/include",
          f"-I{include}", f"-I{source / 'pixman'}", "-DHAVE_CONFIG_H",
          "-DPIXMAN_NO_TLS", "-fno-pic", "-fno-stack-protector",
          "-ffunction-sections", "-fdata-sections", "-Os", A53_ERRATA,
          "-fasynchronous-unwind-tables", "-mllvm", "-enable-machine-outliner=never", "-w")
    (WORK / "obj").mkdir()
    objects = []
    for name in SOURCES:
        obj = WORK / "obj" / f"{name}.o"
        run(log, *cc, "-c", source / "pixman" / f"{name}.c", "-o", obj)
        objects.append(obj)
    if not PORTABLE:
        obj = WORK / "obj" / f"{NEON_C}.o"
        run(log, *cc, "-c", source / "pixman" / f"{NEON_C}.c", "-o", obj)
        objects.append(obj)
        # The assembly goes through the C preprocessor with the same flags
        # (the integrated assembler of the compiler, as meson would call it).
        for name in NEON_ASM:
            obj = WORK / "obj" / f"{name}.o"
            run(log, *cc, "-c", source / "pixman" / f"{name}.S", "-o", obj)
            objects.append(obj)
    # pixman-implementation.c through ports/pixman/implementation.c: its one cache
    # of the fast paths found is the calling thread's (shim.c, pxs_cache).
    obj = WORK / "obj" / "pixman-implementation.o"
    run(log, *cc, f"-I{PORT}", "-c", PORT / "implementation.c", "-o", obj)
    objects.append(obj)
    shim = WORK / "obj" / "shim.o"
    run(log, *cc, f"-I{PORT}", "-fno-builtin", "-fno-math-errno", "-c", PORT / "shim.c", "-o", shim)
    objects.append(shim)
    OUTPUT.unlink(missing_ok=True)
    run(log, ar, "rcs", OUTPUT, *objects)
    stamp.write_text(text)
    print(f"pixman ready: {OUTPUT}")


if __name__ == "__main__":
    main()
