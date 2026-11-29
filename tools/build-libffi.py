#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Build libffi 3.8.1 for the AArch64 programs that link libwayland, from its
pinned release archive, as one static library against the sysroot of relibc
(target/relibc/sysroot, `cargo xtask relibc`).

No autotools run. The sources are the AArch64 ones of Makefile.am
(src/prep_cif.c, src/types.c, src/aarch64/ffi.c, src/aarch64/sysv.S), plus
ports/libffi/closures.c, which takes the place of src/closures.c: the system has no memory
that is writable and executable at once, so ffi_closure_alloc answers NULL,
and libwayland (the one user) calls ffi_prep_cif and ffi_call alone. The
raw and Java raw APIs and the static trampolines (src/raw_api.c,
src/java_raw_api.c, src/tramp.c) are left out for the same reason.
fficonfig.h and ffi.h are written here with the values `configure` gives for
aarch64-linux (the table CONFIG and the substitutions of include/ffi.h.in).

The result is target/libffi/libffi.a, the headers ffi.h and ffitarget.h in
target/libffi/include, and the licence text target/libffi/LICENSE.

Checks after the build: the SHA-256 of the archive, the objects hold no path
of the build directory, and the names the objects leave undefined are listed
and are all defined by libc.a or libm.a of relibc."""

from hashlib import sha256
from pathlib import Path
import shutil

import cport
import pkgdesc


PACKAGE = pkgdesc.load("libffi")
VERSION = PACKAGE["version"]
SHA256 = PACKAGE["sha256"]
URL = PACKAGE["url"]
ROOT = cport.ROOT
WORK = ROOT / "target" / "libffi"
CACHE = ROOT / "target" / "libffi-src"
PORT = ROOT / "ports" / "libffi"
OUTPUT = WORK / "libffi.a"
# The files of Makefile.am (libffi_la_SOURCES, EXTRA_libffi_la_SOURCES for
# the aarch64 target) that this build compiles.
SOURCES = ["src/prep_cif.c", "src/types.c", "src/aarch64/ffi.c"]
ASSEMBLY = ["src/aarch64/sysv.S"]
# The AArch64 closure code clears the instruction cache of a trampoline with
# __builtin___clear_cache, which becomes a call of __clear_cache in the compiler's
# runtime library. No closure can exist here (ffi_closure_alloc answers NULL), so
# the call is compiled out and the object refers to no such function.
EXTRA_FLAGS = {"src/aarch64/ffi.c": ["-D__builtin___clear_cache(a,b)=((void)(a),(void)(b))"]}
# What `configure` defines for aarch64-linux-gnu in fficonfig.h.
CONFIG = """\
#define EH_FRAME_FLAGS "a"
#define HAVE_ALLOCA_H 1
#define HAVE_AS_CFI_PSEUDO_OP 1
#define HAVE_HIDDEN_VISIBILITY_ATTRIBUTE 1
#define HAVE_INT128 1
#define HAVE_INTTYPES_H 1
#define HAVE_LONG_DOUBLE 1
#define HAVE_MEMCPY 1
#define HAVE_STDINT_H 1
#define HAVE_STDIO_H 1
#define HAVE_STDLIB_H 1
#define HAVE_STRINGS_H 1
#define HAVE_STRING_H 1
#define HAVE_SYS_STAT_H 1
#define HAVE_SYS_TYPES_H 1
#define HAVE_UNISTD_H 1
#define PACKAGE "libffi"
#define PACKAGE_NAME "libffi"
#define PACKAGE_STRING "libffi {version}"
#define PACKAGE_TARNAME "libffi"
#define PACKAGE_VERSION "{version}"
#define SIZEOF_DOUBLE 8
#define SIZEOF_LONG_DOUBLE 16
#define SIZEOF_SIZE_T 8
#define STDC_HEADERS 1
#define VERSION "{version}"

/* The AH_BOTTOM block of configure.ac. */
#ifdef HAVE_HIDDEN_VISIBILITY_ATTRIBUTE
#ifdef LIBFFI_ASM
#define FFI_HIDDEN(name) .hidden name
#else
#define FFI_HIDDEN __attribute__ ((visibility ("hidden")))
#endif
#else
#ifdef LIBFFI_ASM
#define FFI_HIDDEN(name)
#else
#define FFI_HIDDEN
#endif
#endif
"""


def ffi_header(source: Path) -> str:
    """include/ffi.h.in with the substitutions `configure` makes."""
    major, minor, micro = (int(x) for x in VERSION.split("."))
    text = (source / "include" / "ffi.h.in").read_text()
    for key, value in (("VERSION", VERSION), ("TARGET", "AARCH64"), ("HAVE_LONG_DOUBLE", "1"),
                       ("FFI_VERSION_STRING", VERSION),
                       ("FFI_VERSION_NUMBER", str(major * 10000 + minor * 100 + micro)),
                       ("FFI_EXEC_TRAMPOLINE_TABLE", "0")):
        text = text.replace(f"@{key}@", value)
    return text


def main() -> None:
    libc = cport.check_sysroot()
    script = sha256(Path(__file__).read_bytes()).hexdigest()
    port = cport.tree_digest(PORT)
    stamp = WORK / "stamp"
    text = f"{VERSION} {SHA256} {script} {port} {sha256(libc.read_bytes()).hexdigest()}\n"
    if stamp.exists() and stamp.read_text() == text and OUTPUT.exists():
        print(f"libffi ready: {OUTPUT}")
        return
    archive = cport.fetch(URL, SHA256, CACHE)
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir(parents=True)
    log = WORK / "build.log"
    log.write_text("")
    source = cport.unpack(archive, WORK / "src")
    clang, ar = cport.tool("clang", "llvm"), cport.tool("llvm-ar", "llvm")
    nm_tool, lld = cport.tool("llvm-nm", "llvm"), cport.tool("ld.lld", "lld")
    include = WORK / "include"
    include.mkdir()
    (include / "ffi.h").write_text(ffi_header(source))
    shutil.copy(source / "src" / "aarch64" / "ffitarget.h", include / "ffitarget.h")
    config = WORK / "config"
    config.mkdir()
    (config / "fficonfig.h").write_text(CONFIG.replace("{version}", VERSION))
    cc = cport.target_cc(clang, "-O2", "-fvisibility=hidden", "-w",
                         f"-I{config}", f"-I{include}", f"-I{source / 'include'}",
                         f"-I{source / 'src' / 'aarch64'}")
    (WORK / "obj").mkdir()
    objects = []
    for name in SOURCES + ASSEMBLY:
        obj = WORK / "obj" / (Path(name).stem + ".o")
        cport.run(log, *cc, *EXTRA_FLAGS.get(name, []), "-c", source / name, "-o", obj)
        objects.append(obj)
    obj = WORK / "obj" / "closures.o"
    cport.run(log, *cc, "-c", PORT / "closures.c", "-o", obj)
    objects.append(obj)
    found = cport.build_path_violations(objects)
    undefined = cport.undefined_names(log, lld, nm_tool, objects, WORK)
    unresolved = [n for n in cport.missing_names(undefined, cport.libc_names(nm_tool))
                 ]
    found += [f"{n} (libc.a of relibc does not define it)" for n in unresolved]
    if found:
        raise SystemExit("libffi: " + "; ".join(found))
    print("libffi: undefined names: " + " ".join(undefined))
    OUTPUT.unlink(missing_ok=True)
    cport.run(log, ar, "rcs", OUTPUT, *objects)
    shutil.copy(source / PACKAGE["license_file"], WORK / "LICENSE")
    stamp.write_text(text)
    print(f"libffi ready: {OUTPUT}")


if __name__ == "__main__":
    main()
