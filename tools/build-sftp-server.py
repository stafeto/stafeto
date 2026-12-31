#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Build OpenSSH's sftp-server (`/usr/libexec/sftp-server`, which the SSH server
runs for `sftp` and `scp`) from the release archive, unchanged, against relibc's
headers and the Linux AArch64 C ABI they describe.

OpenSSH's own `configure` runs with the cross compiler of the project, without
OpenSSL and zlib (the server takes no part in the protocol of SSH: it speaks SFTP
over its standard input and output). Only `sftp-server` is made, as one
relocatable object, target/sftp-server/sftp-server.o, that exports `main` alone;
tools/build-libc-so.py programs links it against libc.so.

OpenSSH is under BSD licences and freer ones (its LICENCE file): the archive is
fetched at build time with its SHA-256 checked, and the package carries the
whole LICENCE file."""

from hashlib import sha256
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import time

import build_paths
import buildlog
import netfetch
import pkgdesc


PACKAGE = pkgdesc.load("sftp-server")
VERSION = PACKAGE["version"]
SHA256 = PACKAGE["sha256"]
URL = PACKAGE["url"]
ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "target" / "sftp-server"
RELIBC = ROOT / "target" / "relibc" / "sysroot"
OUTPUT = WORK / "sftp-server.o"

# Cortex-A53 erratum 835769 (the PinePhone's A64), as BusyBox's objects.
A53_ERRATA = "-mfix-cortex-a53-835769"
# Compiler-generated async unwind rows for C frames; no outlining
# (the native Rust policy owns it).
UNWIND_CFLAGS = ("-fasynchronous-unwind-tables", "-mllvm", "-enable-machine-outliner=never")
# What `configure` cannot learn by running a program: filled in as the
# build needs them.
# Headers that relibc lacks and OpenSSH includes without using them here.
INCLUDE = ROOT / "tools" / "sftp-server" / "include"
CACHE: dict[str, str] = {}
# A constant of the Linux headers that relibc's lack, with the value of the Linux ABI: the first
# port that needs no privilege, which a compat function of the archive names and the server
# never calls.
LINUX_CONSTANTS = ("-DIPPORT_RESERVED=1024",)
CONFIGURE = (
    "--host=aarch64-linux-gnu", "--build=aarch64-apple-darwin",
    "--without-openssl", "--without-zlib", "--without-pam", "--without-hardening",
    "--without-stackprotect", "--without-rpath", "--without-pie", "--without-shadow",
    "--without-sandbox", "--disable-strip", "--disable-lastlog", "--disable-utmp",
    "--disable-utmpx", "--disable-wtmp", "--disable-wtmpx", "--disable-libutil",
    "--disable-pututline", "--disable-pututxline", "--disable-security-key",
    "--disable-pkcs11",
)

def tool(name: str, brew_formula: str | None = None) -> Path:
    if brew_formula:
        path = Path(f"/opt/homebrew/opt/{brew_formula}/bin/{name}")
        if path.exists():
            return path
    found = shutil.which(name)
    if found is None:
        raise SystemExit(f"missing {name}; install LLVM, lld and GNU Make")
    return Path(found).absolute()


def run(log: Path, *args, cwd: Path | None = None, env: dict | None = None) -> None:
    with log.open("a") as out:
        out.write("$ " + " ".join(map(str, args)) + "\n")
        out.flush()
        result = subprocess.run([str(a) for a in args], cwd=cwd, stdout=out,
                                stderr=subprocess.STDOUT, env=env)
    if result.returncode:
        buildlog.report(log, 60)
        raise SystemExit(f"command failed: {' '.join(map(str, args))}")


def ncurses_module():
    spec = importlib.util.spec_from_file_location(
        "build_ncurses", ROOT / "tools" / "build-ncurses.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> None:
    script = sha256(Path(__file__).read_bytes() + Path(build_paths.__file__).read_bytes()).hexdigest()
    libc = RELIBC / "lib" / "libc.a"
    if not (RELIBC / "include" / "stdio.h").exists() or not libc.exists():
        raise SystemExit("build relibc with cargo xtask relibc first")
    stamp = WORK / "stamp"
    headers = sha256(b"".join(p.read_bytes() for p in sorted(INCLUDE.rglob("*.h")))).hexdigest()
    text = (f"{VERSION} {SHA256} {script} {headers} "
            f"{sha256(libc.read_bytes()).hexdigest()}\n")
    if stamp.exists() and stamp.read_text() == text and OUTPUT.exists():
        print(f"sftp-server ready: {OUTPUT}")
        return
    began = time.monotonic()
    archive = WORK / f"openssh-{VERSION}.tar.gz"
    netfetch.clean(WORK, archive)
    log = WORK / "build.log"
    log.write_text("")
    netfetch.download(URL, archive, sha256=SHA256)
    with tarfile.open(archive) as members:
        members.extractall(WORK, filter="data")
    source = WORK / f"openssh-{VERSION}"
    build = WORK / "build"
    build.mkdir()
    clang, lld = tool("clang", "llvm"), tool("ld.lld", "lld")
    ar, ranlib = tool("llvm-ar", "llvm"), tool("llvm-ranlib", "llvm")
    objcopy, nm = tool("llvm-objcopy", "llvm"), tool("llvm-nm", "llvm")
    stub = WORK / "stubs.o"
    ncurses_module().stubs(log, clang, nm, libc, stub)
    cc = " ".join((str(clang), "--target=aarch64-linux-gnu", "-nostdinc",
                   f"-isystem {RELIBC / 'include'}", f"-idirafter {INCLUDE}", "-mno-outline-atomics",
                   "-fstack-protector-strong", "-ffunction-sections", "-fdata-sections",
                   A53_ERRATA, *LINUX_CONSTANTS, "-fPIC", *UNWIND_CFLAGS,
                   *build_paths.c_flags()))
    env = dict(os.environ, **CACHE, CC=cc, CFLAGS="-Os -w",
               LDFLAGS=f"-static -nostdlib --ld-path={lld} -L{RELIBC / 'lib'} {stub}",
               LIBS="-lc", AR=str(ar), RANLIB=str(ranlib))
    run(log, source / "configure", *CONFIGURE, cwd=build, env=env)
    # The compat resolver of SSHFP records needs the resolver of the C library, and the server
    # never calls it: its member of the archive is an empty object, newer than its source.
    run(log, *cc.split(), "-x", "c", "-c", "/dev/null", "-o",
        build / "openbsd-compat" / "getrrsetbyname.o")
    # A relocatable link: the Rust program links relibc and the crt, and the C
    # library of the program is libc.so. The two archives of the build tree give
    # the server's own parts.
    run(log, "make", "-j4", "sftp-server", "LIBS=",
        f"LDFLAGS=-nostdlib -r --ld-path={lld} -L. -Lopenbsd-compat", cwd=build)
    OUTPUT.unlink(missing_ok=True)
    run(log, objcopy, "--keep-global-symbol=main", build / "sftp-server", OUTPUT)
    listing = subprocess.run([str(nm), "-g", "--defined-only", str(OUTPUT)],
                             capture_output=True, text=True, check=True).stdout.split()
    if listing[-2:] != ["T", "main"] or len(listing) != 3:
        raise SystemExit(f"sftp-server.o exports more than main: {listing[:12]}")
    stamp.write_text(text)
    print(f"sftp-server ready: {OUTPUT} ({time.monotonic() - began:.0f} s)")


if __name__ == "__main__":
    main()
