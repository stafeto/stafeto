#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Build F-Stack's libfstack.a (the TCP/IP stack of FreeBSD 15 in user
space) for stafeto, with the project's clang for AArch64.

The archive of the pinned commit is fetched with the SHA-256 of its tar
stream checked and unpacked under target/f-stack/source. ports/f-stack/
stafeto.patch is applied to it: a branch HOST_OS=stafeto of lib/Makefile
that takes no DPDK and builds the host layer of ports/f-stack in place of
F-Stack's DPDK files, and the few host files that named DPDK. The files of
the FreeBSD stack compile against F-Stack's own headers only (no libc); the
host files compile against relibc. The result is target/f-stack/libfstack.a
with the stack's own symbols made local, except the API (ff_api.symlist,
the ff_* names of the host files and the names ff_stafeto_*), the headers a
program needs under target/f-stack/include, and the probe of the stack
joined with the library (target/f-stack/fstack-probe.o, which
tools/build-libc-so.py programs links).

Each build counts the licences of the files it compiled (the sources and
every header they included, from the compiler's dependency files), by the
SPDX line of each file and by its text where it has none, writes the table
to target/f-stack/licences.txt (`tools/build-fstack.py licenses` prints
it), collects the copyright lines and terms at the start of those files
into target/f-stack/NOTICES (each distinct text once, with the files that
carry it), and fails when the files with the advertising clause of the
four-clause BSD licence are other than ADVERTISING_FILES. Then the unpacked
tree and the archive go (`--keep` keeps them, and `--again` rebuilds a kept
tree in place after a change of the port)."""

from hashlib import sha256
import gzip
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import time
import tomllib

import importlib.util
import build_paths
import buildlog
import netfetch
import pkgdesc


PACKAGE = pkgdesc.load("f-stack")
VERSION = PACKAGE["version"]
SHA256 = PACKAGE["sha256"]
URL = PACKAGE["url"]
ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "target" / "f-stack"
SOURCE = WORK / "source"
RELIBC = ROOT / "target" / "relibc" / "sysroot"
PORT = ROOT / "ports" / "f-stack"
# The build of the measurement of the packet path (STAFETO_TRACE=1): the host layer
# with the time stamps (ports/f-stack/ff_stafeto_if.c), for `cargo xtask net-trace`.
TRACE = bool(os.environ.get("STAFETO_TRACE"))
# Prototype: see docs/design/fast-sendfile.md for outstanding ownership tests.
SENDFILE = os.environ.get("STAFETO_FAST_SENDFILE") == "1"
FILE_TEST = os.environ.get("STAFETO_FILE_TEST") == "1"
if FILE_TEST and not SENDFILE:
    sys.exit("STAFETO_FILE_TEST requires STAFETO_FAST_SENDFILE=1")
FAST_INCLUDE = ROOT / "lib" / "posix-crt" / "include"
VNET_INCLUDE = ROOT / "lib" / "virtio-net" / "include"
PATCH = PORT / "stafeto.patch"
# The files of ports/f-stack that go into lib/ of the tree.
OWN = ("ff_stafeto_if.c", "ff_stafeto_rte.h", "ff_stafeto.h",
       "ff_stafeto_file.h", "ff_stafeto_file_test.h", "ff_stafeto_round.h")
OUTPUT = WORK / "libfstack.a"
INCLUDE = WORK / "include"
# The headers of F-Stack a program includes, as the build without
# thread-local storage has them: install() drops `__thread` from ff_api.h,
# whose `pcurthread` is a plain variable in the library.
HEADERS = ("ff_api.h", "ff_event.h", "ff_errno.h", "ff_flow_map.h", "ff_stafeto.h")
# The probe of the stack on its loopback (tests/fstack-probe), one object
# with the library that exports `main` alone, for tools/build-libc-so.py
# programs.
PROBE_SOURCES = (ROOT / "tests" / "fstack-probe" / "main.c",
                 ROOT / "tests" / "fstack-probe" / "device.c")
PROBE = WORK / "fstack-probe.o"
# The table through which the POSIX layer reaches the stack (ports/f-stack/
# ff_stafeto_glue.c) and the probe of the layer's sockets built on it
# (tests/fstack-probe/layer.c): objects a program links beside libfstack.a
# and libvirtio_net.a.
GLUE_SOURCE = PORT / "ff_stafeto_glue.c"
LAYER_SOURCE = ROOT / "tests" / "fstack-probe" / "layer.c"
GLUE = WORK / "ff_stafeto_glue.o"
LAYER = WORK / "fast-layer.o"
# The copyright lines and terms of the files the build compiled.
NOTICES = WORK / "NOTICES"
DESCRIPTION = ROOT / "packages" / "f-stack.toml"
# What the tree needs to build: the library, its make fragments and the
# FreeBSD sources, with the licence and the sample settings.
MEMBERS = ("lib/", "mk/", "freebsd/", "LICENSE")
# Cortex-A53 erratum 835769 (the PinePhone's A64), as BusyBox's objects.
A53_ERRATA = "-mfix-cortex-a53-835769"
# The options of F-Stack's Makefile that stay off: IPv6, netgraph, ipfw,
# the extra TCP stacks and their high-precision timer system, the kernel
# NIC interface, the page array and the coexistence with a host stack.
OPTIONS_OFF = ("FF_KNI", "FF_NETGRAPH", "FF_IPFW", "FF_INET6", "FF_TCPHPTS",
               "FF_EXTRA_TCP_STACKS", "FF_USE_PAGE_ARRAY", "FF_KERNEL_COEXIST",
               "FF_ZC_SEND", "FF_ZC_RECV", "FF_IPSEC")


def tool(name: str, brew_formula: str | None = None) -> Path:
    if brew_formula:
        path = Path(f"/opt/homebrew/opt/{brew_formula}/bin/{name}")
        if path.exists():
            return path
    found = shutil.which(name)
    if found is None:
        raise SystemExit(f"missing {name}; install LLVM, lld and GNU Make")
    return Path(found).absolute()


def make_tool() -> Path:
    """GNU Make 4 where the host has it as gmake (macOS keeps 3.81 as make)."""
    for name in ("gmake", "make"):
        found = shutil.which(name)
        if found:
            return Path(found)
    raise SystemExit("missing GNU Make")


def run(log: Path, *args, cwd: Path | None = None, env: dict | None = None) -> None:
    with log.open("a") as out:
        out.write("$ " + " ".join(map(str, args)) + "\n")
        out.flush()
        result = subprocess.run([str(a) for a in args], cwd=cwd, stdout=out,
                                stderr=subprocess.STDOUT, env=env)
    if result.returncode:
        buildlog.report(log, 80)
        raise SystemExit(f"command failed: {' '.join(map(str, args))}")


def relibc_commit() -> str:
    """The relibc commit tools/build-relibc.py pins, for the stamp."""
    spec = importlib.util.spec_from_file_location(
        "build_relibc", ROOT / "tools" / "build-relibc.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.COMMIT


def stamp_text() -> str:
    script = sha256(Path(__file__).read_bytes() + Path(build_paths.__file__).read_bytes()).hexdigest()
    own = sha256(b"".join((PORT / name).read_bytes()
                          for name in (*OWN, "stafeto.patch", "fstack.ini")))
    own.update(b"".join(source.read_bytes() for source in PROBE_SOURCES))
    own.update(GLUE_SOURCE.read_bytes() + LAYER_SOURCE.read_bytes())
    own.update(DESCRIPTION.read_bytes())
    return (f"{VERSION} {SHA256} {script} {own.hexdigest()} relibc {relibc_commit()}"
            f"{' trace' if TRACE else ''}{' sendfile' if SENDFILE else ''}"
            f"{' file-test' if FILE_TEST else ''}\n")


def patched_files() -> list[str]:
    """The files of the tree stafeto.patch changes."""
    return [line.split()[1].split("/", 1)[1] for line in PATCH.read_text().splitlines()
            if line.startswith("+++ ")]


def unpack(log: Path, again: bool = False) -> None:
    """The pinned tree under SOURCE, patched, with the files of the port.
    `again` takes back only the files the patch changes, for a rebuild of
    the tree in place (the objects of make stay)."""
    archive = WORK / "f-stack.tar.gz"
    # SHA256 is of the tar inside, which stays when GitHub compresses it anew.
    netfetch.download(URL, archive,
                      check=lambda file: sha256(gzip.decompress(file.read_bytes())).hexdigest() == SHA256)
    tar = gzip.decompress(archive.read_bytes())
    if again:
        with tarfile.open(fileobj=io.BytesIO(tar)) as members:
            top = members.getnames()[0].split("/")[0]
            for name in patched_files():
                member = members.getmember(f"{top}/{name}")
                (SOURCE / name).write_bytes(members.extractfile(member).read())
        run(log, "patch", "-p1", "--no-backup-if-mismatch", "-i", PATCH, cwd=SOURCE)
        for name in OWN:
            shutil.copyfile(PORT / name, SOURCE / "lib" / name)
        return
    shutil.rmtree(SOURCE, ignore_errors=True)
    staging = WORK / "staging"
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir()
    with tarfile.open(fileobj=io.BytesIO(tar)) as members:
        top = members.getnames()[0].split("/")[0]
        wanted = [m for m in members.getmembers()
                  if any(m.name == f"{top}/{p}" or m.name.startswith(f"{top}/{p}")
                         for p in MEMBERS)]
        members.extractall(staging, members=wanted, filter="data")
    (staging / top).rename(SOURCE)
    staging.rmdir()
    run(log, "patch", "-p1", "--no-backup-if-mismatch", "-i", PATCH, cwd=SOURCE)
    for name in OWN:
        shutil.copyfile(PORT / name, SOURCE / "lib" / name)


def build(log: Path, jobs: int) -> None:
    if not (RELIBC / "include" / "stdio.h").exists():
        raise SystemExit("build relibc with cargo xtask relibc first")
    clang, lld = tool("clang", "llvm"), tool("ld.lld", "lld")
    ar, nm = tool("llvm-ar", "llvm"), tool("llvm-nm", "llvm")
    objcopy = tool("llvm-objcopy", "llvm")
    # The compiler of both halves: the target and the code generation of the
    # programs of the system. The FreeBSD half adds -nostdinc and its own
    # headers (lib/Makefile); the host half adds relibc's.
    cc = " ".join((str(clang), "--target=aarch64-linux-gnu", "-mno-outline-atomics",
                   "-fstack-protector-strong", "-ffunction-sections", "-fdata-sections",
                   A53_ERRATA, "-fPIC", "-MD", *build_paths.c_flags()))
    if FILE_TEST:
        cc += " -DSTAFETO_FILE_TEST"
    # The host half also reads the claim of the second device
    # (<stafeto/fast.h>) and the library of its driver (vnet.h).
    host = " ".join(("-O2", "-nostdinc", f"-isystem {RELIBC / 'include'}",
                     f"-isystem {FAST_INCLUDE}", f"-isystem {VNET_INCLUDE}", "-Wno-error"))
    if TRACE:
        host += " -DSTAFETO_TRACE"
    variables = [f"{option}=1" if SENDFILE and option == "FF_ZC_SEND" else f"{option}="
                 for option in OPTIONS_OFF]
    variables += [
        "HOST_OS=stafeto", "TGT_OS=stafeto", "MACHINE_CPUARCH=arm64", "COMPILER_TYPE=clang",
        f"CC={cc}", f"LD={lld}", f"AR={ar}", f"NM={nm}", f"OBJCOPY={objcopy}",
        f"STAFETO_HOST_CFLAGS={host}", "FF_LOOPBACK_SUPPORT=1", "WERROR=", "MK_SSP=no",
        # FreeBSD's generators of the kobj and vnode headers, run by GNU awk
        # where the host has it (the awk F-Stack is built with on Linux).
        f"AWK={shutil.which('gawk') or 'awk'}",
    ]
    run(log, make_tool(), f"-j{jobs}", "-C", SOURCE / "lib", *variables, "libfstack.a")


def install() -> None:
    shutil.copyfile(SOURCE / "lib" / "libfstack.a", OUTPUT)
    shutil.rmtree(INCLUDE, ignore_errors=True)
    INCLUDE.mkdir()
    for name in HEADERS:
        text = (SOURCE / "lib" / name).read_text()
        if name == "ff_api.h":
            tls = "extern __thread struct thread *pcurthread;"
            if text.count(tls) != 1:
                raise SystemExit("ff_api.h: the declaration of pcurthread changed")
            text = text.replace(tls, "extern struct thread *pcurthread;")
        (INCLUDE / name).write_text(text)
    # F-Stack's licence and the acknowledgements of the advertising clauses
    # the build carries, for the image's FSTACK-LICENSE.
    shutil.copyfile(SOURCE / "LICENSE", WORK / "LICENSE")
    (WORK / "ACKNOWLEDGEMENTS").write_text(
        "Files of the build under the four-clause BSD licence ask for these\n"
        "acknowledgements:\n" + "".join(
            f"  {path}: This product includes software developed by {who}.\n"
            for path, who in sorted(ADVERTISING_FILES.items()))
        + "\nfreebsd/kern/md5c.c and freebsd/sys/md5.h: derived from the RSA Data Security,\n"
        "Inc. MD5 Message-Digest Algorithm.\n")


def probe(log: Path) -> None:
    """tests/fstack-probe joined with the library into one object that
    exports `main`: a name of the host layer the library keeps local is
    missing here, and the link of the program fails. The probe of the
    device also reads <stafeto/fast.h> and vnet.h; the program is linked
    with libvirtio_net.a."""
    clang, lld = tool("clang", "llvm"), tool("ld.lld", "lld")
    objcopy = tool("llvm-objcopy", "llvm")
    objects = []
    for source in PROBE_SOURCES:
        out = WORK / f"fstack-probe-{source.stem}.o"
        run(log, clang, "--target=aarch64-linux-gnu", "-nostdinc", "-isystem", RELIBC / "include",
            "-isystem", FAST_INCLUDE, "-isystem", VNET_INCLUDE,
            "-I", INCLUDE, "-mno-outline-atomics", "-fstack-protector-strong", "-ffunction-sections",
            "-fdata-sections", A53_ERRATA, "-fPIC", "-fno-builtin", "-O2", "-Wall", "-Werror",
            *(["-DSTAFETO_FILE_TEST"] if FILE_TEST else []), "-c", source, "-o", out)
        objects.append(out)
    joined = WORK / "fstack-probe.ro"
    run(log, lld, "-r", "-o", joined, *objects, OUTPUT)
    PROBE.unlink(missing_ok=True)
    run(log, objcopy, "--keep-global-symbol=main", joined, PROBE)
    joined.unlink()


def glue(log: Path) -> None:
    """The glue of the table and the probe of the layer, each one object
    (-fno-builtin for the probe: every checked operation stays)."""
    clang = tool("clang", "llvm")
    flags = []
    if SENDFILE:
        values = re.findall(r"^net\.inet\.tcp\.sendspace=(\d+)$",
                            (PORT / "fstack.ini").read_text(), re.MULTILINE)
        if len(values) != 1 or not 0 < int(values[0]) <= 0x7fffffff:
            sys.exit("fast sendfile requires one positive TCP sendspace in fstack.ini")
        flags = ["-DSTAFETO_FAST_SENDFILE", f"-DSTAFETO_SENDSPACE={int(values[0])}"]
    for source, out in ((GLUE_SOURCE, GLUE), (LAYER_SOURCE, LAYER)):
        run(log, clang, "--target=aarch64-linux-gnu", "-nostdinc", "-isystem", RELIBC / "include",
            "-isystem", FAST_INCLUDE, "-isystem", VNET_INCLUDE,
            "-I", INCLUDE, "-mno-outline-atomics", "-fstack-protector-strong", "-ffunction-sections",
            "-fdata-sections", A53_ERRATA, "-fPIC", "-fno-builtin", "-O2", "-Wall", "-Werror",
            *flags, "-c", source, "-o", out)


def main() -> None:
    WORK.mkdir(parents=True, exist_ok=True)
    jobs = os.cpu_count() or 4
    args = sys.argv[1:]
    if args == ["licenses"]:
        print((WORK / "licences.txt").read_text(), end="")
        return
    if args not in ([], ["--keep"], ["--again"]):
        raise SystemExit("usage: build-fstack.py [--keep | --again | licenses]")
    again = args == ["--again"]
    text = stamp_text()
    stamp = WORK / "stamp"
    if (not again and stamp.exists() and stamp.read_text() == text and PROBE.exists()
            and GLUE.exists() and LAYER.exists() and NOTICES.exists()):
        print(f"f-stack ready: {OUTPUT}")
        return
    stamp.unlink(missing_ok=True)
    log = WORK / "build.log"
    log.write_text("")
    started = time.monotonic()
    unpack(log, again and SOURCE.exists())
    build(log, jobs)
    install()
    probe(log)
    glue(log)
    (WORK / "build-seconds").write_text(f"{time.monotonic() - started:.0f}\n")
    licenses()
    if not args:
        shutil.rmtree(SOURCE)
        (WORK / "f-stack.tar.gz").unlink()
    stamp.write_text(text)
    print(f"f-stack ready: {OUTPUT}")


# The words that name the licence of a file without an SPDX line.
ADVERTISING = re.compile(r"All advertising materials mentioning|This product includes software developed by", re.I)
NEITHER = re.compile(r"Neither the name|may not be used to endorse or promote|may be used to endorse or promote", re.I)
REDISTRIBUTION = re.compile(r"Redistribution and use in source and binary forms", re.I)
SPDX = re.compile(r"SPDX-License-Identifier:\s*([^*\n]+?)\s*(\*/)?$", re.M)


# The files of the build that carry the advertising clause of the
# four-clause BSD licence, each with the acknowledgement it asks for. The
# clauses of the University of California were rescinded in 1999; the
# others stand, and the image's note FSTACK-LICENSE carries them. A file
# that joins or leaves this list stops `licenses`.
ADVERTISING_FILES = {
    "freebsd/arm64/arm64/in_cksum.c": "the University of California, Berkeley and its contributors",
    "freebsd/netinet/tcp_sack.c": "the University of California, Berkeley and its contributors",
    "freebsd/sys/kernel.h": "the University of California, Berkeley and its contributors",
    "lib/ff_init_main.c": "the University of California, Berkeley and its contributors",
    "freebsd/net/bridgestp.h": "Wasabi Systems, Inc. for the NetBSD Project",
    "freebsd/net/if_bridge.c": "Wasabi Systems, Inc. for the NetBSD Project",
    "freebsd/net/if_bridgevar.h": "Wasabi Systems, Inc. for the NetBSD Project",
    "freebsd/net/if_media.c": "Jonathan Stone and Jason R. Thorpe for the NetBSD Project",
    "freebsd/net/if_media.h": "Jonathan Stone and Jason R. Thorpe for the NetBSD Project",
    "freebsd/sys/_pthreadtypes.h": "Chris Provenzano",
    "freebsd/sys/bus_dma.h": "Christopher G. Demetriou for the NetBSD Project",
    "lib/machine_include/machine/bus.h": "Christopher G. Demetriou for the NetBSD Project",
    "freebsd/sys/link_elf.h": "Paul Kranenburg",
    "freebsd/sys/priority.h": "Henrik Vestergaard Draboel",
    "freebsd/sys/rtprio.h": "Henrik Vestergaard Draboel",
    "freebsd/sys/sched.h": "HD Associates, Inc and Jukka Antero Ukkonen",
}


# The licences each result of `licence_of` stands for. A result outside the
# table fails `licenses`. "BSD-2-Clause-FreeBSD" is the old name of an SPDX
# line whose files carry the two clauses alone.
TAGS = {
    "BSD-2-Clause": ("BSD-2-Clause",),
    "BSD-2-Clause (no SPDX line)": ("BSD-2-Clause",),
    "BSD-2-Clause-FreeBSD": ("BSD-2-Clause",),
    "BSD-3-Clause": ("BSD-3-Clause",),
    "BSD-3-Clause (no SPDX line)": ("BSD-3-Clause",),
    "(BSD-3-Clause AND MIT-CMU)": ("BSD-3-Clause", "MIT-CMU"),
    "advertising clause": ("BSD-4-Clause",),
    "Beerware": ("Beerware",),
    "ISC": ("ISC",),
    "MIT": ("MIT",),
    "MIT-CMU": ("MIT-CMU",),
    "RSA-MD": ("RSA-MD",),
    "no notice": (),
}

# The files whose notice the SPDX line or the BSD text leaves out, each
# read and classified here: every licence the file carries. A file with a
# notice of its own that is missing here fails `licenses`.
_MIT_INSTITUTE = ("HPND",)
FILE_LICENCES = {
    # The University of Delaware's notice (David L. Mills).
    "freebsd/kern/kern_ntptime.c": ("NTP",),
    "freebsd/sys/timex.h": ("NTP",),
    # Data tables the header says cannot be copyrighted.
    "freebsd/libkern/bcd.c": (),
    # The permission notice of the Massachusetts Institute of Technology.
    "freebsd/libkern/inet_ntoa.c": _MIT_INSTITUTE,
    "freebsd/net/if_mib.h": _MIT_INSTITUTE,
    "freebsd/net/if_vlan.c": _MIT_INSTITUTE,
    "freebsd/net/if_vlan_var.h": _MIT_INSTITUTE,
    "freebsd/netinet/in_rmx.c": _MIT_INSTITUTE,
    "lib/machine_include/machine/resource.h": _MIT_INSTITUTE,
    # OpenBSD's ISC notices.
    "freebsd/libkern/strlcpy.c": ("ISC",),
    "freebsd/net/if_lagg.h": ("ISC",),
    # "This source may be freely distributed" (Julian Onions).
    "freebsd/net/if_tun.h": ("LicenseRef-Julian-Onions",),
    # A second notice under the SPDX line or beside the BSD text.
    "freebsd/netlink/netlink.h": ("BSD-2-Clause", "LicenseRef-Internet-Society"),
    "freebsd/opencrypto/cryptodev.h": ("BSD-3-Clause", "LicenseRef-Angelos-Keromytis"),
    "freebsd/vm/pmap.h": ("BSD-3-Clause", "MIT-CMU"),
    # A clause of no endorsement under an SPDX line of two clauses.
    "freebsd/sys/aio.h": ("BSD-3-Clause",),
    "freebsd/sys/lock.h": ("BSD-3-Clause",),
    # A licence named without its text: inih's "New BSD license" and the "BSD License" of
    # Intel's tables beside Gary S. Brown's "as desired without restriction".
    "lib/ff_ini_parser.c": ("BSD-3-Clause",),
    "lib/ff_ini_parser.h": ("BSD-3-Clause",),
    "freebsd/libkern/gsb_crc32.c": ("BSD-3-Clause",),
    "freebsd/sys/gsb_crc32.h": (),
    # The public domain, in the authors' words; the files of libalias carry the BSD text too.
    "freebsd/libkern/jenkins_hash.c": (),
    "freebsd/opencrypto/_cryptodev.h": (),
    "freebsd/sys/_maxphys.h": (),
    "freebsd/sys/_seqc.h": (),
    "freebsd/sys/fnv_hash.h": (),
    "freebsd/netinet/libalias/alias.h": ("BSD-2-Clause",),
    "freebsd/netinet/libalias/alias_local.h": ("BSD-2-Clause",),
    # It names "a BSD licensed implementation" in its account of the project.
    "freebsd/netinet/libalias/alias_sctp.c": ("BSD-2-Clause",),
}

# The licences of the port's own files among those compiled.
OWN_LICENCES = ("MIT",)

# The words of a grant other than the BSD one, the licences that are such a
# grant, and the words that name a licence or give one without its text. A
# file with any of them that its tag does not account for needs a line above.
GRANT = re.compile(r"permission is hereby granted, free of charge"
                   r"|permission (is hereby|to (use|copy|modify|distribute))|free of charge"
                   r"|freely (distributed|redistributable|used)", re.I)
GRANTED = {"ISC", "MIT", "MIT-CMU"}
NAMED = re.compile(r"(released|licen[cs]ed|distributed) (under|subject to)|\bBSD licen[cs]e"
                   r"|public domain|without restriction|\bCC0\b", re.I)


def second_notice(tags: tuple[str, ...], text: str) -> str | None:
    """What `text`, the comments' stars and line breaks folded, holds beyond
    the licences `tags` of its SPDX line or BSD text."""
    grants = len(GRANT.findall(text))
    if GRANTED.intersection(tags):
        if grants > 1:
            return "a second grant"
        if not any(t.startswith("BSD") for t in tags) and REDISTRIBUTION.search(text):
            return "the BSD terms"
    elif grants:
        return "a second grant"
    if tags and set(tags) <= {"BSD-2-Clause"} and NEITHER.search(text):
        return "a clause of no endorsement"
    if NAMED.search(text):
        return "a licence named in words"
    return None


def licences_of(name: str, path: Path) -> tuple[str, ...]:
    """The licences of the compiled file `name`; SystemExit for a notice
    that no table classifies."""
    if name in FILE_LICENCES:
        return FILE_LICENCES[name]
    found = licence_of(path)
    if found not in TAGS:
        raise SystemExit(f"{name}: unclassified notice ({found}): read it and add the file "
                         "to FILE_LICENCES of tools/build-fstack.py")
    text = re.sub(r"\n[ \t]*\*+", " ", path.read_text(errors="replace"))
    more = second_notice(TAGS[found], re.sub(r"\s+", " ", text))
    if more:
        raise SystemExit(f"{name}: {more} beside {found}: read it and add the file "
                         "to FILE_LICENCES of tools/build-fstack.py")
    return TAGS[found]


def check_expression(used: set[str], description: str) -> None:
    """The licence of packages/f-stack.toml names exactly `used`."""
    named = set(tomllib.loads(description)["license"].split(" AND "))
    if named != used:
        raise SystemExit(f"packages/f-stack.toml: license misses {sorted(used - named)} and names "
                         f"{sorted(named - used)} that no compiled file carries; packages/nginx-fast.toml "
                         "carries the same list")


def compiled_files() -> list[Path]:
    """Every file the build compiled: the sources and the headers each
    included, from the dependency files of the compiler (-MD)."""
    files = set()
    for depend in (SOURCE / "lib").glob("*.d"):
        text = depend.read_text().replace("\\\n", " ")
        for name in text.split(":", 1)[1].split():
            path = (SOURCE / "lib" / name).resolve()
            if path.is_relative_to(SOURCE.resolve()):
                files.add(path)
    return sorted(files)


def licence_of(path: Path) -> str:
    """The SPDX line of the file or, where it has none, the licence its
    text names; the advertising clause marks the four-clause form."""
    head = "\n".join(path.read_text(errors="replace").splitlines()[:80])
    if ADVERTISING.search(head):
        return "advertising clause"
    found = SPDX.search(head)
    if found:
        return found.group(1).strip()
    if REDISTRIBUTION.search(head):
        return "BSD-3-Clause (no SPDX line)" if NEITHER.search(head) else "BSD-2-Clause (no SPDX line)"
    if "copyright" in head.lower():
        return "other notice"
    return "no notice"


def licenses() -> None:
    """The licences of the files the build compiled, into licences.txt."""
    files = compiled_files()
    if not files:
        raise SystemExit("no dependency files: the build compiled nothing")
    counts: dict[str, list[Path]] = {}
    for path in files:
        counts.setdefault(licence_of(path), []).append(path)
    root = SOURCE.resolve()
    used = set(OWN_LICENCES)
    for path in files:
        used.update(licences_of(path.relative_to(root).as_posix(), path))
    sources = sum(1 for p in files if p.suffix in (".c", ".S"))
    lines = [f"f-stack: {len(files)} files compiled, {sources} of them sources"]
    for name, paths in sorted(counts.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        lines.append(f"  {len(paths):4} {name}")
    for name in ("advertising clause", "other notice"):
        for path in counts.get(name, []):
            lines.append(f"  {name}: {path.relative_to(root)}")
    (WORK / "licences.txt").write_text("\n".join(lines) + "\n")
    text, bare = file_notices(root, files)
    NOTICES.write_text(
        "Copyright lines and terms at the start of the files of F-Stack that the build\n"
        "compiled, each distinct text once with the files that carry it.\n\n" + text
        + "==== f-stack files with no copyright line or terms of their own ====\n\n"
        "Generated by the build, or too small to carry a notice:\n\n"
        + "".join(f"  {name}\n" for name in bare))
    found = {str(p.relative_to(root)) for p in counts.get("advertising clause", [])}
    if found != set(ADVERTISING_FILES):
        raise SystemExit(f"the files with the advertising clause changed: new "
                         f"{sorted(found - set(ADVERTISING_FILES))}, gone "
                         f"{sorted(set(ADVERTISING_FILES) - found)}")
    check_expression(used, DESCRIPTION.read_text())


def file_notices(root: Path, paths: list[Path]) -> tuple[str, list[str]]:
    """The copyright and terms in the comments at the start of `paths`
    (files of the source under `root`), each distinct text once, with the
    files that carry it, as the notices of the other packages
    (tools/build-ready-utils.py). Returns the text and the files that carry
    no notice of their own (the generated headers of the build, the empty
    ones), which the file lists apart."""
    blocks: dict[str, tuple[str, list[str]]] = {}
    bare: list[str] = []
    for path in sorted(set(paths)):
        text = path.read_text(errors="replace")[:12000]
        found = [b for b in re.findall(r"/\*.*?\*/", text, re.S)
                 if re.search(r"copyright|\(c\)|\u00a9|public domain|beer-ware|released under",
                              b, re.I)
                 and re.search(r"permission|redistribution|provided that|licen[cs]e|public domain"
                               r"|freely|without restriction|beer-ware|cannot be copyrighted",
                               b, re.I)]
        if not found:
            bare.append(str(path.relative_to(root)))
            continue
        for block in found:
            # The line of the version control system is no part of the terms.
            key = re.sub(r"\s+", " ", re.sub(r"\$[A-Za-z]+:[^$]*\$", "", block))
            blocks.setdefault(key, (block, []))[1].append(str(path.relative_to(root)))
    return "".join(f"==== f-stack {', '.join(files)} ====\n\n{block}\n\n"
                   for block, files in blocks.values()), bare


if __name__ == "__main__":
    main()
