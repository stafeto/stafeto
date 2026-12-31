#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""The licences of what programs link (spec 2, 5): the POSIX system layer
under GPL-3.0-or-later with the GCC Runtime Library Exception 3.1, relibc
and its dependencies under licences GPL-2.0-only takes, the GPL-2.0-only
BusyBox apart from bare GPLv3 code, and the crates of the drivers. Runs in
`cargo xtask ci` right after `cargo xtask relibc`, whose fork it reads
(target/relibc/source). Writes target/relibc/THIRD-PARTY-NOTICES from the
licence files of relibc's closure and of every crate from outside the
workspace that a binary the workspace builds for the target links (the
kernel, the services, the programs and the probes of the test images); `--verify`
only checks that the file names each of those crates (tools/dist.py runs it
before it ships the file)."""

import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
RELIBC = ROOT / "target" / "relibc" / "source"
NOTICES = ROOT / "target" / "relibc" / "THIRD-PARTY-NOTICES"

def build_relibc():
    """tools/build-relibc.py, which pins the fork's commit and the toolchain."""
    spec = importlib.util.spec_from_file_location(
        "build_relibc", Path(__file__).resolve().parent / "build-relibc.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BUILD = build_relibc()
# The fork's source: target/relibc/source, or the local clone of STAFETO_RELIBC_LOCAL.
RELIBC = BUILD.SOURCE
TOOLCHAIN = BUILD.TOOLCHAIN

GPL = "GPL-3.0-or-later"
EXCEPTION = "GPL-3.0-or-later WITH GCC-exception-3.1"
# The programs link these and all they take (item 1); the loader runs in
# every POSIX program's process before it (spec 2, 3.2), so it takes the
# programs' terms too. The driver of the network device goes statically into
# the C program that owns the second device (libvirtio_net.a, spec 6, 3.9).
# `ena` is the second driver the layer of F-Stack will link (the note 2026-11-13-aws-ena.md).
LINK_ROOTS = ("posix-crt", "posix-platform", "loader", "virtio-net", "ena")
# The workspace members that run on the host alone; every other member
# builds for the target, and the images take their binaries from them.
HOST_ONLY = ("xtask",)
# The exception's text from the SPDX licence list (spec 2, 5), unchanged.
EXCEPTION_FILE = ROOT / "LICENSE-GCC-exception-3.1"
EXCEPTION_SHA256 = "7103d4f7f7e2f8ce10d282a05e0689637f8d6d9ef7b399d808d1da313e69b960"

# Licences GPL-2.0-only takes (items 5 and 6). Apache-2.0 alone does not;
# with the LLVM exception it does, the exception says so for GPLv2. SunPro
# is FDLIBM's notice: use with the notice kept, nothing more.
GPL2_COMPATIBLE = {"MIT", "0BSD", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Zlib", "Unlicense",
                   "Unicode-3.0", "LicenseRef-public-domain", "SunPro",
                   "Apache-2.0 WITH LLVM-exception"}

# relibc's packages without a `license` field: the file that grants their
# licence, its SHA-256, and the licence (item 6).
UNLABELLED = {
    "relibc": ("LICENSE", "MIT"),
    "generic-rt": ("LICENSE", "MIT"),
    "redox-rings": ("vendor/redox-rings-0.1.0/LICENCE", "MIT"),
}
UNLABELLED_SHA256 = {
    "LICENSE": "1bc13112bee203de03bb45dfebc20e5338a20349a5935c16b7222c87fd0c7609",
    "vendor/redox-rings-0.1.0/LICENCE":
        "ceee4630ce05fd02513c2df17e89e82ba92a70cf54618fe3f641f0867e1c9970",
}
# OpenLibm supplies headers and the static C math runtime: LICENSE.md
# names BSD, ISC, MIT, FDLIBM (SunPro) and public-domain code. Its LGPL
# tests must never enter the selected Linux/AArch64 archive sources.
OPENLIBM = ("openlibm/LICENSE.md",
            "2138298d8d231518b2aa7303a31200901764a5307ee92632ce36d1d1440236a0",
            "BSD-2-Clause AND ISC AND MIT AND SunPro AND LicenseRef-public-domain")

# The copyright line of the Rust project's standard library (its
# COPYRIGHT), for core and alloc, which carry no licence file of their own.
RUST_COPYRIGHT = ("COPYRIGHT", "Copyright (c) The Rust Project Contributors")

# Weak copyleft a GPL-3.0-or-later program may link (MPL-2.0 section 3.3 lets
# the combination go under the GPL): `ucs2`, which the `uefi` crate needs,
# for the EFI loader alone. GPL-2.0-only programs and the layer do not take it.
WEAK_COPYLEFT = {"MPL-2.0"}

# Licences a GPL-3.0-or-later program may link from crates.io (drivers).
PERMISSIVE = {"MIT", "0BSD", "Apache-2.0", "MIT OR Apache-2.0", "Apache-2.0 OR MIT",
              "Zlib OR Apache-2.0 OR MIT", "BSD-2-Clause OR Apache-2.0 OR MIT"}


def fail(message: str) -> None:
    raise SystemExit(f"check-licenses: {message}")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tokens(expression: str) -> list[str]:
    return re.findall(r"\(|\)|[^\s()]+", expression.replace("/", " OR "))


def allowed(expression: str) -> bool:
    """Whether GPL-2.0-only takes the SPDX `expression`: an OR needs one
    side, an AND both; a WITH is one licence with its exception."""
    items = tokens(expression)
    position = 0

    def primary() -> bool:
        nonlocal position
        if position >= len(items):
            fail(f"incomplete licence expression {expression!r}")
        item = items[position]
        position += 1
        if item == "(":
            value = either()
            if position >= len(items) or items[position] != ")":
                fail(f"unbalanced licence expression {expression!r}")
            position += 1
            return value
        if position + 1 < len(items) and items[position] == "WITH":
            item = f"{item} WITH {items[position + 1]}"
            position += 2
        return item in GPL2_COMPATIBLE

    def both() -> bool:
        nonlocal position
        value = primary()
        while position < len(items) and items[position] == "AND":
            position += 1
            value = primary() and value
        return value

    def either() -> bool:
        nonlocal position
        value = both()
        while position < len(items) and items[position] == "OR":
            position += 1
            value = both() or value
        return value

    value = either()
    if position != len(items):
        fail(f"unexpected {items[position]!r} in licence expression {expression!r}")
    return value


def required(expression: str) -> list[set[str]]:
    """What an SPDX `expression` asks of a work that links what it covers:
    every set holds the licences of which the work takes one (`AND` asks for
    each side, `OR` for either; a `WITH` is one licence with its
    exception)."""
    items = re.findall(r"\(|\)|[^\s()]+", expression)
    position = 0

    def primary() -> list[set[str]]:
        nonlocal position
        if position >= len(items):
            fail(f"incomplete licence expression {expression!r}")
        item = items[position]
        position += 1
        if item == "(":
            value = either()
            if position >= len(items) or items[position] != ")":
                fail(f"unbalanced licence expression {expression!r}")
            position += 1
            return value
        if position + 1 < len(items) and items[position] == "WITH":
            item = f"{item} WITH {items[position + 1]}"
            position += 2
        return [{item}]

    def both() -> list[set[str]]:
        nonlocal position
        value = primary()
        while position < len(items) and items[position] == "AND":
            position += 1
            value = value + primary()
        return value

    def either() -> list[set[str]]:
        nonlocal position
        value = both()
        while position < len(items) and items[position] == "OR":
            position += 1
            other = both()
            value = [a | b for a in value for b in other]
        return value

    value = either()
    if position != len(items):
        fail(f"unexpected {items[position]!r} in licence expression {expression!r}")
    return value


def linked_licences(descriptions: dict[str, dict]) -> None:
    """A package links its `build_depends` statically, so its licence
    expression names what each of them asks."""
    for name, description in sorted(descriptions.items()):
        # The licences the package itself is under, taken together.
        named = set().union(*required(description["license"]))
        if "GPL-2.0-only" in named:
            # Code under "version 2 or later" is taken under version 2.
            named.add("GPL-2.0-or-later")
        for linked in description.get("build_depends", []):
            for choice in required(descriptions[linked]["license"]):
                if not choice & named:
                    fail(f"packages/{name}.toml links {linked} and its licence"
                         f" {description['license']!r} names none of {', '.join(sorted(choice))}")


def package_licences() -> None:
    linked_licences({path.stem: tomllib.loads(path.read_text())
                     for path in sorted((ROOT / "packages").glob("*.toml"))})
    print("every package names the licences of what it links (build_depends)")


def metadata(cwd: Path, *extra: str, toolchain: str | None = None) -> dict:
    command = ["cargo"] + ([f"+{toolchain}"] if toolchain else [])
    command += ["metadata", "--format-version", "1", "--locked", *extra]
    return json.loads(subprocess.check_output(command, cwd=cwd))


def closure(metadata_: dict, roots) -> set:
    """What `roots` link: normal dependencies, without procedural macros
    (they run in the compiler) and build scripts' dependencies."""
    packages = {package["id"]: package for package in metadata_["packages"]}
    nodes = {node["id"]: node for node in metadata_["resolve"]["nodes"]}
    pending, seen = list(roots), set()
    while pending:
        package_id = pending.pop()
        if package_id in seen:
            continue
        if any("proc-macro" in target["kind"] for target in packages[package_id]["targets"]):
            continue
        seen.add(package_id)
        for dep in nodes[package_id]["deps"]:
            if any(kind["kind"] is None for kind in dep["dep_kinds"]):
                pending.append(dep["pkg"])
    return seen


def workspace() -> None:
    """Items 1 to 5 on the workspace."""
    data = metadata(ROOT, "--all-features", "--filter-platform", "aarch64-unknown-none")
    packages = {package["id"]: package for package in data["packages"]}
    named = {package["name"]: package for package in data["packages"]}
    members = set(data["workspace_members"])
    linked = closure(data, [named[name]["id"] for name in LINK_ROOTS])
    # 1: the closure of the link roots.
    for package_id in sorted(linked, key=lambda i: packages[i]["name"]):
        package = packages[package_id]
        license_name = package["license"] or ""
        if package_id in members:
            if license_name not in ("MIT", EXCEPTION):
                fail(f"{package['name']} is linked into programs under {license_name!r},"
                     f" not MIT or {EXCEPTION}")
        elif not allowed(license_name):
            # The layer is for programs under any licence, GPL-2.0-only too.
            fail(f"programs link {package['name']} under {license_name!r}")
    # 2: the exception goes to the closure alone; the rest of POSIX and
    # the services stay GPL-3.0-or-later.
    for package_id in members - linked:
        package = packages[package_id]
        manifest = Path(package["manifest_path"]).relative_to(ROOT)
        if package["license"] == EXCEPTION:
            fail(f"{package['name']} has the exception but no program links it")
        if (package["name"].startswith("posix-") or manifest.parts[0] == "services") \
                and package["license"] != GPL:
            fail(f"{package['name']} must be {GPL}")
    # 3: every source file says its package's licence first.
    roots = sorted(((Path(packages[i]["manifest_path"]).parent, packages[i]["license"])
                    for i in members), key=lambda root: len(root[0].parts), reverse=True)
    for directory, license_name in roots:
        for source in sorted(directory.rglob("*")):
            if source.suffix not in (".rs", ".c", ".h") or "target" in source.parts:
                continue
            owner = next(lic for d, lic in roots if source.is_relative_to(d))
            if owner != license_name:
                continue
            expected = [f"// SPDX-License-Identifier: {license_name}"]
            if source.suffix != ".rs":
                expected.append(f"/* SPDX-License-Identifier: {license_name} */")
            lines = source.read_text().splitlines()
            if not lines or lines[0] not in expected:
                fail(f"{source.relative_to(ROOT)} must start with {expected[0]!r}")
    # 4: the exception's text.
    if not EXCEPTION_FILE.exists() or sha256(EXCEPTION_FILE) != EXCEPTION_SHA256:
        fail(f"{EXCEPTION_FILE.name} is missing or not the SPDX text")
    layer = sorted(packages[i]["name"] for i in linked if packages[i]["license"] == EXCEPTION)
    print(f"the layer programs link is {EXCEPTION}: {', '.join(layer)}")
    print(f"programs link {len(linked & members)} workspace crates, MIT or with the exception;"
          f" the other POSIX crates and the services are {GPL}")
    # 5: a GPL-2.0-only program (BusyBox) links no bare GPLv3 code: neither
    # its crates (here) nor relibc's libc.a, which it links too (item 6).
    gpl2 = sorted((packages[i] for i in members if packages[i]["license"] == "GPL-2.0-only"),
                  key=lambda package: package["name"])
    if "busybox-probe" not in [package["name"] for package in gpl2]:
        fail("busybox-probe is no longer GPL-2.0-only")
    for program in gpl2:
        for package_id in closure(data, [program["id"]]) - {program["id"]}:
            license_name = packages[package_id]["license"] or ""
            if license_name != EXCEPTION and not allowed(license_name):
                fail(f"{program['name']} (GPL-2.0-only) links {packages[package_id]['name']}"
                     f" under {license_name!r}")
    print(f"GPL-2.0-only programs ({', '.join(p['name'] for p in gpl2)}) link MIT,"
          " GPL-2.0-only compatible and exception crates alone")
    drivers(data, packages, named)
    crypto(data, packages, named)
    efi_loader(data, packages, named)


def is_outside(package: dict) -> bool:
    """A crate from outside the workspace: one of crates.io, or the patched copy
    of one in third-party/ (a path crate that the workspace excludes)."""
    return package["source"] is not None or "third-party" in Path(package["manifest_path"]).parts


def drivers(data: dict, packages: dict, named: dict) -> None:
    """The kernel links no crate from outside the workspace; the Virtio
    console's driver links virtio-drivers (MIT) and crates under licences
    the GPL takes."""
    for package_id in closure(data, [named["kernel"]["id"]]):
        if is_outside(packages[package_id]):
            fail(f"the kernel links {packages[package_id]['name']}")
    outside = []
    for package_id in closure(data, [named["virtio-console"]["id"]]):
        package = packages[package_id]
        if not is_outside(package):
            continue
        if package["license"] not in PERMISSIVE:
            fail(f"virtio-console links {package['name']} under {package['license']}")
        outside.append(package["name"])
    if "virtio-drivers" not in outside:
        fail("virtio-console no longer links virtio-drivers")
    print("kernel links no outside crate; virtio-console links "
          + ", ".join(sorted(outside)) + " under permissive licences")
    # The network service links smoltcp (0BSD) and its crates; an `OR`
    # needs one side the GPL takes (byteorder is `Unlicense OR MIT`).
    network = []
    for package_id in closure(data, [named["netd"]["id"]]):
        package = packages[package_id]
        if not is_outside(package):
            continue
        if not allowed(package["license"] or ""):
            fail(f"netd links {package['name']} under {package['license']}")
        network.append(package["name"])
    if "smoltcp" not in network:
        fail("netd no longer links smoltcp")
    print("netd links " + ", ".join(sorted(network)) + " under permissive licences")


def crypto(data: dict, packages: dict, named: dict) -> None:
    """The package format (lib/pkgfmt, MIT) links the signature and hash
    crates of crates.io, which the device programs that read packages will
    link too; all of them are under permissive licences."""
    pkgfmt = named["pkgfmt"]
    if pkgfmt["license"] != "MIT":
        fail(f"pkgfmt is {pkgfmt['license']!r}; it must be MIT")
    outside = []
    for package_id in closure(data, [pkgfmt["id"]]):
        package = packages[package_id]
        if not is_outside(package):
            continue
        if package["license"] not in PERMISSIVE:
            fail(f"pkgfmt links {package['name']} under {package['license']}")
        outside.append(package["name"])
    if "ed25519-compact" not in outside:
        fail("pkgfmt no longer links ed25519-compact")
    print("pkgfmt links " + ", ".join(sorted(outside)) + " under permissive licences")


def efi_loader(data: dict, packages: dict, named: dict) -> None:
    """The EFI loader (boot/efi-loader, GPL-3.0-or-later) is a PE program for
    aarch64-unknown-uefi that links the `uefi` crates and its own workspace
    crates; the disk builder in xtask (a host tool, not shipped) takes
    `fatfs` and `fscommon`. All of them are under permissive licences the GPL
    takes, `ucs2` (MPL-2.0) apart, which the GPL takes through the MPL's section 3.3; the notices list the loader's crates as those of every binary that
    `shipped()` finds."""
    for name in ("efi-loader", "xtask"):
        outside = []
        for package_id in closure(data, [named[name]["id"]]):
            package = packages[package_id]
            if not is_outside(package):
                continue
            if not (allowed(package["license"] or "") or package["license"] in PERMISSIVE
                    or (name == "efi-loader" and package["license"] in WEAK_COPYLEFT)):
                fail(f"{name} links {package['name']} under {package['license']}")
            outside.append(package["name"])
        if name == "efi-loader" and "uefi" not in outside:
            fail("efi-loader no longer links uefi")
        if name == "xtask" and not {"fatfs", "fscommon"} <= set(outside):
            fail("xtask no longer builds the ESP with fatfs and fscommon")
        print(f"{name} links " + ", ".join(sorted(outside)) + " under licences the GPL takes")


def licence_files(directory: Path) -> list[Path]:
    """The licence files of a source tree: at its top, and in a LICENSES
    directory as the REUSE layout keeps them (crc-catalog)."""
    pattern = r"(LICEN[CS]E|COPYING|UNLICENSE|NOTICE|COPYRIGHT)"
    files = [path for path in directory.iterdir()
             if path.is_file() and re.match(pattern, path.name, re.I)]
    reuse = directory / "LICENSES"
    if reuse.is_dir():
        files += [path for path in reuse.iterdir() if path.is_file()]
    return sorted(files)


def chosen(files: list, license_name: str) -> tuple[list, str]:
    """The files of the licence the programs take: of an expression with
    MIT among its alternatives, the MIT text alone (and the part is used
    under MIT); otherwise every licence file."""
    alternatives = [item.strip("() ")
                    for item in license_name.replace("/", " OR ").split(" OR ")]
    mit = [path for path in files
           if "MIT" in (path[0] if isinstance(path, tuple) else path.name).upper()]
    if len(alternatives) > 1 and "MIT" in alternatives and mit:
        return mit, f"{license_name}, used under MIT"
    return files, license_name


def shipped() -> list:
    """The crates from outside the workspace that any binary built for the
    target links: the kernel, the services, the programs and the probes of
    the test images (whose images carry the notices too), and through the
    layer libc.so; each with its title in THIRD-PARTY-NOTICES and its
    package."""
    data = metadata(ROOT, "--all-features", "--filter-platform", "aarch64-unknown-none")
    packages = {package["id"]: package for package in data["packages"]}
    named = {package["name"]: package for package in data["packages"]}
    members = set(data["workspace_members"])
    layer = closure(data, [named[name]["id"] for name in LINK_ROOTS])
    users = {}
    for root in members:
        package = packages[root]
        if package["name"] in HOST_ONLY:
            continue
        if not any("bin" in target["kind"] for target in package["targets"]):
            continue
        for package_id in closure(data, [root]) - members:
            users.setdefault(package_id, set()).add(package["name"])
    crates = []
    for package_id in sorted(users.keys() | (layer - members),
                             key=lambda i: (packages[i]["name"], packages[i]["version"])):
        package = packages[package_id]
        if package_id in layer:
            where = "the layer"
        else:
            where = "linked by " + ", ".join(sorted(users[package_id]))
        crates.append((f"{package['name']} {package['version']} ({where})", package))
    return crates


def shipped_notices() -> list:
    """The licence files of shipped(): a GPL-3.0-or-later binary takes the
    permissive licences, the layer's crates also GPL-2.0-only's (item 1)."""
    notices = []
    for title, package in shipped():
        license_name = package["license"] or ""
        if not (allowed(license_name) or license_name in PERMISSIVE
                or license_name in WEAK_COPYLEFT):
            fail(f"a shipped binary links {package['name']} under {license_name!r}")
        files = licence_files(Path(package["manifest_path"]).parent)
        if not files:
            fail(f"a shipped binary links {package['name']}, which ships no licence file")
        files, license_name = chosen(files, license_name)
        notices.append((title, license_name, files))
    return notices


def linked_crates(roots: list[str]) -> list[str]:
    """`name version` of the crates from outside the workspace that the
    packages `roots` link, as their sections of THIRD-PARTY-NOTICES name
    them."""
    data = metadata(ROOT, "--all-features", "--filter-platform", "aarch64-unknown-none")
    packages = {package["id"]: package for package in data["packages"]}
    named = {package["name"]: package for package in data["packages"]}
    members = set(data["workspace_members"])
    missing = sorted(set(roots) - set(named))
    if missing:
        fail(f"no package {', '.join(missing)}")
    linked = closure(data, [named[name]["id"] for name in roots]) - members
    return sorted(f"{packages[i]['name']} {packages[i]['version']}" for i in linked)


def verify_notices() -> None:
    """THIRD-PARTY-NOTICES names every crate shipped() finds."""
    if not NOTICES.exists():
        fail(f"no {NOTICES}; run cargo xtask relibc first")
    # A section starts with a rule and "<name> <version> (<where>): <licence>".
    written = set(re.findall(r"^={72}\n(\S+ \S+) \(", NOTICES.read_text(), re.M))
    crates = [f"{package['name']} {package['version']}" for _, package in shipped()]
    missing = [crate for crate in crates if crate not in written]
    if missing:
        fail(f"{NOTICES} misses crates that binaries built for the target link: {', '.join(missing)};"
             " run tools/check-licenses.py --notices")
    print(f"{NOTICES.name} names all {len(crates)} crates from outside that binaries"
          " built for the target link")


def relibc() -> None:
    """Item 6: relibc's closure on the target, the crates -Z build-std
    builds, OpenLibm's headers and static C runtime."""
    if not (RELIBC / "Cargo.lock").exists():
        fail(f"no relibc at {RELIBC}; run cargo xtask relibc first")
    # The fork as build-relibc.py pins it, with no change in the tree.
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=RELIBC, text=True).strip()
    if head != BUILD.COMMIT and not BUILD.LOCAL:
        fail(f"{RELIBC} is at {head}, build-relibc.py pins {BUILD.COMMIT}")
    changed = subprocess.check_output(["git", "status", "--porcelain"], cwd=RELIBC, text=True)
    if changed.strip():
        fail(f"{RELIBC} has local changes:\n{changed}")
    data = metadata(RELIBC, "--offline", "--filter-platform", "aarch64-unknown-linux-gnu",
                    toolchain=TOOLCHAIN)
    packages = {package["id"]: package for package in data["packages"]}
    root = next(p["id"] for p in data["packages"] if p["name"] == "relibc")
    linked = closure(data, [root])
    notices = []
    for package_id in sorted(linked, key=lambda i: packages[i]["name"]):
        package = packages[package_id]
        name, license_name = package["name"], package["license"]
        directory = Path(package["manifest_path"]).parent
        files = licence_files(directory)
        if license_name is None:
            if name not in UNLABELLED:
                fail(f"relibc links {name}, which names no licence")
            path, license_name = UNLABELLED[name]
            if sha256(RELIBC / path) != UNLABELLED_SHA256[path]:
                fail(f"{path}, the licence of {name}, changed")
            files = [RELIBC / path]
        if not allowed(license_name):
            fail(f"relibc links {name} under {license_name!r}")
        files, used = chosen(files, license_name)
        notices.append((f"{name} {package['version']}", used, files))
    # The crates of the standard library relibc builds with -Z build-std.
    sysroot = subprocess.check_output(["rustup", "run", TOOLCHAIN, "rustc", "--print",
                                       "sysroot"], text=True).strip()
    library = Path(sysroot) / "lib/rustlib/src/rust/library"
    for manifest in ("core", "alloc", "compiler-builtins/compiler-builtins"):
        package = tomllib.loads((library / manifest / "Cargo.toml").read_text())["package"]
        license_name = package["license"]
        if not allowed(license_name):
            fail(f"relibc links {package['name']} under {license_name!r}")
        files = licence_files(library / manifest.split("/")[0])
        if not files:
            # core and alloc: the toolchain's MIT text with the Rust
            # project's copyright line.
            files = [RUST_COPYRIGHT, Path(sysroot) / "share/doc/rust/licenses/MIT.txt"]
            if not files[1].exists():
                fail(f"no licence text of {package['name']} in {sysroot}/share/doc/rust")
        files, used = chosen(files, license_name)
        notices.append((f"{package['name']} ({TOOLCHAIN})", used, files))
    path, digest, license_name = OPENLIBM
    if sha256(RELIBC / path) != digest:
        fail(f"{path} changed: read it again")
    math = RELIBC / "openlibm"
    # Ask the actual Makefile for the same static runtime source selection
    # as build-relibc.py; print-SRCS prints a variable and compiles nothing.
    sources = subprocess.check_output(
        ["make", "--no-print-directory", "-s", "print-SRCS", "OS=Linux",
         "ARCH=aarch64", "USECLANG=1", "USEGCC=0"], cwd=math, text=True).strip()
    if not sources.startswith("SRCS="):
        fail("OpenLibm Makefile did not report its static runtime sources")
    selected = sources.removeprefix("SRCS=").split()
    if not selected:
        fail("OpenLibm static runtime source list is empty")
    for name in selected:
        source = Path(name)
        if (source.is_absolute() or ".." in source.parts or not source.parts
                or source.parts[0] not in {"src", "aarch64", "bsdsrc", "ld128"}):
            fail(f"OpenLibm static archive selects test or unexpected source {name}")
    headers = [header for directory in ("include", "src", "aarch64", "bsdsrc", "ld128")
               for header in (math / directory).glob("*.h")]
    for source in [*headers, *(math / name for name in selected)]:
        text = source.read_text(errors="replace")
        if "General Public License" in text or re.search(r"SPDX-License-Identifier:.*(?:GPL|LGPL)", text):
            fail(f"OpenLibm linked source or header {source.relative_to(math)} is under a GNU licence")
    notices.append(("OpenLibm (static C runtime and headers)", license_name, [RELIBC / path]))
    write_notices(notices + shipped_notices())
    print(f"relibc links {len(linked)} crates and {len(notices) - len(linked)} more parts,"
          " all under licences GPL-2.0-only takes")


def write_notices(notices) -> None:
    """The licence files of each part; a text met before (equal but for
    spacing) is named and written once. A file may be a text of its own."""
    parts = ["Third-party notices: relibc and what it links into stafeto programs,"
             " and the crates from outside that the layer, the services and the"
             " programs link.\n"]
    seen = {}
    for title, license_name, files in notices:
        parts.append(f"\n{'=' * 72}\n{title}: {license_name}\n{'=' * 72}\n")
        for item in files:
            name, text = (item if isinstance(item, tuple)
                          else (item.name, item.read_text(errors="replace").rstrip()))
            digest = hashlib.sha256(" ".join(text.split()).encode()).hexdigest()
            if digest in seen:
                parts.append(f"\n--- {name}: the same text as for {seen[digest]}\n")
                continue
            seen[digest] = title
            parts.append(f"\n--- {name}\n\n{text}\n")
    NOTICES.write_text("".join(parts))


def main() -> None:
    # --notices: relibc's closure and THIRD-PARTY-NOTICES alone (item 6),
    # for cargo xtask relibc, which puts the file into the boot images.
    # --verify: only check that the file names every shipped crate.
    # --crates PACKAGE...: print the crates from outside that they link.
    if sys.argv[1:2] == ["--crates"]:
        print("\n".join(linked_crates(sys.argv[2:])))
        return
    if "--verify" in sys.argv[1:]:
        verify_notices()
        return
    if "--notices" not in sys.argv[1:]:
        package_licences()
        workspace()
    relibc()
    verify_notices()


if __name__ == "__main__":
    main()
