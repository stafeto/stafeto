#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""The release files of a version (`cargo xtask dist`, docs/release.md), in
two steps. `stage` runs where the code of the packages is built: the archive
of the kernel, the archive of the GPL sources and the notices of the base
image and of the full image. `pack` runs after the packages are signed: the
archives of the base image and of the full image with the signed boot images,
the SBOM, the copy of the signed index and SHA256SUMS. xtask builds the kernel
and the images and passes them here; the sources of the packages come from
packages/*.toml at their SHA-256. `pack-packages` is the second step of a
packages-only update (docs/release.md): the copy of the signed index, the SBOM
of every package of the index and SHA256SUMS, with no archive of the system."""

import argparse
import gzip
import hashlib
import json
import lzma
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

sys.dont_write_bytecode = True

sys.path.insert(0, str(Path(__file__).resolve().parent))  # `python3 -I` leaves the directory out
from pkg_host import pkg_host  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
import netfetch  # noqa: E402
import pkgdesc  # noqa: E402

ROOT = pkgdesc.ROOT
HERE = Path(__file__).resolve().parent
RELIBC_REPOSITORY = "https://github.com/stafeto/relibc"
def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def matches(path: Path, expected: str) -> bool:
    """Whether the archive has the SHA-256 of its description. The archives
    that GitHub generates change their gzip bytes from time to time, and
    their descriptions pin the tar inside (tools/build-ready-utils.py)."""
    if sha256_file(path) == expected:
        return True
    name = path.name.removesuffix(".part")
    opener = gzip.open if name.endswith((".gz", ".tgz")) else lzma.open if name.endswith(".xz") else None
    if opener is not None:
        with opener(path) as file:
            digest = hashlib.sha256()
            for block in iter(lambda: file.read(1 << 20), b""):
                digest.update(block)
        return digest.hexdigest() == expected
    return False


def is_gpl(expression: str) -> bool:
    """Whether the licence expression names a GPL family licence. One with an
    exception that asks for no source (Bison's, on weston's parser) counts
    too: shipping the source does no harm."""
    return re.search(r"GPL", expression) is not None


def relibc_commit() -> str:
    text = (ROOT / "tools" / "build-relibc.py").read_text()
    return re.search(r'^COMMIT = "([0-9a-f]{40})"', text, re.M).group(1)


def fetch(description: dict, cache: Path) -> Path:
    """The source archive of a package in `cache`, checked against its SHA-256."""
    path = cache / cache_name(description)
    return netfetch.download(description["url"], path,
                             check=lambda file: matches(file, description["sha256"]))


def fetch_sources(args: argparse.Namespace) -> None:
    """The source archives of the GPL packages into the cache: what `stage` copies from it."""
    for path in sorted((ROOT / "packages").glob("*.toml")):
        description = pkgdesc.load(path.stem)
        if is_gpl(description["license"]):
            fetch(description, args.cache)


def git_archive(directory: Path, prefix: str, destination: Path, revision: str = "HEAD") -> None:
    with destination.open("wb") as file:
        subprocess.run(["git", "archive", "--format=tar", f"--prefix={prefix}/", revision],
                       cwd=directory, stdout=file, check=True)


def write_tar_xz(destination: Path, directory: Path) -> None:
    """`directory` as <name>/... in a tar.xz, with fixed owners and times."""
    def normal(info: tarfile.TarInfo) -> tarfile.TarInfo:
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        info.mtime = 0
        return info
    with tarfile.open(destination, "w:xz", preset=6) as tar:
        for path in sorted(directory.rglob("*")):
            tar.add(path, arcname=str(Path(directory.name) / path.relative_to(directory)),
                    recursive=False, filter=normal)


def archive_packages(licenses: Path) -> list[tuple[str, str, str]]:
    """The packages of the archive: name, version-release and SPDX licence,
    from `packages.txt` of the directory of notices."""
    rows = []
    for line in (licenses / "packages.txt").read_text().splitlines():
        name, version, license_name = line.split("\t")
        rows.append((name, version, license_name))
    return rows


def source_names(licenses: Path) -> list[str]:
    """The packages whose sources and records the archive owes: those it
    holds and the packages linked into them."""
    return sorted((licenses / "sources.txt").read_text().split())


def stage_licenses(stage: Path, version: str, licenses: Path) -> None:
    out = stage / "LICENSES"
    out.mkdir()
    for name in ("LICENSE", "LICENSE-MIT", "LICENSE-GCC-exception-3.1"):
        shutil.copy(ROOT / name, out / name)
    # The notices of relibc and of every crate from outside the workspace
    # that the kernel, the services and the programs link; the check fails
    # when the file misses one of them.
    subprocess.run([sys.executable, str(HERE / "check-licenses.py"), "--verify"], check=True)
    notices = ROOT / "target" / "relibc" / "THIRD-PARTY-NOTICES"
    shutil.copy(notices, out / "relibc-THIRD-PARTY-NOTICES")
    shutil.copytree(ROOT / "docs" / "licenses", out / "crates")
    index = [f"stafeto {version}: kernel, services, tools GPL-3.0-or-later; "
             "libraries that programs link MIT; POSIX system layer "
             "GPL-3.0-or-later WITH GCC-exception-3.1",
             f"relibc (pin {relibc_commit()[:8]}): see relibc-THIRD-PARTY-NOTICES",
             "crates from crates.io that the services and programs link"
             " (virtio-drivers and theirs) and the patched copy of smoltcp in"
             " third-party/smoltcp: see relibc-THIRD-PARTY-NOTICES",
             "the Spleen font of the console on the screen: see crates/spleen-2.3.0"]
    # The notices of each package the image holds, as the package carries
    # them in /usr/share/licenses/<name>/ (xtask extracted them).
    for name, package_version, license_name in archive_packages(licenses):
        index.append(f"{name} {package_version}: {license_name}")
        shutil.copytree(licenses / name, out / "packages" / name)
    (out / "INDEX.txt").write_text("\n".join(index) + "\n")


LICENSE_REFS = HERE / "license-refs"


def extracted_licences(expressions: list[str]) -> list[dict]:
    """The definition of every `LicenseRef-` the expressions name, which SPDX
    2.3 asks of a document; each text is a file of tools/license-refs."""
    found = sorted({ref for e in expressions for ref in re.findall(r"LicenseRef-[A-Za-z0-9.-]+", e)})
    definitions = []
    for ref in found:
        text = LICENSE_REFS / f"{ref}.txt"
        if not text.is_file():
            raise SystemExit(f"dist: {ref} has no text: add tools/license-refs/{ref}.txt")
        definitions.append({"licenseId": ref, "name": ref.removeprefix("LicenseRef-"),
                            "extractedText": text.read_text()})
    return definitions


def sbom(version: str, commit: str, names: list[str], digests: dict[str, tuple[str, str]]) -> dict:
    """SPDX 2.3 of the release. `digests` maps a package to the file name and
    SHA-256 of its signed .stpkg, which is a second checksum of the package."""
    packages = [{
        "SPDXID": "SPDXRef-stafeto", "name": "stafeto", "versionInfo": version,
        "downloadLocation": "https://github.com/stafeto/stafeto",
        "licenseDeclared": "GPL-3.0-or-later", "licenseConcluded": "NOASSERTION",
        "copyrightText": "Copyright (C) 2026 Sergey Subbotin", "filesAnalyzed": False,
    }, {
        "SPDXID": "SPDXRef-relibc", "name": "relibc", "versionInfo": f"pin-{commit[:8]}",
        "downloadLocation": f"git+{RELIBC_REPOSITORY}.git@{commit}",
        "licenseDeclared": "MIT", "licenseConcluded": "NOASSERTION",
        "copyrightText": "NOASSERTION", "filesAnalyzed": False,
    }]
    for name in names:
        d = pkgdesc.load(name)
        entry = {
            "SPDXID": f"SPDXRef-{name}", "name": name, "versionInfo": d["version"],
            "downloadLocation": d["url"],
            "checksums": [{"algorithm": "SHA256", "checksumValue": d["sha256"]}],
            "licenseDeclared": d["license"], "licenseConcluded": "NOASSERTION",
            "copyrightText": "NOASSERTION", "filesAnalyzed": False,
        }
        if name in digests:
            file_name, digest = digests[name]
            entry["checksums"].append({"algorithm": "SHA256", "checksumValue": digest})
            entry["comment"] = f"The first checksum is that of the source archive; the second is that of {file_name}."
        packages.append(entry)
    extracted = extracted_licences([p["licenseDeclared"] for p in packages])
    return {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"stafeto-{version}",
        "documentNamespace": f"https://github.com/stafeto/stafeto/releases/sbom/{version}",
        "creationInfo": {"created": "1970-01-01T00:00:00Z", "creators": ["Tool: stafeto-dist"]},
        "packages": packages,
        **({"hasExtractedLicensingInfos": extracted} if extracted else {}),
        "relationships": [{"spdxElementId": "SPDXRef-stafeto", "relationshipType": "CONTAINS",
                           "relatedSpdxElement": p["SPDXID"]} for p in packages[1:]],
    }


def stage_sources(stage: Path, version: str, cache: Path, names: list[str]) -> None:
    packages = stage / "packages"
    packages.mkdir(parents=True)
    gpl = []
    for name in names:
        d = pkgdesc.load(name)
        if is_gpl(d["license"]):
            shutil.copy(fetch(d, cache), packages / cache_name(d))
            gpl.append(f"{name} {d['version']} {d['license']} {d['url']} sha256:{d['sha256']}")
    commit = relibc_commit()
    relibc = ROOT / "target" / "relibc" / "source"
    if not (relibc / ".git").exists():
        raise SystemExit("dist: target/relibc/source is missing; run `cargo xtask relibc`")
    git_archive(relibc, f"relibc-pin-{commit[:8]}", stage / f"relibc-pin-{commit[:8]}.tar", commit)
    git_archive(ROOT, f"stafeto-{version}", stage / f"stafeto-{version}.tar")
    (stage / "README").write_text(
        f"Corresponding source of stafeto {version}.\n\n"
        f"stafeto-{version}.tar   the stafeto tree of the release commit: the kernel, services,\n"
        "                        tools/build-*.py, the patches and compat headers under tools/,\n"
        "                        packages/*.toml (the pinned versions and SHA-256 sums)\n"
        f"relibc-pin-{commit[:8]}.tar  the relibc fork at the commit {commit} (the tag pin-{commit[:8]}),\n"
        "                        with its stafeto platform\n"
        "packages/               the original source archives of the GPL packages, as the SHA-256\n"
        "                        sums of packages/*.toml pin them:\n\n"
        + "\n".join(f"  {line}" for line in gpl) + "\n\n"
        "Build: unpack stafeto-<version>.tar and run `cargo xtask dist`; the build scripts\n"
        "fetch the archives above by their URLs and check the same SHA-256 sums.\n")


def cache_name(description: dict) -> str:
    """The file name of a source archive: its own when it names the package,
    else prefixed with the package and version (GitHub's `v5.0.tar.gz`)."""
    base = description["url"].rsplit("/", 1)[-1]
    if base.startswith(description["name"]):
        return base
    return f"{description['name']}-{description['version']}-{base}"


# What of the Linux guest of the measurement (tools/build-linux-guest.py) a
# release must not hold: the Alpine packages, the unpacked kernel and the
# initramfs. The guest is built on the owner's Mac for the measurement and is
# never shipped (its kernel and BusyBox are GPL-2.0-only, and shipping them
# would owe their sources). Our build script, the lock and the init are source
# files of the repository and ship with it.
GUEST_NAMES = re.compile(r"(^|/)(target/linux-guest(/|$)|initramfs\.cpio|vmlinuz)|\.apk$")


def refuse_linux_guest(out: Path, guest: Path) -> None:
    """Stops the release if a file of it is a file of the Linux guest: by the
    name of a member of an archive, or by the SHA-256 of its bytes against
    the Image and the initramfs of `guest` (target/linux-guest) if built."""
    secret = {}
    for name in ("Image", "initramfs.cpio.gz"):
        if (guest / name).is_file():
            secret[sha256_file(guest / name)] = name
    for path in sorted(out.iterdir()):
        if GUEST_NAMES.search(path.name):
            raise SystemExit(f"dist: {path.name} is a file of the Linux guest")
        if secret and path.is_file() and sha256_file(path) in secret:
            raise SystemExit(f"dist: {path.name} is the {secret[sha256_file(path)]} of the Linux guest")
        if not path.name.endswith((".tar.xz", ".tar")):
            continue
        with tarfile.open(path) as tar:
            for member in tar:
                if GUEST_NAMES.search(member.name):
                    raise SystemExit(f"dist: {path.name} holds {member.name}, a file of the Linux guest")
                if member.isfile() and secret:
                    digest = hashlib.sha256(tar.extractfile(member).read()).hexdigest()
                    if digest in secret:
                        raise SystemExit(f"dist: {path.name} holds {member.name}, which is the {secret[digest]} of the Linux guest")


def fill(template: str, **values: str) -> str:
    """The template with each `@NAME@` replaced; a mark left over is an error."""
    for name, value in values.items():
        template = template.replace(f"@{name.upper()}@", value)
    left = re.search(r"@[A-Z]+@", template)
    if left:
        raise SystemExit(f"dist: the template keeps {left.group(0)}")
    return template


# The two archives that run: the file of the boot image, the memory run.sh
# starts with and what the README says of the image.
FLAVOURS = {
    "base": ("boot-base.img", "512M",
             "The base image: the shell, the network, the screen and the keyboard, and the base "
             "packages (BusyBox, GNU bash, the package tool, the libraries and the small utilities). "
             "Everything else installs with `pkg install <name>`."),
    "full": ("boot-full.img", "1024M",
             "The full image: every package of the series is in it already (Doom, nano, htop, ncdu, "
             "nginx and the rest), and it starts with 1024M, because its container of 54 MB leaves "
             "init too few free pages on 512M."),
}


def release_words(version: str) -> tuple[str, str]:
    """What the README says of the release: a version with a suffix is a
    pre-release, whose series may have no repository of packages yet."""
    series = ".".join(version.split(".")[:2])
    if "-" in version:
        return (f"A pre-release of stafeto {version}.",
                f"A pre-release: the interfaces and the image layout can change, and the repository of the "
                f"series {series} ({pkg_host()}/{series}/aarch64) may not exist yet, "
                "so `pkg install` can say that it cannot reach it.")
    return (f"stafeto {version}.",
            f"Series {series}: the packages of the series run on every system of the series, and `pkg` "
            f"takes them from {pkg_host()}/{series}/aarch64.")


def index_entries(index: Path) -> dict[str, tuple[str, str]]:
    """The entries of an INDEX text: package name to the last part of its
    `file` and its `sha256`."""
    found: dict[str, tuple[str, str]] = {}
    for block in index.read_text().split("\n\n")[1:]:
        fields = dict(line.partition(" ")[::2] for line in block.splitlines())
        if {"name", "file", "sha256"} <= fields.keys():
            found[fields["name"]] = (fields["file"].rsplit("/", 1)[-1], fields["sha256"])
    return found


def package_digests(index: Path, packages: Path) -> dict[str, tuple[str, str]]:
    """The file name and SHA-256 of each package file of `packages` that the
    index lists, checked against the index (they are the files it signs)."""
    out = {}
    for name, (file_name, expected) in index_entries(index).items():
        path = packages / file_name
        if not path.is_file():
            continue
        digest = sha256_file(path)
        if digest != expected:
            raise SystemExit(f"dist: {file_name} has SHA-256 {digest}, the index says {expected}")
        out[name] = (file_name, digest)
    return out


def build_kit(kit: Path, version: str) -> None:
    subprocess.run([sys.executable, HERE / "build-kit.py", kit, ".".join(version.split(".")[:2])],
                   check=True)


def stage(args: argparse.Namespace) -> None:
    out, version = args.out, args.version
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    work = out.parent / "dist-work"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    names: set[str] = set()
    for flavour, licenses in (("base", args.licenses_base), ("full", args.licenses_full),
                              ("pi5", args.licenses_pi5)):
        directory = out / flavour
        directory.mkdir()
        stage_licenses(directory, version, licenses)
        shutil.copy(licenses / "packages.txt", directory / "packages.txt")
        names.update(source_names(licenses))
    (out / "sources.txt").write_text("\n".join(sorted(names)) + "\n")

    kernel = work / kernel_archive(version).removesuffix(".tar.xz")
    kernel.mkdir()
    shutil.copy(args.image, kernel / "Image")
    shutil.copy(args.elf, kernel / "kernel.elf")
    write_tar_xz(out / f"{kernel.name}.tar.xz", kernel)

    kit = work / kit_archive(version).removesuffix(".tar.xz")
    build_kit(kit, version)
    write_tar_xz(out / kit_archive(version), kit)

    sources = work / sources_archive(version).removesuffix(".tar.xz")
    stage_sources(sources, version, args.cache, sorted(names))
    write_tar_xz(out / f"{sources.name}.tar.xz", sources)
    shutil.rmtree(work)


def release_files(version: str) -> list[tuple[list[str], str]]:
    """The files of the release, in the order of the table in docs/release.md: the
    file names of a row and its content. `pack` writes these names and
    tools/release-notes.py lists them, so the notes cannot name a file that is not
    built. The names of the SBOM and the index are those `pack` gives its copies."""
    rows: list[tuple[list[str], str]] = []
    for flavour, (image_name, memory, _) in FLAVOURS.items():
        what = (f"`Image`, `{image_name}`, `run.sh`, `README.md`, `LICENSES/`" if flavour == "base"
                else f"the same with `{image_name}` and a `run.sh` that starts the machine with {memory}")
        rows.append(([run_archive(version, flavour)], what))
    rows += [
        ([pi5_archive(version)],
         "for a Raspberry Pi 5: the kernel, the boot image, `stafeto-cmdline.txt`, `tryboot.txt`, "
         "`README.md`, the notices and `LICENSES/`"),
        ([kernel_archive(version)], "the kernel `Image` and `kernel.elf` with symbols"),
        ([kit_archive(version)], "the C and Rust build kit with its sysroot"),
        ([sources_archive(version)],
         "the sources of the GPL packages, our tree and relibc at its pin"),
        ([sbom_name(version)],
         "the packages with versions, licences, URLs and SHA-256"),
        ([index_name(version), index_name(version) + ".sig"],
         "the signed index of the packages on the day of the release"),
        (["SHA256SUMS"], "SHA-256 of every file above"),
    ]
    return rows


def run_archive(version: str, flavour: str) -> str:
    return f"stafeto-{version}-aarch64-virt-{flavour}.tar.xz"


# The files of the Raspberry Pi 5 that `release-build` leaves in `pi5/` (xtask/src/pi5.rs,
# `RELEASE_FILES`): the archive holds them and the licences, and no firmware of the board.
PI5_FILES = ("NOTICE-gem", "NOTICE-rp1", "README.md", "stafeto-cmdline.txt",
             "stafeto-initrd.img", "stafeto-kernel.img", "tryboot.txt")


def pi5_archive(version: str) -> str:
    return f"stafeto-{version}-pi5.tar.xz"


def kit_archive(version: str) -> str:
    return f"stafeto-{version}-build-kit.tar.xz"


def kernel_archive(version: str) -> str:
    return f"stafeto-{version}-kernel.tar.xz"


def sources_archive(version: str) -> str:
    return f"stafeto-{version}-gpl-sources.tar.xz"


def sbom_name(version: str) -> str:
    return f"stafeto-{version}-sbom.spdx.json"


def index_name(version: str) -> str:
    return f"stafeto-{version}-INDEX"


def pack(args: argparse.Namespace) -> None:
    version, out, staged = args.version, args.out, args.stage
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    work = out.parent / "dist-work"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    images = {"base": args.base_image, "full": args.full_image}
    release = release_words(version)
    for flavour, (image_name, memory, about) in FLAVOURS.items():
        run = work / run_archive(version, flavour).removesuffix(".tar.xz")
        run.mkdir()
        shutil.copy(args.image, run / "Image")
        shutil.copy(images[flavour], run / image_name)
        script = fill((HERE / "dist" / "run.sh").read_text(), image=image_name, memory=memory)
        (run / "run.sh").write_text(script)
        (run / "run.sh").chmod(0o755)
        (run / "README.md").write_text(fill(
            (HERE / "dist" / "README.md").read_text(), version=version, flavour=flavour,
            image=image_name, memory=memory, about=about, release=release[0], limit=release[1]))
        shutil.copytree(staged / flavour / "LICENSES", run / "LICENSES")
        write_tar_xz(out / f"{run.name}.tar.xz", run)
    held = sorted(p.name for p in args.pi5.iterdir())
    if held != sorted(PI5_FILES):
        missing, extra = sorted(set(PI5_FILES) - set(held)), sorted(set(held) - set(PI5_FILES))
        raise SystemExit(f"dist: {args.pi5} lacks {missing} and holds {extra} besides the files of the release")
    board = work / pi5_archive(version).removesuffix(".tar.xz")
    board.mkdir()
    for name in PI5_FILES:
        shutil.copyfile(args.pi5 / name, board / name)
    shutil.copytree(staged / "pi5" / "LICENSES", board / "LICENSES")
    write_tar_xz(out / f"{board.name}.tar.xz", board)
    for name in (kernel_archive(version), kit_archive(version), sources_archive(version)):
        shutil.copy(staged / name, out / name)
    disks = [staged / f"aws-{kind}.raw.xz" for kind in ("root", "data", "vpn")]
    if any(disk.exists() for disk in disks):
        for disk in disks:
            shutil.copy(disk, out / f"stafeto-{version}-{disk.name}")
    shutil.copy(args.index, out / index_name(version))
    shutil.copy(args.index_sig, out / f"{index_name(version)}.sig")
    names = (staged / "sources.txt").read_text().split()
    digests = package_digests(args.index, args.packages)
    (out / sbom_name(version)).write_text(
        json.dumps(sbom(version, relibc_commit(), names, digests), indent=2) + "\n")
    refuse_linux_guest(out, ROOT / "target" / "linux-guest")
    lines = [f"{sha256_file(p)}  {p.name}" for p in sorted(out.iterdir())]
    (out / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    shutil.rmtree(work)
    for p in sorted(out.iterdir()):
        print(f"{p.stat().st_size:>10}  {p}")


def index_versions(index: Path) -> dict[str, str]:
    """The entries of an INDEX text: package name to its `version` field
    (`<version>-<release>`)."""
    found: dict[str, str] = {}
    for block in index.read_text().split("\n\n")[1:]:
        fields = dict(line.partition(" ")[::2] for line in block.splitlines())
        if {"name", "version"} <= fields.keys():
            found[fields["name"]] = fields["version"]
    return found


def packages_release_files(name: str) -> list[tuple[list[str], str]]:
    """The files of a packages-only update, in the order of the table of its
    notes: the file names of a row and its content. `pack_packages` writes
    these names and tools/release-notes.py lists them."""
    return [
        ([index_name(name), index_name(name) + ".sig"],
         "the signed index of the series with the update"),
        ([sbom_name(name)],
         "every package of the index with versions, licences, URLs and SHA-256"),
        (["SHA256SUMS"], "SHA-256 of every file above"),
    ]


def pack_packages(args: argparse.Namespace) -> None:
    """The files of a packages-only update in `args.out`: the signed index,
    the SBOM of every package it lists and SHA256SUMS. `args.name` is
    `<series>-pkgs.<k>`. Every package file of the index is in `args.packages`
    (the carried ones too) with the size and SHA-256 the index signs, and the
    version of its description in the tree is the version of its entry: the
    SBOM names the sources of the tree, so a tree that has moved on stops it."""
    name, out = args.name, args.out
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    shutil.copy(args.index, out / index_name(name))
    shutil.copy(args.index_sig, out / f"{index_name(name)}.sig")
    versions = index_versions(args.index)
    digests = package_digests(args.index, args.packages)
    missing = sorted(set(versions) - set(digests))
    if missing:
        raise SystemExit(f"dist: the packages {', '.join(missing)} of the index are not in {args.packages}")
    for package, version in sorted(versions.items()):
        described = pkgdesc.load(package)["version"]
        if version.rsplit("-", 1)[0] != described:
            raise SystemExit(f"dist: {package} is {version} in the index and {described} in packages/{package}.toml")
    (out / sbom_name(name)).write_text(
        json.dumps(sbom(name, relibc_commit(), sorted(versions), digests), indent=2) + "\n")
    refuse_linux_guest(out, ROOT / "target" / "linux-guest")
    lines = [f"{sha256_file(p)}  {p.name}" for p in sorted(out.iterdir())]
    (out / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    for p in sorted(out.iterdir()):
        print(f"{p.stat().st_size:>10}  {p}")


def refuse_local_relibc() -> None:
    """A release holds the pinned relibc: the stamps of a build over a local
    clone (STAFETO_RELIBC_LOCAL) start with `local:`."""
    if os.environ.get("STAFETO_RELIBC_LOCAL"):
        raise SystemExit("dist: STAFETO_RELIBC_LOCAL is set; a release ships the pinned relibc")
    for stamp in ("target/relibc/stamp", "target/libc-so/relibc/stamp"):
        path = ROOT / stamp
        if path.exists() and path.read_text().startswith("local:"):
            raise SystemExit(f"dist: {stamp} was made from a local clone; build the pinned relibc")


def main() -> None:
    parser = argparse.ArgumentParser()
    steps = parser.add_subparsers(dest="step", required=True)
    one = steps.add_parser("stage", help="the archives of the kernel and the sources, the notices")
    one.add_argument("--version", required=True)
    one.add_argument("--image", type=Path, required=True)
    one.add_argument("--elf", type=Path, required=True)
    one.add_argument("--licenses-base", type=Path, required=True,
                     help="the notices of the packages of the base image")
    one.add_argument("--licenses-full", type=Path, required=True,
                     help="the notices of the packages of the full image")
    one.add_argument("--licenses-pi5", type=Path, required=True,
                     help="the notices of the packages of the image of the Raspberry Pi 5")
    one.add_argument("--cache", type=Path, default=ROOT / "target" / "dist-cache")
    one.add_argument("--out", type=Path, required=True)
    two = steps.add_parser("pack", help="the archives that run, the SBOM and SHA256SUMS")
    two.add_argument("--version", required=True)
    two.add_argument("--stage", type=Path, required=True)
    two.add_argument("--image", type=Path, required=True)
    two.add_argument("--base-image", type=Path, required=True)
    two.add_argument("--full-image", type=Path, required=True)
    two.add_argument("--pi5", type=Path, required=True,
                     help="the directory of the files of the Raspberry Pi 5")
    two.add_argument("--packages", type=Path, required=True,
                     help="the signed package files the index lists")
    two.add_argument("--index", type=Path, required=True)
    two.add_argument("--index-sig", type=Path, required=True)
    two.add_argument("--out", type=Path, required=True)
    three = steps.add_parser("pack-packages", help="the index, the SBOM and SHA256SUMS of a packages-only update")
    three.add_argument("--name", required=True, help="<series>-pkgs.<k>")
    three.add_argument("--packages", type=Path, required=True,
                       help="the signed package files the index lists")
    three.add_argument("--index", type=Path, required=True)
    three.add_argument("--index-sig", type=Path, required=True)
    three.add_argument("--out", type=Path, required=True)
    four = steps.add_parser("sources", help="the source archives of the GPL packages into the cache")
    four.add_argument("--cache", type=Path, default=ROOT / "target" / "dist-cache")
    args = parser.parse_args()
    if args.step == "stage":
        refuse_local_relibc()
    {"stage": stage, "pack": pack, "pack-packages": pack_packages,
     "sources": fetch_sources}[args.step](args)


if __name__ == "__main__":
    main()
