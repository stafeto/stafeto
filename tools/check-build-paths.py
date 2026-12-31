#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Fails when a release file holds a path of the machine that built it (docs/release.md).

`check-build-paths.py PATH...` reads each file and each file under each
directory, unpacks tar archives (plain, gzip, bzip2, xz) and compressed
files (the disks of EC2) down to their members, and searches the bytes for:

- the home folder of the person who runs the build, the tree, CARGO_HOME,
  RUSTUP_HOME, STAFETO_RELIBC_LOCAL and the temporary folder, each as given and
  with its links resolved, all read at run time;
- the shapes of such paths on a build machine of another person: a home under
  /Users or /home (/home/root and /home/user pass), the cargo and rustup
  folders of /root, the temporary folders of
  macOS, and the cargo registry.

Each is searched in the bytes as ASCII and as UTF-16 (the strings of the EFI
loader). A path of this machine ends at `/` or at a byte no path holds; one of
a single part, such as /build, begins after such a byte too. A home of /root is
no path to search for: the images name it in /etc/passwd. The cargo and rustup
folders under it and a tree under it are searched.

The source archives (`*-gpl-sources.tar.xz`, `*-src.tar.xz`) hold what others
wrote: their files are searched for the paths of this machine alone, and the
archives inside them (the sources as their authors released them, our tree and
relibc at their commits) by the names of their members alone. The owner and
group of every member of an archive may not be the user of this machine.

A plain `/home/<name>/` of another person passes: the examples and tests that
upstream programs ship hold such paths.

It reads the bytes as they are: a path inside a compressed section of a file of
another format is not found."""

import bz2
import gzip
import io
import lzma
import os
from pathlib import Path
import re
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
# The bytes of a path that are printed with a finding: the rest of a path, with no spaces.
TAIL = re.compile(rb"[A-Za-z0-9_./+@%=,-]*")
SHAPES = (
    rb"/Users/[A-Za-z0-9._-]+/",
    rb"/home/(?!root/|user/)[A-Za-z0-9._-]+/(?:\.cargo|\.rustup|work|actions-runner)/",
    rb"/home/runner/",
    rb"/root/\.(?:cargo|rustup)/",
    rb"/(?:private/)?var/folders/[A-Za-z0-9._+-]+/",
    rb"/private/tmp/",
    rb"/\.cargo/registry/src/",
)


def needles() -> list[bytes]:
    """The paths of this machine that no release file may hold."""
    home = Path.home()
    found = [home, ROOT,
             Path(os.environ.get("CARGO_HOME") or home / ".cargo"),
             Path(os.environ.get("RUSTUP_HOME") or home / ".rustup"),
             Path(tempfile.gettempdir())]
    if os.environ.get("STAFETO_RELIBC_LOCAL"):
        found.append(Path(os.environ["STAFETO_RELIBC_LOCAL"]))
    out = set()
    for path in found:
        for form in (str(path.absolute()), str(path.resolve())):
            # Paths stafeto names itself: /tmp, and /root, the home of its root user.
            if form not in ("/", "/root", "/tmp", "/private/tmp", "/var/tmp"):
                out.add(form.rstrip("/").encode())
    return sorted(out)


# A byte of a name in a path, and printable UTF-16 text from a `/` on.
NAME = re.compile(rb"[A-Za-z0-9._-]")
WIDE = re.compile(rb"/\x00(?:[\x20-\x7e]\x00){3,}")


def whole(data: bytes, at: int, needle: bytes) -> bool:
    """Whether `needle` at `at` is a path of its own or the start of a longer one."""
    end = at + len(needle)
    if NAME.match(data, end):
        return False
    return needle.count(b"/") > 1 or at == 0 or not NAME.match(data, at - 1)


def scan(data: bytes, known: list[bytes], shapes: tuple = SHAPES) -> list[bytes]:
    """The paths of a build machine in `data`, in ASCII and in UTF-16."""
    runs = []
    for match in WIDE.finditer(data):
        start = match.start()
        # The character before, for the edge of a name.
        if start >= 2 and data[start - 1] == 0 and 0x20 <= data[start - 2] <= 0x7e:
            start -= 2
        runs.append(data[start:match.end()][::2])
    wide = b"\0".join(runs)
    return places_in(data, known, shapes) + places_in(wide, known, shapes)


def places_in(data: bytes, known: list[bytes], shapes: tuple) -> list[bytes]:
    """The paths of a build machine in the bytes `data`, one for each place."""
    places: dict[int, int] = {}
    for needle in known:
        at = data.find(needle)
        while at >= 0:
            if whole(data, at, needle):
                places[at] = max(places.get(at, 0), at + len(needle))
            at = data.find(needle, at + 1)
    for shape in shapes:
        for match in re.finditer(shape, data):
            places.setdefault(match.start(), match.end())
    out, last = [], 0
    for at, end in sorted(places.items()):
        if at < last:
            continue
        last = TAIL.match(data, end).end()
        out.append(data[at:last])
    return out


SOURCES = re.compile(r"-(gpl-sources|src)\.tar\.xz$")


def members(name: str, data: bytes, source: bool = False, inner: bool = False):
    """(name, bytes, shapes searched) of every file inside `data`, itself when
    it is not packed. In a `source` archive an `inner` archive gives the names
    of its members alone."""
    shapes = () if source else SHAPES
    for magic, module in ((b"\x1f\x8b", gzip), (b"BZh", bz2), (b"\xfd7zXZ\0", lzma)):
        if data.startswith(magic):
            try:
                yield from members(name, module.decompress(data), source, inner)
                return
            except (OSError, EOFError, ValueError, lzma.LZMAError):
                break
    if data[257:262] == b"ustar":
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
                found = [(info, tar.extractfile(info).read() if info.isfile() else None)
                         for info in tar]
        except tarfile.TarError:
            # A broken archive among the test files of a source: its bytes as they are.
            found = None
        if found is not None:
            # The names and targets of the members are bytes of the archive too.
            listed = "".join(f"{i.name}\n{i.linkname}\n" for i, _ in found).encode()
            yield f"{name}: names", listed, shapes
            owners = {owner for i, _ in found for owner in (i.uname, i.gname)}
            if Path.home().name in owners - {"root", "runner", ""}:
                yield f"{name}: owners", str(Path.home()).encode(), shapes
            if source and inner:
                return
            for info, content in found:
                if content is not None:
                    yield from members(f"{name}: {info.name}", content, source, True)
            return
    yield name, data, shapes


def files(paths: list[Path]):
    for path in paths:
        if path.is_dir():
            yield from files(sorted(path.iterdir()))
        elif path.is_file():
            yield path
        else:
            raise SystemExit(f"check-build-paths: {path} is missing")


def hidden(text: bytes, known: list[bytes]) -> str:
    """The finding with the paths of this machine by their kind: a log of the
    release is public and must not repeat what it refuses."""
    shown = text.decode(errors="replace")
    shown = shown.replace(str(ROOT), "<tree>").replace(str(Path.home()), "<home>")
    return re.sub(r"/(Users|home)/[A-Za-z0-9._-]+", r"/\1/<someone>", shown)


def check(paths: list[Path], out=print) -> int:
    """Reports the paths found; returns how many there are."""
    known = needles()
    total = read = 0
    for path in files(paths):
        source = SOURCES.search(path.name) is not None
        for name, data, shapes in members(str(path), path.read_bytes(), source):
            read += 1
            found = scan(data, known, shapes)
            if not found:
                continue
            total += len(found)
            examples = sorted({hidden(f, known) for f in found})
            out(f"{hidden(name.encode(), known)}: {len(found)} paths of the build machine")
            for example in examples[:4]:
                out(f"    {example[:200]}")
            if len(examples) > 4:
                out(f"    and {len(examples) - 4} more")
    out(f"check-build-paths: {total} paths of the build machine in {read} files")
    return total


def main(argv: list[str]) -> None:
    if not argv:
        raise SystemExit("usage: check-build-paths.py PATH...")
    if check([Path(a) for a in argv]):
        raise SystemExit("check-build-paths: a release file holds a path of the build machine")


if __name__ == "__main__":
    main(sys.argv[1:])
