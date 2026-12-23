# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""What the build scripts of the Wayland stack (build-libffi.py,
build-wayland.py, build-xkbcommon.py, build-weston.py) share: finding the
LLVM tools, running a command with a log, fetching a pinned archive with its
SHA-256 checked, the compiler flags for the sysroot of relibc, and the check of
the names an archive leaves undefined against what relibc's libc.a and libm.a
define.

The checks are the ones tools/build-freetype.py makes, written once for the
four scripts: a name left undefined that the C library does not define is
listed (the build then decides whether a local shim of the port gives it, see
`missing_names`), and the objects may not hold the path of the build."""

from hashlib import sha256
from pathlib import Path
import bz2
import gzip
import lzma
import os
import shutil
import subprocess
import tarfile
from urllib.request import urlopen
import zlib

ROOT = Path(__file__).resolve().parents[1]
RELIBC = ROOT / "target" / "relibc" / "sysroot"
# Cortex-A53 erratum 835769 (the PinePhone's A64), as the other objects.
A53_ERRATA = "-mfix-cortex-a53-835769"
# Compiler-generated async unwind rows for C frames; no outlining.
UNWIND_CFLAGS = ("-fasynchronous-unwind-tables", "-mllvm", "-enable-machine-outliner=never")


def tool(name: str, brew_formula: str | None = None) -> Path:
    """The LLVM tool `name`: STAFETO_C_TOOL_DIR, Homebrew's formula, the PATH."""
    override = os.environ.get("STAFETO_C_TOOL_DIR")
    if override and (Path(override) / name).exists():
        return Path(override) / name
    if brew_formula:
        path = Path(f"/opt/homebrew/opt/{brew_formula}/bin/{name}")
        if path.exists():
            return path
    found = shutil.which(name)
    if found is None:
        raise SystemExit(f"missing {name}; install LLVM and lld")
    return Path(found).absolute()


def run(log: Path, *args, cwd: Path | None = None, env: dict | None = None) -> None:
    """Runs a command, appends its output to the log, and stops the build on failure."""
    with log.open("a") as out:
        out.write("$ " + " ".join(map(str, args)) + "\n")
        out.flush()
        result = subprocess.run([str(a) for a in args], cwd=cwd, env=env, stdout=out,
                                stderr=subprocess.STDOUT)
    if result.returncode:
        print("\n".join(log.read_text(errors="replace").splitlines()[-60:]))
        raise SystemExit(f"command failed: {' '.join(map(str, args))}")


def fetch(url: str, digest: str, cache: Path, name: str | None = None) -> Path:
    """The archive of `url` in the cache directory, SHA-256 checked. The cached
    copy is used when its digest is right; a wrong download is removed."""
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / (name or Path(url).name)
    if not archive.exists() or sha256(archive.read_bytes()).hexdigest() != digest:
        try:
            with urlopen(url) as response:
                archive.write_bytes(response.read())
        except OSError as error:
            raise SystemExit(f"cannot fetch {url} (SHA-256 {digest}): {error}")
    if sha256(archive.read_bytes()).hexdigest() != digest:
        archive.unlink()
        raise SystemExit(f"the archive {url} has an unexpected SHA-256 (expected {digest})")
    return archive


def tar_bytes(data: bytes) -> bytes:
    """The tar stream of an archive in gzip, bzip2 or xz, and `data` itself for any other."""
    for magic, module in ((b"\x1f\x8b", gzip), (b"BZh", bz2), (b"\xfd7zXZ\0", lzma)):
        if data.startswith(magic):
            try:
                return module.decompress(data)
            except (OSError, EOFError, ValueError, lzma.LZMAError, zlib.error):
                return data
    return data


def fetch_tar(url: str, digest: str, cache: Path) -> Path:
    """`fetch` for an archive that the server makes on demand: `digest` is the SHA-256 of the tar
    stream inside, which stays when the server compresses it another way."""
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / Path(url).name

    def right() -> bool:
        return sha256(tar_bytes(archive.read_bytes())).hexdigest() == digest

    if not archive.exists() or not right():
        try:
            with urlopen(url) as response:
                archive.write_bytes(response.read())
        except OSError as error:
            raise SystemExit(f"cannot fetch {url} (tar SHA-256 {digest}): {error}")
        if not right():
            archive.unlink()
            raise SystemExit(f"the tar stream of {url} has an unexpected SHA-256 (expected {digest})")
    return archive


def unpack(archive: Path, into: Path) -> Path:
    """Unpacks an archive below `into` and returns its one top directory."""
    into.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive) as members:
        members.extractall(into, filter="data")
    tops = [p for p in into.iterdir() if p.is_dir()]
    if len(tops) != 1:
        raise SystemExit(f"{archive.name} unpacks to {len(tops)} directories")
    return tops[0]


def tree_digest(*directories: Path) -> str:
    """One digest of every file under the directories (names and contents)."""
    h = sha256()
    for directory in directories:
        for p in sorted(directory.rglob("*")):
            if p.is_file():
                h.update(str(p.relative_to(directory)).encode())
                h.update(p.read_bytes())
    return h.hexdigest()


def check_sysroot() -> Path:
    """The sysroot of relibc, or a stop with the command that builds it."""
    libc = RELIBC / "lib" / "libc.a"
    if not (RELIBC / "include" / "stdio.h").exists() or not libc.exists():
        raise SystemExit("build relibc with cargo xtask relibc first")
    return libc


def target_cc(clang: Path, *extra: str) -> list[str]:
    """The compiler command for the AArch64 Linux target against the headers of
    relibc: no system headers of the host, no outlined atomics, no position
    independence (the programs link statically)."""
    return [str(clang), "--target=aarch64-linux-gnu", "-nostdinc",
            "-isystem", str(RELIBC / "include"), "-mno-outline-atomics",
            "-fno-pic", "-fstack-protector-strong", A53_ERRATA, *UNWIND_CFLAGS,
            f"-fmacro-prefix-map={ROOT}/=", "-ffunction-sections", "-fdata-sections",
            *extra]


def names(listing: str) -> list[str]:
    """The names in the output of `llvm-nm --format=just-symbols`."""
    return [line.strip() for line in listing.splitlines()
            if line.strip() and not line.strip().endswith(":")]


def nm(nm_tool: Path, *args) -> list[str]:
    result = subprocess.run([str(nm_tool), "--format=just-symbols", *map(str, args)],
                            capture_output=True, text=True, check=True)
    return names(result.stdout)


def libc_names(nm_tool: Path) -> set[str]:
    """The global names libc.a and libm.a of the sysroot define."""
    found: set[str] = set()
    for archive in ("libc.a", "libm.a"):
        found |= set(nm(nm_tool, "-g", "--defined-only", RELIBC / "lib" / archive))
    return found


def undefined_names(log: Path, lld: Path, nm_tool: Path, objects: list[Path], scratch: Path) -> list[str]:
    """The names the objects leave undefined among themselves: one relocatable
    link settles which of them answer for each other."""
    joined = scratch / "joined.o"
    run(log, lld, "-r", "-o", joined, *objects)
    found = sorted(set(nm(nm_tool, "-u", joined)))
    joined.unlink()
    return found


def missing_names(undefined: list[str], provided: set[str]) -> list[str]:
    """The undefined names the C library does not define (the symbols that steps
    1 and 2 of plan G8v add, or ones that never will be there)."""
    return [n for n in undefined if n not in provided]


def build_path_violations(objects: list[Path]) -> list[str]:
    """The objects that hold the directory of the build (a __FILE__ or a debug
    path that -fmacro-prefix-map should have mapped)."""
    root = str(ROOT).encode()
    return [f"{ROOT} (the build directory is in {obj.name})"
            for obj in objects if root in obj.read_bytes()]


def run_all(log: Path, commands: list, jobs: int | None = None) -> None:
    """Runs the commands (lists of arguments) in parallel; their outputs go to
    the log one command after the other. Every command runs; when some fail,
    the errors of each are printed and the build stops."""
    from concurrent.futures import ThreadPoolExecutor

    def one(args):
        result = subprocess.run([str(a) for a in args], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, errors="replace")
        return args, result.returncode, result.stdout

    failed = []
    with ThreadPoolExecutor(max_workers=jobs or int(os.environ.get("STAFETO_BUILD_JOBS", "0")) or os.cpu_count() or 4) as pool:
        with log.open("a") as out:
            for args, code, text in pool.map(one, commands):
                out.write("$ " + " ".join(map(str, args)) + "\n" + text)
                if code:
                    failed.append((args, text))
    for args, text in failed:
        errors = [line for line in text.splitlines() if "error" in line][:6]
        print(f"FAILED {args[-1] if args[-2] != '-o' else args[-3]}:")
        print("\n".join("  " + line for line in errors))
    if failed:
        raise SystemExit(f"{len(failed)} commands failed")


def meson_block(text: str, marker: str) -> str:
    """The text of the bracketed list that starts at `marker` in a meson.build
    (to the `]` that closes it); the tests compare the file lists of the build
    scripts with the archive's own."""
    start = text.index(marker)
    open_at = text.index("[", start)
    depth = 0
    for i in range(open_at, len(text)):
        if text[i] == "[":
            depth += 1
        elif text[i] == "]":
            depth -= 1
            if depth == 0:
                return text[open_at:i + 1]
    raise ValueError(f"no end of the list at {marker}")


def quoted_c_files(block: str) -> list[str]:
    """The quoted .c names of a meson list, in order."""
    import re
    return re.findall(r"'([A-Za-z0-9_./+-]+\.c)'", block)


# The names libc.a of relibc asks of the layer under it (the system calls of
# the program's image) all start with this; the Rust program supplies them.
LAYER_PREFIX = "stafeto_"


def link_check(log: Path, lld: Path, objects: list[Path], archives: list[Path]) -> list[str]:
    """Links the objects as a static program with libc.a, libm.a and the archives, as
    far as a link with no layer goes, and returns the unresolved names that are
    not the layer's. `main` is the entry; unused sections are dropped, as the real
    link drops them. Nothing is written."""
    command = [str(lld), "-static", "-e", "main", "--gc-sections", "--unresolved-symbols=report-all", "--error-limit=0",
               "-o", os.devnull, *map(str, objects), *map(str, archives),
               str(RELIBC / "lib" / "libc.a"), str(RELIBC / "lib" / "libm.a")]
    result = subprocess.run(command, capture_output=True, text=True)
    with log.open("a") as out:
        out.write("$ " + " ".join(command) + "\n" + result.stderr)
    found = set()
    for line in result.stderr.splitlines():
        marker = "undefined symbol: "
        if marker in line:
            found.add(line.split(marker, 1)[1].strip())
    return sorted(n for n in found if not n.startswith(LAYER_PREFIX))
