#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""The one list of the directories of the build machine and the fixed names
that stand for them in what is built: no release file names the home of the
person who built it (the check of the release files holds that, docs/release.md),
and one tree gives the same bytes in any folder.

The build scripts of the C packages take `c_flags()` and `bare_compiler()`,
the build of libc.so and xtask take `rust_maps()`. Run as a program, it
prints the pairs for rustc, one `from<tab>to` a line, which xtask reads."""

import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
# The names debuggers and symbolizers show (docs/debugging.md); xtask/src/build_paths.rs
# reads the first one back.
TREE = "/stafeto"
TOOLCHAIN = "/rust"
CARGO = "/cargo"


def rust_maps(sysroot: str) -> list[tuple[str, str]]:
    """(from, to) for `--remap-path-prefix` of a build with the toolchain at
    `sysroot`. rustc takes the last pair that matches: the tree comes last."""
    cargo_home = os.environ.get("CARGO_HOME") or str(Path.home() / ".cargo")
    pairs: list[tuple[str, str]] = []
    for path, name in ((cargo_home, CARGO), (sysroot, TOOLCHAIN), (str(ROOT), TREE)):
        for form in (path, str(Path(path).resolve())):
            if (form, name) not in pairs:
                pairs.append((form, name))
    return pairs


def c_flags() -> tuple[str, ...]:
    """The flags of clang for a C compilation: __FILE__ and the debug
    information name the tree by `TREE`."""
    return (f"-ffile-prefix-map={ROOT}={TREE}",)


def bare_compiler(directory: Path, name: str, env: dict) -> str:
    """For a package that writes the name of its compiler into the program
    (OpenSSL's `compiler:` line, nginx's configure arguments): `env` gets
    `directory` on PATH, and the answer is the compiler's name alone."""
    env["PATH"] = f"{directory}{os.pathsep}{env.get('PATH', os.defpath)}"
    return name


def main() -> None:
    sysroot = subprocess.run(["rustc", "--print", "sysroot"], cwd=ROOT, capture_output=True,
                             text=True, check=True).stdout.strip()
    for path, name in rust_maps(sysroot):
        print(f"{path}\t{name}")


if __name__ == "__main__":
    main()
