#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Assemble the relocatable sysroot after xtask has built both libc variants."""

import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SO = runpy.run_path(str(ROOT / "tools/build-libc-so.py"))
TARGET = "aarch64-unknown-linux-musl"


def stable_member_names(archive, pin):
    # Cargo hashes path-dependent remap flags into the object filenames.
    # Change only the GNU ar long-name table, preserving every byte offset.
    revision = pin.removeprefix("local:")[:16].encode()
    if not re.fullmatch(rb"[0-9a-f]{16}", revision):
        raise SystemExit(f"invalid relibc revision: {pin}")
    with archive.open("r+b") as stream:
        if stream.read(8) != b"!<arch>\n":
            raise SystemExit(f"invalid archive: {archive}")
        while header := stream.read(60):
            size = int(header[48:58])
            if header[:16].rstrip() == b"//":
                start = stream.tell()
                names = stream.read(size)
                stream.seek(start)
                stream.write(re.sub(rb"(?m)^relibc-[0-9a-f]{16}(?=\.)", b"relibc-" + revision, names))
                return
            stream.seek(size + size % 2, os.SEEK_CUR)
    raise SystemExit(f"missing GNU ar name table: {archive}")


def assemble(kit, series):
    sysroot = kit / "sysroot"
    lib = sysroot / "lib"
    shutil.copytree(ROOT / "target/relibc/sysroot", sysroot)
    for name in ("libc.so", "crt1.o"):
        shutil.copyfile(SO["SYSROOT"] / "lib" / name, lib / name)
    rust = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    unwind = rust / "lib/rustlib" / TARGET / "lib/self-contained/libunwind.a"
    if not unwind.is_file():
        raise SystemExit(f"install the Rust target: rustup target add {TARGET}")
    shutil.copyfile(unwind, lib / "libgcc_s.a")
    for name in ("pthread", "rt", "dl", "util"):
        # The symbols live in libc. An empty ar archive satisfies -lNAME.
        (lib / f"lib{name}.a").write_bytes(b"!<arch>\n")
    for name in ("LICENSE", "LICENSE-GCC-exception-3.1", "LICENSE-MIT"):
        shutil.copyfile(ROOT / name, kit / name)
    licenses = rust / "share/doc/rust/licenses"
    (kit / "LICENSE-libunwind").write_text(
        "libgcc_s.a is LLVM libunwind from the Rust target distribution.\n"
        "Copyright The LLVM Project contributors. Apache-2.0 WITH LLVM-exception.\n\n"
        + (licenses / "Apache-2.0.txt").read_text() + "\n" + (licenses / "LLVM-exception.txt").read_text())
    target = ROOT / "target/kit-crt"
    flags = ["-Ctarget-feature=+fix-cortex-a53-835769", "-Cllvm-args=--enable-machine-outliner=never"]
    for path, replacement in [(ROOT, "/stafeto"), (rust, "/rust"),
                              (os.environ.get("CARGO_HOME", Path.home() / ".cargo"), "/cargo")]:
        flags.append(f"--remap-path-prefix={path}={replacement}")
    subprocess.run(["cargo", "build", "--locked", "--release", "-p", "posix-crt",
                    "--target", "aarch64-unknown-none", "--target-dir", target],
                   cwd=ROOT, check=True, env=dict(SO["profile_free_env"](), CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags)))
    crt = target / "aarch64-unknown-none/release/libposix_crt.a"
    # A Rust program supplies its own panic handler; C keeps the CRT default.
    symbols = subprocess.check_output([SO["llvm"]("llvm-nm"), "--defined-only", crt], text=True)
    handler, = [s.split()[-1] for s in symbols.splitlines() if s.endswith("rust_begin_unwind")]
    subprocess.run([SO["llvm"]("llvm-objcopy"), "--strip-debug", "--weaken-symbol", handler,
                    crt, lib / "libposix_crt.a"], check=True)
    (kit / "series").write_text(series + "\n")
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    pin = (ROOT / "target/relibc/stamp").read_text().split()[0]
    stable_member_names(lib / "libc.a", pin)
    (kit / "commit").write_text(commit + "\n")
    (kit / "relibc").write_text(pin + "\n")
    shutil.copyfile(ROOT / "docs/build-kit.md", kit / "README.md")
    shutil.copyfile(ROOT / "target/relibc/THIRD-PARTY-NOTICES", kit / "THIRD-PARTY-NOTICES")
    (kit / "bin").mkdir()
    driver = kit / "bin/stafeto-cc"
    template = (ROOT / "tools/stafeto-cc").read_text()
    driver.write_text(template.replace("@SERIES@", series).replace('"@LD_FLAGS@"', repr(SO["PROGRAM_LD"])))
    driver.chmod(0o755)
    (kit / ".cargo").mkdir()
    (kit / ".cargo/config.toml").write_text(f"""[build]
target = "{TARGET}"

[target.{TARGET}]
linker = "stafeto-cc"
rustflags = [
    "-Clink-self-contained=no", "-Clinker-flavor=ld",
    "-Ctarget-feature=-crt-static,+fix-cortex-a53-835769", "-Crelocation-model=pic",
    "-Clink-arg=--stafeto-rust", "-Clink-arg=--stafeto-series={series}",
]
""")
    for file in kit.rglob("*"):
        if file.is_file() and os.fsencode(ROOT) in file.read_bytes():
            raise SystemExit(f"build directory embedded in {file.name}")


if __name__ == "__main__":
    destination = Path(sys.argv[1]).absolute()
    if destination.exists():
        raise SystemExit(f"kit destination already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        kit = Path(tmp) / "kit"
        assemble(kit, sys.argv[2])
        kit.rename(destination)
