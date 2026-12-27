#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Build the guest programs from a relocated release archive, offline."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

import dist


ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-unknown-linux-musl"


def bitflags(work):
    packages = tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
    package, = [p for p in packages if p["name"] == "bitflags" and p["version"].startswith("2.")]
    name = "bitflags-" + package["version"]
    cache = Path(os.getenv("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
    for archive in cache.glob(f"*/{name}.crate"):
        if hashlib.sha256(archive.read_bytes()).hexdigest() == package["checksum"]:
            with tarfile.open(archive) as tar:
                tar.extractall(work, filter="data")
            (work / name).rename(work / "bitflags")
            return
    raise SystemExit(f"missing locked {name}; run cargo fetch --locked")


def probe(work, version):
    archive = work / dist.kit_archive(version)
    source = work / "stage" / archive.name.removesuffix(".tar.xz")
    dist.build_kit(source, version)
    dist.write_tar_xz(archive, source)
    with tarfile.open(archive) as tar:
        tar.extractall(work, filter="data")
    kit = work / "moved kit"
    (work / source.name).rename(kit)
    shutil.copytree(kit / ".cargo", work / ".cargo")
    bitflags(work)
    shutil.copyfile(work / "bitflags/examples/fmt.rs", work / "fmt.rs")
    shutil.copyfile(ROOT / "tools/kit-probe.rs", work / "main.rs")
    shutil.copyfile(ROOT / "tools/kit-align.rs", work / "align.rs")
    shutil.copyfile(ROOT / "tools/kit-tls.c", work / "tls-align.c")
    shutil.copyfile(ROOT / "tools/kit-math.c", work / "math-gnu.c")
    shutil.copyfile(ROOT / "tools/kit-c11.c", work / "math-c11.c")
    shutil.copyfile(ROOT / "target/busybox/source/scripts/echo.c", work / "echo.c")
    (work / "hello.c").write_text('#include <stdio.h>\nint main(void){puts("kit c ok");return 0;}\n')
    (work / "Cargo.toml").write_text("""[package]
name = "kit-test"
version = "0.1.0"
edition = "2021"
[dependencies]
bitflags = { path = "bitflags" }
[[bin]]
name = "kit-std"
path = "main.rs"
[[bin]]
name = "kit-fmt"
path = "fmt.rs"
[[bin]]
name = "kit-align"
path = "align.rs"
""")
    rust = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    paths = [kit / "bin", rust / "bin", Path("/opt/homebrew/opt/llvm/bin")]
    paths.extend(Path(p).resolve() for p in os.get_exec_path() if p and not Path(p).resolve().is_relative_to(ROOT))
    env = dict(PATH=os.pathsep.join(map(str, paths)), HOME=str(work), CARGO_HOME=str(work / "cargo"),
               TMPDIR=str(work), CARGO_NET_OFFLINE="true")
    commands = [["stafeto-cc", "hello.c", "-o", "kit-dynamic"],
                ["stafeto-cc", "-static", "hello.c", "-o", "kit-static"],
                ["stafeto-cc", "echo.c", "-o", "kit-echo"],
                ["stafeto-cc", "-static", "tls-align.c", "-o", "kit-tls", "-lpthread"],
                ["stafeto-cc", "tls-align.c", "-o", "kit-tls-dynamic"],
                ["stafeto-cc", "-D_GNU_SOURCE", "-Wall", "-Werror", "math-gnu.c", "-o", "kit-math"],
                ["stafeto-cc", "-std=c11", "-Wall", "-Werror", "math-c11.c", "-o", "kit-c11"],
                ["cargo", "build", "--release", "--offline"]]
    prefix = []
    if sys.platform == "darwin":
        profile = f"(version 1)(allow default)(deny file-read* (subpath {json.dumps(str(ROOT))}))"
        prefix = ["sandbox-exec", "-p", profile]
    elif sys.platform == "linux":
        prefix = ["bwrap", "--bind", "/", "/", "--dev", "/dev", "--tmpfs", str(ROOT), "--"]
    else:
        raise SystemExit("kit-probe requires sandbox-exec or Linux bubblewrap")
    hidden = subprocess.run([*prefix, "test", "!", "-r", ROOT / "Cargo.toml"], cwd=work, env=env)
    if hidden.returncode:
        raise SystemExit("the kit build can read the checkout or the sandbox failed")
    def refuse(cmd, message, **extra):
        result = subprocess.run([*prefix, *cmd], env=dict(env, **extra), cwd=work,
                                capture_output=True, text=True)
        if not result.returncode or message not in result.stderr:
            raise SystemExit(f"expected {message} from {cmd}: {result.stderr}")

    subprocess.run([*prefix, "stafeto-cc", "-v"], cwd=work, env=env, check=True)
    def cc(*args):
        result = subprocess.run([*prefix, "stafeto-cc", *args], cwd=work, env=env,
                                check=True, capture_output=True, text=True)
        return result.stdout + result.stderr

    for args, expected in [(("-dumpmachine",), "aarch64"), (("-print-resource-dir",), "clang"),
                           (("-###", "hello.c"), "hello.c"), (("--help",), "USAGE:")]:
        if expected not in cc(*args):
            raise SystemExit(f"clang query failed: {args}")
    # Each list exceeds 2.5 MiB even after response-file parsing.
    long_options = ("-L" + "x" * 220 + "\n") * 12000
    (work / "compile.rsp").write_text(long_options + '-c hello.c -o "hello object.o"')
    cc("@compile.rsp")
    if (work / "hello object.o").read_bytes()[16:18] != b"\x01\x00":
        raise SystemExit("response file -c did not produce a relocatable object")
    (work / "link.rsp").write_text('-o rsp -MD hello.c')
    cc("@link.rsp")
    if not (work / "rsp").is_file() or not (work / "rsp.d").read_text().startswith("rsp: hello.c"):
        raise SystemExit("response file lost the output or its dependencies")
    (work / "rust.rsp").write_text(long_options + '--stafeto-rust "hello object.o" -o rust-link')
    cc("@rust.rsp")
    if b"/lib/ld.so\0" in (work / "rust-link").read_bytes():
        raise SystemExit("response file lost Rust linker mode")
    shutil.copyfile(work / "hello.c", work / "path,-shared,.c")
    cc("path,-shared,.c", "-o", "comma")
    (work / "bad.rsp").write_text("-Wl,-shared hello.c")
    refuse(["stafeto-cc", "@bad.rsp"], "shared libraries are unsupported")
    subprocess.run([*prefix, "stafeto-cc", "-x", "c", "-", "-lpthread", "-lrt", "-ldl", "-lutil"],
                   cwd=work, env=env, input=(work / "hello.c").read_bytes(), check=True)
    for option in ("-pie", "-static-pie", "-shared"):
        refuse(["stafeto-cc", option, "hello.c"], "unsupported")
    refuse([*commands[-1], "--bin", "kit-std"], "unset RUSTFLAGS", RUSTFLAGS="-Copt-level=1")
    refuse(commands[0], "requested ABI series 999.0", STAFETO_SERIES="999.0")
    for cmd in commands:
        result = subprocess.run([*prefix, *cmd], env=env, cwd=work, stderr=subprocess.PIPE, text=True)
        sys.stderr.write(result.stderr)
        if result.returncode:
            raise SystemExit(f"{cmd} failed")
        # A flag that rustc does not support is a hard error in a later toolchain.
        if "for `-Ctarget-feature`" in result.stderr:
            raise SystemExit(f"{cmd}: the kit passes a target feature that rustc does not support")
    out = ROOT / "target/kit-probe"
    out.mkdir(exist_ok=True)
    for name in ["kit-dynamic", "kit-static", "kit-echo", "kit-std", "kit-fmt", "kit-tls", "kit-tls-dynamic", "kit-align", "kit-math", "kit-c11"]:
        binary = work / name if (work / name).exists() else work / "target" / TARGET / "release" / name
        elf = binary.read_bytes()
        if (b"/lib/ld.so\0" in elf) != (name in ("kit-dynamic", "kit-echo", "kit-math", "kit-c11", "kit-tls-dynamic")):
            raise SystemExit(f"{name}: wrong linkage")
        shutil.copyfile(binary, out / name)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        probe(Path(tmp).resolve(), sys.argv[1])
