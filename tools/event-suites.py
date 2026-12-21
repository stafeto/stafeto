#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Build selected upstream event loop tests against the guest's C runtime."""

import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "target" / "event-suites"
SO = runpy.run_path(str(ROOT / "tools/build-libc-so.py"))
SYSROOT = SO["SYSROOT"]
TARGET = "aarch64-unknown-linux-musl"


def source(project, tag, revision):
    tree = OUT / project.split("/")[1]
    if not tree.exists():
        subprocess.run(["git", "clone", "--depth=1", "--branch", tag,
                        f"https://github.com/{project}.git", tree], check=True)
    if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tree).decode().strip() != revision:
        raise RuntimeError(f"{tree}: upstream revision changed")
    return tree


def compile_c(src, *flags):
    obj = OUT / (src.name + ".o")
    subprocess.run([SO["llvm"]("clang"), "--target=aarch64-linux-gnu", "-nostdinc",
                    "-isystem", SYSROOT / "include", "-fPIC", "-fno-builtin", "-O2",
                    "-mno-outline-atomics", "-mfix-cortex-a53-835769", "-ffunction-sections",
                    "-fdata-sections", *flags, "-c", src, "-o", obj], check=True)
    return obj


def libuv():
    tree = source("libuv/libuv", "v1.51.0", "5152db2cbfeb5582e9c27c5ea1dba2cd9e10759b")
    platform = OUT / "platform.h"
    # Keep relibc's ABI declarations and select libuv's portable poll backend.
    headers = ("fcntl time termios signal sys/socket sys/stat sys/ioctl sys/resource "
               "netinet/in netinet/tcp unistd pthread").split()
    platform.write_text("".join(f"#include <{h}.h>\n" for h in headers) + """
int pthread_setname_np(pthread_t, const char *);
int pthread_getname_np(pthread_t, char *, size_t);
int setgroups(size_t, const gid_t *);
#undef __linux__
#include "uv/posix.h"
""")
    unix = ("async core loop-watcher loop pipe poll signal stream tcp thread udp "
            "posix-hrtime posix-poll process tty proctitle no-fsevents").split()
    tests = "timer async loop-alive run-once signal tcp-bind-error udp-bind poll-close pipe-bind-error".split()
    sources = sorted((tree / "src").glob("*.c"))
    sources += [tree / "src/unix" / (name + ".c") for name in unix]
    sources += [tree / "test" / ("test-" + name + ".c") for name in tests]
    cases = (ROOT / "tools/libuv-pass.txt").read_text().split()
    runner = OUT / "runner.c"
    runner.write_text('#include <string.h>\n#include <errno.h>\n#include <pthread.h>\n'
                      '#include <stdlib.h>\n'
                      'int pthread_setname_np(pthread_t t, const char *s) { return ENOSYS; }\n'
                      'int main(int argc, char **argv) {\n'
                      '  if (argc != 2 || getenv("UV_THREADPOOL_SIZE")) return 2;\n' + "".join(
                          f'  extern int run_test_{name}(void);\n'
                          f'  if (!strcmp(argv[1], "{name}")) return run_test_{name}();\n'
                          for name in cases) + '  return 2;\n}\n')
    objects = [compile_c(s, "-include", platform, "-I", tree / "include", "-I", tree / "src")
               for s in sources]
    SO["link_program"](OUT / "uv-tests", [compile_c(runner), *objects], ["--gc-sections"])


def mio():
    tree = source("tokio-rs/mio", "v1.0.4", "dc25ca5b8d16115b6cb53ef0fe08b282bd56b9d6")
    manifest = tree / "Cargo.toml"
    if "[workspace]" not in manifest.read_text():
        with manifest.open("a") as f:
            f.write("\n[workspace]\n")
    shutil.copyfile(ROOT / "tools/mio-test.lock", tree / "Cargo.lock")
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"]).decode().strip())
    unwind = sysroot / "lib/rustlib" / TARGET / "lib/self-contained/libunwind.a"
    if not (OUT / "libgcc_s.a").exists():
        (OUT / "libgcc_s.a").symlink_to(unwind)
    shim = OUT / "mio-abi.c"
    shim.write_text("""
#include <string.h>
#include <errno.h>
#include <pthread.h>
#include <spawn.h>
int __xpg_strerror_r(int n, char *s, size_t len) { return strerror_r(n, s, len); }
int pthread_setname_np(pthread_t t, const char *s) { return ENOSYS; }
int posix_spawn_file_actions_addchdir_np(posix_spawn_file_actions_t *a, const char *s) {
    return ENOSYS;
}
""")
    # A dynamic executable cannot carry a TLS template. Rust std has its
    # own TLS, so link the guest startup and relibc archives statically.
    lib = ROOT / "target/relibc/sysroot/lib"
    crt = ROOT / "target/aarch64-unknown-none/release/libposix_crt.a"
    subprocess.run(["cargo", "build", "--locked", "--release", "-p", "posix-crt",
                    "--target", "aarch64-unknown-none"], cwd=ROOT, check=True)
    # std supplies the panic handler for this executable.
    symbols = subprocess.check_output([SO["llvm"]("llvm-nm"), "--defined-only", crt], text=True)
    handler, = [s.split()[-1] for s in symbols.splitlines() if s.endswith("rust_begin_unwind")]
    guest_crt = OUT / "guest-crt.a"
    subprocess.run([SO["llvm"]("llvm-objcopy"), "--weaken-symbol", handler, crt, guest_crt],
                   check=True)
    # std is built for musl: its pthread_attr_t and struct sigaction are not
    # relibc's, so the calls that take them go through tools/rust-musl-abi.c (#1063).
    wrapped = ["pthread_attr_init", "pthread_attr_destroy", "pthread_attr_setstacksize",
               "pthread_attr_setguardsize", "pthread_attr_setdetachstate", "pthread_attr_getdetachstate",
               "pthread_attr_getstack", "pthread_attr_getguardsize", "pthread_getattr_np",
               "pthread_create", "sigaction"]
    args = ["--no-pie", "-static", *SO["PROGRAM_LD"], *(f"--wrap={f}" for f in wrapped),
            guest_crt, lib / "libc.a", compile_c(shim), compile_c(ROOT / "tools/rust-musl-abi.c")]
    flags = ["-Ctarget-feature=-crt-static", "-Clinker=rust-lld", "-Crelocation-model=pic",
             f"-Lnative={lib}", f"-Lnative={OUT}", *(f"-Clink-arg={a}" for a in args)]
    # Dispatch each test in its own process, without libtest's worker thread.
    modules = ("events", "waker", "poll", "unix_pipe")
    examples = tree / "examples"
    # Cases of ours (threads and TLS of a static Rust program, #1063).
    shutil.copyfile(ROOT / "tools/rust-threads.rs", examples / "guest_threads.rs")
    for module in modules:
        text = (tree / f"tests/{module}.rs").read_text()
        text = text.replace("mod util;", '#[path = "../tests/util/mod.rs"] mod util;')
        text = text.replace("#[test]\nfn ", "pub fn ")
        (examples / f"guest_{module}.rs").write_text(text)
    cases = (ROOT / "tools/mio-pass.txt").read_text().split()
    (examples / "guest.rs").write_text("#![no_main]\n#![allow(dead_code)]\n" + "".join(
        f'#[path = "guest_{name}.rs"] mod {name};\n' for name in (*modules, "threads")) + """
#[no_mangle]
pub unsafe extern "C" fn main(argc: i32, argv: *const *const libc::c_char) -> i32 {
    if argc != 2 { return 2; }
    match std::ffi::CStr::from_ptr(*argv.add(1)).to_bytes() {
""" + "".join(f'        b"{name}" => {name}(),\n' for name in cases) + """
        _ => return 2,
    }
    libc::write(1, b"mio passed\\n".as_ptr().cast(), 11);
    0
}
""")
    result = subprocess.check_output(["cargo", "build", "--locked", "--release", "--target", TARGET,
                                     "--example", "guest", "--features", "os-poll,net,os-ext",
                                     "--message-format=json-render-diagnostics"], cwd=tree,
                                    env=dict(os.environ, CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags)))
    binary, = [r["executable"] for r in map(json.loads, result.splitlines())
               if r.get("executable") and r["target"]["name"] == "guest"]
    shutil.copyfile(binary, OUT / "mio-tests")


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    libuv()
    mio()
