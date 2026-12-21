#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Build individual libc-test executables against the guest sysroot."""

from pathlib import Path
import runpy
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
TREE = ROOT / "target/libc-test-upstream"
REV = "63e36e934e8f2bedf645303a90b64098e2af6c8f"
OUT = ROOT / "target/libc-test"
SO = runpy.run_path(str(ROOT / "tools/build-libc-so.py"))
SRC = TREE / "src"


def source():
    if not TREE.exists():
        subprocess.run(["git", "init", TREE], check=True)
    if subprocess.run(["git", "rev-parse", "--verify", "HEAD"], cwd=TREE,
                      capture_output=True).stdout.strip() != REV.encode():
        subprocess.run(["git", "fetch", "--depth=1", "https://repo.or.cz/libc-test.git",
                        REV], cwd=TREE, check=True)
        subprocess.run(["git", "checkout", "--detach", REV], cwd=TREE, check=True)
    subprocess.run(["git", "diff", "--exit-code", REV], cwd=TREE, check=True)


def area(path):
    if path.parent.name == "math":
        return "math"
    name = path.stem
    for group, prefixes in {
        "string": ("string", "strto", "wcsto", "wcsstr", "basename", "dirname"),
        "stdio": ("fdopen", "fscanf", "fwscanf", "memstream", "popen", "snprintf",
                  "sscanf", "swprintf", "ungetc"),
        "pthread": ("pthread", "sem_"),
        "network": ("inet_", "socket"),
        "regex": ("regex", "regexec", "fnmatch"),
        "time": ("clock_", "time", "strftime", "strptime", "utime"),
        "locale": ("clocale", "mbc", "iconv"),
        "process": ("spawn", "vfork", "env", "argv", "ipc_", "tls_", "dlopen"),
    }.items():
        if name.startswith(prefixes):
            return group
    return "other"


def compile_c(path, obj):
    return SO["run"](SO["llvm"]("clang"), "--target=aarch64-linux-gnu", "-nostdinc",
                     "-isystem", SO["SYSROOT"] / "include", "-I", SRC / "common",
                     "-fPIC", "-fno-builtin", "-O2", "-mno-outline-atomics",
                     "-mfix-cortex-a53-835769", "-ffunction-sections", "-fdata-sections",
                     "-c", path, "-o", obj, capture=True, check=False)


def build(audit):
    source()
    OUT.mkdir(exist_ok=True)
    notices = [(TREE / name).read_bytes() for name in
               ("COPYRIGHT", "AUTHORS", "src/math/crlibm/COPYING")]
    for group in ("ucb", "crlibm"):
        for header in sorted((SRC / "math" / group).glob("*.h")):
            text = header.read_bytes().split(b"\nT(", 1)[0]
            if text not in notices:
                notices.append(text)
    (OUT / "COPYRIGHT").write_bytes(b"\n\n".join(notices))
    helpers = []
    for path in sorted((SRC / "common").glob("*.c")):
        if path.stem == "runtest":
            continue
        obj = OUT / f"common-{path.stem}.o"
        result = compile_c(path, obj)
        if result.returncode:
            print(f"helper {path.stem}: {result.stderr}", file=sys.stderr)
        else:
            helpers.append(obj)
    cases = [p for group in ("functional", "math") for p in (SRC / group).glob("*.c")
             if not p.stem.endswith("_dso")]
    cases += [SRC / f"regression/{name}.c" for name in
              ("regex-bracket-icase", "regex-negated-range", "regexec-nosub")]
    paths = {str(p.relative_to(SRC).with_suffix("")): p for p in cases}
    selected = sorted(paths) if audit else (ROOT / "tools/libc-test-pass.txt").read_text().split()
    if not selected or len(set(selected)) != len(selected):
        raise ValueError("empty or duplicate libc-test selection")
    for path in sorted((SRC / "functional").glob("*_dso.c")):
        obj = OUT / (path.stem + ".o")
        result = compile_c(path, obj)
        if result.returncode:
            raise SystemExit(result.stderr)
        SO["run"](SO["lld"](), "-shared", "-o", OUT / (path.stem + ".so"), obj)
    rows = []
    for case in selected:
        path = paths[case]
        tag = case.replace("/", "-")
        obj = OUT / (tag + ".o")
        unit = path
        if area(path) == "math" and " t[] =" in path.read_text():
            # Several long-double tables are empty for binary128.
            unit = OUT / (tag + ".c")
            unit.write_text(f'#include "{path}"\n'
                            '_Static_assert(sizeof t > 0, "no libc-test vectors");\n')
        result = compile_c(unit, obj)
        stage = "compile"
        if "static assertion failed" in result.stderr and "no libc-test vectors" in result.stderr:
            stage = "no-vectors"
        if not result.returncode:
            stage = "link"
            inputs = [obj, *helpers]
            if case == "functional/tls_align":
                inputs.append(OUT / "tls_align_dso.o")
            flags = ["--gc-sections"]
            if case == "functional/dlopen":
                flags.append("--export-dynamic")
            result = SO["link_program"](OUT / tag, inputs, flags, capture=True)
        if result.returncode:
            (OUT / (tag + ".log")).write_text(result.stderr)
            print(f"{area(path)} {case}: {stage}: {result.stderr.splitlines()[0]}")
            if not audit:
                raise SystemExit(1)
        else:
            stage = "run"
        rows.append(f"{area(path)} {case} {stage}\n")
    (OUT / "manifest").write_text("".join(rows))


if __name__ == "__main__":
    build(sys.argv[1:] == ["audit"])
