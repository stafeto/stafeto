#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
"""Compare actual pass lists, preserving repeated BusyBox case names."""

from collections import Counter
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "target/measure/roots"
VARIANTS = {"ramfs": [], "layered": ["--layered"], "data": ["--data"]}


def results(suite, log):
    if suite in ("libc-test", "posix-files"):
        for line in log.splitlines():
            if line.startswith("root-case\t"):
                _, name, status = line.split("\t")
                if status == "0":
                    yield name
        return
    if suite == "busybox-tests":
        for line in log.splitlines():
            if line.startswith("bb-case\t"):
                _, app, status, name = line.split("\t", 3)
                if status == "PASS":
                    yield f"{app} {name}"
        return
    if suite == "open-posix":
        for line in (OUT.parent / "open-posix.tsv").read_text().splitlines()[1:]:
            name, status, _, _ = line.split("\t", 3)
            if status == "PASS":
                yield name
    else:
        for line in (OUT.parent / "os-test.txt").read_text().splitlines():
            if line.startswith("| ") and " | PASS | " in line:
                yield line.split(" | ", 1)[0][2:]


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    failed = False
    for suite in ("open-posix", "os-test", "busybox-tests", "libc-test", "posix-files"):
        passes = {}
        for root, flags in VARIANTS.items():
            if suite in ("libc-test", "posix-files"):
                args = [f"--{root}"]
            elif suite == "busybox-tests":
                args = ["new", *flags]
            else:
                args = [*flags, *(["--files"] if suite == "open-posix" else []), "--jobs", "1"]
            print(suite, root, flush=True)
            run = subprocess.run(["cargo", "xtask", suite, *args], cwd=ROOT,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            (OUT / f"{suite}-{root}.log").write_bytes(run.stdout)
            log = run.stdout.decode(errors="replace")
            if run.returncode:
                print(log[-3000:])
                failed = True
                continue
            names = Counter(results(suite, log))
            if not names:
                raise ValueError(f"{suite} {root}: empty pass list")
            passes[root] = names
            (OUT / f"{suite}-{root}.txt").write_text(
                "".join(f"{case}\n" for case in sorted(names.elements())))
            print(f"{suite} {root}: {sum(names.values())} passed")
        if len(passes) == len(VARIANTS):
            for root in ("layered", "data"):
                for a, b in (("ramfs", root), (root, "ramfs")):
                    for name in sorted((passes[a] - passes[b]).elements()):
                        print(f"{suite}: passes on {a}, absent from {b} passes: {name}")
    # The native image also exercises the RAM-specific groups.
    if subprocess.run(["cargo", "xtask", "posix-files"], cwd=ROOT).returncode:
        failed = True
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
