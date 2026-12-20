#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Compile the policy of the worker's round with the host test, then with deliberate breaks
(a knob read and ignored, a cap that ignores the budget): each break must fail the test."""

from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PORT = HERE.parents[1] / "ports" / "f-stack"
HEADER = (PORT / "ff_stafeto_round.h").read_text()
TEST = (HERE / "round-host.c").read_text()

BREAKS = {
    "event limit ignored": ("? (int)events : room;", "? room : room;"),
    "knob ignored": ("return every != 0 && batch >= every;", "return (void)batch, (void)every, 0;"),
    "group off by one": ("return every != 0 && batch >= every;", "return every != 0 && batch > every;"),
    "cap ignores the knob being off": ("if (budget_us == 0 || ns_per_event == 0 || room <= 1)", "if (budget_us == 99999)"),
    "cap can be zero": ("if (fit < 1)\n        fit = 1;", ""),
    "parse takes junk": ("if (*text < '0' || *text > '9')\n            return 0;", "if (*text < '0' || *text > '9')\n            break;"),
    "average never moves": ("return old == 0 ? sample : old - old / 8 + sample / 8;", "return old == 0 ? sample : old;"),
}


def build(folder, header):
    (folder / "ff_stafeto_round.h").write_text(header)
    (folder / "host.c").write_text(TEST)
    exe = folder / "check"
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-I", folder,
                    folder / "host.c", "-o", exe], check=True)
    return subprocess.run([exe], capture_output=True, text=True)


with tempfile.TemporaryDirectory() as tmp:
    folder = Path(tmp)
    good = build(folder, HEADER)
    good.check_returncode()
    print(good.stdout.strip())
    for name, (old, new) in BREAKS.items():
        if HEADER.count(old) != 1:
            raise SystemExit(f"{name}: stale mutation")
        result = build(folder, HEADER.replace(old, new))
        if result.returncode != 1 or "round check failed" not in result.stderr:
            raise SystemExit(f"{name}: not caught: {result}")
        print(f"{name}: caught ({result.stderr.strip()})")
