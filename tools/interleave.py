#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Compile the protocol bodies against Loom without changing the image sources."""

import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def between(text, start, end):
    first = text.index(start)
    return text[first:text.index(end, first)]


def replace(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"protocol changed: expected one {old!r}")
    return text.replace(old, new)


def model():
    cmd = (ROOT / "kernel/src/cmd.rs").read_text()
    idle = (ROOT / "kernel/src/idle.rs").read_text()
    qsbr = (ROOT / "kcore/src/qsbr.rs").read_text()
    ring = between(cmd, "struct Line(AtomicU32)", "/// `RINGS[to][from]`")
    ring = replace(ring, "const fn new()", "fn new()")
    ring = replace(ring, "[const { AtomicUsize::new(0) }; RING]",
                   "std::array::from_fn(|_| AtomicUsize::new(0))")
    ring = replace(ring, "tail.wrapping_add(1), Ordering::Release",
                   "tail.wrapping_add(1), if cfg!(feature=\"break-model-ring\") "
                   "{ Ordering::Relaxed } else { Ordering::Release }")
    # Keep the existing split doorbell control. The hardware hooks in the
    # harness give the poll one iteration and record the interrupt decision.
    bell = between(idle, "const POLLING:", "/// The word of a CPU")
    bell += between(idle, "pub fn ring(to:", "\n}\n") + "\n}\n"
    bell += between(idle, "pub struct Polled", "\n}\n\n/// The poll") + "\n}\n"
    bell += between(idle, "pub fn poll(window:", "\n}\n") + "\n}\n"
    bell = bell.replace("break-idle-bell", "break-model-bell")
    for feature in ["smp-measure", "break-idle-irq"]:
        bell = bell.replace(f'feature = "{feature}"', "any()")
    grace = between(qsbr, "pub const IDLE:", "#[cfg(test)]")
    grace = replace(grace, "pub const fn new()", "pub fn new()")
    grace = replace(grace, "pub const fn unstarted()", "pub fn unstarted()")
    grace = grace.replace("[const { AtomicU64::new(0) }; N]",
                          "std::array::from_fn(|_| AtomicU64::new(0))")
    grace = replace(grace, "self.seen[..cpus]", "self.seen[..if "
                    "cfg!(feature=\"break-model-grace\") { cpus - 1 } else { cpus }]")
    return ring + bell + "pub mod qsbr { use super::*;\n" + grace + "}\nuse qsbr::Grace;\n"


def main():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "protocols.rs"
        path.write_text(model())
        env = os.environ.copy()
        env["STAFETO_MODEL"] = str(path)
        env["RUSTFLAGS"] = env.get("RUSTFLAGS", "") + " --cfg loom"
        cmd = ["cargo", "test", "--locked", "-p", "kcore", "--test", "interleave"]
        subprocess.run(cmd, cwd=ROOT, env=env, check=True)
        for feature, test in [("ring", "command_fifo"), ("bell", "idle_wake"),
                              ("notify", "notification_union"), ("grace", "grace_period")]:
            result = subprocess.run(cmd + ["--features", "break-model-" + feature, "--",
                                           "--exact", test], cwd=ROOT, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if result.returncode == 0 or f"control: {test}" not in result.stdout:
                raise SystemExit(result.stdout + f"\nmissing expected failure: {test}")
            print(f"caught break-model-{feature}: {test}")


if __name__ == "__main__":
    main()
