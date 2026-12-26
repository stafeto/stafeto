#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Compile the protocol bodies against Loom without changing the image sources."""

import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def between(text, start, end):
    first = text.index(start)
    body = text[first:text.index(end, first)]
    if re.search(r"\b(?:core|std)\s*::\s*sync\b", body):
        raise ValueError(f"{start}: core::sync or std::sync would bypass Loom")
    return body


def replace(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"protocol changed: expected one {old!r}")
    return text.replace(old, new)


def model():
    cmd = (ROOT / "kernel/src/cmd.rs").read_text()
    post = between(cmd, "let before = thread_cmds(t).fetch_or(", "    debug_assert!")
    post = replace(post, "thread_cmds(t)", "pending")
    post = replace(post, "return;", "return false;")
    post = replace(post, "Ordering::AcqRel", 'if cfg!(feature="break-model-post") '
                   '{ Ordering::Relaxed } else { Ordering::AcqRel }')
    take = between(cmd, "let flags = thread_cmds(t).swap(", "\n")
    take = replace(take, "thread_cmds(t)", "pending")
    take = replace(take, "Ordering::AcqRel", 'if cfg!(feature="break-model-take") '
                   '{ Ordering::Relaxed } else if cfg!(feature="break-model-repost") '
                   '{ Ordering::Acquire } else { Ordering::AcqRel }')
    flags = ("fn post(pending: &AtomicU8, flag: u8) -> bool {\n" + post + "true\n}\n"
             "fn take(pending: &AtomicU8) -> u8 {\n" + take + "\nflags\n}\n")
    idle = (ROOT / "kernel/src/idle.rs").read_text()
    qsbr = (ROOT / "kcore/src/qsbr.rs").read_text()
    ring = between(cmd, "struct Line(AtomicU32)", "/// The queues of commands, by")
    ring = replace(ring, "const fn new()", "fn new()")
    ring = replace(ring, "[const { AtomicUsize::new(0) }; RING]",
                   "std::array::from_fn(|_| AtomicUsize::new(0))")
    ring = replace(ring, "self.tail.0.fetch_add(1, Ordering::AcqRel)",
                   "if cfg!(feature=\"break-model-claim\") { "
                   "let at = self.tail.0.load(Ordering::Acquire); "
                   "self.tail.0.store(at.wrapping_add(1), Ordering::Release); at } else { "
                   "self.tail.0.fetch_add(1, if cfg!(feature=\"break-model-chain\") "
                   "{ Ordering::Relaxed } else { Ordering::AcqRel }) }")
    ring = replace(ring, "at.wrapping_sub(self.head.0.load(Ordering::Acquire)) < RING as u32",
                   "cfg!(feature=\"break-model-full\") || "
                   "at.wrapping_sub(self.head.0.load(Ordering::Acquire)) < RING as u32")
    ring = replace(ring, 'feature = "break-cmd-skip"', 'feature = "break-model-skip"')
    # A relaxed witness records the read before head publication. Only the
    # acquire inside fill can make this read visible to the reusing writer.
    ring = replace(ring, "self.head.0.store(head.wrapping_add(1), Ordering::Release);",
                   "READ.store(true, Ordering::Relaxed);\n"
                   "self.head.0.store(head.wrapping_add(1), if cfg!(feature=\"break-model-head\") "
                   "{ Ordering::Relaxed } else { Ordering::Release });")
    slot = "self.slots[at as usize % RING].store(value, Ordering::Release);"
    ring = replace(ring, slot, 'if at as usize == RING && !cfg!(feature="break-model-full") { '
                   'assert!(READ.load(Ordering::Relaxed), "control: slot_reuse"); }\n'
                   'self.slots[at as usize % RING].store(value, if '
                   'cfg!(feature="break-model-ring") { Ordering::Relaxed } '
                   'else { Ordering::Release });')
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
    grace = grace.replace("[const { Line(AtomicU64::new(0)) }; N]",
                          "std::array::from_fn(|_| Line(AtomicU64::new(0)))")
    grace = replace(grace, "self.seen[..cpus]", "self.seen[..if "
                    "cfg!(feature=\"break-model-grace\") { cpus - 1 } else { cpus }]")
    grace = replace(grace, "self.epoch.load(Ordering::SeqCst), Ordering::SeqCst",
                    "self.epoch.load(Ordering::SeqCst), if cfg!(feature=\"break-model-mark\") "
                    "{ Ordering::Relaxed } else { Ordering::SeqCst }")
    upcall = (ROOT / "kcore/src/upcall.rs").read_text()
    pending = between(upcall, "// begin: pending", "// end: pending")
    pending = replace(pending, "!pending.swap(true, Ordering::AcqRel)",
                      'if cfg!(feature="break-model-ask") { '
                      'let up = pending.load(Ordering::Acquire); '
                      'pending.store(true, Ordering::Release); !up } else { '
                      '!pending.swap(true, Ordering::AcqRel) }')
    pending = replace(pending, "pending.swap(false, Ordering::AcqRel);",
                      'if cfg!(feature="break-model-settle") { '
                      'pending.store(false, Ordering::Release); } else { '
                      'pending.swap(false, Ordering::AcqRel); }')
    return flags + pending + ring + bell + "pub mod qsbr { use super::*;\n" + grace + "}\nuse qsbr::Grace;\n"


def main():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "protocols.rs"
        path.write_text(model())
        env = os.environ.copy()
        env["STAFETO_MODEL"] = str(path)
        env["RUSTFLAGS"] = env.get("RUSTFLAGS", "") + " --cfg loom"
        cmd = ["cargo", "test", "--locked", "-p", "kcore", "--test", "interleave"]
        subprocess.run(cmd, cwd=ROOT, env=env, check=True)
        full = "a queue of commands is full"
        for feature, test, report in [
                ("ring", "command_publishes", None), ("head", "slot_reuse", None),
                ("claim", "writers_race", None), ("skip", "interrupted_writer", None),
                ("skip", "late_sender", None), ("early-ring", "ring_after_a_hole", None),
                ("full", "full_queue", None),
                ("chain", "chain_carries_head", full), ("repost", "repost_after_take", full),
                ("bell", "idle_wake", None), ("publish", "bell_publishes_command", None),
                ("post", "racing_flags", None), ("take", "racing_flags", None),
                ("grace", "grace_period", None), ("mark", "grace_period", None),
                ("settle", "request_beside_an_entry", None),
                ("ask", "request_leaves_its_interrupt_owed", None)]:
            result = subprocess.run(cmd + ["--features", "break-model-" + feature, "--",
                                           "--exact", test], cwd=ROOT, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            report = report or f"control: {test}"
            if result.returncode == 0 or report not in result.stdout:
                raise SystemExit(result.stdout + f"\nmissing expected failure: {test}")
            print(f"caught break-model-{feature}: {test}")


if __name__ == "__main__":
    main()
