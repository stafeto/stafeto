#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""What a build script prints when a command of its build fails: the lines of the whole log that
name an error, then the end of the log. A parallel make goes on with its other jobs after the
first failure, so the cause may lie far above the end. The host tests are in
tools/test_buildlog.py."""

from pathlib import Path

# The most lines that name an error; the latest belong to the command that failed.
CAUSES = 40


def report(log: Path, tail: int) -> None:
    """Prints the lines of `log` with `error:` or `***`, then its last `tail` lines."""
    lines = log.read_text(errors="replace").splitlines()
    causes = [line for line in lines if "error:" in line or "***" in line]
    if causes:
        print("the lines of the log that name an error:")
        print("\n".join(causes[-CAUSES:]))
        print(f"the last {tail} lines of the log:")
    print("\n".join(lines[-tail:]))
