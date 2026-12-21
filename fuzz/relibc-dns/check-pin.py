#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Checks that the copies of relibc source in this crate are the source of the pin.

The crate holds the DNS answer parser, the numeric-address test, the readers of /etc/hosts and
/etc/resolv.conf of the pinned relibc, byte for byte under a header that names the file and the
commit. This script fails when a copy differs from the file at the pin (a copy edited by hand, a
pin that moved), or when the commit in the headers is not COMMIT of tools/build-relibc.py.

    check-pin.py [RELIBC_DIR]   check; without RELIBC_DIR the pin is fetched into a temporary clone
    check-pin.py --write [RELIBC_DIR]   rewrite the copies from the source of COMMIT
"""

import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BUILD = HERE.parents[1] / "tools" / "build-relibc.py"
MARKER = "// ---- relibc source below ----\n"

# (copy, file of relibc, items of the file or None for the whole file)
COPIES = [
    ("src/dns/mod.rs", "src/header/netdb/dns/mod.rs", None),
    ("src/dns/answer.rs", "src/header/netdb/dns/answer.rs", None),
    ("src/dns/query.rs", "src/header/netdb/dns/query.rs", None),
    (
        "src/lookup_items.rs",
        "src/header/netdb/lookup.rs",
        ["parse_ipv4_string", "hosts_file", "hosts_names", "parse_revdns_answer"],
    ),
    ("src/resolv_items.rs", "src/header/netdb/linux.rs", ["MAX_SERVERS", "parse_nameservers"]),
]


def pin():
    text = BUILD.read_text()
    found = re.search(r'^COMMIT = "([0-9a-f]{40})"', text, re.M)
    if not found:
        sys.exit("check-pin: no COMMIT in tools/build-relibc.py")
    return found.group(1)


def item(source, name):
    """The text of one item: its doc comment and attributes, up to the closing line."""
    lines = source.splitlines(keepends=True)
    start = next(
        (i for i, l in enumerate(lines) if re.match(rf"(pub )?(fn|const) {name}\b", l)), None
    )
    if start is None:
        sys.exit(f"check-pin: item {name} is gone from the source of the pin")
    first = start
    while first > 0 and re.match(r"\s*(///|#\[)", lines[first - 1]):
        first -= 1
    end = start
    closing = ";\n" if lines[start].lstrip().startswith(("const", "pub const")) else "}\n"
    while not lines[end].endswith(closing) or (closing == "}\n" and lines[end] != "}\n"):
        end += 1
    return "".join(lines[first : end + 1])


def expected(commit, source_file, source, items):
    head = (
        f"// Copied from stafeto/relibc at commit {commit} (tag pin-{commit[:8]}), file {source_file}.\n"
        "// The text below the marker is "
        + ("that file" if items is None else "items of that file, in order, one blank line between them")
        + ", byte for byte; check-pin.py compares it with the\n"
        "// source of the pin, and a pin that moves needs the copy refreshed (docs/fuzzing.md).\n"
        + MARKER
    )
    body = source if items is None else "\n".join(item(source, n) for n in items)
    return head + body


def checkout(commit, given):
    if given:
        return Path(given)
    work = Path(tempfile.mkdtemp(prefix="relibc-pin-"))
    for cmd in (
        ["git", "init", "-q"],
        ["git", "fetch", "-q", "--depth", "1", "https://github.com/stafeto/relibc.git", commit],
        ["git", "checkout", "-q", "FETCH_HEAD"],
    ):
        subprocess.run(cmd, cwd=work, check=True)
    return work


def main():
    args = sys.argv[1:]
    write = "--write" in args
    args = [a for a in args if a != "--write"]
    commit = pin()
    root = checkout(commit, args[0] if args else None)
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=True
    ).stdout.strip()
    if head != commit:
        sys.exit(f"check-pin: {root} is at {head}, the pin is {commit}")
    bad = []
    for copy, source_file, items in COPIES:
        want = expected(commit, source_file, (root / source_file).read_text(), items)
        path = HERE / copy
        if write:
            path.write_text(want)
        elif not path.exists() or path.read_text() != want:
            bad.append(copy)
    if bad:
        sys.exit(
            "check-pin: differs from the source of pin-%s: %s (refresh with --write)"
            % (commit[:8], ", ".join(bad))
        )
    print(f"check-pin: {len(COPIES)} copies match pin-{commit[:8]}")


main()
