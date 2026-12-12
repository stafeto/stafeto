# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""The address of the official package host, from the one setting every place reads:
`packages/host.txt` (docs/release.md, "The package host"). The address of a series
is `<host>/<series>/aarch64`."""

import sys
from pathlib import Path

sys.dont_write_bytecode = True

HOST_FILE = Path(__file__).resolve().parent.parent / "packages" / "host.txt"


def pkg_host() -> str:
    """The host with no slash at the end."""
    return HOST_FILE.read_text().strip().rstrip("/")
