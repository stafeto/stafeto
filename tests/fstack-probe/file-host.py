#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Compile the same ownership fixture with host mbufs and run fault controls."""

from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PORT = HERE.parents[1] / "ports" / "f-stack"
GLUE = (PORT / "ff_stafeto_glue.c").read_text()
SPACE, = re.findall(r"^net\.inet\.tcp\.sendspace=(\d+)$",
                    (PORT / "fstack.ini").read_text(), re.MULTILINE)


def function(name):
    start = GLUE.index(f"static long\n{name}(")
    return GLUE[start:GLUE.index("\n}", start) + 2] + "\n"


def run(folder, name, source, old="", new="", expected="ownership check failed"):
    files = {
        "host.c": (HERE / "file-host.c").read_text(),
        "ff_stafeto_file.h": (PORT / "ff_stafeto_file.h").read_text(),
        "ff_stafeto_file_test.h": (PORT / "ff_stafeto_file_test.h").read_text(),
        "writev.inc": function("done") + function("glue_writev"),
    }
    if old:
        if files[source].count(old) != 1:
            raise SystemExit(f"{name}: stale mutation")
        files[source] = files[source].replace(old, new)
    for path, text in files.items():
        (folder / path).write_text(text)
    exe = folder / "check"
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                    f"-DSTAFETO_SENDSPACE={SPACE}", folder / "host.c", "-o", exe], check=True)
    result = subprocess.run([exe], capture_output=True, text=True)
    if old:
        if result.returncode != 1 or expected not in result.stderr:
            raise SystemExit(f"{name}: unexpected result {result}")
        print(name, result.stderr.strip())
    else:
        result.check_returncode()
        print("487 ownership cases and 3 short fallbacks passed")


with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    header = "ff_stafeto_file.h"
    run(directory, "good", "")
    run(directory, "head leak", header, "release(token);\n        ff_os_errno(ENOBUFS);\n        return (-1);\n    }\n#ifdef", "return (-1);\n    }\n#ifdef")
    run(directory, "body leak", header, "m_freem(head);\n        release(token);\n        ff_os_errno(ENOBUFS);\n        return (-1);\n    }\n    if (hlen)", "m_freem(head);\n        return (-1);\n    }\n    if (hlen)")
    run(directory, "attached leak", header, "            m_freem(head);\n            ff_os_errno", "            ff_os_errno")
    run(directory, "early clone release", "host.c", "m->refs && --*m->refs == 0", "m->refs")
    run(directory, "socket leak", "host.c", "    m_freem(m);", "    if (bytes == 15) m_freem(m);")
    run(directory, "retry leak", "host.c", "    m_freem(m);", "    if (bytes != 15) m_freem(m);")
    run(directory, "generation reuse", "host.c", "copy->data += offset;", "copy->data += offset; copy->data[0] = 'B';")
    run(directory, "lost short count", "writev.inc", "return done(ff_writev(s, (const struct iovec *)iov, count));", "return done(ff_writev(s, (const struct iovec *)iov, count)) + 1;", "partial fallback failed")
