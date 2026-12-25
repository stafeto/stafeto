#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""The checks of tools/buildlog.py: a cause far above the end of a log is printed."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest

import buildlog


def printed(text: str, tail: int) -> str:
    with tempfile.TemporaryDirectory() as folder:
        log = Path(folder) / "build.log"
        log.write_text(text)
        out = StringIO()
        with redirect_stdout(out):
            buildlog.report(log, tail)
    return out.getvalue()


class Report(unittest.TestCase):
    def test_a_cause_above_the_end_is_printed(self):
        text = ("a.c:1:10: fatal error: 'x.h' file not found\n"
                "make[1]: *** [a.o] Error 1\n" + "  CC b.o\n" * 100 + "  AR lib.a\n")
        got = printed(text, 5)
        self.assertIn("fatal error: 'x.h' file not found", got)
        self.assertIn("*** [a.o] Error 1", got)
        self.assertTrue(got.endswith("  AR lib.a\n"))
        self.assertEqual(got.count("  CC b.o"), 4)

    def test_the_latest_causes_are_kept(self):
        text = "".join(f"e{n}: error: no\n" for n in range(100)) + "end\n"
        got = printed(text, 1)
        self.assertNotIn("e59:", got)
        self.assertIn("e60:", got)

    def test_a_log_with_no_such_line_is_its_tail(self):
        self.assertEqual(printed("one\ntwo\nthree\n", 2), "two\nthree\n")


if __name__ == "__main__":
    unittest.main()
