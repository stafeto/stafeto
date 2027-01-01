# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
"""The licences tools/build-fstack.py finds in the files it compiles."""

import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
_spec = importlib.util.spec_from_file_location("build_fstack", TOOLS / "build-fstack.py")
fstack = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fstack)

BSD = "/*-\n * SPDX-License-Identifier: BSD-2-Clause\n *\n * Copyright (c) 2000 A\n */\n"


class Licences(unittest.TestCase):
    def of(self, text: str, name: str = "freebsd/kern/new.c"):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "new.c"
            path.write_text(text)
            return fstack.licences_of(name, path)

    def test_a_file_with_a_known_line_passes(self):
        self.assertEqual(self.of(BSD), ("BSD-2-Clause",))

    def test_an_unclassified_notice_fails(self):
        for text in ("/*\n * Copyright (c) 1990 B. Ask before use.\n */\n",
                     "/* SPDX-License-Identifier: CDDL-1.0 */\n"):
            with self.assertRaisesRegex(SystemExit, "unclassified notice"):
                self.of(text)

    def test_a_second_grant_fails(self):
        grant = "/*\n * Permission to use,\n * copy and modify is granted.\n */\n"
        with self.assertRaisesRegex(SystemExit, "a second grant"):
            self.of(BSD + grant)

    def test_a_licence_named_without_the_word_copyright_fails(self):
        with self.assertRaisesRegex(SystemExit, "a licence named in words"):
            self.of("/* inih is released under the New BSD license. */\n")
        with self.assertRaisesRegex(SystemExit, "unclassified notice"):
            self.of("/* COPYRIGHT (C) 1986 G. Use it as desired. */\n")

    def test_a_second_grant_under_a_permission_line_fails(self):
        grant = "/*\n * Permission to use this is granted.\n */\n"
        for line in ("ISC", "MIT", "MIT-CMU"):
            tagged = f"/* SPDX-License-Identifier: {line} */\n"
            self.assertEqual(self.of(tagged + grant), (line,))
            with self.assertRaisesRegex(SystemExit, "a second grant"):
                self.of(tagged + grant + grant)
            with self.assertRaisesRegex(SystemExit, "the BSD terms"):
                self.of(tagged + "/* Redistribution and use in source and binary forms */\n")

    def test_a_clause_of_no_endorsement_under_two_clauses_fails(self):
        with self.assertRaisesRegex(SystemExit, "no endorsement"):
            self.of(BSD + "/* A's name may not be used to endorse or promote products. */\n")

    def test_a_classified_file_passes(self):
        self.assertEqual(self.of("/* Copyright David L. Mills */\n", "freebsd/kern/kern_ntptime.c"),
                         ("NTP",))

    def test_the_description_names_what_the_tables_give(self):
        used = set(fstack.OWN_LICENCES)
        for licences in (*fstack.TAGS.values(), *fstack.FILE_LICENCES.values()):
            used.update(licences)
        fstack.check_expression(used, fstack.DESCRIPTION.read_text())
        with self.assertRaisesRegex(SystemExit, "misses"):
            fstack.check_expression(used | {"Zlib"}, fstack.DESCRIPTION.read_text())


if __name__ == "__main__":
    unittest.main()
