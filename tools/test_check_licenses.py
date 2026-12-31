#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""The licence of a package against what it links (tools/check-licenses.py)."""

import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location(
    "check_licenses", Path(__file__).resolve().parent / "check-licenses.py")
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


def tree(package: str, linked: str) -> dict:
    return {"program": {"license": package, "build_depends": ["library"]},
            "library": {"license": linked}}


class LinkedLicences(unittest.TestCase):
    def test_a_licence_of_a_linked_package_is_missing(self):
        with self.assertRaisesRegex(SystemExit, "links library.*BSD-4-Clause"):
            CHECK.linked_licences(tree("BSD-2-Clause", "BSD-2-Clause AND BSD-4-Clause"))

    def test_the_joined_expression_passes(self):
        CHECK.linked_licences(tree("curl AND Apache-2.0", "Apache-2.0"))

    def test_one_side_of_a_choice_is_enough(self):
        CHECK.linked_licences(tree("MIT AND BSL-1.0", "Apache-2.0 WITH LLVM-exception OR MIT"))
        with self.assertRaises(SystemExit):
            CHECK.linked_licences(tree("Apache-2.0", "Apache-2.0 WITH LLVM-exception OR MIT"))

    def test_version_2_only_takes_version_2_or_later(self):
        CHECK.linked_licences(tree("GPL-2.0-only", "GPL-2.0-or-later"))
        with self.assertRaises(SystemExit):
            CHECK.linked_licences(tree("GPL-2.0-or-later", "GPL-2.0-only"))

    def test_the_packages_of_the_tree(self):
        CHECK.package_licences()


if __name__ == "__main__":
    unittest.main()
