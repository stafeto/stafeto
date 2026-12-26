#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""The builds that a stamp covers see no `CARGO_PROFILE_*` of the caller."""

import importlib.util
import os
from pathlib import Path
import unittest
from unittest import mock


def load(script):
    path = Path(__file__).resolve().parent / f"{script}.py"
    spec = importlib.util.spec_from_file_location(script.replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ProfileVariables(unittest.TestCase):
    def test_neither_environment_keeps_them(self):
        for script, function in (("build-relibc", "clean_env"), ("build-libc-so", "profile_free_env")):
            module = load(script)
            with mock.patch.dict(os.environ, {"CARGO_PROFILE_RELEASE_DEBUG": "line-tables-only",
                                              "CARGO_HOME": "/kept"}):
                env = getattr(module, function)()
            self.assertNotIn("CARGO_PROFILE_RELEASE_DEBUG", env, script)
            self.assertEqual(env["CARGO_HOME"], "/kept", script)


if __name__ == "__main__":
    unittest.main()
