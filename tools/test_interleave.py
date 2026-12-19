# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

import unittest

import interleave


class Instrumentation(unittest.TestCase):
    def test_qualified_fence_cannot_bypass_loom(self):
        for path in ("core::sync::atomic::fence", "::core :: sync::atomic::fence",
                     "std::sync::atomic::fence"):
            with self.assertRaisesRegex(ValueError, "bypass Loom"):
                interleave.between(f"fn f() {{ {path}(Ordering::SeqCst); }}", "fn f", "}")
