# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
"""Tests of tools/handed-tree.py: which run may hand its build tree over."""

import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("handed_tree", Path(__file__).with_name("handed-tree.py"))
handed = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(handed)

REPOSITORY = "o/r"


def run(**over):
    base = {
        "head_repository": {"full_name": REPOSITORY},
        "path": ".github/workflows/ci.yml",
        "event": "pull_request",
        "head_commit": {"tree_id": "t1"},
    }
    base.update(over)
    return base


class Accepted(unittest.TestCase):
    def test_a_run_of_ci_with_the_same_tree(self):
        self.assertTrue(handed.accepted(run(), REPOSITORY, "ci", "t1"))
        self.assertTrue(handed.accepted(run(event="merge_group"), REPOSITORY, "ci", "t1"))

    def test_another_tree_fork_event_or_workflow_is_refused(self):
        for bad in [
            run(head_commit={"tree_id": "t2"}),
            run(head_repository={"full_name": "fork/r"}),
            run(head_repository=None),
            run(event="push"),
            run(path=".github/workflows/nightly.yml"),
        ]:
            self.assertFalse(handed.accepted(bad, REPOSITORY, "ci", "t1"), bad)
        self.assertFalse(handed.accepted(run(), REPOSITORY, "ci", ""))

    def test_a_dispatched_build_cache_and_nothing_else(self):
        ok = run(path=".github/workflows/build-cache.yml@main", event="workflow_dispatch")
        self.assertTrue(handed.accepted(ok, REPOSITORY, "dispatch", ""))
        for bad in [
            run(),
            run(path=".github/workflows/build-cache.yml", event="pull_request"),
            run(path=".github/workflows/build-cache.yml", event="push"),
            dict(ok, head_repository={"full_name": "fork/r"}),
        ]:
            self.assertFalse(handed.accepted(bad, REPOSITORY, "dispatch", ""), bad)


class Candidates(unittest.TestCase):
    def test_the_newest_first_without_the_expired_and_the_forks(self):
        def marker(run_id, at, expired=False, head=1):
            return {"created_at": at, "expired": expired,
                    "workflow_run": {"id": run_id, "repository_id": 1, "head_repository_id": head}}

        listing = [marker(1, "a"), marker(2, "c"), marker(3, "d", expired=True),
                   marker(4, "e", head=2), marker(2, "b")]
        self.assertEqual(handed.candidates(listing), [2, 1])


if __name__ == "__main__":
    unittest.main()
