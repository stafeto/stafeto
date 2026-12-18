#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Exercise the release source path without downloading or compiling anything."""

import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class RelibcSource(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.enterContext(patch.dict(os.environ, {
            key: "" for key in ("CI", "GITHUB_ACTIONS", "STAFETO_RELEASE", "STAFETO_RELIBC_LOCAL")
        }))
        spec = importlib.util.spec_from_file_location("relibc", Path(__file__).with_name("build-relibc.py"))
        self.script = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.script)
        self.script.ROOT = self.root
        self.script.WORK = self.root / "default"
        self.script.STAMP = self.script.WORK / "stamp"
        self.script.SYSROOT = self.script.WORK / "sysroot"
        for name in ("fetch", "toolchain", "config", "headers", "cbindgen", "build"):
            self.enterContext(patch.object(self.script, name))
        self.script.config.return_value = "fixture\n"

    def archive(self):
        def git(*args):
            return subprocess.check_output(["git", *args], cwd=self.root, text=True).strip()

        git("init", "-q")
        (self.root / "Cargo.toml").write_text("# fixture\n")
        git("add", "Cargo.toml")
        tree = git("write-tree")
        commit = git("-c", "user.name=Test", "-c", "user.email=test@example.org",
                     "commit-tree", tree, "-m", "fixture")
        archive = self.root / "source.tar"
        git("archive", "--format=tar", f"--prefix=relibc-pin-{commit[:8]}/",
            f"--output={archive}", commit)
        return archive, commit

    def test_release_tree_reaches_build_without_fetch(self):
        archive, self.script.COMMIT = self.archive()

        def check(env):
            self.assertEqual((self.script.SOURCE / "Cargo.toml").read_text(), "# fixture\n")
            self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
            self.assertEqual(env["RUSTUP_AUTO_INSTALL"], "0")

        self.script.build.side_effect = check
        self.script.from_archive(archive)
        self.script.fetch.assert_not_called()
        self.script.build.assert_called_once()
        self.assertEqual(self.script.STAMP, self.root / "target/relibc-offline/stamp")

    def test_same_short_prefix_with_wrong_full_commit_is_rejected(self):
        archive, commit = self.archive()
        self.script.COMMIT = commit[:8] + "0" * 32
        with self.assertRaisesRegex(SystemExit, f"archive commit {commit}, expected"):
            self.script.from_archive(archive)
        self.script.toolchain.assert_not_called()
        self.script.fetch.assert_not_called()

    def test_default_fetches_the_pin(self):
        self.script.main()
        self.script.fetch.assert_called_once()
        self.script.build.assert_called_once()

    def test_ci_and_release_refuse_the_option(self):
        for name in ("CI", "GITHUB_ACTIONS", "STAFETO_RELEASE"):
            with self.subTest(name=name), patch.dict(os.environ, {name: "1"}):
                with self.assertRaisesRegex(SystemExit, "conflicts"):
                    self.script.from_archive(self.root / "unused.tar")


if __name__ == "__main__":
    unittest.main()
