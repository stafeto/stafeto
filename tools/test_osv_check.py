#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Tests of tools/osv-check.py with recorded answers: no network."""

import datetime
import importlib.util
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("osv_check", HERE / "osv-check.py")
osv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(osv)

TODAY = datetime.date(2026, 12, 22)
PACKAGES = {"old": "1.0.0", "fresh": "2.0.0", "bare": "3.0.0", "paged": "4.0.0"}
SOURCES = {
    "old": ("GIT", "https://example.invalid/old", "0.1"),
    "fresh": ("GIT", "https://example.invalid/fresh", "0.1"),
    "paged": ("GIT", "https://example.invalid/paged", "0.1"),
}
RECORDS = {
    "VENDOR-1": {
        "id": "VENDOR-1",
        "aliases": ["CVE-1"],
        "summary": "overflow in parser",
        "database_specific": {"severity": "Medium"},
        "affected": [
            {
                "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.9.0"}, {"introduced": "1.0.0"}, {"fixed": "1.2.0"}, {"fixed": "1.5.0"}]},
                    {"type": "GIT", "events": [{"fixed": "abcdef0123456789"}]},
                ]
            }
        ],
    },
    "CVE-1": {
        "id": "CVE-1",
        "aliases": ["VENDOR-1"],
        "summary": "overflow in parser",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    },
    "OLD-2": {"id": "OLD-2", "summary": "old finding", "withdrawn": "2026-01-01T00:00:00Z"},
    "P-1": {"id": "P-1", "summary": "page one", "affected": [{"ranges": [{"type": "GIT", "events": [{"fixed": "0123456789abcdef"}]}]}]},
    "P-2": {"id": "P-2", "summary": "page two"},
}


class Recorded:
    """Answers of the database that were recorded: `old` has one issue under two
    ids and a withdrawn record, `fresh` is clean, `paged` has two pages."""

    def __init__(self, truncate=False):
        self.truncate = truncate
        self.posts = []

    def __call__(self, url, body=None):
        if body is None:
            return RECORDS[url.rsplit("/", 1)[1]]
        self.posts.append(body)
        results = []
        for query in body["queries"]:
            name, version, token = query["package"]["name"], query["version"], query.get("page_token")
            canary = version == "0.1"
            if name.endswith("/old"):
                result = {} if canary else {"vulns": [{"id": "VENDOR-1"}, {"id": "CVE-1"}, {"id": "OLD-2"}]}
                if canary:
                    result = {"vulns": [{"id": "VENDOR-1"}]}
            elif name.endswith("/fresh"):
                result = {"vulns": [{"id": "VENDOR-1"}]} if canary else {}
            elif name.endswith("/paged"):
                if canary:
                    result = {"vulns": [{"id": "VENDOR-1"}]}
                elif token == "next":
                    result = {"vulns": [{"id": "P-2"}]}
                else:
                    result = {"vulns": [{"id": "P-1"}], "next_page_token": "next"}
            else:
                result = {}
            results.append(result)
        if self.truncate:
            results.pop()
        return {"results": results}


class CheckTests(unittest.TestCase):
    def run_check(self, accepted=(), fetch=None):
        return osv.check(PACKAGES, SOURCES, list(accepted), TODAY, fetch or Recorded())

    def test_an_old_version_reports_each_issue_once_with_severity_and_fix(self):
        lines, status = self.run_check()
        self.assertEqual(status, 3)
        text = "\n".join(lines)
        self.assertIn("old 1.0.0: 1 findings", text)
        merged = lines[lines.index("old 1.0.0: 1 findings") + 1]
        self.assertIn("fixed in 1.2.0", merged)
        self.assertIn("also", merged)
        self.assertNotIn("OLD-2", text)

    def test_a_clean_version_is_clean(self):
        lines, _ = self.run_check()
        self.assertIn("fresh 2.0.0: clean", lines)

    def test_a_package_without_a_source_is_not_covered(self):
        lines, _ = self.run_check()
        self.assertTrue(any(line.startswith("bare 3.0.0: not covered") for line in lines))

    def test_a_silent_canary_is_not_covered_and_not_clean(self):
        silent = dict(SOURCES, fresh=("GIT", "https://example.invalid/silent", "0.1"))
        lines, _ = osv.check(PACKAGES, silent, [], TODAY, Recorded())
        self.assertTrue(any(line.startswith("fresh 2.0.0: not covered") for line in lines))
        self.assertFalse(any("fresh 2.0.0: clean" in line for line in lines))

    def test_a_truncated_answer_is_an_error(self):
        with self.assertRaises(osv.CheckError):
            self.run_check(fetch=Recorded(truncate=True))

    def test_a_page_token_is_followed(self):
        fetch = Recorded()
        lines, _ = self.run_check(fetch=fetch)
        paged = lines[lines.index("paged 4.0.0: 2 findings") + 1 :]
        self.assertIn("P-1", paged[0])
        self.assertIn("P-2", paged[1])
        self.assertEqual(len(fetch.posts), 2)
        self.assertEqual(fetch.posts[1]["queries"][0]["page_token"], "next")

    def test_the_summary_counts(self):
        lines, _ = self.run_check()
        self.assertEqual(lines[-1], "osv: 3 covered, 1 not covered, 3 findings")

    def test_an_accepted_finding_is_left_out(self):
        accepted = [("old", "VENDOR-1", datetime.date(2026, 12, 1), "not reachable"), ("old", "CVE-1", datetime.date(2026, 12, 1), "same")]
        lines, status = self.run_check(accepted)
        self.assertIn("old 1.0.0: clean", lines)
        self.assertEqual(status, 3)

    def test_a_stale_accepted_entry_fails_the_check(self):
        for entry in [
            ("old", "GONE-9", datetime.date(2026, 12, 1), "fixed upstream"),
            ("vanished", "VENDOR-1", datetime.date(2026, 12, 1), "package removed"),
            ("old", "VENDOR-1", datetime.date(2026, 1, 1), "too old"),
            ("old", "VENDOR-1", datetime.date(2027, 1, 1), "future"),
        ]:
            lines, status = self.run_check([entry])
            self.assertEqual(status, 1, entry)
            self.assertTrue(any(line.startswith("accepted") for line in lines))

    def test_a_source_for_a_missing_package_is_an_error(self):
        with self.assertRaises(osv.CheckError):
            osv.check({"old": "1.0.0"}, SOURCES, [], TODAY, Recorded())


class FileTests(unittest.TestCase):
    def test_the_lists_of_the_tree_are_well_formed(self):
        packages = osv.load_packages(osv.ROOT / "packages")
        sources = osv.load_sources(osv.ROOT / "packages" / "osv-sources.txt")
        self.assertFalse(set(sources) - set(packages))
        osv.load_accepted(osv.ROOT / "packages" / "osv-accepted.txt")

    def test_a_carried_repair_is_in_the_changes_of_the_package(self):
        date = datetime.date(2026, 12, 1)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "fix.patch").write_text("")
            (root / "old.toml").write_text('name = "old"\nversion = "1"\nchanges = ["fix.patch"]\n')
            carried = [("old", "CVE-1", date, "carried in fix.patch: upstream")]
            self.assertEqual(osv.unbacked(carried, root, root), [])
            (root / "old.toml").write_text('name = "old"\nversion = "1"\n')
            self.assertEqual(len(osv.unbacked(carried, root, root)), 1)
        real = osv.load_accepted(osv.ROOT / "packages" / "osv-accepted.txt")
        self.assertEqual(osv.unbacked(real, osv.ROOT / "packages", osv.ROOT), [])

    def test_a_malformed_accepted_line_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "accepted.txt"
            for text in ("old CVE-1 2026-12-01\n", "old CVE-1 yesterday because\n"):
                path.write_text(text)
                with self.assertRaises(osv.CheckError):
                    osv.load_accepted(path)

    def test_a_network_failure_ends_with_status_1(self):
        def down(url, body=None):
            raise osv.CheckError("unreachable")

        original = osv.http
        osv.http = down
        try:
            self.assertEqual(osv.main([]), 1)
        finally:
            osv.http = original

    def test_the_requests_carry_no_identity(self):
        self.assertEqual(osv.USER_AGENT, "package-check/1")
        fetch = Recorded()
        osv.check(PACKAGES, SOURCES, [], TODAY, fetch)
        for post in fetch.posts:
            for query in post["queries"]:
                self.assertEqual(set(query), {"version", "package"} | ({"page_token"} & set(query)))
                self.assertEqual(set(query["package"]), {"name", "ecosystem"})


class ScoreTests(unittest.TestCase):
    def test_cvss3_scores(self):
        self.assertEqual(osv.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), (9.8, "Critical"))
        self.assertEqual(osv.cvss3("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"), (5.5, "Medium"))
        self.assertEqual(osv.cvss3("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N"), (8.7, "High"))
        self.assertIsNone(osv.cvss3("CVSS:4.0/AV:N"))


if __name__ == "__main__":
    unittest.main()
