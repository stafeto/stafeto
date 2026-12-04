#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Tests of tools/pages.py on a local bare repository standing for
stafeto/packages. The signature is judged by `cargo xtask repo resign`
(tests of xtask: a wrong signature, a leaked key, a rollback, the 35 days of
the certificate); here the stand-in for it writes `sig:<sha256>` and refuses
a signature that is not that, so the tests show what the script does around
the signing: what it signs, in which order, what it writes and when it writes
nothing."""

import datetime
import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import pages  # noqa: E402

FAR = "2099-01-01T00:00:00Z"
SOON = "2000-01-01T00:00:00Z"
STORAGE = "v0.3.0-aarch64"
PREFIX = f"{pages.STORAGE}/{STORAGE}/"

# The stand-in for `cargo xtask repo resign`: the same arguments and the same
# refusals in the form that the test needs.
STUB = r'''
import hashlib, re, sys
args = dict(zip(sys.argv[1::2], sys.argv[2::2]))
text = open(args["--index"]).read()
sig = open(args["--index"] + ".sig", "rb").read()
records = lambda t: t.split("\n\n", 1)[1]
anchor = open(args["--anchor"]).read()
if records(text) != records(anchor):
    print("the records of the index are not those of the signed copy")
    sys.exit(1)
if sig != b"sig:" + hashlib.sha256(text.encode()).hexdigest().encode():
    print("INDEX.sig is not accepted")
    sys.exit(1)
text = re.sub(r"^serial .*$", "serial " + args["--serial"], text, count=1, flags=re.M)
text = re.sub(r"^expires .*$", "expires EXPIRES", text, count=1, flags=re.M)
import pathlib
out = pathlib.Path(args["--out"]); out.mkdir(parents=True, exist_ok=True)
(out / "INDEX").write_text(text)
open("LOG", "a").write("strict\n" if "--strict" in sys.argv else "plain\n")
(out / "INDEX.sig").write_bytes(b"sig:" + hashlib.sha256(text.encode()).hexdigest().encode())
'''


def signed(text: str) -> bytes:
    return b"sig:" + hashlib.sha256(text.encode()).hexdigest().encode()


def index(series="0.3", serial=5, expires=FAR, files=(("a", "a-1-1.stpkg", b"AAAA"),)) -> str:
    out = f"format 1\nrepository stafeto\nseries {series}\narch aarch64\nserial {serial}\nexpires {expires}\n"
    for name, file, data in files:
        out += (f"\nname {name}\nversion 1-1\nlicense MIT\nsize {len(data)}\n"
                f"sha256 {hashlib.sha256(data).hexdigest()}\nrecipe {'0' * 64}\nfile {PREFIX}{file}\n"
                f"source {PREFIX}{file[:-6]}-src.tar.xz\nsummary s\n")
    return out


def git(directory: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(directory), *args], capture_output=True, text=True, check=True).stdout


class Branch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.origin = self.dir / "origin.git"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "gh-pages", str(self.origin)], check=True)
        seed = self.dir / "seed"
        subprocess.run(["git", "init", "-q", "-b", "gh-pages", str(seed)], check=True)
        (seed / "README").write_text("pages\n")
        git(seed, "add", "-A")
        git(seed, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "start")
        git(seed, "push", "-q", str(self.origin), "gh-pages")
        self.stub = self.dir / "stub.py"
        self.log = self.dir / "calls.log"
        self.stub.write_text(STUB.replace("EXPIRES", FAR).replace("LOG", str(self.log)))
        self.command = f"{sys.executable} {self.stub}"
        self.revoked = self.dir / "keys"
        self.revoked.mkdir()
        (self.revoked / "revoked").write_text("list\n")
        (self.revoked / "revoked.sig").write_bytes(b"listsig")
        self.pages = self.dir / "pages"
        subprocess.run(["git", "clone", "-q", str(self.origin), str(self.pages)], check=True)

    def tearDown(self):
        self.tmp.cleanup()

    def release(self, text: str, signature: bytes | None = None) -> Path:
        directory = self.dir / "release"
        directory.mkdir(exist_ok=True)
        (directory / "INDEX").write_text(text)
        (directory / "INDEX.sig").write_bytes(signature if signature is not None else signed(text))
        return directory

    def listing(self, copies: dict[str, str], drafts: tuple[str, ...] = ()) -> tuple[list[dict], dict[str, bytes]]:
        """Releases of stafeto/stafeto for the tags of `copies`, each holding its signed copy."""
        listing, files = [], {}
        for tag, copy in copies.items():
            base = f"{pages.RELEASES}/{tag}/stafeto-{tag[1:]}-INDEX"
            listing.append({"tag_name": tag, "draft": tag in drafts, "prerelease": False, "assets": [
                {"name": f"stafeto-{tag[1:]}-INDEX", "browser_download_url": base},
                {"name": f"stafeto-{tag[1:]}-INDEX.sig", "browser_download_url": base + ".sig"}]})
            files[base], files[base + ".sig"] = copy.encode(), signed(copy)
        return listing, files

    def publish(self, text: str, signature: bytes | None = None, version="0.3.0", others: dict | None = None) -> int:
        """Publishes `version` (`0.3.1`, or `0.3-pkgs.1`) with the copy `text`; `others` maps the
        tags of other published releases to their copies."""
        listing, files = self.listing({f"v{version}": text, **(others or {})})
        return pages.publish(self.pages, version, self.release(text, signature), self.revoked, self.command, True,
                             listing, files.get)

    def remote(self, path: str) -> str:
        return git(self.origin, "show", f"gh-pages:{path}")

    def releases(self, **texts: str) -> tuple[list[dict], dict[str, bytes]]:
        """Releases of stafeto/stafeto holding the signed copies `texts` (series 0_3 as 0.3)."""
        listing, files = [], {}
        for series, text in texts.items():
            series = series.replace("_", ".")
            tag = f"v{series}.0"
            base = f"{pages.RELEASES}/{tag}/stafeto-{series}.0-INDEX"
            listing.append({"tag_name": tag, "draft": False, "prerelease": False, "assets": [
                {"name": f"stafeto-{series}.0-INDEX", "browser_download_url": base},
                {"name": f"stafeto-{series}.0-INDEX.sig", "browser_download_url": base + ".sig"}]})
            files[base], files[base + ".sig"] = text.encode(), signed(text)
        return listing, files

    def week(self, push=True, **texts: str) -> dict:
        listing, files = self.releases(**texts)
        return pages.weekly(self.pages, self.revoked, self.command, push, listing, self.dir / "anchors", get=files.__getitem__)

    def head(self) -> str:
        return git(self.origin, "rev-parse", "gh-pages").strip()

    def test_a_release_goes_to_the_branch_in_one_commit(self):
        serial = self.publish(index(serial=5))
        self.assertEqual(serial, 5)
        self.assertEqual(git(self.origin, "log", "-1", "--format=%s", "gh-pages").strip(), "publish 0.3.0: serial 5")
        self.assertEqual(git(self.origin, "log", "-1", "--format=%an <%ae>", "gh-pages").strip(),
                         "Sergey Subbotin <ssubbotin@gmail.com>")
        self.assertIn("serial 5", self.remote("0.3/aarch64/INDEX"))
        self.assertEqual(self.remote("0.3/aarch64/revoked"), "list\n")
        self.assertEqual(self.remote("series.txt"), "0.3\n")
        self.assertEqual(self.remote(".nojekyll"), "")
        self.assertEqual(len(git(self.origin, "rev-list", "gh-pages").split()), 2)

    def test_a_release_is_signed_with_the_list_judging_its_copy_and_the_week_is_not(self):
        self.publish(index(serial=5))
        self.week(push=False, **{"0_3": index(serial=5)})
        self.assertEqual(self.log.read_text().split(), ["strict", "plain"])

    def test_an_old_release_published_again_is_refused(self):
        self.publish(index(serial=5), version="0.3.1")
        before = self.head()
        with self.assertRaises(SystemExit) as stopped:
            self.publish(index(serial=4), version="0.3.0", others={"v0.3.1": index(serial=5)})
        self.assertIn("not the newest", str(stopped.exception))
        self.assertEqual(self.head(), before)

    def test_a_newer_release_drafted_and_an_older_one_published_does_not_roll_the_series_back(self):
        self.publish(index(serial=5), version="0.3.1")
        self.assertEqual(self.remote("0.3/aarch64/release"), "0.3.1\n")
        before = self.head()
        # The writer drafts v0.3.1: the list of releases no longer shows it, and v0.3.0 is published.
        with self.assertRaises(SystemExit) as stopped:
            self.publish(index(serial=9), version="0.3.0")
        self.assertIn("not above 0.3.1", str(stopped.exception))
        self.assertEqual(self.head(), before)
        # The same release again, with the records on the pages, is a re-verification.
        self.publish(index(serial=5), version="0.3.1")
        self.assertEqual(self.remote("0.3/aarch64/release"), "0.3.1\n")
        # The same version with other records is not.
        other = index(serial=9, files=(("a", "a-1-1.stpkg", b"AAAA"), ("b", "b-1-1.stpkg", b"BB")))
        with self.assertRaises(SystemExit) as stopped:
            self.publish(other, version="0.3.1")
        self.assertIn("records of the pages", str(stopped.exception))

    def test_the_week_refuses_an_anchor_older_than_the_release_last_published(self):
        self.publish(index(serial=5), version="0.3.1")
        before = self.head()
        with self.assertRaises(SystemExit) as stopped:
            self.week(**{"0_3": index(serial=9)})  # the only release the list shows is v0.3.0
        self.assertIn("not above 0.3.1", str(stopped.exception))
        self.assertEqual(self.head(), before)

    def test_an_older_copy_swapped_into_a_draft_is_refused(self):
        before = self.head()
        with self.assertRaises(SystemExit) as stopped:
            self.publish(index(serial=5), version="0.3.1", others={"v0.3.0": index(serial=7)})
        self.assertIn("not above", str(stopped.exception))
        with self.assertRaises(SystemExit):
            self.publish(index(serial=7), version="0.3.1", others={"v0.3.0": index(serial=7)})
        self.assertEqual(self.head(), before)
        self.publish(index(serial=8), version="0.3.1", others={"v0.3.0": index(serial=7)})

    def test_a_copy_of_another_series_is_refused(self):
        before = self.head()
        with self.assertRaises(SystemExit) as stopped:
            self.publish(index(series="0.4", serial=5), version="0.3.1")
        self.assertIn("series", str(stopped.exception))
        self.assertEqual(self.head(), before)

    def test_the_week_follows_the_same_checks(self):
        self.publish(index(serial=5))
        listing, files = self.releases(**{"0_3": index(serial=3)})
        more, extra = self.releases(**{"0_3": index(serial=9)})
        more[0]["tag_name"] = "v0.3.1"
        old, new = more[0]["assets"][0]["browser_download_url"], more[0]["assets"][1]["browser_download_url"]
        base = f"{pages.RELEASES}/v0.3.1/stafeto-0.3.1-INDEX"
        more[0]["assets"] = [{"name": "stafeto-0.3.1-INDEX", "browser_download_url": base},
                             {"name": "stafeto-0.3.1-INDEX.sig", "browser_download_url": base + ".sig"}]
        files[base], files[base + ".sig"] = index(serial=2).encode(), signed(index(serial=2))
        with self.assertRaises(SystemExit) as stopped:
            pages.weekly(self.pages, self.revoked, self.command, False, listing + more, self.dir / "anchors", get=files.__getitem__)
        self.assertIn("not above", str(stopped.exception))

    def test_the_serial_on_the_pages_goes_up_past_the_serial_of_the_release(self):
        self.publish(index(serial=5))
        # The weeks take the pages to 7; the copy of the next release carries 6.
        self.week(**{"0_3": index(serial=5)})
        self.week(**{"0_3": index(serial=5)})
        self.assertIn("serial 7", self.remote("0.3/aarch64/INDEX"))
        self.assertEqual(self.publish(index(serial=6), version="0.3.1", others={"v0.3.0": index(serial=5)}), 8)
        self.assertIn("serial 8", self.remote("0.3/aarch64/INDEX"))
        # A copy ahead of the pages keeps its own number.
        self.assertEqual(self.publish(index(serial=20), version="0.3.2", others={"v0.3.1": index(serial=6)}), 20)
        self.assertEqual(self.remote("series.txt"), "0.3\n")

    def test_a_second_series_is_added_to_the_list(self):
        self.publish(index(series="0.3"))
        self.publish(index(series="0.4"), version="0.4.0")
        self.assertEqual(self.remote("series.txt"), "0.3\n0.4\n")

    def test_an_index_with_a_wrong_signature_is_not_published(self):
        before = self.head()
        with self.assertRaises(SystemExit) as stopped:
            self.publish(index(serial=5), signature=b"sig:forged")
        self.assertIn("not accepted", str(stopped.exception))
        self.assertEqual(self.head(), before)

    def test_the_weekly_job_signs_every_series_again_in_one_commit(self):
        self.publish(index(series="0.3", serial=5))
        self.publish(index(series="0.4", serial=7), version="0.4.0")
        done = self.week(**{"0_3": index(series="0.3", serial=5), "0_4": index(series="0.4", serial=7)})
        self.assertEqual(done, {"0.3": 6, "0.4": 8})
        self.assertIn("serial 6", self.remote("0.3/aarch64/INDEX"))
        self.assertIn("serial 8", self.remote("0.4/aarch64/INDEX"))
        self.assertEqual(git(self.origin, "log", "-1", "--format=%s", "gh-pages").strip(),
                         "resign 0.3: serial 6, 0.4: serial 8")

    def four_series(self, opened: str) -> tuple[list[dict], dict]:
        """Releases of 0.3 to 0.6 with copies; 0.6.0 was published at `opened`."""
        texts = {f"0_{n}": index(series=f"0.{n}", serial=10 + n) for n in range(3, 7)}
        listing, files = self.releases(**texts)
        for r in listing:
            r["published_at"] = opened if r["tag_name"] == "v0.6.0" else "2026-11-01T00:00:00Z"
        return listing, files

    def test_the_weekly_job_signs_at_most_two_series_and_drops_the_rest_from_the_list(self):
        for n in range(3, 7):
            self.publish(index(series=f"0.{n}", serial=10 + n), version=f"0.{n}.0")
        self.assertEqual(self.remote("series.txt"), "0.3\n0.4\n0.5\n0.6\n")
        listing, files = self.four_series("2026-11-21T00:00:00Z")
        now = datetime.datetime(2026, 12, 2, tzinfo=datetime.timezone.utc)
        done = pages.weekly(self.pages, self.revoked, self.command, True, listing, self.dir / "anchors", now=now,
                            get=files.__getitem__)
        self.assertEqual(sorted(done), ["0.5", "0.6"])
        self.assertEqual(self.remote("series.txt"), "0.5\n0.6\n")
        self.assertEqual(git(self.origin, "log", "-1", "--format=%s", "gh-pages").strip(),
                         "resign 0.5: serial 16, 0.6: serial 17; out of support: 0.3, 0.4")
        # The index of a series out of support stays as it was signed last: it runs out by itself.
        self.assertIn("serial 13", self.remote("0.3/aarch64/INDEX"))

    def test_the_previous_series_leaves_30_days_after_the_current_one_opened(self):
        for n in range(5, 7):
            self.publish(index(series=f"0.{n}", serial=10 + n), version=f"0.{n}.0")
        listing, files = self.four_series("2026-11-21T00:00:00Z")
        before = datetime.datetime(2026, 12, 20, 23, 59, tzinfo=datetime.timezone.utc)
        on_the_day = datetime.datetime(2026, 12, 21, tzinfo=datetime.timezone.utc)
        self.assertEqual(pages.supported(["0.5", "0.6"], listing, before), ["0.5", "0.6"])
        self.assertEqual(pages.supported(["0.5", "0.6"], listing, on_the_day), ["0.6"])
        done = pages.weekly(self.pages, self.revoked, self.command, True, listing, self.dir / "anchors", now=on_the_day,
                            get=files.__getitem__)
        self.assertEqual(sorted(done), ["0.6"])
        self.assertEqual(self.remote("series.txt"), "0.6\n")

    def test_a_dropped_series_still_gets_the_list_of_revocations(self):
        for n in range(3, 7):
            self.publish(index(series=f"0.{n}", serial=10 + n), version=f"0.{n}.0")
        (self.revoked / "revoked").write_text("list 2\n")
        (self.revoked / "revoked.sig").write_bytes(b"listsig2")
        listing, files = self.four_series("2026-11-21T00:00:00Z")
        now = datetime.datetime(2026, 12, 2, tzinfo=datetime.timezone.utc)
        pages.weekly(self.pages, self.revoked, self.command, True, listing, self.dir / "anchors", now=now,
                     get=files.__getitem__)
        for dropped in ("0.3", "0.4"):
            self.assertEqual(self.remote(f"{dropped}/aarch64/revoked"), "list 2\n")
            self.assertEqual(git(self.origin, "show", f"gh-pages:{dropped}/aarch64/revoked.sig"), "listsig2")
            self.assertIn("serial 1", self.remote(f"{dropped}/aarch64/INDEX"))  # the index is not signed again
        # The week after, when series.txt no longer names them, they still get it.
        (self.revoked / "revoked").write_text("list 3\n")
        pages.weekly(self.pages, self.revoked, self.command, True, listing, self.dir / "anchors", now=now,
                     get=files.__getitem__)
        self.assertEqual(self.remote("0.3/aarch64/revoked"), "list 3\n")

    def dated(self, **opened: str) -> list[dict]:
        """Final releases `v<series>.<patch>` of the keys (`0_5_0`) published at the values."""
        return [{"tag_name": "v" + k.replace("_", "."), "draft": False, "prerelease": False, "published_at": v}
                for k, v in opened.items()]

    def test_a_series_stays_until_30_days_after_its_successor_opened(self):
        day = lambda m, d: datetime.datetime(2026, m, d, tzinfo=datetime.timezone.utc)
        listing = self.dated(**{"0_4_0": "2026-10-01T00:00:00Z", "0_5_0": "2026-11-22T00:00:00Z",
                                "0_6_0": "2026-11-28T00:00:00Z"})
        # 0.5 opened 10 days ago and 0.6 four days ago: the oldest stays, 0.5 stays too.
        self.assertEqual(pages.supported(["0.4", "0.5", "0.6"], listing, day(12, 2)), ["0.4", "0.5", "0.6"])
        # 0.4 leaves 30 days after 0.5 opened; 0.5 stays 30 days after 0.6 opened.
        self.assertEqual(pages.supported(["0.4", "0.5", "0.6"], listing, day(12, 22)), ["0.5", "0.6"])
        self.assertEqual(pages.supported(["0.4", "0.5", "0.6"], listing, day(12, 28)), ["0.6"])
        # The site of 02.12.2026 with the dates of the releases.
        site = self.dated(**{"0_3_0": "2026-11-13T00:00:00Z", "0_4_0": "2026-11-14T00:00:00Z",
                             "0_5_0": "2026-11-16T00:00:00Z", "0_6_0": "2026-11-21T00:00:00Z"})
        self.assertEqual(pages.supported(["0.3", "0.4", "0.5", "0.6"], site, day(12, 21)), ["0.6"])
        self.assertEqual(pages.supported(["0.3", "0.4", "0.5", "0.6"], site, day(12, 20)), ["0.5", "0.6"])
        # On 02.12 the windows of 0.3 (to 14.12) and 0.4 (to 16.12) are still open by this rule.
        self.assertEqual(pages.supported(["0.3", "0.4", "0.5", "0.6"], site, day(12, 2)), ["0.3", "0.4", "0.5", "0.6"])

    def test_the_opening_of_a_series_is_its_earliest_final_release_that_is_published(self):
        now = datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc)
        # No v0.6.0 at all: the series opened through v0.6.1.
        listing = self.dated(**{"0_6_1": "2026-12-20T00:00:00Z"})
        self.assertEqual(pages.opened_at("0.6", listing).day, 20)
        self.assertEqual(pages.supported(["0.5", "0.6"], listing, now), ["0.5", "0.6"])
        # A draft or a pre-release v0.6.0 opens nothing.
        listing += [{"tag_name": "v0.6.0", "draft": True, "prerelease": False, "published_at": "2026-10-01T00:00:00Z"},
                    {"tag_name": "v0.6.0", "draft": False, "prerelease": True, "published_at": "2026-10-02T00:00:00Z"},
                    {"tag_name": "v0.6.0-pre.1", "draft": False, "prerelease": True, "published_at": "2026-10-03T00:00:00Z"}]
        self.assertEqual(pages.opened_at("0.6", listing).day, 20)
        # Nothing published: the date is unknown and the older series stays.
        self.assertIsNone(pages.opened_at("0.6", listing[1:]))
        self.assertEqual(pages.supported(["0.5", "0.6"], listing[1:], now), ["0.5", "0.6"])
        self.assertEqual(pages.supported(["0.6"], [], now), ["0.6"])

    def test_a_series_out_of_support_gets_no_packages(self):
        self.publish(index(series="0.3", serial=5), version="0.3.0")
        self.publish(index(series="0.4", serial=7), version="0.4.0")
        listing, files = self.listing({"v0.3.0": index(series="0.3", serial=5), "v0.4.0": index(series="0.4", serial=7),
                                       "v0.3.1": index(series="0.3", serial=9)})
        for r in listing:
            r["published_at"] = "2026-10-01T00:00:00Z"
        before = self.head()
        later = datetime.datetime(2026, 12, 2, tzinfo=datetime.timezone.utc)
        with self.assertRaises(SystemExit) as stopped:
            pages.publish(self.pages, "0.3.1", self.release(index(series="0.3", serial=9)), self.revoked, self.command,
                          True, listing, files.get, now=later)
        self.assertIn("out of support", str(stopped.exception))
        self.assertEqual(self.head(), before)
        # The newest series is published whatever its date.
        pages.publish(self.pages, "0.4.1", self.release(index(series="0.4", serial=9)), self.revoked, self.command,
                      True, self.listing({"v0.4.1": index(series="0.4", serial=9), "v0.4.0": index(series="0.4", serial=7)})[0],
                      self.listing({"v0.4.1": index(series="0.4", serial=9), "v0.4.0": index(series="0.4", serial=7)})[1].get,
                      now=later)

    def test_series_are_listed_in_numeric_order(self):
        for n in (10, 9, 2):
            self.publish(index(series=f"0.{n}", serial=5), version=f"0.{n}.0")
        self.assertEqual(self.remote("series.txt"), "0.2\n0.9\n0.10\n")
        self.assertEqual(pages.supported(["0.10", "0.9"], [], datetime.datetime.now(datetime.timezone.utc)), ["0.9", "0.10"])

    def test_the_weekly_job_keeps_the_records_and_writes_the_list_again(self):
        self.publish(index(serial=5))
        records = self.remote("0.3/aarch64/INDEX").split("\n\n", 1)[1]
        (self.revoked / "revoked").write_text("list 2\n")
        self.week(**{"0_3": index(serial=5)})
        self.assertEqual(self.remote("0.3/aarch64/INDEX").split("\n\n", 1)[1], records)
        self.assertEqual(self.remote("0.3/aarch64/revoked"), "list 2\n")

    def test_one_series_with_a_wrong_signature_stops_the_week_and_writes_nothing(self):
        self.publish(index(series="0.3", serial=5))
        self.publish(index(series="0.4", serial=7), version="0.4.0")
        (self.pages / "0.4/aarch64/INDEX.sig").write_bytes(b"sig:forged")
        git(self.pages, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "lay a file")
        before = self.head()
        with self.assertRaises(SystemExit) as stopped:
            self.week(**{"0_3": index(series="0.3", serial=5), "0_4": index(series="0.4", serial=7)})
        self.assertIn("0.4", str(stopped.exception))
        self.assertEqual(self.head(), before)
        # 0.3 was not written either.
        self.assertIn("serial 5", (self.pages / "0.3/aarch64/INDEX").read_text())

    def test_a_series_that_is_listed_and_missing_stops_the_week(self):
        (self.pages / "series.txt").write_text("0.3\n")
        with self.assertRaises(SystemExit) as stopped:
            self.week(push=False, **{"0_3": index(serial=5)})
        self.assertIn("0.3", str(stopped.exception))

    def test_a_term_under_14_days_stops_the_week(self):
        self.publish(index(serial=5))
        self.stub.write_text(STUB.replace("EXPIRES", SOON).replace("LOG", str(self.log)))
        with self.assertRaises(SystemExit) as stopped:
            self.week(push=False, **{"0_3": index(serial=5)})
        self.assertIn("14 days", str(stopped.exception))

    def test_an_old_signed_index_laid_into_the_pages_is_not_signed_again(self):
        self.publish(index(serial=5))
        old = index(serial=4, files=(("a", "a-1-1.stpkg", b"AAAA"), ("b", "b-1-1.stpkg", b"BB")))
        (self.pages / "0.3/aarch64/INDEX").write_text(old)
        (self.pages / "0.3/aarch64/INDEX.sig").write_bytes(signed(old))
        git(self.pages, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "lay an old index")
        before = self.head()
        with self.assertRaises(SystemExit) as stopped:
            self.week(**{"0_3": index(serial=5)})
        self.assertIn("not those of the signed copy", str(stopped.exception))
        self.assertEqual(self.head(), before)

    def test_a_series_that_no_release_carries_stops_the_week(self):
        self.publish(index(serial=5))
        with self.assertRaises(SystemExit) as stopped:
            self.week(push=False)
        self.assertIn("no published release", str(stopped.exception))

    def test_a_name_that_is_no_series_stops_the_week(self):
        (self.pages / "series.txt").write_text("0.3\n../../x\n")
        with self.assertRaises(SystemExit):
            self.week(push=False, **{"0_3": index()})

    def test_a_series_taken_off_the_list_is_not_signed_again(self):
        self.publish(index(series="0.3", serial=5))
        self.publish(index(series="0.4", serial=7), version="0.4.0")
        (self.pages / "series.txt").write_text("0.4\n")
        self.assertEqual(self.week(push=False, **{"0_4": index(series="0.4", serial=7)}), {"0.4": 8})
        self.assertIn("serial 5", (self.pages / "0.3/aarch64/INDEX").read_text())

    # ---- packages-only updates (v<series>-pkgs.<k>) ----

    def week_of(self, copies: dict[str, str], drafts: tuple[str, ...] = (), push: bool = True) -> dict:
        listing, files = self.listing(copies, drafts)
        return pages.weekly(self.pages, self.revoked, self.command, push, listing, self.dir / "anchors", get=files.__getitem__)

    def test_an_update_of_packages_is_published_and_writes_the_anchor_and_not_the_release(self):
        self.publish(index(serial=2), version="0.3.1")
        self.assertEqual(self.remote("0.3/aarch64/release"), "0.3.1\n")
        self.assertEqual(self.remote("0.3/aarch64/anchor"), "v0.3.1 2\n")
        serial = self.publish(index(serial=3), version="0.3-pkgs.1", others={"v0.3.1": index(serial=2)})
        self.assertEqual(serial, 3)
        self.assertEqual(git(self.origin, "log", "-1", "--format=%s", "gh-pages").strip(), "publish 0.3-pkgs.1: serial 3")
        self.assertEqual(self.remote("0.3/aarch64/release"), "0.3.1\n")
        self.assertEqual(self.remote("0.3/aarch64/anchor"), "v0.3-pkgs.1 3\n")

    def test_an_update_whose_copy_has_a_serial_not_above_the_others_is_refused(self):
        self.publish(index(serial=2), version="0.3.1")
        before = self.head()
        for serial in (1, 2):
            with self.assertRaises(SystemExit) as stopped:
                self.publish(index(serial=serial), version="0.3-pkgs.1", others={"v0.3.1": index(serial=2)})
            self.assertIn("not above that of the copy of v0.3.1", str(stopped.exception))
        self.assertEqual(self.head(), before)

    def test_an_update_with_a_counter_below_another_update_is_refused(self):
        listing, files = self.listing({"v0.3-pkgs.2": index(serial=4), "v0.3-pkgs.1": index(serial=5)})
        with self.assertRaises(SystemExit) as stopped:
            pages.check_copy("v0.3-pkgs.1", index(serial=5), listing, files.get)
        self.assertIn("not the newest", str(stopped.exception))
        # A counter above the others, with a serial above theirs, passes; the final releases do not count.
        listing, files = self.listing({"v0.3.5": index(serial=2), "v0.3-pkgs.1": index(serial=3)})
        pages.check_copy("v0.3-pkgs.2", index(serial=4), listing, files.get)

    def test_a_release_of_the_system_after_an_update_passes_with_a_serial_above_it(self):
        self.publish(index(serial=2), version="0.3.1")
        self.publish(index(serial=3), version="0.3-pkgs.1", others={"v0.3.1": index(serial=2)})
        others = {"v0.3.1": index(serial=2), "v0.3-pkgs.1": index(serial=3)}
        with self.assertRaises(SystemExit):
            self.publish(index(serial=3), version="0.3.2", others=others)
        self.assertEqual(self.publish(index(serial=4), version="0.3.2", others=others), 4)
        self.assertEqual(self.remote("0.3/aarch64/release"), "0.3.2\n")
        self.assertEqual(self.remote("0.3/aarch64/anchor"), "v0.3.2 4\n")

    def test_an_old_anchor_published_again_is_stopped_by_the_boundary_on_the_pages(self):
        self.publish(index(serial=2), version="0.3.1")
        self.publish(index(serial=3), version="0.3-pkgs.1", others={"v0.3.1": index(serial=2)})
        before = self.head()
        # The writer drafts v0.3-pkgs.1, so the list shows v0.3.1 alone, and publishes v0.3.1 again.
        with self.assertRaises(SystemExit) as stopped:
            self.publish(index(serial=2), version="0.3.1")
        self.assertIn("not above 3, that of v0.3-pkgs.1", str(stopped.exception))
        self.assertEqual(self.head(), before)
        # The anchor itself again, with the records of the pages, is a re-verification.
        self.publish(index(serial=3), version="0.3-pkgs.1", others={"v0.3.1": index(serial=2)})

    def test_the_week_takes_the_update_as_the_anchor_and_refuses_the_series_without_it(self):
        self.publish(index(serial=2), version="0.3.1")
        self.publish(index(serial=3), version="0.3-pkgs.1", others={"v0.3.1": index(serial=2)})
        copies = {"v0.3.1": index(serial=2), "v0.3-pkgs.1": index(serial=3)}
        self.assertEqual(self.week_of(copies), {"0.3": 4})
        before = self.head()
        with self.assertRaises(SystemExit) as stopped:
            self.week_of(copies, drafts=("v0.3-pkgs.1",))
        self.assertIn("not above 3, that of v0.3-pkgs.1", str(stopped.exception))
        self.assertEqual(self.head(), before)

    def test_the_week_follows_the_newest_serial_when_a_release_follows_an_update(self):
        self.publish(index(serial=2), version="0.3.1")
        self.publish(index(serial=3), version="0.3-pkgs.1", others={"v0.3.1": index(serial=2)})
        copies = {"v0.3.1": index(serial=2), "v0.3-pkgs.1": index(serial=3)}
        self.publish(index(serial=4), version="0.3.2", others=copies)
        self.week_of({**copies, "v0.3.2": index(serial=4)}, push=False)
        self.assertEqual((self.dir / "anchors" / "0.3" / "INDEX").read_text(), index(serial=4))

    def test_the_drafts_of_a_series_stop_a_new_update(self):
        def release(tag, draft=False):
            return {"tag_name": tag, "draft": draft, "prerelease": False, "assets": []}
        pages.check_drafts("0.3", "v0.3-pkgs.2", [release("v0.3.1"), release("v0.3-pkgs.1"), release("v0.4.0", True)])
        for listing, word in (([release("v0.3.2", True)], "v0.3.2"), ([release("v0.3-pkgs.1", True)], "v0.3-pkgs.1")):
            with self.assertRaises(SystemExit) as stopped:
                pages.check_drafts("0.3", "v0.3-pkgs.2", listing)
            self.assertIn(word, str(stopped.exception))
        for listing in ([release("v0.3-pkgs.2", True)], [release("v0.3-pkgs.2")]):
            with self.assertRaises(SystemExit) as stopped:
                pages.check_drafts("0.3", "v0.3-pkgs.2", listing)
            self.assertIn("has a release v0.3-pkgs.2 already", str(stopped.exception))
        for tag in ("v0.3.2", "v0.4-pkgs.1"):
            with self.assertRaises(SystemExit):
                pages.check_drafts("0.3", tag, [])


class Storage(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.attachments = self.dir / "storage"
        self.attachments.mkdir()
        self.index = self.dir / "INDEX"
        self.index.write_text(index())
        (self.attachments / "a-1-1.stpkg").write_bytes(b"AAAA")
        (self.attachments / "a-1-1-src.tar.xz").write_bytes(b"source")

    def tearDown(self):
        self.tmp.cleanup()

    def verify(self):
        return pages.verify_storage(self.index, STORAGE, self.attachments)

    def test_the_attachments_of_the_index_pass(self):
        self.assertEqual(self.verify(), 2)

    def test_an_attachment_that_changed_stops_the_publication(self):
        (self.attachments / "a-1-1.stpkg").write_bytes(b"BBBB")
        with self.assertRaises(SystemExit) as stopped:
            self.verify()
        self.assertIn("SHA-256", str(stopped.exception))

    def test_an_extra_attachment_stops_the_publication(self):
        (self.attachments / "evil.stpkg").write_bytes(b"x")
        with self.assertRaises(SystemExit) as stopped:
            self.verify()
        self.assertIn("evil.stpkg", str(stopped.exception))

    def test_a_missing_attachment_stops_the_publication(self):
        (self.attachments / "a-1-1.stpkg").unlink()
        with self.assertRaises(SystemExit) as stopped:
            self.verify()
        self.assertIn("lacks a-1-1.stpkg", str(stopped.exception))

    def test_the_addresses_answer_with_the_size_of_the_index(self):
        answers = {}
        seen = []

        def probe(url):
            seen.append(url)
            return answers.get(url, (200, 4 if url.endswith(".stpkg") else 99))

        self.assertEqual(pages.check_addresses(self.index, probe, pause=0), 2)
        answers[PREFIX + "a-1-1.stpkg"] = (200, 5)
        with self.assertRaises(SystemExit):
            pages.check_addresses(self.index, probe, attempts=2, pause=0)
        answers[PREFIX + "a-1-1.stpkg"] = (404, None)
        with self.assertRaises(SystemExit) as stopped:
            pages.check_addresses(self.index, probe, attempts=1, pause=0)
        self.assertIn("404", str(stopped.exception))


class NewFiles(unittest.TestCase):
    def test_the_carried_packages_stay_in_their_own_storage(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "src").mkdir()
            for name in ("a-1-1.stpkg", "b-2-1.stpkg", "c-3-1.stpkg"):
                (d / name).write_bytes(b"x")
            (d / "src" / "a-1-1-src.tar.xz").write_bytes(b"s")
            (d / "src" / "b-2-1-src.tar.xz").write_bytes(b"s")
            (d / "carried.txt").write_text("b-2-1.stpkg\thttps://example.org/b-2-1.stpkg\t-\n")
            self.assertEqual([p.name for p in pages.new_files(d)],
                             ["a-1-1.stpkg", "a-1-1-src.tar.xz", "c-3-1.stpkg"])
            (d / "carried.txt").unlink()
            self.assertEqual(len(pages.new_files(d)), 5)


class Previous(unittest.TestCase):
    def tree(self, tmp: str, line: str | None) -> Path:
        tree = Path(tmp)
        (tree / "packages").mkdir(exist_ok=True)
        (tree / "keys").mkdir(exist_ok=True)
        (tree / "keys" / "revoked").write_text("list\n")
        (tree / "keys" / "revoked.sig").write_bytes(b"sig")
        if line is not None:
            (tree / "packages" / "published-serial.txt").write_text(line)
        return tree

    def releases(self):
        base = f"{pages.RELEASES}/v0.3.0/stafeto-0.3.0-INDEX"
        listing = [{"tag_name": "v0.3.0", "draft": False, "prerelease": False, "assets": [
            {"name": "stafeto-0.3.0-INDEX", "browser_download_url": base},
            {"name": "stafeto-0.3.0-INDEX.sig", "browser_download_url": base + ".sig"}]}]
        return listing, {base: index(serial=5).encode(), base + ".sig": b"sig"}

    def test_a_series_that_nobody_published_is_built_new(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            self.assertEqual(pages.previous("0.3", self.tree(tmp, None), lambda url: None, [], out), "")
            self.assertEqual(pages.previous("0.3", self.tree(tmp, "0.2 4\n"), lambda url: "0.2\n", [], out), "")

    def test_a_recorded_series_is_carried_from_the_signed_copy_of_its_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            listing, files = self.releases()
            out = Path(tmp) / "out"
            where = pages.previous("0.3", self.tree(tmp, "0.3 12\n"), lambda url: None, listing, out, files.__getitem__)
            self.assertEqual(where, str(out / "0.3"))
            self.assertEqual((out / "0.3" / "INDEX").read_text(), index(serial=5))
            self.assertEqual((out / "0.3" / "revoked").read_text(), "list\n")
            # A recorded series with no release that carries its index stops the build.
            with self.assertRaises(SystemExit):
                pages.previous("0.3", self.tree(tmp, "0.3 12\n"), lambda url: None, [], out)

    def test_a_series_on_the_pages_and_not_recorded_stops_the_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit) as stopped:
                pages.previous("0.3", self.tree(tmp, None), lambda url: "0.3\n", [], Path(tmp) / "o")
            self.assertIn("published-serial.txt", str(stopped.exception))

    def test_the_newest_final_release_of_a_series_is_the_anchor(self):
        def release(tag, **kw):
            base = f"{pages.RELEASES}/{tag}/stafeto-{tag[1:]}-INDEX"
            return {"tag_name": tag, "draft": False, "prerelease": False, **kw, "assets": [
                {"name": f"stafeto-{tag[1:]}-INDEX", "browser_download_url": base},
                {"name": f"stafeto-{tag[1:]}-INDEX.sig", "browser_download_url": base + ".sig"}]}
        serials = {"v0.3.0": 1, "v0.3.2": 2, "v0.3.10": 3, "v0.3.11": 9, "v0.4.0": 4, "v0.4.0-pre.1": 5, "v0.2.5": 6}
        files = {f"{pages.RELEASES}/{t}/stafeto-{t[1:]}-INDEX": index(series=".".join(t[1:].split(".")[:2]), serial=n).encode()
                 for t, n in serials.items()}
        found = pages.newest_copies([release("v0.3.0"), release("v0.3.2"), release("v0.3.10"),
                                     release("v0.3.11", draft=True), release("v0.4.0", prerelease=True),
                                     release("v0.4.0-pre.1"), release("v0.2.5")], files.__getitem__)
        self.assertEqual({s: v["tag"] for s, v in found.items()}, {"0.3": "v0.3.10", "0.2": "v0.2.5"})


    def test_the_copies_of_both_kinds_are_listed_and_the_others_are_not(self):
        def release(tag, **kw):
            base = f"{pages.RELEASES}/{tag}/stafeto-{tag[1:]}-INDEX"
            return {"tag_name": tag, "draft": False, "prerelease": False, **kw, "assets": [
                {"name": f"stafeto-{tag[1:]}-INDEX", "browser_download_url": base},
                {"name": f"stafeto-{tag[1:]}-INDEX.sig", "browser_download_url": base + ".sig"}]}
        found = pages.copies_of([release("v0.5.1"), release("v0.5-pkgs.2"), release("v0.5-pkgs.3", draft=True),
                                 release("v0.5-pkgs.4", prerelease=True), release("v0.5-pkgs.0"),
                                 release("v0.5-pkgs.01"), release("v0.5-pkgs.1x"), release("v0.5.1-pkgs.1")])
        self.assertEqual([(c["kind"], c["series"], c["tag"], c["counter"]) for c in found],
                         [("final", "0.5", "v0.5.1", 0), ("pkgs", "0.5", "v0.5-pkgs.2", 2)])

    def test_the_newest_anchor_is_the_copy_with_the_highest_serial(self):
        def release(tag):
            base = f"{pages.RELEASES}/{tag}/stafeto-{tag[1:]}-INDEX"
            return {"tag_name": tag, "draft": False, "prerelease": False, "assets": [
                {"name": f"stafeto-{tag[1:]}-INDEX", "browser_download_url": base},
                {"name": f"stafeto-{tag[1:]}-INDEX.sig", "browser_download_url": base + ".sig"}]}
        serials = {"v0.5.1": 2, "v0.5-pkgs.1": 3}
        files = {f"{pages.RELEASES}/{t}/stafeto-{t[1:]}-INDEX": index(series="0.5", serial=n).encode() for t, n in serials.items()}
        listing = [release(t) for t in serials]
        self.assertEqual(pages.newest_copies(listing, files.__getitem__)["0.5"]["tag"], "v0.5-pkgs.1")
        serials["v0.5.2"] = 4
        files[f"{pages.RELEASES}/v0.5.2/stafeto-0.5.2-INDEX"] = index(series="0.5", serial=4).encode()
        self.assertEqual(pages.newest_copies(listing + [release("v0.5.2")], files.__getitem__)["0.5"]["tag"], "v0.5.2")

    def test_a_build_carries_from_the_copy_of_an_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = f"{pages.RELEASES}/v0.3-pkgs.1/stafeto-0.3-pkgs.1-INDEX"
            listing = [{"tag_name": "v0.3-pkgs.1", "draft": False, "prerelease": False, "assets": [
                {"name": "stafeto-0.3-pkgs.1-INDEX", "browser_download_url": base},
                {"name": "stafeto-0.3-pkgs.1-INDEX.sig", "browser_download_url": base + ".sig"}]}]
            files = {base: index(serial=7).encode(), base + ".sig": b"sig"}
            out = Path(tmp) / "out"
            where = pages.previous("0.3", self.tree(tmp, "0.3 1\n"), lambda url: None, listing, out, files.__getitem__)
            self.assertEqual(where, str(out / "0.3"))
            self.assertEqual((out / "0.3" / "INDEX").read_text(), index(serial=7))


class Gate(unittest.TestCase):
    def test_nothing_is_published_while_no_series_is(self):
        for event in ("schedule", "push", "workflow_dispatch"):
            go, reason = pages.gate(event, "false", "", [], lambda url: None)
            self.assertFalse(go, event)
            self.assertIn("no series is published", reason)
        self.assertFalse(pages.gate("schedule", "false", "", [], lambda url: "\n")[0])

    def test_a_network_error_is_not_the_absence_of_a_series(self):
        def broken(url):
            raise OSError("connection reset")
        with self.assertRaises(SystemExit) as stopped:
            pages.gate("schedule", "false", "", [], broken)
        self.assertIn("cannot be read", str(stopped.exception))

    def test_a_series_the_tree_records_and_the_pages_do_not_list_stops_the_run(self):
        with self.assertRaises(SystemExit):
            pages.gate("schedule", "false", "", [], lambda url: None, ("0.3",))

    def test_a_published_series_wakes_the_weekly_job(self):
        self.assertTrue(pages.gate("schedule", "false", "", [], lambda url: "0.3\n")[0])

    def test_a_pre_release_or_a_release_with_a_suffix_publishes_nothing(self):
        assets = ["stafeto-0.3.0-INDEX", "stafeto-0.3.0-INDEX.sig"]
        self.assertFalse(pages.gate("release", "true", "v0.3.0", assets, None)[0])
        self.assertFalse(pages.gate("release", "false", "v0.3.0-pre.1", assets, None)[0])

    def test_a_release_with_no_index_publishes_nothing(self):
        go, reason = pages.gate("release", "false", "v0.2.0", ["stafeto-0.2.0-sbom.spdx.json"], None)
        self.assertFalse(go)
        self.assertIn("no stafeto-0.2.0-INDEX", reason)

    def test_an_update_of_packages_with_the_signed_index_is_published(self):
        assets = ["stafeto-0.3-pkgs.1-INDEX", "stafeto-0.3-pkgs.1-INDEX.sig", "SHA256SUMS"]
        go, reason = pages.gate("release", "false", "v0.3-pkgs.1", assets, None)
        self.assertTrue(go, reason)
        self.assertFalse(pages.gate("release", "true", "v0.3-pkgs.1", assets, None)[0])
        go, reason = pages.gate("release", "false", "v0.3-pkgs.1", ["SHA256SUMS"], None)
        self.assertFalse(go)
        self.assertIn("no stafeto-0.3-pkgs.1-INDEX", reason)
        for tag in ("v0.3-pkgs.0", "v0.3-pkgs.01", "v0.3.1-pkgs.1", "v0.3-pkgs.1x", "v0.3-pkgs.trial"):
            self.assertFalse(pages.gate("release", "false", tag, [f"stafeto-{tag[1:]}-INDEX", f"stafeto-{tag[1:]}-INDEX.sig"], None)[0], tag)

    def test_a_final_release_with_the_signed_index_is_published(self):
        assets = ["stafeto-0.3.0-INDEX", "stafeto-0.3.0-INDEX.sig", "SHA256SUMS"]
        self.assertTrue(pages.gate("release", "false", "v0.3.0", assets, None)[0])


class GateTag(unittest.TestCase):
    """A run started by hand for a release that is published already."""

    def release(self, tag="v0.7.0", **fields):
        names = (f"stafeto-{tag[1:]}-INDEX", f"stafeto-{tag[1:]}-INDEX.sig", "SHA256SUMS")
        found = {"tag_name": tag, "draft": False, "prerelease": False,
                 "assets": [{"name": n, "browser_download_url": f"{pages.RELEASES}/{tag}/{n}"} for n in names]}
        found.update(fields)
        return found

    def copy(self, url):
        return b"series 0.7\nserial 9\n\nname a\n"

    def run_it(self, tag, release, anchor=None):
        return pages.gate_tag(tag, release, lambda url: anchor, self.copy)

    def test_a_published_release_goes(self):
        go, reason = self.run_it("v0.7.0", self.release())
        self.assertTrue(go, reason)
        go, reason = self.run_it("v0.7-pkgs.2", self.release("v0.7-pkgs.2"))
        self.assertTrue(go, reason)

    def test_the_address_of_the_anchor_is_that_of_the_series(self):
        asked = []
        pages.gate_tag("v0.7.0", self.release(), lambda url: asked.append(url), self.copy)
        self.assertEqual(asked, [f"{pages.PAGES}/0.7/aarch64/anchor"])

    def test_what_the_event_path_skips_is_refused(self):
        for release in (self.release(draft=True), self.release(prerelease=True), {}, self.release("v0.7.1"),
                        self.release(assets=[{"name": "SHA256SUMS", "browser_download_url": "x"}])):
            with self.assertRaises(SystemExit, msg=str(release)):
                self.run_it("v0.7.0", release)

    def test_a_tag_of_another_shape_is_refused_before_anything_is_read(self):
        def never(url):
            raise AssertionError(url)
        for tag in ("v0.7.0-pre.1", "v0.7", "0.7.0", "v0.7.0 ", "v0.7.0\n", "v0.7-pkgs.0", "v0.7.0;id", "", "main",
                    "v\u0667.0.0", "../v0.7.0", "v0.7.0-rc1"):
            with self.assertRaises(SystemExit, msg=repr(tag)):
                pages.gate_tag(tag, self.release(), never, never)

    def test_the_messages_say_why(self):
        for tag, release, word in (("v0.7.0", self.release(draft=True), "draft"),
                                   ("v0.7.0", self.release(prerelease=True), "pre-release"),
                                   ("v0.7.0", {}, "no published release"),
                                   ("v0.7.0-pre.1", self.release(), "no suffix")):
            with self.assertRaises(SystemExit) as stopped:
                self.run_it(tag, release)
            self.assertIn(word, str(stopped.exception))

    def test_a_series_that_the_pages_hold_is_a_green_no_op(self):
        go, reason = self.run_it("v0.7.0", self.release(), "v0.7.0 9\n")
        self.assertFalse(go)
        self.assertIn("already", reason)

    def test_another_anchor_or_another_serial_is_not_the_release(self):
        for anchor in ("v0.7.0 8\n", "v0.7.1 9\n", "v0.7-pkgs.1 9\n", ""):
            self.assertTrue(self.run_it("v0.7.0", self.release(), anchor)[0], anchor)

    def test_an_old_tag_goes_on_to_the_checks_of_the_event_path_and_is_refused_there(self):
        # The gate cannot judge the age of the tag (it holds no list of releases); `check_copy`,
        # which the publishing job runs for a release and for this run alike, does.
        listing = [self.release("v0.7.0"), self.release("v0.7.1")]
        copies = {c["index"]: b"series 0.7\nserial 9\n\nname a\n" for c in pages.copies_of(listing)}
        self.assertTrue(self.run_it("v0.7.0", listing[0], "v0.7.1 9\n")[0])
        with self.assertRaises(SystemExit) as stopped:
            pages.check_copy("v0.7.0", copies[listing[0]["assets"][0]["browser_download_url"]].decode(),
                             listing, lambda url: copies[url])
        self.assertIn("is not the newest", str(stopped.exception))

    def test_the_step_prints_the_outputs_the_job_reads(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "release.json"
            path.write_text("{}")
            done = subprocess.run([sys.executable, "-I", str(Path(pages.__file__)), "gate-tag", "--tag", "v0.7.0",
                                   "--release", str(path)], capture_output=True, text=True)
            self.assertNotEqual(done.returncode, 0)
            self.assertIn("no published release", done.stderr + done.stdout)
            self.assertEqual(done.stdout, "")


if __name__ == "__main__":
    unittest.main()
