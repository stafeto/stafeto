#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Asks the OSV database (api.osv.dev, POST /v1/querybatch, no key) about the
versions of packages/*.toml.

  osv-check.py [--sources FILE] [--accepted FILE] [--today YYYY-MM-DD]

packages/osv-sources.txt says which packages the database can answer for
(upstream repositories by their tags, or a distribution as a stand-in) and
gives each a canary: an old version that has findings. A package without a
line, or whose canary comes back clean, is printed as "not covered" and never
counts as clean. The requests carry package names and versions only, with a
generic User-Agent.

Exit status: 0 no findings, 3 findings (those in packages/osv-accepted.txt
excluded), 1 the check could not finish (network failure, a truncated or
malformed answer, a malformed or stale accepted list).

An accepted line whose reason starts with `carried in <file>:` says that the
package is built with the repair: the file must stand in the `changes` of the
package and in the tree, or the line is stale."""

import argparse
import datetime
import json
import re
import sys
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # `python3 -I` leaves the directory out
import netfetch  # noqa: E402

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
API = "https://api.osv.dev/v1"
USER_AGENT = "package-check/1"
MAX_AGE_DAYS = 180
PAGE_LIMIT = 50


class CheckError(Exception):
    """The check could not finish."""


def load_packages(directory: Path) -> dict:
    """name -> version of every packages/*.toml."""
    found = {}
    for path in sorted(directory.glob("*.toml")):
        with path.open("rb") as file:
            description = tomllib.load(file)
        found[description["name"]] = description["version"]
    return found


def load_sources(path: Path) -> dict:
    """package -> (ecosystem, name, canary)."""
    sources = {}
    for number, line in enumerate(path.read_text().splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) != 4:
            raise CheckError(f"{path.name}:{number}: expected 4 fields")
        package, ecosystem, name, canary = fields
        if package in sources:
            raise CheckError(f"{path.name}:{number}: {package} is listed twice")
        sources[package] = (ecosystem, name, canary)
    return sources


def load_accepted(path: Path) -> list:
    """[(package, id, date, reason)]."""
    entries = []
    for number, line in enumerate(path.read_text().splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(None, 3)
        if len(fields) != 4:
            raise CheckError(f"{path.name}:{number}: expected package, id, date and a reason")
        package, vuln, date, reason = fields
        try:
            when = datetime.date.fromisoformat(date)
        except ValueError:
            raise CheckError(f"{path.name}:{number}: {date} is not a date") from None
        entries.append((package, vuln, when, reason))
    return entries


def unbacked(accepted: list, directory: Path, root: Path) -> list:
    """The lines for the entries that name a carried repair the build lacks."""
    changes = {}
    for path in sorted(directory.glob("*.toml")):
        with path.open("rb") as file:
            description = tomllib.load(file)
        changes[description["name"]] = description.get("changes", [])
    lines = []
    for package, vuln_id, _, reason in accepted:
        if not reason.startswith("carried in "):
            continue
        name = reason[len("carried in "):].split(":", 1)[0]
        if name not in changes.get(package, []) or not (root / name).is_file():
            lines.append(f"accepted {package} {vuln_id}: the package does not carry {name}")
    return lines


def http(url: str, body=None):
    """One request with up to three tries; the answer decoded from JSON."""
    data = None if body is None else json.dumps(body).encode()
    last = None
    for attempt in range(3):
        request = urllib.request.Request(url, data=data, headers={"User-Agent": USER_AGENT})
        try:
            with netfetch.open_url(request, timeout=60) as answer:
                return json.load(answer)
        except urllib.error.HTTPError as error:
            last = f"HTTP {error.code}"
            if error.code < 500 and error.code != 429:
                break
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
            last = str(error)
        time.sleep(2 * (attempt + 1))
    raise CheckError(f"{url}: {last}")


def query_batch(fetch, queries: list) -> list:
    """The ids of every query, pages followed. Raises CheckError for an answer
    that holds another number of results than there are queries."""
    pending = list(enumerate(queries))
    found = [[] for _ in queries]
    for _ in range(PAGE_LIMIT):
        if not pending:
            return found
        answer = fetch(f"{API}/querybatch", {"queries": [q for _, q in pending]})
        results = answer.get("results") if isinstance(answer, dict) else None
        if not isinstance(results, list) or len(results) != len(pending):
            raise CheckError("querybatch: the answer does not hold one result per query")
        again = []
        for (index, query), result in zip(pending, results):
            for vuln in result.get("vulns", []):
                found[index].append(vuln["id"])
            token = result.get("next_page_token")
            if token:
                again.append((index, dict(query, page_token=token)))
        pending = again
    raise CheckError("querybatch: pages without an end")


def numeric(version: str) -> tuple:
    return tuple(int(part) for part in re.findall(r"\d+", version))


def fix_of(vuln: dict, version: str) -> tuple:
    """(rank, text): the smallest fixed version above `version` among the
    ranges of the record (rank 0), else the commit of the fix (1), else
    "none recorded" (2)."""
    ours = numeric(version)
    above, commits = [], []
    for affected in vuln.get("affected", []):
        for span in affected.get("ranges", []):
            for event in span.get("events", []):
                fixed = event.get("fixed")
                if not fixed:
                    continue
                if span.get("type") == "GIT":
                    commits.append(fixed[:12])
                elif numeric(fixed) > ours:
                    above.append((numeric(fixed), fixed))
    if above:
        return 0, min(above)[1]
    return (1, commits[0]) if commits else (2, "none recorded")


CVSS3_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def roundup(value: float) -> float:
    whole = round(value * 100000)
    return whole / 100000.0 if whole % 10000 == 0 else (whole // 10000 + 1) / 10.0


def cvss3(vector: str):
    """(score, label) of a CVSS 3.x base vector, None for any other text."""
    if not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    try:
        metrics = dict(part.split(":") for part in vector.split("/")[1:])
        changed = metrics["S"] == "C"
        privileges = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[metrics["PR"]]
        exploit = 8.22 * CVSS3_WEIGHTS["AV"][metrics["AV"]] * CVSS3_WEIGHTS["AC"][metrics["AC"]]
        exploit *= privileges * CVSS3_WEIGHTS["UI"][metrics["UI"]]
        impact = 1 - (1 - CVSS3_WEIGHTS["C"][metrics["C"]]) * (1 - CVSS3_WEIGHTS["I"][metrics["I"]]) * (
            1 - CVSS3_WEIGHTS["A"][metrics["A"]]
        )
        impact = 7.52 * (impact - 0.029) - 3.25 * (impact - 0.02) ** 15 if changed else 6.42 * impact
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0, "None"
    score = roundup(min((1.08 if changed else 1.0) * (impact + exploit), 10))
    label = "Low" if score < 4 else "Medium" if score < 7 else "High" if score < 9 else "Critical"
    return score, label


def severity(vuln: dict) -> str:
    named = (vuln.get("database_specific") or {}).get("severity")
    if named:
        return str(named)
    for entry in vuln.get("severity", []):
        vector = entry.get("score") or ""
        rated = cvss3(vector)
        if rated:
            return f"{rated[1]} {rated[0]:.1f}"
        if vector:
            return vector
    return "unrated"


def describe(fetch, vuln_id: str, version: str):
    """One finding as a dict, or None for a withdrawn record."""
    vuln = fetch(f"{API}/vulns/{vuln_id}")
    if not isinstance(vuln, dict) or vuln.get("id") != vuln_id:
        raise CheckError(f"{vuln_id}: the record is malformed")
    if vuln.get("withdrawn"):
        return None
    return {
        "id": vuln_id,
        "aliases": set(vuln.get("aliases", [])),
        "summary": (vuln.get("summary") or "no summary").strip(),
        "severity": severity(vuln),
        "fix": fix_of(vuln, version),
    }


def merge(records: list) -> list:
    """One record per issue: records that name each other (id or alias) are
    one. The first of each group by id is kept, with the others as `also`."""
    groups = []
    for record in sorted(records, key=lambda r: r["id"]):
        names = {record["id"]} | record["aliases"]
        joined = [g for g in groups if g["names"] & names]
        for g in joined:
            groups.remove(g)
        group = {"names": names.union(*[g["names"] for g in joined]), "records": []}
        for g in joined:
            group["records"] += g["records"]
        group["records"].append(record)
        groups.append(group)
    merged = []
    for group in groups:
        members = sorted(group["records"], key=lambda r: r["id"])
        rated = [m["severity"] for m in members if m["severity"] != "unrated"]
        told = [m["summary"] for m in members if m["summary"] != "no summary"]
        merged.append(
            dict(
                members[0],
                severity=rated[0] if rated else "unrated",
                summary=told[0] if told else "no summary",
                fix=min(m["fix"] for m in members),
                also=[m["id"] for m in members[1:]],
            )
        )
    return sorted(merged, key=lambda r: r["id"])


def check(packages: dict, sources: dict, accepted: list, today, fetch):
    """(lines, status): the report and the exit status."""
    for package in sources:
        if package not in packages:
            raise CheckError(f"osv-sources.txt names {package}, which has no description")
    first, queries = {}, []
    for package in sorted(sources):
        ecosystem, name, canary = sources[package]
        subject = {"name": name, "ecosystem": ecosystem}
        first[package] = len(queries)
        queries.append({"version": packages[package], "package": subject})
        queries.append({"version": canary, "package": subject})
    answers = query_batch(fetch, queries)
    cache, lines, ids_of = {}, [], {}
    findings = covered = 0
    for package in sorted(packages):
        version = packages[package]
        if package not in sources:
            lines.append(f"{package} {version}: not covered (no source in osv-sources.txt)")
            continue
        start = first[package]
        if not answers[start + 1]:
            lines.append(f"{package} {version}: not covered (the canary of the source found nothing)")
            continue
        covered += 1
        ids_of[package] = set(answers[start])
        accepted_ids = {v for p, v, _, _ in accepted if p == package}
        shown = []
        for vuln_id in sorted(answers[start]):
            if vuln_id not in cache:
                cache[vuln_id] = describe(fetch, vuln_id, version)
            record = cache[vuln_id]
            if record is None:
                ids_of[package].discard(vuln_id)
            elif vuln_id not in accepted_ids:
                shown.append(record)
        if not shown:
            lines.append(f"{package} {version}: clean")
            continue
        shown = merge(shown)
        findings += len(shown)
        lines.append(f"{package} {version}: {len(shown)} findings")
        for record in shown:
            also = f", also {' '.join(record['also'])}" if record["also"] else ""
            lines.append(
                f"  {record['id']} [{record['severity']}] {record['summary']} (fixed in {record['fix'][1]}{also})"
            )
    stale = []
    for package, vuln_id, date, _ in accepted:
        if package not in packages:
            stale.append(f"accepted {package} {vuln_id}: the package is gone")
        elif vuln_id not in ids_of.get(package, set()):
            stale.append(f"accepted {package} {vuln_id}: no longer reported for {packages[package]}")
        elif date > today:
            stale.append(f"accepted {package} {vuln_id}: the date {date} is in the future")
        elif (today - date).days > MAX_AGE_DAYS:
            stale.append(f"accepted {package} {vuln_id}: older than {MAX_AGE_DAYS} days")
    lines.extend(stale)
    lines.append(
        f"osv: {covered} covered, {len(packages) - covered} not covered, {findings} findings"
        + (f", {len(stale)} stale accepted" if stale else "")
    )
    if stale:
        return lines, 1
    return lines, 3 if findings else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--sources", type=Path, default=ROOT / "packages" / "osv-sources.txt")
    parser.add_argument("--accepted", type=Path, default=ROOT / "packages" / "osv-accepted.txt")
    parser.add_argument("--today", type=datetime.date.fromisoformat, default=datetime.date.today())
    args = parser.parse_args(argv)
    try:
        packages = load_packages(ROOT / "packages")
        accepted = load_accepted(args.accepted)
        lines, status = check(packages, load_sources(args.sources), accepted, args.today, http)
        missing = unbacked(accepted, ROOT / "packages", ROOT)
        if missing:
            lines, status = lines + missing, 1
    except CheckError as error:
        print(f"osv: {error}", file=sys.stderr)
        return 1
    print("\n".join(lines))
    return status


if __name__ == "__main__":
    sys.exit(main())
