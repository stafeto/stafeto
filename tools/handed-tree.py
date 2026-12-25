#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
"""Takes a build tree that another run of this repository handed over.

A run that has built the tree of a key (.github/actions/tree-key) uploads the artifact
`ci-build-tree` and beside it an empty marker `ci-tree-key.<key>`. This script looks the marker
up and downloads the tree of a run it accepts:

  --from ci        a run of ci.yml for a request or the merge queue whose head tree is the tree
                   of this checkout (build-cache.yml on main takes the tree of the merge batch);
  --from dispatch  a run of build-cache.yml started by hand (the job `build` of a merge batch
                   takes the tree of the request that moves a pin).

A run of a fork is never taken. The stamps of the build scripts still decide what is stale, so a
tree that does not fit costs time only. Every failure ends in `found=false` and exit 0.
"""

import argparse
import json
import os
import subprocess
import sys

MARKER = "ci-tree-key."
WORKFLOWS = {
    "ci": (".github/workflows/ci.yml", ("pull_request", "merge_group")),
    "dispatch": (".github/workflows/build-cache.yml", ("workflow_dispatch",)),
}


def accepted(run, repository, source, tree):
    """Whether the run `run` (as the API gives it) may hand its tree over."""
    path, events = WORKFLOWS[source]
    head = run.get("head_repository") or {}
    if head.get("full_name") != repository:
        return False
    if (run.get("path") or "").split("@")[0] != path or run.get("event") not in events:
        return False
    if source == "ci":
        commit = run.get("head_commit") or {}
        return bool(tree) and commit.get("tree_id") == tree
    return True


def candidates(listing):
    """The ids of the runs of the markers of `listing`, the newest first, without the expired
    ones and those whose head is in another repository."""
    found = []
    for artifact in sorted(listing, key=lambda a: a.get("created_at", ""), reverse=True):
        run = artifact.get("workflow_run") or {}
        if artifact.get("expired") or run.get("head_repository_id") != run.get("repository_id"):
            continue
        if run.get("id") and run["id"] not in found:
            found.append(run["id"])
    return found


def api(path):
    out = subprocess.run(["gh", "api", path], check=True, capture_output=True, text=True,
                         timeout=60)
    return json.loads(out.stdout)


def take(key, source, tree, directory, repository):
    listing = api(f"repos/{repository}/actions/artifacts?name={MARKER}{key}&per_page=50")
    for run_id in candidates(listing["artifacts"]):
        run = api(f"repos/{repository}/actions/runs/{run_id}")
        if not accepted(run, repository, source, tree):
            continue
        try:
            subprocess.run(["gh", "run", "download", str(run_id), "-R", repository,
                            "-n", "ci-build-tree", "-D", directory], check=True, timeout=600)
            subprocess.run(["zstd", "-tq", os.path.join(directory, "build.tar.zst")],
                           check=True, timeout=600)
        except (subprocess.SubprocessError, OSError) as error:
            print(f"handed-tree: run {run_id}: {error}")
            continue
        print(f"handed-tree: the tree of run {run_id} ({run['event']}, {run['head_sha']})")
        return True
    print(f"handed-tree: no tree for {key}")
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--key", required=True)
    parser.add_argument("--from", dest="source", choices=sorted(WORKFLOWS), required=True)
    parser.add_argument("--tree", default="")
    parser.add_argument("--dir", required=True)
    args = parser.parse_args()
    try:
        found = take(args.key, args.source, args.tree, args.dir, os.environ["GITHUB_REPOSITORY"])
    except Exception as error:  # A build goes on without a handed tree, whatever failed.
        print(f"handed-tree: {error}")
        found = False
    with open(os.environ.get("GITHUB_OUTPUT", os.devnull), "a", encoding="utf-8") as output:
        output.write(f"found={'true' if found else 'false'}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
