#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
#
# Downloads the artifact `ci-build-tree` of this run into the directory $1.
#
# The artifact action has no limit of its own: one download hung for 58 minutes until the limit
# of the job, and others ended with a cut archive. Each try here has a limit, and the archive is
# read to its end before it is used. The first two tries read the artifact in ranges (parts.sh),
# the last one as one stream.
#
# No build is made in a test job: a job of this size cannot do it within its limit, and a
# half-restored cache would make it rebuild everything.
set -uo pipefail
dir=$1
here=$(cd "$(dirname "$0")" && pwd)
fetch() {
  if [ "$1" -lt 3 ]; then
    timeout -k 10 300 "$here/parts.sh" "$dir"
  else
    timeout -k 10 300 gh run download "$GITHUB_RUN_ID" -R "$GITHUB_REPOSITORY" -n ci-build-tree -D "$dir"
  fi
}
for try in 1 2 3; do
  rm -rf "$dir"
  if fetch "$try" && zstd -tq "$dir/build.tar.zst"; then
    exit 0
  fi
  echo "::warning title=ci: the build artifact::try $try of 3 to download the build failed"
  sleep $((try * 10))
done
echo "::error title=ci: no build artifact::the build of this run did not download: use Re-run failed jobs, or Re-run all jobs when the artifact expired"
exit 1
