#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
#
# Downloads the artifact `ci-build-tree` of this run into the directory $1 in ranges read at the
# same time: one stream of the artifact store gave from 5 to 70 MB/s in one run.
set -euo pipefail
out=$1
parts=8
api="${GITHUB_API_URL:-https://api.github.com}/repos/$GITHUB_REPOSITORY/actions"
id=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/artifacts?name=ci-build-tree" \
  --jq '.artifacts | sort_by(.created_at) | last | .id')
# The API answers with the address of the artifact in the store, good for a short time.
url=$(curl -sSf --connect-timeout 20 -o /dev/null -w '%{redirect_url}' \
  -H "Authorization: Bearer $GH_TOKEN" "$api/artifacts/$id/zip")
total=$(curl -sSf --connect-timeout 20 -r 0-0 -D - -o /dev/null "$url" \
  | tr -d '\r' | sed -n 's|^[Cc]ontent-[Rr]ange: bytes 0-0/||p')
[ "$total" -gt 0 ]
mkdir -p "$out"
size=$(( (total + parts - 1) / parts ))
pids=()
for i in $(seq 0 $((parts - 1))); do
  from=$((i * size))
  to=$((from + size - 1))
  [ "$to" -lt "$total" ] || to=$((total - 1))
  curl -sSf --connect-timeout 20 --retry 3 --retry-all-errors -r "$from-$to" -o "$out/part-$i" "$url" &
  pids+=($!)
done
for pid in "${pids[@]}"; do wait "$pid"; done
: > "$out/artifact.zip"
for i in $(seq 0 $((parts - 1))); do
  cat "$out/part-$i" >> "$out/artifact.zip"
  rm "$out/part-$i"
done
[ "$(stat -c %s "$out/artifact.zip")" = "$total" ]
unzip -q "$out/artifact.zip" -d "$out"
rm "$out/artifact.zip"
