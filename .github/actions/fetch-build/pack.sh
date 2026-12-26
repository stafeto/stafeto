#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
#
# Packs the tree of a build into $1/build.tar.zst: the registry of cargo, the toolchains and
# target/, the members relative to the root of the file system so that a job unpacks them in
# place. The tar keeps the times, modes and links that Cargo and the build scripts judge by; the
# archive is compressed once here and stored as is.

set -euo pipefail
out=$1
mkdir -p "$out"
# The registry cache stays in: without the .crate files Cargo downloads every crate again in
# every job. A tree that this run did not make (no git dependency, so no ~/.cargo/git) is left
# out: tar fails on a missing member.
members=()
for tree in "$HOME/.cargo/registry" "$HOME/.cargo/git" "$HOME/.rustup/toolchains" "$GITHUB_WORKSPACE/target"; do
  if [ -e "$tree" ]; then
    du -sh "$tree"
    members+=("${tree#/}")
  fi
done
du -sh "$GITHUB_WORKSPACE"/target/* || true
# Left out, about 0.8 GB of the 2.4 GB of the archive: the sources of dEQP (the lists of its
# cases stay), the source archives whose builds are stamped (a build whose stamp is stale
# downloads its own again and checks the digest) and the toolchain `stable` that the image of
# the runner already holds. The archive of Mesa stays in: a test of the tools applies the
# patches to it.
tar -I 'zstd -T0 -3' -cf "$out/build.tar.zst" \
  --exclude='*/.rustup/toolchains/stable-*' \
  --exclude='*/target/deqp-src/cts' \
  --exclude='*/target/libcxx-src/*.tar.xz' \
  --exclude='*/target/lvgl-src/*.tar.gz' \
  --exclude='*/target/openssl/*.tar.gz' \
  -C / "${members[@]}"
ls -l "$out"
du -sh "$out/build.tar.zst"
