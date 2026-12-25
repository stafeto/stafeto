#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
#
# Sets the date $1 (seconds since 1970) on every tracked file and on every directory that holds
# one, in the checkout at the current directory. A build script that watches a directory
# (lib/datafs watches csrc) reads the date of the directory as well: a checkout makes it new, and
# Cargo would build that crate and all that link it again in every job.
set -euo pipefail
at=$1
git ls-files -z | xargs -0 touch -c -h -d "@$at"
git ls-files -z | xargs -0 dirname -z | sort -zu | xargs -0 touch -c -d "@$at"
