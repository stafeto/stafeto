#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
#
# Makes the hidden macOS user `_stafetosign` that owns the release key, and its
# home /var/stafeto-sign (docs/release-local.md). Run by the owner as root:
#
#   sudo tools/sign/make-signer.sh            # makes the user and the directories
#   tools/sign/make-signer.sh --print         # only lists the commands, changes nothing
#
# The user has no password and no login shell, is hidden from the login window and
# can be reached only through `sudo -u _stafetosign` and launchd. Read the commands
# with --print before running them.
set -euo pipefail

NAME=_stafetosign
HOME_DIR=/var/stafeto-sign
OUT_DIR=/Users/Shared/stafeto-release
PRINT=0
[ "${1:-}" = "--print" ] && PRINT=1

run() {
    if [ "$PRINT" = 1 ]; then echo "$*"; else "$@"; fi
}

if [ "$PRINT" = 0 ]; then
    [ "$(id -u)" = 0 ] || { echo "make-signer: run it with sudo" >&2; exit 1; }
    if dscl . -read "/Users/$NAME" >/dev/null 2>&1; then
        echo "make-signer: the user $NAME exists already" >&2
        exit 1
    fi
fi

# The first number from 300 up that is free as a user id and as a group id.
if [ "$PRINT" = 1 ]; then
    ID='<free id from 300>'
else
    ID=300
    while dscl . -search /Users UniqueID "$ID" 2>/dev/null | grep -q . \
        || dscl . -search /Groups PrimaryGroupID "$ID" 2>/dev/null | grep -q .; do
        ID=$((ID + 1))
        [ "$ID" -lt 400 ] || { echo "make-signer: no free id under 400" >&2; exit 1; }
    done
fi

run dscl . -create "/Groups/$NAME"
run dscl . -create "/Groups/$NAME" PrimaryGroupID "$ID"
run dscl . -create "/Groups/$NAME" RealName "Stafeto package signer"
run dscl . -create "/Users/$NAME"
run dscl . -create "/Users/$NAME" UniqueID "$ID"
run dscl . -create "/Users/$NAME" PrimaryGroupID "$ID"
run dscl . -create "/Users/$NAME" RealName "Stafeto package signer"
run dscl . -create "/Users/$NAME" UserShell /usr/bin/false
run dscl . -create "/Users/$NAME" NFSHomeDirectory "$HOME_DIR"
run dscl . -create "/Users/$NAME" IsHidden 1
run dscl . -create "/Users/$NAME" Password '*'

# The home and what lives in it; the keys are readable by the user alone.
run install -d -o "$NAME" -g "$NAME" -m 0700 "$HOME_DIR"
for d in keys state work log .aws; do
    run install -d -o "$NAME" -g "$NAME" -m 0700 "$HOME_DIR/$d"
done
# The place where the signed files of a release wait for the owner to publish them.
run install -d -o "$NAME" -g "$NAME" -m 0755 "$OUT_DIR"
run install -d -o root -g wheel -m 0755 /usr/local/libexec /usr/local/etc

[ "$PRINT" = 1 ] || echo "make-signer: user $NAME (id $ID), home $HOME_DIR"
