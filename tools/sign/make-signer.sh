#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
#
# Makes the two hidden macOS users of the local release chain (docs/release-local.md):
# `_stafetosign`, which owns the release key and signs, and `_stafetobuild`, which
# builds the release files and holds no key; and the root-owned git mirror.
# Run by the owner as root:
#
#   sudo tools/sign/make-signer.sh            # makes the user and the directories
#   tools/sign/make-signer.sh --print         # only lists the commands, changes nothing
#
# --print also lists the last step, which the owner runs after the script: the two sudo rules
# of tools/sign/sudoers.example.
#
# The users have no password and no login shell, are hidden from the login window and
# can be reached only through `sudo -u <user>` and launchd. Read the commands
# with --print before running them.
set -euo pipefail

SIGN=_stafetosign
BUILD=_stafetobuild
SIGN_HOME=/var/stafeto-sign
BUILD_HOME=/var/stafeto-build
MIRROR_DIR=/var/stafeto-mirror
OUT_DIR=/Users/Shared/stafeto-release
PRINT=0
[ "${1:-}" = "--print" ] && PRINT=1

run() {
    if [ "$PRINT" = 1 ]; then echo "$*"; else "$@"; fi
}

if [ "$PRINT" = 0 ]; then
    [ "$(id -u)" = 0 ] || { echo "make-signer: run it with sudo" >&2; exit 1; }
    for u in "$SIGN" "$BUILD"; do
        if dscl . -read "/Users/$u" >/dev/null 2>&1; then
            echo "make-signer: the user $u exists already" >&2
            exit 1
        fi
    done
fi

# The next number from $1 up that is free as a user id and as a group id.
free_id() {
    local id=$1
    while dscl . -search /Users UniqueID "$id" 2>/dev/null | grep -q . \
        || dscl . -search /Groups PrimaryGroupID "$id" 2>/dev/null | grep -q .; do
        id=$((id + 1))
        [ "$id" -lt 400 ] || { echo "make-signer: no free id under 400" >&2; exit 1; }
    done
    echo "$id"
}

make_user() {
    local name=$1 home=$2 id=$3
    run dscl . -create "/Groups/$name"
    run dscl . -create "/Groups/$name" PrimaryGroupID "$id"
    run dscl . -create "/Groups/$name" RealName "Stafeto $name"
    run dscl . -create "/Users/$name"
    run dscl . -create "/Users/$name" UniqueID "$id"
    run dscl . -create "/Users/$name" PrimaryGroupID "$id"
    run dscl . -create "/Users/$name" RealName "Stafeto $name"
    run dscl . -create "/Users/$name" UserShell /usr/bin/false
    run dscl . -create "/Users/$name" NFSHomeDirectory "$home"
    run dscl . -create "/Users/$name" IsHidden 1
    run dscl . -create "/Users/$name" Password '*'
}

if [ "$PRINT" = 1 ]; then
    SIGN_ID='<free id from 300>'; BUILD_ID='<next free id>'
else
    SIGN_ID=$(free_id 300)
    BUILD_ID=$(free_id $((SIGN_ID + 1)))
fi
make_user "$SIGN" "$SIGN_HOME" "$SIGN_ID"
make_user "$BUILD" "$BUILD_HOME" "$BUILD_ID"

# The signer: the home and what lives in it; the keys are readable by the user alone.
run install -d -o "$SIGN" -g "$SIGN" -m 0700 "$SIGN_HOME"
for d in keys state work log .aws; do
    run install -d -o "$SIGN" -g "$SIGN" -m 0700 "$SIGN_HOME/$d"
done
# The builder: its home can be passed through (the signer reads out/), nothing in it
# is writable by anyone else.
run install -d -o "$BUILD" -g "$BUILD" -m 0711 "$BUILD_HOME"
run install -d -o "$BUILD" -g "$BUILD" -m 0700 "$BUILD_HOME/work"
run install -d -o "$BUILD" -g "$BUILD" -m 0755 "$BUILD_HOME/out"
# The signed files of a release, written by the signer and read by everyone.
run install -d -o "$SIGN" -g "$SIGN" -m 0755 "$OUT_DIR"
# The mirror of the tree: root owns it, the owner updates it with sudo (docs/release-local.md).
run install -d -o root -g wheel -m 0755 "$MIRROR_DIR"
run git init --bare --quiet "$MIRROR_DIR/stafeto.git"
# Where root keeps the programs and settings of the chain.
run install -d -o root -g wheel -m 0755 /usr/local/libexec /usr/local/etc /usr/local/etc/stafeto-sign.d

[ "$PRINT" = 1 ] || echo "make-signer: users $SIGN (id $SIGN_ID) and $BUILD (id $BUILD_ID), mirror $MIRROR_DIR/stafeto.git"
if [ "$PRINT" = 1 ]; then
    echo "# then, once the two scripts are installed (docs/release-local.md, step 2):"
    echo "sudo visudo -f /etc/sudoers.d/stafeto    # the two rules of tools/sign/sudoers.example, with the owner's user name"
fi
