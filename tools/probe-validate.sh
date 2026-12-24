#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
#
# The input check of .github/workflows/probe.yml. The workflow hands its
# inputs over in the environment: PROBE_TOOL (xtask, test, clippy or kani;
# empty means xtask), PROBE_COMMAND (the words after `cargo <tool>`),
# PROBE_ENV (words NAME=value), PROBE_REPEAT (1 to 5) and PROBE_TIMEOUT
# (minutes, 1 to 60). The script exits 0 when all are fine and 1, with one
# line on stderr, at the first that is not. The words of test, clippy and
# kani go to cargo itself, so those that would make it run another program
# are refused. The tests are in tools/test_probe_validate.sh.

set -u

# Letters, digits, space and - _ . , = / : and nothing else. Bash anchors a
# regular expression to the whole string, so a newline is outside the set.
words='^[A-Za-z0-9 _.,=/:-]+$'

fail() {
    echo "probe: $1" >&2
    exit 1
}

tool=${PROBE_TOOL:-xtask}
command_line=${PROBE_COMMAND-}
env_line=${PROBE_ENV-}
repeat=${PROBE_REPEAT-}
timeout_minutes=${PROBE_TIMEOUT-}

[[ $command_line =~ $words ]] || fail "command is empty or has a character outside letters, digits, space and - _ . , = / :"
read -r -a command_words <<<"$command_line"
[ ${#command_words[@]} -gt 0 ] || fail "command has no word"

# A path that stays in the checkout: relative, with no `..` step.
in_tree() {
    [ -n "$1" ] && [[ $1 != /* ]] && [[ /$1/ != */../* ]]
}

case $tool in
xtask)
    # `cargo xtask` is `cargo run --package xtask --`: every word goes to xtask.
    [[ ${command_words[0]} =~ ^[a-z][a-z0-9-]*$ ]] || fail "the first word of command must be an xtask command name"
    ;;
test | clippy | kani)
    manifest=
    solver=
    for word in "${command_words[@]}"; do
        if [ -n "$manifest" ]; then
            in_tree "$word" || fail "--manifest-path must stay in the tree"
            manifest=
            continue
        fi
        if [ -n "$solver" ]; then
            [[ $word =~ ^[a-z0-9]+$ ]] || fail "--solver takes the name of a built-in solver"
            solver=
            continue
        fi
        case $word in
        +*) fail "a toolchain may not be chosen" ;;
        --manifest-path) manifest=1 ;;
        --manifest-path=*) in_tree "${word#*=}" || fail "--manifest-path must stay in the tree" ;;
        --conf* | --mani*) fail "word '$word' may not be given" ;;
        -Z*)
            # Kani's own features (stubbing and the like) are behind -Z.
            [ "$tool" = kani ] || fail "-Z may not be given" ;;
        -C* | --codegen*) fail "word '$word' sets options of the compiler" ;;
        --solver) solver=1 ;;
        --solver=*) [[ ${word#*=} =~ ^[a-z0-9]+$ ]] || fail "--solver takes the name of a built-in solver" ;;
        --cbmc-args* | --enable-unstable) fail "word '$word' may not be given" ;;
        esac
    done
    [ -z "$manifest$solver" ] || fail "an option at the end of command lacks its value"
    ;;
*)
    fail "tool must be xtask, test, clippy or kani"
    ;;
esac

if [ -n "$env_line" ]; then
    [[ $env_line =~ $words ]] || fail "env has a character outside letters, digits, space and - _ . , = / :"
    read -r -a env_words <<<"$env_line"
    for word in "${env_words[@]}"; do
        [[ $word =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] || fail "env word '$word' is not NAME=value"
        name=${word%%=*}
        case $name in
        PATH | HOME | SHELL | BASH_ENV | ENV | LD_* | DYLD_* | GITHUB_* | RUNNER_* | CARGO_HOME | RUSTUP_HOME | RUSTUP_TOOLCHAIN | RUSTC* | RUSTFLAGS)
            fail "env may not set $name" ;;
        # Cargo's settings that name a program to run or give it arguments.
        CARGO_TARGET_DIR | CARGO_BUILD_JOBS) ;;
        CARGO | CARGO_TARGET_* | CARGO_BUILD_* | CARGO_HOST_* | CARGO_ALIAS_* | CARGO_ENCODED_* | CARGO_REGISTR* | RUSTDOC*)
            fail "env may not set $name" ;;
        esac
    done
fi

[[ $repeat =~ ^[0-9]+$ ]] && [ "$repeat" -ge 1 ] && [ "$repeat" -le 5 ] || fail "repeat must be 1 to 5"
[[ $timeout_minutes =~ ^[0-9]+$ ]] && [ "$timeout_minutes" -ge 1 ] && [ "$timeout_minutes" -le 60 ] || fail "timeout must be 1 to 60 minutes"
exit 0
