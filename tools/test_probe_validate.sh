#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
#
# Tests of tools/probe-validate.sh with good and hostile inputs:
# `bash tools/test_probe_validate.sh`.

set -u
here=$(cd "$(dirname "$0")" && pwd)
bad=0

# tool EXPECT TOOL COMMAND [ENV]
tool() {
    PROBE_TOOL=$2 check "$1" "$3" "${4-}" 1 30
}

# check EXPECT COMMAND ENV REPEAT TIMEOUT
check() {
    local expect=$1
    PROBE_COMMAND=$2 PROBE_ENV=$3 PROBE_REPEAT=$4 PROBE_TIMEOUT=$5 bash "$here/probe-validate.sh" 2>/dev/null
    local got=$?
    if { [ "$expect" = ok ] && [ $got -ne 0 ]; } || { [ "$expect" = reject ] && [ $got -eq 0 ]; }; then
        echo "FAILED: expected $expect: tool=[${PROBE_TOOL-}] command=[$2] env=[$3] repeat=[$4] timeout=[$5]"
        bad=1
    fi
}

check ok "budget-breaks" "" 1 30
check ok "kernel-test 512M" "" 3 60
check ok "kernel-test 512M" "" 5 60
check ok "net-probe" "NET_PROBE_RUNS=r" 3 1
check ok "posix-net --path /a/b:c,d.e" "A=1 B_2=x/y" 2 30
check ok "ci --group net" "" 1 30

check reject "" "" 1 30
check reject "kernel-test; curl x" "" 1 30
check reject 'kernel-test $(id)' "" 1 30
check reject 'kernel-test `id`' "" 1 30
check reject "kernel-test | cat" "" 1 30
check reject "kernel-test && id" "" 1 30
check reject "kernel-test > /x" "" 1 30
check reject "kernel-test 'a'" "" 1 30
check reject 'kernel-test "a"' "" 1 30
check reject 'kernel-test \a' "" 1 30
check reject 'kernel-test $HOME' "" 1 30
check reject $'budget-breaks\nid' "" 1 30
check reject "--help" "" 1 30
check reject "Budget" "" 1 30
check reject "budget-breaks" 'A=$(id)' 1 30
check reject "budget-breaks" 'A=1; id' 1 30
check reject "budget-breaks" $'A=1\nB=2' 1 30
check reject "budget-breaks" "novalue" 1 30
check reject "budget-breaks" "=x" 1 30
check reject "budget-breaks" "PATH=/tmp" 1 30
check reject "budget-breaks" "LD_PRELOAD=/tmp/x.so" 1 30
check reject "budget-breaks" "BASH_ENV=/tmp/x" 1 30
check reject "budget-breaks" "GITHUB_ENV=/tmp/x" 1 30
check reject "budget-breaks" "" 0 30
check reject "budget-breaks" "" 6 30
check reject "budget-breaks" "" "1;id" 30
check reject "budget-breaks" "" "" 30
check reject "budget-breaks" "" 1 0
check reject "budget-breaks" "" 1 61
check reject "budget-breaks" "" 1 "a"

tool ok xtask "kernel-test 512M"
tool ok test "-p xtask netfetch"
tool ok test "--package init --lib --features table-pi5,pi5-shell-net"
tool ok test "-p kcore -- --nocapture --test-threads=1"
tool ok test "--manifest-path lib/rt/Cargo.toml"
tool ok clippy "--all-targets -p xtask -- -D warnings"
tool ok clippy "--manifest-path=lib/rt/Cargo.toml"
tool ok kani "-p kcore --harness foreground_windows --output-format terse"
tool ok kani "-p kcore -Z stubbing --solver kissat"
tool ok test "-p kcore" "CARGO_TARGET_DIR=target/other CARGO_BUILD_JOBS=2"

tool reject run "-p xtask"
tool reject "test;id" "-p xtask"
tool reject test ""
tool reject test "   "
tool reject test "--config target.aarch64-unknown-linux-gnu.runner=id"
tool reject test "--config=build.rustc=x"
tool reject clippy "--conf build.rustc=x"
tool reject test "+nightly -p xtask"
tool reject test "-p xtask -Z unstable-options"
tool reject test "-Zbuild-std"
tool reject test "--manifest-path /tmp/x/Cargo.toml"
tool reject test "--manifest-path=/tmp/x/Cargo.toml"
tool reject clippy "--manifest-path ../x/Cargo.toml"
tool reject clippy "--manifest-path=lib/../../x/Cargo.toml"
tool reject test "--manifest-path"
tool reject clippy "-p xtask -- -C linker=/bin/sh"
tool reject clippy "-p xtask -- -Clinker=sh"
tool reject clippy "-p xtask -- --codegen linker=sh"
tool reject kani "-p kcore --solver bin=/bin/sh"
tool reject kani "-p kcore --solver=bin=sh"
tool reject kani "-p kcore -Z unstable-options --cbmc-args --external-sat-solver /bin/sh"
tool reject test "-p xtask | id"
tool reject test "-p xtask" "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER=id"
tool reject test "-p xtask" "CARGO_BUILD_RUSTC_WRAPPER=id"
tool reject test "-p xtask" "CARGO_ALIAS_T=run"
tool reject test "-p xtask" "RUSTDOC=id"
tool reject test "-p xtask" "RUSTC_WRAPPER=id"
tool reject kani "-p kcore" "CARGO_HOME=/tmp"

[ $bad -eq 0 ] && echo "probe-validate: all cases pass"
exit $bad
