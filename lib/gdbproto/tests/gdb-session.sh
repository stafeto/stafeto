#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

# A session of gdb against the simulated target of the example `fake`: attach,
# threads, registers, memory, a breakpoint, continue, steps and detach. The
# values gdb prints are compared with those of the target.
#
# Usage: gdb-session.sh [GDB] [PORT], from any directory of the repository,
# after `cargo build -p gdbproto --example fake`.

set -u

gdb=${1:-gdb-multiarch}
port=${2:-2331}
root=$(cd "$(dirname "$0")/../../.." && pwd)
work=$(mktemp -d)
server=
trap '[ -n "$server" ] && kill "$server" 2>/dev/null; rm -rf "$work"' EXIT

"${CARGO_TARGET_DIR:-$root/target}/debug/examples/fake" "$port" 2>"$work/packets" &
server=$!

# gdb tries the connection again while the server is not there yet.
cat >"$work/commands" <<EOF
set pagination off
set confirm off
set architecture aarch64
target remote 127.0.0.1:$port
info threads
printf "attach pc=%#lx x3=%#lx\n", \$pc, \$x3
set \$x3 = 0x55
maintenance flush register-cache
printf "written x3=%#lx\n", \$x3
printf "code=%#x %#x\n", *(unsigned int *)0x1000, *(unsigned int *)0x101c
set {unsigned long}0x8000 = 0x1122334455667788
printf "memory=%#lx\n", *(unsigned long *)0x8000
break *0x1008
continue
printf "stop pc=%#lx under=%#x\n", \$pc, *(unsigned int *)0x1008
stepi
printf "step pc=%#lx\n", \$pc
continue
printf "again pc=%#lx\n", \$pc
delete
stepi
printf "free pc=%#lx\n", \$pc
thread 2
printf "other x3=%#lx\n", \$x3
detach
EOF

timeout 60 "$gdb" -nx -batch -x "$work/commands" >"$work/said" 2>&1
status=$?
cat "$work/said"

failed=0
expect() {
    if ! grep -q -e "$1" "$work/said"; then
        echo "gdb-session: missing: $1" >&2
        failed=1
    fi
}
expect '^attach pc=0x1000 x3=0x3$'
expect '^written x3=0x55$'
expect '^code=0xd503201f 0x17fffff9$'
expect '^memory=0x1122334455667788$'
expect 'hit Breakpoint 1, 0x0000000000001008'
expect '^stop pc=0x1008 under=0xd503201f$'
expect '^step pc=0x100c$'
expect '^again pc=0x1008$'
expect '^free pc=0x100c$'
expect '^other x3=0x103$'
expect 'Inferior 1 .*detached'

[ "$status" -eq 0 ] || { echo "gdb-session: gdb ended with $status" >&2; failed=1; }
# The server ends with the session.
if [ "$failed" -eq 0 ]; then
    wait "$server" || { echo "gdb-session: the server failed" >&2; failed=1; }
    server=
fi
if [ "$failed" -ne 0 ]; then
    echo "--- the packets ---" >&2
    cat "$work/packets" >&2
fi
exit "$failed"
