#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
#
# Writes the recordings of the host tests of textscreen, in an Alpine container:
#   docker run --rm -v "$PWD:/script:ro" -v "$OUT:/out" alpine:3.22 sh /script/record.sh
# It runs BusyBox programs in a tmux pane of 60x15 and keeps the bytes they wrote and, at each
# checkpoint, the offset in those bytes, the cursor and the screen tmux shows.
set -e
apk add -q tmux >/dev/null
cd /tmp
export LANG=C.UTF-8
i=1
while [ $i -le 40 ]; do echo "line $i of the file, word$i"; i=$((i+1)); done > notes.txt

start() {
    name=$1
    cp notes.txt work.txt
    : > /out/$name.bin
    : > /out/$name.screens
    tmux -u -f /dev/null new-session -d -s s -x 60 -y 15 \
        "sleep 1; printf '\033[H\033[2J\$ $2\r\n'; TERM=xterm-256color $2; printf 'done\r\n'; sleep 60"
    tmux set -g status off
    tmux pipe-pane -t s -o "cat >> /out/$name.bin"
    sleep 2
}
check() {
    sleep 2
    echo "== $(wc -c < /out/$name.bin | tr -d ' ') $(tmux display -p -t s '#{cursor_y} #{cursor_x}')" >> /out/$name.screens
    tmux capture-pane -p -t s >> /out/$name.screens
}
keys() { tmux send-keys -t s "$@"; sleep 0.3; }
stop() { tmux kill-session -t s; }

start vi "busybox vi work.txt"
check
keys 5j; keys dd; keys o; keys -l "an inserted line"; keys Escape
check
keys G; keys -l "A and a tail"; keys Escape
check
keys -l ":1"; keys Enter; keys w; keys w; keys x
check
keys -l ":q!"; keys Enter
check
stop

start less "busybox less work.txt"
check
keys Space; keys Space
check
keys k; keys k; keys k
check
keys -l "/word37"; keys Enter
check
keys q
check
stop

start top "busybox top -d 1"
sleep 1
keys q
check
stop
