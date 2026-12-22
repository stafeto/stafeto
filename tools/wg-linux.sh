#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

set -eu
case $(uname -m) in
    arm64|aarch64) arch=aarch64 ;;
    x86_64) arch=x86_64 ;;
    *) exit 2 ;;
esac
target=$arch-unknown-linux-musl
RUSTFLAGS="-C linker=rust-lld" cargo build --locked -p wg --example linux --target "$target"
image=$(docker build -q - <<'EOF'
FROM alpine:3.22
RUN apk add --no-cache wireguard-tools iproute2
EOF
)
for role in initiate respond; do
    docker run --rm -i --network none --cap-add NET_ADMIN --tmpfs /tmp \
        -v "$PWD/target/$target/debug/examples/linux:/peer:ro" "$image" sh -se "$role" <<'EOF'
umask 077
cd /tmp
wg genkey > linux
wg genkey > rust
wg genpsk > shared
ip link add wg0 type wireguard
ip address add 192.0.2.1/24 dev wg0
wg set wg0 private-key linux listen-port 51820 peer "$(wg pubkey < rust)" \
    preshared-key shared allowed-ips 192.0.2.2/32 endpoint 127.0.0.1:51821
ip link set wg0 up
inputs() {
    base64 -d < rust
    wg pubkey < linux | base64 -d
    base64 -d < shared
    head -c 32 /dev/urandom
}
if [ "$1" = respond ]; then
    inputs | /peer respond &
    peer=$!
    for i in $(seq 1 50); do [ ! -e ready ] || break; sleep 0.1; done
    ping -c 1 -W 5 192.0.2.2 >/dev/null
    wait "$peer"
else
    inputs | /peer initiate
fi
wg show wg0 latest-handshakes | awk '$2 > 0 { ok=1 } END { exit !ok }'
EOF
done
