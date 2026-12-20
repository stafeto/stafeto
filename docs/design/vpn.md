# WireGuard peer protocol (#886)

## W1: one configured peer

`lib/wg` implements the [WireGuard protocol](https://www.wireguard.com/protocol/)
for a future tunnel service. The library has no sockets, clock, heap, kernel
changes or logging. A caller gives it packet buffers, time and a fallible
cryptographic random source. We chose a small protocol implementation over
RustCrypto and dalek because their portable builds run on `aarch64-unknown-none`
without an allocator. This is new protocol code. It has no independent audit
and inherits no audit of a different implementation.

`Peer` holds one local private key, the expected remote public key, an explicit
32-byte PSK (zero for the WireGuard mode without a PSK), the latest accepted
timestamp and one outbound exchange. Noise IKpsk2 uses `x25519-dalek`, rejects
all-zero shared secrets, mixes the transcript with BLAKE2s and derives keys
with HMAC-BLAKE2s. `chacha20poly1305` authenticates each encrypted field and
transport packet. Keyed BLAKE2s MACs are 16 bytes. `subtle` compares them in
constant time. `Zeroizing` erases owned secret arrays on drop. This gives no
guarantee about transient register or stack copies.

1. Require a seeded entropy service. Stop on failure. Generate fresh ephemeral
   secrets on every attempt. Assign a unique live receiver index and supply
   strictly increasing TAI64N timestamps. Keep monotonic time separate.
2. Inspect the wire type and length with `parse`. Before expensive work,
   call `Cookies::check` with the local public key and network-order source
   address and port. Drop invalid MAC1 silently. Under load send the returned
   XChaCha20-Poly1305 challenge and stop processing that packet. Rotate the
   cookie secret after 120 seconds. Cache a received cookie for 115 seconds.
   Apply per-source limits and the handshake CPU budget at the service boundary.
3. `initiate` and `finish` establish the initiator's session. `respond` checks
   the remote static key and timestamp. Keep its session pending until `open`
   authenticates the first data packet or empty keepalive. Retain an older
   established session during a rekey. Only authenticated traffic may change
   the endpoint. The single-peer API assumes the peer is already selected;
   W2 needs a bounded lookup after decrypting the initiator's static key.
4. One owner serializes `seal` and `open` for each session. Each send consumes
   a fresh counter. The receive bitmap spans 128 words; 8,128 counters behind
   the high-water mark remain admissible. Only authenticated packets advance
   it. `open` returns padded bytes. Validate the inner IP length and allowed
   source, then trim padding. Discard the entire buffer on error.
5. Poll `Session::action` and `Peer::expire` in monotonic seconds. Send an
   empty reply after 10 seconds of silence, start a handshake after 15 seconds
   without an answer, rekey at the message threshold or on initiator traffic
   at 120 seconds on send or 165 seconds on receive (180 minus 10 minus 5),
   and drop expired keys at 180 seconds. Drive one `Retry`
   per peer in milliseconds, starting immediately, retrying after 5 seconds
   plus 0 to 333 ms of random jitter and giving up after 90 seconds. Drop
   queued traffic on give-up. Limits follow Linux
   [messages.h](https://github.com/torvalds/linux/blob/master/drivers/net/wireguard/messages.h).

This stage has no forwarding authority. Before deployment, W2 must enforce
IPv4 policy, MTU 1420 and denial of link-local, VPC, local and multicast
destinations. The switch also needs its own metadata-service restriction.
Keep private keys in RAM. Emit no client addresses, peer keys or endpoints.
External network and operator logs lie outside this boundary.

## Checks

- Run `cargo fetch --locked` on a fresh host before the xtask suite. Its
  offline `cargo tree --target all` also needs target-specific dependencies.
- `cargo test -p wg` includes RFC 7748 and RFC 7693 vectors and the three
  [wireguard-go KDF cases](https://github.com/WireGuard/wireguard-go/blob/master/device/kdf_test.go).
  Tests reject a noncontributory ephemeral with valid MAC1, a cookie bound
  to another initiation, a different static identity and a wrong data index.
  Public keys and both directional MAC1 keys are cached at peer creation.
- `cargo build --release -p wg --target aarch64-unknown-none` checks the target.
- `cargo +nightly fuzz run wg_messages -- -runs=20000` exercises the decoder.
- `sh tools/wg-linux.sh` uses Docker with a Linux kernel supporting WireGuard,
  a matching Rust Linux musl target and `rust-lld`. The image build downloads
  the tools. Each exchange runs in a fresh network namespace with no external
  network, `NET_ADMIN` and temporary keys in tmpfs. Linux initiates one
  handshake and responds to another. Both carry an ICMP request and response
  with a fresh nonzero PSK. This covers interoperability on loopback. It
  leaves roaming, sustained load and service integration for later stages.

## Requirements for W2 from the protocol review

Limit accepted initiations per peer to one every 20 ms, including during
roaming. Preserve the active session until its replacement is confirmed:
the latest timestamp in RAM is lost on a diskless reboot. Make the inner MTU
configurable. Add fixed-key fuzz targets exercising `respond`, `finish`,
`open` and `accept_cookie` beyond the current wire parser.

## W2: proposed service boundary

Keep the tunnel outside `netd`. Only the switch owns the network device and
its DMA mappings. Give `wgd` a private switch ring, a notification channel,
the entropy service and a short-lived configuration input. No disk, layer
management, general process control or device handles. Start with one worker
and a dedicated probe image. Issue a new generation on restart. Stop on a
broken ring, release the whole session and let init restart the service.

### Two integration decisions

* `ClockNow` in `kernel/src/syscall/time.rs` returns counter nanoseconds.
  Use that scale for ages, buckets and translation deadlines. There is no
  TAI64N epoch in that result. The separate `clock` service accepts a hardware
  or boot anchor, can fall back to 2026-01-01 and supports calendar changes.
  A responder can authenticate the initiator's encrypted timestamp and keep
  the greatest accepted value per peer without a local epoch. Proposal: allow
  only peer-initiated handshakes until a trusted boot anchor with explicit
  validity is available. With such an anchor, advance by monotonic elapsed
  time, encode the WireGuard timestamp and refuse rollback. Never treat the
  fixed fallback as evidence of synchronization.
* `services/netd/src/consumers.rs` requires a process identity on `PORT_HOLD`,
  including high ports. The POSIX fast helper in `lib/posix-abi/src/net.rs`
  requests TCP. A POSIX application also has a level ceiling of 31, and
  init passes its budgets through adoption only with `trace`. Proposal: keep
  a native service at the planned levels. Have init supply a dedicated
  capability for one UDP 51820 hold, scoped to the configured service and
  revoked on restart. Keep ordinary identity checks for every other session.
  This needs approval of the authority and lifetime before implementation.

### Ownership and admission

Read the RAM configuration once, validate the complete file before attach,
reject duplicate peer keys, addresses, malformed prefixes and excess records,
then close it. Use a bounded table with exact inner IPv4 addresses. Give
each peer pending, active and previous session slots, each with an independent
local receiver index. Allocate collision-checked indices from seeded entropy.
An initiation has no receiver index. Authenticate MAC1, enforce the global
CPU and per-source token limits and challenge with cookies under load before
doing expensive work. Decrypt the static identity once for peer lookup,
then finish the authenticated exchange against the selected peer. Do not
try a full handshake per configured peer. Dispatch subsequent packets by
receiver index, requiring authentication before changing any endpoint.
Promote a responder's pending slot only on authenticated transport. Retire
the old previous slot on promotion and expire each slot by its own age.

### Forwarding

Attach and join the UDP group. Validate each ring entry and copy the frame
to private storage. Reject fragments, IP options, bad lengths and invalid
checksums. Accept only inner IPv4 TCP and UDP, with the peer's exact source.
Deny link-local (including metadata), the configured VPC prefix, our own
addresses, loopback, multicast, broadcast and unspecified destinations
before allocating a translation. W3 requires a separate switch-level
metadata restriction even if the tunnel service fails.

Use the assigned 512-port block from ATTACH. Keep the peer, protocol, inner
source port, remote address and remote port in each slot. Only an outbound
initial SYN can create a TCP mapping. Reverse lookup requires the exact
remote tuple and protocol. Decrement TTL, cap TCP MSS on SYN in both
directions at 1,380 bytes for the 1,420-byte inner MTU, and update IPv4
and transport checksums. Respect the switch's own TCP flow checks and block
quarantine. Bound idle UDP, opening TCP, established TCP and closing TCP
lifetimes separately. Reclaim expired slots with bounded work per pass;
drop new flows when full. An integration probe should use a controlled UDP
echo and TCP transfer. The switch routes ICMP echo to its own stack.

### Scheduling proposal

| Role | Level | CPU | Budget / period | Exhausted level |
| --- | ---: | --- | --- | ---: |
| wgd-data | 44 | worker CPU | 300 us / 1 ms | 1 |
| wgd-shake | 36 | CPU 1 | 1 ms / 10 ms | 1 |
| wgd-main | 33 | any | startup and timer dispatch only | n/a |

Keep synchronous service calls off the ring path. The two budgeted roles
need distinct rows and contracts for the VPN image in `xtask/src/rta.rs`.
Include the switch and stack on their actual CPUs. A budget caps charged
execution; it supplies no measured completion time. Check admission and
response times on the actual init table before enabling this image.
