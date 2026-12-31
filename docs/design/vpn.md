# WireGuard peer protocol (#886)

The guide of the image and its threat note are in [docs/vpn.md](../vpn.md).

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

## W2: native responder probe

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
  the greatest accepted value per peer without a local epoch. W2 allows
  only peer-initiated handshakes until a trusted boot anchor with explicit
  validity is available. With such an anchor, advance by monotonic elapsed
  time, encode the WireGuard timestamp and refuse rollback. Never treat the
  fixed fallback as evidence of synchronization.
* `services/netd/src/consumers.rs` requires a process identity on `PORT_HOLD`,
  including high ports. The POSIX fast helper in `lib/posix-abi/src/net.rs`
  requests TCP. A POSIX application also has a level ceiling of 31, and
  init passes its budgets through adoption only with `trace`. Init marks the
  native VPN record's session with its restart generation. This permits one
  exclusive UDP 51820 hold. Closing the session releases it through the
  switch's ordinary departure path. After seeing a newer generation the
  stack rejects requests on the older label.
* The session that carries this mark may use three methods of the network protocol:
  `ATTACH`, `PORT_HOLD` and `JOIN` (`TUNNEL_METHODS` in `services/netd/src/books.rs`). Every
  other method, a method added later and a number that names no method are answered
  `NOT_ALLOWED`. The right comes from init's table when the session is made and the client
  cannot widen it. A host test walks `Method::ALL` against the list, and the probe `net-wgd`
  runs the same walk from the session of `wgd`, with a socket and a connect to
  169.254.169.254 among the requests.

### Boot data operation: wire format and authority (task 4)

1. Method `BOOT_DATA` (44) of the network protocol. The request is the header, a deadline (u64, nanoseconds of the monotonic clock) and one Memory handle of 4 pages with MAP_WRITE and TRANSFER, which init makes and charges to itself. Address, port, paths, methods and header names are constants of `services/netd/src/imds.rs`; the caller chooses none of them and gets no socket.
2. The call never waits. The first call (the deadline and the object) starts the exchange and is answered IN_PROGRESS. Every later call is a poll (the deadline alone, the same one): IN_PROGRESS, or the final answer once, after which netd drops the object and its buffers and the latch stays closed. netd refuses a deadline that is past, too far ahead or not the exchange's own (`INVALID`), checks the size and the rights of the object before it maps it (`BAD_OBJECT`), writes only the body, and unmaps the object on every path. The final answer is status 0 and the length (u32), or NO_DATA (404), DENIED (401 or 403), BAD_DATA (framing, a body over 16 384 bytes, a bad token), TIMEOUT (the deadline came). `MESSAGE_MAX` (1024) is why the body goes through the object. Exactly 16 384 bytes fit, one more is BAD_DATA.
3. The deadline is absolute, set by init once, 60 s after the first registration of netd, and passed again unchanged after a restart of netd. netd makes the whole exchange in bounded steps of its main loop (a segment in, a timer): the token request (PUT), then the data request (GET) with the token, tries of 5 s with a pause of 250 ms.
4. Authority: the right lies in a session of its own kind, whose label carries `BOOT_DATA_MARK` (`proto_init`, top nibble 6; the tunnel mark is 5). Init opens that session for this call alone, to nobody else and to no record of its table, and closes it after the answer or the deadline. netd accepts BOOT_DATA on that kind alone and that kind for BOOT_DATA alone; any other session, wgd's included, gets NOT_ALLOWED. The latch (`imds::Gate`) allows one call with success for each life of netd and closes at the answer or the deadline; a closed latch answers NOT_ALLOWED and sends nothing to the metadata service. Only a netd built with the feature `boot-peers` (the VPN image) has the method.
5. init: its main thread arms a timer of 100 ms and gives the worker one poll job at a time (`Work::BootData`, `init::bootdata::Schedule`: at most one job in the queue, at most 601 jobs in the window plus one for each life of netd, none after the end). The worker thread makes the call, which returns at once, so loads and restarts of every other record go on while the metadata service is silent. A new life of netd gets a new session and a fresh object, with the same deadline. After the final answer or at the deadline init closes the session and wipes and drops the object. The worker parses the body with `vpn_userdata::parse` at once, keeps the parsed set only, and writes it in the canonical text into the retained snapshot page: the data and the length first, the state word (pending, then ready or failed, once) last with Release order. `wgd` reads the state with Acquire order before it attaches to anything, waits on its timer while it is pending, stays idle when it is failed, and reads the same page when it restarts, so it has the same peers.
6. With no valid data (404, 401, a parse error, the deadline) init prints one line a person can act on, `vpn: user data line N: ...` or `vpn: no user data: add one line "peer <public key> 10.8.0.2" and start the instance again`, marks the snapshot failed, and `wgd` stays idle, so nothing answers a packet.
7. Probe: the fake metadata service of `net_ec2_key` (guestfwd to a command on the host) (`cargo xtask vpn-boot-data`) with the cases slow start, 404, 401, 16 384 bytes and 16 385, a connection cut in the middle, a restart of netd inside the window, a silent service for the whole window with the entropy service killed and restarted meanwhile, a deadline too far ahead, a wrong object size and a second call after success; its log counts every request, which stays at the same number after the answer and after the deadline. The break `break-boot-data-after-window` keeps the latch open and the probe fails on that count.
8. Generation 2 of wgd reads the same snapshot and so has the same peers, and the same server key: see the next section.

### The server key of a boot (task 6, init half)

1. Init reads the identity page of the kernel (`abi::INIT_IDENTITY`) first and once, before it loads any service (`worker::identity_start`, the decisions in `init::identity`). It reads the state word first. In the state READY it copies the 32 bytes, stores TAKEN with Release order, runs a full barrier, and wipes the key bytes of the page and only those: a late reader of the page sees READY over the whole key or TAKEN, never READY over a key that is partly gone (host test `a_late_reader_never_sees_ready_over_a_wiped_key`, with the break `break-identity-order`). It then unmaps and closes the page. The work is one map, 32 bytes and one unmap.
2. In an image with the VPN service the key goes to a page of its own, the key page (`proto_init::KeyPage`), an object that init makes and keeps for the whole boot, because a restarted `wgd` needs the same key. It is separate from the public snapshot. Its state word says what `wgd` does: `KEY_READY` (the key of the TPM), `KEY_DRAW` (the first instance of the boot draws a key from the entropy service, stores it, and stores `KEY_READY` last), `KEY_NONE` (no key, no tunnel). An instance that ends in the middle of the draw leaves `KEY_DRAW`, and the next one draws again. Every other image wipes the key as `identity_start` returns.
3. Init decides when the user data are known (`init::identity::decide`), before it stores the state ready of the snapshot, so `wgd` never sees an undecided page:

| Identity page | no `identity boot` | `identity boot` |
|---|---|---|
| READY | the key of the TPM | a key for this boot (the key of the TPM is wiped) |
| NONE (no TPM) | a key for this boot, the line says no TPM | a key for this boot |
| FAILED, TAKEN or an unknown state | no key, no tunnel, the line names the reason and the way out | a key for this boot, the line names the reason |

4. The lines are `vpn: the server key comes from the TPM of this instance`, `vpn: this server key lasts until the next boot: no TPM on this instance`, `... identity boot is set in the user data`, `... identity boot is set and the TPM gave no identity (reason)` and `vpn: no tunnel: the TPM gave no identity (reason); stop and start the instance once, and only if the TPM fails again add the line "identity boot" to the user data` (the line gives a new key at every boot, which every client must take). No line holds a byte of a key; the types that hold one have no `Debug`; init and `wgd` wipe the copies they no longer need with volatile stores; a key of zeros is refused by init, by the key page and by the tunnel.
5. `wgd` maps the key page, reads the state with Acquire order after the snapshot is ready, copies the key into memory that is wiped when it goes, and unmaps the page. Generation 2 has the same key as generation 1 (`cargo xtask net-wgd`), and so has the second boot of one TPM state (`cargo xtask efi-identity`). `cargo xtask efi-identity break-key` and `cargo xtask net-wgd break-key` boot an init that gives every instance a fresh key; both probes must see the key change.

### Ownership and admission

The binary probe image supplies `wgd.conf` outside the RAM file tree. Init copies
1 to 4092 bytes into a fresh page with a little-endian length prefix.
`wgd` receives MAP_READ and TRANSFER, verifies that write access fails,
validates the snapshot against the attached interface before joining the
port, then unmaps and closes it. It cannot connect to `ramfs`. The boot
image still contains the original bytes. Services holding the complete
image remain inside the trust boundary for key provisioning.

The `vpn-public` init build and `boot-peers` responder read the user data format of
`lib/vpn-userdata`: one line `peer <base64 key> <address>` for each peer (up to 8),
an optional `identity boot` and an optional `vpc <network>/<bits>`, with `#` comments
and blank lines in any order. The reader keeps the whole data or refuses it with the
number of the first wrong line and a text that holds no key and no address; a
private key or a preshared key has its own message. The peers cannot reach the
network of the lease; a `vpc` line closes one more network beside it. A peer line
with the address the server has in its subnet starts no tunnel: `wgd` prints one
`vpn:` line and stays idle. The restart probe supplies public configuration in the boot image.
Init retains four pages until reboot, closes the original writable handle
and maps a read-only view into each new instance. The four-byte length
travels in the service startup arguments, leaving all 16 KiB for data.
Both init and the responder require the kernel to deny write access.
The responder unmaps the snapshot after parsing it. Every instance of a boot
has the same private key (the section on the server key of a boot) and prints
the generation and public key at startup and every hour. The key changes at a
reboot only when the boot has no TPM key (no TPM, or `identity boot`). No
client READY message is required.

`cargo xtask wgd-probe restart` runs the public configuration path on an
isolated link. A probe-only build kills the first instance five seconds
after a handshake response. The host checks init's kill report, a single
snapshot, successive generations and one key. A Linux peer configured
with each announced key must receive UDP, TCP and ICMP replies. This test
uses a local public file and makes no metadata requests.

The binary file starts with `WGD1`, a 32-byte private key, four IPv4 network
bytes, a prefix length and a big-endian inner MTU (576 to 1420). Append
one to eight records in increasing byte order of public key: 32 bytes of
peer key, four of unique inner IPv4 and 32 of PSK (all zero to omit).
The probe uses public test fixtures. Never deploy its image.

Use a bounded table with exact inner IPv4 addresses. Give
each peer pending, active and previous session slots, each with an independent
local receiver index. Allocate collision-checked indices from seeded entropy.
An initiation has no receiver index. Authenticate MAC1, enforce the global
CPU and per-source limits and challenge with cookies under load before
doing expensive work. Decrypt the static identity once for peer lookup,
then finish the authenticated exchange against the selected peer. Do not
try a full handshake per configured peer. Dispatch subsequent packets by
receiver index, requiring authentication before changing any endpoint.
Promote a responder's pending slot only on authenticated transport. Retire
the old previous slot on promotion and expire each slot by its own age.

### Forwarding

Attach and join the UDP group. Validate each ring entry and copy the frame
to private storage. Reject fragments, IP options, bad lengths and invalid
checksums. Accept only inner IPv4 TCP, UDP and ICMP echo requests with
the peer's exact source.
Deny link-local (including metadata), the two closed networks, our own
addresses, loopback, multicast, broadcast and unspecified destinations
before allocating a translation. The switch independently refuses IPv4
link-local traffic to 169.254.0.0/16 from all external consumers. Its
EtherType allowlist excludes IPv6, including fd00:ec2::254. This policy
applies to the copied wire header before TCP state changes, including
segmentation and header-only checks. The trusted internal stack retains
its own routing path.

Use the assigned 512-port block from ATTACH. Keep the peer, protocol, inner
source port, remote address and remote port in each slot. Only an outbound
initial SYN can create a TCP mapping. Reverse lookup requires the exact
remote tuple and protocol. Decrement TTL, cap TCP MSS on SYN in both
directions at 1,380 bytes for the 1,420-byte inner MTU, and update IPv4
and transport checksums. Respect the switch's own TCP flow checks and block
quarantine. Bound idle UDP, opening TCP, established TCP and closing TCP
lifetimes separately. Reclaim expired slots with bounded work per pass;
drop new flows when full. The UDP idle limit is 60 seconds. TCP uses 30
seconds for opening, 7200 after SYN-ACK and 120 from the first FIN or RST.
These are translation lifetimes. The endpoints enforce TCP sequence space.
The switch admits unicast ICMP echo requests with code zero and an
identifier in the sender's own exclusive block. An echo reply with code
zero and no IP options goes to the live block owner. Requests to the
machine and replies outside consumer blocks still go to the stack.
`netd` uses identifier 0x5354, below the first block at 49152.

The standalone `wgd::nat::Nat` interface takes IPv4 packets starting at
the IP header. `block` checks the assigned block and prefix. `send` takes
the authenticated peer index, its assigned address and monotonic seconds.
`reply` uses the same stable address table for the life of the block.
The caller discards rejected packets. Echo requests use the block port
as a translated identifier with a 30-second idle lifetime. Echo replies
must match the remote IP and identifier. The consumer verifies the
checksum and mapping lifetime. The switch allocates no ICMP flow state.

`cargo +nightly fuzz run wgd_nat -- -runs=100000 -max_len=1501` exercises
raw parsing and checksum-corrected mutations, including reverse translation.
For the 2026-08-21 nightly, set `RUSTFLAGS='--cfg no_zerocopy_allocator_api_1_100_0'`
to use zerocopy's compatible allocation path. The host tests sweep all
echo identifiers, every port of the top block and every block base.

### Scheduling and verification

| Role | Level | CPU | Budget / period | Exhausted level |
| --- | ---: | --- | --- | ---: |
| wgd-data | 44 | CPU 0 | 220 us / 1 ms | 1 |
| wgd-shake | 36 | CPU 0 | 5.5 ms / 50 ms | 1 |
| wgd-main | 33 | CPU 0 | startup | n/a |

The image runs on one CPU: the network service and the tunnel service have their budgets on CPU 0
(`docs/levels.md`). One ring owner serves both roles and switches budget and priority only for an
initiation that is admitted to answer. It samples the monotonic counter on the `ClockNow`
scale once per pass.

The idle loop of the data thread wakes about 1000 times a second (the wait of 1 ms on its channel), reads the clock, sends an ARP request every 5 s and ticks the peers every 100 ms. `cargo xtask wgd-idle` runs it for 120 s of guest time under -icount with no traffic: 116 953 passes, no overrun of the data budget, the longest pass 217 us of guest time in the first 10 s and at most 131 us after it at 16 ns an instruction (preemption by the network service included) against the 220 us of the budget, which are 13 750 instructions under -icount and about 660 000 on a core of three instructions in a nanosecond. The line the probe writes every 10 s costs more than the budget, so the probe leaves out the overruns that come while it writes. Its break (`break-idle-scan`, a scan of 400 us in the tick) runs the budget out once for each tick. Idle instances on EC2 did report overruns of the earlier budget of 300 us, 5 to 7 in about ten minutes. The count of instructions does not explain them. Time that passes on the counter while the vCPU does not run is the suspected cause and is not proven: -icount shows no cost of caches, of translation or of the devices of EC2, and the idle probe has not run there. After an overrun the thread runs at level 1 until the replenishment, at most `2 (T - C)` = 1.56 ms after the end of the stretch whatever its length (the excess over `2 C` is charged in one step, `kcore/src/budget.rs` `check`).

Admission (`services/wgd/src/admit.rs`) follows the order WireGuard intends. Length, type and
MAC1 come first, at the level and in the budget of the data path, before any counter, bucket or
credit is touched. A frame is charged to its IPv4 address only after its MAC2 has verified, and
only such a frame writes the table of sources (256 entries, 64 salted sets of four). A frame
with a right MAC1 and no right MAC2 passes while the service is quiet; while the service is
loaded, and for a second after the last sign of load, it gets a cookie reply and nothing more.
The work is paid from separate credits that refill at fixed shares of the CPU: cookie replies,
heavy passes, the first heavy pass of an address that has been quiet (also the cookies of the
last authenticated address of each configured peer), and the completion of a handshake whose
peer is identified, which no other step draws on. A test computes that the pools together fit
the shake budget on a core as fast as the one the budget is sized for (`docs/levels.md`).
That core speed, at least three instructions in a nanosecond, is an assumption to be measured
on the target core before the image is published.
Per peer, a handshake is refused before the second part of the curve work if its timestamp
is not newer or the last one was accepted less than 20 ms ago. A frame that Ethernet padding
makes longer than an initiation is an initiation, and never reaches the data path. `cargo
xtask rta` models the two roles as separate demands. It gives no packet latency guarantee.

`cargo test -p wgd` exercises the state machines. `cargo xtask wgd-probe`
requires QEMU, Python 3 and Docker with Linux WireGuard and NET_ADMIN.
The Linux interface runs in a container with external networking disabled.
The host relays encrypted datagrams over a loopback Ethernet fixture,
answers ARP and emulates a UDP, TCP and ICMP echo destination. It checks
outgoing checksums and the SYN MSS. Linux must receive reversed random
bytes over UDP and TCP plus the original ICMP identifier, sequence and
payload. This checks one worker and one peer at light load. It gives
no sustained throughput, scheduling isolation or production key custody
evidence.

`cargo xtask net-wgd` runs the same public configuration path in the group `net` of ci with a
user-space peer, `lib/wg/examples/peer.rs`, which needs no root, no Docker and no network device.
It checks the handshake and the exchange of a UDP datagram and an ICMP echo through the tunnel,
the kill of generation 1, generation 2 with the same key and the same exchange again, one retained
snapshot, and that `wgd` saw the kernel refuse a write to the snapshot in each generation. The peer
is lib/wg itself, so the probe has the same author as the responder. `WGD_PEER=<program>` names
another peer that reads the hex of each datagram of `wgd` from standard input, one per line, takes
the service's public key in hex as its first argument and prints its own datagrams in the same
way, then `ok`. A peer built on boringtun 0.7.1 (BSD-3-Clause, user space) passed the probe this
way. `cargo xtask net-wgd break` boots an image whose snapshot handle may be written, and the
probe must stop on `wgd: stopped at writable snapshot`.

`cargo xtask wgd-flood --phases g:u:r:ms,... [--echo N] [--sources N] [--shift S]` floods `wgd` with handshake initiations under -icount on one CPU and keeps one honest peer beside the flood. The kinds are `g` (garbage of the right length), `u` (a right MAC1 from an unknown static key) and `r` (replays of the honest peer's first initiation). The rates are per second of guest time: the guest sends a marker datagram every millisecond of its clock and `lib/wg/examples/flood.rs` paces its datagrams by those markers. The honest peer sends UDP echo at a fixed rate and tries one new handshake in the middle of each phase. The guest prints once a second the guest time spent on the frames of each kind and outcome, the frames waiting in the ring and the age of the honest echo when it is processed. The probe image has the table of the VPN image on QEMU, so its budgets are the ones that ship. Shares and waits on several CPUs under -icount are not valid, and the command runs one CPU only.

The ring `wgd` sends through holds 256 frames. Short bursts of frames overflowed a ring of 64 and were dropped uncounted. `wgd` now counts the frames the full ring refuses and the highest fill, and says both on the console at most once a minute when they changed; the network service says in the same way how often a ring of receiving was full and how often a frame waited in a ring of sending for the next period or for the queue of sending. `cargo xtask wgd-burst` sends 48 echoes of 1 420 bytes back to back, 3 000 in each second of the guest's clock, for 8 s under -icount on one CPU, and fails when the ring refuses more than 3 % of its frames. A ring of 256 refused from 0.00 to 0.69 % in 14 runs of ci, 1.06 % in one run on a host that paused and 1.17 % on a loaded Mac, a ring of 64 from 15 to 19 %, and the loop before its repair from 10.3 to 22.8 %. `cargo xtask wgd-burst break` gives the ring 64 places (`break-wgd-tx-ring-64`) and the run must fail.

