# Fuzzing the network service

The switch of netd checks frames that untrusted programs put in their rings, inside the trusted
base, and netd parses frames, DHCP messages and its own file. `fuzz/` holds the cargo-fuzz
targets for these entry points (stafeto/stafeto#762). They run on the host: no guest, no QEMU.

## Running

```
cd fuzz
cargo +nightly-2026-05-24 run --release --bin seeds     # rewrites fuzz/seeds/ (already committed)
for t in frames_rx switch_route switch_ring dhcp_stack netd_conf; do
  mkdir -p corpus/$t && cp seeds/$t/* corpus/$t/
done
nice -n 10 cargo +nightly-2026-05-24 fuzz run switch_route -- -max_total_time=600 -rss_limit_mb=4096
```

* `cargo install cargo-fuzz --locked` once. The sanitizer build needs a nightly. The
  `nightly-2026-05-24` toolchain builds the tree; `nightly-2026-08-21` (rustc 1.100) does not, because
  `zerocopy` 0.8.66 names the unstable `allocator_api` there.
* `fuzz/` is a workspace of its own (an empty `[workspace]` in its manifest), so `cargo build` of the
  system never sees it. The profile has overflow checks and debug assertions on, so an overflow or a
  `debug_assert!` in netd is a crash.
* `corpus/`, `artifacts/` and `target/` are ignored by git. `seeds/` is the committed seed corpus.
* A crash lands in `fuzz/artifacts/<target>/`. Minimise it with
  `cargo +nightly-2026-05-24 fuzz tmin <target> artifacts/<target>/crash-...`, then turn the minimised
  file into a unit test of the crate it crashed in (the bytes as a literal) before the fix.
* Replay of the seeds alone, as a smoke test: `cargo +nightly-2026-05-24 fuzz run <target> seeds/<target> -- -runs=0`.

## Targets and entry points

| Target | What it feeds | Entry points (file:line) |
|---|---|---|
| `switch_route` | A script of up to 64 frames over tables that keep their flows: as received from the wire, the stack or a consumer, as sent by a consumer (plain, loopback, headers of the segmentation offload), the clock for the park of SYNs | `switchlogic/route.rs`: `route` 230, `route_loop` 185, `deliver` 492, `check_tx` 522, `check_tso` 539, `check_tx_loop` 573, `unpark` 207; `frames.rs:target` 156. The target also asserts what a consumer may send: a frame that `check_tx` lets out has the service's MAC and address as its source, no IPv4 options, no multicast or broadcast destination |
| `switch_ring` | The ring object a consumer shares, written by the fuzzer: the whole object, words and cells poked between steps, deliveries into it. Each entry goes the way `switch.rs` takes it (`consumer_frame` 1689, `consumer_tso` 1570, `consumer_loop` 1808) | `switchlogic/ring.rs`: `ConsumerRing::poll` 160, `take_tx` 236, `deliver` 208, `tso_read`, `tso_done`; `switchlogic/tso.rs`: `Send::new`, `begin`, `chunk`; `switchlogic/sums.rs`; `virtio_net::tso::parse` |
| `frames_rx` | A buffer the device filled, as bytes | `frames.rs`: `classify` 64, `martian` 41, `arp_claims` 74, `route` 107, `target` 156, `answered` 206; `lines.rs`: `is_dhcp_client_frame` 52, `is_dhcp_server_frame` 73, `second_device_takes` 100; `virtio_net::frames` (header, sums, `rx_frame`, `packet`), `virtio_net::tso` (`parse`, `put_pseudo`, `header`), `virtio_net::cut` (`Plan::new`, `build` over `Frame2`). Callers: `switch.rs:1987`, `device.rs:204`, `device.rs:520-573` |
| `dhcp_stack` | Frames to the smoltcp interface of netd with a DHCP client, an ICMP, a UDP and a TCP socket; the DHCP and the IPv4, UDP and TCP parsers alone | `stack.rs`: `Stack::new` 235, `dhcp_event` 557, the polls 377-431 and 731; smoltcp's `DhcpPacket`, `DhcpRepr`, `Interface` (the patched copy in `third-party/smoltcp`) |
| `netd_conf` | Bytes of `/etc/netd.conf`, and the servers a lease gives to the text of `resolv.conf` | `config.rs`: `parse` 356, `parse_ipv4` 189; `resolv.rs`: `Text::new` 25, `pad` 72, `round` 91, `neighbours` 130 |

No extraction was needed: the checks of the switch live in `netd`'s library (`switchlogic`, `frames`,
`lines`), which builds for the host, and the ring object is a plain `Mem` over host memory.

Not covered, and why:

* DNS. netd has no DNS parser (the `socket-dns` feature of smoltcp is off). The name servers of a lease are
  four-byte options of DHCP that reach `resolv` (the target `netd_conf`); the answers of a server are
  read by the C library of a program.
* The ENA and virtio drivers (`ena_switch.rs`, `ena_service.rs`, `enawire.rs`, `device.rs`): the
  descriptors and completions come from a device, which is in the trusted base, and the code works on
  DMA memory and on ring registers. The frame bytes behind them reach the targets above
  (`classify`, `target`, `route`). A harness over the descriptors needs the host model of
  `lib/ena` (`features = ["model"]`) and is a separate task.
* The switch's use of the memory of a consumer through mappings of the kernel (`Mem` over
  a shared object) is the host memory here. A consumer that changes a word between two reads of the
  switch is modelled by the pokes of `switch_ring`, one at a time; a real concurrent change is
  covered by the single-read rules of `ring.rs` and by its host tests.

The inputs of `switch_route` and `switch_ring` pass through `common::shaped`, which sets the fields a
random frame rarely gets right (EtherType, version and length of IPv4, the service's addresses, the
ports of the groups) when bits of the input say so, so that the mutator still reaches every
refusal and every branch that follows them.

## Seed corpus

`fuzz/seeds/<target>/` (167 files, 0.7 MiB) comes from `fuzz/seeds.rs`: the frames of the probes of the
network (`lib/rawframe`: ARP request and reply, SYN, ACK, FIN and RST segments of a port the
tables hold and of a closed one, in and out), UDP datagrams to a group's port and to 53, an ICMP echo,
a frame of the segmentation offload of 3000 bytes of data, a loopback frame, DHCP discover, offer, ack and nak
(framed, and raw for the parser), the files of `netd.conf` the host tests use, and scripts that run
several of them in turn.

## First campaign (18 December 2026)

Host: Apple M-series Mac, 12 CPUs, `nice -n 10`, the five targets in parallel, 10 minutes each
(`-max_total_time=600`), seeds as the start, rustc `nightly-2026-05-24`.

| Target | Runs | exec/s | cov (edges) | ft | corpus | Crashes |
|---|---|---|---|---|---|---|
| `frames_rx` | 63 579 633 | 105 789 | 615 | 820 | 120 / 27 KiB | 0 |
| `dhcp_stack` | 46 942 015 | 78 106 | 1 047 | 2 820 | 483 / 313 KiB | 0 |
| `netd_conf` | 75 093 751 | 124 948 | 721 | 1 680 | 653 / 34 KiB | 0 |
| `switch_ring` | 14 220 528 | 23 661 | 605 | 3 013 | 552 / 211 KiB | 0 |
| `switch_route` | 9 694 241 | 16 130 | 905 | 3 658 | 548 / 454 KiB | 0 |

The first run of `switch_ring` and `switch_route` (13.4 million and 9.2 million runs, cov 600 and 878)
used the targets before `common::shaped` was added; the table shows the second run, which started from
the seeds again. No crash, no timeout, no out-of-memory in any of the 7 runs, and none of the asserts of
`check_sent` fired. The peak resident size of `netd_conf` (890 MiB) and `dhcp_stack` (467 MiB) grows with
the run and comes from the fuzzer's feature tables at 75 and 47 million runs; a short run does not reach it.

## The short run in the nightly job (proposal, not enabled)

The slot exists: `NIGHTLY_STRESS` in `xtask/src/ci.rs` takes entries of a name and the words after
`cargo xtask`, and the group `nightly-stress` runs them. An entry `("fuzz net", &["fuzz", "net", "--seconds", "120"])` needs
`cargo xtask fuzz net [--seconds N]`, which for each of the five targets copies `fuzz/seeds/<t>/` to a
scratch corpus and runs `cargo +<pinned nightly> fuzz run <t> -- -max_total_time=N`, and fails on a
non-empty `fuzz/artifacts/<t>/`. The job needs the pinned nightly with `rust-src` and `cargo-fuzz`
installed (`cargo install cargo-fuzz --locked`, about 1 minute on a runner, cached by version). Five
targets at 120 seconds are 10 minutes in sequence. The crash files go up as an artifact of the
job, so a failed night has the input.
