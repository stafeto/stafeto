# Fuzzing the network service

The switch of netd checks frames that untrusted programs put in their rings, inside the trusted
base, and netd parses frames, DHCP messages and its own file. `fuzz/` holds the cargo-fuzz
targets for these entry points (stafeto/stafeto#762). They run on the host: no guest, no QEMU.

## Running

```
cd fuzz
cargo +nightly-2026-05-24 run --release --bin seeds     # rewrites fuzz/seeds/ (already committed)
for t in frames_rx switch_route switch_ring dhcp_stack netd_conf dns_answer numeric_host hosts_file resolv_conf; do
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
| `dns_answer` | An arbitrary datagram, as the resolver of relibc reads an answer: the parse, then the A filter of `lookup_host` and the PTR names of `lookup_addr`. A reader of the answer section that shares no code with the parser must find the same records (type, class, offset and length of the data), so a record of the authority or additional section never reaches the caller; the work follows the size of the datagram | `dns/mod.rs`: `Dns::parse`, `read_name`; `lookup.rs`: `parse_revdns_answer` |
| `numeric_host` | A text. The test of `lookup_host` that tells an address from a name: a text with a letter is never an address; a text that glibc's `inet_pton` takes gives the same four bytes; a text it refuses and the function takes has a leading zero in a field, read as decimal (the one known difference) | `lookup.rs`: `parse_ipv4_string` (#1015) |
| `hosts_file` | Four bytes (an address), a line (the name asked) and the text of `/etc/hosts`. The addresses of a name are those of the lines that hold it, in order; the names of an address are the words of the lines of that address | `lookup.rs`: `hosts_file`, `hosts_names` |
| `resolv_conf` | Text of `/etc/resolv.conf`: at most three servers, each the word after `nameserver` on a line that is no comment, in order | `linux.rs`: `parse_nameservers` |
| `tpm_answer` | The answer of a TPM 2.0, as bytes: every parser of `boot/tpm-wire` reads it as an answer to every command, and the whole probe of the loader's `tpm-probe` build runs against a TPM whose every answer is the input. No panic, and every slice a parser returns lies inside the input. 11.8 million runs in 90 seconds on 22 December 2026, no crash | `boot/tpm-wire/src/lib.rs`: `parse_response`, `Response::params`, `parse_properties`, `parse_commands`, `parse_digest`; `probe.rs`: `run` |

No extraction was needed: the checks of the switch live in `netd`'s library (`switchlogic`, `frames`,
`lines`), which builds for the host, and the ring object is a plain `Mem` over host memory.

Not covered, and why:

* DNS in netd. netd has no DNS parser (the `socket-dns` feature of smoltcp is off). The name servers of a lease are
  four-byte options of DHCP that reach `resolv` (the target `netd_conf`); the answers of a server are
  read by the C library of a program, whose parsers the four relibc targets below cover.
* `judge` and `query` of `lookup.rs` (the sender, the transaction number, the sockets): they work on sockets and the
  platform layer; the datagram itself goes through `Dns::parse` in `dns_answer`.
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

## The parsers of relibc

The resolver of the C library (stafeto/relibc, `src/header/netdb`) reads datagrams, `/etc/hosts` and `/etc/resolv.conf`, and
the tests of relibc itself do not build, so the targets `dns_answer`, `numeric_host`, `hosts_file` and `resolv_conf` run over
`fuzz/relibc-dns`, a crate of copies. The files `src/dns/{mod,answer,query}.rs` are `src/header/netdb/dns/` of relibc, and
`src/lookup_items.rs` and `src/resolv_items.rs` hold the items `parse_ipv4_string`, `hosts_file`, `hosts_names`,
`parse_revdns_answer`, `MAX_SERVERS` and `parse_nameservers`, all under a header that names the source file and the commit of the pin.
The few names the copies use from the rest of relibc (`crate::fs::File`, `io::Read`, `in_addr`) are small shims in `src/lib.rs`; the file shim
reads the bytes the target set.

`fuzz/relibc-dns/check-pin.py` fails when a copy differs from the file at `COMMIT` of `tools/build-relibc.py`, so a pin that
moves, or a copy edited by hand, shows at once. After a pin move, `python3 fuzz/relibc-dns/check-pin.py --write` rewrites the copies from the new
pin (it fetches the commit; a path of a checkout is an optional argument). `cargo test` in `fuzz/relibc-dns` runs the unit tests that came with the
copies and the inputs the targets found (`tests/found.rs`).

The first campaign (21 December 2026, 10 minutes each, `nice -n 10`, seeds as the start, the captured answers of
example.com, a four-label AWS name with eight A records, two CNAME chains, a PTR answer and two truncated datagrams):

| Target | Result |
|---|---|
| `dns_answer` | A panic at once: `parse_revdns_answer` wrote the dot of a label to an index past the output when a length byte pointed past the data or the terminating zero label was missing (`index out of bounds: the len is 27 but the index is 33`). Fixed in relibc (pin-9787820d, #1020); the run after the fix, 93.5 million runs and cov 362, had no crash |
| `numeric_host` | The first reference was the `inet_pton` of the host, and macOS takes leading zeros; the reference is now the one of glibc. 223 million runs after that, no crash. Known difference: `010.001.1.1` is an address for relibc (decimal) and no address for glibc |
| `hosts_file` | 21.6 million runs, cov 473, no crash |
| `resolv_conf` | 36.5 million runs, cov 337, no crash |

A name of a record that holds bytes over 0x7F is longer than 255 bytes in the `String` (a byte becomes a char of two bytes), so
`dns_answer` bounds the chars.

## The run in the nightly job

`NIGHTLY_STRESS` in `xtask/src/ci.rs` holds `("fuzz dns", ["fuzz", "dns", "--seconds", "300"])`: `cargo xtask fuzz dns` checks the
pin, runs the tests of the crate, then each of the four targets for 300 seconds from its seeds, and fails on a crash (the input stays in
`fuzz/artifacts/<target>/`). `cargo xtask fuzz net` does the same for the five targets of netd and is not in the night yet. The workflow installs
`cargo-fuzz` and `nightly-2026-05-24` for the group `nightly-stress`.
