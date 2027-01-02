# Fuzzing the network service and the package and boot formats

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
| `vpn_userdata` | The user data of the VPN image as bytes (`cargo xtask fuzz vpn`): peers sorted without repeats, no address twice, a set that writes back and reads the same, an error whose text holds no key or address of the data. The break `break-vpn-userdata-duplicate-key` (`cargo +nightly-2026-05-24 fuzz run --features break-vpn-userdata-duplicate-key vpn_userdata`) must be found | `lib/vpn-userdata/src/lib.rs`: `parse`, `key`, `ip`, `vpc` |
| `frames_rx` | A buffer the device filled, as bytes | `frames.rs`: `classify` 64, `martian` 41, `arp_claims` 74, `route` 107, `target` 156, `answered` 206; `lines.rs`: `is_dhcp_client_frame` 52, `is_dhcp_server_frame` 73, `second_device_takes` 100; `virtio_net::frames` (header, sums, `rx_frame`, `packet`), `virtio_net::tso` (`parse`, `put_pseudo`, `header`), `virtio_net::cut` (`Plan::new`, `build` over `Frame2`). Callers: `switch.rs:1987`, `device.rs:204`, `device.rs:520-573` |
| `dhcp_stack` | Frames to the smoltcp interface of netd with a DHCP client, an ICMP, a UDP and a TCP socket; the DHCP and the IPv4, UDP and TCP parsers alone | `stack.rs`: `Stack::new` 235, `dhcp_event` 557, the polls 377-431 and 731; smoltcp's `DhcpPacket`, `DhcpRepr`, `Interface` (the patched copy in `third-party/smoltcp`) |
| `netd_conf` | Bytes of `/etc/netd.conf`, and the servers a lease gives to the text of `resolv.conf` | `config.rs`: `parse` 356, `parse_ipv4` 189; `resolv.rs`: `Text::new` 25, `pad` 72, `round` 91, `neighbours` 130 |
| `dns_answer` | An arbitrary datagram, as the resolver of relibc reads an answer: the parse, then the A filter of `lookup_host` and the PTR names of `lookup_addr`. A reader of the answer section that shares no code with the parser must find the same records (type, class, offset and length of the data), so a record of the authority or additional section never reaches the caller; the work follows the size of the datagram | `dns/mod.rs`: `Dns::parse`, `read_name`; `lookup.rs`: `parse_revdns_answer` |
| `numeric_host` | A text. The test of `lookup_host` that tells an address from a name: a text with a letter is never an address; a text that glibc's `inet_pton` takes gives the same four bytes; a text it refuses and the function takes has a leading zero in a field, read as decimal (the one known difference) | `lookup.rs`: `parse_ipv4_string` (#1015) |
| `hosts_file` | Four bytes (an address), a line (the name asked) and the text of `/etc/hosts`. The addresses of a name are those of the lines that hold it, in order; the names of an address are the words of the lines of that address | `lookup.rs`: `hosts_file`, `hosts_names` |
| `resolv_conf` | Text of `/etc/resolv.conf`: at most three servers, each the word after `nameserver` on a line that is no comment, in order | `linux.rs`: `parse_nameservers` |
| `cyw_erom` | Any words as the list of the cores of the Wi-Fi chip and as its memory banks (`cargo xtask fuzz wifi`): every core lies inside the chip's bus, the needed cores are there and the memory is within 2 MiB. The break `break-cyw-erom-bounds` is among those of `cargo xtask fuzz breaks` | `lib/cyw`: `erom::chip`, `erom::scan`, `erom::memory_size` |
| `cyw_link` | A timed run of that chip: frames as they come and with a header that holds, commands, data to send and scans. No fault is forgotten, every wait ends in its time, a run ends for its credit only over a command, the wanted network of a scan stays listed, nothing is sent outside the window, an event comes from the event channel alone and a data frame of the air never counts against the chip. The other breaks `break-cyw-*` of `lib/cyw` are among those of `cargo xtask fuzz breaks` | `lib/cyw`: `link::Link`, `scan::Scan`, `event::parse`, `sdpcm::List` |
| `tpm_answer` | The answer of a TPM 2.0, as bytes: every parser of `boot/tpm-wire` reads it as an answer to every command, and the whole probe of the loader's `tpm-probe` build runs against a TPM whose every answer is the input. No panic, and every slice a parser returns lies inside the input. 11.8 million runs in 90 seconds on 22 December 2026, no crash | `boot/tpm-wire/src/lib.rs`: `parse_response`, `Response::params`, `parse_properties`, `parse_commands`, `parse_digest`; `probe.rs`: `run` |
| `bt_h4` | The limit of ACL data and the timed byte stream of the Bluetooth chip (`cargo xtask fuzz bt`): ACL data within the limit, a silence inside a packet ends the stream, a command out and a chip with no credit end in a deadline, and the filter of a client takes the commands of its list alone, each with its length. The breaks `break-bt-length`, `break-bt-vendor-open`, `break-bt-gap`, `break-bt-deadline`, `break-bt-credit-wait` and `break-bt-scan-address` are among those of `cargo xtask fuzz breaks` | `lib/bthci`: `h4::Decoder`, `event::parse`, `Version::parse`, `local_name`, `le_buffer_size`, `command::Commands`, `filter::client_command` |
| `bt_hcd` | Any bytes as a firmware file of that chip: a file that is accepted holds writes and one start, and zeros after it, and none is accepted while no sum is known. The seed is made up by hand. The breaks `break-bt-hcd-tail` and `break-bt-sum` must be found | `lib/bthci`: `hcd::accept` |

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

## The screen console (#1620)

`cargo xtask fuzz screen [--seconds N]` runs `textscreen` over `lib/textscreen`: the first eight
bytes of the input pick the shape of the buffer, a place to cut the stream and the bound of a drawing
step, the rest is the stream. Beyond "no panic": the cut stream gives the cells, the cursor and the
answers of the whole one, the drawing in steps gives the picture of one full drawing, and nothing is
written past a row or the buffer. The seeds are the recordings of the host tests of the crate. The
break `break-text-split` is one of those of `cargo xtask fuzz breaks`.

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
The job `host` of ci runs the check on every request, against the relibc source of the build step (`target/relibc/source`).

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

## The package and boot formats (#774)

Nine targets read what an untrusted package, repository, program, firmware or card hands over. They run on
the host over the crates themselves (`lib/pkgfmt`, `lib/dynlink`, `kboot`, `lib/sd-window`, `lib/sdhci`), with the same profile as
above (overflow checks and debug assertions on). `cargo xtask fuzz formats [--seconds N]` runs the
set, `cargo xtask fuzz breaks [--seconds N]` the deliberate breaks.

| Target | What it feeds | Invariant beyond "no panic" |
|---|---|---|
| `pkg_package` | A `.stpkg` file, up to 2 MiB (the largest package of the repository is 1.1 MiB) | A package that parses is walked whole (entries, content, manifest, policy) and its trailer never verifies against an empty trust. The entries are written again with the writer of `pkgfmt`: the new file parses, holds the same entries (path, mode, content, links that share a file keep sharing), the same `meta` and time, and a second write gives the same bytes |
| `pkg_index` | The text of an `INDEX`, up to 256 KiB | `len` entries, names strictly ascending (so unique), each found again by `find`, and the writer gives back the text: the format has one spelling |
| `pkg_revoked` | The text of the revocation list, up to 16 KiB (`REVOKED_FILE_MAX` of pkgd) | Names ascending without repeats, the writer gives back the text, and a key named in the list is refused by `trust::verify` for a block signed at or after the entry's time and accepted before it |
| `pkg_verify` | A byte that picks a signed object and up to 16 edits of it (a position and a byte xored in) | The objects are the real revocation list of `keys/` with its block under the official root, the real release certificate, a package with a certificate chain, a package signed by a direct key, and a signed index. The check accepts the object as it was and refuses every object with a changed byte (in the data, the block or the certificate). A last mode hands arbitrary bytes to the block and certificate readers and `trust::verify`: a block that reads is written back byte for byte |
| `pkg_small` | A byte that picks a reader, then its input | Public key lines, PEM private keys, blocks, certificates, times, base64, `meta` and the manifest read and written again give the input back |
| `dynlink_elf` | A header (the bias of each module, the length of the first file) and two ELF files, the library and the program, up to 4 MiB together (`libc.so` is 3.5 MiB) | The memory is the pages of the loadable segments, as the process has them. Every write is one whole aligned word inside a read-write segment of a module, no read leaves the mapped pages, the reads of one run stay under 40 million (the work is bounded by the limits of the crate), counts stay under the limits, and a lookup is repeatable after a relocation or a refusal |
| `fdt_tree` | A flattened device tree, up to 256 KiB | The walk keeps within `MAX_DEPTH`, every node ends, names and values lie inside the blob; the reservations end inside the blob; the seed region is in the blob; the usable memory lies inside the memory of the tree and clear of the ranges that are not mapped |
| `sd_window` | The size of an SD card, a flag that damages the start header, the entries of its partition table and changes of single bytes after the checksums | `find` reads no block past the card; a window begins on a block of the data volume, stays between the two copies of the table and within 32 bits; every range it places lies inside it and a range past it has no blocks; a table read from the backup places no write; with unchanged blocks the window is the one entry of the type and no other entry shares a sector with it |
| `sd_card` | The words of the size register of an SD card, its configuration register, the status block of the function switch and a page of its extension registers | A size is a whole number of 1024 blocks and fits 32 bits of block address; a function found on the page has a number under 16 and an address under 128 KiB |

### Seeds

`seeds/pkg_package` holds three real packages of a build (toybox, ncompress, nbase, 32 KiB each).
`seeds/pkg_index`, `pkg_revoked`, `pkg_verify` and `pkg_small` come from `seeds_formats.rs`, which runs
with the other seeds (`cargo run --release --bin seeds`): indexes of the three packages, the real
revocation list, edits at the places of a block, a certificate and a package, the real root, block and
certificate of `keys/`. `seeds/fdt_tree` holds the nine device trees of the tests of `kboot` (the
virtual machines of QEMU, the Raspberry Pi 5 and an Apple virtual machine) and the tree of the QEMU
firmware fixture; the tool zeroes `kaslr-seed`, `rng-seed` and `serial-number` in each. The Raspberry Pi 5
tree of the tests carries no serial number or address of a board. `seeds/dynlink_elf` holds the real
`libc.so` of a build with each of three programs linked against it, cut by the tool to the
segments' first bytes that hold the tables (250 KiB for 3.5 MiB); with `STAFETO_LIBC_SO=target/libc-so`
set the tool writes them again, and without it keeps the files.

### Deliberate breaks

Each target has a break in the crate it reads, a cargo feature that `cargo xtask fuzz breaks` builds
into the target; the run must end in a crash:

| Feature | The break | Found by |
|---|---|---|
| `break-package-meta-size` | the reader takes a `meta` whose size is not the size of the content | `pkg_package` (the rewritten package has the right size) |
| `break-index-repeats` | the index may repeat a name | `pkg_index` |
| `break-revoked-repeats` | the list may repeat a name | `pkg_revoked` |
| `break-verify-no-digest` | `trust::verify` skips the comparison of the hash | `pkg_verify` (a changed byte is accepted) |
| `break-time-month-days` | every month has 31 days | `pkg_small` (the time does not read back) |
| `break-relocate-readonly` | a relocation may write into a segment that is read-only | `dynlink_elf` |
| `break-fdt-value-bounds` | the walk takes a property that ends past the block | `fdt_tree` |
| `break-sd-window` | the window places a range that leaves the partition | `sd_window` |
| `break-sd-card-pointer` | a pointer of the extension page is followed without a bound | `sd_card` |

## The debugger's protocol (#1286)

`cargo xtask fuzz debug [--seconds N]` runs `gdb_session` over `lib/gdbproto`: the bytes of the
debugger, the stops of the process and a target of a few threads, all taken from the input. Beyond
"no panic": the server sends only acknowledgements and whole packets, never asks the target for
memory across a page, puts each breakpoint once, takes away only those it put, and is silent once
the session is over. The break `break-gdb-page` (a read runs past its page) is one of those of
`cargo xtask fuzz breaks`.

### First campaign (22 December 2026)

Host: Apple M-series Mac, `nice -n 10`, at most two targets at a time, 30 minutes each (`-max_total_time=1800`,
`-timeout=5`, `-rss_limit_mb=2048`, the `-max_len` above), seeds as the start, `nightly-2026-05-24`.
Lines are those of the parser's own files in the merged corpus of the run (`cargo fuzz coverage`).

| Target | Runs | cov (edges) | Lines covered of the parser | Peak RSS |
|---|---|---|---|---|
| `pkg_package` | 29 501 996 | 1 888 | `container.rs` 96.9 %, `manifest.rs` 91.7 %, `meta.rs` 90.3 %, `rootfs.rs` 77.8 % | 665 MiB |
| `pkg_index` | 160 375 999 | 770 | `index.rs` 98.4 %, `text.rs` 100 % | 881 MiB |
| `pkg_revoked` | 101 367 970 | 1 091 | `revoked.rs` 96.6 %, `time.rs` 97.9 % | 604 MiB |
| `pkg_verify` | 9 467 920 | 2 423 | `sig.rs` 100 %, `cert.rs` 100 %, `trust.rs` 94.6 % | 430 MiB |
| `pkg_small` | 254 457 436 | 985 | `keyfile.rs` 100 %, `b64.rs` 100 %, `time.rs` 97.9 %, `meta.rs` 90.3 % | 899 MiB |
| `dynlink_elf` | 3 525 805 | 703 | `parse.rs` 99.0 %, `relocate.rs` 91.5 %, `symbol.rs` 96.9 %, `lib.rs` 100 % | 553 MiB |
| `fdt_tree` | 116 160 965 | 737 | `fdt.rs` 100 %, `bootinfo.rs` 89.1 %, `memmap.rs` 63.0 % | 587 MiB |

No crash, timeout or out-of-memory of a parser in the final runs. The dynamic-linking target needs the
real files for its depth: the seeds reach a full relocation of `libc.so` and a program (about 1.5 million
runs in the first attempt, which stopped at an overflow in the target's own page arithmetic, and a
fresh run of 30 minutes after the fix).

The nightly job runs `fuzz formats` (120 s each) and `fuzz breaks` (90 s each) after `fuzz dns`.

## The bytes of a USB device (#1619)

A USB device is trusted by nobody, and `lib/usb` reads what it answers. `cargo xtask fuzz usb [--seconds N]` runs the three targets; `cargo xtask fuzz breaks` holds one deliberate break for each.

`usb_session` runs the host driver of `lib/xhci` on its model of a controller. The input plugs and unplugs keyboards, mice and hubs, changes every answer they give and injects faults of the controller; a keyboard on the first root port stays. It fails on a panic, on anything the model refuses (an address outside the object, a TRB handed over early, a context page given twice), on a slot that stays after its device left and on a neighbour that no longer types. Its break `break-xhci-slot-reused-early` gives the memory of a slot away when the controller would not disable it.

| Target | What it feeds | Checked beside the absence of a panic | Break it finds |
|---|---|---|---|
| `usb_descriptors` | A byte of speed and device class, then any bytes, up to 1 KiB: `descriptor::{choose, device, max_packet0, request_length}`, `hub::{hub, PortStatus, HubStatus::read, changed_ports, hub_changed, Route::child}` | A second reader finds every chosen endpoint among the bytes, in an interface of the chosen class, with a packet, an interval and an address the host may poll | `break-usb-endpoint-shared` |
| `hid_reports` | A keyboard or a mouse: a script of reports of any length, reads of a few changes, a new reader and the end of the device: `hid::Held` | A model of the keys: a press is handed out for a key that is up, a release for a key that is down, a reader that takes everything agrees with the device, nothing is down after the end | `break-usb-short-report` |
| `usb_session` | A byte of the context size, then up to 24 steps of the model's world: a device or hub plugged with changed answers, unplugged, a report, a failed transfer, a fault of the controller, time; up to 1 KiB | The model records no violation; after everything else left, the neighbour types and no other slot stays | `break-xhci-slot-reused-early` |

The seeds (`seeds/usb_descriptors`, `seeds/hid_reports`, `seeds/usb_session`) come from `seeds_usb.rs`: a keyboard, a mouse, a combined device, a hub and short scripts of reports, written from USB 2.0, chapters 9 and 11, and HID 1.11, appendix B.

First run, 27 December 2026, the first two targets side by side for 570 seconds each on an Apple M-series Mac: `usb_descriptors` 242 933 987 runs (425 453 exec/s, 358 edges, 664 MiB), `hid_reports` 1 817 669 runs (3 183 exec/s, 709 edges, 772 MiB), no crash, timeout or out-of-memory. `usb_session` has no recorded run of its own yet.
