# The ENA driver

The driver of the Amazon ENA device lives in `lib/ena` (the admin queue by polling, the
asynchronous event queue, the keep-alive watchdog, the reset in place, the queue pair) and
`services/netd` (`ena_service.rs` is the admin thread, `ena_switch.rs` the switch thread,
`enawire.rs` the books of the pair). It is tested on the host against a model of the device
(`lib/ena/src/model.rs`).

## The interrupt of the pair

The pair's vector is masked by the device after each interrupt. A run of passes ends with `settle`: the acknowledgement (`irq_ack`, which does not leave the guest once the kernel has seen the mapping of the event run: kernel decision irq-ack, 2026-12-18), one write that unmasks the vector, and a look at the queue. The kernel takes at most 16 message interrupts in 250 us on a CPU (`docs/smp.md`, "Message interrupts"); `gate_closes` in the line `ena: stats` counts the times each vector closed that gate. While a consumer runs when the interrupt comes, the switch leaves the vector closed and takes frames at the passes of a timer of 250 us and of a consumer that is about to sleep (`docs/levels.md`, "The switch of the ENA device with the interrupt closed"); the counters `poll_begun`, `wake_timer`, `wake_irq`, `acks`, `ack_ticks` and `settle_ticks` of the image of the measurement (`net: cost a`, `net: cost w`) say how often.

## Watchdogs

Two watchdogs reset the device in place, through the same path (`Ena::request_reset`, the
reset sequence of the specification, then the bring-up again):

* The keep-alive: the device sends an event once a second. Six seconds without one reset the
  device with `RESET_KEEP_ALIVE_TO`.
* The missing transmit completions (`lib/ena/src/txwd.rs`), below.

## Missing transmit completions

A stuck queue of sending gives no error: the frames go in and no completion comes back. The
keep-alive goes on, so only a check of the age of each frame in the queue notices it.

What is kept. `Wire` (`enawire.rs`) stamps the table of the 256 buffers of sending with the
time of the step that submitted the frame (the switch thread reads the clock once a step, so
a burst of frames costs one read). A frame the queue refused (the pair is down or the queue is
full) has no stamp: a full queue is no missing completion.

When it is checked. The switch thread wakes at least every 100 ms (the safety timer, 500 us
when the device has no vectors), and a step calls `Wire::watch`, which runs a check once in
`CHECK_NS` (100 ms). One check looks at `ENTRIES_PER_CHECK` (64) slots from a cursor, so a
check costs the same each time and the whole table is covered in four checks. A frame that
has waited longer than the timeout when its slot is visited counts as missing, once.

What the device says (`ena_admin_ena_hw_hints`, read with the device attributes and printed
raw in the `ena: aq ok` line):

| Hint | Meaning | Default |
| --- | --- | --- |
| `missing_tx_completion_timeout` (ms) | age from which a frame counts as missing | 5000 when the device gives no hints, or 0 |
| `missing_tx_completion_timeout` of `0xFFFF` | no check | |
| `missed_tx_completion_count_threshold_to_reset` | missing frames above which the device is reset | 128 when 0, kept below the 256 slots |

Sources, read in the Linux driver: `TX_TIMEOUT` is `5 * HZ`, `MAX_NUM_OF_TIMEOUTED_PACKETS` is
128 and the reset needs strictly more missing frames than the threshold, `ena_admin_defs.h` says
"When hint value is 0, driver should use its own predefined value", `ENA_HW_HINTS_NO_TIMEOUT` is
0xFFFF and `ENA_REGS_RESET_MISS_TX_CMPL` is 3. DPDK has the same default of 5 s.

The reset. When more frames are missing than the threshold, `Wire::watch` returns true once for
the pair and the switch thread asks the admin thread for a reset with `RESET_MISS_TX_CMPL` (3).
The admin thread takes the existing path: `io_state(None)` makes the epoch odd and the driver
waits in `Stage::Quiet` until the switch thread confirms it (`Wire::follow` stores the epoch it
moved to in `Epoch::seen`, after a `wmb` that orders the stores and doorbells of the old pair),
because the budget of the switch thread may end inside a step and the admin thread run meanwhile.
Only then are the queues touched: the device resets and comes up, and the next even epoch is a
fresh pair. A switch thread that does not confirm within 100 ms ends the service with
`Failure::NotQuiet`; init stops the device and starts the service again. A
completion that arrives after its frame was counted missing is counted late and the frame stops
counting: one late completion is no fault and no reset.

Link down. While the admin side sees the link down (`svc::link_up`) the check counts nothing
and stamps its window again, so a link that is down for any time does not leave old frames
behind when it comes back. This rule is stafeto's own: the Linux driver tests only that the
device is up and that no reset is pending.

A starved thread. A check is skipped while the last reclaim took all it may (16 completions a
step), because more completions may be waiting in the queue. When the time since the previous
step is longer than the timeout (and than 200 ms), the table is stamped again and that step
checks nothing. It is stamped again only after a completion was reaped since the last such
stamp (or for a fresh pair), and a gap that found no older frame leaves the new stamp for a
later one. A later gap with no completion in between runs the check, so a thread that is
starved over and over still finds a queue with no completions at all. A queue that loses many
frames while a trickle of completions arrives between the gaps is stamped again after each
completion and may stay hidden. The Linux driver asks for
twice the timeout there and resets for suspected poll starvation (reason 15); stamping again
is the simpler sound choice here.

A stuck queue with little traffic. The threshold may never be passed when few frames go out. A
reset with the same reason also follows when frames are outstanding, one has been counted
missing and not one completion has been reaped for a further timeout after it. A lost
completion while others flow causes no reset. This rule is stafeto's own.

A request that is lost. The request for a reset is made once for a pair and made again after ten
checks (a second) if no new pair came. A request carries the epoch of the pair it saw
(`pack_ask` and `unpack_ask` in `enawire.rs`); the admin thread drops one for an earlier pair,
so a recovery is not reset again.

Not adopted from the reference driver. Missed interrupt (reason 14): the check of the
interrupts per queue is not built, a frame whose completion interrupt is lost is found by the
timeout here anyway, since the switch thread polls on a timer. Suspected poll starvation
(reason 15): replaced by stamping again, above. The netdev watchdog (reason 10): the watchdog
of the network stack of the operating system, which stafeto does not have; the stack's own
timers handle a silent link.

What a reset costs a connection. The frames in the device's queue at the reset are lost without
a confirmation and their buffers return to the pool; the receive buffers are given again. The
TCP connections of the stack stay and retransmit what was lost; the new pair is up once the reset and the bring-up are over (not measured on a real device yet).
Three resets in a minute end the recovery: the service exits and init starts it again.

Counters. The statistics line (`ena: stats ...`, every 10 s for three minutes, then every minute)
ends with `tx_missing N tx_late N resets_miss_tx N`: the frames counted missing, the completions
that came late, and the resets for this reason. Nothing in the tree parses the line. The reset
itself prints `ena: N frames of sending have no completion after the device's hint: reset`
and the admin thread `ena: reset reason 3 after S s`.

Cost. A check reads at most 64 stamps, compares each with the deadline and counts; it makes no
access to a register. Stamping a frame is one store. The host tests pin the number of slots a
check visits.

Tests. `lib/ena/src/txwd.rs` has the logic as a pure function over the table and a clock (none
missing, one late, over the threshold, exactly the threshold, no check, the hints, the cover of
the table, a clock that steps back, link down). The model (`Scenario::lose_tx_completions`)
holds the completions of a stuck queue until a reset cures it; the tests of `enawire.rs` check
that the watchdog notices within the hint plus the cover of the table, that the reset brings the
frames back, that one late completion asks for nothing, and that a down link and a refused frame
count nothing; repeated long gaps reset a stuck queue and leave a working one alone. `cargo
xtask ena-breaks` includes `break-no-txwd` of `netd`, which switches the watchdog off (the same
tests must fail with it), and `break-txwd-restamp-always`, which stamps again at every gap. `break-epoch-unconfirmed` of `netd` makes the admin
side take the switch thread for quiet without its confirmation, and
`a_reset_waits_for_the_step_the_budget_cut` must fail with it.

## Frames in several buffers (large frames, step 4 of the parity plan)

The device cuts a frame longer than one buffer of receiving (2 036 bytes after the 12-byte header) into several descriptors: the first completion carries the first flag, the last one the last flag, and the flags of the sums are the last one's (as in the reference driver). `Io::rx_frame` gathers the buffers of one frame in the order of the wire (`Taken::Frame`, at most `PIECES_MAX` = 5 pieces, which the largest frame of a jumbo wire needs: 9 001 bytes of MTU and 14 of header). A frame that took more pieces, and the pieces that follow it up to its last, come back in `Taken::Dropped` for the owner to give to the device again. A continuation with no first piece, a first piece inside a frame and a piece longer than its buffer are the device out of step (`Bad::Unknown`, the owner asks for a reset).

A frame of sending that lies in several buffers takes one descriptor for each (`Io::tx_submit_chain`): the first carries the first flag and the number of its buffer as the request of the completion, the last carries the last flag, and only the first asks for the completion, as the reference driver writes them. The device completes the frame once, and the completion frees all its descriptors.

The MTU the bring-up sets is the owner's (`Ena::set_mtu`, 1 500 by default), lowered to the `max_mtu` the device says. The model drops a frame longer than the MTU and 14 bytes and counts a frame of sending longer than that as a violation. The break `break-rx-continuation` throws away the pieces after the first (`cargo xtask ena-breaks`).

## Large frames in the service (`jumbo 1`)

The row `jumbo 1` of `/etc/netd.conf` (off without it; it needs `switch N`) turns large frames on for the ENA device. The stack has no path MTU discovery: a router on the path that cuts to a smaller MTU would stall a connection, so the row belongs to a network that does not fragment (a VPC), and the images of the measurement (`cargo xtask aws image --cost` and `--profile`) are the ones that carry it. The public images keep 1 500.

What it does. The bring-up asks the device for 9 001 bytes of MTU (`Ena::set_mtu`, lowered to the device's `max_mtu`), the wire takes in frames up to that and 14 bytes (`Wire::set_frame_max`), and the DHCP client asks for option 26 as well. The device's stack reads the interface MTU of the server's acknowledgement (`lines::dhcp_interface_mtu`, before the client takes the lease) and keeps it (`published::set_lease_mtu`). ATTACH tells the consumer the MTU its interface takes: the lease's, at least 1 500 and at most the device's (`published::consumer_mtu`); a lease without the option leaves the consumer at 1 500. The ring of the consumer takes and gives frames up to that MTU and 14 bytes (`ConsumerRing::set_max_frame`, the check of `Reason::Length` follows it), and the layer of F-Stack sets the MTU of its interface from the claim (`snapshot[7]`).

What stays at 1 500. The stack of the service (smoltcp) keeps its MTU, so a frame for it that is longer than 1 514 bytes is dropped and counted (`lane_oversize`); the connections of the service itself (SSH, DNS) announce an MSS of 1 460 and no peer sends them more. A frame for every consumer and the stack (ARP) goes to the consumers alone. The Virtio device of QEMU has no large frames and no row of the file changes that: its probes run at 1 500, as before.

Large frames and the consumer's ring (`proto_net::switch`, VERSION 4). A frame for a consumer that does not fit a cell comes as a chain of entries of DONE, one for each cell it takes, every one but the last flagged `DONE_MORE`, published with one move of `DONE_HEAD`; the layer of F-Stack joins the cells into one block. A frame of TX longer than a cell takes `cells(len)` entries in a row (a `TX_PAD` first when the run would cross the end of the array), as a frame of the segmentation offload does; the layer builds it in a row of cells (`vnet_port_tx_span_big`) and the switch copies it into as many buffers of the device as it needs, which take one descriptor each. Both ends are tested on the host (`switchlogic::ring`, `routed`, `lib/virtio-net` `port`), including a frame at the limit (9 015 bytes) and one byte over it.

## The queue of sending in the device (LLQ, #759)

On a c6g.medium the ENA device lists LLQ and BAR 2 of its function is prefetchable (read from `/sys/bus/pci/devices/*/resource` of a Linux instance of the type on 2026-12-18: BAR 2 of 1 MiB, flags 0x42208, the prefetchable bit among them; BAR 0 is not prefetchable). A t4g.small has no BAR 2, so there the queue stays in the host's memory.

What each side does (kernel decision llq, 2026-12-18):

* Init's table gives the record `net` of EC2 the window `llq` over the whole BAR 2, only where the BAR is prefetchable (`Window::write_combine`, the kernel maps it Normal Non-cacheable, `abi::WINDOW_WRITE_COMBINE`), and the MSI device of the function as `msi` (MANAGE and TRANSFER). Both come in the start data, since the reply to REGISTER has room for four names and `net` has four. Without the window the service runs as before and says `ena: llq off (no window)`.
* `netd.conf` row `llq 0|1`, off by default: with 1 and the window the admin thread gives the driver the window (`Platform::llq_window`). The driver reads the LLQ feature (printed raw in `ena: llq lists ...`: the number and depth of queues, the bitfields of header location, entry size, descriptors before the header and stride, the accel flags and the burst in bytes), chooses the header inline, an entry of 128 bytes (256 when 128 is not listed), two descriptors before the header and several descriptors to an entry, sets exactly those with the accel flags the device listed, and makes the queue of sending with the placement `device`. `ena: llq on, entry 128, burst N, meta ..., lines at ...` says what came out. A device that lacks a setting leaves the queue in the host (`ena: llq off (the device lacks a setting)`).
* A frame is one to three lines, written to BAR 2 in ascending 64-bit stores (`llq::Window` has no read and no copy routine, and a processor merges the stores of a line): the first line holds the meta descriptor (the device asks for it with every frame when it lists `DISABLE_META_CACHING`; otherwise it is sent when its offsets change), the first descriptor and the header, up to 96 bytes of the frame; the rest of the frame stays in the host's buffers and the device reads it by the addresses of the descriptors. A frame with 96 bytes or fewer has no body: the first descriptor holds no bytes. A frame of more descriptors than two goes on in the lines after the first, `entry / 16` descriptors a line.
* The doorbell is the tail in lines, written after a `dmb oshst` that follows the stores to the window (`break-llq-no-wmb`), and before the line that would pass the burst the device lists (`break-llq-burst`). The processor and the device agree on the order of the merged stores and the doorbell because both go to one function through one root port, and the barrier orders them (decision, section 3).
* The sums asked of the device (`io::TxSum`) are in the meta descriptor (lengths and offset of the headers) and the flags of the first descriptor; `l4_csum_partial` is left clear, so the device sums the whole segment with the pseudo-header.

QEMU has no LLQ. The model of the device in `lib/ena/src/model.rs` is the whole device side of it for the tests of the host: it hands out a window of BAR 2 in its own memory, lists LLQ, takes the setting, makes the queue with the placement `device`, reads the lines when the doorbell rings, and checks the barrier before the doorbell, the burst, the phase of every descriptor, the first, last and completion flags and the length of the header. The tests of `lib/ena/src/tests.rs` (module `llq`) and of `services/netd/src/enawire.rs` run on it. What it cannot say, whether the real device takes the lines as the reference driver's layout makes it believe, the session of the gate on c6g.medium tells.

## Padding at TX wrap

`zcpad 1` (off by default, a key of experiments that only a netd built with the feature `tx-experiments` knows; `aws image --cost --llq --zc --txsum --zc-pad` builds one) lets the switch account a `TX_PAD` behind outstanding frames against the newest slot of the zero-copy queue. The device still owns the same frames. Their ordered completions release the padding with its predecessor. The next frame can enter the queue in the same pass. The switch checks the zero length, exact flags, remaining array length, published head and slot width before advancing. The ordinary path handles a pad at the head of an empty device queue.

`net: cost e` counts routed passes moving zero RX and TX frames, the subset requesting an immediate retry through `more_idle`, and queued pads. Empty passes can still reclaim buffers. `net: cost b` counts actual end-of-pass RX and TX doorbell writes and consumer wake attempts. LLQ burst flushes inside a submission are separate. `net: cost q` reports continuation reasons. Take differences of cumulative records and divide by the TX delta for one-frame answers.

`cargo xtask net-probe zc-pad` runs the port and ring with a 16-pass completion delay on QEMU, then the Virtio network probe. The host test `delayed_completions_at_a_jumbo_wrap_leave_no_empty_idle_passes` runs the ENA model through wrap and release. `break-zc-pad-wait` restores the retries.

## Switch cost after TX padding (#759)

Three c6g.medium sessions with one worker, 64 connections, jumbo frames, LLQ, zero-copy TX, device checksums and padding gave these differences between the first and last complete switch samples. The denominator is the change in transmitted frames, a proxy for answers to the single-frame `/mime.types` workload. The window spans multiple load phases. Per-frame counts are rounded. The load was above the network baseline of c6g.medium, so EC2 may have held traffic back during the window ([performance.md](performance.md#network-baseline)).

| Measurement | Run 1 | Run 2 | Run 3 |
|---|---:|---:|---:|
| TX frames | 2930541 | 2912871 | 2839278 |
| Switch CPU us/frame (`ts` ran, 121875000 Hz) | 1.438 | 1.415 | 1.516 |
| Passes | .278 | .293 | .317 |
| Empty passes | .032 | .037 | .046 |
| RX / consumer continuations | .086 / .087 | .081 / .082 | .080 / .078 |
| RX / TX end doorbells | .173 / .157 | .182 / .166 | .188 / .171 |
| Consumer wake attempts | .009 | .012 | .019 |
| Timer / IRQ wakes | .040 / .018 | .039 / .026 | .036 / .038 |
| Worker round pokes per worker TX | .069 | .084 | .090 |

The worker row uses the first and last complete `fast: stats` lines on its own clock. A poke issues from the worker and can coalesce with other work. Charging it as another switch pass would double count. Continuations can overlap. Empty passes include reclaim. There were zero `more_idle` retries. End doorbells exclude LLQ burst flushes.

Inferred work: `Routed::step` calls `reclaim_zc` once per active pass, taking at most 16 completions. In steady state expect roughly one completion per TX, subject to outstanding frames at the endpoints. `consumer_zc` checks a private header, seeds checksums and builds body addresses. `tx_push_keeping` writes one or more lines according to `lines_for`, the meta cache and fragmentation. These records lack exact LLQ line and burst counts and CPU time per operation. At the median, reaching 1.0 us needs about 53 fewer counter ticks per frame. The counts alone cannot assign those ticks to specific functions.

1. Profile per-frame work first: separate header checks, descriptor construction, LLQ stores and completion accounting on a fresh CPU profile. Preserve header validation and ordered release.
2. Measure shared doorbell barriers. `pairbells 1` is off by default. On LLQ when both tails move, both descriptor streams precede the RX `dmb oshst`, and both register writes follow it. No descriptor stores intervene. The switch keeps both writes, the last look for work, the burst limit and every single-tail barrier. `net: cost bb` counts eligible passes in both arms. At most .171 barriers per frame could be saved in these runs. Even at that upper bound each saved barrier would have to account for about 2.6 us to close the entire gap alone.
3. Measure interrupt and timer overlap before changing polling. Suppressing a round poke can leave the response waiting for the timer. Keep the current wake protocol until there is a lost-wake test and a fixed-rate tail comparison.

For a hardware comparison build two fresh private images at one commit with `cargo xtask aws image --cost --llq --zc --txsum --zc-pad`, setting `STAFETO_PAIR_BELLS=1` only for the second build. Check the generated `netd.conf` and positive `bb` deltas. Alternate the order across five pairs with the same worker, client, file, MTU and Linux settings. Compare medians and spread of switch time, ceiling, CPU per answer, and logged and schedule-adjusted p99 at the same fixed half-load rate. Retain `f`, `ts`, `p`, `q`, `e`, `b`, `bb`, `w`, `o`, worker counters and allowance marks. Reject errors, resets, missing completions, stale samples or a regression in tail latency or overruns. Profile separately. The host model checks byte delivery and barrier counts across wraps; hardware must establish ordering under load and the performance effect.

## The frames the device reads from the cells (step 6 of the parity plan)

With the queue in the device a frame of a consumer is not copied. The stack thread pins the ring object of the consumer to the MSI device at ATTACH (`dma_pin`), reads the device's addresses of the pages of the array of cells 16 at a time (`object_info` `DMA_PAGES`, in the steps that map the ring) into a table of the consumer (`switchlogic::zc::TABLES`), and keeps the pin until the switch has answered `Detached`. Until the table is whole, and for a ring whose pin was refused, the frames of the consumer go by the copy as before.

The switch (`ConsumerRing::take_tx_zc`) reads only the headers of an entry whose frame is IPv4 with TCP or UDP and no options (at most 94 bytes), checks that copy (`route::check_tx_head`: the rules of section 4 hold for the headers as for a frame with no data, the IP length must say the length of the frame) and puts it in the line; the body is described by up to eight pieces whose addresses come from the table (pages next to each other in one piece). The entries stay in TX until the device completes the frame: `TX_TAIL` moves by completions, in the order of the entries, so the cells are not written while the device may read them (`break-zc-free-before-completion`). A consumer may change its own body meanwhile and damages only its own stream; the headers the device gets are the checked copy (`break-zc-header-from-cell`), and a run of cells over the end of the array is no frame (`break-zc-cell-unchecked`). A frame the tables take (a turn to the shared address) is copied out of the cells whole and goes the old way; any other entry (ARP, ICMP, a frame with options, the loopback packets) waits for the frames of the device before it and then goes the old way, so the order of the ring holds.

A consumer that leaves with frames at the device is answered `Detached` after the last completion (or the reset of the pair: once the new pair is there, an even epoch, the entries of the old pair are free; while the device is down, or failed, they stay held and init unpins after it stopped the device): the stack unpins the ring only then (`break-zc-unpin-in-flight`). A kernel pin keeps the frames of the ring out of the allocator even when the stack and the consumer die at once, until init (which holds the MSI device) has stopped the device.

Sums. With the queue in the device ATTACH tells the consumers `offload`: an entry with `TX_SUM` is a TCP segment whose sum the consumer did not complete. The switch writes the sum of the pseudo-header into its copy of the headers (`sums::seed_head`) and asks the device, in the meta descriptor and the first descriptor, to sum the segment (the lengths of the headers, TCP; the sum of the IPv4 header stays the consumer's; `l4_csum_partial` clear, as the reference drivers send it). A frame of a consumer with `TX_SUM` for another consumer or the stack goes the old way and keeps its partial sum. QEMU has no LLQ, so the host tests over the model carry all of this (`routed.rs`, `enawire.rs`, `lib/ena`); what the real device does with the meta descriptor and the seeded sum is for the session of the gate.

## BAR 0 and the instance types

The size of BAR 0 depends on the instance type. init gives the network service a window over the whole of it (`At::BarWhole`, 8 KiB at least), and the driver compares each doorbell the device names for the pair with that window before the first use: a doorbell outside it ends the bring-up with the line `ena: the doorbell NAME at 0x... lies outside the window of BAR 0 (0x... bytes): no network`.

| Instance type | BAR 0 | MSI-X table | Network of stafeto |
|---|---|---|---|
| t4g.small | 16 KiB | BAR 0 at 0x2000 | tested |
| c6g.medium, c6g.large | 16 KiB | BAR 0 at 0x2000 | tested |
| c6gn.xlarge | 8 KiB | BAR 1 at 0x0 | tested |

A c6gn.xlarge refuses the send completion queue in polling mode (status 6), and after such a refusal the driver asks for that queue with interrupts on vector 1, the vector of the receive queue, and says so in one line.

With no vector for the pair (below) the driver asks the same way after such a refusal: both completion queues with the interrupt mode and vector 1, MSI-X left off, and the pair runs on polling, every 500 us. A refusal of that is printed for each attempt (`... queue was refused with interrupts (status N), MSI-X off`), and the last attempt adds `ena: the completion queues were refused, MSI-X off: no network`. This path of a c6gn without vectors has been tested on the host model only: whether the device takes such a queue with MSI-X off is unknown.

The MSI-X capability of the function names the BAR and the offset of the table and of the pending bit array. Where BAR 0, mapped whole, holds them, the service uses that window. Elsewhere init reads the capability and gives a device window over the whole pages of the table (`msix`) and, when they are other pages, of the array (`msixpba`), both in the start data. init gives no window where the BIR names no memory BAR of a page or more, where a range ends past its BAR, or where the BAR is the one of the write-combined window. When the table is out of reach, or a vector has no binding, the service says so in one line at its start (`... polling`) and runs the pair on polling, every 500 us. A pair that polls from the start has the Enable bit of MSI-X cleared by the driver, wherever the function has the capability. Other instance types are untested.

## The syntax of /etc/netd.conf

A line is a key, blanks and a value; an empty line and a line that starts with `#` are skipped. The keys and their values are in the header of `services/netd/src/config.rs`. The file is refused, with the number of the line, for an unknown key, a bad value, a missing value or a key given twice, and the network service ends.

A key with a leading dash (`-key value`) may be unknown to the release that reads the file: that line is passed over with one line of the log and the rest of the file holds. A known key with the dash applies as without it. `address`, `address1`, `gateway`, `dns`, `buffers` and `handover` take no dash, since a mistyped one would leave the machine more open than the file says. A later release writes its new tuning keys with the dash, so that an earlier release starts its network with the same file.

`zcpad` and `pairbells` are keys of experiments: a service built without the feature `tx-experiments` passes over them with a line of the log. On a device that has no consumers of the switch yet (the Raspberry Pi 5), `switch N` gives one line of the log and the network stays up.
