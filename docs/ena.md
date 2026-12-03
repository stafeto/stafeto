# The ENA driver

The driver of the Amazon ENA device lives in `lib/ena` (the admin queue by polling, the
asynchronous event queue, the keep-alive watchdog, the reset in place, the queue pair) and
`services/netd` (`ena_service.rs` is the admin thread, `ena_switch.rs` the switch thread,
`enawire.rs` the books of the pair). It is tested on the host against a model of the device
(`lib/ena/src/model.rs`).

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

The defaults and the convention that a hint of 0 is not given and all ones turns the check off
are those of the Linux and DPDK drivers.

The reset. When more frames are missing than the threshold, `Wire::watch` returns true once for
the pair and the switch thread asks the admin thread for a reset with `RESET_MISS_TX_CMPL` (3).
The admin thread takes the existing path: `io_state(None)` makes the epoch odd, the queues are
not touched, the device resets and comes up, and the next even epoch is a fresh pair. A
completion that arrives after its frame was counted missing is counted late and the frame stops
counting: one late completion is no fault and no reset.

Link down. While the admin side sees the link down (`svc::link_up`) the check counts nothing
and stamps its window again, so a link that is down for any time does not leave old frames
behind when it comes back (the Linux driver skips the check without carrier).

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
count nothing. `cargo xtask ena-breaks` includes `break-no-txwd` of `netd`, which switches the
watchdog off: the same tests must fail with it.
