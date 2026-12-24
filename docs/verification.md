# Bounded checks of kcore

The December 17 review, section 2.7, suggested checking small protocol transitions separately from boot tests. The two-CPU timeout in #503 motivates wake checks. The LPI deadline in #516 and the placement observations in #928 involve hardware timing and service policy outside these models. A passing model gives evidence up to its stated bound. It cannot establish the cause of a particular timeout.

## Host tool

Use [Loom 0.7.3](https://docs.rs/loom/0.7.3/loom/) (MIT, Rust 1.73 minimum) for small systematic explorations. Its replacement atomics distinguish relaxed publication from release/acquire and support sequentially consistent fences. [Limitations](https://github.com/tokio-rs/loom#unsupported-features) include weaker modelling of sequentially consistent loads and stores, and incomplete load buffering. Interpret reports against the source memory orders. This is no model of the AArch64 instruction stream.

[Shuttle 0.9.12](https://docs.rs/shuttle/0.9.12/shuttle/) (Apache-2.0) offers randomized scheduling with a selectable iteration budget for wider scenarios. Its [atomic API](https://docs.rs/shuttle-std/0.1.7/shuttle_std/sync/atomic/) treats all accesses as sequentially consistent and fences as no-ops. That would hide a relaxed publication control. Both tools require explicit instrumentation: ordinary `core` atomics, device accesses and assembly remain invisible.

Cargo locks Loom as a `cfg(loom)` development dependency. With the pinned Rust 1.98.1 on Apple silicon the first `RUSTFLAGS='--cfg loom' cargo test -p kcore --lib --no-run` took 6.96 s. `cargo tree --locked -p kcore --target aarch64-unknown-none-softfloat -e normal` lists only `abi` and `kboot` below `kcore`. The workspace licence check follows normal dependencies for shipped code.

## Two participants

Run `cargo xtask interleave` from the repository root with Python 3 and the pinned host Rust toolchain. The ordinary host stage runs it. `nightly-stress` repeats it alongside `cargo xtask kani`. The runner passes `--cfg loom` and a generated source path to Cargo; use the shortcut for local runs.

`python3 tools/interleave.py` compiles the current ring methods and pending flag operations from `kernel/src/cmd.rs`, `ring` and `poll` from `kernel/src/idle.rs` and `Grace` from `kcore/src/qsbr.rs` into a temporary test module. Atomic names resolve through the harness imports. The runner rejects qualified `core::sync` and `std::sync` paths, adapts constant initializers, adds a read witness and selects controls. Source delimiters and replacements must match. All six cases use Loom's default exploration without a preemption cutoff. The recorded times include one warm test process per row.

| Property | Bound | Seconds | Detected control (`break-model-` prefix) |
| --- | --- | ---: | --- |
| `command_fifo`: receive both commands once in publication order | Two slots, two pushes, one racing pop, drain after join | 0.008 | `ring`: relaxed tail publication |
| `slot_reuse`: observe the previous read before overwriting slot zero | Two slots, three pushes, three pops | 0.005 | `head`: relaxed head publication |
| `idle_wake`: the target observes the bell or the writer requests an SGI | One sender, one poll at the expiry boundary | 0.006 | `bell`: separate load and bit set |
| `bell_publishes_command`: observing a bell permits an immediate pop with both flags | One thread identity, two posts, one push, ring and poll | 0.004 | `publish`: ring before push |
| `racing_flags`: a second flag publishes its argument or queues a fresh batch | Two posts, one racing drain and one final drain | - | `post` and `take`: separately relax the flag OR and swap |
| `grace_period`: a passing grace period observes the reader's completion | Two active CPUs, one retirement, one mark each, final idle | 0.008 | `grace`: omit the second CPU; `mark`: relaxed quiescence store |

In `slot_reuse` the relaxed witness follows the slot read and precedes the head store. The writer checks it after the acquire and before the third store. Its preliminary relaxed head probe avoids pushing into a full queue. If the slot is still busy the writer completes after join. The combined #503 case models `cmd::post` and `take_batch` with one `AtomicU8`. The bell path checks the queue before join; only the pending SGI path defers draining.

For #972 the extractor turns the early return in `post` into a decision to skip the push and copies the swap from `take_batch`. In `racing_flags` the second argument is written after the first push. A drainer seeing both bits must see that argument before join, through the release OR and acquire swap. A post after the swap sees zero and owes a second queue entry. The final drain checks that entry and its flag exactly once.

The ring assumes a single writer and a single reader; the drain after join takes over the reader role. The idle hook records the SGI decision and holds the timer fixed. The model excludes timer policy, interrupt delivery, repeated wraps, lock implementation, idle re-entry into a read section, pointer reclamation and allocator reuse. Each control must fail at its named assertion; a compilation failure fails the suite.

## Sequential checks

`cargo xtask kani` uses Kani 0.68.0. The full run took 170.63 seconds including compilation on Apple silicon. The times below are Kani's individual verification times. See [the trial](kani.md) for assumptions and the original controls. Ordinary builds exclude every proof.

Notification merging is sequential. `Queue::post` and `Slot::take` require exclusive access under the kernel object lock. A model mutex around both operations exercises only serial orders. The host test `a_queued_slot_is_not_queued_twice` checks merging, dequeue and reuse. `saturated_notification` checks arbitrary accumulated bits and counts against the real slot implementation.

Run `cargo kani -p kcore --features FEATURE --harness HARNESS` for each control below. Each must fail at the named property's assertion. The `break-kani-*` switches act only under Kani.

| Kani property | Bound | Unwind | Seconds | Control or scope |
| --- | --- | ---: | ---: | --- |
| `bounded_replenishments` | Four bursts, C=5..9, T=16..17 | 9 | 29.10 | Queue bound and capacity |
| `foreground_windows` | Four running ticks, C=2..3, T=4..5 | 5 | 21.28 | Optional one-tick sleeps |
| `ready_bitmap` | Two items and one level change | 2 | 8.96 | Bitmap and top level |
| `copy_rights` | Two slots, arbitrary 32-bit masks | 65 | 13.53 | Duplicate permission and subset |
| `stale_after_reuse` | Two slots, one removal and reinsertion attempt | 65 | 23.62 | Generation and retirement |
| `account_arithmetic` | One valid-state transition, u64 | 2 | 0.94 | Wide reference arithmetic |
| `share_arithmetic` | One transition, u16 limits and u32 requests | 2 | 0.34 | Wide reference arithmetic |
| `refund_through_conserves` | One late refund from any valid balance, u64 | 2 | 2.32 | `break-refund-twice`: the refund is not counted as returned |
| `quota_closure` | One grant, two charge/refund steps and closure | 3 | 0.39 | Conservation |
| `equal_level_fifo` | Three tail insertions and head removals, any level 1..63 | 4 | 2.15 | `break-kani-fifo`: new tail becomes head |
| `consecutive_burst_windows` | Three full C-tick bursts, 2 <= C <= 8, C < T <= 32 | 5 | 1.03 | `break-budget-short-period`: halve period |
| `message_move` | One handle, two one-slot tables, any rights mask | 65 | 54.87 | `break-kani-transfer`: bypass TRANSFER |
| `two_children_close` | Any u64 limit split two ways, one charge each, both closure orders | 3 | 3.30 | `break-kani-refund`: short final refund |
| `saturated_notification` | One OR and two takes, any initial bits and count | 2 | 0.025 | `break-kani-merge`: clear accumulated bits |
| `token_reuse` | One number, abandon and reuse with room for two counts | 2 | 0.46 | `break-kani-reuse`: reset count on allocation |
| `token_retirement` | Last count of one number, optional abandonment | 2 | 0.21 | `break-kani-retire`: omit retirement increment |
| `rounded_coverage` | Any u64 address and length against u128 arithmetic | 2 | 0.24 | `break-kani-empty`: accept zero length |
| `forbidden_page` | One u16 page index, one u32 region start and u16 size | 3 | 0.10 | `break-kani-adjacent`: reject right adjacency |

Equal offsets in consecutive full bursts must be at least T ticks apart. This covers 6 to 24 running ticks with immediate dispatch, exact stopping and no blocking, loans or interference. `message_move` assumes allocation succeeds and excludes queueing, rollback and multiple handles. The token proofs seed counts with `skip_to`; they exclude concurrent replies. The device checks cover interval arithmetic, excluding firmware parsing and page-table installation.
