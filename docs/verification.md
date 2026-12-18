# Bounded checks of kcore

The December 17 review, section 2.7, suggested checking small protocol transitions separately from boot tests. The two-CPU timeout in #503 motivates wake checks. The LPI deadline in #516 and the placement observations in #928 involve hardware timing and service policy outside these models. A passing model gives evidence up to its stated bound. It cannot establish the cause of a particular timeout.

## Host tool

Use [Loom 0.7.3](https://docs.rs/loom/0.7.3/loom/) (MIT, Rust 1.73 minimum) for small systematic explorations. Its replacement atomics distinguish relaxed publication from release/acquire and support sequentially consistent fences. [Limitations](https://github.com/tokio-rs/loom#unsupported-features) include weaker modelling of sequentially consistent loads and stores, and incomplete load buffering. Interpret reports against the source memory orders. This is no model of the AArch64 instruction stream.

[Shuttle 0.9.12](https://docs.rs/shuttle/0.9.12/shuttle/) (Apache-2.0) offers randomized scheduling with a selectable iteration budget for wider scenarios. Its [atomic API](https://docs.rs/shuttle-std/0.1.7/shuttle_std/sync/atomic/) treats all accesses as sequentially consistent and fences as no-ops. That would hide a relaxed publication control. Both tools require explicit instrumentation: ordinary `core` atomics, device accesses and assembly remain invisible.

Cargo locks Loom as a `cfg(loom)` development dependency. With the pinned Rust 1.98.1 on Apple silicon the first `RUSTFLAGS='--cfg loom' cargo test -p kcore --lib --no-run` took 6.96 s. `cargo tree --locked -p kcore --target aarch64-unknown-none-softfloat -e normal` lists only `abi` and `kboot` below `kcore`. The workspace licence check follows normal dependencies for shipped code.

## Two participants

Run `cargo xtask interleave` from the repository root with Python 3 and the pinned host Rust toolchain. `nightly-stress` runs it alongside `cargo xtask kani`. The ordinary CI group skips both commands. The runner passes `--cfg loom` and a generated source path to Cargo; use the shortcut for local runs.

`python3 tools/interleave.py` compiles the current ring methods from `kernel/src/cmd.rs`, `ring` and `poll` from `kernel/src/idle.rs` and `Grace` from `kcore/src/qsbr.rs` into a temporary test module. It changes atomic imports, constant initializers and test switches. Source delimiters and replacements must match. The notification test calls `kcore::notify` directly under one model mutex representing the object lock. All four cases use Loom's default exploration without a preemption cutoff. Times include one warm test process per row. The suite with the four expected failures took 2.34 seconds with cached dependencies.

| Property | Bound | Seconds | Detected control (`break-model-` prefix) |
| --- | --- | ---: | --- |
| `command_fifo`: receive both commands once in publication order | Two slots, two pushes, one racing pop, drain after join | 0.008 | `ring`: relaxed tail publication |
| `idle_wake`: the target observes the bell or the writer requests an SGI | One sender, one poll at the expiry boundary | 0.006 | `bell`: separate load and bit set |
| `notification_union`: receives preserve both bits and exactly two posts | One slot, two posters, one racing take and final drain | 0.004 | `notify`: skip the merge |
| `grace_period`: a passing grace period observes the reader's completion | Two active CPUs, one retirement, one mark each, final idle | 0.009 | `grace`: omit the second CPU |

The ring assumes a single writer and a single reader; the drain after join takes over the reader role. The idle hook records the SGI decision and holds the timer fixed. The model excludes timer policy, interrupt delivery, repeated wraps, lock implementation, idle re-entry into a read section, pointer reclamation and allocator reuse. Each control must fail at its named assertion; a compilation failure fails the suite.

## Sequential checks

`cargo xtask kani` uses Kani 0.68.0. The full run took 170.63 seconds including compilation on Apple silicon. The times below are Kani's individual verification times. See [the trial](kani.md) for assumptions and the original controls. Each new control was a single temporary source mutation in a separate copy under `target/`. All nine failed at the property assertion. Ordinary builds exclude every proof.

| Kani property | Bound | Unwind | Seconds | Control or scope |
| --- | --- | ---: | ---: | --- |
| `bounded_replenishments` | Four bursts, C=5..9, T=16..17 | 9 | 29.10 | Queue bound and capacity |
| `foreground_windows` | Four running ticks, C=2..3, T=4..5 | 5 | 21.28 | Optional one-tick sleeps |
| `ready_bitmap` | Two items and one level change | 2 | 8.96 | Bitmap and top level |
| `copy_rights` | Two slots, arbitrary 32-bit masks | 65 | 13.53 | Duplicate permission and subset |
| `stale_after_reuse` | Two slots, one removal and reinsertion attempt | 65 | 23.62 | Generation and retirement |
| `account_arithmetic` | One valid-state transition, u64 | 2 | 0.94 | Wide reference arithmetic |
| `share_arithmetic` | One transition, u16 limits and u32 requests | 2 | 0.34 | Wide reference arithmetic |
| `quota_closure` | One grant, two charge/refund steps and closure | 3 | 0.39 | Conservation |
| `equal_level_fifo` | Three tail insertions and head removals, any level 1..63 | 4 | 2.15 | Make the new tail the head |
| `consecutive_burst_windows` | Three full C-tick bursts, 2 <= C <= 8, C < T <= 32 | 5 | 1.03 | Halve the period |
| `message_move` | One handle, two one-slot tables, any rights mask | 65 | 54.87 | Bypass the TRANSFER permission check |
| `two_children_close` | Any u64 limit split two ways, one charge each, both closure orders | 3 | 3.30 | Drop the final refund |
| `saturated_notification` | One OR and two takes, any initial bits and count | 2 | 0.025 | Replace the accumulated bits |
| `token_reuse` | One number, abandon and reuse with room for two counts | 2 | 0.46 | Reset the count on allocation |
| `token_retirement` | Last count of one number, optional abandonment | 2 | 0.21 | Omit the retirement increment |
| `rounded_coverage` | Any u64 address and length against u128 arithmetic | 2 | 0.24 | Accept an empty request |
| `forbidden_page` | One u16 page index, one u32 region start and u16 size | 3 | 0.10 | Reject right adjacency |

Equal offsets in consecutive full bursts must be at least T ticks apart. This covers 6 to 24 running ticks with immediate dispatch, exact stopping and no blocking, loans or interference. `message_move` assumes allocation succeeds and excludes queueing, rollback and multiple handles. The token proofs seed counts with `skip_to`; they exclude concurrent replies. The device checks cover interval arithmetic, excluding firmware parsing and page-table installation.
