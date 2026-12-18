# Bounded checks of kcore

The December 17 review, section 2.7, suggested checking small protocol transitions separately from boot tests. The two-CPU timeout in #503 motivates wake checks. The LPI deadline in #516 and the placement observations in #928 involve hardware timing and service policy outside these models. A passing model gives evidence up to its stated bound. It cannot establish the cause of a particular timeout.

## Host tool

Use [Loom 0.7.3](https://docs.rs/loom/0.7.3/loom/) (MIT, Rust 1.73 minimum) for small systematic explorations. Its replacement atomics distinguish relaxed publication from release/acquire and support sequentially consistent fences. [Limitations](https://github.com/tokio-rs/loom#unsupported-features) include weaker modelling of sequentially consistent loads and stores, and incomplete load buffering. Interpret reports against the source memory orders. This is no model of the AArch64 instruction stream.

[Shuttle 0.9.12](https://docs.rs/shuttle/0.9.12/shuttle/) (Apache-2.0) offers randomized scheduling with a selectable iteration budget for wider scenarios. Its [atomic API](https://docs.rs/shuttle-std/0.1.7/shuttle_std/sync/atomic/) treats all accesses as sequentially consistent and fences as no-ops. That would hide a relaxed publication control. Both tools require explicit instrumentation: ordinary `core` atomics, device accesses and assembly remain invisible.

Cargo locks Loom as a `cfg(loom)` development dependency. With the pinned Rust 1.98.1 on Apple silicon the first `RUSTFLAGS='--cfg loom' cargo test -p kcore --lib --no-run` took 6.96 s. `cargo tree --locked -p kcore --target aarch64-unknown-none-softfloat -e normal` lists only `abi` and `kboot` below `kcore`. The workspace licence check follows normal dependencies for shipped code.

## Two participants

`python3 tools/interleave.py` compiles the current ring methods from `kernel/src/cmd.rs`, `ring` and `poll` from `kernel/src/idle.rs` and `Grace` from `kcore/src/qsbr.rs` into a temporary test module. It changes atomic imports, constant initializers and test switches. Source delimiters and replacements must match. The notification test calls `kcore::notify` directly under one model mutex representing the object lock. All four cases use Loom's default exploration without a preemption cutoff. Times include one warm test process per row. The suite with the four expected failures took 2.34 seconds with cached dependencies.

| Property | Bound | Seconds | Detected control (`break-model-` prefix) |
| --- | --- | ---: | --- |
| `command_fifo`: receive both commands once in publication order | Two slots, two pushes, one racing pop, drain after join | 0.008 | `ring`: relaxed tail publication |
| `idle_wake`: the target observes the bell or the writer requests an SGI | One sender, one poll at the expiry boundary | 0.006 | `bell`: separate load and bit set |
| `notification_union`: receives preserve both bits and exactly two posts | One slot, two posters, one racing take and final drain | 0.004 | `notify`: skip the merge |
| `grace_period`: a passing grace period observes the reader's completion | Two active CPUs, one retirement, one mark each, final idle | 0.009 | `grace`: omit the second CPU |

The ring assumes a single writer and a single reader; the drain after join takes over the reader role. The idle hook records the SGI decision and holds the timer fixed. The model excludes timer policy, interrupt delivery, repeated wraps, lock implementation, idle re-entry into a read section, pointer reclamation and allocator reuse. Each control must fail at its named assertion; a compilation failure fails the suite.
