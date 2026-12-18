# Bounded checks of kcore

The December 17 review, section 2.7, suggested checking small protocol transitions separately from boot tests. The two-CPU timeout in #503 motivates wake checks. The LPI deadline in #516 and the placement observations in #928 involve hardware timing and service policy outside these models. A passing model gives evidence up to its stated bound. It cannot establish the cause of a particular timeout.

## Host tool

Use [Loom 0.7.3](https://docs.rs/loom/0.7.3/loom/) (MIT, Rust 1.73 minimum) for small systematic explorations. Its replacement atomics distinguish relaxed publication from release/acquire and support sequentially consistent fences. [Limitations](https://github.com/tokio-rs/loom#unsupported-features) include weaker modelling of sequentially consistent loads and stores, and incomplete load buffering. Interpret reports against the source memory orders. This is no model of the AArch64 instruction stream.

[Shuttle 0.9.12](https://docs.rs/shuttle/0.9.12/shuttle/) (Apache-2.0) offers randomized scheduling with a selectable iteration budget for wider scenarios. Its [atomic API](https://docs.rs/shuttle-std/0.1.7/shuttle_std/sync/atomic/) treats all accesses as sequentially consistent and fences as no-ops. That would hide a relaxed publication control. Both tools require explicit instrumentation: ordinary `core` atomics, device accesses and assembly remain invisible.

Cargo locks Loom as a `cfg(loom)` development dependency. With the pinned Rust 1.98.1 on Apple silicon the first `RUSTFLAGS='--cfg loom' cargo test -p kcore --lib --no-run` took 6.96 s. `cargo tree --locked -p kcore --target aarch64-unknown-none-softfloat -e normal` lists only `abi` and `kboot` below `kcore`. The workspace licence check follows normal dependencies for shipped code.
