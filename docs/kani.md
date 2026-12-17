# Kani on kcore (#959)

Run from the workspace root on the host. The trial used Apple silicon and Kani 0.68.0.

```sh
cargo install --locked kani-verifier --version 0.68.0
cargo kani setup
cargo xtask kani
# One harness:
cargo kani -p kcore --harness foreground_windows --output-format terse
```

The shortcut runs `cargo kani -p kcore --output-format terse`. It stays outside `cargo xtask ci`. Cargo built the launcher with the repository's Rust 1.98.1 in 8.22 s. Kani installed nightly-2026-08-21 alongside it through rustup. Setup took 21.27 s on retry after a disk-space interruption; the retry reused downloads. The repository pin stays unchanged.

## Bounds and results

All six passed together in 40.16 s wall time. Times below are Kani's verification times from that run. Unwinding checks stayed enabled.

| Harness | Model | Unwind | Seconds |
| --- | --- | ---: | ---: |
| `bounded_replenishments` | C=5, T=16; four one-tick bursts with independent one- or two-tick sleeps. Check length at most four and total amount five after each split, including the full-queue merge. | 9 | 7.67 |
| `foreground_windows` | C=2, T=4; four foreground ticks. After each tick stay ready or block for one tick. Wait for the head when exhausted. Check every four-tick window and the queue bound. | 5 | 5.83 |
| `ready_bitmap` | Two items, arbitrary levels 1 through 63. Push tail, push head, move the first item, remove both in reverse insertion order. Check the exact mask, an arbitrary head at 0 through 63 and `top()` at every boundary. | 2 | 7.30 |
| `copy_rights` | One live source, one copy attempt, two slots in one 64-entry chunk. All pairs of 32-bit masks. Check `get_as` with DUPLICATE and requested rights, the test helper `duplicate`, stored rights and denial. | 65 | 13.33 |
| `account_arithmetic` | One charge, refund, return of free space or final return from any valid balance, all u64 limits and amounts. Compare with u128 arithmetic. | 2 | 1.16 |
| `share_arithmetic` | Same transition, u16 balances and limits, u32 requests, u64 reference arithmetic. | 2 | 0.32 |

## Limits

The window check measures the distance from each foreground tick to the tick C runs earlier. A distance below T puts C+1 ticks in one window. This requires immediate dispatch, timely replenishment and exact stops. Background time, loans, overruns and interference are outside the model. The existing budget test with C=14, T=27 and 13 ticks of interference shows why the unrestricted claim fails: 27 foreground ticks fit in one period.

I stopped a combined 12-tick model after five minutes and a six-tick variant after three minutes. CBMC reached about 9 and 13 GiB resident respectively. Splitting out the full queue and stepping between foreground ticks kept both checks small. Neither stopped run gave a verdict.

Kani treats atomics sequentially. The scheduler check covers the ready queue's choice, excluding concurrent readers, running threads and cleanup arbitration. The handle proof covers the kcore access check and test copy path; kernel callers choose their own required mask and rights for `insert`. Quota steps assume `used + returned <= limit`, refunds at most `used`, and zero usage for final return. Host tests cover invalid calls that deliberately panic.

Kani reported unsupported caller locations and foreign functions outside the verified paths. Its nightly also warned about unstable features, trailing semicolons in ABI macros and deprecated `fetch_update`. These warnings did not block verification.

Adopt a separate nightly run and try two more small properties: stale handle rejection after one reuse and conservation across quota closure. Keep longer scheduling histories in the host tests given the memory cost above.
