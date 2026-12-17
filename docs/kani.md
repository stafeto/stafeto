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

All six passed together in 74.64 s wall time with `cargo kani -p kcore`. Times below are Kani's verification times from that run. Unwinding checks stayed enabled.

| Harness | Model | Unwind | Seconds |
| --- | --- | ---: | ---: |
| `bounded_replenishments` | C=5 through 9, T=16 or 17. Four bursts and three intervening sleeps of one or two ticks each, total use below C (768 traces). Check length at most four and total amount C after each split. After the fourth, all four slots are occupied and the remnant is immediately available. | 9 | 28.55 |
| `foreground_windows` | C=2 or 3, T=4 or 5; four foreground ticks. After each tick stay ready or block for one tick (64 input combinations). Wait for the head when exhausted. Check every T-tick window. | 5 | 21.23 |
| `ready_bitmap` | Two items, arbitrary levels 1 through 63. Push tail, push head, move the first item, remove both in reverse insertion order. Check the exact mask, an arbitrary head at 0 through 63 and `top()` at every boundary. | 2 | 6.95 |
| `copy_rights` | One live source, one copy attempt, two slots in one 64-entry chunk. All pairs of 32-bit masks. Check `get_as` with DUPLICATE and requested rights, the test helper `duplicate`, stored rights and denial. | 65 | 13.05 |
| `account_arithmetic` | One charge, refund, return of free space or final return from any valid balance, all u64 limits and amounts. Compare with u128 arithmetic and check the closed flag. | 2 | 0.89 |
| `share_arithmetic` | Same transition and closed flag check, u16 balances and limits, u32 requests, u64 reference arithmetic. | 2 | 0.31 |

Run `cargo kani -p kcore --features FEATURE --harness HARNESS` for each deliberate break. `break-budget-full-queue-delay` passed the original checks for length and total amount. It now fails `bounded_replenishments` at `capacity(now) == c - used` (#744). Both `break-budget-merge-always` and `break-budget-short-period` fail the tick-distance assertion in `foreground_windows`.

## Limits

The window check measures the distance from each foreground tick to the tick C runs earlier. A distance below T puts C+1 ticks in one window. This requires immediate dispatch, timely replenishment and exact stops. Background time, loans, overruns and interference are outside the model. The existing budget test with C=14, T=27 and 13 ticks of interference shows why the unrestricted claim fails: 27 foreground ticks fit in one period.

I stopped a combined 12-tick model after five minutes and a six-tick variant after three minutes. CBMC reached about 9 and 13 GiB resident respectively. Splitting out the full queue and stepping between foreground ticks kept both checks small. Neither stopped run gave a verdict.

Kani treats atomics sequentially. The scheduler check covers the ready queue's choice, excluding concurrent readers, running threads and cleanup arbitration. Quota steps assume `used + returned <= limit`, refunds at most `used`, and zero usage for final return. Host tests cover invalid calls that deliberately panic.

Property 3 covers the kcore access check `get_as` and the test helper `duplicate`. The [kernel copy path](../kernel/src/syscall/handles.rs#L49-L52) builds `needed = Rights::DUPLICATE | rights`, checks the lookup and passes `rights` to `insert_handle`. That composition and handle transfer through messages are outside the proof.

Kani reported unsupported caller locations and foreign functions outside the verified paths. Its nightly also warned about unstable features, trailing semicolons in ABI macros and deprecated `fetch_update`. These warnings did not block verification.

Adopt a separate nightly run and try two more small properties: stale handle rejection after one reuse and conservation across quota closure. Keep longer scheduling histories in the host tests given the memory cost above.
