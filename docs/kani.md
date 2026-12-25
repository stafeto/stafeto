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

The nightly workflow installs Kani and runs `cargo xtask kani` in `nightly-stress`. After setup, run that group locally with `cargo xtask ci --group nightly-stress` from the workspace root. A missing verifier or failed proof fails the group. Allow about two minutes and 3.9 GiB for the proofs: all eight passed in 117.40 s wall time with a maximum resident set size of 3.88 GiB (4,168,024,064 bytes, macOS `/usr/bin/time -l`). Times below are Kani's verification times from that run. Unwinding checks stayed enabled.

| Harness | Model | Unwind | Seconds |
| --- | --- | ---: | ---: |
| `bounded_replenishments` | C=5 through 9, T=16 or 17. Four bursts and three intervening sleeps of one or two ticks each, total use below C (768 traces). Check length at most four and total amount C after each split. After the fourth, all four slots are occupied and the remnant is immediately available. | 9 | 28.49 |
| `foreground_windows` | C=2 or 3, T=4 or 5; four foreground ticks. After each tick stay ready or block for one tick (64 input combinations). A budget that runs out at a block has its event armed at the head, and the replenishment may come while the thread waits. Wait for the head when exhausted. Check every T-tick window. | 5 | 21.31 |
| `ready_bitmap` | Two items, arbitrary levels 1 through 63. Push tail, push head, move the first item, remove both in reverse insertion order. Check the exact mask, an arbitrary head at 0 through 63 and `top()` at every boundary. | 2 | 7.23 |
| `copy_rights` | One live source, one copy attempt, two slots in one 64-entry chunk. All pairs of 32-bit masks. Check `get_as` with DUPLICATE and requested rights, the test helper `duplicate`, stored rights and denial. | 65 | 12.82 |
| `stale_after_reuse` | Two occupied slots, one removal and one insertion attempt. Every live generation from 1 to 2^48-1. Check reuse or retirement, rejection by `get` and `get_as`, and the other live slot. | 65 | 23.38 |
| `account_arithmetic` | One charge, refund, return of free space or final return from any valid balance, all u64 limits and amounts. Compare with u128 arithmetic and check the closed flag. | 2 | 0.91 |
| `share_arithmetic` | Same transition and closed flag check, u16 balances and limits, u32 requests, u64 reference arithmetic. | 2 | 0.32 |
| `refund_through_conserves` | One late refund from any valid balance, open or closed, all u64 limits and amounts; the parent holds `limit - returned` before and after. | 2 | 2.32 |
| `quota_closure` | One parent grant, two charge attempts each followed by a valid refund, free return, rejected charge, partial and remaining refunds, final return. Repeat both returns to check idempotence. All u64 grants and request sizes. | 3 | 0.37 |

Run `cargo kani -p kcore --features FEATURE --harness HARNESS` for each deliberate break. `break-budget-full-queue-delay` passed the original checks for length and total amount. It now fails `bounded_replenishments` at `capacity(now) == c - used` (#744). Both `break-budget-merge-always` and `break-budget-short-period` fail the tick-distance assertion in `foreground_windows`. `break-budget-blocked-no-event` fails its assertion that the event of a budget that ran out at a block stands at the head.

## Extended checks

The [verification inventory](verification.md) gives the nine additional bounds, times and negative controls. The full set now has 18 proofs. `consecutive_burst_windows` trades arbitrary blocking for a longer horizon. `message_move` covers one transfer check, reservation, removal and insertion on two real tables. The [message path](../kernel/src/syscall/messages.rs#L255-L261) also validates descriptors, checks room and handles delivery errors outside this model. `two_children_close` checks sibling grants and both orders of final refund. The limits below describe the harnesses of the first table.

## Limits

The window check measures the distance from each foreground tick to the tick C runs earlier. A distance below T puts C+1 ticks in one window. This requires immediate dispatch, timely replenishment and exact stops. Background time, loans, overruns and interference are outside the model. The existing budget test with C=14, T=27 and 13 ticks of interference shows why the unrestricted claim fails: 27 foreground ticks fit in one period.

I stopped a combined 12-tick model after five minutes and a six-tick variant after three minutes. CBMC reached about 9 and 13 GiB resident respectively. Splitting out the full queue and stepping between foreground ticks kept both checks small. Neither stopped run gave a verdict.

Kani treats atomics sequentially. The scheduler check covers the ready queue's choice, excluding concurrent readers, running threads and cleanup arbitration. Quota steps assume `used + returned <= limit`, refunds at most `used`, and zero usage for final return. Host tests cover invalid calls that deliberately panic.

Property 3 covers the kcore access check `get_as` and the test helper `duplicate`. The [kernel copy path](../kernel/src/syscall/handles.rs#L49-L52) builds `needed = Rights::DUPLICATE | rights`, checks the lookup and passes `rights` to `insert_handle`. That composition and handle transfer through messages are outside the proof.

The reuse proof seeds the first live slot directly at a symbolic generation. The maximum generation retires the slot and the full table rejects insertion. Earlier generations reuse that index with another object of the same type and rights. Multiple reuses, other indices and table teardown interleavings are outside this check.

The closure proof follows one `Account` grant. At the free return, the parent retains exactly the outstanding charge. Later refunds stay reserved until the final return, so the intermediate balance includes those pending refunds. The two returns sum to the original grant and leave the parent fully refunded. Multiple children, longer histories and `Share` closure sequences are outside this proof.

Kani reported unsupported caller locations and foreign functions outside the verified paths. Its nightly also warned about unstable features, trailing semicolons in ABI macros and deprecated `fetch_update`. These warnings did not block verification.

Keep longer scheduling histories in the host tests given the memory cost above.
