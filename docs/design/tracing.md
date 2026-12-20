# Tracing: kernel and service timelines

Design for [#953](https://github.com/stafeto/stafeto/issues/953) (Perfetto, 0.9.0) and [#952](https://github.com/stafeto/stafeto/issues/952) (OpenTelemetry, 1.0.0). The baseline below describes existing code. The remaining sections specify the implementation.

Start with one question: while nginx waited for a page, was the datafs worker runnable, waiting for a device, or executing? Put the client's blocked interval, server work, queue depth, interrupt delivery and actual CPU dispatch on one time axis. A cache hit should show the file operation with no device read. A long ENA switch pass should show how much work it accepted and where it stopped.

First capture a long switch pass on AWS and profile the nginx-fast worker. Each phase gives one snapshot, encoded in the guest after the load. Detailed IPC reconstruction follows separately. Live reading belongs to #952. Keep transport and symbol lookup out of the recording path.

```text
per-CPU kernel rings -> object_info portions --+
                                              +-> guest traced: validate, merge, join
per-writer user rings -> read-only mappings ---+      |                       |
                                                     v                       v
                                              one .pftrace (#953)     sampled OTLP (#952)
                                                     |
                                              bench artifact on Mac
```

## What the tree provides

At `1bdc03d2f` there are two distinct kernel switches. This matters for both cost and coverage.

| Source | What a reader can establish today |
| --- | --- |
| Kernel `trace`, [log.rs](../../kernel/src/log.rs) | Formatted syscall number and thread, switch and interrupt entries in the kernel log. Formatting and a ring lock are part of that path. There is no matching syscall end here. |
| Kernel `stamps`, [stamps.rs](../../kernel/src/stamps.rs) and [Ring](../../kcore/src/stamps.rs) | IRQ entry, READY with cause and target CPU, RUN with duplicate suppression, SGI send/receive, WFI in/out and conditional HOLDER observations. A reply wake or holder observation alone cannot identify both endpoints of every accepted call. |
| [lib/trace](../../lib/trace/src/lib.rs), [POSIX layer](../../lib/posix-abi/src/tracing.rs) | `on` enables 32,768 two-word slots (512 KiB). Writers reserve via a shared relaxed increment, then store ticks and a valid bit with point and key. POSIX lazily allocates and registers an exit dump of up to 12,288 records. A reservation can precede publication. |
| [netd dump](../../services/netd/src/kdump.rs), [net-trace](../../xtask/src/net_trace.rs) | `posix-net stat` drains text in parts; the first kernel portion freezes the rings. Worker exit supplies more `tr` lines. `show` joins frames by client port and low 16 bits of TCP end sequence or ACK, with temporal heuristics for loose events. Useful for old logs; collisions, retries and batching limit causal claims. |

Today's `lib/trace` also performs a shared `LAST.swap` for its silence log. The new per-writer rings omit both shared operations.

## Build options

The "trace rings" in both issues are kernel `stamps` rings. The `trace` image option never enables kernel `trace`. Include instrumented packages and `traced`, preserve the [console workflow](../debugging.md#time-stamps-of-the-kernel) and old IDs, and reject mismatched point dictionaries. #953 has no OTLP dependency.

| Image | Kernel features and coverage | `cargo xtask net-trace run` | `cargo xtask aws bench` |
| --- | --- | --- | --- |
| Timing | `stamps`: today's seven points | `--perfetto` | `--trace` |
| Detail | `stamps,stamps-detail`: syscall, fault, timer, deferred copy and OBJ | `stamps-detail-probe` | Separate detail image for focused probes |
| Profile | `stamps,stamps-pc`: add the independent PC sampler | `--profile` | `--profile` |

Compile out entire call sites including argument evaluation, per-thread state, sampler deadlines, mapping descriptors and registration hooks in plain builds. Gate dependencies, init entries and image contents at build time too. Check feature unification and use the section comparison below as the release gate.

## Capture contract

### Kernel

Keep 8,192 records per CPU, 16 bytes each, 128 KiB allocated at boot. Word 0 is `CNTVCT_EL0`; word 1 has key bits 0..31, point 32..39, CPU 40..47, spare bits zero. The owner writes with interrupts masked, stores two words and publishes the next absolute head with release. Overflow replaces the oldest slot. No reader can slow the writer. A missing ring is a missing source.

Use [stamps_read](../../lib/rt/src/sys.rs) and [INFO_STAMPS](../../kernel/src/syscall/info.rs) with a message buffer and a system resource carrying `KSTATS`. Discover online CPUs through `INFO_CPU`. For each ring keep a private absolute cursor `first`, initially zero for retained history. Today's event read uses `x2 = cpu << 48 | first`, with the freeze flag clear.

1. Read at most 60 records (960 bytes). Validate `torn <= count <= 60`, `count <= next <= head` and monotone heads within a boot. The first returned index is `next - count`.
2. Count skipped indices before that start and discard the leading `torn` slots, including the slot a writer may be replacing. Emit a gap for both losses. Advance to `next` even when the whole portion was torn. A backwards cursor starts a new epoch with a gap.
3. Visit sources round-robin, one portion per turn, up to the captured head. `traced` drops its own thread's events at decode. Never chase a moving head in a kernel call.

The torn count is conservative even after freeze: a full ring can lose its oldest slot to the possible in-flight write. Separate pre-window overwrite from loss inside the selected request. Require intact coverage between its first and last events; retain both counts in the manifest.

### One cut per phase (#953)

Today `Ring::freeze` permanently clears each write mask. A level-2 thread can starve throughout a saturated one-vCPU run. Replace the write-mask test in `push` with a comparison against one kernel stop value shared by all event and sample rings. Drop ticks at or past the stop using the timestamp already in hand (one or two extra instructions). Extend `object_info(STAMPS)` with a privileged control operation accepting a future tick, now or `u64::MAX` (running). Program writers compare their own ticks against the same value on a gate page. Only the controller and the designated `netd` switch producer can write that page.

- **Deadline:** before load, set both stops to one future tick, for example 14 s into a 15 s run. No thread runs to perform the cut. Every CPU and program uses the same exclusive upper bound.
- **Event:** following the [switch-stamps pattern](../../services/netd/src/switch.rs#L609-L681), the switch records the end of the first qualifying pass and writes a single current counter value to the gate and kernel. Preserve the pass endpoints in the trigger metadata too. Use a control-only call with no batch copy. Keep the earlier stop if the deadline already won. Discard records at or past the selected tick during decode to cover publication skew. Flag a failed control call.
- **Re-arm:** after load and drain, save each source's end cursor, set both stops to running and start a fresh epoch. Keep boot-time rings and take one snapshot per bench phase. Disable competing legacy dumps.

Measure the overlap between switch TX and the retained kernel history before estimating records per response. A cut after the client stops can retain only the final accounting work.

### Services and programs

Before work starts, init hands out fixed, quota-charged memory objects. Give each participating thread one single-writer ring and give `traced` read-only views. Keep the point/key API. Size for 32 writers with 4,096 slots each (2 MiB of records plus headers). Register boot, service instance, process, thread number, role and source at startup. Bind each stream to its mapping. A child needs its own slot after fork; disable writes until bound. Skip nested writes and count drops. No first-use allocation, `atexit`, shared fetch-add, text or IPC on a point.

For #953 use two atomic words per slot, an absolute head and no sequence word. The mapping identifies the writer. Reserve the slot before filling it. After the stop and a grace period take a snapshot, treating the newest reservation of every ring as possibly torn. Discard it, check head stability and mark an unstable source incomplete. Keep boundary uncertainty separate from loss inside the selected window. Use a final guard stamp after a triggering pass so discarding the newest slot preserves its end.

Keep mappings alive through final drain. Treat every user header and record as untrusted: copy once, validate against fixed capacities, dictionary and capture time, bound indexing by reader-owned sizes and quarantine malformed sources. Death or restart ends a source epoch. No producer waits for a reader.

### Clock and merge

Use the same guest virtual counter in [karch](../../karch/src/timer.rs) and EL0 (`isb; mrs CNTVCT_EL0` in `lib/trace`). Capture the actual counter frequency, boot identity, build IDs and start/end tick anchors. Reject zero or disagreeing frequencies. The 24 MHz fallback belongs to archived text. Check inter-CPU skew with timestamped round trips before the load. Record the uncertainty; a counter tick is a time unit, independent of CPU frequency.

Merge by raw ticks with a heap holding one front per source. Preserve source order, break ties by source and absolute slot, and use an explicit causal edge to order tied endpoints where available. Never infer a cross-CPU dependency from a tie. Convert each timestamp once using `u128(delta_ticks) * 1_000_000_000 / hz` from the same origin. Mark regressions or inconsistent edges; retain raw ticks for diagnosis. On loss end affected joins as incomplete and resume at the next unambiguous boundary.

## Flat profile (953.B)

The [scheduler deadline](../../kcore/src/sched.rs#L1042-L1060) combines the round-robin quantum end, budget exhaustion and nearest program timer. These events are sparse and phase-dependent. With `stamps-pc` and sampling enabled, add a fourth deadline per CPU. Use a per-CPU shift register to spread successive intervals uniformly over 0.5-1.5 ms (mean 1 ms), avoiding phase lock to 1 ms budgets.

Take a sample only when the visit began with an interrupt from EL0 and the sampling deadline was due at entry. Record the saved return PC and interrupted thread number. [Interrupt polling](../../kernel/src/interrupt.rs) can happen later on kernel exit. Count missed deadlines separately as kernel, idle or deferred; never attribute a stale frame to a later poll. Skip missed intervals without a catch-up burst. No unwinding or symbol lookup in the kernel.

A millisecond-scale event tail holds too few samples. Allocate a separate `kcore::stamps::Ring` of 16,384 records (256 KiB) per CPU. Word 0 holds ticks; word 1 packs PC in bits 0..47 and thread number in 48..63. Assert at build time that [USER_END](../../kcore/src/layout.rs#L16) is at most 2^48. Add a ring selector bit to `INFO_STAMPS` and use the common stop value. At 1 kHz this retains about 16.4 s, enough for the 15 s ceiling phase at the mean rate. Report actual overwrites and phase coverage.

The tree supplies neither ELF build IDs nor per-process load maps. Register an image table with `traced` at process start and every library load: ELF object name, file SHA-256 from the system image, base and length. Publish changes through preallocated registration memory while the reader sleeps. Keep mapping lifetimes for unload and reuse. After the cut include the table in the manifest and fold samples into `(thread, object, offset, count)` lines. Count unresolved samples in the denominator. The Mac checks hashes and resolves offsets with ELF files from the exact build. Manifest build IDs identify the image build independently of ELF metadata.

Allow one extra timer visit per period (estimate 0.5-2 us on N1, measure first) and one sample record. In the profile response analysis add `ceil((w + J) / 0.5 ms) * C_s` for window `w`, release jitter `J` and worst sampler visit including its record `C_s`. Keep sampled runs out of throughput medians.

## Events and causality (953.C)

### Kernel detail observations (B1)

Decision: `2026-12-20-stamps-detail-decision.md`, amended December 20, kernel specification 16.5. Only the kernel sees the final return to EL0 after a blocking call, fault handling, timer removal, deferred copying and ticket lock boundaries. The optional `stamps-detail` feature implies `stamps`. It retains the existing `KSTATS` authority, record format, cursors, freeze and deadline semantics. Allocate 16,384 records per CPU at boot. Keep the ordinary 8,192-record ring unchanged.

| Point | Key bits, low first | Boundary |
| --- | --- | --- |
| 8 SYS_IN | thread 0..15, SVC number 16..31 | SVC entry tick before dispatch; save number plus one in a u32 |
| 9 SYS_OUT | same | final exit tick after continuation and park checks; clear pending, discard on death |
| 10 FAULT | thread 0..15, EC 16..21, abort FSC 22..27, data write 28, delivered 29 | after deciding whether to enter the program handler |
| 11 TIMER | level 0..5, removed 6..8 including dying timers, repeat 9, elapsed ticks 10..31 saturated | after the heap lock is released |
| 12 COPY | receiver 0..9, sender 10..19, bytes 20..29 | after deferred copying beyond the register prefix |
| 13 OBJ | elapsed ticks 0..23 saturated, kind 24..29 | before taking the ticket through the clock read after unlock |

Free bits are zero. Preserve `last_run` and monotonic time. Omit addresses, registers, message data and handles. The sole B1 exception inside OBJ saves the creation number in `stamp_index` before publishing the thread. COPY reads the immutable numbers after release. The host marks reuse as unknown pending B2 lifetime records. Store the OBJ start on this CPU before acquisition. Follow `unlock_held` with a compiler fence and a separate writer. On multiple CPUs subtract ticket wait by moving the start forward to the latest observed release by another CPU in this interval. Incomplete history limits that estimate. Display saturated durations as lower bounds. Pair calls across CPUs by live thread and number; discard on gaps, reuse and conflicting entry.

Compare same-base icount maxima per kind with a tolerance of 16 instructions. Keep the 4,000 hold, 3,800 cleanup and existing B limits. The extra instruction budget between polls is 110 plus 44 per acquisition. Check executable sections of normal, ktest, stamps and stamps-pc builds against the base. Measure the retained window at load and revisit sizes below 5 ms.

### Checking B1

Run `cargo xtask stamps-detail-probe` for the same-run comparison and
`cargo xtask detail-breaks` for the controls. The EL0 tests read the
history through `object_info(INFO_STAMPS)` with `KSTATS` on one CPU.
The stress case retains the last 15,800 records to leave room for the
reader's own calls. An initial unmatched return can precede the left
edge of the capture. The test completion trap ends at the cut. Thread
and process exit can lose a pending call. A direct handoff may lack
READY, so the receive test requires a sender entry and the subsequent
receiver RUN before the receive return.

The early-return control failed that receive test. Resetting `last_run`
repeated RUN for the null call. A stale exit timestamp broke ordering.
Moving the writer inside MemMap raised the hold from 3,914 to 3,957.
Adding 64 instructions after release raised `threads_ready` to 3,307
against 3,250. The shared `pc-identity-break` control (`break-pc-text`)
covers both detail and PC builds. It changed 192,524 executable bytes to
192,664. The COPY test returns the receiver's number between scheduling
and flushing a 960-byte copy. Reading the live number loses that record.
See the [path inventory](../non-preemptible-paths.md) for the
same-run limits and results.

`net-trace show` decodes the keys. Perfetto links syscall boundaries
across CPU changes within a capture, leaves incomplete calls as instants
and uses a separate OBJ track per CPU. The live reader counts matched
calls and discarded boundaries. It requires matching process serials
and drops uncertain pairs around ring loss. A thread number reused
within one process has no generation in B1. A new entry supersedes a
pending one; exact lifetime boundaries require B2.

For the one-CPU nginx-fast ceiling probe:

```sh
STAFETO_TRACE=1 STAFETO_STAMPS_DETAIL=1 cargo xtask net-bench run \
  --systems f1s --workloads w1 --phases rounds --cpus 1 \
  --rounds 1 --max-rounds 1 --ceiling 10 --trace
```

The detail run schedules `posix-net stat` halfway through the load to
freeze the switch and kernel rings. Its console work perturbs the run.
The first capture after shutdown retained 4.363 ms and no switch TX.
With the earlier cut, `net-trace show` saw 16,383 kernel records in
22.886 ms and 627 distinct TX keys (26.13 records per reply key).
The estimate assumes one key per response. The low 16 bits of a TCP
acknowledgement can wrap and a response can cross the window edge.
This is a single local guest measurement before the COPY retirement
change. It establishes no hardware throughput bound.

### Endpoint observations (B2, reserved 14..21)

Reserve CALL, CALL_DIRECT, ACCEPT, REPLY, CANCEL, IRQ_END, THREAD_START and THREAD_END in that order. Attachment of up to four detail triples per IPC interval belongs to B2.

### Live program observations (#952)

In the live probe image init owns one zeroed page for the lifetime of
the boot. Its loader maps the page directly into `net` (read/write)
and `traced` (read only), using handles narrowed to the access of each
mapping. Neither program receives a transferable handle. Before starting
the reader, init requires a write upgrade to fail with `AccessDenied`.
The loader fails closed on address conflicts. No kernel change is needed.

Each of the two stack owners mirrors the interval between its request
begin and end points into its own 64-slot lane. A slot contains an
absolute sequence and two counter ticks. Invalidate before overwriting,
publish the sequence after both fields, then advance the head. Use
sequentially consistent atomics for all these operations and both reader
checks. Continue the head on service restart. No payload, handle or
packet key enters the page. Writers never wait for the exporter.

Under its existing budget the exporter takes at most 64 observations per
lane per pass. Keep the newest suffix, count overwritten and inconsistent
slots, and never spin on a writer. On one CPU, merge each interval once
at its beginning. The first observation within 100 us of the initial
serving RUN must agree with the open call's thread and process serial.
Interrupts, idle and gaps discard dispatch evidence. Keep the interval
on the open call until reply or expiry. A later wake cannot supply a
replacement. Emit a `netd.request` child only for a named `net` serve
containing the interval. The lane comes from the page and the thread
from RUN; the collector checks a stable one-to-one mapping during the
probe. The kernel exposes no thread index to the writer. Suppress this
join on multiple CPUs. Keep the existing sender and span limits.

Init waits for worker teardown before relaunch. A watchdog kill uses
synchronous `process_kill`; a failed kill blocks reuse of the writer
mapping. Ordinary termination arrives through the exit notification.

For libc, provision a distinct page per opted-in process through the
process service, charge pages against a fixed pool, bind the registration
to the process serial and revoke it on exit or exec. Fork needs a fresh
registration before recording. Allocate separate bounded lanes to
threads and reject excess writers. The prototype covers netd alone.

The [accept and reply paths](../../kernel/src/channel/message.rs) know both endpoints. Add point IDs while preserving record size. A [channel](../../kernel/src/channel/mod.rs#L72-L103) has no number. `Channel::server` can be stale; encode `NO_SERVER` as unknown. Never log raw handles, reply tokens or pointers in IPC events.

| Proposed kernel point | Key and boundary | Added records |
| --- | --- | ---: |
| `THREAD_START`, `THREAD_END` | thread number16 at allocation and retirement | 1 each |
| `SYS_IN`, `SYS_OUT` | thread16, syscall16 at dispatch and final return to EL0; retain pending state across blocking, fast handoff and long-call portions | 1 each |
| `CALL` | client16 and last acceptor16 at queued commit; flag the latter as a hint in the point dictionary | 1 |
| `ACCEPT` | client16 and exact receiver16 when a queued request is taken | 1 |
| `CALL_DIRECT` | client16 and exact receiver16 at direct delivery to a waiting receiver, including `fast_send` | 1 |
| `REPLY`, `CANCEL` | client16, actual responder16 or reason16 at terminal transition; split the two halves of `reply_receive` | 1 per terminal |
| `IRQ_END` | interrupt ID after handling, including SGI return; pair with existing IRQ or SGI entry | 1 |

The [thread table](../../kernel/src/thread.rs#L478-L490) supplies numbers without generations. Rings run from boot, so a long-lived service's start usually falls outside the tail. `traced` counts lifetimes from start/end events within the window. After the cut it obtains thread and process names in user space from participant registrations and the process service, with no kernel scan. Show an unknown thread by number and avoid attaching names across uncertain reuse.

**Program names in live spans (#952).** The live export labels each span with `process.executable.name` by way of process serials; the kernel holds no string. Under `stamps` each process takes a 32-bit serial from 1 when it is made (`stamps-pc` samples keep its low 16 bits). `object_info(STAMPS)` with `STAMPS_THREAD_PROCESS` (bit 43 of `x2`, thread number in `x3`) returns the serial of the process that holds the number now, 0 for a free number, and `object_info(PROCESS_SERIAL)` (kind 22, process handle with `MANAGE`) returns the serial of a process the caller made. Under the service feature `trace`, init takes the serial of its own process and of each running instance of its records and serves them with the record names (SERIALS, pairs), and the process service takes the serial of each child and serves serial, PID and name (SERIALS, triples). `traced` asks the kernel for the serial of a thread as it reads each record and keeps it in the record, maps the serial to a name at the export and asks the services again, at most every 100 ms, for a serial it does not know. A thread already free at the read leaves the attribute off and adds to `unnamed_free`; a serial no service knows adds to `unnamed_unknown`. The window of a reused thread number is the time between the ring write and the read, not the lag of the reader. The process service answers SERIALS to the superuser and to the record of init's table named `traced` only. The normal build carries none of it (the `.text` identity check covers the kernel, init and the process service). The kernel note is `tasks/2026-12-19-traced-names-kernel-decision.md` in the design repository.

Join `CALL -> ACCEPT -> REPLY` or `CALL_DIRECT -> REPLY` by the client's single outstanding synchronous send and an exporter-assigned ordinal. A cancellation can terminate either wait. Route by client even when a different worker replies. Separate queue wait, handling and reply-to-resume. Pair syscall boundaries by thread lifetime. End incomplete chains on exit, a second outstanding send or loss; invalidate all potentially affected joins after an unlocalised gap.

Give nginx a request ordinal per worker and bracket its request processing. Connect POSIX operations on that thread and a single outstanding file request to it. For asynchronous network work, carry a local descriptor generation between switch and stack stamps; use a frame key only as corroboration. A shared batch, pipelined requests or ambiguous retransmit yields a link with confidence or an unjoined event. Keep service CPU time distinct from elapsed request time. The in-process stack path can bypass a netd socket call; keep its worker and switch tracks.

**Message ABI through 1.0.0:** keep the current layout. A versioned envelope containing trace ID (16 bytes), parent span ID (8) and flags (1) rounds to 32 bytes at 8-byte alignment, half the register fast path. Mixed peers would need negotiation. Classify ambiguity by cause. On complete synchronous paths any ambiguity is a point or join defect. Shared rings and worker handoffs carry no IPC message: stamp both ends with a local work ID. Exclude loss and those paths from the propagation decision. Reconsider an envelope only if more than 5% of eligible message requests remain ambiguous after handoff instrumentation.

## Recording cost and points

**Measured when stamps landed:** about 20 instructions per record. Under `-icount` a null call grew from 365 to 373 instructions, a thread switch from 558 to 586, a fast send from 2,328 to 2,442 and a slow send from 2,558 to 2,705. VZ throughput was 0.98 times the plain image's.

**Warm-cache estimate:** at an illustrative 2.5 GHz, allow 12 cycles for counter and ordering, 8 for local state, gate and slot, 6 for packing and 6 for stores and publication. Both `K` and snapshot `U` total 32 cycles (12.8 ns). Allow 8 more for extracting fields: `k = u = 40` cycles. These are estimates, subject to cache misses and virtualization. The `isb` in the 12-cycle term is the main unknown on N1; measure it first.

Reuse [entry_started](../../kernel/src/sched.rs#L86-L94) for `SYS_IN` and IRQ entry from EL0 and the [return timestamp](../../kernel/src/thread.rs#L1364) for `SYS_OUT`. These boundaries need no extra counter read and agree with the kernel's user/system accounting. Count 28 cycles per reused timestamp in this model. A later polled IRQ uses its own time.

Use distinct begin/end point numbers. Each row below specifies a 32-bit key per record. Pair by writer and order unless an explicit queue ID is given. Add one `u` for each optional depth sample (queue8, depth24, saturate and flag overflow). Keep point IDs in a single generated dictionary. Reuse existing boundaries where possible; costs below count the full group.

| Producer and point | Fields, in recording order | Estimated cycles |
| --- | --- | ---: |
| nginx, POSIX, in-process stack | Request begin/end: ordinal32 each. Socket/epoll, pread and worker stack begin/end: operation16, local ordinal16 each. | 80 per pair |
| datafs | Read begin/end: local operation24, result or cache class8. For each device read: block low32, high32, wait begin/end with request24 and status8. Elapsed wait comes from ticks. | 80 per read plus 160 per device wait |
| NVMe | Submit/complete: queue16, command16 each; adjacent submit record for transfer length32. Driver interrupt observation: vector16, drained16. | 120 per command, 40 per interrupt |
| ENA | RX/TX submit and completion use distinct points: queue8, generation8, descriptor16. Driver interrupt observation: vector16, batch16. Mark polled completions explicitly. | 80 per descriptor lifetime, 40 per interrupt |
| netd switch and stack | Pass begin: reason8, queue8, pass16. End: accepted RX12, TX12, stop reason8. Handoff out/in: queue8, generation8, descriptor16. Retain existing frame points. | 80 per pass, 80 per handoff, 40 per guard or existing point excluding frame parsing |
| datafs worker dispatch | Enqueue/dequeue: work32 shared by front and worker; bind to the current file request. | 80 per handoff |
| layerd and pkgd | Step begin/end: job16, phase8, outcome8 (lookup, verify, map, publish). | 80 per step |
| init | Death, restart attempt, ready: service8, instance16, reason8. | 120 per successful restart |
| Timer sample | One dedicated record with ticks, saved PC and thread number. | 40 per sample plus the timer visit |

Count driver observations separately from GIC entry. One vector can service several completions. Retire descriptor IDs at completion, break correlations on reset, wrap ambiguity or duplicate submission. Use already decoded metadata; no extra MMIO, payload scan or traversal. At 2 million kernel points/s, `2e6 * 40 / 2.5e9 = 3.2%` of one illustrative CPU before any exporter work. Use separate timing, detailed IPC and PC profiles. Always pair a traced run with a plain baseline.

### Non-preemptible work and scheduling

The [path inventory](../non-preemptible-paths.md) currently lacks a stamps-build section. The implementing PR adds one. Apply these deltas relative to `stamps` alone. [put](../../kernel/src/stamps.rs#L87-L91) clears `last_run`. Self-records `SYS_IN`, `SYS_OUT` and `CALL` must preserve it so a null syscall returning to the same thread produces no extra RUN.

| Path | Additional work in that portion |
| --- | --- |
| Null call, same thread | Two boundaries with reused ticks, 56 cycles total. |
| Queued send, later receive, reply or interruption | One `k` each for commit, acceptance and terminal transition, respectively. |
| Immediate send including `fast_send` | One `CALL_DIRECT`, 40 cycles. |
| `reply_receive` | One terminal and at most one new acceptance, 80 cycles. |
| IRQ, SGI or timer | Detail: one end, 40 cycles. Profile: one sample on an eligible sampler visit, 40 cycles plus visit cost. |
| Thread allocation and retirement | One `k` each. Charge cancellation within an existing bounded cleanup step per cancelled client; cap emission to one cancellation per portion and mark further losses with a pending gap bit. |
| `object_info` | Existing portion copies at most 120 words plus metadata. Stop control updates one shared value regardless of CPU count; measure its call and gate store once per event cut. |

From plain, include existing READY, emitted RUN, HOLDER, IRQ entry, SGI and WFI points. A direct round trip in a steady `reply_receive` loop has four syscall boundaries (client in/out, receiver out/in), `CALL_DIRECT`, `REPLY`, two RUN and typically two READY: ten records, `4*28 + 6*40 = 352` cycles. Two extra observations such as SGI send/receive give twelve records and 432 cycles. Count actual handoffs and wakes in each path. Keep the writer free of scans, allocation, formatting, locks and I/O.

The [Replies stage](../../kernel/src/process/teardown.rs) uses `REPLIES_PORTION` to wake up to 24 clients per stamped section and 32 in an ordinary build. Each stamped wake records READY under OBJ. In the 512M `icount-stamps` test the old batch reached 4,152 instructions and the smaller batch reached 3,144 (#977). Keep the section within `CLEANUP_HOLD_MAX` (3,800): emit only one CANCEL and a pending-gap bit for the rest. Invalidate affected joins on that gap.

For #953 init starts `traced` at level and ceiling 2 without a reserved CPU or budget. From arming until the cut it stays blocked, holds no timer and makes no call. A bench command after load wakes it to drain and encode. No producer depends on it for IRQ acknowledgement, timer service, supervision, datafs completion or packet delivery.

In the [level map](../levels.md) the switch runs at 58 with 400 us/ms and stack workers have 200 us/ms. Recompute response bounds including recording, blocking, IRQs, loans and induced work. Check missed beats, IRQ latency, overruns and lower-level progress under saturation. Instruction counts under `-icount` bound the paths; times come from hardware. Measure warm and cold batches with recording off and on, reporting maximum and distribution.

## Guest output and retrieval (#953)

The shared decoder yields typed starts, ends, instants, counters, links and gaps with source, time, generation and confidence. Bound storage: 2 MiB user records, 128 KiB per CPU plus 256 KiB per CPU for profiling, a 4 MiB decoder arena and a 16 MiB guest file limit. Charge mappings, headers and output explicitly. Reserve space for a loss summary and end on a packet boundary. Close capture before writing through the measured filesystem.

Write a binary `Trace` stream of repeated length-delimited `TracePacket` fields. Use a stable nonzero `trusted_packet_sequence_id`, inline names, no incremental interning, and unique nonzero track UUIDs per capture. Set packet `timestamp` in guest boot nanoseconds and `timestamp_clock_id = 6` (BOOTTIME) using a boot anchor. If only a session origin is known, label times capture-relative and preserve the offset in metadata. Include a `ClockSnapshot` mapping boot to realtime only with a validated pair.

- Emit `TrackDescriptor` packets first: named CPU tracks, process and thread descriptors with synthetic IDs per lifetime, separate child tracks for independent work and a `CounterDescriptor` per queue or loss series.
- On CPU tracks use `TrackEvent` `TYPE_SLICE_BEGIN` and `TYPE_SLICE_END` for dispatch intervals, IRQ/SGI handling with paired ends and WFI. In timing and profile images show interrupt entries as instants. RUN is a dispatch observation; mark uncovered kernel time unknown. WFI measures sleep only.
- On thread tracks pair syscall boundaries, IPC send-to-reply waits, server handling and service passes. Keep overlapping asynchronous operations on distinct tracks. Use `TYPE_INSTANT` for READY, reply, cancellation, PC sample and loss. Connect endpoints using `flow_ids` and `terminating_flow_ids` on the corresponding events. Do not convert gaps to apparent latency.
- Emit `TYPE_COUNTER` with `counter_value` for sampled queue depth, dropped records and late events. Include trigger, frequency, feature set, source coverage, build IDs and loss counts in the file and a small manifest. Use a separate sample track restricted to the local profile.

See the Perfetto [packet](https://github.com/google/perfetto/blob/main/protos/perfetto/trace/trace_packet.proto) and [event](https://github.com/google/perfetto/blob/main/protos/perfetto/trace/track_event/track_event.proto) definitions. Write a private temporary file, close it and publish only the completed name and length with a SHA-256 digest. Use a per-run directory inaccessible to the web server.

**QEMU and VZ:** `STAFETO_TRACE=1 cargo xtask net-trace run --perfetto ...` selects a trace image, arms one window, waits for the manifest and pulls the binary via a restricted guest SSH command over the bench link. Where SSH is unavailable, request numbered, checksummed base64 chunks over the existing console after load, with explicit end and timeout. Save `run-id/trace.pftrace` beside the measurements. Keep `show` for archived logs.

**AWS:** the [stafeto server](../aws-bench.md#the-machines) has no way out and no port is open to the Mac. For `cargo xtask aws bench --trace` or `--profile`, the client pulls the file by private SSH. Send the trace or folded profile on its serial console using [the existing framing](../../xtask/src/aws_bench.rs#L167): numbered gzip and base64 records between `STAFETO-BEGIN` and `STAFETO-END`, at most 40 KiB of text each, paced 12 s apart. The Mac reads [get-console-output --latest](../../xtask/src/aws.rs#L1985), deduplicates parts, checks completeness and verifies length, SHA-256, boot and build IDs against the manifest. Reject missing or conflicting parts. Exclude instrumented rounds from throughput medians.

Limit each capture to 1 MiB compressed. If necessary `traced` shortens the window, re-encodes and records the reduction in the manifest. Keep the file in the Mac session directory under the raw bench retention rules. Leave no bench artifacts in AWS after `clean`. PC-bearing files need no separate approval within the bench. PCs never enter OTLP. Only if captures outgrow the limit should the operator consider an object store with client write permission.

## OpenTelemetry follow-up (#952)

### Live reader

Run at level 2, C=100 us per 10 ms, low=1, without a reserved CPU. Limit work per wake and sleep voluntarily after the allowance. At 2.5 GHz the 1% foreground share gives 25 million cycles/s, only 12.5 per record at 2 million/s. Expect loss. Account separately for higher-level network work and drop the exporter's own records during decode.

Use a write-in-progress sequence per user ring: publish odd before overwrite with a store barrier, publish even with release after the head. Copy a portion between acquire observations with a read barrier before the second. Accept only equal even values. Defer once on contention, then mark loss and advance to a validated watermark. Budget an extra 16 cycles per point for sequence publication and ordering, to be measured. Bound reordering to 2 ms and fixed storage. Late records become diagnostics. Expire active joins after 1 s, cap them at 4,096 and count evictions.

### Sender

Reuse the joins and clock conversion. Keep the guest sender behind a second opt-in. Implement a small bounded protobuf writer and a synchronous HTTP state machine with deadlines in a separate low-priority worker sharing the exporter allowance. A general async SDK would add a runtime to this image. Use a fixed schema subset and check encoded samples against an independent decoder.

1. Select roots deterministically by hashing a per-boot random seed and local request ordinal, initially 1 in 100. Keep the decision for descendants. Generate nonzero 16-byte trace and 8-byte span IDs. Use `ResourceSpans` by service instance, `ScopeSpans` by instrumentation source, then `Span` with parent, start/end Unix nanoseconds, bounded events, status and links. Use client/server spans for proven calls and links for shared work. Keep detailed scheduling in the local file.
2. Sample realtime between two counter reads at start and periodically. Use midpoint and half-width uncertainty. Reject unsynchronised time or a wall-clock step, start a fresh mapping and withhold spans crossing it. Never send boot-relative ticks as Unix time.
3. POST `ExportTraceServiceRequest` to `/v1/traces` with `application/x-protobuf` over authenticated HTTPS. Flush at 128 spans, 64 KiB or 250 ms, whichever comes first. Cap the queue at eight batches including in-flight work. Drop the oldest unsent batch on pressure, count losses by cause and reduce sampling. Keep producers independent of collector health.
4. Bound connect/write/read and response size. Parse `ExportTraceServiceResponse` on HTTP 200, count partial rejection without retry. Retry transport failures and 429/502/503/504 with jitter and `Retry-After` within a 30 s batch lifetime and three attempts. Drop permanent failures. A timeout can duplicate delivery; retain IDs. Open a circuit on repeated failures, probe after cooldown, never spool without limit.
5. Default to local only. Allowlist collector, service roles, operation enums, durations, counts and coarse status. Exclude PCs, addresses, block numbers, handles, tokens, request bodies, paths, TCP keys, peer identities and raw user labels. Isolate the sender from `KSTATS` and raw rings; feed it only validated, redacted batches. Require a trusted TLS transport or approved local relay before enabling egress. Apply explicit operator access, expiry and deletion policy to the more sensitive Perfetto file.

Protocol references: [OTLP](https://github.com/open-telemetry/opentelemetry-proto/blob/main/docs/specification.md) and [trace schema](https://github.com/open-telemetry/opentelemetry-proto/blob/main/opentelemetry/proto/trace/v1/trace.proto).

## Acceptance and deliberate breaks

| Check | Pass condition | Deliberate break and expected failure |
| --- | --- | --- |
| 953.A AWS timing, `c6g.medium` | A switch pass of at least 147 us in the file, CPU track showing who held the CPU, zero loss inside that window, matching SHA-256. | Corrupt one console part; reject the transfer. |
| 953.B AWS profile, `c6g.medium` | One ceiling phase yields at least 10,000 samples including at least 3,000 in the nginx-fast worker. Resolve at least 95% to functions. Require each thread's sample share within three percentage points of the corresponding process time counters, grouping threads by process for process-only totals. | Substitute a different ELF digest; reject the mapping. |
| Standard nginx, one HTTP request in QEMU | Use a fresh guest, one client, cold `/data` fixture and forced device miss. Verify response digest. Parse the file with Perfetto Trace Processor. Follow netd RX and stack, POSIX receive completion, nginx file read, IPC acceptance by datafs, worker handoff, device wait and completion, reply, POSIX write, stack TX and switch submit. Require matching IDs, ordered causal edges, balanced slices and zero loss. A receive may start before RX. | Suppress `ACCEPT` or `CALL_DIRECT` for datafs while retaining the reply. HTTP still succeeds; the required flow must fail. |
| nginx-fast, one HTTP request in QEMU | Require the same digest, ordering and loss checks through switch RX, consumer ring enqueue, worker dequeue, in-process stack RX, nginx request and file read, stack TX, consumer TX ring and switch submission. Match both handoffs by work ID. | Change the TX handoff ID only on dequeue. The response succeeds and the flow check fails. |
| Feature-off identity | Build pinned baseline and candidate twice in clean directories with identical tools, path remapping, source epoch, inputs and fixed version metadata. Require reproducibility within each tree. For the kernel and every touched service and program binary in normal and CI builds, compare all section sizes and require identical bytes in `.text` and every executable section. A tool must list and validate every differing range; allow only `.rodata` line and column words of verified panic locations. Fail all other differences. | Keep a referenced trace marker that changes `.text` in the plain image; the check must fail even with tracing idle. |
| Kernel hold bounds | Under `-icount` compare detail and stamps on the same base. Keep B within 18,000, holds within 4,000, cleanup within 3,800 and named hold differences within 16 instructions. | Move the writer inside MemMap and require rejection. |
| Ring and time model | Fixtures for wrap, torn prefixes, partial groups, dead writer, source restart, equal ticks, clock steps, missing CPUs and collector outage; assert bounded memory, exact gaps and no invented parent. | Ignore `torn`, reuse a thread ID across restart or remove the queue cap. Each fixture must detect the duplicate, false link or excess allocation. |
| #952 collector probe | Repeat the request at 100% sampling with a local test collector. Decode IDs, parents, timestamps and redaction. Stall the collector and check switch progress and drop counters. | Change one parent ID and inject a forbidden attribute; both checks must fail. |

Adding gated lines shifts panic locations. When stamps landed, `.text` matched by SHA-256 while six `.rodata` bytes changed. This explains the narrowly checked exception.

Run a cache-hit fixture with no device wait. Use driver fixtures for NVMe and ENA where QEMU lacks the target hardware; confirm actual completion and interrupt tracks in a separate hardware run.

## Collector TLS 1.3 (#952, proposal)

First evaluate an opt-in POSIX client using the image's existing
OpenSSL build. Keep the current network session, entropy service and
nonblocking socket. This avoids another process with access to trace
data. A separate relay would need its own admission, memory quota and
authenticated local channel. A rustls port needs a target crypto
provider, entropy and time adapters and a size measurement of its own.
The current exporter speaks plain HTTP. Keep the trusted relay until
the following checks pass.

* Require `ca /etc/otel-ca.pem` in `/etc/otel.conf` for the TLS image.
  Use a root-owned, read-only file and directory, at most 16 KiB of PEM
  anchors. Reject duplicate directives, malformed input and missing
  anchors. Use only this trust store. Require a trusted wall clock,
  chain and validity checks and an IP subject alternative name matching
  the configured collector IPv4 address. Disable early data. Complete
  verification before sending any HTTP bytes.
* Keep one connection with one outstanding POST. Support partial I/O and
  both TLS readiness directions under a single handshake deadline of
  one second. Reuse only after consuming a complete, bounded HTTP reply
  with explicit length. Close on framing errors, expiry or peer close.
  Keep one resumable session in memory scoped to the endpoint and trust
  configuration. Expire it by ticket lifetime or certificate expiry,
  whichever comes first. Clear it on clock steps and trust changes.
* Refuse export on verification failure. Clear cached state, close,
  increment a counter and print one fixed diagnostic per configuration.
  Never downgrade. Keep certificates, tickets, keys, body bytes and
  library error strings out of the console. Apply the sender's existing
  expiry, backoff and circuit breaker to transport failures.
* `TRACED` has 1,024 pages (4 MiB), a 128 KiB stack, eight queued bodies
  of up to 64 KiB and a 64 KiB encoder buffer. Measure the linked load
  segments separately against the process service's quota: the adoption
  path uses `services/process/src/make.rs` and `rt::loader::fill`.
  Include queue headers, merge storage, allocator
  overhead, TLS context, one session, two record buffers and a peer
  chain capped at 32 KiB in peak accounting. Reject a configuration
  whose static footprint alone leaves insufficient working space.
* Level 2 has 100 us every 10 ms, or 10 ms of CPU per second. A 1 ms
  handshake would consume ten full replenishments before reader work.
  This is a cost example. Measure full and resumed handshakes, steady
  traffic and reconnect storms with the thread budget counters. Require
  a bounded reconnect rate and account for lost stamps during handshakes.
  Nonblocking I/O alone gives no CPU bound on certificate processing.

Acceptance requires a local TLS collector decoding the expected OTLP
body, zero HTTP bytes with a wrong issuer, wrong IP or expired leaf,
and a test-only verification fault that makes the rejection test fail.
Record peak memory and overruns on the target. No kernel change is planned.

### Admission evidence

At `94a49cfb5`, two one-CPU `cargo xtask otel-live` runs with plain
HTTP and `sample 1` passed the collector checks. Init's last reported
kernel counts for `traced` were 520 and 496 budget overruns. The reader
lost 8,296 of 43,031 and 8,488 of 44,033 records. These are cumulative
counts under QEMU. They establish no spare execution allowance at the
tested load. They do not measure TLS CPU cost or predict hardware timing.

For the size check, build `traced` with `--release --features live-ring
--target aarch64-unknown-none`. Link a second copy using `cargo rustc`
with the project's OpenSSL 3.5.9 `libssl.a` and `libcrypto.a` and
`-C link-arg=-uNAME` for each of `TLS_client_method`, `SSL_CTX_new`,
`SSL_CTX_load_verify_locations`, `SSL_connect`, `SSL_read_ex`,
`SSL_write_ex` and `X509_VERIFY_PARAM_set1_ip_asc`. Rounding each
ELF `PT_LOAD` memory extent to 4 KiB pages gives 27 + 132 + 45 = 204
pages for plain HTTP and 243 + 546 + 130 = 919 pages with these symbols
retained. This link experiment adds 715 pages. It excludes runtime TLS
allocations and the integration code.

Keep TLS out of the current reader until a workload and loss target
leave measured CPU headroom or a separate relay receives an allocation.
For a relay, give only `traced` the send endpoint, cap the handoff at
one 64 KiB batch with a sequence and acknowledgement, and leave retries
with the sender. The relay alone needs the collector socket and trust
store. Measure its full and resumed costs before choosing a reservation.

## Delivery

953.A and 953.B come first and can start together. Both use today's kernel event vocabulary independently of the new pairs. Apply the corresponding AWS acceptance rows before moving on.

| Order | Deliverable |
| --- | --- |
| 953.A Timeline on AWS | Existing kernel and `lib/trace` points, ENA switch path and pass reason, accepted RX/TX counts and stop reason. Deadline and slow-pass cuts, one guest snapshot, Perfetto file, SSH pull on QEMU/VZ and console return for `cargo xtask aws bench --trace`. |
| 953.B Profile | Independent sampler, image table, folded profile, Mac symbol lookup and `cargo xtask aws bench --profile`. |
| 953.C Detail | `stamps-detail`, datafs, NVMe and ENA device points, both request probes, deliberate breaks, feature-off comparison and `-icount` bounds. |
| 953.D Remaining services | layerd, init restarts, pkgd and remaining handoff coverage. |
| 952 Live export | Bounded live reader, sampling, clock mapping, redaction, OTLP writer, retries and collector tests. |

## Decisions

1. **Separate timing, detail and profile images.** READY names only the client for a reply and only the receiver for a request, so `stamps-detail` adds explicit pairs. Only the kernel sees the interrupted PC; `stamps-pc` samples it while plain `stamps` keeps timing runs free of detail traffic.
2. **Keep 8,192 event slots per CPU and allow producer cuts and re-arming.** A shared counter deadline costs one or two instructions and preserves a common cut even when a saturated vCPU starves the reader beyond any practical ring window.
3. **Use level 2 without a reserved CPU.** A blocked, unbudgeted snapshot reader adds no exporter execution during #953 measurements. Reserve 100 us per 10 ms with low level 1 for #952 live reading.
4. **Return files through the bench client's console, including PC data under existing bench approval.** This reuses the result channel without extra permissions, resources or open ports.
5. **Keep the message ABI through 1.0.0.** The envelope consumes half the fast payload and cannot join shared-memory handoffs. Trigger a cause-specific review only above 5% ambiguity on eligible message paths after local handoff stamps are in place.
