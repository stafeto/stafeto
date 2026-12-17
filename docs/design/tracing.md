# From a slow HTTP request to a guest timeline

Proposal for [#953](https://github.com/stafeto/stafeto/issues/953) (Perfetto, 0.9.0) and [#952](https://github.com/stafeto/stafeto/issues/952) (OpenTelemetry, 1.0.0). The decisions at the end need review before implementation.

Start with one question: while nginx waited for a page, was the datafs worker runnable, waiting for a device, or executing? Put the client's blocked interval, server work, queue depth, interrupt delivery and actual CPU dispatch on one time axis. A cache hit should show the file operation with no device read. A long ENA switch pass should show how much work it accepted and where it stopped.

**Recommendation:** keep a short rolling history, stop recording at a chosen boundary and encode the file in the guest after the load. Offer a lossy live reader with the same cursors. Reconstruct synchronous IPC from kernel decisions. Leave the message ABI alone. Keep transport and symbol lookup out of the recording path.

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

Use `trace` as the **image** option. Select kernel `stamps` plus a new dependent `stamps-detail` feature, instrumented packages and `traced` together. Keep the formatted kernel `trace` option separate. Preserve the [existing console workflow](../debugging.md#time-stamps-of-the-kernel) and old point numbers. New points require a versioned dictionary in the measurement image. Refuse mismatched image and decoder versions. No OTLP dependency in #953.

Compile out the entire call site including argument evaluation, per-thread state, sampling countdown, mapping descriptors and registration hooks in plain builds. Gate dependencies, init entries and image contents at build time too. A runtime flag alone still costs a branch. Check feature resolution for accidental unification across packages and use the byte comparison below as the release gate.

## Capture contract

### Kernel

Keep 8,192 records per CPU, 16 bytes each, 128 KiB allocated at boot. Word 0 is `CNTVCT_EL0`; word 1 has key bits 0..31, point 32..39, CPU 40..47, spare bits zero. The owner writes with interrupts masked, stores two words and publishes the next absolute head with release. Overflow replaces the oldest slot. No reader can slow the writer. A missing ring is a missing source.

Use [stamps_read](../../lib/rt/src/sys.rs) and [INFO_STAMPS](../../kernel/src/syscall/info.rs) with a message buffer and a system resource carrying `KSTATS`. Discover online CPUs through `INFO_CPU`. For each CPU keep a private absolute cursor `first`, initially zero for retained history. Set `x2 = cpu << 48 | first` with bit 47 clear for live reads. End the session before the 47-bit cursor limit.

1. Read at most 60 records (960 bytes). Validate `torn <= count <= 60`, `count <= next <= head` and monotone heads within a boot. The first returned index is `next - count`.
2. Count skipped indices before that start and discard the leading `torn` slots, including the slot a writer may be replacing. Emit a gap for both losses. Advance to `next` even when the whole portion was torn. A backwards cursor starts a new epoch with a gap.
3. Visit sources round-robin, one portion per turn, up to a captured head per sweep. Sleep on empty or exhausted allowance. Suppress tracing of the reader's own stamp queries to limit feedback. Never chase a moving head in a kernel call.

The torn count is conservative even after freeze: a full ring can lose its oldest slot to the possible in-flight write. Separate pre-window overwrite from loss inside the selected request. Require intact coverage between its first and last events; retain both counts in the manifest.

For the single-shot bench, arm a local end marker before loading the guest. Use one trusted control thread to set `STAMPS_FREEZE` once at the marker and close the user capture gate. The kernel clears each online CPU's write mask permanently; an in-flight write can finish. It neither suspends CPUs nor gives an atomic global cut. Recheck heads after draining, take one final bounded sweep, flag changes and clip to the common interval. Keep a deadline and mark incomplete sources. One frozen capture per boot. Disable competing `netd` dumps for this mode. Live mode never sets the bit; `KSTATS` currently grants freeze too, so keep it with the trusted reader.

At 1 million records/s on one CPU the retained tail is `8192 / 10^6 = 8.192 ms`. At 10,000 requests/s and 200 stamps/request it is 4.096 ms. These are sizing examples. A remote stop after the last response can miss the request entirely. Prefer a prearmed guest deadline or local trigger on a slow switch pass; the switch writes one marker and signals through a shared flag. Record trigger-to-freeze delay. If the low-priority reader misses the window, report the miss. An alternative for a dedicated probe is the existing switch-side freeze pattern, subject to separate approval of its CPU walk. Do not claim a whole benchmark round from a tail.

### Services and programs

For new captures, init hands out fixed, quota-charged memory objects before work starts. Give each participating thread one single-writer ring and give `traced` read-only views. Keep the point/key API. A proposed profile has 32 writers with 4,096 slots each (2 MiB of records plus headers). Register `(boot, service instance, process generation, thread slot, lifetime, role, source)` with the capture controller at startup. Bind each stream to its mapping. A child needs its own slot after fork; disable writes until bound. Reserve separate slots for reentrant paths or skip nested writes and count drops. No first-use allocation, `atexit`, shared fetch-add, text or IPC on a point.

Use the same two words with the source supplied by the mapping. For live readers publish a per-ring absolute head and a write-in-progress sequence around the atomic words: publish odd before overwriting with a store barrier, publish even with release after the head. Copy one portion between two sequence observations with acquire ordering and a read barrier before the second. Accept only equal even values. On contention defer once, then mark the portion lost and move to a validated watermark. A dead writer cannot stall the merge. An alternative is a sequence per slot for busy streams, costing 8 extra bytes per slot. Test both under sustained writes.

Close the capture gate through a separate controller-owned page. Keep mappings alive through final drain or process exit. Treat every user header and record as untrusted: copy once, validate against fixed capacities, rate, dictionary and capture time, bound all indexing by reader-owned sizes, and quarantine a malformed source. Producer death or restart ends its epoch. No trace participant has to acknowledge a reader to continue serving.

### Clock and merge

Use the same guest virtual counter in [karch](../../karch/src/timer.rs) and EL0 (`isb; mrs CNTVCT_EL0` in `lib/trace`). Capture the actual counter frequency, boot identity, build IDs and start/end tick anchors. Reject zero or disagreeing frequencies. The 24 MHz fallback belongs to archived text. Check inter-CPU skew with timestamped round trips before the load. Record the uncertainty; a counter tick is a time unit, independent of CPU frequency.

Merge by raw ticks with a heap holding one front per source. Preserve source order, break ties by source and absolute slot, and use an explicit causal edge to order tied endpoints where available. Never infer a cross-CPU dependency from a tie. Convert each timestamp once using `u128(delta_ticks) * 1_000_000_000 / hz` from the same origin. Mark regressions or inconsistent edges; retain the raw ticks for diagnosis. For live export bound reordering to 2 ms and a fixed buffer; late arrivals become diagnostics. A silent ring cannot hold the watermark indefinitely. On loss end affected joins as incomplete and resume at the next unambiguous boundary.

## Events and causality

The existing [accept and reply paths](../../kernel/src/channel/message.rs) know the client, receiver and accepted request. **Add stamps there.** The current binary rings lack complete call/reply records. An exporter alone cannot recover them from thread switches. The proposal adds point IDs while preserving record size. Use a session-local dictionary of opaque channel numbers and thread lifetimes assigned outside hot paths. Never log raw handles, reply tokens or pointers.

| Proposed kernel point | Key and boundary | Added records |
| --- | --- | ---: |
| `THREAD_START`, `THREAD_END` | slot16, lifetime16; snapshot already live slots at arm time, invalidate on reuse or generation wrap | 1 each |
| `SYS_IN`, `SYS_OUT` | thread16, syscall16 at dispatch and final return to EL0; retain pending state across blocking, fast handoff and long-call portions | 1 each |
| `CALL` | client16, channel16 when a send commits, including direct delivery | 1 |
| `ACCEPT` | client16, receiver16 at successful acceptance on either path | 1 |
| `REPLY`, `CANCEL` | client16, actual responder16 or reason16 at terminal transition; split the two halves of `reply_receive` | 1 per terminal |
| `IRQ_END` | interrupt ID after handling, including SGI return; pair with existing IRQ or SGI entry | 1 |
| `PC_THREAD`, `PC_LO`, `PC_HI` | interrupted slot16 and mode/flags16, then both halves of saved PC; consecutive records from one sampled timer visit | 3 |

Reserve sentinel values for missing identities. Validate width at registration; on exhaustion emit unknown and disable joining for that identity. Use adjacent groups with a shared tick for the PC triplet, reject broken groups across wrap or loss. Capture only when the timer is due and a valid interrupted EL0 frame belongs to this visit. Interrupts are polled on kernel exit and between cleanup portions ([interrupt.rs](../../kernel/src/interrupt.rs)); an arbitrary saved thread PC at a later poll is misleading. Count skipped idle, deferred and kernel visits. Default off, opt in per target, sample every N eligible timer visits with a per-CPU countdown. No extra periodic IRQ, unwind or symbol lookup. A tickless timer biases this flat profile; report eligible and captured counts. Resolve against build ID and load map offline on the Mac, then discard raw PCs.

Join `CALL -> ACCEPT -> REPLY/CANCEL` by the single outstanding synchronous send of a live client and an exporter-assigned call ordinal. Hold the channel from `CALL`; route the reply by client even when a different worker answers. Model queue wait, handling and reply-to-resume separately. A nested send from a receiver gets a parent only while the active work is unique. Emit explicit handoff stamps with a local work ID for a worker pool. Pair `SYS_IN/OUT` by thread lifetime; an exit, missing end, second open call, unknown mapping or loss cuts the chain. A gap on an unknown CPU invalidates all potentially affected outstanding joins. Bound active joins to 4,096 and expire after 1 s in live mode, counting evictions. Never manufacture a successful reply.

Give nginx a request ordinal per worker and bracket its request processing. Connect POSIX operations on that thread and a single outstanding file request to it. For asynchronous network work, carry a local descriptor generation between switch and stack stamps; use a frame key only as corroboration. A shared batch, pipelined requests or ambiguous retransmit yields a link with confidence or an unjoined event. Keep service CPU time distinct from elapsed request time. The in-process stack path can bypass a netd socket call; keep its worker and switch tracks.

**ABI alternative:** an opt-in, version-negotiated envelope carrying trace ID (16 bytes), parent span ID (8) and flags (1), rounded to 32 bytes at 8-byte alignment, adds four words each way if echoed. A 64-byte fast message would have only 32 bytes left for payload or cross the fast-path threshold. Every forwarding service, mixed-version peer and size check needs a policy. Prefer local reconstruction first. Measure unjoined eligible requests separately from loss; revisit propagation for asynchronous fan-out or if more than 5% remain ambiguous in loss-free runs. Legacy peers keep their original layout, start a new local root on missing context and treat remote IDs as untrusted metadata with no authority.

## Recording cost and points

These are **engineering estimates for a warm cache**, to be replaced by measurements. Use a hypothetical 2.5 GHz core (2.5 cycles/ns). Budget one kernel record `K = 12` cycles for counter and ordering `+ 8` for local state, mask and slot `+ 6` for packing `+ 6` for two stores and release `= 32 cycles` (12.8 ns). Budget a user record `U = 32 + 8` for gate and sequence publication `+ 8` for ordering `= 48 cycles` (19.2 ns). Allow another 8 cycles per point for extracting already available integer fields: `k = 40`, `u = 56`. These allocations assume no extra lookups. Barriers, cache misses, shared-reader traffic and virtualization can exceed them. They are neither measured cycles nor WCET.

Use distinct begin/end point numbers. Each row below specifies a 32-bit key per record. Pair by writer and order unless an explicit queue ID is given. Add one `u` for each optional depth sample (queue8, depth24, saturate and flag overflow). Keep point IDs in a single generated dictionary. Reuse existing boundaries where possible; costs below count the full group.

| Producer and point | Fields, in recording order | Estimated cycles |
| --- | --- | ---: |
| nginx, POSIX, in-process stack | Request begin/end: ordinal32 each. Socket/epoll, pread and worker stack begin/end: operation16, local ordinal16 each. | 112 per pair |
| datafs | Read begin/end: local operation24, result or cache class8. For each device read: block low32, high32, wait begin/end with request24 and status8. Elapsed wait comes from ticks. | 112 per read plus 224 per device wait |
| NVMe | Submit/complete: queue16, command16 each; adjacent submit record for transfer length32. Driver interrupt observation: vector16, drained16. | 168 per command, 56 per interrupt |
| ENA | RX/TX submit and completion use distinct points: queue8, generation8, descriptor16. Driver interrupt observation: vector16, batch16. Mark polled completions explicitly. | 112 per descriptor lifetime, 56 per interrupt |
| netd switch and stack | Pass begin: reason8, queue8, pass16. End: RX12, TX12, stop reason8. Handoff out/in: queue8, generation8, descriptor16. Retain existing frame points. | 112 per pass, 112 per handoff, 56 per existing point excluding frame parsing |
| datafs worker dispatch | Enqueue/dequeue: work32 shared by front and worker; bind to the current file request. | 112 per handoff |
| layerd and pkgd | Step begin/end: job16, phase8, outcome8 (lookup, verify, map, publish). | 112 per step |
| init | Death, restart attempt, ready: service8, instance16, reason8. | 168 per successful restart |
| Timer sample | Countdown at each eligible visit, then three kernel records using the saved frame. | 4 per visit plus 120 per sample |

Count driver observations separately from GIC entry. One vector can service several completions. Retire descriptor IDs at completion, break correlations on reset, wrap ambiguity or duplicate submission. Use already decoded metadata; no extra MMIO, payload scan or traversal. At 2 million kernel points/s, `2e6 * 40 / 2.5e9 = 3.2%` of one illustrative CPU before any exporter work. Use separate timing, detailed IPC and PC profiles. Always pair a traced run with a plain baseline.

### Non-preemptible work and scheduling

Apply these deltas to the [path inventory](../non-preemptible-paths.md) relative to `stamps` alone. Count actual transitions once, including those under `OBJ` or the scheduler lock.

| Path | Additional work in that portion |
| --- | --- |
| Exception dispatch, final thread return | At most one `k` per boundary, 80 cycles for both. No repeated entry stamp for continued work. |
| Queued send, later receive, reply or interruption | One `k` each for commit, acceptance and terminal transition, respectively. |
| Immediate send including `fast_send` | Two `k` for commit and acceptance, 80 cycles. |
| `reply_receive` | One terminal and at most one new acceptance, 80 cycles. |
| IRQ, SGI, timer before resuming | One `k` for end; timer adds at most 124 cycles for sampling, total 164. |
| Thread allocation and retirement | One `k` each. Charge cancellation within an existing bounded cleanup step per cancelled client; cap emission to one cancellation per portion and mark further losses with a pending gap bit. |
| `object_info` | Existing portion copies at most 120 words plus metadata. No new loop. Freeze costs one mask clear per online CPU once after load. |

From a plain build also charge existing `READY`, emitted `RUN`, `HOLDER`, IRQ entry and SGI points at one `k` each, WFI entry/exit at two `k`. Count a fan-out of `n` actual wakes as `n*k` against that path's existing bound. For example a direct call with both syscall boundaries, two IPC points and one RUN costs `5*40 = 200` cycles before any additional wake or interrupt. No new scan, allocation, formatting, lock, notification or I/O in the writer. A path with no defensible record bound stays disabled pending review.

Put `traced` in the debug guest under init, on a spare CPU when available, otherwise CPU 0. Propose level and ceiling 2, C=100 us, T=10 ms, low=1, with a voluntary sleep until the next period after each allowance. Budget exhaustion lowers priority and can still allow background work. Limit work by time and records, use bounded chunks and preallocated memory, and accept starvation. Review level-1 peers explicitly. No synchronous producer calls into the exporter, inherited boosts, or dependency of IRQ acknowledgement, timer service, init supervision, datafs completion or packet delivery on a drain. File and network operations can wake higher services: defer them until after measurement for #953; rate-limit and account for them separately for #952. Exclude the exporter from request sampling to avoid feedback.

At 1% foreground share the example core gives 25 million cycles/s, only 12.5 cycles per record at 2 million/s. Live loss is expected. In the [level map](../levels.md) the switch runs at 58 with 400 us/ms and stack workers have 200 us/ms. Recompute each affected response bound with instrumented execution, lock blocking, IRQ interference, budget loans and induced service work. Require response within deadline and remaining budget slack before enabling that profile. Check switch passes, missed beats, IRQ latency, overruns and lower-level progress under saturation. Bound operations statically; measure warm/cold deltas with repeated batches, writer off/on and concurrent drains on each real target. Use counter frequency for time and measured core frequency or a validated cycle counter for cycles. Report maximum and distribution. QEMU checks ordering only.

## Guest output and retrieval (#953)

The shared decoder yields typed starts, ends, instants, counters, links and gaps with source, time, generation and confidence. Bound scratch space per session: 2 MiB user records, 128 KiB per CPU in the kernel, a proposed 4 MiB decoder arena and a 16 MiB guest file limit. Charge mappings, headers and output storage explicitly. Reserve final packet space for a loss summary. End on a packet boundary and mark truncation on exhaustion. Close capture before writing through the measured filesystem.

Write a binary `Trace` stream of repeated length-delimited `TracePacket` fields. Use a stable nonzero `trusted_packet_sequence_id`, inline names, no incremental interning, and unique nonzero track UUIDs per capture. Set packet `timestamp` in guest boot nanoseconds and `timestamp_clock_id = 6` (BOOTTIME) using a boot anchor. If only a session origin is known, label times capture-relative and preserve the offset in metadata. Include a `ClockSnapshot` mapping boot to realtime only with a validated pair.

- Emit `TrackDescriptor` packets first: named CPU tracks, process and thread descriptors with synthetic IDs per lifetime, separate child tracks for independent work and a `CounterDescriptor` per queue or loss series.
- On CPU tracks use `TrackEvent` `TYPE_SLICE_BEGIN` and `TYPE_SLICE_END` for dispatch intervals, IRQ/SGI handling and WFI. Split interrupted execution at known boundaries. RUN is a dispatch observation; mark uncovered kernel time unknown. WFI measures sleep only.
- On thread tracks pair syscall boundaries, IPC send-to-reply waits, server handling and service passes. Keep overlapping asynchronous operations on distinct tracks. Use `TYPE_INSTANT` for READY, reply, cancellation, PC sample and loss. Connect endpoints using `flow_ids` and `terminating_flow_ids` on the corresponding events. Do not convert gaps to apparent latency.
- Emit `TYPE_COUNTER` with `counter_value` for sampled queue depth, dropped records and late events. Include trigger, frequency, feature set, source coverage, build IDs and loss counts in the file and a small manifest. Use a separate sample track restricted to the local profile.

See the Perfetto [packet](https://github.com/google/perfetto/blob/main/protos/perfetto/trace/trace_packet.proto) and [event](https://github.com/google/perfetto/blob/main/protos/perfetto/trace/track_event/track_event.proto) definitions. Write a private temporary file, close it and publish only the completed name and length with a SHA-256 digest. Use a per-run directory inaccessible to the web server.

**QEMU and VZ:** `STAFETO_TRACE=1 cargo xtask net-trace run --perfetto ...` selects a trace image, arms one window, waits for the manifest and pulls the binary via a restricted guest SSH command over the bench link. Where SSH is unavailable, request numbered, checksummed base64 chunks over the existing console after load, with explicit end and timeout. Save `run-id/trace.pftrace` beside the measurements. Keep `show` for archived logs.

**AWS:** `cargo xtask aws bench --trace` selects a matching instrumented image and one diagnostic round. The [bench client](../aws-bench.md) already reaches the guest over private SSH; add pinned host identity for artifact reads. Pull by run ID before shutdown. Extend the existing console result with the manifest alone. Propose an operator-provided, authenticated HTTPS artifact endpoint reachable outbound from the client. Stage a single size-limited upload scoped to that run, then have the Mac fetch and verify length, digest, boot and build IDs before cleanup. No public guest listener, secrets in console output or general file fetch. If no endpoint is approved, fail preflight or use an approved private client-to-Mac route. Bound retries and cleanup time; retain a failed-transfer diagnostic. Exclude traced rounds from ordinary throughput medians.

## OpenTelemetry follow-up (#952)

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
| One HTTP request in QEMU | Use a fresh guest, one client, standard nginx socket path, cold `/data` fixture and a forced device miss. Verify response digest. Parse the pulled file with Perfetto Trace Processor. Follow one flow through netd RX and stack, POSIX receive completion, nginx file read, IPC acceptance by datafs, worker handoff, device wait and completion, reply, POSIX write, stack TX and switch submit. Require matching IDs, ordered causal edges, balanced slices and zero loss in the window. A receive may start before RX. | Suppress the datafs `ACCEPT` while retaining its reply. HTTP still succeeds; the required flow must fail. Swap wait endpoints in a fixture to catch a parser that checks names alone. |
| Feature-off identity | Build pinned pre-change and candidate trees twice in clean directories with identical tools, path remapping, source epoch, image inputs and fixed version metadata. First establish reproducibility within each tree. Compare bytes and SHA-256 of kernel image, service and program binaries, package set and unsigned boot image for normal and CI profiles. Reject any difference and inspect sections, symbols and manifests. | Keep one referenced trace marker in the plain image. The byte comparison must fail even with tracing idle. |
| Ring and time model | Fixtures for wrap, torn prefixes, partial groups, dead writer, source restart, equal ticks, clock steps, missing CPUs and collector outage; assert bounded memory, exact gaps and no invented parent. | Ignore `torn`, reuse a thread ID across restart or remove the queue cap. Each fixture must detect the duplicate, false link or excess allocation. |
| #952 collector probe | Repeat the request at 100% sampling with a local test collector. Decode IDs, parents, timestamps and redaction. Stall the collector and check switch progress and drop counters. | Change one parent ID and inject a forbidden attribute; both checks must fail. |

Run a second cache-hit fixture with no device wait. Use driver fixtures for NVMe and ENA where QEMU lacks the target hardware; confirm actual completion and interrupt tracks in a separate host-controlled hardware run. Test a corrupt transfer by changing one chunk and require digest rejection.

## Delivery and decisions

Estimates are executor-days including focused checks. No change to ordinary builds is required to review this design.

| Order | Deliverable | Days |
| --- | --- | ---: |
| #953.1 | Point dictionary, bounded join fixtures, feature-off baseline and kernel path review | 1 |
| #953.2 | Syscall, IPC, IRQ and lifetime stamps; timer PC sample and symbol map | 2-3 |
| #953.3 | Guest reader, shared user rings, gate and loss handling | 2 |
| #953.4 | nginx, POSIX, datafs, netd, NVMe, ENA, layerd and init points | 2 |
| #953.5 | Perfetto writer, Mac pull, QEMU order probe and deliberate breaks | 2 |
| #953.6 | AWS relay, hardware cost checks and response-budget review | 1-2 |
| #952.1 | pkgd points, sampled span model, clock mapping and redaction | 2 |
| #952.2 | OTLP writer, transport, bounded retry and collector tests | 3-4 |

Allow 10-12 days for #953 and 5-6 more for #952 assuming a usable authenticated transport. A one-week preview can deliver the existing scheduling and network points, guest file and local pull by deferring new kernel pairs, sampling and AWS transport. That preview cannot satisfy the complete request probe. Re-estimate if TLS or an artifact relay must be built.

**Questions for review**

1. Approve the new binary event pairs and opt-in EL0 PC triplet after kernel review, or restrict the first file to currently observable instants?
2. Is a short, single-shot history sufficient on one vCPU? If a trigger misses its window, prefer larger rings or authorize a measured producer-side freeze?
3. Accept level 2 with 100 us per 10 ms and best-effort live loss, or reserve a separate CPU for live capture on larger machines?
4. Which authenticated artifact route and retention policy can the AWS bench use? Should PC-bearing files require a separate operator opt-in for transfer?
5. Is the proposed 5% ambiguity threshold sufficient to reopen message ABI design?
