# SMP

How the kernel uses several CPUs, the limits that keep its blocking time
bounded, and how to measure them.

## Model

- Each CPU owns its current thread, ready queue (64 levels), timers, cleanup
  queue, log ring, time accounting and active ASID. Interrupts, scheduling and
  the way out to EL0 take no lock.
- Another CPU's state changes by a command: the thread goes into the queue of
  commands to its CPU, and an SGI follows. Each CPU has two queues of 1,024
  places that every other CPU writes and its owner reads, in the order the
  writers took the places: the urgent one for threads of processes whose
  priority ceiling is 32 or above, the ordinary one for the rest (below). A thread stands in the queues once at most, so a
  queue is never full. The reader stops at a place that a writer took and has
  not filled; that writer rings after it fills it. A writer stopped between the
  two (by a hypervisor; the kernel runs with interrupts masked there) holds
  back the commands behind it.
  One portion of the firing of timers is FIRE_PORTION = 4 units. A timer
  takes one and posts at most one wake. A budget's replenishment takes
  LIFT_WEIGHT = 3 and posts at most two commands: the wake of the receiver of
  an overrun notice, and the boost of the server of its client, since a lift
  stops at the first thread of another CPU, which carries it on. So one
  portion posts at most 4 commands. In general a thread stands in the queues
  once, so at most 1,023 threads stand before a command, whatever the count of
  CPUs. A drain first waits for the copies of the woken threads at the head of
  the queue, and its section serves one thread at least. One case serves none:
  a wake of the thread at the head arrives between that wait and the section,
  and its copy is not made yet. The CPU then rings itself, and the next drain
  waits for the copy. A thread at the head costs two sections at most, so a
  command is served by the 2,048th section of the reader at the latest (a
  section of plain commands serves 8). A section weighs its threads (below):
  its own work, the wait for
  `OBJ`, up to (N - 1) * OBJ_HOLD_MAX, and the waits for the copies of
  messages. EL0 of
  that CPU waits for all of it. A writer takes its place with a pair of
  `ldaxr` and `stlxr`, and the architecture does not bound how often one
  writer loses it to another CPU, as for the ticket of `OBJ`.
- The boot CPU runs on a stack in the image. The stack of each other CPU is a
  block of 128 KiB taken from the frames at boot, for the CPUs that the device
  tree lists, up to `MAX_CPUS`. Which CPUs those are is chosen before any
  block is taken, so a CPU left out costs no memory: a GICv2 takes 8 CPUs,
  and a GICv3 takes a CPU that has a redistributor frame in a window the
  kernel maps (one for each redistributor range) and, unless both ends have the range selector of SGIs (RSS), an
  Aff0 below 16. The boot log says `N CPUs left out` with the reason
  (`cargo xtask smp-left-out`). The block is mapped at the CPU's stack slot:
  the 64 KiB stack at the top, one guard page of 4 KiB right below it, which
  is not mapped, and below that the CPU's emergency stack of 8 KiB; the rest
  of the block is mapped and unused. A CPU whose block cannot be
  had is left out, with those numbered above it, and the boot log says `no
  memory for the stacks of other CPUs: N left out`. `cargo xtask smp-stacks`
  checks on 4 CPUs the guard page of CPU 1, the report that names it and the
  refused block.
- The objects that CPUs share (channels, handle tables, mappings, processes,
  thread numbers, frames, ASIDs) are guarded by one ticket lock, `OBJ`, taken
  with interrupts masked for the links of the objects only. Copies of
  messages and the teardown of detached objects run outside it. `obj::lock()`
  is the one way to take it and it does not nest: the code that holds a
  section hands no take to the code it calls, which asserts the section
  (`obj::assert_held`), and a datum that `OBJ` guards (`obj::Guarded`) is lent
  inside a section only. A call that never returns hands its section to
  `sched::resume_from` or `thread::run_from`. A test build stops on a second
  take and on a loan outside a section (`obj_checks`), and the step `obj lock
  sites` of the kernel group of `ci` holds the files and counts of the takes
  to a list in xtask, so that a take in a new place is a decision. The second
  lock CPUs share is the ticket lock of each CPU's cleanup queue
  (`queue_spin`): a section under `OBJ` may take it, and its holder takes
  nothing.
- A queue of commands carries threads alone, each once at most, so it never
  fills; a timer whose last reference goes on another CPU than its heap's
  joins a chain of that CPU under `OBJ`. The owner serves up to 8 threads in
  one section; what is left of the urgent queue brings it back with an SGI of its
  own, and the ordinary queue and the timers wait for their next turn.
- Freed memory waits for a quiescent period (QSBR) of all CPUs. The rings that
  ask them to enter go out at the end of the section that wants them, with
  `OBJ` free: each CPU keeps what it owes, the highest epoch and the set of
  CPUs. So the CPU that takes `OBJ` next may not find its interrupt pending
  yet, and nothing may read "no interrupt" as "nobody ended this process": a
  touch of a lazy page that the end of a process refuses runs again, and the
  gate parks the thread on the way out.
- Scheduling is partitioned and fixed-priority: a thread has a CPU mask, by
  default its creator's CPU, and the kernel does not balance. A service on
  another CPU than its client runs at the client's level (a command lifts it).
- A lift follows the chain of requests: from a client to the thread that serves
  it, and from a sender in a channel's queue to the thread that holds the
  channel's last request. It goes on past a thread only when it raised that
  thread's level, on the CPU it started on and on each CPU a command takes it
  to. Each step raises a level, so a lift ends on any number of CPUs, also over
  senders that wait on each other in a cycle. One CPU takes at most 8 steps of
  a lift before it ends.

## Limits

<!-- claim:kernel-bound,kernel-hold,signal-path,cross-cpu -->

| Name | Value | Meaning |
| --- | --- | --- |
| `KERNEL_B_MAX` | 18 000 | longest non-preemptible portion of one CPU, instructions |
| `OBJ_HOLD_MAX` | 4 000 | longest hold of `OBJ`, instructions (icount) |
| `B4_MAX` | 32 000 | B_4, below |
| `S5_ICOUNT_MAX` | 3 063 | S5 on one CPU, instructions |
| `S5X_HVF_NS` | 9 150 / 2 550 ns (GICv3), none yet (GICv2) | median of S5x on HVF in nanoseconds (ticks of the 24 MHz counter, 41.67 ns each, times the period): target in WFI / behind a lower thread; the guard of a regression |

`S5X_HVF_NS` is the guard of a regression: it bounds the median, which a host
that preempts a vCPU leaves alone. The real-time limit of S5x bounds the longest
request, and the board (stage 7) gives it.

Real-time bounds are stated for up to 4 CPUs. The kernel takes 32, and past 4
it promises that the system runs: the wait for `OBJ` grows with every CPU (B_32
is B + 31 * `OBJ_HOLD_MAX`, about 2 ms at 16 ns an instruction). 32 CPUs are
checked under emulation alone. The gate that judges each hold of `OBJ` against
`OBJ_HOLD_MAX` measures on one CPU. No hold has a term for each CPU but the
reclaim of a space, the walk of a waiting STOP over its CPUs and a new ASID
generation (it walks the CPUs, at most `MAX_CPUS` steps; 2,750 instructions
with the span at 32), and with 32
CPUs marked, measured once on 2026-12-25 with a patched kernel, the longest
hold was 3,860 instructions.

Each take of `OBJ` waits for at most the holds of the N - 1 other CPUs, so a
stretch between two polls for an interrupt that runs C instructions and takes
`OBJ` k times blocks for C + k * (N - 1) * `OBJ_HOLD_MAX` + C_cmd + C_copy,
and B_N is the largest of these over the stretches, and B + (N - 1) *
`OBJ_HOLD_MAX` + C_cmd + C_copy for the rows of B. C_cmd is the work of the
commands other CPUs posted, which the CPU takes in the turn of its SGI (a batch
of at most 8 threads by weight, `cmd::drain`) for the urgent queue; an ordinary
section, of the same size, stands in the turn of the way out
(`cmd::ordinary_turn`). C_copy is the wait for the copy of
a message another CPU is making, at most one copy of 960 bytes of that CPU:
no measurement of either number is recorded yet. Two parts of a stretch grow
with N outside `OBJ` and stand in no term above: the rings sent once `OBJ` is
free, up to N - 1 of them (C_ring, unmeasured; its gate measures on one CPU,
where there are no rings), and the N marks of the quiescent period read on the
way out (`Grace::oldest`). The measuring images count k from the tickets of the lock: `cargo
xtask kernel-test 512M icount` prints the longest stretch for each k
(`OBJ takes`) and for each kind of section (`obj takes of kind`), B_2, B_4,
B_8, and fails B + 3 * `OBJ_HOLD_MAX` above `B4_MAX` and B_4 with the takes
above it (`B4_TAKES_ENFORCED`, no exceptions). With `OBJ_HOLD_MAX` 4 000 a
stretch fits `B4_MAX` with one take and C up to 20 000, or with two and C up
to 8 000; every stretch takes it once. A turn of the loop of the way out of
the kernel takes `OBJ` once at most (the handling of an interrupt, the
freeing of up to `RECLAIM_BATCH` = 8 retired objects, one address space
among them at most, the park of a thread
(a turn that took `OBJ` for the park ends there even when the gate opened
meanwhile), or a portion of cleanup), and polls for an interrupt before the
next. The portions of the cleanup of memory objects and of the stage Shell,
and the entries of mem_create, take `OBJ` once for up to
`FRAMES_PER_SECTION` = 6 frames. The long calls mem_map, mem_unmap,
mem_protect and process_create take it once in each stretch: the checks of
the call are one section and the interrupt is polled before its first
portion; the first portion of a mem_map pays for the tables; the last
portion of a change ends the call in its section; a portion that makes pages
executable finds their frames in the section of the portion before it
(`Change` has no room for them, a thread is three to a page of the pool), and
the instruction cache is made coherent for them outside any section before
the poll. process_create makes the child, its start channel and its exit
source in the first section and looks at its caller and at x3 and x5 again in
the second; a thread that leaves the call or enters with another number gives
the child up, silently, at its own priority. `wcet bound` counts the takes on the paths no test reaches (k_static, docs/wcet.md) and
refuses a kernel with a path that takes `OBJ` twice. S5_N = S5 + (N - 1) *
`OBJ_HOLD_MAX`.

A section that can lift several chains counts them by weight, so that its hold
stays under `OBJ_HOLD_MAX`. A portion of the firing of a level has
`FIRE_PORTION` units; a timer takes 1 and the replenishment of a budget, which
can lift a chain, takes `LIFT_WEIGHT` = 3, so a portion holds one lift at most
and one timer beside it. Chains are never cut. The measured worst portion,
one timer and a budget with a notification whose lift walks 8 holders,
takes 3,068 instructions (`budget chain firing ticks`), and 3,167 when the
thread also keeps a level that the replenishment looks at again, with a client
that ended and a queued sender that takes the payment over (`budget review
chain firing ticks`).

A section of the commands of other CPUs (`cmd::serve_section`) has 8 units,
`DRAIN_BATCH`, and takes threads from the head of the queue while their weights
fit, the first whatever it weighs. A thread whose end is asked weighs 5 when
its budget holds an event and 1 otherwise (its other commands do nothing). A
wake weighs as in the stage Close (1, with a budget 1, one that puts an event
into a heap 3). A new level or a boost weighs 8 when it both moves a held event
and lifts a chain, 5 when it does one of the two and 1 otherwise, added to the
wake of the same thread. The lift weight is 5 of 8 here and `LIFT_WEIGHT` = 3 of
4 in a portion of firings, whose lift stands beside one timer. A thread that
waits for the copy of its message stays at the head, and the CPU rings itself
while threads of the urgent queue are left.

The ordinary queue and the dying timers wait for the way out of the kernel
(`cmd::ordinary_turn`). While no thread and no cleanup at level 32 or above
runs or is ready, sections go before the choice of a thread until the queue is
empty, so a thread below 32 has no bound under a stream of such commands. While
one does, one section goes in each 10 ms (`kcore::cmdgate::WINDOW_NS`), and the end
of that window stands among the deadlines of the CPU's timers. The CPU is marked
from the interrupt that brought such work until a turn finds none left, and a
sender of ordinary commands alone does not ring a marked CPU. So under a busy
service or a program at a service's level, the commands of other CPUs for ordinary
programs take one section of at most 8 units in each 10 ms, and a command waits
one such window for each section before its own. A section takes one dying timer at least beside the
threads, which goes to the cleanup of its level, and the CPU passes a quiescent point after it for the CPUs
that wait for one (`qsbr::mark`). A stream of such commands without a pause still keeps a CPU with
nothing at level 32 or above from its cleanup, as it keeps it from its threads. The rate of urgent commands has
no bound.

Two waits follow from that. A direct hand-off of a message (`fast_send`) chooses
its receiver with no look at the ordinary queue: when a thread at 32 or above
hands to a receiver below 32 while the queue waits, a woken thread above the
receiver runs at the receiver's next entry or at the end of the window, up to
10 ms later. And the end of a thread of an ordinary program on another CPU is an
ordinary command: its number, its charge and the kernel's reference come back
when it is served. On a CPU that stays busy at 32 or above, the ends of the 128
threads of one process take 16 windows (160 ms) at weight 1 and 128 windows
(1.28 s) when each thread's budget holds an event; the 1,024 threads of the
system take 1.28 s and 10.24 s.

Under -icount, with a timer at every level
and the heap of the events full, the longest hold of a section of threads is 3,839
instructions: one server whose event moves and whose chain of 8 holders is
lifted (`drain sections ticks: move_and_lift`). A dying timer beside it in a
section of the ordinary queue adds 52 (`one_timer` less `no_timer`), 3,891 by
addition. The local
thread_set_priority runs the same `set_priority` and requeue as the command
row, with less around them.

A service on another CPU than its client runs at the client's level, a
distributed inheritance: the response time R of the client adds the
interference of the threads above that level on the service's CPU and the
longest request of another client to the service, and the call costs 217
ticks on HVF against 14 on one CPU: a real-time client wants the receiving
thread of its service on its own CPU.
Under `-icount` QEMU runs the CPUs one after the other, so waits for a lock
and cross-CPU latencies there show the length of its time slice. Path lengths
come from the single-CPU tests, waits and latencies from HVF.

## Message interrupts

The kernel takes at most 16 message interrupts per 250 us window on each CPU, whatever the device or its driver does; any interval of length w sees at most (ceil(w / W) + 1) * 16 of them (`kcore::gic::LpiGate`). The sixteenth inside a window closes the CPU's gate: its priority mask drops below the priority of the LPIs, which the timer, the SGIs and the lines stay above, and the timer opens it at the end of the window. The end of the window stands among the deadlines of the CPU's timers (`kcore::timer::Levels::hold`), so the decision of the scheduler and the fast path of send arm the timer for it with no step of their own. An LPI that comes meanwhile waits in the redistributor and merges with the ones before it, so none is lost. Every LPI counts, one with no binding too, since a binding that went may leave an LPI that still arrives. `IrqInfo` tells how many times an LPI of a binding closed the gate, which points at the likely device. The sections of `OBJ` that LPIs take are at most 16 a window on a CPU.

What has been shown, and where. A flood of LPIs in QEMU closes the gate and stays within the count above (`cargo xtask lpi-gate`). On EC2 (c6g.medium, one vCPU) the check at boot showed that the priority mask holds an LPI there, and nginx under 64 connections ran as fast with the limit as without it. A load of 64 connections on this type can be above its network baseline ([performance.md](performance.md#network-baseline)), and this text records no allowance counter for those two runs. With the limit of an ordinary image the gate never closed on EC2: the network device raised about 3,400 interrupts a second at most, against the 64,000 the limit allows. A test image that allows one LPI a window (`--lpi-batch-one`) made the gate close: under nginx it closed thousands of times in each session on c6g.medium and c6g.large and the timer opened it again, with no reset of the device, no lost or late transmit and no request over 40 ms. The closing by the sixteenth LPI of a real device is not shown on hardware. The second CPU is unchecked: on c6g.large (two vCPUs) both vectors of the network device sat on CPU 0, so no gate closed on CPU 1.

What the limit leaves open:

- No fairness between devices. A device that floods delays the LPIs of the others of its CPU, and the GIC may choose it time after time among equal priorities. Threads, portions of cleanup, the timer and SGIs always go on, so the owner can stop the driver; the neighbours live on their own safety timers.
- No bound on the time of the hypervisor. Each MSI may take the vCPU out into the host before the guest sees it.
- No bound on the time on two CPUs. Each LPI takes `OBJ` and may wait for one hold of the other CPU, the drivers its notifications wake cost their switches, and an LPI the gate holds comes up to 250 us late, more beside a flooding neighbour. The LPI column of `cargo xtask rta` leaves all of these out.
- No bound on the lines. A driver on another CPU that acknowledges a held level line in a loop sets the rate of the line by its own speed.

## Numbers (M4 host, HVF, 4 CPUs, median of 3 runs)

<!-- claim:cross-cpu,smp-analysis -->

Measured on 25 December 2026 at commit 40066cfdf with `cargo xtask smp-measure hvf 3` and `hvf2 3`, ticks of the 24 MHz counter (41.67 ns). Other builds ran on the host at times.

| Row | GICv3 | GICv2 |
| --- | --- | --- |
| S5x, target in WFI | 306 ticks | 440 ticks |
| S5x, target behind a lower thread | 131 ticks | 224 ticks |
| call to a service on another CPU | 217 ticks | 492 ticks |
| call to a service on another CPU, back to back, poll in the idle loop on (since F2; 350 with it off, measured then) | 36 ticks | 90 ticks |
| call to a service on this CPU | 14 ticks | 14 ticks |
| S5 on CPU 0 under a call storm of the others | 35 ticks | 35 ticks |
| local call under the storm | 102 ticks | 116 ticks |
| wait for `OBJ`, share of kernel time under the storm, 2 / 4 CPUs | 12.5 % / 53.0 % | 13.8 % / 50.3 % |

The two S5x rows again on 26 December 2026, at commit 826176301, with `cargo xtask s5x-hvf` on a host with no other build or guest. The gate takes a run in which both rows are under their limits; on GICv3 the first run had the lower row at 63 ticks against 61, the second passed. GICv2 has no limit and one run.

| Row | GICv3, run 1 | GICv3, run 2 | GICv3 limit | GICv2 |
| --- | --- | --- | --- | --- |
| S5x, target in WFI, 26 December | 215 ticks | 193 ticks | 219 ticks | 371 ticks |
| S5x, target behind a lower thread, 26 December | 63 ticks | 54 ticks | 61 ticks | 254 ticks |

The figures of the last row that stood here before (23.2 % on 4 CPUs) and the shares the console reports of EC2 printed for #1283, were too low: the counters took the sleep of an idle CPU for kernel time (#1332).

## A call to a service on another CPU (Raspberry Pi 5)

One run of `cargo xtask pi5 --call-cost` on 2027-01-02 (the probe at dfb9a9ab0, docs/pi5-boot.md). The client stands on CPU 2, the service on CPU 2 or CPU 3. Times are in nanoseconds of the 54 MHz counter, median, 99th percentile and longest. Each row is 100,000 calls, and 20,000 with the gap of 1 ms. The kernel of the board does not poll in its idle loop, so an idle CPU 3 sleeps in `wfi`. The two rows with the poll on come from a second run with a kernel built with the feature `idle-poll`: the SGI and its entry are a small share of the crossing, and the board keeps the poll off.

| service | gap | CPU 3 | whole call | to the service | back |
|---|---|---|---|---|---|
| same CPU | 0 | | 796 / 814 / 1444 | 314 / 333 / 759 | 462 / 462 / 962 |
| other CPU | 0 | idle | 2740 / 2777 / 3388 | 1518 / 1537 / 2111 | 1222 / 1240 / 1814 |
| other CPU | 0 | level 5 | 2611 / 2629 / 3166 | 1425 / 1444 / 1907 | 1166 / 1185 / 1388 |
| other CPU | 50 us | idle | 2759 / 2777 / 3314 | 1518 / 1537 / 1777 | 1222 / 1222 / 1740 |
| other CPU | 50 us | level 5 | 2629 / 2648 / 3296 | 1444 / 1462 / 2018 | 1166 / 1185 / 1833 |
| other CPU | 1 ms | idle | 2759 / 2796 / 3203 | 1518 / 1574 / 1888 | 1222 / 1222 / 1611 |
| other CPU | 1 ms | level 5 | 2629 / 2685 / 3092 | 1444 / 1499 / 1592 | 1166 / 1185 / 1611 |
| other CPU, poll on | 0 | idle | 2444 / 2481 / 3074 | 1333 / 1370 / 1685 | 1074 / 1111 / 1666 |
| other CPU, poll on | 0 | level 5 | 2481 / 2499 / 3111 | 1370 / 1407 / 1759 | 1074 / 1111 / 1537 |

Under QEMU with HVF on the M4 host, in a run on a loaded host, the same kind of call took 4 us to a CPU that still polled and 14 to 26 us to a sleeping one, so the larger figures of HVF belong to the wake of a virtual CPU.

## What the storm says about `OBJ`

The storm is the worst case: every CPU but one does nothing but calls of the kernel on one table and one memory object, and the last one calls a service on its own CPU. Every call of the kernel on a shared object goes through the one lock. On a c6gn.2xlarge (Graviton2, counter of 121.875 MHz, 25 December 2026, the images of #1283) the wait for `OBJ` took about 16, 63 and 84 % of the kernel time on 2, 4 and 8 CPUs. These are the reports of the console recomputed without the one entry of millions of ticks in each that held the idle time, and the hour of the soak on 8 CPUs, which had no such entry in its long windows, gave 84 % too. On 8 CPUs a call to a local service went from 1.2 to 23 µs under the storm. More CPUs did not raise the rate of takes: a loop of `handle_duplicate` and `close` alone made 1.9, 1.6 and 1.7 million takes a second on 2, 4 and 8 CPUs, and the soak 1.2 million a second on 8.

What this says about ordinary programs is not known: they enter the kernel far less often than the storm, and no share of the wait has been measured on several CPUs for a server, a build or pairs of client and service. The split of the lock by kind of section in the storm (on HVF with 4 CPUs the mappings and `channel_create` have 90 % of the ticks held, and the short calls on handles 59 % of the ticks waited) describes the storm alone; ordinary programs take `OBJ` mostly in calls of IPC, interrupts and timers.

The rule of the decision: finer locks when, on a representative load, the wait for `OBJ` is over 10 % of the kernel time and the kernel takes a noticeable share of the CPUs (10 % proposed). The storm passes the first threshold from 2 CPUs on and stays as the upper bound; `smp-measure` prints its verdict on the storm. The holds and waits on a host include the time a CPU the host preempted spent holding or waiting for the lock.

## How to measure

- `cargo xtask smp-measure [tcg|hvf|hvf2] [RUNS]`: the test init on 2 and 4 CPUs
  with the kernel built with `smp-measure`, which counts for each CPU the time
  of its stretches in the kernel (from an entry from EL0 or the wake from the
  idle sleep to the way to EL0 or the next sleep), the longest one, the waits
  for `OBJ` and the longest hold, and for each kind of section the takes and
  the ticks held and waited for; prints the table, the kinds by share of the
  holds and the verdict of the rule; writes `target/measure/smp-<mode>.txt`.
  A hold is counted from the take to the release, so the transfer of the lock
  from one CPU to the next is in the waits alone.
- `cargo xtask smp-probe [machine]`: the test init on 4 CPUs; on HVF it checks the
  median of S5x against `S5X_HVF_NS`, runs the litmus tests MP (release and
  acquire) and SB (dmb) for up to 10^6 rounds (on HVF the forbidden outcomes
  are 0, and SB without dmb shows both threads reading 0 in 9 rounds of 10)
  and a lock torture of 250 ms (some 850 000 calls on HVF).
- `cargo xtask smp-window`: the test init on 4 CPUs with a kernel that holds
  a thread at a chosen point (`window-probe`): a receive or a send holds
  before its section, until another CPU makes a request for its entry. A
  receive and a send are one section from the first look at a queue to the
  take of the request, so a head that moved or a receiver that left between
  the two cannot happen and nothing starts the call over for it. A section
  has a number, the ticket the lock serves while it lasts, and the test
  builds and the window kernels check it: `receive` and `send` keep the
  number at their first look (`obj::mark`) and check it in `take_request`
  and `meet`.
  Then the kernels that must fail: the one without the look under `OBJ`
  before a wait, the one without the second look at the life of a process
  after the instruction cache of a mem_map RX, and the one whose receive gives
  `OBJ` back and takes it again between its look at the head and the take
  (`break-one-section`), which stops at the number of the section.
  The one repeat of a receive that remains is the one for a request whose
  handles find no room: it fails that sender and takes one request off the
  queue, so the repeats of a call are at most the requests with handles that
  stood in the queue when it began (spec 6.1).
- `ci` runs the test init (also in the kernel built with the checks of `OBJ`,
  `smp 4 checks`, which then runs the check's image on the kernel
  `smp-measure` and fails when the sleeps of an idle CPU count as kernel
  time), `smp 4 window` and `smp 4 asid` on 4 CPUs, the kernel tests
  (`kernel tests smp 4`), and seven guests on 4 CPUs beside their runs on one
  (`posix-threads`, and
  `posix-procs` with a limit of 180 s). `STAFETO_SMP=N` runs any probe on N
  CPUs; `STAFETO_MACHINE` names the machine of `posix-procs`.

## The probes and the deliberate breaks

The probes of the windows live in `kernel/src/window.rs`, built with the
feature `window-probe` only; the kernel as it ships has none of them, and
each point of call in the kernel is one line under that feature. The
features `break-*` take one check out of the kernel (their places stay in
the code of the call, under `cfg`), and the command named must fail on a
kernel built with the feature, for the reason in the last column.

| Feature | Command | What it takes out | What catches it |
|---|---|---|---|
| `break-block-check` | `smp-window` | The look under `OBJ` for a request for the entry before a receive or a send waits | `smp_request_before_a_receive_waits_ends_it` and the test of the send fail |
| `break-one-section` | `smp-window` | The single section of a receive from its look at a queue to the take of the request | The kernel stops at the number of the section |
| `break-alive-check` | `smp-window` | The second look at the life of a process after the portion of a mem_map RX | `smp_exec_map_of_a_process_killed_meanwhile_fails`, or the kernel stops on a process used after its space went |
| `break-spawn-check` | `smp-window` | The second look at x3, x5 and the life of the caller of process_create after the gap between its sections | A `smp_spawn_*_meanwhile_fails` test fails, or the kernel stops on a handle that went the wrong way |
| `break-idle-bell` | `smp-window` (`smp-idle-bell`) | One `fetch_or` of BELL by the sender, which sends the SGI only when POLLING was clear in the old value (the look and the write are two steps with a 2 ms wait between them) | A wake-up is lost, and the calls of the smp tests, the 20 000 pairs of `smp_idle_bell_loses_no_wake_up` among them, do not end |
| `break-idle-drain` | `smp-window` (`smp-idle-bell`) | The drain of the queues after a bell ends the poll | The same |
| `break-idle-irq` | `smp-window` (`smp-idle-bell`) | The read of ISR_EL1 in every turn of the poll | The probe kernel says that more than two windows of `smp_idle_poll_sees_an_interrupt_at_once` ended with an interrupt pending |
| `break-asid-reserved` | `smp-asid` | The numbers a CPU runs stay out of a new generation | The kernel stops on an ASID released while free |
| `break-asid-flush` | `smp-asid` | The deferred flush of the other CPUs after a generation | `smp_processes_keep_their_pages_across_asid_generations` |
| `break-asid-aside` | `smp-asid` | `aside1is` at the end of a process | `smp_processes_keep_their_pages_across_asid_generations` |
| `break-asid-retire` | `smp-asid` | The wait for every CPU to leave the tables before an ASID goes | The kernel stops at the first process whose tables a CPU holds |
| `break-unmap-local` | `smp-asid` | The broadcast of the TLBI of an unmapped page | `smp_unmap_reaches_a_thread_on_another_cpu` (on TCG; HVF hides it) |

A break for the check of one change is made by taking the change back in the
working tree and running the command; the report of the change says what
caught it. The probes of `window-probe` that need no break: the wait inside
the removal from a ready queue (`kcore` feature `ready-gap`: items of one
level, or of every level with the kernel feature `ready-gap`, for `STAFETO_READY_GAP=1
cargo xtask posix-procs`), the wait of a process at its stage Threads until
its timers fired (`hold_until_woken`), the hold of a `timer_create` between its
entry and its section (`entry_gap`), and the question for the state of a
thread whose wake is on its way (`info_in_flight`).

## Checks of several CPUs on a real machine (#1283)

`cargo xtask smp-check [CPUS] [--measure] [--soak] [--efi]` runs the kernel with the test init built for the tests of SMP alone (`smp-only`) on QEMU with GICv3 and `-smp CPUS` (8 by default, up to the 32 the kernel takes) and judges the console: every CPU in the boot report, SGIs between all pairs, the `OBJ` probe and a period of reclamation, threads running on every CPU, a page unmapped on CPU 0 faulting the thread that read it on each other CPU, pairs of calls with every CPU without a lost wake-up, suspend and kill on every CPU. `--measure` is the kernel with `smp-measure`: the rows of a call on the same and on another CPU, the wait for `OBJ` and the table of the takes by kind of section. `--soak` adds an hour of the storm of calls (`STAFETO_SOAK_SECS`), reported in windows of two minutes (#786).

On EC2 the same is `cargo xtask aws image --smp-check [--measure | --obj-soak]` and `aws boot --ami A --type T --cores N --end "smp-check: log complete"`; the saved console is judged by `cargo xtask smp-check read FILE N`. A GICv3 may describe its redistributors as several ranges (QEMU `virt` does from 124 CPUs on): the loader puts every range into the tree with `#redistributor-regions`, and the kernel searches each for the frame of a CPU; `smp-check N --split-redist` cuts the one range of a small machine in two, so that the second is used; `cargo xtask smp-split-redist`, part of ci, boots four CPUs that way in either order of the two ranges. On more than 8 cores the types are `c6g.4xlarge` (`--cores 12` or 16) and `c6g.8xlarge` (`--cores 20`). The speed-up of a program (#1289) has an image of its own: `cargo xtask aws image --smp-speedup`, then `aws boot ... --end "smp-speedup: result"`, and `cargo xtask smp-speedup-efi read FILE N`, which asks at least 0.75 of one thread's speed for each CPU; `cargo xtask smp-speedup-efi N` boots the same program on N CPUs of QEMU from the disk of the EFI loader. `cargo xtask smp-measure` stays the QEMU and HVF measurement of 2 and 4 CPUs.

### What has run on EC2

All runs were in `eu-central-1` on Graviton2, with one thread on each core. The figures of each are in the issue named.

| Date (2026) | Machine, CPUs | What ran | Result | Figures |
| --- | --- | --- | --- | --- |
| 25 December | c6gn.2xlarge, 1, 2, 4 and 8 | `smp-check --measure` | 32 of 32 tests passed on each | #1283 |
| 25 December | c6gn.2xlarge, 8 | the one-hour storm on `OBJ` (`--obj-soak`) | passed | #786 |
| 26 December | c6g.2xlarge, 4 | `smp-check --measure` and a 10-minute storm | passed | #1283 |
| 26 December | c6g.large, 1 and 2 | `nginx-fast` and nginx beside Linux nginx | measured | #1283 |
| 26 December | c6g.xlarge, 4 | `nginx-fast` beside Linux nginx, nginx alone | measured; the link was the limit of both sides with a page of 4,380 bytes, at a load above the network baseline of the type ([performance.md](performance.md#network-baseline)) | #1283 |

The following have not run on EC2: any check on more than 8 CPUs (12, 16, 20 and 32 run under emulation only), the web server beside Linux on 8 CPUs, a rate of message passing beside Linux, the wait for `OBJ` under a web load, and the break of the barrier of the idle switch (#786).

## What programs see of the CPUs

- `object_info` CPU (kind 15, no handle and no lock) gives the CPUs up, the
  ticks of one CPU since it started, those it slept in `wfi` and those its
  entries from EL0 spent in the kernel, the caller's CPU and, in x6, the CPU
  mask of the caller's process (below). The owner of
  a CPU counts the ticks of its entries when the entry polls (`Local::time`,
  3 instructions on the path of the null call) and its sleeps in `sleep`;
  the other CPUs read the words with one load each.
- `sysconf(_SC_NPROCESSORS_CONF)` and `_SC_NPROCESSORS_ONLN` and the listing
  of `/sys/devices/system/cpu` (which htop counts) give the CPUs that are up;
  `sched_getaffinity` (and so BusyBox `nproc`) gives the CPUs the process may
  use, its mask in the kernel (below) cut by the mask of its page.
  `/proc/stat` has a line `cpuN`
  for each CPU (user, system and idle from that call) and `/proc/cpuinfo` a
  record for each; the field `processor` of `/proc/<pid>/stat` is the CPU of
  the process's main thread.
- The process service puts the main thread of every new image (spawn, fork
  and exec) on the least busy CPU of the mask its page allows
  (`Page::cpus`, 0 for all) within the CPUs of its record in the service
  (`Record::cpus`, below). A CPU is busy when it was awake a quarter of
  the last window of 10 ms (the time asleep from `object_info` CPU, read once
  per CPU when a window closes) and each image put on it in the last two
  windows counts as one more. Before that load comes the count of the live
  siblings of the image on the CPU (the processes of the same parent placed
  there; a zombie, an orphan and the image itself are not counted): a CPU with
  fewer of them wins, so sleeping workers of one server, which add no load and
  whose marks have left the windows, stand on different CPUs. With a sibling
  alive, CPU 0 comes behind every CPU with as few of them. With no living
  sibling the order is the load alone. Among equals the CPU after the last
  choice wins,
  so images made in a row go to different CPUs. With more than two CPUs to
  choose from, CPU 0 is the last among equals (`BOOT_CPU` in
  `services/process/src/placing.rs`): the boot CPU takes every shared interrupt
  and the first netd instance, is often asleep while processes are made, and a
  worker that landed there ran below the network service. It is taken when it
  is less busy than every other, which marks of images made in the same moment
  can bring about. Where the mask of the image leaves CPU 0 out (the launcher of the measurement images keeps CPUs 1 to 3 for its workers) the mark of the parent's own placement does not count against its children, one mark of the parent's CPU whether or not it is still in the windows, and none for a parent the service never placed (an adopted record); everywhere else the parent's mark counts like any other. The parent of an exec is the process itself, so in such a mask an image made by fork and then exec stays on the CPU the fork gave it when no other CPU is lighter (#677). The step reads the
  records of the image and of its parent, so it costs the same with a hundred processes (`process-steps`
  places on one CPU too, with 248 children live). The threads a POSIX process makes
  afterwards are placed by its own layer (the next item).
  `sched_setaffinity` writes the mask of its process to its page, within the
  mask the kernel gave the process (EINVAL for a mask with none of those
  CPUs): the kernel moves no thread, so the mask works for the threads made
  later and for the next exec (`taskset -c N command`).
  **A call does not move the running thread (#670).** `sched_setaffinity`
  only records the mask in the page of the process (`lib/posix-abi/src/cpus.rs`);
  the main thread of an image stands where the process service's `place` put it
  when the process was made, and it stays there whatever the call says. A server
  that pins itself after `fork` (nginx's `worker_cpu_affinity` calls it in the
  worker) therefore keeps the CPU `place` chose: the pin holds only when `place`
  happened to choose the same CPU, and which CPU that is depends on the load
  window and on the last placement. The way to put workers on chosen CPUs is the
  mask of the record that starts them: the workers of a shell started from a
  launcher whose mask is CPUs 1 to 3 (the images of the measurement,
  `BENCH_PINNED_CPUS`) are placed on the least busy of those, in turn when they
  are made one after the other, and none stands on CPU 0 with the network
  service and its switch. A worker on CPU 0 runs below those services and is
  served in bursts (a starved worker of 11.11 used 20 jiffies where the others
  used 500). A call that moves the calling thread is a decision for the kernel
  notes, with no code yet.
- **The CPU mask of a process (#419).** A process has a mask of the CPUs
  its threads run on, set by its creator (`process_create` x8: 0 is the
  creator's own, otherwise a subset of it, ACCESS_DENIED for more) and never
  changed. `thread_create` refuses an explicit CPU outside it with
  ACCESS_DENIED, and a thread with no CPU asked goes to the CPU of the
  caller when the mask has it, otherwise to the lowest CPU of the mask, so
  that every thread of a process stays inside it (nothing moves a thread
  after it started). `init` gives each record the mask of the table
  (`Record::cpus`) cut to the CPUs that are up: the services and the drivers
  stand on `GENERAL_CPUS`, CPUs 0 and 1, and the processes of the shell on
  every CPU (`ALL_CPUS`). A record of a task of realtime that needs a CPU of
  its own names it. The threads a POSIX process makes take the allowed CPUs
  by turns, in rounds that start after the CPU of the thread that made the
  first of them (the home CPU), reach CPU 0 after every other CPU but home and
  end at home (CPU 0 has the shared interrupts and the first netd instance); a thread of SCHED_FIFO,
  SCHED_RR or SCHED_SPORADIC starts on the CPU of its creator. A thread stays
  where it started, and a program chooses with `sched_setaffinity` or
  `taskset`. Two consequences: a thread made as SCHED_OTHER and raised to
  real time later stays on the CPU of its turn, so priorities no longer order
  it against its creator on one CPU; and an ordinary thread whose turn falls
  on a CPU held by an endless SCHED_FIFO thread waits there, since nothing
  moves it. A program that needs either sets its mask before it makes the
  threads. The process service has every CPU, so that it can give a POSIX process the CPUs
  of its record: `init` passes the mask in ADOPT, and the service passes
  it explicitly to each child of fork, spawn and exec (an `x8` of 0 would give
  the child the service's own, every CPU). On four CPUs `nproc` in the shell
  says 4. The bound of response is claimed up to four CPUs (`B4_MAX`); on 8
  and more the system runs without a claimed bound.
- **Stack instances of the network service (#615).** `netd` runs one instance of its stack for
  each CPU of its mask, at most four, as a thread above every POSIX process (level 48, the switch
  58). In the normal images the mask is `GENERAL_CPUS`, so the instances stand on CPUs 0 and 1;
  the images of the measurement give `netd` all four. A process that stands on CPU 1 shares it
  with the instance of CPU 1 when its session is homed there, and the instance runs above it,
  so it keeps the same backstop as the switch: after `SWITCH_RUN_NS` (2 ms) without a rest of
  `SWITCH_REST_NS` it pauses `SWITCH_PAUSE_NS` (100 us), which bounds the time a flood of SYNs or
  datagrams for its ports can take from the processes below it. Where the service has the
  switch or a second device, one instance starts and every session stays on it (the methods of
  both are the first instance's alone); forwarding them to the first instance, so that the
  others serve sockets in such images, is left for later.
- **System thread limit (#842).** `abi::SYSTEM_THREADS` sets the size of
  the kernel's thread table and the initial share of `init` (1,024).
  Each parked request holds one caller's reply. `netd` checks at compile
  time that its ring can hold one request per system thread. The separate
  `abi::MAX_THREADS` limit of 128 applies to each process.
- **The shares of thread numbers and timers (#354).** The 1,024 thread
  numbers of the system and its 8,192 timers are shared out like the memory
  quota (kernel spec 7.5): a process created with `x6` and `x7` has counts of
  its own, taken off those of its creator's payer, and a process without
  them pays from the counts of its creator's payer. `init` has all of them;
  the process service has 768 numbers and 6,144 timers, so the POSIX
  processes, which the service makes without shares, cannot take a number or
  a timer from a driver, a service or a hard task, and the table checks that
  the shares add up to the system's less 128 numbers and 1,024 timers for
  `init`. A thread or a timer past the share is LIMIT_REACHED, which the
  POSIX layer shows as EAGAIN (`pthread_create`, `fork`, `posix_spawn`).
  `cargo xtask posix-shares` gives the service 24 numbers and finds
  `pthread_create`, `fork` and `posix_spawn` refused with EAGAIN at the end of
  them, a file of the RAM service still read, and `fork` working again once
  the threads ended.
- `cargo xtask cpus-dialog [N]` runs the dialog on N CPUs: `nproc` (the
  first two CPUs, or one), the CPU lines, `taskset -p`, one loop per CPU of
  the mask on different CPUs, the busy time of each, a command under
  `taskset -c` on the last CPU of the mask, `taskset -c 3` refused and htop
  with a meter for each CPU. `ci` runs it on 1 and on 4 CPUs.

## Not on several CPUs

- Two kernel tests, `last_shell_reference_comes_with_the_binding_reclaim` and
  `a_section_reclaims_one_address_space`, look at a portion without a quiescent point of its own
  CPU or with one CPU alone and skip on several CPUs, with a line: the stages of a process wait for the other CPUs. The measures under `-icount`
  are of one CPU.
- The probes of the shell, `posix-sock`, `posix-ipc`, `posix-poll`, `posix-pty`
  steps and `posix-tty-control-steps`: with TCG on 4 CPUs the boot of `posix-sock` takes
  17 times as long (every invalidation of the TLB reaches all vCPUs), and the
  watchdogs of the services fire.
