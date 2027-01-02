# Non-preemptible kernel paths

<!-- claim:kernel-bound,kernel-portions -->

Interrupts are masked inside the kernel (spec 8.1), so each path below
entirely counts toward the blocking time of any thread, even the
highest-priority one. The resource bounds include the limits of 128 threads
and 128 mappings of a process. Current measurements and their limits are in
[notes/m2-rust-posix-thread-capacity.md](../notes/m2-rust-posix-thread-capacity.md).
The table collects such paths with a work estimate for response-time
analysis (spec 15.3). A path whose work grows with the size of an object is
split into chunks with a resume point inside the object and polling for
pending interrupts between chunks (`arch::irq_pending`, spec 7.7). The last
reference to an object only puts it on the cleanup queue, process
termination only stops the running thread when that is one of the process's
and puts the process on the queue (the Threads stage stops the others), and
the kernel-exit loop (`sched::resume`) does one chunk between two interrupt
polls. A process is torn down in stages; progress (stage, number of
remaining table chunks, page-table walk path) is stored in the process
itself, and a process with work left goes to the head of its level after a
chunk. Teardown runs in two waves: the Stop stage terminates the children,
one a chunk, at level S (the greater of the process's ceiling and the
teardown level R), and the other stages run at R. The Threads stage runs
before it at S, `THREADS_PORTION` = 12 units a chunk (a thread 1 unit, one
waiting in IPC `WAIT_UNITS` = 2, one with a budget `BUDGET_UNITS` = 1 more,
and `EVENT_UNITS` = 7 more when its budget holds an event; a
thread of another CPU has no budget units here): no thread of the process runs between
its chunks, since none has an effective priority above the ceiling, the
cleanup queue wins over threads of its level, and the fast path of `send`
hands off to none of them. Levels between R and S get a one-time
interference of at most N x C_stop, N being the number of descendants (at
most Q / 8 KB) and C_stop the longest chunk of the Stop stage (it counts in
`x5`), plus the Threads chunks of the process and of each descendant, at
most ceil(2 x 128 / 12) = 22 each for threads with no budget, 39 with budgets
that hold no event (384 units, at least 10 in each chunk but the last) and at
most 128 when some hold one, none longer than B; levels
above S see one chunk. When a CPU has not passed a quiescent point since the gate of the
process went up, the Threads stage answers "not ready" and takes nothing off
the scheduler (`teardown.rs`, `control::gate_seen`, `qsbr::passed`); the
process goes back to the queue, and the interference to the levels below S on
that CPU is of the order of one chunk. Descendants are torn down before the parent, in depth-first
order through the head of the queue, and the kernel stack does not depend on
tree depth. Quota accounting (spec 7.5) adds one addition and one
comparison against the process's counter to each kernel-memory allocation
and release; a child's quota goes back to the parent in O(1) steps: what is
free at the Quota stage, what is freed later in the section that frees it,
and the pages of the shell with the shell. The pools live with their
payer (spec 7.8): a pool's growth charges a page against the payer's quota,
freeing a slot returns nothing to the quota, and the pages of the pools go
back to the allocator together with the payer's shell, in chunks. A channel
holds one queue on 64 levels with a bit mask (spec 6.3): notification
slots, or the receivers waiting in `receive` through slots of their own,
never both; enqueuing, delivery, and taking a waiter off cost O(1), and
every change to the queue happens under the scheduler's lock. Each level is
a ring whose head the queue keeps, so a queue of 64 levels takes 520 bytes.
Closing the last handle with `RECEIVE` only marks the channel closed and
puts it on the cleanup queue; the Close stage wakes the waiters, in chunks.
The queue counts what stands in it, one more at each insert and one less at
each removal, which `object_info` reads in O(1). A handle's label lives in
a session object (spec 5.3): when the last copy goes, `CLIENT_GONE` goes
into the session's slot, allocated beforehand, in O(1); the session itself
goes in a chunk of its own once `receive` or the Close stage took its slot.
Where that post would wake a receiver of this CPU that has a budget, the
wake may settle the budget's debt and arm its event, and a section that
lets several last copies go has no room for that. The session goes to the
cleanup queue at the highest of the cause, the receiver's level and the one
the notification lends, with the reference of the last copy, and its
portion posts `CLIENT_GONE`. Such a receiver gets it in a cleanup portion;
the order of this notification and the exit notification of the same
process (the stage Notify) is not promised. A receiver with no budget gets
it at once.

From part 1.3c on, a thread that waits in `send` stands in the channel's
queue through its own slot, as a request among the notification slots,
and a request a service took waits for its reply in a queue of the same
kind in the service's process, which takes a slot out wherever it
stands. A reply finds its client through a token, a word of the table of
thread numbers: 1024 entries of 16 bytes in memory the kernel takes at
boot, one per thread, which `thread_create` takes and the thread gives
back as it ends, or its chunk when it never started. The meeting of a
request with its receiver, the reply and every wait cost O(1). Bytes 0-63
of a message travel in registers; bytes 64 up to its length, at most 960,
go from the frame of the sender's message buffer into the receiver's
through the linear map, under the scheduler's lock and no other, and the
kernel reads no table of a program for them. A message carries up to
four handles: their values lie in the sender's buffer and are read once;
the room in the receiver's table, at most one new chunk of it, is made
outside the scheduler's lock before the meeting, and the handles then move
from table to table with their references, their values and info words
going into the receiver's buffer. A request that waits in a queue keeps
its handles in the sender's thread; they go, as closed handles do, when a
meeting finds no room for them, at the Close stage, or with the sender's
buffer when it ends. The Close and Buffers stages count each such handle
as one more unit of their chunk's work. When a side goes, the call does
O(1): a thread that ends leaves the queue its slot stands in, and a
client that ends while it waits for its reply leaves a mark in its entry,
which gives the reply `PEER_CLOSED`. The Replies stage of a service's
process wakes its clients with `PEER_CLOSED`, and the Close stage of a
channel the threads that wait in it, `CLOSE_PORTION` = 8 units a chunk (one whose
wake puts an event of a budget into the heap 3); each stands
at the higher of its cause and its top waiter (spec 7.7), and follows a
waiter whose priority rises. A request in registers alone to a receiver
that waits takes the fast path of `send` (spec 6.4): the same meeting, and
the receiver runs at once, when its level after the boost is above the
cleanup queue's and every ready thread's and no interrupt is pending; the
state is the one the slow path leaves.

ThreadInterrupt withdraws a live thread's current send or receive and wakes
it with Interrupted, keeping its thread number and message buffer. Queue
removal and wakeup take O(1) under the scheduler lock. After the lock it
releases the wait reference and up to four transit handles at the caller's
cleanup level. Closing a transferred RECEIVE handle can queue bounded
cleanup as described above. No queue is scanned and no memory is allocated.
A thread whose request a service accepted is not interrupted: BAD_STATE, as
for a thread that waits for nothing, and the reply comes once (spec 6.1).
The interrupt path neither leaves the queue of accepted requests nor marks a
token abandoned any more; only the exit of a thread does both (`sched::exit`,
`channel::cancel`), so that the reply finds PEER_CLOSED and a new owner of
the number never takes the old token.

ThreadUpcallRequest adds one coalesced pending bit and applies that same bounded
interruption to an enabled thread waiting in send or receive. A thread that
waits for a reply keeps its wait, and the entry comes on its way to EL0 after
the reply. A ready target keeps its scheduling level.
Before EL0 return, a constant state check selects the registered user entry;
a pending entry waits for an existing long-call continuation to finish.
ThreadUpcallReturn validates and copies a fixed 816-byte saved context from the
held buffer mapping, and explicitly reloads 528 bytes of FP/SIMD state. No user
pointer is dereferenced, no memory is allocated and no thread queue is scanned.
The user trampoline saves/restores its stack and 1088-byte IPC area at EL0;
that work can be preempted. Nesting consumes user stack, with entry masked during
the fixed scratch-area copy. Upcall path latency has not been measured.

From part 1.3b on, the timers of programs stand in binary heaps, their
nodes inside the timer objects (spec 10), and from part 1.3e on in a heap
for each level of 1-63, the priority of the timer's slot: arming, moving,
and cancelling a timer take O(log n) and allocate nothing, and the nearest
deadline of the levels whose firing is not queued is kept ready and read
in O(1); it is walked again, up to 63 levels, only when the top of a level
or the set of queued levels changes. The kernel's timer is armed for the
nearer of the end of the running thread's quantum and that deadline. Its
interrupt takes no timer off: each level whose top expired puts its own
item, one of 63 in memory the kernel takes at boot, at the tail of that
level of the cleanup queue, and a chunk of that item has 4 units
(`FIRE_PORTION`) for the expired entries of the level it takes off its heap, the replenishment of a budget taking 3 of them (`LIFT_WEIGHT`) and a timer 1; with more left the item goes to
the head of its level, otherwise the level's next top counts for the
kernel's timer again. Firings thus run at the level of their timers'
slots, as any chunk of cleanup at that level does, and delay a thread
above that level by one chunk at most. The lock of the timers and the
scheduler's lock are never held together: a timer posts its notification
only once the lock of the timers is released. A timer whose last reference
went is dying: it fires no more, and its own chunk takes it off its heap.
Here n is the number of armed timers of one level, at most 64 per process.

From part 1.3e on, `irq_bind` ties a shared line of the GIC to a channel,
one binding a line (spec 9). A table of 988 entries in memory the kernel
takes at boot names the binding of each line, so an interrupt finds it in
O(1): the kernel masks the line at the distributor, posts bit 0 into the
binding's slot at the slot's priority, as `notify` does, and ends the
interrupt; the line stays masked until `irq_ack`, and a closed channel
keeps it masked. An interrupt of a line no binding holds is masked and
ended. The kind of trigger goes into `GICD_ICFGR` at each `irq_bind`,
while the line is masked. The last handle to a binding masks its line and
frees its entry in O(1), even while a notification of it still waits in
the channel's queue, and a chunk of its own, after its last reference,
gives the channel's slot back. No work of an interrupt is deferred. The
latency of an interrupt of a device is the entry, the blocking time B, the
timers' part of a timer interrupt pending at the same time (the timers'
row), and the path of the delivery to the driver's first instruction.

From the same part on, `device_window_create` makes a device window: a
memory object over a physical range of device registers, rounded out to
whole pages, which touches no page of RAM or of any region of the GIC's
node; the list of those ranges comes from the device tree at boot, 16
regions at most. From part 1.4d on, a window over a page of the
console's port takes the port from the kernel, from its making to its
last chunk of cleanup: a counter goes up and down there, two range
compares and a branch. A window owns no frame: its
pages come from its base without a read of a list, and its chunk only
gives its place back. `mem_map` shows it as `Device-nGnRE` (as Normal Non-cacheable, with
`WINDOW_WRITE_COMBINE`, one branch of `memory::attrs`), R or RW,
never executable, in the chunks of any memory object. An SError taken at
EL0 still stops the machine; its report walks the running process's 128
mappings at most for the windows among them.

From part 1.3d on, a memory object takes all its frames when it is made,
up to 6 pages a chunk of `mem_create`: after a chunk that leaves pages and
finds an interrupt pending, the call starts over at its `svc`, with how
far it came kept in the object, which the calling thread holds meanwhile,
and its next entry goes on with no check made again. The handle goes into
the caller's table after the last chunk. The creator's quota pays for the
pages and the nodes of their list at once, into the object's own budget,
which goes back whole with the object. A memory object goes back to the
allocator 32 frames a chunk, two units of work each. The chunks of long calls count toward the
longest chunk (`x5` of `KERNEL_STATS`) as the chunks of cleanup do, each
from one poll for interrupts to the next, the checks of the first entry
and the end of the call included. An entry of the thread with another
call gives the long call up first, as the thread's end does, in a stretch
of its own that counts the same way: with an interrupt pending the entry
starts over at its `svc`, and the other call runs on the next entry, so
giving up and the first entry of a new long call are never one stretch.
`mem_map`, `mem_unmap` and
`mem_protect` change one mapping of a process, up to 16 pages a chunk (`maps::PORTION`), 8
when the pages become executable, with how far they came kept in the
calling thread and the mapping marked busy meanwhile, so that other calls
on it fail with `BAD_STATE`; each chunk first checks that the process
lives. A process has at most 128 mappings in one paid page of its page log.
A check of a range walks them and the message buffers of at most 128 threads; `mem_map` of a target of more than 16 threads walks the buffers in a section after the one that makes its entry, which the entry's range makes safe (no other call takes the range or puts a buffer in it meanwhile). What another call sees between the two sections: a `thread_create` with its buffer in the range is `INVALID_ARGS`, and so is a second `mem_map` that overlaps the range (the entry is in the table), even when the first `mem_map` ends with `INVALID_ARGS` afterwards; a `mem_unmap` or `mem_protect` of the busy entry is `BAD_STATE`. `mem_map` charges the process whose space it is
for the most tables its range may take up front, and gives back what its
chunks did not take at its end, so its chunks never fail; tables stay
until the space goes. A chunk that makes pages executable first makes the
instruction cache coherent for their frames through the linear map; a
chunk of `mem_unmap` or `mem_protect` drops the TLB entries of its pages
with one `tlbi vale1is` a page between one `dsb ishst` and one `dsb ish`,
and none of these paths takes an `isb`, since the way back to EL0
synchronizes. A caller that ends midway leaves the mapping with what its
chunks did, in O(1); the stage Mappings of a process lets its mappings go,
after the stage Space took its ASID. The segments and the stack of `init`
are memory objects that `init` pays for and its mappings hold, and the boot
image is a memory object over frames the allocator never gets, whose chunk
gives back only its place. From the same part on, a frame that goes back
to the allocator is two units of work of a chunk, since its free may merge
free blocks up to the highest order and costs about two releases of a
handle: the Buffers stage gives back the buffers of 16 threads with no
handles a chunk, and the Shell stage six pages; a thread goes into a chunk
of the Buffers stage only when its units fit, so that a chunk does at
most 8 units (32 until the OBJ step, part 2, 64 until the cleanup of part E1-G1, below). The chunks
that give frames back are measured with each
frame alone in its free block of 4 MiB, which it merges back up to. The
Buffers chunk is measured with the threads whose units fill it with the
most handles: six threads, five with four handles on their way and one
with none, each handle the last copy of a session whose receiver waits
(eleven threads, ten with four handles and one with two, at 64 units).

Part 1.4e adds in-tree `icount` cases for 11 buffers with 42 handles in
transit, 32 charged shell pages, a 64-thread stop, a first `mem_create`
from a highest-order free block, and `thread_exit` after closing the last
channel handle. On 512 MB their measured costs are 5,116, 15,030, 8,368,
11,368 and 1,032 ticks respectively. The buffer fixture uses resource
handles; the earlier 20,069-tick bound includes sessions whose
`CLIENT_GONE` wakes receivers, so it remains the bounding case. The
shell's former 32-page chunk took 58,634 ticks with test-build poisoning;
its six-page chunk takes 11,388 (15,030 for eight pages before the step that put each chunk in one section of `OBJ`). The normal build's null call is 271
ticks after adding entry-to-poll timing, while the `icount` build's null
call is 277 ticks with per-call maxima enabled.

The cleanup after audit 3 brings the session cases of the out-of-tree
measurement into the tree, as rows of the line `teardown portions ticks` of
the `icount` build: `session_buffers`, a Buffers chunk of 11 frames each
merging up to the highest order and 42 handles in transit each the last
copy of a session whose receiver waits, 20,079; `session_handles`, a
Handles chunk of 64 such last copies, 20,536; and `stop_senders`, the end
of a process with 128 threads each waiting in `send` through the last
copy of a session of a channel of its own, 42,539 (`stop_threads`, the
same with 128 ready threads, is 24,367); in both the kernel holds the
last reference to each thread, as when the program closed its handle to
it, so that each thread also goes on the cleanup queue. The out-of-tree
measurement itself, run on the same code, gives 19,928 for its Buffers chunk
and 19,767 for its Handles chunk: its receivers wait above the level of
the sessions' slots, while those of the tree wait below it and each wakes
boosted to the slot's level, some 7 ticks a wakeup (with its receivers at
11, the tree gives 19,785 and 20,088). The same build measures the calls
of upcalls and of a request's identity (the line `upcall ticks`); xtask
prints the longest row of the lines of portions and short calls
(memory, timer, interrupt path, device window, upcall and teardown, the
count `threads` aside)
as `B on <machine>`, with the line it comes from.

Stage 3 takes the stopping of the threads out of the call: the rows
`stop_threads` and `stop_senders` give way to `end_call`, the call part of
the end of a process with 128 threads, the running one, as in
`process_exit` or a fault, and 127 waiting in `send` through the last
copies of sessions of channels of their own, 335 (174 with no running
thread to take off); `threads_ready`, the longest Threads chunk of a
process with 128 ready threads (64 threads), 12,189 with the threads on
a level each, 1-63 in turn, 12,127 with all on one level (the line
`threads ready ticks`); `teardown_threads`, the same with the 127
senders (32 threads), 10,747; and `child_threads`, the longest chunk of
the teardown of a parent whose child has the 127 senders, 10,747. In all
these teardowns the kernel holds the last reference to each thread, and
the measurement fails when any chunk of them, the threads' own cleanup
included, is longer than the `session_handles` of the same run
(`KERNEL_STATS` `x5`). B stays 20,536 (`session_handles`). A process
whose only thread ends it skips the Threads stage.

Part E1-G1 gives the kernel room under B. `session_handles`, the longest
row, ran exactly as long as the budget B (20,410 ticks since 637d3a6), and
`session_buffers` (20,029) came next, so any growth of a path broke the
bound at once. The Handles stage now releases 32 entries a portion, half
a chunk (`HandleTable::release_step` takes the count and keeps a cursor
inside the last chunk; the chunk goes back with its last half, the
directory with the last chunk), and the Buffers stage does 32 units
(`BUFFERS_PORTION`). The same rows measure 10,313 and 10,051 ticks on both
machines, `buffers` 2,560 (512M) and 2,534 (2G). The longest path of the
kernel is then `first_map`, 16,738 on 512M (six tables when a range
crosses the bound of `REGION`), and `release`, 16,060 on 2G (32 frames
with merging), `shell` and `threads_ready` following with 14,938 and
14,556. The price is twice the portions of the Handles stage for a
process with full chunks, each adding the choice of a cleanup queue; the
work and the response of the threads above the level of the cleanup are
unchanged. Two numbers now stand in `xtask`: `TERM_B` (20,410), the
budget of the blocking term for the response-time analysis and for the
steps of the services, and `KERNEL_B_MAX` (18,000), the bound on the
kernel's own longest row, which `kernel-test icount` fails above; the
margins print as `B margin on <machine>`: 1,262 of 18,000 and 3,672 of
`TERM_B` on 512M, 1,940 and 4,350 on 2G. Growth of the kernel up to
18,000 goes unremarked, beyond it needs a decision (another split, or a
higher bound with the reason written down), and the services keep the
budget they were promised. The row `session_handles` no longer bounds the
threads rows: every row of the line, the new `teardown_any` among
them (the longest portion of any kind in the four teardowns of the threads
rows, 14,495), is compared with `KERNEL_B_MAX` by xtask. `session_buffers`
now measures 10,082: a seventh thread with no handles waits for the next
portion, so a larger `BUFFERS_PORTION` fails the measurement itself.

Between the end and its Threads chunks, a thread of the ended process
that waits in `receive` stays in the channel's queue: on a channel that
a live process receives on too, it takes requests and notifications as
any receiver does (spec 6.8, 7.7). Its client wakes with `PEER_CLOSED`
at the Replies stage, and a notification goes with the process. Keeping
`post` O(1) leaves this so: a handle with `RECEIVE` goes to a new
instance of a service only after the end notification of the old one,
which comes after the Threads stage; init never holds one (`REGISTER`
refuses it). The `thread_exit` that ends a process with 8 stopped
threads (`thread exit after close`) falls from 1,135 to 351, since the
Threads stage stops them.

The last column holds instruction counts of the kernel built at
opt-level 2 (spec 14), measured after stage 1.3 (the lines xtask
prints after part 1.4a), in QEMU
11.1 (`virt`, `cortex-a72`, 512 MB; the stages Buffers and Shell on
`cortex-a53` with 2 GB, whose free blocks of 4 MiB their measurement
needs) under `-icount shift=4,sleep=off`, where
one tick of `CNTVCT_EL0` is one instruction: calls from EL0 round trip,
1000 times each, less the empty measurement; chunks as the longest time
`KERNEL_STATS` records (`x5`, `x8`). The counts see no
barriers, exclusive accesses, `TTBR0` switches or cache misses, which cost
several times more on hardware; they compare versions of the kernel, and
bounds in time come from hardware (spec 15.3). An empty cell is a path not
measured yet. Counts marked "test build" come from the kernel's own tests
under -icount, whose hooks change the shape of the code. The build that
ships is measured by the test init under -icount, which prints
`normal build ticks: null=271 clock=314 yield=384 notify=890
round_trip=1825`: call 0, `clock_now`, `yield` with no other thread at
the caller's level, `notify` with the `try_receive` that takes the slot
back, and a round trip of 8 bytes to a thread of the same process. Both
sides make raw calls, so the line counts the kernel and not the code of
`rt` or the profile the test init builds with. The
kernel test `ipc_round_trip_is_measured` prints the round trip of a
request in the test build, `ipc round trip ticks: null=277 switch=493
fast=1990 slow=2216 buffer=3116 handles=4418`: an empty call, one switch between
threads of two processes (half of a yield there and back), and a request
answered by a service of another process that waits in `receive`: on the
fast path, with the fast path off, with 1024 bytes each way, and with four
handles each way. The lower bound of a round trip, two switches and one
empty call, is 1263 there; the fast path saves 226, and the two copies of
960 bytes cost 1126. The chunks of the stages that release handles are
measured at the costliest unit, where the last copy of a session wakes a
receiver of its own channel with `CLIENT_GONE`. The kernel test
`memory_portions_are_measured` prints the longest entries of the long
calls of memory objects in their worst cases there (spec 15.3), each from
the kernel's dispatch of the call to its end with an interrupt pending all
along, so that an entry takes one chunk: `memory portions ticks:
create=11172 map=5573 map_exec=8063 unmap=2706 protect=2847
protect_exec=6287 release=16183 first_map=13825`. On the `cortex-a53`,
whose instruction cache the kernel flushes whole, `map_exec` is 5,880,
`protect_exec` 4,139 and `first_map` 11,767. Allocations are measured
with free blocks of lower orders at hand. The Shell stage of
the test build also fills each page it gives back with poison; its count
here is without the poison, as in the normal build. The kernel test
`timer_firing_is_measured` prints the timers of programs in their worst
cases there (spec 15.3), `timer portions ticks: interrupt=5520 fire=4421
set=2364 timers_8192=2976`: the timers' part of an interrupt that finds the
tops of all 63 levels expired, a chunk of firings that takes 4 timers off
a heap of 8,130 of one level, each waking a receiver of its own channel,
`timer_set` of the top of that heap to a deadline before every other,
among 63 levels with timers, and `timer_cancel` of that timer, the root
then, whose place the last node takes, 13 steps down. The system then
holds `abi::MAX_SYSTEM_TIMERS`, 8,192 timers, and the next `timer_create`
fails with `LIMIT_REACHED`: no heap is deeper than 13. The kernel test
`interrupt_path_is_measured` prints the paths of interrupt bindings there,
`interrupt path ticks: driver=687 bind=693 ack=126 portion=252`: the
delivery of an interrupt of a bound line to a driver of another process
that waits in `receive`, from the `svc` of a thread below it that makes
the line pending to the driver's first instruction, with no timer armed;
the first entry of `irq_bind` whose pool of bindings takes a page;
`irq_ack` of a masked line; and the chunk of a binding that goes. The
kernel test `device_windows_are_measured` prints device windows there,
`device window ticks: create=734 map=7280 release=237`: the first entry
of `device_window_create` whose pool of memory objects takes a page; the
longest entry of `mem_map` of 64 pages of a window into a new process,
the first with its checks and the tables of the range; and the chunk of a
window that goes.

| Path | What it does | Estimate | Instructions under -icount |
|---|---|---|---|
| entry and exit (`vectors.S`, `handle_exception`, `sched::resume`, `thread::run`) | saves the thread's registers, decodes ESR and the call number, writes the result, polls for pending interrupts, decides who runs, and returns to EL0; every entry pays it, an interrupt too | constant | 271: call 0 from EL0, which fails with `INVALID_ARGS`, in the normal build |
| `AddressSpace::retire` and `SpaceRelease::step` | `retire` moves `TTBR0` off the tables and drops their TLB entries together with the ASID (`tlbi aside1is`); a step reads up to 512 words of one level 0-2 table and returns at most one table to the allocator, the root last | constant: `retire`; a step: up to 512 reads and one table; `AddressSpace::destroy` (tests, and `process::create` that ran out of pool space, with a single root table) does all steps back to back |  |
| issuing an ASID (`tlb::switch_to`, `AsidAllocator::activate`) | looks for a free number in the generation map; runs on every `thread::run` into a process whose space has no ASID of the current generation: the space's first run and the first run after a generation change | constant: up to 1024 map words with 16-bit ASIDs, up to 4 with 8-bit |  |
| ASID generation change (`tlb::switch_to`) | when no free numbers are left: zeroes the number map (8 KB), flushes the TLB (`tlbi vmalle1`), walks the CPUs for the numbers they run (`new_generation` and `adopt` in `kcore/src/asid.rs`), then issues a number as in the row above | zeroing 8 KB, a TLB flush, issuing a number, and a walk of at most `MAX_CPUS` CPUs |  |
| loading `init` at startup (`init::load`, `memory::create_whole`, `process::map_whole`) | each segment and the stack go into a memory object of their own, made whole with every chunk of `mem_create` in a row, the bytes of the file copied into its frames through the linear map, and mapped with every chunk of `mem_map` in a row | the size of `init`'s program and stack, with interrupts masked; only at startup, before the scheduler runs, and in the kernel's tests |  |
| `arch::cache::sync_icache_frames` | `dc cvau` and `ic ivau` over the cache lines of whole frames through the linear map, with one set of barriers; on a VIPT instruction cache (A53), a flush of the whole instruction cache (`ic ialluis`) takes the place of `ic ivau` | frames / line size; a chunk of an executable mapping: 8 pages |  |
| FP/SIMD switch in `thread::run` | saves the outgoing thread's registers and loads the incoming thread's (528 bytes each) | constant: 1056 bytes |  |
| `debug_write` | puts up to 64 bytes into the kernel log as one record (a read of the counter, a copy of 64 bytes, two counters); while no device window covers the console's page, also writes them to the PL011 synchronously, waiting for room in the transmit queue, with a CR before every LF | with a window: constant; without one, up to 128 characters: on hardware at 115,200 baud and 10 bits per character, about 11 ms; instant in QEMU; after 1.4d only early boot, time with no driver and the test images print this way; every write to the port, a whole `kprintln!` line (formatted into a 128-byte stack buffer first) or a record of the log, goes out under one spin lock of the port, and under the same lock, once the bytes are out and until the first device window over the port or a panic, goes into the boot log (`log::boot_add`, `kcore::log::BootLog`): one copy of 80 bytes for each 64 bytes of the write, so two at most for a line of 128 characters (bound 2, `tools/wcet/bounds.toml`), nothing when the log of 128 records is full (a count only), no `OBJ` and no lock of its own, a release store of its length, so the wait for it adds at most (CPUs - 1) lines of up to 128 characters, about 3 x 11 ms on 4 CPUs at 115,200 baud and nothing in QEMU, only in the modes that have no driver; the panic path waits for it 50 ms at most and writes without it after that | 499 under -icount (normal build, `log ticks` of the test init): the whole call of 64 bytes behind a window |
| `object_info` | reads process fields (state, quota count, three handle-table numbers), a thread's state, what it waits for, its priorities and policy under the scheduler's lock, a channel's counts of its queue under the scheduler's lock, its sources and whether it is closed, a memory object's or a device window's size, pages, mappings and references, a binding's line, mask and trigger, the label of a labelled copy of a channel for `LABEL` (two lookups and a compare), the actual calling Thread for `THREAD_CURRENT` (one lookup and object comparison), inserts one owned handle of a subset of `MANAGE | DUPLICATE | TRANSFER` for `SELF_THREAD` using the paid handle table, or kernel counters for `KERNEL_STATS`: the scheduler's and frame allocator's under their locks, the queue length and the longest chunk under the queue lock taken twice, and the atomic pool page counter; for `LOG`, a walk of the 64 records of the kernel log and a copy of up to 12 records, 960 bytes, into the caller's message buffer through the linear map; for `LOG` with `abi::LOG_BOOT` (the boot log, `log::boot_peek`), one acquire load of the length of the boot log and a copy of up to 12 of its records, 960 bytes, the same copy with no walk of a ring and no seqlock, since the published records never change | constant with bounded paid handle-table insertion for `SELF_THREAD`; for `KERNEL_STATS`, four lock acquisitions, one at a time; for `LOG`, 64 records and 960 bytes; for `LOG_BOOT`, 12 records and 960 bytes (loop bound 16, `tools/wcet/bounds.toml`) | 810 under -icount (normal build, `log ticks` of the test init): the whole call of `LOG` that takes a full batch |
| the last reference to an object (`object::release`, `process::release`, `thread::release`, `memory::release`) | puts the object at the tail of the cleanup queue at the level of the cause: the cleanup level of the thread whose call or fault released the reference (its effective priority; with a budget, the higher of its base and effective priority, at most 32), or the level of the object whose chunk released it; a live process is terminated in the process, as in the process termination row, without threads | constant: insertion at the tail of a level and a mask bit; no nested teardown |  |
| pool growth (`kcore::slab::PaidPages`: the payer's pools of threads, blocks (the chunks and the directory of its handle table), child shells, channels, sessions, timers, memory objects, and interrupt bindings) | only when the pool has no free slot: charges a page against the payer's quota, takes an order-0 frame, and lays the page out into slots; when the entries of the payer's page log have run out, first takes a list page the same way | constant: up to two charges and two order-0 frames (each at most `MAX_ORDER` = 10 splits in `FRAMES`) and laying a page out into slots; freeing a slot is O(1) and does not call the allocator |  |
| a chunk of the Threads stage (`process::clean`, `stop_threads`) | from the `threads_next` cursor on, each thread of the list leaves the scheduler for good (`sched::exit`) at level R: a thread that waits in `send`, `receive` or for a reply first leaves its queue and lets go what its wait held (2 units), any other thread 1 unit, THREADS_PORTION = 12 units a chunk (64 until the OBJ step, part 2) in the section of the check of the gate; the kernel's reference goes, which may queue the thread; the process goes to the head of level S, and after the last thread moves on to the Stop or the Replies stage; a thread that leaves the list moves the cursor on | up to 12 units: 6 threads in IPC or 12 others, each O(1), fewer with budgets (6 with no event, 1 with an event and up to 3 units more); a sender through the last copy of a session posts `CLIENT_GONE` as `notify` does | instructions under -icount, each row at most 3,500, the rule for the size of a portion (#1321): 3,208 (`threads_ready`), 2,422 (`threads_budget`, budgets with no event), 3,170 (`threads_event`, budgets whose events are in a full heap, one to three threads with no budget; 25,997 before the weights); 2,565 (`teardown_threads`): 6 threads waiting in `send`, each through the last copy of a session of a channel of its own |
| a chunk of the Stop stage (`process::clean`, `stop_child`) | the child at the `stop_next` cursor: if it is alive, terminating it as killed at level R (the process termination row); the cursor moves on; the process goes to the head of level S, and after the last child moves on to the Replies stage | constant: the child's termination and up to three O(1) queue operations; no longer than the former Children chunk | 2,384 (test build, `child_threads`) is the longest chunk of the teardown of a parent whose child has senders: a Threads chunk of the child |
| a chunk of the Replies stage (`process::clean`, `wake_clients`) | clients of the top level of the queue of requests the process's threads accepted, up to 32 units of them (a client 1, one with a budget 2, one whose wake puts an event into the heap 11; the first whatever it weighs), under one hold of the scheduler's lock: each leaves the queue and gets `PEER_CLOSED` in `x0`, and goes to the tail of its level with a new quantum; with clients left, the process goes to the head of the higher of R and their new top level, otherwise on to the Children stage at the head of level R; with no client, one chunk that only moves on. The stage stands at the higher of R and the top client | up to 32 units | under -icount the hold of `OBJ`, within `CLEANUP_HOLD_MAX` 3,800: 3,452 (32 clients with no budget), 3,205 (2 whose four replenishments a debt of just under two budgets passes, and 10 with none) |
| a chunk of the Children stage (`process::clean`) | the first child in the list, terminated by the Stop stage: the process goes to the head of level R, and the child to the head of its stage's level right before it (`process::hasten`) | constant: an insertion at the head and a raise |  |
| `process::hasten` (the Children stage, `process_kill` of a terminated process) | R grows to the level of the call; a process in its stages goes to the head of its stage's level (`cleanup::raise`, which interrupts the CPU of the queue when the level rose); a shell is not moved: the last reference queues it at R or above (`queue_shell`) | constant: a removal from a list and an insertion at the head |  |
| a chunk of the Handles stage (`process::clean`) | `HandleTable::release_step`: up to 8 entries (`HANDLES_PORTION`, an eighth of a table chunk, with a cursor inside the chunk; an empty chunk of 64 takes 8 portions); each entry's object is released in O(1): the last copy of a session posts `CLIENT_GONE` as `notify` does, or queues the session when the receiver it would wake has a budget, and the last handle with `RECEIVE` closes its channel; the chunk goes back with its last half and the directory with the last chunk | up to 8 entries, each no costlier than `notify` | 3,149 (test build, `release holds: Plain handles=`): 8 last copies of sessions, each `CLIENT_GONE` waking a receiver of its own channel; 1,183 with receivers that have a budget, whose wakes take portions of their own of 877 at most with the budget in debt (`release holds: Debt`; 7,154 while the release woke them) (32 entries and 10,313 until the OBJ step, part 2) |
| a chunk of the Space stage (`process::clean`) | the first chunk takes the space away from the process and does `AddressSpace::retire`; each following one does `SpaceRelease::step` | see the `AddressSpace::retire` row | 4,264 (test build): a step |
| a chunk of the Buffers stage (`process::clean`) | returns the message-buffer frames of threads stopped by termination, releases the handles of the requests of those that waited in `send`, up to 4 each, as `handle_close` does (the last copy of a session posts `CLIENT_GONE` as `notify` does), and what a long call a thread was making held: the object of a `mem_create`, whose last reference puts it on the cleanup queue, or a mapping a change left midway, which keeps what its chunks did; and removes the threads from the process's list; BUFFERS_PORTION = 8 units of work a chunk (32 until the OBJ step, part 2), a frame two and each handle or object one more, a thread going into a chunk only when its units fit, so the frames of 4 threads with no handles take one chunk | up to 4 frames, each through merging free blocks in `FRAMES` up to the highest order and returning the frame to the quota, and with handles up to 8 units, each handle no costlier than `notify` | 782 (test build, `buffers`): frames of threads with no handle; 2,741 (`session_buffers`): frames and handles in 8 units, the handles the last copies of sessions whose `CLIENT_GONE` wakes a receiver |
| a chunk of the Mappings stage (`process::clean`, `maps::release_all`) | up to `MAPPINGS_PORTION` (16) mappings of the process's table, busy or not, leave it in one section of `OBJ` and release their memory objects, whose last references put them on the cleanup queue; the last chunk lets the table go, and the paid table page stays in the page log until shell cleanup | up to 16 mappings at O(1) each, and a scan of 128 slots | below the 4,221 (test build) of 64 mappings in one chunk, 62 of them the last references to their objects |
| a chunk of the Quota stage (`process::clean`) | returns the free part of the quota to the parent (`Account::return_free`; memory freed later goes on to the parent in the section that frees it, `process::refund`, one step up: two accounts) and removes the process from the parent's list of children | constant |  |
| a chunk of the Notify stage (`process::clean`, `notify_exit`) | if the process has an exit channel, posts bit 0 into the slot in its shell as `notify` does: delivery to a waiting receiver, or enqueuing in the channel's queue, where the slot holds the shell; a closed channel gets nothing | constant: as `notify` |  |
| a chunk of the Shell stage (`process::clean`) | `PageLog::release_step`: up to six pages of the process's pools and of its log are taken off the log and (in the test build) filled with poison outside any section, then go back to the allocator in one section of `OBJ`, each returned to the quota; the last chunk returns the shell's slot to the parent's pool, the slot in the exit channel's limit and the reference to that channel, and the rest of the quota to the parent (`Account::return_rest`), and releases the reference to the parent's shell (the last one enqueues it) | up to six frames, each through merging free blocks in `FRAMES` up to the highest order; in the test build, also writing 4096 bytes of poison per frame; the rest is constant | 2,060 (test build, `shell`): six pages; the images that measure leave the poison out, which took 4,000 instructions a page (11,388 for six pages with it); the former 32-page chunk took 58,634 |
| the last channel handle with `RECEIVE` (`channel::release`: `handle_close`, the Handles stage) | marks the channel closed; if threads wait in it or slots stand in it, puts the channel at the tail of the cleanup queue at the higher of the level of the cause and the top level of its queue, with the queue's reference (the Close stage) | constant: checking the queue's mask and one enqueue |  |
| a chunk of the Close stage (`channel::clean`) | heads of the top level of the channel's queue, 8 units of work (below, in one section of `OBJ`; 32 units in a section for each head until the OBJ step, part 2): the threads waiting in `receive` or in `send`, each of which gets `PEER_CLOSED` in `x0`, goes to the tail of its level with a new quantum, and lets go of what its wait held, the channel or a copy of a session (the last copy posts `CLIENT_GONE`, which a closed channel refuses), and a sender of the handles of its request, up to 4, each released as `handle_close` does; or the slots, each emptied and letting go of its owner after the lock (a session with no copies goes on the cleanup queue); what the heads held goes at the level of the cause; with heads left, the channel goes to the head of the higher of the cause and their new top level, otherwise the queue's reference goes | 8 units of work (`CLOSE_PORTION`): a head one, and each handle of a sender's request one more, no costlier than `notify`; up to 8 heads at O(1) each, or fewer heads with their handles, at most 7 + 1 + 4 = 12 units | 3,844 (test build): the first of the two chunks of a channel with 60 waiting receivers; 10,166 (test build): 8 senders with 32 handles, each the last copy of a session whose `CLIENT_GONE` wakes a receiver; 5,581 when nobody waits, with the copies of the sessions the requests went through |
| a chunk of the channel shell (`channel::clean`) | returns the channel's slot to the payer's pool of channels (nothing goes back to the quota) and releases the reference to the payer's shell | constant |  |
| a thread-cleanup chunk (`thread::clean`) | unmaps the message-buffer page if it is still there, with the handles of a request the thread made, up to 4, released as `handle_close` does, and what a long call it was making held: the object of a `mem_create`, or, for a change of a mapping, the mapping keeps what the chunks did and the rest of the prepaid tables goes back (`process::abandon_change`); gives the number of a thread that never started back to the table of thread numbers (its count stays, and an entry at the end of its count retires), removes the thread from the process's list, returns the slot to the process's pool of threads (nothing goes back to the quota), and releases the reference to the process | constant: up to 4 handles, each no costlier than `notify` |  |
| the kernel-exit loop (`sched::resume`) | on the empty kernel stack: polling `ISR_EL1.I`, acknowledging and handling an interrupt, a scheduling decision, then a thread, one cleanup chunk, or `wfi` | constant without a chunk; at most one chunk between two interrupt polls, and a chunk only starts with no interrupt pending, so the blocking time of any thread gains the longest chunk, of cleanup or of a long call (the kernel measures both and returns the longest in `x5` of the `KERNEL_STATS` kind from `object_info`) |  |
| a scheduler decision (`sched::resume` and the events `sched::{start, exit, yield_running, set_priority, timer_fired}`) | `kcore::sched` operations: inserting at the head or tail of a level, removing from a ring, picking a level from the mask via `clz` with the cleanup queue's level at the top on entry, the timer deadline; `sched::exit` of a waiting thread first takes its slot off the channel's queue, or off the queue of accepted requests of the process that took its request and marks its entry of the table of thread numbers, gives the thread's number back, and lets go of what the wait held after the lock (the last copy of a session posts `CLIENT_GONE` as `notify` does); `set_priority` of a waiting thread moves its slot within that queue, and after the lock raises a channel at its Close stage or a process at its Replies stage to its new top waiter (`cleanup::raise`) | constant, independent of the number of threads; `sched::exit` with the last reference to a thread or to a channel puts it on the cleanup queue |  |
| a timer write (`Armed::set`, `sched::timer_fired`) | `CNTV_CVAL_EL0` and `CNTV_CTL_EL0`, then `isb`, only when the needed deadline changed: the nearer of the end of the running round-robin thread's quantum and the nearest deadline of the levels of timers whose firing is not queued, which `sched::decide` reads in O(1) before it takes the scheduler's lock; returning to the same thread leaves the timer untouched; a timer interrupt disarms it until EOI | constant: three system-register writes and two `isb`s per deadline |  |
| the timers' part of the timer interrupt (`timer::expire` in `sched::timer_fired`, before the EOI) | walks the levels that have timers and whose firing is not queued, marks those whose top expired as queued and finds the nearest deadline of the rest in the same walk, and puts the item of each expired level at the tail of its level of the cleanup queue; no timer leaves its heap | constant: a walk of up to 63 levels and 63 enqueues | 5,520 (test build): all 63 levels expired |
| the opening of the gate of LPIs (`sched::timer_fired`, `kcore::gic::LpiGate::due`) | the timer's interrupt at the end of the window writes `ICC_PMR_EL1` and `dsb sy`; the LPIs held meanwhile come after it | constant: one system-register write and a barrier | 100 under -icount for the whole interrupt (`lpi path ticks: open`) |
| a chunk of firings (`timer::fire`) | reads the counter once; up to 4 timers of the item's level that expired by then leave its heap, the earliest first, outside any section (16 until the OBJ step, part 2); one section of `OBJ` then posts for them all: each that is not dying posts bit 0 into its slot at that level, as `notify` does: the top waiting receiver gets it, or the slot goes into the channel's queue and holds its timer; a dying timer posts nothing; with expired timers left the item goes back to the head of its level, otherwise the level settles and the nearest deadline is walked again; the chunk's time goes into `x8` of `KERNEL_STATS` | 4 steps of O(log n), 4 posts of O(1) and a walk of 63 levels | 4,421 (test build, `fire`): 4 timers off a heap of 8,130, each waking a receiver of its own channel (13,276 for 16 until the OBJ step, part 2) |
| the event of a time budget in a chunk of firings (`budget::fire`, in the section of `timer::post_fired`) | an entry of a budget stands in the heap of its thread's level beside the timers: when its overrun asks for it (`kcore::budget::Server::check`, which cannot post under the scheduler's lock) it fires at once, and the section posts bit 0 into the budget's place (`Source::post`, the slot of the channel the creator gave, O(1), as the post of a timer) once for each overrun the place was not told of (an overrun left untold when the thread ends is told when the budget's next thread becomes ready), then replenishes the thread when its replenishment is due (`sched::replenish`, the loops of `Server::check` over the queue of 4 and `channel::requeue`, which for a thread that waits for a reply or queues in a channel goes on along its chain, at most 8 threads) | one budget in a chunk (its weight is 3 of the 4 units), beside 1 timer at most: one post, one replenishment and one walk of 8 threads | measured in the budget-hog probe (the line `budget overrun`) and the kernel test `an_overrun_posts_one_notification_for_each_period`; test build under -icount, the first chunk of budgets due together: 597 (`budget firing ticks`), 860 with a receiver (`budget notice firing ticks`), 3,068 with one timer and a chain of 8 holders (`budget chain firing ticks`), 3,167 when the replenished thread also keeps a level that is looked at again, its client ended and a queued sender taking the payment over (`budget review chain firing ticks`), 2,179 with a chain of 8 requests waiting for replies (`budget reply chain firing ticks`); the calls that walk a chain of 8 in their own section: `lift walk ticks: send=2617 priority=3089 unbind=3375 rebind=3512` |  |
| `thread_bind_budget` with no budget (`budget::unbind`, `sched::unbind_budget`) | in one section of the scheduler's lock under OBJ: closes and charges the stint that runs (`Server::stop`), takes the ticks the thread lent and pays them to the client of its request or to the sender that lifted it (`channel::pay_loan`, one `Server::owe`: an addition to the usage, which the wake of the client settles), takes the budget off the thread and its event out of the heap (`Heap::remove`, O(log n)), sets the level to min(base, `free`) and moves the slot of a thread that waits (`channel::requeue`, up to 8 servers of the chain, `LIFT_DEPTH`); then tells the place of the budget of an overrun it had not told (one post) and lets the binding's reference go | constant: the work of a reply and of a replenishment together | measured by the kernel tests of the unbind and the line `budget overrun unbind` of the budget-hog probe; number not measured under -icount |  |
| a request that queues behind a thread that took a notification (`channel::hold_notice`, `channel::queue_holder`) | the thread that took a notification from a channel, in a receive or by the post that woke it, is the channel's holder (`Channel::server`, and its boost token tagged as a notification's) until its next receive or send; a request that queues in that channel lifts it as it lifts the holder of a request, by one `sched::boost`, and names itself as the sender that pays the lift, which the holder's next receive settles as a loan (`pay_loan`); the receive and the send end the hold with one store | constant: a few loads and stores more than the lift of a request's holder | the kernel tests of the lift of a notification's holder; number not measured under -icount |  |
| process termination (`process::end`: `process_kill`, `process_exit`, the last running thread exiting, a fault at EL0) | records the reason, after which `thread_start`, `thread_create` and `mem_map` of the process give `BAD_STATE`; removes the running thread from the scheduler when it is one of the process's (the kernel reference goes, and the thread may land on the cleanup queue); then puts the process at the tail of the cleanup queue with the queue's reference: at level S if it has threads (the Threads stage) or children (the Stop stage), otherwise at the level of the Replies stage, the higher of R and the top client of the requests its threads accepted; R is at least the cause and the priority of the exit notification (`x4` of `process_create`) | constant: one thread and one enqueue; the other threads, up to 128 (`abi::MAX_THREADS`), and the descendants go with the teardown stages; `process_kill` of a terminated process calls `process::hasten` instead | 335 (test build, `end_call`): a process with 128 threads, the running one, whose kernel reference is its last, and 127 waiting in `send` (174 with none running); 42,539 before stage 3, when the call stopped every thread |
| `process_kill` (`syscall::process_kill`) | checks the level (0-63), the handle, and a level of 1-63 against the caller's effective priority; then process termination (the row above) with the level as its cause, or the caller's cleanup level for level 0, so R = max(level, the exit notification's priority); below the caller's priority the call returns once the part in the call is done, and the teardown runs at R after it, except its Threads and Stop stages, which run at S, the higher of the victim's ceiling and R: when the victim's ceiling is above the caller, the caller waits for them (at most 4 Threads chunks and one Stop chunk for each child, on levels where the victim could run anyway) | constant: one comparison besides process termination | 427 (test build, `process kill ticks`): a child with a running thread killed at level 1 from a caller at 10, the part in the call; its teardown waits in the cleanup queue |
| the watchdog over init (`watchdog::check` in `sched::timer_fired`; the call `watchdog`) | each timer interrupt reads one atomic word and compares it with the counter, outside any lock; an expiry moves the word with one compare and swap; `timer::first_for_hand_off` and `timer::first_for_decide` take the deadline into the next timer write; the call looks up one handle and stores two words; the report of an expiry takes the console and prints one line before `SYSTEM_RESET` | constant; the report ends the machine | not measured by itself; the budgets of IPC under -icount cover the word in the timer's deadline |
| the signs of life of the CPUs (`watchdog::stamp` in the timer interrupt and in the turns of `SGI_CMD` and `SGI_ALIVE`; `Alive::plan` in the call `watchdog`; `watchdog::after_feed` after its section) | a stamp loads the number of the last ask and stores it into the CPU's word; a feed reads the word of each CPU, at most 32 (MAX_CPUS), each in a line of its own, and stores the ask; a first miss asks all other CPUs anew; after the section, outside `OBJ`, one write of GICD_SGIR with the list of the CPUs asked (GICv2), or `dsb ishst`, a write of ICC_SGI1R_EL1 for each and `isb` (GICv3). No lock; a feed takes no turn of another CPU and waits for none. The report of a silent CPU takes the console, which it gives up waiting for after 50 ms, and sends no interrupt | constant | not measured by itself |
| an SError at EL0 (`exceptions::system_error`) | counts the device windows among the running process's mappings, prints the process's number, up to 16 of the windows and the program's registers, and stops the machine | up to 128 mappings walked twice, then the report; the machine does not go on |  |
| a fault at EL0 (`exceptions::user_fault`) | when the thread asked for faults (`thread_upcall_control` Faults) and its entry is bound, open and undeferred, records ESR and FAR in the entry state (a few stores) and returns to the scheduler: no line, no process end; otherwise formats one cause line into the kernel log, two records; while no device window covers the console's page, also writes it to the port synchronously; then process termination | with a window: the formatting and two records; without one, up to 110 characters: on hardware at 115,200 baud, about 9.5 ms; instant in QEMU; no rights needed, any program can cause a fault; for `init` this is followed by the program's registers (up to 900 characters, 15 records), after which the machine stops; then the process termination row |  |
| `process_create` | a long call of two portions (`Long::Spawn`). The first entry, in one section, checks that the caller's table has room for a handle (spec 11: the allocation-free limit is checked first), with `x3` takes a slot in the exit channel, then charges the child's quota against the caller's account, takes a frame for the root table of an empty address space and zeroes it, takes a slot in the caller's pool of shells (the pool growth row; a shell takes 1,384 bytes, two to a page), puts the child at the head of the caller's list of children (`adopt`), inserts into entry 0 of the child's table the start channel `x5` or a placeholder that goes at once, and fixes the notification slot of `x3` in the child's shell; both channels are the child's own from here on. A pending interrupt is taken, and the second portion, in one section, looks at the caller's life and at `x3` and `x5` again (BAD_STATE for a caller that ended, BAD_HANDLE for a handle another thread closed), inserts the child's handle into the caller's table, and the `x5` handle leaves the caller's table. A caller that leaves the call, or enters with another number, gives the child up: it hears of nothing and goes at the thread's level | constant: zeroing 512 root words, at most one growth of the caller's pool of shells, of the child's pool of blocks, and of the caller's pool of blocks; a full caller table keeps the child from starting to build; if the handle still does not fit (out of memory for a new chunk), the child is given up as above and `x5` stays with the caller | 4,847 (test build): the first portion and the second in one entry; `wcet bound` counts one take of `OBJ` in each |
| `thread_create` | checks that the buffer's page lies in none of the target's mappings (up to 128) and that the caller's table has room for a handle (spec 11), then the process's number of not-yet-dead threads against the limit and the free entries of the table of thread numbers, with `x7` takes a slot in the exit channel, then takes a slot in the process's pool of threads (the pool growth row; a thread takes 1,344 bytes with the source of its end, three to a page), charges a buffer frame against the process's quota, takes a frame for the message buffer, zeroes it, maps the page into the process and writes its address into the thread's `TPIDRRO_EL0`, and takes a thread number, the first never handed out or the first given back | constant: 512 entries of 8 bytes and up to three new tables; a full caller table keeps the thread from starting to build | 3,729 under -icount with a full table and an exit channel, the buffer below every mapping or above every one (`thread_create_full hold:`; 3,633 with no exit channel, where the walk that compares once a place took the row down from 4,179 and 3,923) |
| `mem_create` (`syscall::mem_create`, `memory::create`, `memory::fill`) | the first entry checks the size and the flags, makes room for the handle in the caller's table (`HandleTable::reserve`, at most one chunk), takes a place in the caller's pool of memory objects (the pool growth row), and charges the object's pages and the nodes of their list to the caller's quota at once; the interrupt is polled; then chunks of up to 6 pages: the frames (and the nodes of the list that are due) from the object's budget in one section of `OBJ`, zeroed outside it, and their addresses into the list of pages; after a chunk, a pending interrupt makes the call start over at its `svc`, and the next entry goes on with the object the thread holds; after the last chunk and a poll, the last entry inserts the handle, or, when other threads of the process took the room meanwhile, fails with `LIMIT_REACHED` or `NO_MEMORY` and puts the object on the cleanup queue | a chunk: up to 6 frames, each zeroed (4096 bytes), and 2 nodes of the list; the first entry (its own section of `OBJ`) adds at most one chunk of the table and one page of the pool; the whole call is bounded only by the quota, a chunk at a time | 2,609 (`icount`): the longest entry of a new process, the first with the directory and the first chunk of its table and a page of its pool of memory objects, or a chunk with the node of nodes and a leaf |
| `mem_create` cleaned (`MEM_CLEANED`, `memory::create_pages`, `memory::fill`) | as `mem_create`, for a program with no right beyond its quota; each chunk takes one page (`CLEANED_PORTION`), zeroes it through the linear map, links it into the list of the object, and after that runs `dc civac` over every line of it and one `dsb sy`; the object has no handle before its last chunk ends, so no handle to a page exists before the page is out of the data cache; the clean of the object is done once, at its creation | a chunk: one frame zeroed and 4096 / line `dc civac`, one `dsb sy`; the first entry as in `mem_create` | 2,030 (`icount`, `cleaned portions ticks`), which sees no cache. On a Raspberry Pi 5 a measured maximum of 32.0 us a portion (200,000 portions beside three writers; idle 5.4 us), which is no computed bound; of it at most 3.3 us is the section under `OBJ`; kernel decision of 2027-01-02 |
| `mem_create` contiguous (`MEM_CONTIGUOUS`, `memory::create_contiguous`, `memory::fill`) | the first entry checks the size, the flags and the resource with `DEVICE`, makes room for the handle, takes a place in the pool, charges the 2^k pages to the caller's quota and takes the whole block from the frame allocator (`FrameAllocator::alloc`, splitting down from the highest order), or refunds the charge when no block is big enough; then chunks of 6 pages: each page zeroed through the linear map, then `dc civac` over every line of the chunk and one `dsb sy`; the last chunk inserts the handle with the block's address in `x2`; only while a driver starts, off every real-time path | a chunk: 6 frames zeroed (4096 bytes each) and 6 x 4096 / line `dc civac`; the first entry adds the block's split, up to 10 steps | 2,868 (`icount`, `dma portions ticks`): the longest entry of an uncached object of 1,024 pages, the first with the block; under HVF the line `dma portions ticks` gives it in counter ticks with real caches |
| `mem_create` lazy (`MEM_LAZY`, `memory::create_lazy`) | the checks, room for the handle, a place in the caller's pool of memory objects, and the charge of the nodes of the list alone (`pagelist::nodes`, none for one page); no frame is taken, the object is whole at once, and the first portion of `make` inserts the handle with `LAZY_MEMORY_RIGHTS` | constant: no more than the first entry of a plain `mem_create` | number not measured; kernel decision lazy, 2026-12-21 |
| the fault of a thread at a page of a lazy object (`exceptions::lazy_touch`, `process::lazy_fault`, `memory::place`) | one section of kind `ENTRY_LAZY_FAULT`: a walk of the table of mappings, then, for a page with no frame, the charge of one page to the quota of the process, the page and the root and a leaf of the list that are not there yet (at most 3 frames from `FRAMES`, each zeroed, charged to the object's budget), the links, a `dmb ishst` between the zeroing and the descriptor, and one page mapped with the tables it needs (charged to the process); a quota that falls short for the page, or any other fault, ends the section with nothing taken (a quota that falls short for the tables alone leaves the page its frame and its charge, which the next touch finds), and a poll for an interrupt follows before the fault goes on | constant: at most 3 frames, one page of the table of mappings walk (128 entries), at most 3 tables | 2,008 under -icount (`lazy_touch`: the first page of an object of 1,024 pages, no table yet: page, root, leaf and three tables, in a table of one mapping); 3,441 with the table full (`lazy_touch_full`: the lazy mapping is the 128th, so that the scan passes 127 entries at 11 instructions each); 3,623 with the table full and the frame allocator holding one free block of the highest order and nothing else (`lazy_touch_worst`: the first frame splits it MAX_ORDER = 10 times), the worst case of the code, which the guard counts: `obj hold kind ticks: 60` 3,635, below `OBJ_HOLD_MAX` 4,000. The path in `tools/wcet/bounds.toml` (`wcet bound`, symbol `kernel::process::maps::lazy_fault`, the scan bounded at 128) estimates 22,123, which takes the loops of the callees at their bounds, the word stores of the zeroing (`phys::zero_range`, used where `dc zva` may not be) among them, and the measures do not take them |
| `mem_commit` (`syscall::mem::mem_commit`, `commit_portions`, `memory::commit_step`) | the first entry, one section: the lookup (MAP_WRITE), the checks, the charge of the whole range to the caller's quota and a reference to the object; then portions of one frame each, one section, scanning at most 8 pages (`COMMIT_SCAN`) that have frames and taking the first that has none (`place`: at most 3 frames); an interrupt that is pending starts the call over at its `svc`; each page that took its frame is mapped where the payer maps it (`process::map_placed`, at most 4 mappings, the tables charged to the payer); the last portion gives back the charge of the pages that had frames | constant for a portion: 8 looks and one `place`; the whole call is bounded by the range, a portion at a time | 1,194 under -icount (`lazy_commit`: the entry and the portion of one page with a leaf to make); 3,687 for the entry of the worst case (`lazy_commit_worst`: the table of mappings full with the object the last entry, 7 pages with frames and no descriptor before the page taken, a new leaf, three tables, the allocator holding one block of the highest order), `obj hold kind ticks: 61` 3,415, below `OBJ_HOLD_MAX` 4,000; a commit of 1,024 pages that all have frames takes 60,363 instructions (47,716 with `COMMIT_SCAN` 32) |
| `object_info` `MEMORY_PRESENT` (`syscall::info::memory_present`, `memory::present_bits`) | in the section of `object_info`: the lookup, the range against the size, up to 64 pages (`abi::PRESENT_PAGES_MAX`) read once for the run from the list, and one word into the caller's message buffer | constant: at most 64 pages, two reads each | 1,332 under -icount (`lazy_present`: 64 pages); kernel decision lazy, 2026-12-21; below `OBJ_HOLD_MAX` |
| a chunk of cleanup of a lazy object (`memory::clean`, `LazyList::release_collect`) | before the section: the scan of at most `SCAN_STEP` = 64 words of the list (an empty leaf is one word), collecting up to 6 frames, pages first and a leaf behind its pages, the root last; then one section as for any object: the frames go back to the allocator, each refunded to the object's budget, and at the end the place, the budget (nodes and every page that took a frame) and the reference to the payer's shell | constant: at most 64 words and 6 frames | 2,428 under -icount (`lazy_release`: an object of 1,024 pages with two pages that have frames) |
| `mem_map` (`syscall::mem_map`, `process::add_mapping`, `process::step_change`) | the first entry, in one section, checks the values, the two handles, the target's life, the range against the object's size, the target's mappings and, for a target of at most 16 threads (`BUFFERS_NOW`), the message buffers of its threads (`process::check_buffers`), and takes a place among the target's 128 mappings (the first place of a table that was just made, with no look at the others) and a paid page for its table at its first mapping; the mapping goes in, busy, with a reference to the object, and for executable pages of such a target the frames of the first chunk are read. A target of more than 16 threads has its buffers looked at in a section of its own after the next poll (`step_change`, `buffers_checked`): the target's life, the walk of at most 128 threads, and for executable pages the frames of the first chunk; a buffer in the range ends the call with `INVALID_ARGS` and gives the entry up. A call that finds no room (`LIMIT_REACHED`, `NO_MEMORY`) in a target of more than 16 threads walks the buffers before it answers, so that a buffer in the range is `INVALID_ARGS` first. A pending interrupt is taken; then chunks of up to 16 pages (8 with execution, 8 for a lazy object), each in one section: the first charges the target's quota for the most tables the range may take (`tables_bound`), the target's life is looked at, the frames of the object's pages come from its list of pages (or from the base of a device window), the descriptors are written with tables from the prepaid charge, and one `dsb ishst`; a chunk with execution also reads the frames of the next chunk, whose instruction cache is made coherent outside the section before the poll; the last chunk makes the mapping idle, gives back what the tables did not take and ends the call in its section | the first entry: up to 128 mappings, 128 threads and one paid table page before its first chunk; a chunk: 16 pages, each two reads of the list and a walk of the tables, and up to 6 new zeroed tables when the range crosses 2 MB, 1 GB and 512 GB bounds; with execution 8 pages and `dc cvau` and `ic ivau` over them | 3,150 (test build, `map`): 16 pages; 6,958 (`map_exec`): 8 pages RX with the cache maintenance; 7,148 (`first_map`): the whole call, checks, buffers and first chunk, across a bound of 512 GB with 6 new tables, without the polls between them (8,900 before the buffers went into a section of their own). The longest section of the call is 3,527 (`obj hold kind ticks: 9`); with a full table and 128 threads it is 3,522 with the range below every mapping and 3,268 above every one (`map_full_crowd hold:`); the first section of the first mapping of a process of 128 threads holds 2,221 (5,386 before), the section of its buffers 2,056, and a portion of 8 pages of a lazy object that all have frames 2,153 (4,021 for 16) |
| `mem_unmap` and `mem_protect` (`syscall::mem_unmap`, `syscall::mem_protect`, `process::step_change`) | the first entry checks the values, the handle, the target's life, finds the one mapping that is the range, idle, and for `mem_protect` the rights it was mapped with; `mem_unmap` takes a range inside one mapping, and its first entry cuts the mapping with `Maps::split` (one walk of the table for the free places, at most two new entries, a reference to the object for each); the mapping or its middle is marked busy; a pending interrupt is taken; then chunks of up to 16 pages, 8 when `mem_protect` makes them executable (the instruction cache made coherent first): each descriptor cleared or given the new permissions in place, then `dsb ishst`, a `tlbi vale1is` a page and one `dsb ish` when the space has an ASID of the current generation; the last chunk, in its section, ends the call: `mem_unmap` takes the mapping out and releases its memory object, `mem_protect` makes the mapping idle | a chunk: 16 pages, each a walk of the tables and a TLBI; the first entry walks up to 128 mappings, `mem_unmap` of a range twice (find, split) | 3,081 (test build, `unmap`) and 3,108 (`protect`): 16 pages; 7,682 (`protect_exec`): 8 pages RX; the hold of `OBJ` of the longest section of these calls is 3,914 (`MemMap`) |
| `device_window_create` | rounds the range out to whole pages and checks the length, the end and the size, then the handle, then the pages against the list of RAM and the kernel's devices (17 regions), then the room in the caller's table (spec 11); takes a place in the caller's pool of memory objects (the pool growth row) and inserts a handle with the window's rights; the flag `WINDOW_WRITE_COMBINE` in x3 is one test of a bit first, and with it one compare of the range against the console's port | constant: 17 comparisons, at most one growth of the caller's pool of memory objects and of its pool of blocks | 734 (test build): the pool of memory objects taking a page |
| a chunk of a memory object (`memory::clean`) | `PageList::release_collect` outside the section takes the addresses of up to 6 frames, the pages and then the nodes of the object's list; one section of `OBJ` gives them back to the allocator, each refunded to the object's budget; with frames left the object goes to the head of its level; the last chunk, in the same section, returns the object's place to its payer's pool and its budget to the payer's quota (and on to the parent of a payer past its Quota stage, one addition to each account), and releases the reference to the payer's shell | up to 6 frames, each through merging free blocks in `FRAMES` up to the highest order; a device window or the object over the boot image, one chunk that only gives the place back | 3,230 (test build): the last chunk, 5 pages and the node of their list, each merging up to the highest order, with the object's place and budget (16,183 for 31 pages and a node before); 237 a device window |
| a contiguous object's chunk (`memory::clean`, `MEM_CONTIGUOUS`) | gives the block back in one free to the allocator, refunded to the object's budget, then the place, the budget and the reference to the payer's shell as in the row above; no cache maintenance (the next holder zeroes the frames through the cache) | constant: one free, merging up to the highest order | 457 (test build): an object of one page |
| `channel_create` | checks the flags (0 or `WAIT`, a wait channel whose slots lend no priority), the room in the caller's table (spec 11), takes a slot in the caller's pool of channels (the pool growth row; a channel takes about 650 bytes, six to a page), and inserts a handle with the channel's rights | constant: at most one growth of the caller's pool of channels and of its pool of blocks |  |
| `notify` | ORs the bits in and counts with saturation in the slot of label 0, or through a labelled handle in its session's slot; a slot that was not queued goes to the top waiting receiver (its `x0`-`x11`, a boost to the slot's priority under the ceiling unless the channel is a wait channel, the tail of the boosted level with a new quantum, and letting go of the wait reference) or to the tail of its level in the queue of slots, where it holds its owner; a closed channel returns `PEER_CLOSED` and gets nothing | constant: the level mask, doubly linked lists, and writing 12 words | 848 into an empty channel, with the `try_receive` that takes the slot back |
| `receive` | before queue consumption, rejects a blocking wait when entry deferral holds an enabled pending upcall; nonblocking polling remains available; drops the caller's boost; takes the head of the top level of the channel's queue: a slot, which it empties into `x0`-`x11` and whose priority boosts the caller (not in a wait channel), letting go of the slot's owner after the lock (a session with no copies goes on the cleanup queue); or a request, which it takes as in the `send` row, letting go of what the sender's wait held after the lock (the last copy of a session posts `CLIENT_GONE` as `notify` does); a request with handles first gets room for them in the caller's table outside the lock (`HandleTable::reserve`, at most one chunk: the pool growth row), and without room its sender wakes with the error, its handles are released, up to 4, and the call starts over at its `svc` for the next head, after a poll for interrupts; with nothing queued, returns `WOULD_BLOCK` for "do not wait" or puts the thread to wait, its own slot at the tail of its level in the channel's queue | constant: with handles, at most one chunk, 4 inserts and 4 releases, each no costlier than `notify` |  |
| `send` | checks the description and the values of up to 4 handles, read once from the caller's buffer, the handle, then each handle of the message (a lookup each), the count of the caller's thread number, the channel's state, and "do not wait" without a waiting receiver; a closed channel releases the handles; an enabled pending upcall under entry deferral returns `INTERRUPTED` before queuing or fast handoff, releasing up to four transferred handles; with a waiting receiver, room for the handles in its table first, outside the lock (`HandleTable::reserve`, at most one chunk: the pool growth row), and without room the handles are released and the call fails; the handles leave the caller's table; then under the scheduler's lock the caller waits: its request goes to the top waiting receiver at once (the count grows by 1 for the token, the caller's slot goes to the tail of its level in the queue of accepted requests of the receiver's process, the receiver gets `x0`-`x11` from the caller's registers with the bytes past the length zeroed and bytes 64 up to the length from the caller's buffer frame into its own, a boost to the caller's level under its ceiling, and the tail of its level with a new quantum, the handles going into its table, their values and info words into its buffer), or its slot goes to the tail of its level in the channel's queue, holding the channel or a copy of the session and the handles; the receiver's wait reference goes after the lock | constant: the level mask, rings, writing 12 words, copying at most 960 bytes, and with handles 4 lookups, at most one chunk, 4 removals and 4 inserts | a round trip with the service's `reply` and `receive` (test build): 2,093 in registers, 2,993 with 1024 bytes each way, 4,295 with four handles each way; 1,773 in the build that ships, 8 bytes to a thread of the same process, raw calls on both sides |
| the fast path of `send` (`channel::fast_send`, `sched::hand_off`) | a request of up to 64 bytes and no handles to a receiver that waits: reads the top of the cleanup queue and the nearest deadline of the timers before the scheduler's lock; under it checks that the receiver's level after the boost is above the cleanup's and every ready thread's and that no interrupt is pending (`ISR_EL1`), makes the meeting as `send` does, puts the receiver on the CPU with a new quantum (`Scheduler::hand_off`) and arms the timer for the deadline it needs; the receiver's wait reference goes after the lock, and the receiver runs (`thread::run`) | constant: no memory of a program is touched | a round trip with the service's `reply` and `receive` (test build): 1,895 |
| `reply` | checks the description and the values of up to 4 handles, read once from the caller's buffer, then each handle; drops the caller's boost when the token is the boost's; then checks the token: the entry of the table of thread numbers, with its mark of a client that ended while it waited (`PEER_CLOSED`, and the handles are released), and a client waiting for this process's reply; room for the handles in the client's table outside the lock (`HandleTable::reserve`, at most one chunk), and the handles leave the caller's table; takes the client's slot off the queue of accepted requests, writes its `x0`-`x9` from the caller's registers with the bytes past the length zeroed and bytes 64 up to the length from the caller's buffer frame into the client's, the handles into its table and their values and info words into its buffer, or without room the error into its `x0` and releases the handles; a client of the caller's CPU that got its reply goes to the head of its level with the rest of the quantum it called in, when it is round robin, that quantum is not over, its level is the one it called with and no FIFO thread heads the level, and every other client goes to the tail with a new quantum | constant: a ring, writing 10 words, copying at most 960 bytes, and with handles 4 lookups, at most one chunk, 4 removals and 4 inserts or releases |  |
| `reply_receive` | the checks of both halves first, with no effect before they pass: the description and the values of up to 4 handles, the handle of the channel (x10 of the call, which needs RECEIVE), each handle of the reply; then the reply, as `reply` does it, in one section under the object lock (`PEER_CLOSED` goes on, any other error is the call's); then a poll for an interrupt as between the portions of a long call: with one pending the call starts over at its `svc` and goes on with its receive on the next entry (`Long::Receive`); otherwise the receive follows at once, as `receive` does it, in a section of its own, so the thread does not leave the kernel between the two and a server whose budget is gone does not wait at its `low` level for its next request | constant: the reply's and the receive's, in two stretches, each under the hold of the object lock; the static estimate of the receive half is a path of its own (`receive half of reply_receive`) | the stretch of the receive half under -icount (`reply_receive portions ticks`), and the longest of both halves in the call's row |  |
| `handle_duplicate` | without a label: inserts a copy of the handle with narrowed rights and adds a reference to the object (to a session, a copy too); with a label: checks the room in the caller's table (spec 11), takes one of the channel's 1024 slots, takes a slot in the caller's pool of sessions (the pool growth row), and inserts the session's handle | constant: at most one growth of the caller's pool of sessions and of its pool of blocks |  |
| the last copy of a session goes (`session::release`: `handle_close`, the Handles stage) | with the channel open, posts the bit `CLIENT_GONE` into the session's slot as `notify` does (delivery to a waiter or enqueuing); then releases the copy's reference, and the last one puts the session on the cleanup queue. Where the post would wake a receiver of this CPU that has a budget, the session goes to the cleanup queue with the copy's reference and its portion does the post (`session::clean`) | constant: as `notify`, or the look at the channel's top receiver and one insert into the cleanup queue; takes no memory, the slot was allocated with the session |  |
| a session chunk (`session::clean`) | returns the session's slot to the channel's limit and the object's slot to the payer's pool of sessions (nothing goes back to the quota), and releases the references to the channel and to the payer's shell | constant |  |
| `thread_interrupt` | checks a thread handle with MANAGE; withdraws its current send or receive and wakes the live thread with Interrupted under the scheduler lock, BAD_STATE for a thread that waits for the reply to an accepted request; after the lock releases its wait reference and up to four queued transfer handles at the caller's effective priority | constant: one lookup, one queue removal, one wake and at most four handle releases; closing a session can post CLIENT_GONE as above | 1,655 (test build): a thread in `send` through the last copy of a session with four handles in transit, each the last copy of a session whose receiver waits |
| `thread_upcall_bind/control` | changes the current thread's one entry (a handler address, a mask, a pending request and a nested entry deferral); `bind` is refused (`BAD_STATE`) inside a handler and, for the rest of the thread, after a handler was left by a long jump (the depth stays above zero); under a deferral it is allowed, keeps the count, and leaves the entry masked with no pending request; `control` parses its operation once (Mask, Enable, Take, Defer, Resume, and for the fault entry Faults, Stack, Adopt, Query; 5 to 12 and 17 up are INVALID_ARGS before any state is read); checks the bound address and active-handler state, and rejects an unbalanced deferral; Stack checks 16-byte alignment and the user-space bound of its range, Adopt the depth, the entry and the 32-bit values; Take also gives the interrupted SP, and the entry starts at the top of the alternate stack when that SP lies outside it | constant; no allocation or scan | 95 and 119 (test build): a bind; the longer of Enable and Take |
| `thread_upcall_request` | checks MANAGE, target lifecycle and registration; sets pending; an enabled thread waiting in send or receive follows the thread_interrupt path, one waiting for a reply keeps its wait | constant plus the same bounded wait/transit releases as thread_interrupt | 1,672 (test build): a thread in `send` as in the `thread_interrupt` row, its entry enabled; 270 for one waiting in `receive` |
| `thread_upcall_return` | validates mode/flags, PC/SP and the retained buffer pointer before restoring 31 GPRs, system state and 528 FP/SIMD bytes from a fixed reserved buffer area; retains original x0 and interrupted TLS; selects the innermost entry without argument registers | constant: 816 bytes, with no user pointer dereference or allocation | 1,003 (test build) |
| `thread_exit` | unmaps the message-buffer page, flushing its TLB entry, and returns the frame (a running thread carries no handles of a request); gives the thread's number back; removes the thread from the process's list; the last running thread terminates the process, as in the process termination row; otherwise a thread made with an exit channel (`thread_create` `x7`) posts bit 0 into its slot at `x8` as `notify` does, once it left the scheduler, and the queued slot holds the thread | constant: process termination is too | 483 (test build, `thread exit notice`): a thread whose end wakes a receiver of its process waiting on the exit channel |
| `clock_now` | reads the counter and turns ticks into nanoseconds, rounded down | constant: one 64-by-64-bit multiplication and a shift (`abi::time::Scale`) | 293 |
| `timer_create` | checks the room in the caller's table (spec 11), the caller's 192 timers (`abi::MAX_TIMERS`) and the system's 8,192 (`abi::MAX_SYSTEM_TIMERS`, one count), takes one of the channel's 1024 slots, then a slot in the caller's pool of timers (the pool growth row), and inserts the handle | constant: at most one growth of the caller's pool of timers and of its pool of blocks; the timer is not armed |  |
| `timer_set` | on a closed channel returns `PEER_CLOSED` and changes nothing; on a timer that another CPU armed first returns `BAD_STATE` (from stage 4 on a timer belongs to the CPU that armed it, and `timer_cancel` answers the same: a change of the ABI); otherwise turns the deadline into ticks by `abi::time::Scale` (an estimate and at most two steps up for counters up to 1 GHz, three for deadlines past 2^62 ns, about hz / 10^9 + 2 for a faster counter), takes an armed timer off the heap of its level, then posts bit 0 at once for a deadline the counter reached, as `notify` does, or puts the timer into that heap; the nearest deadline is walked again when the top of the level changed | O(log n): a removal and an insertion, or a removal and a post of O(1); and a walk of 63 levels | 2,122 (test build): the top of a heap of 8,130, the system's 8,192 timers (`abi::MAX_SYSTEM_TIMERS`) in all, moved before every other timer, among 63 levels with timers |
| `timer_cancel` | takes an armed timer off the heap of its level, and walks the levels when its top changed; bits it posted stay in its slot | O(log n), at most 13 steps with the system's 8,192 timers, and a walk of 63 levels | 2,690 (test build, `timers_8192`): the root of a heap of 8,130, the system's 8,192 timers in all, whose place the last node takes |
| the last reference to a timer (`timer::release`: `handle_close`, the Handles stage, or `receive` or the Close stage that took its slot) | marks the timer dying and puts it at the tail of the cleanup queue at the level of the cause; it stays in the heap of its level until its chunk or a chunk of firings takes it off | constant |  |
| a timer chunk (`timer::clean`) | takes the timer off the heap of its level if it is armed, returns its slot to the channel's limit and its place to its payer's pool of timers (nothing goes back to the quota), and releases the references to the channel and to the payer's shell | O(log n) for the heap and a walk of 63 levels, the rest constant |  |
| `irq_bind` | checks the line, the priority and the flags, the two handles, the caller's ceiling, the line's entry of the table of bindings and the channel's state, then the room in the caller's table (spec 11), takes one of the channel's 1024 slots and a place in the caller's pool of bindings (the pool growth row), writes the entry, the line's bit of `GICD_ICFGR` and its bit of `GICD_ISENABLER`, and inserts the handle | constant: at most one growth of the caller's pool of bindings and of its pool of blocks | 693 (test build): the first entry, the pool of bindings taking a page |
| `irq_ack` | on a closed channel returns `PEER_CLOSED`; opens a line a delivery masked (`GICD_ISENABLER`) | constant | 126 (test build): a masked line |
| `irq_ack` of the binding of the log's line (`abi::LOG_LINE`) | opens the binding when it is masked, arms the log's wake (`LOG_ARMED`) and, after its section, looks once at the ring of every CPU that is up (`Ring::has_unseen_shared`: one look at the seqlock, no retry); with a record waiting it claims the arming with one `swap`, sets the flag of its CPU and sends the CPU an SGI (`SGI_LOG`); an open binding does nothing | constant: O(`MAX_CPUS`) eight loads each, one register write of the GIC | the null call's path is unchanged |
| a record in the kernel log (`log::record`: `debug_write`, `kprintln!`, `log_line!`) | after the write of the ring a barrier and one load of `LOG_ARMED`; with the wake armed, one `swap` that claims it, the flag of its CPU and one register write of the GIC (the SGI `SGI_LOG` to itself); no `OBJ`, no lock, no post | constant: the same in an interrupt and inside a section of `OBJ` | the writer's wait for `OBJ` is the turn below, one for each arming |
| the turn of the SGI `SGI_LOG` (`interrupt::handle`, `smp::handle`, `irq::deliver_log`) | clears the flag of its CPU; one take of `OBJ`: when the binding of the log lives and is open, masks it and posts bit 0 into its slot at the slot's priority as `notify` does; a closed channel gets nothing; no binding or a masked one, nothing | constant: as `irq::deliver`, the same hold of `OBJ` | a turn of its own after the poll for an interrupt, so that no call, section or portion has a second take of `OBJ` for a record: at most one such turn for each arming, whatever number of records come |
| an interrupt of a bound line (`interrupt::handle`, `irq::deliver`, before the EOI) | looks the line up in the table of bindings; a line masked already gets nothing more; otherwise masks the line (`GICD_ICENABLER`) and posts bit 0 into the binding's slot at the slot's priority, as `notify` does: the top waiting receiver gets it, or the slot goes into the channel's queue and holds the binding; a closed channel gets nothing | constant: a table read, a write to the distributor (on a GICv3 and the wait for its `RWP`, at most 1 000 000 polls), as `notify` | 687 (test build): from the `svc` that makes the line pending to the first instruction of the driver it wakes, the acknowledgement, the post, the decision and the switch included |
| an interrupt of a line no binding holds (`interrupt::handle`) | masks the line and ends the interrupt | constant: a table read and a write to the distributor (on a GICv3 and the wait for its `RWP`, at most 1 000 000 polls) |  |
| the last handle to a binding (`irq::release_handle`: `handle_close`, the Handles stage, or a message dropped with it) | masks the line and frees its entry of the table of bindings, so that `irq_bind` of the line succeeds from then on, though a notification of the binding may still wait in the channel's queue | constant |  |
| the last reference to a binding (`irq::release`: the last handle, or `receive` or the Close stage that took its slot) | puts the binding at the tail of the cleanup queue at the level of the cause | constant |  |
| a binding chunk (`irq::clean`) | returns its slot to the channel's limit and its place to its payer's pool of bindings (nothing goes back to the quota), and releases the references to the channel and to the payer's shell | constant | 252 (test build) |
| `msi_create` (`syscall::msi_create`, `msi::create`) | the checks, a place in the caller's pool of MSI devices (the pool growth row) and the handle, and in the same section the command MAPD of the device, put in the ITS command queue (`its::enqueue`); the ITS is told after the section. A pin holder (`x1` = `MSI_NO_REQUESTER`, `msi::create_holder`) takes the place and the handle alone: no entry of the table of DeviceIDs, no command, no ITS | constant: one growth of the pool, one command in the queue; the unit of the wait for the ITS is a read of the device (below) | 2,523 under -icount (`lpi path ticks: msi_create`) |
| `dma_pin` (`syscall::dma_pin`, `msi::pin`) | in one section: the two lookups (the device with `MANAGE`, the object with `MAP_READ`), the kind of the object (a window and the boot image are refused, and a pin holder takes a cleaned object alone), a search of the 16 places of the device for the object and for a free one, and the reference to the object | constant: two lookups and at most 16 places twice | 388 under -icount (`device window ticks: pin`, the sixteenth object); kernel decision llq, 2026-12-18 |
| `dma_unpin` (`syscall::dma_unpin`, `msi::unpin`) | in one section: the lookup of the device, then one place of the table or, for `DMA_UNPIN_ALL`, all 16, each giving its reference as a closed handle does (`memory::release`: the last reference queues the object for cleanup) | constant: at most 16 releases of a reference, each constant | 1,486 under -icount (`unpin_all`: 16 pins whose last references queue 16 objects); kernel decision llq, 2026-12-18 |
| `object_info` `DMA_PAGES` (`syscall::info::dma_pages`, `memory::frames`) | in the section of `object_info`: the lookup of the device, the pin by its number, the range against the size of the object, up to 16 frames from the list of the object, read once for the run (no page descriptor is written and no barrier made), and one write of up to 16 words into the caller's message buffer through the linear map | constant: at most 16 pages, two reads of the list each | 948 under -icount (`pages`: 16 pages of an object of 64); kernel decision llq, 2026-12-18; below `OBJ_HOLD_MAX` 4,000 |
| `object_info` `MSI` (`syscall::info::msi_machine`, `arch::its::present`) | in the section of `object_info`: the lookup of the system resource and one atomic load | constant | not measured on its own; the work of a lookup, below `OBJ_HOLD_MAX` |
| `irq_bind` of an event of an MSI device (`irq::bind_event`, `its::ring`, `its::wait_once`) | in the section: the checks, a slot of the channel, a free LPI, a place in the pool of bindings, the property byte, and the three commands MAPTI, INV and SYNC in the queue; after the section: `its::ring`, then one segment of the wait for the ITS, up to `POLLS` = 32 reads of `GITS_CREADR` (the bound in `tools/wcet/bounds.toml` is 33 with the look that ends the loop); the segment ends at a pending interrupt after a read that shows nothing, so it adds one read of the device to the latency of an interrupt; the call returns with x4 saying whether the mapping is in force | in the section constant; the wait is up to 32 reads of the device (the unit is a read of the device, about 0.9 us each on EC2), outside any section and with interrupts masked | 1,320 under -icount (`lpi path ticks: bind`, with the segment of the wait) |
| `irq_ack` of the binding of an event | on a closed channel returns `PEER_CLOSED`; otherwise a check whether the mapping ran (`its::mapped`): one atomic load of the count of commands the kernel has seen run, and `WOULD_BLOCK` when that count is short of the mapping and a read of GITS_CREADR does not show it run | constant: one atomic load; one read of the device (`GITS_CREADR`) only while the count of commands run that the kernel has seen is below the binding's mapping, that is until the first success after `irq_bind` returned x4 = 0 (kernel decision irq-ack, 2026-12-18); the worst case is the same one read, outside `OBJ`, with interrupts masked | number not measured |
| a binding chunk of an event and a chunk of an MSI device (`irq::unmap`, `msi::unmap`, `its::step`) | before the section: the ITS commands that take the mapping out (INV and DISCARD of the event, MAPD with V = 0 for the device, each with a SYNC) are put in the queue and the ITS is told; the portion goes on once they ran, and otherwise queues the object again at the tail of its level; then one section as in the binding chunk row; the last portion of a device (`msi::clean`) also gives back the references of its pins, up to 16 calls of `memory::release`, each constant (kernel decision llq, 2026-12-18) | constant: a few commands and reads of the device in each turn, and up to 16 releases of a reference in the last section | 2,352 under -icount (`device window ticks: msi_clean`, a device with 16 pins; the pins of 16 objects of a page) |
| `budget_create` (`syscall::budget_create`, `budget::create`) | the checks of the period and the budget, the CPU and the notice channel, a place in the caller's pool of budgets (the pool growth row), a slot of the channel, the handle | constant: at most one growth of the pool and of the pool of blocks | number not measured |
| `thread_bind_budget` with a budget (`budget::bind`, `sched::bind_budget`) | in one section under OBJ: the checks of the budget (`check_free`: the CPU of the thread, no thread yet), `sched::bind_budget` under the scheduler's lock, which sets the level and arms the event of the budget in the heap of the thread's level, and the reference of the binding | O(log n) for the heap, the rest constant | number not measured |
| an interrupt of an LPI (`interrupt::handle`, `irq::deliver_lpi`, before the EOI) | looks the LPI up in the table of bindings; posts bit 0 into the binding's slot at the slot's priority, as `notify` does; an LPI has no mask and no active state, so nothing is written to the GIC | constant: a table read and a post | 260 under -icount (`lpi path ticks: post`) |
| an interrupt of an LPI that closes the gate of the CPU (`sched::lpi_arrived`, `gic::lpis`) | the delivery of the row above, and the sixteenth LPI inside a window writes `ICC_PMR_EL1` and puts the end of the window among the deadlines of the CPU's timers (`timer::hold`); until the timer opens the gate the CPU takes no LPI (`docs/smp.md`, "Message interrupts") | constant: one system-register write, one section of the timers' lock and one comparison beside the delivery | 276 under -icount (`lpi path ticks: close`, the post into an empty slot as in the row above) |
| `object_info` THREAD_PLACE (`syscall::info`, `cmd::queued_to`) | the thread's CPU and level under the scheduler's lock, then, with no lock, the words of that CPU and the head and tail of its queue of commands | constant: one pair of loads | number not measured |
| the commands of other CPUs (`cmd::drain`, the turn of the SGI `SGI_CMD`, for the urgent queue; `cmd::ordinary_turn`, on the way out before a thread is chosen, for the ordinary queue and the dying timers) | waits outside any lock for the copies of the messages of the woken threads among the first 8 of the queue to this CPU (`thread::wait_copies`, up to one copy of 960 bytes of another CPU each), then one section of `OBJ` (`serve_section`): threads from the head of the queue while their weights fit 8 units (`DRAIN_BATCH`), each thread's flags `WAKE`, `START`, `UNPARK`, `LEVEL`, `BOOST`, `EXIT`; a woken thread whose copy is not made yet ends the section; with urgent threads left the CPU sends itself the SGI, and ordinary work left waits for the next turn, one section in 10 ms while a thread or cleanup at level 32 or above runs or is ready | up to 8 units; the wait for a copy is one copy of 960 bytes of another CPU for each woken thread, number not measured | `drain sections` rows (docs/smp.md), the hold 3,839 at most |

| a teardown that a thread at a high level starts (`process_kill`, the last handle to a big process or to a channel with many waiters) | runs at the level of its cause (spec 7.7), the Close and Replies stages at the higher of the cause and their top waiter: the chunks of the whole teardown follow one another at that level, with interrupt polls between them, and no thread at or below that level runs until they end | each chunk as in its row; in all, the sum of the object's chunks | no single number since stage 3, which took the end into chunks: the call part, 350 (`end_call`), then the Threads chunks at S, the longest 13,213 (`threads_ready`), then the chunks of the later stages, each at most B (the rows above); in stage 1.3c, when the call stopped the threads, `process_kill` of a child with 64 threads that never ran took 42,961 with its whole teardown; closing a channel with 60 waiting receivers is no single path: two chunks of the Close stage at their level, the longer 3,844 (test build), then each of the 60 receivers it wakes runs above the closer and exits on its own, about 1,100 instructions each |
| B, the blocking time of any thread, level 63 included (spec 15.3) | the longest row above, which a pending interrupt waits for; firings of timers are chunks of their levels, and no series of them blocks a higher level | the longest row | 8,870 under -icount (OBJ step, part 3: `first_map`, 512M, a first entry and its first chunk with no poll between; `release` 3,204), bound `KERNEL_B_MAX` 18,000, budget of the services `TERM_B` 20,410; B_4 with the takes of `OBJ` 20,870, bound `B4_MAX` 32,000; before the OBJ step 16,738 at E1-G1 (`first_map`); the longest hold of `OBJ` 3,914 of 4,000; a chunk of firings, 6,729, stays below it |

**The portion of a cleaned object on the Raspberry Pi 5** (2027-01-02, `cargo xtask pi5 --uc-probe time --load portion`, kernel feature `uc-portion-time`, which times each portion in the kernel). Two rows of 100,000 calls beside three threads that write 4 MiB each without pause on the other CPUs. With 2 pages a portion the longest portions were 41.4 and 38.4 us, and 35 of 200,000 portions ran past 35 us; a plain portion of 2 pages stayed under 3 us. The longest section under `OBJ` measured on this board before was 31 to 35 us, so a portion takes one page: the longest were 31.2 and 32.0 us, none past 35 us. The timer of a portion runs from the start of `fill` to its end, and the figures are those of small objects: the entry of the call, the insertion of the handle, the poll for an interrupt and the switch to another thread come on top, and so does the first portion of an object above 512 pages, which takes two nodes of the list. One object of 1025 pages, made with nothing beside it, took 948 us as a whole call, its longest portion 5.5 us. With cleaned objects of 2 pages made on all four CPUs at once the longest of 2,399,238 portions was 34.1 us and a 1 ms loop on one of those CPUs was at most 5 us late; with three CPUs the longest of 2,538,154 portions was 4.1 us and the loop on the fourth at most 2 us late. The 3.3 us under `OBJ` were measured while the other CPUs wrote memory alone; with other CPUs in the kernel the wait for `OBJ` comes on top. The 31 to 35 us are a measured reference and no requirement. A thread above the program that makes the object waits for one portion at most at each wake. The figures are measured maxima and no computed bounds. Halving the portion did not halve the longest one; the cause is open (an unchecked guess: the accesses of the cleaning wait in the queue of the memory bus behind the three writers).

## The lock OBJ (SMP stage 3)

<!-- claim:kernel-hold -->

One ticket lock, `OBJ` (kernel/src/obj.rs), guards every change to the
links between kernel objects: channels and their queues, handle tables,
mappings, processes and threads, thread numbers, the frames of memory and the
ASIDs. A CPU holds it with interrupts masked, inside one section: a call (the
calls that reach objects take it at their start, a long call at each
portion), an interrupt that posts to a channel, a portion of cleanup, a fault
that ends a process. Teardown takes narrow sections: one for a few threads,
one for each handle released, one for each post of a timer. What a CPU alone
owns, its scheduler, timers, cleanup queue and log ring, has no lock. The
bytes of a message past the registers (up to 960) are copied after the call's
section ends, and the zeroing of a fresh frame in a portion of `mem_create`
goes on outside it.

`OBJ_HOLD_MAX` (xtask, 4 000 since stage 4) bounds the longest hold in
instructions under `-icount`; the kernel counts the longest hold of each kind
of section (`obj hold kind ticks`). With N CPUs a section waits for at most
N-1 holds, so B_N = B + (N-1) * OBJ_HOLD_MAX + C_cmd + C_copy (number not measured for both; `docs/smp.md`), and xtask fails B_4 =
B + 3 * OBJ_HOLD_MAX above 32 000 (20 870 now: B 8 870). The longest holds
measured in stage 3 were first `mem_map` of a process 5 753, `process_create`
5 248, `thread_create` 4 696, the stage Replies of process teardown 4 099 (32
clients) and `mem_unmap` 2 956; stage 4 cut them: `mem_map` checks the
mappings and the threads of the process in one section and enters the entry
in the next, which begins only if no mapping and no message buffer joined the
process between (`maps::epoch`): 2 939; `process_create` gives the lock back
between the child and its first entries: 2 957; the stage Space reads the
entries of a table with no lock and takes it for each table that goes back,
the continuation of a suspended process unparks its 64 threads in sections
of 16 (a portion of 32 threads in one section since the OBJ step, part 2). The longest hold is now 3 914 (`mem_map`, `mem_unmap` and `mem_protect`, the table of holds below); once in 65 535 switches
of address space the new generation of ASIDs holds 13 417 up to stage 4, and
2 387 from stage 5 (below). A channel's stage
Close takes one section for each waiter it wakes.

## Commands between CPUs (SMP stage 4)

A thread's scheduling state belongs to the CPU it runs on
(`thread::cpu_of`: the creator's, or the one `thread_create` x5 bits 16-23
name, plus one). Another CPU asks by a command (kernel/src/cmd.rs): a flag in
the thread (`WAKE`, `START`, `UNPARK`, `LEVEL`, `BOOST`, `EXIT`), the
arguments in a table by thread number, the thread in the queue of commands to
its CPU (one queue for each CPU, 1 024 places, written by every other CPU and
read by its owner in the order the places were taken: a thread stands in the
queues once at most), and one SGI to the CPU. A level the thread's own CPU gives it (`thread_set_priority` on that CPU) drops a level asked and not yet served, so that the last call stands: without this an older ask would land over a newer level and keep the thread there. A section posts into its CPU's outbox,
and the outbox goes out after the section ended and after the copy of a
message that a woken thread reads (`thread::flush_copy`): the SGI is no part
of the hold of OBJ. The owner takes the commands where it handles the SGI, on
an empty kernel stack, no lock held; the commands that touch objects take
OBJ there (a section of their own, at most one per thread). A thread that waits for the copy of a message another CPU makes (the stages Buffers and
the end of a thread's message stream, `thread::unmap_buffer` and `thread::wait_copies`, and the
drain of the commands above) waits for at most one copy of 960 bytes of that CPU, which holds no
lock: C_copy, a term of B_N, number not measured. A request to
another CPU's thread in EL0 (`thread_upcall_request`) sets the thread's
`pending` flag, and the request that raises it sends an SGI with no command:
that CPU enters the kernel, and the way back to EL0 finds the request (S5x).
The flag is changed by swaps on both sides, and the entry lowers it, so what
a requester wrote before its request is visible to the entry that serves it.

Synchronous IPC with the service on another CPU: the client sleeps, the
service is boosted to the client's level at `accept` (the thread waits, so
the write of its level is safe under OBJ), the reply wakes the client by a
command; a raise of the client goes along the chain of requests, up to 8 threads in one section (`LIFT_DEPTH`); a hop to a thread of another CPU is a command to that CPU, which goes on along the chain from that thread with a count of 8 of its own, and a rise is never undone by a fall of the client before the reply. The fast path of `send` takes only a
receiver of its own CPU.

A suspension and the end of a process need every thread of it out of EL0:
`process_control` outside OBJ and the stage Threads wait for every CPU to
pass a quiescent point after the gate went up (`qsbr::synchronize`,
`control::gate_seen`); a CPU in EL0 is asked by SGI, and the way to EL0 is a
quiescent point (one load of `qsbr::PENDING`). The wait adds to the blocking
time of its caller, not of the CPUs it waits for.

The kernel tests measure at stage 4, instructions under -icount: B 15 469
(unchanged), `null` 265 of `NULL_MAX` 277, S5 2 881 of 3 063, the OBJ hold 2
957 of 4 000. `threads_ready` rose from 10 833 to 12 285 (26 instructions a
thread: the exit reads where the thread runs and what it was asked), its
guard to 12 289.

The state of a thread's upcall entry changes without a lock: only the CPU
that runs the thread touches it. The table of interrupt lines is read without
a lock too; a binding that its last handle unbound goes back after every CPU
passed a quiescent point (kernel/src/qsbr.rs).

## Process suspension

`process_control` (call 36, MANAGE) sets or clears the process flag in O(1).
Every selected suspended thread parks before EL0, including fast `send`;
the exit loop polls interrupts again after that single thread. A continuation
uses the process's cleanup item and returns parked threads, at most 32 units of them weighed as the clients of the
Replies stage are (64 threads until the OBJ step, part 2), to
the tails of their current levels with fresh quanta. A new stop cancels the
queued work, and process termination gives the same item to the Threads stage.
The scheduler link holds the parked ring; priority changes and IPC inheritance
change its level while it stays in that ring. No new object is allocated.

The 128-thread measurement uses 32 threads per portion; the portions
together span all 63 legal levels, with one repeat. `kernel-test 512M icount` measures the scoped
components below. The control scopes call `process::control` directly and
exclude syscall validation, exception entry and EL0 return. The parking
scope locks the scheduler, calls `pick` and then `park_selected`; the
surrounding exit-loop poll and decision setup are excluded. The first
stop has no queued continuation. A separate stop cancels the remaining
queued portion and releases its process reference.

The continuation stays below B=20,538 (the member before E1-G1; the bound
now is `KERNEL_B_MAX` 18,000). The previous B=20,536 grew by two
instructions in the Handles chunk when the process-cleanup dispatch
acquired its continuation case. The process shell is 1264 bytes and keeps
three slots per pool page. The normal build reports null=262, clock=315,
yield=380, notify=1018, round_trip=2004 ticks in `init-test 512M icount`
after the EL0 gate. The base commit reports 254, 310, 375, 1010 and 1993;
the increases are 8, 5, 5, 8 and 11 ticks, respectively.

| Operation | Measured scope | Instructions under -icount |
|---|---|---|
| first stop, 128 threads | internal `process::control`, no queued continuation | 33 |
| stop with a queued continuation | internal `process::control`, item removal and queue reference release | 99 |
| select and park one suspended thread | locked `pick` + `park_selected` test scope | 80 |
| continue, 128 threads | internal `process::control`, flag write and enqueue | 96 |
| continuation portion | `cleanup::portion`, 64 removals and ready inserts over levels 1–63 | 3731 |

These readings cover the specified test scopes. The complete exception
entry, syscall or exit-loop interval requires its own measurement boundaries.

## Debug sessions

`debug_attach` (call 45) and `debug_control` (call 46) use the gate of process
suspension with a bit of their own, the continuation portion above and the
quiescent points of the CPUs. `debug_registers`
(call 47) and `debug_memory` (call 48) read and change a process that the
session holds. Each call takes `OBJ` once a section, and no
path walks more than the threads or the mappings of one process.

| Path | What it does | Bound | Instructions under -icount |
|---|---|---|---|
| `debug_attach` | the checks, one slot of the channel, one place in the caller's pool of sessions (the pool growth row), one handle, two shell references | constant | not measured |
| `debug_control` STOP | sets the gate bit, marks the CPUs of the process's mask and rings them once the section ends (at most `MAX_CPUS` = 32), then starts over until they passed a quiescent point; a CPU outside the mask gets no interrupt and no mark | constant; each entry of the wait is one look at the CPUs of the mask | not measured |
| `debug_control` RESUME | clears the event and the gate bit and queues the continuation; with ONLY it takes the named thread from the parked ring; with PASS it stores the class and the address in the thread | constant; the parked threads go in the continuation portions above | not measured |
| a fault of a debugged process (`debug::fault`) | one section: the pass of the thread, else the event, the gate bit and one notification of the session | constant | not measured |
| `process_exit` of a debugged process (`debug::holds_exit`) | in the section of the call: the event and the gate bit, and the thread starts its call over | constant | not measured |
| `object_info` `DEBUG_EVENT`, `DEBUG_THREAD`, `DEBUG_MAPPING` | the event; a walk of the threads of the process to the first number past x2; a walk of the table of mappings | at most `abi::MAX_THREADS` threads and `abi::MAX_MAPPINGS` = 128 entries | not measured |
| `debug_registers` | one thread found by its number, 102 words between its saved state and the caller's buffer | at most `abi::MAX_THREADS` threads | GET: 1,635 instructions, 1,224 of them under OBJ; SET: 1,526 and 1,115, under -icount with 128 mappings, 128 threads and 32 shown pages (`debug_calls_are_measured`) |
| `debug_memory` READ, WRITE | the mapping of one address, one walk of the tables, at most `abi::DEBUG_MEMORY_MAX` = 1024 bytes; a WRITE of a lazy page that has no frame is two sections with a poll for an interrupt between them: the walk of the table of mappings, then every check again and the page as a fault takes it, in the mapping the first section found | constant | READ: 2,549 instructions, 2,122 under OBJ; WRITE: 2,583 and 2,156; WRITE of a lazy page: 1,642 under OBJ in its longer section, under -icount with 128 mappings, 128 threads and 32 shown pages (`debug_calls_are_measured`) |
| `debug_memory` PATCH | two sections with a poll for an interrupt after the work between them: the checks; the coherence of one page of the copy outside any section (64 `dc cvau` and 64 `ic ivau` with 64-byte lines); the checks again and one descriptor changed with a TLBI | constant | 3,797 instructions from entry to poll at most, 3,457 under OBJ, under -icount with 128 mappings, 128 threads and 32 shown pages (`debug_calls_are_measured`) |
| `debug_memory` UNPATCH | one descriptor and one TLBI | constant | 3,774 instructions, 3,350 under OBJ, under -icount with 128 mappings, 128 threads and 32 shown pages (`debug_calls_are_measured`) |
| a change of mappings over shown pages (`process::step_change`) | before a portion, one shown page of its range goes back in a section of its own | at most `abi::DEBUG_COPIES` = 32 extra sections | mem_protect over 32 shown pages: 3,919 instructions from entry to poll at most, under -icount with 128 mappings, 128 threads and 32 shown pages (`debug_calls_are_measured`) |
| the end of a session with shown pages (`debug::clean`) | one page goes back in each portion of the cleanup; the gate opens after the last | at most 32 portions | a portion: 3,594 instructions, 3,424 under OBJ, under -icount with 128 mappings, 128 threads and 32 shown pages (`debug_calls_are_measured`) |
| a fault of a page that was changed (`debug::stale`, in the section of `debug::fault`) | one walk of the tables and one word | constant | not measured |
| the end of a session (last handle, `debug::detach`) | clears the thread that runs alone, unlinks the process and opens its gate, which queues the continuation; the object goes with its last reference in a cleanup chunk | constant | not measured |

The way to EL0 is unchanged for a process with no session: it reads the gate
word as before, and the thread's flags are read only while the gate is up.

## Steps of the process service

<!-- claim:service-steps -->

The release of the image objects (the code and read-only data of programs, tens of megabytes with Mesa) is no step of the loop: the loop hands the handle to the service's reaper thread (`services/process/src/reaper.rs`), which closes it at level 32, the level of the service with its budget spent, so the kernel's cleanup of its frames runs in that thread's call and the exit of a process is told when its pages are back (a pause of 100 ms at most, which ends sooner when an object of a process of a higher level waits). The release holds every level below 33 on CPU 0 for its time, also at the ordinary end of one large program: about 13 ms for one with Mesa under QEMU TCG (`cargo xtask gles-probe steps`, 2027-01-01). The thread knows each object by a number, never used again, of the process that let go of it, so an object of an aborted load counts beside those of the end, and the last of them waits for the pages. The feature `teardown-trace` of the kernel (xtask `STAFETO_TEARDOWN_TRACE`) prints a line when the last reference of a process with a quota of 64 MiB or more goes; it is for diagnosis and adds no path.

The rows above bound what a pending interrupt waits for. A step of a
service is user-space work at the service's level, and a request that waits
for the service waits for the steps ahead of it. `cargo xtask
process-steps` (7 branches in `ci`) measures them under -icount with a
crowd of children from files (the same ticks as B; `rt` feature
`step-stats` and the process service's feature `steps` in that image
only, and the RAM file service's feature `steps`; the clock service is the shipping one). The longest
step of each kind, with 32, 128 and 248 children:

| Step | 32 | 128 | 248 |
|---|---|---|---|
| SpawnStart | 87,579 | 87,784 | 87,950 |
| Create | 59,806 | 59,806 | 59,605 |
| ExecStart | 46,721 | 47,001 | 47,402 |
| a notification (an end, a step of the walk of `kill(-1)`) | up to 11,768 | up to 11,768 | up to 11,768 |
| WaitStart, WaitTake | 6,432, 7,141 | 6,634, 7,122 | 7,518, 7,137 |
| Boot, Take | 6,853, 4,917 | 7,241, 5,128 | 6,882, 5,439 |
| ExecCommit, SpawnCommit | 4,200, 2,610 | 4,200, 2,222 | 4,360, 2,588 |
| ForkStart, ForkCommit | | | 50,596, 2,296 |
| Vouch | 2,837 | 2,837 | 2,798 |
| Kill (one step of its walk) | 1,204 | 1,204 | 1,188 |

The `fork` rows come from the same probe with a forking child among the
248 (role `stepfork`: five forks of a parent whose heap grew by 128 KiB).
ForkStart makes a process in the kernel as SpawnStart does but starts no
loader program from a file, so it stays within SpawnStart (50,596 against
89,344 in that run; `process-steps` fails when it does not) and does not
grow with the processes either; ForkCommit is a constant 2,296 ticks.
ForkAbort has no row: no probe takes the path in this crowd.

No step grows with the number of processes. Vouch reads the label of the
copy it was given from the kernel (`object_info` LABEL, the row of
`object_info` above) and takes nothing off the identity channel; the ends
of identity sessions and the notifications through them go to a thread of
the service of their own, one `receive` each, at the loop's level, so no
step of the loop empties that channel (until step 5c's fix wave, Vouch,
SpawnStart, ExecStart and Create did, 539 ticks an entry: a Vouch with 252
entries took 140,188 ticks, about 279,000 extrapolated to 510). The end of
a process walks the children of its record, 32 at most: the notification
row grows with them and stops at 11,768 ticks, the walk of a record with 32 children. SpawnStart, Create and ExecStart are
fixed costs above B: they make a process in the kernel, a call at a time
(its space, the record's page, the loader's code, data and stack and its
thread), each call bounded on its own. `process-steps` fails when the
own part of the longest Vouch or RetainedLoader passes 8,000 ticks. Details are in
[notes/m5c-spawn-exec.md](../notes/m5c-spawn-exec.md).

A thread below the service's level waits for at most one step that has
begun, whatever the thread asks of the service (the ceiling protocol), so
the longest step is a blocking time for every thread below level 52: 87,950
ticks, 4.3 times B, and it does not grow with the number of processes.
Nothing of real time runs below level 52 yet; SpawnStart, ExecStart,
ForkStart and Create are to be split into steps no longer than B before
step 5h.

### Own part and wait of a step

A step that calls another service synchronously (`send`) has two parts.
Under `step-stats` the library `rt` times each `send` that the thread
leading the step makes: the line `service step` carries the own part (the
whole step less the waits), and the line `service wait: T kind K W ticks of
A` carries the longest wait W of a kind in a step of A ticks. The sends of
the service's other threads (the adoption and replace threads of the
process service, the supply thread of the entropy service) are no waits of
the step: they run at the loop's base level, and when one preempts the loop
its time stays in the own part, from above. If the counted waits ever add
up to more than the step, `rt` prints `service wait cut:` and `xtask` fails
the run.

`xtask` compares the own part of every kind of every service, heartbeats
included, with term B. A wait has CALL_WAIT_MAX (48,000 ticks) in a call
to a service and in a heartbeat alike. The wait of a heartbeat is counted
until init answers: init puts the counter of the clock at the moment of its
answer into the reply (proto_init::heartbeat_reply), and `rt` counts the
ticks up to that counter as the wait for init (the exchange, init's longest
step and the HEARTBEATs of the other services ahead in its queue), and the
ticks from it until the service runs again as `service preempt: T kind K P
ticks of A`, the preemption by the levels above the service after the answer
(term I of its response time), which `xtask` prints with no limit. Init's own
steps (tag 6, feature `steps`) are compared with term B. The run
`process-steps grid` starts the heartbeats of the services of the image on
one grid (init's feature `steps-grid`, rt's `beat-grid`), so that it has the
phase in which all of them knock at init at once; the client of GetLimit
below them waits through their work (91,367 ticks in a run of four branches
on the CI machine). The wait of that client is held, in the run as it falls
and in the run `grid`, against CALL_WAIT_MAX plus the longest whole step of
kind 64 of each service above its level and of init, plus a heartbeat step
of init for each service, all from the lines of the same run (the heartbeat
period of 250 ms is far over that bound, so each service counts once). The
whole heartbeat of a service (own part, wait for init, preemption after the
answer) is held against the deadline of the watchdog less one period. Ramfs FinishBinding and the
heartbeat of every service must show a wait, and some heartbeat a
preemption, or the accounting is gone. The departure of a session counts as kind
66 in the process service, ramfs and the terminal service; the pipe service
marks it as its own step (kind 65), and the other notifications stay in kind
64. FinishBinding with 248 children took 18,306 ticks whole, 12,246 of them
wait and 8,279 its own part, which does not grow with the children; the
terminal's own step (kind 65) took 20,509 whole and 12,710 in its own part.

The wall time of a `send` includes the entry to the kernel, the copy of the
message and of the handles both ways and the return, which is the caller's
own work, up to half a round trip (`round_trip` 2,034 ticks) a call. It
counts as wait, so the own part is lower by some hundreds of ticks a call;
the blocking term below takes it back through C_ipc.

For a client of a service S that calls services T_i in a step, the waits are
a blocking term of the response-time analysis. The wait of a step is the sum
over its sends:

    wait(S) <= sum_i ( C_ipc + step_max(T_i) + step(T_i, request_i) + Q_i + I_i )

with C_ipc about 2,000 ticks (one round trip); step_max(T_i) the longest
whole step of T_i (its own part plus its own waits, so that a chain S, T, U
carries the wait on U) that may be running when the request arrives; Q_i the
steps of requests that stand ahead in T_i's queue, those of its own level in
the order of arrival and those above; step(T_i, request_i) the step of the
request itself; and I_i the preemption by levels above the one T_i inherits
from S, with the work of T_i's other threads (they run at its base level
and preempt its loop when it serves a client below that level). The term of
the client is the largest own(S) + wait(S) of one step; the sum of the
largest own part and the largest wait of two rows is an upper bound of it.
The steps of T_i are bound by their own lines, so `xtask` bounds own(S) with
B and each wait with CALL_WAIT_MAX. The longest step of the process service
is a portion of its loads, at most B, so one send of the terminal or of
ramfs to the process service waits two steps and a round trip in the worst
case. The send of a TtySignal is no exception: the process service
answers it when the request is taken, once its checks pass and the walk
has a place among the four it queues (a walk with the group and the
signal of one that waits merges with it; with no place free the answer
is AGAIN, and the terminal service sends the signal again after 2 ms),
and walks the group afterwards, in the order of the requests, a step at
a time. A step of the walk spends 8 units: a delivery costs one, the
delivery of SIGCONT to a stopped process (a process control, a report to
the parent, an answer to its wait and a SIGCHLD) two, a look at a place
its share of the 256. With 16 units a crowd of 64 made a step of 19,735
ticks, past 0.9 B of 18,369; with 8 it stays under. While walks are
queued the loop's thread works at a level below the terminal service's
(49, back to 52 when the last walk ends), so the next request of the
terminal goes before the next step and the terminal, once answered, runs
ahead of the walk. The terminal waits a round trip and, when a step is
on, the rest of that step, whatever the number G of processes of the
group; the probes of `posix-tty-steps` hold a group of 64 and a departed
session with 16 stopped members under 48,000, and a step of kind 65 of
the process service under 0.9 B, 18,369. The worst step is not measured:
a full table of 256 places with up to 8 deliveries in one step (4 when
they are SIGCONT to stopped processes) has no probe, and the bound of
0.9 B rests on the crowds of the probes. Two assumptions carry the wait:
the thread at 49 is not raised for the requests that stand in the queue
(the kernel raises a thread by the client only when it receives the
request), so the terminal waits for the rest of a step, and nothing else
runs at 50 or 51 (no service of any table does; the probe thread `long`
of the kernel tests is the one exception). The init table checks that
the level of the walk lies below the terminal service's.
The heartbeat of a service to init (the wait for init, without the
preemption after its answer) is bounded in the same way: C_ipc, init's
longest step (at most 8,555 ticks in the steps run) and, for each of the
other services, the heartbeat step of init and C_ipc, about 34,000 ticks
for eight services.

The own part is wall time at the service's level: a holder of a lock at a
higher level that runs in the middle of a step adds its time to the step.
The part therefore bounds the service's work from above and carries noise
of up to 1,200 ticks between builds. Exact work needs a thread run time in
the kernel and is outside this measurement.

### The loader's copy of a `fork`

The copy runs in the child's loader at the level of the forking thread, so
a thread above that level preempts it and no step of the process service
lasts through it. What the kernel sees of it is calls: `mem_create` of the
group's whole length (zeroing in portions of 6 pages, `CREATE_PORTION`),
`mem_map` of the new object, `mem_map` of the parent's object by pieces of
4 MiB (portions of 16 pages), a `memcpy` through the window, `mem_unmap`
of each piece, and a remap with the segment's access for code and read-only
data (portions of 8 pages with the instruction cache cleaned). A call
takes ticks in proportion to the pages it covers and is preemptible between
its portions, and a portion is one of the rows above (the memory portions
are at most B). `process-steps` boots the loader with its feature `steps`:
a loader that finished a copy prints the longest of each kind of its steps
through the console the service gave the program. The longest of each kind
in the run above (the copy of 70 pages, 286,720 bytes, in the largest
group; the loader's printing and the timing are in the feature alone):

| Step | Ticks | Pages or detail |
|---|---|---|
| `mem_create` of a group | 80,108 | 82 pages (about 977 a page, 7,800 for a portion of 8) |
| `mem_map` of the new object, writable | 13,078 | 82 pages |
| `mem_map` of a piece of the parent's object | 10,308 | 70 pages (147 a page, 4,700 for a portion of 32) |
| `memcpy` of a piece | 143,797 | 286,720 bytes, user code at the forking level |
| `mem_unmap` of a piece | 4,414 | 70 pages |
| remap of code or read-only data with its access | 55,102 | 70 pages (`mem_unmap` and `mem_map` with the cache clean) |
| `handle_duplicate` of the new object | 457 | constant |
| Regions (the parent's handles into the loader's scratch) | 2,719 | 4 handles |
| Go, the whole copy | 858,824 | 8 regions |

Each call is bounded in portions and the copy of a piece is user code, so
no row adds a path to the table above and B stays 20,536. A parent with
8 MiB of heap makes the same calls over more pages: 623 us p50 on HVF in
`rtbench` against 102 us for a small parent (S15). Details are in
[notes/m5d-fork.md](../notes/m5d-fork.md).

### The RAM file service

Its steps run at level 40 with a copy in them. READ_INTO fills a memory
object of the caller from the service's read-only mapping of the boot image
(the loader reads an image in pieces of `proto_fs::READ_INTO_MAX`, 12 KiB);
the service maps the object, copies, unmaps and answers. Longest steps under
-icount with 128 children, ticks:

| Step | Ticks |
|---|---|
| ReadInto, 12 KiB | 18,212 |
| OpenExec (path lookup, the Vouch round trip, the set-ID message) | 28,241 |
| Clone | 17,437 (a fork's, with the descriptions of the table; 10,659 for a spawn's in the first run) |
| ReadAt (up to 1,016 bytes) | 8,545 |
| Open | 5,488 |
| a notification | 4,424 |

One READ_INTO stays under B by its limit: at 64 KiB it took 46,982 ticks
(2.3 B) and at 16 KiB 20,407; the fixed part is about 11,600 ticks and each
KiB takes about 550. `process-steps` fails when a READ_INTO passes
20,536. The checks of a READ_INTO (descriptor 0, count within the limit,
place on a page boundary, one memory object with `MAP_READ` and `MAP_WRITE`,
room in the object) are `ramfs::read_into_valid`, with a host test that
fails when any check goes.

A `read` or `pread` of an ordinary session for more than one message goes the same way
(READ_FD_INTO and READ_AT_FD_INTO, `proto_fs::READ_PORTION` = 12 KiB at most): the service maps
the caller's object, makes the read of READ or READ_AT into it in one step, and unmaps it. The
copy takes about 550 ticks a KiB (a rough slope from two different kinds of step, and a count
under -icount, which compares versions), so 12 KiB is the portion: a larger one passes 0.9 B
(18,369 ticks) with the fixed part of the step. A read of up to the portion is one step, hence atomic
against the writes of other processes (XSH 2.9.7); a longer read goes in portions, and a read that
finds no cell of the layer's buffer goes by messages of 1,016 bytes and is not atomic. The
statistics of `process-steps` count the methods from 64 on in the kind 63; the detail of its
row says whether the longest step was a read through an object. The checks of the arguments are
`ramfs::read_portion_valid`, with a host test.

### The data service's parts of a large call

A call of more than one message on `/data` runs in parts of up to 64 KiB through a cell of the session's window (`docs/data.md`). The service's request loop only copies the header and queues the job for each part, as it does for READ and WRITE; the bytes move in the worker thread (level 33 under the budget `work`, otherwise the level of the request it serves), which maps one cell of 16 pages for the job and unmaps it at the end. Three bounds are judged by `cargo xtask data-steps` (`xtask/src/data_posix.rs`, `xtask/src/data_probe.rs`):

| What | Bound | Where it comes from |
|---|---|---|
| a step of the loop for a part, WINDOW or OPEN_NUMBERED | 6,000 ticks (`PART_STEP_MAX`), inside 0.9 of term B | the header copy and the queueing of one job |
| a step of the loop for a write part with its data in the message (WRITE_FROM, PWRITE_FROM with the flag INLINE) | 8,048 ticks (6,000 + 2 * `MESSAGE_MAX`, `INLINE_PART_STEP_MAX`) | the loop copies the whole message of 1,024 bytes twice, the receive into its buffer and the queue into the job, at about half a tick a byte each |
| `mem_map` and `mem_unmap` of a cell of 16 pages, one chunk of the kernel's call | 12,000 ticks (`CELL_QUIET_MAX`), term B 20,410 stays the hard bound | judged over the calls of the worker in which no step of the loop started or ended, since a step that preempts the call adds its own ticks to the wall time of the call |

The cell map is judged over the calls that have no loop step inside because under `-icount` the worker's call and a step of the loop run on one CPU, and a preemption by a step of the loop counts into the call's ticks. The wall maximum and the histograms of all calls are printed before the verdict. A cell is one chunk of `mem_map` and `mem_unmap` (16 pages, `maps::PORTION`), so the kernel rows `map` and `unmap` above bound it. The worker, at level 30, delays no thread above it by the length of its stretch (the service shares no lock with them); on CPU 1 its budget `work` limits its share to 30 %, and the run on two CPUs prints the share of the worker in the span of the parts. A wait of a client for a file under a lease is a matter of the jobs' order and is bounded in `docs/data.md`.

### The entropy service

It runs at level 36, below the services at 40, and its CLONE walks the
table of live clones (`proto_wire::clones`, 320 places for clients and 4 kept for the root), as Clone of the
clock and pipe services does: its longest step under -icount, with the
table full (`cargo xtask entropy`, role `x` of tests/entropy), is 14,398
ticks of term B 20,536. SEED is 5,623 ticks; its own step with 64 seeds
waiting for the first bytes, 8 told a step, is 10,684. (Dated before part V
of E1; those numbers are history.) E1 now: the walks of the clone tables are
O(1) in the three services (part V), CLONE with the table full is 5,648
under -icount in `cargo xtask entropy` (bound `CLONE_FULL_MAX` 6,500), and
the command compares the own part of each step with `TERM_B` 20,410 and
checks the waits (see "Own part and wait of a step").

### The pipe service

Its steps run at level 40, beside the RAM file service, and the service
sends requests to nobody. `cargo xtask process-steps` boots it with the
feature `steps` and the role `steppipes` of the probe makes each kind of
step at its longest: 8 waiters on each end, a Clone of 28 ends, a session
that goes with 28 ends. Longest steps under -icount, ticks, with 128 and
248 children live (term B is 20,536):

| Step | 128 | 248 |
|---|---|---|
| Clone (up to 32 ends) | 12,914 | 17,382 |
| WriteStart (a copy of one message, up to 8 notifications) | 9,047 | 9,047 |
| ReadStart | 8,625 | 8,625 |
| ReadTake | 7,211 | 7,211 |
| Close | 6,148 | 6,148 |
| Abandon (up to 16 operations) | 4,904 | 5,372 |
| own step (one description let go of, 8 wakes at most) | 3,894 | 5,682 |
| WriteTake | 3,922 | 3,922 |
| Create | 5,141 | 5,141 |
| ReadCancel, WriteCancel | 2,130, 2,175 | 2,130, 2,175 |
| Stat, GetFlags, SetFlags | 1,432, 1,360, 1,360 | 1,432, 1,360, 1,360 |
| heartbeat (a send to init and its reply) | 5,630 | 403,468 |

Every step of the service is below B, and none grows with the number of
processes: the Clone and own-step rows differ between the columns by the
spread of the volleys of the crowd (they interleave with the step in
progress), and `process-steps` fails when any of them passes 20,536. Clone has the least
margin: 17,382 ticks with 248 children, 85 % of B, since it goes through
the 320 places of the births and of the clones; it is the first to split
when the tables grow (with the steps of the process service, 5h).
E1 now: after part V the walk is gone (Clone is 5,967 with 128 and with 248
children), and `process-steps` compares the own part of each step with
`TERM_B` 20,410 and checks the waits (see "Own part and wait of a step");
the numbers above are history. The
heartbeat is the loop's wait for init's reply, in which processes of higher
levels run (the volley of 248 children); that wait is counted apart (see
"Own part and wait of a step"), the check bounds the part until init's
answer by CALL_WAIT_MAX and prints the part after it, and the heartbeat's
own part goes against B like every other step. A thread below level 40
waits for at most one step of the service's own work that has begun; the
wait for init's reply goes to threads above the client's level, so it adds
nothing to the client's delay. No step allocates memory: the
rings, the descriptions, the sessions and the waiters live in the
service's `.bss`. The kernel did not change, and B stays 20,536. Details
are in [notes/m5e-pipes.md](../notes/m5e-pipes.md).

### The socket calls of the pipe service

The sockets live in the pipe service, so their steps run at its level
and are bounded by B like the pipes'. `cargo xtask posix-sock-steps` boots
the service with the feature `steps` under -icount and runs the probe
`posix-sock`, whose last section (`longest_steps`) makes the calls at their
longest: messages of 800 bytes with 8 descriptions on both kinds of socket,
four such messages in flight when the socket goes, a child with 11 sockets
and a connection in each queue that goes, a poll over every description
the table holds, a fork with 26 descriptions. Longest steps, ticks, of
B 20,410: SockAccept 10,526, SockSend 10,594, Create 11,415 (the
pipes' scans with 26 descriptions held), SockRecv 9,750, SockOpt 9,031,
Watch start of 24 elements 8,190, SockCreate 6,928, SockConnect 6,400,
SockBind 4,338, the others under 4,000. The calls scan the 40 sockets at
most (a name, a port, a free place); what a socket that goes leaves (the
connections nobody accepted, the descriptions of its messages) goes in
steps of one description or one socket each, told to the loop after the
call that left it.

### Terminal control with live clients

`cargo xtask posix-tty-control-steps` uses a PTY in memory and sixteen live
clients of the terminal service. The quiet feature collects the full
service interval from the return of receive through reply and dispatch;
decode, identity checks and synchronous process-service requests are
included. All five snapshots are read before any measurement is printed.
The diagnostic group-scan print is disabled by this quiet feature.

There are two phases. Fifteen existing members stay alive for the
leader's first Acquire. The accepted late-attach rule keeps their absent
personal controlling-terminal pair; the probe checks that result.
After they are reaped, fifteen new members inherit the pair and exercise
SetPgrp, GetPgrp, GetSid and Controlling while all sixteen clients remain
alive. Pipe gates keep at most eight waiting readers per pipe. The
maxima persist across both phases. The C probe uses `-fno-builtin`.

On integrated wiring `11275b9`, all complete intervals remain below B=20,538 (the bound of that day; E1
compares the own part with `TERM_B` 20,410, see "Own part and wait of a
step"):

| Terminal method | Full interval under -icount |
|---|---:|
| Acquire (16) | 7,410 |
| SetPgrp (17) | 3,506 |
| GetPgrp (18) | 3,440 |
| GetSid (19) | 9,600 |
| Controlling (20) | 3,389 |

Omitting Controlling deliberately produces a zero snapshot and fails the
probe. The restored probe passes. Its log is
`target/measure/posix-tty-control-steps.log`; the command is a CI gate.

### PTY inheritance at the session limit

`cargo xtask posix-pty-steps` holds 32 real slave descriptions and fills the
table of clones (320 places) with a chain of 318 sessions, each CLONE naming
the 32 descriptions and bringing the identity of the superuser, whose clones
have no share and no bound of a tree (#1835). It checks the refusal, releases
the last two links, then performs a real fork and checks all 32 descriptors
in the grandchild. After retirement completes,
it snapshots Clone (7) and the service's own step (65) before printing.
The measured interval includes receive return, dispatch, identity checks
and reply, with B fixed at 20,538 and no overhead subtracted (E1: both commands now
subtract the wait and compare the own part with 20,410).

On the implementation accepted at `76fa4b2`, Clone takes at most 17,670
and the own step 7,138 ticks. Exact ID selection checks the complete
generation and side, deduplicates selected slots, and preserves request
order. Clone reservation counts the root and finds its first free place
in one pass. Retired descriptions close one per step; each cleanup phase
finishes its step before UART work starts.

With the full table of #1835 Clone takes at most 19,032 ticks of its own part
and the own step 3,465, against B=20,410.

### Terminal latency scenarios

`cargo xtask rtbench --short` checks the complete terminal scenarios on
TCG; `cargo xtask rtbench --minutes 10` measures them on HVF and VZ.
Existing entropy rows S23–S25 remain. The added rows are:

| Scenario | Measured interval |
|---|---|
| S26 PTY echo | writing a byte to the master through reading its echo; the slave consumes and checks the same byte outside the sample |
| S27 Ctrl-C idle/busy25 | master write through the first counter read in the foreground child's signal handler, with an optional busy thread at 25 |
| S28 STOP/CONT 128 | kill through the verified wait report; 127 native workers plus the child main fill the kernel limit, and every worker executes an acknowledgement after CONT outside the sample |
| S29 pipe poll | the lower-priority writer's timestamp before write through the higher-priority reader's return from poll; the byte and POLLIN are checked |

The parser requires all six terminal histograms and the exact 128-thread
readiness record. Replacing each WatchTake notification session makes
S29 fail; omitting the native worker notices makes S28 fail. Hardware
rows retain n, minimum, p50, p99, maximum and the full histogram in
`target/measure/rtbench-hvf.txt` and `rtbench-vz.txt`.

## ASIDs on several CPUs (SMP stage 5)

An ASID is a number of a generation, and the tag of a process holds both
(kcore/src/asid.rs). A CPU that switches to a process whose tag is of the
current generation does it with one compare-and-swap of its own `active`
word and takes no lock. Every other switch takes `OBJ` for a hold that does
not grow with the number of ASIDs: a new tag searches a two-level map (at
most 16 words), and a new generation only raises the counter, zeroes the map
of 8 KiB with `dc zva` (128 blocks), reserves the numbers the CPUs run
(`reserved`, at most one a CPU) and sets every CPU's bit in `flush_pending`.
Each CPU runs `tlbi vmalle1` for itself at its next slow switch, with TTBR0
on the empty table. The ASID section is counted in `OBJ_HOLD_MAX` like any
other: 2 387 instructions for a generation of 65 535. `OBJ_ASID_ROLLOVER_MAX`
and its term in B_4 are gone.

The TLBIs of the unmap and of the release of an ASID (`vale1is`, `aside1is`,
`dsb ish`) reach every CPU and need no interrupt between CPUs. They name the
ASID the tag holds whatever its generation, since a CPU that ran the process
when the generation ended keeps entries under that number. A process that
goes gives its ASID back whether the tag is of this generation or reserved
by a CPU, and `aside1is` runs before the number can be issued again.

`cargo xtask smp-asid` runs the probes of this stage on a kernel with 4-bit
ASIDs (`asid-probe`, a new generation every dozen switches): 88 processes on
four CPUs read their own pages in waves and one by one, and a page unmapped on
CPU 0 faults the thread that reads it on CPU 1. Four kernels with one
deliberate break each must fail them: no reserved ASIDs, no deferred flush, no
`aside1is` at the end of a process (HVF; TCG drops its TLB at every change of
ASID and shows none of the three) and a `tlbi vale1` for an unmap (TCG; HVF
broadcasts it).

## Portions with one section of `OBJ` (OBJ step, part 2)

A portion of cleanup, and each entry of `mem_create`, works on what no link
reaches outside any section (the walk of its own list or table, the poison
of a page, the zeroing of a frame, the heap of its own CPU) and takes `OBJ`
once for the changes of links; a turn of the loop of the way out of the
kernel takes it at most once, and the poll for an interrupt comes between
two turns (spec 8.1). The sizes that follow from it:

A wake of a thread with a budget leaves a due event in the heap (taking it
out costs a removal and a walk of the 63 levels, 1,200 to 1,800
instructions a thread); it fires later and finds the budget at its level.
A wake with nothing left, by a debt or a replenishment that is not due, puts
an event in, and the sections that wake several threads weigh it
(`sched::wake_units`, `Server::wake_inserts`). The number of sections grows
with the weights. A portion of the stage Replies and of the continuation
takes 32 threads with no budget, 16 with idle or armed budgets, 2 whose wake
puts an event in, so the continuation of 128 threads is 4, 8 or 64 sections.
A portion of the stage Close takes 8 heads, or 2 whose wake puts an event in; a sender weighs its handles in transit with its head, so one with four leaves room for three plain heads.
A portion of firing takes 4 timers, or one budget event and one timer. The rows `wake ... ticks` of
the kernel tests hold each such section with a full heap, and xtask judges
them (`WAKE_LINES`): the continuation and the stage Close by the portion,
within 3,500; the stage Replies and the firing of timers by the longest hold
of `OBJ`, within `CLEANUP_HOLD_MAX`. Replies is judged by the hold because
it is what other CPUs wait for, and a portion of 32 clients with no budget
takes 3,652 instructions, 200 of them outside the section; the time outside
counts in B. The firing takes its entries off the heap outside `OBJ` with
interrupts masked, so its whole portion, the row `fire` of `timer portions`
with receivers whose wakes put an event in, has a limit of its own, 5,000
(`TIMER_FIRE_MAX`).

| portion | size | row (test build) |
|---|---|---|
| frames of a memory object, of a shell, of `mem_create` | 6 (`FRAMES_PER_SECTION`) | `release` 3,230; `shell` 2,060 (the measuring images leave the poison of the pages out); `create` 2,613 |
| the stage Threads, with the check of the gate | 12 units | `threads_ready` 3,208, `threads_budget` 2,422, `threads_event` 3,170 |
| the stage Handles | 8 entries | `session_handles` 3,149 |
| the stage Buffers | 8 units (a thread with no handle 2) | `buffers` 782, `session_buffers` 2,844 |
| the stage Replies | 32 units (24 with stamps): a client 1, with a budget 2, one whose wake puts an event in 11; the level of the next stage in the same section | hold: `wake replies holds` up to 3,452 |
| the stages Space, Quota, Notify and the move to Shell | one section each | |
| a session whose `CLIENT_GONE` waited for its receiver | one post | `release holds: ... session=` 877 |
| the stage Close of a channel | 8 units: a head 1, one whose wake puts an event in 3, each handle in transit of a sender 1, counted with its head | `wake close_send` 2,737, `wake close_receive` 2,247 |
| firing of timers | 4 units (a budget 3, a timer 1) | `fire` 4,421; hold: `wake fire` 3,183 |
| the continuation of a suspended process | 32 units, as the stage Replies | `wake continuation` 3,129 |
| freeing of retired objects (`qsbr::reclaim`) | 8 (`RECLAIM_BATCH`), one address space among them at most | `obj hold kind ticks: 54` 448; one space 222 with 1 CPU and 312 with 8 marked as running (`hold rows`) |
| the commands of other CPUs (`cmd::drain`), threads weighed by their flags | 8 units (`DRAIN_BATCH`): an ended thread 1 or 5, a wake 1 or 3, a new level or boost 1, 5 or 8; one dying timer at least beside them in a section of the ordinary queue | 8 ended threads in one section: `drain batch` 1,693; the hold 3,839 at most (one server whose event moves and whose chain is lifted) |
| `mem_map`, `mem_unmap`, `mem_protect` | the checks one section, a poll, then a section for each chunk of 16 pages (8 with execution, 8 for a lazy object in a `mem_map`), the end of the call in the last; a `mem_map` of a process of more than 16 threads has a section for the buffers after the poll of the first | `map` 3,373, `unmap` 2,862, `protect` 2,891; the longest hold 3,527 |
| `process_create` | the first portion (the child and its channels) one section, a poll, the second portion one section | 4,847 |

`cargo xtask kernel-test 512M icount` fails a kind of section (`obj takes of
kind`, every kind, the code of a test included) that takes `OBJ` more than once in a
stretch, and a kind from 41 to 54 that holds it more than 3,800 instructions (the commands of other CPUs, kind 55, are held to `OBJ_HOLD_MAX`); the test builds with the checks stop at a
portion of cleanup that took it twice.

## Detail records (`stamps-detail`, #953)

`cargo xtask stamps-detail-probe` runs both halves of each kernel on
512M under QEMU icount. On base `a9f64aef1`, both passed 330 tests.
These are observed maxima in instructions for the exercised inputs.

| Path | stamps | stamps-detail | Guard |
| --- | ---: | ---: | --- |
| Between polls, zero OBJ takes | 2,806 | 2,809 | stamps + 110 |
| Between polls, one take | 8,563 | 8,609 | stamps + 154 |
| MemMap, longest named hold | 3,914 | 3,914 | 4,000 |
| ThreadCreate, largest hold change | 2,358 | 2,362 | difference at most 16 |
| Threads, 128 ready threads, one take | 3,194 | 3,243 | 3,500 on stamps (3,200 on that base); same run + 56 on detail |
| Timer firing portion | 6,587 | 6,673 | included in B |
| B | 8,881 | 8,927 | 18,000 |
| B on four CPUs | 20,881 | 20,927 | 32,000 |

The test compares maxima for each observed take count `k` against the
same run plus `110 + 44*k`. The samples cover k=0 and k=1. A comparison
of maxima cannot bound every individual execution. The whole Threads
portion includes the post-release writer. Its allowance is `44*k + 12`
with one take. Named holds retain the 16-instruction difference check
(largest observed difference 4), including the 3,800 cleanup limit.
Ordinary and stamps-only builds keep their existing guards.

The only extra store permitted under OBJ saves the creation number in
the spare space of the thread's upcall state before publication. The
thread remains 1,360 bytes, three per slab page. A pending copy holds
both threads alive while another CPU can return their live numbers.
The immutable fields need no change to the retirement path.

SVC entry and final return use existing clock reads. A long operation
that rewinds the PC to the same SVC keeps the pending number across
intermediate returns. The cold fault path reads the clock once. Timer
firing reuses the time at the end of heap work. Deferred copying reads
the clock before releasing the two thread references. The OBJ writer
uses one read before taking a ticket and one after unlock. All six
records have fixed size and require no allocation on these paths.

## The profile build (`stamps-pc`)

Relative to `stamps`, the sampler adds no section of `OBJ` and no loop. At an entry
for an interrupt from EL0 it reads the deadline of the CPU (6 instructions), and
when the sample is due it draws the next interval and writes two words (about 45
instructions, no lock). `decide` and the fast hand-off fold the deadline into the
timer's, 8 instructions inside the scheduler's lock that is held anyway. The timer
visit that handles an expired deadline with no entry from EL0 behind it only
counts it. The build is checked by `cargo xtask kernel-test 512M icount-stamps-pc`
against the same limits as the other builds.

## History of the rules

The rules in the introduction came in steps, and numbers of earlier steps
appear in the rows and notes of this page.

- Stage 1.3a: the last reference only puts the object on the cleanup queue,
  and process termination only stops its threads and puts it on the queue.
- Part 1.3b: teardown runs in two waves (the Stop stage at S, the other
  stages at R), and the pools live with their payer.
- Part 1.3c: each level of a channel's queue is a ring whose head the queue
  keeps, and closing the last handle with `RECEIVE` only marks the channel
  closed.
- Part 1.3e: the queue counts what stands in it.
- Stage 3: the Threads stage runs at S in chunks of 64 units, and the
  interference of levels between R and S counted at most 4 Threads chunks
  for the process and for each descendant. Since the OBJ step (part 2) a
  chunk has `THREADS_PORTION` = 12 units, which gives at most 22 chunks
  for a process of 128 threads with no budget. Since #1321 budgets and their
  events weigh more: at most 39 chunks and 128. The Close stage woke 32 waiters of one
  level a chunk; it takes `CLOSE_PORTION` = 8 units now.
- The figures of the 64-thread POSIX capacity are historical measurements;
  the capacity note records the measurements of the 128-thread kernel.
