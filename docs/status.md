# Status details

The README gives the short picture; this page keeps the details of each part of the system and its known limits. The size of the kernel and the number of system calls are those of this tree. A measurement whose section names no step or date of its own is from `main` after #847 (3 December 2026). `cargo test -p xtask release_docs` holds the figures that this page shares with the README to each other and to the tree.

**What the system claims.** It is soft real time with measured bounds: the bounds of the kernel and of the services come from measurement under `-icount` and on the machines below, and they are enforced in CI. It claims no hard real time and no proof of a worst-case time (`cargo xtask wcet` gives a first static estimate that is far above the measures, with loops that have no bound yet). SMP runs on up to 32 CPUs and is tested on 4 in QEMU (32 under emulation only); real-time bounds are stated for up to 4. Nothing is claimed about network speed against Linux except the single measurement with its conditions in the section on the network. The series of packages 0.3 and 0.4 were last signed on 30 November 2026, their indexes expire on 30 December 2026, and no fixes are backported to them. <!-- claim:kernel-bound,kernel-static,hardware -->

**Boot and machines.** The kernel boots as an arm64 Image from EL2 or EL1,
turns on the MMU, reads the device tree and checks its boot image. It runs
on five kinds of machine:

- QEMU `virt` under emulation (TCG), with GICv2 or GICv3;
- QEMU with HVF on a Mac with Apple silicon, on Apple's GICv3 and on
  QEMU's GICv2;
- Apple Virtualization.framework without QEMU: the same kernel image,
  with the Virtio PCI console driven by a user-space service
  (`cargo xtask vz`);
- AWS EC2 Graviton (t4g.small, 2 vCPUs, in `eu-central-1`), booted through an
  EFI loader, with the ENA network device and an NVMe data volume;
- a Raspberry Pi 5 on its four CPUs, experimental, with Ethernet and SSH
  (`docs/pi5-boot.md`).

**Kernel.** 46 system calls, the same on every machine, over 64-bit handles
with rights: processes, threads, channels, sessions, timers, memory
objects, device windows, interrupt bindings, MSI devices and time budgets. Synchronous requests and replies carry up to 1 KiB and
four handles; a service runs at its client's priority under its own
ceiling, and a fast path hands the CPU straight to a waiting service. The
scheduler has 64 priority levels (round robin and FIFO) with tickless
preemption, and a thread can be bound to a sporadic-server budget of C per period T
(`budget_create`, `thread_bind_budget`, `reply_receive`); `object_info(THREAD_STATE)` also
returns the thread's preemption count. Every process pays for its kernel memory from a quota, memory
is never writable and executable at once, and long operations run in
bounded portions. Device interrupts reach drivers as notifications, and
a driver gets contiguous, optionally uncached memory for DMA. The kernel
drives no device with DMA. A fault ends only its own process. The kernel
image is 278,552 bytes, as measured by `cargo xtask kernel-size`; it has no
fixed size limit, and growth over the record fails the build. `cargo xtask build`
prints the size and its difference from the record in `kernel/size.txt`, fails
on a difference of more than 4 KiB either way, and fails when `.data` of the
kernel is over 4 KiB.
The longest stretch the kernel runs without taking an interrupt (term B of the
kernel) stays below the limit of 18,000 ticks that `xtask` enforces under
`-icount` (with `shift=4` one tick is one instruction); teardown of a session and its message buffers runs in
portions of 32 entries.

**User space and services.** `init` starts services from a table in
dependency order, hands out sessions by name, restarts a service that
crashes or goes silent and marks it broken after five failures in 60 s.
The PL011 driver (`services/uart`) owns the console on interrupts and
shows the kernel log; on Apple VZ the Virtio console's driver
(`services/virtio-console`) does the same with the same protocol, and
`init` resets its device before its DMA memory goes. The console driver runs under a time budget of
150 us of each 10 ms (1.5 % of CPU 0) at level 56 and works at level 32 once it is spent. Limit: while the levels
33 to 55 are saturated, the driver gets only its budget, so the receive FIFO of the PL011 can
overflow (the interrupt is served late) and the kernel log ring of 64 records can overwrite records
(the driver reports the count). A RAM file service (`services/ramfs`) holds files
and directories. Programs build on `lib/rt`, which owns handles, runs
service loops and starts children through a start protocol.

**Data volume, network, packages and graphics** are described in their own
sections after the POSIX parts below: the data file service (`datafs`), the
layer service (`layerd`), the network service (`netd`), the package service
(`pkgd`) and the compositor with the window manager `desk`.

**Shells.** The native shell boots by default and knows `help`, `echo`,
`uptime`, `ps`, `mem`, `bench`, `trace` and `crash uart`; the last one
crashes the driver, `init` restarts it and the shell reconnects. Separate
images run BusyBox 1.37.0 against the RAM file service: `cat`, `ash -c`
and an interactive `ash` on the UART with `echo` and `ls -la`. The shell image
of `cargo xtask ash-shell` is an interactive BusyBox `ash` with line editing
(cursor keys, history, Tab completion), GNU bash 5.3 (`bash`), GNU nano 9.2
(`nano`), htop 3.5.3 (`htop`) and BusyBox `top`, all running over ncurses 6.6
and the terminfo entries of `xterm`, `xterm-256color`, `vt100` and `linux`.
The terminal service keeps the window size: the host sends it on the first
prompt and on every resize, `TIOCGWINSZ` and `TIOCSWINSZ` work as on Linux, and
the foreground group gets `SIGWINCH`. The shell image carries 103 of the 112
utilities of POSIX.1-2024 XCU (each answers `command -v`): the ten built-ins of
`ash`, `sh`, 77 BusyBox applets and 15 ready-made programs (`getconf`, `join`,
`pathchk`, `file`, `iconv`, `compress`, `csplit`, `gencat`, `m4`, `write`, `pr`,
`pax`, `newgrp`, `tput`, `tabs`). `ps`, `top` and `df` read `/proc`,
which the layer serves. [docs/packages.md](packages.md) describes how every
third-party program of the image is a package built from one description
file. BusyBox
links statically with relibc over the Rust POSIX layer. The dialog's
`ash` is a POSIX process started from `/bin/ash`; it forks and execs the
files of `/bin` (`/bin/ls -la`, `/bin/ash -c 'exit 3'`). Pipelines work in
the dialog (`ls /etc | cat`, a pipeline of three, `ls /bin | wc -l`, a job
in the background with `wait`), and `/dev/null` takes redirections. The
terminal service provides canonical input, termios and window sizes,
process groups, Ctrl-C/Ctrl-Z and `jobs`, `bg` and `fg`. Interactive ash
also runs through a PTY master. The service has eight PTY pairs beside
the console; `posix_openpt`, `grantpt`, `unlockpt` and `ptsname` expose
`/dev/ptmx` and `/dev/pts/N`. `poll`, `ppoll`, `select` and `pselect`
wait on pipes and terminal descriptions. [notes/m5f-tty.md](../notes/m5f-tty.md)
has their limits and checks.

**POSIX layer in Rust.** The goal is the full mandatory POSIX.1-2024
interface. The C library is relibc (a fork pinned by
`tools/build-relibc.py`, `cargo xtask relibc`); below it the Rust layer
is the system part, with no C names of its own: the platform functions
`stafeto_*` relibc calls (`lib/posix-platform`) over paths, descriptors,
files, `stat` and directories; the heap; the table of threads, waits by
address and deferred cancellation; clocks and sleep; signal actions,
masks, `sigwait`, `sigwaitinfo`, `sigtimedwait` and `SA_SIGINFO`; process
IDs and credentials. Every POSIX program starts through `posix-crt` and
relibc, the Rust guest probes on a C main too (`tests/libc-ffi`); the
native probe `posix-tls` checks the layer's TCB for threads relibc did not
start. The layer runs without helper
threads: a single-threaded program has one thread; mutexes, `once` and joins
wait by address in the layer with no kernel call when uncontended; the heap,
the descriptor table and the table of threads live under the layer's locks,
whose holders run at the process ceiling; a read of the console is a long
operation in two steps that a signal interrupts. Guest probes check them on
QEMU and Apple VZ.

**Processes.** The process service creates every POSIX process, keeps its
record (256 of them; PID = index + 256 * generation, never 1) and hands
out its sessions. `posix_spawn` and `exec` start a program from a file of
the RAM file service: a loader in the new process opens the file through
a session that only `init` and the process service hand out, maps its
segments and jumps; an error before the image is ready comes back from
`posix_spawn`, a set-ID file sets the new process's IDs, and the parent
holds no handle of the child. Processes that exec or spawn one file run the
same code and read-only data: the process service keeps a table of 32 image
parts, named by the part and the file's device, inode, size and times; the
loader that finds none makes the object and the others wait for it, and an
entry goes with its last user. Nobody holds a writable handle of a shared
object. A spawned child shares the open
descriptions its parent keeps; `exec` keeps the PID, the open files and
the mask, and an `exec` that fails leaves the old image whole.
`posix_spawn` takes `POSIX_SPAWN_SETPGROUP`, `SETSID`, `SETSIGMASK`,
`SETSIGDEF`, `RESETIDS` and file actions; `waitpid`, `waitid` and
`WNOHANG` take zombies and
tell an exit from a death by a signal (`WIFSIGNALED` for `SIGTERM` differs
from `exit(143)`); `kill`, `killpg`, `kill(0)` and `kill(-1)` reach any
process, a handler runs on the target's router thread, and `SIGKILL`
works on a child that blocks every signal; `SIGCHLD` carries the child's
PID and status to `sigwaitinfo`. Process groups and sessions follow
`setpgid`, `setsid`, `getpgid` and `getsid`; orphans go to PID 1, which
the service itself plays. A `SIGTERM`, `SIGUSR1` or `SIGUSR2` that root
sends to PID 1 with `kill` or `sigqueue` asks init for an orderly stop of
the whole system: `SIGTERM` restarts the machine and the other two power it
off, the meanings BusyBox `init` gives them. On the Raspberry Pi 5,
released image included, a power off restarts the board (`docs/pi5-boot.md`). A script that runs `kill 1` as
root therefore restarts the machine. A caller that is not root is told
`only root may stop the system`. Before the stop `reboot` prints a line
about the starts in a row, from the fourth start and in the safe modes, and
`poweroff` on a Raspberry Pi 5 says that the board restarts.
`reboot -f` and `poweroff -f` go
the same way, so they do not help when the process service hangs: then the
power button or a stop from outside remains. Any other user gets `EPERM`, and
`kill(-1)` leaves PID 1 alone. The clock service asks the process service for
the effective UID before `clock_settime`. The C probe `posix-procs`,
`cargo xtask process-steps` and `rtbench` rows S10 to S22 check it; on HVF a
`posix_spawn` of a file takes 102 us p50 to the child's `main` and an <!-- claim:posix-latency -->
`exec` 113 us (10-minute run of 5c; 121 and 139 us in the run of 5d, at a
host load of about 2; both runs are recorded in the notes of 3 October 2026,
Mac model not recorded).

`fork` copies the parent's whole memory (the heap, the segments, the
stack) into the child through the child's own loader, at the forking
thread's level and with no change to the kernel. The parent's other
threads stop first and the child has one thread; descriptions, offsets
and the mask carry over, pending signals do not, and a signal sent to the
group during the copy reaches both. `vfork` is `fork`, and `pthread_atfork`
handlers run in POSIX's order. The code and the read-only data of the
program are the one exception: the child maps the parent's objects, with
no copy, and pays nothing for them (its process gets the parent's quota
less the image pages the parent paid for). There is no copy on write: the child
pays for every other page, so the cost grows with the parent's memory. On HVF (10
minutes, p50, recorded in the note of 3 October 2026, Mac model not recorded)
`fork` to the child's first statement takes 102 us for a
small parent, 172 us with 1 MiB of heap and 623 us with 8 MiB (rows S15);
`fork`, `exec` of a small file and `waitpid` take 246 us (S16); each other
thread of the parent adds about 7 us to a `fork` and 5 us to an `exec`
(S17, S18). [notes/m5d-fork.md](../notes/m5d-fork.md) has the table and the
limits, [notes/m5b-processes.md](../notes/m5b-processes.md) and
[notes/m5c-spawn-exec.md](../notes/m5c-spawn-exec.md) those of the steps
before.

Pipes live in their own service (`services/pipe`): 64 pipes with a ring
of 4 KiB each, atomic writes through 4096 bytes, blocking reads and writes as long
operations in two steps that a signal cancels (`SA_RESTART` continues them),
`SIGPIPE` before `EPIPE`, `O_NONBLOCK` as a flag of the description. Ends
cross `fork`, `posix_spawn` (`adddup2`) and `exec`, and the service sees a
dead process as an end that closes (the reader gets end of file). `/dev/null`
is a null device of the RAM service. Every step of the service stays below
the services' budget of 20,410 ticks (`cargo xtask process-steps`). On HVF
(10 minutes, p50, recorded in the note of 3 October 2026, Mac model not
recorded) a byte goes through two pipes to another process and back
in 5.5 us (S19), 1 MiB goes through a pipe at 250 MB/s in writes of 512
bytes and 432 MB/s in writes of 4 KiB (S20), and `ls /etc | cat` as two
`fork`s and two `exec`s takes 623 us (S22).
[notes/m5e-pipes.md](../notes/m5e-pipes.md) has the rows, the limits and the
conformance list.

**Random numbers.** A driver for the Virtio entropy device
(`services/virtio-rng`) feeds the entropy service (`services/entropy`), which
gives each POSIX process a key of 32 bytes; the layer of the process runs a
ChaCha20 generator with fast key erasure on it, so `getentropy`, `getrandom`,
`arc4random`, the reads of `/dev/random` and `/dev/urandom` (character
devices of the RAM service) and the names of `mkstemp` need no request once
the key is there, and a child of `fork` takes a key of its own. Once the
generator is seeded the clones of the service's session share one session, so
no process takes a place another needs for its `fork` (#1837). On HVF and
Apple VZ (10 minutes, p50, recorded in the note of 3 October 2026, Mac model
not recorded) `getentropy` of 32 and of 256 bytes takes 0.21 and
0.93 us with two kernel calls (S23, S24), and a read of 4 KiB of
`/dev/urandom` 12.3 us (S25). [notes/m5e2-entropy.md](../notes/m5e2-entropy.md) has the rows, the steps of
the services and the limits.

**C library.** relibc (MIT) is the C library of every POSIX program,
BusyBox included; its platform is the layer's `stafeto_*` functions.
os-test's `basic` suite passes 1,184 of 1,187 tests (the three `dlfcn`
tests need a dynamic loader), with no
listed exception; its io, malloc, process and signal suites, `basic/spawn`,
`basic/unistd` `exec*` and the `basic` tests that call `fork` run on it in
`ci` from files, one boot a suite. `ci` fails when a test that passed stops
passing. The Open POSIX Test Suite (LTP 20260930) runs on relibc in `ci` and
passes 1,986 of its 2,036 tests; the map of the rest is in
[docs/open-posix-map.md](open-posix-map.md). The PTY and termios suites
exercise the terminal APIs, and readiness tests cover all four waiting
interfaces. `cargo xtask coverage` counts all 1,035 required XSH interfaces
(1,035 of 1,035), and no required function only returns `ENOSYS`. The
`unistd.h` macros and `sysconf` agree and claim only what exists. relibc
builds at its own level 3: neither user-space programs nor the kernel
have a size limit. Coverage details are in
[posix-coverage.md](posix-coverage.md).
The image that runs these suites has the top level 35 and so checks another
order of the scheduling policies than an ordinary program has
([real-time-programs.md](real-time-programs.md)).

**Files, locks and memory.** The RAM file service creates files,
directories and FIFOs, keeps owners and modes, and serves `/tmp`. `fcntl`
record locks and open-file-description locks work, blocking ones included. `mmap`, `munmap`,
`mprotect` and `msync` cover anonymous and file mappings, private and shared;
shared objects reach a forked child as the same pages, and `shm_open` opens a
file of `/dev/shm`.

**Real time and timers.** The kernel counts the ticks every thread has run, which
`getrusage`, `times` and the CPU-time clocks report. `SCHED_FIFO` and
`SCHED_RR` run at priorities 1 to 32, `sched_*` and `pthread_*sched*` set them,
and `posix_spawn` takes `POSIX_SPAWN_SETSCHEDULER` and `SETSCHEDPARAM`. A real-time thread runs above every ordinary one: in a program whose top level is 30, `SCHED_OTHER` runs at level 2 and the `SCHED_FIFO` and `SCHED_RR` priorities 1 to 32 at the levels 3 to 30, four pairs of them on a shared level (#1569).
`PTHREAD_PRIO_INHERIT` mutexes pass priority along chains up to depth 8 and
report a cycle with `EDEADLK`; `PTHREAD_PRIO_PROTECT` uses ceilings. POSIX
timers, `alarm` and `sigqueue` live in the process service, and faults reach
programs as signals on an alternate stack when asked. `SCHED_SPORADIC` is defined for
compilation and refused: `EINVAL` from `sched_setscheduler`, `sched_setparam` and
`posix_spawn`, `ENOTSUP` from `pthread_setschedparam` and `pthread_attr_setschedpolicy`,
and `_POSIX_SPORADIC_SERVER` and `_POSIX_THREAD_SPORADIC_SERVER` are -1
(docs/posix-coverage.md). `struct sched_param` is 48 bytes. The C layouts of `pthread_attr_t`
and `posix_spawnattr_t` (96 bytes) are those of the series 0.5 to 0.9, which are frozen; series 0.10 and later take the layouts and constants of musl 1.2.5
for aarch64 (`pthread_attr_t` 56 bytes, `posix_spawnattr_t` 336) and `cargo xtask abi` compares the headers with musl's.

**Debugger, core files, watchdog and time.** `gdbstub` debugs a running program
of the superuser with gdb or lldb over SSH or a serial line. It is in debug
images that you build yourself and in no released image (`docs/debugging.md`;
the serial line has not been tried on a Raspberry Pi 5). A signal that ends a
program leaves an ELF core file once the superuser raises `RLIMIT_CORE`
(`docs/crash-core.md`). In the images that ship, the kernel resets the machine
30 s after `init` stops feeding its watchdog, and after a panic. `init` stops
feeding it when its worker thread waits in one job for 30 s without running; a
worker that spins and some hangs of the kernel are outside it
(`docs/debugging.md`, #1537). An EC2 instance that fails this way starts again
and goes on billing. Its loader counts the starts that did not last 10 minutes:
from the fourth in a row on it waits before some of the starts, and from the
sixth on it asks for the safe mode or the console alone (the VPN image has the
waits only). A machine that boots the kernel directly, such as the
Raspberry Pi 5, has no such count. BusyBox `ntpd` can
keep the calendar; it is off until `/etc/ntp.conf` exists (`docs/time.md`).

**Stacks that take memory on touch and the build kit.** The stack of a thread
is a lazy memory object: the address space is reserved at once, the top 64 KiB
take their frames at creation, and each other page takes a frame at its first
touch and is charged to the quota of the process then (the default size is 128 KiB;
the main stack of a program from a file is 1 MiB, lazy, unless the file asks for
another size). A thread that is to meet deadlines takes all its frames at once
under `mlockall(MCL_FUTURE)` or with an explicit `SCHED_FIFO` or `SCHED_RR`
policy, and a touch the quota cannot pay for is SIGBUS. The libuv work pool
(four stacks of 8 MiB) and 16 Rust threads of 2 MiB run under the normal quota.
One touch took a median of 208 ns on HVF and at most 15.8 us (one run on the development Mac, one CPU; the date is not recorded). The <!-- claim:lazy-touch -->
rules are in `docs/posix-coverage.md`. The build kit
(`stafeto-<version>-build-kit.tar.xz`, `docs/build-kit.md`) builds C programs
with `stafeto-cc` and Rust programs for `aarch64-unknown-linux-musl` against the
layouts and limits of musl 1.2.5 that series 0.10 and later take. The kit links Rust
programs statically. A dynamic program may have thread-local variables of its own:
the guest probe `posix-so` runs Rust std linked dynamically with `thread_local!`
(`so-tls-rs`, alignment 64) and C programs with templates aligned to 64 and to 4096
bytes (`so-tls`, `so-tbss`), in the main thread, in other threads and in the child of
`fork`.

**Sockets and message passing.** AF_UNIX stream and datagram sockets
(`socketpair`, names in the file system, `SCM_RIGHTS`) and the IPv4 loopback
run in the pipe service. The same service holds POSIX message queues, XSI
queues, semaphores and shared memory, and named semaphores. The library
brings asynchronous I/O (`aio_*`, `lio_listio`) over threads.

**The data volume.** The data file service (`services/datafs`, over a
patched littlefs on the data disk, an NVMe disk on EC2) serves `/data` to
POSIX programs with permissions by the rules of POSIX, and a cut of the power
leaves the old or the new generation of a file ([data.md](data.md)). A
`read`, `write`, `pread` or `pwrite` of any size, and `readv` and `writev`,
go in parts of up to 64 KiB through a window of 128 KiB under a lease and are
atomic against other callers; a lease lapses after 1 s and the program gets a
short count. Under QEMU, `dd` of 64 MiB in blocks of 1 MiB writes in 3.3 s
and reads in about 4.1 s on a Mac with Apple silicon, and writes in 8.7 s and
reads in about 10.7 s on the GitHub runners (`cargo xtask data-posix fast`,
[data.md](data.md); recorded in the [notes of 0.7.0](releases/0.7.0.md), date of
the runs and Mac model not recorded). The volume holds 1,024 directories and 2,048 metadata
pairs, 1,024 entries in a directory and files up to 2,147,483,647 bytes, and
has no hard links (`link` is EMLINK, `pathconf(_PC_LINK_MAX)` is 1). A map of
predecessors in littlefs turns the 6,033 device reads of an `rmdir` on a
volume of 2,048 pairs into 26. A path of depth 240 cost `rename` 0.87 s
and `unlink` 0.54 s on the scale volume (#823; recorded in the notes of 0.7.0, machine and date not recorded, measured before the walk of a path was cut into steps in 0.8.0), and a create on a volume with
a large file pays for a walk of the volume (#683). A step of the service reads at most 256
blocks of the device (192 for the walk of a path, with the pairs of the directories along the
path kept in a chain), and the bound of a step is that count times the time of a read, twice:
on a t4g.small with gp3 a block took 0.62 to 0.63 ms (12 December 2026, [notes of 0.8.0](releases/0.8.0.md)), so a step is bound at 0.32 s. After a stop
that was not clean the volume is walked (106,421 reads of a volume of 1 GiB took 66.6 s and
66.0 s) and the first change came 70.8 s and 70.1 s after the end of the service; after a clean
stop the first change came 4.0 s after it, because the result of the walk is saved at the stop
and restored at the mount. `statvfs` answers at once from the saved window, and can report a low
count of free blocks for a while after space is freed (#651). Locks of `fcntl` and `flock` on
`/data` answer ENOLCK (#868). These are the figures of one machine type and one or two runs.

**The layered root.** On the shell images the root is the files of the image
(the lower set) under layers on the data volume, merged by the layer service
(`services/layerd`); the QEMU archives have no data volume and keep the root
in memory. The steps C0 to C5 are on `main`: copy up of lower files at the
first write, the stack of layers, sealing with a manifest of fs-verity digests
(root and chain id), a check of every layer, rollback, removal and squash, and
the command `layer` with `list`, `status`, `freeze`, `rollback`, `squash`,
`check` and `remove` ([layers.md](layers.md)). `docs/layers.md` states every
limit with the number from the code and what a program sees at it, and the
host test `limits_doc` fails when a number of that file or of `docs/data.md`
differs from its constant: 16 layers on a volume, 15 snapshots on a new
volume, 10,240 entries in the index, 1,024 marks a squash accepts, 192
sessions of the service. The Open POSIX Test Suite passes on this root as on
the RAM root (1,986 of 2,036; `cargo xtask open-posix --layered`, run by hand,
about 15 minutes on a Mac, outside the groups of `ci`).
Measured on AWS, t4g.small, `eu-central-1`, 3 December 2026, two runs of one
image on fresh volumes (report of the repeat of the C5 measurement). `layer
freeze` replies after the seal (#839), so the times to the seal are what a user
waits. Start to READY 4.69 s (4.69 and 4.68 s) and first build of the index
8.3 s (8.3 and 8.4 s), both on 8,192 names in the live layer. A freeze of a
small layer with no load: 55 ms to the commit and 90 ms to the seal (54 to 56
ms and 88 to 91 ms). A freeze of a layer with 16 MiB of copies with no load:
19.5 and 35.1 s to the seal. Under two busy loops: 0.48 to 0.64 s to the
commit and about 1 s to the seal for the second and third freeze (0.96 to 1.04
s), and 71 and 73 s to the seal for the first one (#846). On 5,110 names a
rollback to READY takes 0.35 to 0.39 s and a restart 0.43 to 0.47 s. A check of
all layers (4,859 files) takes 16 s, and a copy up of 16 MiB at the first
write 5.5 and 5.6 s (2.89 and 2.85 MiB/s). They are measures of one machine type with two runs, and no bound is claimed
from them. OCI export and import of layers and compositions for a process tree
are in no release up to 0.11.0: they wait for a second volume format (#777 to #779).
Known limits of the layered root: FREEZE and ROLLBACK are refused with
WRITERS while a file of the live layer is open for writing (#747); a changing
call waits at most 6.2 s for the layer service and then fails with EIO; the
reply of FREEZE comes after the seal (#839); a restart or a rollback of the
layer service gives EIO to the directory descriptions that running programs
hold, and a reboot is the clean way after a rollback. While the data service walks
the volume after a stop that was not clean (about 70 s for 1 GiB) the layer service answers
WALKING to the calls that need it and the client of the C library asks again every 20 ms;
its data thread, with a budget on CPU 1, keeps the loop answering STATUS and listings during
a long job of the data service (#663).

**The network.** The network service (`services/netd`) is a TCP/IP stack in
user space over smoltcp with sockets and epoll, DHCP, a resolver, and its
steps are held to the bound of 18,369 ticks under `-icount` in CI, as in
0.3.0. The programs on it are `wget` and `curl` over TLS, nginx, nginx
on a user-space FreeBSD stack (F-Stack, `nginx-fast`) and Dropbear SSH. On
EC2 the stack runs over the ENA device with one queue pair; three opt-in settings of
`/etc/netd.conf` (`llq 1`, `zc 1`, `txsum 1`) use LLQ, zero-copy transmit and device
checksums, and are off by default (`docs/ena.md`, #759). After a restart of `netd` a program
that held sockets ends with status 75, the loader gives a new program a
session with the new `netd`, and the start scripts run nginx, nginx-fast and
Dropbear again, so SSH and the web pages come back in about 2 s (#757). The driver of the ENA device
reads the hint for missing transmit completions and resets a queue that stops
completing (#758). The levels of the services are one map with a
response-time analysis (`docs/levels.md`, held to the table of `lib/levels` by a
host test); the switch of `netd` runs at level 58, and the largest response of a
timer-started step under load went from 492 to 950 us down to 324 to 352 us on
the model, and the share the switch gives its consumers follows its kernel budget
(#752, #877). A response over HTTP/2 from
nginx was cut short in about one of ten runs of `nginx-probe` in early December
2026 (#826). An edge record of the network service that lost EPOLLOUT was
fixed in #828; the cut did not come back in 30 steps under host load on a build
without the fix nor in 88 steps on the fixed build (it was not reproduced on demand).

**Network numbers and their conditions.** The one comparison with Linux is
the measurement of 13 November 2026 (pull request #318; the figures are in
the notes of 0.3.0): Apple Virtualization.framework on one Mac with Apple
silicon, 4 CPUs for each guest, the guest and `wrk -t2 -c64` on the same Mac,
Linux guest with nginx and one worker, median of six rounds in two sessions
with the segmentation offload off. `nginx-fast` on its own device (one
worker) answered 189,109 requests a second at 1 KiB against 164,183 for the
Linux guest, and 53,898 against 115,921 at 10 KiB, where the Linux guest was
faster. The code was that of the branch of #318 (the figures are in the notes of
0.3.0), with `nginx-fast` on F-Stack in its own process on a second network
device; the default stack (`netd` with nginx) was not compared. These figures
are for that Mac and that hypervisor, they were not repeated on AWS, and no claim of speed against Linux
follows from them. On AWS the paired measurements are in `docs/performance.md`: on one
c6g.medium vCPU with one worker, 64 connections and a 5,349-byte file, nginx-fast served 89,295
requests/s with the three settings on and 80,861 with them off, and Linux served 85,709 in the
same session (a ratio of 1.04); at half load Linux had the lower p99 (496 against 590 us by default).
These figures describe that workload and give no general ranking. Both systems ran above the network baseline of c6g.medium ([performance.md](performance.md#network-baseline)). `docs/net-bench.md` has the method.

**Packages and AWS.** Programs are packages with one description file each,
signed, with a signed index per series (`docs/packages.md`,
`docs/release.md`). The public AWS image of a release is named in its notes (`docs/releases/`) and described in the notes of 0.9.0, 0.9.2, 0.10.0 and 0.11.0 (a t4g.small, a second
2 GiB data volume that keeps the SSH host key, the accounts and the layers,
SSH as `user` with `doas`; the notes say what a launcher meets and which root the image has). The packages of the series 0.8, 0.9, 0.10 and 0.11 are published from a host of their own under the owner's domain and signed with a new release key that the root key certifies; the notes of 0.8.0 say how the series 0.6 and 0.7 stay, and the series 0.9, 0.10 and 0.11 are published there the same way. A series of packages
is supported while it gets the weekly signature: the newest and each older one
for 30 days after its successor opened. The series 0.3 and 0.4 were last signed
on 30 November 2026 and no fixes are backported to them (their nginx 1.30.6
has nine known issues); their indexes expire on 30 December 2026
(`docs/release.md`, "Support of series").

**Graphics.** The composition service (`services/compositor`) draws up to
sixteen windows with damage lists and a frame clock on the screen of 640 by 400 of the
images that ship (the display driver reports a mode and the probe images take another, within 4 MiB and each side at most 1280; [compositor.md](compositor.md)); the window
manager `desk` frames them ([desk.md](desk.md)); C programs draw with EGL 1.5
and OpenGL ES 2.0, 3.0 and 3.1 on Mesa 26.3.1 with the softpipe driver
([egl.md](egl.md)) or show scenes with OpenWF Composition and Display
([openwf.md](openwf.md)); the dEQP suite of Khronos runs against it
([deqp.md](deqp.md)). A late frame is told by its phase in the frame probe;
the screen mode comes from the display driver and the buffers of the windows follow it. A program with windows
waits for them in `poll`, `select` and `epoll` through the descriptor of `stafeto_windows_fd`
(the window library is in `libc.so`). The Wayland prerequisites of the POSIX layer are
in: `memfd` with seals and `mremap`, `eventfd`, `timerfd`, `signalfd`, `flock`, `SO_PEERCRED`
and shared memory in `SCM_RIGHTS`, and libwayland builds against the C library with no stand-in
(the probe `wl-pair`). weston is not in an image ([wayland.md](wayland.md)).

**Tests.** `kcore` has more than 600 host tests (`cargo test -p kcore`); `cargo xtask ci` runs them with the
kernel tests, the EL0 test `init` and the guest probes, and `cargo xtask hvf`
runs the set on Apple silicon. A batch of merges and a release take the
full run of GitHub Actions, and a tag needs a green full run on its commit
([ci.md](ci.md), [release.md](release.md)).

**Known limits.**

- Apple VZ gives the kernel no port: a kernel panic there shows nothing
  and powers the machine off (a VZ probe fails with a hint), and VZ
  clears RAM at a reset, so the log does not outlive it; the same image
  under HVF shows the panic. On VZ `rtbench` runs beside the console's
  driver.
- While the kernel holds the port (an image with no console service), a
  line over 64 bytes goes out in pieces without their headers, and a record of
  another writer can land between them; whole lines come only through the
  console service. Probe images run on a kernel that keeps the headers, and
  the probe runner puts the lines back whole.
- SMP runs on up to 32 CPUs (`MAX_CPUS` is 32). `ci` runs the kernel tests,
  the test init and the guest probes on 4 CPUs in QEMU under emulation (the
  boots of the groups `smp 4`, `posix-threads smp 4`, `posix-procs smp 4` and
  others, `xtask/src/ci.rs`), and HVF and Apple VZ are run by hand with 4 CPUs.
  `ci` also runs the kernel tests once on 32 emulated CPUs
  (`cargo xtask smp-32`). On EC2 the checks of several CPUs passed on 1, 2, 4
  and 8 CPUs of a c6gn.2xlarge (Graviton2, 25 December 2026); more than 8 real
  cores have run no test of the tree (docs/smp.md, "What has run on EC2").
  Real-time bounds are stated for up to 4 CPUs, and nothing is measured on a
  board, so the bounds of a real-time analysis on several CPUs still wait for
  one (docs/smp.md). The
  public AWS image runs on the 2 CPUs of a t4g.small.
- Time budgets of the RAM file, pipe and terminal services: each takes at most C of each
  T (5 ms) from the levels 33 and above (the network service and real-time work) and, once
  its budget is spent, works at level 32, above every POSIX process. For the levels at or
  below 32 these three are services without a budget, and the share of 20 % of CPU 0 for the
  levels below the budgets is not promised in the series 0.11. A service that works at level 1 once its
  budget is spent, with its own work in a thread of its own, needs kernel support and is planned for a later release.
- The only board is a Raspberry Pi 5, experimental (`docs/pi5-boot.md`); no measurement of it is published.
  Its Ethernet driver starts a receiver again that stopped without an error
  (#1236, `docs/pi5-boot.md`).
- The network sends no IP fragments: a UDP datagram of more than 1,472 bytes
  is `EMSGSIZE` (#1235).
- `/data` holds files and directories: `symlink` and `mkfifo` are refused
  with `EPERM` (#1143), and hard links are refused too (#1174).
- Near its quota, a touch of a page on one CPU while `mem_commit` runs over it
  on another can end in SIGBUS (#1159).
- `nginx-fast`: at 200,000 requests a second with a 4.4 KB page on a
  c6g.xlarge (26 December 2026; about 7.5 Gbit/s, above the network baseline
  of 1.25 Gbit/s), up to 97 answers in a million in one boot took longer than
  100 ms, typically 240 to 250 ms where the time was recorded; seen on EC2
  only above the network baseline so far, cause unknown (#1473). HTTP/2 with many streams can
  stop, and as a proxy to 127.0.0.1 it can hang (#790).
- `fork` copies everything the layer maps, with no copy on write (about
  70 us a MiB on HVF, from the note of 3 October 2026, Mac model not
  recorded); mappings made past the
  layer are not in the copy, and a program that `init` starts itself gets
  `ENOSYS`.
- 255 POSIX processes at once: the process service holds 256 records,
  the RAM file service keeps 320 sessions, and the clones of the clock
  service share one session, so no process can use up what another needs of
  the clock for its `fork` (stafeto#1835). The network service holds the
  clones of one user to 192 of the 324 places of a stack instance
  (stafeto#1837); the first `fork` of a process with a socket waits for the
  answer of a thread that asks who it is, at least 1 ms. In the layer service
  one user other than 0 holds 112 of the 192 sessions, so a user can have 112
  processes with files of the layered root open. Two hostile users can fill
  the table down to the 32 places kept for user 0. In the data file service
  one user other than 0 holds 64 of the 128 sessions, and two hostile users
  can fill that table down to the 24 places kept for user 0. Sessions that were cloned
  before they were bound share 32 places, which every program of the 0.11
  series that forks before its first name takes from.
  In the RAM file service a session and the image of a program each take a
  place. A place counts for the real user ID that the process service
  vouched for: a clone counts for its creator until a process binds it, and
  a program under another effective ID counts for its caller. A user other
  than 0 holds 192 places at most and leaves 32 free, which user 0 takes. So
  one such user at its share leaves the `fork` and set-ID starts of user 0,
  and the `fork` of another user, the places they need in this service. A
  user at its share is refused its own starts and `exec` (EAGAIN); an `exec`
  whose image still fit and whose new session does not ends the process with
  status 127.
  What still stops a start of others in this service: several users other
  than 0 can together take every place outside the 32, after which only user
  0 starts programs, and a change of real user ID moves the places of a
  process with no check. The clock service gives a clone no place of its own,
  so no user can use up its table. The pipe and terminal services give the
  same share of their clones: 192 for a user other than 0 and 32 left free for
  user 0. A clone that counts for a user has no bound of a tree of processes. A
  user other than 0 therefore holds 192 processes with a pipe or terminal
  session at most, counted for the user that made them. Programs of the 0.11
  series show no identity with CLONE: all of them together, of every user, hold
  48 clones of each of these services at most, and one user can use up those 48
  and stop the `fork` of the others that run such programs. One user that
  takes both shares leaves 48 places of each service to all the others, less
  those that root and the others hold already, so on a machine with many
  sessions a further user can still find none (stafeto#1835). The network,
  layer, data and UART services have no share for a user yet (stafeto#1837).
- A share of the process service for one user (stafeto#719), by real user ID,
  so a set-ID program counts for its caller. A user other than 0 has 160
  processes at most, zombies and loads among them, and takes none of the last
  48 of the 256 records (EAGAIN). One such user holds 6 of the 16 places of the
  loaders at most, and all of them together leave 4 places free (EAGAIN).
  Together they leave 2 quotas of the caller's record in the pool of memory
  (ENOMEM). The loaders and the pool are checked for `fork`, `posix_spawn` and
  `exec`. When no place of the loaders is free for a start or an `exec`, the
  service says so with AGAIN_PLACE (an older layer reads EAGAIN), and the POSIX
  layer asks again, after pauses of 1 ms that double to 16 ms, for a second of
  the monotonic clock; the caller gets EAGAIN after that. A place comes back
  when its load ends, so an ordinary burst of a shell waits and goes through.
  Every other limit answers EAGAIN at once. `posix_spawn` and `exec` may
  therefore take a second, also in a thread of a real-time priority, and a
  large enough burst still gets EAGAIN. `fork` waits only in a process with one
  thread, since its other threads stand stopped while it runs; with more it asks
  once. The signals of a thread that waits in `fork` or `exec` wait with it, so
  Ctrl-C can be up to a second late there. Each ask counts as a refusal.
  `posix-procs users` shows pipelines of 8 and of 16 commands and 16 commands
  started at once by one shell on 4 CPUs with no command lost. Two and three
  such shells of one user lose commands to EAGAIN when the machine is slow (seen
  in QEMU on a loaded host), so `posix-procs users` prints their result and
  holds them to nothing.
  `posix-procs` shows a `fork` and an `exec` with no place asked
  again for a second, a `fork` beside a second thread asked once while that
  thread keeps running, and forks at 32 children, at 160 records and at a full
  pool refused in under 50 ms; `user-wait-break` shows the wait taken out.
  `posix-procs` shows that each limit reached by users leaves user 0 a
  `fork` and a set-ID start; user 1001 starts a program beside a full share of
  records and beside user 1000 at its share of places, and is refused beside
  three users who hold the 12 places or beside a full pool. `net-ssh` shows that
  with the pool filled by a session of `user` the console's shell, root's, runs
  an external command. Programs that `init` loads skip the checks.
  Pools of a fixed size: the images with the network and the image of EC2 grew
  by two quotas of a command (EC2 has 26), the images of `nginx-fast` from 5 to
  7. The release for the Raspberry Pi 5 keeps 24, since 1 GiB has no memory for
  two more, so users have 22 of them there. The images of the switch keep 10,
  those of the F-Stack probe keep 4 (users have 2), and the dialog of the shell,
  the screen and the games images keep theirs (users have two quotas less). The
  base and full images size the pool at boot, and users have two quotas less
  than it holds. What stays open:
  the reserve helps only processes of user 0 that exist already: root cannot
  log in over SSH, and when users have filled the pool a new login of `user`
  fails, so the owner gets in by a session or a console that is open
  (stafeto#1840, a share of memory for each user);
  idle SSH connections of an account hold memory, and repeated ones keep logins
  out (stafeto#1841);
  a change of real user ID (`setuid`) moves a process with no check, so a user
  may pass 160 processes;
  a load has no time limit, so a user may hold its places for as long as it
  lives;
  the reserve of the pool is measured by the quota of the caller's record, so it
  is small for user 0 whose programs have a larger quota;
  a server that forks as user 0 for a user (an SSH server before it drops its
  user) takes from the reserve;
  and `sysconf(_SC_CHILD_MAX)` answers 160 as the limit does.
- Sessions of the services with a root (pipe, network, entropy and
  package): 320 for clients and 4 more kept for the root
  (`proto_wire::clones::ROOT_PLACES`), in the table of sessions and in the
  table of clones. The root's own session and the clones its
  VERIFY_SESSION makes for a set-ID start take those places when the others
  are all in use, so a user who fills the table cannot stop the start of a
  set-ID program. A tree of processes holds one such place at a time, and
  it goes back to the reserve when that clone ends; another verification of
  the tree is refused when only the kept places are free. In the network,
  entropy and package services one tree of processes has 255 clones at most (64 for the root's own
  verification clones in the package service): the next CLONE of it is refused (`LIMIT_REACHED`, BUSY
  in the package service) while other trees still get theirs. All the logins
  below one program of `init` are one tree. The pipe and terminal services
  therefore hold no clone that counts for a user to a bound of its tree: the
  shares and the 32 places bound them, and the 255 of a tree stands only in
  an image without the process service. Several users together can still
  fill the places outside the 32. The layer
  service holds 192 sessions, 16 for a process, and the last 4 of them are
  for SESSION through its root.
- Pipes: 64 of 4 KiB in the pipe service; one session (a process) has 16
  live pipes (`EMFILE`), and a tree of processes under one program
  `init` started has 48 of them (`ENFILE`), 96 of the 128 blocking reads
  and writes that may wait (`EAGAIN` past them, and past 8 at one end or
  16 in one process) and 255 sessions of the service's 320.
- Random numbers come from the Virtio entropy device alone. After a
  restart of the entropy service the processes that ran before keep their
  generators but not their session: their children get `ENOSYS` from
  `getentropy`, and `arc4random` ends them.
- The RAM file service keeps the files of the root of an image with no data
  volume, and they are gone after a restart; `/data` and the layered root keep
  theirs on the data volume. ext4 is read from an image inside the guest, with
  no block driver.
- Shared C library (in progress): `tools/build-libc-so.py` builds `libc.so`
  (relibc, openlibm and the layer, 2.6 MB with symbols, 2.0 MB in an image,
  about 2,000 relocations) and the probe programs of `tests/posix-so`
  (`cargo xtask libc-so`). The loader runs a dynamic program: it opens
  `/lib/libc.so`, shares its code and read-only data through the table of
  images, relocates it and the program, and fills the auxiliary vector;
  `cargo xtask posix-so` boots the image with `/lib/libc.so` and the probe.
  BusyBox (the programs started from files of the images), bash, nano, htop
  and ncdu are linked dynamically (`tools/build-libc-so.py programs`, ncurses
  stays inside the programs): the shell image is 7.0 MB where it was 9.6 MB.
  `dlopen(NULL)`, `dlsym` of the global scope (the program, then libc.so) and
  `dl_iterate_phdr` work in a dynamic program; `dlopen` of a path says it
  loads no new library. `ash-launcher`, the real-time programs, the probes
  of os-test and Open POSIX and the BusyBox that `init` starts stay static.
