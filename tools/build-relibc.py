#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Build relibc for stafeto (`cargo xtask relibc`): the fork
stafeto/relibc at a pinned commit, with its stafeto platform (--cfg
stafeto on aarch64-unknown-linux-gnu), into target/relibc/sysroot:
include/ (cbindgen's headers, relibc's include/ and openlibm's headers)
and lib/libc.a. The fork carries its dependencies in vendor/, so the build
itself runs with --frozen --offline; the first run fetches the commit, the
pinned nightly toolchain with rust-src and cbindgen. relibc builds with
its own release profile (level 3): a program's size has no bound, its
speed counts (rtbench). A stamp of the commit, the toolchain, the flags,
clang and the cbindgen version makes a second run do nothing."""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


REPOSITORY = "https://github.com/stafeto/relibc.git"
# Follow-ups of F11a: fmemopen ends with its buffer (ENOSPC, EINVAL), memory
# streams close on exec, posix-regex is a path package; tagged pin-af950908.
# F7 services: alarm, setitimer and getitimer (ITIMER_REAL), timer_create and
# its kin with timer_getoverrun, sigqueue, clock, _POSIX_TIMERS and the timer
# limits of sysconf, SI_TIMER, _POSIX_REALTIME_SIGNALS not claimed; tagged
# pin-52ebecff.
# F9 sockets: AF_UNIX and the IPv4 loopback through the layer, accept4,
# sockatmark, service names in getaddrinfo and getnameinfo, reverse lookup
# from /etc/hosts; tagged pin-a5096e2d.
# F8 mappings: mmap of files and shared memory, mprotect, msync, madvise and
# the checks of mlock through the layer; tagged pin-42b71064.
# F10 utilities: getlogin and getlogin_r from utmpx, syslog into
# /var/log/messages, utmpx over /var/run/utmpx, the flush of every stream at
# exit, the default PATH of execvp, mntent, wait3, sysinfo; tagged pin-1187dd96.
# F10 review: fflush(NULL) holds the list of open streams for its walk and
# fclose takes the list after it lets its stream go; tagged pin-95d97c68.
# F10b ready-made utilities: ioctl takes a variable argument list as on Linux
# and reads an int argument from the low 32 bits,
# paths.h has _PATH_DEFPATH and _PATH_STDPATH; tagged pin-6e21bd05.
# F11b: message queues and named semaphores, the XSI queues, semaphore sets and
# segments over the pipe service, nl_types, DES crypt, setkey and encrypt,
# getdate, if_indextoname, dlopen(NULL) with honest errors, _POSIX_MESSAGE_PASSING
# and _POSIX_SEMAPHORES; tagged pin-c0293c50.
# F7 K3: sigaltstack calls the layer, MINSIGSTKSZ 12288 and SIGSTKSZ 32768, the
# long jump leaves the entry record to the layer's mark (platform interface
# 17); tagged pin-65a12bf6.
# F13: sched.h, the priorities of threads and mutexes (inheritance and
# ceilings through the layer), CPU time, getrusage, times, nice; the thread
# block grows to 240 bytes, platform interface 19; tagged pin-9cf64d18.
# Then the checks of F13: the ceiling replaced at the old one, nice EPERM,
# the scheduling attributes of posix_spawn, an own PRIO_INHERIT mutex; tagged
# pin-b5af44ca.
# Terminal size: the standard error is not buffered, so that resize's question
# to the terminal goes out before it reads the answer; tagged pin-4d8d6b17.
# Goal Zh (basic to its ceiling): the functions of complex.h in binary128 with
# the special values of C11 Annex G (double and float round once); NZERO,
# devctl.h and the typed memory declarations; robust mutexes (the end of a
# thread marks the ones it holds); a late request of cancellation acts when
# the thread enables it or sets the asynchronous type; strtod converts a
# decimal constant whole; wordexp prints with printf; aio signals with
# sigqueue; sysconf says 64 descriptors; SIGSTKSZ is 48 KiB; a timed wait
# whose deadline lies past a second ends at the deadline (the difference of
# two times borrowed a second wrongly); clog near the unit circle keeps its
# digits; tagged pin-5ee37a18.
# Goal Z (Open POSIX to 1,720): aio on threads (a queue and a thread a
# descriptor, cancel, suspend, lio_listio with notices), _POSIX_ASYNCHRONOUS_IO
# and _POSIX_FSYNC, {AIO_MAX} 128, {MQ_PRIO_MAX}, mq_close takes off the
# registration, mq_send waits for the notice it fired, mq_notify takes signal
# 0, timers with SIGEV_THREAD kept by the library, sem_timedwait refuses a
# time out of range when it would block; tagged pin-ba1f937e.
# Review of the pin: a thread timer is deleted under its lock, mq_close removes
# only the registration of its own process, lio_listio past the limit is
# EINVAL, _PC_SYNC_IO is -1; tagged pin-71a760df.
# Goal I (Open POSIX to 1,850): _POSIX_REALTIME_SIGNALS, _POSIX_CPUTIME and
# _POSIX_THREAD_CPUTIME claimed, SIGQUEUE_MAX 32, _POSIX_SPORADIC_SERVER -1,
# timers on CPU-time clocks and ITIMER_VIRTUAL and ITIMER_PROF kept by the
# library, conditions on a monotonic clock, gettimeofday, strftime, headers
# (ucontext.h, sys/vfs.h, si_band, SIGPOLL), PTHREAD_KEYS_MAX 1024, the
# limit of pthread_atfork, sem_wait that a handler interrupts, scheduling and
# memory options, the end of fork, guard pages of stacks, join and detach of
# a thread that is gone, one page of guard by default while the table of mappings has room, a collection when a stack finds no memory, named semaphore waits that ask again; tagged pin-8b8e3b42.
# Thread stacks: the guard is a hole below the stack, made with the stack by one
# call of the layer (platform interface 20); tagged pin-403a3c56.
# getrusage and times give the system time (stafeto_cpu_system_ns) apart from
# the user time; tagged pin-cf8e95e9.
# Goal I2 (shell): putenv puts a new variable where the list of environ ends
# (the idiom of clearenv moves the end ahead of the last element), mkstemp,
# mkostemps and mkdtemp end with the errno of a failed try (a missing
# directory gave EEXIST), abort prints no line; tagged pin-1535ddaf.
# getrusage and times read the user and the system time in one call of the layer
# (platform interface 21); tagged pin-920d3cb6.
# Goal #415 (visible CPUs): sysconf gives the CPUs that are up, sched_getaffinity
# and sched_setaffinity go to the layer, sched_getcpu, pthread_setaffinity_np and
# pthread_getaffinity_np, CPU_COUNT counts the whole set; tagged pin-e4248533.
# Goal #430 (image size): localtime, mktime, tzset and TZ read the TZif files of
# /usr/share/zoneinfo and POSIX rules, with no zone database in the program
# (chrono-tz is gone, 1.2 MB of each program); tagged pin-bc88f7aa.
# #432 (ci stability): assert, perror, a panic and printf on stderr write a
# message with one write; tagged pin-5f477a7f.
# Step 5 (layer, #390, #392): SI_TKILL for a signal to one thread, one SI_TIMER
# in signal.h, and the timers on processor time keep a place in the process
# service (SI_TIMER, merged signals, the overrun), platform interface 22;
# tagged pin-5b150246; its comment of SI_TKILL mended (pthread_kill only):
# pin-1cd3d139.
# Step 6, part 1 (relibc and the threads of the layer): exit flushes the
# streams under their locks and before it ends the other threads, fclose marks
# its stream closed, streams over memory keep their content in the process (no
# descriptor, no file), getlogin_r reads utmpx by itself, syslog with no
# journal loses the message unless LOG_CONS, execvp, execlp and posix_spawnp
# run a file that is no program with /bin/sh, fork takes the locks of aio and
# of the timers, stdatomic.h has a branch for Clang, PRIO_INHERIT unlock asks
# for one wake, getnameinfo says EAI_OVERFLOW and getaddrinfo reads
# /etc/services by itself (getservbyname_r), shmctl IPC_SET changes no file;
# tagged pin-00a82696. Review of step 6, part 1: the platform's fork handlers
# take the locks of aio, the timers, the open streams and the memory streams
# after the handlers of the program (and the child frees the locks of its open
# streams), exit leaves a stream with an empty write buffer alone, fdopen of a
# negative number is EBADF, execvp stops its search after the shell, posix_spawnp
# with a slash runs a script, a damaged line of /etc/services is passed over;
# tagged pin-2688672c. A new thread waits for the creator to register it, so
# pthread_create returns in the creator first; tagged pin-c5be8d7c.
# Shared C library (#433): with AT_STAFETO_TLS in the auxiliary vector the TLS
# image comes from the PT_TLS header of libc.so, and the start runs the
# constructor arrays of a dynamically linked program (its preinit array, the
# library's arrays, its init array) while exit runs its DT_FINI_ARRAY
# backwards after the atexit functions; a header the loader named wrongly
# ends the start with 125; without the key the start is as before; tagged
# pin-70c35b46.
# dlsym of a dynamically linked program searches the program and libc.so
# through the layer's stafeto_dlsym (relibc's own linker is never built, so
# the environment of a set-ID program stays unread), dl_iterate_phdr lists
# the program and libc.so, dlopen of a path says it loads no new library;
# platform interface 23, the layer's function declared in the platform
# module so that dlfcn.h stays what POSIX has; tagged pin-ae24b98a.
# Waits by address between processes (stafeto-design#317): a semaphore post
# wakes one waiter, and none when nobody waits, the option
# _POSIX_THREAD_PROCESS_SHARED is claimed, and the owner word of a mutex
# carries the PID, and a semaphore wait that ends with an error passes its
# wake on; tagged pin-db34fecb.
# Name lookups (stafeto-design#537): up to three servers of resolv.conf, two
# rounds of five seconds, a check of every reply, a random transaction number,
# the socket closed on every path, getaddrinfo with EAI_AGAIN, EAI_FAIL and
# EAI_NONAME as POSIX has them, name pointers followed backwards only, a name
# with a label past 63 bytes refused at once; tagged pin-849c2f1b.
# sysconf(_SC_OPEN_MAX) up to 1 024, the table of descriptors of the layer;
# tagged pin-bb7e563d.
# epoll: epoll_create1, epoll_ctl and epoll_pwait go to the layer, SOCK_CLOFORK;
# tagged pin-429cd460.
# F_SETOWN and F_GETOWN, TCP_CORK, POLLRDHUP, writev of a stream socket asks
# the layer's stafeto_writev_socket first (one send for all the parts); tagged
# pin-0ea4997a.
# setgroups goes to the layer, which has the process service keep the list
# (nginx's workers drop root's groups by initgroups); tagged pin-e0e895e4.
# crypt (stafeto-design#631): errno on every failure, the SHA setting read as
# bytes (a salt with a non-ASCII character is refused), rounds above
# 9,999,999 refused, a setting that starts with $ and is not ASCII refused;
# tagged pin-60b70ca6.
# getspnam and getspnam_r match the whole name
# (stafeto-design#634); tagged pin-bbcd2dcc.
# The stack canary from AT_RANDOM (a blocking getrandom without it, abort
# without both), mkstemp and its kin, tmpnam, tempnam, the DNS transaction
# number and shmget fail with ENOSYS without entropy and draw nothing from
# the clock; tagged pin-d8004483, merged as 760f2515.
# Salts of crypt from getrandom (ENOSYS without entropy), whole reads of
# getrandom, the spare bytes of AT_RANDOM in the first arc4random, a line on
# a long wait for the first seed, before the abort of a start without entropy
# and before the abort of __stack_chk_fail; tagged pin-1b20cd22; then the fork child clears the spare AT_RANDOM word, tagged pin-2ae5cdf6.
# Layouts before the freeze of series 0.5 (stafeto-design#734): struct
# sched_param has the sporadic server members (48 bytes), pthread_attr_t and
# posix_spawnattr_t hold it whole and keep 16 reserved bytes (96 bytes each);
# SCHED_SPORADIC and the option macros wait for the implementation; tagged
# pin-178e2b98.
# SCHED_SPORADIC (4, stafeto-design#735) for compilation only in 0.5.0: the
# whole sched_param goes to the layer, _POSIX_SPORADIC_SERVER and
# _POSIX_THREAD_SPORADIC_SERVER are -1 (so is sysconf), SS_REPL_MAX is 4 in
# limits.h, pthread_attr_setschedpolicy answers ENOTSUP, platform interface 24;
# tagged pin-94d1e99d.
# An armed interval timer never reads back 0 (getitimer, timer_gettime,
# setitimer's old value): a passed deadline that the helper has not reloaded
# shows the rest of the current interval, a one-shot timer 1 ns; tagged
# pin-41301394.
# C++ runtime (libc++, libc++abi, libunwind): strtod_l, strtof_l and strtold_l,
# syscall(SYS_futex) with FUTEX_WAIT and FUTEX_WAKE (private or shared) over
# the layer's waits by address, ElfW in link.h, __dso_handle for a static
# program; exit runs the destructors of static objects and the thread-local
# objects of the exiting thread (atexit shares the list of __cxa_atexit and
# runs in one order with them; __cxa_finalize holds no lock during a call);
# Review of that: the list of exit functions is a library mutex that fork
# holds (before the allocator), futex checks its arguments before it reads
# the clock, thread exit runs the cleanup handlers before the thread-local
# destructors, setlocale and newlocale resolve "" from LC_ALL, LC_<category>
# and LANG, atexit reports out of memory; tagged pin-dbedefc1.
# Review of Mesa on relibc: secure_getenv answers NULL in the secure mode
# (AT_SECURE), pthread_setaffinity_np and pthread_getaffinity_np answer
# ENOTSUP for a thread other than the caller; tagged pin-658d58c2.
# readv and writev of a file of the data volume ask the layer's
# stafeto_readv_data and stafeto_writev_data first (the whole vector as one
# call, atomic against the other calls on the file; platform interface 25);
# a sum of the part lengths above SSIZE_MAX is EINVAL before any hook; tagged
# pin-8db655d6.
# pathconf and fpathconf answer 1 for _PC_LINK_MAX on the layered root and
# /data (st_dev of the file), and <limits.h> defines no LINK_MAX; tagged
# pin-1a018155.
# EWOULDBLOCK is EAGAIN (11) as on Linux (it was 41, a number the platform
# layer never returns), slot 41 of the message table reads as an unknown error;
# tagged pin-d30e1e51.
# <sys/eventfd.h>: eventfd, eventfd_read and eventfd_write, which call stafeto_eventfd of the
# platform layer; tagged pin-6132c89f.
# flock calls stafeto_flock of the platform layer, which asks the file service for a lock of
# the open file description; tagged pin-66e78e58.
# pthread_create: on stafeto the creator enters the new thread into the table of threads and
# then starts it, and holds the table from the insertion to the end of the start; this pin has
# that change with eventfd and flock; tagged pin-711120fe.
# A SIGEV_THREAD timer runs one notice thread at a time: an expiry that comes while a notice
# lives is counted into the overrun of the next notice, and the count of live notices is
# lowered by a key destructor (a return, pthread_exit, a cancellation); tagged pin-ecaa31c1.
# <sys/timerfd.h>: timerfd_create, timerfd_settime and timerfd_gettime, which call the platform
# layer.
# memfd_create with MFD_* in <sys/mman.h> and the seals of fcntl (F_ADD_SEALS, F_GET_SEALS,
# F_SEAL_*); the chain is tagged pin-2ebb81e3.
# mremap goes to the layer (stafeto_mremap), which resizes and moves the mappings of a memfd;
# tagged pin-2fa62f04.
# <sys/signalfd.h>: signalfd, struct signalfd_siginfo and the flags, which call the platform
# layer; the chain is tagged pin-179b5aa7.
# A thread waits for the table of threads outside its section, so a fork that holds the table
# across its stop counts the waiter as stopped (#979); the wait leaves the table untaken, and the
# lock word is readable for the probes; tagged pin-f9e06ddd.
# A name of four labels (logs.eu-central-1.amazonaws.com) goes to the name server: the dotted
# quad is four fields of one to three digits, where every other label read as 0 (#1015); tagged
# pin-bcf949eb.
# The reverse lookup of a PTR answer whose label runs past the data gives the empty name where it
# panicked on an index (#1020, found by the fuzz targets); tagged pin-9787820d.
# Regular expressions find the leftmost-longest match, take empty alternatives and REG_STARTEND
# (#1088, #1089); getopt reads "x::" and getopt_long finds options after operands (#1090); %e
# prints values below 2.2e-16 (#1091); tagged pin-10660bcf.
# The findings of musl's libc-test (#1023): strstr with an empty needle (#1101); inet_pton
# without leading zeros and inet_ntop of IPv6 (#1102); strftime flags and widths, strptime of
# the composite conversions (#1100); printf flags and exact %e, the limits of wcstol, hexadecimal
# rounding of strtod and strtold by the floatscan of musl (#1104); the scanf family over getc
# and ungetc, open_memstream (#1103); the fnmatch of musl and a shell-like scan of wordexp
# (#1108); strtod leaves errno alone when there is no number, inet_ntop leaves out the first of
# the longest runs of zeros; tagged pin-1bf8e5e6.
# The default stack of a thread is 128 KiB: the layer's stacks are lazy objects
# whose pages take their frames at the first touch (stafeto#1084); tagged
# pin-18b265b1.
# Series 0.10 takes the layouts and constants of musl 1.2.5 for aarch64 (#1073): pthread_attr_t 56
# bytes, posix_spawnattr_t 336, struct sigaction 152, addrinfo with ai_addr first, the opaque
# pthread, semaphore, glob, regex and fpos types and the System V structures with musl's sizes, every
# PTHREAD_*, FD_CLOEXEC 1, LC_*, the langinfo items, FNM_*, REG_* and the limits of musl's headers
# (pathconf and sysconf keep saying what the layer enforces); the chain with the musl layouts on the
# lazy stacks is tagged pin-7fea811b.
# Page writes on pipes and FIFOs: PIPE_BUF and pathconf report 4096 (#1112); tagged pin-7fbf53e8.
# FUTEX_WAIT_BITSET and FUTEX_WAKE_BITSET (#1077); MB_CUR_MAX 1 in the C locale, the single-byte C locale
# and the resumption of mbrtowc (#1105); the names Rust std and the libc crate link (#1078); tagged
# pin-439b3de1. The layouts and values the generated check of musl's headers found different (aiocb,
# utmpx, FP_*, FE_*, FTW_*, nl_item, wctype_t, regoff_t, int_fast16_t, mcontext_t and more, #1074)
# and DNS over TCP for a truncated answer (#1017); tagged pin-669cdffe; sendfile, splice and copy_file_range get
# their prototypes from sys/sendfile.h alone, tagged pin-6d3286db; nl_item, regoff_t, f_type and ut_session after the check, tagged pin-f3833a9f; syslog.h includes bits/valist.h, tagged pin-1a56890b; regex.h includes bits/ssize-t.h, tagged pin-67e26808; the locale of an empty environment is C.UTF-8 and only C and POSIX are single-byte, tagged pin-b0b0708c; constants with musl's types, msghdr and cmsghdr with musl's members, the names of the freeze batch (#1072), __fpclassify in openlibm, wait4 and recvmmsg declared, musl's PRI and SCN strings, __assert_fail order, sys/inotify.h with its structure and constants, getlogin_r with musl's utmpx, setlocale(LC_ALL) naming every category, newlocale with its encoding, SA_RESETHAND, TIOCG*, ELF and MM_NULLMC constants with musl's types, tagged pin-56e2e3c7.
# sysconf says ARG_MAX 131072 and NGROUPS_MAX 32, as limits.h does (#1113); tagged pin-a5325c1c.
# A locale name the program gives and no data has fails (ENOENT, NULL), tagged pin-5824e511.
# pathconf(_PC_PATH_MAX) says 4096, as limits.h does (#1113); tagged pin-400f6c62.
# sysconf(_SC_MINSIGSTKSZ) reads AT_MINSIGSTKSZ (#1115); tagged pin-c05bda04.
# pthread_getattr_np of the main thread gives the stack the loader made (#1204); tagged pin-8d0c1e00.
# Semaphore posts are checked atomically against INT_MAX (#1116); tagged pin-5f9431b7.
# pthread_join acts on a pending cancellation and shm_open does not (#1106); asin, atan and atan2f raise underflow,
# fma and fmaf are one instruction, fmal keeps subnormal results, math.h declares musl's BSD and GNU names (#1107);
# the TLS block of a static program starts at the thread pointer plus its alignment (#1225); tagged pin-30eb6338.
# sys/timex.h with adjtimex and clock_adjtime, adjtime, and timed waits of CLOCK_REALTIME that end no
# earlier than the calendar says (#1000); srand takes its whole seed.
# Two static TLS templates for a dynamic program with its own PT_TLS, the mark
# __stafeto_static_tls_two and the TLS modules of dl_iterate_phdr (#1080); branch loader-tls.
# The two lines merged; tagged pin-c43353cc.
# sem_post on a named semaphore takes no lock (#1217); tagged pin-c11ff7b1.
# No thread in the section of the table of threads waits for a lock of a thread outside one (#1421);
# tagged pin-8a250db1.
# A refused notice thread of a SIGEV_THREAD timer leaves its expiries to the next notice (#1623);
# tagged pin-a779fdc7.
# The helper of such a timer gives a waiting notice when the running one ends and asks again for a
# refused one of a timer that fires once (#1623); tagged pin-fd3de07b.
# A refused notice of a periodic SIGEV_THREAD timer is asked for again after 10 ms (#1651);
# tagged pin-612fc17d.
# The thread timers have one lock, taken in a section, and the time left is read
# after it (#1657, #1650); tagged pin-56826e38.
# The thread that waits for a queue's notice waits for its own registration (#1794);
# tagged pin-608925bb.
# cbrt of openlibm is the correctly rounded one of CORE-MATH: the old one put some neighbours in
# the wrong order (#1656); tagged pin-03405082.
# A thread timer that is taken off loses its interval in the one hold of the lock (#1786, #1666);
# tagged pin-69e55d87.
# An input stream with no buffer (setbuf with NULL) reads its file, a byte pushed back is part of the
# line fgets and getline read, and the end of a file stays (#1704); tagged pin-b2cb668d.
# freopen leaves nothing of the input before, and ungetwc clears the end of a file; tagged pin-fe689b27.
# exit waits for the end of a line a thread is inside of; tagged pin-7d18606f.
# exit waits two seconds at most for a stream with nothing buffered; tagged pin-9e4772f2.
# a thread in exit is not cancelled; tagged pin-07852f8c.
# A set-ID program takes no file its caller names in TZ, NLSPATH, DATEMSK or TMPDIR (#1807); tagged pin-cbc5487a.
# gmtime converts with UTC whatever TZ names (#1811); tagged pin-6719da5b.
# wait4 fills the processor times and works from several threads, locales by category, hashes the
# library cannot check are refused, dladdr, and DNS replies for the name asked only (#1166, #792,
# #816, #813, #409); tagged pin-72a984fb.
# glob() looks through the directories above a pattern where the right to search them is enough,
# tells errfunc of every failed lookup and leaves a glob_t safe to free (#1870); tagged
# pin-330cf927.
# aio: a request whose end is published is no longer one that runs, and cancelled requests end
# in the step that takes them out of the queue (#1881); tagged pin-d3ee227a.
# close and dup2 retire the aio queue of the number, a refused notice holds no request back and
# carries SI_ASYNCIO (#1882, #1883), and a stored $7$ or $8$ hash takes its password (#1843);
# tagged pin-1ffa89f2.
# glob: a trailing slash, the root, a leading or escaped period and a pattern with no match as
# POSIX has them, and a deep pattern or tree takes no stack (#1876); tagged pin-913b2370.
# <byteswap.h> and the __BYTE_ORDER names of <endian.h>; the allocator's lock is held in a
# critical section, so a siglongjmp leaves it free (#1951); tagged pin-d7d5e01b.
COMMIT = "d7d5e01bf4d63b6bffbea76f0f39eb716f7bbd88"
TOOLCHAIN = "nightly-2026-05-24"
CBINDGEN = "0.29.4"
TARGET = "aarch64-unknown-linux-gnu"
# Cortex-A53 erratum 835769 (the PinePhone's A64): the Rust and the C of
# relibc both get the fix; xtask's disasm check fails a program without it.
# Keep the compiler's unwind tables by disabling machine outlining.
RUSTFLAGS = ("--cfg stafeto -C relocation-model=static -Z tls-model=local-exec"
             " -C target-feature=+fix-cortex-a53-835769"
             " -C llvm-args=--enable-machine-outliner=never")
CFLAGS = "--target=aarch64-linux-gnu -mfix-cortex-a53-835769"
BUILD_STD = "core,alloc,compiler_builtins"
# OpenLibm supplies the C math exports, including binary128 long double.
FEATURES = ""
MATH_BUILD = "openlibm-0.8.0-linux-aarch64-strict-v2"
# The headers whose name keeps an underscore (the others turn it into a slash).
HEADER_NAMES = {"nl_types": "nl_types.h"}
HEADER_POLICY = "limits-no-link-max-v1"
ROOT = Path(__file__).resolve().parents[1]
# Headers of the functions libc.so adds to relibc's (<stafeto/display.h>).
OWN_HEADERS = ROOT / "lib" / "posix-crt" / "include"
WORK = ROOT / "target" / "relibc"
SOURCE = WORK / "source"
# A local clone of the fork for work on the fork before its pin moves
# (STAFETO_RELIBC_LOCAL=<path>): the build takes the clone's HEAD, which must
# be committed, and fetches nothing. The release and ci builds never have it:
# the script ends when CI, GITHUB_ACTIONS or STAFETO_RELEASE is set.
LOCAL = os.environ.get("STAFETO_RELIBC_LOCAL")
if LOCAL:
    if any(os.environ.get(name) for name in ("CI", "GITHUB_ACTIONS", "STAFETO_RELEASE")):
        sys.exit("build-relibc: STAFETO_RELIBC_LOCAL is for local work and is refused in ci and releases")
    SOURCE = Path(LOCAL).resolve()
    # The deliberate breaks of the probes that live in relibc are its cargo
    # features (STAFETO_RELIBC_FEATURES=break-tls-gap); only a local clone has them.
    FEATURES = os.environ.get("STAFETO_RELIBC_FEATURES", FEATURES)
BUILD = WORK / "build"
SYSROOT = WORK / "sysroot"
STAMP = WORK / "stamp"
TOOLS = ROOT / "target" / "tools"
CARGO_HOME = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))


def run(*args, cwd=None, env=None, stdout=None) -> subprocess.CompletedProcess:
    return subprocess.run([str(a) for a in args], cwd=cwd, env=env, check=True,
                          stdout=stdout, text=True)


def output(*args, cwd=None, env=None) -> str:
    return run(*args, cwd=cwd, env=env, stdout=subprocess.PIPE).stdout.strip()


def clean_env() -> dict:
    """The environment without what the cargo that runs xtask set: the
    workspace's toolchain and flags must not reach relibc's build. `CARGO_PROFILE_*` goes too:
    the stamp does not see it, so relibc comes from the profile of its source tree alone."""
    env = dict(os.environ)
    for name in list(env):
        if name in ("RUSTUP_TOOLCHAIN", "RUSTC", "RUSTC_WRAPPER", "RUSTDOC", "RUSTFLAGS",
                    "RUSTDOCFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_TARGET_DIR",
                    "CARGO_MAKEFLAGS", "CARGO_BUILD_TARGET") or name.startswith(("CARGO_PKG_", "CARGO_PROFILE_")):
            del env[name]
    return env


def llvm(name: str) -> Path:
    brew = Path("/opt/homebrew/opt/llvm/bin") / name
    if brew.exists():
        return brew
    found = shutil.which(name)
    if found is None:
        raise SystemExit(f"missing {name}; install LLVM")
    return Path(found).absolute()


def fetch(env: dict) -> None:
    """The fork at COMMIT in SOURCE, fetched alone (no history). With
    STAFETO_RELIBC_LOCAL the clone is used as it is: committed, no change
    of the tracked files."""
    if LOCAL:
        changed = output("git", "status", "--porcelain", "--untracked-files=no", cwd=SOURCE, env=env)
        if changed:
            raise SystemExit(f"{SOURCE} has local changes:\n{changed}")
        print(f"build-relibc: LOCAL clone {SOURCE} at {local_head(env)}", file=sys.stderr)
        return
    if not (SOURCE / ".git").exists():
        SOURCE.mkdir(parents=True, exist_ok=True)
        run("git", "init", "-q", cwd=SOURCE, env=env)
        run("git", "remote", "add", "origin", REPOSITORY, cwd=SOURCE, env=env)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=SOURCE, env=env, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.strip()
    if head != COMMIT:
        run("git", "fetch", "-q", "--depth", "1", "origin", COMMIT, cwd=SOURCE, env=env)
        run("git", "checkout", "-q", "--detach", "--force", COMMIT, cwd=SOURCE, env=env)
    head = output("git", "rev-parse", "HEAD", cwd=SOURCE, env=env)
    if head != COMMIT:
        raise SystemExit(f"relibc resolved to {head}, expected {COMMIT}")
    changed = output("git", "status", "--porcelain", "--untracked-files=no", cwd=SOURCE, env=env)
    if changed:
        raise SystemExit(f"{SOURCE} has local changes:\n{changed}")


def local_head(env: dict) -> str:
    return output("git", "rev-parse", "HEAD", cwd=SOURCE, env=env)


def toolchain(env: dict, offline: bool = False) -> None:
    """The pinned nightly with rust-src, which -Z build-std compiles."""
    try:
        sysroot = output("rustup", "run", TOOLCHAIN, "rustc", "--print", "sysroot", env=env)
    except subprocess.CalledProcessError:
        sysroot = ""
    if not sysroot or not (Path(sysroot) / "lib/rustlib/src/rust/library/Cargo.lock").exists():
        if offline:
            raise SystemExit(f"build-relibc: offline build needs {TOOLCHAIN} with rust-src")
        run("rustup", "toolchain", "install", TOOLCHAIN, "--profile", "minimal",
            "--component", "rust-src", env=env)


def cbindgen(env: dict, offline: bool = False) -> Path:
    """cbindgen of the pinned version under target/tools."""
    binary = TOOLS / "bin" / "cbindgen"
    if binary.exists() and output(binary, "--version", env=env) == f"cbindgen {CBINDGEN}":
        return binary
    if offline:
        raise SystemExit(f"build-relibc: offline build needs cbindgen {CBINDGEN} at {binary}")
    run("cargo", "install", "--locked", "--quiet", "--version", CBINDGEN, "--root", TOOLS,
        "--force", "cbindgen", cwd=ROOT, env=env)
    return binary


def remap(env: dict) -> tuple[str, str]:
    """RUSTFLAGS and CFLAGS with the build's directories (the source, the
    toolchain's library sources, CARGO_HOME, the build directory) mapped
    to fixed names: libc.a then holds no path of this machine."""
    sysroot = output("rustup", "run", TOOLCHAIN, "rustc", "--print", "sysroot", env=env)
    pairs = [(BUILD, "/build"), (SOURCE, "/relibc"), (Path(sysroot), "/rust"),
             (CARGO_HOME, "/cargo")]
    rust = " ".join(f"--remap-path-prefix={path}={name}" for path, name in pairs)
    c = " ".join(f"-ffile-prefix-map={path}={name}" for path, name in pairs)
    return f"{RUSTFLAGS} {rust}", f"{CFLAGS} {c}"


def own_headers_digest() -> str:
    """The digest of the headers that stafeto adds: a change of one builds
    the sysroot again."""
    digest = hashlib.sha256()
    for header in sorted(OWN_HEADERS.rglob("*.h")):
        digest.update(header.relative_to(OWN_HEADERS).as_posix().encode())
        digest.update(header.read_bytes())
    return digest.hexdigest()[:16]


def config(env: dict) -> str:
    """What the stamp holds: a change of any of it builds relibc again."""
    rustflags, cflags = remap(env)
    clang = output(llvm("clang"), "--version", env=env).splitlines()[0]
    source = f"local:{local_head(env)}" if LOCAL else COMMIT
    return (f"{source} {TOOLCHAIN} {TARGET} {rustflags} {cflags} build-std={BUILD_STD}"
            f" features={FEATURES} math={MATH_BUILD} cbindgen {CBINDGEN}"
            f" headers={HEADER_POLICY} own={own_headers_digest()} {clang}\n")


def build_env(env: dict) -> dict:
    rustflags, cflags = remap(env)
    env = dict(env)
    env.update({
        "CARGO_TARGET_DIR": str(BUILD),
        "RUSTFLAGS": rustflags,
        "CC_aarch64_unknown_linux_gnu": str(llvm("clang")),
        "AR_aarch64_unknown_linux_gnu": str(llvm("llvm-ar")),
        "CFLAGS_aarch64_unknown_linux_gnu": cflags,
    })
    return env


def build_crate(env: dict, features: str, library: Path) -> None:
    """relibc's crate as `library`, its symbols ready to link."""
    feature_args = ["--features", features] if features else []
    run("cargo", f"+{TOOLCHAIN}", "rustc", "--frozen", "--offline", "--release", "--target",
        TARGET, f"-Zbuild-std={BUILD_STD}", *feature_args, "--lib", "--", "--emit",
        f"link={library}",
        cwd=SOURCE, env=env)
    # relibc's Rust symbols get its prefix and its copies of core's math
    # go, so that it links with the Rust of a stafeto program (relibc's
    # Makefile does the same).
    env = dict(env, NM=str(llvm("llvm-nm")), OBJCOPY=str(llvm("llvm-objcopy")))
    run("bash", SOURCE / "renamesyms.sh", library, BUILD / TARGET / "release" / "deps",
        cwd=SOURCE, env=env)
    run("bash", SOURCE / "stripcore.sh", library, cwd=SOURCE, env=env)


def merge(env: dict, merged: Path, library: Path, math_library: Path) -> None:
    """Match relibc's archive merge after processing only the Rust symbols."""
    mri = f"create {merged}\naddlib {library}\naddlib {math_library}\nsave\nend\n"
    subprocess.run([str(llvm("llvm-ar")), "-M"], input=mri, text=True,
                   env=env, check=True)


def build(env: dict) -> None:
    cflags = remap(env)[1]
    env = build_env(env)
    library = WORK / "librelibc.a"
    build_crate(env, FEATURES, library)
    math = BUILD / "openlibm"
    shutil.rmtree(math, ignore_errors=True)
    shutil.copytree(SOURCE / "openlibm", math)
    # The host is Darwin; the target uses the Linux AArch64 binary128 ABI.
    run("make", "-j4", "libopenlibm.a", "OS=Linux", "ARCH=aarch64", "USECLANG=1",
        "USEGCC=0", f"CC={llvm('clang')}", f"AR={llvm('llvm-ar')}",
        f"CFLAGS={cflags} -ffp-model=strict -ffunction-sections -fdata-sections -fstack-protector-strong"
        f" -I{SYSROOT / 'include'}", cwd=math, env=env)
    destination = SYSROOT / "lib"
    destination.mkdir(parents=True, exist_ok=True)
    math_library = math / "libopenlibm.a"
    shutil.copyfile(math_library, destination / "libm.a")
    merge(env, destination / "libc.a", library, math_library)
    notices = SYSROOT / "share" / "licenses" / "openlibm"
    notices.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(SOURCE / "openlibm" / "LICENSE.md", notices / "LICENSE.md")


def headers(env: dict, generator: Path) -> None:
    """The headers as relibc's Makefile writes them without USE_RUST_LIBM,
    and the headers of stafeto's own functions of libc.so."""
    include = SYSROOT / "include"
    shutil.rmtree(include, ignore_errors=True)
    shutil.copytree(SOURCE / "include", include)
    shutil.copytree(OWN_HEADERS, include, dirs_exist_ok=True)
    for directory in (SOURCE / "openlibm" / "include", SOURCE / "openlibm" / "src"):
        for header in directory.glob("*.h"):
            shutil.copyfile(header, include / header.name)
    defaults = (SOURCE / "cbindgen.globdefs.toml").read_text()
    for directory in sorted((SOURCE / "src" / "header").iterdir()):
        config = directory / "cbindgen.toml"
        if directory.name.startswith("_") or directory.name == "math" or not config.exists():
            continue
        # sys_stat is sys/stat.h; nl_types.h keeps its underscore.
        out = include / (HEADER_NAMES.get(directory.name)
                         or directory.name.replace("_", "/") + ".h")
        out.parent.mkdir(parents=True, exist_ok=True)
        config_text = config.read_text()
        subprocess.run([str(generator), "--quiet", str(directory / "mod.rs"),
                        "--config=/dev/stdin", "--output", str(out)],
                       input=config_text + defaults, cwd=SOURCE, env=env, check=True,
                       text=True)


# The features of the variant of libc.a that the probes link (WORK/probe): the
# hooks of the probes, which no shipped library exports.
PROBE_FEATURES = "probe-sem-locked,probe-timer-hold"


def probe_library() -> None:
    """relibc's crate built a second time with PROBE_FEATURES, after main(),
    whose dependencies and openlibm it reuses. STAFETO_RELIBC_PROBE_BREAK
    adds a deliberate break of a local clone to this variant alone."""
    env = clean_env()
    toolchain(env, False)
    features = PROBE_FEATURES
    broken = LOCAL and os.environ.get("STAFETO_RELIBC_PROBE_BREAK")
    if broken:
        features += f",{broken}"
    work = WORK / "probe"
    stamp = work / "stamp"
    wanted = f"{features} {config(env)}"
    if (work / "libc.a").exists() and stamp.exists() and stamp.read_text() == wanted:
        return
    work.mkdir(parents=True, exist_ok=True)
    stamp.unlink(missing_ok=True)
    env = build_env(env)
    library = work / "librelibc.a"
    build_crate(env, features, library)
    merge(env, work / "libc.a", library, BUILD / "openlibm" / "libopenlibm.a")
    stamp.write_text(wanted)
    print(f"relibc probe variant ready: {work}")


def from_archive(archive: Path) -> None:
    """Use the full commit in git archive's global PAX header before extracting."""
    global WORK, SOURCE, BUILD, SYSROOT, STAMP
    if LOCAL or any(os.environ.get(k) for k in ("CI", "GITHUB_ACTIONS", "STAFETO_RELEASE")):
        raise SystemExit("build-relibc: --source-archive conflicts with a local clone, CI or release build")
    prefix = f"relibc-pin-{COMMIT[:8]}"
    with tempfile.TemporaryDirectory() as scratch:
        try:
            with tarfile.open(archive, "r:") as tar:
                pin = tar.pax_headers.get("comment")
                if pin != COMMIT:
                    raise SystemExit(f"build-relibc: archive commit {pin or 'missing'}, expected {COMMIT}")
                tar.extractall(Path(scratch) / "source", filter="data")
        except (OSError, tarfile.TarError) as error:
            raise SystemExit(f"build-relibc: cannot unpack {archive}: {error}") from error
        SOURCE = Path(scratch) / "source" / prefix
        if not (SOURCE / "Cargo.toml").is_file():
            raise SystemExit(f"build-relibc: missing {prefix}/Cargo.toml in {archive}")
        WORK = ROOT / "target" / "relibc-offline"
        BUILD = Path(scratch) / "build"
        SYSROOT = WORK / "sysroot"
        STAMP = WORK / "stamp"
        main(offline=True)


def main(offline: bool = False) -> None:
    library = SYSROOT / "lib" / "libc.a"
    env = clean_env()
    if offline:
        env["CARGO_NET_OFFLINE"] = "true"
        env["RUSTUP_AUTO_INSTALL"] = "0"
    toolchain(env, offline)
    wanted = config(env)
    if library.exists() and STAMP.exists() and STAMP.read_text() == wanted:
        print(f"relibc ready: {SYSROOT}")
        return
    WORK.mkdir(parents=True, exist_ok=True)
    STAMP.unlink(missing_ok=True)
    if not offline:
        fetch(env)
    generator = cbindgen(env, offline)
    headers(env, generator)
    build(env)
    STAMP.write_text(wanted)
    print(f"relibc ready: {SYSROOT}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-archive", type=Path, help="offline build from the release's relibc tar")
    args = parser.parse_args()
    try:
        if args.source_archive:
            from_archive(args.source_archive)
        else:
            main()
            probe_library()
    except subprocess.CalledProcessError as error:
        sys.exit(f"build-relibc: {error}")
