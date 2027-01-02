// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The flood of the probe `user-flood` (`cargo xtask user-flood`, stafeto#1825): a program of an
//! ordinary user (its record in init's table is not root, which it checks) whose threads on CPUs 1
//! to 3 load the services of CPU 0 with no pause. Each phase has one way to do it: cheap requests
//! to one service; requests that carry the last right to a new memory object of 4 MiB, which the
//! service closes and the kernel then cleans up; such objects made and closed with no service;
//! spawns of a file that fails to load; notifications to the process service; requests to six
//! services at once; requests a signal interrupts. The control is threads that spin. Each phase
//! runs between two times of the counter fixed before its threads start, and the line of the
//! phase names them, so that the victim of the probe (tests/svc, role `V`) and the probe can set
//! their figures beside it. Two threads are the honest clients, one on CPU 0 and one on CPU 1: a
//! request every 10 ms each. They are made after the affinity is set, since a thread that runs
//! stays on its CPU under sched_setaffinity (stafeto#670).
//!
//! With the argument `fail` the program runs the phase of the failing spawns alone, at a time of
//! its own before the others: a child of a spawn has the quota of its parent's record, and the
//! record of the other phases, with its memory objects, is larger than the process service gives.
//!
//! With the argument `timer` the program is another one, run as root: SCHED_FIFO threads with a
//! timer_create of 10 ms and a signal of its own, on each of CPU 0 and CPU 1 its record allows,
//! which say five times a second how late their latest expiry came. In the image of the timer
//! boot the record allows CPU 1 alone, so the main thread, which takes the signals of the process,
//! is off CPU 0 too (stafeto#1845), and a thread at SCHED_FIFO 21 beside them is a witness: it
//! sleeps 1 ms with clock_nanosleep, which goes to the kernel with no service, so it is late only
//! when the machine is. Each expiry over 12 ms late and each sleep over 2 ms late has a line of
//! its own.
//!
//! With the arguments `abort` and `abort-flood` two programs end an exec of the first while the
//! second holds the processor (`abort`).

#![no_std]
#![no_main]

mod abort;

use core::ffi::{CStr, c_char, c_int, c_void};
use core::mem::ManuallyDrop;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use rt::handle::Channel;
use rt::{Handle, println, sys, time};

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

#[repr(C)]
struct Timespec {
    sec: i64,
    nsec: i64,
}

#[repr(C)]
struct Itimerspec {
    interval: Timespec,
    value: Timespec,
}

/// musl's struct sigevent of 64 bytes, for a signal to the process.
#[repr(C)]
struct SigEvent {
    value: u64,
    signal: c_int,
    notify: c_int,
    rest: [u64; 6],
}

#[repr(C)]
struct SchedParam {
    priority: c_int,
}

/// musl's sigset_t of 128 bytes.
type SigSet = [u64; 16];

/// musl's struct sigaction on AArch64.
#[repr(C)]
struct SigAction {
    handler: extern "C" fn(c_int),
    mask: SigSet,
    flags: c_int,
    restorer: usize,
}

const SIGUSR1: c_int = 10;
const SIGUSR2: c_int = 12;
const SIGALRM: c_int = 14;
const SIGEV_SIGNAL: c_int = 0;
const SIG_BLOCK: c_int = 0;
const CLOCK_MONOTONIC: c_int = 1;
const SCHED_FIFO: c_int = 1;
const TIMER_ABSTIME: c_int = 1;
/// A signal of a timer this late has a line of its own.
const LATE_NS: u64 = 12 * MS;
/// The sleep of a witness, and the lateness from which it has a line.
const WITNESS_NS: u64 = MS;
const WITNESS_LATE_NS: u64 = 2 * MS;
const O_WRONLY_CREAT_TRUNC: c_int = 0o1101;

unsafe extern "C" {
    fn getuid() -> u32;
    fn pthread_create(
        thread: *mut *mut c_void,
        attr: *const c_void,
        entry: extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
    fn pthread_join(thread: *mut c_void, value: *mut *mut c_void) -> c_int;
    fn pthread_attr_init(attr: *mut c_void) -> c_int;
    fn pthread_attr_setstacksize(attr: *mut c_void, size: usize) -> c_int;
    fn pthread_kill(thread: *mut c_void, signal: c_int) -> c_int;
    fn pthread_sigmask(how: c_int, set: *const SigSet, old: *mut SigSet) -> c_int;
    fn sigaction(signal: c_int, action: *const SigAction, old: *mut SigAction) -> c_int;
    fn sigwait(set: *const SigSet, signal: *mut c_int) -> c_int;
    fn sched_setscheduler(pid: c_int, policy: c_int, param: *const SchedParam) -> c_int;
    fn timer_create(clock: c_int, event: *const c_void, timer: *mut *mut c_void) -> c_int;
    fn timer_settime(
        timer: *mut c_void,
        flags: c_int,
        new: *const Itimerspec,
        old: *mut Itimerspec,
    ) -> c_int;
    fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    fn read(fd: c_int, buffer: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buffer: *const c_void, count: usize) -> isize;
    fn close(fd: c_int) -> c_int;
    fn chmod(path: *const c_char, mode: u32) -> c_int;
    fn posix_spawn(
        pid: *mut c_int,
        path: *const c_char,
        actions: *const c_void,
        attr: *const c_void,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn usleep(useconds: u32) -> c_int;
    fn clock_nanosleep(
        clock: c_int,
        flags: c_int,
        request: *const Timespec,
        remain: *mut Timespec,
    ) -> c_int;
    fn pthread_self() -> usize;
    fn pthread_setschedparam(thread: usize, policy: c_int, param: *const SchedParam) -> c_int;
}

const MS: u64 = 1_000_000;
/// The CPUs past CPU 0 of a machine of four CPUs.
const OTHERS: usize = 3;
/// The services of the phase `all`.
const ALL: [Target; 6] = [
    Target::Posix,
    Target::Clock,
    Target::Entropy,
    Target::Ramfs,
    Target::Pipe,
    Target::Tty,
];
const THREADS: usize = 4 * ALL.len();
/// From the line of a phase to its start: the time its threads have to be made.
const LEAD_NS: u64 = 1000 * MS;
/// The size of a memory object of the phases `close` and `make`.
const OBJECT: u64 = 4 << 20;
/// The start of the phase of the failing spawns, on the counter from the start of the machine,
/// and the earliest start of the other phases, past its end.
const FAIL_AT_NS: u64 = 8000 * MS;
const OTHERS_AT_NS: u64 = 17_000 * MS;
/// The CPUs of the honest clients and of the timers.
const WATCHED: usize = 2;
/// An honest client's samples of a phase at most.
const SAMPLES: usize = 2048;
const FAILS: &CStr = c"/tmp/load-fail";

/// A service a phase sends to.
#[derive(Clone, Copy)]
enum Target {
    Posix,
    Clock,
    Entropy,
    Ramfs,
    Pipe,
    Tty,
}

#[derive(Clone, Copy)]
enum Kind {
    Spin,
    Ask(Target),
    /// A request with the last right to a new memory object.
    Close(Target),
    /// The same objects made and closed by the thread.
    Make,
    LoadFail,
    Notify,
    /// Thread `n` sends to the service `n % 6`.
    All,
    /// Queries to the process service, with a thread on each CPU that signals the senders.
    Interrupt,
}

/// A phase: its name, its way, the threads on each CPU (of each service for `all`) and its length
/// in seconds.
struct Phase {
    name: &'static str,
    kind: Kind,
    threads: usize,
    seconds: u64,
}

const fn phase(name: &'static str, kind: Kind, each: usize) -> Phase {
    Phase {
        name,
        kind,
        threads: each * OTHERS,
        seconds: 2,
    }
}

/// The phases of a boot with a deliberate break (`cargo xtask user-flood breaks`): those the
/// breaks are judged by.
const SHORT: [&str; 8] = [
    "quiet",
    "posix-4",
    "clock-4",
    "entropy-4",
    "spin-e",
    "close-ramfs-4",
    "spin-f",
    "notify-4",
];

/// A control: four spinning threads a CPU for a second, before and after a group of floods.
const fn spin(name: &'static str) -> Phase {
    Phase {
        name,
        kind: Kind::Spin,
        threads: 4 * OTHERS,
        seconds: 1,
    }
}

/// The phases in the order of their times: the failing spawns and their controls come first, in
/// the program with the argument `fail`.
const PHASES: [Phase; 34] = [
    spin("spin-fail-a"),
    phase("load-fail-4", Kind::LoadFail, 4),
    spin("spin-fail-b"),
    phase("quiet", Kind::Spin, 0),
    spin("spin-a"),
    phase("posix-1", Kind::Ask(Target::Posix), 1),
    phase("clock-1", Kind::Ask(Target::Clock), 1),
    phase("entropy-1", Kind::Ask(Target::Entropy), 1),
    spin("spin-b"),
    phase("posix-4", Kind::Ask(Target::Posix), 4),
    phase("clock-4", Kind::Ask(Target::Clock), 4),
    phase("entropy-4", Kind::Ask(Target::Entropy), 4),
    spin("spin-c"),
    phase("ramfs-4", Kind::Ask(Target::Ramfs), 4),
    phase("pipe-4", Kind::Ask(Target::Pipe), 4),
    phase("tty-4", Kind::Ask(Target::Tty), 4),
    spin("spin-d"),
    phase("make-4", Kind::Make, 4),
    phase("close-clock-1", Kind::Close(Target::Clock), 1),
    phase("close-clock-4", Kind::Close(Target::Clock), 4),
    spin("spin-e"),
    phase("close-posix-4", Kind::Close(Target::Posix), 4),
    phase("close-entropy-4", Kind::Close(Target::Entropy), 4),
    phase("close-ramfs-4", Kind::Close(Target::Ramfs), 4),
    spin("spin-f"),
    phase("close-pipe-4", Kind::Close(Target::Pipe), 4),
    phase("close-tty-4", Kind::Close(Target::Tty), 4),
    phase("notify-4", Kind::Notify, 4),
    spin("spin-g"),
    Phase {
        name: "all-4",
        kind: Kind::All,
        threads: THREADS,
        seconds: 2,
    },
    phase("interrupt-4", Kind::Interrupt, 4),
    spin("spin-h"),
    Phase {
        name: "posix-20s",
        kind: Kind::Ask(Target::Posix),
        threads: 4,
        seconds: 20,
    },
    spin("spin-i"),
];

static FROM: AtomicU64 = AtomicU64::new(0);
static TO: AtomicU64 = AtomicU64::new(0);
/// The requests of the phase that got a reply (objects made, spawns refused, notices sent).
static ANSWERED: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicU64 = AtomicU64::new(0);
static SENDERS: [AtomicUsize; THREADS] = [const { AtomicUsize::new(0) }; THREADS];
/// What each honest client measured in the phase: its samples, their median and longest in us.
static HONEST: [[AtomicU64; 3]; WATCHED] = [const { [const { AtomicU64::new(0) }; 3] }; WATCHED];
/// The sessions with ramfs, pipe and tty, connected once by the main thread.
static SESSIONS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

/// The session with `target`, borrowed.
fn session(target: Target) -> Option<ManuallyDrop<Handle<Channel>>> {
    let raw = match target {
        Target::Posix => posix_abi::process::client().session().raw(),
        Target::Clock => posix_abi::clock::session()?.raw(),
        Target::Entropy => posix_abi::random::session()?,
        Target::Ramfs | Target::Pipe | Target::Tty => {
            let at = target as usize - Target::Ramfs as usize;
            match SESSIONS[at].load(Relaxed) {
                0 => return None,
                raw => rt::abi::Handle(raw),
            }
        }
    };
    Some(Handle::borrowed(raw))
}

/// The bytes of a cheap request to `target`: for ramfs, pipe and tty a header of no method, which
/// each refuses.
fn request(target: Target) -> [u8; 8] {
    match target {
        Target::Posix => proto_process::Method::Query.header().bytes(),
        Target::Clock => proto_clock::Method::Get.header().bytes(),
        Target::Entropy => proto_entropy::Method::FillCancel.header().bytes(),
        _ => [0xff; 8],
    }
}

/// One cheap request to `target`; whether a reply came.
fn ask(target: Target) -> bool {
    match target {
        Target::Posix => posix_abi::process::client().query().is_ok(),
        _ => session(target).is_some_and(|s| sys::send(&s, &request(target)).is_ok()),
    }
}

/// A request to `target` with the last right to a new memory object.
fn ask_with_object(target: Target) -> bool {
    let (Some(s), Ok(object)) = (session(target), sys::mem_create(OBJECT)) else {
        return false;
    };
    let bytes = request(target);
    sys::send_handles(&s, &bytes, [object.erase()]).is_ok()
}

/// A spawn of the file that fails to load: the errno of posix_spawn, the status of the child
/// negated, or 0 for a child that ran to a good end.
fn spawn_failing() -> c_int {
    let argv = [FAILS.as_ptr(), core::ptr::null()];
    let envp = [core::ptr::null()];
    let mut pid = 0;
    // SAFETY: the arrays end with NULL and live through the call.
    let error = unsafe {
        posix_spawn(
            &mut pid,
            FAILS.as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            argv.as_ptr(),
            envp.as_ptr(),
        )
    };
    if error != 0 {
        return error;
    }
    let mut status = 0;
    // SAFETY: the status is written by the call.
    unsafe { waitpid(pid, &mut status, 0) };
    -status
}

extern "C" fn ignored(_: c_int) {}

extern "C" fn sender(arg: *mut c_void) -> *mut c_void {
    let (i, n) = (arg as usize >> 8, arg as usize & 0xff);
    let kind = PHASES[i].kind;
    while now_ns() < FROM.load(Relaxed) {
        core::hint::spin_loop();
    }
    let to = TO.load(Relaxed);
    let identity = posix_abi::process::identity();
    let (mut answered, mut failed) = (0, 0);
    while now_ns() < to {
        let ok = match kind {
            Kind::Spin => {
                core::hint::spin_loop();
                continue;
            }
            Kind::Ask(t) => ask(t),
            Kind::Close(t) => ask_with_object(t),
            Kind::Make => sys::mem_create(OBJECT).is_ok(),
            Kind::LoadFail => spawn_failing() != 0,
            Kind::Notify => identity.is_some_and(|c| sys::notify(c, 1).is_ok()),
            Kind::All => ask(ALL[n % ALL.len()]),
            Kind::Interrupt => ask(Target::Posix),
        };
        answered += u64::from(ok);
        failed += u64::from(!ok);
    }
    ANSWERED.fetch_add(answered, Relaxed);
    FAILED.fetch_add(failed, Relaxed);
    core::ptr::null_mut()
}

/// A thread of the phase `interrupt`: signals the senders in turn.
extern "C" fn interrupter(arg: *mut c_void) -> *mut c_void {
    let count = arg as usize;
    while now_ns() < FROM.load(Relaxed) {
        core::hint::spin_loop();
    }
    let to = TO.load(Relaxed);
    let mut at = 0;
    while now_ns() < to {
        // SAFETY: each sender lives, or has ended and is not joined yet.
        unsafe { pthread_kill(SENDERS[at % count].load(Relaxed) as *mut c_void, SIGUSR1) };
        at += 1;
    }
    core::ptr::null_mut()
}

fn pin(cpu: usize) -> bool {
    posix_abi::cpus::setaffinity(0, &(1u64 << cpu).to_ne_bytes()).is_ok()
}

/// The first 4 KiB of /bin/busybox in an executable file: its headers are whole and its segments
/// end short.
fn write_failing() -> bool {
    let mut head = [0u8; 4096];
    // SAFETY: the names end with NUL, and the buffer holds the bytes asked for.
    unsafe {
        let from = open(c"/bin/busybox".as_ptr(), 0);
        let got = read(from, head.as_mut_ptr().cast(), head.len());
        close(from);
        let to = open(FAILS.as_ptr(), O_WRONLY_CREAT_TRUNC, 0o755);
        let put = write(to, head.as_ptr().cast(), head.len());
        close(to);
        got == head.len() as isize && put == got && chmod(FAILS.as_ptr(), 0o755) == 0
    }
}

/// The signal of the timer of CPU `cpu`.
fn signal_of(cpu: usize) -> c_int {
    [SIGALRM, SIGUSR2][cpu]
}

/// A timer thread of CPU `cpu`, made with its signal blocked: a timer of 10 ms and the lateness
/// of its expiries.
extern "C" fn timed(arg: *mut c_void) -> *mut c_void {
    let cpu = arg as usize;
    let mut set: SigSet = [0; 16];
    set[0] = 1 << (signal_of(cpu) - 1);
    let event = SigEvent {
        value: 0,
        signal: signal_of(cpu),
        notify: SIGEV_SIGNAL,
        rest: [0; 6],
    };
    let ten = || Timespec {
        sec: 0,
        nsec: 10_000_000,
    };
    let times = Itimerspec {
        interval: ten(),
        value: ten(),
    };
    let mut id = core::ptr::null_mut();
    let mut next = now_ns() + 10 * MS;
    // SAFETY: each call takes values that live through it; the timer is set once it is made.
    let ready = unsafe {
        timer_create(CLOCK_MONOTONIC, (&raw const event).cast(), &mut id) == 0
            && timer_settime(id, 0, &times, core::ptr::null_mut()) == 0
    };
    if !ready {
        println!("user-flood: the timer of CPU {cpu} did not start");
        return core::ptr::null_mut();
    }
    println!("user-flood: the timer of CPU {cpu} runs");
    let (mut worst, mut said) = (0, now_ns());
    loop {
        let mut signal = 0;
        // SAFETY: the set lives through the call, which writes the signal.
        if unsafe { sigwait(&set, &mut signal) } != 0 {
            println!("user-flood: sigwait failed");
            return core::ptr::null_mut();
        }
        let now = now_ns();
        let late = now.saturating_sub(next);
        worst = worst.max(late);
        over("timer", now, late, LATE_NS);
        while next <= now {
            next += 10 * MS;
        }
        if now - said >= 200 * MS {
            println!(
                "user-flood: timer {cpu} at {} late {}",
                now / MS,
                worst / 1000
            );
            (worst, said) = (0, now);
        }
    }
}

/// A line of its own for a wake over `bound` late.
fn over(who: &str, now: u64, late: u64, bound: u64) {
    if late > bound {
        println!(
            "user-flood: slow {who} at {} late {}",
            now / MS,
            late / 1000
        );
    }
}

/// The witness of CPU 1: sleeps of 1 ms at SCHED_FIFO 21.
extern "C" fn witness(_: *mut c_void) -> *mut c_void {
    let param = SchedParam { priority: 21 };
    // SAFETY: the value lives through the call, which changes this thread.
    if unsafe { pthread_setschedparam(pthread_self(), SCHED_FIFO, &param) } != 0 {
        println!("user-flood: no witness");
        return core::ptr::null_mut();
    }
    let (mut worst, mut said) = (0, now_ns());
    loop {
        let until = now_ns() + WITNESS_NS;
        let request = Timespec {
            sec: (until / 1_000_000_000) as i64,
            nsec: (until % 1_000_000_000) as i64,
        };
        // SAFETY: the request lives through the call.
        unsafe {
            clock_nanosleep(
                CLOCK_MONOTONIC,
                TIMER_ABSTIME,
                &request,
                core::ptr::null_mut(),
            )
        };
        let now = now_ns();
        let late = now.saturating_sub(until);
        worst = worst.max(late);
        over("witness1", now, late, WITNESS_LATE_NS);
        if now - said >= 200 * MS {
            println!(
                "user-flood: witness 1 at {} late {}",
                now / MS,
                worst / 1000
            );
            (worst, said) = (0, now);
        }
    }
}

/// The program of the role `timer`.
fn timer() -> c_int {
    let mut set: SigSet = [0; 16];
    set[0] = (1 << (SIGALRM - 1)) | (1 << (SIGUSR2 - 1));
    let param = SchedParam { priority: 20 };
    // SAFETY: each call takes values that live through it; the threads made below inherit the
    // policy and the mask.
    let ready = unsafe {
        sched_setscheduler(0, SCHED_FIFO, &param) == 0
            && pthread_sigmask(SIG_BLOCK, &set, core::ptr::null_mut()) == 0
    };
    if !ready {
        println!("user-flood: the timer did not start");
        return 1;
    }
    let mut threads = [core::ptr::null_mut(); WATCHED];
    let mut alone = false;
    for (cpu, thread) in threads.iter_mut().enumerate() {
        // The record of the timer boot allows CPU 1 alone.
        if !pin(cpu) {
            alone = true;
            continue;
        }
        // SAFETY: the entry takes the CPU as its argument.
        if unsafe { pthread_create(thread, core::ptr::null(), timed, cpu as *mut c_void) } != 0 {
            println!("user-flood: no timer thread of CPU {cpu}");
            return 1;
        }
    }
    let mut seen = core::ptr::null_mut();
    // SAFETY: the entry takes no argument.
    if alone
        && unsafe { pthread_create(&mut seen, core::ptr::null(), witness, core::ptr::null_mut()) }
            != 0
    {
        println!("user-flood: no witness");
        return 1;
    }
    for thread in threads {
        if !thread.is_null() {
            // SAFETY: each thread was made above and is joined once.
            unsafe { pthread_join(thread, core::ptr::null_mut()) };
        }
    }
    1
}

/// The honest client of CPU `cpu` in the phase `i`: a request every 10 ms of the phase, its
/// round trip kept.
extern "C" fn honest(arg: *mut c_void) -> *mut c_void {
    let (i, cpu) = (arg as usize >> 8, arg as usize & 0xff);
    let target = match PHASES[i].kind {
        Kind::Ask(t) | Kind::Close(t) => t,
        _ => Target::Posix,
    };
    let (from, to) = (FROM.load(Relaxed), TO.load(Relaxed));
    let mut trips = [0u32; SAMPLES];
    let mut taken = 0;
    while now_ns() < to {
        // SAFETY: a pause of the thread.
        unsafe { usleep(10_000) };
        let before = now_ns();
        if before >= from && before < to && taken < SAMPLES && ask(target) {
            trips[taken] = ((now_ns() - before) / 1000).min(u64::from(u32::MAX)) as u32;
            taken += 1;
        }
    }
    trips[..taken].sort_unstable();
    let [samples, median, max] = &HONEST[cpu];
    samples.store(taken as u64, Relaxed);
    median.store(
        u64::from(if taken == 0 { 0 } else { trips[taken / 2] }),
        Relaxed,
    );
    max.store(
        u64::from(if taken == 0 { 0 } else { trips[taken - 1] }),
        Relaxed,
    );
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
extern "C" fn main(argc: c_int, argv: *const *const c_char, _: *const *const c_char) -> c_int {
    let role = if argc > 1 {
        // SAFETY: argv holds argc strings.
        unsafe { CStr::from_ptr(*argv.add(1)) }
    } else {
        c""
    };
    if role == c"timer" {
        return timer();
    }
    if role == c"abort" {
        return abort::run();
    }
    if role == c"abort-flood" {
        return abort::flood();
    }
    let fails = role == c"fail";
    // SAFETY: getuid takes nothing and cannot fail.
    let uid = unsafe { getuid() };
    if uid == 0 {
        println!("user-flood: the program runs as root");
        return 1;
    }
    println!("user-flood: user {uid}");
    let parent = posix_crt::parent();
    if fails {
        if !write_failing() {
            println!("user-flood: no file that fails to load");
            return 1;
        }
        println!("user-flood: a spawn of it fails with {}", spawn_failing());
    } else {
        for (at, name) in ["ramfs", "pipe", "tty"].into_iter().enumerate() {
            match rt::service::connect(&parent, name) {
                Ok(s) => SESSIONS[at].store(ManuallyDrop::new(s).raw().0, Relaxed),
                Err(_) => println!("user-flood: no session with {name}"),
            }
        }
    }
    let mut attr = [0u64; 16];
    let action = SigAction {
        handler: ignored,
        mask: [0; 16],
        flags: 0,
        restorer: 0,
    };
    // SAFETY: the attribute and the action live through the calls; the handler does nothing.
    unsafe {
        pthread_attr_init(attr.as_mut_ptr().cast());
        pthread_attr_setstacksize(attr.as_mut_ptr().cast(), 64 << 10);
        sigaction(SIGUSR1, &action, core::ptr::null_mut());
    }
    let attr = attr.as_ptr().cast::<c_void>();
    let start = if fails { FAIL_AT_NS } else { OTHERS_AT_NS };
    for (i, p) in PHASES.iter().enumerate() {
        let of_fail = matches!(p.kind, Kind::LoadFail) || p.name.starts_with("spin-fail");
        if of_fail != fails {
            continue;
        }
        if cfg!(feature = "short") && !SHORT.contains(&p.name) {
            continue;
        }
        let from = (now_ns() + LEAD_NS).max(start);
        let to = from + p.seconds * 1000 * MS;
        FROM.store(from, Relaxed);
        TO.store(to, Relaxed);
        ANSWERED.store(0, Relaxed);
        FAILED.store(0, Relaxed);
        let mut threads = [core::ptr::null_mut(); THREADS];
        let count = p.threads;
        for (at, thread) in threads.iter_mut().take(count).enumerate() {
            // The threads made after the mask is set go to the CPUs it allows.
            let arg = ((i << 8) | at) as *mut c_void;
            // SAFETY: the entry takes the numbers of a phase and a thread as its argument.
            if !pin(1 + at % OTHERS) || unsafe { pthread_create(thread, attr, sender, arg) } != 0 {
                println!("user-flood: no thread {at} of {}", p.name);
                return 1;
            }
            SENDERS[at].store(*thread as usize, Relaxed);
        }
        let mut extra = [core::ptr::null_mut(); OTHERS];
        if matches!(p.kind, Kind::Interrupt) {
            for (at, thread) in extra.iter_mut().enumerate() {
                // SAFETY: the entry takes the count of the senders.
                if !pin(1 + at)
                    || unsafe { pthread_create(thread, attr, interrupter, count as *mut c_void) }
                        != 0
                {
                    println!("user-flood: no interrupter");
                    return 1;
                }
            }
        }
        let mut clients = [core::ptr::null_mut(); WATCHED];
        for (cpu, thread) in clients.iter_mut().enumerate() {
            let arg = ((i << 8) | cpu) as *mut c_void;
            // SAFETY: the entry takes the numbers of a phase and a CPU as its argument.
            if !pin(cpu) || unsafe { pthread_create(thread, attr, honest, arg) } != 0 {
                println!("user-flood: no honest client of CPU {cpu}");
                return 1;
            }
        }
        let made = clients.iter().chain(extra.iter());
        for thread in made.chain(threads.iter().take(count)) {
            if !thread.is_null() {
                // SAFETY: each thread was made above and is joined once.
                unsafe { pthread_join(*thread, core::ptr::null_mut()) };
            }
        }
        let [a, b] = [0, 1].map(|cpu: usize| HONEST[cpu].each_ref().map(|v| v.load(Relaxed)));
        println!(
            "user-flood: phase {} from {} to {} answered {} failed {} honest0 {} {} {} \
             honest1 {} {} {}",
            p.name,
            from / MS,
            to / MS,
            ANSWERED.load(Relaxed),
            FAILED.load(Relaxed),
            a[0],
            a[1],
            a[2],
            b[0],
            b[1],
            b[2],
        );
    }
    if !fails {
        println!("user-flood: over");
    }
    0
}
