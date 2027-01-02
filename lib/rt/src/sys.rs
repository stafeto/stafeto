// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! System calls (spec 11, abi::Call): the number in `svc #n`, the
//! arguments in x0-x9; on success x0 is 0 and the values follow from x1,
//! on an error x0 alone holds the code. Every call is said to change
//! x0-x9, so that a later kernel may return more values, and `receive`
//! x0-x11; the kernel keeps every other register. `raw` makes any call
//! with any registers, for tests that hand the kernel bad ones; the
//! functions after it are the typed calls of milestones 1.2c to 1.4d,
//! which take and return handles typed by the kind of their object
//! (`Handle`), and the token of a request, which answers it once
//! (`Token`). A send or a reply with handles takes them, and gives them
//! back when the kernel left them in the caller's table (`Refused`); the
//! handles of a message that came wait in an `Incoming`. In a strict build
//! (debug assertions, the profile `checked` of the test images) BAD_HANDLE
//! from a typed call, the close of a dropped handle among them, is a bug
//! of the program and panics (spec 5.4); `raw` returns it as it is.

use crate::handle::{
    Budget, Channel, DebugSession, Handle, Incoming, Interrupt, Memory, MsiDevice, Outgoing,
    Process, Resource, Thread, Timer,
};
use crate::msgbuf;
use abi::{
    Access, Call, ChannelInfo, Error, HANDLES_SHIFT, INLINE_MAX, IrqInfo, KERNEL_CALL_SLOTS,
    KernelStats, LOG_BATCH, LOG_RECORD, LogBatch, MESSAGE_HANDLES, MESSAGE_MAX, MemoryInfo,
    Message, Notification, Policy, ProcessHandles, ProcessMemory, ProcessState, Rights,
    SOURCE_SHIFT, STAMPS_BATCH, STAMPS_RECORD, Source, TRIGGER_EDGE, ThreadInfo,
};
use core::arch::asm;

/// x0-x9 as a call takes and leaves them.
pub type Regs = [u64; 10];

/// The kernel calls this process made through `trap`, the one place of
/// `svc` that returns (feature `count-calls`, which only the images of
/// measurements and tests turn on). The entry trampoline of `upcall` and
/// the calls that do not return (`thread_exit`, `process_exit`) are not
/// counted.
#[cfg(feature = "count-calls")]
static CALLS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The calls counted so far in this process (`CALLS`).
#[cfg(feature = "count-calls")]
pub fn calls() -> u64 {
    CALLS.load(core::sync::atomic::Ordering::Relaxed)
}

/// `svc #N`, the one place of a returning call: x0-x9 in and out, and
/// x10 in and out and x11 out (`receive` and `reply_receive`, OUT11) or
/// only changed (every other call).
///
/// # Safety
/// As for `raw`.
#[inline(always)]
unsafe fn trap<const N: u16, const OUT11: bool>(x: &mut [u64; 12]) {
    #[cfg(feature = "count-calls")]
    CALLS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    if OUT11 {
        // SAFETY: the caller's promise; the kernel changes x0-x11 only.
        unsafe {
            asm!(
                "svc #{n}",
                n = const N,
                inout("x0") x[0],
                inout("x1") x[1],
                inout("x2") x[2],
                inout("x3") x[3],
                inout("x4") x[4],
                inout("x5") x[5],
                inout("x6") x[6],
                inout("x7") x[7],
                inout("x8") x[8],
                inout("x9") x[9],
                inout("x10") x[10],
                lateout("x11") x[11],
                options(nostack),
            )
        };
    } else {
        // SAFETY: as above.
        unsafe {
            asm!(
                "svc #{n}",
                n = const N,
                inout("x0") x[0],
                inout("x1") x[1],
                inout("x2") x[2],
                inout("x3") x[3],
                inout("x4") x[4],
                inout("x5") x[5],
                inout("x6") x[6],
                inout("x7") x[7],
                inout("x8") x[8],
                inout("x9") x[9],
                lateout("x10") _,
                lateout("x11") _,
                options(nostack),
            )
        };
    }
}

/// System call `N` with `x` in x0-x9; returns x0-x9 as the kernel left
/// them. x10 and x11 count as changed, which `receive` does when it takes
/// something (spec 11). No number is refused here: the kernel fails an
/// unknown one with INVALID_ARGS. An error comes back in x0 in every
/// build, BAD_HANDLE too.
///
/// # Safety
/// A call can make the kernel run code or use memory of the program
/// against Rust's rules: thread_create starts code at any address on any
/// stack. The caller answers for what the call does.
#[inline(always)]
pub unsafe fn raw<const N: u16>(x: Regs) -> Regs {
    let mut all = [0; 12];
    all[..10].copy_from_slice(&x);
    // SAFETY: the caller's promise.
    unsafe { trap::<N, false>(&mut all) };
    all[..10].try_into().expect("x0-x9")
}

/// Call `N` with `args` in x0 and up and zero in the rest: x0-x9 on
/// success, the error otherwise, `Error::Unknown` for a code of a later
/// kernel; BAD_HANDLE panics in a strict build (`strict`).
fn call<const N: u16>(args: &[u64]) -> Result<Regs, Error> {
    let mut x = [0; 10];
    x[..args.len()].copy_from_slice(args);
    // SAFETY: the calls made through here run no code of the program and
    // use none of its memory; thread_create, mem_unmap and mem_protect,
    // which can, are unsafe themselves.
    let x = unsafe { raw::<N>(x) };
    match Error::from_code(x[0]) {
        None => Ok(x),
        Some(e) => Err(strict::<N>(e)),
    }
}

/// The error `e` of typed call `N`: with debug assertions BAD_HANDLE
/// panics and names the call (spec 5.4); without them, and for any other
/// error, `e` comes back.
fn strict<const N: u16>(e: Error) -> Error {
    if cfg!(debug_assertions) && e == Error::BadHandle {
        bad_handle(N);
    }
    e
}

#[cold]
#[inline(never)]
fn bad_handle(number: u16) -> ! {
    match Call::from_number(number) {
        Some(call) => panic!("BAD_HANDLE from {call:?}"),
        None => panic!("BAD_HANDLE from call {number}"),
    }
}

/// The handle a call returned in x1.
fn returned<K>(x: &Regs) -> Handle<K> {
    Handle::from_raw(abi::Handle(x[1]))
}

impl<K> Handle<K> {
    /// handle_close: the handle goes, and its object with its last
    /// reference. Closing a handle to a thread or a process does not end
    /// it. Dropping the handle does the same, without the result.
    pub fn close(self) -> Result<(), Error> {
        close_raw(self.into_raw())
    }
}

/// handle_close of the value `h`, for `Handle::close` and its drop.
pub(crate) fn close_raw(h: abi::Handle) -> Result<(), Error> {
    call::<{ Call::HandleClose.number() }>(&[h.0]).map(drop)
}

/// handle_duplicate with no new label (spec 5.2, 5.3): a copy of `h` with
/// `rights`, which the handle has, and it needs DUPLICATE. A copy of a
/// handle with a label carries that label.
pub fn handle_duplicate<K>(h: &Handle<K>, rights: Rights) -> Result<Handle<K>, Error> {
    let args = [h.raw().0, rights.0.into(), 0, 0];
    let x = call::<{ Call::HandleDuplicate.number() }>(&args)?;
    Ok(returned(&x))
}

/// handle_duplicate with a new label: a copy of `channel`, a handle with no
/// label and with DUPLICATE, that carries `rights` and `label` (not 0).
/// The kernel makes a session for it (spec 5.3), whose slot has `priority`
/// (1-63, no higher than the caller's ceiling) and which the caller's
/// quota pays for. notify through the copy and its copies goes into the
/// session's slot, and receive reports the label; when the last of them
/// goes, the session's slot gets CLIENT_GONE.
pub fn handle_label(
    channel: &Handle<Channel>,
    rights: Rights,
    label: u64,
    priority: u8,
) -> Result<Handle<Channel>, Error> {
    let args = [channel.raw().0, rights.0.into(), label, priority.into()];
    let x = call::<{ Call::HandleDuplicate.number() }>(&args)?;
    Ok(returned(&x))
}

/// The shares of a new process (process_create x6, x7, spec 7.5): its own
/// count of thread numbers and of timer places, taken off the share of the
/// caller's payer, or none, which makes the process pay from the share of
/// that payer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shares {
    /// Thread numbers, 1 up to the system's 1 024; 0 with no timers.
    pub threads: u32,
    /// Timer places, 1 up to the system's 8 192; 0 with no thread numbers.
    pub timers: u32,
}

impl Shares {
    /// No share of its own: the process pays from the caller's payer.
    pub const CREATOR: Shares = Shares {
        threads: 0,
        timers: 0,
    };
}

/// process_create with no exit channel and no start channel: a process
/// with an empty address space, a memory quota of `quota` bytes (whole
/// pages, counted from milestone 1.3), room for `handle_limit` handles and
/// priority ceiling `ceiling`. Entry 0 of its table is a stub, so
/// abi::START_CHANNEL is bad there for good. The handle carries
/// abi::PROCESS_RIGHTS.
pub fn process_create(
    quota: u64,
    handle_limit: u32,
    ceiling: u8,
) -> Result<Handle<Process>, Error> {
    process_create_with(
        quota,
        handle_limit,
        ceiling,
        None,
        None,
        Shares::CREATOR,
        0,
        0,
    )
    .map_err(|(e, _)| e)
}

/// process_create with channels (spec 7.9, 13.3). `exit`, a channel handle
/// with NOTIFY and a priority (1-63, no higher than the caller's
/// ceiling), hears of the child's end once the child gave its quota back:
/// a notification of that priority, bit 0, with the label of the handle.
/// To have the child's quota back at once, wait for that notification and
/// close the handle of the child last; memory of the child that a third
/// process still holds comes back when that process lets go.
/// `start`, a channel handle with TRANSFER, moves into the child's entry 0
/// (abi::START_CHANNEL) with its rights, label and all; when the call
/// fails it stays the caller's and comes back with the error. `shares` are
/// x6 and x7 (spec 7.5) and `cpus` is x8, the CPUs of the process's
/// threads, a subset of the caller's: 0 for the caller's own. `free` is the
/// level its threads without a budget work at, at most (x2, bits 8-15; spec
/// 8): 0 for the ceiling, or a priority of 1 up to the ceiling that does not
/// lie above the creator's own.
#[allow(clippy::too_many_arguments)]
pub fn process_create_with(
    quota: u64,
    handle_limit: u32,
    ceiling: u8,
    exit: Option<(&Handle<Channel>, u8)>,
    start: Option<Handle<Channel>>,
    shares: Shares,
    cpus: u64,
    free: u8,
) -> Result<Handle<Process>, (Error, Option<Handle<Channel>>)> {
    let (x3, x4) = exit.map_or((0, 0), |(c, priority)| (c.raw().0, priority.into()));
    let x5 = start.as_ref().map_or(0, |c| c.raw().0);
    let args = [
        quota,
        handle_limit.into(),
        u64::from(ceiling) | u64::from(free) << 8,
        x3,
        x4,
        x5,
        shares.threads.into(),
        shares.timers.into(),
        cpus,
    ];
    match call::<{ Call::ProcessCreate.number() }>(&args) {
        Ok(x) => {
            if let Some(moved) = start {
                // The start channel is the child's entry 0 now.
                moved.into_raw();
            }
            Ok(returned(&x))
        }
        Err(e) => Err((e, start)),
    }
}

/// process_kill: the process ends, whatever its threads do; 0 for one that
/// ended before. Its teardown runs at the caller's effective priority
/// before the call returns; a caller with a budget has it at 32 at most,
/// and above that the call returns first (spec 7.7). Killing the caller's own process does not
/// return.
pub fn process_kill(process: &Handle<Process>) -> Result<(), Error> {
    process_kill_at(process, 0)
}

/// process_kill with the level of its teardown (spec 7.7, 11): 1-63, no
/// higher than the caller's effective priority (ACCESS_DENIED), or 0 for
/// the level of the caller's cleanup (`process_kill`). Below it the call returns once the part in the call is
/// done, and the exit notification tells of the end.
pub fn process_kill_at(process: &Handle<Process>, level: u8) -> Result<(), Error> {
    call::<{ Call::ProcessKill.number() }>(&[process.raw().0, level.into()]).map(drop)
}

/// Suspend or continue a process through MANAGE. Level 0 uses the level of
/// the caller's cleanup (`process_kill`); continuation returns parked threads in portions.
pub fn process_control(process: &Handle<Process>, suspend: bool, level: u8) -> Result<(), Error> {
    call::<{ Call::ProcessControl.number() }>(&[process.raw().0, u64::from(!suspend), level.into()])
        .map(drop)
}

/// process_exit: the caller's process ends with `code`.
pub fn process_exit(code: u64) -> ! {
    // SAFETY: the call ends the process and does not return.
    unsafe {
        asm!(
            "svc #{n}",
            n = const Call::ProcessExit.number(),
            in("x0") code,
            options(noreturn, nostack),
        )
    }
}

/// thread_create: a stopped thread of `process`, the caller's own, that
/// runs `entry(arg)` with stack pointer `stack`, at `priority` under
/// `policy`, with its message buffer at page `buffer` of the process. FIFO
/// is ACCESS_DENIED under a ceiling of 2 or below (abi::Policy). The
/// handle carries DUPLICATE, TRANSFER and MANAGE. A thread at an address
/// of another process takes `raw`.
///
/// # Safety
/// `stack` is the top of memory nothing else uses while the thread lives
/// (a `Stack`).
pub unsafe fn thread_create(
    process: &Handle<Process>,
    entry: extern "C" fn(u64) -> !,
    stack: usize,
    arg: u64,
    priority: u8,
    policy: Policy,
    buffer: usize,
) -> Result<Handle<Thread>, Error> {
    let args = [
        process.raw().0,
        entry as *const () as u64,
        stack as u64,
        arg,
        priority.into(),
        policy as u64,
        buffer as u64,
    ];
    let x = call::<{ Call::ThreadCreate.number() }>(&args)?;
    Ok(returned(&x))
}

/// thread_create with an exit channel (x7, x8, spec 6.5): `exit`, a
/// channel handle with NOTIFY, with a label or none, and a priority (1-63,
/// no higher than the caller's ceiling), hears of the thread's end through
/// thread_exit once it left the scheduler, so its stack may go: bit 0 with
/// source Exit and the label of the handle, unless that exit ended the
/// process. The thread takes one of the channel's slots until it goes.
///
/// # Safety
/// As for `thread_create`.
#[allow(clippy::too_many_arguments)]
pub unsafe fn thread_create_with(
    process: &Handle<Process>,
    entry: extern "C" fn(u64) -> !,
    stack: usize,
    arg: u64,
    priority: u8,
    policy: Policy,
    buffer: usize,
    exit: Option<(&Handle<Channel>, u8)>,
) -> Result<Handle<Thread>, Error> {
    // SAFETY: the caller's promise.
    unsafe {
        thread_create_on(
            process, entry, stack, arg, priority, policy, buffer, exit, 0,
        )
    }
}

/// `thread_create_with` on CPU `cpu` - 1 (x5, abi::THREAD_CPU_SHIFT); 0 is
/// the CPU of the caller. INVALID_ARGS for a CPU that is not up.
///
/// # Safety
/// As for `thread_create`.
#[allow(clippy::too_many_arguments)]
pub unsafe fn thread_create_on(
    process: &Handle<Process>,
    entry: extern "C" fn(u64) -> !,
    stack: usize,
    arg: u64,
    priority: u8,
    policy: Policy,
    buffer: usize,
    exit: Option<(&Handle<Channel>, u8)>,
    cpu: u8,
) -> Result<Handle<Thread>, Error> {
    let (channel, notice) = exit.map_or((0, 0), |(c, p)| (c.raw().0, p.into()));
    let args = [
        process.raw().0,
        entry as *const () as u64,
        stack as u64,
        arg,
        priority.into(),
        policy as u64 | u64::from(cpu) << abi::THREAD_CPU_SHIFT,
        buffer as u64,
        channel,
        notice,
    ];
    let x = call::<{ Call::ThreadCreate.number() }>(&args)?;
    Ok(returned(&x))
}

/// watchdog: arms or feeds the watchdog of the machine through the system
/// resource with WATCHDOG (abi::Call::Watchdog). False when the kernel armed
/// nothing: no reset comes then.
pub fn watchdog(resource: &Handle<Resource>, period_ns: u64) -> Result<bool, Error> {
    let x = call::<{ Call::Watchdog.number() }>(&[resource.raw().0, period_ns, 0])?;
    Ok(x[1] != 0)
}

/// thread_start: the stopped thread becomes ready; above the caller, it
/// runs before the call returns.
pub fn thread_start(thread: &Handle<Thread>) -> Result<(), Error> {
    call::<{ Call::ThreadStart.number() }>(&[thread.raw().0]).map(drop)
}

/// thread_exit: the calling thread ends; the last started thread of a
/// process ends the process with code 0.
pub fn thread_exit() -> ! {
    crate::upcall::run_exit_hook();
    // SAFETY: the call ends the thread and does not return.
    unsafe {
        asm!(
            "svc #{n}",
            n = const Call::ThreadExit.number(),
            options(noreturn, nostack),
        )
    }
}

/// thread_set_priority: the thread's priority (1-63, no higher than both
/// ceilings) and policy (no FIFO under a ceiling of 2 or below) change; a thread raised above the caller, or one
/// the caller lowered itself below, runs before the call returns.
pub fn thread_set_priority(
    thread: &Handle<Thread>,
    priority: u8,
    policy: Policy,
) -> Result<(), Error> {
    let args = [thread.raw().0, priority.into(), policy as u64];
    call::<{ Call::ThreadSetPriority.number() }>(&args).map(drop)
}

/// thread_set_priority with abi::POLICY_TAIL: the thread also goes to the
/// tail of the list of its new level (XSH 2.8.4 for pthread_setschedparam
/// and sched_setscheduler); the running thread yields to its equals.
pub fn thread_set_priority_tail(
    thread: &Handle<Thread>,
    priority: u8,
    policy: Policy,
) -> Result<(), Error> {
    let args = [
        thread.raw().0,
        priority.into(),
        policy as u64 | abi::POLICY_TAIL,
    ];
    call::<{ Call::ThreadSetPriority.number() }>(&args).map(drop)
}

/// object_info(THREAD_STATE) x5: the counter ticks the thread has run.
pub fn thread_ran(thread: &Handle<Thread>) -> Result<u64, Error> {
    let args = [thread.raw().0, abi::INFO_THREAD_STATE, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(x[5])
}

/// object_info(THREAD_STATE) x5 and x7 of one call: the counter ticks the thread has run and the
/// times a higher level took it off the CPU (the count wraps at 2^16). One call, so that the two
/// numbers belong to the same moment and a step reads both at the price of one.
pub fn thread_ran_preempts(thread: &Handle<Thread>) -> Result<(u64, u64), Error> {
    let args = [thread.raw().0, abi::INFO_THREAD_STATE, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok((x[5], x[7]))
}

/// object_info(THREAD_STATE) x5 and x6: the counter ticks the thread has
/// run, and those of them it spent in the kernel (its system time; the
/// rest is its user time).
pub fn thread_times(thread: &Handle<Thread>) -> Result<(u64, u64), Error> {
    let args = [thread.raw().0, abi::INFO_THREAD_STATE, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok((x[5], x[6]))
}

/// object_info(THREAD_STATE) x7: the times a higher level took the thread
/// off the CPU while it was ready (a preemption; the count wraps at 2^16).
pub fn thread_preempts(thread: &Handle<Thread>) -> Result<u64, Error> {
    let args = [thread.raw().0, abi::INFO_THREAD_STATE, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(x[7])
}

/// object_info(PROCESS_TIME) x1 and x2: the counter ticks the threads of
/// the process have run, and those of them spent in the kernel.
pub fn process_times(process: &Handle<Process>) -> Result<(u64, u64), Error> {
    let args = [process.raw().0, abi::INFO_PROCESS_TIME, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok((x[1], x[2]))
}

/// object_info(PROCESS_TIME): the counter ticks the threads of the process
/// have run, those that ended included.
pub fn process_time(process: &Handle<Process>) -> Result<u64, Error> {
    let args = [process.raw().0, abi::INFO_PROCESS_TIME, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(x[1])
}

/// What a CPU counts about its time (object_info CPU), in counter ticks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuInfo {
    /// The CPUs that are up.
    pub cpus: u64,
    /// The ticks since the CPU started.
    pub since: u64,
    /// The ticks it slept in `wfi`.
    pub idle: u64,
    /// The ticks its entries from EL0 spent in the kernel.
    pub system: u64,
    /// The CPU of the caller.
    pub current: u64,
    /// The CPU mask of the caller's process (process_create x8): the CPUs
    /// its threads may run on.
    pub allowed: u64,
}

/// object_info(CPU) of CPU `index`: no handle and no right needed.
/// INVALID_ARGS for a CPU that is not up.
pub fn cpu_info(index: u64) -> Result<CpuInfo, Error> {
    let args = [0, abi::INFO_CPU, index];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(CpuInfo {
        cpus: x[1],
        since: x[2],
        idle: x[3],
        system: x[4],
        current: x[5],
        allowed: x[6],
    })
}

/// object_info(CPU_TIMERS) of CPU `index` through the system resource with KSTATS.
/// INVALID_ARGS for a CPU that is not up. A diagnostic: the words may come
/// from different moments.
pub fn cpu_timers(resource: &Handle<Resource>, index: u64) -> Result<abi::CpuTimers, Error> {
    let args = [resource.raw().0, abi::INFO_CPU_TIMERS, index];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(abi::CpuTimers::from_words([x[1], x[2], x[3], x[4], x[5]]))
}

/// Wake a thread from its current send or receive with Error::Interrupted.
/// Requires MANAGE. Returns BadState if it waits in neither, as when it
/// waits for the reply to an accepted request, which comes once; no
/// interrupt is retained for future calls. Transferred send handles remain
/// consumed.
pub fn thread_interrupt(thread: &Handle<Thread>) -> Result<(), Error> {
    call::<{ Call::ThreadInterrupt.number() }>(&[thread.raw().0]).map(drop)
}

/// Request the entry installed by the target itself; coalesces while masked.
// SAFETY: this executable .text section remains in the native RX segment.
#[cfg_attr(target_os = "none", unsafe(link_section = ".text.stafeto_signal_hot"))]
pub fn thread_upcall_request(thread: &Handle<Thread>) -> Result<(), Error> {
    call::<{ Call::ThreadUpcallRequest.number() }>(&[thread.raw().0]).map(|_| ())
}

/// yield: the caller goes to the tail of its level, and the next thread
/// there runs; lower levels do not.
pub fn yield_now() -> Result<(), Error> {
    call::<{ Call::Yield.number() }>(&[]).map(drop)
}

/// The planted hang of a probe kernel (`hold-cpu-probe`): the caller's CPU is held with
/// interrupts masked and never comes back. `how` 1 holds it with the lock of the kernel's
/// objects taken, 2 holds CPU 2 with it. Any other kernel takes the call as a `yield`.
#[cfg(feature = "hold-cpu-probe")]
pub fn probe_hold_cpu(how: u64) {
    let _ = call::<{ Call::Yield.number() }>(&[0x686f_6c64, how]);
}

/// object_info(PROCESS_STATE): whether the process lives and, if not,
/// why it ended; a state of a later kernel comes back as `Unknown`.
pub fn process_state(process: &Handle<Process>) -> Result<ProcessState, Error> {
    let args = [process.raw().0, abi::INFO_PROCESS_STATE, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(ProcessState::from_words([x[1], x[2], x[3], x[4]]))
}

/// object_info(PROCESS_MEMORY): the process's quota, what is charged to it
/// and what went back to its parent, in bytes.
pub fn process_memory(process: &Handle<Process>) -> Result<ProcessMemory, Error> {
    let args = [process.raw().0, abi::INFO_PROCESS_MEMORY, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(ProcessMemory::from_words([x[1], x[2], x[3]]))
}

/// object_info(PROCESS_SHARES): the process's shares of thread numbers and
/// timer places (spec 7.5), and whether it pays from them.
pub fn process_shares(process: &Handle<Process>) -> Result<abi::ProcessShares, Error> {
    let args = [process.raw().0, abi::INFO_PROCESS_SHARES, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(abi::ProcessShares::from_words([
        x[1], x[2], x[3], x[4], x[5], x[6], x[7],
    ]))
}

/// object_info(PROCESS_HANDLES): the process's live handles, its retired
/// entries and its limit.
pub fn process_handles(process: &Handle<Process>) -> Result<ProcessHandles, Error> {
    let args = [process.raw().0, abi::INFO_PROCESS_HANDLES, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(ProcessHandles::from_words([x[1], x[2], x[3]]))
}

/// object_info(KERNEL_STATS) through the system resource with KSTATS: what
/// the kernel counts about itself, times in counter ticks.
pub fn kernel_stats(resource: &Handle<Resource>) -> Result<KernelStats, Error> {
    let args = [resource.raw().0, abi::INFO_KERNEL_STATS, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(KernelStats::from_words([
        x[1], x[2], x[3], x[4], x[5], x[6], x[7], x[8], x[9],
    ]))
}

/// Reads the longest handling time of each call into its numbered slot.
/// Slot zero is reserved and always zero. Each value is in counter ticks.
pub fn kernel_call_maxima(
    resource: &Handle<Resource>,
    maxima: &mut [u64; KERNEL_CALL_SLOTS],
) -> Result<KernelStats, Error> {
    let args = [resource.raw().0, abi::INFO_KERNEL_STATS, 1];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    for (i, value) in maxima.iter_mut().enumerate() {
        let mut bytes = [0; 8];
        msgbuf::read(i * 8, &mut bytes);
        *value = u64::from_le_bytes(bytes);
    }
    Ok(KernelStats::from_words([
        x[1], x[2], x[3], x[4], x[5], x[6], x[7], x[8], x[9],
    ]))
}

/// object_info(LOG) through the system resource with KSTATS (spec 11,
/// 16.3): takes up to abi::LOG_BATCH records of the kernel log that nobody
/// showed or took, oldest first, into the first `count` of `records`, each
/// in the layout of abi::LOG_RECORD; returns what it took, the records
/// lost since the last read and those left. The kernel keeps the cursor:
/// a record taken once is taken by nobody else.
pub fn log_take(
    resource: &Handle<Resource>,
    records: &mut [[u8; LOG_RECORD]; LOG_BATCH],
) -> Result<LogBatch, Error> {
    let args = [resource.raw().0, abi::INFO_LOG, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    let batch = LogBatch::from_words([x[1], x[2], x[3]]);
    let count = (batch.count as usize).min(LOG_BATCH);
    for (i, record) in records.iter_mut().enumerate().take(count) {
        msgbuf::read(i * LOG_RECORD, record);
    }
    Ok(batch)
}

/// `log_peek` on the ring of the `k`th other CPU (1 for the first, in the
/// order of the CPUs' numbers), which its owner writes meanwhile: the ring
/// and its cursors stay, so a reader that only looks hides nothing from the
/// owner and from the end of the system. INVALID_ARGS for a `k` past the CPUs.
/// A driver that shows the log takes its own CPU's ring (`log_take`) and
/// reads the others' with `log_peek_console`.
pub fn log_peek_other(
    resource: &Handle<Resource>,
    k: u64,
    next: u64,
    records: &mut [[u8; LOG_RECORD]; LOG_BATCH],
) -> Result<(LogBatch, u64), Error> {
    if k == abi::LOG_BOOT {
        return Err(Error::InvalidArgs);
    }
    peek_other(resource, k, next, 0, records)
}

/// `log_peek_other` for the driver of the console: what it was given counts
/// as shown, so the kernel's end of the system does not print it again and
/// does not count it lost (abi::LOG_PEEK_SEEN). The kernel honours it for a
/// process with a device window and reads it as a plain peek for any other.
pub fn log_peek_console(
    resource: &Handle<Resource>,
    k: u64,
    next: u64,
    records: &mut [[u8; LOG_RECORD]; LOG_BATCH],
) -> Result<(LogBatch, u64), Error> {
    peek_other(resource, k, next, abi::LOG_PEEK_SEEN, records)
}

/// `log_peek_other` for the boot log (abi::LOG_BOOT): what the kernel wrote on
/// its own port before a driver took it, from the record `next - 1`, as one
/// log for the whole system. `lost` of the answer is the records that did not
/// fit. INVALID_ARGS for `next` 0.
pub fn log_peek_boot(
    resource: &Handle<Resource>,
    next: u64,
    records: &mut [[u8; LOG_RECORD]; LOG_BATCH],
) -> Result<(LogBatch, u64), Error> {
    peek_other(resource, abi::LOG_BOOT, next, 0, records)
}

fn peek_other(
    resource: &Handle<Resource>,
    k: u64,
    next: u64,
    flags: u64,
    records: &mut [[u8; LOG_RECORD]; LOG_BATCH],
) -> Result<(LogBatch, u64), Error> {
    if next == 0 || k == 0 {
        return Err(Error::InvalidArgs);
    }
    if k >= 1 << (64 - abi::LOG_OTHER_SHIFT) || next >= abi::LOG_PEEK_SEEN {
        return Err(Error::InvalidArgs);
    }
    let args = [
        resource.raw().0,
        abi::INFO_LOG,
        k << abi::LOG_OTHER_SHIFT | flags | next,
    ];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    let batch = LogBatch::from_words([x[1], x[2], x[3]]);
    for (i, record) in records
        .iter_mut()
        .enumerate()
        .take((batch.count as usize).min(LOG_BATCH))
    {
        msgbuf::read(i * LOG_RECORD, record);
    }
    Ok((batch, x[4]))
}

/// What object_info(STAMPS) gave (abi::INFO_STAMPS): the records now in
/// the first `count` of the caller's `records`, the number of the next one,
/// the number the ring has made and the leading records among `count` that
/// the owner wrote over meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StampsBatch {
    pub count: u64,
    pub next: u64,
    pub head: u64,
    pub torn: u64,
}

/// Set one exclusive counter deadline on every CPU, without a batch read.
pub fn stamps_deadline(resource: &Handle<Resource>, ticks: u64) -> Result<(), Error> {
    call::<{ Call::ObjectInfo.number() }>(&[
        resource.raw().0,
        abi::INFO_STAMPS,
        abi::STAMPS_DEADLINE,
        ticks,
    ])
    .map(drop)
}

/// object_info(STAMPS) through the system resource with KSTATS: up to
/// abi::STAMPS_BATCH records of the ring of time stamps of `cpu` from number
/// `first` on, as the words the kernel writes (the ticks, then the key in bits
/// 0-31, the point in bits 32-39 and the CPU in bits 40-47); `freeze` stops
/// every ring first. INVALID_ARGS from a kernel without the feature `stamps`.
pub fn stamps_read(
    resource: &Handle<Resource>,
    cpu: u64,
    first: u64,
    freeze: bool,
    records: &mut [[u64; 2]; STAMPS_BATCH],
) -> Result<StampsBatch, Error> {
    if cpu >= 1 << (64 - abi::STAMPS_CPU_SHIFT) || first >= abi::STAMPS_FIRST_LIMIT {
        return Err(Error::InvalidArgs);
    }
    let args = [
        resource.raw().0,
        abi::INFO_STAMPS,
        cpu << abi::STAMPS_CPU_SHIFT | if freeze { abi::STAMPS_FREEZE } else { 0 } | first,
    ];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    let batch = StampsBatch {
        count: x[1],
        next: x[2],
        head: x[3],
        torn: x[4],
    };
    for (i, record) in records
        .iter_mut()
        .enumerate()
        .take((batch.count as usize).min(STAMPS_BATCH))
    {
        let mut bytes = [0u8; STAMPS_RECORD];
        msgbuf::read(i * STAMPS_RECORD, &mut bytes);
        *record = [
            u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes")),
            u64::from_le_bytes(bytes[8..].try_into().expect("8 bytes")),
        ];
    }
    Ok(batch)
}

/// object_info(STAMPS) with `STAMPS_PC` (the kernel feature `stamps-pc`): up
/// to abi::STAMPS_BATCH samples of the program counter of `cpu` from number
/// `first` on, as the words of `abi::pack_pc`. INVALID_ARGS from a kernel
/// without the feature.
pub fn pc_read(
    resource: &Handle<Resource>,
    cpu: u64,
    first: u64,
    records: &mut [[u64; 2]; STAMPS_BATCH],
) -> Result<StampsBatch, Error> {
    if cpu >= 1 << (64 - abi::STAMPS_CPU_SHIFT) || first >= abi::STAMPS_FIRST_LIMIT {
        return Err(Error::InvalidArgs);
    }
    let args = [
        resource.raw().0,
        abi::INFO_STAMPS,
        cpu << abi::STAMPS_CPU_SHIFT | abi::STAMPS_PC | first,
    ];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    let batch = StampsBatch {
        count: x[1],
        next: x[2],
        head: x[3],
        torn: x[4],
    };
    for (i, record) in records
        .iter_mut()
        .enumerate()
        .take((batch.count as usize).min(STAMPS_BATCH))
    {
        let mut bytes = [0u8; STAMPS_RECORD];
        msgbuf::read(i * STAMPS_RECORD, &mut bytes);
        *record = [
            u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes")),
            u64::from_le_bytes(bytes[8..].try_into().expect("8 bytes")),
        ];
    }
    Ok(batch)
}

/// The counters of the sampler of `cpu` (abi::STAMPS_PC_STATS): the samples
/// taken, the deadlines missed with the kernel running and with the CPU idle,
/// and the mean period in ticks.
pub fn pc_stats(resource: &Handle<Resource>, cpu: u64) -> Result<[u64; 4], Error> {
    if cpu >= 1 << (64 - abi::STAMPS_CPU_SHIFT) {
        return Err(Error::InvalidArgs);
    }
    let args = [
        resource.raw().0,
        abi::INFO_STAMPS,
        cpu << abi::STAMPS_CPU_SHIFT | abi::STAMPS_PC | abi::STAMPS_PC_STATS,
    ];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok([x[1], x[2], x[3], x[4]])
}

/// The serial of the process of the thread or process `handle`
/// (abi::STAMPS_PC_PROCESS), the `process` of its samples.
pub fn pc_process(resource: &Handle<Resource>, handle: u64) -> Result<u16, Error> {
    let args = [
        resource.raw().0,
        abi::INFO_STAMPS,
        abi::STAMPS_PC | abi::STAMPS_PC_PROCESS,
        handle,
    ];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(x[1] as u16)
}

/// The serial of the process that holds the thread number `number` of the system table now
/// (abi::STAMPS_THREAD_PROCESS, the kernel feature `stamps`), 0 for a free number. The system
/// resource needs KSTATS. INVALID_ARGS for a number of 1024 or more, and from a kernel without
/// the feature.
pub fn thread_process(resource: &Handle<Resource>, number: u16) -> Result<u32, Error> {
    let args = [
        resource.raw().0,
        abi::INFO_STAMPS,
        abi::STAMPS_THREAD_PROCESS,
        u64::from(number),
    ];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(x[1] as u32)
}

/// The serial of `process` (abi::INFO_PROCESS_SERIAL, the kernel feature `stamps`), which the
/// handle must hold with MANAGE: the one a record of the rings names the process by.
pub fn process_serial(process: &Handle<Process>) -> Result<u32, Error> {
    let args = [process.raw().0, abi::INFO_PROCESS_SERIAL, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(x[1] as u32)
}

/// Reads the log at `next` (sequence plus one) without advancing the
/// console reader. The returned cursor is the next sequence plus one.
pub fn log_peek(
    resource: &Handle<Resource>,
    next: u64,
    records: &mut [[u8; LOG_RECORD]; LOG_BATCH],
) -> Result<(LogBatch, u64), Error> {
    if next == 0 {
        return Err(Error::InvalidArgs);
    }
    let args = [resource.raw().0, abi::INFO_LOG, next];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    let batch = LogBatch::from_words([x[1], x[2], x[3]]);
    for (i, record) in records
        .iter_mut()
        .enumerate()
        .take((batch.count as usize).min(LOG_BATCH))
    {
        msgbuf::read(i * LOG_RECORD, record);
    }
    Ok((batch, x[4]))
}

/// object_info(MEMORY): the object's size in bytes, the pages whose frames
/// it owns, its mappings now and every reference that keeps it (handles of
/// any process, mappings, handles in transit, long calls).
pub fn memory_info(memory: &Handle<Memory>) -> Result<MemoryInfo, Error> {
    let args = [memory.raw().0, abi::INFO_MEMORY, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(MemoryInfo::from_words([x[1], x[2], x[3], x[4]]))
}

/// Whether `memory` was cleaned at its creation (abi::MEMORY_CLEANED): it was
/// made with abi::MEM_CLEANED or abi::MEM_CONTIGUOUS. It says nothing of the
/// cacheability of its mappings.
pub fn memory_cleaned(memory: &Handle<Memory>) -> Result<bool, Error> {
    let args = [memory.raw().0, abi::INFO_MEMORY, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(x[5] & abi::MEMORY_CLEANED != 0)
}

/// object_info(MEMORY_PRESENT) x2: the touches of the pages of a lazy object that
/// entered the kernel and took a descriptor, which a program that locked its
/// memory reads before and after its deadline path (kernel decision lazy,
/// 2026-12-21).
pub fn memory_faults(memory: &Handle<Memory>) -> Result<u64, Error> {
    let args = [memory.raw().0, abi::INFO_MEMORY_PRESENT, 0, 0, 1];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(x[2])
}

/// object_info(THREAD_STATE): what the thread does now, with what it waits
/// for, its base and effective priorities and its policy.
pub fn thread_info(thread: &Handle<Thread>) -> Result<ThreadInfo, Error> {
    let args = [thread.raw().0, abi::INFO_THREAD_STATE, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(ThreadInfo::from_words([x[1], x[2], x[3], x[4]]))
}

/// object_info(THREAD_PLACE): where the thread stands and what its CPU does (abi::ThreadPlace),
/// for a holder of the system resource with KSTATS. A diagnostic: the words may change between
/// series of the ABI, and a caller prints them and builds no decision on them beyond the rule of
/// two readings in the description of abi::INFO_THREAD_PLACE. One word is exempt: `cpu`, which a
/// thread keeps for good once it started, so a caller may decide on it.
pub fn thread_place(
    thread: &Handle<Thread>,
    resource: &Handle<Resource>,
) -> Result<abi::ThreadPlace, Error> {
    let args = [thread.raw().0, abi::INFO_THREAD_PLACE, resource.raw().0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(abi::ThreadPlace::from_words([
        x[1], x[2], x[3], x[4], x[5], x[6], x[7], x[8],
    ]))
}

/// One owned Rights::NONE capability of this actual calling thread.
/// Its handle-table entry is paid by this process and must be closed.
pub fn self_thread() -> Result<Handle<Thread>, Error> {
    let x = call::<{ Call::ObjectInfo.number() }>(&[0, abi::INFO_THREAD_SELF, 0])?;
    if x[1] == 0 {
        return Err(Error::InvalidArgs);
    }
    Ok(returned(&x))
}

/// One owned MANAGE | DUPLICATE | TRANSFER capability of this actual
/// calling thread: the rights the creator of a thread has on it, so that the
/// thread's role can be copied to another process's service.
pub fn self_thread_shared() -> Result<Handle<Thread>, Error> {
    let x = call::<{ Call::ObjectInfo.number() }>(&[
        0,
        abi::INFO_THREAD_SELF,
        u64::from((Rights::MANAGE | Rights::DUPLICATE | Rights::TRANSFER).0),
    ])?;
    if x[1] == 0 {
        return Err(Error::InvalidArgs);
    }
    Ok(returned(&x))
}

/// Kernel object comparison with this caller; raw handle equality is insufficient.
pub fn is_current_thread(thread: &Handle<Thread>) -> Result<bool, Error> {
    let x = call::<{ Call::ObjectInfo.number() }>(&[thread.raw().0, abi::INFO_THREAD_CURRENT, 0])?;
    match x[1] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::InvalidArgs),
    }
}

/// object_info(CHANNEL) through a channel handle, a labelled copy too: the
/// slots and requests in its queue, the receivers that wait there, its
/// sources and whether it is closed.
pub fn channel_info(channel: &Handle<Channel>) -> Result<ChannelInfo, Error> {
    let args = [channel.raw().0, abi::INFO_CHANNEL, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(ChannelInfo::from_words([x[1], x[2], x[3], x[4]]))
}

/// object_info(LABEL): the label of `copy`, a labelled copy of the channel
/// `own`, which the caller receives on (RECEIVE); ACCESS_DENIED for a copy
/// of another channel, WRONG_TYPE for one without a label. O(1).
pub fn copy_label(own: &Handle<Channel>, copy: &Handle<Channel>) -> Result<u64, Error> {
    let args = [copy.raw().0, abi::INFO_LABEL, own.raw().0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(x[1])
}

/// object_info(IRQ): the binding's line, whether it is masked until
/// `irq_ack`, and whether it is edge-triggered.
pub fn irq_info(irq: &Handle<Interrupt>) -> Result<IrqInfo, Error> {
    let args = [irq.raw().0, abi::INFO_IRQ, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(IrqInfo::from_words([
        x[1], x[2], x[3], x[4], x[5], x[6], x[7], x[8], x[9],
    ]))
}

/// object_info(MSI_DEVICE): the DeviceID, the events and how many of them
/// are bound.
pub fn msi_info(device: &Handle<MsiDevice>) -> Result<abi::MsiInfo, Error> {
    let args = [device.raw().0, abi::INFO_MSI_DEVICE, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(abi::MsiInfo::from_words([x[1], x[2], x[3]]))
}

/// object_info(BUDGET): the budget, the period and the state of a time
/// budget, in counter ticks.
pub fn budget_info(budget: &Handle<Budget>) -> Result<abi::BudgetInfo, Error> {
    let args = [budget.raw().0, abi::INFO_BUDGET, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(abi::BudgetInfo::from_words([
        x[1], x[2], x[3], x[4], x[5], x[6], x[7], x[8],
    ]))
}

/// budget_create through the system resource with BUDGET (init's alone):
/// a time budget of `budget_ns` for each `period_ns` for the threads of CPU
/// `cpu`, whose thread works at `low` once the budget is gone (spec 8). The
/// handle carries abi::BUDGET_RIGHTS.
pub fn budget_create(
    resource: &Handle<Resource>,
    cpu: u32,
    budget_ns: u64,
    period_ns: u64,
    low: u8,
) -> Result<Handle<Budget>, Error> {
    let args = [
        resource.raw().0,
        cpu.into(),
        budget_ns,
        period_ns,
        low.into(),
    ];
    let x = call::<{ Call::BudgetCreate.number() }>(&args)?;
    Ok(returned(&x))
}

/// `budget_create` with a place for the notifications of overruns: `notice`,
/// a handle with NOTIFY to a channel (a labelled one gives its label), gets
/// one notification, source `Budget`, for each overrun of the budget, at the
/// level `low`. The handle carries abi::BUDGET_RIGHTS.
pub fn budget_create_with_notice(
    resource: &Handle<Resource>,
    cpu: u32,
    budget_ns: u64,
    period_ns: u64,
    low: u8,
    notice: &Handle<Channel>,
) -> Result<Handle<Budget>, Error> {
    let args = [
        resource.raw().0,
        cpu.into(),
        budget_ns,
        period_ns,
        low.into(),
        notice.raw().0,
    ];
    let x = call::<{ Call::BudgetCreate.number() }>(&args)?;
    Ok(returned(&x))
}

/// thread_bind_budget with x2: `budget`, which `thread` (MANAGE) has now, is
/// the proof of what it gives up, and the thread works at min(its base, `free`
/// of its process) from now on. BAD_STATE when `budget` is not the thread's
/// (a thread with no budget among them), the thread ended, or it started on
/// another CPU than the caller's.
pub fn thread_unbind_budget(thread: &Handle<Thread>, budget: &Handle<Budget>) -> Result<(), Error> {
    let args = [thread.raw().0, 0, budget.raw().0];
    call::<{ Call::ThreadBindBudget.number() }>(&args).map(drop)
}

/// thread_bind_budget with both x1 and x2: `new` takes the place of `old`, the
/// thread's budget, in one section; the thread is never at `free` between them.
pub fn thread_rebind_budget(
    thread: &Handle<Thread>,
    new: &Handle<Budget>,
    old: &Handle<Budget>,
) -> Result<(), Error> {
    let args = [thread.raw().0, new.raw().0, old.raw().0];
    call::<{ Call::ThreadBindBudget.number() }>(&args).map(drop)
}

/// thread_bind_budget: `thread` (MANAGE) works under `budget` from now on.
pub fn thread_bind_budget(thread: &Handle<Thread>, budget: &Handle<Budget>) -> Result<(), Error> {
    let args = [thread.raw().0, budget.raw().0];
    call::<{ Call::ThreadBindBudget.number() }>(&args).map(drop)
}

/// msi_create through the system resource with DEVICE: the MSI device of
/// the PCI function with requester ID `rid` (segment << 16 | bus << 8 |
/// device and function), with `events` events (1..=abi::MAX_MSI_EVENTS).
/// The kernel maps the function in the ITS with its own table of events,
/// paid by the caller's quota. The handle carries abi::OWNER_RIGHTS.
pub fn msi_create(
    resource: &Handle<Resource>,
    rid: u32,
    events: u32,
) -> Result<Handle<MsiDevice>, Error> {
    let x = call::<{ Call::MsiCreate.number() }>(&[resource.raw().0, rid.into(), events.into()])?;
    Ok(returned(&x))
}

/// msi_create of a pin holder (abi::MSI_NO_REQUESTER) through `resource`, a
/// system resource with DEVICE: an MSI device with no events, on a machine
/// with or without an ITS, which takes pins of objects that were cleaned at
/// their creation (`memory_cleaned`). The handle carries abi::OWNER_RIGHTS.
pub fn pin_holder_create(resource: &Handle<Resource>) -> Result<Handle<MsiDevice>, Error> {
    let args = [resource.raw().0, abi::MSI_NO_REQUESTER, 0];
    let x = call::<{ Call::MsiCreate.number() }>(&args)?;
    Ok(returned(&x))
}

/// debug_attach through a process handle with DEBUG: a debug session on the
/// process, with its notification on `channel` (NOTIFY) at `priority`. The
/// process goes on running until `debug_stop`.
pub fn debug_attach(
    process: &Handle<Process>,
    channel: &Handle<Channel>,
    priority: u8,
) -> Result<Handle<DebugSession>, Error> {
    let args = [process.raw().0, channel.raw().0, priority.into(), 0, 0];
    let x = call::<{ Call::DebugAttach.number() }>(&args)?;
    Ok(returned(&x))
}

/// debug_attach with `copy` as the object of the copies of pages, whose
/// handle has MAP_EXEC (abi::Call::DebugAttach).
pub fn debug_attach_with_copy(
    process: &Handle<Process>,
    channel: &Handle<Channel>,
    priority: u8,
    copy: &Handle<Memory>,
) -> Result<Handle<DebugSession>, Error> {
    let args = [
        process.raw().0,
        channel.raw().0,
        priority.into(),
        0,
        copy.raw().0,
    ];
    let x = call::<{ Call::DebugAttach.number() }>(&args)?;
    Ok(returned(&x))
}

fn debug_control(
    session: &Handle<DebugSession>,
    action: u64,
    thread: u64,
    flags: u64,
) -> Result<(), Error> {
    let args = [session.raw().0, action, thread, flags];
    call::<{ Call::DebugControl.number() }>(&args).map(drop)
}

/// Stops the process: returns once no thread of it runs in EL0.
pub fn debug_stop(session: &Handle<DebugSession>) -> Result<(), Error> {
    debug_control(session, abi::DEBUG_STOP, 0, 0)
}

/// Lets the process run on. `flags` are abi::DEBUG_ONLY or abi::DEBUG_PASS
/// for thread `thread`, 0 and 0 for all threads.
pub fn debug_resume(session: &Handle<DebugSession>, thread: u64, flags: u64) -> Result<(), Error> {
    debug_control(session, abi::DEBUG_RESUME, thread, flags)
}

/// debug_registers: the registers of thread `thread` of a stopped process
/// (abi::DEBUG_REGS_GET or SET) between it and the data of the caller's
/// message buffer. Returns the flags, abi::DEBUG_REGS_FP.
pub fn debug_registers(
    session: &Handle<DebugSession>,
    thread: u64,
    action: u64,
) -> Result<u64, Error> {
    let args = [session.raw().0, thread, action];
    Ok(call::<{ Call::DebugRegisters.number() }>(&args)?[1])
}

/// debug_memory: `action` (abi::DEBUG_MEM_READ and the others) at
/// `address` of the process, with a length or a page number `x3`.
pub fn debug_memory(
    session: &Handle<DebugSession>,
    action: u64,
    address: u64,
    x3: u64,
) -> Result<(), Error> {
    let args = [session.raw().0, action, address, x3];
    call::<{ Call::DebugMemory.number() }>(&args).map(drop)
}

/// object_info(DEBUG_EVENT): the event that waits, and where the process
/// stands.
pub fn debug_event(session: &Handle<DebugSession>) -> Result<abi::DebugEvent, Error> {
    let args = [session.raw().0, abi::INFO_DEBUG_EVENT, 0];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok(abi::DebugEvent::from_words([
        x[1], x[2], x[3], x[4], x[5], x[6],
    ]))
}

/// object_info(DEBUG_THREAD): the thread of the process with the smallest
/// number past `after`, if any.
pub fn debug_thread(
    session: &Handle<DebugSession>,
    after: u64,
) -> Result<Option<abi::DebugThread>, Error> {
    let args = [session.raw().0, abi::INFO_DEBUG_THREAD, after];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok((x[1] != 0).then(|| abi::DebugThread {
        number: x[1],
        state: abi::ThreadState::from_code(x[2]),
        priority: x[3],
        cpu: x[4],
    }))
}

/// object_info(DEBUG_MAPPING): the first mapping of the process that ends
/// past `address`, if any.
pub fn debug_mapping(
    session: &Handle<DebugSession>,
    address: u64,
) -> Result<Option<abi::DebugMapping>, Error> {
    let args = [session.raw().0, abi::INFO_DEBUG_MAPPING, address];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    Ok((x[2] != 0).then(|| abi::DebugMapping {
        start: x[1],
        pages: x[2],
        access: x[3],
        kind: x[4],
    }))
}

/// object_info(MSI) through the system resource with DEVICE: whether the
/// kernel delivers message interrupts on this machine at all.
pub fn msi_present(resource: &Handle<Resource>) -> Result<bool, Error> {
    let x = call::<{ Call::ObjectInfo.number() }>(&[resource.raw().0, abi::INFO_MSI, 0])?;
    Ok(x[1] != 0)
}

/// The binding of one event of an MSI device.
pub struct MsiBinding {
    pub binding: Handle<Interrupt>,
    /// The address and data the device writes: the MSI-X table entry of the
    /// event.
    pub address: u64,
    pub data: u64,
}

/// irq_bind of `event` of `device`, a handle with MANAGE: the LPI of the
/// event comes as notifications of `channel` (NOTIFY), bit 0 into a slot of
/// `priority`, on `cpu`. The LPI is edge-triggered and the kernel masks
/// nothing: the device or the vector's mask in its MSI-X table keeps it
/// quiet until the driver serves it. Returns the binding and the MSI
/// address and data for the device's table.
pub fn irq_bind_event(
    device: &Handle<MsiDevice>,
    event: u32,
    channel: &Handle<Channel>,
    priority: u8,
    cpu: u32,
) -> Result<MsiBinding, Error> {
    let args = [
        device.raw().0,
        event.into(),
        channel.raw().0,
        priority.into(),
        0,
        cpu.into(),
    ];
    let x = call::<{ Call::IrqBind.number() }>(&args)?;
    Ok(MsiBinding {
        binding: returned(&x),
        address: x[2],
        data: x[3],
    })
}

/// dma_pin: the MSI device (a handle with MANAGE) takes a reference to the memory
/// object (MAP_READ), so its frames stay out of the allocator as long as the device
/// lives or until `dma_unpin`, whatever becomes of the handles and mappings of the
/// object (spec 9). Returns the number of the pin, below abi::DMA_PINS_MAX.
/// The kernel does not check that the device only reads: a driver whose device
/// writes to the object checks MAP_WRITE on the handle it pins.
///
/// A driver that pins an object another program made closes its own handle
/// to it right after this call. The unpin queues the cleanup no higher than
/// the ceiling of the payer only where the pin is the last reference; a
/// handle closed after the unpin queues it at the level of the driver.
///
/// A device with events pins any object, cleaned or not, so such a pin
/// suits a device coherent with the caches alone, also on a board with an
/// ITS.
pub fn dma_pin(device: &Handle<MsiDevice>, memory: &Handle<Memory>) -> Result<u32, Error> {
    let x = call::<{ Call::DmaPin.number() }>(&[device.raw().0, memory.raw().0])?;
    Ok(x[1] as u32)
}

/// dma_unpin: gives back the pin `number`, or every pin for abi::DMA_UNPIN_ALL.
pub fn dma_unpin(device: &Handle<MsiDevice>, number: u64) -> Result<(), Error> {
    call::<{ Call::DmaUnpin.number() }>(&[device.raw().0, number]).map(drop)
}

/// object_info(DMA_PAGES): the addresses a device reads pages `first` to
/// `first + out.len() - 1` of the pin `number` at (1 to abi::DMA_PAGES_MAX of them),
/// one word each. Without an SMMU these are physical addresses.
pub fn dma_pages(
    device: &Handle<MsiDevice>,
    number: u32,
    first: u64,
    out: &mut [u64],
) -> Result<(), Error> {
    let args = [
        device.raw().0,
        abi::INFO_DMA_PAGES,
        number.into(),
        first,
        out.len() as u64,
    ];
    let x = call::<{ Call::ObjectInfo.number() }>(&args)?;
    for (i, word) in out.iter_mut().enumerate().take(x[1] as usize) {
        let mut bytes = [0; 8];
        msgbuf::read(i * 8, &mut bytes);
        *word = u64::from_le_bytes(bytes);
    }
    Ok(())
}

/// device_window_create through the system resource with DEVICE: a device
/// window over the physical range of `len` bytes from `addr`, rounded out
/// to whole pages, a memory object that touches no RAM and no device of
/// the kernel (spec 9). `mem_map` shows it R or RW as Device-nGnRE; the
/// handle carries abi::WINDOW_RIGHTS, without MAP_EXEC. Registers are read
/// and written with volatile accesses of their width. `flags` is 0 or
/// abi::WINDOW_WRITE_COMBINE, which maps the pages Normal Non-cacheable (a
/// prefetchable range only, never read by the program, spec 7.4, 9).
pub fn device_window_create(
    resource: &Handle<Resource>,
    addr: u64,
    len: u64,
    flags: u64,
) -> Result<Handle<Memory>, Error> {
    let x = call::<{ Call::DeviceWindowCreate.number() }>(&[resource.raw().0, addr, len, flags])?;
    Ok(returned(&x))
}

/// irq_bind through the system resource with DEVICE: the interrupts of
/// `line`, a shared line (spec 9), come as notifications of `channel`, a
/// handle with NOTIFY, bit 0 into a slot of `priority` with the label of
/// the handle, edge-triggered when `edge`, level-triggered otherwise. Each
/// one masks the line until `irq_ack`; the line is open at once. One
/// binding a line (BAD_STATE); the caller's quota pays for it. The handle
/// carries DUPLICATE, TRANSFER and MANAGE.
pub fn irq_bind(
    resource: &Handle<Resource>,
    line: u32,
    channel: &Handle<Channel>,
    priority: u8,
    edge: bool,
) -> Result<Handle<Interrupt>, Error> {
    irq_bind_on(resource, line, channel, priority, edge, 0)
}

/// irq_bind as above, with the interrupts routed to CPU `cpu` (spec 9).
pub fn irq_bind_on(
    resource: &Handle<Resource>,
    line: u32,
    channel: &Handle<Channel>,
    priority: u8,
    edge: bool,
    cpu: u32,
) -> Result<Handle<Interrupt>, Error> {
    let flags = if edge { TRIGGER_EDGE } else { 0 };
    let args = [
        resource.raw().0,
        line.into(),
        channel.raw().0,
        priority.into(),
        flags,
        cpu.into(),
    ];
    let x = call::<{ Call::IrqBind.number() }>(&args)?;
    Ok(returned(&x))
}

/// irq_bind of abi::LOG_LINE through `log`, a system resource with KSTATS, by
/// a caller with a device window (spec 9, 11): the kernel posts bit 0 into a
/// slot of `priority` of `view` (a handle of a channel with NOTIFY, whose
/// label the notification carries) when a record lands in the kernel log
/// that the driver has not taken. The binding is born masked and unarmed: the
/// first `irq_ack` arms it, once the driver has taken what the rings hold
/// (the kernel looks at the rings again then), and each notification masks it
/// until the next `irq_ack`. One binding in the system (BAD_STATE); a kernel
/// without the line answers INVALID_ARGS.
pub fn irq_bind_log(
    log: &Handle<Resource>,
    view: &Handle<Channel>,
    priority: u8,
) -> Result<Handle<Interrupt>, Error> {
    let args = [
        log.raw().0,
        abi::LOG_LINE,
        view.raw().0,
        priority.into(),
        0,
        0,
    ];
    let x = call::<{ Call::IrqBind.number() }>(&args)?;
    Ok(returned(&x))
}

/// irq_ack: the line an interrupt masked opens again, once the driver
/// served the device, cleared its source and read a register back (spec
/// 9, 13.5). PEER_CLOSED once the binding's channel closed.
pub fn irq_ack(irq: &Handle<Interrupt>) -> Result<(), Error> {
    call::<{ Call::IrqAck.number() }>(&[irq.raw().0]).map(drop)
}

/// mem_create: a memory object of `size` bytes, whole pages up to
/// abi::MAX_MEMORY, whose frames the kernel takes and zeroes before the
/// call returns (spec 7.3); the caller's quota pays for them, for the
/// nodes of their list and for the object's place. The handle carries
/// abi::MEMORY_RIGHTS.
pub fn mem_create(size: u64) -> Result<Handle<Memory>, Error> {
    let x = call::<{ Call::MemCreate.number() }>(&[size, 0])?;
    Ok(returned(&x))
}

/// mem_create with abi::MEM_LAZY: a memory object of `size` bytes whose
/// pages take their frames, and the caller's quota pays for them, when the
/// program first touches them or `mem_commit` names them (spec 7.3, kernel
/// decision lazy, 2026-12-21); only the nodes of its list are paid at once.
/// The handle carries abi::LAZY_MEMORY_RIGHTS, and the object maps only into
/// the caller's own address space. INVALID_ARGS from a kernel that does not
/// know the flag.
pub fn mem_create_lazy(size: u64) -> Result<Handle<Memory>, Error> {
    let x = call::<{ Call::MemCreate.number() }>(&[size, abi::MEM_LAZY])?;
    Ok(returned(&x))
}

/// mem_commit: takes the frames of the pages of the `len` bytes from byte
/// `offset` of the lazy object `memory` that have none, now, and charges
/// them to the caller's quota; NO_MEMORY, with nothing taken, when the quota
/// falls short for the whole range (abi::Call::MemCommit).
pub fn mem_commit(memory: &Handle<Memory>, offset: u64, len: u64) -> Result<(), Error> {
    call::<{ Call::MemCommit.number() }>(&[memory.raw().0, offset, len]).map(drop)
}

/// object_info(MEMORY_PRESENT): which of the pages `first` to
/// `first + count - 1` (1 to abi::PRESENT_PAGES_MAX) of the lazy object
/// `memory` have their frames, as bits (bit k of the word is page `first + k`),
/// and how many do.
pub fn memory_present(
    memory: &Handle<Memory>,
    first: u64,
    count: u64,
) -> Result<(u64, u64), Error> {
    let x = call::<{ Call::ObjectInfo.number() }>(&[
        memory.raw().0,
        abi::INFO_MEMORY_PRESENT,
        0,
        first,
        count,
    ])?;
    let mut bytes = [0; 8];
    msgbuf::read(0, &mut bytes);
    Ok((u64::from_le_bytes(bytes), x[1]))
}

/// mem_create with abi::MEM_CONTIGUOUS and `uncached` for abi::MEM_UNCACHED
/// (spec 7.3): one block of `size` bytes, a power of two of pages up to
/// abi::MAX_CONTIGUOUS_PAGES, aligned to its size, zeroed and out of the
/// data cache, through `resource`, a system resource with DEVICE. Returns
/// the handle, with abi::DMA_MEMORY_RIGHTS, and the block's physical
/// address, which a device's DMA takes.
pub fn mem_create_contiguous(
    size: u64,
    uncached: bool,
    resource: &Handle<Resource>,
) -> Result<(Handle<Memory>, u64), Error> {
    let flags = abi::MEM_CONTIGUOUS | if uncached { abi::MEM_UNCACHED } else { 0 };
    let x = call::<{ Call::MemCreate.number() }>(&[size, flags, resource.raw().0])?;
    Ok((returned(&x), x[2]))
}

/// mem_create with abi::MEM_CLEANED (spec 7.3): `size` bytes of whole pages
/// that lie anywhere, each zeroed and out of the data cache before the
/// handle exists, so that a device which reads past the cache sees zeros.
/// The handle carries abi::DMA_MEMORY_RIGHTS. The program keeps the cache
/// in order from then on (`rt::dma`).
pub fn mem_create_cleaned(size: u64) -> Result<Handle<Memory>, Error> {
    let x = call::<{ Call::MemCreate.number() }>(&[size, abi::MEM_CLEANED])?;
    Ok(returned(&x))
}

/// mem_map: shows `len` bytes of `memory` from byte `offset` at `addr` of
/// `process`, a handle with MANAGE, with `access` (spec 7.4): R needs
/// MAP_READ, RW MAP_WRITE as well, RX MAP_EXEC as well. The pages of the
/// range must be free there: no mapping and no message buffer of a thread.
/// The process pays for the table of its mappings and for the tables of
/// its space, whoever maps into it; the mapping keeps the object alive
/// until it goes.
pub fn mem_map(
    process: &Handle<Process>,
    memory: &Handle<Memory>,
    offset: u64,
    len: u64,
    addr: usize,
    access: Access,
) -> Result<(), Error> {
    let args = [
        process.raw().0,
        memory.raw().0,
        offset,
        len,
        addr as u64,
        access.raw(),
    ];
    call::<{ Call::MemMap.number() }>(&args).map(drop)
}

/// mem_unmap: the `len` bytes from `addr`, whole pages inside one mapping
/// of `process`, go (spec 7.4); the pages on either side stay mapped, as
/// entries of their own. LIMIT_REACHED when the table lacks the places for
/// them.
///
/// # Safety
/// Nothing the caller uses lies in the mapping, when it is the caller's
/// own.
pub unsafe fn mem_unmap(process: &Handle<Process>, addr: usize, len: u64) -> Result<(), Error> {
    call::<{ Call::MemUnmap.number() }>(&[process.raw().0, addr as u64, len]).map(drop)
}

/// mem_protect: the `len` bytes from `addr`, whole pages inside one
/// mapping of `process`, get `access` (Access::None leaves EL0 no access
/// and keeps the pages), within the rights the object was mapped with
/// (spec 7.4). The pages on either side stay as they were, as entries of
/// their own; LIMIT_REACHED when the table lacks the places for them. A program that wrote code through another
/// mapping, one with write access, calls it with RX on the mapping the
/// code runs from, so that the instruction cache sees the code there
/// (spec 7.4); its own `ic ivau` at the address of the write is not
/// enough. CTR_EL0.DIC = 1 does not lift this rule: on Neoverse N1 r3p0
/// to r4p0 (erratum 1542419) a program that trusts the bit can run stale
/// code, and the call makes the instruction cache coherent and drops the
/// TLB entries of the range on every CPU.
///
/// # Safety
/// Nothing the caller uses in the mapping needs an access `access` takes
/// away, when it is the caller's own.
pub unsafe fn mem_protect(
    process: &Handle<Process>,
    addr: usize,
    len: u64,
    access: Access,
) -> Result<(), Error> {
    let args = [process.raw().0, addr as u64, len, access.raw()];
    call::<{ Call::MemProtect.number() }>(&args).map(drop)
}

/// debug_write: up to abi::INLINE_MAX bytes to the console through the
/// system resource with DEBUG; returns their count. More bytes fail with
/// INVALID_ARGS, as the kernel would fail them.
pub fn debug_write(resource: &Handle<Resource>, bytes: &[u8]) -> Result<usize, Error> {
    if bytes.len() > abi::INLINE_MAX {
        return Err(Error::InvalidArgs);
    }
    let mut args = [0; 10];
    args[0] = resource.raw().0;
    args[1] = bytes.len() as u64;
    args[2..].copy_from_slice(&abi::inline_words(bytes));
    let x = call::<{ Call::DebugWrite.number() }>(&args)?;
    Ok(x[1] as usize)
}

/// channel_create: a channel whose slot of label 0 has `priority` (1-63,
/// no higher than the caller's ceiling). The handle carries SEND, NOTIFY,
/// RECEIVE, DUPLICATE and TRANSFER (abi::CHANNEL_RIGHTS).
pub fn channel_create(priority: u8) -> Result<Handle<Channel>, Error> {
    let x = call::<{ Call::CreateChannel.number() }>(&[priority.into()])?;
    Ok(returned(&x))
}

/// channel_create with the flag `abi::CHANNEL_WAIT`: a wait channel (spec
/// 6.5). Its slots order the queue of the channel and give a timer its
/// level, and never lend their priority to the receiver (spec 6.6). Every
/// channel a POSIX thread waits on is made this way.
pub fn channel_create_wait(priority: u8) -> Result<Handle<Channel>, Error> {
    let x = call::<{ Call::CreateChannel.number() }>(&[priority.into(), abi::CHANNEL_WAIT])?;
    Ok(returned(&x))
}

/// notify: `bits` go into the channel's slot of label 0 (spec 6.5), ORed
/// with those not yet received; a receiver that waits above the caller
/// runs before the call returns. Bit 63 is the kernel's (INVALID_ARGS);
/// PEER_CLOSED once no handle with RECEIVE is left.
pub fn notify(channel: &Handle<Channel>, bits: u64) -> Result<(), Error> {
    call::<{ Call::Notify.number() }>(&[channel.raw().0, bits]).map(drop)
}

/// What `receive` took (spec 6.1, 6.5): a notification, or a request with
/// its bytes 0-63, the handles it brought and the token that answers it. A
/// request of more than 64 bytes lies whole in the thread's message buffer
/// (`msgbuf`).
#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    Notification {
        source: Source,
        label: u64,
        bits: u64,
        count: u32,
    },
    Message {
        /// The label of the handle the request came through, 0 for none.
        label: u64,
        len: usize,
        /// The handles the request brought; those not taken close with it.
        handles: Incoming,
        token: Token,
        /// Bytes 0-63 as abi::inline_words packs them, zero past `len`.
        words: [u64; 8],
    },
}

/// The token of a request `receive` took (spec 6.1, 13.2): the right to
/// answer it once, from any thread of the process. It is neither `Copy`
/// nor `Clone`, and `reply` takes it, so a second reply does not build.
#[derive(Debug, PartialEq, Eq)]
pub struct Token(u64);

// Token is not Clone, and so not Copy (spec 13.2): were it Clone, the
// path below would name two impls of the trait, and the crate would not
// build.
const _: fn() = || {
    trait AmbiguousIfClone<A> {
        fn some_item() {}
    }
    impl<T> AmbiguousIfClone<()> for T {}
    #[allow(dead_code)]
    struct IsClone;
    impl<T: Clone> AmbiguousIfClone<IsClone> for T {}
    let _ = <Token as AmbiguousIfClone<_>>::some_item;
};

impl Token {
    /// The value the kernel knows the token by, for tests that hand the
    /// kernel values it must refuse.
    pub const fn raw(&self) -> u64 {
        self.0
    }

    /// reply: `bytes`, up to abi::MESSAGE_MAX, go to the client, whose
    /// send returns them (spec 6.1): bytes 0-63 in x2-x9, the rest through
    /// the message buffers. The call never waits. BAD_STATE when the token
    /// names no request that waits for this process's reply, PEER_CLOSED
    /// when its client ended while it waited. More bytes fail with
    /// INVALID_ARGS, as the kernel would fail them.
    pub fn reply(self, bytes: &[u8]) -> Result<(), Error> {
        self.reply_handles(bytes, Outgoing::new())
            .map_err(|r| r.error)
    }

    /// reply with `handles` as well, an `Outgoing` or an array of at most
    /// abi::MESSAGE_HANDLES, each with TRANSFER: they move into the
    /// client's table with their rights and labels (spec 6.1). They leave
    /// the caller's table when the call succeeds, and when it fails with
    /// PEER_CLOSED, LIMIT_REACHED or NO_MEMORY; with the last two the table
    /// of the client had no room for them, and its send fails the same
    /// way. On any other error they stay, and come back in `Refused::back`;
    /// but for BAD_STATE, the kernel refused the message before it reached
    /// the request, which still waits, and the token comes back in
    /// `Refused::token`.
    pub fn reply_handles(self, bytes: &[u8], handles: impl Into<Outgoing>) -> Result<(), Refused> {
        let handles = handles.into();
        let result = message_regs(self.0, bytes, handles.values(), 0)
            .and_then(|args| call::<{ Call::Reply.number() }>(&args));
        match result {
            Ok(_) => {
                handles.sent();
                Ok(())
            }
            Err(error) => {
                let waits = error.keeps_handles() && error != Error::BadState;
                let mut refused = Refused::of(error, handles);
                refused.token = waits.then_some(self);
                Err(refused)
            }
        }
    }
}

/// Token::reply_receive, below.
impl Token {
    /// A second value for the same token, for the one thing a caller does
    /// with a token its call used: a reply that fails with BAD_STATE when the
    /// kernel used the token up, and reaches the request when the kernel
    /// refused the call before it did (`service::Owed`).
    pub const fn again(&self) -> Token {
        Token(self.0)
    }

    /// reply with `bytes`, up to abi::MESSAGE_MAX and no handles, and then
    /// receive on `channel`, a handle with RECEIVE, in one entry into the
    /// kernel (`Call::ReplyReceive`): the thread does not come back to its
    /// own code between the two, so a server whose budget is gone does not
    /// wait at its low level for the CPU between a reply and its next
    /// request. What comes back is what `receive` returns. A reply the
    /// client could not take (PEER_CLOSED) goes on to the receive; with
    /// BAD_STATE, the token named no request that waited, the call receives
    /// as `receive` does. Any other error is the call's: the reply, or the
    /// receive after it, failed with it.
    pub fn reply_receive(self, channel: &Handle<Channel>, bytes: &[u8]) -> Result<Received, Error> {
        self.reply_receive_handles(channel, bytes, Outgoing::new())
    }

    /// `reply_receive` that also returns the level the request or the
    /// notification lends (`receive_lent`).
    pub fn reply_receive_lent(
        self,
        channel: &Handle<Channel>,
        bytes: &[u8],
    ) -> Result<(Received, u8), Error> {
        self.reply_receive_handles_lent(channel, bytes, Outgoing::new())
    }

    /// reply_receive with `handles` in the reply, an `Outgoing` of at most
    /// abi::MESSAGE_HANDLES, each with TRANSFER: they move as `reply_handles`
    /// moves them. The kernel checks the message and its handles before it
    /// replies, and nothing changes when a check fails; the handles then stay
    /// in the caller's table and close here, with the error as the call's
    /// result (INVALID_ARGS, BAD_HANDLE, WRONG_TYPE, ACCESS_DENIED). The
    /// error of a reply that went as far as it could (LIMIT_REACHED and
    /// NO_MEMORY, the client's table had no room) is the call's too, and the
    /// handles are gone; with PEER_CLOSED the receive follows.
    ///
    /// On an error x1 of the call says which half failed (`reply_receive_took_handles`): when
    /// the reply went (the error is the receive half's) its handles are the client's and are
    /// never closed here; when nothing happened they close here unless the error is one that
    /// took them (`Error::keeps_handles`).
    pub fn reply_receive_handles(
        self,
        channel: &Handle<Channel>,
        bytes: &[u8],
        handles: Outgoing,
    ) -> Result<Received, Error> {
        self.reply_receive_with(channel, bytes, handles, received, receive)
    }

    /// `reply_receive_handles` that also returns the level the request or
    /// the notification lends (`receive_lent`).
    pub fn reply_receive_handles_lent(
        self,
        channel: &Handle<Channel>,
        bytes: &[u8],
        handles: Outgoing,
    ) -> Result<(Received, u8), Error> {
        self.reply_receive_with(channel, bytes, handles, received_lent, receive_lent)
    }

    /// The call of `reply_receive_handles` and its `_lent` form: `decode`
    /// reads the registers the call left, and `receive` is the plain receive
    /// that follows a reply the kernel refused for its token.
    #[inline(always)]
    fn reply_receive_with<R>(
        self,
        channel: &Handle<Channel>,
        bytes: &[u8],
        handles: Outgoing,
        decode: fn([u64; 12]) -> Result<R, Error>,
        receive: fn(&Handle<Channel>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        if bytes.len() > MESSAGE_MAX {
            return Err(Error::InvalidArgs);
        }
        let Ok(regs) = message_regs(self.0, bytes, handles.values(), 0) else {
            return Err(Error::InvalidArgs);
        };
        let mut x = [0; 12];
        x[..10].copy_from_slice(&regs);
        x[10] = channel.raw().0;
        // SAFETY: reply_receive uses no memory of the program but its own
        // message buffer; it reads x0-x10 and writes x0-x11 only.
        unsafe { trap::<{ Call::ReplyReceive.number() }, true>(&mut x) };
        let result = decode(x);
        // x1 of an error says which half failed (abi::Call::ReplyReceive): 0, nothing
        // happened (BAD_STATE is the reply's: the token named no request that waited, and the
        // call receives as `receive` does); 1, the reply went and its handles are gone.
        let half = x[1];
        match &result {
            Err(e) if !reply_receive_took_handles(half, *e) => {}
            _ => handles.sent(),
        }
        match result {
            Err(Error::BadState) if half == 0 => receive(channel),
            r => r,
        }
    }
}

/// Whether the handles of the reply of a `reply_receive` that failed with `error` are gone: x1 of
/// the error is 1 (the reply was delivered, the error is the receive half's) or the error is one
/// that takes the handles (`Error::keeps_handles`, as for `reply`). With x1 = 0 and an error that
/// keeps them, they stay with the caller.
pub const fn reply_receive_took_handles(x1: u64, error: Error) -> bool {
    x1 == 1 || !error.keeps_handles()
}

/// A send or a reply with handles that failed (spec 6.1): its error, and
/// the handles when they stayed in the caller's table
/// (abi::Error::keeps_handles). Handles that did not come back are gone.
/// A reply the kernel refused before it reached the request gives its
/// token back too: the client still waits, and the caller answers it
/// another way.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    pub error: Error,
    pub back: Option<Outgoing>,
    /// For a reply only: the token of the request that still waits.
    pub token: Option<Token>,
}

impl Refused {
    /// The refusal of a call that failed with `error` and had `handles` in
    /// its message.
    fn of(error: Error, handles: Outgoing) -> Refused {
        let back = if error.keeps_handles() {
            Some(handles)
        } else {
            handles.sent();
            None
        };
        Refused {
            error,
            back,
            token: None,
        }
    }
}

/// What `send` returns (spec 6.1): the reply's length, the handles it
/// brought, and its bytes 0-63 as abi::inline_words packs them, zero past
/// `len`. A reply of more than 64 bytes lies whole in the thread's message
/// buffer (`msgbuf`).
#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    pub len: usize,
    /// The handles the reply brought; those not taken close with it.
    pub handles: Incoming,
    pub words: [u64; 8],
}

impl Reply {
    /// The bytes of the reply in `buffer`: from x2-x9, or from the message
    /// buffer when they are more than 64 (`send` put them all there). Read
    /// them before the thread's next call that carries a message.
    pub fn bytes<'a>(&self, buffer: &'a mut [u8; MESSAGE_MAX]) -> &'a [u8] {
        let bytes = &mut buffer[..self.len.min(MESSAGE_MAX)];
        if self.len <= INLINE_MAX {
            bytes.copy_from_slice(&abi::inline_bytes(&self.words)[..self.len]);
        } else {
            msgbuf::read(0, bytes);
        }
        bytes
    }
}

/// x0-x9 of a message of `bytes` and `handles` through `target`, a channel
/// or a token, with `flags` in its description: bytes 0-63 in x2-x9, and
/// the rest, written into the message buffer at their offsets, with the
/// values of the handles (msgbuf::put_handles). INVALID_ARGS for more than
/// abi::MESSAGE_MAX bytes or abi::MESSAGE_HANDLES handles.
fn message_regs(
    target: u64,
    bytes: &[u8],
    handles: &[abi::Handle],
    flags: u64,
) -> Result<Regs, Error> {
    if bytes.len() > MESSAGE_MAX || handles.len() > MESSAGE_HANDLES {
        return Err(Error::InvalidArgs);
    }
    let (inline, rest) = bytes.split_at(bytes.len().min(INLINE_MAX));
    // A short message without handles touches no memory of the buffer.
    if !rest.is_empty() {
        msgbuf::write(INLINE_MAX, rest);
    }
    if !handles.is_empty() {
        msgbuf::put_handles(handles);
    }
    let mut x = [0; 10];
    x[0] = target;
    x[1] = bytes.len() as u64 | (handles.len() as u64) << HANDLES_SHIFT | flags;
    x[2..].copy_from_slice(&abi::inline_words(inline));
    Ok(x)
}

/// After a message of `len` bytes came in x2-x9 as `words`: one of more
/// than 64 bytes gets its bytes 0-63 into the message buffer too, where
/// the kernel put the rest (spec 6.2).
fn keep_whole(len: usize, words: &[u64; 8]) {
    if len > INLINE_MAX {
        msgbuf::write(0, &abi::inline_bytes(words));
    }
}

/// send: the request `bytes`, up to abi::MESSAGE_MAX, through `channel`,
/// a handle with SEND, with or without a label, and the wait for its reply
/// (spec 6.1): bytes 0-63 go in x2-x9, the rest through the message
/// buffers. The request waits by the caller's effective priority, and the
/// receiver works at that priority until it answers (spec 6.6).
/// PEER_CLOSED once the channel closed or when the service ended before
/// its reply, BAD_STATE when the thread's count of requests ran out; more
/// bytes fail with INVALID_ARGS.
pub fn send(channel: &Handle<Channel>, bytes: &[u8]) -> Result<Reply, Error> {
    send_with(channel, bytes, &[], 0)
}

/// send with abi::NO_WAIT: WOULD_BLOCK when no thread waits in receive on
/// the channel. A request a receiver took waits for its reply all the
/// same.
pub fn try_send(channel: &Handle<Channel>, bytes: &[u8]) -> Result<Reply, Error> {
    send_with(channel, bytes, &[], abi::NO_WAIT)
}

/// send with `handles` as well, an `Outgoing` or an array of at most
/// abi::MESSAGE_HANDLES, each with TRANSFER, none of them `channel`: they
/// move into the receiver's table with their rights and labels (spec
/// 6.1), and the reply may bring handles back. They leave the caller's
/// table when the call succeeds, and when it fails with INTERRUPTED, PEER_CLOSED,
/// LIMIT_REACHED or NO_MEMORY, the last two when the receiver's table or
/// the reply's had no room for them; on any other error they stay, and
/// come back in `Refused::back`.
pub fn send_handles(
    channel: &Handle<Channel>,
    bytes: &[u8],
    handles: impl Into<Outgoing>,
) -> Result<Reply, Refused> {
    send_moving(channel, bytes, handles.into(), 0)
}

/// send_handles with abi::NO_WAIT: WOULD_BLOCK, with the handles back,
/// when no thread waits in receive on the channel.
pub fn try_send_handles(
    channel: &Handle<Channel>,
    bytes: &[u8],
    handles: impl Into<Outgoing>,
) -> Result<Reply, Refused> {
    send_moving(channel, bytes, handles.into(), abi::NO_WAIT)
}

fn send_moving(
    channel: &Handle<Channel>,
    bytes: &[u8],
    handles: Outgoing,
    flags: u64,
) -> Result<Reply, Refused> {
    match send_with(channel, bytes, handles.values(), flags) {
        Ok(reply) => {
            handles.sent();
            Ok(reply)
        }
        Err(error) => Err(Refused::of(error, handles)),
    }
}

fn send_with(
    channel: &Handle<Channel>,
    bytes: &[u8],
    handles: &[abi::Handle],
    flags: u64,
) -> Result<Reply, Error> {
    let args = message_regs(channel.raw().0, bytes, handles, flags)?;
    // The wait of a service's step for the answer is counted apart from
    // its own work (`service::waited`): the callee's steps carry their own
    // limits.
    #[cfg(feature = "step-stats")]
    let began = crate::time::now();
    #[cfg(feature = "send-stats")]
    let sent_at = crate::time::now();
    let sent = call::<{ Call::Send.number() }>(&args);
    #[cfg(feature = "send-stats")]
    send_stats::note(channel.raw().0, crate::time::now().saturating_sub(sent_at));
    #[cfg(feature = "step-stats")]
    crate::service::waited(crate::time::now().saturating_sub(began));
    #[cfg(feature = "check-retries")]
    crate::retries::note(&sent);
    reply_of(sent?)
}

/// The sends of the program counted and the longest one timed (feature `send-stats`, for the
/// probes of the budgets: a transaction of several requests is told by its requests).
#[cfg(feature = "send-stats")]
pub mod send_stats {
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    static COUNT: AtomicU64 = AtomicU64::new(0);
    static LONGEST: AtomicU64 = AtomicU64::new(0);
    static WATCHED: AtomicU64 = AtomicU64::new(0);
    static ALL: AtomicU64 = AtomicU64::new(0);
    static TARGET: AtomicU64 = AtomicU64::new(0);
    static DONE_AT: AtomicU64 = AtomicU64::new(0);

    /// Counts the sends of every thread from now on, and notes the counter of the time when the
    /// `target`-th has been answered (`done_at`): the end of a queue of `target` requests.
    pub fn count_all(target: u64) {
        ALL.store(0, Relaxed);
        DONE_AT.store(0, Relaxed);
        TARGET.store(target, Relaxed);
    }

    /// The counter of the time when the target of `count_all` was reached, 0 before.
    pub fn done_at() -> u64 {
        DONE_AT.load(Relaxed)
    }

    /// Counts only the sends through the channel handle `raw` (the other threads of the
    /// program send too).
    pub fn watch(raw: u64) {
        WATCHED.store(raw, Relaxed);
    }

    pub(super) fn note(raw: u64, ticks: u64) {
        let all = ALL.fetch_add(1, Relaxed) + 1;
        if all == TARGET.load(Relaxed) {
            DONE_AT.store(crate::time::now(), Relaxed);
        }
        if raw == WATCHED.load(Relaxed) {
            COUNT.fetch_add(1, Relaxed);
            LONGEST.fetch_max(ticks, Relaxed);
        }
    }

    /// The sends made so far, and the longest in ticks since the last `reset`.
    pub fn read() -> (u64, u64) {
        (COUNT.load(Relaxed), LONGEST.load(Relaxed))
    }

    /// Zeroes the longest (the count goes on).
    pub fn reset_longest() {
        LONGEST.store(0, Relaxed);
    }
}

fn reply_of(x: Regs) -> Result<Reply, Error> {
    let mut words = [0; 11];
    words[..9].copy_from_slice(&x[1..]);
    let m = Message::from_words(words);
    keep_whole(m.len, &m.words);
    Ok(Reply {
        len: m.len,
        handles: Incoming::from_buffer(m.handles),
        words: m.words,
    })
}

/// The HEARTBEAT of a service to init (`service::Beat`): a `send` whose wait
/// under step-stats is told in two. Init answers with its counter
/// (proto_init::heartbeat_reply); until it the wait is the service's wait for
/// init, which `service::waited` counts and `xtask` holds under
/// CALL_WAIT_MAX, and from it the service waits to run again, preempted by
/// the levels above its own (`service::preempted`: term I of its response
/// time, no limit). A reply with no counter, or one out of the span of the
/// send, counts whole as the wait for init.
pub(crate) fn send_beat(
    channel: &Handle<Channel>,
    bytes: &[u8],
    me: Option<Handle<Thread>>,
) -> Result<Reply, Error> {
    let named = me.as_ref().map(|me| [abi::Handle(me.raw().0)]);
    let handles = named.as_ref().map_or(&[][..], |h| &h[..]);
    let args = message_regs(channel.raw().0, bytes, handles, 0)?;
    #[cfg(feature = "step-stats")]
    let began = crate::time::now();
    let sent = call::<{ Call::Send.number() }>(&args);
    // A handle the call moved is no longer this thread's; one it left stays and closes here.
    if let Some(me) = me
        && !sent.is_err_and(|error| error.keeps_handles())
    {
        core::mem::forget(me);
    }
    #[cfg(feature = "step-stats")]
    let ended = crate::time::now();
    let reply = match sent.and_then(reply_of) {
        Ok(reply) => reply,
        Err(error) => {
            // The wait is the wait for init whatever came back.
            #[cfg(feature = "step-stats")]
            crate::service::waited(ended.saturating_sub(began));
            return Err(error);
        }
    };
    #[cfg(feature = "step-stats")]
    {
        let mut buffer = [0; MESSAGE_MAX];
        let at = match proto_init::heartbeat_counter(reply.bytes(&mut buffer)) {
            Some(at) if (began..=ended).contains(&at) => {
                crate::service::divided();
                at
            }
            _ => ended,
        };
        crate::service::waited(at - began);
        crate::service::preempted(ended - at);
    }
    Ok(reply)
}

/// receive: waits until the channel has something and takes it. The caller
/// works at the priority of the notification or of the client it took,
/// under its ceiling, until its next receive or, for a request, its reply
/// with the token (spec 6.6). PEER_CLOSED when the last handle with
/// RECEIVE goes while the caller waits.
/// An enabled pending upcall within an entry deferral returns INTERRUPTED
/// before consuming a notification or request. `try_receive` still polls.
pub fn receive(channel: &Handle<Channel>) -> Result<Received, Error> {
    let got = received(receive_regs(channel, 0));
    #[cfg(feature = "check-retries")]
    crate::retries::note(&got);
    got
}

/// receive with abi::NO_WAIT: WOULD_BLOCK when the channel has nothing.
pub fn try_receive(channel: &Handle<Channel>) -> Result<Received, Error> {
    received(receive_regs(channel, abi::NO_WAIT))
}

/// `receive` that also returns the level the kernel tells in bits 32-37 of
/// x1 (spec 6.6, abi::LEVEL_SHIFT): for a request the lower of the client's
/// level at the meeting (for a client whose budget ended in its `send`, the
/// level it sent at) and the ceiling of the caller's process, for a
/// notification of a channel that lends the same for its slot, 0 for the
/// notification of a wait channel.
pub fn receive_lent(channel: &Handle<Channel>) -> Result<(Received, u8), Error> {
    let got = received_lent(receive_regs(channel, 0));
    #[cfg(feature = "check-retries")]
    crate::retries::note(&got);
    got
}

/// `try_receive` that also returns the level (`receive_lent`).
pub fn try_receive_lent(channel: &Handle<Channel>) -> Result<(Received, u8), Error> {
    received_lent(receive_regs(channel, abi::NO_WAIT))
}

/// receive with `flags`: x0-x11 as the kernel left them; the call is said to
/// change x0-x11 (spec 11).
#[inline(always)]
fn receive_regs(channel: &Handle<Channel>, flags: u64) -> [u64; 12] {
    let mut x = [0; 12];
    x[0] = channel.raw().0;
    x[1] = flags;
    // SAFETY: receive uses no memory of the program; it writes x0-x11 only.
    unsafe { trap::<{ Call::Receive.number() }, true>(&mut x) };
    x
}

/// Decodes the receive registers, retaining the complete message and handles,
/// with the level of bits 32-37 of x1.
#[inline(always)]
fn received_lent(x: [u64; 12]) -> Result<(Received, u8), Error> {
    if let Some(e) = Error::from_code(x[0]) {
        return Err(strict::<{ Call::Receive.number() }>(e));
    }
    let words: [u64; 11] = x[1..].try_into().expect("x1-x11");
    if Source::from_code((words[0] >> SOURCE_SHIFT) & 0xF) == Source::Message {
        let m = Message::from_words(words);
        keep_whole(m.len, &m.words);
        return Ok((
            Received::Message {
                label: m.label,
                len: m.len,
                handles: Incoming::from_buffer(m.handles),
                token: Token(m.token),
                words: m.words,
            },
            m.level,
        ));
    }
    let Notification {
        source,
        label,
        bits,
        count,
        level,
    } = Notification::from_words(words);
    Ok((
        Received::Notification {
            source,
            label,
            bits,
            count,
        },
        level,
    ))
}

/// Decodes the receive registers, with no look at the level. It repeats
/// `received_lent` on purpose: a plain `receive` that went through the
/// tuple of `received_lent` and dropped the level cost 115 more ticks on
/// the round trip of rt, from copying the larger result.
#[inline(always)]
fn received(x: [u64; 12]) -> Result<Received, Error> {
    if let Some(e) = Error::from_code(x[0]) {
        return Err(strict::<{ Call::Receive.number() }>(e));
    }
    let words: [u64; 11] = x[1..].try_into().expect("x1-x11");
    if Source::from_code((words[0] >> SOURCE_SHIFT) & 0xF) == Source::Message {
        let m = Message::from_words(words);
        keep_whole(m.len, &m.words);
        return Ok(Received::Message {
            label: m.label,
            len: m.len,
            handles: Incoming::from_buffer(m.handles),
            token: Token(m.token),
            words: m.words,
        });
    }
    let Notification {
        source,
        label,
        bits,
        count,
        ..
    } = Notification::from_words(words);
    Ok(Received::Notification {
        source,
        label,
        bits,
        count,
    })
}

/// Measurement-only receive, stamped immediately after the returning SVC.
/// The stamp belongs to this result, so nested receives cannot overwrite it.
/// Kernel receive and idle before its return are outside this interval.
#[cfg(feature = "step-stats")]
pub fn receive_measured(channel: &Handle<Channel>) -> (u64, Result<Received, Error>) {
    let (began, result) = receive_measured_lent(channel);
    (began, result.map(|(r, _)| r))
}

/// `receive_measured` that also returns the level (`receive_lent`).
#[cfg(feature = "step-stats")]
pub fn receive_measured_lent(channel: &Handle<Channel>) -> (u64, Result<(Received, u8), Error>) {
    let mut x = [0; 12];
    x[0] = channel.raw().0;
    #[cfg(feature = "count-calls")]
    CALLS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let began: u64;
    // SAFETY: the same Receive ABI as trap; x12 is additionally declared
    // clobbered for the counter stamp. No program memory is read by the SVC.
    unsafe {
        asm!(
            "svc #{n}",
            "isb",
            "mrs x12, cntvct_el0",
            n = const Call::Receive.number(),
            inout("x0") x[0],
            inout("x1") x[1],
            inout("x2") x[2],
            inout("x3") x[3],
            inout("x4") x[4],
            inout("x5") x[5],
            inout("x6") x[6],
            inout("x7") x[7],
            inout("x8") x[8],
            inout("x9") x[9],
            lateout("x10") x[10],
            lateout("x11") x[11],
            lateout("x12") began,
            options(nostack),
        );
    }
    (began, received_lent(x))
}

/// clock_now: nanoseconds on the counter's scale (spec 10), rounded down;
/// the scale of the deadlines of `timer_set`. A program may read the
/// counter itself (`time::now`) and convert it the same way
/// (`time::ticks_to_ns`).
pub fn clock_now() -> Result<u64, Error> {
    let x = call::<{ Call::ClockNow.number() }>(&[])?;
    Ok(x[1])
}

/// timer_create: a timer on `channel`, a handle with RECEIVE, whose
/// notifications have `priority` (1-63, no higher than the caller's
/// ceiling) and the label of the handle (spec 10). It is not armed. The
/// caller's quota pays for it, and it holds one of the channel's slots
/// until it goes; a process pays for abi::MAX_TIMERS at most
/// (LIMIT_REACHED). The handle carries DUPLICATE, TRANSFER and MANAGE.
pub fn timer_create(channel: &Handle<Channel>, priority: u8) -> Result<Handle<Timer>, Error> {
    let x = call::<{ Call::TimerCreate.number() }>(&[channel.raw().0, priority.into()])?;
    Ok(returned(&x))
}

/// timer_set: the timer fires at `deadline`, nanoseconds on the scale of
/// `clock_now`, never before: bit 0 goes into its slot, and `receive`
/// reports it as a notification of a timer. A deadline that passed fires
/// in the call itself; a timer that was armed moves to the new deadline.
/// A notification the timer posted before stays pending when it moves, so
/// a caller that has to tell an expiry of the earlier deadline from one of
/// the new looks at the clock (`rt::time::reached`).
/// PEER_CLOSED once the channel closed.
pub fn timer_set(timer: &Handle<Timer>, deadline: u64) -> Result<(), Error> {
    call::<{ Call::TimerSet.number() }>(&[timer.raw().0, deadline]).map(drop)
}

/// timer_cancel: the timer is armed no more; what it posted already stays
/// in its slot. A timer that is not armed is left as it is.
pub fn timer_cancel(timer: &Handle<Timer>) -> Result<(), Error> {
    call::<{ Call::TimerCancel.number() }>(&[timer.raw().0]).map(drop)
}

#[cfg(test)]
mod lent_tests {
    use super::*;

    /// A result of `receive` with the level in bits 32-37 of x1 gives the
    /// same `Received` as one without it, and the level beside it.
    #[test]
    fn received_gives_the_level_beside_the_message() {
        let message = |level: u64| {
            let mut x = [0u64; 12];
            // No handles: dropping an `Incoming` that holds some makes calls,
            // which the host cannot make.
            x[1] = 3 | level << abi::LEVEL_SHIFT;
            x[2] = 0x0102_0304;
            x[10] = 0xBEE;
            x[11] = 7 << 16 | 1;
            x
        };
        let (plain, level) = received_lent(message(0)).expect("a message");
        assert_eq!(level, 0);
        for told in [1, 28, 63] {
            let (got, level) = received_lent(message(told)).expect("a message");
            assert_eq!(got, plain);
            assert_eq!(u64::from(level), told);
            assert_eq!(received(message(told)).expect("a message"), plain);
        }
        let mut x = [0u64; 12];
        x[1] = (Source::Timer.code() << SOURCE_SHIFT) | 31 << abi::LEVEL_SHIFT;
        x[2] = 1;
        x[3] = 2;
        let (got, level) = received_lent(x).expect("a notification");
        assert_eq!(level, 31);
        assert_eq!(
            got,
            Received::Notification {
                source: Source::Timer,
                label: 0,
                bits: 1,
                count: 2,
            }
        );
    }

    /// An error reads x0 alone: the half that failed in x1 of a
    /// `reply_receive` stays a bare 0 or 1.
    #[test]
    fn an_error_ignores_the_level_bits() {
        let mut x = [0u64; 12];
        x[0] = Error::PeerClosed.code();
        x[1] = 1;
        assert_eq!(received_lent(x).err(), Some(Error::PeerClosed));
        assert!(reply_receive_took_handles(x[1], Error::PeerClosed));
        assert!(!reply_receive_took_handles(0, Error::BadHandle));
    }
}
