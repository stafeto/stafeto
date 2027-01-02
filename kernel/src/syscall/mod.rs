// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! System calls (spec 11): `svc #number` at EL0 with the number from
//! abi::Call, arguments in x0-x9. On success x0 is 0 and the call's values
//! follow in x1 and up; on an error x0 holds the code and no other register
//! changes, but for x1 of `reply_receive`, which says which half failed. Every call checks in one order, so that a call with several
//! bad arguments fails the same way each time: values that need no lookup
//! (INVALID_ARGS); handles in the order of the arguments (BAD_HANDLE, then
//! WRONG_TYPE, then ACCESS_DENIED for missing rights); priority ceilings
//! (ACCESS_DENIED); the state of objects (BAD_STATE); values checked
//! against an object, such as a page that is mapped already
//! (INVALID_ARGS); resources (NO_MEMORY, LIMIT_REACHED), in the order the
//! call occupies them and a limit that needs no allocation first. The
//! kernel never reads or writes memory of a program through an address it
//! is given: addresses are only numbers to check. A call that ends its
//! caller (thread_exit, process_exit, process_kill of its own process)
//! never returns: it leaves through sched::resume, and the caller's
//! registers keep the arguments. `receive` writes x10 and x11 as well when
//! it takes something, and a thread that waits in it or in `send` gets its
//! result when the wait ends: `send` waits for the reply, whose message
//! comes in x0-x9 (spec 11). A long call, mem_create, mem_map, mem_unmap,
//! mem_protect, process_create, reply_receive or process_control, goes in
//! portions with interrupts polled between them:
//! it starts over at its `svc` when one is pending, with how far it came
//! kept in the calling thread (thread::Long), and the next entry goes on
//! from there (spec 7.7). Test builds also know numbers of their own, in
//! abi::TEST_CALLS.

use crate::arch::timer as clock;
use crate::object::Object;
use crate::process::Process;
use crate::thread::{self, Long, Thread};
use crate::{arch, cleanup, sched};
use abi::{Call, Error, Handle, Notification, Rights};
use core::mem::MaybeUninit;
use core::ptr::NonNull;
#[cfg(feature = "measure")]
use core::sync::atomic::{AtomicU64, Ordering};

mod budget;
mod debug;
mod devices;
mod handles;
mod info;
mod mem;
mod messages;
#[cfg(feature = "ktest")]
pub use messages::{copies_between_halves, force_poll};
mod proc;
mod time;
mod upcall;

use budget::{budget_create, thread_bind_budget};
use debug::{debug_attach, debug_control, debug_memory, debug_registers};
use devices::{device_window_create, dma_pin, dma_unpin, irq_ack, irq_bind, msi_create};
use handles::{handle_close, handle_duplicate};
use info::{debug_write, object_info};
use mem::{change, change_map, mem_commit, mem_create, mem_protect, mem_unmap};
use messages::{channel_create, notify, receive, reply, reply_receive, send};
use proc::{
    process_control, process_create, process_exit, process_kill, thread_create, thread_exit,
    thread_interrupt, thread_set_priority, thread_start, yield_now,
};
use time::{clock_now, timer_cancel, timer_create, timer_set, watchdog};
use upcall::{
    thread_upcall_bind, thread_upcall_control, thread_upcall_request, thread_upcall_return,
};

/// process_control, and for a suspension the wait for every CPU: it is
/// complete when no thread of the process is at EL0 on another CPU, which
/// holds once every CPU has been in the kernel since the gate went up. The
/// wait is a long call (`Long::Quiet`): this CPU takes its interrupts and
/// runs its scheduler between the looks, and holds no lock. The call writes
/// its own result, when the wait is over.
#[inline(never)]
fn process_control_waited(thread: NonNull<Thread>, args: &Args) {
    let r = objects(|| process_control(thread, args));
    if r.is_ok() && args[1] == 0 && crate::smp::cpus() > 1 {
        #[cfg(feature = "window-probe")]
        crate::window::arm_lag(thread);
        let epoch = crate::qsbr::begin_wait();
        thread::begin_long(
            thread,
            thread::Long::Quiet {
                epoch,
                limit: crate::qsbr::wait_limit(),
            },
        );
        return restart(thread);
    }
    set_result(thread, r);
}

/// A call's arguments: x0-x9 of the thread that made it.
type Args = [u64; 10];

/// Call times, each CPU's own: the longest time of each call, written by
/// that CPU alone (the counter when its call began is `Local::measure`) (`call_maxima` takes
/// the longest over the CPUs).
#[cfg(feature = "measure")]
struct CallTiming {
    longest: [AtomicU64; abi::KERNEL_CALL_SLOTS],
}

#[cfg(feature = "measure")]
static CALL_TIMING: [CallTiming; arch::cpu::MAX_CPUS] = [const {
    CallTiming {
        longest: [const { AtomicU64::new(0) }; abi::KERNEL_CALL_SLOTS],
    }
}; arch::cpu::MAX_CPUS];

#[cfg(feature = "measure")]
fn record_call(number: u16) {
    if (1..abi::KERNEL_CALL_SLOTS as u16).contains(&number) {
        let timing = &CALL_TIMING[arch::cpu::this().index()];
        let began = crate::local::local()
            .measure
            .call_began
            .load(Ordering::Relaxed);
        let elapsed = clock::now().wrapping_sub(began);
        let longest = &timing.longest[number as usize];
        longest.store(
            longest.load(Ordering::Relaxed).max(elapsed),
            Ordering::Relaxed,
        );
    }
}

#[cfg(not(feature = "measure"))]
#[inline(always)]
fn record_call(_: u16) {}

#[cfg(feature = "measure")]
pub(crate) fn call_maxima() -> [u64; abi::KERNEL_CALL_SLOTS] {
    core::array::from_fn(|n| {
        CALL_TIMING
            .iter()
            .map(|t| t.longest[n].load(Ordering::Relaxed))
            .max()
            .unwrap_or(0)
    })
}

#[cfg(feature = "icount")]
pub(crate) fn clear_call_maximum(number: u16) {
    for t in &CALL_TIMING {
        t.longest[number as usize].store(0, Ordering::Relaxed);
    }
}

#[cfg(not(feature = "measure"))]
fn call_maxima() -> [u64; abi::KERNEL_CALL_SLOTS] {
    [0; abi::KERNEL_CALL_SLOTS]
}

/// Values a call returns in x1 and up on success: the first `len` of `x`
/// are written, the rest never read. The words past `len` stay unwritten,
/// and every copy of a result is written word by word, so that no result
/// on the path of a call becomes a call of `memset` or `memcpy` (spec
/// 15.3).
pub struct Values {
    x: [MaybeUninit<u64>; abi::RESULT_VALUES],
    len: usize,
}

impl Values {
    /// No values: `len` alone is written. A constant would be written
    /// whole, its unwritten words as zeros, by a call of `memset`.
    #[inline(always)]
    pub fn none() -> Values {
        let mut v = MaybeUninit::<Values>::uninit();
        // SAFETY: `x` may hold anything; `len` is written.
        unsafe {
            (&raw mut (*v.as_mut_ptr()).len).write(0);
            v.assume_init()
        }
    }

    /// Five words of which the first `len` count: the copy is the same five
    /// words whatever `len` is, so it needs no loop (`len` is at most 5).
    #[inline(always)]
    pub fn of_five(words: [u64; 5], len: usize) -> Values {
        assert!(len <= 5);
        let mut x = [MaybeUninit::uninit(); abi::RESULT_VALUES];
        for (to, word) in x.iter_mut().zip(words) {
            to.write(word);
        }
        Values { x, len }
    }

    /// One more value after those it holds.
    pub fn push(&mut self, value: u64) {
        assert!(self.len < abi::RESULT_VALUES);
        self.x[self.len].write(value);
        self.len += 1;
    }

    /// At most abi::RESULT_VALUES values, for x1 and up. Every call site
    /// passes an array of known length, so a longer slice is a bug there;
    /// it stops the kernel and never drops values silently while `len` still claims the full count.
    pub fn new(values: &[u64]) -> Values {
        assert!(values.len() <= abi::RESULT_VALUES);
        let mut x = [MaybeUninit::uninit(); abi::RESULT_VALUES];
        for (to, &value) in x.iter_mut().zip(values) {
            to.write(value);
        }
        Values {
            x,
            len: values.len(),
        }
    }
}

/// Carries out system call `number` for `thread`, the running thread that
/// made it, and writes the result into its registers. The scheduler then
/// decides who runs (sched::resume): a call that lets another thread run
/// has written the caller's result first. A thread in a long call goes on
/// with it (`go_on`).
pub fn dispatch(thread: NonNull<Thread>, number: u16) {
    let _production = crate::obj::production();
    // An entry from EL0 holds no section (`obj::lock` takes none inside one).
    crate::obj::assert_not_held();
    #[cfg(feature = "trace")]
    crate::log::syscall(number, crate::thread::index(thread));
    #[cfg(feature = "measure")]
    crate::local::local()
        .measure
        .call_began
        .store(clock::now(), Ordering::Relaxed);
    crate::obj::serving(crate::obj::call_kind(number));
    // SAFETY: the running thread is alive, and its entry state is its CPU's own.
    unsafe { (*thread.as_ptr()).upcall.system_call() };
    dispatch_inner(thread, number);
    // The section of the call ended: the bytes of a message it delivered go
    // between the buffers outside OBJ, before anything runs, which
    // `sched::resume` sees to for a call that comes from EL0; the kernel
    // tests, which call this and look at the buffers, see to it here
    // (thread.rs).
    #[cfg(feature = "ktest")]
    thread::flush_copy();
    record_call(number);
}

/// The planted hang of `hold-cpu-probe` (stafeto#1905): the CPU stays in the kernel with
/// interrupts masked and takes no timer interrupt and no SGI.
#[cfg(feature = "hold-cpu-probe")]
fn hold_cpu() -> ! {
    let cpu = crate::arch::cpu::this().index();
    kprintln!("stafeto: probe: CPU {cpu} is held with interrupts masked");
    loop {
        core::hint::spin_loop();
    }
}

/// The CPUs that are to hang at their next `SGI_ALIVE`, one bit for a CPU.
#[cfg(feature = "hold-cpu-probe")]
static HOLD_ALSO: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The hang the command line picked (`BootInfo::probe_hold`).
#[cfg(feature = "hold-cpu-probe")]
static BOOT_HOLD: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

#[cfg(feature = "hold-cpu-probe")]
pub fn probe_hold_from_boot(how: u8) {
    BOOT_HOLD.store(how, core::sync::atomic::Ordering::Relaxed);
}

/// The hang of the call: 0 of this CPU alone, 1 with `OBJ` taken, 2 of CPU 2 as well, 3 of
/// this CPU with a reset call that never returns. A call with 0 takes the hang of the command
/// line, so that one image serves every run on a board.
#[cfg(feature = "hold-cpu-probe")]
fn probe_hold(how: u64) -> ! {
    use core::sync::atomic::Ordering;
    let how = match how {
        0 => u64::from(BOOT_HOLD.load(Ordering::Relaxed)),
        named => named,
    };
    match how {
        1 => {
            let _section = crate::obj::lock();
            kprintln!("stafeto: probe: OBJ is taken and stays");
            hold_cpu()
        }
        2 => {
            HOLD_ALSO.store(1 << 2, Ordering::Release);
            crate::arch::gic::send_sgi(2, kcore::gic::SGI_ALIVE);
            hold_cpu()
        }
        3 => {
            crate::psci::stick();
            hold_cpu()
        }
        _ => hold_cpu(),
    }
}

#[cfg(feature = "hold-cpu-probe")]
pub fn held_if_asked() {
    let me = crate::arch::cpu::this().index();
    if HOLD_ALSO.load(core::sync::atomic::Ordering::Acquire) & 1 << me != 0 {
        hold_cpu();
    }
}

fn dispatch_inner(thread: NonNull<Thread>, number: u16) {
    if crate::testpoint::test_call(thread, number) {
        return;
    }
    if let Some(long) = thread::long(thread) {
        return go_on(thread, long, number);
    }
    let args = args_of(thread);
    // An arm gives its result to the tail below, which writes it. An arm that
    // returns has a handler that writes the result itself: once on each path
    // that ends the call, before another thread can run; none when the call
    // waits, starts over or replaces the registers (thread_upcall_return).
    let result = match Call::from_number(number) {
        Some(Call::HandleClose) => objects(|| handle_close(thread, &args)),
        Some(Call::HandleDuplicate) => objects(|| handle_duplicate(thread, &args)),
        Some(Call::CreateChannel) => objects(|| channel_create(thread, &args)),
        Some(Call::Send) => {
            // The probe holds the thread here, with no section, until a
            // request for its entry came: the look under OBJ before the
            // wait has to find it.
            #[cfg(feature = "window-probe")]
            crate::window::after_check(thread);
            return send(thread, &args, crate::obj::lock());
        }
        Some(Call::Receive) => {
            #[cfg(feature = "window-probe")]
            if matches!(kcore::args::wait_arg(args[1]), Ok(true)) {
                crate::window::after_check(thread);
            }
            return objects(|| receive(thread, &args));
        }
        Some(Call::Reply) => objects(|| reply(thread, &args)),
        Some(Call::ReplyReceive) => return reply_receive(thread, &args),
        Some(Call::Notify) => objects(|| notify(thread, &args)),
        Some(Call::MemCreate) => return mem_create(thread, &args),
        Some(Call::MemMap) => return change_map(thread, &args),
        Some(Call::MemCommit) => return mem_commit(thread, &args),
        Some(Call::MemUnmap) => return change(thread, &args, mem_unmap),
        Some(Call::MemProtect) => return change(thread, &args, mem_protect),
        Some(Call::ProcessCreate) => {
            #[cfg(feature = "window-probe")]
            crate::window::entry_gap(thread);
            return process_create(thread, &args);
        }
        Some(Call::ProcessKill) => process_kill(thread, &args, crate::obj::lock()),
        Some(Call::ProcessControl) => return process_control_waited(thread, &args),
        Some(Call::DebugAttach) => objects(|| debug_attach(thread, &args)),
        Some(Call::DebugControl) => return debug_control(thread, &args),
        Some(Call::DebugRegisters) => objects(|| debug_registers(thread, &args)),
        Some(Call::DebugMemory) => return debug_memory(thread, &args),
        Some(Call::ProcessExit) => process_exit(thread, &args, crate::obj::lock()),
        Some(Call::ThreadCreate) => objects(|| thread_create(thread, &args)),
        Some(Call::ThreadStart) => objects(|| thread_start(thread, &args)),
        Some(Call::ThreadExit) => thread_exit(thread, crate::obj::lock()),
        Some(Call::ThreadSetPriority) => objects(|| thread_set_priority(thread, &args)),
        Some(Call::ThreadInterrupt) => objects(|| thread_interrupt(thread, &args)),
        Some(Call::ThreadUpcallBind) => thread_upcall_bind(thread, &args),
        Some(Call::ThreadUpcallControl) => return thread_upcall_control(thread, &args),
        Some(Call::ThreadUpcallRequest) => objects(|| thread_upcall_request(thread, &args)),
        Some(Call::ThreadUpcallReturn) => return thread_upcall_return(thread),
        Some(Call::Yield) => {
            #[cfg(feature = "hold-cpu-probe")]
            if args[0] == 0x686f_6c64 {
                probe_hold(args[1]);
            }
            yield_now()
        }
        Some(Call::DeviceWindowCreate) => objects(|| device_window_create(thread, &args)),
        Some(Call::IrqBind) => irq_bind(thread, &args),
        Some(Call::MsiCreate) => msi_create(thread, &args),
        Some(Call::DmaPin) => objects(|| dma_pin(thread, &args)),
        Some(Call::DmaUnpin) => objects(|| dma_unpin(thread, &args)),
        Some(Call::BudgetCreate) => objects(|| budget_create(thread, &args)),
        Some(Call::ThreadBindBudget) => objects(|| thread_bind_budget(thread, &args)),
        Some(Call::IrqAck) => irq_ack(thread, &args),
        Some(Call::ClockNow) => clock_now(),
        Some(Call::Watchdog) => {
            let armed = objects(|| watchdog(thread, &args));
            crate::watchdog::after_feed();
            armed
        }
        Some(Call::TimerCreate) => {
            // The probe holds the thread here, with no section, until its
            // process ended: the call takes its section after the end.
            #[cfg(feature = "window-probe")]
            crate::window::entry_gap(thread);
            objects(|| timer_create(thread, &args))
        }
        Some(Call::TimerSet) => objects(|| timer_set(thread, &args)),
        Some(Call::TimerCancel) => objects(|| timer_cancel(thread, &args)),
        Some(Call::ObjectInfo) => objects(|| object_info(thread, &args)),
        Some(Call::DebugWrite) => objects(|| debug_write(thread, &args)),
        // Numbers no call has, and those of calls that come later.
        _ => return set_result(thread, Err(Error::InvalidArgs)),
    };
    set_result(thread, result);
}

/// Runs a call that reaches objects in a section under OBJ (obj.rs): the
/// handle tables, channels, processes and memory its checks and changes
/// read and link. A call that leaves for another thread or the way out
/// takes its section itself and hands it to `sched::resume_from` or
/// `thread::run_from`.
#[inline(always)]
pub(super) fn objects<R>(call: impl FnOnce() -> R) -> R {
    let _section = crate::obj::lock();
    call()
}

/// Writes a call's result into the thread's registers: 0 and the values
/// from x1 up, or the error code in x0 alone (spec 11). Inlined into each
/// caller, where the number of values is often known.
#[inline(always)]
pub fn set_result(mut thread: NonNull<Thread>, result: Result<Values, Error>) {
    // SAFETY: the running thread is alive, and nothing else refers to it now.
    let x = &mut unsafe { thread.as_mut() }.regs.x;
    match result {
        Ok(v) => {
            x[0] = 0;
            for i in 0..abi::RESULT_VALUES {
                if i < v.len {
                    // SAFETY: Values::new wrote the first `len` words.
                    x[1 + i] = unsafe { v.x[i].assume_init() };
                }
            }
        }
        Err(e) => x[0] = e.code(),
    }
}

/// Writes what `receive` took into the thread's registers: 0 in x0 and the
/// notification in x1-x11, in place (abi::Notification::write_words). x10
/// and x11 lie past the values of `Values`: only `receive` writes them
/// (spec 11).
pub fn set_notification(mut thread: NonNull<Thread>, n: Notification) {
    // SAFETY: the thread is alive, and nothing else refers to its
    // registers now.
    let x = &mut unsafe { thread.as_mut() }.regs.x;
    x[0] = 0;
    n.write_words((&mut x[1..12]).try_into().expect("x1-x11"));
}

/// Makes the call of `thread` start over (spec 6.1, 7.7): its program
/// counter goes back to its `svc`, and its registers stay as they were, so
/// it makes the call again when it next runs.
pub fn restart(mut thread: NonNull<Thread>) {
    // SAFETY: the thread is alive, and nothing else refers to its
    // registers now.
    unsafe { thread.as_mut() }.regs.elr -= 4;
}

/// The process of the thread that made the call.
fn caller(thread: NonNull<Thread>) -> NonNull<Process> {
    // SAFETY: the thread that made the call is alive.
    unsafe { thread.as_ref() }.process()
}

/// The level of the cleanup the caller's call causes (spec 7.7,
/// `Node::cleanup_level`).
fn cause(thread: NonNull<Thread>) -> u8 {
    // SAFETY: the thread that made the call is alive.
    unsafe { thread.as_ref() }.cleanup_level()
}

/// The level no call of `thread` names a level above: its effective
/// priority.
fn ceiling_of(thread: NonNull<Thread>) -> u8 {
    if cfg!(feature = "break-ceiling-cleanup-level") {
        return cause(thread);
    }
    // SAFETY: the thread that made the call is alive.
    unsafe { thread.as_ref() }.priority()
}

/// Looks `h` up in the caller's table (Process::lookup).
fn lookup<U>(
    thread: NonNull<Thread>,
    h: u64,
    rights: Rights,
    kind: impl FnOnce(&Object) -> Option<U>,
) -> Result<U, Error> {
    // SAFETY: the calling thread holds its process.
    unsafe { caller(thread).as_ref() }.lookup(Handle(h), rights, kind)
}

/// The arguments of the call of `thread`: its registers x0-x9, word by
/// word, since a copy of the slice would be a call of `memcpy`.
#[inline(always)]
fn args_of(thread: NonNull<Thread>) -> Args {
    // SAFETY: the registers are the thread's own, and hold the arguments of
    // the call (a long call started over at its `svc` as it was).
    let r = &unsafe { thread.as_ref() }.regs.x;
    [r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9]]
}

/// The channel of handle `h` with `rights`, and the label of the handle.
#[inline(never)]
fn channel_of(
    thread: NonNull<Thread>,
    h: u64,
    rights: Rights,
) -> Result<(NonNull<crate::channel::Channel>, u64), Error> {
    lookup(thread, h, rights, |o| {
        Some((o.channel()?, o.session().map_or(0, crate::session::label)))
    })
}

/// The channel of handle `h` with NOTIFY, and the label of the handle.
fn notify_channel(
    thread: NonNull<Thread>,
    h: u64,
) -> Result<(NonNull<crate::channel::Channel>, u64), Error> {
    channel_of(thread, h, Rights::NOTIFY)
}

/// The priority ceiling of the caller's process.
fn caller_ceiling(thread: NonNull<Thread>) -> u8 {
    // SAFETY: the calling thread holds its process.
    unsafe { caller(thread).as_ref() }.ceiling()
}

/// The next entry of the long call `long` of `thread` (spec 7.7), which
/// started over after an interrupt. An entry with the call's number goes
/// on where the call stopped, wherever its `svc` stands, with no check made
/// again, and its portions count from this entry. An entry with another
/// number gives the long call up as the caller's leaving does, what the
/// call held going at the thread's priority (thread::drop_long): a stretch
/// of its own, which counts toward the longest portion (KERNEL_STATS x5).
/// With an interrupt pending the entry then starts over at its `svc`
/// (`restart`), and call `number` runs the usual way on the next entry;
/// otherwise it runs at once. Kept out of `dispatch`: inlined, its loop
/// back into `dispatch` lengthens the entry of every call.
#[inline(never)]
pub(super) fn go_on(thread: NonNull<Thread>, long: Long, number: u16) {
    // A PASS is no call, and any call erases it. The call starts over, so
    // that the entry of every other call is as long as with no PASS.
    if let Long::Pass { .. } = long {
        thread::end_long(thread);
        return restart(thread);
    }
    let entry = clock::now();
    if number != long.call().number() {
        // SAFETY: the running thread is alive, and nothing uses what its
        // call held afterwards.
        unsafe { objects(|| thread::drop_long(thread, cause(thread))) };
        cleanup::count_portion(entry);
        sched::entry_polled();
        if arch::irq_pending() {
            return restart(thread);
        }
        // The poll above ended the entry's interval; the call starts one.
        sched::entry_started();
        return dispatch(thread, number);
    }
    match long {
        Long::Create(m) => mem::make(thread, m, entry),
        Long::Change(on) => mem::portions(thread, on, entry, None),
        Long::Spawn(child) => proc::process_create_second(thread, child, entry),
        Long::Quiet { epoch, limit } => quiet(thread, epoch, limit),
        Long::Receive(handle) => messages::receive_second(thread, handle, entry),
        Long::Commit { .. } => mem::commit_portions(thread, long, entry),
        Long::DebugStop { session, cpus } => debug::stop_wait(thread, session, cpus),
        Long::DebugPatch { .. } | Long::DebugWrite { .. } => {
            debug::debug_memory_second(thread, &args_of(thread), long, entry)
        }
        Long::Pass { .. } => unreachable!("a pass ended above"),
    }
}

/// The wait of a suspension for every CPU (`Long::Quiet`): over once each
/// CPU has passed a quiescent point since the gate went up; otherwise the
/// laggards are asked again and the call starts over, with a CPU that has
/// not answered in two seconds a stop of the kernel.
fn quiet(thread: NonNull<Thread>, epoch: u64, limit: u64) {
    if crate::qsbr::passed(epoch) {
        crate::qsbr::end_wait();
        thread::end_long(thread);
        return set_result(thread, Ok(Values::none()));
    }
    assert!(
        clock::now() < limit,
        "CPU {} did not reach a quiescent point",
        crate::qsbr::laggard(epoch)
    );
    crate::qsbr::kick(epoch);
    restart(thread);
}

/// The portions of a long call of `thread` from `entry`, the counter when
/// the kernel took the call (spec 7.7): `step` does one and says whether
/// the call is done. Each stretch between two polls for interrupts counts
/// toward the longest portion (KERNEL_STATS x5), the first with the checks
/// of its entry. After a portion that leaves work, with an interrupt
/// pending the call starts over at its `svc` (`restart`) and this returns
/// None; otherwise the next portion follows. Returns the result of the last
/// portion and when its stretch began, which the caller counts once the
/// call ended.
fn run_portions(
    thread: NonNull<Thread>,
    entry: u64,
    mut step: impl FnMut() -> Result<bool, Error>,
) -> Option<(Result<(), Error>, u64)> {
    let mut start = entry;
    loop {
        match step() {
            Ok(false) => {}
            done => return Some((done.map(|_| ()), start)),
        }
        cleanup::count_portion(start);
        sched::entry_polled();
        if arch::irq_pending() {
            restart(thread);
            return None;
        }
        start = clock::now();
        // The next portion, up to the next poll, is an interval of its own.
        sched::entry_started();
    }
}
