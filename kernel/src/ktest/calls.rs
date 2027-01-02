// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Kernel tests of the system calls (spec 11, 12) for what a program does
//! not see or cannot reach: a caller whose table is full or whose quota is
//! spent, who pays for what, and the kernel's own state after a call. The
//! contract of the calls, the order of their checks, their rights and that
//! on an error only x0 changes, is the test init's (tests/init), which
//! makes the calls from EL0 on the kernel that ships. The kernel makes each
//! call here for a thread that never runs, as if the thread had made it,
//! and checks every register the call may write.
//!
//! Names tell the two sides apart: `<call>_checks_its_arguments` is the
//! test init's, one contract test per call (spec 11, 12); the kernel keeps
//! `<call>_checks_the_callers_limits` for what a caller at EL0 cannot
//! reach: a full table; a spent quota; who pays; and counts of live
//! objects. A caller whose own ceiling is below 63 is a child with code of
//! the test init (spec 15.2).

mod debug;
pub use debug::*;
pub mod watchdog;

use super::{
    CAUSE, CHILD_QUOTA, PAGE, QUOTA, check, give_frames_back, nothing_pending, read_user,
    registers, translates, wait_for_timer,
};
pub mod lpi_gate;

use crate::arch::{self, gic, timer};
use crate::boot::Boot;
use crate::channel::{self, Channel, Via};
use crate::cleanup;
use crate::cmd;
use crate::irq::{self, Irq};
use crate::memory::{self, Memory};
use crate::mm::{pages, phys};
use crate::obj;
use crate::object::Object;
use crate::process::{self, Process, Stage};
use crate::session::{self, Session};
use crate::thread::{self, Long, THREADS, Thread};
use crate::timer::{self as timers, Timer};
use crate::{sched, syscall};
use abi::{
    Access, CHANNEL_RIGHTS, CLIENT_GONE, Call, Error, Handle, INFO_IRQ, INFO_KERNEL_STATS,
    INFO_LABEL, INFO_PROCESS_HANDLES, INFO_PROCESS_MEMORY, INIT_RESOURCE_RIGHTS, IrqInfo,
    KernelStats, MAX_SLOTS, MEMORY_RIGHTS, MemoryInfo, NO_WAIT, Notification, OWNER_RIGHTS, Policy,
    ProcessHandles, ProcessMemory, ProcessState, Rights, START_CHANNEL, Source, TRIGGER_EDGE,
    WINDOW_RIGHTS,
};
use core::ptr::NonNull;
use kcore::PAGE_SIZE;
use kcore::args::Desc;
use kcore::handles::CHUNK;
use kcore::layout::{GIB, LINEAR_BASE};
use kcore::paging::{
    Attrs, MAIR_DEVICE, MAIR_NORMAL, MAIR_UNCACHED, NG, PXN, UXN, attr_index, page_descriptor,
};
use kcore::sched::State;
use kcore::sync::Lock;
use kcore::token::MAX_COUNT;

const LIMIT: u32 = 16;
const CEILING: u8 = 63;
const USER_VA: usize = 0x40_0000;
/// Where the message buffers of new threads go.
const BUFFER: u64 = 0x100_0000;
const FIFO: u64 = Policy::Fifo as u64;

/// A process with a thread that never runs; the kernel makes calls for it.
struct Caller {
    process: NonNull<Process>,
    thread: NonNull<Thread>,
}

impl Caller {
    fn new() -> Result<Caller, &'static str> {
        Caller::with_ceiling(CEILING)
    }

    /// A caller whose process has priority ceiling `ceiling`; its thread
    /// is FIFO at 10.
    fn with_ceiling(ceiling: u8) -> Result<Caller, &'static str> {
        Caller::with_limit(LIMIT, ceiling)
    }

    /// A caller whose process has a table of `limit` handles and priority
    /// ceiling `ceiling`; its thread is FIFO at 10.
    fn with_limit(limit: u32, ceiling: u8) -> Result<Caller, &'static str> {
        Caller::with_quota(QUOTA, limit, ceiling, 10)
    }

    /// As `with_limit`, with a quota of `quota` bytes and the thread FIFO at
    /// `priority`.
    fn with_quota(
        quota: u64,
        limit: u32,
        ceiling: u8,
        priority: u8,
    ) -> Result<Caller, &'static str> {
        let process = process::create_root(quota, limit, ceiling).map_err(|_| "no process")?;
        match thread::create(process, USER_VA, USER_VA, 0, priority, Policy::Fifo) {
            Ok(thread) => Ok(Caller { process, thread }),
            Err(_) => {
                // SAFETY: the process is the test's, and nothing uses it afterwards.
                unsafe { process::release(process, CAUSE) };
                cleanup::drain();
                Err("no thread")
            }
        }
    }

    /// Drops the test's references; the thread and the process go unless
    /// a handle still holds them, and the cleanup queue runs dry.
    fn release(self) {
        // SAFETY: the references are the test's, and nothing uses them afterwards.
        unsafe {
            thread::release(self.thread, CAUSE);
            process::release(self.process, CAUSE);
        }
        cleanup::drain();
    }

    fn insert(&self, object: Object, rights: Rights) -> Result<Handle, &'static str> {
        process::insert_handle(self.process, object, rights).map_err(|_| "a handle did not go in")
    }

    /// Closes `h` under `OBJ`, as handle_close does: another CPU may be
    /// posting to the object meanwhile (deliver_lpi).
    fn close(&self, h: Handle) -> Result<(), &'static str> {
        let _section = crate::obj::lock();
        process::close_handle(self.process, h, CAUSE).map_err(|_| "a handle did not close")
    }

    /// Makes call `number` with `args` in x0 and up, the rest of x0-x9
    /// holding marks; returns x0-x9 afterwards.
    fn call(&self, number: u16, args: &[u64]) -> [u64; 10] {
        let mut t = self.thread;
        // SAFETY: the thread is the test's and never runs.
        unsafe { t.as_mut() }.regs.x[..10].copy_from_slice(&with_marks(args));
        super::dispatch(t, number);
        let mut after = [0; 10];
        // SAFETY: as above.
        after.copy_from_slice(&unsafe { t.as_ref() }.regs.x[..10]);
        after
    }

    /// The next entry of a call that started over at its `svc`
    /// (syscall::restart): ELR goes past the `svc` again, as the entry from
    /// EL0 sets it, and the call runs on the registers it left; returns
    /// x0-x9 afterwards.
    fn again(&self, number: u16) -> [u64; 10] {
        let mut t = self.thread;
        // SAFETY: the thread is the test's and never runs.
        unsafe { t.as_mut() }.regs.elr += 4;
        super::dispatch(t, number);
        let mut after = [0; 10];
        // SAFETY: as above.
        after.copy_from_slice(&unsafe { t.as_ref() }.regs.x[..10]);
        after
    }

    /// The call fails with `error` and changes x0 alone.
    fn fails(&self, number: u16, args: &[u64], error: Error) -> Result<(), &'static str> {
        let mut want = with_marks(args);
        want[0] = error.code();
        self.expect(number, args, want)
    }

    /// The call succeeds with `values` in x1 and up and changes nothing else.
    fn succeeds(&self, number: u16, args: &[u64], values: &[u64]) -> Result<(), &'static str> {
        let mut want = with_marks(args);
        want[0] = 0;
        want[1..=values.len()].copy_from_slice(values);
        self.expect(number, args, want)
    }

    /// As `succeeds` for a call that waits for the other CPUs in a long call
    /// (process_control with several CPUs): the call goes on until the
    /// thread has no long call left, and the last answer is judged.
    fn succeeds_waiting(
        &self,
        number: u16,
        args: &[u64],
        values: &[u64],
    ) -> Result<(), &'static str> {
        let until = timer::now() + 2 * timer::frequency();
        let mut want = with_marks(args);
        want[0] = 0;
        want[1..=values.len()].copy_from_slice(values);
        let mut got = self.call(number, args);
        while got != want && thread::long(self.thread).is_some() && timer::now() < until {
            // The wait is for every CPU to have passed a quiescent point
            // since the call began: this one too, as the way out of the
            // kernel would pass it.
            crate::qsbr::mark();
            got = self.again(number);
        }
        if got == want {
            return Ok(());
        }
        self.expect(number, args, want)
    }

    /// The call succeeds with a new handle in x1 and changes nothing else.
    fn created(&self, number: u16, args: &[u64]) -> Result<Handle, &'static str> {
        let got = self.call(number, args);
        let mut want = with_marks(args);
        want[0] = 0;
        want[1] = got[1];
        if got == want && got[1] != 0 {
            return Ok(Handle(got[1]));
        }
        kprintln!("call {number} with {args:x?}: x0-x9 are {got:x?}");
        Err("a call that makes an object failed")
    }

    fn expect(&self, number: u16, args: &[u64], want: [u64; 10]) -> Result<(), &'static str> {
        let got = self.call(number, args);
        if got == want {
            return Ok(());
        }
        kprintln!("call {number} with {args:x?}: x0-x9 are {got:x?}, expected {want:x?}");
        Err("a system call returned other registers")
    }
}

/// The levels of the tests of a child's memory under busy work (#1272): the
/// parent's thread, a thread that stays ready between, and a low level.
const PARENT_LEVEL: u8 = 40;
const BUSY_LEVEL: u8 = 20;
const LOW_LEVEL: u8 = 5;
/// Pages of the child's pools, which its shell gives back.
const SHELL_PAGES: usize = 60;

/// The portions the CPU runs while a thread stays ready at BUSY_LEVEL: the
/// cleanup goes before a ready thread only at its level or above
/// (kcore::sched::Scheduler::pick).
fn portions_above_busy() {
    while cleanup::top().is_some_and(|top| top >= BUSY_LEVEL) {
        cleanup::portion();
    }
}

/// A spawn of a child with `quota` bytes: its handle, or x0 of the refusal.
fn spawn(c: &Caller, quota: u64) -> Result<Handle, u64> {
    let got = c.call(
        Call::ProcessCreate.number(),
        &[quota, 16, 20, 0, 0, 0, 0, 0, 0],
    );
    if got[0] == 0 {
        Ok(Handle(got[1]))
    } else {
        Err(got[0])
    }
}

/// The teardown of `p`, whose handle the test holds, runs up to its shell.
fn run_to_shell(p: NonNull<Process>) {
    while process::progress(p).0 != Stage::Shell {
        cleanup::portion();
    }
}

/// One child of a parent at the edge of its quota: all of the parent's free
/// memory goes to the child, which ends at the parent's level or, by
/// `end`, lower, and its teardown runs up to the shell. With `third` another
/// holder keeps a channel the child paid for; the parent closes its handle of
/// the child, and the holder lets the channel go at LOW_LEVEL. A thread at
/// BUSY_LEVEL is ready from before the last reference goes. Gives whether the
/// parent's next spawn of the same size went through at once. Nothing of the
/// child stays at the end.
fn child_at_the_edge(c: &Caller, end: u8, third: bool) -> Result<bool, &'static str> {
    let n = Call::ProcessCreate.number();
    // The page of the parent's shells and its table are paid from here on.
    let first = c.created(n, &[CHILD_QUOTA, 16, 20, 0, 0, 0, 0, 0, 0])?;
    c.succeeds(Call::HandleClose.number(), &[first.0], &[])?;
    cleanup::drain();
    let before = process::quota(c.process).used();
    let left = process::quota(c.process).limit() - before;
    let child = spawn(c, left).map_err(|_| "a child with all that was left was not made")?;
    let p = child_of(c, child)?;
    process::fill_measurement_pages(p, SHELL_PAGES).map_err(|_| "the pages did not go in")?;
    let channels = channel::in_use();
    let held = if third {
        Some(channel::create(p, 1).map_err(|_| "no channel")?)
    } else {
        None
    };
    check(
        spawn(c, left) == Err(Error::NoMemory.code()),
        "the parent is not at the edge of its quota",
    )?;
    // SAFETY: the handle holds the child.
    unsafe { process::end(p, ProcessState::Killed, end) };
    run_to_shell(p);
    c.succeeds(Call::HandleClose.number(), &[child.0], &[])?;
    if let Some(h) = held {
        // SAFETY: the reference `create` handed out goes.
        unsafe { channel::release(h, Rights::NONE, LOW_LEVEL) };
        // The channel's own cleanup runs before the busy thread arrives.
        while channel::in_use() != channels {
            cleanup::portion();
        }
    }
    portions_above_busy();
    let again = spawn(c, left);
    let through = again.is_ok();
    if let Ok(h) = again {
        c.succeeds(Call::HandleClose.number(), &[h.0], &[])?;
    }
    cleanup::drain();
    check(
        process::quota(c.process).used() == before,
        "the child's quota did not come back once the busy thread went",
    )?;
    Ok(through)
}

/// A parent has the quota of an ended child back at once, a thread between
/// their levels staying ready, when it closes its handle last, and when a
/// third holder lets go last at a low level of a child that ended at the
/// parent's level (#1272).
pub fn a_parent_gets_the_memory_of_an_ended_child_under_busy_work(
    _: &Boot,
) -> Result<(), &'static str> {
    let processes = process::in_use();
    let parent = Caller::with_quota(2 << 20, 16, CEILING, PARENT_LEVEL)?;
    let cases = (|| {
        Ok::<_, &'static str>([
            child_at_the_edge(&parent, PARENT_LEVEL, false)?,
            child_at_the_edge(&parent, LOW_LEVEL, false)?,
            child_at_the_edge(&parent, PARENT_LEVEL, true)?,
        ])
    })();
    parent.release();
    let [same, low, third] = cases?;
    check(
        process::in_use() == processes,
        "a process of the test stayed",
    )?;
    check(
        same,
        "a parent that closed last did not have its memory back",
    )?;
    check(
        low,
        "a parent that closed last lacked the memory of a child ended low",
    )?;
    check(
        third,
        "the shell of a child stayed low after a third holder let go",
    )
}

/// The level of the top of the cleanup queue once the last reference to the
/// shell of a child of `c` went: the child ends at `end`, its teardown runs
/// up to the shell, with `hasten` the caller kills the ended process again at
/// that level, the caller closes its handle, and another holder of the shell
/// lets go last, at `last`.
fn shell_queued_at(
    c: &Caller,
    end: u8,
    hasten: Option<u8>,
    last: u8,
) -> Result<Option<u8>, &'static str> {
    let child = spawn(c, CHILD_QUOTA).map_err(|_| "no child")?;
    let p = child_of(c, child)?;
    process::retain_shell(p);
    // SAFETY: the handle holds the child.
    unsafe { process::end(p, ProcessState::Killed, end) };
    run_to_shell(p);
    if let Some(level) = hasten {
        c.succeeds(Call::ProcessKill.number(), &[child.0, level.into()], &[])?;
    }
    c.succeeds(Call::HandleClose.number(), &[child.0], &[])?;
    let early = cleanup::top();
    // SAFETY: the test's reference to the shell goes.
    unsafe { process::release_shell(p, last) };
    let top = cleanup::top();
    cleanup::drain();
    check(early.is_none(), "a shell that is held was queued")?;
    Ok(top)
}

/// The shell of an ended process is queued at the higher of R and the level
/// of its last reference (#1272): R above it, R below it, and R raised by
/// process_kill on the ended process.
pub fn a_shell_is_queued_no_lower_than_the_teardown(_: &Boot) -> Result<(), &'static str> {
    let processes = process::in_use();
    let parent = Caller::with_quota(2 << 20, 16, CEILING, PARENT_LEVEL)?;
    cleanup::drain();
    let cases = (|| {
        Ok::<_, &'static str>([
            shell_queued_at(&parent, BUSY_LEVEL, None, LOW_LEVEL)?,
            shell_queued_at(&parent, LOW_LEVEL, None, BUSY_LEVEL)?,
            shell_queued_at(&parent, LOW_LEVEL, Some(BUSY_LEVEL), LOW_LEVEL)?,
        ])
    })();
    parent.release();
    let [teardown, last, hastened] = cases?;
    check(
        process::in_use() == processes,
        "a process of the test stayed",
    )?;
    check(
        teardown == Some(BUSY_LEVEL),
        "the shell stood below the level of the teardown",
    )?;
    check(
        last == Some(BUSY_LEVEL),
        "the shell stood below the level of its last reference",
    )?;
    check(
        hastened == Some(BUSY_LEVEL),
        "process_kill of an ended process did not raise its shell",
    )
}

/// `args` followed by marks up to x9: a register the call must not write
/// keeps its mark.
fn with_marks(args: &[u64]) -> [u64; 10] {
    let mut x: [u64; 10] = core::array::from_fn(|i| 0x5A5A_0000_0000_0000 | i as u64);
    x[..args.len()].copy_from_slice(args);
    x
}

/// Runs `body` with a fresh caller and releases the caller afterwards.
fn with_caller<T>(
    body: impl FnOnce(&Caller) -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    let caller = Caller::new()?;
    let result = body(&caller);
    caller.release();
    result
}

/// Read a fixed prefix through the guest ABI. The reader's own calls append
/// records beyond the cut; leave space for those when the workload wraps.
#[cfg(all(feature = "stamps-detail", feature = "el0-half"))]
pub(super) fn detail_records(
    first: u64,
    mut emit: impl FnMut([u64; 2]),
) -> Result<(), &'static str> {
    let cut = crate::stamps::read(0, 0, |_, _| {})
        .ok_or("detail ring")?
        .head;
    with_caller(|c| {
        thread::give_buffer(c.thread, BUFFER as usize).map_err(|_| "detail buffer")?;
        let stats = c.insert(Object::Resource, Rights::KSTATS)?;
        // At most 264 reads, each adding one OBJ record.
        let mut cursor = first.max(cut.saturating_sub(15_800));
        while cursor < cut {
            let r = c.call(
                Call::ObjectInfo.number(),
                &[stats.0, abi::INFO_STAMPS, cursor],
            );
            check(
                r[0] == 0
                    && r[1] > 0
                    && r[1] <= abi::STAMPS_BATCH as u64
                    && r[2] == cursor + r[1]
                    && r[4] == 0,
                "detail: lost INFO_STAMPS batch",
            )?;
            for i in 0..r[1].min(cut - cursor) as usize {
                let offset = i * abi::STAMPS_RECORD;
                emit([
                    thread::buffer_word(c.thread, offset),
                    thread::buffer_word(c.thread, offset + 8),
                ]);
            }
            cursor = r[2];
        }
        c.close(stats)
    })
}

/// object_info reports what the kernel counts (spec 11, 16): PROCESS_MEMORY
/// the quota of the caller's process as its account holds it,
/// PROCESS_HANDLES its table, KERNEL_STATS in x1-x8 the counters of the
/// scheduler, the cleanup queue, the frame allocator, the pools and the
/// timers, each in its word. The order of the checks is the test init's
/// (object_info_checks_its_arguments).
pub fn object_info_reports_what_the_kernel_counts(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let own = c.insert(Object::Process(c.process), Rights::NONE)?;
        let stats = c.insert(Object::Resource, Rights::KSTATS)?;
        let result = counted_cases(c, [own, stats]);
        c.close(own)?;
        result
    })
}

fn counted_cases(c: &Caller, handles: [Handle; 2]) -> Result<(), &'static str> {
    let [own, stats] = handles.map(|h| h.0);
    let n = Call::ObjectInfo.number();
    let (memory, table, kernel) = (INFO_PROCESS_MEMORY, INFO_PROCESS_HANDLES, INFO_KERNEL_STATS);
    let q = process::quota(c.process);
    let quota = ProcessMemory {
        quota: q.limit(),
        used: q.used(),
        returned: q.returned(),
    };
    check(
        quota.quota == QUOTA && quota.used > 0 && quota.returned == 0,
        "the caller's quota is not what it was given, or nothing is charged to it",
    )?;
    c.succeeds(n, &[own, memory, 0], &quota.to_words())?;
    let table_now = ProcessHandles {
        live: 2,
        retired: 0,
        limit: LIMIT.into(),
    };
    c.succeeds(n, &[own, table, 0], &table_now.to_words())?;
    cleanup::drain();
    let s = sched::stats();
    let counted = KernelStats {
        idle: s.idle,
        idle_latency: s.idle_latency,
        irq_latency: s.irq_latency,
        cleanup_queue: 0,
        longest_portion: cleanup::longest(),
        free_frames: phys::free_frames(),
        pool_pages: pages::taken() as u64,
        longest_firing: crate::timer::longest_firing(),
        entry_to_poll: sched::longest_entry_to_poll(),
    };
    check(
        counted.longest_portion > 0 && counted.free_frames > 0 && counted.pool_pages > 0,
        "the kernel counted no portion, frame or pool page",
    )?;
    c.succeeds(n, &[stats, kernel, 0], &counted.to_words())?;
    #[cfg(feature = "measure")]
    check(
        syscall::call_maxima()[n as usize] > 0,
        "the measured build did not record object_info",
    )?;
    Ok(())
}

/// The handles a test made through `created` and `insert`, so that a
/// failing test still closes them: a handle closed a second time is
/// BAD_HANDLE, which `close_all` ignores.
struct Made {
    handles: [core::cell::Cell<u64>; 32],
    count: core::cell::Cell<usize>,
}

impl Made {
    fn new() -> Made {
        Made {
            handles: [const { core::cell::Cell::new(0) }; 32],
            count: core::cell::Cell::new(0),
        }
    }

    fn keep(&self, h: Handle) -> Result<Handle, &'static str> {
        let at = self.count.get();
        self.handles
            .get(at)
            .ok_or("the test made more handles than Made keeps")?
            .set(h.0);
        self.count.set(at + 1);
        Ok(h)
    }

    fn created(&self, c: &Caller, number: u16, args: &[u64]) -> Result<Handle, &'static str> {
        self.keep(c.created(number, args)?)
    }

    fn insert(&self, c: &Caller, object: Object, rights: Rights) -> Result<Handle, &'static str> {
        self.keep(c.insert(object, rights)?)
    }

    fn close_all(&self, c: &Caller) {
        for handle in &self.handles[..self.count.get()] {
            let _section = crate::obj::lock();
            let _ = process::close_handle(c.process, Handle(handle.get()), CAUSE);
        }
    }
}

/// SELF owns one paid NONE capability; CURRENT compares actual Thread objects.
pub fn object_info_self_thread_has_exact_ownership(_: &Boot) -> Result<(), &'static str> {
    let threads = thread::in_use();
    let processes = process::in_use();
    let result = with_caller(|c| {
        let made = Made::new();
        // The handles are closed whatever the checks found.
        let checked = self_thread_cases(c, &made);
        made.close_all(c);
        checked
    });
    result?;
    check(
        thread::in_use() == threads && process::in_use() == processes,
        "SELF leaked a Thread or Process reference after caller cleanup",
    )
}

fn self_thread_cases(c: &Caller, made: &Made) -> Result<(), &'static str> {
    let n = Call::ObjectInfo.number();
    let used = process::quota(c.process).used();
    with_quota_left(c, 0, || {
        c.fails(n, &[0, abi::INFO_THREAD_SELF, 0], Error::NoMemory)
    })?;
    check(
        process::quota(c.process).used() == used && process::handle_counts(c.process).0 == 0,
        "failed SELF left a charge or handle",
    )?;
    c.fails(n, &[1, abi::INFO_THREAD_SELF, 0], Error::InvalidArgs)?;
    // Only MANAGE, DUPLICATE and TRANSFER may be asked for.
    // Bits above the 32 of a right count too.
    c.fails(
        n,
        &[
            0,
            abi::INFO_THREAD_SELF,
            1 << 32 | u64::from(Rights::MANAGE.0),
        ],
        Error::InvalidArgs,
    )?;
    for extra in [Rights::SEND, Rights::RECEIVE, Rights::DEVICE, Rights::ALL] {
        c.fails(
            n,
            &[0, abi::INFO_THREAD_SELF, u64::from(extra.0)],
            Error::InvalidArgs,
        )?;
        c.fails(
            n,
            &[
                0,
                abi::INFO_THREAD_SELF,
                u64::from(extra.union(Rights::MANAGE).0),
            ],
            Error::InvalidArgs,
        )?;
    }
    with_quota_left(c, 0, || {
        c.fails(
            n,
            &[0, abi::INFO_THREAD_SELF, u64::from(Rights::MANAGE.0)],
            Error::NoMemory,
        )
    })?;
    // Every subset of MANAGE | DUPLICATE | TRANSFER is granted exactly.
    for bits in 0..8u32 {
        let mut rights = Rights::NONE;
        for (bit, right) in [Rights::MANAGE, Rights::DUPLICATE, Rights::TRANSFER]
            .into_iter()
            .enumerate()
        {
            if bits & (1 << bit) != 0 {
                rights = rights.union(right);
            }
        }
        let granted = made.created(c, n, &[0, abi::INFO_THREAD_SELF, u64::from(rights.0)])?;
        // SAFETY: the caller retains its process while this table is read.
        let (_, held) = unsafe { c.process.as_ref() }
            .lookup_with_rights(granted, Rights::NONE, Object::thread)
            .map_err(|_| "subset SELF lookup failed")?;
        check(held == rights, "SELF granted other rights than asked for")?;
        c.succeeds(n, &[granted.0, abi::INFO_THREAD_CURRENT, 0], &[1])?;
        c.close(granted)?;
    }
    let managed = made.created(
        c,
        n,
        &[0, abi::INFO_THREAD_SELF, u64::from(Rights::MANAGE.0)],
    )?;
    // SAFETY: the caller retains its process while this table is read.
    let (_, rights) = unsafe { c.process.as_ref() }
        .lookup_with_rights(managed, Rights::MANAGE, Object::thread)
        .map_err(|_| "managed SELF lookup failed")?;
    check(rights == Rights::MANAGE, "SELF granted extra rights")?;
    c.fails(
        Call::HandleDuplicate.number(),
        &[managed.0, u64::from(Rights::NONE.0), 0, 0],
        Error::AccessDenied,
    )?;
    c.close(managed)?;
    let first = made.created(c, n, &[0, abi::INFO_THREAD_SELF, 0])?;
    let second = made.created(c, n, &[0, abi::INFO_THREAD_SELF, 0])?;
    check(first != second, "SELF reused a live numeric handle")?;
    c.succeeds(n, &[first.0, abi::INFO_THREAD_CURRENT, 0], &[1])?;
    // The reserved register of CURRENT is refused on a handle that fits.
    c.fails(
        n,
        &[first.0, abi::INFO_THREAD_CURRENT, 1],
        Error::InvalidArgs,
    )?;
    c.succeeds(n, &[second.0, abi::INFO_THREAD_CURRENT, 0], &[1])?;
    c.fails(
        Call::HandleDuplicate.number(),
        &[first.0, Rights::NONE.0.into(), 0, 0],
        Error::AccessDenied,
    )?;
    c.fails(Call::ThreadStart.number(), &[first.0], Error::AccessDenied)?;
    let resource = made.insert(c, Object::Resource, Rights::NONE)?;
    c.fails(
        n,
        &[resource.0, abi::INFO_THREAD_CURRENT, 0],
        Error::WrongType,
    )?;
    c.fails(n, &[0, abi::INFO_THREAD_CURRENT, 0], Error::BadHandle)?;
    c.fails(
        n,
        &[resource.0, abi::INFO_THREAD_CURRENT, 1],
        Error::InvalidArgs,
    )?;
    c.close(resource)?;
    let other = Caller::new()?;
    let supplied = match made.insert(c, Object::Thread(other.thread), Rights::NONE) {
        Ok(supplied) => supplied,
        Err(e) => {
            other.release();
            return Err(e);
        }
    };
    let compared = c.succeeds(n, &[supplied.0, abi::INFO_THREAD_CURRENT, 0], &[0]);
    c.close(supplied)?;
    other.release();
    compared?;
    let before = thread::info(c.thread).0;
    c.close(first)?;
    c.fails(n, &[first.0, abi::INFO_THREAD_CURRENT, 0], Error::BadHandle)?;
    check(
        thread::info(c.thread).0.to_words() == before.to_words(),
        "SELF Close changed the thread",
    )?;
    let fresh = made.created(c, n, &[0, abi::INFO_THREAD_SELF, 0])?;
    check(fresh != first, "SELF revived a stale handle generation")?;
    c.succeeds(n, &[fresh.0, abi::INFO_THREAD_CURRENT, 0], &[1])?;
    c.close(fresh)?;
    c.close(second)?;
    let warmed = process::quota(c.process).used();
    let mut full = [Handle::INVALID; LIMIT as usize];
    for h in &mut full {
        *h = made.created(c, n, &[0, abi::INFO_THREAD_SELF, 0])?;
    }
    c.fails(n, &[0, abi::INFO_THREAD_SELF, 0], Error::LimitReached)?;
    c.fails(
        n,
        &[0, abi::INFO_THREAD_SELF, u64::from(Rights::MANAGE.0)],
        Error::LimitReached,
    )?;
    check(
        process::quota(c.process).used() == warmed && process::handle_counts(c.process).0 == LIMIT,
        "full-table SELF left an extra charge or handle",
    )?;
    for h in full {
        c.close(h)?;
    }
    check(
        process::handle_counts(c.process).0 == 0,
        "SELF handles remained live",
    )
}

/// The register x2 of object_info is reserved for the kinds that make no use
/// of it (spec 11): with a handle of the kind's own type and x2 other than 0
/// the call is INVALID_ARGS, before the handle is looked at (a bad handle
/// gives INVALID_ARGS too), and with x2 = 0 the same handle is answered.
/// KERNEL_STATS takes 0 and 1, so 2 is refused. One case for each kind, so
/// that a kind which loses its check does not pass unseen.
pub fn object_info_refuses_a_reserved_x2_for_every_kind(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let made = Made::new();
        let checked = reserved_x2_cases(c, &made);
        made.close_all(c);
        checked
    })?;
    cleanup::drain();
    with_binding(LINE, false, |c, _, binding| {
        reserved_x2_case(c, binding, INFO_IRQ, "IRQ", 1)
    })
}

/// The call on `handle` with `kind` answers x2 = 0, and refuses `refused`
/// and the largest value in x2, on `handle` and on a bad handle alike.
fn reserved_x2_case(
    c: &Caller,
    handle: Handle,
    kind: u64,
    name: &str,
    refused: u64,
) -> Result<(), &'static str> {
    let n = Call::ObjectInfo.number();
    if c.call(n, &[handle.0, kind, 0])[0] != 0 {
        kprintln!("object_info {name}: x2 = 0 was refused on a handle of the kind");
        return Err("object_info refused x2 = 0");
    }
    for x2 in [refused, u64::MAX] {
        if c.fails(n, &[handle.0, kind, x2], Error::InvalidArgs)
            .is_err()
        {
            kprintln!("object_info {name}: x2 = {x2:#x} was not refused");
            return Err("object_info took a reserved x2");
        }
        if c.fails(n, &[0, kind, x2], Error::InvalidArgs).is_err() {
            kprintln!("object_info {name}: x2 = {x2:#x} was not checked before the handle");
            return Err("object_info looked at the handle before the reserved x2");
        }
    }
    Ok(())
}

fn reserved_x2_cases(c: &Caller, made: &Made) -> Result<(), &'static str> {
    let n = Call::ObjectInfo.number();
    let process = made.insert(c, Object::Process(c.process), Rights::NONE)?;
    let stats = made.insert(c, Object::Resource, Rights::KSTATS)?;
    let thread = made.created(c, n, &[0, abi::INFO_THREAD_SELF, 0])?;
    let (memory, _) = make_memory(c, 1)?;
    let memory = made.keep(memory)?;
    let channel = made.created(c, Call::CreateChannel.number(), &[10, 0])?;
    for (kind, name, handle) in [
        (abi::INFO_PROCESS_STATE, "PROCESS_STATE", process),
        (INFO_PROCESS_MEMORY, "PROCESS_MEMORY", process),
        (INFO_PROCESS_HANDLES, "PROCESS_HANDLES", process),
        (abi::INFO_MEMORY, "MEMORY", memory),
        (abi::INFO_THREAD_STATE, "THREAD_STATE", thread),
        (abi::INFO_THREAD_CURRENT, "THREAD_CURRENT", thread),
        (abi::INFO_CHANNEL, "CHANNEL", channel),
        (INFO_KERNEL_STATS, "KERNEL_STATS", stats),
    ] {
        // KERNEL_STATS takes 0 and 1.
        let refused = if kind == INFO_KERNEL_STATS { 2 } else { 1 };
        reserved_x2_case(c, handle, kind, name, refused)?;
    }
    Ok(())
}

/// object_info LABEL (spec 5.3, 11): a labelled copy's label goes to a
/// caller that holds the same channel with RECEIVE, through its handle or
/// through a labelled copy with RECEIVE, and to nobody else: a receiver
/// handle without RECEIVE and a handle of another channel are
/// ACCESS_DENIED, a channel handle without a label in x0 is WRONG_TYPE, a
/// bad x2 is BAD_HANDLE. Nothing goes into the channel's queue.
pub fn object_info_label_answers_the_channels_owner(_: &Boot) -> Result<(), &'static str> {
    let (sessions, channels) = (session::in_use(), channel::in_use());
    with_caller(|c| {
        let own = c.created(Call::CreateChannel.number(), &[10, 0])?;
        let other = c.created(Call::CreateChannel.number(), &[10, 0])?;
        let result = label_cases(c, own, other);
        c.close(own)?;
        c.close(other)?;
        result
    })?;
    cleanup::drain();
    check(
        session::in_use() == sessions && channel::in_use() == channels,
        "a session or a channel of the test stayed in its pool",
    )
}

fn label_cases(c: &Caller, own: Handle, other: Handle) -> Result<(), &'static str> {
    let (n, d) = (Call::ObjectInfo.number(), Call::HandleDuplicate.number());
    let notify = u64::from((Rights::NOTIFY | Rights::DUPLICATE).0);
    let copy = c.created(d, &[own.0, notify, 0x1D_0007, 10])?;
    let sender = c.created(d, &[own.0, u64::from(Rights::NOTIFY.0), 0, 0])?;
    let receiver = c.created(d, &[own.0, u64::from(Rights::RECEIVE.0), 9, 10])?;
    let result = (|| {
        c.succeeds(n, &[copy.0, INFO_LABEL, own.0], &[0x1D_0007])?;
        c.succeeds(n, &[copy.0, INFO_LABEL, receiver.0], &[0x1D_0007])?;
        c.fails(n, &[copy.0, INFO_LABEL, sender.0], Error::AccessDenied)?;
        c.fails(n, &[copy.0, INFO_LABEL, other.0], Error::AccessDenied)?;
        c.fails(n, &[own.0, INFO_LABEL, own.0], Error::WrongType)?;
        c.fails(n, &[copy.0, INFO_LABEL, 0xBAD], Error::BadHandle)?;
        let ch = channel_of(c, own)?;
        check(
            channel::info(ch).queued == 0,
            "a label read put something into the channel's queue",
        )
    })();
    for h in [copy, sender, receiver] {
        c.close(h)?;
    }
    result
}

/// object_info CPU (abi::INFO_CPU) needs no handle and no lock: it gives the
/// CPUs up, the ticks since the CPU started, asleep and in entries, and the
/// caller's CPU; a CPU past those up and a handle in x0 are INVALID_ARGS; an
/// entry from EL0 that polls adds its length to the time in entries, and
/// nothing else.
pub fn object_info_cpu_reads_the_time_of_a_cpu(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let n = Call::ObjectInfo.number();
        let cpus = crate::smp::cpus() as u64;
        let here = arch::cpu::this().index() as u64;
        let before = c.call(n, &[0, abi::INFO_CPU, here]);
        check(
            before[0] == 0,
            "object_info CPU refused the CPU of the caller",
        )?;
        check(
            before[1] == cpus && before[5] == here,
            "object_info CPU gave a wrong count of CPUs or CPU of the caller",
        )?;
        check(
            before[2] > 0 && before[3].saturating_add(before[4]) <= before[2],
            "the time asleep and in entries exceeds the time since the start",
        )?;
        c.fails(n, &[0, abi::INFO_CPU, cpus], Error::InvalidArgs)?;
        c.fails(n, &[0, abi::INFO_CPU, u64::MAX], Error::InvalidArgs)?;
        let process = c.created(n, &[0, abi::INFO_THREAD_SELF, 0])?;
        c.fails(n, &[process.0, abi::INFO_CPU, here], Error::InvalidArgs)?;
        c.close(process)?;
        // An entry that lasts at least a tick adds to the system time.
        let first = sched::entry_started();
        while timer::now() == first {
            core::hint::spin_loop();
        }
        sched::entry_polled();
        let after = c.call(n, &[0, abi::INFO_CPU, here]);
        check(
            after[4] > before[4] && after[3] >= before[3],
            "a polled entry did not add to the system time",
        )
    })
}

/// object_info CPU_TIMERS (abi::INFO_CPU_TIMERS) needs the resource with KSTATS: it gives the
/// nearest deadline of the CPU's timers, the deadline its timer is armed for,
/// the pending levels and the cleanup queue; a CPU past those up is
/// INVALID_ARGS, a resource without the right ACCESS_DENIED.
pub fn object_info_cpu_timers_reads_the_timers_of_a_cpu(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let n = Call::ObjectInfo.number();
        let stats = c.insert(Object::Resource, Rights::KSTATS)?.0;
        let here = arch::cpu::this().index() as u64;
        let ch = owned_channel(c.process)?;
        let t = timers::create(c.process, ch, 0, 10).map_err(|_| "no timer")?;
        let at = timer::now() + 1_000_000_000;
        let armed = timers::set(t, at, CAUSE);
        let h = process::insert_handle(c.process, Object::Timer(t), OWNER_RIGHTS);
        // SAFETY: the reference `create` handed out goes; the handle, if it
        // went in, holds the timer.
        unsafe { timers::release(t, CAUSE) };
        armed.map_err(|_| "a timer was not armed")?;
        h.map_err(|_| "a handle did not go in")?;
        cleanup::drain();
        let words = c.call(n, &[stats, abi::INFO_CPU_TIMERS, here]);
        check(words[0] == 0, "object_info CPU_TIMERS refused the CPU")?;
        let got = abi::CpuTimers::from_words([words[1], words[2], words[3], words[4], words[5]]);
        check(
            got.pending == 0 && got.cleanup_top == 0 && got.cleanup_len == 0,
            "a queue that was drained is not empty",
        )?;
        check(got.nearest == at, "the nearest deadline is not the timer's")?;
        check(
            got.armed == sched::view().armed.unwrap_or(0),
            "the armed deadline is not the scheduler's",
        )?;
        // A deadline that passed and was taken by the interrupt's path waits in
        // the cleanup queue: its level is pending and its deadline left the
        // nearest one, until the firing runs.
        const LEVEL: u8 = 12;
        let t = timers::create(c.process, ch, 1, LEVEL).map_err(|_| "no second timer")?;
        // A deadline that is over by the time it is set fires in the call: a host that stood still
        // for that long gets a later one.
        let mut passing = 0;
        let mut armed = Ok(());
        for ms in [1, 10, 100] {
            passing = timer::now() + timer::clock().ns_to_ticks(ms * 1_000_000);
            armed = timers::set(t, passing, CAUSE);
            if armed.is_err() || timer::now() < passing {
                break;
            }
            cleanup::drain();
        }
        let h = process::insert_handle(c.process, Object::Timer(t), OWNER_RIGHTS);
        // SAFETY: as above.
        unsafe { timers::release(t, CAUSE) };
        armed.map_err(|_| "the second timer was not armed")?;
        h.map_err(|_| "the second handle did not go in")?;
        while timer::now() <= passing {}
        crate::timer::expire(timer::now());
        let words = c.call(n, &[stats, abi::INFO_CPU_TIMERS, here]);
        check(words[0] == 0, "object_info CPU_TIMERS refused the CPU")?;
        let got = abi::CpuTimers::from_words([words[1], words[2], words[3], words[4], words[5]]);
        check(
            got.pending == 1 << LEVEL
                && got.cleanup_top == u64::from(LEVEL)
                && got.cleanup_len == 1,
            "the firing that waits is not in the words",
        )?;
        check(got.nearest == at, "a pending level's deadline counts")?;
        cleanup::drain();
        let words = c.call(n, &[stats, abi::INFO_CPU_TIMERS, here]);
        let got = abi::CpuTimers::from_words([words[1], words[2], words[3], words[4], words[5]]);
        check(
            got.pending == 0 && got.cleanup_top == 0 && got.cleanup_len == 0,
            "the firing that ran stays in the words",
        )?;
        let cpus = crate::smp::cpus() as u64;
        c.fails(n, &[stats, abi::INFO_CPU_TIMERS, cpus], Error::InvalidArgs)?;
        c.fails(
            n,
            &[stats, abi::INFO_CPU_TIMERS, u64::MAX],
            Error::InvalidArgs,
        )?;
        c.fails(n, &[0, abi::INFO_CPU_TIMERS, here], Error::BadHandle)?;
        let bare = c.insert(Object::Resource, Rights::NONE)?;
        c.fails(
            n,
            &[bare.0, abi::INFO_CPU_TIMERS, here],
            Error::AccessDenied,
        )?;
        c.close(bare)?;
        c.close(Handle(stats))
    })
}

/// object_info STAMPS (abi::INFO_STAMPS) belongs to the build with the
/// feature `stamps`: any other kernel does not know the kind and answers
/// INVALID_ARGS whatever the handle is. The stamps build answers a handle
/// without KSTATS with ACCESS_DENIED and a CPU that is not up with
/// INVALID_ARGS, has a ring on every CPU that is up, and gives back the record
/// of a point that was just made, with its key, point and CPU.
pub fn object_info_stamps_exists_only_in_the_stamps_build(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let n = Call::ObjectInfo.number();
        let stats = c.insert(Object::Resource, Rights::KSTATS)?;
        let plain = c.insert(Object::Resource, Rights::NONE)?;
        let cpus = crate::smp::cpus() as u64;
        let past = cpus << abi::STAMPS_CPU_SHIFT;
        let result = (|| {
            if cfg!(feature = "stamps") {
                c.fails(n, &[plain.0, abi::INFO_STAMPS, 0], Error::AccessDenied)?;
                c.fails(n, &[stats.0, abi::INFO_STAMPS, past], Error::InvalidArgs)?;
                // The caller has no message buffer: the records have no place to go.
                c.fails(n, &[stats.0, abi::INFO_STAMPS, 0], Error::InvalidArgs)?;
                stamps_cases(cpus as usize)?;
                stamps_serial_calls(c, stats, plain)?;
                stamps_pc_calls(c, stats, plain, cpus)
            } else {
                for args in [[stats.0, abi::INFO_STAMPS, 0], [0, abi::INFO_STAMPS, past]] {
                    c.fails(n, &args, Error::InvalidArgs)?;
                }
                Ok(())
            }
        })();
        c.close(stats)?;
        c.close(plain)?;
        result
    })
}

#[cfg(feature = "stamps-detail")]
fn retired_copy() -> Result<(), &'static str> {
    with_caller(|a| {
        with_caller(|b| {
            for c in [a, b] {
                thread::give_buffer(c.thread, BUFFER as usize).map_err(|_| "detail copy buffer")?;
            }
            let sender = thread::index(a.thread);
            let receiver = thread::index(b.thread);
            let cpu = arch::cpu::this().index();
            let first = crate::stamps::read(cpu, 0, |_, _| {})
                .ok_or("detail ring")?
                .head;
            {
                let _section = crate::obj::lock();
                // SAFETY: both callers are stopped with distinct mapped buffers.
                // Retire the receiver under the scheduler lock; keep both
                // references until after the deferred copy.
                unsafe {
                    thread::copy_later(b.thread, a.thread, 64..abi::MESSAGE_MAX);
                    crate::sched::locked(|k| thread::give_number(b.thread, k.tokens));
                }
            }
            thread::flush_copy();
            let mut copies = 0;
            crate::stamps::read(cpu, first, |_, [_, word]| {
                if abi::Detail::decode((word >> 32) as u8, word as u32)
                    == Some(abi::Detail::Copy {
                        sender,
                        receiver,
                        bytes: 960,
                    })
                {
                    copies += 1;
                }
            });
            check(
                thread::try_index(b.thread).is_none() && copies == 1,
                "detail: retired COPY number",
            )
        })
    })
}

#[cfg(feature = "stamps")]
fn stamps_cases(cpus: usize) -> Result<(), &'static str> {
    #[cfg(feature = "stamps-detail")]
    retired_copy()?;
    #[cfg(feature = "stamps-detail")]
    let capture = (
        crate::stamps::read(0, 0, |_, _| {})
            .ok_or("detail ring")?
            .head,
        crate::obj::takes(),
    );
    // Test-only kind 43 isolates this section in both measurement builds.
    crate::obj::serving(43);
    drop(crate::obj::lock());
    #[cfg(feature = "stamps-detail")]
    {
        let (first, before) = capture;
        let mut records = 0;
        let mut duration = 0;
        crate::stamps::read(0, first, |_, [_, word]| {
            if let Some(abi::Detail::Obj { kind: 43, ticks }) =
                abi::Detail::decode((word >> 32) as u8, word as u32)
            {
                records += 1;
                duration = u64::from(ticks);
            }
        });
        check(
            records == 1 && crate::obj::takes().wrapping_sub(before) == 1 && duration > 0,
            "detail: OBJ count or kind",
        )?;
        #[cfg(feature = "measure")]
        check(
            duration >= crate::obj::holds_by_kind()[43],
            "detail: OBJ shorter than hold",
        )?;
    }
    for cpu in 0..cpus {
        check(
            crate::stamps::read(cpu, 0, |_, _| {}).is_some(),
            "a CPU that is up has no ring of stamps",
        )?;
    }
    let here = arch::cpu::this().index();
    let before = crate::stamps::read(here, 0, |_, _| {})
        .ok_or("no ring on this CPU")?
        .head;
    crate::stamps::irq(0x1234);
    let mut got = [0u64; 2];
    let b = crate::stamps::read(here, before, |_, w| got = w).ok_or("no ring on this CPU")?;
    check(
        b.head == before + 1 && b.count == 1 && b.next == before + 1 && b.torn == 0,
        "the point did not make exactly one record",
    )?;
    check(
        got[1] == kcore::stamps::pack(0, abi::STAMP_IRQ, here as u8, 0x1234)[1]
            && got[0] <= timer::now(),
        "the record of the point has the wrong key, point or CPU",
    )?;
    // A cursor at the head gives nothing and stays.
    let b = crate::stamps::read(here, b.head, |_, _| {}).ok_or("no ring on this CPU")?;
    check(
        b.count == 0 && b.next == b.head,
        "a cursor at the head gave records",
    )
}

/// The serial of a process (`stamps`): INFO_PROCESS_SERIAL by the handle of a process with
/// MANAGE, and STAMPS_THREAD_PROCESS by the number of a thread, agree; a free number gives 0,
/// a number past the table INVALID_ARGS; the rights and the type of the handle are checked.
#[cfg(feature = "stamps")]
fn stamps_serial_calls(c: &Caller, stats: Handle, plain: Handle) -> Result<(), &'static str> {
    let n = Call::ObjectInfo.number();
    let by_number = abi::STAMPS_THREAD_PROCESS;
    let own = c.insert(Object::Process(c.process), Rights::MANAGE)?;
    let weak = c.insert(Object::Process(c.process), Rights::NONE)?;
    let thread = c.insert(Object::Thread(c.thread), Rights::MANAGE)?;
    let result = (|| {
        let number = crate::thread::try_index(c.thread).ok_or("the test's thread has no number")?;
        let serial = c.call(n, &[own.0, abi::INFO_PROCESS_SERIAL, 0]);
        check(serial[0] == 0 && serial[1] != 0, "no serial for a process")?;
        let mine = c.call(
            n,
            &[stats.0, abi::INFO_STAMPS, by_number, u64::from(number)],
        );
        check(
            mine[0] == 0 && mine[1] == serial[1],
            "the serial of the thread's number is not the serial of its process",
        )?;
        let other = Caller::new()?;
        let h = other.insert(Object::Process(other.process), Rights::MANAGE)?;
        let second = other.call(n, &[h.0, abi::INFO_PROCESS_SERIAL, 0]);
        let theirs = crate::thread::try_index(other.thread).ok_or("no number");
        let at = theirs.map(|t| c.call(n, &[stats.0, abi::INFO_STAMPS, by_number, u64::from(t)]));
        other.release();
        check(
            second[0] == 0 && second[1] != serial[1] && second[1] > serial[1],
            "two processes have one serial, or the serials do not rise",
        )?;
        check(
            at?[1] == second[1],
            "the number of another thread names another process' serial",
        )?;
        // A number nobody holds: the table has 1024 places, and the last is free in a test.
        let free = (0..crate::thread::THREADS as u64)
            .find(|&i| c.call(n, &[stats.0, abi::INFO_STAMPS, by_number, i])[1] == 0)
            .ok_or("every number is taken")?;
        check(
            c.call(n, &[stats.0, abi::INFO_STAMPS, by_number, free])[0] == 0,
            "a free number is refused",
        )?;
        let past = crate::thread::THREADS as u64;
        c.fails(
            n,
            &[stats.0, abi::INFO_STAMPS, by_number, past],
            Error::InvalidArgs,
        )?;
        c.fails(
            n,
            &[stats.0, abi::INFO_STAMPS, by_number, u64::MAX],
            Error::InvalidArgs,
        )?;
        c.fails(
            n,
            &[plain.0, abi::INFO_STAMPS, by_number, 0],
            Error::AccessDenied,
        )?;
        c.fails(
            n,
            &[weak.0, abi::INFO_PROCESS_SERIAL, 0],
            Error::AccessDenied,
        )?;
        c.fails(
            n,
            &[thread.0, abi::INFO_PROCESS_SERIAL, 0],
            Error::WrongType,
        )?;
        c.fails(n, &[own.0, abi::INFO_PROCESS_SERIAL, 1], Error::InvalidArgs)?;
        Ok(())
    })();
    c.close(own)?;
    c.close(weak)?;
    c.close(thread)?;
    result
}

#[cfg(not(feature = "stamps"))]
fn stamps_serial_calls(_: &Caller, _: Handle, _: Handle) -> Result<(), &'static str> {
    // A kernel without `stamps` has no arm for the kind of the serial of a process: the match
    // of `object_info` answers INVALID_ARGS for it as for any unknown kind, and the build adds
    // no test code, so that the bytes of the test kernel stay those of the base.
    Ok(())
}

#[cfg(not(feature = "stamps"))]
fn stamps_cases(_: usize) -> Result<(), &'static str> {
    Ok(())
}

/// The sampler's ring and its calls (`stamps-pc`): a ring on every CPU that is up, the
/// counters and the serial in registers, and the bounds of the ring: a full ring gives
/// the newest records, in portions of at most STAMPS_BATCH, the cursor inside what it holds.
#[cfg(feature = "stamps-pc")]
fn stamps_pc_calls(
    c: &Caller,
    stats: Handle,
    plain: Handle,
    cpus: u64,
) -> Result<(), &'static str> {
    let n = Call::ObjectInfo.number();
    let pc = abi::STAMPS_PC;
    let past = cpus << abi::STAMPS_CPU_SHIFT;
    for cpu in 0..cpus as usize {
        check(
            crate::stamps::pc_read(cpu, 0, |_, _| {}).is_some()
                && crate::stamps::pc_stats(cpu).is_some(),
            "a CPU that is up has no ring of samples",
        )?;
    }
    c.fails(n, &[plain.0, abi::INFO_STAMPS, pc], Error::AccessDenied)?;
    c.fails(
        n,
        &[stats.0, abi::INFO_STAMPS, pc | past],
        Error::InvalidArgs,
    )?;
    c.fails(
        n,
        &[stats.0, abi::INFO_STAMPS, pc | abi::STAMPS_PC_STATS | past],
        Error::InvalidArgs,
    )?;
    // The caller has no message buffer: the samples have no place to go.
    c.fails(n, &[stats.0, abi::INFO_STAMPS, pc], Error::InvalidArgs)?;
    // The counters need none, and the period is the 1 ms of the counter's frequency.
    let x = c.call(n, &[stats.0, abi::INFO_STAMPS, pc | abi::STAMPS_PC_STATS]);
    check(
        x[0] == 0 && x[4] == timer::frequency() / 1000,
        "the counters of the sampler did not come back",
    )?;
    // A handle that is neither a thread nor a process has no serial.
    check(
        c.call(
            n,
            &[
                stats.0,
                abi::INFO_STAMPS,
                pc | abi::STAMPS_PC_PROCESS,
                stats.0,
            ],
        )[0] != 0,
        "a resource has a process serial",
    )?;
    let here = arch::cpu::this().index();
    let at = |first| crate::stamps::pc_read(here, first, |_, _| {}).ok_or("no ring of samples");
    let before = at(0)?.head;
    crate::stamps::pc_push_test(abi::pack_pc(5, 0x40_0abc, 12, 3));
    let mut got = [0u64; 2];
    let b = crate::stamps::pc_read(here, before, |_, w| got = w).ok_or("no ring of samples")?;
    check(
        b.head == before + 1
            && b.count == 1
            && b.torn == 0
            && abi::unpack_pc(got) == (5, 0x40_0abc, 12, 3),
        "the sample did not come back whole",
    )?;
    // A ring written past its size: the head counts them all, a read from the first
    // record holds the newest ones in portions that stay within the batch, and the
    // cursor never lies before what the ring holds.
    let made = kcore::stamps::PC_RECORDS as u64 + 3;
    for i in 0..made {
        crate::stamps::pc_push_test(abi::pack_pc(i, 0x1000 + i, 1, 1));
    }
    let b = at(0)?;
    check(b.head == before + 1 + made, "the head lost a sample")?;
    check(
        b.count <= abi::STAMPS_BATCH as u64
            && b.next <= b.head
            && b.next - b.count + 1 >= b.head - kcore::stamps::PC_RECORDS as u64,
        "a read of a full ring went outside the portion or before the oldest record",
    )?;
    let b = at(b.head - 1)?;
    check(
        b.count == 1 && b.next == b.head,
        "the last record is not the last",
    )
}

#[cfg(not(feature = "stamps"))]
fn stamps_pc_calls(_: &Caller, _: Handle, _: Handle, _: u64) -> Result<(), &'static str> {
    Ok(())
}

#[cfg(all(feature = "stamps", not(feature = "stamps-pc")))]
fn stamps_pc_calls(c: &Caller, stats: Handle, _: Handle, _: u64) -> Result<(), &'static str> {
    // The kernel with points only does not know the sampler's bit.
    c.fails(
        Call::ObjectInfo.number(),
        &[stats.0, abi::INFO_STAMPS, abi::STAMPS_PC],
        Error::InvalidArgs,
    )
}

/// A handle holds its object: the last close queues a thread and a
/// process for cleanup at the level of the caller, 10, and their portions
/// let them go back to their pools; a closed handle is bad from then on.
pub fn closing_a_handle_releases_its_object(_: &Boot) -> Result<(), &'static str> {
    let (processes, threads) = (process::in_use(), thread::in_use());
    with_caller(|c| {
        let other = process::create_root(QUOTA, LIMIT, CEILING).map_err(|_| "no second process")?;
        let t = match thread::create(other, USER_VA, USER_VA, 0, 10, Policy::Fifo) {
            Ok(t) => t,
            Err(_) => {
                // SAFETY: the process is the test's, and nothing uses it afterwards.
                unsafe { process::release(other, CAUSE) };
                return Err("no second thread");
            }
        };
        let handles = (
            c.insert(Object::Process(other), OWNER_RIGHTS),
            c.insert(Object::Thread(t), OWNER_RIGHTS),
        );
        // SAFETY: the test's references go; the handles, if any, hold the
        // objects from here on.
        unsafe {
            thread::release(t, CAUSE);
            process::release(other, CAUSE);
        }
        let (Ok(hp), Ok(ht)) = handles else {
            return Err("a handle did not go in");
        };
        close_cases(c, hp, ht, processes, threads)
    })?;
    check(
        process::in_use() == processes && thread::in_use() == threads,
        "the test's processes or threads stayed in their pools",
    )
}

fn close_cases(
    c: &Caller,
    hp: Handle,
    ht: Handle,
    processes: usize,
    threads: usize,
) -> Result<(), &'static str> {
    let n = Call::HandleClose.number();
    check(
        process::in_use() == processes + 2 && thread::in_use() == threads + 2,
        "a handle does not hold its object",
    )?;
    c.succeeds(n, &[ht.0], &[])?;
    check(
        thread::in_use() == threads + 2 && (cleanup::len(), cleanup::top()) == (1, Some(10)),
        "the last handle to a thread closed, and the thread was not queued at the caller's level",
    )?;
    cleanup::drain();
    check(
        thread::in_use() == threads + 1,
        "the last handle to a thread closed, and the thread stayed",
    )?;
    c.fails(n, &[ht.0], Error::BadHandle)?;
    c.succeeds(n, &[hp.0], &[])?;
    check(
        process::in_use() == processes + 2 && cleanup::len() == 1,
        "the last handle to a process closed, and the process was not queued",
    )?;
    cleanup::drain();
    check(
        process::in_use() == processes + 1,
        "the last handle to a process closed, and the process stayed",
    )?;
    c.fails(n, &[hp.0], Error::BadHandle)?;
    c.fails(n, &[0], Error::BadHandle)?;
    let resource = c.insert(Object::Resource, INIT_RESOURCE_RIGHTS)?;
    c.succeeds(n, &[resource.0], &[])?;
    c.fails(n, &[resource.0], Error::BadHandle)
}

/// thread_set_priority on a stopped thread only takes the new values
/// (spec 8, 11): its base and effective priority and its policy change,
/// and it stays stopped. The thread's process has ceiling 20. The checks
/// of the call are the test init's
/// (thread_set_priority_checks_its_arguments).
pub fn stopped_thread_takes_its_new_priority(_: &Boot) -> Result<(), &'static str> {
    let callers = [63, 20].map(Caller::with_ceiling);
    let result = match &callers {
        [Ok(c), Ok(low)] => set_priority_handles(c, low),
        _ => Err("no process or thread"),
    };
    for caller in callers.into_iter().flatten() {
        caller.release();
    }
    result
}

fn set_priority_handles(c: &Caller, low: &Caller) -> Result<(), &'static str> {
    let h = c.insert(Object::Thread(low.thread), Rights::MANAGE)?;
    set_priority_cases(c, low.thread, h)
}

fn set_priority_cases(c: &Caller, low: NonNull<Thread>, h: Handle) -> Result<(), &'static str> {
    let n = Call::ThreadSetPriority.number();
    let rr = Policy::RoundRobin as u64;
    c.succeeds(n, &[h.0, 20, rr], &[])?;
    // SAFETY: the thread is the test's and never runs.
    let t = unsafe { low.as_ref() };
    check(
        t.sched.base() == 20
            && t.sched.priority() == 20
            && t.sched.policy() == Policy::RoundRobin
            && t.sched.state() == State::Stopped,
        "a stopped thread did not take its new priority and policy",
    )
}

/// No thread is FIFO where the lower of the ceilings of its process and of
/// the caller is the level of the ordinary programs: thread_create and
/// thread_set_priority answer ACCESS_DENIED, and round robin goes through
/// (spec 8). The caller of ceiling 2 or 3 holds a process of ceiling 63.
pub fn fifo_is_refused_at_the_ordinary_ceiling(_: &Boot) -> Result<(), &'static str> {
    // The kernel makes the thread of each caller at 1, under every ceiling here.
    let callers = [63, 3, 2].map(|ceiling| Caller::with_quota(QUOTA, LIMIT, ceiling, 1));
    let result = match &callers {
        [Ok(high), Ok(three), Ok(two)] => [
            (high, three, true),
            (three, high, true),
            (three, three, true),
            (high, two, false),
            (two, high, false),
            (two, two, false),
        ]
        .into_iter()
        .enumerate()
        .try_for_each(|(n, (caller, target, fifo))| fifo_cases(caller, target, n as u64, fifo)),
        _ => Err("no process or thread"),
    };
    for caller in callers.into_iter().flatten() {
        // The threads the calls made never started: they go with their
        // process.
        // SAFETY: the process is the test's, and nothing of it runs.
        unsafe { process::end(caller.process, ProcessState::Killed, CAUSE) };
        caller.release();
    }
    result
}

/// thread_create and thread_set_priority by `c` on `target`, with FIFO
/// allowed as `fifo` says; `n` gives the threads buffers of their own.
fn fifo_cases(c: &Caller, target: &Caller, n: u64, fifo: bool) -> Result<(), &'static str> {
    let create = Call::ThreadCreate.number();
    let set = Call::ThreadSetPriority.number();
    let rr = Policy::RoundRobin as u64;
    let process = c.insert(Object::Process(target.process), Rights::MANAGE)?;
    for (k, policy) in [FIFO, rr].into_iter().enumerate() {
        let buffer = BUFFER + (n * 2 + k as u64) * 4096;
        let args = thread_args(process.0, USER_VA as u64, 0x80_1000, 1, policy, buffer);
        if policy == FIFO && !fifo {
            c.fails(create, &args, Error::AccessDenied)?;
        } else {
            c.close(c.created(create, &args)?)?;
        }
    }
    let h = c.insert(Object::Thread(target.thread), Rights::MANAGE)?;
    c.succeeds(set, &[h.0, 1, rr], &[])?;
    for policy in [FIFO, FIFO | abi::POLICY_TAIL] {
        if fifo {
            c.succeeds(set, &[h.0, 1, policy], &[])?;
        } else {
            c.fails(set, &[h.0, 1, policy], Error::AccessDenied)?;
        }
    }
    // SAFETY: the thread is the test's and never runs.
    let t = unsafe { target.thread.as_ref() };
    check(
        (t.sched.policy() == Policy::Fifo) == fifo,
        "the policy of the thread is not the one the calls left",
    )?;
    c.close(h)?;
    c.close(process)?;
    cleanup::drain();
    Ok(())
}

/// process_create stops at the caller's limits (spec 7.5, 11): with the
/// caller's table full the call fails with LIMIT_REACHED, and the new
/// process goes again. A good call returns a handle with the owner's
/// rights to a live process with the ceiling given, a child of the
/// caller's process (spec 4). Channels in x3 and x5 have cases of their
/// own (`exit_and_start_cases`). The rest of the call's checks, the
/// caller's own ceiling among them, are the test init's
/// (process_create_checks_its_arguments and its neighbours).
pub fn process_create_checks_the_callers_limits(_: &Boot) -> Result<(), &'static str> {
    let processes = process::in_use();
    let c = Caller::new()?;
    let result = process_create_cases(&c).and_then(|()| exit_and_start_cases(&c));
    c.release();
    result?;
    check(
        process::in_use() == processes,
        "a process of the test stayed in its pool",
    )
}

fn process_create_cases(c: &Caller) -> Result<(), &'static str> {
    let n = Call::ProcessCreate.number();
    // The caller's table has its page of blocks from here on.
    let first = c.insert(Object::Resource, Rights::NONE)?;
    c.close(first)?;
    quota_cases(c, n)?;
    let child = c.created(n, &[CHILD_QUOTA, 16, 30, 0, 0, 0, 0, 0, 0])?;
    // SAFETY: the caller's process is the test's.
    let found = unsafe { c.process.as_ref() }.lookup(child, OWNER_RIGHTS, Object::process);
    // SAFETY: the handle holds the child.
    let good = found.is_ok_and(|p| unsafe {
        p != c.process
            && p.as_ref().ceiling() == 30
            && p.as_ref().state() == ProcessState::Alive
            && process::parent(p) == Some(c.process)
    });
    c.close(child)?;
    check(
        good,
        "the handle does not name a live child of the caller with the owner's rights and its ceiling",
    )?;
    full_table_cases(c, n)
}

/// The child's quota comes off the caller's (spec 7.5): more than is left
/// there is NO_MEMORY. The least quota covers the
/// child's root table and the page of its pool of blocks, which holds its
/// directory and the chunk with entry 0: 8 KiB. A page is NO_MEMORY at
/// entry 0, and the caller gets the quota back whole; the page of its pool
/// of shells, which the child took, stays the caller's (spec 7.8). A
/// thread does not fit in the least child: NO_MEMORY, and what the call
/// took goes back.
fn quota_cases(c: &Caller, n: u16) -> Result<(), &'static str> {
    let page = PAGE_SIZE;
    let q = process::quota(c.process);
    let over = (q.limit() - q.returned() - q.used() + 1).next_multiple_of(page);
    c.fails(n, &[over, 16, 30, 0, 0, 0, 0, 0, 0], Error::NoMemory)?;
    let before = q.used();
    c.fails(n, &[page, 16, 30, 0, 0, 0, 0, 0, 0], Error::NoMemory)?;
    cleanup::drain();
    check(
        process::quota(c.process).used() == before + page,
        "a child that was not made kept the caller's quota beyond the page of its shells",
    )?;
    let least = c.created(n, &[2 * page, 16, 30, 0, 0, 0, 0, 0, 0])?;
    let result = full_child_cases(c, least).and_then(|()| full_table_thread_quota_cases(c, least));
    c.close(least)?;
    cleanup::drain();
    result?;
    check(
        process::quota(c.process).used() == before + page,
        "the least child's quota did not come back",
    )
}

/// Channels in x3 and x5 of process_create, for what a program cannot see
/// (spec 11, 13.3): the caller's full table comes before the channel's
/// slots and the quota (LIMIT_REACHED), and a good call moves x5 into
/// entry 0 of the child's table with its rights, and the caller's handle
/// goes. The test init checks the rest from EL0.
fn exit_and_start_cases(c: &Caller) -> Result<(), &'static str> {
    let n = Call::ProcessCreate.number();
    let q = CHILD_QUOTA;
    let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
    let result = with_full_table(c, n, &[q, 16, 20, h.0, 5, 0, 0, 0, 0])
        .and_then(|()| channel_of(c, h))
        .and_then(|ch| moved_start(c, h, ch));
    c.close(h)?;
    cleanup::drain();
    result
}

/// x5 moves: a copy with NOTIFY and TRANSFER goes into entry 0 of the
/// child's table with those rights, and the caller's handle is bad.
fn moved_start(c: &Caller, h: Handle, ch: NonNull<Channel>) -> Result<(), &'static str> {
    let rights = Rights::NOTIFY | Rights::TRANSFER;
    let start = c.insert(Object::Channel(ch), rights)?;
    let n = Call::ProcessCreate.number();
    let child = c.created(n, &[CHILD_QUOTA, 16, 20, h.0, 5, start.0, 0, 0, 0])?;
    // SAFETY: the caller's process is the test's.
    let table = unsafe { c.process.as_ref() };
    let gone = table.lookup(start, Rights::NONE, Object::channel);
    let entry = child_of(c, child).map(|p| {
        // SAFETY: the caller's handle holds the child.
        unsafe { p.as_ref() }.lookup_with_rights(START_CHANNEL, Rights::NONE, Object::channel)
    });
    c.close(child)?;
    cleanup::drain();
    check(
        gone == Err(Error::BadHandle) && entry == Ok(Ok((ch, rights))),
        "the caller kept x5, or entry 0 of the child does not name it with its rights",
    )
}

/// thread_create in `child`, whose quota its own objects take up: its
/// thread's buffer does not fit, NO_MEMORY, and the thread goes again.
fn full_child_cases(c: &Caller, child: Handle) -> Result<(), &'static str> {
    // SAFETY: the caller's process is the test's.
    let p = unsafe { c.process.as_ref() }
        .lookup(child, Rights::NONE, Object::process)
        .map_err(|_| "the handle does not name the child")?;
    let used = process::quota(p).used();
    let args = thread_args(child.0, USER_VA as u64, USER_VA as u64, 10, FIFO, BUFFER);
    c.fails(Call::ThreadCreate.number(), &args, Error::NoMemory)?;
    cleanup::drain();
    check(
        process::quota(p).used() == used,
        "a thread that did not fit kept the child's quota",
    )
}

/// thread_create into `child`, whose quota has no room for the thread
/// either, with the caller's table full too: LIMIT_REACHED, checked before
/// the quota (spec 11), even though the quota alone already fails the
/// call (`full_child_cases`).
fn full_table_thread_quota_cases(c: &Caller, child: Handle) -> Result<(), &'static str> {
    let n = Call::ThreadCreate.number();
    let args = thread_args(child.0, USER_VA as u64, USER_VA as u64, 10, FIFO, BUFFER);
    with_full_table(c, n, &args)
}

/// Every process pays for the directory and chunks of its own table,
/// whoever puts the handle there (spec 7.5, 7.8): process_create charges
/// the caller the child's quota and the page of its pool of shells, and
/// the child pays from its quota for its root table and the page of its
/// pool of blocks with its directory and the chunk with entry 0. A handle
/// the kernel puts in the child's table past its first chunk takes a
/// second page of blocks, which the child pays for too. Once the child
/// goes, the caller has its quota back and keeps the page of its shells.
pub fn table_chunks_are_paid_by_the_owner(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        // The caller's table has its directory and first chunk from here on.
        let first = c.insert(Object::Resource, Rights::NONE)?;
        let before = process::quota(c.process).used();
        let n = Call::ProcessCreate.number();
        let child = c.created(n, &[CHILD_QUOTA, 2 * CHUNK as u64, 20, 0, 0, 0, 0, 0, 0])?;
        let result = owner_pays(c, child, before);
        c.close(child)?;
        cleanup::drain();
        c.close(first)?;
        result?;
        check(
            process::quota(c.process).used() == before + PAGE_SIZE,
            "the child's quota did not come back whole",
        )
    })
}

fn owner_pays(c: &Caller, child: Handle, before: u64) -> Result<(), &'static str> {
    // SAFETY: the caller's process is the test's.
    let p = unsafe { c.process.as_ref() }
        .lookup(child, Rights::NONE, Object::process)
        .map_err(|_| "the handle does not name the child")?;
    let own = 2 * PAGE_SIZE;
    check(
        process::quota(c.process).used() == before + CHILD_QUOTA + PAGE_SIZE,
        "the caller paid for more than the child's quota and the page of its shells",
    )?;
    check(
        process::quota(p).used() == own,
        "the child did not pay for its root table and the page of its directory and first chunk",
    )?;
    // Entry 0 and 63 more fill the first chunk; the next takes a second.
    for _ in 0..=CHUNK {
        process::insert_handle(p, Object::Resource, Rights::NONE)
            .map_err(|_| "a handle did not go into the child")?;
    }
    check(
        process::quota(p).used() == own + PAGE_SIZE
            && process::quota(c.process).used() == before + CHILD_QUOTA + PAGE_SIZE,
        "the child's second chunk was not charged to the child",
    )
}

/// The shell of a child that process_create made lies in the caller's pool
/// of shells (spec 7.5, 7.8): the least quota, 8 KiB, pays for the child's
/// root table and its first page of blocks alone, and the caller pays one
/// page for the shells of two children. The page stays the caller's when
/// the children go.
pub fn child_shell_is_paid_by_the_parent(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let n = Call::ProcessCreate.number();
        let least = 2 * PAGE_SIZE;
        // The caller's table has its page of blocks from here on.
        let first = c.insert(Object::Resource, Rights::NONE)?;
        c.close(first)?;
        let before = process::quota(c.process).used();
        let children = [0, 1].map(|_| c.created(n, &[least, 16, 20, 0, 0, 0, 0, 0, 0]));
        let result = match children {
            [Ok(a), Ok(b)] => shells_cases(c, [a, b], before),
            _ => Err("a child with the least quota was not made"),
        };
        for h in children.into_iter().flatten() {
            c.close(h)?;
        }
        cleanup::drain();
        result?;
        check(
            process::quota(c.process).used() == before + PAGE_SIZE,
            "the page of the caller's shells did not stay, or the children's quotas did",
        )
    })
}

fn shells_cases(c: &Caller, children: [Handle; 2], before: u64) -> Result<(), &'static str> {
    for h in children {
        // SAFETY: the caller's process is the test's.
        let p = unsafe { c.process.as_ref() }
            .lookup(h, Rights::NONE, Object::process)
            .map_err(|_| "the handle does not name the child")?;
        check(
            process::quota(p).used() == 2 * PAGE_SIZE,
            "a child paid for more than its root table and its first page of blocks",
        )?;
    }
    check(
        process::quota(c.process).used() == before + 2 * 2 * PAGE_SIZE + PAGE_SIZE,
        "the caller did not pay one page for the shells of its two children",
    )
}

/// A child that process_create made has a stub in entry 0 of its table
/// (spec 13.3): the first handle that goes in there gets another value,
/// and START_CHANNEL stays bad.
pub fn entry_0_of_a_child_stays_bad(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let n = Call::ProcessCreate.number();
        let child = c.created(n, &[CHILD_QUOTA, 16, 20, 0, 0, 0, 0, 0, 0])?;
        let result = start_entry_cases(c, child);
        c.close(child)?;
        result
    })
}

fn start_entry_cases(c: &Caller, child: Handle) -> Result<(), &'static str> {
    // SAFETY: the caller's process is the test's.
    let p = unsafe { c.process.as_ref() }
        .lookup(child, Rights::NONE, Object::process)
        .map_err(|_| "the handle does not name the child")?;
    let first = process::insert_handle(p, Object::Resource, Rights::DEBUG)
        .map_err(|_| "a handle did not go into the child")?;
    // SAFETY: the caller's handle holds the child.
    let start = unsafe { p.as_ref() }.lookup(START_CHANNEL, Rights::NONE, Object::resource);
    check(
        first != START_CHANNEL && start == Err(Error::BadHandle),
        "START_CHANNEL names a handle of the child",
    )
}

/// A full table of the caller: LIMIT_REACHED, and the new process goes.
/// LIMIT_REACHED even when the quota would not have covered the child
/// either (spec 11): the table has no room, a limit that needs no
/// allocation, and the call checks it before it ever charges the quota.
fn full_table_cases(c: &Caller, n: u16) -> Result<(), &'static str> {
    cleanup::drain();
    let processes = process::in_use();
    with_full_table(c, n, &[CHILD_QUOTA, 16, 30, 0, 0, 0, 0, 0, 0])?;
    let q = process::quota(c.process);
    let over = (q.limit() - q.returned() - q.used() + 1).next_multiple_of(PAGE_SIZE);
    with_full_table(c, n, &[over, 16, 30, 0, 0, 0, 0, 0, 0])?;
    cleanup::drain();
    check(
        process::in_use() == processes,
        "the process of a call that failed stayed",
    )
}

/// Call `n` with `args` fails with LIMIT_REACHED while the caller's table
/// is full.
fn with_full_table(c: &Caller, n: u16, args: &[u64]) -> Result<(), &'static str> {
    let mut filler = [None; LIMIT as usize];
    for slot in &mut filler {
        match process::insert_handle(c.process, Object::Resource, Rights::NONE) {
            Ok(h) => *slot = Some(h),
            Err(_) => break,
        }
    }
    let result = c.fails(n, args, Error::LimitReached);
    for h in filler.into_iter().flatten() {
        c.close(h)?;
    }
    result
}

/// thread_create stops at the caller's limits (spec 8, 11): with the
/// caller's table full the call fails with LIMIT_REACHED, and the new
/// thread and its page go again. A good call makes a stopped thread whose
/// buffer is a zeroed page, readable and writable, never executable, and
/// returns a handle with the owner's rights; the page goes with the
/// thread. The target process has ceiling 20. The rest of the call's
/// checks, the caller's own ceiling among them, are the test init's
/// (thread_create_checks_its_arguments).
pub fn thread_create_checks_the_callers_limits(_: &Boot) -> Result<(), &'static str> {
    let callers = [63, 20].map(Caller::with_ceiling);
    let result = match &callers {
        [Ok(c), Ok(low)] => thread_create_handles(c, low),
        _ => Err("no process or thread"),
    };
    for caller in callers.into_iter().flatten() {
        caller.release();
    }
    result
}

fn thread_create_handles(c: &Caller, low: &Caller) -> Result<(), &'static str> {
    exit_above_the_ceiling(low)?;
    let h = c.insert(Object::Process(low.process), Rights::MANAGE)?;
    thread_create_cases(c, low.process, h)
}

/// x8 of thread_create, the priority of the exit notification, above the
/// caller's ceiling of 20 fails with ACCESS_DENIED (spec 6.5, 11), as x4
/// of process_create does.
fn exit_above_the_ceiling(low: &Caller) -> Result<(), &'static str> {
    let ch = channel::create(low.process, 10).map_err(|_| "no channel")?;
    let named = low.insert(Object::Channel(ch), Rights::NOTIFY);
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the channel.
    unsafe { channel::release(ch, Rights::NONE, CAUSE) };
    let named = named?;
    let own = low.insert(Object::Process(low.process), Rights::MANAGE)?;
    let mut args = thread_args(own.0, USER_VA as u64, 0x80_1000, 10, FIFO, BUFFER);
    args[7] = named.0;
    args[8] = 21;
    let refused = low.fails(Call::ThreadCreate.number(), &args, Error::AccessDenied);
    args[8] = 20;
    let at = low.created(Call::ThreadCreate.number(), &args);
    low.close(own)?;
    low.close(named)?;
    refused?;
    low.close(at?)?;
    cleanup::drain();
    Ok(())
}

/// thread_create's arguments: the process, entry, stack, argument 7,
/// priority, policy and buffer, no exit channel.
fn thread_args(
    process: u64,
    entry: u64,
    stack: u64,
    priority: u64,
    policy: u64,
    buffer: u64,
) -> [u64; 9] {
    [process, entry, stack, 7, priority, policy, buffer, 0, 0]
}

fn thread_create_cases(
    c: &Caller,
    low: NonNull<Process>,
    to_low: Handle,
) -> Result<(), &'static str> {
    let to_low = to_low.0;
    let n = Call::ThreadCreate.number();
    let good = |h, priority| thread_args(h, USER_VA as u64, 0x80_1000, priority, FIFO, BUFFER);
    let h = c.created(n, &good(to_low, 20))?;
    let result = new_thread_cases(c, low, h);
    c.close(h)?;
    result?;
    cleanup::drain();
    check(
        process::translate(low, BUFFER as usize).is_none(),
        "the buffer's page outlived its thread",
    )?;
    // A full table of the caller: LIMIT_REACHED, and the new thread and
    // its buffer go; the buffer's page tables stay with the process.
    let (threads, frames) = (thread::in_use(), phys::free_frames());
    with_full_table(c, n, &good(to_low, 20))?;
    cleanup::drain();
    check(
        thread::in_use() == threads
            && process::translate(low, BUFFER as usize).is_none()
            && phys::free_frames() == frames,
        "the thread of a call that failed stayed, or its buffer did",
    )
}

/// The thread behind `h` is stopped, starts as it was told, and has a
/// zeroed buffer page that EL0 reads and writes and never executes.
fn new_thread_cases(c: &Caller, low: NonNull<Process>, h: Handle) -> Result<(), &'static str> {
    // SAFETY: the caller's process is the test's.
    let t = unsafe { c.process.as_ref() }
        .lookup(h, OWNER_RIGHTS, Object::thread)
        .map_err(|_| "the handle does not name a thread with the owner's rights")?;
    // SAFETY: the handle holds the thread, which never runs.
    let t = unsafe { t.as_ref() };
    check(
        t.regs.x[0] == 7
            && t.regs.elr == USER_VA as u64
            && t.regs.sp == 0x80_1000
            && t.sched.base() == 20
            && t.sched.policy() == Policy::Fifo
            && t.sched.state() == State::Stopped
            && t.process() == low,
        "the new thread does not start as it was told",
    )?;
    let Some((pa, descriptor)) = process::translate(low, BUFFER as usize) else {
        return Err("the buffer is not mapped");
    };
    check(
        descriptor == page_descriptor(pa, Attrs::USER_DATA),
        "the buffer is not a page EL0 reads and writes and never executes",
    )?;
    // SAFETY: the frame is the thread's, reached through the linear map.
    let zero = (0..PAGE_SIZE / 8)
        .all(|i| unsafe { ((LINEAR_BASE + (pa + 8 * i) as usize) as *const u64).read() } == 0);
    check(zero, "the buffer is not zeroed")
}

/// thread_create whose quota covers the frame of the new thread's buffer
/// but no table to map it: NO_MEMORY, and the frame goes back to the
/// allocator and to the quota, with the thread (spec 7.5, 7.8, 11).
pub fn buffer_that_does_not_map_goes_back(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        let args = thread_args(own.0, USER_VA as u64, 0x80_1000, 10, FIFO, BUFFER);
        let before = (process::quota(c.process).used(), phys::free_frames());
        let result = with_quota_left(c, PAGE_SIZE, || {
            c.fails(Call::ThreadCreate.number(), &args, Error::NoMemory)
        });
        cleanup::drain();
        c.close(own)?;
        result?;
        check(
            (process::quota(c.process).used(), phys::free_frames()) == before
                && process::translate(c.process, BUFFER as usize).is_none(),
            "the frame of a buffer that did not map stayed taken",
        )
    })
}

/// process_kill ends a process whatever state its threads are in: a ready
/// thread leaves the queue, a stopped one ends where it is (spec 11), both
/// in the first portion of the teardown, the stage Threads at the
/// process's ceiling of 20, and the call only queues it there. The
/// process's space and its threads' buffers go with the cleanup at the
/// caller's level, which runs before the caller does again: here the test
/// runs the queue itself. From the call on thread_create finds the process
/// ended (BAD_STATE) and makes nothing. A running thread's case is
/// the test init's `process_kills_itself`, and so are the reason and the
/// handles of the calls.
pub fn process_kill_ends_threads_in_every_state(_: &Boot) -> Result<(), &'static str> {
    let (processes, threads) = (process::in_use(), thread::in_use());
    with_caller(kill_cases)?;
    check(
        process::in_use() == processes && thread::in_use() == threads,
        "the test's processes or threads stayed in their pools",
    )
}

fn kill_cases(c: &Caller) -> Result<(), &'static str> {
    let child = c.created(
        Call::ProcessCreate.number(),
        &[CHILD_QUOTA, 16, 20, 0, 0, 0, 0, 0, 0],
    )?;
    let make = |buffer| {
        let args = thread_args(child.0, USER_VA as u64, USER_VA as u64, 10, FIFO, buffer);
        c.created(Call::ThreadCreate.number(), &args)
    };
    let threads = [make(BUFFER), make(BUFFER + PAGE_SIZE)];
    let result = match threads {
        [Ok(ready), Ok(stopped)] => kill_objects(c, [child, ready, stopped]),
        _ => Err("no thread in the child"),
    };
    for h in threads.into_iter().flatten().chain([child]) {
        c.close(h)?;
    }
    result
}

fn kill_objects(c: &Caller, handles: [Handle; 3]) -> Result<(), &'static str> {
    let [child, ready, stopped] = handles;
    // SAFETY: the caller's process is the test's.
    let p = unsafe { c.process.as_ref() };
    let (Ok(tr), Ok(ts)) = (
        p.lookup(ready, OWNER_RIGHTS, Object::thread),
        p.lookup(stopped, OWNER_RIGHTS, Object::thread),
    ) else {
        return Err("the new handles do not name their threads");
    };
    kill_calls(c, [child, ready, stopped], [tr, ts])
}

fn kill_calls(
    c: &Caller,
    [child, ready, stopped]: [Handle; 3],
    [tr, ts]: [NonNull<Thread>; 2],
) -> Result<(), &'static str> {
    c.succeeds(Call::ThreadStart.number(), &[ready.0], &[])?;
    check(
        sched::first(10) == Some(tr),
        "a started thread is not ready",
    )?;
    let kill = Call::ProcessKill.number();
    let frames = phys::free_frames();
    c.succeeds(kill, &[child.0, 0], &[])?;
    // SAFETY: the handles hold the threads.
    let states = || unsafe { [tr, ts].map(|t| t.as_ref().sched.state()) };
    check(
        states() == [State::Ready, State::Stopped]
            && (cleanup::len(), cleanup::top()) == (1, Some(20)),
        "the killed process was not queued at its ceiling, or the call stopped its threads",
    )?;
    let args = thread_args(child.0, USER_VA as u64, USER_VA as u64, 10, FIFO, BUFFER);
    c.fails(Call::ThreadStart.number(), &[stopped.0], Error::BadState)?;
    c.fails(Call::ThreadCreate.number(), &args, Error::BadState)?;
    cleanup::portion();
    check(
        states() == [State::Dead, State::Dead] && sched::first(10).is_none(),
        "a thread of the killed process did not end in the stage Threads",
    )?;
    check(
        (cleanup::len(), cleanup::top()) == (1, Some(10)),
        "the rest of the teardown was not queued at the caller's level",
    )?;
    // Until the stage Space the space is there, and a free page for a
    // buffer too: only the end keeps a new thread and its buffer out of
    // the process.
    let buffer = BUFFER + 2 * PAGE_SIZE;
    let args = thread_args(child.0, USER_VA as u64, USER_VA as u64, 10, FIFO, buffer);
    let threads = thread::in_use();
    c.fails(Call::ThreadCreate.number(), &args, Error::BadState)?;
    check(
        thread::in_use() == threads,
        "thread_create made a thread in a process that ended",
    )?;
    cleanup::drain();
    // Four tables (levels 0-3 over both buffers) and two buffers.
    check(
        phys::free_frames() == frames + 6,
        "the killed process kept its tables or its threads' buffers",
    )
}

/// The end of a process takes off the running thread when it is one of
/// the process's, and only that one (spec 7.7): the call that ended the
/// process, or its fault, never returns to it. A ready thread of the
/// process waits for the stage Threads. A process whose only thread runs
/// skips the stage: its teardown begins at the stage Replies, at R.
pub fn end_takes_the_running_thread_off(boot: &Boot) -> Result<(), &'static str> {
    running_and_ready(boot)?;
    let counts = (process::in_use(), thread::in_use());
    let p = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no process")?;
    let result = running(p).and_then(|r| {
        // SAFETY: the test holds the process; `r` runs.
        unsafe { process::end(p, ProcessState::Killed, CAUSE) };
        let result = check(
            process::progress(p).0 == Stage::Replies && cleanup::top() == Some(CAUSE),
            "a process whose only thread ran took a portion of the stage Threads",
        );
        // SAFETY: the test's reference goes; the end stopped the thread.
        unsafe { thread::release(r, CAUSE) };
        result
    });
    // SAFETY: the test's reference goes.
    unsafe { process::release(p, CAUSE) };
    cleanup::drain();
    result?;
    check(
        (process::in_use(), thread::in_use()) == counts,
        "a process or a thread stayed in its pool",
    )
}

fn running_and_ready(_: &Boot) -> Result<(), &'static str> {
    let counts = (process::in_use(), thread::in_use());
    let p = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no process")?;
    let result = running(p).and_then(|r| {
        let made = thread::create(p, USER_VA, USER_VA, 0, 5, Policy::Fifo).map_err(|_| "no thread");
        let result = made.and_then(|ready| {
            let result = thread::start(ready)
                .map_err(|_| "a thread did not start")
                .and_then(|()| {
                    // SAFETY: the test holds the process; `r` runs.
                    unsafe { process::end(p, ProcessState::Killed, CAUSE) };
                    // SAFETY: the test holds the threads.
                    let states = unsafe { [r, ready].map(|t| t.as_ref().sched.state()) };
                    check(
                        states == [State::Dead, State::Ready] && sched::view().running.is_none(),
                        "the end did not take the running thread off, or took another",
                    )
                });
            cleanup::drain();
            // SAFETY: the test's reference goes; the stage Threads stopped
            // the thread.
            unsafe { thread::release(ready, CAUSE) };
            result
        });
        // SAFETY: the test's reference goes, the kernel's first.
        unsafe {
            sched::exit(r, CAUSE);
            thread::release(r, CAUSE);
        }
        result
    });
    // SAFETY: the test's reference goes.
    unsafe { process::release(p, CAUSE) };
    cleanup::drain();
    result?;
    check(
        (process::in_use(), thread::in_use()) == counts,
        "a process or a thread stayed in its pool",
    )
}

/// A channel two processes receive on, one of which ended (spec 6.8, 7.7):
/// until its stage Threads takes it off, the receiver of the process that
/// ended, which waited first, stands at the head of the channel's queue and
/// takes a live client's request, whose client wakes with PEER_CLOSED at
/// the stage Replies. Once the teardown went past its stage Notify, the
/// next request goes to the live receiver. The rule for services: hand a
/// handle with RECEIVE to a new instance only after the end notification
/// of the old one.
pub fn shared_channel_feeds_a_dying_receiver(_: &Boot) -> Result<(), &'static str> {
    let counts = (process::in_use(), thread::in_use(), channel::in_use());
    let made = [0; 3].map(|_| process::create_root(QUOTA, 16, CEILING));
    let result = match made {
        [Ok(old), Ok(new), Ok(client)] => shared_receivers(old, new, client),
        _ => Err("no process"),
    };
    for p in made.into_iter().flatten() {
        // SAFETY: the test's reference goes.
        unsafe { process::release(p, CAUSE) };
    }
    cleanup::drain();
    result?;
    check(
        (process::in_use(), thread::in_use(), channel::in_use()) == counts,
        "a process, a thread or a channel of the shared channel stayed",
    )
}

fn shared_receivers(
    old: NonNull<Process>,
    new: NonNull<Process>,
    client: NonNull<Process>,
) -> Result<(), &'static str> {
    let c = owned_channel(old)?;
    process::insert_handle(new, Object::Channel(c), Rights::RECEIVE)
        .map_err(|_| "no handle of the new instance")?;
    let mut threads = [None; 4];
    let result = (|| {
        let r_old = *threads[0].insert(waiting(old, c)?);
        let r_new = *threads[1].insert(waiting(new, c)?);
        // SAFETY: the test holds the old process; no thread of it runs.
        unsafe { process::end(old, ProcessState::Killed, CAUSE) };
        let send = |slot: &mut Option<NonNull<Thread>>| {
            let t = *slot.insert(running(client)?);
            let sent = channel::send(t, Via::Channel(c), Desc::from_send(0).expect("a send"), &[]);
            Ok::<_, &'static str>((t, sent.map_err(|_| "the send failed")?))
        };
        // The fast path is closed: the old instance's teardown stands at S.
        let (first, ran) = send(&mut threads[2])?;
        check(ran.is_none(), "the client did not wait for its reply")?;
        // SAFETY: the test holds the threads.
        let state = |t: NonNull<Thread>| unsafe { t.as_ref() }.sched.state();
        check(
            state(r_old) == State::Ready && state(r_new) == State::Waiting,
            "the receiver of the process that ended did not take the request",
        )?;
        cleanup::drain();
        check(
            process::progress(old).0 == Stage::Shell,
            "the teardown of the old instance did not pass its stage Notify",
        )?;
        // SAFETY: as above.
        let x0 = unsafe { first.as_ref() }.regs.x[0];
        check(
            state(first) == State::Ready && x0 == Error::PeerClosed.code(),
            "the client of the receiver that ended did not wake with PEER_CLOSED",
        )?;
        // SAFETY: the test holds the client; it leaves for the next one.
        unsafe { sched::exit(first, CAUSE) };
        let (_, ran) = send(&mut threads[3])?;
        check(
            ran.map_or(state(r_new) == State::Ready, |r| r == r_new),
            "the live receiver did not take the request after the end notification",
        )
    })();
    for t in threads.into_iter().flatten() {
        // SAFETY: the test's references go, the kernel's first.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    result
}

/// A thread of a process that ended still waits in receive until the
/// process's stage Threads takes it off (spec 7.7): a request with a handle
/// that comes meanwhile goes to it, and the handle into the process's
/// table, which its stage Handles empties later; the client waits for its
/// reply until the stage Replies wakes it with PEER_CLOSED. Afterwards the
/// handle's object, a channel only the request held, went.
pub fn dying_receiver_takes_a_request(_: &Boot) -> Result<(), &'static str> {
    let counts = (process::in_use(), thread::in_use(), channel::in_use());
    let service = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no service")?;
    let client = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no client");
    let result = client.and_then(|client| {
        let result = request_to_the_dying(service, client);
        // SAFETY: the test's reference goes.
        unsafe { process::release(client, CAUSE) };
        result
    });
    // SAFETY: the test's reference goes.
    unsafe { process::release(service, CAUSE) };
    cleanup::drain();
    result?;
    check(
        (process::in_use(), thread::in_use(), channel::in_use()) == counts,
        "a process, a thread or a channel of the request stayed",
    )
}

fn request_to_the_dying(
    service: NonNull<Process>,
    client: NonNull<Process>,
) -> Result<(), &'static str> {
    let c = owned_channel(service)?;
    // Handles of a message go through the buffers of both threads.
    let r =
        thread::create(service, USER_VA, USER_VA, 0, 5, Policy::Fifo).map_err(|_| "no thread")?;
    let waits = thread::give_buffer(r, BUFFER as usize)
        .map_err(|_| "no buffer")
        .and_then(|()| {
            thread::start(r).map_err(|_| "a thread did not start")?;
            // SAFETY: the scheduler's threads are alive.
            sched::locked(|k| unsafe { k.s.pick(timer::now(), None) });
            channel::receive(r, c, true).map_err(|_| "the receiver did not wait")
        });
    if let Err(why) = waits {
        // SAFETY: the test's reference goes, the kernel's first.
        unsafe {
            sched::exit(r, CAUSE);
            thread::release(r, CAUSE);
        }
        return Err(why);
    }
    channel::retain(c, Rights::NONE);
    let sent = running(client).and_then(|t| {
        let carried = thread::give_buffer(t, BUFFER as usize)
            .map_err(|_| "no buffer")
            .and_then(|()| channel::create(client, FIRE_LEVEL).map_err(|_| "no channel to carry"));
        let h = carried.and_then(|carried| {
            let h = process::insert_handle(client, Object::Channel(carried), CHANNEL_RIGHTS);
            // SAFETY: the reference `create` handed out goes; the handle,
            // if it went in, holds the channel.
            unsafe { channel::release(carried, Rights::NONE, CAUSE) };
            h.map_err(|_| "a handle did not go in")
        });
        let result = h.and_then(|h| {
            // SAFETY: the test holds the service; its receiver is not the
            // running thread.
            unsafe { process::end(service, ProcessState::Killed, CAUSE) };
            let before = process::handle_counts(service).0;
            let desc = Desc::from_send(1 << abi::HANDLES_SHIFT).expect("a send");
            let sent = channel::send(t, Via::Channel(c), desc, &[h.0]);
            check(
                sent == Ok(None) && process::handle_counts(service).0 == before + 1,
                "the receiver of a process that ended did not take the request and its handle",
            )?;
            cleanup::drain();
            // SAFETY: the test holds the threads.
            let (rs, ts, x0) = unsafe {
                (
                    r.as_ref().sched.state(),
                    t.as_ref().sched.state(),
                    t.as_ref().regs.x[0],
                )
            };
            check(
                rs == State::Dead && ts == State::Ready && x0 == Error::PeerClosed.code(),
                "the client of a receiver that ended did not wake with PEER_CLOSED",
            )
        });
        // SAFETY: the test's references go; the client leaves the scheduler
        // first.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
        result
    });
    // SAFETY: the test's references go.
    unsafe {
        thread::release(r, CAUSE);
        channel::release(c, Rights::NONE, CAUSE);
    }
    sent
}

/// process_kill of a process that ended before hastens its teardown
/// (spec 7.7, 11): a child ended at 2 waits behind a thread ready at 10
/// of the caller's process; the kill from the caller's thread at 20 raises
/// the teardown to 20, so that the whole of it, the stage Quota included,
/// runs before the caller's thread does again, and the queue is empty
/// then. The thread at 10 is still ready.
pub fn kill_hastens_a_dying_process(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        sched::set_priority(c.thread, 20, Policy::Fifo, false).map_err(|_| "no priority 20")?;
        let child = c.created(
            Call::ProcessCreate.number(),
            &[CHILD_QUOTA, 16, 20, 0, 0, 0, 0, 0, 0],
        )?;
        let ready = thread::create(c.process, USER_VA, USER_VA, 0, 10, Policy::Fifo)
            .map_err(|_| "no thread")?;
        let result = thread::start(ready)
            .map_err(|_| "the thread did not start")
            .and_then(|()| hasten_cases(c, child, ready));
        // SAFETY: the test's references go; the ready thread leaves the
        // scheduler first.
        unsafe {
            sched::exit(ready, CAUSE);
            thread::release(ready, CAUSE);
        }
        c.close(child)?;
        result
    })
}

fn hasten_cases(c: &Caller, child: Handle, ready: NonNull<Thread>) -> Result<(), &'static str> {
    // SAFETY: the caller's process is the test's.
    let p = unsafe { c.process.as_ref() }
        .lookup(child, Rights::NONE, Object::process)
        .map_err(|_| "the handle does not name the child")?;
    // SAFETY: the handle holds the child.
    unsafe { process::end(p, ProcessState::Killed, 2) };
    check(
        cleanup::top() == Some(2) && sched::first(10) == Some(ready),
        "the child's teardown does not wait at 2 behind the thread at 10",
    )?;
    c.succeeds(Call::ProcessKill.number(), &[child.0, 0], &[])?;
    check(
        cleanup::top() == Some(20),
        "process_kill of a process that ended did not raise its teardown to the caller's level",
    )?;
    // What runs before the caller's thread at 20 does again.
    while cleanup::top().is_some_and(|level| level >= 20) {
        cleanup::portion();
    }
    check(
        process::progress(p).0 == process::Stage::Shell && cleanup::len() == 0,
        "the teardown did not pass its stage Quota before the caller ran again",
    )?;
    check(
        sched::first(10) == Some(ready),
        "the thread at 10 did not stay ready",
    )
}

/// x1-x9 of a receive that took `count` posts of `bits` from the slot of
/// label 0, which lends `level` (bits 32-37 of x1; 0 from a wait channel);
/// x10 and x11, the label and the token, are 0.
fn unlabeled(level: u8, bits: u64, count: u32) -> [u64; 9] {
    let n = Notification {
        source: Source::Unlabeled,
        label: 0,
        bits,
        count,
        level,
    };
    n.to_words()[..9].try_into().expect("x1-x9")
}

/// The channel behind the caller's handle `h`.
fn channel_of(c: &Caller, h: Handle) -> Result<NonNull<Channel>, &'static str> {
    // SAFETY: the caller's process is the test's.
    unsafe { c.process.as_ref() }
        .lookup(h, Rights::NONE, Object::channel)
        .map_err(|_| "the handle does not name a channel")
}

/// Runs `body` with the rest of the caller's quota charged, so that no new
/// page fits (NO_MEMORY), and gives the rest back afterwards.
fn with_used_quota(
    c: &Caller,
    body: impl FnOnce() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    with_quota_left(c, 0, body)
}

/// Runs `body` with all but `left` bytes of the caller's quota charged,
/// and refunds the charge afterwards.
fn with_quota_left(
    c: &Caller,
    left: u64,
    body: impl FnOnce() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    with_left(c.process, left, body)
}

/// Runs `body` with all but `left` bytes of the quota of `p` charged, and
/// refunds the charge afterwards.
fn with_left(
    p: NonNull<Process>,
    left: u64,
    body: impl FnOnce() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let q = process::quota(p);
    let rest = q.limit() - q.returned() - q.used() - left;
    process::charge(p, rest).map_err(|_| "the rest of the quota did not charge")?;
    let result = body();
    process::refund(p, rest);
    result
}

/// channel_create stops at the caller's limits (spec 7.8, 11): with the
/// caller's table full it fails with LIMIT_REACHED, and with its quota
/// spent with NO_MEMORY for a page of its pool of channels, with nothing
/// made. A good call returns a handle with abi::CHANNEL_RIGHTS to a
/// channel the caller pays for. The rest of the checks of channel_create,
/// notify and receive, the caller's own ceiling among them, are the test
/// init's.
pub fn channel_create_checks_the_callers_limits(_: &Boot) -> Result<(), &'static str> {
    let channels = channel::in_use();
    let c = Caller::new()?;
    let result = channel_create_cases(&c);
    c.release();
    result?;
    check(
        channel::in_use() == channels,
        "a channel of the test stayed in its pool",
    )
}

fn channel_create_cases(c: &Caller) -> Result<(), &'static str> {
    let n = Call::CreateChannel.number();
    // The table's first page of blocks, so that the page below is the
    // pool's.
    let resource = c.insert(Object::Resource, Rights::NONE)?;
    let channels = channel::in_use();
    with_used_quota(c, || {
        c.fails(n, &[30, 0], Error::NoMemory)?;
        with_full_table(c, n, &[30, 0])
    })?;
    cleanup::drain();
    check(
        channel::in_use() == channels,
        "a channel that did not fit stayed",
    )?;
    let h = c.created(n, &[30, 0])?;
    let result = channel_of(c, h).and_then(|ch| {
        // SAFETY: the caller's process is the test's.
        let rights = unsafe { c.process.as_ref() }.lookup(h, CHANNEL_RIGHTS, Object::channel);
        check(
            rights.is_ok() && channel::payer(ch) == c.process,
            "the handle does not carry the channel's rights, or the caller does not pay",
        )
    });
    c.close(h)?;
    c.close(resource)?;
    result
}

/// (base, effective) priority of `t`, which never runs.
fn priorities(t: NonNull<Thread>) -> (u8, u8) {
    // SAFETY: the thread is the test's.
    let n = unsafe { &t.as_ref().sched };
    (n.base(), n.priority())
}

/// The boost by a notification never lifts a thread above the ceiling of
/// its process (spec 6.6, 8): a channel of priority 40, which a process
/// under ceiling 63 made, notifies a receiver at base 10 under ceiling 30,
/// which works at 30 afterwards; a receiver at base 10 under ceiling 63
/// works at 40. The next receive of each ends its boost.
pub fn boost_is_capped_by_the_ceiling(_: &Boot) -> Result<(), &'static str> {
    let callers = [63, 30].map(Caller::with_ceiling);
    let result = match &callers {
        [Ok(owner), Ok(low)] => boost_cases(owner, low),
        _ => Err("no process or thread"),
    };
    for caller in callers.into_iter().flatten() {
        caller.release();
    }
    result
}

fn boost_cases(owner: &Caller, low: &Caller) -> Result<(), &'static str> {
    let h = owner.created(Call::CreateChannel.number(), &[40, 0])?;
    let result = channel_of(owner, h).and_then(|ch| {
        let r = low.insert(Object::Channel(ch), Rights::RECEIVE)?;
        let result = boost_levels(owner, low, h, r);
        low.close(r)?;
        result
    });
    owner.close(h)?;
    result
}

/// The slots of a wait channel lend nothing (spec 6.5, 6.6): channel_create
/// takes only the flags 0 and abi::CHANNEL_WAIT (INVALID_ARGS for any
/// other bit, x0 alone changed). A receiver at base 10 takes a slot of
/// priority 40 from the queue of a wait channel and stays at 10; the same
/// from an ordinary channel lifts it to 40.
pub fn wait_channel_lends_nothing(_: &Boot) -> Result<(), &'static str> {
    let caller = Caller::with_ceiling(63)?;
    let result = wait_channel_cases(&caller);
    caller.release();
    result
}

fn wait_channel_cases(c: &Caller) -> Result<(), &'static str> {
    let (create, notify, receive) = (
        Call::CreateChannel.number(),
        Call::Notify.number(),
        Call::Receive.number(),
    );
    for flags in [2, 3, 1 << 32, 1 << 63] {
        c.fails(create, &[40, flags], Error::InvalidArgs)?;
    }
    for (flags, level, told) in [(abi::CHANNEL_WAIT, 10, 0), (0, 40, 40)] {
        let h = c.created(create, &[40, flags])?;
        c.succeeds(notify, &[h.0, 1], &[])?;
        c.succeeds(receive, &[h.0, NO_WAIT], &unlabeled(told, 1, 1))?;
        let seen = priorities(c.thread);
        c.fails(receive, &[h.0, NO_WAIT], Error::WouldBlock)?;
        c.close(h)?;
        check(
            seen == (10, level),
            "the slot of a channel lent the wrong priority to its receiver",
        )?;
    }
    Ok(())
}

fn boost_levels(owner: &Caller, low: &Caller, h: Handle, r: Handle) -> Result<(), &'static str> {
    let (notify, receive) = (Call::Notify.number(), Call::Receive.number());
    owner.succeeds(notify, &[h.0, 1], &[])?;
    low.succeeds(receive, &[r.0, NO_WAIT], &unlabeled(30, 1, 1))?;
    check(
        priorities(low.thread) == (10, 30),
        "the boost of a receiver under ceiling 30 is not 30",
    )?;
    owner.succeeds(notify, &[h.0, 1], &[])?;
    owner.succeeds(receive, &[h.0, NO_WAIT], &unlabeled(40, 1, 1))?;
    check(
        priorities(owner.thread) == (10, 40),
        "the boost of a receiver under ceiling 63 is not the notification's 40",
    )?;
    low.fails(receive, &[r.0, NO_WAIT], Error::WouldBlock)?;
    owner.fails(receive, &[h.0, NO_WAIT], Error::WouldBlock)?;
    check(
        priorities(low.thread) == (10, 10) && priorities(owner.thread) == (10, 10),
        "the next receive did not end the boost",
    )
}

/// x1-x9 of a receive that took `count` posts of `bits` from the slot of
/// the session with `label`, which x10 holds (`label_of`); the slot lends
/// `level`.
fn labelled(level: u8, label: u64, bits: u64, count: u32) -> [u64; 9] {
    let n = Notification {
        source: Source::Session,
        label,
        bits,
        count,
        level,
    };
    n.to_words()[..9].try_into().expect("x1-x9")
}

/// x10 of the caller's thread: the label of what its receive took.
fn label_of(c: &Caller) -> u64 {
    // SAFETY: the thread is the test's and never runs.
    unsafe { c.thread.as_ref() }.regs.x[10]
}

/// The session behind the caller's handle `h`.
fn session_of(c: &Caller, h: Handle) -> Result<NonNull<Session>, &'static str> {
    // SAFETY: the caller's process is the test's.
    unsafe { c.process.as_ref() }
        .lookup(h, Rights::NONE, Object::session)
        .map_err(|_| "the handle does not name a session")
}

/// handle_duplicate stops at the caller's limits (spec 5.3, 11), the
/// resources in the order the call takes them: the caller's table
/// (LIMIT_REACHED), the channel's slots
/// (LIMIT_REACHED, abi::MAX_SLOTS with the slot of label 0), the caller's
/// quota for a page of its pool of sessions (NO_MEMORY); nothing is made
/// then. A good call returns the copy in x1 alone: with label 0 it names
/// the same object, a session's copy the same session; a label makes a
/// session of the channel at the priority, which the caller pays for. A
/// copy with a label and RECEIVE keeps the channel open. The rest of the
/// call's checks, the caller's own ceiling among them, are the test
/// init's (handle_duplicate_checks_its_arguments and its neighbours).
pub fn handle_duplicate_checks_the_callers_limits(_: &Boot) -> Result<(), &'static str> {
    let (sessions, channels) = (session::in_use(), channel::in_use());
    let callers = [63, 63].map(Caller::with_ceiling);
    let result = match &callers {
        [Ok(c), Ok(other)] => duplicate_cases(c, other),
        _ => Err("no process or thread"),
    };
    for caller in callers.into_iter().flatten() {
        caller.release();
    }
    result?;
    check(
        session::in_use() == sessions && channel::in_use() == channels,
        "a session or a channel of the test stayed in its pool",
    )
}

fn duplicate_cases(c: &Caller, other: &Caller) -> Result<(), &'static str> {
    let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
    let result = (|| {
        let resource = c.insert(Object::Resource, Rights::DEBUG | Rights::DUPLICATE)?;
        let result = duplicate_resources(c, h)
            .and_then(|()| duplicate_results(c, [h, resource]))
            .and_then(|()| slots_come_before_the_quota(c, other));
        c.close(resource)?;
        result
    })();
    // Closed already when the cases went through.
    let _ = process::close_handle(c.process, h, super::CAUSE);
    result
}

/// The resources of a label, none of which makes a session: the caller's
/// quota falls short for the first page of its pool of sessions
/// (NO_MEMORY), and its full table comes first (LIMIT_REACHED).
fn duplicate_resources(c: &Caller, h: Handle) -> Result<(), &'static str> {
    let n = Call::HandleDuplicate.number();
    let args = [h.0, u64::from(Rights::NOTIFY.0), 7, 10];
    let sessions = session::in_use();
    with_used_quota(c, || {
        c.fails(n, &args, Error::NoMemory)?;
        with_full_table(c, n, &args)
    })?;
    with_full_table(c, n, &[h.0, u64::from(Rights::NOTIFY.0), 0, 0])?;
    cleanup::drain();
    check(
        session::in_use() == sessions,
        "a session of a call that failed stayed",
    )
}

/// Good calls: copies with label 0 of the resource and of a session, a
/// session of the channel, a new label on a session (BAD_STATE), and a
/// copy with a label and RECEIVE that keeps the channel
/// open once its handle with no label went; its close closes the channel,
/// and a new label on it fails with PEER_CLOSED.
fn duplicate_results(c: &Caller, handles: [Handle; 2]) -> Result<(), &'static str> {
    let n = Call::HandleDuplicate.number();
    let [h, resource] = handles;
    let (notify, receive) = (u64::from(Rights::NOTIFY.0), u64::from(Rights::RECEIVE.0));
    let debug = c.created(n, &[resource.0, u64::from(Rights::DEBUG.0), 0, 0])?;
    // SAFETY: the caller's process is the test's.
    let table = unsafe { c.process.as_ref() };
    check(
        table.lookup(debug, Rights::DEBUG, Object::resource).is_ok()
            && table.lookup(debug, Rights::DUPLICATE, Object::resource) == Err(Error::AccessDenied),
        "the copy of the resource does not carry DEBUG alone",
    )?;
    c.close(debug)?;
    let duplicate = u64::from((Rights::NOTIFY | Rights::DUPLICATE).0);
    let first = c.created(n, &[h.0, duplicate, 7, 30])?;
    let same = c.created(n, &[first.0, notify, 0, 0])?;
    let s = session_of(c, first)?;
    let named = session_of(c, same).is_ok_and(|t| t == s)
        && session::label(s) == 7
        && session::priority(s) == 30
        && Some(session::channel(s)) == channel_of(c, h).ok()
        && session::payer(s) == c.process;
    c.fails(n, &[first.0, notify, 8, 30], Error::BadState)?;
    let left = c.created(n, &[h.0, duplicate, 0, 0])?;
    let receiver = c.created(n, &[h.0, receive, 9, 10])?;
    c.close(h)?;
    c.succeeds(Call::Notify.number(), &[same.0, 1], &[])?;
    c.succeeds(
        Call::Receive.number(),
        &[receiver.0, NO_WAIT],
        &labelled(30, 7, 1, 1),
    )?;
    let label = label_of(c);
    c.close(receiver)?;
    c.fails(n, &[left.0, notify, 8, 10], Error::PeerClosed)?;
    c.fails(Call::Notify.number(), &[same.0, 1], Error::PeerClosed)?;
    for handle in [first, same, left] {
        c.close(handle)?;
    }
    cleanup::drain();
    check(
        named,
        "the session does not carry the label, the priority, the channel and the caller as its payer",
    )?;
    check(
        label == 7,
        "a copy with a label and RECEIVE did not keep the channel open",
    )
}

/// The channel's slots come before the quota: `other` fills the slots of
/// the channel with sessions it closes at once, CLIENT_GONE holding each,
/// until LIMIT_REACHED; then a label fails with LIMIT_REACHED even with
/// the caller's quota used up. The channel is a new one: the first closed.
fn slots_come_before_the_quota(c: &Caller, other: &Caller) -> Result<(), &'static str> {
    let n = Call::HandleDuplicate.number();
    let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
    let result = channel_of(c, h).and_then(|ch| {
        let d = other.insert(Object::Channel(ch), Rights::DUPLICATE)?;
        let mut made = 0;
        let full = loop {
            let got = other.call(n, &[d.0, 0, made + 1, 10]);
            if got[0] != 0 {
                break got[0];
            }
            other.close(Handle(got[1]))?;
            made += 1;
        };
        other.close(d)?;
        check(
            full == Error::LimitReached.code() && made == u64::from(MAX_SLOTS) - 1,
            "the slots of a channel did not end at abi::MAX_SLOTS with the slot of label 0",
        )?;
        with_used_quota(c, || {
            c.fails(
                n,
                &[h.0, u64::from(Rights::NOTIFY.0), 1, 10],
                Error::LimitReached,
            )
        })
    });
    c.close(h)?;
    cleanup::drain();
    result
}

/// A session lies in the pool of the process that called handle_duplicate,
/// which pays for its page (spec 5.3, 7.8): the owner makes a channel, a
/// client with a copy with DUPLICATE labels it twice; the client's used
/// memory grows by one page, and the owner's does not change.
pub fn session_is_paid_by_the_caller(_: &Boot) -> Result<(), &'static str> {
    let sessions = session::in_use();
    let callers = [63, 63].map(Caller::with_ceiling);
    let result = match &callers {
        [Ok(owner), Ok(client)] => paid_sessions(owner, client),
        _ => Err("no process or thread"),
    };
    for caller in callers.into_iter().flatten() {
        caller.release();
    }
    result?;
    check(
        session::in_use() == sessions,
        "a session of the test stayed in its pool",
    )
}

fn paid_sessions(owner: &Caller, client: &Caller) -> Result<(), &'static str> {
    let n = Call::HandleDuplicate.number();
    let h = owner.created(Call::CreateChannel.number(), &[10, 0])?;
    let result = channel_of(owner, h).and_then(|ch| {
        // The client's table has its first page of blocks: the page below
        // is the pool's.
        let d = client.insert(Object::Channel(ch), Rights::NOTIFY | Rights::DUPLICATE)?;
        let used = |c: &Caller| process::quota(c.process).used();
        let before = (used(client), used(owner));
        let notify = u64::from(Rights::NOTIFY.0);
        let sessions = [1, 2].map(|label| client.created(n, &[d.0, notify, label, 10]));
        let after = (used(client), used(owner));
        let payer = sessions[0].and_then(|s| session_of(client, s)).map(session::payer);
        for s in sessions.into_iter().flatten() {
            client.close(s)?;
        }
        client.close(d)?;
        check(
            after == (before.0 + PAGE_SIZE, before.1),
            "the caller of handle_duplicate did not pay one page for its sessions, or the channel's owner paid",
        )?;
        check(
            payer == Ok(client.process),
            "the session does not name its caller as its payer",
        )
    });
    owner.close(h)?;
    cleanup::drain();
    result
}

/// CLIENT_GONE for a receiver with a budget (spec 5.3) waits for a portion
/// of cleanup at the receiver's level: nobody wakes in the section that
/// lets the last copy go. Two sessions of one receiver arrive in the order
/// their copies went. A channel that closed before the portion gets
/// nothing, and the session and its slot go back; a receiver that left
/// finds the slot queued.
pub fn client_gone_for_a_budgeted_receiver_waits_for_a_portion(
    _: &Boot,
) -> Result<(), &'static str> {
    // One round first: the pool of shells of the tests' processes keeps
    // the page it takes.
    Caller::new()?.release();
    let counts = || {
        (
            session::in_use(),
            channel::in_use(),
            thread::in_use(),
            crate::budget::in_use(),
        )
    };
    let before = counts();
    for case in [Gone::InOrder, Gone::ChannelClosed, Gone::ReceiverLeft] {
        with_caller(|c| client_gone_waits(c, case))?;
        cleanup::drain();
        check(
            counts() == before,
            "a session, its channel or its receiver stayed",
        )?;
    }
    Ok(())
}

/// What happens before the portion of a waiting CLIENT_GONE runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Gone {
    InOrder,
    ChannelClosed,
    ReceiverLeft,
}

/// The level of the receiver of `client_gone_waits`.
const HEARS_AT: u8 = 20;

fn client_gone_waits(c: &Caller, case: Gone) -> Result<(), &'static str> {
    let ch = channel::create(c.process, CEILING).map_err(|_| "no channel")?;
    let receive = c.insert(Object::Channel(ch), Rights::RECEIVE);
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the channel.
    unsafe { channel::release(ch, Rights::NONE, CAUSE) };
    let receive = receive?;
    let mut sessions = [7, 8].map(|label| {
        let s = session::create(c.process, ch, label, 5).map_err(|_| "no session")?;
        session::retain(s, Rights::NOTIFY);
        // SAFETY: the reference `create` handed out goes; the copy holds
        // the session.
        unsafe { session::unref(s, CAUSE) };
        Ok::<_, &'static str>(s)
    });
    let second = timer::frequency();
    let made = crate::budget::create(c.process, 0, second / 10, second, 1, 4, None);
    let b = made.map_err(|_| "no budget")?;
    let t = thread::create(c.process, USER_VA, USER_VA, 0, HEARS_AT, Policy::Fifo)
        .map_err(|_| "no thread")?;
    let result = (|| {
        {
            let _section = crate::obj::lock();
            crate::budget::bind(t, b).map_err(|_| "a budget did not bind")?;
        }
        thread::start(t).map_err(|_| "a thread did not start")?;
        pick(t)?;
        channel::receive(t, ch, true).map_err(|_| "the receiver did not wait")?;
        for s in &mut sessions {
            // SAFETY: the copy goes.
            unsafe { session::release((*s)?, Rights::NOTIFY, 5) };
        }
        check(thread::waits(t), "a budgeted receiver woke in the release")?;
        check(
            cleanup::top() == Some(HEARS_AT),
            "the portion does not wait at the receiver's level",
        )?;
        let heard = |label| {
            // SAFETY: the thread is the test's and never runs.
            let x = unsafe { t.as_ref() }.regs.x;
            x[1..10] == labelled(5, label, CLIENT_GONE, 1) && x[10] == label
        };
        match case {
            Gone::InOrder => {
                cleanup::portion();
                check(heard(7), "the first session's CLIENT_GONE did not come")?;
                cleanup::drain();
                pick(t)?;
                channel::receive(t, ch, false).map_err(|_| "the second did not queue")?;
                check(heard(8), "the second session's CLIENT_GONE did not come")
            }
            Gone::ChannelClosed => {
                c.close(receive)?;
                cleanup::drain();
                check(!thread::waits(t), "the closed channel kept its receiver")?;
                check(!heard(7), "a closed channel got CLIENT_GONE")
            }
            Gone::ReceiverLeft => {
                // SAFETY: the test holds the thread; it leaves the
                // scheduler and the queue.
                unsafe { sched::exit(t, CAUSE) };
                cleanup::drain();
                for label in [7, 8] {
                    c.succeeds(
                        Call::Receive.number(),
                        &[receive.0, NO_WAIT],
                        &labelled(5, label, CLIENT_GONE, 1),
                    )?;
                    check(label_of(c) == label, "a queued slot came out of order")?;
                }
                Ok(())
            }
        }
    })();
    // SAFETY: the test's references go, the kernel's first.
    unsafe {
        if case != Gone::ReceiverLeft {
            sched::exit(t, CAUSE);
        }
        thread::release(t, CAUSE);
        crate::budget::release(b, CAUSE);
    }
    if case != Gone::ChannelClosed {
        c.close(receive)?;
    }
    result
}

/// Sessions of a closed channel go (spec 5.3, 6.8): the stage Close
/// empties the slot with CLIENT_GONE, and its session goes, queued at the
/// level of the portion that let it go (spec 7.7); a session whose slot
/// was queued with bits and whose copy is left stays, and so does one with
/// nothing queued, until their copies close. The channel goes after them,
/// and once the caller went the pages of its pools too.
pub fn sessions_of_a_closed_channel_go(_: &Boot) -> Result<(), &'static str> {
    // One round first: the pool of shells of the tests' processes keeps
    // the page it takes.
    Caller::new()?.release();
    let (sessions, channels, taken) = (session::in_use(), channel::in_use(), pages::taken());
    let c = Caller::new()?;
    let result = closed_sessions(&c, sessions);
    c.release();
    result?;
    check(
        session::in_use() == sessions && channel::in_use() == channels,
        "a session or the channel stayed after the channel closed",
    )?;
    check(
        pages::taken() == taken,
        "the pages of the pools did not go with the caller",
    )
}

fn closed_sessions(c: &Caller, sessions: usize) -> Result<(), &'static str> {
    let n = Call::HandleDuplicate.number();
    let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
    let notify = u64::from(Rights::NOTIFY.0);
    let [idle, gone, posted] = [1, 2, 3].map(|label| c.created(n, &[h.0, notify, label, 10]));
    let (idle, gone, posted) = (idle?, gone?, posted?);
    c.succeeds(Call::Notify.number(), &[posted.0, 1], &[])?;
    c.close(gone)?;
    c.close(h)?;
    let queued = cleanup::len();
    cleanup::portion();
    let released = cleanup::top();
    cleanup::drain();
    let held = session::in_use() - sessions;
    c.close(idle)?;
    c.close(posted)?;
    cleanup::drain();
    check(
        queued == 1,
        "the closed channel did not go to its stage Close",
    )?;
    check(
        released == Some(CAUSE),
        "the stage Close did not let the session with CLIENT_GONE go at its level",
    )?;
    check(
        held == 2,
        "the stage Close did not let the session with CLIENT_GONE go, or let one with a copy go",
    )
}

/// Spec 15.2 (refusals): a process that holds the only handle with a label
/// dies (spec 5.3, 6.8). Its teardown runs at R, the level of its end, and
/// its stage Handles lets the last copy go, which posts CLIENT_GONE with
/// the label into the session's slot: nothing is there before, the
/// channel's owner takes the notice afterwards, and the session goes at
/// the priority of its slot, 20, which the receive runs at (spec 6.6,
/// 7.7).
pub fn client_gone_when_the_holder_dies(_: &Boot) -> Result<(), &'static str> {
    let (sessions, processes) = (session::in_use(), process::in_use());
    with_caller(|c| {
        let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
        let result = channel_of(c, h).and_then(|ch| holder_dies(c, h, ch));
        c.close(h)?;
        result
    })?;
    check(
        session::in_use() == sessions && process::in_use() == processes,
        "the session or the holder stayed",
    )
}

/// The level of the holder's end.
const HOLDER_END: u8 = 5;

fn holder_dies(c: &Caller, h: Handle, ch: NonNull<Channel>) -> Result<(), &'static str> {
    let holder = Caller::new()?;
    let result = (|| {
        let d = holder.insert(Object::Channel(ch), Rights::NOTIFY | Rights::DUPLICATE)?;
        let notify = u64::from(Rights::NOTIFY.0);
        holder.created(Call::HandleDuplicate.number(), &[d.0, notify, 0xD1E, 20])?;
        holder.close(d)?;
        // SAFETY: the holder's process is the test's.
        unsafe { process::end(holder.process, ProcessState::Killed, HOLDER_END) };
        // Its thread leaves first, at its ceiling.
        while process::progress(holder.process).0 == Stage::Threads {
            cleanup::portion();
        }
        let level = cleanup::top();
        c.fails(Call::Receive.number(), &[h.0, NO_WAIT], Error::WouldBlock)?;
        cleanup::drain();
        c.succeeds(
            Call::Receive.number(),
            &[h.0, NO_WAIT],
            &labelled(20, 0xD1E, CLIENT_GONE, 1),
        )?;
        let gone_at = cleanup::top();
        cleanup::drain();
        check(
            gone_at == Some(20),
            "the session did not go at the priority of its CLIENT_GONE",
        )?;
        check(
            level == Some(HOLDER_END) && label_of(c) == 0xD1E,
            "the holder's teardown did not run at the level of its end, or the label did not come",
        )
    })();
    holder.release();
    result
}

/// x1-x9 of a receive that took the exit notification of a child whose
/// exit channel carried `label`: bit 0, once (spec 7.9); the slot lends
/// `level`, the exit priority of the child.
fn exit_notice(level: u8, label: u64) -> [u64; 9] {
    let n = Notification {
        source: Source::Exit,
        label,
        bits: 1,
        count: 1,
        level,
    };
    n.to_words()[..9].try_into().expect("x1-x9")
}

/// The child behind the caller's handle `h`.
fn child_of(c: &Caller, h: Handle) -> Result<NonNull<Process>, &'static str> {
    // SAFETY: the caller's process is the test's.
    unsafe { c.process.as_ref() }
        .lookup(h, Rights::NONE, Object::process)
        .map_err(|_| "the handle does not name a process")
}

/// R, the level of a teardown, is at least the priority of the exit
/// notification, x4 (spec 7.7, 7.9): a child whose exit channel hears of
/// it at 20 ends at 5, and its teardown stands at 20 in the cleanup queue,
/// above a thread at 10 that is ready. The notification comes after it.
pub fn teardown_level_is_at_least_the_notice(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
        let result = c
            .created(
                Call::ProcessCreate.number(),
                &[CHILD_QUOTA, 16, 20, h.0, 20, 0, 0, 0, 0],
            )
            .and_then(|child| {
                let level = child_of(c, child).map(|p| {
                    // SAFETY: the caller's handle holds the child.
                    unsafe { process::end(p, ProcessState::Killed, 5) };
                    cleanup::top()
                });
                cleanup::drain();
                c.close(child)?;
                c.succeeds(Call::Receive.number(), &[h.0, NO_WAIT], &exit_notice(20, 0))?;
                check(
                    level == Ok(Some(20)),
                    "the teardown of a child that ended at 5 is not at its exit priority 20",
                )
            });
        c.close(h)?;
        result
    })
}

/// The slot of the exit notification lies in the child's shell and holds
/// it while it stands in the channel's queue (spec 6.5, 7.9): the parent
/// kills the child and closes its handle before it receives. The shell
/// stays, the notification comes, and after it the shell goes.
pub fn exit_notice_keeps_the_shell(_: &Boot) -> Result<(), &'static str> {
    let processes = process::in_use();
    with_caller(|c| {
        let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
        let result = c
            .created(
                Call::ProcessCreate.number(),
                &[CHILD_QUOTA, 16, 20, h.0, 10, 0, 0, 0, 0],
            )
            .and_then(|child| {
                c.succeeds(Call::ProcessKill.number(), &[child.0, 0], &[])?;
                c.close(child)?;
                cleanup::drain();
                let kept = process::in_use() == processes + 2;
                c.succeeds(Call::Receive.number(), &[h.0, NO_WAIT], &exit_notice(10, 0))?;
                cleanup::drain();
                let gone = process::in_use() == processes + 1;
                check(
                    kept,
                    "the child's shell went while its exit notification stood in the channel",
                )?;
                check(gone, "the child's shell stayed after its exit notification")
            });
        c.close(h)?;
        result
    })?;
    check(
        process::in_use() == processes,
        "a process of the test stayed",
    )
}

/// A parent's end ends its child (spec 4), whose exit notification goes
/// into a channel of the parent: the parent's stage Handles closes the
/// channel, the stage Close takes the notification (spec 6.8, 7.9), and
/// the child's shell goes with it. Nothing of the tree stays.
pub fn notices_to_a_dying_parent_go_with_its_channel(_: &Boot) -> Result<(), &'static str> {
    let (processes, channels) = (process::in_use(), channel::in_use());
    let parent = Caller::new()?;
    let made = parent
        .created(Call::CreateChannel.number(), &[10, 0])
        .and_then(|h| {
            parent.created(
                Call::ProcessCreate.number(),
                &[CHILD_QUOTA, 16, 20, h.0, 10, 0, 0, 0, 0],
            )
        });
    // SAFETY: the parent's process is the test's.
    unsafe { process::end(parent.process, ProcessState::Killed, CAUSE) };
    cleanup::drain();
    parent.release();
    made?;
    check(
        process::in_use() == processes && channel::in_use() == channels,
        "the child, the parent or the channel stayed",
    )
}

/// x1-x9 of a receive that took `count` expiries of a timer made through
/// a handle with no label; the slot lends `level`.
fn timer_notice(level: u8, count: u32) -> [u64; 9] {
    let n = Notification {
        source: Source::Timer,
        label: 0,
        bits: 1,
        count,
        level,
    };
    n.to_words()[..9].try_into().expect("x1-x9")
}

/// The timer behind the caller's handle `h`.
fn timer_of(c: &Caller, h: Handle) -> Result<NonNull<Timer>, &'static str> {
    // SAFETY: the caller's process is the test's.
    unsafe { c.process.as_ref() }
        .lookup(h, Rights::NONE, Object::timer)
        .map_err(|_| "the handle does not name a timer")
}

/// A second from now in nanoseconds on the scale of clock_now.
fn a_second_away() -> u64 {
    timer::clock().ticks_to_ns(timer::now()) + 1_000_000_000
}

/// Runs `body` with a channel of the caller at 10, a timer on it at 10 and
/// the caller's handles to both; closes the handles afterwards.
fn with_timer(
    c: &Caller,
    body: impl FnOnce(Handle, Handle, NonNull<Timer>) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
    let t = c.created(Call::TimerCreate.number(), &[h.0, 10]);
    let result = t.and_then(|t| {
        let result = timer_of(c, t).and_then(|tm| body(h, t, tm));
        // A test may have closed it already.
        let _ = process::close_handle(c.process, t, CAUSE);
        result
    });
    let _ = process::close_handle(c.process, h, CAUSE);
    result
}

/// timer_create stops at the caller's limits (spec 7.8, 10, 11): with the
/// caller's table full it fails with LIMIT_REACHED, and with its quota
/// spent with NO_MEMORY for a page of its pool of timers, with nothing
/// made; with every slot of the channel taken, LIMIT_REACHED comes before
/// the quota (spec 6.5). A good call returns a handle with
/// abi::OWNER_RIGHTS to a timer the caller pays for, unarmed; timer_set
/// arms it at its deadline in ticks and timer_cancel takes it off the
/// heap, and timer_set on a closed channel fails with PEER_CLOSED and
/// leaves the timer armed as it was. The checks of the calls, the
/// caller's own ceiling among them, are the test init's.
pub fn timer_create_checks_the_callers_limits(_: &Boot) -> Result<(), &'static str> {
    let timers = timers::in_use();
    let c = Caller::new()?;
    let result = timer_create_cases(&c);
    c.release();
    result?;
    check(
        timers::in_use() == timers,
        "a timer of the test stayed in its pool",
    )
}

fn timer_create_cases(c: &Caller) -> Result<(), &'static str> {
    let n = Call::TimerCreate.number();
    // First, while the caller's pool of timers has no page.
    let full = c.created(Call::CreateChannel.number(), &[10, 0])?;
    let refused = fill_slots(c, full)
        .and_then(|()| with_used_quota(c, || c.fails(n, &[full.0, 30], Error::LimitReached)));
    c.close(full)?;
    cleanup::drain();
    refused?;
    let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
    let result = (|| {
        let timers = timers::in_use();
        with_used_quota(c, || {
            c.fails(n, &[h.0, 30], Error::NoMemory)?;
            with_full_table(c, n, &[h.0, 30])
        })?;
        cleanup::drain();
        check(
            timers::in_use() == timers,
            "a timer that did not fit stayed",
        )?;
        let t = c.created(n, &[h.0, 30])?;
        let result = timer_set_cases(c, [h, t]);
        c.close(t)?;
        result
    })();
    // The case of the closed channel closed it already.
    let _ = process::close_handle(c.process, h, CAUSE);
    result
}

/// Takes every slot of the caller's channel `h` but the slot of label 0
/// with sessions whose handles the caller closes: CLIENT_GONE keeps each
/// in the channel's queue (spec 5.3, 6.5).
fn fill_slots(c: &Caller, h: Handle) -> Result<(), &'static str> {
    for label in 1..u64::from(MAX_SLOTS) {
        let s = c.created(Call::HandleDuplicate.number(), &[h.0, 0, label, 10])?;
        c.close(s)?;
    }
    Ok(())
}

fn timer_set_cases(c: &Caller, handles: [Handle; 2]) -> Result<(), &'static str> {
    let [h, t] = handles;
    let (set, cancel) = (Call::TimerSet.number(), Call::TimerCancel.number());
    let tm = timer_of(c, t)?;
    // SAFETY: the caller's process is the test's.
    let rights = unsafe { c.process.as_ref() }.lookup(t, OWNER_RIGHTS, Object::timer);
    check(
        rights.is_ok() && timers::payer(tm) == c.process && timers::deadline(tm).is_none(),
        "the handle does not carry the owner's rights, the caller does not pay, or the timer is armed",
    )?;
    let far = a_second_away();
    let at = timer::clock().ns_to_ticks(far);
    c.succeeds(set, &[t.0, far], &[])?;
    check(
        timers::deadline(tm) == Some(at),
        "timer_set did not arm the timer",
    )?;
    c.succeeds(cancel, &[t.0], &[])?;
    c.succeeds(cancel, &[t.0], &[])?;
    check(
        timers::deadline(tm).is_none(),
        "timer_cancel left the timer armed",
    )?;
    c.succeeds(set, &[t.0, far], &[])?;
    // The last handle with RECEIVE goes: the channel closes (spec 6.8).
    c.close(h)?;
    c.fails(set, &[t.0, 0], Error::PeerClosed)?;
    check(
        timers::deadline(tm) == Some(at) && !timers::posted(tm),
        "timer_set on a closed channel changed the timer",
    )?;
    c.succeeds(cancel, &[t.0], &[])
}

/// timer_set rounds its deadline up to counter ticks (spec 10): for every
/// deadline of a stretch of 64 ns a second away, on the ticks and between
/// them, the timer stands in the heap at the first tick whose time, as
/// clock_now counts it, is not before the deadline; the tick before it is.
/// Only the heap shows a deadline a tick early: what a program sees is the
/// test init's timer_never_fires_early.
pub fn timer_set_rounds_the_deadline_up(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        with_timer(c, |_, t, tm| {
            let clock = timer::clock();
            let base = a_second_away();
            for deadline in base..base + 64 {
                c.succeeds(Call::TimerSet.number(), &[t.0, deadline], &[])?;
                let at = timers::deadline(tm).ok_or("the timer is not armed")?;
                check(
                    clock.ticks_to_ns(at) >= deadline && clock.ticks_to_ns(at - 1) < deadline,
                    "the timer's tick is not the first one at or after its deadline",
                )?;
            }
            Ok(())
        })
    })
}

/// A deadline the counter reached fires in timer_set itself (spec 10):
/// right after the call, with no interrupt in between, the timer's slot
/// stands in the channel's queue and the timer is in no heap. So it goes
/// for 0, for the time clock_now would give, and for an armed timer set
/// back into the past; each time receive takes one expiry, bit 0 once. Only
/// the kernel sees the post before an interrupt could make it: what a
/// program sees is the test init's timer_in_the_past_fires_at_once.
pub fn past_deadline_fires_within_timer_set(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        with_timer(c, |h, t, tm| {
            let (set, receive) = (Call::TimerSet.number(), Call::Receive.number());
            let now = timer::clock().ticks_to_ns(timer::now());
            for (armed, past) in [(false, 0), (false, now), (true, 1)] {
                if armed {
                    c.succeeds(set, &[t.0, a_second_away()], &[])?;
                }
                c.succeeds(set, &[t.0, past], &[])?;
                check(
                    timers::posted(tm) && timers::deadline(tm).is_none(),
                    "a deadline in the past did not fire in timer_set",
                )?;
                c.succeeds(receive, &[h.0, NO_WAIT], &timer_notice(10, 1))?;
            }
            Ok(())
        })
    })
}

/// A timer whose last handle went is dying (spec 7.7): the cleanup queue
/// holds it at CAUSE, and the heap of its level still does until its
/// portion. The firing of its level, 10, at its deadline, a second away,
/// takes it off the heap and posts nothing; its own portion then lets it
/// go.
pub fn dying_timer_does_not_fire(_: &Boot) -> Result<(), &'static str> {
    let timers = timers::in_use();
    with_caller(|c| {
        with_timer(c, |h, t, tm| {
            c.succeeds(Call::TimerSet.number(), &[t.0, a_second_away()], &[])?;
            let at = timers::deadline(tm).ok_or("the timer is not armed")?;
            c.close(t)?;
            let queued = cleanup::len();
            #[cfg(feature = "stamps-detail")]
            let cursor = crate::stamps::read(0, 0, |_, _| {})
                .ok_or("missing timer ring")?
                .head;
            timers::fire_at(10, at);
            #[cfg(feature = "stamps-detail")]
            {
                let mut found = 0;
                crate::stamps::read(0, cursor, |_, w| {
                    if (w[1] >> 32) as u8 == abi::STAMP_TIMER && w[1] & 1023 == 10 | (1 << 6) {
                        found += 1;
                    }
                });
                check(found == 1, "detail: dying timer removal")?;
            }
            let (posted, armed) = (timers::posted(tm), timers::deadline(tm).is_some());
            c.fails(Call::Receive.number(), &[h.0, NO_WAIT], Error::WouldBlock)?;
            cleanup::drain();
            check(queued == 1, "the timer's last handle did not queue it")?;
            check(
                !posted && !armed,
                "a dying timer fired, or stayed in the heap",
            )
        })
    })?;
    check(timers::in_use() == timers, "the dying timer stayed")
}

/// Timers the test of the firing of a level arms: more than two portions.
const FIRST_FIRINGS: usize = 40;

/// A level ends its firing before what came to it later (spec 7.7, 10):
/// with FIRST_FIRINGS timers of level 10 expired at their deadline, a
/// second away, and a channel whose last reference went at 10 queued
/// behind, the first portion of the firing, which the test runs at that
/// deadline, posts FIRE_PORTION of them and puts the level's item back at
/// the head of level 10. The next portion is the firing's again, and the
/// channel is still there after it.
pub fn a_level_finishes_its_firing_first(_: &Boot) -> Result<(), &'static str> {
    let counts = (timers::in_use(), channel::in_use());
    with_caller(|c| {
        let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
        let mut made = [None; FIRST_FIRINGS];
        let result = channel_of(c, h).and_then(|ch| {
            let at = timer::now() + timer::clock().ns_to_ticks(1_000_000_000);
            for (n, t) in made.iter_mut().enumerate() {
                let tm = timers::create(c.process, ch, 0, 10).map_err(|_| "no timer")?;
                *t = Some(tm);
                timers::set(tm, at + n as u64, CAUSE).map_err(|_| "a timer was not armed")?;
            }
            let later = channel::create(c.process, 10).map_err(|_| "no channel")?;
            // SAFETY: the reference `create` handed out goes, the last one:
            // the channel is queued at 10.
            unsafe { channel::release(later, Rights::NONE, 10) };
            let alive = channel::in_use();
            let last = at + FIRST_FIRINGS as u64;
            timers::fire_at(10, last);
            let first = posted_of(&made);
            cleanup::portion();
            let (second, kept) = (posted_of(&made), channel::in_use() == alive);
            cleanup::drain();
            check(
                first == timers::FIRE_PORTION && second == first,
                "the first portion of the firing did not post its portion",
            )?;
            check(kept, "a channel queued later came before the firing")
        });
        for t in made.into_iter().flatten() {
            // SAFETY: the test's reference goes.
            unsafe { timers::release(t, CAUSE) };
        }
        let _ = process::close_handle(c.process, h, CAUSE);
        cleanup::drain();
        result
    })?;
    check(
        (timers::in_use(), channel::in_use()) == counts,
        "a timer or a channel of the test stayed",
    )
}

/// How many of `made` posted.
fn posted_of(made: &[Option<NonNull<Timer>>]) -> usize {
    made.iter()
        .flatten()
        .filter(|&&t| timers::posted(t))
        .count()
}

/// A thread whose count of requests reached its end gets BAD_STATE from
/// send (spec 6.1, 11): after the checks of the description and of the
/// handle, before the state of the channel, a closed one too; x0 alone
/// changes, and nothing waits.
pub fn call_counter_runs_out_as_bad_state(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
        let copies = channel_of(c, h).and_then(|ch| {
            Ok([
                c.insert(Object::Channel(ch), Rights::SEND)?,
                c.insert(Object::Channel(ch), Rights::NOTIFY)?,
            ])
        });
        let index = thread::index(c.thread);
        sched::locked(|k| k.tokens.skip_to(index, MAX_COUNT));
        let result = copies.and_then(|[send, notify]| {
            let n = Call::Send.number();
            c.fails(n, &[send.0, 1 << 15], Error::InvalidArgs)?;
            c.fails(n, &[notify.0, 0], Error::AccessDenied)?;
            c.fails(n, &[send.0, 8, 1, 2], Error::BadState)?;
            c.fails(n, &[send.0, NO_WAIT], Error::BadState)?;
            // The last handle with RECEIVE goes, and the channel closes.
            c.close(h)?;
            c.fails(n, &[send.0, 0], Error::BadState)?;
            c.close(send)?;
            c.close(notify)
        });
        cleanup::drain();
        result
    })
}

/// The system has thread::THREADS numbers (spec 8, 11): with all but one
/// taken, thread_create makes a thread and fails the next with
/// LIMIT_REACHED, x0 alone changing; with no quota left too, the limit
/// comes first. The numbers come back.
pub fn thread_limit_of_the_system(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        let mut taken = [0u16; THREADS];
        let n = sched::locked(|k| {
            let mut n = 0;
            while k.tokens.available() > 1 {
                taken[n] = k.tokens.alloc(NonNull::dangling()).expect("a free number");
                n += 1;
            }
            n
        });
        let create = Call::ThreadCreate.number();
        let args = |buffer| thread_args(own.0, USER_VA as u64, 0x80_1000, 10, FIFO, buffer);
        let result = c.created(create, &args(BUFFER)).and_then(|t| {
            let past = c
                .fails(create, &args(BUFFER + PAGE_SIZE), Error::LimitReached)
                .and_then(|()| {
                    with_used_quota(c, || {
                        c.fails(create, &args(BUFFER + PAGE_SIZE), Error::LimitReached)
                    })
                });
            c.close(t)?;
            past
        });
        sched::locked(|k| taken[..n].iter().for_each(|&i| k.tokens.free(i)));
        c.close(own)?;
        result
    })
}

/// Numbers go back to the table as their threads end, and with the
/// portion of a thread that never started (spec 6.1, 7.7): a thread that
/// cannot be made for want of quota takes none, and 1000 threads made,
/// started and ended one after another, then 1000 made and let go without
/// a start, leave as many numbers free as there were.
pub fn thread_numbers_come_back(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let before = sched::locked(|k| k.tokens.available());
        no_quota_takes_no_number(c)?;
        for _ in 0..1000 {
            let t = thread::create(c.process, USER_VA, USER_VA, 0, 10, Policy::Fifo)
                .map_err(|_| "no thread")?;
            let started = thread::start(t);
            // SAFETY: the test's reference goes after the thread left the
            // scheduler, as a kill leaves it.
            unsafe {
                sched::exit(t, CAUSE);
                thread::release(t, CAUSE);
            }
            started.map_err(|_| "a thread did not start")?;
            cleanup::drain();
        }
        for _ in 0..1000 {
            let t = thread::create(c.process, USER_VA, USER_VA, 0, 10, Policy::Fifo)
                .map_err(|_| "no thread")?;
            // SAFETY: the test's reference, the only one, goes; the thread
            // never started.
            unsafe { thread::release(t, CAUSE) };
            cleanup::drain();
        }
        check(
            sched::locked(|k| k.tokens.available()) == before,
            "thread numbers did not come back",
        )
    })
}

/// With the caller's quota used up, threads go into the free places of its
/// pool of threads until the pool needs a page: then `thread::create`
/// fails with NO_MEMORY and takes no number (spec 7.8). The threads made
/// go again.
fn no_quota_takes_no_number(c: &Caller) -> Result<(), &'static str> {
    let before = sched::locked(|k| k.tokens.available());
    let mut made = [None; 8];
    let result = with_used_quota(c, || {
        for (n, m) in made.iter_mut().enumerate() {
            match thread::create(c.process, USER_VA, USER_VA, 0, 10, Policy::Fifo) {
                Ok(t) => *m = Some(t),
                Err(e) => {
                    return check(
                        e == Error::NoMemory
                            && sched::locked(|k| k.tokens.available()) == before - n,
                        "a thread_create out of quota took a number",
                    );
                }
            }
        }
        Err("threads did not run out of quota")
    });
    for t in made.into_iter().flatten() {
        // SAFETY: the test's reference, the only one, goes; the thread
        // never started.
        unsafe { thread::release(t, CAUSE) };
    }
    cleanup::drain();
    result
}

/// A memory object of `pages` pages that `c` makes with mem_create, entry
/// after entry until the call ends (`Caller::again`), and its handle: x0
/// is 0, x1 the handle, with abi::MEMORY_RIGHTS, and nothing else changes.
fn make_memory(c: &Caller, pages: u64) -> Result<(Handle, NonNull<Memory>), &'static str> {
    let n = Call::MemCreate.number();
    let args = [pages * PAGE_SIZE, 0];
    let mut got = c.call(n, &args);
    while thread::long(c.thread).is_some() {
        got = c.again(n);
    }
    let mut want = with_marks(&args);
    want[0] = 0;
    want[1] = got[1];
    if got != want || got[1] == 0 {
        kprintln!("mem_create with {args:x?}: x0-x9 are {got:x?}");
        return Err("mem_create failed");
    }
    let h = Handle(got[1]);
    // SAFETY: the caller's process is the test's.
    let m = unsafe { c.process.as_ref() }.lookup(h, MEMORY_RIGHTS, Object::memory);
    Ok((
        h,
        m.map_err(|_| "the handle of mem_create lacks MEMORY_RIGHTS")?,
    ))
}

/// The kernel's timer fires at once, and its interrupt stays pending while
/// `body` runs; then it is taken and the timer is off.
fn with_interrupt_pending(
    body: impl FnOnce() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    nothing_pending("an interrupt was pending before the test")?;
    timer::arm(timer::now());
    while !arch::irq_pending() {}
    let result = body();
    let ack = wait_for_timer();
    timer::disarm();
    gic::end(ack?);
    result
}

/// The numbers 5 to 12 of thread_upcall_control left in epoch 2: each is
/// INVALID_ARGS whatever its arguments, and the entry state stays as it was
/// (enabled, a request pending, no entry taken).
pub fn upcall_operations_5_to_12_are_invalid_and_change_nothing(
    _: &Boot,
) -> Result<(), &'static str> {
    with_caller(|c| {
        use abi::UpcallControl as C;
        thread::give_buffer(c.thread, BUFFER as usize).map_err(|_| "no buffer")?;
        let control = Call::ThreadUpcallControl.number();
        c.succeeds(Call::ThreadUpcallBind.number(), &[USER_VA as u64], &[])?;
        c.succeeds(control, &[C::Enable.raw()], &[1, 0, 0])?;
        let mut t = c.thread;
        // SAFETY: this test's stopped thread never executes application code.
        unsafe { t.as_mut() }
            .upcall
            .request()
            .map_err(|_| "request failed")?;
        let own = c.created(
            Call::ObjectInfo.number(),
            &[0, abi::INFO_THREAD_SELF, u64::from(Rights::MANAGE.0)],
        )?;
        // The descriptor is closed whatever the refusals did.
        let refused = (|| {
            for raw in 5..=12 {
                for args in [
                    [0, 0],
                    [own.0, 0],
                    [(USER_VA + PAGE) as u64, 0x8000],
                    [1, 2],
                ] {
                    c.fails(control, &[raw, args[0], args[1]], Error::InvalidArgs)?;
                }
            }
            Ok(())
        })();
        c.close(own)?;
        refused?;
        // Nothing moved: no entry was taken, the entry is still enabled, and
        // the pending request still delivers.
        c.fails(control, &[C::Take.raw()], Error::BadState)?;
        let pc = (USER_VA + PAGE) as u64;
        check(
            // SAFETY: the held stopped Thread runs no user code.
            unsafe { t.as_mut() }.upcall.prepare(pc, 0, 0, || false) == Some(USER_VA as u64),
            "the entry did not survive the retired numbers",
        )?;
        c.succeeds(control, &[C::Take.raw()], &[1, pc, 0, 0])
    })
}

/// The operations 13 to 16 of thread_upcall_control through the call:
/// Faults takes 0 or 1, Stack a range of multiples of 16 inside user space
/// (size 0 removes it), Adopt only a thread that never entered and has its
/// entry bound, and Query returns the nesting Adopt took; 17 and up are
/// INVALID_ARGS like the retired numbers.
pub fn upcall_fault_stack_adopt_and_query_check_their_arguments(
    _: &Boot,
) -> Result<(), &'static str> {
    with_caller(|c| {
        use abi::UpcallControl as C;
        let control = Call::ThreadUpcallControl.number();
        let end = kcore::layout::USER_END as u64;
        c.fails(control, &[C::Adopt.raw(), 1, 0], Error::BadState)?;
        thread::give_buffer(c.thread, BUFFER as usize).map_err(|_| "no buffer")?;
        c.succeeds(Call::ThreadUpcallBind.number(), &[USER_VA as u64], &[])?;
        c.fails(control, &[C::Faults.raw(), 2], Error::InvalidArgs)?;
        c.succeeds(control, &[C::Faults.raw(), 1], &[1, 0, 0])?;
        c.succeeds(control, &[C::Faults.raw(), 0], &[1, 0, 0])?;
        for (base, size) in [
            (0x1008, 0x1000),
            (0x1000, 0x1008),
            (end - 0x1000, 0x2000),
            (u64::MAX - 15, 32),
        ] {
            c.fails(control, &[C::Stack.raw(), base, size], Error::InvalidArgs)?;
        }
        c.succeeds(control, &[C::Stack.raw(), end - 0x2000, 0x2000], &[1, 0, 0])?;
        c.succeeds(control, &[C::Stack.raw(), 0x1008, 0], &[1, 0, 0])?;
        for raw in [17, 1 << 32] {
            c.fails(control, &[raw, 0, 0], Error::InvalidArgs)?;
        }
        c.fails(control, &[C::Adopt.raw(), 1 << 32, 0], Error::InvalidArgs)?;
        c.succeeds(control, &[C::Adopt.raw(), 2, 1], &[1, 0, 0])?;
        c.succeeds(control, &[C::Query.raw()], &[1, 0, 0, 2, 1])?;
        // The thread has a depth now: no second adoption, no new binding.
        c.fails(control, &[C::Adopt.raw(), 1, 0], Error::BadState)?;
        c.fails(
            Call::ThreadUpcallBind.number(),
            &[USER_VA as u64],
            Error::BadState,
        )
    })
}

/// A fault during a long call does not enter the entry (the call returns to
/// its own `svc`, and no entry can precede that way back); once the call is
/// given up, the same fault enters.
pub fn fault_during_a_long_call_does_not_enter(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        use abi::UpcallControl as C;
        const ESR_ABORT: u64 = 0x24 << 26;
        thread::give_buffer(c.thread, BUFFER as usize).map_err(|_| "no buffer")?;
        let control = Call::ThreadUpcallControl.number();
        c.succeeds(Call::ThreadUpcallBind.number(), &[USER_VA as u64], &[])?;
        c.succeeds(control, &[C::Faults.raw(), 1], &[1, 0, 0])?;
        c.succeeds(control, &[C::Enable.raw()], &[1, 0, 0])?;
        with_interrupt_pending(|| {
            c.call(Call::MemCreate.number(), &[20 * PAGE_SIZE, 0]);
            check(
                thread::long(c.thread).is_some(),
                "mem_create did not stop after a portion",
            )?;
            check(
                !arch::exceptions::fault_enters(c.thread, ESR_ABORT, 0x10),
                "a fault entered during a long call",
            )?;
            sched::entry_started();
            c.again(Call::ClockNow.number());
            check(
                thread::long(c.thread).is_none(),
                "another call did not give the long call up",
            )
        })?;
        check(
            arch::exceptions::fault_enters(c.thread, ESR_ABORT, 0x10),
            "a fault did not enter once the long call was given up",
        )
    })
}

/// A return restores the exact native context: every general register, the
/// stack pointer, the program counter, the flags of PSTATE, TPIDR_EL0 and the
/// FP registers with FPCR and FPSR. The thread starts with all of those at
/// zero, so the context sets each of them to a value that differs. A stack
/// pointer that is not a multiple of 16 comes back as it was: code that
/// faulted with an unaligned SP (the entry ran on it aligned down) must
/// resume on it.
pub fn upcall_return_restores_the_native_context_exactly(_: &Boot) -> Result<(), &'static str> {
    restore_native_context(0x80_1000)?;
    restore_native_context(0x80_1008)
}

fn restore_native_context(sp: u64) -> Result<(), &'static str> {
    with_caller(|c| {
        use abi::UpcallControl as C;
        thread::give_buffer(c.thread, BUFFER as usize).map_err(|_| "no buffer")?;
        let control = Call::ThreadUpcallControl.number();
        c.succeeds(Call::ThreadUpcallBind.number(), &[USER_VA as u64], &[])?;
        c.succeeds(control, &[C::Enable.raw()], &[1, 0, 0])?;
        let mut t = c.thread;
        // SAFETY: this test's stopped thread never executes application code.
        unsafe { t.as_mut() }
            .upcall
            .request()
            .map_err(|_| "native request failed")?;
        let pc = (USER_VA + PAGE) as u64;
        check(
            // SAFETY: Caller holds this stopped Thread; no user code runs,
            // and the preceding local mutable borrow has ended.
            unsafe { t.as_mut() }.upcall.prepare(pc, 0, 0, || false) == Some(USER_VA as u64),
            "no entry",
        )?;
        c.succeeds(control, &[C::Take.raw()], &[1, pc, 0, 0])?;
        c.succeeds(control, &[C::Mask.raw()], &[1, 0, 0])?;
        let mut context = [0u64; 102];
        for (i, value) in context.iter_mut().enumerate() {
            *value = 0xABCD_0000 + i as u64;
        }
        context[31] = sp;
        context[32] = pc;
        // N and C of NZCV, a thread pointer, FPCR.DN and FPSR.IOC.
        context[33] = 0xA000_0000;
        context[34] = 0x7E57_0000_1000;
        context[35] = BUFFER;
        context[100] = 0x0200_0000;
        context[101] = 1;
        thread::write_words(c.thread, abi::UPCALL_CONTEXT_OFFSET, &context);
        // Every argument, including x0, is a marker. Return has no selector.
        c.call(Call::ThreadUpcallReturn.number(), &[]);
        // SAFETY: this retained test thread never runs while inspected.
        let t = unsafe { c.thread.as_ref() };
        check(
            t.regs.x[..31] == context[..31]
                && t.regs.sp == context[31]
                && t.regs.elr == pc
                && t.regs.spsr == context[33]
                && t.regs.tpidr == context[34]
                && t.fp.v[0] == u128::from(context[36]) | (u128::from(context[37]) << 64)
                && t.fp.v[31] == u128::from(context[98]) | (u128::from(context[99]) << 64)
                && t.fp.fpcr == context[100]
                && t.fp.fpsr == context[101],
            "Return lost the exact native context",
        )
    })
}

/// thread_upcall_request looks at its target under the scheduler's lock
/// (sched::request_upcall): a stopped thread with an enabled entry is
/// BAD_STATE and keeps no request, so its first run enters no handler.
pub fn upcall_request_refuses_a_stopped_thread(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let t = c.thread;
        // SAFETY: the thread is the test's and never runs.
        let upcall = || unsafe { &mut (*t.as_ptr()).upcall };
        upcall().bind(USER_VA as u64).map_err(|_| "bind failed")?;
        upcall()
            .control(abi::UpcallControl::Enable, 0, 0)
            .map_err(|_| "enable failed")?;
        // SAFETY: the test holds the thread.
        let stopped = unsafe { t.as_ref() }.sched.state() == State::Stopped;
        // SAFETY: as above.
        let result = unsafe { sched::request_upcall(t, sched::Cause::At(CAUSE)) };
        let entered = upcall().prepare(USER_VA as u64, 0, 0, || false);
        check(
            stopped && result == Err(Error::BadState) && entered.is_none(),
            "a request for a stopped thread was taken",
        )
    })
}

/// A client of `client` whose request a receiver of `service` accepted and
/// which waits for the reply (spec 6.1): what the reply-wait tests use.
struct ReplyWait {
    service: NonNull<Process>,
    client: NonNull<Process>,
    channel: NonNull<Channel>,
    /// The receiver that took the request, and one more that waits.
    r: NonNull<Thread>,
    spare: NonNull<Thread>,
    /// The client, and the token of its request.
    t: NonNull<Thread>,
    token: u64,
}

/// The words of a reply in x2-x9 of its sender.
const REPLY_WORDS: [u64; 8] = [
    0x5e_0002, 0x5e_0003, 0x5e_0004, 0x5e_0005, 0x5e_0006, 0x5e_0007, 0x5e_0008, 0x5e_0009,
];

impl ReplyWait {
    /// Whether the client still waits for the reply from the service.
    fn waits(&self, t: NonNull<Thread>) -> bool {
        // SAFETY: the test holds the thread.
        let t = unsafe { t.as_ref() };
        t.sched.state() == State::Waiting && t.waits == Some(channel::Wait::Reply(self.service))
    }

    /// The call `reply` of `from` with REPLY_WORDS to `token`, as from
    /// EL0 (syscall::dispatch).
    fn reply(&self, from: NonNull<Thread>, token: u64) -> Result<(), Error> {
        // SAFETY: the test holds the thread, which does not run.
        let x = unsafe { &mut (*from.as_ptr()).regs.x };
        x[0] = token;
        x[1] = abi::INLINE_MAX as u64;
        x[2..10].copy_from_slice(&REPLY_WORDS);
        syscall::dispatch(from, Call::Reply.number());
        // SAFETY: as above.
        match unsafe { from.as_ref() }.regs.x[0] {
            0 => Ok(()),
            code => Err(Error::from_code(code).expect("an error of the call")),
        }
    }

    /// Whether `t` is ready with the whole reply in x0-x9.
    fn has_reply(&self, t: NonNull<Thread>) -> bool {
        // SAFETY: the test holds the thread.
        let t = unsafe { t.as_ref() };
        t.sched.state() == State::Ready
            && t.regs.x[0] == 0
            && t.regs.x[1] == abi::INLINE_MAX as u64
            && t.regs.x[2..10] == REPLY_WORDS
    }
}

/// Builds a ReplyWait, with the client's entry bound and enabled when
/// `entry`, runs `body` on it and lets everything go.
fn with_reply_wait(
    entry: bool,
    body: impl FnOnce(&ReplyWait) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let counts = (process::in_use(), thread::in_use(), channel::in_use());
    let made = [0; 2].map(|_| process::create_root(QUOTA, 16, CEILING));
    let mut threads = [None; 3];
    let result = match made {
        [Ok(service), Ok(client)] => (|| {
            let channel = owned_channel(service)?;
            let r = *threads[0].insert(waiting(service, channel)?);
            let spare = *threads[1].insert(waiting(service, channel)?);
            let t = *threads[2].insert(running(client)?);
            if entry {
                // SAFETY: the thread is the test's and runs no code.
                let upcall = unsafe { &mut (*t.as_ptr()).upcall };
                upcall.bind(USER_VA as u64).map_err(|_| "bind failed")?;
                upcall
                    .control(abi::UpcallControl::Enable, 0, 0)
                    .map_err(|_| "enable failed")?;
            }
            let sent = channel::send(
                t,
                Via::Channel(channel),
                Desc::from_send(0).expect("a send"),
                &[],
            );
            check(sent == Ok(Some(r)), "the receiver did not take the request")?;
            // SAFETY: the test holds the receiver.
            let token = unsafe { r.as_ref() }.regs.x[11];
            let w = ReplyWait {
                service,
                client,
                channel,
                r,
                spare,
                t,
                token,
            };
            check(w.waits(t), "the client does not wait for its reply")?;
            body(&w)
        })(),
        _ => Err("no process"),
    };
    for t in threads.into_iter().flatten() {
        // SAFETY: the test's references go, the kernel's first.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    for p in made.into_iter().flatten() {
        // SAFETY: the test's reference goes.
        unsafe { process::release(p, CAUSE) };
    }
    cleanup::drain();
    result?;
    check(
        (process::in_use(), thread::in_use(), channel::in_use()) == counts,
        "a process, a thread or a channel of the reply wait stayed",
    )
}

/// thread_interrupt of a thread whose request a service accepted
/// (sched::interrupt, spec 6.1, 11): BAD_STATE, as for a thread that waits
/// for nothing; the thread still waits, and the reply comes whole.
pub fn interrupt_leaves_an_accepted_request(_: &Boot) -> Result<(), &'static str> {
    with_reply_wait(false, |w| {
        // SAFETY: the test holds the client.
        let result = unsafe { sched::interrupt(w.t, CAUSE) };
        check(
            result == Err(Error::BadState),
            "thread_interrupt of a thread that waits for a reply was not BAD_STATE",
        )?;
        check(w.waits(w.t), "the interrupt took back an accepted request")?;
        check(w.reply(w.r, w.token) == Ok(()), "the reply did not go")?;
        check(w.has_reply(w.t), "the reply did not come whole")
    })
}

/// thread_upcall_request of a thread that waits for a reply, its entry
/// enabled (sched::request_upcall, spec 6.1, 11): the request stays
/// pending and the wait goes on; the reply comes whole, and the entry comes
/// after it, on the way to EL0, with the reply's registers as they are.
pub fn upcall_request_waits_for_the_reply(_: &Boot) -> Result<(), &'static str> {
    with_reply_wait(true, |w| {
        // SAFETY: the test holds the client.
        let result = unsafe { sched::request_upcall(w.t, sched::Cause::At(CAUSE)) };
        check(result == Ok(()), "the request was refused")?;
        check(w.waits(w.t), "the request took back an accepted request")?;
        check(w.reply(w.r, w.token) == Ok(()), "the reply did not go")?;
        check(w.has_reply(w.t), "the reply did not come whole")?;
        // SAFETY: as above; the thread does not run.
        let t = unsafe { &mut *w.t.as_ptr() };
        let pc = t.regs.elr;
        check(
            t.upcall.prepare(pc, 0, 0, || false) == Some(USER_VA as u64),
            "no entry came after the reply",
        )?;
        check(w.has_reply(w.t), "the entry changed the reply's registers")
    })
}

/// thread_upcall_request of a thread of another CPU interrupts that CPU
/// with the request that raises its `pending`: a thousand requests before
/// the entry send one interrupt, and the first request after an entry sends
/// the next (spec 8.1, 11). Ends at once on a machine with one CPU.
pub fn upcall_requests_ring_the_cpu_of_their_target_once(_: &Boot) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(super::NEEDS_TWO_CPUS);
    }
    with_reply_wait(true, |w| {
        let here = crate::arch::cpu::this().index();
        let other = usize::from(here == 0);
        let rung = || crate::idle::RUNG[other].load(core::sync::atomic::Ordering::Relaxed);
        let ask = || {
            // SAFETY: the test holds the client.
            let result = unsafe { sched::request_upcall(w.t, sched::Cause::At(CAUSE)) };
            crate::cmd::flush_posted();
            result
        };
        // The client waits for its reply: a request leaves its wait alone.
        thread::pretend_cpu(w.t, other);
        let before = rung();
        let mut refused = false;
        for _ in 0..1000 {
            refused |= ask().is_err();
        }
        let first = rung().wrapping_sub(before);
        // SAFETY: as above; the thread does not run.
        let upcall = unsafe { &mut (*w.t.as_ptr()).upcall };
        let entered = upcall.prepare(USER_VA as u64, 0, 0, || false).is_some();
        refused |= ask().is_err();
        let next = rung().wrapping_sub(before).wrapping_sub(first);
        thread::pretend_cpu(w.t, here);
        check(!refused, "a request was refused")?;
        check(
            first == 1,
            "a thousand requests did not ring the CPU of their target once",
        )?;
        check(entered, "no entry took the request")?;
        check(next == 1, "a request after an entry rang no CPU")
    })
}

/// The priority of the thread `t`, which the test holds.
fn level_of(t: NonNull<Thread>) -> u8 {
    // SAFETY: the test holds the thread.
    unsafe { t.as_ref() }.priority()
}

/// A client that waits for the reply to its request is raised
/// (thread_set_priority, as the layer's inheritance does): the thread that
/// works on the request is raised to the same level, as at `accept`; a
/// thread that does not work on it, the other receiver, is not.
pub fn raising_a_client_raises_the_thread_that_serves_it(_: &Boot) -> Result<(), &'static str> {
    with_reply_wait(false, |w| {
        let (served, spare) = (level_of(w.r), level_of(w.spare));
        check(
            level_of(w.t) == 5 && served == 5,
            "the request did not boost its server to the client's level",
        )?;
        sched::set_priority(w.t, 40, Policy::Fifo, false).map_err(|_| "no priority 40")?;
        check(level_of(w.t) == 40, "the client did not rise")?;
        check(
            level_of(w.r) == 40,
            "the thread that works on the request did not rise with its client",
        )?;
        check(level_of(w.spare) == spare, "another receiver rose")?;
        check(w.reply(w.r, w.token) == Ok(()), "the reply did not go")?;
        check(
            level_of(w.r) == 5,
            "the reply did not end the boost the rise made",
        )
    })
}

/// A rise reaches the thread that works on the request only while it works
/// on it: after its next receive the request is nobody's work, and a rise
/// of the client leaves that thread where it is.
pub fn a_rise_stops_at_a_server_that_went_back_to_receive(_: &Boot) -> Result<(), &'static str> {
    with_reply_wait(false, |w| {
        channel::receive(w.r, w.channel, true).map_err(|_| "the server did not receive")?;
        check(level_of(w.r) == 5, "the next receive did not end the boost")?;
        sched::set_priority(w.t, 40, Policy::Fifo, false).map_err(|_| "no priority 40")?;
        check(level_of(w.t) == 40, "the client did not rise")?;
        check(
            level_of(w.r) == 5,
            "a thread that left the request was raised with its client",
        )
    })
}

/// The longest chain of requests the tests build: `CHAIN - 1` hops.
const CHAIN: usize = 11;

/// A chain of `hops` requests (spec 6.1): thread 0 sent a request that
/// thread 1 accepted; thread 1, running, sent a request that thread 2
/// accepted, and so on; every thread but the last waits for a reply. Each
/// thread has a process and a priority of 5. Runs `body` on the threads and
/// lets everything go.
fn with_chain(
    hops: usize,
    body: impl FnOnce(&[NonNull<Thread>]) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    assert!(hops < CHAIN);
    let counts = (process::in_use(), thread::in_use(), channel::in_use());
    let mut processes = [None; CHAIN];
    let mut threads = [None; CHAIN];
    let result = (|| {
        for p in processes.iter_mut().take(hops + 1) {
            *p = Some(process::create_root(QUOTA, 16, CEILING).map_err(|_| "no process")?);
        }
        let mut channels = [None; CHAIN];
        for i in 1..=hops {
            let p = processes[i].ok_or("no process")?;
            let c = owned_channel(p)?;
            channels[i] = Some(c);
            threads[i] = Some(waiting(p, c)?);
        }
        threads[0] = Some(running(processes[0].ok_or("no process")?)?);
        let mut list = [NonNull::dangling(); CHAIN];
        for i in 0..=hops {
            list[i] = threads[i].ok_or("no thread")?;
        }
        for i in 1..=hops {
            let c = channels[i].ok_or("no channel")?;
            let sent = channel::send(
                list[i - 1],
                Via::Channel(c),
                Desc::from_send(0).expect("a send"),
                &[],
            );
            check(
                sent == Ok(Some(list[i])),
                "the receiver did not take the request",
            )?;
            if i < hops {
                // SAFETY: the scheduler's threads are alive.
                let picked = sched::locked(|k| unsafe { k.s.pick(timer::now(), None) });
                check(
                    matches!(picked, kcore::sched::Decision::Run(r) if r == list[i]),
                    "the server did not run",
                )?;
            }
        }
        body(&list[..=hops])
    })();
    for t in threads.into_iter().flatten() {
        // SAFETY: the test's references go, the kernel's first.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    for p in processes.into_iter().flatten() {
        // SAFETY: the test's reference goes.
        unsafe { process::release(p, CAUSE) };
    }
    cleanup::drain();
    result?;
    check(
        (process::in_use(), thread::in_use(), channel::in_use()) == counts,
        "a process, a thread or a channel of the chain stayed",
    )
}

/// A rise goes down the chain of requests: the client's server, that
/// server's own server, and on, up to eight threads (the depth of the
/// layer's inheritance); the threads past the eighth stay where they are,
/// and the work of the rise is bounded.
pub fn a_rise_climbs_a_chain_of_requests_eight_deep(_: &Boot) -> Result<(), &'static str> {
    with_chain(3, |t| {
        sched::set_priority(t[0], 40, Policy::Fifo, false).map_err(|_| "no priority 40")?;
        check(
            t.iter().all(|&x| level_of(x) == 40),
            "a rise did not reach every thread of a chain of three hops",
        )
    })?;
    with_chain(10, |t| {
        sched::set_priority(t[0], 40, Policy::Fifo, false).map_err(|_| "no priority 40")?;
        check(
            t[..=8].iter().all(|&x| level_of(x) == 40),
            "a rise did not reach the eight threads behind the client",
        )?;
        check(
            t[9..].iter().all(|&x| level_of(x) == 5),
            "a rise went past the depth of eight",
        )
    })
}

/// A client that ends while it waits for its reply (sched::exit, spec 6.8,
/// 7.7): its request leaves the queue of accepted requests and is marked
/// dead, so the reply gets PEER_CLOSED, each time; once a new thread has
/// the client's number and a request of its own accepted, the old token
/// names nothing: BAD_STATE, and the new request waits for its own reply.
pub fn reply_to_a_client_that_ended(_: &Boot) -> Result<(), &'static str> {
    with_reply_wait(false, |w| {
        let index = thread::index(w.t);
        // SAFETY: the test holds the client; the kernel's reference goes.
        unsafe { sched::exit(w.t, CAUSE) };
        for _ in 0..2 {
            check(
                w.reply(w.r, w.token) == Err(Error::PeerClosed),
                "the reply to a client that ended was not PEER_CLOSED",
            )?;
        }
        // Every free number but the client's is taken, so the next thread
        // gets it.
        let mut taken = [0u16; THREADS];
        let n = sched::locked(|k| {
            let mut n = 0;
            while k.tokens.available() > 1 {
                taken[n] = k.tokens.alloc(NonNull::dangling()).expect("a free number");
                n += 1;
            }
            n
        });
        let reused = reuse_number(w, index);
        sched::locked(|k| taken[..n].iter().for_each(|&i| k.tokens.free(i)));
        reused
    })
}

/// A new thread of the client's process at 10 with number `index`: its
/// request goes to the spare receiver, and the old token of `w` does not
/// reach it.
fn reuse_number(w: &ReplyWait, index: u16) -> Result<(), &'static str> {
    let t =
        thread::create(w.client, USER_VA, USER_VA, 0, 10, Policy::Fifo).map_err(|_| "no thread")?;
    let result = (|| {
        check(
            thread::index(t) == index,
            "the new thread did not get the number",
        )?;
        thread::start(t).map_err(|_| "the thread did not start")?;
        // SAFETY: the scheduler's threads are alive.
        let picked = sched::locked(|k| unsafe { k.s.pick(timer::now(), None) });
        check(
            matches!(picked, kcore::sched::Decision::Run(r) if r == t),
            "the new thread did not run",
        )?;
        let desc = Desc::from_send(0).expect("a send");
        let sent = channel::send(t, Via::Channel(w.channel), desc, &[]);
        check(
            sent == Ok(Some(w.spare)),
            "the spare receiver did not take the request",
        )?;
        check(
            w.reply(w.r, w.token) == Err(Error::BadState) && w.waits(t),
            "the old token reached the new owner of the number",
        )?;
        // SAFETY: the test holds the spare receiver.
        let token = unsafe { w.spare.as_ref() }.regs.x[11];
        check(
            token != w.token && w.reply(w.spare, token) == Ok(()) && w.has_reply(t),
            "the new request did not get its own reply",
        )
    })();
    // SAFETY: the test's references go, the kernel's first.
    unsafe {
        sched::exit(t, CAUSE);
        thread::release(t, CAUSE);
    }
    result
}

/// thread_upcall_return takes only the flags this processor implements
/// (kcore::upcall::user_pstate, read once at boot): a context with DIT,
/// TCO, SSBS or BTYPE set where ID_AA64PFR0_EL1 or ID_AA64PFR1_EL1 has no
/// such feature (all four on QEMU's A53 and A72) is INVALID_ARGS and
/// changes nothing, and one with NZCV alone comes back with those flags.
pub fn upcall_return_keeps_unimplemented_flags_off(_: &Boot) -> Result<(), &'static str> {
    use kcore::upcall::{BRANCH_TYPE, DIT, NZCV, SSBS, TCO};
    let (pfr0, pfr1) = (
        crate::arch::registers::id_aa64pfr0_el1(),
        crate::arch::registers::id_aa64pfr1_el1(),
    );
    let absent = |register: u64, shift: u32| (register >> shift) & 0xf == 0;
    with_caller(|c| {
        thread::give_buffer(c.thread, BUFFER as usize).map_err(|_| "no buffer")?;
        c.succeeds(Call::ThreadUpcallBind.number(), &[USER_VA as u64], &[])?;
        let control = Call::ThreadUpcallControl.number();
        c.succeeds(control, &[abi::UpcallControl::Enable.raw()], &[1, 0, 0])?;
        let pc = (USER_VA + PAGE) as u64;
        let mut t = c.thread;
        // SAFETY: the caller's thread is the test's and never runs.
        let upcall = unsafe { &mut t.as_mut().upcall };
        upcall.request().map_err(|_| "no request")?;
        check(
            upcall.prepare(pc, 0, 0, || false) == Some(USER_VA as u64),
            "the caller's thread did not enter its handler",
        )?;
        c.succeeds(control, &[abi::UpcallControl::Take.raw()], &[1, pc, 0, 0])?;
        let returns = |flags| {
            let mut context = [0u64; 102];
            context[31] = 0x80_1000;
            context[32] = pc;
            context[33] = flags;
            context[35] = BUFFER;
            thread::write_words(c.thread, abi::UPCALL_CONTEXT_OFFSET, &context);
            c.call(Call::ThreadUpcallReturn.number(), &[])
        };
        let unimplemented = [
            (DIT, absent(pfr0, 48)),
            (TCO, absent(pfr1, 8)),
            (SSBS, absent(pfr1, 4)),
            (BRANCH_TYPE, absent(pfr1, 0)),
        ];
        // The handler still runs after each: a refused return changes nothing.
        for (flag, _) in unimplemented.iter().filter(|(_, absent)| *absent) {
            check(
                returns(NZCV | flag)[0] == Error::InvalidArgs.code(),
                "a context with a flag this processor lacks came back",
            )?;
        }
        returns(NZCV);
        // SAFETY: as above.
        let regs = unsafe { &c.thread.as_ref().regs };
        check(
            regs.spsr == NZCV && regs.elr == pc,
            "a context with NZCV alone did not come back",
        )
    })
}

/// Waits until the counter reads later than `start`, so that an interval
/// that begins after this call has a later start. An emulator's counter may
/// move in steps of a microsecond, which a short path of the kernel fits in.
fn counter_past(start: u64) {
    while timer::now() <= start {
        core::hint::spin_loop();
    }
}

/// A long call polls for an interrupt between two portions (spec 7.7);
/// that poll ends the interval of its entry (KERNEL_STATS x9) and the next
/// portion starts one of its own: in `run_portions` on the call's own
/// entries, and in `go_on` on the entry of another call that gives the
/// long call up, which then runs that call in an interval of its own.
pub fn long_call_polls_end_the_entry_interval(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let kept = sched::entry_timing();
        sched::set_entry_timing((0, 0));
        let begun = timer::now();
        sched::entry_started();
        let initial_start = sched::entry_timing().0;
        counter_past(initial_start);
        let made = make_memory(c, 20);
        let whole = timer::now() - begun;
        let (start, longest) = sched::entry_timing();
        sched::set_entry_timing((0, kept.1.max(longest)));
        let (h, _) = made?;
        check(
            longest != 0 && longest < whole,
            "the portions of mem_create did not end the entry interval",
        )?;
        check(
            start > initial_start,
            "a portion of mem_create after a poll started no interval",
        )?;
        c.close(h)?;
        cleanup::drain();
        with_interrupt_pending(|| {
            c.call(Call::MemCreate.number(), &[20 * PAGE_SIZE, 0]);
            check(
                thread::long(c.thread).is_some(),
                "mem_create did not stop after a portion",
            )?;
            sched::entry_started();
            c.again(Call::ClockNow.number());
            check(
                thread::long(c.thread).is_none(),
                "another call did not give the long call up",
            )?;
            check(
                !sched::entry_unpolled(),
                "giving a long call up did not end the entry interval",
            )
        })?;
        with_interrupt_pending(|| {
            c.call(Call::MemCreate.number(), &[20 * PAGE_SIZE, 0]);
            check(
                thread::long(c.thread).is_some(),
                "mem_create did not stop after a portion",
            )
        })?;
        sched::entry_started();
        let initial_start = sched::entry_timing().0;
        counter_past(initial_start);
        c.again(Call::ClockNow.number());
        let (start, _) = sched::entry_timing();
        // As exit_loop polls after the call.
        sched::entry_polled();
        check(
            thread::long(c.thread).is_none(),
            "another call did not give the long call up",
        )?;
        check(
            start > initial_start,
            "the call after a long call given up ran in no interval",
        )
    })
}

/// mem_create stops at the caller's resources (spec 7.3, 11): with its
/// quota spent it fails with NO_MEMORY for a page of its pool of memory
/// objects, and with LIMIT_REACHED first when its table is full; with a
/// free place in the pool, one page short of the object's budget, 16 pages
/// and the node of their list, it fails with NO_MEMORY, and with the whole
/// budget left it makes the object. A call that fails makes nothing,
/// changes x0 alone and keeps no charge. The rest of the checks are the
/// test init's (mem_create_checks_its_arguments).
pub fn mem_create_over_the_quota_is_no_memory(_: &Boot) -> Result<(), &'static str> {
    let objects = memory::in_use();
    with_caller(|c| {
        let n = Call::MemCreate.number();
        let args = [16 * PAGE_SIZE, 0];
        // The table's first chunk, so that no call below takes one.
        let resource = c.insert(Object::Resource, Rights::NONE)?;
        let used = process::quota(c.process).used();
        with_used_quota(c, || {
            c.fails(n, &args, Error::NoMemory)?;
            with_full_table(c, n, &args)
        })?;
        check(
            process::quota(c.process).used() == used && memory::in_use() == objects,
            "a mem_create that failed kept an object or a charge",
        )?;
        // A free place in the pool.
        let (h, _) = make_memory(c, 1)?;
        c.close(h)?;
        cleanup::drain();
        with_quota_left(c, 16 * PAGE_SIZE, || c.fails(n, &args, Error::NoMemory))?;
        with_quota_left(c, 17 * PAGE_SIZE, || {
            let (h, _) = make_memory(c, 16)?;
            c.close(h)
        })?;
        cleanup::drain();
        c.close(resource)
    })?;
    check(
        memory::in_use() == objects,
        "an object of the test stayed in its pool",
    )
}

/// A memory object pays for itself from its payer's quota at once and
/// gives it all back with its place (spec 7.3, 7.5): an object of 600
/// pages, whose list takes a node of two nodes, charges the caller, its
/// payer, 603 pages and takes as many frames, and its object_info counts
/// every page; once its handle closes and its portions ran, the caller's
/// used quota and the free frames are what they were. An object made and
/// closed first leaves a free place in the caller's pool.
pub fn object_pays_its_budget_back_to_the_payer(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let (h, _) = make_memory(c, 1)?;
        c.close(h)?;
        cleanup::drain();
        let (used, free) = (process::quota(c.process).used(), phys::free_frames());
        let (h, m) = make_memory(c, 600)?;
        let charged = process::quota(c.process).used() - used;
        let taken = free - phys::free_frames();
        let (info, payer) = (memory::info(m), memory::payer(m));
        c.close(h)?;
        cleanup::drain();
        check(
            charged == 603 * PAGE_SIZE && taken == 603,
            "the object did not charge its pages and nodes to its payer at once",
        )?;
        check(
            payer == c.process
                && info
                    == MemoryInfo {
                        size: 600 * PAGE_SIZE,
                        pages: 600,
                        mappings: 0,
                        refs: 1,
                    },
            "the caller does not pay for the object, or it is not whole",
        )?;
        check(
            process::quota(c.process).used() == used && phys::free_frames() == free,
            "the object did not give its budget back to its payer",
        )
    })
}

/// The frames of a new object read as zero, though the object before it
/// left a pattern in them (spec 7.6): an object of 64 pages gets the
/// pattern in every word of its frames through the linear map and goes;
/// the next object of 64 pages takes some of those frames again, and every
/// word of each of its frames reads 0.
pub fn new_object_is_zeroed(_: &Boot) -> Result<(), &'static str> {
    const PAGES: usize = 64;
    let word = |pa: u64, i: usize| (LINEAR_BASE + pa as usize + 8 * i) as *mut u64;
    with_caller(|c| {
        let (h, m) = make_memory(c, PAGES as u64)?;
        let used: [u64; PAGES] = core::array::from_fn(|i| memory::frame(m, i));
        for pa in used {
            for i in 0..512 {
                // SAFETY: the frame is the object's, which the test holds,
                // and the linear map reaches it.
                unsafe { word(pa, i).write_volatile(0x5A5A_5A5A_5A5A_5A5A) };
            }
        }
        c.close(h)?;
        cleanup::drain();
        let (h, m) = make_memory(c, PAGES as u64)?;
        let again: [u64; PAGES] = core::array::from_fn(|i| memory::frame(m, i));
        let reused = again.iter().filter(|pa| used.contains(pa)).count();
        // SAFETY: as above, for the new object.
        let zero = again
            .iter()
            .all(|&pa| (0..512).all(|i| unsafe { word(pa, i).read_volatile() } == 0));
        c.close(h)?;
        check(
            reused > 0,
            "the new object took none of the frames of the one before",
        )?;
        check(zero, "a frame of a new object holds what was there before")
    })
}

/// A contiguous object of `pages` pages (abi::MEM_CONTIGUOUS, with
/// abi::MEM_UNCACHED when `uncached`) that `c` makes with mem_create
/// through a copy of the system resource with DEVICE, entry after entry
/// until the call ends: x0 is 0, x1 the handle, with
/// abi::DMA_MEMORY_RIGHTS, x2 the block's physical address, and nothing
/// else changes. Returns the handle, the object and the address.
fn make_contiguous(
    c: &Caller,
    pages: u64,
    uncached: bool,
) -> Result<(Handle, NonNull<Memory>, u64), &'static str> {
    let n = Call::MemCreate.number();
    let r = c.insert(Object::Resource, Rights::DEVICE)?;
    let flags = abi::MEM_CONTIGUOUS | if uncached { abi::MEM_UNCACHED } else { 0 };
    let args = [pages * PAGE_SIZE, flags, r.0];
    let mut got = c.call(n, &args);
    while thread::long(c.thread).is_some() {
        got = c.again(n);
    }
    c.close(r)?;
    let mut want = with_marks(&args);
    want[0] = 0;
    want[1] = got[1];
    want[2] = got[2];
    if got != want || got[1] == 0 {
        kprintln!("mem_create with {args:x?}: x0-x9 are {got:x?}");
        return Err("a contiguous mem_create failed");
    }
    let h = Handle(got[1]);
    // SAFETY: the caller's process is the test's.
    let process = unsafe { c.process.as_ref() };
    let m = process.lookup(h, abi::DMA_MEMORY_RIGHTS, Object::memory);
    let exec = process.lookup(h, Rights::MAP_EXEC, Object::memory);
    check(
        exec.is_err(),
        "the handle of a contiguous object carries MAP_EXEC",
    )?;
    Ok((
        h,
        m.map_err(|_| "the handle of a contiguous object lacks DMA_MEMORY_RIGHTS")?,
        got[2],
    ))
}

/// A contiguous object is one block of the frame allocator (spec 7.3):
/// x2 of mem_create, its physical address, is aligned to the object's
/// size, page i of the object is the frame i pages past it, and the
/// object is whole, for 1, 16 and 1024 pages, uncached or not.
pub fn contiguous_object_is_one_aligned_block(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        for (pages, uncached) in [(1, false), (16, true), (1024, false)] {
            let (h, m, pa) = make_contiguous(c, pages, uncached)?;
            let size = pages * PAGE_SIZE;
            let in_order =
                (0..pages as usize).all(|i| memory::frame(m, i) == pa + i as u64 * PAGE_SIZE);
            let info = memory::info(m);
            c.close(h)?;
            cleanup::drain();
            check(
                pa != 0 && pa.is_multiple_of(size),
                "a contiguous object is not aligned to its size",
            )?;
            check(
                in_order,
                "the pages of a contiguous object are not its block in order",
            )?;
            check(
                info == MemoryInfo {
                    size,
                    pages,
                    mappings: 0,
                    refs: 1,
                },
                "a contiguous object is not whole",
            )?;
        }
        Ok(())
    })
}

/// A contiguous object pays for its block alone and gives it back whole
/// (spec 7.3, 7.5): an object of 64 pages charges its payer 64 pages, no
/// node of a list, and takes 64 frames; once its handle closes and its
/// cleanup ran, which gives the block back in one portion, the payer's
/// used quota and the free frames are what they were, to the byte.
pub fn contiguous_object_pays_its_block_back(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let (h, _) = make_memory(c, 1)?;
        c.close(h)?;
        // The table's first chunk, so that no call below takes one.
        let resource = c.insert(Object::Resource, Rights::NONE)?;
        cleanup::drain();
        let objects = memory::in_use();
        let (used, free) = (process::quota(c.process).used(), phys::free_frames());
        let (h, _, _) = make_contiguous(c, 64, true)?;
        let charged = process::quota(c.process).used() - used;
        let taken = free - phys::free_frames();
        c.close(h)?;
        cleanup::portion();
        check(
            memory::in_use() == objects,
            "the cleanup of a contiguous object took more than one portion",
        )?;
        cleanup::drain();
        c.close(resource)?;
        check(
            charged == 64 * PAGE_SIZE && taken == 64,
            "a contiguous object did not charge its block alone",
        )?;
        check(
            process::quota(c.process).used() == used && phys::free_frames() == free,
            "a contiguous object did not give its block back",
        )
    })
}

/// A contiguous mem_create whose block is missing, though the quota
/// covers it, fails with NO_MEMORY (spec 7.3): with every free block of
/// two frames or more taken away, a contiguous object of 2 pages fails,
/// x0 alone, and leaves the payer's used quota, the free frames and the
/// live objects as they were; once a block of two frames is free again,
/// the same call makes the object.
pub fn missing_block_is_no_memory_without_a_charge(_: &Boot) -> Result<(), &'static str> {
    let objects = memory::in_use();
    with_caller(|c| {
        let (h, _) = make_memory(c, 1)?;
        c.close(h)?;
        cleanup::drain();
        let r = c.insert(Object::Resource, Rights::DEVICE)?;
        let args = [2 * PAGE_SIZE, abi::MEM_CONTIGUOUS, r.0];
        let held = hold_blocks_of_two_frames_and_more();
        let (used, free) = (process::quota(c.process).used(), phys::free_frames());
        let refused = c.fails(Call::MemCreate.number(), &args, Error::NoMemory);
        let unchanged = process::quota(c.process).used() == used
            && phys::free_frames() == free
            && memory::in_use() == objects;
        give_frames_back(held);
        refused?;
        check(unchanged, "a missing block left a charge or an object")?;
        c.close(r)?;
        let (made, _, _) = make_contiguous(c, 2, false)?;
        c.close(made)?;
        cleanup::drain();
        Ok(())
    })?;
    check(
        memory::in_use() == objects,
        "an object of the test stayed in its pool",
    )
}

/// Takes every free block of order 1 and up from the frame allocator, so
/// that only single frames are left free; the blocks are linked as
/// `hold_frames_but` links them, for `give_frames_back`.
fn hold_blocks_of_two_frames_and_more() -> u64 {
    let mut guard = phys::FRAMES.lock();
    let frames = guard.as_mut().expect("frame allocator");
    // SAFETY: the blocks are the test's until `give_frames_back`.
    let mut mem = unsafe { phys::LinearMem::new() };
    let mut first = u64::MAX;
    for order in (1..=kcore::frames::MAX_ORDER).rev() {
        while let Some(pa) = frames.alloc(order) {
            kcore::frames::PhysMem::write(&mut mem, pa, first);
            kcore::frames::PhysMem::write(&mut mem, pa + 8, u64::from(order));
            first = pa;
        }
    }
    first
}

/// The mapping of an uncached object is Normal Non-cacheable (spec 7.4,
/// [G6]): the leaf descriptor of its page has AttrIndx 2, and that of a
/// contiguous object without abi::MEM_UNCACHED AttrIndx 0, R and RW.
pub fn uncached_object_maps_as_normal_non_cacheable(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let (t, th) = target_of(c)?;
        let result = [(false, MAIR_NORMAL), (true, MAIR_UNCACHED)]
            .into_iter()
            .try_for_each(|(uncached, index)| {
                let (h, _, pa) = make_contiguous(c, 1, uncached)?;
                let seen = [Access::Read, Access::ReadWrite].map(|access| {
                    map_whole(c, th, h, 1, USER_VA, access)
                        .map(|()| process::translate(t, USER_VA))
                        .and_then(|seen| unmap_whole(c, th, 1, USER_VA).map(|()| seen))
                });
                c.close(h)?;
                for got in seen {
                    let (frame, desc) = got?.ok_or("the object's page does not translate")?;
                    check(
                        frame == pa && attr_index(desc) == index,
                        "a contiguous object maps with the wrong memory type",
                    )?;
                }
                Ok(())
            });
        c.close(th)?;
        release_target(t);
        result
    })
}

/// The portions of a contiguous uncached mem_create of
/// abi::MAX_CONTIGUOUS_PAGES pages and of the cleanup of its block, in
/// counter ticks, with an interrupt pending all along so that each entry
/// takes one portion: on a processor with caches (HVF) `dc civac` writes
/// back what the zeroing dirtied, which -icount does not see [G18]. The
/// test prints `dma portions ticks: create=... release=...`, the longest
/// entry and the cleanup portion; no number fails it (spec 15.3).
pub fn contiguous_portions_are_timed(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let n = Call::MemCreate.number();
        let r = c.insert(Object::Resource, Rights::DEVICE)?;
        let flags = abi::MEM_CONTIGUOUS | abi::MEM_UNCACHED;
        let args = [abi::MAX_CONTIGUOUS_PAGES * PAGE_SIZE, flags, r.0];
        let (mut create, mut got) = (0, [0; 10]);
        with_interrupt_pending(|| {
            let start = timer::now();
            got = c.call(n, &args);
            create = timer::now() - start;
            while thread::long(c.thread).is_some() {
                let start = timer::now();
                got = c.again(n);
                create = create.max(timer::now() - start);
            }
            Ok(())
        })?;
        c.close(r)?;
        check(got[0] == 0, "the timed contiguous mem_create failed")?;
        c.close(Handle(got[1]))?;
        let start = timer::now();
        cleanup::portion();
        let release = timer::now() - start;
        cleanup::drain();
        kprintln!("dma portions ticks: create={create} release={release}");
        Ok(())
    })
}

/// A contiguous mem_create goes in portions of memory::CREATE_PORTION
/// pages, which zero and clean each page once (spec 7.3, 7.7): with the
/// kernel's timer pending all along, each entry of a call for 32 pages
/// takes one portion, the first only the checks and the making of the
/// object; a mark written after the first portion into page 0 is still
/// there once the call ended, and the object is whole.
pub fn contiguous_create_resumes_without_zeroing_again(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let n = Call::MemCreate.number();
        let r = c.insert(Object::Resource, Rights::DEVICE)?;
        let args = [32 * PAGE_SIZE, abi::MEM_CONTIGUOUS, r.0];
        let mut filled = [0; 8];
        let mut got = [0; 10];
        let mut marked = None;
        with_interrupt_pending(|| {
            got = c.call(n, &args);
            for f in &mut filled {
                let Some(Long::Create(m)) = thread::long(c.thread) else {
                    break;
                };
                *f = memory::filled(m);
                if marked.is_none() && *f > 0 {
                    let word = (LINEAR_BASE + memory::frame(m, 0) as usize) as *mut u64;
                    // SAFETY: the frame is the object's, which the test's
                    // thread holds, and the linear map reaches it.
                    unsafe { word.write_volatile(0x5A5A_5A5A) };
                    marked = Some(word);
                }
                got = c.again(n);
            }
            Ok(())
        })?;
        c.close(r)?;
        // SAFETY: as above; the object is whole and the test's handle holds it.
        let kept = marked.is_some_and(|w| unsafe { w.read_volatile() } == 0x5A5A_5A5A);
        let h = Handle(got[1]);
        // SAFETY: the caller's process is the test's.
        let m = unsafe { c.process.as_ref() }.lookup(h, abi::DMA_MEMORY_RIGHTS, Object::memory);
        let whole = m.is_ok_and(|m| memory::info(m).pages == 32);
        c.close(h)?;
        check(
            filled == [0, 6, 12, 18, 24, 30, 32, 0] && got[0] == 0,
            "a contiguous object did not grow a portion an entry",
        )?;
        check(kept, "a later portion zeroed a page again")?;
        check(whole, "the handle does not name a whole object of 32 pages")
    })
}

/// A handle to a whole cleaned object of `pages` pages that `c` made
/// (abi::MEM_CLEANED), and the object.
fn make_cleaned(c: &Caller, pages: u64) -> Result<(Handle, NonNull<Memory>), &'static str> {
    let n = Call::MemCreate.number();
    let args = [pages * PAGE_SIZE, abi::MEM_CLEANED];
    let mut got = c.call(n, &args);
    while thread::long(c.thread).is_some() {
        got = c.again(n);
    }
    check(got[0] == 0, "mem_create of a cleaned object failed")?;
    let h = Handle(got[1]);
    // SAFETY: the caller's process is the test's.
    let m = unsafe { c.process.as_ref() }
        .lookup(h, abi::DMA_MEMORY_RIGHTS, Object::memory)
        .map_err(|_| "no handle to the cleaned object")?;
    Ok((h, m))
}

/// object_info MEMORY tells in x5 the objects cleaned at their creation
/// (spec 11, abi::MEMORY_CLEANED): one made with MEM_CLEANED and a
/// contiguous one, cached or not; no ordinary and no lazy object.
pub fn object_info_tells_cleaned_memory(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let kind = |h: Handle| {
            let args = [h.0, abi::INFO_MEMORY, 0];
            let got = c.call(Call::ObjectInfo.number(), &args);
            c.close(h)?;
            check(got[0] == 0, "object_info MEMORY failed")?;
            Ok::<u64, &'static str>(got[5])
        };
        let plain = kind(make_memory(c, 1)?.0)?;
        let cleaned = kind(make_cleaned(c, 3)?.0)?;
        let cached = kind(make_contiguous(c, 1, false)?.0)?;
        let uncached = kind(make_contiguous(c, 1, true)?.0)?;
        let mut got = c.call(Call::MemCreate.number(), &[PAGE_SIZE, abi::MEM_LAZY]);
        while thread::long(c.thread).is_some() {
            got = c.again(Call::MemCreate.number());
        }
        check(got[0] == 0, "no lazy object")?;
        let lazy = kind(Handle(got[1]))?;
        cleanup::drain();
        check(
            [cleaned, cached, uncached] == [abi::MEMORY_CLEANED; 3],
            "a cleaned object is not told by object_info",
        )?;
        check(
            [plain, lazy] == [0, 0],
            "an object that was not cleaned is told as cleaned",
        )
    })
}

/// What `cleaning_pages` records while it is armed: the pages of the calls,
/// in their order, and how many of them had a byte other than 0.
static CLEANING_ARMED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static CLEANING_CALLS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static CLEANING_DIRTY: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static CLEANING_SEEN: [core::sync::atomic::AtomicU64; 64] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 64];

/// The test point before the pages `frames` of a cleaned object leave the
/// data cache (testpoint::cleaning_pages). A function of its own, so that
/// its loops are annotated by its name (tools/wcet/bounds.toml).
#[inline(never)]
pub fn cleaning_pages(frames: &[u64]) {
    use core::sync::atomic::Ordering::Relaxed;
    if !CLEANING_ARMED.load(Relaxed) {
        return;
    }
    for &pa in frames {
        let word = (LINEAR_BASE + pa as usize) as *const u64;
        // SAFETY: the page is a frame of the object being made, which the
        // linear map covers.
        let dirty =
            (0..PAGE_SIZE as usize / 8).any(|i| unsafe { word.add(i).read_volatile() } != 0);
        if dirty {
            CLEANING_DIRTY.fetch_add(1, Relaxed);
        }
        if let Some(slot) = CLEANING_SEEN.get(CLEANING_CALLS.fetch_add(1, Relaxed)) {
            slot.store(pa, Relaxed);
        }
    }
}

/// The frames of a test that marked free memory and holds their buddies.
const MARKED: usize = 128;

/// Fills frames with a mark and frees one of each pair of buddies among
/// them, so that they stay single frames at the head of the allocator's list
/// and the next takes get them. Returns the buddies the test holds.
fn mark_free_frames() -> [u64; 2 * MARKED] {
    let mut guard = phys::FRAMES.lock();
    let frames = guard.as_mut().expect("frame allocator");
    let mut taken = [0; 2 * MARKED];
    for pa in &mut taken {
        *pa = frames.alloc(0).expect("a free frame");
        let page = (LINEAR_BASE + *pa as usize) as *mut u64;
        for i in 0..PAGE_SIZE as usize / 8 {
            // SAFETY: the frame is the test's.
            unsafe { page.add(i).write_volatile(0x5A5A_5A5A_5A5A_5A5A) };
        }
    }
    let all = taken;
    for pa in &mut taken {
        if pa.is_multiple_of(2 * PAGE_SIZE) && all.contains(&(*pa + PAGE_SIZE)) {
            frames.free(*pa, 0);
            *pa = 0;
        }
    }
    taken
}

fn give_marked_back(held: [u64; 2 * MARKED]) {
    let mut guard = phys::FRAMES.lock();
    let frames = guard.as_mut().expect("frame allocator");
    for pa in held.into_iter().filter(|&pa| pa != 0) {
        frames.free(pa, 0);
    }
}

/// Every page of a cleaned object is zeroed and then passed to the cleaning
/// of the data cache, once, before a handle exists (spec 7.3), over frames
/// that held a mark: for a call of 13 pages that goes at once and for one
/// that an interrupt stops after each portion. The nodes of the list are not
/// cleaned.
pub fn every_cleaned_page_is_passed_to_the_cleaning(_: &Boot) -> Result<(), &'static str> {
    use core::sync::atomic::Ordering::Relaxed;
    with_caller(|c| {
        for interrupted in [false, true] {
            let held = mark_free_frames();
            CLEANING_CALLS.store(0, Relaxed);
            CLEANING_DIRTY.store(0, Relaxed);
            CLEANING_ARMED.store(true, Relaxed);
            let mut made = None;
            let result = if interrupted {
                with_interrupt_pending(|| {
                    made = Some(make_cleaned(c, 13)?);
                    Ok(())
                })
            } else {
                make_cleaned(c, 13).map(|o| made = Some(o))
            };
            CLEANING_ARMED.store(false, Relaxed);
            give_marked_back(held);
            result?;
            let (h, m) = made.ok_or("no object")?;
            let calls = CLEANING_CALLS.load(Relaxed);
            let dirty = CLEANING_DIRTY.load(Relaxed);
            let once = (0..13).all(|i| {
                let frame = memory::frame(m, i);
                let seen = CLEANING_SEEN.iter().take(13);
                seen.filter(|s| s.load(Relaxed) == frame).count() == 1
            });
            c.close(h)?;
            cleanup::drain();
            check(dirty == 0, "a page was cleaned before it was zero")?;
            check(
                calls == 13 && once,
                "the pages of a cleaned object were not each cleaned once",
            )?;
        }
        Ok(())
    })
}

/// A cleaned object has no right to run (spec 7.3): mem_map of it RX and
/// mem_protect of its mapping to RX are refused.
pub fn cleaned_memory_has_no_right_to_run(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let (t, th) = target_of(c)?;
        let (h, _) = make_cleaned(c, 1)?;
        let (va, rx) = (USER_VA as u64, Access::ReadExec.raw());
        let map = [th.0, h.0, 0, PAGE_SIZE, va, rx];
        let mapped = c.fails(Call::MemMap.number(), &map, Error::AccessDenied);
        let result = mapped.and_then(|()| {
            map_whole(c, th, h, 1, USER_VA, Access::ReadWrite)?;
            let protect = [th.0, va, PAGE_SIZE, rx];
            let refused = c.fails(Call::MemProtect.number(), &protect, Error::AccessDenied);
            unmap_whole(c, th, 1, USER_VA)?;
            refused
        });
        c.close(h)?;
        c.close(th)?;
        release_target(t);
        cleanup::drain();
        result
    })
}

/// A cleaned mem_create goes in portions of memory::CLEANED_PORTION pages,
/// one: with an interrupt pending all along, each entry of a call for 7
/// pages takes one portion.
pub fn cleaned_create_goes_one_page_a_portion(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let n = Call::MemCreate.number();
        let args = [7 * PAGE_SIZE, abi::MEM_CLEANED];
        let mut filled = [0; 9];
        let mut got = [0; 10];
        with_interrupt_pending(|| {
            got = c.call(n, &args);
            for f in &mut filled {
                let Some(Long::Create(m)) = thread::long(c.thread) else {
                    break;
                };
                *f = memory::filled(m);
                got = c.again(n);
            }
            Ok(())
        })?;
        while thread::long(c.thread).is_some() {
            got = c.again(n);
        }
        check(got[0] == 0, "the cleaned mem_create failed")?;
        c.close(Handle(got[1]))?;
        cleanup::drain();
        check(
            filled == [0, 1, 2, 3, 4, 5, 6, 7, 0],
            "a cleaned object did not grow one page an entry",
        )
    })
}

/// The longest entry of a cleaned mem_create of 1 024 pages, in counter
/// ticks, with an interrupt pending all along so that each entry takes one
/// portion; -icount sees no cache, so no number fails it (spec 15.3). The
/// test prints `cleaned portions ticks: create=...`.
pub fn cleaned_portions_are_timed(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let n = Call::MemCreate.number();
        let args = [1024 * PAGE_SIZE, abi::MEM_CLEANED];
        let (mut create, mut got) = (0, [0; 10]);
        with_interrupt_pending(|| {
            let start = timer::now();
            got = c.call(n, &args);
            create = timer::now() - start;
            while thread::long(c.thread).is_some() {
                let start = timer::now();
                got = c.again(n);
                create = create.max(timer::now() - start);
            }
            Ok(())
        })?;
        check(got[0] == 0, "the timed cleaned mem_create failed")?;
        c.close(Handle(got[1]))?;
        cleanup::drain();
        kprintln!("cleaned portions ticks: create={create}");
        Ok(())
    })
}

/// A pin holder of a resource of its own (x1 abi::MSI_NO_REQUESTER).
fn make_holder(c: &Caller) -> Result<Handle, &'static str> {
    let r = c.insert(Object::Resource, Rights::DEVICE)?;
    let m = c.created(Call::MsiCreate.number(), &[r.0, abi::MSI_NO_REQUESTER, 0])?;
    c.close(r)?;
    Ok(m)
}

/// msi_create with x1 = abi::MSI_NO_REQUESTER and x2 = 0 makes a pin holder
/// on a machine with or without an ITS (spec 9): object_info MSI_DEVICE gives
/// the requester back with no event and no binding; events with no requester
/// and a requester with no event are INVALID_ARGS; x0 is checked in order; an
/// event of it cannot be bound (INVALID_ARGS); a full table refuses it
/// (LIMIT_REACHED).
pub fn pin_holder_needs_no_its(_: &Boot) -> Result<(), &'static str> {
    let n = Call::MsiCreate.number();
    let none = abi::MSI_NO_REQUESTER;
    let devices = crate::msi::in_use();
    with_caller(|c| {
        let (r, h, copy) = resource_and_channel(c)?;
        let plain = c.insert(Object::Resource, Rights::NONE)?;
        let m = make_holder(c)?;
        check(
            msi_info_of(c, m)?
                == abi::MsiInfo {
                    device_id: none,
                    events: 0,
                    bound: 0,
                },
            "MSI_DEVICE does not report the pin holder",
        )?;
        c.fails(n, &[r.0, none, 1], Error::InvalidArgs)?;
        c.fails(n, &[r.0, RID, 0], Error::InvalidArgs)?;
        c.fails(n, &[0x7777, none, 0], Error::BadHandle)?;
        c.fails(n, &[h.0, none, 0], Error::WrongType)?;
        c.fails(n, &[plain.0, none, 0], Error::AccessDenied)?;
        let bind = Call::IrqBind.number();
        c.fails(bind, &[m.0, 0, copy.0, 20, 0, 0], Error::InvalidArgs)?;
        for handle in [m, plain, copy, h, r] {
            c.close(handle)?;
        }
        Ok(())
    })?;
    let full = Caller::with_limit(1, CEILING)?;
    let refused = full
        .insert(Object::Resource, Rights::DEVICE)
        .and_then(|r| full.fails(n, &[r.0, none, 0], Error::LimitReached));
    full.release();
    refused?;
    cleanup::drain();
    check(crate::msi::in_use() == devices, "a pin holder stayed")
}

/// dma_pin through a pin holder takes an object that was cleaned at its
/// creation alone (spec 9): MEM_CLEANED and a contiguous object, cached or
/// not; an ordinary and a lazy object are INVALID_ARGS.
pub fn pin_holder_takes_cleaned_memory_alone(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let pin = Call::DmaPin.number();
        let m = make_holder(c)?;
        let (plain, _) = make_memory(c, 1)?;
        let mut got = c.call(Call::MemCreate.number(), &[PAGE_SIZE, abi::MEM_LAZY]);
        while thread::long(c.thread).is_some() {
            got = c.again(Call::MemCreate.number());
        }
        check(got[0] == 0, "no lazy object")?;
        let lazy = Handle(got[1]);
        let (cleaned, _) = make_cleaned(c, 2)?;
        let (cached, _, _) = make_contiguous(c, 1, false)?;
        let (uncached, _, _) = make_contiguous(c, 1, true)?;
        let refused = [plain, lazy]
            .into_iter()
            .try_for_each(|h| c.fails(pin, &[m.0, h.0], Error::InvalidArgs));
        let taken = [cleaned, cached, uncached]
            .into_iter()
            .all(|h| c.call(pin, &[m.0, h.0])[0] == 0);
        for handle in [plain, lazy, cleaned, cached, uncached, m] {
            c.close(handle)?;
        }
        cleanup::drain();
        refused?;
        check(taken, "a pin holder refused a cleaned object")
    })
}

/// A process of the test with ceiling `ceiling` that pays for a cleaned
/// object of `pages` pages, whose handle goes into the table of `c`.
fn object_of_another(
    c: &Caller,
    ceiling: u8,
    pages: usize,
) -> Result<(NonNull<Process>, Handle), &'static str> {
    let p = process::create_root(QUOTA, 8, ceiling).map_err(|_| "no process")?;
    let m = {
        let _section = crate::obj::lock();
        memory::create_pages(p, pages, true).map_err(|_| "no memory object")?
    };
    while !memory::fill(m) {}
    let h = c.insert(Object::Memory(m), abi::DMA_MEMORY_RIGHTS);
    // SAFETY: the reference `create_pages` handed out goes; the handle holds
    // the object.
    unsafe { memory::release(m, CAUSE) };
    Ok((p, h?))
}

/// Ends and releases a process of the test, and runs the cleanup dry.
fn end_process(p: NonNull<Process>) {
    // SAFETY: the test's reference, which nothing uses afterwards.
    unsafe {
        process::end(p, ProcessState::Killed, CAUSE);
        process::release(p, CAUSE);
    }
    cleanup::drain();
}

/// The frames of a pinned object stay out of the allocator when the program
/// that paid for it has ended; dma_unpin gives them back (spec 9).
pub fn a_held_object_outlives_its_program(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let m = make_holder(c)?;
        let objects = memory::in_use();
        let (p, h) = object_of_another(c, CEILING, 8)?;
        let pinned = c.call(Call::DmaPin.number(), &[m.0, h.0]);
        c.close(h)?;
        end_process(p);
        let held = (memory::in_use(), phys::free_frames());
        c.succeeds(Call::DmaUnpin.number(), &[m.0, 0], &[])?;
        cleanup::drain();
        let freed = memory::in_use() == objects && phys::free_frames() >= held.1 + 8;
        c.close(m)?;
        cleanup::drain();
        check(pinned[0] == 0, "dma_pin failed")?;
        check(
            held.0 == objects + 1,
            "the held object went with its program",
        )?;
        check(freed, "dma_unpin did not give the frames back")
    })
}

/// A pin holder with every pin taken goes with no command in the ITS queue
/// and no change in DEVICES (spec 9).
pub fn pin_holders_go_without_the_its(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let (devices, objects) = (crate::msi::in_use(), memory::in_use());
        let before = (arch::its::stats().2, crate::msi::places_taken());
        let m = make_holder(c)?;
        for _ in 0..abi::DMA_PINS_MAX {
            let (h, _) = make_cleaned(c, 1)?;
            c.call(Call::DmaPin.number(), &[m.0, h.0]);
            c.close(h)?;
        }
        c.close(m)?;
        cleanup::drain();
        check(
            crate::msi::in_use() == devices && memory::in_use() == objects,
            "the holder or a pinned object stayed",
        )?;
        check(
            (arch::its::stats().2, crate::msi::places_taken()) == before,
            "the cleanup of a pin holder reached the ITS or DEVICES",
        )
    })
}

/// A pin holder takes 16 objects and no seventeenth (LIMIT_REACHED), lets
/// them all go, and takes 16 again.
pub fn a_pin_holder_fills_and_empties_twice(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let (pin, unpin) = (Call::DmaPin.number(), Call::DmaUnpin.number());
        let objects = memory::in_use();
        let m = make_holder(c)?;
        for _ in 0..2 {
            for _ in 0..abi::DMA_PINS_MAX {
                let (h, _) = make_cleaned(c, 1)?;
                check(c.call(pin, &[m.0, h.0])[0] == 0, "dma_pin failed")?;
                c.close(h)?;
            }
            let (more, _) = make_cleaned(c, 1)?;
            c.fails(pin, &[m.0, more.0], Error::LimitReached)?;
            c.close(more)?;
            cleanup::drain();
            check(
                memory::in_use() == objects + abi::DMA_PINS_MAX as usize,
                "a pinned object went",
            )?;
            c.succeeds(unpin, &[m.0, abi::DMA_UNPIN_ALL], &[])?;
            cleanup::drain();
            check(memory::in_use() == objects, "an object stayed after unpin")?;
        }
        c.close(m)?;
        cleanup::drain();
        Ok(())
    })
}

/// A pin holder whose one handle went to another process ends with that
/// process: its pins go, and its place returns to the process that made it.
pub fn a_pin_holder_given_away_ends_with_its_receiver(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let (devices, objects) = (crate::msi::in_use(), memory::in_use());
        let sent = arch::its::stats().2;
        let m = make_holder(c)?;
        let (h, _) = make_cleaned(c, 2)?;
        let pinned = c.call(Call::DmaPin.number(), &[m.0, h.0]);
        c.close(h)?;
        let p = process::create_root(QUOTA, 8, CEILING).map_err(|_| "no process")?;
        // SAFETY: the caller's process is the test's.
        let device = unsafe { c.process.as_ref() }.lookup(m, Rights::NONE, Object::msi);
        let given = device.map_err(|_| "no device").and_then(|device| {
            process::insert_handle(p, Object::Msi(device), abi::OWNER_RIGHTS)
                .map_err(|_| "the handle did not go in")
        });
        c.close(m)?;
        cleanup::drain();
        let lives = crate::msi::in_use() == devices + 1 && memory::in_use() == objects + 1;
        end_process(p);
        given?;
        check(pinned[0] == 0 && lives, "the given holder did not live")?;
        check(
            crate::msi::in_use() == devices && memory::in_use() == objects,
            "the holder outlived its receiver",
        )?;
        check(arch::its::stats().2 == sent, "the holder reached the ITS")
    })
}

/// The last reference of a pin queues the object no higher than the ceiling
/// of the process that pays for it (spec 7.7, 9), though the call or the
/// portion that drops it runs above: dma_unpin of one pin, DMA_UNPIN_ALL and
/// the cleanup of the holder, each from level 10 with a payer of ceiling 3.
pub fn a_pinned_object_goes_at_its_payers_level(_: &Boot) -> Result<(), &'static str> {
    const LOW: u8 = 3;
    const HIGH: u8 = 10;
    with_caller(|c| {
        let unpin = Call::DmaUnpin.number();
        for way in 0..3 {
            let m = make_holder(c)?;
            let (p, h) = object_of_another(c, LOW, 2)?;
            let pinned = c.call(Call::DmaPin.number(), &[m.0, h.0]);
            c.close(h)?;
            cleanup::drain();
            let level = match way {
                0 | 1 => {
                    let number = if way == 0 { 0 } else { abi::DMA_UNPIN_ALL };
                    c.succeeds(unpin, &[m.0, number], &[])?;
                    let level = cleanup::top();
                    c.close(m)?;
                    level
                }
                _ => {
                    {
                        let _section = crate::obj::lock();
                        process::close_handle(c.process, m, HIGH)
                            .map_err(|_| "a handle did not close")?;
                    }
                    cleanup::portion();
                    cleanup::top()
                }
            };
            cleanup::drain();
            end_process(p);
            check(pinned[0] == 0, "dma_pin failed")?;
            check(
                level == Some(LOW),
                "the object was not queued at its payer's level",
            )?;
        }
        Ok(())
    })
}

/// mem_create goes in portions of memory::CREATE_PORTION pages and starts
/// over at its `svc` when an interrupt is pending after a portion (spec
/// 7.7): with the kernel's timer pending all along, each entry of a call
/// for 20 pages takes one portion, leaves x0-x9 as they were and ELR on
/// the `svc`, and the object the thread's long call holds has none (the
/// first entry made it), then 6, 12 and 18 pages; the fifth entry takes the
/// rest, the sixth ends the call and returns the handle of a whole object.
/// The portions count toward the longest portion (KERNEL_STATS x5).
pub fn create_resumes_where_it_stopped(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| with_interrupt_pending(|| resumed_cases(c)))
}

fn resumed_cases(c: &Caller) -> Result<(), &'static str> {
    let n = Call::MemCreate.number();
    let args = [20 * PAGE_SIZE, 0];
    // SAFETY: the thread is the test's and never runs.
    let elr = || unsafe { c.thread.as_ref() }.regs.elr;
    let at_svc = elr() - 4;
    cleanup::take_longest();
    let mut got = c.call(n, &args);
    let mut filled = [0; 5];
    for f in &mut filled {
        let Some(Long::Create(m)) = thread::long(c.thread) else {
            return Err("mem_create did not stop after a portion");
        };
        check(
            got == with_marks(&args) && elr() == at_svc,
            "a call that starts over changed its registers or left its svc",
        )?;
        *f = memory::filled(m);
        got = c.again(n);
    }
    check(
        filled == [0, 6, 12, 18, 20],
        "the object did not grow a portion an entry",
    )?;
    let mut want = with_marks(&args);
    want[0] = 0;
    want[1] = got[1];
    check(
        thread::long(c.thread).is_none() && got == want,
        "the sixth entry did not end the call with the handle",
    )?;
    check(
        cleanup::longest() > 0,
        "the portions of mem_create did not count toward the longest portion",
    )?;
    let h = Handle(got[1]);
    // SAFETY: the caller's process is the test's.
    let m = unsafe { c.process.as_ref() }.lookup(h, MEMORY_RIGHTS, Object::memory);
    let whole = m.is_ok_and(|m| memory::info(m).pages == 20);
    c.close(h)?;
    check(whole, "the handle does not name a whole object of 20 pages")
}

/// Each portion of the cleanup of a memory object, of the stage Shell of a
/// process and each entry of mem_create takes `OBJ` once, in every build
/// (spec 8.1): the frames go back or come in one section, the zeroing, the
/// links of the list and the scrub of the pages outside it. The count of the
/// takes is this CPU's own (`obj::takes`), which every test build keeps.
pub fn memory_shell_and_create_portions_take_obj_once(_: &Boot) -> Result<(), &'static str> {
    const ONCE: &str = "a portion took OBJ other than once";
    let objects = memory::in_use();
    cleanup::drain();
    // The cleanup of an object of 20 pages: 21 frames with the node of
    // their list, FRAMES_PER_SECTION a portion, the last with its place.
    let mut portions = 0;
    with_caller(|c| {
        let (h, _) = make_memory(c, 20)?;
        c.close(h)?;
        while cleanup::top().is_some() {
            let before = crate::obj::takes();
            cleanup::portion();
            check(crate::obj::takes().wrapping_sub(before) == 1, ONCE)?;
            portions += 1;
        }
        Ok(())
    })?;
    check(
        portions == 4,
        "the object of 20 pages did not go in four portions",
    )?;
    // The stage Shell of a process with 20 pages in its pools.
    let processes = process::in_use();
    let p = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no process")?;
    let filled = process::fill_measurement_pages(p, 20);
    // SAFETY: the test's reference, the last, goes; nothing uses it afterwards.
    unsafe { process::release(p, CAUSE) };
    let mut shell_portions = 0;
    let mut result = Ok(());
    while cleanup::top().is_some() {
        let (before, taken) = (crate::obj::takes(), pages::taken());
        cleanup::portion();
        if pages::taken() < taken {
            shell_portions += 1;
            if crate::obj::takes().wrapping_sub(before) != 1 {
                result = Err(ONCE);
            }
        }
    }
    filled.map_err(|_| "no pool pages")?;
    result?;
    check(
        shell_portions == 4 && process::in_use() == processes,
        "the 20 pages of a shell did not go in four portions",
    )?;
    // The entries of mem_create of 20 pages with an interrupt pending all
    // along: the checks, four portions, and the handle, a take each.
    with_caller(|c| {
        let n = Call::MemCreate.number();
        let args = [20 * PAGE_SIZE, 0];
        let mut entries = 0;
        let mut got = [0; 10];
        with_interrupt_pending(|| {
            let mut again = false;
            loop {
                let before = crate::obj::takes();
                got = if again { c.again(n) } else { c.call(n, &args) };
                check(crate::obj::takes().wrapping_sub(before) == 1, ONCE)?;
                entries += 1;
                again = true;
                if thread::long(c.thread).is_none() {
                    return Ok(());
                }
            }
        })?;
        c.close(Handle(got[1]))?;
        check(
            entries == 6 && got[0] == 0,
            "mem_create did not take six entries",
        )
    })?;
    cleanup::drain();
    check(memory::in_use() == objects, "an object stayed")
}

/// A mem_create whose caller's process ends between two portions (spec
/// 7.7): the object, which only the thread's long call holds, goes with
/// the thread's buffer at the stage Buffers, and its frames and its place
/// come back.
pub fn killed_creator_lets_the_object_go(_: &Boot) -> Result<(), &'static str> {
    let objects = memory::in_use();
    let memory = phys::free_frames() + pages::taken() as u64;
    let c = Caller::new()?;
    let mut stopped = false;
    let pending = with_interrupt_pending(|| {
        c.call(Call::MemCreate.number(), &[64 * PAGE_SIZE, 0]);
        c.again(Call::MemCreate.number());
        stopped = matches!(thread::long(c.thread), Some(Long::Create(m)) if memory::filled(m) == 6);
        Ok(())
    });
    // SAFETY: the test holds a reference to the process.
    let ended = unsafe { process::end(c.process, ProcessState::Killed, CAUSE) };
    cleanup::drain();
    let went = memory::in_use() == objects;
    c.release();
    pending?;
    check(stopped && ended, "mem_create did not stop after a portion")?;
    check(went, "the object did not go with the teardown of its maker")?;
    check(
        phys::free_frames() + pages::taken() as u64 == memory,
        "the object's frames or its place did not come back",
    )
}

/// The room for the handle of mem_create is made on its first entry, and
/// other threads of the caller's process may take it between two portions
/// (spec 7.3): the call then fails with LIMIT_REACHED at its end, x0
/// alone, and the object, whole by then, is queued at the caller's level
/// and goes with its frames and its place.
pub fn full_table_at_the_end_lets_the_object_go(_: &Boot) -> Result<(), &'static str> {
    let objects = memory::in_use();
    let memory = phys::free_frames() + pages::taken() as u64;
    with_caller(|c| {
        let n = Call::MemCreate.number();
        let args = [64 * PAGE_SIZE, 0];
        let mut first = [0; 10];
        with_interrupt_pending(|| {
            first = c.call(n, &args);
            Ok(())
        })?;
        let mut filler = [None; LIMIT as usize];
        for slot in &mut filler {
            match process::insert_handle(c.process, Object::Resource, Rights::NONE) {
                Ok(h) => *slot = Some(h),
                Err(_) => break,
            }
        }
        let last = c.again(n);
        let queued = cleanup::top();
        cleanup::drain();
        for h in filler.into_iter().flatten() {
            c.close(h)?;
        }
        let mut want = with_marks(&args);
        check(first == want, "mem_create did not stop after a portion")?;
        want[0] = Error::LimitReached.code();
        check(
            last == want && thread::long(c.thread).is_none(),
            "a full table at the end did not fail mem_create with LIMIT_REACHED alone",
        )?;
        check(
            queued == Some(10),
            "the object was not queued at the caller's level",
        )
    })?;
    check(
        memory::in_use() == objects && phys::free_frames() + pages::taken() as u64 == memory,
        "the object that found no room stayed",
    )
}

/// A thread whose next entry makes another call than its long call gives
/// the long call up (spec 7.7): mem_create stops after a portion, and the
/// next entry, handle_close on the registers mem_create left, gives the
/// call up in a stretch of its own, which counts toward the longest
/// portion (KERNEL_STATS x5); with the kernel's timer pending that entry
/// starts over at its `svc`, x0-x9 as they were, and the entry after it
/// runs handle_close, which fails with BAD_HANDLE in x0 alone. The object,
/// which only the long call held, is queued at the thread's level and
/// goes with its frames and its budget.
pub fn another_call_gives_the_long_call_up(_: &Boot) -> Result<(), &'static str> {
    let objects = memory::in_use();
    with_caller(|c| {
        let (h, _) = make_memory(c, 1)?;
        c.close(h)?;
        cleanup::drain();
        let (used, free) = (process::quota(c.process).used(), phys::free_frames());
        let args = [64 * PAGE_SIZE, 0];
        // SAFETY: the thread is the test's and never runs.
        let elr = || unsafe { c.thread.as_ref() }.regs.elr;
        let at_svc = elr() - 4;
        let (mut stopped, mut given_up, mut counted) = (false, false, false);
        with_interrupt_pending(|| {
            c.call(Call::MemCreate.number(), &args);
            stopped = thread::long(c.thread).is_some();
            cleanup::take_longest();
            let got = c.again(Call::HandleClose.number());
            counted = cleanup::longest() > 0;
            given_up =
                got == with_marks(&args) && elr() == at_svc && thread::long(c.thread).is_none();
            Ok(())
        })?;
        let got = c.again(Call::HandleClose.number());
        let queued = cleanup::top();
        cleanup::drain();
        let mut want = with_marks(&args);
        want[0] = Error::BadHandle.code();
        check(stopped, "mem_create did not stop after a portion")?;
        check(
            given_up,
            "the entry that gave the call up did not start over at its svc as it was",
        )?;
        check(
            counted,
            "giving the call up did not count toward the longest portion",
        )?;
        check(
            got == want && thread::long(c.thread).is_none(),
            "another call did not run as itself or kept the long call",
        )?;
        check(
            queued == Some(10),
            "the object did not go at the thread's level",
        )?;
        check(
            process::quota(c.process).used() == used && phys::free_frames() == free,
            "the object of the call given up kept its frames or its budget",
        )
    })?;
    check(
        memory::in_use() == objects,
        "the object of the call given up stayed",
    )
}

/// process_create is a long call of two portions (spec 7.7): with the
/// kernel's timer pending, the first entry makes the child and stops, the
/// registers as they were and ELR on the `svc`, with the child held by the
/// thread's long call and no handle to it yet; the second entry puts the
/// handle in the table and ends the call. The poll between them splits the
/// stretches, so that each takes OBJ once.
pub fn process_create_polls_between_its_portions(_: &Boot) -> Result<(), &'static str> {
    let processes = process::in_use();
    with_caller(|c| {
        let base = process::in_use();
        let first = c.insert(Object::Resource, Rights::NONE)?;
        c.close(first)?;
        let n = Call::ProcessCreate.number();
        // A share of 4 thread numbers and 8 timers: the first portion
        // takes them off the caller, and they come back with the child.
        let args = [CHILD_QUOTA, 16, 20, 0, 0, 0, 4, 8, 0];
        let shares = process::shares(c.process);
        // SAFETY: the thread is the test's and never runs.
        let elr = || unsafe { c.thread.as_ref() }.regs.elr;
        let at_svc = elr() - 4;
        let (mut held, mut one_more, mut intact, mut got) = (false, false, false, [0; 10]);
        let takes = obj::takes();
        let mut taken = 0;
        with_interrupt_pending(|| {
            let after = c.call(n, &args);
            taken = obj::takes().wrapping_sub(takes);
            held = matches!(thread::long(c.thread), Some(Long::Spawn(_)));
            one_more = process::in_use() == base + 1;
            intact = after == with_marks(&args) && elr() == at_svc;
            let before = obj::takes();
            got = c.again(n);
            taken += 2 * obj::takes().wrapping_sub(before);
            Ok(())
        })?;
        check(held, "process_create did not stop between its portions")?;
        check(one_more, "the first portion did not make the child")?;
        check(
            intact,
            "a process_create that starts over changed its registers or left its svc",
        )?;
        check(
            taken == 3,
            "a portion of process_create did not take OBJ once",
        )?;
        let mut want = with_marks(&args);
        want[0] = 0;
        want[1] = got[1];
        check(
            thread::long(c.thread).is_none() && got == want && got[1] != 0,
            "the second entry did not end the call with the child's handle",
        )?;
        let child = child_of(c, Handle(got[1]))?;
        // SAFETY: the handle holds the child.
        let ceiling = unsafe { child.as_ref() }.ceiling();
        check(
            ceiling == 20 && process::parent(child) == Some(c.process),
            "the handle does not name the child the call made",
        )?;
        let held = process::shares(c.process);
        check(
            (held.threads.used, held.timers.used)
                == (shares.threads.used + 4, shares.timers.used + 8)
                && process::shares(child).own,
            "the child did not take its share off the caller",
        )?;
        c.close(Handle(got[1]))?;
        cleanup::drain();
        check(
            process::shares(c.process) == shares,
            "the shares of the child did not come back to the caller",
        )?;
        Ok(())
    })?;
    check(
        process::in_use() == processes,
        "the child of the test stayed in its pool",
    )
}

/// A thread whose next entry makes another call than process_create gives
/// the child up (spec 7.7): the child, which only the thread's long call
/// held, hears of nothing, goes at the thread's level, and the quota it
/// took comes back to the caller. The exit channel of the call holds no
/// slot of the child afterwards.
pub fn another_call_gives_the_child_of_process_create_up(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let base = process::in_use();
        let first = c.insert(Object::Resource, Rights::NONE)?;
        c.close(first)?;
        let n = Call::ProcessCreate.number();
        let exit = c.created(Call::CreateChannel.number(), &[10, 0])?;
        let channel = channel_of(c, exit)?;
        let (used, slots) = (
            process::quota(c.process).used(),
            channel::info(channel).sources,
        );
        let args = [CHILD_QUOTA, 16, 20, exit.0, 5, 0, 4, 8, 0];
        let shares = process::shares(c.process);
        let (mut held, mut given_up) = (false, false);
        with_interrupt_pending(|| {
            c.call(n, &args);
            held = matches!(thread::long(c.thread), Some(Long::Spawn(_)));
            c.again(Call::HandleClose.number());
            given_up = thread::long(c.thread).is_none();
            Ok(())
        })?;
        let got = c.again(Call::HandleClose.number());
        let queued = cleanup::top();
        cleanup::drain();
        let mut want = with_marks(&args);
        want[0] = Error::BadHandle.code();
        check(held, "process_create did not stop between its portions")?;
        check(given_up, "another call did not give the long call up")?;
        check(
            got == want,
            "the call that gave the child up did not run as itself",
        )?;
        check(
            queued == Some(10),
            "the child did not go at the thread's level",
        )?;
        check(
            process::in_use() == base
                && process::quota(c.process).used() == used + PAGE_SIZE
                && channel::info(channel).sources == slots,
            "the child kept its place, its quota or its slot of the exit channel",
        )?;
        check(
            channel::info(channel).queued == 0,
            "the exit channel heard of a child that was given up",
        )?;
        check(
            process::shares(c.process) == shares,
            "the shares of a child that was given up did not come back",
        )?;
        c.close(exit)
    })
}

/// A process_create whose caller's process ends between its portions (spec
/// 7.7): the child, which the thread's long call held, ends with its
/// parent and goes with the thread's buffer, and its place comes back.
pub fn killed_caller_lets_the_child_of_process_create_go(_: &Boot) -> Result<(), &'static str> {
    let processes = process::in_use();
    let c = Caller::new()?;
    let first = c.insert(Object::Resource, Rights::NONE)?;
    c.close(first)?;
    let mut stopped = false;
    let pending = with_interrupt_pending(|| {
        c.call(
            Call::ProcessCreate.number(),
            &[CHILD_QUOTA, 16, 20, 0, 0, 0, 4, 8, 0],
        );
        stopped = matches!(thread::long(c.thread), Some(Long::Spawn(_)));
        Ok(())
    });
    // SAFETY: the test holds a reference to the process.
    let ended = unsafe { process::end(c.process, ProcessState::Killed, CAUSE) };
    cleanup::drain();
    c.release();
    pending?;
    check(
        stopped && ended,
        "process_create did not stop between its portions",
    )?;
    check(
        process::in_use() == processes,
        "the child did not go with the teardown of its maker",
    )
}

/// Posts `flags` of each thread to the queue of this CPU, as sections of
/// other CPUs do, and sends them.
fn post_commands(posts: &[(NonNull<Thread>, u8)]) {
    {
        let _section = obj::lock();
        for &(t, flags) in posts {
            cmd::post(t, flags);
        }
    }
    cmd::flush();
}

/// Asks the end of `t` as `sched::exit` does for a thread of another CPU: the
/// thread is marked as ended first, and the end takes over the kernel's
/// reference.
fn ask_end(t: NonNull<Thread>) {
    let _section = obj::lock();
    cmd::ask_exit(t, thread::mark_ended(t), CAUSE);
}

/// Takes the SGI that the commands a test posted left pending: its drain has
/// run already.
pub(super) fn take_command_sgi() -> Result<(), &'static str> {
    while let Some(ack) = gic::acknowledge() {
        let id = ack.intid();
        gic::end(ack);
        check(id == kcore::gic::SGI_CMD, "another interrupt was pending")?;
    }
    Ok(())
}

/// Drains the queue of this CPU: the sections it took.
fn drain_queue() -> u32 {
    let me = crate::arch::cpu::this().index();
    let mut sections = 0;
    while cmd::queued_to(me) > 0 && sections < 64 {
        cmd::drain();
        sections += 1;
    }
    sections
}

/// Commands for a process below the services' levels (spec 8, stafeto#936):
/// the drain of the SGI leaves them to the turn of the way out, which serves
/// them while nothing at those levels runs or is ready, and one section in a
/// window while something does, with the end of the window among the timer's
/// deadlines and the CPU marked for their senders.
pub fn ordinary_commands_wait_for_the_services_levels(_: &Boot) -> Result<(), &'static str> {
    const N: usize = 2 * cmd::DRAIN_BATCH;
    let me = crate::arch::cpu::this().index();
    let low = process::create_root(QUOTA, 32, 20).map_err(|_| "no process")?;
    let high = process::create_root(QUOTA, 4, CEILING).map_err(|_| "no process")?;
    let mut waiters = [None; N];
    for slot in &mut waiters {
        let t = running_at(low, 10)?;
        *slot = Some(t);
        // SAFETY: the scheduler's threads are alive; the running thread waits.
        sched::locked(|k| unsafe { k.s.block(timer::now()) });
    }
    let mut posts = [(NonNull::dangling(), cmd::LEVEL); N];
    for (post, t) in posts.iter_mut().zip(waiters) {
        post.0 = t.expect("a thread");
    }
    let urgent = running_at(high, 40)?;
    senders_heed_the_mark(posts[0].0, urgent)?;
    post_commands(&posts);
    let queued = || cmd::queued_to(me);
    let window = timer::clock().ns_to_ticks(kcore::cmdgate::WINDOW_NS);
    cmd::drain();
    check(
        queued() == N as u64,
        "the drain of the SGI served an ordinary command",
    )?;
    check(cmd::is_parked(), "the drain did not mark the CPU")?;
    let began = timer::now();
    check(
        !cmd::ordinary_turn() && !cmd::ordinary_turn() && queued() == N as u64,
        "an ordinary command went while a thread at the services' levels ran",
    )?;
    check(
        cmd::is_parked(),
        "the CPU deferred commands and was not marked",
    )?;
    check(
        crate::timer::window_end().is_some_and(|d| d > began && d <= timer::now() + window),
        "the deferred commands have no deadline",
    )?;
    while timer::now() < began + window + window / 8 {
        core::hint::spin_loop();
    }
    // A timer whose last reference went on another CPU waits beside a queue that fills a section, and
    // another CPU waits for this one to pass a quiescent point.
    let channel = owned_channel(low)?;
    let timer = timers::create(low, channel, 0, 10).map_err(|_| "no timer")?;
    timers::set(timer, timer::now() + 1_000_000_000, CAUSE).map_err(|_| "a timer was not armed")?;
    {
        let _section = obj::lock();
        // SAFETY: the reference is the test's; the CPU named is none of the machine's timers'.
        unsafe { crate::timer::release_on(timer, CAUSE, me + 1) };
    }
    check(crate::timer::reaps_waiting(), "the timer is in no chain")?;
    crate::qsbr::begin_wait_in(1u32 << me);
    let turned = cmd::ordinary_turn();
    let asked = crate::qsbr::wanted();
    crate::qsbr::mark();
    crate::qsbr::end_wait_in();
    check(turned, "a window that passed took no section")?;
    check(!asked, "a turn of the commands passed no quiescent point")?;
    check(
        !crate::timer::reaps_waiting(),
        "a dying timer waits behind the commands of threads",
    )?;
    let (_, drained, _) = crate::local::local().place.read(timer::now);
    check(
        drained < window / 2,
        "a turn that served commands left the time of the last drain",
    )?;
    check(cmd::is_parked(), "a due section took the mark down")?;
    check(
        !cmd::ordinary_turn() && queued() == (N - cmd::DRAIN_BATCH) as u64,
        "a window that passed did not take one section",
    )?;
    // SAFETY: the test holds the thread.
    unsafe { sched::exit(urgent, CAUSE) };
    check(
        cmd::ordinary_turn() && queued() == 0,
        "the commands waited with nothing at the services' levels",
    )?;
    check(
        !cmd::ordinary_turn() && !cmd::is_parked(),
        "the mark of a deferring CPU stayed",
    )?;
    check(
        crate::timer::window_end().is_none(),
        "a deadline stayed with nothing deferred",
    )?;
    for t in waiters.into_iter().flatten() {
        ask_end(t);
        post_commands(&[(t, cmd::EXIT)]);
    }
    let mut turns = 0;
    while queued() > 0 && turns < N {
        cmd::ordinary_turn();
        turns += 1;
    }
    // SAFETY: the test's references go; the kernel's went with the ends.
    unsafe {
        for t in waiters.into_iter().flatten() {
            thread::release(t, CAUSE);
        }
        thread::release(urgent, CAUSE);
        process::release(low, CAUSE);
        process::release(high, CAUSE);
    }
    cleanup::drain();
    take_command_sgi()
}

/// The sender's side of the mark, with the queues of a CPU the machine has
/// not: an ordinary command rings no marked CPU, an urgent one rings it, and
/// an ordinary one rings a CPU with no mark.
fn senders_heed_the_mark(
    low: NonNull<Thread>,
    urgent: NonNull<Thread>,
) -> Result<(), &'static str> {
    const OTHER: usize = crate::arch::cpu::MAX_CPUS - 1;
    if crate::smp::cpus() > OTHER {
        return Ok(());
    }
    let me = crate::arch::cpu::this().index();
    let rung = || crate::idle::RUNG[OTHER].load(core::sync::atomic::Ordering::Relaxed);
    let rings = |t| {
        let before = rung();
        post_commands(&[(t, cmd::LEVEL)]);
        cmd::take_queued(OTHER);
        rung().wrapping_sub(before)
    };
    thread::pretend_cpu(low, OTHER);
    thread::pretend_cpu(urgent, OTHER);
    cmd::pretend_parked(OTHER, true);
    let spared = rings(low);
    let pressed = rings(urgent);
    cmd::pretend_parked(OTHER, false);
    let plain = rings(low);
    thread::pretend_cpu(low, me);
    thread::pretend_cpu(urgent, me);
    check(spared == 0, "an ordinary command rang a marked CPU")?;
    check(pressed == 1, "an urgent command did not ring a marked CPU")?;
    check(
        plain == 1,
        "an ordinary command did not ring a CPU with no mark",
    )
}

/// A reply puts a round-robin caller of this CPU at the head of its level,
/// ahead of a thread that was ready there; one of another CPU goes to the
/// tail by its command. The caller stands as a thread of CPU 1 while its
/// wake is posted, and its command is served by the queue of this CPU. A
/// round in which the host stood still for most of a quantum says nothing
/// and is run again.
pub fn a_reply_puts_the_caller_at_the_head_of_its_level(_: &Boot) -> Result<(), &'static str> {
    const LEVEL: u8 = 30;
    let round = |command: bool| {
        let c = Caller::new()?;
        let mut threads = [None; 3];
        let result = (|| {
            for slot in &mut threads {
                let t = thread::create(c.process, USER_VA, USER_VA, 0, LEVEL, Policy::RoundRobin)
                    .map_err(|_| "no thread")?;
                *slot = Some(t);
                sched::start(t).map_err(|_| "a thread did not start")?;
            }
            let [Some(caller), Some(first), Some(last)] = threads else {
                return Err("three threads");
            };
            let began = timer::now();
            pick(caller)?;
            // SAFETY: the scheduler's threads are alive; the caller runs.
            sched::locked(|k| unsafe { k.s.block(timer::now()) });
            pick(first)?;
            if command {
                let _section = obj::lock();
                thread::pretend_cpu(caller, 1);
                // SAFETY: the caller waits, in no queue.
                sched::locked(|k| unsafe { sched::wake_replied(k, caller) });
                thread::pretend_cpu(caller, 0);
            } else {
                // SAFETY: as above.
                sched::locked(|k| unsafe { sched::wake_replied(k, caller) });
            }
            if command {
                cmd::flush();
                drain_queue();
                take_command_sgi()?;
            }
            if timer::now() - began > timer::clock().ns_to_ticks(abi::RR_QUANTUM_NS / 2) {
                return Ok(false);
            }
            check(
                sched::locked(|k| k.s.ready().first(LEVEL))
                    == Some(if command { last } else { caller }),
                if command {
                    "a reply of another CPU did not put the caller at the tail"
                } else {
                    "a reply did not put the caller at the head"
                },
            )?;
            Ok(true)
        })();
        for t in threads.into_iter().flatten() {
            end_sender(t);
        }
        c.release();
        result
    };
    for command in [false, true] {
        let mut told = false;
        for _ in 0..5 {
            told = round(command)?;
            if told {
                break;
            }
        }
        check(told, "the host stood still in every round")?;
    }
    Ok(())
}

/// The service of the commands other CPUs posted, a full batch (spec 8.1,
/// 10): cmd::DRAIN_BATCH threads that wait, each with its wake, a new level
/// and its end asked, are served in one section by `drain`: an ended thread
/// weighs one unit. The section is a stretch of its own for the hold and the
/// takes of OBJ (`obj hold kind ticks: 55`, `obj takes of kind: 55`); every
/// thread is ended, and the kernel's references to them went with the end.
pub fn drain_serves_a_full_batch_in_one_section(_: &Boot) -> Result<(), &'static str> {
    let c = Caller::new()?;
    let mut threads = [None; cmd::DRAIN_BATCH];
    let mut made = Ok(());
    for slot in &mut threads {
        match thread::create(c.process, USER_VA, USER_VA, 0, 10, Policy::Fifo) {
            Ok(t) => *slot = Some(t),
            Err(_) => made = Err("no thread"),
        }
    }
    let result = made.and_then(|()| {
        for t in threads.into_iter().flatten() {
            sched::start(t).map_err(|_| "a thread did not start")?;
            // SAFETY: the scheduler's threads are alive.
            let picked = sched::locked(|k| unsafe { k.s.pick(timer::now(), None) });
            check(
                matches!(picked, kcore::sched::Decision::Run(r) if r == t),
                "the thread did not run",
            )?;
            // SAFETY: as above; the running thread waits.
            sched::locked(|k| unsafe { k.s.block(timer::now()) });
            // The level word of `pack_level`: a new priority, FIFO.
            cmd::ask_level(t, 1 << 15 | 20);
            ask_end(t);
        }
        let flags = cmd::WAKE | cmd::LEVEL | cmd::EXIT;
        post_commands(&threads.map(|t| (t.expect("a thread"), flags)));
        let takes = obj::takes();
        #[cfg(feature = "measure")]
        obj::stretch_begins(timer::now());
        let began = timer::now();
        cmd::drain();
        let took = timer::now() - began;
        #[cfg(feature = "measure")]
        obj::stretch_ends(timer::now());
        kprintln!("drain batch ticks: eight={took}");
        check(
            obj::takes().wrapping_sub(takes) == 1,
            "a batch of commands did not take OBJ once",
        )?;
        for t in threads.into_iter().flatten() {
            // SAFETY: the thread is alive: the test holds its reference.
            let ended = unsafe { t.as_ref() }.sched.state();
            check(
                !matches!(
                    ended,
                    kcore::sched::State::Ready | kcore::sched::State::Waiting
                ),
                "a thread of the batch did not end",
            )?;
        }
        Ok(())
    });
    for t in threads.into_iter().flatten() {
        // SAFETY: the test's reference goes; the kernel's went with the end.
        unsafe { thread::release(t, CAUSE) };
    }
    c.release();
    take_command_sgi()?;
    result
}

/// The CPU of a thread gives it a level after another CPU asked for one and
/// before the command is served: the local level stays when it is, and the
/// boost asked beside the level still acts.
pub fn a_local_level_cancels_an_older_ask(_: &Boot) -> Result<(), &'static str> {
    let c = Caller::new()?;
    let t = thread::create(c.process, USER_VA, USER_VA, 0, 10, Policy::Fifo);
    let result = t.map_err(|_| "no thread").and_then(|t| {
        sched::start(t).map_err(|_| "a thread did not start")?;
        // The level word of `pack_level`: a new priority, FIFO.
        cmd::ask_level(t, 1 << 15 | 30);
        cmd::ask_boost(t, 40, 63);
        // A request the thread took: its boost has someone to act for.
        // SAFETY: the test holds the thread.
        unsafe { (*t.as_ptr()).boost_token = 1 };
        post_commands(&[(t, cmd::LEVEL | cmd::BOOST)]);
        sched::set_priority(t, 20, Policy::Fifo, false).map_err(|_| "no set")?;
        cmd::drain();
        // SAFETY: as above.
        let (base, level) = unsafe { (t.as_ref().sched.base(), t.as_ref().priority()) };
        // SAFETY: as above.
        unsafe { (*t.as_ptr()).boost_token = 0 };
        ask_end(t);
        post_commands(&[(t, cmd::EXIT)]);
        cmd::drain();
        check(
            base == 20,
            "a level asked before the thread's own landed after it",
        )?;
        check(level == 40, "the boost asked beside the level was lost")
    });
    if let Ok(t) = t {
        // SAFETY: the test's reference goes; the kernel's went with the end.
        unsafe { thread::release(t, CAUSE) };
    }
    c.release();
    take_command_sgi()?;
    result
}

/// Queues `t2` behind the server, which answers as a thread of another CPU:
/// whether a command went out, and the level the server comes to.
fn queue_from_another_cpu(
    h: &Holder,
    t2: NonNull<Thread>,
    want: u8,
) -> Result<(bool, u8), &'static str> {
    thread::pretend_cpu(h.r, crate::smp::cpus() - 1);
    let queued = h.queue(t2);
    let posted = cmd::pending(h.r);
    cmd::flush_posted();
    let until = timer::now() + 2 * timer::frequency();
    while posted && (cmd::pending(h.r) || level_of(h.r) != want) && timer::now() < until {
        core::hint::spin_loop();
    }
    thread::pretend_cpu(h.r, 0);
    queued.map(|()| (posted, level_of(h.r)))
}

/// The test's reference to a thread it ended goes, and with it the harness's
/// end of the thread.
fn release_ended(slot: &mut Option<NonNull<Thread>>) {
    if let Some(t) = slot.take() {
        // SAFETY: the test's reference goes; the kernel's went with the end.
        unsafe { thread::release(t, CAUSE) };
    }
}

/// The event of the server's budget fires as the kernel fires it, so that its
/// entry leaves the heap first, with the replenishment not yet due.
fn fire_before_due(h: &Holder) -> Result<(), &'static str> {
    let b = h.server_budget.ok_or("no budget")?;
    let at = crate::budget::entry_deadline(b).ok_or("the budget has no event")?;
    sched::REPLENISH_AT.store(at - 1, core::sync::atomic::Ordering::Relaxed);
    timers::fire_at(level_of_entry(b), at);
    sched::REPLENISH_AT.store(0, core::sync::atomic::Ordering::Relaxed);
    Ok(())
}

/// The server, which waits, runs, spends its budget and waits again.
fn run_out_and_wait(h: &Holder) -> Result<(), &'static str> {
    // SAFETY: the scheduler's threads are alive.
    sched::locked(|k| unsafe {
        if h.r.as_ref().sched.state() == State::Waiting {
            k.s.wake(h.r, timer::now());
        }
    });
    pick(h.r)?;
    h.run_out()?;
    pick(h.r)?;
    // SAFETY: the scheduler's threads are alive; `r` runs.
    sched::locked(|k| unsafe { k.s.block(timer::now()) });
    Ok(())
}

/// A boost of a thread of another CPU is asked once for each rise: a later
/// request at the level already asked posts no command, a higher one does,
/// and once a replenishment or a reply takes the level away, the same level
/// is asked again (cmd::BOOST).
pub fn a_boost_of_another_cpu_is_asked_once_for_each_rise(_: &Boot) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(super::NEEDS_TWO_CPUS);
    }
    with_holder(true, |h, others| {
        run_out_and_wait(h)?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        check(
            queue_from_another_cpu(h, t2, 40)? == (true, 40),
            "a request at 40 did not ask the other CPU for a boost",
        )?;
        // The sender goes and the level stays with the server, so the next
        // request at it, now the head of the queue, has nothing to raise.
        // SAFETY: the test holds the thread.
        unsafe { sched::exit(t2, CAUSE) };
        release_ended(&mut others[0]);
        let t3 = *others[1].insert(running_at(h.client, 40)?);
        check(
            queue_from_another_cpu(h, t3, 40)? == (false, 40),
            "a boost was asked again for a level already asked",
        )?;
        let t4 = *others[2].insert(running_at(h.client, 41)?);
        check(
            queue_from_another_cpu(h, t4, 41)? == (true, 41),
            "a higher request asked for no boost",
        )?;
        // Every client goes, and the event of the budget takes the level.
        for t in [t3, t4, h.t] {
            // SAFETY: the test holds the thread.
            unsafe { sched::exit(t, CAUSE) };
        }
        fire_before_due(h)?;
        check(
            level_of(h.r) < 40,
            "a replenishment left the level of clients that are gone",
        )?;
        for slot in others.iter_mut() {
            release_ended(slot);
        }
        run_out_and_wait(h)?;
        let t5 = *others[0].insert(running_at(h.client, 40)?);
        check(
            queue_from_another_cpu(h, t5, 40)? == (true, 40),
            "a boost was not asked again after a replenishment took it",
        )
    })?;
    with_holder(true, |h, others| {
        run_out_and_wait(h)?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        check(
            queue_from_another_cpu(h, t2, 40)? == (true, 40),
            "a request at 40 did not ask the other CPU for a boost",
        )?;
        // SAFETY: the test holds the thread.
        unsafe { sched::exit(t2, CAUSE) };
        release_ended(&mut others[0]);
        // SAFETY: the scheduler's threads are alive; `r` waits.
        sched::locked(|k| unsafe { k.s.wake(h.r, timer::now()) });
        pick(h.r)?;
        h.reply()?;
        channel::receive(h.r, h.channel, true).map_err(|_| "the server did not wait")?;
        pick(h.t)?;
        let sent = channel::send(
            h.t,
            Via::Channel(h.channel),
            Desc::from_send(0).expect("a send"),
            &[],
        );
        check(sent == Ok(Some(h.r)), "the server did not take the request")?;
        run_out_and_wait(h)?;
        let t3 = *others[1].insert(running_at(h.client, 40)?);
        check(
            queue_from_another_cpu(h, t3, 40)? == (true, 40),
            "a boost was not asked again after a reply took it",
        )
    })?;
    // The rings of the commands stay at the other CPU.
    take_command_sgi()
}

/// Pages of the objects of the tests of long changes of a mapping: four
/// portions of process::PORTION.
const LONG_PAGES: u64 = 128;

/// A process with no thread for `c` to map into, the target of a change,
/// and `c`'s handle to it with abi::OWNER_RIGHTS; the test keeps its own
/// reference.
fn target_of(c: &Caller) -> Result<(NonNull<Process>, Handle), &'static str> {
    let t = process::create_root(QUOTA, LIMIT, CEILING).map_err(|_| "no process")?;
    match c.insert(Object::Process(t), OWNER_RIGHTS) {
        Ok(h) => Ok((t, h)),
        Err(e) => {
            // SAFETY: the process is the test's, and nothing uses it afterwards.
            unsafe { process::release(t, CAUSE) };
            Err(e)
        }
    }
}

/// Lets the test's reference to a target go; its teardown runs.
fn release_target(t: NonNull<Process>) {
    // SAFETY: the reference is the test's, and nothing uses it afterwards.
    unsafe { process::release(t, CAUSE) };
    cleanup::drain();
}

/// mem_map by `c` of `pages` pages of object `m` from page 0 at `va` of
/// the process behind `target`, with `access`: 0 in x0 alone, however
/// many entries it takes.
fn map_whole(
    c: &Caller,
    target: Handle,
    m: Handle,
    pages: u64,
    va: usize,
    access: Access,
) -> Result<(), &'static str> {
    let n = Call::MemMap.number();
    let args = [target.0, m.0, 0, pages * PAGE_SIZE, va as u64, access.raw()];
    let mut got = c.call(n, &args);
    while thread::long(c.thread).is_some() {
        got = c.again(n);
    }
    let mut want = with_marks(&args);
    want[0] = 0;
    if got == want {
        return Ok(());
    }
    kprintln!("mem_map with {args:x?}: x0-x9 are {got:x?}");
    Err("mem_map failed")
}

/// mem_unmap by `c` of the mapping of `pages` pages at `va` of the process
/// behind `target`: 0 in x0 alone, however many entries it takes.
fn unmap_whole(c: &Caller, target: Handle, pages: u64, va: usize) -> Result<(), &'static str> {
    let n = Call::MemUnmap.number();
    let args = [target.0, va as u64, pages * PAGE_SIZE];
    let mut got = c.call(n, &args);
    while thread::long(c.thread).is_some() {
        got = c.again(n);
    }
    let mut want = with_marks(&args);
    want[0] = 0;
    check(got == want, "mem_unmap failed")
}

/// Whether page `va` of `p` translates.
fn mapped(p: NonNull<Process>, va: usize) -> bool {
    process::translate(p, va).is_some()
}

/// A mapping's tables are the target's to pay for, whoever maps (spec
/// 7.5): a caller maps 4 pages of its object into a new process, and every
/// frame the call took, the tables and the page of the pool that holds the
/// table of mappings, is charged to that process; the caller's quota does
/// not move.
pub fn mapping_tables_are_paid_by_the_target(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let (h, _) = make_memory(c, 4)?;
        let (t, th) = target_of(c)?;
        let (own, used, free) = (
            process::quota(c.process).used(),
            process::quota(t).used(),
            phys::free_frames(),
        );
        let result = map_whole(c, th, h, 4, USER_VA, Access::ReadWrite);
        let taken = free - phys::free_frames();
        let charged = process::quota(t).used() - used;
        let paid = process::quota(c.process).used() - own;
        c.close(th)?;
        c.close(h)?;
        release_target(t);
        result?;
        check(
            taken >= 4 && charged == taken * PAGE_SIZE,
            "the tables and the table of mappings were not charged to the target",
        )?;
        check(paid == 0, "the caller paid for the target's mapping")
    })
}

/// A mapping whose tables do not fit in the target's quota maps nothing
/// (spec 7.5, 11): with a page less than the most tables a page may take,
/// 3, left in the quota of the target, mem_map of a page in a region of
/// 512 GiB with no table yet fails with NO_MEMORY in x0 alone, the page
/// does not translate, the quota is what it was, and no entry stays; with
/// the three pages left it maps and takes all three. Then MAX_MAPPINGS - 1 more
/// mappings of the page in that region, whose tables are there, fill the
/// table of mappings, and with two pages left the next mapping fails with
/// LIMIT_REACHED in x0 alone: the place in the table comes before the
/// charge for tables (spec 11). A mapping made and unmapped first leaves
/// the table of mappings.
pub fn map_that_does_not_fit_maps_nothing(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let (h, m) = make_memory(c, 1)?;
        let (t, th) = target_of(c)?;
        let far = USER_VA + 512 * GIB as usize;
        let result = map_whole(c, th, h, 1, USER_VA, Access::Read)
            .and_then(|()| unmap_whole(c, th, 1, USER_VA))
            .and_then(|()| no_room_cases(c, t, th, h, m, far));
        c.close(th)?;
        c.close(h)?;
        release_target(t);
        result
    })
}

fn no_room_cases(
    c: &Caller,
    t: NonNull<Process>,
    th: Handle,
    h: Handle,
    m: NonNull<Memory>,
    far: usize,
) -> Result<(), &'static str> {
    let n = Call::MemMap.number();
    let args = [th.0, h.0, 0, PAGE_SIZE, far as u64, Access::Read.raw()];
    let used = process::quota(t).used();
    with_left(t, 2 * PAGE_SIZE, || c.fails(n, &args, Error::NoMemory))?;
    check(
        !mapped(t, far)
            && process::quota(t).used() == used
            && process::mappings(t) == 0
            && memory::info(m).mappings == 0,
        "a mapping that did not fit left a page, a charge or an entry",
    )?;
    with_left(t, 3 * PAGE_SIZE, || c.succeeds(n, &args, &[]))?;
    check(mapped(t, far), "a mapping whose tables fit did not map")?;
    let at = |i: usize| far + i * PAGE;
    let full = (1..abi::MAX_MAPPINGS as usize)
        .try_for_each(|i| map_whole(c, th, h, 1, at(i), Access::Read));
    let beyond = [
        th.0,
        h.0,
        0,
        PAGE_SIZE,
        at(abi::MAX_MAPPINGS as usize) as u64,
        Access::Read.raw(),
    ];
    let limit = full.and_then(|()| {
        with_left(t, 2 * PAGE_SIZE, || {
            c.fails(n, &beyond, Error::LimitReached)
        })
    });
    for i in 0..abi::MAX_MAPPINGS as usize {
        if process::mapping(t, at(i), 1).is_some() {
            unmap_whole(c, th, 1, at(i))?;
        }
    }
    limit
}

/// A mapping gives back what it paid for tables and did not take (spec
/// 7.5): the first page in a new region takes three tables and the table
/// of mappings, and the target is charged for exactly what the call took;
/// the next page of the region, whose bound is three tables too, takes
/// none and leaves the quota of the target as it was.
pub fn prepaid_tables_come_back(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let (h, _) = make_memory(c, 2)?;
        let (t, th) = target_of(c)?;
        let (used, free) = (process::quota(t).used(), phys::free_frames());
        let first = map_whole(c, th, h, 1, USER_VA, Access::Read);
        let (taken, charged) = (free - phys::free_frames(), process::quota(t).used() - used);
        let (used, free) = (process::quota(t).used(), phys::free_frames());
        let second = first.and_then(|()| map_whole(c, th, h, 1, USER_VA + PAGE, Access::Read));
        let again = (free - phys::free_frames(), process::quota(t).used() - used);
        c.close(th)?;
        c.close(h)?;
        release_target(t);
        second?;
        check(
            taken >= 4 && charged == taken * PAGE_SIZE,
            "the target was not charged for exactly what its first mapping took",
        )?;
        check(
            again == (0, 0),
            "a mapping that took no table kept a charge for tables",
        )
    })
}

/// A mem_map whose caller's process ends between two portions keeps the
/// pages it mapped (spec 7.7): with an interrupt pending all along, the
/// first entry checks and polls, and the second maps a portion of an object
/// of LONG_PAGES pages into a target whose tables exist, each counting
/// toward the longest portion
/// (KERNEL_STATS x5); once the caller's process went, the target has a
/// mapping of those pages alone, idle, which holds the object, the rest
/// does not translate, and what the call paid for tables came back.
pub fn abandoned_map_keeps_its_prefix(_: &Boot) -> Result<(), &'static str> {
    let objects = memory::in_use();
    let c = Caller::new()?;
    let result = abandoned_map(&c);
    c.release();
    result?;
    check(
        memory::in_use() == objects,
        "the object stayed after its mapping went",
    )
}

fn abandoned_map(c: &Caller) -> Result<(), &'static str> {
    let (h, m) = make_memory(c, LONG_PAGES)?;
    let (t, th) = target_of(c)?;
    let done = u64::from(process::PORTION);
    let n = Call::MemMap.number();
    let args = [
        th.0,
        h.0,
        0,
        LONG_PAGES * PAGE_SIZE,
        USER_VA as u64,
        Access::ReadWrite.raw(),
    ];
    let result = map_whole(c, th, h, 1, USER_VA, Access::Read)
        .and_then(|()| unmap_whole(c, th, 1, USER_VA))
        .and_then(|()| {
            let used = process::quota(t).used();
            let mut counted = 0;
            with_interrupt_pending(|| {
                cleanup::take_longest();
                c.call(n, &args);
                c.again(n);
                counted = cleanup::longest();
                Ok(())
            })?;
            // SAFETY: the test holds a reference to the process.
            unsafe { process::end(c.process, ProcessState::Killed, CAUSE) };
            cleanup::drain();
            check(
                counted > 0,
                "the portions of mem_map did not count toward the longest portion",
            )?;
            let kept = process::mapping(t, USER_VA, done);
            check(
                kept.is_some_and(|k| !k.is_busy() && k.object == m && k.offset == 0),
                "the mapping did not keep its mapped pages alone, idle",
            )?;
            check(
                mapped(t, USER_VA + (done as usize - 1) * PAGE)
                    && !mapped(t, USER_VA + done as usize * PAGE)
                    && memory::info(m).mappings == 1,
                "the pages of the mapping do not translate as it says",
            )?;
            check(
                process::quota(t).used() == used,
                "what the call paid for tables did not come back",
            )
        });
    release_target(t);
    result
}

/// A mem_unmap whose caller's process ends between two portions keeps the
/// pages it did not unmap (spec 7.7): with an interrupt pending all along,
/// three entries (the checks, then a portion each) unmap two portions of a
/// mapping of LONG_PAGES pages; once
/// the caller's process went, the mapping starts past them with the rest
/// of the pages and their offset in the object, idle, and only those
/// translate.
pub fn abandoned_unmap_keeps_the_rest(_: &Boot) -> Result<(), &'static str> {
    let c = Caller::new()?;
    let result = abandoned_unmap(&c);
    c.release();
    result
}

fn abandoned_unmap(c: &Caller) -> Result<(), &'static str> {
    let (h, m) = make_memory(c, LONG_PAGES)?;
    let (t, th) = target_of(c)?;
    let done = 2 * u64::from(process::PORTION);
    let rest = USER_VA + done as usize * PAGE;
    let n = Call::MemUnmap.number();
    let args = [th.0, USER_VA as u64, LONG_PAGES * PAGE_SIZE];
    let result = map_whole(c, th, h, LONG_PAGES, USER_VA, Access::ReadWrite).and_then(|()| {
        // The first entry has the checks and polls; each of the next two
        // takes a portion.
        with_interrupt_pending(|| {
            c.call(n, &args);
            c.again(n);
            c.again(n);
            Ok(())
        })?;
        // SAFETY: the test holds a reference to the process.
        unsafe { process::end(c.process, ProcessState::Killed, CAUSE) };
        cleanup::drain();
        let kept = process::mapping(t, rest, LONG_PAGES - done);
        check(
            kept.is_some_and(|k| !k.is_busy() && k.object == m && u64::from(k.offset) == done),
            "the mapping did not keep the pages the call did not unmap, idle",
        )?;
        check(
            !mapped(t, USER_VA) && !mapped(t, rest - PAGE) && mapped(t, rest),
            "the pages of the mapping do not translate as it says",
        )
    });
    release_target(t);
    result
}

/// mem_unmap of a range inside a mapping (spec 7.4): 6 pages of an object,
/// each with its own pattern, are mapped RW into the caller's process,
/// whose space runs in TTBR0, and the 2 in the middle are read to bring
/// them into the TLB. mem_unmap takes them: neither EL0 nor the kernel
/// translates them, the tables hold nothing there, the 2 pages on either
/// side still read their patterns, from the right pages of the object,
/// and the mappings count 2 for the object. A second call over the hole
/// fails with INVALID_ARGS. Each edge unmaps on its own, and the object
/// goes with the last reference: a reference the cut did not take would
/// let it go with the first edge.
pub fn unmap_of_a_range_leaves_the_edges(_: &Boot) -> Result<(), &'static str> {
    let objects = memory::in_use();
    with_caller(|c| {
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        let (h, m) = make_memory(c, 6)?;
        for i in 0..6 {
            let pa = memory::frame(m, i);
            for j in 0..PAGE_SIZE / 8 {
                // SAFETY: the frame is the object's, which the test holds,
                // and the linear map reaches it.
                unsafe {
                    ((LINEAR_BASE + (pa + j * 8) as usize) as *mut u64).write(0xA0 + i as u64)
                };
            }
        }
        map_whole(c, own, h, 6, USER_VA, Access::ReadWrite)?;
        // SAFETY: the process is the test's, and nothing runs it.
        unsafe { (*c.process.as_ptr()).activate() };
        let at = |page: usize| USER_VA + page * PAGE;
        check(
            read_user(at(2)) == 0xA2 && read_user(at(3)) == 0xA3,
            "the pages to unmap miss their contents",
        )?;
        unmap_whole(c, own, 2, at(2))?;
        check(
            [2, 3].iter().all(|&i| {
                !translates(registers::at_s1e0r(at(i)))
                    && !translates(registers::at_s1e1r(at(i)))
                    && !mapped(c.process, at(i))
            }),
            "a page of the range still translates",
        )?;
        check(
            [(0, 0xA0), (1, 0xA1), (4, 0xA4), (5, 0xA5)]
                .iter()
                .all(|&(i, pattern)| read_user(at(i)) == pattern),
            "an edge does not show its pages of the object",
        )?;
        let (left, right) = (
            process::mapping(c.process, at(0), 2),
            process::mapping(c.process, at(4), 2),
        );
        check(
            left.is_some_and(|k| !k.is_busy() && k.object == m && k.offset == 0)
                && right.is_some_and(|k| !k.is_busy() && k.object == m && k.offset == 4),
            "the edges are not idle entries with the offsets of their pages",
        )?;
        check(
            memory::info(m).mappings == 2 && process::mappings(c.process) == 2,
            "the object does not count one mapping for each edge",
        )?;
        let n = Call::MemUnmap.number();
        let hole = c.call(n, &[own.0, at(2) as u64, 2 * PAGE_SIZE]);
        check(
            hole[0] == Error::InvalidArgs.code(),
            "a second unmap of the hole did not fail",
        )?;
        c.close(h)?;
        unmap_whole(c, own, 2, at(0))?;
        cleanup::drain();
        check(
            memory::in_use() == objects + 1 && memory::info(m).mappings == 1,
            "the object went with the first edge",
        )?;
        unmap_whole(c, own, 2, at(4))?;
        c.close(own)?;
        cleanup::drain();
        check(
            memory::in_use() == objects,
            "the object stayed after its last mapping",
        )
    })
}

/// mem_protect of a range inside a mapping, with access None (spec 7.4):
/// 6 pages RW, each with its pattern; the 2 in the middle go to None. They
/// stay in the tables, which the kernel reads and EL0 does not (neither
/// reads nor writes); the 2 pages on either side are RW still, with their
/// patterns and the right offsets in the object; the three entries are
/// idle and the object counts three mappings. The old range of all 6 pages
/// spans three entries and fails with INVALID_ARGS; the middle goes to RW
/// again and shows its patterns to EL0, and one page of it to R: its
/// writes fail.
pub fn protect_of_a_range_gives_none_to_the_middle(_: &Boot) -> Result<(), &'static str> {
    let objects = memory::in_use();
    with_caller(|c| {
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        let (h, m) = make_memory(c, 6)?;
        for i in 0..6 {
            let pa = memory::frame(m, i);
            for j in 0..PAGE_SIZE / 8 {
                // SAFETY: the frame is the object's, which the test holds,
                // and the linear map reaches it.
                unsafe {
                    ((LINEAR_BASE + (pa + j * 8) as usize) as *mut u64).write(0xB0 + i as u64)
                };
            }
        }
        map_whole(c, own, h, 6, USER_VA, Access::ReadWrite)?;
        c.close(h)?;
        // SAFETY: the process is the test's, and nothing runs it.
        unsafe { (*c.process.as_ptr()).activate() };
        let at = |page: usize| USER_VA + page * PAGE;
        check(
            read_user(at(2)) == 0xB2 && read_user(at(3)) == 0xB3,
            "the pages to protect miss their contents",
        )?;
        let n = Call::MemProtect.number();
        let protect = |va: usize, pages: u64, access: Access| {
            let got = c.call(n, &[own.0, va as u64, pages * PAGE_SIZE, access.raw()]);
            got[0]
        };
        check(
            protect(at(2), 2, Access::None) == 0,
            "None for the middle failed",
        )?;
        let el0 = |page: usize| {
            (
                translates(registers::at_s1e0r(at(page))),
                translates(registers::at_s1e0w(at(page))),
            )
        };
        check(
            [2, 3].iter().all(|&i| {
                el0(i) == (false, false)
                    && mapped(c.process, at(i))
                    && translates(registers::at_s1e1r(at(i)))
            }),
            "a page without access still reaches EL0, or left the tables",
        )?;
        check(
            [0, 1, 4, 5].iter().all(|&i| el0(i) == (true, true)),
            "an edge lost its access",
        )?;
        check(
            [(0, 0xB0), (1, 0xB1), (4, 0xB4), (5, 0xB5)]
                .iter()
                .all(|&(i, pattern)| read_user(at(i)) == pattern),
            "an edge does not show its pages of the object",
        )?;
        let idle = |va: usize, pages: u64, offset: u32| {
            process::mapping(c.process, va, pages)
                .is_some_and(|k| !k.is_busy() && k.object == m && k.offset == offset)
        };
        check(
            idle(at(0), 2, 0) && idle(at(2), 2, 2) && idle(at(4), 2, 4),
            "the cut did not leave three idle entries with their offsets",
        )?;
        check(
            memory::info(m).mappings == 3,
            "the object does not count a mapping for each entry",
        )?;
        check(
            protect(at(0), 6, Access::Read) == Error::InvalidArgs.code(),
            "a range over three mappings was taken",
        )?;
        check(
            protect(at(2), 2, Access::ReadWrite) == 0 && el0(2) == (true, true),
            "RW for the middle failed",
        )?;
        check(
            read_user(at(2)) == 0xB2 && read_user(at(3)) == 0xB3,
            "the middle lost its contents across None",
        )?;
        check(
            protect(at(3), 1, Access::Read) == 0
                && el0(3) == (true, false)
                && el0(2) == (true, true),
            "R for one page of the middle failed",
        )?;
        let entries = process::mappings(c.process);
        check(
            protect(at(0), 2, Access::None) == 0 && process::mappings(c.process) == entries,
            "None for a whole entry cut it",
        )?;
        c.close(own)?;
        Ok(())
    })?;
    cleanup::drain();
    check(memory::in_use() == objects, "the object stayed")
}

/// A cut mapping obeys the busy mark and the table's room (spec 7.4, 7.7):
/// an entry that begins a mem_unmap of the middle of a mapping of 8 pages
/// leaves 3 entries, the middle busy, and a second begin over the middle or
/// a part of it fails with BAD_STATE and changes nothing. Once the call
/// stops with nothing done the middle is idle again, and the edges never
/// stopped being whole. In a table with one free place the middle fails
/// with LIMIT_REACHED, with the table and the object's count as before,
/// while a range at an end of the mapping goes.
pub fn cut_mapping_is_busy_and_needs_room(_: &Boot) -> Result<(), &'static str> {
    let c = Caller::new()?;
    let result = cut_busy(&c);
    c.release();
    result
}

fn cut_busy(c: &Caller) -> Result<(), &'static str> {
    let (h, m) = make_memory(c, 8)?;
    let (t, th) = target_of(c)?;
    let at = |page: usize| USER_VA + page * PAGE;
    let result = map_whole(c, th, h, 8, USER_VA, Access::ReadWrite).and_then(|()| {
        let on = process::begin_unmap(t, at(2) as u64, 4).map_err(|_| "no cut")?;
        check(
            process::mappings(t) == 3 && memory::info(m).mappings == 3,
            "the cut did not make three entries, each with a reference",
        )?;
        let busy = process::mapping(t, at(2), 4).is_some_and(|k| k.is_busy());
        check(busy, "the middle is not busy")?;
        for (page, pages) in [(2, 4), (3, 2), (5, 1)] {
            check(
                process::begin_unmap(t, at(page) as u64, pages).err() == Some(Error::BadState),
                "a second unmap over the middle did not fail with BAD_STATE",
            )?;
        }
        check(
            process::mappings(t) == 3,
            "a refused unmap changed the table",
        )?;
        check(
            process::begin_protect(t, at(2) as u64, 4, Access::None).err() == Some(Error::BadState),
            "a protect over a busy middle did not fail with BAD_STATE",
        )?;
        // SAFETY: the call stops with nothing done; nothing uses it again.
        unsafe { process::abandon_change(on, CAUSE) };
        check(
            process::mapping(t, at(2), 4).is_some_and(|k| !k.is_busy() && k.offset == 2)
                && process::mapping(t, at(0), 2).is_some_and(|k| !k.is_busy())
                && process::mapping(t, at(6), 2).is_some_and(|k| k.offset == 6),
            "the stopped call did not leave idle entries",
        )?;
        check(
            memory::info(m).mappings == 3,
            "an unmap that did nothing changed the references",
        )?;
        // Fill the table but one place with one-page mappings.
        let one = memory::create_whole(t, 1).map_err(|_| "no memory object")?;
        let far = 1 << 32;
        let filled = (0..abi::MAX_MAPPINGS as usize - 4).try_for_each(|i| {
            process::map_whole(t, one, far + i * PAGE, Access::Read)
                .map_err(|_| "a page did not map")
        });
        // SAFETY: the reference `create_whole` handed out goes; the
        // mappings hold the object.
        unsafe { memory::release(one, CAUSE) };
        filled?;
        // The three entries and the filler: 127 of 128.
        check(
            process::mappings(t) == abi::MAX_MAPPINGS as usize - 1,
            "the table is not one short of full",
        )?;
        let before = memory::info(m).mappings;
        check(
            process::begin_unmap(t, at(3) as u64, 2).err() == Some(Error::LimitReached),
            "a cut without places for both edges did not fail with LIMIT_REACHED",
        )?;
        check(
            process::mappings(t) == abi::MAX_MAPPINGS as usize - 1
                && memory::info(m).mappings == before
                && process::mapping(t, at(2), 4).is_some_and(|k| !k.is_busy()),
            "a refused cut changed the table or the references",
        )?;
        check(
            process::begin_protect(t, at(3) as u64, 2, Access::None).err()
                == Some(Error::LimitReached)
                && process::mappings(t) == abi::MAX_MAPPINGS as usize - 1
                && memory::info(m).mappings == before,
            "a protect cut without places did not fail with LIMIT_REACHED alone",
        )?;
        let on =
            process::begin_unmap(t, at(2) as u64, 2).map_err(|_| "the cut at an end failed")?;
        check(
            process::mappings(t) == abi::MAX_MAPPINGS as usize,
            "the cut at an end did not add its edge",
        )?;
        // SAFETY: as above.
        unsafe { process::abandon_change(on, CAUSE) };
        Ok(())
    });
    c.close(th).and(c.close(h))?;
    release_target(t);
    result
}

/// A mem_unmap of a range whose caller's process ends between two portions
/// leaves the edges whole and the rest of the range (spec 7.7): with an
/// interrupt pending all along, three entries (the checks, then a portion
/// each) unmap two portions of the middle of a mapping of 6 portions, 4 of
/// them; once the caller's process
/// went, the mapping starts at the pages after them, with their offset in
/// the object, idle, the edges are idle entries as the cut made them, and
/// only the pages after the unmapped ones translate.
pub fn abandoned_range_unmap_keeps_the_edges(_: &Boot) -> Result<(), &'static str> {
    let c = Caller::new()?;
    let result = abandoned_range(&c);
    c.release();
    result
}

fn abandoned_range(c: &Caller) -> Result<(), &'static str> {
    let portion = u64::from(process::PORTION);
    let total = 6 * portion;
    let (h, m) = make_memory(c, total)?;
    let (t, th) = target_of(c)?;
    let at = |page: u64| USER_VA + page as usize * PAGE;
    // Pages portion to 5 * portion of the mapping, the middle.
    let n = Call::MemUnmap.number();
    let args = [th.0, at(portion) as u64, 4 * portion * PAGE_SIZE];
    let result = map_whole(c, th, h, total, USER_VA, Access::ReadWrite).and_then(|()| {
        with_interrupt_pending(|| {
            c.call(n, &args);
            c.again(n);
            c.again(n);
            Ok(())
        })?;
        // SAFETY: the test holds a reference to the process.
        unsafe { process::end(c.process, ProcessState::Killed, CAUSE) };
        cleanup::drain();
        let done = 3 * portion;
        check(
            process::mapping(t, at(0), portion).is_some_and(|k| !k.is_busy() && k.offset == 0)
                && process::mapping(t, at(5 * portion), portion)
                    .is_some_and(|k| !k.is_busy() && u64::from(k.offset) == 5 * portion),
            "the edges did not stay whole and idle",
        )?;
        let rest = process::mapping(t, at(3 * portion), 2 * portion);
        check(
            rest.is_some_and(|k| !k.is_busy() && k.object == m && u64::from(k.offset) == done),
            "the middle did not keep the pages the call did not unmap, idle",
        )?;
        check(
            mapped(t, at(0))
                && !mapped(t, at(portion))
                && !mapped(t, at(3 * portion - 1))
                && mapped(t, at(3 * portion))
                && mapped(t, at(6 * portion - 1)),
            "the pages of the range do not translate as the portions left them",
        )
    });
    release_target(t);
    result
}

/// What the release of a mapping's reference saw of the TLB batches
/// (testpoint::tables_stored, pages_invalidated, mapping_released): whether
/// the last event was the `dsb ish` that completed the TLBIs, and how many
/// releases came with it and without it, since the test armed the watch.
struct ReleaseWatch {
    on: bool,
    barrier_done: bool,
    after_barrier: u32,
    before_barrier: u32,
}

static RELEASES: Lock<ReleaseWatch> = Lock::new(ReleaseWatch {
    on: false,
    barrier_done: false,
    after_barrier: 0,
    before_barrier: 0,
});

pub fn tables_stored() {
    RELEASES.lock().barrier_done = false;
}

pub fn pages_invalidated() {
    RELEASES.lock().barrier_done = true;
}

pub fn mapping_released() {
    let mut w = RELEASES.lock();
    if w.on {
        if w.barrier_done {
            w.after_barrier += 1;
        } else {
            w.before_barrier += 1;
        }
        // The barrier belongs to the release it preceded: the next release
        // needs the barrier of its own TLBIs.
        w.barrier_done = false;
    }
}

/// The reference of the entry mem_unmap takes out goes only after the
/// `dsb ish` of the last portion (spec 7.7): a frame may go back to the
/// allocator once the object's last reference goes, and a TLB entry must
/// not outlive it. A mapping of 4 pages of an object the caller closed is
/// unmapped whole in one portion, and its middle 2 pages in another, with
/// the caller's process running on the tables: the release comes once for
/// each call, each time with the barrier of the final TLBIs the last event.
/// Moving the release before the stores or the barrier turns it up in
/// `before_barrier`.
pub fn mapping_reference_goes_after_the_barrier(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        let (h, _) = make_memory(c, 4)?;
        map_whole(c, own, h, 4, USER_VA, Access::ReadWrite)?;
        c.close(h)?;
        // SAFETY: the process is the test's, and nothing runs it.
        unsafe { (*c.process.as_ptr()).activate() };
        let pages_read = (0..4).all(|i| read_user(USER_VA + i * PAGE) == 0);
        check(pages_read, "the pages do not read")?;
        *RELEASES.lock() = ReleaseWatch {
            on: true,
            barrier_done: false,
            after_barrier: 0,
            before_barrier: 0,
        };
        let middle = unmap_whole(c, own, 2, USER_VA + PAGE);
        let rest = middle
            .and_then(|()| unmap_whole(c, own, 1, USER_VA))
            .and_then(|()| unmap_whole(c, own, 1, USER_VA + 3 * PAGE));
        let (after, before) = {
            let mut w = RELEASES.lock();
            w.on = false;
            (w.after_barrier, w.before_barrier)
        };
        c.close(own)?;
        rest?;
        check(
            (after, before) == (3, 0),
            "a mapping's reference went before the barrier of its last TLBIs",
        )
    })
}

/// A mem_map whose caller's process ends before its first portion takes its
/// entry out of the table again, and the entry's reference to the object
/// goes through the same observation point as that of a finished mem_unmap
/// (process::abandon_change, `gone`): with an interrupt pending the first
/// entry makes the entry and stops at the poll, the process ends, and the
/// target's table is empty again, the object holds no mapping, and exactly
/// one reference was released. No TLBI is pending then, so the release
/// counts on either side of the barrier; the count is what the test reads.
/// Taking the point out of the branch leaves the count at 0.
pub fn abandoned_map_releases_through_the_point(_: &Boot) -> Result<(), &'static str> {
    let objects = memory::in_use();
    let c = Caller::new()?;
    let result = abandoned_first_map(&c);
    c.release();
    result?;
    check(
        memory::in_use() == objects,
        "the object stayed after its mapping and its handle went",
    )
}

fn abandoned_first_map(c: &Caller) -> Result<(), &'static str> {
    let (h, m) = make_memory(c, LONG_PAGES)?;
    let (t, th) = target_of(c)?;
    let n = Call::MemMap.number();
    let args = [
        th.0,
        h.0,
        0,
        LONG_PAGES * PAGE_SIZE,
        USER_VA as u64,
        Access::ReadWrite.raw(),
    ];
    *RELEASES.lock() = ReleaseWatch {
        on: true,
        barrier_done: false,
        after_barrier: 0,
        before_barrier: 0,
    };
    let result = with_interrupt_pending(|| {
        c.call(n, &args);
        check(
            thread::long(c.thread).is_some() && memory::info(m).mappings == 1,
            "the first entry of mem_map did not make its entry",
        )
    })
    .and_then(|()| {
        // SAFETY: the test holds a reference to the process.
        unsafe { process::end(c.process, ProcessState::Killed, CAUSE) };
        cleanup::drain();
        check(
            process::mappings(t) == 0,
            "the abandoned mem_map left its entry in the table",
        )
    });
    let released = {
        let mut w = RELEASES.lock();
        w.on = false;
        w.after_barrier + w.before_barrier
    };
    release_target(t);
    result?;
    check(
        released == 1,
        "the reference of an abandoned mem_map did not go through the point",
    )
}

/// A mem_protect whose caller's process ends between two portions leaves
/// its mapping idle (spec 7.7): with an interrupt pending all along, three
/// entries (the checks, then a portion each) give two portions of a mapping of LONG_PAGES pages, RW, access
/// R; once the caller's process went, the mapping is whole and idle, and
/// the pages of those portions show R and the rest RW.
pub fn abandoned_protect_goes_idle(_: &Boot) -> Result<(), &'static str> {
    let c = Caller::new()?;
    let result = abandoned_protect(&c);
    c.release();
    result
}

fn abandoned_protect(c: &Caller) -> Result<(), &'static str> {
    let (h, m) = make_memory(c, LONG_PAGES)?;
    let (t, th) = target_of(c)?;
    let done = 2 * u64::from(process::PORTION);
    let n = Call::MemProtect.number();
    let args = [
        th.0,
        USER_VA as u64,
        LONG_PAGES * PAGE_SIZE,
        Access::Read.raw(),
    ];
    let result = map_whole(c, th, h, LONG_PAGES, USER_VA, Access::ReadWrite).and_then(|()| {
        with_interrupt_pending(|| {
            c.call(n, &args);
            c.again(n);
            c.again(n);
            Ok(())
        })?;
        // SAFETY: the test holds a reference to the process.
        unsafe { process::end(c.process, ProcessState::Killed, CAUSE) };
        cleanup::drain();
        let kept = process::mapping(t, USER_VA, LONG_PAGES);
        check(
            kept.is_some_and(|k| !k.is_busy() && k.object == m),
            "the mapping of an abandoned mem_protect did not go idle",
        )?;
        let shows = |page: u64, attrs: Attrs| {
            process::translate(t, USER_VA + page as usize * PAGE)
                .is_some_and(|(pa, d)| d == page_descriptor(pa, attrs))
        };
        check(
            shows(0, Attrs::USER_RODATA)
                && shows(done - 1, Attrs::USER_RODATA)
                && shows(done, Attrs::USER_DATA)
                && shows(LONG_PAGES - 1, Attrs::USER_DATA),
            "the pages of an abandoned mem_protect do not show the access its portions gave",
        )
    });
    release_target(t);
    result
}

/// A mem_protect of a lazy mapping that is abandoned puts back the access the
/// entry recorded before the call (#1109). The pages the call did not reach
/// keep their descriptors and get the old access when they take a frame; of
/// the pages it reached, those with a descriptor keep the new access and those
/// without one get the old access when they take a frame later. A lazy object
/// of LONG_PAGES pages is mapped R into its payer's process and the pages 5
/// and 100 touched; a protect to None runs its checks and 0 or 2 portions
/// (32 pages) and stops (`abandon_change`). The entry is whole, idle, with
/// access R; page 5 has the descriptor of None after two portions and of R
/// after none, page 100 keeps R, and a touch of page 6 (reached, no frame) and
/// of page 101 (not reached) resolves with a read-only descriptor.
pub fn an_abandoned_protect_of_a_lazy_mapping_puts_back_the_recorded_access(
    _: &Boot,
) -> Result<(), &'static str> {
    for portions in [0, 2] {
        with_caller(|c| {
            let (h, m) = make_lazy(c, LONG_PAGES)?;
            let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
            map_whole(c, own, h, LONG_PAGES, LAZY_VA, Access::Read)?;
            check(
                touch(c, LAZY_VA + 5 * PAGE) && touch(c, LAZY_VA + 100 * PAGE),
                "the touch before the protect did not resolve",
            )?;
            {
                obj::serving(obj::call_kind(Call::MemProtect.number()));
                let _section = obj::lock();
                let mut on =
                    process::begin_protect(c.process, LAZY_VA as u64, LONG_PAGES, Access::None)
                        .map_err(|_| "the protect did not begin")?;
                for _ in 0..portions {
                    check(
                        process::step_change(&mut on, None) == Ok(false),
                        "a portion of the protect did not leave pages for the next",
                    )?;
                }
                check(
                    process::mapping(c.process, LAZY_VA, LONG_PAGES)
                        .is_some_and(|k| k.is_busy() && k.access() == Access::None),
                    "a protect that began does not show its access in the entry",
                )?;
                // SAFETY: the call stops here and nothing uses it again.
                unsafe { process::abandon_change(on, CAUSE) };
            }
            let kept = process::mapping(c.process, LAZY_VA, LONG_PAGES);
            check(
                kept.is_some_and(|k| !k.is_busy() && k.object == m),
                "the lazy mapping of an abandoned mem_protect did not go idle",
            )?;
            check(
                kept.is_some_and(|k| k.access() == Access::Read),
                "an abandoned mem_protect left the new access in the entry of a lazy mapping",
            )?;
            let read_only = |page: usize| {
                process::translate(c.process, LAZY_VA + page * PAGE)
                    .is_some_and(|(pa, d)| d == page_descriptor(pa, Attrs::USER_RODATA))
            };
            check(
                read_only(5) == (portions == 0),
                "a page the protect reached has not the access of the call, or one it did not has",
            )?;
            check(
                read_only(100),
                "a mapped page the protect did not reach lost its access",
            )?;
            check(
                touch(c, LAZY_VA + 6 * PAGE) && read_only(6),
                "a reached page without a frame did not take the old access",
            )?;
            check(
                touch(c, LAZY_VA + 101 * PAGE) && read_only(101),
                "a page touched after an abandoned mem_protect took another access than the entry's",
            )?;
            check(
                mapped(c.process, LAZY_VA + 100 * PAGE),
                "an abandoned mem_protect lost a mapped page",
            )?;
            unmap_whole(c, own, LONG_PAGES, LAZY_VA)?;
            c.close(own)?;
            c.close(h)?;
            cleanup::drain();
            Ok(())
        })?;
    }
    Ok(())
}

/// A target that ends between two portions of a mem_map ends the call
/// (spec 7.7): its teardown takes the busy entry with the rest, and the
/// next entry of the call fails with BAD_STATE in x0 alone, with no long
/// call left. The mapping starts a portion below a bound of 2 MiB, so that
/// the first portion takes three tables and leaves a page of what the
/// call paid for tables: what the call paid and did not take goes back to
/// the target, whose shell goes with its quota whole, and the object and
/// the target leave their pools.
pub fn dying_target_ends_the_map(_: &Boot) -> Result<(), &'static str> {
    let (objects, processes) = (memory::in_use(), process::in_use());
    with_caller(|c| {
        let (h, m) = make_memory(c, LONG_PAGES)?;
        let (t, th) = target_of(c)?;
        let n = Call::MemMap.number();
        let args = [
            th.0,
            h.0,
            0,
            LONG_PAGES * PAGE_SIZE,
            (USER_VA + (2 << 20) - process::PORTION as usize * PAGE) as u64,
            Access::ReadWrite.raw(),
        ];
        let mut last = [0; 10];
        with_interrupt_pending(|| {
            c.call(n, &args);
            // SAFETY: the test holds a reference to the process.
            unsafe { process::end(t, ProcessState::Killed, CAUSE) };
            cleanup::drain();
            #[cfg(feature = "icount")]
            let start = timer::now();
            last = c.again(n);
            #[cfg(feature = "icount")]
            kprintln!("abandon change ticks: {}", timer::now() - start);
            Ok(())
        })?;
        let mappings = memory::info(m).mappings;
        c.close(th)?;
        c.close(h)?;
        release_target(t);
        let mut want = with_marks(&args);
        want[0] = Error::BadState.code();
        check(
            last == want && thread::long(c.thread).is_none(),
            "the call did not end with BAD_STATE alone",
        )?;
        check(mappings == 0, "the teardown of the target kept the entry")
    })?;
    check(
        memory::in_use() == objects && process::in_use() == processes,
        "the object or the target stayed",
    )
}

/// `threads` threads of `t`, each with a message buffer of its own above
/// BUFFERS_FAR; with `clash` the first buffer lies in the second page of the range
/// that `BUFFER_RANGE` names. The test holds the references, which `release`
/// gives back.
fn buffered_threads(
    t: NonNull<Process>,
    threads: usize,
    clash: bool,
) -> Result<[Option<NonNull<Thread>>; abi::MAX_THREADS as usize], &'static str> {
    let mut made = [None; abi::MAX_THREADS as usize];
    for (i, slot) in made.iter_mut().take(threads).enumerate() {
        let x =
            thread::create(t, USER_VA, USER_VA, 0, 10, Policy::Fifo).map_err(|_| "no thread")?;
        *slot = Some(x);
        let at = if clash && i == 0 {
            BUFFER_RANGE + PAGE
        } else {
            BUFFERS_FAR + i * PAGE
        };
        thread::give_buffer(x, at).map_err(|_| "no buffer")?;
    }
    Ok(made)
}

/// The range that the mem_map of `buffered_threads` takes: 4 pages.
const BUFFER_RANGE: usize = 0x80_0000_0000;

/// Where the buffers of `buffered_threads` and the fillers of `map_entries` lie.
const BUFFERS_FAR: usize = 0x200_0000_0000;
const FILLERS_FAR: usize = 0x400_0000_0000;

fn release_threads(made: [Option<NonNull<Thread>>; abi::MAX_THREADS as usize]) {
    for t in made.into_iter().flatten() {
        // SAFETY: the test owns the reference, and the thread never ran.
        unsafe { thread::release(t, CAUSE) };
    }
}

/// The mem_map of 4 pages of `h` into a process of `threads` threads with an
/// interrupt pending all along, so that each section is an entry: x0 of the
/// last entry and the number of entries. With `clash` a buffer lies in the
/// range, with `full` the table of mappings is full.
fn map_entries(
    c: &Caller,
    h: Handle,
    threads: usize,
    clash: bool,
    full: bool,
) -> Result<(u64, usize), &'static str> {
    let (t, th) = target_of(c)?;
    let made = buffered_threads(t, threads, clash);
    let result = made.as_ref().map_err(|e| *e).and_then(|_| {
        if full {
            let single = memory::create_whole(t, 1).map_err(|_| "no object")?;
            let filled = (0..abi::MAX_MAPPINGS as usize).try_for_each(|i| {
                process::map_whole(t, single, FILLERS_FAR + i * PAGE, Access::Read)
                    .map_err(|_| "a filler did not map")
            });
            // SAFETY: the reference of `create_whole` goes; the mappings hold it.
            unsafe { memory::release(single, CAUSE) };
            filled?;
        }
        let n = Call::MemMap.number();
        let args = [
            th.0,
            h.0,
            0,
            4 * PAGE_SIZE,
            BUFFER_RANGE as u64,
            Access::ReadWrite.raw(),
        ];
        let (mut x0, mut entries) = (0, 1);
        with_interrupt_pending(|| {
            x0 = c.call(n, &args)[0];
            while thread::long(c.thread).is_some() {
                x0 = c.again(n)[0];
                entries += 1;
            }
            Ok(())
        })?;
        check(
            process::mapping(t, BUFFER_RANGE, 4).is_some() == (x0 == 0),
            "the table of mappings does not show the result",
        )?;
        Ok((x0, entries))
    });
    if let Ok(made) = made {
        release_threads(made);
    }
    c.close(th)?;
    release_target(t);
    result
}

/// A mem_map of a process of more than process::BUFFERS_NOW threads looks at
/// their message buffers in a section of its own after the one that makes
/// its entry (#753): with an interrupt pending all along, the process of
/// BUFFERS_NOW threads takes the entries of a call of 4 pages, and the one of
/// one thread more takes one entry more. A buffer in the range ends the
/// call with INVALID_ARGS either way and leaves no entry, and where the
/// table is full a buffer in the range is INVALID_ARGS and none is
/// LIMIT_REACHED, as it is with few threads.
pub fn map_looks_at_many_buffers_in_a_section_of_its_own(_: &Boot) -> Result<(), &'static str> {
    let objects = memory::in_use();
    with_caller(|c| {
        let (h, m) = make_memory(c, 4)?;
        let few = process::BUFFERS_NOW as usize;
        let (x0, base) = map_entries(c, h, few, false, false)?;
        check(x0 == 0, "a map with no buffer in its range failed")?;
        let (x0, more) = map_entries(c, h, few + 1, false, false)?;
        check(
            x0 == 0,
            "a map of many threads with no buffer in its range failed",
        )?;
        check(
            more == base + 1,
            "the buffers of many threads were not looked at in a section of their own",
        )?;
        for threads in [few, few + 1, abi::MAX_THREADS as usize] {
            let (x0, entries) = map_entries(c, h, threads, true, false)?;
            check(
                x0 == Error::InvalidArgs.code(),
                "a buffer in the range did not end the map with INVALID_ARGS",
            )?;
            check(
                entries == if threads > few { 2 } else { 1 },
                "a buffer in the range ended the map at the wrong entry",
            )?;
            for clash in [false, true] {
                let want = if clash {
                    Error::InvalidArgs
                } else {
                    Error::LimitReached
                };
                let (x0, _) = map_entries(c, h, threads, clash, true)?;
                check(
                    x0 == want.code(),
                    "a full table did not give the error of spec 11",
                )?;
            }
        }
        check(
            memory::info(m).mappings == 0,
            "a failed map kept its reference",
        )?;
        c.close(h)
    })?;
    check(memory::in_use() == objects, "the object stayed")
}

/// Between the section that makes the entry of a mem_map of many threads
/// and the one that looks at their buffers, another thread cannot put a
/// buffer in the range (#753): its `thread_create` is INVALID_ARGS, the
/// range being taken, and the map ends with 0.
pub fn a_buffer_cannot_join_a_range_between_the_sections(_: &Boot) -> Result<(), &'static str> {
    let objects = memory::in_use();
    with_caller(|c| {
        let other = Caller::new()?;
        let result = (|| {
            let (h, m) = make_memory(c, 4)?;
            let (t, th) = target_of(c)?;
            let made = buffered_threads(t, process::BUFFERS_NOW as usize + 1, false)?;
            let owner = other.insert(Object::Process(t), OWNER_RIGHTS)?;
            let n = Call::MemMap.number();
            let args = [
                th.0,
                h.0,
                0,
                4 * PAGE_SIZE,
                BUFFER_RANGE as u64,
                Access::ReadWrite.raw(),
            ];
            let mut x0 = u64::MAX;
            with_interrupt_pending(|| {
                c.call(n, &args);
                check(
                    thread::long(c.thread).is_some() && process::mappings(t) == 1,
                    "the first entry of mem_map did not make its entry",
                )?;
                let at = (BUFFER_RANGE + 2 * PAGE) as u64;
                let made = [
                    owner.0,
                    USER_VA as u64,
                    USER_VA as u64,
                    0,
                    1,
                    FIFO,
                    at,
                    0,
                    0,
                ];
                other.fails(Call::ThreadCreate.number(), &made, Error::InvalidArgs)?;
                while thread::long(c.thread).is_some() {
                    x0 = c.again(n)[0];
                }
                Ok(())
            })?;
            check(x0 == 0, "the map did not end with 0")?;
            check(
                process::mapping(t, BUFFER_RANGE, 4).is_some_and(|k| !k.is_busy()),
                "the mapping is not idle",
            )?;
            let mappings = memory::info(m).mappings;
            release_threads(made);
            other.close(owner)?;
            c.close(th)?;
            c.close(h)?;
            release_target(t);
            check(mappings == 1, "the object lost its mapping")
        })();
        other.release();
        result
    })?;
    check(memory::in_use() == objects, "the object stayed")
}

/// A target of many threads that ends between the section that makes the
/// entry of a mem_map and the one that looks at the buffers ends the call
/// with BAD_STATE (#753), as one that ends between two portions does: no
/// entry, no long call and no object stay, and the quota of the target goes
/// back whole.
pub fn a_target_that_ends_before_the_buffers_are_looked_at_ends_the_map(
    _: &Boot,
) -> Result<(), &'static str> {
    let (objects, processes) = (memory::in_use(), process::in_use());
    with_caller(|c| {
        let (h, m) = make_memory(c, 4)?;
        let (t, th) = target_of(c)?;
        let made = buffered_threads(t, process::BUFFERS_NOW as usize + 1, false)?;
        let n = Call::MemMap.number();
        let args = [
            th.0,
            h.0,
            0,
            4 * PAGE_SIZE,
            BUFFER_RANGE as u64,
            Access::ReadWrite.raw(),
        ];
        let mut last = [0; 10];
        with_interrupt_pending(|| {
            c.call(n, &args);
            check(
                thread::long(c.thread).is_some() && process::mappings(t) == 1,
                "the first entry of mem_map did not make its entry",
            )?;
            // SAFETY: the test holds a reference to the process.
            unsafe { process::end(t, ProcessState::Killed, CAUSE) };
            cleanup::drain();
            last = c.again(n);
            Ok(())
        })?;
        let mappings = memory::info(m).mappings;
        release_threads(made);
        c.close(th)?;
        c.close(h)?;
        release_target(t);
        let mut want = with_marks(&args);
        want[0] = Error::BadState.code();
        check(
            last == want && thread::long(c.thread).is_none(),
            "the call did not end with BAD_STATE alone",
        )?;
        check(mappings == 0, "the teardown of the target kept the entry")
    })?;
    check(
        memory::in_use() == objects && process::in_use() == processes,
        "the object or the target stayed",
    )
}

/// What `exec_mapping_syncs_the_instruction_cache` watches through the
/// test points code_synced and code_mapped (arch::cache,
/// process::maps): the frames made coherent so far, the frames whose
/// executable pages were mapped after that and before, and the calls that
/// made frames coherent, one a portion.
struct CodeWatch {
    on: bool,
    synced: [u64; 16],
    count: usize,
    mapped: usize,
    early: usize,
    calls: usize,
    /// Calls that made frames coherent inside a section of OBJ.
    held: usize,
}

static CODE: Lock<CodeWatch> = Lock::new(CodeWatch {
    on: false,
    synced: [0; 16],
    count: 0,
    mapped: 0,
    early: 0,
    calls: 0,
    held: 0,
});

/// What a test does at the next coherence of code outside OBJ
/// (`at_next_sync`).
static SYNC_ACTION: core::sync::atomic::AtomicPtr<()> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// The instruction cache was made coherent for `frames`
/// (testpoint::code_synced).
#[inline(never)]
pub fn code_synced(frames: &[u64]) {
    let mut w = CODE.lock();
    if w.on {
        w.calls += 1;
        w.held += usize::from(crate::obj::held());
        for &f in frames {
            if w.count < w.synced.len() {
                let i = w.count;
                w.synced[i] = f;
                w.count += 1;
            }
        }
    }
    drop(w);
    if !crate::obj::held() {
        let action = SYNC_ACTION.swap(core::ptr::null_mut(), core::sync::atomic::Ordering::Relaxed);
        if !action.is_null() {
            // SAFETY: `at_next_sync` keeps the closure it points to until its
            // body returns, and the swap takes it once.
            unsafe { (*action.cast::<&mut dyn FnMut()>())() }
        }
    }
}

/// Runs `body`; `action` runs at its first coherence of code that is outside
/// a section of OBJ.
pub fn at_next_sync<R>(mut action: &mut dyn FnMut(), body: impl FnOnce() -> R) -> R {
    SYNC_ACTION.store(
        (&raw mut action).cast(),
        core::sync::atomic::Ordering::Relaxed,
    );
    let result = body();
    SYNC_ACTION.store(core::ptr::null_mut(), core::sync::atomic::Ordering::Relaxed);
    result
}

/// How many of the watched calls that made frames coherent ran inside a
/// section of OBJ.
pub fn code_synced_under_obj() -> usize {
    CODE.lock().held
}

/// Starts or ends the watch of the coherence of code.
pub fn code_watch(on: bool) {
    let mut w = CODE.lock();
    w.on = on;
    w.count = 0;
    w.calls = 0;
    w.held = 0;
}

/// Whether the watch saw `frame` made coherent.
pub fn code_synced_has(frame: u64) -> bool {
    let w = CODE.lock();
    w.synced[..w.count].contains(&frame)
}

/// Descriptors that let a program execute `frames` were written
/// (testpoint::code_mapped): each frame counts as mapped after its
/// coherence or before it.
pub fn code_mapped(frames: &[u64]) {
    let mut w = CODE.lock();
    if w.on {
        for f in frames {
            if w.synced[..w.count].contains(f) {
                w.mapped += 1;
            } else {
                w.early += 1;
            }
        }
    }
}

/// Code runs from a page only after the instruction cache is coherent for
/// its frame (spec 7.4, [G18]): mem_map RX of an object of 12 pages, a
/// portion of process::EXEC_PORTION and one of 4, and mem_protect to RX of
/// a mapping of another object of 3 pages, one portion, make each frame
/// coherent before the descriptor of its page is written, once a portion.
/// QEMU has no caches, so only the test points show the order.
pub fn exec_mapping_syncs_the_instruction_cache(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        let (code, _) = make_memory(c, 12)?;
        let (data, _) = make_memory(c, 3)?;
        let protect = Call::MemProtect.number();
        let data_va = USER_VA + 16 * PAGE;
        *CODE.lock() = CodeWatch {
            on: true,
            synced: [0; 16],
            count: 0,
            mapped: 0,
            early: 0,
            calls: 0,
            held: 0,
        };
        let result = map_whole(c, own, code, 12, USER_VA, Access::ReadExec)
            .and_then(|()| map_whole(c, own, data, 3, data_va, Access::ReadWrite))
            .and_then(|()| {
                let args = [own.0, data_va as u64, 3 * PAGE_SIZE, Access::ReadExec.raw()];
                c.succeeds(protect, &args, &[])
            });
        let watch = {
            let mut w = CODE.lock();
            w.on = false;
            (w.count, w.mapped, w.early, w.calls)
        };
        for h in [own, code, data] {
            c.close(h)?;
        }
        result?;
        check(
            watch == (15, 15, 0, 3),
            "a page became executable before its frame was coherent, or not a portion at a time",
        )
    })
}

/// The mappings of a process go after its ASID (spec 7.7): a process with
/// one mapping ends, and its portions run one at a time; its entry leaves
/// the table only once its space went with the ASID at the stage Space,
/// and at the stage Mappings.
pub fn mappings_go_after_the_asid(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let (h, m) = make_memory(c, 1)?;
        let (t, th) = target_of(c)?;
        let result = map_whole(c, th, h, 1, USER_VA, Access::Read).and_then(|()| {
            // SAFETY: the test holds a reference to the process.
            unsafe { process::end(t, ProcessState::Killed, CAUSE) };
            let mut order = Ok(());
            for _ in 0..64 {
                let stage = process::progress(t).0;
                cleanup::portion();
                if process::mappings(t) == 0 {
                    order = check(
                        stage == Stage::Mappings && !mapped(t, USER_VA),
                        "the mappings went before the space and its ASID",
                    );
                    break;
                }
            }
            order.and(check(
                memory::info(m).mappings == 0,
                "the teardown kept the mapping",
            ))
        });
        c.close(th)?;
        c.close(h)?;
        release_target(t);
        result
    })
}

/// An unmapped page no longer translates (spec 7.4): a page of an object
/// mapped RW into the caller's process, whose space runs in TTBR0, reads
/// its pattern, which puts it in the TLB; mem_unmap takes it, neither EL0
/// nor the kernel translates it, and the tables hold nothing there. A page
/// of another object mapped at the same address shows through at once: a
/// TLB entry the unmap left would still show the first one, since QEMU
/// keeps its translations until a TLBI.
pub fn unmapped_page_no_longer_translates(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        let (first, a) = make_memory(c, 1)?;
        let (second, b) = make_memory(c, 1)?;
        for (m, pattern) in [(a, 0xC3), (b, 0xE5)] {
            let pa = memory::frame(m, 0);
            for i in 0..PAGE_SIZE / 8 {
                // SAFETY: the frame is the object's, which the test holds,
                // and the linear map reaches it.
                unsafe { ((LINEAR_BASE + (pa + i * 8) as usize) as *mut u64).write(pattern) };
            }
        }
        let result = map_whole(c, own, first, 1, USER_VA, Access::ReadWrite)
            .and_then(|()| check_unmap(c, own, second));
        for h in [own, first, second] {
            c.close(h)?;
        }
        result
    })
}

fn check_unmap(c: &Caller, own: Handle, second: Handle) -> Result<(), &'static str> {
    // SAFETY: the process is the test's, and nothing runs it.
    unsafe { (*c.process.as_ptr()).activate() };
    // The read brings the page into the TLB, which the unmap must drop.
    check(read_user(USER_VA) == 0xC3, "the page misses its contents")?;
    unmap_whole(c, own, 1, USER_VA)?;
    check(
        !translates(registers::at_s1e0r(USER_VA)) && !translates(registers::at_s1e1r(USER_VA)),
        "an unmapped page still translates",
    )?;
    check(
        !mapped(c.process, USER_VA),
        "the tables still hold an unmapped page",
    )?;
    // Another frame at the same address shows through at once.
    map_whole(c, own, second, 1, USER_VA, Access::ReadWrite)?;
    let seen = read_user(USER_VA);
    unmap_whole(c, own, 1, USER_VA)?;
    check(seen == 0xE5, "the TLB still holds the unmapped page")
}

/// The object over the boot image owns none of its frames (spec 13.1): an
/// object over the image that a caller pays for reports the image's size,
/// no page it owns and no mapping; once its handle closes and its portion
/// ran, the free frames, the caller's used memory and the objects in pools
/// are what they were, and the image still holds its bytes. An object made
/// and closed first leaves a free place in the caller's pool.
pub fn boot_image_frames_never_go(boot: &Boot) -> Result<(), &'static str> {
    let image = boot.info.initrd.ok_or("no boot image")?;
    let pages = (image.size / PAGE_SIZE) as usize;
    let words = |base: u64| {
        let mut sum = 0u64;
        for i in 0..image.size as usize / 8 {
            // SAFETY: the boot image lies in RAM the linear map covers, and
            // nothing writes to it.
            let w =
                unsafe { ((LINEAR_BASE + base as usize + 8 * i) as *const u64).read_volatile() };
            sum = sum.rotate_left(5) ^ w;
        }
        sum
    };
    let before = words(image.base);
    with_caller(|c| {
        let (h, _) = make_memory(c, 1)?;
        c.close(h)?;
        cleanup::drain();
        let objects = memory::in_use();
        let (free, used) = (phys::free_frames(), process::quota(c.process).used());
        let m = memory::create_boot(c.process, image.base, pages)
            .map_err(|_| "no object over the boot image")?;
        let h = c.insert(Object::Memory(m), abi::INIT_BOOT_IMAGE_RIGHTS);
        let info = memory::info(m);
        // SAFETY: the reference `create_boot` handed out goes; the handle,
        // if it went in, holds the object.
        unsafe { memory::release(m, CAUSE) };
        c.close(h?)?;
        cleanup::drain();
        check(
            info == MemoryInfo {
                size: image.size,
                pages: 0,
                mappings: 0,
                // The caller's reference from `create_boot` and the handle's.
                refs: 2,
            },
            "the object over the boot image does not report the image",
        )?;
        check(
            phys::free_frames() == free
                && process::quota(c.process).used() == used
                && memory::in_use() == objects,
            "the object over the boot image gave frames back or kept its place",
        )?;
        check(words(image.base) == before, "the boot image lost its bytes")
    })
}

/// Init's loader maps each part with its access (spec 13.3): the program
/// of the boot image, loaded into a new process, shows its code RX, its
/// read-only data R and its data RW, each page on a frame of a memory
/// object of its own, and a stack RW right under abi::INIT_STACK_TOP with
/// an unmapped guard page below; each part takes one mapping.
pub fn init_load_maps_each_part_with_its_access(boot: &Boot) -> Result<(), &'static str> {
    let program = crate::boot::init_program(boot);
    let p = process::create_root(QUOTA, LIMIT, CEILING).map_err(|_| "no process")?;
    let result = match crate::init::load(p, &program) {
        Ok(()) => loaded_parts(p, &program),
        Err(f) => {
            kprintln!(
                "{} of {:#x} bytes: {:?}, object made: {}",
                f.what,
                f.size,
                f.error,
                f.made
            );
            Err("init's program did not load")
        }
    };
    // SAFETY: the test's reference goes, and nothing uses it afterwards.
    unsafe { process::release(p, CAUSE) };
    cleanup::drain();
    result
}

fn loaded_parts(p: NonNull<Process>, program: &bootimg::Program<'_>) -> Result<(), &'static str> {
    let shows = |va: u64, attrs: Attrs| {
        process::translate(p, va as usize).is_some_and(|(pa, d)| d == page_descriptor(pa, attrs))
    };
    let mut parts = 1;
    for (part, attrs) in [
        (bootimg::Part::Code, Attrs::USER_TEXT),
        (bootimg::Part::Rodata, Attrs::USER_RODATA),
        (bootimg::Part::Data, Attrs::USER_DATA),
    ] {
        let segment = &program.segments[part as usize];
        if segment.mem_size == 0 {
            continue;
        }
        parts += 1;
        check(
            segment.pages().step_by(PAGE).all(|va| shows(va, attrs)),
            "a segment of init does not show with the access of its part",
        )?;
    }
    let top = abi::INIT_STACK_TOP;
    let bottom = top - u64::from(program.stack_size);
    check(
        (bottom..top)
            .step_by(PAGE)
            .all(|va| shows(va, Attrs::USER_DATA)),
        "init's stack is not RW",
    )?;
    check(
        process::translate(p, (bottom - PAGE_SIZE) as usize).is_none(),
        "init's stack has no guard page",
    )?;
    check(
        process::mappings(p) == parts,
        "a part of init did not take one mapping",
    )
}

// Interrupt bindings (spec 9). The tests make lines pending at the
// distributor by hand and take them as the way out of the kernel does:
// the lines they bind have no device behind them in QEMU `virt`.

/// The line most tests bind, and a second one.
const LINE: u32 = 40;
const OTHER_LINE: u32 = 41;
/// A line the tests bind edge-triggered, and one they bind
/// level-triggered, the PL031's.
const EDGE_LINE: u32 = 48;
const LEVEL_LINE: u32 = 34;
/// The label of the copy of the channel a binding goes through.
const IRQ_LABEL: u64 = 0x1A7;

/// Takes the interrupt of `line`, which the test made pending, and handles
/// it as the way out of the kernel does (interrupt::handle): the handler
/// ends it.
fn take_line(line: u32) -> Result<(), &'static str> {
    let ack = (0..1000)
        .find_map(|_| gic::acknowledge())
        .ok_or("the line's interrupt did not arrive")?;
    if ack.intid() != line {
        gic::end(ack);
        return Err("an interrupt of another line arrived");
    }
    crate::interrupt::handle(ack);
    Ok(())
}

/// The notification of an interrupt of a binding made through a handle
/// with `label`: bit 0, `count` deliveries; the slot lends `level`, the
/// priority of the binding.
fn interrupt_notice(level: u8, label: u64, count: u32) -> [u64; 9] {
    let n = Notification {
        source: Source::Interrupt,
        label,
        bits: 1,
        count,
        level,
    };
    n.to_words()[..9].try_into().expect("x1-x9")
}

/// The binding behind the caller's handle `h`.
fn irq_of(c: &Caller, h: Handle) -> Result<NonNull<Irq>, &'static str> {
    // SAFETY: the caller's process is the test's.
    unsafe { c.process.as_ref() }
        .lookup(h, Rights::NONE, Object::irq)
        .map_err(|_| "the handle does not name a binding")
}

/// What IRQ reports for the caller's binding `b`.
fn irq_info_of(c: &Caller, b: Handle) -> Result<IrqInfo, &'static str> {
    let x = c.call(Call::ObjectInfo.number(), &[b.0, INFO_IRQ, 0]);
    if x[0] != 0 {
        return Err("object_info IRQ failed");
    }
    Ok(IrqInfo::from_words([
        x[1], x[2], x[3], x[4], x[5], x[6], x[7], x[8], x[9],
    ]))
}

/// Runs `body` with a caller that holds the system resource with DEVICE,
/// a channel at 10 with a copy of it with NOTIFY and IRQ_LABEL, and a
/// binding of `line` through the copy, whose slot has priority 20; closes
/// the handles afterwards and runs the cleanup queue dry. The live
/// bindings are as many as before.
fn with_binding(
    line: u32,
    edge: bool,
    body: impl FnOnce(&Caller, Handle, Handle) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let bindings = irq::in_use();
    with_caller(|c| {
        let r = c.insert(Object::Resource, Rights::DEVICE)?;
        let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
        let copy = c.created(
            Call::HandleDuplicate.number(),
            &[h.0, Rights::NOTIFY.0.into(), IRQ_LABEL, 10],
        )?;
        let flags = if edge { TRIGGER_EDGE } else { 0 };
        let made = c.created(
            Call::IrqBind.number(),
            &[r.0, line.into(), copy.0, 20, flags, 0],
        );
        let result = made.and_then(|b| {
            let result = body(c, h, b);
            // A test may close the binding itself.
            let _ = process::close_handle(c.process, b, CAUSE);
            result
        });
        for handle in [copy, h, r] {
            // The test may have closed the channel.
            let _ = process::close_handle(c.process, handle, CAUSE);
        }
        cleanup::drain();
        result
    })?;
    check(
        irq::in_use() == bindings,
        "a binding of the test stayed in its pool",
    )
}

/// An interrupt of a bound line (spec 9): the handler masks the line at the
/// distributor (GICD_ICENABLER), posts bit 0 into the binding's slot and
/// ends the interrupt, so the line is neither enabled nor active
/// afterwards; receive takes one notification of an interrupt with the
/// label of the handle the binding went through, bit 0, one delivery, and
/// IRQ reports the line masked.
pub fn delivery_masks_posts_and_ends(_: &Boot) -> Result<(), &'static str> {
    with_binding(LINE, false, |c, h, b| {
        check(gic::is_enabled(LINE), "a new binding left its line masked")?;
        gic::set_pending(LINE);
        take_line(LINE)?;
        check(
            !gic::is_enabled(LINE) && !gic::is_active(LINE),
            "the delivery left the line enabled or active",
        )?;
        c.succeeds(
            Call::Receive.number(),
            &[h.0, NO_WAIT],
            &interrupt_notice(20, IRQ_LABEL, 1),
        )?;
        check(label_of(c) == IRQ_LABEL, "the notification lacks the label")?;
        check(
            irq_info_of(c, b)?.masked,
            "IRQ does not report the line masked",
        )?;
        nothing_pending("an interrupt is pending after the delivery")
    })
}

/// irq_ack opens a line a delivery masked (spec 9): the line is enabled
/// again and IRQ reports it open; irq_ack of an open line returns 0 and
/// leaves it open.
pub fn irq_ack_unmasks_the_line(_: &Boot) -> Result<(), &'static str> {
    with_binding(LINE, false, |c, h, b| {
        gic::set_pending(LINE);
        take_line(LINE)?;
        c.succeeds(Call::IrqAck.number(), &[b.0], &[])?;
        check(gic::is_enabled(LINE), "irq_ack left the line masked")?;
        check(
            !irq_info_of(c, b)?.masked,
            "IRQ reports the line masked after irq_ack",
        )?;
        c.succeeds(Call::IrqAck.number(), &[b.0], &[])?;
        check(gic::is_enabled(LINE), "irq_ack of an open line masked it")?;
        c.succeeds(
            Call::Receive.number(),
            &[h.0, NO_WAIT],
            &interrupt_notice(20, IRQ_LABEL, 1),
        )
    })
}

/// The test of the log's wake (kernel/src/log.rs): runs `body` with a caller
/// that holds a system resource with KSTATS, a device window mapped into its
/// own process, a channel at 10 with a copy of it with NOTIFY and
/// IRQ_LABEL, and the binding of abi::LOG_LINE through the copy, whose slot
/// has priority 20. The rings hold nothing unseen when it starts, and the
/// handles go afterwards.
fn with_log_binding(
    body: impl FnOnce(&Caller, Handle, Handle) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let bindings = irq::in_use();
    with_caller(|c| {
        let stats = c.insert(Object::Resource, Rights::KSTATS)?;
        let (window, _) = window_of(c, RTC, 1)?;
        let me = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        map_whole(c, me, window, 1, USER_VA, Access::Read)?;
        let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
        let copy = c.created(
            Call::HandleDuplicate.number(),
            &[h.0, Rights::NOTIFY.0.into(), IRQ_LABEL, 10],
        )?;
        let made = c.created(
            Call::IrqBind.number(),
            &[stats.0, abi::LOG_LINE, copy.0, 20, 0, 0],
        );
        let result = made.and_then(|b| {
            crate::log::pause_trace(true);
            crate::log::pass_all();
            let result = body(c, h, b);
            crate::log::pause_trace(false);
            // A test may close the binding itself.
            let _ = process::close_handle(c.process, b, CAUSE);
            result
        });
        let _ = unmap_whole(c, me, 1, USER_VA);
        for handle in [copy, h, me, window, stats] {
            let _ = process::close_handle(c.process, handle, CAUSE);
        }
        cleanup::drain();
        crate::log::pass_all();
        // The post a failed test left on this CPU goes, so that no other
        // test meets it.
        let _ = log_posts();
        result
    })?;
    check(
        irq::in_use() == bindings,
        "a binding of the test stayed in its pool",
    )?;
    check(
        !crate::log::is_armed() && !crate::log::wake_due(),
        "the log's wake stayed armed or due after the binding went",
    )
}

/// Receive takes one notification of the log's binding, bit 0, one
/// delivery, and nothing more.
fn log_notice_once(c: &Caller, h: Handle) -> Result<(), &'static str> {
    c.succeeds(
        Call::Receive.number(),
        &[h.0, NO_WAIT],
        &interrupt_notice(20, IRQ_LABEL, 1),
    )?;
    c.fails(Call::Receive.number(), &[h.0, NO_WAIT], Error::WouldBlock)
}

/// The turn of the SGI that a record, or the irq_ack that found records, sent its CPU
/// (`SGI_LOG`): taken and handled as the way out of the kernel does, which posts. Nothing
/// happens when no claim was made, and no interrupt may then be pending.
fn log_posts() -> Result<(), &'static str> {
    if !crate::log::wake_due() {
        return nothing_pending("an interrupt was pending with no claim of the log's wake");
    }
    let ack = (0..1000)
        .find_map(|_| gic::acknowledge())
        .ok_or("the SGI of the log's post did not arrive")?;
    if ack.intid() != kcore::gic::SGI_LOG {
        gic::end(ack);
        return Err("an interrupt other than the SGI of the log's post arrived");
    }
    crate::interrupt::handle(ack);
    Ok(())
}

/// irq_bind of abi::LOG_LINE (spec 9, 11): KSTATS in x0 and a device window
/// of the caller (ACCESS_DENIED otherwise), flags 0 (INVALID_ARGS for the
/// edge), one binding in the system (BAD_STATE); the binding is the log's,
/// born masked, and no line of the GIC. A record posts nothing before the
/// first irq_ack.
pub fn log_wake_binds_with_its_rights_and_is_born_masked(_: &Boot) -> Result<(), &'static str> {
    let bind = Call::IrqBind.number();
    with_caller(|c| {
        let stats = c.insert(Object::Resource, Rights::KSTATS)?;
        let device = c.insert(Object::Resource, Rights::DEVICE)?;
        let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
        let copy = c.created(
            Call::HandleDuplicate.number(),
            &[h.0, Rights::NOTIFY.0.into(), IRQ_LABEL, 10],
        )?;
        let args =
            |r: Handle, priority: u64, flags: u64| [r.0, abi::LOG_LINE, copy.0, priority, flags, 0];
        // No device window: ACCESS_DENIED, as the shift of `seen` is.
        c.fails(bind, &args(stats, 20, 0), Error::AccessDenied)?;
        let (window, _) = window_of(c, RTC, 1)?;
        let me = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        map_whole(c, me, window, 1, USER_VA, Access::Read)?;
        // The values come first, then the handle's right: DEVICE is not
        // KSTATS.
        c.fails(bind, &args(stats, 20, TRIGGER_EDGE), Error::InvalidArgs)?;
        c.fails(bind, &args(stats, 0, 0), Error::InvalidArgs)?;
        c.fails(bind, &args(device, 20, 0), Error::AccessDenied)?;
        let bindings = irq::in_use();
        let first = c.created(bind, &args(stats, 20, 0))?;
        let result = (|| {
            check(irq::in_use() == bindings + 1, "no binding was made")?;
            let info = irq_info_of(c, first)?;
            check(
                info.line == abi::LOG_LINE && info.masked && !info.lpi,
                "IRQ does not report the log's line, born masked",
            )?;
            check(!crate::log::is_armed(), "a new binding is armed")?;
            // The second binding of the system.
            c.fails(bind, &args(stats, 20, 0), Error::BadState)?;
            // Born masked and unarmed: a record posts nothing.
            crate::log::pass_all();
            crate::log::text(b"log wake test\n");
            check(!crate::log::wake_due(), "a record woke an unarmed binding")?;
            log_posts()?;
            c.fails(Call::Receive.number(), &[h.0, NO_WAIT], Error::WouldBlock)
        })();
        let _ = process::close_handle(c.process, first, CAUSE);
        let _ = unmap_whole(c, me, 1, USER_VA);
        for handle in [copy, h, me, window, device, stats] {
            let _ = process::close_handle(c.process, handle, CAUSE);
        }
        cleanup::drain();
        crate::log::pass_all();
        result
    })
}

/// object_info LOG of abi::LOG_BOOT (spec 3.2, 16.3): the boot log's first record is
/// the kernel's banner, as the kernel put it on its port, of the kernel kind and with
/// byte 10 set; the tests have printed more than the log holds by now, so it counts
/// records that did not fit (`lost`) and its first record is the same in the next read;
/// a read needs KSTATS (ACCESS_DENIED otherwise), a cursor (0 is INVALID_ARGS), and
/// refuses the console's mark LOG_PEEK_SEEN.
pub fn boot_log_reads_what_the_kernel_wrote_first(_: &Boot) -> Result<(), &'static str> {
    let n = Call::ObjectInfo.number();
    with_caller(|c| {
        thread::give_buffer(c.thread, BUFFER as usize).map_err(|_| "boot log buffer")?;
        let stats = c.insert(Object::Resource, Rights::KSTATS)?;
        let device = c.insert(Object::Resource, Rights::DEVICE)?;
        let at = |cursor: u64| (abi::LOG_BOOT << abi::LOG_OTHER_SHIFT) | cursor;
        let first = |c: &Caller| -> Result<[u64; 4], &'static str> {
            let r = c.call(n, &[stats.0, abi::INFO_LOG, at(1)]);
            check(
                r[0] == 0 && r[1] > 0 && r[1] <= abi::LOG_BATCH as u64,
                "no boot batch",
            )?;
            check(r[4] == 1 + r[1], "the next cursor is not past the batch")?;
            Ok([
                thread::buffer_word(c.thread, 0),
                thread::buffer_word(c.thread, 8),
                thread::buffer_word(c.thread, abi::LOG_TEXT_AT),
                r[2],
            ])
        };
        let one = first(c)?;
        check(
            one[2].to_le_bytes() == *b"stafeto ",
            "the first record of the boot log is not the banner",
        )?;
        check(
            one[1] & 0xFF == u64::from(abi::LOG_KERNEL_KIND) && (one[1] >> 16) & 0xFF == 1,
            "the first record is not of the kernel kind with byte 10 set",
        )?;
        check(
            one[3] > 0,
            "the boot log lost nothing after all the tests' lines",
        )?;
        let two = first(c)?;
        check(
            one[..3] == two[..3] && one[3] == two[3],
            "a read of the boot log changed it",
        )?;
        c.fails(n, &[device.0, abi::INFO_LOG, at(1)], Error::AccessDenied)?;
        c.fails(n, &[stats.0, abi::INFO_LOG, at(0)], Error::InvalidArgs)?;
        c.fails(
            n,
            &[stats.0, abi::INFO_LOG, at(1) | abi::LOG_PEEK_SEEN],
            Error::InvalidArgs,
        )?;
        // Past the end: nothing, with the same count of what did not fit.
        let r = c.call(n, &[stats.0, abi::INFO_LOG, at(1 << 40)]);
        check(
            r[0] == 0 && r[1] == 0 && r[3] == 0,
            "a read past the end gave records",
        )?;
        c.close(device)?;
        c.close(stats)
    })
}

/// The log's wake posts once for each arming (spec 9; MUST 3 and N3 of
/// tasks/2026-11-20-log-wake-kernel-decision.md): irq_ack of a binding
/// that is masked arms it, and a ring that holds a record posts at once;
/// with the rings empty it posts nothing; the first record after it posts
/// bit 0, and a second record before the next irq_ack posts nothing; two
/// irq_ack after one record give one notification. The negative build
/// `break-log-wake`, whose irq_ack does not look at the rings, fails the
/// first part.
pub fn log_wake_posts_once_for_each_arming(_: &Boot) -> Result<(), &'static str> {
    let ack = Call::IrqAck.number();
    with_log_binding(|c, h, b| {
        // A record waits: irq_ack posts at once, with the turn of its SGI.
        crate::log::text(b"waits for the first irq_ack\n");
        check(!crate::log::wake_due(), "an unarmed record woke")?;
        c.succeeds(ack, &[b.0], &[])?;
        check(
            crate::log::wake_due(),
            "irq_ack with a record in a ring did not ask for a post",
        )?;
        log_posts()?;
        check(
            irq_info_of(c, b)?.masked && !crate::log::is_armed(),
            "the post left the binding open or armed",
        )?;
        log_notice_once(c, h)?;
        // The rings are empty: irq_ack arms and posts nothing.
        crate::log::pass_all();
        c.succeeds(ack, &[b.0], &[])?;
        log_posts()?;
        c.fails(Call::Receive.number(), &[h.0, NO_WAIT], Error::WouldBlock)?;
        check(
            crate::log::is_armed() && !irq_info_of(c, b)?.masked,
            "irq_ack with empty rings did not arm the open binding",
        )?;
        // One record posts once, and a second record posts nothing.
        crate::log::text(b"first\n");
        check(
            crate::log::wake_due(),
            "an armed record did not ask for a post",
        )?;
        crate::log::text(b"second\n");
        log_posts()?;
        check(!crate::log::wake_due(), "the post left its flag")?;
        log_notice_once(c, h)?;
        crate::log::text(b"third, before the irq_ack\n");
        check(
            !crate::log::wake_due(),
            "a record after the post asked for one",
        )?;
        log_posts()?;
        c.fails(Call::Receive.number(), &[h.0, NO_WAIT], Error::WouldBlock)?;
        // Two irq_ack after one record give one notification: the second
        // finds the binding open and does nothing.
        crate::log::pass_all();
        c.succeeds(ack, &[b.0], &[])?;
        crate::log::text(b"one record\n");
        c.succeeds(ack, &[b.0], &[])?;
        log_posts()?;
        log_notice_once(c, h)?;
        // A record of the `trace` feature goes past `record` and wakes
        // nobody: the ring's own `push` is that path.
        crate::log::pass_all();
        c.succeeds(ack, &[b.0], &[])?;
        c.succeeds(ack, &[b.0], &[])?;
        log_posts()?;
        c.fails(Call::Receive.number(), &[h.0, NO_WAIT], Error::WouldBlock)
    })
}

/// irq_ack of the log's binding looks at the rings of the other CPUs too,
/// and posts at once for a record one of them holds (the check of
/// `Ring::has_unseen_shared`); the writer of the other CPU makes the post on
/// its own CPU (the probe `log-quiet` runs it on several).
pub fn log_wake_ack_posts_at_once_for_a_record_of_another_cpu(
    _: &Boot,
) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(super::NEEDS_TWO_CPUS);
    }
    with_log_binding(|c, h, b| {
        // CPU 1 sleeps and writes nothing meanwhile: the test stands in for
        // its owner.
        crate::arch::cpu::block(1).local.ring.lock().push(
            1,
            abi::LOG_TEXT_KIND,
            b"a record of CPU 1\n",
            true,
        );
        c.succeeds(Call::IrqAck.number(), &[b.0], &[])?;
        log_posts()?;
        let result = log_notice_once(c, h);
        crate::log::pass_all();
        result
    })
}

/// The post of the log's wake is a turn of its own, one take of `OBJ` that no call or
/// section shares (review of the build, P1, P2): `irq_ack` that finds records waiting takes
/// `OBJ` once, in its own section, and the post comes with the turn of the SGI that the claim
/// sent; a record written inside a section of `OBJ` takes nothing more. The stretch of
/// the call or section has one take, whatever the binding does. The kernel built with
/// `break-log-post-in-call` posts in the call, and the first part fails.
pub fn log_wake_post_is_a_turn_of_its_own(_: &Boot) -> Result<(), &'static str> {
    use crate::obj;
    with_log_binding(|c, h, b| {
        crate::log::text(b"waits for the irq_ack\n");
        let before = obj::takes();
        c.succeeds(Call::IrqAck.number(), &[b.0], &[])?;
        check(
            obj::takes().wrapping_sub(before) == 1,
            "an irq_ack that found records took OBJ more than once before its turn ended",
        )?;
        check(
            crate::log::wake_due() || !irq_info_of(c, b)?.masked,
            "irq_ack found records and claimed no post",
        )?;
        if crate::log::wake_due() {
            log_posts()?;
            check(
                obj::takes().wrapping_sub(before) == 2,
                "the post was not one take of OBJ in a turn of its own",
            )?;
        }
        log_notice_once(c, h)?;
        // A record written inside a section while the binding is armed.
        crate::log::pass_all();
        c.succeeds(Call::IrqAck.number(), &[b.0], &[])?;
        check(crate::log::is_armed(), "the binding is not armed")?;
        let before = obj::takes();
        {
            let _section = obj::lock();
            crate::log::text(b"a record inside a section\n");
        }
        check(
            obj::takes().wrapping_sub(before) == 1 && crate::log::wake_due(),
            "a record inside a section took OBJ again, or claimed no post",
        )?;
        log_posts()?;
        log_notice_once(c, h)
    })
}

/// One round of the race test in this many waits for the record to be in the ring and arms
/// after it, so that the order the look of `irq_ack` is there for comes on every run,
/// however late the host lets the writer be.
const LOG_RACE_MEETS: u32 = 10;

/// The listener of the race test (el0.rs `log_race`), on this CPU: `rounds` armings in a row
/// against a writer on another CPU that writes exactly one record each time the word `go`
/// is 1 (it clears it first) and then counts it in `written`. Each round sets `go` and arms
/// with `irq_ack`: in one round of `LOG_RACE_MEETS` after the writer has counted the record,
/// in the others after a delay that grows round by round, so the record lands before the
/// arming, during it and after it. Each must give exactly one notification: none within the limit is a lost wake, and a
/// second one is a doubled post. The SGI of a claim made on this CPU is handled here, as the
/// way out of the kernel would; the other CPU handles its own.
pub fn log_race_listener(
    go: &core::sync::atomic::AtomicU64,
    written: &core::sync::atomic::AtomicU64,
    rounds: u32,
) -> Result<(), &'static str> {
    use core::sync::atomic::Ordering::SeqCst;
    let pump = || {
        while crate::log::wake_due() {
            if let Some(ack) = gic::acknowledge() {
                crate::interrupt::handle(ack);
            }
        }
    };
    with_log_binding(|c, h, b| {
        let receive = Call::Receive.number();
        let mut met = 0u32;
        for round in 0..rounds {
            crate::log::pass_all();
            pump();
            go.store(1, SeqCst);
            if round % LOG_RACE_MEETS == 0 {
                let limit = timer::now() + 10 * timer::frequency();
                while written.load(SeqCst) <= u64::from(round) {
                    if timer::now() > limit {
                        return Err("the writer on the other CPU wrote no record");
                    }
                }
                met += 1;
            } else {
                for _ in 0..(round % 40) * 6 {
                    core::hint::spin_loop();
                }
            }
            c.succeeds(Call::IrqAck.number(), &[b.0], &[])?;
            // The host may take the other CPU away for a while (more than 200 ms was seen with
            // 40 busy processes): the limit is one only a lost wake reaches.
            let limit = timer::now() + 10 * timer::frequency();
            loop {
                pump();
                let got = c.call(receive, &[h.0, NO_WAIT]);
                if got[0] == 0 {
                    break;
                }
                if got[0] != Error::WouldBlock.code() {
                    return Err("receive of the log's notification failed");
                }
                if timer::now() > limit {
                    return Err("a record after an arming gave no notification");
                }
            }
            // No second notification for the one record, whichever CPU posted.
            let until = timer::now() + timer::frequency() / 20_000;
            while timer::now() < until {
                pump();
            }
            c.fails(receive, &[h.0, NO_WAIT], Error::WouldBlock)?;
        }
        kprintln!("log race: {met} of {rounds} armings came after the record was in the ring");
        Ok(())
    })
}

/// The last handle to the log's binding clears the binding and the arming
/// (MUST 4): a record posts nothing afterwards, the line can be bound
/// again, and the flag a record left on its CPU posts nothing.
pub fn log_wake_ends_with_the_last_handle(_: &Boot) -> Result<(), &'static str> {
    with_log_binding(|c, h, b| {
        c.succeeds(Call::IrqAck.number(), &[b.0], &[])?;
        check(crate::log::is_armed(), "the binding is not armed")?;
        crate::log::text(b"before the close\n");
        check(crate::log::wake_due(), "no post asked for")?;
        c.close(b)?;
        check(!crate::log::is_armed(), "the last handle left the arming")?;
        // The flag outlived the binding: the post finds nobody.
        log_posts()?;
        c.fails(Call::Receive.number(), &[h.0, NO_WAIT], Error::WouldBlock)?;
        crate::log::text(b"after the close\n");
        check(
            !crate::log::wake_due(),
            "a record woke a binding that is gone",
        )
    })
}

/// A masked line waits for irq_ack (spec 9): with the line masked, a new
/// interrupt stays pending at the distributor and reaches no CPU; one that
/// reached the handler before the mask did, which the test makes by
/// opening the line by hand, posts nothing. Receive then takes one
/// delivery. After irq_ack the interrupt that waited comes: a second
/// notification.
pub fn masked_line_waits_for_irq_ack(_: &Boot) -> Result<(), &'static str> {
    with_binding(LINE, true, |c, h, b| {
        gic::set_pending(LINE);
        take_line(LINE)?;
        gic::set_pending(LINE);
        nothing_pending("a masked line reached the CPU")?;
        gic::unmask(LINE);
        let late = take_line(LINE);
        gic::mask(LINE);
        late?;
        c.succeeds(
            Call::Receive.number(),
            &[h.0, NO_WAIT],
            &interrupt_notice(20, IRQ_LABEL, 1),
        )?;
        gic::set_pending(LINE);
        c.succeeds(Call::IrqAck.number(), &[b.0], &[])?;
        take_line(LINE)?;
        c.succeeds(
            Call::Receive.number(),
            &[h.0, NO_WAIT],
            &interrupt_notice(20, IRQ_LABEL, 1),
        )
    })
}

/// A closed channel keeps its binding's line masked (spec 9): the
/// delivery posts nothing and masks the line, irq_ack fails with
/// PEER_CLOSED, and the line stays masked.
pub fn closed_channel_keeps_the_line_masked(_: &Boot) -> Result<(), &'static str> {
    with_binding(LINE, false, |c, h, b| {
        // The last handle with RECEIVE goes: the channel closes (spec 6.8).
        c.close(h)?;
        gic::set_pending(LINE);
        take_line(LINE)?;
        check(
            !gic::is_enabled(LINE),
            "a delivery into a closed channel left the line open",
        )?;
        c.fails(Call::IrqAck.number(), &[b.0], Error::PeerClosed)?;
        check(
            !gic::is_enabled(LINE) && irq_info_of(c, b)?.masked,
            "irq_ack on a closed channel opened the line",
        )
    })
}

/// The last handle to a binding masks its line and frees it at once (spec
/// 7.7, 9): before the cleanup queue runs, the line is masked, no binding
/// holds it and irq_bind of it succeeds; the portion gives the channel's
/// slot back.
pub fn released_binding_masks_and_frees_its_line(_: &Boot) -> Result<(), &'static str> {
    with_binding(LINE, false, |c, h, b| {
        let ch = channel_of(c, h)?;
        let sources = channel::sources(ch);
        c.close(b)?;
        check(
            !gic::is_enabled(LINE) && irq::bound(LINE).is_none(),
            "the last handle left the line open or bound",
        )?;
        check(
            channel::sources(ch) == sources,
            "the binding gave its slot back before its portion",
        )?;
        let r = c.insert(Object::Resource, Rights::DEVICE)?;
        let again = c.created(Call::IrqBind.number(), &[r.0, LINE.into(), h.0, 20, 0, 0]);
        if let Ok(again) = again {
            c.close(again)?;
        }
        c.close(r)?;
        again?;
        cleanup::drain();
        check(
            channel::sources(ch) == sources - 1,
            "the portion of the binding did not give the channel's slot back",
        )
    })
}

/// The table of lines is read without a lock, so a binding that its last
/// handle unbound keeps its memory until every CPU passed a quiescent point
/// (qsbr): the cleanup portion that retires it leaves it in its pool and
/// intact, and the point gives the place back.
pub fn unbound_binding_waits_for_a_quiescent_period(_: &Boot) -> Result<(), &'static str> {
    with_binding(LINE, false, |c, _, b| {
        let bindings = irq::in_use();
        c.close(b)?;
        check(
            irq::bound(LINE).is_none(),
            "the line still names the binding",
        )?;
        while cleanup::len() > 0 {
            cleanup::portion();
        }
        check(
            crate::qsbr::pending(),
            "the portion did not retire the binding",
        )?;
        check(
            irq::in_use() == bindings,
            "the binding went before a quiescent point",
        )?;
        quiesce_every_cpu()?;
        check(
            irq::in_use() == bindings - 1 && !crate::qsbr::pending(),
            "the quiescent point did not free the binding",
        )
    })
}

/// Quiescent points of this CPU until the others have passed one too (they
/// pass at their next way out of the kernel, which the retirement asked
/// for): the period of what was retired ends. 2 s at most.
fn quiesce_every_cpu() -> Result<(), &'static str> {
    let until = timer::now() + 2 * timer::frequency();
    loop {
        crate::qsbr::quiesce();
        if !crate::qsbr::pending() {
            return Ok(());
        }
        if timer::now() > until {
            return Err("the other CPUs did not reach a quiescent point");
        }
        core::hint::spin_loop();
    }
}

/// A binding keeps the shell of the process that pays for it until its
/// place goes back (spec 7.7): with the process gone to its last stage while
/// the quiescent period of its binding runs, the reclaim gives the last
/// reference to the shell, queues it, and the cleanup frees it.
pub fn last_shell_reference_comes_with_the_binding_reclaim(_: &Boot) -> Result<(), &'static str> {
    // The portions wait for a quiescent period of the other CPUs, which
    // the test would wait for itself.
    if crate::smp::cpus() > 1 {
        return Err(super::NEEDS_ONE_CPU);
    }
    let processes = process::in_use();
    let bindings = irq::in_use();
    let c = Caller::new()?;
    let made = (|| {
        let r = c.insert(Object::Resource, Rights::DEVICE)?;
        let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
        let copy = c.created(
            Call::HandleDuplicate.number(),
            &[h.0, Rights::NOTIFY.0.into(), IRQ_LABEL, 10],
        )?;
        let b = c.created(
            Call::IrqBind.number(),
            &[r.0, LINE.into(), copy.0, 20, 0, 0],
        )?;
        for handle in [b, copy, h, r] {
            c.close(handle)?;
        }
        Ok(())
    })();
    // The caller's references go, and the portions run without a quiescent
    // point (`drain` has one): the binding is retired and waits for its
    // period.
    // SAFETY: the references are the test's, and nothing uses them afterwards.
    unsafe {
        thread::release(c.thread, CAUSE);
        process::release(c.process, CAUSE);
    }
    while cleanup::len() > 0 {
        cleanup::portion();
    }
    made?;
    check(
        crate::qsbr::pending() && irq::in_use() == bindings + 1,
        "the binding did not wait for its quiescent period",
    )?;
    check(
        process::in_use() == processes + 1,
        "the shell went while its binding stood",
    )?;
    crate::qsbr::quiesce();
    cleanup::drain();
    check(
        irq::in_use() == bindings && !crate::qsbr::pending(),
        "the quiescent point did not free the binding",
    )?;
    check(
        process::in_use() == processes,
        "the reclaim did not give the last reference to the shell",
    )
}

/// The handle that the test point in `irq::deliver` closes, as the process
/// and the handle's number, while the point is armed.
static UNBIND_AT_LINE_READ: Lock<Option<(usize, u64)>> = Lock::new(None);

/// The test point after `irq::deliver` read the binding of its line without
/// a lock: it closes the armed handle, as a CPU does that unbinds the line
/// at this very moment.
pub fn line_read(_: u32) {
    let armed = UNBIND_AT_LINE_READ.lock().take();
    if let Some((process, handle)) = armed
        && let Some(process) = NonNull::new(process as *mut Process)
    {
        let _ = process::close_handle(process, Handle(handle), CAUSE);
    }
}

/// `deliver` reads the line's binding before it takes `OBJ`, and reads it
/// again under `OBJ`: when another CPU unbound the line in between, the
/// interrupt gets nothing, the binding that is still in place is not
/// touched, and the line stays masked as the unbinding left it.
pub fn line_unbound_while_delivery_waits_for_obj_gets_nothing(
    _: &Boot,
) -> Result<(), &'static str> {
    with_binding(LINE, false, |c, h, b| {
        let ch = channel_of(c, h)?;
        let sources = channel::sources(ch);
        *UNBIND_AT_LINE_READ.lock() = Some((c.process.as_ptr() as usize, b.0));
        let delivered = irq::deliver(LINE);
        let left = UNBIND_AT_LINE_READ.lock().take();
        check(left.is_none(), "the test point did not run")?;
        check(!delivered, "the interrupt of an unbound line was delivered")?;
        check(
            irq::bound(LINE).is_none() && !gic::is_enabled(LINE),
            "the line stayed bound or open",
        )?;
        check(
            channel::sources(ch) == sources,
            "the interrupt reached the channel of the unbound binding",
        )
    })
}

/// A notification in the channel's queue does not hold the line (spec
/// 9, 13.4): with the slot of a delivery queued, the last handle to the
/// binding masks the line and frees it, and irq_bind of it succeeds while
/// the slot still holds the binding; receive then takes the notification,
/// and the binding goes.
pub fn queued_notice_does_not_hold_the_line(_: &Boot) -> Result<(), &'static str> {
    with_binding(LINE, false, |c, h, b| {
        gic::set_pending(LINE);
        take_line(LINE)?;
        let bindings = irq::in_use();
        c.close(b)?;
        check(
            !gic::is_enabled(LINE) && irq::bound(LINE).is_none(),
            "a queued notification kept the line open or bound",
        )?;
        let r = c.insert(Object::Resource, Rights::DEVICE)?;
        let again = c.created(Call::IrqBind.number(), &[r.0, LINE.into(), h.0, 20, 0, 0]);
        if let Ok(again) = again {
            c.close(again)?;
        }
        c.close(r)?;
        again?;
        check(
            irq::in_use() == bindings + 1,
            "the binding went while its slot was queued",
        )?;
        c.succeeds(
            Call::Receive.number(),
            &[h.0, NO_WAIT],
            &interrupt_notice(20, IRQ_LABEL, 1),
        )
    })
}

/// An interrupt of a line no binding holds is masked and ended (spec 9):
/// the kernel stays up, and the line is neither enabled nor active.
pub fn stray_line_is_masked_and_ended(_: &Boot) -> Result<(), &'static str> {
    check(irq::bound(OTHER_LINE).is_none(), "the line has a binding")?;
    gic::unmask(OTHER_LINE);
    gic::set_pending(OTHER_LINE);
    take_line(OTHER_LINE)?;
    check(
        !gic::is_enabled(OTHER_LINE) && !gic::is_active(OTHER_LINE),
        "a stray line stayed enabled or active",
    )?;
    nothing_pending("an interrupt is pending after the stray one")
}

/// irq_bind writes the kind of trigger to GICD_ICFGR each time (spec 9):
/// bit 2n + 1 of the line is set for TRIGGER_EDGE and clear without it,
/// also when the line was edge-triggered before.
pub fn edge_flag_sets_the_trigger(_: &Boot) -> Result<(), &'static str> {
    with_binding(EDGE_LINE, true, |_, _, _| {
        check(
            gic::is_edge(EDGE_LINE),
            "an edge-triggered binding left the line level-triggered",
        )
    })?;
    with_binding(EDGE_LINE, false, |_, _, _| {
        check(
            !gic::is_edge(EDGE_LINE),
            "a level-triggered binding left the line edge-triggered",
        )
    })?;
    with_binding(LEVEL_LINE, false, |_, _, _| {
        check(
            !gic::is_edge(LEVEL_LINE),
            "a level-triggered binding made the line edge-triggered",
        )
    })
}

/// irq_bind stops at the caller's limits (spec 7.8, 9, 11): with every
/// slot of the channel taken it fails with LIMIT_REACHED before the quota,
/// with the caller's quota spent with NO_MEMORY for a page of its pool of
/// bindings, and with its table full with LIMIT_REACHED, nothing made; a
/// priority above the caller's ceiling fails with ACCESS_DENIED. A good
/// call makes a binding the caller pays for, through a channel of another
/// process. A binding made whose handle then finds no page for a new chunk
/// of the table fails with NO_MEMORY, and its line is masked and free
/// again at once.
pub fn irq_bind_checks_the_callers_limits(_: &Boot) -> Result<(), &'static str> {
    let bindings = irq::in_use();
    let c = Caller::with_ceiling(30)?;
    let result = irq_bind_cases(&c);
    c.release();
    result?;
    let c = Caller::with_limit(2 * CHUNK as u32, 30)?;
    let result = bind_without_its_handle(&c);
    c.release();
    result?;
    check(
        irq::in_use() == bindings,
        "a binding of the test stayed in its pool",
    )
}

fn irq_bind_cases(c: &Caller) -> Result<(), &'static str> {
    let n = Call::IrqBind.number();
    let r = c.insert(Object::Resource, Rights::DEVICE)?;
    // First, while the caller's pool of bindings has no page.
    let full = c.created(Call::CreateChannel.number(), &[10, 0])?;
    let refused = fill_slots(c, full).and_then(|()| {
        with_used_quota(c, || {
            c.fails(
                n,
                &[r.0, LINE.into(), full.0, 20, 0, 0],
                Error::LimitReached,
            )
        })
    });
    c.close(full)?;
    cleanup::drain();
    refused?;
    let owner = Caller::new()?;
    let result = (|| {
        let theirs = owner.created(Call::CreateChannel.number(), &[10, 0])?;
        let ch = channel_of(&owner, theirs)?;
        let h = c.insert(Object::Channel(ch), Rights::NOTIFY)?;
        let args = [r.0, LINE.into(), h.0, 20, 0, 0];
        c.fails(n, &[r.0, LINE.into(), h.0, 31, 0, 0], Error::AccessDenied)?;
        let bindings = irq::in_use();
        with_used_quota(c, || {
            c.fails(n, &args, Error::NoMemory)?;
            with_full_table(c, n, &args)
        })?;
        check(
            irq::in_use() == bindings && irq::bound(LINE).is_none(),
            "a binding that did not fit stayed",
        )?;
        let used = process::quota(c.process).used();
        let b = c.created(n, &[r.0, LINE.into(), h.0, 30, 0, 0])?;
        let paid = irq_of(c, b).map(|i| {
            irq::payer(i) == c.process && process::quota(c.process).used() == used + PAGE_SIZE
        });
        c.close(b)?;
        c.close(h)?;
        check(
            paid?,
            "the caller did not pay a page of its pool for the binding",
        )
    })();
    owner.release();
    result
}

/// irq_bind takes the lines of the GIC and no more (spec 9): the last
/// line GICD_TYPER gives, `gic::lines() - 1`, binds, and `gic::lines()`
/// fails with INVALID_ARGS, whichever the machine: 288 lines on QEMU's
/// GICv2 and GICv3, 1020 on Apple's GICv3 under HVF. The test init checks
/// the lines that every machine refuses.
pub fn irq_bind_refuses_lines_past_the_distributor(_: &Boot) -> Result<(), &'static str> {
    let lines = gic::lines();
    with_binding(lines - 1, false, |c, h, _| {
        let r = c.insert(Object::Resource, Rights::DEVICE)?;
        let past = c.fails(
            Call::IrqBind.number(),
            &[r.0, lines.into(), h.0, 20, 0, 0],
            Error::InvalidArgs,
        );
        c.close(r)?;
        past
    })
}

/// irq_bind whose binding is made, and whose handle then takes a new
/// chunk of the caller's table with no quota left for its page.
fn bind_without_its_handle(c: &Caller) -> Result<(), &'static str> {
    let r = c.insert(Object::Resource, Rights::DEVICE)?;
    let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
    // The first chunk of the table fills: the next handle takes a page.
    for _ in 2..CHUNK {
        c.insert(Object::Resource, Rights::NONE)?;
    }
    let args = [r.0, LINE.into(), h.0, 20, 0, 0];
    with_quota_left(c, PAGE_SIZE, || {
        c.fails(Call::IrqBind.number(), &args, Error::NoMemory)
    })?;
    check(
        !gic::is_enabled(LINE) && irq::bound(LINE).is_none(),
        "a binding whose handle did not go in left its line open or bound",
    )
}

// Device windows (spec 7.4, 9).

/// The page of the PL031 of QEMU `virt`, which the tests' windows show.
const RTC: u64 = 0x0901_0000;

/// A window of the caller over `pages` pages from `addr`, through a copy of
/// the system resource with DEVICE that goes afterwards.
fn window_of(c: &Caller, addr: u64, pages: u64) -> Result<(Handle, NonNull<Memory>), &'static str> {
    window_with(c, addr, pages, 0)
}

/// `window_of` with the flags of device_window_create.
fn window_with(
    c: &Caller,
    addr: u64,
    pages: u64,
    flags: u64,
) -> Result<(Handle, NonNull<Memory>), &'static str> {
    let r = c.insert(Object::Resource, Rights::DEVICE)?;
    let made = c.created(
        Call::DeviceWindowCreate.number(),
        &[r.0, addr, pages * PAGE_SIZE, flags],
    );
    c.close(r)?;
    let h = made?;
    // SAFETY: the caller's process is the test's.
    let m = unsafe { c.process.as_ref() }.lookup(h, WINDOW_RIGHTS, Object::memory);
    Ok((
        h,
        m.map_err(|_| "the handle of a window lacks WINDOW_RIGHTS")?,
    ))
}

/// mem_map shows a window as device memory (spec 7.4, [G6], [G9]): the
/// leaf descriptor of its page maps the PL031's frame with AttrIndx 1,
/// Device-nGnRE, and UXN and PXN, R or RW.
pub fn window_maps_as_device_memory(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let (h, _) = window_of(c, RTC, 1)?;
        let (t, th) = target_of(c)?;
        let result = [Access::Read, Access::ReadWrite]
            .into_iter()
            .try_for_each(|access| {
                map_whole(c, th, h, 1, USER_VA, access)?;
                let seen = process::translate(t, USER_VA);
                unmap_whole(c, th, 1, USER_VA)?;
                let (pa, desc) = seen.ok_or("the window's page does not translate")?;
                check(
                    pa == RTC && attr_index(desc) == MAIR_DEVICE && desc & (UXN | PXN) == UXN | PXN,
                    "the window's page is not device memory that never runs",
                )
            });
        c.close(th)?;
        c.close(h)?;
        release_target(t);
        result
    })
}

/// A write-combined window (abi::WINDOW_WRITE_COMBINE, kernel decision llq,
/// 2026-12-18) maps Normal Non-cacheable (AttrIndx 2) and never runs, R and
/// RW with UXN, PXN and nG; the same range without the flag keeps AttrIndx
/// 1; mem_map RX is ACCESS_DENIED; MEMORY says which kind it is in x5.
pub fn a_write_combined_window_maps_normal_nc_and_never_runs(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let (h, _) = window_with(c, RTC, 1, abi::WINDOW_WRITE_COMBINE)?;
        let (plain, _) = window_of(c, RTC, 1)?;
        let (t, th) = target_of(c)?;
        let result = (|| {
            for access in [Access::Read, Access::ReadWrite] {
                map_whole(c, th, h, 1, USER_VA, access)?;
                let seen = process::translate(t, USER_VA);
                unmap_whole(c, th, 1, USER_VA)?;
                let (pa, desc) = seen.ok_or("the window's page does not translate")?;
                check(
                    pa == RTC
                        && attr_index(desc) == MAIR_UNCACHED
                        && desc & (UXN | PXN) == UXN | PXN
                        && desc & NG != 0,
                    "the write-combined window's page is not Normal Non-cacheable that never runs",
                )?;
                map_whole(c, th, plain, 1, USER_VA, access)?;
                let seen = process::translate(t, USER_VA);
                unmap_whole(c, th, 1, USER_VA)?;
                check(
                    seen.is_some_and(|(_, d)| attr_index(d) == MAIR_DEVICE),
                    "the window without the flag stopped being Device-nGnRE",
                )?;
            }
            c.fails(
                Call::MemMap.number(),
                &[
                    th.0,
                    h.0,
                    0,
                    PAGE_SIZE,
                    USER_VA as u64,
                    Access::ReadExec.raw(),
                ],
                Error::AccessDenied,
            )?;
            let kind =
                |w: Handle| c.call(Call::ObjectInfo.number(), &[w.0, abi::INFO_MEMORY, 0])[5];
            check(
                kind(h) == abi::MEMORY_WRITE_COMBINE && kind(plain) == 0,
                "MEMORY does not tell the kind of the window",
            )
        })();
        c.close(th)?;
        c.close(h)?;
        c.close(plain)?;
        release_target(t);
        result
    })
}

/// A write-combined window over a page of the console's port is refused
/// with INVALID_ARGS and the port stays the kernel's; the same window
/// without the flag is made, as before (spec 3.2, 9).
pub fn a_write_combined_window_over_the_console_is_refused(
    boot: &Boot,
) -> Result<(), &'static str> {
    let port = boot.info.uart_pl011.ok_or("no PL011 on this machine")?.base;
    with_caller(|c| {
        let r = c.insert(Object::Resource, Rights::DEVICE)?;
        let was = crate::console::is_kernels();
        let refused = c.fails(
            Call::DeviceWindowCreate.number(),
            &[r.0, port, PAGE_SIZE, abi::WINDOW_WRITE_COMBINE],
            Error::InvalidArgs,
        );
        let kept = crate::console::is_kernels();
        c.close(r)?;
        refused?;
        check(
            was && kept,
            "the port went from the kernel with the refusal",
        )
    })
}

/// A bit of x3 of device_window_create other than WINDOW_WRITE_COMBINE is
/// INVALID_ARGS, and it is the first check: a length of 0 and a bad handle
/// do not come before it.
pub fn an_unknown_window_flag_is_refused(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let r = c.insert(Object::Resource, Rights::DEVICE)?;
        let result = [2, 1 << 63, 3].into_iter().try_for_each(|flags| {
            c.fails(
                Call::DeviceWindowCreate.number(),
                &[r.0, RTC, PAGE_SIZE, flags],
                Error::InvalidArgs,
            )?;
            c.fails(
                Call::DeviceWindowCreate.number(),
                &[0, RTC, 0, flags],
                Error::InvalidArgs,
            )
        });
        c.close(r)?;
        result
    })
}

/// A window owns no frame (spec 9): made, mapped into the caller, unmapped
/// and gone, a second time after a first that took the tables and the
/// place in the pool, it leaves the free frames and the objects in their
/// pool as they were; MEMORY counts its size and no page of frames.
pub fn window_frames_never_go(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        let round = || {
            let (w, m) = window_of(c, RTC, 1)?;
            let info = memory::info(m);
            let mapped = map_whole(c, own, w, 1, USER_VA, Access::ReadWrite)
                .and_then(|()| unmap_whole(c, own, 1, USER_VA));
            c.close(w)?;
            cleanup::drain();
            mapped?;
            check(
                info.pages == 0 && info.size == PAGE_SIZE,
                "a window owns frames or has another size",
            )
        };
        let first = round();
        let (free, objects) = (phys::free_frames(), memory::in_use());
        let second = round();
        let after = (phys::free_frames(), memory::in_use());
        c.close(own)?;
        first?;
        second?;
        check(
            after == (free, objects),
            "a window's frames or its place went back to the kernel",
        )
    })
}

/// The report of an SError names the device windows of the running process
/// (spec 7.9, process::windows): none with a page of a memory object
/// mapped, two with a window mapped twice besides, each with its address,
/// its physical address, its length and its rights, one after one of them
/// went.
pub fn windows_of_the_running_process_are_counted(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let (m, _) = make_memory(c, 1)?;
        let (w, _) = window_of(c, RTC, 1)?;
        let (t, th) = target_of(c)?;
        let counts = (|| {
            map_whole(c, th, m, 1, USER_VA, Access::ReadWrite)?;
            let none = process::device_windows(t);
            map_whole(c, th, w, 1, USER_VA + PAGE, Access::Read)?;
            map_whole(c, th, w, 1, USER_VA + 2 * PAGE, Access::ReadWrite)?;
            let two = process::device_windows(t);
            let named = process::windows(t)
                .filter(|w| {
                    (w.va == (USER_VA + PAGE) as u64 || w.va == (USER_VA + 2 * PAGE) as u64)
                        && w.pa == RTC
                        && w.len == PAGE as u64
                        && w.rights.contains(Rights::MAP_WRITE)
                })
                .count();
            check(named == 2, "a window is not named as it is mapped")?;
            unmap_whole(c, th, 1, USER_VA + PAGE)?;
            Ok((none, two, process::device_windows(t)))
        })();
        c.close(th)?;
        c.close(w)?;
        c.close(m)?;
        release_target(t);
        check(
            counts? == (0, 2, 1),
            "the windows of a process are not counted, or its memory objects are",
        )
    })
}

/// The first line of the report of an SError names the vector, with the
/// syndrome and FAR for an SError, whose FAR is not valid, and with neither
/// for a FIQ, which writes none; the windows of the running process follow.
pub fn the_report_of_an_serror_starts_with_the_syndrome(_: &Boot) -> Result<(), &'static str> {
    // The report that stops the machine decodes no syndrome of a FIQ.
    use crate::arch::exceptions::syndrome_of;
    if syndrome_of(10, 0xbe00_0011).is_some() || syndrome_of(11, 0xbe00_0011).is_none() {
        return Err("the syndrome of a FIQ or an SError is taken wrong");
    }
    with_caller(|c| {
        let (w, _) = window_of(c, RTC, 1)?;
        let (t, th) = target_of(c)?;
        let lines = (|| {
            map_whole(c, th, w, 1, USER_VA, Access::Read)?;
            // The vectors of an SError and of a FIQ from EL0.
            for (index, want) in [
                (
                    11,
                    &b"system error: EL0 serror, ESR=0xbe000011 FAR=0x1234 (FAR is not valid for an SError)"[..],
                ),
                (
                    10,
                    &b"system error: EL0 fiq, no syndrome: ESR_EL1 and FAR_EL1 are of an earlier exception"[..],
                ),
            ] {
                let mut first = Lines {
                    bytes: [0; 160],
                    len: 0,
                };
                let mut count = 0;
                let mut named = false;
                crate::arch::exceptions::system_error_lines(
                    t,
                    index,
                    0xbe00_0011,
                    0x1234,
                    &mut |line| {
                        let mut text = Lines {
                            bytes: [0; 160],
                            len: 0,
                        };
                        // A line past the buffer is cut, which the checks below see.
                        let _ = core::fmt::Write::write_fmt(&mut text, line);
                        named |= text.bytes[..text.len].starts_with(b"  window va ");
                        if count == 0 {
                            first = text;
                        }
                        count += 1;
                    },
                );
                check(
                    &first.bytes[..first.len] == want,
                    "the report does not start with its vector and syndrome",
                )?;
                check(count == 3 && named, "the window is not named after it")?;
            }
            Ok(())
        })();
        c.close(th)?;
        c.close(w)?;
        release_target(t);
        lines
    })
}

/// A line of a report, kept for a test.
struct Lines {
    bytes: [u8; 160],
    len: usize,
}

impl core::fmt::Write for Lines {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.bytes.len() - self.len);
        self.bytes[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

// The longest portions of the long calls of memory objects (spec 7.7,
// 15.3), in their worst cases, under -icount.

/// Measures the teardown portions with a process that has 11 message
/// buffers, 42 handles in transit, and 32 charged pool pages. The buffer
/// work, 64 units, takes eleven portions of the stage, one thread each, the
/// longest of them the result; the shell's 32 pages take six portions. The handles use the permanent system resource so
/// they add no unrelated object cleanup. The rows after them
/// (`threads_teardown`):
/// - end_call: the part of an end in the call (process::end) of a process
///   with abi::MAX_THREADS threads, the running one, whose kernel's
///   reference is its last, as in process_exit or a fault, and the others
///   waiting in send through the last copy of a session: the call takes
///   the running thread off and queues the process;
/// - threads_ready: the longest portion of the stage Threads of a process
///   with abi::MAX_THREADS ready threads, the kernel's reference the last
///   of each, as when a program closed its handle to a thread it made:
///   each thread goes on the cleanup queue; the longer of the threads on
///   one level and on a level each, 1-63 in turn (`Crowd::Ready`);
/// - threads_budget: the same with threads that each have a budget with no
///   event, on the levels 1-63 in turn;
/// - threads_event: the same with abi::MAX_THREADS threads of one level whose
///   budgets ran out, their events in the heap of that level, full
///   (`fill_heaps`): the costliest end of a thread for this stage; the
///   longer of that and of one such thread to three with no budget, the
///   costliest portion (`Crowd::Budgeted`);
/// - teardown_threads: the same with the senders of end_call;
/// - child_threads: the longest portion of the teardown of a parent whose
///   child has abi::MAX_THREADS such senders, its stage Stop ending the
///   child;
/// - session_buffers: the portion of the stage Buffers of 20 handles in
///   transit that are the last copies of sessions, each waking a receiver,
///   and 6 buffers whose frames merge up to the highest order
///   (session_buffers_ticks); the stage lets no reference to a thread go
///   (process::teardown, release_buffers), so the test's references to
///   them change nothing;
/// - session_handles: the longest portion of the stage Handles of a chunk
///   of the last copies of sessions, each waking a receiver, half the
///   chunk a portion (session_handles_ticks);
/// - teardown_any: the longest portion of any kind in the teardowns of the
///   rows above, the threads' own cleanup included.
///
/// The two session rows are the cases the portions are sized by
/// (BUFFERS_PORTION, HANDLES_PORTION). Every row but `threads` is compared
/// with the bound of the kernel by xtask (spec 15.3, KERNEL_B_MAX).
#[cfg(feature = "icount")]
pub fn teardown_portions_are_measured(_: &Boot) -> Result<(), &'static str> {
    let before = (process::in_use(), thread::in_use());
    let p = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no process")?;
    let mut threads = [None; 11];
    let setup = (|| {
        process::fill_measurement_pages(p, 32).map_err(|_| "no shell pages")?;
        for (i, slot) in threads.iter_mut().enumerate() {
            let t = thread::create(p, USER_VA, USER_VA, 0, 10, Policy::Fifo)
                .map_err(|_| "no thread")?;
            *slot = Some(t);
            thread::give_buffer(t, BUFFER as usize + i * PAGE).map_err(|_| "no buffer")?;
            let mut moving = [Some((Object::Resource, Rights::NONE)); 4];
            if i >= 9 {
                moving[3] = None;
            }
            // SAFETY: this stopped thread is held by the measurement and
            // has no handles in transit yet.
            unsafe { thread::set_transit(t, moving) };
        }
        Ok::<_, &'static str>(())
    })();
    if let Err(why) = setup {
        for t in threads.into_iter().flatten() {
            // SAFETY: the measurement owns the thread reference.
            unsafe { thread::release(t, CAUSE) };
        }
        // SAFETY: the measurement owns the process reference.
        unsafe { process::release(p, CAUSE) };
        cleanup::drain();
        return Err(why);
    }
    // SAFETY: the measurement owns the process reference.
    unsafe { process::end(p, ProcessState::Killed, CAUSE) };
    for _ in 0..128 {
        if process::measurement_stage(p) == Stage::Buffers {
            break;
        }
        cleanup::portion();
    }
    check(
        process::measurement_stage(p) == Stage::Buffers,
        "the teardown did not reach buffers",
    )?;
    let mut buffers = 0;
    for _ in 0..12 {
        if process::measurement_stage(p) != Stage::Buffers {
            break;
        }
        let start = timer::now();
        cleanup::portion();
        buffers = buffers.max(timer::now() - start);
    }
    check(
        process::measurement_stage(p) == Stage::Mappings,
        "eleven buffers and 42 handles did not fit eleven portions",
    )?;
    for t in threads.into_iter().flatten() {
        // SAFETY: the measurement owns the thread reference; the process
        // has already taken each buffer and its transit handles.
        unsafe { thread::release(t, CAUSE) };
    }
    cleanup::drain();
    check(
        process::measurement_stage(p) == Stage::Shell,
        "the teardown did not reach its shell",
    )?;
    // SAFETY: the measurement's last process reference queues the shell.
    unsafe { process::release(p, CAUSE) };
    let start = timer::now();
    cleanup::portion();
    let shell = timer::now() - start;
    cleanup::drain();
    let (mut session_buffers, mut session_handles) = (0, 0);
    for kind in [Receivers::Plain, Receivers::Idle, Receivers::Debt] {
        let before = crate::obj::swap_hold(crate::obj::CLEAN_SESSION, 0);
        let thread = thread_transit_hold(kind)?;
        let close = close_transit_hold(kind, abi::MESSAGE_HANDLES)?;
        let close3 = close_transit_hold(kind, 3)?;
        let dropped = dropped_message_hold(kind)?;
        let buffers = session_buffers_ticks(kind)?;
        let handles = session_handles_ticks(kind)?;
        // The portions of the sessions whose CLIENT_GONE waited.
        let session = crate::obj::swap_hold(crate::obj::CLEAN_SESSION, 0);
        crate::obj::swap_hold(crate::obj::CLEAN_SESSION, before.max(session));
        kprintln!(
            "release holds: {kind:?} thread={thread} close={close} close3={close3} dropped={dropped} session={session} buffers={} handles={}",
            buffers.1,
            handles.1
        );
        if kind == Receivers::Plain {
            (session_buffers, session_handles) = (buffers.0, handles.0);
        }
    }
    lone_buffer_thread_clean()?;
    let (_, one_level, any_one, chunks_one) =
        threads_teardown(Crowd::Ready { spread: false }, false)?;
    let (_, spread, any_spread, chunks_spread) =
        threads_teardown(Crowd::Ready { spread: true }, false)?;
    let budgets = crate::budget::in_use();
    let places = timers::in_use();
    let (_, budgeted, any_budgeted, chunks_budgeted) = threads_teardown(
        Crowd::Budgeted {
            spent: false,
            step: 1,
        },
        false,
    )?;
    let (_, every, any_every, chunks_every) = threads_teardown(
        Crowd::Budgeted {
            spent: true,
            step: 1,
        },
        false,
    )?;
    let (_, mixed, any_mixed, chunks_mixed) = threads_teardown(
        Crowd::Budgeted {
            spent: true,
            step: 4,
        },
        false,
    )?;
    let event = every.max(mixed);
    let ready = one_level.max(spread);
    let (end_call, senders, any_senders, chunks_senders) = threads_teardown(Crowd::Senders, false)?;
    let (_, child, any_child, chunks_child) = threads_teardown(Crowd::Senders, true)?;
    let any = any_one
        .max(any_spread)
        .max(any_senders)
        .max(any_child)
        .max(any_budgeted)
        .max(any_every)
        .max(any_mixed);
    // 12 units a portion: 128 ready threads, or 127 senders of 2 units, or
    // 128 threads with a budget of 2 units, or an event of 9 a portion, or
    // one event and three plain threads of 12.
    check(
        (crate::budget::in_use(), timers::in_use()) == (budgets, places),
        "a budget or a place of a timer of the measurements stayed",
    )?;
    kprintln!("threads ready ticks: one_level={one_level} spread={spread}");
    kprintln!(
        "teardown portions ticks: buffers={buffers} shell={shell} end_call={end_call} threads_ready={ready} threads_budget={budgeted} threads_event={event} teardown_threads={senders} child_threads={child} session_buffers={session_buffers} session_handles={session_handles} teardown_any={any} threads={}",
        abi::MAX_THREADS
    );
    // The counts come after the line of the rows, which the breaks of the
    // weights are judged by.
    check(
        (chunks_one, chunks_spread) == (11, 11),
        "the stage Threads did not take 11 portions of ready threads",
    )?;
    check(
        (chunks_senders, chunks_child, chunks_budgeted) == (22, 22, 22),
        "the stage Threads did not take 22 portions of senders or budgets",
    )?;
    check(
        (chunks_every, chunks_mixed) == (128, 32),
        "the stage Threads did not take 128 portions of events, or 32 with plain threads",
    )?;
    check(
        (process::in_use(), thread::in_use()) == before,
        "the measured teardown kept a process or thread",
    )
}

/// The calls of upcalls and of a request's identity (spec 11) in their
/// costliest cases, in ticks of their dispatch under -icount, which also
/// gives them their rows of `call maximum ticks` (spec 15.3):
/// - interrupt: thread_interrupt of a thread waiting in send through the
///   last copy of a session, with four handles in transit, each the last
///   copy of a session whose receiver waits (Listeners): the wait's copy
///   posts CLIENT_GONE, and each handle wakes a receiver;
/// - bind, control: thread_upcall_bind of an entry, and the longest of
///   thread_upcall_control Enable and Take;
/// - request: thread_upcall_request of a thread waiting in send as the
///   interrupted one does, its entry enabled: the request ends the wait
///   as thread_interrupt does;
/// - return: thread_upcall_return of the whole context from the buffer,
///   FP and SIMD registers included.
///
/// The test prints them in one line, `upcall ticks: interrupt=... bind=...
/// control=... request=... return=...`, which xtask shows;
/// no number fails it (spec 15.3).
#[cfg(feature = "icount")]
pub fn upcall_calls_are_measured(_: &Boot) -> Result<(), &'static str> {
    let counts = (
        thread::in_use(),
        process::in_use(),
        channel::in_use(),
        session::in_use(),
    );
    for call in [
        Call::ThreadInterrupt,
        Call::ThreadUpcallBind,
        Call::ThreadUpcallControl,
        Call::ThreadUpcallRequest,
        Call::ThreadUpcallReturn,
    ] {
        syscall::clear_call_maximum(call.number());
    }
    let mut l = Listeners::new(2 * abi::MESSAGE_HANDLES)?;
    let other = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no process");
    let result = other.and_then(|other| {
        let mut threads = [None; 2];
        let result = with_caller(|c| upcall_calls(c, other, &mut l, &mut threads));
        for t in threads.into_iter().flatten() {
            // SAFETY: the test's reference goes, and the kernel's first.
            unsafe {
                sched::exit(t, CAUSE);
                thread::release(t, CAUSE);
            }
        }
        // SAFETY: the test's reference goes.
        unsafe { process::release(other, CAUSE) };
        cleanup::drain();
        result
    });
    l.release();
    result?;
    let maxima = syscall::call_maxima();
    let ticks = |call: Call| maxima[call.number() as usize];
    kprintln!(
        "upcall ticks: interrupt={} bind={} control={} request={} return={}",
        ticks(Call::ThreadInterrupt),
        ticks(Call::ThreadUpcallBind),
        ticks(Call::ThreadUpcallControl),
        ticks(Call::ThreadUpcallRequest),
        ticks(Call::ThreadUpcallReturn),
    );
    check(
        (
            thread::in_use(),
            process::in_use(),
            channel::in_use(),
            session::in_use(),
        ) == counts,
        "a thread, a process, a channel or a session of the measurements stayed",
    )
}

/// process_kill with a level below the caller's priority under -icount
/// (spec 7.7, 11): the caller at 10 kills a child with a running thread at
/// level 1, and the call returns once the part in the call is done, its
/// teardown left in the cleanup queue (its stage Threads at S). The test prints the call's ticks, `process kill
/// ticks: level=...`, which xtask records; no number fails it (spec 15.3).
#[cfg(feature = "icount")]
pub fn process_kill_with_a_level_is_measured(_: &Boot) -> Result<(), &'static str> {
    let counts = (thread::in_use(), process::in_use());
    syscall::clear_call_maximum(Call::ProcessKill.number());
    let result = with_caller(|c| {
        let child = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no child")?;
        let made = running(child).and_then(|t| {
            let h = c.insert(Object::Process(child), Rights::MANAGE)?;
            let killed = c.succeeds(Call::ProcessKill.number(), &[h.0, 1], &[]);
            let queued = cleanup::len() > 0;
            c.close(h)?;
            // SAFETY: the test's reference to the thread goes; the kill
            // took the kernel's.
            unsafe { thread::release(t, CAUSE) };
            killed?;
            check(queued, "the teardown did not wait in the cleanup queue")
        });
        // SAFETY: the test's reference goes.
        unsafe { process::release(child, CAUSE) };
        cleanup::drain();
        made
    });
    let ticks = syscall::call_maxima()[Call::ProcessKill.number() as usize];
    kprintln!("process kill ticks: level={ticks}");
    result?;
    check(
        ticks > 0 && (thread::in_use(), process::in_use()) == counts,
        "process_kill was not timed, or a thread or a process stayed",
    )
}

/// What `upcall_calls_are_measured` builds and calls for the caller `c`:
/// the threads it waits on go into `threads`, two senders of `other`'s,
/// for the caller to end.
#[cfg(feature = "icount")]
fn upcall_calls(
    c: &Caller,
    other: NonNull<Process>,
    l: &mut Listeners,
    threads: &mut [Option<NonNull<Thread>>; 2],
) -> Result<(), &'static str> {
    // Every thread waits before any wakes, so that each new one is what
    // the scheduler picks.
    let target = sender_in_transit(other, l, abi::MESSAGE_HANDLES, &mut threads[0])?;
    // SAFETY: the thread is the test's and waits.
    let upcall = unsafe { &mut (*target.as_ptr()).upcall };
    upcall.bind(USER_VA as u64).map_err(|_| "bind failed")?;
    upcall
        .control(abi::UpcallControl::Enable, 0, 0)
        .map_err(|_| "enable failed")?;
    sender_in_transit(other, l, 0, &mut threads[1])?;
    let thread_handle =
        |t: Option<NonNull<Thread>>| c.insert(Object::Thread(t.expect("a thread")), Rights::MANAGE);
    // A handle to a thread of the caller's own process would hold that
    // process: each goes once its call is made.
    let interrupted = thread_handle(threads[1])?;
    let result = c.succeeds(Call::ThreadInterrupt.number(), &[interrupted.0], &[]);
    c.close(interrupted)?;
    result?;
    check(
        l.woken() == abi::MESSAGE_HANDLES,
        "the interrupt did not let the handles in transit go",
    )?;
    let requested = thread_handle(threads[0])?;
    let result = c.succeeds(Call::ThreadUpcallRequest.number(), &[requested.0], &[]);
    c.close(requested)?;
    result?;
    check(
        l.woken() == 2 * abi::MESSAGE_HANDLES,
        "the request did not let the handles in transit go",
    )?;

    thread::give_buffer(c.thread, BUFFER as usize).map_err(|_| "no buffer")?;
    c.succeeds(Call::ThreadUpcallBind.number(), &[USER_VA as u64], &[])?;
    let control = Call::ThreadUpcallControl.number();
    c.succeeds(control, &[abi::UpcallControl::Enable.raw()], &[1, 0, 0])?;
    let mut t = c.thread;
    // SAFETY: the caller's thread is the test's and never runs.
    let upcall = unsafe { &mut t.as_mut().upcall };
    upcall.request().map_err(|_| "no request")?;
    let pc = (USER_VA + PAGE) as u64;
    check(
        upcall.prepare(pc, 0, 0, || false) == Some(USER_VA as u64),
        "the caller's thread did not enter its handler",
    )?;
    c.succeeds(control, &[abi::UpcallControl::Take.raw()], &[1, pc, 0, 0])?;
    let mut context = [0u64; 102];
    for (i, w) in context.iter_mut().enumerate() {
        *w = 0xC0DE_0000 + i as u64;
    }
    context[31] = 0x80_1000;
    context[32] = pc;
    context[33] = 0;
    context[35] = BUFFER;
    context[100] = 0;
    context[101] = 0;
    thread::write_words(c.thread, abi::UPCALL_CONTEXT_OFFSET, &context);
    c.call(Call::ThreadUpcallReturn.number(), &[]);
    // SAFETY: as above.
    let regs = unsafe { &c.thread.as_ref().regs };
    check(
        regs.x[..31] == context[..31] && regs.elr == pc && regs.sp == 0x80_1000,
        "thread_upcall_return did not restore the context",
    )
}

/// A new thread of `other` that waits in send through the last copy of a
/// session of a channel of `other`, four handles in transit, each the last
/// copy of session `first` and up of `l`, whose receivers wait: what
/// thread_interrupt lets go of is the most. The thread goes into `slot`.
#[cfg(feature = "icount")]
fn sender_in_transit(
    other: NonNull<Process>,
    l: &mut Listeners,
    first: usize,
    slot: &mut Option<NonNull<Thread>>,
) -> Result<NonNull<Thread>, &'static str> {
    let queue = owned_channel(other)?;
    let via =
        session::create(other, queue, first as u64 + 1, FIRE_LEVEL).map_err(|_| "no session")?;
    let sent = running(other).and_then(|t| {
        *slot = Some(t);
        let mut values = [0; abi::MESSAGE_HANDLES];
        for (i, v) in values.iter_mut().enumerate() {
            let rights = Rights::NOTIFY | Rights::TRANSFER;
            let s = l.copy(first + i, rights);
            let h = process::insert_handle(other, Object::Session(s), rights);
            // SAFETY: the copy `copy` handed over goes; the handle, if it
            // went in, holds the session.
            unsafe { session::release(s, rights, CAUSE) };
            *v = h.map_err(|_| "a handle did not go in")?.0;
        }
        let desc =
            Desc::from_send((abi::MESSAGE_HANDLES as u64) << abi::HANDLES_SHIFT).expect("a send");
        let sent = channel::send(t, Via::Session(via), desc, &values);
        check(sent == Ok(None), "the sender did not wait in the queue")?;
        Ok(t)
    });
    // SAFETY: the reference `create` handed out goes; the request, if it
    // waits, holds the session.
    unsafe { session::unref(via, CAUSE) };
    sent
}

/// What the abi::MAX_THREADS threads of `threads_teardown` do when their
/// process ends.
#[cfg(feature = "icount")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Crowd {
    /// Each is ready, the kernel's reference its last; all at 10, or with
    /// `spread` on the levels 1-63 in turn, so that a thread that leaves
    /// is more often the last of its level and clears its bit.
    Ready { spread: bool },
    /// Each is ready and has a budget of the service, whose last reference the
    /// binding holds. Not `spent`: the threads on the levels 1-63 in turn, no
    /// budget with an event. `spent`: all at FIRE_LEVEL, each budget used up,
    /// its event in the heap of that level, which the system's timers fill
    /// (`fill_heaps`); the newest thread, which the stage takes first, ran out
    /// first, so each thread that leaves takes the root of the heap away.
    /// Each `step`-th thread has a budget, the first made among them: with
    /// `step` 4 a portion takes one thread with an event and three with no
    /// budget, the longest it can be.
    Budgeted { spent: bool, step: usize },
    /// The newest runs, as the caller of process_exit or a faulting thread
    /// does; each other waits in send through a session of a channel of its
    /// own of a service, the only copy of which its request holds. The
    /// kernel's reference, held through the run or the wait, is the last of
    /// each: leaving the channel's queue, a sender lets the copy go, which
    /// posts CLIENT_GONE into the channel (session::release); no receiver
    /// waits there to wake, since the queue held the request. A channel for
    /// each costs some 250 ticks more than one channel for all.
    Senders,
}

/// A process with abi::MAX_THREADS threads as `crowd` says ends, or its
/// parent does when `as_child`, and its whole teardown runs: the ticks of
/// process::end, and of the longest portion while the process was at its
/// stage Threads. Each portion of the teardown, of the processes and of
/// the threads, and of the longest portion of the whole teardown, the
/// threads' own cleanup included (KERNEL_STATS x5).
#[cfg(feature = "icount")]
fn threads_teardown(crowd: Crowd, as_child: bool) -> Result<(u64, u64, u64, u64), &'static str> {
    let service =
        process::create_root(QUOTA, 2 * abi::MAX_THREADS, CEILING).map_err(|_| "no service")?;
    let parent = if as_child {
        Some(process::create_root(QUOTA, 16, CEILING).map_err(|_| "no parent")?)
    } else {
        None
    };
    let made = match parent {
        Some(parent) => process::create_child(parent, QUOTA / 4, 16, CEILING),
        None => process::create_root(QUOTA, 16, CEILING),
    };
    let took = made.map_err(|_| "no process").and_then(|p| {
        let mut payers = [None; FIRE_PAYERS];
        let took = match crowd {
            Crowd::Budgeted { spent, step } => {
                fill_budgets(p, service, spent, step).and_then(|()| {
                    if spent {
                        fill_heaps(service, &mut payers)
                    } else {
                        Ok(())
                    }
                })
            }
            _ => fill_crowd(p, service, crowd),
        };
        let took = took.and_then(|()| {
            cleanup::take_longest();
            let start = timer::now();
            // SAFETY: the test holds the process or its parent; their
            // threads do not run while the kernel measures.
            unsafe { process::end(parent.unwrap_or(p), ProcessState::Killed, CAUSE) };
            let end_call = timer::now() - start;
            let mut threads = 0;
            let mut chunks = 0;
            for _ in 0..1024 {
                if cleanup::top().is_none() {
                    break;
                }
                let at_threads = process::measurement_stage(p) == Stage::Threads;
                let start = timer::now();
                cleanup::portion();
                if at_threads {
                    threads = threads.max(timer::now() - start);
                    chunks += 1;
                }
            }
            check(cleanup::top().is_none(), "the teardown did not end")?;
            Ok((end_call, threads, cleanup::take_longest(), chunks))
        });
        for p in payers.into_iter().flatten() {
            // SAFETY: the measurement owns the payer's reference; its timers
            // go with its handles.
            unsafe { process::release(p, CAUSE) };
        }
        // SAFETY: the measurement owns the process reference.
        unsafe { process::release(p, CAUSE) };
        took
    });
    if let Some(parent) = parent {
        // SAFETY: the measurement owns the parent's reference.
        unsafe { process::release(parent, CAUSE) };
    }
    cleanup::drain();
    // SAFETY: the measurement owns the service's reference.
    unsafe { process::release(service, CAUSE) };
    cleanup::drain();
    took
}

/// abi::MAX_THREADS threads of `p` as `crowd` says, senders through
/// sessions of channels of `service`.
#[cfg(feature = "icount")]
fn fill_crowd(
    p: NonNull<Process>,
    service: NonNull<Process>,
    crowd: Crowd,
) -> Result<(), &'static str> {
    (0..abi::MAX_THREADS).try_for_each(|i| {
        if let Crowd::Ready { spread } = crowd {
            let level = if spread { 1 + (i % 63) as u8 } else { 10 };
            let t = thread::create(p, USER_VA, USER_VA, 0, level, Policy::Fifo)
                .map_err(|_| "no thread")?;
            let started = thread::start(t);
            // SAFETY: the measurement's reference goes; a started thread is
            // the kernel's, whose reference is then the last.
            unsafe { thread::release(t, CAUSE) };
            return started.map_err(|_| "a thread did not start");
        }
        let t = running(p)?;
        if i + 1 == abi::MAX_THREADS {
            // SAFETY: the measurement's reference goes; the kernel's, held
            // while the thread runs, is then the last.
            unsafe { thread::release(t, CAUSE) };
            return Ok(());
        }
        let c = owned_channel(service);
        let s = c.and_then(|c| {
            session::create(service, c, u64::from(i) + 1, FIRE_LEVEL).map_err(|_| "no session")
        });
        let sent = s.map(|s| {
            let sent = channel::send(t, Via::Session(s), Desc::from_send(0).expect("a send"), &[]);
            // SAFETY: the reference `create` handed out goes; the request,
            // if it waits, holds the session.
            unsafe { session::unref(s, CAUSE) };
            sent
        });
        // SAFETY: the measurement's reference goes; the kernel's, held
        // through the wait, is then the last.
        unsafe { thread::release(t, CAUSE) };
        check(sent? == Ok(None), "a sender did not wait in the queue")
    })
}

/// abi::MAX_THREADS ready threads of `p`, each with a budget of `service`
/// (`Crowd::Budgeted`).
#[cfg(feature = "icount")]
fn fill_budgets(
    p: NonNull<Process>,
    service: NonNull<Process>,
    spent: bool,
    step: usize,
) -> Result<(), &'static str> {
    let mut threads = [None; abi::MAX_THREADS as usize];
    let mut budgets = [None; abi::MAX_THREADS as usize];
    let made = (0..threads.len()).try_for_each(|i| {
        let level = if spent {
            FIRE_LEVEL
        } else {
            1 + (i % 63) as u8
        };
        let t =
            thread::create(p, USER_VA, USER_VA, 0, level, Policy::Fifo).map_err(|_| "no thread")?;
        threads[i] = Some(t);
        if i % step != 0 {
            return Ok(());
        }
        // 100 us for each second: no replenishment comes due during the test.
        let second = timer::frequency();
        let b = crate::budget::create(service, 0, second / 10_000, second, 1, 4, None)
            .map_err(|_| "no budget")?;
        budgets[i] = Some(b);
        let _section = crate::obj::lock();
        crate::budget::bind(t, b).map_err(|_| "a budget did not bind")
    });
    let made = made.and_then(|()| {
        // The threads with a budget start and run first: one with none would
        // keep the CPU. The newest of them runs out first.
        let budgeted = || {
            let all = threads.iter().zip(&budgets).rev();
            all.filter_map(|(t, b)| b.and(*t))
        };
        for t in budgeted() {
            thread::start(t).map_err(|_| "a thread did not start")?;
        }
        if spent {
            for t in budgeted() {
                // SAFETY: the scheduler's threads are alive.
                let picked = sched::locked(|k| unsafe { k.s.pick(timer::now(), None) });
                check(
                    matches!(picked, kcore::sched::Decision::Run(r) if r == t),
                    "a thread did not run",
                )?;
                // 125 us on, past the budget.
                let at = timer::now() + timer::frequency() / 8_000;
                // SAFETY: as above.
                sched::locked(|k| unsafe { k.s.tick(at) });
            }
            check(
                budgets
                    .iter()
                    .flatten()
                    .all(|&b| crate::budget::entry_deadline(b).is_some()),
                "a budget that ran out has no event in the heap",
            )?;
        }
        for (t, b) in threads.iter().zip(&budgets).rev() {
            if let (Some(t), None) = (t, b) {
                thread::start(*t).map_err(|_| "a thread did not start")?;
            }
        }
        Ok(())
    });
    for t in threads.into_iter().flatten() {
        // SAFETY: the measurement's reference goes; a started thread is the
        // kernel's, whose reference is then the last.
        unsafe { thread::release(t, CAUSE) };
    }
    for b in budgets.into_iter().flatten() {
        // SAFETY: the reference `create` handed out goes.
        unsafe { crate::budget::release(b, CAUSE) };
    }
    made
}

/// The heaps as full as the system lets them be: one timer of `owner` at each
/// level but FIRE_LEVEL, and every place the system has left at FIRE_LEVEL, in
/// timers of `payers`, all due long after the test ends.
#[cfg(feature = "icount")]
fn fill_heaps(
    owner: NonNull<Process>,
    payers: &mut [Option<NonNull<Process>>; FIRE_PAYERS],
) -> Result<(), &'static str> {
    let far = timer::now() + 1_000_000_000;
    // A channel has MAX_SLOTS places for its sources: several.
    let mut channels = [None; HEAP_CHANNELS];
    for ch in &mut channels {
        *ch = Some(owned_channel(owner)?);
    }
    let channels = channels.map(|ch| ch.expect("a channel"));
    let levels = owned_channel(owner)?;
    for l in 0..kcore::timer::LEVELS as u8 {
        if l + 1 != FIRE_LEVEL {
            held_timer(owner, levels, l + 1, 2 * far + u64::from(l))?;
        }
    }
    let mut n = 0;
    for payer in payers.iter_mut() {
        let p = process::create_root(QUOTA, 256, CEILING).map_err(|_| "no payer")?;
        *payer = Some(p);
        for _ in 0..abi::MAX_TIMERS {
            if timers::in_use() + crate::budget::in_use() == abi::MAX_SYSTEM_TIMERS as usize {
                return Ok(());
            }
            held_timer(
                p,
                channels[n as usize % channels.len()],
                FIRE_LEVEL,
                far + n,
            )?;
            n += 1;
        }
    }
    Err("the payers could not fill the system's places")
}

/// The sections that wake several threads under one hold of OBJ, with and
/// without time budgets (spec 7.7, #1325). Each line `wake <section> ticks`
/// gives the longest portion that wakes, in instructions under -icount, of
/// one section: the stage Replies of a teardown, the continuation of a
/// suspended process, the stage Close of a channel with queued senders and
/// with waiting receivers, and the firing of timers into waiting receivers.
/// The firing takes its entries out of the heap outside OBJ: its line gives
/// the longest hold of OBJ, read from the lock's counter, and the stage
/// Replies gives both (`wake replies holds ticks`). xtask judges those two by
/// the hold.
/// `none`: the threads have no budget; `idle`: an idle budget each; `armed`:
/// each budget ran out before the wait and its replenishment is due, the
/// event in a full heap of timers; `debt`: each waiter ran and blocked three
/// times within one period, so its budget holds four replenishments, and owes
/// a usage just under two budgets, so the wake takes the most passes of
/// Budget_Check and arms an event; `single`: budgets of one
/// replenishment, whose every block moves the whole chunk a period on, so
/// the wake arms an event with no debt. A receiver owes nothing, and a
/// parked thread waits for no reply, so those rows print `debt=0`.
#[cfg(feature = "icount")]
pub fn wake_sections_are_measured(_: &Boot) -> Result<(), &'static str> {
    for (name, woke, debt) in [
        ("replies", Woke::Replies, true),
        ("continuation", Woke::Continuation, false),
        ("close_send", Woke::CloseSenders, true),
        ("close_receive", Woke::CloseReceivers, false),
        ("fire", Woke::Fire, false),
    ] {
        let mut took = [(0, 0); 6];
        for (kind, place) in (0..).zip(&mut took) {
            if (kind == 3 && !debt) || (kind == 5 && woke != Woke::Fire) {
                continue;
            }
            *place = woken_section(woke, kind)?;
        }
        let [ticks, holds] = [took.map(|t| t.0), took.map(|t| t.1)];
        let print = |what: &str, [none, idle, armed, owed, single, beside]: [u64; 6]| {
            kprintln!(
                "wake {name}{what} ticks: none={none} idle={idle} armed={armed} debt={owed} single={single} beside={beside}"
            );
        };
        // The firing's portion takes its entries out of the heap outside OBJ.
        match woke {
            Woke::Fire => print("", holds),
            Woke::Replies => {
                print("", ticks);
                print(" holds", holds);
            }
            _ => print("", ticks),
        }
    }
    Ok(())
}

/// The section of `woken_section`.
#[cfg(feature = "icount")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Woke {
    Replies,
    Continuation,
    CloseSenders,
    CloseReceivers,
    Fire,
}

/// The longest portion that wakes threads of a crowd of 32 (`Fire`: of
/// FIRE_PORTION). `kind` 0: no budget; 1: an idle budget each; 2: each
/// budget used up and its replenishment due, the event in a full heap;
/// 3: each client holds four replenishments and owes a usage just under two
/// budgets, so the wake arms an event;
/// 4: a budget of one replenishment each, and a full heap; 5 (`Fire`): one
/// receiver as in 4, and a budget event of another thread due before its
/// timer, so that one portion fires both.
#[cfg(feature = "icount")]
fn woken_section(woke: Woke, kind: u8) -> Result<(u64, u64), &'static str> {
    const WOKE: usize = 32;
    let counts = (
        process::in_use(),
        thread::in_use(),
        channel::in_use(),
        crate::budget::in_use(),
        timers::in_use(),
    );
    let crowd = match (woke, kind) {
        (Woke::Fire, 5) => 1,
        (Woke::Fire, _) => WOKEN,
        _ => WOKE,
    };
    // The thread of kind 5 whose budget event fires beside the timer, after
    // the crowd in `threads` and `budgets`.
    let beside = usize::from(kind == 5);
    let service = process::create_root(QUOTA, 512, CEILING).map_err(|_| "no service")?;
    let server = process::create_root(QUOTA, 64, CEILING).map_err(|_| "no server")?;
    let clients = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no clients")?;
    let mut payers = [None; FIRE_PAYERS];
    let mut threads = [None; WOKE];
    let mut budgets = [None; WOKE];
    let mut r = None;
    let took = (|| {
        let second = timer::frequency();
        let period = if kind >= 2 { second / 20 } else { second };
        // The heaviest first portion the weights admit, for the wakes that
        // put an event in (kinds 3 and 4): such threads first, then plain
        // ones up to the portion, 2 and 10 of the 32 units, 2 and 2 of the 8
        // units of the stage Close.
        let plain = match woke {
            Woke::Replies | Woke::Continuation => 2..12,
            Woke::CloseSenders | Woke::CloseReceivers => 2..4,
            Woke::Fire => 0..0,
        };
        // The budgets and the timers first: they take places of the
        // timers' table.
        for (i, b) in budgets
            .iter_mut()
            .enumerate()
            .take(if kind == 0 { 0 } else { crowd + beside })
            .filter(|(i, _)| kind < 3 || !plain.contains(i))
        {
            *b = Some(
                crate::budget::create(
                    clients,
                    0,
                    second / 10_000,
                    if i == crowd { second / 1_000 } else { period },
                    1,
                    if kind >= 4 && i < crowd { 1 } else { 4 },
                    None,
                )
                .map_err(|_| "no budget")?,
            );
        }
        let far = timer::now() + 1_000_000_000;
        let mut channels = [None; WOKEN];
        let mut early = [None; WOKEN];
        if woke == Woke::Fire {
            for i in 0..WOKEN {
                let ch = owned_channel(server)?;
                channels[i] = Some(ch);
                early[i] = Some(held_timer(server, ch, FIRE_LEVEL, far)?);
            }
        }
        if kind >= 2 {
            fill_heaps(service, &mut payers)?;
        }
        let ch = owned_channel(server)?;
        if woke == Woke::Replies {
            r = Some(waiting(server, ch)?);
        }
        let mut last = 0;
        for i in 0..crowd {
            let t = thread::create(clients, USER_VA, USER_VA, 0, FIRE_LEVEL, Policy::Fifo)
                .map_err(|_| "no thread")?;
            threads[i] = Some(t);
            if let Some(b) = budgets[i] {
                let _section = crate::obj::lock();
                crate::budget::bind(t, b).map_err(|_| "a budget did not bind")?;
            }
            thread::start(t).map_err(|_| "a thread did not start")?;
            if woke != Woke::Continuation || kind == 2 {
                pick(t)?;
            }
            if kind == 3 && budgets[i].is_some() {
                short_runs(t)?;
            }
            if kind == 2 {
                let at = timer::now() + second / 8_000;
                // SAFETY: the scheduler's threads are alive.
                sched::locked(|k| unsafe { k.s.tick(at) });
                let b = budgets[i].unwrap();
                last = crate::budget::entry_deadline(b).ok_or("no event")?;
                if woke != Woke::Continuation {
                    pick(t)?;
                }
            }
            match woke {
                Woke::Replies => {
                    let r = r.expect("a receiver");
                    let sent = channel::send(t, Via::Channel(ch), Desc::from_send(0).unwrap(), &[]);
                    check(sent == Ok(Some(r)), "the receiver did not take the request")?;
                    pick(r)?;
                    check(
                        channel::receive(r, ch, true).is_ok(),
                        "the receiver did not wait",
                    )?;
                }
                Woke::CloseSenders => {
                    let sent = channel::send(t, Via::Channel(ch), Desc::from_send(0).unwrap(), &[]);
                    check(sent == Ok(None), "a sender did not wait in the queue")?;
                }
                Woke::CloseReceivers => {
                    channel::receive(t, ch, true).map_err(|_| "a receiver did not wait")?;
                }
                Woke::Fire => {
                    let own = channels[i].expect("a channel");
                    channel::receive(t, own, true).map_err(|_| "a receiver did not wait")?;
                }
                Woke::Continuation => {}
            }
            if kind == 3 && budgets[i].is_some() {
                // The wake settles the debt over every replenishment the
                // budget holds, the most passes of Budget_Check: a usage
                // just under two budgets.
                check(
                    replenishments(t) == kcore::budget::MAX_REPLENISHMENTS,
                    "a waiter holds too few replenishments",
                )?;
                let _section = crate::obj::lock();
                // SAFETY: the thread is alive and waits.
                sched::locked(|k| unsafe { k.s.owe(t, second / 10_000 * 199 / 100, true) });
            }
        }
        if woke == Woke::Continuation {
            process::control(clients, true, CAUSE).map_err(|_| "stop failed")?;
            park_crowd(crowd)?;
        }
        if kind == 5 {
            let t = thread::create(clients, USER_VA, USER_VA, 0, FIRE_LEVEL, Policy::Fifo)
                .map_err(|_| "no thread")?;
            threads[crowd] = Some(t);
            let b = budgets[crowd].expect("a budget");
            {
                let _section = crate::obj::lock();
                crate::budget::bind(t, b).map_err(|_| "a budget did not bind")?;
            }
            thread::start(t).map_err(|_| "a thread did not start")?;
            pick(t)?;
            let at = timer::now() + second / 8_000;
            // SAFETY: the scheduler's threads are alive.
            sched::locked(|k| unsafe { k.s.tick(at) });
            last = crate::budget::entry_deadline(b).ok_or("no event")?;
        }
        if woke == Woke::Fire {
            // The timers come due before the budgets' events, but for kind
            // 5: there the budget's event comes first.
            let at = if kind == 5 {
                last + 1_000
            } else {
                timer::now() + 100_000
            };
            for (n, t) in early.into_iter().flatten().enumerate() {
                timers::set(t, at + n as u64, CAUSE).map_err(|_| "a timer was not armed")?;
            }
            while timer::now() <= at + 200 {}
        }
        while timer::now() <= last + second / 1_000 {}
        let waiting_now = || {
            threads
                .iter()
                .flatten()
                .filter(|&&t| thread::waits(t))
                .count()
        };
        // The longest hold of the kind the section is of, from the lock's own
        // counter: the firing and the stage Replies are judged by it.
        let held_kind = if woke == Woke::Fire {
            crate::obj::CLEAN_FIRE
        } else {
            crate::obj::CLEAN_PROCESS
        };
        let held = crate::obj::swap_hold(held_kind, 0);
        let took = if woke == Woke::Continuation {
            process::control(clients, false, CAUSE).map_err(|_| "continue failed")?;
            let mut took = 0;
            while cleanup::top().is_some() {
                let start = timer::now();
                cleanup::portion();
                took = took.max(timer::now() - start);
            }
            took
        } else {
            match woke {
                Woke::Fire => timers::expire(timer::now()),
                _ => {
                    // SAFETY: the measurement holds the process.
                    unsafe { process::end(server, ProcessState::Killed, CAUSE) };
                }
            }
            check(waiting_now() == crowd, "a thread woke before its portion")?;
            let mut took = 0;
            for _ in 0..256 {
                if cleanup::top().is_none() {
                    break;
                }
                let before = waiting_now();
                let start = timer::now();
                cleanup::portion();
                let spent = timer::now() - start;
                if waiting_now() < before {
                    took = took.max(spent);
                }
            }
            check(waiting_now() == 0, "a thread did not wake")?;
            took
        };
        let hold = crate::obj::swap_hold(held_kind, 0);
        crate::obj::swap_hold(held_kind, held.max(hold));
        if kind >= 3 {
            for b in budgets.into_iter().take(crowd).flatten() {
                check(
                    crate::budget::entry_deadline(b).is_some(),
                    "a wake armed no event",
                )?;
            }
        }
        Ok((took, hold))
    })();
    for t in threads.into_iter().flatten().chain(r) {
        // SAFETY: the test's references go, the kernel's first.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    for b in budgets.into_iter().flatten() {
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b, CAUSE) };
    }
    for p in [service, server, clients]
        .into_iter()
        .chain(payers.into_iter().flatten())
    {
        // SAFETY: the test's reference goes.
        unsafe { process::release(p, CAUSE) };
    }
    cleanup::drain();
    timer::disarm();
    let took = took?;
    check(
        (
            process::in_use(),
            thread::in_use(),
            channel::in_use(),
            crate::budget::in_use(),
            timers::in_use(),
        ) == counts,
        "something of the measurement stayed",
    )?;
    Ok(took)
}

/// The thread `t`, which runs, runs and blocks three times for short
/// stints within one period, as one that waits often does: its budget then
/// holds a replenishment for each stint beside what is left.
#[cfg(feature = "icount")]
fn short_runs(t: NonNull<Thread>) -> Result<(), &'static str> {
    // SAFETY: the caller's thread is alive.
    let mut server = unsafe { t.as_ref() }.sched.server().ok_or("no budget")?;
    let stint = timer::frequency() / 100_000;
    for _ in 0..3 {
        let start = timer::now();
        sched::locked(|_| {
            // SAFETY: the budget lives while its thread has it, and the
            // scheduler's lock guards it.
            let s = unsafe { server.as_mut() };
            s.run(start);
            s.stop(start + stint, true, false);
        });
        while timer::now() < start + stint {}
    }
    // SAFETY: as above.
    sched::locked(|_| unsafe { server.as_mut() }.run(timer::now()));
    Ok(())
}

/// The replenishments the budget of `t` holds.
#[cfg(feature = "icount")]
fn replenishments(t: NonNull<Thread>) -> usize {
    // SAFETY: the caller's thread is alive, and its budget with it.
    sched::locked(|_| unsafe {
        t.as_ref()
            .sched
            .server()
            .map_or(0, |s| s.as_ref().queue().len())
    })
}

/// A new thread of `p` that the scheduler runs: it starts, and it is what
/// the scheduler picks next, so that a call made for it runs as its own.
fn running(p: NonNull<Process>) -> Result<NonNull<Thread>, &'static str> {
    let t = thread::create(p, USER_VA, USER_VA, 0, 5, Policy::Fifo).map_err(|_| "no thread")?;
    thread::start(t).map_err(|_| "a thread did not start")?;
    // SAFETY: the scheduler's threads are alive.
    let picked = sched::locked(|k| unsafe { k.s.pick(timer::now(), None) });
    check(
        matches!(picked, kcore::sched::Decision::Run(r) if r == t),
        "the new thread did not run",
    )?;
    Ok(t)
}

/// Receivers of a process of their own, each waiting in a channel of its
/// own, and a session of each channel: the last copy of a session that
/// goes posts CLIENT_GONE and wakes the receiver of its channel
/// (session::release), the costliest release of a handle.
#[cfg(feature = "icount")]
struct Listeners {
    owner: NonNull<Process>,
    receivers: [Option<NonNull<Thread>>; CHUNK],
    sessions: [Option<NonNull<Session>>; CHUNK],
    /// The budgets of the receivers, for a kind of `Receivers` that has them.
    budgets: [Option<NonNull<crate::budget::Budget>>; CHUNK],
}

#[cfg(feature = "icount")]
impl Listeners {
    /// `n` receivers and sessions, at most CHUNK; the sessions' references
    /// are the caller's to hand over (`copy`).
    fn new(n: usize) -> Result<Listeners, &'static str> {
        Listeners::make(n, Receivers::Plain)
    }

    fn make(n: usize, kind: Receivers) -> Result<Listeners, &'static str> {
        let owner = process::create_root(QUOTA, 2 * CHUNK as u32, CEILING)
            .map_err(|_| "no process of receivers")?;
        let mut l = Listeners {
            owner,
            receivers: [None; CHUNK],
            sessions: [None; CHUNK],
            budgets: [None; CHUNK],
        };
        let second = timer::frequency();
        let budgets = if kind == Receivers::Plain { 0 } else { n };
        let made = l.budgets.iter_mut().take(budgets).try_for_each(|b| {
            let made = crate::budget::create(owner, 0, second / 10_000, second / 4, 1, 4, None);
            *b = Some(made.map_err(|_| "no budget")?);
            Ok::<_, &'static str>(())
        });
        let made = made.and_then(|()| {
            (0..n).try_for_each(|i| {
                let c = owned_channel(owner)?;
                l.receivers[i] = Some(match l.budgets[i] {
                    Some(b) => waiting_with(owner, c, b, kind == Receivers::Debt)?,
                    None => waiting(owner, c)?,
                });
                let s =
                    session::create(owner, c, i as u64 + 1, FIRE_LEVEL).map_err(|_| "no session");
                l.sessions[i] = Some(s?);
                Ok(())
            })
        });
        match made {
            Ok(()) => Ok(l),
            Err(why) => {
                l.release();
                Err(why)
            }
        }
    }

    /// Session `i` as a copy with `rights` that the caller holds from now
    /// on, its only one: the reference `create` handed out becomes it.
    fn copy(&mut self, i: usize, rights: Rights) -> NonNull<Session> {
        let s = self.sessions[i].take().expect("a session not handed out");
        session::retain(s, rights);
        // SAFETY: the reference `create` handed out goes; the copy holds
        // the session.
        unsafe { session::unref(s, CAUSE) };
        s
    }

    /// How many receivers the last copies woke.
    fn woken(&self) -> usize {
        self.receivers
            .iter()
            .flatten()
            // SAFETY: the test holds the receivers.
            // A receiver in debt is ready or throttled: either way its
            // wait ended.
            .filter(|&&t| !thread::waits(t))
            .count()
    }

    /// The receivers end, and the sessions not handed out and the process
    /// go.
    fn release(self) {
        for t in self.receivers.into_iter().flatten() {
            // SAFETY: the test's reference goes, and the kernel's first: the
            // thread leaves the scheduler.
            unsafe {
                sched::exit(t, CAUSE);
                thread::release(t, CAUSE);
            }
        }
        for s in self.sessions.into_iter().flatten() {
            // SAFETY: the reference `create` handed out goes.
            unsafe { session::unref(s, CAUSE) };
        }
        for b in self.budgets.into_iter().flatten() {
            // SAFETY: the reference `create` handed out goes.
            unsafe { crate::budget::release(b, CAUSE) };
        }
        // SAFETY: the test's reference goes; its handles hold its channels.
        unsafe { process::release(self.owner, CAUSE) };
        cleanup::drain();
    }
}

/// The clean of a thread along its longest course (#1315): the frame of its
/// buffer is alone in its block of MAX_ORDER frames, so its free merges
/// MAX_ORDER times, and the thread holds the last reference of its process,
/// whose teardown starts there. The other tests reach this course as far as
/// the places of their frames happen to let them.
#[cfg(feature = "icount")]
fn lone_buffer_thread_clean() -> Result<(), &'static str> {
    let free = phys::free_frames() + pages::taken() as u64;
    let p = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no process")?;
    let thread = thread::create(p, USER_VA, USER_VA, 0, 10, Policy::Fifo).map_err(|_| "no thread");
    let given = thread.and_then(|t| {
        let apart = Apart::take()?;
        let given = thread::give_buffer(t, BUFFER as usize).map_err(|_| "no buffer");
        apart.spread();
        let alone =
            process::translate(p, BUFFER as usize).is_some_and(|(pa, _)| pa.is_multiple_of(BLOCK));
        apart.rejoin();
        given.and_then(|()| check(alone, "the buffer's frame is not alone in its block"))
    });
    // SAFETY: the test owns both references; the process's goes first.
    unsafe { process::release(p, CAUSE) };
    if let Ok(t) = thread {
        // SAFETY: as above.
        unsafe { thread::release(t, CAUSE) };
    }
    cleanup::drain();
    given?;
    check(
        phys::free_frames() + pages::taken() as u64 == free,
        "the clean of a lone buffer kept frames",
    )
}

/// session_buffers of `teardown_portions_are_measured`: the portion of the
/// stage Buffers of a process with 3 stopped threads, one with four
/// handles in transit and two with none: the two newest fill the portion's
/// 8 units (BUFFERS_PORTION), a frame of two units and four handles, and
/// the frame of the second, and the oldest waits for the next portion
/// (`buffers_portion`), so that the measurement follows the constant. Every handle is the last copy of a session whose
/// receiver waits (Listeners), and every buffer's frame is alone in a free
/// block of the highest order (`Apart`), so that its free merges up to it.
#[cfg(feature = "icount")]
fn session_buffers_ticks(kind: Receivers) -> Result<(u64, u64), &'static str> {
    // The stage takes the newest thread first, so the oldest, the first,
    // is the one that waits for the second portion.
    const MOVED: [usize; 3] = [0, 0, 4];
    let free = phys::free_frames() + pages::taken() as u64;
    let mut l = Listeners::make(if kind == Receivers::Plain { 20 } else { 4 }, kind)?;
    let service = process::create_root(QUOTA, 512, CEILING).map_err(|_| "no service")?;
    let mut payers = [None; FIRE_PAYERS];
    if kind == Receivers::Debt {
        fill_heaps(service, &mut payers)?;
    }
    let p = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no process")?;
    let mut threads = [None; MOVED.len()];
    let made = threads.iter_mut().try_for_each(|slot| {
        let t = thread::create(p, USER_VA, USER_VA, 0, 10, Policy::Fifo);
        *slot = Some(t.map_err(|_| "no thread")?);
        Ok(())
    });
    // The buffers' frames come from the first frames of the blocks set
    // apart, each alone in its block once the rest go back.
    let took = made.and_then(|()| Apart::take()).and_then(|apart| {
        let given = threads.iter().enumerate().try_for_each(|(i, t)| {
            let t = t.expect("a thread");
            thread::give_buffer(t, BUFFER as usize + i * PAGE).map_err(|_| "no buffer")
        });
        apart.spread();
        let took = given.and_then(|()| {
            let alone = (0..MOVED.len()).all(|i| {
                process::translate(p, BUFFER as usize + i * PAGE)
                    .is_some_and(|(pa, _)| pa.is_multiple_of(BLOCK))
            });
            check(alone, "a buffer's frame is not alone in its block")?;
            let mut next = 0;
            for (t, &n) in threads.iter().zip(&MOVED) {
                let mut moving = [None; abi::MESSAGE_HANDLES];
                for m in &mut moving[..n] {
                    let rights = Rights::NOTIFY | Rights::TRANSFER;
                    *m = Some((Object::Session(l.copy(next, rights)), rights));
                    next += 1;
                }
                // SAFETY: this stopped thread is held by the measurement
                // and has no handles in transit yet.
                unsafe { thread::set_transit(t.expect("a thread"), moving) };
            }
            let held = crate::obj::swap_hold(crate::obj::CLEAN_PROCESS, 0);
            let took = buffers_portion(p)?;
            let hold = crate::obj::swap_hold(crate::obj::CLEAN_PROCESS, 0);
            crate::obj::swap_hold(crate::obj::CLEAN_PROCESS, held.max(hold));
            check(
                l.woken() == next,
                "the last copies in transit did not wake every receiver",
            )?;
            Ok((took, hold))
        });
        apart.rejoin();
        took
    });
    for t in threads.into_iter().flatten() {
        // SAFETY: the measurement owns the thread reference.
        unsafe { thread::release(t, CAUSE) };
    }
    cleanup::drain();
    // SAFETY: the measurement owns the process reference.
    unsafe { process::release(p, CAUSE) };
    cleanup::drain();
    l.release();
    for p in payers.into_iter().flatten().chain([service]) {
        // SAFETY: the test's reference goes.
        unsafe { process::release(p, CAUSE) };
    }
    cleanup::drain();
    timer::disarm();
    let took = took?;
    check(
        phys::free_frames() + pages::taken() as u64 == free,
        "the measurement of the buffers kept frames",
    )?;
    Ok(took)
}

/// Runs portions of the cleanup queue until one of a process ran, and
/// returns its ticks: the portions of the sessions whose CLIENT_GONE waited
/// stand between those of a teardown.
#[cfg(feature = "icount")]
fn process_portion() -> u64 {
    loop {
        let start = timer::now();
        let ((), held) = holding(crate::obj::CLEAN_PROCESS, cleanup::portion);
        if held != 0 || cleanup::top().is_none() {
            return timer::now() - start;
        }
    }
}

/// The process `p`, which holds threads with buffers, ends; the portions
/// before its stage Buffers run, and the ticks of the one portion of that
/// stage, which must take every buffer but the last thread's, are the
/// result; one more portion takes that.
#[cfg(feature = "icount")]
fn buffers_portion(p: NonNull<Process>) -> Result<u64, &'static str> {
    // SAFETY: the measurement holds the process.
    unsafe { process::end(p, ProcessState::Killed, CAUSE) };
    for _ in 0..128 {
        if process::measurement_stage(p) == Stage::Buffers {
            break;
        }
        cleanup::portion();
    }
    check(
        process::measurement_stage(p) == Stage::Buffers,
        "the teardown did not reach buffers",
    )?;
    let took = process_portion();
    check(
        process::measurement_stage(p) == Stage::Buffers,
        "the portion took more than its units, or the seventh thread",
    )?;
    process_portion();
    check(
        process::measurement_stage(p) == Stage::Mappings,
        "the second portion did not take the last buffer",
    )?;
    Ok(took)
}

/// What the receivers of `Listeners` are: with no budget, with an idle
/// budget, or each owing its budget, so that its wake settles the debt and
/// arms an event (woken_section, kind 3).
#[cfg(feature = "icount")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Receivers {
    Plain,
    Idle,
    Debt,
}

/// Runs `body` over `n` listeners of the kind `kind`; for those in debt the
/// heaps of the timers are full too. They all go afterwards.
#[cfg(feature = "icount")]
fn with_listeners<T>(
    n: usize,
    kind: Receivers,
    body: impl FnOnce(&mut Listeners) -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    let mut l = Listeners::make(n, kind)?;
    let mut payers = [None; FIRE_PAYERS];
    let service = process::create_root(QUOTA, 512, CEILING).map_err(|_| "no service");
    let took = service.and_then(|service| {
        let took = if kind == Receivers::Debt {
            fill_heaps(service, &mut payers).and_then(|()| body(&mut l))
        } else {
            body(&mut l)
        };
        // SAFETY: the test's reference goes.
        unsafe { process::release(service, CAUSE) };
        took
    });
    l.release();
    for p in payers.into_iter().flatten() {
        // SAFETY: the test's reference goes.
        unsafe { process::release(p, CAUSE) };
    }
    cleanup::drain();
    timer::disarm();
    took
}

/// Sessions `from` to `from + count` of `l` as a handle's reference on its way each
/// (`Thread::transit`).
#[cfg(feature = "icount")]
fn moving_sessions(l: &mut Listeners, from: usize, count: usize) -> crate::object::Moving {
    let mut moving = [None; abi::MESSAGE_HANDLES];
    for (i, m) in moving.iter_mut().take(count).enumerate() {
        let rights = Rights::NOTIFY | Rights::TRANSFER;
        *m = Some((Object::Session(l.copy(from + i, rights)), rights));
    }
    moving
}

/// The longest hold of kind `kind` while `body` runs.
#[cfg(feature = "icount")]
fn holding<T>(kind: u64, body: impl FnOnce() -> T) -> (T, u64) {
    let before = crate::obj::swap_hold(kind, 0);
    let got = body();
    let held = crate::obj::swap_hold(kind, 0);
    crate::obj::swap_hold(kind, before.max(held));
    (got, held)
}

/// The portion of a thread that goes with a request's four handles on their
/// way, each the last copy of a session (drop_buffer).
#[cfg(feature = "icount")]
fn thread_transit_hold(kind: Receivers) -> Result<u64, &'static str> {
    with_listeners(abi::MESSAGE_HANDLES, kind, |l| {
        let p = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no process")?;
        let took = (|| {
            let t = thread::create(p, USER_VA, USER_VA, 0, 10, Policy::Fifo);
            let t = t.map_err(|_| "no thread")?;
            let given = thread::give_buffer(t, BUFFER as usize).map_err(|_| "no buffer");
            // SAFETY: the stopped thread is the test's and has no handles in
            // transit.
            unsafe { thread::set_transit(t, moving_sessions(l, 0, abi::MESSAGE_HANDLES)) };
            let ((), held) = holding(crate::obj::CLEAN_THREAD, || {
                // SAFETY: the test's reference goes.
                unsafe { thread::release(t, CAUSE) };
                cleanup::drain();
            });
            given?;
            check(l.woken() == abi::MESSAGE_HANDLES, "a receiver did not wake")?;
            Ok(held)
        })();
        // SAFETY: the test's reference goes.
        unsafe { process::release(p, CAUSE) };
        cleanup::drain();
        took
    })
}

/// The stage Close of a channel where eight threads wait, each with `handles`
/// last copies of sessions on their way. A portion takes one sender with four
/// handles, or two with three, the most handles a portion can meet.
#[cfg(feature = "icount")]
fn close_transit_hold(kind: Receivers, handles: usize) -> Result<u64, &'static str> {
    const SENDERS: usize = 8;
    let per_portion = if handles == 3 { 2 * handles } else { handles };
    with_listeners(SENDERS * handles, kind, |l| {
        let server = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no server")?;
        let clients = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no clients")?;
        let mut threads = [None; SENDERS];
        let took = (|| {
            let ch = owned_channel(server)?;
            for (i, slot) in threads.iter_mut().enumerate() {
                let t = thread::create(clients, USER_VA, USER_VA, 0, 10, Policy::Fifo);
                let t = t.map_err(|_| "no thread")?;
                *slot = Some(t);
                thread::start(t).map_err(|_| "a thread did not start")?;
                pick(t)?;
                let desc = Desc::from_send(0).unwrap();
                let sent = channel::send(t, Via::Channel(ch), desc, &[]);
                check(sent == Ok(None), "a sender did not wait in the queue")?;
                // SAFETY: the thread waits and has no handles in transit.
                unsafe { thread::set_transit(t, moving_sessions(l, i * handles, handles)) };
            }
            // SAFETY: the test holds the process.
            unsafe { process::end(server, ProcessState::Killed, CAUSE) };
            // The most receivers one portion wakes: those of the handles it lets go.
            let mut most = 0;
            let ((), held) = holding(crate::obj::CLEAN_CHANNEL, || {
                while cleanup::len() != 0 {
                    let before = l.woken();
                    cleanup::portion();
                    most = most.max(l.woken() - before);
                }
            });
            check(l.woken() == SENDERS * handles, "a receiver did not wake")?;
            check(
                most <= per_portion,
                "a portion of the stage Close let the handles of two senders go",
            )?;
            Ok(held)
        })();
        for t in threads.into_iter().flatten() {
            // SAFETY: the test's references go, the kernel's first.
            unsafe {
                sched::exit(t, CAUSE);
                thread::release(t, CAUSE);
            }
        }
        for p in [server, clients] {
            // SAFETY: the test's references go.
            unsafe { process::release(p, CAUSE) };
        }
        cleanup::drain();
        took
    })
}

/// A `send` to a closed channel with four last copies of sessions: the
/// message is dropped in the call's section (drop_handles).
#[cfg(feature = "icount")]
fn dropped_message_hold(kind: Receivers) -> Result<u64, &'static str> {
    with_listeners(abi::MESSAGE_HANDLES, kind, |l| {
        with_caller(|c| {
            thread::give_buffer(c.thread, BUFFER as usize).map_err(|_| "no buffer")?;
            // A channel whose last handle with RECEIVE went, which leaves a
            // handle with SEND.
            let ch = channel::create(c.process, FIRE_LEVEL).map_err(|_| "no channel")?;
            let closed = c.insert(Object::Channel(ch), Rights::SEND);
            let receive = c.insert(Object::Channel(ch), Rights::RECEIVE);
            // SAFETY: the reference `create` handed out goes; the handles,
            // if they went in, hold the channel.
            unsafe { channel::release(ch, Rights::NONE, CAUSE) };
            let closed = closed?;
            c.close(receive?)?;
            let mut moved = [(0, 0); abi::MESSAGE_HANDLES];
            for (i, m) in moved.iter_mut().enumerate() {
                let rights = Rights::NOTIFY | Rights::TRANSFER;
                let s = l.copy(i, rights);
                let h = c.insert(Object::Session(s), rights);
                // SAFETY: the copy `copy` handed over goes; the handle holds
                // the session.
                unsafe { session::release(s, rights, CAUSE) };
                m.0 = h?.0;
            }
            // SAFETY: the thread is the test's and never runs.
            unsafe { thread::write_handles(c.thread, &moved) };
            let args = [
                closed.0,
                (abi::MESSAGE_HANDLES as u64) << abi::HANDLES_SHIFT,
            ];
            let (got, held) = holding(Call::Send.number().into(), || {
                c.call(Call::Send.number(), &args)
            });
            check(got[0] == Error::PeerClosed.code(), "the send did not fail")?;
            cleanup::drain();
            check(l.woken() == abi::MESSAGE_HANDLES, "a receiver did not wake")?;
            Ok(held)
        })
    })
}

/// session_handles of `teardown_portions_are_measured`: the longest
/// portion of the stage Handles of a process that ends with CHUNK handles
/// in its table, each the last copy of a session whose receiver waits
/// (Listeners): a portion takes HANDLES_PORTION entries, an eighth of the
/// chunk.
#[cfg(feature = "icount")]
fn session_handles_ticks(kind: Receivers) -> Result<(u64, u64), &'static str> {
    with_listeners(CHUNK, kind, |l| {
        let p = process::create_root(QUOTA, 2 * CHUNK as u32, CEILING).map_err(|_| "no process");
        p.and_then(|p| {
            let took = (|| {
                for i in 0..CHUNK {
                    let rights = Rights::NOTIFY | Rights::TRANSFER;
                    let s = l.copy(i, rights);
                    let h = process::insert_handle(p, Object::Session(s), rights);
                    // SAFETY: the copy `copy` handed over goes; the handle, if
                    // it went in, holds the session.
                    unsafe { session::release(s, rights, CAUSE) };
                    h.map_err(|_| "a handle did not go in")?;
                }
                cleanup::drain();
                // SAFETY: the measurement holds the process.
                unsafe { process::end(p, ProcessState::Killed, CAUSE) };
                for _ in 0..16 {
                    if process::measurement_stage(p) == Stage::Handles {
                        break;
                    }
                    cleanup::portion();
                }
                let mut longest = 0;
                let mut portions = 0;
                // The longest hold of the portions, from the lock's own counter.
                let held = crate::obj::swap_hold(crate::obj::CLEAN_PROCESS, 0);
                while process::measurement_stage(p) == Stage::Handles {
                    longest = longest.max(process_portion());
                    portions += 1;
                }
                let hold = crate::obj::swap_hold(crate::obj::CLEAN_PROCESS, 0);
                crate::obj::swap_hold(crate::obj::CLEAN_PROCESS, held.max(hold));
                check(longest > 0, "the teardown did not reach handles")?;
                check(
                    portions == 8,
                    "the chunk did not take eight portions of an eighth of its entries",
                )?;
                cleanup::drain();
                check(
                    l.woken() == CHUNK,
                    "the last copies in the table did not wake every receiver",
                )?;
                Ok((longest, hold))
            })();
            // SAFETY: the measurement owns the process reference.
            unsafe { process::release(p, CAUSE) };
            cleanup::drain();
            took
        })
    })
}

/// Pages of the objects whose first entry of mem_create takes the node of
/// nodes of their list besides a leaf (kcore::pagelist): more than a leaf
/// holds.
#[cfg(feature = "icount")]
const DEEP_PAGES: u64 = 520;

/// The span of a table of level 1: a range across a bound of it with no
/// table on either side takes a table of each level on both (spec 7.5,
/// kcore::paging::tables_bound).
#[cfg(feature = "icount")]
const REGION: usize = 512 * GIB as usize;

/// A block of kcore::frames::MAX_ORDER frames: a frame alone in a free one
/// merges MAX_ORDER times as it goes back.
#[cfg(feature = "icount")]
const BLOCK: u64 = PAGE_SIZE << kcore::frames::MAX_ORDER;

/// The blocks `Apart` sets apart: enough frames for the memory object whose
/// last portion `release_ticks` measures (its pages and the node of their
/// list, FRAMES_PER_SECTION in all) and for the buffers of the threads
/// of `session_buffers_ticks` with the tables over them.
#[cfg(feature = "icount")]
const APART: usize = 28;

/// The frame allocator taken apart for the costliest frees (spec 7.7):
/// every free block goes to the test, in a chain through the first words
/// of the blocks, but APART blocks of MAX_ORDER, which the allocator gets
/// back frame by frame; the first frame of each is then the allocator's
/// only free frame, so that the next APART frames taken are alone in
/// their blocks once `spread` gives the rest back.
#[cfg(feature = "icount")]
struct Apart {
    chain: u64,
    blocks: [u64; APART],
}

#[cfg(feature = "icount")]
impl Apart {
    fn take() -> Result<Apart, &'static str> {
        let mut apart = Apart {
            chain: 0,
            blocks: [0; APART],
        };
        let mut kept = 0;
        for order in (0..=kcore::frames::MAX_ORDER).rev() {
            while let Some(pa) = frames_alloc(order) {
                if order == kcore::frames::MAX_ORDER && kept < APART {
                    apart.blocks[kept] = pa;
                    kept += 1;
                } else {
                    apart.link(pa, order);
                }
            }
        }
        for &b in &apart.blocks[..kept] {
            frames_free(b, kcore::frames::MAX_ORDER);
        }
        if kept < APART {
            apart.rejoin();
            return Err("too few free blocks of the highest order");
        }
        for b in &mut apart.blocks {
            let first = frames_alloc(0).ok_or("a frame of a block went missing")?;
            *b = first;
            let whole = first.is_multiple_of(BLOCK)
                && (1..BLOCK / PAGE_SIZE).all(|k| frames_alloc(0) == Some(first + k * PAGE_SIZE));
            if !whole {
                return Err("a block did not give its frames in order");
            }
        }
        for &b in &apart.blocks {
            frames_free(b, 0);
        }
        Ok(apart)
    }

    /// The allocator with one free block, of the highest order, and every other
    /// block in the chain: the next frame taken splits that block MAX_ORDER times,
    /// and the next ones take the halves it left.
    fn scarce() -> Result<Apart, &'static str> {
        let mut apart = Apart {
            chain: 0,
            blocks: [0; APART],
        };
        let mut kept = None;
        for order in (0..=kcore::frames::MAX_ORDER).rev() {
            while let Some(pa) = frames_alloc(order) {
                if order == kcore::frames::MAX_ORDER && kept.is_none() {
                    kept = Some(pa);
                } else {
                    apart.link(pa, order);
                }
            }
        }
        let Some(block) = kept else {
            apart.rejoin();
            return Err("no free block of the highest order");
        };
        frames_free(block, kcore::frames::MAX_ORDER);
        Ok(apart)
    }

    /// Puts block `pa` of `order` at the head of the chain.
    fn link(&mut self, pa: u64, order: u8) {
        let word = (LINEAR_BASE + pa as usize) as *mut u64;
        // SAFETY: the block is the test's, taken from the allocator, and
        // the linear map reaches it.
        unsafe {
            word.write_volatile(self.chain);
            word.add(1).write_volatile(order.into());
        }
        self.chain = pa;
    }

    /// Gives the frames of the blocks but their first back.
    fn spread(&self) {
        for &b in &self.blocks {
            for k in 1..BLOCK / PAGE_SIZE {
                frames_free(b + k * PAGE_SIZE, 0);
            }
        }
    }

    /// Gives every block of the chain back.
    fn rejoin(self) {
        let mut next = self.chain;
        while next != 0 {
            let word = (LINEAR_BASE + next as usize) as *const u64;
            // SAFETY: as in `link`.
            let (after, order) = unsafe { (word.read_volatile(), word.add(1).read_volatile()) };
            frames_free(next, order as u8);
            next = after;
        }
    }
}

/// A block of `order` from the frame allocator, if there is one (spec
/// 7.1).
#[cfg(feature = "icount")]
fn frames_alloc(order: u8) -> Option<u64> {
    phys::FRAMES.lock().as_mut().expect("frames").alloc(order)
}

/// Gives block `pa` of `order` back to the frame allocator (spec 7.1).
#[cfg(feature = "icount")]
fn frames_free(pa: u64, order: u8) {
    phys::FRAMES
        .lock()
        .as_mut()
        .expect("frames")
        .free(pa, order)
}

/// The portions of the long calls of memory objects in their worst cases,
/// in counter ticks, which count instructions under -icount (spec 7.7,
/// 15.3). With an interrupt pending all along each entry of a call takes
/// one portion, and an entry counts from the kernel's dispatch of the call
/// to its end:
/// - create: the entries of mem_create of DEEP_PAGES pages in a new
///   process, the first with a chunk of its table, a page of its pool of
///   memory objects and the node of nodes;
/// - map, map_exec: the entries of mem_map but the first, RW and RX, whose
///   portion crosses a bound of REGION and takes three tables;
/// - protect, protect_exec, unmap: the entries of mem_protect to R and to
///   RX and of mem_unmap of a mapping of 64 pages, among MAX_MAPPINGS mappings
///   of a process with MAX_THREADS threads and an ASID, which takes a TLBI a page;
/// - release: the portion of cleanup of a memory object that gives back its
///   last pages, the node of their list and the object's place and budget,
///   whose frames are each alone in their free block of MAX_ORDER frames,
///   and merge up to it as they go back (`Apart`);
/// - first_map: the first entry of mem_map RX of 8 pages across a bound of
///   REGION with no table on either side, six tables: the last mapping slot
///   of that process, and the first one of a new process, with the paid page
///   of its mapping table;
/// - dma_create: the longest entry of a contiguous uncached mem_create of
///   abi::MAX_CONTIGUOUS_PAGES pages, the first with the block, each with
///   memory::CREATE_PORTION pages zeroed and cleaned out of the data cache;
/// - dma_release: the portion of cleanup of a contiguous object of one
///   page, which gives its block back in one free;
/// - lazy_touch: the fault of a thread at the first page of a lazy object of
///   1 024 pages in a mapping with no table: the section that takes the page,
///   the root and a leaf of its list and three tables (process::lazy_fault);
/// - lazy_commit: the longest entry of mem_commit of one page of that object
///   whose leaf is not there yet, which the payer maps in four mappings with
///   no table: the entry, the portion that takes two frames and shows the page
///   in one mapping, and the three portions that show it in the others;
/// - lazy_present: the bits of 64 pages (abi::PRESENT_PAGES_MAX), one look at
///   each, in a section;
/// - lazy_release: the longest portion of cleanup of that object with a page
///   in each of its two leaves;
/// - lazy_touch_full: lazy_touch with a table of mappings that is full
///   (abi::MAX_MAPPINGS entries, the lazy mapping the last, so that the scan
///   of `Maps::holding` passes every other entry), and lazy_touch_worst: the
///   same with the frame allocator holding one block of the highest order
///   and nothing else (see `lazy_touch_full_ticks`);
/// - lazy_commit_worst: the longest portion of mem_commit the code allows
///   (see `lazy_commit_worst_ticks`);
///
/// The test prints them in one line, `memory portions ticks: create=...
/// map=... map_exec=... unmap=... protect=... protect_exec=... release=...
/// first_map=... dma_create=... dma_release=...`, which xtask shows; no
/// number fails it (spec 15.3).
#[cfg(feature = "icount")]
pub fn memory_portions_are_measured(_: &Boot) -> Result<(), &'static str> {
    let objects = memory::in_use();
    let memory = phys::free_frames() + pages::taken() as u64;
    let create = [0, CHUNK].into_iter().try_fold(0, |most, fill| {
        create_ticks(fill).map(|ticks| most.max(ticks))
    })?;
    let create_high = high_order_create_ticks()?;
    hold_rows()?;
    let mut changes = [0; 6];
    with_caller(|c| changes_ticks(c, &mut changes))?;
    let fresh = with_caller(|c| {
        let (h, _) = make_memory(c, u64::from(process::EXEC_PORTION))?;
        let (t, th) = target_of(c)?;
        let ticks = first_exec_ticks(c, th, h);
        c.close(th)?;
        c.close(h)?;
        release_target(t);
        ticks
    })?;
    let release = with_caller(release_ticks)?;
    let (dma_create, dma_release) = with_caller(dma_ticks)?;
    let [lazy_touch, lazy_commit, lazy_present, lazy_release] = with_caller(lazy_ticks)?;
    let [lazy_touch_full, lazy_touch_worst] = with_caller(lazy_touch_full_ticks)?;
    let lazy_commit_worst = with_caller(lazy_commit_worst_ticks)?;
    with_caller(full_info_ticks)?;
    let [map, map_exec, unmap, protect, protect_exec, crowded] = changes;
    kprintln!(
        "memory portions ticks: create={create} create_high={create_high} map={map} map_exec={map_exec} unmap={unmap} protect={protect} protect_exec={protect_exec} release={release} first_map={} dma_create={dma_create} dma_release={dma_release} lazy_touch={lazy_touch} lazy_commit={lazy_commit} lazy_present={lazy_present} lazy_release={lazy_release} lazy_touch_full={lazy_touch_full} lazy_touch_worst={lazy_touch_worst} lazy_commit_worst={lazy_commit_worst}",
        crowded.max(fresh)
    );
    check(
        memory::in_use() == objects && phys::free_frames() + pages::taken() as u64 == memory,
        "an object or a frame of the measurements stayed",
    )
}

#[cfg(feature = "icount")]
fn full_info_ticks(c: &Caller) -> Result<(), &'static str> {
    let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
    let stats = c.insert(Object::Resource, Rights::KSTATS)?;
    let (window, _) = window_of(c, RTC, 1)?;
    let mut others = [None; abi::MAX_THREADS as usize - 1];
    let result = (|| {
        thread::give_buffer(c.thread, BUFFER as usize).map_err(|_| "no log buffer")?;
        for slot in &mut others {
            *slot = Some(
                thread::create(c.process, USER_VA, USER_VA, 0, 10, Policy::Fifo)
                    .map_err(|_| "no info thread")?,
            );
        }
        for i in 0..abi::MAX_MAPPINGS as usize {
            map_whole(c, own, window, 1, 4 * REGION + i * PAGE, Access::Read)?;
        }
        check(
            process::thread_room(c.process) == Err(Error::LimitReached),
            "thread list short",
        )?;
        let windows = process::device_windows(c.process);
        check(
            windows == abi::MAX_MAPPINGS as usize,
            "device window table short",
        )?;
        let n = Call::ObjectInfo.number();
        let report = |name: &str| {
            let hold = obj::holds_by_kind()[n as usize];
            let step = syscall::call_maxima()[n as usize];
            kprintln!(
                "full info {name}: threads={} windows={windows} max_hold={hold} max_step={step}",
                abi::MAX_THREADS
            );
        };
        report("before");
        // The window scan precedes the lookup of the other CPU. With
        // one CPU that lookup returns InvalidArgs.
        let cursor = (1 << abi::LOG_OTHER_SHIFT) | abi::LOG_PEEK_SEEN | 1;
        c.fails(n, &[stats.0, abi::INFO_LOG, cursor], Error::InvalidArgs)?;
        report("log");
        c.succeeds(n, &[own.0, abi::INFO_PROCESS_TIME, 0], &[0, 0])?;
        report("time");
        Ok(())
    })();
    for t in others.into_iter().flatten() {
        // SAFETY: the test owns the reference and never ran this thread.
        unsafe { thread::release(t, CAUSE) };
    }
    c.close(own)?;
    result
}

/// The fault of a thread at the first page of a lazy object of 1 024 pages,
/// as `lazy_ticks` measures it, in a process whose table of mappings is full:
/// the lazy mapping is the last of abi::MAX_MAPPINGS entries (the others map one
/// page each of an object of the process, at addresses of one table), so that
/// the scan for the mapping of the page passes all the others, and no table
/// of the page exists above the leaf level of the fillers. The first measure
/// is in the allocator as the tests leave it; the second, of the first page of
/// another object in the same table, with the allocator holding one free block
/// of the highest order and nothing else, so that the first frame splits it
/// MAX_ORDER times and the others take what the splits left. The second goes in
/// a section that the guard counts (`obj::serving`): it is the worst case of
/// the code, and the row `lazy_touch_worst` counts what the section does from
/// its first instruction to its last.
#[cfg(feature = "icount")]
fn lazy_touch_full_ticks(c: &Caller) -> Result<[u64; 2], &'static str> {
    let (filler, _) = make_memory(c, 1)?;
    let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
    for i in 0..abi::MAX_MAPPINGS as usize - 1 {
        map_whole(c, own, filler, 1, USER_VA + i * PAGE, Access::ReadWrite)?;
    }
    let (h, _) = make_lazy(c, 1024)?;
    map_whole(c, own, h, 1024, 1 << 39, Access::ReadWrite)?;
    check(
        process::mappings(c.process) == abi::MAX_MAPPINGS as usize,
        "the table of mappings of the measure is not full",
    )?;
    let start = timer::now();
    let touched = touch(c, 1 << 39);
    let full = timer::now() - start;
    check(touched, "the touch of the measure did not resolve")?;
    unmap_whole(c, own, 1024, 1 << 39)?;
    c.close(h)?;
    let (h, _) = make_lazy(c, 1024)?;
    map_whole(c, own, h, 1024, 2 << 39, Access::ReadWrite)?;
    check(
        process::mappings(c.process) == abi::MAX_MAPPINGS as usize,
        "the table of mappings of the worst case is not full",
    )?;
    let scarce = Apart::scarce()?;
    obj::serving(obj::ENTRY_LAZY_FAULT);
    let (touched, worst) = {
        let _section = obj::lock();
        let start = timer::now();
        let touched = process::lazy_fault(c.process, 2 << 39);
        (touched, timer::now() - start)
    };
    scarce.rejoin();
    check(touched, "the touch of the worst case did not resolve")?;
    c.close(h)?;
    c.close(filler)?;
    c.close(own)?;
    Ok([full, worst])
}

/// The longest portion of mem_commit, as the code allows it: the table of mappings is full and the
/// lazy mapping, in a region with no table, is its last entry, so that `map_placed` scans all of it;
/// the pages before the one the portion takes have frames and no descriptor, as many as the portion
/// looks at (COMMIT_SCAN - 1), and that page lies in a leaf of the list that is not there; the
/// frame allocator holds one block of the highest order. The first entry of the call, with an
/// interrupt pending, is that portion; the row counts the longest entry. The guard counts its section
/// as one of mem_commit.
#[cfg(feature = "icount")]
fn lazy_commit_worst_ticks(c: &Caller) -> Result<u64, &'static str> {
    let scan = memory::COMMIT_SCAN as usize;
    let (filler, _) = make_memory(c, 1)?;
    let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
    for i in 0..abi::MAX_MAPPINGS as usize - 1 {
        map_whole(c, own, filler, 1, USER_VA + i * PAGE, Access::ReadWrite)?;
    }
    let (h, m) = make_lazy(c, 1024)?;
    map_whole(c, own, h, 1024, 1 << 39, Access::ReadWrite)?;
    for i in 512 - (scan - 1)..512 {
        let _section = obj::lock();
        process::charge(c.process, PAGE_SIZE).map_err(|_| "the charge of a page failed")?;
        memory::place(m, i);
    }
    let first = (512 - (scan - 1)) as u64;
    let scarce = Apart::scarce()?;
    let n = Call::MemCommit.number();
    let mut worst = 0;
    let measured = with_interrupt_pending(|| {
        let start = timer::now();
        let mut got = c.call(n, &[h.0, first * PAGE_SIZE, scan as u64 * PAGE_SIZE]);
        worst = timer::now() - start;
        while thread::long(c.thread).is_some() {
            let start = timer::now();
            got = c.again(n);
            worst = worst.max(timer::now() - start);
        }
        check(got[0] == 0, "mem_commit of the worst case failed")
    });
    scarce.rejoin();
    measured?;
    c.close(h)?;
    c.close(filler)?;
    c.close(own)?;
    Ok(worst)
}

/// The measures of the lazy paths of `memory_portions_are_measured`: the
/// touch of a first page, a commit of one page that needs a new leaf, the
/// present bits of 64 pages and the longest portion of the cleanup of the
/// object, in this order.
#[cfg(feature = "icount")]
fn lazy_ticks(c: &Caller) -> Result<[u64; 4], &'static str> {
    let (h, m) = make_lazy(c, 1024)?;
    let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
    map_whole(c, own, h, 1024, LAZY_VA, Access::ReadWrite)?;
    let start = timer::now();
    let touched = touch(c, LAZY_VA);
    let lazy_touch = timer::now() - start;
    check(touched, "the touch of the measure did not resolve")?;
    // The worst portion of mem_commit: the page of a new leaf, shown in four
    // mappings of the payer, each in a region with no table (a portion shows it
    // in one of them, with its three tables), one portion a pass with an
    // interrupt pending.
    for k in 1..=3usize {
        map_whole(c, own, h, 1024, k << 39, Access::ReadWrite)?;
    }
    let n = Call::MemCommit.number();
    let mut lazy_commit = 0;
    with_interrupt_pending(|| {
        let start = timer::now();
        let mut got = c.call(n, &[h.0, 600 * PAGE_SIZE, PAGE_SIZE]);
        lazy_commit = timer::now() - start;
        let mut portions = 1;
        while thread::long(c.thread).is_some() {
            let start = timer::now();
            got = c.again(n);
            lazy_commit = lazy_commit.max(timer::now() - start);
            portions += 1;
        }
        check(
            got[0] == 0 && portions >= 4,
            "mem_commit of the measure failed",
        )
    })?;
    for k in 1..=3usize {
        check(
            mapped(c.process, (k << 39) + 600 * PAGE),
            "the page is not shown in a mapping of the measure",
        )?;
        unmap_whole(c, own, 1024, k << 39)?;
    }
    let mut bits = [0u64; 1];
    let start = timer::now();
    let present = {
        let _section = obj::lock();
        memory::present_bits(m, 0, 64, &mut bits)
    };
    let lazy_present = timer::now() - start;
    check(
        present == 1 && bits[0] == 1,
        "the present bits of the measure are wrong",
    )?;
    unmap_whole(c, own, 1024, LAZY_VA)?;
    c.close(own)?;
    c.close(h)?;
    let mut lazy_release = 0;
    for _ in 0..10_000 {
        let start = timer::now();
        cleanup::portion();
        lazy_release = lazy_release.max(timer::now() - start);
        if crate::cleanup::top().is_none() {
            break;
        }
    }
    cleanup::drain();
    Ok([lazy_touch, lazy_commit, lazy_present, lazy_release])
}

/// The longest entry of mem_create of DEEP_PAGES pages by a new process
/// whose table holds `fill` handles: its first entry makes a chunk of the
/// table, whose page the pool of blocks takes, and a page of the pool of
/// memory objects, before its portion takes the node of nodes, a leaf and
/// memory::CREATE_PORTION frames.
#[cfg(feature = "icount")]
fn create_ticks(fill: usize) -> Result<u64, &'static str> {
    create_ticks_with_first(fill).map(|(first, rest)| first.max(rest))
}

#[cfg(feature = "icount")]
fn create_ticks_with_first(fill: usize) -> Result<(u64, u64), &'static str> {
    let process = process::create_root(QUOTA, 2 * CHUNK as u32, CEILING);
    let process = process.map_err(|_| "no process")?;
    let c = match thread::create(process, USER_VA, USER_VA, 0, 10, Policy::Fifo) {
        Ok(thread) => Caller { process, thread },
        Err(_) => {
            // SAFETY: the process is the test's, and nothing uses it afterwards.
            unsafe { process::release(process, CAUSE) };
            return Err("no thread");
        }
    };
    let ticks = (0..fill)
        .try_for_each(|_| c.insert(Object::Resource, Rights::NONE).map(|_| ()))
        .and_then(|()| {
            let n = Call::MemCreate.number();
            let (first, rest, got) = timed_entries(&c, n, &[DEEP_PAGES * PAGE_SIZE, 0])?;
            c.close(Handle(got[1]))?;
            Ok((first, rest))
        });
    c.release();
    ticks
}

/// Forces the first mem_create entry to take from a free block of the
/// allocator's largest order. Other free blocks stay in the test's chain
/// until the call and its cleanup end.
#[cfg(feature = "icount")]
fn high_order_create_ticks() -> Result<u64, &'static str> {
    let high = frames_alloc(kcore::frames::MAX_ORDER).ok_or("no highest-order block")?;
    let mut apart = Apart {
        chain: 0,
        blocks: [0; APART],
    };
    for order in (0..=kcore::frames::MAX_ORDER).rev() {
        while let Some(pa) = frames_alloc(order) {
            apart.link(pa, order);
        }
    }
    frames_free(high, kcore::frames::MAX_ORDER);
    let result = create_ticks_with_first(0).map(|(first, _)| first);
    apart.rejoin();
    result
}

/// Makes call `number` with `args`, then its next entries until it ends,
/// with an interrupt pending all along: the ticks of the first entry and
/// of the longest of the others, and x0-x9 at the end.
#[cfg(feature = "icount")]
fn timed_entries(
    c: &Caller,
    number: u16,
    args: &[u64],
) -> Result<(u64, u64, [u64; 10]), &'static str> {
    let (mut first, mut rest, mut got) = (0, 0, [0; 10]);
    with_interrupt_pending(|| {
        let start = timer::now();
        got = c.call(number, args);
        first = timer::now() - start;
        while thread::long(c.thread).is_some() {
            let start = timer::now();
            got = c.again(number);
            rest = rest.max(timer::now() - start);
        }
        Ok(())
    })?;
    check(got[0] == 0, "a measured call failed")?;
    Ok((first, rest, got))
}

/// The first entry of mem_map by `c` of object `h`, of process::EXEC_PORTION
/// pages, RX, across the first bound of REGION of the process behind
/// `target`, which has no table there; the mapping goes again.
#[cfg(feature = "icount")]
fn first_exec_ticks(c: &Caller, target: Handle, h: Handle) -> Result<u64, &'static str> {
    let pages = u64::from(process::EXEC_PORTION);
    let va = REGION - (pages / 2) as usize * PAGE;
    let args = [
        target.0,
        h.0,
        0,
        pages * PAGE_SIZE,
        va as u64,
        Access::ReadExec.raw(),
    ];
    let (first, _, _) = timed_entries(c, Call::MemMap.number(), &args)?;
    unmap_whole(c, target, pages, va)?;
    Ok(first)
}

/// Into `ticks`, for a process with abi::MAX_THREADS threads with their
/// buffers, MAX_MAPPINGS - 1 mappings and an ASID: map, map_exec, unmap, protect,
/// protect_exec, and the first entry of its last mapping (`first_exec_ticks`).
/// Its threads, its mappings and its own tables lie past 4 REGIONs, so the
/// regions below them have no table.
#[cfg(feature = "icount")]
fn changes_ticks(c: &Caller, ticks: &mut [u64; 6]) -> Result<(), &'static str> {
    let (h, _) = make_memory(c, 64)?;
    let (t, th) = target_of(c)?;
    let mut threads = [None; abi::MAX_THREADS as usize];
    let crowded = crowd(t, &mut threads).and_then(|()| {
        // SAFETY: the process is the test's, and nothing runs it.
        unsafe { (*t.as_ptr()).activate() };
        ticks[5] = first_exec_ticks(c, th, h)?;
        let map = |pages: u64, va: usize, access: Access| {
            let args = [th.0, h.0, 0, pages * PAGE_SIZE, va as u64, access.raw()];
            timed_entries(c, Call::MemMap.number(), &args).map(|(_, rest, _)| rest)
        };
        let change = |n: Call, va: usize, access: u64| {
            let args = [th.0, va as u64, 64 * PAGE_SIZE, access];
            timed_entries(c, n.number(), &args).map(|(first, rest, _)| first.max(rest))
        };
        // Its second portion of 8 pages crosses the bound of 2 REGIONs.
        let exec = 2 * REGION - 12 * PAGE;
        ticks[1] = map(24, exec, Access::ReadExec)?;
        unmap_whole(c, th, 24, exec)?;
        // Its second portion of 32 pages crosses the bound of 3 REGIONs.
        let va = 3 * REGION - 48 * PAGE;
        ticks[0] = map(64, va, Access::ReadWrite)?;
        ticks[3] = change(Call::MemProtect, va, Access::Read.raw())?;
        ticks[4] = change(Call::MemProtect, va, Access::ReadExec.raw())?;
        ticks[2] = change(Call::MemUnmap, va, 0)?;
        // The cut, in the worst case for the search of free places: the
        // last two places of the table are the free ones (the crowd's
        // fillers 125 and 126), so that the table of MAX_MAPPINGS - 2
        // mappings and the one of 64 pages is cut to MAX_MAPPINGS. The
        // middle 32 pages of the mapping go to R, then the pieces unmap, the
        // mapping is made whole again and its middle 32 pages unmap. The
        // first entry cuts and takes the first portion of the range; the
        // longest of the entries counts for the row.
        let filler = |i: usize| 4 * REGION + (1 << 20) + i * PAGE;
        let middle = (va + 16 * PAGE) as u64;
        map_whole(c, th, h, 64, va, Access::ReadWrite)?;
        unmap_whole(c, th, 1, filler(125))?;
        unmap_whole(c, th, 1, filler(126))?;
        let args = [th.0, middle, 32 * PAGE_SIZE, Access::Read.raw()];
        let (first, rest, _) = timed_entries(c, Call::MemProtect.number(), &args)?;
        kprintln!("protect cut ticks: first={first} rest={rest}");
        ticks[3] = ticks[3].max(first).max(rest);
        unmap_whole(c, th, 16, va)?;
        unmap_whole(c, th, 32, va + 16 * PAGE)?;
        unmap_whole(c, th, 16, va + 48 * PAGE)?;
        map_whole(c, th, h, 64, va, Access::ReadWrite)?;
        let args = [th.0, middle, 32 * PAGE_SIZE];
        let (first, rest, _) = timed_entries(c, Call::MemUnmap.number(), &args)?;
        kprintln!("unmap cut ticks: first={first} rest={rest}");
        ticks[2] = ticks[2].max(first).max(rest);
        Ok(())
    });
    for t in threads.into_iter().flatten() {
        // SAFETY: the test's reference goes; the thread never ran.
        unsafe { thread::release(t, CAUSE) };
    }
    c.close(th)?;
    c.close(h)?;
    release_target(t);
    crowded
}

/// The call `number` with `args`, run to its end through `dispatch`: the
/// entries a call that starts over at its `svc` makes are made, and x0-x9
/// of the last come back.
#[cfg(feature = "icount")]
fn settled(c: &Caller, number: u16, args: &[u64]) -> [u64; 10] {
    let mut got = c.call(number, args);
    while thread::long(c.thread).is_some() {
        got = c.again(number);
    }
    got
}

/// The rows that hold OBJ longest in the calls that change the mappings
/// (#753). Each runs through `dispatch`, so that the section of every
/// portion of its call is named, and xtask judges the longest hold of the
/// kind of the call against OBJ_HOLD_MAX: a row that goes over it fails the
/// run, and a call that gives up a section's work to a later one passes.
/// `map_first_crowd`: the first mapping of a process of abi::MAX_THREADS
/// threads that each hold a buffer, made by `thread_create` calls, with
/// the allocator holding one block of the highest order; `map_full_crowd`:
/// the same threads with the table of mappings one entry short of full;
/// `map_lazy_present`: a mapping of 16 pages of a lazy object that all have
/// frames, over six tables; `thread_create_full`: a thread made when the
/// table of mappings is full, its buffer above them all and below them all,
/// with a channel for its end. `map_first_crowd` runs with its range below
/// the buffers and above them.
#[cfg(feature = "icount")]
fn hold_rows() -> Result<(), &'static str> {
    let far = 4 * REGION;
    let tc = Call::ThreadCreate.number();
    let map = Call::MemMap.number();
    let rx = Access::ReadExec.raw();
    // The first mapping of the process of the 128 threads, with and without
    // the allocator at its scarcest, the range below the buffers and above
    // them.
    for (name, base, scarce) in [
        ("below", REGION, false),
        ("below", REGION, true),
        ("above", 6 * REGION, false),
        ("above", 6 * REGION, true),
    ] {
        let big = Caller::with_limit(256, CEILING)?;
        let done = (|c: &Caller| {
            let (h, _) = make_memory(c, 64)?;
            let (t, th) = target_of(c)?;
            let mut handles = [0; abi::MAX_THREADS as usize];
            let mut made = Ok(());
            for (i, slot) in handles.iter_mut().enumerate() {
                let args = [
                    th.0,
                    USER_VA as u64,
                    USER_VA as u64,
                    0,
                    1,
                    FIFO,
                    (far + i * PAGE) as u64,
                    0,
                    0,
                ];
                let got = c.call(tc, &args);
                if got[0] != 0 {
                    made = Err("map_first_crowd: a thread was not made");
                    break;
                }
                *slot = got[1];
            }
            let len = 8 * PAGE_SIZE;
            let first = made.and_then(|()| {
                let before = crate::obj::swap_hold(map.into(), 0);
                for at in [base - 4 * PAGE, base + REGION - 4 * PAGE] {
                    let kept = if scarce { Some(Apart::scarce()?) } else { None };
                    let got = settled(c, map, &[th.0, h.0, 0, len, at as u64, rx]);
                    if let Some(k) = kept {
                        k.rejoin();
                    }
                    check(got[0] == 0, "map_first_crowd: a mapping failed")?;
                }
                let held = crate::obj::swap_hold(map.into(), before);
                crate::obj::swap_hold(map.into(), before.max(held));
                kprintln!("map_first_crowd hold: {name} scarce={scarce} ticks={held}");
                Ok(())
            });
            for v in handles {
                if v != 0 {
                    c.close(Handle(v))?;
                }
            }
            c.close(th)?;
            c.close(h)?;
            release_target(t);
            cleanup::drain();
            first
        })(&big);
        big.release();
        done?;
    }
    // The range below every other mapping, and above every one: the walk of
    // the range takes another path on each side.
    for (name, at) in [("below", REGION), ("above", 6 * REGION)] {
        let map = Call::MemMap.number().into();
        let before = crate::obj::swap_hold(map, 0);
        let done = with_caller(|c| map_full_crowd(c, at as u64));
        let held = crate::obj::swap_hold(map, before);
        crate::obj::swap_hold(map, before.max(held));
        done?;
        kprintln!("map_full_crowd hold: {name}={held}");
    }
    // The buffer above every mapping, and below every mapping: the walk
    // looks at all of them either way.
    for (name, buffer) in [("above", 7 * REGION), ("below", 3 * REGION)] {
        let tc = Call::ThreadCreate.number().into();
        let before = crate::obj::swap_hold(tc, 0);
        let done = with_caller(|c| thread_create_full(c, buffer as u64));
        let held = crate::obj::swap_hold(tc, before);
        crate::obj::swap_hold(tc, before.max(held));
        done?;
        kprintln!("thread_create_full hold: {name}={held}");
    }
    // The calls that walk every thread of a process in one section, at one
    // thread, half of abi::MAX_THREADS and all of them.
    for n in [1, abi::MAX_THREADS as usize / 2, abi::MAX_THREADS as usize] {
        let info = Call::ObjectInfo.number().into();
        let before = crate::obj::swap_hold(info, 0);
        let done = with_caller(|c| thread_walks(c, n));
        let held = crate::obj::swap_hold(info, before);
        crate::obj::swap_hold(info, before.max(held));
        let (time, next) = done?;
        kprintln!("thread walk hold: threads={n} process_time={time} debug_thread={next}");
    }
    with_caller(map_lazy_present)
}

/// The holds of OBJ of PROCESS_TIME and DEBUG_THREAD on a process of
/// `n` threads, in ticks.
#[cfg(feature = "icount")]
fn thread_walks(c: &Caller, n: usize) -> Result<(u64, u64), &'static str> {
    let info = Call::ObjectInfo.number();
    let (t, th) = target_of(c)?;
    let mut others = [None; abi::MAX_THREADS as usize];
    let result = (|| {
        for slot in others.iter_mut().take(n) {
            let made = thread::create(t, USER_VA, USER_VA, 0, 10, Policy::Fifo);
            *slot = Some(made.map_err(|_| "thread_walks: no thread")?);
        }
        let p = c.insert(Object::Process(t), Rights::DEBUG)?;
        let channel = c.created(Call::CreateChannel.number(), &[10, 0])?;
        let attach = [p.0, channel.0, 10, 0, 0];
        let session = c.created(Call::DebugAttach.number(), &attach)?;
        let hold = |args: &[u64]| -> Result<u64, &'static str> {
            crate::obj::swap_hold(info.into(), 0);
            let got = c.call(info, args);
            check(got[0] == 0, "thread_walks: object_info failed")?;
            Ok(crate::obj::swap_hold(info.into(), 0))
        };
        let time = hold(&[th.0, abi::INFO_PROCESS_TIME, 0]);
        let next = hold(&[session.0, abi::INFO_DEBUG_THREAD, 0]);
        // The longest of the two goes back for the guard of the kind.
        if let (Ok(a), Ok(b)) = (time, next) {
            crate::obj::swap_hold(info.into(), a.max(b));
        }
        c.close(session)?;
        c.close(channel)?;
        c.close(p)?;
        Ok((time?, next?))
    })();
    for t in others.into_iter().flatten() {
        // SAFETY: the test owns the reference and never ran this thread.
        unsafe { thread::release(t, CAUSE) };
    }
    c.close(th)?;
    release_target(t);
    cleanup::drain();
    result
}

/// `map_full_crowd` of `hold_rows`: this process holds MAX_THREADS threads
/// with their buffers and MAX_MAPPINGS - 1 mappings; a mapping of 8 pages
/// RX at `at` takes the last place.
#[cfg(feature = "icount")]
fn map_full_crowd(c: &Caller, at: u64) -> Result<(), &'static str> {
    let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
    let (h, _) = make_memory(c, 64)?;
    let mut others = [None; abi::MAX_THREADS as usize - 1];
    let far = 4 * REGION;
    let result = (|| {
        for (i, slot) in others.iter_mut().enumerate() {
            let t = thread::create(c.process, USER_VA, USER_VA, 0, 10, Policy::Fifo)
                .map_err(|_| "map_full_crowd: no thread")?;
            *slot = Some(t);
            thread::give_buffer(t, far + i * PAGE).map_err(|_| "map_full_crowd: no buffer")?;
        }
        let single = memory::create_whole(c.process, 1).map_err(|_| "no object")?;
        let filled = (0..abi::MAX_MAPPINGS as usize - 1).try_for_each(|i| {
            process::map_whole(c.process, single, far + (1 << 20) + i * PAGE, Access::Read)
                .map_err(|_| "map_full_crowd: a filler did not map")
        });
        // SAFETY: the reference of `create_whole` goes; the mappings hold it.
        unsafe { memory::release(single, CAUSE) };
        filled?;
        let len = 8 * PAGE_SIZE;
        let got = settled(
            c,
            Call::MemMap.number(),
            &[own.0, h.0, 0, len, at, Access::ReadExec.raw()],
        );
        check(got[0] == 0, "map_full_crowd: the mapping failed")?;
        let got = settled(
            c,
            Call::MemMap.number(),
            &[own.0, h.0, 0, len, at + len, Access::ReadExec.raw()],
        );
        check(
            got[0] == Error::LimitReached.code(),
            "map_full_crowd: a full table took a mapping",
        )
    })();
    for t in others.into_iter().flatten() {
        // SAFETY: the test owns the reference and never ran this thread.
        unsafe { thread::release(t, CAUSE) };
    }
    c.close(own)?;
    result
}

/// `thread_create_full` of `hold_rows`: MAX_MAPPINGS mappings stand in the
/// table, and a thread is made with its buffer at `buffer`, in no mapping,
/// which the walk of the table finds out at 128 entries.
#[cfg(feature = "icount")]
fn thread_create_full(c: &Caller, buffer: u64) -> Result<(), &'static str> {
    let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
    let (one, _) = make_memory(c, 1)?;
    let far = 4 * REGION;
    for i in 0..abi::MAX_MAPPINGS as usize {
        map_whole(c, own, one, 1, far + i * PAGE, Access::Read)?;
    }
    // The thread ends to a channel of the caller: the call reserves its slot.
    let ch = owned_channel(c.process)?;
    let exit = c.insert(Object::Channel(ch), Rights::NOTIFY)?;
    let scarce = Apart::scarce()?;
    let args = [
        own.0,
        USER_VA as u64,
        USER_VA as u64,
        0,
        1,
        FIFO,
        buffer,
        exit.0,
        1,
    ];
    let got = settled(c, Call::ThreadCreate.number(), &args);
    scarce.rejoin();
    check(got[0] == 0, "thread_create_full: no thread")?;
    c.close(Handle(got[1]))?;
    c.close(exit)?;
    c.close(own)?;
    c.close(one)
}

/// `map_lazy_present` of `hold_rows`: 16 pages of a lazy object that have
/// their frames (`mem_commit`) are mapped over six tables, a portion of
/// them at a time.
#[cfg(feature = "icount")]
fn map_lazy_present(c: &Caller) -> Result<(), &'static str> {
    let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
    let (h, _) = make_lazy(c, 32)?;
    let got = settled(c, Call::MemCommit.number(), &[h.0, 0, 16 * PAGE_SIZE]);
    check(got[0] == 0, "map_lazy_present: the commit failed")?;
    let va = (2 * REGION - 8 * PAGE) as u64;
    for scarce in [false, true] {
        let kept = if scarce { Some(Apart::scarce()?) } else { None };
        let at = va + if scarce { REGION as u64 } else { 0 };
        let got = settled(
            c,
            Call::MemMap.number(),
            &[own.0, h.0, 0, 16 * PAGE_SIZE, at, Access::ReadWrite.raw()],
        );
        if let Some(k) = kept {
            k.rejoin();
        }
        check(got[0] == 0, "map_lazy_present: the mapping failed")?;
    }
    c.close(own)
}

/// abi::MAX_THREADS threads of `t` with their buffers, which `threads`
/// holds, and MAX_MAPPINGS - 1 mappings of an object `t` pays for, all past 4
/// REGIONs.
#[cfg(feature = "icount")]
fn crowd(
    t: NonNull<Process>,
    threads: &mut [Option<NonNull<Thread>>; abi::MAX_THREADS as usize],
) -> Result<(), &'static str> {
    let far = 4 * REGION;
    for (i, slot) in threads.iter_mut().enumerate() {
        let made = thread::create(t, USER_VA, USER_VA, 0, 10, Policy::Fifo);
        *slot = Some(made.map_err(|_| "no thread")?);
        let buffer = thread::give_buffer(slot.expect("the thread"), far + i * PAGE);
        buffer.map_err(|_| "no buffer")?;
    }
    let single = memory::create_whole(t, 1).map_err(|_| "no memory object");
    single.and_then(|one| {
        let mapped = (0..abi::MAX_MAPPINGS as usize - 1).try_for_each(|i| {
            let va = far + (1 << 20) + i * PAGE;
            process::map_whole(t, one, va, Access::Read).map_err(|_| "a page did not map")
        });
        // SAFETY: the reference `create_whole` handed out goes; the
        // mappings hold the object.
        unsafe { memory::release(one, CAUSE) };
        mapped
    })
}

/// The portion of cleanup of a memory object of RELEASE_STEP - 1 pages,
/// which gives back the last pages, the node of their list and the
/// object's place and budget, whose frames each merge up to MAX_ORDER as
/// they go back (`Apart`), in ticks. An object made and closed first
/// leaves a free place in the pool of `c`, which then takes no frame for
/// it.
#[cfg(feature = "icount")]
fn release_ticks(c: &Caller) -> Result<u64, &'static str> {
    let (h, _) = make_memory(c, 1)?;
    c.close(h)?;
    cleanup::drain();
    let apart = Apart::take()?;
    let pages = kcore::pagelist::RELEASE_STEP - 1;
    let made = make_memory(c, pages as u64);
    apart.spread();
    let ticks = made.and_then(|(h, m)| {
        let alone = (0..pages).all(|i| memory::frame(m, i).is_multiple_of(BLOCK));
        c.close(h)?;
        let start = timer::now();
        cleanup::portion();
        let ticks = timer::now() - start;
        cleanup::drain();
        check(alone, "a frame of the object is not alone in its block")?;
        Ok(ticks)
    });
    apart.rejoin();
    ticks
}

/// dma_create and dma_release of `memory_portions_are_measured`.
#[cfg(feature = "icount")]
fn dma_ticks(c: &Caller) -> Result<(u64, u64), &'static str> {
    let r = c.insert(Object::Resource, Rights::DEVICE)?;
    let flags = abi::MEM_CONTIGUOUS | abi::MEM_UNCACHED;
    let args = [abi::MAX_CONTIGUOUS_PAGES * PAGE_SIZE, flags, r.0];
    let created = timed_entries(c, Call::MemCreate.number(), &args);
    c.close(r)?;
    let (first, rest, got) = created?;
    c.close(Handle(got[1]))?;
    cleanup::drain();
    let (h, _, _) = make_contiguous(c, 1, true)?;
    c.close(h)?;
    let start = timer::now();
    cleanup::portion();
    let release = timer::now() - start;
    cleanup::drain();
    Ok((first.max(rest), release))
}

/// The calls of the pins of an MSI device in their worst cases, in ticks
/// (kernel decision llq, 2026-12-18): `dma_pin` of the sixteenth object,
/// `DMA_PAGES` of 16 pages of an object of 64, `dma_unpin` of every one of
/// the 16 pins, whose last references queue 16 objects, and the longest
/// portion of cleanup of a device that holds 16 pins. Zeros where there is
/// no ITS to make a device.
#[cfg(feature = "icount")]
fn pins_are_measured(c: &Caller) -> Result<[u64; 4], &'static str> {
    if !arch::its::present() {
        return Ok([0; 4]);
    }
    thread::give_buffer(c.thread, BUFFER as usize).map_err(|_| "no buffer")?;
    let r = c.insert(Object::Resource, Rights::DEVICE)?;
    let m = c.created(Call::MsiCreate.number(), &[r.0, RID, 1])?;
    c.close(r)?;
    let (wide, _) = make_memory(c, 64)?;
    let mut pin = 0;
    c.call(Call::DmaPin.number(), &[m.0, wide.0]);
    for _ in 1..abi::DMA_PINS_MAX {
        let (h, _) = make_memory(c, 1)?;
        let start = timer::now();
        let got = c.call(Call::DmaPin.number(), &[m.0, h.0]);
        pin = pin.max(timer::now() - start);
        c.close(h)?;
        check(got[0] == 0, "dma_pin failed")?;
    }
    let start = timer::now();
    let got = c.call(
        Call::ObjectInfo.number(),
        &[m.0, abi::INFO_DMA_PAGES, 0, 48, 16],
    );
    let pages = timer::now() - start;
    check(got[0] == 0, "DMA_PAGES failed")?;
    c.close(wide)?;
    let start = timer::now();
    let got = c.call(Call::DmaUnpin.number(), &[m.0, abi::DMA_UNPIN_ALL]);
    let unpin_all = timer::now() - start;
    check(got[0] == 0, "dma_unpin failed")?;
    cleanup::drain();
    // A device with 16 pins goes: its portions, the longest of them.
    for _ in 0..abi::DMA_PINS_MAX {
        let (h, _) = make_memory(c, 1)?;
        c.call(Call::DmaPin.number(), &[m.0, h.0]);
        c.close(h)?;
    }
    c.close(m)?;
    let mut msi_clean = 0;
    for _ in 0..10_000 {
        let start = timer::now();
        cleanup::portion();
        msi_clean = msi_clean.max(timer::now() - start);
        if crate::cleanup::top().is_none() {
            break;
        }
    }
    cleanup::drain();
    Ok([pin, pages, unpin_all, msi_clean])
}

/// Device windows in their worst cases, under -icount (spec 15.3): the
/// first entry of device_window_create, whose pool of memory objects takes
/// a page; the longest entry of mem_map of 64 pages of a window, a portion
/// of 32 pages each with an interrupt pending all along, whose frames the
/// window gives without a read; and the portion of a window that goes.
/// The test prints `device window ticks: create=... map=... release=...`,
/// which xtask shows; no number fails it.
#[cfg(feature = "icount")]
pub fn device_windows_are_measured(_: &Boot) -> Result<(), &'static str> {
    /// 64 pages of the `virtio-mmio` transports of QEMU `virt`, which
    /// nothing reads.
    const WIDE: u64 = 0x0A00_0000;
    let objects = memory::in_use();
    let ticks = with_caller(|c| {
        let r = c.insert(Object::Resource, Rights::DEVICE)?;
        let start = timer::now();
        let got = c.call(
            Call::DeviceWindowCreate.number(),
            &[r.0, WIDE, 64 * PAGE_SIZE, 0],
        );
        let create = timer::now() - start;
        c.close(r)?;
        check(got[0] == 0, "device_window_create failed")?;
        let w = Handle(got[1]);
        let (t, th) = target_of(c)?;
        let args = [
            th.0,
            w.0,
            0,
            64 * PAGE_SIZE,
            USER_VA as u64,
            Access::ReadWrite.raw(),
        ];
        let map = timed_entries(c, Call::MemMap.number(), &args)
            .map(|(first, rest, _)| first.max(rest))
            .and_then(|map| unmap_whole(c, th, 64, USER_VA).map(|()| map));
        c.close(th)?;
        release_target(t);
        c.close(w)?;
        let start = timer::now();
        cleanup::portion();
        let release = timer::now() - start;
        cleanup::drain();
        let [pin, pages, unpin_all, msi_clean] = pins_are_measured(c)?;
        Ok([create, map?, release, pin, pages, unpin_all, msi_clean])
    })?;
    let [create, map, release, pin, pages, unpin_all, msi_clean] = ticks;
    kprintln!(
        "device window ticks: create={create} map={map} release={release} pin={pin} \
         pages={pages} unpin_all={unpin_all} msi_clean={msi_clean}"
    );
    check(
        memory::in_use() == objects,
        "a window of the measurements stayed",
    )
}

/// The level of the heap of `timer_firing_is_measured`, its payers, and
/// the receivers its firing wakes, one a timer. The payers have room for
/// every timer of the system (abi::MAX_SYSTEM_TIMERS) beside those of
/// levels 1-63.
const FIRE_LEVEL: u8 = 10;
#[cfg(feature = "icount")]
const FIRE_PAYERS: usize = (abi::MAX_SYSTEM_TIMERS as usize).div_ceil(abi::MAX_TIMERS as usize);
#[cfg(feature = "icount")]
const WOKEN: usize = timers::FIRE_PORTION;
/// Channels whose slots hold all the system's timers (abi::MAX_SOURCES each).
#[cfg(feature = "icount")]
const HEAP_CHANNELS: usize = 8;

/// The timers of programs in their worst cases under -icount (spec 10,
/// 15.3), in ticks:
/// - interrupt: the timers' part of the kernel's timer interrupt
///   (timer::expire) with the top of every level of 1-63 expired, which
///   queues 63 firings;
/// - fire: the portion of cleanup of the firing of FIRE_LEVEL, whose heap
///   holds every timer of the system but the 62 of the other levels, of
///   FIRE_PAYERS payers, abi::MAX_SYSTEM_TIMERS in all, the next one
///   refused with LIMIT_REACHED: it takes FIRE_PORTION expired ones off a
///   heap of depth 13, and each wakes a receiver that waits in a channel
///   of its own;
/// - set: timer_set of the top of that heap, among 63 levels with timers
///   and none pending, to a deadline before every other: it leaves the
///   root, the walk of the levels follows, and it climbs back to the root;
/// - timers_8192: timer_cancel of that timer, the root then: the last node
///   of the heap takes its place and goes down 13 steps (spec 10).
///
/// The test prints them in one line, `timer portions ticks: interrupt=...
/// fire=... set=... timers_8192=...`, which xtask shows; no number fails
/// it (spec 15.3).
#[cfg(feature = "icount")]
pub fn timer_firing_is_measured(_: &Boot) -> Result<(), &'static str> {
    let counts = (
        timers::in_use(),
        channel::in_use(),
        thread::in_use(),
        process::in_use(),
    );
    let ticks = with_caller(|c| {
        let owner = process::create_root(QUOTA, 128, CEILING).map_err(|_| "no process");
        let ticks = owner.and_then(|owner| {
            let ticks = firing_ticks(c, owner);
            // SAFETY: the test's reference goes; the handles went with it.
            unsafe { process::release(owner, CAUSE) };
            ticks
        });
        cleanup::drain();
        ticks
    })?;
    let [interrupt, fire, set, cancel] = ticks;
    kprintln!(
        "timer portions ticks: interrupt={interrupt} fire={fire} set={set} timers_8192={cancel}"
    );
    check(
        (
            timers::in_use(),
            channel::in_use(),
            thread::in_use(),
            process::in_use(),
        ) == counts,
        "a timer, a channel, a thread or a process of the measurements stayed",
    )
}

/// The three counts of `timer_firing_is_measured`: `owner` holds the
/// channels, their receivers and the timers of levels 1-63, with the
/// handles that keep them; each payer holds its timers.
#[cfg(feature = "icount")]
fn firing_ticks(c: &Caller, owner: NonNull<Process>) -> Result<[u64; 4], &'static str> {
    let mut receivers = [None; WOKEN];
    let mut payers = [None; FIRE_PAYERS];
    let ticks = heap_ticks(c, owner, &mut receivers, &mut payers);
    for t in receivers.into_iter().flatten() {
        // SAFETY: the test's reference goes, and the kernel's first: the
        // thread leaves the scheduler.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    for p in payers.into_iter().flatten() {
        // SAFETY: the test's reference goes; its handles hold its timers.
        unsafe { process::release(p, CAUSE) };
    }
    ticks
}

/// A channel of `owner` at FIRE_LEVEL with a handle with RECEIVE in its
/// table, which holds it.
fn owned_channel(owner: NonNull<Process>) -> Result<NonNull<Channel>, &'static str> {
    let c = channel::create(owner, FIRE_LEVEL).map_err(|_| "no channel")?;
    let h = process::insert_handle(owner, Object::Channel(c), Rights::RECEIVE);
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    h.map(|_| c).map_err(|_| "a handle did not go in")
}

/// A timer of `payer` on `ch` at `level`, armed for `deadline` in ticks,
/// with a handle in the table of `payer`, which holds it.
#[cfg(feature = "icount")]
fn held_timer(
    payer: NonNull<Process>,
    ch: NonNull<Channel>,
    level: u8,
    deadline: u64,
) -> Result<NonNull<Timer>, &'static str> {
    let t = timers::create(payer, ch, 0, level).map_err(|_| "no timer")?;
    let armed = timers::set(t, deadline, CAUSE);
    let h = process::insert_handle(payer, Object::Timer(t), OWNER_RIGHTS);
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the timer.
    unsafe { timers::release(t, CAUSE) };
    armed.map_err(|_| "a timer was not armed")?;
    h.map(|_| t).map_err(|_| "a handle did not go in")
}

/// A new thread of `owner` waits in receive on `ch`: it starts, runs as
/// far as the scheduler knows, and its receive finds nothing.
fn waiting(owner: NonNull<Process>, ch: NonNull<Channel>) -> Result<NonNull<Thread>, &'static str> {
    let t = thread::create(owner, USER_VA, USER_VA, 0, 5, Policy::Fifo).map_err(|_| "no thread")?;
    thread::start(t).map_err(|_| "a thread did not start")?;
    // SAFETY: the scheduler's threads are alive.
    let picked = sched::locked(|k| unsafe { k.s.pick(timer::now(), None) });
    check(
        matches!(picked, kcore::sched::Decision::Run(r) if r == t),
        "the new thread did not run",
    )?;
    channel::receive(t, ch, true).map_err(|_| "the receiver did not wait")?;
    Ok(t)
}

/// `waiting` for a receiver bound to `b`; with `debt` it keeps every
/// replenishment in use and a debt just under two budgets (`in_debt`).
#[cfg(feature = "icount")]
fn waiting_with(
    owner: NonNull<Process>,
    ch: NonNull<Channel>,
    b: NonNull<crate::budget::Budget>,
    debt: bool,
) -> Result<NonNull<Thread>, &'static str> {
    let t = thread::create(owner, USER_VA, USER_VA, 0, 5, Policy::Fifo).map_err(|_| "no thread")?;
    {
        let _section = crate::obj::lock();
        crate::budget::bind(t, b).map_err(|_| "a budget did not bind")?;
    }
    thread::start(t).map_err(|_| "a thread did not start")?;
    pick(t)?;
    if debt {
        short_runs(t)?;
        check(
            replenishments(t) == kcore::budget::MAX_REPLENISHMENTS,
            "a waiter holds too few replenishments",
        )?;
    }
    channel::receive(t, ch, true).map_err(|_| "the receiver did not wait")?;
    if !debt {
        return Ok(t);
    }
    let _section = crate::obj::lock();
    // SAFETY: the thread is alive and waits.
    sched::locked(|k| unsafe { k.s.owe(t, timer::frequency() / 10_000 * 199 / 100, true) });
    Ok(t)
}

/// Builds what `timer_firing_is_measured` measures and measures it; the
/// receivers and the payers go into `receivers` and `payers` for the
/// caller to let go.
#[cfg(feature = "icount")]
fn heap_ticks(
    c: &Caller,
    owner: NonNull<Process>,
    receivers: &mut [Option<NonNull<Thread>>; WOKEN],
    payers: &mut [Option<NonNull<Process>>; FIRE_PAYERS],
) -> Result<[u64; 4], &'static str> {
    // The full heap still needs eight channels of MAX_SLOTS each even
    // when a stamped firing wakes only seven receivers.
    let mut channels = [None; HEAP_CHANNELS];
    for ch in &mut channels {
        *ch = Some(owned_channel(owner)?);
    }
    // Each receiver has a budget of one replenishment, so its wake puts an
    // event into the heap: the costliest wake a firing makes.
    for (ch, r) in channels.iter().flatten().zip(receivers.iter_mut()) {
        let t = running(owner)?;
        *r = Some(t);
        let second = timer::frequency();
        let b = crate::budget::create(owner, 0, second / 10_000, second, 1, 1, None)
            .map_err(|_| "no budget")?;
        let bound = {
            let _section = crate::obj::lock();
            crate::budget::bind(t, b)
        };
        // SAFETY: the reference `create` handed out goes; the binding keeps
        // the budget.
        unsafe { crate::budget::release(b, CAUSE) };
        bound.map_err(|_| "a budget did not bind")?;
        channel::receive(t, *ch, true).map_err(|_| "the receiver did not wait")?;
    }
    let channels = channels.map(|ch| ch.expect("a channel"));
    // The later timers of the heap by the order they go in, so that a
    // timer that leaves the root takes the last node down to a leaf.
    let far = timer::now() + 1_000_000_000;
    let lc = owned_channel(owner)?;
    let mut levels = [None; kcore::timer::LEVELS];
    for (l, t) in levels.iter_mut().enumerate() {
        *t = Some(held_timer(owner, lc, l as u8 + 1, 2 * far + l as u64)?);
    }
    // FIRE_LEVEL takes the rest of the system's timers: the next one is
    // refused, though its payer has room.
    let mut early = [None; WOKEN];
    let mut top = None;
    let mut refused = false;
    'fill: for (i, payer) in payers.iter_mut().enumerate() {
        let p = process::create_root(QUOTA, 256, CEILING).map_err(|_| "no payer")?;
        *payer = Some(p);
        for j in 0..abi::MAX_TIMERS as usize {
            if timers::in_use() + crate::budget::in_use() == abi::MAX_SYSTEM_TIMERS as usize {
                match timers::create(p, channels[0], 0, FIRE_LEVEL) {
                    Err(e) => refused = e == Error::LimitReached,
                    // SAFETY: the reference `create` handed out goes, and
                    // the timer with it.
                    Ok(t) => unsafe { timers::release(t, CAUSE) },
                }
                break 'fill;
            }
            let n = i * abi::MAX_TIMERS as usize + j;
            let t = held_timer(p, channels[n % channels.len()], FIRE_LEVEL, far + n as u64)?;
            match n {
                n if n < WOKEN => early[n] = Some(t),
                n if n == WOKEN => top = Some(t),
                _ => {}
            }
        }
    }
    check(
        refused,
        "a timer past abi::MAX_SYSTEM_TIMERS was made, or the system did not fill",
    )?;
    let top = top.expect("the top of the heap");
    let h = c.insert(Object::Timer(top), OWNER_RIGHTS)?;
    let before = timer::clock().ticks_to_ns(far / 2);
    let start = timer::now();
    c.succeeds(Call::TimerSet.number(), &[h.0, before], &[])?;
    let set = timer::now() - start;
    // The timer is the root now: its cancel takes the last node down.
    let start = timer::now();
    c.succeeds(Call::TimerCancel.number(), &[h.0], &[])?;
    let cancel = timer::now() - start;
    c.close(h)?;
    // Every level expires, and the heap's receivers' timers first of all.
    let at = timer::now() + 2_000_000;
    for (n, t) in early.into_iter().flatten().enumerate() {
        timers::set(t, at + n as u64, CAUSE).map_err(|_| "a timer was not armed")?;
    }
    for (l, t) in levels.into_iter().flatten().enumerate() {
        timers::set(t, at + 100 + l as u64, CAUSE).map_err(|_| "a timer was not armed")?;
    }
    while timer::now() <= at + 200 {}
    let queued = cleanup::len();
    let start = timer::now();
    timers::expire(timer::now());
    let interrupt = timer::now() - start;
    check(
        cleanup::len() == queued + kcore::timer::LEVELS as u64,
        "the interrupt did not queue the firing of every level",
    )?;
    while cleanup::top().is_some_and(|l| l > FIRE_LEVEL) {
        cleanup::portion();
    }
    let start = timer::now();
    cleanup::portion();
    let fire = timer::now() - start;
    // SAFETY: the receivers are alive; only their states are read.
    let woke = receivers
        .iter()
        .flatten()
        .all(|t| unsafe { t.as_ref() }.sched.state() == State::Ready);
    let inserted = receivers.iter().flatten().all(|t| {
        // SAFETY: the receivers are alive; only their states are read.
        let server = unsafe { t.as_ref() }.sched.server();
        // SAFETY: a budget lives as long as the receiver bound to it.
        server.is_some_and(|s| unsafe { s.as_ref() }.holds_event())
    });
    cleanup::drain();
    check(woke, "a receiver of the heap's timers did not wake")?;
    check(
        inserted,
        "the wake of a receiver put no event into the heap",
    )?;
    Ok([interrupt, fire, set, cancel])
}

/// The process-control contract, including check order and unchanged results.
pub fn process_control_checks_its_arguments(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let n = Call::ProcessControl.number();
        let p = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no target")?;
        let result = (|| {
            let h = c.insert(Object::Process(p), Rights::MANAGE)?;
            let denied = c.insert(Object::Process(p), Rights::NONE)?;
            let wrong = c.insert(Object::Thread(c.thread), Rights::MANAGE)?;
            c.fails(n, &[0, 2, 64], Error::InvalidArgs)?;
            c.fails(n, &[0, 0, 64], Error::InvalidArgs)?;
            c.fails(n, &[0, 0, 0], Error::BadHandle)?;
            c.fails(n, &[wrong.0, 0, 0], Error::WrongType)?;
            c.fails(n, &[denied.0, 0, 11], Error::AccessDenied)?;
            c.fails(n, &[h.0, 0, 11], Error::AccessDenied)?;
            for action in [0, 0, 1, 1] {
                c.succeeds_waiting(n, &[h.0, action, 0], &[])?;
            }
            // SAFETY: the handle and test hold the target.
            unsafe {
                process::end(p, ProcessState::Killed, CAUSE);
            }
            c.fails(n, &[h.0, 0, 0], Error::BadState)?;
            c.fails(n, &[h.0, 1, 0], Error::BadState)?;
            for handle in [h, denied, wrong] {
                c.close(handle)?;
            }
            Ok(())
        })();
        // SAFETY: the test's reference goes.
        unsafe {
            process::release(p, CAUSE);
        }
        cleanup::drain();
        result
    })
}

/// Measure the locked pick + park_selected test scope for each ready thread.
/// The surrounding exit-loop poll, decision setup and EL0 return are excluded.
fn park_crowd(count: usize) -> Result<u64, &'static str> {
    let mut longest = 0;
    for _ in 0..count {
        let start = timer::now();
        let parked = sched::locked(|k| {
            // SAFETY: the scheduler owns its threads.
            let kcore::sched::Decision::Run(t) = (unsafe { k.s.pick(timer::now(), None) }) else {
                return false;
            };
            process::park_selected(t, k)
        });
        longest = longest.max(timer::now() - start);
        check(parked, "a suspended thread escaped its EL0 gate")?;
    }
    Ok(longest)
}

/// Ready, IPC and timer waiters retain their results while suspended.
pub fn suspended_crowds_keep_waits_and_continue(_: &Boot) -> Result<(), &'static str> {
    for kind in 0..4 {
        suspension_crowd(kind, false)?;
    }
    Ok(())
}

/// The continuation of a suspended process runs at the top level of its
/// parked threads, also one that rose while the continuation was queued
/// (spec 7.7): a lower level would let a thread it continued run while a
/// higher one is still parked. More threads than one portion continues
/// stand in the list, and the top goes with the empty list.
pub fn a_continuation_runs_at_the_top_parked_level(_: &Boot) -> Result<(), &'static str> {
    const PARKED: usize = 40;
    let counts = (process::in_use(), thread::in_use());
    let p = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no process")?;
    let mut threads = [None; PARKED];
    let result = (|| {
        for (i, place) in threads.iter_mut().enumerate() {
            let level = if i == PARKED - 1 { 30 } else { 10 };
            let t = thread::create(p, USER_VA, USER_VA, 0, level, Policy::Fifo)
                .map_err(|_| "no thread")?;
            thread::start(t).map_err(|_| "a thread did not start")?;
            *place = Some(t);
        }
        let parked = threads[0].expect("a thread");
        let suspend_and_resume = || {
            process::control(p, true, 2).map_err(|_| "stop failed")?;
            park_crowd(PARKED)?;
            process::control(p, false, 2).map_err(|_| "continue failed")
        };
        suspend_and_resume()?;
        check(cleanup::top() == Some(30), "the continuation ran below 30")?;
        {
            let _section = crate::obj::lock();
            // SAFETY: the thread is alive and parked.
            sched::locked(|k| unsafe { k.s.boost(parked, 40, 63, false) });
        }
        check(
            cleanup::top() == Some(40),
            "a rise did not lift the continuation",
        )?;
        cleanup::portion();
        check(cleanup::top() == Some(40), "the rest continued below 40")?;
        cleanup::drain();
        {
            let _section = crate::obj::lock();
            // SAFETY: the thread is alive.
            sched::locked(|k| unsafe { k.s.unboost(parked) });
        }
        suspend_and_resume()?;
        check(cleanup::top() == Some(30), "an old top level stayed")
    })();
    cleanup::drain();
    for t in threads.into_iter().flatten() {
        // SAFETY: the test's reference goes, and the kernel's first.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    // SAFETY: the test's reference goes.
    unsafe { process::release(p, CAUSE) };
    cleanup::drain();
    result?;
    check(
        (process::in_use(), thread::in_use()) == counts,
        "a process or a thread stayed",
    )
}

/// A new stop cancels remaining continuation work; kill reuses its item.
pub fn suspended_crowds_stop_again_and_die(_: &Boot) -> Result<(), &'static str> {
    suspension_crowd(0, true).map(drop)
}

/// 128 threads, using every legal priority on the ready path. A timer wait
/// is a receive: its channel and timer belong to that same process.
fn suspension_crowd(kind: u8, stop_again: bool) -> Result<[u64; 6], &'static str> {
    /// Threads one portion of a continuation unparks.
    const PORTION: usize = process::UNPARK_PORTION;
    let counts = (
        process::in_use(),
        thread::in_use(),
        timers::in_use(),
        channel::in_use(),
    );
    let p = process::create_root(QUOTA, 512, CEILING).map_err(|_| "no crowd process")?;
    let mut threads = [None; abi::MAX_THREADS as usize];
    let mut channels = [None; abi::MAX_THREADS as usize];
    let mut alarms = [None; abi::MAX_THREADS as usize];
    let result = (|| {
        for i in 0..threads.len() {
            let t = if kind == 0 {
                let t = thread::create(p, USER_VA, USER_VA, 0, 10, Policy::RoundRobin)
                    .map_err(|_| "no crowd thread")?;
                thread::start(t).map_err(|_| "crowd start failed")?;
                t
            } else {
                let ch = owned_channel(p)?;
                channels[i] = Some(ch);
                let t = if kind == 3 {
                    let t = running(p)?;
                    check(
                        channel::send(t, Via::Channel(ch), Desc::from_send(0).unwrap(), &[])
                            == Ok(None),
                        "crowd sender failed to wait",
                    )?;
                    t
                } else {
                    waiting(p, ch)?
                };
                if kind == 2 {
                    let tm =
                        timers::create(p, ch, i as u64 + 1, 5).map_err(|_| "no crowd timer")?;
                    alarms[i] = Some(tm);
                    timers::set(tm, timer::now() + 1_000_000_000, CAUSE)
                        .map_err(|_| "timer set failed")?;
                }
                t
            };
            threads[i] = Some(t);
        }
        let start = timer::now();
        process::control(p, true, CAUSE).map_err(|_| "crowd stop failed")?;
        let stop = timer::now() - start;
        check(cleanup::len() == 0, "stop queued work")?;
        if kind != 0 {
            check(
                threads
                    .iter()
                    .flatten()
                    // SAFETY: The test retains every crowd thread until teardown.
                    .all(|t| unsafe { t.as_ref().sched.state() == State::Waiting }),
                "stop changed a wait",
            )?;
            for i in 0..threads.len() {
                if kind == 1 {
                    channel::notify(channels[i].unwrap(), 1, CAUSE)
                        .map_err(|_| "crowd notify failed")?;
                } else if kind == 3 {
                    // SAFETY: The test owns this waiting sender and its process.
                    unsafe { sched::interrupt(threads[i].unwrap(), CAUSE) }
                        .map_err(|_| "sender interruption failed")?;
                } else {
                    let tm = alarms[i].unwrap();
                    timers::set(tm, 0, CAUSE).map_err(|_| "expired timer failed")?;
                }
            }
        }
        let park = park_crowd(threads.len())?;
        if kind == 0 {
            // Change levels after parking so the continuation portions span
            // all 63 legal levels, 31 of them odd ones in the first portion.
            for (i, t) in threads.iter().flatten().enumerate() {
                let level = if i < PORTION {
                    2 * i % 63 + 1
                } else {
                    i % 63 + 1
                };
                sched::set_priority(*t, level as u8, Policy::RoundRobin, false)
                    .map_err(|_| "parked spread priority failed")?;
            }
        }
        check(
            threads
                .iter()
                .flatten()
                .all(|t| thread::info(*t).0.state == abi::ThreadState::Parked),
            "object_info lost Parked",
        )?;
        let t = threads[0].unwrap();
        // SAFETY: the test holds the parked thread, with no IPC wait.
        check(
            // SAFETY: The test retains this parked thread with no IPC wait.
            unsafe { sched::interrupt(t, CAUSE) } == Err(Error::BadState),
            "interrupt took a parked thread",
        )?;
        // SAFETY: The retained parked thread cannot run during upcall setup.
        unsafe {
            (*t.as_ptr()).upcall.bind(USER_VA as u64).unwrap();
            (*t.as_ptr())
                .upcall
                .control(abi::UpcallControl::Enable, 0, 0)
                .unwrap();
        }
        check(
            // SAFETY: The test retains the parked thread and its bound upcall.
            unsafe { sched::request_upcall(t, sched::Cause::At(CAUSE)) } == Ok(()),
            "upcall refused a parked thread",
        )?;
        sched::set_priority(t, 40, Policy::Fifo, false).map_err(|_| "parked priority failed")?;
        // SAFETY: The scheduler lock guards this retained thread during boosts.
        sched::locked(|k| unsafe {
            k.s.boost(t, 60, 63, true);
            k.s.unboost(t);
        });
        let start = timer::now();
        process::control(p, false, CAUSE).map_err(|_| "crowd continue failed")?;
        let continue_call = timer::now() - start;
        cleanup::take_longest();
        let start = timer::now();
        cleanup::portion();
        let portion = timer::now() - start;
        let ready = || {
            threads
                .iter()
                .flatten()
                // SAFETY: The test retains every crowd thread until teardown.
                .filter(|t| unsafe { t.as_ref().sched.state() == State::Ready })
                .count()
        };
        check(
            ready() == PORTION && cleanup::len() == 1,
            "continuation exceeded its portion or lost its rest",
        )?;
        let mut stop_cancel = 0;
        if stop_again {
            // The remaining portion holds one queued process reference.
            // This scope includes removing its item and releasing that reference.
            let start = timer::now();
            process::control(p, true, CAUSE).map_err(|_| "second stop failed")?;
            stop_cancel = timer::now() - start;
            check(
                cleanup::len() == 0,
                "second stop left a continuation queued",
            )?;
            park_crowd(PORTION)?;
            check(ready() == 0, "a thread ran after the second stop")?;
            process::control(p, false, CAUSE).map_err(|_| "second continue failed")?;
            cleanup::portion();
            // Kill while 96 parked and PORTION ready share a continuation item.
            // SAFETY: The test retains p while ending its process and threads.
            unsafe {
                process::end(p, ProcessState::Killed, CAUSE);
            }
            check(
                cleanup::len() == 1 && cleanup::top() == Some(63),
                "kill failed to replace continuation at S",
            )?;
            cleanup::drain();
            check(
                threads
                    .iter()
                    .flatten()
                    // SAFETY: The test still holds each thread reference after process teardown.
                    .all(|t| unsafe { t.as_ref().sched.state() == State::Dead }),
                "kill left a parked thread",
            )?;
        } else {
            while cleanup::len() > 0 {
                cleanup::portion();
            }
            check(ready() == 128, "continuation failed to finish")?;
            if kind == 0 {
                check(
                    sched::locked(|k| (1..=63).all(|level| k.s.ready().first(level).is_some())),
                    "the continuation missed a legal priority level",
                )?;
            }
            if kind != 0 {
                for t in threads.iter().flatten() {
                    // SAFETY: The test retains each thread; these test threads never enter EL0.
                    let x = unsafe { &t.as_ref().regs.x };
                    let preserved = if kind == 3 {
                        x[0] == Error::Interrupted.code()
                    } else {
                        x[0] == 0 && x[2] == 1
                    };
                    check(preserved, "an IPC result changed while parked")?;
                }
            }
        }
        kprintln!(
            "suspension layout: process={} slots={} thread={} thread_slots={}",
            core::mem::size_of::<Process>(),
            kcore::slab::Pool::<Process>::PER_PAGE,
            core::mem::size_of::<Thread>(),
            kcore::slab::Pool::<Thread>::PER_PAGE
        );
        Ok([
            stop,
            park,
            continue_call,
            portion,
            stop_cancel,
            cleanup::take_longest(),
        ])
    })();
    for tm in alarms.into_iter().flatten() {
        // SAFETY: Each timer has the reference returned by create, released once here.
        unsafe {
            timers::release(tm, CAUSE);
        }
    }
    for t in threads.into_iter().flatten() {
        // SAFETY: Each thread has the retained creation reference; exit precedes release.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    // SAFETY: The test releases its retained process creation reference once.
    unsafe {
        process::release(p, CAUSE);
    }
    cleanup::drain();
    result.and_then(|ticks| {
        check(
            counts
                == (
                    process::in_use(),
                    thread::in_use(),
                    timers::in_use(),
                    channel::in_use(),
                ),
            "a suspension object stayed",
        )?;
        Ok(ticks)
    })
}

/// Where the armed kill of `continuation_ended_while_its_portion_runs` goes
/// off: the process to end and the point.
static KILL_AT_POINT: Lock<Option<(usize, KillPoint)>> = Lock::new(None);

/// What another CPU does at the armed point: 0 ends the process, 1 suspends
/// it, 2 suspends it and resumes it.
static AT_POINT: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

#[derive(Clone, Copy, PartialEq)]
enum KillPoint {
    /// After the portion took the item off the queue.
    Taken,
    /// After the first section of the continuation's portion.
    Section(usize),
}

/// Whether `KILL_AT_POINT` is armed: the points read it first, so that a
/// portion the tests measure pays one load for them.
static KILL_ARMED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Whether the kill is armed.
#[inline(always)]
pub fn kill_armed() -> bool {
    KILL_ARMED.load(core::sync::atomic::Ordering::Relaxed)
}

fn kill_at(point: KillPoint) {
    if !KILL_ARMED.load(core::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let _test = crate::obj::test_scope();
    let armed = {
        let mut armed = KILL_AT_POINT.lock();
        match *armed {
            Some((process, at)) if at == point => {
                KILL_ARMED.store(false, core::sync::atomic::Ordering::Relaxed);
                armed.take().map(|_| process)
            }
            _ => None,
        }
    };
    if let Some(process) = armed.and_then(|p| NonNull::new(p as *mut Process)) {
        match AT_POINT.load(core::sync::atomic::Ordering::Relaxed) {
            // SAFETY: the test holds a reference to the process.
            0 => unsafe {
                process::end(process, ProcessState::Killed, CAUSE);
            },
            action => {
                let stopped = process::control(process, true, CAUSE).is_ok();
                assert!(stopped, "the suspension at the point failed");
                if action == 2 {
                    let went = process::control(process, false, CAUSE).is_ok();
                    assert!(went, "the resume at the point failed");
                }
            }
        }
    }
}

/// A process with `crowd` parked threads continues, and at `portion_taken`
/// another CPU suspends it, and with `again` resumes it. The continuation
/// keeps its one reference and its one item: the process stands once in the
/// queue at most, and every thread is parked or ready.
fn suspended_after_the_queue_gave_it_up(crowd: usize, again: bool) -> Result<(), &'static str> {
    const CROWD: usize = 80;
    let counts = (process::in_use(), thread::in_use());
    cleanup::drain();
    let p = process::create_root(QUOTA, 512, CEILING).map_err(|_| "no crowd process")?;
    let mut threads = [None; CROWD];
    let result = (|| {
        for slot in threads[..crowd].iter_mut() {
            let t = thread::create(p, USER_VA, USER_VA, 0, 10, Policy::RoundRobin)
                .map_err(|_| "no crowd thread")?;
            thread::start(t).map_err(|_| "crowd start failed")?;
            *slot = Some(t);
        }
        process::control(p, true, CAUSE).map_err(|_| "stop failed")?;
        park_crowd(crowd)?;
        process::control(p, false, CAUSE).map_err(|_| "continue failed")?;
        check(cleanup::len() == 1, "the continuation was not queued")?;
        AT_POINT.store(1 + u8::from(again), core::sync::atomic::Ordering::Relaxed);
        *KILL_AT_POINT.lock() = Some((p.as_ptr() as usize, KillPoint::Taken));
        KILL_ARMED.store(true, core::sync::atomic::Ordering::Relaxed);
        cleanup::portion();
        check(
            KILL_AT_POINT.lock().take().is_none(),
            "the test point did not run",
        )?;
        check(cleanup::len() <= 1, "the process stands twice in the queue")?;
        cleanup::drain();
        let parked = |want: State| {
            threads
                .iter()
                .flatten()
                // SAFETY: the test still holds each thread reference.
                .all(|t| unsafe { t.as_ref().sched.state() } == want)
        };
        if !again {
            check(parked(State::Parked), "a suspension let a thread go")?;
            process::control(p, false, CAUSE).map_err(|_| "the last continue failed")?;
            cleanup::drain();
        }
        check(parked(State::Ready), "a thread did not continue")
    })();
    *KILL_AT_POINT.lock() = None;
    KILL_ARMED.store(false, core::sync::atomic::Ordering::Relaxed);
    AT_POINT.store(0, core::sync::atomic::Ordering::Relaxed);
    for t in threads.into_iter().flatten() {
        // SAFETY: each thread has the test's creation reference.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    // SAFETY: the test's reference to the process goes once.
    unsafe { process::release(p, CAUSE) };
    cleanup::drain();
    result?;
    check(
        counts == (process::in_use(), thread::in_use()),
        "an object of the continuation stayed",
    )
}

pub fn continuation_suspended_after_the_queue_gave_it_up(_: &Boot) -> Result<(), &'static str> {
    suspended_after_the_queue_gave_it_up(80, false)
}

pub fn continuation_resumed_after_the_queue_gave_it_up(_: &Boot) -> Result<(), &'static str> {
    suspended_after_the_queue_gave_it_up(80, true)
}

/// The test point after the cleanup portion took an item off the queue.
pub fn portion_taken() {
    kill_at(KillPoint::Taken);
}

/// The test point after a section of a continuation's portion.
pub fn section_done(number: usize) {
    kill_at(KillPoint::Section(number));
}

/// A process with `crowd` parked threads continues, so its continuation
/// queues; the kill that ends it comes at `point` of the continuation's
/// portion, as it does from another CPU: the item has left the queue, or
/// the portion's section is over, with work left (the item stands in the
/// queue again) or none. The teardown takes over the continuation's
/// reference and item: nothing stands in the queue twice, the stages run,
/// and every object goes.
fn continuation_ended_at(point: KillPoint, crowd: usize) -> Result<(), &'static str> {
    const CROWD: usize = 80;
    let crowd = crowd.min(CROWD);
    let counts = (process::in_use(), thread::in_use());
    cleanup::drain();
    let p = process::create_root(QUOTA, 512, CEILING).map_err(|_| "no crowd process")?;
    let mut threads = [None; CROWD];
    let result = (|| {
        for slot in threads[..crowd].iter_mut() {
            let t = thread::create(p, USER_VA, USER_VA, 0, 10, Policy::RoundRobin)
                .map_err(|_| "no crowd thread")?;
            thread::start(t).map_err(|_| "crowd start failed")?;
            *slot = Some(t);
        }
        process::control(p, true, CAUSE).map_err(|_| "stop failed")?;
        park_crowd(crowd)?;
        process::control(p, false, CAUSE).map_err(|_| "continue failed")?;
        check(cleanup::len() == 1, "the continuation was not queued")?;
        *KILL_AT_POINT.lock() = Some((p.as_ptr() as usize, point));
        KILL_ARMED.store(true, core::sync::atomic::Ordering::Relaxed);
        cleanup::portion();
        let left = KILL_AT_POINT.lock().take();
        check(left.is_none(), "the test point did not run")?;
        check(
            process::progress(p).0 != Stage::Whole,
            "the kill did not begin the teardown",
        )?;
        check(
            cleanup::len() == 1,
            "the process does not stand once in the queue",
        )?;
        cleanup::drain();
        check(
            threads
                .iter()
                .flatten()
                // SAFETY: the test still holds each thread reference.
                .all(|t| unsafe { t.as_ref().sched.state() == State::Dead }),
            "the teardown left a parked thread",
        )
    })();
    *KILL_AT_POINT.lock() = None;
    KILL_ARMED.store(false, core::sync::atomic::Ordering::Relaxed);
    for t in threads.into_iter().flatten() {
        // SAFETY: each thread has the test's creation reference.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    // SAFETY: the test's reference to the process goes once.
    unsafe { process::release(p, CAUSE) };
    cleanup::drain();
    result?;
    check(
        counts == (process::in_use(), thread::in_use()),
        "an object of the continuation stayed",
    )
}

/// The kill comes after the portion took the continuation's item off the
/// queue, before its work runs.
pub fn continuation_ended_after_the_queue_gave_it_up(_: &Boot) -> Result<(), &'static str> {
    continuation_ended_at(KillPoint::Taken, 80)
}

/// The kill comes after the section of the continuation's portion, which
/// leaves work for the next portion: the process stands in the queue by
/// then.
pub fn continuation_ended_between_its_sections(_: &Boot) -> Result<(), &'static str> {
    continuation_ended_at(KillPoint::Section(0), 80)
}

/// The kill comes after the section of a portion that ended the
/// continuation: the queue's reference went with it.
pub fn continuation_ended_after_its_last_section(_: &Boot) -> Result<(), &'static str> {
    continuation_ended_at(KillPoint::Section(0), process::UNPARK_PORTION)
}

/// A thread of a process that ended and that the stage Threads has not taken
/// off yet stops at the gate before EL0, as one of a suspended process does:
/// on more cores another core may select it in the portions between.
pub fn ending_process_stops_its_threads_at_the_gate(_: &Boot) -> Result<(), &'static str> {
    let counts = (process::in_use(), thread::in_use());
    let p = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no process")?;
    let mut thread_made = None;
    let result = (|| {
        let t = thread::create(p, USER_VA, USER_VA, 0, 10, Policy::RoundRobin)
            .map_err(|_| "no thread")?;
        thread_made = Some(t);
        thread::start(t).map_err(|_| "start failed")?;
        // SAFETY: The test retains p while ending it.
        unsafe {
            process::end(p, ProcessState::Killed, CAUSE);
        }
        check(
            // SAFETY: The test retains the thread.
            unsafe { t.as_ref().sched.state() } == State::Ready,
            "the end took the thread off before its portion",
        )?;
        // The cleanup queue has not run: the thread is selectable.
        let parked = sched::locked(|k| {
            // SAFETY: The scheduler owns its threads.
            let kcore::sched::Decision::Run(r) = (unsafe { k.s.pick(timer::now(), None) }) else {
                return Err("the thread of the ending process was not selectable");
            };
            check(r == t, "another thread was selected")?;
            Ok(process::park_selected(r, k))
        })?;
        check(parked, "a thread of an ending process escaped its EL0 gate")?;
        check(
            thread::info(t).0.state == abi::ThreadState::Parked,
            "the thread of an ending process was not parked",
        )
    })();
    if let Some(t) = thread_made {
        // SAFETY: The test holds the creation reference; exit precedes release.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    // SAFETY: The test releases its process creation reference once.
    unsafe {
        process::release(p, CAUSE);
    }
    cleanup::drain();
    result?;
    check(
        counts == (process::in_use(), thread::in_use()),
        "an ending-process object stayed",
    )
}

/// Accepted replies are delivered whole; the client parks before EL0.
pub fn suspended_reply_keeps_its_result(_: &Boot) -> Result<(), &'static str> {
    with_reply_wait(true, |w| {
        process::control(w.client, true, CAUSE).map_err(|_| "stop failed")?;
        check(w.waits(w.t), "suspension withdrew the accepted request")?;
        check(
            w.reply(w.r, w.token) == Ok(()),
            "reply blocked on suspension",
        )?;
        check(w.has_reply(w.t), "suspended reply was incomplete")?;
        // End the receiver, leaving the client as the sole ready thread.
        // SAFETY: The reply fixture retains the receiver throughout this closure.
        unsafe {
            sched::exit(w.r, CAUSE);
        }
        park_crowd(1)?;
        process::control(w.client, false, CAUSE).map_err(|_| "continue failed")?;
        cleanup::portion();
        check(w.has_reply(w.t), "continuation changed the reply")
    })
}

#[cfg(feature = "icount")]
pub fn suspension_paths_are_measured(_: &Boot) -> Result<(), &'static str> {
    let [stop, park, continue_call, portion, stop_cancel, longest] = suspension_crowd(0, true)?;
    kprintln!(
        "suspension scopes ticks: control_stop_no_queue={stop} control_stop_cancel={stop_cancel} pick_park_selected={park} control_continue={continue_call} resume_portion={portion} longest_portion={longest}"
    );
    Ok(())
}

/// Ends `child`, drops the test's reference and lets the teardown run.
fn end_child(child: NonNull<Process>) {
    // SAFETY: the reference `create_child_with` handed out is the test's,
    // and nothing uses the child afterwards.
    unsafe {
        process::end(child, ProcessState::Killed, CAUSE);
        process::release(child, CAUSE);
    }
    cleanup::drain();
}

/// A thread of `p` that never runs, or the error of its creation.
fn bare_thread(p: NonNull<Process>) -> Result<NonNull<Thread>, Error> {
    thread::create(p, USER_VA, USER_VA, 0, 10, Policy::Fifo)
}

/// A child with a share of 4 thread numbers has 4 threads and refuses the
/// fifth with LIMIT_REACHED (spec 7.5, 8); the creator's count is up by the
/// whole share while the child lives, and the two parts of the return, the
/// free part at the stage Quota and the rest with the shell, give back
/// exactly 4 (the shell's `return_rest` stops on a count left charged).
pub fn child_with_a_share_refuses_the_numbers_beyond_it(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let before = process::shares(c.process);
        let child = process::create_child_with(c.process, CHILD_QUOTA, 16, 20, (4, 8), 0)
            .map_err(|_| "no child")?;
        let mut made = [None; 4];
        let mut result = Ok(());
        for slot in &mut made {
            match bare_thread(child) {
                Ok(t) => *slot = Some(t),
                Err(_) => result = Err("a thread within the share was refused"),
            }
        }
        let fifth = bare_thread(child);
        let taken = process::shares(c.process);
        let own = process::shares(child);
        for t in made.into_iter().flatten() {
            // SAFETY: the reference `create` handed out is the test's.
            unsafe { thread::release(t, CAUSE) };
        }
        end_child(child);
        let after = process::shares(c.process);
        result?;
        check(
            fifth.err() == Some(Error::LimitReached),
            "a fifth thread of a share of four was not refused with LIMIT_REACHED",
        )?;
        check(
            taken.threads.used == before.threads.used + 4
                && taken.timers.used == before.timers.used + 8,
            "the share did not come off the creator's whole",
        )?;
        check(
            own.own && (own.threads.limit, own.threads.used) == (4, 4),
            "the child does not hold its share",
        )?;
        check(
            after == before,
            "the two parts of the return did not give back the share",
        )
    })
}

/// A child with no share of its own pays from the share of its creator's
/// payer: its threads count there, and the number goes back as soon as the
/// thread goes. A grandchild with a share of its own takes it off the same
/// payer of the child (spec 7.5).
pub fn child_without_a_share_pays_from_the_creators(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let before = process::shares(c.process);
        let child = process::create_child_with(c.process, CHILD_QUOTA, 16, 20, (0, 0), 0)
            .map_err(|_| "no child")?;
        let own = process::shares(child);
        check(
            !own.own && own.threads.limit == 0 && own.timers.limit == 0,
            "a child with no share has one",
        )?;
        let [a, b] = [0, 1].map(|_| bare_thread(child));
        let (a, b) = (a.map_err(|_| "no thread")?, b.map_err(|_| "no thread")?);
        check(
            process::shares(c.process).threads.used == before.threads.used + 2,
            "the threads of a child with no share did not count against its creator",
        )?;
        // SAFETY: the reference `create` handed out is the test's.
        unsafe { thread::release(a, CAUSE) };
        cleanup::drain();
        check(
            process::shares(c.process).threads.used == before.threads.used + 1,
            "the number of a thread that went did not come back at once",
        )?;
        let grandchild = process::create_child_with(child, CHILD_QUOTA / 4, 16, 20, (3, 5), 0);
        let taken = process::shares(c.process);
        let held = grandchild.map_err(|_| "no grandchild")?;
        // SAFETY: as above.
        unsafe { thread::release(b, CAUSE) };
        end_child(held);
        end_child(child);
        check(
            taken.threads.used == before.threads.used + 1 + 3 && taken.timers.used == 5,
            "a grandchild's share did not come off the payer of the child",
        )?;
        check(
            process::shares(c.process) == before,
            "the shares did not all come back",
        )
    })
}

/// Timers count as thread numbers do (spec 7.5, 10): a child with a share of
/// 2 timer places refuses the third with LIMIT_REACHED, the system's count
/// stays below the bound, and the places go back with the timers.
pub fn timer_places_come_off_the_share(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let before = process::shares(c.process);
        let system = timers::in_use();
        let ch = channel::create(c.process, 10).map_err(|_| "no channel")?;
        // SAFETY: the reference `create` handed out is the test's, and the
        // timers hold the channel meanwhile.
        let child = process::create_child_with(c.process, CHILD_QUOTA, 16, 20, (4, 2), 0)
            .map_err(|_| "no child");
        let result = child.and_then(|child| {
            let first = timers::create(child, ch, 0, 10).map_err(|_| "no timer");
            let second = timers::create(child, ch, 0, 10).map_err(|_| "no timer");
            let third = timers::create(child, ch, 0, 10);
            let taken = process::shares(child).timers.used;
            for t in [first, second].into_iter().flatten() {
                // SAFETY: the reference `create` handed out is the test's.
                unsafe { timers::release(t, CAUSE) };
            }
            cleanup::drain();
            let back = process::shares(child).timers.used;
            end_child(child);
            first?;
            second?;
            check(
                third.err() == Some(Error::LimitReached) && taken == 2,
                "a third timer of a share of two was not refused",
            )?;
            check(back == 0, "the places did not go back with the timers")
        });
        // SAFETY: the test's reference goes, the last one.
        unsafe { channel::release(ch, Rights::NONE, CAUSE) };
        cleanup::drain();
        result?;
        check(
            process::shares(c.process) == before && timers::in_use() == system,
            "a timer or its place stayed after the test",
        )
    })
}

/// process_create with shares (spec 11): a share above what the creator's
/// payer has left is LIMIT_REACHED, with nothing taken, and before the
/// quota's NO_MEMORY; a share with the quota too big for the creator fails
/// with NO_MEMORY and gives the share back; one of the two alone, or a
/// value above the system's, is INVALID_ARGS.
pub fn process_create_takes_its_shares_before_the_quota(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let first = c.insert(Object::Resource, Rights::NONE)?;
        c.close(first)?;
        let n = Call::ProcessCreate.number();
        let before = process::shares(c.process);
        let over = process::quota(c.process).limit() + PAGE_SIZE;
        let all = THREADS as u64;
        c.fails(
            n,
            &[CHILD_QUOTA, 16, 30, 0, 0, 0, all, 8, 0],
            Error::LimitReached,
        )?;
        c.fails(n, &[over, 16, 30, 0, 0, 0, all, 8, 0], Error::LimitReached)?;
        c.fails(n, &[over, 16, 30, 0, 0, 0, 4, 8, 0], Error::NoMemory)?;
        check(
            process::shares(c.process) == before,
            "a process_create that failed kept a share",
        )?;
        for (x6, x7) in [
            (4, 0),
            (0, 8),
            (all + 1, 8),
            (4, abi::MAX_SYSTEM_TIMERS as u64 + 1),
        ] {
            c.fails(
                n,
                &[CHILD_QUOTA, 16, 30, 0, 0, 0, x6, x7, 0],
                Error::InvalidArgs,
            )?;
        }
        let h = c.created(n, &[CHILD_QUOTA, 16, 30, 0, 0, 0, 4, 8, 0])?;
        let held = process::shares(c.process);
        let child = child_of(c, h)?;
        check(
            process::shares(child).own
                && held.threads.used == before.threads.used + 4
                && held.timers.used == before.timers.used + 8,
            "a child made with shares did not take them",
        )?;
        c.close(h)?;
        cleanup::drain();
        check(
            process::shares(c.process) == before,
            "the shares did not come back with the child",
        )
    })
}

/// A caller whose process is a child of `c`'s on the CPUs of `mask`, with a
/// quota of 1 MiB; its thread is FIFO at 10 and never runs.
fn masked_child(c: &Caller, mask: u64) -> Result<Caller, &'static str> {
    let process = process::create_child_with(c.process, 1 << 20, LIMIT, CEILING, (0, 0), mask)
        .map_err(|_| "no child on those CPUs")?;
    match thread::create(process, USER_VA, USER_VA, 0, 10, Policy::Fifo) {
        Ok(thread) => Ok(Caller { process, thread }),
        Err(_) => {
            // SAFETY: the reference is the test's, and nothing uses it
            // afterwards.
            unsafe { process::release(process, CAUSE) };
            cleanup::drain();
            Err("no thread")
        }
    }
}

/// The CPU mask of a process (spec 8, 11): x8 of process_create is 0 for
/// the caller's own, or a subset of it, else ACCESS_DENIED, for a bit of any
/// of the 64 CPUs of the word; a child inherits the mask of its creator
/// when x8 is 0, and a grandchild of a process on two CPUs cannot take a
/// third.
pub fn the_cpu_mask_of_a_child_is_a_subset_of_its_creators(_: &Boot) -> Result<(), &'static str> {
    let up = crate::smp::cpus();
    let all = abi::first_cpus(up);
    with_caller(|c| {
        let first = c.insert(Object::Resource, Rights::NONE)?;
        c.close(first)?;
        let n = Call::ProcessCreate.number();
        check(
            process::cpus(c.process) == all,
            "a root is not on every CPU that is up",
        )?;
        let args = |mask| [CHILD_QUOTA, 16, 30, 0, 0, 0, 0, 0, mask];
        for mask in [1 << up, 1 << 32, 1 << 63, u64::MAX] {
            c.fails(n, &args(mask), Error::AccessDenied)?;
        }
        let h = c.created(n, &args(0))?;
        let same = process::cpus(child_of(c, h)?) == all;
        c.close(h)?;
        cleanup::drain();
        check(same, "a child with x8 = 0 is not on its creator's CPUs")?;
        if up < 4 {
            return Err(super::NEEDS_FOUR_CPUS);
        }
        let k = masked_child(c, 0b0011)?;
        let result = (|| {
            let n = Call::ProcessCreate.number();
            let args = |mask| [CHILD_QUOTA / 2, 16, 30, 0, 0, 0, 0, 0, mask];
            k.fails(n, &args(0b0100), Error::AccessDenied)?;
            k.fails(n, &args(0b0110), Error::AccessDenied)?;
            k.fails(n, &args(1 << 63), Error::AccessDenied)?;
            let inherited = k.created(n, &args(0))?;
            let narrower = k.created(n, &args(0b0010))?;
            let masks = (
                process::cpus(child_of(&k, inherited)?),
                process::cpus(child_of(&k, narrower)?),
            );
            k.close(inherited)?;
            k.close(narrower)?;
            cleanup::drain();
            check(
                masks == (0b0011, 0b0010),
                "a grandchild did not take its creator's mask or the subset it asked for",
            )
        })();
        k.release();
        result
    })
}

/// thread_create against the CPU mask of the target (spec 8, 11): an
/// explicit CPU outside it is ACCESS_DENIED, one inside it is where the
/// thread goes; with no CPU asked, the thread goes to the caller's CPU
/// (CPU 0 here) when the mask has it, and otherwise to the lowest CPU of
/// the mask. Needs four CPUs.
pub fn thread_create_keeps_to_the_cpu_mask_of_the_target(_: &Boot) -> Result<(), &'static str> {
    if crate::smp::cpus() < 4 {
        return Err(super::NEEDS_FOUR_CPUS);
    }
    with_caller(|c| {
        let low = masked_child(c, 0b0011)?;
        let high = masked_child(c, 0b1100)?;
        let result = (|| {
            let n = Call::ThreadCreate.number();
            let mut buffer = BUFFER;
            let mut ask = |target: &Caller, cpu: u64| {
                let h = c.insert(Object::Process(target.process), Rights::MANAGE)?;
                buffer += PAGE as u64;
                let args =
                    thread_args(h.0, USER_VA as u64, 0x80_1000, 10, FIFO | cpu << 16, buffer);
                let made = c.call(n, &args);
                c.close(h)?;
                Ok::<_, &'static str>((made, args))
            };
            let cpu_of = |made: [u64; 10]| -> Result<usize, &'static str> {
                // SAFETY: the caller's process is the test's.
                let t = unsafe { c.process.as_ref() }
                    .lookup(Handle(made[1]), Rights::NONE, Object::thread)
                    .map_err(|_| "the handle does not name a thread")?;
                Ok(thread::cpu_of(t))
            };
            let denied = Error::AccessDenied.code();
            let mut cpus = [usize::MAX; 4];
            for (cpu, why) in [(3, "CPU 3"), (4, "CPU 4")] {
                let (made, _) = ask(&low, cpu)?;
                check(made[0] == denied, why)?;
            }
            let (made, _) = ask(&low, 2)?;
            check(made[0] == 0, "CPU 1 is in the mask 0b0011")?;
            cpus[0] = cpu_of(made)?;
            let (made, _) = ask(&low, 0)?;
            check(made[0] == 0, "no CPU is always allowed")?;
            cpus[1] = cpu_of(made)?;
            let (made, _) = ask(&high, 1)?;
            check(made[0] == denied, "CPU 0 is outside the mask 0b1100")?;
            let (made, _) = ask(&high, 0)?;
            check(made[0] == 0, "no CPU is always allowed")?;
            cpus[2] = cpu_of(made)?;
            let (made, _) = ask(&high, 4)?;
            check(made[0] == 0, "CPU 3 is in the mask 0b1100")?;
            cpus[3] = cpu_of(made)?;
            check(
                cpus == [1, 0, 2, 3],
                "a thread is not on the CPU the mask and the call give it",
            )
        })();
        low.release();
        high.release();
        result
    })
}

// MSI devices and the events of their functions (spec 9, 11).

/// The requester ID of the function the tests' devices stand for: device 1
/// of bus 0, where QEMU puts its first PCI device; the `msi-map` of QEMU
/// sends it to DeviceID `RID`.
const RID: u64 = 8;

/// The system resource with DEVICE, a channel, and a copy of it with
/// NOTIFY, as `with_binding` makes them, for the tests of events.
fn resource_and_channel(c: &Caller) -> Result<(Handle, Handle, Handle), &'static str> {
    let r = c.insert(Object::Resource, Rights::DEVICE)?;
    let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
    let copy = c.created(
        Call::HandleDuplicate.number(),
        &[h.0, Rights::NOTIFY.0.into(), IRQ_LABEL, 10],
    )?;
    Ok((r, h, copy))
}

/// What MSI_DEVICE reports for the caller's device `m`.
fn msi_info_of(c: &Caller, m: Handle) -> Result<abi::MsiInfo, &'static str> {
    let x = c.call(Call::ObjectInfo.number(), &[m.0, abi::INFO_MSI_DEVICE, 0]);
    if x[0] != 0 {
        return Err("object_info MSI_DEVICE failed");
    }
    Ok(abi::MsiInfo::from_words([x[1], x[2], x[3]]))
}

/// msi_create (spec 9, 11) checks its arguments in the order of spec 11
/// (values, then x0, then the state of the DeviceID, then the resources),
/// makes a device that reports its DeviceID and events, takes one device a
/// DeviceID, and gives its place back with its last handle. Without an ITS
/// in the tree every call fails with INVALID_ARGS.
pub fn msi_create_checks_in_order(_: &Boot) -> Result<(), &'static str> {
    let n = Call::MsiCreate.number();
    let info = Call::ObjectInfo.number();
    with_caller(|c| {
        let r = c.insert(Object::Resource, Rights::DEVICE)?;
        let plain = c.insert(Object::Resource, Rights::NONE)?;
        let machine = c.call(info, &[r.0, abi::INFO_MSI, 0]);
        check(
            machine[0] == 0 && machine[1] == u64::from(arch::its::present()),
            "MSI does not say whether the machine has message interrupts",
        )?;
        c.fails(info, &[r.0, abi::INFO_MSI, 1], Error::InvalidArgs)?;
        c.fails(info, &[plain.0, abi::INFO_MSI, 0], Error::AccessDenied)?;
        if !arch::its::present() {
            c.fails(n, &[r.0, RID, 4], Error::InvalidArgs)?;
            return c.close(r).and_then(|()| c.close(plain));
        }
        let devices = crate::msi::in_use();
        // Values come first: a bad handle does not hide them.
        c.fails(n, &[0, RID, 0], Error::InvalidArgs)?;
        c.fails(n, &[0, RID, 65], Error::InvalidArgs)?;
        c.fails(n, &[r.0, (1 << 16) | RID, 4], Error::InvalidArgs)?;
        c.fails(n, &[r.0, 0xFFFF, 4], Error::InvalidArgs)?;
        c.fails(n, &[r.0, 1 << 32, 4], Error::InvalidArgs)?;
        c.fails(n, &[0x7777, RID, 4], Error::BadHandle)?;
        let ch = c.created(Call::CreateChannel.number(), &[10, 0])?;
        c.fails(n, &[ch.0, RID, 4], Error::WrongType)?;
        c.fails(n, &[plain.0, RID, 4], Error::AccessDenied)?;
        let m = c.created(n, &[r.0, RID, 4])?;
        check(
            msi_info_of(c, m)?
                == abi::MsiInfo {
                    device_id: RID,
                    events: 4,
                    bound: 0,
                },
            "MSI_DEVICE does not report the device",
        )?;
        c.fails(n, &[r.0, RID, 4], Error::BadState)?;
        check(
            crate::msi::in_use() == devices + 1,
            "the device was not counted",
        )?;
        c.close(m)?;
        c.close(ch)?;
        cleanup::drain();
        check(
            crate::msi::in_use() == devices,
            "the device stayed in its pool",
        )?;
        // Its DeviceID is free again, and so is its ITT.
        let again = c.created(n, &[r.0, RID, 64])?;
        check(
            msi_info_of(c, again)?.events == 64,
            "a device made again has the wrong events",
        )?;
        c.close(again)?;
        c.close(r)?;
        c.close(plain)?;
        cleanup::drain();
        check(crate::msi::in_use() == devices, "the second device stayed")
    })
}

/// irq_bind of an event (spec 9, 11): the value checks (an event past the
/// device's, TRIGGER_EDGE, a CPU that is not up), then MANAGE, then the
/// state (an event with a binding); a good bind returns the binding, the
/// address of GITS_TRANSLATER and the EventID, and IRQ reports an LPI on
/// the CPU with that address and data.
pub fn irq_bind_event_checks_and_reports(_: &Boot) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(super::NEEDS_ITS);
    }
    let n = Call::IrqBind.number();
    with_caller(|c| {
        let (r, h, copy) = resource_and_channel(c)?;
        let m = c.created(Call::MsiCreate.number(), &[r.0, RID, 4])?;
        let weak = c
            .created(
                Call::HandleDuplicate.number(),
                &[m.0, Rights::DEVICE.0.into(), 0, 10],
            )
            .ok();
        c.fails(n, &[m.0, 4, copy.0, 20, 0, 0], Error::InvalidArgs)?;
        c.fails(
            n,
            &[m.0, 0, copy.0, 20, TRIGGER_EDGE, 0],
            Error::InvalidArgs,
        )?;
        c.fails(n, &[m.0, 0, copy.0, 20, 0, 63], Error::InvalidArgs)?;
        c.fails(n, &[m.0, 0, copy.0, 0, 0, 0], Error::InvalidArgs)?;
        if let Some(weak) = weak {
            c.fails(n, &[weak.0, 0, copy.0, 20, 0, 0], Error::AccessDenied)?;
            c.close(weak)?;
        }
        let x = c.call(n, &[m.0, 2, copy.0, 20, 0, 0]);
        check(x[0] == 0 && x[1] != 0, "irq_bind of an event failed")?;
        let b = Handle(x[1]);
        check(
            x[2] == arch::its::translater() && x[3] == 2,
            "irq_bind does not return the MSI address and the EventID",
        )?;
        let info = irq_info_of(c, b)?;
        check(
            info.lpi
                && info.cpu == 0
                && info.lpi_number == info.line
                && info.line >= 8192
                && info.msi_address == x[2]
                && info.msi_data == 2
                && info.edge
                && !info.masked,
            "IRQ does not report the event's LPI",
        )?;
        check(
            msi_info_of(c, m)?.bound == 1,
            "the event is not counted as bound",
        )?;
        c.fails(n, &[m.0, 2, copy.0, 20, 0, 0], Error::BadState)?;
        // The LPI is edge-triggered and unmasked: a second bind of another
        // event gets the next LPI.
        let y = c.call(n, &[m.0, 3, copy.0, 20, 0, 0]);
        check(
            y[0] == 0 && irq_info_of(c, Handle(y[1]))?.lpi_number == info.lpi_number + 1,
            "the second event did not get the next LPI",
        )?;
        for handle in [Handle(y[1]), b, m, copy, h, r] {
            c.close(handle)?;
        }
        cleanup::drain();
        Ok(())
    })
}

/// The pins of an MSI device (spec 9, kernel decision llq, 2026-12-18): an
/// object pinned lives past its last handle and its last mapping, its
/// frames stay out of the allocator, and DMA_PAGES gives the addresses
/// `memory::frame` gives; dma_unpin lets the object go. Nothing to test
/// without an ITS.
pub fn a_pinned_object_outlives_its_last_handle_and_mapping(_: &Boot) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(super::NEEDS_ITS);
    }
    with_caller(|c| {
        thread::give_buffer(c.thread, BUFFER as usize).map_err(|_| "no buffer")?;
        let r = c.insert(Object::Resource, Rights::DEVICE)?;
        let m = c.created(Call::MsiCreate.number(), &[r.0, RID, 1])?;
        c.close(r)?;
        let (own, objects) = (phys::free_frames(), memory::in_use());
        let (h, obj) = make_memory(c, 8)?;
        let (t, th) = target_of(c)?;
        map_whole(c, th, h, 8, USER_VA, Access::ReadWrite)?;
        let pin = c.call(Call::DmaPin.number(), &[m.0, h.0]);
        check(
            pin[0] == 0 && pin[2..] == with_marks(&[m.0, h.0])[2..],
            "dma_pin failed",
        )?;
        let number = pin[1];
        unmap_whole(c, th, 8, USER_VA)?;
        c.close(th)?;
        release_target(t);
        c.close(h)?;
        cleanup::drain();
        let held = phys::free_frames();
        check(
            memory::in_use() == objects + 1 && held + 8 <= own,
            "the pinned object went with its last handle and mapping",
        )?;
        let want: [u64; 8] = core::array::from_fn(|i| memory::frame(obj, i));
        let got = c.call(
            Call::ObjectInfo.number(),
            &[m.0, abi::INFO_DMA_PAGES, number, 0, 8],
        );
        check(got[0] == 0 && got[1] == 8, "DMA_PAGES failed")?;
        check(
            (0..8).all(|i| thread::buffer_word(c.thread, 8 * i) == want[i]),
            "DMA_PAGES does not give the frames of the object",
        )?;
        c.succeeds(Call::DmaUnpin.number(), &[m.0, number], &[])?;
        cleanup::drain();
        let freed = memory::in_use() == objects && phys::free_frames() >= held + 8;
        c.close(m)?;
        cleanup::drain();
        check(freed, "the object stayed after dma_unpin")
    })
}

/// Closing the device lets its pins go, and DMA_UNPIN_ALL lets every pin go
/// at once; the objects go with the last reference.
pub fn closing_the_device_lets_its_pins_go(_: &Boot) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(super::NEEDS_ITS);
    }
    with_caller(|c| {
        let objects = memory::in_use();
        let devices = crate::msi::in_use();
        for all in [false, true] {
            let r = c.insert(Object::Resource, Rights::DEVICE)?;
            let m = c.created(Call::MsiCreate.number(), &[r.0, RID, 1])?;
            c.close(r)?;
            for _ in 0..3 {
                let (h, _) = make_memory(c, 2)?;
                c.call(Call::DmaPin.number(), &[m.0, h.0]);
                c.close(h)?;
            }
            cleanup::drain();
            check(memory::in_use() == objects + 3, "a pinned object went")?;
            if all {
                c.succeeds(Call::DmaUnpin.number(), &[m.0, abi::DMA_UNPIN_ALL], &[])?;
                cleanup::drain();
                check(memory::in_use() == objects, "DMA_UNPIN_ALL left an object")?;
            }
            c.close(m)?;
            cleanup::drain();
            check(
                memory::in_use() == objects && crate::msi::in_use() == devices,
                "the pins outlived the device",
            )?;
        }
        Ok(())
    })
}

/// dma_pin refuses a device window (WRONG_TYPE), the boot image
/// (INVALID_ARGS; no test holds a handle to it), an object the device holds (BAD_STATE) and the
/// seventeenth object (LIMIT_REACHED), and checks its handles in order;
/// dma_unpin and DMA_PAGES refuse a number with no pin, and DMA_PAGES a range
/// past the object and more than 16 pages.
pub fn dma_pin_refuses_a_window_the_boot_image_a_second_pin_and_a_full_table(
    _: &Boot,
) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(super::NEEDS_ITS);
    }
    with_caller(|c| {
        thread::give_buffer(c.thread, BUFFER as usize).map_err(|_| "no buffer")?;
        let pin = Call::DmaPin.number();
        let r = c.insert(Object::Resource, Rights::DEVICE)?;
        let m = c.created(Call::MsiCreate.number(), &[r.0, RID, 1])?;
        c.close(r)?;
        let weak = c.created(
            Call::HandleDuplicate.number(),
            &[m.0, Rights::TRANSFER.0.into(), 0, 0],
        )?;
        let (h, _) = make_memory(c, 32)?;
        let (window, _) = window_of(c, RTC, 1)?;
        c.fails(pin, &[weak.0, h.0], Error::AccessDenied)?;
        c.fails(pin, &[999, h.0], Error::BadHandle)?;
        c.fails(pin, &[h.0, h.0], Error::WrongType)?;
        c.fails(pin, &[m.0, 999], Error::BadHandle)?;
        c.fails(pin, &[m.0, m.0], Error::WrongType)?;
        c.fails(pin, &[m.0, window.0], Error::WrongType)?;
        let first = c.call(pin, &[m.0, h.0]);
        check(
            first[0] == 0 && first[1] == 0,
            "the first pin is not number 0",
        )?;
        c.fails(pin, &[m.0, h.0], Error::BadState)?;
        for _ in 0..15 {
            let (x, _) = make_memory(c, 1)?;
            c.call(pin, &[m.0, x.0]);
            c.close(x)?;
        }
        let (last, _) = make_memory(c, 1)?;
        c.fails(pin, &[m.0, last.0], Error::LimitReached)?;
        let (info, unpin) = (Call::ObjectInfo.number(), Call::DmaUnpin.number());
        let pages = |n: u64, first: u64, count: u64| {
            c.call(info, &[m.0, abi::INFO_DMA_PAGES, n, first, count])[0]
        };
        check(pages(0, 0, 16) == 0, "16 pages of 32 are refused")?;
        check(pages(0, 16, 16) == 0, "the last 16 pages are refused")?;
        for (n, first, count) in [
            (0, 17, 16),
            (0, 0, 17),
            (0, 0, 0),
            (0, u64::MAX, 2),
            (16, 0, 1),
            (1, 0, 2),
        ] {
            check(
                pages(n, first, count) == Error::InvalidArgs.code(),
                "DMA_PAGES took a range it must refuse",
            )?;
        }
        c.fails(unpin, &[m.0, 16], Error::InvalidArgs)?;
        c.fails(unpin, &[weak.0, 0], Error::AccessDenied)?;
        c.succeeds(unpin, &[m.0, 3], &[])?;
        c.fails(unpin, &[m.0, 3], Error::InvalidArgs)?;
        let freed = c.call(pin, &[m.0, last.0]);
        check(
            freed[0] == 0 && freed[1] == 3,
            "the number 3 was not free again",
        )?;
        c.succeeds(unpin, &[m.0, abi::DMA_UNPIN_ALL], &[])?;
        for handle in [weak, h, window, last, m] {
            c.close(handle)?;
        }
        cleanup::drain();
        Ok(())
    })
}

/// For an object of `mem_create` with MEM_CONTIGUOUS the pages DMA_PAGES
/// gives follow the block's address by 4 KiB.
pub fn dma_pages_of_a_contiguous_object_follow_its_block(_: &Boot) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(super::NEEDS_ITS);
    }
    with_caller(|c| {
        thread::give_buffer(c.thread, BUFFER as usize).map_err(|_| "no buffer")?;
        let r = c.insert(Object::Resource, Rights::DEVICE)?;
        let m = c.created(Call::MsiCreate.number(), &[r.0, RID, 1])?;
        c.close(r)?;
        let (h, _, block) = make_contiguous(c, 4, true)?;
        let pinned = c.call(Call::DmaPin.number(), &[m.0, h.0]);
        check(pinned[0] == 0, "dma_pin of a contiguous object failed")?;
        let got = c.call(
            Call::ObjectInfo.number(),
            &[m.0, abi::INFO_DMA_PAGES, 0, 0, 4],
        );
        check(got[0] == 0 && got[1] == 4, "DMA_PAGES failed")?;
        let ok = (0..4).all(|i| thread::buffer_word(c.thread, 8 * i) == block + 4096 * i as u64);
        c.succeeds(Call::DmaUnpin.number(), &[m.0, 0], &[])?;
        c.close(h)?;
        c.close(m)?;
        cleanup::drain();
        check(ok, "the pages are not the block's")
    })
}

/// An LPI raised by INT (the ITS acts as if the device had written the
/// event) reaches the CPU of the binding as one notification of the
/// binding's label, with no mask: the LPI is not active, IRQ reports the
/// binding open, and a second INT gives a second delivery without irq_ack.
/// After the last handle closed, the enable byte is off and an LPI that was
/// in flight finds no binding and delivers nothing (spec 9).
pub fn lpi_is_delivered_and_a_late_one_is_ended(_: &Boot) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(super::NEEDS_ITS);
    }
    with_caller(|c| {
        let (r, h, copy) = resource_and_channel(c)?;
        let m = c.created(Call::MsiCreate.number(), &[r.0, RID, 2])?;
        let x = c.call(Call::IrqBind.number(), &[m.0, 1, copy.0, 20, 0, 0]);
        check(x[0] == 0, "irq_bind of an event failed")?;
        let b = Handle(x[1]);
        let lpi = irq_info_of(c, b)?.lpi_number as u32;
        let raise = || {
            let pos = arch::its::send(&[kcore::its::Command::int(RID as u32, 1)]);
            arch::its::wait(pos, "INT");
        };
        raise();
        take_line(lpi)?;
        c.succeeds(
            Call::Receive.number(),
            &[h.0, NO_WAIT],
            &interrupt_notice(20, IRQ_LABEL, 1),
        )?;
        check(!irq_info_of(c, b)?.masked, "an LPI left its binding masked")?;
        // No irq_ack between the two: the LPI has no mask.
        raise();
        take_line(lpi)?;
        c.succeeds(
            Call::Receive.number(),
            &[h.0, NO_WAIT],
            &interrupt_notice(20, IRQ_LABEL, 1),
        )?;
        // The last handle closes; the mapping lives until the portion.
        c.close(b)?;
        // The enable byte went with the binding, so the GIC raises nothing
        // more; an LPI that was in flight finds no binding and delivers
        // nothing.
        raise();
        check(
            gic::acknowledge().is_none(),
            "a disabled LPI reached the CPU",
        )?;
        check(!irq::deliver_lpi(lpi, false), "a late LPI found a binding")?;
        c.fails(Call::Receive.number(), &[h.0, NO_WAIT], Error::WouldBlock)?;
        for handle in [m, copy, h, r] {
            c.close(handle)?;
        }
        cleanup::drain();
        Ok(())
    })
}

/// 1 024 LPIs are the most the kernel hands out: the 1 025th irq_bind of
/// an event fails with LIMIT_REACHED and takes nothing, and once the
/// bindings are gone, their portions have run and a quiescent period has
/// passed, the numbers, the devices and their ITTs are free again.
pub fn lpis_run_out_and_come_back(_: &Boot) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(super::NEEDS_ITS);
    }
    let devices = crate::msi::in_use();
    let bindings = irq::in_use();
    let c = Caller::with_limit(2400, CEILING)?;
    let result = (|| {
        let r = c.insert(Object::Resource, Rights::DEVICE)?;
        let ch = [
            c.created(Call::CreateChannel.number(), &[10, 0])?,
            c.created(Call::CreateChannel.number(), &[10, 0])?,
        ];
        let mut copies = [Handle(0); 2];
        for (copy, h) in copies.iter_mut().zip(ch) {
            *copy = c.created(
                Call::HandleDuplicate.number(),
                &[h.0, Rights::NOTIFY.0.into(), IRQ_LABEL, 10],
            )?;
        }
        let mut taken = 0u32;
        let mut full = None;
        'devices: for d in 0..17u64 {
            let m = c.created(Call::MsiCreate.number(), &[r.0, RID + 8 * d, 64])?;
            for event in 0..64u64 {
                let copy = copies[(taken / 1000) as usize % 2];
                let x = c.call(Call::IrqBind.number(), &[m.0, event, copy.0, 20, 0, 0]);
                if x[0] == Error::LimitReached.code() {
                    full = Some(taken);
                    break 'devices;
                }
                check(x[0] == 0, "an event did not bind before the LPIs ran out")?;
                taken += 1;
            }
        }
        check(
            full == Some(kcore::its::MAX_LPIS as u32),
            "the 1025th event did not fail with LIMIT_REACHED",
        )?;
        // Everything the caller holds goes: handles in table order.
        for handle in 1..=(taken + 17 + 8) {
            let _ = process::close_handle(c.process, Handle(u64::from(handle)), CAUSE);
        }
        Ok(())
    })();
    c.release();
    cleanup::drain();
    quiesce_every_cpu()?;
    result?;
    check(
        crate::msi::in_use() == devices && irq::in_use() == bindings,
        "devices or bindings stayed after the owner went",
    )?;
    // The first number is free again.
    with_caller(|c| {
        let (r, h, copy) = resource_and_channel(c)?;
        let m = c.created(Call::MsiCreate.number(), &[r.0, RID, 1])?;
        let x = c.call(Call::IrqBind.number(), &[m.0, 0, copy.0, 20, 0, 0]);
        check(
            x[0] == 0 && irq_info_of(c, Handle(x[1]))?.lpi_number == 8192,
            "the first LPI did not come back",
        )?;
        for handle in [Handle(x[1]), m, copy, h, r] {
            c.close(handle)?;
        }
        cleanup::drain();
        quiesce_every_cpu()
    })
}

/// A full ITS queue is LIMIT_REACHED for msi_create and irq_bind of an
/// event, and nothing changes: no device, no binding, no LPI. A sender
/// outside `OBJ` leaves QUEUE_KEEP slots, which a section may still fill:
/// with that many free, `try_send` finds no room and msi_create goes
/// through (spec 8.1).
pub fn a_full_its_queue_fails_the_calls_that_need_it(_: &Boot) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(super::NEEDS_ITS);
    }
    let sync = [kcore::its::Command::sync(arch::its::rdbase(0))];
    with_caller(|c| {
        let (r, h, copy) = resource_and_channel(c)?;
        let m = c.created(Call::MsiCreate.number(), &[r.0, RID, 2])?;
        let (devices, bindings) = (crate::msi::in_use(), irq::in_use());
        // One slot is free: neither call has room for its commands.
        arch::its::hold_back(kcore::its::QUEUE_SLOTS - 2);
        c.fails(
            Call::MsiCreate.number(),
            &[r.0, RID + 8, 1],
            Error::LimitReached,
        )?;
        c.fails(
            Call::IrqBind.number(),
            &[m.0, 0, copy.0, 20, 0, 0],
            Error::LimitReached,
        )?;
        check(
            crate::msi::in_use() == devices && irq::in_use() == bindings,
            "a call that found no room left an object",
        )?;
        check(
            msi_info_of(c, m)?.bound == 0,
            "a call that found no room took an event",
        )?;
        arch::its::ring();
        check(
            arch::its::drained(),
            "the ITS did not run the held-back commands",
        )?;
        // QUEUE_KEEP slots are free: a sender outside OBJ finds no room, the
        // MAPD of a section does.
        arch::its::hold_back(kcore::its::QUEUE_SLOTS - 1 - kcore::its::QUEUE_KEEP);
        check(
            arch::its::try_send(&sync).is_none(),
            "a sender outside OBJ took the slots a section keeps",
        )?;
        let second = c.created(Call::MsiCreate.number(), &[r.0, RID + 8, 1])?;
        arch::its::ring();
        check(
            arch::its::try_send(&sync).is_some(),
            "the queue stayed full after the ITS ran it",
        )?;
        let x = c.call(Call::IrqBind.number(), &[m.0, 0, copy.0, 20, 0, 0]);
        check(x[0] == 0, "irq_bind failed on an empty queue")?;
        for handle in [Handle(x[1]), second, m, copy, h, r] {
            c.close(handle)?;
        }
        cleanup::drain();
        Ok(())
    })
}

/// msi_create does not wait for the ITS and irq_bind of an event waits one
/// segment at most, and the portion of a binding or a device whose
/// commands the ITS has not run queues it again and returns, so that no
/// portion waits. With the feature `its-slow` the ITS runs a command's
/// count only after five segments of reads, which shows each of them; in
/// the other builds the portion finds the commands run and ends the
/// object.
pub fn waits_for_the_its_are_one_segment_and_portions_do_not_wait(
    _: &Boot,
) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(super::NEEDS_ITS);
    }
    cleanup::drain();
    with_caller(|c| {
        let (r, h, copy) = resource_and_channel(c)?;
        let m = c.created(Call::MsiCreate.number(), &[r.0, RID, 1])?;
        #[cfg(feature = "its-slow")]
        check(
            arch::its::slow_left() == 5 * arch::its::SEGMENT_READS,
            "msi_create waited for the ITS",
        )?;
        let x = c.call(Call::IrqBind.number(), &[m.0, 0, copy.0, 20, 0, 0]);
        check(x[0] == 0, "irq_bind of an event failed")?;
        // One segment: from one read to SEGMENT_READS of them (a pending
        // interrupt, a tick of the test's timer, ends it early).
        #[cfg(feature = "its-slow")]
        check(
            4 * arch::its::SEGMENT_READS <= arch::its::slow_left()
                && arch::its::slow_left() < 5 * arch::its::SEGMENT_READS,
            "irq_bind did not wait one segment",
        )?;
        // x4 says whether the ITS ran the mapping; irq_ack waits for it.
        #[cfg(feature = "its-slow")]
        {
            check(x[4] == 0, "irq_bind said the mapping was in force")?;
            c.fails(Call::IrqAck.number(), &[x[1]], Error::WouldBlock)?;
        }
        #[cfg(not(feature = "its-slow"))]
        {
            check(x[4] == 1, "irq_bind said the mapping was not in force")?;
            let acked = c.call(Call::IrqAck.number(), &[x[1]]);
            check(acked[0] == 0, "irq_ack of a mapped event failed")?;
        }
        let (devices, bindings) = (crate::msi::in_use(), irq::in_use());
        c.close(Handle(x[1]))?;
        cleanup::portion();
        #[cfg(feature = "its-slow")]
        {
            check(
                cleanup::len() == 1 && irq::in_use() == bindings,
                "a portion waited for the ITS or ended the binding early",
            )?;
        }
        cleanup::drain();
        check(
            irq::in_use() == bindings - 1 && crate::msi::in_use() == devices,
            "the binding did not end once the ITS ran its commands",
        )?;
        c.close(m)?;
        #[cfg(feature = "its-slow")]
        {
            cleanup::portion();
            check(
                cleanup::len() == 1 && crate::msi::in_use() == devices,
                "the portion of a device waited for the ITS",
            )?;
        }
        for handle in [copy, h, r] {
            c.close(handle)?;
        }
        cleanup::drain();
        check(
            crate::msi::in_use() == devices - 1,
            "the device did not end once the ITS ran its commands",
        )
    })
}

/// irq_ack of an event whose mapping the kernel has seen run reads no
/// register of the ITS (kernel decision irq-ack, 2026-12-18): the count of
/// commands run it saw goes past the mapping's, and the check is one load.
/// With `its-slow` the first calls say WOULD_BLOCK until the ITS seems to
/// have run the commands; after the first success the same holds.
pub fn irq_ack_of_a_mapped_event_reads_no_register(_: &Boot) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(super::NEEDS_ITS);
    }
    cleanup::drain();
    with_caller(|c| {
        let (r, h, copy) = resource_and_channel(c)?;
        let m = c.created(Call::MsiCreate.number(), &[r.0, RID, 1])?;
        let x = c.call(Call::IrqBind.number(), &[m.0, 0, copy.0, 20, 0, 0]);
        check(x[0] == 0, "irq_bind of an event failed")?;
        #[cfg(not(feature = "its-slow"))]
        check(x[4] == 1, "irq_bind said the mapping was not in force")?;
        // The first success: with `its-slow` after the reads the ITS seems
        // slow for.
        let mut tries = 0;
        loop {
            let acked = c.call(Call::IrqAck.number(), &[x[1]]);
            if acked[0] == 0 {
                break;
            }
            tries += 1;
            check(
                cfg!(feature = "its-slow") && tries < 8 * arch::its::SEGMENT_READS,
                "irq_ack of a mapped event did not succeed",
            )?;
        }
        let before = arch::its::creadr_reads();
        for _ in 0..1_000 {
            let acked = c.call(Call::IrqAck.number(), &[x[1]]);
            check(acked[0] == 0, "irq_ack of a mapped event failed")?;
        }
        check(
            arch::its::creadr_reads() == before,
            "irq_ack of a mapped event read GITS_CREADR",
        )?;
        c.close(Handle(x[1]))?;
        cleanup::drain();
        c.close(m)?;
        for handle in [copy, h, r] {
            c.close(handle)?;
        }
        cleanup::drain();
        Ok(())
    })
}

/// irq_bind of a shared line takes the CPU in x5 (spec 9): a CPU that is
/// not up, or past the CPUs the kernel starts, is INVALID_ARGS; CPU 0 routes
/// the line to the boot CPU (its GICD_IROUTER or GICD_ITARGETSR), as a call
/// that leaves x5 zero always did, and the binding reports the CPU.
pub fn irq_bind_takes_the_cpu_of_a_line(_: &Boot) -> Result<(), &'static str> {
    let n = Call::IrqBind.number();
    with_caller(|c| {
        let (r, h, copy) = resource_and_channel(c)?;
        let down = (0..kboot::bootinfo::MAX_CPUS as u64).find(|&i| !arch::cpu::is_up(i as usize));
        if let Some(down) = down {
            c.fails(
                n,
                &[r.0, LINE.into(), copy.0, 20, 0, down],
                Error::InvalidArgs,
            )?;
        }
        c.fails(
            n,
            &[
                r.0,
                LINE.into(),
                copy.0,
                20,
                0,
                kboot::bootinfo::MAX_CPUS as u64,
            ],
            Error::InvalidArgs,
        )?;
        let before = gic::route(LINE);
        let b = c.created(n, &[r.0, LINE.into(), copy.0, 20, 0, 0])?;
        check(
            gic::route(LINE) == before && irq_info_of(c, b)?.cpu == 0,
            "a bind on CPU 0 changed the route or reports another CPU",
        )?;
        for handle in [b, copy, h, r] {
            c.close(handle)?;
        }
        cleanup::drain();
        Ok(())
    })
}

/// An event bound with CPU 1 in x5 goes to the collection of CPU 1: the
/// LPI the ITS raises is pending at that CPU's redistributor and not at the
/// caller's, and IRQ reports CPU 1. Runs where a second CPU is up.
pub fn lpi_goes_to_the_cpu_of_its_binding(_: &Boot) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(super::NEEDS_ITS);
    }
    if !arch::cpu::is_up(1) {
        return Err(super::NEEDS_TWO_CPUS);
    }
    with_caller(|c| {
        let (r, h, copy) = resource_and_channel(c)?;
        let m = c.created(Call::MsiCreate.number(), &[r.0, RID, 2])?;
        let x = c.call(Call::IrqBind.number(), &[m.0, 0, copy.0, 20, 0, 1]);
        check(x[0] == 0, "irq_bind of an event on CPU 1 failed")?;
        let b = Handle(x[1]);
        check(irq_info_of(c, b)?.cpu == 1, "IRQ does not report CPU 1")?;
        let pos = arch::its::send(&[kcore::its::Command::int(RID as u32, 0)]);
        arch::its::wait(pos, "INT");
        check(
            gic::acknowledge().is_none(),
            "an LPI bound to CPU 1 reached CPU 0",
        )?;
        // CPU 1 takes the LPI at its own time: the handles stay until its
        // notification is in the channel.
        let until = timer::now() + 2 * timer::frequency();
        while c.call(Call::Receive.number(), &[h.0, NO_WAIT])[0] != 0 {
            check(timer::now() <= until, "CPU 1 did not deliver the LPI")?;
            core::hint::spin_loop();
        }
        for handle in [b, m, copy, h, r] {
            c.close(handle)?;
        }
        cleanup::drain();
        Ok(())
    })
}

/// DISCARD of an unbound event (spec 9): once the binding of an event is
/// gone, its portion has run and a quiescent period has passed, its LPI
/// number goes to the next binding, another device's event. INT of the old
/// event then raises nothing: without the DISCARD the ITS would still map
/// it to that LPI and the interrupt would land in the new binding.
pub fn a_discarded_event_raises_nothing(_: &Boot) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(super::NEEDS_ITS);
    }
    with_caller(|c| {
        let (r, h, copy) = resource_and_channel(c)?;
        let a = c.created(Call::MsiCreate.number(), &[r.0, RID, 1])?;
        let first = c.call(Call::IrqBind.number(), &[a.0, 0, copy.0, 20, 0, 0]);
        check(first[0] == 0, "irq_bind of the old event failed")?;
        let lpi = irq_info_of(c, Handle(first[1]))?.lpi_number;
        c.close(Handle(first[1]))?;
        while cleanup::len() > 0 {
            cleanup::portion();
        }
        let other = c.created(Call::MsiCreate.number(), &[r.0, RID + 8, 1])?;
        // The portion ran, but no quiescent period has passed since the LPI
        // left LPIS: a CPU may still hold the old binding, so the number is
        // not handed out yet.
        let early = c.call(Call::IrqBind.number(), &[other.0, 0, copy.0, 20, 0, 0]);
        check(early[0] == 0, "irq_bind before the period failed")?;
        check(
            irq_info_of(c, Handle(early[1]))?.lpi_number != lpi,
            "an LPI number came back before the quiescent period",
        )?;
        c.close(Handle(early[1]))?;
        cleanup::drain();
        quiesce_every_cpu()?;
        let second = c.call(Call::IrqBind.number(), &[other.0, 0, copy.0, 20, 0, 0]);
        check(second[0] == 0, "irq_bind of the new event failed")?;
        check(
            irq_info_of(c, Handle(second[1]))?.lpi_number == lpi,
            "the new binding did not take the number that came back",
        )?;
        let pos = arch::its::send(&[kcore::its::Command::int(RID as u32, 0)]);
        arch::its::wait(pos, "INT");
        check(
            gic::acknowledge().is_none(),
            "an event that was discarded raised an LPI",
        )?;
        for handle in [Handle(second[1]), other, a, copy, h, r] {
            c.close(handle)?;
        }
        cleanup::drain();
        quiesce_every_cpu()
    })
}

/// What OBJECT_INFO BUDGET reports for the caller's budget `b`.
fn budget_info_of(c: &Caller, b: Handle) -> Result<abi::BudgetInfo, &'static str> {
    let x = c.call(Call::ObjectInfo.number(), &[b.0, abi::INFO_BUDGET, 0]);
    if x[0] != 0 {
        return Err("object_info BUDGET failed");
    }
    Ok(abi::BudgetInfo::from_words([
        x[1], x[2], x[3], x[4], x[5], x[6], x[7], x[8],
    ]))
}

/// budget_create (spec 8, 11) checks its arguments in the order of spec 11
/// (values, then x0, then the CPU, then the resources), and only the system
/// resource with BUDGET makes a budget: a copy with the other rights, which
/// every process but init gets, is refused with ACCESS_DENIED. A good call
/// returns a handle with abi::BUDGET_RIGHTS whose budget is whole, has no
/// thread and one replenishment; its place goes back with its last handle.
pub fn budget_create_checks_in_order(_: &Boot) -> Result<(), &'static str> {
    let n = Call::BudgetCreate.number();
    with_caller(|c| {
        let r = c.insert(Object::Resource, abi::INIT_RESOURCE_RIGHTS)?;
        let plain = c.insert(
            Object::Resource,
            Rights::DEVICE | Rights::KSTATS | Rights::DEBUG,
        )?;
        let ok = [r.0, 0, 200_000, 1_000_000, 1, 0, 0];
        let with = |i: usize, v: u64| {
            let mut a = ok;
            a[i] = v;
            a
        };
        // The values come first: a bad handle does not hide them.
        for (i, v) in [
            (1, arch::cpu::MAX_CPUS as u64),
            (1, 1 << 32),
            (2, abi::MIN_BUDGET_NS - 1),
            (2, 0),
            (2, 2_000_000),
            (3, abi::MIN_PERIOD_NS - 1),
            (3, abi::MAX_PERIOD_NS + 1),
            (4, 0),
            (4, 64),
            (4, 1 << 8 | 1),
            (6, abi::SS_REPL_MAX + 1),
            (6, 1 << 32),
        ] {
            let mut a = with(i, v);
            a[0] = 0x7777;
            c.fails(n, &a, Error::InvalidArgs)?;
        }
        c.fails(n, &with(0, 0x7777), Error::BadHandle)?;
        let ch = c.created(Call::CreateChannel.number(), &[10, 0])?;
        c.fails(n, &with(0, ch.0), Error::WrongType)?;
        // Only the resource with BUDGET makes one: init's at boot.
        c.fails(n, &with(0, plain.0), Error::AccessDenied)?;
        if let Some(down) = (0..arch::cpu::MAX_CPUS).find(|&i| !arch::cpu::is_up(i)) {
            c.fails(n, &with(1, down as u64), Error::InvalidArgs)?;
        }
        // x6: 0 is the most, 1 to 4 are allowed.
        for max in [1, 2, abi::SS_REPL_MAX] {
            let mut a = ok;
            a[6] = max;
            let h = c.created(n, &a)?;
            c.close(h)?;
        }
        // The longest period is accepted, a nanosecond more is not (above).
        let longest = c.created(n, &with(3, abi::MAX_PERIOD_NS))?;
        c.close(longest)?;
        cleanup::drain();
        let budgets = crate::budget::in_use();
        let b = c.created(n, &ok)?;
        let clock = arch::timer::clock();
        let whole = clock.ns_to_ticks(200_000);
        check(
            budget_info_of(c, b)?
                == abi::BudgetInfo {
                    budget: whole,
                    period: clock.ns_to_ticks(1_000_000),
                    low: 1,
                    left: whole,
                    state: abi::BUDGET_FREE,
                    ran: 0,
                    overruns: 0,
                    pending: 1,
                },
            "OBJECT_INFO BUDGET does not report a whole budget with no thread",
        )?;
        check(
            crate::budget::in_use() == budgets + 1,
            "the budget was not counted",
        )?;
        c.close(b)?;
        c.close(ch)?;
        cleanup::drain();
        check(
            crate::budget::in_use() == budgets,
            "the budget stayed in its pool",
        )?;
        c.close(plain)?;
        c.close(r)?;
        Ok(())
    })
}

/// thread_bind_budget (spec 8, 11): x0 then x1 are looked up (BAD_HANDLE,
/// WRONG_TYPE, ACCESS_DENIED without MANAGE and BUDGET), a budget that a
/// thread has and a thread that has one are BAD_STATE, and a good bind makes
/// the budget the thread's: OBJECT_INFO says so. The binding holds the
/// budget when its handles go, and lets it go with the thread.
pub fn thread_bind_budget_checks_and_binds(_: &Boot) -> Result<(), &'static str> {
    let n = Call::ThreadBindBudget.number();
    with_caller(|c| {
        let r = c.insert(Object::Resource, abi::INIT_RESOURCE_RIGHTS)?;
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        let args = thread_args(own.0, USER_VA as u64, 0x80_1000, 20, FIFO, BUFFER);
        let t = c.created(Call::ThreadCreate.number(), &args)?;
        let mut args = args;
        args[6] = BUFFER + PAGE as u64;
        let other = c.created(Call::ThreadCreate.number(), &args)?;
        let make = Call::BudgetCreate.number();
        let b = c.created(make, &[r.0, 0, 200_000, 1_000_000, 1, 0, 0])?;
        let spare = c.created(make, &[r.0, 0, 200_000, 1_000_000, 1, 0, 0])?;
        let budgets = crate::budget::in_use();
        c.fails(n, &[0x7777, b.0, 0], Error::BadHandle)?;
        c.fails(n, &[b.0, b.0, 0], Error::WrongType)?;
        c.fails(n, &[t.0, 0x7777, 0], Error::BadHandle)?;
        c.fails(n, &[t.0, t.0, 0], Error::WrongType)?;
        // A handle to the budget without the right to bind it, and one to the
        // thread without MANAGE.
        let weak_budget = c.created(
            Call::HandleDuplicate.number(),
            &[b.0, Rights::DUPLICATE.0.into(), 0, 0],
        )?;
        c.fails(n, &[t.0, weak_budget.0, 0], Error::AccessDenied)?;
        let weak_thread = c.created(
            Call::HandleDuplicate.number(),
            &[t.0, Rights::DUPLICATE.0.into(), 0, 0],
        )?;
        c.fails(n, &[weak_thread.0, b.0, 0], Error::AccessDenied)?;
        c.succeeds(n, &[t.0, b.0, 0], &[])?;
        check(
            budget_info_of(c, b)?.state == abi::BUDGET_FULL,
            "the budget of a thread is not whole",
        )?;
        // SAFETY: the caller's process is the test's, and its handle holds the thread.
        let thread = unsafe { c.process.as_ref() }
            .lookup(t, Rights::NONE, Object::thread)
            .map_err(|_| "the handle does not name the thread")?;
        // SAFETY: the handle holds the thread, which never runs.
        let bound = unsafe { thread.as_ref() }.sched.has_budget();
        check(bound, "the thread has no budget after the bind")?;
        c.fails(n, &[t.0, b.0, 0], Error::BadState)?;
        c.fails(n, &[other.0, b.0, 0], Error::BadState)?;
        c.fails(n, &[t.0, spare.0, 0], Error::BadState)?;
        c.succeeds(n, &[other.0, spare.0, 0], &[])?;
        // The binding holds the budget when its handles go.
        for h in [b, spare, weak_budget] {
            c.close(h)?;
        }
        cleanup::drain();
        check(
            crate::budget::in_use() == budgets,
            "a budget a thread has went with its handles",
        )?;
        for h in [t, other, weak_thread, own] {
            c.close(h)?;
        }
        cleanup::drain();
        check(
            crate::budget::in_use() == budgets - 2,
            "the budgets stayed when their threads went",
        )?;
        c.close(r)
    })
}

/// process_create takes the level `free` of the child in bits 8-15 of x2: a
/// thread of the child with no budget works at it at most, whatever base
/// priority it was given, and a budget lifts that. 0 is the ceiling itself,
/// and a value above the ceiling is INVALID_ARGS.
pub fn a_thread_with_no_budget_works_at_the_free_level(_: &Boot) -> Result<(), &'static str> {
    let n = Call::ProcessCreate.number();
    with_caller(|c| {
        let q = CHILD_QUOTA;
        c.fails(
            n,
            &[q, 16, 30 | 31 << 8, 0, 0, 0, 0, 0, 0],
            Error::InvalidArgs,
        )?;
        c.fails(
            n,
            &[q, 16, 30 | 64 << 8, 0, 0, 0, 0, 0, 0],
            Error::InvalidArgs,
        )?;
        c.fails(
            n,
            &[q, 16, 30 | 1 << 16, 0, 0, 0, 0, 0, 0],
            Error::InvalidArgs,
        )?;
        let child = c.created(n, &[q, 16, 30 | 7 << 8, 0, 0, 0, 0, 0, 0])?;
        let plain = c.created(n, &[q, 16, 30, 0, 0, 0, 0, 0, 0])?;
        let level = |h: Handle| {
            // SAFETY: the caller's process is the test's.
            unsafe { c.process.as_ref() }
                .lookup(h, Rights::NONE, Object::process)
                .map(|p| {
                    // SAFETY: the handle holds the process.
                    let p = unsafe { p.as_ref() };
                    (p.ceiling(), p.free())
                })
                .map_err(|_| "the handle does not name the child")
        };
        check(
            level(child)? == (30, 7),
            "the child has not the level it was given",
        )?;
        check(
            level(plain)? == (30, 30),
            "a child with no level has not its ceiling",
        )?;
        c.close(child)?;
        c.close(plain)?;
        cleanup::drain();
        Ok(())
    })?;
    // Threads of a process with the level 7 under ceiling 30.
    let callers = [63, 30].map(Caller::with_ceiling);
    let result = match &callers {
        [Ok(c), Ok(low)] => {
            process::set_free(low.process, 7);
            free_level_cases(c, low.process).and_then(|()| child_free_cases(low))
        }
        _ => Err("no process or thread"),
    };
    for caller in callers.into_iter().flatten() {
        caller.release();
    }
    result
}

fn free_level_cases(c: &Caller, low: NonNull<Process>) -> Result<(), &'static str> {
    let to_low = c.insert(Object::Process(low), Rights::MANAGE)?;
    let args = thread_args(to_low.0, USER_VA as u64, 0x80_1000, 20, FIFO, BUFFER);
    let t = c.created(Call::ThreadCreate.number(), &args)?;
    // SAFETY: the caller's process is the test's, and the handle holds the thread.
    let thread = unsafe { c.process.as_ref() }
        .lookup(t, Rights::NONE, Object::thread)
        .map_err(|_| "the handle does not name the thread")?;
    // SAFETY: the handle holds the thread, which never runs.
    let node = unsafe { &thread.as_ref().sched };
    check(
        node.base() == 20 && node.priority() == 7,
        "a thread with no budget is not held to the level of its process",
    )?;
    let r = c.insert(Object::Resource, abi::INIT_RESOURCE_RIGHTS)?;
    let b = c.created(
        Call::BudgetCreate.number(),
        &[r.0, 0, 200_000, 1_000_000, 1, 0, 0],
    )?;
    c.succeeds(Call::ThreadBindBudget.number(), &[t.0, b.0, 0], &[])?;
    // SAFETY: as above.
    let level = unsafe { &thread.as_ref().sched }.priority();
    check(
        level == 20,
        "a thread with a budget is held to the level of its process",
    )?;
    for h in [b, r, t, to_low] {
        c.close(h)?;
    }
    cleanup::drain();
    Ok(())
}

/// The firing of the replenishments of budgets, under -icount (spec 10,
/// 15.3): `FIRE_PORTION` threads of one level, each with a budget that ran out
/// (the thread is ready at `low`, the event is in the heap of its level), come
/// back to their level one portion each (`LIFT_WEIGHT`), each portion holding
/// OBJ once. The test prints the first portion's ticks in the line
/// `budget firing ticks: one=N`; OBJ is kind 51 of the run's report.
#[cfg(feature = "icount")]
pub fn budget_firing_is_measured(_: &Boot) -> Result<(), &'static str> {
    const LEVEL: u8 = 10;
    let c = Caller::new()?;
    let mut threads = [None; WOKEN];
    let mut budgets = [None; WOKEN];
    let mut made = Ok(());
    for (t, b) in threads.iter_mut().zip(&mut budgets) {
        match thread::create(c.process, USER_VA, USER_VA, 0, LEVEL, Policy::Fifo) {
            Ok(n) => *t = Some(n),
            Err(_) => made = Err("no thread"),
        }
        match // 100 us for each 1 ms at 62.5 MHz, in ticks.
        crate::budget::create(c.process, 0, 6_250, 62_500, 1, 4, None) {
            Ok(n) => *b = Some(n),
            Err(_) => made = Err("no budget"),
        }
    }
    let result = made.and_then(|()| {
        let now = timer::now();
        for (t, b) in threads.iter().zip(&budgets) {
            let (t, b) = (t.expect("a thread"), b.expect("a budget"));
            crate::budget::bind(t, b).map_err(|_| "a budget did not bind")?;
        }
        // Each thread runs in its turn, and its budget ends at the timer's
        // interrupt: it falls to `low`, and its event stands in the heap.
        // One time for the activations and the stints, so that no
        // replenishment is due at a tick however long the host stops this CPU.
        let base = timer::now();
        for t in threads.iter().flatten() {
            sched::start_at(*t, base).map_err(|_| "a thread did not start")?;
        }
        for t in threads.iter().flatten() {
            // SAFETY: the scheduler's threads are alive.
            let picked = sched::locked(|k| unsafe { k.s.pick(base, None) });
            check(
                matches!(picked, kcore::sched::Decision::Run(r) if r == *t),
                "a thread did not run",
            )?;
            // 125 us on: past the budget of 100 us, and short of its period.
            let at = base + timer::frequency() / 8_000;
            // SAFETY: as above.
            sched::locked(|k| unsafe { k.s.tick(at) });
            // SAFETY: the thread is alive: the test holds its reference.
            let demoted = unsafe { t.as_ref() }.sched.is_demoted();
            check(demoted, "the budget did not run out")?;
        }
        // The replenishments are a period (1 ms) after the activations: the
        // virtual time passes 2 ms, an instruction for each tick.
        let far = timer::now() + timer::frequency() / 500;
        while timer::now() < far {
            core::hint::spin_loop();
        }
        let began = timer::now();
        timers::fire_at(LEVEL, far);
        let took = timer::now() - began;
        cleanup::drain();
        kprintln!("budget firing ticks: one={took}");
        for t in threads.iter().flatten() {
            // SAFETY: as above.
            let demoted = unsafe { t.as_ref() }.sched.is_demoted();
            check(!demoted, "a budget did not come back")?;
        }
        let _ = now;
        Ok(())
    });
    for t in threads.into_iter().flatten() {
        // SAFETY: the test's reference goes, and the kernel's first: the
        // thread leaves the scheduler.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    for b in budgets.into_iter().flatten() {
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b, CAUSE) };
    }
    c.release();
    cleanup::drain();
    result
}

/// A child never has more `free` than its creator, whatever it asks, or a
/// process held to 7 would make a child at 30 that runs unbudgeted threads
/// there: the creator `low` has ceiling 30 and `free` 7.
fn child_free_cases(low: &Caller) -> Result<(), &'static str> {
    let n = Call::ProcessCreate.number();
    let q = CHILD_QUOTA;
    low.fails(
        n,
        &[q, 16, 30 | 8 << 8, 0, 0, 0, 0, 0, 0],
        Error::AccessDenied,
    )?;
    low.fails(
        n,
        &[q, 16, 30 | 30 << 8, 0, 0, 0, 0, 0, 0],
        Error::AccessDenied,
    )?;
    let level = |h: Handle| {
        // SAFETY: the caller's process is the test's.
        unsafe { low.process.as_ref() }
            .lookup(h, Rights::NONE, Object::process)
            .map(|p| {
                // SAFETY: the handle holds the process.
                unsafe { p.as_ref() }.free()
            })
            .map_err(|_| "the handle does not name the child")
    };
    for (x2, want) in [(30, 7), (30 | 7 << 8, 7), (30 | 3 << 8, 3), (5, 5)] {
        let child = low.created(n, &[q, 16, x2, 0, 0, 0, 0, 0, 0])?;
        let got = level(child);
        low.close(child)?;
        cleanup::drain();
        check(
            got? == want,
            "a child has more free level than its creator, or not the level it asked",
        )?;
    }
    Ok(())
}

/// A server of its own process at 5 that holds the request of a client at 5
/// (spec 6.1, 6.6): the fixture of the tests of the lift of a server by a
/// request that queues behind it, and of `reply_receive`.
struct Holder {
    service: NonNull<Process>,
    client: NonNull<Process>,
    channel: NonNull<Channel>,
    /// The server's handle to the channel, with RECEIVE.
    handle: Handle,
    /// The server, whose message buffer the calls read.
    r: NonNull<Thread>,
    /// The client of the request it holds, and the request's token.
    t: NonNull<Thread>,
    token: u64,
    /// The budgets of the server, short, and of the client, long.
    server_budget: Option<NonNull<crate::budget::Budget>>,
    client_budget: Option<NonNull<crate::budget::Budget>>,
}

/// Ticks the server's budget (100 us for each 1 ms) and the client's
/// (1 s for each 10 s) hold, and a stretch the tests spin. The server's runs
/// out on purpose within a stretch of the tests. The client's must not run
/// out on the way to the request: a host that stops the CPU of the test for
/// more than its budget (a loaded runner stops it for milliseconds) would
/// demote the client before its send, and the server would take the request
/// at `low` with nothing of the client's level.
const SERVER_C: u64 = 6_250;
const CLIENT_C: u64 = 62_500_000;
const SPIN: u64 = 3_125;
/// A budget of the server that lasts the steps a test takes before it runs it
/// out: 10 ms of the counter.
const WHOLE_C: u64 = 625_000;

/// Spins for `ticks` of the counter.
fn spin(ticks: u64) {
    let until = timer::now() + ticks;
    while timer::now() < until {
        core::hint::spin_loop();
    }
}

/// A new thread of `p` at `level` that the scheduler picks next.
fn running_at(p: NonNull<Process>, level: u8) -> Result<NonNull<Thread>, &'static str> {
    let t = thread::create(p, USER_VA, USER_VA, 0, level, Policy::Fifo).map_err(|_| "no thread")?;
    thread::start(t).map_err(|_| "a thread did not start")?;
    pick(t)?;
    Ok(t)
}

/// How far ahead of the counter a test that keeps a clock of its own sets it: past every event
/// the timer's interrupt could fire in the test's time.
const SYNTH_AHEAD: u64 = 62_500_000;

/// The scheduler picks `t` to run at `now` of the test's own clock.
fn pick_at(t: NonNull<Thread>, now: u64) -> Result<(), &'static str> {
    // SAFETY: the scheduler's threads are alive.
    let picked = sched::locked(|k| unsafe { k.s.pick(now, None) });
    check(
        matches!(picked, kcore::sched::Decision::Run(r) if r == t),
        "the thread that was to run did not",
    )
}

/// The scheduler picks `t` to run.
fn pick(t: NonNull<Thread>) -> Result<(), &'static str> {
    // SAFETY: the scheduler's threads are alive.
    let picked = sched::locked(|k| unsafe { k.s.pick(timer::now(), None) });
    check(
        matches!(picked, kcore::sched::Decision::Run(r) if r == t),
        "the thread that was to run did not",
    )
}

/// Builds a Holder, with budgets when `budgets`, runs `body` and lets
/// everything go. `others` are threads the body made: they go too.
fn with_holder(
    budgets: bool,
    body: impl FnOnce(&Holder, &mut [Option<NonNull<Thread>>; 3]) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    with_holder_of(budgets, SERVER_C, body)
}

/// `with_holder` with the budget of the server `server_c` ticks for each ten
/// times that: a test whose server must keep its budget on a slow clock gives
/// it seconds.
fn with_holder_of(
    budgets: bool,
    server_c: u64,
    body: impl FnOnce(&Holder, &mut [Option<NonNull<Thread>>; 3]) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    with_holder_at(budgets, server_c, FIRE_LEVEL, body)
}

/// `with_holder_of` with a channel whose notifications stand at `fire`.
fn with_holder_at(
    budgets: bool,
    server_c: u64,
    fire: u8,
    body: impl FnOnce(&Holder, &mut [Option<NonNull<Thread>>; 3]) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    with_holder_under(CEILING, budgets, server_c, fire, body)
}

/// `with_holder_at` with a service whose ceiling is `ceiling`.
fn with_holder_under(
    ceiling: u8,
    budgets: bool,
    server_c: u64,
    fire: u8,
    body: impl FnOnce(&Holder, &mut [Option<NonNull<Thread>>; 3]) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let counts = (
        process::in_use(),
        thread::in_use(),
        channel::in_use(),
        crate::budget::in_use(),
    );
    let made = [ceiling, CEILING].map(|c| process::create_root(QUOTA, 16, c));
    let mut held: Option<Holder> = None;
    let mut others = [None; 3];
    let result = match made {
        [Ok(service), Ok(client)] => (|| {
            let channel = channel::create(service, fire).map_err(|_| "no channel")?;
            let handle = process::insert_handle(service, Object::Channel(channel), Rights::RECEIVE);
            // SAFETY: the reference `create` handed out goes; the handle, if
            // it went in, holds the channel.
            unsafe { channel::release(channel, Rights::NONE, CAUSE) };
            let handle = handle.map_err(|_| "a handle did not go in")?;
            let r = thread::create(service, USER_VA, USER_VA, 0, 5, Policy::Fifo)
                .map_err(|_| "no thread")?;
            let t = thread::create(client, USER_VA, USER_VA, 0, 5, Policy::Fifo)
                .map_err(|_| "no thread")?;
            let h = held.insert(Holder {
                service,
                client,
                channel,
                handle,
                r,
                t,
                token: 0,
                server_budget: None,
                client_budget: None,
            });
            thread::give_buffer(r, BUFFER as usize).map_err(|_| "no buffer")?;
            if budgets {
                let s = crate::budget::create(service, 0, server_c, 10 * server_c, 1, 4, None)
                    .map_err(|_| "no budget")?;
                h.server_budget = Some(s);
                crate::budget::bind(r, s).map_err(|_| "the server's budget did not bind")?;
                let c = crate::budget::create(client, 0, CLIENT_C, 10 * CLIENT_C, 1, 4, None)
                    .map_err(|_| "no budget")?;
                h.client_budget = Some(c);
                crate::budget::bind(t, c).map_err(|_| "the client's budget did not bind")?;
            }
            thread::start(r).map_err(|_| "a thread did not start")?;
            pick(r)?;
            channel::receive(r, channel, true).map_err(|_| "the receiver did not wait")?;
            thread::start(t).map_err(|_| "a thread did not start")?;
            pick(t)?;
            super::drop_stale_signal()?;
            let sent = channel::send(
                t,
                Via::Channel(channel),
                Desc::from_send(0).expect("a send"),
                &[],
            );
            check(sent == Ok(Some(r)), "the receiver did not take the request")?;
            // SAFETY: the test holds the receiver.
            h.token = unsafe { r.as_ref() }.regs.x[11];
            body(h, &mut others)
        })(),
        _ => Err("no process"),
    };
    for t in others.into_iter().flatten() {
        // SAFETY: the test's references go, the kernel's first.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    if let Some(h) = &held {
        thread::pretend_cpu(h.r, 0);
        for t in [h.r, h.t] {
            // SAFETY: as above; a thread that ended already is left alone.
            unsafe {
                if !matches!(t.as_ref().sched.state(), State::Dead) {
                    sched::exit(t, CAUSE);
                }
                thread::release(t, CAUSE);
            }
        }
        for b in [h.server_budget, h.client_budget].into_iter().flatten() {
            // SAFETY: the test's reference goes.
            unsafe { crate::budget::release(b, CAUSE) };
        }
        // SAFETY: the handle holds the channel.
        let _ = process::close_handle(h.service, h.handle, CAUSE);
    }
    for p in made.into_iter().flatten() {
        // SAFETY: the test's reference goes.
        unsafe { process::release(p, CAUSE) };
    }
    cleanup::drain();
    timer::disarm();
    result?;
    check(
        (
            process::in_use(),
            thread::in_use(),
            channel::in_use(),
            crate::budget::in_use(),
        ) == counts,
        "a process, a thread, a channel or a budget of the holder stayed",
    )
}

impl Holder {
    /// The server works for a stretch and its budget runs out.
    fn demote(&self) -> Result<(), &'static str> {
        self.run_out()?;
        check(
            level_of(self.r) == 5,
            "a server whose budget ran out lost the level its client gave it",
        )
    }

    /// The server, which runs, works for a stretch and its budget runs out;
    /// its level is the test's to check.
    fn run_out(&self) -> Result<(), &'static str> {
        self.run_out_of(SERVER_C)
    }

    /// `run_out` of a server whose budget is `c`.
    fn run_out_of(&self, c: u64) -> Result<(), &'static str> {
        spin(c * 2);
        // SAFETY: the scheduler's threads are alive; `r` runs.
        sched::locked(|k| unsafe { k.s.tick(timer::now()) });
        // The timer's deadline passed while the server spun, and it would
        // stay pending: the fast path of send looks at it.
        timer::disarm();
        // SAFETY: the test holds the thread.
        let demoted = unsafe { self.r.as_ref() }.sched.is_demoted();
        check(demoted, "the server's budget did not run out")
    }

    /// A request of `t2` into the channel: queues, with the server holding
    /// its own.
    fn queue(&self, t2: NonNull<Thread>) -> Result<(), &'static str> {
        let sent = channel::send(
            t2,
            Via::Channel(self.channel),
            Desc::from_send(0).expect("a send"),
            &[],
        );
        check(
            sent == Ok(None),
            "a request did not queue behind the server",
        )
    }

    /// The server replies to its request with the call `reply` from EL0.
    fn reply(&self) -> Result<(), &'static str> {
        // SAFETY: the test holds the thread, which does not run.
        let x = unsafe { &mut (*self.r.as_ptr()).regs.x };
        x[0] = self.token;
        x[1] = 0;
        syscall::dispatch(self.r, Call::Reply.number());
        // SAFETY: as above.
        check(
            unsafe { self.r.as_ref() }.regs.x[0] == 0,
            "the reply failed",
        )
    }
}

/// The ticks the client's budget has left, which the budget reports.
fn left_of(b: NonNull<crate::budget::Budget>) -> u64 {
    crate::budget::info(b).left
}

/// A server whose budget is gone serves a client at 5, and a request of a
/// thread at 40 queues behind it in the same channel: the server is raised
/// to 40 (`channel::queue_holder`), on its CPU at once. What it does at 40
/// until its reply is the loan of the client it holds the request of, which
/// the reply charges to that client's budget (settle_loan), so the client's
/// budget has lost at least the stretch the server spun.
pub fn a_request_that_queues_lifts_a_demoted_server_of_its_cpu(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder(true, |h, others| {
        h.demote()?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        let c = h.client_budget.ok_or("no budget")?;
        let before = left_of(c);
        h.queue(t2)?;
        check(
            level_of(h.r) == 40,
            "a request at 40 that queued did not lift the server to 40",
        )?;
        pick(h.r)?;
        spin(SPIN);
        h.reply()?;
        let after = left_of(c);
        check(
            before >= after + SPIN,
            "the time the server worked at the lifted level was not charged to its client",
        )?;
        // Its budget is gone: it falls to its `low`, 1.
        check(
            level_of(h.r) == 1,
            "the reply did not end the boost the lift made",
        )
    })
}

/// The same lift for a server of another CPU, as the command BOOST (the
/// CPU of the thread serves it): the server waits, as it does when it
/// waits for a reply of its own, so that the other CPU may change its
/// level; the test says it is the other CPU's thread for the lift only.
pub fn a_request_that_queues_lifts_a_demoted_server_of_another_cpu(
    _: &Boot,
) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(super::NEEDS_TWO_CPUS);
    }
    with_holder(true, |h, others| {
        h.demote()?;
        // The server waits, as a thread does that sends on, and another CPU
        // may change its level.
        pick(h.r)?;
        // SAFETY: the scheduler's threads are alive; `r` runs.
        sched::locked(|k| unsafe { k.s.block(timer::now()) });
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        thread::pretend_cpu(h.r, crate::smp::cpus() - 1);
        h.queue(t2)?;
        // The command waits in the outbox until the section ends.
        cmd::flush_posted();
        let until = timer::now() + 2 * timer::frequency();
        while level_of(h.r) != 40 && timer::now() < until {
            core::hint::spin_loop();
        }
        thread::pretend_cpu(h.r, 0);
        check(
            level_of(h.r) == 40,
            "a request at 40 that queued did not lift the server of another CPU",
        )
    })
}

/// A server with its budget in hand keeps the level its client gave it,
/// and the lift does not touch a thread that holds no request: the queue
/// of a channel whose server has none is nobody's to lift.
pub fn a_request_that_queues_leaves_a_server_with_a_budget(_: &Boot) -> Result<(), &'static str> {
    // Its budget is whole, and lasts 0.3 s of the counter: it is not demoted.
    with_holder_of(true, 20_000_000, |h, others| {
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        check(
            level_of(h.r) == 5,
            "a server with a budget was lifted by a request that queued",
        )
    })?;
    with_holder(false, |h, others| {
        // No budget at all: nothing to lift.
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        check(
            level_of(h.r) == 5,
            "a server with no budget was lifted by a request that queued",
        )?;
        // A server with no request is not lifted: its reply ended the boost.
        h.reply()?;
        let t3 = *others[1].insert(running_at(h.client, 50)?);
        let sent = channel::send(
            t3,
            Via::Channel(h.channel),
            Desc::from_send(0).expect("a send"),
            &[],
        );
        check(sent == Ok(None), "a request did not queue")?;
        check(
            level_of(h.r) == 5,
            "a server with no request was lifted by a request that queued",
        )
    })
}

/// The command BOOST holds one ask for each thread: of two lifts that
/// arrive before the other CPU serves it, the larger stands, whatever the
/// order, and a smaller one does not lower it.
pub fn two_boost_asks_leave_the_larger(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let t = c.thread;
        for order in [[40, 50, 45], [50, 40, 45], [45, 50, 40]] {
            for level in order {
                cmd::ask_boost(t, level, 63);
            }
            let (level, boost) = cmd::take_level(t);
            check(
                level == 0 && boost & 0x3f == 50 && (boost >> 6) & 0x3f == 63,
                "two asks of the command BOOST did not leave the larger",
            )?;
        }
        // A ceiling below the level is the ask's level: 20 for a ceiling
        // of 20 stands against 30 under the ceiling 63 no more.
        cmd::ask_boost(t, 30, 63);
        cmd::ask_boost(t, 60, 20);
        let (_, boost) = cmd::take_level(t);
        check(
            boost & 0x3f == 30 && (boost >> 6) & 0x3f == 63,
            "an ask cut by its ceiling to a lower level replaced the larger one",
        )
    })
}

/// The server's x10 gets the handle of the channel.
fn give_channel(h: &Holder) {
    set_channel_register(h, h.handle.0);
}

fn set_channel_register(h: &Holder, handle: u64) {
    // SAFETY: the test holds the thread, which does not run.
    unsafe { (*h.r.as_ptr()).regs.x[10] = handle };
}

/// reply_receive of the server (spec 6.1): the reply goes to the client of
/// the request the token names, and then the call receives, in the same
/// entry, the request that queued behind it at 40: the server works at 40
/// at once, the token in x11 is the new request's, and the client of the
/// first request is ready with its reply.
pub fn reply_receive_takes_the_queued_request_at_its_level(_: &Boot) -> Result<(), &'static str> {
    with_holder(false, |h, others| {
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        pick(h.r)?;
        give_channel(h);
        // SAFETY: the test holds the thread, which does not run.
        let x = unsafe { &mut (*h.r.as_ptr()).regs.x };
        x[0] = h.token;
        x[1] = 0;
        super::drop_stale_signal()?;
        syscall::dispatch(h.r, Call::ReplyReceive.number());
        // SAFETY: as above.
        let (r, t) = unsafe { (h.r.as_ref(), h.t.as_ref()) };
        check(r.regs.x[0] == 0, "reply_receive failed")?;
        check(
            r.regs.x[11] != h.token && r.regs.x[11] != 0 && r.boost_token == r.regs.x[11],
            "reply_receive did not take the queued request",
        )?;
        check(
            level_of(h.r) == 40,
            "reply_receive did not take the queued request at its sender's level",
        )?;
        check(
            t.sched.state() == State::Ready && t.regs.x[0] == 0,
            "the client of the first request did not get its reply",
        )?;
        check(
            r.sched.state() == State::Running,
            "the server left the CPU between its reply and its receive",
        )
    })
}

/// `reply_receive` of the server of `h` whose reply carries a handle (a resource with TRANSFER
/// of the server's table) while a request queued behind it at 40. The handle goes to the
/// client's table, the number of it into the client's buffer. With `poll` an interrupt is
/// pending at the poll between the halves: the call starts over at its `svc`, and the receive
/// comes on the next entry, with no second look at the handle that has gone.
fn reply_with_a_handle_and_a_queued_request(poll: bool) -> Result<(), &'static str> {
    with_holder(false, |h, others| {
        thread::give_buffer(h.t, BUFFER as usize + PAGE_SIZE as usize).map_err(|_| "no buffer")?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        pick(h.r)?;
        let moved = process::insert_handle(h.service, Object::Resource, Rights::TRANSFER)
            .map_err(|_| "no handle to move")?;
        // SAFETY: the test holds the thread, which does not run.
        unsafe { thread::write_handles(h.r, &[(moved.0, 0)]) };
        give_channel(h);
        // SAFETY: as above.
        let x = unsafe { &mut (*h.r.as_ptr()).regs.x };
        x[0] = h.token;
        x[1] = 1 << abi::HANDLES_SHIFT;
        if poll {
            syscall::force_poll();
        }
        syscall::dispatch(h.r, Call::ReplyReceive.number());
        if poll {
            check(
                thread::long(h.r) == Some(thread::Long::Receive(h.handle.0)),
                "the poll with an interrupt pending did not start the call over",
            )?;
            // The call starts over at its `svc`.
            // SAFETY: as above.
            unsafe { (*h.r.as_ptr()).regs.elr += 4 };
            syscall::dispatch(h.r, Call::ReplyReceive.number());
        }
        // SAFETY: as above.
        let (r, t) = unsafe { (h.r.as_ref(), h.t.as_ref()) };
        check(r.regs.x[0] == 0, "reply_receive with a handle failed")?;
        check(
            r.regs.x[11] != h.token && r.regs.x[11] != 0 && r.boost_token == r.regs.x[11],
            "reply_receive with a handle did not take the queued request",
        )?;
        check(
            poll || r.sched.state() == State::Running,
            "the server left the CPU between its reply with a handle and its receive",
        )?;
        check(
            process::close_handle(h.service, moved, CAUSE) == Err(Error::BadHandle),
            "the handle of the reply stayed in the server's table",
        )?;
        let arrived = thread::buffer_word(h.t, abi::msgbuf::HANDLES);
        check(
            t.sched.state() == State::Ready
                && process::close_handle(h.client, Handle(arrived), CAUSE).is_ok(),
            "the client did not get the handle of the reply",
        )?;
        check(
            process::close_handle(h.client, Handle(arrived), CAUSE) == Err(Error::BadHandle),
            "the client got the handle of the reply twice",
        )
    })
}

/// A reply with a handle and the receive that follows it are one entry: the request that queued
/// is taken at once and the server stays on the CPU, as for a reply with none.
pub fn reply_receive_with_a_handle_takes_the_queued_request_in_one_entry(
    _: &Boot,
) -> Result<(), &'static str> {
    reply_with_a_handle_and_a_queued_request(false)
}

/// The same with an interrupt at the poll between the halves: the handle goes with the reply of
/// the first entry, and the receive on the next takes the request without a second move.
pub fn reply_receive_with_a_handle_goes_on_with_its_receive_on_the_next_entry(
    _: &Boot,
) -> Result<(), &'static str> {
    reply_with_a_handle_and_a_queued_request(true)
}

/// The length of the long messages in the tests of `reply_receive`.
const LONG: usize = 1000;

/// The words of a long message from byte 64 on: `seed` and the index.
fn long_words(seed: u64) -> [u64; (LONG - 64) / 8] {
    core::array::from_fn(|i| seed << 32 | i as u64)
}

/// `reply_receive` of the server of `h` with a reply of `LONG` bytes while
/// a request of `LONG` bytes waits behind it: both go through message
/// buffers outside the section of the call, the reply's first (it reads the
/// server's buffer, which the request then fills). With `restart` the poll
/// between the halves finds an interrupt, and the receive comes on the next
/// entry.
fn long_reply_and_long_request(restart: bool) -> Result<(), &'static str> {
    const REPLY: u64 = 0x5e;
    const REQUEST: u64 = 0xa7;
    with_holder(false, |h, others| {
        thread::give_buffer(h.t, BUFFER as usize + PAGE_SIZE as usize).map_err(|_| "no buffer")?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        thread::give_buffer(t2, BUFFER as usize + 2 * PAGE_SIZE as usize)
            .map_err(|_| "no buffer")?;
        thread::write_words(t2, 64, &long_words(REQUEST));
        // A queued request's description is read from its sender's x1.
        // SAFETY: the test holds the thread, which does not run.
        unsafe { (*t2.as_ptr()).regs.x[1] = LONG as u64 };
        let sent = channel::send(
            t2,
            Via::Channel(h.channel),
            Desc::from_send(LONG as u64).expect("a send"),
            &[],
        );
        check(
            sent == Ok(None),
            "a long request did not queue behind the server",
        )?;
        pick(h.r)?;
        thread::write_words(h.r, 64, &long_words(REPLY));
        give_channel(h);
        // SAFETY: the test holds the thread, which does not run.
        let x = unsafe { &mut (*h.r.as_ptr()).regs.x };
        x[0] = h.token;
        x[1] = LONG as u64;
        if restart {
            syscall::force_poll();
        }
        let between = syscall::copies_between_halves();
        syscall::dispatch(h.r, Call::ReplyReceive.number());
        if restart {
            // The call starts over at its `svc`.
            // SAFETY: as above.
            unsafe { (*h.r.as_ptr()).regs.elr += 4 };
            syscall::dispatch(h.r, Call::ReplyReceive.number());
        }
        // The end of `dispatch` flushes in a test build too: only the counter
        // says the call made the reply's copy itself, between its halves.
        check(
            syscall::copies_between_halves() == between + 1,
            "the call did not make the copy of its reply between its halves",
        )?;
        let (reply, request) = (long_words(REPLY), long_words(REQUEST));
        let got = |t, words: &[u64]| {
            words
                .iter()
                .enumerate()
                .all(|(i, w)| thread::buffer_word(t, 64 + 8 * i) == *w)
        };
        check(
            got(h.t, &reply),
            "the client did not get the bytes of the reply",
        )?;
        check(
            got(h.r, &request),
            "the server did not get the bytes of the request",
        )
    })
}

/// A reply of more than the inline part and a request of more than that
/// that queued behind the server: the call makes both copies, the reply's
/// before the receive begins (a call that left the reply's copy waiting
/// panicked: a message copy waits for another).
pub fn reply_receive_copies_a_long_reply_before_it_takes_a_long_request(
    _: &Boot,
) -> Result<(), &'static str> {
    long_reply_and_long_request(false)
}

/// The same with an interrupt at the poll between the halves: the reply's
/// copy is made before the thread leaves the kernel, and the receive on the
/// next entry makes the request's.
pub fn reply_receive_copies_a_long_reply_before_its_receive_on_the_next_entry(
    _: &Boot,
) -> Result<(), &'static str> {
    long_reply_and_long_request(true)
}

/// A client that ended while its request was served does not stop the
/// receive: the reply is PEER_CLOSED, and the call goes on and takes the
/// request that waits (spec 6.1, 6.8).
pub fn reply_receive_goes_on_when_the_client_ended(_: &Boot) -> Result<(), &'static str> {
    with_holder(false, |h, others| {
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        pick(h.r)?;
        // The client ends: its wait for the reply is abandoned, and the
        // number of its request is marked dead.
        // SAFETY: the test's reference to the client goes, the kernel's
        // first; the holder lets go of the thread afterwards.
        unsafe { sched::exit(h.t, CAUSE) };
        give_channel(h);
        // SAFETY: the test holds the thread, which does not run.
        let x = unsafe { &mut (*h.r.as_ptr()).regs.x };
        x[0] = h.token;
        x[1] = 0;
        syscall::dispatch(h.r, Call::ReplyReceive.number());
        // SAFETY: as above.
        let r = unsafe { h.r.as_ref() };
        check(
            r.regs.x[0] == 0 && r.regs.x[11] != h.token && r.boost_token == r.regs.x[11],
            "a reply to a client that ended stopped the receive",
        )
    })
}

/// The checks of reply_receive come before its effects: a bad channel
/// handle, a handle without RECEIVE, a bad description fail with their
/// errors and the client still waits; a token that names no request is
/// BAD_STATE and the request that waits in the queue stays there.
pub fn reply_receive_refuses_before_it_replies(_: &Boot) -> Result<(), &'static str> {
    with_holder(false, |h, others| {
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        pick(h.r)?;
        let call = |token: u64, desc: u64| -> Error {
            // SAFETY: the test holds the thread, which does not run.
            let x = unsafe { &mut (*h.r.as_ptr()).regs.x };
            x[0] = token;
            x[1] = desc;
            syscall::dispatch(h.r, Call::ReplyReceive.number());
            // SAFETY: as above.
            Error::from_code(unsafe { h.r.as_ref() }.regs.x[0]).unwrap_or(Error::Unknown(0))
        };
        let waits = |h: &Holder| {
            // SAFETY: the test holds the thread.
            let t = unsafe { h.t.as_ref() };
            t.sched.state() == State::Waiting && t.waits == Some(channel::Wait::Reply(h.service))
        };
        // A handle the table has not: BAD_HANDLE.
        set_channel_register(h, 0x7777);
        check(
            call(h.token, 0) == Error::BadHandle && waits(h),
            "a bad channel handle did not fail before the reply",
        )?;
        give_channel(h);
        check(
            call(h.token, 1 << 40) == Error::InvalidArgs && waits(h),
            "a bad description did not fail before the reply",
        )?;
        check(
            call(h.token, abi::NO_WAIT) == Error::InvalidArgs && waits(h),
            "NO_WAIT was taken by a call that never waits",
        )?;
        // A token no request has: BAD_STATE, and the reply stays unmade.
        check(
            call(h.token ^ 1 << 40, 0) == Error::BadState && waits(h),
            "a token that names no request was not BAD_STATE",
        )?;
        // x1 = 0 says nothing happened: the handles of the reply stay.
        // SAFETY: the test holds the thread.
        let half = unsafe { h.r.as_ref() }.regs.x[1];
        check(half == 0, "a refused reply_receive did not say x1 = 0")?;
        let queued = channel::info(h.channel).queued;
        check(queued == 1, "the receive ran after a reply that failed")
    })
}

/// reply_receive says which half failed in x1 (abi::Call::ReplyReceive): the
/// reply is delivered and the channel handle goes between the halves (the poll
/// there sent the call through EL0), so the receive half fails with BAD_HANDLE,
/// and x1 = 1 says the reply went and its handles, if it had any, are gone: the
/// client has its reply, and a second close would find nothing.
pub fn reply_receive_says_x1_1_when_its_receive_half_fails(_: &Boot) -> Result<(), &'static str> {
    with_holder(false, |h, _| {
        give_channel(h);
        syscall::force_poll();
        // SAFETY: the test holds the thread, which does not run.
        let x = unsafe { &mut (*h.r.as_ptr()).regs.x };
        x[0] = h.token;
        x[1] = 0;
        syscall::dispatch(h.r, Call::ReplyReceive.number());
        check(
            thread::long(h.r) == Some(thread::Long::Receive(h.handle.0)),
            "the poll did not send the call through EL0",
        )?;
        process::close_handle(h.service, h.handle, CAUSE).map_err(|_| "no close")?;
        syscall::dispatch(h.r, Call::ReplyReceive.number());
        // SAFETY: as above.
        let (r, t) = unsafe { (h.r.as_ref(), h.t.as_ref()) };
        check(
            Error::from_code(r.regs.x[0]) == Some(Error::BadHandle) && r.regs.x[1] == 1,
            "a failed receive half did not say x1 = 1",
        )?;
        check(
            t.sched.state() == State::Ready && t.regs.x[0] == 0,
            "the reply of a call whose receive half failed did not reach its client",
        )
    })
}

/// A server whose budget is gone takes an interrupt at the poll between the
/// halves of `reply_receive`: its reply ended its boost, so it holds no
/// request, and it waits at its `low` level for its receive. A request of a
/// thread at 40 that queues then lifts it (`channel::holder`), and its receive
/// on the next entry takes that request at 40.
pub fn a_request_that_queues_lifts_a_server_between_the_halves_of_reply_receive(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder(true, |h, others| {
        h.demote()?;
        give_channel(h);
        syscall::force_poll();
        // SAFETY: the test holds the thread, which does not run.
        let x = unsafe { &mut (*h.r.as_ptr()).regs.x };
        x[0] = h.token;
        x[1] = 0;
        syscall::dispatch(h.r, Call::ReplyReceive.number());
        check(
            thread::long(h.r) == Some(thread::Long::Receive(h.handle.0)),
            "the poll with an interrupt pending did not start the call over",
        )?;
        check(
            level_of(h.r) == 1,
            "the reply did not end the boost of the server",
        )?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        check(
            level_of(h.r) == 40,
            "a request that queued did not lift a server between the halves of reply_receive",
        )?;
        pick(h.r)?;
        // SAFETY: as above; the call starts over at its `svc`.
        unsafe { (*h.r.as_ptr()).regs.elr += 4 };
        syscall::dispatch(h.r, Call::ReplyReceive.number());
        // SAFETY: as above.
        let r = unsafe { h.r.as_ref() };
        check(
            r.regs.x[0] == 0 && r.regs.x[11] != h.token && r.boost_token == r.regs.x[11],
            "the receive after the restart did not take the queued request",
        )?;
        check(
            level_of(h.r) == 40,
            "the receive after the restart did not take the request at its level",
        )
    })
}

/// The number a channel remembers may name a thread that went on to the
/// request of another channel: a request that queues in the first channel
/// does not lift it.
pub fn a_request_that_queues_leaves_a_thread_that_went_to_another_channel(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder(true, |h, others| {
        h.demote()?;
        pick(h.r)?;
        h.reply()?;
        let c2 = owned_channel(h.service)?;
        channel::receive(h.r, c2, true).map_err(|_| "the server did not wait")?;
        pick(h.t)?;
        let sent = channel::send(
            h.t,
            Via::Channel(c2),
            Desc::from_send(0).expect("a send"),
            &[],
        );
        check(sent.is_ok(), "the request of the other channel failed")?;
        check(
            // SAFETY: the test holds the thread.
            unsafe { h.r.as_ref() }.boost_token != 0,
            "the server did not take the request of the other channel",
        )?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        check(
            level_of(h.r) == 5,
            "a request of one channel lifted a thread that works for another",
        )
    })
}

/// The period of the budget of a client that runs out inside its `send`: long
/// enough that the replenishment is still ahead when the call returns.
const SPENT_T: u64 = 200 * SERVER_C;

/// A thread of `h.client` at `level` with a budget of its own, which the
/// scheduler picks, and which has spent the budget in the stint that runs: the
/// next wait closes that stint. `body` gets the thread and the budget; both go
/// afterwards.
fn with_spent_client(
    h: &Holder,
    level: u8,
    body: impl FnOnce(NonNull<Thread>, NonNull<crate::budget::Budget>) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let b = crate::budget::create(h.client, 0, SERVER_C, SPENT_T, 1, 4, None)
        .map_err(|_| "no budget")?;
    let t = thread::create(h.client, USER_VA, USER_VA, 0, level, Policy::Fifo);
    let result = match t {
        Ok(t) => {
            let result = (|| {
                crate::budget::bind(t, b).map_err(|_| "the budget did not bind")?;
                // One time for the activation and the stint: the wait that
                // closes the stint finds the replenishment ahead however long
                // the host stops this CPU.
                let base = timer::now();
                thread::start_at(t, base).map_err(|_| "a thread did not start")?;
                pick_at(t, base)?;
                spin(2 * SERVER_C);
                timer::disarm();
                body(t, b)
            })();
            // SAFETY: the test's references go, the kernel's first; a thread
            // that ended already is left alone.
            unsafe {
                if !matches!(t.as_ref().sched.state(), State::Dead) {
                    sched::exit(t, CAUSE);
                }
                thread::release(t, CAUSE);
            }
            result
        }
        Err(_) => Err("no thread"),
    };
    // SAFETY: the test's reference goes.
    unsafe { crate::budget::release(b, CAUSE) };
    result
}

/// Whether the timer of this CPU is armed for the event of `b` or before it,
/// with `runs` the thread the scheduler runs.
fn armed_for_the_event(
    runs: NonNull<Thread>,
    b: NonNull<crate::budget::Budget>,
) -> Result<(), &'static str> {
    let view = sched::view();
    let armed = view.armed;
    sched::forget_deadline();
    let due = crate::budget::entry_deadline(b).ok_or("the budget has no event")?;
    check(
        view.running == Some(runs),
        "the thread that was to run did not",
    )?;
    check(
        armed.is_some_and(|at| at <= due),
        "the timer was not armed for the replenishment",
    )
}

/// A thread whose budget ran out is preempted by the decision itself, which
/// puts its replenishment in the heap: the deadline the same decision arms
/// includes it.
pub fn a_replenishment_that_a_decision_arms_is_in_its_deadline(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder(false, |h, others| {
        server_waits(h)?;
        with_spent_client(h, 40, |_, b| {
            let above = thread::create(h.client, USER_VA, USER_VA, 0, 50, Policy::Fifo)
                .map_err(|_| "no thread")?;
            others[0] = Some(above);
            thread::start(above).map_err(|_| "a thread did not start")?;
            sched::decide_now();
            armed_for_the_event(above, b)
        })
    })
}

/// The same on the fast path of send: the sender's wait ends its stint with
/// the budget gone, and the deadline armed for the receiver includes the
/// replenishment.
pub fn a_replenishment_that_a_fast_send_arms_is_in_its_deadline(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder(false, |h, _| {
        server_waits(h)?;
        with_spent_client(h, 40, |t, b| {
            let sent = channel::send(
                t,
                Via::Channel(h.channel),
                Desc::from_send(0).expect("a send"),
                &[],
            );
            // Only the fast path names a receiver to run at once.
            check(sent == Ok(Some(h.r)), "the send did not take the fast path")?;
            armed_for_the_event(h.r, b)
        })
    })
}

/// Waits for the time of the replenishment of `b` and fires its event.
fn fire_replenishment(b: NonNull<crate::budget::Budget>) -> Result<(), &'static str> {
    let due = crate::budget::entry_deadline(b).ok_or("the budget has no event")?;
    while timer::now() <= due {
        core::hint::spin_loop();
    }
    timers::fire_at(level_of_entry(b), timer::now());
    Ok(())
}

/// The server of `h` replies to its request and waits for the next one.
fn server_waits(h: &Holder) -> Result<(), &'static str> {
    pick(h.r)?;
    h.reply()?;
    channel::receive(h.r, h.channel, true).map_err(|_| "the server did not wait")?;
    // The first client has its reply; it waits from here on, so that the
    // server is the only thread ready at its level.
    pick(h.t)?;
    // SAFETY: the scheduler's threads are alive; `t` runs.
    sched::locked(|k| unsafe {
        k.s.block(timer::now());
    });
    Ok(())
}

/// A send of `t` to the server of `h`, which waits and takes the request.
fn send_taken(h: &Holder, t: NonNull<Thread>) -> Result<(), &'static str> {
    let sent = channel::send(
        t,
        Via::Channel(h.channel),
        Desc::from_send(0).expect("a send"),
        &[],
    );
    // A sender with a budget may take the full path, which names no server to
    // run at once.
    check(
        // SAFETY: the test holds the server.
        sent.is_ok() && unsafe { h.r.as_ref() }.sched.state() != State::Waiting,
        "the server did not take the request",
    )
}

/// The budget of a client runs out inside its `send`: it waits for the reply at
/// `low` with the event of its budget armed, and the replenishment gives it and
/// the server that works for it their level back, before any reply.
pub fn a_budget_that_runs_out_in_a_send_is_replenished_while_the_client_waits(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder(false, |h, _| {
        server_waits(h)?;
        with_spent_client(h, 40, |t, b| {
            send_taken(h, t)?;
            check(
                is_demoted(t) && level_of(t) == 1,
                "the budget of the client did not run out in its send",
            )?;
            check(
                crate::budget::entry_deadline(b).is_some(),
                "a budget that ran out in a send has no replenishment event",
            )?;
            check(level_of(h.r) == 5, "the server took the level of no client")?;
            fire_replenishment(b)?;
            check(
                !is_demoted(t) && level_of(t) == 40,
                "the replenishment did not give the waiting client its level",
            )?;
            check(
                level_of(h.r) == 40,
                "the server of a replenished client was not lifted",
            )
        })
    })
}

/// The client runs out inside its `send` and queues behind a server whose own
/// budget is gone: its place carries `low`, which lifts nobody, and the
/// replenishment moves the place up and lifts the server that holds the channel.
pub fn a_replenished_client_in_the_queue_lifts_the_holder(_: &Boot) -> Result<(), &'static str> {
    with_holder(true, |h, _| {
        h.demote()?;
        with_spent_client(h, 40, |t, b| {
            h.queue(t)?;
            check(
                is_demoted(t) && level_of(t) == 1 && level_of(h.r) == 5,
                "a client with no budget lifted the server as it queued",
            )?;
            fire_replenishment(b)?;
            check(level_of(t) == 40, "the queued client did not get its level")?;
            check(
                level_of(h.r) == 40,
                "a client that rose in the queue did not lift the holder of the channel",
            )
        })
    })
}

/// A chain of three: the client waits for a reply from a server that itself
/// waits in the channel of a second server, whose budget is gone. The
/// replenishment of the client lifts both.
pub fn a_replenished_client_lifts_a_chain_of_three(_: &Boot) -> Result<(), &'static str> {
    with_holder(true, |h, others| {
        h.demote()?;
        let inner = owned_channel(h.client)?;
        let a = *others[0].insert(running_at(h.client, 10)?);
        channel::receive(a, inner, true).map_err(|_| "the middle server did not wait")?;
        with_spent_client(h, 40, |t, b| {
            let sent = channel::send(
                t,
                Via::Channel(inner),
                Desc::from_send(0).expect("a send"),
                &[],
            );
            check(sent.is_ok(), "the middle server did not take the request")?;
            pick(a)?;
            h.queue(a)?;
            check(
                level_of(a) == 10 && level_of(h.r) == 10,
                "the chain did not stand at the level of the middle server",
            )?;
            fire_replenishment(b)?;
            check(
                level_of(a) == 40,
                "the middle server of a replenished client was not lifted",
            )?;
            check(
                level_of(h.r) == 40,
                "the holder at the end of the chain was not lifted",
            )
        })
    })
}

/// The server of a replenished client is a thread of another CPU: the lift goes
/// there as the command BOOST.
pub fn a_replenishment_lifts_a_server_of_another_cpu(_: &Boot) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(super::NEEDS_TWO_CPUS);
    }
    with_holder(false, |h, _| {
        server_waits(h)?;
        with_spent_client(h, 40, |t, b| {
            send_taken(h, t)?;
            // The server waits, as a thread does that sends on, and another
            // CPU may change its level.
            pick(h.r)?;
            // SAFETY: the scheduler's threads are alive; `r` runs.
            sched::locked(|k| unsafe { k.s.block(timer::now()) });
            thread::pretend_cpu(h.r, crate::smp::cpus() - 1);
            let fired = fire_replenishment(b);
            cmd::flush_posted();
            let until = timer::now() + 2 * timer::frequency();
            while level_of(h.r) != 40 && timer::now() < until {
                core::hint::spin_loop();
            }
            thread::pretend_cpu(h.r, 0);
            fired?;
            check(
                level_of(h.r) == 40,
                "the replenishment did not lift the server of another CPU",
            )
        })
    })
}

/// A client that ends while it waits with the event of its budget armed takes
/// the event with it.
pub fn a_client_that_ends_takes_its_replenishment_event(_: &Boot) -> Result<(), &'static str> {
    with_holder(false, |h, _| {
        server_waits(h)?;
        with_spent_client(h, 40, |t, b| {
            send_taken(h, t)?;
            check(
                crate::budget::entry_deadline(b).is_some(),
                "a budget that ran out in a send has no replenishment event",
            )?;
            // SAFETY: the test's reference goes after the closure; the
            // kernel's goes here.
            unsafe { sched::exit(t, CAUSE) };
            check(
                crate::budget::entry_deadline(b).is_none(),
                "the event of a client that ended stayed in the heap",
            )
        })
    })
}

/// A thread that is parked with no budget left has its event armed: the
/// replenishment gives it its level and leaves it parked.
pub fn a_parked_thread_is_replenished_and_stays_parked(_: &Boot) -> Result<(), &'static str> {
    with_holder(false, |h, _| {
        with_spent_client(h, 40, |t, b| {
            // SAFETY: the scheduler's threads are alive; `t` runs.
            sched::locked(|k| unsafe { k.s.park(t, timer::now()) });
            // The budget's event is set by the section that closed the stint.
            check(
                is_demoted(t) && level_of(t) == 1,
                "the budget did not run out as the thread was parked",
            )?;
            fire_replenishment(b)?;
            // SAFETY: the test holds the thread.
            let state = unsafe { t.as_ref() }.sched.state();
            check(
                state == State::Parked && level_of(t) == 40 && !is_demoted(t),
                "the replenishment of a parked thread did not keep it parked at its level",
            )?;
            // SAFETY: as above; the thread is parked.
            sched::locked(|k| unsafe { sched::unpark(k, t) });
            check(
                level_of(t) == 40,
                "a parked thread did not come back at its level",
            )
        })
    })
}

/// Two servers, each holding a request of its own channel and waiting in the
/// queue of the other's: each is the holder that the other's lift reaches.
/// `body` gets the two, `a` first; everything goes afterwards.
fn with_cycle(
    budgets: bool,
    body: impl FnOnce(
        NonNull<Thread>,
        NonNull<Thread>,
        NonNull<Channel>,
        NonNull<Process>,
    ) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    const C: u64 = 6_250;
    let counts = (thread::in_use(), channel::in_use(), crate::budget::in_use());
    let service = process::create_root(QUOTA, 16, CEILING).map_err(|_| "no process")?;
    let client = process::create_root(QUOTA, 16, CEILING);
    let mut servers: [Option<NonNull<Thread>>; 2] = [None; 2];
    let mut dummies: [Option<NonNull<Thread>>; 2] = [None; 2];
    let mut made = [None; 2];
    let result = (|| {
        let client = client.map_err(|_| "no process")?;
        let send = |t, c| {
            channel::send(t, Via::Channel(c), Desc::from_send(0).expect("a send"), &[])
                .map_err(|_| "a send failed")
        };
        let mut channels = [None; 2];
        for i in 0..2 {
            let c = owned_channel(service)?;
            channels[i] = Some(c);
            let s = thread::create(service, USER_VA, USER_VA, 0, 5, Policy::Fifo)
                .map_err(|_| "no thread")?;
            servers[i] = Some(s);
            if budgets {
                let b = crate::budget::create(service, 0, C, 200 * C, 1, 4, None)
                    .map_err(|_| "no budget")?;
                made[i] = Some(b);
                crate::budget::bind(s, b).map_err(|_| "a budget did not bind")?;
            }
            thread::start(s).map_err(|_| "a thread did not start")?;
            pick(s)?;
            channel::receive(s, c, true).map_err(|_| "a server did not wait")?;
            let d = thread::create(client, USER_VA, USER_VA, 0, 4, Policy::Fifo)
                .map_err(|_| "no thread")?;
            dummies[i] = Some(d);
            thread::start(d).map_err(|_| "a thread did not start")?;
            pick(d)?;
            send(d, c)?;
            pick(s)?;
            if budgets {
                spin(2 * C);
                // SAFETY: the scheduler's threads are alive; `s` runs.
                sched::locked(|k| unsafe { k.s.tick(timer::now()) });
                timer::disarm();
                check(is_demoted(s), "the budget of a server did not run out")?;
                pick(s)?;
            }
            // SAFETY: the scheduler's threads are alive; `s` runs. It waits
            // here, so that the next server is the one picked.
            sched::locked(|k| unsafe {
                k.s.block(timer::now());
            });
        }
        let (a, b) = (
            servers[0].ok_or("no server")?,
            servers[1].ok_or("no server")?,
        );
        for (t, c) in [(a, channels[1]), (b, channels[0])] {
            // SAFETY: the scheduler's threads are alive; `t` waits.
            sched::locked(|k| unsafe { k.s.wake(t, timer::now()) });
            pick(t)?;
            send(t, c.ok_or("no channel")?)?;
        }
        body(a, b, channels[0].ok_or("no channel")?, client)
    })();
    for t in dummies.into_iter().chain(servers).flatten() {
        // SAFETY: the test's reference goes, and the kernel's first.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    for b in made.into_iter().flatten() {
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b, CAUSE) };
    }
    for p in [Ok(service), client].into_iter().flatten() {
        // SAFETY: the test's reference goes.
        unsafe { process::release(p, CAUSE) };
    }
    cleanup::drain();
    timer::disarm();
    result?;
    check(
        (thread::in_use(), channel::in_use(), crate::budget::in_use()) == counts,
        "a thread, a channel or a budget of the cycle stayed",
    )
}

/// The steps of lifts since `since`.
fn lift_steps(since: u32) -> u32 {
    channel::LIFT_STEPS.load(core::sync::atomic::Ordering::Relaxed) - since
}

/// A lift over two servers that wait on each other on one CPU ends: the holder
/// with no budget is raised from the queue, and the queue of the raised one
/// holds no server below it.
pub fn a_lift_over_a_cycle_on_one_cpu_ends(_: &Boot) -> Result<(), &'static str> {
    with_cycle(true, |a, b, first, client| {
        let t = running_at(client, 40)?;
        let since = lift_steps(0);
        let sent = channel::send(
            t,
            Via::Channel(first),
            Desc::from_send(0).expect("a send"),
            &[],
        );
        let result = check(sent == Ok(None), "a request did not queue")
            .and_then(|()| {
                check(
                    level_of(a) == 40 && level_of(b) == 40,
                    "the lift did not raise the holders in the cycle",
                )
            })
            .and_then(|()| check(lift_steps(since) == 2, "a lift over a cycle went round"));
        // SAFETY: the test's reference goes, and the kernel's first.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
        result
    })
}

/// The same cycle with the servers on two CPUs: the lift goes there and back
/// as the command BOOST, and stops at the thread it does not raise.
pub fn a_lift_over_a_cycle_between_two_cpus_ends(_: &Boot) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(super::NEEDS_TWO_CPUS);
    }
    with_cycle(false, |a, b, _, _| {
        thread::pretend_cpu(b, crate::smp::cpus() - 1);
        let since = lift_steps(0);
        let raised = sched::set_priority(a, 40, Policy::Fifo, false);
        cmd::flush_posted();
        // The commands of this CPU wait for the test, which serves them for a
        // bounded time: a lift that goes round is still going at its end.
        let until = timer::now() + timer::frequency() / 4;
        while timer::now() < until && lift_steps(since) <= 8 {
            cmd::drain();
            cmd::flush_posted();
            core::hint::spin_loop();
        }
        let steps = lift_steps(since);
        thread::pretend_cpu(b, 0);
        cmd::drain();
        // The ring of the other CPU's command stays pending here, where
        // interrupts are masked: the tests after this one must find none.
        while let Some(ack) = gic::acknowledge() {
            gic::end(ack);
        }
        raised.map_err(|_| "no new base")?;
        check(level_of(b) == 40, "the lift did not reach the other CPU")?;
        check(steps == 2, "a lift over a cycle of two CPUs went round")
    })
}

/// Eight replenishments that fall due together come one portion each: a
/// thread at 63 is picked between them, ahead of the portions left.
pub fn a_thread_at_63_runs_between_the_firings_of_budgets(_: &Boot) -> Result<(), &'static str> {
    const LEVEL: u8 = 10;
    // 100 us of the counter, under the 125 us of the tick below.
    let c_ticks = timer::frequency() / 10_000;
    let counts = (thread::in_use(), crate::budget::in_use());
    let c = Caller::new()?;
    let mut threads = [None; timers::FIRE_PORTION + 1];
    let mut budgets = [None; timers::FIRE_PORTION];
    let result = (|| {
        for i in 0..timers::FIRE_PORTION {
            let t = thread::create(c.process, USER_VA, USER_VA, 0, LEVEL, Policy::Fifo)
                .map_err(|_| "no thread")?;
            threads[i] = Some(t);
            let b = crate::budget::create(c.process, 0, c_ticks, 10 * c_ticks, 1, 4, None)
                .map_err(|_| "no budget")?;
            budgets[i] = Some(b);
            crate::budget::bind(t, b).map_err(|_| "a budget did not bind")?;
        }
        // One time for the activations and the stints, so that no
        // replenishment is due at a tick however long the host stops this CPU.
        let base = timer::now();
        for t in threads.iter().flatten() {
            thread::start_at(*t, base).map_err(|_| "a thread did not start")?;
        }
        for t in threads.iter().flatten() {
            pick_at(*t, base)?;
            let at = base + timer::frequency() / 8_000;
            // SAFETY: the scheduler's threads are alive; `t` runs.
            sched::locked(|k| unsafe { k.s.tick(at) });
            check(is_demoted(*t), "the budget did not run out")?;
        }
        let high = thread::create(c.process, USER_VA, USER_VA, 0, 63, Policy::Fifo)
            .map_err(|_| "no thread")?;
        threads[timers::FIRE_PORTION] = Some(high);
        thread::start(high).map_err(|_| "a thread did not start")?;
        let far = timer::now() + timer::frequency() / 500;
        while timer::now() < far {
            core::hint::spin_loop();
        }
        let back = |threads: &[Option<NonNull<Thread>>]| {
            threads[..timers::FIRE_PORTION]
                .iter()
                .flatten()
                .filter(|t| !is_demoted(**t))
                .count()
        };
        timers::fire_at(LEVEL, far);
        for portion in 1..timers::FIRE_PORTION {
            check(
                back(&threads) == portion,
                "a portion took more than one budget",
            )?;
            let top = cleanup::top();
            check(
                top == Some(LEVEL),
                "the rest of the firing did not stay queued",
            )?;
            // SAFETY: the scheduler's threads are alive.
            let picked = sched::locked(|k| unsafe { k.s.pick(timer::now(), top) });
            check(
                matches!(picked, kcore::sched::Decision::Run(r) if r == high),
                "a thread at 63 waited for the portions of a lower level",
            )?;
            cleanup::portion();
        }
        check(
            back(&threads) == timers::FIRE_PORTION,
            "a budget did not come back",
        )
    })();
    for t in threads.into_iter().flatten() {
        // SAFETY: the test's reference goes, and the kernel's first.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    for b in budgets.into_iter().flatten() {
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b, CAUSE) };
    }
    c.release();
    cleanup::drain();
    result?;
    check(
        (thread::in_use(), crate::budget::in_use()) == counts,
        "a thread or a budget of the firings stayed",
    )
}

/// The two halves of `reply_receive` under -icount: the reply with a request
/// queued behind the server and an interrupt at the poll, then the receive
/// on the next entry. The test prints `reply_receive portions ticks:
/// first=... second=...`; the second is the stretch of `receive_second`.
#[cfg(feature = "icount")]
pub fn reply_receive_is_measured(_: &Boot) -> Result<(), &'static str> {
    with_holder(false, |h, others| {
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        pick(h.r)?;
        give_channel(h);
        syscall::force_poll();
        // SAFETY: the test holds the thread, which does not run.
        let x = unsafe { &mut (*h.r.as_ptr()).regs.x };
        x[0] = h.token;
        x[1] = 0;
        let began = timer::now();
        syscall::dispatch(h.r, Call::ReplyReceive.number());
        let first = timer::now() - began;
        // SAFETY: as above; the call starts over at its `svc`.
        unsafe { (*h.r.as_ptr()).regs.elr += 4 };
        let began = timer::now();
        syscall::dispatch(h.r, Call::ReplyReceive.number());
        let second = timer::now() - began;
        kprintln!("reply_receive portions ticks: first={first} second={second}");
        Ok(())
    })
}

/// The client of the request a demoted server holds ends: the request is
/// still the server's work, and a request at 40 that queues lifts it, so a
/// low client that ends cannot keep the queue waiting for a replenishment.
pub fn a_request_that_queues_lifts_a_holder_whose_client_ended(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder(true, |h, others| {
        h.demote()?;
        // SAFETY: the test's reference to the client goes, the kernel's
        // first; the holder lets go of the thread afterwards.
        unsafe { sched::exit(h.t, CAUSE) };
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        check(
            level_of(h.r) == 40,
            "a request that queued did not lift a server whose client ended",
        )
    })
}

/// reply_receive reads the handle it receives on from x10, which an upcall
/// saves and restores with the other registers, and not from the message
/// buffer: a word at the offset where an earlier layout kept it changes
/// nothing, and a handler that makes a `reply_receive` of its own leaves the
/// register of the interrupted call as it was (the return of an entry
/// restores x0-x30 exactly: `upcall_return_restores_the_native_context_exactly`).
pub fn reply_receive_reads_its_channel_from_x10(_: &Boot) -> Result<(), &'static str> {
    with_holder(false, |h, others| {
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        pick(h.r)?;
        // A good handle where the word of the old layout lay, and a bad one
        // in the register: the register decides, and nothing happens before
        // the check passes.
        thread::write_words(h.r, abi::msgbuf::RESERVED, &[h.handle.0]);
        set_channel_register(h, 0x7777);
        // SAFETY: the test holds the thread, which does not run.
        let x = unsafe { &mut (*h.r.as_ptr()).regs.x };
        x[0] = h.token;
        x[1] = 0;
        syscall::dispatch(h.r, Call::ReplyReceive.number());
        // SAFETY: as above.
        let r = unsafe { h.r.as_ref() };
        check(
            Error::from_code(r.regs.x[0]) == Some(Error::BadHandle),
            "a handle in the buffer stood in for the register",
        )?;
        // The register is good, and the word of the buffer is another
        // thread's handle: the call takes the request that queued.
        thread::write_words(h.r, abi::msgbuf::RESERVED, &[0x7777]);
        give_channel(h);
        // SAFETY: as above.
        let x = unsafe { &mut (*h.r.as_ptr()).regs.x };
        x[0] = h.token;
        x[1] = 0;
        syscall::dispatch(h.r, Call::ReplyReceive.number());
        // SAFETY: as above.
        let r = unsafe { h.r.as_ref() };
        check(
            r.regs.x[0] == 0 && r.regs.x[11] != h.token && r.regs.x[11] != 0,
            "reply_receive did not take the channel of its register",
        )
    })
}

/// thread_bind_budget with x2 (spec 8): x1 = x2 = 0 is INVALID_ARGS; x2 is the
/// proof of what the thread gives up, so MANAGE alone unbinds nothing (x2 of a
/// thread with no budget, or another budget, is BAD_STATE); a good unbind leaves
/// the thread with none and the budget free, with its queue of replenishments
/// as it was; the budget binds to another thread afterwards. Both x1 and x2
/// rebind in one section: the old budget is free, the new one is the thread's,
/// and a new budget that a thread has or of another CPU fails as for a bind,
/// with the old binding left as it was.
pub fn thread_bind_budget_with_x2_unbinds_and_rebinds(_: &Boot) -> Result<(), &'static str> {
    let n = Call::ThreadBindBudget.number();
    with_caller(|c| {
        let r = c.insert(Object::Resource, abi::INIT_RESOURCE_RIGHTS)?;
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        let args = thread_args(own.0, USER_VA as u64, 0x80_1000, 20, FIFO, BUFFER);
        let t = c.created(Call::ThreadCreate.number(), &args)?;
        let mut args = args;
        args[6] = BUFFER + PAGE as u64;
        let other = c.created(Call::ThreadCreate.number(), &args)?;
        let make = Call::BudgetCreate.number();
        let b = c.created(make, &[r.0, 0, 200_000, 1_000_000, 1, 0, 0])?;
        let b2 = c.created(make, &[r.0, 0, 200_000, 1_000_000, 1, 0, 0])?;
        let b3 = c.created(make, &[r.0, 0, 200_000, 1_000_000, 1, 0, 0])?;
        let weak = c.created(
            Call::HandleDuplicate.number(),
            &[t.0, Rights::DUPLICATE.0.into(), 0, 0],
        )?;
        c.fails(n, &[t.0, 0, 0], Error::InvalidArgs)?;
        c.fails(n, &[0x7777, 0, b.0], Error::BadHandle)?;
        c.fails(n, &[t.0, 0, 0x7777], Error::BadHandle)?;
        c.fails(n, &[t.0, 0, t.0], Error::WrongType)?;
        c.fails(n, &[weak.0, 0, b.0], Error::AccessDenied)?;
        // A thread with no budget has nothing to give up, and MANAGE alone
        // does not take one.
        c.fails(n, &[t.0, 0, b.0], Error::BadState)?;
        c.succeeds(n, &[t.0, b.0, 0], &[])?;
        let before = budget_info_of(c, b)?;
        check(before.state == abi::BUDGET_FULL, "the bind did not take")?;
        // The proof is the budget the thread has: another one is no proof.
        c.fails(n, &[t.0, 0, b2.0], Error::BadState)?;
        c.fails(n, &[t.0, b2.0, b2.0], Error::BadState)?;
        c.succeeds(n, &[t.0, 0, b.0], &[])?;
        let after = budget_info_of(c, b)?;
        check(
            after.state == abi::BUDGET_FREE
                && (after.budget, after.period, after.low, after.pending)
                    == (before.budget, before.period, before.low, before.pending),
            "the unbind did not leave a free budget with its queue",
        )?;
        // SAFETY: the caller's process is the test's, and the handle holds the thread.
        let thread = unsafe { c.process.as_ref() }
            .lookup(t, Rights::NONE, Object::thread)
            .map_err(|_| "the handle does not name the thread")?;
        check(!has_budget(thread), "the thread kept its budget")?;
        let budget = |h: Handle| {
            // SAFETY: as above.
            unsafe { c.process.as_ref() }
                .lookup(h, Rights::NONE, Object::budget)
                .map_err(|_| "the handle does not name the budget")
        };
        check(
            crate::budget::bound_thread(budget(b)?).is_none(),
            "the budget kept its thread",
        )?;
        c.fails(n, &[t.0, 0, b.0], Error::BadState)?;
        // The budget binds on, to another thread; the first takes another.
        c.succeeds(n, &[other.0, b.0, 0], &[])?;
        c.succeeds(n, &[t.0, b2.0, 0], &[])?;
        // A rebind: b3 takes the place of b2 in one section.
        c.fails(n, &[t.0, b.0, b2.0], Error::BadState)?;
        check(
            crate::budget::bound_thread(budget(b2)?) == Some(thread),
            "a refused rebind changed the old binding",
        )?;
        c.succeeds(n, &[t.0, b3.0, b2.0], &[])?;
        check(
            crate::budget::bound_thread(budget(b3)?) == Some(thread)
                && crate::budget::bound_thread(budget(b2)?).is_none()
                && budget_info_of(c, b2)?.state == abi::BUDGET_FREE
                && budget_info_of(c, b3)?.state == abi::BUDGET_FULL,
            "the rebind did not move the binding",
        )?;
        check(
            level_of(thread) == 20,
            "a thread rebound to a budget is not at its own level",
        )?;
        for h in [b, b2, b3, weak, t, other, own, r] {
            c.close(h)?;
        }
        cleanup::drain();
        Ok(())
    })
}

/// A thread whose budget leaves it works at min(its base, `free` of its
/// process) at once (spec 8): a thread that fell to `low` comes back to its own
/// level, cut to `free`, and a thread above `free` that had its budget whole
/// goes down to it. The stint that runs is charged before the budget goes,
/// so the budget's `ran` holds it.
pub fn unbinding_gives_a_thread_min_of_its_base_and_free(_: &Boot) -> Result<(), &'static str> {
    // Its budget is gone: the server stands at `low`, 1, once its request is
    // answered. Base 5; `free` 3 of its process, then 63.
    with_holder(true, |h, _| {
        h.demote()?;
        h.reply()?;
        check(
            level_of(h.r) == 1,
            "a server whose budget is gone did not fall to low",
        )?;
        process::set_free(h.service, 3);
        crate::budget::unbind(h.r, h.server_budget.ok_or("no budget")?, None, CAUSE)
            .map_err(|_| "the unbind failed")?;
        check(
            level_of(h.r) == 3,
            "a thread that came off the budget is not at min(base, free)",
        )
    })?;
    with_holder(true, |h, _| {
        h.demote()?;
        h.reply()?;
        process::set_free(h.service, 63);
        crate::budget::unbind(h.r, h.server_budget.ok_or("no budget")?, None, CAUSE)
            .map_err(|_| "the unbind failed")?;
        check(
            level_of(h.r) == 5,
            "a thread that came off the budget is not at its base",
        )
    })?;
    // The budget is whole: the thread runs at its base, and `free` cuts it.
    with_holder_of(true, 20_000_000, |h, _| {
        h.reply()?;
        pick(h.r)?;
        process::set_free(h.service, 2);
        let b = h.server_budget.ok_or("no budget")?;
        let ran = crate::budget::info(b).ran;
        spin(SPIN);
        crate::budget::unbind(h.r, h.server_budget.ok_or("no budget")?, None, CAUSE)
            .map_err(|_| "the unbind failed")?;
        check(
            level_of(h.r) == 2,
            "a thread above free kept its level when its budget went",
        )?;
        check(
            crate::budget::info(b).ran >= ran + SPIN,
            "the stint that ran was not charged before the budget went",
        )
    })
}

/// A server on loan: its budget is gone and it works at its client's level
/// (spec 8). The budget leaves it in the middle of the request: the open
/// stint is the client's debt at once (`pay_loan`), and the time after is
/// nobody's, since the thread has no budget to lend with; the reply that
/// follows charges nothing.
pub fn unbinding_a_server_on_loan_charges_the_open_stint_to_the_client(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder(true, |h, others| {
        h.demote()?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        let c = h.client_budget.ok_or("no budget")?;
        let before = left_of(c);
        h.queue(t2)?;
        check(
            level_of(h.r) == 40,
            "a request at 40 that queued did not lift the server to 40",
        )?;
        pick(h.r)?;
        spin(SPIN);
        crate::budget::unbind(h.r, h.server_budget.ok_or("no budget")?, None, CAUSE)
            .map_err(|_| "the unbind failed")?;
        let paid = left_of(c);
        check(
            before >= paid + SPIN,
            "the open stint of a server on loan was not charged to its client",
        )?;
        spin(SPIN);
        h.reply()?;
        check(
            left_of(c) == paid,
            "a thread with no budget lent time to its client after the unbind",
        )
    })
}

/// A debt leaves a waiting client at its level until the wake (spec 8). The
/// servers a thread lifted follow its level when its budget leaves it
/// (spec 6.6, 8): the client is demoted while it waits for its reply, its
/// server works at the level the client had when the request was taken, and
/// the client's base rises while it is held down; the unbind brings the client
/// to its base, and the server with it.
pub fn unbinding_a_client_lifts_the_server_that_works_for_it(_: &Boot) -> Result<(), &'static str> {
    with_holder(true, |h, _| {
        let c = h.client_budget.ok_or("no budget")?;
        // The client waits for its reply; the debts of its server's work use
        // up its budget, and it keeps its level.
        for _ in 0..2 {
            // SAFETY: the client waits; the scheduler's threads are alive.
            sched::locked(|k| unsafe { k.s.owe(h.t, 10 * CLIENT_C, true) });
        }
        check(
            !is_demoted(h.t) && left_of(c) == 0,
            "a debt moved a waiting client, or left it capacity",
        )?;
        // A bind settles the usage as a wake does: the client falls to `low`.
        crate::budget::unbind(h.t, c, None, CAUSE).map_err(|_| "the unbind failed")?;
        crate::budget::bind(h.t, c).map_err(|_| "the budget did not bind again")?;
        check(is_demoted(h.t), "the debt did not demote the client")?;
        check(
            crate::budget::entry_deadline(c).is_some(),
            "a client demoted by its debt has no event",
        )?;
        sched::set_priority(h.t, 30, Policy::Fifo, false).map_err(|_| "no new base")?;
        check(
            level_of(h.t) == 1 && level_of(h.r) == 5,
            "a demoted client moved with its base",
        )?;
        crate::budget::unbind(h.t, c, None, CAUSE).map_err(|_| "the unbind failed")?;
        check(
            level_of(h.t) == 30,
            "a client came off its budget below its base",
        )?;
        check(
            level_of(h.r) == 30,
            "the server of a client that came off its budget was not lifted",
        )
    })
}

/// A budget that has no thread has no timer that touches one: the event of
/// the budget leaves the heap with the unbind, and a firing of its level
/// replenishes nobody (`budget::fire`), while the thread, with no budget, stays
/// as the unbind left it.
pub fn the_timer_of_an_unbound_budget_leaves_the_former_thread_alone(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder(true, |h, _| {
        h.demote()?;
        h.reply()?;
        let b = h.server_budget.ok_or("no budget")?;
        check(
            crate::budget::entry_deadline(b).is_some(),
            "a budget whose thread is in the background has no event",
        )?;
        process::set_free(h.service, 3);
        crate::budget::unbind(h.r, h.server_budget.ok_or("no budget")?, None, CAUSE)
            .map_err(|_| "the unbind failed")?;
        check(
            crate::budget::entry_deadline(b).is_none(),
            "the event of an unbound budget stayed in the heap",
        )?;
        let far = timer::now() + 4 * timer::frequency() / 1_000;
        while timer::now() < far {
            core::hint::spin_loop();
        }
        timers::fire_at(level_of_entry(b), far);
        check(
            level_of(h.r) == 3 && !has_budget(h.r),
            "the firing of an unbound budget touched its former thread",
        )
    })
}

/// Whether the thread, which the test holds, has a budget.
fn has_budget(t: NonNull<Thread>) -> bool {
    // SAFETY: the test holds the thread, which never runs.
    unsafe { t.as_ref() }.sched.has_budget()
}

/// Whether the budget of the thread, which the test holds, is gone.
fn is_demoted(t: NonNull<Thread>) -> bool {
    // SAFETY: as above.
    unsafe { t.as_ref() }.sched.is_demoted()
}

/// The level whose heap held the event of `b`.
fn level_of_entry(b: NonNull<crate::budget::Budget>) -> u8 {
    crate::budget::level_of(b)
}

/// budget_create with x5 (spec 8): a handle with NOTIFY to a channel makes a
/// place for the notifications of overruns. The same three errors of a
/// handle as for x0 (BAD_HANDLE, WRONG_TYPE, ACCESS_DENIED), then the slot of
/// the channel: the budget takes one, and gives it back with its last
/// reference. x5 = 0 is a budget with no place.
pub fn budget_create_checks_its_place_for_overruns(_: &Boot) -> Result<(), &'static str> {
    let n = Call::BudgetCreate.number();
    with_caller(|c| {
        let r = c.insert(Object::Resource, abi::INIT_RESOURCE_RIGHTS)?;
        let ch = c.created(Call::CreateChannel.number(), &[10, 0])?;
        let channel = {
            // SAFETY: the caller's process is the test's.
            unsafe { c.process.as_ref() }
                .lookup(ch, Rights::NONE, Object::channel)
                .map_err(|_| "the handle does not name a channel")?
        };
        let weak = c.created(
            Call::HandleDuplicate.number(),
            &[ch.0, Rights::RECEIVE.0.into(), 0, 0],
        )?;
        let ok = [r.0, 0, 200_000, 1_000_000, 1, ch.0, 0];
        let with = |v: u64| {
            let mut a = ok;
            a[5] = v;
            a
        };
        c.fails(n, &with(0x7777), Error::BadHandle)?;
        c.fails(n, &with(r.0), Error::WrongType)?;
        c.fails(n, &with(weak.0), Error::AccessDenied)?;
        let sources = channel::info(channel).sources;
        let b = c.created(n, &ok)?;
        check(
            channel::info(channel).sources == sources + 1,
            "a budget with a place did not take a slot of the channel",
        )?;
        let plain = c.created(n, &with(0))?;
        check(
            channel::info(channel).sources == sources + 1,
            "a budget with no place took a slot",
        )?;
        c.close(b)?;
        c.close(plain)?;
        cleanup::drain();
        check(
            channel::info(channel).sources == sources,
            "the slot of a budget did not go back with the budget",
        )?;
        for h in [weak, ch, r] {
            c.close(h)?;
        }
        Ok(())
    })
}

/// The notifications of overruns (spec 6.5, 8): a budget with a place posts
/// one notification for each overrun, of the source `Budget` with the label of
/// the creator's handle, its count 1 and bit 0, in the portion of the firing of
/// its level; the event that asked for it comes at once, and the next event is
/// the replenishment. A thread that stays within its budget posts none, and a
/// second firing with no overrun between posts none; the next period's overrun
/// posts the next.
pub fn an_overrun_posts_one_notification_for_each_period(_: &Boot) -> Result<(), &'static str> {
    const LEVEL: u8 = 10;
    const LABEL: u64 = 0x51;
    // The test keeps a clock of its own, one second ahead of the counter. The budget's chunks, the
    // overrun and the replenishment are all dated on it, so a stall of the host between two steps
    // changes nothing (the sporadic server's due times are relative to the chunk's own time), and
    // no event of the budget stands in the real past, where the timer's interrupt would fire it.
    let base = timer::now() + SYNTH_AHEAD;
    let c = Caller::new()?;
    let counts = (channel::in_use(), crate::budget::in_use());
    let mut made: [Option<NonNull<Thread>>; 2] = [None; 2];
    let mut budget = None;
    let mut channel_made = None;
    // The firings the test made itself, for the account at a failure.
    let mut own_firings = 0u32;
    let result = (|| {
        let ch = channel::create(c.process, LEVEL).map_err(|_| "no channel")?;
        channel_made = Some(ch);
        let rcv = thread::create(c.process, USER_VA, USER_VA, 0, 30, Policy::Fifo)
            .map_err(|_| "no thread")?;
        made[0] = Some(rcv);
        let t = thread::create(c.process, USER_VA, USER_VA, 0, LEVEL, Policy::Fifo)
            .map_err(|_| "no thread")?;
        made[1] = Some(t);
        let b = crate::budget::create(
            c.process,
            0,
            SERVER_C,
            10 * SERVER_C,
            1,
            4,
            Some((ch, LABEL)),
        )
        .map_err(|_| "no budget")?;
        budget = Some(b);
        crate::budget::bind(t, b).map_err(|_| "the budget did not bind")?;
        thread::start_at(rcv, base).map_err(|_| "a thread did not start")?;
        pick_at(rcv, base)?;
        channel::receive(rcv, ch, true).map_err(|_| "the receiver did not wait")?;
        thread::start_at(t, base).map_err(|_| "a thread did not start")?;
        pick_at(t, base)?;
        let words = |t: NonNull<Thread>| {
            // SAFETY: the test holds the thread.
            let x = unsafe { &t.as_ref().regs.x };
            let mut w = [0; 11];
            w.copy_from_slice(&x[1..12]);
            Notification::from_words(w)
        };
        let clear = |t: NonNull<Thread>| {
            // SAFETY: the test holds the thread, which does not run.
            unsafe { (&mut (*t.as_ptr()).regs.x)[1..12].fill(0) };
        };
        let demoted = |t: NonNull<Thread>| {
            // SAFETY: as above.
            unsafe { t.as_ref() }.sched.is_demoted()
        };
        // Fires the level at `now` of the test's clock, and counts the firing of the budget's event
        // when it was due.
        let fire = |now: u64, own: &mut u32| {
            if crate::budget::entry_deadline(b).is_some_and(|d| d <= now) {
                *own += 1;
            }
            // The replenishment of a firing reads the time of the test.
            sched::REPLENISH_AT.store(now, core::sync::atomic::Ordering::Relaxed);
            timers::fire_at(LEVEL, now);
            sched::REPLENISH_AT.store(0, core::sync::atomic::Ordering::Relaxed);
        };
        // Within its budget: no overrun, no notification.
        clear(rcv);
        fire(base, &mut own_firings);
        check(
            words(rcv).count == 0 && !demoted(t),
            "a thread within its budget posted",
        )?;
        let notice = |count| Notification {
            source: Source::Budget,
            label: LABEL,
            bits: 1,
            count,
            // The place's slot stands at the `low` of the budget.
            level: 1,
        };
        // The test's now: the thread was picked at `base`.
        let mut now = base;
        for period in 0..2 {
            // The thread runs past its budget at a time of the test's own.
            let at = now + 4 * SERVER_C;
            // SAFETY: the scheduler's threads are alive.
            sched::locked(|k| unsafe { k.s.tick(at) });
            check(demoted(t), "the budget did not run out")?;
            check(
                crate::budget::entry_deadline(b).is_some_and(|d| d <= at),
                "an overrun did not ask for its event at once",
            )?;
            fire(at, &mut own_firings);
            check(
                words(rcv) == notice(1),
                "an overrun did not post one notification to the place",
            )?;
            check(
                crate::budget::info(b).overruns == period + 1,
                "the budget did not count its overruns",
            )?;
            // The event came back as the replenishment, which is later.
            let Some(deadline) = crate::budget::entry_deadline(b) else {
                return Err("no event stood for the replenishment");
            };
            check(
                deadline > at,
                "the replenishment stood no later than the overrun",
            )?;
            clear(rcv);
            fire(at, &mut own_firings);
            check(
                words(rcv).count == 0,
                "a second firing posted the overrun again",
            )?;
            // The next period: the replenishment comes, the receiver waits
            // again, and the thread runs.
            pick_at(rcv, at)?;
            channel::receive(rcv, ch, true).map_err(|_| "the receiver did not wait")?;
            fire(deadline, &mut own_firings);
            check(
                !demoted(t) && words(rcv).count == 0,
                "the replenishment did not bring the thread back, or it posted",
            )?;
            pick_at(t, deadline)?;
            now = deadline;
        }
        Ok(())
    })();
    if result.is_err()
        && let Some(b) = budget
    {
        // At a failure: whether the event of the budget fired beyond the firings the test made (the
        // timer's interrupt in real time), and how many replenishments it brought.
        let (fired, replenished) = crate::budget::fire_counts(b);
        kprintln!(
            "an overrun test failed: the event of the budget fired {fired} times ({own_firings} by the test, {} outside it), {replenished} replenishments of the thread",
            fired.saturating_sub(own_firings)
        );
    }
    for t in made.into_iter().flatten() {
        // SAFETY: the test's references go, the kernel's first.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    if let Some(b) = budget {
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b, CAUSE) };
    }
    if let Some(ch) = channel_made {
        // SAFETY: the test's reference goes.
        unsafe { channel::release(ch, abi::Rights::NONE, CAUSE) };
    }
    c.release();
    timer::disarm();
    result?;
    check(
        (channel::in_use(), crate::budget::in_use()) == counts,
        "a channel or a budget of the test stayed",
    )
}

/// A thread whose budget ran out with an overrun its place was not told of
/// ends (thread_exit, a kill) before the event that would tell it fires: the
/// end takes the event out of the heap and gives the budget back free (spec
/// 8), as an unbind does, and the overrun stays untold, so that the next thread
/// of the budget asks for the event at once and the place hears of it once.
/// The thread ends running at `low`.
pub fn a_thread_that_ends_with_an_overrun_untold_leaves_it_to_the_next_thread(
    _: &Boot,
) -> Result<(), &'static str> {
    const LEVEL: u8 = 10;
    const LABEL: u64 = 0x52;
    let c = Caller::new()?;
    let counts = (channel::in_use(), crate::budget::in_use());
    let mut made: [Option<NonNull<Thread>>; 3] = [None; 3];
    let mut budget = None;
    let mut channel_made = None;
    let result = (|| {
        let ch = channel::create(c.process, LEVEL).map_err(|_| "no channel")?;
        channel_made = Some(ch);
        let rcv = thread::create(c.process, USER_VA, USER_VA, 0, 30, Policy::Fifo)
            .map_err(|_| "no thread")?;
        made[0] = Some(rcv);
        let t = thread::create(c.process, USER_VA, USER_VA, 0, LEVEL, Policy::Fifo)
            .map_err(|_| "no thread")?;
        made[1] = Some(t);
        let b = crate::budget::create(
            c.process,
            0,
            SERVER_C,
            10 * SERVER_C,
            1,
            4,
            Some((ch, LABEL)),
        )
        .map_err(|_| "no budget")?;
        budget = Some(b);
        crate::budget::bind(t, b).map_err(|_| "the budget did not bind")?;
        thread::start(rcv).map_err(|_| "a thread did not start")?;
        pick(rcv)?;
        channel::receive(rcv, ch, true).map_err(|_| "the receiver did not wait")?;
        let base = timer::now();
        thread::start_at(t, base).map_err(|_| "a thread did not start")?;
        pick_at(t, base)?;
        // SAFETY: the test holds the thread, which does not run at EL0.
        unsafe { (&mut (*rcv.as_ptr()).regs.x)[1..12].fill(0) };
        // The thread runs past its budget at a time of the test's own: it is
        // in the background, the overrun asked for its event at once, and the
        // thread runs on at `low`.
        let at = base + 4 * SERVER_C;
        // SAFETY: the scheduler's threads are alive.
        sched::locked(|k| unsafe { k.s.tick(at) });
        pick(t)?;
        // SAFETY: the test holds the thread.
        let demoted = unsafe { t.as_ref() }.sched.is_demoted();
        check(
            demoted && crate::budget::entry_deadline(b).is_some(),
            "the budget did not run out with its event armed",
        )?;
        // SAFETY: the thread is the running one and alive; the test's own
        // reference stays until the end of the test.
        unsafe { sched::exit(t, CAUSE) };
        check(
            crate::budget::entry_deadline(b).is_none(),
            "the event of the budget of an ended thread stayed in the heap",
        )?;
        let info = crate::budget::info(b);
        check(
            info.state == abi::BUDGET_FREE && info.overruns == 1,
            "the budget of an ended thread is not free with its overrun counted",
        )?;
        // The next thread of the budget starts: the event stands at once, and
        // the place hears of the overrun, once.
        let t2 = thread::create(c.process, USER_VA, USER_VA, 0, LEVEL, Policy::Fifo)
            .map_err(|_| "no thread")?;
        made[2] = Some(t2);
        crate::budget::bind(t2, b).map_err(|_| "the budget did not bind again")?;
        thread::start(t2).map_err(|_| "a thread did not start")?;
        pick(t2)?;
        check(
            crate::budget::entry_deadline(b).is_some(),
            "the overrun that was left untold asked for no event",
        )?;
        timers::fire_at(LEVEL, timer::now());
        // SAFETY: the test holds the thread.
        let heard = Notification::from_words(
            unsafe { rcv.as_ref() }.regs.x[1..12]
                .try_into()
                .expect("x1-x11"),
        );
        check(
            heard
                == Notification {
                    source: Source::Budget,
                    label: LABEL,
                    bits: 1,
                    count: 1,
                    level: 1,
                },
            "the place did not hear of the overrun of the thread that ended",
        )
    })();
    for t in made.into_iter().flatten() {
        // SAFETY: the test's references go, the kernel's first.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    if let Some(b) = budget {
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b, CAUSE) };
    }
    if let Some(ch) = channel_made {
        // SAFETY: the test's reference goes.
        unsafe { channel::release(ch, abi::Rights::NONE, CAUSE) };
    }
    c.release();
    timer::disarm();
    result?;
    check(
        (channel::in_use(), crate::budget::in_use()) == counts,
        "a channel or a budget of the test stayed",
    )
}

/// The replenishment event of a budget stands in the heap of the level of the
/// thread's base priority, and follows the base: a thread whose budget is
/// gone raises its base, and a thread that spins above the old level must not
/// starve its replenishment (a firing runs at its level). The event keeps its
/// time and moves up; a lower base moves it down.
pub fn the_event_of_a_budget_follows_the_base_of_its_thread(_: &Boot) -> Result<(), &'static str> {
    const LEVEL: u8 = 10;
    let c = Caller::new()?;
    let counts = crate::budget::in_use();
    let mut made = None;
    let mut budget = None;
    let result = (|| {
        let t = thread::create(c.process, USER_VA, USER_VA, 0, LEVEL, Policy::Fifo)
            .map_err(|_| "no thread")?;
        made = Some(t);
        let b = crate::budget::create(c.process, 0, SERVER_C, 10 * SERVER_C, 1, 4, None)
            .map_err(|_| "no budget")?;
        budget = Some(b);
        crate::budget::bind(t, b).map_err(|_| "the budget did not bind")?;
        let now = timer::now();
        thread::start_at(t, now).map_err(|_| "a thread did not start")?;
        pick_at(t, now)?;
        let at = now + 4 * SERVER_C;
        // SAFETY: the scheduler's threads are alive.
        sched::locked(|k| unsafe { k.s.tick(at) });
        // SAFETY: the test holds the thread.
        let demoted = unsafe { t.as_ref() }.sched.is_demoted();
        check(demoted, "the budget did not run out")?;
        let Some(deadline) = crate::budget::entry_deadline(b) else {
            return Err("no event stood for the replenishment");
        };
        check(
            level_of_entry(b) == LEVEL,
            "the event does not stand at the base of its thread",
        )?;
        for base in [LEVEL + 20, LEVEL + 5] {
            sched::set_priority(t, base, Policy::Fifo, false)
                .map_err(|_| "the priority did not change")?;
            check(
                level_of_entry(b) == base && crate::budget::entry_deadline(b) == Some(deadline),
                "the event did not follow the base of its thread with its time",
            )?;
        }
        Ok(())
    })();
    if let Some(t) = made {
        // SAFETY: the test's reference goes, the kernel's first.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    if let Some(b) = budget {
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b, CAUSE) };
    }
    c.release();
    timer::disarm();
    result?;
    check(
        crate::budget::in_use() == counts,
        "a budget of the test stayed",
    )
}

/// The stint that runs when a thread ends is the budget's: the ticks it ran
/// since its last stop are in the budget's `ran` once it ended, whatever the
/// way it ended.
pub fn the_stint_of_a_thread_that_ends_is_charged_to_its_budget(
    _: &Boot,
) -> Result<(), &'static str> {
    const STINT: u64 = 2_000;
    let c = Caller::new()?;
    let counts = crate::budget::in_use();
    let mut made = None;
    let mut budget = None;
    let result = (|| {
        let t = thread::create(c.process, USER_VA, USER_VA, 0, 10, Policy::Fifo)
            .map_err(|_| "no thread")?;
        made = Some(t);
        let b = crate::budget::create(c.process, 0, 100 * STINT, 1000 * STINT, 1, 4, None)
            .map_err(|_| "no budget")?;
        budget = Some(b);
        crate::budget::bind(t, b).map_err(|_| "the budget did not bind")?;
        thread::start(t).map_err(|_| "a thread did not start")?;
        pick(t)?;
        let until = timer::now() + STINT;
        while timer::now() < until {
            core::hint::spin_loop();
        }
        // SAFETY: as above.
        unsafe { sched::exit(t, CAUSE) };
        let info = crate::budget::info(b);
        check(
            info.ran >= STINT && info.state == abi::BUDGET_FREE,
            "the stint of a thread that ended was not charged to its budget",
        )
    })();
    if let Some(t) = made {
        // SAFETY: the test's reference goes, the kernel's first.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    if let Some(b) = budget {
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b, CAUSE) };
    }
    c.release();
    timer::disarm();
    result?;
    check(
        crate::budget::in_use() == counts,
        "a budget of the test stayed",
    )
}

/// The server takes a notification from the channel, as a receive of its own
/// does: a slot posted while it works goes to its next `receive`, which
/// returns it. Its budget is gone and its request answered, so it stands
/// at `low`: the state of a service that handles its own work in its main
/// thread. Returns nothing: the notification is in its registers.
fn takes_a_notification(h: &Holder) -> Result<(), &'static str> {
    h.demote()?;
    h.reply()?;
    check(
        level_of(h.r) == 1,
        "a server whose budget is gone did not fall to low",
    )?;
    channel::notify(h.channel, 1, CAUSE).map_err(|_| "no notification")?;
    channel::receive(h.r, h.channel, false).map_err(|_| "the server did not take it")?;
    // SAFETY: the test holds the thread.
    check(
        Notification::from_words(
            unsafe { h.r.as_ref() }.regs.x[1..12]
                .try_into()
                .expect("x1-x11"),
        )
        .source
            == Source::Unlabeled,
        "the server took something else",
    )
}

/// A thread that took a notification from the channel and has neither
/// received nor sent since holds it (spec 6.6, 8): a request that queues in
/// that channel lifts it as it lifts the holder of a request, and the time of
/// the lift is a loan of the sender's budget when the sender has one. The
/// thread may have taken the notification in a receive, or been woken by a post
/// to its wait.
pub fn a_request_that_queues_lifts_a_server_that_took_a_notification(
    _: &Boot,
) -> Result<(), &'static str> {
    const SERVER_OWN: u64 = 20_000_000;
    with_holder(true, |h, others| {
        takes_a_notification(h)?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        let b2 = crate::budget::create(h.client, 0, CLIENT_C, 10 * CLIENT_C, 1, 4, None)
            .map_err(|_| "no budget")?;
        crate::budget::bind(t2, b2).map_err(|_| "the sender's budget did not bind")?;
        h.queue(t2)?;
        // After the queue: the stint `t2` ran before it blocked is its own.
        let before = left_of(b2);
        check(
            level_of(h.r) == 40,
            "a request at 40 did not lift the server that took a notification",
        )?;
        pick(h.r)?;
        spin(SPIN);
        // The next receive ends the lift: what it ran at 40 is the sender's.
        channel::receive(h.r, h.channel, false).map_err(|_| "the receive failed")?;
        let after = left_of(b2);
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b2, CAUSE) };
        check(
            before >= after + SPIN,
            "the lift of a notification's holder was not charged to the sender",
        )
    })?;
    // The post that finds the receiver waiting takes it the same way.
    // The server's budget is long here, SERVER_OWN of each ten: a host that
    // stops this CPU spends none of it that counts, and the replenishments
    // that its debt moves stay seconds ahead of the clock `notify` reads.
    with_holder_of(true, SERVER_OWN, |h, others| {
        h.reply()?;
        channel::receive(h.r, h.channel, true).map_err(|_| "the server did not wait")?;
        // It owes its budget away while it waits (the debt of a request it
        // lent to), and the post wakes it in the background.
        // SAFETY: the server waits; the scheduler's threads are alive.
        sched::locked(|k| unsafe { k.s.owe(h.r, 2 * SERVER_OWN, true) });
        check(!is_demoted(h.r), "a debt moved a waiting server")?;
        channel::notify(h.channel, 1, CAUSE).map_err(|_| "no notification")?;
        check(
            level_of(h.r) == 1,
            "a server woken with its budget gone is not at low",
        )?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        check(
            level_of(h.r) == 40,
            "a request at 40 did not lift a server woken by a notification",
        )
    })
}

/// The lift of a notification's holder ends with its next `receive` and with
/// its next send, which waits as a rule: a request that queues after either
/// lifts nobody.
pub fn a_notification_holder_is_not_lifted_after_its_next_receive_or_send(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder(true, |h, others| {
        takes_a_notification(h)?;
        // Its next receive, which finds nothing: the hold is gone.
        check(
            channel::receive(h.r, h.channel, false) == Err(Error::WouldBlock),
            "a receive found something in an empty channel",
        )?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        check(
            level_of(h.r) == 1,
            "a request lifted a thread whose receive ended its hold",
        )
    })?;
    with_holder(true, |h, others| {
        takes_a_notification(h)?;
        // A send, which ends the hold at its entry whether it waits or not:
        // another channel, nobody receives, and NO_WAIT so that the test's
        // thread, which is not the one the scheduler runs, need not block.
        let other = channel::create(h.service, FIRE_LEVEL).map_err(|_| "no channel")?;
        let sent = channel::send(
            h.r,
            Via::Channel(other),
            Desc::from_send(abi::NO_WAIT).expect("a send"),
            &[],
        );
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        let queued = h.queue(t2);
        // SAFETY: the reference `create` handed out goes.
        unsafe { channel::release(other, Rights::NONE, CAUSE) };
        check(
            sent == Err(Error::WouldBlock),
            "a send with no receiver did not refuse",
        )?;
        queued?;
        check(
            level_of(h.r) == 1,
            "a request lifted a thread that waited in a send",
        )
    })
}

/// A ready thread at 10 stands where the scheduler picks among the ready:
/// the holder `h.r`, whose queue holds a request at 40, must come before it.
fn holder_precedes_a_lower_thread(
    h: &Holder,
    others: &mut [Option<NonNull<Thread>>; 3],
) -> Result<(), &'static str> {
    let low =
        thread::create(h.client, USER_VA, USER_VA, 0, 10, Policy::Fifo).map_err(|_| "no thread")?;
    let low = *others[2].insert(low);
    thread::start(low).map_err(|_| "a thread did not start")?;
    // SAFETY: the scheduler's threads are alive.
    let picked = sched::locked(|k| unsafe { k.s.pick(timer::now(), None) });
    check(
        matches!(picked, kcore::sched::Decision::Run(r) if r == h.r),
        "a request at 40 waits behind a ready thread at 10: its holder is not at its level",
    )
}

/// A demoted server that holds a request is lifted to 40 by a request that
/// queues. A notification above that request (the channel's slots stand at
/// 48) comes first at its next receive, which ends the lift and takes the
/// slot as a boost that a demoted thread does not keep: the request at 40 is
/// still queued, and its holder must work at 40 for the step the
/// notification asks for (`channel::receive`, the holder lifts again).
pub fn a_receive_that_takes_a_notification_above_a_request_keeps_the_lift(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder_at(true, SERVER_C, 48, |h, others| {
        h.demote()?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        check(
            level_of(h.r) == 40,
            "a request at 40 did not lift the server",
        )?;
        channel::notify(h.channel, 1, CAUSE).map_err(|_| "no notification")?;
        h.reply()?;
        channel::receive(h.r, h.channel, false).map_err(|_| "the server did not take it")?;
        // SAFETY: the test holds the thread.
        let regs = unsafe { h.r.as_ref() }.regs.x;
        check(
            Notification::from_words(regs[1..12].try_into().expect("x1-x11")).source
                == Source::Unlabeled,
            "the server took the request before the notification",
        )?;
        holder_precedes_a_lower_thread(h, others)?;
        check(
            level_of(h.r) == 40,
            "the receive that took a notification left the holder below the request at 40",
        )
    })
}

/// The reply of the first half of `reply_receive` ends the boost of the
/// request it answers, and a poll that finds an interrupt starts the call
/// over: the server waits at its `low` for its receive while a request at 40
/// stands in the queue (it queued while the server worked, and lifted it).
/// The server must work at 40 between the halves.
pub fn a_reply_between_the_halves_keeps_the_lift_a_queued_request_gave(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder(true, |h, others| {
        h.demote()?;
        give_channel(h);
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        check(
            level_of(h.r) == 40,
            "a request at 40 did not lift the server",
        )?;
        syscall::force_poll();
        // SAFETY: the test holds the thread, which does not run.
        let x = unsafe { &mut (*h.r.as_ptr()).regs.x };
        x[0] = h.token;
        x[1] = 0;
        syscall::dispatch(h.r, Call::ReplyReceive.number());
        check(
            thread::long(h.r) == Some(thread::Long::Receive(h.handle.0)),
            "the poll with an interrupt pending did not start the call over",
        )?;
        holder_precedes_a_lower_thread(h, others)?;
        check(
            level_of(h.r) == 40,
            "the reply left the holder below the request at 40 between the halves",
        )
    })
}

/// A `reply_receive` whose reply fails (BAD_STATE: the client waits for no
/// reply from the process) goes back to EL0 with no receive: the holder it
/// ended the boost of is not lifted for a step it does not take.
pub fn a_failed_reply_leaves_the_holder_at_its_level(_: &Boot) -> Result<(), &'static str> {
    with_holder(true, |h, others| {
        h.demote()?;
        give_channel(h);
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        check(
            level_of(h.r) == 40,
            "a request at 40 did not lift the server",
        )?;
        // SAFETY: the test holds the client, which waits and does not run.
        let waits = unsafe { (*h.t.as_ptr()).waits.take() };
        // SAFETY: the test holds the thread, which does not run.
        let x = unsafe { &mut (*h.r.as_ptr()).regs.x };
        x[0] = h.token;
        x[1] = 0;
        syscall::dispatch(h.r, Call::ReplyReceive.number());
        // SAFETY: as above.
        let code = unsafe { h.r.as_ref() }.regs.x[0];
        // SAFETY: as above; the wait goes back as it was.
        unsafe { (*h.t.as_ptr()).waits = waits };
        check(
            Error::from_code(code) == Some(Error::BadState),
            "a reply to a client that waits for no reply did not fail",
        )?;
        check(
            level_of(h.r) == 1,
            "a failed reply left the holder lifted for a receive it does not make",
        )
    })
}

/// The send of a holder of a notification ends the hold (its token) and
/// leaves the lift a queued request gave it: the thread waits in its send at
/// 40. A send is no drop of the holder's level.
pub fn a_send_that_ends_a_notification_hold_keeps_the_lift_a_queued_request_gave(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder(true, |h, others| {
        takes_a_notification(h)?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        check(
            level_of(h.r) == 40,
            "a request at 40 did not lift the notification holder",
        )?;
        let other = channel::create(h.service, FIRE_LEVEL).map_err(|_| "no channel")?;
        let sent = channel::send(
            h.r,
            Via::Channel(other),
            Desc::from_send(abi::NO_WAIT).expect("a send"),
            &[],
        );
        // SAFETY: the reference `create` handed out goes.
        unsafe { channel::release(other, Rights::NONE, CAUSE) };
        check(
            sent == Err(Error::WouldBlock),
            "a send with no receiver did not refuse",
        )?;
        check(
            level_of(h.r) == 40,
            "a send that ended the hold of a notification lowered the holder below the request at 40",
        )
    })
}

/// The same lift for a holder of another CPU, as the command BOOST (the CPU
/// of the thread serves it): the thread waits, as a thread does that has
/// gone to sleep, so that the other CPU may change its level.
pub fn a_request_that_queues_lifts_a_notification_holder_of_another_cpu(
    _: &Boot,
) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(super::NEEDS_TWO_CPUS);
    }
    with_holder(true, |h, others| {
        h.demote()?;
        pick(h.r)?;
        // SAFETY: the scheduler's threads are alive; `r` runs.
        sched::locked(|k| unsafe { k.s.block(timer::now()) });
        // The server took a notification of the channel (the call `receive`
        // of its own does this on its CPU: `takes_a_notification`).
        // SAFETY: the test holds the thread and the channel; the section is
        // the test's.
        sched::locked(|_| unsafe { channel::hold_notice(h.r, h.channel) });
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        thread::pretend_cpu(h.r, crate::smp::cpus() - 1);
        h.queue(t2)?;
        cmd::flush_posted();
        let until = timer::now() + 2 * timer::frequency();
        while level_of(h.r) != 40 && timer::now() < until {
            core::hint::spin_loop();
        }
        thread::pretend_cpu(h.r, 0);
        check(
            level_of(h.r) == 40,
            "a request at 40 did not lift the notification holder of another CPU",
        )
    })
}

/// A lift of a holder of a notification is charged to the sender that raised
/// it, and to no other: a sender that waits in a send into another channel (a
/// reused thread number would name one) is nobody the holder worked for, and
/// its budget stays whole, while the sender that queued in this channel pays.
pub fn a_lift_is_not_charged_to_a_sender_that_waits_on_another_channel(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder(true, |h, others| {
        takes_a_notification(h)?;
        let other = channel::create(h.service, FIRE_LEVEL).map_err(|_| "no channel")?;
        let t3 = *others[0].insert(running_at(h.client, 30)?);
        let b3 = crate::budget::create(h.client, 0, CLIENT_C, 10 * CLIENT_C, 1, 4, None)
            .map_err(|_| "no budget")?;
        crate::budget::bind(t3, b3).map_err(|_| "the budget did not bind")?;
        let sent = channel::send(
            t3,
            Via::Channel(other),
            Desc::from_send(0).expect("a send"),
            &[],
        );
        // SAFETY: the reference `create` handed out goes; the wait of `t3` holds
        // the channel.
        unsafe { channel::release(other, Rights::NONE, CAUSE) };
        check(sent == Ok(None), "a send into another channel did not wait")?;
        let t2 = *others[1].insert(running_at(h.client, 40)?);
        let b2 = crate::budget::create(h.client, 0, CLIENT_C, 10 * CLIENT_C, 1, 4, None)
            .map_err(|_| "no budget")?;
        crate::budget::bind(t2, b2).map_err(|_| "the budget did not bind")?;
        // The holder names `t3` as its payer, as a stale number would.
        // SAFETY: the test holds both threads; OBJ is the test's section.
        sched::locked(|_| unsafe { thread::set_payer(h.r, t3) });
        let before3 = left_of(b3);
        // SAFETY: the holder and the senders are alive; `k` is locked.
        sched::locked(|k| unsafe { channel::pay_loan(k, h.r, 3 * SPIN) });
        let kept = left_of(b3) == before3;
        // The sender that queues in this channel takes the payer over (it is
        // above `t3`) and pays.
        let queued = h.queue(t2);
        let before2 = left_of(b2);
        // SAFETY: as above.
        sched::locked(|k| unsafe { channel::pay_loan(k, h.r, 3 * SPIN) });
        let paid = before2 >= left_of(b2) + 3 * SPIN;
        for b in [b3, b2] {
            // SAFETY: the test's reference goes.
            unsafe { crate::budget::release(b, CAUSE) };
        }
        check(kept, "a sender of another channel was charged for a lift")?;
        queued?;
        check(paid, "the sender that queued was not charged for the lift")
    })
}

/// A sender at 40 queues behind a holder that has its budget (spec 6.6): the
/// holder keeps its level, and takes the sender's once the budget is gone,
/// as it would had the budget ended before the request queued. The loan is
/// the client's of the request the holder works on, and the reply ends what
/// the sender left.
pub fn a_holder_that_runs_out_behind_a_queued_sender_takes_its_level(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder_of(true, WHOLE_C, |h, others| {
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        check(
            level_of(h.r) == 5 && !is_demoted(h.r),
            "a holder with its budget was lifted as a sender queued",
        )?;
        pick(h.r)?;
        h.run_out_of(WHOLE_C)?;
        check(
            level_of(h.r) == 40,
            "a holder that ran out behind a queued sender did not take its level",
        )?;
        let c = h.client_budget.ok_or("no budget")?;
        let before = left_of(c);
        spin(SPIN);
        h.reply()?;
        check(
            before >= left_of(c) + SPIN,
            "the time at the sender's level was not charged to the client of the request",
        )?;
        check(
            level_of(h.r) == 1,
            "the reply did not end the level the sender had left",
        )
    })
}

/// The same for a holder that takes a notification while the sender at 40
/// already queues: the holder has its budget at the receive, runs out in the
/// step the notification asks for, and goes on at 40; the sender pays.
pub fn a_notification_holder_that_runs_out_takes_the_level_of_a_queued_sender(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder_at(true, WHOLE_C, 48, |h, others| {
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        let b2 = crate::budget::create(h.client, 0, CLIENT_C, 10 * CLIENT_C, 1, 4, None)
            .map_err(|_| "no budget")?;
        crate::budget::bind(t2, b2).map_err(|_| "the sender's budget did not bind")?;
        h.queue(t2)?;
        channel::notify(h.channel, 1, CAUSE).map_err(|_| "no notification")?;
        h.reply()?;
        channel::receive(h.r, h.channel, false).map_err(|_| "the server did not take it")?;
        check(
            level_of(h.r) == 48,
            "a holder with its budget does not work at the notification's level",
        )?;
        pick(h.r)?;
        h.run_out_of(WHOLE_C)?;
        check(
            level_of(h.r) == 40,
            "a holder of a notification that ran out did not take the queued sender's level",
        )?;
        let before = left_of(b2);
        spin(SPIN);
        // The next receive ends it, with the sender still waiting.
        channel::receive(h.r, h.channel, false).map_err(|_| "the receive failed")?;
        let after = left_of(b2);
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b2, CAUSE) };
        check(
            before >= after + SPIN,
            "the time at the sender's level was not charged to the sender",
        )
    })
}

/// Posts into a second slot of the holder's channel, a session of its service
/// at `level`: it stays queued after the channel's own slot is taken.
fn second_notification(h: &Holder, level: u8) -> Result<(), &'static str> {
    let s = session::create(h.service, h.channel, 7, level).map_err(|_| "no session for a slot")?;
    let posted = session::notify(s, 1, CAUSE);
    // SAFETY: the reference `create` handed out goes; the queued slot holds
    // the session.
    unsafe { session::unref(s, CAUSE) };
    posted.map_err(|_| "no notification")
}

/// The holder takes the notification of the channel's own slot, at 48, with
/// one at 44 left at the head of the queue.
fn takes_a_notification_over_another(h: &Holder) -> Result<(), &'static str> {
    channel::notify(h.channel, 1, CAUSE).map_err(|_| "no notification")?;
    second_notification(h, 44)?;
    channel::receive(h.r, h.channel, false).map_err(|_| "the server did not take it")
}

/// The request that `h.r` holds, its token in x11, is answered.
fn answers_the_taken(h: &Holder) -> Result<(), &'static str> {
    // SAFETY: the test holds the thread, which does not run.
    let x = unsafe { &mut (*h.r.as_ptr()).regs.x };
    x[0] = x[11];
    x[1] = 0;
    syscall::dispatch(h.r, Call::Reply.number());
    // SAFETY: as above.
    check(
        unsafe { h.r.as_ref() }.regs.x[0] == 0,
        "the reply to a taken request failed",
    )
}

/// A request queued at 40 stands under a notification when the holder takes
/// the one above it: the holder runs out in that step and goes on at 40, and
/// the sender of the request pays (stafeto#1433).
pub fn a_request_under_a_notification_leaves_its_level_to_the_holder(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder_at(true, WHOLE_C, 48, |h, others| {
        let (t2, b2) = paying_sender(h, 40)?;
        others[0] = Some(t2);
        let result = (|| {
            h.queue(t2)?;
            h.reply()?;
            takes_a_notification_over_another(h)?;
            pick(h.r)?;
            h.run_out_of(WHOLE_C)?;
            check(
                level_of(h.r) == 40,
                "a request under a notification did not leave its level to the holder",
            )?;
            check(
                charges(h, b2),
                "the sender under a notification did not pay for its level",
            )
        })();
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b2, CAUSE) };
        result
    })
}

/// The same with the queued sender on another CPU: the holder reads it in the
/// section of `OBJ` as it waits, takes its level and charges it.
pub fn a_sender_of_another_cpu_under_a_notification_leaves_its_level(
    _: &Boot,
) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(super::NEEDS_TWO_CPUS);
    }
    with_holder_at(true, WHOLE_C, 48, |h, others| {
        let (t2, b2) = paying_sender(h, 40)?;
        others[0] = Some(t2);
        let result = (|| {
            h.queue(t2)?;
            thread::pretend_cpu(t2, crate::smp::cpus() - 1);
            h.reply()?;
            takes_a_notification_over_another(h)?;
            pick(h.r)?;
            h.run_out_of(WHOLE_C)?;
            let kept = level_of(h.r) == 40;
            let paid = charges(h, b2);
            thread::pretend_cpu(t2, 0);
            check(
                kept,
                "a sender of another CPU under a notification left no level",
            )?;
            check(paid, "a sender of another CPU did not pay")
        })();
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b2, CAUSE) };
        result
    })
}

/// The same between the halves of `reply_receive`, with a notification at the
/// head at the reply.
pub fn a_reply_under_a_notification_keeps_the_lift_of_a_queued_request(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder_at(true, SERVER_C, 48, |h, others| {
        h.demote()?;
        give_channel(h);
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        channel::notify(h.channel, 1, CAUSE).map_err(|_| "no notification")?;
        syscall::force_poll();
        // SAFETY: the test holds the thread, which does not run.
        let x = unsafe { &mut (*h.r.as_ptr()).regs.x };
        x[0] = h.token;
        x[1] = 0;
        syscall::dispatch(h.r, Call::ReplyReceive.number());
        check(
            thread::long(h.r) == Some(thread::Long::Receive(h.handle.0)),
            "the poll with an interrupt pending did not start the call over",
        )?;
        holder_precedes_a_lower_thread(h, others)?;
        check(
            level_of(h.r) == 40,
            "the reply left the holder below the request under a notification",
        )
    })
}

/// Of two queued requests the higher is the one a holder of a notification
/// works for. Once its sender ends, its number names nobody and the level
/// goes at the replenishment.
pub fn a_holder_under_a_notification_works_for_the_higher_request(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder_at(true, WHOLE_C, 48, |h, others| {
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        let t3 = *others[1].insert(running_at(h.client, 30)?);
        h.queue(t3)?;
        h.reply()?;
        takes_a_notification_over_another(h)?;
        pick(h.r)?;
        h.run_out_of(WHOLE_C)?;
        check(
            level_of(h.r) == 40,
            "the holder did not take the level of the higher request",
        )?;
        others[0] = None;
        end_sender(t2);
        fire_replenishment(server_budget(h)?)?;
        check(
            kept_level(h) == 0,
            "a level of a sender that ended stayed after the replenishment",
        )
    })
}

/// A number recorded in the channel whose thread waits in a send into another
/// channel gives no level.
pub fn a_recorded_sender_that_waits_elsewhere_gives_no_level(_: &Boot) -> Result<(), &'static str> {
    with_holder_at(true, WHOLE_C, 48, |h, others| {
        h.reply()?;
        let other = channel::create(h.service, FIRE_LEVEL).map_err(|_| "no channel")?;
        let t3 = *others[0].insert(running_at(h.client, 40)?);
        let sent = channel::send(
            t3,
            Via::Channel(other),
            Desc::from_send(0).expect("a send"),
            &[],
        );
        // SAFETY: the reference `create` handed out goes; the wait of `t3`
        // holds the channel.
        unsafe { channel::release(other, Rights::NONE, CAUSE) };
        check(sent == Ok(None), "a send into another channel did not wait")?;
        // SAFETY: the test holds the thread; the section is the test's.
        sched::locked(|_| unsafe { channel::pretend_asker(h.channel, t3) });
        takes_a_notification_over_another(h)?;
        pick(h.r)?;
        h.run_out_of(WHOLE_C)?;
        check(
            level_of(h.r) == 1,
            "a sender of another channel gave the holder its level",
        )
    })
}

/// A request that a take brought to the head is recorded: the request below
/// the one served gives its level under a notification.
pub fn a_request_left_behind_a_served_one_gives_its_level(_: &Boot) -> Result<(), &'static str> {
    with_holder_at(true, WHOLE_C, 48, |h, others| {
        let t1 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t1)?;
        let t2 = *others[1].insert(running_at(h.client, 30)?);
        h.queue(t2)?;
        h.reply()?;
        channel::receive(h.r, h.channel, false).map_err(|_| "no request was taken")?;
        answers_the_taken(h)?;
        takes_a_notification_over_another(h)?;
        pick(h.r)?;
        h.run_out_of(WHOLE_C)?;
        check(
            level_of(h.r) == 30,
            "the request behind a served one did not give its level",
        )
    })
}

/// With the queued request served, notifications alone leave the holder at
/// its low.
pub fn a_served_request_leaves_no_level_under_a_notification(_: &Boot) -> Result<(), &'static str> {
    with_holder_at(true, WHOLE_C, 48, |h, others| {
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        h.reply()?;
        channel::receive(h.r, h.channel, false).map_err(|_| "no request was taken")?;
        answers_the_taken(h)?;
        takes_a_notification_over_another(h)?;
        pick(h.r)?;
        h.run_out_of(WHOLE_C)?;
        check(
            level_of(h.r) == 1,
            "notifications alone left the holder above its low",
        )
    })
}

/// Notifications keep coming over three periods of the holder's budget while a
/// request stays queued: the level stays and its sender pays each time.
pub fn a_stream_of_notifications_keeps_the_level_a_queued_request_pays_for(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder_at(true, WHOLE_C, 48, |h, others| {
        let (t2, b2) = paying_sender(h, 40)?;
        others[0] = Some(t2);
        let result = (|| {
            h.queue(t2)?;
            h.reply()?;
            takes_a_notification_over_another(h)?;
            for _ in 0..3 {
                pick(h.r)?;
                h.run_out_of(WHOLE_C)?;
                check(level_of(h.r) == 40, "the holder lost the level in a stream")?;
                check(charges(h, b2), "the queued sender did not pay in a stream")?;
                fire_replenishment(server_budget(h)?)?;
                check(kept_level(h) == 40, "a replenishment dropped a paid level")?;
                channel::notify(h.channel, 1, CAUSE).map_err(|_| "no notification")?;
                channel::receive(h.r, h.channel, false).map_err(|_| "no notification taken")?;
            }
            Ok(())
        })();
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b2, CAUSE) };
        result
    })
}

/// The payer leaves with a notification at the head and a second sender
/// queued: the recorded one takes the payment over.
pub fn a_payer_that_leaves_under_a_notification_passes_to_the_recorded_sender(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder_at(true, WHOLE_C, 48, |h, others| {
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        // Made while nothing above 40 is ready, so that it runs.
        let (t3, b3) = paying_sender(h, 40)?;
        others[1] = Some(t3);
        let result = (|| {
            h.reply()?;
            takes_a_notification_over_another(h)?;
            h.queue(t3)?;
            others[0] = None;
            end_sender(t2);
            check(
                charges(h, b3),
                "the recorded sender did not take the payment",
            )
        })();
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b3, CAUSE) };
        result
    })
}

/// The level a queued sender left stays when the sender goes, and the next
/// `receive` of the holder ends it, also one that finds nothing.
pub fn a_receive_ends_the_level_of_a_sender_that_is_gone(_: &Boot) -> Result<(), &'static str> {
    // The notification's level is under the sender's, which therefore runs
    // and sends while the holder works at it.
    with_holder_at(true, WHOLE_C, 20, |h, others| {
        h.reply()?;
        channel::notify(h.channel, 1, CAUSE).map_err(|_| "no notification")?;
        channel::receive(h.r, h.channel, false).map_err(|_| "the server did not take it")?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        // SAFETY: the test holds the thread, and its reference goes here.
        unsafe {
            sched::exit(t2, CAUSE);
            thread::release(t2, CAUSE);
        }
        others[0] = None;
        cleanup::drain();
        pick(h.r)?;
        h.run_out_of(WHOLE_C)?;
        check(
            level_of(h.r) == 40,
            "a holder that ran out did not take the level of the sender that is gone",
        )?;
        check(
            channel::receive(h.r, h.channel, false) == Err(Error::WouldBlock),
            "the receive found something in the channel",
        )?;
        check(
            level_of(h.r) == 1,
            "a receive did not end the level of the sender that is gone",
        )
    })
}

/// The level of a sender or a client that `h.r` keeps (`Node::client`).
fn kept_level(h: &Holder) -> u8 {
    // SAFETY: the test holds the thread.
    unsafe { h.r.as_ref() }.sched.client()
}

/// The server's budget, which its replenishment event belongs to.
fn server_budget(h: &Holder) -> Result<NonNull<crate::budget::Budget>, &'static str> {
    h.server_budget.ok_or("no budget")
}

/// Ends the thread `t` of a test and drops the test's reference.
fn end_sender(t: NonNull<Thread>) {
    // SAFETY: the test holds the thread, and its reference goes here.
    unsafe {
        sched::exit(t, CAUSE);
        thread::release(t, CAUSE);
    }
    cleanup::drain();
}

/// A thread of the client at `level` with a long budget of its own.
fn paying_sender(
    h: &Holder,
    level: u8,
) -> Result<(NonNull<Thread>, NonNull<crate::budget::Budget>), &'static str> {
    let t = running_at(h.client, level)?;
    let b = crate::budget::create(h.client, 0, CLIENT_C, 10 * CLIENT_C, 1, 4, None)
        .map_err(|_| "no budget")?;
    crate::budget::bind(t, b).map_err(|_| "the sender's budget did not bind")?;
    Ok((t, b))
}

/// Whether what `h.r` ran for the level it keeps is charged to `b`.
fn charges(h: &Holder, b: NonNull<crate::budget::Budget>) -> bool {
    let before = left_of(b);
    // SAFETY: the holder and the senders are alive; `k` is locked.
    sched::locked(|k| unsafe { channel::pay_loan(k, h.r, SPIN) });
    before >= left_of(b) + SPIN
}

/// The holder replies to its request and takes a notification, whose level 20
/// is below the senders of these tests.
fn holds_a_notification(h: &Holder) -> Result<(), &'static str> {
    h.reply()?;
    channel::notify(h.channel, 1, CAUSE).map_err(|_| "no notification")?;
    channel::receive(h.r, h.channel, false).map_err(|_| "the server did not take it")
}

/// The sender that left its level with a holder of a notification exits, and
/// nobody else queues: the level goes at the holder's next replenishment.
pub fn a_replenishment_drops_the_level_of_a_sender_that_is_gone(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder_at(true, WHOLE_C, 20, |h, others| {
        holds_a_notification(h)?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        others[0] = None;
        end_sender(t2);
        pick(h.r)?;
        h.run_out_of(WHOLE_C)?;
        check(
            kept_level(h) == 40,
            "the level of the sender did not stay until the replenishment",
        )?;
        fire_replenishment(server_budget(h)?)?;
        check(
            kept_level(h) == 0,
            "a replenishment left a level that nobody pays for",
        )
    })
}

/// What the holder ran for the level that a replenishment drops is not the
/// debt of a sender that comes later.
pub fn a_dropped_level_takes_the_time_lent_for_it(_: &Boot) -> Result<(), &'static str> {
    with_holder_at(true, WHOLE_C, 20, |h, others| {
        holds_a_notification(h)?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        others[0] = None;
        end_sender(t2);
        pick(h.r)?;
        h.run_out_of(WHOLE_C)?;
        // It goes on in the background at the sender's level, which is lent.
        pick(h.r)?;
        fire_replenishment(server_budget(h)?)?;
        // SAFETY: the holder runs; `k` is locked.
        let lent = sched::locked(|k| unsafe { k.s.take_loan(h.r, timer::now()) });
        check(lent == 0, "the time lent for a dropped level is still owed")
    })
}

/// The payer exits and a second sender queues: the level becomes the
/// second's, and the second pays.
pub fn the_next_queued_sender_takes_the_payment_over(_: &Boot) -> Result<(), &'static str> {
    with_holder_at(true, WHOLE_C, 20, |h, others| {
        holds_a_notification(h)?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        let (t3, b3) = paying_sender(h, 30)?;
        others[1] = Some(t3);
        let result = (|| {
            h.queue(t3)?;
            others[0] = None;
            end_sender(t2);
            pick(h.r)?;
            h.run_out_of(WHOLE_C)?;
            fire_replenishment(server_budget(h)?)?;
            check(
                kept_level(h) == 30,
                "the level did not become that of the sender at the head",
            )?;
            check(charges(h, b3), "the sender at the head did not pay")
        })();
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b3, CAUSE) };
        result
    })
}

/// The client of the request ends while a sender that queued after the accept
/// waits: the holder keeps the level, and that sender pays.
pub fn a_queued_sender_pays_for_a_request_whose_client_ended(_: &Boot) -> Result<(), &'static str> {
    with_holder_of(true, WHOLE_C, |h, others| {
        let (t2, b2) = paying_sender(h, 40)?;
        others[0] = Some(t2);
        let result = (|| {
            h.queue(t2)?;
            // SAFETY: the test holds the thread.
            unsafe { sched::exit(h.t, CAUSE) };
            cleanup::drain();
            pick(h.r)?;
            h.run_out_of(WHOLE_C)?;
            fire_replenishment(server_budget(h)?)?;
            check(
                kept_level(h) == 40,
                "a replenishment dropped the level of a sender that waits",
            )?;
            check(
                charges(h, b2),
                "the queued sender did not pay for a request whose client ended",
            )
        })();
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b2, CAUSE) };
        result
    })
}

/// The client of the request ends and nobody queues: the level goes at the
/// replenishment.
pub fn a_replenishment_drops_the_level_of_a_client_that_ended(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder_of(true, WHOLE_C, |h, _| {
        // SAFETY: the test holds the thread.
        unsafe { sched::exit(h.t, CAUSE) };
        cleanup::drain();
        pick(h.r)?;
        h.run_out_of(WHOLE_C)?;
        check(kept_level(h) == 5, "the holder kept no level of its client")?;
        fire_replenishment(server_budget(h)?)?;
        check(
            kept_level(h) == 0,
            "a replenishment left the level of a client that ended",
        )
    })
}

/// A holder of a request waits in a send of its own while a sender queues:
/// the thread that serves it is still found, so a rise of its priority goes
/// on to it.
pub fn a_queued_sender_leaves_the_server_of_the_holder_named(_: &Boot) -> Result<(), &'static str> {
    with_holder_of(true, WHOLE_C, |h, others| {
        let other = owned_channel(h.service)?;
        let s = *others[1].insert(running_at(h.service, 10)?);
        channel::receive(s, other, true).map_err(|_| "the inner server did not wait")?;
        pick(h.r)?;
        let sent = channel::send(
            h.r,
            Via::Channel(other),
            Desc::from_send(0).expect("a send"),
            &[],
        );
        check(sent.is_ok(), "the inner server did not take the request")?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        check(
            thread::served_by(h.r) == Some(thread::index(s)),
            "a queued sender took the place of the thread that serves the holder",
        )
    })
}

/// A sender queues behind a holder of another CPU and is named to pay there:
/// after a replenishment it pays, and once it is gone the level goes.
pub fn a_sender_pays_for_a_holder_of_another_cpu(_: &Boot) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(super::NEEDS_TWO_CPUS);
    }
    with_holder_at(true, WHOLE_C, 20, |h, others| {
        holds_a_notification(h)?;
        // It waits, so that the other CPU may raise it.
        pick(h.r)?;
        // SAFETY: the scheduler's threads are alive; `r` runs.
        sched::locked(|k| unsafe { k.s.block(timer::now()) });
        let (t2, b2) = paying_sender(h, 40)?;
        others[0] = Some(t2);
        let result = (|| {
            thread::pretend_cpu(h.r, 1);
            h.queue(t2)?;
            cmd::flush_posted();
            let until = timer::now() + 2 * timer::frequency();
            while kept_level(h) != 40 && timer::now() < until {
                core::hint::spin_loop();
            }
            thread::pretend_cpu(h.r, 0);
            // SAFETY: the thread waits, in no queue.
            sched::locked(|k| unsafe { k.s.wake(h.r, timer::now()) });
            check(
                kept_level(h) == 40,
                "the holder of another CPU took no level of the sender",
            )?;
            pick(h.r)?;
            h.run_out_of(WHOLE_C)?;
            fire_replenishment(server_budget(h)?)?;
            check(
                kept_level(h) == 40 && charges(h, b2),
                "the sender of another CPU is not named to pay",
            )?;
            others[0] = None;
            end_sender(t2);
            pick(h.r)?;
            h.run_out_of(WHOLE_C)?;
            fire_replenishment(server_budget(h)?)?;
            check(
                kept_level(h) == 0,
                "the level of the sender of another CPU stayed after it went",
            )
        })();
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b2, CAUSE) };
        result
    })
}

/// A holder under a ceiling of 30 keeps senders at 50 and at 40 at that
/// level: the one at 50 stays named to pay.
pub fn a_lower_sender_does_not_take_the_payment_under_a_ceiling(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder_under(30, true, WHOLE_C, 20, |h, others| {
        let t2 = *others[0].insert(running_at(h.client, 50)?);
        h.queue(t2)?;
        check(kept_level(h) == 30, "the level was not cut to the ceiling")?;
        let t3 = *others[1].insert(running_at(h.client, 40)?);
        h.queue(t3)?;
        check(
            thread::payer(h.r) == Some(thread::index(t2)),
            "a lower sender took the payment from a higher one",
        )
    })
}

/// The reply of the first half of `reply_receive` ends the boost while a
/// sender at 40 queues and the holder still has its budget: the holder takes
/// that level when its budget ends between the halves. The holder runs from
/// `pick` to the check, so a host that holds the emulator for its 10 ms uses
/// the budget up, and the lift is then due: such a run starts over.
pub fn a_holder_that_runs_out_between_the_halves_takes_the_level_of_a_queued_sender(
    _: &Boot,
) -> Result<(), &'static str> {
    const RUNS: usize = 5;
    for _ in 0..RUNS {
        let mut stalled = false;
        with_holder_of(true, WHOLE_C, |h, others| {
            give_channel(h);
            let t2 = *others[0].insert(running_at(h.client, 40)?);
            h.queue(t2)?;
            pick(h.r)?;
            syscall::force_poll();
            // SAFETY: the test holds the thread, which is the running one.
            let x = unsafe { &mut (*h.r.as_ptr()).regs.x };
            x[0] = h.token;
            x[1] = 0;
            syscall::dispatch(h.r, Call::ReplyReceive.number());
            check(
                thread::long(h.r) == Some(thread::Long::Receive(h.handle.0)),
                "the poll with an interrupt pending did not start the call over",
            )?;
            if level_of(h.r) != 5 {
                let b = h.server_budget.ok_or("no budget")?;
                stalled = left_of(b) == 0;
                return check(
                    stalled,
                    "a holder with its budget was lifted between the halves",
                );
            }
            h.run_out_of(WHOLE_C)?;
            check(
                level_of(h.r) == 40,
                "a holder that ran out between the halves did not take the queued sender's level",
            )
        })?;
        if !stalled {
            return Ok(());
        }
    }
    Err("the host held the emulator past the holder's budget in every run of the case")
}

/// A holder of a notification that a queued sender left its level with sends
/// a request of its own: it has no payer for a loan of its own any more, so
/// the work of its server is its own budget's to pay.
pub fn a_holder_with_a_senders_level_pays_the_debt_of_its_own_request(
    _: &Boot,
) -> Result<(), &'static str> {
    const SERVER_OWN: u64 = 20_000_000;
    with_holder_of(true, SERVER_OWN, |h, others| {
        h.reply()?;
        // The inner server waits first: a notification lifts the holder
        // above it.
        let other = owned_channel(h.service)?;
        let s = *others[1].insert(running_at(h.service, 10)?);
        channel::receive(s, other, true).map_err(|_| "the inner server did not wait")?;
        pick(h.r)?;
        channel::notify(h.channel, 1, CAUSE).map_err(|_| "no notification")?;
        channel::receive(h.r, h.channel, false).map_err(|_| "the server did not take it")?;
        let t2 = *others[0].insert(running_at(h.client, 40)?);
        h.queue(t2)?;
        pick(h.r)?;
        let sent = channel::send(
            h.r,
            Via::Channel(other),
            Desc::from_send(0).expect("a send"),
            &[],
        );
        check(sent.is_ok(), "the inner server did not take the request")?;
        let b = h.server_budget.ok_or("no budget")?;
        let before = left_of(b);
        // What the inner server ran for the request in the background.
        // SAFETY: the threads are the test's; `s` does not run.
        sched::locked(|k| unsafe { channel::pay_loan(k, s, SPIN) });
        check(
            before >= left_of(b) + SPIN,
            "the debt of a request left the budget of the thread that sent it",
        )
    })
}

/// A sender that rises while it queues leaves its new level with a holder
/// that has its budget.
pub fn a_sender_that_rises_in_the_queue_leaves_its_level_with_the_holder(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder_of(true, WHOLE_C, |h, others| {
        let t2 = *others[0].insert(running_at(h.client, 10)?);
        h.queue(t2)?;
        sched::set_priority(t2, 40, Policy::Fifo, false).map_err(|_| "no priority 40")?;
        check(
            level_of(h.r) == 5,
            "a holder with its budget was lifted by a sender that rose",
        )?;
        pick(h.r)?;
        h.run_out_of(WHOLE_C)?;
        check(
            level_of(h.r) == 40,
            "a holder that ran out did not take the level of the sender that rose",
        )
    })
}

/// A service of two threads: one replies in the first half of `reply_receive`
/// while the other waits in `receive`. The queue holds a receiver, which
/// leaves no level: the thread that replied runs out at its `low` and takes
/// no notification's token.
pub fn a_reply_between_the_halves_takes_no_level_from_a_waiting_receiver(
    _: &Boot,
) -> Result<(), &'static str> {
    with_holder_of(true, WHOLE_C, |h, others| {
        give_channel(h);
        let b = *others[0].insert(running_at(h.service, 40)?);
        channel::receive(b, h.channel, true).map_err(|_| "the second thread did not wait")?;
        pick(h.r)?;
        syscall::force_poll();
        // SAFETY: the test holds the thread, which is the running one.
        let x = unsafe { &mut (*h.r.as_ptr()).regs.x };
        x[0] = h.token;
        x[1] = 0;
        syscall::dispatch(h.r, Call::ReplyReceive.number());
        check(
            thread::long(h.r) == Some(thread::Long::Receive(h.handle.0)),
            "the poll with an interrupt pending did not start the call over",
        )?;
        h.run_out_of(WHOLE_C)?;
        check(
            level_of(h.r) == 1,
            "a holder took the level of a thread that waits in receive",
        )?;
        // SAFETY: the test holds the thread.
        check(
            unsafe { (*h.r.as_ptr()).boost_token } == 0,
            "a waiting receiver made the holder a notification's",
        )
    })
}

/// The links of a chain: LIFT_DEPTH of the channel.
#[cfg(feature = "icount")]
const LINKS: usize = 8;

/// The threads and budgets of chains of servers, which go together.
#[cfg(feature = "icount")]
struct Chains {
    /// The process of the servers and of their channels.
    service: NonNull<Process>,
    /// The process of the clients and of everything that asks.
    client: NonNull<Process>,
    threads: [Option<NonNull<Thread>>; 160],
    budgets: [Option<NonNull<crate::budget::Budget>>; 88],
    made: (usize, usize),
}

#[cfg(feature = "icount")]
impl Chains {
    /// 100 us for each 1 ms at 62.5 MHz, in ticks.
    const C: u64 = 6_250;

    /// Runs `body` with no chain built yet, then lets everything go.
    fn with(
        body: impl FnOnce(&mut Chains) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        let counts = (thread::in_use(), channel::in_use(), crate::budget::in_use());
        let service = process::create_root(QUOTA, 128, CEILING).map_err(|_| "no process")?;
        let client = process::create_root(QUOTA, 128, CEILING).map_err(|_| "no process")?;
        let mut all = Chains {
            service,
            client,
            threads: [None; 160],
            budgets: [None; 88],
            made: (0, 0),
        };
        let result = body(&mut all);
        for t in all.threads.iter().rev().flatten() {
            // SAFETY: the test's reference goes, and the kernel's first; a
            // thread that ended already is left alone.
            unsafe {
                if !matches!(t.as_ref().sched.state(), State::Dead) {
                    sched::exit(*t, CAUSE);
                }
                thread::release(*t, CAUSE);
            }
        }
        for b in all.budgets.into_iter().flatten() {
            // SAFETY: the test's reference goes.
            unsafe { crate::budget::release(b, CAUSE) };
        }
        for p in [service, client] {
            // SAFETY: the test's reference goes.
            unsafe { process::release(p, CAUSE) };
        }
        cleanup::drain();
        timer::disarm();
        result?;
        check(
            (thread::in_use(), channel::in_use(), crate::budget::in_use()) == counts,
            "a thread, a channel or a budget of the chains stayed",
        )
    }

    /// A new thread of `p` at `level`, which the caller starts.
    fn made(&mut self, p: NonNull<Process>, level: u8) -> Result<NonNull<Thread>, &'static str> {
        let t =
            thread::create(p, USER_VA, USER_VA, 0, level, Policy::Fifo).map_err(|_| "no thread")?;
        self.threads[self.made.0] = Some(t);
        self.made.0 += 1;
        Ok(t)
    }

    fn running(&mut self, p: NonNull<Process>, level: u8) -> Result<NonNull<Thread>, &'static str> {
        let t = self.made(p, level)?;
        thread::start(t).map_err(|_| "a thread did not start")?;
        pick(t)?;
        Ok(t)
    }

    /// A budget of `p` with the place `place`, for `t`.
    fn budget(
        &mut self,
        p: NonNull<Process>,
        t: NonNull<Thread>,
        place: Option<(NonNull<Channel>, u64)>,
    ) -> Result<NonNull<crate::budget::Budget>, &'static str> {
        let b = crate::budget::create(p, 0, Self::C, 10 * Self::C, 1, 4, place)
            .map_err(|_| "no budget")?;
        self.budgets[self.made.1] = Some(b);
        self.made.1 += 1;
        crate::budget::bind(t, b).map_err(|_| "a budget did not bind")?;
        Ok(b)
    }

    /// The running thread `t` spends its budget, and more.
    fn spend(t: NonNull<Thread>) -> Result<(), &'static str> {
        // 125 us on: past the budget of 100 us, and short of its period.
        let at = timer::now() + timer::frequency() / 8_000;
        // SAFETY: the scheduler's threads are alive; `t` runs.
        sched::locked(|k| unsafe { k.s.tick(at) });
        check(is_demoted(t), "the budget did not run out")?;
        pick_at(t, at)
    }

    fn send(t: NonNull<Thread>, c: NonNull<Channel>) -> Result<(), &'static str> {
        channel::send(t, Via::Channel(c), Desc::from_send(0).expect("a send"), &[])
            .map(|_| ())
            .map_err(|_| "a send failed")
    }

    fn block() {
        // SAFETY: the scheduler's threads are alive; one runs.
        sched::locked(|k| unsafe {
            k.s.block(timer::now());
        });
    }

    /// A chain of LINKS servers, each with a spent budget and a request of its
    /// own, each but the last queued in the channel of the next; the last is
    /// between the halves of `reply_receive`, where its holder is found by its
    /// handle. Returns the channel of the first, which a sender queues in, and
    /// the servers.
    fn queued(&mut self) -> Result<(NonNull<Channel>, [NonNull<Thread>; LINKS]), &'static str> {
        let mut servers = [NonNull::dangling(); LINKS];
        let mut next = None;
        for server in servers.iter_mut().rev() {
            let c = channel::create(self.service, FIRE_LEVEL).map_err(|_| "no channel")?;
            let h = process::insert_handle(self.service, Object::Channel(c), Rights::RECEIVE);
            // SAFETY: the reference `create` handed out goes; the handle, if
            // it went in, holds the channel.
            unsafe { channel::release(c, Rights::NONE, CAUSE) };
            let h = h.map_err(|_| "a handle did not go in")?;
            let s = self.made(self.service, 5)?;
            self.budget(self.service, s, None)?;
            thread::start(s).map_err(|_| "a thread did not start")?;
            pick(s)?;
            channel::receive(s, c, true).map_err(|_| "a server did not wait")?;
            let d = self.running(self.client, 4)?;
            Self::send(d, c)?;
            pick(s)?;
            Self::spend(s)?;
            match next {
                Some(n) => Self::send(s, n)?,
                None => {
                    // SAFETY: the test holds the thread, which does not run.
                    let x = unsafe { &mut (*s.as_ptr()).regs.x };
                    x[0] = x[11];
                    x[1] = 0;
                    x[10] = h.0;
                    syscall::force_poll();
                    syscall::dispatch(s, Call::ReplyReceive.number());
                    check(
                        thread::long(s) == Some(thread::Long::Receive(h.0)),
                        "the poll did not start reply_receive over",
                    )?;
                    Self::block();
                    pick(d)?;
                    Self::block();
                }
            }
            *server = s;
            next = Some(c);
        }
        Ok((next.ok_or("no channel")?, servers))
    }

    /// Like `queued`, but each server waits for the reply of the next, and the
    /// request of the client `t` goes to the first.
    fn replying(&mut self, t: NonNull<Thread>) -> Result<[NonNull<Thread>; LINKS], &'static str> {
        let mut servers = [NonNull::dangling(); LINKS];
        let mut channels = [None; LINKS];
        for (server, channel) in servers.iter_mut().zip(&mut channels) {
            let c = owned_channel(self.service)?;
            *channel = Some(c);
            let s = self.running(self.service, 5)?;
            channel::receive(s, c, true).map_err(|_| "a server did not wait")?;
            *server = s;
        }
        pick(t)?;
        Self::send(t, channels[0].ok_or("no channel")?)?;
        let next = channels.iter().skip(1).copied().chain([None]);
        for (server, channel) in servers.iter().zip(next) {
            pick(*server)?;
            match channel {
                Some(c) => Self::send(*server, c)?,
                None => Self::block(),
            }
        }
        Ok(servers)
    }
}

/// The longest firing of budgets, under -icount (spec 10, 15.3): the portion
/// of one timer and a budget with a place for its notification, whose
/// client is queued ahead of a chain of LINKS holders, for `FIRE_PORTION` such
/// clients of one level. One portion takes one of them, so that its hold of
/// OBJ stays under OBJ_HOLD_MAX. `budget chain firing ticks: first=N` gives
/// the ticks of the first portion.
#[cfg(feature = "icount")]
pub fn budget_chain_firing_is_measured(_: &Boot) -> Result<(), &'static str> {
    chain_firing(false)
}

/// The same firing with the longest review of the level that a client keeps
/// (`channel::review_level`): each replenished client also holds a request
/// whose client ended, one queued sender is named to pay, and another at the
/// head of its channel takes the payment over. `budget review chain firing
/// ticks: first=N`.
#[cfg(feature = "icount")]
pub fn budget_review_chain_firing_is_measured(_: &Boot) -> Result<(), &'static str> {
    chain_firing(true)
}

#[cfg(feature = "icount")]
fn chain_firing(holds: bool) -> Result<(), &'static str> {
    const LEVEL: u8 = 40;
    // The units a portion has left beside the lift of the budget.
    const PLAIN: usize = timers::FIRE_PORTION - kcore::timer::LIFT_WEIGHT;
    Chains::with(|w| {
        let mut servers = [[NonNull::dangling(); LINKS]; WOKEN];
        let mut channels = [None; WOKEN];
        let mut places = [None; WOKEN];
        for chain in 0..WOKEN {
            let (ch, s) = w.queued()?;
            servers[chain] = s;
            channels[chain] = Some(ch);
            let place = owned_channel(w.client)?;
            places[chain] = Some(place);
            let r = w.running(w.client, 30)?;
            channel::receive(r, place, true).map_err(|_| "a receiver did not wait")?;
        }
        let mut plain = [None; PLAIN];
        for timer in &mut plain {
            let c = owned_channel(w.client)?;
            let r = w.running(w.client, 30)?;
            channel::receive(r, c, true).map_err(|_| "a receiver did not wait")?;
            *timer = Some(c);
        }
        // Plain timers with a deadline ahead of every event of the clients
        // made after them, each with a receiver waiting.
        let early = timer::now() + timer::frequency() / 10_000;
        for c in plain.into_iter().flatten() {
            held_timer(w.client, c, LEVEL, early)?;
        }
        let mut holders = [None; WOKEN];
        for chain in 0..WOKEN {
            let t = w.made(w.client, LEVEL)?;
            w.budget(
                w.client,
                t,
                Some((places[chain].ok_or("no place")?, chain as u64)),
            )?;
            // What `t` holds before it runs out: the request of a client, a
            // sender that queued before it was taken, and one that queued
            // after and is named to pay.
            let held = if holds {
                let own = owned_channel(w.client)?;
                let asks = w.running(w.client, 12)?;
                Chains::send(asks, own)?;
                let head = w.running(w.client, 10)?;
                Chains::send(head, own)?;
                Some((own, asks, head))
            } else {
                None
            };
            thread::start(t).map_err(|_| "a thread did not start")?;
            pick(t)?;
            if let Some((own, asks, head)) = held {
                channel::receive(t, own, false).map_err(|_| "no request was taken")?;
                Chains::block();
                let named = w.running(w.client, 10)?;
                Chains::send(named, own)?;
                // SAFETY: the thread waits, in no queue.
                sched::locked(|k| unsafe { k.s.wake(t, timer::now()) });
                pick(t)?;
                // SAFETY: the test holds the thread, and its reference stays.
                unsafe { sched::exit(asks, CAUSE) };
                holders[chain] = Some((t, head));
            }
            Chains::spend(t)?;
            Chains::send(t, channels[chain].ok_or("no channel")?)?;
        }
        // The replenishments are a period (1 ms) after the activations.
        let far = timer::now() + timer::frequency() / 500;
        while timer::now() < far {
            core::hint::spin_loop();
        }
        let began = timer::now();
        timers::fire_at(LEVEL, far);
        let took = timer::now() - began;
        cleanup::drain();
        if holds {
            kprintln!("budget review chain firing ticks: first={took}");
        } else {
            kprintln!("budget chain firing ticks: first={took}");
        }
        let reviewed = holders.iter().flatten().any(|(t, head)| {
            // SAFETY: the test holds the thread.
            unsafe { t.as_ref() }.sched.client() == 10
                && thread::payer(*t) == Some(thread::index(*head))
        });
        check(reviewed == holds, "the firing did not review a kept level")?;
        for s in servers.iter().flatten() {
            check(level_of(*s) == LEVEL, "a server of a chain was not lifted")?;
        }
        for place in places.iter().flatten() {
            check(
                channel::info(*place).receivers == 0,
                "a notification did not reach its receiver",
            )?;
        }
        Ok(())
    })
}

/// A far timer at every level and the heaps of `level` and the one above it
/// full between them: a removal from the top of the first walks every level
/// (timer::Levels::renew) and a move climbs the other. The
/// processes that hold the timers, which the caller lets go.
#[cfg(feature = "icount")]
fn filled_levels(level: u8) -> Result<[Option<NonNull<Process>>; FIRE_PAYERS + 1], &'static str> {
    const CHANNELS: usize = 8;
    // Room for the events of the budgets of the tests.
    const ROOM: usize = 24;
    let mut payers = [None; FIRE_PAYERS + 1];
    let owner = process::create_root(QUOTA, 256, CEILING).map_err(|_| "no owner")?;
    payers[FIRE_PAYERS] = Some(owner);
    let mut channels = [None; CHANNELS];
    for c in &mut channels {
        *c = Some(owned_channel(owner)?);
    }
    let channel = |n: usize| channels[n % CHANNELS].expect("a channel");
    let far = timer::now() + 1_000_000_000;
    for l in 1..=kcore::timer::LEVELS as u8 {
        held_timer(owner, channel(l.into()), l, far + u64::from(l))?;
    }
    let mut n = 0;
    'fill: for payer in payers.iter_mut().take(FIRE_PAYERS) {
        let p = process::create_root(QUOTA, 256, CEILING).map_err(|_| "no payer")?;
        *payer = Some(p);
        for _ in 0..abi::MAX_TIMERS {
            if timers::in_use() + ROOM >= abi::MAX_SYSTEM_TIMERS as usize {
                break 'fill;
            }
            // Two neighbouring levels in turn: a moved event leaves a deep
            // heap and climbs to the top of another one.
            held_timer(p, channel(n), level + (n % 2) as u8, far + n as u64)?;
            n += 1;
        }
    }
    Ok(payers)
}

/// The sections of `drain` with the heaviest threads stay under OBJ_HOLD_MAX,
/// under -icount (stafeto#1302): the run judges the longest hold of kind 55,
/// and the test checks how many threads a section takes. Every level holds a
/// timer and the level of the events is full. `drain sections ticks:` gives
/// the ticks of each row.
#[cfg(feature = "icount")]
pub fn drain_sections_weigh_their_threads(boot: &Boot) -> Result<(), &'static str> {
    drain_sections_by_weight(boot)?;
    command_burst_ticks()
}

/// Threads of the burst, in two processes (a process holds 128 at most).
#[cfg(feature = "icount")]
const BURST: usize = 240;

/// The time a queue of plain commands takes before the CPU goes on to decide
/// (stafeto#936): BURST waiting threads with a wake each, drained section by
/// section as the SGIs would, and one new level for one waiting thread, the
/// unit of a stream of them. `command burst ticks:` gives the rows; the
/// entry of the SGI itself is no part of them.
#[cfg(feature = "icount")]
fn command_burst_ticks() -> Result<(), &'static str> {
    let owners = [Caller::new()?, Caller::new()?];
    let mut threads = [None; BURST];
    for (i, slot) in threads.iter_mut().enumerate() {
        let owner = &owners[i % owners.len()];
        let t = thread::create(owner.process, USER_VA, USER_VA, 0, 10, Policy::Fifo)
            .map_err(|_| "no thread")?;
        *slot = Some(t);
        sched::start(t).map_err(|_| "a thread did not start")?;
        // SAFETY: the scheduler's threads are alive.
        let picked = sched::locked(|k| unsafe { k.s.pick(timer::now(), None) });
        check(
            matches!(picked, kcore::sched::Decision::Run(r) if r == t),
            "the thread did not run",
        )?;
        // SAFETY: as above; the running thread waits.
        sched::locked(|k| unsafe { k.s.block(timer::now()) });
    }
    let row = |name: &str, commands: usize| {
        let me = crate::arch::cpu::this().index();
        let mut sections = 0;
        let began = timer::now();
        while cmd::queued_to(me) > 0 && sections < commands {
            cmd::drain();
            sections += 1;
        }
        let took = timer::now() - began;
        kprintln!("command burst ticks: {name}={took} commands={commands} sections={sections}");
        take_command_sgi()
    };
    let first = threads[0].expect("a thread");
    // The level word of `pack_level`: a new priority, FIFO.
    {
        let _section = obj::lock();
        cmd::ask_level(first, 1 << 15 | 11);
    }
    post_commands(&[(first, cmd::LEVEL)]);
    row("level", 1)?;
    for chunk in threads.chunks(cmd::OUTBOX / 2) {
        let mut posts = [(NonNull::dangling(), cmd::WAKE); cmd::OUTBOX / 2];
        for (post, t) in posts.iter_mut().zip(chunk) {
            post.0 = t.expect("a thread");
        }
        post_commands(&posts[..chunk.len()]);
    }
    row("wakes", BURST)?;
    for t in threads.into_iter().flatten() {
        ask_end(t);
        post_commands(&[(t, cmd::EXIT)]);
    }
    drain_queue_of(BURST)?;
    for t in threads.into_iter().flatten() {
        // SAFETY: the test's reference goes; the kernel's went with the end.
        unsafe { thread::release(t, CAUSE) };
    }
    cleanup::drain();
    let [a, b] = owners;
    a.release();
    b.release();
    Ok(())
}

#[cfg(feature = "icount")]
fn drain_queue_of(commands: usize) -> Result<(), &'static str> {
    let me = crate::arch::cpu::this().index();
    for _ in 0..commands {
        if cmd::queued_to(me) == 0 {
            break;
        }
        cmd::drain();
    }
    take_command_sgi()
}

#[cfg(feature = "icount")]
fn drain_sections_by_weight(_: &Boot) -> Result<(), &'static str> {
    const LEVEL: u8 = 40;
    const N: usize = cmd::DRAIN_BATCH;
    let me = crate::arch::cpu::this().index();
    let takes = obj::takes();
    cmd::drain();
    check(obj::takes() == takes, "a drain with nothing to do took OBJ")?;
    let payers = filled_levels(LEVEL)?;
    let row = |name: &str, want: u32| {
        let began = timer::now();
        let sections = drain_queue();
        let took = timer::now() - began;
        kprintln!("drain sections ticks: {name}={took} sections={sections}");
        check(sections == want, "a drain took another number of sections")
    };
    // Eight senders of one chain, each raised above the one before it: each
    // walks the chain, one in a section.
    Chains::with(|w| {
        let (chain, servers) = w.queued()?;
        let mut posts = [(NonNull::dangling(), cmd::LEVEL); N];
        for (i, post) in posts.iter_mut().enumerate() {
            let t = w.running(w.client, 20)?;
            Chains::send(t, chain)?;
            cmd::ask_level(t, 1 << 15 | u16::from(31 + i as u8));
            post.0 = t;
        }
        post_commands(&posts);
        let rang = cmd::serve_section(cmd::URGENT);
        check(
            cmd::queued_to(me) == N as u64 - 1,
            "a section took more than one lift",
        )?;
        check(rang, "a section that left threads rang nobody")?;
        row("lifts", N as u32 - 1)?;
        check(
            servers.iter().all(|s| level_of(*s) == 30 + N as u8),
            "a lift did not reach the whole chain",
        )
    })?;
    // Eight wakes, each with a debt over four replenishments that arms an
    // event: two in a section.
    Chains::with(|w| {
        let mut posts = [(NonNull::dangling(), cmd::WAKE); N];
        for post in &mut posts {
            let t = w.made(w.client, LEVEL)?;
            w.budget(w.client, t, None)?;
            thread::start(t).map_err(|_| "a thread did not start")?;
            pick(t)?;
            in_debt(t)?;
            post.0 = t;
        }
        post_commands(&posts);
        row("debts", N as u32 / 2)
    })?;
    // One wake with such a debt and a new level.
    Chains::with(|w| {
        let t = w.made(w.client, LEVEL)?;
        w.budget(w.client, t, None)?;
        thread::start(t).map_err(|_| "a thread did not start")?;
        pick(t)?;
        in_debt(t)?;
        cmd::ask_level(t, 1 << 15 | u16::from(LEVEL + 1));
        post_commands(&[(t, cmd::WAKE | cmd::LEVEL)]);
        row("debt_level", 1)
    })?;
    // Two ends of threads whose events stand in the full heap: one in a
    // section.
    Chains::with(|w| {
        let mut posts = [(NonNull::dangling(), cmd::EXIT); 2];
        for post in &mut posts {
            let t = w.made(w.client, LEVEL)?;
            let b = w.budget(w.client, t, None)?;
            thread::start(t).map_err(|_| "a thread did not start")?;
            pick(t)?;
            Chains::spend(t)?;
            Chains::block();
            check(crate::budget::entry_deadline(b).is_some(), "no event")?;
            ask_end(t);
            post.0 = t;
        }
        post_commands(&posts);
        let ended = row("ends", 2);
        for (place, (t, _)) in w.threads.iter_mut().zip(posts) {
            *place = None;
            // SAFETY: the test's reference goes; the kernel's went with the
            // end.
            unsafe { thread::release(t, CAUSE) };
        }
        ended
    })?;
    // A server with a held event, queued before a chain: a new base level
    // moves the event, and a boost lifts the chain.
    Chains::with(|w| {
        let (chain, servers) = w.queued()?;
        let own = owned_channel(w.service)?;
        let t = w.made(w.service, LEVEL)?;
        let b = w.budget(w.service, t, None)?;
        thread::start(t).map_err(|_| "a thread did not start")?;
        pick(t)?;
        channel::receive(t, own, true).map_err(|_| "a server did not wait")?;
        let d = w.running(w.client, 4)?;
        Chains::send(d, own)?;
        pick(t)?;
        Chains::spend(t)?;
        Chains::send(t, chain)?;
        check(crate::budget::entry_deadline(b).is_some(), "no event")?;
        cmd::ask_level(t, 1 << 15 | u16::from(LEVEL + 1));
        cmd::ask_boost(t, LEVEL + 2, CEILING);
        post_commands(&[(t, cmd::LEVEL | cmd::BOOST)]);
        row("move_and_lift", 1)?;
        check(
            servers.iter().all(|s| level_of(*s) == LEVEL + 2),
            "a lift did not reach the whole chain",
        )
    })?;
    // The same move and lift by the local call, for a server that woke with
    // capacity again and still holds its due event: the ticks of the call.
    Chains::with(|w| {
        let (chain, servers) = w.queued()?;
        let own = owned_channel(w.service)?;
        let t = w.made(w.service, LEVEL)?;
        let b = w.budget(w.service, t, None)?;
        thread::start(t).map_err(|_| "a thread did not start")?;
        pick(t)?;
        channel::receive(t, own, true).map_err(|_| "a server did not wait")?;
        let d = w.running(w.client, 4)?;
        Chains::send(d, own)?;
        pick(t)?;
        Chains::spend(t)?;
        Chains::block();
        let due = timer::now() + timer::frequency() / 500;
        while timer::now() < due {
            core::hint::spin_loop();
        }
        post_commands(&[(t, cmd::WAKE)]);
        drain_queue();
        pick(t)?;
        Chains::send(t, chain)?;
        let armed = crate::budget::entry_deadline(b).is_some();
        let began = timer::now();
        {
            let _section = obj::lock();
            sched::set_priority(t, LEVEL + 1, Policy::Fifo, false).map_err(|_| "no new base")?;
        }
        let took = timer::now() - began;
        kprintln!("drain sections ticks: local_move_and_lift={took} armed={armed}");
        check(
            servers.iter().all(|s| level_of(*s) == LEVEL + 1),
            "a lift did not reach the whole chain",
        )
    })?;
    // A section of the ordinary queue takes one timer beside the threads whatever they weigh: the ticks
    // of an empty one and of one with a timer, whose difference stands on top of the rows above.
    {
        let section = || {
            let began = timer::now();
            let left = cmd::serve_section(cmd::ORDINARY);
            (timer::now() - began, left)
        };
        let p = process::create_root(QUOTA, 4, 20).map_err(|_| "no process")?;
        let channel = owned_channel(p)?;
        let t = timers::create(p, channel, 0, 10).map_err(|_| "no timer")?;
        timers::set(t, timer::now() + 1_000_000_000, CAUSE).map_err(|_| "no arming")?;
        let (empty, _) = section();
        {
            let _section = obj::lock();
            // SAFETY: the reference is the test's; the CPU named holds no timer.
            unsafe { timers::release_on(t, CAUSE, me + 1) };
        }
        let (one, left) = section();
        kprintln!("drain sections ticks: no_timer={empty} one_timer={one}");
        check(
            !left && !timers::reaps_waiting(),
            "a section left the one timer",
        )?;
        // SAFETY: the test's reference goes.
        unsafe { process::release(p, CAUSE) };
        cleanup::drain();
        take_command_sgi()?;
    }
    // A woken thread whose message is not copied yet stays at the head.
    Chains::with(|w| {
        let t = w.running(w.client, 20)?;
        Chains::block();
        thread::pretend_copy(t, true);
        post_commands(&[(t, cmd::WAKE)]);
        let rang = cmd::serve_section(cmd::URGENT);
        let queued = cmd::queued_to(me);
        thread::pretend_copy(t, false);
        check(
            rang && queued == 1,
            "a woken thread went ahead of its copy, or nobody rang",
        )?;
        row("late_copy", 1)
    })?;
    for p in payers.into_iter().flatten() {
        // SAFETY: the test's reference goes.
        unsafe { process::release(p, CAUSE) };
    }
    cleanup::drain();
    take_command_sgi()
}

/// Leaves the running thread `t`, which has a budget, waiting with four
/// replenishments and a debt just under two budgets: its wake takes the most
/// passes of Budget_Check and arms an event.
#[cfg(feature = "icount")]
fn in_debt(t: NonNull<Thread>) -> Result<(), &'static str> {
    short_runs(t)?;
    check(
        replenishments(t) == kcore::budget::MAX_REPLENISHMENTS,
        "a waiter holds too few replenishments",
    )?;
    Chains::block();
    let _section = obj::lock();
    // SAFETY: the thread is alive and waits.
    sched::locked(|k| unsafe { k.s.owe(t, timer::frequency() / 10_000 * 199 / 100, true) });
    Ok(())
}

/// The same firing for chains of requests that wait for their replies:
/// `budget reply chain firing ticks: first=N`.
#[cfg(feature = "icount")]
pub fn budget_reply_chain_firing_is_measured(_: &Boot) -> Result<(), &'static str> {
    const LEVEL: u8 = 40;
    Chains::with(|w| {
        let mut servers = [[NonNull::dangling(); LINKS]; WOKEN];
        for chain in &mut servers {
            let t = w.made(w.client, LEVEL)?;
            w.budget(w.client, t, None)?;
            thread::start(t).map_err(|_| "a thread did not start")?;
            pick(t)?;
            Chains::spend(t)?;
            // The servers start above `low`, where the client now is.
            *chain = w.replying(t)?;
        }
        let far = timer::now() + timer::frequency() / 500;
        while timer::now() < far {
            core::hint::spin_loop();
        }
        let began = timer::now();
        timers::fire_at(LEVEL, far);
        let took = timer::now() - began;
        cleanup::drain();
        kprintln!("budget reply chain firing ticks: first={took}");
        for s in servers.iter().flatten() {
            check(level_of(*s) == LEVEL, "a server of a chain was not lifted")?;
        }
        Ok(())
    })
}

/// The calls that walk one chain of LINKS holders in their own section, under
/// -icount: a `send` with four handles that queues, thread_set_priority of a
/// queued sender, and the unbind and the change of the budget of a queued
/// sender that owes work and whose budget is gone, with a place for its
/// notifications. `lift walk ticks:` gives the ticks of each call.
#[cfg(feature = "icount")]
pub fn lift_walks_are_measured(_: &Boot) -> Result<(), &'static str> {
    const LEVEL: u8 = 40;
    let mut ticks = [0u64; 4];
    for (op, took) in ticks.iter_mut().enumerate() {
        Chains::with(|w| {
            with_caller(|c| {
                let (ch, servers) = w.queued()?;
                let t = w.made(w.client, if op == 1 { 5 } else { LEVEL })?;
                let place = owned_channel(w.client)?;
                let budget = if op >= 2 {
                    Some(w.budget(w.client, t, Some((place, 1)))?)
                } else {
                    None
                };
                thread::start(t).map_err(|_| "a thread did not start")?;
                pick(t)?;
                let thread_handle = c.insert(Object::Thread(t), OWNER_RIGHTS)?;
                let (n, args) = match op {
                    0 => {
                        thread::give_buffer(t, BUFFER as usize).map_err(|_| "no buffer")?;
                        let h = process::insert_handle(w.client, Object::Channel(ch), Rights::SEND)
                            .map_err(|_| "a handle did not go in")?;
                        let mut moved = [(0, 0); 4];
                        for m in &mut moved {
                            let r = process::insert_handle(
                                w.client,
                                Object::Resource,
                                Rights::TRANSFER,
                            )
                            .map_err(|_| "a handle did not go in")?;
                            *m = (r.0, 0);
                        }
                        // SAFETY: the test holds the thread, which does not run.
                        unsafe {
                            thread::write_handles(t, &moved);
                            (*t.as_ptr()).regs.x[0] = h.0;
                            (*t.as_ptr()).regs.x[1] = 4 << abi::HANDLES_SHIFT;
                        }
                        let began = timer::now();
                        syscall::dispatch(t, Call::Send.number());
                        *took = timer::now() - began;
                        (None, [0; 3])
                    }
                    1 => {
                        Chains::send(t, ch)?;
                        (
                            Some(Call::ThreadSetPriority),
                            [thread_handle.0, u64::from(LEVEL), FIFO],
                        )
                    }
                    _ => {
                        Chains::spend(t)?;
                        Chains::send(t, ch)?;
                        // SAFETY: `t` waits; the scheduler's threads are alive.
                        sched::locked(|k| unsafe { k.s.owe(t, Chains::C, true) });
                        let old = budget.ok_or("no budget")?;
                        let old_handle = c.insert(Object::Budget(old), Rights::BUDGET)?;
                        let new = if op == 3 {
                            let other = w.made(w.client, 1)?;
                            let b = w.budget(w.client, other, None)?;
                            crate::budget::unbind(other, b, None, CAUSE)
                                .map_err(|_| "the unbind failed")?;
                            c.insert(Object::Budget(b), Rights::BUDGET)?.0
                        } else {
                            0
                        };
                        (
                            Some(Call::ThreadBindBudget),
                            [thread_handle.0, new, old_handle.0],
                        )
                    }
                };
                if let Some(call) = n {
                    let began = timer::now();
                    c.succeeds(call.number(), &args, &[])?;
                    *took = timer::now() - began;
                }
                for s in servers {
                    check(level_of(s) == LEVEL, "a call did not lift the whole chain")?;
                }
                Ok(())
            })
        })?;
    }
    // Two senders whose chains share a tail: the lift of the second stops
    // before the tail, whose first thread is at its level already.
    Chains::with(|w| {
        let (ch, servers) = w.queued()?;
        // A server of its own channel, which holds a request of it and
        // queues in the first channel of the chain.
        let own = owned_channel(w.service)?;
        let side = w.running(w.service, 5)?;
        w.budget(w.service, side, None)?;
        channel::receive(side, own, true).map_err(|_| "a server did not wait")?;
        let x = w.running(w.client, 5)?;
        Chains::send(x, own)?;
        pick(side)?;
        Chains::spend(side)?;
        Chains::send(side, ch)?;
        let first = w.running(w.client, 5)?;
        Chains::send(first, ch)?;
        let second = w.running(w.client, 5)?;
        Chains::send(second, own)?;
        for (t, walked) in [(first, LINKS as u32), (second, 1)] {
            let since = lift_steps(0);
            sched::set_priority(t, LEVEL, Policy::Fifo, false).map_err(|_| "no new base")?;
            check(
                lift_steps(since) == walked,
                "a tail that two chains share was walked twice",
            )?;
        }
        check(
            level_of(side) == LEVEL && servers.iter().all(|s| level_of(*s) == LEVEL),
            "a lift did not reach the whole chain",
        )
    })?;
    let [send, priority, unbind, rebind] = ticks;
    kprintln!("lift walk ticks: send={send} priority={priority} unbind={unbind} rebind={rebind}");
    Ok(())
}

/// The firing of WOKEN budgets that overran, each with a place for its
/// notification and a receiver of its own waiting, one portion each (spec 10,
/// 15.3), under -icount: the posts of the places come with the replenishments.
/// `budget notice firing ticks: one=N` gives the ticks of the first portion;
/// the hold of OBJ is the kind 51 of the run's report.
#[cfg(feature = "icount")]
pub fn budget_notice_firing_is_measured(_: &Boot) -> Result<(), &'static str> {
    const LEVEL: u8 = 10;
    let c = Caller::new()?;
    let counts = (channel::in_use(), crate::budget::in_use());
    let mut threads: [Option<NonNull<Thread>>; WOKEN] = [None; WOKEN];
    let mut receivers: [Option<NonNull<Thread>>; WOKEN] = [None; WOKEN];
    let mut budgets = [None; WOKEN];
    let mut channels = [None; WOKEN];
    let result = (|| {
        for i in 0..WOKEN {
            let ch = channel::create(c.process, LEVEL).map_err(|_| "no channel")?;
            channels[i] = Some(ch);
            let r = thread::create(c.process, USER_VA, USER_VA, 0, 30, Policy::Fifo)
                .map_err(|_| "no thread")?;
            receivers[i] = Some(r);
            let t = thread::create(c.process, USER_VA, USER_VA, 0, LEVEL, Policy::Fifo)
                .map_err(|_| "no thread")?;
            threads[i] = Some(t);
            let b = crate::budget::create(c.process, 0, 6_250, 62_500, 1, 4, Some((ch, i as u64)))
                .map_err(|_| "no budget")?;
            budgets[i] = Some(b);
            crate::budget::bind(t, b).map_err(|_| "a budget did not bind")?;
            thread::start(r).map_err(|_| "a thread did not start")?;
            pick(r)?;
            channel::receive(r, ch, true).map_err(|_| "a receiver did not wait")?;
        }
        // One time for the activations and the stints, so that no
        // replenishment is due at a tick however long the host stops this CPU.
        let base = timer::now();
        for t in threads.iter().flatten() {
            thread::start_at(*t, base).map_err(|_| "a thread did not start")?;
        }
        for t in threads.iter().flatten() {
            pick_at(*t, base)?;
            // 125 us on: past the budget of 100 us: the overrun asks for its event.
            let at = base + timer::frequency() / 8_000;
            // SAFETY: the scheduler's threads are alive.
            sched::locked(|k| unsafe { k.s.tick(at) });
            check(is_demoted(*t), "the budget did not run out")?;
        }
        let far = timer::now() + timer::frequency() / 8_000;
        while timer::now() < far {
            core::hint::spin_loop();
        }
        let began = timer::now();
        timers::fire_at(LEVEL, far);
        let took = timer::now() - began;
        cleanup::drain();
        kprintln!("budget notice firing ticks: one={took}");
        for ch in channels.iter().flatten() {
            check(
                channel::info(*ch).receivers == 0,
                "a notification did not reach its receiver",
            )?;
        }
        Ok(())
    })();
    for t in threads.into_iter().chain(receivers).flatten() {
        // SAFETY: the test's reference goes, and the kernel's first.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    for b in budgets.into_iter().flatten() {
        // SAFETY: the test's reference goes.
        unsafe { crate::budget::release(b, CAUSE) };
    }
    for ch in channels.into_iter().flatten() {
        // SAFETY: the test's reference goes.
        unsafe { channel::release(ch, Rights::NONE, CAUSE) };
    }
    c.release();
    timer::disarm();
    result?;
    check(
        (channel::in_use(), crate::budget::in_use()) == counts,
        "a channel or a budget of the test stayed",
    )
}

/// A service of a process with `ceiling`, whose channel has a slot of label 0
/// at `slot`, lends its levels or not (a wait channel), and a process of
/// clients with the ceiling 63: the fixture of the tests of the level that
/// `receive` tells (spec 6.6). The receivers and the clients are the body's
/// threads, which go with the fixture.
struct Lent {
    service: NonNull<Process>,
    client: NonNull<Process>,
    channel: NonNull<Channel>,
    /// The service's handle to the channel, with RECEIVE.
    handle: Handle,
}

/// The threads a body of `with_lent` may make.
type LentThreads = [Option<NonNull<Thread>>; 4];

/// Builds a Lent, runs `body` and lets everything go.
fn with_lent(
    ceiling: u8,
    slot: u8,
    lends: bool,
    body: impl FnOnce(&Lent, &mut LentThreads) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let counts = (process::in_use(), thread::in_use(), channel::in_use());
    let made = [ceiling, CEILING].map(|c| process::create_root(QUOTA, 16, c));
    let mut threads = [None; 4];
    let result = match made {
        [Ok(service), Ok(client)] => (|| {
            let channel = channel::create_with(service, slot, lends).map_err(|_| "no channel")?;
            let h = process::insert_handle(service, Object::Channel(channel), Rights::RECEIVE);
            // SAFETY: the reference `create_with` handed out goes; the
            // handle, if it went in, holds the channel.
            unsafe { channel::release(channel, Rights::NONE, CAUSE) };
            let handle = h.map_err(|_| "a handle did not go in")?;
            body(
                &Lent {
                    service,
                    client,
                    channel,
                    handle,
                },
                &mut threads,
            )
        })(),
        _ => Err("no process"),
    };
    for t in threads.into_iter().flatten() {
        // SAFETY: the test's references go, the kernel's first.
        unsafe {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
    }
    for p in made.into_iter().flatten() {
        // SAFETY: the test's reference goes.
        unsafe { process::release(p, CAUSE) };
    }
    cleanup::drain();
    result?;
    check(
        (process::in_use(), thread::in_use(), channel::in_use()) == counts,
        "a process, a thread or a channel of the fixture stayed",
    )
}

/// A thread of `p` at `base` that did not start.
fn thread_at(p: NonNull<Process>, base: u8) -> Result<NonNull<Thread>, &'static str> {
    thread::create(p, USER_VA, USER_VA, 0, base, Policy::Fifo).map_err(|_| "no thread")
}

/// The effective priority of `r`, which took a request at `base`, is the
/// level its x1 tells, or its base when that is higher: the told value is
/// what the boost took.
fn boosted_to_what_was_told(r: &Thread, base: u8) -> Result<(), &'static str> {
    let told = (r.regs.x[1] >> abi::LEVEL_SHIFT) as u8;
    check(
        r.sched.priority() == told.max(base),
        "the receiver's priority is not the level its receive told",
    )
}

/// The receiver of `l` at `base` takes the request of a client at `client`
/// from the queue: x1 of its receive. `raise` lifts the client in the queue.
/// The receiver keeps its base, and rises to the level the client gives
/// when that is above it.
fn level_from_the_queue(
    l: &Lent,
    threads: &mut LentThreads,
    base: u8,
    client: u8,
    raise: Option<u8>,
) -> Result<u64, &'static str> {
    let t = *threads[0].insert(running_at(l.client, client)?);
    let sent = channel::send(
        t,
        Via::Channel(l.channel),
        Desc::from_send(0).expect("a send"),
        &[],
    );
    check(sent == Ok(None), "the request did not queue")?;
    if let Some(level) = raise {
        sched::set_priority(t, level, Policy::Fifo, false).map_err(|_| "no raise")?;
    }
    let r = *threads[1].insert(thread_at(l.service, base)?);
    thread::start(r).map_err(|_| "a thread did not start")?;
    pick(r)?;
    channel::receive(r, l.channel, false).map_err(|_| "the receive failed")?;
    // SAFETY: the test holds the thread.
    let r = unsafe { r.as_ref() };
    check(
        r.regs.x[0] == 0 && r.sched.base() == base,
        "the receive failed or changed the base",
    )?;
    boosted_to_what_was_told(r, base)?;
    Ok(r.regs.x[1])
}

/// The request of a client at `client` meets the receiver of `l` at `base`,
/// which waits: with a thread above it ready when `slow`, which keeps the
/// fast path from taking the meeting. Returns x1 of the receiver, and the
/// receiver replies: the client's x1 must come back with no level.
fn level_at_the_meeting(
    l: &Lent,
    threads: &mut LentThreads,
    base: u8,
    client: u8,
    slow: bool,
) -> Result<u64, &'static str> {
    let r = *threads[1].insert(thread_at(l.service, base)?);
    thread::start(r).map_err(|_| "a thread did not start")?;
    pick(r)?;
    channel::receive(r, l.channel, true).map_err(|_| "the receiver did not wait")?;
    let t = *threads[0].insert(running_at(l.client, client)?);
    if slow {
        let above = *threads[2].insert(thread_at(l.client, 60)?);
        thread::start(above).map_err(|_| "a thread did not start")?;
    }
    let sent = channel::send(
        t,
        Via::Channel(l.channel),
        Desc::from_send(0).expect("a send"),
        &[],
    );
    // The fast path returns the receiver it hands the CPU to; the slow path
    // wakes the receiver and returns nothing.
    check(
        sent == Ok(if slow { None } else { Some(r) }),
        "the request did not meet the receiver on the path the test built",
    )?;
    // SAFETY: the test holds the thread, which does not run.
    let (x1, token) = unsafe { (r.as_ref().regs.x[1], r.as_ref().regs.x[11]) };
    // SAFETY: as above.
    boosted_to_what_was_told(unsafe { r.as_ref() }, base)?;
    // SAFETY: as above.
    unsafe {
        (*r.as_ptr()).regs.x[0] = token;
        (*r.as_ptr()).regs.x[1] = 0;
    }
    syscall::dispatch(r, Call::Reply.number());
    // SAFETY: as above.
    let (answer, got) = unsafe { (r.as_ref().regs.x[0], t.as_ref().regs.x) };
    check(answer == 0, "the reply failed")?;
    check(got[0] == 0 && got[1] == 0, "the reply came with a level")?;
    Ok(x1)
}

/// The second half of `reply_receive` takes the request that queued: x1 of
/// the receiver, with the first request replied to.
fn level_after_reply_receive(
    l: &Lent,
    threads: &mut LentThreads,
    base: u8,
    client: u8,
) -> Result<u64, &'static str> {
    for slot in &mut threads[..2] {
        let t = *slot.insert(running_at(l.client, client)?);
        let sent = channel::send(
            t,
            Via::Channel(l.channel),
            Desc::from_send(0).expect("a send"),
            &[],
        );
        check(sent == Ok(None), "the request did not queue")?;
    }
    let r = *threads[2].insert(thread_at(l.service, base)?);
    thread::start(r).map_err(|_| "a thread did not start")?;
    pick(r)?;
    channel::receive(r, l.channel, false).map_err(|_| "the first receive failed")?;
    // SAFETY: the test holds the thread, which does not run.
    let token = unsafe { r.as_ref() }.regs.x[11];
    // SAFETY: as above.
    unsafe {
        let x = &mut (*r.as_ptr()).regs.x;
        x[0] = token;
        x[1] = 0;
        x[10] = l.handle.0;
    }
    syscall::dispatch(r, Call::ReplyReceive.number());
    // SAFETY: as above.
    let r = unsafe { r.as_ref() };
    check(
        r.regs.x[0] == 0 && r.regs.x[11] != token && r.regs.x[11] != 0,
        "reply_receive did not take the second request",
    )?;
    Ok(r.regs.x[1])
}

/// What `receive` tells of a request (spec 6.6): bits 32-37 of x1 hold the
/// lower of the client's effective priority at the meeting and the ceiling
/// of the receiver's process, on each way a request reaches a receiver (from
/// the queue, to a waiting receiver on the fast path and on the slow path,
/// and the second half of `reply_receive`), whatever the receiver's base,
/// and the base stays as it was. A client raised in the queue tells the new
/// level, a request in a wait channel tells its level too, and the reply to
/// the client tells none.
pub fn a_request_tells_its_level(_: &Boot) -> Result<(), &'static str> {
    let told = |level: u8| u64::from(level) << abi::LEVEL_SHIFT;
    // The receiver's base is 32, above its clients, and its ceiling 40.
    for lends in [true, false] {
        with_lent(40, 20, lends, |l, t| {
            let x1 = level_from_the_queue(l, t, 32, 28, None)?;
            check(
                x1 == told(28),
                "a request from the queue told another level",
            )
        })?;
        with_lent(40, 20, lends, |l, t| {
            let x1 = level_at_the_meeting(l, t, 32, 28, false)?;
            check(
                x1 == told(28),
                "a request that met a waiting receiver told another level",
            )
        })?;
        with_lent(40, 20, lends, |l, t| {
            let x1 = level_at_the_meeting(l, t, 32, 28, true)?;
            check(
                x1 == told(28),
                "a request of the slow path told another level",
            )
        })?;
        with_lent(40, 20, lends, |l, t| {
            let x1 = level_after_reply_receive(l, t, 32, 28)?;
            check(
                x1 == told(28),
                "reply_receive took a request that told another level",
            )
        })?;
    }
    // A client above the receiver's ceiling tells the ceiling.
    with_lent(40, 20, true, |l, t| {
        let x1 = level_from_the_queue(l, t, 32, 50, None)?;
        check(
            x1 == told(40),
            "a client at 50 told more than the ceiling 40",
        )
    })?;
    with_lent(40, 20, true, |l, t| {
        let x1 = level_at_the_meeting(l, t, 32, 50, false)?;
        check(
            x1 == told(40),
            "a client at 50 told more than the ceiling 40 at a meeting",
        )
    })?;
    // A client raised while it queued tells the level it has when it is taken.
    with_lent(40, 20, true, |l, t| {
        let x1 = level_from_the_queue(l, t, 32, 28, Some(36))?;
        check(
            x1 == told(36),
            "a client raised in the queue told its old level",
        )
    })?;
    // A receiver of a base below its client, and the client's own base,
    // tell the client's level too.
    with_lent(63, 20, true, |l, t| {
        let x1 = level_from_the_queue(l, t, 5, 28, None)?;
        check(
            x1 == told(28),
            "a receiver below its client told another level",
        )
    })
}

/// The ways a request reaches a receiver in the test below.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Queue,
    Fast,
    Slow,
}

/// x1 of the receiver of `l` that takes, the way `way`, a request of a client
/// at 28 whose budget ends in its send, or ended before it when `before`.
fn level_of_a_client_out_of_budget(
    l: &Lent,
    threads: &mut LentThreads,
    way: Way,
    before: bool,
) -> Result<u64, &'static str> {
    // At a base above the client the receiver takes the fast path whatever the
    // client gives it.
    let r = *threads[1].insert(thread_at(l.service, 32)?);
    if way != Way::Queue {
        thread::start(r).map_err(|_| "a thread did not start")?;
        pick(r)?;
        channel::receive(r, l.channel, true).map_err(|_| "the receiver did not wait")?;
    }
    let t = *threads[0].insert(running_at(l.client, 28)?);
    let b = crate::budget::create(l.client, 0, SERVER_C, 1000 * SERVER_C, 1, 4, None)
        .map_err(|_| "no budget")?;
    let result = (|| {
        crate::budget::bind(t, b).map_err(|_| "the budget did not bind")?;
        spin(2 * SERVER_C);
        if before {
            // SAFETY: the scheduler's threads are alive; `t` runs.
            sched::locked(|k| unsafe { k.s.tick(timer::now()) });
            pick(t)?;
        }
        if way == Way::Slow {
            let above = *threads[2].insert(thread_at(l.client, 60)?);
            thread::start(above).map_err(|_| "a thread did not start")?;
        }
        // The deadline passed while the client spun: the fast path looks at a
        // pending interrupt.
        timer::disarm();
        // SAFETY: the test holds the thread.
        let demoted = || unsafe { t.as_ref() }.sched.is_demoted();
        check(
            demoted() == before,
            "the budget was not as the test wants it before the send",
        )?;
        let sent = channel::send(
            t,
            Via::Channel(l.channel),
            Desc::from_send(0).expect("a send"),
            &[],
        );
        check(
            sent == Ok(if way == Way::Fast { Some(r) } else { None }),
            "the request did not go the way the test built",
        )?;
        check(demoted(), "the budget did not end in the send")?;
        if way == Way::Queue {
            thread::start(r).map_err(|_| "a thread did not start")?;
            pick(r)?;
            channel::receive(r, l.channel, false).map_err(|_| "the receive failed")?;
        }
        // SAFETY: the test holds the thread.
        Ok(unsafe { r.as_ref() }.regs.x[1])
    })();
    // SAFETY: the test's reference goes.
    unsafe { crate::budget::release(b, CAUSE) };
    result
}

/// A client whose budget ends inside its `send` tells the level it sent at
/// (stafeto#1821), on each way a request reaches a receiver: the client gets
/// that level back at its replenishment, and a service that gave the request
/// to a thread of its own has heard of `low` alone. A client that sent with
/// its budget gone tells `low`.
pub fn a_request_whose_send_ends_the_budget_tells_the_level_it_was_sent_at(
    _: &Boot,
) -> Result<(), &'static str> {
    for way in [Way::Queue, Way::Fast, Way::Slow] {
        for (before, level) in [(false, 28u8), (true, 1)] {
            with_lent(40, 20, true, |l, t| {
                let x1 = level_of_a_client_out_of_budget(l, t, way, before)?;
                check(
                    x1 == u64::from(level) << abi::LEVEL_SHIFT,
                    if before {
                        "a request sent at low told another level"
                    } else {
                        "a request whose send ended the budget told another level"
                    },
                )
            })?;
        }
    }
    Ok(())
}

/// The level that a receive of a notification of the slot of label 0 tells:
/// x1 of the receiver, which takes it from the queue or waits for it.
fn level_of_a_notice(
    l: &Lent,
    threads: &mut LentThreads,
    waits: bool,
) -> Result<u64, &'static str> {
    let r = *threads[0].insert(thread_at(l.service, 10)?);
    thread::start(r).map_err(|_| "a thread did not start")?;
    pick(r)?;
    if waits {
        channel::receive(r, l.channel, true).map_err(|_| "the receiver did not wait")?;
        channel::notify(l.channel, 1, CAUSE).map_err(|_| "no notification")?;
    } else {
        channel::notify(l.channel, 1, CAUSE).map_err(|_| "no notification")?;
        channel::receive(r, l.channel, false).map_err(|_| "the receive failed")?;
    }
    // SAFETY: the test holds the thread, which does not run.
    let x = unsafe { r.as_ref() }.regs.x;
    check(
        x[0] == 0
            && Notification::from_words(x[1..12].try_into().expect("x1-x11")).source
                == Source::Unlabeled,
        "the receiver did not take the notification",
    )?;
    Ok(x[1])
}

/// What `receive` tells of a notification (spec 6.6): bits 32-37 of x1 hold
/// the lower of the slot's priority and the ceiling of the receiver's
/// process in a channel that lends, from the queue and to a waiting
/// receiver; 0 in a wait channel. The other bits are the source's.
pub fn a_notification_tells_its_level(_: &Boot) -> Result<(), &'static str> {
    let unlabeled = Source::Unlabeled.code() << abi::SOURCE_SHIFT;
    for waits in [false, true] {
        for (ceiling, slot, lends, level) in [
            (63u8, 20u8, true, 20u8),
            (40, 50, true, 40),
            (63, 20, false, 0),
            (40, 50, false, 0),
        ] {
            with_lent(ceiling, slot, lends, |l, t| {
                let x1 = level_of_a_notice(l, t, waits)?;
                check(
                    x1 == unlabeled | u64::from(level) << abi::LEVEL_SHIFT,
                    "a notification told another level",
                )
            })?;
        }
    }
    Ok(())
}

/// The bits of the level are the kernel's (spec 6.6, 11): `send` and `reply`
/// with a bit of 32-37 in the description fail with INVALID_ARGS and change
/// x0 alone: `send` through a channel of the caller, `reply` with a token
/// that names nothing (the description is checked first).
pub fn a_sent_level_is_refused(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let h = c.created(Call::CreateChannel.number(), &[10, 0])?;
        let result = (|| {
            for bits in [1u64 << 32, 1 << 37, 0x3F << 32, 28 << 32 | 8] {
                c.fails(Call::Send.number(), &[h.0, bits], Error::InvalidArgs)?;
                c.fails(Call::Reply.number(), &[1, bits], Error::InvalidArgs)?;
            }
            Ok(())
        })();
        c.close(h)?;
        result
    })
}

/// The address the tests of lazy objects map at, in the caller's own
/// process (a lazy object maps only into its payer's).
const LAZY_VA: usize = 0x80_0000;

/// mem_create with abi::MEM_LAZY by `c` of `pages` pages: the object, whole
/// at once, and its handle with abi::LAZY_MEMORY_RIGHTS.
fn make_lazy(c: &Caller, pages: u64) -> Result<(Handle, NonNull<Memory>), &'static str> {
    let n = Call::MemCreate.number();
    let args = [pages * PAGE_SIZE, abi::MEM_LAZY];
    let mut got = c.call(n, &args);
    while thread::long(c.thread).is_some() {
        got = c.again(n);
    }
    let mut want = with_marks(&args);
    want[0] = 0;
    want[1] = got[1];
    if got != want || got[1] == 0 {
        kprintln!("mem_create with {args:x?}: x0-x9 are {got:x?}");
        return Err("mem_create of a lazy object failed");
    }
    let h = Handle(got[1]);
    // SAFETY: the caller's process is the test's.
    let m = unsafe { c.process.as_ref() }.lookup(h, abi::LAZY_MEMORY_RIGHTS, Object::memory);
    Ok((
        h,
        m.map_err(|_| "the handle of a lazy object lacks LAZY_MEMORY_RIGHTS")?,
    ))
}

/// The touch of page `va` of the caller's process, as the fault of a
/// thread of it meets it: true when the page has its frame and maps.
fn touch(c: &Caller, va: usize) -> bool {
    obj::serving(obj::ENTRY_LAZY_FAULT);
    let _section = obj::lock();
    process::lazy_fault(c.process, va as u64)
}

/// The frame of page `i` of the lazy object `m`, 0 when it has none.
fn lazy_frame_of(m: NonNull<Memory>, i: usize) -> u64 {
    let _section = obj::lock();
    memory::lazy_frame(m, i)
}

/// mem_commit by `c` of `pages` pages of `h` from page `first`, run to its
/// end: the result words.
fn commit(c: &Caller, h: Handle, first: u64, pages: u64) -> [u64; 10] {
    let n = Call::MemCommit.number();
    let mut got = c.call(n, &[h.0, first * PAGE_SIZE, pages * PAGE_SIZE]);
    while thread::long(c.thread).is_some() {
        got = c.again(n);
    }
    got
}

/// The pages of a lazy object take their frames, and the quota of their
/// payer pays for them, at the touch (kernel decision lazy, 2026-12-21): an
/// object of 600 pages charges the caller the 3 nodes of its list and takes
/// no frame; mapped at once, the first touch of a page charges the caller the
/// page and the tables the mapping needs, and takes the page and the root
/// and leaf of the list; a touch of another page in the same leaf charges one
/// page and takes one; a touch of a page that has its frame, or that another
/// touch mapped, charges nothing; a page in another leaf takes the leaf too.
/// What the pages of the object cost goes back when it goes.
pub fn a_lazy_page_takes_its_frame_and_its_charge_at_the_touch(
    _: &Boot,
) -> Result<(), &'static str> {
    let objects = memory::in_use();
    with_caller(|c| {
        // A first object leaves a free place in the pool of its kind.
        let (h0, _) = make_lazy(c, 1)?;
        c.close(h0)?;
        cleanup::drain();
        let (used0, free0) = (process::quota(c.process).used(), phys::free_frames());
        let (h, m) = make_lazy(c, 600)?;
        check(
            process::quota(c.process).used() - used0 == 3 * PAGE_SIZE
                && free0 - phys::free_frames() == 0,
            "a lazy object did not charge its nodes alone, or took a frame at its making",
        )?;
        check(
            memory::is_lazy(m)
                && memory::payer(m) == c.process
                && memory::info(m)
                    == MemoryInfo {
                        size: 600 * PAGE_SIZE,
                        pages: 0,
                        mappings: 0,
                        refs: 1,
                    },
            "the lazy object is not as made",
        )?;
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        let (used1, free1) = (process::quota(c.process).used(), phys::free_frames());
        map_whole(c, own, h, 600, LAZY_VA, Access::ReadWrite)?;
        check(
            !mapped(c.process, LAZY_VA) && memory::info(m).mappings == 1,
            "mem_map of a lazy object mapped a page",
        )?;
        // The first touch: the page, and the tables of the range.
        let (used2, free2) = (process::quota(c.process).used(), phys::free_frames());
        check(
            touch(c, LAZY_VA + 5 * PAGE + 8),
            "the first touch did not resolve",
        )?;
        let (used3, free3) = (process::quota(c.process).used(), phys::free_frames());
        let tables = free2 - free3 - 3;
        check(
            used3 - used2 == (1 + tables) * PAGE_SIZE && tables > 0,
            "the first touch did not charge the page and the tables",
        )?;
        check(
            mapped(c.process, LAZY_VA + 5 * PAGE)
                && !mapped(c.process, LAZY_VA + 6 * PAGE)
                && memory::info(m).pages == 1
                && lazy_frame_of(m, 5) != 0,
            "the first touch did not map its page alone",
        )?;
        // The next page of the leaf: one page, no table.
        check(
            touch(c, LAZY_VA + 6 * PAGE),
            "the second touch did not resolve",
        )?;
        let (used4, free4) = (process::quota(c.process).used(), phys::free_frames());
        check(
            used4 - used3 == PAGE_SIZE && free3 - free4 == 1,
            "a touch in the same leaf took more than its page",
        )?;
        // A page that has its frame: nothing.
        check(
            touch(c, LAZY_VA + 6 * PAGE + 100),
            "the touch of a mapped page failed",
        )?;
        check(
            process::quota(c.process).used() == used4 && phys::free_frames() == free4,
            "the touch of a mapped page charged or took a frame",
        )?;
        // Another leaf: its node was paid for at the making, so the charge is
        // the frames it took less that node.
        check(
            touch(c, LAZY_VA + 590 * PAGE),
            "the touch in another leaf failed",
        )?;
        let (used5, free5) = (process::quota(c.process).used(), phys::free_frames());
        check(
            free4 - free5 >= 2
                && used5 - used4 == (free4 - free5 - 1) * PAGE_SIZE
                && memory::info(m).pages == 3,
            "a page in another leaf did not charge its page and tables alone",
        )?;
        let tables_all = tables + (free4 - free5) - 2;
        // Outside the mapping, and below it: no resolution.
        check(
            !touch(c, LAZY_VA + 600 * PAGE) && !touch(c, LAZY_VA - PAGE),
            "a touch outside the mapping resolved",
        )?;
        // All of it goes back but the tables and the table of mappings.
        unmap_whole(c, own, 600, LAZY_VA)?;
        check(
            !mapped(c.process, LAZY_VA + 5 * PAGE) && memory::info(m).pages == 3,
            "mem_unmap left a page mapped or lost a frame",
        )?;
        c.close(own)?;
        c.close(h)?;
        cleanup::drain();
        check(
            process::quota(c.process).used() == used2 - 3 * PAGE_SIZE + tables_all * PAGE_SIZE
                && phys::free_frames() == free2 - tables_all,
            "the object did not give back its pages and nodes with its place",
        )?;
        let _ = (used1, free1, used0, free0);
        Ok(())
    })?;
    check(
        memory::in_use() == objects,
        "a lazy object of the test stayed in its pool",
    )
}

/// A touch the quota cannot pay for is left to the fault (kernel decision
/// lazy, 2026-12-21): with no byte left in the caller's quota, the touch of
/// a page of a lazy object, which has no frame, does not resolve, takes no
/// frame, charges nothing and maps nothing; with the price of the page and
/// of its tables left, it resolves. A page that has its frame maps again
/// with the quota spent, since it costs nothing.
pub fn a_touch_with_the_quota_spent_is_left_to_the_fault(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        // A first object leaves a free place in the pool of its kind.
        let (h0, _) = make_lazy(c, 1)?;
        c.close(h0)?;
        cleanup::drain();
        let (h, m) = make_lazy(c, 8)?;
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        map_whole(c, own, h, 8, LAZY_VA, Access::ReadWrite)?;
        let free = phys::free_frames();
        with_quota_left(c, 0, || {
            let inside = process::quota(c.process).used();
            check(!touch(c, LAZY_VA), "a touch resolved with no quota left")?;
            check(
                process::quota(c.process).used() == inside
                    && phys::free_frames() == free
                    && memory::info(m).pages == 0
                    && !mapped(c.process, LAZY_VA),
                "a touch that failed charged, took a frame or mapped",
            )
        })?;
        // The page and the three tables a first page takes.
        with_quota_left(c, 4 * PAGE_SIZE, || {
            check(
                touch(c, LAZY_VA),
                "a touch with the price left did not resolve",
            )
        })?;
        // The page has its frame; unmap it and map it again, with nothing left.
        unmap_whole(c, own, 8, LAZY_VA)?;
        check(!mapped(c.process, LAZY_VA), "unmap left the page mapped")?;
        map_whole(c, own, h, 8, LAZY_VA, Access::ReadWrite)?;
        with_quota_left(c, 0, || {
            check(
                touch(c, LAZY_VA),
                "a page that has its frame did not map again with the quota spent",
            )?;
            check(
                !touch(c, LAZY_VA + PAGE),
                "a page with no frame resolved with the quota spent",
            )
        })?;
        unmap_whole(c, own, 8, LAZY_VA)?;
        c.close(own)?;
        c.close(h)?;
        cleanup::drain();
        Ok(())
    })
}

/// A touch whose page the quota pays for and whose tables it cannot pay for keeps the page (kernel
/// decision lazy, 2026-12-21): `place` gave the page its frame and the charge stays with it, the
/// touch fails and maps nothing; once the quota is back a touch finds the frame, charges the page
/// no second time and pays the tables alone.
pub fn a_touch_that_fails_after_its_page_was_placed_keeps_the_page_and_its_charge(
    _: &Boot,
) -> Result<(), &'static str> {
    with_caller(|c| {
        let (h0, _) = make_lazy(c, 1)?;
        c.close(h0)?;
        cleanup::drain();
        let (h, m) = make_lazy(c, 8)?;
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        map_whole(c, own, h, 8, LAZY_VA, Access::ReadWrite)?;
        let before = process::quota(c.process).used();
        // The price of the page, and none of the three tables it needs.
        with_quota_left(c, PAGE_SIZE, || {
            check(
                !touch(c, LAZY_VA),
                "a touch resolved without the price of its tables",
            )
        })?;
        check(
            lazy_frame_of(m, 0) != 0 && !mapped(c.process, LAZY_VA),
            "the page lost its frame, or a failed touch mapped it",
        )?;
        let kept = process::quota(c.process).used() - before;
        check(
            kept == PAGE_SIZE,
            "the charge of the placed page did not stay",
        )?;
        check(touch(c, LAZY_VA), "the second touch did not resolve")?;
        check(
            process::quota(c.process).used() - before == kept + 3 * PAGE_SIZE,
            "the second touch charged the page again, or not its three tables",
        )?;
        unmap_whole(c, own, 8, LAZY_VA)?;
        c.close(own)?;
        c.close(h)?;
        cleanup::drain();
        Ok(())
    })
}

/// A lazy object stays with its payer and never runs (kernel decision lazy,
/// 2026-12-21): its handle carries abi::LAZY_MEMORY_RIGHTS, so a mapping RX
/// is ACCESS_DENIED and the handle travels (TRANSFER); mem_map of
/// it into another process is INVALID_ARGS and maps nothing; a lazy object
/// with another flag, with a size past a gigabyte or of no page is refused,
/// and dma_pin refuses it. A lazy object of one page has no node: its
/// charge is nothing and its frame comes at the touch.
pub fn a_lazy_object_stays_with_its_payer_and_never_runs(_: &Boot) -> Result<(), &'static str> {
    with_caller(|c| {
        let n = Call::MemCreate.number();
        for flags in [
            abi::MEM_LAZY | abi::MEM_CONTIGUOUS,
            abi::MEM_LAZY | abi::MEM_UNCACHED,
            abi::MEM_LAZY | 8,
        ] {
            c.fails(n, &[PAGE_SIZE, flags], Error::InvalidArgs)?;
        }
        c.fails(n, &[0, abi::MEM_LAZY], Error::InvalidArgs)?;
        c.fails(
            n,
            &[abi::MAX_MEMORY + PAGE_SIZE, abi::MEM_LAZY],
            Error::InvalidArgs,
        )?;
        // A first object leaves a free place in the pool of its kind.
        let (h0, _) = make_lazy(c, 1)?;
        c.close(h0)?;
        cleanup::drain();
        let (used, free) = (process::quota(c.process).used(), phys::free_frames());
        let (h, m) = make_lazy(c, 1)?;
        check(
            process::quota(c.process).used() == used
                && free == phys::free_frames()
                && memory::info(m).pages == 0,
            "a lazy object of one page took a frame or charged a node",
        )?;
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        let (other, oh) = target_of(c)?;
        let map = Call::MemMap.number();
        let rx = [
            own.0,
            h.0,
            0,
            PAGE_SIZE,
            LAZY_VA as u64,
            Access::ReadExec.raw(),
        ];
        c.fails(map, &rx, Error::AccessDenied)?;
        let elsewhere = [
            oh.0,
            h.0,
            0,
            PAGE_SIZE,
            LAZY_VA as u64,
            Access::ReadWrite.raw(),
        ];
        c.fails(map, &elsewhere, Error::InvalidArgs)?;
        check(
            process::mapping(other, LAZY_VA, 1).is_none() && memory::info(m).mappings == 0,
            "a lazy object mapped into another process",
        )?;
        // SAFETY: the caller's process is the test's.
        let rights = unsafe { c.process.as_ref() }
            .lookup_with_rights(h, Rights::NONE, Object::memory)
            .map(|(_, r)| r);
        check(
            rights.is_ok_and(|r| {
                r.contains(Rights::TRANSFER)
                    && !r.contains(Rights::MAP_EXEC)
                    && r.contains(Rights::MAP_WRITE)
            }),
            "the handle of a lazy object lacks TRANSFER or can map RX",
        )?;
        c.close(oh)?;
        release_target(other);
        c.close(own)?;
        c.close(h)?;
        cleanup::drain();
        Ok(())
    })
}

/// mem_commit takes the frames of a range at once and charges them whole
/// (kernel decision lazy, 2026-12-21): of a lazy object of 40 pages, one
/// touched, a commit of 20 pages from page 10 takes 20 frames, charges 20
/// pages and counts them in the object; a commit of all 40 pages charges
/// 20 more and takes them, the pages that had their frames costing nothing;
/// one more commit changes nothing. A commit that the quota cannot pay for
/// is NO_MEMORY and takes nothing, and a range that is not whole pages,
/// is empty or lies past the object, an object that is not lazy, and a
/// handle without MAP_WRITE are refused.
pub fn mem_commit_takes_the_missing_pages_and_charges_them_whole(
    _: &Boot,
) -> Result<(), &'static str> {
    with_caller(|c| {
        let n = Call::MemCommit.number();
        let (h, m) = make_lazy(c, 40)?;
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        map_whole(c, own, h, 40, LAZY_VA, Access::ReadWrite)?;
        check(touch(c, LAZY_VA + 12 * PAGE), "the touch did not resolve")?;
        let (used, free) = (process::quota(c.process).used(), phys::free_frames());
        // 20 pages from page 10: page 12 has its frame.
        let got = commit(c, h, 10, 20);
        let mut want = with_marks(&[h.0, 10 * PAGE_SIZE, 20 * PAGE_SIZE]);
        want[0] = 0;
        check(got == want, "mem_commit did not end with 0 in x0 alone")?;
        let (used1, free1) = (process::quota(c.process).used(), phys::free_frames());
        check(
            used1 - used == 19 * PAGE_SIZE && free - free1 == 19 && memory::info(m).pages == 20,
            "mem_commit did not charge and take the 19 missing pages",
        )?;
        for i in 10..30 {
            check(lazy_frame_of(m, i) != 0, "a page of the range has no frame")?;
        }
        check(
            lazy_frame_of(m, 9) == 0 && lazy_frame_of(m, 30) == 0,
            "a page outside the range has one",
        )?;
        // The whole object: the pages that have their frames cost nothing.
        let got = commit(c, h, 0, 40);
        check(got[0] == 0, "the commit of the whole object failed")?;
        check(
            process::quota(c.process).used() - used1 == 20 * PAGE_SIZE
                && free1 - phys::free_frames() >= 20
                && memory::info(m).pages == 40,
            "the second commit did not charge the 20 pages that were missing",
        )?;
        let (used2, free2) = (process::quota(c.process).used(), phys::free_frames());
        check(
            commit(c, h, 0, 40)[0] == 0,
            "a commit of present pages failed",
        )?;
        check(
            process::quota(c.process).used() == used2 && phys::free_frames() == free2,
            "a commit of pages that have their frames charged or took a frame",
        )?;
        // The checks.
        let bad = |args: [u64; 3], e: Error| c.fails(n, &args, e);
        bad([h.0, 1, PAGE_SIZE], Error::InvalidArgs)?;
        bad([h.0, 0, 0], Error::InvalidArgs)?;
        bad([h.0, 0, PAGE_SIZE + 1], Error::InvalidArgs)?;
        bad([h.0, 39 * PAGE_SIZE, 2 * PAGE_SIZE], Error::InvalidArgs)?;
        bad(
            [h.0, u64::MAX - PAGE_SIZE + 1, PAGE_SIZE],
            Error::InvalidArgs,
        )?;
        bad([0xDEAD, 0, PAGE_SIZE], Error::BadHandle)?;
        let (eager, _) = make_memory(c, 1)?;
        bad([eager.0, 0, PAGE_SIZE], Error::InvalidArgs)?;
        let narrow = c.created(
            Call::HandleDuplicate.number(),
            &[h.0, u64::from(Rights::MAP_READ.0), 0, 0],
        )?;
        bad([narrow.0, 0, PAGE_SIZE], Error::AccessDenied)?;
        c.close(narrow)?;
        c.close(eager)?;
        c.close(own)?;
        c.close(h)?;
        cleanup::drain();
        Ok(())
    })?;
    with_caller(|c| {
        // A commit the quota cannot pay for takes nothing.
        let (h, m) = make_lazy(c, 40)?;
        let (used, free) = (process::quota(c.process).used(), phys::free_frames());
        with_quota_left(c, 39 * PAGE_SIZE, || {
            check(
                commit(c, h, 0, 40)[0] == Error::NoMemory.code(),
                "a commit over the quota did not fail with NO_MEMORY",
            )
        })?;
        check(
            process::quota(c.process).used() == used
                && phys::free_frames() == free
                && memory::info(m).pages == 0
                && thread::long(c.thread).is_none(),
            "a commit that failed charged, took a frame or left its long call",
        )?;
        with_quota_left(c, 40 * PAGE_SIZE, || {
            check(commit(c, h, 0, 40)[0] == 0, "a commit that fits failed")
        })?;
        c.close(h)?;
        cleanup::drain();
        Ok(())
    })
}

/// A mem_commit that stops midway gives back what it did not take (kernel
/// decision lazy, 2026-12-21): with an interrupt pending all along, the
/// entries of a commit of 30 pages take one frame each; the thread's next
/// call, another one, gives the long call up, and the caller's quota is
/// charged for the pages taken alone, 3 here, and the object counts them.
pub fn an_abandoned_commit_gives_back_the_pages_it_did_not_take(
    _: &Boot,
) -> Result<(), &'static str> {
    with_caller(|c| {
        let (h, m) = make_lazy(c, 30)?;
        let used = process::quota(c.process).used();
        with_interrupt_pending(|| {
            let n = Call::MemCommit.number();
            c.call(n, &[h.0, 0, 30 * PAGE_SIZE]);
            check(
                thread::long(c.thread).is_some(),
                "mem_commit did not stop after a portion",
            )?;
            c.again(n);
            c.again(n);
            c.again(Call::ClockNow.number());
            check(
                thread::long(c.thread).is_none(),
                "another call did not give the long call up",
            )
        })?;
        let taken = memory::info(m).pages;
        check(
            (1..30).contains(&taken)
                && process::quota(c.process).used() - used == taken * PAGE_SIZE,
            "an abandoned commit kept a charge for pages it did not take",
        )?;
        check(
            memory::info(m).refs == 1,
            "an abandoned commit kept its reference",
        )?;
        c.close(h)?;
        cleanup::drain();
        Ok(())
    })
}

/// mem_protect and mem_unmap skip the pages of a lazy mapping that have no
/// frame, and a page touched later takes the access the mapping has then
/// (kernel decision lazy, 2026-12-21): of 20 pages with 3 touched, a
/// protect to R makes the 3 pages and the pages touched afterwards read-only
/// (their descriptors carry no write permission), a protect to None leaves
/// no page that resolves a touch, a protect back to RW lets pages take
/// frames again, and an unmap of the middle leaves the pages on either side
/// whole.
pub fn protect_and_unmap_skip_the_lazy_pages_that_have_no_frame(
    _: &Boot,
) -> Result<(), &'static str> {
    const PAGES: u64 = 20;
    with_caller(|c| {
        let (h, m) = make_lazy(c, PAGES)?;
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        map_whole(c, own, h, PAGES, LAZY_VA, Access::ReadWrite)?;
        for i in [2usize, 7, 15] {
            check(touch(c, LAZY_VA + i * PAGE), "the touch did not resolve")?;
        }
        let writable = |i: usize| {
            process::translate(c.process, LAZY_VA + i * PAGE)
                .is_some_and(|(_, d)| d & (1 << 7) == 0)
        };
        let protect = |a: Access| {
            let n = Call::MemProtect.number();
            let args = [own.0, LAZY_VA as u64, PAGES * PAGE_SIZE, a.raw()];
            let mut got = c.call(n, &args);
            while thread::long(c.thread).is_some() {
                got = c.again(n);
            }
            check(got[0] == 0, "mem_protect of a lazy mapping failed")
        };
        check(
            writable(2) && writable(15),
            "a touched page is not writable",
        )?;
        protect(Access::Read)?;
        check(
            !writable(2) && !writable(7) && !writable(15),
            "protect to R left a page writable",
        )?;
        check(
            touch(c, LAZY_VA + 3 * PAGE),
            "a touch after protect to R failed",
        )?;
        check(
            mapped(c.process, LAZY_VA + 3 * PAGE) && !writable(3),
            "a page touched after protect to R is writable or unmapped",
        )?;
        protect(Access::None)?;
        check(
            !touch(c, LAZY_VA + 4 * PAGE) && memory::info(m).pages == 4,
            "a touch resolved in a mapping with no access",
        )?;
        protect(Access::ReadWrite)?;
        check(
            touch(c, LAZY_VA + 4 * PAGE) && writable(4),
            "a touch after protect to RW failed",
        )?;
        // The middle goes; the edges stay with their frames.
        let n = Call::MemUnmap.number();
        let mut got = c.call(n, &[own.0, (LAZY_VA + 5 * PAGE) as u64, 10 * PAGE_SIZE]);
        while thread::long(c.thread).is_some() {
            got = c.again(n);
        }
        check(
            got[0] == 0,
            "mem_unmap of the middle of a lazy mapping failed",
        )?;
        check(
            mapped(c.process, LAZY_VA + 4 * PAGE)
                && !mapped(c.process, LAZY_VA + 7 * PAGE)
                && mapped(c.process, LAZY_VA + 15 * PAGE)
                && !touch(c, LAZY_VA + 8 * PAGE)
                && memory::info(m).pages == 5,
            "the unmap of the middle changed the edges or let a touch through",
        )?;
        unmap_whole(c, own, 5, LAZY_VA)?;
        unmap_whole(c, own, 5, LAZY_VA + 15 * PAGE)?;
        c.close(own)?;
        c.close(h)?;
        cleanup::drain();
        Ok(())
    })
}

/// A lazy object goes whole with the frames it took, in portions (kernel
/// decision lazy, 2026-12-21): one of 262 144 pages (a gigabyte) with a page
/// in each of four leaves is closed; the portions give the frames of the
/// pages and of the nodes back, each at most FRAMES_PER_SECTION, and the
/// payer's quota and the free frames are as before the touches and the
/// object: the charge of its nodes (513 pages) comes back with it.
pub fn a_sparse_lazy_object_goes_in_bounded_portions(_: &Boot) -> Result<(), &'static str> {
    const PAGES: u64 = 262_144;
    let objects = memory::in_use();
    with_caller(|c| {
        let pool = {
            // A first object leaves a page in the pool of its kind.
            let (h, _) = make_lazy(c, 1)?;
            c.close(h)?;
            cleanup::drain();
            process::quota(c.process).used()
        };
        let free0 = phys::free_frames();
        let (h, m) = make_lazy(c, PAGES)?;
        check(
            process::quota(c.process).used() - pool == 513 * PAGE_SIZE,
            "a lazy object of a gigabyte did not charge 513 nodes",
        )?;
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        // A mapping of three pages far apart cannot be made of one object; map
        // the first 8 pages and fill the rest through mem_commit ranges.
        map_whole(c, own, h, 8, LAZY_VA, Access::ReadWrite)?;
        check(touch(c, LAZY_VA + PAGE), "the touch did not resolve")?;
        let n = Call::MemCommit.number();
        for first in [1000u64, 100_000, 262_143] {
            let mut got = c.call(n, &[h.0, first * PAGE_SIZE, PAGE_SIZE]);
            while thread::long(c.thread).is_some() {
                got = c.again(n);
            }
            check(got[0] == 0, "mem_commit of a far page failed")?;
        }
        check(memory::info(m).pages == 4, "the far pages have no frames")?;
        unmap_whole(c, own, 8, LAZY_VA)?;
        c.close(own)?;
        c.close(h)?;
        cleanup::drain();
        let tables = free0 - phys::free_frames();
        check(
            process::quota(c.process).used() - pool == tables * PAGE_SIZE,
            "the quota did not come back but for the tables",
        )?;
        check(tables <= 4, "frames stayed with the object")
    })?;
    check(
        memory::in_use() == objects,
        "the lazy object stayed in its pool",
    )
}

/// The pages that have frames have descriptors, so that no touch of them enters
/// the kernel (kernel decision lazy, 2026-12-21): of a lazy object of 16 pages
/// mapped at once, a mem_commit of pages 2 to 5 maps the four, the count of
/// touches that entered the kernel stays 0 (`memory::faults`), and the pages
/// outside the range do not translate; after an unmap, a new mem_map of the
/// object maps the pages that have frames and no others. A commit whose tables
/// the quota cannot pay for ends with NO_MEMORY, and the page keeps its frame.
pub fn committed_pages_have_descriptors_and_no_touch_enters_the_kernel(
    _: &Boot,
) -> Result<(), &'static str> {
    with_caller(|c| {
        let (h0, _) = make_lazy(c, 1)?;
        c.close(h0)?;
        cleanup::drain();
        let (h, m) = make_lazy(c, 16)?;
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        map_whole(c, own, h, 16, LAZY_VA, Access::ReadWrite)?;
        check(commit(c, h, 2, 4)[0] == 0, "the commit failed")?;
        for i in 0..16 {
            let want = (2..6).contains(&i);
            check(
                mapped(c.process, LAZY_VA + i * PAGE) == want,
                "a committed page has no descriptor, or another has one",
            )?;
        }
        check(memory::faults(m) == 0, "a commit counted a touch")?;
        unmap_whole(c, own, 16, LAZY_VA)?;
        map_whole(c, own, h, 16, LAZY_VA, Access::ReadWrite)?;
        for i in 0..16 {
            check(
                mapped(c.process, LAZY_VA + i * PAGE) == (2..6).contains(&i),
                "mem_map did not map the pages that have frames alone",
            )?;
        }
        check(touch(c, LAZY_VA + 9 * PAGE), "a touch did not resolve")?;
        check(memory::faults(m) == 1, "a touch was not counted once")?;
        unmap_whole(c, own, 16, LAZY_VA)?;
        c.close(own)?;
        c.close(h)?;
        cleanup::drain();
        Ok(())
    })?;
    // A table the quota cannot pay for: the page keeps its frame and charge.
    with_caller(|c| {
        let (h0, _) = make_lazy(c, 1)?;
        c.close(h0)?;
        cleanup::drain();
        let (h, m) = make_lazy(c, 16)?;
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        map_whole(c, own, h, 16, LAZY_VA, Access::ReadWrite)?;
        with_quota_left(c, 2 * PAGE_SIZE, || {
            check(
                commit(c, h, 0, 1)[0] == Error::NoMemory.code(),
                "a commit with no room for the tables did not fail with NO_MEMORY",
            )?;
            check(
                memory::info(m).pages == 1 && thread::long(c.thread).is_none(),
                "the page lost its frame, or the call stayed",
            )
        })?;
        check(
            touch(c, LAZY_VA),
            "the page did not map once the quota was back",
        )?;
        unmap_whole(c, own, 16, LAZY_VA)?;
        c.close(own)?;
        c.close(h)?;
        cleanup::drain();
        Ok(())
    })
}

/// A touch while another call works on the mapping, and the arguments of
/// MEMORY_PRESENT (kernel decision lazy, 2026-12-21): with an interrupt
/// pending, a mem_protect of the mapping stops after its first entry, the
/// mapping is busy with it, and a touch of a page takes its frame with the new
/// access, where a touch in a mapping busy with an unmap resolves nothing; the
/// protect ends and the page has that access. MEMORY_PRESENT refuses a count
/// of 0 or past 64, a range past the object, a caller with no message buffer,
/// an object that is not lazy and a reserved x2.
pub fn a_touch_during_a_protect_resolves_and_present_checks_its_arguments(
    _: &Boot,
) -> Result<(), &'static str> {
    with_caller(|c| {
        let (h0, _) = make_lazy(c, 1)?;
        c.close(h0)?;
        cleanup::drain();
        let (h, m) = make_lazy(c, 40)?;
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        map_whole(c, own, h, 40, LAZY_VA, Access::ReadWrite)?;
        check(touch(c, LAZY_VA), "the first touch did not resolve")?;
        let n = Call::MemProtect.number();
        let args = [own.0, LAZY_VA as u64, 40 * PAGE_SIZE, Access::Read.raw()];
        with_interrupt_pending(|| {
            c.call(n, &args);
            check(thread::long(c.thread).is_some(), "mem_protect did not stop")?;
            check(
                touch(c, LAZY_VA + 30 * PAGE),
                "a touch during a protect did not resolve",
            )?;
            check(
                memory::info(m).pages == 2,
                "the touch during a protect took no frame",
            )
        })?;
        let mut got = c.again(n);
        while thread::long(c.thread).is_some() {
            got = c.again(n);
        }
        check(got[0] == 0, "mem_protect did not end")?;
        let writable = |i: usize| {
            process::translate(c.process, LAZY_VA + i * PAGE)
                .is_some_and(|(_, d)| d & (1 << 7) == 0)
        };
        check(
            mapped(c.process, LAZY_VA + 30 * PAGE) && !writable(30) && !writable(0),
            "a page does not have the access of the protect",
        )?;
        // MEMORY_PRESENT.
        let info = Call::ObjectInfo.number();
        let (eager, _) = make_memory(c, 1)?;
        for args in [
            [h.0, abi::INFO_MEMORY_PRESENT, 0, 0, 0],
            [h.0, abi::INFO_MEMORY_PRESENT, 0, 0, 65],
            [h.0, abi::INFO_MEMORY_PRESENT, 0, 39, 2],
            [h.0, abi::INFO_MEMORY_PRESENT, 0, u64::MAX, 2],
            [h.0, abi::INFO_MEMORY_PRESENT, 1, 0, 1],
            [eager.0, abi::INFO_MEMORY_PRESENT, 0, 0, 1],
            // A caller with no message buffer.
            [h.0, abi::INFO_MEMORY_PRESENT, 0, 0, 1],
        ] {
            c.fails(info, &args, Error::InvalidArgs)?;
        }
        c.close(eager)?;
        unmap_whole(c, own, 40, LAZY_VA)?;
        c.close(own)?;
        c.close(h)?;
        cleanup::drain();
        Ok(())
    })
}

/// A mem_map of a lazy object that runs out of quota in the middle of a portion
/// leaves no descriptor behind (kernel decision lazy, 2026-12-21): of an object
/// of 16 pages whose frames are all taken, mapped across the boundary of two
/// tables 4 pages into its first portion of process::LAZY_PORTION pages, with
/// the table of the first side there and no byte of quota for the second, the
/// call fails with NO_MEMORY, none of the 16 pages translates (the 4 it mapped
/// went), and no mapping stays. The object and the page of the
/// first mapping go; a mapping of other pages over the same range then succeeds,
/// and its pages are its own.
pub fn a_map_that_runs_out_of_quota_mid_portion_leaves_no_descriptor(
    _: &Boot,
) -> Result<(), &'static str> {
    with_caller(|c| {
        let (h0, _) = make_lazy(c, 1)?;
        c.close(h0)?;
        cleanup::drain();
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        // The table of the first half of the range.
        let (anchor, _) = make_memory(c, 1)?;
        map_whole(c, own, anchor, 1, LAZY_VA, Access::ReadWrite)?;
        let va = LAZY_VA + 0x20_0000 - 4 * PAGE;
        let (h, m) = make_lazy(c, 16)?;
        check(commit(c, h, 0, 16)[0] == 0, "the commit failed")?;
        let n = Call::MemMap.number();
        let args = [
            own.0,
            h.0,
            0,
            16 * PAGE_SIZE,
            va as u64,
            Access::ReadWrite.raw(),
        ];
        with_quota_left(c, 0, || {
            let mut got = c.call(n, &args);
            while thread::long(c.thread).is_some() {
                got = c.again(n);
            }
            check(
                got[0] == Error::NoMemory.code(),
                "the map with no quota for a table did not fail with NO_MEMORY",
            )?;
            for i in 0..16 {
                check(
                    !mapped(c.process, va + i * PAGE),
                    "a page of a failed map stayed mapped",
                )?;
            }
            check(
                process::mapping(c.process, va, 16).is_none() && memory::info(m).mappings == 0,
                "an entry of a failed map stayed",
            )
        })?;
        // The object goes with its frames; the range is free for others.
        c.close(h)?;
        cleanup::drain();
        let (other, _) = make_memory(c, 16)?;
        map_whole(c, own, other, 16, va, Access::ReadWrite)?;
        check(
            (0..16).all(|i| mapped(c.process, va + i * PAGE)),
            "the pages of the second map are not mapped",
        )?;
        unmap_whole(c, own, 16, va)?;
        unmap_whole(c, own, 1, LAZY_VA)?;
        c.close(other)?;
        c.close(anchor)?;
        c.close(own)?;
        cleanup::drain();
        Ok(())
    })
}

/// Another process maps a lazy object read-only and never makes a frame
/// (kernel decision lazy, 2026-12-21, the fork of a lazy stack): of an object of
/// 16 pages with 4 frames, a mapping RW into a second process is INVALID_ARGS,
/// a mapping R shows the 4 pages that have frames and no other, a touch of
/// another page there takes no frame, charges neither process and maps nothing,
/// and the payer's own touches go on as before; the object, with the foreign
/// mapping, goes whole.
pub fn a_foreign_read_of_a_lazy_page_with_no_frame_faults_and_charges_nothing(
    _: &Boot,
) -> Result<(), &'static str> {
    with_caller(|c| {
        let (h0, _) = make_lazy(c, 1)?;
        c.close(h0)?;
        cleanup::drain();
        let (h, m) = make_lazy(c, 16)?;
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        map_whole(c, own, h, 16, LAZY_VA, Access::ReadWrite)?;
        check(commit(c, h, 2, 4)[0] == 0, "the commit failed")?;
        let (other, oh) = target_of(c)?;
        let map = Call::MemMap.number();
        let rw = [
            oh.0,
            h.0,
            0,
            16 * PAGE_SIZE,
            LAZY_VA as u64,
            Access::ReadWrite.raw(),
        ];
        c.fails(map, &rw, Error::InvalidArgs)?;
        map_whole(c, oh, h, 16, LAZY_VA, Access::Read)?;
        for i in 0..16 {
            check(
                mapped(other, LAZY_VA + i * PAGE) == (2..6).contains(&i),
                "the foreign mapping does not show the pages that have frames alone",
            )?;
        }
        let (used, used_other, frames) = (
            process::quota(c.process).used(),
            process::quota(other).used(),
            memory::info(m).pages,
        );
        let free = phys::free_frames();
        let faulted = {
            let _section = obj::lock();
            process::lazy_fault(other, (LAZY_VA + 9 * PAGE) as u64)
        };
        check(
            !faulted
                && process::quota(c.process).used() == used
                && process::quota(other).used() == used_other
                && memory::info(m).pages == frames
                && phys::free_frames() == free
                && !mapped(other, LAZY_VA + 9 * PAGE),
            "a foreign touch took a frame, charged or mapped",
        )?;
        check(
            touch(c, LAZY_VA + 9 * PAGE),
            "the payer's own touch did not resolve",
        )?;
        // The foreign mapping stays read-only whatever the handle allows: a
        // mem_protect to write is refused, and no foreign page is writable.
        let protect = [
            oh.0,
            LAZY_VA as u64,
            16 * PAGE_SIZE,
            Access::ReadWrite.raw(),
        ];
        c.fails(Call::MemProtect.number(), &protect, Error::AccessDenied)?;
        check(
            (2..6).all(|i| {
                process::translate(other, LAZY_VA + i * PAGE)
                    .is_some_and(|(_, d)| d & (1 << 7) != 0)
            }),
            "a foreign page of a lazy object is writable",
        )?;
        c.close(oh)?;
        release_target(other);
        unmap_whole(c, own, 16, LAZY_VA)?;
        c.close(own)?;
        c.close(h)?;
        cleanup::drain();
        Ok(())
    })
}

// The support of the two-CPU tests of lazy touches (ktest::el0, `Race`).

/// One step of the script that a reference run replays (`lazy_reference`):
/// a touch of a page, a mem_unmap, a mem_protect to Read or a mem_commit of
/// `(first page, pages)`.
pub(super) enum LazyOp {
    Touch(usize),
    Unmap(usize, usize),
    Protect(usize, usize),
    Commit(usize, usize),
}

/// What `lazy_race_setup` made in the process of a race: the handle to the
/// process itself (OWNER_RIGHTS, which the teardown of the test closes), the
/// handle to the lazy object and the object.
pub(super) struct LazyRace {
    pub own: Handle,
    pub memory: Handle,
    pub object: NonNull<Memory>,
}

/// A lazy object of `pages` pages in process `p`, mapped whole at `va`
/// with read and write, made for `thread` of `p`, which has not started.
pub(super) fn lazy_race_setup(
    p: NonNull<Process>,
    thread: NonNull<Thread>,
    pages: u64,
    va: usize,
) -> Result<LazyRace, &'static str> {
    let c = Caller { process: p, thread };
    let (memory, object) = make_lazy(&c, pages)?;
    let own = c.insert(Object::Process(p), OWNER_RIGHTS)?;
    map_whole(&c, own, memory, pages, va, Access::ReadWrite)?;
    Ok(LazyRace {
        own,
        memory,
        object,
    })
}

/// Runs `op` in `c` as the call or the touch it names, on the lazy object
/// `h` mapped at `va` of the process behind `own`.
fn lazy_apply(
    c: &Caller,
    own: Handle,
    h: Handle,
    va: usize,
    op: LazyOp,
) -> Result<(), &'static str> {
    let long = |n: u16, args: &[u64]| {
        let mut got = c.call(n, args);
        while thread::long(c.thread).is_some() {
            got = c.again(n);
        }
        check(got[0] == 0, "a call of the reference run failed")
    };
    match op {
        LazyOp::Touch(page) => check(
            touch(c, va + page * PAGE),
            "a touch of the reference run did not resolve",
        ),
        LazyOp::Unmap(first, pages) => long(
            Call::MemUnmap.number(),
            &[own.0, (va + first * PAGE) as u64, (pages * PAGE) as u64],
        ),
        LazyOp::Protect(first, pages) => long(
            Call::MemProtect.number(),
            &[
                own.0,
                (va + first * PAGE) as u64,
                (pages * PAGE) as u64,
                Access::Read.raw(),
            ],
        ),
        LazyOp::Commit(first, pages) => long(
            Call::MemCommit.number(),
            &[h.0, (first * PAGE) as u64, (pages * PAGE) as u64],
        ),
    }
}

/// What the quota of a process pays for the steps of `script` made one after
/// the other, in a process of its own with a lazy object of `pages` pages
/// mapped at `va`: the bytes charged from the mapping to the last step. The
/// steps of a race, made by two threads at once, charge the same.
pub(super) fn lazy_reference(
    pages: u64,
    va: usize,
    script: fn(&mut dyn FnMut(LazyOp)),
) -> Result<u64, &'static str> {
    with_caller(|c| {
        let (h, _) = make_lazy(c, pages)?;
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        // The process of a race has pages mapped, which hold the tables above
        // the leaf tables of the lazy mapping; this one gets a page of its own
        // first, so that the steps pay the same.
        let (page, _) = make_memory(c, 1)?;
        map_whole(c, own, page, 1, USER_VA, Access::ReadWrite)?;
        map_whole(c, own, h, pages, va, Access::ReadWrite)?;
        let before = process::quota(c.process).used();
        let mut result = Ok(());
        script(&mut |op| {
            if result.is_ok() {
                result = lazy_apply(c, own, h, va, op);
            }
        });
        let charged = process::quota(c.process).used().wrapping_sub(before);
        c.close(own)?;
        c.close(page)?;
        c.close(h)?;
        cleanup::drain();
        result.map(|()| charged)
    })
}

/// Gives `pages` frames back to the allocator with a pattern in them, so
/// that a page a later touch takes shows what the kernel left it: a lazy
/// object of a process of its own takes its pages, the test writes the
/// pattern through the linear map, and the object goes.
pub(super) fn lazy_dirty(pages: u64) -> Result<(), &'static str> {
    with_caller(|c| {
        let (h, m) = make_lazy(c, pages)?;
        let own = c.insert(Object::Process(c.process), OWNER_RIGHTS)?;
        map_whole(c, own, h, pages, LAZY_VA, Access::ReadWrite)?;
        for i in 0..pages as usize {
            check(
                touch(c, LAZY_VA + i * PAGE),
                "a touch of a dirty page failed",
            )?;
            let frame = lazy_frame_of(m, i);
            // SAFETY: the frame belongs to the object of this test, and the
            // linear map reaches it; nothing else uses it.
            unsafe {
                core::slice::from_raw_parts_mut(
                    (LINEAR_BASE + frame as usize) as *mut u64,
                    PAGE / 8,
                )
                .fill(0xA5A5_A5A5_A5A5_A5A5);
            }
        }
        unmap_whole(c, own, pages, LAZY_VA)?;
        c.close(own)?;
        c.close(h)?;
        cleanup::drain();
        Ok(())
    })
}
