// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Debug sessions (spec 7.7): the object `debug_attach` makes on a process,
//! through which one holder stops and resumes its threads and hears of their
//! faults. The stop is the gate before EL0 (process::control), with a bit of
//! its own beside suspension. A session keeps one event, and one source of
//! notifications on the holder's channel (spec 6.5): bit
//! abi::DEBUG_BIT_STOPPED says an event waits, abi::DEBUG_BIT_ENDED that the
//! process ended. It lies in the pool of the process that made it, holds the
//! shell of that process and of the debugged one, and holds neither memory
//! nor quota of the debugged process. Closing its handle lets the process
//! go. State is reached under OBJ.
//!
//! Breakpoints in code that several processes share: the debugger makes a
//! copy of the page in its own memory object, writes BRK into it and makes the
//! page of the debugged process alone show the copy (`patch`). The
//! session keeps which address each page of the object shows at; the
//! process keeps the object until its tables are gone (`debug_copy`). A page
//! goes back by `unpatch`, by the unmap or protect of its range and, when
//! the session closes, one in each portion of the cleanup before the gate
//! lifts (`clean`).

use crate::channel::{self, Channel, Owner, Source};
use crate::cleanup::{self, Item};
use crate::memory::{self, Memory};
use crate::object::{Live, Object, Refs};
use crate::process::{self, Process};
use crate::thread::{self, Thread};
use abi::{DEBUG_COPIES, DebugEvent, Error};
use core::ptr::NonNull;
use kcore::PAGE_SIZE;
use kcore::debug::Wait;
use kcore::must::Must;

pub struct Session {
    source: Source,
    /// Its handle, the reference `create` hands out, its slot's while the
    /// slot is queued and a waiting STOP's.
    refs: Refs,
    /// Handles that name it: the last one to go lets the process go.
    handles: u32,
    /// The debugged process, whose shell it holds.
    target: NonNull<Process>,
    /// The process whose pool holds it, and whose shell it holds.
    payer: NonNull<Process>,
    /// The event that waits (`kind` DEBUG_EVENT_NONE: none).
    event: DebugEvent,
    /// abi::DEBUG_RUNNING, DEBUG_STOPPING or DEBUG_STOPPED.
    state: u64,
    /// What the latest STOP that waits looks at; epoch 0 for none, which
    /// RESUME sets: the wait of an earlier STOP ends nothing then.
    wait: Wait,
    /// Stamps the PASS that RESUME gives, and moves on at each STOP, so
    /// that an earlier one is dead.
    stamp: u32,
    /// The number of the thread that runs alone, 0 for none.
    alone: u64,
    /// The number of the thread whose `process_exit` goes through, 0 for
    /// none.
    exit_pass: u64,
    /// Set by no kernel but the one with the deliberate break
    /// `break-debug-pass-sticky`.
    sticky: bool,
    /// The object of the page copies, if the debugger gave one.
    copy: Option<NonNull<Memory>>,
    /// For each page of `copy`, the address of the process it shows at, 0
    /// for none.
    shown: [u64; DEBUG_COPIES],
    /// The handle is gone and pages still go back: `clean` gives one back in
    /// each portion, and the gate lifts after the last.
    closing: bool,
    cleanup: Item,
}

// SAFETY: sessions are reached under the kernel's rules (spec 8.1): the OBJ
// section guards their state.
unsafe impl Send for Session {}

static LIVE: Live = Live::new();

/// The stamps of PASS, never given twice to a session alive or gone (a
/// wrap after 2^32 STOPs aside). Under OBJ.
static STAMPS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);

fn next_stamp() -> u32 {
    STAMPS.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

/// The session of `p`, if one is linked. The caller holds OBJ.
fn of(p: NonNull<Process>) -> Option<NonNull<Session>> {
    process::debug_session(p)
}

/// The fields of the session `s`, which lives and nothing else borrows.
///
/// # Safety
/// `s` is alive, OBJ is held, and no other borrow of it is live.
unsafe fn fields<'a>(s: NonNull<Session>) -> &'a mut Session {
    // SAFETY: the caller's promise.
    unsafe { &mut *s.as_ptr() }
}

/// A session of `target`, which lives and has none, with its notification of
/// `priority` on `c`, an open channel. The caller's table has room. Takes a
/// slot of the channel (LIMIT_REACHED), then a place in the pool of `payer`
/// (NO_MEMORY). The caller gets the first reference, which goes through
/// `unref`.
pub fn create(
    payer: NonNull<Process>,
    target: NonNull<Process>,
    c: NonNull<Channel>,
    label: u64,
    priority: u8,
    copy: Option<NonNull<Memory>>,
) -> Result<NonNull<Session>, Error> {
    channel::reserve_source(c)?;
    let session = Session {
        source: Source::new(c),
        refs: Refs::one(),
        handles: 0,
        target,
        payer,
        event: DebugEvent::default(),
        state: abi::DEBUG_RUNNING,
        wait: Wait::default(),
        stamp: next_stamp(),
        alone: 0,
        exit_pass: 0,
        sticky: false,
        copy: None,
        shown: [0; DEBUG_COPIES],
        closing: false,
        cleanup: Item::new(),
    };
    let s = process::paid_alloc(payer, session).inspect_err(|_| channel::remove_source(c))?;
    // SAFETY: the session was just made, and nothing else refers to it.
    unsafe { fields(s).source.attach(Owner::Debug(s), priority, label) };
    if let Some(c) = copy {
        memory::retain(c);
        // SAFETY: as above.
        unsafe { fields(s) }.copy = Some(c);
    }
    process::retain_shell(payer);
    process::retain_shell(target);
    LIVE.made();
    Ok(s)
}

/// Links `s`, whose handle went into a table, to its process: from now on
/// the process has this session.
pub fn link(s: NonNull<Session>) {
    // SAFETY: the caller holds the handle's reference; OBJ is held.
    let target = unsafe { fields(s) }.target;
    process::set_debug_session(target, Some(s));
}

fn source(s: NonNull<Session>) -> NonNull<Source> {
    // SAFETY: the caller holds a reference to the session; only the field's
    // address is taken.
    unsafe { NonNull::new_unchecked(&raw mut (*s.as_ptr()).source) }
}

/// The label of the session's slot.
pub fn label(s: NonNull<Session>) -> u64 {
    // SAFETY: the caller holds a reference, or the slot holds the session.
    unsafe { (*s.as_ptr()).source.label() }
}

/// A handle names `s`.
pub fn retain(s: NonNull<Session>) {
    // SAFETY: the caller holds a reference; OBJ is held.
    let f = unsafe { fields(s) };
    f.refs.retain();
    f.handles = f.handles.checked_add(1).must("debug handles overflow");
}

/// A handle of `s` goes, at `cause`: the last one detaches the session from
/// its process, which runs on.
///
/// # Safety
/// The handle was the caller's, and it is gone.
pub unsafe fn release(s: NonNull<Session>, cause: u8) {
    // SAFETY: the handle's reference keeps the session until its `unref`.
    unsafe {
        let f = fields(s);
        f.handles = f
            .handles
            .checked_sub(1)
            .must("a debug handle is released once too often");
        if f.handles == 0 {
            detach(s, cause);
        }
        unref(s, cause);
    }
}

/// The session lets its process go: the gate of the debugger lifts, and the
/// parked threads continue.
///
/// # Safety
/// `s` is alive; OBJ is held.
unsafe fn detach(s: NonNull<Session>, cause: u8) {
    // SAFETY: the caller's promise.
    let target = unsafe { fields(s) }.target;
    if of(target) != Some(s) {
        return;
    }
    // SAFETY: as above.
    unsafe {
        clear_alone(s);
        let f = fields(s);
        if process::check_alive(target).is_ok()
            && f.shown.iter().any(|&va| va != 0)
            && !cfg!(feature = "break-debug-close-keeps")
        {
            // The pages go back first, then the gate lifts (`clean`): a
            // thread that met a BRK with no debugger would end its process.
            f.closing = true;
            f.refs.take();
            let item = NonNull::new_unchecked(&raw mut (*s.as_ptr()).cleanup);
            cleanup::enqueue(item, Object::Debug(s), cause);
            if cfg!(feature = "break-debug-gate-first") {
                process::open_debug_gate(target, cause);
            }
            return;
        }
        finish(s, cause);
    }
}

/// The session leaves its process, whose pages are its own again: the copy
/// object goes and the gate lifts.
///
/// # Safety
/// `s` is alive; OBJ is held.
unsafe fn finish(s: NonNull<Session>, cause: u8) {
    // SAFETY: the caller's promise.
    let target = unsafe { fields(s) }.target;
    if process::check_alive(target).is_ok() {
        process::drop_debug_copy(target, cause);
    }
    process::set_debug_session(target, None);
    if !cfg!(feature = "break-debug-keep-gate") {
        process::open_debug_gate(target, cause);
    }
}

/// The page of `s` that shows at `va` of its process, if one does.
fn shows(s: NonNull<Session>, va: u64) -> Option<usize> {
    // SAFETY: the caller holds the session; OBJ is held.
    unsafe { fields(s) }.shown.iter().position(|&at| at == va)
}

/// The page shown by entry `i` goes back: the process sees the page of its
/// mapping's object again. The entry goes.
///
/// # Safety
/// `s` is the session of a live process; OBJ is held.
unsafe fn give_back(s: NonNull<Session>, i: usize) {
    // SAFETY: the caller's promise.
    unsafe {
        let va = core::mem::take(&mut fields(s).shown[i]);
        if va != 0 {
            process::show_own_page(fields(s).target, va);
        }
    }
}

/// The first page shown in `[from, to)` of the process of `s` goes back, for
/// a change of the mappings there (process::maps), which drops it from the
/// tables itself for mem_unmap: true when one did. One page a section.
pub fn give_back_in(s: NonNull<Session>, from: u64, to: u64) -> bool {
    if cfg!(feature = "break-debug-patch-unmap") {
        return false;
    }
    // SAFETY: the process links the session; OBJ is held.
    let at = unsafe { fields(s) }
        .shown
        .iter()
        .position(|&va| va >= from && va < to && va != 0);
    let Some(i) = at else {
        return false;
    };
    // SAFETY: as above; the change holds the process alive.
    unsafe { give_back(s, i) };
    true
}

/// The copy page `page` of `s`'s object may show at `va` of its stopped
/// process: its frame. Under OBJ.
pub fn patch_frame(s: NonNull<Session>, va: u64, page: u64) -> Result<u64, Error> {
    // SAFETY: the caller's handle holds the session; OBJ is held.
    let f = unsafe { fields(s) };
    let target = f.target;
    process::check_alive(target)?;
    if f.state != abi::DEBUG_STOPPED {
        return Err(Error::BadState);
    }
    if !va.is_multiple_of(PAGE_SIZE) || va >= kcore::layout::USER_END as u64 {
        return Err(Error::InvalidArgs);
    }
    let copy = f.copy.ok_or(Error::BadState)?;
    let page = usize::try_from(page).map_err(|_| Error::InvalidArgs)?;
    if page >= memory::pages(copy).min(DEBUG_COPIES) {
        return Err(Error::InvalidArgs);
    }
    if (f.shown[page] != 0 && f.shown[page] != va) || shows(s, va).is_some_and(|i| i != page) {
        return Err(Error::BadState);
    }
    process::patchable(target, va)?;
    Ok(memory::frame(copy, page))
}

/// The copy object of `s`, for a session that `patch_frame` accepted.
pub fn copy(s: NonNull<Session>) -> NonNull<Memory> {
    // SAFETY: the caller's handle holds the session; OBJ is held.
    unsafe { fields(s) }
        .copy
        .must("a session that patches has an object")
}

/// PATCH: page `page` of the copy object, whose frame `frame` the
/// instruction cache is coherent with, shows at `va` (`patch_frame` checked
/// in this section). Under OBJ.
pub fn patch(s: NonNull<Session>, va: u64, page: u64, frame: u64) {
    // SAFETY: as in `patch_frame`.
    let f = unsafe { fields(s) };
    let (target, copy) = (f.target, copy(s));
    f.shown[page as usize] = va;
    if cfg!(feature = "break-debug-shared-page") {
        // The break writes the copy into the page of the object, which every
        // process that maps it runs.
        process::write_through(target, va, frame);
        return;
    }
    process::keep_debug_copy(target, copy);
    process::show_page(target, va, frame);
}

/// UNPATCH of the copy shown at `va`. BAD_STATE when the process does not
/// stand, INVALID_ARGS when nothing shows there. Under OBJ.
pub fn unpatch(s: NonNull<Session>, va: u64) -> Result<(), Error> {
    // SAFETY: the caller's handle holds the session; OBJ is held.
    let f = unsafe { fields(s) };
    process::check_alive(f.target)?;
    if f.state != abi::DEBUG_STOPPED {
        return Err(Error::BadState);
    }
    let i = shows(s, va).filter(|_| va != 0).ok_or(Error::InvalidArgs)?;
    // SAFETY: as above.
    unsafe { give_back(s, i) };
    Ok(())
}

/// Whether the debugger may write the registers and memory of the process of
/// `s`: it stands. BAD_STATE otherwise, and for a process that ended.
pub fn stands(s: NonNull<Session>) -> Result<NonNull<Process>, Error> {
    // SAFETY: the caller's handle holds the session; OBJ is held.
    let f = unsafe { fields(s) };
    process::check_alive(f.target)?;
    if f.state != abi::DEBUG_STOPPED && !cfg!(feature = "break-debug-regs-running") {
        return Err(Error::BadState);
    }
    Ok(f.target)
}

/// Whether the fault at `pc` with `syndrome` came from a page that has
/// changed since: a BRK of a copy that went back, or a translation fault
/// at an address that a page maps now (a page is changed with a break of
/// its descriptor in between). The thread runs the instruction again.
/// Of a process that never showed a copy, never. Under OBJ.
pub fn stale(t: NonNull<Thread>, syndrome: u64, pc: u64, far: u64) -> bool {
    // SAFETY: the running thread is alive and holds its process.
    let p = unsafe { t.as_ref() }.process();
    if !process::was_patched(p) || cfg!(feature = "break-debug-stale-delivered") {
        return false;
    }
    match kcore::esr::ec(syndrome) {
        kcore::esr::EC_BRK64 => process::word_at(p, pc).is_some_and(|w| !is_brk(w)),
        kcore::esr::EC_DABT_LOWER | kcore::esr::EC_IABT_LOWER
            if kcore::esr::is_translation_fault(syndrome) =>
        {
            // For an instruction abort FAR is the PC. The walk of the
            // tables takes the low bits alone.
            (far < kcore::layout::USER_END as u64 || cfg!(feature = "break-debug-stale-wild"))
                && process::translate(p, (far & !(PAGE_SIZE - 1)) as usize).is_some()
        }
        _ => false,
    }
}

/// Whether the instruction `word` is a BRK.
fn is_brk(word: u32) -> bool {
    word & 0xFFE0_001F == 0xD420_0000
}

/// The slot of `s` went into the channel's queue and holds it.
pub fn hold(s: NonNull<Session>) {
    // SAFETY: the channel's caller holds a reference; OBJ is held.
    unsafe { fields(s) }.refs.take();
}

/// Drops a reference to `s` that no handle held.
///
/// # Safety
/// The reference is the caller's, and the caller does not use it
/// afterwards.
pub unsafe fn unref(s: NonNull<Session>, cause: u8) {
    // SAFETY: the caller's reference keeps the session until here.
    unsafe {
        if fields(s).refs.release() {
            let item = NonNull::new_unchecked(&raw mut (*s.as_ptr()).cleanup);
            cleanup::enqueue(item, Object::Debug(s), cause);
        }
    }
}

/// The portion of a session nothing refers to (cleanup), at `level`.
///
/// # Safety
/// Nothing refers to the session, and it is in no queue.
pub unsafe fn clean(s: NonNull<Session>, level: u8) {
    // SAFETY: the caller's promise; the payer's pool is there, since the
    // session holds its shell, which goes last.
    unsafe {
        if fields(s).closing {
            return give_back_portion(s, level);
        }
        let (payer, target) = (fields(s).payer, fields(s).target);
        fields(s).source.detach(level);
        if let Some(c) = fields(s).copy {
            memory::release(c, level);
        }
        process::paid_free(payer, s);
        LIVE.gone(s);
        process::release_shell(target, level);
        process::release_shell(payer, level);
    }
}

/// A portion of a session that closes: one page goes back, or the last has
/// gone and the process goes on. A process that ended takes its copies with
/// its tables.
///
/// # Safety
/// `s` is closing and in no queue; OBJ is held.
unsafe fn give_back_portion(s: NonNull<Session>, level: u8) {
    // SAFETY: the caller's promise.
    unsafe {
        let target = fields(s).target;
        if process::check_alive(target).is_ok() {
            if let Some(i) = fields(s).shown.iter().position(|&va| va != 0) {
                give_back(s, i);
            }
            if fields(s).shown.iter().any(|&va| va != 0) {
                let item = NonNull::new_unchecked(&raw mut (*s.as_ptr()).cleanup);
                cleanup::requeue(item, Object::Debug(s), level);
                return;
            }
        }
        fields(s).closing = false;
        finish(s, level);
        unref(s, level);
    }
}

/// The debugged process of `s`, which lives as an object.
pub fn target(s: NonNull<Session>) -> NonNull<Process> {
    // SAFETY: the caller holds a reference; only the field is read.
    unsafe { (*s.as_ptr()).target }
}

/// The session stays alive while a STOP waits for the CPUs.
pub fn hold_wait(s: NonNull<Session>) {
    // SAFETY: the caller holds the handle; OBJ is held.
    unsafe { fields(s) }.refs.take();
}

/// What `stop` asks of the caller: the wait for the CPUs of `cpus` to pass a
/// quiescent point, or none.
pub enum Stopped {
    Done,
    Wait { cpus: u32 },
}

/// debug_control STOP: the gate goes up, and the CPUs of the process's mask
/// that are not this one are asked to enter the kernel. BAD_STATE when the
/// process has ended, or for a session that no process holds.
pub fn stop(s: NonNull<Session>, cause: u8) -> Result<Stopped, Error> {
    // SAFETY: the caller's handle holds the session; OBJ is held.
    let target = unsafe { fields(s) }.target;
    process::check_alive(target)?;
    // SAFETY: as above.
    unsafe {
        let ran_alone = fields(s).alone != 0;
        clear_alone(s);
        let f = fields(s);
        f.stamp = next_stamp();
        f.exit_pass = 0;
        process::close_debug_gate(target, cause);
        let f = fields(s);
        if f.state == abi::DEBUG_STOPPED && !ran_alone {
            return Ok(Stopped::Done);
        }
        let me = crate::arch::cpu::this().index();
        let cpus = if cfg!(feature = "break-debug-no-wait") {
            0
        } else {
            kcore::qsbr::others(process::cpus(target), me)
        };
        if cpus == 0 {
            f.state = abi::DEBUG_STOPPED;
            return Ok(Stopped::Done);
        }
        f.state = abi::DEBUG_STOPPING;
        f.wait = Wait {
            epoch: crate::qsbr::begin_wait_in(cpus),
            limit: crate::qsbr::wait_limit(),
        };
        Ok(Stopped::Wait { cpus })
    }
}

/// What a waiting STOP looks at (kcore::debug::wait_step). The caller holds
/// OBJ.
pub fn wait_of(s: NonNull<Session>) -> Wait {
    // SAFETY: the waiting call holds a reference; OBJ is held.
    unsafe { fields(s) }.wait
}

/// Ends the time of the wait, for the test of a STOP that gives up.
#[cfg(feature = "ktest")]
pub fn age_wait(s: NonNull<Session>) {
    // SAFETY: the test holds the session.
    unsafe { fields(s) }.wait.limit = 0;
}

/// The wait of a STOP is over: the process stands, unless a RESUME took
/// over.
pub fn waited(s: NonNull<Session>) {
    // SAFETY: the waiting call holds a reference; OBJ is held.
    let f = unsafe { fields(s) };
    if f.state == abi::DEBUG_STOPPING && f.wait.epoch != 0 {
        f.state = abi::DEBUG_STOPPED;
    }
}

/// debug_control RESUME (spec 7.7): `thread` 0 and no flags lets every
/// thread run on; DEBUG_ONLY lets `thread` run alone; DEBUG_PASS lets the
/// event's thread take its fault or its exit the usual way. The event goes.
/// `cause` is the level of a continuation this queues.
pub fn resume(s: NonNull<Session>, thread: u64, flags: u64, cause: u8) -> Result<(), Error> {
    // SAFETY: the caller's handle holds the session; OBJ is held.
    let target = unsafe { fields(s) }.target;
    process::check_alive(target)?;
    let named = match thread {
        0 => None,
        n => Some(process::thread_numbered(target, n).ok_or(Error::BadState)?),
    };
    let only = flags & abi::DEBUG_ONLY != 0;
    let pass = flags & abi::DEBUG_PASS != 0;
    // SAFETY: as above.
    unsafe {
        let f = fields(s);
        if only
            && (!process::debug_gate_closed(target) || !thread::is_started(named.must("a thread")))
        {
            return Err(Error::BadState);
        }
        if pass {
            let names_event = f.event.thread == thread
                && matches!(
                    f.event.kind,
                    abi::DEBUG_EVENT_FAULT | abi::DEBUG_EVENT_PROCESS_EXIT
                );
            let t = named.must("a thread");
            if !names_event || (f.event.kind == abi::DEBUG_EVENT_FAULT && thread::long(t).is_some())
            {
                return Err(Error::BadState);
            }
        }
        let event = f.event;
        clear_alone(s);
        let f = fields(s);
        f.event = DebugEvent::default();
        f.state = abi::DEBUG_RUNNING;
        f.wait.epoch = 0;
        f.exit_pass = 0;
        if pass && !cfg!(feature = "break-debug-pass-lost") {
            if event.kind == abi::DEBUG_EVENT_PROCESS_EXIT {
                f.exit_pass = thread;
            } else {
                let stamp = f.stamp;
                thread::set_pass(named.must("a thread"), event.pc, event.syndrome, stamp);
                f.sticky = cfg!(feature = "break-debug-pass-sticky");
            }
        }
        if only {
            let t = named.must("a thread");
            fields(s).alone = thread;
            thread::set_alone(t, true);
            if !cfg!(feature = "break-debug-only-parked") {
                process::unpark_passing(target, t);
            }
        } else {
            process::open_debug_gate(target, cause);
        }
    }
    Ok(())
}

/// The thread of `p` that runs alone, if any.
pub fn alone_thread(p: NonNull<Process>) -> Option<NonNull<Thread>> {
    let s = of(p)?;
    // SAFETY: the process links the session; OBJ is held.
    let n = unsafe { fields(s) }.alone;
    process::thread_numbered(p, n)
}

/// The thread that ran alone runs alone no more.
///
/// # Safety
/// `s` is alive; OBJ is held.
unsafe fn clear_alone(s: NonNull<Session>) {
    // SAFETY: the caller's promise.
    let f = unsafe { fields(s) };
    let n = core::mem::take(&mut f.alone);
    if n != 0
        && let Some(t) = process::thread_numbered(f.target, n)
    {
        thread::set_alone(t, false);
    }
}

/// Puts `event` in the session of `target`, with the gate up, and notifies
/// the holder at `cause`.
///
/// # Safety
/// `s` is the session of a live process; OBJ is held.
unsafe fn raise(s: NonNull<Session>, event: DebugEvent, cause: u8) {
    // SAFETY: the caller's promise.
    unsafe {
        clear_alone(s);
        let f = fields(s);
        f.event = event;
        if f.state != abi::DEBUG_STOPPED {
            f.state = abi::DEBUG_STOPPING;
        }
        process::close_debug_gate(f.target, cause);
        // PEER_CLOSED: the channel closed, and nobody hears.
        let _ = Source::post(source(s), abi::DEBUG_BIT_STOPPED, cause);
    }
}

/// A fault of `t`, the running thread, at `pc`: true when the debugger takes
/// it, and then `t` stands on the instruction at the gate. A fault that the
/// holder passed goes the usual way once. A fault while an event waits only
/// parks the thread, which faults again after RESUME. Takes its section.
pub fn fault(t: NonNull<Thread>, syndrome: u64, far: u64, pc: u64) -> bool {
    // SAFETY: the running thread is alive and holds its process.
    let p = unsafe { t.as_ref() }.process();
    let _section = crate::obj::lock();
    // A page that changed since: the thread runs the instruction again.
    if stale(t, syndrome, pc, far) {
        return true;
    }
    let passed = thread::take_pass(t);
    let Some(s) = of(p) else {
        return false;
    };
    // SAFETY: the process links the session; OBJ is held.
    unsafe {
        let f = fields(s);
        let class = kcore::esr::ec(syndrome);
        // A BRK of a copy is the debugger's: a PASS never gives it to the
        // program, which would end by it. One that the object's own page has
        // there too is the program's.
        let of_copy = class == kcore::esr::EC_BRK64
            && shows(s, pc & !(PAGE_SIZE - 1)).is_some()
            && !(process::own_word_at(p, pc).is_some_and(is_brk)
                && !cfg!(feature = "break-debug-pass-own-brk"))
            && !cfg!(feature = "break-debug-pass-copy");
        if f.sticky || (passed == Some((pc, class as u8, f.stamp)) && !of_copy) {
            return false;
        }
        if f.event.kind != abi::DEBUG_EVENT_NONE {
            return true;
        }
        let event = DebugEvent {
            kind: abi::DEBUG_EVENT_FAULT,
            thread: u64::from(thread::number(t)),
            syndrome,
            address: far,
            pc,
            state: 0,
        };
        raise(s, event, thread::priority_of(t));
    }
    true
}

/// `t`, the running thread, called `process_exit` with `code`: true when the
/// session holds the process at this `svc`, and then `t` stands there. The
/// caller holds OBJ.
pub fn holds_exit(t: NonNull<Thread>, code: u64) -> bool {
    // SAFETY: the running thread is alive and holds its process.
    let p = unsafe { t.as_ref() }.process();
    let Some(s) = of(p) else {
        return false;
    };
    let n = u64::from(thread::number(t));
    // SAFETY: the process links the session; OBJ is held.
    unsafe {
        let f = fields(s);
        if f.exit_pass == n {
            return false;
        }
        if f.event.kind == abi::DEBUG_EVENT_NONE {
            let event = DebugEvent {
                kind: abi::DEBUG_EVENT_PROCESS_EXIT,
                thread: n,
                syndrome: code,
                address: 0,
                pc: 0,
                state: 0,
            };
            raise(s, event, thread::priority_of(t));
        } else {
            process::close_debug_gate(p, thread::priority_of(t));
        }
    }
    true
}

/// The thread number `n` of `p` ended through thread_exit and its process
/// lives: when it ran alone, the holder hears of it at `cause`. The caller
/// holds OBJ.
pub fn thread_ended(p: NonNull<Process>, n: u64, cause: u8) {
    let Some(s) = of(p) else {
        return;
    };
    // SAFETY: the process links the session; OBJ is held.
    unsafe {
        if fields(s).alone != n {
            return;
        }
        fields(s).alone = 0;
        let event = DebugEvent {
            kind: abi::DEBUG_EVENT_THREAD_EXIT,
            thread: n,
            ..DebugEvent::default()
        };
        raise(s, event, cause);
    }
}

/// `p` ended: the holder hears of it at `cause`. The caller holds OBJ.
pub fn process_ended(p: NonNull<Process>, cause: u8) {
    if let Some(s) = of(p) {
        // SAFETY: the process links the session; OBJ is held. PEER_CLOSED:
        // nobody hears.
        let _ = unsafe { Source::post(source(s), abi::DEBUG_BIT_ENDED, cause) };
    }
}

/// What DEBUG_EVENT reports.
pub fn event(s: NonNull<Session>) -> DebugEvent {
    // SAFETY: the caller's handle holds the session; OBJ is held.
    let f = unsafe { fields(s) };
    if process::check_alive(f.target).is_err() {
        // SAFETY: the session holds the shell of its process.
        let [thread, syndrome, address, pc] = unsafe { f.target.as_ref() }.state().to_words();
        return DebugEvent {
            kind: abi::DEBUG_EVENT_ENDED,
            thread,
            syndrome,
            address,
            pc,
            state: 0,
        };
    }
    DebugEvent {
        state: f.state,
        ..f.event
    }
}

#[cfg(feature = "ktest")]
pub fn in_use() -> usize {
    LIVE.count()
}
