// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The child program of the test init (spec 15.2): the second file of the
//! test boot image, which the test init loads with rt::loader. As it
//! starts, a child adds 1 to its mark STARTED, in the page its parent
//! mapped at child::MARKS, then asks for its start data (rt::startup,
//! spec 13.3): the arguments name its role, with up to seven words, and
//! up to four handles come under the names child::NAMES (lib.rs). The
//! child ends with the code its role returns, or by the fault its role
//! exists for; with child::start_failed when rt::startup failed.

#![no_std]
#![no_main]

use abi::{Access, Call, Error, Policy, ProcessState, Rights};
use child::{
    ARGS, BIND, CEILING, Checked, FAILED, FAULT_AT, FULL, GO, HB_T0, HELPER, IMAGE, MADE, MARKS,
    MISMATCH, MOST_USED, NAMES, NO_FAULT, QUOTA, ROUNDS, Role, SCRATCH, SCRATCH_LAST,
    SCRATCH_PAGES, SEEN, SERVED_AT, SHARED, SPINS, STARTED, STEP_AT, STEPPED, WINDOW, marked,
    server, x0_alone,
};
use core::cell::UnsafeCell;
use core::mem::ManuallyDrop;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use kboot::bootinfo::MAX_CPUS;
use proto_wire::Status;
use rt::handle::{Any, Channel, Memory, Outgoing, Process, Resource, Thread, Timer};
use rt::service::{self, Answer, Config, Heartbeat, Request, Service, Session};
use rt::startup::{ARGS_MAX, Giver, StartError, Startup, TakeError};
use rt::sys::{self, Received};
use rt::{GuardedStack, Handle, Stack, loader, msgbuf, time};

rt::entry!(main);

const PAGE: u64 = 4096;
/// The bytes of the scratch mapping (child::SCRATCH).
const SCRATCH_LEN: u64 = SCRATCH_PAGES as u64 * PAGE;
/// Copies of handles Role::Churn holds at a time: more than the table of
/// a child its parent made for it takes.
const HELD_MAX: usize = 1024;

/// `ret`, the word Role::RunData writes and branches to: a word of the
/// data segment.
static DATA: AtomicU32 = AtomicU32::new(0);
/// The copies Role::Churn holds.
static HELD: [AtomicU64; HELD_MAX] = [const { AtomicU64::new(0) }; HELD_MAX];
/// The stacks of the helper threads of a role.
static STACKS: [Stack<8192>; 2] = [const { Stack::new() }; 2];

/// The stacks of the spinning threads of Role::SmpSpin, which call nothing:
/// those of CPUs 1 to 7 are in the image, those of further CPUs in an object
/// the child makes, so that the image of every child stays as small as the
/// quotas of the tests count on.
static SPIN_STACKS: [Stack<SPIN_STACK>; IMAGE_SPINNERS] = [const { Stack::new() }; IMAGE_SPINNERS];
const SPIN_STACK: usize = 512;
const IMAGE_SPINNERS: usize = 7;

/// The role of the start data with its words and the handles that came
/// under child::NAMES. The child holds the handles until it ends; the
/// roles view them (`Handle::borrowed`).
struct Start {
    role: Role,
    args: [u64; ARGS],
    handles: [abi::Handle; abi::MESSAGE_HANDLES],
}

/// A view of the start channel, entry 0 of the child's table (spec 13.3),
/// which the child holds until it ends.
fn parent() -> ManuallyDrop<Handle<Channel>> {
    Handle::borrowed(abi::START_CHANNEL)
}

fn main(_: u64) -> u64 {
    mark(STARTED).fetch_add(1, Relaxed);
    match begin() {
        Ok(start) => run(&start),
        Err(code) => code,
    }
}

/// Mark `i` in the page at MARKS.
fn mark(i: usize) -> &'static AtomicU64 {
    // SAFETY: the parent mapped the page of marks, readable and writable,
    // before the child started; it stays while the child lives, and the
    // words are only reached as atomics.
    unsafe { &*(MARKS as *const AtomicU64).add(i) }
}

/// Counts one in a mark that the calling thread alone writes, with a load and
/// a store. The marks share their cache lines, and a read-modify-write on a
/// line that other CPUs keep writing may retry for as long as they write.
fn bump(word: &AtomicU64) {
    word.store(word.load(Relaxed) + 1, Relaxed);
}

/// The start data (rt::startup, spec 13.3): the role, its words and the
/// handles under child::NAMES. The start channel stays the child's, as
/// entry 0 (`parent`); what else came, the copies of its process and
/// thread among them, closes before the role runs. The roles that check
/// the start data itself end here: the code to end with.
fn begin() -> Result<Start, u64> {
    let mut s = rt::startup().map_err(child::start_failed)?;
    let (role, args) = child::role_of(s.args()).ok_or(FAILED)?;
    match role {
        Role::Named => return Err(named(&mut s)),
        Role::Once => return Err(once()),
        Role::Spans => return Err(spans(&mut s)),
        _ => {}
    }
    let handles = NAMES.map(|name| {
        s.take::<Any>(name)
            .map_or(abi::Handle::INVALID, Handle::into_raw)
    });
    s.parent.into_raw();
    Ok(Start {
        role,
        args,
        handles,
    })
}

/// Role::Named: 0, or the number of the first check that failed.
fn named(s: &mut Startup) -> u64 {
    let wrong = s.take::<Timer>(NAMES[0]).map(drop);
    let resource = s.take::<Resource>(NAMES[0]);
    let memory = s.take::<Memory>(NAMES[1]);
    let checks = [
        sys::process_state(&s.process) == Ok(ProcessState::Alive),
        sys::thread_info(&s.thread).is_ok(),
        wrong == Err(TakeError::WrongKind),
        resource.is_ok(),
        memory.is_ok(),
        s.take::<Any>(NAMES[2]).map(drop) == Err(TakeError::Missing),
        s.take::<Any>(NAMES[0]).map(drop) == Err(TakeError::Missing),
    ];
    checks
        .iter()
        .position(|&ok| !ok)
        .map_or(0, |i| i as u64 + 1)
}

/// Role::Once: 0 when neither the start data nor init's first handles
/// come a second time.
fn once() -> u64 {
    let again = rt::startup();
    let init = rt::init_handles();
    let none = init.is_none();
    // Were they there, init's values would name other handles of the
    // child's table.
    core::mem::forget(init);
    match (again.err(), none) {
        (Some(StartError::Taken), true) => 0,
        _ => FAILED,
    }
}

/// Role::Spans: 0, or the number of the first check that failed.
fn spans(s: &mut Startup) -> u64 {
    let args = s.args();
    let pattern = (abi::INLINE_MAX..ARGS_MAX).all(|i| args[i] == i as u8);
    let checks = [
        args.len() == ARGS_MAX,
        pattern,
        ["0", "1", "2", "3", "4", "5"]
            .iter()
            .all(|&name| s.take::<Any>(name).is_ok()),
    ];
    checks
        .iter()
        .position(|&ok| !ok)
        .map_or(0, |i| i as u64 + 1)
}

fn run(s: &Start) -> u64 {
    let a = &s.args;
    match s.role {
        Role::Exit => a[0],
        Role::Echo => echo(a),
        Role::Recurse => deeper(0),
        Role::Panic => {
            rt::console::set(Handle::<Resource>::from_raw(s.handles[0]));
            panic!("{}", child::PANIC)
        }
        Role::Load => {
            let at = mark(FAULT_AT).as_ptr();
            // SAFETY: the load is the fault the role exists for; its address
            // goes to mark FAULT_AT first.
            unsafe {
                if a[1] == 4 {
                    core::arch::asm!(
                        "adr {t}, 2f",
                        "str {t}, [{at}]",
                        "2: ldr {t:w}, [{a}]",
                        t = out(reg) _,
                        at = in(reg) at,
                        a = in(reg) a[0],
                        options(nostack),
                    )
                } else if a[1] == child::LOAD_ACQUIRE {
                    core::arch::asm!(
                        "adr {t}, 2f",
                        "str {t}, [{at}]",
                        "2: ldar {t:w}, [{a}]",
                        t = out(reg) _,
                        at = in(reg) at,
                        a = in(reg) a[0],
                        options(nostack),
                    )
                } else {
                    core::arch::asm!(
                        "adr {t}, 2f",
                        "str {t}, [{at}]",
                        "2: ldr {t}, [{a}]",
                        t = out(reg) _,
                        at = in(reg) at,
                        a = in(reg) a[0],
                        options(nostack),
                    )
                }
            };
            NO_FAULT
        }
        Role::WriteCode => {
            let own = Handle::<Process>::borrowed(s.handles[0]);
            // SAFETY: the call must fail; had it passed, the code would
            // only have become writable.
            let protected =
                unsafe { sys::mem_protect(&own, a[0] as usize, a[1], Access::ReadWrite) };
            if protected != Err(Error::AccessDenied) {
                return FAILED;
            }
            let code = main as fn(u64) -> u64 as usize;
            // SAFETY: the store is the fault the role exists for.
            unsafe { (code as *mut u32).write_volatile(0) };
            NO_FAULT
        }
        Role::RunData => {
            let own = Handle::<Process>::borrowed(s.handles[0]);
            let parts = [(a[0], a[1]), (a[2], a[3]), (MARKS as u64, PAGE)];
            let denied = parts.iter().all(|&(at, len)| {
                // SAFETY: the call must fail; had it passed, the child
                // would only fault sooner.
                let made = unsafe { sys::mem_protect(&own, at as usize, len, Access::ReadExec) };
                made == Err(Error::AccessDenied)
            });
            if !denied {
                return FAILED;
            }
            DATA.store(0xD65F_03C0, Relaxed);
            let data = (&raw const DATA).cast::<()>();
            // SAFETY: the branch is the fault the role exists for.
            let f = unsafe { core::mem::transmute::<*const (), extern "C" fn()>(data) };
            f();
            NO_FAULT
        }
        Role::WriteProtected => with_scratch(s, |own, at| {
            let Some(access) = Access::from_raw(a[0]) else {
                return FAILED;
            };
            // SAFETY: the pages are the child's own, readable and writable
            // until mem_protect, which nothing but this role uses.
            let protected = unsafe {
                at.write_volatile(1);
                sys::mem_protect(own, SCRATCH, SCRATCH_LEN, access)
            };
            if protected.is_err() {
                return FAILED;
            }
            // SAFETY: the store is the fault the role exists for.
            unsafe { at.write_volatile(2) };
            NO_FAULT
        }),
        Role::ReadUnmapped => with_scratch(s, |own, at| {
            // SAFETY: the page is the child's own, readable and writable.
            let seen = unsafe {
                at.write_volatile(1);
                at.read_volatile()
            };
            // SAFETY: nothing but this role uses the pages.
            if seen != 1 || unsafe { sys::mem_unmap(own, SCRATCH, SCRATCH_LEN) }.is_err() {
                return FAILED;
            }
            // SAFETY: the load is the fault the role exists for.
            unsafe { at.read_volatile() };
            NO_FAULT
        }),
        Role::Grandparent => grandparent(s).unwrap_or(FAILED),
        Role::Spin => {
            let count = mark(a[0] as usize);
            loop {
                count.fetch_add(1, Relaxed);
            }
        }
        Role::Churn => churn(s, a[0]),
        Role::SmpSpin => smp_spin(s, a[0] as usize, a[1] as u8),
        Role::Debuggee => debuggee(s, a[0] as usize, a[1] as u8),
        Role::ThreadOverflow => thread_overflow(s, a[0]),
        Role::SmpTimers => smp_timers(),
        Role::SmpSpawners => smp_spawners(),
        Role::Greedy => greedy(s, a[0], a[1], a[2], a[3] as usize),
        Role::SmpTimed => smp_timed(s, a[0] as usize, a[1] as u8, a[2] as usize),
        Role::AsidPage => asid_page(s, a[0], a[1], a[2] != 0),
        Role::UnmapAcross => unmap_across(s, a[0] as u8, a[1]),
        Role::Wfi => {
            let at = mark(FAULT_AT).as_ptr();
            // SAFETY: the instruction is the fault the role exists for; its
            // address goes to mark FAULT_AT first.
            unsafe {
                core::arch::asm!(
                    "adr {t}, 2f",
                    "str {t}, [{at}]",
                    "2: wfi",
                    t = out(reg) _,
                    at = in(reg) at,
                    options(nostack),
                )
            };
            NO_FAULT
        }
        Role::LastThread => last_thread(s),
        Role::ExitProcess => match helper(s, 0, a[1] as u8, mark_helper) {
            Ok(_) => sys::process_exit(a[0]),
            Err(_) => FAILED,
        },
        Role::KillItself => {
            let own = Handle::<Process>::borrowed(s.handles[0]);
            match helper(s, 0, a[0] as u8, mark_helper) {
                // A kill of its own process does not return.
                Ok(_) => sys::process_kill(&own).map_or(FAILED, |()| FAILED),
                Err(_) => FAILED,
            }
        }
        Role::Notify => match sys::notify(&parent(), a[0]) {
            Ok(()) => 0,
            Err(e) => e.code(),
        },
        Role::Reply => {
            let mut x = marked();
            x[..3].copy_from_slice(&[a[0], 8, a[1]]);
            // SAFETY: reply reads its registers and the caller's buffer.
            let after = unsafe { sys::raw::<{ Call::Reply.number() }>(x) };
            after[0]
        }
        Role::TakeThenExit => {
            let c = Handle::<Channel>::borrowed(s.handles[0]);
            match sys::receive(&c) {
                Ok(Received::Message { .. }) => sys::process_exit(0),
                _ => FAILED,
            }
        }
        Role::TakeThenWait => {
            let c = Handle::<Channel>::borrowed(s.handles[0]);
            match sys::receive(&c) {
                Ok(Received::Message { .. }) => {
                    // No second receive: it would end the boost of the request.
                    mark(SEEN).store(1, Relaxed);
                    loop {
                        core::hint::spin_loop();
                    }
                }
                _ => FAILED,
            }
        }
        Role::Send => {
            let c = Handle::<Channel>::borrowed(s.handles[0]);
            match sys::send(&c, &a[0].to_le_bytes()) {
                Ok(reply) => reply.words[0],
                Err(e) => e.code(),
            }
        }
        Role::BufferBack => buffer_back(s),
        Role::Serve => serve(s, a[0]),
        Role::Ceiling => match Checked::from_code(a[0]) {
            Some(checked) => ceiling(s, checked),
            None => FAILED,
        },
        Role::Service => service(s).unwrap_or(FAILED),
        Role::Provider => provide(s).unwrap_or(FAILED),
        Role::Rtc => drive(s).unwrap_or(FAILED),
        Role::BadHandle | Role::DoubleClose => {
            rt::console::set(Handle::<Resource>::from_raw(s.handles[0]));
            let strict = match s.role {
                Role::BadHandle => bad_handle(),
                _ => double_close(),
            };
            strict.unwrap_or(FAILED)
        }
        Role::Server => serve_sessions(s, false),
        Role::Busy => serve_sessions(s, true),
        // `begin` runs them.
        Role::Named | Role::Once | Role::Spans => FAILED,
    }
}

/// Role::Echo.
fn echo(args: &[u64; ARGS]) -> u64 {
    let mut words = [0; 8];
    words[..ARGS].copy_from_slice(args);
    let bytes = abi::inline_bytes(&words);
    match sys::send(&parent(), &bytes[..8 * ARGS]) {
        Ok(reply) => reply.words[0],
        Err(_) => FAILED,
    }
}

/// Role::Recurse: each call keeps a frame the compiler cannot drop.
fn deeper(depth: u64) -> u64 {
    let frame = [depth; 32];
    if depth == u64::MAX {
        return NO_FAULT;
    }
    core::hint::black_box(&frame);
    deeper(depth + 1).wrapping_add(frame[1])
}

/// SCRATCH_PAGES pages of a new object mapped at SCRATCH, RW, through
/// handle 0, the child's own process; `then` gets that handle and the
/// first word of SCRATCH_LAST.
fn with_scratch(s: &Start, then: impl FnOnce(&Handle<Process>, *mut u64) -> u64) -> u64 {
    let own = Handle::<Process>::borrowed(s.handles[0]);
    let Ok(m) = sys::mem_create(SCRATCH_LEN) else {
        return FAILED;
    };
    if sys::mem_map(&own, &m, 0, SCRATCH_LEN, SCRATCH, Access::ReadWrite).is_err() {
        return FAILED;
    }
    then(&own, SCRATCH_LAST as *mut u64)
}

/// Role::Grandparent: the grandchild runs Spin below the child, which then
/// waits in a request to its parent until it is killed. Mark SEEN is 1
/// right before the child makes the grandchild.
fn grandparent(s: &Start) -> Result<u64, Error> {
    let [own, image, exit, marks] = s.handles;
    let own = Handle::<Process>::borrowed(own);
    let image = Handle::<Memory>::borrowed(image);
    let exit = Handle::<Channel>::borrowed(exit);
    let marks = Handle::<Memory>::borrowed(marks);
    let size = sys::memory_info(&image)?.size;
    sys::mem_map(&own, &image, 0, size, IMAGE, Access::Read)?;
    // SAFETY: the mapping shows the boot image, read-only, and stays.
    let bytes = unsafe { core::slice::from_raw_parts(IMAGE as *const u8, size as usize) };
    let program = child::program_in(bytes).ok_or(Error::InvalidArgs)?;
    let requests = sys::channel_create(1)?;
    let start = sys::handle_label(&requests, Rights::SEND | Rights::TRANSFER, 1, 1)?;
    let level = s.args[1] as u8;
    let params = loader::Params {
        quota: s.args[0],
        handle_limit: 16,
        ceiling: level,
        exit: Some((&exit, 1)),
        start: Some(start),
        priority: level,
        policy: Policy::Fifo,
        cpu: 0,
        shares: sys::Shares::CREATOR,
        cpus: 0,
        free: 0,
    };
    // The next call is process_create: the parent's tests that hold or end
    // the child at that call look at this mark.
    mark(SEEN).store(1, Relaxed);
    // SAFETY: only the loader uses WINDOW.
    let g = unsafe { loader::load(&own, &program, WINDOW, params) }.map_err(|(e, _)| e)?;
    sys::mem_map(&g.process, &marks, 0, PAGE, MARKS, Access::ReadWrite)?;
    let mut giver = Giver::new();
    let copy = Rights::MANAGE | Rights::TRANSFER;
    let given = [
        giver.give("process", sys::handle_duplicate(&g.process, copy)?.erase()),
        giver.give("thread", sys::handle_duplicate(&g.thread, copy)?.erase()),
    ];
    if given.iter().any(Result::is_err) {
        return Ok(FAILED);
    }
    giver.set_args(&child::args(Role::Spin, &[s.args[2]]))?;
    sys::thread_start(&g.thread)?;
    loop {
        let Received::Message {
            len, token, words, ..
        } = sys::receive(&requests)?
        else {
            return Ok(FAILED);
        };
        let request = abi::inline_bytes(&words);
        match giver.answer(&request[..len.min(abi::INLINE_MAX)], token)? {
            rt::startup::Answered::Piece => continue,
            rt::startup::Answered::Last => break,
            _ => return Ok(FAILED),
        }
    }
    sys::send(&parent(), &[])?;
    Ok(FAILED)
}

/// Role::Churn.
fn churn(s: &Start, total: u64) -> u64 {
    let own = Handle::<Process>::borrowed(s.handles[0]);
    let (mut made, mut rounds, mut full, mut most) = (0, 0, 0, 0);
    while made < total {
        let mut n = 0;
        let error = loop {
            if n == HELD_MAX {
                break Error::LimitReached;
            }
            match sys::handle_duplicate(&own, Rights::NONE) {
                Ok(h) => {
                    HELD[n].store(h.into_raw().0, Relaxed);
                    n += 1;
                }
                Err(e) => break e,
            }
        };
        if let Ok(m) = sys::process_memory(&own) {
            most = most.max(m.used);
            mark(QUOTA).store(m.quota, Relaxed);
        }
        for h in &HELD[..n] {
            if Handle::<Process>::from_raw(abi::Handle(h.load(Relaxed)))
                .close()
                .is_err()
            {
                return FAILED;
            }
        }
        full += u64::from(error == Error::NoMemory);
        rounds += 1;
        made += n as u64;
        if n == 0 {
            break;
        }
    }
    mark(MADE).store(made, Relaxed);
    mark(ROUNDS).store(rounds, Relaxed);
    mark(FULL).store(full, Relaxed);
    mark(MOST_USED).store(most, Relaxed);
    0
}

/// The page of the message buffer of helper thread `i`, from 1, above the
/// first thread's (abi::INIT_MSGBUF).
fn buffer(i: usize) -> usize {
    abi::INIT_MSGBUF as usize + i * PAGE as usize
}

/// The bytes of the statics below the stack of Role::ThreadOverflow, and how far into them the
/// recursion goes.
const BELOW: usize = 4096;
const REACH: usize = 2048;

/// The stack of Role::ThreadOverflow with statics right below it.
#[repr(C)]
struct Overflow {
    below: UnsafeCell<[u8; BELOW]>,
    stack: GuardedStack<BELOW>,
}

// SAFETY: one thread of one role uses it.
unsafe impl Sync for Overflow {}

static OVERFLOW: Overflow = Overflow {
    below: UnsafeCell::new([0; BELOW]),
    stack: GuardedStack::new(),
};

/// How far above the bottom of the stack the big frame of Role::ThreadOverflow is entered, and
/// that frame: larger than the guard page, so its lowest bytes lie in the statics below unless
/// the code touches the pages of a frame one by one.
const BIG_FROM: usize = 512;
const BIG_FRAME: usize = 6144;

/// Role::ThreadOverflow: the thread on the stack overflows it; the first waits. With `big` the
/// thread does it by one frame larger than a page, else by a recursion of small frames.
fn thread_overflow(s: &Start, big: u64) -> u64 {
    let own = Handle::<Process>::borrowed(s.handles[0]);
    // Twice, as a service that starts a second thread on one stack does.
    let (Ok(_), Ok(top)) = (OVERFLOW.stack.guard(&own), OVERFLOW.stack.guard(&own)) else {
        return FAILED;
    };
    // SAFETY: the stack is the thread's alone.
    let made =
        unsafe { sys::thread_create(&own, overflowing, top, big, 1, Policy::Fifo, buffer(1)) };
    if made.and_then(|t| sys::thread_start(&t)).is_err() {
        return FAILED;
    }
    let Ok(never) = sys::channel_create(1) else {
        return FAILED;
    };
    let _ = sys::receive(&never);
    FAILED
}

extern "C" fn overflowing(big: u64) -> ! {
    let below = OVERFLOW.below.get().cast::<u8>();
    if big != 0 {
        // The stack starts a page above the statics, past the guard.
        descend(below as usize + BELOW + 4096 + BIG_FROM, big_frame);
    } else {
        descend(below as usize + BELOW - REACH, || 0);
    }
    // SAFETY: this thread wrote there, if anyone did; a volatile read.
    let written = (0..BELOW).any(|at| unsafe { below.add(at).read_volatile() } != 0);
    sys::process_exit(if written { child::OVERFLOW_WRITTEN } else { 0 })
}

/// Writes the lowest byte of a frame larger than a page, and nothing above it.
#[inline(never)]
fn big_frame() -> u64 {
    let mut frame = core::mem::MaybeUninit::<[u8; BIG_FRAME]>::uninit();
    let at = core::hint::black_box(&mut frame).as_mut_ptr().cast::<u8>();
    // SAFETY: the byte is the frame's own.
    unsafe { at.write_volatile(0xA5) };
    // SAFETY: the byte was just written.
    u64::from(unsafe { at.read_volatile() })
}

/// Recurses until its frame lies under `limit`, then runs `last`; each frame writes its bytes.
#[inline(never)]
fn descend(limit: usize, last: fn() -> u64) -> u64 {
    let mut frame = [0xA5u8; 256];
    let at = core::hint::black_box(&mut frame).as_ptr() as usize;
    if at > limit {
        descend(limit, last) + u64::from(core::hint::black_box(frame)[255])
    } else {
        last()
    }
}

/// A helper thread of the child at `priority` on the stack of slot `slot`,
/// started, that runs `entry` with handle 0 of the start data, the child's
/// own process, as its argument.
fn helper(
    s: &Start,
    slot: usize,
    priority: u8,
    entry: extern "C" fn(u64) -> !,
) -> Result<Handle<Thread>, Error> {
    let own = Handle::<Process>::borrowed(s.handles[0]);
    let top = STACKS[slot].top();
    // SAFETY: each helper has a stack of its own, which nothing else uses.
    let t = unsafe {
        sys::thread_create(
            &own,
            entry,
            top,
            own.raw().0,
            priority,
            Policy::Fifo,
            buffer(slot + 1),
        )
    }?;
    sys::thread_start(&t)?;
    Ok(t)
}

/// A helper that marks HELPER and ends.
extern "C" fn mark_helper(_: u64) -> ! {
    mark(HELPER).fetch_add(1, Relaxed);
    sys::thread_exit()
}

/// A helper that marks SEEN when object_info of its process, `own`, says
/// it lives, marks HELPER and ends.
extern "C" fn alive_then_exit(own: u64) -> ! {
    let state = sys::process_state(&Handle::<Process>::borrowed(abi::Handle(own)));
    mark(SEEN).store(u64::from(state == Ok(ProcessState::Alive)), Relaxed);
    mark(HELPER).fetch_add(1, Relaxed);
    sys::thread_exit()
}

/// A helper that marks SEEN when its message buffer reads zero and takes
/// a write, marks HELPER and ends.
extern "C" fn buffer_then_exit(_: u64) -> ! {
    let word = msgbuf::address() as *mut u64;
    // SAFETY: the buffer is the thread's own page, readable and writable
    // while it lives (spec 6.2).
    let fresh = unsafe {
        let zero = word.read_volatile() == 0;
        word.write_volatile(0x5EED);
        zero && word.read_volatile() == 0x5EED
    };
    mark(SEEN).store(u64::from(fresh), Relaxed);
    mark(HELPER).fetch_add(1, Relaxed);
    sys::thread_exit()
}

/// Role::SmpSpin.
fn smp_spin(s: &Start, cpus: usize, priority: u8) -> u64 {
    if !spinners(s, cpus, priority) {
        return FAILED;
    }
    // The first thread ends; the process lives while the others do.
    sys::thread_exit()
}

// The function the debugger of Role::Debuggee patches while the threads
// call it: its first instruction is the one the debugger changes.
core::arch::global_asm!(
    ".pushsection .text.debug_step, \"ax\"",
    ".balign 4",
    ".global debug_step",
    "debug_step:",
    "mov x0, #1",
    "ret",
    ".popsection",
);

unsafe extern "C" {
    fn debug_step() -> u64;
}

/// `spinner` that calls `debug_step` on each turn and marks what it gave.
extern "C" fn stepper(cpu: u64) -> ! {
    let count = mark(cpu as usize);
    let stepped = mark(STEPPED + cpu as usize);
    loop {
        // SAFETY: the function takes nothing and returns in x0.
        stepped.store(unsafe { debug_step() }, Relaxed);
        bump(count);
    }
}

/// A spinning thread of the child on each CPU from 1 to `cpus` minus one.
fn spinners(s: &Start, cpus: usize, priority: u8) -> bool {
    spinners_at(s, cpus, priority, spinner)
}

/// `spinners` with a thread of its own function.
fn spinners_at(s: &Start, cpus: usize, priority: u8, entry: extern "C" fn(u64) -> !) -> bool {
    let own = Handle::<Process>::borrowed(s.handles[0]);
    let cpus = cpus.min(MAX_CPUS);
    let further = cpus.saturating_sub(1 + IMAGE_SPINNERS);
    if further != 0 {
        let size = (further * SPIN_STACK).next_multiple_of(PAGE as usize) as u64;
        let Ok(stacks) = sys::mem_create(size) else {
            return false;
        };
        if sys::mem_map(&own, &stacks, 0, size, SCRATCH, Access::ReadWrite).is_err() {
            return false;
        }
    }
    for cpu in 1..cpus {
        let mut x = [0; 10];
        x[0] = own.raw().0;
        x[1] = entry as *const () as u64;
        x[2] = if cpu <= IMAGE_SPINNERS {
            SPIN_STACKS[cpu - 1].top() as u64
        } else {
            (SCRATCH + (cpu - IMAGE_SPINNERS) * SPIN_STACK) as u64
        };
        x[3] = cpu as u64;
        x[4] = priority.into();
        x[5] = Policy::Fifo as u64 | ((cpu as u64 + 1) << abi::THREAD_CPU_SHIFT);
        x[6] = buffer(cpu) as u64;
        // SAFETY: each thread has a stack of its own, which nothing else uses.
        let after = unsafe { sys::raw::<{ Call::ThreadCreate.number() }>(x) };
        if Error::from_code(after[0]).is_some() {
            return false;
        }
        let t = Handle::<Thread>::from_raw(abi::Handle(after[1]));
        if sys::thread_start(&t).is_err() {
            return false;
        }
        core::mem::forget(t);
    }
    true
}

/// The handler of the entry of Role::Debuggee: counts, and steps over the
/// instruction that faulted.
unsafe fn step_over(context: *mut rt::upcall::Context) {
    bump(mark(HELPER));
    // SAFETY: the context is the live frame of the entry.
    unsafe { (*context).pc += 4 };
}

rt::upcall_entry!(step_over_entry, step_over, context);

/// Role::Debuggee.
fn debuggee(s: &Start, cpus: usize, priority: u8) -> u64 {
    // SAFETY: the handler touches the marks and its context alone.
    let bound = unsafe {
        rt::upcall::bind(step_over_entry).is_ok()
            && rt::upcall::faults(true).is_ok()
            && rt::upcall::enable().is_ok()
    };
    mark(STEP_AT).store(debug_step as *const () as u64, Relaxed);
    if !bound || !spinners_at(s, cpus, priority, stepper) {
        return FAILED;
    }
    loop {
        // SAFETY: the function takes nothing and returns in x0.
        mark(STEPPED).store(unsafe { debug_step() }, Relaxed);
        bump(mark(0));
        // A load and a store: the parent writes the next command after it
        // has seen this one take effect.
        let go = mark(GO).load(Relaxed);
        if go != 0 {
            mark(GO).store(0, Relaxed);
        }
        match go {
            // SAFETY: the `brk` is the fault the command asks for, and the
            // handler of the entry steps over it.
            1 => unsafe {
                core::arch::asm!(
                    "adr {at}, 2f",
                    "str {at}, [{slot}]",
                    "2: brk #1",
                    at = out(reg) _,
                    slot = in(reg) mark(FAULT_AT).as_ptr(),
                )
            },
            2 => return 0,
            _ => {}
        }
    }
}

/// Role::SmpSpawners.
fn smp_spawners() -> u64 {
    loop {
        match sys::process_create(2 * PAGE, 16, 1) {
            Ok(child) => {
                if child.close().is_err() {
                    return FAILED;
                }
                mark(12).fetch_add(1, Relaxed);
            }
            // The process ended under the call, or the quota is spent.
            Err(e) => return e.code(),
        }
    }
}

/// Role::Greedy: `per` threads in each of `children` processes of `quota`
/// bytes, or in its own process for 0 children, until one call fails; the
/// marks from `at` say what came of it, and the process waits with all it
/// took.
fn greedy(s: &Start, quota: u64, per: u64, children: u64, at: usize) -> u64 {
    const FIRST: u64 = 0x2000_0000;
    let own = Handle::<Process>::borrowed(s.handles[0]);
    let (mut threads, mut made) = (0, 0);
    let mut error = 0;
    'all: for _ in 0..children.max(1) {
        let child;
        let target: &Handle<Process> = if children == 0 {
            &own
        } else {
            match sys::process_create(quota, 16, 1) {
                Ok(c) => {
                    made += 1;
                    child = c;
                    &child
                }
                Err(e) => {
                    error = e.code();
                    break 'all;
                }
            }
        };
        for i in 0..per {
            let x = [
                target.raw().0,
                0x1000,
                0x10_0000,
                0,
                1,
                // Round robin: the child processes have the ceiling 1,
                // where the kernel makes no FIFO thread.
                Policy::RoundRobin as u64,
                FIRST + i * 0x1000,
                0,
                0,
                0,
            ];
            // SAFETY: the thread is stopped and never started; it runs no
            // code and uses no memory of this process.
            let after = unsafe { sys::raw::<{ Call::ThreadCreate.number() }>(x) };
            if after[0] != 0 {
                error = after[0];
                break 'all;
            }
            threads += 1;
        }
    }
    mark(at).store(threads, Relaxed);
    mark(at + 1).store(error, Relaxed);
    mark(at + 2).store(made, Relaxed);
    mark(at + 3).store(1, Relaxed);
    // Waits for good in a receive on a channel nobody sends to, so that
    // the children below it run meanwhile.
    match sys::channel_create(1) {
        Ok(c) => {
            let _ = sys::receive(&c);
            FAILED
        }
        Err(_) => FAILED,
    }
}

/// Role::SmpTimers.
fn smp_timers() -> u64 {
    let Ok(channel) = sys::channel_create(1) else {
        return FAILED;
    };
    loop {
        match sys::timer_create(&channel, 1) {
            Ok(timer) => {
                if timer.close().is_err() {
                    return FAILED;
                }
                mark(12).fetch_add(1, Relaxed);
            }
            // The process ended under the call, or the table is full.
            Err(e) => return e.code(),
        }
    }
}

/// The mark that holds the deadline of Role::SmpTimed, and the first of
/// those that count its threads, one each.
const TIMED_AT: usize = 20;
const TIMED_MARKS: usize = 21;
/// The size of the stack of a thread of Role::SmpTimed, in the pages the
/// role maps at SCRATCH.
const TIMED_STACK: usize = 2 * PAGE as usize;

/// Role::SmpTimed.
fn smp_timed(s: &Start, threads: usize, priority: u8, cpus: usize) -> u64 {
    let own = Handle::<Process>::borrowed(s.handles[0]);
    if threads > 8 || !(2..=MAX_CPUS).contains(&cpus) {
        return FAILED;
    }
    let Ok(stacks) = sys::mem_create(threads as u64 * TIMED_STACK as u64) else {
        return FAILED;
    };
    let size = threads as u64 * TIMED_STACK as u64;
    if sys::mem_map(&own, &stacks, 0, size, SCRATCH, Access::ReadWrite).is_err() {
        return FAILED;
    }
    for i in 0..threads {
        let cpu = 1 + i % (cpus - 1);
        let mut x = [0; 10];
        x[0] = own.raw().0;
        x[1] = timed_waiter as *const () as u64;
        x[2] = (SCRATCH + (i + 1) * TIMED_STACK) as u64;
        x[3] = i as u64;
        x[4] = priority.into();
        x[5] = Policy::Fifo as u64 | ((cpu as u64 + 1) << abi::THREAD_CPU_SHIFT);
        x[6] = buffer(i + 1) as u64;
        // SAFETY: each thread has a stack of its own, which nothing else uses.
        let after = unsafe { sys::raw::<{ Call::ThreadCreate.number() }>(x) };
        if Error::from_code(after[0]).is_some() {
            return FAILED;
        }
        let t = Handle::<Thread>::from_raw(abi::Handle(after[1]));
        if sys::thread_start(&t).is_err() {
            return FAILED;
        }
        core::mem::forget(t);
    }
    sys::thread_exit()
}

/// Waits in receive for its timer, which fires at the instant in mark
/// TIMED_AT, and spins once it came.
extern "C" fn timed_waiter(i: u64) -> ! {
    let count = mark(TIMED_MARKS + i as usize);
    let (Ok(channel), at) = (sys::channel_create(1), mark(TIMED_AT).load(Relaxed)) else {
        sys::thread_exit()
    };
    let Ok(timer) = sys::timer_create(&channel, 1) else {
        sys::thread_exit()
    };
    if sys::timer_set(&timer, at).is_err() {
        sys::thread_exit();
    }
    // Armed: the thread waits.
    count.store(1, Relaxed);
    let _ = sys::receive(&channel);
    loop {
        bump(count);
    }
}

extern "C" fn spinner(cpu: u64) -> ! {
    let count = mark(cpu as usize);
    loop {
        bump(count);
    }
}

/// A page of a new object at SCRATCH, RW, of the child's own process.
fn own_page(s: &Start) -> Option<(ManuallyDrop<Handle<Process>>, *mut u64)> {
    let own = Handle::<Process>::borrowed(s.handles[0]);
    let m = sys::mem_create(PAGE).ok()?;
    sys::mem_map(&own, &m, 0, PAGE, SCRATCH, Access::ReadWrite).ok()?;
    Some((own, SCRATCH as *mut u64))
}

/// Role::AsidPage.
fn asid_page(s: &Start, seed: u64, rounds: u64, wait: bool) -> u64 {
    let Some((_, at)) = own_page(s) else {
        return FAILED;
    };
    // SAFETY: the page is the child's own, readable and writable.
    unsafe { at.write_volatile(seed) };
    let limit = time::now() + 20_000_000_000;
    while wait && mark(GO).load(Relaxed) == 0 {
        if time::now() > limit {
            return FAILED;
        }
        let _ = sys::yield_now();
    }
    for _ in 0..rounds {
        let _ = sys::yield_now();
        // SAFETY: as above.
        if unsafe { at.read_volatile() } != seed {
            return MISMATCH;
        }
    }
    0
}

/// Role::UnmapAcross: the reader on the CPU the parent names.
extern "C" fn page_reader(_: u64) -> ! {
    let reads = mark(HELPER);
    loop {
        // SAFETY: the page is mapped until the main thread unmaps it, and
        // then the load is the fault the role exists for.
        unsafe { (SCRATCH as *const u64).read_volatile() };
        reads.fetch_add(1, Relaxed);
    }
}

/// Role::UnmapAcross.
fn unmap_across(s: &Start, priority: u8, cpu: u64) -> u64 {
    let Some((own, at)) = own_page(s) else {
        return FAILED;
    };
    // SAFETY: the page is the child's own, readable and writable.
    unsafe { at.write_volatile(1) };
    let mut x = [0; 10];
    x[0] = own.raw().0;
    x[1] = page_reader as *const () as u64;
    x[2] = SPIN_STACKS[0].top() as u64;
    x[4] = priority.into();
    x[5] = Policy::Fifo as u64 | ((cpu + 1) << abi::THREAD_CPU_SHIFT);
    x[6] = buffer(1) as u64;
    // SAFETY: the thread has a stack of its own, which nothing else uses.
    let after = unsafe { sys::raw::<{ Call::ThreadCreate.number() }>(x) };
    if Error::from_code(after[0]).is_some() {
        return FAILED;
    }
    let t = Handle::<Thread>::from_raw(abi::Handle(after[1]));
    if sys::thread_start(&t).is_err() {
        return FAILED;
    }
    core::mem::forget(t);
    let limit = time::now() + 10_000_000_000;
    while mark(HELPER).load(Relaxed) < 1000 {
        if time::now() > limit {
            return FAILED;
        }
        let _ = sys::yield_now();
    }
    // SAFETY: only the reader reaches the page, and it faults on it.
    if unsafe { sys::mem_unmap(&own, SCRATCH, PAGE) }.is_err() {
        return FAILED;
    }
    let until = time::now() + 3_000_000_000;
    while time::now() < until {
        let _ = sys::yield_now();
    }
    NO_FAULT
}

/// Role::LastThread.
fn last_thread(s: &Start) -> u64 {
    let own = Handle::<Process>::borrowed(s.handles[0]);
    let level = s.args[0] as u8;
    // SAFETY: the stack of slot 1 is the stopped thread's, which never
    // runs.
    let stopped = unsafe {
        sys::thread_create(
            &own,
            mark_helper,
            STACKS[1].top(),
            0,
            level,
            Policy::Fifo,
            buffer(2),
        )
    };
    match (stopped, helper(s, 0, level, alive_then_exit)) {
        (Ok(_), Ok(_)) => sys::thread_exit(),
        _ => FAILED,
    }
}

/// Role::BufferBack.
fn buffer_back(s: &Start) -> u64 {
    let own = Handle::<Process>::borrowed(s.handles[0]);
    let me = Handle::<Thread>::borrowed(s.handles[1]);
    let level = s.args[0] as u8;
    let used = || sys::process_memory(&own).map_or(0, |m| m.used);
    let before = used();
    let Ok(t) = helper(s, 0, level, buffer_then_exit) else {
        return FAILED;
    };
    let charged = used();
    // The helper runs, and ends, before the child does again.
    if sys::thread_set_priority(&me, level - 1, Policy::Fifo).is_err() {
        return FAILED;
    }
    let after = used();
    let ended = sys::thread_set_priority(&t, level, Policy::Fifo);
    let closed = t.close();
    match () {
        () if mark(SEEN).load(Relaxed) != 1 => 1,
        () if before == 0 || charged <= before => 2,
        () if after != before => 3,
        () if ended != Err(Error::BadState) || closed.is_err() => 4,
        () => 0,
    }
}

/// Role::Serve.
fn serve(s: &Start, requests: u64) -> u64 {
    let c = Handle::<Channel>::borrowed(s.handles[0]);
    for _ in 0..requests {
        let Ok(Received::Message {
            len, token, words, ..
        }) = sys::receive(&c)
        else {
            return FAILED;
        };
        let bytes = abi::inline_bytes(&words);
        if token.reply(&bytes[..len.min(abi::INLINE_MAX)]).is_err() {
            return FAILED;
        }
    }
    0
}

/// Role::Ceiling: 0 when each case of `checked` did as it must, else the
/// number of the first that did not, from 1. Handles the child makes
/// itself: one it closed, a channel, and a copy with NOTIFY of a channel
/// that closed.
fn ceiling(s: &Start, checked: Checked) -> u64 {
    let [thread, process, ..] = s.handles.map(|h| h.0);
    let (above, at) = (u64::from(CEILING) + 1, u64::from(CEILING));
    let (rr, fifo) = (Policy::RoundRobin as u64, Policy::Fifo as u64);
    let denied = Error::AccessDenied.code();
    let (bad, closed_channel) = (Error::BadHandle.code(), Error::PeerClosed.code());
    let Ok((closed, channel, left)) = made() else {
        return FAILED;
    };
    let h = channel.raw().0;
    let notify = u64::from(Rights::NOTIFY.0);
    let first_wrong = |cases: &[bool]| cases.iter().position(|&ok| !ok).map_or(0, |i| i as u64 + 1);
    match checked {
        Checked::ThreadSetPriority => {
            const N: u16 = Call::ThreadSetPriority.number();
            first_wrong(&[
                x0_alone::<N>(&[thread, above, rr], denied),
                x0_alone::<N>(&[thread, at, rr], 0),
            ])
        }
        Checked::ThreadCreate => {
            const N: u16 = Call::ThreadCreate.number();
            let args = [process, 0x1000, 0x80_1000, 7, above, fifo, 0x3000, 0, 0];
            first_wrong(&[x0_alone::<N>(&args, denied)])
        }
        Checked::ProcessCreate => {
            const N: u16 = Call::ProcessCreate.number();
            let over = abi::MAX_MEMORY;
            first_wrong(&[
                x0_alone::<N>(&[PAGE, 16, above, closed, 5, 0, 0, 0, 0], bad),
                x0_alone::<N>(&[PAGE, 16, above, 0, 0, closed, 0, 0, 0], bad),
                x0_alone::<N>(&[PAGE, 16, above, 0, 0, 0, 0, 0, 0], denied),
                x0_alone::<N>(&[over, 16, above, 0, 0, 0, 0, 0, 0], denied),
                x0_alone::<N>(&[over, 16, at, 0, 0, 0, 0, 0, 0], Error::NoMemory.code()),
            ])
        }
        Checked::ExitChannel => {
            const N: u16 = Call::ProcessCreate.number();
            let q = 2 * PAGE;
            first_wrong(&[
                x0_alone::<N>(&[q, 16, 20, closed, above, h, 0, 0, 0], bad),
                x0_alone::<N>(&[q, 16, 20, h, above, closed, 0, 0, 0], bad),
                x0_alone::<N>(&[q, 16, 20, h, above, 0, 0, 0, 0], denied),
                x0_alone::<N>(&[q, 16, 20, left, above, 0, 0, 0, 0], denied),
                x0_alone::<N>(&[q, 16, 20, left, at, 0, 0, 0, 0], closed_channel),
            ])
        }
        Checked::CreateChannel => {
            const N: u16 = Call::CreateChannel.number();
            first_wrong(&[x0_alone::<N>(&[above, 0], denied)])
        }
        Checked::Label => {
            const N: u16 = Call::HandleDuplicate.number();
            let refused = [
                x0_alone::<N>(&[closed, notify, 7, above], bad),
                x0_alone::<N>(&[h, notify, 7, above], denied),
            ];
            let Ok(first) =
                sys::handle_label(&channel, Rights::NOTIFY | Rights::DUPLICATE, 7, CEILING)
            else {
                return FAILED;
            };
            let f = first.raw().0;
            first_wrong(&[
                refused[0],
                refused[1],
                x0_alone::<N>(&[f, notify, 8, above], denied),
                x0_alone::<N>(&[f, notify, 8, at], Error::BadState.code()),
            ])
        }
        Checked::TimerCreate => {
            const N: u16 = Call::TimerCreate.number();
            first_wrong(&[x0_alone::<N>(&[h, above], denied)])
        }
    }
}

/// A handle the child closed, a channel, and a copy with NOTIFY of a
/// channel that closed with its last handle with RECEIVE.
fn made() -> Result<(u64, Handle<Channel>, u64), Error> {
    let gone = sys::channel_create(1)?;
    let closed = gone.raw().0;
    gone.close()?;
    let channel = sys::channel_create(10)?;
    let shut = sys::channel_create(10)?;
    let left = sys::handle_duplicate(&shut, Rights::NOTIFY)?;
    shut.close()?;
    Ok((closed, channel, left.into_raw().0))
}

/// x0 of a call that returns nothing else: 0, or the code of its error.
fn code(result: Result<(), Error>) -> u64 {
    result.map_or_else(Error::code, |()| 0)
}

/// Role::Service.
fn service(s: &Start) -> Result<u64, Error> {
    let requests = Handle::<Channel>::borrowed(s.handles[0]);
    let own = Handle::<Process>::borrowed(s.handles[1]);
    let Received::Message {
        mut handles,
        token,
        words,
        ..
    } = sys::receive(&requests)?
    else {
        return Ok(FAILED);
    };
    let (Some((kind, rights)), 1) = (handles.info(0), handles.len()) else {
        return Ok(FAILED);
    };
    let m = handles.take::<Memory>(0)?;
    let (len, word) = (words[0], words[1]);
    let mut answer = [0; 8];
    answer[0] = abi::msgbuf::info(kind, rights);
    let shared = sys::mem_map(&own, &m, 0, len, SHARED, Access::ReadWrite);
    answer[3] = code(shared);
    if shared.is_err() {
        answer[4] = code(sys::mem_map(&own, &m, 0, len, SHARED, Access::ReadExec));
        sys::mem_map(&own, &m, 0, len, SHARED, Access::Read)?;
        // SAFETY: the calls must fail; had they passed, the pages would
        // only have become writable or executable.
        unsafe {
            answer[5] = code(sys::mem_protect(&own, SHARED, len, Access::ReadWrite));
            answer[6] = code(sys::mem_protect(&own, SHARED, len, Access::ReadExec));
        }
    }
    let at = SHARED as *mut u64;
    // SAFETY: the mapping shows `len` bytes at SHARED, readable, and
    // writable when `shared` passed; nothing else uses them.
    unsafe {
        answer[2] = at.read_volatile();
        answer[1] =
            (0..len as usize / 8).fold(0u64, |sum, i| sum.wrapping_add(at.add(i).read_volatile()));
        if shared.is_ok() {
            at.add(1).write_volatile(word);
        }
        sys::mem_unmap(&own, SHARED, len)?;
    }
    m.close()?;
    token.reply(&abi::inline_bytes(&answer)[..7 * 8])?;
    Ok(0)
}

/// Role::Provider.
fn provide(s: &Start) -> Result<u64, Error> {
    let requests = Handle::<Channel>::borrowed(s.handles[0]);
    let own = Handle::<Process>::borrowed(s.handles[1]);
    let Received::Message { token, words, .. } = sys::receive(&requests)? else {
        return Ok(FAILED);
    };
    let (pages, seed) = (words[0], words[1]);
    let len = pages * PAGE;
    let m = sys::mem_create(len)?;
    sys::mem_map(&own, &m, 0, len, SHARED, Access::ReadWrite)?;
    let at = SHARED as *mut u64;
    // SAFETY: the mapping shows the object's `len` bytes at SHARED,
    // readable and writable, and nothing else uses them.
    unsafe {
        for i in 0..len as usize / 8 {
            at.add(i).write_volatile(seed + i as u64);
        }
        sys::mem_unmap(&own, SHARED, len)?;
    }
    let used = sys::process_memory(&own)?.used;
    let copy = sys::handle_duplicate(&m, Rights::MAP_READ | Rights::TRANSFER)?;
    m.close()?;
    token
        .reply_handles(&used.to_le_bytes(), [copy.erase()])
        .map_err(|r| r.error)?;
    Ok(0)
}

/// Role::Rtc: the binding comes in the reply to BIND and stays with the
/// child; the request after the interrupt, or with word 0 other than 0 the
/// one after the reply, waits until the child dies.
fn drive(s: &Start) -> Result<u64, Error> {
    let c = sys::channel_create(1)?;
    let notify = sys::handle_duplicate(&c, Rights::NOTIFY | Rights::TRANSFER)?;
    let hold = s.args[0] != 0;
    let mut reply = if hold {
        let seen = sys::handle_duplicate(&c, Rights::RECEIVE | Rights::TRANSFER)?;
        let handles = [notify.erase(), seen.erase()];
        sys::send_handles(&parent(), &BIND.to_le_bytes(), handles).map_err(|r| r.error)?
    } else {
        sys::send_handles(&parent(), &BIND.to_le_bytes(), [notify.erase()]).map_err(|r| r.error)?
    };
    let (Some((kind, rights)), 1) = (reply.handles.info(0), reply.handles.len()) else {
        return Ok(FAILED);
    };
    // The binding stays with the child until it ends.
    let _binding = reply.handles.take_any(0)?;
    if hold {
        sys::send(&parent(), &BIND.to_le_bytes())?;
        return Ok(FAILED);
    }
    let Received::Notification {
        source,
        label,
        bits,
        count,
    } = sys::receive(&c)?
    else {
        return Ok(FAILED);
    };
    let words = [
        abi::msgbuf::info(kind, rights),
        source.code(),
        label,
        bits,
        count.into(),
        0,
        0,
        0,
    ];
    sys::send(&parent(), &abi::inline_bytes(&words)[..5 * 8])?;
    Ok(FAILED)
}

/// Role::BadHandle.
fn bad_handle() -> Result<u64, Error> {
    let gone = sys::channel_create(1)?;
    let value = gone.raw();
    gone.close()?;
    match sys::notify(&Handle::<Channel>::borrowed(value), 1) {
        Ok(()) => Ok(FAILED),
        Err(e) => Ok(e.code()),
    }
}

/// Role::DoubleClose.
fn double_close() -> Result<u64, Error> {
    let c = sys::channel_create(1)?;
    let twin = Handle::<Channel>::from_raw(c.raw());
    c.close()?;
    drop(twin);
    Ok(0)
}

/// Role::Server and Role::Busy: the code of the error the loop ended with.
fn serve_sessions(s: &Start, busy: bool) -> u64 {
    let c = Handle::<Channel>::borrowed(s.handles[0]);
    let to = parent();
    let heartbeat = (s.args[0] != 0).then(|| Heartbeat {
        to: &to,
        period_ns: s.args[0],
        priority: s.args[1] as u8,
    });
    let mut server = Server {
        clients: 0,
        own: Handle::borrowed(s.handles[0]),
        spin: busy.then(|| Handle::borrowed(s.handles[1])),
    };
    let config = Config {
        issued: server::ISSUED,
        heartbeat,
    };
    mark(SERVED_AT).store(time::ticks_to_ns(time::now()), Relaxed);
    service::PROBE.store((mark(HB_T0) as *const AtomicU64).cast_mut(), Relaxed);
    service::run::<_, { server::SESSIONS_MAX }, { server::HELD }>(&c, &mut server, config).code()
}

/// The test service (child::server): the clients with a session, a view
/// of its channel, and for Role::Busy the channel its handler of BUSY
/// spins on.
struct Server {
    clients: u32,
    own: ManuallyDrop<Handle<Channel>>,
    spin: Option<ManuallyDrop<Handle<Channel>>>,
}

/// What the test service keeps for a client: whether it counts in
/// `Server::clients`.
#[derive(Default)]
struct Client {
    counted: bool,
}

impl Service<{ server::HELD }> for Server {
    const VERSION: u16 = server::VERSION;
    const METHODS: &'static [u16] = &server::METHODS;
    type Data = Client;

    fn request(
        &mut self,
        s: &mut Session<Client, { server::HELD }>,
        r: &mut Request<'_>,
    ) -> Answer {
        if !s.data.counted {
            s.data.counted = true;
            self.clients += 1;
        }
        if r.body().finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        match r.method() {
            server::KEEP => match r.handles.take_any(0) {
                Ok(h) => s.keep(h).map(drop).into(),
                Err(_) => Answer::Status(Status::BadSize),
            },
            server::ISSUE => s.issue().into(),
            server::RETURN => {
                s.release();
                Answer::Status(Status::Ok)
            }
            server::DEFER => {
                if let Some(p) = r.defer() {
                    // A full session answers LIMIT_REACHED itself.
                    let _ = s.hold(p);
                }
                Answer::Deferred
            }
            server::SESSIONS => {
                let w = r.reply();
                // Eight bytes fit.
                let _ = w.u32(Status::Ok.code()).and(w.u32(self.clients));
                Answer::Reply(Outgoing::new())
            }
            server::BUSY => match &self.spin {
                Some(spin) => {
                    mark(SPINS).fetch_add(1, Relaxed);
                    while sys::try_receive(spin) == Err(Error::WouldBlock) {
                        let _ = sys::yield_now();
                    }
                    Answer::Status(Status::Ok)
                }
                None => Answer::Status(Status::Kernel(Error::BadState)),
            },
            server::LEND => match sys::handle_duplicate(&*self.own, Rights::SEND) {
                Ok(copy) => {
                    let w = r.reply();
                    // Four bytes fit.
                    let _ = w.u32(Status::Ok.code());
                    Answer::Reply([copy.erase()].into())
                }
                Err(e) => Answer::Status(Status::Kernel(e)),
            },
            _ => Answer::Status(Status::UnknownMethod),
        }
    }

    fn gone(&mut self, s: &mut Session<Client, { server::HELD }>) {
        if s.data.counted {
            self.clients -= 1;
        }
    }
}
