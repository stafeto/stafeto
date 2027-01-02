// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `fork` by a full copy (spec 2, 3.2; 5d). The calling thread keeps its
//! registers of the AAPCS64 callee (x19 to x30, the stack pointer, d8 to
//! d15, FPCR, FPSR and TPIDR_EL0) in CONTEXT (`point`), and the process
//! service makes the child's record and process with the loader in it
//! (ForkStart, with the classes of the process's actions for the child's
//! page). The loader of the child takes the objects of the layer's memory
//! map (Fork, Regions), copies them into objects the child pays for at the
//! same addresses (Go), and once ForkCommit made the child live it writes
//! the child's handles into TRANSFER and jumps to `resume`, which takes
//! the registers back from the copy of CONTEXT and returns 0 from `point`
//! on the copy of the caller's stack. A program init started has no
//! segments in its map, and gets ENOSYS. No copy on write: the child pays
//! for every page it gets. `fork` stops the process's other threads first
//! (crate::signals::stop_others, as exec does): each parks outside every
//! critical section of the layer, so no lock of the layer is held in the
//! copy, and the child has the calling thread alone. relibc's lock of its
//! allocator is the calling thread's through its pthread_atfork handlers.
//! `fork` gives the child clones of the process's sessions too, and the
//! child binds every part of the layer to its own handles (`child`)
//! before it returns.

use crate::constants::*;
use crate::process::{ask, ask_loader, load_errno, request, start_errno};
use core::cell::UnsafeCell;
#[cfg(feature = "fork-observe")]
use core::sync::atomic::AtomicUsize;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use proto_loader::{Fork, Method, REGIONS_MAX, Region, TRANSFER_SIZE};
use proto_wire::{Reader, Status, Writer};
use rt::abi::{Access, MESSAGE_MAX, Rights};
use rt::handle::{Channel, Handle, Memory, Outgoing};

static PROBE_LOADING_PID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The child whose loader is at an explicitly installed fork window.
pub fn probe_loading_pid() -> u32 {
    PROBE_LOADING_PID.load(Ordering::Acquire)
}

/// The registers of the callee the calling thread had at `point`: x19 to
/// x30, the stack pointer, d8 to d15, FPCR, FPSR and TPIDR_EL0.
#[repr(C)]
struct Registers {
    x: [u64; 12],
    sp: u64,
    d: [u64; 8],
    fpcr: u64,
    fpsr: u64,
    tpidr: u64,
}

struct Context(UnsafeCell<Registers>);
// SAFETY: only `point` writes it, one fork at a time (FORKING), and only
// `resume` reads it, in the child, before anything else runs there.
unsafe impl Sync for Context {}
static CONTEXT: Context = Context(UnsafeCell::new(Registers {
    x: [0; 12],
    sp: 0,
    d: [0; 8],
    fpcr: 0,
    fpsr: 0,
    tpidr: 0,
}));
const _: () = {
    assert!(core::mem::offset_of!(Registers, sp) == 96);
    assert!(core::mem::offset_of!(Registers, d) == 104);
    assert!(core::mem::offset_of!(Registers, fpcr) == 168);
    assert!(core::mem::offset_of!(Registers, tpidr) == 184);
};

/// Where the child's loader writes its handles and map
/// (proto_loader::write_transfer), in the layer's data.
#[repr(C, align(8))]
struct Transfer(UnsafeCell<[u8; TRANSFER_SIZE]>);
// SAFETY: only the child's loader writes it, before the child runs, and
// the child alone reads it then.
unsafe impl Sync for Transfer {}
static TRANSFER: Transfer = Transfer(UnsafeCell::new([0; TRANSFER_SIZE]));

/// One fork of the process at a time: CONTEXT and TRANSFER are one.
static FORKING: AtomicBool = AtomicBool::new(false);

/// Keeps the registers of the callee in CONTEXT and tail-calls `work`
/// with `arg`: `work`'s value comes back to the caller of `point`. In the
/// child `resume` returns 0 from it.
///
/// # Safety
/// One call at a time (FORKING); `work` writes nothing of the caller's
/// frame that the child may not see as it was then.
#[unsafe(naked)]
unsafe extern "C" fn point(work: extern "C" fn(u64) -> i64, arg: u64) -> i64 {
    core::arch::naked_asm!(
        "adrp x9, {context}",
        "add x9, x9, :lo12:{context}",
        "stp x19, x20, [x9, #0]",
        "stp x21, x22, [x9, #16]",
        "stp x23, x24, [x9, #32]",
        "stp x25, x26, [x9, #48]",
        "stp x27, x28, [x9, #64]",
        "stp x29, x30, [x9, #80]",
        "mov x10, sp",
        "str x10, [x9, #96]",
        "stp d8, d9, [x9, #104]",
        "stp d10, d11, [x9, #120]",
        "stp d12, d13, [x9, #136]",
        "stp d14, d15, [x9, #152]",
        "mrs x10, fpcr",
        "str x10, [x9, #168]",
        "mrs x10, fpsr",
        "str x10, [x9, #176]",
        "mrs x10, tpidr_el0",
        "str x10, [x9, #184]",
        "mov x9, x0",
        "mov x0, x1",
        "br x9",
        context = sym CONTEXT,
    )
}

/// The child's first instruction, where its loader jumps: the registers
/// of CONTEXT back, TPIDR_EL0 among them (written at EL0), and 0 from
/// `point` to its caller.
#[unsafe(naked)]
unsafe extern "C" fn resume() -> ! {
    core::arch::naked_asm!(
        "adrp x9, {context}",
        "add x9, x9, :lo12:{context}",
        "ldp x19, x20, [x9, #0]",
        "ldp x21, x22, [x9, #16]",
        "ldp x23, x24, [x9, #32]",
        "ldp x25, x26, [x9, #48]",
        "ldp x27, x28, [x9, #64]",
        "ldp x29, x30, [x9, #80]",
        "ldr x10, [x9, #96]",
        "mov sp, x10",
        "ldp d8, d9, [x9, #104]",
        "ldp d10, d11, [x9, #120]",
        "ldp d12, d13, [x9, #136]",
        "ldp d14, d15, [x9, #152]",
        "ldr x10, [x9, #168]",
        "msr fpcr, x10",
        "ldr x10, [x9, #176]",
        "msr fpsr, x10",
        "ldr x10, [x9, #184]",
        "msr tpidr_el0, x10",
        "mov x0, #0",
        "ret",
        context = sym CONTEXT,
    )
}

/// Where a fork came out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forked {
    /// In the parent, with the child's PID.
    Parent(i32),
    /// In the child: nothing of the layer is bound to it yet.
    Child,
}

/// What the parent's work came to, in the frame of `copy`'s caller.
/// The sessions for the child are raw values: a copy of them in the
/// child names nothing of its own, and nothing there may close them.
struct Work {
    window: Option<fn()>,
    sessions: Sessions,
    result: Result<i32, i32>,
}

/// The values of the sessions a fork gives the child's loader (Handles),
/// by proto_loader::Slot: Files, Clock, Driver, Pipes, Terminal, Entropy, Display, Net, Packages,
/// Data and Layer; 0 for none.
#[derive(Clone, Copy, Default)]
pub struct Sessions {
    pub files: u64,
    pub clock: u64,
    pub uart: u64,
    pub pipes: u64,
    pub terminal: u64,
    pub entropy: u64,
    pub display: u64,
    pub net: u64,
    pub packages: u64,
    pub data: u64,
    pub layer: u64,
}

impl Sessions {
    /// Declare the original session snapshot before any transfer probe can
    /// remove an offered handle. A bound layer also needs Files and Clock.
    fn required_mask(self) -> u32 {
        use proto_loader::Slot;
        let mut mask = 0;
        for (slot, raw) in [
            (Slot::Files, self.files),
            (Slot::Clock, self.clock),
            (Slot::Driver, self.uart),
            (Slot::Pipes, self.pipes),
            (Slot::Terminal, self.terminal),
            (Slot::Entropy, self.entropy),
            (Slot::Display, self.display),
            (Slot::Net, self.net),
            (Slot::Packages, self.packages),
            (Slot::Data, self.data),
            (Slot::Layer, self.layer),
        ] {
            if raw != 0 {
                mask |= slot.bit();
            }
        }
        if self.files != 0 || self.clock != 0 {
            mask |= Slot::Files.bit() | Slot::Clock.bit();
        }
        mask
    }

    /// The parent's own sessions go: those of a fork that never came to
    /// its loader.
    fn close(self) {
        for raw in [
            self.files,
            self.clock,
            self.uart,
            self.pipes,
            self.terminal,
            self.entropy,
            self.display,
            self.net,
            self.packages,
            self.data,
            self.layer,
        ] {
            if raw != 0 {
                drop(Handle::<Channel>::from_raw(rt::abi::Handle(raw)));
            }
        }
    }
}

extern "C" fn work(arg: u64) -> i64 {
    // SAFETY: `copy` passes its own Work, which lives across `point`.
    let work = unsafe { &mut *(arg as *mut Work) };
    let sessions = core::mem::take(&mut work.sessions);
    work.result = parent(work.window, sessions);
    1
}

/// The copy of the calling process into a child (the module's text): in
/// the parent the child's PID once ForkCommit made it live, or the errno
/// of why none came (the child gone): ENOSYS for a program without
/// segments in its map, EAGAIN past the service's limits or while another
/// fork of the process goes on, ENOMEM past the pool or the child's quota.
/// `window` runs in the parent once the copy is ready, before ForkCommit
/// (the probes). The child's loader gets `sessions` (Handles), which the
/// parent has no more afterwards. In the child nothing of the layer is
/// bound to it: the caller binds it before it calls anything of the layer.
pub fn copy(window: Option<fn()>, sessions: Sessions) -> Result<Forked, i32> {
    if FORKING.swap(true, Ordering::AcqRel) {
        sessions.close();
        return Err(EAGAIN);
    }
    let mut w = Work {
        window,
        sessions,
        result: Err(EIO),
    };
    // The child starts at depth 0 in the kernel: it takes the nesting noted here.
    crate::signals::note_nesting();
    // SAFETY: one fork at a time (FORKING); `work` writes only `w`.
    let from = unsafe { point(work, (&raw mut w) as u64) };
    if from != 0 {
        crate::signals::clear_nesting();
    }
    if from == 0 {
        // The child's own flag, which the copy took raised.
        FORKING.store(false, Ordering::Release);
        return Ok(Forked::Child);
    }
    FORKING.store(false, Ordering::Release);
    w.result.map(Forked::Parent)
}

/// Handles: the sessions for the child to its loader `c`, each that is
/// there; they move whatever comes of it. Four go in one message, the rest
/// (the entropy, display, network and package services') in a second and third.
fn give(c: &Handle<Channel>, sessions: Sessions) -> Result<(), i32> {
    use proto_loader::Slot;
    let session = |raw: u64| (raw != 0).then(|| Handle::<Channel>::from_raw(rt::abi::Handle(raw)));
    let given = [
        (Slot::Files, session(sessions.files)),
        (Slot::Clock, session(sessions.clock)),
        (Slot::Driver, session(sessions.uart)),
        (Slot::Pipes, session(sessions.pipes)),
        (Slot::Terminal, session(sessions.terminal)),
        (Slot::Entropy, session(sessions.entropy)),
        (Slot::Display, session(sessions.display)),
        (Slot::Net, session(sessions.net)),
        (Slot::Packages, session(sessions.packages)),
        (Slot::Data, session(sessions.data)),
        (Slot::Layer, session(sessions.layer)),
    ];
    match crate::process::give_sessions(c, given) {
        0 => Ok(()),
        _ => Err(EIO),
    }
}

/// The regions of the memory map as the child's loader takes them, with
/// a copy of each handle (MAP_READ, TRANSFER) for it.
struct Regions {
    count: usize,
    regions: [Option<(Region, Handle<Memory>)>; REGIONS_MAX],
}

/// The child binds one object for each run of adjoining regions of one
/// object of the parent's (and for each shared region), so at most one for
/// each piece of the parent's map, and the table of objects holds as many
/// as the table of pieces: a map of the parent fits the child's. `child()`
/// adds nothing to the map (the page of the clock and the buffers of the
/// threads lie outside it).
const _: () = assert!(posix_map::MAX_OBJECTS >= posix_map::MAX_PIECES);

/// The copy of a region's handle that the guest probe lets fail, counted down to 1; 0 for none.
static FAIL_COPY: AtomicU32 = AtomicU32::new(0);

/// The `n`th copy of a region's handle from now on fails, as one the table has no room for.
pub fn probe_fail_copy(n: u32) {
    FAIL_COPY.store(n, Ordering::Release);
}

fn copy_fails() -> bool {
    cfg!(feature = "read-probe")
        && FAIL_COPY.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            == Ok(1)
}

/// The map's regions, under the heap's lock; ENOSYS when no code region
/// holds `resume` (a program init started), ENOMEM when a copy of a handle
/// fails.
fn regions() -> Result<Regions, i32> {
    let mut out = Regions {
        count: 0,
        regions: [const { None }; REGIONS_MAX],
    };
    let at = resume as *const () as u64;
    // The values under the heap's lock, the copies of the handles out of
    // it: every other thread is stopped, so the map stays as it is.
    let mut seen = [(
        Region {
            address: 0,
            pages: 0,
            access: Access::Read,
            offset: 0,
            shared: false,
            image: false,
            lazy: false,
        },
        0u64,
    ); REGIONS_MAX];
    let count = crate::allocation::regions(|map| {
        let mut count = 0;
        let given = map.iter().filter(|piece| {
            let object = map.object(piece.object());
            !object.special()
                || object.kind == posix_map::Kind::RoomMap
                || crate::inflight::keeps(object.kind, piece.address, piece.pages())
        });
        for piece in given {
            let object = map.object(piece.object());
            let Some(place) = seen.get_mut(count) else {
                break;
            };
            *place = (
                Region {
                    address: piece.address as u64,
                    pages: u32::try_from(piece.pages()).map_err(|_| ENOMEM)?,
                    access: piece.access(),
                    offset: u32::try_from(piece.offset()).map_err(|_| ENOMEM)?,
                    shared: object.shared,
                    image: object.image
                        && matches!(piece.access(), Access::Read | Access::ReadExec),
                    lazy: object.lazy,
                },
                object.handle.raw().0,
            );
            count += 1;
        }
        Ok::<usize, i32>(count)
    })?;
    let mut code = false;
    for (region, raw) in &seen[..count] {
        code |= region.access == Access::ReadExec && region.holds(at);
        if copy_fails() {
            return Err(ENOMEM);
        }
        let held = Handle::<Memory>::borrowed(rt::abi::Handle(*raw));
        let copy = if region.image {
            // The image goes on to the child as the same object: the code
            // with the right to execute, never to write.
            let exec = if region.access == Access::ReadExec {
                Rights::MAP_EXEC
            } else {
                Rights::NONE
            };
            rt::sys::handle_duplicate(
                &*held,
                Rights::MAP_READ | exec | Rights::DUPLICATE | Rights::TRANSFER,
            )
        } else if region.shared {
            // A shared object goes on to the child with the right to write
            // it when the parent's handle has it, and to be copied again.
            rt::sys::handle_duplicate(
                &*held,
                Rights::MAP_READ | Rights::MAP_WRITE | Rights::DUPLICATE | Rights::TRANSFER,
            )
            .or_else(|_| {
                rt::sys::handle_duplicate(
                    &*held,
                    Rights::MAP_READ | Rights::DUPLICATE | Rights::TRANSFER,
                )
            })
        } else {
            // A private region, a lazy stack too: the handle of a lazy object
            // may be read in the child, which maps it read-only and takes
            // frames of its own for the pages that have them.
            rt::sys::handle_duplicate(&*held, Rights::MAP_READ | Rights::TRANSFER)
        }
        .map_err(|_| ENOMEM)?;
        out.regions[out.count] = Some((*region, copy));
        out.count += 1;
    }
    if code { Ok(out) } else { Err(ENOSYS) }
}

/// The parent's side of a fork: ForkStart, then Fork, Regions and Go
/// through the child's loader, the window and ForkCommit; ForkAbort when
/// anything fails after ForkStart.
fn parent(window: Option<fn()>, sessions: Sessions) -> Result<i32, i32> {
    #[cfg(feature = "change-probe")]
    crate::lock_call::before_copy();
    let regions = match regions() {
        Ok(regions) => regions,
        Err(errno) => {
            sessions.close();
            return Err(errno);
        }
    };
    step(4);
    let level = crate::threads::own_block()
        .base_level
        .load(Ordering::Relaxed) as u8;
    let page = crate::process::page();
    let start = proto_process::ForkStart {
        level,
        ignored: page.ignored.load(Ordering::Acquire),
        caught: page.caught.load(Ordering::Acquire),
        flags: page.flags.load(Ordering::Acquire) & proto_process::PAGE_FLAGS,
    };
    let mut w = Writer::new();
    proto_process::Method::ForkStart
        .header()
        .write(&mut w)
        .map_err(|_| EIO)?;
    start.write(&mut w).map_err(|_| EIO)?;
    let mut buffer = [0; rt::abi::MESSAGE_MAX];
    // The other threads stand while this one is here (`stop_others`), so a wait for a place
    // of the loaders is for a process with no other thread.
    let mut reply = match crate::process::send_start(w.as_bytes(), live_threads() == 1) {
        Ok(reply) => reply,
        Err(_) => {
            sessions.close();
            return Err(EAGAIN);
        }
    };
    let mut r = proto_wire::Reader::new(reply.bytes(&mut buffer));
    let status = Status::from_code(r.u32().unwrap_or(proto_wire::BAD_SIZE));
    let pid = r.u32().unwrap_or(0);
    let c = reply.handles.take::<Channel>(0);
    let c = match (status, c) {
        (Status::Ok, Ok(c)) => c,
        (status, _) => {
            REFUSED.store(status.code(), Ordering::Relaxed);
            sessions.close();
            return Err(if status == Status::Ok {
                EIO
            } else {
                start_errno(status)
            });
        }
    };
    PROBE_LOADING_PID.store(pid, Ordering::Release);
    let made = make(&c, regions, sessions, window);
    step(9);
    let method = match made {
        Ok(()) => proto_process::Method::ForkCommit,
        Err(_) => proto_process::Method::ForkAbort,
    };
    let told = ask(&request(method, &[pid])?);
    made.and(told).map(|_| pid as i32)
}

/// Fork, Regions, Handles with `sessions` and Go through the child's
/// loader `c`, then `window`.
fn make(
    c: &Handle<Channel>,
    regions: Regions,
    sessions: Sessions,
    window: Option<fn()>,
) -> Result<(), i32> {
    // SAFETY: only CONTEXT's address and its stack pointer, which `point`
    // wrote before this ran.
    let sp = unsafe { (*CONTEXT.0.get()).sp };
    let fork = Fork {
        pc: resume as *const () as u64,
        sp,
        transfer: TRANSFER.0.get() as u64,
        regions: regions.count as u32,
        required_mask: sessions.required_mask(),
    };
    let mut w = Writer::new();
    Method::Fork.header().write(&mut w).map_err(|_| EIO)?;
    fork.write(&mut w).map_err(|_| EIO)?;
    step(5);
    if ask_loader(c, &w, None) != 0 {
        sessions.close();
        return Err(EIO);
    }
    step(6);
    give(c, sessions)?;
    step(7);
    let Regions { count, regions } = regions;
    let mut list = regions.into_iter().take(count).flatten().peekable();
    while list.peek().is_some() {
        let mut w = Writer::new();
        Method::Regions.header().write(&mut w).map_err(|_| EIO)?;
        let mut handles = Outgoing::new();
        for (region, handle) in list.by_ref().take(rt::abi::MESSAGE_HANDLES) {
            region.write(&mut w).map_err(|_| EIO)?;
            handles.push(handle.erase()).map_err(|_| EIO)?;
        }
        if ask_loader(c, &w, Some(handles)) != 0 {
            return Err(EIO);
        }
        let early = EARLY.swap(0, Ordering::AcqRel);
        if early != 0 {
            // SAFETY: only `probe_early_window` stores a value, a `fn()`.
            let early: fn() = unsafe { core::mem::transmute::<usize, fn()>(early) };
            early();
        }
    }
    step(8);
    let mut w = Writer::new();
    Method::Go.header().write(&mut w).map_err(|_| EIO)?;
    match ask_loader(c, &w, None) {
        0 => {}
        code => return Err(load_errno(code)),
    }
    if let Some(window) = window {
        window();
    }
    Ok(())
}

/// The probe of a bare fork (5d): every signal of the caller held across
/// the copy; in the child `child` runs on the copy with nothing of the
/// layer bound and the process exits with its value; in the parent the
/// mask comes back and the child's PID, or the errno.
pub fn probe_bare(child: impl FnOnce() -> i32, window: Option<fn()>) -> Result<i32, i32> {
    let block = crate::threads::own_block();
    let mask = block.mask.swap(!0, Ordering::SeqCst);
    match copy(window, Sessions::default()) {
        Ok(Forked::Child) => rt::sys::process_exit(child() as u64 & 0xFF),
        result => {
            block.mask.store(mask, Ordering::SeqCst);
            crate::signals::deliver_now();
            result.map(|forked| match forked {
                Forked::Parent(pid) => pid,
                Forked::Child => 0,
            })
        }
    }
}

/// The probe of a load of ForkStart that never gets its copy: SpawnCommit
/// of the child (ESRCH: no child of SpawnStart), ForkCommit (EIO: the
/// loader is not ready), then ForkAbort; the child's PID in `pid`, and 0
/// when the two were refused so, else the errno each gave in the bytes.
pub fn probe_abort(pid: &mut i32) -> i32 {
    use proto_process::Method::{ForkAbort, ForkCommit, ForkStart, SpawnCommit};
    let mut w = Writer::new();
    let start = proto_process::ForkStart {
        level: crate::threads::own_block()
            .base_level
            .load(Ordering::Relaxed) as u8,
        ignored: 0,
        caught: 0,
        flags: 0,
    };
    if ForkStart.header().write(&mut w).is_err() || start.write(&mut w).is_err() {
        return EIO;
    }
    let mut buffer = [0; rt::abi::MESSAGE_MAX];
    let Ok(mut reply) = crate::process::send_again(&w) else {
        return EIO;
    };
    let mut r = proto_wire::Reader::new(reply.bytes(&mut buffer));
    let status = Status::from_code(r.u32().unwrap_or(proto_wire::BAD_SIZE));
    if status != Status::Ok {
        return start_errno(status);
    }
    let child = r.u32().unwrap_or(0);
    let _c = reply.handles.take::<Channel>(0);
    *pid = child as i32;
    let errno = |method| match request(method, &[child]).and_then(|w| ask(&w)) {
        Ok(_) => 0,
        Err(errno) => errno,
    };
    let spawn = errno(SpawnCommit);
    let early = errno(ForkCommit);
    let _ = errno(ForkAbort);
    if spawn == ESRCH && early == EIO {
        0
    } else {
        spawn | early << 8
    }
}

/// Loads of ForkStart the caller leaves open, with no commit and no abort,
/// until the service refuses one: the client that holds places of the
/// loaders (#719). The copies of C are kept, so the loads end with the
/// process alone. The number held in the low byte and the errno of the
/// refusal above it (0 for none in `HELD_MOST` calls).
pub fn probe_hold_loads() -> i32 {
    use proto_process::Method::ForkStart;
    const HELD_MOST: i32 = 8;
    let start = proto_process::ForkStart {
        level: crate::threads::own_block()
            .base_level
            .load(Ordering::Relaxed) as u8,
        ignored: 0,
        caught: 0,
        flags: 0,
    };
    let mut w = Writer::new();
    if ForkStart.header().write(&mut w).is_err() || start.write(&mut w).is_err() {
        return EIO << 8;
    }
    for held in 0..HELD_MOST {
        let mut buffer = [0; rt::abi::MESSAGE_MAX];
        let Ok(mut reply) = crate::process::send_again(&w) else {
            return held | EIO << 8;
        };
        let mut r = proto_wire::Reader::new(reply.bytes(&mut buffer));
        let status = Status::from_code(r.u32().unwrap_or(proto_wire::BAD_SIZE));
        if status != Status::Ok {
            return held | start_errno(status) << 8 | (status.code() as i32) << 16;
        }
        core::mem::forget(reply.handles.take::<Channel>(0));
    }
    HELD_MOST
}

/// How many shared objects the memory map holds, for the probes.
pub fn probe_shared_objects() -> u64 {
    crate::allocation::regions(|map| map.objects().filter(|(_, o)| o.shared).count() as u64)
}

/// The most mappings an object of the memory map has, for the probe that
/// a child's loader leaves no mapping of the parent's objects behind. The
/// objects of the image are left out: the child maps them too (3.12.1).
pub fn probe_mappings() -> u64 {
    crate::allocation::regions(|map| {
        map.objects()
            .filter(|(_, o)| !o.image)
            .filter_map(|(_, o)| rt::sys::memory_info(&o.handle).ok())
            .map(|info| info.mappings)
            .max()
            .unwrap_or(0)
    })
}

/// What the probe of the shared image asks about the object that holds
/// `address`, for the probes: the mappings of the object now, the bytes of
/// the process's own quota in use, whether a copy of the object's handle
/// with MAP_WRITE is granted (1) or refused (0), the pages of the piece
/// and whether the layer marks the object as image (1 or 0); None when no
/// piece holds `address`.
pub fn probe_image(address: usize) -> Option<[u64; 5]> {
    let (handle, pages, image) = crate::allocation::regions(|map| {
        let piece = map.piece(map.find(address)?);
        let object = map.object(piece.object());
        Some((
            Handle::<Memory>::borrowed(object.handle.raw()),
            piece.pages() as u64,
            u64::from(object.image),
        ))
    })?;
    let mappings = rt::sys::memory_info(&handle).ok()?.mappings;
    let used = rt::sys::process_memory(crate::allocation::process())
        .ok()?
        .used;
    let writable =
        rt::sys::handle_duplicate(&*handle, Rights::MAP_READ | Rights::MAP_WRITE).is_ok();
    Some([mappings, used, u64::from(writable), pages, image])
}

/// fork ([P24-FORK]; spec 2, 3.2): the calling thread holds every signal
/// from here to its return, so a signal to the process waits on its page
/// and one to its group reaches the child's page too (ForkStart writes
/// the classes before the child's record is a target). The child gets
/// clones of the process's sessions with the RAM files (sharing the
/// descriptions of the descriptors without FD_CLOFORK, and so their
/// offsets), the clock and the console's input, and binds every part of
/// the layer to its own handles (`child`) before its return; its thread
/// keeps its mask and has no pending signal. The child's PID in the
/// parent, 0 in the child; EAGAIN, ENOMEM or ENOSYS as `copy` says, and
/// for a service out of clones.
pub fn fork(window: Option<fn()>) -> Result<i32, i32> {
    let result = fork_held(window);
    deliver_after_fork();
    result
}

/// The signals that waited during `fork_held` are delivered now.
pub fn deliver_after_fork() {
    crate::signals::route();
    crate::signals::deliver_now();
}

/// `fork`, with the delivery of the signals that came meanwhile left to the
/// caller (`deliver_after_fork`): a library that holds locks around the call
/// (relibc's allocator and standard streams) lets them go first, since a
/// handler may use them.
pub fn fork_held(window: Option<fn()>) -> Result<i32, i32> {
    // A process that claimed the network device keeps it alone (spec 6,
    // 3.9): a child would share the device's memory with no driver.
    if crate::fast::claimed() {
        return Err(crate::constants::EPERM);
    }
    // The subscriptions an `epoll_pwait` kept stay in the parent.
    crate::epoll::forking();
    // A program init started has no code in its map: nothing to stop for.
    let at = resume as *const () as u64;
    let code = crate::allocation::regions(|map| {
        map.iter().any(|r| {
            r.access() == Access::ReadExec
                && (r.address as u64..r.address as u64 + r.pages() as u64 * 4096).contains(&at)
        })
    });
    if !code {
        return Err(ENOSYS);
    }
    // The stacks and blocks of the threads that ended go first: the child has
    // no record of them to free them by, and its quota would pay for their
    // copies. Deliberate breakage: they are copied.
    if !cfg!(feature = "break-fork-copies-ended") {
        crate::relibc::collect();
    }
    let block = crate::threads::own_block();
    let mask = block.mask.swap(!0, Ordering::SeqCst);
    step(1);
    REFUSED.store(0, Ordering::Relaxed);
    RAW.store(0, Ordering::Relaxed);
    sub(0);
    let result = crate::signals::stop_others()
        .and_then(|()| {
            step(2);
            sessions(ask_until(live_threads() == 1))
        })
        .and_then(|sessions| {
            step(3);
            copy(window, sessions)
        });
    if result == Ok(Forked::Child) {
        if let Err(why) = child() {
            rt::println!("posix-abi: a forked child could not bind {}", why);
            rt::sys::process_exit(127);
        }
    } else {
        crate::signals::resume_others();
    }
    block.mask.store(mask, Ordering::SeqCst);
    // fork's errors are EAGAIN and ENOMEM (and ENOSYS above): a refusal
    // of the loader or of a service is a limit of the moment. The errno
    // before the mapping stays for `probe_refusal`.
    if let Err(errno) = result {
        RAW.store(errno as u32, Ordering::Relaxed);
    }
    result
        .map(|forked| match forked {
            Forked::Parent(pid) => pid,
            Forked::Child => 0,
        })
        .map_err(|errno| match errno {
            ENOMEM | ENOSYS => errno,
            _ => EAGAIN,
        })
}

// Where the last fork of the process was refused, for `probe_refusal`. The
// statics are the process's: forks from two threads at once overwrite each
// other's values, which a probe of one fork at a time does not meet.

/// The step of the clone of the sessions the parent has reached.
static SUB: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "fork-observe")]
static OBSERVE: AtomicUsize = AtomicUsize::new(0);

/// The probe installs a lock-free callback before starting its workers.
#[cfg(feature = "fork-observe")]
pub fn observe_fork(hook: extern "C" fn(u32, u32)) {
    OBSERVE.store(hook as usize, Ordering::Release);
}

/// Reports a stage of the fork to the probe's callback, when it set one.
#[cfg(feature = "fork-observe")]
pub fn progress(slot: u32, value: u32) {
    let hook = OBSERVE.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: observe_fork stores a callback in the running image.
        let hook: extern "C" fn(u32, u32) = unsafe { core::mem::transmute(hook) };
        hook(slot, value);
    }
}

fn sub(n: u32) {
    SUB.store(n, Ordering::Relaxed);
}

/// The status of the service that refused, 0 for none.
static REFUSED: AtomicU32 = AtomicU32::new(0);
/// The errno the last refused fork had before `fork_held` mapped it, 0 for none.
static RAW: AtomicU32 = AtomicU32::new(0);
/// The step of the fork the parent has reached: 1 the other threads
/// stopped, 2 the sessions cloned, 3 the regions copied, 4 ForkStart, 5
/// Fork, 6 the sessions given, 7 Regions, 8 Go, 9 ForkCommit.
static STEP: AtomicU32 = AtomicU32::new(0);

fn step(n: u32) {
    STEP.store(n, Ordering::Relaxed);
}

/// Where the last fork of the process went as far as it did, for the test
/// that finds a fork refused: the step, the step of the clone of the
/// sessions and the status of the service that refused (0 for none), as
/// `step | sub << 8 | status << 16 | raw errno << 32`.
pub fn probe_refusal() -> u64 {
    u64::from(RAW.load(Ordering::Relaxed)) << 32
        | u64::from(STEP.load(Ordering::Relaxed))
        | u64::from(SUB.load(Ordering::Relaxed)) << 8
        | u64::from(REFUSED.load(Ordering::Relaxed)) << 16
}

/// `process::clone_errno` that keeps the status of the refusal for
/// `probe_refusal`.
pub(crate) fn clone_errno(status: Status) -> i32 {
    REFUSED.store(status.code(), Ordering::Relaxed);
    crate::process::clone_errno(status)
}

/// Clones of the process's sessions for a child (Clone): the RAM files'
/// with the descriptions of the descriptors without FD_CLOFORK, the
/// clock's, the console input's, the pipe service's with the ends of the
/// descriptors without FD_CLOFORK, and the entropy service's, each the
/// process has.
fn sessions(until: u64) -> Result<Sessions, i32> {
    sub(1);
    crate::close_driver::settle_all()?;
    let mut out = Sessions::default();
    let made = (|| {
        sub(2);
        if let Some(clock) = crate::clock::session() {
            let clone =
                rt::service::clone_session(clock, &proto_clock::Method::Clone.header().bytes())
                    .map_err(clone_errno)?;
            out.clock = clone.into_raw().0;
        }
        let mut kept = [rt::fs::PreparedOpen {
            fd: 0,
            slot: 0,
            generation: 0,
            random: false,
        }; posix_fs::RAM_PORTION];
        sub(3);
        let mut cursor = posix_fs::RamKept::new();
        let (count, mut more) = crate::shared::kept_by_fork_from(&mut cursor, &mut kept)?;
        let (files, uart) = crate::shared::with_files(|fs| {
            let (files, uart) = fs.sessions();
            Ok((files.raw(), uart.map(Handle::raw)))
        })?;
        sub(4);
        // Each portion is validated whole before it changes the child's session; the
        // first creates it, the rest join it (CLONE_MORE, on the parent's session). A
        // refusal drops the child's session with the rest (`out.close`), and the fork fails.
        let files_session = Handle::<Channel>::borrowed(files);
        let (clone, birth) = rt::fs::Files::clone_exact_birth_on(&files_session, &kept[..count])
            .map_err(clone_errno)?;
        out.files = clone.into_raw().0;
        while more {
            let (count, next) = crate::shared::kept_by_fork_from(&mut cursor, &mut kept)?;
            more = next;
            if count != 0 {
                rt::fs::Files::clone_more_on(&files_session, birth, &kept[..count])
                    .map_err(clone_errno)?;
            }
        }
        sub(5);
        if let Some(uart) = uart {
            let clone = rt::service::clone_session(
                &Handle::<Channel>::borrowed(uart),
                &proto_uart::Method::Clone.header().bytes(),
            )
            .map_err(clone_errno)?;
            out.uart = clone.into_raw().0;
        }
        sub(6);
        let mut ends = [proto_pipe::Endpoint::anonymous(0); proto_pipe::HELD_MAX];
        let count = crate::shared::pipes_kept_by_fork(&mut ends)?;
        if let Some(pipes) = crate::shared::with_files(|fs| Ok(fs.pipes().map(Handle::raw)))? {
            let clone = pipes_clone(pipes, &ends[..count], until)?;
            out.pipes = clone.into_raw().0;
        }
        sub(7);
        if let Some(terminal) = crate::shared::with_files(|fs| Ok(fs.terminal().map(Handle::raw)))?
        {
            let mut ends = [0; posix_fs::TTY_KEPT_MAX];
            let count = crate::shared::terminals_kept_by_fork(&mut ends)?;
            out.terminal = crate::terminal::clone_kept(terminal, Some(&ends[..count]), until)?
                .into_raw()
                .0;
        }
        sub(8);
        if let Some(clone) = entropy_clone() {
            out.entropy = clone.into_raw().0;
        }
        sub(9);
        if let Some(clone) = crate::display::clone_session() {
            out.display = clone.into_raw().0;
        }
        sub(10);
        // The child's sockets: a refusal fails the fork, or the child would
        // hold none of the descriptors it has (the service's end excepted).
        if let Some(clone) = crate::net::clone_kept(crate::net::kept_by_fork_portions(), until)? {
            out.net = clone.into_raw().0;
        }
        sub(11);
        if let Some(clone) = crate::packages::clone_session() {
            out.packages = clone.into_raw().0;
        }
        // The child's descriptions of the data volume and its current directory there: a clone of
        // the session holds them, and the child binds it before its first path call.
        if let Some(clone) = crate::data::clone_for_fork()? {
            out.data = clone.into_raw().0;
        }
        // The same for the directories of the layer service, whose descriptions the child shares.
        if let Some(clone) = crate::layer::clone_for_fork()? {
            out.layer = clone.into_raw().0;
        }
        Ok(())
    })();
    match made {
        Ok(()) => Ok(out),
        Err(errno) => {
            out.close();
            Err(errno)
        }
    }
}

/// A clone of the process's session with the entropy service for a child
/// (proto_entropy CLONE), when it has one. A session that died with the
/// service's instance is replaced first when the process can (it started
/// from init: `random::live_session`); one that cannot hands a closed channel
/// on without a request, and the loader of the child gives it a
/// session of the new instance. Any other refusal (the service at its limit)
/// fails no fork or spawn: the child gets no session, and its getentropy
/// gives ENOSYS; the line says so.
pub(crate) fn entropy_clone() -> Option<Handle<Channel>> {
    let entropy = crate::random::live_session()?;
    let service = Handle::<Channel>::borrowed(entropy);
    // A closed channel as the child's session (the process's own session has
    // no right to be duplicated): the child's loader sees that a session was
    // given and died, and gives the child one of the new instance, so a start
    // that needs the slot (a descriptor of /dev/urandom) is not refused.
    let dead_copy = || {
        let own = rt::sys::channel_create(1).ok()?;
        rt::sys::handle_duplicate(&own, rt::abi::Rights::SEND | rt::abi::Rights::TRANSFER).ok()
    };
    if rt::sys::channel_info(&service).is_ok_and(|info| info.closed) {
        return dead_copy();
    }
    match rt::service::clone_session(&service, &proto_entropy::Method::Clone.header().bytes()) {
        Ok(clone) => Some(clone),
        // The instance ended after the check above.
        Err(proto_wire::Status::Kernel(rt::abi::Error::PeerClosed)) => dead_copy(),
        Err(status) => {
            rt::println!(
                "posix: the entropy service refused a session for a child ({status:?}); the child has none"
            );
            None
        }
    }
}

/// Clone of the session `pipes` with the pipe service for a child: a
/// session that holds the ends `ends` (proto_pipe CLONE).
pub(crate) fn pipes_clone(
    pipes: rt::abi::Handle,
    ends: &[proto_pipe::Endpoint],
    until: u64,
) -> Result<Handle<Channel>, i32> {
    // The session lives as long as the process's files.
    clone_asking(
        &Handle::<Channel>::borrowed(pipes),
        &crate::ipc::IDENTITY_SENT,
        proto_pipe::ipc::NEED_ID,
        until,
        |asks, w| {
            proto_pipe::Method::Clone
                .header()
                .write(w)
                .and_then(|()| w.u32(ends.len() as u32 | asks))
                .map_err(|_| EIO)?;
            ends.iter()
                .try_for_each(|end| end.write(w).map_err(|_| EIO))
        },
    )
}

/// CLONE through `session` of a service that counts the clones of a user by the identity the
/// process service vouched for (#1835). `write` makes the request, with `asks` (CLONE_ASKS,
/// or 0 for a process with no identity session) in its count word. The identity goes with the
/// request until the service has it (`sent`), and again when the service answers `need_id`,
/// as the session of a child of fork does.
pub(crate) fn clone_asking(
    session: &Handle<Channel>,
    sent: &AtomicBool,
    need_id: u32,
    until: u64,
    write: impl Fn(u32, &mut Writer) -> Result<(), i32>,
) -> Result<Handle<Channel>, i32> {
    let identity = crate::process::identity();
    let asks = identity.map_or(0, |_| proto_wire::clones::CLONE_ASKS);
    let mut request = Writer::new();
    write(asks, &mut request)?;
    asking(sent, need_id, identity, until, |identity| match identity {
        Some(identity) => clone_with(session, request.as_bytes(), identity),
        None => rt::service::clone_session(session, request.as_bytes()),
    })
    .map_err(|status| {
        if status.code() == need_id {
            crate::constants::EAGAIN
        } else {
            clone_errno(status)
        }
    })
}

/// How long the services of one fork or spawn may go on asking for an identity they were sent, all
/// of them together by the monotonic clock, and the longest pause between two requests. A service
/// asks the process service, whose answer waits behind the calls of every other program: beside a
/// flood of them on a slow machine it took longer than 31 ms (#1837). The other threads of a
/// process stand while one forks (`stop_others`), so a fork beside them waits ASK_WAIT_THREADS.
const ASK_WAIT: u64 = 1_000_000_000;
const ASK_WAIT_THREADS: u64 = 50_000_000;
pub(crate) const ASK_PAUSE_MOST: i64 = 16_000_000;

/// The time until which the services of a fork or spawn that begins now may ask: `alone` when no
/// other thread stands for it.
pub(crate) fn ask_until(alone: bool) -> u64 {
    // Deliberate break (`cargo xtask posix-net bind-flood break`): a fork beside other threads
    // asks as long as one with none.
    let wait = if alone || cfg!(feature = "break-fork-threads-full-wait") {
        ASK_WAIT
    } else {
        ASK_WAIT_THREADS
    };
    rt::time::ticks_to_ns(rt::time::now()).saturating_add(wait)
}

/// The live threads of the process, the caller among them.
fn live_threads() -> u32 {
    let mut live = 0;
    crate::relibc::each_live(|_, _, _| live += 1);
    live
}

/// The exchange of `clone_asking` around one CLONE that `clone` sends, with the identity or
/// without it. A service that still asks at the time `until` (`ask_until`) ends it with `need_id`.
pub(crate) fn asking<T>(
    sent: &AtomicBool,
    need_id: u32,
    identity: Option<&Handle<Channel>>,
    until: u64,
    clone: impl Fn(Option<&Handle<Channel>>) -> Result<T, Status>,
) -> Result<T, Status> {
    let mut attach = !sent.load(Ordering::Acquire);
    let mut pause = 1_000_000;
    loop {
        let result = clone(identity.filter(|_| attach));
        match result {
            Err(status) if status.code() == need_id && !attach && identity.is_some() => {
                sent.store(false, Ordering::Release);
                attach = true;
            }
            // The identity went with the request and the service could not have it vouched
            // for now: the request goes again, with pauses of 1 to 16 ms, and then EAGAIN.
            Err(status) if status.code() == need_id && identity.is_some() => {
                if rt::time::ticks_to_ns(rt::time::now()) >= until {
                    return Err(status);
                }
                // fork has no EINTR: a signal only makes the pause shorter.
                let _ = crate::threads::sleep::pause(pause);
                pause = (pause * 2).min(ASK_PAUSE_MOST);
            }
            Ok(clone) => {
                if attach && identity.is_some() {
                    sent.store(true, Ordering::Release);
                }
                return Ok(clone);
            }
            Err(status) => return Err(status),
        }
    }
}

/// CLONE with a copy of `identity` (NOTIFY, TRANSFER and DUPLICATE) as the request's handle.
#[inline(never)]
pub(crate) fn clone_with(
    session: &Handle<Channel>,
    request: &[u8],
    identity: &Handle<Channel>,
) -> Result<Handle<Channel>, Status> {
    clone_word_with(session, request, identity).map(|(clone, _)| clone)
}

/// `clone_with` for a service whose reply has a word after the status (the network
/// service's birth, `rt::service::clone_session_word`), 0 when it has none.
pub(crate) fn clone_word_with(
    session: &Handle<Channel>,
    request: &[u8],
    identity: &Handle<Channel>,
) -> Result<(Handle<Channel>, u32), Status> {
    let rights = rt::abi::Rights::NOTIFY | rt::abi::Rights::TRANSFER | rt::abi::Rights::DUPLICATE;
    let mut reply = loop {
        let copy = rt::sys::handle_duplicate(identity, rights).map_err(Status::Kernel)?;
        match rt::sys::send_handles(session, request, [copy.erase()]) {
            // The request was still queued: the service never saw it.
            Err(refused) if refused.error == rt::abi::Error::Interrupted => continue,
            Err(refused) => return Err(Status::Kernel(refused.error)),
            Ok(reply) => break reply,
        }
    };
    let mut buffer = [0; MESSAGE_MAX];
    let mut body = Reader::new(reply.bytes(&mut buffer));
    match Status::from_code(body.u32()?) {
        Status::Ok => {
            let word = body.u32().unwrap_or(0);
            let clone = reply.handles.take::<Channel>(0).map_err(Status::Kernel)?;
            Ok((clone, word))
        }
        status => Err(status),
    }
}

/// Whether this caller has the executable resume region required by fork.
#[cfg(feature = "thread-probe")]
pub fn probe_resume_read_exec() -> bool {
    let at = resume as *const () as u64;
    crate::allocation::regions(|map| {
        map.iter().any(|r| {
            r.access() == Access::ReadExec
                && (r.address as u64..r.address as u64 + r.pages() as u64 * 4096).contains(&at)
        })
    })
}

/// The function the next fork runs in the parent once the loader took the
/// first message of Regions (a probe of a parent that dies there), 0 for
/// none.
static EARLY: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Sets the function the next fork runs after its first Regions.
pub fn probe_early_window(window: Option<fn()>) {
    EARLY.store(window.map_or(0, |f| f as usize), Ordering::Release);
}

/// What the child runs once at its start, set by the program's start
/// (posix-crt): its own state of the start goes.
static AT_CHILD: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// `hook` runs in each forked child once the layer is bound to it.
pub fn at_child(hook: fn()) {
    AT_CHILD.store(hook as usize, Ordering::Release);
}

/// The child binds every part of the layer to the handles its loader
/// wrote into TRANSFER (spec 2, 3.2): its heap and map, its thread with a
/// new channel and timer and its place in the table, the table of waits
/// by address empty, its record and identity, its files, its clock and
/// its page of the anchor, the console, its entry of signals and its
/// router; then AT_CHILD. What fails is named.
fn child() -> Result<(), &'static str> {
    use proto_loader::Slot;
    // SAFETY: the loader wrote the transfer before it jumped to `resume`,
    // and nothing writes it in the child.
    let bytes = unsafe { &*TRANSFER.0.get() };
    let transfer = proto_loader::Transfer::read(bytes).ok_or("its transfer")?;
    let raw = |slot: Slot| transfer.handles[slot as usize];
    fn handle<K>(raw: u64) -> Option<Handle<K>> {
        (raw != 0).then(|| Handle::from_raw(rt::abi::Handle(raw)))
    }
    rt::console::forget();
    if let Some(console) = handle(raw(Slot::Console)) {
        rt::console::set(console);
    }
    let process = handle(raw(Slot::Process)).ok_or("its process")?;
    let thread = handle(raw(Slot::Thread)).ok_or("its thread")?;
    let posix = handle(raw(Slot::Posix)).ok_or("its record")?;
    let map = transfer.map().map(|entry| crate::allocation::ChildEntry {
        address: entry.address as usize,
        pages: entry.pages as usize,
        access: entry.access,
        offset: entry.offset as usize,
        handle: (!entry.continues).then(|| Handle::from_raw(rt::abi::Handle(entry.handle))),
        shared: entry.shared,
        image: entry.image,
        lazy: entry.lazy,
    });
    // SAFETY: the child's only thread, before anything else of the layer.
    unsafe {
        crate::allocation::after_fork(process, map).map_err(|_| "its memory map")?;
        crate::mmap::forget_limits();
        crate::threads::after_fork(thread).map_err(|_| "its thread")?;
        posix_sync::after_fork();
        crate::process::after_fork(posix, handle(raw(Slot::PosixId))).map_err(|_| "its record")?;
        if let Some(files) = handle(raw(Slot::Files)) {
            crate::shared::after_fork(
                files,
                handle(raw(Slot::Driver)),
                handle(raw(Slot::Pipes)),
                handle(raw(Slot::Terminal)),
            );
        }
        crate::clock::after_fork(handle(raw(Slot::Clock)), crate::allocation::process())
            .map_err(|_| "its clock")?;
        // The parent's key and buffer go: the child asks for a key of its
        // own at its first use.
        crate::random::after_fork(handle(raw(Slot::Entropy)));
        // The child's session with the display service is the clone the
        // parent made; it has no owner session and no display piece.
        crate::display::after_fork(handle(raw(Slot::Display)));
        // It has none of the parent's pins.
        crate::gpio::after_fork();
        // It has no window of the composition service either: the parent's
        // handles of it are forgotten.
        #[cfg(feature = "window")]
        crate::window::after_fork();
        #[cfg(feature = "wfd")]
        crate::wfd::after_fork();
        #[cfg(feature = "wfc")]
        crate::wfc::after_fork();
        // The child's sessions with the pipe and terminal services are new: neither has the
        // identity of this process.
        crate::ipc::IDENTITY_SENT.store(false, Ordering::Release);
        crate::terminal::IDENTITY_SENT.store(false, Ordering::Release);
        // The child's session with the network service is the clone the
        // parent made, which holds the descriptions the child keeps.
        crate::net::after_fork(handle(raw(Slot::Net)));
        // The child asks for a buffer of the large reads of files of its own.
        crate::filebuf::after_fork();
        // The reads of the parent's other threads are not the child's.
        crate::inflight::after_fork();
        // The child's copies of files are its own: none yet.
        crate::filecache::after_fork();
        // The child's session with the package service is the clone the
        // parent made.
        crate::packages::after_fork(handle(raw(Slot::Packages)));
        // The child's session with the data file service is the clone the parent made when it
        // held descriptions of `/data`; none otherwise.
        crate::data::after_fork(handle(raw(Slot::Data)));
        // The child's session with the layer service is the clone the parent made when it held
        // directory descriptions of the layered root; none otherwise.
        crate::layer::after_fork(handle(raw(Slot::Layer)));
        // The instances of epoll are the parent's, whose set the parent's
        // session holds: the child's calls on them are EBADF.
        crate::epoll::after_fork();
        // The memfds the inherited mappings show and the child has no descriptor of are held by
        // the mappings alone.
        crate::memfd::after_fork();
        // The tickets of the parent's listeners are the child's; those with
        // FD_CLOFORK go.
        crate::fastnet::after_fork();
        crate::signals::after_fork().map_err(|_| "its signals")?;
    }
    let id = crate::threads::thread_number();
    if !crate::relibc::native::is_resident(crate::threads::own_block()) {
        let (_, native) = crate::relibc::target(id).map_err(|_| "its place")?;
        crate::process::register_router(&native).map_err(|_| "its router")?;
    }
    crate::mmap::attach_shared();
    // The account of the child starts here: its loader's work and its own
    // binding are behind it.
    crate::cpu::after_fork();
    let hook = AT_CHILD.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only `at_child` stores a value, a `fn()`.
        let hook: fn() = unsafe { core::mem::transmute::<usize, fn()>(hook) };
        hook();
    }
    Ok(())
}

/// Holds a lock of the layer for `ns` nanoseconds, spinning on the
/// counter inside its critical section: 0 the heap's, 1 the files', 2 the
/// bucket of the table of waits by address of `probe_hold`'s own word;
/// EINVAL for another. For the probes of a fork while other threads hold
/// the layer's locks: the fork waits for the end of each section.
pub fn probe_hold(which: u32, ns: u64) -> i32 {
    static WORD: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    let end = rt::time::ticks_to_ns(rt::time::now()) + ns;
    let spin = || while !rt::time::reached(end) {};
    match which {
        0 => crate::allocation::hold(spin),
        1 => crate::shared::hold(spin),
        2 => posix_sync::hold_bucket(WORD.as_ptr() as usize, spin),
        _ => return EINVAL,
    }
    0
}

/// How many places of the table of threads hold a thread.
pub fn probe_threads() -> usize {
    crate::relibc::occupied()
}
