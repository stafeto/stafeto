// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The loader of POSIX programs from files (spec 2, 3.2; 5c). The process
//! service maps it into a new process, in the region from
//! proto_loader::LOADER_BASE, with its session to the service in entry 0,
//! and starts it at the parent's level, x0. The loader makes its start
//! channel C, gives the service its two copies (Boot) and takes from the
//! reply its process, its thread, the session of the loaders with the RAM
//! file service and its identity: the only handles it uses for its own
//! requests (condition O2). Through C the parent gives the block (Start), which the
//! loader copies before it reads it, and says Go: the loader opens
//! the program through the session of the loaders with a copy of its
//! identity (OpenExec, condition O1), has the file service copy its ELF file into objects
//! of the new process, which pays for them, tells the service the image
//! is ready (Ready, before which no commit of its place is taken) and
//! answers "the image is ready" or why not. The parent gives the program's sessions (Handles);
//! once the service says through C that the record is ready (label 2, the
//! only notification the loader trusts), the loader takes the program's
//! sessions and credentials (Take), writes the start area, closes all that
//! was its own, the image session, the loaders' session and its identity
//! among them (condition O6), unmaps its data and stack and jumps to the program.
//!
//! For a `fork` (5d) the parent gives Fork in place of Start, then the
//! objects of its memory map (Regions), and Go makes the copy: each region
//! goes into an object of the new process at the parent's address with the
//! parent's access, the parent's bytes read through a window of the
//! loader's region (`copy`). Once the record is ready the loader writes the
//! child's handles and map into the layer's transfer and jumps to the
//! layer's point of return on the parent's stack (`finish_fork`).

#![no_std]
#![no_main]

use abi::{INIT_STACK_TOP, INLINE_MAX, MESSAGE_MAX, Rights, START_CHANNEL, Source};
use bootimg::Part;
use bootimg::elf::{self, Load};
use core::mem::MaybeUninit;
use loader_image::data_slot;
use proto_loader::{
    self as pl, AREA_MAX, BLOCK_MAX, Block, BlockError, Fork, LOADER_BASE, MAP_ENTRIES, MapEntry,
    Method, PROGRAM_ROOM, REGIONS_MAX, Region, SLOTS, START_AREA, Slot, TRANSFER_SIZE,
};
use proto_wire::{Header, Reader, Status, Writer, long};
use rt::abi::{Access, Error};
use rt::handle::{Channel, Handle, Memory, Process, Resource, Thread};
use rt::sys::{self, Received, Token};
use rt::wait::{Waited, Waiter};
use rt::{loader, msgbuf};

rt::entry!(main);

const PAGE: u64 = 4096;
/// The bytes of a program header (AT_PHENT).
const PHDR_SIZE: u64 = 56;
/// Where the loader keeps its copy of the block, in its own region.
const STAGING: u64 = LOADER_BASE + (4 << 20);
/// Where it maps the parent's block to copy it.
const BORROWED: u64 = LOADER_BASE + (6 << 20);
/// Where it maps a piece of an object of the parent's memory to copy it
/// (Fork), WINDOW bytes at most.
const WINDOW: u64 = LOADER_BASE + (8 << 20);
#[cfg(not(feature = "small-pieces"))]
const PIECE: u64 = 4 << 20;
#[cfg(feature = "small-pieces")]
const PIECE: u64 = 64 << 10;
/// The exit code of a loader that gave up: the parent hears why through C
/// first, or its wait reports 127 (posix_spawn's fallback, [MUSL-SPAWN]).
const GAVE_UP: u64 = 127;

/// The steps of a copy under `-icount` (feature `steps`, xtask
/// process-steps): each kernel call of `copy` and `fill` with its ticks,
/// the longest of each kind with its detail printed once the console the
/// service gave the program is there (`report`). Without the feature a
/// step is its closure.
#[cfg(feature = "steps")]
mod steps {
    use core::sync::atomic::{AtomicU64, Ordering};
    static LONGEST: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
    static DETAIL: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];

    /// The kind whose step is the CPU time of the loader's thread, not the
    /// clock, and counts only with a detail of at least `FLOOR`: the cost of
    /// the request `Regions` rises with the regions held (its detail), and the
    /// loader runs at the level of its client, where a pass of a service
    /// above it adds tens of thousands of ticks to the clock of one request
    /// in twenty. The time the thread ran has none of it, and the longest of
    /// the requests at the most regions held is what is reported.
    pub const RAN: usize = super::kind::REGIONS;
    pub const FLOOR: u64 = 80;
    /// The handle of the loader's own thread, made at the first step.
    static SELF: AtomicU64 = AtomicU64::new(0);

    /// The CPU ticks the thread has run (object_info THREAD_STATE x5).
    fn ran() -> u64 {
        let mut handle = SELF.load(Ordering::Relaxed);
        if handle == 0 {
            match rt::sys::self_thread() {
                Ok(own) => {
                    handle = own.into_raw().0;
                    SELF.store(handle, Ordering::Relaxed);
                }
                Err(_) => return 0,
            }
        }
        let own = rt::handle::Handle::<rt::handle::Thread>::borrowed(rt::abi::Handle(handle));
        rt::sys::thread_ran(&own).unwrap_or(0)
    }

    pub fn timed<T>(kind: usize, detail: u64, step: impl FnOnce() -> T) -> T {
        let (began, ran_began) = (rt::time::now(), if kind == RAN { ran() } else { 0 });
        let out = step();
        let took = if kind == RAN {
            ran().saturating_sub(ran_began)
        } else {
            rt::time::now().saturating_sub(began)
        };
        if kind == RAN && detail < FLOOR {
            return out;
        }
        if took > LONGEST[kind].fetch_max(took, Ordering::Relaxed) && detail != 0 {
            DETAIL[kind].store(detail, Ordering::Relaxed);
        }
        out
    }

    /// The detail of a kind, set by the step itself once it knows it.
    pub fn note(kind: usize, detail: u64) {
        DETAIL[kind].store(detail, Ordering::Relaxed);
    }

    /// The lines of the dynamic path only (kinds from OPEN_LIBRARY), for a
    /// loader that starts a program; the detail of LINK holds the records
    /// applied in its high bits and the names searched in its low 16.
    pub fn report_dynamic(console: u64) {
        rt::console::set(core::mem::ManuallyDrop::into_inner(
            rt::handle::Handle::borrowed(rt::abi::Handle(console)),
        ));
        for kind in super::kind::OPEN_LIBRARY..=super::kind::LINK {
            let took = LONGEST[kind].load(Ordering::Relaxed);
            if took != 0 {
                let detail = DETAIL[kind].load(Ordering::Relaxed);
                rt::println!("loader dynamic: kind {kind} {took} ticks detail {detail}");
            }
        }
    }

    /// One line for each kind that ran, through a copy of `console`.
    pub fn report(console: &rt::handle::Handle<rt::handle::Resource>) {
        // The console is the program's: a borrowed name of it prints here.
        rt::console::set(core::mem::ManuallyDrop::into_inner(
            rt::handle::Handle::borrowed(console.raw()),
        ));
        for kind in 0..LONGEST.len() {
            let took = LONGEST[kind].load(Ordering::Relaxed);
            if took != 0 {
                let detail = DETAIL[kind].load(Ordering::Relaxed);
                rt::println!("loader step: kind {kind} {took} ticks detail {detail}");
            }
        }
    }
}

#[cfg(not(feature = "steps"))]
mod steps {
    pub fn timed<T>(_: usize, _: u64, step: impl FnOnce() -> T) -> T {
        step()
    }

    pub fn note(_: usize, _: u64) {}
}

/// The bytes of the loader's stack that were ever written, printed on the
/// console of the program it starts (feature `stack-depth`): the stack lies
/// above the loader's data, `data_len` bytes from `data` all told, and starts
/// zero.
#[cfg(feature = "stack-depth")]
fn report_stack_depth(data: u64, data_len: u64, console: u64) {
    let top = data + data_len;
    let mut at = top - pl::LOADER_STACK_PAGES * PAGE;
    // SAFETY: the stack pages are mapped for the loader's life.
    while at < top
        && unsafe { core::sync::atomic::AtomicU64::from_ptr(at as *mut u64) }
            .load(core::sync::atomic::Ordering::Relaxed)
            == 0
    {
        at += 8;
    }
    if console != 0 {
        rt::console::set(core::mem::ManuallyDrop::into_inner(
            rt::handle::Handle::borrowed(abi::Handle(console)),
        ));
        rt::println!(
            "loader stack: used {} of {}",
            top - at,
            pl::LOADER_STACK_PAGES * PAGE
        );
    }
}

/// The kinds of the steps of a copy.
mod kind {
    pub const MEM_CREATE: usize = 1;
    pub const MAP_NEW: usize = 2;
    pub const MAP_PIECE: usize = 3;
    pub const COPY_PIECE: usize = 4;
    pub const UNMAP_PIECE: usize = 5;
    pub const REMAP: usize = 6;
    pub const DUPLICATE: usize = 7;
    pub const REGIONS: usize = 8;
    pub const GO: usize = 9;
    /// The dynamic path: the open of libc.so, the segments of the program and
    /// of libc.so, the second look at libc.so's key, the relocations.
    pub const OPEN_LIBRARY: usize = 10;
    pub const PROGRAM_SEGMENTS: usize = 11;
    pub const LIBRARY_SEGMENTS: usize = 12;
    pub const RECHECK: usize = 13;
    pub const LINK: usize = 14;
}

/// What Boot brought: the loader's own handles from the service.
struct Own {
    process: Handle<Process>,
    thread: Handle<Thread>,
    files: Handle<Channel>,
    clock: Handle<Channel>,
    identity: Handle<Channel>,
    /// The loader's data and stack, which it unmaps at its end.
    data: (u64, u64),
    #[cfg(feature = "image-gates")]
    observer: core::cell::Cell<Option<Handle<Channel>>>,
}

fn main(level: u64) -> u64 {
    let level = (level as u8).clamp(1, 63);
    // SAFETY: entry 0 is the loader's session with the service, which the
    // service put there (process_create x5) and nothing else holds.
    let session = Handle::<Channel>::from_raw(START_CHANNEL);
    let Ok(start) = sys::channel_create_wait(level) else {
        return GAVE_UP;
    };
    let Ok(own) = boot(&session, &start, level) else {
        return GAVE_UP;
    };
    let Some(done) = serve(&session, &start, &own) else {
        return GAVE_UP;
    };
    let Ok(taken) = take(&session) else {
        return GAVE_UP;
    };
    #[cfg(feature = "image-gates")]
    if auth_probe::after_take(&own, &start).is_err() {
        return GAVE_UP;
    }
    #[cfg(feature = "steps")]
    if matches!(done, Done::Copied(_))
        && let Some(console) = taken.console.as_ref()
    {
        steps::report(console);
    }
    match done {
        Done::Loaded(loaded) => finish(session, start, own, loaded, taken),
        Done::Copied(copied) => finish_fork(session, start, own, copied, taken),
    }
}

/// Boot: the copies of C for the parent (SEND, label 1) and for the
/// service (NOTIFY, label 2) go to the service, which answers with the
/// loader's own handles.
fn boot(session: &Handle<Channel>, start: &Handle<Channel>, level: u8) -> Result<Own, Error> {
    let parent = sys::handle_label(start, Rights::SEND | Rights::TRANSFER, pl::PARENT, level)?;
    let service = sys::handle_label(start, Rights::NOTIFY | Rights::TRANSFER, pl::SERVICE, level)?;
    let request = proto_process::Method::Boot.header().bytes();
    let mut reply = sys::send_handles(session, &request, [parent.erase(), service.erase()])
        .map_err(|refused| refused.error)?;
    let mut buffer = [0; MESSAGE_MAX];
    let mut r = Reader::new(reply.bytes(&mut buffer));
    if r.u32() != Ok(0) {
        return Err(Error::BadState);
    }
    let data = (
        r.u64().map_err(|_| Error::BadState)?,
        r.u64().map_err(|_| Error::BadState)?,
    );
    Ok(Own {
        process: reply.handles.take(0)?,
        thread: reply.handles.take(1)?,
        files: reply.handles.take(2)?,
        identity: reply.handles.take(3)?,
        clock: loader_clock(session).map_err(|_| Error::BadState)?,
        data,
        #[cfg(feature = "image-gates")]
        observer: core::cell::Cell::new(None),
    })
}

/// What `load` gives: the entry, the image session, the memory map, the
/// library of a dynamic program and who may read the file.
type Program = (u64, Handle<Channel>, Maps, Option<Dynamic>, FileMode);

/// The owner and the permissions of a program's file.
#[derive(Clone, Copy)]
struct FileMode {
    uid: u32,
    gid: u32,
    permissions: u32,
}

impl FileMode {
    /// Whether a process of `c` may read the file by the bits of the mode.
    /// The supplementary groups do not count: a file they alone may read
    /// counts as unreadable.
    fn readable_by(&self, c: &proto_process::Credentials) -> bool {
        let bit = if c.euid == 0 {
            return true;
        } else if c.euid == self.uid {
            0o400
        } else if c.egid == self.gid {
            0o040
        } else {
            0o004
        };
        self.permissions & bit != 0
    }
}

/// What the parent's requests left: the copy of the block, the program's
/// entry, the image session, the memory map and the sessions Handles gave.
struct Loaded {
    block_len: usize,
    entry: u64,
    image: Handle<Channel>,
    maps: Maps,
    /// libc.so and the vector of a dynamic program.
    dynamic: Option<Dynamic>,
    given: [Option<Handle<Channel>>; SLOTS],
    /// Who may read the program's file.
    file: FileMode,
    /// The roots of the services of `VERIFIED`, for the slots the start
    /// gave and whose service registered a root: `finish` verifies the
    /// sessions with them when the program is set-ID. A session of the
    /// entropy or network service that died is replaced from its root, and
    /// the root is kept here.
    roots: Roots,
}

/// What a dynamic program adds to a loaded one: the image session of
/// libc.so, which closes with the program's, and the values of the
/// auxiliary vector that the loader knows once the program is linked
/// (spec 2, 3.12.3, 3.12.4).
struct Dynamic {
    library: Handle<Channel>,
    phdr: u64,
    phnum: u64,
    tls_header: u64,
}

/// One object `load` mapped, which the program's memory map keeps (spec 2,
/// 3.2): where it lies, how many pages, with what access, and a handle
/// narrowed to MAP_READ, DUPLICATE and TRANSFER, with MAP_WRITE for a
/// writable part and MAP_EXEC for the code. The handle of the code and of
/// the read-only data never carries MAP_WRITE, so no one can write the
/// object a forked child shares (spec 2, 3.12.1).
struct Kept {
    address: u64,
    pages: u32,
    access: Access,
    handle: Handle<Memory>,
    /// The object came from the table of images: another process paid for
    /// it.
    joined: bool,
    /// A lazy object (the main stack): the map entry says so.
    lazy: bool,
}

/// The program's segments, stack and start area, in the order `load`
/// mapped them.
type Maps = [Option<Kept>; MAP_ENTRIES];

/// Keeps a narrowed handle of `m`, which `load` mapped as `len` bytes at
/// `address` with `access`, for the program's memory map: the rights of
/// `Kept`. The program's start area has room for MAP_ENTRIES entries, the
/// three segments, the stack and itself.
fn keep_region(
    maps: &mut Maps,
    m: &Handle<Memory>,
    address: u64,
    len: u64,
    access: Access,
    lazy: bool,
) -> Result<(), u32> {
    let mut rights = Rights::MAP_READ | Rights::DUPLICATE | Rights::TRANSFER;
    if access == Access::ReadWrite {
        rights = rights | Rights::MAP_WRITE;
    }
    if access == Access::ReadExec {
        rights = rights | Rights::MAP_EXEC;
    }
    let place = maps.iter_mut().find(|place| place.is_none());
    let (Some(place), Ok(pages)) = (place, u32::try_from(len / PAGE)) else {
        return Err(pl::TOO_BIG);
    };
    let handle = sys::handle_duplicate(m, rights).map_err(code)?;
    *place = Some(Kept {
        address,
        pages,
        access,
        handle,
        joined: false,
        lazy,
    });
    Ok(())
}

/// The bytes of the copy of the block.
fn staged(len: usize) -> &'static [u8] {
    // SAFETY: the copy lies at STAGING, mapped read and write for the
    // loader's life (`stage`). TerminalActions rewrites it only between
    // requests, with no outstanding borrow used across that rewrite.
    unsafe { core::slice::from_raw_parts(STAGING as *const u8, len) }
}

/// What the parent's requests came to: a program loaded from its file
/// (Start), or a copy of the parent's memory (Fork).
// The map of a loaded program holds MAP_ENTRIES entries; one value lives at a time.
#[allow(clippy::large_enum_variant)]
enum Done {
    Loaded(Loaded),
    Copied(Copied),
}

/// The copy a Fork made: Fork's body, the scratch with the objects of the
/// child's map, and the sessions Handles gave.
struct Copied {
    fork: Fork,
    scratch: &'static mut Scratch,
    given: [Option<Handle<Channel>>; SLOTS],
}

/// The loader's notes of a copy, in an object of its own at STAGING (too
/// big for its stack): the regions Regions brought and the parent's
/// handle of each, then the objects of the child's map.
struct Scratch {
    count: usize,
    regions: [MaybeUninit<Region>; REGIONS_MAX],
    parents: [u64; REGIONS_MAX],
    kept: usize,
    map: [MaybeUninit<pl::ForkEntry>; REGIONS_MAX],
}

impl Scratch {
    /// The regions that came.
    fn regions(&self) -> &[Region] {
        // SAFETY: Regions wrote the first `count` regions.
        unsafe { core::slice::from_raw_parts(self.regions.as_ptr().cast(), self.count) }
    }

    /// The entries of the child's map.
    fn map(&self) -> &[pl::ForkEntry] {
        // SAFETY: `copy` wrote the first `kept` entries.
        unsafe { core::slice::from_raw_parts(self.map.as_ptr().cast(), self.kept) }
    }
}

/// The pages of the scratch.
const SCRATCH_LEN: u64 = (core::mem::size_of::<Scratch>() as u64).next_multiple_of(PAGE);

/// The scratch of a copy: a new object mapped at STAGING, which the new
/// process pays for, all zeros.
fn scratch(own: &Own) -> Result<&'static mut Scratch, Status> {
    let m = sys::mem_create(SCRATCH_LEN).map_err(Status::Kernel)?;
    sys::mem_map(
        &own.process,
        &m,
        0,
        SCRATCH_LEN,
        STAGING as usize,
        Access::ReadWrite,
    )
    .map_err(Status::Kernel)?;
    // SAFETY: the object is mapped at STAGING for the loader's life, its
    // zeros are a Scratch with no region (MaybeUninit and integers), and
    // nothing else reaches it.
    Ok(unsafe { &mut *(STAGING as *mut Scratch) })
}

#[cfg(feature = "auth-probe")]
mod auth_probe;

/// The requests of the parent through C and the service's word that the
/// record is ready: the load once Start and Go came, or the copy once
/// Fork, the regions and Go came, and the end once the image or the copy
/// is ready and the record too. None when the loader gives up.
fn serve(session: &Handle<Channel>, start: &Handle<Channel>, own: &Own) -> Option<Done> {
    let mut block_len = None;
    let mut exec_source: Option<(Handle<Channel>, rt::fs::PreparedOpen)> = None;
    let mut loaded: Option<Program> = None;
    let mut fork: Option<(Fork, &'static mut Scratch)> = None;
    let mut copied = false;
    // The sessions the block's descriptors need (Block::needs).
    let mut needed = [false; SLOTS];
    let mut given: [Option<Handle<Channel>>; SLOTS] = Default::default();
    let mut normalized = [false; SLOTS];
    let mut ready = false;
    let mut early_given = false;
    let mut completed = false;
    let mut terminal_actions: Option<TerminalLoads> = None;
    let mut trusted_terminal = None;
    let mut roots: Roots = [const { None }; VERIFIED.len()];
    let mut buffer = [0; MESSAGE_MAX];
    loop {
        if ready && (!completed || (0..SLOTS).any(|i| needed[i] && given[i].is_none())) {
            return None;
        }
        if ready && let Some((entry, image, maps, dynamic, file)) = loaded.take() {
            return Some(Done::Loaded(Loaded {
                block_len: block_len?,
                entry,
                image,
                maps,
                dynamic,
                file,
                given,
                roots: core::mem::take(&mut roots),
            }));
        }
        if ready && copied {
            let (fork, scratch) = fork?;
            return Some(Done::Copied(Copied {
                fork,
                scratch,
                given,
            }));
        }
        match sys::receive(start).ok()? {
            Received::Notification {
                source,
                label,
                bits,
                ..
            } => {
                // The service's word through its copy, label 2, bit 1: a
                // parent's copy carries no NOTIFY, and the end of the
                // service's copy (CLIENT_GONE) says nothing. The parent's
                // end (CLIENT_GONE of label 1) changes nothing either: its
                // death ends the child.
                if source == Source::Session && label == pl::SERVICE && bits & 1 != 0 {
                    ready = true;
                }
            }
            Received::Message {
                label,
                len,
                mut handles,
                token,
                words,
            } => {
                let bytes = &mut buffer[..len.min(MESSAGE_MAX)];
                if len <= INLINE_MAX {
                    bytes.copy_from_slice(&abi::inline_bytes(&words)[..len]);
                } else {
                    msgbuf::read(0, bytes);
                }
                #[cfg(feature = "auth-probe")]
                if label == pl::PARENT {
                    #[cfg(feature = "image-gates")]
                    {
                        let mut probe = Reader::new(bytes);
                        if Header::read(&mut probe).is_ok_and(|header| {
                            header.version == pl::VERSION && header.method == auth_probe::OBSERVE
                        }) {
                            auth_probe::observe(own, probe, handles, token);
                            continue;
                        }
                    }
                    let mut probe = Reader::new(bytes);
                    if Header::read(&mut probe).is_ok_and(|header| {
                        header.version == pl::VERSION && header.method == auth_probe::METHOD
                    }) {
                        auth_probe::capture(own, probe, handles, token);
                        continue;
                    }
                }
                let mut r = Reader::new(bytes);
                let method = match Header::read(&mut r) {
                    Ok(h) if label == pl::PARENT && h.version == pl::VERSION => {
                        Method::from_number(h.method)
                    }
                    _ => None,
                };
                let first = block_len.is_none() && fork.is_none();
                let status = match method {
                    Some(Method::Start) if first && terminal_actions.is_none() => {
                        let memory = handles.take::<Memory>(0).ok();
                        match (r.u32(), memory, r.finish()) {
                            (Ok(len), Some(memory), Ok(())) => {
                                match stage(own, &memory, len as usize) {
                                    Ok(len) => {
                                        block_len = Some(len);
                                        0
                                    }
                                    Err(status) => status.code(),
                                }
                            }
                            _ => Status::BadSize.code(),
                        }
                    }
                    Some(Method::StartExecFd) if first && terminal_actions.is_none() => {
                        let memory = handles.take::<Memory>(0).ok();
                        let source = handles.take::<Channel>(1).ok();
                        match (r.u32(), r.u32(), r.u64(), memory, source, r.finish()) {
                            (
                                Ok(len),
                                Ok(packed),
                                Ok(generation),
                                Some(memory),
                                Some(source),
                                Ok(()),
                            ) if handles.len() == 2
                                && generation != 0
                                && packed
                                    & !(proto_fs::OPEN_FD_MASK
                                        | proto_fs::OPEN_DESCRIPTION_MASK)
                                    == 0 =>
                            {
                                match stage(own, &memory, len as usize) {
                                    Ok(len) => {
                                        block_len = Some(len);
                                        exec_source = Some((
                                            source,
                                            rt::fs::PreparedOpen {
                                                fd: packed & proto_fs::OPEN_FD_MASK,
                                                slot: (packed & proto_fs::OPEN_DESCRIPTION_MASK)
                                                    >> proto_fs::OPEN_DESCRIPTION_SHIFT,
                                                generation,
                                                random: false,
                                            },
                                        ));
                                        0
                                    }
                                    Err(status) => status.code(),
                                }
                            }
                            _ => Status::BadSize.code(),
                        }
                    }
                    Some(Method::Fork) if first => match Fork::read(r) {
                        Ok(body) if handles.is_empty() => match scratch(own) {
                            Ok(scratch) => {
                                for slot in Slot::GIVEN {
                                    needed[slot as usize] = body.required_mask & slot.bit() != 0;
                                }
                                fork = Some((body, scratch));
                                0
                            }
                            Err(status) => status.code(),
                        },
                        _ => Status::BadSize.code(),
                    },
                    Some(Method::Regions) if !copied => match fork.as_mut() {
                        Some((_, scratch)) => {
                            // The detail of the step is the number of regions
                            // held once the request is taken: the admission
                            // of a region reads every one held.
                            let held = (scratch.count + handles.len()) as u64;
                            match steps::timed(kind::REGIONS, held, || {
                                take_regions(r, &mut handles, scratch)
                            }) {
                                Ok(()) => 0,
                                Err(status) => status.code(),
                            }
                        }
                        None => Status::Kernel(Error::BadState).code(),
                    },
                    Some(Method::Go) if !copied && fork.is_some() => {
                        if trusted_terminal.is_none() {
                            trusted_terminal =
                                match loader_root(session, proto_process::ROOT_TERMINAL) {
                                    Ok(terminal) => terminal,
                                    Err(code) => {
                                        reply(token, code);
                                        return None;
                                    }
                                };
                        }
                        let (body, scratch) = fork.as_mut()?;
                        let regions = scratch.count as u64;
                        match steps::timed(kind::GO, regions, || copy(own, body, scratch)).and_then(
                            |()| {
                                if completed {
                                    // The session of a parent that has no way to
                                    // init, closed with the old instance, goes
                                    // before Ready, after which no root is given.
                                    if !cfg!(feature = "break-no-heal-fork") {
                                        heal_services(session, own, &mut given, &mut roots)?;
                                    }
                                    forget_dead_data(&mut given);
                                    tell_ready(session, 0)
                                } else {
                                    Ok(())
                                }
                            },
                        ) {
                            Ok(()) => {
                                copied = true;
                                0
                            }
                            Err(code) => {
                                let _ = token.reply(&proto_wire::reply(Status::from_code(code)));
                                return None;
                            }
                        }
                    }
                    Some(Method::Go) if block_len.is_some() && loaded.is_none() => {
                        if trusted_terminal.is_none() {
                            trusted_terminal =
                                match loader_root(session, proto_process::ROOT_TERMINAL) {
                                    Ok(terminal) => terminal,
                                    Err(code) => {
                                        reply(token, code);
                                        return None;
                                    }
                                };
                        }
                        if let Some(terminals) = terminal_actions.as_mut()
                            && let Err(code) = terminals.finish()
                        {
                            reply(token, code);
                            return None;
                        }
                        let Ok(block) = Block::read(staged(block_len?)) else {
                            reply(token, Status::BadSize.code());
                            return None;
                        };
                        if block.pending_terminals() != 0 {
                            reply(token, Status::BadSize.code());
                            return None;
                        }
                        let needs = Slot::GIVEN.map(|slot| (slot, block.needs(slot)));
                        if early_given && !completed {
                            reply(token, Status::Kernel(Error::BadState).code());
                            return None;
                        }
                        if completed
                            && needs
                                .iter()
                                .any(|(slot, needs)| *needs && given[*slot as usize].is_none())
                        {
                            reply(token, Status::BadSize.code());
                            return None;
                        }
                        match load(own, &block, exec_source.take()).and_then(|done| {
                            if completed {
                                roots_before_ready(session, own, &mut given, &mut roots)?;
                                tell_ready(session, image_pages(&done.2))?;
                            }
                            Ok(done)
                        }) {
                            Ok(done) => {
                                if let Some(terminals) = terminal_actions.as_mut() {
                                    terminals.committed = true;
                                }
                                loaded = Some(done);
                                for (slot, needs) in needs {
                                    needed[slot as usize] = needs;
                                }
                                0
                            }
                            Err(code) => {
                                // The parent hears why, and the loader
                                // ends: the service reaps the child.
                                let _ = token.reply(&proto_wire::reply(Status::from_code(code)));
                                return None;
                            }
                        }
                    }
                    Some(Method::TerminalActions)
                        if block_len.is_some()
                            && loaded.is_none()
                            && completed
                            && handles.is_empty() =>
                    {
                        if terminal_actions.is_none() {
                            let Ok(block) = Block::read(staged(block_len?)) else {
                                reply(token, Status::BadSize.code());
                                return None;
                            };
                            let Some(tty) = given[Slot::Terminal as usize].as_ref() else {
                                reply(token, Status::BadSize.code());
                                return None;
                            };
                            // The verified client endpoint has SEND|TRANSFER,
                            // not DUPLICATE. given outlives TerminalLoads on
                            // every failure; a committed guard does no I/O.
                            terminal_actions = Some(TerminalLoads::new(
                                Handle::borrowed(tty.raw()),
                                block.pending_terminals(),
                            ));
                        }
                        match terminal_actions.as_mut()?.run(own, block_len?, r) {
                            Ok(()) => 0,
                            Err(code) => {
                                reply(token, code);
                                return None;
                            }
                        }
                    }
                    Some(Method::HandlesDone)
                        if !completed
                            && terminal_actions.is_none()
                            && (block_len.is_some() || fork.is_some()) =>
                    {
                        if r.finish().is_err() || !handles.is_empty() {
                            Status::BadSize.code()
                        } else {
                            if let Some(len) = block_len {
                                let Ok(block) = Block::read(staged(len)) else {
                                    reply(token, Status::BadSize.code());
                                    return None;
                                };
                                for slot in Slot::GIVEN {
                                    needed[slot as usize] = block.needs(slot);
                                }
                            }
                            if (0..SLOTS).any(|i| needed[i] && given[i].is_none()) {
                                reply(token, Status::BadSize.code());
                                return None;
                            }
                            if (loaded.is_some() || copied)
                                && let Err(code) = if loaded.is_some() {
                                    roots_before_ready(session, own, &mut given, &mut roots)
                                } else if cfg!(feature = "break-no-heal-fork") {
                                    Ok(())
                                } else {
                                    let healed =
                                        heal_services(session, own, &mut given, &mut roots);
                                    forget_dead_data(&mut given);
                                    healed
                                }
                            {
                                reply(token, code);
                                return None;
                            }
                            if (loaded.is_some() || copied)
                                && let Err(code) = tell_ready(
                                    session,
                                    loaded.as_ref().map_or(0, |l| image_pages(&l.2)),
                                )
                            {
                                reply(token, code);
                                return None;
                            }
                            completed = true;
                            0
                        }
                    }
                    Some(Method::Handles)
                        if !completed
                            && terminal_actions.is_none()
                            && (block_len.is_some() || fork.is_some()) =>
                    {
                        early_given |= loaded.is_none() && block_len.is_some();
                        match take_given(r, &mut handles, &mut given) {
                            Ok(()) => {
                                for slot in [Slot::Files, Slot::Clock] {
                                    if normalized[slot as usize] {
                                        continue;
                                    }
                                    if let Some(offered) = given[slot as usize].take() {
                                        // Fork descriptors live in the copied layer memory.
                                        let require_fds = fork.is_some()
                                            || block_len
                                                .and_then(|len| Block::read(staged(len)).ok())
                                                .is_some_and(|block| block.needs(Slot::Files));
                                        match verify_session(own, slot, offered, require_fds) {
                                            Ok(channel) => {
                                                given[slot as usize] = Some(channel);
                                                normalized[slot as usize] = true;
                                            }
                                            Err(code) => {
                                                reply(token, code);
                                                return None;
                                            }
                                        }
                                    }
                                }
                                if !normalized[Slot::Terminal as usize]
                                    && let Some(offered) = given[Slot::Terminal as usize].take()
                                {
                                    if trusted_terminal.is_none() {
                                        trusted_terminal = match loader_root(
                                            session,
                                            proto_process::ROOT_TERMINAL,
                                        ) {
                                            Ok(terminal) => terminal,
                                            Err(code) => {
                                                reply(token, code);
                                                return None;
                                            }
                                        };
                                    }
                                    match verify_terminal(trusted_terminal.as_ref(), offered) {
                                        Ok(terminal) => {
                                            given[Slot::Terminal as usize] = Some(terminal);
                                            normalized[Slot::Terminal as usize] = true;
                                        }
                                        Err(code) => {
                                            reply(token, code);
                                            return None;
                                        }
                                    }
                                }
                                0
                            }
                            Err(status) => status.code(),
                        }
                    }
                    Some(_) => Status::Kernel(Error::BadState).code(),
                    None => Status::UnknownMethod.code(),
                };
                reply(token, status);
            }
        }
    }
}

/// Only the verified child session sees LoaderOf. It owns the new
/// descriptions; every failed attempt releases its successful opens.
struct TerminalLoads {
    tty: core::mem::ManuallyDrop<Handle<Channel>>,
    plan: pl::TerminalPlan,
    descriptions: [Option<u32>; pl::TERMINAL_OPENS],
    exported: u32,
    committed: bool,
}

impl TerminalLoads {
    fn new(tty: core::mem::ManuallyDrop<Handle<Channel>>, exported: u32) -> Self {
        Self {
            tty,
            plan: pl::TerminalPlan::default(),
            descriptions: [None; pl::TERMINAL_OPENS],
            exported,
            committed: false,
        }
    }

    fn run(&mut self, own: &Own, len: usize, mut r: Reader<'_>) -> Result<(), u32> {
        let count = r.u32().map_err(|s| s.code())? as usize;
        if count == 0 || count > pl::TERMINAL_PACKET {
            return Err(Status::BadSize.code());
        }
        let mut actions = [pl::TerminalAction::default(); pl::TERMINAL_PACKET];
        for action in &mut actions[..count] {
            *action = pl::TerminalAction::read(&mut r).map_err(|s| s.code())?;
        }
        r.finish().map_err(|s| s.code())?;
        let next = self
            .plan
            .validate(&actions[..count], self.exported)
            .map_err(|s| s.code())?;
        for action in &actions[..count] {
            let place = action.token as usize;
            if action.kind == pl::TERMINAL_CLOSE {
                let id = self.descriptions[place].ok_or(pl::IO)?;
                close_terminal(&self.tty, id)?;
                self.descriptions[place] = None;
                continue;
            }
            let mut w = Writer::new();
            proto_tty::Open {
                kind: action.kind,
                flags: action.flags & !0o400,
                number: action.number,
            }
            .write(&mut w)
            .map_err(|s| s.code())?;
            let id = terminal_request(own, &self.tty, &w)?;
            self.descriptions[place] = Some(id);
            // SAFETY: STAGING is the loader's private mapped copy; no
            // Block borrow survives this point, and only serve writes it.
            let bytes = unsafe { core::slice::from_raw_parts_mut(STAGING as *mut u8, len) };
            Block::replace_terminal(bytes, action.token, id).map_err(|_| Status::BadSize.code())?;
            if action.kind != proto_tty::OPEN_MASTER
                && action.kind != proto_tty::OPEN_CONTROLLING
                && action.flags & 0o400 == 0
            {
                let mut w = Writer::new();
                proto_tty::Method::Acquire
                    .header()
                    .write(&mut w)
                    .map_err(|s| s.code())?;
                w.u32(id).map_err(|s| s.code())?;
                // A busy controlling terminal does not fail ordinary open.
                let _ = terminal_request(own, &self.tty, &w);
            }
        }
        self.plan = next;
        Ok(())
    }

    fn finish(&mut self) -> Result<(), u32> {
        for (token, description) in self.descriptions.iter_mut().enumerate() {
            if self.exported & 1 << token == 0
                && let Some(id) = *description
            {
                close_terminal(&self.tty, id)?;
                *description = None;
            }
        }
        Ok(())
    }
}

impl Drop for TerminalLoads {
    fn drop(&mut self) {
        if !self.committed {
            for id in self.descriptions.iter_mut().filter_map(Option::take) {
                let _ = close_terminal(&self.tty, id);
            }
        }
    }
}

fn terminal_request(own: &Own, tty: &Handle<Channel>, request: &Writer) -> Result<u32, u32> {
    loop {
        let identity = sys::handle_duplicate(&own.identity, Rights::NOTIFY | Rights::TRANSFER)
            .map_err(code)?;
        match sys::send_handles(tty, request.as_bytes(), [identity.erase()]) {
            Err(refused) if refused.error == Error::Interrupted => continue,
            Err(refused) => return Err(code(refused.error)),
            Ok(reply) => {
                let mut buffer = [0; MESSAGE_MAX];
                let mut r = Reader::new(reply.bytes(&mut buffer));
                let status = r.u32().map_err(|_| pl::IO)?;
                return if status == 0 {
                    Ok(r.u32().unwrap_or(0))
                } else {
                    Err(match status {
                        proto_tty::NOT_CONTROLLING => pl::NO_CONTROLLING,
                        proto_tty::PERMISSION => pl::ACCESS,
                        proto_tty::NO_ENTRY => pl::NO_ENTRY,
                        _ => status,
                    })
                };
            }
        }
    }
}

fn close_terminal(tty: &Handle<Channel>, id: u32) -> Result<(), u32> {
    let mut w = Writer::new();
    proto_tty::Method::Close
        .header()
        .write(&mut w)
        .map_err(|s| s.code())?;
    w.u32(id).map_err(|s| s.code())?;
    loop {
        match sys::send(tty, w.as_bytes()) {
            Err(Error::Interrupted) => continue,
            Err(error) => return Err(code(error)),
            Ok(reply) => {
                let mut buffer = [0; MESSAGE_MAX];
                return match Reader::new(reply.bytes(&mut buffer)).u32() {
                    Ok(0) => Ok(()),
                    _ => Err(pl::IO),
                };
            }
        }
    }
}

fn loader_clock(session: &Handle<Channel>) -> Result<Handle<Channel>, u32> {
    let request = proto_process::Method::LoaderClock.header().bytes();
    let mut reply = sys::send(session, &request).map_err(code)?;
    let mut buffer = [0; MESSAGE_MAX];
    if Reader::new(reply.bytes(&mut buffer)).u32() != Ok(0) {
        return Err(pl::IO);
    }
    reply.handles.take::<Channel>(0).map_err(code)
}

fn verify_session(
    own: &Own,
    slot: Slot,
    offered: Handle<Channel>,
    require_fds: bool,
) -> Result<Handle<Channel>, u32> {
    if slot == Slot::Files {
        let identity = sys::handle_duplicate(
            &own.identity,
            Rights::NOTIFY | Rights::DUPLICATE | Rights::TRANSFER,
        )
        .map_err(code)?;
        let session =
            rt::fs::Files::bind_pending_on(&own.files, require_fds, Some(offered), identity)
                .map_err(bind_status)?;
        rt::fs::Files::finish_on(&session).map_err(bind_status)?;
        return Ok(session);
    }
    if slot != Slot::Clock {
        return Err(pl::IO);
    }
    let request = proto_clock::Method::VerifySession.header().bytes();
    let mut reply = sys::send_handles(&own.clock, &request, [offered.erase()])
        .map_err(|refused| code(refused.error))?;
    let mut buffer = [0; MESSAGE_MAX];
    if Reader::new(reply.bytes(&mut buffer)).u32() != Ok(0) {
        return Err(pl::IO);
    }
    let session = reply.handles.take::<Channel>(0).map_err(code)?;
    Ok(session)
}

/// The root of the service of a slot the process service keeps (`root` is
/// `proto_process::ROOT_TERMINAL` and the others): none when its service
/// registered none.
fn loader_root(session: &Handle<Channel>, root: u32) -> Result<Option<Handle<Channel>>, u32> {
    let mut request = Writer::new();
    proto_process::Method::LoaderRoot
        .header()
        .write(&mut request)
        .and_then(|()| proto_process::LoaderRoot { root }.write(&mut request))
        .map_err(|_| pl::IO)?;
    let mut reply = sys::send(session, request.as_bytes()).map_err(code)?;
    let mut buffer = [0; MESSAGE_MAX];
    match Reader::new(reply.bytes(&mut buffer)).u32() {
        Ok(0) => reply.handles.take::<Channel>(0).map(Some).map_err(code),
        Ok(proto_process::UNREGISTERED) => Ok(None),
        _ => Err(pl::IO),
    }
}

/// The slots whose sessions a set-ID program takes only from their service,
/// each with the root the process service keeps for it.
const VERIFIED: [(Slot, u32); 6] = [
    (Slot::Pipes, proto_process::ROOT_PIPES),
    (Slot::Net, proto_process::ROOT_NET),
    (Slot::Entropy, proto_process::ROOT_ENTROPY),
    (Slot::Data, proto_process::ROOT_DATA),
    (Slot::Packages, proto_process::ROOT_PKG),
    // The layer session is verified before any program reads the slot, so that a parent cannot
    // hand a set-ID child a channel of its own as the names of the root.
    (Slot::Layer, proto_process::ROOT_LAYER),
];

/// The roots of `VERIFIED`, in its order.
type Roots = [Option<Handle<Channel>>; VERIFIED.len()];

/// Before Ready, when the process service still answers a loader's request
/// for a root: the roots of the sessions of a start that gives them, which
/// `finish` needs if the start turns out to be a set-ID program (the
/// credentials come after Ready), and a session of the entropy service that
/// replaces one that died with its instance (`heal_slot`), and of one with the
/// network service (the same, one attempt).
fn roots_before_ready(
    session: &Handle<Channel>,
    own: &Own,
    given: &mut [Option<Handle<Channel>>; SLOTS],
    roots: &mut Roots,
) -> Result<(), u32> {
    heal_services(session, own, given, roots)?;
    forget_dead_data(given);
    for (root, &(slot, which)) in roots.iter_mut().zip(&VERIFIED) {
        if given[slot as usize].is_some() && root.is_none() {
            *root = match loader_root(session, which) {
                Ok(root) => root,
                // The package session is optional: no root of it is no reason to cancel.
                Err(_) if slot == Slot::Packages => None,
                Err(why) => return Err(why),
            };
        }
    }
    Ok(())
}

/// A session of the data file service that died with its instance is let go: the slot stays
/// empty, and the child takes a session when it uses `/data` (the descriptions of the dead one
/// are dead targets in its layer). Nothing cures it: a session the loader made would carry no
/// identity of the child's own, and the child's layer asks the root of the service for one that
/// does.
///
/// The same holds for a session of the layer service: its descriptions are dead targets in the
/// child's layer, and the child takes a session of its own at its first path of the root.
fn forget_dead_data(given: &mut [Option<Handle<Channel>>; SLOTS]) {
    for slot in [Slot::Data as usize, Slot::Layer as usize] {
        if given[slot]
            .as_ref()
            .is_some_and(|session| !is_open(session))
        {
            given[slot] = None;
        }
    }
}

/// Whether `session` is open: its service's instance has not ended.
fn is_open(session: &Handle<Channel>) -> bool {
    sys::channel_info(session).is_ok_and(|info| !info.closed)
}

/// The start's session with the entropy service or the network service,
/// when the parent gave one that died with its instance: a new one from the
/// root the process service keeps for the service, which every instance
/// registers again. A slot the parent left empty stays empty (a parent with
/// no session, or one whose CLONE hit its limit, gets no clone from the
/// root's shared pool for its child). The root is asked for at each attempt,
/// since the one the process service holds is the old instance's until the
/// new one registers; the offered channel is a channel of the loader's own,
/// which the root answers with a new clone as it does for any channel that
/// is not its own.
///
/// With `wait` (the entropy service) the attempts go every
/// `proto_entropy::reconnect::PAUSE_NS` for `WAIT_NS`; a start whose session
/// stays closed then ends with an error, so no program runs on a dead
/// session. Without it (the network service) there is one attempt and no
/// wait: when the new instance has not registered its root yet, the dead
/// session stays in the slot, and the program ends at its first network
/// call (#757). The session of the network service carries no identity of
/// the process (the service checks the right to a low port by the identity
/// session each PORT_HOLD and bind brings), so a session from the root
/// serves any process.
fn heal_slot(
    slot: Slot,
    root_id: u32,
    wait: bool,
    session: &Handle<Channel>,
    own: &Own,
    given: &mut [Option<Handle<Channel>>; SLOTS],
    roots: &mut Roots,
) -> Result<(), u32> {
    let held = given[slot as usize].is_some();
    let skip = (slot == Slot::Entropy && cfg!(feature = "break-no-heal"))
        || (slot == Slot::Net && cfg!(feature = "break-no-net-heal"));
    if given[slot as usize].as_ref().is_some_and(is_open) || skip {
        return Ok(());
    }
    // The break: an empty slot gets a clone from the root too.
    let heal_empty = slot == Slot::Entropy && cfg!(feature = "break-heal-empty");
    if !held && !heal_empty {
        return Ok(());
    }
    let level = sys::thread_info(&own.thread).map_or(1, |info| info.base);
    let own_channel = sys::channel_create(level).map_err(code)?;
    let at = VERIFIED
        .iter()
        .position(|&(verified, _)| verified as usize == slot as usize)
        .expect("the healed slot is verified");
    enum Found {
        Session(Handle<Channel>, Handle<Channel>),
        Absent,
    }
    let attempt = || {
        let root = match loader_root(session, root_id) {
            Ok(Some(root)) => root,
            // The break only: no root and no session, an image with no
            // service.
            Ok(None) if !held => return Some(Found::Absent),
            _ => return None,
        };
        let offered = sys::handle_duplicate(&own_channel, Rights::SEND | Rights::TRANSFER).ok()?;
        let fresh = verify_slot(slot, Some(&root), offered).ok()?;
        Some(Found::Session(fresh, root))
    };
    let found = if wait {
        let timer = Waiter::new(&own_channel, 0, level).map_err(code)?;
        proto_entropy::reconnect::heal(
            || rt::time::ticks_to_ns(rt::time::now()),
            attempt,
            |ns| {
                let deadline = rt::time::ticks_to_ns(rt::time::now()).saturating_add(ns);
                while let Ok(Waited::Got(_)) = timer.receive_until(&own_channel, deadline) {}
            },
        )
    } else {
        attempt()
    };
    match found {
        Some(Found::Session(fresh, root)) => {
            given[slot as usize] = Some(fresh);
            roots[at] = Some(root);
            Ok(())
        }
        Some(Found::Absent) => Ok(()),
        None if wait => Err(pl::IO),
        None => Ok(()),
    }
}

/// `heal_slot` for the entropy service (waits for the new instance) and the
/// network service (one attempt).
fn heal_services(
    session: &Handle<Channel>,
    own: &Own,
    given: &mut [Option<Handle<Channel>>; SLOTS],
    roots: &mut Roots,
) -> Result<(), u32> {
    heal_slot(
        Slot::Entropy,
        proto_process::ROOT_ENTROPY,
        true,
        session,
        own,
        given,
        roots,
    )?;
    heal_slot(
        Slot::Net,
        proto_process::ROOT_NET,
        false,
        session,
        own,
        given,
        roots,
    )
}

/// The header of VerifySession of the service of `slot`.
fn verify_header(slot: Slot) -> [u8; 8] {
    match slot {
        Slot::Net => proto_net::Method::VerifySession.header().bytes(),
        Slot::Entropy => proto_entropy::Method::VerifySession.header().bytes(),
        Slot::Data => proto_data::Method::VerifySession.header().bytes(),
        Slot::Packages => proto_pkg::Method::VerifySession.header().bytes(),
        Slot::Layer => proto_fs::names::NameMethod::VerifySession.header().bytes(),
        _ => proto_pipe::Method::VerifySession.header().bytes(),
    }
}

/// A set-ID program takes its session of a slot of `VERIFIED` only from the
/// service: the offered one goes to the service's root, which returns it when
/// it is a live session of the service and a new clone otherwise, so a forged
/// channel never receives a request. A start the root cannot verify is
/// refused (the code of an unreachable or unregistered service).
fn verify_slot(
    slot: Slot,
    root: Option<&Handle<Channel>>,
    offered: Handle<Channel>,
) -> Result<Handle<Channel>, u32> {
    let root = root.ok_or(pl::IO)?;
    let request = verify_header(slot);
    let mut reply = sys::send_handles(root, &request, [offered.erase()])
        .map_err(|refused| code(refused.error))?;
    let mut buffer = [0; MESSAGE_MAX];
    if Reader::new(reply.bytes(&mut buffer)).u32() != Ok(0) {
        return Err(pl::IO);
    }
    reply.handles.take::<Channel>(0).map_err(code)
}

/// A set-ID program's session in the slot Data: the offered one goes to the root of the data file
/// service, which answers with the session itself when it is a live session of the service and
/// with BAD_HANDLE and no handle for any other channel (a forged one, or one that died). The slot
/// is then left empty and the program takes a session of its own from the root when it uses
/// `/data`. A start with no root (an image without the service) leaves the slot empty too: the
/// offered channel is closed unsent. Any other answer refuses the start.
fn verify_data(
    root: Option<&Handle<Channel>>,
    offered: Handle<Channel>,
) -> Result<Option<Handle<Channel>>, u32> {
    let Some(root) = root else {
        return Ok(None);
    };
    let request = verify_header(Slot::Data);
    let mut reply = sys::send_handles(root, &request, [offered.erase()])
        .map_err(|refused| code(refused.error))?;
    let mut buffer = [0; MESSAGE_MAX];
    match data_slot::verdict(Reader::new(reply.bytes(&mut buffer)).u32().ok()) {
        data_slot::Verdict::Keep => reply.handles.take::<Channel>(0).map(Some).map_err(code),
        data_slot::Verdict::Empty => Ok(None),
        data_slot::Verdict::Refuse => Err(pl::IO),
    }
}

/// A set-ID program's session in the slot Layer: as `verify_data`, with BAD_FD for the channel that
/// is none of the service's sessions. The root unbinds the session it returns, and the program
/// binds it again with its own identity (BIND) before the first request that needs one.
fn verify_layer(
    root: Option<&Handle<Channel>>,
    offered: Handle<Channel>,
) -> Result<Option<Handle<Channel>>, u32> {
    let Some(root) = root else {
        return Ok(None);
    };
    let request = verify_header(Slot::Layer);
    let mut reply = sys::send_handles(root, &request, [offered.erase()])
        .map_err(|refused| code(refused.error))?;
    let mut buffer = [0; MESSAGE_MAX];
    match data_slot::verdict_layer(Reader::new(reply.bytes(&mut buffer)).u32().ok()) {
        data_slot::Verdict::Keep => reply.handles.take::<Channel>(0).map(Some).map_err(code),
        data_slot::Verdict::Empty => Ok(None),
        data_slot::Verdict::Refuse => Err(pl::IO),
    }
}

/// Verify before a parent can commit SetId. True tty descriptions and
/// their clone root move unchanged; a counterfeit is replaced without a
/// single request or identity sent through it.
fn verify_terminal(
    tty: Option<&Handle<Channel>>,
    offered: Handle<Channel>,
) -> Result<Handle<Channel>, u32> {
    let tty = tty.ok_or(pl::IO)?;
    let request = proto_tty::Method::VerifySession.header().bytes();
    let mut reply = sys::send_handles(tty, &request, [offered.erase()])
        .map_err(|refused| code(refused.error))?;
    let mut buffer = [0; MESSAGE_MAX];
    if Reader::new(reply.bytes(&mut buffer)).u32() != Ok(0) {
        return Err(pl::IO);
    }
    reply.handles.take::<Channel>(0).map_err(code)
}

/// Regions: an entry for each handle, a memory object of the parent's
/// map with MAP_READ at least the entry's pages long, each taken where
/// `admit` lets it; BAD_SIZE for anything else, and none of the message
/// is taken then.
fn take_regions(
    mut r: Reader<'_>,
    handles: &mut rt::handle::Incoming,
    scratch: &mut Scratch,
) -> Result<(), Status> {
    let count = handles.len();
    if count == 0 {
        return Err(Status::BadSize);
    }
    let mut regions = [None; abi::MESSAGE_HANDLES];
    for (i, region) in regions.iter_mut().enumerate().take(count) {
        let read = Region::read(&mut r)?;
        // The handle of an image region never writes the object: the
        // immutability of the image holds here, in the trusted base.
        let reads = handles.info(i).is_some_and(|(kind, rights)| {
            pl::region_object(kind, rights) && !(read.image && rights.contains(Rights::MAP_WRITE))
        });
        if !reads {
            return Err(Status::BadSize);
        }
        *region = Some(read);
    }
    r.finish()?;
    let held = scratch.count;
    for (i, region) in regions.iter().enumerate().take(count) {
        let region = region.ok_or(Status::BadSize)?;
        let memory = handles.take::<Memory>(i).map_err(Status::Kernel)?;
        let long = sys::memory_info(&memory).is_ok_and(|info| {
            info.size >= (u64::from(region.pages) + u64::from(region.offset)) * PAGE
        });
        let admitted = long
            && !(region.shared && region.access == Access::ReadExec)
            && pl::admit(scratch.regions(), &region).is_ok();
        if !admitted {
            // The regions of this message go again.
            for parent in &mut scratch.parents[held..scratch.count] {
                drop(Handle::<Memory>::from_raw(abi::Handle(core::mem::take(
                    parent,
                ))));
            }
            scratch.count = held;
            return Err(Status::BadSize);
        }
        let at = scratch.count;
        scratch.regions[at].write(region);
        scratch.parents[at] = memory.into_raw().0;
        scratch.count += 1;
    }
    Ok(())
}

/// Go of a Fork: once every region came and `check_fork` holds, each
/// object of the child (`pl::groups` of the regions sorted by address)
/// is made, the new process paying, mapped at its address and filled
/// from the parent's objects through WINDOW; the code and the read-only
/// data are mapped again with their access once filled (the kernel
/// cleans the caches for code it maps). Each parent's handle closes once
/// its region is copied, and a narrowed handle of each new object goes to
/// the child's map. NO_MEMORY past the child's quota, BAD_SIZE for a copy
/// that may not go.
fn copy(own: &Own, fork: &Fork, scratch: &mut Scratch) -> Result<(), u32> {
    pl::check_fork(fork, scratch.regions()).map_err(|s| s.code())?;
    // By address: insertion sort, REGIONS_MAX at most.
    let n = scratch.count;
    for i in 1..n {
        let mut j = i;
        while j > 0 && scratch.regions()[j - 1].address > scratch.regions()[j].address {
            scratch.regions.swap(j - 1, j);
            scratch.parents.swap(j - 1, j);
            j -= 1;
        }
    }
    let mut next = 0;
    loop {
        let Some(first) = pl::groups(&scratch.regions()[next..]).next() else {
            break;
        };
        let group = next + first.start..next + first.end;
        next = group.end;
        let (first, last) = (
            scratch.regions()[group.start],
            scratch.regions()[group.end - 1],
        );
        if first.shared || first.image {
            share(own, scratch, group.start)?;
            continue;
        }
        if first.lazy {
            lazy_copy(own, scratch, group.start)?;
            continue;
        }
        let len = last.end() - first.address;
        let at = first.address as usize;
        let m = steps::timed(kind::MEM_CREATE, len, || sys::mem_create(len)).map_err(code)?;
        steps::timed(kind::MAP_NEW, len, || {
            loader::map_narrowed(&own.process, &m, 0, len, at, Access::ReadWrite)
        })
        .map_err(code)?;
        for i in group.clone() {
            let region = scratch.regions()[i];
            let parent =
                Handle::<Memory>::from_raw(abi::Handle(core::mem::take(&mut scratch.parents[i])));
            let bytes = u64::from(region.pages) * PAGE;
            fill(
                own,
                &parent,
                u64::from(region.offset) * PAGE,
                bytes,
                region.address,
            )?;
        }
        // The handle the child's map keeps: it maps through it, so that a
        // later `mem_protect` may go as far as the rights of the object
        // (a read-only piece may become writable again); code is mapped
        // through a narrowed one without MAP_WRITE.
        let mut rights = Rights::MAP_READ | Rights::DUPLICATE | Rights::TRANSFER;
        if first.access != Access::ReadExec {
            rights = rights | Rights::MAP_WRITE;
        }
        let kept = steps::timed(kind::DUPLICATE, len, || sys::handle_duplicate(&m, rights))
            .map_err(code)?;
        if first.access == Access::ReadExec {
            steps::timed(kind::REMAP, len, || {
                // SAFETY: the new object's mapping, which nothing uses now.
                unsafe { sys::mem_unmap(&own.process, at, len) }.map_err(code)?;
                loader::map_narrowed(&own.process, &m, 0, len, at, first.access).map_err(code)
            })?;
        } else if first.access == Access::Read {
            steps::timed(kind::REMAP, len, || {
                // SAFETY: as above.
                unsafe { sys::mem_unmap(&own.process, at, len) }.map_err(code)?;
                sys::mem_map(&own.process, &kept, 0, len, at, Access::Read).map_err(code)
            })?;
        }
        // The pieces of the group, by the runs of one access: a run
        // without access is protected, and each run is one entry of the
        // child's map, as the kernel's table will have it.
        let mut run = group.start;
        let mut done = 0u32;
        while run < group.end {
            let access = scratch.regions()[run].access;
            let mut stop = run + 1;
            while stop < group.end && scratch.regions()[stop].access == access {
                stop += 1;
            }
            let from = scratch.regions()[run].address;
            let to = scratch.regions()[stop - 1].end();
            if access == Access::None {
                steps::timed(kind::REMAP, to - from, || {
                    // SAFETY: the child's own mapping, which nothing uses.
                    unsafe { sys::mem_protect(&own.process, from as usize, to - from, access) }
                        .map_err(code)
                })?;
            }
            let pages = u32::try_from((to - from) / PAGE).map_err(|_| pl::TOO_BIG)?;
            scratch.map[scratch.kept].write(pl::ForkEntry {
                address: from,
                pages,
                access,
                handle: if done == 0 { kept.raw().0 } else { 0 },
                offset: done,
                continues: done != 0,
                shared: false,
                image: false,
                lazy: false,
            });
            scratch.kept += 1;
            done += pages;
            run = stop;
        }
        // The handle's value lives in the first entry; the Handle itself
        // goes to the child's table as a raw value.
        let _ = kept.into_raw();
    }
    Ok(())
}

/// The pages of the lazy region whose frames `commit_run` refuses under the feature
/// `fork-commit-fails`: a thread stack of this size in the posix-procs probe.
#[cfg(feature = "fork-commit-fails")]
const FORK_COMMIT_FAILS_PAGES: u32 = 481;

/// `sys::mem_commit` of one run of a lazy region of `region_pages` pages. Under the feature
/// `fork-commit-fails` (test only) a region of FORK_COMMIT_FAILS_PAGES pages gets NO_MEMORY, which
/// is what the kernel answers when the child's quota falls short.
fn commit_run(m: &Handle<Memory>, offset: u64, len: u64, region_pages: u32) -> Result<(), Error> {
    #[cfg(feature = "fork-commit-fails")]
    if region_pages == FORK_COMMIT_FAILS_PAGES {
        return Err(Error::NoMemory);
    }
    #[cfg(not(feature = "fork-commit-fails"))]
    let _ = region_pages;
    sys::mem_commit(m, offset, len)
}

/// A lazy region (a thread's stack, kernel decision lazy): the child makes a
/// lazy object of the region's size, the new process paying, maps it at the
/// parent's address, and copies the pages the parent's object reports as having
/// frames, each of which takes a frame of its own at the first write and
/// charges the child a page. The parent's handle is a read-only duplicate, which
/// the kernel lets another process map: a page with no frame is not copied, and
/// stays lazy in the child, at the same address and with its full size.
fn lazy_copy(own: &Own, scratch: &mut Scratch, index: usize) -> Result<(), u32> {
    let region = scratch.regions()[index];
    let parent =
        Handle::<Memory>::from_raw(abi::Handle(core::mem::take(&mut scratch.parents[index])));
    let len = u64::from(region.pages) * PAGE;
    let at = region.address as usize;
    let m = steps::timed(kind::MEM_CREATE, len, || sys::mem_create_lazy(len)).map_err(code)?;
    steps::timed(kind::MAP_NEW, len, || {
        loader::map_narrowed(&own.process, &m, 0, len, at, Access::ReadWrite)
    })
    .map_err(code)?;
    let mut done = 0u32;
    while done < region.pages {
        let n = (region.pages - done).min(abi::PRESENT_PAGES_MAX as u32);
        let (bits, _) = sys::memory_present(&parent, u64::from(region.offset + done), u64::from(n))
            .map_err(code)?;
        let mut k = 0;
        while k < n {
            if bits >> k & 1 == 0 {
                k += 1;
                continue;
            }
            let start = k;
            while k < n && bits >> k & 1 != 0 {
                k += 1;
            }
            // The frames of the run are the child's before a byte is copied: a
            // quota that falls short ends the copy with NO_MEMORY, which the
            // parent's fork answers with ENOMEM, and no write faults.
            commit_run(
                &m,
                u64::from(done + start) * PAGE,
                u64::from(k - start) * PAGE,
                region.pages,
            )
            .map_err(code)?;
            fill(
                own,
                &parent,
                u64::from(region.offset + done + start) * PAGE,
                u64::from(k - start) * PAGE,
                region.address + u64::from(done + start) * PAGE,
            )?;
        }
        done += n;
    }
    if region.access == Access::None {
        steps::timed(kind::REMAP, len, || {
            // SAFETY: the child's own mapping, which nothing uses.
            unsafe { sys::mem_protect(&own.process, at, len, Access::None) }.map_err(code)
        })?;
    }
    let kept = steps::timed(kind::DUPLICATE, len, || {
        sys::handle_duplicate(
            &m,
            Rights::MAP_READ | Rights::MAP_WRITE | Rights::DUPLICATE | Rights::TRANSFER,
        )
    })
    .map_err(code)?;
    scratch.map[scratch.kept].write(pl::ForkEntry {
        address: region.address,
        pages: region.pages,
        access: region.access,
        handle: kept.raw().0,
        offset: 0,
        continues: false,
        shared: false,
        image: false,
        lazy: true,
    });
    scratch.kept += 1;
    // The handle's value lives in the entry; the Handle itself goes to the
    // child's table as a raw value.
    let _ = kept.into_raw();
    Ok(())
}

/// A shared region or an image region (code, read-only data): the child
/// maps the parent's object itself at the parent's address, from the
/// region's offset, and keeps the handle in its map.
fn share(own: &Own, scratch: &mut Scratch, index: usize) -> Result<(), u32> {
    let region = scratch.regions()[index];
    let handle =
        Handle::<Memory>::from_raw(abi::Handle(core::mem::take(&mut scratch.parents[index])));
    let len = u64::from(region.pages) * PAGE;
    let first = if region.access == Access::None {
        Access::Read
    } else {
        region.access
    };
    steps::timed(kind::MAP_NEW, len, || {
        sys::mem_map(
            &own.process,
            &handle,
            u64::from(region.offset) * PAGE,
            len,
            region.address as usize,
            first,
        )
    })
    .map_err(code)?;
    if region.access == Access::None {
        steps::timed(kind::REMAP, len, || {
            // SAFETY: the child's own mapping, which nothing uses.
            unsafe { sys::mem_protect(&own.process, region.address as usize, len, Access::None) }
                .map_err(code)
        })?;
    }
    scratch.map[scratch.kept].write(pl::ForkEntry {
        address: region.address,
        pages: region.pages,
        access: region.access,
        handle: handle.into_raw().0,
        offset: region.offset,
        continues: false,
        shared: region.shared,
        image: region.image,
        lazy: false,
    });
    scratch.kept += 1;
    Ok(())
}

/// `bytes` of the parent's object `parent` into the new process at `at`,
/// mapped writable there: PIECE bytes at a time through WINDOW, each
/// piece unmapped once copied.
fn fill(own: &Own, parent: &Handle<Memory>, from: u64, bytes: u64, at: u64) -> Result<(), u32> {
    let mut offset = 0;
    while offset < bytes {
        let piece = (bytes - offset).min(PIECE);
        steps::timed(kind::MAP_PIECE, piece, || {
            sys::mem_map(
                &own.process,
                parent,
                from + offset,
                piece,
                WINDOW as usize,
                Access::Read,
            )
        })
        .map_err(code)?;
        // SAFETY: WINDOW maps `piece` bytes of the parent's object, read
        // only, and the new object is mapped writable at `at` for `bytes`
        // bytes; the two never meet (`admit` keeps every region off the
        // loader's region). The parent waits for Go's reply meanwhile.
        steps::timed(kind::COPY_PIECE, piece, || unsafe {
            core::ptr::copy_nonoverlapping(
                WINDOW as *const u8,
                (at + offset) as *mut u8,
                piece as usize,
            );
        });
        // SAFETY: the window's mapping, which nothing uses now.
        steps::timed(kind::UNMAP_PIECE, piece, || unsafe {
            sys::mem_unmap(&own.process, WINDOW as usize, piece)
        })
        .map_err(code)?;
        offset += piece;
    }
    Ok(())
}

/// Ready: the service hears the image is loaded before the parent does,
/// and takes a commit of the place only from then on. `image_pages` is the
/// pages of the code and the read-only data the image maps (0 for a copy of
/// fork).
fn tell_ready(session: &Handle<Channel>, image_pages: u32) -> Result<(), u32> {
    let mut w = Writer::new();
    proto_process::Method::Ready
        .header()
        .write(&mut w)
        .and_then(|()| w.u32(image_pages))
        .map_err(|_| pl::IO)?;
    let mut buffer = [0; MESSAGE_MAX];
    match sys::send(session, w.as_bytes()) {
        Ok(reply) if Reader::new(reply.bytes(&mut buffer)).u32() == Ok(0) => Ok(()),
        _ => Err(pl::IO),
    }
}

fn reply(token: Token, code: u32) {
    let _ = token.reply(&proto_wire::reply(Status::from_code(code)));
}

/// Start: the parent's block, `len` bytes of `memory`, copied into an
/// object of the loader's own at STAGING before anything reads it; the
/// parent's object goes. BAD_SIZE for a length past BLOCK_MAX or past the
/// object, or a copy out of the layout (`Block::read`).
fn stage(own: &Own, memory: &Handle<Memory>, len: usize) -> Result<usize, Status> {
    let size = sys::memory_info(memory).map_err(Status::Kernel)?.size;
    if len > BLOCK_MAX || len as u64 > size || len == 0 {
        return Err(Status::BadSize);
    }
    let pages = (len as u64).next_multiple_of(PAGE);
    sys::mem_map(
        &own.process,
        memory,
        0,
        pages,
        BORROWED as usize,
        Access::Read,
    )
    .map_err(Status::Kernel)?;
    let copy = sys::mem_create(pages).map_err(Status::Kernel)?;
    let mapped = sys::mem_map(
        &own.process,
        &copy,
        0,
        pages,
        STAGING as usize,
        Access::ReadWrite,
    );
    let checked = mapped.map_err(Status::Kernel).and_then(|()| {
        // SAFETY: the copy is mapped at STAGING for `pages` bytes, the
        // loader's alone.
        let into = unsafe { core::slice::from_raw_parts_mut(STAGING as *mut u8, len) };
        // Each byte of the parent's object, mapped read-only at BORROWED,
        // is read once; the checks run on the copy alone.
        // An atomic load each: the parent may write its object meanwhile.
        // SAFETY: BORROWED maps `pages` bytes, and `i` stays below `len`.
        let source = |i: usize| unsafe {
            core::sync::atomic::AtomicU8::from_ptr((BORROWED as *mut u8).add(i))
                .load(core::sync::atomic::Ordering::Relaxed)
        };
        pl::copy_block(source, len, into)
            .map(drop)
            .map_err(|_| Status::BadSize)
    });
    // SAFETY: the mapping of the parent's object, which nothing uses now.
    let _ = unsafe { sys::mem_unmap(&own.process, BORROWED as usize, pages) };
    // The mapping holds the copy until the loader's end.
    drop(copy);
    checked.map(|()| len)
}

/// Handles: the sessions the parent gives the program, each with its slot
/// and SEND.
fn take_given(
    r: Reader<'_>,
    handles: &mut rt::handle::Incoming,
    given: &mut [Option<Handle<Channel>>; SLOTS],
) -> Result<(), Status> {
    let slots = pl::handle_slots(r, handles.len())?;
    for (i, slot) in slots.iter().enumerate() {
        let Some(slot) = slot else { break };
        let sends = matches!(handles.info(i), Some((abi::ObjectKind::Channel, rights)) if rights.contains(Rights::SEND));
        if !sends || given[*slot as usize].is_some() {
            return Err(Status::BadSize);
        }
    }
    for (i, slot) in slots.iter().enumerate() {
        let Some(slot) = slot else { break };
        given[*slot as usize] = Some(handles.take(i).map_err(Status::Kernel)?);
    }
    Ok(())
}

/// The code of an error of the kernel for the parent.
fn code(e: Error) -> u32 {
    match e {
        Error::NoMemory => pl::NO_MEMORY,
        _ => pl::IO,
    }
}

/// Go: OpenExec of the block's path through the session of the loaders
/// with a copy of the loader's identity, then the program's segments,
/// each in a new object filled from the file and mapped with its access,
/// its stack and its start area: the program's entry, the image session
/// and the memory map (a narrowed handle of each object it mapped), or the
/// code of why not.
fn load(
    own: &Own,
    block: &Block<'_>,
    source: Option<(Handle<Channel>, rt::fs::PreparedOpen)>,
) -> Result<Program, u32> {
    // The path the loader opened, for the table of images (K5): kept
    // short, and used only when the file is the system's own (below).
    let mut opened = [0u8; proto_process::IMAGE_PATH_MAX];
    let mut opened_len = 0;
    let image = if let Some((source, held)) = source {
        let files = core::mem::ManuallyDrop::new(rt::fs::Files::from_sessions(
            Handle::from_raw(own.files.raw()),
            None,
        ));
        files
            .open_exec_fd(source, held, &own.identity)
            .map_err(exec_status)?
    } else {
        let mut path = [0; pl::PATH_MAX];
        let path = block.full_path(&mut path).map_err(|e| match e {
            BlockError::NameTooLong => pl::NAME_TOO_LONG,
            _ => pl::NO_ENTRY,
        })?;
        if path.len() <= opened.len() {
            opened[..path.len()].copy_from_slice(path);
            opened_len = path.len();
        }
        open(own, path)?
    };
    let info = file_info(own, &image)?;
    let size = info.size;
    // The path counts only for a file of UID 0 that the group and the
    // others cannot write: a grant of quota names such a file.
    let origin: &[u8] = if info.uid == 0 && info.permissions & 0o022 == 0 {
        &opened[..opened_len]
    } else {
        &[]
    };
    let layout = program_layout(&image, size)?;
    // A dynamic program brings libc.so, checked before anything is mapped.
    let library = match layout.kind {
        elf::Kind::Static => None,
        elf::Kind::Dynamic => Some(steps::timed(kind::OPEN_LIBRARY, 0, || open_library(own))?),
    };
    let mut maps = Maps::default();
    steps::timed(kind::PROGRAM_SEGMENTS, 0, || {
        map_segments(own, &image, &info, &layout.segments, &mut maps, origin)
    })?;
    let dynamic = match library {
        None => None,
        Some(library) => {
            steps::timed(kind::LIBRARY_SEGMENTS, 0, || {
                map_segments(
                    own,
                    &library.session,
                    &library.info,
                    &library.layout.segments,
                    &mut maps,
                    &[],
                )
            })?;
            steps::timed(kind::RECHECK, 0, || {
                unchanged(own, &library.session, &library.info)
            })?;
            Some(steps::timed(kind::LINK, 0, || link(&layout, library))?)
        }
    };
    // The stack the file asks for (PT_GNU_STACK), 1 MiB when it asks for
    // none: a lazy object whose top 64 KiB have their frames now and whose
    // pages below take theirs at the first touch. A stack of 64 KiB or less
    // is an ordinary object, and so is any stack on a kernel that does not
    // know lazy objects.
    let stack_size = pl::stack_size(layout.stack);
    let hot = pl::stack_hot(stack_size);
    let lazy = match (stack_size > hot).then(|| sys::mem_create_lazy(stack_size)) {
        Some(Ok(object)) => Some(object),
        Some(Err(Error::InvalidArgs)) | None => None,
        Some(Err(e)) => return Err(code(e)),
    };
    let is_lazy = lazy.is_some();
    let stack = match lazy {
        Some(object) => object,
        None => sys::mem_create(stack_size).map_err(code)?,
    };
    let stack_at = INIT_STACK_TOP - stack_size;
    loader::map_narrowed(
        &own.process,
        &stack,
        0,
        stack_size,
        stack_at as usize,
        Access::ReadWrite,
    )
    .map_err(code)?;
    if is_lazy {
        sys::mem_commit(&stack, stack_size - hot, hot).map_err(code)?;
    }
    keep_region(
        &mut maps,
        &stack,
        stack_at,
        stack_size,
        Access::ReadWrite,
        is_lazy,
    )?;
    let area = (pl::area_len(block) as u64).next_multiple_of(PAGE);
    if area > AREA_MAX {
        return Err(pl::TOO_BIG);
    }
    let start = sys::mem_create(area).map_err(code)?;
    loader::map_narrowed(
        &own.process,
        &start,
        0,
        area,
        START_AREA as usize,
        Access::ReadWrite,
    )
    .map_err(code)?;
    keep_region(
        &mut maps,
        &start,
        START_AREA,
        area,
        Access::ReadWrite,
        false,
    )?;
    let file = FileMode {
        uid: info.uid,
        gid: info.gid,
        permissions: info.permissions,
    };
    Ok((layout.entry, image, maps, dynamic, file))
}

/// The segments of a file, the code and the read-only data of one object
/// for all the processes that run it (spec 2, 3.12.2), the data its own.
fn map_segments(
    own: &Own,
    image: &Handle<Channel>,
    info: &proto_fs::NodeInfo,
    segments: &[Load; 3],
    maps: &mut Maps,
    origin: &[u8],
) -> Result<(), u32> {
    for part in Part::ALL {
        let load = &segments[part as usize];
        if !load.is_empty() {
            let key = match part {
                Part::Code => Some(image_key(info, proto_process::IMAGE_CODE)),
                Part::Rodata => Some(image_key(info, proto_process::IMAGE_RODATA)),
                Part::Data => None,
            };
            let origin: &[u8] = if part == Part::Code { origin } else { &[] };
            segment(
                own,
                image,
                info,
                load,
                part,
                maps,
                key.as_ref().map(|k| (k, origin)),
            )?;
        }
    }
    Ok(())
}

/// The layout of the program in `image`, read from the first page of the
/// file (the page is on this call's stack alone, not the caller's).
fn program_layout(image: &Handle<Channel>, size: u64) -> Result<elf::Layout, u32> {
    let mut head = [0; PAGE as usize];
    let read = read_at(image, 0, &mut head[..size.min(PAGE) as usize])?;
    elf::layout(&head[..read], size, PROGRAM_ROOM.clone()).map_err(|_| pl::NOT_EXEC)
}

/// The layout of libc.so in `session`, as `program_layout`.
fn library_layout(session: &Handle<Channel>, size: u64) -> Result<elf::Library, u32> {
    let mut head = [0; PAGE as usize];
    let read = read_at(session, 0, &mut head[..size.min(PAGE) as usize])?;
    elf::library(&head[..read], size, pl::LIBRARY_ROOM.clone()).map_err(|_| pl::NOT_EXEC)
}

/// libc.so as `load` needs it: its image session, the metadata the table
/// of images names its objects by, and its layout.
struct Library {
    session: Handle<Channel>,
    info: proto_fs::NodeInfo,
    layout: elf::Library,
}

/// OpenExec of libc.so with the caller's identity (the right to execute it
/// is the caller's), and its layout. A refusal to open that is EACCES stays
/// so, any other is NOT_EXEC; a file with a set-ID bit is NOT_EXEC, because
/// the open would have vouched for a set-ID image (spec 2, 3.12.4).
fn open_library(own: &Own) -> Result<Library, u32> {
    let session = open(own, pl::LIBRARY_PATH).map_err(|code| match code {
        pl::ACCESS => pl::ACCESS,
        _ => pl::NOT_EXEC,
    })?;
    let info = file_info(own, &session)?;
    if info.permissions & 0o6000 != 0 {
        return Err(pl::NOT_EXEC);
    }
    let layout = library_layout(&session, info.size)?;
    // libc.so has thread-locals of its own, and its C library's start reads
    // the address of its template.
    if layout.tls.is_none() {
        return Err(pl::NOT_EXEC);
    }
    Ok(Library {
        session,
        info,
        layout,
    })
}

/// The memory of this process for `dynlink`: the loader runs in the process
/// it loads, so an address of a mapped segment is a pointer. `dynlink`
/// reads and writes only inside the segments of the two modules (each
/// access is checked against them), and `load` mapped every page of them.
struct Space;

impl dynlink::Memory for Space {
    fn read(&self, address: u64, out: &mut [u8]) -> Result<(), dynlink::Fault> {
        // SAFETY: see Space: the range is inside a mapped segment.
        unsafe {
            core::ptr::copy_nonoverlapping(address as *const u8, out.as_mut_ptr(), out.len())
        };
        Ok(())
    }

    fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), dynlink::Fault> {
        // SAFETY: see Space: the range is inside a mapped segment of
        // read-write data, which is the process's own.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len()) };
        Ok(())
    }
}

/// The largest `PT_DYNAMIC` the loader reads: 64 entries (libc.so and a
/// program of the toolchain have about 30), on a stack of five pages.
const DYNAMIC_MAX: usize = 1024;

/// The module of a file mapped by `load`: its segments, its `PT_DYNAMIC`
/// parsed and every table it names checked.
fn module(
    role: dynlink::Role,
    segments: &[Load; 3],
    dynamic: elf::Extent,
    tls: Option<elf::Tls>,
) -> Result<dynlink::Module, u32> {
    let mut parts = [dynlink::Segment {
        vaddr: 0,
        memsz: 0,
        access: dynlink::Access::Read,
    }; 3];
    for part in Part::ALL {
        let load = &segments[part as usize];
        parts[part as usize] = dynlink::Segment {
            vaddr: load.vaddr,
            memsz: load.mem_size,
            access: match part {
                Part::Code => dynlink::Access::ReadExec,
                Part::Rodata => dynlink::Access::Read,
                Part::Data => dynlink::Access::ReadWrite,
            },
        };
    }
    let size = usize::try_from(dynamic.size).map_err(|_| pl::NOT_EXEC)?;
    if size == 0 || size > DYNAMIC_MAX {
        return Err(pl::NOT_EXEC);
    }
    let mut bytes = [0; DYNAMIC_MAX];
    let bytes = &mut bytes[..size];
    // The layout put `PT_DYNAMIC` inside the file bytes of the data segment.
    dynlink::Memory::read(&Space, dynamic.vaddr, bytes).map_err(|_| pl::NOT_EXEC)?;
    let parsed = dynlink::parse(role, &parts, 0, bytes, &Space).map_err(|_| pl::NOT_EXEC)?;
    Ok(dynlink::Module {
        segments: parts,
        bias: 0,
        tls: tls.map(|t| dynlink::TlsBlock {
            size: t.mem_size,
            align: t.align,
        }),
        dynamic: parsed,
    })
}

/// The relocations of libc.so and of the program, in that order, in the
/// memory `load` mapped: the program is ready to jump to when this is Ok.
fn link(layout: &elf::Layout, library: Library) -> Result<Dynamic, u32> {
    let tls = library.layout.tls.ok_or(pl::NOT_EXEC)?;
    let lib = module(
        dynlink::Role::Library,
        &library.layout.segments,
        library.layout.dynamic,
        Some(tls),
    )?;
    let program = module(
        dynlink::Role::Program,
        &layout.segments,
        layout.dynamic,
        layout.tls,
    )?;
    // An older libc.so would start a program that has thread-locals of its
    // own with wrong initial values.
    if layout.tls.is_some()
        && dynlink::lookup(&lib, &Space, dynlink::STATIC_TLS_MARK)
            .map_err(|_| pl::NOT_EXEC)?
            .is_none()
    {
        return Err(pl::NO_STATIC_TLS);
    }
    let counts = dynlink::relocate(&lib, &program, &mut Space).map_err(|_| pl::NOT_EXEC)?;
    // The records applied: libc.so's, the program's and the names searched.
    steps::note(
        kind::LINK,
        u64::from(counts.library.total() + counts.program.total()) << 16
            | u64::from(counts.lookups),
    );
    Ok(Dynamic {
        library: library.session,
        phdr: layout.phdr,
        phnum: u64::from(layout.phnum),
        tls_header: library.layout.tls_header,
    })
}

/// OpenExec of `path`: the image session, or the code of the refusal.
fn open(own: &Own, path: &[u8]) -> Result<Handle<Channel>, u32> {
    let files = core::mem::ManuallyDrop::new(rt::fs::Files::from_sessions(
        Handle::from_raw(own.files.raw()),
        None,
    ));
    files.open_exec(path, &own.identity).map_err(exec_status)
}

fn exec_status(s: Status) -> u32 {
    match s {
        Status::Unknown(proto_fs::NO_ENTRY) => pl::NO_ENTRY,
        // A link onto /data: a program is never run from the volume.
        Status::Unknown(proto_fs::ACCESS_DENIED | proto_fs::REDIRECT) => pl::ACCESS,
        Status::Unknown(proto_fs::NOT_DIRECTORY) => pl::NOT_DIRECTORY,
        Status::Unknown(proto_fs::PERMISSION) => pl::PERMISSION,
        Status::Unknown(proto_fs::NAME_TOO_LONG) => pl::NAME_TOO_LONG,
        other => bind_status(other),
    }
}

/// A refusal of the binding of a session: the service has no place for it, or the start fails.
fn bind_status(s: Status) -> u32 {
    match s {
        Status::Unknown(proto_fs::TOO_MANY_OPEN_FILES) => pl::AGAIN,
        _ => pl::IO,
    }
}

/// The metadata of the file of the image session: its size, and with the
/// device, inode and times the identity the table of images names its
/// objects by.
fn file_info(_own: &Own, image: &Handle<Channel>) -> Result<proto_fs::NodeInfo, u32> {
    let mut w = Writer::new();
    proto_fs::Method::InfoFd
        .header()
        .write(&mut w)
        .and_then(|()| w.u32(0))
        .map_err(|_| pl::IO)?;
    #[cfg(feature = "image-info-probe")]
    let before = sys::process_handles(&_own.process)
        .map_err(|_| pl::IO)?
        .live;
    let reply = rt::fs::Files::send_on(image, w.as_bytes()).map_err(|_| pl::IO)?;
    let mut buffer = [0; MESSAGE_MAX];
    let handles = reply.handles.len();
    #[cfg(feature = "image-info-probe")]
    let received = sys::process_handles(&_own.process)
        .map_err(|_| pl::IO)?
        .live;
    #[cfg(feature = "image-info-probe")]
    let valid_caps = handles == 0
        || (handles == 1
            && reply.handles.info(0)
                == Some((abi::ObjectKind::Memory, Rights::MAP_READ | Rights::TRANSFER)));
    let info = loader_image::image_reply_info(reply.bytes(&mut buffer), handles);
    drop(reply);
    #[cfg(feature = "image-info-probe")]
    {
        let after = sys::process_handles(&_own.process)
            .map_err(|_| pl::IO)?
            .live;
        if before > u16::MAX as u64
            || received > u16::MAX as u64
            || after > u16::MAX as u64
            || handles > 0x7f
        {
            return Err(pl::IO);
        }
        let balanced = before == after && received == before + handles as u64;
        let flags = 0x80
            | u64::from(info.is_err())
            | (u64::from(valid_caps) << 1)
            | (u64::from(balanced) << 2);
        let bits =
            flags | (before << 8) | (received << 24) | (after << 40) | ((handles as u64) << 56);
        let observer = _own.observer.take().ok_or(pl::IO)?;
        let result = sys::notify(&observer, bits);
        _own.observer.set(Some(observer));
        result.map_err(|_| pl::IO)?;
        if !balanced || !valid_caps {
            return Err(pl::IO);
        }
    }
    info.map_err(|_| pl::IO)
}

/// ReadAt of the image session into `out` from `offset`, as many requests
/// as it takes; the count read, short at the end of the file.
fn read_at(image: &Handle<Channel>, offset: u64, out: &mut [u8]) -> Result<usize, u32> {
    let mut done = 0;
    let mut buffer = [0; MESSAGE_MAX];
    while done < out.len() {
        let count = (out.len() - done).min(proto_fs::MAX_READ);
        let mut w = Writer::new();
        proto_fs::Method::ReadAt
            .header()
            .write(&mut w)
            .and_then(|()| w.u32(0))
            .and_then(|()| w.u64(offset + done as u64))
            .and_then(|()| w.u32(count as u32))
            .map_err(|_| pl::IO)?;
        let reply = rt::fs::Files::send_on(image, w.as_bytes()).map_err(|_| pl::IO)?;
        let mut r = Reader::new(reply.bytes(&mut buffer));
        if r.u32() != Ok(0) {
            return Err(pl::IO);
        }
        let n = r.u32().map_err(|_| pl::IO)? as usize;
        let bytes = r.bytes(n).map_err(|_| pl::IO)?;
        if n == 0 || n > count {
            break;
        }
        out[done..done + n].copy_from_slice(bytes);
        done += n;
    }
    Ok(done)
}

/// The access a part is mapped with: code RX, read-only data R, data RW.
const fn access(part: Part) -> Access {
    match part {
        Part::Code => Access::ReadExec,
        Part::Rodata => Access::Read,
        Part::Data => Access::ReadWrite,
    }
}

/// A segment of the program: an object of its pages, mapped at its address
/// with its access, whose narrowed handle goes into `maps`. A segment with
/// a `key` (code, read-only data) comes from the table of images when
/// another process has made it, and otherwise is made and handed to the
/// table; one with none, or when the table has no place, is a new object
/// that the new process pays for, filled by the file service READ_INTO_MAX
/// bytes a request (READ_INTO).
fn segment(
    own: &Own,
    image: &Handle<Channel>,
    info: &proto_fs::NodeInfo,
    load: &Load,
    part: Part,
    maps: &mut Maps,
    key: Option<(&proto_process::ImageKey, &[u8])>,
) -> Result<(), u32> {
    let pages = load.pages();
    let len = pages.end - pages.start;
    let Some((key, origin)) = key else {
        return build(own, image, load, part, maps);
    };
    match image_get(key, origin)? {
        Table::Found(count, memory) => {
            if u64::from(count) * PAGE != len {
                return Err(pl::IO);
            }
            loader::map_narrowed(
                &own.process,
                &memory,
                0,
                len,
                pages.start as usize,
                access(part),
            )
            .map_err(code)?;
            keep_region(maps, &memory, pages.start, len, access(part), false)?;
            if let Some(kept) = maps.iter_mut().flatten().last() {
                kept.joined = true;
            }
            Ok(())
        }
        Table::Reserved => {
            // The object goes to the table under the key read before the
            // file was copied: a file changed meanwhile has another key and
            // its mixed object stays out.
            if let Err(e) =
                build(own, image, load, part, maps).and_then(|()| unchanged(own, image, info))
            {
                let _ = image_request(proto_process::IMAGE_DETACH, key, 0, &[], None);
                return Err(e);
            }
            // The creator's handle with the right to write is closed; the
            // table gets a copy of the narrowed one, which has none.
            let handed = maps.iter().flatten().last().and_then(|kept| {
                let mut rights = Rights::MAP_READ | Rights::DUPLICATE | Rights::TRANSFER;
                if key.part == proto_process::IMAGE_CODE {
                    rights = rights | Rights::MAP_EXEC;
                }
                sys::handle_duplicate(&kept.handle, rights).ok()
            });
            let put = handed.map(|copy| {
                image_request(
                    proto_process::IMAGE_PUT,
                    key,
                    (len / PAGE) as u32,
                    &[],
                    Some(copy),
                )
            });
            if !matches!(put, Some(Ok(_))) {
                let _ = image_request(proto_process::IMAGE_DETACH, key, 0, &[], None);
            }
            Ok(())
        }
        Table::Full => build(own, image, load, part, maps),
    }
}

/// The file of the image session still has the identity `info` shows (the
/// key of the table of images): the service gives a node a later change time
/// at every change, so a file written since is another file. NOT_EXEC when it
/// is.
fn unchanged(own: &Own, image: &Handle<Channel>, info: &proto_fs::NodeInfo) -> Result<(), u32> {
    let now = file_info(own, image)?;
    let same = |part| image_key(&now, part) == image_key(info, part);
    if same(proto_process::IMAGE_CODE) && same(proto_process::IMAGE_RODATA) {
        Ok(())
    } else {
        Err(pl::NOT_EXEC)
    }
}

/// A new object for the segment, filled from the file and mapped.
fn build(
    own: &Own,
    image: &Handle<Channel>,
    load: &Load,
    part: Part,
    maps: &mut Maps,
) -> Result<(), u32> {
    let pages = load.pages();
    let len = pages.end - pages.start;
    let m = sys::mem_create(len).map_err(code)?;
    let mut at = 0;
    while at < load.file_size {
        let piece = (load.file_size - at).min(proto_fs::READ_INTO_MAX as u64);
        if read_into(image, &m, load.offset + at, piece, at)? != piece {
            return Err(pl::NOT_EXEC);
        }
        at += piece;
    }
    loader::map_narrowed(&own.process, &m, 0, len, pages.start as usize, access(part))
        .map_err(code)?;
    keep_region(maps, &m, pages.start, len, access(part), false)
}

/// What the table of images answers a Get.
enum Table {
    Found(u32, Handle<Memory>),
    Reserved,
    Full,
}

/// The key of a part of the file `info` shows.
fn image_key(info: &proto_fs::NodeInfo, part: u32) -> proto_process::ImageKey {
    proto_process::ImageKey {
        part,
        device: info.device,
        inode: info.inode,
        size: info.size,
        modify: (info.modify_time.seconds, info.modify_time.nanos),
        change: (info.change_time.seconds, info.change_time.nanos),
    }
}

/// A request of the table of images through the session with the service:
/// the answer's kind and pages, and the object a Get found.
fn image_request(
    operation: u32,
    key: &proto_process::ImageKey,
    pages: u32,
    path: &[u8],
    object: Option<Handle<Memory>>,
) -> Result<(u32, u32, Option<Handle<Memory>>), u32> {
    let session = core::mem::ManuallyDrop::new(Handle::<Channel>::from_raw(START_CHANNEL));
    let mut w = Writer::new();
    proto_process::Method::Image
        .header()
        .write(&mut w)
        .and_then(|()| w.u32(operation))
        .and_then(|()| key.write(&mut w))
        .and_then(|()| w.u32(pages))
        .and_then(|()| w.u32(path.len() as u32))
        .and_then(|()| w.bytes(path))
        .map_err(|_| pl::IO)?;
    let mut reply = match object {
        Some(object) => sys::send_handles(&session, w.as_bytes(), [object.erase()])
            .map_err(|refused| code(refused.error))?,
        None => sys::send(&session, w.as_bytes()).map_err(code)?,
    };
    let mut buffer = [0; MESSAGE_MAX];
    let mut r = Reader::new(reply.bytes(&mut buffer));
    if r.u32() != Ok(0) {
        return Err(pl::IO);
    }
    if operation != proto_process::IMAGE_GET {
        return Ok((0, 0, None));
    }
    let (kind, pages) = (r.u32().map_err(|_| pl::IO)?, r.u32().map_err(|_| pl::IO)?);
    Ok((kind, pages, reply.handles.take(0).ok()))
}

/// Get of the table of images. An answer the loader does not know makes an
/// object of its own, as a table with no place does.
fn image_get(key: &proto_process::ImageKey, origin: &[u8]) -> Result<Table, u32> {
    Ok(
        match image_request(proto_process::IMAGE_GET, key, 0, origin, None)? {
            (proto_process::IMAGE_FOUND, pages, Some(memory)) => Table::Found(pages, memory),
            (proto_process::IMAGE_RESERVED, _, None) => Table::Reserved,
            _ => Table::Full,
        },
    )
}

/// The pages of the code and the read-only data in `maps` that this
/// process pays for: what a child of fork shares and does not pay for.
fn image_pages(maps: &Maps) -> u32 {
    maps.iter()
        .flatten()
        .filter(|kept| kept.access != Access::ReadWrite && !kept.joined)
        .map(|kept| kept.pages)
        .sum()
}

/// READ_INTO of the image session: `count` bytes of the file from
/// `offset` into `m` from `at`, a whole page, through a copy of `m` the
/// service maps for the copy; the count read.
fn read_into(
    image: &Handle<Channel>,
    m: &Handle<Memory>,
    offset: u64,
    count: u64,
    at: u64,
) -> Result<u64, u32> {
    let rights = Rights::MAP_READ | Rights::MAP_WRITE | Rights::TRANSFER;
    let mut w = Writer::new();
    proto_fs::Method::ReadInto
        .header()
        .write(&mut w)
        .and_then(|()| w.u32(0))
        .and_then(|()| w.u64(offset))
        .and_then(|()| w.u32(count as u32))
        .and_then(|()| w.u64(at))
        .map_err(|_| pl::IO)?;
    loop {
        let copy = sys::handle_duplicate(m, rights).map_err(code)?;
        let reply = sys::send_handles(image, w.as_bytes(), [copy.erase()])
            .map_err(|refused| code(refused.error))?;
        if !reply.handles.is_empty() {
            return Err(pl::IO);
        }
        let status = reply.words[0] as u32;
        if reply.len == 8 && reply.words[0] >> 32 == 0 && status == proto_fs::AUTHENTICATING {
            rt::fs::Files::finish_on(image).map_err(|_| pl::IO)?;
            continue;
        }
        if reply.len != 8 || status != 0 {
            return Err(pl::IO);
        }
        let n = reply.words[0] >> 32;
        return if n <= count { Ok(n) } else { Err(pl::IO) };
    }
}

/// What Take brought: the credentials and the program's sessions.
struct Taken {
    credentials: proto_process::Credentials,
    posix: Handle<Channel>,
    identity: Handle<Channel>,
    console: Option<Handle<Resource>>,
    /// The soft RLIMIT_CORE of the record is above 0.
    cores: bool,
}

/// Take, once the record is ready.
fn take(session: &Handle<Channel>) -> Result<Taken, Error> {
    let request = proto_process::Method::Take.header().bytes();
    let mut reply = sys::send(session, &request)?;
    let mut buffer = [0; MESSAGE_MAX];
    let mut r = Reader::new(reply.bytes(&mut buffer));
    if r.u32() != Ok(0) {
        return Err(Error::BadState);
    }
    let mut words = [0; 6];
    for w in &mut words {
        *w = r.u32().map_err(|_| Error::BadState)?;
    }
    let cores = r.u32().map_err(|_| Error::BadState)? != 0;
    Ok(Taken {
        cores,
        credentials: proto_process::Credentials::from_words(words),
        posix: reply.handles.take(0)?,
        identity: reply.handles.take(1)?,
        console: reply.handles.take(2).ok(),
    })
}

/// The value of `h` for the program: it stays open.
fn keep<K>(h: Handle<K>) -> u64 {
    h.into_raw().0
}

/// The 16 bytes of AT_RANDOM: the first of one SEED of `entropy`, sent with
/// NONBLOCK, so that a service that is not seeded yet (no source, or the
/// device's first bytes still to come) neither holds the start nor gives
/// weak bytes: the program then has no AT_RANDOM, and its C library takes
/// what it needs from getrandom, which waits. The other 16 bytes of the
/// key and every copy of them are erased here. None for any refusal.
fn at_random(entropy: &Handle<Channel>) -> Option<[u8; 16]> {
    let mut request = Writer::new();
    proto_entropy::Seed {
        flags: proto_entropy::NONBLOCK,
    }
    .write(&mut request)
    .ok()?;
    let mut reply = sys::send(entropy, request.as_bytes()).ok()?;
    // The key comes in the registers of the reply (40 bytes), so no buffer of
    // the message is read; the copies in the stack and in the reply go.
    let mut bytes = abi::inline_bytes(&reply.words);
    let mut random = None;
    if reply.len <= abi::INLINE_MAX
        && let Ok(long::Reply::Ready(key)) = long::Reply::read(&bytes[..reply.len])
        && key.len() == proto_entropy::SEED_LEN
    {
        let mut first = [0; 16];
        #[cfg(not(feature = "break-at-random"))]
        first.copy_from_slice(&key[..16]);
        random = Some(first);
    }
    posix_random::erase(&mut bytes);
    reply.words = [0; 8];
    core::hint::black_box(&reply.words);
    random
}

/// The end: the start area, then every handle of the loader's own closes
/// (C, the session with the service, the session of the loaders, its
/// identity, the image session), and the jump.
fn finish(
    session: Handle<Channel>,
    start: Handle<Channel>,
    own: Own,
    loaded: Loaded,
    taken: Taken,
) -> u64 {
    let Loaded {
        block_len,
        entry,
        image,
        mut maps,
        dynamic,
        mut given,
        file,
        roots,
    } = loaded;
    let Ok(block) = Block::read(staged(block_len)) else {
        return GAVE_UP;
    };
    let c = taken.credentials;
    // A set-ID program starts in the secure mode (AT_SECURE).
    let secure = c.uid != c.euid || c.gid != c.egid;
    // A set-ID program takes its Pipes, Net, Entropy, Data and Packages sessions from their
    // services alone: a forged one is replaced, and a start a service cannot
    // verify is refused. Any other program keeps what its parent gave.
    if secure {
        for (root, &(slot, _)) in roots.iter().zip(&VERIFIED) {
            if slot == Slot::Layer && cfg!(feature = "break-layer-unverified") {
                continue;
            }
            if let Some(offered) = given[slot as usize].take() {
                // The package session is optional (posix-crt takes none): with no root (the
                // service is not up yet, or its registration failed) and for any error of the
                // verification (the service's table is full, the root is dead) the slot stays
                // empty and the program runs with no package session, where a refusal would stop
                // every set-ID program of the image.
                if slot == Slot::Packages {
                    given[slot as usize] = root
                        .as_ref()
                        .and_then(|root| verify_slot(slot, Some(root), offered).ok());
                    continue;
                }
                if slot == Slot::Data {
                    match verify_data(root.as_ref(), offered) {
                        Ok(session) => given[slot as usize] = session,
                        Err(_) => return GAVE_UP,
                    }
                    continue;
                }
                if slot == Slot::Layer {
                    match verify_layer(root.as_ref(), offered) {
                        Ok(session) => given[slot as usize] = session,
                        Err(_) => return GAVE_UP,
                    }
                    continue;
                }
                match verify_slot(slot, root.as_ref(), offered) {
                    Ok(session) => given[slot as usize] = Some(session),
                    Err(_) => return GAVE_UP,
                }
            }
        }
    }
    // AT_RANDOM: 16 bytes of one SEED of the program's Entropy session, the
    // service's own for a set-ID program (verified above).
    let random = given[Slot::Entropy as usize].as_ref().and_then(at_random);
    let flags = if secure { pl::SECURE } else { 0 }
        | if dynamic.is_some() { pl::DYNAMIC } else { 0 }
        | if file.readable_by(&c) {
            0
        } else {
            pl::UNREADABLE
        }
        | if taken.cores { pl::CORE_DUMPS } else { 0 };
    let process = own.process.raw().0;
    let mut handles = [0; SLOTS];
    handles[Slot::Process as usize] = keep(own.process);
    handles[Slot::Thread as usize] = keep(own.thread);
    handles[Slot::Posix as usize] = keep(taken.posix);
    handles[Slot::PosixId as usize] = keep(taken.identity);
    handles[Slot::Console as usize] = taken.console.map_or(0, keep);
    for slot in Slot::GIVEN {
        handles[slot as usize] = given[slot as usize].take().map_or(0, keep);
    }
    let mut entries = [MapEntry {
        address: 0,
        pages: 0,
        access: Access::Read,
        handle: 0,
        lazy: false,
    }; MAP_ENTRIES];
    let mut count = 0;
    for kept in maps.iter_mut().filter_map(Option::take) {
        entries[count] = MapEntry {
            address: kept.address,
            pages: kept.pages,
            access: kept.access,
            handle: keep(kept.handle),
            lazy: kept.lazy,
        };
        count += 1;
    }
    let len = pl::area_len(&block);
    // SAFETY: the start area lies at START_AREA, mapped read and write for
    // `len` bytes and more (`load`), and only the loader writes it now.
    let area = unsafe { core::slice::from_raw_parts_mut(START_AREA as *mut u8, len) };
    if pl::write_area(area, START_AREA, &block, flags, handles, &entries[..count]).is_err() {
        return GAVE_UP;
    }
    if let Some(mut bytes) = random {
        let set = pl::set_random(area, &bytes);
        posix_random::erase(&mut bytes);
        if !set {
            return GAVE_UP;
        }
    }
    let library = match dynamic {
        None => None,
        Some(d) => {
            // The vector the start of libc.so reads (spec 2, 3.12.3): the
            // pairs lie at Start.auxv, after the strings of the stack.
            let Some(at) = pl::Start::read(area)
                .and_then(|start| usize::try_from(start.auxv.checked_sub(START_AREA)?).ok())
            else {
                return GAVE_UP;
            };
            let pairs = pl::dynamic_auxv(
                d.phdr,
                PHDR_SIZE,
                d.phnum,
                secure,
                d.tls_header,
                random.is_some(),
            );
            let Some(room) = area.get_mut(at..at + 16 * pairs.len()) else {
                return GAVE_UP;
            };
            for (slot, (key, value)) in room.as_chunks_mut::<16>().0.iter_mut().zip(pairs) {
                slot[..8].copy_from_slice(&key.to_le_bytes());
                slot[8..].copy_from_slice(&value.to_le_bytes());
            }
            Some(d.library)
        }
    };
    #[cfg(feature = "stack-depth")]
    report_stack_depth(own.data.0, own.data.1, handles[Slot::Console as usize]);
    #[cfg(feature = "steps")]
    if flags & pl::DYNAMIC != 0 && handles[Slot::Console as usize] != 0 {
        steps::report_dynamic(handles[Slot::Console as usize]);
    }
    let staging = (block_len as u64).next_multiple_of(PAGE);
    drop((
        image,
        library,
        own.files,
        own.clock,
        own.identity,
        start,
        session,
        roots,
    ));
    // SAFETY: the copy of the block is read no more.
    let _ = unsafe {
        sys::mem_unmap(
            &Handle::<Process>::borrowed(abi::Handle(process)),
            STAGING as usize,
            staging,
        )
    };
    let (data, data_len) = own.data;
    // SAFETY: the loader's last step: its data and stack go, and the jump
    // runs on registers alone.
    unsafe { leap(process, data, data_len, entry, INIT_STACK_TOP, START_AREA) }
}

/// The end of a copy: the child's handles (its process, its thread, its
/// sessions with the services from Take, those Handles gave) and its map
/// go into the transfer at Fork's address, every handle of the loader's
/// own closes, and the jump to Fork's `pc` on its `sp` with x0 = 0, where
/// the layer's point of return takes the parent's registers back.
fn finish_fork(
    session: Handle<Channel>,
    start: Handle<Channel>,
    own: Own,
    copied: Copied,
    taken: Taken,
) -> u64 {
    let Copied {
        fork,
        scratch,
        mut given,
    } = copied;
    let process = own.process.raw().0;
    let mut handles = [0; SLOTS];
    handles[Slot::Process as usize] = keep(own.process);
    handles[Slot::Thread as usize] = keep(own.thread);
    handles[Slot::Posix as usize] = keep(taken.posix);
    handles[Slot::PosixId as usize] = keep(taken.identity);
    handles[Slot::Console as usize] = taken.console.map_or(0, keep);
    for slot in Slot::GIVEN {
        handles[slot as usize] = given[slot as usize].take().map_or(0, keep);
    }
    // SAFETY: `check_fork` put the transfer whole in a writable region,
    // which `copy` mapped read and write at the parent's address; the
    // child's thread does not run yet.
    let out = unsafe { core::slice::from_raw_parts_mut(fork.transfer as *mut u8, TRANSFER_SIZE) };
    if pl::write_transfer(out, handles, scratch.map()).is_err() {
        return GAVE_UP;
    }
    #[cfg(feature = "stack-depth")]
    report_stack_depth(own.data.0, own.data.1, handles[Slot::Console as usize]);
    drop((own.files, own.clock, own.identity, start, session));
    // SAFETY: the scratch is read no more.
    let _ = unsafe {
        sys::mem_unmap(
            &Handle::<Process>::borrowed(abi::Handle(process)),
            STAGING as usize,
            SCRATCH_LEN,
        )
    };
    let (data, data_len) = own.data;
    // SAFETY: the loader's last step, as for a program from a file.
    unsafe { leap(process, data, data_len, fork.pc, fork.sp, 0) }
}

/// Unmaps the loader's data and stack (`mem_unmap` of `len` bytes at
/// `base` of `process`), sets the program's stack pointer `sp` and jumps
/// to `entry` with `arg` in x0, all on registers.
///
/// # Safety
/// The stack the caller runs on lies in the range that goes; nothing
/// after the call uses it.
#[unsafe(naked)]
unsafe extern "C" fn leap(process: u64, base: u64, len: u64, entry: u64, sp: u64, arg: u64) -> ! {
    core::arch::naked_asm!(
        "mov x19, x3",
        "mov x20, x4",
        "mov x21, x5",
        "svc #{unmap}",
        "mov sp, x20",
        "mov x0, x21",
        "mov x29, xzr",
        "mov x30, xzr",
        "br x19",
        unmap = const abi::Call::MemUnmap.number(),
    )
}
