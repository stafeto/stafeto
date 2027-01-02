// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The start of a C program on relibc. A program init starts takes its
//! arguments, a bounded NUL-separated list, from its start data; one its
//! loader started (posix_spawn from a file, spec 2, 3.2; 5c) finds them
//! with its environment and its sessions in the start area the loader
//! wrote (proto_loader::Start), x0 naming it. The start goes in
//! two steps (spec 2, 3.5): the process's (`posix_init_process`:
//! registration, clocks, files, heap, the clock's page), which leaves the
//! thread alone, then relibc's: `crt_main` hands the thread to
//! `relibc_start_v1` with a Linux initial stack and `TPIDR_EL0` at 0;
//! relibc builds the TCB and its platform attaches the thread to the layer
//! (posix-platform `stafeto_init`).
//!
//! With the feature `shared` the crate is part of libc.so, the C library
//! that dynamically linked programs share (spec 2, 3.12.3). The program's
//! `crt1.o` calls `stafeto_start(area, main)`; the loader wrote the start
//! area and the auxiliary vector, and the library names no symbol of the
//! program.

#![no_std]

use core::ffi::{c_char, c_int};
use core::mem::ManuallyDrop;
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};
use posix_fs::StartupFiles;
use rt::handle::{Budget, Channel, Handle, Process, Resource, Thread};

// The C functions of the screen and the keys, which libc.so exports.
#[cfg(feature = "shared")]
mod display_c;
mod fast_c;
// The C functions of the pins of the header (`<stafeto/gpio.h>`), which libc.so exports.
mod gpio_c;
// The C functions of the windows of the composition service, for a statically
// linked program (`<stafeto/window.h>`); libc.so leaves them out.
#[cfg(feature = "window")]
mod window_c;
// The C functions of OpenWF Display (`<WF/wfd.h>`), for a statically linked
// program; libc.so leaves them out.
#[cfg(feature = "wfd")]
mod wfd_c;
// The C functions of OpenWF Composition (`<WF/wfc.h>`), for a statically linked
// program; libc.so leaves them out.
#[cfg(feature = "wfc")]
mod wfc_c;

// relibc's platform calls the layer through posix-platform's functions.
extern crate posix_platform;

type Main = unsafe extern "C" fn(isize, *mut *mut c_char, *mut *mut c_char) -> c_int;

#[cfg(not(feature = "shared"))]
unsafe extern "C" {
    fn main(argc: isize, argv: *mut *mut c_char, envp: *mut *mut c_char) -> c_int;
}

/// The program's `main`, which `stafeto_start` was given (the library
/// itself refers to no `main`).
#[cfg(feature = "shared")]
static PROGRAM_MAIN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

unsafe extern "C" {
    fn relibc_start_v1(stack: *const usize, main: Main) -> !;
    /// The offset of the entry record in the thread's message buffer and
    /// the offsets of its words `outer`, `owed` and `thread`, as relibc's
    /// long jump has them.
    fn relibc_stafeto_entries_layout_v2(out: *mut usize);
    fn relibc_stafeto_entries_layout_v3(out: *mut usize);
    /// The process's umask (posix-platform).
    fn stafeto_umask(mask: u32) -> u32;
    /// The ELF header, which lld maps with the read-only data.
    #[cfg(not(feature = "shared"))]
    static __ehdr_start: [u8; 64];
}

#[cfg(feature = "shared")]
unsafe extern "C" {
    /// The entry of `rt`: it clears the frame and link registers and goes
    /// to `start` (the clock's scale, `__rt_main`, the end of the process),
    /// x0 passing on.
    fn _start(area: u64) -> !;
}

/// The entry of a dynamically linked program: `crt1.o` calls it with the
/// start area in `area` and the program's `main`. It goes the way `_start`
/// of `rt` goes.
///
/// # Safety
/// Called once, as the first code of the process's first thread, with x0
/// of the start (`proto_loader::START_AREA`) and the program's `main`.
#[cfg(feature = "shared")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_start(area: u64, main: Main) -> ! {
    PROGRAM_MAIN.store(main as usize, Ordering::Release);
    // SAFETY: the caller's promise; `_start` does not return.
    unsafe { _start(area) }
}

/// Linux auxiliary vector keys relibc's start reads.
#[cfg(not(feature = "shared"))]
mod auxv {
    pub const AT_NULL: usize = 0;
    pub const AT_PHDR: usize = 3;
    pub const AT_PHENT: usize = 4;
    pub const AT_PHNUM: usize = 5;
    pub const AT_PAGESZ: usize = 6;
    pub const AT_SECURE: usize = 23;
    pub const AT_RANDOM: usize = 25;
}

/// The auxiliary vector into `out`, pairs of words: the program headers
/// (relibc builds the static TLS from `PT_TLS`), the page size and, for
/// a set-ID program, AT_SECURE, and, with `random`, AT_RANDOM (the address
/// of the 16 bytes in the start area, `proto_loader::RANDOM_AT`); then
/// AT_NULL. Seven pairs, eight with `random`.
#[cfg(not(feature = "shared"))]
fn auxiliary(out: &mut [usize], secure: bool, random: bool) {
    use auxv::*;
    let header = ptr::addr_of!(__ehdr_start).cast::<u8>();
    // SAFETY: the ELF header is 64 readable bytes.
    let (phoff, phent, phnum) = unsafe {
        (
            ptr::read_unaligned(header.add(32).cast::<u64>()) as usize,
            usize::from(ptr::read_unaligned(header.add(54).cast::<u16>())),
            usize::from(ptr::read_unaligned(header.add(56).cast::<u16>())),
        )
    };
    let pairs = [
        (AT_PHDR, header as usize + phoff),
        (AT_PHENT, phent),
        (AT_PHNUM, phnum),
        (AT_PAGESZ, 4096),
        (AT_SECURE, usize::from(secure)),
        (
            proto_loader::auxv::AT_MINSIGSTKSZ as usize,
            proto_loader::auxv::SIGNAL_STACK_BYTES as usize,
        ),
        if random {
            (AT_RANDOM, proto_loader::RANDOM_AT as usize)
        } else {
            (AT_NULL, 0)
        },
        (AT_NULL, 0),
    ];
    for (index, (key, value)) in pairs.into_iter().enumerate() {
        out[2 * index] = key;
        out[2 * index + 1] = value;
    }
}

/// Hands the main thread to relibc's start with the initial stack of a
/// Linux process: argc, the `count` arguments, NULL, an empty environment
/// (until 5c), the auxiliary vector with the program headers (relibc
/// builds the static TLS from `PT_TLS`) and the page size.
#[cfg(not(feature = "shared"))]
fn start_relibc(arguments: &[*mut c_char]) -> ! {
    let mut stack = [0usize; 42];
    stack[0] = arguments.len();
    for (word, &argument) in stack[1..].iter_mut().zip(arguments) {
        *word = argument as usize;
    }
    // argv's NULL and the empty environment's NULL follow the arguments.
    let auxv = 1 + arguments.len() + 2;
    auxiliary(&mut stack[auxv..], false, false);
    // SAFETY: the stack follows the Linux start contract, and it lives on:
    // relibc's start does not return.
    unsafe { enter_relibc(stack.as_ptr(), main) }
}

/// relibc's start with the initial stack at `stack`.
///
/// # Safety
/// `stack` holds a Linux initial stack (argc, argv, NULL, envp, NULL, the
/// auxiliary vector) that lives for the program's life; `main` is the
/// program's.
unsafe fn enter_relibc(stack: *const usize, main: Main) -> ! {
    // relibc's long jump and rt's entry distributor share the entry record
    // of the thread; a relibc that places it elsewhere would leave a dead
    // resident call marked live, so the process ends before `main`.
    let mut layout = [0usize; 4];
    // SAFETY: relibc fills the four words.
    unsafe { relibc_stafeto_entries_layout_v2(layout.as_mut_ptr()) };
    if layout
        != [
            rt::abi::msgbuf::ENTRIES,
            rt::abi::msgbuf::ENTRIES + entries::ENTRY_OUTER,
            rt::abi::msgbuf::ENTRIES + entries::ENTRY_OWED,
            rt::abi::msgbuf::ENTRIES + entries::ENTRY_THREAD,
        ]
    {
        rt::println!("POSIX startup: relibc places the entry record elsewhere");
        rt::sys::process_exit(127);
    }
    let mut jump_layout = [0usize; 7];
    // SAFETY: the matching platform interface fills seven geometry words.
    unsafe { relibc_stafeto_entries_layout_v3(jump_layout.as_mut_ptr()) };
    if jump_layout
        != [
            layout[0],
            layout[1],
            layout[2],
            layout[3],
            rt::abi::Call::ThreadUpcallControl.number() as usize,
            rt::abi::UpcallControl::Defer.raw() as usize,
            rt::abi::UpcallControl::Resume.raw() as usize,
        ]
    {
        rt::println!("POSIX startup: relibc jump control differs");
        rt::sys::process_exit(127);
    }
    // relibc builds the TCB and the static TLS only when the register is
    // 0; the layer's start left no TCB there, and this says so.
    // SAFETY: no TCB of the layer is installed on this thread.
    unsafe { posix_thread::activate(ptr::null_mut()) };
    // SAFETY: the caller's promise; relibc's start does not return.
    unsafe { relibc_start_v1(stack, main) }
}

/// The first step of the start: the process's registration with the
/// process service (`session`), its clocks and files through `parent`,
/// its heap and its table of threads; no helper thread. The calling
/// thread's block is not touched.
///
/// # Safety
/// Runs once, on the main thread, before any other thread of the process;
/// `process` and `thread` are the program's own (rt::startup).
pub unsafe fn posix_init_process(
    session: Handle<Channel>,
    identity: Option<Handle<Channel>>,
    parent: &Handle<Channel>,
    process: Handle<Process>,
    thread: Handle<Thread>,
) -> Result<(), &'static str> {
    // SAFETY: startup runs once, before application threads and clock calls.
    unsafe { posix_abi::process::init(session) }.map_err(|_| "process registration failed")?;
    if let Some(identity) = identity {
        // SAFETY: startup owns process identity installation.
        unsafe { posix_abi::process::set_identity(identity) };
    }
    // SAFETY: as above.
    unsafe { posix_abi::clock::init(parent) }.map_err(|_| "clock connection failed")?;
    // The console's input through the terminal service when init's table
    // gives the program one (5f), through the console's driver otherwise.
    #[cfg(feature = "uart-input")]
    let files = match rt::service::connect(parent, "tty") {
        Ok(terminal) => StartupFiles::connect(parent, false).map(|mut fs| {
            fs.set_terminal(Some(terminal));
            fs
        }),
        Err(_) => StartupFiles::connect(parent, true),
    };
    #[cfg(not(feature = "uart-input"))]
    let files = StartupFiles::connect(parent, false);
    let files = files.map_err(|_| "file connection failed")?;
    // SAFETY: only startup owns file initialization.
    unsafe { posix_abi::shared::init(files, b"/", None, false, posix_abi::process::identity()) }
        .map_err(|_| "files failed")?;
    // The entropy service, when the record names it; none otherwise, and
    // getentropy gives ENOSYS. SAFETY: startup, on the only thread.
    unsafe {
        posix_abi::random::init(rt::service::connect(parent, "entropy").ok());
        // Init's channel stays open for the program's life: a session that
        // dies with the service's instance is replaced through it.
        posix_abi::random::keep_parent(parent.raw());
    };
    // The display service, when the record names it ("gpu"); none otherwise,
    // and the screen calls give ENODEV. SAFETY: as above.
    unsafe { posix_abi::display::init(rt::service::connect(parent, "gpu").ok()) };
    // The network service, when the record names it ("net"); none otherwise,
    // and AF_INET stays with the pipe service's loopback. SAFETY: as above.
    unsafe { posix_abi::net::init(rt::service::connect(parent, "net").ok()) };
    // The package service, when the record names it ("pkgd"); none otherwise,
    // and a package tool says so. SAFETY: as above.
    unsafe { posix_abi::packages::init(rt::service::connect(parent, "pkgd").ok()) };
    // SAFETY: startup is single-threaded and its layout reserves the heap ranges.
    unsafe { posix_abi::allocation::init(process) }.map_err(|_| "heap failed")?;
    // CLOCK_REALTIME without IPC; a clock service without its page leaves
    // the requests. SAFETY: startup, after the clock's connection; the
    // page's address is the layer's.
    let _ = unsafe { posix_abi::clock::attach_page(posix_abi::allocation::process()) };
    // SAFETY: startup owns initialization and the stack ranges are unused.
    unsafe { posix_abi::threads::init(thread) }.map_err(|_| "threads failed")?;
    Ok(())
}

/// Tells the dumper of core files (posix_abi::coredump) the program's name,
/// its ELF header, where the shared library lies (0 for a static program),
/// whether it may leave no core (set-ID, or a file its caller cannot read)
/// and the value of STAFETO_CORE, which the dumper keeps a copy of.
///
/// # Safety
/// `stack` is the initial stack: argc, argv, NULL, envp, NULL.
unsafe fn configure_core(stack: *const usize, image: usize, library: usize, refused: bool) {
    // SAFETY: the caller's promise.
    let count = unsafe { *stack };
    // SAFETY: as above: argv[0] is a NUL-terminated string.
    let name = if count == 0 {
        &[][..]
    } else {
        unsafe { core::ffi::CStr::from_ptr(*stack.add(1) as *const c_char) }.to_bytes()
    };
    let mut destination = None;
    // SAFETY: as above.
    let mut entry = unsafe { stack.add(count + 2) };
    // SAFETY: envp ends with NULL.
    while let word @ 1.. = unsafe { *entry } {
        // SAFETY: each word of envp is a NUL-terminated string.
        let text = unsafe { core::ffi::CStr::from_ptr(word as *const c_char) }.to_bytes();
        if let Some(value) = text.strip_prefix(b"STAFETO_CORE=") {
            destination = Some(value);
            break;
        }
        // SAFETY: the NULL has not been passed.
        entry = unsafe { entry.add(1) };
    }
    posix_abi::coredump::configure(name, image, library, refused, destination);
}

/// The start's parent channel, which stays open for the program's life
/// (crt_main does not return).
static PARENT: AtomicU64 = AtomicU64::new(0);
/// `ServiceArgs::instance` of a program init started; 0 for every other process.
static INSTANCE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The count of starts of the program's record before this one, for a program init started (0
/// for the first process of the record).
pub fn instance() -> u32 {
    INSTANCE.load(Ordering::Acquire)
}

/// The resource with KSTATS and the budget `serve` that init gave a program it started from the
/// boot image (the record's `trace` and its budget), 0 for none. `traced` takes them.
static TRACE: AtomicU64 = AtomicU64::new(0);
static SERVE: AtomicU64 = AtomicU64::new(0);
/// The channel `proto_init::relay::CHANNEL` of a program that init gave one (`traced` with the
/// end that sends, `cwrelay` with the end that receives), 0 for none.
static RELAY: AtomicU64 = AtomicU64::new(0);

/// The resource with KSTATS of the record's `trace` flag, once.
pub fn take_trace() -> Option<Handle<Resource>> {
    match TRACE.swap(0, Ordering::AcqRel) {
        0 => None,
        raw => Some(Handle::from_raw(rt::abi::Handle(raw))),
    }
}

/// The channel of the hand-off of span batches (`proto_init::relay`), once.
pub fn take_relay_channel() -> Option<Handle<Channel>> {
    match RELAY.swap(0, Ordering::AcqRel) {
        0 => None,
        raw => Some(Handle::from_raw(rt::abi::Handle(raw))),
    }
}

/// The budget named `serve` in the record, once.
pub fn take_serve_budget() -> Option<Handle<Budget>> {
    match SERVE.swap(0, Ordering::AcqRel) {
        0 => None,
        raw => Some(Handle::from_raw(rt::abi::Handle(raw))),
    }
}

/// The process's own handle, which the heap of the layer keeps for good; for
/// a program that makes a system call of its own on its process.
pub fn own_process() -> &'static Handle<Process> {
    posix_abi::allocation::process()
}

/// The start's parent channel, for a program that connects to services by
/// name beyond its files and clocks (the guest probes).
pub fn parent() -> ManuallyDrop<Handle<Channel>> {
    Handle::borrowed(rt::abi::Handle(PARENT.load(Ordering::Acquire)))
}

/// A forked child's start channel is its parent's value, which names
/// nothing of its own: it has none (posix_abi::fork::at_child).
fn forked() {
    PARENT.store(0, Ordering::Release);
}

/// The live handles of the process at the start of a program its loader
/// started, and the handles its start area names (its slots and the
/// objects of its memory map): the loader closed all that was its own when
/// the two agree (spec 2, 3.2, condition O6).
static START_HANDLES: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// The handles of the process at its start and those its start area
/// named, for the probes: zeros for a program init started.
///
/// # Safety
/// `out` is null or has room for two words.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_start_handles(out: *mut u64) {
    if out.is_null() {
        return;
    }
    for (i, value) in START_HANDLES.iter().enumerate() {
        // SAFETY: the caller gives room for two words.
        unsafe { out.add(i).write(value.load(Ordering::Relaxed)) };
    }
}

// The mark of the layered root in the word of `Names::File` is the loader protocol's.
const _: () = assert!(posix_fs::layer::MARK_WORD == proto_loader::FILE_LAYERED);

/// The numbers of the descriptors the start area names whose descriptions the layered root opened
/// (the mark in the word of `Names::File`), and how many.
fn layered_marks(area: &proto_loader::Start) -> ([u32; proto_loader::DESCRIPTORS], usize) {
    use proto_loader::{DESCRIPTOR, DESCRIPTORS, Descriptor, Names};
    let mut out = [0; DESCRIPTORS];
    let mut found = 0;
    let count = (area.descriptor_count as usize).min(DESCRIPTORS);
    // SAFETY: the loader wrote `count` descriptors at `descriptors` in the area, which stays
    // mapped.
    let bytes =
        unsafe { core::slice::from_raw_parts(area.descriptors as *const u8, count * DESCRIPTOR) };
    for d in bytes
        .as_chunks::<DESCRIPTOR>()
        .0
        .iter()
        .filter_map(|c| Descriptor::read(c))
    {
        if let Names::File(n) = d.names
            && posix_fs::layer::unmark_word(n).1
            && found < DESCRIPTORS
        {
            out[found] = d.fd;
            found += 1;
        }
    }
    (out, found)
}

/// The descriptors the start area names (proto_loader::Descriptor), as
/// the layer's files take them.
fn inherited(area: &proto_loader::Start) -> [posix_fs::Inherited; proto_loader::DESCRIPTORS] {
    use posix_fs::{Inherited, InheritedTarget, Target};
    use proto_loader::{DESCRIPTOR, DESCRIPTORS, Descriptor, Names};
    let mut list = [Inherited {
        fd: 0,
        target: InheritedTarget::Ready(Target::Input),
    }; DESCRIPTORS];
    let count = (area.descriptor_count as usize).min(DESCRIPTORS);
    // SAFETY: the loader wrote `count` descriptors at `descriptors` in
    // the area, which stays mapped.
    let bytes =
        unsafe { core::slice::from_raw_parts(area.descriptors as *const u8, count * DESCRIPTOR) };
    for (place, d) in list.iter_mut().zip(
        bytes
            .as_chunks::<DESCRIPTOR>()
            .0
            .iter()
            .filter_map(|c| Descriptor::read(c)),
    ) {
        let target = match d.names {
            Names::Input => InheritedTarget::Ready(Target::Input),
            Names::Output => InheritedTarget::Ready(Target::Output),
            Names::Error => InheritedTarget::Ready(Target::Error),
            // A description the layered root opened carries its mark in the word (`layered_marks`
            // applies it once the descriptions are known).
            Names::File(n) => InheritedTarget::RawRam {
                fd: posix_fs::layer::unmark_word(n).0,
                random_hint: false,
            },
            Names::Pipe(n) => InheritedTarget::Ready(Target::Pipe(n)),
            Names::Net {
                description,
                stream,
            } => InheritedTarget::Ready(Target::Net(posix_fs::NetTarget {
                description,
                stream,
            })),
            Names::Fifo {
                packed,
                ram_generation,
                pipe_generation,
            } => InheritedTarget::Ready(Target::Fifo(
                posix_fs::FifoTarget::from_packed(packed, ram_generation, pipe_generation)
                    .expect("validated FIFO descriptor"),
            )),
            Names::Terminal(n) => InheritedTarget::Ready(Target::Tty(n)),
            Names::Random(n) => InheritedTarget::RawRam {
                fd: n,
                random_hint: true,
            },
            #[cfg(feature = "procfs")]
            Names::Proc { node, pid, offset } => {
                match posix_abi::procfs::inherit(node, pid, offset) {
                    Some(id) => InheritedTarget::Ready(Target::Proc(id)),
                    None => continue,
                }
            }
            #[cfg(not(feature = "procfs"))]
            Names::Proc { .. } => continue,
            // A description of the data file service, held by the session in the slot Data.
            Names::Data { handle, directory } => {
                InheritedTarget::Ready(Target::Data(posix_fs::DataTarget { handle, directory }))
            }
            // A directory description of the layer service, held by the session in the slot Layer.
            // A build without the layer client has no such session: the number is not inherited.
            #[cfg(feature = "layer")]
            Names::Layer { handle, .. } => {
                InheritedTarget::Ready(Target::Layer(posix_fs::LayerTarget { handle }))
            }
            #[cfg(not(feature = "layer"))]
            Names::Layer { .. } => continue,
            // A timerfd of the layer: made again from its clock, deadline and period. A full table
            // does not inherit the number.
            // A signalfd of the layer: made again from its flag and set. A full table does not
            // inherit the number.
            Names::Signalfd { word, mask } => match posix_abi::signalfd::inherit(word, mask) {
                Some(id) => InheritedTarget::Ready(Target::Signalfd(id)),
                None => continue,
            },
            Names::Timerfd {
                word,
                deadline,
                period,
            } => match posix_abi::timerfd::inherit(word, deadline, period) {
                Some(id) => InheritedTarget::Ready(Target::Timerfd(id)),
                None => continue,
            },
            Names::PendingTerminal(_) => continue,
        };
        *place = Inherited { fd: d.fd, target };
    }
    list
}

/// The memory map the loader handed over (proto_loader::MapEntry in the
/// start area) goes to the layer's map (posix_abi::allocation::adopt).
///
/// # Safety
/// Runs once at startup, after the heap's `init`, on the only thread.
unsafe fn adopt_map(area: &proto_loader::Start) -> Result<(), &'static str> {
    use proto_loader::{MAP_ENTRIES, MAP_ENTRY, MapEntry};
    let count = area.map_count as usize;
    if count > MAP_ENTRIES {
        return Err("memory map too long");
    }
    // SAFETY: the loader wrote `count` entries at `map` in the area, which
    // stays mapped.
    let bytes = unsafe { core::slice::from_raw_parts(area.map as *const u8, count * MAP_ENTRY) };
    for chunk in bytes.as_chunks::<MAP_ENTRY>().0 {
        let entry = MapEntry::read(chunk).ok_or("memory map entry malformed")?;
        // SAFETY: the loader gave the handle to this process for the
        // layer's map; the caller's promise for the rest.
        unsafe {
            posix_abi::allocation::adopt(
                entry.address as usize,
                entry.pages as usize,
                entry.access,
                Handle::from_raw(rt::abi::Handle(entry.handle)),
                entry.lazy,
            )
        }
        .map_err(|_| "memory map entry refused")?;
    }
    Ok(())
}

/// The start of a program its loader started: the area at
/// proto_loader::START_AREA names its handles, its current directory, its
/// umask and its initial stack, whose auxiliary vector this fills.
fn loaded_main() -> u64 {
    use proto_loader::{SECURE, START_AREA, START_SIZE, Slot, Start};
    // SAFETY: the loader mapped the area read and write at START_AREA for
    // the program's life, its header first.
    let header = unsafe { core::slice::from_raw_parts(START_AREA as *const u8, START_SIZE) };
    let Some(area) = Start::read(header) else {
        // A program built for another layout of the area (an older image):
        // the code stays 125.
        rt::println!(
            "POSIX startup: the start area is not of version {} (rebuild the program)",
            proto_loader::START_VERSION
        );
        return 125;
    };
    // A library without a loader's vector cannot start a program.
    #[cfg(feature = "shared")]
    if area.flags & proto_loader::DYNAMIC == 0 {
        return 125;
    }
    let value = |slot: Slot| rt::abi::Handle(area.handles[slot as usize]);
    let named = (area.handles.iter().filter(|&&h| h != 0).count() + area.map_count as usize) as u64;
    let one = |slot: Slot| (value(slot) != rt::abi::Handle::INVALID).then(|| value(slot));
    if let Some(console) = one(Slot::Console) {
        rt::console::set(Handle::<Resource>::from_raw(console));
    }
    let (Some(process), Some(thread), Some(posix), Some(files), Some(clock)) = (
        one(Slot::Process),
        one(Slot::Thread),
        one(Slot::Posix),
        one(Slot::Files),
        one(Slot::Clock),
    ) else {
        rt::println!("POSIX startup: the start area lacks a handle");
        return 125;
    };
    let process = Handle::<Process>::from_raw(process);
    if let Ok(table) = rt::sys::process_handles(&process) {
        START_HANDLES[0].store(table.live, Ordering::Relaxed);
        START_HANDLES[1].store(named, Ordering::Relaxed);
    }
    let cwd = if area.cwd == 0 {
        &[][..]
    } else {
        // SAFETY: the loader wrote the current directory as a C string in
        // the area.
        unsafe { core::ffi::CStr::from_ptr(area.cwd as *const c_char) }.to_bytes()
    };
    // SAFETY: the main thread, once, before any other.
    let started = unsafe {
        posix_abi::signals::carry_pending(area.pending);
        posix_abi::process::init(Handle::from_raw(posix))
            .map_err(|_| "process registration failed")
            .and_then(|()| {
                posix_abi::clock::init_with(Handle::from_raw(clock))
                    .map_err(|_| "clock session failed")
            })
            .and_then(|()| {
                let secure = area.flags & SECURE != 0;
                // A set-ID program takes no console input session from its
                // caller, who could put a channel of its own there and feed
                // the program what it reads (the loader has no root of the
                // driver to verify it with): the handle closes, and a read of
                // the console gives EBADF. The program reads its terminal
                // through the Terminal session, which the loader verifies.
                let uart = one(Slot::Driver).map(Handle::from_raw).filter(|_| !secure);
                let inherited = inherited(&area);
                let count = area.descriptor_count as usize;
                if let Some(identity) = one(Slot::PosixId) {
                    posix_abi::process::set_identity(Handle::from_raw(identity));
                }
                let startup = StartupFiles::from_sessions(
                    Handle::from_raw(files),
                    uart,
                    one(Slot::Pipes).map(Handle::from_raw),
                    one(Slot::Terminal).map(Handle::from_raw),
                );
                posix_abi::shared::init(
                    startup,
                    cwd,
                    Some(&inherited[..count.min(inherited.len())]),
                    secure,
                    posix_abi::process::identity(),
                )
                .map_err(|_| "files failed")
            })
            .and_then(|()| posix_abi::allocation::init(process).map_err(|_| "heap failed"))
            .and_then(|()| adopt_map(&area))
            // The descriptors that lie beyond the table's own numbers wait for
            // the heap to give the pages of the table.
            .and_then(|()| {
                posix_abi::shared::place_late().map_err(|_| "descriptors beyond the table failed")
            })
            .and_then(|()| {
                let _ = posix_abi::clock::attach_page(posix_abi::allocation::process());
                posix_abi::threads::init(Handle::from_raw(thread)).map_err(|_| "threads failed")
            })
    };
    if let Err(why) = started {
        rt::println!("POSIX startup: {}", why);
        return 125;
    }
    // The entropy session of a set-ID program is the service's: the loader
    // verified it with the service's root (a forged one is replaced), so
    // getentropy, getrandom and arc4random work in it and in its descendants.
    // SAFETY: still single-threaded.
    unsafe { posix_abi::random::init(one(Slot::Entropy).map(Handle::from_raw)) };
    // A set-ID program takes no display session from its caller, who could
    // put a channel of its own there: the handle closes and the screen
    // calls give ENODEV. SAFETY: as above.
    unsafe {
        posix_abi::display::init(
            one(Slot::Display)
                .map(Handle::from_raw)
                .filter(|_| area.flags & SECURE == 0),
        )
    };
    // The network session of a set-ID program is the service's, as the loader
    // verified it with the service's root (the genuine one of the parent
    // passes as it is, so a program that inherits sockets, inetd style, keeps
    // serving them; a forged one is replaced by a new session); the service
    // checks the identity only through the process service. SAFETY: as above.
    unsafe { posix_abi::net::init(one(Slot::Net).map(Handle::from_raw)) };
    // The package session of a set-ID program is the service's, as the loader verified it with
    // the service's root (each channel, the parent's genuine session too, is replaced by a new
    // clone of its own; the service checks the identity only through the process service), so `pkg`
    // that doas or su started works. SAFETY: as above.
    unsafe { posix_abi::packages::init(one(Slot::Packages).map(Handle::from_raw)) };
    // The data session of a set-ID program is the service's, as the loader verified it with the
    // service's root (the genuine one passes with its descriptions, a forged one leaves the slot
    // empty); the service checks the identity only through the process service. SAFETY: as above.
    unsafe { posix_abi::data::init(one(Slot::Data).map(Handle::from_raw)) };
    // The layer session of a set-ID program is the service's, as the loader verified it with the
    // service's root (the genuine one passes with its descriptions, a forged one leaves the slot
    // empty); the service checks the identity only through the process service. SAFETY: as above.
    unsafe { posix_abi::layer::init(one(Slot::Layer).map(Handle::from_raw)) };
    // The descriptions the layered root opened, which this image inherited, report its device.
    let (marked, count) = layered_marks(&area);
    posix_abi::layer::mark_inherited(&marked[..count]);
    posix_abi::fork::at_child(forked);
    // SAFETY: the platform's umask takes any mask.
    unsafe { stafeto_umask(area.umask) };
    // The library's variant: the loader wrote the vector (a dynamic program
    // has no `__ehdr_start` of its own to read it from), and the program's
    // `main` came with the call of `stafeto_start`.
    #[cfg(feature = "shared")]
    let main: Main = {
        // AT_SECURE comes from the loader and the layer took SECURE from the
        // start area; where they differ the secure value stands.
        if area.flags & SECURE != 0 {
            // SAFETY: the loader left proto_loader::AUXV_PAIRS pairs there.
            let auxv = unsafe {
                core::slice::from_raw_parts_mut(
                    area.auxv as *mut usize,
                    2 * proto_loader::AUXV_PAIRS,
                )
            };
            for [key, value] in auxv.as_chunks_mut::<2>().0 {
                if *key == proto_loader::auxv::AT_SECURE as usize {
                    *value = 1;
                }
            }
        }
        let word = PROGRAM_MAIN.load(Ordering::Acquire);
        if word == 0 {
            return 125;
        }
        // SAFETY: `stafeto_start` stored a function of this type.
        unsafe { core::mem::transmute::<usize, Main>(word) }
    };
    #[cfg(not(feature = "shared"))]
    {
        // The auxiliary vector's pairs lie in the area, after the NULL of envp.
        // SAFETY: the loader left proto_loader::AUXV_PAIRS pairs of words there.
        let auxv = unsafe {
            core::slice::from_raw_parts_mut(area.auxv as *mut usize, 2 * proto_loader::AUXV_PAIRS)
        };
        auxiliary(
            auxv,
            area.flags & SECURE != 0,
            area.flags & proto_loader::RANDOM != 0,
        );
    }
    #[cfg(feature = "shared")]
    let (image, library) = {
        // SAFETY: as above.
        let auxv = unsafe {
            core::slice::from_raw_parts(area.auxv as *const usize, 2 * proto_loader::AUXV_PAIRS)
        };
        let value = |key: u64| {
            auxv.as_chunks::<2>()
                .0
                .iter()
                .find(|pair| pair[0] == key as usize)
                .map_or(0, |pair| pair[1])
        };
        // The program's ELF header lies before its program headers, which
        // follow it in the file.
        let header = value(proto_loader::auxv::AT_PHDR).wrapping_sub(64);
        // SAFETY: AT_PHDR points into the first segment of the program, which
        // holds the header before them.
        let magic = header != 0 && unsafe { *(header as *const [u8; 4]) } == *b"\x7fELF";
        (
            if magic { header } else { 0 },
            value(proto_loader::auxv::AT_BASE),
        )
    };
    #[cfg(not(feature = "shared"))]
    let (image, library) = (ptr::addr_of!(__ehdr_start) as usize, 0);
    // SAFETY: the area holds the initial stack, which lives for the
    // program's life.
    unsafe {
        configure_core(
            area.stack as *const usize,
            image,
            library,
            area.flags & (SECURE | proto_loader::UNREADABLE) != 0,
        );
    }
    // The layer is up: the room of a dump is mapped before `main`.
    if area.flags & proto_loader::CORE_DUMPS != 0 {
        posix_abi::coredump::prepare();
    }
    // SAFETY: the area holds the initial stack and lives for good.
    unsafe { enter_relibc(area.stack as *const usize, main) }
}

#[unsafe(export_name = "__rt_main")]
pub extern "C" fn crt_main(arg: u64) -> u64 {
    if arg == proto_loader::START_AREA {
        return loaded_main();
    }
    // A program that init starts from the boot image is linked statically.
    init_main()
}

/// The start of a program that init started from the boot image; it is
/// linked statically, and libc.so does not start one.
#[cfg(feature = "shared")]
fn init_main() -> u64 {
    125
}

/// The start of a program that init started: its arguments and handles
/// come from its start data.
#[cfg(not(feature = "shared"))]
fn init_main() -> u64 {
    let Ok(mut start) = rt::startup() else {
        return 125;
    };
    if let Ok(console) = start.take::<Resource>("console") {
        rt::console::set(console);
    }
    if let Ok(trace) = start.take::<Resource>("trace") {
        TRACE.store(trace.into_raw().0, Ordering::Release);
    }
    if let Ok(serve) = start.take::<Budget>("serve") {
        SERVE.store(serve.into_raw().0, Ordering::Release);
    }
    if let Ok(relay) = start.take::<Channel>(proto_init::relay::CHANNEL) {
        RELAY.store(relay.into_raw().0, Ordering::Release);
    }
    let mut arguments = [ptr::null_mut(); 17];
    let mut bytes = [0; 256];
    let Ok(args) = proto_init::ServiceArgs::read(start.args()) else {
        rt::println!("POSIX startup: invalid start arguments");
        return 125;
    };
    INSTANCE.store(args.instance, Ordering::Release);
    let input = if args.own.is_empty() {
        b"stafeto\0".as_slice()
    } else {
        args.own
    };
    if input.len() > bytes.len() || input.last() != Some(&0) {
        rt::println!("POSIX startup: unterminated arguments");
        return 125;
    }
    bytes[..input.len()].copy_from_slice(input);
    let mut count = 0;
    let mut first = 0;
    for (index, &byte) in input.iter().enumerate() {
        if byte != 0 {
            continue;
        }
        if count == arguments.len() - 1 {
            rt::println!("POSIX startup: too many arguments");
            return 125;
        }
        // SAFETY: each pointer names a NUL-terminated part of the live bytes array.
        arguments[count] = unsafe { bytes.as_mut_ptr().add(first).cast() };
        first = index + 1;
        count += 1;
    }
    let Ok(session) = start.take::<Channel>(posix_abi::process::START_NAME) else {
        rt::println!("POSIX startup: no session with the process service");
        return 125;
    };
    PARENT.store(start.parent.raw().0, Ordering::Release);
    // The identity session: a process whose start data has none gives no
    // service a way to ask who it is.
    let identity = start
        .take::<Channel>(posix_abi::process::IDENTITY_NAME)
        .ok();
    // SAFETY: the main thread, once, before any other; the start channel
    // stays in `start` until main returned.
    if let Err(why) = unsafe {
        posix_init_process(
            session,
            identity,
            &start.parent,
            start.process,
            start.thread,
        )
    } {
        rt::println!("POSIX startup: {}", why);
        return 125;
    }
    posix_abi::fork::at_child(forked);
    let name = if count == 0 {
        &[][..]
    } else {
        // SAFETY: argv[0] is a NUL-terminated string in the start's buffer.
        unsafe { core::ffi::CStr::from_ptr(arguments[0]) }.to_bytes()
    };
    posix_abi::coredump::configure(name, ptr::addr_of!(__ehdr_start) as usize, 0, false, None);
    start_relibc(&arguments[..count])
}
