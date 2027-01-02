// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The process's file state under a lock of the layer (spec 2, 3.4): the
//! calling thread performs its request itself, its holder at the ceiling
//! of the process (LayerLock::raising). No helper thread. The lock covers
//! the table of descriptors and the current directory alone: a request
//! snapshots what a descriptor names and holds it, or resolves its path,
//! lets go of the lock, and only then sends to the service (5c, the end
//! of the exception of 5a); a close meanwhile releases the service's
//! description after the last request that holds it.

use crate::constants::*;
use core::{
    cell::UnsafeCell,
    mem::MaybeUninit,
    sync::atomic::{AtomicBool, Ordering},
};
use posix_fs::{Inherited, PinRef, PosixFs, Resolved, StartupFiles, Target, Transport};
use posix_request::{MESSAGE_MAX, Reply, Request};
use posix_sync::LayerLock;
use proto_wire::Writer;
use rt::handle::Handle;

struct State {
    files: MaybeUninit<PosixFs>,
}
struct Cell(UnsafeCell<State>);
// SAFETY: startup installs the files once; afterwards only `process_state`
// borrows the state, under FILES_LOCK.
unsafe impl Sync for Cell {}
static STATE: Cell = Cell(UnsafeCell::new(State {
    files: MaybeUninit::uninit(),
}));
static STARTED: AtomicBool = AtomicBool::new(false);
static READY: AtomicBool = AtomicBool::new(false);
static FILES_LOCK: LayerLock = LayerLock::raising();
/// Apply the authoritative process soft limit under the existing table lock.
pub fn set_nofile_limit(limit: u64) -> Result<(), i32> {
    process_state(|files| {
        files.set_nofile_limit(limit);
        Ok(())
    })
}

pub fn terminals_kept_by_fork(out: &mut [u32; posix_fs::TTY_KEPT_MAX]) -> Result<usize, i32> {
    process_state(|files| Ok(files.terminals_kept_by_fork(out)))
}

/// Runs `run` holding the lock of the process's files, for the guest probes.
#[cfg(feature = "thread-probe")]
pub fn probe_hold(run: impl FnOnce()) {
    let _guard = FILES_LOCK.lock();
    run();
}

/// A recursive recovery probe checks the critical depth and raised priority balance.
#[cfg(feature = "thread-probe")]
pub fn probe_recovery_busy_balanced() -> bool {
    let block = crate::threads::own_block();
    let before = block.flags.load(Ordering::SeqCst);
    let mask = block.mask.load(Ordering::SeqCst);
    let busy = try_with_files(|_| Ok(())).is_err();
    busy && block.flags.load(Ordering::SeqCst) == before
        && block.mask.load(Ordering::SeqCst) == mask
}

/// # Safety
/// Startup has exclusive access, before any client thread uses the files.
pub unsafe fn init(
    startup: StartupFiles,
    cwd: &[u8],
    inherited: Option<&[Inherited]>,
    secure: bool,
    identity: Option<&Handle<rt::handle::Channel>>,
) -> Result<(), rt::abi::Error> {
    if STARTED.swap(true, Ordering::AcqRel) {
        return Err(rt::abi::Error::BadState);
    }
    if let Some(identity) = identity {
        startup
            .bind(identity)
            .map_err(|_| rt::abi::Error::BadState)?;
    }
    // SAFETY: startup has exclusive access; no client exists yet.
    unsafe {
        PosixFs::initialize_at(
            (*STATE.0.get()).files.as_mut_ptr(),
            startup,
            cwd,
            inherited,
            secure,
            &mut *LATE.0.get(),
        )
    }
    .map_err(|_| rt::abi::Error::BadState)?;
    if crate::process::getpid() != 0 {
        let limit = crate::process::client()
            .limit(proto_process::NOFILE)
            .map_err(|_| rt::abi::Error::BadState)?;
        // SAFETY: startup still owns initialized storage exclusively; TLS and
        // the raising fd lock are unavailable until CRT registers the thread.
        unsafe { (*STATE.0.get()).files.assume_init_mut() }.set_nofile_limit(limit.soft);
    }
    crate::relibc::configure_open_lifetime(detach_open_owner, help_open_recovery);
    posix_fs::set_send_again(crate::close_record::again);
    READY.store(true, Ordering::Release);
    Ok(())
}

/// The files of a forked child (posix_fs::PosixFs::after_fork): its own
/// sessions `files`, `uart`, `pipes` and `terminal`.
///
/// # Safety
/// The child's only thread, before anything else of the layer runs.
pub unsafe fn after_fork(
    files: Handle<rt::handle::Channel>,
    uart: Option<Handle<rt::handle::Channel>>,
    pipes: Option<Handle<rt::handle::Channel>>,
    terminal: Option<Handle<rt::handle::Channel>>,
) {
    // SAFETY: fork has one surviving thread; discard the copied parent mutex.
    unsafe { crate::resources::after_fork() };
    // SAFETY: the same.
    #[cfg(feature = "procfs")]
    unsafe {
        crate::procfs::after_fork()
    };
    if !READY.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: the caller's promise gives this borrow alone.
    {
        // SAFETY: READY witnesses complete in-place initialization.
        let own = unsafe { (*STATE.0.get()).files.assume_init_mut() };
        own.after_fork(files, uart, pipes, terminal);
        if let Some(identity) = crate::process::identity() {
            let _ = own.bind(identity);
        }
    }
    if crate::resources::initialize_nofile().is_err() {
        rt::sys::process_exit(125);
    }
}

/// The next portion of the descriptions of the RAM file service a forked child's
/// session shares (posix_fs::PosixFs::kept_by_fork_from), into `out`; how many and
/// whether another portion follows.
pub fn kept_by_fork_from(
    cursor: &mut posix_fs::RamKept,
    out: &mut [rt::fs::PreparedOpen; posix_fs::RAM_PORTION],
) -> Result<(usize, bool), i32> {
    process_state(|files| files.kept_by_fork_from(cursor, out).map_err(crate::error))
}

/// The ends of pipes a forked child's session shares
/// (posix_fs::PosixFs::pipes_kept_by_fork), into `out`; how many.
pub fn pipes_kept_by_fork(
    out: &mut [proto_pipe::Endpoint; proto_pipe::HELD_MAX],
) -> Result<usize, i32> {
    let mut count = process_state(|files| Ok(files.pipes_kept_by_fork(out)))?;
    // The child inherits the mappings, and with them the memfds they show: the hold belongs to
    // the mapping, so the child keeps them whatever FD_CLOFORK says of the descriptors.
    let mut held = [0u32; crate::memfd::MAPS_MAX];
    let n = crate::allocation::heap(|state| state.memfd.held_ids(&mut held));
    for &id in &held[..n] {
        let end = proto_pipe::Endpoint::anonymous(id);
        if count < out.len() && !out[..count].contains(&end) {
            out[count] = end;
            count += 1;
        }
    }
    Ok(count)
}

/// A portion of the descriptions of sockets of the network service a forked
/// child's session keeps (posix_fs::PosixFs::nets_kept_by_fork_from), into
/// `out`: how many and where the next portion starts.
pub fn nets_kept_by_fork_from(
    start: u32,
    out: &mut [u32; posix_fs::NETS_PORTION],
) -> Result<(usize, Option<u32>), i32> {
    process_state(|files| Ok(files.nets_kept_by_fork_from(start, out)))
}

/// Whether a descriptor of the process names a socket of the network
/// service.
pub fn has_net() -> bool {
    process_state(|files| Ok(files.has_net())).unwrap_or(false)
}

/// Runs `run` holding the lock of the process's files, for the probes of
/// a fork while another thread holds it.
pub(crate) fn hold(run: impl FnOnce()) {
    let _guard = FILES_LOCK.lock();
    run();
}

/// Runs `f` on the process's files under their lock.
fn process_state<R>(f: impl FnOnce(&mut PosixFs) -> Result<R, i32>) -> Result<R, i32> {
    if !READY.load(Ordering::Acquire) {
        return Err(ENOSYS);
    }
    let _guard = FILES_LOCK.lock();
    // SAFETY: the lock gives this borrow alone; READY published the state.
    let state = unsafe { &mut *STATE.0.get() };
    // SAFETY: READY witnesses complete initialization and the lock is exclusive.
    let files = unsafe { state.files.assume_init_mut() };
    f(files)
}

/// The hook a thread probe runs in each request outside the lock, between
/// its snapshot and its request to the service: a request under the lock
/// would hold the lock through the hook.
#[cfg(feature = "thread-probe")]
static WINDOW: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Sets the hook of the requests outside the lock (None for none).
#[cfg(feature = "thread-probe")]
pub fn probe_window(hook: Option<fn()>) {
    WINDOW.store(hook.map_or(0, |f| f as usize), Ordering::Release);
}

fn window() {
    #[cfg(feature = "thread-probe")]
    {
        let hook = WINDOW.load(Ordering::Acquire);
        if hook != 0 {
            // SAFETY: only probe_window stores a value, a `fn()`.
            let hook: fn() = unsafe { core::mem::transmute::<usize, fn()>(hook) };
            hook();
        }
    }
}

/// Runs `run` with the transports and what `fd` names, outside the lock.
/// RAM and pipe close waits until `run` is over. Terminal last-fd close
/// releases the real hold immediately; armed I/O retains a service pin.
pub fn held<R>(fd: u32, run: impl FnOnce(Transport, Target) -> Result<R, i32>) -> Result<R, i32> {
    let owner = crate::relibc::open_owner()
        .ok()
        .and_then(|owner| posix_fd::OwnerToken::new(owner).ok());
    let frame = crate::change::frame();
    let held = crate::inflight::Loan::new();
    let (transport, target, loan, record) = with_fd(fd, |files| {
        let target = files.target(fd).map_err(crate::error)?;
        if matches!(target, Target::Fifo(_)) {
            let owner = owner.ok_or(EIO)?;
            let (token, target) = files
                .begin_fifo_io(owner, fd, frame)
                .map_err(crate::error)?;
            Ok((files.transport(), target, Some((token, owner)), None))
        } else {
            let target = files.hold(fd).map_err(crate::error)?;
            Ok((files.transport(), target, None, held.enter(target)))
        }
    })?;
    window();
    let result = run(transport, target);
    if let Some((token, owner)) = loan {
        crate::fifo_io::finish(token, owner);
    } else {
        give_back(target, record)?;
    }
    result
}

/// Gives back the hold of `target` and its record in one step of the lock: a handler that jumps
/// finds both or neither. The step waits for a place of the records of closing
/// (`close_record::released`), so a close this makes goes out.
fn give_back(target: Target, record: Option<crate::inflight::Record<'_>>) -> Result<(), i32> {
    let mut record = record;
    let _ = crate::close_record::released(|files| {
        drop(record.take());
        files.unhold(target)
    })?;
    Ok(())
}

/// A reference to the pin of the shared mapping of the file `key`, kept
/// without a number (posix_fs::PosixFs::pin_for_map), and whether the pin is
/// new. ENOMEM when the process has `posix_fs::MAP_PINS` pins of other
/// files.
pub fn pin_for_map(fd: u32, key: u64, writes: bool) -> Result<(PinRef, bool), i32> {
    with_fd(fd, |files| {
        files
            .pin_for_map(fd, key, writes)
            .map_err(|error| match error {
                posix_fs::FsError::TooManyOpenFiles => ENOMEM,
                error => crate::error(error),
            })
    })
}

/// Gives back a reference of a pin; the service closes the description
/// when nothing else keeps it. A reference to a pin that went does nothing.
pub fn release_pin(pin: PinRef) -> Result<(), i32> {
    let mut data = false;
    let released = crate::close_record::released(|files| {
        let release = files.release_pin(pin);
        data = matches!(release, Some(Target::Data(_)));
        release
    })?;
    match released {
        // No `close` of the program waits for it (`release_target`).
        Err(_) if data => Ok(()),
        other => other.map_err(crate::error),
    }
}

/// As `held` for the description the pin keeps.
pub fn held_pin<R>(
    pin: PinRef,
    run: impl FnOnce(Transport, Target) -> Result<R, i32>,
) -> Result<R, i32> {
    let held = crate::inflight::Loan::new();
    let (transport, target, record) = process_state(|files| {
        let target = files.hold_pin(pin).map_err(crate::error)?;
        Ok((files.transport(), target, held.enter(target)))
    })?;
    window();
    let result = run(transport, target);
    give_back(target, record)?;
    result
}

/// The information of the file a pin keeps.
pub fn pin_information(pin: PinRef) -> Result<proto_fs::NodeInfo, i32> {
    held_pin(pin, descriptor_information)
}

/// The information of what a descriptor names.
pub(crate) fn descriptor_information(
    transport: Transport,
    target: Target,
) -> Result<proto_fs::NodeInfo, i32> {
    #[cfg(feature = "procfs")]
    if let Target::Proc(id) = target {
        return crate::procfs::description_stat(id);
    }
    if let Target::Data(data) = target {
        let info = crate::data::fstat(data.handle)?;
        // A file of a layer of the user that the layered root passed is of the root's device.
        return Ok(if posix_fs::layer::is_marked_data(data.handle) {
            posix_fs::layer::stamp(info)
        } else {
            info
        });
    }
    if let Target::Layer(layer) = target {
        return crate::layer::fstat(layer.handle);
    }
    let info = transport
        .descriptor_information(target)
        .map_err(crate::error)?;
    // A description the layered root opened (a lower file) is of the root's one device, as its
    // path is.
    Ok(match target {
        Target::Ram(ram) if posix_fs::layer::is_marked_ram(ram.fd(), ram.generation()) => {
            posix_fs::layer::stamp(info)
        }
        _ => info,
    })
}

/// Runs `run` with the transports and `path` resolved against the
/// current directory, outside the lock.
pub fn resolved<R>(
    path: &[u8],
    run: impl FnOnce(Transport, &Resolved) -> Result<R, i32>,
) -> Result<R, i32> {
    let (transport, resolved) = process_state(|files| {
        Ok((
            files.transport(),
            files.resolve(path).map_err(crate::error)?,
        ))
    })?;
    window();
    run(transport, &resolved)
}

/// The holds of the threads an exec stopped go, and the descriptions
/// whose last descriptor went while one was held close in the service.
pub fn abandon_holds() -> bool {
    while let Ok(Some((transport, target))) =
        process_state(|files| Ok(files.abandon_hold().map(|t| (files.transport(), t))))
    {
        let _ = crate::close_record::release_to_the_end(transport, Some(target));
    }
    crate::fifo_io::drain_for_exec()
}

#[cfg(feature = "thread-probe")]
pub fn probe_drain_help_without_admission() {
    crate::drain_driver::help();
}

#[cfg(feature = "thread-probe")]
static JUMP_WINDOW: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "thread-probe")]
pub fn probe_jump_window(hook: Option<fn(u64)>) {
    JUMP_WINDOW.store(hook.map_or(0, |hook| hook as usize), Ordering::Release);
}

/// The assembly longjmp keeps kernel entries deferred until its restored SP.
/// Preparation also prevents synchronous delivery from FILES_LOCK's unlock.
pub fn jump_mark(target_sp: u64) {
    #[cfg(feature = "thread-probe")]
    {
        let hook = JUMP_WINDOW.load(Ordering::Acquire);
        if hook != 0 {
            // SAFETY: probe_jump_window publishes only this function type.
            let hook: fn(u64) = unsafe { core::mem::transmute(hook) };
            hook(target_sp);
        }
    }
    // SAFETY: a published current Block lives through this callback.
    let Some(block) = (unsafe { posix_thread::block().as_ref() }) else {
        return;
    };
    // The scopes of the calls that the jump leaves never end (`posix_thread::restart::abandon`).
    posix_thread::restart::abandon(&block.flags);
    let preparation = posix_sync::DeliveryPreparation::begin(block);
    // The calls of parts on `/data` that the jump leaves give their cells back and their leases
    // up (no request of theirs is outstanding at a jump).
    let target = crate::change::frame_at(target_sp);
    crate::handlers::trim(target);
    crate::data::abandon_frames(target);
    if let Some(owner) =
        crate::relibc::jump_owner().and_then(|owner| posix_fs::change::OwnerToken::new(owner).ok())
    {
        let _ = process_state(|files| {
            files.mark_jump(owner, target);
            crate::open_driver::abandon_jumped(files, owner, target);
            crate::close_record::jump(files, owner, target);
            Ok(())
        });
    }
    // A target above the frame of a live resident call abandons it (the
    // frames of two stacks are compared with their z); a request the
    // abandoned entry owed goes back to the kernel. The deferral keeps any
    // entry out meanwhile.
    // SAFETY: the jump to the target follows at once.
    unsafe { rt::upcall::abandon_frames(|outer| crate::altstack::jump(outer, target_sp)) };
    // Unlock cannot consume this local marker. Give it a real pending entry
    // before assembly resumes, even when no kernel entry was already pending.
    if block.flags.load(Ordering::SeqCst) & posix_thread::flag::ENTRY_DEFERRED != 0 {
        let thread = Handle::<rt::handle::Thread>::borrowed(rt::abi::Handle(
            block.thread.load(Ordering::Relaxed),
        ));
        rt::sys::thread_upcall_request(&thread).expect("jump deferred delivery owner");
    }
    drop(preparation);
}

/// Close of the service's open description `fd`, which the table handed
/// back to release, outside the lock.
pub fn release(fd: posix_fs::RamTarget) -> Result<(), i32> {
    release_target(Target::Ram(fd))
}

/// Close of what `target` names in its service (a file's description, a
/// pipe's end), which the table handed back to release, outside the lock. No `close` of the
/// program waits for it, so the error of the last sync of a file of the data volume is dropped.
pub fn release_target(target: Target) -> Result<(), i32> {
    let transport = process_state(|files| Ok(files.transport()))?;
    match transport.release(Some(target)) {
        Err(_) if matches!(target, Target::Data(_)) => Ok(()),
        other => other.map_err(crate::error),
    }
}

/// The reply of a read of a file or the console: its bytes, or the
/// console's route for a read of input in two steps.
// Keep read buffers out of the frames of the other requests.
#[inline(never)]
fn file_reply(
    transport: Transport,
    target: Target,
    count: u32,
    out: &mut Writer,
) -> Result<(), i32> {
    let read = transport
        .prepare_read(target, count as usize)
        .map_err(crate::error)?;
    if let Some((input, extent)) = read.input() {
        Reply::Input {
            uart: input.uart().map(|h| h.0),
            extent: extent as u32,
        }
        .write(out)
        .map_err(|_| EIO)
    } else {
        let (length, bytes) = read.complete().map_err(crate::error)?;
        Reply::Bytes(&bytes[..length]).write(out).map_err(|_| EIO)
    }
}

/// The reply of a read of a random device: bytes of the layer's generator,
/// no request to a service (the generator waits for its first key, and a
/// signal handler without SA_RESTART ends that wait with EINTR).
#[inline(never)]
fn random_reply(count: u32, out: &mut Writer) -> Result<(), i32> {
    let mut bytes = [0; posix_fs::MAX_READ];
    let extent = (count as usize).min(bytes.len());
    crate::random::fill(&mut bytes[..extent], false)?;
    let reply = Reply::Bytes(&bytes[..extent]).write(out).map_err(|_| EIO);
    posix_random::erase(&mut bytes[..extent]);
    reply
}

/// The reply of a read of a pipe's read end, its bytes once they came.
#[inline(never)]
fn pipe_reply(transport: Transport, end: u32, count: u32, out: &mut Writer) -> Result<(), i32> {
    let mut bytes = [0; posix_fs::MAX_READ];
    let extent = (count as usize).min(bytes.len());
    let n = crate::pipes::read(transport, end, &mut bytes[..extent])?;
    Reply::Bytes(&bytes[..n]).write(out).map_err(|_| EIO)
}

/// The reply of a read of a memfd: the bytes from the offset of the description, up to one message.
#[inline(never)]
fn memfd_reply(transport: Transport, end: u32, count: u32, out: &mut Writer) -> Result<(), i32> {
    let mut bytes = [0; posix_fs::MAX_READ];
    let extent = (count as usize).min(bytes.len());
    let n = crate::memfd::read(transport, end, &mut bytes[..extent], None)?;
    Reply::Bytes(&bytes[..n]).write(out).map_err(|_| EIO)
}

/// The reply of a read of the console through the terminal service (5f),
/// its bytes once they came.
#[inline(never)]
fn terminal_reply(
    transport: Transport,
    number: u32,
    count: u32,
    out: &mut Writer,
) -> Result<(), i32> {
    let mut bytes = [0; posix_fs::MAX_READ];
    let extent = (count as usize).min(bytes.len());
    let n = crate::terminal::read(transport, number, &mut bytes[..extent])?;
    Reply::Bytes(&bytes[..n]).write(out).map_err(|_| EIO)
}

/// The reply of a read of a socket of the network service, its bytes once
/// they came.
#[inline(never)]
fn net_reply(description: u32, count: u32, out: &mut Writer) -> Result<(), i32> {
    let mut bytes = [0; proto_net::DATA_MAX];
    let extent = (count as usize).min(bytes.len());
    let n = crate::net::read(description, &mut bytes[..extent])?;
    Reply::Bytes(&bytes[..n]).write(out).map_err(|_| EIO)
}

/// The reply of a read of a file of the data file service, its bytes once they came.
#[inline(never)]
fn data_reply(data: posix_fs::DataTarget, count: u32, out: &mut Writer) -> Result<(), i32> {
    if data.directory {
        return Err(EISDIR);
    }
    let mut bytes = [0; posix_fs::MAX_READ];
    let extent = (count as usize).min(bytes.len());
    let n = crate::data::read(data.handle, &mut bytes[..extent])?;
    Reply::Bytes(&bytes[..n]).write(out).map_err(|_| EIO)
}

/// A read of `fd`: what it names held, outside the lock; the read of a
/// pipe or of the terminal waits here. Each kind has its own frame: the
/// reads of files stay as deep as they were (threads with small stacks
/// read files).
fn read_reply(fd: u32, count: u32, out: &mut Writer) -> Result<(), i32> {
    held(fd, |transport, target| match target {
        Target::Pipe(end) if proto_pipe::memfd::is_memfd(end) => {
            memfd_reply(transport, end, count, &mut *out)
        }
        Target::Pipe(end) => pipe_reply(transport, end, count, &mut *out),
        Target::Fifo(target) => {
            let mut bytes = [0; proto_pipe::MAX_READ];
            let n = crate::pipes::read_endpoint(
                transport,
                target.endpoint(),
                &mut bytes[..(count as usize).min(proto_pipe::MAX_READ)],
            )?;
            Reply::Bytes(&bytes[..n]).write(out).map_err(|_| EIO)
        }
        Target::Input if transport.terminal().is_some() => {
            terminal_reply(transport, proto_tty::CONSOLE, count, &mut *out)
        }
        Target::Tty(number) => terminal_reply(transport, number, count, &mut *out),
        Target::Net(net) => net_reply(net.description, count, &mut *out),
        Target::Data(data) => data_reply(data, count, &mut *out),
        // A directory of the layer service has no bytes to read.
        Target::Layer(_) => Err(EISDIR),
        Target::Random(_) => random_reply(count, &mut *out),
        // An epoll descriptor has nothing to read, nor has the descriptor of the windows (the bits
        // are taken by stafeto_windows_wait).
        Target::Epoll(_) | Target::Windows => Err(EINVAL),
        // A timerfd gives the count of its expirations in 8 bytes, waiting for the first.
        Target::Timerfd(id) => {
            let count = crate::timerfd::read(id, count as usize)?;
            // The read emptied the count: an edge-triggered record of the descriptor asks for
            // its next expiry as for a new edge (the layer re-arms them at an EAGAIN, which this
            // read never meets while the timer runs).
            crate::epoll::would_block(fd as i32, false);
            Reply::Bytes(&count.to_ne_bytes())
                .write(out)
                .map_err(|_| EIO)
        }
        // A signalfd gives a record of 128 bytes for each signal waiting for the calling thread
        // that its set holds, waiting for the first.
        Target::Signalfd(id) => {
            let mut bytes = [0; posix_fs::MAX_READ];
            let extent = (count as usize).min(bytes.len());
            let n = crate::signalfd::read(id, &mut bytes[..extent])?;
            // As for a timerfd: an edge-triggered record asks for the next signal as for a new
            // edge.
            crate::epoll::would_block(fd as i32, false);
            Reply::Bytes(&bytes[..n]).write(out).map_err(|_| EIO)
        }
        #[cfg(feature = "procfs")]
        Target::Proc(id) => {
            let mut bytes = [0; posix_fs::MAX_READ];
            let extent = (count as usize).min(bytes.len());
            let n = crate::procfs::read(id, &mut bytes[..extent])?;
            Reply::Bytes(&bytes[..n]).write(out).map_err(|_| EIO)
        }
        target => file_reply(transport, target, count, &mut *out),
    })
}

/// What an open of a name gave: a description of the RAM file service, or
/// a terminal of the terminal service.
#[derive(Clone, Copy)]
enum Opened {
    Resident(u32),
    /// A terminal, and whether it was opened as /dev/tty.
    Terminal(u32, bool),
}

/// Open: the path resolved under the lock, the service's open outside it,
/// then the descriptor under it again.
fn open(path: &[u8], flags: i32, mode: u32, umask: u32) -> Result<u64, i32> {
    open_from(None, path, flags, mode, umask)
}

/// Open of a path that starts at a descriptor of the session (`base`: its
/// number and the generation of its description), or against the current
/// directory when there is none.
pub(crate) fn open_from(
    base: Option<(u32, u64)>,
    path: &[u8],
    flags: i32,
    mode: u32,
    umask: u32,
) -> Result<u64, i32> {
    if flags
        & !(O_ACCMODE
            | O_DIRECTORY
            | O_CLOEXEC
            | O_CLOFORK
            | O_CHANGES
            | O_NOCTTY
            | O_NONBLOCK
            | O_CREAT
            | O_EXCL
            | O_TRUNC
            | O_APPEND
            | O_NOFOLLOW)
        != 0
        || flags & O_ACCMODE == O_ACCMODE
    {
        return Err(EINVAL);
    }
    let mut policy = (flags & O_ACCMODE) as u32;
    for (local, backend) in [
        (O_DIRECTORY, posix_fs::DIRECTORY_ONLY),
        (O_CHANGES, posix_fs::CHANGES),
        (O_CREAT, posix_fs::CREATE),
        (O_EXCL, posix_fs::EXCLUSIVE),
        (O_TRUNC, posix_fs::TRUNCATE),
        (O_APPEND, posix_fs::APPEND),
        (O_NOFOLLOW, posix_fs::NO_FOLLOW),
    ] {
        if flags & local != 0 {
            policy |= backend;
        }
    }
    // What an open does with a resolved path once the layer knows whether it
    // is a regular file with a slash after it (ENOTDIR) and whether it names a
    // terminal of the terminal service.
    let finish =
        |transport: Transport, bytes: &[u8], trailing_slash: bool, terminal: Option<(u32, u32)>| {
            if let Some((kind, number)) = terminal {
                if flags & O_DIRECTORY != 0 || trailing_slash {
                    return Err(ENOTDIR);
                }
                let id = crate::terminal::open(
                    transport,
                    kind,
                    (flags & (O_ACCMODE | O_NONBLOCK)) as u32,
                    number,
                )?;
                return Ok((
                    transport,
                    Opened::Terminal(
                        id,
                        kind == proto_tty::OPEN_CONTROLLING || kind == proto_tty::OPEN_MASTER,
                    ),
                ));
            }
            let fd = crate::open_driver::open(
                transport,
                base,
                bytes,
                crate::open_driver::Options {
                    flags: policy,
                    nonblock: flags & O_NONBLOCK != 0,
                    mode,
                    umask,
                    descriptor_flags: crate::descriptor_flags(flags),
                },
            )?;
            Ok((transport, Opened::Resident(fd)))
        };
    let (transport, opened) = match base {
        None => resolved(path, |transport, path| {
            if path.trailing_slash
                && transport.stat(path).map_err(crate::error)?.kind == posix_fs::FileKind::Regular
            {
                return Err(ENOTDIR);
            }
            let terminal = transport.terminal_open(path).map_err(crate::error)?;
            finish(transport, path.as_bytes(), path.trailing_slash, terminal)
        })?,
        Some(_) => {
            let transport = process_state(|files| Ok(files.transport()))?;
            let trailing_slash = path.last() == Some(&b'/');
            if trailing_slash {
                let info = transport
                    .files()
                    .node_information_from(base, path, true)
                    .map_err(|status| crate::error(posix_fs::FsError::from(status)))?;
                if info.kind == 2 {
                    return Err(ENOTDIR);
                }
            }
            let terminal = transport
                .terminal_leaf(base, path, false)
                .map_err(crate::error)?;
            finish(transport, path, trailing_slash, terminal)?
        }
    };
    let inserted = growing(|files| {
        let flags = crate::descriptor_flags(flags);
        match opened {
            Opened::Resident(fd) => return Ok(fd),
            Opened::Terminal(number, _) => files.insert_terminal(number, flags),
        }
        .map_err(page_error)
    });
    // A session leader that opens a terminal without O_NOCTTY takes it as
    // its controlling terminal when its session has none and the terminal
    // is no other session's (XBD 11.1.3); the open stands either way.
    if inserted.is_ok()
        && let Opened::Terminal(number, false) = opened
        && flags & O_NOCTTY == 0
        && crate::process::getsid(0) == Ok(crate::process::getpid())
    {
        let _ = crate::terminal::job(transport, number, proto_tty::Method::Acquire, None);
    }
    if inserted.is_err() {
        let target = match opened {
            Opened::Resident(_) => return inserted.map(u64::from),
            Opened::Terminal(id, _) => Target::Tty(id),
        };
        let _ = transport.release(Some(target));
    }
    inserted.map(u64::from)
}

fn number_operation(request: Request<'_>) -> Result<u64, i32> {
    use Request::*;
    match request {
        Open {
            path,
            flags,
            mode,
            umask,
        } => open(path, flags as i32, mode, umask),
        Write { fd, bytes } => held(fd, |transport, target| {
            // A file or the console takes at most one message of it.
            let extent = &bytes[..bytes.len().min(posix_request::MAX_WRITE)];
            match target {
                // The write of the terminal waits here, outside the lock.
                Target::Output | Target::Error if transport.terminal().is_some() => {
                    crate::terminal::write(transport, proto_tty::CONSOLE, bytes).map(|n| n as u64)
                }
                Target::Tty(number) => {
                    crate::terminal::write(transport, number, bytes).map(|n| n as u64)
                }
                Target::Output | Target::Error => transport
                    .input()
                    .write(extent)
                    .map(|n| n as u64)
                    .map_err(|status| crate::error(posix_fs::FsError::from(status))),
                // A memfd takes all the bytes through windows of its parts.
                Target::Pipe(end) if proto_pipe::memfd::is_memfd(end) => {
                    crate::memfd::write(transport, end, bytes, None).map(|n| n as u64)
                }
                // The write of a pipe waits here, outside the lock.
                Target::Pipe(end) => crate::pipes::write(transport, end, bytes).map(|n| n as u64),
                Target::Net(net) => crate::net::write(net, bytes).map(|n| n as u64),
                Target::Epoll(_) | Target::Timerfd(_) | Target::Signalfd(_) | Target::Windows => {
                    Err(EINVAL)
                }
                // A description of the data volume: all the bytes, in messages of the service.
                Target::Data(data) => crate::data::write(data.handle, bytes).map(|n| n as u64),
                Target::Fifo(target) => {
                    crate::pipes::write_endpoint(transport, target.endpoint(), bytes)
                        .map(|n| n as u64)
                }
                target => transport
                    .write(target, extent)
                    .map(|n| n as u64)
                    .map_err(crate::error),
            }
        }),
        Seek { fd, offset, origin } => held(fd, |transport, target| {
            #[cfg(feature = "procfs")]
            if let Target::Proc(id) = target {
                let whence = match origin {
                    posix_fs::SeekFrom::Start => 0,
                    posix_fs::SeekFrom::Current => 1,
                    posix_fs::SeekFrom::End => 2,
                    _ => return Err(EINVAL),
                };
                return crate::procfs::seek(id, offset, whence).map(|value| value as u64);
            }
            if let Target::Epoll(_) | Target::Timerfd(_) | Target::Signalfd(_) | Target::Windows =
                target
            {
                return Err(ESPIPE);
            }
            if let Target::Data(data) = target {
                let whence = match origin {
                    posix_fs::SeekFrom::Start => 0,
                    posix_fs::SeekFrom::Current => 1,
                    posix_fs::SeekFrom::End => 2,
                    _ => return Err(EINVAL),
                };
                return crate::data::seek(data, offset, whence);
            }
            if let Target::Pipe(end) = target
                && proto_pipe::memfd::is_memfd(end)
            {
                let whence = match origin {
                    posix_fs::SeekFrom::Start => 0,
                    posix_fs::SeekFrom::Current => 1,
                    posix_fs::SeekFrom::End => 2,
                    posix_fs::SeekFrom::Data => 3,
                    posix_fs::SeekFrom::Hole => 4,
                };
                return crate::memfd::seek(transport, end, offset, whence)
                    .map(|value| value as u64);
            }
            if let Target::Layer(layer) = target {
                let whence = match origin {
                    posix_fs::SeekFrom::Start => 0,
                    posix_fs::SeekFrom::Current => 1,
                    posix_fs::SeekFrom::End => 2,
                    _ => return Err(EINVAL),
                };
                return crate::layer::seek(layer, offset, whence);
            }
            transport
                .lseek(target, offset, origin)
                .map(|value| value as u64)
                .map_err(crate::error)
        }),
        Dup { fd } => {
            let copy =
                |files: &mut PosixFs| files.dup(fd).map(|value| value as u64).map_err(page_error);
            // The common call is one pass; a number in a page that is not
            // there yet asks for it and goes again.
            match with_fd(fd, copy) {
                Err(code) if code >= NEED_PAGE => {
                    provide_page((code - NEED_PAGE) as usize)?;
                    growing_in(&[fd], copy)
                }
                other => other,
            }
        }
        Dup2 { source, target } => duplicate_replacing(source, target, None),
        Dup3 {
            source,
            target,
            flags,
        } => {
            if flags & !((O_CLOEXEC | O_CLOFORK) as u32) != 0 {
                return Err(EINVAL);
            }
            duplicate_replacing(source, target, Some(crate::descriptor_flags(flags as i32)))
        }
        // Directory streams are relibc's (getdents on a descriptor).
        _ => Err(ENOSYS),
    }
}

/// A tentative numeric target keeps its operation alive while the caller waits unlocked.
fn duplicate_replacing(
    source: u32,
    target: u32,
    flags: Option<posix_fs::DescriptorFlags>,
) -> Result<u64, i32> {
    crate::close_driver::replace(source, target, flags).map(u64::from)
}

fn perform(request: Request<'_>, out: &mut Writer) -> Result<(), i32> {
    use Request::*;
    let write = |reply: Reply<'_>, out: &mut Writer| reply.write(out).map_err(|_| EIO);
    match request {
        Close { fd } => {
            crate::close_driver::close(fd)?;
            write(Reply::Unit, out)
        }
        Read { fd, count } => read_reply(fd, count, out),
        Chdir { path } => {
            // The service names the directory by its canonical path, without
            // links, `.` and `..`: the current directory is a place.
            let mut canonical = [0; crate::names::MAX_PATH + 1];
            let length = crate::names::directory_path(path, &mut canonical)?;
            process_state(|files| files.set_cwd(&canonical[..length]).map_err(crate::error))?;
            // The current directory under /data holds a description of the service.
            crate::data::sync_cwd(&canonical[..length])?;
            write(Reply::Unit, out)
        }
        Cwd => {
            let mut cwd = [0u8; posix_fs::MAX_CWD];
            let len = process_state(|files| {
                let own = files.cwd();
                cwd[..own.len()].copy_from_slice(own);
                Ok(own.len())
            })?;
            write(Reply::Bytes(&cwd[..len]), out)
        }
        Stat { path } => write(
            Reply::Info(resolved(path, |transport, path| {
                transport.stat_information(path).map_err(crate::error)
            })?),
            out,
        ),
        Fstat { fd } => write(
            Reply::Info(held(fd, |transport, target| {
                descriptor_information(transport, target)
            })?),
            out,
        ),
        Cleanup => {
            let mut from = 0;
            while let Some(fd) = process_state(|files| Ok(files.next_descriptor(from)))? {
                match crate::close_driver::close(fd) {
                    Ok(()) | Err(EBADF) => {}
                    Err(error) => return Err(error),
                }
                from = fd + 1;
            }
            write(Reply::Unit, out)
        }
        number => write(Reply::Number(number_operation(number)?), out),
    }
}

#[cfg(feature = "thread-probe")]
fn error_reply(code: i32) -> Writer {
    let mut out = Writer::new();
    Reply::Error(code)
        .write(&mut out)
        .expect("bounded errno reply");
    out
}

#[cfg(feature = "thread-probe")]
fn request_error(error: proto_wire::Status) -> i32 {
    match error {
        proto_wire::Status::UnknownMethod | proto_wire::Status::BadVersion => ENOSYS,
        _ => EINVAL,
    }
}

/// Runs `f` on the process's files under their lock: the table and the
/// current directory; a request to a service goes through `held` or
/// `resolved` outside it.
/// Recovery borrows the resident state only when its lock is immediately available.
pub(crate) fn try_with_files<R>(f: impl FnOnce(&mut PosixFs) -> Result<R, i32>) -> Result<R, i32> {
    if !READY.load(Ordering::Acquire) {
        return Err(ENOSYS);
    }
    let _guard = FILES_LOCK.try_lock().ok_or(crate::EAGAIN)?;
    // SAFETY: READY published the state and the successful guard is exclusive.
    let files = unsafe { (&mut *STATE.0.get()).files.assume_init_mut() };
    f(files)
}

/// Inspect competing Closing records under the same lock as the fd operation.
/// The original closure runs once, after every exact event is confirmed unlocked.
pub fn with_fd<R>(fd: u32, f: impl FnOnce(&mut PosixFs) -> Result<R, i32>) -> Result<R, i32> {
    with_descriptors(&[fd], f)
}

pub fn with_descriptors<R>(
    fds: &[u32],
    f: impl FnOnce(&mut PosixFs) -> Result<R, i32>,
) -> Result<R, i32> {
    crate::close_record::pay_orphans();
    enum Step<R> {
        Close(posix_fs::closing::CloseToken),
        Done(Result<R, i32>),
    }
    let mut f = Some(f);
    loop {
        let step = process_state(|files| {
            if let Some(token) = fds.iter().find_map(|&fd| files.closing(fd)) {
                return Ok(Step::Close(token));
            }
            Ok(Step::Done(f.take().expect("one fd operation")(files)))
        })?;
        match step {
            Step::Close(token) => crate::close_driver::settle_token(token)?,
            Step::Done(result) => return result,
        }
    }
}

/// `with_descriptors` for an operation on every descriptor: it waits for the
/// closes in flight of any of them.
pub fn with_every_descriptor<R>(f: impl FnOnce(&mut PosixFs) -> Result<R, i32>) -> Result<R, i32> {
    enum Step<R> {
        Close(posix_fs::closing::CloseToken),
        Done(Result<R, i32>),
    }
    let mut f = Some(f);
    loop {
        let step = process_state(|files| {
            if let Some(token) = files.any_closing() {
                return Ok(Step::Close(token));
            }
            Ok(Step::Done(f.take().expect("one fd operation")(files)))
        })?;
        match step {
            Step::Close(token) => crate::close_driver::settle_token(token)?,
            Step::Done(result) => return result,
        }
    }
}

pub fn with_files<R>(f: impl FnOnce(&mut PosixFs) -> Result<R, i32>) -> Result<R, i32> {
    process_state(f)
}

/// The code an operation that may need a page of the table of descriptors
/// returns for `FsError::NeedPage(k)`: `NEED_PAGE + k`, which `growing` and
/// `growing_in` answer with the page. Any other error is `crate::error`'s.
pub fn page_error(error: posix_fs::FsError) -> i32 {
    match error {
        posix_fs::FsError::NeedPage(k) => NEED_PAGE + k as i32,
        error => crate::error(error),
    }
}

/// Whether `code` is one `page_error` made for a page that is wanted.
pub fn is_page_code(code: i32) -> bool {
    code >= NEED_PAGE
}

/// The base of the codes `page_error` makes: no errno comes near it.
const NEED_PAGE: i32 = 0x4000_0000;

/// Runs `f` on the files; when it asks for a page of the table of
/// descriptors (`page_error`), maps one outside the lock, gives it to the
/// table, and runs `f` again. EMFILE when there is no memory for the page.
pub fn growing<R>(f: impl FnMut(&mut PosixFs) -> Result<R, i32>) -> Result<R, i32> {
    growing_in(&[], f)
}

/// `growing`, with `with_descriptors`' wait for closes of `fds` in flight.
pub fn growing_in<R>(
    fds: &[u32],
    mut f: impl FnMut(&mut PosixFs) -> Result<R, i32>,
) -> Result<R, i32> {
    loop {
        match with_descriptors(fds, &mut f) {
            Err(code) if code >= NEED_PAGE => provide_page((code - NEED_PAGE) as usize)?,
            other => return other,
        }
    }
}

/// Maps a page for the table of descriptors and gives it to the table, after
/// the page `k` was asked for. A page another thread gave first is unmapped.
fn provide_page(k: usize) -> Result<(), i32> {
    let page = crate::allocation::map_pages(posix_fs::DESCRIPTOR_PAGE_BYTES).map_err(|_| EMFILE)?;
    // SAFETY: `map_pages` gave whole zeroed pages to this caller alone, page
    // aligned; the table keeps the page for good once it takes it.
    let added = process_state(|files| Ok(unsafe { files.add_page(k, page) }))?;
    if !added {
        // SAFETY: the table refused the page, which nothing uses.
        unsafe { crate::allocation::unmap_pages(page, posix_fs::DESCRIPTOR_PAGE_BYTES) };
    }
    Ok(())
}

/// Before a `dup2` or `dup3` onto the number `fd`: its page is there.
pub fn ensure_page_for(fd: u32) {
    if let Ok(Some(k)) = process_state(|files| Ok(files.page_of(fd))) {
        let _ = provide_page(k);
    }
}

/// Before an operation that opens a descriptor in a way that cannot be run
/// again (the deferred open): the page of the lowest free number is there.
pub fn ensure_vacant_page() {
    while let Ok(Some(k)) = process_state(|files| Ok(files.page_needed(0))) {
        if provide_page(k).is_err() {
            break;
        }
    }
}

/// The startup descriptors whose numbers lie in pages: `init` keeps them
/// until the heap can give the pages (`place_late`).
struct LateCell(UnsafeCell<posix_fs::Late>);
// SAFETY: startup is single-threaded; only `init` and `place_late` touch it.
unsafe impl Sync for LateCell {}
static LATE: LateCell = LateCell(UnsafeCell::new(posix_fs::Late::new()));

/// Places the startup descriptors that lie beyond the table's own numbers,
/// now that the heap gives the pages.
///
/// # Safety
/// Startup, after the heap is initialized, before any other thread runs.
pub unsafe fn place_late() -> Result<(), rt::abi::Error> {
    // SAFETY: the caller's promise gives this borrow alone.
    let late = unsafe { &*LATE.0.get() };
    for (fd, target) in late.iter() {
        loop {
            match process_state(|files| files.place_late(fd, target).map_err(page_error)) {
                Err(code) if code >= NEED_PAGE => {
                    provide_page((code - NEED_PAGE) as usize)
                        .map_err(|_| rt::abi::Error::NoMemory)?;
                }
                Ok(()) => break,
                Err(_) => return Err(rt::abi::Error::BadState),
            }
        }
    }
    Ok(())
}

pub(crate) fn dispatch<'a>(
    request: Request<'_>,
    buffer: &'a mut [u8; MESSAGE_MAX],
) -> Result<Reply<'a>, i32> {
    let mut encoded = Writer::new();
    perform(request, &mut encoded)?;
    let bytes = encoded.as_bytes();
    buffer[..bytes.len()].copy_from_slice(bytes);
    match Reply::read(&buffer[..bytes.len()]).map_err(|_| EIO)? {
        Reply::Error(code) => Err(code),
        value => Ok(value),
    }
}

pub(crate) fn number(request: Request<'_>) -> Result<u64, i32> {
    if !READY.load(Ordering::Acquire) {
        return Err(ENOSYS);
    }
    number_operation(request)
}

pub(crate) fn unit(request: Request<'_>) -> Result<(), i32> {
    match dispatch(request, &mut [0; MESSAGE_MAX])? {
        Reply::Unit => Ok(()),
        _ => Err(EIO),
    }
}

/// Close the process's descriptors after every client has stopped using them.
/// Callers must arrange quiescence.
pub fn cleanup() -> Result<(), i32> {
    unit(Request::Cleanup)
}

/// A request as the probe wrote it, performed on the process's files: the
/// probes of malformed requests. The reply's bytes go to `buffer`.
#[cfg(feature = "thread-probe")]
pub fn probe(request: &[u8], buffer: &mut [u8; MESSAGE_MAX]) -> Result<usize, rt::abi::Error> {
    if !READY.load(Ordering::Acquire) {
        return Err(rt::abi::Error::BadState);
    }
    let mut encoded = Writer::new();
    let result = Request::read(request)
        .map_err(request_error)
        .and_then(|request| perform(request, &mut encoded));
    if let Err(code) = result {
        encoded = error_reply(code);
    }
    let bytes = encoded.as_bytes();
    buffer[..bytes.len()].copy_from_slice(bytes);
    Ok(bytes.len())
}

/// Final lifetime callbacks perform local transitions and retain remote ownership.
pub fn detach_open_owner(owner: u64) -> bool {
    let opens = crate::open_driver::detach(owner);
    // Resident Control and WAIT custody lose this exact native lifetime.
    let changes = crate::change::detach(owner);
    let closes = crate::close_driver::detach(owner) & crate::close_record::detach(owner);
    let drains = crate::drain_hooks::detach(owner);
    let fifo_io = crate::fifo_io::detach(owner);
    opens && changes && closes && drains && fifo_io
}
/// A surviving caller or collector pays one cleanup phase outside the layer locks.
pub fn help_open_recovery() {
    crate::open_driver::help();
    crate::change::help();
    crate::close_driver::help();
    crate::drain_hooks::help();
    crate::fifo_io::help();
}
