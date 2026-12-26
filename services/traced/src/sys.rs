// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls the program makes: the allocator over `malloc`, the file, the realtime clock, the
//! pause, the rings of the kernel and the non-blocking TCP socket to the collector.

use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::{c_int, c_void};
use libc_ffi::{self as c, Timespec};
use rt::handle::Resource;
use rt::{Handle, sys};
use traced::config::Collector;
use traced::link::{Wire, WireError};
use traced::names::Directory;
use traced::reader::{BATCH, Batch, Rings};

unsafe extern "C" {
    fn posix_memalign(out: *mut *mut c_void, align: usize, size: usize) -> c_int;
    fn nanosleep(request: *const Timespec, rest: *mut Timespec) -> c_int;
    fn clock_gettime(clock: c_int, out: *mut Timespec) -> c_int;
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn connect(fd: c_int, address: *const u8, length: u32) -> c_int;
    fn send(fd: c_int, bytes: *const u8, length: usize, flags: c_int) -> isize;
    fn recv(fd: c_int, bytes: *mut u8, length: usize, flags: c_int) -> isize;
    fn poll(fds: *mut PollFd, count: u64, timeout: c_int) -> c_int;
    fn getsockopt(
        fd: c_int,
        level: c_int,
        name: c_int,
        value: *mut c_void,
        length: *mut u32,
    ) -> c_int;
}

// Linux's numbers, relibc's.
const AF_INET: c_int = 2;
const SOCK_STREAM: c_int = 1;
const SOCK_NONBLOCK: c_int = 0o4000;
const SOL_SOCKET: c_int = 1;
const SO_ERROR: c_int = 4;
const MSG_NOSIGNAL: c_int = 0x4000;
const POLLOUT: i16 = 4;
const POLLERR: i16 = 8;
const POLLHUP: i16 = 16;
const EAGAIN: c_int = 11;
const EINTR: c_int = 4;
const EINPROGRESS: c_int = 115;
const CLOCK_REALTIME: c_int = 0;

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

/// The allocator of the program: the C library's `malloc`.
pub struct Malloc;

// SAFETY: `malloc`, `posix_memalign` and `free` of the C library are a correct allocator.
unsafe impl GlobalAlloc for Malloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() <= 16 {
            // SAFETY: any size is allowed.
            return unsafe { c::malloc(layout.size()) };
        }
        let mut out: *mut c_void = core::ptr::null_mut();
        // SAFETY: the alignment is a power of two that is a multiple of a pointer's size.
        if unsafe { posix_memalign(&mut out, layout.align(), layout.size()) } != 0 {
            return core::ptr::null_mut();
        }
        out.cast()
    }

    unsafe fn dealloc(&self, pointer: *mut u8, _: Layout) {
        // SAFETY: `pointer` came from `alloc` above.
        unsafe { c::free(pointer) };
    }
}

pub fn pause_ms(ms: u64) {
    let t = Timespec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i64,
    };
    // SAFETY: a valid request and no remainder wanted.
    unsafe { nanosleep(&t, core::ptr::null_mut()) };
}

/// The realtime clock in Unix nanoseconds.
pub fn realtime_ns() -> Option<u64> {
    let mut t = Timespec::default();
    // SAFETY: a valid out parameter.
    if unsafe { clock_gettime(CLOCK_REALTIME, &mut t) } != 0 || t.tv_sec < 0 {
        return None;
    }
    Some(t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64)
}

/// The bytes of the file, up to `max`; none when it cannot be opened.
pub fn read_file(path: &core::ffi::CStr, max: usize) -> Option<Vec<u8>> {
    // SAFETY: a NUL-terminated path; read-only.
    let fd = unsafe { c::open(path.as_ptr(), c::O_RDONLY) };
    if fd < 0 {
        return None;
    }
    let mut data = alloc::vec![0u8; max + 1];
    let mut len = 0;
    while len < data.len() {
        // SAFETY: the pointer and the length are those of the unused part of `data`.
        let n = unsafe { c::read(fd, data[len..].as_mut_ptr(), data.len() - len) };
        if n < 0 && c::errno() == EINTR {
            continue;
        }
        if n <= 0 {
            break;
        }
        len += n as usize;
    }
    // SAFETY: `fd` is ours.
    unsafe { c::close(fd) };
    data.truncate(len);
    Some(data)
}

/// The rings of the kernel through the resource with KSTATS.
pub struct KernelRings {
    resource: Handle<Resource>,
    cpus: usize,
}

impl KernelRings {
    /// None when the kernel has no time stamps (feature `stamps`).
    pub fn open(resource: Handle<Resource>) -> Option<KernelRings> {
        let mut words = [[0u64; 2]; BATCH];
        let mut cpus = 0;
        while cpus < traced::calls::CPUS
            && sys::stamps_read(&resource, cpus as u64, 0, false, &mut words).is_ok()
        {
            cpus += 1;
        }
        (cpus > 0).then_some(KernelRings { resource, cpus })
    }
}

impl Rings for KernelRings {
    fn cpus(&self) -> usize {
        self.cpus
    }

    fn read(&mut self, cpu: usize, first: u64, out: &mut [[u64; 2]; BATCH]) -> Option<Batch> {
        let b = sys::stamps_read(&self.resource, cpu as u64, first, false, out).ok()?;
        Some(Batch {
            count: b.count,
            next: b.next,
            head: b.head,
            torn: b.torn,
        })
    }
}

impl KernelRings {
    /// The directory of names, which asks the kernel through the same resource.
    pub fn directory(&self) -> KernelDirectory {
        KernelDirectory {
            resource: Handle::borrowed(self.resource.raw()),
        }
    }
}

/// The kernel and the two services that name the processes.
pub struct KernelDirectory {
    resource: core::mem::ManuallyDrop<Handle<Resource>>,
}

impl Directory for KernelDirectory {
    fn serial_of(&mut self, thread: u16) -> Option<u32> {
        sys::thread_process(&self.resource, thread).ok()
    }

    /// The tables of init (pairs, through the start channel of the program) and of the process
    /// service (triples, through the session of the program). A service that does not answer
    /// leaves the names it would have given unknown.
    fn refresh(&mut self, add: &mut dyn FnMut(u32, &[u8])) {
        ask(
            &posix_crt::parent(),
            proto_init::SERIALS,
            proto_init::VERSION,
            false,
            add,
        );
        if let Some(client) = posix_abi::process::try_client() {
            ask(
                client.session(),
                proto_process::SERIALS,
                proto_process::VERSION,
                true,
                add,
            );
        }
    }
}

/// The pages of a table of serials, from the first, until the service says it has no more.
fn ask(
    channel: &Handle<rt::handle::Channel>,
    method: u16,
    version: u16,
    triples: bool,
    add: &mut dyn FnMut(u32, &[u8]),
) {
    use proto_wire::serials;
    let mut first = 0;
    // A table has far fewer pages than this; a service that never ends is left after them.
    for _ in 0..32 {
        let Ok(reply) = sys::send(channel, &serials::request(method, version, first)) else {
            return;
        };
        let mut buffer = [0; rt::abi::MESSAGE_MAX];
        let Ok((next, entries)) = serials::read_reply(reply.bytes(&mut buffer), triples) else {
            return;
        };
        for entry in entries.iter().flatten() {
            add(entry.serial, entry.name());
        }
        if next == serials::END {
            return;
        }
        first = next;
    }
}

/// A non-blocking TCP connection to the collector.
pub struct Tcp {
    collector: Collector,
    fd: c_int,
}

impl Tcp {
    pub fn new(collector: Collector) -> Tcp {
        Tcp { collector, fd: -1 }
    }

    fn so_error(&self) -> c_int {
        let (mut value, mut length) = (0 as c_int, 4u32);
        // SAFETY: valid out parameters of the size the call says.
        let r = unsafe {
            getsockopt(
                self.fd,
                SOL_SOCKET,
                SO_ERROR,
                (&raw mut value).cast(),
                &mut length,
            )
        };
        if r != 0 { -1 } else { value }
    }
}

impl Wire for Tcp {
    fn open(&mut self) -> Result<(), WireError> {
        self.close();
        // SAFETY: plain calls of the C library.
        let fd = unsafe { socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) };
        if fd < 0 {
            return Err(WireError::Failed);
        }
        self.fd = fd;
        // struct sockaddr_in: family (native order), port and address (network order).
        let mut address = [0u8; 16];
        address[..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
        address[2..4].copy_from_slice(&self.collector.port.to_be_bytes());
        address[4..8].copy_from_slice(&self.collector.address);
        // SAFETY: a valid address of the length given.
        let r = unsafe { connect(fd, address.as_ptr(), 16) };
        if r == 0 || c::errno() == EINPROGRESS {
            Ok(())
        } else {
            Err(WireError::Failed)
        }
    }

    fn connected(&mut self) -> Result<bool, WireError> {
        let mut fds = PollFd {
            fd: self.fd,
            events: POLLOUT,
            revents: 0,
        };
        // SAFETY: one valid entry; no wait.
        let n = unsafe { poll(&mut fds, 1, 0) };
        if n < 0 {
            return Err(WireError::Failed);
        }
        if n == 0 {
            return Ok(false);
        }
        if fds.revents & (POLLERR | POLLHUP) != 0 && self.so_error() != 0 {
            return Err(WireError::Failed);
        }
        match self.so_error() {
            0 if fds.revents & POLLOUT != 0 => Ok(true),
            0 => Ok(false),
            _ => Err(WireError::Failed),
        }
    }

    fn write(&mut self, bytes: &[u8]) -> Result<usize, WireError> {
        // SAFETY: the pointer and the length are those of a live slice.
        let n = unsafe { send(self.fd, bytes.as_ptr(), bytes.len(), MSG_NOSIGNAL) };
        match n {
            n if n >= 0 => Ok(n as usize),
            _ if c::errno() == EAGAIN || c::errno() == EINTR => Err(WireError::WouldBlock),
            _ => Err(WireError::Failed),
        }
    }

    fn read(&mut self, out: &mut [u8]) -> Result<usize, WireError> {
        // SAFETY: the pointer and the length are those of a live slice.
        let n = unsafe { recv(self.fd, out.as_mut_ptr(), out.len(), 0) };
        match n {
            n if n >= 0 => Ok(n as usize),
            _ if c::errno() == EAGAIN || c::errno() == EINTR => Err(WireError::WouldBlock),
            _ => Err(WireError::Failed),
        }
    }

    fn close(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `fd` is ours.
            unsafe { c::close(self.fd) };
            self.fd = -1;
        }
    }
}

// ---- the hand-off of batches to cwrelay -----------------------------------------------

use alloc::boxed::Box;
use alloc::sync::Arc;
use proto_init::relay;
use rt::handle::Channel;
use traced::relay::{Caller, Closed, RelayWire, Shared};

unsafe extern "C" {
    fn pthread_create(
        thread: *mut usize,
        attr: *const c_void,
        start: extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
}

/// The call of the channel `cwrelay` receives on: the request goes, the answer of the relay comes
/// when it has sent the batch upstream.
struct ChannelCaller {
    channel: Handle<Channel>,
}

impl Caller for ChannelCaller {
    fn call(&mut self, number: u32, length: u32) -> Result<(u32, u32), Closed> {
        match sys::send(&self.channel, &relay::request(number, length)) {
            Ok(reply) if reply.len == relay::MESSAGE_LEN => {
                relay::words(&reply.words[0].to_le_bytes()).ok_or(Closed)
            }
            // An answer of another size or a failed call is no answer to this batch: number 0 is
            // never a batch's, the wire counts it and the sender tries again.
            Ok(_) => Ok((0, relay::RETRY)),
            Err(rt::abi::Error::PeerClosed) => Err(Closed),
            Err(_) => Ok((0, relay::RETRY)),
        }
    }
}

/// The helper thread, for the interrupt of a call that does not return.
static HELPER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Interrupts the call of the helper: the send returns INTERRUPTED and the wire counts the answer
/// as none (the sender tries again).
fn interrupt_helper() {
    let raw = HELPER.load(core::sync::atomic::Ordering::Acquire);
    if raw != 0 {
        let thread = Handle::<rt::handle::Thread>::borrowed(rt::abi::Handle(raw));
        let _ = sys::thread_interrupt(&thread);
    }
}

struct Helper {
    shared: Arc<Shared>,
    caller: ChannelCaller,
}

extern "C" fn helper(arg: *mut c_void) -> *mut c_void {
    // SAFETY: `arg` is the box `start_relay` leaked for this thread alone.
    let mut own = unsafe { Box::from_raw(arg.cast::<Helper>()) };
    if let Ok(me) = sys::self_thread_shared() {
        HELPER.store(me.into_raw().0, core::sync::atomic::Ordering::Release);
    }
    loop {
        if !own.shared.serve_once(&mut own.caller) {
            pause_ms(2);
        }
        if own.shared.closed() {
            rt::println!("traced: the channel to cwrelay is closed, nothing more goes up");
            return core::ptr::null_mut();
        }
    }
}

/// Copies a batch into the buffer init mapped for writing.
fn put_batch(batch: &[u8]) {
    // SAFETY: init mapped `relay::BATCH_MAX` bytes at the address for writing before the program
    // started, and the wire puts no second batch before the helper has the answer of the first.
    let buffer =
        unsafe { core::slice::from_raw_parts_mut(relay::BUFFER_AT as *mut u8, relay::BATCH_MAX) };
    buffer[..batch.len()].copy_from_slice(batch);
}

/// The wire to `cwrelay`: it copies a batch into the buffer with a plain function.
pub type RelayOut = RelayWire<fn(&[u8])>;

/// The wire to `cwrelay` over `channel` with its helper thread; None when the thread did not start.
pub fn start_relay(channel: Handle<Channel>) -> Option<RelayOut> {
    let shared = Shared::new();
    let arg = Box::into_raw(Box::new(Helper {
        shared: shared.clone(),
        caller: ChannelCaller { channel },
    }));
    let mut thread = 0usize;
    // SAFETY: a valid thread slot, the default attributes and a function that takes the box.
    let r = unsafe { pthread_create(&mut thread, core::ptr::null(), helper, arg.cast()) };
    if r != 0 {
        // SAFETY: the thread did not start, so the box is ours again.
        drop(unsafe { Box::from_raw(arg) });
        return None;
    }
    Some(RelayWire::new(
        shared,
        put_batch as fn(&[u8]),
        interrupt_helper,
    ))
}

/// The wire of the exporter: the TCP connection to a collector, or the channel to `cwrelay`.
pub enum Out {
    Tcp(Tcp),
    Relay(RelayOut),
}

impl Wire for Out {
    fn open(&mut self) -> Result<(), WireError> {
        match self {
            Out::Tcp(w) => w.open(),
            Out::Relay(w) => w.open(),
        }
    }
    fn connected(&mut self) -> Result<bool, WireError> {
        match self {
            Out::Tcp(w) => w.connected(),
            Out::Relay(w) => w.connected(),
        }
    }
    fn write(&mut self, bytes: &[u8]) -> Result<usize, WireError> {
        match self {
            Out::Tcp(w) => w.write(bytes),
            Out::Relay(w) => w.write(bytes),
        }
    }
    fn read(&mut self, out: &mut [u8]) -> Result<usize, WireError> {
        match self {
            Out::Tcp(w) => w.read(out),
            Out::Relay(w) => w.read(out),
        }
    }
    fn close(&mut self) {
        match self {
            Out::Tcp(w) => w.close(),
            Out::Relay(w) => w.close(),
        }
    }
}
