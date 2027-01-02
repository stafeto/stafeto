// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! File and directory operations for the evolving Rust POSIX layer.
//! The RAM service owns byte paths, inode traversal and bounded regular files.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod budgets;
pub mod change;
pub mod closing;
pub mod control;
pub mod cpus;
pub mod data;
pub mod drain;
pub mod fifo;
pub mod layer;
pub mod open;
pub mod release;
pub mod script;
pub mod session;
mod target;
pub mod turns;
pub mod windows;
pub mod written;
pub use target::{FifoTarget, RamTarget};

use core::mem::ManuallyDrop;
pub use posix_fd::Flags as DescriptorFlags;
use posix_fd::{Error as DescriptorError, Table};
use posix_path::{MAX_PATH, PathError, PathState};
pub use proto_fs::{
    APPEND, CHANGES, CREATE, DIRECTORY_ONLY, EXCLUSIVE, MAX_READ, NO_FOLLOW, NodeInfo, SeekFrom,
    TRUNCATE, Timestamp,
};
use proto_wire::Status;
use rt::Handle;
use rt::fs::{Files, View};
use rt::handle::Channel;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FsError {
    NoEntry,
    AlreadyExists,
    Loop,
    ReadOnlyFilesystem,
    TextBusy,
    OperationNotPermitted,
    PermissionDenied,
    BadFileDescriptor,
    IsDirectory,
    NotDirectory,
    NoSpace,
    FileTooLarge,
    /// Process FSIZE refusal, distinct from physical file capacity.
    FileSizeLimit,
    TooManyOpenFiles,
    /// The number lies in the page `k` of the table, which the owner has to
    /// map and give (`PosixFs::add_page`) before the call is made again.
    NeedPage(usize),
    NotSeekable,
    OffsetOverflow,
    NoData,
    NameTooLong,
    InvalidArgument,
    UnsupportedEncoding,
    Interrupted,
    /// A pipe that would wait with O_NONBLOCK, or a wait past the limits.
    Again,
    /// A write to a pipe with no reader.
    Broken,
    /// Every pipe of the service in use, or every open description of the file service,
    /// or the share of the client's root of them (ENFILE).
    TooManyInSystem,
    /// A directory with too many links (EMLINK).
    TooManyLinks,
    /// A directory that is not empty (ENOTEMPTY).
    NotEmpty,
    /// A name or a directory in use that cannot go (EBUSY).
    Busy,
    /// A rename or a link between two devices (EXDEV).
    CrossDevice,
    /// An operation the object does not support (EOPNOTSUPP).
    NotSupported,
    /// The RAM file service ended the walk at a name another service owns (`proto_fs::REDIRECT`).
    /// Inside the layer only: the call that asked takes the redirect (`names::follow_path`), and
    /// the layer answers EXDEV where a call does not follow it.
    Redirect,
    Io,
}

impl From<DescriptorError> for FsError {
    fn from(error: DescriptorError) -> Self {
        match error {
            DescriptorError::BadFileDescriptor => Self::BadFileDescriptor,
            DescriptorError::TooManyOpenFiles => Self::TooManyOpenFiles,
            DescriptorError::InvalidArgument => Self::InvalidArgument,
            DescriptorError::Io => Self::Io,
            DescriptorError::Busy => Self::Busy,
            DescriptorError::NeedPage(k) => Self::NeedPage(k),
        }
    }
}

impl From<PathError> for FsError {
    fn from(error: PathError) -> Self {
        match error {
            PathError::Empty => Self::NoEntry,
            PathError::TooLong => Self::NameTooLong,
            PathError::Invalid => Self::InvalidArgument,
        }
    }
}

impl From<Status> for FsError {
    fn from(status: Status) -> Self {
        match status {
            Status::Kernel(rt::abi::Error::Interrupted) => Self::Interrupted,
            Status::Unknown(proto_fs::NO_ENTRY) => Self::NoEntry,
            Status::Unknown(proto_fs::ALREADY_EXISTS) => Self::AlreadyExists,
            Status::Unknown(proto_fs::LOOP) => Self::Loop,
            Status::Unknown(proto_fs::READ_ONLY_FILESYSTEM) => Self::ReadOnlyFilesystem,
            Status::Unknown(proto_fs::TEXT_BUSY) => Self::TextBusy,
            Status::Unknown(proto_fs::PERMISSION) => Self::OperationNotPermitted,
            Status::Unknown(proto_fs::ACCESS_DENIED) => Self::PermissionDenied,
            Status::Unknown(proto_fs::BAD_FD) => Self::BadFileDescriptor,
            Status::Unknown(proto_fs::IS_DIRECTORY) => Self::IsDirectory,
            Status::Unknown(proto_fs::NOT_DIRECTORY) => Self::NotDirectory,
            Status::Unknown(proto_fs::NO_SPACE) => Self::NoSpace,
            Status::Unknown(proto_fs::FILE_TOO_LARGE) => Self::FileTooLarge,
            Status::Unknown(proto_fs::FILE_SIZE_LIMIT) => Self::FileSizeLimit,
            Status::Unknown(proto_fs::NAME_TOO_LONG) => Self::NameTooLong,
            Status::Unknown(proto_fs::TOO_MANY_OPEN_FILES) => Self::TooManyOpenFiles,
            Status::Unknown(proto_fs::TOO_MANY_FILES_IN_SYSTEM) => Self::TooManyInSystem,
            Status::Unknown(proto_fs::INVALID_ARGUMENT) | Status::BadSize => Self::InvalidArgument,
            Status::Unknown(proto_fs::OFFSET_OVERFLOW) => Self::OffsetOverflow,
            Status::Unknown(proto_fs::NO_DATA) => Self::NoData,
            Status::Unknown(proto_fs::TOO_MANY_LINKS) => Self::TooManyLinks,
            Status::Unknown(proto_fs::NOT_EMPTY) => Self::NotEmpty,
            Status::Unknown(proto_fs::BUSY) => Self::Busy,
            Status::Unknown(proto_fs::CROSS_DEVICE) => Self::CrossDevice,
            Status::Unknown(proto_fs::REDIRECT) => Self::Redirect,
            Status::Unknown(proto_fs::NOT_SUPPORTED) => Self::NotSupported,
            _ => Self::Io,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileKind {
    Directory,
    Regular,
    Character,
    Fifo,
    Socket,
    /// A symbolic link, as a listing of a directory shows it.
    Symlink,
}

/// The kind of a symbolic link in the file service (proto_fs's NodeInfo and
/// the records of a directory).
pub const SYMLINK: u32 = 5;
/// The kind of a pipe's node information (NodeInfo::kind).
pub const FIFO: u32 = 4;
/// The kind of a socket's node information: a socket of the pipe service,
/// or the node a bound socket names in the file service.
pub const SOCKET: u32 = 6;
/// The kind of the node information of a descriptor with no file behind it
/// (an epoll instance): `fstat` answers a mode with no file type.
pub const ANON: u32 = 7;

impl FileKind {
    fn from_wire(kind: u32) -> Result<Self, FsError> {
        match kind {
            1 => Ok(Self::Directory),
            2 => Ok(Self::Regular),
            3 => Ok(Self::Character),
            SYMLINK => Ok(Self::Symlink),
            FIFO => Ok(Self::Fifo),
            SOCKET => Ok(Self::Socket),
            _ => Err(FsError::Io),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metadata {
    pub kind: FileKind,
    pub size: u32,
}

/// Owns a process descriptor until closedir. The caller must not close or
/// replace it while this stream is live. Positions belong to the service.
pub struct Directory {
    fd: u32,
}

impl Directory {
    pub fn descriptor(&self) -> u32 {
        self.fd
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirEntry {
    pub inode: u64,
    pub kind: FileKind,
    pub name_len: usize,
}

/// Local descriptor bound: the numbers 0 to 1 023. The first `HOLDS_MAX` lie in
/// the table; the others lie in pages of `HOLDS_MAX` entries that the layer maps
/// when a number asks for one (`posix_fd::Table`). The RAM service separately
/// bounds open descriptions.
pub const OPEN_MAX: usize = posix_fd::OPEN_MAX;
/// The operations of a process in flight at once, and the descriptors that
/// lie in the table itself.
pub const HOLDS_MAX: usize = 64;
/// The pages of descriptors beyond the table's own.
pub const DESCRIPTOR_PAGES: usize = OPEN_MAX / HOLDS_MAX - 1;
/// The page of descriptors the layer maps: its size in bytes.
pub const DESCRIPTOR_PAGE_BYTES: usize = 4096;
/// The descriptors an inherited list names at most (the start area's).
pub const INHERITED_MAX: usize = 64;
/// The descriptions one portion of a clone of the RAM service's session names at most
/// (`proto_fs::CLONE_PORTION`): the first goes with CLONE_EXACT, the rest with CLONE_MORE.
pub const RAM_PORTION: usize = proto_fs::CLONE_PORTION;
/// The descriptions of the terminal service one process keeps across a fork
/// at most: all the terminal service has.
pub const TTY_KEPT_MAX: usize = proto_tty::DESCRIPTIONS_MAX;
/// The socket descriptions one portion of a clone names at most
/// (`proto_net::sockets::CLONE_MAX`).
pub const NETS_PORTION: usize = proto_net::sockets::CLONE_MAX;
/// The shared mappings of files a process pins besides its descriptors
/// (`pin_for_map`).
pub use posix_fd::{MAP_PINS, PinRef};
// The places of a session of the RAM service are the numbers of the table, the closes and
// the abandoned opens whose entry is empty before the service has the physical release,
// and the pins (`proto_fs::SESSION_PLACES`). A change to any of the four breaks the build.
const _: () = assert!(
    proto_fs::SESSION_PLACES
        == OPEN_MAX + posix_fd::JOBS_MAX + posix_fd::JOBS_MAX + posix_fd::MAP_PINS
);
/// Where a walk over the descriptions a fork keeps stands between its portions, and
/// the numbers of the service's session it named already.
pub struct RamKept {
    seen: [u64; proto_fs::SESSION_PLACES.div_ceil(64)],
    /// The first descriptor the walk looks at next.
    start: u32,
    /// The walk is past the descriptors, among the pins from `pin` on.
    pins: bool,
    pin: usize,
}
impl RamKept {
    pub const fn new() -> Self {
        Self {
            seen: [0; proto_fs::SESSION_PLACES.div_ceil(64)],
            start: 0,
            pins: false,
            pin: 0,
        }
    }
    fn place(number: u32) -> usize {
        number.wrapping_sub(proto_fs::SESSION_FIRST) as usize
    }
    fn seen(&self, number: u32) -> bool {
        let place = Self::place(number);
        self.seen
            .get(place / 64)
            .is_none_or(|word| word & (1 << (place % 64)) != 0)
    }
    fn mark(&mut self, number: u32) {
        let place = Self::place(number);
        self.seen[place / 64] |= 1 << (place % 64);
    }
}
impl Default for RamKept {
    fn default() -> Self {
        Self::new()
    }
}
/// The longest current directory, in bytes.
pub const MAX_CWD: usize = MAX_PATH;

/// What a descriptor names: the console's input, output or error, an
/// open description of the RAM file service by its number in the
/// process's session, an end of a pipe of the pipe service by its
/// number there (5e), or an opaque open description of the terminal
/// service (5f). The implicit standard console uses CONSOLE (0); an
/// explicit terminal open has its own generation and description ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Target {
    Input,
    Output,
    Error,
    Ram(RamTarget),
    Pipe(u32),
    Fifo(FifoTarget),
    Tty(u32),
    /// A random device (`/dev/random`, `/dev/urandom`, 5e'): the service's
    /// open description of this number takes the writes, the closes and
    /// the `fstat`, and the layer serves the reads from its generator.
    Random(RamTarget),
    /// A file or a directory of `/proc` (the layer's `procfs`): the text
    /// the layer made at the open, or the process whose directory it is,
    /// in the description of this number in the layer's own table. No
    /// service holds it, so a close of it asks no one.
    Proc(u32),
    /// A socket of the network service by its description (`proto_net`),
    /// held in the process's session with that service.
    Net(NetTarget),
    /// An epoll instance of the layer (`posix_abi::epoll`) by its number in
    /// the layer's table: no service holds it, and the last close of it
    /// drops its interest set in the network service.
    Epoll(u32),
    /// A timerfd of the layer (`posix_abi::timerfd`) by its number in the layer's table: no
    /// service holds it, and the last close of it frees its place.
    Timerfd(u32),
    /// A signalfd of the layer (`posix_abi::signalfd`) by its number in the layer's table: no
    /// service holds it, and the last close of it frees its place.
    Signalfd(u32),
    /// The descriptor of the windows of the process (`posix_abi::window`, `stafeto_windows_fd`): one
    /// state for all of them, so it has no number. No service holds it, and the last close of it
    /// lets the window channel go when no window is open.
    Windows,
    /// A file or a directory of the data file service by its description (`proto_data`), held in
    /// the process's session with that service; read only until the writing paths exist.
    Data(DataTarget),
    /// A directory of the layer service by its description (`proto_fs::names`), held in the
    /// process's session with it: a directory that has a name in a layer of the user, whose
    /// listing the service merges. The files of the layered root are the other services'.
    Layer(LayerTarget),
}

/// An open description of the layer service: its handle in the process's session. Every one is a
/// directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LayerTarget {
    pub handle: u32,
}

/// An open description of the data file service: its handle in the process's session and whether
/// it is a directory (the kind of a description does not change in its life).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataTarget {
    pub handle: u32,
    pub directory: bool,
}

/// A socket of the network service: its description in the process's session
/// and whether it is a stream (the kind of a socket does not change in its
/// life, so every `send` and `recv` knows it without asking).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetTarget {
    pub description: u32,
    pub stream: bool,
}

impl Target {
    /// Exact metadata custody, including the RAM half of a named pipe.
    pub fn ram_target(self) -> Option<RamTarget> {
        match self {
            Self::Ram(target) | Self::Random(target) => Some(target),
            Self::Fifo(target) => Some(target.ram()),
            _ => None,
        }
    }

    pub fn pipe_endpoint(self) -> Option<proto_pipe::Endpoint> {
        match self {
            Self::Pipe(end) => Some(proto_pipe::Endpoint::anonymous(end)),
            Self::Fifo(target) => Some(target.endpoint()),
            _ => None,
        }
    }
}

/// The function that frees the layer's description of a `Target::Proc`
/// when its last descriptor closes (0 until `set_proc_release`).
static PROC_RELEASE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Names the function that frees the layer's description `id` of a
/// `Target::Proc`: a close of the last descriptor of it asks no service.
pub fn set_proc_release(release: fn(u32)) {
    PROC_RELEASE.store(release as usize, core::sync::atomic::Ordering::Release);
}

fn release_proc(id: u32) {
    let hook = PROC_RELEASE.load(core::sync::atomic::Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only `set_proc_release` stores a value, a `fn(u32)`.
        let hook: fn(u32) = unsafe { core::mem::transmute::<usize, fn(u32)>(hook) };
        hook(id);
    }
}

/// The function that frees an epoll instance when the last descriptor of it
/// closes (0 until `set_epoll_release`).
static EPOLL_RELEASE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Names the function that frees the epoll instance `id` of a `Target::Epoll`.
pub fn set_epoll_release(release: fn(u32)) {
    EPOLL_RELEASE.store(release as usize, core::sync::atomic::Ordering::Release);
}

fn release_epoll(id: u32) {
    let hook = EPOLL_RELEASE.load(core::sync::atomic::Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only `set_epoll_release` stores a value, a `fn(u32)`.
        let hook: fn(u32) = unsafe { core::mem::transmute::<usize, fn(u32)>(hook) };
        hook(id);
    }
}

/// The function that says whether mappings of the process hold the memfd `end` (0 until
/// `set_memfd_hold`): a close of its last descriptor then keeps it in the service.
static MEMFD_HOLD: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Names the function that takes the hold of the mappings on a memfd whose last descriptor
/// closes: true when it holds, so that the service gets no close.
pub fn set_memfd_hold(hold: fn(u32) -> bool) {
    MEMFD_HOLD.store(hold as usize, core::sync::atomic::Ordering::Release);
}

fn memfd_held(end: u32) -> bool {
    let hook = MEMFD_HOLD.load(core::sync::atomic::Ordering::Acquire);
    if hook == 0 {
        return false;
    }
    // SAFETY: only `set_memfd_hold` stores a value, a `fn(u32) -> bool`.
    let hook: fn(u32) -> bool = unsafe { core::mem::transmute::<usize, fn(u32) -> bool>(hook) };
    hook(end)
}

/// The function that frees a timerfd when the last descriptor of it closes (0 until
/// `set_timerfd_release`).
static TIMERFD_RELEASE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Names the function that frees the timerfd `id` of a `Target::Timerfd`.
pub fn set_timerfd_release(release: fn(u32)) {
    TIMERFD_RELEASE.store(release as usize, core::sync::atomic::Ordering::Release);
}

/// The function that frees a signalfd when the last descriptor of it closes (0 until
/// `set_signalfd_release`).
static SIGNALFD_RELEASE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Names the function that frees the signalfd `id` of a `Target::Signalfd`.
pub fn set_signalfd_release(release: fn(u32)) {
    SIGNALFD_RELEASE.store(release as usize, core::sync::atomic::Ordering::Release);
}

/// The function that tells a descriptor of the windows closed (0 until `set_windows_release`).
static WINDOWS_RELEASE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Names the function that counts a description of `Target::Windows` closed.
pub fn set_windows_release(release: fn()) {
    WINDOWS_RELEASE.store(release as usize, core::sync::atomic::Ordering::Release);
}

fn release_windows() {
    let hook = WINDOWS_RELEASE.load(core::sync::atomic::Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only `set_windows_release` stores a value, a `fn()`.
        let hook: fn() = unsafe { core::mem::transmute::<usize, fn()>(hook) };
        hook();
    }
}

fn release_signalfd(id: u32) {
    let hook = SIGNALFD_RELEASE.load(core::sync::atomic::Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only `set_signalfd_release` stores a value, a `fn(u32)`.
        let hook: fn(u32) = unsafe { core::mem::transmute::<usize, fn(u32)>(hook) };
        hook(id);
    }
}

fn release_timerfd(id: u32) {
    let hook = TIMERFD_RELEASE.load(core::sync::atomic::Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only `set_timerfd_release` stores a value, a `fn(u32)`.
        let hook: fn(u32) = unsafe { core::mem::transmute::<usize, fn(u32)>(hook) };
        hook(id);
    }
}

/// The function that closes a `Target::Net` description in the network
/// service when its last descriptor closes (0 until `set_net_release`).
static NET_RELEASE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Names the function that closes the description `id` of a `Target::Net`:
/// the session with the network service lives in the ABI layer
/// (`posix_abi::net`); the transport holds no handle of it.
pub fn set_net_release(release: fn(u32)) {
    NET_RELEASE.store(release as usize, core::sync::atomic::Ordering::Release);
}

fn release_net(id: u32) {
    let hook = NET_RELEASE.load(core::sync::atomic::Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only `set_net_release` stores a value, a `fn(u32)`.
        let hook: fn(u32) = unsafe { core::mem::transmute::<usize, fn(u32)>(hook) };
        hook(id);
    }
}

/// The function that closes a `Target::Data` description in the data file service when its last
/// descriptor closes (0 until `set_data_release`).
static DATA_RELEASE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Names the function that closes the description `handle` of a `Target::Data`: the session with
/// the service lives in the ABI layer (`posix_abi::data`); the transport holds no handle of it.
/// Its error is the error of the last sync of the file, which `close` reports.
pub fn set_data_release(release: fn(u32) -> Result<(), FsError>) {
    DATA_RELEASE.store(release as usize, core::sync::atomic::Ordering::Release);
}

/// The function that closes a `Target::Layer` description in the layer service when its last
/// descriptor closes (0 until `set_layer_release`).
static LAYER_RELEASE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

static SEND_AGAIN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Names the function asked when a signal takes back a request of a pipe or of a terminal: it
/// lets the signal in where the caller sends a release, and says whether to send again.
pub fn set_send_again(again: fn() -> bool) {
    SEND_AGAIN.store(again as usize, core::sync::atomic::Ordering::Release);
}

fn send_again() -> bool {
    let hook = SEND_AGAIN.load(core::sync::atomic::Ordering::Acquire);
    // SAFETY: only `set_send_again` stores a value, a `fn() -> bool`.
    hook == 0 || unsafe { core::mem::transmute::<usize, fn() -> bool>(hook) }()
}

/// Names the function that closes the description `handle` of a `Target::Layer`: the session with
/// the service lives in the ABI layer (`posix_abi::layer`); the transport holds no handle of it.
pub fn set_layer_release(release: fn(u32)) {
    LAYER_RELEASE.store(release as usize, core::sync::atomic::Ordering::Release);
}

fn release_layer(handle: u32) {
    let hook = LAYER_RELEASE.load(core::sync::atomic::Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only `set_layer_release` stores a value, a `fn(u32)`.
        let hook: fn(u32) = unsafe { core::mem::transmute::<usize, fn(u32)>(hook) };
        hook(handle);
    }
}

fn release_data(handle: u32) -> Result<(), FsError> {
    let hook = DATA_RELEASE.load(core::sync::atomic::Ordering::Acquire);
    if hook == 0 {
        return Ok(());
    }
    // SAFETY: only `set_data_release` stores a value, a `fn(u32) -> Result<(), FsError>`.
    let hook: fn(u32) -> Result<(), FsError> = unsafe { core::mem::transmute(hook) };
    hook(handle)
}

/// The name `ttyname` gives the terminal `terminal`.
pub fn terminal_path(terminal: u32) -> Option<&'static str> {
    (terminal == proto_tty::CONSOLE).then_some("/dev/console")
}

/// What the layer above does when the last descriptor of a description of the file service goes
/// (the copies of its files, `posix_abi::filecache`). Set once at start.
static RAM_CLOSED: core::sync::atomic::AtomicPtr<()> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Sets the function the release of a description of the file service calls first.
pub fn set_ram_closed(hook: fn(RamTarget)) {
    RAM_CLOSED.store(hook as *mut (), core::sync::atomic::Ordering::Release);
}

fn ram_closed(target: RamTarget) {
    let hook = RAM_CLOSED.load(core::sync::atomic::Ordering::Acquire);
    if !hook.is_null() {
        // SAFETY: the pointer is null or a `fn(RamTarget)` that `set_ram_closed` stored.
        let hook = unsafe { core::mem::transmute::<*mut (), fn(RamTarget)>(hook) };
        hook(target);
    }
}

/// One process's file state, mutated by one owner: the table of
/// descriptors and the current directory. The requests to the services go
/// through the `Transport`, which needs no owner: the owner snapshots a
/// descriptor's target and holds it (`hold`), lets go of its lock, and the
/// request runs outside it (spec 2, 3.4; 5c). Duplication keeps the same
/// service descriptor, hence the same offset and file access mode.
pub struct PosixFs {
    files: Files,
    /// The session with the pipe service, when the process has one.
    pipes: Option<Handle<Channel>>,
    /// The session with the terminal service, when the process has one:
    /// the console's input, output and error go there (5f).
    terminal: Option<Handle<Channel>>,
    paths: PathState,
    descriptors: Descriptors,
    /// What the process knows about its record locks (`closing`).
    record_locks: closing::RecordLocks,
    releases: release::Releases,
}

/// The table of descriptors: `HOLDS_MAX` numbers in place, the rest in pages.
type Descriptors =
    Table<Target, HOLDS_MAX, open::Recovery, (), control::Recovery, DESCRIPTOR_PAGES>;

const _: () = assert!(core::mem::size_of::<PosixFs>() <= 28672);
const _: () = assert!(
    core::mem::size_of::<posix_fd::EntryPage<Target, HOLDS_MAX>>() <= DESCRIPTOR_PAGE_BYTES
);

// Typed control receipts retain their complete immutable source and outcome.
const _: () = assert!(core::mem::size_of::<control::Recovery>() == 120);
const _: () = assert!(core::mem::size_of::<Descriptors>() <= 24576);

/// The startup descriptors whose numbers lie beyond the table's own: they wait
/// for the pages of the table (`PosixFs::add_page`), which need the heap.
pub struct Late {
    items: [Option<(u32, Target)>; INHERITED_MAX],
}

impl Late {
    pub const fn new() -> Self {
        Self {
            items: [None; INHERITED_MAX],
        }
    }

    /// The numbers and what they name.
    pub fn iter(&self) -> impl Iterator<Item = (u32, Target)> + '_ {
        self.items.iter().flatten().copied()
    }
}

impl Default for Late {
    fn default() -> Self {
        Self::new()
    }
}

/// Owned startup transports, prepared before the pinned descriptor table exists.
pub struct StartupFiles {
    files: Files,
    pipes: Option<Handle<Channel>>,
    terminal: Option<Handle<Channel>>,
}

impl StartupFiles {
    pub fn connect(parent: &Handle<Channel>, uart: bool) -> Result<Self, FsError> {
        let files = if uart {
            Files::connect_with_uart(parent)
        } else {
            Files::connect(parent)
        }
        .map_err(FsError::from)?;
        Ok(Self {
            files,
            pipes: rt::service::connect(parent, "pipe").ok(),
            terminal: None,
        })
    }

    pub fn from_sessions(
        files: Handle<Channel>,
        uart: Option<Handle<Channel>>,
        pipes: Option<Handle<Channel>>,
        terminal: Option<Handle<Channel>>,
    ) -> Self {
        Self {
            files: Files::from_sessions(files, uart),
            pipes,
            terminal,
        }
    }

    pub fn set_terminal(&mut self, terminal: Option<Handle<Channel>>) {
        self.terminal = terminal;
    }

    pub fn bind(&self, identity: &Handle<Channel>) -> Result<(), FsError> {
        self.files.bind(identity).map_err(FsError::from)
    }
}

/// The transports of a process's files, borrowed from its PosixFs, which
/// stays alive while a transport is used: what a request needs outside
/// the owner's lock.
#[derive(Clone, Copy)]
pub struct Transport(View, Option<rt::abi::Handle>, Option<rt::abi::Handle>);

/// A path the owner resolved against its current directory, for a
/// request outside its lock.
pub struct Resolved {
    bytes: [u8; MAX_PATH + 1],
    len: usize,
    /// The path the caller gave ends with a slash: a directory is meant.
    pub trailing_slash: bool,
}

impl Resolved {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
    pub fn as_str(&self) -> Result<&str, FsError> {
        core::str::from_utf8(&self.bytes[..self.len]).map_err(|_| FsError::UnsupportedEncoding)
    }
}

/// A prepared read. RAM data is already serialized through the file owner;
/// console waiting runs on the client while PosixFs retains the transport.
pub struct PreparedRead(ReadState);

// Fixed stack storage keeps reads usable before process allocation is initialized.
#[allow(clippy::large_enum_variant)]
enum ReadState {
    Data(usize, [u8; MAX_READ]),
    Input(rt::fs::Input, usize),
}

impl PreparedRead {
    /// The non-owning console route, retained by this process's file owner.
    pub fn input(&self) -> Option<(rt::fs::Input, usize)> {
        match &self.0 {
            ReadState::Input(input, extent) => Some((*input, *extent)),
            ReadState::Data(..) => None,
        }
    }

    pub fn complete(self) -> Result<(usize, [u8; MAX_READ]), FsError> {
        match self.0 {
            ReadState::Data(length, bytes) => Ok((length, bytes)),
            ReadState::Input(input, extent) => {
                let mut bytes = [0; MAX_READ];
                let length = input.read(&mut bytes[..extent]).map_err(FsError::from)?;
                Ok((length, bytes))
            }
        }
    }
}

/// The node information of the console's descriptors.
const CONSOLE_INFO: NodeInfo = NodeInfo {
    kind: 3,
    permissions: 0o620,
    device: 2,
    special_device: 1,
    inode: 1,
    links: 1,
    uid: 0,
    gid: 0,
    size: 0,
    block_size: 1024,
    blocks: 0,
    access_time: proto_fs::Timestamp::ZERO,
    modify_time: proto_fs::Timestamp::ZERO,
    change_time: proto_fs::Timestamp::ZERO,
};

/// The answer of a READ_FD_INTO as `Transport::read_into` gives it: the count, None when the
/// means of the transfer failed (the read goes by messages), an error when the answer is about
/// the file or the call was interrupted.
fn classify_read_into(answer: Result<usize, Status>) -> Result<Option<usize>, FsError> {
    match answer {
        Ok(n) => Ok(Some(n)),
        Err(Status::Kernel(rt::abi::Error::Interrupted)) => Err(FsError::Interrupted),
        Err(Status::Kernel(_) | Status::UnknownMethod | Status::BadVersion | Status::BadSize) => {
            Ok(None)
        }
        Err(status) => Err(FsError::from(status)),
    }
}

impl Transport {
    /// Borrow the existing file session for paid client phases.
    pub fn files(&self) -> ManuallyDrop<Files> {
        self.0.files()
    }

    /// The session with the pipe service: BadFileDescriptor without one.
    pub fn pipes(&self) -> Result<ManuallyDrop<Handle<Channel>>, FsError> {
        self.1
            .map(Handle::borrowed)
            .ok_or(FsError::BadFileDescriptor)
    }

    /// The session with the terminal service, when the process has one.
    pub fn terminal(&self) -> Option<ManuallyDrop<Handle<Channel>>> {
        self.2.map(Handle::borrowed)
    }

    /// Close of the service's description `fd` that the table handed back.
    /// The console's targets take no frame of the requests: the probes of
    /// requests before the heap run it on a small stack.
    pub fn release(&self, target: Option<Target>) -> Result<(), FsError> {
        match target {
            Some(Target::Ram(fd) | Target::Random(fd)) => {
                layer::unmark_ram(fd.fd());
                ram_closed(fd);
                self.close_file(fd)
            }
            // A memfd that mappings of the process show stays in the service until the last of
            // them goes (the layer closes it then, `close_held_memfd`).
            Some(Target::Pipe(end)) if proto_pipe::memfd::is_memfd(end) && memfd_held(end) => {
                Ok(())
            }
            Some(Target::Pipe(end)) => self.close_pipe(end),
            Some(Target::Fifo(pair)) => {
                match self.pipe_endpoint_call(proto_pipe::Method::Close, pair.endpoint(), None) {
                    Ok(_) | Err(FsError::BadFileDescriptor) => {}
                    Err(error) => return Err(error),
                }
                self.close_file(pair.ram())
            }
            Some(Target::Tty(id)) => self.close_terminal(id),
            Some(Target::Proc(id)) => {
                release_proc(id);
                Ok(())
            }
            Some(Target::Net(net)) => {
                release_net(net.description);
                Ok(())
            }
            Some(Target::Epoll(id)) => {
                release_epoll(id);
                Ok(())
            }
            Some(Target::Timerfd(id)) => {
                release_timerfd(id);
                Ok(())
            }
            Some(Target::Signalfd(id)) => {
                release_signalfd(id);
                Ok(())
            }
            Some(Target::Windows) => {
                release_windows();
                Ok(())
            }
            Some(Target::Data(data)) => release_data(data.handle),
            Some(Target::Layer(layer)) => {
                release_layer(layer.handle);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn close_terminal(&self, id: u32) -> Result<(), FsError> {
        let mut request = proto_wire::Writer::new();
        proto_tty::description(proto_tty::Method::Close, id, None, &mut request)
            .map_err(FsError::from)?;
        let terminal = self.terminal().ok_or(FsError::BadFileDescriptor)?;
        let reply = loop {
            match rt::sys::send(&terminal, request.as_bytes()) {
                Err(rt::abi::Error::Interrupted) if send_again() => continue,
                Err(rt::abi::Error::Interrupted) => return Err(FsError::Interrupted),
                result => break result.map_err(|_| FsError::Io)?,
            }
        };
        let mut buffer = [0; rt::abi::MESSAGE_MAX];
        let code = proto_wire::Reader::new(reply.bytes(&mut buffer))
            .u32()
            .map_err(FsError::from)?;
        match code {
            0 => Ok(()),
            proto_tty::BAD_DESCRIPTION => Err(FsError::BadFileDescriptor),
            _ => Err(FsError::Io),
        }
    }

    #[inline(never)]
    fn close_file(&self, fd: RamTarget) -> Result<(), FsError> {
        self.files()
            .close_exact(fd.prepared())
            .map(|_| ())
            .map_err(FsError::from)
    }

    /// The close of the memfd `end` that mappings held after its last descriptor went.
    #[inline(never)]
    pub fn close_held_memfd(&self, end: u32) -> Result<(), FsError> {
        self.close_pipe(end)
    }

    #[inline(never)]
    fn close_pipe(&self, end: u32) -> Result<(), FsError> {
        self.pipe_call(proto_pipe::Method::Close, end, None)
            .map(drop)
    }

    /// A request of one end of a pipe (CLOSE, GET_FLAGS, SET_FLAGS, STAT)
    /// and the words of its reply after the status. Its buffers stay out
    /// of the frames of its callers (`release` runs on small stacks too).
    #[inline(never)]
    pub fn pipe_call(
        &self,
        method: proto_pipe::Method,
        end: u32,
        word: Option<u32>,
    ) -> Result<[u32; 2], FsError> {
        self.pipe_endpoint_call(method, proto_pipe::Endpoint::anonymous(end), word)
    }

    pub fn pipe_endpoint_call(
        &self,
        method: proto_pipe::Method,
        end: proto_pipe::Endpoint,
        word: Option<u32>,
    ) -> Result<[u32; 2], FsError> {
        let mut w = proto_wire::Writer::new();
        method.header().write(&mut w).map_err(|_| FsError::Io)?;
        end.write(&mut w).map_err(|_| FsError::Io)?;
        if let Some(word) = word {
            w.u32(word).map_err(|_| FsError::Io)?;
        }
        self.pipe_send(w.as_bytes())
    }

    /// A request to the pipe service and up to two words of its reply.
    #[inline(never)]
    fn pipe_send(&self, request: &[u8]) -> Result<[u32; 2], FsError> {
        let pipes = self.pipes()?;
        let reply = loop {
            match rt::sys::send(&pipes, request) {
                Err(rt::abi::Error::Interrupted) if send_again() => continue,
                Err(rt::abi::Error::Interrupted) => return Err(FsError::Interrupted),
                other => break other.map_err(|_| FsError::Io)?,
            }
        };
        let mut buffer = [0; rt::abi::MESSAGE_MAX];
        let mut r = proto_wire::Reader::new(reply.bytes(&mut buffer));
        match Status::from_code(r.u32().map_err(|_| FsError::Io)?) {
            Status::Ok => Ok([r.u32().unwrap_or(0), r.u32().unwrap_or(0)]),
            status => Err(pipe_error(status)),
        }
    }

    /// CREATE: a new pipe, its read end and its write end.
    pub fn pipe_create(&self, nonblock: bool) -> Result<(u32, u32), FsError> {
        let mut w = proto_wire::Writer::new();
        proto_pipe::Method::Create
            .header()
            .write(&mut w)
            .and_then(|()| w.u32(if nonblock { proto_pipe::NONBLOCK } else { 0 }))
            .map_err(|_| FsError::Io)?;
        let [read, write] = self.pipe_send(w.as_bytes())?;
        Ok((read, write))
    }

    /// EVENTFD_CREATE: a new eventfd with the counter `initial`, its description number.
    pub fn event_create(
        &self,
        initial: u32,
        semaphore: bool,
        nonblock: bool,
    ) -> Result<u32, FsError> {
        let mut w = proto_wire::Writer::new();
        let flags = if nonblock { proto_pipe::NONBLOCK } else { 0 }
            | if semaphore {
                proto_pipe::event::SEMAPHORE
            } else {
                0
            };
        proto_pipe::Method::EventfdCreate
            .header()
            .write(&mut w)
            .and_then(|()| w.u32(initial))
            .and_then(|()| w.u32(flags))
            .map_err(|_| FsError::Io)?;
        let [id, _] = self.pipe_send(w.as_bytes())?;
        Ok(id)
    }

    /// Capture the complete held outcome before the descriptor becomes public.
    pub fn opened_target(held: rt::fs::PreparedOpen, access: u32) -> Result<Target, FsError> {
        if access > proto_fs::READ_WRITE {
            return Err(FsError::InvalidArgument);
        }
        let exact = RamTarget::from_prepared(held)?;
        Ok(if held.random && access != proto_fs::WRITE_ONLY {
            Target::Random(exact)
        } else {
            Target::Ram(exact)
        })
    }

    /// Classify an exact retained backend before its local publication.
    /// The native Finish already made its descriptor available to InfoFd.
    pub fn capture_opened_target(
        &self,
        held: rt::fs::PreparedOpen,
        access: u32,
    ) -> Result<Target, FsError> {
        let target = Self::opened_target(held, access)?;
        let kind = FileKind::from_wire(self.descriptor_information(target)?.kind)?;
        Ok(match target {
            Target::Ram(exact) => Target::Ram(exact.with_kind(kind)),
            Target::Random(exact) => Target::Random(exact.with_kind(kind)),
            _ => unreachable!("an opened RAM backend"),
        })
    }

    /// The console's input route of the process.
    pub fn input(&self) -> rt::fs::Input {
        self.files().input()
    }

    pub fn prepare_read(&self, target: Target, count: usize) -> Result<PreparedRead, FsError> {
        let extent = count.min(MAX_READ);
        if matches!(target, Target::Input) && extent != 0 {
            return Ok(PreparedRead(ReadState::Input(self.input(), extent)));
        }
        let mut bytes = [0; MAX_READ];
        let length = self.read(target, &mut bytes[..extent])?;
        Ok(PreparedRead(ReadState::Data(length, bytes)))
    }

    pub fn read(&self, target: Target, out: &mut [u8]) -> Result<usize, FsError> {
        let fd = match target {
            Target::Input => 0,
            Target::Ram(fd) => fd.fd(),
            _ => return Err(FsError::BadFileDescriptor),
        };
        self.files().read(fd, out).map_err(FsError::from)
    }

    /// pread of the service's description `fd`.
    pub fn read_at(&self, fd: u32, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        self.files().read_at(fd, offset, out).map_err(FsError::from)
    }

    /// SNAPSHOT_FD of the service's description `fd`. None when the service does not know the
    /// method or answers it in a way this layer does not read: the description is then read
    /// as before. An answer about the file and an interruption are errors.
    pub fn snapshot(&self, fd: u32) -> Result<Option<proto_fs::SnapshotReply>, FsError> {
        match self.files().snapshot(fd) {
            Ok(reply) => Ok(Some(reply)),
            Err(Status::Kernel(rt::abi::Error::Interrupted)) => Err(FsError::Interrupted),
            Err(
                Status::Kernel(_) | Status::UnknownMethod | Status::BadVersion | Status::BadSize,
            ) => Ok(None),
            Err(status) => Err(FsError::from(status)),
        }
    }

    /// READ_FD_INTO (READ_AT_FD_INTO with `offset`) of the service's description `fd`: up to
    /// `count` bytes, `proto_fs::READ_PORTION` at most, into `memory` from `place`, one step of
    /// the service (see `rt::fs::Files::read_into`). None when the means of the transfer
    /// failed (a copy of the object cannot be made, the service cannot map it, or it does not
    /// know the method): the read then goes by messages, which need none of them. An answer
    /// about the file (a bad descriptor, a directory) and an interruption are errors.
    pub fn read_into(
        &self,
        fd: u32,
        offset: Option<u64>,
        count: usize,
        memory: &Handle<rt::handle::Memory>,
        place: u64,
    ) -> Result<Option<usize>, FsError> {
        classify_read_into(self.files().read_into(fd, offset, count, memory, place))
    }

    /// pwrite of the service's description `fd`.
    pub fn write_at(&self, fd: u32, offset: u64, bytes: &[u8]) -> Result<usize, FsError> {
        self.files()
            .write_at(fd, offset, bytes)
            .map_err(FsError::from)
    }

    pub fn write(&self, target: Target, bytes: &[u8]) -> Result<usize, FsError> {
        let fd = match target {
            Target::Output => 1,
            Target::Error => 2,
            Target::Ram(fd) | Target::Random(fd) => fd.fd(),
            _ => return Err(FsError::BadFileDescriptor),
        };
        self.files().write(fd, bytes).map_err(FsError::from)
    }

    pub fn lseek(&self, target: Target, offset: i64, origin: SeekFrom) -> Result<i64, FsError> {
        match target {
            Target::Ram(fd) | Target::Random(fd) => self
                .files()
                .seek_from(fd.fd(), offset, origin)
                .map_err(FsError::from),
            _ => Err(FsError::NotSeekable),
        }
    }

    fn terminal_information(&self, id: u32, physical: Option<u32>) -> Result<NodeInfo, FsError> {
        let mut w = proto_wire::Writer::new();
        proto_tty::Method::Stat
            .header()
            .write(&mut w)
            .map_err(FsError::from)?;
        w.u32(id).map_err(FsError::from)?;
        if let Some(terminal) = physical {
            w.u32(terminal).map_err(FsError::from)?;
        }
        let channel = self.terminal().ok_or(FsError::BadFileDescriptor)?;
        let reply = loop {
            match rt::sys::send(&channel, w.as_bytes()) {
                Err(rt::abi::Error::Interrupted) => continue,
                result => break result.map_err(|_| FsError::Io)?,
            }
        };
        let mut buffer = [0; rt::abi::MESSAGE_MAX];
        let bytes = reply.bytes(&mut buffer);
        let mut r = proto_wire::Reader::new(bytes);
        match r.u32().map_err(FsError::from)? {
            0 => {}
            proto_tty::BAD_DESCRIPTION => return Err(FsError::BadFileDescriptor),
            proto_tty::NO_ENTRY => return Err(FsError::NoEntry),
            _ => return Err(FsError::Io),
        }
        let info =
            proto_tty::Stat::read(proto_wire::Reader::new(&bytes[4..])).map_err(FsError::from)?;
        Ok(NodeInfo {
            kind: 3,
            uid: info.uid,
            gid: info.gid,
            permissions: info.mode & 0o7777,
            device: 4,
            special_device: u64::from(info.terminal) + (u64::from(info.side) << 32),
            inode: u64::from(info.terminal) + 1,
            ..CONSOLE_INFO
        })
    }

    pub fn descriptor_information(&self, target: Target) -> Result<NodeInfo, FsError> {
        match target {
            Target::Fifo(target) => self
                .files()
                .descriptor_information(target.ram().fd())
                .map_err(FsError::from),
            Target::Ram(fd) | Target::Random(fd) => self
                .files()
                .descriptor_information(fd.fd())
                .map_err(FsError::from),
            Target::Tty(id) => self.terminal_information(id, None),
            Target::Pipe(end) if proto_pipe::memfd::is_memfd(end) => {
                // A memfd is a regular file of no directory: its mode is open to all, it has no
                // link, and its size is what the service keeps.
                let [slot, size] = self.pipe_call(proto_pipe::Method::Stat, end, None)?;
                Ok(NodeInfo {
                    kind: 2,
                    permissions: 0o777,
                    device: 3,
                    special_device: 0,
                    inode: u64::from(slot) + 1,
                    links: 0,
                    size: u64::from(size),
                    block_size: 4096,
                    blocks: u64::from(size).div_ceil(4096) * 8,
                    ..CONSOLE_INFO
                })
            }
            Target::Pipe(end) => {
                let [pipe, _] = self.pipe_call(proto_pipe::Method::Stat, end, None)?;
                Ok(NodeInfo {
                    // The numbers of passes (`PASS` and above) are never a held end, and an eventfd
                    // has no file behind it.
                    kind: if end >= proto_pipe::sock::PASS {
                        FIFO
                    } else if end & proto_pipe::sock::SOCK_END != 0 {
                        SOCKET
                    } else if end & proto_pipe::event::EVENT_END != 0 {
                        ANON
                    } else {
                        FIFO
                    },
                    permissions: 0o600,
                    device: 3,
                    special_device: 0,
                    inode: u64::from(pipe) + 1,
                    links: 1,
                    size: 0,
                    block_size: proto_pipe::CAPACITY as u32,
                    ..CONSOLE_INFO
                })
            }
            Target::Net(NetTarget { description, .. }) => Ok(NodeInfo {
                kind: SOCKET,
                permissions: 0o600,
                device: 6,
                special_device: 0,
                inode: proto_net::sockets::slot(description) as u64 + 1,
                links: 1,
                size: 0,
                block_size: 16_384,
                ..CONSOLE_INFO
            }),
            Target::Epoll(id) => Ok(NodeInfo {
                kind: ANON,
                permissions: 0o600,
                device: 7,
                special_device: 0,
                inode: u64::from(id) + 1,
                links: 1,
                size: 0,
                block_size: 4096,
                ..CONSOLE_INFO
            }),
            Target::Timerfd(id) => Ok(NodeInfo {
                kind: ANON,
                permissions: 0o600,
                device: 7,
                special_device: 0,
                inode: u64::from(id) + 1 + (1 << 32),
                links: 1,
                size: 0,
                block_size: 4096,
                ..CONSOLE_INFO
            }),
            Target::Windows => Ok(NodeInfo {
                kind: ANON,
                permissions: 0o600,
                device: 7,
                special_device: 0,
                inode: 1 + (3 << 32),
                links: 1,
                size: 0,
                block_size: 4096,
                ..CONSOLE_INFO
            }),
            Target::Signalfd(id) => Ok(NodeInfo {
                kind: ANON,
                permissions: 0o600,
                device: 7,
                special_device: 0,
                inode: u64::from(id) + 1 + (2 << 32),
                links: 1,
                size: 0,
                block_size: 4096,
                ..CONSOLE_INFO
            }),
            // Unnamed console transport; richer terminal metadata comes with
            // the terminal service and its namespace entry.
            _ => Ok(CONSOLE_INFO),
        }
    }

    /// The open flags of the description of a file of the RAM service: the
    /// access mode and `APPEND` (F_GETFL).
    pub fn ram_open_flags(&self, target: Target) -> Result<u32, FsError> {
        let ram = target.ram_target().ok_or(FsError::BadFileDescriptor)?;
        let files = self.0.files();
        files
            .capture_description(ram.fd())
            .map(|captured| captured.flags)
            .map_err(FsError::from)
    }

    pub fn fstat(&self, target: Target) -> Result<Metadata, FsError> {
        let info = self.descriptor_information(target)?;
        Ok(Metadata {
            kind: FileKind::from_wire(info.kind)?,
            size: u32::try_from(info.size).map_err(|_| FsError::OffsetOverflow)?,
        })
    }

    /// The terminal a descriptor's `target` is: the console's standard
    /// descriptors when the process has a session with the terminal
    /// service, and the terminals opened by name; None for the rest.
    pub fn terminal_number(&self, target: Target) -> Option<u32> {
        match target {
            Target::Tty(number) => Some(number),
            Target::Input | Target::Output | Target::Error if self.terminal().is_some() => {
                Some(proto_tty::CONSOLE)
            }
            _ => None,
        }
    }

    /// A virtual terminal leaf whose parent the RAM service resolved by inode.
    /// Parent search includes dot components and links under the actual identity.
    pub fn terminal_open(&self, path: &Resolved) -> Result<Option<(u32, u32)>, FsError> {
        self.terminal_leaf(None, path.as_bytes(), path.trailing_slash)
    }

    /// The same for a path that starts at a descriptor of the session: `base`
    /// is that descriptor and the generation of its description, None for a
    /// path from the root. A path with a slash in the end names a directory,
    /// which a virtual leaf is not: `trailing_slash` makes that ENOTDIR.
    pub fn terminal_leaf(
        &self,
        base: Option<(u32, u64)>,
        bytes: &[u8],
        trailing_slash: bool,
    ) -> Result<Option<(u32, u32)>, FsError> {
        if self.terminal().is_none() {
            return Ok(None);
        }
        let mut end = bytes.len();
        while end > 0 && bytes[end - 1] == b'/' {
            end -= 1;
        }
        // The slash before the leaf. A path from a descriptor may have none:
        // its parent is the descriptor's directory itself.
        let slash = match bytes[..end].iter().rposition(|&b| b == b'/') {
            Some(slash) => Some(slash),
            None if base.is_some() => None,
            None => return Ok(None),
        };
        let leaf = &bytes[slash.map_or(0, |slash| slash + 1)..end];
        let (named, parent): ((u32, u32), &[u8]) = match leaf {
            b"console" => ((proto_tty::OPEN_CONSOLE, 0), b"/dev/."),
            b"tty" => ((proto_tty::OPEN_CONTROLLING, 0), b"/dev/."),
            b"ptmx" => ((proto_tty::OPEN_MASTER, 0), b"/dev/."),
            _ => match core::str::from_utf8(leaf)
                .ok()
                .and_then(|n| n.parse::<u32>().ok())
            {
                Some(n) => ((proto_tty::OPEN_SLAVE, n), b"/dev/pts/."),
                None => return Ok(None),
            },
        };
        let mut directory = [0; MAX_PATH + 2];
        let length = match slash {
            Some(slash) => {
                directory[..slash].copy_from_slice(&bytes[..slash]);
                directory[slash..slash + 2].copy_from_slice(b"/.");
                slash + 2
            }
            None => {
                directory[0] = b'.';
                1
            }
        };
        let (actual, parent) =
            match self
                .files()
                .node_information_from(base, &directory[..length], true)
            {
                Ok(actual) => (actual, parent),
                Err(Status::Unknown(proto_fs::NO_ENTRY))
                    if named.0 == proto_tty::OPEN_SLAVE
                        && base.is_none()
                        && slash.is_some_and(|slash| bytes[..slash].ends_with(b"/pts")) =>
                {
                    // The terminal service also mounts pts for boot profiles whose
                    // immutable RAM image contains only /dev. Resolve its real parent.
                    let mount = slash.unwrap_or(0) - 4;
                    directory[mount..mount + 2].copy_from_slice(b"/.");
                    (
                        self.files()
                            .node_information_bytes(&directory[..mount + 2])?,
                        b"/dev/.".as_slice(),
                    )
                }
                Err(error) => return Err(error.into()),
            };
        let expected = match self.files().node_information_bytes(parent) {
            Ok(info) => info,
            Err(Status::Unknown(proto_fs::NO_ENTRY)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if actual.kind != 1 || actual.device != expected.device || actual.inode != expected.inode {
            return Ok(None);
        }
        if trailing_slash {
            return Err(FsError::NotDirectory);
        }
        Ok(Some(named))
    }

    /// The node information of a virtual leaf `terminal_leaf` found.
    pub fn terminal_leaf_information(&self, kind: u32, number: u32) -> Result<NodeInfo, FsError> {
        match kind {
            proto_tty::OPEN_MASTER => {
                self.terminal_information(proto_tty::STAT_PATH, Some(proto_tty::STAT_PATH))
            }
            proto_tty::OPEN_SLAVE => self.terminal_information(
                proto_tty::STAT_PATH,
                Some(number.checked_add(1).ok_or(FsError::NoEntry)?),
            ),
            _ => Ok(CONSOLE_INFO),
        }
    }

    pub fn stat(&self, path: &Resolved) -> Result<Metadata, FsError> {
        if self.terminal_open(path)?.is_some() {
            return Ok(Metadata {
                kind: FileKind::Character,
                size: 0,
            });
        }
        let meta = self
            .files()
            .lookup_bytes(path.as_bytes())
            .map_err(FsError::from)?;
        let kind = FileKind::from_wire(meta.kind)?;
        if path.trailing_slash && kind == FileKind::Regular {
            return Err(FsError::NotDirectory);
        }
        Ok(Metadata {
            kind,
            size: meta.size,
        })
    }

    pub fn stat_information(&self, path: &Resolved) -> Result<NodeInfo, FsError> {
        if let Some((kind, number)) = self.terminal_open(path)? {
            return self.terminal_leaf_information(kind, number);
        }
        let info = self
            .files()
            .node_information_bytes(path.as_bytes())
            .map_err(FsError::from)?;
        if path.trailing_slash && FileKind::from_wire(info.kind)? != FileKind::Directory {
            return Err(FsError::NotDirectory);
        }
        Ok(info)
    }

    pub fn readdir(&self, target: Target, out: &mut [u8]) -> Result<Option<DirEntry>, FsError> {
        match target {
            Target::Ram(fd) => self
                .files()
                .read_dir_fd(fd.fd(), out)
                .map_err(FsError::from)?
                .map(|(name_len, kind, inode)| {
                    Ok(DirEntry {
                        inode,
                        kind: FileKind::from_wire(kind)?,
                        name_len,
                    })
                })
                .transpose(),
            _ => Err(FsError::NotDirectory),
        }
    }
}

/// A descriptor a process starts with, from its parent's table (spec 2,
/// 3.2): its number, what it names, and the service's number of the
/// description for a file of the service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Inherited {
    pub fd: u32,
    pub target: InheritedTarget,
}

/// Loader names carry raw RAM numbers until bound startup normalization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InheritedTarget {
    Ready(Target),
    RawRam { fd: u32, random_hint: bool },
}

/// The errno-like error of a refusal of the pipe service.
pub fn pipe_error(status: Status) -> FsError {
    match status.code() {
        proto_pipe::BAD_FD => FsError::BadFileDescriptor,
        proto_pipe::AGAIN => FsError::Again,
        proto_pipe::BROKEN => FsError::Broken,
        proto_pipe::NFILE => FsError::TooManyInSystem,
        proto_pipe::MFILE => FsError::TooManyOpenFiles,
        proto_pipe::INVALID => FsError::InvalidArgument,
        _ => match status {
            Status::Kernel(rt::abi::Error::LimitReached) => FsError::Again,
            Status::Kernel(rt::abi::Error::Interrupted) => FsError::Interrupted,
            _ => FsError::Io,
        },
    }
}

impl PosixFs {
    /// Initialize the process table directly in its permanent allocation.
    /// Errors consume startup transports before any destination field is written.
    ///
    /// # Safety
    /// `destination` names aligned, writable, uninitialized storage for Self.
    /// The caller owns it exclusively and pins its address through all records
    /// and waiters. Existing initialized resources require their own cleanup.
    #[inline(never)]
    pub unsafe fn initialize_at(
        destination: *mut Self,
        startup: StartupFiles,
        cwd: &[u8],
        inherited: Option<&[Inherited]>,
        secure: bool,
        late: &mut Late,
    ) -> Result<(), FsError> {
        let mut paths = PathState::new();
        if !cwd.is_empty() {
            paths.set_cwd(cwd)?;
        }
        if inherited.is_some_and(|list| list.len() > INHERITED_MAX) {
            return Err(FsError::InvalidArgument);
        }
        let mut occupied = [0u64; OPEN_MAX / 64];
        if let Some(list) = inherited {
            for item in list {
                let word = occupied
                    .get_mut(item.fd as usize / 64)
                    .ok_or(FsError::BadFileDescriptor)?;
                let bit = 1u64 << (item.fd % 64);
                if *word & bit != 0 {
                    return Err(FsError::InvalidArgument);
                }
                *word |= bit;
            }
        }
        let mut normalized = [None; INHERITED_MAX];
        let mut captured = [None; INHERITED_MAX];
        if let Some(list) = inherited {
            for (index, item) in list.iter().enumerate() {
                let ram_fd = |target| match target {
                    InheritedTarget::RawRam { fd, .. } => Some(fd),
                    InheritedTarget::Ready(target) => target.ram_target().map(|exact| exact.fd()),
                };
                let target = if let Some(fd) = ram_fd(item.target) {
                    let previous = list[..index]
                        .iter()
                        .position(|old| ram_fd(old.target) == Some(fd));
                    let info = if let Some(previous) = previous {
                        captured[previous].expect("previous RAM import normalized")
                    } else {
                        startup
                            .files
                            .capture_description(fd)
                            .map_err(FsError::from)?
                    };
                    let target = Transport(startup.files.view(), None, None)
                        .capture_opened_target(info.held, info.flags & 3)?;
                    let target = if let InheritedTarget::Ready(Target::Fifo(pair)) = item.target {
                        let actual = target.ram_target().ok_or(FsError::Io)?;
                        if actual != pair.ram() || actual.kind() != Ok(FileKind::Fifo) {
                            return Err(FsError::Io);
                        }
                        Transport(
                            startup.files.view(),
                            startup.pipes.as_ref().map(Handle::raw),
                            None,
                        )
                        .pipe_endpoint_call(
                            proto_pipe::Method::GetFlags,
                            pair.endpoint(),
                            None,
                        )?;
                        Target::Fifo(pair)
                    } else {
                        target
                    };
                    if let (
                        InheritedTarget::Ready(Target::Ram(previous) | Target::Random(previous)),
                        Target::Ram(current) | Target::Random(current),
                    ) = (item.target, target)
                        && let Ok(kind) = previous.kind()
                        && current.kind() != Ok(kind)
                    {
                        return Err(FsError::Io);
                    }
                    match item.target {
                        InheritedTarget::RawRam { random_hint, .. } => {
                            if matches!(target, Target::Random(_)) != random_hint {
                                return Err(FsError::Io);
                            }
                        }
                        InheritedTarget::Ready(expected) if expected != target => {
                            return Err(FsError::Io);
                        }
                        _ => {}
                    }
                    captured[index] = Some(info);
                    target
                } else {
                    let InheritedTarget::Ready(target) = item.target else {
                        unreachable!("raw RAM import has a numeric description");
                    };
                    target
                };
                normalized[index] = Some(target);
            }
        }
        let StartupFiles {
            files,
            pipes,
            terminal,
        } = startup;
        // Every field of `PosixFs` is written here by its name, but the table, which
        // builds itself in place: the pattern names them all, so a new field without a
        // value stops the build.
        macro_rules! write_fields {
            ($($field:ident: $value:expr,)+) => {{
                $(core::ptr::addr_of_mut!((*destination).$field).write($value);)+
                let _ = |PosixFs { descriptors: _, $($field: _),+ }: PosixFs| {};
            }};
        }
        // SAFETY: the caller supplies exclusive uninitialized storage; preflight
        // completed and every field receives its initial valid value here.
        unsafe {
            write_fields!(
                files: files,
                pipes: pipes,
                terminal: terminal,
                paths: paths,
                record_locks: closing::RecordLocks::new(),
                releases: release::Releases::new(),
            );
            Table::initialize_at(
                core::ptr::addr_of_mut!((*destination).descriptors),
                |target| matches!(target, Target::Tty(_)),
            );
        }
        // SAFETY: all fields are initialized; startup owns the only reference.
        let own = unsafe { &mut *destination };
        if let Some(list) = inherited {
            for (index, item) in list.iter().enumerate() {
                let target = normalized[index].expect("normalized import");
                // The numbers beyond the table wait for their pages, which
                // the layer can map once its heap exists.
                if item.fd as usize >= HOLDS_MAX {
                    late.items[index] = Some((item.fd, target));
                    continue;
                }
                own.descriptors
                    .place(item.fd, target, DescriptorFlags::default())
                    .expect("validated startup descriptor");
            }
        }
        if inherited.is_none() || secure {
            for (fd, target) in [(0, Target::Input), (1, Target::Output), (2, Target::Error)] {
                if occupied[fd as usize / 64] & (1 << (fd % 64)) == 0 {
                    own.descriptors
                        .place(fd, target, DescriptorFlags::default())
                        .expect("fresh standard descriptor");
                }
            }
        }
        Ok(())
    }

    /// The files of a program init started, through `parent`: the RAM
    /// files and, when init's table gives it one, a session with the pipe
    /// service.
    pub fn connect(parent: &Handle<Channel>) -> Result<Self, FsError> {
        let mut fs = Self::from_files(Files::connect(parent).map_err(FsError::from)?)?;
        fs.pipes = rt::service::connect(parent, "pipe").ok();
        Ok(fs)
    }

    pub fn connect_with_uart(parent: &Handle<Channel>) -> Result<Self, FsError> {
        let mut fs = Self::from_files(Files::connect_with_uart(parent).map_err(FsError::from)?)?;
        fs.pipes = rt::service::connect(parent, "pipe").ok();
        Ok(fs)
    }

    /// The session with the pipe service the program was given (its
    /// loader's start, the slot Pipes).
    pub fn set_pipes(&mut self, pipes: Option<Handle<Channel>>) {
        self.pipes = pipes;
    }

    /// The session with the terminal service the program was given (from
    /// init, or its loader's start, the slot Terminal): the console's
    /// targets go to it.
    pub fn set_terminal(&mut self, terminal: Option<Handle<Channel>>) {
        self.terminal = terminal;
    }

    /// The files through sessions the program was given (its loader's
    /// start, spec 2, 3.2), with `cwd` its current directory and the
    /// descriptors of `inherited` (the console's 0, 1 and 2 when None).
    /// With `secure`, the secure mode of a set-ID program, a free 0, 1 or
    /// 2 gets the console, so that no file the program opens becomes one
    /// of them.
    pub fn from_sessions(
        files: Handle<Channel>,
        uart: Option<Handle<Channel>>,
        cwd: &[u8],
        inherited: Option<&[Inherited]>,
        secure: bool,
    ) -> Result<Self, FsError> {
        let mut destination = core::mem::MaybeUninit::uninit();
        let startup = StartupFiles::from_sessions(files, uart, None, None);
        let mut late = Late::new();
        // SAFETY: this compatibility constructor owns fresh local storage until return.
        unsafe {
            Self::initialize_at(
                destination.as_mut_ptr(),
                startup,
                cwd,
                inherited,
                secure,
                &mut late,
            )?;
        }
        // The compatibility constructor has no pages to give.
        if late.items.iter().any(Option::is_some) {
            return Err(FsError::TooManyOpenFiles);
        }
        // SAFETY: initialize_at completed all fields.
        Ok(unsafe { destination.assume_init() })
    }

    /// The files of a forked child (spec 2, 3.2), whose table is a copy of
    /// its parent's: its own sessions `files`, `uart`, `pipes` and
    /// `terminal`, clones of its
    /// parent's that share the descriptions of the descriptors without
    /// FD_CLOFORK, in place of the parent's, which name nothing of the
    /// child's and go without a close; the descriptors with FD_CLOFORK go
    /// with no word to the service, which gave the child's session none of
    /// theirs, and so do the holds of the parent's requests.
    pub fn after_fork(
        &mut self,
        files: Handle<Channel>,
        uart: Option<Handle<Channel>>,
        pipes: Option<Handle<Channel>>,
        terminal: Option<Handle<Channel>>,
    ) {
        let parent = core::mem::replace(&mut self.files, Files::from_sessions(files, uart));
        core::mem::forget(parent);
        core::mem::forget(core::mem::replace(&mut self.pipes, pipes));
        core::mem::forget(core::mem::replace(&mut self.terminal, terminal));
        // The threads that were in a lock command do not exist in the child.
        self.lock_commands_forgotten();
        self.descriptors.discard_open_after_fork();
        while self.descriptors.abandon_hold().is_some() {}
        self.releases.clear();
        let mut closing = [false; OPEN_MAX];
        for (fd, _, flags) in self.descriptors.open() {
            closing[fd as usize] = flags.close_on_fork;
        }
        for (fd, close) in closing.iter().enumerate() {
            if *close && let Ok(Some(Target::Proc(id))) = self.descriptors.close(fd as u32) {
                release_proc(id);
            }
        }
    }

    /// The service's descriptions a forked child's session shares with
    /// its parent's: those of the descriptors without FD_CLOFORK, each
    /// once, into `out`; how many.
    /// Bound only subsequent allocations, preserving imported/open descriptors.
    pub fn set_nofile_limit(&mut self, limit: u64) {
        self.descriptors.set_allocation_limit(limit);
    }

    /// The service's descriptions a forked child's session shares with its parent's,
    /// those of the descriptors without FD_CLOFORK and of the pins of shared mappings,
    /// each once, a portion at a time: up to `RAM_PORTION` into `out` from where `cursor`
    /// stands, with how many and whether another portion follows. The first portion
    /// goes with CLONE_EXACT and the rest with CLONE_MORE. A description that two
    /// descriptors name through one number of the session (`dup`) is named once, in the
    /// first portion that reaches it, whatever portion the other descriptor lies in.
    pub fn kept_by_fork_from(
        &self,
        cursor: &mut RamKept,
        out: &mut [rt::fs::PreparedOpen; RAM_PORTION],
    ) -> Result<(usize, bool), FsError> {
        let mut count = 0;
        if !cursor.pins {
            for (fd, target, flags) in self.descriptors.open() {
                if fd < cursor.start || flags.close_on_fork {
                    continue;
                }
                let Some(n) = target.ram_target() else {
                    continue;
                };
                if cursor.seen(n.fd()) {
                    continue;
                }
                if count == out.len() {
                    cursor.start = fd;
                    return Ok((count, true));
                }
                cursor.mark(n.fd());
                out[count] = n.prepared();
                count += 1;
            }
            cursor.pins = true;
        }
        // The pins of shared mappings go with the memory, whatever the
        // flags of the descriptors that named them.
        for (place, target) in self.descriptors.pinned_all().enumerate() {
            if place < cursor.pin {
                continue;
            }
            let Some(n) = target.ram_target() else {
                continue;
            };
            if cursor.seen(n.fd()) {
                continue;
            }
            if count == out.len() {
                cursor.pin = place;
                return Ok((count, true));
            }
            cursor.mark(n.fd());
            out[count] = n.prepared();
            count += 1;
        }
        Ok((count, false))
    }

    /// A reference to the pin of the shared mapping of the file `key`, kept
    /// outside the numbers (see `Table::pin_or_retain`): the live pin of
    /// the file, or a new one of the description `fd` names. TooManyOpenFiles
    /// when all `MAP_PINS` are taken.
    pub fn pin_for_map(
        &mut self,
        fd: u32,
        key: u64,
        writes: bool,
    ) -> Result<(PinRef, bool), FsError> {
        match self.descriptors.get(fd)? {
            Target::Ram(_) => self
                .descriptors
                .pin_or_retain(fd, key, writes)
                .map_err(FsError::from),
            _ => Err(FsError::NotSupported),
        }
    }

    /// The pinned description, held for a request outside the owner's lock
    /// (as `hold`).
    pub fn hold_pin(&mut self, pin: PinRef) -> Result<Target, FsError> {
        self.descriptors.hold_pin(pin).map_err(FsError::from)
    }

    /// Gives back a reference of a pin: the description to release when
    /// it was the last and no descriptor, request or other pin keeps it. A
    /// reference to a pin that went does nothing.
    pub fn release_pin(&mut self, pin: PinRef) -> Option<Target> {
        self.descriptors.release_pin(pin)
    }

    /// Every RAM description retained by exec, including FD_CLOFORK. The
    /// pins of shared mappings are not among them: the new image has no
    /// mappings.
    pub fn kept_by_exec(
        &self,
        out: &mut [rt::fs::PreparedOpen; INHERITED_MAX],
    ) -> Result<usize, FsError> {
        let mut count = 0;
        for (_, target, _) in self.descriptors.open() {
            if let Some(n) = target.ram_target()
                && !out[..count].contains(&n.prepared())
            {
                *out.get_mut(count).ok_or(FsError::TooManyOpenFiles)? = n.prepared();
                count += 1;
            }
        }
        Ok(count)
    }

    /// The terminal descriptions retained by a forked child, each once.
    pub fn terminals_kept_by_fork(&self, out: &mut [u32; TTY_KEPT_MAX]) -> usize {
        let mut count = 0;
        for (_, target, flags) in self.descriptors.open() {
            if !flags.close_on_fork
                && let Target::Tty(id) = target
                && !out[..count].contains(&id)
            {
                out[count] = id;
                count += 1;
            }
        }
        count
    }

    /// Pipe ends retained by a forked child, each once.
    pub fn pipes_kept_by_fork(
        &self,
        out: &mut [proto_pipe::Endpoint; proto_pipe::HELD_MAX],
    ) -> usize {
        let mut count = 0;
        for (_, target, flags) in self.descriptors.open() {
            if let Some(n) = target.pipe_endpoint()
                && !flags.close_on_fork
                && !out[..count].contains(&n)
            {
                out[count] = n;
                count += 1;
            }
        }
        count
    }

    /// Whether any open descriptor names a socket of the network service.
    pub fn has_net(&self) -> bool {
        self.descriptors
            .open()
            .any(|(_, target, _)| matches!(target, Target::Net(_)))
    }

    /// Socket descriptions retained by a forked child, each once within a
    /// portion: up to 64 of those at or above the descriptor `start`, into
    /// `out`, with how many and the descriptor to go on from (None at the
    /// end). A description that two portions both name is named twice; the
    /// service takes it once.
    pub fn nets_kept_by_fork_from(
        &self,
        start: u32,
        out: &mut [u32; NETS_PORTION],
    ) -> (usize, Option<u32>) {
        let mut count = 0;
        for (fd, target, flags) in self.descriptors.open() {
            if fd < start || flags.close_on_fork {
                continue;
            }
            let Target::Net(net) = target else { continue };
            if out[..count].contains(&net.description) {
                continue;
            }
            if count == out.len() {
                return (count, Some(fd));
            }
            out[count] = net.description;
            count += 1;
        }
        (count, None)
    }

    /// The session with the RAM file service and the console's driver's,
    /// which a child gets clones of.
    /// Authenticate the file session before any operation can commit.
    pub fn bind(&self, identity: &Handle<Channel>) -> Result<(), FsError> {
        self.files.bind(identity).map_err(FsError::from)
    }

    pub fn sessions(&self) -> (&Handle<Channel>, Option<&Handle<Channel>>) {
        self.files.sessions()
    }

    /// The session with the pipe service, when the process has one.
    pub fn pipes(&self) -> Option<&Handle<Channel>> {
        self.pipes.as_ref()
    }

    /// The session with the terminal service, when the process has one.
    pub fn terminal(&self) -> Option<&Handle<Channel>> {
        self.terminal.as_ref()
    }

    fn from_files(files: Files) -> Result<Self, FsError> {
        let mut descriptors = Table::with_early_release(|target| matches!(target, Target::Tty(_)));
        for target in [Target::Input, Target::Output, Target::Error] {
            descriptors.insert(target, DescriptorFlags::default())?;
        }
        Ok(Self {
            files,
            pipes: None,
            terminal: None,
            paths: PathState::new(),
            descriptors,
            record_locks: closing::RecordLocks::new(),
            releases: release::Releases::new(),
        })
    }

    /// The transports, for a request outside the owner's lock.
    pub fn transport(&self) -> Transport {
        Transport(
            self.files.view(),
            self.pipes.as_ref().map(Handle::raw),
            self.terminal.as_ref().map(Handle::raw),
        )
    }

    pub fn cwd(&self) -> &[u8] {
        self.paths.cwd()
    }

    /// `input` against the current directory.
    pub fn resolve(&self, input: &[u8]) -> Result<Resolved, FsError> {
        let mut bytes = [0; MAX_PATH + 1];
        let mut len = self.paths.resolve(input, &mut bytes)?;
        // The file service has no directory of a process of `/proc`, to walk a `..` from.
        if let Some((base, rest)) = posix_path::past_proc(&bytes[..len])
            && !cfg!(feature = "break-proc-dot-dot")
        {
            let start = len - rest.len();
            let slash = usize::from(!rest.is_empty() && base != b"/");
            let head = base.len() + slash;
            bytes.copy_within(start..len, head);
            len = head + len - start;
            bytes[..base.len()].copy_from_slice(base);
            if slash == 1 {
                bytes[base.len()] = b'/';
            }
            bytes[len] = 0;
        }
        Ok(Resolved {
            bytes,
            len,
            trailing_slash: input.last() == Some(&b'/'),
        })
    }

    /// The current directory becomes `path`, which the caller found to be
    /// a directory.
    pub fn set_cwd(&mut self, path: &[u8]) -> Result<(), FsError> {
        self.paths.set_cwd(path).map_err(FsError::from)
    }

    /// What `fd` names.
    pub fn target(&self, fd: u32) -> Result<Target, FsError> {
        self.descriptors.get(fd).map_err(FsError::from)
    }

    /// The generation of the number `fd` in the table: a number closed and
    /// opened again has another, so a record that names the number with the
    /// generation it had knows whether it still names the same descriptor.
    pub fn entry_generation(&self, fd: u32) -> Result<u64, FsError> {
        self.descriptors
            .entry_token(fd)
            .map(|token| token.generation())
            .map_err(FsError::from)
    }

    /// The releases under way (`release`).
    pub fn releases(&mut self) -> &mut release::Releases {
        &mut self.releases
    }

    /// What `fd` names, held for a request outside the owner's lock.
    /// RAM and pipe close waits for `unhold`; terminal last-fd close
    /// releases its real hold immediately, while armed I/O keeps a pin.
    pub fn hold(&mut self, fd: u32) -> Result<Target, FsError> {
        self.descriptors.hold(fd).map_err(FsError::from)
    }

    /// The request on `target` is over: what to release, when its last
    /// descriptor went meanwhile.
    /// A scalar observation of one exact ordinary I/O loan; it creates no hold.
    pub fn io_loan_state(&self, target: Target) -> Option<(u16, bool, bool)> {
        self.descriptors.io_loan_state(target)
    }

    pub fn unhold(&mut self, target: Target) -> Option<Target> {
        self.descriptors.unhold(target)
    }

    /// The holds of requests that never end go: the next target whose
    /// last descriptor went meanwhile, to release (posix_fd abandon_hold).
    pub fn abandon_hold(&mut self) -> Option<Target> {
        self.descriptors.abandon_hold()
    }

    /// A descriptor of the service's description `target` (a file or a
    /// random device) with `flags`, the lowest free one: the caller
    /// closes it on an error.
    pub fn insert(&mut self, target: Target, flags: DescriptorFlags) -> Result<u32, FsError> {
        self.descriptors
            .insert(target, flags)
            .map_err(FsError::from)
    }

    /// The lowest free number for an `open` that asks its service with it taken
    /// (`posix_fd::Table::take_number`).
    pub fn take_number(
        &mut self,
        owner: open::OwnerToken,
        mark: u64,
    ) -> Result<open::TakenNumber, FsError> {
        self.descriptors
            .take_number(owner, mark)
            .map_err(FsError::from)
    }

    /// The taken number becomes the descriptor of `target`.
    pub fn publish_number(
        &mut self,
        taken: open::TakenNumber,
        target: Target,
        flags: DescriptorFlags,
    ) -> Result<u32, FsError> {
        self.descriptors
            .publish_number(taken, target, flags)
            .map_err(FsError::from)
    }

    pub fn drop_number(&mut self, taken: open::TakenNumber) -> Option<u32> {
        self.descriptors.drop_number(taken)
    }

    pub fn holds_number(&self, taken: open::TakenNumber) -> bool {
        self.descriptors.holds(taken)
    }

    pub fn place_of(&self, taken: open::TakenNumber) -> Option<u32> {
        self.descriptors.held_place(taken)
    }

    /// `posix_fd::Table::set_place`.
    pub fn set_place(
        &mut self,
        taken: open::TakenNumber,
        place: Option<u32>,
    ) -> Result<Option<u32>, FsError> {
        self.descriptors
            .set_place(taken, place)
            .map_err(FsError::from)
    }

    pub fn take_held_place(&mut self) -> Option<u32> {
        self.descriptors.take_held_place()
    }

    /// `posix_fd::Table::drop_numbers_left`.
    pub fn drop_numbers_left(
        &mut self,
        owner: open::OwnerToken,
        left: impl Fn(u64) -> bool,
        lost: impl FnMut(u32),
    ) -> usize {
        self.descriptors.drop_numbers_left(owner, left, lost)
    }

    /// The lowest free descriptor for terminal `terminal` of the terminal
    /// service (an open of its name, `terminal_named`).
    pub fn insert_terminal(
        &mut self,
        terminal: u32,
        flags: DescriptorFlags,
    ) -> Result<u32, FsError> {
        self.descriptors
            .insert(Target::Tty(terminal), flags)
            .map_err(FsError::from)
    }

    /// The two descriptors of a new pipe, its ends `read` and `write`,
    /// the lowest free numbers, both with `flags`: both or neither; the
    /// caller closes the ends in the service on an error.
    pub fn insert_pipe(
        &mut self,
        read: u32,
        write: u32,
        flags: DescriptorFlags,
    ) -> Result<(u32, u32), FsError> {
        let first = self.descriptors.insert(Target::Pipe(read), flags)?;
        match self.descriptors.insert(Target::Pipe(write), flags) {
            Ok(second) => Ok((first, second)),
            Err(error) => {
                let _ = self.descriptors.close(first);
                Err(error.into())
            }
        }
    }

    /// The lowest free descriptor for the layer's description `id` of a
    /// file or directory of `/proc` (`Target::Proc`); the caller frees the
    /// description on an error.
    pub fn insert_proc(&mut self, id: u32, flags: DescriptorFlags) -> Result<u32, FsError> {
        self.descriptors
            .insert(Target::Proc(id), flags)
            .map_err(FsError::from)
    }

    /// The lowest descriptor at or above `from` that is in use (open, being
    /// opened or being closed): the walks of exec and of the exit visit the
    /// numbers in use alone.
    pub fn next_descriptor(&self, from: u32) -> Option<u32> {
        self.descriptors.next_used(from)
    }

    /// Gives the table of descriptors the page `k` of entries: `memory` is
    /// `DESCRIPTOR_PAGE_BYTES` of zeroed, aligned memory the table keeps for
    /// good. False, with `memory` unused, when the page is there already.
    ///
    /// # Safety
    /// `memory` is writable for `DESCRIPTOR_PAGE_BYTES`, aligned for the entries
    /// (a page is), and used by nothing else from now on.
    pub unsafe fn add_page(&mut self, k: usize, memory: core::ptr::NonNull<u8>) -> bool {
        // SAFETY: the caller's promise covers the page; the const assertion
        // above fits the entries in it.
        unsafe { self.descriptors.add_page(k, memory.cast()) }
    }

    /// The page of the table that the lowest free number at or above `minimum`
    /// lies in, when the table does not have it yet.
    pub fn page_needed(&self, minimum: u32) -> Option<usize> {
        match self.descriptors.vacant(minimum) {
            Err(DescriptorError::NeedPage(k)) => Some(k),
            _ => None,
        }
    }

    /// A close in flight of any descriptor, for the walks that wait for them.
    pub fn any_closing(&self) -> Option<closing::CloseToken> {
        let mut from = 0;
        while let Some(fd) = self.descriptors.next_used(from) {
            if let Some(token) = self.closing(fd) {
                return Some(token);
            }
            from = fd + 1;
        }
        None
    }

    /// The page of the table that the descriptor `fd` lies in, when the
    /// table does not have it yet (a `dup2` onto it needs it first).
    pub fn page_of(&self, fd: u32) -> Option<usize> {
        self.descriptors.missing_page(fd)
    }

    /// The descriptor `fd` named by a startup list whose number lies in a page
    /// (`Late`), once the page is there.
    pub fn place_late(&mut self, fd: u32, target: Target) -> Result<(), FsError> {
        self.descriptors
            .place(fd, target, DescriptorFlags::default())
            .map_err(FsError::from)
    }

    /// Close: the descriptor goes; what to release outside the lock.
    pub fn take_close(&mut self, fd: u32) -> Result<Option<Target>, FsError> {
        self.descriptors.close(fd).map_err(FsError::from)
    }

    /// dup2 and dup3: the target and what it named before, to release.
    pub fn take_dup3(
        &mut self,
        source: u32,
        target: u32,
        flags: Option<DescriptorFlags>,
    ) -> Result<(u32, Option<Target>), FsError> {
        match flags {
            None => self.descriptors.dup2(source, target),
            Some(flags) => self.descriptors.dup3(source, target, flags),
        }
        .map_err(FsError::from)
    }

    /// The descriptors that are open, what they name and their flags.
    pub fn descriptors(&self) -> impl Iterator<Item = (u32, Target, DescriptorFlags)> + '_ {
        self.descriptors.open()
    }

    pub fn chdir(&mut self, path: &[u8]) -> Result<(), FsError> {
        if self.stat(path)?.kind != FileKind::Directory {
            return Err(FsError::NotDirectory);
        }
        self.paths.set_cwd(path)?;
        Ok(())
    }

    /// Open by a single owner: the request, then the descriptor.
    pub fn open(&mut self, path: &[u8], flags: u32) -> Result<u32, FsError> {
        self.open_policy(path, flags, 0, 0, DescriptorFlags::default())
    }

    pub fn close(&mut self, fd: u32) -> Result<(), FsError> {
        let release = self.take_close(fd)?;
        self.transport().release(release)
    }

    pub fn dup(&mut self, fd: u32) -> Result<u32, FsError> {
        self.dup_from(fd, 0, DescriptorFlags::default())
            .map_err(|error| {
                if error == FsError::InvalidArgument {
                    FsError::TooManyOpenFiles
                } else {
                    error
                }
            })
    }

    pub fn dup_from(
        &mut self,
        fd: u32,
        minimum: u32,
        flags: DescriptorFlags,
    ) -> Result<u32, FsError> {
        let copy = self
            .descriptors
            .duplicate(fd, minimum, flags)
            .map_err(FsError::from)?;
        self.keep_windows_flags(copy)?;
        Ok(copy)
    }

    /// Release of the description `dup2` or `dup3` replaced. The number names the new one already,
    /// so the error of a file of the data volume is dropped (POSIX allows EIO there only with the
    /// number left as it was).
    fn release_replaced(&self, release: Option<Target>) -> Result<(), FsError> {
        let data = matches!(release, Some(Target::Data(_)));
        match self.transport().release(release) {
            Err(_) if data => Ok(()),
            other => other,
        }
    }

    pub fn dup2(&mut self, source: u32, target: u32) -> Result<u32, FsError> {
        let (fd, release) = self.take_dup3(source, target, None)?;
        self.release_replaced(release)?;
        self.keep_windows_flags(fd)?;
        Ok(fd)
    }

    pub fn dup3(
        &mut self,
        source: u32,
        target: u32,
        flags: DescriptorFlags,
    ) -> Result<u32, FsError> {
        let (fd, release) = self.take_dup3(source, target, Some(flags))?;
        self.release_replaced(release)?;
        self.keep_windows_flags(fd)?;
        Ok(fd)
    }

    pub fn descriptor_flags(&self, fd: u32) -> Result<DescriptorFlags, FsError> {
        self.descriptors.flags(fd).map_err(FsError::from)
    }

    pub fn set_descriptor_flags(&mut self, fd: u32, flags: DescriptorFlags) -> Result<(), FsError> {
        // The descriptor of the windows always closes on exec and on fork: a change that lacks
        // either is EINVAL (`windows::flags_ok`).
        if self.descriptors.get(fd).ok() == Some(Target::Windows) && !windows::flags_ok(flags) {
            return Err(FsError::InvalidArgument);
        }
        self.descriptors.set_flags(fd, flags).map_err(FsError::from)
    }

    /// A copy of a descriptor of the windows (dup, dup2, dup3, F_DUPFD) closes on exec and on fork
    /// as the descriptor does, whatever flags the call gave.
    fn keep_windows_flags(&mut self, fd: u32) -> Result<(), FsError> {
        if self.descriptors.get(fd).ok() == Some(Target::Windows) {
            let flags = DescriptorFlags {
                close_on_exec: true,
                close_on_fork: true,
            };
            self.descriptors
                .set_flags(fd, flags)
                .map_err(FsError::from)?;
        }
        Ok(())
    }

    pub fn prepare_read(&self, fd: u32, count: usize) -> Result<PreparedRead, FsError> {
        self.transport().prepare_read(self.target(fd)?, count)
    }

    pub fn read(&self, fd: u32, out: &mut [u8]) -> Result<usize, FsError> {
        self.transport().read(self.target(fd)?, out)
    }

    /// Whether `fd` is the console's input (standard input as the process
    /// started, wherever `dup2` moved it).
    pub fn console_input(&self, fd: u32) -> Result<bool, FsError> {
        Ok(matches!(self.target(fd)?, Target::Input))
    }

    /// The console route of `fd` when it is standard output or error, for
    /// a write the caller makes after it let go of the file state (the
    /// owner stays alive meanwhile); None for a file of the service.
    pub fn console_route(&self, fd: u32) -> Result<Option<rt::fs::Input>, FsError> {
        Ok(match self.target(fd)? {
            Target::Output | Target::Error => Some(self.files.input()),
            _ => None,
        })
    }

    pub fn write(&self, fd: u32, bytes: &[u8]) -> Result<usize, FsError> {
        self.transport().write(self.target(fd)?, bytes)
    }

    pub fn seek_set(&self, fd: u32, offset: u32) -> Result<u32, FsError> {
        self.lseek(fd, i64::from(offset), SeekFrom::Start)
            .map(|offset| offset as u32)
    }

    pub fn lseek(&self, fd: u32, offset: i64, origin: SeekFrom) -> Result<i64, FsError> {
        self.transport().lseek(self.target(fd)?, offset, origin)
    }

    pub fn fstat(&self, fd: u32) -> Result<Metadata, FsError> {
        self.transport().fstat(self.target(fd)?)
    }

    pub fn stat(&self, path: &[u8]) -> Result<Metadata, FsError> {
        self.transport().stat(&self.resolve(path)?)
    }

    pub fn stat_information(&self, path: &[u8]) -> Result<NodeInfo, FsError> {
        self.transport().stat_information(&self.resolve(path)?)
    }

    pub fn descriptor_information(&self, fd: u32) -> Result<NodeInfo, FsError> {
        self.transport().descriptor_information(self.target(fd)?)
    }

    pub fn opendir(&mut self, path: &[u8]) -> Result<Directory, FsError> {
        if self.stat(path)?.kind != FileKind::Directory {
            return Err(FsError::NotDirectory);
        }
        let fd = self.open(path, proto_fs::READ_ONLY | proto_fs::DIRECTORY_ONLY)?;
        self.set_descriptor_flags(
            fd,
            DescriptorFlags {
                close_on_exec: true,
                close_on_fork: false,
            },
        )?;
        Ok(Directory { fd })
    }

    /// Transfer an existing readable directory descriptor to a stream. Flags
    /// remain unchanged. Failure leaves ownership with the caller.
    pub fn fdopendir(&self, fd: u32) -> Result<Directory, FsError> {
        if self.fstat(fd)?.kind != FileKind::Directory {
            return Err(FsError::NotDirectory);
        }
        Ok(Directory { fd })
    }

    pub fn closedir(&mut self, dir: &Directory) -> Result<(), FsError> {
        self.close(dir.fd)
    }

    pub fn directory_position(&self, dir: &Directory) -> Result<i64, FsError> {
        self.lseek(dir.fd, 0, SeekFrom::Current)
    }

    pub fn seekdir(&self, dir: &Directory, position: i64) -> Result<(), FsError> {
        self.lseek(dir.fd, position, SeekFrom::Start).map(|_| ())
    }

    pub fn rewinddir(&self, dir: &Directory) -> Result<(), FsError> {
        self.seekdir(dir, 0)
    }

    pub fn readdir(
        &self,
        dir: &mut Directory,
        out: &mut [u8],
    ) -> Result<Option<DirEntry>, FsError> {
        self.transport().readdir(self.target(dir.fd)?, out)
    }
}

#[cfg(test)]
mod ram_tests {
    use super::*;
    use core::mem::ManuallyDrop;
    use rt::{
        fs::{Files, PreparedOpen},
        handle::{Channel, Handle},
    };

    fn fresh() -> ManuallyDrop<PosixFs> {
        let mut files = ManuallyDrop::new(
            PosixFs::from_files(Files::from_sessions(
                Handle::<Channel>::from_raw(rt::abi::Handle::new(7, 9)),
                None,
            ))
            .unwrap(),
        );
        for k in 0..DESCRIPTOR_PAGES {
            let page = std::boxed::Box::leak(std::boxed::Box::new([0u8; 8192]));
            let aligned = (page.as_mut_ptr() as usize).next_multiple_of(4096) as *mut u8;
            // SAFETY: 4096 aligned bytes inside the leaked allocation.
            assert!(unsafe { files.add_page(k, core::ptr::NonNull::new(aligned).unwrap()) });
        }
        files
    }

    /// The number `n` of the service's session (3 and up) with the description slot `n`.
    fn ram(n: u32) -> Target {
        Target::Ram(
            RamTarget::from_prepared(PreparedOpen {
                fd: n,
                slot: n,
                generation: 1,
                random: false,
            })
            .unwrap()
            .with_kind(FileKind::Regular),
        )
    }

    /// The two codes of a full table reach the layer apart: the session's own numbers are
    /// EMFILE, the service's descriptions and the root's share of them are ENFILE.
    #[test]
    fn the_codes_of_a_full_session_and_of_a_full_service_are_apart() {
        assert_eq!(
            FsError::from(Status::Unknown(proto_fs::TOO_MANY_OPEN_FILES)),
            FsError::TooManyOpenFiles
        );
        assert_eq!(
            FsError::from(Status::Unknown(proto_fs::TOO_MANY_FILES_IN_SYSTEM)),
            FsError::TooManyInSystem
        );
    }

    /// A process with hundreds of files names their descriptions in portions of
    /// `RAM_PORTION`, each number once, those of descriptors with FD_CLOFORK not at all,
    /// and the pins of shared mappings in the last portion.
    #[test]
    fn the_files_a_fork_keeps_come_in_portions_each_number_once() {
        let mut files = fresh();
        let both = DescriptorFlags::default();
        let skipped = DescriptorFlags {
            close_on_exec: false,
            close_on_fork: true,
        };
        // 900 numbers, 60 of them held by two descriptors, 30 more with FD_CLOFORK.
        for n in 3..903 {
            files.insert(ram(n), both).unwrap();
        }
        for n in 3..63 {
            files.insert(ram(n), both).unwrap();
        }
        for n in 903..933 {
            files.insert(ram(n), skipped).unwrap();
        }
        let mut cursor = RamKept::new();
        let mut seen = std::vec::Vec::new();
        let mut portions = 0;
        loop {
            let mut kept = [PreparedOpen {
                fd: 0,
                slot: 0,
                generation: 0,
                random: false,
            }; RAM_PORTION];
            let (count, more) = files.kept_by_fork_from(&mut cursor, &mut kept).unwrap();
            assert!(count <= RAM_PORTION);
            assert!(
                !more || count == RAM_PORTION,
                "a portion that is not full is the last"
            );
            seen.extend(kept[..count].iter().map(|held| held.fd));
            portions += 1;
            if !more {
                break;
            }
        }
        let mut sorted = seen.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            seen.len(),
            "each number once, across the portions"
        );
        assert_eq!(sorted, (3..903).collect::<std::vec::Vec<_>>());
        assert_eq!(portions, 900usize.div_ceil(RAM_PORTION));
        // No file: one empty portion and no other.
        let empty = fresh();
        let mut kept = [PreparedOpen {
            fd: 0,
            slot: 0,
            generation: 0,
            random: false,
        }; RAM_PORTION];
        assert_eq!(
            empty.kept_by_fork_from(&mut RamKept::new(), &mut kept),
            Ok((0, false))
        );
    }
}

#[cfg(test)]
mod net_tests {
    use super::*;
    use core::mem::ManuallyDrop;
    use core::sync::atomic::{AtomicU32, Ordering};
    use rt::{
        fs::Files,
        handle::{Channel, Handle},
    };

    static CLOSED: AtomicU32 = AtomicU32::new(0);

    fn closed(description: u32) {
        CLOSED.store(description, Ordering::SeqCst);
    }

    fn files() -> ManuallyDrop<PosixFs> {
        ManuallyDrop::new(
            PosixFs::from_files(Files::from_sessions(
                Handle::<Channel>::from_raw(rt::abi::Handle::new(7, 9)),
                None,
            ))
            .unwrap(),
        )
    }

    fn net(description: u32) -> Target {
        Target::Net(NetTarget {
            description,
            stream: true,
        })
    }

    /// A process with hundreds of sockets names their descriptions in
    /// portions of 64, from the descriptor the last portion stopped at, each
    /// description once within a portion.
    #[test]
    fn the_sockets_a_fork_keeps_come_in_portions() {
        let mut files = files();
        let both = DescriptorFlags::default();
        // 200 descriptions, each held by two descriptors: the numbers beyond
        // 63 are in the pages the test gives.
        for k in 0..(DESCRIPTOR_PAGES) {
            let page = std::boxed::Box::leak(std::boxed::Box::new([0u8; 8192]));
            let aligned = (page.as_mut_ptr() as usize).next_multiple_of(4096) as *mut u8;
            // SAFETY: 4096 aligned bytes inside the leaked allocation.
            assert!(unsafe { files.add_page(k, core::ptr::NonNull::new(aligned).unwrap()) });
        }
        for d in 0..200u32 {
            files.insert(net(d), both).unwrap();
        }
        for d in 0..200u32 {
            files.insert(net(d), both).unwrap();
        }
        let mut seen = std::vec::Vec::new();
        let mut start = 0;
        let mut portions = 0;
        loop {
            let mut kept = [0; NETS_PORTION];
            let (count, next) = files.nets_kept_by_fork_from(start, &mut kept);
            assert!(count <= NETS_PORTION);
            let portion = &kept[..count];
            for (i, d) in portion.iter().enumerate() {
                assert!(!portion[..i].contains(d), "once within a portion");
            }
            seen.extend_from_slice(portion);
            portions += 1;
            match next {
                Some(fd) => start = fd,
                None => break,
            }
        }
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen, (0..200).collect::<std::vec::Vec<_>>());
        // A description that a later descriptor names again may come in a
        // later portion again; the service takes it once.
        assert!(portions >= 4, "200 descriptions in portions of 64");
    }

    /// A socket is a descriptor of its own kind: the child of a fork keeps
    /// each description once and not the ones marked close-on-fork, the
    /// last close hands the description to the hook, and `fstat` answers
    /// from the layer.
    #[test]
    fn a_socket_descriptor_is_kept_by_fork_closed_by_hook_and_stat_without_a_request() {
        let mut files = files();
        let both = DescriptorFlags::default();
        let a = files.insert(net(0x1005), both).unwrap();
        let b = files.insert(net(0x1005), both).unwrap();
        let skipped = DescriptorFlags {
            close_on_exec: false,
            close_on_fork: true,
        };
        files.insert(net(0x2006), skipped).unwrap();
        let c = files.insert(net(0x3007), both).unwrap();
        let mut kept = [0; NETS_PORTION];
        let (count, next) = files.nets_kept_by_fork_from(0, &mut kept);
        assert_eq!((&kept[..count], next), (&[0x1005, 0x3007][..], None));
        let info = files.descriptor_information(a).unwrap();
        assert_eq!(
            (info.kind, info.permissions, info.device, info.inode),
            (SOCKET, 0o600, 6, 6)
        );
        set_net_release(closed);
        files.close(a).unwrap();
        assert_eq!(
            CLOSED.load(Ordering::SeqCst),
            0,
            "another descriptor holds it"
        );
        files.close(b).unwrap();
        assert_eq!(CLOSED.load(Ordering::SeqCst), 0x1005);
        let _ = c;
    }
}

#[cfg(test)]
mod read_into_tests {
    use super::*;
    use rt::abi::Error;

    /// A failure of the means of the transfer sends the read by messages; an answer about the
    /// file stays an error the messages would give too.
    #[test]
    fn a_failed_transfer_falls_back_and_an_answer_about_the_file_does_not() {
        assert_eq!(classify_read_into(Ok(12288)), Ok(Some(12288)));
        for failed in [
            Status::Kernel(Error::LimitReached),
            Status::Kernel(Error::NoMemory),
            Status::UnknownMethod,
            Status::BadVersion,
            Status::BadSize,
        ] {
            assert_eq!(classify_read_into(Err(failed)), Ok(None), "{failed:?}");
        }
        assert_eq!(
            classify_read_into(Err(Status::Kernel(Error::Interrupted))),
            Err(FsError::Interrupted)
        );
        assert_eq!(
            classify_read_into(Err(Status::Unknown(proto_fs::BAD_FD))),
            Err(FsError::BadFileDescriptor)
        );
        assert_eq!(
            classify_read_into(Err(Status::Unknown(proto_fs::IS_DIRECTORY))),
            Err(FsError::IsDirectory)
        );
    }
}
