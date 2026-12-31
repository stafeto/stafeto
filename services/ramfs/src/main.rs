// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Single-threaded RAM file service. Each client session has its own fds.
//! The service opens a program's file for a loader (OPEN_EXEC, spec 2,
//! 3.2; 5c) through the session of the loaders alone, with the process
//! service vouching for the loader's identity through the service's
//! notary session, and gives a client a session for its child (CLONE).

#![no_std]
#![no_main]

// The service copies with `ramfs::fastmem::ramfs_copy`: its steps are bounded in ticks and the copy
// of the compiler runtime is slow. Only this binary carries the name, so the programs that link
// relibc keep its own.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
core::arch::global_asm!(
    ".section .text.memcpy,\"ax\",%progbits",
    ".global memcpy",
    ".type memcpy,%function",
    "memcpy:",
    "b ramfs_copy",
    ".size memcpy, .-memcpy",
);

use core::cell::UnsafeCell;
use core::mem::ManuallyDrop;
use proto_fs::{LayerOp, LayerReply, LayerStart, LayerStep, MAX_READ, MAX_WRITE, Method, VERSION};
use proto_init::ServiceArgs;
use proto_wire::Status;
use proto_wire::clones::Clones;
use ramfs::authority::{
    Admission, AuditStep, Binding, BindingPurpose, CleanupAudit, Identity, NotaryReply,
    RetainedSourcePhase, retained_source_phase,
};
use ramfs::job::{JobOperation, PathJob, ResolveJob, Seconds};
use ramfs::locks::Owner;
use ramfs::locks::simple::{Command, Response, SimpleLocks, SweepCursor};
use ramfs::locks::simple_wait::Waits;
use ramfs::locks::wait_receipts::Queue as WaitQueue;
use ramfs::open::{Journal as OpenJournal, Phase as OpenPhase};
use ramfs::resolve::{Intent, Progress, Resolve};
use ramfs::storage::layers::{LAYERS_MAX, Limits};
use ramfs::storage::{NONE, Root, Token};
use ramfs::tree::{self, Index};
use ramfs::{Exec, SET_GID, SET_UID};
use ramfs::{Fds, Ram};
use rt::abi::{Access, Rights};
use rt::handle::{Channel, Handle, Memory, Outgoing, Resource, Timer};
use rt::service::{Answer, Config, Heartbeat, Pending, Request, Service, Session};
use rt::sys;

mod clock_page;
mod lifetime_page;
mod mapper;

rt::entry!(main);

#[cfg(not(feature = "auth-probe"))]
const BASE_METHODS: &[u16] = proto_fs::METHODS;
#[cfg(feature = "auth-probe")]
const BASE_METHODS: &[u16] = &[
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 44, 45, 46, 47, 48, 49, 50, 51,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 67, 68, 0xfff7, 0xfff8, 0xfff9, 0xfffa, 0xfffb,
    0xfffc, 0xfffd, 0xfffe,
];
#[cfg(not(any(
    feature = "steps",
    feature = "lifetime-probe",
    feature = "layer-probe",
    all(feature = "signal-probe", not(feature = "steps"))
)))]
const METHODS: &[u16] = BASE_METHODS;
#[cfg(any(
    feature = "steps",
    feature = "lifetime-probe",
    feature = "layer-probe",
    all(feature = "signal-probe", not(feature = "steps"))
))]
const METHODS: &[u16] = &{
    let mut methods = [0; BASE_METHODS.len()
        + 2 * cfg!(feature = "layer-probe") as usize
        + cfg!(feature = "steps") as usize
        + 3 * cfg!(feature = "lifetime-probe") as usize
        + cfg!(all(feature = "signal-probe", not(feature = "steps"))) as usize];
    let mut i = 0;
    while i < BASE_METHODS.len() {
        methods[i] = BASE_METHODS[i];
        i += 1;
    }
    if cfg!(feature = "layer-probe") {
        methods[i] = 0xfff0;
        methods[i + 1] = 0xfff1;
        i += 2;
    }
    if cfg!(feature = "steps") {
        methods[i] = 0xfff5;
        i += 1;
    }
    if cfg!(all(feature = "signal-probe", not(feature = "steps"))) {
        methods[i] = 0xfff4;
        i += 1;
    }
    if cfg!(feature = "lifetime-probe") {
        methods[i] = 0xfff3;
        methods[i + 1] = 0xfff6;
        methods[i + 2] = 0xfff7;
    }
    methods
};
/// Genuine ordinary and image sessions each retain one exact place.
/// The fixed table covers process records and transient loader bindings.
const SESSIONS: usize = ramfs::places::COUNT;
/// Where the service maps the boot image, read-only, for as long as it
/// lives: the files of its table are read from there.
const IMAGE: usize = 0x50_0000_0000;
/// Where the service maps the object of a READ_INTO while it fills it.
const INTO: usize = 0x58_0000_0000;

/// The index of the table of the boot image, in the service's `.bss`.
struct Table(UnsafeCell<Index>);
// SAFETY: only the main thread reaches it, once (`image_tree`).
unsafe impl Sync for Table {}
static TABLE: Table = Table(UnsafeCell::new(Index::new()));
struct StorageBss(UnsafeCell<core::mem::MaybeUninit<ramfs::storage::State>>);
// SAFETY: only the service thread accesses the storage tables.
unsafe impl Sync for StorageBss {}
static STORAGE: StorageBss = StorageBss(UnsafeCell::new(core::mem::MaybeUninit::uninit()));
struct DescriptionsBss(UnsafeCell<core::mem::MaybeUninit<ramfs::Descriptions>>);
// SAFETY: only the service thread accesses the table of open descriptions.
unsafe impl Sync for DescriptionsBss {}
static DESCRIPTION_TABLE: DescriptionsBss =
    DescriptionsBss(UnsafeCell::new(core::mem::MaybeUninit::uninit()));
struct WidesBss(UnsafeCell<core::mem::MaybeUninit<ramfs::Wides>>);
// SAFETY: only the service thread accesses the tables of numbers and receipts.
unsafe impl Sync for WidesBss {}
static WIDE_TABLES: WidesBss = WidesBss(UnsafeCell::new(core::mem::MaybeUninit::zeroed()));
struct LocksBss(UnsafeCell<core::mem::MaybeUninit<SimpleLocks>>);
// SAFETY: the sole service thread initializes and owns all lock tables.
unsafe impl Sync for LocksBss {}
static LOCKS: LocksBss = LocksBss(UnsafeCell::new(core::mem::MaybeUninit::uninit()));
struct WaitJobsBss(UnsafeCell<core::mem::MaybeUninit<WaitQueue>>);
// SAFETY: the sole service thread initializes and owns independent WAIT custody.
unsafe impl Sync for WaitJobsBss {}
static WAIT_JOBS: WaitJobsBss = WaitJobsBss(UnsafeCell::new(core::mem::MaybeUninit::uninit()));
struct WaitsBss(UnsafeCell<core::mem::MaybeUninit<Waits<Handle<Channel>>>>);
// SAFETY: the sole service thread initializes and owns the compact wait index.
unsafe impl Sync for WaitsBss {}
static WAITS: WaitsBss = WaitsBss(UnsafeCell::new(core::mem::MaybeUninit::uninit()));
const WAIT_TIMER_LABEL: u64 = 0x5741_4954;
const WAIT_TIMER_PERIOD_NS: u64 = 250_000_000;
const PACE_TIMER_LABEL: u64 = 0x5041_4345;
const AUDIT_TIMER_LABEL: u64 = 0x4155_4454;
const RECLAIM_TIMER_LABEL: u64 = 0x5245_434c;
/// The reclamation of removed files gives back up to this many pages a turn, and works at most
/// this budget of every window: the service stays above its clients when its own budget is spent,
/// so it sleeps between the portions for them to run.
const RECLAIM_PAGES: usize = 8;
const RECLAIM_WINDOW_NS: u64 = 2_000_000;
const RECLAIM_BUDGET_NS: u64 = 500_000;
/// The label of the notification the pipe service sends when a job for the
/// file of a segment is there that nobody asked it for.
const IPC_JOBS_LABEL: u64 = 0x4950_434a;
/// The detail the step statistics print for the longest own step (kind 65): the branch of the
/// maintenance dispatch that ran.
mod own_step {
    pub const PIPE: u64 = 1;
    pub const LAYER: u64 = 2;
    /// The sweep of locks: the code in bits 48 and up, then the locks removed (bits 36 to 47),
    /// the inodes passed (24 to 35) and the locks examined (0 to 23) in the turn.
    pub const LOCK_SWEEP: u64 = 3;
    pub const LOCK_WAITS: u64 = 4;
    pub const ORPHAN: u64 = 5;
    pub const RECLAIM: u64 = 6;
    pub const DEPARTURE: u64 = 7;
    pub const AUDIT: u64 = 8;
    /// A lock request that sets: the locks of its inode before (bits 8 to 15) and after.
    #[cfg(feature = "steps")]
    pub const SET: u64 = 9;
    /// A close event: the records held in the table before (bits 16 to 31) and after.
    #[cfg(feature = "steps")]
    pub const CLOSE: u64 = 10;
    /// A turn that releases the lock pages parked by the requests that emptied them.
    pub const PARKED: u64 = 11;

    pub fn sweep(turn: &ramfs::locks::simple::Sweep) -> u64 {
        LOCK_SWEEP << 48
            | ((turn.removed as u64) & 0xfff) << 36
            | ((turn.visited as u64) & 0xfff) << 24
            | (turn.locks as u64) & 0xff_ffff
    }
}

/// The time between two steps of the audit. The audit runs on a timer between its steps, so
/// that the clients below the service keep their time while it goes round: a turn after turn of
/// the whole round held them back for as long as it took.
///
/// A step costs a fixed part of about 7 000 ticks under -icount (the notification, the pump of
/// the layers, the turn of the jobs, the cleanup of the one place the skip stopped at, and the
/// count of the step tables) and 10 to 15 ticks for each empty place it passes. The fixed part
/// dominates, so a round of about 7 steps in two periods of the service's budget is cheaper than
/// the 16 to 21 steps that a shorter run of empty places would make, each with the fixed part.
/// A shorter step and a longer gap between steps both measured worse under load.
const AUDIT_STEP_NS: u64 = 1_000_000;
/// The time between two steps of a round over few places (`AUDIT_FEW_PLACES` or fewer named by
/// the map): the period of the service's budget (`SERVICE_PERIOD_NS` in the table of init, 5 ms).
/// The steps of such a round cost about 50 us each, and four of them 1 ms apart sum to about
/// 200 us of the 250 us capacity in one period; a step a period keeps each in a period of its
/// own, and a round of 16 places takes under 100 ms.
const AUDIT_SPARSE_STEP_NS: u64 = 5_000_000;
/// The time from the opening of a round to its first step: the period of the service's budget
/// (`SERVICE_PERIOD_NS` in the table of init, 5 ms; this crate does not see that constant) and
/// 1 ms more. A round opens in the turn after the answer of init to the heartbeat, and the work
/// of the heartbeat's chain (about 120 us) and the first step (about 125 us) together came to
/// nearly the whole 250 us capacity of one period and overran it. A period later the pieces
/// the chain spent are replenished, and the step finds a full budget.
const AUDIT_FIRST_NS: u64 = 6_000_000;
/// The share of its time that the service gives to the maintenance of locks
/// (the sweep of the table and the evaluation of waits): at most a quarter of
/// every window. Beyond it the service sleeps to the end of the window and
/// the clients below its priority run, however many inodes hold locks.
const LOCK_WINDOW_NS: u64 = 10_000_000;
const LOCK_BUDGET_NS: u64 = 2_500_000;
/// The longest idle time between two turns of the lock work that still counts
/// as one run: the time from the end of one turn to the start of the next
/// (empty turns of other work, the round trips of the own notification) is
/// charged to the share. A longer gap means the service idled.
const LOCK_GAP_NS: u64 = 1_000_000;
/// Inodes without locks that one turn of the lock sweep passes. The circle
/// has 1285 inodes and restarts every period of the wait timer; a turn per
/// inode kept the service runnable for the whole period and held back the
/// timers of every client below its priority.
const SWEEP_EMPTY_RUN: usize = 64;
struct RamBss(UnsafeCell<core::mem::MaybeUninit<Ram<'static>>>);
// SAFETY: the sole service thread initializes and owns the RAM descriptors.
unsafe impl Sync for RamBss {}
static RAM: RamBss = RamBss(UnsafeCell::new(core::mem::MaybeUninit::uninit()));

/// The files of the boot image's table: the image is mapped from the
/// start data (`bootimage`, given to this record by init), and the table is
/// read. An image with no table, or no image, leaves the fixed tree alone.
fn image_tree(start: &mut rt::startup::Startup) -> Option<(tree::Tree<'static>, &'static [u8])> {
    let image = start.take::<Memory>("bootimage").ok()?;
    let size = sys::memory_info(&image).ok()?.size;
    sys::mem_map(&start.process, &image, 0, size, IMAGE, Access::Read).ok()?;
    // SAFETY: the image stays mapped, read-only, for the life of the process.
    let bytes = unsafe { core::slice::from_raw_parts(IMAGE as *const u8, size as usize) };
    // SAFETY: only the main thread reaches TABLE, here once.
    let index = unsafe { &mut *TABLE.0.get() };
    match tree::load(bytes, index) {
        Ok(tree) => Some((tree, bytes)),
        Err(tree::Error::Missing) => None,
        Err(error) => {
            rt::println!("ramfs: the table of the boot image is refused: {error:?}");
            None
        }
    }
}

/// Attaches every file of the boot image whose name ends in `.stpkg` as a layer, before the
/// service registers: the same phases as an attach by a client, without portions. A layer that
/// cannot go in is left out with a line that says why, and the service goes on.
fn image_layers(ram: &mut Ram<'static>, image: &'static [u8], now: proto_fs::Timestamp) {
    let Ok(container) = bootimg::BootImage::parse(image) else {
        rt::println!("ramfs: image: the container is not read, no layers");
        return;
    };
    for (n, file) in container.files().enumerate() {
        if !file.name.ends_with(".stpkg") {
            continue;
        }
        let number = proto_fs::IMAGE_LAYER_FIRST + n as u32;
        match ram.storage.layer_attach_image(number, file.data, now) {
            Ok(_) => {}
            Err(LayerReply::Entry { status, entry }) => {
                let reason = match status {
                    proto_fs::CONFLICT => "the path is taken",
                    proto_fs::BAD_MODE => "set-ID bit or owner",
                    _ => "the table is refused",
                };
                rt::println!(
                    "ramfs: layer {}: entry {}: {}, not attached",
                    file.name,
                    entry as i32,
                    reason
                );
            }
            Err(reply) => {
                rt::println!(
                    "ramfs: layer {}: entry -1: {:?}, not attached",
                    file.name,
                    reply
                );
            }
        }
    }
}

fn main(_: u64) -> u64 {
    let Ok(mut start) = rt::startup() else {
        return 1;
    };
    if let Ok(console) = start.take::<Resource>("console") {
        rt::console::set(console);
    }
    // The kernel time budget of the request thread (init's table), bound below before the
    // loop starts to serve.
    let serve = if cfg!(feature = "break-budget-unbound") {
        None
    } else {
        rt::budget::take(&mut start, rt::budget::SERVE)
    };
    // Legacy diagnostic timestamp source; clocked profiles replace this at startup.
    let Ok(args) = ServiceArgs::read(start.args()) else {
        return 7;
    };
    let period_ns = args.period_ns;
    #[cfg(feature = "break-exit-late")]
    FIRST_START.store(args.instance == 0, core::sync::atomic::Ordering::Relaxed);
    let Ok((mode, mount, layered)) = ramfs::time_source::parse_args(args.own) else {
        return 7;
    };
    // The name is copied: the arguments stay borrowed from the start data.
    let mut mount_name = [0u8; ramfs::storage::MOUNT_MAX];
    let mount_len = mount.map_or(0, |name| name.len().min(mount_name.len()));
    if let Some(name) = mount {
        if name.len() > mount_name.len() {
            return 7;
        }
        mount_name[..name.len()].copy_from_slice(name);
    }
    let Ok(time_source) = clock_page::TimeSource::attach(mode, &start.parent, &start.process)
    else {
        return 8;
    };
    let Ok(now) = time_source.initial() else {
        return 9;
    };
    let (tree, image) = match image_tree(&mut start) {
        Some((tree, image)) => (Some(tree), Some(image)),
        None => (None, None),
    };
    let Ok(backing) = sys::mem_create((ramfs::storage::PAGES * ramfs::storage::PAGE) as u64) else {
        return 5;
    };
    const DATA: usize = 0x54_0000_0000;
    let size = (ramfs::storage::PAGES * ramfs::storage::PAGE) as u64;
    if sys::mem_map(&start.process, &backing, 0, size, DATA, Access::ReadWrite).is_err() {
        return 6;
    }
    // SAFETY: the sole service thread owns this fixed data mapping and STORAGE.
    let data = unsafe { core::slice::from_raw_parts_mut(DATA as *mut u8, size as usize) };
    // SAFETY: the sole service thread initializes STORAGE before creating references.
    let state = unsafe {
        let pointer = (*STORAGE.0.get()).as_mut_ptr();
        // State's integer, boolean and Option<Account> fields admit zero values.
        pointer.write_bytes(0, 1);
        &mut *pointer
    };
    state.initialize();
    if mount_len != 0 && !state.set_mount(&mount_name[..mount_len]) {
        return 7;
    }
    state.set_layered(layered);
    // SAFETY: initialization writes directly into exclusive aligned permanent storage.
    let locks = unsafe {
        let pointer = (*LOCKS.0.get()).as_mut_ptr();
        SimpleLocks::initialize_at(pointer);
        &mut *pointer
    };
    // SAFETY: independent exclusive permanent allocations are initialized in place.
    let (wait_jobs, waits) = unsafe {
        let jobs = (*WAIT_JOBS.0.get()).as_mut_ptr();
        let waits = (*WAITS.0.get()).as_mut_ptr();
        WaitQueue::initialize_at(jobs);
        Waits::initialize_at(waits);
        (&mut *jobs, &mut *waits)
    };
    // SAFETY: the table of descriptions is exclusive permanent storage; every field is written first.
    let descriptions = unsafe {
        let pointer = (*DESCRIPTION_TABLE.0.get()).as_mut_ptr();
        ramfs::Descriptions::initialize_at(pointer);
        &mut *pointer
    };
    // SAFETY: the pool of tables is zeroed permanent storage; its stack of free ones is written first.
    let wides = unsafe {
        let pointer = (*WIDE_TABLES.0.get()).as_mut_ptr();
        ramfs::Wides::initialize_at(pointer);
        &mut *pointer
    };
    // SAFETY: RAM is exclusive permanent storage; every field is written first.
    let ram = unsafe {
        let pointer = (*RAM.0.get()).as_mut_ptr();
        Ram::initialize_at(pointer, now, state, descriptions, wides, data, tree);
        &mut *pointer
    };
    if let Some(image) = image {
        image_layers(ram, image, now);
    }
    let level = sys::thread_info(&start.thread).map_or(1, |info| info.base);
    let Ok(channel) = sys::channel_create(level) else {
        return 2;
    };
    let mapper = mapper::Mapper::start(&start.process, &channel, level).ok();
    if rt::service::register(&start.parent, &channel).is_err() {
        return 3;
    }
    let Ok(wait_view) = sys::handle_label(&channel, Rights::RECEIVE, WAIT_TIMER_LABEL, level)
    else {
        return 3;
    };
    let Ok(wait_timer) = sys::timer_create(&wait_view, level) else {
        return 3;
    };
    let Ok(pace_view) = sys::handle_label(&channel, Rights::RECEIVE, PACE_TIMER_LABEL, level)
    else {
        return 3;
    };
    let Ok(pace_timer) = sys::timer_create(&pace_view, level) else {
        return 3;
    };
    let Ok(reclaim_view) = sys::handle_label(&channel, Rights::RECEIVE, RECLAIM_TIMER_LABEL, level)
    else {
        return 3;
    };
    let Ok(reclaim_timer) = sys::timer_create(&reclaim_view, level) else {
        return 3;
    };
    let Ok(audit_view) = sys::handle_label(&channel, Rights::RECEIVE, AUDIT_TIMER_LABEL, level)
    else {
        return 3;
    };
    let Ok(audit_timer) = sys::timer_create(&audit_view, level) else {
        return 3;
    };
    let Ok(ipc_notify) = sys::handle_label(
        &channel,
        Rights::NOTIFY | Rights::TRANSFER | Rights::DUPLICATE,
        IPC_JOBS_LABEL,
        level,
    ) else {
        return 3;
    };
    let heartbeat = Heartbeat {
        to: &start.parent,
        period_ns,
        priority: level,
    };
    let config = Config {
        issued: 0,
        heartbeat: Some(heartbeat),
    };
    rt::println!(
        "ramfs: storage pages={} tables={} bytes",
        ramfs::storage::PAGES,
        core::mem::size_of::<ramfs::storage::State>()
            + core::mem::size_of::<Tables>()
            + core::mem::size_of::<Index>()
            + core::mem::size_of::<SimpleLocks>()
            + core::mem::size_of::<WaitQueue>()
            + core::mem::size_of::<Waits<Handle<Channel>>>()
            + core::mem::size_of::<Ram<'static>>()
            + core::mem::size_of::<ramfs::Descriptions>()
            + core::mem::size_of::<ramfs::Wides>()
    );
    rt::println!(
        "ramfs: layers bytes={}",
        ramfs::storage::layers::LAYERS_BYTES
    );
    // The loop is this thread: it works under its budget from here on, and a budget the kernel
    // refuses is a start error, since the thread would run without a limit.
    match rt::budget::bind("ramfs", "serve", serve, &start.thread) {
        // The handle stays, for the counters the profile prints (`calls`) and the span of an
        // audit round that the steps line tells.
        Ok(budget) => {
            #[cfg(any(feature = "profile", feature = "audit-readout"))]
            if let Some(budget) = budget {
                kept_budget::keep(budget);
            }
            #[cfg(not(any(feature = "profile", feature = "audit-readout")))]
            drop(budget);
        }
        Err(_) => return 10,
    }
    rt::println!("ramfs: ready");
    // SAFETY: only the main thread reaches TABLES, here once.
    let tables = unsafe {
        let pointer = (*TABLES.0.get()).as_mut_ptr();
        Tables::initialize_at(pointer);
        &mut *pointer
    };
    let mut fs = Fs {
        ram,
        locks,
        wait_jobs,
        waits,
        wait_timer,
        _wait_view: wait_view,
        wait_timer_armed: false,
        pace_timer,
        _pace_view: pace_view,
        reclaim_timer,
        _reclaim_view: reclaim_view,
        reclaim_share: ramfs::maintenance::Share::new(RECLAIM_WINDOW_NS, RECLAIM_BUDGET_NS),
        reclaim_paused: false,
        audit_timer,
        _audit_view: audit_view,
        audit_ready_ns: 0,
        audit_armed: false,
        audit_step_ns: AUDIT_STEP_NS,
        occupied: ramfs::maintenance::Occupancy::new(),
        audit_rounds: 0,
        #[cfg(feature = "audit-readout")]
        audit_span: AuditSpan::default(),
        lock_share: ramfs::maintenance::Share::new(LOCK_WINDOW_NS, LOCK_BUDGET_NS),
        lock_paused: false,
        lock_sweep: SweepCursor::default(),
        ipc_notify,
        ipc_armed: false,
        ipc_arm_tries: 0,
        ipc_jobs_pending: false,
        segment_unlink: None,
        segment_refusals: 0,
        lock_sweep_pending: false,
        lock_maintenance_turn: false,
        parked_turn_last: false,
        lock_busy: 0,
        lock_turn_ran: false,
        request_began: 0,
        lock_maintenance_work: 0,
        lifetimes: None,
        legacy_pending: true,
        time_source,
        #[cfg(feature = "image-info-probe")]
        image_info_backing: Handle::borrowed(backing.raw()),
        #[cfg(feature = "image-info-probe")]
        image_info_fault: None,
        process: Handle::borrowed(start.process.raw()),
        channel: Handle::borrowed(channel.raw()),
        parent: Handle::borrowed(start.parent.raw()),
        notary: None,
        // Optional dependency is resolved before serving; request steps never
        // include an init connection round trip. Standalone profiles omit it.
        pipe_broker: rt::service::connect(&start.parent, "pipe").ok(),
        given: 0,
        passes: &mut tables.passes,
        level,
        births: &mut tables.births,
        clones: &mut tables.clones,
        places: &tables.places,
        identities: &mut tables.identities,
        jobs: &mut tables.jobs,
        job_generations: &mut tables.job_generations,
        seconds: &mut tables.seconds,
        generations: None,
        maintenance: ramfs::maintenance::Cursor::default(),
        maintenance_burst: ramfs::maintenance::Burst::default(),
        next_audit_ns: 0,
        maintenance_jobs: false,
        departure_turn: false,
        departures: ramfs::maintenance::Departures::new(SESSIONS + BIRTHS),
        data_gc_turn: false,
        #[cfg(feature = "steps")]
        steps_reclaim_owner: None,
        orphan_cursor: 0,
        orphan_count: 0,
        cancel_reported: 0,
        mapper,
        mapping: Mapping::Idle,
        #[cfg(feature = "layer-probe")]
        refuse_unmap: false,
        layer_pending: None,
        layer_memory: None,
        layer_channels: [const { None }; LAYERS_MAX],
        layer_sizes: [0; LAYERS_MAX],
        layer_levels: [1; LAYERS_MAX],
    };
    // Prepare the authentic notary page after publishing the RAM endpoint.
    // Standalone boot profiles may have no Process service.
    let _ = fs.notary_register();
    let _ = fs.register_lifetimes();
    #[cfg(feature = "steps")]
    {
        rt::service::report_steps(2);
        rt::service::table_steps();
    }
    let _ = rt::service::run_in(&channel, &mut fs, config, &mut tables.sessions);
    4
}

/// The calls the service answered (feature `profile`): every request, the reads among them
/// (READ, READ_AT, READ_FD_INTO, READ_AT_FD_INTO) and SNAPSHOT_FD. A record goes to the console at
/// most every 100 ms and only when a counter changed, so an idle service prints nothing.
/// The handle of the request thread's budget, kept for the records of the profile and of the
/// audit readout.
#[cfg(any(feature = "profile", feature = "audit-readout"))]
mod kept_budget {
    use core::sync::atomic::{AtomicU64, Ordering};

    /// The value of the handle, 0 for none.
    static BUDGET: AtomicU64 = AtomicU64::new(0);

    pub fn keep(budget: rt::Handle<rt::handle::Budget>) {
        BUDGET.store(budget.into_raw().0, Ordering::Relaxed);
    }

    /// The counters of the budget: the time its thread ran under it and the times it ran out,
    /// both since the start.
    /// The time in ticks and the overruns, zero when the budget is not kept.
    #[cfg(feature = "audit-readout")]
    pub fn counters() -> (u64, u64) {
        info().map_or((0, 0), |i| (i.ran, i.overruns))
    }

    pub fn info() -> Option<rt::abi::BudgetInfo> {
        match BUDGET.load(Ordering::Relaxed) {
            0 => None,
            raw => {
                let budget = rt::Handle::<rt::handle::Budget>::borrowed(rt::abi::Handle(raw));
                rt::sys::budget_info(&budget).ok()
            }
        }
    }
}

/// What the line that closes a round of the audit tells: the state at its opening, the state at
/// the close of the round before it (for the gap between the two), and the longest parts of the
/// steps of the round.
#[cfg(feature = "audit-readout")]
#[derive(Default)]
struct AuditSpan {
    began_ns: u64,
    ran_ticks: u64,
    overruns: u64,
    steps: u32,
    /// The close of the round before: the time, the budget's `ran` and `overruns`.
    closed_ns: u64,
    closed_ran_ticks: u64,
    closed_overruns: u64,
    /// The gap from that close to this opening: the span, and the budget's `ran` (ticks) and
    /// `overruns` over it.
    gap_ns: u64,
    gap_ran_ticks: u64,
    gap_overruns: u64,
}

#[cfg(feature = "audit-readout")]
impl AuditSpan {
    fn open(&mut self, now: u64) {
        let (ran_ticks, overruns) = kept_budget::counters();
        *self = Self {
            began_ns: now,
            ran_ticks,
            overruns,
            gap_ns: now.saturating_sub(self.closed_ns),
            gap_ran_ticks: ran_ticks.saturating_sub(self.closed_ran_ticks),
            gap_overruns: overruns.saturating_sub(self.closed_overruns),
            closed_ns: self.closed_ns,
            closed_ran_ticks: self.closed_ran_ticks,
            closed_overruns: self.closed_overruns,
            ..Self::default()
        };
    }

    fn close(&mut self, round: u32, now: u64) {
        let (ran_ticks, overruns) = kept_budget::counters();
        rt::println!(
            "ramfs: audit round {round} steps {} span_us {} ran_us {} overruns {} gap_us {} gap_ran_us {} gap_overruns {}",
            self.steps,
            now.saturating_sub(self.began_ns) / 1000,
            rt::time::ticks_to_ns(ran_ticks.saturating_sub(self.ran_ticks)) / 1000,
            overruns.saturating_sub(self.overruns),
            self.gap_ns / 1000,
            rt::time::ticks_to_ns(self.gap_ran_ticks) / 1000,
            self.gap_overruns,
        );
        self.closed_ns = now;
        self.closed_ran_ticks = ran_ticks;
        self.closed_overruns = overruns;
    }
}

#[cfg(feature = "profile")]
mod calls {
    use core::sync::atomic::{AtomicU64, Ordering};
    use proto_fs::Method;

    static CALLS: AtomicU64 = AtomicU64::new(0);
    static READS: AtomicU64 = AtomicU64::new(0);
    static SNAPS: AtomicU64 = AtomicU64::new(0);
    static PRINTED: AtomicU64 = AtomicU64::new(0);
    static NEXT: AtomicU64 = AtomicU64::new(0);
    static ID: AtomicU64 = AtomicU64::new(0);
    pub fn count(method: u16) {
        CALLS.fetch_add(1, Ordering::Relaxed);
        match Method::from_number(method) {
            Some(Method::Read | Method::ReadAt | Method::ReadFdInto | Method::ReadAtFdInto) => {
                READS.fetch_add(1, Ordering::Relaxed);
            }
            Some(Method::SnapshotFd) => {
                SNAPS.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        let now = rt::time::now();
        if now >= NEXT.load(Ordering::Relaxed) {
            report(now);
        }
    }

    /// The record of the counters when they changed since the last one and 100 ms have passed
    /// (the service's notifications, the heartbeat among them, call it, so an idle service shows
    /// its last counters within a heartbeat).
    pub fn flush() {
        let now = rt::time::now();
        if now >= NEXT.load(Ordering::Relaxed) {
            report(now);
        }
    }

    fn report(now: u64) {
        let calls = CALLS.load(Ordering::Relaxed);
        if calls == PRINTED.load(Ordering::Relaxed) {
            return;
        }
        NEXT.store(now + rt::time::frequency() / 10, Ordering::Relaxed);
        PRINTED.store(calls, Ordering::Relaxed);
        let id = ID.fetch_add(1, Ordering::Relaxed) + 1;
        // The time the request thread ran under its budget and the times the budget ran out, since
        // the start.
        let (ran_us, overruns) = crate::kept_budget::info().map_or((0, 0), |i| {
            (rt::time::ticks_to_ns(i.ran) / 1000, i.overruns)
        });
        rt::println!(
            "ramfs: prof {id} calls {calls} reads {} snaps {} budget_ran_us {ran_us} budget_overruns {overruns}",
            READS.load(Ordering::Relaxed),
            SNAPS.load(Ordering::Relaxed)
        );
    }
}

/// What the mapping thread is doing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mapping {
    Idle,
    /// Mapping the object of layer record `.0` for an attach.
    Attaching(usize),
    /// Unmapping layer record `.0`, which has no place left.
    Releasing(usize),
}

struct Fs {
    /// The thread that maps and unmaps the objects of layers, and what it does now.
    mapper: Option<mapper::Mapper>,
    mapping: Mapping,
    #[cfg(feature = "layer-probe")]
    refuse_unmap: bool,
    /// The reply to the LayerStart of an attach, which waits for the mapping.
    layer_pending: Option<Pending>,
    /// The object the thread is mapping, kept until its outcome is taken.
    layer_memory: Option<Handle<Memory>>,
    /// For each layer record: the channel to tell its client of the release, the size of the
    /// mapping and the level the client named.
    layer_channels: [Option<Handle<Channel>>; LAYERS_MAX],
    layer_sizes: [u64; LAYERS_MAX],
    layer_levels: [u8; LAYERS_MAX],
    ram: &'static mut Ram<'static>,
    locks: &'static mut SimpleLocks,
    wait_jobs: &'static mut WaitQueue,
    waits: &'static mut Waits<Handle<Channel>>,
    wait_timer: Handle<Timer>,
    _wait_view: Handle<Channel>,
    wait_timer_armed: bool,
    /// Ends the pause of lock maintenance at the end of its window.
    pace_timer: Handle<Timer>,
    _pace_view: Handle<Channel>,
    reclaim_timer: Handle<Timer>,
    _reclaim_view: Handle<Channel>,
    reclaim_share: ramfs::maintenance::Share,
    reclaim_paused: bool,
    /// Ends the wait of the audit between two of its steps.
    audit_timer: Handle<Timer>,
    _audit_view: Handle<Channel>,
    /// The time from which the audit may take its next step.
    audit_ready_ns: u64,
    /// Whether the audit waits for its timer.
    audit_armed: bool,
    /// The time between the steps of the open round.
    audit_step_ns: u64,
    /// The places that may hold a session, a birth or a departure (sessions first, then births):
    /// the audit passes the others by this map. A bit is set when a place is given out and
    /// cleared only where the service frees the place itself.
    occupied: ramfs::maintenance::Occupancy<{ (SESSIONS + BIRTHS).div_ceil(64) }>,
    /// The rounds of the audit that ended.
    audit_rounds: u32,
    /// The round of the audit that is open, as the steps line tells it.
    #[cfg(feature = "audit-readout")]
    audit_span: AuditSpan,
    lock_share: ramfs::maintenance::Share,
    lock_paused: bool,
    lock_sweep: SweepCursor,
    lock_sweep_pending: bool,
    lock_maintenance_turn: bool,
    /// Whether the last turn of the maintenance was the release of parked lock pages.
    parked_turn_last: bool,
    /// Nanoseconds the service spent in dispatches other than lock turns
    /// since the last lock turn ended.
    lock_busy: u64,
    lock_turn_ran: bool,
    request_began: u64,
    lock_maintenance_work: u8,
    lifetimes: Option<lifetime_page::Lifetimes>,
    legacy_pending: bool,
    time_source: clock_page::TimeSource,
    // The startup-owned backing outlives this service loop and every outgoing copy.
    #[cfg(feature = "image-info-probe")]
    image_info_backing: ManuallyDrop<Handle<Memory>>,
    #[cfg(feature = "image-info-probe")]
    image_info_fault: Option<(u32, u32, u64, u32)>,
    /// The service's own process, to map the object of a READ_INTO in.
    process: ManuallyDrop<Handle<rt::handle::Process>>,
    /// The service's channel, which its own sessions are copies of, and
    /// its connection to init, which gives the notary session.
    channel: ManuallyDrop<Handle<Channel>>,
    parent: ManuallyDrop<Handle<Channel>>,
    /// The notary session with the process service (init's VOUCHERS),
    /// asked for at the first OPEN_EXEC.
    notary: Option<Handle<Channel>>,
    /// Init authorizes this service alone to prepare exact named pipe grants.
    pipe_broker: Option<Handle<Channel>>,
    /// The copy of the service's channel that the pipe service is given (with
    /// NOTIFY alone) to tell of jobs nobody asked for, whether it has been
    /// given, the tries to give it, and whether such a notice came.
    ipc_notify: Handle<Channel>,
    ipc_armed: bool,
    ipc_arm_tries: u8,
    ipc_jobs_pending: bool,
    /// The removal of the file of a segment under way, a portion to a call of
    /// IPC_JOBS or a turn of maintenance.
    segment_unlink: Option<ramfs::namespace::StagedUnlink>,
    /// The cleanups of such removals the storage refused.
    segment_refusals: u32,
    /// The sessions the service gave itself so far.
    given: u64,
    /// The unspent passes of SCM_RIGHTS (EXPORT), each holding a reference of a description.
    passes: &'static mut ramfs::passes::Passes,
    level: u8,
    /// The descriptors of the sessions Clone made that sent nothing yet,
    /// by their labels: the session's first request takes them, and the
    /// end of its last copy closes them.
    births: &'static mut [Option<(u64, Fds)>; BIRTHS],
    /// The clones alive, bounded for each client and in all.
    clones: &'static mut Clones<CLONES, { ramfs::places::SLOT_BITS }>,
    places: &'static ramfs::places::Places,
    identities: &'static mut Identities,
    jobs: &'static mut [Option<ResolveJob>; ramfs::storage::PREPARATIONS],
    job_generations: &'static mut [u64; ramfs::storage::PREPARATIONS],
    seconds: &'static mut Seconds,
    generations: Option<Handle<Memory>>,
    maintenance: ramfs::maintenance::Cursor,
    maintenance_burst:
        ramfs::maintenance::Burst<{ 4 * ramfs::storage::PREPARATIONS + 2 * (SESSIONS + BIRTHS) }>,
    next_audit_ns: u64,
    maintenance_jobs: bool,
    departure_turn: bool,
    departures: ramfs::maintenance::Departures<{ (SESSIONS + BIRTHS).div_ceil(64) }>,
    data_gc_turn: bool,
    /// The steps fixture retains queued nodes until the measured commit.
    #[cfg(feature = "steps")]
    steps_reclaim_owner: Option<u64>,
    orphan_cursor: u8,
    orphan_count: u16,
    /// The refused steps of a cancel the service has printed so far.
    cancel_reported: u32,
}

/// The waiters of a lock a notice or a request tells at most (each is a call of the kernel, and
/// the step of the service is bounded): the rest are marked for the sweep of the service's own
/// work.
const WAKES: usize = 2;

/// The clones the service keeps alive at most: one for each record of the
/// process service and room beside them.
const CLONES: usize = 320;

/// Clones whose sessions sent nothing yet, at most: past them, Clone is
/// LIMIT_REACHED. A child that never touches a file keeps its birth, so
/// there is room for every record and its transient binding preparation.
const BIRTHS: usize = CLONES;
/// A description's count of references (16 bits) never overflows: each session and
/// each birth holds a description once.
const _: () = assert!(SESSIONS + BIRTHS < u16::MAX as usize);
/// A label has one place, as a birth and then as a session: the places can all hold tables.
// One table per place: a label holds a table from its first number to the end of its
// cleanup, and its place is given back after.
const _: () = assert!(SESSIONS == ramfs::WIDES);

/// The identity channels of the sessions, by index, with a list of the
/// free indexes: taking one costs the same with any number alive.
struct Identities {
    slots: [Option<IdentityChannel>; SESSIONS],
    next: [u16; SESSIONS],
    free: u16,
}
impl Identities {
    /// What `new` makes, in place in zeroed memory (the service's `.bss`).
    ///
    /// # Safety
    /// `at` is valid for writes, exclusive and zeroed.
    unsafe fn initialize_at(at: *mut Self) {
        use core::ptr::addr_of_mut;
        // SAFETY: each field is in bounds and written once.
        unsafe {
            rt::bss::fill_none(addr_of_mut!((*at).slots));
            let next = addr_of_mut!((*at).next).cast::<u16>();
            for i in 0..SESSIONS {
                next.add(i).write(if i + 1 < SESSIONS {
                    (i + 1) as u16
                } else {
                    u16::MAX
                });
            }
        }
    }

    /// The first free index, which the caller fills at once.
    fn take_free(&mut self) -> Option<usize> {
        let i = usize::from(self.free);
        if self.free == u16::MAX {
            return None;
        }
        self.free = self.next[i];
        Some(i)
    }
    /// The identity at `i` goes; its index is free again.
    fn release(&mut self, i: usize) {
        if self.slots[i].take().is_some() {
            self.next[i] = self.free;
            self.free = i as u16;
        }
    }
}
impl core::ops::Deref for Identities {
    type Target = [Option<IdentityChannel>; SESSIONS];
    fn deref(&self) -> &Self::Target {
        &self.slots
    }
}
impl core::ops::DerefMut for Identities {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.slots
    }
}

/// The tables of the sessions and of the births, in `.bss`: too big for
/// the service's stack.
struct ImageContext {
    token: Token,
    private: Option<Handle<Channel>>,
    transfer: Option<Handle<Channel>>,
}
struct IdentityChannel {
    label: u64,
    channel: Handle<Channel>,
    offered: Option<Handle<Channel>>,
    previous: Option<Handle<Channel>>,
    admission: Admission,
    pending: bool,
    require: bool,
    purpose: BindingPurpose,
    original: Binding,
    original_root: Root,
    audit: CleanupAudit,
    image: Option<ImageContext>,
}
struct Tables {
    places: ramfs::places::Places,
    passes: ramfs::passes::Passes,
    clones: Clones<CLONES, { ramfs::places::SLOT_BITS }>,
    sessions: [Option<Session<Fds, 0>>; SESSIONS],
    births: [Option<(u64, Fds)>; BIRTHS],
    identities: Identities,
    jobs: [Option<ResolveJob>; ramfs::storage::PREPARATIONS],
    job_generations: [u64; ramfs::storage::PREPARATIONS],
    seconds: Seconds,
}
struct Bss(UnsafeCell<core::mem::MaybeUninit<Tables>>);
// SAFETY: only the main thread reaches it, once (`main`).
unsafe impl Sync for Bss {}
static TABLES: Bss = Bss(UnsafeCell::new(core::mem::MaybeUninit::zeroed()));

impl Tables {
    /// The tables as `new` makes them, in place: the zeroed `.bss` holds
    /// them, and only the non-zero bytes (the `None`s of the arrays, the
    /// lists of free places) are written, so the image carries no zeros for
    /// the 2.9 MB of tables.
    ///
    /// # Safety
    /// `tables` is valid for writes, exclusive and zeroed.
    #[inline(never)]
    unsafe fn initialize_at(tables: *mut Tables) {
        use core::ptr::addr_of_mut;
        // SAFETY: each field is in bounds and written once.
        unsafe {
            addr_of_mut!((*tables).places).write(ramfs::places::Places::new());
            addr_of_mut!((*tables).passes).write(ramfs::passes::Passes::new());
            // A new table of clones is all zeros.
            rt::bss::fill_none(addr_of_mut!((*tables).sessions));
            rt::bss::fill_none(addr_of_mut!((*tables).births));
            Identities::initialize_at(addr_of_mut!((*tables).identities));
            rt::bss::fill_none(addr_of_mut!((*tables).jobs));
            addr_of_mut!((*tables).job_generations).write([0; ramfs::storage::PREPARATIONS]);
            Seconds::initialize_at(addr_of_mut!((*tables).seconds));
        }
    }
}

impl Fs {
    /// The index of the birth of the session `label`: its slot.
    fn birth_index(label: u64) -> usize {
        (label & ((1 << ramfs::places::SLOT_BITS) - 1)) as usize
    }

    /// The index of the identity channel of the image `outcome` names: the
    /// index it was prepared with, if the channel there still has its label.
    fn image_identity(&self, outcome: &ramfs::image::ImageOutcome) -> Option<usize> {
        let i = usize::from(outcome.identity);
        self.identities
            .get(i)?
            .as_ref()
            .is_some_and(|identity| identity.label == outcome.label)
            .then_some(i)
    }

    fn lock_custody_empty(
        wait_queue: &WaitQueue,
        places: &ramfs::places::Places,
        fds: &Fds,
        label: u64,
    ) -> bool {
        fds.custody_empty()
            && fds.wait_departure == 16
            && !wait_queue.retains(places.place(label), label)
    }

    fn pipe_broker(&self) -> Result<&Handle<Channel>, u32> {
        self.pipe_broker.as_ref().ok_or(proto_fs::RESOLVING)
    }
    fn fifo_slot(&self, fds: &Fds, label: u64, key: proto_fs::OpenKey) -> Option<usize> {
        fds.resolvers.iter().filter(|&&id| id != 0).find_map(|&id| {
            let i = self.job_slot(id, label).ok()?;
            let job = self.jobs[i].as_ref()?;
            (job.open_key == Some(key) && matches!(job.operation, JobOperation::Fifo(_)))
                .then_some(i)
        })
    }
    /// One exact broker cancellation completes before the hidden RAM fd can retire.
    fn cancel_fifo(
        &mut self,
        fds: &mut Fds,
        label: u64,
        key: proto_fs::OpenKey,
    ) -> Result<(), u32> {
        let Some(i) = self.fifo_slot(fds, label, key) else {
            return Ok(());
        };
        let JobOperation::Fifo(receipt) = &self.jobs[i].as_ref().unwrap().operation else {
            unreachable!()
        };
        let open = receipt.open();
        let mut request = proto_wire::Writer::new();
        proto_pipe::BrokerCancel {
            client: label,
            open,
        }
        .write(&mut request)
        .map_err(|_| proto_wire::BAD_SIZE)?;
        let reply =
            sys::send(self.pipe_broker()?, request.as_bytes()).map_err(|_| proto_fs::RESOLVING)?;
        let mut buffer = [0; rt::abi::MESSAGE_MAX];
        ramfs::fifo::cancel_status(reply.bytes(&mut buffer), reply.handles.len())?;
        self.retire_fifo(fds, i);
        Ok(())
    }
    fn retire_fifo(&mut self, fds: &mut Fds, i: usize) {
        let job = self.jobs[i].take().expect("paid FIFO job");
        let JobOperation::Fifo(receipt) = job.operation else {
            unreachable!()
        };
        receipt
            .release(&mut self.ram.storage)
            .expect("retained FIFO inode");
        self.ram.storage.release_preparation(job.root);
        *fds.resolvers
            .iter_mut()
            .find(|id| **id == job.id)
            .expect("own preparation") = 0;
    }
    fn fifo_request(&mut self, fds: &mut Fds, r: &mut Request<'_>) -> Answer {
        if proto_fs::is_loaders(r.label()) {
            return status(proto_fs::PERMISSION);
        }
        if r.method() == Method::OpenFifoAck as u16 {
            if !r.handles.is_empty() {
                return Answer::Status(Status::BadSize);
            }
            let ack = match proto_fs::FifoAck::read(r.body()) {
                Ok(ack) => ack,
                Err(error) => return Answer::Status(error),
            };
            if let Some(i) = self.fifo_slot(fds, r.label(), ack.key) {
                let JobOperation::Fifo(receipt) = &mut self.jobs[i].as_mut().unwrap().operation
                else {
                    unreachable!()
                };
                if let Err(code) = receipt.ack(ack) {
                    return status(code);
                }
                if let Err(code) = self.ram.ack_fifo(fds, ack) {
                    return status(code);
                }
                self.retire_fifo(fds, i);
                return Answer::Status(Status::Ok);
            }
            return match self.ram.fifo_acked(fds, ack) {
                Ok(true) => Answer::Status(Status::Ok),
                Ok(false) => status(proto_fs::OPEN_RETIRED),
                Err(code) => status(code),
            };
        }
        let request = match proto_fs::FifoGrant::read(r.body()) {
            Ok(request) => request,
            Err(error) => return Answer::Status(error),
        };
        if r.handles.len() > 1 {
            return Answer::Status(Status::BadSize);
        }
        if let Err(code) = self.authenticate(fds, r.label()) {
            if r.handles.len() == 1
                && let Ok(offered) = r.handles.take::<Channel>(0)
            {
                let _ = r.reply().u32(code);
                return Answer::Reply([offered.erase()].into());
            }
            return status(code);
        }
        let broker = if let Some(i) = self.fifo_slot(fds, r.label(), request.key) {
            let JobOperation::Fifo(receipt) = &self.jobs[i].as_ref().unwrap().operation else {
                unreachable!()
            };
            if receipt.request != request {
                return status(proto_fs::PERMISSION);
            }
            receipt.broker
        } else {
            let ack = proto_fs::FifoAck {
                key: request.key,
                ticket_slot: request.ticket_slot,
                ticket_generation: request.ticket_generation,
            };
            match self.ram.fifo_acked(fds, ack) {
                Ok(false) => (),
                Ok(true) => return status(proto_fs::OPEN_RETIRED),
                Err(code) => return status(code),
            }
            if r.handles.len() != 1 {
                return status(proto_fs::OPEN_RETIRED);
            }
            if !fds.preparation_available() {
                return status(proto_fs::TOO_MANY_OPEN_FILES);
            }
            if self.jobs.iter().flatten().any(|j| {
                j.owner == r.label() && j.open_key.is_some_and(|key| key.slot == request.key.slot)
            }) {
                return status(proto_fs::TOO_MANY_OPEN_FILES);
            }
            let Some(place) = fds.resolvers.iter().position(|&id| id == 0) else {
                return status(proto_fs::TOO_MANY_OPEN_FILES);
            };
            let Some(i) = self.jobs.iter().position(Option::is_none) else {
                return status(proto_fs::TOO_MANY_OPEN_FILES);
            };
            let Some(next) = self.job_generations[i]
                .checked_add(1)
                .filter(|&n| n < 1 << 56)
            else {
                return status(proto_fs::TOO_MANY_OPEN_FILES);
            };
            let inode = match self.ram.fifo_open(fds, request) {
                Ok(inode) => inode,
                Err(code) => return status(code),
            };
            // No request reached the broker yet. A missing connection must
            // not leave a preparation whose cancellation can never be sent.
            if let Err(code) = self.pipe_broker() {
                if let Ok(offered) = r.handles.take::<Channel>(0) {
                    let _ = r.reply().u32(code);
                    return Answer::Reply([offered.erase()].into());
                }
                return status(proto_fs::PERMISSION);
            }
            let broker = proto_pipe::BrokerPrepare {
                ticket: proto_pipe::NamedTicket {
                    slot: request.ticket_slot,
                    generation: request.ticket_generation,
                },
                client: r.label(),
                open: proto_pipe::NamedTicket {
                    slot: request.key.slot,
                    generation: request.key.generation,
                },
                inode: proto_pipe::NamedTicket {
                    slot: u32::from(inode.slot),
                    generation: inode.generation,
                },
                flags: request.flags,
            };
            let charge = match self.ram.storage.charge_preparation(fds.root) {
                Ok(charge) => charge,
                Err(code) => return status(code),
            };
            let receipt = ramfs::fifo::Receipt {
                request,
                broker,
                phase: ramfs::fifo::Phase::Pending,
            };
            if let Err(code) = receipt.retain(&mut self.ram.storage) {
                self.ram.storage.release_preparation(charge);
                return status(code);
            }
            let id = next << 8 | i as u64;
            self.job_generations[i] = next;
            self.jobs[i] = Some(ResolveJob {
                id,
                owner: r.label(),
                root: charge,
                real: false,
                authority: fds.binding.stamp(),
                operation: JobOperation::Fifo(receipt),
                open_key: Some(request.key),
                raw_base: (0, 0),
                abandoned: false,
            });
            fds.resolvers[place] = id;
            broker
        };
        let mut wire = proto_wire::Writer::new();
        if broker.write(&mut wire).is_err() {
            return Answer::Status(Status::BadSize);
        }
        let channel = match self.pipe_broker() {
            Ok(channel) => channel,
            Err(code) => {
                if r.handles.len() == 1
                    && let Ok(offered) = r.handles.take::<Channel>(0)
                {
                    let _ = r.reply().u32(code);
                    return Answer::Reply([offered.erase()].into());
                }
                return status(code);
            }
        };
        let mut reply = if r.handles.len() == 1 {
            let offered = match r.handles.take::<Channel>(0) {
                Ok(offered) => offered,
                Err(_) => return status(proto_fs::PERMISSION),
            };
            match sys::send_handles(channel, wire.as_bytes(), [offered.erase()]) {
                Ok(reply) => reply,
                Err(refused) => {
                    if let Some(back) = refused.back {
                        let _ = r.reply().u32(proto_fs::RESOLVING);
                        return Answer::Reply(back);
                    }
                    return status(proto_fs::RESOLVING);
                }
            }
        } else {
            match sys::send(channel, wire.as_bytes()) {
                Ok(reply) => reply,
                Err(_) => return status(proto_fs::RESOLVING),
            }
        };
        let mut buffer = [0; rt::abi::MESSAGE_MAX];
        let outcome = match proto_pipe::NamedReply::parse(proto_wire::Reader::new(
            reply.bytes(&mut buffer),
        )) {
            Ok(outcome) => outcome,
            Err(error) => return Answer::Status(error),
        };
        if outcome.ticket != broker.ticket || reply.handles.len() > 1 {
            return status(proto_fs::PERMISSION);
        }
        if outcome.write(r.reply()).is_err() {
            return Answer::Status(Status::BadSize);
        }
        if reply.handles.is_empty() {
            return Answer::Reply(Outgoing::new());
        }
        match reply.handles.take::<Channel>(0) {
            Ok(grant) => Answer::Reply([grant.erase()].into()),
            Err(_) => status(proto_fs::PERMISSION),
        }
    }
    /// The index of the birth of `label`, if it holds one.
    fn birth_slot(&self, label: u64) -> Option<usize> {
        let i = Self::birth_index(label);
        self.births
            .get(i)?
            .as_ref()
            .is_some_and(|(l, _)| *l == label)
            .then_some(i)
    }

    /// A dead or superseded authority releases one retained reference per pass.
    fn cleanup_step(&mut self, fds: &mut Fds, label: u64) -> bool {
        // The logical death of a departed session's descriptors goes on by portions: a
        // session holds up to 1 072 numbers, and one step detaches `CLONE_PORTION`.
        if fds.departed && !self.ram.detached(fds) {
            self.ram.detach_session_descriptions(fds, self.locks);
            return true;
        }
        if fds.departed && fds.wait_departure < 16 {
            self.waits.departure(
                self.wait_jobs,
                &mut self.ram.storage,
                self.places.place(label),
                label,
                usize::from(fds.wait_departure),
                8,
            );
            fds.wait_departure += 8;
            self.refresh_wait_timer();
            return true;
        }
        if fds
            .binding
            .snapshot_ref()
            .is_some_and(|who| generation(who.index as usize) & proto_process::GENERATION_DEAD != 0)
        {
            let unfinished = fds.binding_preparation.is_some();
            self.drop_identity(fds);
            fds.binding = Binding::Cleanup;
            if unfinished || fds.binding_outcome.is_none() {
                fds.binding_outcome = Some(proto_fs::PERMISSION);
            }
            return true;
        }
        #[cfg(feature = "auth-probe")]
        if fds.auth_probe_hold
            && fds.binding_preparation.is_some()
            && fds
                .binding
                .snapshot_ref()
                .is_some_and(|who| generation(who.index as usize) == who.generation)
        {
            return false;
        }
        if fds.binding_preparation.is_some() {
            let mut progress = true;
            let _ = self.binding_phase(fds, label, &mut progress);
            return progress;
        }
        if self
            .identities
            .get(fds.authority_index as usize)
            .and_then(Option::as_ref)
            .is_some_and(|identity| {
                identity.purpose == BindingPurpose::Audit
                    && !identity.audit.cached(
                        fds.binding
                            .snapshot_ref()
                            .map_or(0, |who| generation(who.index as usize)),
                    )
            })
        {
            return self.audit_step(fds, label);
        }
        if fds.binding.snapshot_ref().is_some() {
            let result = self.authenticate(fds, label);
            if fds.binding_preparation.is_some() {
                return true;
            }
            if result == Err(proto_fs::TOO_MANY_OPEN_FILES) {
                let Some(who) = fds.binding.snapshot_ref() else {
                    return false;
                };
                let current = generation(who.index as usize);
                let Some(identity) = self
                    .identities
                    .get_mut(fds.authority_index as usize)
                    .and_then(Option::as_mut)
                else {
                    fds.binding = Binding::Cleanup;
                    return true;
                };
                if identity.audit.cached(current) && identity.original == fds.binding {
                    return false;
                }
                identity.audit.start(&mut identity.admission, current);
                identity.original = fds.binding;
                identity.original_root = fds.root;
                identity.purpose = BindingPurpose::Audit;
                return true;
            }
        }
        if !matches!(fds.binding, Binding::Cleanup) {
            return false;
        }
        if fds.image_outcome.is_some() {
            self.clear_image_outcome(fds);
            return true;
        }
        if let Some(id) = fds.resolvers.iter().copied().find(|&id| id != 0) {
            if fds.departed
                && self
                    .job_slot(id, label)
                    .is_ok_and(|i| self.jobs[i].as_ref().is_some_and(|job| !job.abandoned))
            {
                self.abandon_job(id, label, fds);
                return true;
            }
            let before = (fds.resolvers, self.ram.storage.available().pages);
            self.cancel_job(id, label, Some(fds));
            return fds.resolvers != before.0 || self.ram.storage.available().pages > before.1;
        }
        #[cfg(feature = "auth-probe")]
        if fds.auth_probe_gc.take().is_some() {
            let _ = self
                .ram
                .storage
                .unlink(ramfs::storage::ROOT, b"auth-probe-gc", fds.root);
            return true;
        }
        if self.ram.release_step(fds) {
            return true;
        }
        self.drop_identity(fds);
        false
    }
    fn notary(&mut self) -> Option<&Handle<Channel>> {
        if self.notary.is_none() {
            self.notary = rt::service::connect(&self.parent, "posix").ok();
        }
        self.notary.as_ref()
    }

    /// A session of the service's own with `label` for a client.
    fn session(&mut self, label: u64) -> Result<Handle<Channel>, rt::abi::Error> {
        self.session_rights(label, Rights::SEND | Rights::TRANSFER)
    }
    fn session_rights(
        &mut self,
        label: u64,
        rights: Rights,
    ) -> Result<Handle<Channel>, rt::abi::Error> {
        let Some(next) = self.given.checked_add(1).filter(|n| *n < 1 << 46) else {
            self.places.release(label);
            return Err(abi::Error::LimitReached);
        };
        self.given = next;
        let made = sys::handle_label(&self.channel, rights, label, self.level);
        if made.is_err() {
            self.places.release(label);
        }
        made
    }

    /// The slot of births that the new `label` would take is occupied: by a birth of an
    /// earlier label whose place went back too early, or still departing. A stale one
    /// (its label has no place) is put on the departures, so that it is cleaned and its
    /// slot freed; the new label goes back to the free list and the caller refuses with
    /// an error that ends when that departure does. A live one is left alone.
    fn taken_birth(&mut self, label: u64) -> bool {
        ramfs::maintenance::birth_taken(
            self.places,
            &mut self.departures,
            SESSIONS,
            &mut self.births[..],
            Self::birth_index(label),
            label,
            |fds| Self::depart_fields(self.ram, self.locks, self.identities, fds),
        )
    }

    /// Prepayment retains one exact loading image before the SetId effect.
    fn prepare_image(
        &mut self,
        fds: &mut Fds,
        job: u64,
        token: Token,
        entry: u16,
    ) -> Result<(), u32> {
        let identity = self
            .identities
            .get(fds.authority_index as usize)
            .and_then(Option::as_ref)
            .ok_or(proto_fs::PERMISSION)?;
        let copy = sys::handle_duplicate(
            &identity.channel,
            Rights::NOTIFY | Rights::DUPLICATE | Rights::TRANSFER,
        )
        .map_err(|_| proto_fs::TOO_MANY_OPEN_FILES)?;
        let label = self
            .places
            .issue_image(self.given)
            .ok_or(proto_fs::TOO_MANY_OPEN_FILES)?;
        if self.taken_birth(label) {
            return Err(proto_fs::TOO_MANY_OPEN_FILES);
        }
        let mut child = Fds::default();
        child.binding = fds.binding;
        child.root = fds.root;
        let admitted = (|| {
            self.ram.hold_image(&mut child, token, entry)?;
            self.install_identity(&mut child, label, copy, false)?;
            let private = self
                .session_rights(label, Rights::SEND | Rights::DUPLICATE | Rights::TRANSFER)
                .map_err(|_| proto_fs::TOO_MANY_OPEN_FILES)?;
            let transfer = sys::handle_duplicate(&private, Rights::SEND | Rights::TRANSFER)
                .map_err(|_| proto_fs::TOO_MANY_OPEN_FILES)?;
            self.identities[child.authority_index as usize]
                .as_mut()
                .unwrap()
                .image = Some(ImageContext {
                token,
                private: Some(private),
                transfer: Some(transfer),
            });
            Ok(())
        })();
        if let Err(code) = admitted {
            self.drop_identity(&mut child);
            self.ram.release(&mut child);
            self.places.release(label);
            return Err(code);
        }
        // The image counts for the identity that waits for it.
        self.places.charge(label, user_of(&fds.binding));
        let identity = child.authority_index;
        self.occupied.set(SESSIONS + Self::birth_index(label));
        self.births[Self::birth_index(label)] = Some((label, child));
        fds.image_outcome = Some(ramfs::image::ImageOutcome {
            job,
            label,
            identity,
            token,
            phase: ramfs::image::ImagePhase::Prepared,
        });
        Ok(())
    }
    /// Source cleanup retires its private recovery copy while external copies retain the image.
    fn clear_image_outcome(&mut self, fds: &mut Fds) {
        let Some(outcome) = fds.image_outcome.take() else {
            return;
        };
        if outcome.phase == ramfs::image::ImagePhase::Prepared {
            // A prepared image can hold all 32 inherited descriptions too.
            self.closed(outcome.label);
        } else if let Some(i) = self.image_identity(&outcome)
            && let Some(image) = self.identities[i].as_mut().and_then(|i| i.image.as_mut())
        {
            image.private = None;
        }
    }
    fn finish_image_job(&mut self, fds: &mut Fds, id: u64, owner: u64) {
        let i = self.path_slot(id, owner).expect("exact executable job");
        let j = self.jobs[i].take().unwrap();
        let JobOperation::Path(path) = j.operation else {
            unreachable!()
        };
        path.resolver.release(&mut self.ram.storage);
        if let Some(second) = path.second {
            second.release(&mut self.ram.storage);
        }
        if j.root != NONE {
            self.ram.storage.release_preparation(j.root);
        }
        *fds.resolvers.iter_mut().find(|r| **r == id).unwrap() = 0;
    }
    fn open_exec(&mut self, fds: &mut Fds, r: &mut Request<'_>) -> Answer {
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let mut body = r.body();
        let descriptor = r.method() == Method::OpenExecFd as u16;
        let held = if descriptor {
            let (Ok(packed), Ok(generation)) = (body.u32(), body.u64()) else {
                return Answer::Status(Status::BadSize);
            };
            if generation == 0
                || packed & !(proto_fs::OPEN_FD_MASK | proto_fs::OPEN_DESCRIPTION_MASK) != 0
            {
                return Answer::Status(Status::BadSize);
            }
            Some(ramfs::TentativeOpen {
                fd: packed & proto_fs::OPEN_FD_MASK,
                description: ramfs::storage::Token {
                    slot: ((packed & proto_fs::OPEN_DESCRIPTION_MASK)
                        >> proto_fs::OPEN_DESCRIPTION_SHIFT) as u16,
                    generation,
                },
            })
        } else {
            None
        };
        let job = match held {
            Some(held) => held.description.generation,
            None => match body.u64() {
                Ok(job) => job,
                Err(_) => return Answer::Status(Status::BadSize),
            },
        };
        if body.finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        if let Some(outcome) = fds.image_outcome {
            if outcome.phase == ramfs::image::ImagePhase::Retired {
                return status(proto_fs::OPEN_RETIRED);
            }
            if outcome.job != job {
                return status(proto_fs::TOO_MANY_OPEN_FILES);
            }
            if outcome.phase == ramfs::image::ImagePhase::AbortRequired {
                return status(proto_fs::IMAGE_ABORT_REQUIRED);
            }
            if outcome.phase == ramfs::image::ImagePhase::Ready {
                if let Err(code) = self.authorize_loading(fds, r.label()) {
                    return status(code);
                }
                let copy = self
                    .image_identity(&outcome)
                    .and_then(|i| self.identities[i].as_ref())
                    .and_then(|identity| identity.image.as_ref())
                    .filter(|image| image.token == outcome.token)
                    .and_then(|image| image.private.as_ref())
                    .and_then(|private| {
                        sys::handle_duplicate(private, Rights::SEND | Rights::TRANSFER).ok()
                    });
                return match copy {
                    Some(copy) if r.reply().u32(0).is_ok() => Answer::Reply([copy.erase()].into()),
                    _ => {
                        self.clear_image_outcome(fds);
                        fds.image_outcome = Some(ramfs::image::ImageOutcome {
                            phase: ramfs::image::ImagePhase::AbortRequired,
                            ..outcome
                        });
                        status(proto_fs::IMAGE_ABORT_REQUIRED)
                    }
                };
            }
        }
        if !matches!(fds.binding, Binding::Pending(_)) {
            return status(proto_fs::PERMISSION);
        }
        if let Err(code) = self.authenticate(fds, r.label()) {
            return status(code);
        }
        let token = if let Some(held) = held {
            match self.ram.live_description(fds, held) {
                Ok((token, _)) => token,
                Err(code) => return status(code),
            }
        } else {
            if self.path_slot(job, r.label()).is_err() {
                return status(proto_fs::OPEN_RETIRED);
            }
            match self.proof(job, r.label(), Some(fds)) {
                Ok((token, None)) => token,
                Ok(_) => return status(proto_fs::PERMISSION),
                Err(code) => {
                    self.clear_image_outcome(fds);
                    return status(code);
                }
            }
        };
        let who = fds.binding.snapshot().expect("authenticated pending image");
        let Some(loader) = who.loader else {
            return status(proto_fs::PERMISSION);
        };
        let exec = match self
            .ram
            .exec_token(token, Identity::of(who.credentials, who.groups, false))
        {
            Ok(exec) => exec,
            Err(code) => {
                self.clear_image_outcome(fds);
                return status(code);
            }
        };
        if fds.image_outcome.is_none() {
            return match self.prepare_image(fds, job, token, exec.entry) {
                Ok(()) => status(proto_fs::RESOLVING),
                Err(code) => status(code),
            };
        }
        let outcome = fds.image_outcome.unwrap();
        let expected = self
            .image_identity(&outcome)
            .and_then(|i| self.identities[i].as_ref())
            .is_some_and(|identity| {
                identity.original == fds.binding
                    && identity
                        .image
                        .as_ref()
                        .is_some_and(|image| image.token == token)
            });
        if !expected || r.reply().u32(0).is_err() {
            self.clear_image_outcome(fds);
            return status(proto_fs::STALE_PROOF);
        }
        if !self.tell_set_id(&exec, who.pid, loader) {
            self.clear_image_outcome(fds);
            fds.image_outcome = Some(ramfs::image::ImageOutcome {
                phase: ramfs::image::ImagePhase::AbortRequired,
                ..outcome
            });
            return status(proto_fs::IMAGE_ABORT_REQUIRED);
        }
        // Every resource and reply field was prepaid before the first SetId attempt.
        if let Some(held) = held {
            // The paid image pin owns the bytes before temporary descriptor retirement.
            // This internal retirement carries no public PID close event.
            self.ram
                .retire_exec_source(fds, held)
                .expect("prevalidated exact executable source");
        } else {
            self.finish_image_job(fds, job, r.label());
        }
        fds.image_outcome.as_mut().unwrap().phase = ramfs::image::ImagePhase::Ready;
        let at = self.image_identity(&outcome).unwrap();
        let image = self.identities[at]
            .as_mut()
            .unwrap()
            .image
            .as_mut()
            .unwrap();
        Answer::Reply([image.transfer.take().unwrap().erase()].into())
    }
    fn image_authorize(&mut self, fds: &mut Fds, label: u64) -> Result<(), u32> {
        if fds.image_hold.is_none() {
            return Err(proto_fs::BAD_FD);
        }
        self.authorize_loading(fds, label)
    }
    fn authorize_loading(&mut self, fds: &mut Fds, label: u64) -> Result<(), u32> {
        match self.authenticate(fds, label) {
            Ok(()) if matches!(fds.binding, Binding::Pending(_)) => Ok(()),
            Err(proto_fs::PERMISSION)
                if matches!(fds.binding, Binding::Handoff(_))
                    && fds
                        .binding
                        .snapshot_ref()
                        .is_some_and(|who| generation(who.index as usize) == who.generation)
                    && self
                        .identities
                        .get(fds.authority_index as usize)
                        .and_then(Option::as_ref)
                        .is_some_and(|identity| identity.label == label) =>
            {
                Ok(())
            }
            Err(code) => Err(code),
            _ => Err(proto_fs::PERMISSION),
        }
    }

    /// SetId for a file with a set-ID bit, through the notary session:
    /// whether the process service kept it, or the file has none.
    fn tell_set_id(&mut self, exec: &Exec, pid: u32, loader: proto_process::LoaderOf) -> bool {
        if exec.mode & (SET_UID | SET_GID) == 0 {
            return true;
        }
        let pick = |bit, id| {
            if exec.mode & bit != 0 {
                id
            } else {
                proto_process::NO_ID
            }
        };
        let set = proto_process::SetId {
            ticket: loader.ticket,
            pid,
            image: loader.image,
            uid: pick(SET_UID, exec.uid),
            gid: pick(SET_GID, exec.gid),
        };
        let mut w = proto_wire::Writer::new();
        if proto_process::Method::SetId.header().write(&mut w).is_err()
            || set.write(&mut w).is_err()
        {
            return false;
        }
        let Some(notary) = self.notary() else {
            return false;
        };
        sys::send(notary, w.as_bytes()).is_ok_and(|reply| {
            reply.len == proto_wire::HEADER_LEN && reply.words[0] == 0 && reply.handles.is_empty()
        })
    }

    /// ShareGrant through the notary session: the process service keeps
    /// that the process `pid` has the file open, for writing when `write`.
    fn tell_share_grant(
        &mut self,
        pid: u32,
        image: u32,
        device: u64,
        inode: u64,
        write: bool,
    ) -> u32 {
        let mut w = proto_wire::Writer::new();
        if proto_process::Method::ShareGrant
            .header()
            .write(&mut w)
            .is_err()
            || w.u32(pid).is_err()
            || w.u64(proto_process::share_key(device, inode)).is_err()
            || w.u32(u32::from(write)).is_err()
            || w.u32(image).is_err()
        {
            return proto_process::INVALID;
        }
        let Some(notary) = self.notary() else {
            return proto_process::PERMISSION;
        };
        match sys::send(notary, w.as_bytes()) {
            Ok(reply) if reply.len >= proto_wire::HEADER_LEN && reply.handles.is_empty() => {
                reply.words[0] as u32
            }
            _ => proto_process::PERMISSION,
        }
    }

    /// READ_AT, READ_INTO and INFO_FD use the image session's retained inode at fd0.
    fn image(&mut self, fds: &mut Fds, r: &mut Request<'_>) -> Answer {
        if r.method() != Method::ReadInto as u16 && !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let mut body = r.body();
        match Method::from_number(r.method()) {
            Some(Method::ReadInto) => {
                let (Ok(fd), Ok(offset), Ok(count), Ok(at)) =
                    (body.u32(), body.u64(), body.u32(), body.u64())
                else {
                    return Answer::Status(Status::BadSize);
                };
                let rights = Rights::MAP_READ | Rights::MAP_WRITE;
                let writable = matches!(r.handles.info(0), Some((rt::abi::ObjectKind::Memory, got)) if got.contains(rights));
                let handles = r.handles.len();
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                let Ok(memory) = r.handles.take::<Memory>(0) else {
                    return Answer::Status(Status::BadSize);
                };
                let size = sys::memory_info(&memory).map_or(0, |i| i.size);
                if !ramfs::read_into_valid(fd, count as usize, at, handles, writable, size) {
                    return Answer::Status(Status::BadSize);
                }
                match self.read_into(fds, offset, count as usize, &memory, at) {
                    Ok(n) => value(r, n as u32),
                    Err(answer) => answer,
                }
            }
            Some(Method::ReadAt) => {
                let (Ok(fd), Ok(offset), Ok(count)) = (body.u32(), body.u64(), body.u32()) else {
                    return Answer::Status(Status::BadSize);
                };
                if body.finish().is_err() || fd != 0 || count as usize > MAX_READ {
                    return Answer::Status(Status::BadSize);
                }
                let mut bytes = [0; MAX_READ];
                match self
                    .ram
                    .held_image_read(fds, offset, &mut bytes[..count as usize])
                {
                    Ok(n) => {
                        let w = r.reply();
                        if w.u32(0)
                            .and_then(|()| w.u32(n as u32))
                            .and_then(|()| w.bytes(&bytes[..n]))
                            .is_err()
                        {
                            return Answer::Status(Status::BadSize);
                        }
                        Answer::Reply(Outgoing::new())
                    }
                    Err(code) => status(code),
                }
            }
            Some(Method::InfoFd) => {
                if body.u32() != Ok(0) || body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                match self.ram.held_image_information(fds) {
                    Ok(info) => {
                        #[cfg(feature = "image-info-probe")]
                        if self
                            .image_info_fault
                            .is_some_and(|(pid, image, ticket, _)| {
                                fds.binding.snapshot_ref().is_some_and(|who| {
                                    who.pid == pid
                                        && who.image == image
                                        && who.loader.is_some_and(|loader| loader.ticket == ticket)
                                })
                            })
                        {
                            let fault = self.image_info_fault.take().expect("armed exact loader").3;
                            let mut body = proto_wire::Writer::new();
                            if body.u32(0).and_then(|()| info.write(&mut body)).is_err() {
                                return Answer::Status(Status::BadSize);
                            }
                            let length = body.as_bytes().len() - usize::from(fault == 2);
                            if r.reply().bytes(&body.as_bytes()[..length]).is_err()
                                || (fault == 1 && r.reply().u32(0).is_err())
                            {
                                return Answer::Status(Status::BadSize);
                            }
                            if fault == 3 {
                                return match sys::handle_duplicate(
                                    &self.image_info_backing,
                                    Rights::MAP_READ | Rights::TRANSFER,
                                ) {
                                    Ok(copy) => Answer::Reply([copy.erase()].into()),
                                    Err(error) => Answer::Status(Status::Kernel(error)),
                                };
                            }
                            return Answer::Reply(Outgoing::new());
                        }
                        let w = r.reply();
                        if w.u32(0).and_then(|()| info.write(w)).is_err() {
                            return Answer::Status(Status::BadSize);
                        }
                        Answer::Reply(Outgoing::new())
                    }
                    Err(code) => status(code),
                }
            }
            _ => status(proto_fs::PERMISSION),
        }
    }
}

impl Fs {
    /// READ_INTO: `count` bytes of the retained inode from `offset` into
    /// `memory` from `at`, through the window INTO of the service's own
    /// space, mapped for the copy alone: the count copied.
    fn read_into(
        &mut self,
        fds: &Fds,
        offset: u64,
        count: usize,
        memory: &Handle<Memory>,
        at: u64,
    ) -> Result<usize, Answer> {
        if count == 0 {
            return Ok(0);
        }
        let len = (count as u64).next_multiple_of(4096);
        sys::mem_map(&self.process, memory, at, len, INTO, Access::ReadWrite)
            .map_err(|e| Answer::Status(Status::Kernel(e)))?;
        // SAFETY: the window maps `len` bytes of the object, which only this
        // step touches until the unmap below.
        let out = unsafe { core::slice::from_raw_parts_mut(INTO as *mut u8, count) };
        let read = self.ram.held_image_read(fds, offset, out);
        // SAFETY: the mapping made above, which nothing uses now.
        let _ = unsafe { sys::mem_unmap(&self.process, INTO, len) };
        read.map_err(status)
    }
}

impl Fs {
    /// READ_FD_INTO and READ_AT_FD_INTO of an ordinary session: up to `READ_PORTION` bytes of
    /// the file of `fd` into the object of the request from its place, through the window INTO
    /// of the service's own space, mapped for the copy alone. The read is the one of READ or
    /// READ_AT, a step of the service, so what it returns is one state of the file.
    fn read_portion(&mut self, s: &mut Session<Fds, 0>, r: &mut Request<'_>) -> Answer {
        let at_offset = r.method() == Method::ReadAtFdInto as u16;
        let mut body = r.body();
        let Ok(fd) = body.u32() else {
            return Answer::Status(Status::BadSize);
        };
        let offset = if at_offset {
            let Ok(offset) = body.u64() else {
                return Answer::Status(Status::BadSize);
            };
            Some(offset)
        } else {
            None
        };
        let (Ok(count), Ok(place)) = (body.u32(), body.u64()) else {
            return Answer::Status(Status::BadSize);
        };
        let rights = Rights::MAP_READ | Rights::MAP_WRITE;
        let writable = matches!(r.handles.info(0), Some((rt::abi::ObjectKind::Memory, got)) if got.contains(rights));
        let handles = r.handles.len();
        if body.finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        let Ok(memory) = r.handles.take::<Memory>(0) else {
            return Answer::Status(Status::BadSize);
        };
        let size = sys::memory_info(&memory).map_or(0, |i| i.size);
        let count = count as usize;
        if !ramfs::read_portion_valid(count, place, handles, writable, size) {
            return Answer::Status(Status::BadSize);
        }
        // The statistics put every method from 64 on in the kind 63: the detail of the longest
        // step says whether it was a read through an object (1 READ_FD_INTO or 2
        // READ_AT_FD_INTO, then the count).
        #[cfg(feature = "steps")]
        rt::service::step_detail((1 + u64::from(at_offset)) << 32 | count as u64);
        let now = self.time_source.now();
        if count == 0 {
            let read = match offset {
                Some(offset) => self.ram.pread(&s.data, fd, offset, &mut [], now),
                None => self.ram.read_at(&mut s.data, fd, &mut [], now),
            };
            return match read {
                Ok(n) => value(r, n as u32),
                Err(code) => status(code),
            };
        }
        let len = (count as u64).next_multiple_of(4096);
        if let Err(e) = sys::mem_map(&self.process, &memory, place, len, INTO, Access::ReadWrite) {
            return Answer::Status(Status::Kernel(e));
        }
        // SAFETY: the window maps `len` bytes of the object, which only this step touches
        // until the unmap below.
        let out = unsafe { core::slice::from_raw_parts_mut(INTO as *mut u8, count) };
        let read = match offset {
            Some(offset) => self.ram.pread(&s.data, fd, offset, out, now),
            None => self.ram.read_at(&mut s.data, fd, out, now),
        };
        // SAFETY: the mapping made above, which nothing uses now.
        let _ = unsafe { sys::mem_unmap(&self.process, INTO, len) };
        match read {
            Ok(n) => value(r, n as u32),
            Err(code) => status(code),
        }
    }
}

fn layer_reply(r: &mut Request<'_>, reply: LayerReply) -> Answer {
    if reply.write(r.reply()).is_err() {
        return Answer::Status(Status::BadSize);
    }
    Answer::Reply(Outgoing::new())
}

impl Fs {
    /// A request of the layer session: LayerStart and LayerStep, nothing else.
    fn layer_request(&mut self, r: &mut Request<'_>) -> Answer {
        let answer = if r.method() == Method::LayerStart as u16 {
            self.layer_start(r)
        } else if r.method() == Method::LayerStep as u16 {
            let Ok(step) = LayerStep::read(r.body()) else {
                return Answer::Status(Status::BadSize);
            };
            if !r.handles.is_empty() {
                return Answer::Status(Status::BadSize);
            }
            // Only the session that began the job goes on with it.
            if self.ram.storage.layer_job().is_some()
                && r.label() != self.ram.storage.layer_session()
            {
                return status(proto_fs::BUSY);
            }
            let now = self.time_source.now();
            // The state the step started in, for the line of the step statistics (the
            // detail of the longest step of a kind).
            #[cfg(feature = "steps")]
            if let Some(state) = self.ram.storage.layer_state(step.layer) {
                rt::service::step_detail(state as u64);
            }
            let reply = self
                .ram
                .storage
                .layer_step(step.layer, now, &Limits::PORTIONS);
            layer_reply(r, reply)
        } else {
            return status(proto_fs::PERMISSION);
        };
        self.layer_pump();
        answer
    }

    fn layer_start(&mut self, r: &mut Request<'_>) -> Answer {
        let Ok(start) = LayerStart::read(r.body()) else {
            return Answer::Status(Status::BadSize);
        };
        if start.op == LayerOp::Detach {
            if !r.handles.is_empty() {
                return Answer::Status(Status::BadSize);
            }
            return match self.ram.storage.layer_begin_detach(start.layer) {
                Ok(()) => {
                    self.ram.storage.layer_set_session(r.label());
                    // The unmap waits for nobody at a level below the client that asks for it.
                    if let Some(index) = self.ram.storage.layer_index(start.layer)
                        && !cfg!(feature = "break-ramfs-unmap-level")
                    {
                        let asked = r.level().min(self.level - 1);
                        self.layer_levels[index] = self.layer_levels[index].max(asked);
                    }
                    layer_reply(r, LayerReply::Resolving)
                }
                Err(code) => status(code),
            };
        }
        if r.handles.len() != 2 {
            return Answer::Status(Status::BadSize);
        }
        let writable = match r.handles.info(0) {
            Some((rt::abi::ObjectKind::Memory, got)) if got.contains(Rights::MAP_READ) => {
                got.contains(Rights::MAP_WRITE)
            }
            _ => return status(proto_fs::INVALID_ARGUMENT),
        };
        match r.handles.info(1) {
            Some((rt::abi::ObjectKind::Channel, got)) if got.contains(Rights::NOTIFY) => {}
            _ => return status(proto_fs::INVALID_ARGUMENT),
        }
        if writable {
            return status(proto_fs::PERMISSION);
        }
        if u32::from(self.level) <= start.level {
            return status(proto_fs::INVALID_ARGUMENT);
        }
        let (Ok(memory), Ok(channel)) = (r.handles.take::<Memory>(0), r.handles.take::<Channel>(1))
        else {
            return Answer::Status(Status::BadSize);
        };
        let (size, own) = sys::memory_info(&memory).map_or((0, 0), |i| (i.size, i.pages * 4096));
        if size == 0 || !size.is_multiple_of(4096) || size > mapper::WINDOW_SIZE {
            return status(proto_fs::NO_SPACE);
        }
        // An object of `mem_create`, with every page its own: the service reads it at each
        // look at a name, and the window of a device is no place for that.
        if own < size {
            return status(proto_fs::INVALID_ARGUMENT);
        }
        // The tables the kernel prepays from the quota of the service for the mappings.
        let prepaid: u64 = self
            .layer_sizes
            .iter()
            .filter(|&&s| s != 0)
            .map(|&s| ramfs::storage::layers::table_pages(s))
            .sum();
        if prepaid + ramfs::storage::layers::table_pages(size)
            > ramfs::storage::layers::TABLE_PAGES_MAX
        {
            return status(proto_fs::NO_SPACE);
        }
        let Some(mapper) = self.mapper.as_ref() else {
            return status(proto_fs::BUSY);
        };
        if !mapper.idle() {
            // The order under way holds up this client, so it goes on at the client's level.
            mapper.raise(start.level as u8);
            return status(proto_fs::BUSY);
        }
        if self.mapping != Mapping::Idle {
            return status(proto_fs::BUSY);
        }
        let label = r.label();
        let index = match self.ram.storage.layer_begin_attach(start.layer, false) {
            Ok(index) => index,
            Err(code) => return status(code),
        };
        let Some(pending) = r.defer() else {
            self.ram.storage.layer_unmapped(index);
            return status(proto_fs::BUSY);
        };
        let level = start.level as u8;
        if let Err(error) = mapper.map(level, &memory, size, mapper::window(index)) {
            self.ram.storage.layer_unmapped(index);
            let _ = pending.answer(&proto_wire::reply(Status::Kernel(error)), Outgoing::new());
            return Answer::Deferred;
        }
        self.mapping = Mapping::Attaching(index);
        self.ram.storage.layer_set_session(label);
        self.layer_pending = Some(pending);
        self.layer_memory = Some(memory);
        self.layer_channels[index] = Some(channel);
        self.layer_sizes[index] = size;
        self.layer_levels[index] = level;
        Answer::Deferred
    }

    /// The mapping thread finished its order.
    fn mapper_done(&mut self) {
        let Some(mapper) = self.mapper.as_ref() else {
            return;
        };
        let Some(outcome) = mapper.take() else {
            return;
        };
        // The mapping holds the object; the handle goes.
        self.layer_memory = None;
        #[cfg(feature = "layer-probe")]
        let outcome = if matches!(self.mapping, Mapping::Releasing(_))
            && core::mem::take(&mut self.refuse_unmap)
        {
            Err(rt::abi::Error::BadState)
        } else {
            outcome
        };
        match core::mem::replace(&mut self.mapping, Mapping::Idle) {
            Mapping::Attaching(index) => {
                let pending = self.layer_pending.take();
                let mut out = proto_wire::Writer::new();
                let wrote = match outcome {
                    Err(error) => {
                        self.layer_sizes[index] = 0;
                        self.layer_channels[index] = None;
                        self.ram.storage.layer_unmapped(index);
                        out.bytes(&proto_wire::reply(Status::Kernel(error)))
                    }
                    Ok(()) if self.ram.storage.layer_orphan(index) => {
                        // The client left while the object was being mapped: give it back.
                        self.layer_unmap(index);
                        Ok(())
                    }
                    Ok(()) => {
                        let size = self.layer_sizes[index] as usize;
                        let window = mapper::window(index) as *const u8;
                        match self.ram.storage.layer_mapped(index, window, size) {
                            Ok(()) => LayerReply::Resolving.write(&mut out),
                            Err(reply) => reply.write(&mut out),
                        }
                    }
                };
                if let (Some(pending), Ok(())) = (pending, wrote) {
                    let _ = pending.answer(out.as_bytes(), Outgoing::new());
                }
            }
            // A mapping that is not taken out stays in its window: the record is kept, so that
            // no layer takes the window again, and the line tells the service is at fault.
            Mapping::Releasing(index) => match outcome {
                Ok(()) => self.layer_finish(index),
                Err(error) => rt::println!("ramfs: layer record {index}: unmap refused: {error:?}"),
            },
            Mapping::Idle => {}
        }
        self.layer_pump();
    }

    /// Gives the layers that have no place left back, one at a time: unmap, tell the client.
    fn layer_pump(&mut self) {
        while self.mapping == Mapping::Idle && self.mapper.as_ref().is_some_and(|m| m.idle()) {
            let Some(done) = self.ram.storage.layer_next_released() else {
                return;
            };
            if done.image || self.layer_sizes[done.index] == 0 {
                self.layer_finish(done.index);
            } else {
                self.layer_unmap(done.index);
            }
        }
    }

    /// Orders the unmapping of layer record `index`; with no thread, or no order taken, the
    /// layer is finished at once.
    fn layer_unmap(&mut self, index: usize) {
        let ordered = self.mapper.as_ref().is_some_and(|m| {
            m.unmap(
                self.layer_levels[index],
                self.layer_sizes[index],
                mapper::window(index),
            )
            .is_ok()
        });
        if ordered {
            self.mapping = Mapping::Releasing(index);
        } else {
            self.layer_finish(index);
        }
    }

    /// The layer record is free: its client hears that the object is theirs again.
    fn layer_finish(&mut self, index: usize) {
        self.ram.storage.layer_unmapped(index);
        self.layer_sizes[index] = 0;
        if let Some(channel) = self.layer_channels[index].take() {
            let _ = sys::notify(&channel, 1);
        }
    }
}

#[cfg(feature = "layer-probe")]
impl Fs {
    /// The diagnostic of the layer probe (stafeto-design pk1-design, R9): maps the one page of
    /// the object it gets again and again at windows of its own until the kernel answers
    /// LIMIT_REACHED, takes all of them out, and answers how many mappings the service had
    /// before the experiment.
    fn mapping_count(&mut self, s: &mut Session<Fds, 0>, r: &mut Request<'_>) -> Answer {
        const TRIAL: usize = 0x68_0000_0000;
        if !matches!(s.data.binding, Binding::Boot) && !proto_fs::is_boot_profile(r.label()) {
            return status(proto_fs::PERMISSION);
        }
        if r.handles.len() != 1 || r.body().finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        let Ok(memory) = r.handles.take::<Memory>(0) else {
            return Answer::Status(Status::BadSize);
        };
        let mut mapped = 0usize;
        while mapped < rt::abi::MAX_MAPPINGS as usize
            && sys::mem_map(
                &self.process,
                &memory,
                0,
                4096,
                TRIAL + mapped * 8192,
                Access::Read,
            )
            .is_ok()
        {
            mapped += 1;
        }
        for i in 0..mapped {
            // SAFETY: the pages were mapped above and nothing uses them.
            let _ = unsafe { sys::mem_unmap(&self.process, TRIAL + i * 8192, 4096) };
        }
        value(r, (rt::abi::MAX_MAPPINGS as usize - mapped) as u32)
    }
}

fn status(code: u32) -> Answer {
    Answer::Status(Status::from_code(code))
}

fn value(r: &mut Request<'_>, number: u32) -> Answer {
    let w = r.reply();
    if w.u32(0).and_then(|()| w.u32(number)).is_err() {
        return Answer::Status(Status::BadSize);
    }
    Answer::Reply(Outgoing::new())
}

impl Fs {
    /// The locks of a description that a pass held are the sweep's to take, and the waiters of
    /// a lock may go on (as when a session departs).
    #[cfg(not(feature = "break-ramfs-pass-leak"))]
    #[inline(never)]
    fn pass_ended(&mut self) {
        self.waits.poll();
        self.waits.wake_all(WAKES, |h| {
            let _ = sys::notify(h, 1);
        });
        self.lock_sweep.restart();
        self.lock_sweep_pending = self.locks.has_locks();
    }

    /// EXPORT: the published descriptor `fd` of the session as a pass (`proto_fs::Method::Export`).
    /// The reply carries the handle of the pass, a copy of the service's channel that holds the
    /// label of the pass and can only be handed on.
    #[inline(never)]
    fn export_pass(
        &mut self,
        s: &mut Session<Fds, 0>,
        r: &mut Request<'_>,
        mut body: proto_wire::Reader<'_>,
    ) -> Answer {
        let Ok(fd) = body.u32() else {
            return Answer::Status(Status::BadSize);
        };
        if body.finish().is_err() || !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let label = match self.ram.export_pass(self.passes, &s.data, fd) {
            Ok(label) => label,
            Err(code) => return status(code),
        };
        let handle = match sys::handle_label(&self.channel, Rights::TRANSFER, label, self.level) {
            Ok(handle) => handle,
            Err(e) => {
                // The pass never left: its reference goes back at once.
                self.ram.drop_pass(self.passes, label);
                return Answer::Status(Status::Kernel(e));
            }
        };
        if r.reply().u32(0).is_err() {
            self.ram.drop_pass(self.passes, label);
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply([handle.erase()].into())
    }

    /// ADOPT: the pass the request brought becomes a number of the calling session
    /// (`proto_fs::Method::Adopt`). A refusal gives the pass back, unspent, with the status as the
    /// first word of the reply.
    #[inline(never)]
    fn adopt_pass(
        &mut self,
        s: &mut Session<Fds, 0>,
        r: &mut Request<'_>,
        body: proto_wire::Reader<'_>,
    ) -> Answer {
        if body.finish().is_err() || r.handles.len() != 1 {
            return Answer::Status(Status::BadSize);
        }
        let Ok(pass) = r.handles.take::<Channel>(0) else {
            return Answer::Status(Status::Kernel(rt::abi::Error::WrongType));
        };
        let refuse = |r: &mut Request<'_>, code: u32, pass: Handle<Channel>| {
            if r.reply().u32(code).is_err() {
                return Answer::Status(Status::BadSize);
            }
            Answer::Reply([pass.erase()].into())
        };
        let Ok(label) = sys::copy_label(&self.channel, &pass) else {
            return refuse(r, proto_fs::BAD_FD, pass);
        };
        if let Err(code) = self.authenticate(&mut s.data, r.label()) {
            return refuse(r, code, pass);
        }
        let held = match self.ram.adopt_pass(self.passes, &mut s.data, label) {
            Ok(held) => held,
            Err(code) => return refuse(r, code, pass),
        };
        // The pass is spent: its handle closes here, and the CLIENT_GONE of its label finds nothing.
        drop(pass);
        let flags = match self.ram.capture_description(&s.data, held.fd) {
            Ok((_, flags)) => flags,
            Err(code) => return status(code),
        };
        let Ok(packed) = self.ram.marked_open(&s.data, held) else {
            return status(proto_fs::BAD_FD);
        };
        let reply = r.reply();
        if reply
            .u32(0)
            .and_then(|()| reply.u32(packed))
            .and_then(|()| reply.u64(held.description.generation))
            .and_then(|()| reply.u32(flags))
            .is_err()
        {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply(Outgoing::new())
    }

    /// The list of a CLONE, CLONE_EXACT or CLONE_MORE: `count` entries of `body`, each a
    /// number (CLONE) or a packed number and description slot with the generation of
    /// the description (the exact forms) that `fds` must hold, into `list`.
    fn clone_list(
        &self,
        fds: &Fds,
        body: &mut proto_wire::Reader<'_>,
        exact: bool,
        list: &mut [u32],
    ) -> Result<(), Answer> {
        for fd in list {
            let Ok(n) = body.u32() else {
                return Err(Answer::Status(Status::BadSize));
            };
            if !exact {
                *fd = n;
                continue;
            }
            let Ok(generation) = body.u64() else {
                return Err(Answer::Status(Status::BadSize));
            };
            if n & !(proto_fs::OPEN_FD_MASK | proto_fs::OPEN_DESCRIPTION_MASK) != 0
                || !proto_fs::is_session_number(n & proto_fs::OPEN_FD_MASK)
                || generation == 0
            {
                return Err(Answer::Status(Status::BadSize));
            }
            *fd = n & proto_fs::OPEN_FD_MASK;
            let expected = ramfs::storage::Token {
                slot: ((n & proto_fs::OPEN_DESCRIPTION_MASK) >> proto_fs::OPEN_DESCRIPTION_SHIFT)
                    as u16,
                generation,
            };
            if self.ram.description_token(fds, *fd) != Ok(expected) {
                return Err(status(proto_fs::STALE_PROOF));
            }
        }
        Ok(())
    }

    /// CLONE with a list of descriptors of the session `fds` (count u32 of at most
    /// `CLONE_PORTION`, then each u32): a session of the service's own label whose
    /// descriptors of the same numbers share their open descriptions;
    /// BAD_FD for a number of none, LIMIT_REACHED with BIRTHS clones that
    /// sent nothing yet. The reply after the status is the birth word that
    /// CLONE_MORE names the clone by, with the session as the handle.
    fn clone_session(&mut self, fds: &mut Fds, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let mut list = [0u32; ramfs::CLONE_PORTION];
        let Ok(count) = ramfs::clone_count(&mut body, r.handles.len()) else {
            return Answer::Status(Status::BadSize);
        };
        let exact = r.method() == Method::CloneExact as u16;
        if let Err(answer) = self.clone_list(fds, &mut body, exact, &mut list[..count]) {
            return answer;
        }
        if body.finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        // The clone counts for its creator's user as the process service says it now: a
        // process that changed its IDs since the last answer asks again first.
        if fds
            .binding
            .snapshot_ref()
            .is_some_and(|who| generation(who.index as usize) != who.generation)
            && let Err(code) = self.authenticate(fds, r.label())
        {
            return status(code);
        }
        let user =
            if matches!(fds.binding, Binding::Unbound) && proto_fs::is_boot_profile(r.label()) {
                0
            } else {
                user_of(&fds.binding)
            };
        if self.clones.room(r.label()).is_err() || !self.places.room_for(user) {
            return Answer::Status(Status::Kernel(rt::abi::Error::LimitReached));
        }
        let mut child = Fds::default();
        if let Err(code) = self.ram.clone_fds_into(fds, &list[..count], &mut child) {
            return status(code);
        }
        if matches!(fds.binding, Binding::Boot) {
            child.binding = Binding::Boot;
        }
        let Some(label) = self.places.issue(self.given) else {
            self.ram.release(&mut child);
            return status(proto_fs::TOO_MANY_OPEN_FILES);
        };
        self.places.charge(label, user);
        if self.taken_birth(label) {
            self.ram.release(&mut child);
            return status(proto_fs::TOO_MANY_OPEN_FILES);
        }
        if let Some(who) = fds.binding.snapshot() {
            child.binding = Binding::Inherited(who);
            let identity = self.identities[fds.authority_index as usize]
                .as_ref()
                .and_then(|i| {
                    sys::handle_duplicate(
                        &i.channel,
                        Rights::NOTIFY | Rights::DUPLICATE | Rights::TRANSFER,
                    )
                    .ok()
                });
            let result = identity
                .ok_or(proto_fs::PERMISSION)
                .and_then(|identity| self.install_identity(&mut child, label, identity, false));
            if let Err(code) = result {
                self.places.release(label);
                self.ram.release(&mut child);
                return status(code);
            }
        }
        match self.session(label) {
            Ok(session) => {
                let reply = r.reply();
                if reply
                    .u32(0)
                    .and_then(|()| reply.u32(Self::birth_word(label)))
                    .is_err()
                {
                    self.drop_identity(&mut child);
                    self.ram.release(&mut child);
                    return Answer::Status(Status::BadSize);
                }
                self.occupied.set(SESSIONS + Self::birth_index(label));
                self.births[Self::birth_index(label)] = Some((label, child));
                let adopted = self.clones.adopt(label, r.label());
                debug_assert!(adopted.is_ok(), "the place of a new label is free");
                Answer::Reply([session.erase()].into())
            }
            Err(e) => {
                self.drop_identity(&mut child);
                self.ram.release(&mut child);
                Answer::Status(Status::Kernel(e))
            }
        }
    }

    /// CLONE_MORE: the birth word, a count of 1 to `CLONE_PORTION` and the exact
    /// numbers (as CLONE_EXACT has them): the descriptions join the birth of the
    /// calling session's own clone that sent nothing yet. Nothing changes unless all
    /// of them join (`Ram::clone_more_fds`).
    fn clone_more(&mut self, fds: &Fds, r: &mut Request<'_>) -> Answer {
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let mut body = r.body();
        let (Ok(word), Ok(count)) = (body.u32(), body.u32()) else {
            return Answer::Status(Status::BadSize);
        };
        let count = count as usize;
        if count == 0 || count > ramfs::CLONE_PORTION {
            return Answer::Status(Status::BadSize);
        }
        let mut list = [0u32; ramfs::CLONE_PORTION];
        if let Err(answer) = self.clone_list(fds, &mut body, true, &mut list[..count]) {
            return answer;
        }
        if body.finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        let i = Self::birth_index(u64::from(word));
        let Some(label) = self
            .births
            .get(i)
            .and_then(Option::as_ref)
            .map(|(label, _)| *label)
            .filter(|&label| Self::birth_word(label) == word)
            .filter(|&label| self.clones.client_of(label) == Some(r.label()))
        else {
            return status(proto_fs::BAD_FD);
        };
        let (_, mut child) = self.births[i].take().expect("a birth the caller made");
        let result = self.ram.clone_more_fds(fds, &list[..count], &mut child);
        self.occupied.set(SESSIONS + i);
        self.births[i] = Some((label, child));
        match result {
            Ok(()) => Answer::Status(Status::Ok),
            Err(code) => status(code),
        }
    }

    /// The word of the birth of the clone `label`: the low 32 bits of its label, in
    /// which the place of the birth and the generation of the label both stand.
    fn birth_word(label: u64) -> u32 {
        label as u32
    }
}

#[cfg(feature = "break-exit-late")]
static FIRST_START: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

impl Service<0> for Fs {
    const VERSION: u16 = VERSION;
    const METHODS: &'static [u16] = METHODS;
    const PLACED: usize = SESSIONS;
    type Data = Fds;

    /// Logical FD death precedes bounded physical reclamation.
    fn gone(&mut self, s: &mut Session<Fds, 0>) {
        if proto_fs::is_layers(s.label()) {
            // The work of the client's job ends by itself, in portions; a reply that waits for
            // the mapping goes with the session. Another session of the layer client has no
            // job of its own to leave.
            if s.label() == self.ram.storage.layer_session() {
                self.layer_pending = None;
            }
            self.ram.storage.layer_session_gone(s.label());
        }
        self.maintenance_burst.restart();
        self.legacy_pending = true;
        Self::depart_fields(self.ram, self.locks, self.identities, &mut s.data);
        self.waits.poll();
        // The locks of a departed client may have stood in a waiter's way: the waiters are
        // told in the notice of the departure.
        self.waits.wake_all(WAKES, |h| {
            let _ = sys::notify(h, 1);
        });
        self.lock_sweep.restart();
        self.lock_sweep_pending = self.locks.has_locks();
        let empty = Self::lock_custody_empty(self.wait_jobs, self.places, &s.data, s.label());
        ramfs::maintenance::session_gone(self.places, &mut self.departures, s.label(), empty);
    }

    fn keep_departed(&self, s: &Session<Fds, 0>) -> bool {
        s.data.departed
            && !Self::lock_custody_empty(self.wait_jobs, self.places, &s.data, s.label())
    }

    /// A never-used clone retains its paid birth until cleanup finishes.
    fn closed(&mut self, label: u64) {
        self.maintenance_burst.restart();
        self.legacy_pending = true;
        // The last handle of a pass went unspent: its reference goes as a close's does, and the
        // locks of the description (the sweep) and their waiters hear of it.
        if proto_fs::is_pass(label) {
            #[cfg(not(feature = "break-ramfs-pass-leak"))]
            if self.ram.drop_pass(self.passes, label) {
                self.pass_ended();
            }
            return;
        }
        #[cfg(feature = "steps")]
        if self.steps_reclaim_owner == Some(label) {
            self.steps_reclaim_owner = None;
            let _ = sys::notify(&self.channel, 1);
        }
        let index = Self::birth_index(label);
        if let Some(i) = self.birth_slot(label) {
            let (_, fds) = self.births[i].as_mut().expect("exact retained birth");
            Self::depart_fields(self.ram, self.locks, self.identities, fds);
            self.waits.poll();
            self.lock_sweep.restart();
            self.lock_sweep_pending = self.locks.has_locks();
        }
        if ramfs::maintenance::label_closed(
            self.places,
            &mut self.departures,
            SESSIONS,
            &mut self.births[..],
            index,
            label,
            |fds| Self::lock_custody_empty(self.wait_jobs, self.places, fds, label),
        ) {
            self.clones.gone(label);
        }
    }

    fn maintenance(
        &mut self,
        sessions: &mut [Option<Session<Fds, 0>>],
        notice: rt::service::Notice,
    ) {
        let began = rt::time::ticks_to_ns(rt::time::now());
        self.lock_turn_ran = false;
        self.maintenance_dispatch(sessions, notice);
        // The time of a dispatch that ran no lock turn is busy time between
        // lock turns: the share charges it when the gap is long.
        if !self.lock_turn_ran {
            let ended = rt::time::ticks_to_ns(rt::time::now());
            self.lock_busy = self.lock_busy.saturating_add(ended.saturating_sub(began));
        }
    }

    fn before_request(&mut self) {
        self.request_began = rt::time::ticks_to_ns(rt::time::now());
    }

    fn between_requests(&mut self) {
        let ended = rt::time::ticks_to_ns(rt::time::now());
        self.lock_busy = self
            .lock_busy
            .saturating_add(ended.saturating_sub(self.request_began));
    }

    fn between_notifications(&mut self, notice: rt::service::Notice) {
        #[cfg(feature = "break-exit-late")]
        // Only the first start of the record ends: the restarted file service stays.
        if FIRST_START.load(core::sync::atomic::Ordering::Relaxed)
            && rt::time::ticks_to_ns(rt::time::now()) > 30_000_000_000
        {
            sys::process_exit(1);
        }
        if notice.source == rt::abi::Source::Unlabeled && notice.label == 0 {
            // The one cursor dispatch and its statistics have ended. An own
            // queued notice must not monopolize equal-priority FIFO services.
            let _ = sys::yield_now();
        }
    }

    /// Genuine ordinary and image labels each name their exact retained slot.
    fn place(&self, label: u64) -> Option<usize> {
        // A pass is no session and takes no place of the table.
        if proto_fs::is_pass(label) {
            return None;
        }
        let place = self.places.place(label);
        // The session goes into its place after this call: the bit comes first.
        self.occupied.set(place);
        Some(place)
    }

    fn request(&mut self, s: &mut Session<Fds, 0>, r: &mut Request<'_>) -> Answer {
        #[cfg(feature = "profile")]
        calls::count(r.method());
        self.maintenance_burst.restart();
        self.legacy_pending = true;
        let first = !s.data.claimed;
        if !s.data.claimed {
            // The first request of a session Clone made takes its
            // descriptors.
            let label = r.label();
            if let Some(birth) = self.birth_slot(label).map(|i| &mut self.births[i]) {
                // RT creates unclaimed sessions from Fds::default, with no held references.
                let claimed = s.data.claim_retained_birth(birth, label);
                debug_assert!(claimed);
            } else if r.label() & proto_fs::OWN != 0 && self.clones.client_of(r.label()).is_some() {
                // A Loader consumed this birth into a distinct label; surviving old copies
                // have cleanup authority only, regardless of a creator's retained handle.
                s.data.binding = Binding::Cleanup;
            }
            s.data.claimed = true;
            // Admission into the session table is one bounded phase of its own.
            // It cannot share a receive with the Process Vouch round trip.
            if s.data.binding_preparation.is_some() && r.method() == Method::FinishBinding as u16 {
                return status(proto_fs::RESOLVING);
            }
        }
        if proto_fs::is_layers(r.label()) {
            return self.layer_request(r);
        }
        if r.method() == Method::LayerStart as u16 || r.method() == Method::LayerStep as u16 {
            return status(proto_fs::PERMISSION);
        }
        #[cfg(feature = "layer-probe")]
        if r.method() == 0xfff0 {
            return self.mapping_count(s, r);
        }
        // The next unmapping of a layer is refused (a fault for the probe to see that the
        // record of a layer whose window stays mapped is kept and not told as released).
        #[cfg(feature = "layer-probe")]
        if r.method() == 0xfff1 {
            if !matches!(s.data.binding, Binding::Boot) && !proto_fs::is_boot_profile(r.label()) {
                return status(proto_fs::PERMISSION);
            }
            self.refuse_unmap = true;
            return Answer::Status(Status::Ok);
        }
        #[cfg(feature = "image-info-probe")]
        if r.method() == 0xfff7 {
            let mut body = r.body();
            let Ok(fault) = body.u32() else {
                return Answer::Status(Status::BadSize);
            };
            if body.finish().is_err() || !r.handles.is_empty() || !(1..=3).contains(&fault) {
                return Answer::Status(Status::BadSize);
            }
            let Some(who) = s.data.binding.snapshot_ref() else {
                return status(proto_fs::PERMISSION);
            };
            let Some(loader) = who.loader else {
                return status(proto_fs::PERMISSION);
            };
            if self.image_info_fault.is_some() {
                return status(proto_fs::PERMISSION);
            }
            self.image_info_fault = Some((who.pid, who.image, loader.ticket, fault));
            return Answer::Status(Status::Ok);
        }
        if first && proto_fs::is_loaders(r.label()) && r.method() == Method::BindPending as u16 {
            return self.pending_admission(r);
        }
        if proto_fs::is_image(r.label()) {
            #[cfg(feature = "auth-probe")]
            if r.method() == 0xfffa {
                if !r.handles.is_empty() || r.body().finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                let held = s.data.image_hold;
                let pins = held
                    .and_then(|held| self.ram.storage.node(held.token).ok())
                    .map_or(0, |node| {
                        u32::from(node.pins[ramfs::storage::Pin::Image as usize])
                    });
                let usage = self.ram.storage.usage(s.data.root);
                let output = r.reply();
                if output
                    .u32(0)
                    .and_then(|()| output.u32(u32::from(held.is_some())))
                    .and_then(|()| output.u32(u32::from(s.data.authority_index != NONE)))
                    .and_then(|()| output.u32(u32::from(usage.descriptions)))
                    .and_then(|()| output.u32(pins))
                    .is_err()
                {
                    return Answer::Status(Status::BadSize);
                }
                return Answer::Reply(Outgoing::new());
            }
            #[cfg(feature = "image-gates")]
            if r.method() == 0xfff9 {
                if !r.handles.is_empty() || r.body().finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                if let Err(code) = self.image_authorize(&mut s.data, r.label()) {
                    return status(code);
                }
                let Some(who) = s.data.binding.snapshot_ref() else {
                    return status(proto_fs::PERMISSION);
                };
                let Some(held) = s.data.image_hold else {
                    return status(proto_fs::BAD_FD);
                };
                let Some(loader) = who.loader else {
                    return status(proto_fs::PERMISSION);
                };
                let label = r.label();
                let w = r.reply();
                let result = (|| {
                    w.u32(0)?;
                    w.u32(0)?;
                    w.u32(who.pid)?;
                    w.u32(who.index)?;
                    w.u32(who.image)?;
                    w.u32(u32::from(matches!(s.data.binding, Binding::Handoff(_))))?;
                    w.u64(who.generation)?;
                    w.u64(loader.ticket)?;
                    w.u64(label)?;
                    w.u64(held.root.id)?;
                    w.u64(held.root.generation)?;
                    w.u32(u32::from(held.token.slot))?;
                    w.u32(0)?;
                    w.u64(held.token.generation)
                })();
                if result.is_err() {
                    return Answer::Status(Status::BadSize);
                }
                return Answer::Reply(Outgoing::new());
            }
            if r.method() == Method::FinishBinding as u16 {
                return self.finish_binding(&mut s.data, r);
            }
            if r.method() == Method::Close as u16 {
                let mut body = r.body();
                if !r.handles.is_empty() || body.u32() != Ok(0) || body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                self.drop_identity(&mut s.data);
                self.ram.release_image(&mut s.data);
                s.data.binding = Binding::Cleanup;
                return Answer::Status(Status::Ok);
            }
            if let Err(code) = self.image_authorize(&mut s.data, r.label()) {
                return status(code);
            }
            return self.image(&mut s.data, r);
        }
        #[cfg(feature = "auth-probe")]
        if r.method() == 0xfffd {
            if !r.handles.is_empty()
                || r.body().finish().is_err()
                || !s
                    .data
                    .binding
                    .snapshot_ref()
                    .is_some_and(|who| generation(who.index as usize) == who.generation)
            {
                return status(proto_fs::PERMISSION);
            }
            s.data.auth_probe_hold = true;
            return Answer::Status(Status::Ok);
        }
        #[cfg(feature = "auth-probe")]
        if r.method() == 0xfffb {
            if !r.handles.is_empty() || r.body().finish().is_err() {
                return Answer::Status(Status::BadSize);
            }
            let (audit, target, audited) = self
                .identities
                .get(s.data.authority_index as usize)
                .and_then(Option::as_ref)
                .map_or((false, 0, 0), |identity| {
                    let (target, audited) = identity.audit.generations();
                    (identity.purpose == BindingPurpose::Audit, target, audited)
                });
            let retained = s
                .data
                .binding
                .snapshot_ref()
                .map_or(0, |who| who.generation);
            let output = r.reply();
            let written = output
                .u32(0)
                .and_then(|()| output.u32(u32::from(audit)))
                .and_then(|()| output.u64(target))
                .and_then(|()| output.u64(audited))
                .and_then(|()| output.u64(retained));
            return if written.is_ok() {
                Answer::Reply(Outgoing::new())
            } else {
                Answer::Status(Status::BadSize)
            };
        }
        #[cfg(feature = "auth-probe")]
        if r.method() == 0xfffc {
            return self.auth_probe_gc(&mut s.data, r);
        }
        #[cfg(feature = "auth-probe")]
        if r.method() == 0xfff8 {
            if !r.handles.is_empty() || r.body().finish().is_err() {
                return Answer::Status(Status::BadSize);
            }
            let counts = [
                s.data.preparation_count() as u32,
                self.ram.storage.preparations_used() as u32,
                self.ram.storage.preparations_for_root(s.data.root) as u32,
                self.ram.open_descriptions() as u32,
            ];
            let w = r.reply();
            return if w
                .u32(0)
                .and_then(|()| counts.into_iter().try_for_each(|n| w.u32(n)))
                .is_ok()
            {
                Answer::Reply(Outgoing::new())
            } else {
                Answer::Status(Status::BadSize)
            };
        }
        #[cfg(feature = "auth-probe")]
        if r.method() == 0xfffe {
            if !r.handles.is_empty() || r.body().finish().is_err() {
                return Answer::Status(Status::BadSize);
            }
            let counts = self.ram.retained_counts(&s.data);
            let phase = self
                .identities
                .get(s.data.authority_index as usize)
                .and_then(Option::as_ref)
                .map_or(0, |identity| match identity.admission {
                    Admission::Unvouched => 1,
                    Admission::Wire(_) | Admission::RetainedWire(_) => 2,
                    Admission::Vouched(_) | Admission::RetainedVouched(_) => 3,
                    Admission::Validated(_) | Admission::RetainedValidated(_) => 4,
                });
            let output = r.reply();
            let result = output
                .u32(0)
                .and_then(|()| counts.into_iter().try_for_each(|count| output.u32(count)))
                .and_then(|()| output.u32(self.ram.open_descriptions() as u32))
                .and_then(|()| output.u32(self.ram.storage.preparations_used() as u32))
                .and_then(|()| output.u32(phase));
            return if result.is_ok() {
                Answer::Reply(Outgoing::new())
            } else {
                Answer::Status(Status::BadSize)
            };
        }
        if r.method() == Method::FinishBinding as u16 {
            return self.finish_binding(&mut s.data, r);
        }
        if s.data.binding_preparation.is_some()
            && !(r.method() == Method::Bind as u16 && self.can_replace_refresh(&s.data))
            && !matches!(
                Method::from_number(r.method()),
                Some(
                    Method::Close
                        | Method::CloseExact
                        | Method::CloseEvent
                        | Method::ResolveCancel
                        | Method::OpenCancel
                        | Method::OpenFifoGrant
                        | Method::OpenFifoAck
                        | Method::DataCancel
                        | Method::DataAck
                        | Method::ChangeRelease
                        | Method::LockStart
                        | Method::WaitStart
                        | Method::WaitQuery
                        | Method::WaitArm
                        | Method::WaitCancel
                        | Method::WaitRelease
                        | Method::VerifySession
                )
            )
        {
            return status(proto_fs::AUTHENTICATING);
        }
        if r.method() == Method::Bind as u16 {
            return self.bind(&mut s.data, r);
        }
        if r.method() == Method::BindPending as u16 {
            return self.bind_pending(r);
        }
        if matches!(Method::from_number(r.method()), Some(Method::LockStart)) {
            return self.lock_request(&mut s.data, r);
        }
        if matches!(
            Method::from_number(r.method()),
            Some(
                Method::WaitStart
                    | Method::WaitQuery
                    | Method::WaitCancel
                    | Method::WaitRelease
                    | Method::WaitArm
            )
        ) {
            return self.wait_request(&mut s.data, r);
        }
        if matches!(
            Method::from_number(r.method()),
            Some(Method::OpenFifoGrant | Method::OpenFifoAck)
        ) {
            return self.fifo_request(&mut s.data, r);
        }
        if matches!(
            Method::from_number(r.method()),
            Some(
                Method::DataStart
                    | Method::DataFeed
                    | Method::DataStep
                    | Method::DataCommit
                    | Method::DataQuery
                    | Method::DataCancel
                    | Method::DataAck
                    | Method::DataReadResult
            )
        ) {
            return self.data_request(&mut s.data, r);
        }
        if matches!(
            Method::from_number(r.method()),
            Some(
                Method::ChangeStart
                    | Method::ChangeSecond
                    | Method::ChangeStep
                    | Method::ChangeQuery
                    | Method::ChangeRelease
            )
        ) {
            return self.change_request(&mut s.data, r);
        }
        if matches!(
            Method::from_number(r.method()),
            Some(
                Method::ResolveStart
                    | Method::ResolveStep
                    | Method::ResolveCancel
                    | Method::ResolveSecond
                    | Method::OpenStart
                    | Method::OpenPrepare
                    | Method::OpenCommit
                    | Method::OpenFinish
                    | Method::OpenCancel
                    | Method::OpenQuery
            )
        ) {
            return self.resolve_request(&mut s.data, r);
        }
        if matches!(
            Method::from_number(r.method()),
            Some(Method::OpenExec | Method::OpenExecFd)
        ) {
            return self.open_exec(&mut s.data, r);
        }
        if r.method() == Method::VerifySession as u16 {
            return self.verify_clone(&mut s.data, r);
        }
        // Raw LoaderRoot requests must first obtain their own Pending session.
        if proto_fs::is_loaders(r.label()) {
            return status(proto_fs::PERMISSION);
        }
        let cleanup = matches!(
            Method::from_number(r.method()),
            Some(Method::Close | Method::CloseExact | Method::CloseEvent | Method::ResolveCancel)
        );
        if !cleanup && let Err(code) = self.authenticate(&mut s.data, r.label()) {
            return status(code);
        }
        #[cfg(feature = "lifetime-probe")]
        if r.method() == 0xfff7 {
            return self.wait_process_probe_request(&s.data, r);
        }
        #[cfg(feature = "lifetime-probe")]
        if r.method() == 0xfff6 {
            if !r.handles.is_empty() {
                return Answer::Status(Status::BadSize);
            }
            let mut body = r.body();
            let (Ok(nonce), Ok(target)) = (body.u64(), body.u32()) else {
                return Answer::Status(Status::BadSize);
            };
            if nonce == 0 || body.finish().is_err() {
                return Answer::Status(Status::BadSize);
            }
            let Some(who) = s.data.binding.snapshot_ref() else {
                return status(proto_fs::PERMISSION);
            };
            if !self
                .lifetimes
                .as_ref()
                .is_some_and(|page| page.live(who.pid))
            {
                return status(proto_fs::PERMISSION);
            }
            let Ok(memory) = sys::process_memory(&self.process) else {
                return status(proto_fs::PERMISSION);
            };
            let free = memory.quota.saturating_sub(memory.used) / 4096;
            if free < 128 {
                return status(proto_fs::NO_SPACE);
            }
            let words = [
                who.pid,
                u32::from(
                    self.lifetimes
                        .as_ref()
                        .is_some_and(|page| page.live(target)),
                ),
                who.root.pid,
                who.root.generation,
                free as u32,
                0,
                0,
                0,
                0,
                0,
                0,
            ];
            let reply = r.reply();
            if reply
                .u32(0)
                .and_then(|()| reply.u64(nonce))
                .and_then(|()| reply.u32(target))
                .is_err()
            {
                return Answer::Status(Status::BadSize);
            }
            for word in words {
                if reply.u32(word).is_err() {
                    return Answer::Status(Status::BadSize);
                }
            }
            return Answer::Reply(Outgoing::new());
        }
        #[cfg(feature = "lifetime-probe")]
        if r.method() == 0xfff3 {
            if !r.handles.is_empty() || s.data.binding.snapshot_ref().is_none() {
                return Answer::Status(Status::BadSize);
            }
            let mut body = r.body();
            let Ok(pid) = body.u32() else {
                return Answer::Status(Status::BadSize);
            };
            if body.finish().is_err() {
                return Answer::Status(Status::BadSize);
            }
            if !self.register_lifetimes() {
                return status(proto_fs::PERMISSION);
            }
            let live = self.lifetimes.as_ref().expect("registered page").live(pid);
            let Ok(memory) = sys::process_memory(&self.process) else {
                return status(proto_fs::PERMISSION);
            };
            let free = memory.quota.saturating_sub(memory.used) / 4096;
            if free < 128 {
                return status(proto_fs::NO_SPACE);
            }
            let reply = r.reply();
            if reply
                .u32(0)
                .and_then(|()| reply.u32(u32::from(live)))
                .and_then(|()| reply.u64(memory.quota))
                .and_then(|()| reply.u64(memory.used))
                .and_then(|()| reply.u32(self.places.used() as u32))
                .is_err()
            {
                return Answer::Status(Status::BadSize);
            }
            return Answer::Reply(Outgoing::new());
        }
        #[cfg(all(feature = "signal-probe", not(feature = "steps")))]
        if r.method() == 0xfff4 {
            if !r.handles.is_empty() || r.body().finish().is_err() {
                return Answer::Status(Status::BadSize);
            }
            if s.data.binding.snapshot_ref().is_none() {
                return status(proto_fs::PERMISSION);
            }
            // A private timer wakes this fixture while ordinary requests stay queued.
            let channel = match sys::channel_create(1) {
                Ok(channel) => channel,
                Err(error) => return Answer::Status(Status::Kernel(error)),
            };
            let timer = match sys::timer_create(&channel, self.level) {
                Ok(timer) => timer,
                Err(error) => return Answer::Status(Status::Kernel(error)),
            };
            let deadline = rt::time::ticks_to_ns(rt::time::now()).saturating_add(20_000_000);
            if let Err(error) = sys::timer_set(&timer, deadline) {
                return Answer::Status(Status::Kernel(error));
            }
            if let Some(pending) = r.defer()
                && pending
                    .answer(&proto_wire::reply(Status::Ok), Outgoing::new())
                    .is_ok()
            {
                let _ = sys::receive(&channel);
            }
            return Answer::Deferred;
        }
        #[cfg(feature = "steps")]
        if r.method() == 0xfff5 {
            if !r.handles.is_empty() {
                return Answer::Status(Status::BadSize);
            }
            let mut body = r.body();
            let Ok(command) = body.u32() else {
                return Answer::Status(Status::BadSize);
            };
            if body.finish().is_err() {
                return Answer::Status(Status::BadSize);
            }
            match command {
                0 if self.steps_reclaim_owner.is_none() => {
                    self.steps_reclaim_owner = Some(r.label());
                }
                1 if self.steps_reclaim_owner == Some(r.label()) => {}
                3 if self.steps_reclaim_owner == Some(r.label()) => {
                    return value(r, u32::from(self.ram.storage.usage(s.data.root).pages));
                }
                2 if self.steps_reclaim_owner == Some(r.label()) => {
                    self.steps_reclaim_owner = None;
                    let _ = sys::notify(&self.channel, 1);
                }
                _ => return status(proto_fs::INVALID_ARGUMENT),
            }
            return value(r, self.ram.storage.reclaim_backlog() as u32);
        }
        let mut body = r.body();
        match Method::from_number(r.method()) {
            Some(Method::Clone | Method::CloneExact) => self.clone_session(&mut s.data, r),
            Some(Method::CloneMore) => self.clone_more(&s.data, r),
            Some(
                Method::OpenExec
                | Method::OpenExecFd
                | Method::OpenFifoGrant
                | Method::OpenFifoAck
                | Method::ReadInto
                | Method::VerifySession
                | Method::Bind
                | Method::BindPending
                | Method::ResolveStart
                | Method::ResolveStep
                | Method::ResolveCancel
                | Method::ResolveSecond
                | Method::FinishBinding
                | Method::OpenStart
                | Method::OpenPrepare
                | Method::OpenCommit
                | Method::OpenFinish
                | Method::OpenCancel
                | Method::OpenQuery,
            ) => status(proto_fs::PERMISSION),
            Some(Method::Open) => {
                let Ok(flags) = body.u32() else {
                    return Answer::Status(Status::BadSize);
                };
                let (Ok(job), Ok(())) = (body.u64(), body.finish()) else {
                    return Answer::Status(Status::BadSize);
                };
                let token = match self.proof(job, r.label(), Some(&s.data)) {
                    Ok((t, _)) => t,
                    Err(code) => return status(code),
                };
                let identity = s
                    .data
                    .binding
                    .identity(false)
                    .expect("authenticated session");
                let opened = self.ram.open_token(&mut s.data, token, flags, identity);
                self.cancel_job(job, r.label(), Some(&mut s.data));
                match opened {
                    Ok(fd) if self.ram.is_random(&s.data, fd) => {
                        let w = r.reply();
                        if w.u32(0)
                            .and_then(|()| w.u32(fd))
                            .and_then(|()| w.u32(proto_fs::RANDOM_DEVICE))
                            .is_err()
                        {
                            return Answer::Status(Status::BadSize);
                        }
                        Answer::Reply(Outgoing::new())
                    }
                    Ok(fd) => value(r, fd),
                    Err(code) => status(code),
                }
            }
            Some(Method::Read) => {
                let (Ok(fd), Ok(count)) = (body.u32(), body.u32()) else {
                    return Answer::Status(Status::BadSize);
                };
                if body.finish().is_err() || count as usize > MAX_READ {
                    return Answer::Status(Status::BadSize);
                }
                let mut bytes = [0; MAX_READ];
                match self.ram.read_at(
                    &mut s.data,
                    fd,
                    &mut bytes[..count as usize],
                    self.time_source.now(),
                ) {
                    Ok(n) => {
                        let w = r.reply();
                        if w.u32(0)
                            .and_then(|()| w.u32(n as u32))
                            .and_then(|()| w.bytes(&bytes[..n]))
                            .is_err()
                        {
                            return Answer::Status(Status::BadSize);
                        }
                        Answer::Reply(Outgoing::new())
                    }
                    Err(code) => status(code),
                }
            }
            Some(Method::ReadAt) => {
                let (Ok(fd), Ok(offset), Ok(count)) = (body.u32(), body.u64(), body.u32()) else {
                    return Answer::Status(Status::BadSize);
                };
                if body.finish().is_err() || count as usize > MAX_READ {
                    return Answer::Status(Status::BadSize);
                }
                let mut bytes = [0; MAX_READ];
                match self.ram.pread(
                    &s.data,
                    fd,
                    offset,
                    &mut bytes[..count as usize],
                    self.time_source.now(),
                ) {
                    Ok(n) => {
                        let w = r.reply();
                        if w.u32(0)
                            .and_then(|()| w.u32(n as u32))
                            .and_then(|()| w.bytes(&bytes[..n]))
                            .is_err()
                        {
                            return Answer::Status(Status::BadSize);
                        }
                        Answer::Reply(Outgoing::new())
                    }
                    Err(code) => status(code),
                }
            }
            Some(Method::ReadFdInto | Method::ReadAtFdInto) => self.read_portion(s, r),
            Some(Method::SnapshotFd) => {
                let Ok(fd) = body.u32() else {
                    return Answer::Status(Status::BadSize);
                };
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                match self.ram.snapshot(&s.data, fd) {
                    Ok(reply) => {
                        if reply.write(r.reply()).is_err() {
                            return Answer::Status(Status::BadSize);
                        }
                        Answer::Reply(Outgoing::new())
                    }
                    Err(code) => status(code),
                }
            }
            Some(Method::Guard) => {
                if body.finish().is_err() || !r.handles.is_empty() {
                    return Answer::Status(Status::BadSize);
                }
                // The session authenticates first; only the layer service's boot profile (init's
                // mark GUARDER) may switch the guard on, and only a layered root.
                if let Err(code) = self.authenticate(&mut s.data, r.label()) {
                    return status(code);
                }
                if !matches!(s.data.binding, Binding::Boot)
                    || !proto_fs::may_guard(r.label())
                    || !self.ram.storage.state.set_guarded()
                {
                    return status(proto_fs::PERMISSION);
                }
                Answer::Status(Status::Ok)
            }
            Some(Method::Write) => {
                if let Err(code) = self.authenticate(&mut s.data, r.label()) {
                    return status(code);
                }
                let Ok(fd) = body.u32() else {
                    return Answer::Status(Status::BadSize);
                };
                let Ok(bytes) = body.bytes(body.left()) else {
                    return Answer::Status(Status::BadSize);
                };
                if bytes.len() > MAX_WRITE {
                    return Answer::Status(Status::BadSize);
                }
                match self
                    .ram
                    .write_at(&mut s.data, fd, bytes, self.time_source.now())
                {
                    Ok(n) => value(r, n as u32),
                    Err(code) => status(code),
                }
            }
            Some(Method::WriteAt) => {
                if let Err(code) = self.authenticate(&mut s.data, r.label()) {
                    return status(code);
                }
                let (Ok(fd), Ok(offset)) = (body.u32(), body.u64()) else {
                    return Answer::Status(Status::BadSize);
                };
                let Ok(bytes) = body.bytes(body.left()) else {
                    return Answer::Status(Status::BadSize);
                };
                match self
                    .ram
                    .pwrite(&mut s.data, fd, offset, bytes, self.time_source.now())
                {
                    Ok(n) => value(r, n as u32),
                    Err(code) => status(code),
                }
            }
            Some(Method::Seek) => {
                let (Ok(fd), Ok(offset)) = (body.u32(), body.u32()) else {
                    return Answer::Status(Status::BadSize);
                };
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                match self.ram.seek(&mut s.data, fd, offset) {
                    Ok(offset) => value(r, offset),
                    Err(code) => status(code),
                }
            }
            Some(Method::SeekFrom) => {
                let (Ok(fd), Ok(offset), Ok(origin)) = (body.u32(), body.u64(), body.u32()) else {
                    return Answer::Status(Status::BadSize);
                };
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                let Some(origin) = proto_fs::SeekFrom::from_number(origin) else {
                    return status(proto_fs::INVALID_ARGUMENT);
                };
                match self.ram.seek_from(&mut s.data, fd, offset as i64, origin) {
                    Ok(offset) => {
                        let w = r.reply();
                        if w.u32(0).and_then(|()| w.u64(offset as u64)).is_err() {
                            return Answer::Status(Status::BadSize);
                        }
                        Answer::Reply(Outgoing::new())
                    }
                    Err(code) => status(code),
                }
            }
            Some(Method::Stat) => {
                let Ok(fd) = body.u32() else {
                    return Answer::Status(Status::BadSize);
                };
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                match self.ram.size(&s.data, fd) {
                    Ok(size) => value(r, size),
                    Err(code) => status(code),
                }
            }
            Some(Method::CaptureDescription) => {
                let Ok(fd) = body.u32() else {
                    return Answer::Status(Status::BadSize);
                };
                if body.finish().is_err() || !r.handles.is_empty() {
                    return Answer::Status(Status::BadSize);
                }
                let (held, flags) = match self.ram.capture_description(&s.data, fd) {
                    Ok(captured) => captured,
                    Err(code) => return status(code),
                };
                let packed = match self.ram.marked_open(&s.data, held) {
                    Ok(word) => word,
                    Err(code) => return status(code),
                };
                if r.reply()
                    .u32(0)
                    .and_then(|()| r.reply().u32(packed))
                    .and_then(|()| r.reply().u64(held.description.generation))
                    .and_then(|()| r.reply().u32(flags))
                    .is_err()
                {
                    return Answer::Status(Status::BadSize);
                }
                Answer::Reply(Outgoing::new())
            }
            // The layer methods are those of the layer session, answered above.
            Some(Method::LayerStart | Method::LayerStep) => status(proto_fs::PERMISSION),
            Some(Method::IpcJobs) => {
                if body.finish().is_err() || !r.handles.is_empty() {
                    return Answer::Status(Status::BadSize);
                }
                match self.ipc_jobs_round() {
                    Ok(more) => {
                        self.ipc_jobs_pending = more;
                        let w = r.reply();
                        if w.u32(0).is_err() || w.u32(u32::from(more)).is_err() {
                            return Answer::Status(Status::BadSize);
                        }
                        Answer::Reply(Outgoing::new())
                    }
                    Err(code) => status(code),
                }
            }
            Some(Method::Export) => self.export_pass(s, r, body),
            Some(Method::Adopt) => self.adopt_pass(s, r, body),
            Some(Method::ShareGrant) => {
                let Ok(fd) = body.u32() else {
                    return Answer::Status(Status::BadSize);
                };
                if body.finish().is_err() || !r.handles.is_empty() {
                    return Answer::Status(Status::BadSize);
                }
                let flags = match self.ram.capture_description(&s.data, fd) {
                    Ok((_, flags)) => flags,
                    Err(code) => return status(code),
                };
                let info = match self.ram.descriptor_information(&s.data, fd) {
                    Ok(info) => info,
                    Err(code) => return status(code),
                };
                // Only a regular file has shared memory, and a description
                // open for writing alone gives no right to read it.
                if info.kind != 2 {
                    return status(proto_fs::INVALID_ARGUMENT);
                }
                let mode = flags & 3;
                if mode == 1 {
                    return status(proto_fs::ACCESS_DENIED);
                }
                let write = mode == 2 && flags & proto_fs::APPEND == 0;
                let Some((pid, image)) = s
                    .data
                    .binding
                    .snapshot_ref()
                    .map(|who| (who.pid, who.image))
                else {
                    return status(proto_fs::PERMISSION);
                };
                match self.tell_share_grant(pid, image, info.device, info.inode, write) {
                    0 => Answer::Status(Status::Ok),
                    code if code == proto_process::AGAIN => status(proto_fs::NO_SPACE),
                    _ => status(proto_fs::PERMISSION),
                }
            }
            Some(Method::CloseEvent) => {
                if !r.handles.is_empty() {
                    return Answer::Status(Status::BadSize);
                }
                let event = match proto_fs::CloseEvent::read(body) {
                    Ok(event) => event,
                    Err(error) => return Answer::Status(error),
                };
                #[cfg(feature = "steps")]
                let before = self.locks.total();
                let closed = self.ram.close_event(&mut s.data, self.locks, event);
                // The detail of the longest step: the records of the table before and after.
                #[cfg(feature = "steps")]
                rt::service::step_detail(
                    own_step::CLOSE << 48 | (before as u64) << 16 | self.locks.total() as u64,
                );
                match closed {
                    Ok(inode) => {
                        if let Some(inode) = inode {
                            self.waits.changed(inode);
                            self.waits.wake_inode(inode, WAKES, |h| {
                                let _ = sys::notify(h, 1);
                            });
                        }
                        // The close of an alias leaves nothing to reclaim: only
                        // lock work calls for a turn of maintenance.
                        if event.last_alias {
                            self.notify_maintenance();
                        } else {
                            self.notify_lock_work();
                        }
                        // The answer: the process holds no record lock now.
                        let none = s
                            .data
                            .binding
                            .close_pid()
                            .is_some_and(|pid| !self.locks.holds(Owner::Process(pid)));
                        value(r, u32::from(none))
                    }
                    Err(code) => status(code),
                }
            }
            Some(Method::CloseExact) => {
                let (Ok(packed), Ok(generation)) = (body.u32(), body.u64()) else {
                    return Answer::Status(Status::BadSize);
                };
                if body.finish().is_err()
                    || !r.handles.is_empty()
                    || packed & !(proto_fs::OPEN_FD_MASK | proto_fs::OPEN_DESCRIPTION_MASK) != 0
                    || !proto_fs::is_session_number(packed & proto_fs::OPEN_FD_MASK)
                    || generation == 0
                {
                    return Answer::Status(Status::BadSize);
                }
                let held = ramfs::TentativeOpen {
                    fd: packed & proto_fs::OPEN_FD_MASK,
                    description: ramfs::storage::Token {
                        slot: ((packed & proto_fs::OPEN_DESCRIPTION_MASK)
                            >> proto_fs::OPEN_DESCRIPTION_SHIFT)
                            as u16,
                        generation,
                    },
                };
                match self.ram.close_exact_description(&mut s.data, held) {
                    Ok(closed) => value(r, u32::from(!closed)),
                    Err(code) => status(code),
                }
            }
            Some(Method::Close) => {
                let Ok(fd) = body.u32() else {
                    return Answer::Status(Status::BadSize);
                };
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                match self.ram.close(&mut s.data, fd) {
                    Ok(()) => Answer::Status(Status::Ok),
                    Err(code) => status(code),
                }
            }
            Some(Method::ReadDir) => {
                let Ok(index) = body.u32() else {
                    return Answer::Status(Status::BadSize);
                };
                let (Ok(job), Ok(())) = (body.u64(), body.finish()) else {
                    return Answer::Status(Status::BadSize);
                };
                let token = match self.proof(job, r.label(), Some(&s.data)) {
                    Ok((t, _)) => t,
                    Err(code) => return status(code),
                };
                let identity = s
                    .data
                    .binding
                    .identity(false)
                    .expect("authenticated session");
                let found =
                    self.ram
                        .directory_read_token(token, index, identity, self.time_source.now());
                self.cancel_job(job, r.label(), Some(&mut s.data));
                match found {
                    Ok(entry) => {
                        let (name, kind) = entry
                            .as_ref()
                            .map_or((&b""[..], 0), |entry| (entry.name(), entry.kind));
                        let w = r.reply();
                        if w.u32(0)
                            .and_then(|()| w.u32(kind))
                            .and_then(|()| w.bytes(name))
                            .is_err()
                        {
                            return Answer::Status(Status::BadSize);
                        }
                        Answer::Reply(Outgoing::new())
                    }
                    Err(code) => status(code),
                }
            }
            Some(Method::ReadDirFd) => {
                let Ok(fd) = body.u32() else {
                    return Answer::Status(Status::BadSize);
                };
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                match self
                    .ram
                    .directory_read(&mut s.data, fd, self.time_source.now())
                {
                    Ok(entry) => {
                        let entry = entry.as_ref().map(|entry| proto_fs::DirectoryEntry {
                            name: entry.name(),
                            kind: entry.kind,
                            inode: entry.inode,
                        });
                        let w = r.reply();
                        if w.u32(0)
                            .and_then(|()| proto_fs::DirectoryEntry::write(entry, w))
                            .is_err()
                        {
                            return Answer::Status(Status::BadSize);
                        }
                        Answer::Reply(Outgoing::new())
                    }
                    Err(code) => status(code),
                }
            }
            Some(Method::InfoFd | Method::InfoPath) => {
                let info = if r.method() == Method::InfoFd as u16 {
                    let Ok(fd) = body.u32() else {
                        return Answer::Status(Status::BadSize);
                    };
                    if body.finish().is_err() {
                        return Answer::Status(Status::BadSize);
                    }
                    self.ram.descriptor_information(&s.data, fd)
                } else {
                    let (Ok(job), Ok(())) = (body.u64(), body.finish()) else {
                        return Answer::Status(Status::BadSize);
                    };
                    let token = match self.proof(job, r.label(), Some(&s.data)) {
                        Ok((t, _)) => t,
                        Err(code) => return status(code),
                    };
                    let info = self.ram.token_information(token);
                    self.cancel_job(job, r.label(), Some(&mut s.data));
                    info
                };
                match info {
                    Ok(info) => {
                        let w = r.reply();
                        if w.u32(0).and_then(|()| info.write(w)).is_err() {
                            return Answer::Status(Status::BadSize);
                        }
                        Answer::Reply(Outgoing::new())
                    }
                    Err(code) => status(code),
                }
            }
            Some(Method::Lookup) => {
                let (Ok(job), Ok(())) = (body.u64(), body.finish()) else {
                    return Answer::Status(Status::BadSize);
                };
                let token = match self.proof(job, r.label(), Some(&s.data)) {
                    Ok((t, _)) => t,
                    Err(code) => return status(code),
                };
                let found = self
                    .ram
                    .token_information(token)
                    .map(|i| proto_fs::Metadata {
                        kind: i.kind,
                        size: i.size as u32,
                    });
                self.cancel_job(job, r.label(), Some(&mut s.data));
                match found {
                    Ok(meta) => {
                        let w = r.reply();
                        if w.u32(0)
                            .and_then(|()| w.u32(meta.kind))
                            .and_then(|()| w.u32(meta.size))
                            .is_err()
                        {
                            return Answer::Status(Status::BadSize);
                        }
                        Answer::Reply(Outgoing::new())
                    }
                    Err(code) => status(code),
                }
            }
            Some(
                Method::DataStart
                | Method::DataFeed
                | Method::DataStep
                | Method::DataCommit
                | Method::DataQuery
                | Method::DataCancel
                | Method::DataAck
                | Method::DataReadResult
                | Method::ChangeStart
                | Method::ChangeSecond
                | Method::ChangeStep
                | Method::ChangeQuery
                | Method::ChangeRelease
                | Method::LockStart
                | Method::WaitStart
                | Method::WaitQuery
                | Method::WaitCancel
                | Method::WaitRelease
                | Method::WaitArm,
            )
            | None => Answer::Status(Status::UnknownMethod),
        }
    }
}

/// The user a session's places count for: the real user ID of its vouched identity, so that
/// a program that runs under another effective one is charged to its caller.
fn user_of(binding: &Binding) -> u32 {
    match binding {
        Binding::Boot => 0,
        _ => binding
            .snapshot_ref()
            .map_or(ramfs::places::NO_USER, |who| who.credentials.uid),
    }
}

const GENERATIONS: usize = 0x51_0000_0000;
fn generation(index: usize) -> u64 {
    if index >= proto_process::RECORDS {
        return proto_process::GENERATION_DEAD;
    }
    // SAFETY: notary_register maps the page read-only for the service's life.
    unsafe {
        (&*((GENERATIONS + index * 8) as *const core::sync::atomic::AtomicU64))
            .load(core::sync::atomic::Ordering::Acquire)
    }
}
impl Fs {
    /// FIFO ready selection and prepaid receipt scanning each have their own turn.
    fn refresh_wait_timer(&mut self) {
        let pending = self.waits.count() != 0 || self.locks.has_locks();
        if pending && !self.wait_timer_armed {
            let deadline =
                rt::time::ticks_to_ns(rt::time::now()).saturating_add(WAIT_TIMER_PERIOD_NS);
            self.wait_timer_armed = sys::timer_set(&self.wait_timer, deadline).is_ok();
        } else if !pending && self.wait_timer_armed {
            let _ = sys::timer_cancel(&self.wait_timer);
            self.wait_timer_armed = false;
        }
    }
    fn wait_start(
        &mut self,
        fds: &mut Fds,
        place: usize,
        owner: u64,
        wire: proto_fs::WaitStart,
    ) -> Result<proto_fs::WaitReply, u32> {
        wire.validate().map_err(|error| error.code())?;
        if let Some(id) = self.wait_jobs.occupied(place, owner, wire.key.slot)? {
            if id.key() != wire.key {
                return Err(if wire.key.generation <= id.key().generation {
                    proto_fs::OPEN_RETIRED
                } else {
                    proto_fs::JOBS_FULL
                });
            }
            self.wait_jobs.same_start(id, wire)?;
            return self.wait_jobs.query(id);
        }
        self.authenticate(fds, owner)?;
        if wire.mode == proto_fs::WaitMode::Pid && !self.register_lifetimes() {
            return Err(proto_fs::NO_LOCKS);
        }
        if self.wait_jobs.is_retired(place, owner, wire.key)? {
            return Err(proto_fs::OPEN_RETIRED);
        }
        let captured = self.ram.capture_wait(fds, wire)?;
        let id = self
            .wait_jobs
            .admit(place, owner, wire, captured, &mut self.ram.storage)?;
        if let Err(code) = self.waits.register(self.wait_jobs, id) {
            self.wait_jobs.complete(
                id,
                proto_fs::WaitReply {
                    phase: proto_fs::WaitPhase::Complete,
                    result: code,
                },
            )?;
        }
        if wire.mode == proto_fs::WaitMode::Flock {
            let page = self.lifetimes.as_ref();
            let (storage, descriptions) = self.ram.lock_parts();
            self.waits
                .start_flock(self.locks, storage, captured, |owner| match owner {
                    Owner::Process(pid) => page.is_some_and(|page| page.live(pid)),
                    Owner::Description { slot, generation } | Owner::Flock { slot, generation } => {
                        descriptions.live(Token { slot, generation })
                    }
                });
        }
        self.wait_jobs.query(id)
    }

    fn wait_request(&mut self, fds: &mut Fds, r: &mut Request<'_>) -> Answer {
        if proto_fs::is_loaders(r.label()) {
            return status(proto_fs::PERMISSION);
        }
        let method = Method::from_number(r.method()).expect("native WAIT method");
        let arm = method == Method::WaitArm;
        if (arm && r.handles.len() != 1) || (!arm && !r.handles.is_empty()) {
            return Answer::Status(Status::BadSize);
        }
        let owner = r.label();
        let place = self.places.place(owner);
        let result = if method == Method::WaitStart {
            let wire = match proto_fs::WaitStart::read(r.body()) {
                Ok(wire) => wire,
                Err(error) => return Answer::Status(error),
            };
            self.wait_start(fds, place, owner, wire)
        } else {
            let key = match proto_fs::read_wait_key(r.body()) {
                Ok(key) => key,
                Err(error) => return Answer::Status(error),
            };
            let occupied = match self.wait_jobs.occupied(place, owner, key.slot) {
                Ok(Some(id)) if id.key() == key => Some(id),
                Ok(Some(id)) => {
                    return status(if key.generation <= id.key().generation {
                        proto_fs::OPEN_RETIRED
                    } else {
                        proto_fs::JOBS_FULL
                    });
                }
                Ok(None) => None,
                Err(code) => return status(code),
            };
            if method == Method::WaitRelease {
                let result = if let Some(id) = occupied {
                    self.wait_jobs
                        .release(id, &mut self.ram.storage)
                        .map(|()| self.waits.release_registration(id))
                } else {
                    self.wait_jobs.retire(place, owner, key)
                };
                self.refresh_wait_timer();
                self.notify_maintenance();
                return match result {
                    Ok(()) => Answer::Status(Status::Ok),
                    Err(code) => status(code),
                };
            }
            if let Some(id) = occupied {
                if arm {
                    if !matches!(r.handles.info(0), Some((rt::abi::ObjectKind::Channel, rights))
                        if rights == (Rights::NOTIFY | Rights::TRANSFER))
                    {
                        return Answer::Status(Status::BadSize);
                    }
                    let handle = match r.handles.take::<Channel>(0) {
                        Ok(handle) => handle,
                        Err(error) => return Answer::Status(Status::Kernel(error)),
                    };
                    self.waits.arm(self.wait_jobs, id, handle)
                } else if method == Method::WaitCancel {
                    self.waits.cancel(self.wait_jobs, id)
                } else {
                    let captured = self.wait_jobs.snapshot(id).expect("exact WAIT receipt").0;
                    let source_live = !fds.departed
                        && self
                            .ram
                            .live_description(fds, captured.source)
                            .is_ok_and(|(inode, _)| inode == captured.request.inode);
                    let page = self.lifetimes.as_ref();
                    let (storage, descriptions) = self.ram.lock_parts();
                    self.waits.query(
                        self.wait_jobs,
                        self.locks,
                        storage,
                        id,
                        source_live,
                        |owner| match owner {
                            Owner::Process(pid) => page.is_some_and(|page| page.live(pid)),
                            Owner::Description { slot, generation }
                            | Owner::Flock { slot, generation } => {
                                descriptions.live(Token { slot, generation })
                            }
                        },
                    )
                }
            } else if method == Method::WaitCancel {
                self.wait_jobs
                    .retire(place, owner, key)
                    .map(|()| proto_fs::WaitReply {
                        phase: proto_fs::WaitPhase::Complete,
                        result: proto_fs::LOCK_CANCELLED,
                    })
            } else {
                Err(
                    if self.wait_jobs.is_retired(place, owner, key).unwrap_or(true) {
                        proto_fs::OPEN_RETIRED
                    } else {
                        proto_fs::NO_ENTRY
                    },
                )
            }
        };
        self.refresh_wait_timer();
        self.notify_maintenance();
        match result {
            Ok(reply) => match reply.write(r.reply()) {
                Ok(()) => Answer::Reply(Outgoing::new()),
                Err(error) => Answer::Status(error),
            },
            Err(code) => status(code),
        }
    }
    #[cfg(feature = "lifetime-probe")]
    fn wait_process_probe_request(&mut self, fds: &Fds, r: &mut Request<'_>) -> Answer {
        use ramfs::locks::{Owner, wait_receipts::Id};
        if !r.handles.is_empty() || fds.binding.snapshot_ref().is_none() {
            return Answer::Status(Status::BadSize);
        }
        let mut body = r.body();
        let (Ok(action), Ok(nonce)) = (body.u32(), body.u64()) else {
            return Answer::Status(Status::BadSize);
        };
        #[cfg(feature = "steps")]
        if action == 63 && nonce == 32 && body.left() == 0 {
            return rt::service::step_snapshot(r);
        }
        rt::service::step_detail(32);
        let (Ok(packed), Ok(generation), Ok(pid), Ok(first)) =
            (body.u32(), body.u64(), body.u32(), body.u32())
        else {
            return Answer::Status(Status::BadSize);
        };
        if nonce == 0
            || pid == 0
            || generation == 0
            || !matches!(first, 0 | 8)
            || packed & !(proto_fs::OPEN_FD_MASK | proto_fs::OPEN_DESCRIPTION_MASK) != 0
        {
            return status(proto_fs::INVALID_ARGUMENT);
        }
        let exact = match action {
            1 => None,
            2 => {
                let (Ok(owner), Ok(slot), Ok(generation)) = (body.u64(), body.u32(), body.u64())
                else {
                    return Answer::Status(Status::BadSize);
                };
                let Some(place) = ramfs::places::Places::probe_place(owner) else {
                    return status(proto_fs::INVALID_ARGUMENT);
                };
                match Id::new(place, owner, proto_fs::WaitKey { slot, generation }) {
                    Ok(id) => Some(id),
                    Err(code) => return status(code),
                }
            }
            _ => return status(proto_fs::INVALID_ARGUMENT),
        };
        if body.finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        let description = proto_fs::DataDescription { packed, generation };
        let source = ramfs::TentativeOpen {
            fd: description.fd(),
            description: Token {
                slot: description.slot() as u16,
                generation,
            },
        };
        let inode = match self.ram.live_description(fds, source) {
            Ok((inode, _)) => inode,
            Err(code) => return status(code),
        };
        if !self.register_lifetimes()
            || exact.is_none() && !self.lifetimes.as_ref().is_some_and(|page| page.live(pid))
        {
            return status(proto_fs::PERMISSION);
        }
        let queue = &*self.wait_jobs;
        let mut found = None;
        let mut registration = u32::MAX;
        if let Some(id) = exact
            && let Ok((captured, _, _)) = queue.snapshot(id)
        {
            if captured.request.inode != inode || captured.request.owner != Owner::Process(pid) {
                return status(proto_fs::PERMISSION);
            }
            found = Some(id);
        }
        let visited = self
            .waits
            .inspect(first as usize, 8, |index, id, captured, linked| {
                if let Some(exact) = exact {
                    if id == exact {
                        found = Some(id);
                        registration = index as u32;
                    }
                } else if linked
                    && captured.request.inode == inode
                    && captured.request.owner == Owner::Process(pid)
                    && queue.snapshot(id).is_ok_and(|(_, phase, cancelling)| {
                        phase == ramfs::locks::wait_receipts::Phase::Sleeping && !cancelling
                    })
                {
                    found = Some(id);
                    registration = index as u32;
                }
            });
        let (owner, slot, generation) = found.map_or((0, 0, 0), |id| {
            (id.owner(), id.key().slot, id.key().generation)
        });
        let reply = r.reply();
        let result = (|| {
            reply.u32(0)?;
            reply.u64(nonce)?;
            reply.u32(pid)?;
            reply.u32(visited as u32)?;
            reply.u32(u32::from(found.is_some()))?;
            reply.u64(owner)?;
            reply.u32(slot)?;
            reply.u64(generation)?;
            reply.u32(if found.is_some() { registration } else { 0 })
        })();
        match result {
            Ok(()) => Answer::Reply(Outgoing::new()),
            Err(code) => Answer::Status(code),
        }
    }
    /// Whether the audit has a step to take now (it does not while it waits
    /// for its timer).
    fn audit_pending(&self) -> bool {
        self.maintenance.remaining != 0 && !self.audit_armed
    }
    /// Whether the slot `i` of the audit holds nothing to look at: no
    /// session, no birth, or a cell that has its own turns of cleanup.
    fn slot_empty(
        departures: &ramfs::maintenance::Departures<{ (SESSIONS + BIRTHS).div_ceil(64) }>,
        births: &[Option<(u64, Fds)>],
        sessions: &[Option<Session<Fds, 0>>],
        i: usize,
    ) -> bool {
        departures.contains(i)
            || if i < SESSIONS {
                sessions.get(i).is_none_or(Option::is_none)
            } else {
                births[i - SESSIONS].is_none()
            }
    }
    /// One call of BROKER_JOBS: the jobs for the files of XSI segments the
    /// pipe service holds, one a call, run; whether work is left. The first
    /// call brings the copy of the channel the pipe service tells of jobs with.
    /// The wait in `send` is the pipe service's longest step, as for the
    /// broker's other calls; the pipe service never calls this one.
    fn ipc_jobs_round(&mut self) -> Result<bool, u32> {
        // A removal under way goes on by a portion, with no call.
        if let Some(unlink) = self.segment_unlink.as_mut() {
            match unlink.advance(&mut self.ram.storage) {
                ramfs::namespace::UnlinkStep::More => {}
                ramfs::namespace::UnlinkStep::Done => self.segment_unlink = None,
                ramfs::namespace::UnlinkStep::Refused => {
                    self.segment_unlink = None;
                    self.segment_refusals += 1;
                    rt::println!(
                        "ramfs: {} cleanups of a segment's file were refused",
                        self.segment_refusals
                    );
                }
            }
            return Ok(true);
        }
        let Some(broker) = self.pipe_broker.as_ref() else {
            return Err(proto_fs::RESOLVING);
        };
        let arm = !self.ipc_armed;
        let mut request = proto_wire::Writer::new();
        let flags = if arm {
            proto_pipe::jobs::BRINGS_NOTIFY
        } else {
            0
        };
        proto_pipe::jobs::write_request(flags, &mut request).map_err(|_| proto_wire::BAD_SIZE)?;
        let reply = if arm {
            let copy = sys::handle_duplicate(&self.ipc_notify, Rights::NOTIFY | Rights::TRANSFER)
                .map_err(|_| proto_fs::RESOLVING)?;
            sys::send_handles(broker, request.as_bytes(), [copy.erase()]).map_err(|_| ())
        } else {
            sys::send(broker, request.as_bytes()).map_err(|_| ())
        }
        .map_err(|()| proto_fs::RESOLVING)?;
        let mut buffer = [0; rt::abi::MESSAGE_MAX];
        let mut r = proto_wire::Reader::new(reply.bytes(&mut buffer));
        if r.u32().map_err(|e| e.code())? != 0 || !reply.handles.is_empty() {
            return Err(proto_fs::RESOLVING);
        }
        let (more, jobs) = proto_pipe::jobs::read_reply(r).map_err(|e| e.code())?;
        self.ipc_armed = true;
        let mut staged = false;
        for job in jobs.into_iter().flatten() {
            staged |= self.run_segment_job(job);
        }
        Ok(more || staged)
    }

    /// A job for the file of a segment (`ramfs::segments`). A file that is
    /// not there (the segment's maker has not made it yet, or went before it
    /// did) is no error. Whether a removal is under way.
    fn run_segment_job(&mut self, job: proto_pipe::jobs::Job) -> bool {
        use proto_pipe::jobs::Job;
        match job {
            Job::Own {
                serial,
                uid,
                gid,
                mode,
            } => {
                ramfs::segments::change(&mut self.ram.storage, serial, uid, gid, mode);
                false
            }
            Job::Remove { serial } => {
                // The removal takes its portions in the calls and turns after
                // this one.
                self.segment_unlink = ramfs::segments::begin_remove(&mut self.ram.storage, serial);
                self.segment_unlink.is_some()
            }
        }
    }

    fn notify_maintenance(&self) {
        if self.legacy_pending
            || self.lock_work_pending()
            || self.ram.storage.parked_backlog() != 0
            || self.reclaim_pending()
        {
            let _ = sys::notify(&self.channel, 1);
        }
    }
    /// Whether the pages of removed files wait for turns of maintenance. A measurement that
    /// holds the reclamation back (`steps`) asks for none: the service would wake itself and
    /// find nothing to do.
    fn reclaim_pending(&self) -> bool {
        #[cfg(feature = "steps")]
        if self.steps_reclaim_owner.is_some() {
            return false;
        }
        !cfg!(feature = "break-ramfs-reclaim-wake")
            && !self.reclaim_paused
            && self.ram.storage.reclaim_waits()
    }
    /// A turn of maintenance for the work of locks alone.
    fn notify_lock_work(&self) {
        if self.lock_work_pending() {
            let _ = sys::notify(&self.channel, 1);
        }
    }
    fn maintenance_dispatch(
        &mut self,
        sessions: &mut [Option<Session<Fds, 0>>],
        notice: rt::service::Notice,
    ) {
        #[cfg(feature = "profile")]
        calls::flush();
        if notice.source == rt::abi::Source::Timer && notice.label == WAIT_TIMER_LABEL {
            self.wait_timer_armed = false;
            self.waits.poll();
            self.lock_sweep.poll();
            self.lock_sweep_pending = self.locks.has_locks();
            if !self.lock_sweep_pending {
                self.lock_sweep.stop();
            }
            self.maintenance_burst.restart();
            self.legacy_pending = true;
            self.refresh_wait_timer();
            self.notify_maintenance();
            return;
        }
        if notice.source == rt::abi::Source::Timer && notice.label == AUDIT_TIMER_LABEL {
            self.audit_armed = false;
            self.maintenance_burst.restart();
            self.legacy_pending = true;
            self.notify_maintenance();
            return;
        }
        if notice.source == rt::abi::Source::Timer && notice.label == PACE_TIMER_LABEL {
            self.lock_paused = false;
            self.notify_maintenance();
            return;
        }
        if notice.source == rt::abi::Source::Timer && notice.label == RECLAIM_TIMER_LABEL {
            self.reclaim_paused = false;
            self.notify_maintenance();
            return;
        }
        if notice.label == mapper::LABEL {
            self.mapper_done();
            self.maintenance_burst.restart();
            self.legacy_pending = true;
            self.notify_maintenance();
            return;
        }
        if notice.label == IPC_JOBS_LABEL {
            self.ipc_jobs_pending = true;
            self.maintenance_burst.restart();
            self.legacy_pending = true;
            self.notify_maintenance();
            return;
        }
        if notice.source != rt::abi::Source::Unlabeled || notice.label != 0 {
            self.maintenance_burst.restart();
            self.legacy_pending = true;
            self.notify_maintenance();
            return;
        }
        rt::service::step_own();
        // The pipe service is given the channel it tells of jobs with, once
        // (a few tries), and the jobs it told of are taken, four to a turn.
        if self.pipe_broker.is_some()
            && (self.ipc_jobs_pending || (!self.ipc_armed && self.ipc_arm_tries < 3))
        {
            rt::service::step_detail(own_step::PIPE);
            self.ipc_arm_tries = self.ipc_arm_tries.saturating_add(1);
            self.ipc_jobs_pending = self.ipc_jobs_round().unwrap_or(false);
            self.legacy_pending = true;
            self.notify_maintenance();
            return;
        }
        if self.ram.cancel_refusals != self.cancel_reported {
            self.cancel_reported = self.ram.cancel_refusals;
            rt::println!(
                "ramfs: {} steps of a cancel were refused",
                self.cancel_reported
            );
        }
        let now = rt::time::ticks_to_ns(rt::time::now());
        // A turn of the work of locks only while it has work (and is not
        // paused): a round of the circle of the sessions has no turn of
        // an empty sweep or of waits that wait for nothing.
        self.layer_pump();
        if self.ram.storage.layer_work() {
            rt::service::step_detail(own_step::LAYER);
            let now = self.time_source.now();
            self.ram.storage.layer_maintain(now, &Limits::PORTIONS);
            self.layer_pump();
            self.legacy_pending = true;
            self.notify_maintenance();
            return;
        }
        // The lock pages that requests emptied wait on the parking stack: a turn releases up to
        // `PARK_TURN` of them, outside any client's step.
        // With the waking of waiters, the sweep or the audit waiting, the turn goes to them after
        // each turn of the parked pages (`ramfs::maintenance::parked_turn`).
        let parked_turn = ramfs::maintenance::parked_turn(
            self.ram.storage.parked_backlog() != 0,
            self.lock_work_pending(),
            self.audit_pending(),
            self.parked_turn_last,
        );
        let yielded = ramfs::maintenance::parked_yield_to_locks(
            self.ram.storage.parked_backlog() != 0,
            self.lock_work_pending(),
            self.audit_pending(),
            self.parked_turn_last,
        );
        self.parked_turn_last = parked_turn;
        if yielded {
            // The turn the parking yields is the lock work's: it does not pass through the
            // switch between the lock work and the rest.
            self.lock_maintenance_turn = true;
            self.lock_turn(sessions);
            return;
        }
        if parked_turn {
            rt::service::step_detail(own_step::PARKED);
            self.ram.storage.release_parked_turn();
            self.legacy_pending = true;
            self.notify_maintenance();
            return;
        }
        self.lock_maintenance_turn = !self.lock_maintenance_turn && self.lock_work_pending();
        if self.lock_maintenance_turn {
            self.lock_turn(sessions);
            return;
        }
        if now >= self.next_audit_ns && self.maintenance.remaining == 0 {
            self.next_audit_ns = now.saturating_add(250_000_000);
            // The first step waits for its timer, a period after the heartbeat's work.
            self.audit_ready_ns = self
                .maintenance
                .open(now, AUDIT_FIRST_NS, SESSIONS + BIRTHS);
            self.audit_armed = false;
            self.audit_step_ns = if self.occupied.count() <= ramfs::maintenance::AUDIT_FEW_PLACES {
                AUDIT_SPARSE_STEP_NS
            } else {
                AUDIT_STEP_NS
            };
            #[cfg(feature = "audit-readout")]
            {
                self.audit_span.open(now);
            }
        }
        let mut work = false;
        self.maintenance_jobs = !self.maintenance_jobs;
        if self.maintenance_jobs {
            self.data_gc_turn = !self.data_gc_turn;
            if self.data_gc_turn && self.orphan_count != 0 {
                let slot = self.orphan_cursor as usize;
                self.orphan_cursor = ((slot + 1) % ramfs::storage::PREPARATIONS) as u8;
                if let Some(job) = self.jobs[slot].as_ref().filter(|job| job.abandoned) {
                    rt::service::step_detail(own_step::ORPHAN);
                    let (id, owner) = (job.id, job.owner);
                    let before = (self.orphan_count, self.ram.storage.available().pages);
                    self.cancel_job(id, owner, None);
                    let after = (self.orphan_count, self.ram.storage.available().pages);
                    work = ramfs::maintenance::orphan_progress(before, after);
                }
            } else {
                #[cfg(feature = "steps")]
                let retained = self.steps_reclaim_owner.is_some();
                #[cfg(not(feature = "steps"))]
                let retained = false;
                // The break leaves the pages of removed files to the writes that need them.
                if !retained && !self.reclaim_paused && !cfg!(feature = "break-ramfs-reclaim-wake")
                {
                    rt::service::step_detail(own_step::RECLAIM);
                    let began = rt::time::ticks_to_ns(rt::time::now());
                    for _ in 0..RECLAIM_PAGES {
                        if !self.ram.storage.reclaim_step() {
                            break;
                        }
                        work = true;
                    }
                    let ended = rt::time::ticks_to_ns(rt::time::now());
                    if let Some(until) = self.reclaim_share.turn(began, ended, LOCK_GAP_NS, 0)
                        && self.ram.storage.reclaim_waits()
                    {
                        self.reclaim_paused = sys::timer_set(&self.reclaim_timer, until).is_ok();
                    }
                }
            }
            // A turn of jobs that found no work and has no orphan to wait
            // for goes on to the departures and the audit in the same
            // step: it is no step of its own.
            if work || self.orphan_count != 0 {
                self.legacy_pending = self.maintenance_burst.again(
                    work,
                    work || self.departures.pending()
                        || self.audit_pending()
                        || self.orphan_count != 0,
                );
                self.notify_maintenance();
                return;
            }
        }
        self.departure_turn = !self.departure_turn;
        if self.departure_turn
            && let Some(i) = self.departures.next_place()
        {
            rt::service::step_detail(own_step::DEPARTURE);
            let (label, complete) = if i < SESSIONS {
                let s = sessions[i].as_mut().expect("retained departed session");
                let label = s.label();
                work = self.cleanup_step(&mut s.data, label);
                (
                    label,
                    Self::lock_custody_empty(self.wait_jobs, self.places, &s.data, label),
                )
            } else {
                let birth = &mut self.births[i - SESSIONS];
                let (label, mut fds) = birth.take().expect("retained departed birth");
                work = self.cleanup_step(&mut fds, label);
                let complete = Self::lock_custody_empty(self.wait_jobs, self.places, &fds, label);
                self.births[i - SESSIONS] = Some((label, fds));
                (label, complete)
            };
            if complete {
                if i < SESSIONS {
                    sessions[i] = None;
                } else {
                    self.births[i - SESSIONS] = None;
                }
                // The service frees the place itself: the bit goes with it.
                self.occupied.clear(i);
                // The place of the label goes back after its last departure.
                ramfs::maintenance::departure_finished(self.places, &mut self.departures, i, label);
                self.clones.gone(label);
                work = true;
            }
            self.legacy_pending = self.maintenance_burst.again(
                work,
                work || self.departures.pending() || self.audit_pending() || self.orphan_count != 0,
            );
            self.notify_maintenance();
            return;
        }
        if self.maintenance.remaining != 0
            && now < self.audit_ready_ns
            && (self.audit_armed || sys::timer_set(&self.audit_timer, self.audit_ready_ns).is_ok())
        {
            // The next step of the audit waits for its time: the service
            // idles, and the clients below it run.
            self.audit_armed = true;
            self.legacy_pending = self.maintenance_burst.again(
                work,
                work || self.departures.pending() || self.orphan_count != 0,
            );
            self.notify_maintenance();
            return;
        }
        // A closed round of the audit has nothing to do: with lock work
        // waiting, the turn of the lock work follows at once and the empty
        // step takes no dispatch of its own.
        if self.maintenance.remaining == 0 && !work && self.lock_work_pending() {
            self.lock_maintenance_turn = true;
            self.lock_turn(sessions);
            return;
        }
        self.audit_ready_ns = now.saturating_add(self.audit_step_ns);
        rt::service::step_detail(own_step::AUDIT);
        // The step passes the empty places by the map of occupied places, then visits the one
        // place it stops at, as it did before the map.
        let round_open = self.maintenance.remaining != 0;
        let departures = &self.departures;
        let births = &*self.births;
        self.maintenance.skip_unoccupied(
            SESSIONS + BIRTHS,
            &self.occupied,
            ramfs::maintenance::AUDIT_STALE_RUN,
            |i| {
                if departures.contains(i) {
                    ramfs::maintenance::Place::Departing
                } else if Self::slot_empty(departures, births, sessions, i) {
                    ramfs::maintenance::Place::Vacant
                } else {
                    ramfs::maintenance::Place::InUse
                }
            },
        );
        let mut client_work = false;
        let i = self.maintenance.position;
        if self.departures.contains(i) {
            // Queued cells receive separate fair bounded cleanup turns.
        } else if i < SESSIONS {
            if let Some(s) = sessions.get_mut(i).and_then(Option::as_mut) {
                let label = s.label();
                client_work = self.cleanup_step(&mut s.data, label);
            }
        } else if let Some((label, mut fds)) = self.births[i - SESSIONS].take() {
            client_work = self.cleanup_step(&mut fds, label);
            self.births[i - SESSIONS] = Some((label, fds));
        }
        self.maintenance.complete(client_work, SESSIONS + BIRTHS);
        work |= client_work;
        #[cfg(feature = "audit-readout")]
        if round_open {
            self.audit_span.steps += 1;
        }
        if round_open && self.maintenance.remaining == 0 {
            self.audit_rounds = self.audit_rounds.wrapping_add(1);
            #[cfg(feature = "audit-readout")]
            self.audit_span
                .close(self.audit_rounds, rt::time::ticks_to_ns(rt::time::now()));
            #[cfg(all(feature = "steps", not(feature = "audit-readout")))]
            rt::println!("ramfs: audit round {}", self.audit_rounds);
        }
        // A maintenance notification makes reclamation progress with no client request.
        self.legacy_pending = self.maintenance_burst.again(
            work,
            work || self.departures.pending() || self.audit_pending() || self.orphan_count != 0,
        );
        self.notify_maintenance();
    }

    /// One turn of the maintenance of locks: the sweep or the waits, and the
    /// charge of every nanosecond the service held the CPU for them.
    fn lock_turn(&mut self, sessions: &[Option<Session<Fds, 0>>]) {
        let began = rt::time::ticks_to_ns(rt::time::now());
        self.lock_maintenance_work = (self.lock_maintenance_work + 1) % 2;
        let page = self.lifetimes.as_ref();
        let (storage, descriptions) = self.ram.lock_parts();
        if self.lock_maintenance_work == 0 && self.lock_sweep_pending {
            let turn =
                self.locks
                    .sweep_run(
                        storage,
                        &mut self.lock_sweep,
                        SWEEP_EMPTY_RUN,
                        |owner| match owner {
                            Owner::Process(pid) => page.is_some_and(|page| page.live(pid)),
                            Owner::Description { slot, generation }
                            | Owner::Flock { slot, generation } => {
                                descriptions.live(Token { slot, generation })
                            }
                        },
                    );
            rt::service::step_detail(own_step::sweep(&turn));
            self.lock_sweep_pending = self.locks.has_locks() && self.lock_sweep.pending();
            if !self.locks.has_locks() {
                self.lock_sweep.stop();
            }
        }
        if self.lock_maintenance_work == 1 {
            rt::service::step_detail(own_step::LOCK_WAITS);
            let births = &*self.births;
            let places = self.places;
            self.waits.maintenance(
                self.wait_jobs,
                self.locks,
                storage,
                |captured, owner| {
                    let source = sessions
                        .get(places.place(owner))
                        .and_then(Option::as_ref)
                        .filter(|session| session.label() == owner && session.data.claimed)
                        .map(|session| &session.data)
                        .or_else(|| {
                            births
                                .get(Self::birth_index(owner))
                                .and_then(Option::as_ref)
                                .filter(|(label, _)| *label == owner)
                                .map(|(_, fds)| fds)
                        });
                    source.is_some_and(|fds| descriptions.source_live(fds, captured.source))
                },
                |owner| match owner {
                    Owner::Process(pid) => page.is_some_and(|page| page.live(pid)),
                    Owner::Description { slot, generation } | Owner::Flock { slot, generation } => {
                        descriptions.live(Token { slot, generation })
                    }
                },
                |handle| {
                    let _ = sys::notify(handle, 1);
                },
            );
        }
        let ended = rt::time::ticks_to_ns(rt::time::now());
        self.lock_turn_ran = true;
        let busy = core::mem::take(&mut self.lock_busy);
        if let Some(until) = self.lock_share.turn(began, ended, LOCK_GAP_NS, busy)
            && self.lock_work_pending()
        {
            // The budget of this window is spent: sleep to its end.
            self.lock_paused = sys::timer_set(&self.pace_timer, until).is_ok();
        }
        self.refresh_wait_timer();
        self.notify_maintenance();
    }

    fn lock_work_pending(&self) -> bool {
        !self.lock_paused && (self.waits.needs_work() || self.lock_sweep_pending)
    }
    fn register_lifetimes(&mut self) -> bool {
        if self.lifetimes.is_some() {
            return true;
        }
        let Some(notary) = self.notary() else {
            return false;
        };
        let Some(page) = lifetime_page::Lifetimes::receive(notary) else {
            return false;
        };
        let Some(page) = lifetime_page::Lifetimes::map(page, &self.process) else {
            return false;
        };
        self.lifetimes = Some(page);
        let _ = sys::notify(&self.channel, 1);
        true
    }
    fn notary_register(&mut self) -> bool {
        if self.generations.is_some() {
            return true;
        }
        let Some(notary) = self.notary() else {
            return false;
        };
        let request = proto_process::Method::Register.header().bytes();
        let Ok(mut reply) = sys::send(notary, &request) else {
            return false;
        };
        let mut buffer = [0; rt::abi::MESSAGE_MAX];
        if proto_wire::Reader::new(reply.bytes(&mut buffer)).u32() != Ok(0) {
            return false;
        }
        let Ok(page) = reply.handles.take::<Memory>(0) else {
            return false;
        };
        if sys::mem_map(&self.process, &page, 0, 4096, GENERATIONS, Access::Read).is_err() {
            return false;
        }
        self.generations = Some(page);
        true
    }
    /// Only transport happens in this phase. Decoding the genuine Process reply
    /// is another receive, before any identity or inode effect is committed.
    fn vouch_wire(
        &mut self,
        identity: &Handle<Channel>,
    ) -> NotaryReply<{ proto_process::WHO_LEN }> {
        let Ok(copy) = sys::handle_duplicate(identity, Rights::NOTIFY | Rights::TRANSFER) else {
            return NotaryReply::Retry;
        };
        let request = proto_process::Method::Vouch.header().bytes();
        let Some(notary) = self.notary.as_ref() else {
            return NotaryReply::Retry;
        };
        let Ok(reply) = sys::send_handles(notary, &request, [copy.erase()]) else {
            return NotaryReply::Retry;
        };
        let mut buffer = [0; rt::abi::MESSAGE_MAX];
        NotaryReply::read(reply.bytes(&mut buffer), reply.handles.is_empty())
    }
    fn retained_wire(
        &mut self,
        identity: &Handle<Channel>,
        original: Binding,
    ) -> NotaryReply<{ 8 + proto_process::WHO_LEN }> {
        let Some(who) = original.snapshot_ref() else {
            return NotaryReply::Denied;
        };
        let Some(loader) = who.loader else {
            return NotaryReply::Denied;
        };
        let expected = proto_process::RetainedLoader {
            pid: who.pid,
            index: who.index,
            image: who.image,
            ticket: loader.ticket,
            root: who.root,
        };
        let Ok(copy) = sys::handle_duplicate(identity, Rights::NOTIFY | Rights::TRANSFER) else {
            return NotaryReply::Retry;
        };
        let mut request = proto_wire::Writer::new();
        if proto_process::Method::RetainedLoader
            .header()
            .write(&mut request)
            .and_then(|()| expected.write(&mut request))
            .is_err()
        {
            return NotaryReply::Retry;
        }
        let Some(notary) = self.notary.as_ref() else {
            return NotaryReply::Retry;
        };
        let Ok(reply) = sys::send_handles(notary, request.as_bytes(), [copy.erase()]) else {
            // A lost transport response proves no loader abort. The next paid
            // phase retries this read with a fresh copy of the retained identity.
            return NotaryReply::Retry;
        };
        let mut buffer = [0; rt::abi::MESSAGE_MAX];
        NotaryReply::read(reply.bytes(&mut buffer), reply.handles.is_empty())
    }
    fn install_identity(
        &mut self,
        fds: &mut Fds,
        label: u64,
        identity: Handle<Channel>,
        retain_previous: bool,
    ) -> Result<(), u32> {
        let i = if fds.authority_index == NONE {
            self.identities
                .take_free()
                .ok_or(proto_fs::TOO_MANY_OPEN_FILES)?
        } else {
            fds.authority_index as usize
        };
        let previous = self.identities[i].take().and_then(|old| {
            if retain_previous {
                Some(old.channel)
            } else {
                None
            }
        });
        self.identities[i] = Some(IdentityChannel {
            label,
            channel: identity,
            offered: None,
            previous,
            admission: Admission::Unvouched,
            pending: false,
            require: false,
            purpose: BindingPurpose::Candidate,
            original: fds.binding,
            original_root: fds.root,
            audit: CleanupAudit::default(),
            image: None,
        });
        fds.authority_index = i as u16;
        if let Some(root) = fds.binding.root() {
            fds.root = root;
        }
        Ok(())
    }
    fn depart_fields(
        ram: &mut Ram<'_>,
        locks: &mut SimpleLocks,
        identities: &mut Identities,
        fds: &mut Fds,
    ) {
        if fds.departed {
            return;
        }
        ram.detach_session_descriptions(fds, locks);
        Self::drop_identity_fields(ram, identities, fds);
        fds.binding = Binding::Cleanup;
        fds.departed = true;
        fds.wait_departure = 0;
    }

    fn drop_identity(&mut self, fds: &mut Fds) {
        Self::drop_identity_fields(self.ram, self.identities, fds);
    }
    fn drop_identity_fields(ram: &mut Ram<'_>, identities: &mut Identities, fds: &mut Fds) {
        if let Some(root) = fds.binding_preparation.take() {
            ram.storage.release_preparation(root);
        }
        fds.binding_source = None;
        if fds.authority_index != NONE {
            identities.release(fds.authority_index as usize);
            fds.authority_index = NONE;
        }
    }
    /// A rejected candidate restores the actual old capability and its binding.
    fn reject_binding(&mut self, fds: &mut Fds) -> u32 {
        self.fail_binding(fds, proto_fs::PERMISSION)
    }
    fn fail_binding(&mut self, fds: &mut Fds, code: u32) -> u32 {
        let i = fds.authority_index as usize;
        let original = self
            .identities
            .get(i)
            .and_then(Option::as_ref)
            .map(|identity| (identity.original, identity.original_root));
        let previous = self
            .identities
            .get_mut(i)
            .and_then(Option::as_mut)
            .and_then(|identity| identity.previous.take());
        if let Some(previous) = previous {
            let identity = self.identities[i].as_mut().unwrap();
            (fds.binding, fds.root) = original.unwrap();
            identity.channel = previous;
            identity.admission = Admission::Unvouched;
            identity.offered = None;
            identity.pending = false;
            identity.require = false;
            self.ram.complete_binding(fds, code);
        } else {
            self.drop_identity(fds);
            fds.binding = Binding::Cleanup;
        }
        fds.binding_outcome = Some(code);
        code
    }
    /// Test setup queues real storage reclamation before releasing a live
    /// prepared binding to the unchanged alternating maintenance cursor.
    #[cfg(feature = "auth-probe")]
    fn auth_probe_gc(&mut self, fds: &mut Fds, r: &mut Request<'_>) -> Answer {
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let mut body = r.body();
        let Ok(phase) = body.u32() else {
            return Answer::Status(Status::BadSize);
        };
        if phase == 3 {
            return if body.finish().is_ok() {
                value(r, u32::from(self.ram.storage.usage(fds.root).pages))
            } else {
                Answer::Status(Status::BadSize)
            };
        }
        let result = match phase {
            0 if body.left() == 0 => self.ram.auth_probe_gc_reserve(fds),
            4 if body.left() == 0 => self.ram.auth_probe_gc_commit(fds),
            1 => {
                let offset = body.u32();
                let bytes = body.bytes(body.left());
                match (offset, bytes, fds.auth_probe_gc) {
                    (Ok(offset), Ok(bytes), Some(token)) if bytes.len() <= proto_fs::MAX_WRITE => {
                        self.ram
                            .storage
                            .write(token, fds.root, offset as usize, bytes)
                            .map(|_| ())
                    }
                    _ => Err(proto_fs::INVALID_ARGUMENT),
                }
            }
            2 if body.left() == 0 && fds.auth_probe_gc.is_some() => self
                .ram
                .storage
                .unlink(ramfs::storage::ROOT, b"auth-probe-gc", fds.root)
                .map(|_| {
                    fds.auth_probe_gc = None;
                    fds.auth_probe_hold = false;
                }),
            _ => Err(proto_fs::INVALID_ARGUMENT),
        };
        match result {
            Ok(()) => Answer::Status(Status::Ok),
            Err(code) => status(code),
        }
    }
    fn bind_refusal(&mut self, fds: &mut Fds, code: u32) -> Answer {
        if fds.binding_preparation.is_none() {
            fds.binding_outcome = Some(code);
        }
        status(code)
    }
    fn bind(&mut self, fds: &mut Fds, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err()
            || r.handles.len() != 1
            || proto_fs::is_loaders(r.label())
            || (fds.binding_preparation.is_some() && !self.can_replace_refresh(fds))
            || matches!(fds.binding, Binding::Cleanup)
        {
            return self.bind_refusal(fds, proto_fs::PERMISSION);
        }
        if !fds.preparation_available() && fds.binding_preparation.is_none() {
            return self.bind_refusal(fds, proto_fs::TOO_MANY_OPEN_FILES);
        }
        let rights = r.handles.info(0).map(|(_, rights)| rights);
        if !rights
            .is_some_and(|r| r.contains(Rights::NOTIFY | Rights::DUPLICATE | Rights::TRANSFER))
        {
            return self.bind_refusal(fds, proto_fs::PERMISSION);
        }
        let Ok(identity) = r.handles.take::<Channel>(0) else {
            return self.bind_refusal(fds, proto_fs::PERMISSION);
        };
        if fds.binding_preparation.is_some() {
            // A real target identity supersedes only the retained loader refresh.
            // The original identity and captured descriptions remain for rollback.
            self.ram.complete_binding(fds, proto_fs::PERMISSION);
        }
        if let Err(code) = self.ram.begin_binding(fds) {
            return self.bind_refusal(fds, code);
        }
        match self.install_identity(fds, r.label(), identity, true) {
            Ok(()) => status(proto_fs::RESOLVING),
            Err(code) => {
                self.drop_identity(fds);
                self.bind_refusal(fds, code)
            }
        }
    }

    fn can_replace_refresh(&self, fds: &Fds) -> bool {
        matches!(fds.binding, Binding::Pending(_) | Binding::Handoff(_))
            && self
                .identities
                .get(fds.authority_index as usize)
                .and_then(Option::as_ref)
                .is_some_and(|identity| identity.purpose == BindingPurpose::Refresh)
    }

    fn authenticate(&mut self, fds: &mut Fds, label: u64) -> Result<(), u32> {
        Self::authenticate_fields(self.ram, self.identities, fds, label)
    }
    fn authenticate_fields(
        ram: &mut Ram<'_>,
        identities: &mut Identities,
        fds: &mut Fds,
        label: u64,
    ) -> Result<(), u32> {
        if matches!(fds.binding, Binding::Unbound) && proto_fs::is_boot_profile(label) {
            fds.binding = Binding::Boot;
            fds.root = Root {
                id: label,
                generation: 1,
            };
        }
        if matches!(fds.binding, Binding::Boot) {
            return Ok(());
        }
        if fds.binding_preparation.is_some() {
            return Err(proto_fs::AUTHENTICATING);
        }
        let who = fds.binding.snapshot_ref().ok_or(proto_fs::PERMISSION)?;
        let current = generation(who.index as usize);
        if current == who.generation {
            return if matches!(fds.binding, Binding::Inherited(_) | Binding::Handoff(_)) {
                Err(proto_fs::PERMISSION)
            } else {
                Ok(())
            };
        }
        if current & proto_process::GENERATION_DEAD != 0 {
            fds.binding = Binding::Cleanup;
            return Err(proto_fs::PERMISSION);
        }
        if !fds.preparation_available() {
            return Err(proto_fs::TOO_MANY_OPEN_FILES);
        }
        let i = fds.authority_index as usize;
        let identity = identities
            .get_mut(i)
            .and_then(Option::as_mut)
            .ok_or(proto_fs::PERMISSION)?;
        if identity.label != label {
            return Err(proto_fs::PERMISSION);
        }
        ram.begin_binding(fds)?;
        identity.admission = Admission::Unvouched;
        identity.audit.reset();
        identity.purpose = BindingPurpose::Refresh;
        identity.original = fds.binding;
        identity.original_root = fds.root;
        identity.pending = matches!(fds.binding, Binding::Pending(_));
        Err(proto_fs::AUTHENTICATING)
    }
    /// Compatibility verification only admits this authenticated caller's true clone.
    fn verify_clone(&mut self, fds: &mut Fds, r: &mut Request<'_>) -> Answer {
        if proto_fs::is_loaders(r.label()) {
            return status(proto_fs::PERMISSION);
        }
        let mut body = r.body();
        if !matches!(body.u32(), Ok(0 | 1)) || body.finish().is_err() || r.handles.len() != 1 {
            return Answer::Status(Status::BadSize);
        }
        if !r.handles.info(0).is_some_and(|(kind, rights)| {
            kind == rt::abi::ObjectKind::Channel && rights.contains(Rights::SEND | Rights::TRANSFER)
        }) {
            return status(proto_fs::PERMISSION);
        }
        if let Err(code) = self.authenticate(fds, r.label()) {
            if code == proto_fs::AUTHENTICATING && r.handles.len() == 1 {
                let Ok(offered) = r.handles.take::<Channel>(0) else {
                    return status(proto_fs::PERMISSION);
                };
                let _ = r.reply().u32(code);
                return Answer::Reply([offered.erase()].into());
            }
            return status(code);
        }
        let Ok(offered) = r.handles.take::<Channel>(0) else {
            return status(proto_fs::PERMISSION);
        };
        let Ok(label) = sys::copy_label(&self.channel, &offered) else {
            return status(proto_fs::PERMISSION);
        };
        if self.clones.client_of(label) != Some(r.label()) {
            return status(proto_fs::PERMISSION);
        }
        let Some(i) = self.birth_slot(label) else {
            return status(proto_fs::PERMISSION);
        };
        let (_, mut child) = self.births[i].take().expect("own clone");
        // Verification retains creator capture; only a genuine Bind grants
        // effects to the eventual holder of this unclaimed child capability.
        let installed = if fds.authority_index == NONE {
            Ok(())
        } else {
            let identity = self.identities[fds.authority_index as usize]
                .as_ref()
                .and_then(|identity| {
                    sys::handle_duplicate(
                        &identity.channel,
                        Rights::NOTIFY | Rights::DUPLICATE | Rights::TRANSFER,
                    )
                    .ok()
                });
            identity
                .ok_or(proto_fs::PERMISSION)
                .and_then(|identity| self.install_identity(&mut child, label, identity, false))
        };
        self.occupied.set(SESSIONS + i);
        self.births[i] = Some((label, child));
        if let Err(code) = installed {
            return status(code);
        }
        if r.reply().u32(0).is_err() {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply([offered.erase()].into())
    }
    fn pending_input(r: &Request<'_>) -> Result<(bool, Option<usize>, usize), u32> {
        let mut body = r.body();
        let require = body.u32();
        if !proto_fs::is_loaders(r.label())
            || !matches!(require, Ok(0 | 1))
            || body.finish().is_err()
            || !(r.handles.len() == 2 || (require == Ok(0) && r.handles.len() == 1))
        {
            return Err(proto_fs::PERMISSION);
        }
        let offered_index = (r.handles.len() == 2).then_some(0);
        let identity_index = usize::from(offered_index.is_some());
        if offered_index.is_some_and(|i| {
            !r.handles.info(i).is_some_and(|(kind, rights)| {
                kind == rt::abi::ObjectKind::Channel
                    && rights.contains(Rights::SEND | Rights::TRANSFER)
            })
        }) || !r
            .handles
            .info(identity_index)
            .is_some_and(|(kind, rights)| {
                kind == rt::abi::ObjectKind::Channel
                    && rights.contains(Rights::NOTIFY | Rights::DUPLICATE | Rights::TRANSFER)
            })
        {
            return Err(proto_fs::PERMISSION);
        }
        Ok((require == Ok(1), offered_index, identity_index))
    }
    /// Cold root admission returns every accepted object before paid child preparation.
    #[inline(never)]
    fn pending_admission(&mut self, r: &mut Request<'_>) -> Answer {
        if let Err(code) = Self::pending_input(r) {
            return status(code);
        }
        if r.reply()
            .u32(proto_fs::AUTHENTICATING)
            .and_then(|()| r.reply().u32(0))
            .is_err()
        {
            return Answer::Status(Status::BadSize);
        }
        let mut returned = Outgoing::new();
        for i in 0..r.handles.len() {
            let Ok(channel) = r.handles.take::<Channel>(i) else {
                return status(proto_fs::PERMISSION);
            };
            returned
                .push(channel.erase())
                .expect("at most two pending admission channels");
        }
        Answer::Reply(returned)
    }
    #[inline(never)]
    fn bind_pending(&mut self, r: &mut Request<'_>) -> Answer {
        let (require, offered_index, identity_index) = match Self::pending_input(r) {
            Ok(input) => input,
            Err(code) => return status(code),
        };
        let offered = match offered_index {
            Some(i) => match r.handles.take::<Channel>(i) {
                Ok(offered) => Some(offered),
                Err(_) => return status(proto_fs::PERMISSION),
            },
            None => None,
        };
        let Ok(identity) = r.handles.take::<Channel>(identity_index) else {
            return status(proto_fs::PERMISSION);
        };
        if self.clones.room_within(r.label(), CLONES).is_err() {
            return status(proto_fs::TOO_MANY_OPEN_FILES);
        }
        // Identity admission itself holds a finite preparation. Its exact root
        // replaces the boot admission account after the separate genuine Vouch.
        let mut child = Fds::default();
        if let Err(code) = self.ram.begin_binding(&mut child) {
            return status(code);
        }
        let Some(label) = self.places.issue(self.given) else {
            self.drop_identity(&mut child);
            return status(proto_fs::TOO_MANY_OPEN_FILES);
        };
        if self.taken_birth(label) {
            self.drop_identity(&mut child);
            return status(proto_fs::TOO_MANY_OPEN_FILES);
        }
        let session = match self.session(label) {
            Ok(session) => session,
            Err(error) => {
                self.drop_identity(&mut child);
                return Answer::Status(Status::Kernel(error));
            }
        };
        if let Err(code) = self.install_identity(&mut child, label, identity, false) {
            self.drop_identity(&mut child);
            return status(code);
        }
        let binding = self.identities[child.authority_index as usize]
            .as_mut()
            .unwrap();
        binding.offered = offered;
        binding.pending = true;
        binding.require = require;
        self.occupied.set(SESSIONS + Self::birth_index(label));
        self.births[Self::birth_index(label)] = Some((label, child));
        let adopted = self.clones.adopt_within(label, r.label(), CLONES);
        debug_assert!(adopted.is_ok(), "the place of a new label is free");
        if r.reply().u32(0).is_err() {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply([session.erase()].into())
    }
    /// Each genuine prepared capability advances at most one authentication phase.
    fn finish_binding(&mut self, fds: &mut Fds, r: &mut Request<'_>) -> Answer {
        if !r.handles.is_empty() || r.body().finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        if fds.binding_preparation.is_none() {
            return status(fds.binding_outcome.unwrap_or(proto_fs::PERMISSION));
        }
        status(self.binding_step(fds, r.label()))
    }
    /// Existing identity storage bounds cleanup even when every preparation is used.
    fn audit_step(&mut self, fds: &mut Fds, label: u64) -> bool {
        let Some(who) = fds.binding.snapshot_ref() else {
            return false;
        };
        let current = generation(who.index as usize);
        let i = fds.authority_index as usize;
        let Some(identity) = self.identities.get_mut(i).and_then(Option::as_mut) else {
            fds.binding = Binding::Cleanup;
            return true;
        };
        if identity.label != label || identity.original != fds.binding {
            self.reject_binding(fds);
            return true;
        }
        match identity.audit.synchronize(&mut identity.admission, current) {
            AuditStep::Denied => {
                self.reject_binding(fds);
                return true;
            }
            AuditStep::Retry => return false,
            _ => {}
        }
        let step = if matches!(identity.admission, Admission::Unvouched) {
            let channel = Handle::borrowed(identity.channel.raw());
            let original = identity.original;
            if self.generations.is_none() {
                let _ = self.notary_register();
                return false;
            }
            let wire = if matches!(original, Binding::Pending(_) | Binding::Handoff(_)) {
                match self.retained_wire(&channel, original) {
                    NotaryReply::Wire(wire) => Some(Admission::RetainedWire(wire)),
                    NotaryReply::Denied => {
                        self.reject_binding(fds);
                        return true;
                    }
                    NotaryReply::Retry => None,
                }
            } else {
                match self.vouch_wire(&channel) {
                    NotaryReply::Wire(wire) => Some(Admission::Wire(wire)),
                    NotaryReply::Denied => {
                        self.reject_binding(fds);
                        return true;
                    }
                    NotaryReply::Retry => None,
                }
            };
            let Some(wire) = wire else {
                return false;
            };
            self.identities[i].as_mut().unwrap().admission = wire;
            AuditStep::Advance
        } else {
            identity
                .audit
                .step(identity.original, &mut identity.admission, current)
        };
        match step {
            AuditStep::Denied => {
                self.reject_binding(fds);
                true
            }
            AuditStep::Retry => false,
            AuditStep::Advance | AuditStep::Alive => true,
        }
    }
    fn binding_step(&mut self, fds: &mut Fds, label: u64) -> u32 {
        self.binding_phase(fds, label, &mut true)
    }
    fn binding_phase(&mut self, fds: &mut Fds, label: u64, progress: &mut bool) -> u32 {
        *progress = true;
        let i = fds.authority_index as usize;
        let Some(binding) = self.identities.get(i).and_then(Option::as_ref) else {
            return self.reject_binding(fds);
        };
        if binding.label != label {
            return self.reject_binding(fds);
        }
        if matches!(binding.admission, Admission::Unvouched) {
            if self.generations.is_none() {
                return if self.notary_register() {
                    proto_fs::RESOLVING
                } else {
                    self.reject_binding(fds)
                };
            }
            let identity = Handle::borrowed(binding.channel.raw());
            if binding.purpose == BindingPurpose::Refresh
                && matches!(binding.original, Binding::Pending(_) | Binding::Handoff(_))
            {
                let original = binding.original;
                let wire = self.retained_wire(&identity, original);
                return match wire.admit(
                    &mut self.identities[i].as_mut().unwrap().admission,
                    Admission::RetainedWire,
                ) {
                    Ok(advanced) => {
                        *progress = advanced;
                        proto_fs::RESOLVING
                    }
                    Err(code) => self.fail_binding(fds, code),
                };
            }
            let wire = self.vouch_wire(&identity);
            return match wire.admit(
                &mut self.identities[i].as_mut().unwrap().admission,
                Admission::Wire,
            ) {
                Ok(advanced) => {
                    *progress = advanced;
                    proto_fs::RESOLVING
                }
                Err(code) => self.fail_binding(fds, code),
            };
        }
        if matches!(
            binding.admission,
            Admission::Wire(_) | Admission::RetainedWire(_)
        ) {
            return match self.identities[i].as_mut().unwrap().admission.decode() {
                Ok(()) => {
                    *progress = !matches!(
                        self.identities[i].as_ref().unwrap().admission,
                        Admission::Unvouched
                    );
                    proto_fs::RESOLVING
                }
                Err(code) => self.fail_binding(fds, code),
            };
        }
        if let Admission::RetainedVouched(retained) = binding.admission {
            let original = binding.original;
            return match self.identities[i]
                .as_mut()
                .unwrap()
                .admission
                .validate_retained(original, generation(retained.who.index as usize))
            {
                Ok(()) => {
                    *progress = !matches!(
                        self.identities[i].as_ref().unwrap().admission,
                        Admission::Unvouched
                    );
                    proto_fs::RESOLVING
                }
                Err(code) => self.fail_binding(fds, code),
            };
        }
        if let Admission::RetainedValidated(retained) = binding.admission {
            if generation(retained.who.index as usize) != retained.who.generation {
                self.identities[i].as_mut().unwrap().admission = Admission::Unvouched;
                *progress = false;
                return proto_fs::RESOLVING;
            }
            return match binding.original.retained_refresh(&retained) {
                Ok(refreshed) => {
                    fds.binding = refreshed;
                    self.places.charge(label, user_of(&fds.binding));
                    self.ram.complete_binding(fds, 0);
                    0
                }
                Err(code) => self.fail_binding(fds, code),
            };
        }
        if let Admission::Vouched(who) = binding.admission {
            let (original, purpose, pending) = (binding.original, binding.purpose, binding.pending);
            return match self.identities[i].as_mut().unwrap().admission.validate(
                original,
                purpose,
                pending,
                generation(who.index as usize),
            ) {
                Ok(()) => {
                    *progress = !matches!(
                        self.identities[i].as_ref().unwrap().admission,
                        Admission::Unvouched
                    );
                    proto_fs::RESOLVING
                }
                Err(code) => self.fail_binding(fds, code),
            };
        }
        let Admission::Validated(who) = binding.admission else {
            unreachable!()
        };
        if generation(who.index as usize) != who.generation {
            self.identities[i].as_mut().unwrap().admission = Admission::Unvouched;
            *progress = false;
            return proto_fs::RESOLVING;
        }
        let pending = binding.pending;
        if binding.purpose == BindingPurpose::Refresh {
            let refreshed = binding.original.refreshed(&who);
            match refreshed {
                Ok(refreshed) => fds.binding = refreshed,
                Err(_) => return self.reject_binding(fds),
            }
            self.places.charge(label, user_of(&fds.binding));
            self.ram.complete_binding(fds, 0);
            return 0;
        }
        if !pending || !matches!(fds.binding, Binding::Pending(_)) {
            let mut bound = fds.binding;
            if bound.bind_ref(Some(&who), pending).is_err() {
                return self.reject_binding(fds);
            }
            let root = bound.root().unwrap();
            if pending {
                let binding = self.identities[i].as_ref().unwrap();
                let offered_label = binding
                    .offered
                    .as_ref()
                    .and_then(|offered| sys::copy_label(&self.channel, offered).ok());
                let original = offered_label.and_then(|label| self.birth_slot(label));
                if binding.require && original.is_none() {
                    return self.reject_binding(fds);
                }
                // With no live birth behind it, the session is one place more for its user,
                // which passes the check of a clone.
                if original.is_none() && !self.places.admit(label, who.credentials.uid) {
                    return self.fail_binding(fds, proto_fs::TOO_MANY_OPEN_FILES);
                }
                if let Some(slot) = original {
                    let source = &self.births[slot].as_ref().unwrap().1;
                    let mut inherited = source.binding;
                    if (source.binding_preparation.is_some()
                        && self
                            .identities
                            .get(source.authority_index as usize)
                            .and_then(Option::as_ref)
                            .is_none_or(|identity| identity.purpose != BindingPurpose::Refresh))
                        || inherited.bind_ref(Some(&who), true).is_err()
                        || (source.root.id != 0 && source.root != root)
                    {
                        return self.reject_binding(fds);
                    }
                    fds.binding_source = Some((slot as u16, offered_label.unwrap()));
                }
            }
            let charge = match self
                .ram
                .storage
                .reassign_preparation(fds.binding_preparation.unwrap(), root)
            {
                Ok(charge) => charge,
                Err(code) => return self.fail_binding(fds, code),
            };
            fds.binding_preparation = Some(charge);
            fds.root = root;
            fds.binding = bound;
            if pending {
                return proto_fs::RESOLVING;
            }
        }
        if let Some((slot, label)) = fds.binding_source {
            let Some((old_label, source)) = self.births[slot as usize].as_ref() else {
                return self.reject_binding(fds);
            };
            if *old_label != label {
                return self.reject_binding(fds);
            }
            let Some(creator) = source.binding.snapshot_ref() else {
                return self.reject_binding(fds);
            };
            let purpose = self
                .identities
                .get(source.authority_index as usize)
                .and_then(Option::as_ref)
                .filter(|identity| identity.label == label)
                .map(|identity| identity.purpose);
            let source_phase = match retained_source_phase(
                label,
                *old_label,
                source.binding_preparation.is_some(),
                purpose,
                generation(creator.index as usize),
                creator.generation,
            ) {
                Err(_) => return self.reject_binding(fds),
                Ok(phase) => phase,
            };
            *progress = source_phase.progresses();
            match source_phase {
                RetainedSourcePhase::WaitRefresh => {
                    // The retained birth advances from its own maintenance visit.
                    return proto_fs::RESOLVING;
                }
                RetainedSourcePhase::Authenticate => {
                    let source = &mut self.births[slot as usize].as_mut().unwrap().1;
                    let result =
                        Self::authenticate_fields(self.ram, self.identities, source, label);
                    let valid = !matches!(source.binding, Binding::Cleanup);
                    return if !valid {
                        self.reject_binding(fds)
                    } else {
                        match result {
                            Ok(()) | Err(proto_fs::AUTHENTICATING) => proto_fs::RESOLVING,
                            Err(code) => self.fail_binding(fds, code),
                        }
                    };
                }
                RetainedSourcePhase::Ready => {}
            }
            let mut bound = source.binding;
            if bound.bind_ref(Some(&who), true).is_err() || source.root != fds.root {
                return self.reject_binding(fds);
            }
            let source = &mut self.births[slot as usize].as_mut().unwrap().1;
            Self::drop_identity_fields(self.ram, self.identities, source);
            source.binding = bound;
            source.authority_index = fds.authority_index;
            source.claimed = true;
            self.ram.complete_binding(fds, 0);
            core::mem::swap(fds, source);
            self.births[slot as usize] = None;
        } else {
            self.ram.complete_binding(fds, 0);
        }
        let binding = self.identities[fds.authority_index as usize]
            .as_mut()
            .unwrap();
        binding.admission = Admission::Unvouched;
        binding.offered = None;
        binding.previous = None;
        self.places.charge(label, user_of(&fds.binding));
        fds.binding_outcome = Some(0);
        0
    }
    fn data_request(&mut self, fds: &mut Fds, r: &mut Request<'_>) -> Answer {
        if proto_fs::is_loaders(r.label()) {
            return status(proto_fs::PERMISSION);
        }
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let method = Method::from_number(r.method()).expect("data method");
        if method == Method::DataStart {
            let args = match proto_fs::DataStart::read(r.body()) {
                Ok(args) => args,
                Err(error) => return Answer::Status(error),
            };
            if let Err(code) = self.authenticate(fds, r.label()) {
                return status(code);
            }
            if let Some(job) = self
                .jobs
                .iter()
                .flatten()
                .find(|job| job.owner == r.label() && job.open_key == Some(args.key))
            {
                let JobOperation::Data(data) = &job.operation else {
                    return status(proto_fs::PERMISSION);
                };
                if job.abandoned {
                    return status(proto_fs::OPEN_RETIRED);
                }
                if data.args != args {
                    return status(proto_fs::PERMISSION);
                }
                if !fds.resolvers.contains(&job.id)
                    || job.authority.map(|stamp| stamp.image)
                        != fds.binding.stamp().map(|stamp| stamp.image)
                {
                    return status(proto_fs::OPEN_RETIRED);
                }
                if r.reply()
                    .u32(0)
                    .and_then(|()| r.reply().u32(data.phase as u32))
                    .and_then(|()| r.reply().u64(job.id))
                    .is_err()
                {
                    return Answer::Status(Status::BadSize);
                }
                return Answer::Reply(Outgoing::new());
            }
            if self.jobs.iter().flatten().any(|job| {
                job.owner == r.label() && job.open_key.is_some_and(|key| key.slot == args.key.slot)
            }) {
                return status(proto_fs::TOO_MANY_OPEN_FILES);
            }
            if args.key.generation <= fds.open_watermarks[args.key.slot as usize] {
                return status(proto_fs::OPEN_RETIRED);
            }
            if !fds.preparation_available() {
                return status(proto_fs::TOO_MANY_OPEN_FILES);
            }
            let Some(local) = fds.resolvers.iter().position(|&id| id == 0) else {
                return status(proto_fs::TOO_MANY_OPEN_FILES);
            };
            // The full side table and the full share of the root keep the key
            // free and make no effect: JOBS_FULL, as in Change, and the client
            // sleeps and asks again. TOO_MANY_OPEN_FILES stays for what the
            // client counts itself and for a key taken by another generation.
            let Some(slot) = self.jobs.iter().position(Option::is_none) else {
                return status(proto_fs::JOBS_FULL);
            };
            let Some(generation) = self.job_generations[slot]
                .checked_add(1)
                .filter(|&generation| generation < 1 << 56)
            else {
                return status(proto_fs::TOO_MANY_OPEN_FILES);
            };
            let charge = match self.ram.storage.charge_preparation(fds.root) {
                Ok(charge) => charge,
                Err(code) => {
                    return status(if code == proto_fs::TOO_MANY_OPEN_FILES {
                        proto_fs::JOBS_FULL
                    } else {
                        code
                    });
                }
            };
            let data = match ramfs::data::Journal::capture(self.ram, fds, args) {
                Ok(data) => data,
                Err(code) => {
                    self.ram.storage.release_preparation(charge);
                    return status(code);
                }
            };
            let phase = data.phase;
            let id = generation << 8 | slot as u64;
            self.jobs[slot] = Some(ResolveJob {
                id,
                owner: r.label(),
                root: charge,
                real: false,
                authority: fds.binding.stamp(),
                operation: JobOperation::Data(data),
                open_key: Some(args.key),
                raw_base: (0, 0),
                abandoned: false,
            });
            self.job_generations[slot] = generation;
            fds.resolvers[local] = id;
            fds.open_watermarks[args.key.slot as usize] = args.key.generation;
            if r.reply()
                .u32(0)
                .and_then(|()| r.reply().u32(phase as u32))
                .and_then(|()| r.reply().u64(id))
                .is_err()
            {
                self.cancel_job(id, r.label(), Some(fds));
                return Answer::Status(Status::BadSize);
            }
            return Answer::Reply(Outgoing::new());
        }
        let mut body = r.body();
        let keyed = matches!(
            method,
            Method::DataQuery | Method::DataCancel | Method::DataAck | Method::DataReadResult
        );
        let slot = if keyed {
            let mut key_body = r.body();
            let (Ok(slot), Ok(generation), Ok(())) =
                (key_body.u32(), key_body.u64(), key_body.finish())
            else {
                return Answer::Status(Status::BadSize);
            };
            let key = proto_fs::OpenKey { slot, generation };
            if let Err(code) = key.validate() {
                return status(code);
            }
            let found = self.jobs.iter().position(|job| {
                job.as_ref()
                    .is_some_and(|job| job.owner == r.label() && job.open_key == Some(key))
            });
            let Some(slot) = found else {
                if method == Method::DataCancel {
                    let watermark = &mut fds.open_watermarks[key.slot as usize];
                    *watermark = (*watermark).max(key.generation);
                    return Answer::Status(Status::Ok);
                }
                return status(
                    if key.generation <= fds.open_watermarks[key.slot as usize] {
                        proto_fs::OPEN_RETIRED
                    } else {
                        proto_fs::NO_ENTRY
                    },
                );
            };
            slot
        } else {
            let Ok(id) = body.u64() else {
                return Answer::Status(Status::BadSize);
            };
            if method != Method::DataFeed && body.left() != 0 {
                return Answer::Status(Status::BadSize);
            }
            match self.job_slot(id, r.label()) {
                Ok(slot) => slot,
                Err(code) => return status(code),
            }
        };
        let job = self.jobs[slot].as_ref().expect("exact data job");
        let id = job.id;
        let JobOperation::Data(data) = &job.operation else {
            return status(proto_fs::PERMISSION);
        };
        if !fds.resolvers.contains(&id) {
            return status(proto_fs::PERMISSION);
        }
        if matches!(method, Method::DataAck | Method::DataCancel) {
            if method == Method::DataAck && !data.ack_allowed() {
                return status(proto_fs::INVALID_ARGUMENT);
            }
            let retire = method == Method::DataAck || !data.ack_allowed();
            return if self.cancel_job_mode(id, r.label(), Some(fds), retire) {
                Answer::Status(Status::Ok)
            } else {
                status(proto_fs::RESOLVING)
            };
        }
        if job.abandoned {
            return status(proto_fs::OPEN_RETIRED);
        }
        if let Err(code) = self.authenticate(fds, r.label()) {
            return status(code);
        }
        let job = self.jobs[slot].as_mut().expect("owned data job");
        if job.authority.map(|stamp| stamp.image) != fds.binding.stamp().map(|stamp| stamp.image) {
            return status(proto_fs::OPEN_RETIRED);
        }
        let JobOperation::Data(data) = &mut job.operation else {
            unreachable!()
        };
        match method {
            Method::DataFeed => {
                let Ok(offset) = body.u32() else {
                    return Answer::Status(Status::BadSize);
                };
                let Ok(bytes) = body.bytes(body.left()) else {
                    return Answer::Status(Status::BadSize);
                };
                match data.feed(offset as usize, bytes) {
                    Ok(()) => Answer::Status(Status::Ok),
                    Err(code) => status(code),
                }
            }
            Method::DataStep => match data.step(self.ram) {
                Ok(true) => Answer::Status(Status::Ok),
                Ok(false) => status(proto_fs::RESOLVING),
                Err(code) => status(code),
            },
            Method::DataCommit => {
                // The fixed envelope is prepaid before Clock or file effects.
                if r.reply().bytes(&[0; 32]).is_err() {
                    return Answer::Status(Status::BadSize);
                }
                *r.reply() = proto_wire::Writer::new();
                let now = if data.needs_time() {
                    match self.time_source.read_once() {
                        Ok(now) => now,
                        Err(error) => return Answer::Status(error),
                    }
                } else {
                    None
                };
                if let Err(code) = data.commit(self.ram, now) {
                    return status(code);
                }
                data.outcome(id)
                    .write(r.reply())
                    .expect("prepaid fixed data response");
                Answer::Reply(Outgoing::new())
            }
            Method::DataQuery => match data.outcome(id).write(r.reply()) {
                Ok(()) => Answer::Reply(Outgoing::new()),
                Err(error) => Answer::Status(error),
            },
            Method::DataReadResult => {
                let bytes = match data.read_result() {
                    Ok(bytes) => bytes,
                    Err(code) => return status(code),
                };
                match r
                    .reply()
                    .u32(0)
                    .and_then(|()| r.reply().u32(bytes.len() as u32))
                    .and_then(|()| r.reply().bytes(bytes))
                {
                    Ok(()) => Answer::Reply(Outgoing::new()),
                    Err(error) => Answer::Status(error),
                }
            }
            _ => unreachable!(),
        }
    }
    /// One step: capture the region, apply the command, answer with the
    /// result. Nothing is retained; a repeated request recomputes the same
    /// answer, because a query changes nothing and a set is idempotent for
    /// one owner.
    fn lock_start(
        &mut self,
        fds: &mut Fds,
        owner: u64,
        wire: proto_fs::LockStart,
    ) -> Result<proto_fs::LockReply, u32> {
        wire.validate().map_err(|error| error.code())?;
        self.authenticate(fds, owner)?;
        if !wire.command.described() && !self.register_lifetimes() {
            return Err(proto_fs::NO_LOCKS);
        }
        let captured = self.ram.capture_lock(fds, wire)?;
        let page = self.lifetimes.as_ref();
        let (storage, descriptions) = self.ram.lock_parts();
        let live = |owner| match owner {
            Owner::Process(pid) => page.is_some_and(|page| page.live(pid)),
            Owner::Description { slot, generation } | Owner::Flock { slot, generation } => {
                descriptions.live(Token { slot, generation })
            }
        };
        let previous_revision = self.locks.revision(captured.request.inode);
        let result = if captured.unlocked_query {
            Ok(Response::Blocker(None))
        } else {
            match captured.request.command {
                Command::Get(_) => self
                    .locks
                    .query(storage, captured.request, live)
                    .map(Response::Blocker),
                Command::Set(_) => {
                    // The detail of the longest step: the locks of the inode before and after.
                    #[cfg(feature = "steps")]
                    let before = self.locks.count(captured.request.inode);
                    let set = self
                        .locks
                        .set(storage, captured.root, captured.request, live)
                        .map(|()| Response::Changed);
                    #[cfg(feature = "steps")]
                    rt::service::step_detail(
                        own_step::SET << 48
                            | (before as u64) << 8
                            | self.locks.count(captured.request.inode) as u64,
                    );
                    set
                }
            }
        };
        if result == Ok(Response::Changed)
            && self.locks.revision(captured.request.inode) != previous_revision
        {
            self.waits.changed(captured.request.inode);
            // The grant goes out in the request that released the lock: the waiter's own
            // Query decides, and the sweep of the service's own work stays a second way.
            self.waits.wake_inode(captured.request.inode, WAKES, |h| {
                let _ = sys::notify(h, 1);
            });
        }
        if let Some(owner) = self.locks.take_started() {
            self.waits.owner_started(owner);
        }
        Ok(ramfs::locks::request::reply(result))
    }

    fn lock_request(&mut self, fds: &mut Fds, r: &mut Request<'_>) -> Answer {
        if proto_fs::is_loaders(r.label()) {
            return status(proto_fs::PERMISSION);
        }
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let wire = match proto_fs::LockStart::read(r.body()) {
            Ok(wire) => wire,
            Err(error) => return Answer::Status(error),
        };
        let result = self.lock_start(fds, r.label(), wire);
        self.refresh_wait_timer();
        self.notify_maintenance();
        match result {
            Ok(reply) => match reply.write(r.reply()) {
                Ok(()) => Answer::Reply(Outgoing::new()),
                Err(error) => Answer::Status(error),
            },
            Err(code) => status(code),
        }
    }

    /// The five methods of the Change family (44 to 48).
    fn change_request(&mut self, fds: &mut Fds, r: &mut Request<'_>) -> Answer {
        if proto_fs::is_loaders(r.label()) {
            return status(proto_fs::PERMISSION);
        }
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let method = Method::from_number(r.method()).expect("change method");
        let owner = r.label();
        if method == Method::ChangeRelease
            && let Ok(key) = proto_fs::read_key_body(r.body())
        {
            // The key of a Data job (a truncate) ends with the same Release:
            // the cleanup of its journal, step by step, and the job forgotten.
            let data = self.jobs.iter().flatten().find(|job| {
                job.owner == owner
                    && job.open_key == Some(key)
                    && matches!(job.operation, JobOperation::Data(_))
            });
            if let Some(id) = data.map(|job| job.id) {
                return if self.cancel_job_mode(id, owner, Some(fds), true) {
                    Answer::Status(Status::Ok)
                } else {
                    status(proto_fs::RESOLVING)
                };
            }
        }
        // Release is cleanup: it needs no live authority.
        if method != Method::ChangeRelease
            && let Err(code) = self.authenticate(fds, owner)
        {
            return status(code);
        }
        let mut out = proto_wire::Writer::new();
        let mut ctx = ramfs::change::Ctx {
            ram: self.ram,
            jobs: &mut *self.jobs,
            generations: &mut *self.job_generations,
            seconds: &mut *self.seconds,
        };
        let result = match method {
            Method::ChangeStart => match proto_fs::ChangeStart::read(r.body()) {
                Ok(req) => ramfs::change::start(&mut ctx, fds, owner, &req, &mut out),
                Err(error) => Err(error.code()),
            },
            Method::ChangeSecond => match proto_fs::ChangeSecond::read(r.body()) {
                Ok(req) => ramfs::change::second(&mut ctx, fds, owner, &req),
                Err(error) => Err(error.code()),
            },
            Method::ChangeStep | Method::ChangeQuery => match proto_fs::read_key_body(r.body()) {
                Ok(key) => ramfs::change::step(
                    &mut ctx,
                    fds,
                    owner,
                    key,
                    if method == Method::ChangeStep {
                        ramfs::change::Advance::Step
                    } else {
                        ramfs::change::Advance::Query
                    },
                    &self.time_source,
                    &mut out,
                ),
                Err(error) => Err(error.code()),
            },
            _ => match proto_fs::read_key_body(r.body()) {
                Ok(key) => ramfs::change::release(&mut ctx, fds, owner, key),
                Err(error) => Err(error.code()),
            },
        };
        match result {
            Ok(()) => {
                if method == Method::ChangeSecond || method == Method::ChangeRelease {
                    return Answer::Status(Status::Ok);
                }
                *r.reply() = out;
                Answer::Reply(Outgoing::new())
            }
            Err(code) => status(code),
        }
    }
    fn job_slot(&self, id: u64, owner: u64) -> Result<usize, u32> {
        let i = (id & 255) as usize;
        if !self
            .jobs
            .get(i)
            .is_some_and(|j| j.as_ref().is_some_and(|j| j.id == id && j.owner == owner))
        {
            return Err(proto_fs::STALE_PROOF);
        }
        Ok(i)
    }
    fn path_slot(&self, id: u64, owner: u64) -> Result<usize, u32> {
        let slot = self.job_slot(id, owner)?;
        if !matches!(
            self.jobs[slot].as_ref().expect("exact job").operation,
            JobOperation::Path(_)
        ) {
            return Err(proto_fs::PERMISSION);
        }
        Ok(slot)
    }
    fn abandon_job(&mut self, id: u64, owner: u64, fds: &mut Fds) {
        let Ok(slot) = self.job_slot(id, owner) else {
            return;
        };
        let job = self.jobs[slot].as_mut().expect("exact disappearing job");
        if matches!(
            job.operation,
            JobOperation::Data(_) | JobOperation::Change(_)
        ) {
            if !job.abandoned {
                if let JobOperation::Data(data) = &mut job.operation {
                    data.abandon();
                }
                job.abandoned = true;
                self.orphan_count = self.orphan_count.checked_add(1).expect("bounded paid jobs");
                assert!(self.orphan_count as usize <= ramfs::storage::PREPARATIONS);
            }
            let _ = sys::notify(&self.channel, 1);
        } else {
            self.cancel_job(id, owner, Some(fds));
        }
    }
    fn cancel_job(&mut self, id: u64, owner: u64, fds: Option<&mut Fds>) {
        self.cancel_job_mode(id, owner, fds, true);
    }
    /// Completed Data Cancel retains the paid result until exact ACK or abandonment.
    fn cancel_job_mode(
        &mut self,
        id: u64,
        owner: u64,
        mut fds: Option<&mut Fds>,
        retire: bool,
    ) -> bool {
        if let Some(fds) = fds.as_deref_mut()
            && fds.image_outcome.is_some_and(|outcome| outcome.job == id)
        {
            let outcome = fds.image_outcome.unwrap();
            self.clear_image_outcome(fds);
            if outcome.phase != ramfs::image::ImagePhase::Prepared {
                fds.image_outcome = Some(ramfs::image::ImageOutcome {
                    phase: if outcome.phase == ramfs::image::ImagePhase::AbortRequired {
                        ramfs::image::ImagePhase::AbortRequired
                    } else {
                        ramfs::image::ImagePhase::Retired
                    },
                    ..outcome
                });
            }
        }
        if let Ok(i) = self.job_slot(id, owner) {
            if matches!(
                self.jobs[i].as_ref().unwrap().operation,
                JobOperation::Fifo(_)
            ) {
                let key = self.jobs[i].as_ref().unwrap().open_key.unwrap();
                let Some(fds) = fds.as_deref_mut() else {
                    return false;
                };
                return self.cancel_fifo(fds, owner, key).is_ok();
            }

            if matches!(
                self.jobs[i].as_ref().map(|job| &job.operation),
                Some(JobOperation::Change(_))
            ) {
                let mut ctx = ramfs::change::Ctx {
                    ram: self.ram,
                    jobs: &mut *self.jobs,
                    generations: &mut *self.job_generations,
                    seconds: &mut *self.seconds,
                };
                if ramfs::change::cancel_slot(&mut ctx, fds.as_deref_mut(), i) {
                    self.orphan_count = self
                        .orphan_count
                        .checked_sub(1)
                        .expect("owned abandoned count");
                }
                return true;
            }
            if let Some(ResolveJob {
                operation: JobOperation::Data(data),
                ..
            }) = self.jobs[i].as_mut()
                && !data.cancel_step(self.ram).expect("exact data job cleanup")
            {
                return false;
            }
            if !retire {
                return true;
            }
            let mut j = self.jobs[i].take().expect("owned canceled job");
            if let JobOperation::Path(mut path) = j.operation {
                if let Some(open) = path.open.as_mut() {
                    let fds = fds
                        .as_deref_mut()
                        .expect("open job retains its owning session");
                    open.cancel(self.ram, fds, &mut j.root)
                        .expect("exact open job cleanup");
                }
                path.resolver.release(&mut self.ram.storage);
                if let Some(second) = path.second {
                    second.release(&mut self.ram.storage);
                }
            }
            if j.root != NONE {
                self.ram.storage.release_preparation(j.root);
            }
            if j.abandoned {
                self.orphan_count = self
                    .orphan_count
                    .checked_sub(1)
                    .expect("owned abandoned count");
            }
        }
        if let Some(fds) = fds
            && let Some(place) = fds.resolvers.iter_mut().find(|r| **r == id)
        {
            *place = 0;
        }
        true
    }
    fn resolve_request(&mut self, fds: &mut Fds, r: &mut Request<'_>) -> Answer {
        if proto_fs::is_loaders(r.label()) {
            return status(proto_fs::PERMISSION);
        }
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        if matches!(
            Method::from_number(r.method()),
            Some(Method::OpenCancel | Method::OpenQuery | Method::OpenFinish)
        ) {
            let mut body = r.body();
            let (Ok(slot), Ok(generation), Ok(())) = (body.u32(), body.u64(), body.finish()) else {
                return Answer::Status(Status::BadSize);
            };
            let key = proto_fs::OpenKey { slot, generation };
            if let Err(code) = key.validate() {
                return status(code);
            }
            let found = self.jobs.iter().position(|j| {
                j.as_ref()
                    .is_some_and(|j| j.owner == r.label() && j.open_key == Some(key))
            });
            let Some(i) = found else {
                if r.method() == Method::OpenCancel as u16 {
                    if let Err(code) = self.cancel_fifo(fds, r.label(), key) {
                        return status(code);
                    }
                    let watermark = &mut fds.open_watermarks[key.slot as usize];
                    *watermark = (*watermark).max(key.generation);
                    return match self.ram.cancel_finished_open(fds, key) {
                        Ok(()) => Answer::Status(Status::Ok),
                        Err(code) => status(code),
                    };
                }
                if let Err(code) = self.authenticate(fds, r.label()) {
                    return status(code);
                }
                return match self.ram.finished_open(fds, key) {
                    Ok(held) => {
                        self.finished_reply(fds, r, held, r.method() == Method::OpenQuery as u16)
                    }
                    Err(code) => status(code),
                };
            };
            if matches!(
                self.jobs[i].as_ref().unwrap().operation,
                JobOperation::Fifo(_)
            ) {
                if r.method() == Method::OpenCancel as u16 {
                    if let Err(code) = self.cancel_fifo(fds, r.label(), key) {
                        return status(code);
                    }
                    return match self.ram.cancel_finished_open(fds, key) {
                        Ok(()) => Answer::Status(Status::Ok),
                        Err(code) => status(code),
                    };
                }
                return match self.ram.finished_open(fds, key) {
                    Ok(held) => {
                        self.finished_reply(fds, r, held, r.method() == Method::OpenQuery as u16)
                    }
                    Err(code) => status(code),
                };
            }
            let j = self.jobs[i].as_ref().expect("exact client key");
            if !matches!(j.operation, JobOperation::Path(_)) {
                return status(proto_fs::PERMISSION);
            }
            let id = j.id;
            if r.method() == Method::OpenCancel as u16 {
                self.cancel_job(id, r.label(), Some(fds));
                return Answer::Status(Status::Ok);
            }
            if let Err(code) = self.authenticate(fds, r.label()) {
                return status(code);
            }
            let j = self.jobs[i].as_ref().expect("retained query job");
            if !fds.resolvers.contains(&id)
                || j.real
                || j.path().second.is_some()
                || j.authority.map(|stamp| stamp.image)
                    != fds.binding.stamp().map(|stamp| stamp.image)
            {
                return status(proto_fs::OPEN_RETIRED);
            }
            if r.method() == Method::OpenFinish as u16 {
                let j = self.jobs[i].as_mut().expect("retained finalization job");
                let JobOperation::Path(path) = &mut j.operation else {
                    unreachable!()
                };
                let open = path.open.as_mut().expect("keyed Open");
                let first = matches!(open.phase, OpenPhase::Prepared { .. });
                let held = match open.phase {
                    OpenPhase::Prepared { held, .. } | OpenPhase::Committed { held, .. } => held,
                    _ => return status(proto_fs::RESOLVING),
                };
                if first && j.authority != fds.binding.stamp() {
                    return status(proto_fs::STALE_PROOF);
                }
                let publication = match self.ram.preflight_finish_open(fds, key, held) {
                    Ok(proof) => proof,
                    Err(code) => return status(code),
                };
                let marked_fd = match self.ram.marked_open(fds, held) {
                    Ok(fd) => fd,
                    Err(code) => return status(code),
                };
                // Reply and receipt are paid before Clock or file effects.
                if r.reply()
                    .u32(0)
                    .and_then(|()| r.reply().u32(marked_fd))
                    .and_then(|()| r.reply().u64(held.description.generation))
                    .is_err()
                {
                    return Answer::Status(Status::BadSize);
                }
                if first {
                    let identity = match fds.binding.identity(false) {
                        Ok(identity) => identity,
                        Err(code) => return status(code),
                    };
                    let proof = match path.resolver.result_proof(
                        &self.ram.storage,
                        identity,
                        Intent::Open { flags: open.flags },
                    ) {
                        Ok(proof) => proof,
                        Err(code) => return status(code),
                    };
                    let now = match open.needs_time(self.ram, fds) {
                        Ok(false) => proto_fs::Timestamp::ZERO,
                        Ok(true) => match self.time_source.read_once() {
                            Ok(Some(now)) => now,
                            Ok(None) => return status(proto_fs::TIME_DEFERRED),
                            Err(error) => return Answer::Status(error),
                        },
                        Err(code) => return status(code),
                    };
                    if let Err(code) =
                        open.commit(self.ram, fds, Some(proof), identity, &mut j.root, now)
                    {
                        return status(code);
                    }
                }
                // Commit does not alter the prepaid descriptor/receipt mappings.
                let published = self.ram.finish_preflighted(fds, publication);
                debug_assert_eq!(published, held);
                let completed = self.jobs[i].take().expect("finished paid Open");
                let JobOperation::Path(path) = completed.operation else {
                    unreachable!()
                };
                path.resolver.release(&mut self.ram.storage);
                if completed.root != NONE {
                    self.ram.storage.release_preparation(completed.root);
                }
                *fds.resolvers
                    .iter_mut()
                    .find(|slot| **slot == id)
                    .expect("owned finished slot") = 0;
                return Answer::Reply(Outgoing::new());
            }
            let phase = match j.path().open.as_ref().expect("keyed Open").phase {
                OpenPhase::Resolving => 0,
                OpenPhase::Reserved(_) => 1,
                OpenPhase::Prepared { .. } => 2,
                OpenPhase::Committed { .. } => 3,
                OpenPhase::Canceled { .. } => 4,
            };
            let w = r.reply();
            if w.u32(0)
                .and_then(|()| w.u32(phase))
                .and_then(|()| w.u64(id))
                .is_err()
            {
                return Answer::Status(Status::BadSize);
            }
            return Answer::Reply(Outgoing::new());
        }
        if r.method() == Method::ResolveCancel as u16 {
            let mut body = r.body();
            let (Ok(id), Ok(())) = (body.u64(), body.finish()) else {
                return Answer::Status(Status::BadSize);
            };
            if let Ok(slot) = self.job_slot(id, r.label())
                && matches!(
                    self.jobs[slot]
                        .as_ref()
                        .expect("exact canceled job")
                        .operation,
                    JobOperation::Data(_) | JobOperation::Change(_) | JobOperation::Fifo(_)
                )
            {
                return status(proto_fs::PERMISSION);
            }
            self.cancel_job(id, r.label(), Some(fds));
            return Answer::Status(Status::Ok);
        }
        if let Err(code) = self.authenticate(fds, r.label()) {
            return status(code);
        }
        if matches!(
            Method::from_number(r.method()),
            Some(Method::OpenPrepare | Method::OpenCommit)
        ) {
            return self.open_stage(fds, r);
        }
        let mut body = r.body();
        if matches!(
            Method::from_number(r.method()),
            Some(Method::ResolveStart | Method::OpenStart)
        ) {
            let open_key = if r.method() == Method::OpenStart as u16 {
                let (Ok(slot), Ok(generation)) = (body.u32(), body.u64()) else {
                    return Answer::Status(Status::BadSize);
                };
                let key = proto_fs::OpenKey { slot, generation };
                if let Err(code) = key.validate() {
                    return status(code);
                }
                Some(key)
            } else {
                None
            };
            let (Ok(slot), Ok(generation)) = (body.u32(), body.u64()) else {
                return Answer::Status(Status::BadSize);
            };
            let (real, intent, open) = if r.method() == Method::OpenStart as u16 {
                let (Ok(flags), Ok(mode), Ok(umask)) = (body.u32(), body.u32(), body.u32()) else {
                    return Answer::Status(Status::BadSize);
                };
                let open = match OpenJournal::new(flags, mode, umask) {
                    Ok(open) => open,
                    Err(code) => return status(code),
                };
                (0, Intent::Open { flags }, Some(open))
            } else {
                let (Ok(real), Ok(follow)) = (body.u32(), body.u32()) else {
                    return Answer::Status(Status::BadSize);
                };
                if !matches!(real, 0 | 1) || !matches!(follow, 0 | 1) {
                    return Answer::Status(Status::BadSize);
                }
                (
                    real,
                    Intent::Lookup {
                        follow: follow != 0,
                    },
                    None,
                )
            };
            let Ok(path) = body.bytes(body.left()) else {
                return Answer::Status(Status::BadSize);
            };
            let raw_base = (slot, generation);
            if let Some(key) = open_key {
                if let Some(j) = self
                    .jobs
                    .iter()
                    .flatten()
                    .find(|j| j.owner == r.label() && j.open_key == Some(key))
                {
                    if !matches!(j.operation, JobOperation::Path(_)) {
                        return status(proto_fs::PERMISSION);
                    }
                    let old = j.path().open.as_ref().expect("keyed Open");
                    let current = open.as_ref().expect("parsed Open");
                    if j.raw_base != raw_base
                        || old.flags != current.flags
                        || old.mode != current.mode
                        || old.umask != current.umask
                        || j.path().resolver.original_path() != path
                    {
                        return status(proto_fs::PERMISSION);
                    }
                    let id = j.id;
                    if r.reply().u32(0).and_then(|()| r.reply().u64(id)).is_err() {
                        return Answer::Status(Status::BadSize);
                    }
                    return Answer::Reply(Outgoing::new());
                }
                if self.jobs.iter().flatten().any(|j| {
                    j.owner == r.label() && j.open_key.is_some_and(|old| old.slot == key.slot)
                }) {
                    return status(proto_fs::TOO_MANY_OPEN_FILES);
                }
                if key.generation <= fds.open_watermarks[key.slot as usize] {
                    return status(proto_fs::OPEN_RETIRED);
                }
            }
            let identity = fds.binding.identity(real != 0).expect("authenticated");
            let root = fds.root;
            for id in &mut fds.resolvers {
                if *id != 0
                    && !self.jobs[(*id & 255) as usize]
                        .as_ref()
                        .is_some_and(|j| j.id == *id && j.owner == r.label())
                {
                    *id = 0;
                }
            }
            if !fds.preparation_available() {
                return status(proto_fs::TOO_MANY_OPEN_FILES);
            }
            let Some(place) = fds.resolvers.iter().position(|&id| id == 0) else {
                return status(proto_fs::TOO_MANY_OPEN_FILES);
            };
            let Some(i) = self.jobs.iter().position(Option::is_none) else {
                return status(proto_fs::TOO_MANY_OPEN_FILES);
            };
            let Some(next) = self.job_generations[i]
                .checked_add(1)
                .filter(|&n| n < 1 << 56)
            else {
                return status(proto_fs::TOO_MANY_OPEN_FILES);
            };
            let charge = match self.ram.storage.charge_preparation(root) {
                Ok(c) => c,
                Err(code) => return status(code),
            };
            let base =
                match self
                    .ram
                    .request_base(fds, slot, generation, path.first() != Some(&b'/'))
                {
                    Ok(base) => base,
                    Err(code) => {
                        self.ram.storage.release_preparation(charge);
                        return status(code);
                    }
                };
            let mut resolver =
                match Resolve::with_intent(&mut self.ram.storage, path, base, identity, intent) {
                    Ok(r) => r,
                    Err(code) => {
                        self.ram.storage.release_preparation(charge);
                        return status(code);
                    }
                };
            // The open of a POSIX session for writing, or for a creation, of a name outside the
            // pass-through names of a layered root is refused (READ_ONLY_FILESYSTEM).
            if self.ram.storage.state.bouncing() && !matches!(fds.binding, Binding::Boot) {
                resolver.guard_layered(false);
            }
            let id = next << 8 | i as u64;
            self.job_generations[i] = next;
            self.jobs[i] = Some(ResolveJob {
                id,
                owner: r.label(),
                root: charge,
                real: real != 0,
                authority: fds.binding.stamp(),
                operation: JobOperation::Path(PathJob {
                    resolver,
                    second: None,
                    open,
                }),
                open_key,
                raw_base,
                abandoned: false,
            });
            fds.resolvers[place] = id;
            if let Some(key) = open_key {
                fds.open_watermarks[key.slot as usize] = key.generation;
            }
            if r.reply().u32(0).and_then(|()| r.reply().u64(id)).is_err() {
                self.cancel_job(id, r.label(), Some(fds));
                return Answer::Status(Status::BadSize);
            }
            return Answer::Reply(Outgoing::new());
        }
        if r.method() == Method::ResolveSecond as u16 {
            if !r.handles.is_empty() {
                return status(proto_fs::PERMISSION);
            }
            let (Ok(id), Ok(slot), Ok(generation), Ok(follow)) =
                (body.u64(), body.u32(), body.u64(), body.u32())
            else {
                return Answer::Status(Status::BadSize);
            };
            if !matches!(follow, 0 | 1) {
                return Answer::Status(Status::BadSize);
            }
            let path = match body.bytes(body.left()) {
                Ok(p) => p,
                Err(_) => return Answer::Status(Status::BadSize),
            };
            let i = match self.path_slot(id, r.label()) {
                Ok(i) => i,
                Err(code) => return status(code),
            };
            let j = self.jobs[i].as_mut().expect("owned job");
            if j.path().second.is_some() || j.real || j.path().open.is_some() {
                return status(proto_fs::PERMISSION);
            }
            let base =
                match self
                    .ram
                    .request_base(fds, slot, generation, path.first() != Some(&b'/'))
                {
                    Ok(base) => base,
                    Err(code) => return status(code),
                };
            let identity = fds.binding.identity(false).expect("authenticated");
            match Resolve::new(&mut self.ram.storage, path, base, identity, follow != 0) {
                Ok(mut second) => {
                    // The second path of a POSIX session in a layered image bounces as the first.
                    if self.ram.storage.state.bouncing() && !matches!(fds.binding, Binding::Boot) {
                        second.bounce_layered();
                    }
                    j.path_mut().second = Some(second);
                    return Answer::Status(Status::Ok);
                }
                Err(code) => return status(code),
            }
        }
        let (Ok(id), Ok(())) = (body.u64(), body.finish()) else {
            return Answer::Status(Status::BadSize);
        };
        let i = match self.path_slot(id, r.label()) {
            Ok(i) => i,
            Err(code) => return status(code),
        };
        let j = self.jobs[i].as_ref().expect("resolve job");
        let identity = fds.binding.identity(j.real).expect("authenticated");
        let j = self.jobs[i].as_mut().expect("resolve job");
        let JobOperation::Path(path) = &mut j.operation else {
            return status(proto_fs::PERMISSION);
        };
        if let Some(open) = path.open.as_mut() {
            if matches!(
                open.phase,
                OpenPhase::Committed { .. } | OpenPhase::Canceled { .. }
            ) {
                return if j.authority == fds.binding.stamp() {
                    Answer::Status(Status::Ok)
                } else {
                    status(proto_fs::OPEN_RETIRED)
                };
            }
            if !matches!(open.phase, OpenPhase::Resolving)
                && let Err(code) = open.reset_unpublished(self.ram, fds, &mut j.root)
            {
                return status(code);
            }
        }
        if j.authority != fds.binding.stamp() {
            j.authority = fds.binding.stamp();
            path.resolver.invalidate();
            if let Some(second) = path.second.as_mut() {
                second.invalidate();
            }
        }
        let mut result = path.resolver.step(&mut self.ram.storage, identity);
        if matches!(result, Ok(Progress::Found(_) | Progress::Missing(_)))
            && let Some(second) = path.second.as_mut()
        {
            result = second.step(&mut self.ram.storage, identity);
        }
        match result {
            Ok(Progress::More) => status(proto_fs::RESOLVING),
            Ok(Progress::Found(_) | Progress::Missing(_)) => Answer::Status(Status::Ok),
            Err(proto_fs::REDIRECT) => {
                // The walk reached the name another service owns: the job is over, it made no
                // description, and the reply names the path to continue with and which of the
                // job's paths it was (the second is walked only after the first is found).
                let mut target = [0u8; proto_fs::MAX_PATH];
                let mut length = 0;
                let mut links = 0;
                let mut index = 0;
                let second = path.second.as_ref().and_then(|second| second.redirect());
                if let Some((bytes, used)) = second.or_else(|| path.resolver.redirect()) {
                    index = u32::from(second.is_some());
                    length = bytes.len();
                    links = used;
                    target[..length].copy_from_slice(bytes);
                }
                self.cancel_job(id, r.label(), Some(fds));
                let redirect = proto_fs::Redirect {
                    target: proto_fs::REDIRECT_BY_PATH,
                    index,
                    links,
                    path: &target[..length],
                };
                if redirect.write(r.reply()).is_err() {
                    status(proto_fs::INVALID_ARGUMENT)
                } else {
                    Answer::Reply(Outgoing::new())
                }
            }
            Err(code) => {
                self.cancel_job(id, r.label(), Some(fds));
                status(code)
            }
        }
    }
    /// Every effect and cached result is gated by the exact job and current binding stamp.
    fn finished_reply(
        &self,
        fds: &Fds,
        r: &mut Request<'_>,
        held: ramfs::TentativeOpen,
        query: bool,
    ) -> Answer {
        let marked_fd = match self.ram.marked_open(fds, held) {
            Ok(fd) => fd,
            Err(code) => return status(code),
        };
        let w = r.reply();
        let result = if query {
            w.u32(0)
                .and_then(|()| w.u32(5))
                .and_then(|()| w.u64(0))
                .and_then(|()| w.u32(marked_fd))
                .and_then(|()| w.u32(0))
                .and_then(|()| w.u64(held.description.generation))
        } else {
            w.u32(0)
                .and_then(|()| w.u32(marked_fd))
                .and_then(|()| w.u64(held.description.generation))
        };
        if result.is_err() {
            Answer::Status(Status::BadSize)
        } else {
            Answer::Reply(Outgoing::new())
        }
    }
    fn open_stage(&mut self, fds: &mut Fds, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let (Ok(id), Ok(())) = (body.u64(), body.finish()) else {
            return Answer::Status(Status::BadSize);
        };
        let i = match self.path_slot(id, r.label()) {
            Ok(i) => i,
            Err(code) => return status(code),
        };
        let j = self.jobs[i].as_mut().expect("owned open job");
        if !fds.resolvers.contains(&id) || j.real || j.path().second.is_some() {
            return status(proto_fs::PERMISSION);
        }
        if j.authority != fds.binding.stamp() {
            return status(
                if j.path().open.as_ref().is_some_and(|open| {
                    matches!(
                        open.phase,
                        OpenPhase::Committed { .. } | OpenPhase::Canceled { .. }
                    )
                }) {
                    proto_fs::OPEN_RETIRED
                } else {
                    proto_fs::STALE_PROOF
                },
            );
        }
        let identity = match fds.binding.identity(false) {
            Ok(identity) => identity,
            Err(code) => return status(code),
        };
        let JobOperation::Path(path) = &mut j.operation else {
            return status(proto_fs::PERMISSION);
        };
        let Some(open) = path.open.as_mut() else {
            return status(proto_fs::PERMISSION);
        };
        let cached = matches!(open.phase, OpenPhase::Committed { .. });
        let proof = if cached {
            None
        } else {
            match path.resolver.result_proof(
                &self.ram.storage,
                identity,
                Intent::Open { flags: open.flags },
            ) {
                Ok(proof) => Some(proof),
                Err(code) => return status(code),
            }
        };
        if r.method() == Method::OpenPrepare as u16 {
            if let OpenPhase::Committed { held, .. } = open.phase {
                return match self.ram.validate_tentative(fds, held) {
                    Ok(_) => Answer::Status(Status::Ok),
                    Err(code) => status(code),
                };
            }
            return match open.prepare(
                self.ram,
                fds,
                proof.expect("uncommitted path proof"),
                identity,
                &mut j.root,
            ) {
                Ok(true) => Answer::Status(Status::Ok),
                Ok(false) => status(proto_fs::RESOLVING),
                Err(code) => status(code),
            };
        }
        let held = match open.phase {
            OpenPhase::Prepared { held, .. } | OpenPhase::Committed { held, .. } => held,
            _ => return status(proto_fs::RESOLVING),
        };
        let marked_fd = match self.ram.marked_open(fds, held) {
            Ok(fd) => fd,
            Err(code) => return status(code),
        };
        // The exact type and fixed response are captured before namespace effects.
        let w = r.reply();
        if w.u32(0)
            .and_then(|()| w.u32(marked_fd))
            .and_then(|()| w.u64(held.description.generation))
            .is_err()
        {
            return Answer::Status(Status::BadSize);
        }
        let now = self.time_source.now();
        match open.commit(self.ram, fds, proof, identity, &mut j.root, now) {
            Ok(committed) => {
                debug_assert_eq!(committed, held);
                Answer::Reply(Outgoing::new())
            }
            Err(code) => status(code),
        }
    }
    fn proof(
        &mut self,
        id: u64,
        owner: u64,
        fds: Option<&Fds>,
    ) -> Result<(Token, Option<proto_process::WhoReply>), u32> {
        let i = self.path_slot(id, owner)?;
        let j = self.jobs[i].as_ref().expect("job");
        if j.real || j.path().second.is_some() || j.path().open.is_some() {
            return Err(proto_fs::PERMISSION);
        }
        let fds = fds.ok_or(proto_fs::PERMISSION)?;
        if !fds.resolvers.contains(&id) {
            return Err(proto_fs::PERMISSION);
        }
        if j.authority != fds.binding.stamp() {
            return Err(proto_fs::STALE_PROOF);
        }
        let identity = fds.binding.identity(j.real)?;
        Ok((j.path().resolver.proof(&self.ram.storage, identity)?, None))
    }
}
