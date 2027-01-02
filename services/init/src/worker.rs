// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Init's worker thread (spec 8, 13.4): it loads the instances of the
//! records of the table (rt::loader::spawn), tears down those that ended
//! and kills those that went silent, one job at a time, so that init's
//! main thread at 63 never waits for work that grows with the size of a
//! service, and never lets go of the last handles of an instance; once the
//! console's driver ended for good, it shows what is left of the kernel
//! log (`show_log`). For a driver with DMA objects it makes them at each
//! load and keeps a handle of its own to each, and at the teardown or
//! kill of an instance it first stops the device through windows of its
//! own (`quiesce`), then lets the objects go with the instance: the device
//! never writes frames the allocator gave back (spec 2, section 4). The
//! main thread puts a job into the cell
//! (`Worker::load`, `Worker::teardown`, `Worker::kill`,
//! `Worker::show_log`), sets the worker's level (init::work::Jobs) and
//! wakes it through the worker's channel; the worker does the job, leaves
//! its outcome in the cell and tells the main thread through its copy of
//! init's channel with NOTIFY and a label of its own, whose slot is at
//! WORKER_MAX. An instance's handles close here, so the cleanup of their
//! objects runs at the worker's level, below init (spec 7.7).

use crate::serve::Instance;
use abi::{Access, Error, Policy, Rights, ThreadState};
use bootimg::Program;
use core::cell::UnsafeCell;
use core::mem::ManuallyDrop;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use init::ethernet::ADDRESS_LEN;
use init::framebuffer;
use init::holders::{Holders, PIN_HOLDER_NAMES};
use init::overrun;
use init::resolve;
use init::ssh_key;
use init::table::{
    self, At, BOOT_IMAGE, CLOCK_SERVICE, Confirm, ENTROPY_SERVICE, Gate, MAX_DMA, MAX_RECORDS,
    PACKAGE_SERVICE, PROCESS_SERVICE, RAM_SERVICE, Record, SEED, Write,
};
use init::work::{WORKER_IDLE, WORKER_MAX};
use proto_init::{OWN_ARGS_MAX, ServiceArgs};
use proto_wire::Writer;
use rt::handle::{Budget, Channel, Memory, MsiDevice, Process, Resource, Thread};
use rt::loader::{self, SpawnParams, Spawned};
use rt::startup::Giver;
use rt::{GuardedStack, Handle, mmio, sys};
use textscreen::handoff::{HANDOFF_LEN, Handoff, Refusal};

/// Where the worker maps the objects of a program it loads, in init's
/// space: a window only the loader uses (rt::loader::load).
const LOADER_WINDOW: usize = 0x60_0000_0000;
#[cfg(feature = "live-ring")]
static LIVE_PAGE: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "uart-mirror")]
static MIRROR: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "uart-mirror")]
pub fn mirror_reader(process: &Handle<Process>) -> Result<(), Error> {
    use trace::mirror::{AT, SIZE};
    let raw = MIRROR.load(Ordering::Acquire);
    if raw == 0 {
        return Err(Error::BadState);
    }
    let page = Handle::<Memory>::borrowed(abi::Handle(raw));
    let access = init::mirror::reader_access();
    loader::map_narrowed(process, &page, 0, SIZE, AT, access)?;
    // SAFETY: validate the access ceiling before the reader can execute.
    if unsafe { sys::mem_protect(process, AT, SIZE, Access::ReadWrite) } != Err(Error::AccessDenied)
    {
        rt::println!("init: writable console mirror refused");
        return Err(Error::AccessDenied);
    }
    Ok(())
}

/// The handle of the status page (`proto_init::status`); 0 before init makes it.
static STATUS: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "uart-mirror")]
const _: () = assert!(
    trace::mirror::AT + trace::mirror::SIZE as usize <= proto_init::status::AT,
    "the status page lies past the console mirror"
);

/// Makes the status page and maps it in init's space, where the main thread writes it. Once.
pub fn status_page(own: &Handle<Process>) -> Result<&'static proto_init::status::Page, Error> {
    use proto_init::status::{Page, SIZE};
    let object = sys::mem_create(SIZE)?;
    sys::mem_map(own, &object, 0, SIZE, STATUS_WINDOW, Access::ReadWrite)?;
    STATUS.store(object.into_raw().0, Ordering::Release);
    // SAFETY: the window maps the fresh page (zeros, a page not ready yet), aligned to a page,
    // for as long as init lives; every field is an atomic.
    Ok(unsafe { &*(STATUS_WINDOW as *const Page) })
}

/// The handle of the page of the time budgets (`proto_init::status::budgets`); 0 before init
/// makes it.
static BUDGETS: AtomicU64 = AtomicU64::new(0);

/// Makes the page of the time budgets and maps it in init's space, where the main thread writes
/// it. Once.
pub fn budgets_page(
    own: &Handle<Process>,
) -> Result<&'static proto_init::status::budgets::Page, Error> {
    use proto_init::status::budgets::{Page, SIZE};
    let object = sys::mem_create(SIZE)?;
    sys::mem_map(own, &object, 0, SIZE, BUDGETS_WINDOW, Access::ReadWrite)?;
    BUDGETS.store(object.into_raw().0, Ordering::Release);
    // SAFETY: the window maps the fresh page (zeros, a page not ready yet), aligned to a page,
    // for as long as init lives; every field is an atomic.
    Ok(unsafe { &*(BUDGETS_WINDOW as *const Page) })
}

/// Maps the page of the time budgets read-only in an instance of the process service. Without a
/// page, or with one that could not be mapped as it should, the service runs and its file says
/// that it has none.
fn budgets_reader(process: &Handle<Process>) {
    use proto_init::status::budgets::{AT, SIZE};
    let raw = BUDGETS.load(Ordering::Acquire);
    if raw == 0 {
        return;
    }
    let page = Handle::<Memory>::borrowed(abi::Handle(raw));
    let access = init::budgets::reader_access();
    if let Err(e) = loader::map_narrowed(process, &page, 0, SIZE, AT, access) {
        rt::println!("init: the page of the budgets is not mapped: {e:?}");
        return;
    }
    // SAFETY: validate the access ceiling before the reader can execute.
    if unsafe { sys::mem_protect(process, AT, SIZE, Access::ReadWrite) } != Err(Error::AccessDenied)
    {
        rt::println!("init: writable page of the budgets");
    }
}

/// Maps the status page read-only in `cwrelay`.
pub fn status_reader(process: &Handle<Process>) -> Result<(), Error> {
    use proto_init::status::{AT, SIZE};
    let raw = STATUS.load(Ordering::Acquire);
    if raw == 0 {
        return Err(Error::BadState);
    }
    let page = Handle::<Memory>::borrowed(abi::Handle(raw));
    let access = init::status::reader_access();
    loader::map_narrowed(process, &page, 0, SIZE, AT, access)?;
    // SAFETY: validate the access ceiling before the reader can execute.
    if unsafe { sys::mem_protect(process, AT, SIZE, Access::ReadWrite) } != Err(Error::AccessDenied)
    {
        rt::println!("init: writable status page refused");
        return Err(Error::AccessDenied);
    }
    Ok(())
}

#[cfg(feature = "live-ring")]
pub fn live_reader(process: &Handle<Process>) -> Result<(), Error> {
    use trace::live::{AT, SIZE};
    let raw = LIVE_PAGE.load(Ordering::Acquire);
    if raw == 0 {
        return Err(Error::BadState);
    }
    let page = Handle::<Memory>::borrowed(abi::Handle(raw));
    let access = if cfg!(feature = "break-live-write") {
        Access::ReadWrite
    } else {
        Access::Read
    };
    loader::map_narrowed(process, &page, 0, SIZE, AT, access)?;
    // SAFETY: this requests additional access before handing over startup data.
    if unsafe { sys::mem_protect(process, AT, SIZE, Access::ReadWrite) } != Err(Error::AccessDenied)
    {
        rt::println!("init: live ring write protection failed");
        return Err(Error::AccessDenied);
    }
    Ok(())
}
/// Where the worker maps the page of a device it writes to stop the
/// device (`quiesce`).
const QUIESCE_WINDOW: usize = 0x61_0000_0000;
/// Where init's main thread writes the status page.
const STATUS_WINDOW: usize = 0x67_0000_0000;
/// Where init's main thread writes the page of the time budgets.
const BUDGETS_WINDOW: usize = 0x68_0000_0000;
const PAGE: u64 = 4096;
/// The worker's message buffer, the page after that of init's main thread.
const BUFFER: usize = abi::INIT_MSGBUF as usize + 4096;
const STACK_SIZE: usize = 32 * 1024;

static STACK: GuardedStack<STACK_SIZE> = GuardedStack::new();

/// The jobs given to the worker so far, which number them for the watch of the main loop.
static JOBS_GIVEN: AtomicU64 = AtomicU64::new(0);

/// A job the main thread gives the worker.
enum Order {
    /// Load an instance of the record at `place` of the table from
    /// `program`, named by `label` on init's channel.
    Load {
        place: usize,
        label: u64,
        program: Program<'static>,
        quota: u64,
        instance: u32,
    },
    /// Stop the device of the record at `place`, then close the handles
    /// of the instance in the cell's `gone`.
    Teardown { place: usize },
    /// Kill the process of the instance in the cell's `gone`, stop the
    /// device of the record at `place`, then close its handles.
    Kill { place: usize },
    /// Show what is left of the kernel log (`show_log`).
    ShowLog,
    /// One poll of the boot data exchange (`boot_poll`): the session of a new life of the
    /// network service when there is one, and the deadline of the exchange.
    #[cfg(feature = "vpn-boot-data")]
    BootData {
        session: Option<Handle<Channel>>,
        deadline: u64,
    },
}

/// What a load leaves the main thread: the instance, its thread not
/// started yet, whose start data hold its process, its thread, the console
/// when its record has one, its DMA objects and its arguments, with init's
/// own handles to the DMA objects; or why not.
pub type Loaded = Result<(Spawned, Kept, Option<Handle<MsiDevice>>, PinHolders), Error>;

/// Init's own handles to the pin holders of an instance (`Record::pin_holders`).
pub type PinHolders = Holders<Handle<MsiDevice>>;

// The check of the table counts the names of the start data against the
// room of the giver.
const _: () = assert!(init::table::START_DATA_MAX == rt::startup::NAMES_MAX);

/// Init's own handles to the DMA objects of an instance (Record::dma),
/// which go only after its device stopped.
pub type Kept = [Option<Handle<Memory>>; MAX_DMA];

/// The states of the cell: FREE, the main thread's to fill; GIVEN, the
/// worker's; DONE, the main thread's to empty.
const FREE: u8 = 0;
const GIVEN: u8 = 1;
const DONE: u8 = 2;

/// The cell of the one job between the two threads: its order, the
/// instance a teardown takes, and the outcome of a load. Only the thread
/// its state names reaches them; the store that hands them over has
/// Release order, the load that takes them Acquire.
struct Cell {
    state: AtomicU8,
    order: UnsafeCell<Option<Order>>,
    gone: UnsafeCell<Option<Instance>>,
    loaded: UnsafeCell<Option<Loaded>>,
}

// SAFETY: the state gives the cell to one thread at a time (`Cell`), and
// one worker uses it (`Worker::start`).
unsafe impl Sync for Cell {}

/// Whether the worker took the job in the cell and does it (STATS).
static BEGUN: AtomicBool = AtomicBool::new(false);

/// Whether the one worker started (`Worker::start`).
static STARTED: AtomicBool = AtomicBool::new(false);

static CELL: Cell = Cell {
    state: AtomicU8::new(FREE),
    order: UnsafeCell::new(None),
    gone: UnsafeCell::new(None),
    loaded: UnsafeCell::new(None),
};

/// The values of the handles the worker uses: init's process, init's
/// channel, the system resource, the worker's channel, its copy of init's
/// channel, the boot image and the page of the boot seed. The main thread
/// keeps the first four for good; the worker owns the last three.
static HANDLES: [AtomicU64; 7] = [const { AtomicU64::new(0) }; 7];
const OWN: usize = 0;
const CHANNEL: usize = 1;
const RESOURCE: usize = 2;
const WAKE: usize = 3;
const TELL: usize = 4;
const BOOT: usize = 5;
const SEED_PAGE: usize = 6;

fn view<K>(i: usize) -> ManuallyDrop<Handle<K>> {
    Handle::borrowed(abi::Handle(HANDLES[i].load(Ordering::Relaxed)))
}

/// The main thread's side of the worker: its thread, its channel and the
/// label of its notifications on init's channel.
pub struct Worker {
    thread: Handle<Thread>,
    wake: Handle<Channel>,
    pub label: u64,
}

impl Worker {
    /// Starts the worker at WORKER_IDLE in init's process `own` (spec
    /// 13.4): it loads through `channel`, init's channel, gives copies of
    /// `resource` as consoles, waits on a channel of its own whose slot of
    /// label 0 is at WORKER_IDLE, so a wake lifts it no higher, and tells
    /// the main thread through a copy of `channel` with NOTIFY and `label`;
    /// it keeps `boot`, the boot image, for the start data of the process
    /// service, and `seed`, the page of the boot seed, for that of the
    /// entropy service. BAD_STATE once a worker started: the cell is one; the
    /// other errors are those of the calls.
    pub fn start(
        own: &Handle<Process>,
        channel: &Handle<Channel>,
        resource: &Handle<Resource>,
        label: u64,
        boot: Handle<Memory>,
        seed: Option<Handle<Memory>>,
    ) -> Result<Worker, Error> {
        if STARTED.swap(true, Ordering::AcqRel) {
            return Err(Error::BadState);
        }
        let wake = sys::channel_create(WORKER_IDLE)?;
        let tell = sys::handle_label(channel, Rights::NOTIFY, label, WORKER_MAX)?;
        for (i, raw) in [
            (OWN, own.raw()),
            (CHANNEL, channel.raw()),
            (RESOURCE, resource.raw()),
            (WAKE, wake.raw()),
            (TELL, tell.into_raw()),
            (BOOT, boot.into_raw()),
            (SEED_PAGE, seed.map_or(abi::Handle(0), Handle::into_raw)),
        ] {
            HANDLES[i].store(raw.0, Ordering::Relaxed);
        }
        // SAFETY: STACK is the worker's alone.
        let thread = unsafe {
            sys::thread_create(
                own,
                work,
                STACK.guard(own)?,
                0,
                WORKER_IDLE,
                Policy::Fifo,
                BUFFER,
            )
        }?;
        sys::thread_start(&thread)?;
        Ok(Worker {
            thread,
            wake,
            label,
        })
    }

    /// The worker's thread, for its state (STATS).
    pub fn thread(&self) -> &Handle<Thread> {
        &self.thread
    }

    /// Sets the worker's base priority to `level` (init::work).
    pub fn set_level(&self, level: u8) -> Result<(), Error> {
        sys::thread_set_priority(&self.thread, level, Policy::Fifo)
    }

    /// Gives the worker the load of an instance of the record at `place`
    /// from `program` with `quota` bytes, named by `label` on init's
    /// channel (`give`).
    pub fn load(
        &self,
        place: usize,
        label: u64,
        program: Program<'static>,
        quota: u64,
        instance: u32,
    ) -> Result<(), Error> {
        let order = Order::Load {
            place,
            label,
            program,
            quota,
            instance,
        };
        self.give(order, None)
    }

    /// Gives the worker the teardown of `gone`, an instance of the record
    /// at `place` that ended: its device stops, then its handles close in
    /// the worker (`give`).
    pub fn teardown(&self, place: usize, gone: Instance) -> Result<(), Error> {
        self.give(Order::Teardown { place }, Some(gone))
    }

    /// Gives the worker the kill of `gone`, an instance of the record at
    /// `place` that went silent: the worker kills its process, stops its
    /// device, then its handles close (`give`).
    pub fn kill(&self, place: usize, gone: Instance) -> Result<(), Error> {
        self.give(Order::Kill { place }, Some(gone))
    }

    /// Gives the worker what is left of the kernel log to show, once the
    /// console's driver ended for good (`give`, spec 13.4).
    pub fn show_log(&self) -> Result<(), Error> {
        self.give(Order::ShowLog, None)
    }

    /// Gives the worker one poll of the boot data exchange (`boot_poll`).
    #[cfg(feature = "vpn-boot-data")]
    pub fn boot_data(&self, session: Option<Handle<Channel>>, deadline: u64) -> Result<(), Error> {
        self.give(Order::BootData { session, deadline }, None)
    }

    /// Puts `order` and `gone` into the cell and wakes the worker. The
    /// main thread gives a job only once it took the outcome of the one
    /// before (`take`).
    fn give(&self, order: Order, gone: Option<Instance>) -> Result<(), Error> {
        assert_eq!(
            CELL.state.load(Ordering::Acquire),
            FREE,
            "one job at a time"
        );
        // SAFETY: FREE: the cell is the main thread's.
        unsafe {
            *CELL.order.get() = Some(order);
            *CELL.gone.get() = gone;
        }
        BEGUN.store(false, Ordering::Relaxed);
        JOBS_GIVEN.fetch_add(1, Ordering::Relaxed);
        CELL.state.store(GIVEN, Ordering::Release);
        sys::notify(&self.wake, 1)
    }

    /// The job given to the worker and not done, as the worker is now: what the watch of the
    /// main loop reads at each feed (init::feed::WorkerWatch). A job the worker never took, its
    /// wake lost, counts as well; a worker that was woken and is starved is ready to run.
    pub fn look(&self) -> Option<(init::feed::Look, ThreadState)> {
        if CELL.state.load(Ordering::Acquire) != GIVEN {
            return None;
        }
        let state = sys::thread_info(&self.thread).ok()?.state;
        let ran = sys::thread_ran(&self.thread).ok()?;
        let waits = matches!(
            state,
            ThreadState::Sending | ThreadState::AwaitingReply | ThreadState::Receiving
        );
        let job = JOBS_GIVEN.load(Ordering::Relaxed);
        Some((init::feed::Look { job, ran, waits }, state))
    }

    /// Whether the worker took the job it was given and does it.
    pub fn begun(&self) -> bool {
        BEGUN.load(Ordering::Relaxed)
    }

    /// Once the worker did its job: the outcome of a load, None after a
    /// teardown.
    pub fn take(&self) -> Option<(Option<Loaded>, Option<Instance>)> {
        if CELL.state.load(Ordering::Acquire) != DONE {
            return None;
        }
        // SAFETY: DONE: the cell is the main thread's.
        let loaded = unsafe { (*CELL.loaded.get()).take() };
        // SAFETY: as above.
        let killed = unsafe { (*CELL.gone.get()).take() };
        CELL.state.store(FREE, Ordering::Release);
        Some((loaded, killed))
    }
}

/// The worker's thread: waits on its channel, does the job it finds in
/// the cell, and tells the main thread.
extern "C" fn work(_: u64) -> ! {
    let (wake, tell) = (view::<Channel>(WAKE), view::<Channel>(TELL));
    loop {
        sys::receive(&wake).expect("the worker's channel lives as long as init");
        if CELL.state.load(Ordering::Acquire) != GIVEN {
            continue;
        }
        // SAFETY: GIVEN: the cell is the worker's.
        let Some(order) = (unsafe { (*CELL.order.get()).take() }) else {
            continue;
        };
        // SAFETY: still GIVEN: the cell is the worker's.
        let gone = unsafe { (*CELL.gone.get()).take() };
        BEGUN.store(true, Ordering::Relaxed);
        let loaded = match order {
            Order::Load {
                place,
                label,
                program,
                quota,
                instance,
            } => Some(load(
                &table::table()[place],
                label,
                &program,
                quota,
                instance,
            )),
            Order::Teardown { place } => {
                // The handles close here, the cleanup at the worker's level,
                // once the device stopped.
                if let Some(gone) = gone {
                    stop(place, gone);
                }
                None
            }
            Order::ShowLog => {
                // The probes of the worker's watch give their job under this order.
                #[cfg(feature = "wdog-worker-job")]
                crate::feed_probe::worker_job();
                if !cfg!(feature = "wdog-worker-job") {
                    show_log();
                }
                None
            }
            #[cfg(feature = "vpn-boot-data")]
            Order::BootData { session, deadline } => {
                boot_poll(session, deadline);
                None
            }
            Order::Kill { place } => {
                if let Some(gone) = gone {
                    // The kill only asks: the processor that runs a thread of the process may
                    // be held by a device access, and then the end comes late or never. The
                    // device stops and the handles go once the exit notification came, so the
                    // instance goes back to the main thread (stafeto#1939).
                    let killed = sys::process_kill(gone.process());
                    #[cfg(feature = "live-ring")]
                    if killed.is_err() && table::table()[place].name == "net" {
                        // Never give a second writer access after an uncertain kill.
                        STUCK.fetch_or(1 << place, Ordering::AcqRel);
                    }
                    // A kill init may not make (a POSIX process) tears down at once, and the
                    // deliberate break `break-end-not-awaited` does so always.
                    if killed.is_ok() && !cfg!(feature = "break-end-not-awaited") {
                        // SAFETY: still GIVEN: the cell is the worker's until the store.
                        unsafe { *CELL.gone.get() = Some(gone) };
                    } else {
                        stop(place, gone);
                    }
                }
                None
            }
        };
        // SAFETY: still GIVEN: the cell is the worker's until the store.
        unsafe { *CELL.loaded.get() = loaded };
        CELL.state.store(DONE, Ordering::Release);
        // The main thread lives as long as init's channel.
        let _ = sys::notify(&tell, 1);
    }
}

/// How the last `boot_poll` ended, for the main thread (`take_boot_outcome`).
#[cfg(feature = "vpn-boot-data")]
static BOOT_OUTCOME: AtomicU8 = AtomicU8::new(0);

/// What the worker keeps of the exchange between polls: the session of this life of the network
/// service and init's handle of the object it gave (`0` for none). Only the worker touches them.
#[cfg(feature = "vpn-boot-data")]
static BOOT_SESSION: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "vpn-boot-data")]
static BOOT_OBJECT: AtomicU64 = AtomicU64::new(0);

/// The outcome of the last poll job, once, for the main thread.
#[cfg(feature = "vpn-boot-data")]
pub fn take_boot_outcome() -> init::bootdata::Outcome {
    use init::bootdata::Outcome;
    match BOOT_OUTCOME.swap(0, Ordering::AcqRel) {
        1 => Outcome::Final,
        2 => Outcome::Lost,
        _ => Outcome::Pending,
    }
}

/// The code of a reply of the network service: its first word.
#[cfg(feature = "vpn-boot-data")]
fn reply_code(reply: &rt::sys::Reply) -> u32 {
    let mut buffer = [0; abi::MESSAGE_MAX];
    proto_wire::Reader::new(reply.bytes(&mut buffer))
        .u32()
        .unwrap_or(u32::MAX)
}

/// Closes the session and wipes and drops the object of the exchange.
#[cfg(feature = "vpn-boot-data")]
fn boot_close() {
    let session = BOOT_SESSION.swap(0, Ordering::AcqRel);
    if session != 0 {
        drop(Handle::<Channel>::from_raw(abi::Handle(session)));
    }
    boot_drop_object();
}

/// Wipes the object and closes init's handle of it.
#[cfg(feature = "vpn-boot-data")]
fn boot_drop_object() {
    let raw = BOOT_OBJECT.swap(0, Ordering::AcqRel);
    if raw == 0 {
        return;
    }
    let object = Handle::<Memory>::from_raw(abi::Handle(raw));
    let size = (proto_net::BOOT_DATA_PAGES * 4096) as u64;
    let own = view::<Process>(OWN);
    if sys::mem_map(&own, &object, 0, size, LOADER_WINDOW, Access::ReadWrite).is_ok() {
        // SAFETY: the worker's window maps the object for `size` bytes.
        unsafe { core::ptr::write_bytes(LOADER_WINDOW as *mut u8, 0, size as usize) };
        // SAFETY: the mapping above.
        let _ = unsafe { sys::mem_unmap(&own, LOADER_WINDOW, size) };
    }
}

/// The final failure: one line a person can act on, the snapshot marked failed (so that `wgd`
/// attaches to nothing), the session closed and the object wiped.
#[cfg(feature = "vpn-boot-data")]
fn boot_failed(line: core::fmt::Arguments) {
    rt::println!("vpn: {line}");
    boot_ended_failed();
}

/// The end of a failed exchange, once its line is said: the snapshot is failed, the server key
/// is dropped (no tunnel starts, so nothing needs it), the session is closed and the object
/// wiped.
#[cfg(feature = "vpn-boot-data")]
fn boot_ended_failed() {
    let _ = vpn_object().and_then(|_| vpn_write(None, proto_init::VPN_FAILED));
    key_discard();
    boot_close();
    BOOT_OUTCOME.store(1, Ordering::Release);
}

/// One poll of the exchange with the network service. It never waits: the first call of a life
/// hands over a fresh object and the deadline, every other call asks for the state, and the
/// network service answers at once. The final answer is read once; then the object is wiped,
/// the session is closed and the exchange is over. At the deadline init stops asking whatever
/// the service says.
#[cfg(feature = "vpn-boot-data")]
fn boot_poll(session: Option<Handle<Channel>>, deadline: u64) {
    use proto_net::{BAD_DATA, DENIED, NO_DATA, TIMEOUT, write_boot_data};
    let now = rt::time::ticks_to_ns(rt::time::now());
    if let Some(session) = session {
        // A new life of the service: the old session and object go, and the exchange starts
        // over with the same deadline.
        boot_close();
        BOOT_SESSION.store(session.into_raw().0, Ordering::Release);
    }
    if now >= deadline {
        return boot_failed(format_args!(
            "the metadata service did not answer for 60 seconds"
        ));
    }
    let raw = BOOT_SESSION.load(Ordering::Acquire);
    if raw == 0 {
        BOOT_OUTCOME.store(2, Ordering::Release);
        return;
    }
    let channel = Handle::<Channel>::borrowed(abi::Handle(raw));
    let mut w = Writer::new();
    if write_boot_data(deadline, &mut w).is_err() {
        return boot_failed(format_args!("the boot data request cannot be written"));
    }
    let size = (proto_net::BOOT_DATA_PAGES * 4096) as u64;
    let first = BOOT_OBJECT.load(Ordering::Acquire) == 0;
    let reply = if first {
        let Ok(object) = sys::mem_create(size) else {
            return boot_failed(format_args!("init has no memory for the user data"));
        };
        #[cfg(feature = "vpn-boot-probe")]
        boot_probe_before(&channel, &object, deadline);
        let Ok(copy) = sys::handle_duplicate(
            &object,
            Rights::MAP_READ | Rights::MAP_WRITE | Rights::TRANSFER,
        ) else {
            return boot_failed(format_args!("init has no memory for the user data"));
        };
        BOOT_OBJECT.store(object.into_raw().0, Ordering::Release);
        sys::send_handles(&channel, w.as_bytes(), [copy.erase()]).map_err(|r| r.error)
    } else {
        sys::send(&channel, w.as_bytes())
    };
    let reply = match reply {
        Ok(reply) => reply,
        Err(Error::PeerClosed) => {
            // The network service ended: this life is over, and so is its object.
            boot_drop_object();
            BOOT_OUTCOME.store(2, Ordering::Release);
            return;
        }
        Err(error) => {
            return boot_failed(format_args!(
                "the request to the network service failed ({error:?})"
            ));
        }
    };
    let code = reply_code(&reply);
    let mut buffer = [0; abi::MESSAGE_MAX];
    match code {
        c if c == proto_net::IN_PROGRESS => {}
        0 => {
            let Ok(length) = proto_net::read_boot_data_reply(reply.bytes(&mut buffer)) else {
                return boot_failed(format_args!("the answer of the network service is wrong"));
            };
            boot_accept(length as usize);
        }
        NO_DATA => boot_failed(format_args!(
            "no user data: add one line \"peer <public key> 10.8.0.2\" and start the instance again"
        )),
        DENIED => boot_failed(format_args!(
            "the metadata service refused the request: allow IMDSv2 on the instance and start it again"
        )),
        BAD_DATA => boot_failed(format_args!(
            "the user data is not a text of at most 16 KiB: replace it with peer lines and start the instance again"
        )),
        TIMEOUT => boot_failed(format_args!(
            "the metadata service did not answer for 60 seconds"
        )),
        other => boot_failed(format_args!(
            "the network service refused the boot data ({other})"
        )),
    }
}

/// The final answer with data: read the text from the object once, parse it, keep the parsed
/// set only, and wipe and drop the object.
#[cfg(feature = "vpn-boot-data")]
fn boot_accept(length: usize) {
    let raw = BOOT_OBJECT.load(Ordering::Acquire);
    let size = (proto_net::BOOT_DATA_PAGES * 4096) as u64;
    if raw == 0 || length > proto_net::BOOT_DATA_MAX {
        return boot_failed(format_args!(
            "the user data is not a text of at most 16 KiB: replace it with peer lines and start the instance again"
        ));
    }
    let object = Handle::<Memory>::borrowed(abi::Handle(raw));
    let own = view::<Process>(OWN);
    if sys::mem_map(&own, &object, 0, size, LOADER_WINDOW, Access::ReadWrite).is_err() {
        return boot_failed(format_args!("init cannot read the user data"));
    }
    // SAFETY: the window maps the object for `size` bytes, and `length` is at most 16 KiB.
    let text = unsafe { core::slice::from_raw_parts(LOADER_WINDOW as *const u8, length) };
    let mut canonical = [0u8; vpn_userdata::CANONICAL_MAX];
    let parsed = vpn_userdata::parse(text).map(|data| {
        let n = data.write_canonical(&mut canonical);
        (data.peers().len(), n, data.identity_boot)
    });
    // SAFETY: the same window: the text is wiped as soon as it was read.
    unsafe { core::ptr::write_bytes(LOADER_WINDOW as *mut u8, 0, size as usize) };
    // SAFETY: the mapping above.
    let _ = unsafe { sys::mem_unmap(&own, LOADER_WINDOW, size) };
    match parsed {
        Ok((_, Some(_), identity_boot)) if !identity_apply(identity_boot) => {
            // The line of the reason and of the way out is said; there is no key, so no tunnel.
            canonical.fill(0);
            boot_ended_failed();
        }
        Ok((peers, Some(n), _)) => {
            if vpn_object()
                .and_then(|_| vpn_write(Some(&canonical[..n]), proto_init::VPN_READY))
                .is_err()
            {
                return boot_failed(format_args!("init cannot keep the user data"));
            }
            canonical.fill(0);
            rt::println!("vpn: user data read, {peers} peers");
            #[cfg(feature = "vpn-boot-probe")]
            boot_probe_after();
            boot_close();
            BOOT_OUTCOME.store(1, Ordering::Release);
        }
        Ok((_, None, _)) => boot_failed(format_args!("init cannot keep the user data")),
        Err(error) => boot_failed(format_args!("{error}")),
    }
}

/// The calls of the probe that the network service must refuse, made before the real one: a
/// deadline too far ahead and an object of a wrong size. Neither uses up the latch.
#[cfg(all(feature = "vpn-boot-data", feature = "vpn-boot-probe"))]
fn boot_probe_before(channel: &Handle<Channel>, object: &Handle<Memory>, deadline: u64) {
    let now = rt::time::ticks_to_ns(rt::time::now());
    let ask = |at: u64, object: &Handle<Memory>| {
        let mut w = Writer::new();
        let _ = proto_net::write_boot_data(at, &mut w);
        let Ok(copy) = sys::handle_duplicate(
            object,
            Rights::MAP_READ | Rights::MAP_WRITE | Rights::TRANSFER,
        ) else {
            return u32::MAX;
        };
        sys::send_handles(channel, w.as_bytes(), [copy.erase()])
            .map_or(u32::MAX, |reply| reply_code(&reply))
    };
    let far = ask(now + proto_net::BOOT_DATA_WINDOW_NS + 5_000_000_000, object);
    rt::println!("init: boot probe: a deadline too far ahead is answered {far}");
    if let Ok(small) = sys::mem_create(2 * 4096) {
        let wrong = ask(deadline, &small);
        rt::println!("init: boot probe: an object of a wrong size is answered {wrong}");
    }
}

/// After the data came: a second call with a new object must be refused, and the refusal must
/// not send a request to the metadata service (the probe counts them on the host).
#[cfg(all(feature = "vpn-boot-data", feature = "vpn-boot-probe"))]
fn boot_probe_after() {
    let raw = BOOT_SESSION.load(Ordering::Acquire);
    if raw == 0 {
        return;
    }
    let channel = Handle::<Channel>::borrowed(abi::Handle(raw));
    let now = rt::time::ticks_to_ns(rt::time::now());
    let Ok(object) = sys::mem_create(proto_net::BOOT_DATA_PAGES as u64 * 4096) else {
        return;
    };
    let mut w = Writer::new();
    let _ = proto_net::write_boot_data(now + 30_000_000_000, &mut w);
    let Ok(copy) = sys::handle_duplicate(
        &object,
        Rights::MAP_READ | Rights::MAP_WRITE | Rights::TRANSFER,
    ) else {
        return;
    };
    let code = sys::send_handles(&channel, w.as_bytes(), [copy.erase()])
        .map_or(u32::MAX, |reply| reply_code(&reply));
    rt::println!("init: boot probe: a second call after the answer is answered {code}");
}

/// The CPU mask of an instance of `record` (process_create x8, kernel spec
/// 13.4): the mask of the record cut to the CPUs that are up. A record none
/// of whose CPUs is up gets all that are, and a line says so.
pub fn cpus_of(record: &Record) -> u64 {
    let up = sys::cpu_info(0).map_or(1, |info| abi::first_cpus(info.cpus.max(1) as usize));
    let (mask, kept) = init::table::on_cpus(record.cpus, up);
    if !kept {
        rt::println!(
            "init: {} names no CPU that is up: it runs on all of them",
            record.name
        );
    }
    mask
}

/// Loads an instance of `record` from `program` with the label `label` on
/// init's channel (rt::loader::spawn): `quota` (the record's, and more for
/// the process service, serve.rs), room for handles, ceiling and priority
/// from the record, the notification of its end at its base priority
/// (spec 13.4), and its start data (`start_data`). An instance whose start
/// data could not be made is killed; its thread never ran.
fn load(
    record: &Record,
    label: u64,
    program: &Program<'static>,
    quota: u64,
    instance: u32,
) -> Loaded {
    let up = sys::cpu_info(0).map_or(1, |info| abi::first_cpus(info.cpus.max(1) as usize));
    if !init::table::band_starts(record, up) {
        rt::println!(
            "init: {} is not started: the CPU of its budget is not up",
            record.name
        );
        return Err(Error::BadState);
    }
    // A device a stop turned off comes back before its next instance runs.
    if !init::device::start(record, &mut Hw { named_us: 0 }) {
        return Err(Error::BadState);
    }
    if !record.start.is_empty() {
        rt::println!("init: {} device command word written", record.name);
    }
    let channel = view::<Channel>(CHANNEL);
    let cpus = cpus_of(record);
    let params = SpawnParams {
        channel: &channel,
        label,
        notice: record.priority,
        quota,
        handle_limit: record.handle_limit,
        ceiling: record.ceiling,
        priority: record.priority,
        // The kernel gives no FIFO thread to a process of the ordinary
        // ceiling (#1937).
        policy: if record.ceiling <= levels::ORDINARY {
            Policy::RoundRobin
        } else {
            Policy::Fifo
        },
        // The driver of the console and its log (the record that has `log`)
        // runs on CPU 1 when the machine has one and its mask allows it: its
        // requests come from the shell on CPU 0 across CPUs (SMP stage 4);
        // with one CPU, or a mask without CPU 1 (the image `cpu0`), the
        // loader leaves it on the CPU of its mask.
        cpu: init::table::first_cpu(record.log, cpus),
        shares: sys::Shares {
            threads: record.shares.threads,
            timers: record.shares.timers,
        },
        cpus,
        free: init::table::free_of(record),
    };
    // SAFETY: only the worker maps and uses LOADER_WINDOW.
    let mut spawned = unsafe { loader::spawn(&view(OWN), program, LOADER_WINDOW, params) }?;
    match start_data(record, cpus, instance, &mut spawned) {
        Ok((kept, msi, holders)) => Ok((spawned, kept, msi, holders)),
        Err(e) => {
            let _ = sys::process_kill(&spawned.process);
            Err(e)
        }
    }
}

/// The retained snapshot of the user data, which `wgd` maps read-only: the object made for it
/// with the handle that has no write right (`VPN_OBJECT`), and the writer's handle, which only
/// the worker thread uses (`VPN_WRITER`). The page starts pending; the worker stores the state
/// last, with Release order, once the data and the length are in, and the state never goes back.
#[cfg(feature = "vpn-public")]
static VPN_OBJECT: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "vpn-public")]
static VPN_WRITER: AtomicU64 = AtomicU64::new(0);

pub fn vpn_pages(record: &Record) -> u64 {
    if record.name != table::net::WGD.name {
        return 0;
    }
    #[cfg(feature = "vpn-public")]
    return if VPN_OBJECT.load(Ordering::Acquire) == 0 {
        4
    } else {
        0
    };
    #[cfg(not(feature = "vpn-public"))]
    1
}

/// The snapshot object, made once by the worker: pending, and in the build that reads the boot
/// image (`vpn-boot-data` off) ready with the file of the image as it is.
#[cfg(feature = "vpn-public")]
fn vpn_object() -> Result<ManuallyDrop<Handle<Memory>>, Error> {
    use proto_init::VPN_PUBLIC;
    if VPN_OBJECT.load(Ordering::Acquire) == 0 {
        let size = VPN_PUBLIC as u64;
        let object = sys::mem_create(size)?;
        let rights = Rights::MAP_READ | Rights::DUPLICATE | Rights::TRANSFER;
        #[cfg(feature = "break-vpn-snapshot-writable")]
        let rights = rights | Rights::MAP_WRITE;
        let page = sys::handle_duplicate(&object, rights)?;
        VPN_WRITER.store(object.into_raw().0, Ordering::Release);
        VPN_OBJECT.store(page.into_raw().0, Ordering::Release);
        #[cfg(not(feature = "vpn-boot-data"))]
        {
            let len = sys::memory_info(&view::<Memory>(BOOT))?.size as usize;
            // SAFETY: the boot image remains mapped read-only for init's lifetime.
            let bytes = unsafe { core::slice::from_raw_parts(crate::IMAGE as *const u8, len) };
            let image = bootimg::BootImage::parse(bytes).map_err(|_| Error::InvalidArgs)?;
            let file = image
                .files()
                .find(|f| f.name == proto_init::VPN_CONFIG)
                .ok_or(Error::InvalidArgs)?;
            // The file of the image holds no `identity boot` line init reads: a TPM key is used
            // when there is one, and a failed identity leaves the tunnel off.
            if identity_apply(false) {
                vpn_write(Some(file.data), proto_init::VPN_READY)?;
            } else {
                vpn_write(None, proto_init::VPN_FAILED)?;
            }
            rt::println!("init: retained public VPN snapshot");
        }
    }
    Ok(Handle::<Memory>::borrowed(abi::Handle(
        VPN_OBJECT.load(Ordering::Acquire),
    )))
}

/// Writes `data` (when there is some) and then the state into the snapshot page, through a
/// window of the worker that is unmapped again.
#[cfg(feature = "vpn-public")]
fn vpn_write(data: Option<&[u8]>, state: u32) -> Result<(), Error> {
    use core::sync::atomic::AtomicU32;
    use proto_init::{VPN_PUBLIC, public_fill};
    let size = VPN_PUBLIC as u64;
    let writer = Handle::<Memory>::borrowed(abi::Handle(VPN_WRITER.load(Ordering::Acquire)));
    let own = view::<Process>(OWN);
    sys::mem_map(&own, &writer, 0, size, LOADER_WINDOW, Access::ReadWrite)?;
    // SAFETY: this worker's window is the page's only writable mapping.
    let page = unsafe { &mut *(LOADER_WINDOW as *mut [u8; VPN_PUBLIC]) };
    let filled = data.map_or(Ok(()), |d| {
        public_fill(page, d).map_err(|_| Error::InvalidArgs)
    });
    // The state is the last store and has Release order: a reader that sees it sees the data.
    // SAFETY: the page is aligned and mapped.
    unsafe { &*(LOADER_WINDOW as *const AtomicU32) }.store(
        if filled.is_ok() {
            state
        } else {
            proto_init::VPN_FAILED
        },
        Ordering::Release,
    );
    // SAFETY: the window above is the one this unmaps.
    unsafe { sys::mem_unmap(&own, LOADER_WINDOW, size) }?;
    filled
}

#[cfg(feature = "vpn-public")]
fn public_reader(process: &Handle<Process>) -> Result<[u8; 4], Error> {
    use proto_init::{VPN_ADDRESS, VPN_PUBLIC};
    let size = VPN_PUBLIC as u64;
    let page = vpn_object()?;
    let access = if cfg!(feature = "break-vpn-snapshot-writable") {
        Access::ReadWrite
    } else {
        Access::Read
    };
    loader::map_narrowed(process, &page, 0, size, VPN_ADDRESS, access)?;
    // SAFETY: this instance has yet to run: no one else maps the page.
    let protect = unsafe { sys::mem_protect(process, VPN_ADDRESS, size, Access::ReadWrite) };
    if !cfg!(feature = "break-vpn-snapshot-writable") && protect != Err(Error::AccessDenied) {
        return Err(Error::AccessDenied);
    }
    key_reader(process)?;
    // The length is in the page; the argument stays for the layout of the start data.
    Ok([0; 4])
}

/// The key page of this boot (`proto_init::KeyPage`), the same object for every instance of `wgd`
/// of the boot, mapped for reading and writing: the first instance writes the key of a boot that
/// has none from the TPM, and every later one reads it.
#[cfg(feature = "vpn-public")]
fn key_reader(process: &Handle<Process>) -> Result<(), Error> {
    use proto_init::{KEY_DRAW, KEY_READY, VPN_KEY_ADDRESS, VPN_PAGE};
    let raw = KEY_OBJECT.load(Ordering::Acquire);
    if raw == 0 {
        return Err(Error::InvalidArgs);
    }
    if cfg!(feature = "break-vpn-fresh-key") {
        // The break: every instance starts on a key of its own.
        with_key_page(|page| {
            if page.state() == KEY_READY {
                page.wipe_key();
                page.decide(KEY_DRAW);
            }
        })?;
    }
    let page = Handle::<Memory>::borrowed(abi::Handle(raw));
    loader::map_narrowed(
        process,
        &page,
        0,
        VPN_PAGE as u64,
        VPN_KEY_ADDRESS,
        Access::ReadWrite,
    )
}

/// The key object of the boot: made by `identity_start` before the worker runs, and kept for the
/// whole boot, because a restarted `wgd` needs the same key. Zero for none.
#[cfg(feature = "vpn-public")]
static KEY_OBJECT: AtomicU64 = AtomicU64::new(0);

/// What init saw in the identity page, from `identity_start`: the kind and the code.
static ID_KIND: AtomicU32 = AtomicU32::new(0);
static ID_CODE: AtomicU32 = AtomicU32::new(0);

/// Where init maps the identity page (the one read of its life) and the key page (before the
/// worker runs).
const IDENTITY_WINDOW: usize = 0x65_0000_0000;
#[cfg(feature = "vpn-public")]
const KEY_WINDOW: usize = 0x66_0000_0000;

/// The first thing init does with the identity of the server: reads the page of
/// `abi::INIT_IDENTITY` once, state word first (`init::identity::take`: copy, TAKEN, barrier,
/// wipe), closes the page, and keeps the 32 bytes for the tunnel service in the key page when the
/// image has one (`vpn-public`); every other image wipes them as the function returns. The
/// worker runs after it, so the windows are init's main thread's own. The bounded work of a
/// map, 32 bytes and an unmap. Nothing here prints a byte of the key.
pub fn identity_start(own: &Handle<Process>, page: Handle<Memory>) {
    use init::identity::{Key, Page, Seen, take};
    let mut key = Key::new();
    let seen = if sys::mem_map(own, &page, 0, PAGE, IDENTITY_WINDOW, Access::ReadWrite).is_ok() {
        // SAFETY: the window maps the identity page, which init alone holds, aligned to a page.
        let seen = take(unsafe { &mut *(IDENTITY_WINDOW as *mut Page) }, &mut key);
        // SAFETY: the window above, no borrow of it is left.
        let _ = unsafe { sys::mem_unmap(own, IDENTITY_WINDOW, PAGE) };
        seen
    } else {
        Seen::Unknown(u32::MAX)
    };
    // The page is closed whatever happened: init reads it once.
    drop(page);
    let (kind, code) = match seen {
        Seen::Ready => (1, 0),
        Seen::None => (2, 0),
        Seen::Failed(code) => (3, code),
        Seen::Taken => (4, 0),
        Seen::Unknown(state) => (5, state),
    };
    ID_CODE.store(code, Ordering::Relaxed);
    ID_KIND.store(kind, Ordering::Release);
    #[cfg(feature = "vpn-public")]
    keep_key(own, seen, &key);
}

/// What `identity_start` saw.
#[cfg(feature = "vpn-public")]
fn identity_seen() -> init::identity::Seen {
    use init::identity::Seen;
    let code = ID_CODE.load(Ordering::Relaxed);
    match ID_KIND.load(Ordering::Acquire) {
        1 => Seen::Ready,
        2 => Seen::None,
        3 => Seen::Failed(code),
        4 => Seen::Taken,
        _ => Seen::Unknown(code),
    }
}

/// Makes the key object and puts the key in it (the state stays pending until `identity_apply`).
#[cfg(feature = "vpn-public")]
fn keep_key(own: &Handle<Process>, seen: init::identity::Seen, key: &init::identity::Key) {
    use proto_init::{KeyPage, VPN_PAGE};
    let Ok(object) = sys::mem_create(VPN_PAGE as u64) else {
        rt::println!("vpn: init has no memory for the server key");
        return;
    };
    if sys::mem_map(
        own,
        &object,
        0,
        VPN_PAGE as u64,
        KEY_WINDOW,
        Access::ReadWrite,
    )
    .is_err()
    {
        rt::println!("vpn: init cannot map the page of the server key");
        return;
    }
    if seen == init::identity::Seen::Ready {
        // SAFETY: the window maps the fresh page (zeros, so state pending), aligned to a page.
        unsafe { &mut *(KEY_WINDOW as *mut KeyPage) }.set_key(key.bytes());
    }
    // SAFETY: the window above, no borrow of it is left.
    let _ = unsafe { sys::mem_unmap(own, KEY_WINDOW, VPN_PAGE as u64) };
    KEY_OBJECT.store(object.into_raw().0, Ordering::Release);
}

/// Runs `f` over the key page through the worker's window.
#[cfg(feature = "vpn-public")]
fn with_key_page(f: impl FnOnce(&mut proto_init::KeyPage)) -> Result<(), Error> {
    use proto_init::{KeyPage, VPN_PAGE};
    let raw = KEY_OBJECT.load(Ordering::Acquire);
    if raw == 0 {
        return Err(Error::InvalidArgs);
    }
    let object = Handle::<Memory>::borrowed(abi::Handle(raw));
    let own = view::<Process>(OWN);
    let size = VPN_PAGE as u64;
    sys::mem_map(&own, &object, 0, size, LOADER_WINDOW, Access::ReadWrite)?;
    // SAFETY: the worker's window maps the key page; wgd does not look at it before the snapshot
    // says ready, and init decides before that.
    f(unsafe { &mut *(LOADER_WINDOW as *mut KeyPage) });
    // SAFETY: the window above.
    unsafe { sys::mem_unmap(&own, LOADER_WINDOW, size) }
}

/// The decision about the key, once the user data are known: the plan of `init::identity::decide`
/// for what the identity page held and the line `identity boot`, applied to the key page, and its
/// line said. False when there is no key and so no tunnel.
#[cfg(feature = "vpn-public")]
fn identity_apply(identity_boot: bool) -> bool {
    use init::identity::{Use, decide};
    use proto_init::{KEY_DRAW, KEY_NONE, KEY_READY};
    let plan = decide(identity_seen(), identity_boot);
    let applied = with_key_page(|page| match plan.key {
        Use::Tpm => page.decide(KEY_READY),
        Use::Draw => {
            page.wipe_key();
            page.decide(KEY_DRAW);
        }
        Use::Nothing => {
            page.wipe_key();
            page.decide(KEY_NONE);
        }
    });
    if applied.is_err() {
        rt::println!("vpn: no tunnel: init cannot use the page of the server key");
        return false;
    }
    rt::println!("vpn: {}", plan.line);
    plan.key != Use::Nothing
}

/// No tunnel starts: the key is wiped and the page says there is none.
#[cfg(feature = "vpn-boot-data")]
fn key_discard() {
    let _ = with_key_page(|page| {
        page.wipe_key();
        page.decide(proto_init::KEY_NONE);
    });
}

#[cfg(all(feature = "table-vpn", not(feature = "vpn-public")))]
fn vpn_config(giver: &mut Giver) -> Result<(), Error> {
    let size = sys::memory_info(&view::<Memory>(BOOT))?.size as usize;
    // SAFETY: programs() mapped this image read-only for init's lifetime.
    let bytes = unsafe { core::slice::from_raw_parts(crate::IMAGE as *const u8, size) };
    let image = bootimg::BootImage::parse(bytes).map_err(|_| Error::InvalidArgs)?;
    let file = image
        .files()
        .find(|f| f.name == proto_init::VPN_CONFIG)
        .ok_or(Error::InvalidArgs)?;
    let page = sys::mem_create(proto_init::VPN_PAGE as u64)?;
    let own = view::<Process>(OWN);
    // The loader has finished and this worker exclusively owns its window.
    sys::mem_map(
        &own,
        &page,
        0,
        proto_init::VPN_PAGE as u64,
        LOADER_WINDOW,
        Access::ReadWrite,
    )?;
    // SAFETY: the fresh page has one mapping and no handles have been shared.
    let copied = unsafe {
        proto_init::vpn_snapshot(
            &mut *(LOADER_WINDOW as *mut [u8; proto_init::VPN_PAGE]),
            file.data,
        )
    };
    // SAFETY: the temporary borrow ended before unmapping.
    unsafe { sys::mem_unmap(&own, LOADER_WINDOW, proto_init::VPN_PAGE as u64) }?;
    copied.map_err(|_| Error::InvalidArgs)?;
    let read = sys::handle_duplicate(&page, Rights::MAP_READ | Rights::TRANSFER)?;
    giver
        .give(proto_init::VPN_CONFIG, read.erase())
        .map_err(|_| Error::LimitReached)
}

/// The start data of an instance of `record` besides its process and
/// thread (spec 13.3): the copies of the system resource of `resources`;
/// a copy of each of its DMA objects, made here (`dma`), under its name;
/// the boot image, read-only, for the process service, the RAM file
/// service, the clock service and the package service (BOOT_IMAGE); the
/// page of the boot seed for the entropy service (SEED); and
/// the arguments (`set_args`) with the physical address of each DMA
/// object, 8 bytes little-endian, before the record's; and the time budgets
/// of the record (`budgets`). Returns init's own
/// handles to the DMA objects.
fn start_data(
    record: &Record,
    cpus: u64,
    instance: u32,
    spawned: &mut Spawned,
) -> Result<(Kept, Option<Handle<MsiDevice>>, PinHolders), Error> {
    let resource = view::<Resource>(RESOURCE);
    resources(record, &mut spawned.giver, &resource)?;
    #[cfg(feature = "uart-mirror")]
    if (record.name, record.program) == ("uart", "uart") {
        use trace::mirror::{AT, SIZE};
        // The loader worker serializes writer starts. Init retains the object.
        if MIRROR.load(Ordering::Relaxed) == 0 {
            MIRROR.store(sys::mem_create(SIZE)?.into_raw().0, Ordering::Release);
        }
        let page = Handle::<Memory>::borrowed(abi::Handle(MIRROR.load(Ordering::Relaxed)));
        loader::map_narrowed(&spawned.process, &page, 0, SIZE, AT, Access::ReadWrite)?;
    }
    #[cfg(feature = "mirror-probe")]
    if (record.name, record.program) == ("shell", "shell") {
        mirror_reader(&spawned.process)?;
    }
    #[cfg(feature = "live-ring")]
    if (record.name, record.program) == ("net", "netd") {
        use trace::live::{AT, SIZE};
        if LIVE_PAGE.load(Ordering::Relaxed) == 0 {
            LIVE_PAGE.store(sys::mem_create(SIZE)?.into_raw().0, Ordering::Release);
        }
        let page = Handle::<Memory>::borrowed(abi::Handle(LIVE_PAGE.load(Ordering::Relaxed)));
        loader::map_narrowed(&spawned.process, &page, 0, SIZE, AT, Access::ReadWrite)?;
    }
    #[cfg(feature = "timeline")]
    if let Some(role) = record.timeline {
        // The worker is the sole creator. Init pins both objects across
        // restarts. The reader writes the program gate. Any KSTATS
        // holder can move the independent kernel deadline.
        static OBJECTS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
        let reader = role == table::TimelineRole::Reader;
        for (i, (name, size)) in [("tl-ring", trace::timeline::BYTES), ("tl-gate", 4096)]
            .into_iter()
            .enumerate()
        {
            let raw = &OBJECTS[i];
            if raw.load(Ordering::Relaxed) == 0 {
                raw.store(sys::mem_create(size)?.into_raw().0, Ordering::Relaxed);
            }
            let memory = Handle::<Memory>::borrowed(abi::Handle(raw.load(Ordering::Relaxed)));
            let mut rights = Rights::MAP_READ | Rights::TRANSFER;
            if reader == (i == 1) {
                rights = rights | Rights::MAP_WRITE;
            }
            let copy = sys::handle_duplicate(&memory, rights)?;
            spawned
                .giver
                .give(name, copy.erase())
                .map_err(|_| Error::InvalidArgs)?;
        }
    }
    budgets(record, cpus, &mut spawned.giver, &resource)?;
    if record.name == PROCESS_SERVICE {
        budgets_reader(&spawned.process);
    }
    #[cfg(all(feature = "table-vpn", not(feature = "vpn-public")))]
    if record.name == table::net::WGD.name {
        vpn_config(&mut spawned.giver)?;
    }
    if record.name == PROCESS_SERVICE
        || record.name == RAM_SERVICE
        || record.name == CLOCK_SERVICE
        || record.name == PACKAGE_SERVICE
    {
        let image =
            sys::handle_duplicate(&view::<Memory>(BOOT), Rights::MAP_READ | Rights::TRANSFER)?;
        // The checks of the table keep the name apart from the others.
        let _ = spawned.giver.give(BOOT_IMAGE, image.erase());
    }
    if record.name == ENTROPY_SERVICE && HANDLES[SEED_PAGE].load(Ordering::Relaxed) != 0 {
        let rights = Rights::MAP_READ | Rights::MAP_WRITE | Rights::TRANSFER;
        let page = sys::handle_duplicate(&view::<Memory>(SEED_PAGE), rights)?;
        // The checks of the table keep the name apart from the others.
        let _ = spawned.giver.give(SEED, page.erase());
    }
    let mut own = [0; OWN_ARGS_MAX];
    let mut kept: Kept = [const { None }; MAX_DMA];
    for (i, d) in record.dma.iter().enumerate() {
        let (object, pa) = sys::mem_create_contiguous(d.size, d.uncached, &resource)?;
        let mut rights = Rights::MAP_READ | Rights::MAP_WRITE | Rights::TRANSFER;
        if d.duplicate {
            rights = rights | Rights::DUPLICATE;
        }
        let copy = sys::handle_duplicate(&object, rights)?;
        // The checks of the table keep the names apart from the others of
        // the start data, MAX_DMA keeps them within its room, and
        // START_DATA_MAX keeps all of them within the giver's.
        let _ = spawned.giver.give(d.name, copy.erase());
        own[8 * i..8 * i + 8].copy_from_slice(&pa.to_le_bytes());
        if i == 0 && init::device::keeps_cache_debt(record) {
            seed_cache_debt(record, &object)?;
        }
        kept[i] = Some(object);
    }
    let msi = write_combined(record, &mut spawned.giver, &resource)?;
    let holders = pin_holders(record, &mut spawned.giver, &resource)?;
    msix_windows(record, &mut spawned.giver, &resource);
    framebuffer_window(record, &mut spawned.giver, &resource);
    // The RAM file service has no DMA: its extra arguments are the mount of the data volume.
    // The process service has the line of the roots its table registers (`table::roots_mask`).
    let mut roots = [0; proto_init::ROOTS_LINE_MAX];
    #[cfg(feature = "vpn-public")]
    let vpn;
    let first = match table::first_args(table::table(), record.name) {
        #[cfg(feature = "vpn-public")]
        _ if record.name == table::net::WGD.name => {
            vpn = public_reader(&spawned.process)?;
            &vpn[..]
        }
        mount if !mount.is_empty() && record.dma.is_empty() => mount,
        _ if record.name == PROCESS_SERVICE => {
            let len = proto_init::write_roots(table::roots_mask(table::table()), &mut roots);
            &roots[..len]
        }
        _ => &own[..8 * record.dma.len()],
    };
    set_args(record, instance, &mut spawned.giver, first)?;
    Ok((kept, msi, holders))
}

/// The pin holders of `record` (`Record::pin_holders`), which init makes here
/// and keeps for the instance: a copy of each with MANAGE and TRANSFER goes in
/// the start data under its name.
fn pin_holders(
    record: &Record,
    giver: &mut Giver,
    resource: &Handle<Resource>,
) -> Result<PinHolders, Error> {
    let mut held = PinHolders::new();
    for (at, name) in PIN_HOLDER_NAMES
        .iter()
        .take(record.pin_holders.into())
        .enumerate()
    {
        let holder = sys::pin_holder_create(resource)?;
        let copy = sys::handle_duplicate(&holder, Rights::MANAGE | Rights::TRANSFER)?;
        // The checks of the table keep the names apart from the others of
        // the start data and within the giver's room.
        let _ = giver.give(name, copy.erase());
        held.put(at, holder);
    }
    Ok(held)
}

/// The windows of `record` that map write-combined (`Window::write_combine`) in the start data,
/// each under its name with MAP_READ, MAP_WRITE and TRANSFER, and the MSI device of the function
/// of its first event binding, which init makes here and keeps for the instance (`Instance::msi`):
/// a copy with MANAGE and TRANSFER goes under the name `msi` (kernel decision llq, 2026-12-18).
/// The service pins the memory its device reads under it, and init gives the pins back once the
/// device stopped (`stop`). Returns init's device, None for a record without such a window. On a
/// machine without MSI (`msi_device`) the instance gets neither the windows nor the device, and
/// the service runs without them. The check of the table keeps the names within the room of the
/// giver.
fn write_combined(
    record: &Record,
    giver: &mut Giver,
    resource: &Handle<Resource>,
) -> Result<Option<Handle<MsiDevice>>, Error> {
    if !table::gives_msi(record) {
        return Ok(None);
    }
    let Some((rid, _)) = record.bindings.iter().find_map(|b| b.event()) else {
        return Ok(None);
    };
    // The device of an instance that just went is gone once its cleanup ran: a try or two.
    let mut made = msi_device(record, resource, rid);
    for _ in 0..MSI_TRIES {
        if !matches!(made, Err(Error::BadState)) {
            break;
        }
        let _ = sys::yield_now();
        made = msi_device(record, resource, rid);
    }
    let Some(device) = made? else {
        return Ok(None);
    };
    for w in record.windows.iter().filter(|w| w.write_combine) {
        let window = sys::device_window_create(resource, w.base, w.len, abi::WINDOW_WRITE_COMBINE)?;
        let rights = Rights::MAP_READ | Rights::MAP_WRITE | Rights::TRANSFER;
        let only = sys::handle_duplicate(&window, rights)?;
        drop(window);
        let _ = giver.give(w.name, only.erase());
    }
    // The service narrows its copy to MANAGE alone (it needs DUPLICATE for that, and drops the
    // copy it was given).
    let copy = sys::handle_duplicate(
        &device,
        Rights::MANAGE | Rights::TRANSFER | Rights::DUPLICATE,
    )?;
    let _ = giver.give(table::MSI, copy.erase());
    Ok(Some(device))
}

/// The windows of `record` over an MSI-X table and its pending bit array, made with `resource`
/// from the places the walk at the start kept, and given under their names. A window the kernel
/// refuses costs one line: the service finds no window over the table and polls.
fn msix_windows(record: &Record, giver: &mut Giver, resource: &Handle<Resource>) {
    for w in record.windows {
        if w.write_combine || !table::is_start_window(w) {
            continue;
        }
        let made = sys::device_window_create(resource, w.base, w.len, 0).and_then(|window| {
            let rights = Rights::MAP_READ | Rights::MAP_WRITE | Rights::TRANSFER;
            let only = sys::handle_duplicate(&window, rights)?;
            let _ = giver.give(w.name, only.erase());
            Ok(())
        });
        if let Err(e) = made {
            rt::println!("init: {} {}: no window: {e:?}", record.name, w.name);
        }
    }
}

/// The window of `record` over the frame buffer (`At::Framebuffer`), write-combined, under its
/// name, when the device tree named one (`set_framebuffer`). A window the kernel refuses costs
/// one line: the service finds no window and goes without the screen.
fn framebuffer_window(record: &Record, giver: &mut Giver, resource: &Handle<Resource>) {
    let Handoff::Buffer { base, layout } = framebuffer_handoff() else {
        return;
    };
    for w in record.windows.iter().filter(|w| w.at == At::Framebuffer) {
        let len = framebuffer::window_len(&layout);
        let made = sys::device_window_create(resource, base, len, abi::WINDOW_WRITE_COMBINE)
            .and_then(|window| {
                let rights = Rights::MAP_READ | Rights::MAP_WRITE | Rights::TRANSFER;
                let only = sys::handle_duplicate(&window, rights)?;
                let _ = giver.give(w.name, only.erase());
                Ok(())
            });
        if let Err(e) = made {
            rt::println!("init: {} {}: no window: {e:?}", record.name, w.name);
        }
    }
}

/// The MSI device of the function `rid` of `record`, for the events the record binds there. None
/// when the kernel has no message interrupts for the whole machine (`sys::msi_present`): the
/// service then gets no binding of an event and polls. Every other refusal of msi_create, an
/// INVALID_ARGS on a machine with MSI among them, is the error.
pub fn msi_device(
    record: &Record,
    resource: &Handle<Resource>,
    rid: u32,
) -> Result<Option<Handle<MsiDevice>>, Error> {
    match sys::msi_create(resource, rid, table::msi_events(record, rid)) {
        Err(Error::InvalidArgs) if !sys::msi_present(resource)? => Ok(None),
        made => made.map(Some),
    }
}

/// The tries `write_combined` makes at the MSI device while the one of the instance before it
/// has not gone yet.
const MSI_TRIES: u32 = 1_000;

/// The time budgets of `record` for an instance on the CPUs `cpus`, made with
/// `resource` (the right BUDGET is init's alone) and given under their names:
/// the budgets whose CPU is not in the mask of the instance are left out, since
/// the instance has no thread there for them. The instance binds each to a
/// thread of its own; a budget it never binds does nothing, and ends with it.
fn budgets(
    record: &Record,
    cpus: u64,
    giver: &mut Giver,
    resource: &Handle<Resource>,
) -> Result<(), Error> {
    let place = table::table().iter().position(|r| r.name == record.name);
    for (index, b) in record.budgets.iter().enumerate() {
        // The console driver's budget stands on the CPU its thread does (`table::budget_cpu`).
        let b = &table::Budget {
            cpu: table::budget_cpu(record.log, cpus, b.cpu),
            ..*b
        };
        if cpus >> b.cpu & 1 == 0 {
            continue;
        }
        let budget = match place.filter(|_| overrun::reports(record.name)) {
            Some(place) => noticed(resource, overrun::label(place, index), b)?,
            None => {
                let budget = sys::budget_create(resource, u32::from(b.cpu), b.c_ns, b.t_ns, b.low)?;
                // The lines of a silence tell this budget too.
                if let Some(place) = place {
                    keep_copy(place * table::START_DATA_MAX + index, &budget);
                }
                budget
            }
        };
        #[cfg(any(
            feature = "table-service-budget",
            feature = "table-service-budget-core"
        ))]
        observed::keep(record.name, index, &budget);
        // The checks of the table keep the names apart from the others of the
        // start data, and START_DATA_MAX keeps all of them within the giver's.
        // A budget the service cannot take is an error: the record would start unbudgeted.
        giver
            .give(b.name, budget.erase())
            .map_err(|_| Error::InvalidArgs)?;
    }
    #[cfg(any(
        feature = "table-service-budget",
        feature = "table-service-budget-core"
    ))]
    observed::give(record.name, giver);
    Ok(())
}

/// The time budgets of a POSIX record in its start data (serve.rs, `posix_instance`), on the CPUs
/// of its mask: a program that binds one to its own thread takes it from the start data. Only
/// `traced` (the build with `trace`) and `cwrelay` have a budget among the POSIX records.
pub fn posix_budgets(
    record: &Record,
    giver: &mut Giver,
    resource: &Handle<Resource>,
) -> Result<(), Error> {
    budgets(record, cpus_of(record), giver, resource)
}

/// The image of the probe of the service budgets (feature `table-service-budget`): the probe
/// reads the ticks each service's `serve` budget has charged (`BudgetInfo::ran`), so init gives
/// it a copy of each, with no right but TRANSFER (enough for `object_info`), under the names
/// `ran-ramfs`, `ran-pipe` and `ran-tty`, and the same for the counting budget of the console
/// driver's stub, `ran-uart`. The image of the process, clock and entropy services
/// (`table-service-budget-core`) gives `ran-posix`, `ran-clock` and `ran-entropy`. It gets init's own process as well, with TRANSFER alone, under the
/// name `ran-init`: the probe reads the time init's threads ran (PROCESS_TIME, which needs no
/// right). The services start before the probe, in the order of the table.
#[cfg(any(
    feature = "table-service-budget",
    feature = "table-service-budget-core"
))]
mod observed {
    use super::{AtomicU64, Budget, Giver, Handle, OWN, Ordering, Process, Rights, sys, view};

    #[cfg(feature = "table-service-budget")]
    const SERVICES: &[&str] = &["ramfs", "pipe", "tty", "uart"];
    #[cfg(feature = "table-service-budget")]
    const NAMES: &[&str] = &["ran-ramfs", "ran-pipe", "ran-tty", "ran-uart"];
    const PROBE: &str = "ramfs-probe";
    #[cfg(feature = "table-service-budget-core")]
    const SERVICES: &[&str] = &["posix", "clock", "entropy"];
    #[cfg(feature = "table-service-budget-core")]
    const NAMES: &[&str] = &["ran-posix", "ran-clock", "ran-entropy"];
    static KEPT: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

    /// Keeps a copy of the first budget of the service `record`, as the instance gets it.
    pub fn keep(record: &str, index: usize, budget: &Handle<Budget>) {
        let Some(at) = SERVICES.iter().position(|s| *s == record) else {
            return;
        };
        if index != 0 {
            return;
        }
        if let Ok(copy) = sys::handle_duplicate(budget, Rights::TRANSFER | Rights::DUPLICATE) {
            let old = KEPT[at].swap(copy.into_raw().0, Ordering::AcqRel);
            if old != 0 {
                drop(Handle::<Budget>::from_raw(abi::Handle(old)));
            }
        }
    }

    /// Gives the probe its copies.
    pub fn give(record: &str, giver: &mut Giver) {
        if record != PROBE {
            return;
        }
        for (name, kept) in NAMES.iter().zip(&KEPT) {
            let raw = kept.load(Ordering::Acquire);
            if raw == 0 {
                continue;
            }
            let budget = Handle::<Budget>::borrowed(abi::Handle(raw));
            if let Ok(copy) = sys::handle_duplicate(&budget, Rights::TRANSFER) {
                let _ = giver.give(name, copy.erase());
            }
        }
        if let Ok(copy) = sys::handle_duplicate(&*view::<Process>(OWN), Rights::TRANSFER) {
            let _ = giver.give("ran-init", copy.erase());
        }
    }
}

/// Init's own copies of the budgets it made with a place for overruns, by
/// the place of the count (init::overrun): a copy with no rights, enough for
/// `object_info`, which the main thread reads once for each line it writes
/// (`kernel_overruns`). The worker replaces the copy when an instance of the
/// record restarts, and closes the old one.
static KEPT: [AtomicU64; init::overrun::SLOTS] =
    [const { AtomicU64::new(0) }; init::overrun::SLOTS];

/// Keeps a copy of `budget` at `at` of `KEPT`, and lets go of the one of an instance before.
/// A copy that cannot be made leaves the lines without the kernel's count.
fn keep_copy(at: usize, budget: &Handle<Budget>) {
    if let (Ok(copy), Some(kept)) = (sys::handle_duplicate(budget, Rights::NONE), KEPT.get(at)) {
        let old = kept.swap(copy.into_raw().0, Ordering::AcqRel);
        if old != 0 {
            drop(Handle::<Budget>::from_raw(abi::Handle(old)));
        }
    }
}

/// What the kernel says of the latest budget of the record at `place` under its budget `index`,
/// when init has it. A copy that the worker closes at that moment gives an error and None.
pub fn kernel_budget(place: usize, index: usize) -> Option<abi::BudgetInfo> {
    let raw = KEPT.get(place * table::START_DATA_MAX + index)?;
    let raw = raw.load(Ordering::Acquire);
    if raw == 0 {
        return None;
    }
    let budget = Handle::<Budget>::borrowed(abi::Handle(raw));
    sys::budget_info(&budget).ok()
}

/// The overruns the kernel counts for the latest budget of the record at
/// `place` under its budget `index`, when init has it.
pub fn kernel_overruns(place: usize, index: usize) -> Option<u64> {
    kernel_budget(place, index).map(|info| info.overruns)
}

/// The budget `b` made with a place for the notifications of its overruns on
/// init's channel, under `label` (init::overrun): the main thread counts
/// them and writes the journal's lines. The copy of the channel that gives
/// the label goes right after the call; the budget holds the place itself.
fn noticed(
    resource: &Handle<Resource>,
    label: u64,
    b: &table::Budget,
) -> Result<Handle<Budget>, Error> {
    let channel = view::<Channel>(CHANNEL);
    let notice = sys::handle_label(&channel, Rights::NOTIFY, label, b.low)?;
    let budget =
        sys::budget_create_with_notice(resource, u32::from(b.cpu), b.c_ns, b.t_ns, b.low, &notice)?;
    if let Some((place, index)) = overrun::decode(label) {
        keep_copy(place * table::START_DATA_MAX + index, &budget);
    }
    Ok(budget)
}

/// Copies of `resource`, the system resource, in `giver` for `record`:
/// with DEBUG and TRANSFER under the name `console`, with KSTATS and
/// TRANSFER under `log` and `trace`, when the record has them. The main
/// thread makes them for a POSIX process (serve.rs), the worker for the
/// others.
pub fn resources(
    record: &Record,
    giver: &mut Giver,
    resource: &Handle<Resource>,
) -> Result<(), Error> {
    for (wanted, name, right) in [
        (record.console, "console", Rights::DEBUG),
        (record.log, "log", Rights::KSTATS),
        (record.trace, "trace", Rights::KSTATS),
    ] {
        if wanted {
            // The process service gives the programs its loaders start a
            // console of their own (5c): its copy may be copied.
            let copy_right = if name == "console" && record.name == PROCESS_SERVICE {
                Rights::DUPLICATE
            } else {
                Rights::NONE
            };
            let copy = sys::handle_duplicate(resource, right | Rights::TRANSFER | copy_right)?;
            // The names of the start data fit the giver (NAMES_MAX).
            let _ = giver.give(name, copy.erase());
        }
    }
    Ok(())
}

/// The Ethernet address of each record with a `mac_alias`, by its place in the table, in the
/// low 6 bytes; 0 for none. `set_addresses` writes them once, before the worker starts.
static ADDRESSES: [AtomicU64; MAX_RECORDS] = [const { AtomicU64::new(0) }; MAX_RECORDS];

pub fn set_address(place: usize, address: [u8; ADDRESS_LEN]) {
    let mut word = [0; 8];
    word[..ADDRESS_LEN].copy_from_slice(&address);
    ADDRESSES[place].store(u64::from_le_bytes(word), Ordering::Release);
}

/// What the device tree said of the frame buffer, as `textscreen::handoff` writes it; zeros,
/// which read as nothing, until `set_framebuffer`. Written once, before the worker starts.
static FRAMEBUFFER: [AtomicU64; HANDOFF_LEN / 8] = [const { AtomicU64::new(0) }; HANDOFF_LEN / 8];

pub fn set_framebuffer(handoff: Handoff) {
    for (to, from) in FRAMEBUFFER
        .iter()
        .zip(handoff.to_bytes().as_chunks::<8>().0)
    {
        to.store(u64::from_le_bytes(*from), Ordering::Release);
    }
}

fn framebuffer_handoff() -> Handoff {
    let mut bytes = [0; HANDOFF_LEN];
    for (to, from) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(&FRAMEBUFFER) {
        *to = from.load(Ordering::Acquire).to_le_bytes();
    }
    Handoff::from_bytes(&bytes).unwrap_or(Handoff::None(Refusal::Tree))
}

/// Whether the device tree names a D0 (`die::d0`); written once, before the worker starts.
static D0: AtomicBool = AtomicBool::new(false);

pub fn set_d0(d0: bool) {
    D0.store(d0, Ordering::Release);
}

/// The line of the public key of the user (`ssh_key`), for the records that ask for it.
/// `set_key` writes it once, before the worker starts, and `KEY_SET` publishes it.
static KEY: [AtomicU8; ssh_key::LINE_LEN] = [const { AtomicU8::new(0) }; ssh_key::LINE_LEN];
static KEY_SET: AtomicBool = AtomicBool::new(false);

pub fn set_key(line: &[u8; ssh_key::LINE_LEN]) {
    for (to, &byte) in KEY.iter().zip(line) {
        to.store(byte, Ordering::Relaxed);
    }
    KEY_SET.store(true, Ordering::Release);
}

/// The arguments of `record` in `giver`: ServiceArgs with the heartbeat
/// and watchdog of a service (0 for a client), the `instance` (the count of
/// restarts of the record) and the own arguments, `first`, then the
/// record's, then the Ethernet address of a record with a `mac_alias`, the key of a record
/// with `ssh_key` and what the tree said of the frame buffer for one with its window.
pub fn set_args(
    record: &Record,
    instance: u32,
    giver: &mut Giver,
    first: &[u8],
) -> Result<(), Error> {
    let mut own = [0; OWN_ARGS_MAX];
    // The checks of the table keep the own arguments within OWN_ARGS_MAX.
    let len = first.len() + record.args.len();
    own[..first.len()].copy_from_slice(first);
    own[first.len()..len].copy_from_slice(record.args);
    let mut end = len;
    // A disk service that looks for its volume is told whether init has a further function.
    if record.name == resolve::MOVING
        && table::find(table::table(), record.name.as_bytes()).is_some_and(resolve::has_next)
    {
        own[first.len()] |= resolve::MORE;
    }
    if record.mac_alias.is_some() {
        let place = table::find(table::table(), record.name.as_bytes());
        let word = place.map_or(0, |p| ADDRESSES[p].load(Ordering::Acquire));
        end += ADDRESS_LEN;
        own[len..end].copy_from_slice(&word.to_le_bytes()[..ADDRESS_LEN]);
    }
    if record.name == table::RADIO_SERVICE {
        own[end] = u8::from(D0.load(Ordering::Acquire));
        end += 1;
    }
    if record.ssh_key && KEY_SET.load(Ordering::Acquire) {
        for byte in &KEY {
            own[end] = byte.load(Ordering::Relaxed);
            end += 1;
        }
        // The zero byte that ends the argument: `own` is zeros.
        end += 1;
    }
    if record.windows.iter().any(|w| w.at == At::Framebuffer) {
        own[end..end + HANDOFF_LEN].copy_from_slice(&framebuffer_handoff().to_bytes());
        end += HANDOFF_LEN;
    }
    let watch = record.watch();
    let args = ServiceArgs {
        period_ns: watch.map_or(0, |w| w.period_ns),
        deadline_ns: watch.map_or(0, |w| w.deadline_ns),
        instance,
        phase_us: table::phase_us(crate::resolve::table(), record.name),
        own: &own[..end],
    };
    let mut w = Writer::new();
    args.write(&mut w).map_err(|_| Error::InvalidArgs)?;
    giver.set_args(w.as_bytes())
}

/// Reads of a register a stopping write wrote, at most, until it shows
/// the value written (Record::quiesce).
pub const SETTLE_READS: u32 = 1_000_000;

/// The records whose device did not stop, a bit each by place: their DMA
/// objects stay with init for good, and the main thread marks them broken
/// (`take_stuck`).
static STUCK: AtomicU64 = AtomicU64::new(0);

/// The records whose next disk service owes its client an error, a bit each by place
/// (`proto_init::cache_debt`). `load` seeds the word of the instance from it, `stop` sets it
/// again from the word the instance left, so it stands until a FLUSH was told.
static CACHE_DEBT: AtomicU64 = AtomicU64::new(0);

/// Where the worker maps the word of the cache debt.
const DEBT_WINDOW: usize = 0x6f_0000_0000;

/// The page of `object` that holds the word of the cache debt, for `use_word`; false when it
/// does not map.
fn with_debt_word(object: &Handle<Memory>, use_word: impl FnOnce(usize)) -> bool {
    let own = view::<Process>(OWN);
    let page = proto_init::cache_debt::AT as u64 & !(PAGE - 1);
    if sys::mem_map(&own, object, page, PAGE, DEBT_WINDOW, Access::ReadWrite).is_err() {
        return false;
    }
    let at = DEBT_WINDOW + (proto_init::cache_debt::AT as u64 - page) as usize;
    use_word(at);
    // SAFETY: only the worker maps and uses DEBT_WINDOW.
    let _ = unsafe { sys::mem_unmap(&own, DEBT_WINDOW, PAGE) };
    true
}

/// Sleeps 1 ms between two looks at a register, on a channel and a timer made at the first
/// call. With neither it returns at once.
fn pause_ms(sleeper: &mut Option<(Handle<Channel>, rt::wait::Waiter)>) {
    if sleeper.is_none() {
        *sleeper = sys::channel_create(WORKER_IDLE).ok().and_then(|channel| {
            let waiter = rt::wait::Waiter::new(&channel, 0, WORKER_IDLE).ok()?;
            Some((channel, waiter))
        });
    }
    if let Some((channel, waiter)) = sleeper {
        let deadline = rt::time::ticks_to_ns(rt::time::now()).saturating_add(1_000_000);
        let _ = waiter.receive_until(channel, deadline);
    }
}

/// The time the controller of `record` names for its shutdown, as the instance `gone` left it
/// beside its cache debt: 0 for another device, or when the instance ended before it asked.
fn named_shutdown_us(record: &Record, gone: &Instance) -> u32 {
    if !init::device::keeps_cache_debt(record) {
        return 0;
    }
    let Some(object) = gone.dma() else { return 0 };
    let mut named = 0;
    let at_word = proto_init::cache_debt::SHUTDOWN_US_AT - proto_init::cache_debt::AT;
    // SAFETY: the word lies in the page of the debt's word, which is mapped, and the instance
    // that wrote it ended.
    with_debt_word(object, |at| named = unsafe { mmio::read32(at + at_word) });
    if u64::from(named) * 1_000 > init::device::CONFIRM_NS {
        rt::println!(
            "init: {}: its shutdown may take {} ms, as the controller names it",
            record.name,
            named / 1_000
        );
    }
    named
}

/// Reads what the instance of the record at `place`, whose device stopped, left of the debt.
fn note_cache_debt(place: usize, record: &Record, gone: &Instance, skipped: bool) {
    if !init::device::keeps_cache_debt(record) {
        return;
    }
    let Some(object) = gone.dma() else { return };
    let mut word = 0;
    // SAFETY: the word is mapped, and the instance and its device no longer write it.
    let read = with_debt_word(object, |at| word = unsafe { mmio::read32(at) });
    // A word that cannot be read may owe.
    if !read || proto_init::cache_debt::carried(word, skipped) {
        CACHE_DEBT.fetch_or(1 << place, Ordering::AcqRel);
        rt::println!(
            "init: {}: answered writes may be gone; a next instance would report it",
            record.name
        );
    } else {
        CACHE_DEBT.fetch_and(!(1 << place), Ordering::AcqRel);
    }
}

/// Puts the debt of the record into the queues' object of the instance about to load.
fn seed_cache_debt(record: &Record, object: &Handle<Memory>) -> Result<(), Error> {
    let Some(place) = table::find(table::table(), record.name.as_bytes()) else {
        return Ok(());
    };
    if CACHE_DEBT.load(Ordering::Acquire) & (1 << place) == 0
        || cfg!(feature = "break-init-debt-dropped")
    {
        return Ok(());
    }
    // SAFETY: the word is mapped, and no instance runs yet.
    let seeded = with_debt_word(object, |at| unsafe {
        mmio::write32(at, proto_init::cache_debt::OWED)
    });
    if seeded { Ok(()) } else { Err(Error::NoMemory) }
}

/// Whether the device of the record at `place` did not stop at the last
/// teardown or kill; the mark goes.
pub fn take_stuck(place: usize) -> bool {
    STUCK.fetch_and(!(1 << place), Ordering::AcqRel) & (1 << place) != 0
}

/// The end of `gone`, an instance of the record at `place` (spec 2,
/// section 4): its device stops (`quiesce`), then its handles close,
/// init's to its DMA objects among them. A device that did not stop keeps
/// the objects: init forgets its handles, so their frames never go back
/// to the allocator while the device may still write them, and the record
/// is marked broken (`take_stuck`).
fn stop(place: usize, mut gone: Instance) {
    let record = &table::table()[place];
    let mut skipped = false;
    ask_other_drives(place);
    let named_us = named_shutdown_us(record, &gone);
    let mut stopped = init::device::stop_noting(record, &mut Hw { named_us }, &mut skipped);
    // The probe of a stop that does not confirm while the record looks for its function.
    if cfg!(feature = "probe-walk-stuck") && resolve::looking(place) {
        stopped = false;
    }
    if !record.quiesce.is_empty() || !record.release.is_empty() {
        let what = if stopped {
            "stopped and confirmed"
        } else {
            "did not stop, its DMA memory stays kept"
        };
        rt::println!("init: {} device {what}", record.name);
    }
    if stopped {
        #[cfg(feature = "dma-watch")]
        watch(record, &gone);
        // The memory of clients the dead service pinned goes back to the clients' owners only
        // now, with the device stopped (kernel decision llq, 2026-12-18).
        gone.unpin_all();
        note_cache_debt(place, record, &gone, skipped);
    } else {
        gone.keep_dma();
        STUCK.fetch_or(1 << place, Ordering::AcqRel);
    }
    gone.release();
}

/// When the stop of the system is over (`shutdown::Stop::ends`), `u64::MAX` while the system
/// does not stop: the main thread writes it, the worker's waits for devices stay inside it.
static STOP_ENDS: AtomicU64 = AtomicU64::new(u64::MAX);

/// The main thread says when the stop of the system is over.
pub fn stop_ends(at: u64) {
    STOP_ENDS.store(at, Ordering::Release);
}

/// The drives of the wave that stops, a bit each by place: those whose service still runs, and
/// those whose service ended and whose teardown has not been given. The main thread writes them.
static DRIVES_TO_END: AtomicU64 = AtomicU64::new(0);
static DRIVES_ENDED: AtomicU64 = AtomicU64::new(0);

/// The longest a teardown waits for the services of the other drives of its wave to end: above
/// `shutdown::DISK_STOP_NS`, at which the stop kills them.
const DRIVES_END_NS: u64 = 1_500_000_000;

/// The main thread says how the drives of the wave stand.
pub fn drives(to_end: u64, ended: u64) {
    DRIVES_ENDED.store(ended, Ordering::Release);
    DRIVES_TO_END.store(to_end, Ordering::Release);
}

/// In a stop of the system, before the teardown of the drive at `place`: once the services of
/// the other drives of the wave ended, each of those drives is asked for its shutdown
/// (`init::device::announce`), so that none spends its time behind this one.
fn ask_other_drives(place: usize) {
    if STOP_ENDS.load(Ordering::Acquire) == u64::MAX
        || !init::device::names_shutdown(&table::table()[place])
    {
        return;
    }
    let others = !(1u64 << place);
    let began = rt::time::ticks_to_ns(rt::time::now());
    let mut sleeper = None;
    while DRIVES_TO_END.load(Ordering::Acquire) & others != 0
        && rt::time::ticks_to_ns(rt::time::now()).saturating_sub(began) < DRIVES_END_NS
    {
        pause_ms(&mut sleeper);
    }
    let ended = DRIVES_ENDED.load(Ordering::Acquire) & others;
    for (other, record) in table::table().iter().enumerate() {
        if ended & (1 << other) != 0 && init::device::announce(record, &mut Hw { named_us: 0 }) {
            rt::println!("init: {} shutdown asked ahead of its teardown", record.name);
        }
    }
}

/// The register access of the worker (init::device::Regs): each access maps the
/// page of the record's window that holds the register at QUIESCE_WINDOW.
struct Hw {
    /// The time the controller of the record names for its shutdown, in microseconds
    /// (`proto_init::cache_debt::SHUTDOWN_US_AT`); 0 when it names none.
    named_us: u32,
}

impl init::device::Regs for Hw {
    fn write(&mut self, record: &Record, q: &Write) -> bool {
        let resource = view::<Resource>(RESOURCE);
        let own = view::<Process>(OWN);
        let Some(w) = record.windows.iter().find(|w| w.name == q.window) else {
            return false;
        };
        let page = q.offset & !(PAGE - 1);
        let Ok(window) = sys::device_window_create(&resource, w.base + page, PAGE, 0) else {
            return false;
        };
        if sys::mem_map(&own, &window, 0, PAGE, QUIESCE_WINDOW, Access::ReadWrite).is_err() {
            return false;
        }
        let at = QUIESCE_WINDOW + (q.offset - page) as usize;
        // SAFETY: the window maps the device's page at QUIESCE_WINDOW as
        // device memory, read and write; `at` is a register of q.bits bits
        // within it, aligned to them (the checks of the table).
        let settled = unsafe {
            if q.bits == 8 {
                mmio::write8(at, q.value as u8);
                (0..SETTLE_READS).any(|_| u32::from(mmio::read8(at)) & q.settled == q.value)
            } else {
                mmio::write32(at, q.value);
                q.settled == 0 || (0..SETTLE_READS).any(|_| mmio::read32(at) & q.settled == q.value)
            }
        };
        // SAFETY: only the worker maps and uses QUIESCE_WINDOW.
        let _ = unsafe { sys::mem_unmap(&own, QUIESCE_WINDOW, PAGE) };
        settled
    }

    /// Reads the register of `c` through a window of init's own at QUIESCE_WINDOW
    /// until it shows its state or its time is over
    /// (`init::device::wait_confirm`).
    fn confirmed(&mut self, record: &Record, c: Confirm) -> bool {
        let Some(w) = record.windows.iter().find(|w| w.name == c.window) else {
            return false;
        };
        let page = c.offset & !(PAGE - 1);
        let resource = view::<Resource>(RESOURCE);
        let own = view::<Process>(OWN);
        let Ok(window) = sys::device_window_create(&resource, w.base + page, PAGE, 0) else {
            return false;
        };
        if sys::mem_map(&own, &window, 0, PAGE, QUIESCE_WINDOW, Access::Read).is_err() {
            return false;
        }
        let at = QUIESCE_WINDOW + (c.offset - page) as usize;
        let mut sleeper = None;
        let shown = init::device::wait_confirm(
            c,
            self.named_us,
            // SAFETY: the window maps the register's page at QUIESCE_WINDOW as
            // device memory, read; the register is a word within it (the checks
            // of the table).
            || unsafe { mmio::read32(at) },
            || rt::time::ticks_to_ns(rt::time::now()),
            || STOP_ENDS.load(Ordering::Acquire),
            || pause_ms(&mut sleeper),
        );
        // SAFETY: only the worker maps and uses QUIESCE_WINDOW.
        let _ = unsafe { sys::mem_unmap(&own, QUIESCE_WINDOW, PAGE) };
        shown
    }

    /// Reads the register of `g` through a window of init's own at
    /// QUIESCE_WINDOW; a register that cannot be read counts as open, so the
    /// write goes and must settle.
    fn gate_open(&mut self, record: &Record, g: Gate) -> bool {
        let Some(w) = record.windows.iter().find(|w| w.name == g.window) else {
            return true;
        };
        let page = g.offset & !(PAGE - 1);
        let resource = view::<Resource>(RESOURCE);
        let own = view::<Process>(OWN);
        let Ok(window) = sys::device_window_create(&resource, w.base + page, PAGE, 0) else {
            return true;
        };
        if sys::mem_map(&own, &window, 0, PAGE, QUIESCE_WINDOW, Access::Read).is_err() {
            return true;
        }
        // SAFETY: the window maps the page of the gate's words at QUIESCE_WINDOW as
        // device memory; each is a word within it (the checks of the table).
        let open = g.open(|at| unsafe { mmio::read32(QUIESCE_WINDOW + (at - page) as usize) });
        // SAFETY: only the worker maps and uses QUIESCE_WINDOW.
        let _ = unsafe { sys::mem_unmap(&own, QUIESCE_WINDOW, PAGE) };
        if !open && w.at == At::Kept {
            rt::println!(
                "init: {} is out of reach, a write that stops its device is left out",
                record.name
            );
        }
        open
    }
}

/// Where the worker maps a DMA object it watches (`watch`).
#[cfg(feature = "dma-watch")]
const WATCH_WINDOW: usize = 0x62_0000_0000;
/// How long `watch` watches. The longer watch is for a probe whose input
/// reaches the device through the emulator's monitor, at no exact time.
#[cfg(all(feature = "dma-watch", not(feature = "dma-watch-long")))]
const WATCH_NS: u64 = 300_000_000;
#[cfg(feature = "dma-watch-long")]
const WATCH_NS: u64 = 1_500_000_000;

/// The probe of a stop (feature `dma-watch`, console-restart-vz): with the
/// device stopped, the first DMA object of `gone` is read whole, then again
/// WATCH_NS later, while xtask types into the console; init says whether
/// the device wrote it meanwhile. Init only reads the object.
#[cfg(feature = "dma-watch")]
fn watch(record: &Record, gone: &Instance) {
    let (Some(object), Some(d)) = (gone.dma(), record.dma.first()) else {
        return;
    };
    let own = view::<Process>(OWN);
    if sys::mem_map(&own, object, 0, d.size, WATCH_WINDOW, Access::Read).is_err() {
        return;
    }
    let sum = || {
        (0..d.size as usize / 4).fold(0xcbf2_9ce4_8422_2325u64, |h, i| {
            // SAFETY: the object is mapped read-only at WATCH_WINDOW, d.size
            // bytes; the read is a word within it. The wait between the two
            // sums is a system call, which the compiler moves no load over.
            let word = unsafe { ((WATCH_WINDOW + 4 * i) as *const u32).read() };
            (h ^ u64::from(word)).wrapping_mul(0x100_0000_01b3)
        })
    };
    let before = sum();
    // A probe that types at the device types after this line.
    rt::println!("init: {} watches its DMA memory", record.name);
    let deadline = rt::time::ticks_to_ns(rt::time::now()).saturating_add(WATCH_NS);
    if let Ok(channel) = sys::channel_create(1)
        && let Ok(waiter) = rt::wait::Waiter::new(&channel, 0, 1)
    {
        let _ = waiter.receive_until(&channel, deadline);
    }
    let after = sum();
    // SAFETY: only the worker maps and uses WATCH_WINDOW.
    let _ = unsafe { sys::mem_unmap(&own, WATCH_WINDOW, d.size) };
    let what = if before == after {
        "unchanged"
    } else {
        "written"
    };
    rt::println!(
        "init: {} DMA memory {what} for {} ms after its stop",
        record.name,
        WATCH_NS / 1_000_000
    );
}

/// Shows what is left of the kernel log once its reader, the console's
/// driver, ended for good (spec 13.4, 16.3): batches of LOG through the
/// system resource, then the line of the records lost and the text of each
/// record (uart::log::text) through debug_write, in calls of 64 bytes at most, while the
/// kernel says records are left, a ring's worth at most. The main thread
/// gives it at WORKER_IDLE, below every cleanup of the driver's instance,
/// so the port is the kernel's and the texts go out at once (spec 3.2).
fn show_log() {
    let resource = view::<Resource>(RESOURCE);
    let mut records = [[0; abi::LOG_RECORD]; abi::LOG_BATCH];
    let mut lines = console_line::Lines::new();
    // What could not be shown: the calls that debug_write refused, and a
    // batch that LOG did not give.
    let lost = core::cell::Cell::new(0u32);
    // An assembled line is up to console_line::LINE_MAX bytes, a call takes
    // 64: the pieces go in calls of their own.
    let mut put = |bytes: &[u8]| {
        for piece in console_line::calls(bytes) {
            if sys::debug_write(&resource, piece).is_err() {
                lost.set(lost.get() + 1);
            }
        }
    };
    for _ in 0..64 / abi::LOG_BATCH + 1 {
        let Ok(batch) = sys::log_take(&resource, &mut records) else {
            lost.set(lost.get() + 1);
            break;
        };
        uart::log::text(&records, batch, &mut lines, &mut put);
        if batch.left == 0 {
            break;
        }
    }
    lines.finish(&mut put);
    if lost.get() > 0 {
        rt::println!("init: the log show lost {} calls", lost.get());
    }
}
