// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Processes (spec 4, 8): an address space, the table of its mappings, its
//! handle table, its priority ceiling, its threads that have not ended, its
//! parent and children, and how it lives, in an object in its parent's pool
//! of shells. A process lives while references to it are left: handles to
//! it, its threads, and the one `create` hands out; its children hold only
//! its shell. It ends (`end`) through process_exit, process_kill, a fault
//! at EL0 or the exit of its last started thread, when its last reference
//! goes while it lives, and when its parent ends. The end itself only
//! takes the running thread off when it is one of the process's, and
//! queues the process for cleanup; the queue takes it apart in stages, a
//! portion at a time, with how far it came kept in the process (`Stage`,
//! spec 7.7): first its threads, at most abi::MAX_THREADS, leave the
//! scheduler and a wave stops its descendants, both above the cause, at
//! its priority ceiling, then the teardown at the level of the cause, its
//! descendants first. Once it gave its quota back, its exit channel hears
//! of the end (spec 7.9), through a slot in its shell. A shell with the reason stays for
//! object_info until the last reference queues it once more. Every release
//! names the level of its cause, which the cleanup it may start takes. A
//! process pays from its quota for what goes with it (spec 7.5, 7.8): a
//! page at a time as its pools grow, for its threads, the blocks of its
//! handle table, the shells of its children, the channels it made, the
//! sessions of the labels it gave (spec 5.3), its timers, at most
//! abi::MAX_TIMERS (spec 10), the memory objects and the interrupt bindings
//! it made, and the table of its mappings, whoever maps into it (`maps`);
//! at once, for the pages of those objects (spec 7.3); and for the tables
//! of its space, up front for a mapping, and the message buffers of its
//! threads. The pages of its pools go back only with its shell, in
//! portions. A child's quota comes off its parent's and goes back in two
//! parts: what is free at the child's stage Quota, and the rest with its
//! shell. The requests its threads accepted wait in it for their replies
//! (spec 4, 6.8); once it ended, its stage Replies wakes their clients with
//! PEER_CLOSED.

use crate::budget::Budget;
use crate::channel::{Channel, Owner, Source};
use crate::cleanup::{self, Item};
use crate::debug::Session as Debugger;
use crate::irq::Irq;
use crate::memory::Memory;
use crate::mm::aspace::{AddressSpace, SpaceRelease};
use crate::mm::pages::{self, KernelPages};
use crate::msi::Msi;
use crate::obj::Guarded;
use crate::object::{self, Block, Chunks, Handles, Live, Moving, Object, Refs};
use crate::sched;
use crate::session::Session;
use crate::thread::{self, Siblings, Thread};
use crate::timer::Timer;
use abi::{Error, Handle, MAX_THREADS, MAX_TIMERS, ProcessState, Rights};
use core::ptr::NonNull;
use core::sync::atomic::AtomicU8;
use kcore::PAGE_SIZE;
use kcore::must::Must;
use kcore::notify::Slot;
use kcore::paging::Attrs;
use kcore::process::Life;
use kcore::quota::{Account, Share};
use kcore::sched::{ParkedList, ReadyQueue, Scheduler};
use kcore::slab::{PageLog, PaidPages, Pool};

pub(crate) mod control;
mod maps;
mod table;
mod teardown;

#[cfg(feature = "ktest")]
pub(crate) use control::UNPARK_PORTION;
pub(crate) use control::parked_rose;
pub(crate) use control::unlist as unlist_parked;
pub use control::{
    close_debug_gate, control, debug_gate_closed, gated_thread, open_debug_gate, park_if_suspended,
    park_selected, unpark_passing,
};
pub use maps::BUFFERS_NOW;
#[cfg(feature = "icount")]
pub use maps::EXEC_PORTION;
#[cfg(feature = "ktest")]
pub use maps::PORTION;
pub use maps::{
    Change, DebugPage, Frames, abandon_change, begin_protect, begin_unmap, check_buffers,
    debug_page, device_windows, exec_frames, finish_change, frames_of, in_mapping, lazy_fault,
    map_placed, map_whole, next_mapping, own_word_at, patchable, reserve_mapping, show_own_page,
    show_page, step_change, threads,
};
#[cfg(not(feature = "ktest"))]
pub use table::install_init_handles;
pub use table::{
    close_handle, handle_counts, handle_room, insert_handle, move_start, put_handles,
    reserve_handles, reserve_start, start_channel, take_handles,
};
pub use teardown::{
    Stage, clean, exit_channel, exit_label, hasten, raise_replies, set_exit, unset_exit,
};
use teardown::{begin, queue_shell};

#[cfg(feature = "icount")]
pub fn measurement_stage(process: NonNull<Process>) -> Stage {
    // SAFETY: the measurement holds a reference or the cleanup queue does.
    unsafe { (*process.as_ptr()).stage }
}

#[cfg(feature = "ktest")]
pub fn fill_measurement_pages(process: NonNull<Process>, count: usize) -> Result<(), Error> {
    use kcore::slab::PageSource;

    // SAFETY: the measurement holds the process; no other code borrows
    // its quota or page log while it fills the shell's release workload.
    let p = unsafe { &mut *process.as_ptr() };
    let mut source = PaidPages::new(KernelPages, &mut p.quota, &mut p.pages);
    for _ in 0..count {
        source.alloc_page().ok_or(Error::NoMemory)?;
    }
    Ok(())
}

pub struct Process {
    /// From `create` until the first portion of the stage Space takes it:
    /// from then on no call reaches its tables (`map_page` fails,
    /// `translate` finds nothing).
    space: Option<AddressSpace>,
    /// The tables of the space on their way back, from that first portion
    /// until the root went: TTBR0 left them and their TLB entries went
    /// first, so the tables go before the threads' message buffers and the
    /// objects of the mappings, whose frames the tables mapped.
    retired: Option<SpaceRelease>,
    /// The wait of `retired` for the end of a quiescent period: the node of
    /// its ASID's reclaim (teardown::release_space), registered by the
    /// first portion of the stage Space.
    space_node: crate::qsbr::Deferred,
    /// The table of its mappings, in a block of its pool of blocks, from
    /// its first mapping until the stage Mappings (spec 7.4).
    maps: Option<NonNull<maps::Table>>,
    /// Released at the stage Handles: its handles hold references to
    /// other objects.
    handles: Handles,
    /// Handles to the process, its threads, the reference `create` hands
    /// out, and the cleanup queue's while the process is on its stages:
    /// the references that keep it alive.
    refs: Refs,
    /// References that keep the object but not the process: each child's
    /// to its parent, until the child's shell goes, when the rest of the
    /// child's quota comes back (spec 7.5), and each channel's and each
    /// session's and each timer's the process pays for, until its place
    /// goes back to the pool (spec 7.8).
    /// A ring of a parent that holds a handle to its child and a child that
    /// holds its parent does not keep the parent alive.
    shell_refs: u32,
    /// Its memory quota: the limit its parent gave, what is charged to
    /// it, and what went back to the parent (spec 7.5).
    quota: Account,
    /// Its share of thread numbers and of timer places: the counts its
    /// creator gave it with `process_create` x6 and x7, what is charged to
    /// them and what went back (spec 7.5). Both at limit 0 for a process
    /// that pays from the share of its creator.
    thread_share: Share,
    timer_share: Share,
    /// The process whose shares its thread numbers and its timers come off:
    /// None for itself, which the processes with a share of their own and
    /// the roots have; otherwise the payer of its creator. Unchanged for
    /// life, and the payer's shell stays while this process's shell does
    /// (each shell holds its parent's), so a number or a place that comes
    /// back late finds it.
    share_payer: Option<NonNull<Process>>,
    /// The CPUs its threads run on (`process_create` x8), a subset of its
    /// creator's, unchanged for life (spec 8).
    cpus: u64,
    /// The pages of `pools` and the list pages that name them, each
    /// charged to `quota`: they go back at the stage Shell (spec 7.8).
    pages: PageLog,
    /// What the process pays for by the page.
    pools: Pools,
    /// No thread of the process gets a base priority above it (spec 8).
    ceiling: u8,
    /// A thread of the process with no budget works at this level at most
    /// (spec 8): the ceiling unless its creator gave less (`set_free`).
    free: u8,
    /// Counter ticks the threads that left its list have run (`fold_time`);
    /// the time of the threads still in the list is in their nodes, and
    /// `cpu_time` adds it all up. A change of thread writes the thread's
    /// node alone, never the process.
    cpu_ticks: u64,
    /// The part of `cpu_ticks` the threads spent at EL0.
    user_ticks: u64,
    /// The threads it started and whether it ended, and why. A process
    /// lives exactly while it is whole (`stage`).
    life: Life,
    /// The threads that have not ended, linked through Thread::siblings:
    /// a thread joins at `create` and leaves at thread_exit, at the stage
    /// Buffers after the end stopped it, or when it goes. Shells of
    /// threads that ended are not in it.
    threads: Option<NonNull<Thread>>,
    /// Threads in `threads`, at most abi::MAX_THREADS.
    thread_count: u32,
    /// The gate before EL0 (`control::SUSPENDED`, `control::ENDING`): a
    /// thread of the process runs only while it is 0. The EL0 return reads
    /// it with Acquire, after the CPU's quiescent mark, which orders the
    /// read after the writer's `qsbr::begin_wait`: the CPU that passed a
    /// point after the write sees the gate. `park_selected` decides under
    /// OBJ. Written by atomic read-modify-write with Release;
    /// `SUSPENDED` changes under OBJ.
    gate: AtomicU8,
    /// The epoch of the quiescent points that every CPU has to pass after
    /// the end set `ENDING`, until the stage Threads saw it done; 0 for none
    /// (qsbr::begin_wait). A thread of the process may be at EL0 on another
    /// CPU until that CPU entered the kernel and saw the gate.
    stop_epoch: u64,
    /// Parked threads use their scheduler links, with changing levels.
    parked: ParkedList<Thread>,
    /// Nonzero while a continuation owns the cleanup item and a reference.
    resume_level: u8,
    /// The debug session that holds the process (crate::debug), None for
    /// none; the session holds the process's shell.
    debug: Option<NonNull<Debugger>>,
    /// The object of the debugger's copies of pages, whose reference the
    /// process holds while a descriptor of its may name one of its frames
    /// (crate::debug).
    debug_copy: Option<NonNull<Memory>>,
    /// A copy of the debugger was shown in this process: a fault of a page
    /// that changed since is possible (crate::debug::stale).
    patched: bool,
    /// The highest level a thread of `parked` was at since the list was
    /// last empty: the continuation runs no lower, or a thread it continued
    /// could run while a higher one is still parked.
    parked_top: u8,
    /// The process that made it (process_create, `create_child`), whose
    /// shell it holds until its own shell goes (`shell_refs`) and which its
    /// quota came from; None for init and the other processes `create`
    /// makes.
    parent: Option<NonNull<Process>>,
    /// Its children that have not passed their stage Quota, linked through
    /// `child_siblings`: a child joins when it is made (`adopt`) and leaves
    /// at that stage. A child in the list is alive as an object, since its
    /// shell goes only after the stage.
    children: Option<NonNull<Process>>,
    /// Its links in its parent's `children`; None outside the list.
    child_siblings: Option<ChildLinks>,
    /// Init's end ends the run (spec 7.9).
    init: bool,
    /// R, the level of its teardown once it ended (spec 7.7): the highest
    /// of the priority of its exit notification (`set_exit`), the cause of
    /// its end and those of the calls that hastened it (`hasten`). It only
    /// grows.
    level: u8,
    /// The source of its exit notification (process_create x3, spec 6.5,
    /// 7.9): its slot lies in the shell and holds the shell while it stands
    /// in the channel's queue, with the label of the handle process_create
    /// took as x3; the shell holds the channel, with one of its slots,
    /// until the shell goes. Set once, before anything can end the process.
    exit: Option<Source>,
    /// At the stage Stop, the child it stops next; a child that leaves
    /// the list moves it on (`leave_parent`).
    stop_next: Option<NonNull<Process>>,
    /// At the stage Threads, the thread of `threads` it takes off the
    /// scheduler next; a thread that leaves the list moves it on
    /// (`remove_thread`).
    threads_next: Option<NonNull<Thread>>,
    /// The requests its threads accepted and have not answered (spec 6.1,
    /// 6.8): the own slots of their clients, which wait for the replies, at
    /// the levels the clients had. Any thread of the process may answer.
    /// A request holds no reference to its client: while it stands here the
    /// client lives, and a client that ends takes its slot out
    /// (channel::cancel). Reached only under OBJ
    /// (`accepted`).
    accepted: ReadyQueue<Slot<Owner>>,
    /// How far its teardown came.
    stage: Stage,
    /// Its place in the cleanup queue: on its stages, and as a shell once
    /// its last reference goes.
    cleanup: Item,
    /// The serial of the process, from 1 (the build with `stamps`): the low 16 bits go in the
    /// samples of the program counter.
    #[cfg(feature = "stamps")]
    serial: u32,
}

// Three shells to a page of a pool (spec 7.8).
const _: () = ::core::assert!(Pool::<Process>::PER_PAGE >= 3);

/// The pools of what a process pays for by the page (spec 7.5, 7.8): a
/// page is charged when a pool grows, a slot that goes back refunds
/// nothing, and the pages go back only with the process's shell. Every
/// object in them holds a reference to the process or to its shell, so by
/// then they hold nothing.
pub struct Pools {
    /// Its threads, whoever made them.
    threads: Pool<Thread>,
    /// The chunks and the directory of its handle table. The mapping
    /// table has its own paid page in the process page log.
    blocks: Pool<Block>,
    /// The shells of its children.
    children: Pool<Process>,
    /// The channels it made.
    channels: Pool<Channel>,
    /// The sessions of the labels it gave (handle_duplicate).
    sessions: Pool<Session>,
    /// The timers it made, at most abi::MAX_TIMERS (spec 10).
    timers: Pool<Timer>,
    /// The memory objects it made (spec 7.3).
    memories: Pool<Memory>,
    /// The interrupt bindings it made (spec 9).
    irqs: Pool<Irq>,
    /// The MSI devices it made (spec 9).
    msis: Pool<Msi>,
    /// The time budgets it made (spec 8).
    budgets: Pool<Budget>,
    /// The debug sessions it made (`debug_attach`).
    debuggers: Pool<Debugger>,
}

/// Neighbours in the list of a parent's children.
#[derive(Clone, Copy)]
struct ChildLinks {
    prev: Option<NonNull<Process>>,
    next: Option<NonNull<Process>>,
}

// SAFETY: processes and their threads are reached under the kernel's
// rules (spec 8.1): the OBJ section guards their state, interrupts are
// masked inside the kernel, ROOTS is behind a lock.
unsafe impl Send for Process {}

/// The shells of processes with no parent: at boot the reserve, a page
/// for init's shell taken before init's quota is counted (spec 7.5);
/// in test builds the kernel tests' processes. Its pages stay.
static ROOTS: Guarded<Pool<Process>> = Guarded::new(Pool::new());

/// Processes whose shells have not gone.
static LIVE: Live = Live::new();

/// The serials of the processes (the build with `stamps`): the next one.
#[cfg(feature = "stamps")]
static SERIALS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);

/// The serial of `p` (32 bits; the `process` of a sample of the program counter is its low 16
/// bits), in the build with `stamps`.
#[cfg(feature = "stamps")]
pub fn serial(p: NonNull<Process>) -> u32 {
    // SAFETY: the caller holds the process; only the field is read.
    unsafe { (*p.as_ptr()).serial }
}

impl Process {
    fn space(&mut self) -> &mut AddressSpace {
        self.space
            .as_mut()
            .must("a process is used after its address space went")
    }

    /// Destroys the address space (AddressSpace::destroy) unless it went
    /// already; the process has none afterwards.
    fn destroy_space(&mut self) {
        if let Some(space) = self.space.take() {
            space.destroy(&mut self.quota);
        }
    }

    /// Puts the process's address space into TTBR0 unless it is there
    /// already. TTBR0 itself says whose space it holds, whatever switched
    /// it.
    pub fn activate(&mut self) {
        let space = self.space();
        if !space.is_active() {
            // The fast path of the switch takes no lock; the slow one takes
            // `OBJ` for the ASIDs itself (AddressSpace::activate).
            space.activate();
        }
    }

    /// Whether the process lives and, if not, why it ended.
    pub fn state(&self) -> ProcessState {
        self.life.state()
    }

    /// The highest base priority a thread of the process may have.
    pub fn ceiling(&self) -> u8 {
        self.ceiling
    }

    /// The level at which a thread of the process with no budget works at
    /// most (spec 8).
    pub fn free(&self) -> u8 {
        self.free
    }

    /// The thread `t` leaves the list with the ticks it ran: they stay in
    /// the sum of the process (`remove_thread`, under the scheduler's
    /// lock or with interrupts masked).
    fn fold_time(&mut self, t: &Thread) {
        self.cpu_ticks = self.cpu_ticks.saturating_add(t.sched.ran());
        self.user_ticks = self
            .user_ticks
            .saturating_add(thread::user_ticks(t, crate::arch::timer::now()));
    }
}

/// What `create` gives a process besides its quota (spec 7.5, 8): the
/// counts of its shares of thread numbers and timer places, the payer of
/// those it spends (None: itself), and its CPU mask.
#[derive(Clone, Copy)]
struct Grant {
    threads: u32,
    timers: u32,
    payer: Option<NonNull<Process>>,
    cpus: u64,
}

/// The mask of the CPUs that are up.
fn all_cpus() -> u64 {
    abi::first_cpus(crate::smp::cpus())
}

/// The grant of a root: every thread number and every timer place of the
/// system, paid by itself, and every CPU that is up.
fn root_grant() -> Grant {
    Grant {
        threads: thread::THREADS as u32,
        timers: abi::MAX_SYSTEM_TIMERS,
        payer: None,
        cpus: all_cpus(),
    }
}

/// A process with a quota of `quota` bytes, an empty address space, an
/// empty handle table for up to `handle_limit` handles and priority
/// ceiling `ceiling`, and no parent yet; the caller gets its first
/// reference. Its root table is charged to its quota at once. Its shell
/// takes a slot in the pool of `payer`, whose quota pays for a page when
/// the pool grows (spec 7.5), or with no payer in ROOTS. INVALID_ARGS for
/// a limit outside 1-kcore::handles::MAX_HANDLES or a ceiling outside
/// 1-63, NO_MEMORY when the quota does not cover the root table or the
/// payer's does not cover a new page of its pool. Only children
/// (`create_child`), init (`create_init`) and the kernel tests' processes
/// (`create_root`) come from here.
fn create(
    quota: u64,
    handle_limit: u32,
    ceiling: u8,
    payer: Option<NonNull<Process>>,
    grant: Grant,
) -> Result<NonNull<Process>, Error> {
    let ceiling = kcore::args::priority_arg(u64::from(ceiling))?;
    kcore::args::handle_limit_arg(u64::from(handle_limit))?;
    let handles = Handles::new(handle_limit)?;
    let mut quota = Account::new(quota);
    let space = AddressSpace::new(&mut quota).map_err(|_| Error::NoMemory)?;
    let process = Process {
        space: Some(space),
        retired: None,
        space_node: crate::qsbr::Deferred::new(),
        maps: None,
        handles,
        refs: Refs::one(),
        shell_refs: 0,
        quota,
        thread_share: Share::new(grant.threads),
        timer_share: Share::new(grant.timers),
        share_payer: grant.payer,
        cpus: grant.cpus,
        pages: PageLog::new(),
        pools: Pools {
            threads: Pool::new(),
            blocks: Pool::new(),
            children: Pool::new(),
            channels: Pool::new(),
            sessions: Pool::new(),
            timers: Pool::new(),
            memories: Pool::new(),
            irqs: Pool::new(),
            msis: Pool::new(),
            budgets: Pool::new(),
            debuggers: Pool::new(),
        },
        ceiling,
        free: ceiling,
        cpu_ticks: 0,
        user_ticks: 0,
        life: Life::new(),
        threads: None,
        thread_count: 0,
        gate: AtomicU8::new(0),
        stop_epoch: 0,
        parked: ParkedList::new(),
        resume_level: 0,
        debug: None,
        debug_copy: None,
        patched: false,
        parked_top: 0,
        parent: None,
        children: None,
        child_siblings: None,
        init: false,
        level: 0,
        exit: None,
        stop_next: None,
        threads_next: None,
        accepted: ReadyQueue::new(),
        stage: Stage::Whole,
        cleanup: Item::new(),
        #[cfg(feature = "stamps")]
        serial: SERIALS.fetch_add(1, core::sync::atomic::Ordering::Relaxed),
    };
    let allocated = match payer {
        // SAFETY: the caller holds a reference to the payer; the new
        // process is no field of it.
        Some(payer) => unsafe { paid_slot(payer, process) },
        None => ROOTS.lock().alloc(&mut KernelPages, process),
    };
    let process = allocated.map_err(|mut process| {
        // No object for it: its space goes, with the pool's lock released.
        process.destroy_space();
        Error::NoMemory
    })?;
    LIVE.made();
    Ok(process)
}

/// Puts `value` in a slot of the pool of its kind among those of `payer`,
/// whose quota pays for a page when the pool grows (spec 7.8); gives the
/// value back when the quota falls short.
///
/// # Safety
/// `payer` is alive, and nothing else borrows its pools, its quota or its
/// page log meanwhile.
unsafe fn paid_slot<T: Paid>(payer: NonNull<Process>, value: T) -> Result<NonNull<T>, T> {
    let p = payer.as_ptr();
    // SAFETY: the caller's promise; only these fields are borrowed.
    let (pools, quota, log) = unsafe { (&mut (*p).pools, &mut (*p).quota, &mut (*p).pages) };
    T::pool(pools).alloc(&mut PaidPages::new(KernelPages, quota, log), value)
}

/// A kind of object a process pays for by the page (spec 7.5, 7.8): it
/// names its pool among the payer's. The pages go back with the payer's
/// shell (Stage::Shell), so a kind needs no stage of its own.
pub trait Paid: Sized {
    fn pool(pools: &mut Pools) -> &mut Pool<Self>;
}

impl Paid for Thread {
    fn pool(pools: &mut Pools) -> &mut Pool<Thread> {
        &mut pools.threads
    }
}

impl Paid for Process {
    fn pool(pools: &mut Pools) -> &mut Pool<Process> {
        &mut pools.children
    }
}

impl Paid for Channel {
    fn pool(pools: &mut Pools) -> &mut Pool<Channel> {
        &mut pools.channels
    }
}

impl Paid for Session {
    fn pool(pools: &mut Pools) -> &mut Pool<Session> {
        &mut pools.sessions
    }
}

impl Paid for Timer {
    fn pool(pools: &mut Pools) -> &mut Pool<Timer> {
        &mut pools.timers
    }
}

impl Paid for Memory {
    fn pool(pools: &mut Pools) -> &mut Pool<Memory> {
        &mut pools.memories
    }
}

impl Paid for Irq {
    fn pool(pools: &mut Pools) -> &mut Pool<Irq> {
        &mut pools.irqs
    }
}

impl Paid for Msi {
    fn pool(pools: &mut Pools) -> &mut Pool<Msi> {
        &mut pools.msis
    }
}

impl Paid for Debugger {
    fn pool(pools: &mut Pools) -> &mut Pool<Debugger> {
        &mut pools.debuggers
    }
}

impl Paid for Budget {
    fn pool(pools: &mut Pools) -> &mut Pool<Budget> {
        &mut pools.budgets
    }
}

/// A place for `value`, an object that `payer` makes (thread::create,
/// channel::create, session::create, timer::create, memory::create,
/// irq::bind), in the payer's pool of its kind, whose quota pays for a
/// page when the pool grows (spec 7.5, 7.8). NO_MEMORY when the quota
/// falls short.
pub fn paid_alloc<T: Paid>(payer: NonNull<Process>, value: T) -> Result<NonNull<T>, Error> {
    crate::obj::assert_held();
    // SAFETY: the caller holds a reference to the payer; the value is no
    // field of it.
    unsafe { paid_slot(payer, value) }.map_err(|_| Error::NoMemory)
}

/// Gives the place of `object`, which goes (its kind's `clean`, or the
/// last portion of a child's shell), back to the payer's pool of its kind,
/// where its page stays paid until the payer's shell goes.
///
/// # Safety
/// `object` came from the pool of `payer` (`paid_alloc`, or `create` for a
/// child's shell), and the payer is alive: the object holds the payer's
/// shell, or it is a thread of the payer. Nothing uses it afterwards.
pub unsafe fn paid_free<T: Paid>(payer: NonNull<Process>, object: NonNull<T>) {
    crate::obj::assert_held();
    // SAFETY: the caller's promise; only the pool is touched.
    unsafe { T::pool(&mut (*payer.as_ptr()).pools).free(object) }
}

/// Init's process, as `create` makes one (spec 7.5, 13.3): outside the
/// kernel tests the only process with no parent. Its shell takes the
/// reserve, a page of ROOTS taken before its quota is counted; the quota
/// is every frame free then, so each frame taken from then on is charged
/// to init or to a process below it. Test builds have no init.
#[cfg(not(feature = "ktest"))]
pub fn create_init(handle_limit: u32, ceiling: u8) -> Result<NonNull<Process>, Error> {
    if !ROOTS.lock().reserve(&mut KernelPages) {
        return Err(Error::NoMemory);
    }
    let quota = crate::mm::phys::free_frames() * PAGE_SIZE;
    create(quota, handle_limit, ceiling, None, root_grant())
}

/// A process with no parent for the kernel tests, as `create` makes one:
/// its shell comes from ROOTS and its quota from nowhere, and its count is
/// checked all the same when its shell goes (Account::return_rest).
#[cfg(feature = "ktest")]
pub fn create_root(quota: u64, handle_limit: u32, ceiling: u8) -> Result<NonNull<Process>, Error> {
    create(quota, handle_limit, ceiling, None, root_grant())
}

/// A child of `parent`, which lives (spec 4, 7.5): `quota` comes off the
/// parent's quota first, NO_MEMORY when it does not fit there; then the
/// child is made with it as `create` makes a process, its shell in the
/// parent's pool, and joins its parent (`adopt`). The quota goes back to
/// the parent whole at once when the child is not made, and otherwise what
/// is free at the child's stage Quota, what is freed later as it is freed
/// (`refund`) and the pages of the shell with the shell. The page of the
/// pool stays the parent's.
#[cfg(feature = "ktest")]
pub fn create_child(
    parent: NonNull<Process>,
    quota: u64,
    handle_limit: u32,
    ceiling: u8,
) -> Result<NonNull<Process>, Error> {
    create_child_with(parent, quota, handle_limit, ceiling, (0, 0), 0)
}

/// `create_child` with shares and a CPU mask, as process_create checked
/// them (x6-x8): `shares` the thread numbers and timer places the child
/// gets off the payer of `parent`, both 0 for a child that pays from that
/// payer's shares, and `cpus` a subset of the parent's mask, 0 for the
/// parent's. LIMIT_REACHED when the payer's shares fall short, thread
/// numbers first, and then NO_MEMORY for the quota; whatever was taken
/// goes back when the child is not made.
pub fn create_child_with(
    parent: NonNull<Process>,
    quota: u64,
    handle_limit: u32,
    ceiling: u8,
    shares: (u32, u32),
    cpus: u64,
) -> Result<NonNull<Process>, Error> {
    let cpus = if cpus == 0 { self::cpus(parent) } else { cpus };
    assert!(
        cpus & !self::cpus(parent) == 0,
        "a child on CPUs its parent lacks; the call checks it first"
    );
    // SAFETY: the caller holds a reference to the parent, and so its payer
    // lives (`share_payer`).
    let payer = unsafe { payer_of(parent) };
    let (threads, timers) = shares;
    // SAFETY: as above; only the fields are borrowed.
    unsafe {
        let p = payer.as_ptr();
        (*p).thread_share.charge(threads)?;
        if let Err(e) = (*p).timer_share.charge(timers) {
            (*p).thread_share.refund(threads);
            return Err(e);
        }
    }
    let give_back = || {
        // SAFETY: as above.
        unsafe {
            (*payer.as_ptr()).thread_share.refund(threads);
            (*payer.as_ptr()).timer_share.refund(timers);
        }
    };
    charge(parent, quota).inspect_err(|_| give_back())?;
    let grant = Grant {
        threads,
        timers,
        payer: if threads == 0 { Some(payer) } else { None },
        cpus,
    };
    let child = create(quota, handle_limit, ceiling, Some(parent), grant).inspect_err(|_| {
        refund(parent, quota);
        give_back();
    })?;
    adopt(parent, child);
    Ok(child)
}

/// Sets the level `free` of the child `p`, which no thread of it uses yet
/// (process_create, spec 8): at most its ceiling.
pub fn set_free(p: NonNull<Process>, free: u8) {
    // SAFETY: the caller holds the only reference to a process that was just
    // made; the field changes before any thread of it exists.
    unsafe {
        assert!(
            free <= (*p.as_ptr()).ceiling,
            "a free level above the ceiling"
        );
        (*p.as_ptr()).free = free;
    }
}

/// The process whose shares `process` spends (`Process::share_payer`).
///
/// # Safety
/// `process` is alive.
unsafe fn payer_of(process: NonNull<Process>) -> NonNull<Process> {
    // SAFETY: the caller's promise; only the field is read.
    unsafe { (*process.as_ptr()).share_payer }.unwrap_or(process)
}

/// Charges one thread number to the payer of `process` (spec 7.5, 8):
/// LIMIT_REACHED when its share has none left. thread::create asks after
/// the bound of the process and before the table.
pub fn charge_thread(process: NonNull<Process>) -> Result<(), Error> {
    crate::obj::assert_held();
    // SAFETY: the caller holds a reference to the process, whose shell
    // holds its payer's; only the field is borrowed.
    unsafe { (*payer_of(process).as_ptr()).thread_share.charge(1) }
}

/// Gives a thread number back to the payer of `process`.
pub fn refund_thread(process: NonNull<Process>) {
    crate::obj::assert_held();
    // SAFETY: as in `charge_thread`.
    unsafe { (*payer_of(process).as_ptr()).thread_share.refund(1) }
}

/// Charges one timer place to the payer of `process`, as `charge_thread`;
/// timer::create asks after the bound of the process and before the
/// system's.
pub fn charge_timer(process: NonNull<Process>) -> Result<(), Error> {
    crate::obj::assert_held();
    // SAFETY: as in `charge_thread`.
    unsafe { (*payer_of(process).as_ptr()).timer_share.charge(1) }
}

/// Gives a timer place back to the payer of `process`.
pub fn refund_timer(process: NonNull<Process>) {
    crate::obj::assert_held();
    // SAFETY: as in `charge_thread`.
    unsafe { (*payer_of(process).as_ptr()).timer_share.refund(1) }
}

/// The shares of `process`, as PROCESS_SHARES reports them.
pub fn shares(process: NonNull<Process>) -> abi::ProcessShares {
    // SAFETY: the caller holds a reference to the process; only the fields
    // are read.
    let p = unsafe { &*process.as_ptr() };
    let share = |a: &Share| abi::Share {
        limit: a.limit().into(),
        used: a.used().into(),
        returned: a.returned().into(),
    };
    abi::ProcessShares {
        threads: share(&p.thread_share),
        timers: share(&p.timer_share),
        own: p.share_payer.is_none(),
    }
}

/// The CPUs the threads of `process` run on (spec 8): unchanged for life,
/// read without a lock.
pub fn cpus(process: NonNull<Process>) -> u64 {
    // SAFETY: the caller holds a reference to the process; the field never
    // changes.
    unsafe { (*process.as_ptr()).cpus }
}

/// Charges `bytes` to the quota of `process`: NO_MEMORY when they do not
/// fit, or once the process passed its stage Quota (spec 7.5). Only the
/// field is borrowed (see `refs`).
pub fn charge(process: NonNull<Process>, bytes: u64) -> Result<(), Error> {
    crate::obj::assert_held();
    // SAFETY: the caller holds a reference to the process, or the process
    // is the parent of one it holds; only the field is borrowed.
    unsafe { (*process.as_ptr()).quota.charge(bytes) }
}

/// Gives back to the quota of `process` bytes a charge took, as `charge`.
/// Once the process passed its stage Quota the bytes go on to its parent in
/// the same section (spec 7.5). One step up: a parent that passed its stage
/// Quota too keeps them in its account until the next refund there goes on
/// or its shell goes, so the work under OBJ stays constant.
pub fn refund(process: NonNull<Process>, bytes: u64) {
    crate::obj::assert_held();
    // SAFETY: as in `charge`; a parent's object is there, since the process
    // holds its shell.
    unsafe {
        let p = process.as_ptr();
        if cfg!(feature = "break-refund-after-quota") {
            (*p).quota.refund(bytes);
            return;
        }
        let late = (*p).quota.refund_through(bytes);
        if late > 0
            && let Some(parent) = (*p).parent
        {
            (*parent.as_ptr()).quota.refund(late);
        }
    }
}

/// The quota of `process`, which pays for the frames it owns
/// (phys::alloc_zeroed, phys::free, spec 7.5): the message buffers of its
/// threads. Only the field is borrowed (see `refs`).
///
/// # Safety
/// The caller holds a reference to `process`, which has not passed its
/// stage Quota, and nothing else borrows its quota while the caller holds
/// the borrow.
pub unsafe fn account<'a>(process: NonNull<Process>) -> &'a mut Account {
    // SAFETY: the caller's promise.
    unsafe { &mut (*process.as_ptr()).quota }
}

/// The ticks the threads of `process` have run: those of the threads that
/// left its list and, for each thread in it, its finished stints and, when
/// it is on the CPU, its stint so far, with the part of the sum spent in
/// the kernel (object_info PROCESS_TIME). One walk
/// of at most abi::MAX_THREADS threads, whose nodes OBJ
/// guards.
pub fn cpu_time(process: NonNull<Process>) -> (u64, u64) {
    let now = crate::arch::timer::now();
    sched::locked(|_| {
        // SAFETY: the caller holds a reference to the process; the threads
        // of its list are alive, and the lock guards their nodes and the
        // sum.
        unsafe {
            let p = process.as_ptr();
            let mut sum = (*p).cpu_ticks;
            let mut user = (*p).user_ticks;
            let mut next = (*p).threads;
            while let Some(t) = next {
                sum = sum.saturating_add(t.as_ref().sched.ran_at(now));
                user = user.saturating_add(thread::user_ticks(t.as_ref(), now));
                next = t.as_ref().siblings.and_then(|s| s.next);
            }
            (sum, sum.saturating_sub(user))
        }
    })
}

/// The quota of `process`, which the caller holds: object_info's
/// PROCESS_MEMORY.
pub fn quota(process: NonNull<Process>) -> Account {
    // SAFETY: the caller holds a reference to the process; only the field
    // is read.
    unsafe { (*process.as_ptr()).quota }
}

/// The count of references to `process`. Only the count is borrowed,
/// through the raw pointer: the process's own table may be in the middle
/// of `release_step` meanwhile (`release_handles`).
///
/// # Safety
/// `process` is alive, and nothing else borrows the count.
#[must_use]
unsafe fn refs<'a>(process: NonNull<Process>) -> &'a mut Refs {
    // SAFETY: the caller's promise; only the field is borrowed.
    unsafe { &mut (*process.as_ptr()).refs }
}

/// Diagnosis (feature `teardown-trace`): the line of a count that reached 0
/// for a process with a quota of 64 MiB or more.
#[cfg(feature = "teardown-trace")]
pub(super) fn trace(what: &str, process: NonNull<Process>, cause: u8) {
    // SAFETY: the callers hold the process; only fields are read.
    unsafe {
        let p = process.as_ptr();
        if (*p).quota.limit() >= 64 << 20 {
            kprintln!(
                "ttrace {what}: process {:p} quota {} used {} shell_refs {} cause {cause} thread {:?}",
                p,
                (*p).quota.limit(),
                (*p).quota.used(),
                (*p).shell_refs,
                crate::thread::current()
            );
        }
    }
}

/// Adds a reference to a live process (Refs::retain).
pub fn retain(process: NonNull<Process>) {
    // SAFETY: the caller holds a reference, so the process is alive.
    unsafe { refs(process) }.retain();
}

/// `cleanup::displace` of the item of `process`.
///
/// # Safety
/// As for `cleanup::displace`.
#[cfg(feature = "ktest")]
pub unsafe fn displace_cleanup(process: NonNull<Process>, to: usize) {
    // SAFETY: the caller's promise; only the item's address is taken.
    unsafe {
        let item = NonNull::new_unchecked(&raw mut (*process.as_ptr()).cleanup);
        cleanup::displace(item, to);
    }
}

/// Drops a reference; the last one queues the process for cleanup at
/// `cause`, the level of the cleanup this release starts (spec 7.7): a
/// process that lives ends, killed, and its teardown begins; a shell goes
/// once no child holds it either (`release_shell`). No other process can
/// lose its last reference: the queue holds one to a process on its
/// stages.
///
/// # Safety
/// The reference is the caller's, and the caller does not use it afterwards.
pub unsafe fn release(process: NonNull<Process>, cause: u8) {
    // SAFETY: the caller's reference keeps the process alive until here.
    if !unsafe { refs(process) }.release() {
        return;
    }
    #[cfg(feature = "teardown-trace")]
    trace("release", process, cause);
    // SAFETY: that was the last reference: nothing else reaches the
    // process, and the pool keeps it in place; only the fields are touched.
    unsafe {
        match (*process.as_ptr()).stage {
            // No thread holds it, so none is left to stop.
            Stage::Whole => {
                let ended = (*life(process)).end(ProcessState::Killed);
                assert!(ended, "a whole process that ended");
                begin(process, cause, None);
            }
            Stage::Shell => queue_shell(process, cause),
            _ => unreachable!("the cleanup queue holds a process on its stages"),
        }
    }
}

/// Adds a reference to the shell of `process`: an object in its pools
/// that it pays for holds one (spec 7.8), so its pages stay until the
/// object's slot went back, and so does its exit slot while it stands in
/// the queue of the exit channel (spec 6.5).
pub fn retain_shell(process: NonNull<Process>) {
    // SAFETY: the caller holds a reference to the process; only the field
    // is touched, and `refs` checks the object.
    unsafe {
        refs(process).check();
        let p = process.as_ptr();
        (*p).shell_refs = (*p)
            .shell_refs
            .checked_add(1)
            .unwrap_or_else(|| kcore::fail_here!("shell references overflow"));
    }
}

/// Drops a reference to the shell of `process`: a child's to its parent at
/// the child's shell portion (`free`), an object's to its payer once its
/// slot went back, or the exit slot's once receive or the stage Close took
/// it; the last reference of either kind queues the shell at `cause`.
///
/// # Safety
/// The reference is the caller's, and the caller does not use it afterwards.
pub unsafe fn release_shell(process: NonNull<Process>, cause: u8) {
    // SAFETY: the caller's reference keeps the object alive until here;
    // only the fields are touched, the count through `refs`.
    unsafe {
        let refs = refs(process).get();
        let p = process.as_ptr();
        (*p).shell_refs = (*p)
            .shell_refs
            .checked_sub(1)
            .unwrap_or_else(|| kcore::fail_here!("a shell is released once too often"));
        #[cfg(feature = "teardown-trace")]
        if (*p).shell_refs == 0 {
            trace("release_shell", process, cause);
        }
        if (*p).shell_refs == 0 && refs == 0 && (*p).stage == Stage::Shell {
            queue_shell(process, cause);
        }
    }
}

/// The links of `child`, a process in its parent's list.
///
/// # Safety
/// `child` is alive and in the list; nothing else borrows its links.
unsafe fn child_links<'a>(child: NonNull<Process>) -> &'a mut ChildLinks {
    // SAFETY: the caller's promise.
    unsafe { (*child.as_ptr()).child_siblings.as_mut() }.must("a child in the list")
}

/// Makes `child`, a process `create` just made with a quota the parent
/// paid, a child of `parent`, which lives (spec 4): the child holds a
/// reference to its parent's shell until its own shell goes, and stands at
/// the head of its parent's list of children until its stage Quota.
/// `create_child` comes here; init and the kernel tests' processes
/// (`create_init`, `create_root`) have no parent.
fn adopt(parent: NonNull<Process>, child: NonNull<Process>) {
    crate::obj::assert_held();
    // SAFETY: the caller holds references to both; only the fields of the
    // tree are touched.
    unsafe {
        let (p, c) = (parent.as_ptr(), child.as_ptr());
        assert!(
            (*p).stage == Stage::Whole && (*c).parent.is_none(),
            "a child of a process that ended, or with a parent already"
        );
        (*p).shell_refs = (*p).shell_refs.checked_add(1).must("children overflow");
        (*c).parent = Some(parent);
        let old = (*p).children;
        (*c).child_siblings = Some(ChildLinks {
            prev: None,
            next: old,
        });
        if let Some(o) = old {
            child_links(o).prev = Some(child);
        }
        (*p).children = Some(child);
    }
}

// The poison of a shell that went (Live::gone) reaches its count.
const _: () = ::core::assert!(core::mem::offset_of!(Process, refs) >= 8);

/// Ends `process` with `reason` unless it ended before, when the first
/// reason stays: process_exit, process_kill, a fault at EL0 and the stage
/// Stop of its parent come here. From the record of the reason on,
/// thread_start, thread_create and mem_map of the process give BAD_STATE.
/// In the call itself only the running thread leaves the scheduler for
/// good, when it is one of the process's, and the process is queued for
/// its teardown at `cause`, the effective priority of the thread that made
/// the call or the fault (`begin`): its other threads leave at its stage
/// Threads, and its stage Stop follows, both at its ceiling; the rest runs
/// at the level of the cause, and what the teardown releases is queued at
/// that level too. The running thread never runs again and may be gone
/// afterwards, so the caller leaves through sched::resume. When the
/// process is init, the run ends (`init_ended`). True when the process
/// ended here. O(1).
///
/// # Safety
/// The caller holds a reference to `process`, or `process` is in its
/// parent's list.
pub unsafe fn end(process: NonNull<Process>, reason: ProcessState, cause: u8) -> bool {
    // SAFETY: the caller's reference keeps the process alive.
    let ended = unsafe { (*life(process)).end(reason) };
    if ended {
        // SAFETY: as above; the end was just recorded.
        unsafe { stop(process, cause) };
    }
    ended
}

/// A started thread of `process` ended through thread_exit; the last one
/// ends the process with code 0, with the thread's priority as the
/// `cause`. Threads that never started do not count. True when this ended
/// the process.
///
/// # Safety
/// As for `end`.
pub unsafe fn thread_exited(process: NonNull<Process>, cause: u8) -> bool {
    // SAFETY: the caller's reference keeps the process alive.
    let ended = unsafe { (*life(process)).exit() };
    if ended {
        // SAFETY: as above; the end was just recorded.
        unsafe { stop(process, cause) };
    }
    ended
}

/// A thread of `process` starts (thread::start): BAD_STATE once the
/// process has ended. The caller holds a reference to the process.
pub fn thread_started(process: NonNull<Process>) -> Result<(), Error> {
    // SAFETY: the caller's reference keeps the process alive.
    unsafe { (*life(process)).start() }
}

/// BAD_STATE once `process` has ended; the caller holds a reference.
pub fn check_alive(process: NonNull<Process>) -> Result<(), Error> {
    // SAFETY: the caller's reference keeps the process alive.
    if unsafe { (*life(process)).is_alive() } {
        Ok(())
    } else {
        Err(Error::BadState)
    }
}

/// Whether `process` lives, read without OBJ while another CPU may end it:
/// the window probe waits on it (window::exec_gap).
#[cfg(feature = "window-probe")]
pub fn alive_unlocked(process: NonNull<Process>) -> bool {
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    // SAFETY: the caller's reference keeps the process alive.
    unsafe { (*life(process)).is_alive() }
}

/// The process's life, as a raw pointer to its field (see `refs`). Test
/// builds stop a process that went, as `Refs::check` does.
///
/// # Safety
/// `process` is alive.
unsafe fn life(process: NonNull<Process>) -> *mut Life {
    // SAFETY: the caller's promise; the count is only checked.
    unsafe { refs(process) }.check();
    // SAFETY: the caller's promise.
    unsafe { &raw mut (*process.as_ptr()).life }
}

/// The part of an end that runs in the call, once its reason was just
/// recorded: the running thread, when it is one of the process's, leaves
/// the scheduler and loses the kernel's reference, which may queue it for
/// cleanup at `cause`, though it stays in the list until its portion or
/// the stage Buffers; then the teardown begins at `cause` (spec 7.7), its
/// stage Threads taking the other threads off a portion at a time. No
/// other thread of the process runs meanwhile: none has an effective
/// priority above the ceiling, and the cleanup queue wins over threads of
/// its level. O(1).
///
/// # Safety
/// As for `end`.
unsafe fn stop(process: NonNull<Process>, cause: u8) {
    let p = process.as_ptr();
    // The process is ending: no thread of it enters EL0 again, whichever
    // core selects it before the stage Threads takes it off.
    // SAFETY: the caller's reference keeps the process alive.
    unsafe { control::mark_ending(process) };
    // A debugger hears of the end.
    crate::debug::process_ended(process, cause);
    // SAFETY: the caller's reference keeps the process alive; the running
    // thread is alive and holds its process.
    unsafe {
        let running = sched::running().filter(|t| t.as_ref().process() == process);
        if let Some(t) = running {
            sched::exit(t, cause);
        }
        begin(process, cause, running);
    }
    // SAFETY: as above.
    let (init, state) = unsafe { ((*p).init, (*life(process)).state()) };
    if init {
        init_ended(state);
    }
}

/// Init ended (spec 7.9): init lives for good, and any end of it is a
/// panic, except an exit with abi::INIT_END_OFF or abi::INIT_END_RESET,
/// which print one line and call PSCI SYSTEM_OFF or SYSTEM_RESET. Any
/// other exit panics with the line «init exited with code N», which
/// xtask takes as the end of a run of the test init; a fault or a kill
/// panics with its report. In test builds the running test judges init's
/// end, and the tests go on (testpoint::init_ended).
fn init_ended(state: ProcessState) -> ! {
    crate::testpoint::init_ended();
    match kcore::process::init_end(state) {
        kcore::process::InitEnd::Off => {
            crate::panicking::take_console();
            // The last line names what follows: no off is promised where a reset comes.
            if crate::psci::stop_resets() {
                kprintln!("stafeto: power off asked, this kernel resets the machine");
            } else {
                kprintln!("stafeto: system off");
            }
            crate::psci::stop_end()
        }
        kcore::process::InitEnd::Reset => {
            crate::panicking::take_console();
            kprintln!("stafeto: system reset");
            crate::psci::system_reset()
        }
        kcore::process::InitEnd::Panic => {}
    }
    // The probe of an exception report during which a second CPU panics:
    // init's end faults the kernel before the panic below is reached.
    #[cfg(feature = "wdog-exception-report")]
    if crate::watchdog::armed() {
        // SAFETY: an undefined instruction goes to the kernel's own vector,
        // which reports and stops the machine.
        unsafe { core::arch::asm!("udf #0") };
    }
    match state {
        ProcessState::Exited { code } => ::core::panic!("init exited with code {code}"),
        ProcessState::Fault { esr, far, elr } => {
            ::core::panic!("init terminated by a fault: ESR={esr:#x} FAR={far:#x} ELR={elr:#x}")
        }
        ProcessState::Killed => ::core::panic!("init terminated: Killed"),
        _ => panic!("init ended in a state that a process cannot end in"),
    }
}

/// Marks `process` as init (spec 13.3): its end ends the run.
pub fn set_init(process: NonNull<Process>) {
    // SAFETY: the caller holds a reference to the process.
    unsafe { (*process.as_ptr()).init = true };
}

/// Takes the mark of init back (the kernel tests).
#[cfg(feature = "ktest")]
pub fn clear_init(process: NonNull<Process>) {
    // SAFETY: the caller holds a reference to the process.
    unsafe { (*process.as_ptr()).init = false };
}

/// Whether `process` is init.
pub fn is_init(process: NonNull<Process>) -> bool {
    // SAFETY: the caller holds a reference to the process; only the field
    // is read.
    unsafe { (*process.as_ptr()).init }
}

/// LIMIT_REACHED when `process` has abi::MAX_THREADS threads that have
/// not ended (spec 8): thread::create asks before it takes a slot.
pub fn thread_room(process: NonNull<Process>) -> Result<(), Error> {
    // SAFETY: the caller holds a reference to the process; only the field
    // is read.
    if unsafe { (*process.as_ptr()).thread_count } < MAX_THREADS {
        Ok(())
    } else {
        Err(Error::LimitReached)
    }
}

/// Puts `t`, a new thread of `process`, at the head of its threads, after
/// `thread_room` let it.
pub fn add_thread(process: NonNull<Process>, t: NonNull<Thread>) {
    crate::obj::assert_held();
    // SAFETY: the process and its threads are alive, and a thread holds a
    // reference to its process; only the list's fields are touched.
    unsafe {
        let p = process.as_ptr();
        (*p).thread_count += 1;
        let old = (*p).threads;
        (*t.as_ptr()).siblings = Some(Siblings {
            prev: None,
            next: old,
        });
        if let Some(o) = old {
            sibling(o).prev = Some(t);
        }
        (*p).threads = Some(t);
    }
}

/// Takes `t` out of its process's threads, if it is there: when it exits,
/// at the stage Buffers, or when it goes.
///
/// # Safety
/// `t` is a live thread of `process`.
pub unsafe fn remove_thread(process: NonNull<Process>, t: NonNull<Thread>) {
    crate::obj::assert_held();
    // SAFETY: the caller's promise; only the list's fields are touched.
    unsafe {
        let Some(Siblings { prev, next }) = (*t.as_ptr()).siblings.take() else {
            return;
        };
        let p = process.as_ptr();
        (*p).fold_time(t.as_ref());
        (*p).thread_count -= 1;
        // The cursor of the stage Threads never names a thread that left.
        if (*p).threads_next == Some(t) {
            (*p).threads_next = next;
        }
        match prev {
            Some(q) => sibling(q).next = next,
            None => (*p).threads = next,
        }
        if let Some(n) = next {
            sibling(n).prev = prev;
        }
    }
}

/// The debug session of `process`, if one holds it.
pub fn debug_session(process: NonNull<Process>) -> Option<NonNull<Debugger>> {
    // SAFETY: the caller holds the process; only the field is read.
    unsafe { (*process.as_ptr()).debug }
}

/// Links or unlinks the debug session of `process`, under OBJ.
pub fn set_debug_session(process: NonNull<Process>, session: Option<NonNull<Debugger>>) {
    crate::obj::assert_held();
    // SAFETY: the caller holds the process; only the field is written.
    unsafe { (*process.as_ptr()).debug = session };
}

/// `process` holds `copy`, whose frames its tables may name from now on.
pub fn keep_debug_copy(process: NonNull<Process>, copy: NonNull<Memory>) {
    crate::obj::assert_held();
    // SAFETY: the caller holds the process; only these fields are touched.
    unsafe { (*process.as_ptr()).patched = true };
    // SAFETY: as above.
    let held = unsafe { (*process.as_ptr()).debug_copy };
    if held == Some(copy) {
        return;
    }
    // An object of an earlier session: no page shows it.
    drop_debug_copy(process, 0);
    crate::memory::retain(copy);
    // SAFETY: as above.
    unsafe { (*process.as_ptr()).debug_copy = Some(copy) };
}

/// The reference of `process` to the debugger's copies goes, at `cause`, if
/// it has one. No descriptor of the process names a frame of theirs any more.
pub fn drop_debug_copy(process: NonNull<Process>, cause: u8) {
    crate::obj::assert_held();
    // SAFETY: the caller holds the process; only the field is taken.
    let held = unsafe { (*process.as_ptr()).debug_copy.take() };
    if let Some(copy) = held {
        // SAFETY: the reference was the process's.
        unsafe { crate::memory::release(copy, cause) };
    }
}

/// Whether a copy of the debugger was ever shown in `process`, which the
/// caller holds.
pub fn was_patched(process: NonNull<Process>) -> bool {
    // SAFETY: the caller holds the process; only the field is read.
    unsafe { (*process.as_ptr()).patched }
}

/// The instruction word at `va` of `process`, if a page maps it.
pub fn word_at(process: NonNull<Process>, va: u64) -> Option<u32> {
    let (pa, _) = translate(process, (va & !(PAGE_SIZE - 1)) as usize)?;
    let at = (pa & !(PAGE_SIZE - 1)) + (va & (PAGE_SIZE - 1) & !3);
    // SAFETY: a page of a program is RAM that the linear map covers.
    Some(unsafe { crate::mm::phys::linear(at).cast::<u32>().read_volatile() })
}

/// The deliberate break of the copies: the words of `frame` go into the page
/// `va` of `process`, which its object's other mappings show too.
pub fn write_through(process: NonNull<Process>, va: u64, frame: u64) {
    if let Some((pa, _)) = translate(process, va as usize) {
        // SAFETY: two pages of RAM that the linear map covers.
        unsafe {
            core::ptr::copy_nonoverlapping(
                crate::mm::phys::linear(frame),
                crate::mm::phys::linear(pa & !(PAGE_SIZE - 1)),
                PAGE_SIZE as usize,
            );
        }
    }
}

/// The thread of `process` with thread number `n` (abi: from 1) that has not
/// ended, if any. Under OBJ, O(1).
pub fn thread_numbered(process: NonNull<Process>, n: u64) -> Option<NonNull<Thread>> {
    let t = sched::thread_on(usize::try_from(n.checked_sub(1)?).ok()?)?;
    // SAFETY: the table of numbers holds live threads.
    (unsafe { t.as_ref() }.process() == process).then_some(t)
}

/// The thread of `process` with the smallest number past `after`, with that
/// number. Walks the list of threads, at most abi::MAX_THREADS.
pub fn next_thread(process: NonNull<Process>, after: u64) -> Option<(u64, NonNull<Thread>)> {
    let mut found: Option<(u64, NonNull<Thread>)> = None;
    // SAFETY: the caller holds the process; only the list of threads is read.
    unsafe {
        let mut next = (*process.as_ptr()).threads;
        while let Some(t) = next {
            let n = u64::from(thread::number(t));
            if n > after && found.is_none_or(|(best, _)| n < best) {
                found = Some((n, t));
            }
            next = (*t.as_ptr()).siblings.and_then(|s| s.next);
        }
    }
    found
}

/// LIMIT_REACHED when `process` pays for abi::MAX_TIMERS timers (spec 10):
/// timer::create asks before it takes a slot of the channel or of the pool.
pub fn timer_room(process: NonNull<Process>) -> Result<(), Error> {
    // SAFETY: the caller holds a reference to the process; only the pool
    // is read.
    if unsafe { (*process.as_ptr()).pools.timers.in_use() } < MAX_TIMERS as usize {
        Ok(())
    } else {
        Err(Error::LimitReached)
    }
}

/// The queue of the requests `process` accepted (Process::accepted), which
/// changes together with the states of the clients in it: reached only
/// under OBJ, which `_locked` shows (sched::locked).
///
/// # Safety
/// `process` is alive.
pub unsafe fn accepted(
    process: NonNull<Process>,
    _locked: &mut Scheduler<Thread>,
) -> &mut ReadyQueue<Slot<Owner>> {
    // SAFETY: the caller's promise; only the field is borrowed.
    unsafe { &mut (*process.as_ptr()).accepted }
}

/// The links of `t`, a thread in its process's list.
///
/// # Safety
/// `t` is alive and in the list; nothing else borrows its links.
unsafe fn sibling<'a>(t: NonNull<Thread>) -> &'a mut Siblings {
    // SAFETY: the caller's promise.
    unsafe { (*t.as_ptr()).siblings.as_mut() }.must("a thread in the list")
}

/// Maps the frame at `pa` at page `va` of the process with `attrs`; the
/// tables it takes are charged to the process. INVALID_ARGS for a page
/// that is mapped already or outside the lower half, NO_MEMORY when the
/// quota or the frames run out for a table, BAD_STATE once the stage
/// Space took the space.
pub fn map_page(process: NonNull<Process>, va: usize, pa: u64, attrs: Attrs) -> Result<(), Error> {
    // SAFETY: the caller holds a reference to the process; only the fields
    // are borrowed (see `refs`).
    let (space, quota) = unsafe {
        let p = process.as_ptr();
        (&mut (*p).space, &mut (*p).quota)
    };
    let space = space.as_mut().ok_or(Error::BadState)?;
    Ok(space.map(va, pa, PAGE_SIZE, attrs, quota)?)
}

/// Unmaps page `va` of the process and drops its TLB entry; returns the
/// frame it mapped, or None when nothing maps it or the stage Space took
/// the space: its ASID went then, and with it every TLB entry.
pub fn unmap_page(process: NonNull<Process>, va: usize) -> Option<u64> {
    // SAFETY: as in `map_page`.
    let space = unsafe { &mut (*process.as_ptr()).space };
    space.as_mut()?.unmap(va).ok()
}

/// What page `va` of the process translates to: the frame and the leaf
/// descriptor; None when nothing maps it or the stage Space took the
/// space.
pub fn translate(process: NonNull<Process>, va: usize) -> Option<(u64, u64)> {
    // SAFETY: as in `map_page`.
    let space = unsafe { &(*process.as_ptr()).space };
    space.as_ref()?.translate(va)
}

#[cfg(feature = "ktest")]
pub use test_access::{has_accepted, in_use, mapping, mappings, parent, progress};

/// What the kernel tests read and steer here (crate::ktest).
#[cfg(feature = "ktest")]
mod test_access {
    use super::*;

    /// Processes whose shells have not gone.
    pub fn in_use() -> usize {
        LIVE.count()
    }

    /// The parent of `process`, which the test holds.
    pub fn parent(process: NonNull<Process>) -> Option<NonNull<Process>> {
        // SAFETY: the test holds a reference to the process; only the field is
        // read.
        unsafe { (*process.as_ptr()).parent }
    }

    /// Whether requests the threads of `process`, which the test holds,
    /// accepted wait for their replies.
    pub fn has_accepted(process: NonNull<Process>) -> bool {
        // SAFETY: the test holds a reference to the process; only the mask
        // of the queue is read.
        sched::locked(|k| unsafe { !accepted(process, k.s).is_empty() })
    }

    /// The mappings of `process`, which the test holds.
    pub fn mappings(process: NonNull<Process>) -> usize {
        // SAFETY: the test holds a reference to the process; only the table
        // is read.
        unsafe { maps::table(process) }.map_or(0, |t| t.len())
    }

    /// The mapping of exactly `pages` pages from `va` of `process`, which
    /// the test holds.
    pub fn mapping(
        process: NonNull<Process>,
        va: usize,
        pages: u64,
    ) -> Option<kcore::maps::Mapping<NonNull<Memory>>> {
        // SAFETY: as in `mappings`.
        let table = unsafe { maps::table(process) }?;
        let index = table.find(va as u64, pages).ok()?;
        Some(*table.get(index))
    }

    /// How far the teardown of `process` came: its stage, the handles left in
    /// its table, and the tables of its space that went back.
    pub fn progress(process: NonNull<Process>) -> (Stage, u32, usize) {
        // SAFETY: the test holds a reference to the process, and nothing
        // runs its portions meanwhile.
        let p = unsafe { process.as_ref() };
        let tables = p.retired.as_ref().map_or(0, |r| r.freed());
        (p.stage, p.handles.len(), tables)
    }
}
