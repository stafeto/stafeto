// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Time stamps of the kernel (the build feature `stamps`, which no normal
//! or ci image has; `cargo xtask net-trace` turns it on). Each CPU keeps a
//! ring of RECORDS records of 16 bytes (kcore::stamps), in frames taken at
//! boot: the counter, the point, the CPU and a key. A record is written with
//! interrupts masked on the CPU that owns the ring, with no lock and no
//! atomic read-modify-write. The six points: an interrupt came in (`irq`), a
//! thread became ready with its cause (`ready`), a thread got the CPU
//! (`run`), an SGI was sent (`sgi_sent`) and received (`sgi_got`), the CPU
//! went into `wfi` and came out (`wfi`). object_info STAMPS reads a ring in
//! portions (`read`). Without the feature every function is empty and the
//! kernel is the one that has no stamps at all; object_info STAMPS is then an
//! unknown kind (INVALID_ARGS).

use crate::thread::Thread;
use core::ptr::NonNull;

/// Double the history for detail records (spec 16.5).
#[cfg(feature = "stamps")]
pub const RECORDS: usize = 8192 << (ORDER - 5);
#[cfg(feature = "stamps")]
const ORDER: u8 = 5 + cfg!(feature = "stamps-detail") as u8;
#[cfg(feature = "stamps")]
const _: () = ::core::assert!(RECORDS * abi::STAMPS_RECORD == (kcore::PAGE_SIZE as usize) << ORDER);

/// The sampler of the program counter of one CPU (the feature `stamps-pc`):
/// its own ring and its own deadline.
#[cfg(feature = "stamps-pc")]
pub struct Pc {
    ring: kcore::stamps::Ring,
    sampler: kcore::stamps::Sampler,
}

/// What one CPU keeps (`Local::stamps`).
#[cfg(feature = "stamps")]
pub struct Stamps {
    #[cfg(feature = "stamps-detail")]
    pub obj_start: core::sync::atomic::AtomicU64,
    #[cfg(feature = "stamps-detail")]
    pub obj_kind: core::sync::atomic::AtomicU8,
    ring: kcore::stamps::Ring,
    #[cfg(feature = "stamps-pc")]
    pc: Pc,
    /// 1 plus the number of the thread whose last record is a `run`, with no
    /// other record since: a thread that goes on after a call makes no second one.
    last_run: core::sync::atomic::AtomicU32,
    /// The cause that the code posting a notification names for the wake-up
    /// it makes (a timer, a device); 0 for none.
    origin: core::sync::atomic::AtomicU8,
}

#[cfg(feature = "stamps")]
impl Stamps {
    pub const fn new() -> Stamps {
        Stamps {
            #[cfg(feature = "stamps-detail")]
            obj_start: core::sync::atomic::AtomicU64::new(0),
            #[cfg(feature = "stamps-detail")]
            obj_kind: core::sync::atomic::AtomicU8::new(0),
            ring: kcore::stamps::Ring::new(),
            #[cfg(feature = "stamps-pc")]
            pc: Pc {
                ring: kcore::stamps::Ring::new(),
                sampler: kcore::stamps::Sampler::new(),
            },
            last_run: core::sync::atomic::AtomicU32::new(0),
            origin: core::sync::atomic::AtomicU8::new(0),
        }
    }
}

/// Gives CPU `index`, which has not started or is the boot CPU, the memory
/// of its ring: 128 KiB, or 256 KiB with detail. A kernel with no such block has no
/// stamps on that CPU and says so.
#[cfg(feature = "stamps")]
pub fn init(index: usize) {
    #[cfg(feature = "stamps-pc")]
    init_pc(index);
    // A CPU that was refused leaves its block prepared, and the next CPU
    // takes the same index: the memory stays.
    if crate::arch::cpu::block(index)
        .local
        .stamps
        .ring
        .is_installed()
    {
        return;
    }
    let mut quota = kcore::quota::Account::new((RECORDS * abi::STAMPS_RECORD) as u64);
    match crate::mm::phys::alloc_zeroed(ORDER, &mut quota) {
        Ok(frame) => {
            let words = (kcore::layout::LINEAR_BASE + frame.into_raw() as usize) as *mut u64;
            // SAFETY: the block is 2^ORDER frames of RAM that nothing else
            // uses and that live for good, the linear map covers them, and
            // RECORDS is a power of two.
            unsafe {
                crate::arch::cpu::block(index)
                    .local
                    .stamps
                    .ring
                    .install(words, RECORDS)
            };
        }
        Err(_) => log_line!("stamps     CPU {index}: no memory for the ring"),
    }
}

/// Gives CPU `index` the memory of its ring of samples (256 KiB, 64 frames).
#[cfg(feature = "stamps-pc")]
fn init_pc(index: usize) {
    const PC_ORDER: u8 = 6;
    const _: () = ::core::assert!(
        kcore::stamps::PC_RECORDS * abi::STAMPS_RECORD == (kcore::PAGE_SIZE as usize) << PC_ORDER
    );
    let pc = &crate::arch::cpu::block(index).local.stamps.pc;
    if pc.ring.is_installed() {
        return;
    }
    let mut quota =
        kcore::quota::Account::new((kcore::stamps::PC_RECORDS * abi::STAMPS_RECORD) as u64);
    match crate::mm::phys::alloc_zeroed(PC_ORDER, &mut quota) {
        Ok(frame) => {
            let words = (kcore::layout::LINEAR_BASE + frame.into_raw() as usize) as *mut u64;
            // SAFETY: the block is 2^PC_ORDER frames of RAM that nothing else
            // uses and that live for good, the linear map covers them, and
            // PC_RECORDS is a power of two.
            unsafe { pc.ring.install(words, kcore::stamps::PC_RECORDS) };
            pc.sampler
                .seed(((index as u64 + 1) << 20) ^ crate::arch::timer::now());
        }
        Err(_) => log_line!("stamps     CPU {index}: no memory for the ring of samples"),
    }
}

/// The mean period of the sampler: 1 ms.
#[cfg(feature = "stamps-pc")]
#[inline(always)]
fn pc_period() -> u64 {
    crate::arch::timer::frequency() / 1000
}

/// The deadline the timer arms, `next` (the scheduler's, which the sampler's
/// joins) at `now`, while a thread runs: a CPU that idles has no sample to
/// take, and the sampler wakes it for none. Without `stamps-pc` it is `next`.
#[inline(always)]
pub fn pc_deadline(running: bool, now: u64, next: Option<u64>) -> Option<u64> {
    #[cfg(feature = "stamps-pc")]
    {
        let pc = &crate::local::local().stamps.pc;
        // The kernel tests expect no interrupt they did not arm: their build has no deadline
        // of the sampler (the tests push samples themselves).
        if running && pc.ring.is_live() && !cfg!(feature = "ktest") {
            let due = pc.sampler.deadline(now, pc_period());
            return Some(next.map_or(due, |n| n.min(due)));
        }
    }
    // A deliberate difference in the code of a build with no sampler.
    #[cfg(all(feature = "break-pc-text", not(feature = "stamps-pc")))]
    let next = core::hint::black_box(next.map(|n| n.wrapping_add(running as u64 * now)));
    #[cfg(not(feature = "stamps-pc"))]
    let _ = (running, now);
    next
}

/// An interrupt came in from EL0 at `now` (the vector, with the program's
/// registers in `thread`): when the CPU's sampling deadline is due, the saved
/// address, the thread and its process go in the ring of samples.
#[inline(always)]
pub fn pc_entered(thread: NonNull<Thread>, now: u64) {
    #[cfg(feature = "stamps-pc")]
    {
        let pc = &crate::local::local().stamps.pc;
        if pc.ring.is_live() && before_cut(now) && pc.sampler.take(now, pc_period()) {
            // SAFETY: the running thread is alive and holds its process.
            let (elr, process) = unsafe {
                let t = thread.as_ref();
                (t.regs.elr, crate::process::serial(t.process()) as u16)
            };
            let elr = if cfg!(feature = "break-pc-address") {
                elr.wrapping_add(0x10_0000)
            } else {
                elr
            };
            let number = crate::thread::try_index(thread).unwrap_or(u16::MAX);
            pc.ring.push_words(abi::pack_pc(now, elr, number, process));
        }
    }
    #[cfg(not(feature = "stamps-pc"))]
    let _ = (thread, now);
}

/// The timer's interrupt is handled: when the sampling deadline came due with
/// no entry from EL0 behind it, it is counted as missed (the kernel ran, or
/// the CPU was idle) and skipped.
#[inline(always)]
pub fn pc_missed() {
    #[cfg(feature = "stamps-pc")]
    {
        let pc = &crate::local::local().stamps.pc;
        if pc.ring.is_live() {
            let now = crate::arch::timer::now();
            let idle = crate::sched::is_idle();
            pc.sampler.miss(now, pc_period(), idle);
        }
    }
}

#[cfg(feature = "stamps")]
#[inline(always)]
fn put(point: u8, key: u32) {
    let s = &crate::local::local().stamps;
    s.last_run.store(0, core::sync::atomic::Ordering::Relaxed);
    record(s, point, key);
}

#[cfg(feature = "stamps")]
#[inline(always)]
fn record(s: &Stamps, point: u8, key: u32) {
    let cpu = crate::arch::cpu::this().index() as u8;
    let now = crate::arch::timer::now();
    if before_cut(now) {
        s.ring.push(now, point, cpu, key);
    }
}

#[cfg(feature = "stamps")]
static STOP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);

#[cfg(feature = "stamps")]
pub fn deadline(ticks: u64) {
    STOP.store(ticks, core::sync::atomic::Ordering::Release);
}

#[cfg(feature = "stamps")]
#[inline(always)]
fn before_cut(now: u64) -> bool {
    // The deadline carries no other data.
    now < STOP.load(core::sync::atomic::Ordering::Relaxed)
}

#[cfg(feature = "stamps-detail")]
#[inline(always)]
pub fn detail(now: u64, point: u8, key: u32) {
    if before_cut(now) {
        let s = &crate::local::local().stamps;
        #[cfg(feature = "break-detail-last-run")]
        s.last_run.store(0, core::sync::atomic::Ordering::Relaxed);
        s.ring
            .push(now, point, crate::arch::cpu::this().index() as u8, key);
    }
}

/// An interrupt of line `intid` came in (not an SGI).
#[inline(always)]
pub fn irq(intid: u32) {
    #[cfg(feature = "stamps")]
    put(abi::STAMP_IRQ, intid);
    #[cfg(not(feature = "stamps"))]
    let _ = intid;
}

/// The thread `t`, taken out of a wait, becomes ready (or is told to by a
/// command to its CPU) for `cause` (abi::WAKE_*): the key holds its number,
/// the cause and its CPU.
#[inline(always)]
pub fn ready(t: NonNull<Thread>, cause: u8) {
    #[cfg(feature = "stamps")]
    {
        use core::sync::atomic::Ordering::Relaxed;
        let origin = crate::local::local().stamps.origin.load(Relaxed);
        let cause = if origin != 0 { origin } else { cause };
        let number = crate::thread::try_index(t).unwrap_or(u16::MAX);
        let cpu = crate::thread::cpu_of(t) as u32;
        put(
            abi::STAMP_READY,
            u32::from(number) | u32::from(cause) << 16 | cpu << 24,
        );
    }
    #[cfg(not(feature = "stamps"))]
    let _ = (t, cause);
}

/// The code that posts a notification for a timer or a device names it
/// (abi::WAKE_TIMER, WAKE_IRQ) around the post, and 0 after.
#[inline(always)]
pub fn origin(cause: u8) {
    #[cfg(feature = "stamps")]
    crate::local::local()
        .stamps
        .origin
        .store(cause, core::sync::atomic::Ordering::Relaxed);
    #[cfg(not(feature = "stamps"))]
    let _ = cause;
}

/// The thread `t` is about to get the CPU. A thread that goes on after a
/// call, with no other record since its last, makes no second record.
#[inline(always)]
pub fn run(t: NonNull<Thread>) {
    #[cfg(feature = "stamps")]
    {
        use core::sync::atomic::Ordering::Relaxed;
        let number = crate::thread::try_index(t).unwrap_or(u16::MAX);
        let s = &crate::local::local().stamps;
        if s.last_run.load(Relaxed) != u32::from(number) + 1 {
            record(s, abi::STAMP_RUN, u32::from(number));
            s.last_run.store(u32::from(number) + 1, Relaxed);
        }
    }
    #[cfg(not(feature = "stamps"))]
    let _ = t;
}

/// An SGI of the commands goes to CPU `to`; `sgi` says whether it is sent
/// (it is not when the target polls and the bell is enough).
#[inline(always)]
pub fn sgi_sent(to: usize, sgi: bool) {
    #[cfg(feature = "stamps")]
    put(abi::STAMP_SGI_SENT, to as u32 | u32::from(sgi) << 8);
    #[cfg(not(feature = "stamps"))]
    let _ = (to, sgi);
}

/// The SGI `intid` was received.
#[inline(always)]
pub fn sgi_got(intid: u32) {
    #[cfg(feature = "stamps")]
    put(abi::STAMP_SGI_GOT, intid);
    #[cfg(not(feature = "stamps"))]
    let _ = intid;
}

/// The CPU goes into `wfi` (`out` false) or came out of it (`out` true).
#[inline(always)]
pub fn wfi(out: bool) {
    #[cfg(feature = "stamps")]
    put(abi::STAMP_WFI, u32::from(out));
    #[cfg(not(feature = "stamps"))]
    let _ = out;
}

/// The holder `t` of a channel works at `level` while the top of the
/// channel's queue is `top`, above it, after a transition of `kind`
/// (abi::STAMP_HOLDER_*).
#[inline(always)]
pub fn holder(t: NonNull<Thread>, kind: u8, level: u8, top: u8) {
    #[cfg(feature = "stamps")]
    {
        let number = crate::thread::try_index(t).unwrap_or(u16::MAX);
        put(
            abi::STAMP_HOLDER,
            u32::from(number)
                | u32::from(kind & 3) << 16
                | u32::from(level & 63) << 18
                | u32::from(top & 63) << 24,
        );
    }
    #[cfg(not(feature = "stamps"))]
    let _ = (t, kind, level, top);
}

/// Every ring of the CPUs that are up stops taking records, for good
/// (abi::STAMPS_FREEZE).
#[cfg(feature = "stamps")]
pub fn freeze() {
    for cpu in 0..crate::smp::cpus() {
        let stamps = &crate::arch::cpu::block(cpu).local.stamps;
        stamps.ring.freeze();
        #[cfg(feature = "stamps-pc")]
        stamps.pc.ring.freeze();
    }
}

/// object_info STAMPS: up to abi::STAMPS_BATCH records of the ring of CPU
/// `cpu` from number `first` on, each to `put` (abi::INFO_STAMPS). None for
/// a CPU that is not up or has no ring.
#[cfg(feature = "stamps")]
pub fn read(
    cpu: usize,
    first: u64,
    put: impl FnMut(usize, [u64; 2]),
) -> Option<kcore::stamps::Batch> {
    if cpu >= crate::smp::cpus() {
        return None;
    }
    let ring = &crate::arch::cpu::block(cpu).local.stamps.ring;
    ring.is_installed().then(|| ring.read(first, put))
}

/// object_info STAMPS with `STAMPS_PC`: up to abi::STAMPS_BATCH samples of
/// the ring of CPU `cpu` from number `first` on, each to `put`.
#[cfg(feature = "stamps-pc")]
pub fn pc_read(
    cpu: usize,
    first: u64,
    put: impl FnMut(usize, [u64; 2]),
) -> Option<kcore::stamps::Batch> {
    if cpu >= crate::smp::cpus() {
        return None;
    }
    let ring = &crate::arch::cpu::block(cpu).local.stamps.pc.ring;
    ring.is_installed().then(|| ring.read(first, put))
}

/// object_info STAMPS with `STAMPS_PC_STATS`: the samples taken, the
/// deadlines missed with the kernel running and with the CPU idle, and the
/// mean period in ticks.
#[cfg(feature = "stamps-pc")]
pub fn pc_stats(cpu: usize) -> Option<[u64; 4]> {
    if cpu >= crate::smp::cpus() {
        return None;
    }
    let pc = &crate::arch::cpu::block(cpu).local.stamps.pc;
    let [taken, kernel, idle] = pc.sampler.counts();
    pc.ring
        .is_installed()
        .then_some([taken, kernel, idle, pc_period()])
}

/// A sample put in the ring of this CPU (the kernel tests).
#[cfg(all(feature = "stamps-pc", feature = "ktest"))]
pub fn pc_push_test(words: [u64; 2]) {
    crate::local::local().stamps.pc.ring.push_words(words);
}
