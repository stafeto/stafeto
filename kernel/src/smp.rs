// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The other CPUs (SMP stage 2): PSCI CPU_ON starts each CPU the device
//! tree lists at head.S's `secondary_entry` with the MMU off; the CPU
//! drops to EL1, turns its MMU on over the kernel's tables, sets up its
//! registers, its GIC interface and its timer, reports itself in its CPU
//! block, then schedules the threads placed on it (`sched::resume`) and
//! serves the kernel's SGIs.
//!
//! The probe of the SGIs lets every CPU ping every other and checks each
//! pong: what a sender wrote before its SGI is there when the SGI comes.

use crate::arch::{cache, cpu, gic, registers, symbols, timer};
use crate::boot::Boot;
use crate::mm::kmap::Secondaries;
use crate::psci;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use cpu::{CpuBlock, MAX_CPUS, UP};
use kboot::bootinfo::MPIDR_AFFINITY;
use kcore::cpus::Progress;
use kcore::gic::{Ack, SGI_ALIVE, SGI_CMD, SGI_GO, SGI_LOCK, SGI_LOG, SGI_PING, SGI_PONG};
use kcore::layout::image_pa;

/// What a CPU reads with its MMU and caches off, at the physical address
/// PSCI hands it in x0 (head.S `secondary_entry`): the translation
/// registers of CPU 0, the roots of the tables, the stack and the block of
/// the CPU. One cache line.
#[repr(C, align(64))]
struct StartBlock {
    mair: u64,
    tcr: u64,
    /// TTBR0 for the switch: the identity map of the kernel's GiB.
    ttbr0_identity: u64,
    ttbr1: u64,
    /// TTBR0 once the MMU is on: the empty table, as for the kernel.
    ttbr0_kernel: u64,
    stack_top: u64,
    cpu_block: u64,
}

const _: () = {
    ::core::assert!(core::mem::offset_of!(StartBlock, ttbr0_identity) == 16);
    ::core::assert!(core::mem::offset_of!(StartBlock, ttbr0_kernel) == 32);
    ::core::assert!(core::mem::offset_of!(StartBlock, cpu_block) == 48);
    ::core::assert!(core::mem::size_of::<StartBlock>() == 64);
};

struct StartBlocks(UnsafeCell<[StartBlock; MAX_CPUS]>);

// SAFETY: CPU 0 writes a block before it starts the CPU that reads it, and
// never again.
unsafe impl Sync for StartBlocks {}

static START: StartBlocks = StartBlocks(UnsafeCell::new(
    [const {
        StartBlock {
            mair: 0,
            tcr: 0,
            ttbr0_identity: 0,
            ttbr1: 0,
            ttbr0_kernel: 0,
            stack_top: 0,
            cpu_block: 0,
        }
    }; MAX_CPUS],
));

unsafe extern "C" {
    fn secondary_entry();
}

/// How long CPU 0 waits for a CPU to come up, or for the SGIs of the
/// probe, in seconds of the counter: far longer than either takes, short
/// enough to stop a machine that lost a CPU.
const WAIT_SECONDS: u64 = 2;

/// The CPUs that are up besides CPU 0: none until `start` brings them (zero
/// keeps the counter in .bss).
static UP_OTHERS: AtomicU32 = AtomicU32::new(0);

/// The number of CPUs that are up.
pub fn cpus() -> usize {
    UP_OTHERS.load(Ordering::Relaxed) as usize + 1
}

/// Says that `cpus` CPUs run, on a machine where this one runs alone: a
/// kernel test measures a section with the loops over that many, and says 1
/// again before it ends.
#[cfg(feature = "ktest")]
pub fn mark_running(cpus: usize) {
    UP_OTHERS.store(cpus as u32 - 1, Ordering::Relaxed);
}

/// The CPUs besides the boot one that have a stack, as `start` got it.
#[cfg(feature = "ktest")]
static STACKS: AtomicU32 = AtomicU32::new(0);

/// The CPUs besides the boot one that have a stack (ktest).
#[cfg(feature = "ktest")]
pub fn stacks() -> usize {
    STACKS.load(Ordering::Relaxed) as usize
}

/// Starts the CPUs chosen at the switch to the kernel tables (mm::kmap) and
/// waits for each to report. Without a PSCI conduit the kernel stays on one
/// CPU. A line of the log says how many CPUs were left out and why. Of those
/// chosen only `secondaries.stacks` have a stack: the rest are left out too.
/// A CPU that PSCI refuses is left out; one that PSCI accepts and that does
/// not come up stops the kernel.
pub fn start(boot: &Boot, secondaries: &Secondaries) {
    let stacks = secondaries.stacks;
    #[cfg(feature = "ktest")]
    STACKS.store(stacks as u32, Ordering::Relaxed);
    let info = &boot.info;
    let own = registers::mpidr_el1() & MPIDR_AFFINITY;
    if info.cpus.as_slice().iter().all(|&m| m == own) {
        return;
    }
    if info.psci == kboot::bootinfo::PsciConduit::None {
        kprintln!("smp        no PSCI conduit: one CPU");
        return;
    }
    let chosen = secondaries.chosen;
    for (count, why) in [
        (
            chosen.left.past_limit,
            "past the count the kernel and its GIC take",
        ),
        (
            chosen.left.unreachable,
            "with an Aff0 no SGI reaches without the range selector",
        ),
        (chosen.left.no_frame, "with no redistributor frame"),
    ] {
        if count > 0 {
            kprintln!("smp        {count} CPUs left out, {why}");
        }
    }
    // CPU 0's own timer, which no thread has armed yet.
    let timer_ok = timer::self_test(timer::frequency() / 10_000);
    cpu::this()
        .timer_ok
        .store(timer_ok as u32, Ordering::Relaxed);
    let short = chosen.as_slice().len() - stacks;
    if short > 0 {
        kprintln!("smp        no memory for the stacks of other CPUs: {short} left out");
    }
    let mut up = 1;
    for &mpidr in chosen.as_slice() {
        // A refused CPU leaves its number, and the stack, to the next one.
        if up > stacks {
            break;
        }
        if start_one(boot, up, mpidr) {
            up += 1;
        }
    }
    UP_OTHERS.store(up as u32 - 1, Ordering::Relaxed);
}

/// Starts the CPU of `mpidr` as CPU `index`; false when PSCI refuses (CPU
/// not present, already on, denied): the kernel goes on with the CPUs it
/// has, and the next CPU of the tree takes the number. A CPU that PSCI
/// accepted and that does not come up stops the kernel: it may still come
/// up, and nothing could tell it to stay out.
#[inline(never)]
fn start_one(boot: &Boot, index: usize, mpidr: u64) -> bool {
    let block = cpu::prepare(index);
    let pa = |va: usize| image_pa(boot.kernel_pa, va);
    // SAFETY: the CPU of this block has not started: nothing else reads it.
    let start = unsafe { &mut (*START.0.get())[index] };
    *start = StartBlock {
        mair: registers::mair_el1(),
        tcr: registers::tcr_el1(),
        ttbr0_identity: pa(symbols::identity_table()),
        ttbr1: registers::ttbr1_el1(),
        ttbr0_kernel: pa(symbols::empty_table()),
        stack_top: block.stack_top() as u64,
        cpu_block: block as *const CpuBlock as u64,
    };
    // The CPU reads the block with its MMU and caches off, from memory:
    // clean it there before CPU_ON [G18].
    cache::clean_to_memory(
        start as *const StartBlock as usize,
        core::mem::size_of::<StartBlock>(),
    );
    let entry = pa(secondary_entry as *const () as usize);
    let context = pa(start as *const StartBlock as usize);
    #[cfg(feature = "cpu-on-refused")]
    let status = if mpidr & 0xff == 2 {
        Some(-2)
    } else {
        psci::cpu_on(mpidr, entry, context)
    };
    #[cfg(not(feature = "cpu-on-refused"))]
    let status = psci::cpu_on(mpidr, entry, context);
    if status != Some(0) {
        kprintln!(
            "smp        CPU_ON of MPIDR {mpidr:#x} refused: {status:?}; going on with the CPUs that are up"
        );
        return false;
    }
    let limit = timer::now() + WAIT_SECONDS * timer::frequency();
    while block.state.load(Ordering::Acquire) != UP {
        if timer::now() > limit {
            ::core::panic!("CPU {index} (MPIDR {mpidr:#x}) did not come up");
        }
        core::hint::spin_loop();
    }
    true
}

/// What CPU 0 says of each CPU: the boot report. The CPUs set the numbers
/// themselves.
pub fn report() {
    if cpus() < 2 {
        return;
    }
    for index in 0..cpus() {
        let b = cpu::block(index);
        kprintln!(
            "cpu {index}      MPIDR {:#x} EL{} timer {}",
            b.mpidr.load(Ordering::Relaxed),
            b.level.load(Ordering::Relaxed),
            if b.timer_ok.load(Ordering::Relaxed) != 0 {
                "ok"
            } else {
                "late"
            }
        );
    }
}

/// SCTLR_EL1 as each CPU other than CPU 0 reads it back once it has set its registers, 0 for one
/// that did not come up: the kernel test of EL0's registers runs on CPU 0 and compares all.
#[cfg(feature = "ktest")]
static SCTLR: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// The value of `SCTLR` for CPU `cpu`.
#[cfg(feature = "ktest")]
pub fn sctlr(cpu: usize) -> u64 {
    SCTLR[cpu].load(Ordering::Relaxed)
}

/// The code of a CPU other than CPU 0 from head.S, on its own stack with
/// its MMU on: the block it belongs to.
#[unsafe(no_mangle)]
extern "C" fn secondary_main(block: &'static CpuBlock) -> ! {
    cpu::attach(block);
    crate::arch::exceptions::init();
    #[cfg(not(feature = "break-secondary-sctlr"))]
    crate::arch::user::init_registers();
    #[cfg(feature = "ktest")]
    SCTLR[cpu::this().index()].store(karch::read_sysreg!("sctlr_el1"), Ordering::Relaxed);
    gic::init_secondary();
    timer::init_cpu();
    let timer_ok = timer::self_test(timer::frequency() / 10_000);
    block.mpidr.store(registers::mpidr_el1(), Ordering::Relaxed);
    block
        .level
        .store(registers::current_el() as u32, Ordering::Relaxed);
    block.timer_ok.store(timer_ok as u32, Ordering::Relaxed);
    crate::sched::init_cpu();
    block.state.store(UP, Ordering::Release);
    #[cfg(feature = "cpu1-overflow-probe")]
    if cpu::this().index() == 1 && probe_wait_report() {
        crate::arch::probe::recurse(0);
    }
    #[cfg(feature = "cpu1-guard-probe")]
    if cpu::this().index() == 1 && probe_wait_report() {
        let guard = cpu::this().stack_top() - kcore::layout::KERNEL_STACK_SIZE - 8;
        // SAFETY: the probe reads the guard page below this CPU's stack, which
        // is not mapped: the read faults and the report stops the machine.
        unsafe { core::ptr::read_volatile(guard as *const u64) };
    }
    #[cfg(feature = "cpu1-check-probe")]
    assert!(
        cpu::this().index() != 1 || (probe_wait_report() && core::hint::black_box(false)),
        "probe: a check fails on CPU 1"
    );
    // From here the CPU schedules the threads that are placed on it.
    crate::sched::resume()
}

/// `PING[to][from]`: `from` wrote it for `to` before the SGI. Reset by
/// `to`, which then answers.
static PING: Matrix = Matrix::new();
/// `PONG[to][from]`: the answer of `from` to a ping of `to`.
static PONG: Matrix = Matrix::new();
/// `GOT_PING[to][from]` and `GOT_PONG[to][from]`: what arrived, for the
/// check.
static GOT_PING: Matrix = Matrix::new();
static GOT_PONG: Matrix = Matrix::new();
/// `GO[cpu]`: CPU 0 asks the CPU to ping the others.
static GO: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(0) }; MAX_CPUS];
struct Matrix([[AtomicU8; MAX_CPUS]; MAX_CPUS]);

impl Matrix {
    const fn new() -> Matrix {
        Matrix([const { [const { AtomicU8::new(0) }; MAX_CPUS] }; MAX_CPUS])
    }

    fn at(&self, to: usize, from: usize) -> &AtomicU8 {
        &self.0[to][from]
    }
}

/// An SGI of the probe on the CPU that took it, acknowledged: the flags
/// the senders wrote name the pairs; each is read with acquire, after the
/// SGI, so that the sender's barrier shows. On a GICv2 the source of the SGI
/// must be the CPU interface of the sender whose flag is read. Ends the
/// interrupt. Out of line: `wcet bound` names it.
#[inline(never)]
pub fn handle(ack: Ack) {
    let me = cpu::this().index();
    let cpus = cpus();
    #[cfg(feature = "wdog-second-panic")]
    if me != 0 && crate::panicking::SECOND.swap(false, Ordering::Acquire) {
        panic!("the second panic of the probe");
    }
    match ack.intid() {
        SGI_PING => {
            for from in (0..cpus).filter(|&f| f != me) {
                if gic::sgi_from(&ack, from) && PING.at(me, from).swap(0, Ordering::Acquire) != 0 {
                    GOT_PING.at(me, from).store(1, Ordering::Relaxed);
                    PONG.at(from, me).store(1, Ordering::Release);
                    gic::send_sgi(from, SGI_PONG);
                }
            }
        }
        SGI_PONG => {
            for from in (0..cpus).filter(|&f| f != me) {
                if gic::sgi_from(&ack, from) && PONG.at(me, from).swap(0, Ordering::Acquire) != 0 {
                    GOT_PONG.at(me, from).store(1, Ordering::Relaxed);
                }
            }
        }
        // CPU 0 asks for it.
        SGI_GO if gic::sgi_from(&ack, 0) && GO[me].swap(0, Ordering::Acquire) != 0 => {
            ping_all(me, cpus)
        }
        // The commands are in the queues to this CPU: any sender's.
        SGI_CMD => {
            crate::watchdog::stamp();
            crate::cmd::drain()
        }
        // The watchdog asks for a sign of life (watchdog.rs).
        SGI_ALIVE => {
            #[cfg(feature = "hold-cpu-probe")]
            crate::syscall::held_if_asked();
            crate::watchdog::stamp();
        }
        // A record claimed the arming of the log's wake on this CPU: the post, one take
        // of `OBJ` in a turn of its own (`irq::deliver_log`, like `irq::deliver`).
        SGI_LOG => {
            // The feature `break-log-post` is the negative build: the claim is taken and
            // nothing is posted, which the check of the console's driver must say.
            if crate::log::take_wake() && !cfg!(feature = "break-log-post") {
                crate::irq::deliver_log();
            }
        }
        SGI_LOCK if gic::sgi_from(&ack, 0) && LOCK_GO[me].swap(0, Ordering::Acquire) != 0 => {
            lock_rounds(me)
        }
        #[cfg(feature = "console-probe")]
        SGI_LOCK if gic::sgi_from(&ack, 0) && CON_GO[me].swap(0, Ordering::Acquire) != 0 => {
            console_rounds(me)
        }
        _ => {}
    }
    gic::end(ack);
}

fn ping_all(me: usize, cpus: usize) {
    for to in (0..cpus).filter(|&t| t != me) {
        PING.at(to, me).store(1, Ordering::Release);
        gic::send_sgi(to, SGI_PING);
    }
}

/// The probe of the SGIs, on CPU 0, with every CPU up: each CPU pings each
/// other one and gets its pong. CPU 0 serves its own SGIs by polling. Stops
/// the kernel naming the pair whose ping or pong did not come (on a GICv2
/// also the pair whose SGI named another CPU interface as its source).
pub fn sgi_probe() {
    let cpus = cpus();
    if cpus < 2 {
        return;
    }
    for (to, go) in GO.iter().enumerate().take(cpus).skip(1) {
        go.store(1, Ordering::Release);
        gic::send_sgi(to, SGI_GO);
    }
    ping_all(0, cpus);
    // The pairs grow with the square of the CPUs: the limit is on the wait
    // for one more pong.
    let mut progress = Progress::new(timer::now());
    loop {
        crate::interrupt::poll();
        let missing = (0..cpus)
            .flat_map(|to| (0..cpus).map(move |from| (to, from)))
            .find(|&(to, from)| to != from && GOT_PONG.at(to, from).load(Ordering::Relaxed) == 0);
        let Some((to, from)) = missing else { break };
        let got = (0..cpus)
            .flat_map(|to| (0..cpus).map(move |from| (to, from)))
            .filter(|&(to, from)| GOT_PONG.at(to, from).load(Ordering::Relaxed) != 0)
            .count();
        if progress.stalled(got, timer::now(), WAIT_SECONDS * timer::frequency()) {
            ::core::panic!("SGI probe: the ping of CPU {to} to CPU {from} got no pong");
        }
    }
    for to in 0..cpus {
        for from in (0..cpus).filter(|&f| f != to) {
            if GOT_PING.at(to, from).load(Ordering::Relaxed) == 0 {
                ::core::panic!("SGI probe: CPU {to} never saw the ping of CPU {from}");
            }
        }
    }
    kprintln!(
        "sgi        {cpus} CPUs, all {} pairs: ping and pong ok",
        cpus * (cpus - 1)
    );
}

/// `LOCK_GO[cpu]`: CPU 0 asks the CPU to take part in the probe of OBJ.
static LOCK_GO: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(0) }; MAX_CPUS];
/// `LOCK_DONE[cpu]`: the CPU finished its rounds.
static LOCK_DONE: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(0) }; MAX_CPUS];
/// The longest wait for OBJ any CPU saw in the probe, in ticks.
static LOCK_WAIT: AtomicU64 = AtomicU64::new(0);
/// The sections all CPUs finished so far in the probe of OBJ: the watch
/// of CPU 0 looks for a stretch of WAIT_SECONDS in which it did not move.
static LOCK_SECTIONS: AtomicU64 = AtomicU64::new(0);

/// Sections each CPU takes in the probe of OBJ, at most.
const LOCK_ROUNDS: u64 = 2_000;

/// The time of the probe of OBJ in milliseconds: a CPU begins no round after it but its first.
/// Where the host has fewer cores than the machine has CPUs, every CPU behind one that is off
/// its core waits for it, and 16,000 sections of eight CPUs took up to 223 s.
const LOCK_MILLIS: u64 = 200;

/// The counter's value at which the time of the probe of OBJ is over; CPU 0 sets it before it
/// asks the others.
static LOCK_END: AtomicU64 = AtomicU64::new(0);

/// What the probe's sections change: a plain word, read, held for a few
/// instructions and written back. It is whole only if the sections exclude
/// each other.
struct Counter(UnsafeCell<u64>);

// SAFETY: the word is touched only inside a section under OBJ.
unsafe impl Sync for Counter {}

static COUNTER: Counter = Counter(UnsafeCell::new(0));

/// The rounds of one CPU in the probe of OBJ: each takes a section, and adds
/// one to the counter by a read, a pause and a write that another CPU in the
/// section would overwrite.
fn lock_rounds(me: usize) {
    let end = LOCK_END.load(Ordering::Relaxed);
    let mut longest = 0;
    for round in 0..LOCK_ROUNDS {
        let asked = timer::now();
        if round > 0 && asked > end {
            break;
        }
        let section = crate::obj::lock();
        longest = longest.max(timer::now() - asked);
        // SAFETY: inside the section under OBJ.
        unsafe {
            let word = COUNTER.0.get();
            let seen = word.read_volatile();
            for _ in 0..16 {
                core::hint::spin_loop();
            }
            word.write_volatile(seen + 1);
        }
        drop(section);
        LOCK_SECTIONS.fetch_add(1, Ordering::Relaxed);
    }
    LOCK_WAIT.fetch_max(longest, Ordering::Relaxed);
    LOCK_DONE[me].store(1, Ordering::Release);
}

/// The probe of the lock OBJ, on CPU 0, with every CPU up (aarch64.md, probe
/// 4): each CPU takes LOCK_ROUNDS sections at once, fewer when LOCK_MILLIS
/// pass before, and the counter that they add to must equal the sections
/// taken. Stops the kernel when it does not, or
/// when no CPU finishes a section in WAIT_SECONDS before all are done: a
/// ticket lock hands over in order, so the time of the probe grows with the
/// stalls of the host (a CPU that the host does not run holds up all the
/// CPUs behind it, and an emulator on a loaded host stalls them for
/// milliseconds), while a lock that is lost or held for good stops the
/// sections for good.
pub fn lock_probe() {
    let cpus = cpus();
    if cpus < 2 {
        return;
    }
    LOCK_END.store(
        timer::now() + LOCK_MILLIS * timer::frequency() / 1_000,
        Ordering::Relaxed,
    );
    for (to, go) in LOCK_GO.iter().enumerate().take(cpus).skip(1) {
        go.store(1, Ordering::Release);
        gic::send_sgi(to, SGI_LOCK);
    }
    lock_rounds(0);
    let mut seen = LOCK_SECTIONS.load(Ordering::Relaxed);
    let mut moved = timer::now();
    while (0..cpus).any(|c| LOCK_DONE[c].load(Ordering::Acquire) == 0) {
        let now = timer::now();
        let sections = LOCK_SECTIONS.load(Ordering::Relaxed);
        if sections != seen {
            seen = sections;
            moved = now;
        } else if now - moved > WAIT_SECONDS * timer::frequency() {
            panic!("lock probe: a CPU did not finish its rounds");
        }
        core::hint::spin_loop();
    }
    // SAFETY: every CPU finished its sections.
    let counter = unsafe { COUNTER.0.get().read_volatile() };
    // LOCK_DONE's Release and Acquire make every CPU's additions visible here.
    let expected = LOCK_SECTIONS.load(Ordering::Relaxed);
    ::core::assert!(
        counter == expected,
        "lock probe: {counter} of {expected} additions survived: OBJ does not exclude"
    );
    ::core::assert!(
        (cpus as u64..=LOCK_ROUNDS * cpus as u64).contains(&expected),
        "lock probe: {expected} sections of {cpus} CPUs"
    );
    kprintln!(
        "obj        {cpus} CPUs, {expected} sections: exclusion ok, longest wait {} ticks",
        LOCK_WAIT.load(Ordering::Relaxed)
    );
}

/// `CON_GO[cpu]`: CPU 0 asks the CPU to write the lines of the probe of the console.
#[cfg(feature = "console-probe")]
static CON_GO: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(0) }; MAX_CPUS];
/// `CON_DONE[cpu]`: the CPU wrote the lines of the phase.
#[cfg(feature = "console-probe")]
static CON_DONE: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(0) }; MAX_CPUS];
/// The CPUs that came to the start of a phase, summed over the phases: a CPU
/// writes once it sees the CPUs of this phase and the earlier ones there.
#[cfg(feature = "console-probe")]
static CON_READY: AtomicU64 = AtomicU64::new(0);
/// The phase now running: 0, 1 and 2 are the letters A, B and C of the lines.
#[cfg(feature = "console-probe")]
static CON_PHASE: AtomicU8 = AtomicU8::new(0);

/// Lines each CPU writes in a phase of the probe of the console.
#[cfg(feature = "console-probe")]
pub const CON_LINES: usize = 100;

/// One CPU's lines of a phase: it waits for the others at the start, then writes
/// CON_LINES lines of 63 bytes with `kprintln!`, `smp con P C NN` and `x`s, as fast as
/// it can. CPU 0 writes to the port, the others into their logs, which show on the port
/// while the kernel has it.
#[cfg(feature = "console-probe")]
fn console_rounds(me: usize) {
    let phase = CON_PHASE.load(Ordering::Acquire);
    let cpus = cpus() as u64;
    CON_READY.fetch_add(1, Ordering::AcqRel);
    while CON_READY.load(Ordering::Acquire) < cpus * (u64::from(phase) + 1) {
        core::hint::spin_loop();
    }
    let letter = char::from(b'A' + phase);
    for n in 0..CON_LINES {
        kprintln!("smp con {letter} {me} {n:02} {:x<48}", "");
    }
    CON_DONE[me].store(1, Ordering::Release);
}

/// The probe of the console's lines, on CPU 0, with every CPU up (xtask smp-console): in
/// three phases every CPU writes CON_LINES lines at once. A: the kernel has the port. B:
/// a device window covers it, as a driver's does: no line of the kernel may reach the
/// port, CPU 0's included. C: the window is gone. Then the machine powers off, so that no
/// init shows what the logs hold.
#[cfg(feature = "console-probe")]
pub fn console_probe() {
    let cpus = cpus();
    for phase in 0..3u8 {
        if phase == 1 {
            crate::console::window_made(0x0900_0000, 1);
        }
        for done in &CON_DONE {
            done.store(0, Ordering::Release);
        }
        CON_PHASE.store(phase, Ordering::Release);
        for (to, go) in CON_GO.iter().enumerate().take(cpus).skip(1) {
            go.store(1, Ordering::Release);
            gic::send_sgi(to, SGI_LOCK);
        }
        console_rounds(0);
        let limit = timer::now() + WAIT_SECONDS * timer::frequency();
        while (0..cpus).any(|c| CON_DONE[c].load(Ordering::Acquire) == 0) {
            if timer::now() > limit {
                panic!("console probe: a CPU did not finish its lines");
            }
            core::hint::spin_loop();
        }
        if phase == 1 {
            crate::console::window_gone(0x0900_0000, 1);
        }
    }
    kprintln!("smp con done");
    crate::console::drain();
    crate::psci::system_off()
}

/// What the probe of the period retires: a node, and whether the period
/// that its retirement started has ended.
struct ProbeNode(UnsafeCell<crate::qsbr::Deferred>);

// SAFETY: the node is retired once, by CPU 0, which frees it itself.
unsafe impl Sync for ProbeNode {}

static PROBE_NODE: ProbeNode = ProbeNode(UnsafeCell::new(crate::qsbr::Deferred::new()));
static PROBE_DONE: AtomicU8 = AtomicU8::new(0);

unsafe fn probe_reclaim(_: core::ptr::NonNull<crate::qsbr::Deferred>) {
    PROBE_DONE.store(1, Ordering::Release);
}

/// The probe of the period of reclamation with every CPU up: CPU 0 retires
/// an object and passes its own quiescent points until the object is freed,
/// which needs a point of each other CPU after the retirement (qsbr). Stops
/// the kernel when no period ends in WAIT_SECONDS.
pub fn qsbr_probe() {
    let cpus = cpus();
    if cpus < 2 {
        return;
    }
    let began = timer::now();
    // SAFETY: the node is in no list and stays in place for good.
    unsafe {
        crate::qsbr::retire(
            core::ptr::NonNull::new_unchecked(PROBE_NODE.0.get()),
            probe_reclaim,
        )
    };
    let limit = began + WAIT_SECONDS * timer::frequency();
    while PROBE_DONE.load(Ordering::Acquire) == 0 {
        if timer::now() > limit {
            ::core::panic!("qsbr probe: no period ended with {cpus} CPUs up");
        }
        crate::qsbr::quiesce();
        core::hint::spin_loop();
    }
    kprintln!(
        "qsbr       {cpus} CPUs: a period ended after {} ticks",
        timer::now() - began
    );
}

/// Set when CPU 0 has printed the whole boot report: the probe of a failing
/// check on CPU 1 waits for it, so that its panic report does not interleave
/// with the report lines on the serial line.
#[cfg(any(
    feature = "cpu1-check-probe",
    feature = "cpu1-overflow-probe",
    feature = "cpu1-guard-probe"
))]
static REPORTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// CPU 0 has printed the whole boot report.
#[cfg(any(
    feature = "cpu1-check-probe",
    feature = "cpu1-overflow-probe",
    feature = "cpu1-guard-probe"
))]
pub fn boot_report_done() {
    REPORTED.store(true, Ordering::Release);
}

/// The probe waits for the end of the boot report; true when it came.
#[cfg(any(
    feature = "cpu1-check-probe",
    feature = "cpu1-overflow-probe",
    feature = "cpu1-guard-probe"
))]
fn probe_wait_report() -> bool {
    while !REPORTED.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    true
}
