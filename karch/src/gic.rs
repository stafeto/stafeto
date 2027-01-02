// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! GIC driver (spec 9), GICv2 or GICv3 as the device tree names it: the
//! distributor, and this CPU's interface (GICv2) or redistributor and
//! system registers (GICv3), reached through the linear map at the
//! addresses from the device tree. Inside the kernel PSTATE keeps
//! interrupts masked (spec 8.1): the kernel sleeps in `wfi`, which a
//! pending interrupt ends all the same, and acknowledges the interrupt
//! itself.

use super::cpu::{self, CpuHeader};
use super::mmio;
use super::registers;
use crate::read_sysreg;
use core::arch::asm;
use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use kboot::bootinfo::{BootInfo, GIC_REGIONS, Gic, GicVersion, MAX_CPUS, Region};
use kcore::gic::{
    self, Ack, CTLR_ENABLE, DEFAULT_PRIORITY, FIRST_SPI, Frame, GICC_CTLR, GICC_EOIR, GICC_IAR,
    GICC_PMR, GICD_CTLR, GICD_CTLR_RWP, GICD_CTLR_V3, GICD_ICACTIVER, GICD_ICENABLER, GICD_ICPENDR,
    GICD_IGROUPR, GICD_IPRIORITYR, GICD_IROUTER, GICD_ISENABLER, GICD_ITARGETSR, GICD_SGIR,
    GICD_TYPER, GICR_CTLR, GICR_CTLR_RWP, GICR_TYPER, GICR_WAKER, ICC_SRE_SRE, LPI_GATE_MASK,
    PRIORITY_MASK, SGI_ALIVE, SGI_CMD, SGI_FRAME, SGI_GO, SGI_LOCK, SGI_LOG, SGI_PING, SGI_PONG,
    WAKER_CHILDREN_ASLEEP, WAKER_PROCESSOR_SLEEP,
};
use kcore::layout::LINEAR_BASE;
use kcore::must::Must;

/// Whether `init` found a GICv3 in the device tree.
static V3: AtomicBool = AtomicBool::new(false);
/// Virtual addresses of the distributor, and of the CPU interface (GICv2,
/// the same address on every CPU: its registers are banked); zero until
/// `init`. On a GICv3 each CPU's redistributor, its RD_base frame, is in
/// its block (`cpu_base`).
static DIST: AtomicUsize = AtomicUsize::new(0);
static CPU: AtomicUsize = AtomicUsize::new(0);
/// The windows over the redistributor regions of a GICv3, the virtual
/// address and size of each, where every CPU finds its own; an unused one
/// has address 0.
static WINDOWS: [(AtomicUsize, AtomicUsize); GIC_REGIONS - 1] =
    [const { (AtomicUsize::new(0), AtomicUsize::new(0)) }; GIC_REGIONS - 1];
/// The lines of the distributor, from GICD_TYPER at `init`.
static LINE_COUNT: AtomicU32 = AtomicU32::new(0);

/// Polls of a Register Write Pending or a waking redistributor before the
/// kernel gives the GIC up: only a broken GIC takes that long.
const POLLS: u32 = 1_000_000;

fn kind() -> GicVersion {
    if V3.load(Ordering::Relaxed) {
        GicVersion::V3
    } else {
        GicVersion::V2
    }
}

fn base(block: &AtomicUsize) -> usize {
    let base = block.load(Ordering::Relaxed);
    assert!(base != 0, "the GIC is used before gic::init");
    base
}

fn read(at: usize) -> u32 {
    // SAFETY: `init` stored the base of a GIC block the kernel tables map as
    // device memory; `at` is a register of that block.
    unsafe { mmio::read32(at) }
}

fn write(at: usize, value: u32) {
    // SAFETY: as in `read`.
    unsafe { mmio::write32(at, value) }
}

/// Writes a system register of the GICv3 CPU interface; the ISB makes the
/// write take effect before the next instruction [G15].
macro_rules! write_icc {
    ($name:literal, $value:expr) => {
        // SAFETY: the GICv3 CPU interface affects only interrupts, which
        // PSTATE masks in the kernel.
        unsafe {
            asm!(concat!("msr ", $name, ", {}"), "isb", in(reg) u64::from($value), options(nostack, preserves_flags))
        }
    };
}

/// Polls the register at `at` until `bits` are clear; a GIC that keeps
/// them set stops the kernel, naming the register.
fn wait_clear(at: usize, bits: u32, what: &str) {
    for _ in 0..POLLS {
        if read(at) & bits == 0 {
            return;
        }
    }
    ::core::panic!("the GIC keeps {what} set");
}

/// The base of this CPU's own registers: the CPU interface of a GICv2, the
/// redistributor of this CPU on a GICv3.
fn cpu_base() -> usize {
    match kind() {
        GicVersion::V2 => base(&CPU),
        GicVersion::V3 => {
            let rd = cpu::this().gic.load(Ordering::Relaxed);
            assert!(rd != 0, "the GIC is used before gic::init on this CPU");
            rd
        }
    }
}

/// The block of `intid`'s registers: the distributor, or on a GICv3 for
/// SGIs and PPIs the SGI frame of this CPU's redistributor
/// (kcore::gic::frame).
fn block(intid: u32) -> usize {
    match (kind(), gic::frame(intid)) {
        (GicVersion::V3, Frame::Sgi) => cpu_base() + SGI_FRAME,
        _ => base(&DIST),
    }
}

/// Resets the GIC and turns it on, as the device tree names it (spec 9):
/// every line masked, clear of pending and active state, at DEFAULT_PRIORITY; shared
/// lines go to this CPU; the priority mask lets DEFAULT_PRIORITY through.
/// Runs once, at boot. On a GICv3 `redistributor_ready` runs once the
/// redistributor of the CPU is woken and its SGIs and PPIs reset (see
/// `init_v3_cpu`).
pub fn init(info: &BootInfo, redistributor_ready: impl FnOnce(Option<&BootInfo>, usize)) {
    let gic = info.gic.must("no GIC in the device tree");
    let [dist, cpu] = gic.mapped();
    assert!(DIST.load(Ordering::Relaxed) == 0, "gic::init runs once");
    V3.store(gic.version == GicVersion::V3, Ordering::Relaxed);
    DIST.store(LINEAR_BASE + dist.base as usize, Ordering::Relaxed);
    match gic.version {
        GicVersion::V2 => init_v2(cpu),
        GicVersion::V3 => init_v3(&gic, info, redistributor_ready),
    }
    enable_ipi();
}

/// Masks the `intids` of the block at `at`, clears them pending and
/// active and gives them DEFAULT_PRIORITY.
fn reset_lines(at: usize, intids: Range<u32>) {
    for intid in intids.clone().step_by(32) {
        for bank in [GICD_ICENABLER, GICD_ICPENDR, GICD_ICACTIVER] {
            write(at + gic::bit(bank, intid).0, u32::MAX);
        }
    }
    let priority = u32::from_ne_bytes([DEFAULT_PRIORITY; 4]);
    for intid in intids.step_by(4) {
        write(at + gic::byte(GICD_IPRIORITYR, intid).0, priority);
    }
}

/// GICv2 [G25]: the distributor, then the CPU interface at `cpu`.
fn init_v2(cpu: Region) {
    let dist = base(&DIST);
    CPU.store(LINEAR_BASE + cpu.base as usize, Ordering::Relaxed);
    write(dist + GICD_CTLR, 0);
    let lines = gic::lines(read(dist + GICD_TYPER));
    LINE_COUNT.store(lines, Ordering::Relaxed);
    reset_lines(dist, 0..lines);
    let targets = gic::spi_targets(own_interface());
    for intid in (FIRST_SPI..lines).step_by(4) {
        write(dist + gic::byte(GICD_ITARGETSR, intid).0, targets);
    }
    write(dist + GICD_CTLR, CTLR_ENABLE);
    enable_cpu_interface_v2();
}

/// This CPU's interface bit, from its banked GICD_ITARGETSR0 to 7
/// (kcore::gic::own_interface), which a GIC with one interface reads as 0:
/// interface 0 then. It goes into the CPU's block, where `send_sgi` finds
/// it [G25].
fn own_interface() -> u32 {
    let dist = base(&DIST);
    let banked = core::array::from_fn(|i| read(dist + GICD_ITARGETSR + 4 * i));
    let own = match gic::own_interface(banked) {
        0 => 1,
        own => own,
    };
    cpu::this().gic.store(own as usize, Ordering::Relaxed);
    own
}

/// The priority mask and the enable of this CPU's interface.
fn enable_cpu_interface_v2() {
    let cpu = base(&CPU);
    write(cpu + GICC_PMR, u32::from(PRIORITY_MASK));
    write(cpu + GICC_CTLR, CTLR_ENABLE);
}

/// ICC_CTLR_EL1 of this CPU, with its system registers on: the boot CPU
/// reads it before `init` to learn whether SGIs take a range (RSS).
pub fn boot_icc_ctlr() -> u64 {
    let sre = read_sysreg!("icc_sre_el1");
    write_icc!("icc_sre_el1", sre | ICC_SRE_SRE);
    read_sysreg!("icc_ctlr_el1")
}

/// GICD_TYPER of the distributor mapped at `dist`.
///
/// # Safety
///
/// The kernel tables map a GIC distributor at `dist`.
pub unsafe fn distributor_typer(dist: usize) -> u32 {
    // SAFETY: the caller vouches for the mapping.
    unsafe { mmio::read32(dist + GICD_TYPER) }
}

/// Whether the window of `size` bytes of redistributor frames mapped at
/// `window` holds the frame of the CPU of `mpidr`.
///
/// # Safety
///
/// The kernel tables map the redistributor region of a GICv3 there.
pub unsafe fn redistributor_present(window: usize, size: u64, mpidr: u64) -> bool {
    let typer = |at: u64| {
        // SAFETY: the caller vouches for the mapping; GICR_TYPER is a 64-bit
        // register of each RD_base frame in it.
        unsafe { mmio::read64(window + at as usize + GICR_TYPER) }
    };
    gic::find_redistributor(typer, size, gic::redistributor_affinity(mpidr)).is_some()
}

/// GICv3 [G39]: the distributor, with every line in Group 1 and the shared
/// ones routed to this CPU; this CPU's redistributor, found by its
/// affinity in the windows of the redistributor regions, and woken; then
/// the CPU interface through its system registers, which head.S opened at
/// EL2.
fn init_v3(gic: &Gic, info: &BootInfo, redistributor_ready: impl FnOnce(Option<&BootInfo>, usize)) {
    let dist = base(&DIST);
    write(dist + GICD_CTLR, 0);
    wait_clear(dist + GICD_CTLR, GICD_CTLR_RWP, "GICD_CTLR.RWP");
    let lines = gic::lines(read(dist + GICD_TYPER));
    LINE_COUNT.store(lines, Ordering::Relaxed);
    let mpidr = registers::mpidr_el1();
    for intid in (FIRST_SPI..lines).step_by(32) {
        write(dist + gic::bit(GICD_IGROUPR, intid).0, u32::MAX);
    }
    reset_lines(dist, FIRST_SPI..lines);
    write(dist + GICD_CTLR, GICD_CTLR_V3);
    wait_clear(dist + GICD_CTLR, GICD_CTLR_RWP, "GICD_CTLR.RWP");
    // Routes only after ARE_NS is on: GICD_IROUTER is RES0 while affinity
    // routing is off, and UNKNOWN once it is turned on (IHI 0069D 8.9.13).
    for intid in FIRST_SPI..lines {
        let at = dist + GICD_IROUTER + 8 * intid as usize;
        // SAFETY: GICD_IROUTER is a 64-bit register of the distributor.
        unsafe { mmio::write64(at, gic::irouter(mpidr)) };
    }
    for (slot, window) in WINDOWS.iter().zip(gic.redistributor_windows()) {
        slot.0
            .store(LINEAR_BASE + window.base as usize, Ordering::Relaxed);
        slot.1.store(window.size as usize, Ordering::Relaxed);
    }
    init_v3_cpu(Some(info), redistributor_ready);
}

/// This CPU's part of the GICv3: its redistributor, found by its
/// affinity in the windows over the redistributors, woken, its SGIs and
/// PPIs reset; then `redistributor_ready` runs with the device tree (the boot
/// CPU's call alone has it) and the address of the redistributor: the kernel
/// sets the ITS up there, before its own LPIs and collection, and every CPU
/// turns its LPIs on. Then the CPU interface through its system registers,
/// which head.S opened at EL2.
fn init_v3_cpu(
    boot: Option<&BootInfo>,
    redistributor_ready: impl FnOnce(Option<&BootInfo>, usize),
) {
    let mpidr = registers::mpidr_el1();
    let affinity = gic::redistributor_affinity(mpidr);
    let rd = WINDOWS
        .iter()
        .map(|w| (w.0.load(Ordering::Relaxed), w.1.load(Ordering::Relaxed)))
        .take_while(|&(window, _)| window != 0)
        .find_map(|(window, size)| {
            let typer = |at: u64| {
                // SAFETY: the kernel tables map the window; GICR_TYPER is a
                // 64-bit register of each RD_base frame in it.
                unsafe { mmio::read64(window + at as usize + GICR_TYPER) }
            };
            let found = gic::find_redistributor(typer, size as u64, affinity)?;
            Some(window + found as usize)
        })
        .must("no redistributor for this CPU in the windows");
    cpu::this().gic.store(rd, Ordering::Relaxed);
    write(
        rd + GICR_WAKER,
        read(rd + GICR_WAKER) & !WAKER_PROCESSOR_SLEEP,
    );
    wait_clear(
        rd + GICR_WAKER,
        WAKER_CHILDREN_ASLEEP,
        "GICR_WAKER.ChildrenAsleep",
    );
    write(rd + SGI_FRAME + GICD_IGROUPR, u32::MAX);
    reset_lines(rd + SGI_FRAME, 0..FIRST_SPI);
    wait_clear(rd + GICR_CTLR, GICR_CTLR_RWP, "GICR_CTLR.RWP");
    redistributor_ready(boot, rd);
    let sre = read_sysreg!("icc_sre_el1");
    write_icc!("icc_sre_el1", sre | ICC_SRE_SRE);
    assert!(
        read_sysreg!("icc_sre_el1") & ICC_SRE_SRE != 0,
        "GICv3 system registers are off"
    );
    write_icc!("icc_pmr_el1", PRIORITY_MASK);
    write_icc!("icc_bpr1_el1", 0u8);
    write_icc!("icc_ctlr_el1", 0u8);
    let priority_bits = ((read_sysreg!("icc_ctlr_el1") >> 8) & 7) + 1;
    write_icc!("icc_ap1r0_el1", 0u8);
    if priority_bits >= 6 {
        write_icc!("icc_ap1r1_el1", 0u8);
    }
    if priority_bits >= 7 {
        write_icc!("icc_ap1r2_el1", 0u8);
        write_icc!("icc_ap1r3_el1", 0u8);
    }
    write_icc!("icc_igrpen1_el1", 1u8);
}

/// What a CPU other than the first sets up for itself, once `init` has
/// run on CPU 0: its banked lines, SGIs and PPIs reset, and its CPU
/// interface (GICv2) or redistributor and system registers (GICv3), as
/// `init` leaves CPU 0's. Then `enable_ipi` and the timer's PPI.
pub fn init_secondary(redistributor_ready: impl FnOnce(Option<&BootInfo>, usize)) {
    match kind() {
        GicVersion::V2 => {
            reset_lines(base(&DIST), 0..FIRST_SPI);
            own_interface();
            enable_cpu_interface_v2();
        }
        GicVersion::V3 => init_v3_cpu(None, redistributor_ready),
    }
    enable_ipi();
}

/// Lets this CPU's SGIs of the kernel through (banked per CPU).
pub fn enable_ipi() {
    for intid in [
        SGI_PING, SGI_PONG, SGI_GO, SGI_LOCK, SGI_CMD, SGI_LOG, SGI_ALIVE,
    ] {
        set_priority(intid, DEFAULT_PRIORITY);
        unmask(intid);
    }
}

/// Sends SGI `intid` to the CPU of the block `target`, which is up.
/// What the sender wrote for it first reaches it before the interrupt
/// does, through the barrier the GIC's register needs [S2]: GICv2 `dmb
/// ishst` before the write of GICD_SGIR; GICv3 `dsb ishst`, the write of
/// ICC_SGI1R_EL1, `isb` (a system register write is not ordered by
/// `dmb`).
#[inline]
pub fn send_sgi(target: &CpuHeader, intid: u32) {
    match kind() {
        GicVersion::V2 => send_sgi_v2(target.gic.load(Ordering::Relaxed) as u32, intid),
        GicVersion::V3 => send_sgi_v3(target.mpidr.load(Ordering::Relaxed), intid),
    }
}

/// Sends SGI `intid` to the CPUs of `cpus`, one bit for a CPU, each of which is up; `block`
/// gives the block of a CPU. A GICv2 takes the whole list in one write; a GICv3 gets one write
/// for each CPU between one pair of barriers, with no broadcast.
pub fn send_sgi_to(cpus: u32, block: fn(usize) -> &'static CpuHeader, intid: u32) {
    let named = || (0..32).filter(|c| cpus & 1 << c != 0).map(block);
    match kind() {
        GicVersion::V2 => {
            let list = named().fold(0, |list, b| list | b.gic.load(Ordering::Relaxed) as u32);
            send_sgi_v2(list, intid);
        }
        GicVersion::V3 => {
            let mut mpidrs = [0; MAX_CPUS];
            let mut count = 0;
            for b in named() {
                mpidrs[count] = b.mpidr.load(Ordering::Relaxed);
                count += 1;
            }
            send_sgi_v3_list(&mpidrs[..count], intid);
        }
    }
}

/// Whether the SGI `ack` came from the CPU of the block `sender`. A GICv2 IAR names the
/// sending CPU interface, which is compared with the one in the sender's
/// block; a GICv3 IAR has no source, so the pair is checked by the flags the
/// sender wrote (kernel::smp).
pub fn sgi_from(ack: &Ack, sender: &CpuHeader) -> bool {
    match kind() {
        GicVersion::V2 => ack.is_from_interface(sender.gic.load(Ordering::Relaxed) as u32),
        GicVersion::V3 => true,
    }
}

/// GICv2: `dmb ishst`, then the write of GICD_SGIR (xtask's `smp_order`
/// checks the order in the built kernel).
#[inline(never)]
fn send_sgi_v2(targets: u32, intid: u32) {
    // SAFETY: a barrier has no other effect.
    unsafe { asm!("dmb ishst", options(nostack, preserves_flags)) };
    write(base(&DIST) + GICD_SGIR, gic::sgir(targets, intid));
}

/// GICv3: `dsb ishst`, the write of ICC_SGI1R_EL1, `isb`.
#[inline(never)]
fn send_sgi_v3(mpidr: u64, intid: u32) {
    let value = gic::sgi1r(mpidr, intid);
    // SAFETY: the write only raises an interrupt on the target.
    unsafe {
        asm!("dsb ishst", "msr icc_sgi1r_el1, {}", "isb", in(reg) value, options(nostack, preserves_flags))
    };
}

/// GICv3: `dsb ishst`, a write of ICC_SGI1R_EL1 for each CPU of `mpidrs` (at most MAX_CPUS),
/// `isb`.
#[inline(never)]
fn send_sgi_v3_list(mpidrs: &[u64], intid: u32) {
    // SAFETY: a barrier has no other effect.
    unsafe { asm!("dsb ishst", options(nostack, preserves_flags)) };
    for &mpidr in mpidrs {
        let value = gic::sgi1r(mpidr, intid);
        // SAFETY: the write only raises an interrupt on the target.
        unsafe { asm!("msr icc_sgi1r_el1, {}", in(reg) value, options(nostack, preserves_flags)) };
    }
    // SAFETY: a barrier has no other effect.
    unsafe { asm!("isb", options(nostack, preserves_flags)) };
}

/// Sets the priority of one line; lower values are more urgent.
pub fn set_priority(intid: u32, priority: u8) {
    let (offset, shift) = gic::byte(GICD_IPRIORITYR, intid);
    let at = block(intid) + offset;
    write(
        at,
        (read(at) & !(0xFF << shift)) | (u32::from(priority) << shift),
    );
}

/// Lets the line reach the CPU interface.
pub fn unmask(intid: u32) {
    let (offset, bit) = gic::bit(GICD_ISENABLER, intid);
    write(block(intid) + offset, bit);
}

/// Stops the line at the distributor or the redistributor; a pending
/// interrupt stays pending. On a GICv3 it returns once the GIC has seen
/// the write (RWP): an EOI through a system register is not ordered after
/// a write to device memory.
pub fn mask(intid: u32) {
    let (offset, bit) = gic::bit(GICD_ICENABLER, intid);
    let at = block(intid);
    write(at + offset, bit);
    if kind() == GicVersion::V3 {
        match gic::frame(intid) {
            Frame::Distributor => wait_clear(at + GICD_CTLR, GICD_CTLR_RWP, "GICD_CTLR.RWP"),
            Frame::Sgi => wait_clear(cpu_base() + GICR_CTLR, GICR_CTLR_RWP, "GICR_CTLR.RWP"),
        }
    }
}

/// Sends the shared line `intid` to the CPU of the block `target`, which is up (spec 9):
/// its byte of GICD_ITARGETSR with the CPU's interface bit on a GICv2, its
/// GICD_IROUTER with the CPU's affinity on a GICv3. The line is masked
/// meanwhile.
pub fn set_route(intid: u32, target: &CpuHeader) {
    let dist = base(&DIST);
    match kind() {
        GicVersion::V2 => {
            let (offset, shift) = gic::byte(GICD_ITARGETSR, intid);
            let bit = (target.gic.load(Ordering::Relaxed) as u32 & 0xFF) << shift;
            write(
                dist + offset,
                (read(dist + offset) & !(0xFF << shift)) | bit,
            );
        }
        GicVersion::V3 => {
            let at = dist + GICD_IROUTER + 8 * intid as usize;
            // SAFETY: GICD_IROUTER is a 64-bit register of the distributor.
            unsafe { mmio::write64(at, gic::irouter(target.mpidr.load(Ordering::Relaxed))) };
        }
    }
}

/// Makes the line edge-triggered, or level-triggered, in GICD_ICFGR
/// [G25]; the line is masked meanwhile (spec 9).
pub fn set_trigger(intid: u32, edge: bool) {
    let (offset, bit) = gic::cfg(intid);
    let at = block(intid) + offset;
    let old = read(at);
    write(at, if edge { old | bit } else { old & !bit });
}

/// The lines of the distributor (kcore::gic::lines).
pub fn lines() -> u32 {
    LINE_COUNT.load(Ordering::Relaxed)
}

/// GICv2: the read of GICC_IAR, then `dmb ishld`, so that the handler's
/// later loads from memory, the queue of commands an SGI announces among
/// them, come after it (xtask's `smp_order` checks the order in the built
/// kernel). Without the barrier a load of the queue may pass the read of
/// the Device register, see the queue empty, and the command waits for
/// the next SGI.
#[inline(never)]
fn acknowledge_v2() -> u32 {
    let iar = read(base(&CPU) + GICC_IAR);
    // SAFETY: a barrier has no other effect.
    unsafe { asm!("dmb ishld", options(nostack, preserves_flags)) };
    iar
}

/// Acknowledges once: GICC_IAR, or ICC_IAR1_EL1 on a GICv3. The interrupt
/// becomes active until `end`; None for a spurious read, which needs no
/// EOI.
#[must_use = "an acknowledged interrupt stays active until gic::end"]
pub fn acknowledge() -> Option<Ack> {
    match kind() {
        GicVersion::V2 => Ack::from_iar(acknowledge_v2()),
        GicVersion::V3 => {
            let iar: u64;
            // SAFETY: reading ICC_IAR1_EL1 acknowledges the interrupt, as
            // the caller asks; the DSB completes the read before the
            // handler touches the device.
            unsafe {
                asm!("mrs {}, icc_iar1_el1", "dsb sy", out(reg) iar, options(nostack, preserves_flags))
            };
            // The INTID is 24 bits wide: an LPI is 8192 and up [G40].
            Ack::from_iar_v3(iar as u32)
        }
    }
}

/// EOI: ends an acknowledged interrupt, its priority drop and its
/// deactivation at once. A level-triggered source must be quiet by now, or
/// the line fires again at once.
#[inline]
pub fn end(ack: Ack) {
    match kind() {
        GicVersion::V2 => write(base(&CPU) + GICC_EOIR, ack.eoi_value()),
        GicVersion::V3 => write_icc!("icc_eoir1_el1", ack.eoi_value()),
    }
}

/// Opens or closes this CPU's gate of LPIs by its priority mask (GICv3, the
/// only GIC with LPIs): closed, the mask holds LPI_PRIORITY back and lets
/// DEFAULT_PRIORITY through. A write of ICC_PMR_EL1 holds for the
/// instructions after it, so closing needs no barrier; after opening, `dsb
/// sy` gets the new mask to the redistributor, which then forwards an LPI
/// that waits.
#[inline]
pub fn lpis(open: bool) {
    let mask = if open { PRIORITY_MASK } else { LPI_GATE_MASK };
    // SAFETY: the priority mask affects only interrupts, which PSTATE masks in
    // the kernel; the caller's CPU has a GICv3, since it has LPIs.
    unsafe {
        asm!("msr icc_pmr_el1, {}", in(reg) u64::from(mask), options(nostack, preserves_flags))
    };
    if open {
        // SAFETY: a barrier has no other effect.
        unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };
    }
}

/// The INTID of the highest pending interrupt of this CPU by ICC_HPPIR1_EL1
/// (GICv3), which acknowledges nothing. QEMU and KVM show there an interrupt
/// that the priority mask holds back.
#[inline]
pub fn highest_pending() -> u32 {
    let id: u64;
    // SAFETY: reading ICC_HPPIR1_EL1 has no side effects; the caller's CPU
    // has a GICv3, since it has LPIs.
    unsafe {
        asm!("mrs {}, icc_hppir1_el1", "isb", out(reg) id, options(nostack, preserves_flags))
    };
    // The INTID is bits [23:0].
    id as u32 & 0x00FF_FFFF
}

/// Sleeps until an interrupt is pending at this CPU. PSTATE keeps interrupts
/// masked, so none is taken; `wfi` ends all the same. The kernel's `wait`
/// (kernel/src/arch/gic.rs) acknowledges what woke it.
pub fn sleep() {
    // SAFETY: waiting for an interrupt has no side effects; the DSB lets
    // earlier stores (to the GIC and the timer) complete first.
    unsafe { asm!("dsb sy", "wfi", options(nostack, preserves_flags)) };
}

#[cfg(feature = "ktest")]
pub use test_access::{
    control, is_active, is_edge, is_enabled, is_group_1, priority, priority_mask, route,
    set_pending, version, waker,
};

/// What the kernel tests read and steer here (crate::ktest).
#[cfg(feature = "ktest")]
mod test_access {
    use super::*;

    fn test_bit(bank: usize, intid: u32) -> bool {
        let (offset, bit) = gic::bit(bank, intid);
        read(block(intid) + offset) & bit != 0
    }

    pub fn version() -> GicVersion {
        kind()
    }

    /// GICD_CTLR.
    pub fn control() -> u32 {
        read(base(&DIST) + GICD_CTLR)
    }

    pub fn is_active(intid: u32) -> bool {
        test_bit(kcore::gic::GICD_ISACTIVER, intid)
    }

    pub fn is_enabled(intid: u32) -> bool {
        test_bit(GICD_ISENABLER, intid)
    }

    /// Whether GICD_IGROUPR or GICR_IGROUPR0 puts the line in Group 1.
    pub fn is_group_1(intid: u32) -> bool {
        test_bit(GICD_IGROUPR, intid)
    }

    /// Whether GICD_ICFGR makes the line edge-triggered.
    pub fn is_edge(intid: u32) -> bool {
        let (offset, bit) = gic::cfg(intid);
        read(block(intid) + offset) & bit != 0
    }

    /// Makes the line pending, as if its source had fired.
    pub fn set_pending(intid: u32) {
        let (offset, bit) = gic::bit(kcore::gic::GICD_ISPENDR, intid);
        write(block(intid) + offset, bit);
    }

    /// This CPU interface's priority mask: GICC_PMR, or ICC_PMR_EL1.
    pub fn priority_mask() -> u8 {
        match kind() {
            GicVersion::V2 => read(base(&CPU) + GICC_PMR) as u8,
            GicVersion::V3 => read_sysreg!("icc_pmr_el1") as u8,
        }
    }

    pub fn priority(intid: u32) -> u8 {
        let (offset, shift) = gic::byte(GICD_IPRIORITYR, intid);
        (read(block(intid) + offset) >> shift) as u8
    }

    /// Where a shared line goes: its byte of GICD_ITARGETSR, or its
    /// GICD_IROUTER.
    pub fn route(intid: u32) -> u64 {
        let dist = base(&DIST);
        match kind() {
            GicVersion::V2 => {
                let (offset, shift) = gic::byte(GICD_ITARGETSR, intid);
                u64::from((read(dist + offset) >> shift) as u8)
            }
            // SAFETY: GICD_IROUTER is a 64-bit register of the distributor.
            GicVersion::V3 => unsafe { mmio::read64(dist + GICD_IROUTER + 8 * intid as usize) },
        }
    }

    /// GICR_WAKER of this CPU's redistributor (GICv3).
    pub fn waker() -> u32 {
        read(cpu_base() + GICR_WAKER)
    }
}
