// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The register layout of the GICv2 (IHI 0048B) and the GICv3 (IHI 0069D,
//! [G39]) and the arithmetic on it. The driver that touches the registers
//! lives in the kernel.

// Distributor registers, offsets from its base.
pub const GICD_CTLR: usize = 0x000;
pub const GICD_TYPER: usize = 0x004;
/// GICv3: one bit per line, set for Group 1.
pub const GICD_IGROUPR: usize = 0x080;
pub const GICD_ISENABLER: usize = 0x100;
pub const GICD_ICENABLER: usize = 0x180;
pub const GICD_ISPENDR: usize = 0x200;
pub const GICD_ICPENDR: usize = 0x280;
pub const GICD_ISACTIVER: usize = 0x300;
pub const GICD_ICACTIVER: usize = 0x380;
pub const GICD_IPRIORITYR: usize = 0x400;
pub const GICD_ITARGETSR: usize = 0x800;
pub const GICD_ICFGR: usize = 0xC00;
/// GICv3: the CPU of each shared line, 64 bits per line.
pub const GICD_IROUTER: usize = 0x6000;

// CPU interface registers, offsets from its base.
pub const GICC_CTLR: usize = 0x000;
pub const GICC_PMR: usize = 0x004;
pub const GICC_IAR: usize = 0x00C;
pub const GICC_EOIR: usize = 0x010;

// GICv3 redistributor registers, offsets from its RD_base frame.
pub const GICR_CTLR: usize = 0x0000;
pub const GICR_TYPER: usize = 0x0008;
pub const GICR_WAKER: usize = 0x0014;
/// The SGI_base frame of a redistributor, from its RD_base: the registers
/// of SGIs and PPIs, at the offsets of the distributor's bank 0.
pub const SGI_FRAME: usize = 0x1_0000;

/// GICv3 GICD_CTLR: Register Write Pending, while a write to GICD_CTLR or
/// GICD_ICENABLER has not reached every part of the GIC.
pub const GICD_CTLR_RWP: u32 = 1 << 31;
/// GICv3 GICD_CTLR: affinity routing (ARE_NS, bit 4), Group 1 on (bit 1,
/// EnableGrp1A) and bit 0, which enables Group 1 in the non-secure view
/// and Group 0 with one security state.
pub const GICD_CTLR_V3: u32 = (1 << 4) | (1 << 1) | 1;
/// GICR_CTLR: Register Write Pending of the SGI frame's GICR_ICENABLER0.
pub const GICR_CTLR_RWP: u32 = 1 << 3;
/// GICR_WAKER: ProcessorSleep; while set, the redistributor forwards
/// nothing to the CPU interface.
pub const WAKER_PROCESSOR_SLEEP: u32 = 1 << 1;
/// GICR_WAKER: ChildrenAsleep, set until the redistributor is awake.
pub const WAKER_CHILDREN_ASLEEP: u32 = 1 << 2;
/// GICR_TYPER: VLPIS, two more frames of 64 KiB per redistributor.
const TYPER_VLPIS: u64 = 1 << 1;
/// GICR_TYPER: Last, the last redistributor of its region.
const TYPER_LAST: u64 = 1 << 4;
/// The frames of one redistributor: RD_base and SGI_base, and the two of
/// vLPIs with VLPIS.
const REDISTRIBUTOR: u64 = 0x2_0000;
const REDISTRIBUTOR_VLPI: u64 = 0x4_0000;

/// ICC_SRE_EL1 and ICC_SRE_EL2: SRE, the CPU interface is reached through
/// system registers.
pub const ICC_SRE_SRE: u64 = 1;

/// GICD_CTLR and GICC_CTLR: forward interrupts. With the security
/// extensions (the A64's GIC-400) the non-secure view of this bit enables
/// Group 1, where the firmware has put every interrupt.
pub const CTLR_ENABLE: u32 = 1;

/// Priority the kernel gives every line. The low nibble stays clear: the
/// GIC-400 implements fewer than 8 priority bits, the non-secure view fewer
/// still.
pub const DEFAULT_PRIORITY: u8 = 0xA0;

/// GICC_PMR: only priorities numerically below it reach the CPU. It resets
/// to 0, which masks everything.
pub const PRIORITY_MASK: u8 = 0xF0;

/// The priority of every LPI: below the lines, the SGIs and the timer
/// (DEFAULT_PRIORITY), so that the gate of the LPIs holds them alone.
#[cfg(not(feature = "break-lpi-gate-priority"))]
pub const LPI_PRIORITY: u8 = 0xC0;
/// The break: LPIs share the priority of the lines and pass the closed gate.
#[cfg(feature = "break-lpi-gate-priority")]
pub const LPI_PRIORITY: u8 = DEFAULT_PRIORITY;

/// The priority of the LPI that shows the check of a closed gate that the ITS has delivered
/// (kernel/src/arch/its.rs, `gate_holds`): it passes the closed gate's mask and yields to
/// DEFAULT_PRIORITY.
pub const LPI_WITNESS_PRIORITY: u8 = 0xA8;

/// The priority mask of a CPU whose gate of LPIs is closed: DEFAULT_PRIORITY
/// passes, LPI_PRIORITY does not.
pub const LPI_GATE_MASK: u8 = 0xB0;

/// The LPIs a CPU takes in one batch.
pub const LPI_BATCH: u32 = 16;

/// The least time between the starts of two batches, in microseconds.
pub const LPI_WINDOW_US: u64 = 250;

/// The limit on the rate of the LPIs of one CPU: LPI_BATCH of them in a window.
/// The starts of two batches are a window apart or more, so an interval of
/// length w sees at most (ceil(w / window) + 1) * LPI_BATCH LPIs. All zeros
/// at boot, which keeps a CPU's data in .bss.
pub struct LpiGate {
    /// The LPIs of the batch so far.
    taken: u32,
    /// The start of the batch.
    since: u64,
    /// The end of the window of a closed gate; 0 while it is open.
    until: u64,
}

impl LpiGate {
    pub const fn new() -> LpiGate {
        LpiGate {
            taken: 0,
            since: 0,
            until: 0,
        }
    }

    /// Leaves room for one more LPI in the batch, so that the next one ends
    /// it: a limit of one LPI a window, for a measurement image (the kernel
    /// feature `lpi-batch-one`).
    pub fn fill(&mut self) {
        self.taken = LPI_BATCH - 1;
    }

    /// An LPI came. `Some(until)`: the caller closes the gate. The counter is
    /// read once in LPI_BATCH calls.
    pub fn arrive(&mut self, window: u64, now: impl FnOnce() -> u64) -> Option<u64> {
        self.taken += 1;
        if self.taken < LPI_BATCH {
            return None;
        }
        self.taken = 0;
        let (now, end) = (now(), self.since + window);
        if now >= end {
            self.since = now;
            return None;
        }
        self.since = end;
        self.until = end;
        Some(end)
    }

    /// The timer fired at `now`: true when the caller opens the gate.
    pub fn due(&mut self, now: u64) -> bool {
        let open = self.until != 0 && now >= self.until;
        if open {
            self.until = 0;
        }
        open
    }

    /// The end of the window of a closed gate.
    pub fn closed_until(&self) -> Option<u64> {
        (self.until != 0).then_some(self.until)
    }

    /// Sets the batch to `taken` LPIs, counted from `since`, with the gate
    /// open (the kernel tests).
    pub fn restart(&mut self, taken: u32, since: u64) {
        *self = LpiGate {
            taken,
            since,
            until: 0,
        };
    }
}

impl Default for LpiGate {
    fn default() -> LpiGate {
        LpiGate::new()
    }
}

/// INTIDs below this are SGIs (0..16) and PPIs (16..32), banked per CPU.
pub const FIRST_SPI: u32 = 32;

/// The EL1 virtual timer: PPI 11.
pub const VIRTUAL_TIMER_INTID: u32 = 27;

/// GICD_SGIR (GICv2): software-generated interrupts [G25].
pub const GICD_SGIR: usize = 0xF00;

/// The SGIs of the kernel, from 0 as Linux takes them. Stage 2 of SMP
/// uses them only for the probe of the pairs of CPUs.
pub const SGI_PING: u32 = 0;
pub const SGI_PONG: u32 = 1;
pub const SGI_GO: u32 = 2;
/// CPU 0 asks a CPU to take part in the probe of the lock OBJ.
pub const SGI_LOCK: u32 = 3;
/// A CPU has commands for the receiver in the queues of the other CPUs, or
/// asks it to pass a quiescent point (cmd.rs).
pub const SGI_CMD: u32 = 4;
/// A CPU sends it to itself when a record of the kernel log claimed the arming of the
/// console driver's wake: the turn of this interrupt makes the post (kernel/src/log.rs).
pub const SGI_LOG: u32 = 5;
/// The watchdog asks a CPU for a sign of life: the turn of the interrupt stamps its word
/// (watchdog.rs). A number of its own: the bell of the idle loop does not stand for it.
pub const SGI_ALIVE: u32 = 6;

/// GICD_SGIR for SGI `intid` to the CPU interfaces in `targets` (the
/// bits `own_interface` reads): TargetListFilter 0, the list in [23:16],
/// INTID in [3:0].
pub const fn sgir(targets: u32, intid: u32) -> u32 {
    ((targets & 0xff) << 16) | (intid & 0xf)
}

/// ICC_SGI1R_EL1 (GICv3) for SGI `intid` to the CPU of `mpidr`: its Aff0
/// picks the bit of TargetList within the range RS = Aff0 / 16 in [47:44],
/// Aff1 in [23:16], Aff2 in [39:32], Aff3 in [55:48], INTID in [27:24],
/// IRM clear.
pub const fn sgi1r(mpidr: u64, intid: u32) -> u64 {
    let aff0 = mpidr & 0xff;
    (1 << (aff0 % 16))
        | ((aff0 / 16) << 44)
        | (((mpidr >> 8) & 0xff) << 16)
        | (((mpidr >> 16) & 0xff) << 32)
        | (((mpidr >> 32) & 0xff) << 48)
        | (((intid & 0xf) as u64) << 24)
}

/// GICC_IAR reads 1020..=1023 when there is nothing to acknowledge.
pub const FIRST_SPURIOUS: u32 = 1020;

/// Whether the distributor has a mask bit for `intid`: SGIs, PPIs and the
/// shared lines below FIRST_SPURIOUS. INTIDs of 1024 up to the LPIs are
/// the extended ranges of GICv3.1, which the kernel does not enable, and a
/// write at their offsets would land on other registers (spec 9).
pub const fn has_mask(intid: u32) -> bool {
    intid < FIRST_SPURIOUS
}

/// GICv2 GICC_IAR: the INTID is bits [9:0], bits [12:10] name the CPU
/// interface that sent an SGI [G26].
const INTID_MASK: u32 = 0x3FF;
/// GICv3 ICC_IAR1_EL1: the INTID is bits [23:0], wide enough for LPIs
/// (INTID 8192 and up); the 10-bit mask of a GICv2 would turn the first LPI
/// into SPI 0 [G40].
pub const INTID_MASK_V3: u32 = 0xFF_FFFF;
/// The first LPI [G40].
pub const FIRST_LPI: u32 = 8192;

/// Number of interrupt lines, from GICD_TYPER.ITLinesNumber.
pub fn lines(typer: u32) -> u32 {
    (32 * ((typer & 0x1F) + 1)).min(FIRST_SPURIOUS)
}

/// Where the registers of a line are on a GICv3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame {
    Distributor,
    /// The SGI frame of the redistributor of this CPU (SGI_FRAME).
    Sgi,
}

/// The frame of `intid`'s registers on a GICv3: SGIs and PPIs are in the
/// SGI frame of the CPU's redistributor, at the offsets their bits have in
/// the distributor's bank 0 (`bit`, `byte`); shared lines stay in the
/// distributor.
pub fn frame(intid: u32) -> Frame {
    if intid < FIRST_SPI {
        Frame::Sgi
    } else {
        Frame::Distributor
    }
}

/// GICD_IROUTER.Interrupt_Routing_Mode: the line goes to any CPU.
pub const IROUTER_ANY: u64 = 1 << 31;

/// The GICD_IROUTER value that routes a shared line to the CPU of `mpidr`:
/// Aff3 [39:32] and Aff2..Aff0 [23:0] of MPIDR_EL1. Bit 31, which MPIDR_EL1
/// always has set, stays clear: in GICD_IROUTER it is IROUTER_ANY.
pub fn irouter(mpidr: u64) -> u64 {
    mpidr & 0xFF_00FF_FFFF
}

/// The affinity of the CPU of `mpidr` as GICR_TYPER [63:32] holds it:
/// Aff3.Aff2.Aff1.Aff0.
pub fn redistributor_affinity(mpidr: u64) -> u32 {
    (((mpidr >> 8) & 0xFF00_0000) | (mpidr & 0xFF_FFFF)) as u32
}

/// The offset of the RD_base frame of the redistributor of `affinity` in
/// the first `window` bytes of a redistributor region, whose GICR_TYPER at
/// an offset `read_typer` reads. The frames go by 128 KiB, or 256 KiB
/// when GICR_TYPER has VLPIS; the search stops at a GICR_TYPER with Last,
/// and at the end of the window, since a GIC may leave Last clear. None
/// when no frame whole in the window has the affinity. O(window / 128 KiB).
pub fn find_redistributor(
    mut read_typer: impl FnMut(u64) -> u64,
    window: u64,
    affinity: u32,
) -> Option<u64> {
    let mut at = 0;
    while at + REDISTRIBUTOR <= window {
        let typer = read_typer(at);
        if (typer >> 32) as u32 == affinity {
            return Some(at);
        }
        if typer & TYPER_LAST != 0 {
            return None;
        }
        at += if typer & TYPER_VLPIS != 0 {
            REDISTRIBUTOR_VLPI
        } else {
            REDISTRIBUTOR
        };
    }
    None
}

/// Offset and mask of `intid`'s bit in a bank of one-bit-per-line
/// registers starting at `bank` (ISENABLER, ICENABLER, ISPENDR and so on).
pub fn bit(bank: usize, intid: u32) -> (usize, u32) {
    (bank + 4 * (intid / 32) as usize, 1 << (intid % 32))
}

/// Offset of the 32-bit register that holds `intid`'s byte in a bank of
/// one-byte-per-line registers (IPRIORITYR, ITARGETSR), and the byte's shift.
pub fn byte(bank: usize, intid: u32) -> (usize, u32) {
    (bank + (intid & !3) as usize, 8 * (intid % 4))
}

/// The interface bit of the reading CPU from `banked`, its GICD_ITARGETSR0
/// to GICD_ITARGETSR7: the first of the eight words that has a bit set in
/// any of its four bytes, as Linux's gic_get_cpumask reads them. Each byte
/// of those registers holds the reading CPU's own interface bit (IHI 0048B
/// 4.3.12), whichever core booted. 0 when no byte has one.
pub const fn own_interface(banked: [u32; 8]) -> u32 {
    let mut i = 0;
    while i < 8 {
        let w = banked[i];
        let mask = (w | w >> 8 | w >> 16 | w >> 24) & 0xff;
        if mask != 0 {
            return mask;
        }
        i += 1;
    }
    0
}

/// The GICD_ITARGETSR word that sends four shared lines to the reading
/// CPU, from `own`, its interface bit (`own_interface`). A GIC with one CPU
/// interface reads the banked registers as zero and ignores the targets;
/// 0x01 then stands for interface 0 [G25].
pub const fn spi_targets(own: u32) -> u32 {
    let own = match own & 0xff {
        0 => 0x01,
        own => own,
    };
    own * 0x0101_0101
}

/// Offset and mask of the bit of GICD_ICFGR that makes `intid` edge-triggered
/// when set and level-triggered when clear: bit 2·(n % 16) + 1 of the
/// register at 0xC00 + 4·(n / 16) [G25].
pub fn cfg(intid: u32) -> (usize, u32) {
    (
        GICD_ICFGR + 4 * (intid / 16) as usize,
        1 << (2 * (intid % 16) + 1),
    )
}

/// An acknowledged interrupt: the GICC_IAR value, which goes back to
/// GICC_EOIR unchanged. Not `Copy`, so one acknowledgement gets one EOI.
#[derive(Debug, PartialEq, Eq)]
pub struct Ack(u32, u32);

impl Ack {
    /// None for a spurious GICv2 IAR (INTID 1020..=1023): it needs no EOI.
    pub fn from_iar(iar: u32) -> Option<Ack> {
        Self::with_mask(iar, INTID_MASK)
    }

    /// The same for a GICv3 ICC_IAR1_EL1, whose INTID is 24 bits wide.
    pub fn from_iar_v3(iar: u32) -> Option<Ack> {
        Self::with_mask(iar, INTID_MASK_V3)
    }

    fn with_mask(iar: u32, mask: u32) -> Option<Ack> {
        let intid = iar & mask;
        (!(FIRST_SPURIOUS..FIRST_SPURIOUS + 4).contains(&intid)).then_some(Ack(iar, mask))
    }

    pub fn intid(&self) -> u32 {
        self.0 & self.1
    }

    /// Whether the interrupt is an LPI.
    pub fn is_lpi(&self) -> bool {
        self.intid() >= FIRST_LPI
    }

    /// The CPU interface that sent an SGI, GICC_IAR [12:10] (GICv2 only:
    /// a GICv3 IAR has no source).
    pub fn source(&self) -> u32 {
        (self.0 >> 10) & 7
    }

    /// Whether a GICv2 SGI came from the CPU interface `interface_bit` (its
    /// bit in a target list), which is the interface `source()` names.
    pub fn is_from_interface(&self, interface_bit: u32) -> bool {
        interface_bit == 1 << self.source()
    }

    /// The value to write to GICC_EOIR.
    pub fn eoi_value(self) -> u32 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_the_intids_below_the_spurious_ones_have_a_mask() {
        assert!(has_mask(16));
        assert!(has_mask(1019));
        assert!(!has_mask(FIRST_SPURIOUS));
        assert!(!has_mask(1024));
        assert!(!has_mask(4096));
        assert!(!has_mask(8191));
    }

    use super::*;

    #[test]
    fn sgi_registers() {
        assert_eq!(sgir(0b0100, SGI_GO), (4 << 16) | 2);
        assert_eq!(sgir(0x1ff, 0x13), (0xff << 16) | 3);
        // CPU Aff0 = 5: bit 5 of the list in range 0.
        assert_eq!(sgi1r(5, SGI_PONG), (1 << 5) | (1 << 24));
        // Aff0 = 0x12: range 1, bit 2; Aff1 = 3, Aff2 = 4, Aff3 = 5.
        let mpidr = (5 << 32) | (4 << 16) | (3 << 8) | 0x12;
        assert_eq!(
            sgi1r(mpidr, 7),
            (1 << 2) | (1 << 44) | (3 << 16) | (4 << 32) | (5 << 48) | (7 << 24)
        );
    }

    #[test]
    fn an_sgi_acknowledge_names_its_source() {
        let ack = Ack::from_iar((3 << 10) | 1).unwrap();
        assert_eq!((ack.intid(), ack.source()), (1, 3));
    }

    #[test]
    fn an_sgi_is_from_the_interface_its_source_names() {
        let ack = Ack::from_iar((2 << 10) | 1).unwrap();
        assert!(ack.is_from_interface(0b100));
        for wrong in [0b001, 0b010, 0b1000, 0b110, 0] {
            assert!(!ack.is_from_interface(wrong));
        }
    }

    #[test]
    fn lines_come_from_typer() {
        assert_eq!(lines(0), 32);
        assert_eq!(lines(8), 288);
        assert_eq!(lines(0xFFFF_FF1F), 1020);
    }

    #[test]
    fn one_bit_per_line_registers() {
        assert_eq!(bit(GICD_ISENABLER, 27), (0x100, 1 << 27));
        assert_eq!(bit(GICD_ISENABLER, 33), (0x104, 1 << 1));
        assert_eq!(bit(GICD_ICENABLER, 1019), (0x180 + 4 * 31, 1 << 27));
        assert_eq!(bit(GICD_ISACTIVER, 31), (0x300, 1 << 31));
    }

    #[test]
    fn one_byte_per_line_registers() {
        assert_eq!(byte(GICD_IPRIORITYR, 27), (0x418, 24));
        assert_eq!(byte(GICD_IPRIORITYR, 32), (0x420, 0));
        assert_eq!(byte(GICD_ITARGETSR, 33), (0x820, 8));
    }

    #[test]
    fn shared_lines_target_the_banked_interface() {
        assert_eq!(spi_targets(0), 0x0101_0101);
        assert_eq!(spi_targets(0x0101_0101), 0x0101_0101);
        assert_eq!(spi_targets(0x0404_0404), 0x0404_0404);
        assert_eq!(spi_targets(0x8080_8080), 0x8080_8080);
        // Interface 1 and 2 reach every line, whatever core booted.
        assert_eq!(spi_targets(0x02), 0x0202_0202);
        assert_eq!(spi_targets(0x04), 0x0404_0404);
    }

    #[test]
    fn own_interface_is_the_first_bit_found_in_the_banked_words() {
        assert_eq!(own_interface([0; 8]), 0);
        assert_eq!(own_interface([0x0202_0202, 0, 0, 0, 0, 0, 0, 0]), 0x02);
        assert_eq!(own_interface([0x4000_0000, 0, 0, 0, 0, 0, 0, 0]), 0x40);
        // A word of zeros is passed over, and the first with a bit counts.
        assert_eq!(
            own_interface([0, 0, 0x0000_0800, 0x0101_0101, 0, 0, 0, 0]),
            0x08
        );
        assert_eq!(own_interface([0, 0, 0, 0, 0, 0, 0, 0x0101_0101]), 0x01);
        assert_eq!(spi_targets(own_interface([0x0404_0404; 8])), 0x0404_0404);
    }

    #[test]
    fn trigger_bit_is_2n_plus_1() {
        assert_eq!(cfg(32), (0xC08, 1 << 1));
        assert_eq!(cfg(47), (0xC08, 1 << 31));
        assert_eq!(cfg(48), (0xC0C, 1 << 1));
        assert_eq!(cfg(1019), (0xC00 + 4 * 63, 1 << 23));
    }

    #[test]
    fn an_acknowledged_interrupt_keeps_the_whole_iar_for_its_eoi() {
        let timer = Ack::from_iar(27).unwrap();
        assert_eq!(timer.intid(), 27);
        assert_eq!(timer.eoi_value(), 27);
        // An SGI's IAR carries the sending CPU in bits [12:10].
        let sgi = Ack::from_iar((3 << 10) | 1).unwrap();
        assert_eq!(sgi.intid(), 1);
        assert_eq!(sgi.eoi_value(), (3 << 10) | 1);
    }

    #[test]
    fn a_gicv3_iar_keeps_all_24_bits_of_an_lpi() {
        let ack = Ack::from_iar_v3(FIRST_LPI).unwrap();
        assert_eq!(ack.intid(), FIRST_LPI);
        assert!(ack.is_lpi());
        assert_eq!(ack.eoi_value(), FIRST_LPI);
        // The 10-bit mask of a GICv2 would read SPI 0.
        assert_eq!(Ack::from_iar(FIRST_LPI).unwrap().intid(), 0);
        assert_eq!(Ack::from_iar_v3(0xFF_FFFC).unwrap().intid(), 0xFF_FFFC);
        assert!(Ack::from_iar_v3(1023).is_none());
        assert!(Ack::from_iar_v3(1020).is_none());
        assert!(!Ack::from_iar_v3(1019).unwrap().is_lpi());
    }

    #[test]
    fn spurious_iar_values_get_no_ack() {
        for iar in FIRST_SPURIOUS..=1023 {
            assert_eq!(Ack::from_iar(iar), None);
        }
        assert_eq!(Ack::from_iar((1 << 10) | 1023), None);
        assert_eq!(Ack::from_iar(1019).map(|a| a.intid()), Some(1019));
    }

    #[test]
    fn a_filled_gate_takes_one_lpi_a_window() {
        let mut gate = LpiGate::new();
        let at = |gate: &mut LpiGate, now| {
            gate.fill();
            gate.arrive(100, || now)
        };
        assert_eq!(at(&mut gate, 1000), None);
        assert_eq!(at(&mut gate, 1010), Some(1100));
        assert_eq!(at(&mut gate, 1100), Some(1200));
        assert_eq!(at(&mut gate, 1300), None);
    }

    #[test]
    fn priorities_order_the_gate() {
        const { assert!(DEFAULT_PRIORITY < LPI_GATE_MASK) };
        const { assert!(LPI_GATE_MASK <= LPI_PRIORITY && LPI_PRIORITY < PRIORITY_MASK) };
        const { assert!(LPI_GATE_MASK & 0x0F == 0 && LPI_PRIORITY & 0x0F == 0) };
    }

    /// The window of the tests of the gate, in ticks.
    const W: u64 = 1_000;

    /// The times of the LPIs the gate lets through of those that arrive at
    /// `at`, in order: one that finds the gate closed waits for its end, where
    /// the timer opens it.
    fn through(at: impl IntoIterator<Item = u64>) -> (Vec<u64>, u32) {
        let mut gate = LpiGate::new();
        let (mut taken, mut closes, mut now) = (Vec::new(), 0, 0);
        for arrival in at {
            now = arrival.max(now);
            if let Some(until) = gate.closed_until() {
                now = now.max(until);
                assert!(gate.due(now));
            }
            taken.push(now);
            closes += u32::from(gate.arrive(W, || now).is_some());
        }
        (taken, closes)
    }

    /// No interval of length w holds more than (ceil(w / W) + 1) * LPI_BATCH
    /// of `taken`.
    fn bounded(taken: &[u64]) {
        for (i, &from) in taken.iter().enumerate() {
            for (j, &to) in taken.iter().enumerate().skip(i) {
                // The half-open interval [from, from + w) that just holds `to`.
                let w = to - from + 1;
                let most = (w.div_ceil(W) + 1) * u64::from(LPI_BATCH);
                assert!(((j - i + 1) as u64) <= most, "{} in {w}", j - i + 1);
            }
        }
    }

    #[test]
    fn gate_bounds_any_interval() {
        // As fast as they can come.
        bounded(&through((0..2_000).map(|_| 5_000)).0);
        // One less than a batch at the end of a window, then batches at once.
        let edge = (0..15)
            .map(|i| 4_990 + i % 2)
            .chain((0..200).map(|_| 5_000));
        bounded(&through(edge).0);
        // Random arrivals, dense and sparse in turns (xorshift64).
        let mut x = 0x9E37_79B9_7F4A_7C15_u64;
        let mut now = 0;
        let random = (0..3_000).map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            now += if x.is_multiple_of(41) {
                x % (3 * W)
            } else {
                x % 40
            };
            now
        });
        let (taken, closes) = through(random);
        assert!(closes > 0);
        bounded(&taken);
    }

    #[test]
    fn gate_stays_open_at_a_legal_rate() {
        // A batch in a window, evenly, and all at its start.
        let even = (1..2_000u64).map(|i| i * W.div_ceil(u64::from(LPI_BATCH)));
        assert_eq!(through(even).1, 0);
        let bursts = (1..100u64).flat_map(|i| (0..LPI_BATCH).map(move |_| i * W));
        assert_eq!(through(bursts).1, 0);
    }

    #[test]
    fn a_closed_gate_opens_at_the_end_of_its_window() {
        let mut gate = LpiGate::new();
        gate.restart(LPI_BATCH - 1, 100);
        assert_eq!(gate.arrive(W, || 200), Some(100 + W));
        assert_eq!(gate.closed_until(), Some(100 + W));
        assert!(!gate.due(99 + W));
        assert!(gate.due(100 + W));
        assert!(!gate.due(100 + W));
        assert_eq!(gate.closed_until(), None);
    }

    #[test]
    fn priorities_pass_the_priority_mask() {
        const { assert!(DEFAULT_PRIORITY < PRIORITY_MASK) };
        const { assert!(DEFAULT_PRIORITY & 0x0F == 0 && PRIORITY_MASK & 0x0F == 0) };
    }

    #[test]
    fn irouter_takes_affinity_without_bit_31() {
        assert_eq!(irouter(0x8000_0000) & IROUTER_ANY, 0);
        assert_eq!(irouter(0x8000_0000), 0);
        assert_eq!(irouter(0x81_8003_0201), 0x81_0003_0201);
        assert_eq!(irouter(u64::MAX), 0xFF_00FF_FFFF);
    }

    #[test]
    fn redistributor_affinity_packs_four_levels() {
        assert_eq!(redistributor_affinity(0x8000_0000), 0);
        assert_eq!(redistributor_affinity(0x04_8003_0201), 0x0403_0201);
        assert_eq!(redistributor_affinity(0x8000_0001), 1);
    }

    /// GICR_TYPER of frames by 128 KiB with the affinities 0, 1, 2, Last
    /// on the third.
    fn three(at: u64) -> u64 {
        let n = at / REDISTRIBUTOR;
        (n << 32) | if n == 2 { TYPER_LAST } else { 0 }
    }

    #[test]
    fn redistributor_is_found_by_affinity() {
        assert_eq!(find_redistributor(three, 0x4_0000, 0), Some(0));
        assert_eq!(find_redistributor(three, 0x4_0000, 1), Some(0x2_0000));
        assert_eq!(find_redistributor(three, 0x6_0000, 2), Some(0x4_0000));
        assert_eq!(find_redistributor(three, 1 << 30, 3), None);
    }

    /// HVF's GIC reads GICR_TYPER as 0: affinity 0, Last clear.
    #[test]
    fn redistributor_search_stops_at_the_window_end() {
        assert_eq!(find_redistributor(|_| 0, 0x4_0000, 0), Some(0));
        let mut read = Vec::new();
        let found = find_redistributor(
            |at| {
                assert!(at < 0x4_0000, "a read past the window at {at:#x}");
                read.push(at);
                0
            },
            0x4_0000,
            1,
        );
        assert_eq!(found, None);
        assert_eq!(read, [0, 0x2_0000]);
        assert_eq!(find_redistributor(|_| 0, 0x1_F000, 0), None);
    }

    #[test]
    fn redistributor_search_steps_256k_with_vlpis() {
        let vlpis = |at: u64| ((at / REDISTRIBUTOR_VLPI) << 32) | TYPER_VLPIS;
        assert_eq!(find_redistributor(vlpis, 0x8_0000, 1), Some(0x4_0000));
        let mut read = Vec::new();
        let _ = find_redistributor(
            |at| {
                read.push(at);
                vlpis(at)
            },
            0x8_0000,
            5,
        );
        assert_eq!(read, [0, 0x4_0000]);
    }

    /// On a GICv3 the registers of SGIs and PPIs sit in the SGI frame at
    /// the offsets of the distributor's bank 0: GICR_ISENABLER0 0x100,
    /// GICR_ICENABLER0 0x180, GICR_IPRIORITYR7 0x41C.
    #[test]
    fn private_lines_use_the_bank_0_offsets() {
        for intid in [0, 16, VIRTUAL_TIMER_INTID, FIRST_SPI - 1] {
            assert_eq!(frame(intid), Frame::Sgi, "{intid}");
        }
        for intid in [FIRST_SPI, FIRST_SPI + 1, FIRST_SPURIOUS - 1] {
            assert_eq!(frame(intid), Frame::Distributor, "{intid}");
        }
        assert_eq!(bit(GICD_ISENABLER, VIRTUAL_TIMER_INTID).0, 0x100);
        assert_eq!(bit(GICD_ICENABLER, 31).0, 0x180);
        assert_eq!(bit(GICD_IGROUPR, 0).0, 0x080);
        assert_eq!(byte(GICD_IPRIORITYR, 31).0, 0x41C);
    }
}
