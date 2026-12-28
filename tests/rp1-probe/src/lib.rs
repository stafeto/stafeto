// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The first look at the RP1 of a Raspberry Pi 5 (stafeto#1230, step 1): the state of the PCIe
//! link and of the address windows of the bridge as the firmware left them, and, only when the
//! link is up and the window of the bridge covers it, the chip ID of the RP1 and the ID of its
//! Ethernet controller.
//!
//! Every access here is a read. The bridge block of the BCM2712 starts at the physical address
//! the window `bridge` maps. Its offsets and bit positions are listed in `NOTICE`.
//!
//! The order is the safety of the probe: a read of the RP1 is a read over PCIe, and an error of
//! that read comes back as a bus error that stops the machine. So the probe reads the RP1 only
//! after these steps have each held, and each step prints before the read that follows it:
//!
//! 1. the link: `PCIE_STATUS` shows the PHY up and the data link active;
//! 2. the function: the external configuration index (which the firmware left pointing at a
//!    function) reads back the vendor and device of the RP1, 1de4:0001, with memory decoding on;
//! 3. the window: the CPU address of BAR1, from the outbound window of the bridge and the BAR,
//!    lies in a window of the table that init gave the probe;
//! 4. the chip ID at the start of BAR1 reads 0x20001927, and only then the ID register of the
//!    Ethernet controller (offset 0xfc of its block at 0x100000 of BAR1) is read.

#![no_std]

use core::fmt::Write;

/// The bridge's registers (offsets in the block).
pub const PCIE_CTRL: usize = 0x4064;
pub const PCIE_STATUS: usize = 0x4068;
pub const REVISION: usize = 0x406c;
pub const WIN0_LO: usize = 0x400c;
pub const WIN0_HI: usize = 0x4010;
pub const WIN0_BASE_LIMIT: usize = 0x4070;
pub const WIN0_BASE_HI: usize = 0x4080;
pub const WIN0_LIMIT_HI: usize = 0x4084;
/// The three inbound windows (`RC_BAR1..3`): low and high word each, 8 bytes apart.
pub const RC_BAR_LO: usize = 0x402c;
pub const RC_BAR_HI: usize = 0x4030;
/// The remap of each inbound window to the memory of the SoC.
pub const UBUS_REMAP_LO: usize = 0x40ac;
pub const UBUS_REMAP_HI: usize = 0x40b0;
pub const EXT_CFG_DATA: usize = 0x8000;
pub const EXT_CFG_INDEX: usize = 0x9000;
/// The bytes of the block the table gives (0x9310 rounded up to pages).
pub const BRIDGE_LEN: u64 = 0xa000;

pub const STATUS_PHYLINKUP: u32 = 1 << 4;
pub const STATUS_DL_ACTIVE: u32 = 1 << 5;
pub const CTRL_PERSTB: u32 = 1 << 2;

/// The RP1's function: vendor 0x1de4, device 0x0001, as the first word of its configuration.
pub const RP1_ID: u32 = 0x0001_1de4;
/// The registers of its configuration space the probe reads.
pub const CFG_COMMAND: usize = 0x04;
pub const CFG_BAR0: usize = 0x10;
pub const CFG_BAR1: usize = 0x14;
pub const CFG_BAR2: usize = 0x18;
pub const COMMAND_MEMORY: u32 = 1 << 1;

/// The chip ID at the start of BAR1 and its expected value.
pub const CHIP_ID_AT: u64 = 0;
pub const CHIP_ID: u32 = 0x2000_1927;
/// The ID register of the Ethernet controller: its block at 0x100000 of BAR1, the register at 0xfc.
pub const GEM_ID_AT: u64 = 0x10_0000 + 0xfc;
pub const GEM_ID: u32 = 0x0007_0109;
/// The bytes of BAR1 the probe may read, from its start: the chip ID and the controller's ID.
pub const BAR1_USED: u64 = GEM_ID_AT + 4;

/// What the probe's reads can reach: the bridge's own registers, the windows over the CPU's side
/// of the PCIe window, and a pause.
pub trait Hw {
    /// A 32-bit read at `offset` of the bridge block.
    fn bridge(&self, offset: usize) -> u32;
    /// Whether a window of the probe holds the four bytes at the CPU address `address`. No read
    /// happens.
    fn holds(&self, address: u64) -> bool;
    /// A 32-bit read at the CPU address `address`, or `None` when no window of the probe holds it
    /// (then no read happens).
    fn cpu(&self, address: u64) -> Option<u32>;
    /// The pause that lets the console print the lines so far before a read that may stop the
    /// machine.
    fn settle(&self);
}

/// How the probe ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The link is not up: nothing but the bridge was read.
    LinkDown,
    /// The index of the external configuration does not point at the RP1, or its memory decoding
    /// is off, or BAR1 is not a 32-bit memory BAR.
    NoFunction,
    /// BAR1 is outside the outbound window of the bridge, or the window the table gave the probe
    /// does not hold it.
    NoWindow,
    /// The chip ID read back other than expected (the GEM was not read).
    WrongChip(u32),
    /// Both IDs were read.
    Read { chip: u32, gem: u32 },
}

impl Outcome {
    /// Whether both IDs read back as expected.
    pub fn is_match(self) -> bool {
        self == Outcome::Read {
            chip: CHIP_ID,
            gem: GEM_ID,
        }
    }
}

/// The outbound window: the CPU range that the bridge sends to PCI memory space from `pci_base`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outbound {
    pub pci_base: u64,
    pub cpu_base: u64,
    pub cpu_limit: u64,
}

impl Outbound {
    pub fn decode(lo: u32, hi: u32, base_limit: u32, base_hi: u32, limit_hi: u32) -> Outbound {
        Outbound {
            pci_base: u64::from(lo) | u64::from(hi) << 32,
            cpu_base: u64::from(base_limit & 0xfff0) << 16 | u64::from(base_hi) << 32,
            cpu_limit: u64::from(base_limit & 0xfff0_0000) | 0xf_ffff | u64::from(limit_hi) << 32,
        }
    }

    /// The CPU address of the PCI address `pci`, with `len` bytes after it, when the window holds
    /// all of them.
    pub fn cpu_of(&self, pci: u64, len: u64) -> Option<u64> {
        let offset = pci.checked_sub(self.pci_base)?;
        let at = self.cpu_base.checked_add(offset)?;
        let end = at.checked_add(len.checked_sub(1)?)?;
        (self.cpu_base <= self.cpu_limit && end <= self.cpu_limit).then_some(at)
    }
}

/// The size of an inbound window from the size field of its low word (0 when it is off).
pub fn inbound_size(low: u32) -> u64 {
    match low & 0x1f {
        code @ 0x1c..=0x1f => 1 << (12 + u64::from(code) - 0x1c),
        code @ 1..=21 => 1 << (15 + u64::from(code)),
        _ => 0,
    }
}

/// Whether the bridge's status shows a link that carries traffic.
pub fn link_up(status: u32) -> bool {
    cfg!(feature = "break-ignore-link")
        || status & (STATUS_PHYLINKUP | STATUS_DL_ACTIVE) == STATUS_PHYLINKUP | STATUS_DL_ACTIVE
}

/// The range of a memory base and limit word of a bridge's header (bits 15:4 and 31:20 are the
/// top 12 bits of the 32-bit addresses), or `None` when the limit is under the base.
pub fn header_range(word: u32) -> Option<(u32, u32)> {
    let base = (word & 0xfff0) << 16;
    let limit = (word & 0xfff0_0000) | 0xf_ffff;
    (limit >= base).then_some((base, limit))
}

/// The longest line the probe holds; a longer one goes out in parts.
const LINE: usize = 256;

/// A `Write` that hands `out` a whole line at a time. A format reaches
/// `write_str` in pieces, and each call of the console is a write of its own,
/// so another writer's line could land between two of them.
pub struct WholeLines<F: FnMut(&str)> {
    held: [u8; LINE],
    len: usize,
    out: F,
}

impl<F: FnMut(&str)> WholeLines<F> {
    pub fn new(out: F) -> WholeLines<F> {
        WholeLines {
            held: [0; LINE],
            len: 0,
            out,
        }
    }

    fn put_out(&mut self) {
        if let Ok(text) = core::str::from_utf8(&self.held[..self.len]) {
            (self.out)(text);
        }
        self.len = 0;
    }
}

impl<F: FnMut(&str)> Write for WholeLines<F> {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        for c in text.chars() {
            if self.len + c.len_utf8() > LINE {
                self.put_out();
            }
            c.encode_utf8(&mut self.held[self.len..]);
            self.len += c.len_utf8();
            if c == '\n' {
                self.put_out();
            }
        }
        Ok(())
    }
}

/// The probe. Prints the state to `out` and returns how it ended.
pub fn run(hw: &impl Hw, out: &mut impl Write) -> Outcome {
    let status = hw.bridge(PCIE_STATUS);
    let ctrl = hw.bridge(PCIE_CTRL);
    let revision = hw.bridge(REVISION);
    let _ = writeln!(
        out,
        "rp1: link status {status:#010x} phylinkup {} dl_active {} ctrl {ctrl:#010x} perstb {} revision {revision:#010x}",
        status >> 4 & 1,
        status >> 5 & 1,
        ctrl >> 2 & 1
    );
    let window = Outbound::decode(
        hw.bridge(WIN0_LO),
        hw.bridge(WIN0_HI),
        hw.bridge(WIN0_BASE_LIMIT),
        hw.bridge(WIN0_BASE_HI),
        hw.bridge(WIN0_LIMIT_HI),
    );
    let _ = writeln!(
        out,
        "rp1: outbound pci {:#x} cpu {:#x}..{:#x}",
        window.pci_base, window.cpu_base, window.cpu_limit
    );
    for i in 0..3 {
        let lo = hw.bridge(RC_BAR_LO + 8 * i);
        let hi = hw.bridge(RC_BAR_HI + 8 * i);
        let remap_lo = hw.bridge(UBUS_REMAP_LO + 8 * i);
        let remap_hi = hw.bridge(UBUS_REMAP_HI + 8 * i);
        let _ = writeln!(
            out,
            "rp1: inbound {i} pci {:#x} size {:#x} remap {:#x} enabled {}",
            u64::from(lo & !0x1f) | u64::from(hi) << 32,
            inbound_size(lo),
            u64::from(remap_lo & !1) | u64::from(remap_hi) << 32,
            remap_lo & 1
        );
    }
    let port_id = hw.bridge(0x00);
    let port_class = hw.bridge(0x08);
    let buses = hw.bridge(0x18);
    let memory = hw.bridge(0x20);
    let _ = writeln!(
        out,
        "rp1: root port id {port_id:#010x} class {port_class:#010x} buses {buses:#010x} memory {memory:#010x}"
    );
    if let Some((base, limit)) = header_range(memory) {
        let _ = writeln!(out, "rp1: root port memory {base:#x}..{limit:#x}");
    }
    if !link_up(status) {
        let _ = writeln!(out, "rp1: the link is down, nothing else is read");
        return Outcome::LinkDown;
    }

    // The external configuration the firmware left: the index names a function, the data
    // register reads its configuration space.
    let index = hw.bridge(EXT_CFG_INDEX);
    let _ = writeln!(out, "rp1: ext cfg index {index:#010x}, reading its id");
    hw.settle();
    let id = hw.bridge(EXT_CFG_DATA);
    let _ = writeln!(out, "rp1: ext cfg id {id:#010x}");
    if id != RP1_ID {
        let _ = writeln!(out, "rp1: the function is not the RP1 ({RP1_ID:#010x})");
        return Outcome::NoFunction;
    }
    let command = hw.bridge(EXT_CFG_DATA + CFG_COMMAND);
    let bars = [
        hw.bridge(EXT_CFG_DATA + CFG_BAR0),
        hw.bridge(EXT_CFG_DATA + CFG_BAR1),
        hw.bridge(EXT_CFG_DATA + CFG_BAR2),
    ];
    let _ = writeln!(
        out,
        "rp1: command {command:#06x} bar0 {:#010x} bar1 {:#010x} bar2 {:#010x}",
        bars[0], bars[1], bars[2]
    );
    // A 32-bit memory BAR has bit 0 and bits 2:1 clear.
    let bar1 = bars[1];
    if command & COMMAND_MEMORY == 0 || bar1 & 0x7 != 0 || bar1 & !0xf == 0 {
        let _ = writeln!(
            out,
            "rp1: memory decoding is off or BAR1 is not a 32-bit memory BAR"
        );
        return Outcome::NoFunction;
    }
    let pci = u64::from(bar1 & !0xf);
    let Some(at) = window.cpu_of(pci, BAR1_USED) else {
        let _ = writeln!(
            out,
            "rp1: BAR1 at pci {pci:#x} is outside the outbound window"
        );
        return Outcome::NoWindow;
    };
    let _ = writeln!(out, "rp1: BAR1 at cpu {at:#x}, reading the chip id");
    // The window of the table must hold both registers before the first read of either.
    if !hw.holds(at + CHIP_ID_AT) || !hw.holds(at + GEM_ID_AT) {
        let _ = writeln!(out, "rp1: no window of the probe holds cpu {at:#x}");
        return Outcome::NoWindow;
    }
    hw.settle();
    let chip = hw.cpu(at + CHIP_ID_AT).unwrap_or(0);
    let _ = writeln!(out, "rp1 {chip:08x}");
    if chip != CHIP_ID {
        let _ = writeln!(
            out,
            "rp1: the chip id is not {CHIP_ID:#010x}, the controller is not read"
        );
        return Outcome::WrongChip(chip);
    }
    let _ = writeln!(out, "rp1: reading the id of the Ethernet controller");
    hw.settle();
    let gem = hw.cpu(at + GEM_ID_AT).unwrap_or(0);
    let _ = writeln!(out, "gem {gem:08x}");
    if gem == GEM_ID {
        let _ = writeln!(out, "rp1: both ids as expected");
    } else {
        let _ = writeln!(out, "rp1: the controller id is not {GEM_ID:#010x}");
    }
    Outcome::Read { chip, gem }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use core::cell::RefCell;
    use std::collections::BTreeMap;
    use std::string::{String, ToString};
    use std::vec::Vec;

    /// A bridge, an RP1 and the count of settles and CPU reads.
    #[derive(Default)]
    struct Model {
        bridge: BTreeMap<usize, u32>,
        /// The CPU windows the probe holds: base, length.
        held: Vec<(u64, u64)>,
        cpu: BTreeMap<u64, u32>,
        reads: RefCell<Vec<u64>>,
        settles: RefCell<u32>,
    }

    impl Hw for Model {
        fn bridge(&self, offset: usize) -> u32 {
            self.bridge.get(&offset).copied().unwrap_or(0)
        }
        fn holds(&self, address: u64) -> bool {
            self.held
                .iter()
                .any(|&(b, l)| address >= b && address + 4 <= b + l)
        }
        fn cpu(&self, address: u64) -> Option<u32> {
            self.holds(address).then(|| {
                self.reads.borrow_mut().push(address);
                self.cpu.get(&address).copied().unwrap_or(0xffff_ffff)
            })
        }
        fn settle(&self) {
            *self.settles.borrow_mut() += 1;
        }
    }

    /// The state the board is read to have under the firmware that keeps the link: the outbound
    /// window of 0x1f_0000_0000 for 64 MiB from PCI 0 (a model of the state, no measurement).
    fn board() -> Model {
        let mut m = Model::default();
        m.bridge.insert(PCIE_STATUS, 0x30);
        m.bridge.insert(PCIE_CTRL, 4);
        m.bridge.insert(WIN0_LO, 0);
        m.bridge.insert(WIN0_HI, 0);
        m.bridge.insert(WIN0_BASE_LIMIT, 0x03f0_0000);
        m.bridge.insert(WIN0_BASE_HI, 0x1f);
        m.bridge.insert(WIN0_LIMIT_HI, 0x1f);
        m.bridge.insert(EXT_CFG_INDEX, 0x0010_0000);
        m.bridge.insert(EXT_CFG_DATA, RP1_ID);
        m.bridge.insert(EXT_CFG_DATA + CFG_COMMAND, 0x6);
        m.bridge.insert(EXT_CFG_DATA + CFG_BAR1, 0x0040_0000);
        m.held.push((0x1f_0000_0000, 0x80_0000));
        m.cpu.insert(0x1f_0040_0000 + CHIP_ID_AT, CHIP_ID);
        m.cpu.insert(0x1f_0040_0000 + GEM_ID_AT, GEM_ID);
        m
    }

    fn go(m: &Model) -> (Outcome, String) {
        let mut text = String::new();
        let outcome = run(m, &mut text);
        (outcome, text)
    }

    #[test]
    fn a_formatted_line_goes_out_in_one_piece() {
        let mut said = Vec::new();
        let mut out = WholeLines::new(|line| said.push(line.to_string()));
        writeln!(out, "rp1: link status {:#010x} up {}", 0u32, 1).unwrap();
        writeln!(out, "gem {:08x}", 7u32).unwrap();
        assert_eq!(
            said,
            ["rp1: link status 0x00000000 up 1\n", "gem 00000007\n"]
        );
    }

    #[test]
    fn outbound_decodes_the_base_and_limit_words() {
        let w = Outbound::decode(0x10, 0x2, 0x03f0_0010, 0x1f, 0x1f);
        assert_eq!(w.pci_base, 0x2_0000_0010);
        assert_eq!(w.cpu_base, 0x1f_0010_0000);
        assert_eq!(w.cpu_limit, 0x1f_03ff_ffff);
    }

    #[test]
    fn the_cpu_address_of_a_pci_address_stays_inside_the_window() {
        let w = Outbound {
            pci_base: 0x1000,
            cpu_base: 0x1f_0000_1000,
            cpu_limit: 0x1f_0000_1fff,
        };
        assert_eq!(w.cpu_of(0x1000, 4), Some(0x1f_0000_1000));
        assert_eq!(w.cpu_of(0x1ffc, 4), Some(0x1f_0000_1ffc));
        assert_eq!(w.cpu_of(0x1ffd, 4), None);
        assert_eq!(w.cpu_of(0xfff, 4), None);
    }

    #[test]
    fn inbound_sizes_follow_the_size_field() {
        assert_eq!(inbound_size(0), 0);
        assert_eq!(inbound_size(0x1c), 4096);
        assert_eq!(inbound_size(0x1f), 32768);
        assert_eq!(inbound_size(1), 1 << 16);
        assert_eq!(inbound_size(21), 1 << 36);
        assert_eq!(inbound_size(22), 0);
        assert_eq!(inbound_size(0xfff0_0000 | 21), 1 << 36);
    }

    #[test]
    fn the_link_needs_both_bits() {
        assert!(link_up(0x30));
        assert!(!link_up(0x10));
        assert!(!link_up(0x20));
        assert!(!link_up(0));
    }

    #[test]
    fn header_range_reads_the_top_twelve_bits() {
        assert_eq!(header_range(0x03f0_0000), Some((0, 0x03ff_ffff)));
        assert_eq!(header_range(0x0000_0010), None);
    }

    #[test]
    fn the_whole_path_reads_both_ids() {
        let m = board();
        let (outcome, text) = go(&m);
        assert!(outcome.is_match(), "{text}");
        assert!(text.contains("rp1 20001927"));
        assert!(text.contains("gem 00070109"));
        assert_eq!(
            *m.reads.borrow(),
            [0x1f_0040_0000 + CHIP_ID_AT, 0x1f_0040_0000 + GEM_ID_AT]
        );
        // A pause before the data register, the chip ID and the controller's ID.
        assert_eq!(*m.settles.borrow(), 3);
    }

    #[test]
    fn a_link_that_is_down_reads_nothing_beyond_the_bridge() {
        let mut m = board();
        m.bridge.insert(PCIE_STATUS, 0x10);
        let (outcome, text) = go(&m);
        assert_eq!(outcome, Outcome::LinkDown);
        assert!(text.contains("the link is down"));
        assert!(m.reads.borrow().is_empty());
        assert_eq!(*m.settles.borrow(), 0);
    }

    #[test]
    fn a_function_that_is_not_the_rp1_stops_the_probe() {
        let mut m = board();
        m.bridge.insert(EXT_CFG_DATA, 0xffff_ffff);
        assert_eq!(go(&m).0, Outcome::NoFunction);
        assert!(m.reads.borrow().is_empty());
    }

    #[test]
    fn memory_decoding_off_or_a_64_bit_bar_stops_the_probe() {
        let mut m = board();
        m.bridge.insert(EXT_CFG_DATA + CFG_COMMAND, 0);
        assert_eq!(go(&m).0, Outcome::NoFunction);
        let mut m = board();
        m.bridge.insert(EXT_CFG_DATA + CFG_BAR1, 0x0040_0004);
        assert_eq!(go(&m).0, Outcome::NoFunction);
        assert!(m.reads.borrow().is_empty());
    }

    #[test]
    fn a_bar_outside_the_outbound_window_reads_nothing() {
        let mut m = board();
        m.bridge.insert(EXT_CFG_DATA + CFG_BAR1, 0x1000_0000);
        assert_eq!(go(&m).0, Outcome::NoWindow);
        assert!(m.reads.borrow().is_empty());
    }

    #[test]
    fn a_window_of_the_table_that_misses_the_bar_reads_nothing() {
        let mut m = board();
        m.held.clear();
        m.held.push((0x1c_0000_0000, 0x80_0000));
        assert_eq!(go(&m).0, Outcome::NoWindow);
        assert!(m.reads.borrow().is_empty());
    }

    #[test]
    fn a_wrong_chip_id_leaves_the_controller_unread() {
        let mut m = board();
        m.cpu.insert(0x1f_0040_0000 + CHIP_ID_AT, 0x1234_5678);
        assert_eq!(go(&m).0, Outcome::WrongChip(0x1234_5678));
        assert_eq!(*m.reads.borrow(), [0x1f_0040_0000 + CHIP_ID_AT]);
    }

    #[test]
    fn a_wrong_controller_id_is_printed_and_does_not_match() {
        let mut m = board();
        m.cpu.insert(0x1f_0040_0000 + GEM_ID_AT, 0);
        let (outcome, text) = go(&m);
        assert_eq!(
            outcome,
            Outcome::Read {
                chip: CHIP_ID,
                gem: 0
            }
        );
        assert!(!outcome.is_match());
        assert!(text.contains("gem 00000000"));
    }
}
