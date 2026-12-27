// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The first look at the two USB controllers of the RP1 on a Raspberry Pi 5 (stafeto#1619,
//! step 1): what the firmware left in them, their power pins and their interrupt vectors.
//!
//! Every access is a read: `Hw` has no function that writes. The probe runs in eight groups,
//! each a process of its own, so that a register that does not answer takes one group away and
//! the others go on. A group reaches the RP1 only after the bridge showed the link up, the
//! function of the configuration space was the RP1 and BAR1 lay where init's windows are (the
//! library of tests/rp1-probe holds these rules), and it says what it is about to read, with a
//! pause, before the first read of each block. The offsets are listed in `NOTICE`.

#![no_std]

use core::fmt::Write;
use rp1_probe::{
    CFG_BAR0, CFG_BAR1, CFG_COMMAND, COMMAND_MEMORY, EXT_CFG_DATA, EXT_CFG_INDEX, Outbound,
    PCIE_STATUS, RP1_ID, WIN0_BASE_HI, WIN0_BASE_LIMIT, WIN0_HI, WIN0_LIMIT_HI, WIN0_LO, link_up,
};

/// The CPU addresses of BAR1 and BAR0 of the RP1 that init's windows cover.
pub const BAR1: u64 = 0x1c_0000_0000;
pub const BAR0: u64 = 0x1c_0041_0000;

/// The groups of the probe, 1 to 8.
pub const GROUPS: u8 = 8;

/// The blocks of BAR1: the GPIO banks (bank 2 holds the pins 34 to 53), the two controllers and
/// the page of the registers `MSIX_CFG`.
pub const IO_BANK2: u64 = 0xd_8000;
pub const RIO_BANK2: u64 = 0xe_8000;
pub const PADS_BANK2: u64 = 0xf_8000;
pub const XHCI: [u64; 2] = [0x20_0000, 0x30_0000];
pub const XHCI_LEN: u64 = 0x1_0000;
pub const MSIX_PAGE: u64 = 0x10_8000;
/// The MIP, the interrupt controller of the messages of the RP1.
pub const MIP: u64 = 0x10_0013_0000;

/// The pins of the ports: power, over current and the large current.
pub const PINS: [(u64, &str); 3] = [(42, "VBUS_EN1"), (43, "VBUS_OC1"), (49, "EN_MAX_USB_CUR")];
const BANK2_FIRST: u64 = 34;
/// The inputs of the RP1 the controllers drive.
pub const INPUTS: [u64; 2] = [31, 36];

/// The global registers of the DWC3 core, from the start of a controller's registers.
const GLOBALS: [(u64, &str); 6] = [
    (0xc120, "gsnpsid"),
    (0xc110, "gctl"),
    (0xc12c, "guctl"),
    (0xc11c, "guctl1"),
    (0xc200, "gusb2phycfg"),
    (0xc2c0, "gusb3pipectl"),
];

/// The most links of the list of extended capabilities and the most ports printed.
const MAX_CAPABILITIES: u32 = 32;
const MAX_PORTS: u32 = 16;
/// The scratchpad pages the driver's table holds.
const MAX_SCRATCHPADS: u32 = 8;

/// The reads of the probe.
pub trait Hw {
    /// A 32-bit read at `offset` of the bridge block.
    fn bridge(&self, offset: usize) -> u32;
    /// A 32-bit read at the CPU address `address`; `None` when the group has no window there.
    fn read(&self, address: u64) -> Option<u32>;
    /// The pause before the first read of a block.
    fn settle(&self);
}

/// Whether the firmware's state lets the probe reach the RP1: the link is up, the function is the
/// RP1 with memory decoding on, and BAR0 and BAR1 lie where the windows are.
pub fn reach(hw: &impl Hw, out: &mut impl Write) -> bool {
    let status = hw.bridge(PCIE_STATUS);
    if !link_up(status) {
        let _ = writeln!(
            out,
            "usb: the link is down ({status:#010x}), nothing else is read"
        );
        return false;
    }
    let window = Outbound::decode(
        hw.bridge(WIN0_LO),
        hw.bridge(WIN0_HI),
        hw.bridge(WIN0_BASE_LIMIT),
        hw.bridge(WIN0_BASE_HI),
        hw.bridge(WIN0_LIMIT_HI),
    );
    let index = hw.bridge(EXT_CFG_INDEX);
    let _ = writeln!(out, "usb: ext cfg index {index:#010x}, reading its id");
    hw.settle();
    let id = hw.bridge(EXT_CFG_DATA);
    if id != RP1_ID {
        let _ = writeln!(out, "usb: the function {id:#010x} is not the RP1");
        return false;
    }
    let command = hw.bridge(EXT_CFG_DATA + CFG_COMMAND);
    let bar0 = hw.bridge(EXT_CFG_DATA + CFG_BAR0);
    let bar1 = hw.bridge(EXT_CFG_DATA + CFG_BAR1);
    let at = |bar: u32| window.cpu_of(u64::from(bar & !0xf), 0x1000);
    if command & COMMAND_MEMORY == 0 || at(bar0) != Some(BAR0) || at(bar1) != Some(BAR1) {
        let _ = writeln!(
            out,
            "usb: command {command:#06x} bar0 {bar0:#010x} bar1 {bar1:#010x}: not where the windows are"
        );
        return false;
    }
    true
}

/// The controller whose window holds `address`.
fn controller_of(address: u64) -> Option<usize> {
    XHCI.iter()
        .position(|&x| (BAR1 + x..BAR1 + x + XHCI_LEN).contains(&address))
}

/// A read that the line before it announced. `None`, with a line, ends what reads there. All
/// ones from a controller is a read nothing answered: no register read here holds it.
fn read(hw: &impl Hw, out: &mut impl Write, address: u64) -> Option<u32> {
    let Some(value) = hw.read(address) else {
        let _ = writeln!(out, "usb: no window holds {address:#x}");
        return None;
    };
    if value == u32::MAX
        && let Some(n) = controller_of(address)
    {
        let _ = writeln!(
            out,
            "usb: STOP xhci{n} does not answer at {address:#x} ({value:#010x})"
        );
        return None;
    }
    Some(value)
}

/// Says what is about to be read, and waits.
fn announce(hw: &impl Hw, out: &mut impl Write, what: core::fmt::Arguments<'_>) {
    let _ = writeln!(out, "usb: reading {what}");
    hw.settle();
}

/// Where the parts of a controller's registers start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Controller {
    pub base: u64,
    pub operational: u64,
    pub runtime: u64,
    pub extended: u64,
    pub ports: u32,
}

/// The capability registers of controller `n`, and the start of the parts they name.
fn capabilities(hw: &impl Hw, out: &mut impl Write, n: usize, say: bool) -> Option<Controller> {
    let base = BAR1 + XHCI[n];
    announce(hw, out, format_args!("the capability registers of xhci{n}"));
    let first = read(hw, out, base)?;
    let length = u64::from(first & 0xff);
    // A controller in reset or without a clock answers with a pattern of the bus. Only a
    // plausible first word lets anything else of it be read: the offset of the operational
    // registers comes from its low byte.
    if length < 0x20 || !length.is_multiple_of(4) || !(0x0100..=0x0120).contains(&(first >> 16)) {
        let _ = writeln!(out, "usb: STOP xhci{n} does not answer ({first:#010x})");
        return None;
    }
    let structural1 = read(hw, out, base + 0x04)?;
    let structural2 = read(hw, out, base + 0x08)?;
    let parameters = read(hw, out, base + 0x10)?;
    let doorbells = read(hw, out, base + 0x14)?;
    let runtime = u64::from(read(hw, out, base + 0x18)? & !0x1f);
    let ports = structural1 >> 24;
    let scratchpads = (structural2 >> 21 & 0x1f) << 5 | structural2 >> 27;
    if say {
        let _ = writeln!(
            out,
            "usb: xhci{n} caplength {length:#x} version {:#06x} slots {} vectors {} ports {ports}",
            first >> 16,
            structural1 & 0xff,
            structural1 >> 8 & 0x7ff,
        );
        let _ = writeln!(
            out,
            "usb: xhci{n} 64-bit {} context {} port power {} scratchpads {scratchpads} doorbells {:#x} runtime {runtime:#x}",
            parameters & 1,
            if parameters & 4 != 0 { 64 } else { 32 },
            parameters >> 3 & 1,
            doorbells & !3,
        );
        if parameters & 1 == 0 {
            let _ = writeln!(out, "usb: STOP xhci{n} has no 64-bit addresses");
        }
        if scratchpads > MAX_SCRATCHPADS {
            let _ = writeln!(
                out,
                "usb: STOP xhci{n} wants {scratchpads} scratchpad pages"
            );
        }
    }
    if length >= XHCI_LEN || runtime + 0x40 >= XHCI_LEN {
        let _ = writeln!(out, "usb: xhci{n} names registers beyond the window");
        return None;
    }
    Some(Controller {
        base,
        operational: base + length,
        runtime: base + runtime,
        extended: u64::from(parameters >> 16) * 4,
        ports,
    })
}

/// The list of extended capabilities: which ports are USB 2.0 and which SuperSpeed.
fn extended(hw: &impl Hw, out: &mut impl Write, n: usize, c: Controller) -> Option<()> {
    announce(
        hw,
        out,
        format_args!("the extended capabilities of xhci{n}"),
    );
    let mut at = c.extended;
    for _ in 0..MAX_CAPABILITIES {
        if at == 0 || at + 16 > XHCI_LEN {
            return Some(());
        }
        let header = read(hw, out, c.base + at)?;
        let id = header & 0xff;
        if id == 2 {
            let ports = read(hw, out, c.base + at + 8)?;
            let _ = writeln!(
                out,
                "usb: xhci{n} ports {}..{} speak USB {}.{:02x}",
                ports & 0xff,
                ((ports & 0xff) + (ports >> 8 & 0xff)).saturating_sub(1),
                header >> 24,
                header >> 16 & 0xff,
            );
        } else {
            let _ = writeln!(
                out,
                "usb: xhci{n} capability {id} at {at:#x}: {header:#010x}"
            );
        }
        let next = header >> 8 & 0xff;
        if next == 0 {
            return Some(());
        }
        at += u64::from(next) * 4;
    }
    Some(())
}

/// Whether the controller runs and where it writes.
fn running(hw: &impl Hw, out: &mut impl Write, n: usize, c: Controller) -> Option<()> {
    announce(
        hw,
        out,
        format_args!("the operational registers of xhci{n}"),
    );
    let op = c.operational;
    let command = read(hw, out, op)?;
    let status = read(hw, out, op + 0x04)?;
    let page = read(hw, out, op + 0x08)?;
    let _ = writeln!(
        out,
        "usb: xhci{n} usbcmd {command:#010x} usbsts {status:#010x} halted {} pagesize {page:#x}",
        status & 1
    );
    hw.settle();
    let again = read(hw, out, op + 0x04)?;
    let config = read(hw, out, op + 0x38)?;
    let _ = writeln!(
        out,
        "usb: xhci{n} usbsts again {again:#010x} config {config:#x}"
    );
    let long = |out: &mut _, at: u64| -> Option<u64> {
        let low = read(hw, out, at)?;
        let high = read(hw, out, at + 4)?;
        Some(u64::from(high) << 32 | u64::from(low))
    };
    let ring = long(out, op + 0x18)?;
    let array = long(out, op + 0x30)?;
    let segments = long(out, c.runtime + 0x30)?;
    let dequeue = long(out, c.runtime + 0x38)?;
    let _ = writeln!(
        out,
        "usb: xhci{n} crcr {ring:#x} dcbaap {array:#x} erstba {segments:#x} erdp {dequeue:#x}"
    );
    if status & 1 == 0 {
        let _ = writeln!(
            out,
            "usb: STOP xhci{n} runs; dcbaap {array:#x} is to be checked"
        );
    }
    Some(())
}

/// The status of every port.
fn ports(hw: &impl Hw, out: &mut impl Write, n: usize, c: Controller) -> Option<()> {
    announce(hw, out, format_args!("the port registers of xhci{n}"));
    for port in 0..c.ports.min(MAX_PORTS) {
        let at = c.operational + 0x400 + 0x10 * u64::from(port);
        let status = read(hw, out, at)?;
        let _ = writeln!(
            out,
            "usb: xhci{n} port {} portsc {status:#010x} connected {} enabled {} powered {} speed {}",
            port + 1,
            status & 1,
            status >> 1 & 1,
            status >> 9 & 1,
            status >> 10 & 0xf,
        );
    }
    Some(())
}

/// The bridge's windows and the outbound window.
fn bridge(hw: &impl Hw, out: &mut impl Write) {
    let status = hw.bridge(PCIE_STATUS);
    let _ = writeln!(out, "usb: link status {status:#010x}");
    let window = Outbound::decode(
        hw.bridge(WIN0_LO),
        hw.bridge(WIN0_HI),
        hw.bridge(WIN0_BASE_LIMIT),
        hw.bridge(WIN0_BASE_HI),
        hw.bridge(WIN0_LIMIT_HI),
    );
    let _ = writeln!(
        out,
        "usb: outbound pci {:#x} cpu {:#x}..{:#x}",
        window.pci_base, window.cpu_base, window.cpu_limit
    );
    for i in 0..3 {
        let lo = hw.bridge(rp1_probe::RC_BAR_LO + 8 * i);
        let hi = hw.bridge(rp1_probe::RC_BAR_HI + 8 * i);
        let remap_lo = hw.bridge(rp1_probe::UBUS_REMAP_LO + 8 * i);
        let remap_hi = hw.bridge(rp1_probe::UBUS_REMAP_HI + 8 * i);
        let _ = writeln!(
            out,
            "usb: inbound {i} pci {:#x} size {:#x} remap {:#x} enabled {}",
            u64::from(lo & !0x1f) | u64::from(hi) << 32,
            rp1_probe::inbound_size(lo),
            u64::from(remap_lo & !1) | u64::from(remap_hi) << 32,
            remap_lo & 1
        );
    }
}

/// The pins of the ports: function, level and pad.
fn pins(hw: &impl Hw, out: &mut impl Write) -> Option<()> {
    announce(hw, out, format_args!("the pins of the ports"));
    for (pin, name) in PINS {
        let index = pin - BANK2_FIRST;
        let status = read(hw, out, BAR1 + IO_BANK2 + 8 * index)?;
        let control = read(hw, out, BAR1 + IO_BANK2 + 8 * index + 4)?;
        let pad = read(hw, out, BAR1 + PADS_BANK2 + 4 + 4 * index)?;
        let level = read(hw, out, BAR1 + RIO_BANK2 + 8)? >> index & 1;
        let _ = writeln!(
            out,
            "usb: gpio {pin} {name} function {} level {level} status {status:#010x} ctrl {control:#010x} pad {pad:#010x}",
            control & 0x1f
        );
    }
    Some(())
}

/// The globals of the DWC3 core.
fn globals(hw: &impl Hw, out: &mut impl Write, n: usize) -> Option<()> {
    announce(hw, out, format_args!("the global registers of xhci{n}"));
    for (at, name) in GLOBALS {
        let value = read(hw, out, BAR1 + XHCI[n] + at)?;
        let _ = writeln!(out, "usb: xhci{n} {name} {value:#010x}");
    }
    Some(())
}

/// The interrupt controller, the two entries of the table of MSI-X and their registers
/// `MSIX_CFG`.
fn vectors(hw: &impl Hw, out: &mut impl Write) -> Option<()> {
    announce(hw, out, format_args!("the MIP"));
    for (at, name) in [(0x20, "cfg"), (0x40, "mask host"), (0x60, "mask vpu")] {
        let value = read(hw, out, MIP + at)?;
        let _ = writeln!(out, "usb: mip {name} (low vectors) {value:#010x}");
    }
    announce(hw, out, format_args!("the MSI-X table"));
    for input in INPUTS {
        let mut entry = [0; 4];
        for (i, word) in entry.iter_mut().enumerate() {
            *word = read(hw, out, BAR0 + 16 * input + 4 * i as u64)?;
        }
        let [low, high, data, control] = entry;
        let _ = writeln!(
            out,
            "usb: msix {input} address {high:#010x}{low:08x} data {data:#x} control {control:#x}"
        );
    }
    announce(hw, out, format_args!("the registers MSIX_CFG"));
    for input in INPUTS {
        let value = read(hw, out, BAR1 + MSIX_PAGE + 0x008 + 4 * input)?;
        let _ = writeln!(out, "usb: msix_cfg_{input} {value:#010x}");
    }
    Some(())
}

/// Group `group` of the probe.
pub fn run(group: u8, hw: &impl Hw, out: &mut impl Write) {
    let _ = writeln!(out, "usb: group {group}");
    if group == 1 {
        bridge(hw, out);
        // The same checks as the other groups make, so that one line says whether they will.
        if reach(hw, out) {
            let _ = writeln!(out, "usb: the RP1 is where the windows are");
        }
    } else if reach(hw, out) {
        match group {
            2 => {
                pins(hw, out);
            }
            8 => {
                vectors(hw, out);
            }
            3..=7 => {
                for n in 0..XHCI.len() {
                    match group {
                        3 => {
                            capabilities(hw, out, n, true);
                        }
                        4 => {
                            capabilities(hw, out, n, false).and_then(|c| extended(hw, out, n, c));
                        }
                        5 => {
                            capabilities(hw, out, n, false).and_then(|c| running(hw, out, n, c));
                        }
                        6 => {
                            capabilities(hw, out, n, false).and_then(|c| ports(hw, out, n, c));
                        }
                        _ => {
                            capabilities(hw, out, n, false).and_then(|_| globals(hw, out, n));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    let _ = writeln!(out, "usb: group {group} done, nothing written");
}

#[cfg(test)]
mod tests;
