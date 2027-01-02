// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The first look at the V3D graphics processor of a Raspberry Pi 5 (stafeto#1902, step 2 of the
//! design): what state the firmware leaves it in, and who it says it is.
//!
//! Every access is a read of one 32-bit register, in the fixed order of [`REGISTERS`]. Each is
//! named on the console before it is read, so a read that never ends leaves its name as the last
//! line. Three gates stand between the blocks, and a closed one ends the run with nothing behind
//! it read:
//!
//! 1. The reset line of the V3D in the power manager (`pm` 0x304, bit 6), a block that is always
//!    on: the watchdog lives beside it.
//! 2. The state of the power side of the SMS block, the first block inside the V3D.
//! 3. The identity of the hub, which reads "VHUB".
//!
//! No register that a read changes is in the list. The numbers and their sources are those of
//! `v3d::regs`.

#![no_std]

use core::fmt::Write;
use v3d::regs;
use v3d::regs::linux_only;

/// The physical bases of the windows, in the order of [`Page`]: the page of the power manager,
/// the page of the SMS block, the two pages of the hub and the page of core 0.
pub const PM_PAGE: u64 = 0x10_7d20_0000;
pub const SMS_PAGE: u64 = 0x10_0203_0000;
pub const HUB_PAGE: u64 = 0x10_0200_0000;
pub const CORE_PAGE: u64 = 0x10_0200_8000;
/// Where the SMS registers start in their page.
const SMS_AT: usize = 0x800;

/// The registers of the power manager that say about the V3D: the reset of the V3D (a fact of
/// the Linux driver of 2712) and the register that another driver writes for it (EwokOS).
const PM_V3D_RESET: usize = 0x304;
const PM_GRAFX: usize = 0x10c;
/// The V3D is out of reset when this bit is set.
const PM_V3DRSTN: u32 = 1 << 6;

/// A window the probe maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Pm,
    Sms,
    Hub,
    Core,
}

impl Page {
    pub const ALL: [Page; 4] = [Page::Pm, Page::Sms, Page::Hub, Page::Core];

    /// The name of the window in init's table.
    pub const fn window(self) -> &'static str {
        match self {
            Page::Pm => "pm",
            Page::Sms => "sms",
            Page::Hub => "hub",
            Page::Core => "core",
        }
    }

    pub const fn base(self) -> u64 {
        match self {
            Page::Pm => PM_PAGE,
            Page::Sms => SMS_PAGE,
            Page::Hub => HUB_PAGE,
            Page::Core => CORE_PAGE,
        }
    }

    /// The length of the window.
    pub const fn bytes(self) -> usize {
        match self {
            Page::Hub => 0x2000,
            _ => 0x1000,
        }
    }
}

/// What the value of a register has to be for the V3D of the board: the bits of `mask` equal
/// `value`. A `mask` of zero takes any value: the register is only reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expect {
    pub mask: u32,
    pub value: u32,
}

const ANY: Expect = Expect { mask: 0, value: 0 };

const fn exactly(mask: u32, value: u32) -> Expect {
    Expect { mask, value }
}

/// A gate: what has to hold of the value just read for the next block to be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// The V3D is out of reset.
    Reset,
    /// The SMS block does not say "powered off": its power state reads 0, idle, where powered
    /// off is [`SMS_POWERED_OFF`]. A dead block that reads zero passes too: the proof that the
    /// V3D answers is the next gate.
    Sms,
    /// The hub names itself.
    Hub,
}

impl Gate {
    fn open(self, value: u32) -> bool {
        match self {
            Gate::Reset => value & PM_V3DRSTN != 0,
            Gate::Sms => value & regs::SMS_STATE == regs::SMS_IDLE,
            Gate::Hub => value == regs::HUB_IDENT0_VHUB,
        }
    }

    const fn says_off(self) -> &'static str {
        match self {
            Gate::Reset => "V3D off: it is in reset (bit 6 of pm 0x304)",
            Gate::Sms => "V3D not read further: the SMS gate \"not powered off\" is closed",
            Gate::Hub => "V3D absent: the hub does not name itself",
        }
    }
}

/// One register: its page, the offset in it, its name, what it has to read, and the gate its
/// value decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reg {
    pub page: Page,
    pub offset: usize,
    pub name: &'static str,
    pub expect: Expect,
    pub gate: Option<Gate>,
}

impl Reg {
    pub const fn address(&self) -> u64 {
        self.page.base() + self.offset as u64
    }
}

const fn reg(page: Page, offset: u32, name: &'static str, expect: Expect) -> Reg {
    Reg {
        page,
        offset: offset as usize,
        name,
        expect,
        gate: None,
    }
}

const fn gate(mut r: Reg, gate: Gate) -> Reg {
    r.gate = Some(gate);
    r
}

const fn sms(offset: u32) -> u32 {
    SMS_AT as u32 + offset
}

/// The power state of the SMS block of a V3D that is powered off.
pub const SMS_POWERED_OFF: u32 = 0xd;

/// The count of the reads.
pub const READS: usize = 36;

/// The reads in their order: the power manager, the SMS block, the hub and core 0.
pub const REGISTERS: [Reg; READS] = [
    gate(
        reg(
            Page::Pm,
            PM_V3D_RESET as u32,
            "pm 0x304 (reset of the V3D)",
            exactly(PM_V3DRSTN, PM_V3DRSTN),
        ),
        Gate::Reset,
    ),
    reg(Page::Pm, PM_GRAFX as u32, "pm 0x10c", ANY),
    gate(
        reg(
            Page::Sms,
            sms(regs::SMS_TEE),
            "sms power state",
            exactly(regs::SMS_STATE, regs::SMS_IDLE),
        ),
        Gate::Sms,
    ),
    reg(Page::Sms, sms(regs::SMS_REE), "sms reset state", ANY),
    gate(
        reg(
            Page::Hub,
            regs::HUB_IDENT0,
            "hub ident0",
            exactly(u32::MAX, regs::HUB_IDENT0_VHUB),
        ),
        Gate::Hub,
    ),
    // Bits 3:0 are the major version, 7:4 the minor one and 11:8 the count of cores: 7.1, one.
    reg(Page::Hub, 0x000c, "hub ident1", exactly(0xfff, 0x117)),
    reg(Page::Hub, 0x0010, "hub ident2", ANY),
    // Bits 15:8 are the revision: 10 on the D0 chip.
    reg(
        Page::Hub,
        regs::HUB_IDENT3,
        "hub ident3",
        exactly(0xff00, regs::REVISION_STRAY_L2T << 8),
    ),
    reg(Page::Hub, regs::MMU_CTL, "mmu control", ANY),
    reg(Page::Hub, regs::MMU_PT_PA_BASE, "mmu table base", ANY),
    reg(
        Page::Hub,
        regs::MMU_ILLEGAL_ADDR,
        "mmu illegal address",
        ANY,
    ),
    reg(
        Page::Hub,
        linux_only::MMU_ADDR_CAP,
        "mmu address cap",
        exactly(linux_only::MMU_ADDR_CAP_ENABLE, 0),
    ),
    reg(
        Page::Hub,
        linux_only::MMU_BYPASS_FIRST,
        "mmu bypass first",
        exactly(u32::MAX, 0),
    ),
    reg(
        Page::Hub,
        linux_only::MMU_BYPASS_LAST,
        "mmu bypass last",
        exactly(u32::MAX, 0),
    ),
    reg(Page::Hub, regs::MMU_DEBUG_INFO, "mmu debug info", ANY),
    reg(
        Page::Hub,
        linux_only::GMP_STATUS,
        "gmp status",
        exactly(linux_only::GMP_IDLE_MASK, 0),
    ),
    reg(Page::Hub, linux_only::GMP_CFG, "gmp config", ANY),
    reg(
        Page::Hub,
        linux_only::TFU_STATUS,
        "tfu status",
        exactly(linux_only::TFU_BUSY, 0),
    ),
    reg(Page::Hub, regs::HUB_AXICFG, "axi config", ANY),
    // Bits 31:24 are the major version.
    reg(
        Page::Core,
        regs::CTL_IDENT0,
        "core ident0",
        exactly(0xff00_0000, 0x0700_0000),
    ),
    // Bits 3:0 are the minor version.
    reg(Page::Core, regs::CTL_IDENT1, "core ident1", exactly(0xf, 1)),
    reg(Page::Core, 0x0008, "core ident2", ANY),
    reg(Page::Hub, 0x0004, "hub uifcfg", ANY),
    reg(Page::Hub, regs::HUB_INT_STS, "hub interrupt status", ANY),
    reg(Page::Hub, 0x005c, "hub interrupt mask", ANY),
    reg(Page::Hub, regs::MMUC_CONTROL, "mmuc control", ANY),
    reg(Page::Core, 0x0018, "core misccfg", ANY),
    reg(
        Page::Core,
        regs::CTL_L2TCACTL,
        "core l2t cache control",
        ANY,
    ),
    reg(Page::Core, regs::CTL_INT_STS, "core interrupt status", ANY),
    reg(Page::Core, 0x005c, "core interrupt mask", ANY),
    reg(Page::Core, regs::CLE_CT1CS, "ct1cs", ANY),
    reg(Page::Core, regs::CLE_CT0CA, "ct0ca", ANY),
    reg(Page::Core, linux_only::CLE_CT1CA, "ct1ca", ANY),
    reg(Page::Core, regs::CLE_BFC, "bfc", ANY),
    reg(Page::Core, regs::CLE_RFC, "rfc", ANY),
    reg(Page::Core, regs::CSD_STATUS, "csd status", ANY),
];

/// What the program reads through. It has no way to write.
pub trait Hw {
    fn read(&self, register: &Reg) -> u32;
    /// The pause between the line of a register and its read.
    fn settle(&self);
}

/// How a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    /// How many registers were read.
    pub read: usize,
    /// The gate that closed.
    pub closed: Option<Gate>,
    /// How many values were other than expected.
    pub differ: usize,
}

/// Reads the registers in order, each named before its read, and stops at a closed gate.
pub fn run(hw: &dyn Hw, out: &mut dyn Write) -> Report {
    let mut report = Report {
        read: 0,
        closed: None,
        differ: 0,
    };
    for (i, r) in REGISTERS.iter().enumerate() {
        let _ = writeln!(
            out,
            "v3d: {}/{READS} reading {} at {:#x}",
            i + 1,
            r.name,
            r.address()
        );
        hw.settle();
        let value = hw.read(r);
        report.read += 1;
        let ok = value & r.expect.mask == r.expect.value;
        report.differ += usize::from(!ok);
        let _ = match (r.expect.mask, ok) {
            (0, _) => writeln!(out, "v3d: {}/{READS} {} = {value:#010x}", i + 1, r.name),
            (_, true) => writeln!(
                out,
                "v3d: {}/{READS} {} = {value:#010x} ({})",
                i + 1,
                r.name,
                if r.gate == Some(Gate::Sms) {
                    "not powered off"
                } else {
                    "as expected"
                }
            ),
            (mask, false) => writeln!(
                out,
                "v3d: {}/{READS} {} = {value:#010x} (differs: {:#x} under {mask:#x})",
                i + 1,
                r.name,
                r.expect.value
            ),
        };
        // Bits 0 to 5 of the words of the power manager: a hint only, nothing hangs on them.
        if r.page == Page::Pm {
            let _ = writeln!(
                out,
                "v3d: {} bits 0-5 = {:#04x} (a hint)",
                r.name,
                value & 0x3f
            );
        }
        if let Some(gate) = r.gate
            && !gate.open(value)
            && !cfg!(feature = "break-read-when-off")
        {
            report.closed = Some(gate);
            let _ = writeln!(out, "v3d: {}", gate.says_off());
            break;
        }
    }
    let _ = writeln!(
        out,
        "v3d: snapshot: {} registers read, {} other than expected",
        report.read, report.differ
    );
    report
}

/// A writer that gathers whole lines and hands each to `line`.
pub struct WholeLines<F: FnMut(&str)> {
    line: F,
    buf: [u8; 160],
    len: usize,
}

impl<F: FnMut(&str)> WholeLines<F> {
    pub fn new(line: F) -> Self {
        WholeLines {
            line,
            buf: [0; 160],
            len: 0,
        }
    }
}

impl<F: FnMut(&str)> Write for WholeLines<F> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &b in s.as_bytes() {
            if self.len < self.buf.len() {
                self.buf[self.len] = b;
                self.len += 1;
            }
            if b == b'\n' {
                let line = core::str::from_utf8(&self.buf[..self.len]).unwrap_or("v3d: ?\n");
                (self.line)(line);
                self.len = 0;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
