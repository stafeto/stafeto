// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The path of the interrupts of the RP1: the Ethernet controller's (stafeto#1230, step 4) and that
//! of the pins (stafeto#1774), each set up and looked at for itself. The controller drives input 6 of the RP1; the RP1 writes an MSI-X message to the PCI address 0xff_ffff_f000; the
//! bridge's inbound window 2 sends that address to the MIP, and the MIP raises SPI 128 + 6, the
//! edge interrupt 166 of the GIC, which `netd` binds.
//!
//! Sources: RP1 Peripherals (section 6.2); OpenBSD bcm2711_pcie.c (the inbound windows and the
//! configuration space), bcm2712_mip.c (the registers of the MIP) and rpone.c (`MSIX_CFG`), all
//! ISC. Window 0 of the bridge belongs to the driver's DMA and closes when the driver ends;
//! window 1 is the firmware's.

use crate::{Armed, CPU_BASE, Hw, WIN0_HI, WIN0_LO};
use core::fmt::Write;
use gem::msix;

/// The blocks of the interrupt's path besides BAR1 of the RP1, each a window of the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Area {
    /// The page of the bridge's block from 0x4000 (offsets of the block).
    Bridge,
    /// The bridge's external configuration: the data at 0, the index at 0x1000.
    Config,
    /// The registers of the MIP, the interrupt controller of the messages.
    Mip,
    /// BAR0 of the RP1: the MSI-X table.
    Table,
}

/// The function's vendor and device in the first word of its configuration space.
pub const RP1_ID: u32 = 0x0001_1de4;
/// Where BAR0 of the RP1 lies for the CPU (the firmware's assignment): the base of the window of
/// the table in the record.
pub const BAR0_CPU: u64 = 0x1c_0041_0000;
/// The PCI address of the messages, and the MIP they land in.
pub const MSI_PCI: u64 = 0xff_ffff_f000;
pub const MIP_PA: u64 = 0x10_0013_0000;

/// The inbound window 2 of the bridge and the size field of 4 KiB (`bcmpcie_setup_inbound`).
pub const WIN2_BAR_LO: usize = 0x402c + 16;
pub const WIN2_BAR_HI: usize = WIN2_BAR_LO + 4;
pub const WIN2_REMAP_LO: usize = 0x40ac + 16;
pub const WIN2_REMAP_HI: usize = WIN2_REMAP_LO + 4;
pub const SIZE_4K: u32 = 0x1c;
/// The registers of the MIP, low words (vectors 0 to 31): edge or level, the mask of the CPU's
/// side and that of the firmware's side.
pub const MIP_CFGL_HOST: usize = 0x20;
pub const MIP_MASKL_HOST: usize = 0x40;
pub const MIP_MASKL_VPU: usize = 0x60;
/// The inputs with a path: the pins and the Ethernet controller.
pub const INPUTS: [u32; 2] = [msix::PINS_INPUT, msix::INPUT];
/// The entry of the vector of `input` in the table (16 bytes each).
pub const fn entry(input: u32) -> usize {
    16 * input as usize
}
const CFG_COMMAND: usize = 4;
const CFG_BAR0: usize = 0x10;
const CFG_CAPABILITIES: usize = 0x34;
const COMMAND_BUS_MASTER: u32 = 1 << 2;
const CAP_MSIX: u32 = 0x11;
const MSIX_ENABLE: u32 = 1 << 31;
const MSIX_FUNCTION_MASK: u32 = 1 << 30;

/// The registers the service may write in the blocks of the interrupt's path: the four words of
/// inbound window 2, the three words of the MIP, the entry of the vector and, in the
/// configuration space, a word of the capability list (the caller checks it is MSI-X's).
pub fn allowed(area: Area, offset: usize) -> bool {
    offset.is_multiple_of(4)
        && match area {
            Area::Bridge => {
                [WIN2_BAR_LO, WIN2_BAR_HI, WIN2_REMAP_LO, WIN2_REMAP_HI].contains(&offset)
            }
            Area::Config => (0x40..0x100).contains(&offset),
            Area::Mip => [MIP_CFGL_HOST, MIP_MASKL_HOST, MIP_MASKL_VPU].contains(&offset),
            Area::Table => INPUTS
                .iter()
                .any(|&input| (entry(input)..entry(input) + 16).contains(&offset)),
        }
}

/// Whether `word`, the first of a capability, is that of MSI-X.
pub fn is_msix_capability(word: u32) -> bool {
    word & 0xff == CAP_MSIX
}

/// Why the interrupt was not set up: the driver then polls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    NotTheFunction(u32),
    NoBusMaster(u32),
    /// BAR0 is not a memory BAR at the address of the record's window (the CPU address it has).
    Bar0(u64),
    NoMsix,
    /// The table is not at the start of BAR0.
    Table(u32),
    /// The inbound window does not read back.
    Window(u32),
}

/// The capability of MSI-X of the function: the offset of its first word in the configuration
/// space.
fn msix_capability<H: Hw, W: Write>(a: &Armed<'_, H, W>) -> Option<usize> {
    let mut at = (a.area(Area::Config, CFG_CAPABILITIES) & 0xfc) as usize;
    for _ in 0..48 {
        if at == 0 {
            break;
        }
        let word = a.area(Area::Config, at);
        if word & 0xff == CAP_MSIX {
            return Some(at);
        }
        at = (word >> 8 & 0xfc) as usize;
    }
    None
}

/// Whether the path stands as `setup` leaves it, as far as the registers show: the window of the
/// messages, this vector's words of the MIP, the entry and the function's MSI-X. A restarted
/// service then writes nothing under a running driver.
pub fn stands<H: Hw, W: Write>(a: &Armed<'_, H, W>, input: u32) -> bool {
    let vector = 1 << input;
    let entry = entry(input);
    let Some(cap) = msix_capability(a) else {
        return false;
    };
    a.area(Area::Config, 0) == RP1_ID
        && a.area(Area::Bridge, WIN2_BAR_LO) == (MSI_PCI as u32 & !0x1f) | SIZE_4K
        && a.area(Area::Bridge, WIN2_BAR_HI) == (MSI_PCI >> 32) as u32
        && a.area(Area::Bridge, WIN2_REMAP_LO) == MIP_PA as u32 | 1
        && a.area(Area::Bridge, WIN2_REMAP_HI) == (MIP_PA >> 32) as u32
        && a.area(Area::Mip, MIP_CFGL_HOST) & vector != 0
        && a.area(Area::Mip, MIP_MASKL_HOST) & vector == 0
        && a.area(Area::Table, entry) == MSI_PCI as u32
        && a.area(Area::Table, entry + 4) == (MSI_PCI >> 32) as u32
        && a.area(Area::Table, entry + 8) == input
        && a.area(Area::Table, entry + 12) & 1 == 0
        && a.area(Area::Config, cap) & (MSIX_ENABLE | MSIX_FUNCTION_MASK) == MSIX_ENABLE
        && (input != msix::PINS_INPUT
            || a.read(msix::PAGE + msix::cfg(input) as u32) & PLAIN == msix::ENABLE)
}

/// The bits that tell how the messages of a vector flow.
const PLAIN: u32 = msix::ENABLE | msix::TEST | msix::IACK_EN;

/// Sets the path of `input` up. Everything it depends on is read and checked before the first write.
pub fn setup<H: Hw, W: Write>(a: &mut Armed<'_, H, W>, input: u32) -> Result<(), Refused> {
    let vector = 1 << input;
    let entry = entry(input);
    let id = a.area(Area::Config, 0);
    if id != RP1_ID {
        return Err(Refused::NotTheFunction(id));
    }
    let command = a.area(Area::Config, CFG_COMMAND);
    if command & COMMAND_BUS_MASTER == 0 {
        return Err(Refused::NoBusMaster(command));
    }
    let bar0 = a.area(Area::Config, CFG_BAR0);
    let outbound =
        u64::from(a.area(Area::Bridge, WIN0_LO)) | u64::from(a.area(Area::Bridge, WIN0_HI)) << 32;
    let cpu = u64::from(bar0 & !0xf)
        .checked_sub(outbound)
        .map_or(0, |at| CPU_BASE + at);
    // Bits 2:0 clear: a 32-bit memory BAR.
    if bar0 & 7 != 0 || cpu != BAR0_CPU {
        return Err(Refused::Bar0(cpu));
    }
    let cap = msix_capability(a).ok_or(Refused::NoMsix)?;
    let table = a.area(Area::Config, cap + 4);
    if table != 0 {
        return Err(Refused::Table(table));
    }

    // The window of the messages: the CPU side first, the size of the PCI side last.
    a.area_write(Area::Bridge, WIN2_REMAP_HI, (MIP_PA >> 32) as u32);
    a.area_write(Area::Bridge, WIN2_REMAP_LO, MIP_PA as u32 | 1);
    a.area_write(Area::Bridge, WIN2_BAR_HI, (MSI_PCI >> 32) as u32);
    let lo = (MSI_PCI as u32 & !0x1f) | SIZE_4K;
    a.area_write(Area::Bridge, WIN2_BAR_LO, lo);
    let back = a.area(Area::Bridge, WIN2_BAR_LO);
    if back != lo {
        return Err(Refused::Window(back));
    }
    // This vector alone: edge, open for the CPU, closed for the firmware.
    for (reg, set) in [
        (MIP_CFGL_HOST, true),
        (MIP_MASKL_VPU, true),
        (MIP_MASKL_HOST, false),
    ] {
        let was = a.area(Area::Mip, reg);
        let now = if set { was | vector } else { was & !vector };
        a.area_write(Area::Mip, reg, now);
    }
    // The entry, unmasked last; then the function's MSI-X.
    a.area_write(Area::Table, entry, MSI_PCI as u32);
    a.area_write(Area::Table, entry + 4, (MSI_PCI >> 32) as u32);
    a.area_write(Area::Table, entry + 8, input);
    a.area_write(Area::Table, entry + 12, 0);
    let word = a.area(Area::Config, cap);
    a.area_write(
        Area::Config,
        cap,
        (word | MSIX_ENABLE) & !MSIX_FUNCTION_MASK,
    );
    // The latches of the pins are cleared one by one and their line falls by the enables of the bank
    // (`lib/gpio-bank`): it needs no acknowledgement, and a bit left from before would wait for one.
    let set = if input == msix::PINS_INPUT {
        a.write(
            msix::PAGE + msix::cfg_clr(input) as u32,
            msix::IACK_EN | msix::TEST,
        );
        msix::ENABLE
    } else {
        msix::ENABLE | msix::IACK_EN
    };
    a.write(msix::PAGE + msix::cfg_set(input) as u32, set);
    Ok(())
}
