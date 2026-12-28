// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The Cadence GEM controller of the RP1 (stafeto#1230): the management interface (MDIO) and the
//! decoding of the standard registers of a PHY (step 2), the rings with the cache maintenance of
//! their buffers (`ring`), the order of the bring-up (`up`) and the inbound window of the PCIe
//! bridge (`inbound`) (step 3). The interrupt comes with a later step. The register offsets and
//! bits are listed in `NOTICE`.
//!
//! The controller's registers reach the code through [`Bus`], so that the host tests run the
//! sequence against a model of the controller.

#![no_std]

pub mod inbound;
#[cfg(test)]
mod model_tests;
pub mod msix;
pub mod phy;
pub mod regs;
pub mod ring;
pub mod up;

/// The network control register: bit 4 enables the management port.
pub const NETCTL: usize = 0x00;
pub const NETCTL_MDEN: u32 = 1 << 4;
/// The network configuration register: bits 20:18 divide the clock of the bus into the clock of
/// the management port.
pub const NETCFG: usize = 0x04;
pub const NETCFG_MDC_SHIFT: u32 = 18;
pub const NETCFG_MDC_MASK: u32 = 0x7 << NETCFG_MDC_SHIFT;
/// The network status register: bit 2 is set while the management port is idle.
pub const NETSR: usize = 0x08;
pub const NETSR_PHY_IDLE: u32 = 1 << 2;
/// The PHY maintenance register: one operation of the management port.
pub const PHYMNTNC: usize = 0x34;
pub const PHYMNTNC_CLAUSE_22: u32 = 1 << 30;
pub const PHYMNTNC_OP_READ: u32 = 0x2 << 28;
pub const PHYMNTNC_OP_WRITE: u32 = 0x1 << 28;
pub const PHYMNTNC_ADDR_SHIFT: u32 = 23;
pub const PHYMNTNC_REG_SHIFT: u32 = 18;
pub const PHYMNTNC_MUST_10: u32 = 0x2 << 16;
pub const PHYMNTNC_DATA_MASK: u32 = 0xffff;
/// The module ID register.
pub const MODULE_ID: usize = 0xfc;
pub const MODULE_ID_RP1: u32 = 0x0007_0109;

/// The dividers of the management clock, by the value of the field.
pub const MDC_DIVIDERS: [u32; 8] = [8, 16, 32, 48, 64, 96, 128, 224];
/// The fastest clock of the management port, in Hz.
pub const MDC_MAX_HZ: u32 = 2_500_000;
/// The longest wait for the management port to be idle, in microseconds, and the poll step.
pub const MDIO_WAIT_US: u32 = 100_000;
pub const MDIO_STEP_US: u32 = 10;

/// The value of the divider field for a bus clock of `pclk_hz`: the first divider that brings
/// the management clock to 2.5 MHz or less (the last one when none does).
pub fn mdc_field(pclk_hz: u32) -> u32 {
    let mut field = 0;
    while field < MDC_DIVIDERS.len() - 1 && pclk_hz / MDC_DIVIDERS[field] > MDC_MAX_HZ {
        field += 1;
    }
    field as u32
}

/// The controller's registers, 32 bits wide, by offset in its block, and a pause.
pub trait Bus {
    /// Reads with acquire semantics: no later access of the calling thread passes it
    /// (`rt::mmio::read32`, a `ldar`).
    fn read(&self, offset: usize) -> u32;
    fn write(&mut self, offset: usize, value: u32);
    fn pause_us(&self, us: u32);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MdioError {
    /// The management port did not become idle in time.
    Timeout,
}

/// Sets the management clock divider for `pclk_hz` and enables the management port. A register
/// that holds the wanted value is not written. Returns the number of writes made.
pub fn mdio_enable(bus: &mut impl Bus, pclk_hz: u32) -> u32 {
    let mut writes = 0;
    let cfg = bus.read(NETCFG);
    let wanted = (cfg & !NETCFG_MDC_MASK) | (mdc_field(pclk_hz) << NETCFG_MDC_SHIFT);
    if wanted != cfg {
        bus.write(NETCFG, wanted);
        writes += 1;
    }
    let ctl = bus.read(NETCTL);
    if ctl & NETCTL_MDEN == 0 {
        bus.write(NETCTL, ctl | NETCTL_MDEN);
        writes += 1;
    }
    writes
}

fn wait_idle(bus: &impl Bus) -> Result<(), MdioError> {
    let mut waited = 0;
    while bus.read(NETSR) & NETSR_PHY_IDLE == 0 {
        if waited >= MDIO_WAIT_US {
            return Err(MdioError::Timeout);
        }
        bus.pause_us(MDIO_STEP_US);
        waited += MDIO_STEP_US;
    }
    Ok(())
}

fn operation(bus: &mut impl Bus, phy: u32, reg: u32, op: u32) -> Result<(), MdioError> {
    wait_idle(bus)?;
    bus.write(
        PHYMNTNC,
        op | PHYMNTNC_CLAUSE_22
            | PHYMNTNC_MUST_10
            | (phy & 0x1f) << PHYMNTNC_ADDR_SHIFT
            | (reg & 0x1f) << PHYMNTNC_REG_SHIFT,
    );
    wait_idle(bus)
}

/// Reads register `reg` of the PHY at address `phy` (clause 22).
pub fn mii_read(bus: &mut impl Bus, phy: u32, reg: u32) -> Result<u16, MdioError> {
    operation(bus, phy, reg, PHYMNTNC_OP_READ)?;
    Ok((bus.read(PHYMNTNC) & PHYMNTNC_DATA_MASK) as u16)
}

/// Writes `value` to register `reg` of the PHY at address `phy` (clause 22).
pub fn mii_write(bus: &mut impl Bus, phy: u32, reg: u32, value: u16) -> Result<(), MdioError> {
    operation(bus, phy, reg, PHYMNTNC_OP_WRITE | u32::from(value))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    /// A controller with a PHY behind its management port: 32 registers of one PHY at `addr`.
    struct Model {
        netctl: u32,
        netcfg: u32,
        maint: u32,
        phy_addr: u32,
        regs: [u16; 32],
        writes: Vec<(usize, u32)>,
    }

    impl Model {
        fn new() -> Model {
            Model {
                netctl: 0,
                netcfg: 0x0000_0002,
                maint: 0,
                phy_addr: 1,
                regs: [0; 32],
                writes: Vec::new(),
            }
        }
    }

    impl Bus for Model {
        fn read(&self, offset: usize) -> u32 {
            match offset {
                NETCTL => self.netctl,
                NETCFG => self.netcfg,
                NETSR => NETSR_PHY_IDLE,
                PHYMNTNC => self.maint,
                _ => 0,
            }
        }
        fn write(&mut self, offset: usize, value: u32) {
            self.writes.push((offset, value));
            match offset {
                NETCTL => self.netctl = value,
                NETCFG => self.netcfg = value,
                PHYMNTNC => {
                    // The port answers only when it is enabled and the clock divider is set.
                    let phy = value >> PHYMNTNC_ADDR_SHIFT & 0x1f;
                    let reg = (value >> PHYMNTNC_REG_SHIFT & 0x1f) as usize;
                    if self.netctl & NETCTL_MDEN == 0 || phy != self.phy_addr {
                        self.maint = 0xffff;
                        return;
                    }
                    match value >> 28 & 3 {
                        2 => self.maint = u32::from(self.regs[reg]),
                        1 => self.regs[reg] = value as u16,
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        fn pause_us(&self, _: u32) {}
    }

    #[test]
    fn the_divider_brings_the_management_clock_under_2_5_mhz() {
        assert_eq!(mdc_field(200_000_000), 5);
        assert_eq!(mdc_field(100_000_000), 3);
        assert_eq!(mdc_field(20_000_000), 0);
        assert_eq!(mdc_field(2_000_000_000), 7);
        for hz in [50_000_000u32, 120_000_000, 200_000_000, 300_000_000] {
            let d = MDC_DIVIDERS[mdc_field(hz) as usize];
            assert!(hz / d <= MDC_MAX_HZ, "{hz}");
        }
    }

    #[test]
    fn enabling_writes_the_divider_and_the_enable_bit_once() {
        let mut m = Model::new();
        assert_eq!(mdio_enable(&mut m, 200_000_000), 2);
        assert_eq!(m.netcfg, 0x0000_0002 | 5 << 18);
        assert_eq!(m.netctl, NETCTL_MDEN);
        // A second call finds both in place and writes nothing.
        assert_eq!(mdio_enable(&mut m, 200_000_000), 0);
        assert_eq!(m.writes.len(), 2);
    }

    #[test]
    fn a_read_returns_the_phy_register_and_a_write_changes_it() {
        let mut m = Model::new();
        m.regs[2] = 0x600d;
        m.regs[3] = 0x84a2;
        mdio_enable(&mut m, 200_000_000);
        assert_eq!(mii_read(&mut m, 1, 2), Ok(0x600d));
        assert_eq!(mii_read(&mut m, 1, 3), Ok(0x84a2));
        mii_write(&mut m, 1, 0, 0x1140).unwrap();
        assert_eq!(m.regs[0], 0x1140);
        // The operation word has the clause 22 start, the address and the register.
        let (offset, word) = *m.writes.last().unwrap();
        assert_eq!(offset, PHYMNTNC);
        assert_eq!(word, 1 << 28 | 1 << 30 | 2 << 16 | 1 << 23 | 0x1140);
    }

    #[test]
    fn a_port_that_is_not_enabled_reads_all_ones() {
        let mut m = Model::new();
        m.regs[2] = 0x600d;
        assert_eq!(mii_read(&mut m, 1, 2), Ok(0xffff));
    }

    /// A controller whose port never goes idle.
    struct Stuck;
    impl Bus for Stuck {
        fn read(&self, _: usize) -> u32 {
            0
        }
        fn write(&mut self, _: usize, _: u32) {}
        fn pause_us(&self, _: u32) {}
    }

    #[test]
    fn a_port_that_never_goes_idle_times_out_without_a_write() {
        assert_eq!(mii_read(&mut Stuck, 1, 2), Err(MdioError::Timeout));
    }
}
