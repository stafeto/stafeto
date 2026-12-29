// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The RP1 service of the Raspberry Pi 5, first form (stafeto#1230, step 2): it brings the
//! Ethernet PHY up and shows its link. The firmware leaves the PCIe link and the outbound window
//! of the bridge up (step 1); the service reads the state of the clocks, of the reset pin of the
//! PHY and of the controller's management port, prints it, and then writes only these registers:
//!
//! | write | register | source |
//! | --- | --- | --- |
//! | enable bit of `clk_eth` and `clk_eth_tsu` (when clear) | clocks 0x64, 0x134 | rpiclock.c |
//! | the pad of GPIO 32: input on, output on | pads bank 1 | rpigpio.c |
//! | the function of GPIO 32: GPIO, no override | IO bank 1 | rpigpio.c |
//! | GPIO 32 as an output and its level (the reset pulse) | RIO bank 1 | rpigpio.c, if_cad.c |
//! | the divider of the management clock and its enable bit | GEM NETCFG, NETCTL | if_cad.c |
//! | the operations on the management port | GEM PHYMNTNC | if_cad.c |
//! | power-down and restart of auto-negotiation of the PHY | PHY register 0 | IEEE 802.3 22.2.4 |
//!
//! Every write goes through [`Armed::write`], which exists only after the PCIe link was seen up,
//! the outbound window at the expected base, and the chip ID of the RP1 read. The list of the
//! registers it accepts is [`allowed`]; any other offset is refused. The PLLs and the dividers of
//! the clocks are never written.

#![no_std]

use core::fmt::Write;
use gem::inbound;
use gem::phy::{self, Link};

/// The bridge's registers (offsets in its block).
pub mod irq;

pub use gem::inbound::{
    CPU_BASE, PCIE_STATUS, STATUS_DL_ACTIVE, STATUS_PHYLINKUP, WIN0_BASE_HI, WIN0_BASE_LIMIT,
};
pub const WIN0_LO: usize = 0x400c;
pub const WIN0_HI: usize = 0x4010;
pub const WIN0_LIMIT_HI: usize = 0x4084;

/// The blocks of the RP1, by offset in BAR1.
pub const CHIP_ID_AT: u32 = 0;
pub const CHIP_ID: u32 = 0x2000_1927;
pub const CLOCKS: u32 = 0x1_8000;
pub const CLK_SYS_CTRL: u32 = CLOCKS + 0x14;
pub const CLK_SYS_DIV_INT: u32 = CLOCKS + 0x18;
pub const CLK_ETH_CTRL: u32 = CLOCKS + 0x64;
pub const CLK_ETH_DIV_INT: u32 = CLOCKS + 0x68;
pub const CLK_ETH_TSU_CTRL: u32 = CLOCKS + 0x134;
pub const CLK_ETH_TSU_DIV_INT: u32 = CLOCKS + 0x138;
pub const CLK_ENABLE: u32 = 1 << 11;
/// Pin 32 is the fifth pin (index 4) of the GPIO bank that starts at pin 28.
pub const PIN: u32 = 4;
pub const PIN_32_STATUS: u32 = 0xd_0000 + 0x4000 + 8 * PIN;
pub const PIN_32_CTRL: u32 = PIN_32_STATUS + 4;
pub const RIO_OUT: u32 = 0xe_0000 + 0x4000;
pub const RIO_OE: u32 = RIO_OUT + 4;
pub const RIO_IN: u32 = RIO_OUT + 8;
pub const PIN_32_PAD: u32 = 0xf_0000 + 0x4004 + 4 * PIN;
pub const GEM: u32 = 0x10_0000;
/// How much of BAR1 the service's window holds: up to the end of the first page of the GEM.
pub const WINDOW_LEN: u32 = gem::msix::PAGE + 0x1000;

pub const CTRL_FUNCSEL_MASK: u32 = 0x1f;
pub const CTRL_FUNCSEL_GPIO: u32 = 5;
pub const CTRL_OUTOVER_MASK: u32 = 0x3 << 12;
pub const CTRL_OEOVER_MASK: u32 = 0x3 << 14;
pub const PAD_IN_EN: u32 = 1 << 6;
pub const PAD_OUT_DIS: u32 = 1 << 7;

/// The PHY at address 1 of the management port, and its identifier.
pub const PHY: u32 = 1;
pub const PHY_ID: u32 = 0x600d_84a2;
/// The bus clock of the GEM (`clk_sys`), in Hz, as the board's tree gives it.
pub const PCLK_HZ: u32 = 200_000_000;
/// The reset pulse of the PHY (5 ms in the tree, one more as the BSD driver waits), the wait after
/// it before the first management operation, and the waits for the link.
pub const RESET_US: u32 = 6_000;
pub const AFTER_RESET_US: u32 = 50_000;
pub const LINK_WAIT_MS: u32 = 8_000;

/// The registers the service may write.
pub fn allowed(offset: u32) -> bool {
    matches!(
        offset,
        CLK_ETH_CTRL | CLK_ETH_TSU_CTRL | PIN_32_CTRL | RIO_OUT | RIO_OE | PIN_32_PAD
    ) || irq::INPUTS
        .iter()
        .any(|&input| offset == gem::msix::PAGE + gem::msix::cfg_set(input) as u32)
        || offset == gem::msix::PAGE + gem::msix::cfg_clr(gem::msix::PINS_INPUT) as u32
        || [gem::NETCTL, gem::NETCFG, gem::PHYMNTNC]
            .iter()
            .any(|&r| offset == GEM + r as u32)
}

/// What the service's reads and writes reach.
pub trait Hw {
    /// A read of the bridge block at `offset`.
    fn bridge(&self, offset: usize) -> u32;
    /// A read of BAR1 of the RP1 at `offset`.
    fn read(&self, offset: u32) -> u32;
    /// A write to BAR1 of the RP1 at `offset`. Reached only through [`Armed::write`].
    fn write(&mut self, offset: u32, value: u32);
    /// A read of a block of the interrupt's path.
    fn area(&self, area: irq::Area, offset: usize) -> u32;
    /// A write to a block of the interrupt's path. Reached only through [`Armed::area_write`].
    fn area_write(&mut self, area: irq::Area, offset: usize, value: u32);
    /// A pause of `us` microseconds.
    fn pause_us(&self, us: u32);
    /// The pause that lets the console print the lines so far.
    fn settle(&self);
}

/// How the service ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The PCIe link is down: nothing but the bridge was read.
    LinkDown,
    /// The outbound window is not at 0x1c_0000_0000.
    WrongWindow(u64),
    /// The chip ID is not the RP1's.
    WrongChip(u32),
    /// The state was printed and nothing written (`read-only`).
    ReadOnly,
    /// The PHY did not answer with its identifier.
    NoPhy(u32),
    /// Done: the identifier, the link after the reset, whether the cycle through power-down
    /// showed the link down and then up again, and the link at the end.
    Done { id: u32, cycled: bool, link: Link },
    /// A restart found the driver's controller at work and looked at the interrupt's path only.
    InUse,
}

impl Outcome {
    /// Whether the service says READY: only a run that did all of its work. A record that waits
    /// for it must still look at the link itself (its wait has a deadline).
    pub fn ready(&self) -> bool {
        matches!(self, Outcome::Done { .. } | Outcome::InUse)
            || cfg!(feature = "break-ready-always")
    }
}

impl Outcome {
    /// Whether the service stays after its run and answers STATE. With no PHY it says no READY, but
    /// the RP1 is there, and so is the path of the pins' interrupt.
    pub fn stays(&self) -> bool {
        self.ready() || matches!(self, Outcome::NoPhy(_))
    }
}

/// The proof that the PCIe link is up and the RP1 answers, and the only way to write to it.
pub struct Armed<'a, H: Hw, W: Write> {
    hw: &'a mut H,
    out: &'a mut W,
    writes: u32,
}

impl<H: Hw, W: Write> Armed<'_, H, W> {
    /// Writes `value` to `offset` of BAR1. Only the registers of [`allowed`] are accepted.
    pub fn write(&mut self, offset: u32, value: u32) {
        assert!(
            allowed(offset),
            "rp1: a write to {offset:#x} is not allowed"
        );
        // The operations of the management port are many and their words are in the PHY lines
        // below; every other write is shown.
        if offset != GEM + gem::PHYMNTNC as u32 {
            let _ = writeln!(self.out, "rp1: write {offset:#08x} <- {value:#010x}");
        }
        self.writes += 1;
        self.hw.write(offset, value);
    }

    pub fn read(&self, offset: u32) -> u32 {
        self.hw.read(offset)
    }

    pub fn area(&self, area: irq::Area, offset: usize) -> u32 {
        self.hw.area(area, offset)
    }

    /// Writes `value` to a block of the interrupt's path, and shows it. Only the registers of
    /// [`irq::allowed`] are accepted; in the configuration space the word must be the capability
    /// of MSI-X.
    pub fn area_write(&mut self, area: irq::Area, offset: usize, value: u32) {
        // Of window 1 the two low words alone, and 0 alone: a write that shuts it.
        let shuts = area == irq::Area::Bridge
            && [inbound::WIN1_BAR_LO, inbound::WIN1_REMAP_LO].contains(&offset)
            && value == 0;
        assert!(
            (irq::allowed(area, offset) || shuts)
                && (area != irq::Area::Config
                    || irq::is_msix_capability(self.hw.area(area, offset))),
            "rp1: a write to {area:?} {offset:#x} is not allowed"
        );
        let _ = writeln!(
            self.out,
            "rp1: write {area:?} {offset:#06x} <- {value:#010x}"
        );
        self.writes += 1;
        self.hw.area_write(area, offset, value);
    }

    pub fn writes(&self) -> u32 {
        self.writes
    }
}

/// The GEM's registers as `gem::Bus`, through the armed writer.
struct GemBus<'a, 'b, H: Hw, W: Write>(&'a mut Armed<'b, H, W>);

impl<H: Hw, W: Write> gem::Bus for GemBus<'_, '_, H, W> {
    fn read(&self, offset: usize) -> u32 {
        self.0.read(GEM + offset as u32)
    }
    fn write(&mut self, offset: usize, value: u32) {
        self.0.write(GEM + offset as u32, value)
    }
    fn pause_us(&self, us: u32) {
        self.0.hw.pause_us(us)
    }
}

/// Reads the state the writes depend on, and gives the writer when it all holds.
fn arm<'a, H: Hw, W: Write>(hw: &'a mut H, out: &'a mut W) -> Result<Armed<'a, H, W>, Outcome> {
    let status = hw.bridge(PCIE_STATUS);
    let _ = writeln!(
        out,
        "rp1: link status {status:#010x} phylinkup {} dl_active {}",
        status >> 4 & 1,
        status >> 5 & 1
    );
    let up = status & (STATUS_PHYLINKUP | STATUS_DL_ACTIVE) == STATUS_PHYLINKUP | STATUS_DL_ACTIVE;
    if !up && !cfg!(feature = "break-ungated") {
        let _ = writeln!(out, "rp1: the link is down, nothing is read or written");
        return Err(Outcome::LinkDown);
    }
    let base_limit = hw.bridge(WIN0_BASE_LIMIT);
    let cpu_base = u64::from(base_limit & 0xfff0) << 16 | u64::from(hw.bridge(WIN0_BASE_HI)) << 32;
    let _ = writeln!(
        out,
        "rp1: outbound pci {:#x} cpu base {cpu_base:#x}",
        u64::from(hw.bridge(WIN0_LO)) | u64::from(hw.bridge(WIN0_HI)) << 32
    );
    if cpu_base != CPU_BASE && !cfg!(feature = "break-ungated") {
        let _ = writeln!(out, "rp1: the outbound window is not at {CPU_BASE:#x}");
        return Err(Outcome::WrongWindow(cpu_base));
    }
    hw.settle();
    let chip = hw.read(CHIP_ID_AT);
    let _ = writeln!(out, "rp1 {chip:08x}");
    if chip != CHIP_ID && !cfg!(feature = "break-ungated") {
        return Err(Outcome::WrongChip(chip));
    }
    Ok(Armed { hw, out, writes: 0 })
}

/// Shuts inbound window 1, which the firmware leaves open to the RP1's USB controllers
/// (stafeto#1731), the PCI side first, each write read back. Every window is shut, whatever its
/// base: no driver of stafeto owns one yet. The step that brings the USB driver must leave its
/// window (PCI 0x20_0000_0000) alone here, or a restart of this service cuts a running driver off.
fn shut_usb_window<H: Hw, W: Write>(a: &mut Armed<'_, H, W>) {
    let word = |a: &Armed<'_, H, W>, at| a.area(irq::Area::Bridge, at);
    let low = word(a, inbound::WIN1_BAR_LO);
    let size = inbound::window_size(low);
    if size == 0 {
        return;
    }
    let pci = u64::from(low & !0x1f) | u64::from(word(a, inbound::WIN1_BAR_HI)) << 32;
    let remap = word(a, inbound::WIN1_REMAP_LO);
    let base = if remap & 1 != 0 {
        u64::from(remap & !0xfff) | u64::from(word(a, inbound::WIN1_REMAP_HI)) << 32
    } else {
        pci
    };
    let _ = writeln!(
        a.out,
        "rp1: inbound window 1 of the firmware at {base:#x} size {size:#x}"
    );
    if cfg!(feature = "read-only") {
        return;
    }
    if !cfg!(feature = "break-usb-window-left-open") {
        a.area_write(irq::Area::Bridge, inbound::WIN1_BAR_LO, 0);
        let _ = a.area(irq::Area::Bridge, inbound::WIN1_BAR_LO);
        a.area_write(irq::Area::Bridge, inbound::WIN1_REMAP_LO, 0);
        let _ = a.area(irq::Area::Bridge, inbound::WIN1_REMAP_LO);
    }
    let left = inbound::window_size(a.area(irq::Area::Bridge, inbound::WIN1_BAR_LO));
    if left != 0 && !cfg!(feature = "break-usb-readback-unchecked") {
        let _ = writeln!(
            a.out,
            "rp1: STOP inbound window 1 still reads open; the network stays down; keep the USB ports empty"
        );
        return;
    }
    let kept = kboot::memmap::RP1_USB_FIRMWARE;
    let inside = base >= kept.base && base.saturating_add(size) <= kept.end();
    if !inside && !cfg!(feature = "break-usb-window-unchecked") {
        let _ = writeln!(
            a.out,
            "rp1: WARNING the firmware's USB window lay outside the memory kept from it; RAM in use may have been written before this line; keep the USB ports empty and report the board"
        );
    }
}

/// Sets up the path of the pins' interrupt, ahead of the PHY: a fault of the network leaves the pins
/// their edges.
fn pins_path<H: Hw, W: Write>(a: &mut Armed<'_, H, W>) {
    let input = gem::msix::PINS_INPUT;
    if cfg!(feature = "read-only") || irq::stands(a, input) {
        return;
    }
    let _ = match irq::setup(a, input) {
        Ok(()) => writeln!(a.out, "rp1: interrupt of the pins on INTID 160"),
        Err(why) => writeln!(a.out, "rp1: the pins have no interrupt ({why:?})"),
    };
}

/// What STATE tells: whether the RP1 may be reached now, and whether the interrupt of the pins
/// stands. Only the bridge is read while the PCIe link is down.
pub fn state<H: Hw>(hw: &mut H) -> u32 {
    let mut none = Lines::new(|_: &str| {});
    match arm(hw, &mut none) {
        Ok(a) if irq::stands(&a, gem::msix::PINS_INPUT) => REACHABLE | PINS_INTERRUPT,
        Ok(_) => REACHABLE,
        Err(_) => 0,
    }
}

pub use proto_gpio::rp1::{PINS_INTERRUPT, REACHABLE, STATE};

/// Prints the state of the blocks the writes touch.
fn show<H: Hw, W: Write>(a: &mut Armed<'_, H, W>) {
    let r = |a: &Armed<'_, H, W>, o: u32| a.read(o);
    let v = [
        ("clk_sys ctrl", CLK_SYS_CTRL),
        ("clk_sys div", CLK_SYS_DIV_INT),
        ("clk_eth ctrl", CLK_ETH_CTRL),
        ("clk_eth div", CLK_ETH_DIV_INT),
        ("clk_eth_tsu ctrl", CLK_ETH_TSU_CTRL),
        ("clk_eth_tsu div", CLK_ETH_TSU_DIV_INT),
        ("gpio32 status", PIN_32_STATUS),
        ("gpio32 ctrl", PIN_32_CTRL),
        ("gpio32 pad", PIN_32_PAD),
        ("rio out", RIO_OUT),
        ("rio oe", RIO_OE),
        ("rio in", RIO_IN),
        ("gem id", GEM + gem::MODULE_ID as u32),
        ("gem netctl", GEM + gem::NETCTL as u32),
        ("gem netcfg", GEM + gem::NETCFG as u32),
        ("gem netsr", GEM + gem::NETSR as u32),
    ];
    for (name, offset) in v {
        let value = r(a, offset);
        let _ = writeln!(a.out, "rp1: {name} {value:#010x}");
    }
    let (out, oe, input) = (r(a, RIO_OUT), r(a, RIO_OE), r(a, RIO_IN));
    let _ = writeln!(
        a.out,
        "rp1: phy reset pin: out {} oe {} in {}",
        out >> PIN & 1,
        oe >> PIN & 1,
        input >> PIN & 1
    );
}

fn set_clock<H: Hw, W: Write>(a: &mut Armed<'_, H, W>, name: &str, ctrl: u32) {
    let value = a.read(ctrl);
    if value & CLK_ENABLE == 0 {
        let _ = writeln!(a.out, "rp1: {name} is off, enabling it");
        a.write(ctrl, value | CLK_ENABLE);
    } else {
        let _ = writeln!(a.out, "rp1: {name} is on");
    }
}

/// The reset pulse on GPIO 32 (active low): the pad and the function of the pin, the pin as an
/// output, low for `RESET_US`, then high.
fn reset_phy<H: Hw, W: Write>(a: &mut Armed<'_, H, W>) {
    let pad = a.read(PIN_32_PAD);
    let wanted = (pad & !PAD_OUT_DIS) | PAD_IN_EN;
    if wanted != pad {
        a.write(PIN_32_PAD, wanted);
    }
    let ctrl = a.read(PIN_32_CTRL);
    let wanted =
        (ctrl & !(CTRL_FUNCSEL_MASK | CTRL_OUTOVER_MASK | CTRL_OEOVER_MASK)) | CTRL_FUNCSEL_GPIO;
    if wanted != ctrl {
        a.write(PIN_32_CTRL, wanted);
    }
    // The level first, then the direction: the pin goes out at the level the pulse starts from.
    let out = a.read(RIO_OUT);
    a.write(RIO_OUT, out & !(1 << PIN));
    let oe = a.read(RIO_OE);
    a.write(RIO_OE, oe | 1 << PIN);
    a.hw.pause_us(RESET_US);
    let out = a.read(RIO_OUT);
    a.write(RIO_OUT, out | 1 << PIN);
    a.hw.pause_us(AFTER_RESET_US);
}

struct Regs {
    bmcr: u16,
    bmsr: u16,
    anar: u16,
    anlpar: u16,
    gbcr: u16,
    gbsr: u16,
}

fn read_phy<H: Hw, W: Write>(a: &mut Armed<'_, H, W>) -> Result<Regs, gem::MdioError> {
    let mut bus = GemBus(a);
    let bmcr = gem::mii_read(&mut bus, PHY, phy::BMCR)?;
    // The link bit latches low: the first read clears a loss, the second tells the present.
    let _ = gem::mii_read(&mut bus, PHY, phy::BMSR)?;
    let bmsr = gem::mii_read(&mut bus, PHY, phy::BMSR)?;
    Ok(Regs {
        bmcr,
        bmsr,
        anar: gem::mii_read(&mut bus, PHY, phy::ANAR)?,
        anlpar: gem::mii_read(&mut bus, PHY, phy::ANLPAR)?,
        gbcr: gem::mii_read(&mut bus, PHY, phy::GBCR)?,
        gbsr: gem::mii_read(&mut bus, PHY, phy::GBSR)?,
    })
}

fn link_of(r: &Regs) -> Link {
    phy::link(r.bmcr, r.bmsr, r.anar, r.anlpar, r.gbcr, r.gbsr)
}

/// Polls the PHY for `want_up` for at most `LINK_WAIT_MS`; returns the last link seen.
fn wait_link<H: Hw, W: Write>(a: &mut Armed<'_, H, W>, want_up: bool) -> Link {
    let mut last = Link::Down;
    let mut waited = 0;
    loop {
        if let Ok(regs) = read_phy(a) {
            last = link_of(&regs);
            if matches!(last, Link::Up { .. }) == want_up {
                return last;
            }
        }
        if waited >= LINK_WAIT_MS {
            return last;
        }
        a.hw.pause_us(100_000);
        waited += 100;
    }
}

fn say_link<H: Hw, W: Write>(a: &mut Armed<'_, H, W>, link: Link) {
    let _ = write!(a.out, "rp1: ");
    phy::describe(link, a.out);
    let _ = writeln!(a.out);
}

/// Whether a driver has the controller receiving or sending. False when the PCIe link is down,
/// with nothing read past the bridge.
pub fn in_use<H: Hw>(hw: &H) -> bool {
    let up = STATUS_PHYLINKUP | STATUS_DL_ACTIVE;
    hw.bridge(PCIE_STATUS) & up == up
        && hw.read(GEM + gem::NETCTL as u32) & (gem::regs::NETCTL_RXEN | gem::regs::NETCTL_TXEN)
            != 0
}

/// The service. Prints the state to `out`, writes what the table of this file lists, and returns
/// how it ended.
pub fn run<H: Hw, W: Write>(hw: &mut H, out: &mut W) -> Outcome {
    let mut a = match arm(hw, out) {
        Ok(a) => a,
        Err(outcome) => return outcome,
    };
    // Before anything else: the USB controllers the firmware left running lose their way to RAM.
    shut_usb_window(&mut a);
    pins_path(&mut a);
    // A restart of this service finds the driver's controller at work: the PHY and the management
    // port are the driver's then, and only the interrupt's path is looked at.
    if in_use(a.hw) && !cfg!(feature = "break-rp1-live") {
        let _ = writeln!(
            a.out,
            "rp1: the controller is in use, the PHY is left alone"
        );
        if irq::stands(&a, gem::msix::INPUT) {
            let _ = writeln!(a.out, "rp1: the interrupt's path stands");
        } else if let Err(why) = irq::setup(&mut a, gem::msix::INPUT) {
            let _ = writeln!(a.out, "rp1: no interrupt ({why:?}), the driver polls");
        }
        let _ = writeln!(a.out, "rp1: {} writes made", a.writes);
        return Outcome::InUse;
    }
    show(&mut a);
    if cfg!(feature = "read-only") {
        let _ = writeln!(a.out, "rp1: read-only, nothing is written");
        return Outcome::ReadOnly;
    }
    set_clock(&mut a, "clk_eth", CLK_ETH_CTRL);
    set_clock(&mut a, "clk_eth_tsu", CLK_ETH_TSU_CTRL);
    let _ = writeln!(a.out, "rp1: resetting the PHY");
    a.hw.settle();
    reset_phy(&mut a);
    gem::mdio_enable(&mut GemBus(&mut a), PCLK_HZ);
    // The PHY answers within a few tens of milliseconds of the reset.
    let mut id = 0;
    for _ in 0..50 {
        let mut bus = GemBus(&mut a);
        if let (Ok(hi), Ok(lo)) = (
            gem::mii_read(&mut bus, PHY, phy::ID1),
            gem::mii_read(&mut bus, PHY, phy::ID2),
        ) {
            id = phy::id(hi, lo);
            if id != 0 && id != 0xffff_ffff {
                break;
            }
        }
        a.hw.pause_us(10_000);
    }
    let _ = writeln!(a.out, "rp1: phy {PHY} id {id:#010x}");
    if id != PHY_ID {
        return Outcome::NoPhy(id);
    }
    // The delays of RGMII (`rgmii-id` of the board's device tree) are the PHY's. The PHY was just
    // reset, so its shadow registers hold the strapped values: set both delays before the link
    // comes up and carries data.
    match phy::set_rgmii_delays(&mut GemBus(&mut a), PHY, true, true) {
        Ok(n) => {
            let _ = writeln!(a.out, "rp1: phy rgmii delays rx and tx, {n} writes");
        }
        Err(e) => {
            let _ = writeln!(a.out, "rp1: phy rgmii delays failed: {e:?}");
            return Outcome::NoPhy(id);
        }
    }
    match irq::setup(&mut a, gem::msix::INPUT) {
        Ok(()) => {
            let _ = writeln!(a.out, "rp1: interrupt of input 6 on INTID 166");
        }
        Err(why) => {
            let _ = writeln!(a.out, "rp1: no interrupt ({why:?}), the driver polls");
        }
    }
    let link = wait_link(&mut a, true);
    say_link(&mut a, link);
    let Ok(regs) = read_phy(&mut a) else {
        return Outcome::NoPhy(id);
    };
    let _ = writeln!(
        a.out,
        "rp1: phy bmcr {:#06x} bmsr {:#06x} anar {:#06x} anlpar {:#06x} gbcr {:#06x} gbsr {:#06x}",
        regs.bmcr, regs.bmsr, regs.anar, regs.anlpar, regs.gbcr, regs.gbsr
    );
    if matches!(link, Link::Down) || cfg!(feature = "no-cycle") {
        let _ = writeln!(a.out, "rp1: {} writes made", a.writes);
        return Outcome::Done {
            id,
            cycled: false,
            link,
        };
    }
    // The cycle: power-down drops the link, clearing it and restarting auto-negotiation brings it
    // back. A pulled cable is not tried.
    let _ = writeln!(a.out, "rp1: phy power-down");
    let _ = gem::mii_write(
        &mut GemBus(&mut a),
        PHY,
        phy::BMCR,
        regs.bmcr | phy::BMCR_POWER_DOWN,
    );
    let down = wait_link(&mut a, false);
    say_link(&mut a, down);
    let on = (regs.bmcr & !phy::BMCR_POWER_DOWN) | phy::BMCR_AN_ENABLE | phy::BMCR_RESTART_AN;
    let _ = writeln!(
        a.out,
        "rp1: phy power-up, auto-negotiation restarts: bmcr <- {on:#06x}"
    );
    let _ = gem::mii_write(&mut GemBus(&mut a), PHY, phy::BMCR, on);
    let back = wait_link(&mut a, true);
    say_link(&mut a, back);
    let _ = writeln!(a.out, "rp1: {} writes made", a.writes);
    Outcome::Done {
        id,
        cycled: matches!(down, Link::Down) && matches!(back, Link::Up { .. }),
        link: back,
    }
}

/// A writer that gathers the pieces a line is formatted from and hands `send` whole lines. Every
/// call of the console is a record of the kernel's log, whose ring holds 64: a line with several
/// values takes one record, where each piece would take one, and the pause after it is one. A line
/// longer than the buffer goes out in parts.
pub struct Lines<F: FnMut(&str)> {
    line: [u8; 160],
    len: usize,
    send: F,
}

impl<F: FnMut(&str)> Lines<F> {
    pub fn new(send: F) -> Lines<F> {
        Lines {
            line: [0; 160],
            len: 0,
            send,
        }
    }

    fn flush(&mut self) {
        (self.send)(core::str::from_utf8(&self.line[..self.len]).unwrap_or("?\n"));
        self.len = 0;
    }
}

impl<F: FnMut(&str)> Write for Lines<F> {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        for c in text.chars() {
            if self.len + c.len_utf8() > self.line.len() {
                self.flush();
            }
            self.len += c.encode_utf8(&mut self.line[self.len..]).len();
            if c == '\n' {
                self.flush();
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use core::cell::Cell;
    use gem::phy::Duplex;
    use std::collections::BTreeMap;
    use std::string::String;
    use std::vec::Vec;

    /// The board: a bridge, the blocks of the RP1 and a PHY behind the management port, with a
    /// log of the writes and the clock of the pauses.
    struct Board {
        bridge: BTreeMap<usize, u32>,
        cfg: BTreeMap<usize, u32>,
        /// Window 1 takes no write.
        stuck: bool,
        mip: BTreeMap<usize, u32>,
        table: BTreeMap<usize, u32>,
        areas: Vec<(irq::Area, usize, u32)>,
        regs: BTreeMap<u32, u32>,
        phy: [u16; 32],
        /// The PHY's link follows its power-down bit; after the restart it needs this many reads.
        link_after: Cell<u32>,
        partner_gigabit: bool,
        writes: Vec<(u32, u32)>,
        pause_us: Cell<u64>,
    }

    impl Board {
        fn new() -> Board {
            let mut b = Board {
                bridge: BTreeMap::new(),
                cfg: BTreeMap::from([
                    (0, irq::RP1_ID),
                    (4, 0x6),
                    (0x10, 0x8041_0000),
                    (0x34, 0x40),
                    (0x40, 0x0000_5001),
                    (0x50, 0x003c_0011),
                    (0x54, 0),
                ]),
                mip: BTreeMap::from([(irq::MIP_CFGL_HOST, 0x1), (irq::MIP_MASKL_HOST, 0xff)]),
                table: BTreeMap::new(),
                areas: Vec::new(),
                stuck: false,
                regs: BTreeMap::new(),
                phy: [0; 32],
                link_after: Cell::new(0),
                partner_gigabit: true,
                writes: Vec::new(),
                pause_us: Cell::new(0),
            };
            b.bridge.insert(PCIE_STATUS, 0x30);
            b.bridge.insert(WIN0_LO, 0x8000_0000);
            b.bridge.insert(WIN0_BASE_LIMIT, 0x3ff0_0000);
            b.bridge.insert(WIN0_BASE_HI, 0x1c);
            b.bridge.insert(WIN0_LIMIT_HI, 0x1c);
            b.regs.insert(CHIP_ID_AT, CHIP_ID);
            b.regs
                .insert(GEM + gem::MODULE_ID as u32, gem::MODULE_ID_RP1);
            b.regs.insert(GEM + gem::NETCFG as u32, 2);
            b.regs.insert(CLK_ETH_CTRL, 0);
            b.regs.insert(CLK_ETH_TSU_CTRL, CLK_ENABLE);
            b.regs.insert(PIN_32_PAD, 0xc0 & !PAD_IN_EN);
            b.regs.insert(RIO_OUT, 1 << PIN);
            b.phy[2] = 0x600d;
            b.phy[3] = 0x84a2;
            b.phy[phy::BMCR as usize] = phy::BMCR_AN_ENABLE | phy::BMCR_SPEED_1000 | phy::BMCR_FULL;
            b.phy[phy::ANAR as usize] = 0x01e1;
            b.phy[phy::ANLPAR as usize] = 0x41e1;
            b.phy[phy::GBCR as usize] = phy::GBCR_1000_FULL;
            b.phy[phy::GBSR as usize] = phy::GBSR_PARTNER_1000_FULL;
            b.phy[phy::BMSR as usize] = phy::BMSR_LINK | phy::BMSR_AN_DONE;
            b
        }

        fn phy_write(&mut self, reg: usize, value: u16) {
            self.phy[reg] = value;
            if reg == phy::BMCR as usize {
                if value & phy::BMCR_POWER_DOWN != 0 {
                    self.phy[phy::BMSR as usize] = 0;
                } else if value & phy::BMCR_RESTART_AN != 0 {
                    self.link_after.set(3);
                }
            }
        }
    }

    impl Hw for Board {
        fn area(&self, area: irq::Area, offset: usize) -> u32 {
            let block = match area {
                irq::Area::Bridge => &self.bridge,
                irq::Area::Config => &self.cfg,
                irq::Area::Mip => &self.mip,
                irq::Area::Table => &self.table,
            };
            block.get(&offset).copied().unwrap_or(0)
        }
        fn area_write(&mut self, area: irq::Area, offset: usize, value: u32) {
            self.areas.push((area, offset, value));
            let block = match area {
                irq::Area::Bridge => &mut self.bridge,
                irq::Area::Config => &mut self.cfg,
                irq::Area::Mip => &mut self.mip,
                irq::Area::Table => &mut self.table,
            };
            if self.stuck && area == irq::Area::Bridge && offset == inbound::WIN1_BAR_LO {
                return;
            }
            block.insert(offset, value);
        }
        fn bridge(&self, offset: usize) -> u32 {
            self.bridge.get(&offset).copied().unwrap_or(0)
        }
        fn read(&self, offset: u32) -> u32 {
            if offset == GEM + gem::NETSR as u32 {
                return gem::NETSR_PHY_IDLE;
            }
            if offset == GEM + gem::PHYMNTNC as u32 {
                return self.regs.get(&offset).copied().unwrap_or(0);
            }
            self.regs.get(&offset).copied().unwrap_or(0)
        }
        fn write(&mut self, offset: u32, value: u32) {
            self.writes.push((offset, value));
            self.regs.insert(offset, value);
            // The aliases of `MSIX_CFG_n` that set and clear bits.
            for (from, sets) in [(0x10_8808, true), (0x10_8c08, false)] {
                if let Some(at) = offset.checked_sub(from).filter(|at| *at < 0x100) {
                    let cfg = self.regs.entry(0x10_8008 + at).or_insert(0);
                    *cfg = if sets { *cfg | value } else { *cfg & !value };
                }
            }
            if offset == GEM + gem::PHYMNTNC as u32 {
                let reg = (value >> gem::PHYMNTNC_REG_SHIFT & 0x1f) as usize;
                let enabled = self
                    .regs
                    .get(&(GEM + gem::NETCTL as u32))
                    .copied()
                    .unwrap_or(0)
                    & gem::NETCTL_MDEN
                    != 0;
                let answers = enabled && value >> gem::PHYMNTNC_ADDR_SHIFT & 0x1f == PHY;
                match value >> 28 & 3 {
                    2 => {
                        let data = if answers {
                            // The link bit comes back after the restart's delay.
                            if reg == phy::BMSR as usize && self.link_after.get() > 0 {
                                self.link_after.set(self.link_after.get() - 1);
                                if self.link_after.get() == 0 {
                                    self.phy[reg] = phy::BMSR_LINK | phy::BMSR_AN_DONE;
                                }
                            }
                            if !self.partner_gigabit && reg == phy::GBSR as usize {
                                0
                            } else {
                                self.phy[reg]
                            }
                        } else {
                            0xffff
                        };
                        self.regs.insert(offset, u32::from(data));
                    }
                    1 if answers => self.phy_write(reg, value as u16),
                    _ => {}
                }
            }
        }
        fn pause_us(&self, us: u32) {
            self.pause_us.set(self.pause_us.get() + u64::from(us));
        }
        fn settle(&self) {}
    }

    fn go(b: &mut Board) -> (Outcome, String) {
        let mut text = String::new();
        let outcome = run(b, &mut text);
        (outcome, text)
    }

    #[test]
    fn the_whole_path_brings_the_link_up_down_and_up() {
        let mut b = Board::new();
        let (outcome, text) = go(&mut b);
        assert_eq!(
            outcome,
            Outcome::Done {
                id: PHY_ID,
                cycled: true,
                link: Link::Up {
                    mbit: 1000,
                    duplex: Duplex::Full
                }
            },
            "{text}"
        );
        assert!(text.contains("phy 1 id 0x600d84a2"));
        assert!(text.contains("link up 1000 full"));
        assert!(text.contains("link down"));
    }

    #[test]
    fn the_rgmii_delays_are_written_to_the_phy_before_the_link_is_waited_for() {
        let mut b = Board::new();
        let (_, text) = go(&mut b);
        assert!(
            text.contains("rp1: phy rgmii delays rx and tx, 4 writes"),
            "{text}"
        );
        let at = |s: &str| text.find(s).unwrap();
        assert!(at("rgmii delays") < at("link up 1000 full"));
        // The last writes of the two shadow registers carry the write-enable bit and the delay.
        assert_eq!(b.phy[phy::AUXCTL as usize] & 0x8200, 0x8200);
        assert_eq!(b.phy[phy::SHADOW_1C as usize] & 0x8200, 0x8200);
    }

    #[test]
    fn the_writes_are_the_listed_ones_in_order() {
        let mut b = Board::new();
        go(&mut b);
        // The path of the pins' interrupt comes first.
        assert_eq!(b.writes[0].0, 0x10_8c08);
        assert_eq!(b.writes[1].0, 0x10_8808);
        b.writes.drain(..2);
        let offsets: Vec<u32> = b.writes.iter().map(|w| w.0).collect();
        // clk_eth is off and gets its bit; clk_eth_tsu is on and is left; the pad (input off in
        // the model) gets it; the pin is set to GPIO only when it differs; then the pulse.
        assert_eq!(offsets[0], CLK_ETH_CTRL);
        assert_eq!(b.writes[0].1, CLK_ENABLE);
        assert!(!offsets[1..].contains(&CLK_ETH_TSU_CTRL));
        assert!(offsets.iter().all(|&o| allowed(o)));
        let pulse: Vec<(u32, u32)> = b
            .writes
            .iter()
            .copied()
            .filter(|w| w.0 == RIO_OUT || w.0 == RIO_OE)
            .collect();
        // Low first, output on, high again.
        assert_eq!(pulse[0], (RIO_OUT, 0));
        assert_eq!(pulse[1], (RIO_OE, 1 << PIN));
        assert_eq!(pulse[2], (RIO_OUT, 1 << PIN));
        // The reset is at least 5 ms.
        assert!(b.pause_us.get() >= u64::from(RESET_US));
    }

    #[test]
    fn a_clock_that_is_on_is_not_written() {
        let mut b = Board::new();
        b.regs.insert(CLK_ETH_CTRL, CLK_ENABLE);
        go(&mut b);
        assert!(
            b.writes
                .iter()
                .all(|w| w.0 != CLK_ETH_CTRL && w.0 != CLK_ETH_TSU_CTRL)
        );
    }

    #[test]
    fn no_write_goes_out_while_the_link_is_down() {
        let mut b = Board::new();
        b.bridge.insert(PCIE_STATUS, 0x10);
        let (outcome, _) = go(&mut b);
        assert_eq!(outcome, Outcome::LinkDown);
        assert!(b.writes.is_empty());
    }

    #[test]
    fn a_moved_window_or_a_wrong_chip_stops_before_any_write() {
        let mut b = Board::new();
        b.bridge.insert(WIN0_BASE_HI, 0x1f);
        assert_eq!(go(&mut b).0, Outcome::WrongWindow(0x1f_0000_0000));
        assert!(b.writes.is_empty());
        let mut b = Board::new();
        b.regs.insert(CHIP_ID_AT, 0x1234);
        assert_eq!(go(&mut b).0, Outcome::WrongChip(0x1234));
        assert!(b.writes.is_empty());
    }

    #[test]
    #[should_panic(expected = "not allowed")]
    fn a_write_outside_the_list_is_refused() {
        let mut b = Board::new();
        let mut text = String::new();
        let mut a = arm(&mut b, &mut text).ok().unwrap();
        a.write(CLOCKS + 0x8000, 1);
    }

    #[test]
    fn the_blocks_of_the_interrupt_take_their_own_registers_only() {
        use irq::{Area, allowed};
        for (area, offset) in [
            // Window 0 (the driver's DMA) and window 1 (the firmware's), and the outbound window.
            (Area::Bridge, 0x402c),
            (Area::Bridge, 0x4034),
            (Area::Bridge, WIN0_LO),
            (Area::Mip, 0x0),
            (Area::Table, irq::entry(1)),
            (Area::Table, irq::entry(5)),
            (Area::Table, irq::entry(6) + 16),
            (Area::Config, 4),
            (Area::Config, 0x10),
        ] {
            assert!(!allowed(area, offset), "{area:?} {offset:#x}");
        }
        assert!(allowed(Area::Bridge, irq::WIN2_BAR_LO));
        assert!(allowed(Area::Table, irq::entry(6) + 12));
    }

    #[test]
    #[should_panic(expected = "not allowed")]
    fn a_write_to_window_zero_of_the_bridge_is_refused() {
        let mut b = Board::new();
        let mut text = String::new();
        let mut a = arm(&mut b, &mut text).ok().unwrap();
        a.area_write(irq::Area::Bridge, 0x402c, 0x15);
    }

    #[test]
    #[should_panic(expected = "not allowed")]
    fn a_write_to_a_capability_other_than_msi_x_is_refused() {
        let mut b = Board::new();
        let mut text = String::new();
        let mut a = arm(&mut b, &mut text).ok().unwrap();
        a.area_write(irq::Area::Config, 0x40, 1);
    }

    #[test]
    fn a_restart_beside_a_running_driver_leaves_the_phy_and_the_path_alone() {
        // Catches break-rp1-live.
        let mut b = Board::new();
        let mut text = String::new();
        assert!(matches!(run(&mut b, &mut text), Outcome::Done { .. }));
        b.regs.insert(
            GEM + gem::NETCTL as u32,
            gem::NETCTL_MDEN | gem::regs::NETCTL_RXEN | gem::regs::NETCTL_TXEN,
        );
        let (writes, areas) = (b.writes.len(), b.areas.len());
        let mut text = String::new();
        let outcome = run(&mut b, &mut text);
        assert_eq!(outcome, Outcome::InUse, "{text}");
        assert!(outcome.ready());
        assert_eq!((b.writes.len(), b.areas.len()), (writes, areas), "{text}");
        // A path that no longer stands is set up again, still without the PHY.
        b.table.insert(irq::entry(6) + 12, 1);
        let mut text = String::new();
        assert_eq!(run(&mut b, &mut text), Outcome::InUse);
        assert!(b.areas.len() > areas);
        assert!(
            !b.writes[writes..]
                .iter()
                .any(|&(o, _)| o == GEM + gem::PHYMNTNC as u32)
        );
    }

    use gem::inbound::{WIN1_BAR_LO, WIN1_REMAP_LO};

    /// The window as the firmware left it on the board that was measured.
    fn firmware_window(b: &mut Board, base: u32) {
        b.bridge.insert(WIN1_BAR_LO, base | 8);
        b.bridge.insert(WIN1_REMAP_LO, base | 1);
    }

    fn window_writes(b: &Board) -> Vec<(usize, u32)> {
        b.areas
            .iter()
            .filter(|w| (WIN1_BAR_LO..WIN1_BAR_LO + 8).contains(&w.1) || w.1 == WIN1_REMAP_LO)
            .map(|w| (w.1, w.2))
            .collect()
    }

    const SHUT: [(usize, u32); 2] = [(WIN1_BAR_LO, 0), (WIN1_REMAP_LO, 0)];

    #[test]
    fn the_firmwares_window_is_shut_before_anything_else_is_written() {
        let mut b = Board::new();
        firmware_window(&mut b, 0x3b00_0000);
        let (outcome, text) = go(&mut b);
        assert!(outcome.ready(), "{text}");
        assert_eq!(window_writes(&b), SHUT, "the firmware's window stayed open");
        assert!(
            text.find("rp1: write Bridge") < text.find("rp1: write 0x"),
            "{text}"
        );
        assert!(
            !text.contains("WARNING") && !text.contains("STOP"),
            "{text}"
        );
    }

    #[test]
    fn a_window_outside_the_kept_range_is_shut_with_a_warning() {
        let mut b = Board::new();
        firmware_window(&mut b, 0x1b00_0000);
        let (outcome, text) = go(&mut b);
        assert!(outcome.ready(), "{text}");
        assert_eq!(window_writes(&b), SHUT);
        assert!(
            text.contains("rp1: WARNING the firmware's USB window lay outside"),
            "memory in use was taken for kept: {text}"
        );
    }

    #[test]
    fn a_window_that_still_reads_open_is_said() {
        let mut b = Board::new();
        firmware_window(&mut b, 0x3b00_0000);
        b.stuck = true;
        let (_, text) = go(&mut b);
        assert!(
            text.contains("rp1: STOP inbound window 1 still reads open"),
            "the read back was not looked at: {text}"
        );
    }

    #[test]
    fn a_shut_window_is_left_as_it_is() {
        let mut b = Board::new();
        assert!(go(&mut b).0.ready());
        assert_eq!(window_writes(&b), []);
    }

    #[test]
    #[should_panic(expected = "not allowed")]
    fn a_write_that_would_open_window_one_is_refused() {
        let mut b = Board::new();
        let mut text = String::new();
        let mut a = arm(&mut b, &mut text).ok().unwrap();
        a.area_write(irq::Area::Bridge, WIN1_BAR_LO, 8);
    }

    #[test]
    fn the_list_names_no_pll_and_no_divider() {
        for offset in [
            CLOCKS + 0x8000,
            CLK_ETH_DIV_INT,
            CLK_SYS_CTRL,
            GEM + 0x18,
            GEM + 0x34 + 4,
        ] {
            assert!(!allowed(offset), "{offset:#x}");
        }
        assert!(allowed(GEM + gem::PHYMNTNC as u32));
    }

    #[test]
    fn a_phy_that_does_not_answer_is_reported_with_what_it_said() {
        let mut b = Board::new();
        b.phy[2] = 0;
        b.phy[3] = 0;
        let (outcome, _) = go(&mut b);
        assert_eq!(outcome, Outcome::NoPhy(0));
    }

    #[test]
    fn a_partner_without_gigabit_shows_in_the_speed() {
        let mut b = Board::new();
        b.partner_gigabit = false;
        b.phy[phy::ANLPAR as usize] = 0x01e1;
        let (outcome, text) = go(&mut b);
        assert!(
            matches!(
                outcome,
                Outcome::Done {
                    link: Link::Up { mbit: 100, .. },
                    ..
                }
            ),
            "{text}"
        );
    }

    #[test]
    fn only_a_run_that_did_its_work_is_ready() {
        let mut down = Board::new();
        down.bridge.insert(PCIE_STATUS, 0x10);
        let mut moved = Board::new();
        moved.bridge.insert(WIN0_BASE_HI, 0x1f);
        let mut other = Board::new();
        other.regs.insert(CHIP_ID_AT, 0x1234);
        for board in [&mut down, &mut moved, &mut other] {
            assert!(!go(board).0.ready());
        }
        assert!(go(&mut Board::new()).0.ready());
    }

    #[test]
    fn the_interrupt_path_goes_through_window_2_the_mip_and_vector_6() {
        let mut board = Board::new();
        assert!(go(&mut board).0.ready());
        use irq::Area;
        assert_eq!(board.bridge[&0x40bc], 0x0013_0001);
        assert_eq!(board.bridge[&0x40c0], 0x10);
        assert_eq!(board.bridge[&0x403c], 0xffff_f01c);
        assert_eq!(board.bridge[&0x4040], 0xff);
        // Vectors 0 and 6 alone change; the other bits stay.
        assert_eq!(board.mip[&0x20], 0x41);
        assert_eq!(board.mip[&0x40], 0xbe);
        assert_eq!(board.mip[&0x60], 0x41);
        assert_eq!(
            [0x60, 0x64, 0x68, 0x6c].map(|at| board.table[&at]),
            [0xffff_f000, 0xff, 6, 0]
        );
        assert_eq!(board.cfg[&0x50], 0x803c_0011);
        assert_eq!(board.regs[&0x10_8820], 0x9);
        assert_eq!(
            [0x0, 0x4, 0x8, 0xc].map(|at| board.table[&at]),
            [0xffff_f000, 0xff, 0, 0]
        );
        assert_eq!(board.regs[&0x10_8008], 0x1, "no acknowledgement");
        assert!(
            board
                .areas
                .iter()
                .all(|w| w.0 != Area::Config || w.1 == 0x50)
        );
    }

    /// A fault of the PHY ends the run; the pins have their interrupt by then.
    #[test]
    fn the_pins_have_their_path_without_the_phy() {
        let mut board = Board::new();
        // Bits an earlier owner left.
        board.regs.insert(0x10_8008, 0xf);
        board.phy[2] = 0;
        let outcome = go(&mut board).0;
        assert!(!outcome.ready() && outcome.stays());
        assert!(!Outcome::LinkDown.stays() && !Outcome::ReadOnly.stays());
        assert_eq!(state(&mut board), REACHABLE | PINS_INTERRUPT);
        assert_eq!(board.regs[&0x10_8008] & 0xb, 0x1);
        board.regs.insert(0x10_8008, 0x9);
        assert_eq!(
            state(&mut board),
            REACHABLE,
            "a vector that waits for an IACK"
        );
        let writes = board.writes.len();
        board.bridge.insert(PCIE_STATUS, 0x10);
        assert_eq!(state(&mut board), 0);
        assert_eq!(board.writes.len(), writes);
    }

    #[test]
    fn the_bank_of_the_header_is_never_written() {
        for block in [0xd_0000, 0xe_0000, 0xf_0000] {
            assert!((0..0x4000).step_by(4).all(|at| !allowed(block + at)));
        }
    }

    #[test]
    fn nothing_of_the_path_is_written_when_a_check_fails() {
        for (offset, value) in [
            (0usize, 0xffff_ffffu32),
            (4, 0x2),
            (0x10, 0x8040_0000),
            (0x34, 0),
            (0x54, 0x1000),
        ] {
            let mut board = Board::new();
            board.cfg.insert(offset, value);
            // The PHY is still brought up: the driver polls.
            assert!(go(&mut board).0.ready());
            assert!(board.areas.is_empty(), "{offset:#x}");
            assert!(!board.regs.contains_key(&0x10_8820));
        }
    }

    #[test]
    fn the_pieces_of_a_line_go_out_as_one() {
        let mut sent = std::vec::Vec::new();
        let mut lines = Lines::new(|line: &str| sent.push(std::string::String::from(line)));
        let _ = write!(lines, "rp1: write {:#04x} <- {:#010x}", 0x20, 7);
        let _ = writeln!(lines, " done\nrp1: next");
        let _ = writeln!(lines, "{:200}", "long");
        assert_eq!(
            sent[..2],
            ["rp1: write 0x20 <- 0x00000007 done\n", "rp1: next\n"]
        );
        assert_eq!(sent.len(), 4);
        assert_eq!(sent[2..].concat(), std::format!("{:200}\n", "long"));
    }
}
