// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The bring-up of the controller's data path, in the order that keeps the device from reaching
//! memory before the program is ready for it (OpenBSD if_cad.c, `cad_reset` and `cad_up`, for
//! the registers and the values):
//!
//! 1. read the identity and the capabilities; stop the controller and clear its queues;
//! 2. the address filter, the configuration (speed, duplex, no checksum offload, no multicast
//!    hash) and the DMA configuration;
//! 3. write every descriptor and give every receive slot a buffer (`Rings`);
//! 4. point the controller at the rings and disable the queues it has beyond the first;
//! 5. open the inbound window of the bridge: the first moment the controller can reach memory;
//! 6. enable receiving and sending, which needs the proof that the rings are complete.
//!
//! The controller's DMA stays off until step 6 and its reach to memory begins at step 5.

use crate::inbound::Inbound;
use crate::phy::Duplex;
use crate::regs::*;
use crate::ring::{self, Complete, Layout, Mem, Rings};
use crate::{Bus, MODULE_ID, MODULE_ID_RP1, NETCTL_MDEN};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The module ID is not an RP1 controller's.
    NotAGem(u32),
    /// A controller without 64-bit descriptors: the layout of the rings is for 16-byte ones.
    No64Bit,
    Rings(ring::Error),
}

/// What the controller reports it has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    pub version: u32,
    /// The priority queues beyond the first, one bit each (bit 0 is the first queue).
    pub queues: u32,
    pub screeners1: u32,
    pub screeners2: u32,
}

/// The speed and duplex the PHY negotiated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Speed {
    pub mbit: u16,
    pub duplex: Duplex,
}

#[derive(Clone, Copy, Debug)]
pub struct Setup {
    pub mac: [u8; 6],
    pub speed: Speed,
}

/// The counters that say the data path is clean, and the totals, as the statistics registers
/// read (they clear on read).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub tx_frames: u32,
    pub rx_frames: u32,
    pub tx_64: u32,
    pub tx_65_127: u32,
    pub tx_1024_up: u32,
    pub rx_64: u32,
    pub rx_65_127: u32,
    pub rx_1024_up: u32,
    /// The errors: transmit underrun and collisions; receive undersize, oversize, jabber, FCS,
    /// length, symbol, alignment, no buffer, overrun.
    pub errors: [u32; 14],
    pub txsr: u32,
    pub rxsr: u32,
}

/// The names of `Stats::errors`, in order.
pub const ERROR_NAMES: [&str; 14] = [
    "tx-underrun",
    "single-coll",
    "multi-coll",
    "excess-coll",
    "late-coll",
    "rx-undersize",
    "rx-oversize",
    "rx-jabber",
    "rx-fcs",
    "rx-length",
    "rx-symbol",
    "rx-align",
    "rx-no-buffer",
    "rx-overrun",
];

impl Stats {
    /// The sum of the error counters.
    pub fn error_total(&self) -> u64 {
        self.errors.iter().map(|&e| u64::from(e)).sum()
    }
}

/// A controller brought up: the write shadow of NETCTL and what the controller reported.
pub struct Up {
    netctl: u32,
    /// The causes are enabled.
    interrupts: bool,
    pub caps: Caps,
}

/// The transmitter did not go idle: the rings may not be written anew.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Busy;

/// The pause after both directions are off, for a frame the controller is still writing.
const SETTLE_US: u32 = 100;

const SCREENERS1_MAX: u32 = 16;
const SCREENERS2_MAX: u32 = 32;

/// Reads the identity and the capabilities.
pub fn caps(bus: &impl Bus) -> Result<Caps, Error> {
    // The whole word: all ones, which a register of a dead link reads, passes any comparison of a
    // part of it.
    let id = bus.read(MODULE_ID);
    if id != MODULE_ID_RP1 {
        return Err(Error::NotAGem(id));
    }
    let version = id >> 16 & 0xfff;
    let cfg6 = bus.read(CFG6);
    if cfg6 & CFG6_DMA64 == 0 {
        return Err(Error::No64Bit);
    }
    let cfg8 = bus.read(CFG8);
    Ok(Caps {
        version,
        queues: 1 | (cfg6 & CFG6_PRIQ_MASK),
        // The registers of the screeners are 16 and 32: a larger count would walk into others.
        screeners1: (cfg8 >> 24 & 0xff).min(SCREENERS1_MAX),
        screeners2: (cfg8 >> 16 & 0xff).min(SCREENERS2_MAX),
    })
}

fn qbase_regs(bus: &mut impl Bus, caps: &Caps, value: impl Fn(bool, usize) -> Option<u32>) {
    for i in 1..MAX_PRIQ {
        if caps.queues & 1 << i == 0 {
            continue;
        }
        if let Some(v) = value(true, i) {
            let tx = TXQ1BASE + (i - 1) * 4;
            bus.write(tx, v);
        }
        if let Some(v) = value(false, i) {
            let rx = if i < 8 {
                RXQ1BASE + (i - 1) * 4
            } else {
                RXQ8BASE + (i - 8) * 4
            };
            bus.write(rx, v);
        }
    }
}

/// Stops the controller and clears the queues and the screeners, as `cad_reset` does, keeping the
/// management port on (the PHY is read through it). The management clock divider stays as it is.
pub fn reset(bus: &mut impl Bus, caps: &Caps) {
    bus.write(NETCTL, NETCTL_MDEN);
    bus.write(IDR, !0);
    bus.write(RXSR, 0);
    bus.write(TXSR, 0);
    bus.write(RXQBASEHI, 0);
    bus.write(TXQBASEHI, 0);
    bus.write(RXQBASE, 0);
    bus.write(TXQBASE, 0);
    qbase_regs(bus, caps, |_, _| Some(0));
    for i in 0..caps.screeners1 as usize {
        bus.write(SCR_TYPE1 + i * 4, 0);
    }
    for i in 0..caps.screeners2 as usize {
        bus.write(SCR_TYPE2 + i * 4, 0);
    }
}

/// The address filter, the configuration and the DMA configuration. No checksum offload either
/// way, no multicast hash, no promiscuous mode; the bus width bits of NETCFG are kept (they hold
/// the controller's own value after reset).
pub fn configure(bus: &mut impl Bus, setup: &Setup) {
    let m = setup.mac;
    bus.write(
        LADDRL0,
        u32::from(m[0]) | u32::from(m[1]) << 8 | u32::from(m[2]) << 16 | u32::from(m[3]) << 24,
    );
    bus.write(LADDRH0, u32::from(m[4]) | u32::from(m[5]) << 8);
    for i in 1..LADDR_COUNT {
        bus.write(LADDRL0 + i * 8, 0);
        bus.write(LADDRH0 + i * 8, 0);
    }
    let mut cfg = bus.read(NETCFG);
    cfg |= NETCFG_FCSREM | NETCFG_1536RXEN;
    cfg &= !(NETCFG_RXOFFS_MASK
        | NETCFG_BCASTDI
        | NETCFG_COPYALL
        | NETCFG_MCASTHASHEN
        | NETCFG_UCASTHASHEN
        | NETCFG_RXCSUMEN
        | NETCFG_SGMIIEN
        | NETCFG_PCSSEL);
    bus.write(NETCFG, with_speed(cfg, setup.speed));
    let mut dma = bus.read(DMACR);
    dma |= DMACR_DMA64 | DMACR_AHBDISC | DMACR_TXSIZE | DMACR_RXSIZE_8K | DMACR_BLEN_16;
    dma &= !(DMACR_ES_DESCR | DMACR_ES_PDATA | DMACR_TXCSUMEN | DMACR_RXBUF_MASK | DMACR_BLEN_MASK);
    dma |= DMACR_BLEN_16 | ring::RX_UNITS << DMACR_RXBUF_SHIFT;
    bus.write(DMACR, dma);
}

fn with_speed(cfg: u32, speed: Speed) -> u32 {
    let mut cfg = cfg & !(NETCFG_100 | NETCFG_1000 | NETCFG_FDEN);
    if speed.duplex == Duplex::Full {
        cfg |= NETCFG_FDEN;
    }
    match speed.mbit {
        1000 => cfg |= NETCFG_100 | NETCFG_1000,
        100 => cfg |= NETCFG_100,
        _ => {}
    }
    cfg
}

/// The configuration of the speed and duplex of a link that came up, on a running controller
/// (OpenBSD if_cad.c, `cad_mii_statchg`). The clock of sending at each speed is the clock
/// block's own doing on the RP1.
pub fn set_speed(bus: &mut impl Bus, speed: Speed) {
    if cfg!(feature = "break-speed-kept") {
        return;
    }
    let cfg = bus.read(NETCFG);
    bus.write(NETCFG, with_speed(cfg, speed));
}

/// Points the controller at the rings and parks its other queues on the dummy descriptors.
/// Needs the proof that the rings are complete.
pub fn point_at_rings(bus: &mut impl Bus, caps: &Caps, layout: Layout, _: &Complete) {
    let tx = layout.ring + ring::TX_AT as u64;
    let rx = layout.ring + ring::RX_AT as u64;
    bus.write(TXQBASEHI, (tx >> 32) as u32);
    bus.write(TXQBASE, tx as u32);
    bus.write(RXQBASEHI, (rx >> 32) as u32);
    bus.write(RXQBASE, rx as u32);
    let tx_dummy = (layout.ring + ring::TX_DUMMY_AT as u64) as u32;
    let rx_dummy = (layout.ring + ring::RX_DUMMY_AT as u64) as u32;
    qbase_regs(bus, caps, |tx_side, _| {
        Some(if tx_side { tx_dummy } else { rx_dummy } | QBASE_DISABLE)
    });
}

/// Clears the statistics and enables receiving and sending. Needs the proof that the rings are
/// complete.
pub fn enable(bus: &mut impl Bus, _: &Complete) -> u32 {
    bus.write(NETCTL, NETCTL_MDEN | NETCTL_STATCLR);
    let netctl = NETCTL_MDEN | NETCTL_RXEN | NETCTL_TXEN;
    bus.write(NETCTL, netctl);
    netctl
}

/// The whole bring-up, in the order of the module's text. `buffers` are the buffers of
/// receiving, one for each slot of the ring.
pub fn bring_up(
    bus: &mut impl Bus,
    mem: &mut impl Mem,
    window: &mut impl Inbound,
    rings: &mut Rings,
    setup: &Setup,
    buffers: impl Iterator<Item = u16>,
) -> Result<Up, Error> {
    let caps = caps(bus)?;
    #[cfg(feature = "break-window-early")]
    window.open();
    reset(bus, &caps);
    let early = cfg!(feature = "break-early-enable").then(|| enable(bus, &ring::forged()));
    configure(bus, setup);
    rings.init(mem);
    for n in buffers {
        if !rings.rx_give(mem, n) {
            break;
        }
    }
    let complete = rings
        .complete()
        .ok_or(Error::Rings(ring::Error::Misaligned))?;
    point_at_rings(bus, &caps, rings.layout(), &complete);
    #[cfg(not(feature = "break-window-early"))]
    window.open();
    let netctl = match early {
        Some(netctl) => netctl,
        None => enable(bus, &complete),
    };
    Ok(Up {
        netctl,
        interrupts: false,
        caps,
    })
}

impl Up {
    /// Lets the controller raise its interrupt line for the causes of `IXR_TAKEN`; the caller
    /// has bound the line.
    pub fn enable_interrupts(&mut self, bus: &mut impl Bus) {
        self.interrupts = true;
        bus.write(IER, IXR_TAKEN);
    }

    /// Turns both directions and the causes off, the window staying open, and waits for the
    /// transmitter to go idle: the first part of a restart.
    pub fn halt(&mut self, bus: &mut impl Bus) -> Result<(), Busy> {
        bus.write(IDR, !0);
        self.netctl &= !(NETCTL_RXEN | NETCTL_TXEN);
        bus.write(NETCTL, self.netctl);
        if wait_tx_idle(bus) { Ok(()) } else { Err(Busy) }
    }

    /// Restarts the data path after a fault, the window staying open: both directions off, the
    /// rings written anew with `buffers` given for receiving, the controller pointed at their
    /// start, the causes cleared, both directions on. The frames of sending still on the ring are
    /// the caller's to take back first (`Rings::tx_abandon`).
    pub fn restart(
        &mut self,
        bus: &mut impl Bus,
        mem: &mut impl Mem,
        rings: &mut Rings,
        buffers: impl Iterator<Item = u16>,
    ) -> Result<(), Busy> {
        self.halt(bus)?;
        bus.pause_us(SETTLE_US);
        rings.init(mem);
        for n in buffers {
            if !rings.rx_give(mem, n) {
                break;
            }
        }
        let complete = rings.restarted().ok_or(Busy)?;
        point_at_rings(bus, &self.caps, rings.layout(), &complete);
        bus.write(TXSR, !0);
        bus.write(RXSR, !0);
        self.take_interrupts(bus);
        self.netctl |= NETCTL_RXEN | NETCTL_TXEN;
        bus.write(NETCTL, self.netctl);
        if self.interrupts {
            bus.write(IER, IXR_TAKEN);
        }
        Ok(())
    }

    /// Turns receiving off behind the driver's back, until the next restart: the probe of a
    /// receiver that stopped (`probe-gem-faults` of netd).
    pub fn stop_receiving(&mut self, bus: &mut impl Bus) {
        self.netctl &= !NETCTL_RXEN;
        bus.write(NETCTL, self.netctl);
    }

    /// The causes of the interrupt, cleared by writing them back. The read comes first in the
    /// handling: its answer does not pass the descriptor writes the controller posted before
    /// (the ordering of PCIe). `Bus::read` is a load with acquire semantics, which also keeps the
    /// later reads of the rings behind this one. 0 is a spurious interrupt.
    pub fn take_interrupts(&self, bus: &mut impl Bus) -> u32 {
        let causes = bus.read(ISR);
        if causes != 0 {
            bus.write(ISR, causes);
        }
        causes
    }

    /// Tells the controller there are frames on the sending ring.
    pub fn start_tx(&self, bus: &mut impl Bus) {
        bus.write(NETCTL, self.netctl | NETCTL_STARTTX);
    }

    /// Stops receiving and sending, waits for the transmitter to go idle (true when it did), and
    /// closes the window.
    pub fn stop(&mut self, bus: &mut impl Bus, window: &mut impl Inbound) -> bool {
        self.netctl &= !(NETCTL_RXEN | NETCTL_TXEN);
        bus.write(NETCTL, self.netctl);
        let idle = wait_tx_idle(bus);
        window.close();
        idle
    }
}

/// Waits at most 10 ms for the transmitter to go idle; true when it did.
fn wait_tx_idle(bus: &impl Bus) -> bool {
    let mut waited = 0;
    loop {
        if bus.read(TXSR) & TXSR_TXGO == 0 {
            return true;
        }
        if waited >= 10_000 {
            return false;
        }
        bus.pause_us(10);
        waited += 10;
    }
}

/// Reads the statistics, clearing them.
pub fn stats(bus: &mut impl Bus) -> Stats {
    let errors = [
        TXURUNCNT,
        SNGLCOLLCNT,
        MULTICOLLCNT,
        EXCESSCOLLCNT,
        LATECOLLCNT,
        RXUNDRCNT,
        RXOVRCNT,
        RXJABCNT,
        RXFCSCNT,
        RXLENGTHCNT,
        RXSYMBCNT,
        RXALIGNCNT,
        RXRESERRCNT,
        RXORCNT,
    ];
    let mut out = Stats {
        tx_frames: bus.read(TXCNT),
        rx_frames: bus.read(RXCNT),
        tx_64: bus.read(TX64CNT),
        tx_65_127: bus.read(TX65CNT),
        tx_1024_up: bus.read(TX1024CNT),
        rx_64: bus.read(RX64CNT),
        rx_65_127: bus.read(RX65CNT),
        rx_1024_up: bus.read(RX1024CNT),
        errors: [0; 14],
        txsr: bus.read(TXSR),
        rxsr: bus.read(RXSR),
    };
    for (slot, reg) in out.errors.iter_mut().zip(errors) {
        *slot = bus.read(reg);
    }
    out
}
