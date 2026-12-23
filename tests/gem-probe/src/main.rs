// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The Ethernet controller of the RP1 with no network stack (stafeto#1230, step 3): the program
//! reads the link from the PHY (the `rp1` service brought it up), brings the controller up with
//! `gem::up::bring_up` over the rings and buffers of its two DMA objects, sends a few frames
//! (broadcast ARP requests of five lengths, then once a second) and shows the frames it receives,
//! for `RUN_S` seconds. It then stops the controller, closes the inbound window and prints the
//! controller's counters.
//!
//! Records: windows `gem` (the controller's registers, 16 KiB) and `bridge` (one page of the PCIe
//! bridge from 0x4000, for the inbound window); DMA objects `ring` (uncached, 16 KiB) and `net`
//! (cached, 1 MiB, 512 buffers of 2 KiB: 0 to 255 receive, 256 to 511 send). The own arguments
//! after the two physical addresses: the MAC (6 bytes), the address of the board and the address
//! the ARP requests ask for (4 bytes each).

#![no_std]
#![no_main]

use abi::Access;
use core::fmt::Write;
use gem::inbound::Window;
use gem::phy::{self, Duplex, Link};
use gem::ring::{BUFFER_LEN, HDR_LEN, Layout, Rings};
use gem::up::{self, Setup, Speed};
use gem_hw::{BridgeRegs, HwMem, Regs};
use rt::handle::{Memory, Resource};
use rt::{sys, time};

rt::entry!(main);

const GEM_AT: usize = 0x10_0000_0000;
const GEM_LEN: usize = 0x4000;
const BRIDGE_AT: usize = 0x10_0100_0000;
const BRIDGE_LEN: usize = 0x1000;
const RING_AT: usize = 0x10_0200_0000;
const NET_AT: usize = 0x10_0400_0000;
const NET_LEN: u64 = 512 * BUFFER_LEN as u64;
/// What the controller adds to a physical address (the bridge's inbound window).
const DMA_OFFSET: u64 = 0x10_0000_0000;
const PHY: u32 = 1;
const LINE_MS: u64 = 25;
const START_MS: u64 = 500;
const RUN_S: u64 = 25;
const SEND_FROM_S: u64 = 3;
const SEND_LENGTHS: [usize; 5] = [60, 61, 64, 65, 1514];
const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 2;
const NO_OBJECT: u64 = 3;
const NOT_MAPPED: u64 = 4;
const NO_LINK: u64 = 5;
const NOT_UP: u64 = 6;

struct Console;

impl Write for Console {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        for line in text.split_inclusive('\n') {
            rt::print!("{line}");
            pause_us(LINE_MS * 1000);
        }
        Ok(())
    }
}

fn pause_us(us: u64) {
    let until = time::now() + time::frequency() * us / 1_000_000;
    while time::now() < until {
        let _ = sys::yield_now();
    }
}

fn seconds_since(start: u64) -> u64 {
    (time::now() - start) / time::frequency()
}

fn word(own: &[u8], at: usize) -> u64 {
    own.get(at..at + 8)
        .map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])))
}

/// An ARP request for `target` from `mac` and `ip`, to the broadcast address, padded with zeros to
/// `len` bytes (at least 42).
fn arp_request(buf: &mut [u8], len: usize, mac: [u8; 6], ip: [u8; 4], target: [u8; 4]) {
    buf[..len].fill(0);
    buf[..6].fill(0xff);
    buf[6..12].copy_from_slice(&mac);
    buf[12..14].copy_from_slice(&[0x08, 0x06]);
    buf[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
    buf[22..28].copy_from_slice(&mac);
    buf[28..32].copy_from_slice(&ip);
    buf[38..42].copy_from_slice(&target);
}

fn main(_: u64) -> u64 {
    let Ok(mut s) = rt::startup() else {
        return NO_START_DATA;
    };
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let Ok(channel) = sys::channel_create(1) else {
        return NOT_REGISTERED;
    };
    let Ok(mut got) = rt::service::register(&s.parent, &channel) else {
        return NOT_REGISTERED;
    };
    let (Ok(gem_window), Ok(bridge_window)) =
        (got.take::<Memory>("gem"), got.take::<Memory>("bridge"))
    else {
        return NO_OBJECT;
    };
    let (Ok(ring_object), Ok(net_object)) = (s.take::<Memory>("ring"), s.take::<Memory>("net"))
    else {
        return NO_OBJECT;
    };
    let args = proto_init::ServiceArgs::read(s.args()).ok();
    let own = args.map_or(&[][..], |a| a.own);
    let (ring_pa, net_pa) = (word(own, 0), word(own, 8));
    let mut mac = [0u8; 6];
    let mut ip = [0u8; 4];
    let mut peer = [0u8; 4];
    if own.len() >= 16 + 14 {
        mac.copy_from_slice(&own[16..22]);
        ip.copy_from_slice(&own[22..26]);
        peer.copy_from_slice(&own[26..30]);
    }
    let rw = Access::ReadWrite;
    let ring_len = sys::memory_info(&ring_object).map_or(0, |i| i.size);
    if ring_pa == 0
        || net_pa == 0
        || ring_len < gem::ring::OBJECT_BYTES as u64
        || sys::mem_map(&s.process, &gem_window, 0, GEM_LEN as u64, GEM_AT, rw).is_err()
        || sys::mem_map(
            &s.process,
            &bridge_window,
            0,
            BRIDGE_LEN as u64,
            BRIDGE_AT,
            rw,
        )
        .is_err()
        || sys::mem_map(&s.process, &ring_object, 0, ring_len, RING_AT, rw).is_err()
        || sys::mem_map(&s.process, &net_object, 0, NET_LEN, NET_AT, rw).is_err()
    {
        return NOT_MAPPED;
    }
    let mut out = Console;
    pause_us(START_MS * 1000);
    let _ = writeln!(out, "gem-probe: starts, ring {ring_pa:#x} net {net_pa:#x}");
    // SAFETY: the window `gem` is mapped at GEM_AT for GEM_LEN bytes as device memory.
    let mut regs = unsafe { Regs::new(GEM_AT, GEM_LEN) };
    // SAFETY: the window `bridge` is mapped at BRIDGE_AT for BRIDGE_LEN bytes, from offset 0x4000
    // of the bridge's block, as device memory.
    let bridge = unsafe { BridgeRegs::new(BRIDGE_AT, BRIDGE_LEN) };
    // SAFETY: the object `ring` is mapped at RING_AT (uncached) and `net` at NET_AT (cached), both
    // read and write, for as long as this function runs.
    let mut mem = unsafe { HwMem::new(RING_AT, NET_AT) };

    // Before the first register of the RP1: the wait for the service `rp1` ends at its deadline
    // whatever came of it.
    if let Err(why) = gem::inbound::reachable(&bridge) {
        let _ = writeln!(
            out,
            "gem-probe: the RP1 is out of reach ({why:?}), stopping"
        );
        return NO_LINK;
    }
    let id = gem::Bus::read(&regs, gem::MODULE_ID);
    let _ = writeln!(out, "gem-probe: module id {id:#010x}");
    gem::mdio_enable(&mut regs, 200_000_000);
    let link = read_link(&mut regs);
    let Link::Up { mbit, duplex } = link else {
        let _ = writeln!(out, "gem-probe: link down, stopping");
        return NO_LINK;
    };
    let _ = writeln!(
        out,
        "gem-probe: link up {mbit} {}",
        if duplex == Duplex::Full {
            "full"
        } else {
            "half"
        }
    );

    let layout = Layout {
        ring: ring_pa + DMA_OFFSET,
        net: net_pa + DMA_OFFSET,
    };
    let Ok(mut rings) = Rings::new(layout) else {
        let _ = writeln!(out, "gem-probe: the rings do not fit the controller");
        return NOT_UP;
    };
    let mut window = Window::new(bridge);
    let setup = Setup {
        mac,
        speed: Speed { mbit, duplex },
    };
    let mut up = match up::bring_up(&mut regs, &mut mem, &mut window, &mut rings, &setup, 0..256) {
        Ok(up) => up,
        Err(e) => {
            let _ = writeln!(out, "gem-probe: bring-up failed: {e:?}");
            return NOT_UP;
        }
    };
    let _ = writeln!(
        out,
        "gem-probe: up, version {} queues {:#x}, window open",
        up.caps.version, up.caps.queues
    );

    let start = time::now();
    let (mut sent, mut done, mut got_frames, mut bad, mut shown) = (0u32, 0u32, 0u32, 0u32, 0u32);
    let mut next_send = SEND_FROM_S;
    let mut tx_free: [u16; 256] = [0; 256];
    for (i, slot) in tx_free.iter_mut().enumerate() {
        *slot = 256 + i as u16;
    }
    let mut tx_have = 256usize;
    while seconds_since(start) < RUN_S {
        let now = seconds_since(start);
        if now >= next_send && tx_have > 0 {
            next_send = now + 1;
            for &len in &SEND_LENGTHS {
                if tx_have == 0 {
                    break;
                }
                tx_have -= 1;
                let n = tx_free[tx_have];
                // SAFETY: buffer `n` is the program's (not on the ring); the frame lies HDR_LEN
                // bytes into it, `len` bytes within the 2 KiB.
                let frame = unsafe {
                    core::slice::from_raw_parts_mut(
                        (NET_AT + n as usize * BUFFER_LEN + HDR_LEN) as *mut u8,
                        len,
                    )
                };
                arp_request(frame, len, mac, ip, peer);
                if rings.tx_push(&mut mem, n, len) {
                    sent += 1;
                } else {
                    tx_free[tx_have] = n;
                    tx_have += 1;
                }
            }
            up.start_tx(&mut regs);
        }
        while let Some(tx) = rings.tx_reap(&mut mem) {
            done += 1;
            if !tx.ok {
                bad += 1;
            }
            tx_free[tx_have] = tx.n;
            tx_have += 1;
        }
        while let Some(rx) = rings.rx_take(&mut mem) {
            got_frames += 1;
            if !rx.ok {
                bad += 1;
            }
            if shown < 24 {
                shown += 1;
                // SAFETY: the buffer is the program's again (`rx_take`).
                let frame = unsafe {
                    core::slice::from_raw_parts(
                        (NET_AT + rx.n as usize * BUFFER_LEN + HDR_LEN) as *const u8,
                        rx.len.min(64),
                    )
                };
                let ethertype = if frame.len() >= 14 {
                    u16::from_be_bytes([frame[12], frame[13]])
                } else {
                    0
                };
                let _ = writeln!(
                    out,
                    "gem-probe: rx len {} ethertype {ethertype:#06x} ok {}",
                    rx.len, rx.ok
                );
            }
            let _ = rings.rx_give(&mut mem, rx.n);
        }
        pause_us(200);
    }
    let idle = up.stop(&mut regs, &mut window);
    let stats = up::stats(&mut regs);
    let _ = writeln!(
        out,
        "gem-probe: sent {sent} done {done} received {got_frames} bad {bad}, transmitter idle {idle}, window closed {}",
        !window.is_open()
    );
    let _ = writeln!(
        out,
        "gem-probe: stats tx {} rx {} tx64 {} tx65-127 {} tx1024+ {} rx64 {} rx65-127 {} rx1024+ {}",
        stats.tx_frames,
        stats.rx_frames,
        stats.tx_64,
        stats.tx_65_127,
        stats.tx_1024_up,
        stats.rx_64,
        stats.rx_65_127,
        stats.rx_1024_up
    );
    let _ = writeln!(
        out,
        "gem-probe: txsr {:#x} rxsr {:#x} isr {:#x}",
        stats.txsr, stats.rxsr, stats.isr
    );
    for (name, value) in up::ERROR_NAMES.iter().zip(stats.errors) {
        if value != 0 {
            let _ = writeln!(out, "gem-probe: error counter {name} {value}");
        }
    }
    let _ = writeln!(
        out,
        "gem-probe: error counters total {}",
        stats.error_total()
    );
    let _ = writeln!(out, "gem-probe: done");
    0
}

/// The link from the PHY's registers. The link bit latches low, so the status is read twice.
fn read_link(regs: &mut Regs) -> Link {
    let mut r = |reg| gem::mii_read(regs, PHY, reg).unwrap_or(0);
    let _ = r(phy::BMSR);
    let (bmcr, bmsr) = (r(phy::BMCR), r(phy::BMSR));
    let (anar, anlpar) = (r(phy::ANAR), r(phy::ANLPAR));
    let (gbcr, gbsr) = (r(phy::GBCR), r(phy::GBSR));
    phy::link(bmcr, bmsr, anar, anlpar, gbcr, gbsr)
}
