// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The network service with an ENA device (the start data holds the objects
//! `ena` and `net`): the second kind of device after Virtio, with the whole
//! of the service over it, one stack instance and one queue pair.
//!
//! Three threads. The first one is the admin thread: it owns the driver's admin
//! side (`ena::Ena`: reset, the admin queue, the features, the queues, the
//! MSI-X table, the keep-alive and the watchdog, the reset in place), runs it
//! on a timer and on the notifications of vector 0, and never touches a ring of
//! data. The switch thread (`ena_switch.rs`, above the stack and the services) owns the
//! pair's rings, the doorbells and vector 1. The stack instance is the one of
//! the Virtio kinds. The admin side tells the switch thread that the pair is
//! up or down by an epoch (`EPOCH`, odd while down, confirmed by the switch thread) and the registers of its
//! doorbells (`io_info`).
//!
//! The device is brought up before the stack is built, since the stack takes
//! the device's MAC: the first thread runs the admin side to `Up` with a
//! heartbeat to init on the way. The key of the stack comes from the entropy
//! service, as for the Virtio kinds, before the service registers; the
//! t4g has no device of random bytes, so the service is seeded from the
//! boot seed the loader took from the firmware (`/chosen/rng-seed`). With
//! no seed the key never comes, the service ends with NO_ENTROPY after
//! KEY_WAIT_NS, and the network stays down: no key of anything weaker is made.

use crate::device::{NetDevice, RxRing, TxRing};
use crate::dma::net_at;
use crate::ena_switch::{self, EnaSwitch};
use crate::instance::{self, Instance};
use crate::{
    DRIVERS, Driver, NO_CONFIG, NO_DEVICE, NO_ENTROPY, NO_START_DATA, NOT_MAPPED, NOT_REGISTERED,
    NOT_STARTED, TABLES, Tables, announce_static, demux_secret, instance_entry, plan_instances,
    word,
};
use abi::{Access, Rights, Source};
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use ena::io::{Buffers, Info};
use ena::mmio::Bar;
use ena::{Ena, Event, Platform, Region};
use netd::enawire::Wire;
use netd::ring::NET_PAGES;
use proto_init::ServiceArgs;
use rt::handle::{Channel, Interrupt, Memory, Timer};
use rt::service::{Config, Heartbeat};
use rt::{Handle, sys, time};

/// Where the service maps what init gives it (`dma.rs` keeps the rest free).
const ENA_AT: usize = 0x10_0000_0000;
const BAR_AT: usize = 0x10_1000_0000;
const ECAM_AT: usize = 0x10_2000_0000;
/// Where BAR 2 (the window `llq`, write-combined) is mapped.
const LLQ_AT: usize = 0x10_3000_0000;
const PAGE: u64 = 4096;
const TIMER_LABEL: u64 = 1;
/// The step of the admin side once the device runs: half the watchdog's 100 ms. The tick
/// while it comes up: a read through memory takes a step each.
const TICK_NS: u64 = 50_000_000;
const BRINGUP_TICK_NS: u64 = 500_000;
/// From one heartbeat of the start to the next: init takes 320 requests a second of a service,
/// so a beat on every tick of a wait would pass that.
const BEAT_NS: u64 = 200_000_000;
/// The steps one notification takes at most. A step never waits (`ena::Ena::poll`) and makes
/// at most `REG_ACCESSES_PER_STEP` access to a register and reads at most `EVENTS_PER_STEP`
/// event entries (`LOADS_PER_ENTRY` loads of the device's memory each) and a few admin
/// entries (`LOADS_PER_ADMIN`). Two steps store besides: the one after a reset zeroes the
/// admin structures with `RESET_ZERO_STORES` 64-bit stores, and the one that gives the host
/// info writes `HOST_STORES` stores; the steps that zero the queues store `IO_STORES / 4`
/// each, below the first. A notification of 8 steps is bounded by every step reading and
/// every storing step, 1 us an access at most, under a quarter of the step bound of the
/// service (`netd::choose::BOUND`). The admin side is this thread's alone, and the switch of
/// the service does not call it.
const STEPS: u32 = 8;
const LOADS_PER_ENTRY: u32 = 16;
const LOADS_PER_ADMIN: u32 = 16;
const _: () = assert!(
    STEPS
        * (ena::device::REG_ACCESSES_PER_STEP
            + ena::device::EVENTS_PER_STEP * LOADS_PER_ENTRY
            + LOADS_PER_ADMIN)
        + ena::device::RESET_ZERO_STORES
        + ena::device::HOST_STORES
        <= (netd::choose::BOUND / 4) as u32
);
const _: () = assert!(ena::io::IO_STORES / 4 <= ena::device::RESET_ZERO_STORES);
/// How long the mapping of an event may take before the table is programmed anyway.
const MAPPED_LIMIT_NS: u64 = 2_000_000_000;
/// The longest the bring-up may take before the service gives up.
const BRINGUP_LIMIT_NS: u64 = 20_000_000_000;
/// The keep-alives (one a second) after which a device with vectors and no interrupt is
/// rebuilt.
const SILENCE_KEEPALIVES: u64 = 6;
/// The code the service ends with when the device cannot be recovered (three failed resets
/// in a minute); init stops the device and starts the service again.
const FAILED: u64 = 8;
/// The windows over the MSI-X table and its pending bit array, where they lie outside BAR 0.
const MSIX_AT: usize = 0x10_4000_0000;
const MSIX_PBA_AT: usize = 0x10_5000_0000;
/// The vectors the service uses: the admin one and the pair's.
const VECTORS: u16 = 2;
/// The notification bit that wakes the admin thread.
const ADMIN_BIT: u64 = 1;

// What the admin thread tells the switch thread, and the other way round.
/// The pair's epoch: odd while the queues are not usable, even and new for each pair.
pub static EPOCH: netd::enawire::Epoch = netd::enawire::Epoch::new();
static INFO: [AtomicU32; 5] = [const { AtomicU32::new(0) }; 5];
/// The queue of sending in the device (`ena::llq::Info`): the entry in bytes (0 for a queue in the
/// host's memory), the burst, whether every frame carries its meta descriptor, the offset of the
/// lines in BAR 2.
/// What the service does with the queue in the device: bit 0 the queue is in the device, bit 1
/// the bodies are read from the cells (the rings are pinned), bit 2 the device sums (`net: cost m`).
pub static MODE: AtomicU32 = AtomicU32::new(0);
static LLQ_INFO: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];
/// The reset the switch thread asked for (`netd::enawire::pack_ask`): the epoch of its pair and
/// the reason plus one, 0 for none.
static RESET_ASK: AtomicU64 = AtomicU64::new(0);
/// The link as the admin side knows it (an unknown link counts as up), and the device's hints of
/// the missing transmit completions for the switch thread's watchdog: given, timeout, threshold.
static LINK_UP: AtomicBool = AtomicBool::new(true);
static TX_HINTS: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];
/// No interrupt came although the device has vectors, even after a rebuild: the switch thread
/// looks at the queue every 500 us where it looked every 100 ms (the data path works, by polling).
pub static POLL_FALLBACK: AtomicBool = AtomicBool::new(false);
pub static SWITCH_RAW: AtomicU64 = AtomicU64::new(0);
static ADMIN_RAW: AtomicU64 = AtomicU64::new(0);

/// The counters the switch thread keeps and the admin thread says.
pub struct Stats {
    pub irq: [AtomicU64; 2],
    pub rx_irq: AtomicU64,
    pub rx_timer: AtomicU64,
    pub rx_other: AtomicU64,
    /// Frames of sending counted missing by the watchdog, and the completions that came late.
    pub tx_missing: AtomicU64,
    pub tx_late: AtomicU64,
}
pub static STATS: Stats = Stats {
    irq: [const { AtomicU64::new(0) }; 2],
    rx_irq: AtomicU64::new(0),
    rx_timer: AtomicU64::new(0),
    rx_other: AtomicU64::new(0),
    tx_missing: AtomicU64::new(0),
    tx_late: AtomicU64::new(0),
};

/// What the admin side found of the pair, once it is up.
pub fn io_info() -> Info {
    Info {
        tx_db: INFO[0].load(Ordering::Relaxed),
        rx_db: INFO[1].load(Ordering::Relaxed),
        tx_cq_head_db: INFO[2].load(Ordering::Relaxed),
        rx_cq_head_db: INFO[3].load(Ordering::Relaxed),
        rx_unmask: INFO[4].load(Ordering::Relaxed),
        llq: match LLQ_INFO[0].load(Ordering::Relaxed) {
            0 => None,
            entry => Some(ena::llq::Info {
                config: ena::llq::Config {
                    entry: entry as u16,
                    burst: LLQ_INFO[1].load(Ordering::Relaxed) as u16,
                    meta_every_frame: LLQ_INFO[2].load(Ordering::Relaxed) != 0,
                },
                offset: LLQ_INFO[3].load(Ordering::Relaxed),
            }),
        },
    }
}

/// The switch thread asks the admin side to reset the device with `reason` (the pair out of
/// step, or frames of sending without a completion).
pub fn ask_reset(epoch: u32, reason: u32) {
    RESET_ASK.store(netd::enawire::pack_ask(epoch, reason), Ordering::Release);
    wake_admin();
}

/// Whether the link is up as far as the admin side knows.
pub fn link_up() -> bool {
    LINK_UP.load(Ordering::Relaxed)
}

/// What the device said of the missing transmit completions.
pub fn tx_hints() -> ena::txwd::Hints {
    ena::txwd::Hints {
        given: TX_HINTS[0].load(Ordering::Relaxed) != 0,
        timeout: TX_HINTS[1].load(Ordering::Relaxed) as u16,
        threshold: TX_HINTS[2].load(Ordering::Relaxed) as u16,
    }
}

pub fn wake_admin() {
    let raw = ADMIN_RAW.load(Ordering::Acquire);
    if raw != 0 {
        let channel = Handle::<Channel>::borrowed(rt::abi::Handle(raw));
        let _ = sys::notify(&channel, ADMIN_BIT);
    }
}

fn wake_switch() {
    let raw = SWITCH_RAW.load(Ordering::Acquire);
    if raw != 0 {
        let channel = Handle::<Channel>::borrowed(rt::abi::Handle(raw));
        let _ = sys::notify(&channel, ena_switch::EPOCH_BIT);
    }
}

/// The platform of both sides: BAR 0, the clock, the barriers, the vectors' messages (from
/// the bindings, read once) and the place of the MSI-X capability in the function's page.
#[derive(Clone, Copy)]
pub struct Hw {
    bar: Bar,
    msi: [Option<(u64, u32)>; 2],
    msix_at: Option<usize>,
    /// The window that holds the MSI-X table (BAR 0, or the one init gave over its pages) and
    /// the offset of the table in it.
    table: Bar,
    table_at: u32,
    /// The pending bit array of the vectors: the window that holds it and its offset there.
    pba: Option<(Bar, u32)>,
    /// The window of BAR 2 for the queue of sending in the device, mapped at `LLQ_AT`, when the
    /// row `llq 1` is in `netd.conf` and init gave the window (its length in bytes).
    llq: Option<usize>,
}

/// The clock of the switch's budgets: the counter without the ISB, in nanoseconds.
fn relaxed_ns() -> u64 {
    time::ticks_to_ns(time::now_relaxed())
}

impl Platform for Hw {
    fn table_read32(&self, offset: u32) -> u32 {
        self.table.read32(offset)
    }

    fn table_write32(&self, offset: u32, value: u32) {
        self.table.write32(offset, value);
    }

    fn read32(&self, offset: u32) -> u32 {
        self.bar.read32(offset)
    }

    fn write32(&self, offset: u32, value: u32) {
        self.bar.write32(offset, value);
    }

    fn window_len(&self) -> u64 {
        self.bar.len() as u64
    }

    fn now_ns(&self) -> u64 {
        time::ticks_to_ns(time::now())
    }

    fn wmb(&self) {
        rt::dma::wmb();
    }

    fn rmb(&self) {
        rt::dma::rmb();
    }

    fn log(&self, line: fmt::Arguments<'_>) {
        rt::println!("{line}");
    }

    fn msi(&self, vector: u16) -> Option<(u64, u32)> {
        self.msi.get(usize::from(vector)).copied().flatten()
    }

    fn llq_window(&self) -> Option<ena::llq::Window> {
        // SAFETY: the window `llq` of init is mapped at LLQ_AT for `len` bytes, read and write,
        // write-combined and never executable; the pair's switch thread is its only writer.
        self.llq
            .map(|len| unsafe { ena::llq::Window::new(LLQ_AT, len) })
    }

    fn msix_control(&self, enable: bool, function_mask: bool) {
        let Some(at) = self.msix_at else {
            return;
        };
        // SAFETY: the page of the function is mapped at ECAM_AT, read and write, as device
        // memory (`run`); `at` is the first word of its MSI-X capability, which `pci::msix`
        // found. Memory decoding and bus mastering were turned on by init; INTx stays off.
        unsafe {
            let mut word = rt::mmio::read32(ECAM_AT + at);
            word &= !(::pci::MSIX_ENABLE | ::pci::MSIX_FUNCTION_MASK);
            if enable {
                word |= ::pci::MSIX_ENABLE;
            }
            if function_mask {
                word |= ::pci::MSIX_FUNCTION_MASK;
            }
            rt::mmio::write32(ECAM_AT + at, word);
        }
    }

    fn io_state(&self, up: Option<&Info>) {
        match up {
            Some(info) => {
                for (cell, value) in INFO.iter().zip([
                    info.tx_db,
                    info.rx_db,
                    info.tx_cq_head_db,
                    info.rx_cq_head_db,
                    info.rx_unmask,
                ]) {
                    cell.store(value, Ordering::Relaxed);
                }
                let llq = info.llq.map(|l| {
                    [
                        u32::from(l.config.entry),
                        u32::from(l.config.burst),
                        u32::from(l.config.meta_every_frame),
                        l.offset,
                    ]
                });
                for (cell, value) in LLQ_INFO.iter().zip(llq.unwrap_or([0; 4])) {
                    cell.store(value, Ordering::Relaxed);
                }
                // Odd to even: a new pair.
                EPOCH.up();
            }
            None => EPOCH.down(),
        }
        wake_switch();
    }

    fn io_quiet(&self) -> bool {
        EPOCH.quiet()
    }
}

fn heartbeat(parent: &Handle<Channel>) {
    let _ = sys::send(parent, &proto_init::Method::Heartbeat.header().bytes());
}

/// The messages of the vectors, the place of the capability in the page of the function (when
/// it has one, also for a pair that polls), and where the table and the pending bit array are
/// reached (when the pair uses interrupts).
type MsiPlan = (
    [Option<(u64, u32)>; 2],
    Option<usize>,
    Option<netd::enawire::MsixPlaces>,
);

/// The messages of the vectors from the bindings, and whether the table can be used: the
/// capability must hold both vectors and name pages that a window holds (`bar`, `msix` and
/// `pba` are the lengths of the windows the service has). Where interrupts cannot be set up,
/// one line says why and the service polls.
fn msi_plan(
    irq: &[Option<Handle<Interrupt>>; 2],
    bar: u64,
    msix_len: Option<u64>,
    pba_len: Option<u64>,
) -> MsiPlan {
    let none = ([None, None], None, None);
    // SAFETY: the page of the function is mapped at ECAM_AT as device memory; the offsets the
    // capability list gives are inside it (`pci::msix` stops at 48 capabilities).
    let found = ::pci::msix(|offset| unsafe { rt::mmio::read32(ECAM_AT + offset) });
    let Some(msix) = found else {
        rt::println!("ena: no MSI-X capability: polling");
        return none;
    };
    // The place of the capability lets the driver turn MSI-X off for a pair that polls.
    let none = ([None, None], Some(msix.at), None);
    let places = match netd::enawire::msix_places(&msix, VECTORS, bar, msix_len, pba_len) {
        Ok(places) => places,
        Err(why) => {
            rt::println!(
                "ena: the MSI-X table (BAR {} offset {:#x}) is out of reach: {why}: polling",
                msix.bar,
                msix.offset
            );
            return none;
        }
    };
    let mut messages = [None, None];
    for (v, binding) in irq.iter().enumerate() {
        let Some(binding) = binding else {
            rt::println!("ena: no binding for vector {v}: polling");
            return none;
        };
        match sys::irq_info(binding) {
            Ok(info) if info.lpi => messages[v] = Some((info.msi_address, info.msi_data as u32)),
            _ => {
                rt::println!("ena: the binding of vector {v} is no LPI: polling");
                return none;
            }
        }
    }
    (messages, Some(msix.at), Some(places))
}

/// Waits (at most `MAPPED_LIMIT_NS`, with a heartbeat every `BEAT_NS` on the way) until the ITS has run the
/// commands of each binding's event: `irq_ack` says `WOULD_BLOCK` until it has. A message the
/// device writes before that is lost, so the table is programmed once it is done.
fn wait_mapped(
    irq: &[Option<Handle<Interrupt>>; 2],
    parent: &Handle<Channel>,
    channel: &Handle<Channel>,
    timer: &Handle<Timer>,
) {
    let began = time::ticks_to_ns(time::now());
    let mut beat = began;
    for (v, binding) in irq.iter().enumerate() {
        let Some(binding) = binding else {
            continue;
        };
        let mut waits = 0u32;
        while let Err(abi::Error::WouldBlock) = sys::irq_ack(binding) {
            let now = time::ticks_to_ns(time::now());
            if now - began > MAPPED_LIMIT_NS {
                rt::println!("ena: the mapping of vector {v} is not done after 2 s");
                return;
            }
            waits += 1;
            if now - beat > BEAT_NS {
                beat = now;
                heartbeat(parent);
            }
            let _ = sys::timer_set(timer, now + BRINGUP_TICK_NS);
            let _ = sys::receive(channel);
        }
        if waits > 0 {
            rt::println!("ena: vector {v} mapped after {waits} waits");
        }
    }
}

/// What the function and the bindings say of the vectors once the device is up, for the
/// console: the capability's first word, the table entries and the bindings' LPIs.
fn say_msix(hw: &Hw, irq: &[Option<Handle<Interrupt>>; 2]) {
    let Some(at) = hw.msix_at else {
        return;
    };
    // SAFETY: the page of the function is mapped at ECAM_AT as device memory (`run`); `at` is
    // the MSI-X capability the walk found.
    let head = unsafe { rt::mmio::read32(ECAM_AT + at) };
    // SAFETY: as above; offset 4 is the command word of the function.
    let command = unsafe { rt::mmio::read32(ECAM_AT + 4) };
    rt::println!("ena: msix cap {head:#x} command {command:#x}");
    for v in 0..2u32 {
        let base = hw.table_at + 16 * v;
        let words = [0, 4, 8, 12].map(|o| hw.table.read32(base + o));
        let lpi = irq[v as usize]
            .as_ref()
            .and_then(|b| sys::irq_info(b).ok())
            .map_or((0, 0), |i| (i.lpi_number, i.cpu));
        rt::println!(
            "ena: msix vector {v} {:#x} {:#x} {:#x} {:#x}; lpi {} cpu {}",
            words[0],
            words[1],
            words[2],
            words[3],
            lpi.0,
            lpi.1
        );
    }
}

/// Runs the admin side until the device is up; false when it failed or took too long.
fn bring_up(
    ena: &mut Ena<Hw>,
    parent: &Handle<Channel>,
    channel: &Handle<Channel>,
    timer: &Handle<Timer>,
) -> bool {
    let began = time::ticks_to_ns(time::now());
    let mut beat = began;
    loop {
        let now = time::ticks_to_ns(time::now());
        if now - began > BRINGUP_LIMIT_NS {
            rt::println!("ena: the bring-up took too long");
            return false;
        }
        if now - beat > BEAT_NS {
            beat = now;
            heartbeat(parent);
        }
        match ena.poll() {
            Event::Up => return true,
            Event::Failed(_) => return false,
            Event::Idle => {
                let _ = sys::timer_set(timer, now + BRINGUP_TICK_NS);
                let _ = sys::receive(channel);
            }
            _ => {}
        }
    }
}

struct Admin {
    ena: Ena<Hw>,
    channel: Handle<Channel>,
    timer: Handle<Timer>,
    deadline: u64,
    stats_at: u64,
    stats_count: u32,
    /// The waits at the consumers' rings the last line said, and when the next line may come.
    waits_said: [u32; 3],
    waits_at: u64,
    /// The bindings of the two vectors, which the switch thread owns for the
    /// life of the service: the statistics read the closes of the gate of
    /// LPIs from them.
    bindings: [Option<rt::abi::Handle>; 2],
    /// The device has vectors, and a rebuild for silence was tried (once).
    msi: bool,
    silent_tried: bool,
    /// The probe's deliberate break: after the first start the head of the event queue is
    /// not written back, until the reset it causes.
    #[cfg(feature = "ena-break-aenq")]
    broken: bool,
    /// The probe of a restart (`ena-break-exit`): the uptime at which this instance began.
    #[cfg(feature = "ena-break-exit")]
    born_ns: u64,
}

/// The probe of a restart (`ena-break-exit`): the instance that began before this uptime
/// exits with FAILED once the device is up and the uptime reaches it, so init stops the device
/// and starts the service again; the next instance begins after it and runs on.
#[cfg(feature = "ena-break-exit")]
const BREAK_EXIT_NS: u64 = 40_000_000_000;

impl Admin {
    fn arm(&mut self) {
        let now = time::ticks_to_ns(time::now());
        let tick = if self.ena.is_up() {
            TICK_NS
        } else {
            BRINGUP_TICK_NS
        };
        self.deadline = now + tick;
        let _ = sys::timer_set(&self.timer, self.deadline);
    }

    fn step(&mut self) {
        let asked = RESET_ASK.swap(0, Ordering::AcqRel);
        if asked != 0 {
            // A request for a pair that a reset has replaced since is dropped.
            match netd::enawire::unpack_ask(asked, EPOCH.now()) {
                Some(reason) => {
                    rt::println!("ena: the switch asks for a reset, reason {reason}");
                    self.ena.request_reset(reason);
                }
                None => rt::println!("ena: a request for a reset of an earlier pair is dropped"),
            }
        }
        LINK_UP.store(self.ena.link() != Some(false), Ordering::Relaxed);
        let hints = self.ena.info().tx_hints;
        for (cell, value) in TX_HINTS.iter().zip([
            u32::from(hints.given),
            u32::from(hints.timeout),
            u32::from(hints.threshold),
        ]) {
            cell.store(value, Ordering::Relaxed);
        }
        for _ in 0..STEPS {
            match self.ena.poll() {
                Event::Idle => break,
                Event::Failed(_) => sys::process_exit(FAILED),
                #[cfg(feature = "ena-break-aenq")]
                Event::Up if !self.broken => {
                    self.broken = true;
                    self.ena.hold_event_head(true);
                    rt::println!("ena: break: the event head is held");
                }
                #[cfg(feature = "ena-break-aenq")]
                Event::Resetting(_) => self.ena.hold_event_head(false),
                _ => {}
            }
        }
        #[cfg(feature = "ena-break-exit")]
        {
            let now = time::ticks_to_ns(time::now());
            if self.ena.is_up() && self.born_ns < BREAK_EXIT_NS && now >= BREAK_EXIT_NS {
                rt::println!(
                    "ena: break: the service exits, uptime {} s",
                    now / 1_000_000_000
                );
                sys::process_exit(FAILED);
            }
        }
        self.check_silence();
        self.say_stats();
    }

    /// The device has vectors, has said keep-alives for a while and no interrupt came: the
    /// table is written again once with the sequence of the first fill (masked, rewritten,
    /// unmasked), which makes the hypervisor install the route of the messages again.
    fn check_silence(&mut self) {
        let ka = self.ena.keep_alive();
        netd::wirestats::WIRE.device_dropped([ka.rx_drops, ka.tx_drops]);
        if !self.msi || !self.ena.is_up() {
            return;
        }
        let heard = STATS.irq[0].load(Ordering::Relaxed) + STATS.irq[1].load(Ordering::Relaxed);
        if self.silent_tried {
            // Still silent after the toggle: poll quickly from now on.
            if heard == 0
                && self.ena.keep_alive().count >= 2 * SILENCE_KEEPALIVES
                && !POLL_FALLBACK.swap(true, Ordering::AcqRel)
            {
                rt::println!("ena: still no interrupt: the queue is polled every 500 us");
            }
            return;
        }
        if heard == 0 && self.ena.keep_alive().count >= SILENCE_KEEPALIVES {
            self.silent_tried = true;
            rt::println!(
                "ena: no interrupt after {SILENCE_KEEPALIVES} keep-alives: the table is toggled"
            );
            self.ena.request_msix_toggle();
        }
    }

    /// The counters of the data path, every 10 s for three minutes and then every minute.
    fn say_stats(&mut self) {
        let now = time::ticks_to_ns(time::now());
        // The image of the measurement (the feature `profile`) reports every 10 s for good: a
        // run of it is longer than the three minutes.
        let every = if self.stats_count < 18 || cfg!(feature = "profile") {
            10_000_000_000
        } else {
            60_000_000_000
        };
        if now < self.stats_at + every || !self.ena.is_up() {
            return;
        }
        self.stats_at = now;
        self.stats_count += 1;
        let ka = self.ena.keep_alive();
        let closes = self.bindings.map(|raw| {
            raw.and_then(|raw| sys::irq_info(&Handle::<Interrupt>::borrowed(raw)).ok())
                .map_or(0, |info| info.gate_closes)
        });
        // The pending bits of the vectors: set while an interrupt is held back by a mask.
        if let Some((window, at)) = self.ena.platform().pba {
            rt::println!(
                "ena: pba {:#x} {:#x}",
                window.read32(at),
                window.read32(at + 4)
            );
        }
        rt::println!(
            "ena: stats irq0 {} irq1 {} rx by irq {} timer {} other {} keepalive {} resets {} rx_drops {} rx_overruns {} tx_missing {} tx_late {} resets_miss_tx {} gate_closes {} {}",
            STATS.irq[0].load(Ordering::Relaxed),
            STATS.irq[1].load(Ordering::Relaxed),
            STATS.rx_irq.load(Ordering::Relaxed),
            STATS.rx_timer.load(Ordering::Relaxed),
            STATS.rx_other.load(Ordering::Relaxed),
            ka.count,
            self.ena.resets().count,
            ka.rx_drops,
            ka.rx_overruns,
            STATS.tx_missing.load(Ordering::Relaxed),
            STATS.tx_late.load(Ordering::Relaxed),
            self.ena.resets().by_reason[ena::regs::RESET_MISS_TX_CMPL as usize],
            closes[0],
            closes[1],
        );
        self.say_waits(now);
        #[cfg(feature = "profile")]
        say_cost();
    }

    /// The counts of the consumers' rings, at most once a minute and only when they changed:
    /// frames of the wire a full ring of receiving refused, and the passes that left a frame in
    /// a ring of sending for the next period and for the queue of sending.
    fn say_waits(&mut self, now: u64) {
        let st = &crate::switch::INNER.stats;
        let counts =
            [&st.rx_full, &st.budget_waits, &st.cap_waits].map(|c| c.load(Ordering::Relaxed));
        if now < self.waits_at || counts == self.waits_said {
            return;
        }
        self.waits_said = counts;
        self.waits_at = now + 60_000_000_000;
        let [rx_full, period, queue] = counts;
        rt::println!("net: ring waits rx_full {rx_full} period {period} queue {queue}");
    }

    /// The admin thread's loop: a step on the timer or on a notification, for the life of
    /// the service.
    fn run(mut self) -> ! {
        #[cfg(feature = "timeline")]
        crate::timeline::role(::trace::timeline::ADMIN);
        self.arm();
        loop {
            match sys::receive(&self.channel) {
                Ok(sys::Received::Notification { source, label, .. }) => {
                    #[cfg(feature = "timeline")]
                    crate::timeline::role(::trace::timeline::ADMIN);
                    let timer = source == Source::Timer && label == TIMER_LABEL;
                    if timer && !time::reached(self.deadline) {
                        continue;
                    }
                    self.step();
                    if timer || !self.ena.is_up() {
                        self.arm();
                    }
                }
                Ok(_) => {}
                Err(_) => sys::process_exit(NO_DEVICE),
            }
        }
    }
}

/// Runs the service for the device whose objects the start data holds: the objects `ena` (the
/// admin structures and the queues) and `net` (the buffers), their physical addresses the
/// first two words of the record's own arguments, the windows `bar` (BAR 0) and `ecam` (the
/// page of the function, whose revision byte picks the way registers are read) and the
/// bindings `irq0` and `irq1` of the two vectors. Where the MSI-X table and its pending bit
/// array lie outside BAR 0, the start data holds windows over them (`msix`, `msixpba`).
pub fn run(mut s: rt::startup::Startup, object: Handle<Memory>) -> u64 {
    let Ok(net_object) = s.take::<Memory>("net") else {
        return NO_START_DATA;
    };
    // The window of BAR 2 for the queue in the device and the device of MSI that pins memory to it,
    // when init's table gave them (a record with a prefetchable BAR 2).
    let llq_object = s.take::<Memory>("llq").ok();
    // The windows over the MSI-X table and its pending bit array, when init's table gave them
    // (a function that keeps them outside BAR 0).
    let msix_object = s.take::<Memory>("msix").ok();
    let pba_object = s.take::<Memory>("msixpba").ok();
    // The device of MSI that pins the memory of the consumers' rings for the device: the service
    // keeps a copy with the one right it uses (MANAGE) for as long as it lives.
    let msi_raw = s
        .take::<rt::handle::MsiDevice>("msi")
        .ok()
        .and_then(|d| sys::handle_duplicate(&d, rt::abi::Rights::MANAGE).ok())
        .map_or(0, |d| d.into_raw().0);
    // The time budgets of the switch and the stack (init's table), bound before the threads start.
    let budgets = crate::budgets::Budgets::take(&mut s);
    let args = ServiceArgs::read(s.args()).ok();
    let own = args.map_or(&[][..], |a| a.own);
    let (ena_pa, net_pa) = (word(own, 0), word(own, 8));
    let level = sys::thread_info(&s.thread).map_or(1, |info| info.base);
    // The admin thread's own channel and timer: a step on the timer and on the notifications
    // of the switch.
    let Ok(admin_channel) = sys::channel_create(level) else {
        return NOT_REGISTERED;
    };
    let Ok(admin_notify) = sys::handle_duplicate(&admin_channel, Rights::NOTIFY) else {
        return NOT_REGISTERED;
    };
    ADMIN_RAW.store(admin_notify.raw().0, Ordering::Release);
    let Ok(admin_view) = sys::handle_label(&admin_channel, Rights::RECEIVE, TIMER_LABEL, level)
    else {
        return NOT_REGISTERED;
    };
    let Ok(admin_timer) = sys::timer_create(&admin_view, level) else {
        return NOT_REGISTERED;
    };
    // The service's own channel (the instance's loop serves it) with its timer, and the switch
    // thread's, at the level of the switch (`switch_level`).
    let Ok(channel) = sys::channel_create(level) else {
        return NOT_REGISTERED;
    };
    let Ok(notify) = sys::handle_duplicate(&channel, Rights::NOTIFY) else {
        return NOT_REGISTERED;
    };
    let Ok(view) = sys::handle_label(&channel, Rights::RECEIVE, crate::TIMER_LABEL, level) else {
        return NOT_REGISTERED;
    };
    let Ok(timer) = sys::timer_create(&view, level) else {
        return NOT_REGISTERED;
    };
    let Ok(switch_channel) = sys::channel_create(crate::switch_level(level)) else {
        return NOT_REGISTERED;
    };
    let Ok(wake_switch) = sys::handle_duplicate(&switch_channel, Rights::NOTIFY) else {
        return NOT_REGISTERED;
    };
    // The key of the stack: its first 8 bytes seed the stack, the next 16 are the secret of
    // the choice of ports, and the rest is mixed into the table of destinations. It comes
    // before the registration, so that nothing else reaches the channel meanwhile.
    let Ok(entropy) = rt::service::connect(&s.parent, "entropy") else {
        rt::println!("net: no entropy service in this image; the network stays down");
        rt::println!("{}", crate::seed::GIVES_UP);
        return NO_ENTROPY;
    };
    let mut key = match crate::seed::take(&entropy, &channel, level, (&timer, crate::TIMER_LABEL)) {
        Ok(key) => key,
        Err(failure) => {
            failure.say();
            return NO_ENTROPY;
        }
    };
    drop(entropy);
    let settings = match crate::files::read(&s.parent) {
        Ok(settings) => settings,
        Err(crate::files::Failure::Refused(error)) => {
            rt::println!(
                "net: netd.conf line {}: {}",
                error.line,
                error.reason.text()
            );
            return NO_CONFIG;
        }
        Err(crate::files::Failure::Unreadable(error)) => {
            rt::println!("net: netd.conf unreadable: {error:?}");
            return NO_CONFIG;
        }
    };
    let Ok(mut got) = rt::service::register_with(&s.parent, &channel, Some(&switch_channel)) else {
        return NOT_REGISTERED;
    };
    let (Ok(bar), Ok(ecam)) = (got.take::<Memory>("bar"), got.take::<Memory>("ecam")) else {
        return NO_DEVICE;
    };
    let irq = [
        got.take::<Interrupt>("irq0").ok(),
        got.take::<Interrupt>("irq1").ok(),
    ];
    // The window over BAR 0 has the size of the BAR of the instance (init's table).
    let bar_len = sys::memory_info(&bar).map_or(0, |info| info.size);
    let ena_len = sys::memory_info(&object).map_or(0, |info| info.size);
    let net_len = NET_PAGES as u64 * PAGE;
    let rw = Access::ReadWrite;
    if ena_pa == 0
        || net_pa == 0
        || sys::mem_map(&s.process, &object, 0, ena_len, ENA_AT, rw).is_err()
        || sys::mem_map(&s.process, &net_object, 0, net_len, net_at(0), rw).is_err()
        || bar_len == 0
        || sys::mem_map(&s.process, &bar, 0, bar_len, BAR_AT, rw).is_err()
        || sys::mem_map(&s.process, &ecam, 0, PAGE, ECAM_AT, rw).is_err()
    {
        return NOT_MAPPED;
    }
    // SAFETY: the page of the function is mapped at ECAM_AT as device memory; offset 8 is its
    // revision and class word. Memory decoding and bus mastering were turned on by init when
    // it started this instance.
    let revision = unsafe { rt::mmio::read32(ECAM_AT + 8) } as u8;
    // Each window of the start data, mapped where it lies; None for one the service has not.
    let mapped = |object: &Option<Handle<Memory>>, va: usize| {
        let object = object.as_ref()?;
        let len = sys::memory_info(object).ok()?.size;
        sys::mem_map(&s.process, object, 0, len, va, rw).ok()?;
        Some(len)
    };
    let msix_len = mapped(&msix_object, MSIX_AT);
    let pba_len = mapped(&pba_object, MSIX_PBA_AT);
    let (messages, msix_at, places) = msi_plan(&irq, bar_len, msix_len, pba_len);
    let msi = places.is_some();
    if msi {
        wait_mapped(&irq, &s.parent, &admin_channel, &admin_timer);
    }
    // The window of the queue of sending in the device, when the row asks for it and init gave it.
    let llq = if settings.llq() {
        match llq_object {
            Some(window) => {
                let len = sys::memory_info(&window).map_or(0, |i| i.size);
                if len != 0 && sys::mem_map(&s.process, &window, 0, len, LLQ_AT, rw).is_ok() {
                    Some(len as usize)
                } else {
                    rt::println!("ena: llq off (the window is not mapped)");
                    None
                }
            }
            None => {
                rt::println!("ena: llq off (no window)");
                None
            }
        }
    } else {
        None
    };
    // SAFETY: BAR 0 is mapped at BAR_AT for `bar_len` bytes (the window of init's table).
    let bar = unsafe { Bar::new(BAR_AT, bar_len as usize) };
    let window = |holds: netd::enawire::Holds| match holds {
        netd::enawire::Holds::Bar => bar,
        // SAFETY: `msix_places` names a window only where its length was given to it, and
        // `mapped` gives a length only for a window it mapped at MSIX_AT.
        netd::enawire::Holds::Msix => unsafe { Bar::new(MSIX_AT, msix_len.unwrap_or(0) as usize) },
        // SAFETY: as above, at MSIX_PBA_AT.
        netd::enawire::Holds::Pba => unsafe {
            Bar::new(MSIX_PBA_AT, pba_len.unwrap_or(0) as usize)
        },
    };
    let hw = Hw {
        bar,
        table: places.map_or(bar, |p| window(p.table.0)),
        table_at: places.map_or(0, |p| p.table.1),
        msi: messages,
        msix_at,
        pba: places
            .and_then(|p| p.pba)
            .map(|(holds, at)| (window(holds), at)),
        llq,
    };
    let region = Region {
        va: ENA_AT,
        pa: ena_pa,
        len: ena_len as usize,
    };
    // SAFETY: the object is mapped at ENA_AT for `ena_len` bytes, uncached, and the admin and
    // the switch threads alone use it; the device addresses it at `ena_pa`, as init's reply to
    // the creation of the object says.
    let opened = unsafe { Ena::open(hw, region, revision) };
    let Ok(mut ena) = opened else {
        rt::println!("ena: the object does not fit the driver");
        return NO_DEVICE;
    };
    let bufs = Buffers {
        va: net_at(0),
        pa: net_pa,
        count: (net_len / ena::io::BUFFER_LEN as u64) as u16,
    };
    let table = places.map(|p| p.table.1);
    if ena.set_data_path(bufs, table).is_err() {
        rt::println!("ena: the object of the queues is too small");
        return NO_DEVICE;
    }
    // Large frames (`jumbo 1` with a switch): the device is asked for the MTU of the VPC at the
    // bring-up, and the consumers get the MTU the lease names, up to it.
    if settings.jumbo() {
        ena.set_mtu(ena::io::JUMBO_MTU);
    }
    // The host info names the CPUs of the service; the function's bus, device and function
    // number are not known here (init finds the function), so 0.
    ena.set_host(0, 2);
    rt::println!(
        "ena: pci revision {revision:#x}, objects {ena_pa:#x}+{ena_len:#x} {net_pa:#x}+{net_len:#x}, msi {}",
        if msi { "yes" } else { "no" }
    );
    if !bring_up(&mut ena, &s.parent, &admin_channel, &admin_timer) {
        return NO_DEVICE;
    }
    #[cfg(feature = "ena-break-aenq")]
    {
        ena.hold_event_head(true);
        rt::println!("ena: break: the event head is held");
    }
    // The queue of sending in the device: the device completes the sums of TCP, and the rings of
    // the consumers are pinned so that it reads their cells (told to the consumers at ATTACH).
    let llq_on = ena.io_info().is_some_and(|i| i.llq.is_some());
    let zc = llq_on && settings.zc() && msi_raw != 0;
    let txsum = llq_on && settings.txsum();
    if llq_on {
        crate::switch::INNER.set_llq(if zc { msi_raw } else { 0 }, txsum);
    }
    // One short line, whole in the capture of the console, and again in `net: cost m`.
    MODE.store(
        u32::from(llq_on) | u32::from(zc) << 1 | u32::from(txsum) << 2,
        Ordering::Relaxed,
    );
    rt::println!(
        "net: ena llq {} zc {} txsum {} pinned {}",
        if llq_on { "on" } else { "off" },
        u8::from(settings.zc()),
        u8::from(settings.txsum()),
        if zc { "yes" } else { "no" }
    );
    let mac = ena.info().mac;
    let device_mtu = ena.mtu();
    if settings.jumbo() {
        crate::switch::INNER.set_device_mtu(device_mtu);
        rt::println!("net: ena large frames, the device takes an MTU of {device_mtu}");
    }
    if msi {
        say_msix(&hw, &irq);
    }
    rt::println!(
        "net: ena mac {}, link {}",
        netd::lines::Mac(mac),
        ena.link()
            .map_or("unknown", |up| if up { "up" } else { "down" })
    );

    // One stack instance (the lane of the one queue pair).
    let (cpus, instances, extra) = match plan_instances(&settings, true, level) {
        Ok(plan) => plan,
        Err(code) => return code,
    };
    debug_assert!(instances == 1 && extra.iter().all(Option::is_none));
    let mut first = [0; 8];
    first.copy_from_slice(&key[..8]);
    let random_seed = u64::from_le_bytes(first);
    let mut ports_key = [0; 16];
    ports_key.copy_from_slice(&key[8..24]);
    let demux_key = demux_secret(&ports_key, &key[24..32]);
    let flows_key = demux_secret(&ports_key, b"switch-flows");
    // SAFETY: only this thread reaches TABLES, here once; the pointer is to zeroed memory of
    // the static.
    let tables = unsafe {
        let pointer = (*TABLES.0.get()).as_mut_ptr();
        let channels: [&Handle<Channel>; netd::switchlogic::tables::MAX_INSTANCES] =
            [&channel; netd::switchlogic::tables::MAX_INSTANCES];
        Tables::initialize_at(
            pointer,
            ports_key,
            demux_key,
            (&s.parent, &channels[..instances], &s.process),
            level,
            settings.buffers(),
            cpus,
        );
        &mut *pointer
    };
    posix_random::erase(&mut ports_key);
    posix_random::erase(&mut key);
    let Tables {
        nets,
        storages,
        sessions,
        ..
    } = tables;
    let lane = &crate::switch::INNER.lanes[netd::switchlogic::route::DEFAULT_INSTANCE];
    let mut device = NetDevice::new(RxRing::inner(lane), TxRing::inner(lane), mac);
    // The switch's tables when the file asks for consumers (`switch N`). The sweep timer
    // `make_switch_tables` makes is not used: the thread's own timer serves the sweep.
    let (switch_tables, _sweep_timer) = match crate::make_switch_tables(
        &s.process,
        &switch_channel,
        mac,
        flows_key,
        &settings,
        crate::switch_level(level),
        instances,
    ) {
        Ok(made) => made,
        Err(code) => return code,
    };
    let gate = (settings.consumers() > 0)
        .then(|| {
            sys::handle_duplicate(
                &switch_channel,
                Rights(Rights::NOTIFY.0 | Rights::DUPLICATE.0 | Rights::TRANSFER.0),
            )
            .ok()
        })
        .flatten();
    let (Some(storage0), Some(net0), Some(sessions0)) = (
        storages.iter_mut().next(),
        nets.iter_mut().next(),
        sessions.iter_mut().next(),
    ) else {
        return NOT_STARTED;
    };
    let now = crate::now_ns();
    let mut stack = crate::Stack::new(
        storage0,
        &mut device,
        mac,
        random_seed,
        now,
        settings.address.is_none(),
    );
    if settings.jumbo() {
        stack.request_mtu();
        device.watch_mtu = true;
    }
    announce_static(&mut stack, &settings);
    net0.external = stack.lease.map(|lease| lease.address);
    let (own_addresses, own_count) = stack.addresses();
    device.set_addresses(&own_addresses[..own_count]);
    netd::published::ADDRESS.publish(crate::stack::record_of(stack.lease).as_ref());
    crate::switch::INNER.lanes[0].set_stack_channel(notify.raw().0);

    // The switch thread: the wire over the pair, whose first epoch is odd (down) until the
    // admin side's `Up` of this bring-up has been seen (it was: the epoch is even already).
    let mut wire = Wire::new(hw, region, bufs);
    if settings.jumbo() {
        wire.set_frame_max(device_mtu as usize + 14);
    }
    // The consumers' side is the routed layer over the wire (`netd::routed`); the tables'
    // port bytes are the stack's to read (`turn_wanted`).
    let routed = switch_tables.map(|tables| {
        crate::switch::INNER.set_ports_base(tables.ports_ptr() as usize);
        let mut routed = netd::routed::Routed::new(tables, rt::time::now_relaxed, relaxed_ns);
        #[cfg(feature = "timeline-tail")]
        {
            routed.packet = |header, len, rx| {
                if let Some(key) = ::trace::timeline::http_key(header, len, rx) {
                    let id = if rx {
                        ::trace::P_N_RX
                    } else {
                        ::trace::P_N_TX_SUBMIT
                    };
                    crate::timeline::point(0, rt::time::now(), id, key);
                }
            };
        }
        routed.set_share(budgets.consumer_share_ns());
        routed.set_offload(txsum);
        routed.queue_padding = zc && settings.zcpad == Some(true);
        routed.pair_bells = settings.pairbells == Some(true);
        if settings.jumbo() {
            routed.set_jumbo();
        }
        routed
    });
    let bindings = [0, 1].map(|v: usize| irq[v].as_ref().map(Handle::raw));
    let Some(switch) = EnaSwitch::new(
        wire,
        switch_channel,
        irq,
        msi,
        crate::switch_level(level),
        routed,
    ) else {
        return NOT_STARTED;
    };
    let Ok(switch_thread) = ena_switch::start(
        switch,
        &s.process,
        crate::switch_level(level),
        &wake_switch,
        budgets.switch(),
    ) else {
        return NOT_STARTED;
    };
    let mut driver0 = Driver::new(
        Instance::new(lane, device, stack, net0),
        0,
        notify,
        timer,
        view,
        mac,
        netd::books::AddressSync::new(),
        crate::consumers::Side::new(settings.consumers(), gate, crate::consumers::GATE_PRIORITY),
        #[cfg(any(feature = "trace", feature = "switch-stamps"))]
        crate::kdump::KernelDump::new(None),
    );
    driver0.cpus = cpus;
    driver0.instances = instances;
    driver0.routed = settings.consumers() > 0;
    driver0.switch = Some((switch_thread, wake_switch));
    let mut free_slots = DRIVERS.fill().iter_mut();
    let driver = free_slots.next().expect("a slot").write(driver0);
    let mut launch = Some(instance::Launch {
        driver,
        channel: &channel,
        config: Some(Config {
            issued: 0,
            heartbeat: Some(Heartbeat {
                to: &s.parent,
                period_ns: args.map_or(0, |a| a.period_ns),
                priority: level,
            }),
        }),
        sessions: sessions0,
        entry: instance_entry,
    });
    let launch = launch.as_mut().expect("made");
    let budget = budgets.stack_on(netd::home::cpu_of(cpus, 0));
    if instance::start(launch, &s.process, level, 0, None, budget).is_err() {
        return NOT_STARTED;
    }
    // The root for the loaders goes to the process service from a thread of its own.
    crate::roots::start(&s.process, &s.parent, &channel, level);
    // The first thread is the admin thread from here on.
    let admin = Admin {
        ena,
        msi,
        silent_tried: false,
        channel: admin_channel,
        timer: admin_timer,
        deadline: 0,
        stats_at: time::ticks_to_ns(time::now()),
        stats_count: 0,
        waits_said: [0; 3],
        waits_at: 0,
        bindings,
        #[cfg(feature = "ena-break-aenq")]
        broken: true,
        #[cfg(feature = "ena-break-exit")]
        born_ns: time::ticks_to_ns(time::now()),
    };
    // The memory the threads use lives as long as this one, which never returns.
    let _keep = (object, net_object, bar, ecam, admin_view, admin_notify);
    admin.run()
}

/// The totals of the counters of the time of the two threads and of the passes of the switch, in
/// records of at most 63 bytes (the image of the measurement, the feature `profile`): the frames
/// of the wire, the passes of the switch with their ticks and the longest, the ticks the switch
/// thread and the stack thread have run and spent in the kernel. A reader subtracts the totals of
/// two records; `hz` is the counter's frequency.
#[cfg(feature = "profile")]
fn say_cost() {
    use netd::profile::{self, Counter};
    let now = profile::snapshot();
    let at = |c: Counter| now.counters[c as usize];
    // Each line is one write of the console (at most 63 bytes, the numbers of 12 digits at the
    // most for a run of hours): `f` the counter's frequency and the frames the wire took and
    // sent, `s` the passes of the switch, their ticks and the longest, `ts` and `tk` the ticks
    // the switch thread and the stack thread ran and spent in the kernel.
    rt::println!(
        "net: cost f {} {} {}",
        time::frequency(),
        at(Counter::EnaRx),
        at(Counter::EnaTx)
    );
    // `d`: frames the wire dropped on the way in and on the way out, frames of several buffers
    // each way (large frames), and frames the interface of a consumer did not take.
    rt::println!(
        "net: cost d {} {} {} {}",
        at(Counter::EnaRxDropped),
        at(Counter::EnaTxDropped),
        at(Counter::EnaRxBig),
        at(Counter::EnaTxBig)
    );
    // `r`: the entries of the rings of the consumers the switch refused.
    rt::println!("{}", netd::profile::RefusedLine(at(Counter::EnaRefused)));
    // `m`: the mode of the queue of sending: in the device, bodies from the cells, sums by the
    // device (1 or 0 each; the console of the measurement keeps this line whole every 10 s).
    let mode = MODE.load(Ordering::Relaxed);
    rt::println!(
        "net: cost m {} {} {}",
        mode & 1,
        mode >> 1 & 1,
        mode >> 2 & 1
    );
    // `o`: the overruns of the budget of the switch thread since it started.
    rt::println!("net: cost o {}", crate::ena_switch::overruns().unwrap_or(0));
    rt::println!(
        "net: cost a {} {} {}",
        at(Counter::Acks),
        at(Counter::AckTicks),
        at(Counter::SettleTicks)
    );
    rt::println!(
        "net: cost w {} {} {}",
        at(Counter::WakeTimer),
        at(Counter::WakeIrq),
        at(Counter::PollBegun)
    );
    // `p`: the passes of the switch and, of them, the ones that said another follows at once
    // because frames of the wire wait, frames of consumers are left, or a ring of the stack or a
    // command is not empty; `q`: because a consumer's last look found a frame, and because only
    // the doorbells showed work (`routed::More`).
    rt::println!(
        "net: cost p {} {} {} {}",
        at(Counter::StepSwitch),
        at(Counter::MoreRx),
        at(Counter::MoreConsumers),
        at(Counter::MoreRings)
    );
    rt::println!(
        "net: cost q {} {}",
        at(Counter::MoreIdle),
        at(Counter::MoreBells)
    );
    rt::println!(
        "net: cost e {} {} {}",
        at(Counter::EmptyPass),
        at(Counter::EmptyIdle),
        at(Counter::QueuedPad)
    );
    rt::println!(
        "net: cost b {} {} {}",
        at(Counter::EndRxBell),
        at(Counter::EndTxBell),
        at(Counter::ConsumerWake)
    );
    rt::println!("net: cost bb {}", at(Counter::BothBells));
    // The time of the switch thread is read now: the stack thread's snapshot of it is old.
    // The values the stack thread leaves in its snapshots are as old as its last one, and under
    // load that thread hardly runs: `net: cost ts` once gave 0.59 us an answer for a true 1.80.
    let raw = ena_switch::thread_raw();
    if raw != 0
        && let Ok((ran, system)) = sys::thread_times(&Handle::<rt::handle::Thread>::borrowed(
            rt::abi::Handle(raw),
        ))
    {
        profile::store(Counter::SwitchRan, ran);
        profile::store(Counter::SwitchSys, system);
    }
    let now = profile::snapshot();
    let at = |c: Counter| now.counters[c as usize];
    rt::println!(
        "net: cost ts {} {}",
        at(Counter::SwitchRan),
        at(Counter::SwitchSys)
    );
    rt::println!(
        "net: cost tk {} {}",
        at(Counter::StackRan),
        at(Counter::StackSys)
    );
    profile::take_maxima();
    ena_switch::say_peak();
}
