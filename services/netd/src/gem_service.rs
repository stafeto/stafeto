// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The network service with the Ethernet controller of the RP1 of the Raspberry Pi 5 (the start
//! data holds the objects `gemring` and `net`): the third kind of device after Virtio and the
//! ENA, with the whole of the service over it, one stack instance and one queue pair, woken by the
//! controller's interrupt (stafeto#1230, steps 3 and 4).
//!
//! Two threads besides the stack's. The switch thread (`gem_switch.rs`) owns the rings and the
//! doorbell and works on each interrupt. The first thread beats for init, reads the
//! PHY's link once a second (a change of speed or duplex goes into the controller's
//! configuration) and says the counters of the data path and of the controller every 5 seconds
//! while the link is up.
//!
//! The `rp1` service has brought the PHY up (reset, delays) before init starts this one (the
//! record waits for its READY). A link that is down does not stop the service: the controller is
//! brought up for 1000 full, the network comes when the link does, and until then the switch
//! thread sleeps. The controller's
//! receiving and sending are off until the rings are complete, and the inbound window of the PCIe
//! bridge opens right before they are enabled (`gem::up`). The window covers all of RAM while it
//! is open (step 6 narrows it).

use crate::device::{NetDevice, RxRing, TxRing};
use crate::dma::net_at;
use crate::gem_switch::{self, GemSwitch};
use crate::instance::{self, Instance};
use crate::{
    DRIVERS, Driver, NO_CONFIG, NO_DEVICE, NO_ENTROPY, NO_START_DATA, NOT_MAPPED, NOT_REGISTERED,
    NOT_STARTED, TABLES, Tables, announce_static, demux_secret, instance_entry, plan_instances,
    word,
};
use abi::{Access, Rights};
use core::sync::atomic::{AtomicU64, Ordering};
use gem::inbound::Window;
use gem::phy::{self, Duplex, Link};
use gem::ring::{BUFFER_LEN, Layout, Rings};
use gem::up::{self, Setup, Speed};
use gem_hw::{BridgeRegs, HwMem, Regs};
use netd::gemwatch::{Rx, RxSeen, RxWatch};
use netd::ring::{NET_PAGES, RX_AHEAD};
use proto_init::ServiceArgs;
use rt::handle::{Channel, Interrupt, Memory};
use rt::service::{Config, Heartbeat};
use rt::{Handle, sys, time};

/// Where the service maps what init gives it (`dma.rs` keeps the rest free).
const RING_AT: usize = 0x10_0000_0000;
const GEM_AT: usize = 0x10_1000_0000;
const GEM_LEN: usize = 0x4000;
const BRIDGE_AT: usize = 0x10_2000_0000;
const BRIDGE_LEN: usize = 0x1000;
const MSIX_AT: usize = 0x10_3000_0000;
const MSIX_LEN: usize = 0x1000;
const PAGE: u64 = 4096;
const TIMER_LABEL: u64 = 1;
/// What the controller adds to a physical address: the bridge's inbound window.
const DMA_OFFSET: u64 = 0x10_0000_0000;
const PHY: u32 = 1;
/// The clock of the controller's management port (`clk_sys`).
const PCLK_HZ: u32 = 200_000_000;
/// The beat for init, the look at the link, the counters.
const TICK_NS: u64 = 250_000_000;
const LINK_EVERY: u64 = 4;
const STATS_EVERY: u64 = 20;
/// The speed the controller is brought up for while the link is down.
const DOWN_SPEED: Speed = Speed {
    mbit: 1000,
    duplex: Duplex::Full,
};
/// The ticks an instance of `probe-gem-cycle` lives before it ends.
const CYCLE_TICKS: u64 = 24;

fn heartbeat(parent: &Handle<Channel>) {
    let _ = sys::send(parent, &proto_init::Method::Heartbeat.header().bytes());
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

fn speed_of(link: Link) -> Option<Speed> {
    match link {
        Link::Down => None,
        Link::Up { mbit, duplex } => Some(Speed { mbit, duplex }),
    }
}

fn say_link(link: Link) {
    match link {
        Link::Down => rt::println!("net: gem link down"),
        Link::Up { mbit, duplex } => rt::println!(
            "net: gem link up {mbit} {}",
            if duplex == Duplex::Full {
                "full"
            } else {
                "half"
            }
        ),
    }
}

/// The controller's counters added up since the start (the registers clear on read).
#[derive(Default)]
struct Totals {
    tx: u64,
    rx: u64,
    errors: [u64; 14],
}

pub fn run(mut s: rt::startup::Startup, ring_object: Handle<Memory>) -> u64 {
    let Ok(net_object) = s.take::<Memory>("net") else {
        return NO_START_DATA;
    };
    let budgets = crate::budgets::Budgets::take(&mut s);
    let args = ServiceArgs::read(s.args()).ok();
    let own = args.map_or(&[][..], |a| a.own);
    let (ring_pa, net_pa) = (word(own, 0), word(own, 8));
    let mut mac = [0u8; 6];
    if own.len() >= 22 {
        mac.copy_from_slice(&own[16..22]);
    }
    let level = sys::thread_info(&s.thread).map_or(1, |info| info.base);
    let Ok(beat_channel) = sys::channel_create(level) else {
        return NOT_REGISTERED;
    };
    let Ok(beat_view) = sys::handle_label(&beat_channel, Rights::RECEIVE, TIMER_LABEL, level)
    else {
        return NOT_REGISTERED;
    };
    let Ok(beat_timer) = sys::timer_create(&beat_view, level) else {
        return NOT_REGISTERED;
    };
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
    // The key of the stack comes before the registration, as for the other kinds.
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
    let mut settings = match crate::files::read(&s.parent) {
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
    // The switch has no consumers on this kind of device yet: the network stays up without them.
    if let Some(asked) = settings.drop_switch() {
        rt::println!("net: gem has no consumers of the switch yet: `switch {asked}` is not taken");
    }
    // The second channel is the switch thread's: init binds the controller's line through it.
    let registered = rt::service::register_with(&s.parent, &channel, Some(&switch_channel));
    let mut got = match registered {
        Ok(got) => got,
        Err(error) => {
            rt::println!("net: gem: init refused the registration: {error:?}");
            return NOT_REGISTERED;
        }
    };
    let (Ok(gem_window), Ok(bridge_window), Ok(msix_window)) = (
        got.take::<Memory>("gem"),
        got.take::<Memory>("bridge"),
        got.take::<Memory>("msix"),
    ) else {
        return NO_DEVICE;
    };
    let irq = got.take::<Interrupt>("irq").ok();
    let ring_len = sys::memory_info(&ring_object).map_or(0, |info| info.size);
    let net_len = NET_PAGES as u64 * PAGE;
    let rw = Access::ReadWrite;
    if ring_pa == 0
        || net_pa == 0
        || ring_len < gem::ring::OBJECT_BYTES as u64
        || sys::mem_map(&s.process, &ring_object, 0, ring_len, RING_AT, rw).is_err()
        || sys::mem_map(&s.process, &net_object, 0, net_len, net_at(0), rw).is_err()
        || sys::mem_map(&s.process, &gem_window, 0, GEM_LEN as u64, GEM_AT, rw).is_err()
        || sys::mem_map(&s.process, &msix_window, 0, MSIX_LEN as u64, MSIX_AT, rw).is_err()
        || sys::mem_map(
            &s.process,
            &bridge_window,
            0,
            BRIDGE_LEN as u64,
            BRIDGE_AT,
            rw,
        )
        .is_err()
    {
        return NOT_MAPPED;
    }
    // SAFETY (the three): the window `gem` is mapped at GEM_AT for GEM_LEN bytes as device
    // memory; each thread has a view of its own (reads and the writes of its own registers).
    let mut regs = unsafe { Regs::new(GEM_AT, GEM_LEN) };
    let switch_regs = unsafe { Regs::new(GEM_AT, GEM_LEN) };
    let mut watch_regs = unsafe { Regs::new(GEM_AT, GEM_LEN) };
    // SAFETY: the window `msix` is mapped at MSIX_AT for MSIX_LEN bytes as device memory.
    let msix_regs = unsafe { Regs::new(MSIX_AT, MSIX_LEN) };
    // SAFETY: the window `bridge` is mapped at BRIDGE_AT for BRIDGE_LEN bytes, from offset 0x4000
    // of the bridge's block, as device memory.
    let bridge = unsafe { BridgeRegs::new(BRIDGE_AT, BRIDGE_LEN) };
    // SAFETY: `gemring` is mapped at RING_AT (uncached) and `net` at net_at(0) (cached), both
    // read and write, and the process keeps them until it ends.
    let mut mem = unsafe { HwMem::new(RING_AT, net_at(0)) };
    let switch_mem = unsafe { HwMem::new(RING_AT, net_at(0)) };

    // Before the first register of the RP1: the service `rp1` may have failed, and the wait for
    // it ends at its deadline all the same.
    if let Err(why) = gem::inbound::reachable(&bridge) {
        rt::println!("net: gem: the RP1 is out of reach ({why:?}), the network stays down");
        return NO_DEVICE;
    }
    rt::println!("net: gem ring {ring_pa:#x} net {net_pa:#x}");
    let id = gem::Bus::read(&regs, gem::MODULE_ID);
    gem::mdio_enable(&mut regs, PCLK_HZ);
    let link = read_link(&mut regs);
    say_link(link);
    gem_switch::LINK_UP.store(link != Link::Down, Ordering::Relaxed);
    let layout = Layout {
        ring: ring_pa + DMA_OFFSET,
        net: net_pa + DMA_OFFSET,
    };
    let Ok(mut rings) = Rings::new(layout) else {
        rt::println!("net: gem: the rings do not fit the controller");
        return NO_DEVICE;
    };
    // A tree with no address (zeros from init): a local one for this boot, from the key of
    // the stack by a function of it, as the address goes out on the wire.
    if mac == [0; 6] {
        let mut secret = [0; 16];
        secret.copy_from_slice(&key[8..24]);
        mac = netd::lines::local_mac(demux_secret(&secret, b"ethernet-address"));
        posix_random::erase(&mut secret);
        rt::println!("net: gem: no Ethernet address, a local one is made for this boot");
    }
    let mut window = Window::new(bridge);
    let setup = Setup {
        mac,
        speed: speed_of(link).unwrap_or(DOWN_SPEED),
    };
    let up = match up::bring_up(&mut regs, &mut mem, &mut window, &mut rings, &setup, 0..256) {
        Ok(up) => up,
        Err(error) => {
            rt::println!("net: gem bring-up failed: {error:?}");
            return NO_DEVICE;
        }
    };
    rt::println!(
        "net: gem {id:#010x} up, window open, {} bytes of buffer",
        BUFFER_LEN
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
    let flows_key = demux_secret(&ports_key, b"switch-flows");
    let demux_key = demux_secret(&ports_key, &key[24..32]);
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
    // No consumers and one instance: no table is made.
    let (_, _sweep_timer) = match crate::make_switch_tables(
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
    announce_static(&mut stack, &settings);
    net0.external = stack.lease.map(|lease| lease.address);
    let (own_addresses, own_count) = stack.addresses();
    device.set_addresses(&own_addresses[..own_count]);
    netd::published::ADDRESS.publish(crate::stack::record_of(stack.lease).as_ref());
    crate::switch::INNER.lanes[0].set_stack_channel(notify.raw().0);

    let wire = netd::gemwire::GemWire::new(rings, net_at(0));
    let Some(switch) = GemSwitch::new(
        wire,
        switch_mem,
        switch_regs,
        msix_regs,
        up,
        irq,
        switch_channel,
        crate::switch_level(level),
    ) else {
        return NOT_STARTED;
    };
    let Ok(_switch_thread) = gem_switch::start(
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
        crate::consumers::Side::new(settings.consumers(), None, crate::consumers::GATE_PRIORITY),
        #[cfg(any(feature = "trace", feature = "switch-stamps"))]
        crate::kdump::KernelDump::new(None),
    );
    driver0.cpus = cpus;
    driver0.instances = instances;
    driver0.routed = false;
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
    crate::roots::start(&s.process, &s.parent, &channel, level);

    // The first thread from here on: the beat, the link, the counters.
    let _keep = (
        ring_object,
        net_object,
        gem_window,
        bridge_window,
        msix_window,
        window,
        beat_view,
    );
    let mut shown = link;
    let mut totals = Totals::default();
    let mut tick = 0u64;
    let mut watch = RxWatch::default();
    // The frames taken and the restarts made, as the look before found them.
    let (mut taken_before, mut restarts_before) = (0, 0);
    let mut status = (0, 0);
    loop {
        let deadline = time::ticks_to_ns(time::now()) + TICK_NS;
        let _ = sys::timer_set(&beat_timer, deadline);
        let _ = sys::receive(&beat_channel);
        tick += 1;
        heartbeat(&s.parent);
        if tick.is_multiple_of(LINK_EVERY) {
            let now = read_link(&mut watch_regs);
            if now != shown {
                shown = now;
                say_link(now);
                if let Some(speed) = speed_of(now) {
                    up::set_speed(&mut watch_regs, speed);
                }
                gem_switch::LINK_UP.store(now != Link::Down, Ordering::Release);
                // The switch thread arms its timer again, or sees that it need not.
                let _ = sys::notify(&wake_switch, 1);
            }
            // Read before the counters of the controller: a frame that comes between the two
            // reads is counted as arrived in this look and as taken in the next.
            let load = |cell: &AtomicU64| cell.load(Ordering::Relaxed);
            let taken = load(&gem_switch::WIRE[0]) + load(&gem_switch::WIRE[2]);
            // The registers of the statistics clear on read: this is their one reader.
            let mut arrived = 0;
            if shown != Link::Down {
                let st = up::stats(&mut watch_regs);
                totals.tx += u64::from(st.tx_frames);
                totals.rx += u64::from(st.rx_frames);
                for (sum, add) in totals.errors.iter_mut().zip(st.errors) {
                    *sum += u64::from(add);
                }
                status = (st.txsr, st.rxsr);
                // Frames received, and those refused for want of a buffer or overrun.
                arrived =
                    u64::from(st.rx_frames) + u64::from(st.errors[12]) + u64::from(st.errors[13]);
            }
            let restarts =
                gem_switch::FAULTS.iter().map(load).sum::<u64>() + load(&gem_switch::SILENCES);
            let at = time::ticks_to_ns(time::now());
            if restarts != restarts_before {
                watch.restarted(at);
            }
            let verdict = watch.look(
                at,
                RxSeen {
                    link_up: shown != Link::Down,
                    arrived,
                    taken: taken - taken_before,
                    room: lane.rx_ready.len() < RX_AHEAD,
                    can_ask: netd::published::ADDRESS
                        .read()
                        .1
                        .is_some_and(|r| r.gateway.is_some()),
                },
            );
            (taken_before, restarts_before) = (taken, restarts);
            match verdict {
                Rx::Fine => {}
                Rx::Ask => {
                    netd::gemwatch::ASK_PEER.store(true, Ordering::Release);
                    lane.wake_stack(crate::TX);
                }
                Rx::Stuck => {
                    gem_switch::RX_STUCK.store(true, Ordering::Release);
                    let _ = sys::notify(&wake_switch, 1);
                }
                Rx::Silent(seconds) => {
                    gem_switch::RX_SILENT.store(seconds.max(1), Ordering::Release);
                    let _ = sys::notify(&wake_switch, 1);
                }
            }
        }
        if cfg!(feature = "probe-gem-cycle")
            && tick >= CYCLE_TICKS
            && gem_switch::WIRE[0].load(Ordering::Relaxed) >= 20
        {
            rt::println!("net: gem probe: ending under load");
            return crate::CYCLED;
        }
        if tick.is_multiple_of(STATS_EVERY) && shown != Link::Down {
            let errors: u64 = totals.errors.iter().sum();
            rt::println!(
                "net: gem controller tx {} rx {} errors {errors}, txsr {:#x} rxsr {:#x}",
                totals.tx,
                totals.rx,
                status.0,
                status.1
            );
            let w = |i: usize| gem_switch::WIRE[i].load(Ordering::Relaxed);
            rt::println!(
                "net: gem wire rx {} tx {} rx-dropped {} tx-dropped {} tx-failed {} doubles {}",
                w(0),
                w(1),
                w(2),
                w(3),
                w(4),
                w(5)
            );
            let k = |i: usize| gem_switch::WAKES[i].load(Ordering::Relaxed);
            let f = |i: usize| gem_switch::FAULTS[i].load(Ordering::Relaxed);
            rt::println!(
                "net: gem faults bus {} send {} stall {} kicks {}",
                f(0),
                f(1),
                f(2),
                gem_switch::KICKS.load(Ordering::Relaxed)
            );
            rt::println!(
                "net: gem receive stuck {} silence {} asked {} answered {}",
                f(3),
                gem_switch::SILENCES.load(Ordering::Relaxed),
                watch.asks,
                watch.answers
            );
            rt::println!(
                "net: gem mode {} irq {} spurious {} timer {} missed {} wakes {} busy-us {}",
                if gem_switch::POLLED.load(Ordering::Relaxed) {
                    "polled"
                } else {
                    "irq"
                },
                k(gem_switch::IRQS),
                k(gem_switch::SPURIOUS),
                k(gem_switch::TIMERS),
                k(gem_switch::MISSED),
                k(gem_switch::ALL),
                k(gem_switch::BUSY_US)
            );
            for (name, value) in up::ERROR_NAMES.iter().zip(totals.errors) {
                if value != 0 {
                    rt::println!("net: gem error counter {name} {value}");
                }
            }
        }
    }
}
