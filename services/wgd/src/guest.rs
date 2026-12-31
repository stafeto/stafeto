// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use abi::{Access, Error, MESSAGE_MAX, Policy, Rights};
use core::sync::atomic::{AtomicU32, Ordering};
use proto_net::switch as sw;
use proto_wire::{Status, Writer, long};
use rt::handle::{Budget, Channel, Memory, Resource};
use rt::wait::{Waited, Waiter};
use rt::{Handle, sys};
use wgd::Tunnel;
use zeroize::Zeroizing;

#[cfg(feature = "session-probe")]
#[path = "session_probe.rs"]
mod session_probe;

rt::entry!(main);

#[cfg(feature = "flood-probe")]
#[path = "flood.rs"]
mod flood;

#[cfg(feature = "idle-probe")]
#[path = "idle.rs"]
mod idle;

const RING: usize = 0x10_0000_0000;
const CONFIG: usize = proto_init::VPN_ADDRESS;
/// The rings shared with the network service. The sending ring holds a burst that arrives while
/// the service is away for one of its periods (`break-wgd-tx-ring-64`: too short for that).
const L: sw::Layout = sw::Layout {
    rx_slots: 256,
    tx_slots: if cfg!(feature = "break-wgd-tx-ring-64") {
        64
    } else {
        256
    },
};
/// The shortest time between two lines about the sending ring.
const RING_LINE_NS: u64 = 60_000_000_000;
const LEVEL: u8 = levels::WGD_MAIN.level;

fn main(_: u64) -> u64 {
    match run() {
        Ok(()) => 0,
        Err(e) => {
            rt::println!("wgd: stopped at {e}");
            #[cfg(feature = "boot-peers")]
            if e == "NO_ENTROPY" {
                return 2;
            }
            1
        }
    }
}

type Result<T> = core::result::Result<T, &'static str>;

fn run() -> Result<()> {
    let mut start = rt::startup().map_err(|_| "startup")?;
    if let Ok(console) = start.take::<Resource>("console") {
        rt::console::set(console);
    }
    let data = start.take::<Budget>("data").map_err(|_| "data budget")?;
    let shake = start
        .take::<Budget>("shake")
        .map_err(|_| "handshake budget")?;
    #[cfg(feature = "boot-peers")]
    let generation = {
        let args = proto_init::ServiceArgs::read(start.args()).map_err(|_| "startup args")?;
        u64::from(args.instance) + 1
    };
    #[cfg(not(feature = "boot-peers"))]
    let snapshot = start
        .take::<Memory>(proto_init::VPN_CONFIG)
        .map_err(|_| "snapshot")?;
    let channel = sys::channel_create(LEVEL).map_err(|_| "channel")?;
    let wait = Waiter::new(&channel, 0, LEVEL).map_err(|_| "timer")?;
    // The user data may still be on its way from the metadata service: nothing is attached, no
    // key is drawn and nothing answers until the snapshot is ready.
    #[cfg(feature = "boot-peers")]
    rt::println!("wgd: build {}", wgd::build_name());
    #[cfg(feature = "boot-peers")]
    snapshot_ready(&channel, &wait);
    // The server key of the boot, from init's key page: the same bytes for every instance of
    // the boot (the TPM's, or the first instance's draw).
    #[cfg(feature = "boot-peers")]
    let private = server_key(&start.parent)?;
    // SAFETY: the window is this process's own; init maps the key page into every instance and
    // this image has no use for it.
    #[cfg(not(feature = "boot-peers"))]
    let _ = unsafe {
        sys::mem_unmap(
            &start.process,
            proto_init::VPN_KEY_ADDRESS,
            proto_init::VPN_PAGE as u64,
        )
    };
    let seed = entropy(&start.parent)?;
    let net = rt::service::connect(&start.parent, "net").map_err(|_| "network")?;
    let object = sys::mem_create(L.total() as u64).map_err(|_| "ring")?;
    sys::mem_map(
        &start.process,
        &object,
        0,
        L.total() as u64,
        RING,
        Access::ReadWrite,
    )
    .map_err(|_| "map ring")?;
    let (attached, gate) = attach(&net, &object, &channel, &wait)?;
    let cfg = attached.config;
    let gateway = cfg.gateway.ok_or("gateway")?;
    if attached.block_count != 512 || attached.mtu != 1500 {
        return Err("interface");
    }
    #[cfg(feature = "boot-peers")]
    const SNAPSHOT: usize = proto_init::VPN_PUBLIC;
    #[cfg(not(feature = "boot-peers"))]
    const SNAPSHOT: usize = proto_init::VPN_PAGE;
    let size = SNAPSHOT as u64;
    #[cfg(not(feature = "boot-peers"))]
    sys::mem_map(&start.process, &snapshot, 0, size, CONFIG, Access::Read)
        .map_err(|_| "map snapshot")?;
    // SAFETY: the page has no live borrowers. The kernel must reject write access.
    if unsafe { sys::mem_protect(&start.process, CONFIG, size, Access::ReadWrite) }
        != Err(Error::AccessDenied)
    {
        return Err("writable snapshot");
    }
    rt::println!("wgd: snapshot write refused");
    // SAFETY: init handed over a private read-only page, valid until unmap.
    let page = unsafe { &*(CONFIG as *const [u8; SNAPSHOT]) };
    #[cfg(not(feature = "boot-peers"))]
    let file = proto_init::vpn_payload(page).map_err(|_| "snapshot length")?;
    #[cfg(not(feature = "boot-peers"))]
    let mut tunnel = Tunnel::new(
        file,
        *seed,
        cfg.address,
        cfg.mac,
        attached.block_first.try_into().map_err(|_| "block")?,
    )
    .ok_or("configuration")?;
    #[cfg(feature = "boot-peers")]
    let mut tunnel = {
        let file = proto_init::public_data(page).map_err(|_| "snapshot length")?;
        if let Some(refusal) = Tunnel::refusal(file, cfg.address, &private) {
            // No restart would change the answer: say it once and stay idle, with no key and
            // no seed.
            rt::println!("vpn: {refusal}");
            drop(private);
            drop(seed);
            unmap_key(&start.process)?;
            loop {
                let wake = rt::time::ticks_to_ns(rt::time::now()) + 1_000_000_000;
                let _ = wait.receive_until(&channel, wake);
            }
        }
        let tunnel = Tunnel::from_boot(
            file,
            &private,
            *seed,
            cfg.address,
            cfg.prefix.try_into().map_err(|_| "prefix")?,
            cfg.mac,
            attached.block_first.try_into().map_err(|_| "block")?,
        )
        .ok_or("configuration")?;
        drop(private);
        tunnel
    };
    // The key page is not needed any more: init holds the key for a restart, and this process
    // keeps only what the tunnel holds.
    #[cfg(feature = "boot-peers")]
    unmap_key(&start.process)?;
    // SAFETY: Tunnel owns its state and holds no references into the page.
    unsafe { sys::mem_unmap(&start.process, CONFIG, size) }.map_err(|_| "unmap snapshot")?;
    #[cfg(not(feature = "boot-peers"))]
    drop(snapshot);
    drop(seed);
    let mut ring = Ring {
        tail: 0,
        fill: L.rx_slots,
        head: 0,
        gate,
        refused: 0,
        most: 0,
    };
    // What the last line about the sending ring said, and when the next may come.
    let mut said = (0, 0);
    let mut say_at = 0;
    for i in 0..L.rx_slots {
        store(L.fill_entry(i), i);
    }
    store(sw::FILL_HEAD, L.rx_slots);
    #[cfg(feature = "port-probe")]
    if generation == 1 {
        // Give the host time to prepare the first initiation before JOIN.
        rt::println!("wgd: prepare {}", wgd::public_text(&tunnel.public_key()));
        let deadline = sys::clock_now().map_err(|_| "clock")? + 100_000_000;
        while let Waited::Got(_) = wait
            .receive_until(&channel, deadline)
            .map_err(|_| "prepare")?
        {}
    }
    join(&net)?;
    #[cfg(feature = "session-probe")]
    session_probe::run(&net);
    let thread = &start.thread;
    sys::thread_bind_budget(thread, &data).map_err(|_| "bind data")?;
    sys::thread_set_priority(thread, levels::WGD_DATA.level, Policy::Fifo)
        .map_err(|_| "data priority")?;
    rt::println!("wgd: ready");
    #[cfg(feature = "flood-probe")]
    {
        flood::bench();
        let began = rt::time::now();
        for _ in 0..20 {
            sys::thread_set_priority(thread, levels::WGD_SHAKE.level, Policy::Fifo)
                .map_err(|_| "shake priority")?;
            sys::thread_rebind_budget(thread, &shake, &data).map_err(|_| "bind shake")?;
            sys::thread_rebind_budget(thread, &data, &shake).map_err(|_| "restore data")?;
            sys::thread_set_priority(thread, levels::WGD_DATA.level, Policy::Fifo)
                .map_err(|_| "restore priority")?;
        }
        rt::println!(
            "wgd-cost: switch={}",
            rt::time::ticks_to_ns(rt::time::now().saturating_sub(began)) / 20
        );
    }
    #[cfg(feature = "boot-peers")]
    let mut announce = 0;
    #[cfg(feature = "restart-probe")]
    let mut kill_at = u64::MAX;
    #[cfg(feature = "flood-probe")]
    let mut probe = flood::Probe::new(cfg.address, cfg.mac, [2, 0, 0, 0, 0, 2]);
    let mut input = [0; 1514];
    let mut output = [0; 1514];
    let mut arp_at = 0;
    let mut tick_at = 0;
    #[cfg(feature = "idle-probe")]
    let mut idle = idle::Idle::new();
    loop {
        #[cfg(feature = "idle-probe")]
        idle.begin();
        let now = rt::time::ticks_to_ns(rt::time::now());
        #[cfg(feature = "boot-peers")]
        if now >= announce {
            // The restart image has no UART service to reassemble tagged
            // pieces. Even a ten-digit generation fits in one debug_write.
            #[cfg(feature = "restart-probe")]
            rt::println!(
                "wgd: g{generation} {}",
                wgd::public_text(&tunnel.public_key())
            );
            #[cfg(not(feature = "restart-probe"))]
            rt::println!(
                "wgd: generation {generation} public key {}",
                wgd::public_text(&tunnel.public_key())
            );
            announce = now.saturating_add(3_600_000_000_000);
        }
        #[cfg(feature = "restart-probe")]
        if now >= kill_at {
            rt::println!("wgd: probe kill generation {generation}");
            sys::process_kill(&start.process).map_err(|_| "probe kill")?;
            return Err("probe survived kill");
        }
        #[cfg(feature = "idle-probe")]
        idle.lap(0);
        #[cfg(feature = "flood-probe")]
        {
            let mut marker = [0; 50];
            if probe.due(now, &mut marker) {
                ring.transmit(&marker)?;
            }
            probe.report(now, (ring.head, ring.refused, ring.most));
        }
        if now >= arp_at {
            let mut arp = [0u8; 42];
            arp[..6].fill(255);
            arp[6..12].copy_from_slice(&cfg.mac);
            arp[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
            arp[22..28].copy_from_slice(&cfg.mac);
            arp[28..32].copy_from_slice(&cfg.address);
            arp[38..].copy_from_slice(&gateway);
            ring.transmit(&arp)?;
            arp_at = now + 5_000_000_000;
        }
        if now >= say_at {
            if say_at != 0 && said != (ring.refused, ring.most) {
                said = (ring.refused, ring.most);
                rt::println!(
                    "wgd: sending ring refused {} frames, highest fill {} of {}",
                    ring.refused,
                    ring.most,
                    L.tx_slots
                );
            }
            say_at = now + RING_LINE_NS;
        }
        #[cfg(feature = "idle-probe")]
        idle.lap(1);
        if now >= tick_at {
            if let Ok(sys::Received::Notification { bits, .. }) = sys::try_receive(&channel)
                && bits & (sw::WAKE_BROKEN | sw::WAKE_ADDRESS | sw::WAKE_GONE | abi::CLIENT_GONE)
                    != 0
            {
                return Err("network changed");
            }
            // The break: a scan that holds the CPU for 400 us.
            #[cfg(feature = "break-idle-scan")]
            {
                let from = rt::time::now();
                while rt::time::ticks_to_ns(rt::time::now() - from) < 400_000 {
                    core::hint::spin_loop();
                }
            }
            if let Some(n) = tunnel.tick(now, &mut output) {
                ring.transmit(&output[..n])?;
            }
            tick_at = now + 100_000_000;
        }
        #[cfg(feature = "idle-probe")]
        idle.lap(2);
        #[cfg(feature = "flood-probe")]
        probe.backlog(load(sw::DONE_HEAD).wrapping_sub(ring.tail));
        let Some(n) = ring.receive(&mut input)? else {
            #[cfg(feature = "idle-probe")]
            idle.lap(3);
            store(sw::CONSUMER_IDLE, 1);
            core::sync::atomic::fence(Ordering::SeqCst);
            if load(sw::SWITCH_IDLE) == sw::SWITCH_POLLING {
                sys::notify(&ring.gate, 1).map_err(|_| "switch gone")?;
            }
            #[cfg(feature = "idle-probe")]
            {
                idle.lap(4);
                idle.end(&data, thread);
            }
            if load(sw::DONE_HEAD) == ring.tail
                && let Waited::Got(sys::Received::Notification { bits, .. }) = wait
                    .receive_until(&channel, now + 1_000_000)
                    .map_err(|_| "wait")?
                && bits & (sw::WAKE_BROKEN | sw::WAKE_ADDRESS | sw::WAKE_GONE | abi::CLIENT_GONE)
                    != 0
            {
                return Err("network changed");
            }
            store(sw::CONSUMER_IDLE, 0);
            continue;
        };
        #[cfg(feature = "flood-probe")]
        let began = rt::time::now();
        let frame = &mut input[..n];
        tunnel.learn_gateway(frame, gateway);
        // The probe of the stop ends the instance after 5 s with no IPv4 frame: the data the probe
        // sends through the tunnel keeps it alive.
        #[cfg(feature = "stop-probe")]
        if kill_at != u64::MAX && n >= 34 && frame[12..14] == [8, 0] {
            kill_at = now + 5_000_000_000;
        }
        let handshake = Tunnel::is_handshake(frame);
        #[cfg(feature = "flood-probe")]
        let class = if handshake {
            flood::Probe::class(frame)
        } else {
            0
        };
        // Length, type and MAC1 are checked at the level and budget of the data path, and
        // nothing is counted for a frame that fails them. A single ring owner switches
        // accounting only for an initiation that is admitted to answer.
        let admit = if handshake {
            tunnel.admit_frame(now, frame)
        } else {
            wgd::Admit::Drop
        };
        let work = admit != wgd::Admit::Drop;
        if work {
            sys::thread_set_priority(thread, levels::WGD_SHAKE.level, Policy::Fifo)
                .map_err(|_| "shake priority")?;
            sys::thread_rebind_budget(thread, &shake, &data).map_err(|_| "bind shake")?;
        }
        let send = if handshake {
            if work {
                tunnel.answer_frame(now, frame, &mut output, admit)
            } else {
                None
            }
        } else {
            tunnel.receive_data(now, frame, &mut output)
        };
        if work {
            sys::thread_rebind_budget(thread, &data, &shake).map_err(|_| "restore data")?;
            sys::thread_set_priority(thread, levels::WGD_DATA.level, Policy::Fifo)
                .map_err(|_| "restore priority")?;
        }
        if let Some(n) = send {
            #[cfg(feature = "restart-probe")]
            if handshake && (generation == 1 || cfg!(feature = "stop-probe")) && kill_at == u64::MAX
            {
                kill_at = now + 5_000_000_000;
            }
            #[cfg(feature = "flood-probe")]
            if !handshake {
                probe.data(now, &output[14..n]);
            }
            ring.transmit(&output[..n])?;
        }
        #[cfg(feature = "flood-probe")]
        if handshake {
            let spent = rt::time::ticks_to_ns(rt::time::now().saturating_sub(began));
            probe.handshake(class, spent, send.map(|_| output[42]));
        }
    }
}

/// Waits until init says the snapshot at `CONFIG` is ready (its state word, read with Acquire
/// order, goes from pending to ready or failed once). The wait is on the timer, a tenth of a
/// second at a time, never a spin. In the state failed init has printed the reason, and this
/// process stays idle: it attaches to nothing and is no reason for a restart.
#[cfg(feature = "boot-peers")]
fn snapshot_ready(channel: &Handle<Channel>, wait: &Waiter) {
    // SAFETY: init mapped the page, aligned, read-only, before this process ran.
    let state = unsafe { &*(CONFIG as *const AtomicU32) };
    loop {
        let wake = rt::time::ticks_to_ns(rt::time::now()) + 100_000_000;
        match state.load(Ordering::Acquire) {
            proto_init::VPN_READY => return,
            proto_init::VPN_FAILED => {
                let _ = wait.receive_until(channel, wake + 900_000_000);
            }
            _ => {
                let _ = wait.receive_until(channel, wake);
            }
        }
    }
}

/// The key of this boot (`proto_init::KeyPage::obtain`): read from the page when init or an
/// earlier instance put it there, drawn from the entropy service by the first instance of a boot
/// that has none from the TPM. A key of zeros is refused. Nothing here prints a byte.
#[cfg(feature = "boot-peers")]
fn server_key(parent: &Handle<Channel>) -> Result<Zeroizing<[u8; 32]>> {
    use proto_init::KeyError;
    // SAFETY: init mapped the key page, aligned and writable, before this process ran; this is
    // the only reference to it and it ends with the call.
    let page = unsafe { &mut *(proto_init::VPN_KEY_ADDRESS as *mut proto_init::KeyPage) };
    let mut key = Zeroizing::new([0u8; 32]);
    page.obtain(&mut key, |out| match entropy(parent) {
        Ok(bytes) => {
            *out = *bytes;
            true
        }
        Err(_) => false,
    })
    .map_err(|e| match e {
        KeyError::Draw => "NO_ENTROPY",
        KeyError::NoKey => "no server key this boot",
        KeyError::NotDecided => "server key not decided",
        KeyError::Zero => "zero server key",
    })?;
    Ok(key)
}

/// Takes the key page out of this process. The reference of `server_key` to it has ended.
#[cfg(feature = "boot-peers")]
fn unmap_key(process: &Handle<rt::handle::Process>) -> Result<()> {
    // SAFETY: `server_key`'s reference ended; no borrow of the page is left.
    unsafe {
        sys::mem_unmap(
            process,
            proto_init::VPN_KEY_ADDRESS,
            proto_init::VPN_PAGE as u64,
        )
    }
    .map_err(|_| "unmap key")
}

fn entropy(parent: &Handle<Channel>) -> Result<Zeroizing<[u8; 32]>> {
    let service = rt::service::connect(parent, "entropy").map_err(|_| "entropy")?;
    let mut w = Writer::new();
    proto_entropy::Seed {
        flags: proto_entropy::NONBLOCK,
    }
    .write(&mut w)
    .map_err(|_| "seed request")?;
    let mut buffer = Zeroizing::new([0; MESSAGE_MAX]);
    let reply = sys::send(&service, w.as_bytes()).map_err(|_| "seed")?;
    let long::Reply::Ready(bytes) =
        long::Reply::read(reply.bytes(&mut buffer)).map_err(|_| "entropy unavailable")?
    else {
        return Err("entropy unavailable");
    };
    let mut seed = Zeroizing::new([0u8; 32]);
    if bytes.len() != 32 {
        return Err("seed size");
    }
    seed.copy_from_slice(bytes);
    Ok(seed)
}

fn attach(
    net: &Handle<Channel>,
    ring: &Handle<Memory>,
    channel: &Handle<Channel>,
    wait: &Waiter,
) -> Result<(sw::Attached, Handle<Channel>)> {
    let mut w = Writer::new();
    sw::write_attach(L, &mut w).map_err(|_| "attach request")?;
    for label in 1..=2000 {
        let notify = sys::handle_label(channel, Rights::NOTIFY | Rights::TRANSFER, label, LEVEL)
            .map_err(|_| "notify")?;
        let copy = sys::handle_duplicate(
            ring,
            Rights::MAP_READ | Rights::MAP_WRITE | Rights::TRANSFER,
        )
        .map_err(|_| "ring copy")?;
        let mut reply = sys::send_handles(net, w.as_bytes(), [copy.erase(), notify.erase()])
            .map_err(|_| "attach call")?;
        match sw::Attached::read(reply.bytes(&mut [0; MESSAGE_MAX])) {
            Ok(a) => {
                return Ok((
                    a,
                    reply
                        .handles
                        .take::<Channel>(0)
                        .map_err(|_| "switch gate")?,
                ));
            }
            Err(s) if s.code() == proto_net::NET_DOWN || s.code() == proto_net::SWEEPING => {
                let deadline = sys::clock_now().map_err(|_| "clock")? + 10_000_000;
                while let Waited::Got(_) = wait
                    .receive_until(channel, deadline)
                    .map_err(|_| "address wait")?
                {}
            }
            Err(_) => return Err("attach refused"),
        }
    }
    Err("address timeout")
}

fn join(net: &Handle<Channel>) -> Result<()> {
    let mut w = Writer::new();
    sw::write_port_hold(
        &sw::Hold {
            protocol: 17,
            first: 51820,
            count: 1,
            flags: 0,
        },
        &mut w,
    )
    .map_err(|_| "hold request")?;
    let reply = sys::send(net, w.as_bytes()).map_err(|_| "hold")?;
    let place =
        sw::read_place_reply(reply.bytes(&mut [0; MESSAGE_MAX])).map_err(|_| "hold refused")?;
    let mut w = Writer::new();
    sw::write_join(place, &mut w).map_err(|_| "join request")?;
    let reply = sys::send(net, w.as_bytes()).map_err(|_| "join")?;
    if reply.bytes(&mut [0; MESSAGE_MAX]) != proto_wire::reply(Status::Ok) {
        return Err("join refused");
    }
    Ok(())
}

struct Ring {
    tail: u32,
    fill: u32,
    head: u32,
    gate: Handle<Channel>,
    /// The frames the full sending ring did not take, and the most it held.
    refused: u32,
    most: u32,
}
fn load(offset: usize) -> u32 {
    // SAFETY: all counters and slot words are aligned inside the mapped layout.
    unsafe { &*((RING + offset) as *const AtomicU32) }.load(Ordering::Acquire)
}
fn store(offset: usize, value: u32) {
    // SAFETY: only the consumer publishes these aligned words.
    unsafe { &*((RING + offset) as *const AtomicU32) }.store(value, Ordering::Release);
}
impl Ring {
    fn receive(&mut self, out: &mut [u8]) -> Result<Option<usize>> {
        let available = load(sw::DONE_HEAD).wrapping_sub(self.tail);
        if available == 0 {
            return Ok(None);
        }
        if available > L.rx_slots {
            return Err("done head");
        }
        let at = L.done_entry(self.tail);
        let first = load(at);
        let cell = first & 65535;
        let n = (first >> 16) as usize;
        if cell >= L.rx_slots || n > out.len() || load(at + 4) & u32::from(sw::DONE_MORE) != 0 {
            return Err("done entry");
        }
        // SAFETY: the checked cell belongs to this consumer until FILL is published.
        unsafe {
            core::ptr::copy_nonoverlapping(
                (RING + L.rx_cell(cell)) as *const u8,
                out.as_mut_ptr(),
                n,
            );
        }
        self.tail = self.tail.wrapping_add(1);
        store(sw::DONE_TAIL, self.tail);
        store(L.fill_entry(self.fill), cell);
        self.fill = self.fill.wrapping_add(1);
        store(sw::FILL_HEAD, self.fill);
        Ok(Some(n))
    }
    fn transmit(&mut self, frame: &[u8]) -> Result<()> {
        let used = self.head.wrapping_sub(load(sw::TX_TAIL));
        if used >= L.tx_slots {
            self.refused = self.refused.wrapping_add(1);
            return Ok(());
        }
        self.most = self.most.max(used + 1);
        if frame.len() > sw::FRAME_MAX {
            return Err("TX size");
        }
        // SAFETY: the switch released this slot; publish the head after the frame.
        unsafe {
            core::ptr::copy_nonoverlapping(
                frame.as_ptr(),
                (RING + L.tx_cell(self.head)) as *mut u8,
                frame.len(),
            );
        }
        store(L.tx_entry(self.head), frame.len() as u32);
        store(L.tx_entry(self.head) + 4, 0);
        self.head = self.head.wrapping_add(1);
        store(sw::TX_HEAD, self.head);
        // N9: publish, then sample the switch's idle flag after a full barrier.
        core::sync::atomic::fence(Ordering::SeqCst);
        if load(sw::SWITCH_IDLE) == sw::SWITCH_ASLEEP {
            sys::notify(&self.gate, 1).map_err(|_| "switch gone")?;
        }
        Ok(())
    }
}
