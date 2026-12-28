// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The disk service over one partition of an SD card: the protocol of the Virtio driver
//! (proto_blk, services/virtio-blk) over the library `lib/sdhci`, so the file service of the
//! data volume and the layer service use it as they use a whole disk. The partition is the one
//! of the type the record names (`lib/sd-window`); sector 0 of the service is its first sector,
//! and nothing outside it is written.
//!
//! Init places the registers at their BAR (table `start` writes) and gives the service the window
//! `bar`, the binding `irq` of INTA, and two contiguous DMA objects: `sd` (uncached, one page:
//! the descriptor and the card's short answers) and `cells` (cached, 64 KiB: four cells of 16
//! KiB), their physical addresses the first two words of the own arguments; the type GUID
//! follows. Init resets the command and data lines before it lets the objects of an instance
//! that ended go.
//!
//! The service has one thread. The library does the controller's work in steps (`Sd::poll`);
//! a request waits in a queue until the driver is free, and the step that an interrupt, the
//! timer or the heartbeat starts finds its end. The data of a write are copied from the
//! client's cell into the cell of the DMA object before it is queued, and the data of a read
//! from there into the client's cell in the step of TAKE.
//!
//! A request ends, well or with IO, within the 10 s a client waits for it; with several
//! requests in the queue the bound holds for one at a time.
//!
//! The feature `read-only` builds a service that cannot write the card (`lib/sdhci` has no call
//! and no command for it): it says what partition it finds, serves the whole card for reading
//! so that its client can compare it with what another system reads there, prints the word the
//! controller kept after the first read of several blocks, and counts the interrupts.
//!
//! A card that is missing or unusable, a disk without the partition, and a driver that goes
//! down leave the service registered and refusing every operation with IO, so no client reads
//! or formats what is not there. A controller that cannot reset, or that asks for a third start
//! of the card in a minute, ends the service: init stops the controller and starts it again.

#![no_std]
#![no_main]

use abi::{Access, Error, Rights, Source};
use core::alloc::{GlobalAlloc, Layout};
use core::fmt;
use proto_blk::{
    BUFFER_SIZE, CELL_BYTES, FLAG_FLUSH, FLAG_READ_ONLY, Info, Io, Key, Method, SECTOR, VERSION,
    code, read_buffer,
};
use proto_init::ServiceArgs;
use proto_wire::{Status, long};
use rt::handle::{Channel, Interrupt, Memory, Outgoing, Process, Resource, Timer};
use rt::service::{
    Answer, Config, Heartbeat, LongOps, LongSession, Notice, Request, Service, Session,
};
use rt::{Handle, sys, time};
use sd_blk::{Kind as Ask, PLACES, Pending, Queue};
use sd_window::Extent;
use sdhci::mmio::Window;
use sdhci::{Completion as DriverDone, Event, Failure, Platform, Region, Sd, Wake};
use virtio_blk::{Cells, Completion as Told, Kind, Outcome, Refusal, Taken, dma::FLUSH_PLACE};

#[cfg(feature = "starts")]
mod witness;

rt::entry!(main);

/// The library of the driver's decisions links the Virtio crate, which may ask for a heap this
/// service never uses: every allocation fails.
struct NoHeap;

#[global_allocator]
static ALLOCATOR: NoHeap = NoHeap;

// SAFETY: every allocation fails with a null pointer, which the contract allows; nothing is
// ever handed out to come back.
unsafe impl GlobalAlloc for NoHeap {
    unsafe fn alloc(&self, _: Layout) -> *mut u8 {
        core::ptr::null_mut()
    }

    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}

/// Where the service maps its DMA objects, BAR 0 and the client's shared buffer.
const TABLE_AT: usize = 0x10_0000_0000;
const CELLS_AT: usize = 0x10_0100_0000;
const BAR_AT: usize = 0x10_3000_0000;
const BUFFER_AT: usize = 0x10_4000_0000;
const PAGE: u64 = 4096;
const SESSIONS: usize = 2;
const OPERATIONS: usize = 8;
/// The label of the service's timer on its channel.
const TIMER_LABEL: u64 = 1;
/// The most time between two looks while the card starts or a table is read, and between two
/// heartbeats on the way.
const START_TICK_NS: u64 = 1_000_000;
const BEAT_NS: u64 = 200_000_000;
/// The steps of the driver one wake makes at most; a wake that has more to do arms the timer to
/// go on at once.
const STEPS: usize = 8;
/// How long the first request waits for its interrupt, and the period of the polling of a
/// machine that gives none.
const IRQ_WAIT_NS: u64 = 10_000_000;
const POLL_NS: u64 = 500_000;

/// The codes of a start that failed.
const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 3;
const NOT_MAPPED: u64 = 4;
const STOPPED: u64 = 5;
const NO_DEVICE: u64 = 6;
const BUDGET: u64 = 10;
/// The controller is stuck or asks for too many starts: init starts the service again.
const FAILED: u64 = 8;

fn word(own: &[u8], at: usize) -> u64 {
    own.get(at..at + 8)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

fn heartbeat(parent: &Handle<Channel>) {
    let _ = sys::send(parent, &proto_init::Method::Heartbeat.header().bytes());
}

/// A channel of the start's own with a timer on it: the service sleeps there while the card
/// works, so the requests that come wait on the service's channel untouched.
struct Sleeper {
    channel: Handle<Channel>,
    timer: Handle<Timer>,
}

impl Sleeper {
    fn new(level: u8) -> Option<Sleeper> {
        let channel = sys::channel_create(level).ok()?;
        let view = sys::handle_label(&channel, Rights::RECEIVE, TIMER_LABEL, level).ok()?;
        let timer = sys::timer_create(&view, level).ok()?;
        Some(Sleeper { channel, timer })
    }

    fn sleep_until(&self, at: u64) {
        let _ = sys::timer_set(&self.timer, at);
        let _ = sys::receive(&self.channel);
    }
}

/// The platform of the library: the registers, the clock, the barriers, the cache, the console,
/// and the sleep of the reading of the partition table.
struct Hw<'a> {
    window: Window,
    parent: &'a Handle<Channel>,
    sleeper: &'a Sleeper,
    beat: core::cell::Cell<u64>,
}

impl Hw<'_> {
    fn beat_when_due(&self) {
        let now = now_ns();
        if now - self.beat.get() > BEAT_NS {
            self.beat.set(now);
            heartbeat(self.parent);
        }
    }
}

impl Platform for Hw<'_> {
    fn read32(&self, offset: u32) -> u32 {
        #[cfg(feature = "starts")]
        return witness::access(offset, None, || self.window.read32(offset));
        #[cfg(not(feature = "starts"))]
        self.window.read32(offset)
    }

    fn write32(&self, offset: u32, value: u32) {
        #[cfg(feature = "starts")]
        witness::access(offset, Some(value), || {
            self.window.write32(offset, value);
            value
        });
        #[cfg(not(feature = "starts"))]
        self.window.write32(offset, value);
    }

    fn now_ns(&self) -> u64 {
        now_ns()
    }

    fn wmb(&self) {
        rt::dma::wmb();
    }

    fn rmb(&self) {
        rt::dma::rmb();
    }

    fn clean(&self, va: usize, len: usize) {
        rt::dma::clean(va, len);
    }

    fn clean_invalidate(&self, va: usize, len: usize) {
        rt::dma::clean_invalidate(va, len);
    }

    fn idle(&self, wake: Wake) {
        self.beat_when_due();
        self.sleeper
            .sleep_until(wake.at.min(now_ns() + START_TICK_NS));
    }

    fn log(&self, line: fmt::Arguments<'_>) {
        rt::println!("{line}");
    }
}

/// Runs the driver to `Up`, with a heartbeat to init on the way.
fn bring_up(sd: &mut Sd<Hw<'_>>, parent: &Handle<Channel>, sleeper: &Sleeper) -> bool {
    start_to_up(sd, parent, sleeper, true)
}

/// `bring_up` that ends the service on a stuck controller or leaves that to the caller.
fn start_to_up(
    sd: &mut Sd<Hw<'_>>,
    parent: &Handle<Channel>,
    sleeper: &Sleeper,
    exit: bool,
) -> bool {
    let mut beat = now_ns();
    loop {
        let now = now_ns();
        if now - beat > BEAT_NS {
            beat = now;
            heartbeat(parent);
        }
        match sd.poll() {
            Event::Up => return true,
            Event::Failed(_) => {
                if exit {
                    exit_if_stuck(sd);
                }
                return false;
            }
            Event::Idle => sleeper.sleep_until(sd.wake().at.min(now + START_TICK_NS)),
            _ => {}
        }
    }
}

/// Ends the service when the controller cannot reset or asks for too many starts. A DMA may
/// still run after a reset that did not end, so this comes before anything is answered: no
/// client gets its cell back, and init's confirmed stop decides what happens to the memory.
fn exit_if_stuck(sd: &Sd<Hw<'_>>) {
    if matches!(
        sd.failure(),
        Some(Failure::ResetStuck | Failure::TooManyStarts)
    ) {
        sys::process_exit(FAILED)
    }
}

/// The window of the service on the card, when there is one.
fn find_window(sd: &mut Sd<Hw<'_>>, kind: &gpt::Guid) -> Option<Extent> {
    let info = sd.info()?;
    match sd_window::find(sd, info.sectors, kind) {
        Ok(extent) => {
            if extent.backup_differs() {
                rt::println!("sd-blk: the backup table differs, the start one is used");
            }
            rt::println!(
                "sd-blk: the partition: {} sectors at {}{}",
                extent.sectors(),
                extent.first(),
                if extent.writable() {
                    ""
                } else {
                    ", read only: the start table is damaged"
                }
            );
            Some(extent)
        }
        Err(refusal) => {
            rt::println!("sd-blk: no partition to serve: {refusal:?}");
            None
        }
    }
}

fn main(_: u64) -> u64 {
    let Ok(mut s) = rt::startup() else {
        return NO_START_DATA;
    };
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let (Ok(table), Ok(cell_object)) = (s.take::<Memory>("sd"), s.take::<Memory>("cells")) else {
        return NO_START_DATA;
    };
    let serve = rt::budget::take(&mut s, rt::budget::SERVE);
    let args = ServiceArgs::read(s.args()).ok();
    let own = args.map_or(&[][..], |a| a.own);
    let (table_pa, cells_pa) = (word(own, 0), word(own, 8));
    let level = sys::thread_info(&s.thread).map_or(1, |info| info.base);
    let Ok(channel) = sys::channel_create(1) else {
        return NOT_REGISTERED;
    };
    let Ok(mut got) = rt::service::register(&s.parent, &channel) else {
        return NOT_REGISTERED;
    };
    let Ok(bar) = got.take::<Memory>("bar") else {
        return NO_DEVICE;
    };
    let Ok(irq) = got.take::<Interrupt>("irq") else {
        return NO_DEVICE;
    };
    let rw = Access::ReadWrite;
    let table_len = sys::memory_info(&table).map_or(0, |info| info.size);
    let cells_len = sys::memory_info(&cell_object).map_or(0, |info| info.size);
    let mapped = sys::mem_map(&s.process, &table, 0, table_len, TABLE_AT, rw)
        .and_then(|()| sys::mem_map(&s.process, &cell_object, 0, cells_len, CELLS_AT, rw))
        .and_then(|()| sys::mem_map(&s.process, &bar, 0, PAGE, BAR_AT, rw));
    if table_pa == 0 || cells_pa == 0 || mapped.is_err() {
        return NOT_MAPPED;
    }
    let Some(sleeper) = Sleeper::new(level) else {
        return NOT_REGISTERED;
    };
    let hw = Hw {
        // SAFETY: the window `bar` maps the page of BAR 0 at BAR_AT for the service's life.
        window: unsafe { Window::new(BAR_AT) },
        parent: &s.parent,
        sleeper: &sleeper,
        beat: core::cell::Cell::new(now_ns()),
    };
    let config = sdhci::Config {
        irq: true,
        power_when_off: sd_blk::power_when_off(own),
    };
    let region = |va: usize, pa: u64, len: u64| Region {
        va,
        pa,
        len: len as usize,
    };
    #[cfg(feature = "starts")]
    witness::start(&s.process, &s.thread, &sleeper);
    #[cfg(feature = "starts")]
    starts::run(&s.parent, &sleeper, &s.process, || {
        Sd::new(
            Hw {
                // SAFETY: as above; one driver at a time uses the window.
                window: unsafe { Window::new(BAR_AT) },
                parent: &s.parent,
                sleeper: &sleeper,
                beat: core::cell::Cell::new(now_ns()),
            },
            config,
            region(TABLE_AT, table_pa, table_len),
            region(CELLS_AT, cells_pa, cells_len),
        )
    });
    #[cfg(feature = "starts")]
    witness::end(&s.thread, level);
    let mut sd = Sd::new(
        hw,
        config,
        region(TABLE_AT, table_pa, table_len),
        region(CELLS_AT, cells_pa, cells_len),
    );
    let mut window = None;
    if bring_up(&mut sd, &s.parent, &sleeper)
        && let Some(info) = sd.info()
    {
        rt::println!(
            "sd-blk: card of {} sectors, {} Hz, {}, {} descriptors",
            info.sectors,
            info.clock_hz,
            if info.signal_18 { "1.8 V" } else { "3.3 V" },
            if info.address_64 { "64-bit" } else { "32-bit" }
        );
        // The reading build tells what the card holds too, and serves the whole of it.
        let found = find_window(&mut sd, &sd_blk::wanted(own));
        exit_if_stuck(&sd);
        #[cfg(not(feature = "read-only"))]
        {
            window = found;
        }
        #[cfg(feature = "read-only")]
        {
            let _ = found;
            window = Some(Extent::whole_for_reading(info.sectors));
            rt::println!("sd-blk: this build only reads: it serves the whole card for reading");
        }
    }
    let mut sectors = window.as_ref().map_or(0, Extent::sectors);
    if cfg!(feature = "break-sd-blk-range") {
        sectors += 4096;
    }
    let mut flags = FLAG_FLUSH;
    if window.as_ref().is_some_and(|e| !e.writable()) {
        flags |= FLAG_READ_ONLY;
    }
    let Ok(view) = sys::handle_label(&channel, Rights::RECEIVE, TIMER_LABEL, level) else {
        return NOT_REGISTERED;
    };
    let Ok(timer) = sys::timer_create(&view, level) else {
        return NOT_REGISTERED;
    };
    let mut disk = Disk {
        sd,
        window,
        cells: Cells::new(sectors, flags),
        queue: Queue::default(),
        current: None,
        info: Info {
            sectors,
            block: SECTOR as u32,
            flags,
        },
        ops: LongOps::new(),
        timer,
        deadline: 0,
        armed: false,
        irq,
        interrupted: false,
        #[cfg(feature = "read-only")]
        stop_told: false,
        #[cfg(feature = "read-only")]
        requests: 0,
        #[cfg(feature = "read-only")]
        interrupts: 0,
        #[cfg(feature = "read-only")]
        busy: Busy::default(),
        polling: false,
        buffer: None,
        process: Handle::borrowed(s.process.raw()),
        _objects: [table, cell_object],
        _window: bar,
    };
    let config = Config {
        issued: 0,
        heartbeat: Some(Heartbeat {
            to: &s.parent,
            period_ns: args.map_or(0, |a| a.period_ns),
            priority: level,
        }),
    };
    let Ok(bound) = rt::budget::bind("sd-blk", rt::budget::SERVE, serve, &s.thread) else {
        return BUDGET;
    };
    #[cfg(feature = "read-only")]
    {
        disk.busy.budget = bound;
    }
    #[cfg(not(feature = "read-only"))]
    drop(bound);
    disk.pump();
    let _ = sys::irq_ack(&disk.irq);
    let _ = rt::service::run::<Disk, SESSIONS, 0>(&channel, &mut disk, config);
    STOPPED
}

/// The service: the driver of the card, the window on it, the places of the requests, the queue
/// for the driver, the operations that wait, the session that holds the shared buffer and the
/// timer of the driver's waits.
struct Disk<'a> {
    sd: Sd<Hw<'a>>,
    /// None when there is nothing to serve: every operation is IO.
    window: Option<Extent>,
    cells: Cells,
    queue: Queue,
    /// The place of the request with the driver.
    current: Option<usize>,
    info: Info,
    ops: LongOps<OPERATIONS>,
    timer: Handle<Timer>,
    deadline: u64,
    armed: bool,
    irq: Handle<Interrupt>,
    /// An interrupt has come at least once; without one a driver that waits for it is polled.
    interrupted: bool,
    #[cfg(feature = "read-only")]
    stop_told: bool,
    #[cfg(feature = "read-only")]
    requests: u64,
    #[cfg(feature = "read-only")]
    interrupts: u64,
    #[cfg(feature = "read-only")]
    busy: Busy,
    polling: bool,
    /// The label of the session whose buffer is mapped at BUFFER_AT.
    buffer: Option<u64>,
    process: core::mem::ManuallyDrop<Handle<Process>>,
    _objects: [Handle<Memory>; 2],
    _window: Handle<Memory>,
}

/// What the reading build measures for the budget of the service: the time its thread ran, the
/// time its handlers took and the time the kernel charged the budget, all since the last line of
/// the report.
#[cfg(feature = "read-only")]
#[derive(Default)]
struct Busy {
    handlers_ns: u64,
    budget: Option<Handle<rt::handle::Budget>>,
    charged: u64,
    overruns: u64,
    ran: u64,
    in_kernel: u64,
}

#[cfg(feature = "read-only")]
impl Busy {
    /// The microseconds the thread ran and those of them in the kernel (the kernel's own count,
    /// at every level: the number a budget is made from), the microseconds in the handlers (the
    /// time on the clock, preemptions in it, to compare), the microseconds charged and the
    /// overruns, since the last call. The kernel does not charge what the thread runs below its
    /// own level after an overrun, so the charged time is a lower bound then.
    fn take(&mut self) -> [u64; 5] {
        let (run, in_kernel) = sys::self_thread()
            .and_then(|me| sys::thread_times(&me))
            .unwrap_or((self.ran, self.in_kernel));
        let (ran, overruns) = self
            .budget
            .as_ref()
            .and_then(|b| sys::budget_info(b).ok())
            .map_or((0, 0), |info| (info.ran, info.overruns));
        let us = |ticks: u64| time::ticks_to_ns(ticks) / 1000;
        let told = [
            us(run.saturating_sub(self.ran)),
            us(in_kernel.saturating_sub(self.in_kernel)),
            self.handlers_ns / 1000,
            us(ran.saturating_sub(self.charged)),
            overruns.saturating_sub(self.overruns),
        ];
        self.handlers_ns = 0;
        self.charged = ran;
        self.overruns = overruns;
        self.ran = run;
        self.in_kernel = in_kernel;
        told
    }
}

/// `count` sectors between cell `place` of the DMA object and the client's cell of the same
/// number: to the client for a read, from it for a write.
fn copy_cell(place: usize, count: u32, to_client: bool) {
    assert!(place < sdhci::device::CELLS && count <= proto_blk::SECTORS_MAX);
    let staging = (CELLS_AT + place * CELL_BYTES as usize) as *mut u8;
    let client = (BUFFER_AT + place * CELL_BYTES as usize) as *mut u8;
    let (from, to) = if to_client {
        (staging, client)
    } else {
        (client, staging)
    };
    // SAFETY: both cells lie in mapped memory, `count` sectors within the cell's 16 KiB (the
    // assert); a raw copy, since the client may write its cell meanwhile.
    unsafe { core::ptr::copy_nonoverlapping(from, to, count as usize * SECTOR) };
}

impl Disk<'_> {
    /// The next request of the queue, once the driver is free.
    fn issue(&mut self) {
        while self.current.is_none()
            && let Some(next) = self.queue.front()
        {
            // A card that is down answers nothing: what waits ends now.
            if self.sd.failure().is_some() || self.window.is_none() {
                self.queue.pop();
                self.complete(next.place, Outcome::Io);
                continue;
            }
            if !self.sd.is_free() {
                return;
            }
            self.queue.pop();
            if self.send(next) {
                self.current = Some(next.place);
            } else {
                self.complete(next.place, Outcome::Io);
            }
        }
    }

    fn send(&mut self, request: Pending) -> bool {
        let Some(window) = &self.window else {
            return false;
        };
        let cell = request.place as u8;
        let sector = request.sector;
        match request.kind {
            Ask::Read => window
                .place_read(
                    sector + u64::from(cfg!(feature = "break-sd-blk-read-shift")),
                    request.count,
                )
                .is_some_and(|b| self.sd.read(cell, b).is_ok()),
            #[cfg(feature = "read-only")]
            Ask::Write => false,
            #[cfg(not(feature = "read-only"))]
            Ask::Write => {
                let shift = u64::from(cfg!(feature = "break-sd-blk-write-offset"));
                let sector = sector.saturating_sub(shift);
                window
                    .place_write(sector, request.count)
                    .is_some_and(|b| self.sd.write(cell, b).is_ok())
            }
            Ask::Flush => self.sd.flush().is_ok(),
        }
    }

    /// The request in `place` ended: the waiting client hears of it, or the place goes free.
    fn complete(&mut self, place: usize, outcome: Outcome) {
        let outcome = if cfg!(feature = "break-sd-blk-error-ok") {
            Outcome::Ok
        } else {
            outcome
        };
        if let Told::Tell { label, key } = self.cells.complete(place, outcome) {
            self.ops.tell(label, key);
        }
    }

    fn done(&mut self, done: DriverDone) {
        let Some(place) = self.current.take() else {
            return;
        };
        let outcome = match done.outcome {
            sdhci::Outcome::Ok => Outcome::Ok,
            sdhci::Outcome::Io => Outcome::Io,
        };
        self.complete(place, outcome);
        #[cfg(feature = "read-only")]
        self.report();
    }

    /// What the run on the board is read by: the word the controller kept after the first read
    /// of several blocks, and the interrupts beside the requests at every 1024th request.
    #[cfg(feature = "read-only")]
    fn report(&mut self) {
        if !self.stop_told
            && let Some(word) = self.sd.stop_response()
        {
            self.stop_told = true;
            rt::println!("sd-blk: the last response word after several blocks: {word:#010x}");
        }
        self.requests += 1;
        if self.requests.is_multiple_of(1024) {
            let [run, in_kernel, handlers, charged, overruns] = self.busy.take();
            rt::println!(
                "sd-blk: {} requests, {} interrupts; the last 1024: the thread ran {run} us ({in_kernel} us in the kernel), {handlers} us in the handlers, {charged} us charged, {overruns} overruns",
                self.requests,
                self.interrupts
            );
        }
    }

    /// Runs a handler of the service; the reading build adds its time to what it reports.
    fn timed<R>(&mut self, handler: impl FnOnce(&mut Self) -> R) -> R {
        #[cfg(feature = "read-only")]
        let began = now_ns();
        let result = handler(self);
        #[cfg(feature = "read-only")]
        {
            self.busy.handlers_ns += now_ns() - began;
        }
        result
    }

    /// One request of a session.
    fn serve(&mut self, s: &mut Session<LongSession, 0>, r: &mut Request<'_>) -> Answer {
        if self.window.is_none() {
            return Answer::Status(code(proto_blk::IO));
        }
        match Method::from_number(r.method()) {
            Some(Method::Info) => self.info(r),
            Some(Method::Read) => self.io(s, r, Kind::Read),
            Some(Method::Write) => self.io(s, r, Kind::Write),
            Some(Method::Flush) => self.flush(s, r),
            Some(Method::Buffer) => self.give_buffer(r),
            Some(Method::Take) => self.take(s, r),
            Some(Method::Cancel) => self.cancel(s, r),
            #[cfg(feature = "crash")]
            Some(Method::Crash) => crash(r),
            _ => Answer::Status(Status::UnknownMethod),
        }
    }

    /// The interrupt of the controller or the timer of the service.
    fn notified(&mut self, n: Notice) {
        match n.source {
            Source::Interrupt => {
                // The status is cleared by the steps, then the line opens again.
                self.interrupted = true;
                #[cfg(feature = "read-only")]
                {
                    self.interrupts += 1;
                }
                self.pump();
                let _ = sys::irq_ack(&self.irq);
            }
            Source::Timer if n.label == TIMER_LABEL && time::reached(self.deadline) => {
                self.armed = false;
                // The first wait for an interrupt ran out while the controller had its status.
                let missed = !self.interrupted && !self.polling && self.current.is_some();
                self.pump();
                if missed && self.current.is_none() {
                    rt::println!("sd-blk: no interrupt, polling");
                    self.polling = true;
                }
            }
            _ => {}
        }
    }

    /// The steps the driver has for now, up to `STEPS`, and the timer for the next one.
    fn pump(&mut self) {
        let mut idle = false;
        for _ in 0..STEPS {
            self.issue();
            let event = self.sd.poll();
            exit_if_stuck(&self.sd);
            match event {
                Event::Idle => {
                    idle = true;
                    break;
                }
                Event::Done(done) => self.done(done),
                // Down for good: the driver has said why, and what waits ends with IO.
                Event::Failed(_) => {
                    if let Some(place) = self.current.take() {
                        self.complete(place, Outcome::Io);
                    }
                }
                Event::Up | Event::Working => {}
            }
        }
        let at = if idle {
            let wake = self.sd.wake();
            match wake.irq {
                true if self.polling => wake.at.min(now_ns() + POLL_NS),
                true => wake.at.min(now_ns() + IRQ_WAIT_NS),
                false => wake.at,
            }
        } else {
            now_ns()
        };
        self.arm(at);
    }

    /// The timer is armed once: a later deadline never replaces an earlier one.
    fn arm(&mut self, at: u64) {
        if at == u64::MAX || (self.armed && self.deadline <= at) {
            return;
        }
        self.deadline = at;
        self.armed = sys::timer_set(&self.timer, at).is_ok();
    }

    fn refuse(&self, refusal: Refusal) -> Answer {
        Answer::Status(refusal.status())
    }

    /// Takes a request into the queue and answers WAIT k.
    fn take_in(
        &mut self,
        s: &mut Session<LongSession, 0>,
        r: &mut Request<'_>,
        kind: Kind,
        pending: Pending,
    ) -> Answer {
        let label = r.label();
        let key = match self.ops.start(&mut s.data, label) {
            Ok(key) => key,
            Err(error) => return Answer::Status(Status::Kernel(error)),
        };
        if kind == Kind::Write {
            copy_cell(pending.place, pending.count, false);
        }
        self.cells
            .begin(pending.place, kind, label, key, 0, pending.count);
        if cfg!(feature = "break-sd-blk-write-lost") && kind == Kind::Write {
            self.complete(pending.place, Outcome::Ok);
        } else {
            // Every place of the protocol has one place in the queue.
            let queued = self.queue.push(pending);
            debug_assert!(queued);
            self.pump();
        }
        long_answer(r, long::Reply::Wait(key))
    }

    /// READ and WRITE.
    fn io(&mut self, s: &mut Session<LongSession, 0>, r: &mut Request<'_>, kind: Kind) -> Answer {
        let io = match Io::read(r.body()) {
            Ok(io) => io,
            Err(status) => return Answer::Status(status),
        };
        let buffered = self.buffer == Some(r.label());
        let place = match self
            .cells
            .admit_io(kind, io.cell, io.count, io.sector, buffered)
        {
            Ok(place) => place,
            Err(refusal) => return self.refuse(refusal),
        };
        let ask = if kind == Kind::Write {
            Ask::Write
        } else {
            Ask::Read
        };
        let pending = Pending {
            place,
            kind: ask,
            sector: io.sector,
            count: io.count,
        };
        self.take_in(s, r, kind, pending)
    }

    fn flush(&mut self, s: &mut Session<LongSession, 0>, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        let place = match self.cells.admit_flush() {
            Ok(place) => place,
            Err(refusal) => return self.refuse(refusal),
        };
        debug_assert_eq!(place, FLUSH_PLACE);
        debug_assert!(place < PLACES);
        let pending = Pending {
            place,
            kind: Ask::Flush,
            sector: 0,
            count: 0,
        };
        self.take_in(s, r, Kind::Flush, pending)
    }

    /// BUFFER: the object the request carries becomes the session's shared buffer.
    fn give_buffer(&mut self, r: &mut Request<'_>) -> Answer {
        let size = match read_buffer(r.body()) {
            Ok(size) => size,
            Err(status) => return Answer::Status(status),
        };
        if size != BUFFER_SIZE || r.handles.len() != 1 {
            return Answer::Status(Status::BadSize);
        }
        let needed = Rights::MAP_READ | Rights::MAP_WRITE;
        let rights = r.handles.info(0).map_or(Rights::NONE, |(_, rights)| rights);
        let Ok(object) = r.handles.take::<Memory>(0) else {
            return Answer::Status(code(proto_blk::INVALID));
        };
        if rights.0 & needed.0 != needed.0 {
            return Answer::Status(code(proto_blk::INVALID));
        }
        // An object of `mem_create`: as big as asked and with every page its own.
        match sys::memory_info(&object) {
            Ok(info)
                if info.size >= u64::from(BUFFER_SIZE)
                    && info.pages * PAGE >= u64::from(BUFFER_SIZE) => {}
            _ => return Answer::Status(code(proto_blk::INVALID)),
        }
        match self.buffer {
            Some(label) if label == r.label() => return Answer::Status(code(proto_blk::EXISTS)),
            Some(_) => return Answer::Status(code(proto_blk::BUSY)),
            None => {}
        }
        let mapped = sys::mem_map(
            &self.process,
            &object,
            0,
            u64::from(BUFFER_SIZE),
            BUFFER_AT,
            Access::ReadWrite,
        );
        match mapped {
            Ok(()) => {
                self.buffer = Some(r.label());
                Answer::Status(Status::Ok)
            }
            Err(Error::NoMemory | Error::LimitReached) => {
                Answer::Status(Status::Kernel(Error::LimitReached))
            }
            Err(error) => Answer::Status(Status::Kernel(error)),
        }
    }

    /// TAKE: the result once the card answered, or ARMED (keeping the handle with NOTIFY the
    /// first TAKE brings).
    fn take(&mut self, s: &mut Session<LongSession, 0>, r: &mut Request<'_>) -> Answer {
        let key = match Key::read(r.body()) {
            Ok(key) => key.key,
            Err(status) => return Answer::Status(status),
        };
        let label = r.label();
        match self.cells.take(label, key) {
            Taken::Done(done) => {
                self.ops.finish(&mut s.data, label, key);
                if let Some(refusal) = done.outcome.refusal() {
                    return Answer::Status(refusal);
                }
                if done.kind == Kind::Read {
                    copy_cell(done.place, done.count, true);
                }
                long_answer(r, long::Reply::Ready(&[]))
            }
            Taken::Waits => {
                if !r.handles.is_empty() {
                    match r.handles.take::<Channel>(0) {
                        Ok(notify) => {
                            let _ = self.ops.arm(label, key, notify);
                        }
                        Err(error) => return Answer::Status(Status::Kernel(error)),
                    }
                }
                long_answer(r, long::Reply::Armed)
            }
            Taken::Unknown => Answer::Status(Status::Kernel(Error::BadState)),
        }
    }

    fn cancel(&mut self, s: &mut Session<LongSession, 0>, r: &mut Request<'_>) -> Answer {
        let key = match Key::read(r.body()) {
            Ok(key) => key.key,
            Err(status) => return Answer::Status(status),
        };
        let label = r.label();
        if !self.cells.cancel(label, key) {
            return Answer::Status(Status::Kernel(Error::BadState));
        }
        self.ops.finish(&mut s.data, label, key);
        long_answer(r, long::Reply::Cancelled)
    }

    fn info(&self, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        let w = r.reply();
        if w.u32(Status::Ok.code())
            .and_then(|()| self.info.write(w))
            .is_err()
        {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply(Outgoing::new())
    }
}

/// The methods of the service: CRASH only with the feature `crash`.
const METHODS: &[u16] = &[
    Method::Info.number(),
    Method::Read.number(),
    Method::Write.number(),
    Method::Flush.number(),
    Method::Buffer.number(),
    Method::Take.number(),
    Method::Cancel.number(),
    #[cfg(feature = "crash")]
    Method::Crash.number(),
];

/// CRASH: a load from page 0 ends the service with a fault while the card may be busy; init
/// stops the controller before it lets the DMA objects go, and starts the service again.
#[cfg(feature = "crash")]
fn crash(r: &Request<'_>) -> Answer {
    if r.body().finish().is_err() {
        return Answer::Status(Status::BadSize);
    }
    // SAFETY: the load is the fault the method exists for; the thread never runs after it.
    unsafe {
        core::arch::asm!(
            "ldr {t}, [{a}]",
            t = out(reg) _,
            a = in(reg) 0_usize,
            options(nostack, readonly),
        )
    };
    Answer::Status(Status::Kernel(Error::BadState))
}

impl Service<0> for Disk<'_> {
    const VERSION: u16 = VERSION;
    const METHODS: &'static [u16] = METHODS;
    type Data = LongSession;

    fn request(&mut self, s: &mut Session<LongSession, 0>, r: &mut Request<'_>) -> Answer {
        self.timed(|disk| disk.serve(s, r))
    }

    fn gone(&mut self, s: &mut Session<LongSession, 0>) {
        let label = s.label();
        self.cells.gone(label);
        self.ops.gone(&mut s.data);
        if self.buffer == Some(label) {
            // SAFETY: nothing of the service's own lies in the buffer's range; the bytes
            // there are the client's.
            let gone = unsafe { sys::mem_unmap(&self.process, BUFFER_AT, u64::from(BUFFER_SIZE)) };
            if gone.is_ok() {
                self.buffer = None;
            }
        }
    }

    fn notification(&mut self, n: Notice) {
        self.timed(|disk| disk.notified(n));
    }

    /// The heartbeat wakes the service every period: a card that was pulled out is seen.
    fn between_notifications(&mut self, n: Notice) {
        if n.source == Source::Timer && n.label == 0 {
            self.timed(Disk::pump);
        }
    }
}

/// The reply of a long operation, through the request's reply buffer.
fn long_answer(r: &mut Request<'_>, reply: long::Reply<'_>) -> Answer {
    match reply.write(r.reply()) {
        Ok(()) => Answer::Reply(Outgoing::new()),
        Err(status) => Answer::Status(status),
    }
}

/// The experiment on the stuck controller (stafeto#1747): every start follows a read abandoned
/// by one of two stops, in turns. `Z` is the stop as init and the driver make it now; `K` keeps the
/// card's clock until both line resets have ended. A start that finds the lines stuck tries four
/// steps that may free the controller, each followed by a trial start, and the experiment ends when
/// none does. A start with no read abandoned before it (the first) is counted apart.
#[cfg(feature = "starts")]
mod starts {
    use super::*;

    /// One cell of the driver, so that the abandoned read is a transfer of several blocks.
    const CELL_SECTORS: u32 = proto_blk::CELL_BYTES / SECTOR as u32;
    /// QEMU's card starts slowly: its probe runs a few of each. On the board the time ends the
    /// experiment.
    const CYCLES: u32 = if cfg!(feature = "starts-short") {
        20
    } else {
        u32::MAX
    };
    /// A count of cycles between two reports.
    const REPORT: u32 = if cfg!(feature = "starts-short") {
        5
    } else {
        50
    };
    const NAMES: [&str; 2] = ["Z", "K"];
    /// From the command of the abandoned read to the stop.
    const DELAYS_US: [u64; 8] = [0, 20, 100, 200, 400, 700, 1000, 1500];
    /// The starts end here at the latest, so that the last counts come before the limit of the
    /// board's image of an hour.
    const BUDGET_NS: u64 = 3_300_000_000_000;
    /// The pause between a stop and the next start in the cycles that have one.
    const RESTART_NS: u64 = 100_000_000;
    /// The steps of `Sd::unstick`.
    const STEPS: u8 = 4;

    /// The starts after one kind of stop.
    #[derive(Clone, Copy)]
    struct Counts {
        done: u32,
        failed: u32,
        /// The starts that found the lines stuck, and the stops after which a reset bit stayed.
        stuck: u32,
        stop_unreset: u32,
        apart: u32,
        apart_failed: u32,
        apart_stuck: u32,
    }

    impl Counts {
        const NONE: Counts = Counts {
            done: 0,
            failed: 0,
            stuck: 0,
            stop_unreset: 0,
            apart: 0,
            apart_failed: 0,
            apart_stuck: 0,
        };
    }

    /// Sleeps `ns`, with the heartbeat that is due.
    fn wait(parent: &Handle<Channel>, sleeper: &Sleeper, beat: &mut u64, ns: u64) {
        let until = now_ns() + ns;
        while now_ns() < until {
            sleeper.sleep_until(until.min(now_ns() + START_TICK_NS));
            beat_when_due(parent, beat);
        }
    }

    fn beat_when_due(parent: &Handle<Channel>, beat: &mut u64) {
        if now_ns() - *beat > BEAT_NS {
            *beat = now_ns();
            heartbeat(parent);
        }
    }

    pub fn run<'a>(
        parent: &Handle<Channel>,
        sleeper: &Sleeper,
        process: &Handle<Process>,
        new: impl Fn() -> Sd<Hw<'a>>,
    ) {
        let began = now_ns();
        let mut counts = [Counts::NONE; 2];
        let mut last: Option<Sd<Hw<'a>>> = None;
        // A start beats only inside itself when it is long: the loop beats between them.
        let mut beat = began;
        let _ = process;
        witness::active(true);
        'all: for cycle in 0..CYCLES {
            let delay = DELAYS_US[cycle as usize % DELAYS_US.len()];
            // A quarter of the cycles leaves the card without its clock for 100 ms.
            let paused = (cycle as usize / DELAYS_US.len()) % 4 == 3;
            for kind in 0..NAMES.len() {
                if now_ns() - began > BUDGET_NS {
                    break 'all;
                }
                beat_when_due(parent, &mut beat);
                // The stop of this turn ends the read of the driver that started before it.
                let mut stopped = None;
                witness::turn(cycle, kind, witness::ABANDON, delay);
                #[cfg(any(
                    feature = "plant-stuck-access",
                    feature = "plant-cpu-hog",
                    feature = "plant-cpu-top"
                ))]
                if cycle == 3 && kind == 0 {
                    witness::plant(process);
                }
                if let Some(mut before) = last.take() {
                    let sectors = before.info().map_or(0, |i| i.sectors);
                    stopped = Extent::whole_for_reading(sectors)
                        .place_read(0, CELL_SECTORS)
                        .and_then(|b| before.abandon_read(b, delay * 1_000, kind == 1));
                }
                if stopped.is_some() && paused {
                    wait(parent, sleeper, &mut beat, RESTART_NS);
                }
                witness::turn(cycle, kind, witness::START, delay);
                let mut sd = new();
                sd.set_experiment(false);
                let up = start_to_up(&mut sd, parent, sleeper, false);
                let stuck = sd.failure() == Some(Failure::ResetStuck);
                let c = &mut counts[kind];
                if let Some(reset) = stopped {
                    c.done += 1;
                    c.failed += u32::from(!up);
                    c.stuck += u32::from(stuck);
                    c.stop_unreset += u32::from(!reset);
                } else {
                    c.apart += 1;
                    c.apart_failed += u32::from(!up);
                    c.apart_stuck += u32::from(stuck);
                }
                if up {
                    last = Some(sd);
                    continue;
                }
                rt::println!(
                    "sd-diag: a start failed: stop {}, cycle {cycle}, after {delay} us, paused {}, reset after the stop {stopped:?}, stuck {stuck}",
                    NAMES[kind],
                    stopped.is_some() && paused
                );
                if !stuck {
                    continue;
                }
                for step in 0..STEPS {
                    beat_when_due(parent, &mut beat);
                    witness::turn(cycle, kind, witness::UNSTICK + u64::from(step) * 16, delay);
                    let clear = sd.unstick(step);
                    witness::turn(cycle, kind, witness::TRIAL, delay);
                    let mut trial = new();
                    trial.set_experiment(false);
                    let up = start_to_up(&mut trial, parent, sleeper, false);
                    rt::println!(
                        "sd-diag: stuck: after step {step}, reset bits clear {clear}, the trial start is {}",
                        if up { "up" } else { "failed" }
                    );
                    if up {
                        last = Some(trial);
                        break;
                    }
                    if step + 1 == STEPS {
                        rt::println!(
                            "sd-diag: stuck: no step frees the controller, the starts end"
                        );
                        break 'all;
                    }
                }
            }
            if (cycle + 1).is_multiple_of(REPORT) {
                tell(&counts, "so far");
            }
        }
        tell(&counts, "done");
    }

    fn tell(counts: &[Counts; 2], what: &str) {
        for (name, c) in NAMES.iter().zip(counts) {
            rt::println!(
                "sd-diag: starts {what}: stop {name}: {} failed of {}, {} stuck, {} stops with a reset bit left",
                c.failed,
                c.done,
                c.stuck,
                c.stop_unreset
            );
            rt::println!(
                "sd-diag: starts {what}: stop {name}: apart {} failed of {}, {} stuck",
                c.apart_failed,
                c.apart,
                c.apart_stuck
            );
        }
        rt::println!("sd-diag: starts {what}: end");
    }
}
