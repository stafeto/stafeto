// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The console on the screen (stafeto#1620, step 3): it draws the kernel log into the frame
//! buffer the firmware left, and takes no input.
//!
//! The log is read by looking: the boot log of the kernel, then the rings of the CPUs with a
//! cursor of its own for each, so nothing is taken from the driver of the serial console. A
//! step reads one batch at most, rewrites about `FEED_CELLS` cells and writes about
//! `DRAW_BYTES` bytes of the picture, then rests nine times as long as it worked
//! (`screen::Pace`), so a program that writes without end neither keeps the service from its
//! heartbeat nor takes more than a tenth of its CPU. The budget of the record is the bound
//! behind that. With a shell (`shell` in the record) a notification of the terminal or of a key
//! starts a step at once, so under a program that writes without end the budget is the bound.
//!
//! Without a frame buffer the service says so and stays: nothing waits for it.

#![no_std]
#![no_main]

mod shell;

use abi::{Access, LOG_BATCH, LOG_SHOWN_AT, LogBatch, Rights};
use core::cell::UnsafeCell;
use proto_init::ServiceArgs;
use proto_wire::Status;
use rt::handle::{Channel, Memory, Resource, Timer};
use rt::service::{Answer, Config, Heartbeat, Notice, Request, Service, Session};
use rt::{Handle, sys, time};
use screen::{CELLS, DRAW_BYTES, Pace, Pending, Shown, grid};
use shell::Shell;
use textscreen::handoff::{HANDOFF_LEN, Handoff, Refusal};
use textscreen::{Cell, Layout, Screen};
use uart::boot::Boot;
use uart::log::{Records, Sources};

rt::entry!(main);

/// Where the service maps the buffer.
const AT: usize = 0x10_0000_0000;
const PAGE: u64 = 4096;

/// The label of the handle of the channel the service's timer is on: label 0 is the
/// heartbeat's (`rt::service::run`).
const TIMER_LABEL: u64 = 1;

/// The codes of a start that failed.
const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 2;
const NO_BUFFER: u64 = 3;
const STOPPED: u64 = 4;
const NO_TIMER: u64 = 5;

/// The most steps the shell waits for the log to run out.
const CATCH_UP: u32 = 2000;

struct Room<T>(UnsafeCell<T>);
// SAFETY: the program has one thread, and `main` takes each room once.
unsafe impl<T> Sync for Room<T> {}
static CELL_ROOM: Room<[Cell; CELLS]> = Room(UnsafeCell::new([Cell::BLANK; CELLS]));

/// What the reading of the log holds.
struct Reader {
    boot: Boot,
    sources: Sources,
    records: Records,
    lines: console_line::Lines,
    /// What the boot log held, so that no ring gives it again.
    shown: Shown,
    /// Records said to be left in the rings.
    left: u64,
    /// A restarted service of the planted fault `break-screen-no-redraw` shows nothing that
    /// was written before it.
    skip: bool,
}

static READER: Room<Reader> = Room(UnsafeCell::new(Reader {
    boot: Boot::new(),
    sources: Sources::new(),
    records: [[0; abi::LOG_RECORD]; LOG_BATCH],
    lines: console_line::Lines::new(),
    shown: Shown::new(),
    left: 0,
    skip: false,
}));
static PENDING: Room<Pending> = Room(UnsafeCell::new(Pending::new()));

impl Reader {
    /// One step of reading: a batch of the boot log while it lasts, one of the rings after.
    fn read(&mut self, log: &Handle<Resource>, pending: &mut Pending) {
        let Reader {
            boot,
            sources,
            records,
            lines,
            shown,
            left,
            skip,
        } = self;
        if !boot.done() {
            let mut peek = |next, into: &mut Records| sys::log_peek_boot(log, next, into).ok();
            let show = !*skip;
            boot.step(&mut peek, records, |text, time| {
                shown.boot(time);
                if show {
                    pending.push(text);
                }
            });
            *left = 1;
            return;
        }
        let mut fetch = |k: usize, cursor: &mut u64, into: &mut Records| -> Option<LogBatch> {
            let first = (*cursor).max(1);
            let (mut batch, next) = if k == 0 {
                sys::log_peek(log, first, into).ok()?
            } else if cfg!(feature = "break-screen-log-seen") {
                // The planted fault: what it was given counts as taken from the console's driver.
                sys::log_peek_console(log, k as u64, first, into).ok()?
            } else {
                sys::log_peek_other(log, k as u64, first, into).ok()?
            };
            *cursor = next;
            // What the kernel showed on its port is in the boot log, or was for its panic.
            let mut kept = 0;
            for i in 0..(batch.count as usize).min(LOG_BATCH) {
                let time = u64::from_le_bytes(into[i][..8].try_into().expect("8 bytes"));
                if into[i][LOG_SHOWN_AT] == 0 && !shown.holds(time) {
                    into[kept] = into[i];
                    kept += 1;
                }
            }
            batch.count = kept as u64;
            Some(batch)
        };
        let batch = sources.batch(&mut fetch, records);
        *left = batch.left;
        if *skip {
            *skip = batch.left > 0;
            return;
        }
        uart::log::text(records, batch, lines, |bytes| pending.push(bytes));
    }
}

/// The screen of a buffer that is there.
struct Picture {
    screen: Screen<'static>,
    layout: Layout,
    pace: Pace,
    log: Handle<Resource>,
    reader: &'static mut Reader,
    pending: &'static mut Pending,
    timer: Handle<Timer>,
    _view: Handle<Channel>,
    /// The terminal and the keys, for a record that says `shell`.
    shell: Option<Shell>,
    /// The shell's side starts once the log is on the screen, or after `CATCH_UP` steps under a
    /// log that never runs out.
    steps: u32,
    channel: core::mem::ManuallyDrop<Handle<Channel>>,
    #[cfg(feature = "probe-split")]
    split: Split,
}

/// Where the time of the steps goes, said every second (`screen-probe shell slow`): the calls
/// to the terminal and the keys, the parser with the cells, and the drawing.
#[cfg(feature = "probe-split")]
#[derive(Default)]
struct Split {
    since: u64,
    steps: u64,
    calls: u64,
    feed: u64,
    draw: u64,
    bytes: u64,
    frames: u64,
}

impl Picture {
    /// One step, and the timer of the next one.
    fn step(&mut self) {
        let began = now();
        self.steps = self.steps.saturating_add(1);
        #[cfg(feature = "probe-split")]
        let before_calls = now();
        let caught_up = self.reader.boot.done() && self.reader.left == 0 && self.pending.is_empty();
        if let Some(shell) = &mut self.shell
            && (caught_up || self.steps > CATCH_UP)
        {
            shell.start(&self.channel, now());
            shell.read_keys(began);
            shell.write_typed();
            shell.read_terminal(&self.channel, self.pending);
        }
        #[cfg(feature = "probe-split")]
        {
            self.split.calls += now() - before_calls;
        }
        // Once the terminal has spoken the log stays off the screen: its lines would break
        // what a program drew there.
        if self.pending.is_empty() && !self.shell.as_ref().is_some_and(|s| s.spoke) {
            self.reader.read(&self.log, self.pending);
        }
        #[cfg(feature = "probe-split")]
        let (before_feed, waited) = (now(), self.pending.waiting());
        let shell = &mut self.shell;
        self.pace.stale |= self.pending.feed(&mut self.screen, &mut |answer| {
            if let Some(shell) = shell {
                shell.answer(answer);
            }
        });
        #[cfg(feature = "probe-split")]
        let before_draw = now();
        #[cfg(feature = "probe-split")]
        {
            self.split.feed += before_draw - before_feed;
            self.split.bytes += (waited - self.pending.waiting()) as u64;
        }
        if !cfg!(feature = "probe-no-draw") && self.pace.draws(began) {
            let layout = self.layout;
            // SAFETY: the window is mapped read and write at AT to the end of the process,
            // whole pages that hold `layout.size()` bytes, and the program has one thread.
            let buffer = unsafe { core::slice::from_raw_parts_mut(AT as *mut u8, layout.size()) };
            self.pace.drawing = self.screen.draw(&layout, buffer, DRAW_BYTES);
            if !self.pace.drawing {
                // SAFETY: a barrier; the writes leave the write buffer before the frame ends.
                unsafe { core::arch::asm!("dsb st", options(nostack, preserves_flags)) };
            }
        }
        #[cfg(feature = "probe-split")]
        {
            let end = now();
            let s = &mut self.split;
            s.steps += 1;
            s.draw += end - before_draw;
            s.frames += u64::from(!self.pace.drawing && end - before_draw > 1_000);
            if end >= s.since + 1_000_000_000 {
                rt::println!(
                    "screen: split steps {} calls {} us feed {} us draw {} us bytes {} frames {}",
                    s.steps,
                    s.calls / 1000,
                    s.feed / 1000,
                    s.draw / 1000,
                    s.bytes,
                    s.frames
                );
                *s = Split {
                    since: end,
                    ..Split::default()
                };
            }
        }
        let spoke = self.shell.as_ref().is_some_and(|s| s.spoke);
        let waiting = !self.pending.is_empty()
            || (!spoke && self.reader.left > 0)
            || self.shell.as_ref().is_some_and(Shell::answering);
        let mut next = self.pace.next(began, now(), waiting);
        if let Some(at) = self.shell.as_ref().and_then(Shell::next_repeat) {
            next = next.min(at);
        }
        // With no timer the picture stands for good while the heartbeats go on: the service
        // ends and init starts it again.
        if sys::timer_set(&self.timer, next).is_err() {
            sys::process_exit(NO_TIMER);
        }
    }
}

fn now() -> u64 {
    time::ticks_to_ns(time::now())
}

struct Console {
    picture: Option<Picture>,
    #[cfg(feature = "probe-cpu")]
    report: Report,
    #[cfg(feature = "probe-crash")]
    crash: bool,
}

/// The CPU time of the thread, said every `EVERY_NS`.
#[cfg(feature = "probe-cpu")]
struct Report {
    thread: Handle<rt::handle::Thread>,
    at: u64,
    ran: u64,
}

impl Service<0> for Console {
    const VERSION: u16 = 1;
    const METHODS: &'static [u16] = &[];
    type Data = ();

    fn request(&mut self, _: &mut Session<(), 0>, _: &mut Request<'_>) -> Answer {
        Answer::Status(Status::UnknownMethod)
    }

    fn notification(&mut self, _: Notice) {
        if let Some(picture) = &mut self.picture {
            picture.step();
        }
        #[cfg(feature = "probe-cpu")]
        self.report.tick();
        #[cfg(feature = "probe-crash")]
        if self.crash && now() > 8_000_000_000 {
            rt::println!("screen: probe, the first instance ends");
            sys::process_exit(7);
        }
    }
}

#[cfg(feature = "probe-cpu")]
impl Report {
    const EVERY_NS: u64 = 5_000_000_000;

    fn tick(&mut self) {
        let at = now();
        if at < self.at + Self::EVERY_NS {
            return;
        }
        let Ok((ran, _)) = sys::thread_times(&self.thread) else {
            return;
        };
        rt::println!(
            "screen: cpu {} us of {} us",
            time::ticks_to_ns(ran.saturating_sub(self.ran)) / 1_000,
            (at - self.at) / 1_000
        );
        (self.at, self.ran) = (at, ran);
    }
}

/// Why there is no picture.
enum Why {
    /// What init made of the device tree.
    Buffer(Refusal),
    Other(&'static str),
}

impl core::fmt::Display for Why {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Why::Buffer(refusal) => refusal.fmt(f),
            Why::Other(why) => f.write_str(why),
        }
    }
}

/// Whether the record's arguments ahead of the handoff say `shell`.
fn wants_shell(args: &[u8]) -> bool {
    ServiceArgs::read(args)
        .ok()
        .and_then(|args| {
            args.own
                .len()
                .checked_sub(HANDOFF_LEN)
                .map(|at| &args.own[..at])
        })
        .is_some_and(|own| own == b"shell")
}

/// The picture over the buffer init told of, or why there is none.
fn picture(
    s: &mut rt::startup::Startup,
    channel: &Handle<Channel>,
    level: u8,
    instance: u32,
) -> Result<Picture, Why> {
    let handoff = ServiceArgs::read(s.args())
        .ok()
        .and_then(|args| {
            args.own
                .len()
                .checked_sub(HANDOFF_LEN)
                .map(|at| &args.own[at..])
        })
        .and_then(Handoff::from_bytes);
    let layout = match handoff {
        Some(Handoff::Buffer { layout, .. }) => layout,
        Some(Handoff::None(why)) => return Err(Why::Buffer(why)),
        None => return Err(Why::Other("init told of no buffer")),
    };
    let window = s
        .take::<Memory>("fb")
        .map_err(|_| Why::Other("no window"))?;
    let log = s
        .take::<Resource>("log")
        .map_err(|_| Why::Other("no log"))?;
    let size = (layout.size() as u64).next_multiple_of(PAGE);
    sys::mem_map(&s.process, &window, 0, size, AT, Access::ReadWrite)
        .map_err(|_| Why::Other("the window does not map"))?;
    let (cols, rows) = grid(&layout);
    // SAFETY: `main` calls this once, and the program has one thread.
    let (cells, reader, pending) = unsafe {
        (
            &mut *CELL_ROOM.0.get(),
            &mut *READER.0.get(),
            &mut *PENDING.0.get(),
        )
    };
    if cfg!(feature = "break-screen-no-redraw") && instance > 0 {
        reader.skip = true;
    }
    let view = sys::handle_label(channel, Rights::RECEIVE, TIMER_LABEL, level)
        .map_err(|_| Why::Other("no label"))?;
    let timer = sys::timer_create(&view, level).map_err(|_| Why::Other("no timer"))?;
    Ok(Picture {
        screen: Screen::new(cols, rows, cells).ok_or(Why::Other("no grid"))?,
        layout,
        pace: Pace::new(),
        log,
        reader,
        pending,
        timer,
        _view: view,
        shell: wants_shell(s.args())
            .then(|| Shell::new(Handle::borrowed(s.parent.raw()), level, cols, rows)),
        channel: Handle::borrowed(channel.raw()),
        steps: 0,
        #[cfg(feature = "probe-split")]
        split: Split::default(),
    })
}

fn main(_: u64) -> u64 {
    let Ok(mut s) = rt::startup() else {
        return NO_START_DATA;
    };
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let budget = rt::budget::take(&mut s, rt::budget::SERVE);
    let level = sys::thread_info(&s.thread).map_or(1, |info| info.base);
    let (period_ns, instance) =
        ServiceArgs::read(s.args()).map_or((0, 0), |a| (a.period_ns, a.instance));
    let Ok(channel) = sys::channel_create(level) else {
        return NOT_REGISTERED;
    };
    if rt::service::register(&s.parent, &channel).is_err() {
        return NOT_REGISTERED;
    }
    let _bound = rt::budget::bind("screen", "serve", budget, &s.thread);
    let picture = match picture(&mut s, &channel, level, instance) {
        Ok(mut picture) => {
            let (cols, rows) = picture.screen.size();
            rt::println!(
                "screen: {}x{} {}, {cols}x{rows} characters",
                picture.layout.width(),
                picture.layout.height(),
                picture.layout.format().name()
            );
            picture.step();
            Some(picture)
        }
        Err(why) => {
            rt::println!("screen: no framebuffer ({why})");
            if cfg!(feature = "break-screen-needs-fb") {
                return NO_BUFFER;
            }
            None
        }
    };
    let mut console = Console {
        picture,
        #[cfg(feature = "probe-cpu")]
        report: Report {
            thread: s.thread,
            at: now(),
            ran: 0,
        },
        #[cfg(feature = "probe-crash")]
        crash: instance == 0,
    };
    let config = Config {
        issued: 0,
        heartbeat: Some(Heartbeat {
            to: &s.parent,
            period_ns,
            priority: level,
        }),
    };
    let _ = rt::service::run::<Console, 1, 0>(&channel, &mut console, config);
    STOPPED
}
