// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The console on the screen (stafeto#1620): it draws the kernel log into the frame buffer the
//! firmware left. With `shell` in its record (the table of `screen-probe shell` alone) it also
//! writes the keys of the input service into a terminal of its own and draws what that
//! terminal says.
//!
//! The log is read by looking: the boot log of the kernel, then the rings of the CPUs with a
//! cursor of its own for each, so nothing is taken from the driver of the serial console.
//!
//! Text comes in and the picture goes out on two clocks (`screen::Pace`). An intake reads one
//! batch of the log, rewriting about `FEED_CELLS` cells, or the output of the shell's terminal
//! until it has no more, and rests nine times as long as it worked. A frame is one pass over
//! the rows in slices of about `DRAW_BYTES` bytes, each followed by nine times its time, at
//! most 30 frames a second. So a flood skips pictures and its writer waits for its bytes
//! alone. The two rests together allow about a fifth of a CPU; the budget of the record holds
//! the service to a tenth at its level, and the rest runs at level 1.
//!
//! Without a frame buffer the service says so and stays: nothing waits for it.

#![no_std]
#![no_main]

#[cfg_attr(not(feature = "shell"), path = "no_shell.rs")]
mod shell;

use abi::{Access, LOG_BATCH, LOG_SHOWN_AT, LogBatch, Rights};
use core::cell::UnsafeCell;
use proto_init::ServiceArgs;
use proto_wire::Status;
use rt::handle::{Channel, Memory, Resource, Timer};
use rt::service::{Answer, Config, Heartbeat, Notice, Request, Service, Session};
use rt::{Handle, sys, time};
use screen::{CELLS, DRAW_BYTES, FEED_CELLS, LOOK_NS, Pace, Pending, Shown, TERMINAL_CELLS, grid};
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
    /// The shell's side starts once the log is on the screen, or after `CATCH_UP` intakes under
    /// a log that never runs out, and goes on from then.
    steps: u32,
    started: bool,
    channel: core::mem::ManuallyDrop<Handle<Channel>>,
}

impl Picture {
    /// One step for the notification of the handle `label`, and the timer of the next one.
    /// Keys and their write to the terminal never wait: they are short and Ctrl-C is one.
    fn step(&mut self, label: u64) {
        let began = now();
        if label == shell::TTY_LABEL {
            self.pace.told();
        }
        let caught_up = self.reader.boot.done() && self.reader.left == 0 && self.pending.is_empty();
        let takes = self.pace.takes(began);
        self.steps = self.steps.saturating_add(u32::from(takes));
        let mut more = false;
        self.started |= caught_up || self.steps > CATCH_UP;
        if let Some(shell) = &mut self.shell
            && self.started
        {
            shell.start(&self.channel, now());
            if label != shell::TTY_LABEL {
                shell.read_keys(began, self.screen.application_cursor());
            }
            shell.write_typed();
            if takes {
                more = shell.read_terminal(&self.channel, self.pending);
            }
            if shell.take_lost() {
                self.pending.restore();
            }
        }
        if takes {
            self.take(began, more);
        }
        self.draw();
        let mut next = self.pace.next();
        if let Some(at) = self.shell.as_ref().and_then(Shell::next_repeat) {
            next = next.min(at);
        }
        // With no timer the picture stands for good while the heartbeats go on: the service
        // ends and init starts it again.
        if sys::timer_set(&self.timer, next).is_err() {
            sys::process_exit(NO_TIMER);
        }
    }

    /// Reads the log while the screen is its, and gives the screen what waits. `more`: the
    /// terminal had output, and may have more.
    fn take(&mut self, began: u64, mut more: bool) {
        // Once the terminal has spoken the log stays off the screen: its lines would break
        // what a program drew there.
        let spoke = self.shell.as_ref().is_some_and(Shell::spoke);
        if self.pending.is_empty() && !spoke {
            self.reader.read(&self.log, self.pending);
        }
        let shell = &mut self.shell;
        let cells = if spoke { TERMINAL_CELLS } else { FEED_CELLS };
        let changed = self.pending.feed(&mut self.screen, cells, &mut |answer| {
            if let Some(shell) = shell {
                shell.answer(answer);
            }
        });
        more |= !self.pending.is_empty()
            || (!spoke && self.reader.left > 0)
            || self.shell.as_ref().is_some_and(Shell::answering);
        let least = if spoke { LOOK_NS } else { 0 };
        self.pace.took(began, now(), changed, more, least);
    }

    /// A slice of the frame, if its time has come.
    fn draw(&mut self) {
        let began = now();
        if !self.pace.draws(began) {
            return;
        }
        let layout = self.layout;
        // SAFETY: the window is mapped read and write at AT to the end of the process, whole
        // pages that hold `layout.size()` bytes, and the program has one thread.
        let buffer = unsafe { core::slice::from_raw_parts_mut(AT as *mut u8, layout.size()) };
        let more = self.screen.draw(&layout, buffer, DRAW_BYTES);
        if !more {
            // SAFETY: a barrier; the writes leave the write buffer before the frame ends.
            unsafe { core::arch::asm!("dsb st", options(nostack, preserves_flags)) };
        }
        self.pace.drew(began, now(), more);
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

    fn notification(&mut self, notice: Notice) {
        if let Some(picture) = &mut self.picture {
            picture.step(notice.label);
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
#[cfg(feature = "shell")]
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
        #[cfg(feature = "shell")]
        shell: wants_shell(s.args())
            .then(|| Shell::new(Handle::borrowed(s.parent.raw()), level, cols, rows)),
        #[cfg(not(feature = "shell"))]
        shell: None,
        channel: Handle::borrowed(channel.raw()),
        steps: 0,
        started: false,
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
            picture.step(TIMER_LABEL);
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
