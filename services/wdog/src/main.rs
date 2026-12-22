// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The power service of the Raspberry Pi 5: it feeds the watchdog, keeps a time limit for
//! unattended runs, and resets the machine when the shell asks for it.
//!
//! The firmware arms the watchdog of the power manager before it starts the kernel
//! (`kernel_watchdog_timeout` of the boot configuration), and the board resets when nobody feeds
//! it: a kernel that hangs or a system that stops running returns the board to its own system by
//! itself. The service maps the page of the block (window `regs`) and writes the timeout to
//! `PM_WDOG` after every notification it takes, which with the heartbeat of its record is every
//! 250 ms. The heartbeat is a blocking send to init that runs before the feed, so an init that
//! hangs stops the feed and the board resets within the timeout (from reading the code; no run has shown it; the explicit rule is issue #1139). The service stands at level 45 on CPU 0,
//! above every program of the shell (they end at 31), so no program starves it; a thread above 45
//! on CPU 0 that keeps the CPU does, and the board resets. It never stops the watchdog.
//!
//! The time limit: `/etc/wdog-limit` of the file service holds a count of seconds. Once that many
//! seconds have passed since the boot (the clock itself, so a restart of the service does not
//! start the count again) the service stops feeding and the board resets by itself within the
//! timeout. A missing file or 0 means no limit; a file that cannot be read, or holds no number,
//! and a missing file service mean the default of 600 s (`wdog::limit_seconds`).
//!
//! The reset: the file `/run/reboot` (`touch /run/reboot` in the shell makes it) makes the service ask init
//! to stop the system with SHUTDOWN, kind reset. A thread of its own below level 30 looks for the
//! file once a second (`poller`), so that the step of the service at its heartbeat is the feed and
//! the clock alone and holds the CPU for a few microseconds; the request to the file service of the
//! look, which runs above level 30, comes once a second from a thread no program waits for. Init stops its records and exits, and the kernel
//! calls PSCI SYSTEM_RESET. The record is named `power`, the one init answers SHUTDOWN for. When
//! init asks the service to stop, it feeds once more, so that the board does not reset before the
//! stop is over.
//!
//! The registers are those of the power manager of the Raspberry Pi SoCs (the layout of the
//! `bcm2835_wdt` driver of Linux): `PM_WDOG` at 0x24 holds the ticks left, 1/65536 s each, in
//! its low 20 bits, and a write needs the password 0x5a in its top byte.

#![no_std]
#![no_main]

use abi::Access;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use posix_fs::{FsError, PosixFs, StartupFiles};
use proto_init::{Method, SHUTDOWN_RESET, ServiceArgs, ShutdownAsk};
use proto_wire::{Header, Reader, Status, Writer};
use rt::handle::{Channel, Memory, Resource};
use rt::service::{Answer, Config as ServiceConfig, Heartbeat, Notice, Request, Service, Session};
use rt::{Handle, mmio, sys};
use wdog::LimitFile;

rt::entry!(main);

/// Where the service maps the block's page.
const REGS_AT: usize = 0x10_0000_0000;
const PAGE: u64 = 4096;
/// `PM_WDOG`, and the password a write to it needs in the top byte.
const PM_WDOG: usize = 0x24;
const PASSWORD: u32 = 0x5a00_0000;
/// The timeout written at each feed: 15 s of 1/65536 s, the one of the boot configuration.
const FEED: u32 = PASSWORD | (15 << 16);
/// The file whose existence asks for the reset, and the file with the limit in seconds.
const REBOOT_FILE: &[u8] = b"/run/reboot";
const LIMIT_FILE: &[u8] = b"/etc/wdog-limit";
/// The codes of a start that failed: no start data, REGISTER or the window, the map.
const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 3;
const NOT_MAPPED: u64 = 4;
const STOPPED: u64 = 5;

/// Whether the window is mapped.
static FED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn feed() {
    if !FED.load(core::sync::atomic::Ordering::Relaxed) {
        return;
    }
    // SAFETY: the window maps the page of the power manager at REGS_AT as device memory, read
    // and write; PM_WDOG is a 32-bit register within it.
    unsafe { mmio::write32(REGS_AT + PM_WDOG, FEED) }
}

struct Cell(UnsafeCell<MaybeUninit<PosixFs>>);

// SAFETY: the table is reached from the one thread of the service.
unsafe impl Sync for Cell {}

static FILES: Cell = Cell(UnsafeCell::new(MaybeUninit::uninit()));

fn connect_files(parent: &Handle<Channel>) -> Result<&'static mut PosixFs, FsError> {
    let startup = StartupFiles::connect(parent, false)?;
    // SAFETY: FILES is aligned, writable and used by nobody else; the one thread of the service
    // reaches it from here on.
    unsafe {
        PosixFs::initialize_at(
            (*FILES.0.get()).as_mut_ptr(),
            startup,
            b"/",
            None,
            false,
            &mut posix_fs::Late::new(),
        )?;
        Ok((*FILES.0.get()).assume_init_mut())
    }
}

/// The limit of the file service's `/etc/wdog-limit` in seconds (wdog::limit_seconds).
fn read_limit(files: &mut PosixFs) -> u64 {
    let fd = match files.open(LIMIT_FILE, proto_fs::READ_ONLY) {
        Ok(fd) => fd,
        Err(FsError::NoEntry) => return wdog::limit_seconds(LimitFile::Missing),
        Err(error) => {
            rt::println!("power: /etc/wdog-limit cannot be opened ({error:?}): the default limit");
            return wdog::limit_seconds(LimitFile::Unreadable);
        }
    };
    let mut bytes = [0u8; 16];
    let read = files.read(fd, &mut bytes);
    let _ = files.close(fd);
    match read {
        Ok(n) => wdog::limit_seconds(LimitFile::Bytes(&bytes[..n])),
        Err(error) => {
            rt::println!("power: /etc/wdog-limit cannot be read ({error:?}): the default limit");
            wdog::limit_seconds(LimitFile::Unreadable)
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
    let args = ServiceArgs::read(s.args()).ok();
    let level = sys::thread_info(&s.thread).map_or(1, |info| info.base);
    let files = match connect_files(&s.parent) {
        Ok(files) => Some(files),
        Err(error) => {
            rt::println!("power: no file service, no reboot request, the default limit: {error:?}");
            None
        }
    };
    // With no file service the limit file cannot be read: the default.
    let have_files = files.is_some();
    let limit = match files {
        Some(files) => read_limit(files),
        None => wdog::limit_seconds(LimitFile::Unreadable),
    };
    let Ok(channel) = sys::channel_create(1) else {
        return NOT_REGISTERED;
    };
    let Ok(mut got) = rt::service::register(&s.parent, &channel) else {
        return NOT_REGISTERED;
    };
    // A record without the window (the table's stand on QEMU) has no watchdog to feed: the
    // limit and the reset command work all the same.
    let regs = got.take::<Memory>("regs").ok();
    if let Some(regs) = &regs {
        if sys::mem_map(&s.process, regs, 0, PAGE, REGS_AT, Access::ReadWrite).is_err() {
            return NOT_MAPPED;
        }
        FED.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    feed();
    if limit == 0 {
        rt::println!("power: feeding the watchdog every 250 ms, no time limit");
    } else {
        rt::println!(
            "power: feeding the watchdog every 250 ms for {limit} s, then the board resets"
        );
    }
    // The look at `/run/reboot` is a thread of its own below level 30 from here on, and the
    // thread alone uses the file service.
    // (The experiment `no-poll` of issue #1152 starts no such thread.)
    if have_files && !cfg!(feature = "no-poll") {
        start_poller(&s);
    }
    #[cfg(feature = "time-steps")]
    rt::service::step_after(probe::report);
    let mut dog = Dog {
        _regs: regs,
        limit,
        limited: false,
        notices: 0,
    };
    let config = ServiceConfig {
        issued: 0,
        heartbeat: Some(Heartbeat {
            to: &s.parent,
            period_ns: args.map_or(0, |a| a.period_ns),
            priority: level,
        }),
    };
    let _ = rt::service::run::<Dog, 1, 0>(&channel, &mut dog, config);
    STOPPED
}

/// The level of the thread that looks for the file: below the measuring threads of a program at
/// level 30 and the shell's programs (31 at most), so that it runs when nothing else wants the CPU.
const POLL_LEVEL: u8 = 20;
/// The time between two looks.
const POLL_NS: u64 = 1_000_000_000;
/// The stack of the thread: the file service's calls are of the depth of a few frames.
static POLL_STACK: rt::Stack<{ 64 * 1024 }> = rt::Stack::new();

/// Starts the thread that looks for `/run/reboot`.
fn start_poller(s: &rt::startup::Startup) {
    // SAFETY: the stack and the message buffer are the thread's own, the thread never ends but
    // with the process, and it takes the file service for itself: nothing else in the process
    // uses it after the limit has been read.
    let made = unsafe {
        sys::thread_create(
            &s.process,
            poller,
            POLL_STACK.top(),
            s.parent.raw().0,
            POLL_LEVEL,
            abi::Policy::Fifo,
            abi::INIT_MSGBUF as usize + PAGE as usize,
        )
    };
    match made {
        Ok(thread) => {
            if sys::thread_start(&thread).is_err() {
                rt::println!("power: the thread that looks for /run/reboot did not start");
            }
            core::mem::forget(thread);
        }
        Err(error) => rt::println!("power: no thread for /run/reboot: {error:?}"),
    }
}

/// The thread that looks for `/run/reboot` once a second and asks init to reset the system when
/// it finds the file. It stands below level 30, and it is the only user of the file service after
/// the start. The request to the file service of each look still runs at the file service's level
/// (above 30); it comes once a second and no heartbeat of the service waits for it.
extern "C" fn poller(parent: u64) -> ! {
    let parent = Handle::<Channel>::borrowed(abi::Handle(parent));
    // SAFETY: `connect_files` made the table before this thread started and nothing else uses it.
    let files = unsafe { (*FILES.0.get()).assume_init_mut() };
    let channel = sys::channel_create(POLL_LEVEL).expect("the channel of the look");
    let timer = sys::timer_create(&channel, POLL_LEVEL).expect("the timer of the look");
    let mut asked = false;
    loop {
        let due = sys::clock_now().unwrap_or(0).saturating_add(POLL_NS);
        if sys::timer_set(&timer, due).is_ok() {
            let _ = sys::receive(&channel);
        }
        #[cfg(feature = "time-steps")]
        let began = rt::time::now();
        let found = !asked && reboot_asked(files);
        #[cfg(feature = "time-steps")]
        rt::println!(
            "power-step poller look {}",
            rt::time::ticks_to_ns(rt::time::now().saturating_sub(began))
        );
        if !found {
            continue;
        }
        rt::println!("power: reboot");
        if ask(&parent) {
            asked = true;
        } else {
            rt::println!("power: SHUTDOWN refused");
        }
    }
}

/// SHUTDOWN with kind reset to init; true when init took it.
fn ask(parent: &Handle<Channel>) -> bool {
    let mut w = Writer::new();
    let ask = ShutdownAsk {
        kind: SHUTDOWN_RESET,
        flags: 0,
    };
    let written = Header::new(Method::Shutdown.number(), proto_init::VERSION)
        .write(&mut w)
        .and_then(|()| ask.write(&mut w));
    if written.is_err() {
        return false;
    }
    let reply = sys::send(parent, w.as_bytes()).map(|reply| {
        let mut buffer = [0; abi::MESSAGE_MAX];
        Reader::new(reply.bytes(&mut buffer)).u32()
    });
    reply == Ok(Ok(Status::Ok.code()))
}

fn reboot_asked(files: &mut PosixFs) -> bool {
    match files.open(REBOOT_FILE, proto_fs::READ_ONLY) {
        Ok(fd) => {
            let _ = files.close(fd);
            true
        }
        Err(_) => false,
    }
}

/// The service: the window stays mapped for its life.
struct Dog {
    _regs: Option<Handle<Memory>>,
    /// Seconds from the boot, 0 for none.
    limit: u64,
    /// The limit passed: no more feeding.
    limited: bool,
    /// The notifications taken (for the experiment `rare-feed` of issue #1152).
    notices: u32,
}

impl Service<0> for Dog {
    const VERSION: u16 = 1;
    const METHODS: &'static [u16] = &[];
    type Data = ();

    fn request(&mut self, _: &mut Session<(), 0>, _: &mut Request<'_>) -> Answer {
        Answer::Status(Status::UnknownMethod)
    }

    /// The step at each heartbeat: the clock (a read of the counter, no call), and the feed, one
    /// store to the power manager. Nothing else: no call to another service.
    #[cfg(feature = "time-steps")]
    fn measured_step(&mut self, sample: rt::service::StepSample, _: &[Option<Session<(), 0>>]) {
        probe::beat(sample.whole, sample.took);
    }

    #[cfg(feature = "time-steps")]
    fn between_notifications(&mut self, _: Notice) {
        use rt::time::{now, ticks_to_ns};
        let ns = |a: u64, b: u64| ticks_to_ns(b.saturating_sub(a));
        let enter = now();
        let late = ticks_to_ns(enter).saturating_sub(rt::service::last_due_ns());
        let t0 = now();
        // The time limit holds in the timing build too: after it the register is not written (a
        // build that fed for ever left the board without a way to reset it).
        if !self.limited {
            // SAFETY: the window maps the page of the power manager at REGS_AT; one aligned store.
            unsafe { mmio::write32(REGS_AT + PM_WDOG, FEED) };
        }
        let t1 = now();
        // SAFETY: a barrier has no other effect.
        unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
        let t2 = now();
        // SAFETY: a 32-bit read of the same register.
        let _ = unsafe { mmio::read32(REGS_AT + PM_WDOG) };
        let t3 = now();
        let t4 = now();
        let clock = sys::clock_now().unwrap_or(0);
        let t5 = now();
        probe::push(
            [
                late,
                ns(t0, t1),
                ns(t1, t2),
                ns(t2, t3),
                ns(t3, t4),
                ns(t4, t5),
                ns(enter, t5),
            ],
            (
                ticks_to_ns(enter).saturating_sub(late),
                ticks_to_ns(enter),
                ticks_to_ns(t5),
            ),
        );
        if !self.limited && wdog::limit_passed(clock, self.limit) {
            self.limited = true;
        }
    }

    #[cfg(not(feature = "time-steps"))]
    fn between_notifications(&mut self, _: Notice) {
        // The clock itself counts from the boot: an instance that init started again after a
        // hang finds the limit passed already, and does not feed.
        let since_boot = rt::time::ticks_to_ns(rt::time::now());
        #[cfg(feature = "break-hang")]
        if since_boot > HANG_AFTER_NS {
            // A planted fault: the service spins above every program and feeds no more.
            loop {
                core::hint::spin_loop();
            }
        }
        if !self.limited && wdog::limit_passed(since_boot, self.limit) {
            self.limited = true;
            rt::println!("power: the time limit has passed, the watchdog is not fed any more");
        }
        self.notices = self.notices.wrapping_add(1);
        if !self.limited && (!cfg!(feature = "rare-feed") || self.notices.is_multiple_of(10)) {
            feed();
        }
    }

    /// Init stops the system: one more feed, so that the stop (init's waves, the exit of init
    /// and the kernel's reset) is over before the watchdog bites.
    fn stop(&mut self) {
        if !self.limited {
            feed();
        }
        sys::process_exit(0)
    }
}

/// When the planted fault of the feature `break-hang` starts: 40 s after the boot.
#[cfg(feature = "break-hang")]
const HANG_AFTER_NS: u64 = 40_000_000_000;

/// The timing of each part of the step (feature `time-steps`, issue #1152, never shipped): the
/// clock of the counter around the write of the register, a barrier after it, a read back, the
/// look at the file and the call of the clock, with the time from the instant the heartbeat was
/// due to the start of the step and the dispatch of the heartbeat itself (the sample of the
/// loop). A window of 240 steps (60 s) prints the median and the greatest of each part, after
/// the step, and starts over.
#[cfg(feature = "time-steps")]
mod probe {
    use core::cell::UnsafeCell;

    const ROWS: usize = 240;
    const SHOWN: usize = 8;
    const COLS: usize = 9;
    const NAMES: [&str; COLS] = [
        "late", "write", "dsb", "read", "look", "clock", "step", "beat", "beat-cpu",
    ];

    struct State {
        rows: [[u32; COLS]; ROWS],
        n: usize,
        window: u32,
        beat: (u64, u64),
        /// The instants, in nanoseconds of the clock, of the first steps of the window:
        /// the heartbeat due, the start of the step and its end.
        at: [(u64, u64, u64); SHOWN],
    }
    struct Cell(UnsafeCell<State>);
    // SAFETY: the one thread of the service reaches it.
    unsafe impl Sync for Cell {}
    static STATE: Cell = Cell(UnsafeCell::new(State {
        rows: [[0; COLS]; ROWS],
        n: 0,
        window: 0,
        beat: (0, 0),
        at: [(0, 0, 0); SHOWN],
    }));

    fn state() -> &'static mut State {
        // SAFETY: as above.
        unsafe { &mut *STATE.0.get() }
    }

    /// The sample of the dispatch of the heartbeat that came with this notification, in ns.
    pub fn beat(whole_ticks: u64, took_ticks: u64) {
        state().beat = (
            rt::time::ticks_to_ns(whole_ticks),
            rt::time::ticks_to_ns(took_ticks),
        );
    }

    pub fn push(parts: [u64; 7], at: (u64, u64, u64)) {
        let st = state();
        if st.n >= ROWS {
            return;
        }
        if st.n < SHOWN {
            st.at[st.n] = at;
        }
        let mut row = [0u32; COLS];
        for (c, p) in parts.iter().enumerate() {
            row[c] = (*p).min(u64::from(u32::MAX)) as u32;
        }
        row[7] = st.beat.0.min(u64::from(u32::MAX)) as u32;
        row[8] = st.beat.1.min(u64::from(u32::MAX)) as u32;
        st.rows[st.n] = row;
        st.n += 1;
    }

    /// After each step: the window that is full goes out.
    pub fn report() {
        let st = state();
        if st.n < ROWS {
            return;
        }
        st.window += 1;
        let mut line = [0u32; 2 * COLS];
        for c in 0..COLS {
            let mut v = [0u32; ROWS];
            for (i, r) in st.rows.iter().enumerate() {
                v[i] = r[c];
            }
            v.sort_unstable();
            line[2 * c] = v[ROWS / 2];
            line[2 * c + 1] = v[ROWS - 1];
        }
        rt::println!(
            "power-step window {} (microseconds, median and greatest of {} steps):",
            st.window,
            ROWS
        );
        for c in 0..COLS {
            let (m, g) = (line[2 * c], line[2 * c + 1]);
            rt::println!(
                "power-step {} {}.{} {}.{}",
                NAMES[c],
                m / 1000,
                (m % 1000) / 100,
                g / 1000,
                (g % 1000) / 100
            );
        }
        for (i, (due, enter, exit)) in st.at.iter().enumerate() {
            rt::println!(
                "power-step at {} {} {} {} {}",
                st.window,
                i,
                due,
                enter.saturating_sub(*due),
                exit.saturating_sub(*due)
            );
        }
        st.n = 0;
    }
}
