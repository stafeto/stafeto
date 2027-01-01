// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The power service of the Raspberry Pi 5: it feeds the watchdog, keeps a time limit for
//! unattended runs, and resets the machine when the shell asks for it.
//!
//! The firmware arms the watchdog of the power manager before it starts the kernel
//! (`kernel_watchdog_timeout` of the boot configuration), and the board resets when nobody feeds
//! it: a kernel that hangs or a system that stops running returns the board to its own system by
//! itself. The service maps the page of the block (window `regs`) and writes the timeout to
//! `PM_WDOG` at each step it takes, which with the heartbeat of its record is every 250 ms. The
//! feed follows one rule (`wdog::may_feed`): init answered the last HEARTBEAT with status 0
//! (`rt::service::last_beat_answered`), and the time limit from the boot has not passed. No answer,
//! an error or a refusal means no feed, so an init that hangs or refuses stops it and the board
//! resets within the timeout (`cargo xtask pi5-feed` shows it on QEMU, `--break-init-hang` on the
//! board). The look at `/run/reboot` and the file service have no part in the feed. The service
//! stands at level 45, above every program of the shell (they end at 31) and above the level a
//! service falls to when its budget is spent (32), so no program starves it; a service above 45 or
//! a real-time thread on its CPU that keeps the CPU does, and the board then resets. It never
//! stops the watchdog.
//!
//! The temperature: a record with a window `sensor` over the page of the SoC's sensor gives the
//! service one register to read (`wdog::TSENS_STATUS`). The line comes at the start, and after
//! that the thread of the looks reads once a second and writes a line for each step of 5 degrees.
//!
//! The step at each heartbeat is the clock (a read of the counter) and the store to the register,
//! and nothing else: it calls no other service, so it holds its CPU for a
//! short time only (issue #1152), and a thread below level 45 waits no longer for it.
//!
//! The time limit: `/etc/wdog-limit` of the file service holds a count of seconds. Once that many
//! seconds have passed since the boot (the clock itself, so a restart of the service does not
//! start the count again) the service stops feeding and the board resets by itself within the
//! timeout. A missing file or 0 means no limit; a file that cannot be read, or holds no number,
//! and a missing file service mean the default of 600 s (`wdog::limit_seconds`).
//!
//! The reset: the file `/run/reboot` (`touch /run/reboot` in the shell makes it) makes the service
//! ask init to stop the system with SHUTDOWN, kind reset. A thread of the service at level 1
//! looks for the file once a second (`poller`); the look is a call to the file service, which runs
//! above level 30, so it stays out of the step at the heartbeat. Init stops its records and
//! exits, and the kernel calls PSCI SYSTEM_RESET. The record is named `power`, a name init
//! answers SHUTDOWN for. Init stops this service after every other but the driver of the
//! console, so the feed goes on for as long as the stop takes, by the same rule; a hung init
//! answers no heartbeat and the board resets. At its own notice the service feeds once more,
//! for the console's last lines and the reset.
//!
//! The registers are those of the power manager of the Raspberry Pi SoCs (the layout of the
//! `bcm2835_wdt` driver of Linux): `PM_WDOG` at 0x24 holds the ticks left, 1/65536 s each, in
//! its low 20 bits, and a write needs the password 0x5a in its top byte.

#![no_std]
#![no_main]

use abi::Access;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use posix_fs::{FsError, PosixFs, StartupFiles};
use proto_init::{Method, SHUTDOWN_RESET, ServiceArgs, ShutdownAsk};
use proto_wire::{Header, Reader, Status, Writer};
use rt::handle::Thread;
use rt::handle::{Channel, Memory, Resource};
use rt::service::{Answer, Config as ServiceConfig, Heartbeat, Notice, Request, Service, Session};
use rt::{Handle, mmio, sys};
use wdog::{LimitFile, Look, Looks, Verdict};

rt::entry!(main);

/// Where the service maps the block's page.
const REGS_AT: usize = 0x10_0000_0000;
const PAGE: u64 = 4096;
/// Where the service maps the page of the temperature sensor, when its record has one.
const SENSOR_AT: usize = REGS_AT + PAGE as usize;
/// `PM_WDOG`, and the password a write to it needs in the top byte.
const PM_WDOG: usize = 0x24;
const PASSWORD: u32 = 0x5a00_0000;
/// The timeout written at each feed: 15 s of 1/65536 s, the one of the boot configuration.
const FEED: u32 = PASSWORD | (15 << 16);
/// The file whose existence asks for the reset, and the file with the limit in seconds.
const REBOOT_FILE: &[u8] = b"/run/reboot";
/// When the probe of a long stop asks for the reset (`probe-ask-reset`), from the boot.
const ASK_NS: u64 = 30_000_000_000;
const LIMIT_FILE: &[u8] = b"/etc/wdog-limit";
/// The codes of a start that failed: no start data, REGISTER or the window, the map.
const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 3;
const NOT_MAPPED: u64 = 4;
const STOPPED: u64 = 5;
/// The thread that looks for the reset request could not be made or started.
const NO_POLLER: u64 = 6;
/// The second session of the file service could not be made.
const NO_PROBE: u64 = 7;

/// Whether the window is mapped.
static FED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The feeds counted, for the probe on QEMU, where no watchdog register stands (`feed-counter`):
/// one line a feed with the count and the clock of the boot.
#[cfg(feature = "feed-counter")]
static FEEDS: AtomicU64 = AtomicU64::new(0);

fn feed() {
    #[cfg(feature = "feed-counter")]
    {
        let n = FEEDS.fetch_add(1, Ordering::Relaxed) + 1;
        rt::println!("power: fed {n} at {} ms", since_boot() / 1_000_000);
    }
    if !FED.load(core::sync::atomic::Ordering::Relaxed) {
        return;
    }
    // SAFETY: the window maps the page of the power manager at REGS_AT as device memory, read
    // and write; PM_WDOG is a 32-bit register within it.
    unsafe { mmio::write32(REGS_AT + PM_WDOG, FEED) }
}

/// Whether the page of the sensor is mapped, and the temperature the last line told
/// (`NOT_TOLD` before the first).
static SENSOR: AtomicBool = AtomicBool::new(false);
static TOLD_TEMPERATURE: AtomicI32 = AtomicI32::new(NOT_TOLD);
const NOT_TOLD: i32 = i32::MIN;

/// Reads the temperature of the SoC and writes a line when it has moved (wdog::temperature_told).
fn tell_temperature() {
    if !SENSOR.load(Ordering::Relaxed) {
        return;
    }
    // SAFETY: the window maps the page of the sensor at SENSOR_AT as device memory, read only;
    // the status is a 32-bit register within it.
    let status = unsafe { mmio::read32(SENSOR_AT + wdog::TSENS_STATUS) };
    let Some(now) = wdog::soc_millicelsius(status) else {
        return;
    };
    let last = TOLD_TEMPERATURE.load(Ordering::Relaxed);
    if wdog::temperature_told((last != NOT_TOLD).then_some(last), now) {
        TOLD_TEMPERATURE.store(now, Ordering::Relaxed);
        rt::println!("power: the SoC is at {now} millidegrees C");
    }
}

struct Cell(UnsafeCell<MaybeUninit<PosixFs>>);

// SAFETY: the table is reached from the one thread of the service.
unsafe impl Sync for Cell {}

static FILES: Cell = Cell(UnsafeCell::new(MaybeUninit::uninit()));

fn connect_files(parent: &Handle<Channel>) -> Result<&'static mut PosixFs, FsError> {
    let startup = StartupFiles::connect(parent, false)?;
    // A second session of the file service whose channel the poller asks about when a look fails.
    if let Ok(probe) = rt::service::connect(parent, "ramfs") {
        PROBE.store(probe.raw().0, Ordering::Relaxed);
        core::mem::forget(probe);
    }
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
    if let Ok(sensor) = got.take::<Memory>("sensor") {
        if sys::mem_map(&s.process, &sensor, 0, PAGE, SENSOR_AT, Access::Read).is_err() {
            return NOT_MAPPED;
        }
        SENSOR.store(true, Ordering::Relaxed);
        tell_temperature();
        core::mem::forget(sensor);
    }
    // No feed here: a service that init started again after a hang feeds nothing until its step
    // has seen that the limit has not passed and that it does not hang again.
    if limit == 0 {
        rt::println!("power: feeding the watchdog every 250 ms, no time limit");
    } else {
        rt::println!(
            "power: feeding the watchdog every 250 ms for {limit} s, then the board resets"
        );
    }
    // The look at `/run/reboot` is a thread of its own below the programs from here on, and the
    // thread alone uses the file service.
    if wdog::files_plan(have_files, PROBE.load(Ordering::Relaxed) != 0) == wdog::FilesPlan::Refuse {
        rt::println!("power: no second session with the file service, the service ends");
        return NO_PROBE;
    }
    if have_files && !start_poller(&s) {
        // No way to reset on request: the service ends and init starts it again (or reports it).
        return NO_POLLER;
    }
    #[cfg(feature = "probe-above")]
    start_above(&s);
    #[cfg(feature = "probe-load")]
    start_load(&s);
    let mut dog = Dog {
        _regs: regs,
        limit,
        limited: false,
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

/// The probe of the feed (`probe-above`, QEMU only): a thread at level 47, above the service's 45
/// on the CPU of its main thread, spins for 0.7 s from 28 s after the boot (init kills a service that
/// stays silent for about a second). The step of the main thread cannot run then, and the feed
/// stops.
#[cfg(feature = "probe-above")]
static ABOVE_STACK: rt::GuardedStack<{ 16 * 1024 }> = rt::GuardedStack::new();

#[cfg(feature = "probe-above")]
fn start_above(s: &rt::startup::Startup) {
    // SAFETY: the stack is the thread's own and the thread ends only with the process.
    let made = unsafe {
        sys::thread_create(
            &s.process,
            above,
            ABOVE_STACK
                .guard(&s.process)
                .expect("the guard of a thread\'s stack"),
            0,
            47,
            abi::Policy::Fifo,
            abi::INIT_MSGBUF as usize + 2 * PAGE as usize,
        )
    };
    if let Ok(thread) = made {
        let _ = sys::thread_start(&thread);
        core::mem::forget(thread);
    }
}

#[cfg(feature = "probe-above")]
extern "C" fn above(_: u64) -> ! {
    let channel = sys::channel_create_wait(47).expect("the channel of the probe");
    let timer = sys::timer_create(&channel, 47).expect("the timer of the probe");
    // Wait for 28 s of the boot, spin for 0.7 s, then sleep for good.
    let _ = sys::timer_set(&timer, 28_000_000_000);
    let _ = sys::receive(&channel);
    let began = since_boot();
    while since_boot() < began + 700_000_000 {
        core::hint::spin_loop();
    }
    rt::println!(
        "power: probe, the thread above the service spun from {} ms to {} ms",
        began / 1_000_000,
        since_boot() / 1_000_000
    );
    loop {
        let _ = sys::receive(&channel);
    }
}

/// The probe of the feed (`probe-load`, QEMU only): a program at level 31, the top of the programs,
/// that keeps every CPU for 20 s from 6 s after the boot. One thread at level 31 stands on each
/// CPU, spins, and says how long the kernel let it run: the figure proves that the loops held the
/// CPUs. The service's step at level 45 goes on feeding.
#[cfg(feature = "probe-load")]
const LOAD_CPUS: usize = 4;
#[cfg(feature = "probe-load")]
const LOAD_FROM_NS: u64 = 6_000_000_000;
#[cfg(feature = "probe-load")]
const LOAD_FOR_NS: u64 = 20_000_000_000;
#[cfg(feature = "probe-load")]
static LOAD_STACKS: [rt::GuardedStack<{ 16 * 1024 }>; LOAD_CPUS] =
    [const { rt::GuardedStack::new() }; LOAD_CPUS];
#[cfg(feature = "probe-load")]
static LOAD_THREADS: [AtomicU64; LOAD_CPUS] = [const { AtomicU64::new(0) }; LOAD_CPUS];

#[cfg(feature = "probe-load")]
fn start_load(s: &rt::startup::Startup) {
    for c in 0..LOAD_CPUS {
        // SAFETY: each stack is one thread's own and the threads end only with the process.
        let made = unsafe {
            sys::thread_create_on(
                &s.process,
                load,
                LOAD_STACKS[c]
                    .guard(&s.process)
                    .expect("the guard of a thread\'s stack"),
                c as u64,
                31,
                abi::Policy::Fifo,
                abi::INIT_MSGBUF as usize + (3 + c) * PAGE as usize,
                None,
                (c + 1) as u8,
            )
        };
        if let Ok(thread) = made {
            LOAD_THREADS[c].store(thread.raw().0, Ordering::Relaxed);
            let _ = sys::thread_start(&thread);
            core::mem::forget(thread);
        }
    }
}

#[cfg(feature = "probe-load")]
extern "C" fn load(c: u64) -> ! {
    let channel = sys::channel_create_wait(31).expect("the channel of the load");
    let timer = sys::timer_create(&channel, 31).expect("the timer of the load");
    let _ = sys::timer_set(&timer, LOAD_FROM_NS);
    let _ = sys::receive(&channel);
    let began = since_boot();
    while since_boot() < began + LOAD_FOR_NS {
        core::hint::spin_loop();
    }
    let elapsed = since_boot() - began;
    let me = Handle::<Thread>::borrowed(abi::Handle(
        LOAD_THREADS[c as usize].load(Ordering::Relaxed),
    ));
    let ran = sys::thread_ran(&me).map_or(0, rt::time::ticks_to_ns);
    rt::println!(
        "power: probe, load thread {c} on cpu {c} ran {} ms of {} ms",
        ran / 1_000_000,
        elapsed / 1_000_000
    );
    loop {
        let _ = sys::receive(&channel);
    }
}

/// The level of the thread that looks for the file: below every program, so that it runs when
/// nothing else wants the CPU (`levels::POWER_POLL`). The step lends it `POLL_LENT_LEVEL` while its last finished look is
/// older than `wdog::POLL_STALE_NS`.
const POLL_LEVEL: u8 = levels::POWER_POLL.level;
const POLL_LENT_LEVEL: u8 = levels::POWER_POLL.other;
/// The time between two looks.
const POLL_NS: u64 = 1_000_000_000;
/// The stack of the thread: the file service's calls are of the depth of a few frames (the deepest
/// use measured on QEMU is in `docs/pi5-boot.md`).
const POLL_STACK_BYTES: usize = 16 * 1024;
static POLL_STACK: rt::GuardedStack<POLL_STACK_BYTES> = rt::GuardedStack::new();
/// The time of the end of the last look (ns from the boot), and whether the step lent the thread
/// its higher level, and the thread's handle.
static LAST_LOOK: AtomicU64 = AtomicU64::new(0);
static LENT: AtomicBool = AtomicBool::new(false);
static POLLER: AtomicU64 = AtomicU64::new(0);
/// A second session with the file service, only to ask the kernel whether its channel is closed
/// (the raw handle, 0 for none), and whether the first loan of the level has been told.
static PROBE: AtomicU64 = AtomicU64::new(0);
static TOLD: AtomicBool = AtomicBool::new(false);
static STUCK: AtomicBool = AtomicBool::new(false);

fn since_boot() -> u64 {
    rt::time::ticks_to_ns(rt::time::now())
}

/// Starts the thread that looks for `/run/reboot`; false when it could not be made or started.
fn start_poller(s: &rt::startup::Startup) -> bool {
    LAST_LOOK.store(since_boot(), Ordering::Relaxed);
    // SAFETY: the stack and the message buffer are the thread's own, the thread never ends but
    // with the process, and it takes the file service for itself: nothing else in the process
    // uses it after the limit has been read.
    let made = unsafe {
        sys::thread_create(
            &s.process,
            poller,
            POLL_STACK
                .guard(&s.process)
                .expect("the guard of a thread\'s stack"),
            s.parent.raw().0,
            POLL_LEVEL,
            abi::Policy::Fifo,
            abi::INIT_MSGBUF as usize + PAGE as usize,
        )
    };
    match made {
        Ok(thread) => {
            POLLER.store(thread.raw().0, Ordering::Relaxed);
            let started = sys::thread_start(&thread).is_ok();
            if !started {
                rt::println!("power: the thread that looks for /run/reboot did not start");
            }
            core::mem::forget(thread);
            started
        }
        Err(error) => {
            rt::println!("power: no thread for /run/reboot: {error:?}");
            false
        }
    }
}

/// Moves the thread of the looks to `level`; false when the kernel refused.
fn poller_to(level: u8) -> bool {
    let thread = Handle::<Thread>::borrowed(abi::Handle(POLLER.load(Ordering::Relaxed)));
    sys::thread_set_priority(&thread, level, abi::Policy::Fifo).is_ok()
}

/// The step's part of the bound on the reset request: when the last finished look is older than
/// `wdog::POLL_STALE_NS` the thread of the looks is lent the service's level, and it lowers
/// itself when it has finished a look. One call to the kernel, none to another service.
fn help_poller(now: u64) {
    if cfg!(feature = "break-no-lend") {
        return;
    }
    if POLLER.load(Ordering::Relaxed) != 0
        && !LENT.load(Ordering::Relaxed)
        && wdog::poll_overdue(now, LAST_LOOK.load(Ordering::Relaxed))
        && poller_to(POLL_LENT_LEVEL)
    {
        LENT.store(true, Ordering::Relaxed);
    }
}

/// The thread that looks for `/run/reboot` once a second and asks init to reset the system when
/// it finds the file, or when the file service is gone. It stands below the programs, and it is the
/// only user of the file service after the start. The request to the file service of each look
/// still runs at the file service's level (above 30); it comes once a second and no heartbeat of
/// the service waits for it.
extern "C" fn poller(parent: u64) -> ! {
    let parent = Handle::<Channel>::borrowed(abi::Handle(parent));
    // SAFETY: `connect_files` made the table before this thread started and nothing else uses it.
    let files = unsafe { (*FILES.0.get()).assume_init_mut() };
    // A wait channel and a timer at the level the step lends: the expiry of the timer is handled at
    // the timer's level, and a program above `POLL_LEVEL` that keeps the CPU would hold an expiry
    // at `POLL_LEVEL` back for good. The wait channel lends nothing to the thread, which stays at
    // `POLL_LEVEL` until the step lends it its own.
    let channel = sys::channel_create_wait(POLL_LENT_LEVEL).expect("the channel of the look");
    let timer = sys::timer_create(&channel, POLL_LENT_LEVEL).expect("the timer of the look");
    let mut looks = Looks::new();
    let mut asked = false;
    loop {
        let due = sys::clock_now().unwrap_or(0).saturating_add(POLL_NS);
        if sys::timer_set(&timer, due).is_ok() {
            let _ = sys::receive(&channel);
        }
        tell_temperature();
        let look = if cfg!(feature = "probe-ask-reset") && since_boot() >= ASK_NS {
            Look::Found
        } else {
            look(files)
        };
        let now = since_boot();
        LAST_LOOK.store(now, Ordering::Relaxed);
        // The first loan only: a line at level 45 every 5 s would itself be a delay.
        if LENT.load(Ordering::Relaxed) && !TOLD.swap(true, Ordering::Relaxed) {
            rt::println!("power: the look was overdue and ran at the service's level");
        }
        let verdict = if asked {
            Verdict::Nothing
        } else {
            looks.record(look, now)
        };
        match verdict {
            Verdict::Nothing => {}
            Verdict::Reboot => {
                rt::println!("power: reboot");
                asked = ask(&parent);
            }
            Verdict::FilesLost => {
                rt::println!("power: the file service is gone, asking init for a reset");
                asked = ask(&parent);
            }
        }
        if verdict != Verdict::Nothing && !asked {
            rt::println!("power: SHUTDOWN refused");
        }
        #[cfg(feature = "stack-depth")]
        rt::println!(
            "power: the look thread has used {} bytes",
            POLL_STACK.used()
        );
        // The step lent the level: back to the base one now that a look is finished. The loan is
        // cleared first: a busy program on this CPU preempts the thread at the lowering, and the
        // step has to see that it may lend again.
        if LENT.swap(false, Ordering::Relaxed) && !poller_to(POLL_LEVEL) {
            // It stays at the service's level and the next look tries again.
            LENT.store(true, Ordering::Relaxed);
            if !STUCK.swap(true, Ordering::Relaxed) {
                rt::println!("power: the look thread did not go back to its level");
            }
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

/// One look at `/run/reboot`.
fn look(files: &mut PosixFs) -> Look {
    match files.open(REBOOT_FILE, proto_fs::READ_ONLY) {
        Ok(fd) => {
            let _ = files.close(fd);
            Look::Found
        }
        Err(FsError::NoEntry) => Look::NoFile,
        Err(_) => {
            // Only a closed channel is the end of the file service; a shortage passes.
            let probe = PROBE.load(Ordering::Relaxed);
            let closed = probe != 0
                && sys::channel_info(&Handle::<Channel>::borrowed(abi::Handle(probe)))
                    .is_ok_and(|info| info.closed);
            if closed { Look::Closed } else { Look::Failed }
        }
    }
}

/// The service: the window stays mapped for its life.
struct Dog {
    _regs: Option<Handle<Memory>>,
    /// Seconds from the boot, 0 for none.
    limit: u64,
    /// The limit passed: no more feeding.
    limited: bool,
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
        // The feed needs init's answer to the last HEARTBEAT with status 0, and the limit from
        // the boot not passed (`wdog::may_feed`). The look at `/run/reboot`, the file service and
        // the programs have no part in it.
        // The planted fault `break-feed-unanswered` feeds on no answer.
        let answered = cfg!(feature = "break-feed-unanswered") || rt::service::last_beat_answered();
        if !self.limited && wdog::may_feed(since_boot, self.limit, answered) {
            feed();
        }
        help_poller(since_boot);
    }

    /// Init stops the system, and every service but the console has ended: one more feed, so
    /// that the rest (the console's wave, the exit of init and the kernel's reset) is over
    /// before the watchdog bites.
    fn stop(&mut self) {
        if !self.limited && !wdog::limit_passed(since_boot(), self.limit) {
            feed();
        }
        sys::process_exit(0)
    }
}

/// When the planted fault of the feature `break-hang` starts: 40 s after the boot.
#[cfg(feature = "break-hang")]
const HANG_AFTER_NS: u64 = 40_000_000_000;
