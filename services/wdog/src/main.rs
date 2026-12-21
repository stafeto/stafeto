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
//! 250 ms. It feeds from a notification at a low priority, so a program above that priority that
//! keeps the CPU for the whole timeout starves it and the board resets; it does not look at the
//! health of init (see docs/pi5-boot.md). It never stops the watchdog.
//!
//! The time limit: `/etc/wdog-limit` of the file service holds a count of seconds. Once that many
//! seconds have passed since the start the service stops feeding and the board resets by itself
//! within the timeout, whatever the system does. A missing file, 0 or a bad number means no limit.
//!
//! The reset: the file `/run/reboot` (`touch /run/reboot` in the shell makes it) makes the service ask init
//! to stop the system with SHUTDOWN, kind reset. Init stops its records and exits, and the kernel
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

/// The limit of the file service's `/etc/wdog-limit` in seconds; 0 when there is none.
fn read_limit(files: &mut PosixFs) -> u64 {
    let fd = match files.open(LIMIT_FILE, proto_fs::READ_ONLY) {
        Ok(fd) => fd,
        Err(FsError::NoEntry) => return 0,
        Err(error) => {
            rt::println!("power: no limit: /etc/wdog-limit cannot be opened: {error:?}");
            return 0;
        }
    };
    let mut bytes = [0u8; 16];
    let n = files.read(fd, &mut bytes).unwrap_or(0);
    let _ = files.close(fd);
    match wdog::parse_limit(&bytes[..n]) {
        Some(seconds) => seconds,
        None => {
            rt::println!("power: no limit: /etc/wdog-limit holds {n} bytes that are no count");
            0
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
    let mut files = match connect_files(&s.parent) {
        Ok(files) => Some(files),
        Err(error) => {
            rt::println!("power: no file service, no reboot command and no limit: {error:?}");
            None
        }
    };
    let limit = files.as_deref_mut().map_or(0, read_limit);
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
    let mut dog = Dog {
        _regs: regs,
        parent: &s.parent,
        files,
        began: sys::clock_now().unwrap_or(0),
        limit_ns: limit * 1_000_000_000,
        limited: false,
        asked: false,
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

/// The service: the window stays mapped for its life.
struct Dog<'a> {
    _regs: Option<Handle<Memory>>,
    parent: &'a Handle<Channel>,
    files: Option<&'static mut PosixFs>,
    began: u64,
    /// 0 for no limit.
    limit_ns: u64,
    /// The limit passed: no more feeding.
    limited: bool,
    /// SHUTDOWN went to init.
    asked: bool,
}

impl Dog<'_> {
    /// SHUTDOWN with kind reset to init; true when init took it.
    fn ask(&self) -> bool {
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
        let reply = sys::send(self.parent, w.as_bytes()).map(|reply| {
            let mut buffer = [0; abi::MESSAGE_MAX];
            Reader::new(reply.bytes(&mut buffer)).u32()
        });
        reply == Ok(Ok(Status::Ok.code()))
    }

    fn reboot_asked(&mut self) -> bool {
        let Some(files) = self.files.as_deref_mut() else {
            return false;
        };
        match files.open(REBOOT_FILE, proto_fs::READ_ONLY) {
            Ok(fd) => {
                let _ = files.close(fd);
                true
            }
            Err(_) => false,
        }
    }
}

impl Service<0> for Dog<'_> {
    const VERSION: u16 = 1;
    const METHODS: &'static [u16] = &[];
    type Data = ();

    fn request(&mut self, _: &mut Session<(), 0>, _: &mut Request<'_>) -> Answer {
        Answer::Status(Status::UnknownMethod)
    }

    fn between_notifications(&mut self, _: Notice) {
        if !self.limited && self.limit_ns != 0 {
            let passed = sys::clock_now().unwrap_or(0).saturating_sub(self.began);
            if passed >= self.limit_ns {
                self.limited = true;
                rt::println!("power: the time limit has passed, the watchdog is not fed any more");
            }
        }
        if !self.limited {
            feed();
        }
        if !self.asked && self.reboot_asked() {
            rt::println!("power: reboot");
            if self.ask() {
                self.asked = true;
            } else {
                rt::println!("power: SHUTDOWN refused");
            }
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
