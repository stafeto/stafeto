// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls of the system: the window of the controller, the session of the power, the sleep
//! between the looks at the controller and the heartbeats.

use core::fmt;
use cyw::load::{self, Gate, Report};
use cyw::scan::Scan;
use cyw::talk::{self, Frames, Talk};
use cyw::up::{self, Commands, Country};
use cyw::{command::Request, nvram, slot};
use proto_init::{Method, ServiceArgs};
use proto_radio::{BUSY, NAME, RAISE, VERSION};
use proto_wire::{Header, Reader, Status, Writer};
use rt::handle::{Channel, Memory, Resource, Timer};
use rt::{Handle, sys, time};
use sdhci::mmio::Window;
use sdhci::sdio::{Bus, Config, Failure, Open, PI5, Sdio};
use sdhci::{Platform, Wake};

rt::entry!(main);

/// Where the page of the controller is mapped. On the board the block that chooses the SD mode
/// of the pins stands in the same page.
const HOST_AT: usize = 0x10_3000_0000;
const CFG_OFFSET: usize = 0x400;
const PAGE: u64 = 4096;
const TIMER_LABEL: u64 = 1;
/// How long `radio-power` may say that the line has another holder.
const BUSY_NS: u64 = 1_000_000_000;
const BUSY_PAUSE_NS: u64 = 5_000_000;

/// Init's watchdog counts 8 s; a sign of life goes this often while the driver works.
const BEAT_NS: u64 = 1_000_000_000;

/// The buffers of the frames of the chip, too large for the stack.
static mut RECEIVE: [u8; talk::RECEIVE] = [0; talk::RECEIVE];
static mut SEND: [u8; talk::SEND] = [0; talk::SEND];
/// The networks of a scan.
static mut SCAN: Scan = Scan::new();

/// The place of the firmware's files in the image (`cargo xtask pi5 --wlan` says where).
#[used]
static SLOT: [u8; slot::BYTES] = slot::empty();

const NO_START_DATA: u64 = 1;
const NO_POWER: u64 = 2;
const NOT_REGISTERED: u64 = 3;
const NOT_MAPPED: u64 = 4;
const NO_DEVICE: u64 = 6;
const NOT_RECOGNISED: u64 = 7;
const NO_FIRMWARE: u64 = 8;
const NOT_LOADED: u64 = 9;
const NO_ANSWER: u64 = 10;

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

/// A channel with a timer on it, for the waits between two looks.
struct Sleeper {
    channel: Handle<Channel>,
    timer: Handle<Timer>,
}

impl Sleeper {
    fn new(level: u8) -> Option<Sleeper> {
        let channel = sys::channel_create(level).ok()?;
        let view = sys::handle_label(&channel, abi::Rights::RECEIVE, TIMER_LABEL, level).ok()?;
        let timer = sys::timer_create(&view, level).ok()?;
        Some(Sleeper { channel, timer })
    }

    fn sleep_until(&self, at: u64) {
        let _ = sys::timer_set(&self.timer, at);
        let _ = sys::receive(&self.channel);
    }
}

struct Hw<'a> {
    host: Window,
    cfg: Window,
    sleeper: &'a Sleeper,
}

impl Platform for Hw<'_> {
    fn read32(&self, offset: u32) -> u32 {
        self.host.read32(offset)
    }

    fn write32(&self, offset: u32, value: u32) {
        self.host.write32(offset, value);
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
        self.sleeper.sleep_until(wake.at);
    }

    fn log(&self, line: fmt::Arguments<'_>) {
        rt::println!("{line}");
    }
}

impl Bus for Hw<'_> {
    fn cfg_read32(&self, offset: u32) -> u32 {
        self.cfg.read32(offset)
    }

    fn cfg_write32(&self, offset: u32, value: u32) {
        self.cfg.write32(offset, value);
    }
}

/// The sign of life to init. A reply that refuses it changes nothing here: init's watchdog
/// speaks for itself.
struct Beats<'a> {
    parent: &'a Handle<Channel>,
    next: u64,
}

impl Beats<'_> {
    fn beat(&mut self) {
        let now = now_ns();
        if now >= self.next {
            let _ = sys::send(self.parent, &Method::Heartbeat.header().bytes());
            self.next = now + BEAT_NS;
        }
    }
}

/// The card as the load of the firmware sees it.
struct Chip<'a, 'b> {
    sdio: &'a mut Sdio<Hw<'b>>,
    sleeper: &'b Sleeper,
    beats: &'a mut Beats<'b>,
}

impl load::Target for Chip<'_, '_> {
    type Error = Failure;

    fn read(&mut self, address: u32, out: &mut [u8]) -> Result<(), Failure> {
        self.sdio.read_bus(address, out)
    }

    fn write(&mut self, address: u32, data: &[u8]) -> Result<(), Failure> {
        self.sdio.write_bus(address, data)
    }

    fn register(&mut self, function: u32, address: u32, value: Option<u8>) -> Result<u8, Failure> {
        self.sdio.register_byte(function, address, value)
    }

    fn open(&mut self, gate: &Gate) {
        self.sdio.open(Open {
            memory: gate.memory,
            registers: gate.registers,
            vector: gate.vector,
            function2: gate.function2,
            keep_awake: gate.keep_awake,
            force_ht: gate.force_ht,
            frames: gate.frames,
            block_size: false,
        });
    }

    fn now_ns(&mut self) -> u64 {
        now_ns()
    }

    fn pause(&mut self, ns: u64) {
        self.sleeper.sleep_until(now_ns().saturating_add(ns));
    }

    fn beat(&mut self) {
        self.beats.beat();
    }

    fn say(&mut self, line: fmt::Arguments<'_>) {
        rt::println!("{line}");
    }
}

impl Frames for Chip<'_, '_> {
    fn frame_read(&mut self, out: &mut [u8]) -> Result<(), Failure> {
        self.sdio.read_frame(out)
    }

    fn frame_write(&mut self, data: &[u8]) -> Result<(), Failure> {
        self.sdio.write_frame(data)
    }
}

/// What the running firmware is asked. With no country that is its version and nothing more;
/// with one the radio is started in it, listens to a passive scan and goes down again. True
/// when every command was answered and taken.
fn talk(chip: &mut Chip<'_, '_>, bus: u32, radio: Option<(Country, &[u8])>) -> bool {
    let (rx, tx) = (&raw mut RECEIVE, &raw mut SEND);
    // SAFETY: the program has one thread and comes here once.
    let (rx, tx) = unsafe { (&mut *rx, &mut *tx) };
    let mut talk = Talk::new(chip, bus, rx, tx);
    let answered = match radio {
        None => ask_version(&mut talk),
        Some((country, countries)) => listen(&mut talk, country, countries),
    };
    let wrong = talk.wrong_windows();
    if wrong != 0 {
        rt::println!("wlan: {wrong} frames told a window out of range");
    }
    answered
}

fn ask_version(talk: &mut Talk<'_, Chip<'_, '_>>) -> bool {
    let mut answer = [0; 256];
    match talk::ask_version(talk, &mut answer) {
        Ok(Ok(word)) => {
            say_version(word);
            true
        }
        Ok(Err(status)) => {
            rt::println!("wlan: the firmware refuses its version with {status}");
            false
        }
        Err(error) => {
            rt::println!("wlan: no answer of the firmware: {error:?}");
            false
        }
    }
}

fn say_version(word: Option<&str>) {
    let word = word.unwrap_or("with no version in it");
    rt::println!("wlan: the firmware answers, version {word}");
    if word != talk::BOARD_VERSION {
        rt::println!(
            "wlan: notice: the board's Linux reports version {}",
            talk::BOARD_VERSION
        );
    }
}

/// The radio is started in the owner's country, listens to one passive scan and goes down.
/// Of what it hears the count and the channels are told: no name and no address.
fn listen(talk: &mut Talk<'_, Chip<'_, '_>>, country: Country, countries: &[u8]) -> bool {
    let up = match up::up(talk, countries, country) {
        Ok(up) => up,
        Err(failure) => {
            match failure {
                up::Failure::OtherCountry(read) => {
                    rt::println!("wlan: the country read back: {read}");
                }
                up::Failure::ScanForm(version) => {
                    rt::println!("wlan: scan_ver is answered with the form {version}");
                }
                _ => {}
            }
            rt::println!("wlan: the radio is not started: {failure:?}");
            return false;
        }
    };
    say_version(talk::version_word(&up.version));
    if let Some(read) = up.country {
        rt::println!("wlan: the country read back: {read}");
    }
    rt::println!("wlan: the form of the scan is the first: the read of scan_ver is refused");
    rt::println!("wlan: the radio is up in the country that is read back");
    let scan = &raw mut SCAN;
    // SAFETY: the program has one thread and comes here once.
    let scan = unsafe { &mut *scan };
    let heard = match talk.passive_scan(scan, false) {
        Ok(Ok(ended)) => {
            let (count, channels) = (scan.networks().len(), scan.channels());
            let dropped = scan.dropped();
            rt::println!(
                "wlan: the passive scan: {ended:?}, {count} networks heard on the channels {channels}"
            );
            rt::println!("wlan: {dropped} results of the scan were dropped");
            ended == talk::Ended::Done
        }
        Ok(Err(status)) => {
            rt::println!("wlan: the firmware refuses the scan with {status}");
            false
        }
        Err(error) => {
            rt::println!("wlan: the scan failed: {error:?}");
            false
        }
    };
    // What the radio heard must not have moved the firmware to another country.
    let stayed = match up::country_read(talk, country) {
        Ok(read) => {
            rt::println!("wlan: the country after the scan: {read}");
            true
        }
        Err(failure) => {
            rt::println!("wlan: the country after the scan: {failure:?}");
            false
        }
    };
    let down = matches!(talk.command(Request::Down, &mut []), Ok(Ok(_)));
    let now = if down { "is" } else { "is not said to be" };
    rt::println!("wlan: the radio {now} down");
    heard && stayed && down
}

/// Asks for the line of this half. The answer comes once the half is ready. The session is
/// given back: the line stays up while it lives.
fn raise(parent: &Handle<Channel>, sleeper: &Sleeper) -> Option<Handle<Channel>> {
    let until = now_ns() + BUSY_NS;
    loop {
        let session = rt::service::connect(parent, NAME).ok()?;
        let mut w = Writer::new();
        w.bytes(&Header::new(RAISE, VERSION).bytes()).ok()?;
        let reply = sys::send(&session, w.as_bytes()).ok()?;
        let mut buffer = [0; abi::MESSAGE_MAX];
        let mut r = Reader::new(reply.bytes(&mut buffer));
        let status = Status::from_code(r.u32().ok()?);
        if status == Status::Ok {
            return Some(session);
        }
        // The end of the session of an instance before this one is not heard yet.
        if status != proto_radio::code(BUSY) || now_ns() >= until {
            rt::println!("wlan: the power service says {status:?}");
            return None;
        }
        drop(session);
        sleeper.sleep_until(now_ns() + BUSY_PAUSE_NS);
    }
}

fn main(_: u64) -> u64 {
    let Ok(mut s) = rt::startup() else {
        return NO_START_DATA;
    };
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    // The window of the controller comes in the answer of the registration.
    let Ok(channel) = sys::channel_create(1) else {
        return NOT_REGISTERED;
    };
    let Ok(mut got) = rt::service::register(&s.parent, &channel) else {
        return NOT_REGISTERED;
    };
    let Ok(bar) = got.take::<Memory>("bar") else {
        return NO_DEVICE;
    };
    // The record of the board says "board" in its arguments; a machine of QEMU has no block
    // beside the controller.
    let board = ServiceArgs::read(s.args()).is_ok_and(|a| a.own == b"board");
    let level = sys::thread_info(&s.thread).map_or(1, |info| info.base);
    let rw = abi::Access::ReadWrite;
    if sys::mem_map(&s.process, &bar, 0, PAGE, HOST_AT, rw).is_err() {
        return NOT_MAPPED;
    }
    let Some(sleeper) = Sleeper::new(level) else {
        return NOT_MAPPED;
    };
    let mut beats = Beats {
        parent: &s.parent,
        next: 0,
    };
    beats.beat();
    // The files are looked at before the chip gets its power.
    let mut converted = [0; nvram::OUT_MAX];
    let slot = core::hint::black_box(&SLOT);
    let files = match slot::files(
        slot,
        slot::KNOWN_FIRMWARE,
        slot::KNOWN_SETTINGS,
        pkgfmt::sha::sha256,
    ) {
        Ok(files) => {
            let len = match nvram::convert(files.settings, &mut converted) {
                Ok(len) => len,
                Err(bad) => {
                    rt::println!("wlan: the settings: {bad:?}: nothing is touched");
                    return NO_FIRMWARE;
                }
            };
            Some((files.firmware, &converted[..len]))
        }
        Err(slot::Bad::Empty) => {
            rt::println!("wlan: no firmware in the slot: the chip is recognised alone");
            None
        }
        Err(bad) => {
            rt::println!("wlan: the slot holds an unknown file: {bad:?}: nothing is touched");
            return NO_FIRMWARE;
        }
    };
    // A country comes from the image's owner alone, and with it the radio needs its table.
    let radio = match slot::country(slot) {
        Ok(None) => None,
        Ok(Some(country)) => {
            match slot::countries(slot, slot::KNOWN_COUNTRIES, pkgfmt::sha::sha256) {
                Ok(table) => Some((country, table)),
                Err(bad) => {
                    rt::println!(
                        "wlan: a country and no known table of countries: {bad:?}: nothing is touched"
                    );
                    return NO_FIRMWARE;
                }
            }
        }
        Err(bad) => {
            rt::println!("wlan: the country of the slot: {bad:?}: nothing is touched");
            return NO_FIRMWARE;
        }
    };
    beats.beat();
    let Some(power) = raise(&s.parent, &sleeper) else {
        rt::println!("wlan: no power, nothing is touched");
        return NO_POWER;
    };
    let hw = Hw {
        // SAFETY: the page of the controller is mapped at HOST_AT for the program's life, and
        // the block at CFG_OFFSET lies in the same page.
        host: unsafe { Window::new(HOST_AT) },
        // SAFETY: as above.
        cfg: unsafe { Window::new(HOST_AT + CFG_OFFSET) },
        sleeper: &sleeper,
    };
    let config = Config {
        irq: false,
        cfg: board,
        // The board alone has registers that are known.
        expect: board.then_some(PI5),
    };
    let mut power = Some(power);
    if cfg!(feature = "break-wlan-early-close") {
        power = None;
    }
    let mut report = Report::default();
    let mut answered = false;
    let result = Sdio::new(hw, config).session(|sdio, _| {
        beats.beat();
        let Some((firmware, settings)) = files else {
            return Ok(None);
        };
        sdio.fast_clock()?;
        if cfg!(feature = "block-512") {
            sdio.open(Open {
                block_size: true,
                ..Open::default()
            });
            sdio.register_byte(0, 0x210, Some(0))?;
            sdio.register_byte(0, 0x211, Some(2))?;
            rt::println!("wlan: function 2 has blocks of 512 bytes");
        }
        let mut chip = Chip {
            sdio,
            sleeper: &sleeper,
            beats: &mut beats,
        };
        let loaded = load::load(&mut chip, firmware, settings, &mut report);
        if loaded.is_ok() {
            rt::println!("wlan: the firmware runs and function 2 is ready");
            answered = report.bus.is_some_and(|bus| talk(&mut chip, bus, radio));
        }
        Ok(Some(loaded))
    });
    // The clock of the card is stopped by now: the power may go.
    drop(power);
    if let Some(released) = report.released {
        rt::println!(
            "wlan: the firmware ran {} ms, no transmission requested",
            (now_ns() - released) / 1_000_000
        );
    }
    match result {
        Ok((found, loaded)) => {
            rt::println!(
                "wlan: the chip: maker {:#06x} device {:#06x}, {} functions, word {:02x?}",
                found.maker,
                found.device,
                found.functions,
                found.word
            );
            match loaded {
                None => 0,
                Some(Ok(())) if answered => 0,
                Some(Ok(())) => NO_ANSWER,
                Some(Err(failure)) => {
                    rt::println!("wlan: not loaded: {failure:?}");
                    NOT_LOADED
                }
            }
        }
        Err(failure) => {
            rt::println!("wlan: not recognised: {failure:?}");
            NOT_RECOGNISED
        }
    }
}
