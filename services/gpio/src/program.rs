// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls, the registers and the loop of the service (`main.rs`).

#[cfg(not(feature = "model"))]
use abi::Access;
use abi::{Error, MESSAGE_MAX, Rights, Source};
use core::cell::UnsafeCell;
use core::mem::{ManuallyDrop, MaybeUninit};
use gpio::{BAND, HOLDERS, Pins, label, place};
use gpio_bank::Bank;
use gpio_bank::band::{Lent, Place};
#[cfg(not(feature = "model"))]
use gpio_bank::{Block, Bus};
use posix_fs::{FsError, PosixFs, StartupFiles};
use proto_gpio::{
    FOREIGN, INVALID, Method, NOT_ALLOWED, Setup, VERSION, WAKE, WRONG_SESSION, body_words, code,
    write_events,
};
use proto_init::ServiceArgs;
use proto_wire::Status;
#[cfg(not(feature = "model"))]
use proto_wire::{Header, Reader};
#[cfg(not(feature = "model"))]
use rt::handle::Memory;
use rt::handle::{Channel, Interrupt, Outgoing, Resource, Timer};
use rt::service::{Answer, Config, Heartbeat, Notice, Request, Service, Session};
use rt::{Handle, sys, time};

rt::entry!(main);

const FILE: &[u8] = b"/etc/gpio.conf";
/// Sessions besides those of pins: the root's and the ones init makes.
const OTHERS: usize = 4;
/// The label of the root of the service at the process service.
const ROOT: u64 = 1 << 33;
/// The label of the service's timer on its channel.
const TIMER_LABEL: u64 = 1 << 34;
/// The least time between two looks for an edge whose message was lost, and the longest the test
/// of the interrupt waits.
const LOOK_NS: u64 = 100_000_000;
/// The time a message gets to come after a look found its edge.
const SURE_NS: u64 = 2_000_000;

const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 2;
/// The file service was away or gave an error: init starts the service again.
const NO_FILE: u64 = 3;
#[cfg(not(feature = "model"))]
const NOT_MAPPED: u64 = 4;
/// The RP1 cannot be reached, or its bank is not as described: no register was written, or none
/// after that. The record takes this end as final.
const NO_BANK: u64 = 5;
const STOPPED: u64 = 6;
#[cfg(feature = "crash")]
const CRASHED: u64 = 8;
/// A pin did not come to rest: init turns the outputs off and starts the service again.
const NO_REST: u64 = 7;
/// `rp1` gave no answer: init starts the service again.
#[cfg(not(feature = "model"))]
const NO_ANSWER: u64 = 9;

#[cfg(not(feature = "model"))]
mod registers {
    use super::*;
    use gpio_bank::{BLOCK_LEN, allowed};
    use rt::mmio;

    const AT: usize = 0x11_0000_0000;

    pub struct Registers;

    fn address(block: Block, offset: u32) -> usize {
        assert!(offset.is_multiple_of(4) && offset < BLOCK_LEN);
        let at = match block {
            Block::Io => 0,
            Block::Rio => BLOCK_LEN,
            Block::Pads => 2 * BLOCK_LEN,
        };
        AT + (at + offset) as usize
    }

    impl Bus for Registers {
        fn read(&mut self, block: Block, offset: u32) -> u32 {
            // SAFETY: the window of the block is mapped as device memory and `address` stays in it.
            unsafe { mmio::read32(address(block, offset)) }
        }

        fn write(&mut self, block: Block, offset: u32, value: u32) {
            assert!(allowed(block, offset), "a register of the list");
            // SAFETY: as in `read`.
            unsafe { mmio::write32(address(block, offset), value) }
        }
    }

    /// Maps the three windows of the record.
    pub fn map(s: &rt::startup::Startup, got: &mut rt::service::Registered) -> bool {
        [
            ("io", Block::Io),
            ("rio", Block::Rio),
            ("pads", Block::Pads),
        ]
        .into_iter()
        .all(|(name, block)| {
            got.take::<Memory>(name).is_ok_and(|window| {
                let len = u64::from(BLOCK_LEN);
                let at = address(block, 0);
                sys::mem_map(&s.process, &window, 0, len, at, Access::ReadWrite).is_ok()
            })
        })
    }
}
#[cfg(not(feature = "model"))]
type Device = registers::Registers;
#[cfg(feature = "model")]
type Device = gpio_bank::model::Model;

/// The words of the model both threads reach, with GPIO17 wired to GPIO27.
#[cfg(feature = "model")]
static SHARED: gpio_bank::model::Shared = gpio_bank::model::Shared::new((17, 27));

/// The levels as the thread of the band reaches them.
#[cfg(not(feature = "model"))]
fn band_device() -> registers::Registers {
    registers::Registers
}
#[cfg(feature = "model")]
fn band_device() -> &'static gpio_bank::model::Shared {
    &SHARED
}

/// The pins the thread of the band has.
static LENT: Place = Place::new();

/// The thread in the band of the real-time programs: WRITE, READ and EXCHANGE of the one session of the
/// band, on a channel of its own.
struct Band {
    lent: Option<Lent>,
    #[cfg(feature = "count")]
    cost: Cost,
    /// The main thread's channel, with a label of its own.
    main: Handle<Channel>,
}

/// The time the thread of the band ran for its calls: its count at the last one, what that one took, and
/// the most two in a row took, which bounds what a loop of one call a millisecond asks of it in any
/// millisecond.
#[cfg(feature = "count")]
#[derive(Default)]
struct Cost {
    ran: u64,
    last: u64,
}

#[cfg(feature = "count")]
static PAIR_MOST: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[cfg(feature = "count")]
impl Cost {
    fn note(&mut self) {
        let thread = Handle::<rt::handle::Thread>::borrowed(abi::Handle(
            HANDLES[4].load(core::sync::atomic::Ordering::Acquire),
        ));
        let Ok(ran) = sys::thread_ran(&thread) else {
            return;
        };
        let took = ran - self.ran;
        if self.ran != 0 && self.last != 0 {
            PAIR_MOST.fetch_max(took + self.last, core::sync::atomic::Ordering::Relaxed);
        }
        self.last = if self.ran == 0 { 0 } else { took };
        self.ran = ran;
    }
}

impl Band {
    fn answer(&mut self, method: Method, r: &mut Request<'_>) -> Result<Option<u32>, Status> {
        if !r.handles.is_empty() {
            return Err(code(INVALID));
        }
        let lent = match &mut self.lent {
            Some(lent) => lent,
            none => none.insert(LENT.take().ok_or(code(FOREIGN))?),
        };
        let mut device = band_device();
        let mut write = |r: &Request<'_>, lent: &mut Lent| {
            let [pins, levels] = body_words(r.body())?;
            if pins & !lent.pins != 0 {
                return Err(code(FOREIGN));
            }
            if !lent.write(&mut device, pins, levels) {
                return Err(code(INVALID));
            }
            Ok(())
        };
        match method {
            Method::Write => write(r, lent).map(|()| None),
            Method::Exchange => {
                write(r, lent)?;
                #[cfg(feature = "hang")]
                {
                    static CALLS: core::sync::atomic::AtomicU32 =
                        core::sync::atomic::AtomicU32::new(0);
                    if CALLS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) == 1000 {
                        rt::println!("gpio: probe: hanging in a call");
                        loop {
                            core::hint::spin_loop();
                        }
                    }
                }
                Ok(Some(lent.read_after_write(&mut band_device())))
            }
            Method::Read => {
                r.body().finish()?;
                Ok(Some(lent.read(&mut band_device())))
            }
            _ => Err(code(WRONG_SESSION)),
        }
    }
}

impl Service<0> for Band {
    const VERSION: u16 = VERSION;
    const METHODS: &'static [u16] = &[1, 2, 3, 4, 5, 6, 7, 8];
    type Data = ();

    fn request(&mut self, _: &mut Session<(), 0>, r: &mut Request<'_>) -> Answer {
        let Some(method) = Method::from_number(r.method()) else {
            return Answer::Status(Status::UnknownMethod);
        };
        #[cfg(feature = "count")]
        self.cost.note();
        match self.answer(method, r) {
            Ok(None) => Answer::Status(Status::Ok),
            Ok(Some(word)) => levels(r, Ok(word)),
            Err(status) => Answer::Status(status),
        }
    }

    /// The session's last handle is gone, and every request of it was answered before: the outputs go
    /// off here, above every other thread of this CPU, and the main thread takes the pins back.
    fn closed(&mut self, label: u64) {
        if label != BAND {
            return;
        }
        if let Some(lent) = self.lent.take().or_else(|| LENT.take())
            && !lent.end(&mut band_device())
        {
            sys::process_exit(NO_REST);
        }
        if cfg!(feature = "break-gpio-band-kept") {
            return;
        }
        LENT.done();
        let _ = sys::notify(&self.main, 1);
    }

    fn notification(&mut self, _: Notice) {}
}

static BAND_STACK: rt::GuardedStack<{ 16 * 1024 }> = rt::GuardedStack::new();
const BAND_BUFFER: usize = abi::INIT_MSGBUF as usize + 2 * 4096;

extern "C" fn band(_: u64) -> ! {
    use core::sync::atomic::Ordering::Acquire;
    let [main, channel] = [2, 3].map(|n| abi::Handle(HANDLES[n].load(Acquire)));
    let mut band = Band {
        lent: None,
        #[cfg(feature = "count")]
        cost: Cost::default(),
        main: ManuallyDrop::into_inner(Handle::borrowed(main)),
    };
    let config = Config {
        issued: 0,
        heartbeat: None,
    };
    let channel = Handle::<Channel>::borrowed(channel);
    let _ = rt::service::run::<Band, 2, 0>(&channel, &mut band, config);
    // The main thread's heartbeats go on, but the pins of the band have nobody: init starts anew.
    sys::process_exit(STOPPED)
}

/// Starts the thread of the band under `budget` and gives its channel. It runs under the budget from its
/// first instruction.
fn start_band(
    s: &rt::startup::Startup,
    channel: &Handle<Channel>,
    budget: Option<Handle<rt::handle::Budget>>,
) -> Result<ManuallyDrop<Handle<Channel>>, Error> {
    use core::sync::atomic::Ordering::Release;
    let level = levels::GPIO_BAND.level;
    let own = sys::channel_create(level)?;
    let main = sys::handle_label(channel, Rights::NOTIFY, BAND, LEVEL)?;
    let own = Handle::<Channel>::borrowed(own.into_raw());
    HANDLES[2].store(main.into_raw().0, Release);
    HANDLES[3].store(own.raw().0, Release);
    // SAFETY: the stack is this thread's alone and the third page of message buffers is its own; both
    // live as long as the process.
    let thread = unsafe {
        sys::thread_create(
            &s.process,
            band,
            BAND_STACK.guard(&s.process)?,
            0,
            level,
            abi::Policy::Fifo,
            BAND_BUFFER,
        )
    }?;
    match rt::budget::bind("gpio", "the thread of the band", budget, &thread)? {
        Some(budget) => HANDLES[5].store(budget.into_raw().0, Release),
        None => return Err(Error::BadState),
    }
    HANDLES[4].store(thread.raw().0, Release);
    sys::thread_start(&thread)?;
    core::mem::forget(thread);
    Ok(own)
}

/// The level of the main thread, of its timers and of its sessions: the record's `free`, below the band
/// its base stands in. A place at the base would put each of its timers above the program at 59.
const LEVEL: u8 = levels::GPIO.level;

struct Files(UnsafeCell<MaybeUninit<PosixFs>>);

// SAFETY: the table is reached from the one thread that reads the file.
unsafe impl Sync for Files {}

static FILES: Files = Files(UnsafeCell::new(MaybeUninit::uninit()));

/// The configuration of `/etc/gpio.conf`: that of an empty file when there is none. The session of
/// the file service goes after the read, so its later ends change nothing here.
fn read_file(parent: &Handle<Channel>) -> Result<gpio_bank::Config, FsError> {
    let startup = StartupFiles::connect(parent, false)?;
    // SAFETY: FILES is aligned, writable and used by this function alone, which runs once.
    let files = unsafe {
        PosixFs::initialize_at(
            (*FILES.0.get()).as_mut_ptr(),
            startup,
            b"/",
            None,
            false,
            &mut posix_fs::Late::new(),
        )?;
        (*FILES.0.get()).assume_init_mut()
    };
    let mut bytes = [0u8; gpio::file::MAX];
    let mut len = 0;
    match files.open(FILE, proto_fs::READ_ONLY) {
        Ok(fd) => {
            while len < bytes.len() {
                match files.read(fd, &mut bytes[len..])? {
                    0 => break,
                    n => len += n,
                }
            }
            files.close(fd)?;
            if len == bytes.len() {
                rt::println!("gpio: /etc/gpio.conf has {len} bytes or more: no pin is given");
                len = 0;
            }
        }
        Err(FsError::NoEntry) => rt::println!("gpio: no /etc/gpio.conf: no pin is given"),
        Err(error) => return Err(error),
    }
    // SAFETY: the table was made above and nothing uses it from here on.
    unsafe { (*FILES.0.get()).assume_init_drop() };
    Ok(gpio::file::read(&bytes[..len], |wrong| {
        rt::println!("gpio: /etc/gpio.conf: {wrong:?}: the pin of the line is not given");
    }))
}

/// Asks `rp1` whether the RP1 may be reached and the interrupt of the pins stands.
#[cfg(not(feature = "model"))]
fn state(parent: &Handle<Channel>) -> Option<(bool, bool)> {
    let rp1 = match rt::service::connect(parent, "rp1") {
        Ok(rp1) => rp1,
        // It ended for good: it could not reach the RP1 either.
        Err(Status::Kernel(Error::PeerClosed)) => return Some((false, false)),
        Err(_) => return None,
    };
    let request = Header::new(proto_gpio::rp1::STATE, proto_gpio::rp1::VERSION).bytes();
    let reply = sys::send(&rp1, &request).ok()?;
    let mut buffer = [0; MESSAGE_MAX];
    let mut r = Reader::new(reply.bytes(&mut buffer));
    let word = match r.u32() {
        Ok(0) => r.u32().ok()?,
        _ => return None,
    };
    Some((
        word & proto_gpio::rp1::REACHABLE != 0,
        word & proto_gpio::rp1::PINS_INTERRUPT != 0,
    ))
}

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

/// How far the test of the interrupt went.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tested {
    /// The line was raised by force at `from`; the message is awaited until `end`. It has to come
    /// twice: the second shows that the acknowledgement let the next one through.
    Until {
        from: u64,
        end: u64,
        again: bool,
    },
    Done,
}

struct Server {
    pins: Pins,
    device: Device,
    channel: ManuallyDrop<Handle<Channel>>,
    /// The channel of the thread of the band.
    band: ManuallyDrop<Handle<Channel>>,
    parent: ManuallyDrop<Handle<Channel>>,
    /// The notary session of the process service, asked of init when a process first opens pins.
    notary: Option<Handle<Channel>>,
    timer: Handle<Timer>,
    irq: Option<Handle<Interrupt>>,
    wakers: [Option<Handle<Channel>>; HOLDERS],
    tested: Tested,
    look_at: u64,
    /// The last look found an edge, and its message has not come since.
    suspect: bool,
    late: u32,
    /// How often the budget of the band's thread had run out when its pins last came back.
    spent: u64,
    #[cfg(feature = "model")]
    messages: u32,
}

impl Server {
    /// Reads and clears the edges, and wakes their holders.
    fn take(&mut self, now: u64) {
        let edges = self.pins.bank().take(&mut self.device, now);
        let wake = self.pins.told(edges, now);
        for (n, waker) in self.wakers.iter().enumerate() {
            if wake >> n & 1 != 0
                && let Some(waker) = waker
            {
                let _ = sys::notify(waker, WAKE);
            }
        }
        self.look_at = now + LOOK_NS;
        self.suspect = false;
    }

    /// The interrupt of the bank.
    fn interrupt(&mut self) {
        let now = now_ns();
        let tested = self.tested;
        if tested != Tested::Done {
            self.pins.bank().force(&mut self.device, false);
            self.tested = Tested::Done;
        }
        self.take(now);
        // The acknowledgement goes before the enables rise again: a message that comes while the
        // interrupt is still masked here would be dropped.
        if let Some(irq) = &self.irq {
            let _ = sys::irq_ack(irq);
        }
        if let Tested::Until { from, again, .. } = tested {
            if again {
                let us = now.saturating_sub(from) / 1000;
                rt::println!("gpio: the interrupt of the pins came in {us} us: edges and levels");
            } else {
                self.test(true);
            }
        }
    }

    /// Raises the line by force: the way of the message is tested and no pin moves.
    fn test(&mut self, again: bool) {
        let from = now_ns();
        self.tested = Tested::Until {
            from,
            end: from + LOOK_NS,
            again,
        };
        self.pins.bank().force(&mut self.device, true);
    }

    /// The test of the interrupt, the look for a lost message, and the enables that are due.
    fn tick(&mut self) {
        let now = now_ns();
        if let Tested::Until { end, .. } = self.tested
            && now >= end
        {
            self.pins.bank().force(&mut self.device, false);
            self.tested = Tested::Done;
            self.pins.no_edges();
            rt::println!("gpio: the interrupt of the pins does not come: levels alone");
        }
        if now >= self.look_at && self.pins.bank().overdue(&mut self.device) {
            if !self.suspect {
                // The message of an edge of this moment may be on its way.
                self.suspect = true;
                self.look_at = now + SURE_NS;
                self.pins.bank().arm(&mut self.device, now);
                return;
            }
            self.late = self.late.saturating_add(1);
            if self.late == 1 {
                rt::println!("gpio: an edge came without its interrupt");
            }
            self.take(now);
        } else if now >= self.look_at {
            self.look_at = now + LOOK_NS;
            self.suspect = false;
        }
        self.pins.bank().arm(&mut self.device, now);
    }

    /// After each step: the messages of the model, and the timer for what is due next.
    fn settle(&mut self) {
        #[cfg(feature = "model")]
        {
            self.device.arrive();
            while self.device.messages != self.messages {
                self.messages = self.device.messages;
                self.interrupt();
                self.device.arrive();
            }
        }
        let bank = self.pins.bank();
        let look = bank.watched().then_some(self.look_at);
        let test = match self.tested {
            Tested::Until { end, .. } => Some(end),
            Tested::Done => None,
        };
        if let Some(at) = bank.due().into_iter().chain(look).chain(test).min() {
            let _ = sys::timer_set(&self.timer, at.max(now_ns() + 1_000));
        }
    }

    /// Whether the process whose identity `copy` is may open pins.
    fn may_open(&mut self, copy: Handle<Channel>) -> bool {
        if self.notary.is_none() {
            self.notary = rt::service::connect(&self.parent, "posix").ok();
        }
        let Some(notary) = &self.notary else {
            return false;
        };
        let request = proto_process::Method::Vouch.header().bytes();
        let Ok(reply) = sys::send_handles(notary, &request, [copy.erase()]) else {
            return false;
        };
        let mut buffer = [0; MESSAGE_MAX];
        let Ok(who) = proto_process::WhoReply::read(reply.bytes(&mut buffer)) else {
            return false;
        };
        let groups = &who.groups.ids[..(who.groups.count as usize).min(who.groups.ids.len())];
        who.loader.is_none() && gpio::may_open(who.credentials.euid, who.credentials.egid, groups)
    }

    fn open(&mut self, r: &mut Request<'_>) -> Answer {
        let pins = match body_words::<1>(r.body()) {
            Ok([pins]) => pins,
            Err(status) => return Answer::Status(status),
        };
        #[cfg(feature = "crash")]
        if pins == u32::MAX {
            rt::println!("gpio: probe: ending");
            sys::process_exit(CRASHED);
        }
        if r.label() == ROOT {
            let copy = match (r.handles.len(), r.handles.take::<Channel>(0)) {
                (1, Ok(copy)) => copy,
                _ => return Answer::Status(code(INVALID)),
            };
            if !self.may_open(copy) {
                return Answer::Status(code(NOT_ALLOWED));
            }
        } else if !r.handles.is_empty() {
            return Answer::Status(code(INVALID));
        }
        let at = match self.pins.open(pins, r.label() == ROOT) {
            Ok(at) => at,
            Err(status) => return Answer::Status(status),
        };
        let rights = Rights::SEND | Rights::TRANSFER;
        let session = sys::handle_label(&self.channel, rights, label(at), LEVEL);
        match session {
            Ok(session) if r.reply().u32(Status::Ok.code()).is_ok() => {
                Answer::Reply([session.erase()].into())
            }
            Ok(_) => {
                self.close(at);
                Answer::Status(Status::BadSize)
            }
            Err(error) => {
                self.close(at);
                Answer::Status(Status::Kernel(error))
            }
        }
    }

    fn watch(&mut self, at: usize, r: &mut Request<'_>) -> Answer {
        let [rises, falls] = match body_words(r.body()) {
            Ok(words) => words,
            Err(status) => return Answer::Status(status),
        };
        let waker = match r.handles.len() {
            0 => None,
            1 => match r.handles.take::<Channel>(0) {
                Ok(waker) => Some(waker),
                Err(_) => return Answer::Status(code(INVALID)),
            },
            _ => return Answer::Status(code(INVALID)),
        };
        let idle = !self.pins.bank().watched();
        let watched = self.pins.watch(&mut self.device, at, rises, falls);
        if watched.is_ok() {
            self.wakers[at] = waker;
            if idle {
                // The look goes on for the holders there are: a WATCH does not put it off.
                self.look_at = now_ns() + LOOK_NS;
                self.suspect = false;
            }
        }
        levels(r, watched)
    }

    fn pins_request(&mut self, at: usize, method: Method, r: &mut Request<'_>) -> Answer {
        if method != Method::Watch && !r.handles.is_empty() {
            return Answer::Status(code(INVALID));
        }
        let device = &mut self.device;
        let done = |result: Result<(), Status>| {
            Answer::Status(match result {
                Ok(()) => Status::Ok,
                Err(status) => status,
            })
        };
        match method {
            Method::Open => Answer::Status(code(WRONG_SESSION)),
            Method::Setup => {
                done(Setup::read(r.body()).and_then(|setup| self.pins.setup(device, at, setup)))
            }
            Method::Write => done(
                body_words(r.body())
                    .and_then(|[pins, levels]| self.pins.write(device, at, pins, levels)),
            ),
            Method::Read => {
                let read = r.body().finish().and_then(|()| self.pins.read(device, at));
                levels(r, read)
            }
            Method::Exchange => {
                let read = body_words(r.body())
                    .and_then(|[pins, word]| self.pins.exchange(device, at, pins, word));
                levels(r, read)
            }
            Method::Watch => self.watch(at, r),
            Method::Band => self.lend(at, r),
            Method::Events => {
                if let Err(status) = r.body().finish() {
                    return Answer::Status(status);
                }
                let written = self
                    .pins
                    .events(at)
                    .and_then(|(events, lost)| write_events(events, lost, r.reply()));
                match written {
                    Ok(()) => {
                        self.pins.read_done(at);
                        Answer::Reply(Outgoing::new())
                    }
                    Err(status) => Answer::Status(status),
                }
            }
        }
    }

    /// BAND: the session of the band for the pins of the session at `at`.
    fn lend(&mut self, at: usize, r: &mut Request<'_>) -> Answer {
        if let Err(status) = r.body().finish() {
            return Answer::Status(status);
        }
        if let Err(status) = r.reply().u32(Status::Ok.code()) {
            return Answer::Status(status);
        }
        if let Err(status) = self.pins.lend(at, &LENT) {
            return Answer::Status(status);
        }
        let rights = Rights::SEND | Rights::TRANSFER;
        // Once the handle is made its end alone, told to the thread of the band, brings the pins back.
        match sys::handle_label(&self.band, rights, BAND, levels::GPIO_BAND.level) {
            Ok(session) => Answer::Reply([session.erase()].into()),
            Err(error) => {
                self.pins.unlend(&LENT);
                Answer::Status(Status::Kernel(error))
            }
        }
    }

    fn close(&mut self, at: usize) {
        self.wakers[at] = None;
        let closed = self.pins.closed(&mut self.device, at);
        self.rested(closed);
    }

    /// Takes the pins of the band back, if its thread is through with them.
    fn take_back(&mut self) {
        let back = self.pins.take_back(&mut self.device, &LENT);
        if matches!(back, Ok(true)) {
            use core::sync::atomic::Ordering::Acquire;
            let budget =
                Handle::<rt::handle::Budget>::borrowed(abi::Handle(HANDLES[5].load(Acquire)));
            let spent = sys::budget_info(&budget).map_or(0, |info| info.overruns);
            let new = spent - self.spent;
            self.spent = spent;
            rt::println!("gpio: the pins of the band are back; its budget ran out {new} times");
            #[cfg(feature = "count")]
            rt::println!(
                "gpio: two calls of the band in a row took {} ns of its CPU at most",
                time::ticks_to_ns(PAIR_MOST.swap(0, core::sync::atomic::Ordering::Relaxed))
            );
        }
        self.rested(back.map(drop));
    }

    fn rested(&self, done: Result<(), Status>) {
        if done.is_err() {
            rt::println!("gpio: a pin did not come to rest, the service ends");
            sys::process_exit(NO_REST);
        }
    }
}

/// The answer with one word of levels.
fn levels(r: &mut Request<'_>, read: Result<u32, Status>) -> Answer {
    let written = read.and_then(|word| {
        let reply = r.reply();
        reply.u32(Status::Ok.code())?;
        reply.u32(word)
    });
    match written {
        Ok(()) => Answer::Reply(Outgoing::new()),
        Err(status) => Answer::Status(status),
    }
}

const PLACES: usize = HOLDERS + OTHERS;

impl Service<1> for Server {
    const VERSION: u16 = VERSION;
    /// The first places are those of the sessions of pins.
    const PLACED: usize = HOLDERS;
    const METHODS: &'static [u16] = &[1, 2, 3, 4, 5, 6, 7, 8];
    type Data = ();

    fn place(&self, label: u64) -> Option<usize> {
        place(label)
    }

    fn request(&mut self, _: &mut Session<(), 1>, r: &mut Request<'_>) -> Answer {
        let Some(method) = Method::from_number(r.method()) else {
            return Answer::Status(Status::UnknownMethod);
        };
        self.take_back();
        let answer = match place(r.label()) {
            Some(at) => self.pins_request(at, method, r),
            None if method == Method::Open => self.open(r),
            None => Answer::Status(code(WRONG_SESSION)),
        };
        self.settle();
        answer
    }

    fn closed(&mut self, label: u64) {
        if let Some(at) = place(label) {
            self.close(at);
            self.settle();
        }
    }

    fn notification(&mut self, n: Notice) {
        match n.source {
            Source::Interrupt => self.interrupt(),
            Source::Timer if n.label == TIMER_LABEL => self.tick(),
            _ if n.label == BAND => self.take_back(),
            _ => return,
        }
        self.settle();
    }
}

/// The times of the registers, in ticks of the counter turned to nanoseconds: one read, one write
/// alone (it is posted: the time to hand it over), and a write with the read that waits for it.
#[cfg(feature = "measure")]
fn measure(device: &mut Device) {
    const SAMPLES: usize = 10_000;
    static TIMES: Times = Times(UnsafeCell::new([0; SAMPLES]));
    struct Times(UnsafeCell<[u32; SAMPLES]>);
    // SAFETY: `measure` runs once, in the one thread there is then.
    unsafe impl Sync for Times {}
    // SAFETY: as above.
    let times = unsafe { &mut *TIMES.0.get() };
    rt::println!("gpio: measure: the counter has {} Hz", time::frequency());
    let mut round = |what: &str, samples: usize, rest_ns: u64, work: &mut dyn FnMut()| {
        let times = &mut times[..samples];
        for time in times.iter_mut() {
            let until = time::now() + time::ns_to_ticks(rest_ns);
            while time::now() < until {
                core::hint::spin_loop();
            }
            let from = time::now();
            work();
            *time = time::now().wrapping_sub(from) as u32;
        }
        times.sort_unstable();
        let ns = |at: usize| time::ticks_to_ns(times[at].into());
        rt::println!(
            "gpio: measure: {what} ns: least {} p50 {} p99 {} most {}, {samples} samples",
            ns(0),
            ns(samples / 2),
            ns(samples * 99 / 100),
            ns(samples - 1)
        );
    };
    let device = core::cell::RefCell::new(device);
    let read = || {
        core::hint::black_box(gpio_bank::idle_read(*device.borrow_mut()));
        // The counter is read only when the value is there.
        // SAFETY: a barrier has no other effect.
        unsafe { core::arch::asm!("dsb ld", options(nostack, preserves_flags)) };
    };
    let write = || gpio_bank::idle_write(*device.borrow_mut());
    round("a read after a read", SAMPLES, 0, &mut || read());
    round("a read after 20 us", SAMPLES, 20_000, &mut || read());
    round("a read after 2 ms", 500, 2_000_000, &mut || read());
    round("a write and its read", SAMPLES, 0, &mut || {
        write();
        read();
    });
    // The rest lets each write leave before the next one.
    #[cfg(not(feature = "model"))]
    round("a write handed over", SAMPLES, 20_000, &mut || write());
}

/// The thread that gives the root to the process service.
static REGISTRAR: rt::GuardedStack<{ 16 * 1024 }> = rt::GuardedStack::new();
const REGISTRAR_BUFFER: usize = abi::INIT_MSGBUF as usize + 4096;
static HANDLES: [core::sync::atomic::AtomicU64; 6] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 6];

extern "C" fn registrar(level: u64) -> ! {
    use core::sync::atomic::Ordering::Acquire;
    let [parent, channel] = [0, 1].map(|n| abi::Handle(HANDLES[n].load(Acquire)));
    rt::roots::keep(
        &Handle::<Channel>::borrowed(parent),
        &Handle::<Channel>::borrowed(channel),
        ROOT,
        level as u8,
        "gpio",
    )
}

fn start_registrar(s: &rt::startup::Startup, channel: &Handle<Channel>) -> Result<(), Error> {
    use core::sync::atomic::Ordering::Release;
    HANDLES[0].store(s.parent.raw().0, Release);
    HANDLES[1].store(channel.raw().0, Release);
    // SAFETY: the stack is this thread's alone and the page after the main thread's message buffer
    // is its own; both live as long as the process.
    let thread = unsafe {
        sys::thread_create(
            &s.process,
            registrar,
            REGISTRAR.guard(&s.process)?,
            LEVEL.into(),
            LEVEL,
            abi::Policy::Fifo,
            REGISTRAR_BUFFER,
        )
    }?;
    sys::thread_start(&thread)
}

fn main(_: u64) -> u64 {
    let Ok(mut s) = rt::startup() else {
        return NO_START_DATA;
    };
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let period_ns = ServiceArgs::read(s.args()).map_or(0, |a| a.period_ns);
    let budget = rt::budget::take(&mut s, "band");
    let config = match read_file(&s.parent) {
        Ok(config) => config,
        Err(error) => {
            rt::println!("gpio: /etc/gpio.conf cannot be read ({error:?}), the service ends");
            return NO_FILE;
        }
    };
    #[cfg(not(feature = "model"))]
    let vector = match state(&s.parent) {
        Some((true, vector)) => vector,
        Some((false, _)) => {
            rt::println!("gpio: the RP1 cannot be reached: no pins");
            return NO_BANK;
        }
        None => {
            rt::println!("gpio: rp1 does not say whether the RP1 can be reached, the service ends");
            return NO_ANSWER;
        }
    };
    #[cfg(feature = "model")]
    let vector = true;
    let Ok(channel) = sys::channel_create(1) else {
        return NOT_REGISTERED;
    };
    let Ok(mut got) = rt::service::register(&s.parent, &channel) else {
        return NOT_REGISTERED;
    };
    #[cfg(not(feature = "model"))]
    if !registers::map(&s, &mut got) {
        return NOT_MAPPED;
    }
    #[cfg(not(feature = "model"))]
    let mut device = registers::Registers;
    #[cfg(feature = "model")]
    let mut device = {
        let mut model = gpio_bank::model::Model::new();
        model.wires.push((17, 27));
        model.shared = Some(&SHARED);
        model
    };
    let irq = got.take::<Interrupt>("irq").ok();
    let edges = vector && (irq.is_some() || cfg!(feature = "model"));
    // What the firmware or an earlier instance left, before the first write.
    let [voltage, enables, levels] = gpio_bank::found(&mut device);
    rt::println!("gpio: found voltage {voltage}, enables {enables:#010x}, levels {levels:#010x}");
    for pin in (0..gpio_bank::PINS).filter(|pin| config.pins() >> pin & 1 != 0) {
        let [pad, control] = gpio_bank::found_pin(&mut device, pin);
        rt::println!("gpio: found GPIO{pin} pad {pad:#04x} control {control:#010x}");
    }
    let bank = match Bank::start(&mut device, config) {
        Ok(bank) => bank,
        Err(why) => {
            rt::println!("gpio: the bank is not as described ({why:?}): no pins");
            return NO_BANK;
        }
    };
    #[cfg(feature = "measure")]
    measure(&mut device);
    let timer = sys::handle_label(&channel, Rights::RECEIVE, TIMER_LABEL, LEVEL)
        .and_then(|view| sys::timer_create(&view, LEVEL));
    let Ok(timer) = timer else {
        return NOT_REGISTERED;
    };
    if start_registrar(&s, &channel).is_err() {
        return NOT_REGISTERED;
    }
    let band = match start_band(&s, &channel, budget) {
        Ok(band) => band,
        Err(error) => {
            rt::println!("gpio: no thread in the band ({error:?}), the service ends");
            return NOT_REGISTERED;
        }
    };
    let given = config.pins();
    rt::println!(
        "gpio: {} pins given, inputs {:#010x}, outputs {:#010x}{}",
        given.count_ones(),
        config.inputs,
        config.outputs,
        if edges { "" } else { ", levels alone" }
    );
    let now = now_ns();
    let mut server = Server {
        pins: Pins::new(bank, edges),
        device,
        channel: Handle::borrowed(channel.raw()),
        band,
        parent: Handle::borrowed(s.parent.raw()),
        notary: None,
        timer,
        irq,
        wakers: [const { None }; HOLDERS],
        tested: Tested::Done,
        look_at: now + LOOK_NS,
        suspect: false,
        late: 0,
        spent: 0,
        #[cfg(feature = "model")]
        messages: 0,
    };
    if edges {
        server.test(false);
    }
    server.settle();
    let config = Config {
        issued: 0,
        heartbeat: Some(Heartbeat {
            to: &s.parent,
            period_ns,
            priority: LEVEL,
        }),
    };
    let _ = rt::service::run::<Server, PLACES, 1>(&channel, &mut server, config);
    STOPPED
}
