// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The system-wide CLOCK_REALTIME: its page, which every reader maps (proto_clock::page), and
//! who may change it. Starts at 2026-01-01 00:00:00 UTC until explicitly set.
#![no_std]
#![no_main]
use core::mem::ManuallyDrop;
use core::sync::atomic::{AtomicU64, Ordering};
use posix_clock_service::{SHARED, keeps_identity, watch_place};
use posix_credentials::known::Known;
use posix_time::{Clock, Error, Snapshot, Time};
use proto_clock::page::{self, Anchor};
use proto_clock::{Method, adjust};
use proto_init::ServiceArgs;
use proto_wire::Status;
use rt::abi::Access;
use rt::handle::{Channel, Handle, Memory, Outgoing, Process, Resource};
use rt::service::{Answer, Config, Heartbeat, Request, Service, Session};
use rt::sys;
rt::entry!(main);

/// The sessions: init's clients that call the clock, each with a session of
/// its own, and the one session all their children share (Clone).
const SESSIONS: usize = 320;
/// The calendar at the service's start: 2026-01-01 00:00:00 UTC, as the system
/// has no battery clock (a program that reads zero seconds finds no time).
const START_SECONDS: i64 = 1_767_225_600;

/// The label of the timer at which the loop hangs (`probe-hang`, xtask user-flood): 20 s of the
/// machine's time, whatever the clients do; past it the loop answers nothing, its heartbeat
/// included.
const HANG: u64 = 1 << 62 | 0xFFF7;
const HANG_AT_NS: u64 = 20_000_000_000;

/// Arms the hang on a copy of the loop's channel. The timer and the copy live as long as the
/// service.
fn arm_hang(channel: &Handle<Channel>, level: u8) -> Result<(), rt::abi::Error> {
    let notice = sys::handle_label(channel, rt::abi::Rights::RECEIVE, HANG, level)?;
    let timer = sys::timer_create(&notice, level)?;
    sys::timer_set(&timer, HANG_AT_NS)?;
    core::mem::forget((notice, timer));
    Ok(())
}

/// Where the service maps the window over the PL031 and the boot image.
const RTC_AT: usize = 0x10_0000_0000;
const IMAGE_AT: usize = 0x11_0000_0000;

/// The time of the hardware clock or of the host, and where it came from:
/// the PL031 when init gave the record a window `rtc` with its REGISTER
/// reply (QEMU `virt`), else
/// the file `boot-time` of the boot image, which init gives the record
/// (`bootimage`) and `tools/vz-run.swift` fills for a VZ start. `None`
/// leaves the service at START_SECONDS.
fn source_time(
    start: &mut rt::startup::Startup,
    registered: &mut rt::service::Registered,
) -> Option<(i64, &'static str)> {
    if let Ok(window) = registered.take::<Memory>("rtc") {
        if sys::mem_map(&start.process, &window, 0, 4096, RTC_AT, Access::Read).is_err() {
            return None;
        }
        // SAFETY: the window is mapped at RTC_AT for the service's life and
        // the data register is a 32-bit word at its start.
        let reading = unsafe { rt::mmio::read32(RTC_AT + rtc::PL031_DR) };
        return rtc::from_pl031(reading).map(|s| (s as i64, "PL031"));
    }
    let image = start.take::<Memory>("bootimage").ok()?;
    let size = sys::memory_info(&image).ok()?.size;
    sys::mem_map(&start.process, &image, 0, size, IMAGE_AT, Access::Read).ok()?;
    // SAFETY: the image stays mapped, read-only, for the life of the process.
    let bytes = unsafe { core::slice::from_raw_parts(IMAGE_AT as *const u8, size as usize) };
    rtc::from_image(bytes).map(|s| (s as i64, "the boot image"))
}

fn now() -> u64 {
    rt::time::ticks_to_ns(rt::time::now())
}
fn main(_: u64) -> u64 {
    let Ok(mut start) = rt::startup() else {
        return 1;
    };
    if let Ok(console) = start.take::<Resource>("console") {
        rt::console::set(console);
    }
    // The kernel time budget of the request thread (init's table).
    let serve = if cfg!(feature = "break-budget-unbound") {
        None
    } else {
        rt::budget::take(&mut start, rt::budget::SERVE)
    };
    let period_ns = ServiceArgs::read(start.args())
        .ok()
        .map_or(0, |a| a.period_ns);
    let level = sys::thread_info(&start.thread).map_or(1, |i| i.base);
    let Ok(channel) = sys::channel_create(1) else {
        return 2;
    };
    // The loop is this thread: it works under its budget before the service takes a request,
    // and a budget the kernel refuses is a start error.
    if rt::budget::bind("clock", "serve", serve, &start.thread).is_err() {
        return 8;
    }
    let Ok(mut registered) = rt::service::register(&start.parent, &channel) else {
        return 3;
    };
    let source = source_time(&mut start, &mut registered);
    let Ok(clock) = Clock::starting_at(
        now(),
        rt::time::frequency(),
        source.map_or(START_SECONDS, |(seconds, _)| seconds),
    ) else {
        return 4;
    };
    let Ok(page) = Page::new(&start.process) else {
        return 6;
    };
    if page.publish(None, |_| Some(clock.place())).is_none() {
        return 7;
    }
    if cfg!(feature = "probe-hang") && arm_hang(&channel, level).is_err() {
        return 9;
    }
    let config = Config {
        issued: 0,
        heartbeat: Some(Heartbeat {
            to: &start.parent,
            period_ns,
            priority: level,
        }),
    };
    match source {
        Some((seconds, from)) => {
            rt::println!("clock: ready (started at {seconds} from {from})");
        }
        None => rt::println!("clock: ready (unsynchronized start)"),
    }
    #[cfg(feature = "rate-stats")]
    rt::service::rate_name("clock");
    // The one handle every Clone copies; the service holds it for its life.
    let rights = rt::abi::Rights::SEND | rt::abi::Rights::TRANSFER | rt::abi::Rights::DUPLICATE;
    let Ok(shared) = sys::handle_label(&channel, rights, SHARED, level) else {
        return 8;
    };
    let _ = rt::service::run::<Clocks, SESSIONS, 0>(
        &channel,
        &mut Clocks {
            channel: Handle::borrowed(channel.raw()),
            shared,
            #[cfg(feature = "break-clock-clone-places")]
            places: 0,
            clock,
            page,
            watches: core::array::from_fn(|_| None),
            process: Handle::borrowed(start.process.raw()),
            parent: Handle::borrowed(start.parent.raw()),
            notary: None,
            generations: None,
            identities: core::array::from_fn(|_| None),
            evict: 0,
        },
        config,
    );
    5
}
/// A session that hears of each change of the calendar.
struct Watch {
    label: u64,
    channel: Handle<Channel>,
}
/// What the service knows of the process behind a session: a copy of its
/// identity session of the process service, which a SET of the session
/// brought, and what the process service vouched, with the generation of
/// the credentials.
struct Identity {
    label: u64,
    channel: Handle<Channel>,
    known: Known,
}
struct Clocks {
    /// The service's channel.
    channel: ManuallyDrop<Handle<Channel>>,
    /// The session of the label `SHARED`, at the loop's level: CLONE
    /// gives a copy of it.
    shared: Handle<Channel>,
    /// Deliberate break: each clone takes a place of the service.
    #[cfg(feature = "break-clock-clone-places")]
    places: usize,
    clock: Clock,
    page: Page,
    watches: [Option<Watch>; 8],
    /// The service's own process, to map the generations page in.
    process: ManuallyDrop<Handle<Process>>,
    /// Its channel to init, for the notary session.
    parent: ManuallyDrop<Handle<Channel>>,
    /// The notary session with the process service, which init gives the
    /// clock on CONNECT (init's VOUCHERS): the one channel the service
    /// trusts for who a client is; asked for at the first SET.
    notary: Option<Handle<Channel>>,
    /// The page of the credentials generations of the process service,
    /// through the notary session (Register).
    generations: Option<Handle<Memory>>,
    identities: [Option<Identity>; 8],
    /// The place a session with none takes when all are used: each is
    /// taken in turn, and its session brings its copy again.
    evict: usize,
}

/// Where the service maps the process service's page of the credentials
/// generations, read-only.
const GENERATIONS_ADDRESS: usize = 0x0F00_0000;

/// The generation of the credentials of the record at `index`, read from
/// the page with no call (Acquire); the page is mapped.
fn generation(index: usize) -> u64 {
    // SAFETY: the page is mapped for reading at GENERATIONS_ADDRESS for the
    // service's life once `generations` is set, which every caller checked;
    // an index below RECORDS (a PID modulo it) is a u64 word inside it.
    unsafe { &*((GENERATIONS_ADDRESS + index * 8) as *const AtomicU64) }.load(Ordering::Acquire)
}

/// Vouch through the notary session: what the process service says of
/// the client whose identity session `identity` is a copy of (none for a
/// channel of anyone else). The request goes to the process service alone,
/// never to a client (spec 2, 2).
fn vouch(notary: &Handle<Channel>, identity: &Handle<Channel>) -> Option<proto_process::WhoReply> {
    let rights = rt::abi::Rights::NOTIFY | rt::abi::Rights::TRANSFER;
    let copy = sys::handle_duplicate(identity, rights).ok()?;
    let request = proto_process::Method::Vouch.header().bytes();
    let reply = sys::send_handles(notary, &request, [copy.erase()]).ok()?;
    let mut buffer = [0; rt::abi::MESSAGE_MAX];
    proto_process::WhoReply::read(reply.bytes(&mut buffer)).ok()
}

impl Clocks {
    /// The notary session (asked of init once) and the page of the
    /// generations mapped through it (Register), once.
    fn notary(&mut self) -> bool {
        if self.notary.is_none() {
            self.notary = rt::service::connect(&self.parent, "posix").ok();
        }
        let Some(notary) = self.notary.as_ref() else {
            return false;
        };
        if self.generations.is_some() {
            return true;
        }
        let request = proto_process::Method::Register.header().bytes();
        let Ok(mut reply) = sys::send(notary, &request) else {
            return false;
        };
        let mut buffer = [0; rt::abi::MESSAGE_MAX];
        if proto_wire::Reader::new(reply.bytes(&mut buffer)).u32() != Ok(0) {
            return false;
        }
        let Ok(memory) = reply.handles.take::<Memory>(0) else {
            return false;
        };
        // The object is a page, of which the generations take GENERATIONS_SIZE.
        let mapped = sys::mem_map(
            &self.process,
            &memory,
            0,
            4096,
            GENERATIONS_ADDRESS,
            rt::abi::Access::Read,
        );
        if mapped.is_err() {
            return false;
        }
        self.generations = Some(memory);
        true
    }

    /// Whether the process behind the session `label` may set the clock:
    /// its effective UID is 0 (spec 2, 3.1). `offered` is the identity
    /// session the request brought, which the session keeps in place of
    /// the one before: after an exec the session moved to the new image,
    /// whose identity is another, and the old one vouches for nothing
    ///. The process service vouches for it through
    /// the notary session, and what it said is remembered with the
    /// generation of the credentials and asked again only when the
    /// generation on the page moved: no call to the process service
    /// otherwise, and a SET sent after `setuid` returned sees the new
    /// credentials. A channel that is no identity session, no identity
    /// session, or any failure: no.
    fn may_set(&mut self, label: u64, offered: Option<Handle<Channel>>) -> bool {
        if !self.notary() {
            return false;
        }
        if !keeps_identity(label) {
            // Nothing a process showed serves a later request: the request
            // brings the identity it is made by, or has no right.
            let notary = self.notary.as_ref().expect("the notary session");
            return offered
                .and_then(|channel| vouch(notary, &channel))
                .is_some_and(|who| who.credentials.euid == 0);
        }
        let found = self
            .identities
            .iter()
            .position(|i| i.as_ref().is_some_and(|i| i.label == label));
        let slot = match (found, offered) {
            (Some(slot), None) => slot,
            (Some(slot), Some(channel)) => {
                self.identities[slot] = Some(Identity {
                    label,
                    channel,
                    known: Known::new(),
                });
                slot
            }
            (None, Some(channel)) => {
                // A free place, or else each in turn: the session whose
                // place went brings its copy with its next SET again.
                let slot = self
                    .identities
                    .iter()
                    .position(Option::is_none)
                    .unwrap_or_else(|| {
                        self.evict = (self.evict + 1) % self.identities.len();
                        self.evict
                    });
                self.identities[slot] = Some(Identity {
                    label,
                    channel,
                    known: Known::new(),
                });
                slot
            }
            (None, None) => return false,
        };
        let Some(mut identity) = self.identities[slot].take() else {
            return false;
        };
        let notary = self.notary.as_ref().expect("the notary session");
        let allowed = identity
            .known
            .credentials(generation, || vouch(notary, &identity.channel))
            .is_some_and(|c| c.euid == 0);
        self.identities[slot] = Some(identity);
        allowed
    }
}

/// Where the service maps its page of the anchor.
const PAGE_ADDRESS: usize = 0x0E00_0000;

/// The page of CLOCK_REALTIME (proto_clock::page): the service writes it, every reader maps it.
struct Page {
    memory: Handle<Memory>,
}
impl Page {
    fn new(process: &Handle<rt::handle::Process>) -> Result<Self, rt::abi::Error> {
        let memory = sys::mem_create(page::SIZE as u64)?;
        sys::mem_map(
            process,
            &memory,
            0,
            page::SIZE as u64,
            PAGE_ADDRESS,
            rt::abi::Access::ReadWrite,
        )?;
        Self::word(page::LAYOUT).store(page::LAYOUT_VERSION, Ordering::Release);
        Ok(Self { memory })
    }
    fn word(offset: usize) -> &'static AtomicU64 {
        // SAFETY: the page is mapped read-write at PAGE_ADDRESS for the
        // service's life; its words are aligned.
        unsafe { &*((PAGE_ADDRESS + offset) as *const AtomicU64) }
    }
    /// `page::publish` into this page: the place the publication made, or nothing when the
    /// service was preempted at each attempt.
    fn publish(
        &self,
        old: Option<Anchor>,
        build: impl FnMut(u64) -> Option<page::Place>,
    ) -> Option<page::Place> {
        page::publish(&mut Mapped, old, build)
    }
}

/// The writer of the service's mapping of the page.
struct Mapped;
impl page::Writer for Mapped {
    fn now_ns(&mut self) -> u64 {
        now()
    }
    fn sequence(&mut self) -> u64 {
        Page::word(page::SEQUENCE).load(Ordering::Relaxed)
    }
    fn store(&mut self, offset: usize, word: u64) {
        Page::word(offset).store(word, Ordering::Relaxed);
    }
    fn commit(&mut self, sequence: u64, limit: u64) -> bool {
        let limit = rt::time::ns_to_ticks(limit);
        #[cfg(feature = "publish-delay")]
        stall();
        // The break of the probe: the counter is stored whatever the time and whatever
        // happened since the place was written.
        #[cfg(feature = "break-publish-late")]
        {
            let _ = limit;
            Page::word(page::SEQUENCE).store(sequence.wrapping_add(1), Ordering::Release);
            return true;
        }
        #[allow(unreachable_code)]
        rt::time::store_release_before(Page::word(page::SEQUENCE), sequence.wrapping_add(1), limit)
    }
}

/// The probes of the publication: 5 ms between the words of a place and the store of the
/// counter in the first attempts.
#[cfg(feature = "publish-delay")]
fn stall() {
    static ATTEMPTS: AtomicU64 = AtomicU64::new(0);
    if ATTEMPTS.fetch_add(1, Ordering::Relaxed).is_multiple_of(2) {
        let until = now() + 5_000_000;
        while now() < until {}
    }
}

impl Clocks {
    fn clone_session(&mut self, r: &mut Request<'_>) -> Answer {
        #[cfg(feature = "break-clock-clone-places")]
        {
            if self.places >= 320 {
                return Answer::Status(Status::Kernel(rt::abi::Error::LimitReached));
            }
            self.places += 1;
        }
        let rights = rt::abi::Rights::SEND | rt::abi::Rights::TRANSFER;
        match sys::handle_duplicate(&self.shared, rights) {
            Ok(session) => {
                if r.reply().u32(0).is_err() {
                    return Answer::Status(Status::BadSize);
                }
                Answer::Reply([session.erase()].into())
            }
            Err(e) => Answer::Status(Status::Kernel(e)),
        }
    }

    /// Makes `change` to a copy of the clock and publishes it, the calendar going on from the
    /// old one with no step back when `joined`; the service takes the copy when the page has it.
    /// `AGAIN` when the publication did not get through, with nothing changed.
    fn publish(
        &mut self,
        joined: bool,
        change: impl Fn(&mut Clock, u64) -> Result<(), Error>,
    ) -> Result<(), Status> {
        let current = self.clock;
        let mut next = current;
        let mut failed = None;
        let place = self.page.publish(joined.then(|| current.anchor()), |from| {
            next = current;
            match change(&mut next, from) {
                Ok(()) => Some(next.place()),
                Err(error) => {
                    failed = Some(error);
                    None
                }
            }
        });
        match (place, failed) {
            (Some(place), _) => {
                next.published(place.anchor);
                self.clock = next;
                Ok(())
            }
            (None, Some(error)) => Err(code(error)),
            (None, None) => Err(Status::from_code(proto_clock::AGAIN)),
        }
    }
    /// ADJUST: a change of the discipline is published (a step may take the calendar back, any
    /// other change goes on from the old function); a mask of 0 reads. Each attempt of the
    /// publication is a bounded piece of arithmetic, and there are at most
    /// `page::PUBLISH_ATTEMPTS`.
    fn adjust(&mut self, request: adjust::Request) -> Result<adjust::Reply, Status> {
        let mut before = 0;
        if request.mask != 0 {
            let joined = request.mask & adjust::mask::STEP == 0;
            let rest = core::cell::Cell::new(0);
            self.publish(joined, |clock, at| {
                clock.adjust(request, at).map(|old| rest.set(old))
            })?;
            before = rest.get();
            self.changed();
        }
        let tick = now();
        let mut state = self.clock.state(tick);
        if request.mask & adjust::mask::SINGLESHOT != 0 {
            state.singleshot = before;
        }
        let time = self
            .clock
            .get(proto_clock::REALTIME, tick)
            .map_err(code)?
            .time;
        Ok(adjust::Reply {
            state,
            seconds: time.seconds,
            nanos: time.nanos as u32,
            generation: self.clock.anchor().generation,
        })
    }
    fn watch_index(&self, label: u64) -> Option<usize> {
        watch_place(
            self.watches.iter().map(|w| w.as_ref().map(|w| w.label)),
            label,
        )
    }
    fn changed(&mut self) {
        for slot in &mut self.watches {
            if slot
                .as_ref()
                .is_some_and(|w| sys::notify(&w.channel, 1).is_err())
            {
                *slot = None;
            }
        }
    }
}
fn code(error: Error) -> Status {
    Status::from_code(match error {
        Error::Invalid => proto_clock::INVALID,
        Error::Overflow => proto_clock::OVERFLOW,
        Error::Full => proto_clock::FULL,
    })
}
fn status(result: Result<(), Error>) -> Answer {
    Answer::Status(result.map_or_else(code, |()| Status::Ok))
}
fn snapshot(r: &mut Request<'_>, value: Snapshot) -> Answer {
    let w = r.reply();
    if w.u32(0)
        .and_then(|()| w.u64(value.time.seconds as u64))
        .and_then(|()| w.u64(value.time.nanos as u64))
        .and_then(|()| w.u64(value.resolution))
        .and_then(|()| w.u64(value.generation))
        .is_err()
    {
        return Answer::Status(Status::BadSize);
    }
    Answer::Reply(Outgoing::new())
}
impl Service<0> for Clocks {
    const VERSION: u16 = proto_clock::VERSION;
    const METHODS: &'static [u16] = proto_clock::METHODS;
    type Data = ();
    fn request(&mut self, _: &mut Session<(), 0>, r: &mut Request<'_>) -> Answer {
        if r.method() == Method::Watch as u16 {
            if r.body().finish().is_err() || r.handles.len() != 1 {
                return Answer::Status(Status::BadSize);
            }
            if !r
                .handles
                .info(0)
                .is_some_and(|(_, rights)| rights.contains(rt::abi::Rights::NOTIFY))
            {
                return Answer::Status(Status::Kernel(rt::abi::Error::AccessDenied));
            }
            let Ok(channel) = r.handles.take::<Channel>(0) else {
                return Answer::Status(Status::BadSize);
            };
            let label = r.label();
            let mut index = self.watch_index(label);
            if index.is_none() {
                // A subscriber that ended and whose session is shared goes at the next change:
                // a notice with no change wakes the others, which read the page again.
                self.changed();
                index = self.watch_index(label);
            }
            let Some(index) = index else {
                return status(Err(Error::Full));
            };
            self.watches[index] = Some(Watch {
                label: r.label(),
                channel,
            });
            return Answer::Status(Status::Ok);
        }
        if r.method() == Method::VerifySession as u16 {
            if r.body().finish().is_err() || r.handles.len() != 1 {
                return Answer::Status(Status::BadSize);
            }
            let rights = r.handles.info(0).map(|(_, rights)| rights);
            let Ok(offered) = r.handles.take::<Channel>(0) else {
                return Answer::Status(Status::BadSize);
            };
            let normal = sys::copy_label(&self.channel, &offered)
                .is_ok_and(|label| label != 0 && label & (1 << 62) == 0)
                && rights.is_some_and(|rights| {
                    rights.contains(rt::abi::Rights::SEND | rt::abi::Rights::TRANSFER)
                });
            if normal {
                if r.reply().u32(0).is_err() {
                    return Answer::Status(Status::BadSize);
                }
                return Answer::Reply([offered.erase()].into());
            }
            drop(offered);
            return self.clone_session(r);
        }
        if r.method() == Method::Clone as u16 {
            if r.body().finish().is_err() || !r.handles.is_empty() {
                return Answer::Status(Status::BadSize);
            }
            return self.clone_session(r);
        }
        let privileged = r.method() == Method::Set as u16 || r.method() == Method::Adjust as u16;
        if r.handles.len() > usize::from(privileged) {
            return Answer::Status(Status::BadSize);
        }
        let offered = r.handles.take::<Channel>(0).ok();
        let mut body = r.body();
        match Method::from_number(r.method()) {
            Some(Method::Get) => {
                let Ok(id) = body.u32() else {
                    return Answer::Status(Status::BadSize);
                };
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                match self.clock.get(id, now()) {
                    Ok(value) => snapshot(r, value),
                    Err(error) => status(Err(error)),
                }
            }
            Some(Method::Set) => {
                let (Ok(seconds), Ok(nanos)) = (body.u64(), body.u64()) else {
                    return Answer::Status(Status::BadSize);
                };
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                let time = Time {
                    seconds: seconds as i64,
                    nanos: nanos as i64,
                };
                if time.value().is_err() {
                    return status(Err(Error::Invalid));
                }
                if !self.may_set(r.label(), offered) {
                    return Answer::Status(Status::from_code(proto_clock::PERMISSION));
                }
                match self.publish(false, |clock, at| clock.set(time, at)) {
                    Ok(()) => {
                        self.changed();
                        Answer::Status(Status::Ok)
                    }
                    Err(status) => Answer::Status(status),
                }
            }
            Some(Method::Adjust) => {
                let Ok(request) = adjust::Request::read(body) else {
                    return Answer::Status(Status::BadSize);
                };
                if request.mask != 0 && !self.may_set(r.label(), offered) {
                    return Answer::Status(Status::from_code(proto_clock::PERMISSION));
                }
                match self.adjust(request) {
                    Ok(reply) => {
                        if reply.write(r.reply()).is_err() {
                            return Answer::Status(Status::BadSize);
                        }
                        Answer::Reply(Outgoing::new())
                    }
                    Err(status) => Answer::Status(status),
                }
            }
            Some(Method::Page) => {
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                let rights = rt::abi::Rights::MAP_READ.union(rt::abi::Rights::TRANSFER);
                let Ok(copy) = sys::handle_duplicate(&self.page.memory, rights) else {
                    return Answer::Status(Status::Kernel(rt::abi::Error::NoMemory));
                };
                let mut handles = Outgoing::new();
                if handles.push(copy.erase()).is_err() {
                    return Answer::Status(Status::BadSize);
                }
                if r.reply().u32(0).is_err() {
                    return Answer::Status(Status::BadSize);
                }
                Answer::Reply(handles)
            }
            Some(Method::Watch | Method::Clone | Method::VerifySession) | None => {
                Answer::Status(Status::UnknownMethod)
            }
        }
    }
    fn notification(&mut self, n: rt::service::Notice) {
        if cfg!(feature = "probe-hang") && n.label == HANG {
            loop {
                core::hint::spin_loop();
            }
        }
    }
    fn gone(&mut self, s: &mut Session<(), 0>) {
        for slot in &mut self.identities {
            if slot.as_ref().is_some_and(|i| i.label == s.label()) {
                *slot = None;
            }
        }
        for slot in &mut self.watches {
            if slot.as_ref().is_some_and(|w| w.label == s.label()) {
                *slot = None;
            }
        }
    }
}

/// The loop's structure stays small, as the stack is its home and has no
/// guard page.
const _: () = assert!(core::mem::size_of::<Clocks>() <= 2048);
