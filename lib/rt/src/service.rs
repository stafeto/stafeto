// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The loop of a service (spec 5.4, 13.2, 13.4): `run` takes what comes to
//! the service's channel in one thread and hands it to a `Service`, which
//! only writes the handlers. A client is the label of the handle its
//! requests come through (spec 5.3), and what the service holds for it
//! lives in its `Session`: up to K handles and deferred replies, and the
//! count of the objects the service gave it. The table of sessions has N
//! places on the loop's stack; a lookup goes through them in turn. Each
//! refusal goes to the client as a status (proto_wire) and the service
//! goes on. CLIENT_GONE of a label ends its session: what the session
//! held closes, and its deferred replies get PEER_CLOSED. The heartbeat
//! goes to init from the same thread, at absolute deadlines, so that a
//! handler that hangs stops it too. `register` gives init the service's
//! channel and takes its windows and bindings, `connect` asks init for a
//! session with a service by its name.

use crate::handle::{Any, Channel, Handle, Incoming, Kind, Outgoing, Timer};
use crate::msgbuf;
use crate::startup::TakeError;
use crate::sys::{self, Received, Refused, Token};
use crate::time;
use abi::time::next_release;
use abi::{CLIENT_GONE, Error, INLINE_MAX, MESSAGE_MAX, Rights, Source};
use proto_init::{Connect, Method, RegisterReply, START_NAMES};
use proto_wire::{HEADER_LEN, Header, Name, Reader, Status, Writer};

#[cfg(any(feature = "step-stats", test))]
mod pairs;
#[cfg(feature = "step-stats")]
mod sample;
#[cfg(feature = "step-stats")]
pub use sample::StepSample;

/// A service: the handlers `run` calls, with K handles and deferred
/// replies at most in each session.
pub trait Service<const K: usize> {
    /// The version of the service's protocol, the only one it takes
    /// (proto_wire): a request of another gets BAD_VERSION.
    const VERSION: u16;
    /// The numbers of its methods: a request of another gets
    /// UNKNOWN_METHOD.
    const METHODS: &'static [u16];

    /// The version a request of `method` must carry. The default is `VERSION` for every method;
    /// a service that speaks two protocols on one channel (the layer service: its own protocol
    /// and the names of proto_fs) says which method is of which.
    fn version_of(method: u16) -> u16 {
        let _ = method;
        Self::VERSION
    }
    /// What the service keeps for each client besides handles and
    /// deferred replies.
    type Data: Default;

    /// The places of the table before PLACED are those `place` gives; a
    /// label it gives none takes the first free place from PLACED on.
    const PLACED: usize = 0;

    /// The place in the table of the session of `label`, for a service
    /// that gives its clients' labels itself: a lookup in O(1), and the
    /// client goes to `gone` even when it never sent a request. None
    /// (the default) looks through the places from PLACED on. A place
    /// that holds the session of another label is the service's to give
    /// again: that session ends as if its client went (`gone`, then its
    /// handles close and its deferred replies get PEER_CLOSED), and the
    /// request of `label` takes the place. A place past the table refuses the request with
    /// LIMIT_REACHED.
    fn place(&self, label: u64) -> Option<usize> {
        let _ = label;
        None
    }

    /// The places at the end of the table that only a session of the
    /// service's root takes (`rooted`): the others find the table full when
    /// no more than this many places are free. The default is none; a
    /// service with a root says `proto_wire::clones::ROOT_PLACES`, so that a
    /// client that fills the table cannot stop the verification of a
    /// set-ID start through the root. The places `place` gives come before
    /// them, and the table has room for both.
    const RESERVED: usize = 0;

    /// Whether `label` is the service's root or a clone a verification
    /// through the root made: the labels that may take the reserved places.
    /// The service answers from what it made itself (its root label, its
    /// table of clones), never from what a client says. The default is
    /// none.
    fn rooted(&self, label: u64) -> bool {
        let _ = label;
        false
    }

    /// Whether the loop keeps the answer of each request, with its handles
    /// and up to MESSAGE_MAX bytes, for its next receive
    /// (`Token::reply_receive_handles`). A service
    /// whose `between_requests` does work the client should not wait for, as
    /// printing to the console, says false: the loop then sends each answer
    /// at once.
    const OWES_REPLY: bool = true;

    /// Before anything of a request of `label` is read: `reply` is the right to answer it,
    /// which the service gives back for the loop to go on. A service that limits what a client
    /// sends keeps it and returns None, and answers through it when it will: the handles the
    /// request brought close then, and no session is made. Dropped, `reply` answers
    /// PEER_CLOSED. The default goes on.
    fn admit(&mut self, label: u64, bytes: &[u8], reply: Pending) -> Option<Pending> {
        let _ = (label, bytes);
        Some(reply)
    }

    /// Answers `r`, a request of the client of `s` with a header of this
    /// version and one of METHODS; the handler checks the body. What it
    /// returns goes to the client, unless the handler took the token
    /// (`Request::defer`, `Request::token`): then it answers itself and
    /// returns `Answer::Deferred`.
    fn request(&mut self, s: &mut Session<Self::Data, K>, r: &mut Request<'_>) -> Answer;

    /// The client of `s` went (CLIENT_GONE); the session ends right after,
    /// and what it holds closes. A client `place` names comes here with a
    /// new session when it had none.
    fn gone(&mut self, s: &mut Session<Self::Data, K>) {
        let _ = s;
    }

    /// Keep paid cleanup data in its existing cell until maintenance releases it.
    /// Services using this hook also return every held handle and deferred reply.
    fn keep_departed(&self, session: &Session<Self::Data, K>) -> bool {
        let _ = session;
        false
    }

    /// CLIENT_GONE of `label`, whether or not it had a session: after
    /// `gone`, for a service that hears of the last copy of a handle it
    /// gave away, such as the start channel of a program.
    fn closed(&mut self, label: u64) {
        let _ = label;
    }

    /// One bounded maintenance step, including retained clients whose owner ended.
    /// Called after notifications; heartbeat notices also advance the cursor.
    fn maintenance(&mut self, sessions: &mut [Option<Session<Self::Data, K>>], notice: Notice) {
        let _ = (sessions, notice);
    }

    /// A scheduling handoff after a measured notification dispatch has ended.
    /// A service with a queue of own cursor notices may yield to FIFO peers here.
    /// Measurement-only constant work, before any dispatch handler.
    #[cfg(feature = "step-stats")]
    fn measured_begin(&mut self) {}

    /// A complete dispatch sample, after the clock boundary. Must not perform IPC.
    #[cfg(feature = "step-stats")]
    fn measured_step(&mut self, sample: StepSample, sessions: &[Option<Session<Self::Data, K>>]) {
        let _ = (sample, sessions);
    }

    fn between_notifications(&mut self, notice: Notice) {
        let _ = notice;
    }

    /// Before every request the loop took, once the receive has returned.
    fn before_request(&mut self) {}

    /// After every request the loop took, one the library refused for its
    /// header or its session as well. The reply of a request with no
    /// handles goes with the next receive, in one call (`Token::
    /// reply_receive`), so this runs before the reply goes: keep it short.
    fn between_requests(&mut self) {}

    /// A notification other than CLIENT_GONE and the heartbeat's timer:
    /// an interrupt, the end of a child, a timer of the service, the bits
    /// of a client's notify.
    fn notification(&mut self, n: Notice) {
        let _ = n;
    }

    /// The stop notice of init (proto_init::STOP_NOTICE): the system goes
    /// down and init asks the service to end. The loop calls it before
    /// `notification` sees the notice, so no handler of the service takes the
    /// notice for another. The default ends the process at once with code 0;
    /// a service with state to put away overrides it and exits itself, within
    /// the bound of its record (init kills it at its deadline).
    fn stop(&mut self) {
        sys::process_exit(0)
    }
}

/// A notification, as `receive` took it (spec 6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Notice {
    pub source: Source,
    pub label: u64,
    pub bits: u64,
    pub count: u32,
    /// The level the kernel told with it (spec 6.6): the lower of the
    /// slot's priority and the ceiling of the service's process, 0 for the
    /// notification of a wait channel.
    pub level: u8,
}

/// What `run` sends a client for its request.
pub enum Answer {
    /// A reply that is its status alone (proto_wire::reply).
    Status(Status),
    /// A reply of the bytes the handler wrote (`Request::reply`), its
    /// status first, and these handles.
    Reply(Outgoing),
    /// The handler took the token: `run` sends nothing. Were the token
    /// still there, the client would get BAD_STATE.
    Deferred,
}

impl From<Result<(), Error>> for Answer {
    /// Status 0, or the error as the status.
    fn from(result: Result<(), Error>) -> Answer {
        Answer::Status(result.map_or_else(Status::Kernel, |()| Status::Ok))
    }
}

/// How `run` works.
pub struct Config<'a> {
    /// The objects the service gives each session at most
    /// (`Session::issue`).
    pub issued: u32,
    pub heartbeat: Option<Heartbeat<'a>>,
}

/// The requests a service takes, for the rates of an honest load (stafeto#1825): the count of
/// them, the most in one window of 100 ms and in one of 1 s of the counter, said on the console
/// at most once a second. A service names itself (`rate_name`); one with no name counts nothing.
#[cfg(feature = "rate-stats")]
mod rates {
    use crate::{println, time};
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

    pub(super) static NAME: AtomicUsize = AtomicUsize::new(0);
    static NAMES: [&str; 4] = ["", "posix", "clock", "entropy"];
    /// The window now and its count, for 100 ms and for 1 s; the peaks; the total; the second
    /// of the last line.
    static SHORT: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    static LONG: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    static TOTAL: AtomicU64 = AtomicU64::new(0);
    static SAID: AtomicU64 = AtomicU64::new(0);

    pub(super) fn code(name: &str) -> usize {
        NAMES.iter().position(|n| *n == name).unwrap_or(0)
    }

    /// Counts one request in the windows of `ns` of `of`: the window, its count, the peak.
    fn count(of: &[AtomicU64; 3], now: u64, ns: u64) -> u64 {
        if of[0].swap(now / ns, Relaxed) != now / ns {
            of[1].store(0, Relaxed);
        }
        let count = of[1].load(Relaxed) + 1;
        of[1].store(count, Relaxed);
        let peak = of[2].load(Relaxed).max(count);
        of[2].store(peak, Relaxed);
        peak
    }

    pub(super) fn request() {
        let name = NAME.load(Relaxed);
        if name == 0 {
            return;
        }
        let now = time::ticks_to_ns(time::now());
        let short = count(&SHORT, now, 100_000_000);
        let long = count(&LONG, now, 1_000_000_000);
        let total = TOTAL.load(Relaxed) + 1;
        TOTAL.store(total, Relaxed);
        if SAID.swap(now / 1_000_000_000, Relaxed) != now / 1_000_000_000 {
            println!(
                "rate: {} total {total} peak100 {short} peak1000 {long}",
                NAMES[name]
            );
        }
    }
}

/// Names the service for the counts of its requests (feature `rate-stats`).
#[cfg(feature = "rate-stats")]
pub fn rate_name(name: &str) {
    rates::NAME.store(rates::code(name), core::sync::atomic::Ordering::Relaxed);
}

static NAME_BEATING_THREAD: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// For a service that sends its heartbeats from a thread besides its first one (netd, whose
/// first thread waits for ever): call it before `run`, and init's line of a silent service
/// reads the thread that beats.
pub fn name_beating_thread() {
    NAME_BEATING_THREAD.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// The heartbeat of a service (spec 13.4): a HEARTBEAT request of
/// proto_init through `to`, at the deadlines t0 + k * period_ns from the
/// start of `run`.
pub struct Heartbeat<'a> {
    /// For a service, its connection to init (Startup::parent).
    pub to: &'a Handle<Channel>,
    pub period_ns: u64,
    /// The priority of the slot of its timer: the base priority of the
    /// thread that runs the loop.
    pub priority: u8,
}

/// A request as the handler gets it: the label of its client, its
/// header, its bytes, the handles it brought and its token, and room for
/// the bytes of its reply.
pub struct Request<'a> {
    label: u64,
    header: Header,
    bytes: &'a [u8],
    /// The handles the request brought; those the handler does not take
    /// close with the request.
    pub handles: Incoming,
    token: Option<Token>,
    reply: Option<Writer>,
    level: u8,
}

impl<'a> Request<'a> {
    /// The level the client gives the request (spec 6.6): the lower of its
    /// effective priority when the request met the service and the ceiling
    /// of the service's process, which the kernel tells in the result of
    /// `receive` and no client can set. A client whose budget ended in its
    /// send gives the level it sent at, as far as its base or its boost
    /// still reaches. Never 0.
    pub fn level(&self) -> u8 {
        self.level
    }

    /// The label of the handle the request came through.
    pub fn label(&self) -> u64 {
        self.label
    }

    pub fn method(&self) -> u16 {
        self.header.method
    }

    /// The whole request, its header first.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// A reader of the bytes after the header.
    pub fn body(&self) -> Reader<'a> {
        Reader::new(&self.bytes[HEADER_LEN..])
    }

    /// The reply, deferred: the handler answers later through the
    /// `Pending`, or a session holds it (`Session::hold`). None once the
    /// token went.
    pub fn defer(&mut self) -> Option<Pending> {
        let token = self.token.take()?;
        Some(Pending {
            label: self.label,
            token: Some(token),
        })
    }

    /// The token itself, for a handler that answers with another helper
    /// (rt::startup::Giver); None once it went.
    pub fn token(&mut self) -> Option<Token> {
        self.token.take()
    }

    /// The bytes of the reply, its status first, which `Answer::Reply`
    /// sends: empty until the handler writes them.
    pub fn reply(&mut self) -> &mut Writer {
        self.reply.get_or_insert_with(Writer::new)
    }
}

/// A reply the service owes (spec 6.1): its token and the label of its
/// client. `answer` sends it; a `Pending` that goes unanswered replies
/// PEER_CLOSED, so a client never waits for good for a reply its service
/// forgot, and one its session held goes when the client does.
pub struct Pending {
    label: u64,
    token: Option<Token>,
}

impl Pending {
    pub fn label(&self) -> u64 {
        self.label
    }

    /// The token alone, for a service that keeps many owed replies in little memory: it
    /// answers each one itself (Token::reply), and a token it drops leaves its client waiting
    /// for good.
    pub fn into_token(mut self) -> Option<Token> {
        self.token.take()
    }

    /// Replies `bytes`, the status first, and `handles`, as
    /// Token::reply_handles; when the kernel refused the reply before it
    /// reached the request, the client gets the error as its status.
    pub fn answer(mut self, bytes: &[u8], handles: impl Into<Outgoing>) -> Result<(), Refused> {
        match self.token.take() {
            Some(token) => reply(token, bytes, handles.into()),
            None => Ok(()),
        }
    }
}

impl Drop for Pending {
    /// Replies PEER_CLOSED when nothing answered.
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            let _ = token.reply(&proto_wire::reply(Status::Kernel(Error::PeerClosed)));
        }
    }
}

/// A place of a session: a handle or a deferred reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot(usize);

/// What a place of a session holds.
enum Held {
    Free,
    Handle(Handle<Any>),
    Pending(Pending),
}

/// What a service holds for one client (spec 5.4): its data, up to K
/// handles and deferred replies, and the count of the objects the service
/// gave it. When the client goes, the handles close and the deferred
/// replies get PEER_CLOSED.
pub struct Session<T, const K: usize> {
    label: u64,
    pub data: T,
    held: [Held; K],
    issued: u32,
    issued_max: u32,
}

impl<T, const K: usize> Session<T, K> {
    fn new(label: u64, data: T, issued_max: u32) -> Session<T, K> {
        Session {
            label,
            data,
            held: [const { Held::Free }; K],
            issued: 0,
            issued_max,
        }
    }

    /// The label of the client.
    pub fn label(&self) -> u64 {
        self.label
    }

    /// A free place; LIMIT_REACHED when K are held.
    fn free(&self) -> Result<usize, Error> {
        self.held
            .iter()
            .position(|h| matches!(h, Held::Free))
            .ok_or(Error::LimitReached)
    }

    /// Keeps `h` until the client goes or `take` takes it; LIMIT_REACHED
    /// when K handles and deferred replies are held, and `h` closes.
    pub fn keep(&mut self, h: Handle<Any>) -> Result<Slot, Error> {
        let i = self.free()?;
        self.held[i] = Held::Handle(h);
        Ok(Slot(i))
    }

    /// Holds the deferred reply `p` until the client goes or `pending`
    /// takes it; LIMIT_REACHED when K are held, and `p` replies that
    /// status.
    pub fn hold(&mut self, p: Pending) -> Result<Slot, Error> {
        match self.free() {
            Ok(i) => {
                self.held[i] = Held::Pending(p);
                Ok(Slot(i))
            }
            Err(e) => {
                let _ = p.answer(&proto_wire::reply(Status::Kernel(e)), Outgoing::new());
                Err(e)
            }
        }
    }

    /// The handle kept at `slot`.
    pub fn handle(&self, slot: Slot) -> Option<&Handle<Any>> {
        match self.held.get(slot.0) {
            Some(Held::Handle(h)) => Some(h),
            _ => None,
        }
    }

    /// The handle kept at `slot`, which leaves the session.
    pub fn take(&mut self, slot: Slot) -> Option<Handle<Any>> {
        match self.held.get_mut(slot.0)? {
            held @ Held::Handle(_) => match core::mem::replace(held, Held::Free) {
                Held::Handle(h) => Some(h),
                _ => None,
            },
            _ => None,
        }
    }

    /// The deferred reply held at `slot`, which leaves the session.
    pub fn pending(&mut self, slot: Slot) -> Option<Pending> {
        match self.held.get_mut(slot.0)? {
            held @ Held::Pending(_) => match core::mem::replace(held, Held::Free) {
                Held::Pending(p) => Some(p),
                _ => None,
            },
            _ => None,
        }
    }

    /// One object more given to the client; LIMIT_REACHED at
    /// Config::issued. What counts as given, and when it comes back, the
    /// protocol of the service says.
    pub fn issue(&mut self) -> Result<(), Error> {
        if self.issued == self.issued_max {
            return Err(Error::LimitReached);
        }
        self.issued += 1;
        Ok(())
    }

    /// One object the client had came back.
    pub fn release(&mut self) {
        self.issued = self.issued.saturating_sub(1);
    }

    /// The objects the client has.
    pub fn issued(&self) -> u32 {
        self.issued
    }
}

/// Serves `channel`, a handle with RECEIVE and no label, in the calling
/// thread, the only one that receives on it, with a table of N sessions
/// (spec 5.4, 13.4). A request goes to `service` once its header has the
/// version and one of the methods of the service and its client has a
/// session, the first request of a label making one; else the client gets
/// BAD_SIZE, BAD_VERSION, UNKNOWN_METHOD or, with the table full,
/// LIMIT_REACHED. A reply the client could not take (PEER_CLOSED,
/// LIMIT_REACHED, NO_MEMORY) is no error of the service. With a heartbeat
/// the loop makes a timer on `channel` through that handle, so the service
/// makes no other timer through a handle without a label there. Returns
/// only on an error: receive's on `channel`, timer_create's or timer_set's
/// for the heartbeat, INVALID_ARGS for a period of 0. The session of label
/// 0, the clients through a handle without a label, gets no CLIENT_GONE
/// and lasts as long as the loop.
pub fn run<S: Service<K>, const N: usize, const K: usize>(
    channel: &Handle<Channel>,
    service: &mut S,
    config: Config<'_>,
) -> Error {
    // Built in place: `from_fn` builds the array apart and copies it, which doubles the frame.
    let mut table: [Option<Session<S::Data, K>>; N] = [const { None }; N];
    run_in(channel, service, config, &mut table)
}

/// `run` with the table of sessions the caller gives, all of them free:
/// a service with a table too big for its stack keeps it in its `.bss`.
pub fn run_in<S: Service<K>, const K: usize>(
    channel: &Handle<Channel>,
    service: &mut S,
    config: Config<'_>,
    table: &mut [Option<Session<S::Data, K>>],
) -> Error {
    let mut beat = match config.heartbeat.map(|h| Beat::start(channel, h)) {
        None => None,
        Some(Ok(beat)) => Some(beat),
        Some(Err(e)) => return e,
    };
    // Zeroed once: a request reads only its first `len` bytes, and both
    // paths fill all `len` bytes, so no byte of an earlier client reaches
    // the next request.
    let mut buffer = [0; MESSAGE_MAX];
    // The reply the last request left to go with the next receive.
    #[cfg_attr(feature = "step-stats", allow(unused_mut, unused_variables))]
    let mut owed = Owed::new(S::OWES_REPLY);
    loop {
        if let Some(beat) = &mut beat {
            beat.turn();
        }
        #[cfg(feature = "step-stats")]
        let (began, incoming) = sys::receive_measured_lent(channel);
        #[cfg(not(feature = "step-stats"))]
        let incoming = owed.send_and_receive(channel);
        steps::restart();
        #[cfg(feature = "step-stats")]
        service.measured_begin();
        let notice = match incoming {
            Err(e) => return e,
            Ok((
                Received::Message {
                    label,
                    len,
                    handles,
                    token,
                    words,
                },
                level,
            )) => {
                let len = len.min(MESSAGE_MAX);
                let bytes = &mut buffer[..len];
                if len <= INLINE_MAX {
                    bytes.copy_from_slice(&abi::inline_bytes(&words)[..len]);
                } else {
                    msgbuf::read(0, bytes);
                }
                let kind = steps::kind_of(bytes);
                #[cfg(feature = "rate-stats")]
                rates::request();
                service.before_request();
                #[cfg(not(feature = "step-stats"))]
                let began = steps::begin();
                #[cfg(feature = "step-stats")]
                {
                    let sample = sample::finish_after(
                        || {
                            // With the feature the step sends its reply.
                            request(
                                service,
                                table,
                                config.issued,
                                label,
                                bytes,
                                handles,
                                token,
                                level,
                                &mut owed,
                            );
                        },
                        || steps::end(began, kind),
                    );
                    service.measured_step(sample, table);
                }
                #[cfg(not(feature = "step-stats"))]
                {
                    request(
                        service,
                        table,
                        config.issued,
                        label,
                        bytes,
                        handles,
                        token,
                        level,
                        &mut owed,
                    );
                    steps::end(began, kind);
                }
                service.between_requests();
                continue;
            }
            Ok((
                Received::Notification {
                    source,
                    label,
                    bits,
                    count,
                },
                level,
            )) => Notice {
                source,
                label,
                bits,
                count,
                level,
            },
        };
        #[cfg(not(feature = "step-stats"))]
        let began = steps::begin();
        let dispatch = || {
            match (notice.source, notice.label, &mut beat) {
                (Source::Timer, 0, Some(beat)) => beat.expired(),
                // Init's stop notice: its label is one only init's copy of the
                // channel carries (NOTIFY is held by init and the service).
                // Whatever the bits: a CLIENT_GONE of the copy that comes by itself
                // is swallowed, since it names no session (`place` and `closed`
                // of a service would take the label for a client's).
                (Source::Session, proto_init::STOP_NOTICE, _) => {
                    match on_stop_notice(notice.bits, beat.is_some()) {
                        OnStopNotice::Stop => {
                            steps::stopping();
                            service.stop()
                        }
                        OnStopNotice::Probe => {
                            if let Some(beat) = &beat {
                                beat.probe();
                            }
                        }
                        OnStopNotice::Nothing => {}
                    }
                }
                (Source::Session, label, _) if notice.bits & CLIENT_GONE != 0 => {
                    steps::gone();
                    let bits = notice.bits & !CLIENT_GONE;
                    if bits != 0 {
                        service.notification(Notice { bits, ..notice });
                    }
                    let placed = service.place(label);
                    let found = match placed {
                        Some(i) => table
                            .get_mut(i)
                            .filter(|s| s.as_ref().is_none_or(|s| s.label == label)),
                        None => table
                            .iter_mut()
                            .skip(S::PLACED)
                            .find(|s| s.as_ref().is_some_and(|s| s.label == label)),
                    };
                    if let Some(slot) = found {
                        if placed.is_some() && slot.is_none() {
                            *slot = Some(Session::new(label, S::Data::default(), config.issued));
                        }
                        depart_session(service, slot);
                    }
                    service.closed(label);
                }
                _ => service.notification(notice),
            }
            service.maintenance(table, notice);
        };
        #[cfg(feature = "step-stats")]
        {
            let sample = sample::finish_after(dispatch, || steps::end(began, steps::NOTICE));
            service.measured_step(sample, table);
        }
        #[cfg(not(feature = "step-stats"))]
        {
            let mut dispatch = dispatch;
            dispatch();
            steps::end(began, steps::NOTICE);
        }
        service.between_notifications(notice);
    }
}

/// What the loop does with a notification on init's label (`proto_init::STOP_NOTICE`).
#[derive(Debug, PartialEq, Eq)]
enum OnStopNotice {
    Stop,
    /// The nudge of a suspect service: one line of its heartbeat.
    Probe,
    Nothing,
}

/// A stop asked wins over a nudge; a nudge of a service that has no heartbeat, or that
/// came with nothing else but CLIENT_GONE, changes nothing.
fn on_stop_notice(bits: u64, has_heartbeat: bool) -> OnStopNotice {
    if proto_init::wants_stop(bits) {
        OnStopNotice::Stop
    } else if has_heartbeat && proto_init::wants_probe(bits) {
        OnStopNotice::Probe
    } else {
        OnStopNotice::Nothing
    }
}

/// The longest step of the loop (feature `step-stats`, which only the
/// images of measurements and tests turn on): the ticks from the return of
/// the Receive SVC to the handler's end and its reply, including register
/// decode, message copying, header and session lookup, less the time the
/// step waited in `sys::send` for the answer of another service (its own
/// part). Kernel receive and idle before its return are outside the
/// interval. For each method of the protocol and for notifications. A new
/// longest own part of a kind goes to the console as a line
/// `service step: T kind K N ticks detail D` after the step, so that the
/// print does not count in it (`report_steps` turns it on and gives the tag
/// T); K is the method, or `NOTICE` (`OWN` for a notification `step_own`
/// marked, `GONE` for the departure of a session). A new longest wait of a
/// kind goes out as `service wait: T kind K W ticks of A`, W the wait and A
/// the whole step in which it happened. The HEARTBEAT of a service splits
/// its wait in two at the counter init answers with: the first part is that
/// wait, and the longest of the second, the preemption of the service by the
/// levels above it after the answer, goes out as `service preempt: T kind K
/// P ticks of A`.
#[cfg(feature = "step-stats")]
mod steps {
    use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

    /// The loops of a process that count their steps at once (a service with an instance in each
    /// of several threads): each has a place of its own for what a step in progress holds.
    const LOOPS: usize = 8;

    /// What a step in progress holds, for one loop (the thread that runs it is told by the
    /// address of its message buffer, `msgbuf::address`, which is the thread's alone).
    struct Slot {
        /// The message buffer of the thread that leads the step in progress (0 for a free
        /// place): only its sends count as the step's waits. The other threads of a service
        /// (the adoption thread of the process service, the supply thread of the entropy
        /// service, the loops of the other instances) send from their own loops, and their
        /// waits are the preemption of the step, which stays in its own part.
        leader: AtomicUsize,
        /// Whether the step in progress counts as `OWN`.
        owned: AtomicBool,
        /// Whether the step in progress is the departure of a session.
        departed: AtomicBool,
        /// The ticks the step in progress has waited in `sys::send`.
        waited: AtomicU64,
        /// The ticks the step in progress has waited, after the answer of init to its
        /// HEARTBEAT came, for the levels above the service to let it run.
        preempted: AtomicU64,
        /// The handle of the loop's own thread (made at the first step) and the CPU ticks it
        /// had run when the step in progress began.
        own: AtomicU64,
        ran_begin: AtomicU64,
        /// Whether the read at the start of the step in progress failed.
        begin_lost: AtomicBool,
        /// The count of preemptions of the loop's thread when the step in progress began.
        preempt_begin: AtomicU64,
        /// A number the handler of the step gives (`super::step_detail`), for the line a new
        /// longest prints.
        detail: AtomicU64,
        /// The handle of the budget of the loop's thread (`super::step_budget`; 0 for none),
        /// and its overruns and whether it was gone at the last reading.
        budget: AtomicU64,
        overruns: AtomicU64,
        gone: AtomicBool,
    }

    static SLOTS: [Slot; LOOPS] = [const {
        Slot {
            leader: AtomicUsize::new(0),
            owned: AtomicBool::new(false),
            departed: AtomicBool::new(false),
            waited: AtomicU64::new(0),
            preempted: AtomicU64::new(0),
            own: AtomicU64::new(0),
            ran_begin: AtomicU64::new(0),
            begin_lost: AtomicBool::new(false),
            preempt_begin: AtomicU64::new(0),
            detail: AtomicU64::new(0),
            budget: AtomicU64::new(0),
            overruns: AtomicU64::new(0),
            gone: AtomicBool::new(false),
        }
    }; LOOPS];

    /// The place of the loop this thread runs, if it has one.
    fn mine() -> Option<&'static Slot> {
        let me = crate::msgbuf::address();
        SLOTS
            .iter()
            .find(|s| s.leader.load(Ordering::Relaxed) == me)
    }

    /// The place of this thread's loop, taking a free one at its first step.
    fn claim() -> Option<&'static Slot> {
        mine().or_else(|| {
            let me = crate::msgbuf::address();
            SLOTS.iter().find(|s| {
                s.leader
                    .compare_exchange(0, me, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
            })
        })
    }

    /// The kinds: methods below this number, and the notifications.
    pub const NOTICE: usize = 64;
    /// The notifications a service counts apart (`super::step_own`).
    pub const OWN: usize = NOTICE + 1;
    /// The notifications of a departed session (CLIENT_GONE).
    pub const GONE: usize = OWN + 1;
    const KINDS: usize = GONE + 1;
    static BEATS: AtomicU64 = AtomicU64::new(0);
    static PREEMPTS: [AtomicU64; KINDS] = [const { AtomicU64::new(0) }; KINDS];
    static WAITS: [AtomicU64; KINDS] = [const { AtomicU64::new(0) }; KINDS];
    /// The longest raw step of each pair (kind, preemptions): 152 bytes a kind, 10 184 for the
    /// 67 kinds, and 536 more for `KIND_LONGEST`, in `.bss` of the images with this feature only. The table at the end of a run
    /// tells them (`print_table_line`).
    static LONGEST: super::pairs::Pairs<KINDS> = super::pairs::Pairs::new();
    /// The longest raw step of each kind, whose growth prints the line of a new longest during
    /// the run, as it always did: the console is slow and a probe that reads it is sensitive to
    /// its volume.
    static KIND_LONGEST: [AtomicU64; KINDS] = [const { AtomicU64::new(0) }; KINDS];
    /// The first count of steps from which the table of the longest steps goes out again at each
    /// power of two of the steps done (`table_steps`; 0 while it is off), and the steps done.
    static TABLE_FROM: AtomicU64 = AtomicU64::new(0);
    static DONE: AtomicU64 = AtomicU64::new(0);
    /// The starts and ends of the steps of every loop of the process.
    static LOOP_EVENTS: AtomicU64 = AtomicU64::new(0);

    pub fn loop_events() -> u64 {
        LOOP_EVENTS.load(Ordering::Relaxed)
    }
    /// The place the table in progress goes on from, over the pairs of all kinds (`TABLE_END` when
    /// no table is in progress).
    static CURSOR: AtomicUsize = AtomicUsize::new(TABLE_END);
    const TABLE_END: usize = KINDS * super::pairs::PAIRS;
    /// The widest gap, over a run, between the clock and the CPU time of a
    /// step less its waits: what ran in the middle (higher levels, the
    /// kernel's cleaning) and the step is not charged with.
    static GAP: AtomicU64 = AtomicU64::new(0);
    /// The same over the steps in which the budget of the loop's thread ran out.
    static GAP_SPENT: AtomicU64 = AtomicU64::new(0);

    /// Reads the budget of `slot`: whether it ran out since the reading before, or was gone at
    /// that reading. False with no budget.
    fn spent(slot: &Slot) -> bool {
        let raw = slot.budget.load(Ordering::Relaxed);
        if raw == 0 {
            return false;
        }
        let budget = crate::handle::Handle::<crate::handle::Budget>::borrowed(abi::Handle(raw));
        let Ok(info) = crate::sys::budget_info(&budget) else {
            return false;
        };
        let before = slot.overruns.swap(info.overruns, Ordering::Relaxed);
        let was_gone = slot
            .gone
            .swap(info.state == abi::BUDGET_GONE, Ordering::Relaxed);
        was_gone || info.overruns != before
    }

    pub fn budget(budget: Option<crate::handle::Handle<crate::handle::Budget>>) {
        let (Some(budget), Some(slot)) = (budget, claim()) else {
            return;
        };
        slot.budget.store(budget.into_raw().0, Ordering::Relaxed);
        spent(slot);
    }
    static FULL: [AtomicU64; KINDS] = [const { AtomicU64::new(0) }; KINDS];
    /// The same for the steps of detail 16 (the terminal's Watch).
    static FULL_16: [AtomicU64; KINDS] = [const { AtomicU64::new(0) }; KINDS];
    static QUIET: AtomicBool = AtomicBool::new(false);
    /// The tag a new longest prints with: the service that asked (0: none).
    static REPORT: AtomicU8 = AtomicU8::new(0);

    pub fn report(tag: u8) {
        REPORT.store(tag, Ordering::Relaxed);
    }

    /// The function that runs after each step (`super::step_after`), as a
    /// pointer, 0 for none.
    static AFTER: AtomicUsize = AtomicUsize::new(0);

    pub fn after(f: fn()) {
        AFTER.store(f as usize, Ordering::Relaxed);
    }

    /// Runs the function of `after`, if one was given, once the step's
    /// sample is taken: whatever it prints is no part of the step.
    fn run_after() {
        let f = AFTER.load(Ordering::Relaxed);
        if f != 0 {
            // SAFETY: the value came from a `fn()` in `after`.
            let f: fn() = unsafe { core::mem::transmute::<usize, fn()>(f) };
            f();
        }
    }

    pub fn table(from: u64) {
        TABLE_FROM.store(from.max(1), Ordering::Relaxed);
    }

    /// The stop notice came: the service ends within the step, so the changed pairs go out now.
    pub fn stopping() {
        let tag = REPORT.load(Ordering::Relaxed);
        if tag != 0 && !QUIET.load(Ordering::Relaxed) {
            flush_changed(tag);
        }
    }

    /// The `service table:` lines of the pairs that changed since the last table: as many lines
    /// as pairs changed, none when none did. Told once, at an ordered stop (`stopping`).
    fn flush_changed(tag: u8) {
        let mut at = 0;
        while let Some((kind, longest, next)) = LONGEST.next_changed(at) {
            at = next;
            let (took, detail, preempts) = (longest.ticks, longest.detail, longest.preempts);
            crate::println!(
                "service table: {tag} kind {kind} {took} ticks detail {detail} preempts {preempts}"
            );
        }
    }

    /// The line of the next non-empty pair of the table, from the place `CURSOR` is at: `service
    /// table: T kind K N ticks detail D preempts P`, the longest step of that kind and count of
    /// preemptions seen. The lines of a new
    /// longest are told once and the kernel log, which is bounded, loses records of a burst, so a
    /// reader that needs every kind takes them from the table, told after the burst. The table
    /// goes out one line after each step that follows (`end`), as the line of a new longest does:
    /// a caller whose request arrives while the service prints waits behind one line at most,
    /// where the 15 to 35 lines of a whole table would hold it for some 90,000 ticks.
    fn print_table_line(tag: u8) {
        let from = CURSOR.load(Ordering::Relaxed);
        let Some((kind, longest, next)) = LONGEST.next(from) else {
            CURSOR.store(TABLE_END, Ordering::Relaxed);
            return;
        };
        CURSOR.store(next, Ordering::Relaxed);
        let (took, detail, preempts) = (longest.ticks, longest.detail, longest.preempts);
        crate::println!(
            "service table: {tag} kind {kind} {took} ticks detail {detail} preempts {preempts}"
        );
    }

    /// The CPU ticks the loop's thread has run (object_info THREAD_STATE x5), the time of its own
    /// stints, which a thread of a higher level that runs in the middle of a step does not
    /// lengthen, as the clock does, and the count of preemptions (x7), from one call (the count
    /// wraps at 2^16, so differences are taken modulo 2^16). None when the thread has no
    /// handle to itself or the call failed: the step is then invalid, and there is no fallback
    /// to the clock.
    fn own_state(slot: &Slot) -> Option<(u64, u64)> {
        let own = own_thread(slot)?;
        crate::sys::thread_ran_preempts(&own).ok()
    }

    fn own_thread(
        slot: &Slot,
    ) -> Option<core::mem::ManuallyDrop<crate::handle::Handle<crate::handle::Thread>>> {
        let mut handle = slot.own.load(Ordering::Relaxed);
        if handle == 0 {
            match crate::sys::self_thread() {
                Ok(own) => {
                    handle = own.into_raw().0;
                    slot.own.store(handle, Ordering::Relaxed);
                }
                Err(_) => return None,
            }
        }
        Some(crate::handle::Handle::<crate::handle::Thread>::borrowed(
            crate::abi::Handle(handle),
        ))
    }

    pub fn quiet() {
        QUIET.store(true, Ordering::Relaxed);
    }
    pub fn maximum(kind: usize) -> Option<(u64, u64)> {
        LONGEST.maximum(kind)
    }

    /// The longest step of `kind` whose detail was `detail` (32 or 16).
    pub fn full(kind: usize, detail: u64) -> Option<(u64, u64)> {
        let table = if detail == 16 { &FULL_16 } else { &FULL };
        Some((table.get(kind)?.load(Ordering::Relaxed), detail))
    }

    pub fn detail(value: u64) {
        if let Some(slot) = mine() {
            slot.detail.store(value, Ordering::Relaxed);
        }
    }

    /// The kind of a request: its method, or the last place for a request
    /// whose header is short or whose method is past the table.
    pub fn kind_of(bytes: &[u8]) -> usize {
        match super::Header::read(&mut super::Reader::new(bytes)) {
            Ok(header) if (header.method as usize) < NOTICE => header.method as usize,
            _ => NOTICE - 1,
        }
    }

    pub fn own() {
        if let Some(slot) = mine() {
            slot.owned.store(true, Ordering::Relaxed);
        }
    }

    /// Starts the count of a step: what an earlier send of the loop
    /// (between steps) waited does not belong to it.
    pub fn restart() {
        LOOP_EVENTS.fetch_add(1, Ordering::Relaxed);
        let Some(slot) = claim() else { return };
        let (ran, preempts) = match own_state(slot) {
            Some(state) => {
                slot.begin_lost.store(false, Ordering::Relaxed);
                state
            }
            None => {
                slot.begin_lost.store(true, Ordering::Relaxed);
                (0, 0)
            }
        };
        slot.ran_begin.store(ran, Ordering::Relaxed);
        slot.preempt_begin.store(preempts, Ordering::Relaxed);
        slot.waited.store(0, Ordering::Relaxed);
        slot.preempted.store(0, Ordering::Relaxed);
        slot.departed.store(false, Ordering::Relaxed);
    }

    pub fn gone() {
        if let Some(slot) = mine() {
            slot.departed.store(true, Ordering::Relaxed);
        }
    }

    pub fn waited(ticks: u64) {
        if let Some(slot) = mine() {
            slot.waited.fetch_add(ticks, Ordering::Relaxed);
        }
    }

    /// A reply of init with a counter inside the span of its send was
    /// divided: the count goes out as `service beats: T N` at each power of
    /// two, for `xtask` to see that the division works in every service.
    pub fn divided() {
        let n = BEATS.fetch_add(1, Ordering::Relaxed) + 1;
        let tag = REPORT.load(Ordering::Relaxed);
        if n.is_power_of_two() && tag != 0 && !QUIET.load(Ordering::Relaxed) {
            crate::println!("service beats: {tag} {n}");
        }
    }

    pub fn preempted(ticks: u64) {
        if let Some(slot) = mine() {
            slot.preempted.fetch_add(ticks, Ordering::Relaxed);
        }
    }

    pub fn end(began: u64, kind: usize) -> super::StepSample {
        LOOP_EVENTS.fetch_add(1, Ordering::Relaxed);
        let whole = super::time::now().saturating_sub(began);
        let Some(slot) = mine() else {
            // A loop that never restarted (no place was free): no accounting for it.
            return super::StepSample::measured(kind, 0, whole, 0).cpu(None);
        };
        let counted = slot.waited.swap(0, Ordering::Relaxed);
        let preempted = slot.preempted.swap(0, Ordering::Relaxed);

        let kind = if slot.owned.swap(false, Ordering::Relaxed) {
            OWN
        } else if slot.departed.swap(false, Ordering::Relaxed) {
            GONE
        } else {
            kind
        };
        let detail = slot.detail.swap(0, Ordering::Relaxed);
        // The step's own part is the CPU time of the loop's thread: neither
        // the wait for another service nor a thread of a higher level that
        // ran in the middle belongs to it (spec 2, 2: the levels of the
        // services are above those of the processes they serve).
        // A read that failed at the start or the end, or one that went backwards, loses the
        // step's CPU time: the step is invalid and says so (`service step cpu lost`).
        let begin = slot.ran_begin.load(Ordering::Relaxed);
        let cpu = match own_state(slot) {
            Some((ran_now, preempts_now))
                if !slot.begin_lost.load(Ordering::Relaxed) && ran_now >= begin =>
            {
                let n =
                    preempts_now.wrapping_sub(slot.preempt_begin.load(Ordering::Relaxed)) & 0xFFFF;
                Some((ran_now - begin, n))
            }
            _ => None,
        };
        let (ran, n_preempt) = cpu.unwrap_or((0, 0));
        let sample =
            super::StepSample::measured(kind, detail, whole, counted).cpu(cpu.map(|(ran, _)| ran));
        let spent = spent(slot);
        let (waited, took, wall) = (sample.waited, sample.took, sample.wall);
        if detail == 32 {
            FULL[kind].fetch_max(took, Ordering::Relaxed);
        } else if detail == 16 {
            FULL_16[kind].fetch_max(took, Ordering::Relaxed);
        }
        let tag = REPORT.load(Ordering::Relaxed);
        let printing = tag != 0 && !QUIET.load(Ordering::Relaxed);
        if cpu.is_none() && printing {
            crate::println!("service step cpu lost: {tag} kind {kind}");
        }
        if counted > whole {
            // The sends of the leading thread cannot add up to more than
            // the step: the accounting is lost, and `xtask` fails the run.
            crate::println!("service wait cut: {tag} kind {kind} {counted} ticks of {whole}");
        }
        // A line prints when the raw time of the kind grows, as it always did, and carries the
        // preemptions of that step. The pairs (kind, preemptions) are kept apart from it
        // (`pairs`) and go out in the table: the greatest raw time of a pair is also its greatest
        // time less the charge of its preemptions at any charge, so a reader of the table has the
        // exact longest of a kind without the service knowing the charge. The bookkeeping runs
        // here, after the sample is taken and the interval of the step is closed, so that no step
        // of the loop pays for it.
        LONGEST.record(kind, took, detail, n_preempt);
        if took > KIND_LONGEST[kind].fetch_max(took, Ordering::Relaxed) && printing {
            // The detail and the count are left out when they are 0 (most steps): a reader
            // takes a missing word as 0, and the console, which is slow, has less to write.
            // The console sends a line of up to 64 bytes (the newline included) as one piece
            // (`console`), and the kernel owning the console writes pieces as they come, so a
            // line within one piece cannot be cut by the line of another writer. With a tag of
            // 2 digits, a kind of 2 and a time of 6 digits the line is 37 bytes up to `ticks`;
            // ` preempts 1` makes 48 and ` wall 123456` 60 (61 with the newline), within the
            // piece. A detail above 0 adds 10 bytes (` detail 64`): 58 without a wall and 70
            // with one, so only a step that has both a detail and a wall can span two pieces,
            // and the readers of a console take a marker inside a line for that case.
            let d = crate::service::StepDetail(detail);
            if wall > took {
                // The step's whole time less its waits, when the thread's CPU time is the
                // shorter of the two: the line shows both.
                crate::println!(
                    "service step: {tag} kind {kind} {took} ticks{d} preempts {n_preempt} wall {wall}"
                );
            } else if n_preempt == 0 {
                crate::println!("service step: {tag} kind {kind} {took} ticks{d}");
            } else {
                crate::println!(
                    "service step: {tag} kind {kind} {took} ticks{d} preempts {n_preempt}"
                );
            }
        }
        // The table goes out after the reply and after the sample is taken, as the line of a new
        // longest does, one line in each step from the one that reaches a power of two on, so
        // that no request waits behind more than one line (`print_table_line`).
        let from = TABLE_FROM.load(Ordering::Relaxed);
        if printing && from != 0 {
            let done = DONE.fetch_add(1, Ordering::Relaxed) + 1;
            if done >= from && done.is_power_of_two() {
                CURSOR.store(0, Ordering::Relaxed);
                LONGEST.clear_changed();
            }
            if CURSOR.load(Ordering::Relaxed) < TABLE_END {
                print_table_line(tag);
            }
        }
        let gap = whole.saturating_sub(counted).saturating_sub(ran);
        let (widest, name) = if spent {
            (&GAP_SPENT, "gap spent")
        } else {
            (&GAP, "gap")
        };
        if cpu.is_some() && gap > widest.fetch_max(gap, Ordering::Relaxed) && printing {
            crate::println!("service {name}: {tag} kind {kind} {gap} ticks of {whole}");
        }
        if waited > WAITS[kind].fetch_max(waited, Ordering::Relaxed) && printing {
            crate::println!("service wait: {tag} kind {kind} {waited} ticks of {whole}");
        }
        if preempted > PREEMPTS[kind].fetch_max(preempted, Ordering::Relaxed) && printing {
            crate::println!("service preempt: {tag} kind {kind} {preempted} ticks of {whole}");
        }
        run_after();
        sample
    }
}

#[cfg(not(feature = "step-stats"))]
mod steps {
    pub const NOTICE: usize = 0;
    pub fn kind_of(_: &[u8]) -> usize {
        0
    }
    pub fn begin() -> u64 {
        0
    }
    pub fn end(_: u64, _: usize) {}
    pub fn restart() {}
    pub fn gone() {}
    pub fn detail(_: u64) {}
    pub fn own() {}
    pub fn report(_: u8) {}
    /// Drops the handle: nothing reads the budget.
    pub fn budget(_: Option<crate::handle::Handle<crate::handle::Budget>>) {}
    pub fn after(_: fn()) {}
    pub fn table(_: u64) {}
    pub fn stopping() {}
    pub fn loop_events() -> u64 {
        0
    }
}

/// Takes the budget of the calling loop's thread, as `rt::budget::bind` returns it, before the
/// loop's first step. Under `step-stats` each step then reads it once, after its sample is taken,
/// and the gap of a step in which it ran out goes out apart (`service gap spent:`). Without the
/// feature the handle is dropped here and no step makes the call.
pub fn step_budget(budget: Option<crate::handle::Handle<crate::handle::Budget>>) {
    steps::budget(budget);
}

/// Makes the loop of this service print each new longest step (feature
/// `step-stats`; nothing without it): the images with several services
/// that count their steps get the lines of the one that asked.
pub fn report_steps(tag: u8) {
    steps::report(tag);
}

/// Gives a function that the loop runs after each step, once the step's
/// sample is taken, so that what it prints is no part of the step (feature
/// `step-stats`; nothing without it). A service that measures what its
/// steps do inside them (the compositor's cost of each kind of layer)
/// tells the numbers from here.
pub fn step_after(f: fn()) {
    steps::after(f);
}

/// Makes the loop of this service tell the table of its longest steps again, one line of
/// `service table: T kind K N ticks detail D preempts P` for each pair of kind and preemptions that
/// no other pair beats (`pairs`), from each power of two of
/// the steps it did from 128 on, one line after each of the steps that follow (feature
/// `step-stats`; nothing without it). The line of a new longest of `report_steps` goes out once,
/// in the burst at the start of a run, where the bounded kernel log loses records; the table
/// comes after it. One line a step keeps the wait of a caller behind the print to one line.
pub fn table_steps() {
    steps::table(128);
}

/// `table_steps` with the first count of steps that tells the table given: for a service that
/// does few steps in the run of its probe (the first count is a power of two, or the next one
/// after it is taken).
pub fn table_steps_from(first: u64) {
    steps::table(first);
}

/// Records complete steps without printing between requests. Measurement
/// images read the bounded maxima after their workload, with the same clocks.
#[cfg(feature = "step-stats")]
pub fn quiet_steps() {
    steps::quiet();
}

/// One measurement maximum and its own detail, including notification kinds.
#[cfg(feature = "step-stats")]
pub fn step_maximum(kind: usize) -> Option<(u64, u64)> {
    steps::maximum(kind)
}

/// Measurement-only request: kind u32, optional detail u64 (32), then maximum.
#[cfg(feature = "step-stats")]
pub fn step_snapshot(r: &mut Request<'_>) -> Answer {
    let mut body = r.body();
    let kind = match body.u32() {
        Ok(kind) if r.handles.is_empty() => kind as usize,
        _ => return Answer::Status(Status::BadSize),
    };
    let maximum = if body.left() == 0 {
        step_maximum(kind)
    } else {
        match body.u64() {
            Ok(detail @ (16 | 32)) => steps::full(kind, detail),
            _ => None,
        }
    };
    let Some((ticks, detail)) = maximum.filter(|_| body.finish().is_ok()) else {
        return Answer::Status(Status::BadSize);
    };
    if r.reply()
        .u32(0)
        .and_then(|()| r.reply().u64(ticks))
        .and_then(|()| r.reply().u64(detail))
        .is_err()
    {
        return Answer::Status(Status::BadSize);
    }
    Answer::Reply(Outgoing::new())
}

/// Adds the ticks a send waited to the step in progress (feature
/// `step-stats`; `sys::send_with` calls it): the step's own part leaves them
/// out.
#[cfg(feature = "step-stats")]
pub(crate) fn waited(ticks: u64) {
    steps::waited(ticks);
}

/// Adds the ticks a HEARTBEAT waited after init answered it, for the levels
/// above the service to let it run, to the step in progress (feature
/// `step-stats`; `sys::send_beat` calls it): neither the step's own part nor
/// its wait for init holds them. The line `service preempt` shows the
/// longest of a kind, for the term I of the service's response time.
#[cfg(feature = "step-stats")]
pub(crate) fn preempted(ticks: u64) {
    steps::preempted(ticks);
}

/// Counts a HEARTBEAT whose reply carried a counter inside the span of the
/// send (feature `step-stats`; `sys::send_beat` calls it).
#[cfg(feature = "step-stats")]
pub(crate) fn divided() {
    steps::divided();
}

/// How many times a step of a loop of this process began or ended (feature `step-stats`; 0
/// without it): a measure that sees the same number before and after has run with no step of
/// the loop starting or ending in between.
pub fn loop_events() -> u64 {
    steps::loop_events()
}

/// Counts the notification step in progress apart from the others (feature
/// `step-stats`; nothing without it): a service's own work in steps, which
/// its own wake-ups start, is measured on its own, and the heartbeats and
/// the departures of sessions that come when the processes of higher levels
/// happen to run are not mixed into it.
pub fn step_own() {
    steps::own();
}

/// Tells the line of the longest step a number of this step, such as the
/// entries a handler took off a channel (feature `step-stats`; nothing
/// without it).
pub fn step_detail(value: u64) {
    steps::detail(value);
}

/// The reply the last request left to go with the next receive
/// (`Token::reply_receive_handles`): its token, its bytes (up to MESSAGE_MAX)
/// and its handles. The loop owns one slot and each request fills it, so no
/// reply is copied again on its way.
/// ` detail D` of a step line when D is above 0; nothing when it is 0.
#[cfg(feature = "step-stats")]
pub(crate) struct StepDetail(pub(crate) u64);

#[cfg(feature = "step-stats")]
impl core::fmt::Display for StepDetail {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0 == 0 {
            Ok(())
        } else {
            write!(f, " detail {}", self.0)
        }
    }
}

struct Owed {
    /// Whether a reply waits for the next receive (`Service::OWES_REPLY`).
    #[cfg_attr(feature = "step-stats", allow(dead_code))]
    keep: bool,
    token: Option<Token>,
    len: usize,
    bytes: [u8; MESSAGE_MAX],
    handles: Outgoing,
}

#[cfg_attr(feature = "step-stats", allow(dead_code))]
impl Owed {
    const fn new(keep: bool) -> Owed {
        Owed {
            keep,
            token: None,
            len: 0,
            bytes: [0; MESSAGE_MAX],
            handles: Outgoing::new(),
        }
    }

    /// The reply and the next receive on `channel` in one entry into the
    /// kernel, or the plain receive when no reply is owed. A reply the
    /// kernel refused for its bytes or its handles (an error other than
    /// PEER_CLOSED, which the receive after it reports itself) gets the
    /// client the error as its status, as `reply` does, and the receive
    /// follows, so a reply with handles that fails never ends the loop.
    fn send_and_receive(&mut self, channel: &Handle<Channel>) -> Result<(Received, u8), Error> {
        let Some(token) = self.token.take() else {
            return sys::receive_lent(channel);
        };
        let again = token.again();
        let handles = core::mem::take(&mut self.handles);
        match token.reply_receive_handles_lent(channel, &self.bytes[..self.len], handles) {
            Err(e) if e != Error::PeerClosed => {
                // The token of a reply the kernel used up names no request now
                // and this returns BAD_STATE; of one it refused before it
                // reached the request, the client still waits for this.
                let _ = again.reply(&proto_wire::reply(Status::Kernel(e)));
                sys::receive_lent(channel)
            }
            received => received,
        }
    }
}

/// Hands the request in `bytes` of the client `label` to `service`, and
/// sends its answer. A request refused for its header makes no session. The
/// answer is not sent here: it waits in `owed` for the loop to send it with
/// its next receive (`owe`).
#[allow(clippy::too_many_arguments)]
fn request<S: Service<K>, const K: usize>(
    service: &mut S,
    table: &mut [Option<Session<S::Data, K>>],
    issued: u32,
    label: u64,
    bytes: &[u8],
    handles: Incoming,
    token: Token,
    level: u8,
    owed: &mut Owed,
) {
    let reply = Pending {
        label,
        token: Some(token),
    };
    // A service that kept the reply leaves nothing for the loop to do.
    let Some(token) = service
        .admit(label, bytes, reply)
        .and_then(|mut reply| reply.token.take())
    else {
        return;
    };
    let header = match Header::read(&mut Reader::new(bytes)) {
        Ok(header) if header.version != S::version_of(header.method) => Err(Status::BadVersion),
        Ok(header) if !S::METHODS.contains(&header.method) => Err(Status::UnknownMethod),
        other => other,
    };
    let place = service.place(label);
    let (header, s) =
        match header.map(|h| (h, session::<S, K>(service, table, label, place, issued))) {
            Ok((header, Some(s))) => (header, s),
            Ok((_, None)) => {
                let status = Status::Kernel(Error::LimitReached);
                return owe(token, &proto_wire::reply(status), Outgoing::new(), owed);
            }
            Err(status) => return owe(token, &proto_wire::reply(status), Outgoing::new(), owed),
        };
    let mut r = Request {
        label,
        header,
        bytes,
        handles,
        token: Some(token),
        reply: None,
        level,
    };
    let answer = service.request(s, &mut r);
    let Some(token) = r.token.take() else {
        return;
    };
    // The handles the request brought and the handler left close before the
    // reply goes, so that the thread has no work between the reply and its
    // next receive. A request that brought none (most of them) leaves `r` as it is.
    if !r.handles.is_empty() {
        drop(core::mem::replace(&mut r.handles, Incoming::none()));
    }
    // A reply the client could not take is no error of the service; one
    // the kernel refused for the service's own handles, the client gets
    // as its status.
    match answer {
        Answer::Status(status) => owe(token, &proto_wire::reply(status), Outgoing::new(), owed),
        Answer::Reply(handles) => {
            let bytes = r.reply.as_ref().map_or(&[][..], Writer::as_bytes);
            owe(token, bytes, handles, owed)
        }
        Answer::Deferred => owe(
            token,
            &proto_wire::reply(Status::Kernel(Error::BadState)),
            Outgoing::new(),
            owed,
        ),
    }
}

/// The reply `bytes` with `handles` to the request `token` names. It waits
/// for the next receive (the loop's `owed`, `Owed::send_and_receive`),
/// whatever its length (MESSAGE_MAX at most) and handles; with the feature
/// `step-stats`, which counts the reply in the step, and for a service that
/// says it owes none (`Service::OWES_REPLY`), it goes at once.
#[cfg_attr(feature = "step-stats", allow(unused_variables))]
fn owe(token: Token, bytes: &[u8], handles: Outgoing, owed: &mut Owed) {
    #[cfg(not(feature = "step-stats"))]
    // A reply over MESSAGE_MAX is no reply the kernel takes: it goes at once through the plain
    // path, which refuses it and gives the client the error as its status.
    if owed.keep && bytes.len() <= MESSAGE_MAX {
        let len = bytes.len();
        owed.bytes[..len].copy_from_slice(&bytes[..len]);
        owed.len = len;
        owed.handles = handles;
        owed.token = Some(token);
        return;
    }
    let _ = reply(token, bytes, handles);
}

/// End logical ownership without discarding retained physical cleanup debt.
fn depart_session<S: Service<K>, const K: usize>(
    service: &mut S,
    slot: &mut Option<Session<S::Data, K>>,
) {
    if let Some(s) = slot.as_mut() {
        service.gone(s);
    }
    if !slot.as_ref().is_some_and(|s| service.keep_departed(s)) {
        *slot = None;
    }
}

/// The session of `label`: at `place` when the service gives one
/// (Service::place), or else found from PLACED on; made in that place, or
/// in the first free one from PLACED on, when there is none; a session of
/// another label at the service's place ends first. None when the table
/// is full or the place lies past it. A label that is not `rooted` finds the
/// table full when `RESERVED` places or fewer are free.
fn session<'a, S: Service<K>, const K: usize>(
    service: &mut S,
    table: &'a mut [Option<Session<S::Data, K>>],
    label: u64,
    place: Option<usize>,
    issued: u32,
) -> Option<&'a mut Session<S::Data, K>> {
    let found = match place {
        Some(i) => {
            debug_assert!(i < S::PLACED, "a place past those Service::place gives");
            let s = table.get_mut(i)?;
            if s.as_ref().is_some_and(|s| s.label != label) {
                // A session of a label the service gave the place up for.
                depart_session(service, s);
                if s.is_some() {
                    return None;
                }
            }
            i
        }
        None => match table
            .iter()
            .enumerate()
            .skip(S::PLACED)
            .find(|(_, s)| s.as_ref().is_some_and(|s| s.label == label))
        {
            Some((i, _)) => i,
            None => {
                // The places at the end are the root's.
                let open = if S::RESERVED == 0 || service.rooted(label) {
                    table.len()
                } else {
                    table.len().saturating_sub(S::RESERVED)
                };
                table[..open]
                    .iter()
                    .enumerate()
                    .skip(S::PLACED)
                    .find(|(_, s)| s.is_none())?
                    .0
            }
        },
    };
    let slot = &mut table[found];
    if slot.is_none() {
        *slot = Some(Session::new(label, S::Data::default(), issued));
    }
    slot.as_mut()
}

/// Token::reply_handles; when the kernel refused the reply before it
/// reached the request (Refused::token), the client gets the error as its
/// status, so it never waits for good.
fn reply(token: Token, bytes: &[u8], handles: Outgoing) -> Result<(), Refused> {
    token.reply_handles(bytes, handles).map_err(|mut refused| {
        if let Some(token) = refused.token.take() {
            let _ = token.reply(&proto_wire::reply(Status::Kernel(refused.error)));
        }
        refused
    })
}

/// Three words of memory the test child of the heartbeat tests gives
/// (feature `armed-probe`), which the heartbeat fills: its t0, the deadline
/// its timer was armed for last, and how many times it armed it. A test
/// reads the deadline and compares it with the grid t0 + k * period.
#[cfg(feature = "armed-probe")]
pub static PROBE: core::sync::atomic::AtomicPtr<core::sync::atomic::AtomicU64> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

#[cfg(feature = "armed-probe")]
fn probe(t0: u64, deadline: u64) {
    use core::sync::atomic::Ordering::{Relaxed, Release};
    let words = PROBE.load(Relaxed);
    if !words.is_null() {
        // SAFETY: the test child set the pointer to three words of its
        // marks, which stay mapped for the life of the child.
        unsafe {
            (*words).store(t0, Relaxed);
            (*words.add(1)).store(deadline, Relaxed);
            (*words.add(2)).fetch_add(1, Release);
        }
    }
}

/// The heartbeat's timer and its deadlines, t0 + k * period, with the
/// counts of what went unexpectedly (`Tally`).
struct Beat<'a> {
    wire: Wire<'a>,
    tally: Tally,
}

/// The timer, the channel to init and the deadline of a heartbeat.
struct Wire<'a> {
    to: &'a Handle<Channel>,
    timer: Handle<Timer>,
    t0: u64,
    period: u64,
    priority: u8,
    deadline: u64,
    /// The instant of the last arming, in ns.
    armed_at: u64,
    /// No heartbeat has to name this thread to init any more, or ever.
    named: bool,
}

/// What the heartbeat's decision needs of the world, so that the decision
/// is a function a host test runs with a fake.
trait Beating {
    /// Whether the counter reached the deadline the timer was armed for.
    fn reached(&self) -> bool;
    /// HEARTBEAT to init: the error of the send, if it failed.
    fn send(&mut self) -> Result<(), Error>;
    /// The timer armed again for the deadline it has: a deadline already reached fires within
    /// the call itself.
    fn arm_again(&mut self) -> Result<(), Error>;
    /// The timer armed at the first deadline after now.
    fn arm_next(&mut self) -> Result<(), Error>;
}

/// What a heartbeat met: expiries judged stale, armings that failed and sends that
/// failed, counted, whether an arming waits for another try, and the totals
/// the probe line of init's nudge tells (`Probe`).
struct Tally {
    stale: u32,
    failed: u32,
    retry: bool,
    /// Every expiry of the timer the loop took, stale ones too.
    expiries: u32,
    /// The HEARTBEATs whose send returned, and those whose send failed, with the error of the last.
    sent: u32,
    send_errors: u32,
    last_send_error: Option<Error>,
    /// Whether the first failed send went to the console.
    send_told: bool,
    /// How the last arming ended.
    last_arm: Result<(), Error>,
}

impl Default for Tally {
    fn default() -> Tally {
        Tally {
            stale: 0,
            failed: 0,
            retry: false,
            expiries: 0,
            sent: 0,
            send_errors: 0,
            last_send_error: None,
            send_told: false,
            last_arm: Ok(()),
        }
    }
}

/// What a step of the heartbeat has to tell: the first of each unexpected
/// thing goes to the console once, and nothing in the normal case.
#[derive(Debug, PartialEq, Eq)]
enum Note {
    Nothing,
    FirstStale,
    FirstFailure(Error),
    /// The first HEARTBEAT whose send failed, which `Wire::send` used to drop unseen.
    FirstSendFailure(Error),
}

impl Tally {
    /// The outcome of an arming: a failure is counted and remembered for the
    /// next turn of the loop, a success clears the memory.
    fn armed(&mut self, outcome: Result<(), Error>) -> Note {
        self.last_arm = outcome;
        match outcome {
            Ok(()) => {
                self.retry = false;
                Note::Nothing
            }
            Err(e) => {
                self.failed = self.failed.saturating_add(1);
                self.retry = true;
                if self.failed == 1 {
                    Note::FirstFailure(e)
                } else {
                    Note::Nothing
                }
            }
        }
    }
}

impl Tally {
    /// The outcome of a send: counted as sent, or as failed with its error.
    fn sent_or_failed(&mut self, outcome: Result<(), Error>) {
        match outcome {
            Ok(()) => self.sent = self.sent.saturating_add(1),
            Err(e) => {
                self.send_errors = self.send_errors.saturating_add(1);
                self.last_send_error = Some(e);
            }
        }
    }

    /// The first failed send, once, for a step that has nothing else to tell.
    fn untold_send(&mut self) -> Note {
        match self.last_send_error {
            Some(e) if !self.send_told => {
                self.send_told = true;
                Note::FirstSendFailure(e)
            }
            _ => Note::Nothing,
        }
    }

    /// `armed`, and when that has nothing to tell, a failed send nobody told yet.
    fn armed_or_send(&mut self, outcome: Result<(), Error>) -> Note {
        match self.armed(outcome) {
            Note::Nothing => self.untold_send(),
            note => note,
        }
    }
}

/// An expiry of the timer: one before the deadline is stale (the timer's
/// slot kept it from an earlier deadline) and arms the timer again for the
/// same deadline, so that no sign of life is lost to it; else HEARTBEAT goes
/// and the timer is armed at the next deadline. Init answers HEARTBEAT at
/// once; what it answers changes nothing here.
fn expiry<W: Beating>(wire: &mut W, tally: &mut Tally) -> Note {
    tally.expiries = tally.expiries.saturating_add(1);
    if !wire.reached() {
        tally.stale = tally.stale.saturating_add(1);
        let outcome = wire.arm_again();
        let first = tally.stale == 1;
        return match (tally.armed(outcome), first) {
            (Note::Nothing, true) => Note::FirstStale,
            (note, _) => note,
        };
    }
    tally.sent_or_failed(wire.send());
    let outcome = wire.arm_next();
    tally.armed_or_send(outcome)
}

/// The HEARTBEAT at the start of the loop, counted like any send: a failed one is told once.
#[cfg(not(feature = "break-beat-at-start"))]
fn first_beat<W: Beating>(wire: &mut W, tally: &mut Tally) -> Note {
    tally.sent_or_failed(wire.send());
    tally.untold_send()
}

/// The planted fault of the probe `late-connect`: no HEARTBEAT at the start of the loop.
#[cfg(feature = "break-beat-at-start")]
fn first_beat<W: Beating>(_: &mut W, _: &mut Tally) -> Note {
    Note::Nothing
}

/// The turn of the loop: an arming that failed is tried again.
fn retry<W: Beating>(wire: &mut W, tally: &mut Tally) -> Note {
    if !tally.retry {
        return Note::Nothing;
    }
    let outcome = wire.arm_next();
    tally.armed_or_send(outcome)
}

/// Whether init answered the last HEARTBEAT of this process with status 0 (the first four bytes of
/// the reply, `proto_init::heartbeat_reply`). A send that failed, a refusal and a reply too short
/// are no answer. False until the first HEARTBEAT has gone.
static LAST_BEAT_ANSWERED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Whether the last HEARTBEAT of the process was answered by init with status 0. A service reads
/// it in `between_notifications`; a program that depends on init's judgement (the feed of the
/// hardware watchdog) acts on it alone.
pub fn last_beat_answered() -> bool {
    LAST_BEAT_ANSWERED.load(core::sync::atomic::Ordering::Acquire)
}

/// Whether the bytes of a reply to HEARTBEAT hold status 0.
fn answered_ok(reply: &[u8]) -> bool {
    reply
        .get(..4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .is_some_and(|b| u32::from_le_bytes(b) == 0)
}

/// The t0 of a heartbeat of `period` registered at `now`: now, or with
/// the feature beat-grid the start of the period `now` is in, so that the
/// services of one period send their HEARTBEATs at the same instants.
fn grid_start(now: u64, period: u64) -> u64 {
    match phase_ns(period) {
        // The probe of the worst phase (`beat-grid`) wants every service on one grid.
        Some(phase) if !cfg!(feature = "beat-grid") => phase_start(now, period, phase),
        _ => start_on(cfg!(feature = "beat-grid"), now, period),
    }
}

/// The phase of the first heartbeat init gave in the start data (`ServiceArgs::phase_us`), in
/// ns, and the period it stands in; a period of 0 is no phase.
static PHASE_NS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static PHASE_PERIOD_NS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Reads the period and the phase of the heartbeat from the arguments of the start (bytes 0..8 and
/// 20..24, `ServiceArgs::period_ns` and `phase_us`). Every program comes through here, also one
/// whose arguments have another form: its bytes count only for a heartbeat of the period they name.
pub(crate) fn set_phase(args: &[u8]) {
    let (period, phase) = phase_of(args).unwrap_or((0, 0));
    PHASE_NS.store(phase, core::sync::atomic::Ordering::Relaxed);
    PHASE_PERIOD_NS.store(period, core::sync::atomic::Ordering::Relaxed);
}

/// The period and the phase in ns that `args` hold, when they are long enough and the phase lies
/// in the period.
fn phase_of(args: &[u8]) -> Option<(u64, u64)> {
    let period = u64::from_le_bytes(args.get(..8)?.try_into().ok()?);
    let us = u32::from_le_bytes(args.get(20..24)?.try_into().ok()?);
    let phase = u64::from(us) * 1000;
    (phase < period).then_some((period, phase))
}

/// The phase of a heartbeat of `period`, when init gave one for this period.
fn phase_ns(period: u64) -> Option<u64> {
    let given = PHASE_PERIOD_NS.load(core::sync::atomic::Ordering::Relaxed);
    (period != 0 && given == period).then(|| PHASE_NS.load(core::sync::atomic::Ordering::Relaxed))
}

/// The t0 of a heartbeat of `period` with the phase `phase`: the start of the period `now` is in,
/// and the phase after it, on the grid of the clock itself. Every start of the record, a late one
/// and a restart included, finds the same instants of its period, and the deadlines t0 + k *
/// period of the heartbeat are never set from the instant of a start or of a late expiry.
fn phase_start(now: u64, period: u64, phase: u64) -> u64 {
    if period == 0 {
        return now;
    }
    now - now % period + phase % period
}

fn start_on(grid: bool, now: u64, period: u64) -> u64 {
    if grid && period != 0 {
        now - now % period
    } else {
        now
    }
}

impl<'a> Beat<'a> {
    /// The timer on `channel`, armed at t0 + period, t0 now.
    fn start(channel: &Handle<Channel>, h: Heartbeat<'a>) -> Result<Beat<'a>, Error> {
        if h.period_ns == 0 {
            return Err(Error::InvalidArgs);
        }
        let t0 = grid_start(time::ticks_to_ns(time::now()), h.period_ns);
        let timer = sys::timer_create(channel, h.priority)?;
        let mut wire = Wire {
            to: h.to,
            timer,
            t0,
            period: h.period_ns,
            priority: h.priority,
            deadline: t0,
            armed_at: 0,
            named: !NAME_BEATING_THREAD.load(core::sync::atomic::Ordering::Relaxed),
        };
        wire.arm()?;
        let mut beat = Beat {
            wire,
            tally: Tally::default(),
        };
        // The first sign of life goes now, before the loop's first receive: init's watchdog
        // counts from the service's REGISTER, and a service that took its time between
        // REGISTER and its loop (it waited for the CONNECT to another service) is alive from
        // this instant on.
        let note = first_beat(&mut beat.wire, &mut beat.tally);
        beat.say(note);
        Ok(beat)
    }

    /// An expiry of the timer (`expiry`).
    fn expired(&mut self) {
        let note = expiry(&mut self.wire, &mut self.tally);
        self.say(note);
    }

    /// The turn of the loop begins: an arming that failed is tried again.
    fn turn(&mut self) {
        let note = retry(&mut self.wire, &mut self.tally);
        self.say(note);
    }

    #[inline(never)]
    fn say(&self, note: Note) {
        let (period, priority) = (self.wire.period, self.wire.priority);
        match note {
            Note::Nothing => {}
            Note::FirstStale => crate::println!(
                "service heartbeat: a stale expiry, armed again (period {period} ns, priority {priority})"
            ),
            Note::FirstFailure(e) => crate::println!(
                "service heartbeat: arming failed with {e:?}, tried again (period {period} ns, priority {priority})"
            ),
            Note::FirstSendFailure(e) => crate::println!(
                "service heartbeat: send failed with {e:?} (period {period} ns, priority {priority})"
            ),
        }
    }

    /// Init's nudge of a suspect service (`proto_init::PROBE_BIT`): the line
    /// of what this heartbeat knows. No sign of life goes for it.
    ///
    /// A heartbeat whose first expiry is not yet due says nothing (`Probe::news`): init's watchdog
    /// counts a start from the start of the process, so a service that takes its time between
    /// REGISTER and its loop is a first miss for init in a normal boot. Out of line, so that
    /// the frame of the formatting stays out of the loop's own: a service on a small stack
    /// (pkgd's 32 KiB) has no room for it.
    #[inline(never)]
    fn probe(&self) {
        let line = self.probe_line();
        if line.news() {
            crate::println!("{line}");
        }
    }

    fn probe_line(&self) -> Probe {
        Probe {
            cpu: sys::cpu_info(0).ok().map(|i| i.current),
            now: time::ticks_to_ns(time::now()),
            deadline: self.wire.deadline,
            armed_at: self.wire.armed_at,
            last_arm: self.tally.last_arm,
            expiries: self.tally.expiries,
            sent: self.tally.sent,
            send_errors: self.tally.send_errors,
            last_send_error: self.tally.last_send_error,
            period: self.wire.period,
            priority: self.wire.priority,
        }
    }
}

/// What a heartbeat tells when init nudges the service: the CPU the service runs
/// on, its clock, the deadline its timer is armed for, the instant and the
/// outcome of the last arming, and the counts of the expiries taken, the
/// sends that returned and those that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Probe {
    cpu: Option<u64>,
    now: u64,
    deadline: u64,
    armed_at: u64,
    last_arm: Result<(), Error>,
    expiries: u32,
    sent: u32,
    send_errors: u32,
    last_send_error: Option<Error>,
    /// The period of the heartbeat and the level of the service, which name it as they name it on
    /// the other lines of the heartbeat.
    period: u64,
    priority: u8,
}

impl Probe {
    /// Whether the line tells anything: a heartbeat that has not had its first expiry and whose
    /// deadline is still ahead has nothing to tell yet, and its armed timer is no fault.
    fn news(&self) -> bool {
        self.expiries != 0
            || self.now >= self.deadline
            || self.last_arm.is_err()
            || self.send_errors != 0
    }
}

/// Nanoseconds as `S.mmm ms`.
struct Ms(u64);

impl core::fmt::Display for Ms {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{:03} ms", self.0 / 1_000_000, self.0 / 1000 % 1000)
    }
}

impl core::fmt::Display for Probe {
    /// `service heartbeat probe: cpu C, now N ms, deadline D ms, armed at A ms (Ok|E),
    /// expiries F, sent S, send errors X (last E|none) (period P ns, priority L)`
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("service heartbeat probe: cpu ")?;
        match self.cpu {
            Some(cpu) => write!(f, "{cpu}")?,
            None => f.write_str("?")?,
        }
        write!(
            f,
            ", now {}, deadline {}, armed at {} ",
            Ms(self.now),
            Ms(self.deadline),
            Ms(self.armed_at)
        )?;
        match self.last_arm {
            Ok(()) => f.write_str("(Ok)")?,
            Err(e) => write!(f, "({e:?})")?,
        }
        write!(
            f,
            ", expiries {}, sent {}, send errors {} (last ",
            self.expiries, self.sent, self.send_errors
        )?;
        match self.last_send_error {
            Some(e) => write!(f, "{e:?})")?,
            None => f.write_str("none)")?,
        }
        write!(
            f,
            " (period {} ns, priority {})",
            self.period, self.priority
        )
    }
}

impl Wire<'_> {
    /// Arms the timer at the first deadline after now: those that passed
    /// are not made up in a burst (spec 10, 13.4).
    fn arm(&mut self) -> Result<(), Error> {
        let now = time::ticks_to_ns(time::now());
        self.deadline = next_release(self.t0, self.period, now);
        self.armed_at = time::ticks_to_ns(time::now());
        let armed = sys::timer_set(&self.timer, self.deadline);
        #[cfg(feature = "armed-probe")]
        probe(self.t0, self.deadline);
        armed
    }
}

impl Beating for Wire<'_> {
    fn reached(&self) -> bool {
        time::reached(self.deadline)
    }

    fn send(&mut self) -> Result<(), Error> {
        // With `name_beating_thread`, a heartbeat brings a handle to the thread that sends it
        // until init has one, so that init's line of a silent service reads that thread.
        let me = (!self.named)
            .then(|| sys::self_thread_shared().ok())
            .flatten();
        let names = me.is_some();
        let outcome = sys::send_beat(self.to, &Method::Heartbeat.header().bytes(), me);
        let answered = outcome.as_ref().is_ok_and(|reply| {
            let mut buffer = [0; MESSAGE_MAX];
            answered_ok(reply.bytes(&mut buffer))
        });
        self.named |= names && answered;
        LAST_BEAT_ANSWERED.store(answered, core::sync::atomic::Ordering::Release);
        outcome.map(drop)
    }

    fn arm_again(&mut self) -> Result<(), Error> {
        self.armed_at = time::ticks_to_ns(time::now());
        sys::timer_set(&self.timer, self.deadline)
    }

    fn arm_next(&mut self) -> Result<(), Error> {
        self.arm()
    }
}

/// The windows and bindings init gave a service in the reply to its
/// REGISTER (spec 13.4), each under its name from init's table; those the
/// service does not take close with it.
pub struct Registered {
    names: [Option<Name>; START_NAMES],
    handles: Incoming,
}

impl Registered {
    /// The handle that came under `name`, when its object is of kind `K`:
    /// it leaves the reply. WrongKind leaves it there.
    pub fn take<K: Kind>(&mut self, name: &str) -> Result<Handle<K>, TakeError> {
        let i = self
            .names
            .iter()
            .position(|n| n.is_some_and(|n| n.as_bytes() == name.as_bytes()))
            .ok_or(TakeError::Missing)?;
        match self.handles.take(i) {
            Ok(h) => Ok(h),
            Err(Error::WrongType) => Err(TakeError::WrongKind),
            Err(_) => Err(TakeError::Missing),
        }
    }
}

/// REGISTER through `parent`, the service's connection to init
/// (Startup::parent), with a copy of `channel`, a handle with no label, of
/// SEND, NOTIFY, DUPLICATE and TRANSFER (spec 13.4): init keeps the copy,
/// gives copies of it with SEND and TRANSFER to the clients that connect
/// by the service's name, and answers with the windows and bindings of
/// the service. A service registers before it connects to other services.
/// The errors: the copy's handle_duplicate and send as the status, init's
/// refusal (BAD_STATE for a client or a second REGISTER, ACCESS_DENIED for
/// other rights), and BAD_SIZE for a reply out of the layout of
/// proto_init::RegisterReply.
pub fn register(parent: &Handle<Channel>, channel: &Handle<Channel>) -> Result<Registered, Status> {
    register_with(parent, channel, None)
}

/// `register` with a second channel, `bound`, a thread of the service waits
/// on: init binds the first interrupt line of the record through it (at the
/// record's ceiling), so that the interrupts come to that thread directly.
/// Only a record that declares it takes the second channel (init's
/// `table::LINE_THREAD`; ACCESS_DENIED otherwise). The copy has the rights of
/// the first.
pub fn register_with(
    parent: &Handle<Channel>,
    channel: &Handle<Channel>,
    bound: Option<&Handle<Channel>>,
) -> Result<Registered, Status> {
    let rights = Rights::SEND | Rights::NOTIFY | Rights::DUPLICATE | Rights::TRANSFER;
    let copy = sys::handle_duplicate(channel, rights)?;
    let request = Method::Register.header().bytes();
    let second = bound
        .map(|bound| sys::handle_duplicate(bound, rights))
        .transpose()?;
    let reply = match second {
        Some(second) => sys::send_handles(parent, &request, [copy.erase(), second.erase()]),
        None => sys::send_handles(parent, &request, [copy.erase()]),
    }
    .map_err(|refused| Status::Kernel(refused.error))?;
    let mut buffer = [0; MESSAGE_MAX];
    let bytes = reply.bytes(&mut buffer);
    match Status::from_code(Reader::new(bytes).u32()?) {
        Status::Ok => {}
        status => return Err(status),
    }
    let names = RegisterReply::read(bytes, reply.handles.len())?.names;
    Ok(Registered {
        names,
        handles: reply.handles,
    })
}

/// READY through `parent`, the service's connection to init: the service
/// finished its own start and answers with all it has (spec 5, section 4),
/// so init starts the records that wait for it. Once, after REGISTER. A send
/// that came back INTERRUPTED goes again: init never saw it. The errors:
/// send's as the status, init's refusal (BAD_STATE for a client or an
/// instance that has not registered).
pub fn ready(parent: &Handle<Channel>) -> Result<(), Status> {
    let request = Method::Ready.header().bytes();
    let reply = loop {
        match sys::send(parent, &request) {
            Err(Error::Interrupted) => continue,
            other => break other?,
        }
    };
    let mut buffer = [0; MESSAGE_MAX];
    match Status::from_code(Reader::new(reply.bytes(&mut buffer)).u32()?) {
        Status::Ok => Ok(()),
        status => Err(status),
    }
}

/// Waits while `held` says so, for a service that has registered and whose first call to another
/// one would be held until that one finished its start: a look and a heartbeat to init each
/// `step_ns`, for `cap_ns` at most, on a timer at `level`. False when the cap passed and `held`
/// still said so. Without a timer it does not wait.
pub fn beat_while(
    parent: &Handle<Channel>,
    level: u8,
    step_ns: u64,
    cap_ns: u64,
    mut held: impl FnMut() -> bool,
) -> bool {
    if !held() {
        return true;
    }
    let Ok(channel) = sys::channel_create(level) else {
        return true;
    };
    let Ok(timer) = sys::timer_create(&channel, level) else {
        return true;
    };
    let began = time::ticks_to_ns(time::now());
    loop {
        // A heartbeat that is refused or interrupted is made up by the next one.
        let _ = sys::send(parent, &Method::Heartbeat.header().bytes());
        if time::ticks_to_ns(time::now()).saturating_sub(began) >= cap_ns {
            return false;
        }
        let until = time::ticks_to_ns(time::now()).saturating_add(step_ns);
        if sys::timer_set(&timer, until).is_err() {
            return true;
        }
        while !time::reached(until) {
            if sys::receive(&channel).is_err() {
                return true;
            }
        }
        if !held() {
            return true;
        }
    }
}

/// CONNECT through `parent`, the program's connection to init
/// (Startup::parent): a session with the service `name` (spec 13.4), a
/// handle with SEND, TRANSFER and a label of its own. Init answers once
/// the service registered; a service that is starting again makes the
/// call wait. The errors: BAD_SIZE for a name that is no name or a reply
/// out of the layout, send's as the status, and init's refusal:
/// ACCESS_DENIED for a name init's table does not give the caller,
/// PEER_CLOSED for a service that broke or ended, LIMIT_REACHED when four
/// requests wait for it.
pub fn connect(parent: &Handle<Channel>, name: &str) -> Result<Handle<Channel>, Status> {
    let name = Name::new(name.as_bytes())?;
    let mut w = Writer::new();
    Connect { name }.write(&mut w)?;
    let mut reply = sys::send(parent, w.as_bytes())?;
    let mut buffer = [0; MESSAGE_MAX];
    match Status::from_code(Reader::new(reply.bytes(&mut buffer)).u32()?) {
        Status::Ok => reply.handles.take(0).map_err(|_| Status::BadSize),
        status => Err(status),
    }
}

/// CLONE of a service through `session`, the request `request` (its
/// header and the body its protocol gives): the new session (SEND, TRANSFER) the service made for a child of
/// the caller (spec 2, 3.7; 5c). A send that came back INTERRUPTED goes
/// again: the service never saw it. The errors: send's, the service's
/// status, BAD_SIZE for a reply without the session.
pub fn clone_session(session: &Handle<Channel>, request: &[u8]) -> Result<Handle<Channel>, Status> {
    clone_session_word(session, request).map(|(clone, _)| clone)
}

/// `clone_session` for a service whose reply to CLONE has a word after the
/// status (the network service's birth, which CLONE_MORE names): the new
/// session and the word, 0 when the reply has none.
pub fn clone_session_word(
    session: &Handle<Channel>,
    request: &[u8],
) -> Result<(Handle<Channel>, u32), Status> {
    let mut reply = loop {
        match sys::send(session, request) {
            Err(Error::Interrupted) => {
                debug_assert!(
                    !crate::upcall::entries_deferred(),
                    "a request asked again under deferred entries never waits"
                );
                continue;
            }
            other => break other?,
        }
    };
    let mut buffer = [0; MESSAGE_MAX];
    let mut body = Reader::new(reply.bytes(&mut buffer));
    match Status::from_code(body.u32()?) {
        Status::Ok => {
            let word = body.u32().unwrap_or(0);
            let clone = reply.handles.take(0).map_err(|_| Status::BadSize)?;
            Ok((clone, word))
        }
        status => Err(status),
    }
}

/// The most long operations of one session that wait (spec 2, 3.4).
pub const LONG_SESSION_MAX: usize = 16;

/// A long operation that waits: its client, the handle with NOTIFY that
/// tells the client once its result is ready, and its neighbours in the
/// list of its session's operations.
struct LongOp {
    label: u64,
    notify: Option<Handle<Channel>>,
    told: bool,
    previous: Option<u16>,
    next: Option<u16>,
}

/// What `LongOps` keeps for one session, in the session's data: the count
/// of its operations that wait and the first of them, so that a start
/// counts and a session that goes is taken back in O(LONG_SESSION_MAX).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LongSession {
    count: u8,
    head: Option<u16>,
}

impl LongSession {
    /// Whether the session has no operation that waits.
    pub fn is_empty(&self) -> bool {
        self.head.is_none()
    }

    /// How many operations of the session wait.
    pub fn count(&self) -> usize {
        usize::from(self.count)
    }
}

/// The long operations of a service in two steps (proto_wire::long): N at
/// most, LONG_SESSION_MAX of each session; each under its key k, the
/// index of its place and the generation of the place, so that a key that
/// went is never taken for a new one. Starting and finding an operation
/// are O(1) (a list of free places), taking back a session's
/// O(LONG_SESSION_MAX) (the list of the session's operations, whose head
/// the session keeps: `LongSession`). An operation lives until "take k"
/// gives its result, "cancel k", or its session goes. The service keeps
/// the operation's state itself; this keeps who waits and the handle to
/// tell them.
pub struct LongOps<const N: usize> {
    ops: [Option<LongOp>; N],
    generations: [u32; N],
    /// The free places, the last freed on top.
    free: [u16; N],
    free_len: usize,
}

impl<const N: usize> Default for LongOps<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> LongOps<N> {
    /// What `new` makes, in place in zeroed memory (a service's `.bss`).
    ///
    /// # Safety
    /// `at` is valid for writes, exclusive and zeroed.
    pub unsafe fn initialize_at(at: *mut Self) {
        use core::ptr::addr_of_mut;
        assert!(N <= u16::MAX as usize, "places fit u16");
        // SAFETY: each field is in bounds and written once.
        unsafe {
            crate::bss::fill_none(addr_of_mut!((*at).ops));
            let free = addr_of_mut!((*at).free).cast::<u16>();
            for i in 0..N {
                free.add(i).write((N - 1 - i) as u16);
            }
            addr_of_mut!((*at).free_len).write(N);
        }
        // Every field is written above, but `generations`, which start at 0 as the memory
        // does: a new one stops the build here.
        let _ = |Self {
                     ops: _,
                     generations: _,
                     free: _,
                     free_len: _,
                 }: Self| {};
    }

    pub const fn new() -> Self {
        assert!(N <= u16::MAX as usize, "places fit u16");
        let mut free = [0; N];
        let mut i = 0;
        while i < N {
            free[i] = (N - 1 - i) as u16;
            i += 1;
        }
        LongOps {
            ops: [const { None }; N],
            generations: [0; N],
            free,
            free_len: N,
        }
    }

    /// A new operation of the client `label`, whose session keeps
    /// `session`: its key; LIMIT_REACHED when the session or the service
    /// holds its most (the client gets EAGAIN). O(1).
    pub fn start(&mut self, session: &mut LongSession, label: u64) -> Result<u64, Error> {
        if usize::from(session.count) >= LONG_SESSION_MAX || self.free_len == 0 {
            return Err(Error::LimitReached);
        }
        self.free_len -= 1;
        let index = usize::from(self.free[self.free_len]);
        self.generations[index] = self.generations[index].wrapping_add(1).max(1);
        self.ops[index] = Some(LongOp {
            label,
            notify: None,
            told: false,
            previous: None,
            next: session.head,
        });
        if let Some(head) = session.head {
            self.ops[usize::from(head)]
                .as_mut()
                .expect("the head of a session")
                .previous = Some(index as u16);
        }
        session.head = Some(index as u16);
        session.count += 1;
        Ok((u64::from(self.generations[index]) << 32) | (index as u64 + 1))
    }

    /// The place of the operation `key` of the client `label`.
    fn place(&self, label: u64, key: u64) -> Option<usize> {
        let index = (key & 0xffff_ffff).checked_sub(1)? as usize;
        let op = self.ops.get(index)?.as_ref()?;
        (op.label == label && u64::from(self.generations[index]) == key >> 32).then_some(index)
    }

    /// The operation in `index` goes with its handle: out of its session's
    /// list and back to the free places. O(1).
    fn free_place(&mut self, session: &mut LongSession, index: usize) {
        let op = self.ops[index].take().expect("a live operation");
        match op.previous {
            Some(p) => self.ops[usize::from(p)].as_mut().expect("a neighbour").next = op.next,
            None => session.head = op.next,
        }
        if let Some(n) = op.next {
            self.ops[usize::from(n)]
                .as_mut()
                .expect("a neighbour")
                .previous = op.previous;
        }
        session.count -= 1;
        self.free[self.free_len] = index as u16;
        self.free_len += 1;
    }

    /// Whether the operation `key` of `label` waits.
    pub fn waits(&self, label: u64, key: u64) -> bool {
        self.place(label, key).is_some()
    }

    /// Whether the operation `key` of `label` waits, holds the handle of its client (armed) and
    /// has told it: for a probe's dump.
    pub fn state(&self, label: u64, key: u64) -> Option<(bool, bool)> {
        let index = self.place(label, key)?;
        let op = self.ops[index].as_ref()?;
        Some((op.notify.is_some(), op.told))
    }

    /// Keeps `notify`, which the client's "take" brought, for the operation;
    /// BAD_STATE for none.
    pub fn arm(&mut self, label: u64, key: u64, notify: Handle<Channel>) -> Result<(), Error> {
        let index = self.place(label, key).ok_or(Error::BadState)?;
        let op = self.ops[index].as_mut().expect("a placed operation");
        op.notify = Some(notify);
        op.told = false;
        Ok(())
    }

    /// Tells the client of the operation that its result is ready: bit 0
    /// through its handle, once; nothing before it armed.
    pub fn tell(&mut self, label: u64, key: u64) {
        let Some(index) = self.place(label, key) else {
            return;
        };
        let op = self.ops[index].as_mut().expect("a placed operation");
        if let Some(notify) = op.notify.as_ref()
            && !op.told
        {
            op.told = true;
            // A client that went closed its end: nothing to tell then.
            let _ = sys::notify(notify, 1);
        }
    }

    /// The client took after a tell and found nothing ready: the next
    /// `tell` tells again through the handle kept, as after `arm`.
    pub fn untell(&mut self, label: u64, key: u64) {
        if let Some(index) = self.place(label, key) {
            self.ops[index].as_mut().expect("a placed operation").told = false;
        }
    }

    /// The operation is over (taken or cancelled): it goes with its handle.
    pub fn finish(&mut self, session: &mut LongSession, label: u64, key: u64) -> bool {
        match self.place(label, key) {
            Some(index) => {
                self.free_place(session, index);
                true
            }
            None => false,
        }
    }

    /// The client of `session` went: its operations go with their handles.
    /// O(LONG_SESSION_MAX).
    pub fn gone(&mut self, session: &mut LongSession) {
        while let Some(head) = session.head {
            self.free_place(session, usize::from(head));
        }
    }

    /// The key of the operation at the head of the session's list, in O(1).
    pub fn first(&self, session: &LongSession) -> Option<u64> {
        let index = usize::from(session.head?);
        Some((u64::from(self.generations[index]) << 32) | (index as u64 + 1))
    }

    /// The first `n` operations of the session go with their handles, as
    /// `gone` lets all of them go; true when some are left. O(n).
    pub fn gone_some(&mut self, session: &mut LongSession, n: usize) -> bool {
        for _ in 0..n {
            let Some(head) = session.head else { break };
            self.free_place(session, usize::from(head));
        }
        session.head.is_some()
    }

    /// How many operations wait. O(1).
    pub fn live(&self) -> usize {
        N - self.free_len
    }

    /// The operations that wait, and the handles they hold.
    pub fn counts(&self) -> (usize, usize) {
        let live = self.ops.iter().flatten().count();
        let held = self
            .ops
            .iter()
            .flatten()
            .filter(|o| o.notify.is_some())
            .count();
        (live, held)
    }

    /// The labels and keys of the operations that wait, for a service that
    /// finishes them when their result comes.
    pub fn keys(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.ops.iter().enumerate().filter_map(|(index, op)| {
            op.as_ref().map(|op| {
                (
                    op.label,
                    (u64::from(self.generations[index]) << 32) | (index as u64 + 1),
                )
            })
        })
    }
}

#[cfg(test)]
mod long_portion_tests {
    use super::*;

    #[test]
    fn a_session_lets_go_of_its_operations_a_portion_at_a_time() {
        let mut ops = LongOps::<8>::new();
        let mut mine = LongSession::default();
        let mut other = LongSession::default();
        let mut keys = [0u64; 6];
        for key in &mut keys {
            *key = ops.start(&mut mine, 7).unwrap();
        }
        let kept = ops.start(&mut other, 8).unwrap();
        // The head is the last started.
        assert_eq!(ops.first(&mine), Some(keys[5]));
        assert!(ops.gone_some(&mut mine, 4));
        assert_eq!(ops.first(&mine), Some(keys[1]));
        assert!(!ops.waits(7, keys[5]) && !ops.waits(7, keys[2]) && ops.waits(7, keys[1]));
        assert!(
            !ops.gone_some(&mut mine, 4),
            "the last two go, none are left"
        );
        assert!(mine.is_empty() && ops.first(&mine).is_none());
        assert_eq!(ops.live(), 1);
        assert_eq!(ops.live(), ops.counts().0);
        assert!(ops.waits(8, kept), "another session's operation stays");
        assert!(!ops.gone_some(&mut mine, 4), "nothing left, nothing to do");
    }
}

#[cfg(test)]
mod beat_tests {
    use super::{
        Beating, Error, Ms, Note, Probe, Tally, answered_ok, expiry, first_beat, next_release,
        phase_of, phase_start, retry, start_on,
    };
    extern crate std;
    use std::string::ToString;

    /// A world for the decision: whether the deadline is reached, what the
    /// armings answer, and what was done.
    struct Fake {
        reached: bool,
        arm_answers: [Result<(), Error>; 3],
        answered: usize,
        sent: u32,
        send_answers: [Result<(), Error>; 3],
        sends: usize,
        again: u32,
        next: u32,
    }

    impl Fake {
        fn new(reached: bool) -> Fake {
            Fake {
                reached,
                arm_answers: [Ok(()); 3],
                answered: 0,
                sent: 0,
                send_answers: [Ok(()); 3],
                sends: 0,
                again: 0,
                next: 0,
            }
        }
        fn answer(&mut self) -> Result<(), Error> {
            let i = self.answered;
            self.answered += 1;
            self.arm_answers.get(i).copied().unwrap_or(Ok(()))
        }
    }

    impl Beating for Fake {
        fn reached(&self) -> bool {
            self.reached
        }
        fn send(&mut self) -> Result<(), Error> {
            self.sent += 1;
            let i = self.sends;
            self.sends += 1;
            self.send_answers.get(i).copied().unwrap_or(Ok(()))
        }
        fn arm_again(&mut self) -> Result<(), Error> {
            self.again += 1;
            self.answer()
        }
        fn arm_next(&mut self) -> Result<(), Error> {
            self.next += 1;
            self.answer()
        }
    }

    #[test]
    fn a_due_expiry_sends_and_arms_at_the_next_deadline_and_says_nothing() {
        let (mut w, mut t) = (Fake::new(true), Tally::default());
        assert_eq!(expiry(&mut w, &mut t), Note::Nothing);
        assert_eq!((w.sent, w.again, w.next), (1, 0, 1));
        assert_eq!((t.stale, t.failed, t.retry), (0, 0, false));
        assert_eq!(retry(&mut w, &mut t), Note::Nothing);
        assert_eq!(w.next, 1, "nothing to try again");
    }

    #[test]
    fn the_start_sends_one_heartbeat_and_says_nothing() {
        let (mut w, mut t) = (Fake::new(false), Tally::default());
        assert_eq!(first_beat(&mut w, &mut t), Note::Nothing);
        assert_eq!((w.sent, w.again, w.next), (1, 0, 0));
        assert_eq!((t.sent, t.send_errors), (1, 0));
    }

    #[test]
    fn a_failed_first_send_is_counted_and_told_once() {
        let (mut w, mut t) = (Fake::new(false), Tally::default());
        w.send_answers = [Err(Error::BadState), Ok(()), Ok(())];
        assert_eq!(
            first_beat(&mut w, &mut t),
            Note::FirstSendFailure(Error::BadState)
        );
        assert_eq!((t.sent, t.send_errors), (0, 1));
        // The next expiry's failure is counted and not told again.
        w.reached = true;
        w.send_answers = [Err(Error::BadState), Ok(()), Ok(())];
        w.sends = 0;
        assert_eq!(expiry(&mut w, &mut t), Note::Nothing);
        assert_eq!(t.send_errors, 2);
    }

    #[test]
    fn a_stale_expiry_arms_the_timer_again_for_the_same_deadline() {
        let (mut w, mut t) = (Fake::new(false), Tally::default());
        assert_eq!(expiry(&mut w, &mut t), Note::FirstStale);
        assert_eq!((w.sent, w.again, w.next), (0, 1, 0));
        assert_eq!(t.stale, 1);
        // The second one is counted and armed, and not told again.
        assert_eq!(expiry(&mut w, &mut t), Note::Nothing);
        assert_eq!((w.again, t.stale), (2, 2));
    }

    #[test]
    fn a_failed_arming_is_counted_told_once_and_tried_again_on_the_next_turn() {
        let (mut w, mut t) = (Fake::new(true), Tally::default());
        w.arm_answers = [Err(Error::BadState), Err(Error::BadState), Ok(())];
        assert_eq!(expiry(&mut w, &mut t), Note::FirstFailure(Error::BadState));
        assert!(t.retry);
        assert_eq!(
            retry(&mut w, &mut t),
            Note::Nothing,
            "the second is not told"
        );
        assert_eq!((t.failed, w.next, t.retry), (2, 2, true));
        assert_eq!(retry(&mut w, &mut t), Note::Nothing);
        assert_eq!((t.failed, w.next, t.retry), (2, 3, false));
        assert_eq!(retry(&mut w, &mut t), Note::Nothing);
        assert_eq!(w.next, 3, "armed: no more tries");
    }

    #[test]
    fn a_stale_expiry_whose_arming_fails_tells_the_failure_and_is_tried_again() {
        let (mut w, mut t) = (Fake::new(false), Tally::default());
        w.arm_answers[0] = Err(Error::BadState);
        assert_eq!(expiry(&mut w, &mut t), Note::FirstFailure(Error::BadState));
        assert_eq!((t.stale, t.failed, t.retry), (1, 1, true));
        assert_eq!(retry(&mut w, &mut t), Note::Nothing);
        assert!(!t.retry);
    }

    /// The planted fault of path 2: the send of HEARTBEAT fails (the thread's count of requests
    /// is spent, or init's end of the channel is closed) and the timer is armed all the same.
    /// The first failure is told once with its error, the counts tell the rest.
    #[test]
    fn a_failed_send_is_counted_and_told_once_and_the_timer_goes_on() {
        let (mut w, mut t) = (Fake::new(true), Tally::default());
        w.send_answers = [Err(Error::BadState), Err(Error::PeerClosed), Ok(())];
        assert_eq!(
            expiry(&mut w, &mut t),
            Note::FirstSendFailure(Error::BadState)
        );
        assert_eq!((w.sent, w.next, t.send_errors, t.sent), (1, 1, 1, 0));
        assert_eq!(
            expiry(&mut w, &mut t),
            Note::Nothing,
            "the second is not told"
        );
        assert_eq!(
            (t.send_errors, t.last_send_error),
            (2, Some(Error::PeerClosed))
        );
        assert_eq!(expiry(&mut w, &mut t), Note::Nothing);
        assert_eq!((t.sent, t.send_errors, t.expiries), (1, 2, 3));
    }

    /// A failed send and a failed arming in one step: the arming's note goes first, and the
    /// failed send is told at the next step that has nothing else to tell.
    #[test]
    fn a_failed_send_is_not_lost_behind_a_failed_arming() {
        let (mut w, mut t) = (Fake::new(true), Tally::default());
        w.send_answers[0] = Err(Error::BadState);
        w.arm_answers[0] = Err(Error::NoMemory);
        assert_eq!(expiry(&mut w, &mut t), Note::FirstFailure(Error::NoMemory));
        assert_eq!(
            retry(&mut w, &mut t),
            Note::FirstSendFailure(Error::BadState)
        );
        assert_eq!(retry(&mut w, &mut t), Note::Nothing);
        assert_eq!(expiry(&mut w, &mut t), Note::Nothing);
    }

    /// A normal run counts and tells nothing: the sends and the expiries only.
    #[test]
    fn a_normal_run_counts_its_sends_and_says_nothing() {
        let (mut w, mut t) = (Fake::new(true), Tally::default());
        for _ in 0..3 {
            assert_eq!(expiry(&mut w, &mut t), Note::Nothing);
        }
        assert_eq!(
            (t.expiries, t.sent, t.send_errors, t.last_send_error),
            (3, 3, 0, None)
        );
        assert_eq!(t.last_arm, Ok(()));
        let mut stale = Fake::new(false);
        assert_eq!(expiry(&mut stale, &mut t), Note::FirstStale);
        assert_eq!(
            (t.expiries, t.sent),
            (4, 3),
            "a stale expiry counts and sends nothing"
        );
    }

    #[test]
    fn the_outcome_of_the_last_arming_is_kept() {
        let (mut w, mut t) = (Fake::new(true), Tally::default());
        w.arm_answers[0] = Err(Error::BadState);
        let _ = expiry(&mut w, &mut t);
        assert_eq!(t.last_arm, Err(Error::BadState));
        let _ = retry(&mut w, &mut t);
        assert_eq!(t.last_arm, Ok(()));
    }

    #[test]
    fn a_nudge_prints_and_never_stops_and_a_stop_still_stops() {
        use super::OnStopNotice::{Nothing, Probe as Nudge, Stop};
        use super::on_stop_notice;
        let (gone, bit) = (abi::CLIENT_GONE, proto_init::PROBE_BIT);
        assert_eq!(on_stop_notice(bit, true), Nudge);
        assert_eq!(on_stop_notice(bit | gone, true), Nudge);
        assert_eq!(
            on_stop_notice(bit, false),
            Nothing,
            "no heartbeat, nothing to tell"
        );
        assert_eq!(on_stop_notice(1, true), Stop);
        assert_eq!(on_stop_notice(1 | bit, true), Stop);
        assert_eq!(on_stop_notice(gone, true), Nothing);
    }

    fn probe() -> Probe {
        Probe {
            cpu: Some(1),
            now: 1_666_399_123,
            deadline: 1_250_000_000,
            armed_at: 1_000_000_000,
            last_arm: Ok(()),
            expiries: 5,
            sent: 4,
            send_errors: 0,
            last_send_error: None,
            period: 250_000_000,
            priority: 36,
        }
    }

    /// The line seen in the log of ci #528: a service that registered early and began its loop at
    /// 935 ms, nudged at 1045 ms by init's watchdog (armed at its start, one second long), with its
    /// first expiry due at 1185 ms. Nothing is wrong there, and nothing is printed.
    #[test]
    fn a_nudge_in_the_window_before_the_first_expiry_prints_nothing() {
        let early = Probe {
            now: 1_045_328_000,
            deadline: 1_185_204_000,
            armed_at: 935_215_000,
            expiries: 0,
            sent: 0,
            ..probe()
        };
        assert!(!early.news());
        // The planted faults: the deadline is past with no expiry taken (the timer did not fire),
        // an arming failed, a send failed, or expiries came and the service is still suspect.
        let late = Probe {
            now: 1_300_000_000,
            ..early
        };
        assert!(late.news());
        let unarmed = Probe {
            last_arm: Err(Error::BadState),
            ..early
        };
        assert!(unarmed.news());
        let refused_send = Probe {
            send_errors: 1,
            last_send_error: Some(Error::PeerClosed),
            ..early
        };
        assert!(refused_send.news());
        assert!(
            Probe {
                expiries: 1,
                ..early
            }
            .news()
        );
        assert!(probe().news());
    }

    /// The counts of the line of a service that beat: each due expiry is counted, each send that
    /// returned is counted as sent, a stale one only as an expiry. (`beats 17 1` of the log is the
    /// step counter of another service, which the probe line does not read.)
    #[test]
    fn the_counts_follow_the_expiries_and_the_sends() {
        let (mut w, mut t) = (Fake::new(true), Tally::default());
        assert_eq!(
            (t.expiries, t.sent),
            (0, 0),
            "before the first expiry both are 0"
        );
        let _ = expiry(&mut w, &mut t);
        let _ = expiry(&mut w, &mut t);
        w.reached = false;
        let _ = expiry(&mut w, &mut t);
        assert_eq!((t.expiries, t.sent, t.send_errors), (3, 2, 0));
    }

    #[test]
    fn the_probe_line_names_the_cpu_the_timer_the_arming_and_the_counts() {
        assert_eq!(
            probe().to_string(),
            "service heartbeat probe: cpu 1, now 1666.399 ms, deadline 1250.000 ms, \
             armed at 1000.000 ms (Ok), expiries 5, sent 4, send errors 0 (last none) \
             (period 250000000 ns, priority 36)"
        );
        let faulty = Probe {
            cpu: None,
            last_arm: Err(Error::BadState),
            send_errors: 2,
            last_send_error: Some(Error::PeerClosed),
            ..probe()
        };
        assert_eq!(
            faulty.to_string(),
            "service heartbeat probe: cpu ?, now 1666.399 ms, deadline 1250.000 ms, \
             armed at 1000.000 ms (BadState), expiries 5, sent 4, send errors 2 (last PeerClosed) \
             (period 250000000 ns, priority 36)"
        );
        assert_eq!(Ms(7_000_999).to_string(), "7.000 ms");
    }

    /// On the grid two services of one period that register at different
    /// instants send at the same ones; off it each keeps its own phase.
    #[test]
    fn the_grid_puts_services_of_one_period_on_the_same_instants() {
        let period = 20_000_000;
        let (a, b) = (
            start_on(true, 3_017_000_123, period),
            start_on(true, 3_031_999_999, period),
        );
        assert_eq!(a, 3_000_000_000);
        assert_eq!(b, 3_020_000_000);
        assert_eq!(a % period, 0);
        assert_eq!(b % period, 0);
        let now = 3_040_000_001;
        assert_eq!(next_release(a, period, now), next_release(b, period, now));
        assert_eq!(start_on(false, 3_017_000_123, period), 3_017_000_123);
        assert_eq!(start_on(true, 5, 0), 5, "no period, no grid");
    }

    #[test]
    fn only_a_reply_with_status_zero_is_an_answer() {
        assert!(answered_ok(&proto_init::heartbeat_reply(5)));
        assert!(answered_ok(&[0, 0, 0, 0]));
        assert!(!answered_ok(&[]));
        assert!(!answered_ok(&[0, 0, 0]));
        assert!(!answered_ok(&[1, 0, 0, 0, 9, 9, 9, 9, 9, 9, 9, 9]));
    }

    /// The arguments of the test server of the init tests are its role, its period and its level:
    /// the first word is no period, and a phase read from it moved the second beat right behind the
    /// first.
    #[test]
    fn arguments_of_another_form_give_no_phase_for_the_period_of_the_heartbeat() {
        let bytes = |words: [u64; 3]| {
            let mut b = [0; 24];
            for (to, w) in b.chunks_mut(8).zip(words) {
                to.copy_from_slice(&w.to_le_bytes());
            }
            b
        };
        let period = 250_000_000;
        let init = bytes([period, 1_000_000_000, 31_250 << 32]);
        assert_eq!(phase_of(&init), Some((period, 31_250_000)));
        let server = bytes([33, 20_000_000, 45]);
        assert_ne!(phase_of(&server).map(|(p, _)| p), Some(20_000_000));
        assert_eq!(phase_of(&bytes([0, 0, 0])), None, "a client");
        assert_eq!(phase_of(&init[..23]), None, "short arguments");
        assert_eq!(
            phase_of(&bytes([1000, 0, 2 << 32])),
            None,
            "a phase past the period"
        );
    }

    #[test]
    fn a_phase_puts_the_first_beat_on_the_grid_of_the_clock_after_the_start_of_the_period() {
        let period = 250_000_000;
        let phase = 31_250_000;
        // Any start in a period: the same t0, so that a late start and a restart keep the phase.
        assert_eq!(
            phase_start(3_017_000_123, period, phase),
            3_000_000_000 + phase
        );
        assert_eq!(
            phase_start(3_249_999_999, period, phase),
            3_000_000_000 + phase
        );
        assert_eq!(
            phase_start(3_250_000_000, period, phase),
            3_250_000_000 + phase
        );
        assert_eq!(phase_start(5, 0, phase), 5, "no period, no grid");
        // The deadlines come from the grid, never from the instant of an expiry or a start.
        let t0 = phase_start(3_017_000_123, period, phase);
        assert_eq!(
            next_release(t0, period, 3_017_000_123),
            3_000_000_000 + phase
        );
        assert_eq!(
            next_release(t0, period, 3_040_000_000),
            3_000_000_000 + phase + period
        );
        assert_eq!(
            next_release(t0, period, 3_281_250_001),
            3_000_000_000 + phase + 2 * period
        );
        assert_eq!(
            next_release(
                phase_start(3_001_000_000, period, phase),
                period,
                3_001_000_000
            ),
            3_031_250_000
        );
    }
}

#[cfg(test)]
mod departure_tests {
    use super::*;

    #[derive(Default)]
    struct Debt {
        remaining: usize,
        logically_dead: bool,
    }
    struct Keeper {
        retain: bool,
        calls: usize,
    }
    impl Service<0> for Keeper {
        const VERSION: u16 = 1;
        const METHODS: &'static [u16] = &[];
        const PLACED: usize = 1;
        type Data = Debt;
        fn request(&mut self, _: &mut Session<Debt, 0>, _: &mut Request<'_>) -> Answer {
            Answer::Status(Status::Ok)
        }
        fn gone(&mut self, s: &mut Session<Debt, 0>) {
            self.calls += 1;
            s.data.logically_dead = true;
        }
        fn keep_departed(&self, s: &Session<Debt, 0>) -> bool {
            self.retain && s.data.remaining != 0
        }
    }

    #[test]
    fn gone_retains_exact_debt_until_every_hold_is_returned() {
        let mut service = Keeper {
            retain: true,
            calls: 0,
        };
        let mut slot = Some(Session::new(
            17,
            Debt {
                remaining: 32,
                logically_dead: false,
            },
            0,
        ));
        depart_session(&mut service, &mut slot);
        let held = slot.as_mut().expect("cleanup debt remains paid");
        assert_eq!(held.label(), 17);
        assert!(held.data.logically_dead);
        assert_eq!(held.data.remaining, 32);
        held.data.remaining = 1;
        depart_session(&mut service, &mut slot);
        assert!(slot.is_some());
        slot.as_mut().unwrap().data.remaining = 0;
        depart_session(&mut service, &mut slot);
        assert!(slot.is_none());
        assert_eq!(service.calls, 3);
    }

    #[test]
    fn collision_cannot_replace_old_generation_while_its_debt_remains() {
        let mut service = Keeper {
            retain: true,
            calls: 0,
        };
        let mut table = [Some(Session::new(
            17,
            Debt {
                remaining: 1,
                logically_dead: false,
            },
            0,
        ))];
        assert!(session(&mut service, &mut table, 18, Some(0), 0).is_none());
        assert_eq!(table[0].as_ref().unwrap().label(), 17);
        assert_eq!(table[0].as_ref().unwrap().data.remaining, 1);
        table[0].as_mut().unwrap().data.remaining = 0;
        let next = session(&mut service, &mut table, 18, Some(0), 0).unwrap();
        assert_eq!(next.label(), 18);
        assert!(!next.data.logically_dead);
    }

    #[test]
    fn services_without_retention_drop_departed_sessions_immediately() {
        let mut service = Keeper {
            retain: false,
            calls: 0,
        };
        let mut slot = Some(Session::new(
            17,
            Debt {
                remaining: 32,
                logically_dead: false,
            },
            0,
        ));
        depart_session(&mut service, &mut slot);
        assert!(slot.is_none());
        assert_eq!(service.calls, 1);
    }
}

#[cfg(test)]
mod reserve_tests {
    use super::*;

    const ROOT: u64 = 1 << 62;
    const VERIFIED: u64 = 1 << 61;

    /// A service with a root: the root and the clones a verification made
    /// (a bit of their label, as a table of clones would know them) may take
    /// the two last places.
    struct Rooted;
    impl Service<0> for Rooted {
        const VERSION: u16 = 1;
        const METHODS: &'static [u16] = &[];
        const RESERVED: usize = 2;
        type Data = ();
        fn request(&mut self, _: &mut Session<(), 0>, _: &mut Request<'_>) -> Answer {
            Answer::Status(Status::Ok)
        }
        fn rooted(&self, label: u64) -> bool {
            label == ROOT || label & VERIFIED != 0
        }
    }

    /// A service of the default: no reserve, no root.
    struct Plain;
    impl Service<0> for Plain {
        const VERSION: u16 = 1;
        const METHODS: &'static [u16] = &[];
        type Data = ();
        fn request(&mut self, _: &mut Session<(), 0>, _: &mut Request<'_>) -> Answer {
            Answer::Status(Status::Ok)
        }
    }

    fn table<const N: usize>() -> [Option<Session<(), 0>>; N] {
        [const { None }; N]
    }

    fn take<S: Service<0, Data = ()>>(
        s: &mut S,
        t: &mut [Option<Session<(), 0>>],
        label: u64,
    ) -> bool {
        session(s, t, label, None, 0).is_some()
    }

    /// Ordinary clients stop two places short of the table's end; the
    /// root and the clones it verified still get theirs, and a client's
    /// session that exists goes on being found when the table is full.
    #[test]
    fn a_full_table_still_admits_the_root() {
        let mut t = table::<8>();
        for label in 1..=6 {
            assert!(take(&mut Rooted, &mut t, label), "ordinary {label}");
        }
        assert!(
            !take(&mut Rooted, &mut t, 7),
            "the ordinary places are full"
        );
        assert!(!take(&mut Rooted, &mut t, 8));
        assert!(take(&mut Rooted, &mut t, 3), "an existing session is found");
        assert!(take(&mut Rooted, &mut t, ROOT));
        assert!(take(&mut Rooted, &mut t, VERIFIED | 1));
        assert!(
            !take(&mut Rooted, &mut t, VERIFIED | 2),
            "the table is full"
        );
        assert!(!take(&mut Rooted, &mut t, 9));
        assert_eq!(t.iter().flatten().count(), 8);
    }

    /// A claim of the client changes nothing: the root is a label the
    /// service made, and an ordinary label is ordinary whatever it carries
    /// in the bits the service does not give.
    #[test]
    fn only_the_service_names_its_root() {
        let mut t = table::<4>();
        assert!(take(&mut Rooted, &mut t, 1));
        assert!(take(&mut Rooted, &mut t, 2));
        assert!(!take(&mut Rooted, &mut t, 3));
        assert!(!take(&mut Rooted, &mut t, ROOT | 1));
    }

    /// Places come back when a client's session ends: the next ordinary
    /// client takes the ordinary place, and the root's places stay its own.
    #[test]
    fn places_return_when_a_session_ends() {
        let mut t = table::<5>();
        let mut service = Rooted;
        for label in 1..=3 {
            assert!(take(&mut service, &mut t, label));
        }
        assert!(!take(&mut service, &mut t, 4));
        depart_session(&mut service, &mut t[1]);
        assert!(take(&mut service, &mut t, 4), "the place of label 2");
        assert!(!take(&mut service, &mut t, 5));
        assert!(take(&mut service, &mut t, ROOT));
        assert!(take(&mut service, &mut t, VERIFIED | 7));
    }

    /// Without a reserve the whole table is for anyone, as before.
    #[test]
    fn a_service_without_a_reserve_uses_the_whole_table() {
        let mut t = table::<3>();
        for label in 1..=3 {
            assert!(take(&mut Plain, &mut t, label));
        }
        assert!(!take(&mut Plain, &mut t, 4));
    }

    /// The places `place` names come before the table of the others, and
    /// the reserve is counted from the table's end.
    #[test]
    fn the_reserve_leaves_the_placed_places_alone() {
        struct Placed;
        impl Service<0> for Placed {
            const VERSION: u16 = 1;
            const METHODS: &'static [u16] = &[];
            const PLACED: usize = 2;
            const RESERVED: usize = 1;
            type Data = ();
            fn request(&mut self, _: &mut Session<(), 0>, _: &mut Request<'_>) -> Answer {
                Answer::Status(Status::Ok)
            }
            fn place(&self, label: u64) -> Option<usize> {
                (label < 2).then_some(label as usize)
            }
            fn rooted(&self, label: u64) -> bool {
                label == ROOT
            }
        }
        let mut t = table::<5>();
        let mut service = Placed;
        assert!(session(&mut service, &mut t, 0, Some(0), 0).is_some());
        assert!(session(&mut service, &mut t, 1, Some(1), 0).is_some());
        assert!(take(&mut service, &mut t, 10));
        assert!(take(&mut service, &mut t, 11));
        assert!(
            !take(&mut service, &mut t, 12),
            "the last place is the root's"
        );
        assert!(take(&mut service, &mut t, ROOT));
    }
}
