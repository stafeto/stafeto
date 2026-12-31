// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The pipe service (5e; spec 2, 2): the pipes of POSIX processes in one
//! thread (the library has their state). Reads and writes that wait are
//! long operations in two steps (proto_wire::long, spec 2, 3.4): the
//! service keeps who waits at each end and no byte of a write, so a
//! cancel has no effect. A session that goes lets go of its descriptions
//! one at a time, a step of the loop each: the service tells itself of
//! the next step through a notification to its own channel (STEP), which
//! waits in the queue with the requests. The service sends no request to
//! any other.

#![no_std]
#![no_main]

use core::cell::UnsafeCell;
use core::mem::ManuallyDrop;
use core::sync::atomic::{AtomicU64, Ordering};
use pipe::carry::{self, Carries, Carry};
use pipe::ipc::{Block, Flow, IPC_TAG, Out};
use pipe::sockets::Cred;
use pipe::{Held, Pipes, Roots, Wakes};
use posix_credentials::Credentials;
use posix_credentials::known::Known;
use proto_init::ServiceArgs;
use proto_pipe::ipc::{Call, NEED_ID, Who, op as ipc_op};
use proto_pipe::sock::{
    Addr, PASS, PASSES_MAX, PASSES_PER_MESSAGE, Received, Recv, SEND_MAX, Send,
};
use proto_pipe::{Cancel, HELD_MAX, MAX_READ, Method, OWN, Read, VERSION, Write};
use proto_wire::clones::{
    CLONE_ASKS, Clones, ROOT_PLACES, Shares, UNNAMED, assert_room, tree_most,
};
use proto_wire::{Status, long, watch};
use rt::abi::{Error, ObjectKind, Rights, Source};
use rt::handle::{Channel, Handle, Memory, Outgoing, Process, Resource};
use rt::service::{
    Answer, Config, Heartbeat, LongOps, LongSession, Notice, Request, Service, Session,
};
use rt::sys;

mod memfd_calls;
mod named_open;
use pipe::admissions::Admissions;
use proto_pipe::Endpoint;

#[derive(Clone, Copy)]
struct IoCapture {
    key: u64,
    endpoint: Endpoint,
    queue: u32,
}
impl IoCapture {
    const EMPTY: Self = Self {
        key: 0,
        endpoint: Endpoint {
            id: 0,
            generation: 0,
        },
        queue: 0,
    };
}

rt::entry!(main);

/// The sessions: room for the 255 records of the process service and the
/// services beside them, as the RAM file service has, and the places kept
/// for the root (`ROOT_PLACES`).
const SESSIONS: usize = 320 + ROOT_PLACES;
/// The clones the service keeps alive at most, and so the clones whose
/// sessions sent nothing yet (births).
const CLONES: usize = 320 + ROOT_PLACES;
const _: () = assert_room(SESSIONS, CLONES, ROOT_CLONES);
const BIRTHS: usize = CLONES;
/// The live clones of one root at most: one for each record of the process
/// service, so that a tree of processes has a session each, and the
/// others' roots keep CLONES - ROOT_CLONES of them. The clones of user 0
/// are exempt. Each user has a share of its own besides (`Shares`, #1835).
const ROOT_CLONES: usize = 255;
/// The long operations that wait in the service at most.
const OPERATIONS: usize = 128;
/// The label of the service's own place for the notification of the next
/// step of the sessions that went: none of init's labels and none of the
/// service's clones has bit 62 with bit 63.
const STEP: u64 = OWN | 1 << 62;

/// What the service keeps for a client: the descriptions it holds, its
/// long operations and how many wait, whether the session took the
/// descriptions Clone made it with, and the root of its chain of clones:
/// the label of init's client whose process forked or spawned it, or its
/// own label for such a client. The limits of pipes, waiting operations
/// and clones count by the root, so that one process tree cannot take
/// the service from the others.
#[derive(Default)]
struct Client {
    held: Held,
    long: LongSession,
    waiting: u16,
    claimed: bool,
    root: u64,
    /// A copy of the identity session of the client's process, which the
    /// process service vouched for (IPC calls only), and the answer.
    identity: Option<Handle<Channel>>,
    known: Known,
}

/// A clone that sent nothing yet: its label, its descriptions and the
/// root of its chain.
type Birth = (u64, Held, u64);

/// The tables of the sessions, births, clones and long operations, and
/// the pipes with their rings, in `.bss`: too big for the stack.
struct Tables {
    sessions: [Option<Session<Client, 0>>; SESSIONS],
    births: [Option<Birth>; BIRTHS],
    pipes: Pipes,
    ops: LongOps<OPERATIONS>,
    watches: pipe::watches::Pool<OPERATIONS>,
    roots: Roots<OPERATIONS>,
    clones: Clones<CLONES>,
    /// The user each place of `clones` counts for.
    shares: Shares<CLONES>,
    named: Admissions<Handle<Channel>>,
    io: [IoCapture; OPERATIONS],
    /// The handles of the passes (sockets of the network service in messages),
    /// by slot, and the slots of the sends that wait, by operation.
    passes: [Option<Handle<Channel>>; PASSES_MAX],
    /// The kind of the service of each pass (`proto_pipe::sock::KIND_NET`, `KIND_DATA`), by slot.
    pass_kinds: [u8; PASSES_MAX],
    /// The handles of the parts of the memfds, by part slot (the library of the service numbers
    /// them).
    parts: [Option<Handle<Memory>>; proto_pipe::memfd::PARTS],
    carried: Carries<OPERATIONS>,
}
struct Bss(UnsafeCell<core::mem::MaybeUninit<Tables>>);
// SAFETY: only the main thread reaches it, once (`main`).
unsafe impl Sync for Bss {}
static TABLES: Bss = Bss(UnsafeCell::new(core::mem::MaybeUninit::zeroed()));

impl Tables {
    /// The tables as `new` makes them, in place: the zeroed `.bss` holds
    /// them, and only the non-zero bytes are written, so the image carries
    /// no zeros for the 700 KB of tables.
    ///
    /// # Safety
    /// `tables` is valid for writes, exclusive and zeroed.
    #[inline(never)]
    unsafe fn initialize_at(tables: *mut Tables) {
        use core::ptr::addr_of_mut;
        // SAFETY: each field is in bounds and written once.
        unsafe {
            rt::bss::fill_none(addr_of_mut!((*tables).sessions));
            rt::bss::fill_none(addr_of_mut!((*tables).births));
            rt::bss::fill_none(addr_of_mut!((*tables).passes));
            rt::bss::fill_none(addr_of_mut!((*tables).parts));
            addr_of_mut!((*tables).pass_kinds).write([0; PASSES_MAX]);
            Pipes::initialize_at(addr_of_mut!((*tables).pipes));
            LongOps::initialize_at(addr_of_mut!((*tables).ops));
            pipe::watches::Pool::initialize_at(addr_of_mut!((*tables).watches));
            addr_of_mut!((*tables).roots).write(Roots::new());
            // A new table of clones is all zeros.
            addr_of_mut!((*tables).shares).write(Shares::new());
            Admissions::initialize_at(addr_of_mut!((*tables).named));
            rt::bss::fill(addr_of_mut!((*tables).io), IoCapture::EMPTY);
        }
    }
}

fn main(_: u64) -> u64 {
    let Ok(mut start) = rt::startup() else {
        return 1;
    };
    if let Ok(console) = start.take::<Resource>("console") {
        rt::console::set(console);
    }
    // The kernel time budget of the request thread (init's table), bound below before the
    // loop starts to serve.
    let serve = if cfg!(feature = "break-budget-unbound") {
        None
    } else {
        rt::budget::take(&mut start, rt::budget::SERVE)
    };
    let args = ServiceArgs::read(start.args()).ok();
    let level = sys::thread_info(&start.thread).map_or(1, |info| info.base);
    let Ok(channel) = sys::channel_create(level) else {
        return 2;
    };
    if rt::service::register(&start.parent, &channel).is_err() {
        return 3;
    }
    let Ok(step) = sys::handle_label(&channel, Rights::NOTIFY, STEP, level) else {
        return 5;
    };
    // The notary session with the process service, for the root of the
    // service (below) and the credentials: a startup that waits for the
    // process service to register, as the terminal service's.
    let notary = rt::service::connect(&start.parent, "posix").ok();
    let config = Config {
        issued: 0,
        heartbeat: Some(Heartbeat {
            to: &start.parent,
            period_ns: args.map_or(0, |args| args.period_ns),
            priority: level,
        }),
    };
    // SAFETY: only the main thread reaches TABLES, here once.
    let tables = unsafe {
        let pointer = (*TABLES.0.get()).as_mut_ptr();
        Tables::initialize_at(pointer);
        &mut *pointer
    };
    let mut service = PipeService {
        pipes: &mut tables.pipes,
        ops: &mut tables.ops,
        watches: &mut tables.watches,
        roots: &mut tables.roots,
        channel: Handle::borrowed(channel.raw()),
        level,
        births: &mut tables.births,
        clones: &mut tables.clones,
        shares: &mut tables.shares,
        named: &mut tables.named,
        io: &mut tables.io,
        passes: &mut tables.passes,
        pass_kinds: &mut tables.pass_kinds,
        parts: &mut tables.parts,
        carried: &mut tables.carried,
        pending_carry: None,
        step,
        process: Handle::borrowed(start.process.raw()),
        parent: Handle::borrowed(start.parent.raw()),
        notary,
        generations: None,
        step_told: false,
        step_due: false,
        notary_pending: false,
        notary_seen: false,
        files_notify: None,
    };
    // The root of the service goes to the process service with the PIPE mark of the notary
    // session, for the loaders to verify the Pipes session of a set-ID program with: at every
    // start, so that an instance after a restart replaces the root of the one that went. A
    // thread of its own makes it and tries again until it succeeds (`rt::roots::keep`), so a
    // process service that is late or refuses never holds a request of this loop.
    PARENT.store(start.parent.raw().0, Ordering::Release);
    CHANNEL.store(channel.raw().0, Ordering::Release);
    LEVEL.store(u64::from(level), Ordering::Release);
    // SAFETY: REGISTRAR is the registrar's alone, and the page after the main thread's message
    // buffer is free.
    let registrar = unsafe {
        sys::thread_create(
            &start.process,
            register_root,
            REGISTRAR
                .guard(&start.process)
                .expect("the guard of the registrar's stack"),
            0,
            level,
            rt::abi::Policy::Fifo,
            REGISTRAR_BUFFER,
        )
    };
    match registrar {
        Ok(thread) if sys::thread_start(&thread).is_ok() => core::mem::forget(thread),
        _ => rt::println!(
            "pipe: no thread to register the root; set-ID starts are refused until it is registered"
        ),
    }
    // The loop is this thread: it works under its budget from here on, and a budget the kernel
    // refuses is a start error, since the thread would run without a limit.
    if rt::budget::bind("pipe", "serve", serve, &start.thread).is_err() {
        return 6;
    }
    rt::println!("pipe: ready");
    #[cfg(feature = "steps")]
    {
        rt::service::report_steps(4);
        rt::service::step_after(steps_parts::after);
        rt::service::table_steps();
    }
    #[cfg(feature = "quiet-steps")]
    rt::service::quiet_steps();
    let _ = rt::service::run_in(&channel, &mut service, config, &mut tables.sessions);
    4
}

struct PipeService {
    pipes: &'static mut Pipes,
    ops: &'static mut LongOps<OPERATIONS>,
    watches: &'static mut pipe::watches::Pool<OPERATIONS>,
    /// The operations that wait, for each root.
    roots: &'static mut Roots<OPERATIONS>,
    /// The service's channel, which its own sessions are copies of.
    channel: ManuallyDrop<Handle<Channel>>,
    level: u8,
    /// The descriptions of the sessions Clone made that sent nothing yet,
    /// by their labels: the session's first request takes them, and the
    /// end of its last copy lets go of them.
    births: &'static mut [Option<Birth>; BIRTHS],
    clones: &'static mut Clones<CLONES>,
    shares: &'static mut Shares<CLONES>,
    named: &'static mut Admissions<Handle<Channel>>,
    io: &'static mut [IoCapture; OPERATIONS],
    passes: &'static mut [Option<Handle<Channel>>; PASSES_MAX],
    pass_kinds: &'static mut [u8; PASSES_MAX],
    parts: &'static mut [Option<Handle<Memory>>; proto_pipe::memfd::PARTS],
    carried: &'static mut Carries<OPERATIONS>,
    /// The slots of the send that is about to wait: `wait` files them under
    /// the operation it makes.
    pending_carry: Option<Carry>,
    /// The copy of the service's channel with NOTIFY, label STEP, and
    /// whether a step was told and not taken.
    step: Handle<Channel>,
    /// The service's own process, to map the page of the generations in,
    /// and its connection to init, which gives the notary session.
    process: ManuallyDrop<Handle<Process>>,
    parent: ManuallyDrop<Handle<Channel>>,
    /// The notary session with the process service (init's VOUCHERS), asked
    /// for at the first IPC call, and the page of the credentials
    /// generations through it.
    notary: Option<Handle<Channel>>,
    generations: Option<Handle<Memory>>,
    step_told: bool,
    /// A step is due that no notification told: the next request or
    /// notification makes it and tries to tell again.
    step_due: bool,
    /// The notary session is to be opened in a turn of the service's own (after its first
    /// client's request, when the process service is up), so that the first call that learns
    /// who its caller is does not pay for the connection and the registration.
    notary_pending: bool,
    /// A client's request has come (`notary_pending` was set for it).
    notary_seen: bool,
    /// A copy of the file service's channel with NOTIFY alone, which its
    /// first BROKER_JOBS brought: told of a job nobody asked it for.
    files_notify: Option<Handle<Channel>>,
}

/// The registrar thread: the connection to init, the loop's channel and its level, which the
/// root is made from, and the thread's stack and message buffer (the page after the main
/// thread's).
static PARENT: AtomicU64 = AtomicU64::new(0);
static CHANNEL: AtomicU64 = AtomicU64::new(0);
static LEVEL: AtomicU64 = AtomicU64::new(1);
/// The root is registered with the process service, which is up then (the registrar's flag).
static PROCESS_SERVICE_UP: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
static REGISTRAR: rt::GuardedStack<{ 16 * 1024 }> = rt::GuardedStack::new();
const REGISTRAR_BUFFER: usize = rt::abi::INIT_MSGBUF as usize + 4096;

extern "C" fn register_root(_: u64) -> ! {
    let parent = Handle::<Channel>::borrowed(rt::abi::Handle(PARENT.load(Ordering::Acquire)));
    let channel = Handle::<Channel>::borrowed(rt::abi::Handle(CHANNEL.load(Ordering::Acquire)));
    let level = LEVEL.load(Ordering::Acquire) as u8;
    rt::roots::keep_flagged(
        &parent,
        &channel,
        proto_pipe::ROOT,
        level,
        "pipe",
        &PROCESS_SERVICE_UP,
    )
}

/// Where the service maps the process service's page of the credentials
/// generations, read-only.
const GENERATIONS_ADDRESS: usize = 0x0F00_0000;

/// The generation of the credentials of the record at `index`, read from
/// the page with no call (Acquire); the page is mapped.
fn generation(index: usize) -> u64 {
    // SAFETY: the page is mapped for reading at GENERATIONS_ADDRESS for the
    // service's life once `generations` is set, which every caller checked;
    // an index below RECORDS is a u64 word inside it.
    unsafe { &*((GENERATIONS_ADDRESS + index * 8) as *const AtomicU64) }.load(Ordering::Acquire)
}

/// Vouch through the notary session: what the process service says of the
/// client whose identity session `identity` is a copy of (none for a
/// channel of anyone else).
fn vouch(
    notary: &Handle<Channel>,
    identity: &Handle<Channel>,
) -> Result<proto_process::WhoReply, Error> {
    let rights = Rights::NOTIFY | Rights::TRANSFER;
    let copy = sys::handle_duplicate(identity, rights)?;
    let request = proto_process::Method::Vouch.header().bytes();
    let reply = sys::send_handles(notary, &request, [copy.erase()]).map_err(|r| r.error)?;
    let mut buffer = [0; rt::abi::MESSAGE_MAX];
    proto_process::WhoReply::read(reply.bytes(&mut buffer)).map_err(|_| Error::BadState)
}

/// ShareHeld through the notary session: what right the record `index`
/// (in the generation its Vouch gave) has to the shared object (`kind`,
/// `key`). None for any answer but a right: STALE, a refusal, no reply.
fn share_held(
    notary: &Handle<Channel>,
    index: u32,
    generation: u64,
    kind: u32,
    key: u64,
) -> Option<proto_process::Held> {
    let mut w = proto_wire::Writer::new();
    proto_process::Method::ShareHeld
        .header()
        .write(&mut w)
        .ok()?;
    proto_process::ShareHeld {
        index,
        generation,
        kind,
        key,
    }
    .write(&mut w)
    .ok()?;
    let reply = sys::send(notary, w.as_bytes()).ok()?;
    let mut buffer = [0; rt::abi::MESSAGE_MAX];
    proto_process::Held::read(reply.bytes(&mut buffer)).ok()
}

/// EACCES as the code of a refusal of the IPC calls.
const NOT_ALLOWED: u32 = proto_pipe::ipc::ERRNO + 13;

fn status(code: u32) -> Answer {
    Answer::Status(Status::from_code(code))
}

fn long_answer(r: &mut Request<'_>, reply: long::Reply<'_>) -> Answer {
    match reply.write(r.reply()) {
        Ok(()) => Answer::Reply(Outgoing::new()),
        Err(status) => Answer::Status(status),
    }
}

impl PipeService {
    /// The notary session (asked of init once) and the page of the
    /// generations mapped through it (Register), once.
    fn notary_ready(&mut self) -> bool {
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

    /// Who the client of `s` is, by the process service: `offered` is the
    /// identity session a request brought, which the session keeps in place
    /// of the one before (an exec moved it to a new image). The answer is
    /// remembered with the generation of the credentials and asked again
    /// only when the page's word moved. NEED_ID for a session that never
    /// brought a copy.
    fn who(
        &mut self,
        s: &mut Session<Client, 0>,
        offered: Option<Handle<Channel>>,
    ) -> Result<Who, u32> {
        let credentials = self.credentials_of(s, offered)?;
        Ok(Who {
            uid: credentials.euid,
            gid: credentials.egid,
            pid: s.data.known.pid().unwrap_or(0),
            ceiling: s.data.known.ceiling().unwrap_or(0),
            hold: false,
        })
    }

    /// The credentials of the client of `s`, as `who` learns them.
    fn credentials_of(
        &mut self,
        s: &mut Session<Client, 0>,
        offered: Option<Handle<Channel>>,
    ) -> Result<Credentials, u32> {
        if let Some(channel) = offered {
            s.data.identity = Some(channel);
            s.data.known = Known::new();
        }
        // Until the root is registered the process service may not be up (in an image without
        // one it never is), and a connection to it waits in init: no call of a client's request
        // waits for it, and a client that has no identity session to show is not asked for one.
        if !PROCESS_SERVICE_UP.load(Ordering::Acquire) {
            return Err(NOT_ALLOWED);
        }
        if s.data.identity.is_none() {
            return Err(NEED_ID);
        }
        if !self.notary_ready() {
            return Err(NOT_ALLOWED);
        }
        let notary = self.notary.as_ref().expect("the notary session");
        let identity = s.data.identity.as_ref().expect("the identity session");
        let mut closed = false;
        let credentials = s
            .data
            .known
            .credentials(generation, || match vouch(notary, identity) {
                Ok(who) => Some(who),
                Err(e) => {
                    closed = e == Error::PeerClosed;
                    None
                }
            });
        if closed {
            // The process service went (it restarts): the next call connects again and maps
            // the page of its generations anew.
            self.notary = None;
            if self.generations.take().is_some() {
                // SAFETY: the page at GENERATIONS_ADDRESS is this service's own mapping, and the
                // next read of it comes after `notary_ready` has mapped it again.
                let _ = unsafe { sys::mem_unmap(&self.process, GENERATIONS_ADDRESS, 4096) };
            }
        }
        credentials.ok_or(NOT_ALLOWED)
    }

    /// The user a Clone of the client of `s` counts for: its real user ID, as the process
    /// service vouched for it (#1835). None in an image without the process service, where
    /// the bound of a tree is the only one. NEED_ID for a client that `asks` to be asked and
    /// has no identity the process service vouches for now; a client that brought one in vain
    /// or does not ask, a program of the 0.11 series, is `UNNAMED`.
    fn creator(
        &mut self,
        s: &mut Session<Client, 0>,
        offered: Option<Handle<Channel>>,
        asks: bool,
    ) -> Result<Option<u32>, u32> {
        // Deliberate break: the clones count by their tree alone.
        if cfg!(feature = "break-pipe-clone-share") || !PROCESS_SERVICE_UP.load(Ordering::Acquire) {
            return Ok(None);
        }
        let offers = offered.is_some();
        match self.credentials_of(s, offered) {
            Ok(credentials) => Ok(Some(credentials.uid)),
            Err(_) if asks && !offers => Err(NEED_ID),
            Err(_) => Ok(Some(UNNAMED)),
        }
    }

    /// The clone `label` ended: its place counts for no user.
    fn end_clone(&mut self, label: u64) {
        if let Some(place) = self.clones.place_of(label) {
            self.shares.release(place);
        }
        self.clones.gone(label);
    }

    /// Whether the client of `s` holds, for writing, the shared object the
    /// words of an address call name (kind, key): the process service
    /// vouches, once for each object while the generation of the client's
    /// record stands (`Known::held`), with no call in between.
    fn holds_for_write(&mut self, s: &mut Session<Client, 0>, call: &Call<'_>) -> bool {
        let w = call.words();
        let (Some(&kind), Some(&key)) = (w.first(), w.get(1)) else {
            return false;
        };
        let Ok(kind) = u32::try_from(kind) else {
            return false;
        };
        let Some(notary) = self.notary.as_ref() else {
            return false;
        };
        s.data
            .known
            .held(generation, kind, key, |index, generation| {
                share_held(notary, index, generation, kind, key)
            })
            == proto_process::Held::Write
    }

    /// Tells each operation `wakes` names that its end changed.
    fn tell(&mut self, wakes: &Wakes) {
        for (label, key) in wakes.iter() {
            if !self.named_tell(label, key) {
                self.ops.tell(label, key);
            }
        }
    }

    /// Tells the loop of a step of the descriptions that sessions which
    /// went let go of, unless one is told already. Were the notification
    /// refused, the step is due all the same: the next request or
    /// notification makes one and tells again (`due`), so no step grows.
    fn kick(&mut self) {
        if self.step_told {
            return;
        }
        if sys::notify(&self.step, 1).is_ok() {
            self.step_told = true;
            self.step_due = false;
        } else {
            self.step_due = true;
        }
    }

    /// The step a refused notification left due, after a request or
    /// another notification.
    fn due(&mut self) {
        if self.step_due && !self.step_told {
            self.step_due = false;
            rt::service::step_own();
            if self.watch_turn() {
                return;
            }
            let mut wakes = Wakes::default();
            let more = self.cleanup_step(&mut wakes);
            self.tell(&wakes);
            if more {
                self.kick();
            }
        }
    }

    /// The turn of the service's own for a watch whose subscriptions no
    /// step has made yet or finished: one portion of at most `WATCH_STEP_QUEUES`
    /// queues and nothing else in this turn. A refused portion marks the
    /// record (`Take` answers AGAIN) and tells the waiter. After the last
    /// portion the readiness of the set is checked once more, for a change
    /// of a queue that was not subscribed yet when it happened. Returns
    /// whether the turn was this (the next turn is kicked).
    fn watch_turn(&mut self) -> bool {
        let Some((label, key, at)) = self.watches.pending() else {
            return false;
        };
        #[cfg(feature = "steps")]
        let began = rt::time::now();
        rt::service::step_own();
        if !self.ops.waits(label, key) {
            // The operation is gone: nothing is left to subscribe for.
            self.watches.complete(at);
            self.kick();
            return true;
        }
        let ops = &self.ops;
        let named = &self.named;
        let tell = match self.watches.portion(
            at,
            self.pipes,
            |(l, k)| ops.waits(l, k) || named.alive(l, k),
            true,
        ) {
            Ok(portion) => {
                rt::service::step_detail(portion.subscribed as u64);
                portion.ready
            }
            Err(_) => {
                self.watches.refuse(label, key);
                true
            }
        };
        if tell {
            self.ops.tell(label, key);
        }
        self.kick();
        #[cfg(feature = "steps")]
        {
            let turn = rt::time::now() - began;
            let live = self.watches.live();
            let waiting = match (
                self.watches.queues(label, key),
                self.watches.get(label, key),
            ) {
                (Some(queues), Some(set)) => pipe::watches::unique_queues(&queues[..set.len])
                    .map(|queue| self.pipes.queue_waiters(queue))
                    .sum(),
                _ => 0,
            };
            steps_parts::turn(turn, live, waiting);
        }
        true
    }

    /// One reverse subscription and one deferred description per step.
    fn cleanup_step(&mut self, wakes: &mut Wakes) -> bool {
        if let Some((label, key, end)) = self.watches.cleanup() {
            self.pipes.unwait(end, (label, key));
        }
        let named_due = self.named_cleanup();
        let more = self.pipes.step(wakes) || self.watches.cleanup_due() || named_due;
        // A message that held a pass went with its socket: the handle closes
        // (at most one in a step, as the other descriptions go).
        if let Some(slot) = self.pipes.pass_closing() {
            self.passes[slot] = None;
        }
        // So is the handle of a part of a memfd that went.
        if let Some(mut mask) = self.pipes.part_closing() {
            while mask != 0 {
                self.parts[mask.trailing_zeros() as usize] = None;
                mask &= mask - 1;
            }
        }
        self.tell_files();
        more
    }

    /// Tells the file service there are jobs for the files of segments, whoever
    /// made them (a call of the library is the fast way, this is the sure one):
    /// by a notification, which never waits, so the pipe service waits for no
    /// call of the file service. The mark stays where the notification could
    /// not be sent.
    fn tell_files(&mut self) {
        if self.pipes.ipc_notify_pending()
            && let Some(files) = &self.files_notify
            && sys::notify(files, proto_pipe::jobs::NOTIFY_BIT).is_ok()
        {
            self.pipes.ipc_notify_done();
        }
    }

    /// BROKER_JOBS: the jobs for the files of segments, to the file service
    /// on its broker session alone.
    fn broker_jobs(&mut self, r: &mut Request<'_>) -> Answer {
        if r.label() & (proto_pipe::RAM_BROKER | OWN) != proto_pipe::RAM_BROKER {
            return status(proto_pipe::BAD_FD);
        }
        let flags = match proto_pipe::jobs::parse_request(r.body()) {
            Ok(flags) => flags,
            Err(status) => return Answer::Status(status),
        };
        let brings = flags & proto_pipe::jobs::BRINGS_NOTIFY != 0;
        if r.handles.len() != usize::from(brings) {
            return Answer::Status(Status::BadSize);
        }
        if brings {
            match r.handles.take::<Channel>(0) {
                Ok(handle) => self.files_notify = Some(handle),
                Err(e) => return Answer::Status(Status::Kernel(e)),
            }
        }
        let (jobs, more) = self.pipes.ipc_take_jobs();
        if !more {
            self.pipes.ipc_notify_done();
        }
        let w = r.reply();
        if w.u32(0).is_err() || proto_pipe::jobs::write_reply(more, &jobs, w).is_err() {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply(Outgoing::new())
    }

    /// One operation of the session `s` is over (`finished`): it waits no
    /// more for its root.
    fn over(&mut self, s: &mut Session<Client, 0>, finished: bool) {
        if finished {
            s.data.waiting -= 1;
            self.roots.give(s.data.root, 1);
        }
    }

    /// Every operation of the session `s` goes (it went, or Abandon).
    fn abandon(&mut self, s: &mut Session<Client, 0>) {
        self.named.retire(s.label());
        if self.named.cleanup_due() {
            self.kick();
        }
        self.watches.retire(s.label());
        if self.watches.cleanup_due() {
            self.kick();
        }
        // The handles of passes the session's sends hold go with them.
        for idx in 0..OPERATIONS {
            if self.carried.get(idx).n != 0 && self.carried.get(idx).label == s.label() {
                self.drop_carry(idx);
            }
        }
        self.ops.gone(&mut s.data.long);
        self.pipes.ipc_forget(s.label());
        self.roots
            .give(s.data.root, core::mem::take(&mut s.data.waiting));
    }

    /// The handle with NOTIFY a take brought, the first time.
    fn notify_of(r: &mut Request<'_>, take: bool) -> Result<Option<Handle<Channel>>, Answer> {
        if !take || r.handles.is_empty() {
            return Ok(None);
        }
        r.handles
            .take::<Channel>(0)
            .map(Some)
            .map_err(|e| Answer::Status(Status::Kernel(e)))
    }

    /// The IPC operation `key` of `label` waits no more; a wake a named
    /// semaphore gave it goes on to the next waiter.
    fn ipc_done(&mut self, label: u64, key: u64) {
        let mut wakes = Wakes::default();
        self.pipes.ipc_wait_done(label, key, &mut wakes);
        self.tell(&wakes);
    }

    /// The operation `key` of `label` at `end` is over.
    fn finish(&mut self, s: &mut Session<Client, 0>, key: Option<u64>, end: u32) {
        if let Some(key) = key {
            self.drop_carry(((key & 0xffff_ffff) - 1) as usize);
            let label = s.label();
            let finished = self.ops.finish(&mut s.data.long, label, key);
            self.over(s, finished);
            self.ipc_done(label, key);
            let capture = &mut self.io[((key & 0xffff_ffff) - 1) as usize];
            let queue = if capture.key == key {
                let queue = capture.queue;
                *capture = IoCapture::EMPTY;
                queue
            } else {
                end
            };
            self.pipes.unwait(queue, (label, key));
        }
    }

    /// A read or write that found nothing to do: a start makes the
    /// operation and has it wait at `end` (WAIT k); a take keeps the
    /// handle it brought (ARMED) or waits on with the one it has.
    fn wait(
        &mut self,
        s: &mut Session<Client, 0>,
        r: &mut Request<'_>,
        key: Option<u64>,
        endpoint: Endpoint,
        notify: Option<Handle<Channel>>,
        queue: Option<u32>,
    ) -> Answer {
        let label = s.label();
        let end = match queue.map_or_else(|| self.pipes.queue_end(endpoint), Ok) {
            Ok(end) => end,
            Err(code) => return status(code),
        };
        match key {
            None => {
                if !self.named_room() {
                    return status(proto_pipe::AGAIN);
                }
                if let Err(code) = self.roots.take(s.data.root) {
                    return status(code);
                }
                let key = match self.ops.start(&mut s.data.long, label) {
                    Ok(key) => key,
                    Err(e) => {
                        self.roots.give(s.data.root, 1);
                        return Answer::Status(Status::Kernel(e));
                    }
                };
                s.data.waiting += 1;
                self.io[((key & 0xffff_ffff) - 1) as usize] = IoCapture {
                    key,
                    endpoint,
                    queue: end,
                };
                if let Some(carry) = self.pending_carry.take() {
                    self.carried
                        .file(((key & 0xffff_ffff) - 1) as usize, label, carry);
                }
                let ops = &self.ops;
                let named = &self.named;
                if let Err(code) = self.pipes.wait(end, (label, key), |(l, k)| {
                    ops.waits(l, k) || named.alive(l, k)
                }) {
                    let finished = self.ops.finish(&mut s.data.long, label, key);
                    self.over(s, finished);
                    self.drop_carry(((key & 0xffff_ffff) - 1) as usize);
                    return status(code);
                }
                long_answer(r, long::Reply::Wait(key))
            }
            Some(key) => {
                match notify {
                    Some(handle) => {
                        if let Err(e) = self.ops.arm(label, key, handle) {
                            return Answer::Status(Status::Kernel(e));
                        }
                    }
                    None => self.ops.untell(label, key),
                }
                long_answer(r, long::Reply::Armed)
            }
        }
    }

    /// READ_START (`take` false) or READ_TAKE.
    fn read(&mut self, s: &mut Session<Client, 0>, r: &mut Request<'_>, take: bool) -> Answer {
        let (read, endpoint) = match Read::parse_endpoint(r.body(), take) {
            Ok(read) => read,
            Err(status) => return Answer::Status(status),
        };
        let notify = match Self::notify_of(r, take) {
            Ok(notify) => notify,
            Err(answer) => return answer,
        };
        if let Some(key) = read.key
            && (!self.ops.waits(s.label(), key)
                || self.watches.get(s.label(), key).is_some()
                || ((endpoint.is_named() || endpoint.is_sock() || endpoint.is_event())
                    && self.io[((key & 0xffff_ffff) - 1) as usize].endpoint != endpoint))
        {
            return Answer::Status(Status::Kernel(Error::BadState));
        }
        let mut out = [0; MAX_READ];
        let mut wakes = Wakes::default();
        let got = self.pipes.read_endpoint(
            &s.data.held,
            endpoint,
            &mut out[..read.count as usize],
            &mut wakes,
        );
        self.tell(&wakes);
        match got {
            Ok(Some(n)) => {
                self.finish(s, read.key, read.end);
                long_answer(r, long::Reply::Ready(&out[..n]))
            }
            Err(code) => {
                self.finish(s, read.key, read.end);
                status(code)
            }
            Ok(None) => self.wait(s, r, read.key, endpoint, notify, None),
        }
    }

    /// A page is borrowed for one turn. A blocked writer resends it on TAKE.
    #[inline(never)]
    fn write_page(
        &mut self,
        s: &mut Session<Client, 0>,
        r: &mut Request<'_>,
        take: bool,
    ) -> Answer {
        let (write, endpoint) = match Write::parse_endpoint(r.body(), take) {
            Ok(pair) => pair,
            Err(e) => return Answer::Status(e),
        };
        let Ok(count) = <[u8; 4]>::try_from(write.bytes) else {
            return Answer::Status(Status::BadSize);
        };
        let n = u32::from_le_bytes(count) as usize;
        const PAGE: usize = proto_pipe::ATOMIC;
        const AT: usize = 0x0F20_0000;
        if !(1..=PAGE + 1).contains(&n)
            || endpoint.is_sock()
            || endpoint.is_event()
            || endpoint.is_memfd()
            || !self.take_ok(s, write.key, endpoint)
            || r.handles.len() > 1 + usize::from(take)
        {
            return Answer::Status(Status::BadSize);
        }
        let page = match r.handles.take::<Memory>(0) {
            Ok(h) => h,
            Err(e) => return Answer::Status(Status::Kernel(e)),
        };
        let notify = if r.handles.len() == 2 {
            match r.handles.take::<Channel>(1) {
                Ok(h) => Some(h),
                Err(e) => return Answer::Status(Status::Kernel(e)),
            }
        } else {
            None
        };
        // The service reads the page with no way to answer a fault, so it maps
        // only an object of exactly one page whose frame exists. No call
        // shrinks an object or takes a committed frame from it (the frames
        // stay until the last reference goes, and this handle is one), so the
        // answer holds for the mapping and the read that follow.
        let sound =
            sys::memory_info(&page).is_ok_and(|info| info.size == PAGE as u64 && info.pages == 1);
        if !sound && !cfg!(feature = "break-pipe-page-unchecked") {
            return Answer::Status(Status::BadSize);
        }
        if let Err(e) = sys::mem_map(
            &self.process,
            &page,
            0,
            PAGE as u64,
            AT,
            rt::abi::Access::Read,
        ) {
            return Answer::Status(Status::Kernel(e));
        }
        // A count of PAGE+1 selects partial progress. The ring holds at most
        // PAGE bytes, so the extra byte can never enter it.
        // Keep word alignment: strict-alignment builds split a store to
        // a byte array into eight stores, exceeding the service budget.
        let mut copy = [0u64; PAGE / 8 + 1];
        for (i, word) in copy[..n.min(PAGE).div_ceil(8)].iter_mut().enumerate() {
            // SAFETY: the mapped page is aligned and readable throughout this
            // turn. Atomic loads tolerate a caller retaining a writable alias.
            *word = unsafe { &*((AT + i * 8) as *const AtomicU64) }.load(Ordering::Relaxed);
        }
        // SAFETY: no reference to the page survives the copy.
        if let Err(e) = unsafe { sys::mem_unmap(&self.process, AT, PAGE as u64) } {
            return Answer::Status(Status::Kernel(e));
        }
        // SAFETY: the local words are initialized and cover n bytes.
        let bytes = unsafe { core::slice::from_raw_parts(copy.as_ptr().cast::<u8>(), n) };
        self.put_write(s, r, endpoint, write.key, notify, bytes)
    }

    /// WRITE_START (`take` false) or WRITE_TAKE.
    fn write(&mut self, s: &mut Session<Client, 0>, r: &mut Request<'_>, take: bool) -> Answer {
        let (write, endpoint) = match Write::parse_endpoint(r.body(), take) {
            Ok(write) => write,
            Err(status) => return Answer::Status(status),
        };
        let notify = match Self::notify_of(r, take) {
            Ok(notify) => notify,
            Err(answer) => return answer,
        };
        if let Some(key) = write.key
            && (!self.ops.waits(s.label(), key)
                || self.watches.get(s.label(), key).is_some()
                || ((endpoint.is_named() || endpoint.is_sock() || endpoint.is_event())
                    && self.io[((key & 0xffff_ffff) - 1) as usize].endpoint != endpoint))
        {
            return Answer::Status(Status::Kernel(Error::BadState));
        }
        self.put_write(s, r, endpoint, write.key, notify, write.bytes)
    }

    fn put_write(
        &mut self,
        s: &mut Session<Client, 0>,
        r: &mut Request<'_>,
        endpoint: Endpoint,
        key: Option<u64>,
        notify: Option<Handle<Channel>>,
        bytes: &[u8],
    ) -> Answer {
        let mut wakes = Wakes::default();
        let put = self
            .pipes
            .write_endpoint(&s.data.held, endpoint, bytes, &mut wakes);
        self.tell(&wakes);
        match put {
            Ok(Some(n)) => {
                self.finish(s, key, endpoint.id);
                long_answer(r, long::Reply::Ready(&(n as u32).to_le_bytes()))
            }
            Err(code) => {
                self.finish(s, key, endpoint.id);
                status(code)
            }
            Ok(None) => self.wait(s, r, key, endpoint, notify, None),
        }
    }

    /// READ_CANCEL or WRITE_CANCEL: the operation goes, with no effect.
    fn cancel(&mut self, s: &mut Session<Client, 0>, r: &mut Request<'_>) -> Answer {
        let (cancel, endpoint) = match Cancel::parse_endpoint(r.body()) {
            Ok(cancel) => cancel,
            Err(status) => return Answer::Status(status),
        };
        let label = s.label();
        if self.watches.get(label, cancel.key).is_some() {
            return Answer::Status(Status::Kernel(Error::BadState));
        }
        if !self.ops.finish(&mut s.data.long, label, cancel.key) {
            return Answer::Status(Status::Kernel(Error::BadState));
        }
        self.drop_carry(((cancel.key & 0xffff_ffff) - 1) as usize);
        self.over(s, true);
        self.ipc_done(label, cancel.key);
        // The end the operation waits at is the one its start named; a
        // cancel that names the other leaves no waiter behind either.
        let capture = &mut self.io[((cancel.key & 0xffff_ffff) - 1) as usize];
        let queue = if capture.key == cancel.key {
            let queue = capture.queue;
            *capture = IoCapture::EMPTY;
            queue
        } else {
            endpoint.id
        };
        self.pipes.unwait(queue, (label, cancel.key));
        self.pipes.unwait(queue ^ 1, (label, cancel.key));
        long_answer(r, long::Reply::Cancelled)
    }

    /// The answer `ready`, with the write counts of the eventfds when the set asked for them.
    fn watch_ready(
        r: &mut Request<'_>,
        ready: watch::Ready,
        counts: Option<&[u32; watch::MAX]>,
    ) -> Answer {
        let mut body = proto_wire::Writer::new();
        let written = match counts {
            Some(counts) => ready.write_counted(counts, &mut body),
            None => ready.write(&mut body),
        };
        if let Err(status) = written {
            return Answer::Status(status);
        }
        long_answer(r, long::Reply::Ready(body.as_bytes()))
    }

    fn watch_start(&mut self, s: &mut Session<Client, 0>, r: &mut Request<'_>) -> Answer {
        #[cfg(feature = "steps")]
        let t_begin = rt::time::now();
        #[cfg(feature = "watch-readout")]
        let times_begin = steps_parts::times();
        let set = match proto_pipe::WatchSet::parse(r.body()) {
            Ok(set) if r.handles.is_empty() => set,
            _ => return Answer::Status(Status::BadSize),
        };
        #[cfg(feature = "steps")]
        let t_parse = rt::time::now();
        let mut queues = [0u16; watch::MAX];
        let mut ready = watch::Ready {
            len: set.len,
            events: [0; watch::MAX],
        };
        // The counts of the eventfds are touched by a set that asks for them alone.
        let mut counts = if set.wants_seq() {
            Some([0u32; watch::MAX])
        } else {
            None
        };
        for (i, queue) in queues.iter_mut().enumerate().take(set.len) {
            let endpoint = set.endpoint(i);
            let (canonical, events) = match self.pipes.watch_endpoint(&s.data.held, endpoint) {
                Ok(value) => value,
                Err(code) => return status(code),
            };
            *queue = canonical as u16;
            let asked = set.items[i].events;
            ready.events[i] = events & (asked & watch::WIRE_EVENTS | watch::ALWAYS);
            // An eventfd by edge: the count of its writes (`watch::SEQ`, `watch::SINCE`).
            if let Some(counts) = counts.as_mut()
                && asked & (watch::SEQ | watch::SINCE) != 0
                && let Some(now) = self.pipes.queue_count(canonical)
            {
                if asked & watch::SINCE != 0 && now == set.since(i) {
                    ready.events[i] &= !watch::READ;
                }
                if ready.events[i] != 0 {
                    counts[i] = now;
                }
            }
        }
        rt::service::step_detail(set.len as u64);
        if ready.any() {
            return Self::watch_ready(r, ready, counts.as_ref());
        }
        if !self.named_room() {
            return status(proto_pipe::AGAIN);
        }
        if let Err(code) = self.roots.take(s.data.root) {
            return status(code);
        }
        let label = s.label();
        let key = match self.ops.start(&mut s.data.long, label) {
            Ok(key) => key,
            Err(error) => {
                self.roots.give(s.data.root, 1);
                return Answer::Status(Status::Kernel(error));
            }
        };
        s.data.waiting += 1;
        #[cfg(feature = "steps")]
        let t_ready = rt::time::now();
        let placed = self.watches.insert(label, key, &set, &queues);
        #[cfg(feature = "steps")]
        let t_insert = rt::time::now();
        let Some(at) = placed else {
            // Nothing is subscribed yet: the operation only goes.
            let finished = self.ops.finish(&mut s.data.long, label, key);
            self.over(s, finished);
            return status(proto_pipe::AGAIN);
        };
        let ops = &self.ops;
        let named = &self.named;
        let alive = |(l, k): (u64, u64)| ops.waits(l, k) || named.alive(l, k);
        let refusal = if self.watches.wanted(at) <= pipe::watches::WATCH_STEP_QUEUES {
            // A set of few queues is subscribed at once, and a full queue
            // refuses the start, as it always did.
            self.watches.portion(at, self.pipes, alive, false).err()
        } else if !pipe::watches::unique_queues(&queues[..set.len])
            .all(|queue| self.pipes.has_room(queue, alive))
        {
            // A larger set only has its room checked here (nothing is
            // subscribed), so that a start at queues which are all taken
            // is refused here too. Its queues are subscribed by the turns of
            // the service's own, a portion of `WATCH_STEP_QUEUES` each
            // (`watch_turn`); `Take` computes the readiness of the whole set
            // meanwhile, and answers AGAIN if a later portion was refused.
            Some(proto_pipe::AGAIN)
        } else {
            self.kick();
            None
        };
        if let Some(code) = refusal {
            // Only the queues subscribed so far come off: none on the path
            // of a larger set.
            for queue in
                pipe::watches::unique_queues(&queues[..set.len]).take(self.watches.registered(at))
            {
                self.pipes.unwait(queue, (label, key));
            }
            self.watches.remove_at(at);
            let finished = self.ops.finish(&mut s.data.long, label, key);
            self.over(s, finished);
            return status(code);
        }
        #[cfg(feature = "steps")]
        if set.len > 16 {
            steps_parts::record(
                [t_parse, t_ready, t_insert, rt::time::now()],
                t_begin,
                #[cfg(feature = "watch-readout")]
                times_begin,
            );
        }
        long_answer(r, long::Reply::Wait(key))
    }

    fn watch_keyed(
        &mut self,
        s: &mut Session<Client, 0>,
        r: &mut Request<'_>,
        cancel: bool,
    ) -> Answer {
        let key = match watch::key(r.body()) {
            Ok(key) => key,
            Err(status) => return Answer::Status(status),
        };
        let label = s.label();
        let Some((set, refused)) = self
            .watches
            .get_state(label, key)
            .map(|(set, refused)| (*set, refused))
            .filter(|_| self.ops.waits(label, key))
        else {
            return Answer::Status(Status::Kernel(Error::BadState));
        };
        if !cancel && refused {
            // A later portion of the subscriptions was refused.
            return status(proto_pipe::AGAIN);
        }
        if cancel {
            if !r.handles.is_empty() {
                return Answer::Status(Status::BadSize);
            }
        } else {
            if r.handles.len() > 1 {
                return Answer::Status(Status::BadSize);
            }
            if !r.handles.is_empty()
                && !matches!(r.handles.info(0), Some((rt::abi::ObjectKind::Channel, rights)) if rights.contains(Rights::NOTIFY))
            {
                return Answer::Status(Status::BadSize);
            }
            let notify = match Self::notify_of(r, true) {
                Ok(notify) => notify,
                Err(answer) => return answer,
            };
            match notify {
                Some(handle) => {
                    if let Err(error) = self.ops.arm(label, key, handle) {
                        return Answer::Status(Status::Kernel(error));
                    }
                }
                None => self.ops.untell(label, key),
            }
        }
        rt::service::step_detail(set.len as u64);
        let mut counts = if set.wants_seq() {
            Some([0u32; watch::MAX])
        } else {
            None
        };
        let ready = match counts.as_mut() {
            Some(counts) => set.ready_counted(
                |endpoint| self.pipes.readiness_endpoint(&s.data.held, endpoint),
                |endpoint| {
                    self.pipes
                        .watch_endpoint(&s.data.held, endpoint)
                        .ok()
                        .and_then(|(queue, _)| self.pipes.queue_count(queue))
                },
                counts,
            ),
            None => set.ready(|endpoint| self.pipes.readiness_endpoint(&s.data.held, endpoint)),
        };
        if cancel {
            let at = self.watches.place(label, key).unwrap();
            let queues = *self.watches.queues_at(at).unwrap();
            for queue in
                pipe::watches::unique_queues(&queues[..set.len]).take(self.watches.registered(at))
            {
                self.pipes.unwait(queue, (label, key));
            }
            self.watches.remove_at(at);
            let finished = self.ops.finish(&mut s.data.long, label, key);
            self.over(s, finished);
            Self::watch_ready(r, ready, counts.as_ref())
        } else if ready.any() {
            Self::watch_ready(r, ready, counts.as_ref())
        } else {
            long_answer(r, long::Reply::Armed)
        }
    }

    /// IPC (`take` false) or IPC_TAKE: the message queues, semaphores and
    /// shared memory segments (proto_pipe::ipc).
    fn ipc(&mut self, s: &mut Session<Client, 0>, r: &mut Request<'_>, take: bool) -> Answer {
        let call = match Call::parse(r.body(), take) {
            Ok(call) => call,
            Err(status) => return Answer::Status(status),
        };
        let long = ipc_op::is_long(call.op);
        rt::service::step_detail(u64::from(call.op));
        if take && !long {
            return Answer::Status(Status::BadSize);
        }
        let endpoint = Endpoint::anonymous(IPC_TAG | call.op);
        // The handles: the caller's identity session when the request says
        // so, then the labelled copy of a first take.
        let (offered, notify) = {
            let count = r.handles.len();
            let (identity, notify) = (usize::from(call.id), usize::from(take));
            if count > identity + notify || (count < identity) || (notify == 0 && count > identity)
            {
                return Answer::Status(Status::BadSize);
            }
            let first = |r: &mut Request<'_>, i: usize| {
                r.handles
                    .take::<Channel>(i)
                    .map_err(|e| Answer::Status(Status::Kernel(e)))
            };
            let offered = if call.id {
                match first(r, 0) {
                    Ok(h) => Some(h),
                    Err(a) => return a,
                }
            } else {
                None
            };
            let notify = if count > identity {
                match first(r, identity) {
                    Ok(h) => Some(h),
                    Err(a) => return a,
                }
            } else {
                None
            };
            (offered, notify)
        };
        if !self.take_ok(s, call.key, endpoint) {
            return Answer::Status(Status::Kernel(Error::BadState));
        }
        let mut who = match self.who(s, offered) {
            Ok(who) => who,
            Err(code) => {
                if long {
                    self.finish(s, call.key, endpoint.id);
                }
                return status(code);
            }
        };
        // A wait or wake by address is the right of a process that holds the
        // object of the key (the process service vouches), never of whoever
        // names a key.
        if matches!(call.op, ipc_op::ADDR_WAIT | ipc_op::ADDR_WAKE) {
            who.hold = self.holds_for_write(s, &call);
        }
        if call.op == ipc_op::MQ_OPEN
            && s.data.held.count() + self.named.reservations(s.label()) + 1 > HELD_MAX
        {
            return status(proto_pipe::MFILE);
        }
        let mut out = Out::new();
        let mut wakes = Wakes::default();
        let (label, root) = (r.label(), s.data.root);
        let flow = self.pipes.ipc_call(
            &mut s.data.held,
            label,
            root,
            &call,
            who,
            &mut out,
            &mut wakes,
        );
        self.tell(&wakes);
        self.tell_files();
        match flow {
            Ok(Flow::Done) => {
                if long {
                    self.finish(s, call.key, endpoint.id);
                    let mut w = proto_wire::Writer::new();
                    if out.answer().write(&mut w).is_err() {
                        return Answer::Status(Status::BadSize);
                    }
                    long_answer(r, long::Reply::Ready(w.as_bytes()))
                } else {
                    let w = r.reply();
                    if w.u32(0).is_err() || out.answer().write(w).is_err() {
                        return Answer::Status(Status::BadSize);
                    }
                    Answer::Reply(Outgoing::new())
                }
            }
            Ok(Flow::Wait { queue, block }) => {
                if !long {
                    return Answer::Status(Status::BadSize);
                }
                self.ipc_wait(s, r, call.key, endpoint, notify, queue, block)
            }
            Err(code) => {
                if long {
                    self.finish(s, call.key, endpoint.id);
                }
                status(code)
            }
        }
    }

    /// A call of the IPC methods that found it must wait: a start makes the
    /// operation and has it wait at `queue` (WAIT k); a take keeps the
    /// handle it brought (ARMED) or waits on with the one it has.
    #[allow(clippy::too_many_arguments)]
    fn ipc_wait(
        &mut self,
        s: &mut Session<Client, 0>,
        r: &mut Request<'_>,
        key: Option<u64>,
        endpoint: Endpoint,
        notify: Option<Handle<Channel>>,
        queue: u32,
        block: Block,
    ) -> Answer {
        let label = s.label();
        match key {
            None => {
                if !self.named_room() {
                    return status(proto_pipe::AGAIN);
                }
                if let Err(code) = self.roots.take(s.data.root) {
                    return status(code);
                }
                let key = match self.ops.start(&mut s.data.long, label) {
                    Ok(key) => key,
                    Err(e) => {
                        self.roots.give(s.data.root, 1);
                        return Answer::Status(Status::Kernel(e));
                    }
                };
                s.data.waiting += 1;
                self.io[((key & 0xffff_ffff) - 1) as usize] = IoCapture {
                    key,
                    endpoint,
                    queue,
                };
                let ops = &self.ops;
                let named = &self.named;
                // A waiter for a named semaphore stands in the table of the
                // counted waits alone (`Ipc::named_balance`).
                let listed = if matches!(block, Block::Named(_) | Block::Addr(_)) {
                    Ok(())
                } else {
                    self.pipes.wait(queue, (label, key), |(l, k)| {
                        ops.waits(l, k) || named.alive(l, k)
                    })
                };
                if let Err(code) = listed {
                    self.io[((key & 0xffff_ffff) - 1) as usize] = IoCapture::EMPTY;
                    let finished = self.ops.finish(&mut s.data.long, label, key);
                    self.over(s, finished);
                    return status(code);
                }
                self.pipes.ipc_note_wait(label, key, queue, block);
                long_answer(r, long::Reply::Wait(key))
            }
            Some(key) => {
                match notify {
                    Some(handle) => {
                        if let Err(e) = self.ops.arm(label, key, handle) {
                            return Answer::Status(Status::Kernel(e));
                        }
                    }
                    None => self.ops.untell(label, key),
                }
                long_answer(r, long::Reply::Armed)
            }
        }
    }

    /// IPC_CANCEL: the operation goes, with no effect.
    fn ipc_cancel(&mut self, s: &mut Session<Client, 0>, r: &mut Request<'_>) -> Answer {
        let key = match proto_pipe::ipc::cancel_key(r.body()) {
            Ok(key) => key,
            Err(status) => return Answer::Status(status),
        };
        let label = s.label();
        // An operation that ended with an error is over already, and the
        // client's cancel after that error finds nothing to cancel: it is
        // answered all the same, and the client returns its error.
        if !self.ops.finish(&mut s.data.long, label, key) {
            return long_answer(r, long::Reply::Cancelled);
        }
        self.over(s, true);
        self.ipc_done(label, key);
        let capture = &mut self.io[((key & 0xffff_ffff) - 1) as usize];
        if capture.key == key {
            let queue = capture.queue;
            *capture = IoCapture::EMPTY;
            self.pipes.unwait(queue, (label, key));
        }
        long_answer(r, long::Reply::Cancelled)
    }

    /// The socket calls that answer at once: the body after the socket.
    fn sock_call(&mut self, s: &mut Session<Client, 0>, r: &mut Request<'_>, m: Method) -> Answer {
        // The calls that snapshot the caller's credentials (SO_PEERCRED) may bring a copy of the
        // identity session of its process as their one handle; a session that has none yet is
        // told NEED_ID and the layer repeats the call with the copy. Any other failure to learn
        // who the caller is leaves the socket without a snapshot: a connect never fails for it.
        let snapshot = matches!(
            m,
            Method::SockPair | Method::SockListen | Method::SockConnect
        );
        let cred = if snapshot {
            let offered = match r.handles.len() {
                0 => None,
                1 => match r.handles.take::<Channel>(0) {
                    Ok(h) => Some(h),
                    Err(e) => return Answer::Status(Status::Kernel(e)),
                },
                _ => return Answer::Status(Status::BadSize),
            };
            let who = self
                .who(s, offered)
                .map(|who| Cred::of(who.pid, who.uid, who.gid));
            match pipe::sockets::snapshot_of(who, NEED_ID) {
                Ok(cred) => cred,
                Err(code) => return status(code),
            }
        } else if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        } else {
            Cred::NONE
        };
        let mut body = r.body();
        let label = r.label();
        let mut wakes = Wakes::default();
        let answer = (|| -> Result<Answer, Answer> {
            let held_room = s.data.held.count() + self.named.reservations(s.label());
            match m {
                Method::SockCreate | Method::SockPair => {
                    let domain = body.u32().map_err(Answer::Status)?;
                    let kind = body.u32().map_err(Answer::Status)?;
                    let flags = body.u32().map_err(Answer::Status)?;
                    body.finish().map_err(Answer::Status)?;
                    let pair = m == Method::SockPair;
                    if held_room + 1 + usize::from(pair) > HELD_MAX {
                        return Ok(status(proto_pipe::MFILE));
                    }
                    let root = s.data.root;
                    if pair {
                        match self.pipes.sock_pair(
                            &mut s.data.held,
                            label,
                            root,
                            domain,
                            kind,
                            flags,
                            cred,
                        ) {
                            Ok((a, b)) => Ok(words(r, &[a, b])),
                            Err(code) => Ok(status(code)),
                        }
                    } else {
                        match self.pipes.sock_create(
                            &mut s.data.held,
                            label,
                            root,
                            domain,
                            kind,
                            flags,
                        ) {
                            Ok(id) => Ok(words(r, &[id])),
                            Err(code) => Ok(status(code)),
                        }
                    }
                }
                _ => {
                    let end = Endpoint::parse(&mut body).map_err(Answer::Status)?;
                    let held = &s.data.held;
                    let result: Result<Option<u32>, u32> = match m {
                        Method::SockBind => {
                            let addr = Addr::read(&mut body).map_err(Answer::Status)?;
                            body.finish().map_err(Answer::Status)?;
                            self.pipes.sock_bind(held, end, addr).map(|()| None)
                        }
                        Method::SockListen => {
                            let backlog = body.u32().map_err(Answer::Status)?;
                            body.finish().map_err(Answer::Status)?;
                            let _ = self.pipes.sock_snapshot(held, end, cred);
                            self.pipes.sock_listen(held, end, backlog).map(|()| None)
                        }
                        Method::SockConnect => {
                            let addr = Addr::read(&mut body).map_err(Answer::Status)?;
                            body.finish().map_err(Answer::Status)?;
                            let _ = self.pipes.sock_snapshot(held, end, cred);
                            match self.pipes.sock_connect(held, end, addr, &mut wakes) {
                                Ok(None) => Ok(None),
                                // The layer connects again as a long operation.
                                Ok(Some(_)) => Err(proto_pipe::sock::CONNECT_WAIT),
                                Err(code) => Err(code),
                            }
                        }
                        Method::SockShutdown => {
                            let how = body.u32().map_err(Answer::Status)?;
                            body.finish().map_err(Answer::Status)?;
                            self.pipes
                                .sock_shutdown(held, end, how, &mut wakes)
                                .map(|()| None)
                        }
                        Method::SockName => {
                            let peer = body.u32().map_err(Answer::Status)?;
                            body.finish().map_err(Answer::Status)?;
                            return match self.pipes.sock_name(held, end, peer != 0) {
                                Ok(addr) => {
                                    let w = r.reply();
                                    if w.u32(0).is_err() || addr.write(w).is_err() {
                                        return Ok(Answer::Status(Status::BadSize));
                                    }
                                    Ok(Answer::Reply(Outgoing::new()))
                                }
                                Err(code) => Ok(status(code)),
                            };
                        }
                        _ => {
                            let option = body.u32().map_err(Answer::Status)?;
                            let set = body.u32().map_err(Answer::Status)?;
                            let value = body.u32().map_err(Answer::Status)?;
                            body.finish().map_err(Answer::Status)?;
                            if option == proto_pipe::sock::OPT_PEERCRED {
                                if set != 0 {
                                    return Ok(status(proto_pipe::sock::NO_OPTION));
                                }
                                return Ok(match self.pipes.sock_peercred(held, end) {
                                    Ok(c) => words(r, &[c.pid, c.uid, c.gid]),
                                    Err(code) => status(code),
                                });
                            }
                            self.pipes
                                .sock_option(held, end, option, set != 0, value)
                                .map(Some)
                        }
                    };
                    Ok(match result {
                        Ok(None) => Answer::Status(Status::Ok),
                        Ok(Some(value)) => words(r, &[value]),
                        Err(code) => status(code),
                    })
                }
            }
        })();
        self.tell(&wakes);
        answer.unwrap_or_else(|a| a)
    }

    /// The key of a take and the socket of a long socket call's body.
    fn sock_key(
        &mut self,
        s: &Session<Client, 0>,
        body: &mut proto_wire::Reader<'_>,
        take: bool,
    ) -> Result<(Option<u64>, Endpoint), Answer> {
        let key = if take {
            Some(body.u64().map_err(Answer::Status)?)
        } else {
            None
        };
        let _ = s;
        let end = Endpoint::parse(body).map_err(Answer::Status)?;
        Ok((key, end))
    }

    /// Whether a take names an operation this session waits in, at this end.
    fn take_ok(&self, s: &Session<Client, 0>, key: Option<u64>, endpoint: Endpoint) -> bool {
        match key {
            None => true,
            Some(key) => {
                self.ops.waits(s.label(), key)
                    && self.watches.get(s.label(), key).is_none()
                    && self.io[((key & 0xffff_ffff) - 1) as usize].endpoint == endpoint
            }
        }
    }

    /// SOCK_ACCEPT (`take` false) or SOCK_ACCEPT_TAKE.
    fn sock_accept(
        &mut self,
        s: &mut Session<Client, 0>,
        r: &mut Request<'_>,
        take: bool,
    ) -> Answer {
        let mut body = r.body();
        let (key, endpoint) = match self.sock_key(s, &mut body, take) {
            Ok(v) => v,
            Err(a) => return a,
        };
        if body.finish().is_err() || !endpoint.is_sock() {
            return Answer::Status(Status::BadSize);
        }
        let notify = match Self::notify_of(r, take) {
            Ok(notify) => notify,
            Err(answer) => return answer,
        };
        if !self.take_ok(s, key, endpoint) {
            return Answer::Status(Status::Kernel(Error::BadState));
        }
        if s.data.held.count() + self.named.reservations(s.label()) + 1 > HELD_MAX {
            self.finish(s, key, endpoint.id);
            return status(proto_pipe::MFILE);
        }
        let (label, root) = (r.label(), s.data.root);
        let mut wakes = Wakes::default();
        let got = self
            .pipes
            .sock_accept(&mut s.data.held, endpoint, label, root, &mut wakes);
        self.tell(&wakes);
        match got {
            Ok(Some((id, addr))) => {
                self.finish(s, key, endpoint.id);
                let mut w = proto_wire::Writer::new();
                if w.u32(id).is_err() || addr.write(&mut w).is_err() {
                    return Answer::Status(Status::BadSize);
                }
                long_answer(r, long::Reply::Ready(w.as_bytes()))
            }
            Err(code) => {
                self.finish(s, key, endpoint.id);
                status(code)
            }
            Ok(None) => self.wait(s, r, key, endpoint, notify, None),
        }
    }

    /// SOCK_CONNECT_WAIT (`take` false) or SOCK_CONNECT_TAKE: a connect to a
    /// listener whose queue is full waits at the listener's list until an
    /// accept makes room.
    fn sock_connect_wait(
        &mut self,
        s: &mut Session<Client, 0>,
        r: &mut Request<'_>,
        take: bool,
    ) -> Answer {
        let mut body = r.body();
        let (key, endpoint) = match self.sock_key(s, &mut body, take) {
            Ok(v) => v,
            Err(a) => return a,
        };
        let addr = match Addr::read(&mut body) {
            Ok(addr) => addr,
            Err(status) => return Answer::Status(status),
        };
        if body.finish().is_err() || !endpoint.is_sock() {
            return Answer::Status(Status::BadSize);
        }
        let notify = match Self::notify_of(r, take) {
            Ok(notify) => notify,
            Err(answer) => return answer,
        };
        if !self.take_ok(s, key, endpoint) {
            return Answer::Status(Status::Kernel(Error::BadState));
        }
        let mut wakes = Wakes::default();
        let got = self
            .pipes
            .sock_connect(&s.data.held, endpoint, addr, &mut wakes);
        self.tell(&wakes);
        match got {
            Ok(None) => {
                self.finish(s, key, endpoint.id);
                long_answer(r, long::Reply::Ready(&[]))
            }
            Err(code) => {
                self.finish(s, key, endpoint.id);
                status(code)
            }
            Ok(Some(queue)) => self.wait(s, r, key, endpoint, notify, Some(queue)),
        }
    }

    /// SOCK_SEND (`take` false) or SOCK_SEND_TAKE.
    fn sock_send(&mut self, s: &mut Session<Client, 0>, r: &mut Request<'_>, take: bool) -> Answer {
        let send = match Send::parse(r.body(), take) {
            Ok(send) => send,
            Err(status) => return Answer::Status(status),
        };
        let endpoint = Endpoint::socket(send.end & !proto_pipe::sock::SOCK_END);
        if send.end & proto_pipe::sock::SOCK_END == 0
            || (send.end & !proto_pipe::sock::SOCK_END) as usize >= proto_pipe::sock::SOCKETS
        {
            return Answer::Status(Status::BadSize);
        }
        let notify = match Self::notify_of(r, take) {
            Ok(notify) => notify,
            Err(answer) => return answer,
        };
        if !self.take_ok(s, send.key, endpoint) {
            return Answer::Status(Status::Kernel(Error::BadState));
        }
        let (fds, carry) = match self.send_passes(s, r, &send) {
            Ok(passes) => passes,
            Err(answer) => return answer,
        };
        let mut wakes = Wakes::default();
        let put = self.pipes.sock_send(
            &s.data.held,
            s.data.root,
            endpoint,
            send.flags,
            &fds[..send.nfds],
            &send.to,
            send.bytes,
            &mut wakes,
        );
        self.tell(&wakes);
        match put {
            Ok(Some(n)) => {
                // The message holds the handles now.
                if let Some(key) = send.key {
                    self.carried.take(((key & 0xffff_ffff) - 1) as usize);
                }
                self.finish(s, send.key, endpoint.id);
                long_answer(r, long::Reply::Ready(&(n as u32).to_le_bytes()))
            }
            Err(code) => {
                if send.key.is_none() {
                    self.free_carry(&carry);
                }
                self.finish(s, send.key, endpoint.id);
                status(code)
            }
            Ok(None) => {
                let queue = self.pipes.send_queue(&s.data.held, endpoint, &send.to).ok();
                if send.key.is_none() && carry.n != 0 {
                    self.pending_carry = Some(carry);
                }
                let answer = self.wait(s, r, send.key, endpoint, notify, queue);
                // A wait that was refused leaves the handles unfiled.
                if let Some(unfiled) = self.pending_carry.take() {
                    self.free_carry(&unfiled);
                }
                answer
            }
        }
    }

    /// The handles of the passes of a send. A start brings them as the handles
    /// of the request, each listed in the descriptions as `PASS + k`, k its
    /// number among the handles; they go into slots. A take brings no handle
    /// but the notification's and lists the numbers again: the slots the start
    /// left, by operation. The descriptions with the slots in place of k, and
    /// the slots.
    fn send_passes(
        &mut self,
        s: &Session<Client, 0>,
        r: &mut Request<'_>,
        send: &Send<'_>,
    ) -> Result<([u32; proto_pipe::sock::FDS_MAX], Carry), Answer> {
        let mut fds = send.fds;
        let listed = carry::listed(&fds[..send.nfds]);
        let bad = || Answer::Status(Status::BadSize);
        if let Some(key) = send.key {
            // A take brings the notification's handle at most; the places are
            // the operation's.
            if r.handles.len() > 1 {
                return Err(bad());
            }
            let held = self.carried.get(((key & 0xffff_ffff) - 1) as usize);
            if held.n != 0 && held.label != s.label() {
                return Err(bad());
            }
            carry::translate(&mut fds[..send.nfds], held.places()).map_err(|_| bad())?;
            return Ok((fds, held));
        }
        if r.handles.len() != listed || !carry::names_each_once(&fds[..send.nfds], listed) {
            return Err(bad());
        }
        if listed == 0 {
            return Ok((fds, Carry::EMPTY));
        }
        // Each handle is a pass of the network service: a channel that can only
        // be handed on. A channel with more rights (a session of this service
        // may send, and a clone of it would make a message hold its own
        // socket for ever) or a copy of this service's own channel is refused.
        let mut handles: [Option<Handle<Channel>>; PASSES_PER_MESSAGE] = [None, None, None, None];
        for (k, handle) in handles.iter_mut().enumerate().take(listed) {
            let fits = matches!(
                r.handles.info(k),
                Some((rt::abi::ObjectKind::Channel, rights)) if carry::is_pass_rights(rights)
            );
            if !fits {
                return Err(bad());
            }
            let taken = r.handles.take::<Channel>(k).map_err(|_| bad())?;
            if sys::copy_label(&self.channel, &taken).is_ok() {
                return Err(bad());
            }
            *handle = Some(taken);
        }
        let Some(slots) = self.pipes.pass_alloc(listed, s.data.root) else {
            return Err(status(proto_pipe::sock::NO_BUFFERS));
        };
        for (k, handle) in handles.iter_mut().enumerate().take(listed) {
            self.passes[usize::from(slots[k])] = handle.take();
        }
        // The kind of each pass, as the sender stated it for the description that lists it.
        for (i, &id) in fds[..send.nfds].iter().enumerate() {
            if id >= PASS {
                let slot = usize::from(slots[(id - PASS) as usize]);
                self.pass_kinds[slot] = proto_pipe::sock::kind_of(send.kinds, i) as u8;
            }
        }
        carry::translate(&mut fds[..send.nfds], &slots[..listed]).map_err(|_| bad())?;
        Ok((
            fds,
            Carry {
                n: listed as u8,
                label: s.label(),
                slots,
            },
        ))
    }

    /// The handles of the slots of `carry` close and the slots are free (a
    /// send that was refused at its start: at most four).
    fn free_carry(&mut self, carry: &Carry) {
        for &slot in carry.places() {
            self.passes[usize::from(slot)] = None;
            self.pipes.pass_free(usize::from(slot));
        }
    }

    /// The handles the operation `idx` holds are to be closed, one in each step
    /// of the service (a send cancelled, or its session gone, closes at most 32
    /// of them at once otherwise).
    fn drop_carry(&mut self, idx: usize) {
        let held = self.carried.take(idx);
        for &slot in held.places() {
            self.pipes.pass_release(usize::from(slot));
        }
        if held.n != 0 {
            self.kick();
        }
    }

    /// SOCK_RECV (`take` false) or SOCK_RECV_TAKE.
    fn sock_recv(&mut self, s: &mut Session<Client, 0>, r: &mut Request<'_>, take: bool) -> Answer {
        let recv = match Recv::parse(r.body(), take) {
            Ok(recv) => recv,
            Err(status) => return Answer::Status(status),
        };
        if recv.end & proto_pipe::sock::SOCK_END == 0
            || (recv.end & !proto_pipe::sock::SOCK_END) as usize >= proto_pipe::sock::SOCKETS
        {
            return Answer::Status(Status::BadSize);
        }
        let endpoint = Endpoint::socket(recv.end & !proto_pipe::sock::SOCK_END);
        let notify = match Self::notify_of(r, take) {
            Ok(notify) => notify,
            Err(answer) => return answer,
        };
        if !self.take_ok(s, recv.key, endpoint) {
            return Answer::Status(Status::Kernel(Error::BadState));
        }
        let mut out = [0; SEND_MAX];
        let mut wakes = Wakes::default();
        let got = self.pipes.sock_recv(
            &mut s.data.held,
            endpoint,
            recv.flags,
            &mut out[..recv.count as usize],
            recv.max_fds as usize,
            &mut wakes,
        );
        self.tell(&wakes);
        match got {
            Ok(Some(got)) => {
                self.finish(s, recv.key, endpoint.id);
                // The passes of the message go to the receiver as handles of
                // the reply, listed in the order of the message as `PASS + k`.
                let mut fds = got.fds;
                let mut kinds = 0;
                let mut handles = Outgoing::new();
                for (i, id) in fds[..got.nfds].iter_mut().enumerate() {
                    if *id < PASS {
                        continue;
                    }
                    let slot = (*id - PASS) as usize;
                    kinds = proto_pipe::sock::with_kind(kinds, i, u32::from(self.pass_kinds[slot]));
                    self.pass_kinds[slot] = 0;
                    let handle = self.passes[slot].take();
                    self.pipes.pass_free(slot);
                    *id = PASS + PASSES_PER_MESSAGE as u32;
                    if let Some(handle) = handle {
                        let k = handles.len() as u32;
                        if handles.push(handle.erase()).is_ok() {
                            *id = PASS + k;
                        }
                    }
                }
                let mut w = proto_wire::Writer::new();
                let message = Received {
                    flags: got.flags,
                    fds,
                    nfds: got.nfds,
                    kinds,
                    from: got.from,
                    bytes: &out[..got.n],
                };
                if message.write(&mut w).is_err() {
                    return Answer::Status(Status::BadSize);
                }
                match long::Reply::Ready(w.as_bytes()).write(r.reply()) {
                    Ok(()) => Answer::Reply(handles),
                    Err(status) => Answer::Status(status),
                }
            }
            Err(code) => {
                self.finish(s, recv.key, endpoint.id);
                status(code)
            }
            Ok(None) => self.wait(s, r, recv.key, endpoint, notify, None),
        }
    }

    /// CLONE with a list of the session's descriptions (count u32, with the bit CLONE_ASKS,
    /// then each u32) and, when the service asked for it, a copy of the identity session of the
    /// process: a session of the service's own label that holds them; BAD_FD for one it does
    /// not hold, NEED_ID for a client to name itself, LIMIT_REACHED with BIRTHS clones that
    /// sent nothing yet, the clones of its root at their most or its user at its share.
    fn clone_session(
        &mut self,
        s: &mut Session<Client, 0>,
        held: &Held,
        root: u64,
        r: &mut Request<'_>,
    ) -> Answer {
        let mut body = r.body();
        let mut list = [Endpoint::default(); HELD_MAX];
        let word = body.u32().unwrap_or(u32::MAX);
        let count = (word & !CLONE_ASKS) as usize;
        if count > list.len() || r.handles.len() > 1 {
            return Answer::Status(Status::BadSize);
        }
        for d in &mut list[..count] {
            let Ok(n) = Endpoint::parse(&mut body) else {
                return Answer::Status(Status::BadSize);
            };
            *d = n;
        }
        if body.finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        let offered = match r.handles.len() {
            0 => None,
            _ => match r.handles.take::<Channel>(0) {
                Ok(channel) => Some(channel),
                Err(e) => return Answer::Status(Status::Kernel(e)),
            },
        };
        let creator = match self.creator(s, offered, word & CLONE_ASKS != 0) {
            Ok(creator) => creator,
            Err(code) => return status(code),
        };
        self.new_clone(held, root, &list[..count], false, creator, r)
    }

    /// A new session of the service's own label that holds the descriptions
    /// of `held` that `list` names, in the chain of `root`, counted for the
    /// user `creator`.
    fn new_clone(
        &mut self,
        held: &Held,
        root: u64,
        list: &[Endpoint],
        verified: bool,
        creator: Option<u32>,
        r: &mut Request<'_>,
    ) -> Answer {
        let most = tree_most(creator, ROOT_CLONES);
        // A verification through the root may take the places kept for it.
        let (room, shared) = if verified {
            (
                self.clones.room_verified(root, most),
                creator.is_none_or(|user| self.shares.below_share(user)),
            )
        } else {
            let free = self.clones.free_places();
            (
                self.clones.room_within_keeping(root, most, ROOT_PLACES),
                creator.is_none_or(|user| self.shares.room(user, free)),
            )
        };
        if room.is_err() || !shared || !self.pipes.ipc_inherit_room(r.label()) {
            return Answer::Status(Status::Kernel(Error::LimitReached));
        }
        let mut child = match self.pipes.clone_endpoints(held, list) {
            Ok(child) => child,
            Err(code) => return status(code),
        };
        // The room was just checked, so the label comes; its place is the
        // birth's.
        let given = if verified {
            self.clones.give_verified(OWN, root, most)
        } else {
            self.clones
                .give_within_keeping(OWN, root, most, ROOT_PLACES)
        };
        let Ok(label) = given else {
            if self.pipes.gone(&mut child) {
                self.kick();
            }
            return Answer::Status(Status::Kernel(Error::LimitReached));
        };
        let session = sys::handle_label(
            &self.channel,
            Rights::SEND | Rights::TRANSFER,
            label,
            self.level,
        );
        match session {
            Ok(session) if r.reply().u32(0).is_ok() => {
                // The child holds the segments and semaphores its parent does.
                self.pipes.ipc_inherit(r.label(), label);
                if let Some(place) = self.clones.place_of(label) {
                    self.shares.charge(place, creator);
                    self.births[place] = Some((label, child, root));
                }
                Answer::Reply([session.erase()].into())
            }
            other => {
                self.end_clone(label);
                if self.pipes.gone(&mut child) {
                    self.kick();
                }
                match other {
                    Err(e) => Answer::Status(Status::Kernel(e)),
                    Ok(_) => Answer::Status(Status::BadSize),
                }
            }
        }
    }
}

impl PipeService {
    /// VerifySession through the root: the offered channel comes back when
    /// it is a live session of a client of the service; any other gets a new
    /// clone with no descriptions, and the offered channel is let go of with
    /// no request sent through it. Every step is O(1).
    fn verify_session(&mut self, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err() || r.handles.len() != 1 {
            return Answer::Status(Status::BadSize);
        }
        if !matches!(r.handles.info(0), Some((ObjectKind::Channel, rights)) if rights.contains(Rights::SEND | Rights::TRANSFER))
        {
            return Answer::Status(Status::BadSize);
        }
        let Ok(offered) = r.handles.take::<Channel>(0) else {
            return Answer::Status(Status::BadSize);
        };
        let label = sys::copy_label(&self.channel, &offered).ok();
        if pipe::verify::genuine(&*self.clones, label) {
            // The program that gets it takes its first request's place from those kept for the root.
            if let Some(label) = label {
                self.clones.mark_verified(label);
            }
            if r.reply().u32(0).is_err() {
                return Answer::Status(Status::BadSize);
            }
            return Answer::Reply([offered.erase()].into());
        }
        drop(offered);
        // The replacement of a forged session counts for no one who has shown an identity.
        let creator = (!cfg!(feature = "break-pipe-clone-share")
            && PROCESS_SERVICE_UP.load(Ordering::Acquire))
        .then_some(UNNAMED);
        self.new_clone(&Held::default(), proto_pipe::ROOT, &[], true, creator, r)
    }
}

/// The value of a reply: status 0 and `words`.
fn words(r: &mut Request<'_>, words: &[u32]) -> Answer {
    let w = r.reply();
    if w.u32(0).is_err() || words.iter().any(|&v| w.u32(v).is_err()) {
        return Answer::Status(Status::BadSize);
    }
    Answer::Reply(Outgoing::new())
}

/// The end of a request of one end alone (and a word for SET_FLAGS).
fn end_body(r: &Request<'_>, word: bool) -> Result<(Endpoint, u32), Answer> {
    let mut body = r.body();
    let end = Endpoint::parse(&mut body).map_err(Answer::Status)?;
    let value = if word {
        body.u32().map_err(Answer::Status)?
    } else {
        0
    };
    body.finish().map_err(Answer::Status)?;
    Ok((end, value))
}

/// The methods of an image that adds the snapshot of the steps (17) or the end of the
/// service (0x7ff0, `die-probe`) to the protocol's.
#[cfg(any(feature = "steps", feature = "die-probe"))]
const PROBE_METHODS: &[u16] = &[
    1,
    2,
    3,
    4,
    5,
    6,
    7,
    8,
    9,
    10,
    11,
    12,
    13,
    14,
    15,
    16,
    17,
    18,
    19,
    20,
    21,
    22,
    23,
    24,
    25,
    26,
    27,
    28,
    29,
    30,
    31,
    32,
    33,
    34,
    35,
    36,
    37,
    38,
    39,
    40,
    41,
    42,
    43,
    44,
    45,
    46,
    47,
    48,
    49,
    50,
    51,
    52,
    53,
    54,
    55,
    #[cfg(feature = "die-probe")]
    0x7ff0,
];

impl Service<0> for PipeService {
    const VERSION: u16 = VERSION;
    const METHODS: &'static [u16] = {
        #[cfg(any(feature = "steps", feature = "die-probe"))]
        {
            PROBE_METHODS
        }
        #[cfg(not(any(feature = "steps", feature = "die-probe")))]
        {
            proto_pipe::METHODS
        }
    };
    type Data = Client;
    const RESERVED: usize = ROOT_PLACES;

    fn rooted(&self, label: u64) -> bool {
        self.clones.rooted(proto_pipe::ROOT, label)
    }

    fn request(&mut self, s: &mut Session<Client, 0>, r: &mut Request<'_>) -> Answer {
        self.due();
        if !self.notary_seen && PROCESS_SERVICE_UP.load(Ordering::Acquire) {
            self.notary_seen = true;
            self.notary_pending = true;
            self.kick();
        }
        // VerifySession goes through the root alone, and the root has no
        // other request.
        if (r.label() == proto_pipe::ROOT) != (r.method() == Method::VerifySession as u16) {
            return Answer::Status(Status::Kernel(Error::AccessDenied));
        }
        #[cfg(feature = "die-probe")]
        if r.method() == 0x7ff0 {
            rt::sys::process_exit(0);
        }
        #[cfg(feature = "steps")]
        if r.method() == 17 {
            return rt::service::step_snapshot(r);
        }
        if !s.data.claimed {
            // The first request of a session Clone made takes its
            // descriptions and its root; init's client is its own root.
            let label = r.label();
            s.data.root = label;
            if let Some(birth) = self
                .clones
                .place_of(label)
                .and_then(|place| self.births[place].take_if(|b| b.0 == label))
            {
                let (_, held, root) = birth;
                s.data.held = held;
                s.data.root = root;
            }
            s.data.claimed = true;
        }
        let answer = match Method::from_number(r.method()) {
            Some(Method::Create) => {
                let mut body = r.body();
                let flags = match body.u32() {
                    Ok(flags) if body.finish().is_ok() => flags,
                    _ => return Answer::Status(Status::BadSize),
                };
                if s.data.held.count() + self.named.reservations(s.label()) + 2 > HELD_MAX {
                    return status(proto_pipe::MFILE);
                }
                match self
                    .pipes
                    .create(&mut s.data.held, r.label(), s.data.root, flags)
                {
                    Ok((read, write)) => words(r, &[read, write]),
                    Err(code) => status(code),
                }
            }
            Some(Method::EventfdCreate) => {
                let mut body = r.body();
                let (initial, flags) = match (body.u32(), body.u32()) {
                    (Ok(initial), Ok(flags)) if body.finish().is_ok() => (initial, flags),
                    _ => return Answer::Status(Status::BadSize),
                };
                if s.data.held.count() + self.named.reservations(s.label()) + 1 > HELD_MAX {
                    return status(proto_pipe::MFILE);
                }
                match self
                    .pipes
                    .event_create(&mut s.data.held, s.data.root, initial, flags)
                {
                    Ok(id) => words(r, &[id]),
                    Err(code) => status(code),
                }
            }
            Some(Method::WatchStart) => self.watch_start(s, r),
            Some(Method::WatchTake) => self.watch_keyed(s, r, false),
            Some(Method::WatchCancel) => self.watch_keyed(s, r, true),
            Some(Method::ReadStart) => self.read(s, r, false),
            Some(Method::ReadTake) => self.read(s, r, true),
            Some(Method::WriteStart) => self.write(s, r, false),
            Some(Method::WriteTake) => self.write(s, r, true),
            Some(Method::WritePageStart) => self.write_page(s, r, false),
            Some(Method::WritePageTake) => self.write_page(s, r, true),
            Some(Method::ReadCancel | Method::WriteCancel) => self.cancel(s, r),
            Some(Method::Close) => {
                let (end, _) = match end_body(r, false) {
                    Ok(body) => body,
                    Err(answer) => return answer,
                };
                let mut wakes = Wakes::default();
                let closed = self.pipes.close_endpoint(&mut s.data.held, end, &mut wakes);
                self.tell(&wakes);
                match closed {
                    Ok(()) => Answer::Status(Status::Ok),
                    Err(code) => status(code),
                }
            }
            Some(Method::Clone) => {
                let (held, root) = (s.data.held, s.data.root);
                self.clone_session(s, &held, root, r)
            }
            Some(Method::GetFlags) => match end_body(r, false) {
                Ok((end, _)) => match self.pipes.flags_endpoint(&s.data.held, end) {
                    Ok(flags) => words(r, &[flags]),
                    Err(code) => status(code),
                },
                Err(answer) => answer,
            },
            Some(Method::SetFlags) => match end_body(r, true) {
                Ok((end, flags)) => match self.pipes.set_flags_endpoint(&s.data.held, end, flags) {
                    Ok(()) => Answer::Status(Status::Ok),
                    Err(code) => status(code),
                },
                Err(answer) => answer,
            },
            Some(Method::Stat) => match end_body(r, false) {
                Ok((end, _)) => match self.pipes.stat_endpoint(&s.data.held, end) {
                    Ok((pipe, len)) => words(r, &[pipe, len]),
                    Err(code) => status(code),
                },
                Err(answer) => answer,
            },
            Some(
                m @ (Method::SockCreate
                | Method::SockPair
                | Method::SockBind
                | Method::SockListen
                | Method::SockConnect
                | Method::SockShutdown
                | Method::SockName
                | Method::SockOpt),
            ) => self.sock_call(s, r, m),
            Some(Method::SockConnectWait) => self.sock_connect_wait(s, r, false),
            Some(Method::SockConnectTake) => self.sock_connect_wait(s, r, true),
            Some(Method::SockAccept) => self.sock_accept(s, r, false),
            Some(Method::SockAcceptTake) => self.sock_accept(s, r, true),
            Some(Method::SockSend) => self.sock_send(s, r, false),
            Some(Method::SockSendTake) => self.sock_send(s, r, true),
            Some(Method::SockRecv) => self.sock_recv(s, r, false),
            Some(Method::SockRecvTake) => self.sock_recv(s, r, true),
            Some(Method::Ipc) => self.ipc(s, r, false),
            Some(Method::IpcTake) => self.ipc(s, r, true),
            Some(Method::IpcCancel) => self.ipc_cancel(s, r),
            Some(Method::Abandon) => {
                if r.body().finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                self.abandon(s);
                // An exec: the old image's segments are detached with it.
                if self.pipes.ipc_exec(s.label()) {
                    self.kick();
                }
                Answer::Status(Status::Ok)
            }
            Some(Method::BrokerJobs) => self.broker_jobs(r),
            Some(Method::VerifySession) => self.verify_session(r),
            Some(Method::MemfdCreate) => self.memfd_create(s, r),
            Some(Method::MemfdGrow) => self.memfd_grow(s, r),
            Some(Method::MemfdTruncate) => self.memfd_truncate(s, r),
            Some(Method::MemfdMap) => self.memfd_map(s, r),
            Some(Method::MemfdSeals) => self.memfd_seals(s, r),
            Some(Method::MemfdRw) => self.memfd_rw(s, r),
            Some(
                method @ (Method::PayerWitness
                | Method::BrokerPrepare
                | Method::BrokerCancel
                | Method::NamedAttach
                | Method::NamedQuery
                | Method::NamedTake
                | Method::NamedCancel
                | Method::NamedAck),
            ) => self.named_request(s, r, method),
            None => Answer::Status(Status::UnknownMethod),
        };
        // What the call left to let go of (descriptions a message held, a
        // connection nobody accepted) goes in steps of its own.
        if self.pipes.work_due() {
            self.kick();
        }
        answer
    }

    /// The client of `s` went: its operations go, and its descriptions
    /// are let go of in steps.
    #[cfg(feature = "steps")]
    fn measured_begin(&mut self) {
        steps_parts::mark(0);
    }

    #[cfg(feature = "steps")]
    fn before_request(&mut self) {
        steps_parts::mark(1);
    }

    fn gone(&mut self, s: &mut Session<Client, 0>) {
        rt::service::step_own();
        #[cfg(feature = "pipe-counters")]
        steps_parts::line_due();
        self.abandon(s);
        let ipc = self.pipes.ipc_gone(s.label());
        if self.pipes.gone(&mut s.data.held) || ipc {
            self.kick();
        }
    }

    /// The last copy of a session Clone made went before it sent anything:
    /// the descriptions it was born with are let go of in steps.
    fn closed(&mut self, label: u64) {
        rt::service::step_own();
        #[cfg(feature = "pipe-counters")]
        steps_parts::line_due();
        let birth = self
            .clones
            .place_of(label)
            .and_then(|place| self.births[place].take_if(|b| b.0 == label));
        self.end_clone(label);
        if self.pipes.ipc_gone(label) {
            self.kick();
        }
        if let Some((_, mut held, _)) = birth
            && self.pipes.gone(&mut held)
        {
            self.kick();
        }
    }

    /// The step of the descriptions that sessions which went let go of
    /// (STEP): one description, the operations it wakes told.
    fn notification(&mut self, n: Notice) {
        if n.source != Source::Session || n.label != STEP {
            self.due();
            return;
        }
        self.step_told = false;
        if self.notary_pending {
            // Once, as a turn of its own: the connection to the process service and the page of
            // the generations. A refusal leaves them to the first call that needs them.
            self.notary_pending = false;
            rt::service::step_own();
            let _ = self.notary_ready();
            self.kick();
            return;
        }
        if self.watch_turn() {
            return;
        }
        let mut wakes = Wakes::default();
        let more = self.cleanup_step(&mut wakes);
        self.tell(&wakes);
        rt::service::step_own();
        rt::service::step_detail(u64::from(more));
        if more {
            self.kick();
        }
    }
}

/// The parts of a request step of a Watch of more than 16 elements, in
/// counter ticks (wall time), and the longest continuation turn: what the
/// function that runs after each step prints, so that the line is no part of
/// any step (`steps` builds only). A request's parts go out when its step is a
/// new longest of kind 14, with the figure of that step. `copy` is the
/// time from the end of the step's first thread-time read to the loop's call
/// of `before_request` (the body out of the message buffer, and the kind of
/// the request); `lookup` from there to the handler's entry (the header, the
/// method table, the session's place, the request's record); `parse`,
/// `ready` and `insert` are the handler's parts up to the record's insertion
/// and `after` the rest of the handler (the subscription or the room check,
/// and the kick). What the step has besides these is the first thread-time
/// read, the reply and the end of the step. With the feature
/// `watch-readout` the thread's own time and its kernel part over the request
/// (two calls into the kernel, which lengthen the step) go with them.
#[cfg(feature = "steps")]
mod steps_parts {
    use core::sync::atomic::{AtomicU64, Ordering};

    const PARTS: usize = if cfg!(feature = "watch-readout") {
        8
    } else {
        6
    };
    /// The counter at the loop's `measured_begin` and `before_request`.
    static MARKS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

    pub fn mark(which: usize) {
        MARKS[which].store(rt::time::now(), Ordering::Relaxed);
    }
    static REQUEST: [AtomicU64; PARTS] = [const { AtomicU64::new(0) }; PARTS];
    static LONGEST_STEP: AtomicU64 = AtomicU64::new(0);
    /// The latest continuation turn: its ticks, the places in use and the
    /// operations waiting at the set's queues.
    static TURN: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    static LONGEST_TURN: AtomicU64 = AtomicU64::new(0);

    #[cfg(feature = "watch-readout")]
    static OWN: AtomicU64 = AtomicU64::new(0);

    /// The thread's own time (`ran`) and its kernel part, as the step
    /// tables read them (object_info THREAD_STATE x5 and x6).
    #[cfg(feature = "watch-readout")]
    pub fn times() -> (u64, u64) {
        let mut raw = OWN.load(Ordering::Relaxed);
        if raw == 0
            && let Ok(own) = rt::sys::self_thread()
        {
            raw = own.into_raw().0;
            OWN.store(raw, Ordering::Relaxed);
        }
        let own = core::mem::ManuallyDrop::new(rt::handle::Handle::<rt::handle::Thread>::borrowed(
            rt::abi::Handle(raw),
        ));
        rt::sys::thread_times(&own).unwrap_or((0, 0))
    }

    /// `at` are the counter at the parsed set, at the checked readiness, at
    /// the insertion and at the end of the handler.
    pub fn record(
        at: [u64; 4],
        begin: u64,
        #[cfg(feature = "watch-readout")] times_begin: (u64, u64),
    ) {
        let (mark_begin, mark_before) = (
            MARKS[0].load(Ordering::Relaxed),
            MARKS[1].load(Ordering::Relaxed),
        );
        REQUEST[4].store(mark_before.saturating_sub(mark_begin), Ordering::Relaxed);
        REQUEST[5].store(begin.saturating_sub(mark_before), Ordering::Relaxed);
        let mut from = begin;
        for (part, &now) in REQUEST.iter().zip(&at) {
            part.store(now - from, Ordering::Relaxed);
            from = now;
        }
        #[cfg(feature = "watch-readout")]
        {
            let (ran, kernel) = times();
            REQUEST[6].store(ran - times_begin.0, Ordering::Relaxed);
            REQUEST[7].store(kernel - times_begin.1, Ordering::Relaxed);
        }
    }

    pub fn turn(ticks: u64, live: usize, waiting: usize) {
        TURN[0].store(ticks, Ordering::Relaxed);
        TURN[1].store(live as u64, Ordering::Relaxed);
        TURN[2].store(waiting as u64, Ordering::Relaxed);
    }

    /// A session ended: the line of the counters goes out after this step (feature
    /// `pipe-counters`; `xtask wl-pair` reads the last one).
    #[cfg(feature = "pipe-counters")]
    pub fn line_due() {
        LINE_DUE.store(true, Ordering::Relaxed);
    }

    #[cfg(feature = "pipe-counters")]
    static LINE_DUE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

    /// Runs after each step (`rt::service::step_after`).
    pub fn after() {
        // The counters of the sockets with descriptions, after the step of the session that ended,
        // where the print is no part of a step.
        #[cfg(feature = "pipe-counters")]
        if LINE_DUE.swap(false, Ordering::Relaxed) {
            rt::println!("{}", pipe::counters::read());
        }
        let ticks = TURN[0].swap(0, Ordering::Relaxed);
        if ticks > LONGEST_TURN.load(Ordering::Relaxed) {
            LONGEST_TURN.store(ticks, Ordering::Relaxed);
            rt::println!(
                "pipe: watch turn {ticks} records {} waiting {}",
                TURN[1].load(Ordering::Relaxed),
                TURN[2].load(Ordering::Relaxed)
            );
        }
        let parse = REQUEST[0].swap(0, Ordering::Relaxed);
        if parse == 0 {
            return;
        }
        let [ready, insert, after, copy, lookup] =
            [1, 2, 3, 4, 5].map(|i| REQUEST[i].swap(0, Ordering::Relaxed));
        let step = rt::service::step_maximum(14).map_or(0, |(ticks, _)| ticks);
        if step <= LONGEST_STEP.load(Ordering::Relaxed) {
            return;
        }
        LONGEST_STEP.store(step, Ordering::Relaxed);
        #[cfg(feature = "watch-readout")]
        let (ran, kernel) = (
            REQUEST[6].swap(0, Ordering::Relaxed),
            REQUEST[7].swap(0, Ordering::Relaxed),
        );
        #[cfg(not(feature = "watch-readout"))]
        let (ran, kernel) = (0, 0);
        rt::println!(
            "pipe: watch parts copy {copy} lookup {lookup} parse {parse} ready {ready} insert {insert} after {after} ran {ran} kernel {kernel} step {step}"
        );
    }
}
