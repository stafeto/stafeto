// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The registration of the service's root with the process service
//! (`proto_net::ROOT`, Register with the NET mark of the notary session), for
//! the loaders to verify the Net session of a set-ID program with.
//!
//! A thread of its own makes it (`rt::roots::keep_until`): the connection to
//! the process service waits in init until the process service has started,
//! and neither the loop of an instance, with its heartbeat and its step
//! bound, nor the switch thread may wait for that. The thread tries again,
//! with a growing pause, until the root is registered, and says so when it
//! does not succeed.
//!
//! The thread then serves the instances (#1837). A CLONE is counted for the
//! real user of its caller, which the process service vouches for, and a
//! Vouch is a call that may wait for the budget of the process service: no
//! instance makes it while it serves its clients. An instance leaves the
//! identity handle it was sent in the queue here and answers NEED_ID; this
//! thread asks, and the answer waits in the queue until the client sends
//! CLONE again (`netd::identify` says who takes the places of the queue). In
//! an image with no process service there is no such thread and no user to
//! count by.
//!
//! A right to a port is vouched for the same way (#1848). The client of a
//! bind does not repeat its request, so the instance keeps the reply
//! (`ports_wait`), and this thread tells the instance when the answer is
//! there (`VOUCHED`), a refusal included.

use crate::switch;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use netd::identify::{ASKS, DONE, FREE, Place, QUEUED, STALE_NS, Waiting, Who, may_wait};
use netd::switchlogic::tables::MAX_INSTANCES;
use proto_process::retry::Retry;
use rt::abi::{MESSAGE_MAX, Rights};
use rt::handle::{Channel, Memory, Process};
use rt::wait::{Waited, Waiter};
use rt::{GuardedStack as ThreadStack, Handle, sys, time};

const STACK_BYTES: usize = 16 * 1024;
static STACK: ThreadStack<STACK_BYTES> = ThreadStack::new();
/// The message buffer of the thread: the page after those of the instances.
const BUFFER: usize = abi::INIT_MSGBUF as usize + (2 + MAX_INSTANCES) * 4096;

/// Where the thread maps the process service's page of the credentials
/// generations, read-only, above the boot data's window.
const GENERATIONS_AT: usize = 0x17_0000_0000;

/// The bit of the notification that tells an instance of an answer to a
/// request whose reply it keeps. It is no step: `maintenance` takes it.
pub const VOUCHED: u64 = 4096;

/// The level of the thread: it asks the process service beside the instances
/// and above the programs.
const OWN_LEVEL: u8 = levels::NETD_ROOTS.level;

/// What the thread takes from the first one: the connection to init, the
/// channel of the first instance (the root is a copy of it), the level of the
/// service, which the root has, and the service's process, to map the page in.
static PARENT: AtomicU64 = AtomicU64::new(0);
static CHANNEL: AtomicU64 = AtomicU64::new(0);
static LEVEL: AtomicU64 = AtomicU64::new(1);
static PROCESS: AtomicU64 = AtomicU64::new(0);

/// Whether a user can be named: not known yet, no process service in the
/// image, or yes (the page is mapped and the thread serves the queue).
pub const UNKNOWN: u32 = 0;
pub const ABSENT: u32 = 1;
pub const READY: u32 = 2;
static STATE: AtomicU32 = AtomicU32::new(UNKNOWN);
/// The copy with NOTIFY of the thread's channel, 0 until there is one.
static WAKE: AtomicU64 = AtomicU64::new(0);

struct Slot {
    place: Place,
    instance: AtomicU32,
    /// The label of the session, 0 once it went.
    label: AtomicU64,
    charged: AtomicU32,
    /// The instance keeps the reply of the request (`ask_for_reply`): the
    /// answer stays until it is taken, whatever its age, and may say no.
    replies: AtomicU32,
    refused: AtomicU32,
    euid: AtomicU32,
    /// The identity handle, the thread's to close once it is queued.
    identity: AtomicU64,
    uid: AtomicU32,
    index: AtomicU32,
    generation: AtomicU64,
    loader: AtomicU32,
    /// When the answer came, in nanoseconds.
    done_ns: AtomicU64,
}

static QUEUE: [Slot; ASKS] = [const {
    Slot {
        place: Place::new(),
        instance: AtomicU32::new(0),
        label: AtomicU64::new(0),
        charged: AtomicU32::new(0),
        replies: AtomicU32::new(0),
        refused: AtomicU32::new(0),
        euid: AtomicU32::new(0),
        identity: AtomicU64::new(0),
        uid: AtomicU32::new(0),
        index: AtomicU32::new(0),
        generation: AtomicU64::new(0),
        loader: AtomicU32::new(0),
        done_ns: AtomicU64::new(0),
    }
}; ASKS];

/// Starts the thread. `parent`, `channel` and `process` stay open for the life
/// of the service. A thread that does not start leaves the service with no
/// root, which it says (a set-ID start that needs the root is refused), and
/// with no user to count clones by.
pub fn start(
    process: &Handle<Process>,
    parent: &Handle<Channel>,
    channel: &Handle<Channel>,
    level: u8,
) {
    PARENT.store(parent.raw().0, Ordering::Release);
    CHANNEL.store(channel.raw().0, Ordering::Release);
    LEVEL.store(u64::from(level), Ordering::Release);
    PROCESS.store(process.raw().0, Ordering::Release);
    // SAFETY: STACK is the thread's alone, and the page of its message buffer
    // is free.
    let thread = unsafe {
        sys::thread_create(
            process,
            run,
            STACK
                .guard(process)
                .expect("the guard of a thread\'s stack"),
            0,
            OWN_LEVEL,
            abi::Policy::Fifo,
            BUFFER,
        )
    };
    match thread {
        Ok(thread) if sys::thread_start(&thread).is_ok() => {
            // The row clone-share of posix-net reads this line.
            if let Ok(info) = sys::thread_info(&thread) {
                rt::println!("net: the thread of the root runs at level {}", info.base);
            }
            core::mem::forget(thread)
        }
        _ => {
            STATE.store(ABSENT, Ordering::SeqCst);
            rt::println!(
                "net: no thread to register the root; set-ID starts are refused until it is registered"
            );
        }
    }
}

extern "C" fn run(_: u64) -> ! {
    #[cfg(feature = "timeline")]
    crate::timeline::role(::trace::timeline::ROOTS);
    let parent = Handle::<Channel>::borrowed(abi::Handle(PARENT.load(Ordering::Acquire)));
    let channel = Handle::<Channel>::borrowed(abi::Handle(CHANNEL.load(Ordering::Acquire)));
    let level = LEVEL.load(Ordering::Acquire) as u8;
    if !rt::roots::keep_until(&parent, &channel, proto_net::ROOT, OWN_LEVEL, level, "net") {
        give_up()
    }
    serve(&parent)
}

/// The thread's work once the root is registered: the page of the generations,
/// then the queue.
fn serve(parent: &Handle<Channel>) -> ! {
    let waits = sys::channel_create(OWN_LEVEL)
        .and_then(|own| Waiter::new(&own, 0, OWN_LEVEL).map(|timer| (own, timer)));
    let Ok((own, timer)) = waits else { give_up() };
    let Ok(wake) = sys::handle_duplicate(&own, Rights::NOTIFY) else {
        give_up()
    };
    let mut retry = Retry::new();
    let notary = loop {
        if let Some(notary) = mapped_notary(parent) {
            break notary;
        }
        let now = time::ticks_to_ns(time::now());
        let proto_process::retry::Attempt::Failed { wait_ns, .. } = retry.record(now, false) else {
            continue;
        };
        let deadline = now.saturating_add(wait_ns);
        while let Ok(Waited::Got(_)) = timer.receive_until(&own, deadline) {}
    };
    WAKE.store(wake.into_raw().0, Ordering::Release);
    STATE.store(READY, Ordering::SeqCst);
    loop {
        for slot in &QUEUE {
            answer(&notary, slot);
        }
        // Any notification says that the queue has a new request.
        let _ = sys::receive(&own);
    }
}

/// No user can be named: the thread ends. The replies that wait for it are
/// told no.
fn give_up() -> ! {
    STATE.store(ABSENT, Ordering::SeqCst);
    for slot in &QUEUE {
        if slot.replies.load(Ordering::SeqCst) != 0
            && let Some(there) = slot.place.start_asking()
        {
            drop(Handle::<Channel>::from_raw(abi::Handle(
                slot.identity.load(Ordering::Acquire),
            )));
            tell(slot, there, None);
        }
    }
    sys::thread_exit()
}

/// Ends a request whose reply an instance keeps with what the process service
/// said, and tells that instance.
fn tell(slot: &Slot, there: bool, who: Option<Who>) {
    slot.refused
        .store(u32::from(who.is_none()), Ordering::Relaxed);
    if let Some(who) = who {
        put(slot, who);
    }
    let instance = slot.instance.load(Ordering::Relaxed) as usize;
    slot.place.finish(there);
    if there {
        switch::INNER.lanes[instance].poke(VOUCHED);
    }
}

fn put(slot: &Slot, who: Who) {
    slot.uid.store(who.uid, Ordering::Relaxed);
    slot.euid.store(who.euid, Ordering::Relaxed);
    slot.index.store(who.index, Ordering::Relaxed);
    slot.generation.store(who.generation, Ordering::Relaxed);
    slot.loader.store(u32::from(who.loader), Ordering::Relaxed);
}

fn get(slot: &Slot) -> Who {
    Who {
        uid: slot.uid.load(Ordering::Relaxed),
        euid: slot.euid.load(Ordering::Relaxed),
        index: slot.index.load(Ordering::Relaxed),
        generation: slot.generation.load(Ordering::Relaxed),
        loader: slot.loader.load(Ordering::Relaxed) != 0,
    }
}

/// The notary session with the page of the generations it gave, mapped.
fn mapped_notary(parent: &Handle<Channel>) -> Option<Handle<Channel>> {
    // `probe-no-notary`: the process service never answers (`cargo xtask posix-net bind-flood`).
    if cfg!(feature = "probe-no-notary") {
        return None;
    }
    // `probe-late-notary`: the session comes once a request has waited its whole time.
    if cfg!(feature = "probe-late-notary") {
        while !EXPIRED.load(Ordering::Acquire) {
            pause_ns(OWN_LEVEL, 10_000_000);
        }
    }
    let rt::roots::Notary::Session(notary) = rt::roots::notary(parent) else {
        return None;
    };
    let request = proto_process::Method::Register.header().bytes();
    let mut reply = sys::send(&notary, &request).ok()?;
    let mut buffer = [0; MESSAGE_MAX];
    if proto_wire::Reader::new(reply.bytes(&mut buffer)).u32() != Ok(0) {
        return None;
    }
    let memory = reply.handles.take::<Memory>(0).ok()?;
    let process = Handle::<Process>::borrowed(abi::Handle(PROCESS.load(Ordering::Acquire)));
    sys::mem_map(
        &process,
        &memory,
        0,
        4096,
        GENERATIONS_AT,
        abi::Access::Read,
    )
    .ok()?;
    // The mapping lives as long as the service: so does the object.
    core::mem::forget(memory);
    Some(notary)
}

/// Vouch for the identity of `slot`, when it waits for that.
fn answer(notary: &Handle<Channel>, slot: &Slot) {
    let Some(there) = slot.place.start_asking() else {
        return;
    };
    let identity: Handle<Channel> =
        Handle::from_raw(abi::Handle(slot.identity.load(Ordering::Acquire)));
    // The handle goes with the question, or closes here: a client may send a copy that
    // cannot be copied again.
    if there && slot.replies.load(Ordering::SeqCst) != 0 {
        slow_vouch(OWN_LEVEL);
    }
    if there && slot.replies.load(Ordering::SeqCst) == 0 {
        slow_clone_vouch(OWN_LEVEL);
    }
    let who = there.then(|| vouch(notary, identity)).flatten();
    if slot.replies.load(Ordering::SeqCst) != 0 {
        return tell(slot, there, who);
    }
    if let Some(who) = who {
        put(slot, who);
        slot.done_ns
            .store(time::ticks_to_ns(time::now()), Ordering::Relaxed);
    }
    slot.place.finish(who.is_some());
}

/// What the process service says of the process whose identity session
/// `identity` is a copy of; None for any other channel.
fn vouch(notary: &Handle<Channel>, identity: Handle<Channel>) -> Option<Who> {
    let request = proto_process::Method::Vouch.header().bytes();
    let reply = sys::send_handles(notary, &request, [identity.erase()]).ok()?;
    let mut buffer = [0; MESSAGE_MAX];
    let who = proto_process::WhoReply::read(reply.bytes(&mut buffer)).ok()?;
    Some(Who {
        uid: who.credentials.uid,
        euid: who.credentials.euid,
        index: who.index,
        generation: who.generation,
        loader: who.loader.is_some(),
    })
}

/// `probe-slow-vouch`: a question about a right to a port takes 50 ms, as a question to the
/// process service does once the budget of that service is spent (`cargo xtask posix-net bind-flood`).
pub fn slow_vouch(level: u8) {
    if cfg!(feature = "probe-slow-vouch") {
        pause_ns(level, 50_000_000);
    }
}

/// `probe-slow-clone-vouch`: the question about the identity of a CLONE takes 300 ms, past what a
/// fork beside other threads waits (`cargo xtask posix-net bind-flood`).
fn slow_clone_vouch(level: u8) {
    if cfg!(feature = "probe-slow-clone-vouch") {
        pause_ns(level, 300_000_000);
    }
}

/// Waits `ns` nanoseconds on a timer made for it.
fn pause_ns(level: u8, ns: u64) {
    let Ok(own) = sys::channel_create(level) else {
        return;
    };
    let Ok(timer) = Waiter::new(&own, 0, level) else {
        return;
    };
    let deadline = time::ticks_to_ns(time::now()).saturating_add(ns);
    while let Ok(Waited::Got(_)) = timer.receive_until(&own, deadline) {}
}

/// Whether a user can be named (`UNKNOWN`, `ABSENT` or `READY`).
pub fn state() -> u32 {
    STATE.load(Ordering::Acquire)
}

/// The generation of the credentials of the record at `index`, read from the
/// page with no call; the state is `READY`.
pub fn generation(index: u32) -> u64 {
    // SAFETY: the page is mapped for reading at GENERATIONS_AT for the
    // service's life once the state is READY, and an index the process
    // service gave is a u64 word inside it.
    unsafe { &*((GENERATIONS_AT + index as usize * 8) as *const AtomicU64) }.load(Ordering::Acquire)
}

/// The answers that no CLONE came for in `STALE_NS` give their places up.
fn free_stale() {
    // Deliberate break (`cargo xtask posix-net stale-asks-break`): an answer
    // keeps its place until its session takes it or goes.
    if cfg!(feature = "break-net-stale-asks") {
        return;
    }
    let now = time::ticks_to_ns(time::now());
    for slot in &QUEUE {
        let word = slot.place.word();
        if Place::phase(word) == DONE
            && slot.replies.load(Ordering::Relaxed) == 0
            && now.saturating_sub(slot.done_ns.load(Ordering::Relaxed)) >= STALE_NS
        {
            let _ = slot.place.free_done(word);
        }
    }
}

/// Queues the identity of the CLONE of the session `label` of `instance`,
/// charged to `charged`, when it may wait (`netd::identify`); the handle
/// closes when it may not.
pub fn ask(instance: u8, label: u64, charged: u32, identity: Handle<Channel>) {
    let _ = queue(instance, label, charged, identity, false);
}

/// Why a request whose reply is kept takes no place.
pub enum Refusal {
    /// The queue, or the share of the user in it, is full.
    Full,
    /// No user can be named here.
    Absent,
}

/// `ask` for a request whose reply the instance keeps: the place of the
/// queue, which `answered` is asked for after `VOUCHED`.
pub fn ask_for_reply(
    instance: u8,
    label: u64,
    charged: u32,
    identity: Handle<Channel>,
) -> Result<usize, Refusal> {
    if state() == ABSENT {
        return Err(Refusal::Absent);
    }
    let at = queue(instance, label, charged, identity, true).ok_or(Refusal::Full)?;
    // The thread may have given up between the two looks: whoever takes the
    // place from its queue answers it (`give_up`).
    let slot = &QUEUE[at];
    if STATE.load(Ordering::SeqCst) == ABSENT && slot.place.start_asking().is_some() {
        drop(Handle::<Channel>::from_raw(abi::Handle(
            slot.identity.load(Ordering::Acquire),
        )));
        slot.place.finish(false);
        return Err(Refusal::Absent);
    }
    Ok(at)
}

fn queue(
    instance: u8,
    label: u64,
    charged: u32,
    identity: Handle<Channel>,
    replies: bool,
) -> Option<usize> {
    free_stale();
    let (at, slot) = QUEUE
        .iter()
        .enumerate()
        .find(|(_, slot)| slot.place.claim())?;
    slot.instance.store(u32::from(instance), Ordering::Relaxed);
    slot.label.store(label, Ordering::SeqCst);
    slot.charged.store(charged, Ordering::Relaxed);
    slot.replies.store(u32::from(replies), Ordering::SeqCst);
    // Two instances that fill places at once may each see the other's and
    // refuse, never both take one past a bound by more than the other's.
    let others = QUEUE
        .iter()
        .enumerate()
        .filter(|&(i, other)| i != at && Place::phase(other.place.word()) != FREE)
        .map(|(_, other)| Waiting {
            instance: other.instance.load(Ordering::Relaxed) as u8,
            label: other.label.load(Ordering::Relaxed),
            charged: other.charged.load(Ordering::Relaxed),
            once: other.replies.load(Ordering::Relaxed) == 0,
        });
    let asking = Waiting {
        instance,
        label,
        charged,
        once: !replies,
    };
    if !may_wait(others, asking) {
        slot.place.filled(FREE);
        return None;
    }
    slot.identity
        .store(identity.into_raw().0, Ordering::Release);
    slot.place.filled(QUEUED);
    let wake = WAKE.load(Ordering::Acquire);
    if wake != 0 {
        let _ = sys::notify(&Handle::<Channel>::borrowed(abi::Handle(wake)), 1);
    }
    Some(at)
}

/// Whether `slot` holds a request of the session `label` of `instance`.
fn of(slot: &Slot, instance: u8, label: u64) -> bool {
    slot.instance.load(Ordering::Relaxed) == u32::from(instance)
        && slot.label.load(Ordering::Relaxed) == label
}

/// The answer that waits for the session `label` of `instance`, which leaves
/// the queue with it.
pub fn take(instance: u8, label: u64) -> Option<Who> {
    QUEUE.iter().find_map(|slot| {
        let word = slot.place.word();
        if Place::phase(word) != DONE
            || slot.replies.load(Ordering::Relaxed) != 0
            || !of(slot, instance, label)
        {
            return None;
        }
        let who = get(slot);
        // Another instance may have given the answer up as stale meanwhile.
        slot.place.free_done(word).then_some(who)
    })
}

/// The answer for the place `at` that the request of the session `label` of
/// `instance` took (`ask_for_reply`), which leaves the queue with it; None
/// while there is none, Some(None) when the process service refused.
pub fn answered(at: usize, instance: u8, label: u64) -> Option<Option<Who>> {
    let slot = &QUEUE[at];
    let word = slot.place.word();
    if Place::phase(word) != DONE || !of(slot, instance, label) {
        return None;
    }
    let who = (slot.refused.load(Ordering::Relaxed) == 0).then(|| get(slot));
    slot.place.free_done(word).then_some(who)
}

/// Whether `answered` would give the answer for the place `at`.
pub fn is_answered(at: usize, instance: u8, label: u64) -> bool {
    let slot = &QUEUE[at];
    Place::phase(slot.place.word()) == DONE && of(slot, instance, label)
}

/// The request of the place `at` of the session `label` of `instance` waits no more: its place
/// of the queue goes.
pub fn forget_place(at: usize, instance: u8, label: u64) {
    let slot = &QUEUE[at];
    if !of(slot, instance, label) {
        return;
    }
    // A request the thread has not taken is taken back whole, its handle closed: the thread may
    // be long without a session, and the place is free for another request meanwhile.
    if slot.place.start_asking().is_some() {
        drop(Handle::<Channel>::from_raw(abi::Handle(
            slot.identity.load(Ordering::Acquire),
        )));
        slot.place.finish(false);
        return;
    }
    loop {
        let word = slot.place.word();
        if Place::phase(word) == FREE || !of(slot, instance, label) || slot.place.leave(word) {
            break;
        }
    }
}

/// `probe-late-notary`: a request waited its whole time for the session with the process service,
/// which the thread takes after that (`cargo xtask posix-net bind-flood`).
pub static EXPIRED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The session `label` of `instance` went: its places of the queue go.
pub fn forget(instance: u8, label: u64) {
    for slot in &QUEUE {
        loop {
            let word = slot.place.word();
            if Place::phase(word) == FREE || !of(slot, instance, label) || slot.place.leave(word) {
                break;
            }
        }
    }
}
