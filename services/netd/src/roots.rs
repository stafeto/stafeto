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

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use netd::identify::{ASKS, Waiting, Who, may_wait};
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

/// What the thread takes from the first one: the connection to init, the
/// channel of the first instance (the root is a copy of it), the level and
/// the service's process, to map the page in.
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

/// The states of a place of the queue: free, being filled by an instance,
/// filled, being asked about by the thread, answered.
const FREE: u32 = 0;
const FILLING: u32 = 1;
const QUEUED: u32 = 2;
const ASKING: u32 = 3;
const DONE: u32 = 4;

struct Slot {
    state: AtomicU32,
    instance: AtomicU32,
    /// The label of the session, 0 once it went.
    label: AtomicU64,
    charged: AtomicU32,
    /// The identity handle, the thread's to close once it is queued.
    identity: AtomicU64,
    uid: AtomicU32,
    index: AtomicU32,
    generation: AtomicU64,
    loader: AtomicU32,
}

static QUEUE: [Slot; ASKS] = [const {
    Slot {
        state: AtomicU32::new(FREE),
        instance: AtomicU32::new(0),
        label: AtomicU64::new(0),
        charged: AtomicU32::new(0),
        identity: AtomicU64::new(0),
        uid: AtomicU32::new(0),
        index: AtomicU32::new(0),
        generation: AtomicU64::new(0),
        loader: AtomicU32::new(0),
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
            level,
            abi::Policy::Fifo,
            BUFFER,
        )
    };
    match thread {
        Ok(thread) if sys::thread_start(&thread).is_ok() => core::mem::forget(thread),
        _ => {
            STATE.store(ABSENT, Ordering::Release);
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
    if !rt::roots::keep_until(&parent, &channel, proto_net::ROOT, level, "net") {
        STATE.store(ABSENT, Ordering::Release);
        sys::thread_exit()
    }
    serve(&parent, level)
}

/// The thread's work once the root is registered: the page of the generations,
/// then the queue.
fn serve(parent: &Handle<Channel>, level: u8) -> ! {
    let waits = sys::channel_create(level)
        .and_then(|own| Waiter::new(&own, 0, level).map(|timer| (own, timer)));
    let Ok((own, timer)) = waits else {
        STATE.store(ABSENT, Ordering::Release);
        sys::thread_exit()
    };
    let Ok(wake) = sys::handle_duplicate(&own, Rights::NOTIFY) else {
        STATE.store(ABSENT, Ordering::Release);
        sys::thread_exit()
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

/// The notary session with the page of the generations it gave, mapped.
fn mapped_notary(parent: &Handle<Channel>) -> Option<Handle<Channel>> {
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
    if slot
        .state
        .compare_exchange(QUEUED, ASKING, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let identity: Handle<Channel> =
        Handle::from_raw(abi::Handle(slot.identity.load(Ordering::Acquire)));
    let who = (slot.label.load(Ordering::SeqCst) != 0)
        .then(|| vouch(notary, &identity))
        .flatten();
    drop(identity);
    let Some(who) = who.filter(|_| slot.label.load(Ordering::SeqCst) != 0) else {
        slot.state.store(FREE, Ordering::SeqCst);
        return;
    };
    slot.uid.store(who.uid, Ordering::Relaxed);
    slot.index.store(who.index, Ordering::Relaxed);
    slot.generation.store(who.generation, Ordering::Relaxed);
    slot.loader.store(u32::from(who.loader), Ordering::Relaxed);
    slot.state.store(DONE, Ordering::SeqCst);
}

/// What the process service says of the process whose identity session
/// `identity` is a copy of; None for any other channel.
fn vouch(notary: &Handle<Channel>, identity: &Handle<Channel>) -> Option<Who> {
    let copy = sys::handle_duplicate(identity, Rights::NOTIFY | Rights::TRANSFER).ok()?;
    let request = proto_process::Method::Vouch.header().bytes();
    let reply = sys::send_handles(notary, &request, [copy.erase()]).ok()?;
    let mut buffer = [0; MESSAGE_MAX];
    let who = proto_process::WhoReply::read(reply.bytes(&mut buffer)).ok()?;
    Some(Who {
        uid: who.credentials.uid,
        index: who.index,
        generation: who.generation,
        loader: who.loader.is_some(),
    })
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

/// Queues the identity of the session `label` of `instance`, charged to
/// `charged`, when it may wait (`netd::identify`); the handle closes when it
/// may not.
pub fn ask(instance: u8, label: u64, charged: u32, identity: Handle<Channel>) {
    let Some((at, slot)) = QUEUE.iter().enumerate().find(|(_, slot)| {
        slot.state
            .compare_exchange(FREE, FILLING, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }) else {
        return;
    };
    slot.instance.store(u32::from(instance), Ordering::Relaxed);
    slot.label.store(label, Ordering::SeqCst);
    slot.charged.store(charged, Ordering::Relaxed);
    // Two instances that fill places at once may each see the other's and
    // refuse, never both take one past a bound by more than the other's.
    let others = QUEUE
        .iter()
        .enumerate()
        .filter(|&(i, other)| i != at && other.state.load(Ordering::SeqCst) != FREE)
        .map(|(_, other)| Waiting {
            instance: other.instance.load(Ordering::Relaxed) as u8,
            label: other.label.load(Ordering::Relaxed),
            charged: other.charged.load(Ordering::Relaxed),
        });
    let asking = Waiting {
        instance,
        label,
        charged,
    };
    if !may_wait(others, asking) {
        slot.state.store(FREE, Ordering::SeqCst);
        return;
    }
    slot.identity
        .store(identity.into_raw().0, Ordering::Release);
    slot.state.store(QUEUED, Ordering::SeqCst);
    let wake = WAKE.load(Ordering::Acquire);
    if wake != 0 {
        let _ = sys::notify(&Handle::<Channel>::borrowed(abi::Handle(wake)), 1);
    }
}

/// The answer that waits for the session `label` of `instance`, which leaves
/// the queue with it.
pub fn take(instance: u8, label: u64) -> Option<Who> {
    let slot = QUEUE.iter().find(|slot| {
        slot.state.load(Ordering::SeqCst) == DONE
            && slot.instance.load(Ordering::Relaxed) == u32::from(instance)
            && slot.label.load(Ordering::Relaxed) == label
    })?;
    let who = Who {
        uid: slot.uid.load(Ordering::Relaxed),
        index: slot.index.load(Ordering::Relaxed),
        generation: slot.generation.load(Ordering::Relaxed),
        loader: slot.loader.load(Ordering::Relaxed) != 0,
    };
    slot.state.store(FREE, Ordering::SeqCst);
    Some(who)
}

/// The session `label` of `instance` went: its places of the queue go.
pub fn forget(instance: u8, label: u64) {
    for slot in &QUEUE {
        if slot.state.load(Ordering::SeqCst) == FREE
            || slot.instance.load(Ordering::Relaxed) != u32::from(instance)
            || slot.label.load(Ordering::Relaxed) != label
        {
            continue;
        }
        // A request the thread holds sees the label go and frees its place.
        slot.label.store(0, Ordering::SeqCst);
        let _ = slot
            .state
            .compare_exchange(DONE, FREE, Ordering::SeqCst, Ordering::SeqCst);
    }
}
