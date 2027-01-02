// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Process identity and credentials through the process service (spec 2,
//! section 3.1). Startup takes the session of the process's record from the
//! start data (`posix`), asks the service once for its snapshot and keeps
//! the PID; the PPID is on the record's page, which the service maps at
//! proto_process::PAGE_ADDRESS and changes when the parent goes, so
//! `getpid` and `getppid` always succeed with no call; credentials are
//! queries. Queries allocate nothing and do not touch errno or
//! application TLS. waitpid and waitid wait in two steps (long.rs).
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use process_client::Client;
pub use process_client::{IDENTITY_NAME, START_NAME};
use proto_process::Change;
use proto_wire::{Status, Writer};
use rt::handle::{Channel, Handle};

struct State(UnsafeCell<Option<Client>>);
// SAFETY: startup publishes once before threads; Client methods only borrow it.
unsafe impl Sync for State {}
static STATE: State = State(UnsafeCell::new(None));
struct Identity(UnsafeCell<Option<Handle<Channel>>>);
// SAFETY: startup publishes once before threads; afterwards only shared reads.
unsafe impl Sync for Identity {}
/// The process's identity session (start data `posix-id`), whose copies
/// the process gives to the services that ask who it is.
static IDENTITY: Identity = Identity(UnsafeCell::new(None));
/// The PID of the snapshot at startup.
static PID: AtomicU32 = AtomicU32::new(0);

/// Takes `session`, the session of the process's record (start data
/// `posix`), and the PID of its snapshot.
///
/// # Safety
/// Call exactly once during single-threaded startup, before credential calls.
pub unsafe fn init(session: Handle<Channel>) -> Result<(), Status> {
    // SAFETY: startup has exclusive access until it publishes the client.
    let state = unsafe { &mut *STATE.0.get() };
    if state.is_some() {
        return Err(Status::Kernel(rt::abi::Error::BadState));
    }
    let client = Client::new(session);
    let snapshot = client.query()?;
    PID.store(snapshot.pid, Ordering::Release);
    *state = Some(client);
    crate::signals::publish_initial();
    Ok(())
}

/// The record of a forked child (spec 2, 3.2): its own session `session`
/// and identity session `identity`, which its loader took (Take), in place
/// of the parent's, which name nothing of the child's and go without a
/// close; its PID from the service. The page's classes of signals are
/// the service's from ForkStart, and the actions the copy of the parent's.
///
/// # Safety
/// The child's only thread, before anything else of the layer runs.
pub unsafe fn after_fork(
    session: Handle<Channel>,
    identity: Option<Handle<Channel>>,
) -> Result<(), Status> {
    // SAFETY: the caller's promise gives these borrows alone.
    let (state, own) = unsafe { (&mut *STATE.0.get(), &mut *IDENTITY.0.get()) };
    if let Some(parent) = state.replace(Client::new(session)) {
        core::mem::forget(parent);
    }
    if let Some(parent) = core::mem::replace(own, identity) {
        core::mem::forget(parent);
    }
    let snapshot = client().query()?;
    PID.store(snapshot.pid, Ordering::Release);
    Ok(())
}

/// The service's answer to a request through the session of the process's
/// record: the number its reply carries (0 for a status alone), or the
/// errno of its status. A send that came back INTERRUPTED was never seen
/// by the service and goes again; an accepted request that waits for its
/// reply (a walk of a group) is not taken back by a signal.
pub(crate) fn ask(w: &Writer) -> Result<u32, i32> {
    answer(w, |bytes| bytes.u32().unwrap_or(0))
}

/// `ask` for a reply of a u64 after the status.
pub(crate) fn ask_value(w: &Writer) -> Result<u64, i32> {
    answer(w, |bytes| bytes.u64().map_err(|_| crate::constants::EIO))?
}

/// `ask` for the reply of a timer's setting: the time left and the
/// interval, in nanoseconds.
pub(crate) fn ask_setting(w: &Writer) -> Result<[u64; 2], i32> {
    ask_pair(w)
}

/// The send of `w` to the process service, again while a signal wakes the
/// wait: a request the kernel interrupts was not taken, so asking again
/// repeats nothing.
pub(crate) fn send_again(w: &Writer) -> Result<rt::sys::Reply, rt::abi::Error> {
    loop {
        match rt::sys::send(client().session(), w.as_bytes()) {
            Err(rt::abi::Error::Interrupted) => continue,
            other => return other,
        }
    }
}

/// `ask` for a reply of two u64 after the status.
pub(crate) fn ask_pair(w: &Writer) -> Result<[u64; 2], i32> {
    answer(w, |bytes| match (bytes.u64(), bytes.u64()) {
        (Ok(first), Ok(second)) => Ok([first, second]),
        _ => Err(crate::constants::EIO),
    })?
}

/// The service's answer to `w`, the body of its reply read by `read` once
/// its status is 0; else the errno of the status.
fn answer<T>(w: &Writer, read: impl FnOnce(&mut proto_wire::Reader<'_>) -> T) -> Result<T, i32> {
    use crate::constants::{EACCES, EAGAIN, EINVAL, EIO, EPERM, ESRCH};
    let mut buffer = [0; rt::abi::MESSAGE_MAX];
    let (status, value) = loop {
        match rt::sys::send(client().session(), w.as_bytes()) {
            Err(rt::abi::Error::Interrupted) => continue,
            Err(_) => return Err(EIO),
            Ok(reply) => {
                let mut bytes = proto_wire::Reader::new(reply.bytes(&mut buffer));
                let status = bytes.u32().map_err(|_| EIO)?;
                if status != 0 {
                    break (status, None);
                }
                break (0, Some(read(&mut bytes)));
            }
        }
    };
    match status {
        0 => value.ok_or(EIO),
        proto_process::NO_PROCESS => Err(ESRCH),
        proto_process::PERMISSION => Err(EPERM),
        proto_process::INVALID => Err(EINVAL),
        proto_process::ACCESS => Err(EACCES),
        proto_process::AGAIN => Err(EAGAIN),
        _ => Err(EIO),
    }
}

/// A request of `method` with the numbers `words` as its body.
pub(crate) fn request(method: proto_process::Method, words: &[u32]) -> Result<Writer, i32> {
    let mut w = Writer::new();
    method
        .header()
        .write(&mut w)
        .map_err(|_| crate::constants::EIO)?;
    for &word in words {
        w.u32(word).map_err(|_| crate::constants::EIO)?;
    }
    Ok(w)
}

/// A start that the service answered with AGAIN_PLACE (no place of the loaders is free for it)
/// is sent again after a pause, which doubles from START_PAUSE_FIRST to START_PAUSE_MOST, until
/// START_WAIT has passed on the monotonic clock: a user holds 6 places at most (#719) and each
/// comes back when its load ends, so the starts of an ordinary burst of a shell go through. A
/// load takes some 8 ms alone on the QEMU guest and hundreds of milliseconds beside the loads of
/// two bursts. The longest pause is short, so that a caller who has waited long asks about as
/// often as one who has just come.
const START_PAUSE_FIRST: i64 = 1_000_000;
const START_PAUSE_MOST: i64 = 16_000_000;
const START_WAIT: u64 = 1_000_000_000;

/// Sends the request `w` of a start of a child or of an exec and gives the service's reply. An
/// interrupted send was not accepted and is made again. With `may_wait`, a reply of AGAIN_PLACE
/// is asked again for START_WAIT, and the last one is the caller's; every other reply is the
/// caller's at once.
pub(crate) fn send_start(w: &[u8], may_wait: bool) -> Result<rt::sys::Reply, rt::abi::Error> {
    let now = || rt::time::ticks_to_ns(rt::time::now());
    // Deliberate breakage (`cargo xtask posix-procs user-wait-break`): no start is asked again.
    let wait = if may_wait && !cfg!(feature = "break-start-wait") {
        START_WAIT
    } else {
        0
    };
    let deadline = now().saturating_add(wait);
    let mut pause = START_PAUSE_FIRST;
    loop {
        let reply = match rt::sys::send(client().session(), w) {
            Err(rt::abi::Error::Interrupted) => continue,
            other => other?,
        };
        let mut buffer = [0; rt::abi::MESSAGE_MAX];
        let status = proto_wire::Reader::new(reply.bytes(&mut buffer)).u32();
        if status != Ok(proto_process::AGAIN_PLACE) || now() >= deadline {
            return Ok(reply);
        }
        // A signal ends a pause early; the deadline counts the time that passed.
        let _ = crate::threads::sleep::pause(pause);
        pause = (pause * 2).min(START_PAUSE_MOST);
    }
}

/// Obtain the service's authoritative epoch for a directed job signal.
pub(crate) fn signal_generation(signal: i32) -> Result<u64, i32> {
    let w = request(proto_process::Method::SignalGeneration, &[signal as u32])?;
    let mut bytes = [0; rt::abi::MESSAGE_MAX];
    loop {
        match rt::sys::send(client().session(), w.as_bytes()) {
            Err(rt::abi::Error::Interrupted) => continue,
            Err(_) => return Err(crate::constants::EIO),
            Ok(reply) => {
                let mut r = proto_wire::Reader::new(reply.bytes(&mut bytes));
                let status = r.u32().map_err(|_| crate::constants::EIO)?;
                if status == proto_process::AGAIN {
                    return Err(crate::constants::EAGAIN);
                }
                if status != 0 {
                    return Err(crate::constants::EIO);
                }
                return r.u64().map_err(|_| crate::constants::EIO);
            }
        }
    }
}

pub(crate) fn stop_self(signal: i32, ticket: u64) -> Result<(), i32> {
    let mut w = request(proto_process::Method::StopSelf, &[signal as u32])?;
    w.u64(ticket).map_err(|_| crate::constants::EIO)?;
    ask(&w).map(|_| ())
}

/// 1 fails the next return, `u32::MAX` every return.
static PROBE_RETURN_FAILURE: AtomicU32 = AtomicU32::new(0);
pub(crate) fn probe_return_failure() {
    PROBE_RETURN_FAILURE.store(1, Ordering::Release);
}
pub(crate) fn probe_return_stuck(on: bool) {
    PROBE_RETURN_FAILURE.store(if on { u32::MAX } else { 0 }, Ordering::Release);
}

/// Return process information through its single publisher. Interrupted sends
/// were not accepted and repeat; a stale ticket is acknowledged harmlessly.
pub(crate) fn return_signal(
    signal: i32,
    ticket: u64,
    info: &posix_types::SigInfo,
) -> Result<(), i32> {
    let failing = PROBE_RETURN_FAILURE.load(Ordering::Acquire);
    if failing == u32::MAX || PROBE_RETURN_FAILURE.swap(0, Ordering::AcqRel) != 0 {
        return Err(crate::constants::EIO);
    }
    let mut w = request(proto_process::Method::ReturnSignal, &[signal as u32])?;
    w.u64(ticket)
        .and_then(|()| w.u32(info.si_code as u32))
        .and_then(|()| w.u32(info.si_pid as u32))
        .and_then(|()| w.u32(info.si_uid))
        .and_then(|()| w.u32(info.si_status as u32))
        .and_then(|()| w.u64(info.si_value))
        .map_err(|_| crate::constants::EIO)?;
    ask(&w).map(|_| ())
}

/// A copy of the session of the child `pid`, as its raw handle (the row held-zombie of
/// sched-recipe signal).
#[cfg(feature = "router-claim-hook")]
pub(crate) fn child_session(pid: u32) -> Result<u64, i32> {
    let mut w = Writer::new();
    proto_wire::Header::new(proto_process::PROBE_CHILD_SESSION, proto_process::VERSION)
        .write(&mut w)
        .and_then(|()| w.u32(pid))
        .map_err(|_| crate::constants::EIO)?;
    let mut reply =
        rt::sys::send(client().session(), w.as_bytes()).map_err(|_| crate::constants::EIO)?;
    let session = reply
        .handles
        .take::<Channel>(0)
        .map_err(|_| crate::constants::EIO)?;
    let raw = session.raw().0;
    // Kept open for the row, which has no later use for the number of the handle.
    core::mem::forget(session);
    Ok(raw)
}

/// A ReturnSignal of `signal` sent through `session`; whether the service took it.
#[cfg(feature = "router-claim-hook")]
pub(crate) fn return_through(session: u64, signal: u32) -> bool {
    let Ok(mut w) = request(proto_process::Method::ReturnSignal, &[signal]) else {
        return false;
    };
    // SI_QUEUE with no sender, status or value.
    let sent = w
        .u64(0)
        .and_then(|()| w.u32(proto_process::SI_QUEUE as u32))
        .and_then(|()| w.u32(0))
        .and_then(|()| w.u32(0))
        .and_then(|()| w.u32(0))
        .and_then(|()| w.u64(0));
    let session = rt::handle::Handle::<Channel>::borrowed(rt::abi::Handle(session));
    let mut buffer = [0; rt::abi::MESSAGE_MAX];
    sent.is_ok()
        && rt::sys::send(&session, w.as_bytes())
            .is_ok_and(|reply| proto_wire::Reader::new(reply.bytes(&mut buffer)).u32() == Ok(0))
}

/// Takes `session`, the process's identity session.
///
/// # Safety
/// Call at most once during single-threaded startup, after `init`.
pub unsafe fn set_identity(session: Handle<Channel>) {
    // SAFETY: startup has exclusive access until threads start.
    unsafe { *IDENTITY.0.get() = Some(session) };
}

/// The process's identity session, which startup published; None when its
/// start data had none.
pub fn identity() -> Option<&'static Handle<Channel>> {
    // SAFETY: startup finished publishing before application threads.
    unsafe { &*IDENTITY.0.get() }.as_ref()
}

/// Router: the service asks for the entry of `thread`, a thread of the
/// process, once it set a signal on the page (spec 2, 3.3): the main
/// thread at the start, the next live one when the router leaves
/// (relibc::leaving).
pub fn register_router(thread: &Handle<rt::handle::Thread>) -> Result<(), i32> {
    send_router(router_copy(thread)?)
}

/// The copy of `thread` the service keeps as the router: MANAGE and
/// TRANSFER, made from a handle with DUPLICATE.
pub(crate) fn router_copy(
    thread: &Handle<rt::handle::Thread>,
) -> Result<Handle<rt::handle::Thread>, i32> {
    use crate::constants::EIO;
    use rt::abi::Rights;
    rt::sys::handle_duplicate(thread, Rights::MANAGE | Rights::TRANSFER).map_err(|_| EIO)
}

/// Tells the service that the thread of `copy` routes the process's
/// signals. Never under the table lock of the threads: the service may
/// take long to answer.
pub(crate) fn send_router(copy: Handle<rt::handle::Thread>) -> Result<(), i32> {
    use crate::constants::EIO;
    #[cfg(feature = "thread-probe")]
    assert!(
        !crate::relibc::probe_table_held_by_caller(),
        "the router is named to the service under the table lock"
    );
    let request = proto_process::Method::Router.header().bytes();
    let mut buffer = [0; rt::abi::MESSAGE_MAX];
    let reply =
        rt::sys::send_handles(client().session(), &request, [copy.erase()]).map_err(|_| EIO)?;
    if reply.bytes(&mut buffer) != proto_wire::reply(Status::Ok) {
        return Err(EIO);
    }
    Ok(())
}

/// kill of `pid` with `signal` through the process service (0 checks
/// alone): a process for `pid` above 0, the caller's group for 0, every
/// process but the caller's for -1, the group -`pid` below; ESRCH, EPERM,
/// EINVAL from the service, EAGAIN while another walk of the process's
/// groups is on. A signal to the caller's own process or group comes to a
/// thread of it before the return, the caller when its mask lets it
/// through ([P24-KILL]).
pub fn kill(pid: i32, signal: i32) -> Result<(), i32> {
    let signal = u32::try_from(signal).map_err(|_| crate::constants::EINVAL)?;
    ask(&request(
        proto_process::Method::Kill,
        &[pid as u32, signal],
    )?)?;
    if signal != 0 && (pid == getpid() || (pid <= 0 && pid != -1)) {
        crate::signals::route();
        crate::signals::deliver_now();
    }
    Ok(())
}

/// sigqueue of `signal` with the bytes `value` of the C union sigval to
/// the process `pid` (above 0): the rules of kill, the signals the layer has
/// (1 to 64), and 0 for a check alone. The information the receiver takes
/// carries SI_QUEUE, the caller's PID and real UID, and the value. The
/// service queues the occurrences (at most SIGQUEUE_MAX = 32 for a process
/// at a time): EAGAIN past that. A signal to the caller's own process
/// comes to a thread of it before the return.
pub fn sigqueue(pid: i32, signal: i32, value: u64) -> Result<(), i32> {
    queue(pid, signal, value, 0)
}

/// The signal of the notice of an aio request: `sigqueue` to the caller's own process, with the
/// code SI_ASYNCIO.
pub fn sigqueue_asyncio(signal: i32, value: u64) -> Result<(), i32> {
    queue(getpid(), signal, value, proto_process::QUEUE_ASYNCIO)
}

fn queue(pid: i32, signal: i32, value: u64, mark: u32) -> Result<(), i32> {
    if !(0..=64).contains(&signal) {
        return Err(crate::constants::EINVAL);
    }
    if pid <= 0 {
        return Err(crate::constants::ESRCH);
    }
    let mut w = request(
        proto_process::Method::Queue,
        &[pid as u32, signal as u32 | mark],
    )?;
    w.u64(value).map_err(|_| crate::constants::EIO)?;
    ask(&w)?;
    if signal != 0 && pid == getpid() {
        crate::signals::route();
        crate::signals::deliver_now();
    }
    Ok(())
}

/// The occurrence of `signal` was taken off the page while the service holds
/// more of it queued (`Page::more`): the service puts the next one there.
pub fn signal_next(signal: i32) -> Result<(), i32> {
    let w = request(
        proto_process::Method::Account,
        &[proto_process::account_op::SIGNAL_NEXT, signal as u32],
    )?;
    ask(&w).map(drop)
}

/// killpg of group `pgrp`: 0 is the caller's own, one or below is EINVAL
/// (no group 1 exists: PID 1 is the service).
pub fn killpg(pgrp: i32, signal: i32) -> Result<(), i32> {
    if pgrp < 0 || pgrp == 1 {
        return Err(crate::constants::EINVAL);
    }
    kill(-pgrp, signal)
}

/// setpgid ([P24-SETPGID]) through the service: EINVAL for a negative
/// number; ESRCH, EPERM, EACCES from it.
pub fn setpgid(pid: i32, pgid: i32) -> Result<(), i32> {
    let (Ok(pid), Ok(pgid)) = (u32::try_from(pid), u32::try_from(pgid)) else {
        return Err(crate::constants::EINVAL);
    };
    ask(&request(proto_process::Method::SetPgid, &[pid, pgid])?).map(drop)
}

/// setsid ([P24-SETSID]): the new session's number; EPERM for a leader of
/// a group. The page takes the new numbers before the reply.
pub fn setsid() -> Result<i32, i32> {
    let sid = ask(&request(proto_process::Method::SetSid, &[])?)?;
    i32::try_from(sid).map_err(|_| crate::constants::EIO)
}

/// getpgid of `pid`: the caller's own group from its page with no call.
pub fn getpgid(pid: i32) -> Result<i32, i32> {
    let pid = u32::try_from(pid).map_err(|_| crate::constants::EINVAL)?;
    if pid == 0 || pid == getpid() as u32 {
        return i32::try_from(page().pgid.load(Ordering::Acquire))
            .map_err(|_| crate::constants::EIO);
    }
    let pgid = ask(&request(proto_process::Method::GetPgid, &[pid])?)?;
    i32::try_from(pgid).map_err(|_| crate::constants::EIO)
}

/// One step of the list of processes (`ps`): from the record index
/// `cursor`, the cursor to ask next (`None` once the table is over) and the
/// first live process the service found in its window of records, if any,
/// and the service's pool of memory.
pub fn list(
    cursor: u32,
) -> Result<
    (
        Option<u32>,
        Option<proto_process::Listing>,
        proto_process::Pool,
    ),
    i32,
> {
    use crate::constants::EIO;
    let w = request(proto_process::Method::List, &[cursor])?;
    answer(&w, |bytes| {
        let next = bytes.u32().map_err(|_| EIO)?;
        let found = bytes.u32().map_err(|_| EIO)?;
        let listing = if found == 0 {
            None
        } else {
            Some(proto_process::Listing::read(bytes).map_err(|_| EIO)?)
        };
        let pool = proto_process::Pool::read(bytes).map_err(|_| EIO)?;
        Ok((
            (next != proto_process::LIST_END).then_some(next),
            listing,
            pool,
        ))
    })?
}

/// The budget of the services that `cursor` names and the cursor to ask next
/// (`Method::SystemBudgets`). ENOENT: the service has no page of the budgets.
pub fn system_budget(
    cursor: u32,
) -> Result<(Option<u32>, Option<proto_process::SystemBudget>), i32> {
    use crate::constants::{EINVAL, EIO, ENOENT};
    let w = request(proto_process::Method::SystemBudgets, &[cursor])?;
    answer(&w, |bytes| {
        let next = bytes.u32().map_err(|_| EIO)?;
        let row = match bytes.u32().map_err(|_| EIO)? {
            0 => None,
            _ => Some(proto_process::SystemBudget::read(bytes).map_err(|_| EIO)?),
        };
        Ok(((next != proto_process::LIST_END).then_some(next), row))
    })
    .map_err(|e| match e {
        EINVAL => ENOENT,
        e => e,
    })?
}

/// getsid of `pid`: the caller's own session from its page with no call.
pub fn getsid(pid: i32) -> Result<i32, i32> {
    let pid = u32::try_from(pid).map_err(|_| crate::constants::EINVAL)?;
    if pid == 0 || pid == getpid() as u32 {
        return i32::try_from(page().sid.load(Ordering::Acquire))
            .map_err(|_| crate::constants::EIO);
    }
    let sid = ask(&request(proto_process::Method::GetSid, &[pid])?)?;
    i32::try_from(sid).map_err(|_| crate::constants::EIO)
}

/// The client of the process's record, or None before startup published it.
pub fn try_client() -> Option<&'static Client> {
    // SAFETY: as for `client`: only startup writes, before C entry.
    unsafe { &*STATE.0.get() }.as_ref()
}

/// The client of the process's record, which startup published.
pub fn client() -> &'static Client {
    // SAFETY: startup finished publishing before C entry and application threads.
    unsafe { &*STATE.0.get() }
        .as_ref()
        .expect("process service initialized")
}

fn credentials() -> proto_process::Credentials {
    client()
        .query()
        .expect("live critical process service")
        .credentials
}

pub fn getuid() -> u32 {
    credentials().uid
}
pub fn geteuid() -> u32 {
    credentials().euid
}
pub fn getgid() -> u32 {
    credentials().gid
}
pub fn getegid() -> u32 {
    credentials().egid
}

/// Set by every successful call that changes a user or group identifier of
/// the process since it started; `fork` hands it on with the memory. Such a
/// process leaves no core: its memory may hold what another user put there.
static CREDENTIALS_CHANGED: AtomicBool = AtomicBool::new(false);

pub(crate) fn credentials_changed() -> bool {
    CREDENTIALS_CHANGED.load(Ordering::Relaxed)
}

pub(crate) fn mark_credentials_changed() {
    CREDENTIALS_CHANGED.store(true, Ordering::Relaxed);
    crate::sched::forget_user();
}

fn change(operation: Change, id: u32) -> Result<(), i32> {
    client()
        .change(operation, id)
        .map(|()| mark_credentials_changed())
        .map_err(|error| match error.code() {
            proto_process::INVALID => crate::constants::EINVAL,
            proto_process::PERMISSION => crate::constants::EPERM,
            proto_process::FULL => crate::constants::ENOMEM,
            _ => crate::constants::EIO,
        })
}
pub fn setuid(id: u32) -> Result<(), i32> {
    change(Change::Uid, id)
}
pub fn seteuid(id: u32) -> Result<(), i32> {
    change(Change::EffectiveUid, id)
}
pub fn setgid(id: u32) -> Result<(), i32> {
    change(Change::Gid, id)
}
pub fn setegid(id: u32) -> Result<(), i32> {
    change(Change::EffectiveGid, id)
}

pub fn getpid() -> i32 {
    i32::try_from(PID.load(Ordering::Acquire)).expect("positive signed process namespace")
}

/// The page of the process's record, which the service mapped before the
/// process started.
pub fn page() -> &'static proto_process::Page {
    // SAFETY: the service maps the record's page at PAGE_ADDRESS, read and
    // write, before the first thread runs, for as long as the process
    // lives; its fields are atomics the service writes too.
    unsafe { &*(proto_process::PAGE_ADDRESS as *const proto_process::Page) }
}

pub fn getppid() -> i32 {
    i32::try_from(page().ppid.load(Ordering::Acquire)).expect("signed parent process namespace")
}

/// What a wait found: the child's PID, how it ended and its real UID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waited {
    pub pid: i32,
    pub end: Option<proto_process::End>,
    pub stopped: Option<u8>,
    pub continued: bool,
    pub uid: u32,
}

/// A wait for a child of `selector` with the service's `options`
/// (proto_process::WaitStart) in two steps: what it found, PID 0 for
/// WNOHANG with none; ECHILD with no such child, EINTR when a signal
/// without SA_RESTART ended it, EINVAL for a selector of no child.
pub fn wait(selector: proto_process::Selector, options: u32) -> Result<Waited, i32> {
    use crate::constants::{ECHILD, EIO};
    use proto_process::{Method, WaitResult, WaitStart};
    let mut start = Writer::new();
    Method::WaitStart
        .header()
        .write(&mut start)
        .map_err(|_| EIO)?;
    WaitStart { selector, options }
        .write(&mut start)
        .map_err(|_| EIO)?;
    let keyed = |cancel: bool, key: u64, w: &mut Writer| {
        let method = if cancel {
            Method::WaitCancel
        } else {
            Method::WaitTake
        };
        method.header().write(w)?;
        w.u64(key)
    };
    let mut out = [0; 16];
    // WaitCancel answers with a child's state when there is one, and reaps it: a call that a jump
    // leaves sends WaitAbandon, which leaves the child for the next wait.
    // The deliberate break `break-jump-cancels-wait`: the request is the signal's cancel.
    let abandon = if cfg!(feature = "break-jump-cancels-wait") {
        Method::WaitCancel
    } else {
        Method::WaitAbandon
    };
    let n = crate::long::run_abandonable(
        client().session(),
        start.as_bytes(),
        keyed,
        abandon.header(),
        &mut out,
    )?;
    match WaitResult::read(&out[..n]) {
        Ok(WaitResult::Ended { pid, end, uid }) => Ok(Waited {
            pid: i32::try_from(pid).map_err(|_| EIO)?,
            end: Some(end),
            stopped: None,
            continued: false,
            uid,
        }),
        Ok(WaitResult::Stopped { pid, signal, uid }) => Ok(Waited {
            pid: i32::try_from(pid).map_err(|_| EIO)?,
            end: None,
            stopped: Some(signal),
            continued: false,
            uid,
        }),
        Ok(WaitResult::Continued { pid, uid }) => Ok(Waited {
            pid: i32::try_from(pid).map_err(|_| EIO)?,
            end: None,
            stopped: None,
            continued: true,
            uid,
        }),
        Ok(WaitResult::Nothing) => Ok(Waited {
            pid: 0,
            end: None,
            stopped: None,
            continued: false,
            uid: 0,
        }),
        Ok(WaitResult::NoChild) => Err(ECHILD),
        Err(_) => Err(EIO),
    }
}

/// waitpid: the child of `pid` (waitpid's -1, 0, > 0, < -1) that ended,
/// with `options` (WNOHANG; WUNTRACED and WCONTINUED take nothing until
/// stops come in 5e).
pub fn waitpid(pid: i32, options: i32) -> Result<Waited, i32> {
    use proto_process::{WCONTINUED, WEXITED, WNOHANG, WSTOPPED};
    let options = u32::try_from(options).map_err(|_| crate::constants::EINVAL)?;
    if options & !(WNOHANG | WSTOPPED | WCONTINUED) != 0 {
        return Err(crate::constants::EINVAL);
    }
    let own = page().pgid.load(Ordering::Relaxed);
    wait(proto_process::Selector::of(pid, own), options | WEXITED)
}

/// The probe of condition O2 (5c): with it set, Start carries a second
/// handle, a copy of a channel whose receiver the caller closed, which an
/// honest loader never sends through.
static DECOY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Sets the probe of condition O2.
pub fn probe_decoy(on: bool) {
    DECOY.store(on, Ordering::Relaxed);
}

/// Malformed own-loader packets for the terminal C probe. No foreign
/// endpoint or credential participates in these refusal paths.
static TERMINAL_PACKET_PROBE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static TERMINAL_PACKET_RESULT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub fn probe_terminal_packet_result() -> u64 {
    TERMINAL_PACKET_RESULT.load(Ordering::Acquire)
}
pub fn probe_terminal_packet(mode: u32) {
    TERMINAL_PACKET_PROBE.store(mode, Ordering::Release);
}

/// A live counterfeit terminal endpoint used by the C terminal probe.
static FAKE_TERMINAL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn probe_terminal_fake_start() -> i32 {
    match rt::sys::channel_create(1) {
        Ok(channel) => {
            FAKE_TERMINAL.store(channel.into_raw().0, Ordering::Release);
            0
        }
        Err(_) => crate::constants::EIO,
    }
}

pub fn probe_terminal_fake_control() -> i32 {
    let fake = Handle::<Channel>::borrowed(rt::abi::Handle(FAKE_TERMINAL.load(Ordering::Acquire)));
    let Some(identity) = identity().and_then(|identity| {
        rt::sys::handle_duplicate(
            identity,
            rt::abi::Rights::NOTIFY | rt::abi::Rights::TRANSFER,
        )
        .ok()
    }) else {
        return crate::constants::EIO;
    };
    if rt::sys::send_handles(
        &fake,
        &proto_tty::Method::Controlling.header().bytes(),
        [identity.erase()],
    )
    .is_ok()
    {
        0
    } else {
        crate::constants::EIO
    }
}

pub fn probe_terminal_fake_listen() -> u32 {
    let fake = Handle::<Channel>::borrowed(rt::abi::Handle(FAKE_TERMINAL.load(Ordering::Acquire)));
    let mut identities = 0;
    loop {
        let Ok(received) = rt::sys::receive(&fake) else {
            return u32::MAX;
        };
        if let rt::sys::Received::Message {
            token,
            words,
            handles,
            ..
        } = received
        {
            let stop = u16::from_le_bytes(rt::abi::inline_bytes(&words)[..2].try_into().unwrap())
                == u16::MAX;
            for i in 0..handles.len() {
                if matches!(handles.info(i), Some((rt::abi::ObjectKind::Channel, rights)) if rights.contains(rt::abi::Rights::NOTIFY))
                {
                    identities += 1;
                }
            }
            let _ = token.reply(&proto_wire::reply(proto_wire::Status::Ok));
            if stop {
                return identities;
            }
        }
    }
}

pub fn probe_terminal_fake_stop() -> i32 {
    let fake = Handle::<Channel>::borrowed(rt::abi::Handle(FAKE_TERMINAL.load(Ordering::Acquire)));
    let request = proto_wire::Header::new(u16::MAX, proto_tty::VERSION).bytes();
    if rt::sys::send(&fake, &request).is_ok() {
        0
    } else {
        crate::constants::EIO
    }
}

pub fn probe_terminal_fake_close() {
    let raw = FAKE_TERMINAL.swap(0, Ordering::AcqRel);
    if raw != 0 {
        drop(Handle::<Channel>::from_raw(rt::abi::Handle(raw)));
    }
}

/// The probe of the loader's refusal of the end of a pipe with no session
/// of the pipe service to give (5e): with it set, a spawn's Handles brings
/// no Pipes session.
static NO_PIPES_SESSION: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Sets the probe of the loader's refusal of a pipe's end with no session.
pub fn probe_no_pipes_session(on: bool) {
    NO_PIPES_SESSION.store(on, Ordering::Relaxed);
}

/// The window where the layer writes the block of a spawn (5c); one
/// spawn of the process writes there at a time (SPAWN_LOCK).
pub const SPAWN_WINDOW: usize = 0x6000_0000;
// The window lies in none of the rooms of a program's layout, so that no
// mapping of the program or of the layer can meet it, and a forked child's
// copy never holds it.
const _: () = {
    let mut room = 0;
    while room < proto_loader::ROOMS.len() {
        let r = &proto_loader::ROOMS[room];
        assert!(SPAWN_WINDOW as u64 + 4096 <= r.start || SPAWN_WINDOW as u64 >= r.end);
        room += 1;
    }
};
static SPAWN_LOCK: posix_sync::LayerLock = posix_sync::LayerLock::raising();

/// A file action of posix_spawn (spawn.h): open `path` with `flags` (and
/// `mode` when it creates the file) at `fd`, close `fd`, dup2, chdir and
/// fchdir.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileAction<'a> {
    Open {
        fd: u32,
        path: &'a [u8],
        flags: i32,
        mode: u32,
    },
    Close(u32),
    Dup2(u32, u32),
    Chdir(&'a [u8]),
    Fchdir(u32),
}

/// The child's descriptors and current directory as the file actions
/// shape them (5c, decision 8): a shadow of the caller's table, whose
/// files of the service the caller holds until the child's session shares
/// them, and the descriptors the actions opened in the caller, which close
/// after the spawn.
#[derive(Clone, Copy)]
enum ShadowHold {
    Ordinary(posix_fs::Target),
    Fifo(posix_fd::IoToken, posix_fd::OwnerToken),
}
/// The places of the shadow: the descriptors the child starts with (at most
/// `proto_loader::DESCRIPTORS`) and a few more that the file actions touch.
const SHADOW_MAX: usize = proto_loader::DESCRIPTORS + 16;

/// What the shadow knows of one descriptor: what it names for the child
/// (None once an action closed it), the hold on the caller's description, and
/// the token of a terminal an action opens.
#[derive(Clone, Copy)]
struct ShadowSlot {
    fd: u32,
    entry: Option<(posix_fs::Target, bool)>,
    held: Option<ShadowHold>,
    pending: Option<u32>,
}

/// The child's table is as sparse as the caller's: the descriptors without
/// FD_CLOEXEC, and those an action touches (a descriptor an action closed
/// stays as a slot with no entry, so that it is not read from the caller's
/// table again).
struct Shadow {
    slots: [Option<ShadowSlot>; SHADOW_MAX],
    opened: [Option<u32>; SHADOW_MAX],
    cwd: [u8; proto_loader::PATH_MAX],
    cwd_len: usize,
    /// The creation mask the child starts with: the mode of a file an Open
    /// action creates is cut by it.
    umask: u32,
    terminal_opens: [proto_loader::TerminalAction; proto_loader::TERMINAL_ACTIONS],
    terminal_count: usize,
    terminal_open_count: usize,
    /// POSIX_SPAWN_RESETIDS with effective IDs that differ from the real
    /// ones: the child runs under the real IDs, and the actions of files and
    /// the search of PATH, which run here under the effective ones, check
    /// the permissions with the real ones first (a temporary check until
    /// issue #176 moves the actions into the child, which has the IDs after
    /// the reset: this window between the check and the use stays, issue
    /// #150).
    real_ids: bool,
}

/// Holds the description the descriptor `fd` names, for a request outside the
/// lock: the target to use, and the hold to give back.
fn hold_descriptor(
    files: &mut posix_fs::PosixFs,
    fd: u32,
    owner: Option<posix_fd::OwnerToken>,
    frame: entries::Frame,
) -> Result<(posix_fs::Target, ShadowHold), i32> {
    if matches!(files.target(fd), Ok(posix_fs::Target::Fifo(_))) {
        let owner = owner.ok_or(crate::constants::EIO)?;
        let (token, target) = files
            .begin_fifo_io(owner, fd, frame)
            .map_err(crate::error)?;
        Ok((target, ShadowHold::Fifo(token, owner)))
    } else {
        let target = files.hold(fd).map_err(crate::error)?;
        Ok((target, ShadowHold::Ordinary(target)))
    }
}

impl Shadow {
    /// A shadow with no descriptor, for `take` to fill where it lies: the table is about 9 KiB, and
    /// a second copy of it does not fit beside a signal on the main stack of a program (64 KiB).
    const EMPTY: Shadow = Shadow {
        slots: [None; SHADOW_MAX],
        opened: [None; SHADOW_MAX],
        cwd: [0; proto_loader::PATH_MAX],
        cwd_len: 0,
        umask: 0,
        terminal_opens: [proto_loader::TerminalAction {
            token: 0,
            kind: 0,
            number: 0,
            flags: 0,
        }; proto_loader::TERMINAL_ACTIONS],
        terminal_count: 0,
        terminal_open_count: 0,
        real_ids: false,
    };

    /// The caller's descriptors without FD_CLOEXEC and its current
    /// directory, the files held. ENOMEM when more than the places there are
    /// stay open across the exec or spawn.
    #[inline(never)]
    fn take(&mut self) -> Result<(), i32> {
        let shadow = self;
        let owner = crate::relibc::open_owner()
            .ok()
            .and_then(|owner| posix_fd::OwnerToken::new(owner).ok());
        let frame = crate::change::frame();
        let captured = crate::shared::with_every_descriptor(|files| {
            // The snapshot goes into the shadow itself, and the loop below
            // holds each of its targets (no second table on the stack).
            for (fd, target, flags) in files.descriptors() {
                if flags.close_on_exec {
                    continue;
                }
                shadow.slot_for(fd)?.entry = Some((target, false));
            }
            for at in 0..SHADOW_MAX {
                let Some(slot) = shadow.slots[at].as_mut() else {
                    continue;
                };
                // The holds of the table are fewer than the places of the shadow:
                // a full table is the lack of room the caller is told of.
                let (target, held) =
                    hold_descriptor(files, slot.fd, owner, frame).map_err(|errno| {
                        if errno == crate::constants::EMFILE {
                            crate::constants::ENOMEM
                        } else {
                            errno
                        }
                    })?;
                slot.held = Some(held);
                slot.entry = Some((target, false));
            }
            let own = files.cwd();
            let n = own.len().min(shadow.cwd.len());
            shadow.cwd[..n].copy_from_slice(&own[..n]);
            shadow.cwd_len = n;
            Ok(())
        });
        if let Err(error) = captured {
            shadow.finish();
            return Err(error);
        }
        Ok(())
    }

    fn find(&self, fd: u32) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| slot.is_some_and(|slot| slot.fd == fd))
    }

    /// The slot of `fd`, made when it has none: ENOMEM when all the places
    /// are taken.
    fn slot_for(&mut self, fd: u32) -> Result<&mut ShadowSlot, i32> {
        let at = match self.find(fd) {
            Some(at) => at,
            None => {
                let at = self
                    .slots
                    .iter()
                    .position(Option::is_none)
                    .ok_or(crate::constants::ENOMEM)?;
                self.slots[at] = Some(ShadowSlot {
                    fd,
                    entry: None,
                    held: None,
                    pending: None,
                });
                at
            }
        };
        Ok(self.slots[at]
            .as_mut()
            .expect("the slot was just found or made"))
    }

    fn pending_of(&self, fd: u32) -> Option<u32> {
        self.find(fd)
            .and_then(|at| self.slots[at])
            .and_then(|slot| slot.pending)
    }

    /// What `fd` names for the child, for an action that copies or reads it:
    /// the shadow's entry, or, for a descriptor no action touched and the
    /// caller opened with FD_CLOEXEC, the caller's own (held from here on).
    /// EBADF for none.
    fn source(&mut self, fd: u32) -> Result<(posix_fs::Target, bool), i32> {
        use crate::constants::EBADF;
        if let Some(at) = self.find(fd) {
            return self.slots[at].and_then(|slot| slot.entry).ok_or(EBADF);
        }
        let owner = crate::relibc::open_owner()
            .ok()
            .and_then(|owner| posix_fd::OwnerToken::new(owner).ok());
        let frame = crate::change::frame();
        let (target, flags, held) = crate::shared::with_fd(fd, |files| {
            let flags = files.descriptor_flags(fd).map_err(crate::error)?;
            let (target, held) = hold_descriptor(files, fd, owner, frame)?;
            Ok((target, flags, held))
        })?;
        match self.slot_for(fd) {
            Ok(slot) => {
                slot.entry = Some((target, flags.close_on_exec));
                slot.held = Some(held);
                Ok((target, flags.close_on_exec))
            }
            Err(error) => {
                self.release(held);
                Err(error)
            }
        }
    }

    /// Gives back one hold of the shadow.
    fn release(&mut self, held: ShadowHold) {
        match held {
            ShadowHold::Fifo(token, owner) => crate::fifo_io::finish(token, owner),
            ShadowHold::Ordinary(target) => {
                let _ = crate::close_record::released(|files| files.unhold(target));
            }
        }
    }

    fn cwd(&self) -> &[u8] {
        &self.cwd[..self.cwd_len]
    }

    /// The child starts in the directory with this canonical path.
    fn set_cwd(&mut self, canonical: &[u8]) {
        let mut copy = [0; proto_loader::PATH_MAX];
        copy[..canonical.len()].copy_from_slice(canonical);
        self.cwd = copy;
        self.cwd_len = canonical.len();
    }

    /// `path` against the shadow's current directory, into `out`.
    fn absolute<'o>(
        &self,
        path: &[u8],
        out: &'o mut [u8; proto_loader::PATH_MAX],
    ) -> Result<&'o [u8], i32> {
        use crate::constants::ENOENT;
        if path.is_empty() {
            return Err(ENOENT);
        }
        if path.len() > out.len() {
            return self.absolute_long(path, out);
        }
        let parts: [&[u8]; 3] = if path[0] == b'/' {
            [path, b"", b""]
        } else if self.cwd().ends_with(b"/") {
            [self.cwd(), path, b""]
        } else {
            [self.cwd(), b"/", path]
        };
        let len: usize = parts.iter().map(|p| p.len()).sum();
        if len > out.len() {
            return self.absolute_long(path, out);
        }
        let mut at = 0;
        for p in parts {
            out[at..at + p.len()].copy_from_slice(p);
            at += p.len();
        }
        Ok(&out[..len])
    }

    /// `absolute` of a path that does not fit with the current directory: the directory part is
    /// resolved piece by piece (`names::shorten_from`) and the path that comes out fits.
    #[cold]
    #[inline(never)]
    fn absolute_long<'o>(
        &self,
        path: &[u8],
        out: &'o mut [u8; proto_loader::PATH_MAX],
    ) -> Result<&'o [u8], i32> {
        let mut short = [0; crate::names::MAX_PATH + 1];
        let length = crate::names::shorten_from(self.cwd(), path, &mut short)?;
        out[..length].copy_from_slice(&short[..length]);
        Ok(&out[..length])
    }

    /// The final alias of a temporary open closes at this point in the
    /// action sequence, before any following Open takes effect.
    fn replace_entry(
        &mut self,
        fd: u32,
        entry: Option<(posix_fs::Target, bool)>,
        pending: Option<u32>,
    ) -> Result<(), i32> {
        // A descriptor not in the shadow that an action closes or replaces
        // is entered, so that it is not read from the caller's table again.
        self.slot_for(fd)?;
        if let Some(token) = self.pending_of(fd)
            && pending != Some(token)
            && !self
                .slots
                .iter()
                .flatten()
                .any(|slot| slot.fd != fd && slot.pending == Some(token))
        {
            if self.terminal_count == proto_loader::TERMINAL_ACTIONS {
                return Err(crate::constants::EMFILE);
            }
            self.terminal_opens[self.terminal_count] = proto_loader::TerminalAction {
                token,
                kind: proto_loader::TERMINAL_CLOSE,
                number: 0,
                flags: 0,
            };
            self.terminal_count += 1;
        }
        let slot = self.slot_for(fd)?;
        slot.entry = entry;
        slot.pending = pending;
        Ok(())
    }

    /// One file action, in order ([P24-SPAWN]).
    fn apply(&mut self, action: FileAction<'_>) -> Result<(), i32> {
        use crate::constants::{EBADF, ENOTDIR};
        let slot = |fd: u32| -> Result<u32, i32> {
            ((fd as usize) < posix_fs::OPEN_MAX)
                .then_some(fd)
                .ok_or(EBADF)
        };
        match action {
            FileAction::Close(fd) => {
                self.replace_entry(slot(fd)?, None, None)?;
            }
            FileAction::Dup2(fd, new) => {
                let (target, _) = self.source(slot(fd)?)?;
                // The copy has no FD_CLOEXEC, and so has the descriptor
                // dup2 names twice ([P24-SPAWN]).
                self.replace_entry(slot(new)?, Some((target, false)), self.pending_of(fd))?;
            }
            FileAction::Open {
                fd,
                path,
                flags,
                mode,
            } => {
                let place = slot(fd)?;
                let mut full = [0; proto_loader::PATH_MAX];
                let full = self.absolute(path, &mut full)?;
                use crate::constants::{
                    EINVAL, EMFILE, O_ACCMODE, O_APPEND, O_CHANGES, O_CLOEXEC, O_CLOFORK, O_CREAT,
                    O_DIRECTORY, O_EXCL, O_NOCTTY, O_NONBLOCK, O_TRUNC,
                };
                if flags
                    & !(O_ACCMODE
                        | O_DIRECTORY
                        | O_CLOEXEC
                        | O_CLOFORK
                        | O_CHANGES
                        | O_NOCTTY
                        | O_NONBLOCK
                        | O_CREAT
                        | O_EXCL
                        | O_TRUNC
                        | O_APPEND)
                    != 0
                    || flags & O_ACCMODE == O_ACCMODE
                {
                    return Err(EINVAL);
                }
                let terminal = crate::shared::resolved(full, |transport, path| {
                    if transport.terminal().is_none() {
                        return Ok(None);
                    }
                    transport.terminal_open(path).map_err(crate::error)
                })?;
                if let Some((kind, number)) = terminal {
                    if flags & O_DIRECTORY != 0 {
                        return Err(ENOTDIR);
                    }
                    if self.terminal_open_count == proto_loader::TERMINAL_OPENS
                        || self.terminal_count == proto_loader::TERMINAL_ACTIONS
                    {
                        return Err(EMFILE);
                    }
                    self.replace_entry(place, None, None)?;
                    let token = self.terminal_open_count as u32;
                    self.terminal_opens[self.terminal_count] = proto_loader::TerminalAction {
                        token,
                        kind,
                        number,
                        flags: (flags & (O_ACCMODE | O_NONBLOCK | O_NOCTTY)) as u32,
                    };
                    self.terminal_count += 1;
                    self.terminal_open_count += 1;
                    let slot = self.slot_for(place)?;
                    slot.entry = Some((posix_fs::Target::Tty(0), flags & O_CLOEXEC != 0));
                    slot.pending = Some(token);
                    return Ok(());
                }
                self.replace_entry(place, None, None)?;
                if self.real_ids {
                    self.real_open_allowed(full, flags)?;
                }
                // The caller's own descriptor lives only for the spawn: with
                // FD_CLOEXEC and FD_CLOFORK, so concurrent exec, spawn and
                // fork keep it private. The child's flag is the action's.
                let own = crate::open_policy(
                    full,
                    flags | crate::constants::O_CLOEXEC | crate::constants::O_CLOFORK,
                    mode,
                    self.umask,
                )?;
                let own = own as u32;
                let target =
                    crate::shared::with_fd(own, |files| files.target(own).map_err(crate::error));
                let Some(free) = self.opened.iter_mut().find(|o| o.is_none()) else {
                    let _ = crate::close(own as i32);
                    return Err(crate::constants::EMFILE);
                };
                *free = Some(own);
                let entry = (target?, flags & crate::constants::O_CLOEXEC != 0);
                self.slot_for(place)?.entry = Some(entry);
            }
            FileAction::Chdir(path) => {
                let mut full = [0; proto_loader::PATH_MAX];
                let full = self.absolute(path, &mut full)?;
                if self.real_ids {
                    real_access(full, X_OK)?;
                }
                // The child starts in the canonical path of the directory.
                let mut canonical = [0; crate::names::MAX_PATH + 1];
                let len = crate::names::directory_path(full, &mut canonical)?;
                self.set_cwd(&canonical[..len]);
            }
            FileAction::Fchdir(fd) => {
                let (target, _) = self.source(slot(fd)?)?;
                // The directory the descriptor names now, by the path the
                // service gives it; a descriptor of another service is ENOTDIR.
                let mut canonical = [0; crate::names::MAX_PATH + 1];
                let len = crate::names::descriptor_path(target, &mut canonical)?;
                if self.real_ids {
                    real_access(&canonical[..len], X_OK)?;
                }
                self.set_cwd(&canonical[..len]);
            }
        }
        Ok(())
    }

    /// The descriptors the child starts with: those without FD_CLOEXEC, in
    /// the order of their numbers. ENOMEM when there are more than a block
    /// carries.
    fn descriptors(
        &self,
    ) -> Result<([proto_loader::Descriptor; proto_loader::DESCRIPTORS], usize), i32> {
        use proto_loader::{Descriptor, Names};
        let mut out = [Descriptor {
            fd: 0,
            names: Names::Input,
        }; proto_loader::DESCRIPTORS];
        let mut count = 0;
        for slot in self.slots.iter().flatten() {
            let Some((target, false)) = slot.entry else {
                continue;
            };
            let names = if let Some(token) = slot.pending {
                Names::PendingTerminal(token)
            } else {
                match target {
                    posix_fs::Target::Input => Names::Input,
                    posix_fs::Target::Output => Names::Output,
                    posix_fs::Target::Error => Names::Error,
                    // The mark of a description of the layered root rides in the word, so that
                    // the new image reports the same `st_dev`.
                    posix_fs::Target::Ram(n) => {
                        Names::File(posix_fs::layer::mark_word(n.fd(), n.generation()))
                    }
                    posix_fs::Target::Pipe(n) => Names::Pipe(n),
                    posix_fs::Target::Net(n) => Names::Net {
                        description: n.description,
                        stream: n.stream,
                    },
                    posix_fs::Target::Fifo(n) => Names::Fifo {
                        packed: n.packed(),
                        ram_generation: n.ram_generation(),
                        pipe_generation: n.pipe_generation(),
                    },
                    posix_fs::Target::Tty(n) => Names::Terminal(n),
                    posix_fs::Target::Random(n) => Names::Random(n.fd()),
                    posix_fs::Target::Data(n) => Names::Data {
                        handle: n.handle,
                        directory: n.directory,
                    },
                    posix_fs::Target::Layer(n) => Names::Layer {
                        handle: n.handle,
                        directory: true,
                    },
                    // An epoll descriptor never reaches the new image: its set
                    // goes with ABANDON, and its number is free there.
                    posix_fs::Target::Epoll(_) => continue,
                    // The new image makes the timerfd again from its clock, deadline and period.
                    posix_fs::Target::Timerfd(id) => match crate::timerfd::carried(id) {
                        Some((word, deadline, period)) => Names::Timerfd {
                            word,
                            deadline,
                            period,
                        },
                        None => continue,
                    },
                    // The descriptor of the windows closes on exec: the new image has none.
                    posix_fs::Target::Windows => continue,
                    // The new image makes the signalfd again from its flag and set.
                    posix_fs::Target::Signalfd(id) => match crate::signalfd::carried(id) {
                        Some((word, mask)) => Names::Signalfd { word, mask },
                        None => continue,
                    },
                    #[cfg(feature = "procfs")]
                    posix_fs::Target::Proc(id) => match crate::procfs::carried(id) {
                        Some((node, pid, offset)) => Names::Proc { node, pid, offset },
                        None => continue,
                    },
                    #[cfg(not(feature = "procfs"))]
                    posix_fs::Target::Proc(_) => continue,
                }
            };
            // The child carries 64 at most (`proto_loader::DESCRIPTORS`).
            *out.get_mut(count).ok_or(crate::constants::ENOMEM)? =
                Descriptor { fd: slot.fd, names };
            count += 1;
        }
        // In the order of the numbers (at most 64: an insertion sort).
        for at in 1..count {
            let mut k = at;
            while k > 0 && out[k - 1].fd > out[k].fd {
                out.swap(k - 1, k);
                k -= 1;
            }
        }
        Ok((out, count))
    }

    fn shared_terminals(&self) -> Result<([u32; proto_loader::DESCRIPTORS], usize), i32> {
        let (list, count) = self.descriptors()?;
        let mut ids = [0; proto_loader::DESCRIPTORS];
        let mut n = 0;
        for descriptor in &list[..count] {
            if let proto_loader::Names::Terminal(id) = descriptor.names
                && id != 0
                && !ids[..n].contains(&id)
            {
                ids[n] = id;
                n += 1;
            }
        }
        Ok((ids, n))
    }

    /// The service's descriptions the child's session shares, each once.
    fn shared(&self) -> ([rt::fs::PreparedOpen; proto_loader::DESCRIPTORS], usize) {
        let mut out = [rt::fs::PreparedOpen {
            fd: 0,
            slot: 0,
            generation: 0,
            random: false,
        }; proto_loader::DESCRIPTORS];
        let mut count = 0;
        for slot in self.slots.iter().flatten() {
            let Some((target, false)) = slot.entry else {
                continue;
            };
            let Some(captured) = target.ram_target().map(|n| n.prepared()) else {
                continue;
            };
            if !out[..count].contains(&captured) && count < out.len() {
                out[count] = captured;
                count += 1;
            }
        }
        (out, count)
    }

    /// The ends of pipes the child's session shares, each once.
    fn shared_pipes(
        &self,
    ) -> Result<([proto_pipe::Endpoint; proto_loader::DESCRIPTORS], usize), i32> {
        let (list, count) = self.descriptors()?;
        let mut ends = [proto_pipe::Endpoint::anonymous(0); proto_loader::DESCRIPTORS];
        let mut found = 0;
        for d in &list[..count] {
            let endpoint = match d.names {
                proto_loader::Names::Pipe(n) => Some(proto_pipe::Endpoint::anonymous(n)),
                proto_loader::Names::Fifo {
                    packed,
                    ram_generation,
                    pipe_generation,
                } => posix_fs::FifoTarget::from_packed(packed, ram_generation, pipe_generation)
                    .ok()
                    .map(|target| target.endpoint()),
                _ => None,
            };
            if let Some(n) = endpoint
                && !ends[..found].contains(&n)
            {
                ends[found] = n;
                found += 1;
            }
        }
        Ok((ends, found))
    }

    /// A clone of the session with the data file service that holds the descriptions the child's
    /// descriptors name, none when it has none (the child takes a session at its first use of
    /// `/data`). The current directory is the child's to open again.
    fn clone_data(&self) -> Result<Option<Handle<Channel>>, i32> {
        let (list, count) = self.descriptors()?;
        crate::data::clone_for_child(
            list[..count].iter().filter_map(|d| match d.names {
                proto_loader::Names::Data { handle, .. } => Some(posix_fs::data::Held {
                    handle,
                    clofork: false,
                }),
                _ => None,
            }),
            false,
        )
    }

    /// A clone of the session with the layer service that shares the descriptions the child's
    /// descriptors name, none when it has none (the child takes a session at its first use of
    /// the layered root).
    fn clone_layer(&self) -> Result<Option<Handle<Channel>>, i32> {
        let (list, count) = self.descriptors()?;
        crate::layer::clone_for_child(list[..count].iter().filter_map(|d| match d.names {
            proto_loader::Names::Layer { handle, .. } => Some(posix_fs::data::Held {
                handle,
                clofork: false,
            }),
            _ => None,
        }))
    }

    /// The descriptions of sockets the child's session shares, each once.
    fn shared_nets(&self) -> Result<([u32; proto_loader::DESCRIPTORS], usize), i32> {
        let (list, count) = self.descriptors()?;
        let mut out = [0; proto_loader::DESCRIPTORS];
        let mut found = 0;
        for d in &list[..count] {
            if let proto_loader::Names::Net { description, .. } = d.names
                && !out[..found].contains(&description)
            {
                out[found] = description;
                found += 1;
            }
        }
        Ok((out, found))
    }

    /// The caller lets go: its holds end and the descriptors the actions
    /// opened close (the child's session keeps the descriptions it shares).
    fn finish(&mut self) {
        for at in 0..SHADOW_MAX {
            if let Some(held) = self.slots[at].as_mut().and_then(|slot| slot.held.take()) {
                self.release(held);
            }
        }
        for fd in self.opened.iter_mut().filter_map(Option::take) {
            let _ = crate::close(fd as i32);
        }
    }
}

/// What posix_spawn of a file takes beyond the path and the strings: the
/// spawn-flags and the process group (proto_process::SPAWN_FLAGS), the
/// mask of POSIX_SPAWN_SETSIGMASK (None: the caller's), the signals of
/// POSIX_SPAWN_SETSIGDEF, the caller's umask and the scheduling of
/// POSIX_SPAWN_SETSCHEDULER and POSIX_SPAWN_SETSCHEDPARAM (the policy and
/// priority; None: the caller's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpawnAttributes {
    pub flags: u32,
    pub pgroup: u32,
    pub mask: Option<u64>,
    pub default: u64,
    pub umask: u32,
    pub sched: Option<(i32, i32)>,
}

/// The errno of a refusal of SpawnStart.
pub(crate) fn start_errno(status: Status) -> i32 {
    use crate::constants::{EAGAIN, EINVAL, ENOENT, ENOMEM, EPERM};
    match status {
        Status::Kernel(rt::abi::Error::NoMemory) => ENOMEM,
        status => match status.code() {
            proto_process::NOT_FOUND => ENOENT,
            proto_process::INVALID => EINVAL,
            proto_process::PERMISSION => EPERM,
            // AGAIN, AGAIN_PLACE and every code a later service may add.
            _ => EAGAIN,
        },
    }
}

/// The reason for a NO_STATIC_TLS refusal, on the console: the loader has no
/// console at Go, so the caller's layer says it.
#[cold]
#[inline(never)]
fn say_static_tls_refused() {
    rt::println!(
        "posix: exec: libc.so has no static TLS for a program's own thread-local variables (it lacks __stafeto_static_tls_two)"
    );
}

/// The errno of a loader's answer to Go other than "the image is ready".
pub(crate) fn load_errno(code: u32) -> i32 {
    use crate::constants::*;
    // The match stays a table of values: a call in one of its arms, or one the
    // compiler can thread into it, makes a jump table, an indirect branch on
    // the paths the stack check of exec walks.
    let errno = match core::hint::black_box(code) {
        proto_loader::NO_STATIC_TLS => ENOEXEC,
        proto_loader::NO_ENTRY => ENOENT,
        proto_loader::ACCESS => EACCES,
        proto_loader::NOT_EXEC => ENOEXEC,
        proto_loader::NO_MEMORY => ENOMEM,
        proto_loader::TOO_BIG => E2BIG,
        proto_loader::NAME_TOO_LONG => ENAMETOOLONG,
        proto_loader::PERMISSION => EPERM,
        proto_loader::NOT_DIRECTORY => ENOTDIR,
        proto_loader::NO_CONTROLLING => ENXIO,
        proto_loader::AGAIN => EAGAIN,
        _ => EIO,
    };
    if code == proto_loader::NO_STATIC_TLS {
        say_static_tls_refused();
    }
    errno
}

/// A Loader request and its status. Non-repeatable capability transfers mask
/// thread entries until the reply has been copied: an interrupted send consumes
/// the outgoing handles even when the Loader never received them.
pub(crate) fn ask_loader(
    c: &Handle<Channel>,
    w: &Writer,
    handles: Option<rt::handle::Outgoing>,
) -> u32 {
    struct TransferMask(bool);
    impl Drop for TransferMask {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: restore the entry state that this thread already enabled.
                // The reply and all outgoing resources have ended before this guard.
                unsafe { rt::upcall::enable() }.expect("restore Loader transfer entry state");
            }
        }
    }
    let _mask = if handles.is_some() {
        match rt::upcall::mask() {
            Ok(was_masked) => TransferMask(!was_masked),
            Err(_) => return proto_loader::IO,
        }
    } else {
        TransferMask(false)
    };
    let mut buffer = [0; rt::abi::MESSAGE_MAX];
    let mut handles = handles;
    loop {
        let sent = match handles.take() {
            Some(h) => rt::sys::send_handles(c, w.as_bytes(), h).map_err(|refused| {
                handles = refused.back;
                refused.error
            }),
            None => rt::sys::send(c, w.as_bytes()),
        };
        match sent {
            Err(rt::abi::Error::Interrupted) => continue,
            Err(_) => return proto_loader::IO,
            Ok(reply) => {
                let status = proto_wire::Reader::new(reply.bytes(&mut buffer))
                    .u32()
                    .unwrap_or(proto_loader::IO);
                if TERMINAL_PACKET_PROBE.load(Ordering::Relaxed) != 0 {
                    let method =
                        proto_wire::Header::read(&mut proto_wire::Reader::new(w.as_bytes()))
                            .map_or(0, |h| h.method);
                    TERMINAL_PACKET_RESULT
                        .store((method as u64) << 32 | status as u64, Ordering::Release);
                }
                return status;
            }
        }
    }
}

/// Handles of the sessions `sessions` that are there, by their slots, to
/// the loader `c`: abi::MESSAGE_HANDLES of them a message, so further ones go
/// in a second Handles. The sessions move whatever comes of it; the
/// loader's code of the first message that failed, 0 once all went.
pub(crate) fn give_sessions<const N: usize>(
    c: &Handle<Channel>,
    sessions: [(proto_loader::Slot, Option<Handle<Channel>>); N],
) -> u32 {
    use proto_loader::Method;
    let sessions = match crate::loader_probe::bundle(sessions) {
        Ok(sessions) => sessions,
        Err(_) => return proto_loader::IO,
    };
    let mut left = sessions
        .into_iter()
        .filter_map(|(slot, s)| s.map(|s| (slot, s)));
    loop {
        let mut w = Writer::new();
        if Method::Handles.header().write(&mut w).is_err() {
            return proto_loader::IO;
        }
        let mut handles = rt::handle::Outgoing::new();
        for (slot, session) in left.by_ref().take(rt::abi::MESSAGE_HANDLES) {
            let session = match crate::loader_probe::replace(slot, session) {
                Ok(session) => session,
                Err(_) => return proto_loader::IO,
            };
            if w.u32(slot as u32).is_err() || handles.push(session.erase()).is_err() {
                return proto_loader::IO;
            }
        }
        if handles.is_empty() {
            if crate::loader_probe::omit_completion() {
                return 0;
            }
            let mut done = Writer::new();
            if Method::HandlesDone.header().write(&mut done).is_err() {
                return proto_loader::IO;
            }
            let code = ask_loader(c, &done, None);
            if code == 0 && crate::loader_probe::repeat_bundle() {
                let expected = Status::Kernel(rt::abi::Error::BadState).code();
                if ask_loader(c, &done, None) != expected {
                    return proto_loader::IO;
                }
                let mut late = Writer::new();
                if Method::Handles.header().write(&mut late).is_err()
                    || ask_loader(c, &late, None) != expected
                {
                    return proto_loader::IO;
                }
            }
            return code;
        }
        let code = ask_loader(c, &w, Some(handles));
        if code != 0 {
            return code;
        }
    }
}

/// The block of a spawn of `path` in a new object of the caller's: its
/// length and the object (5c, spec 2, 3.2). E2BIG past {ARG_MAX},
/// ENAMETOOLONG for a path past the limit, ENOMEM.
fn block<'s>(
    path: &[u8],
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    envp: impl Iterator<Item = &'s [u8]> + Clone,
    umask: u32,
    shadow: &Shadow,
    carried: proto_loader::Carried,
) -> Result<(usize, Handle<rt::handle::Memory>), i32> {
    use crate::constants::{E2BIG, EINVAL, ENAMETOOLONG, ENOMEM};
    use proto_loader::{Block, BlockError};
    let cwd = shadow.cwd();
    let (descriptors, count) = shadow.descriptors()?;
    let strings: usize = argv.clone().chain(envp.clone()).map(|s| s.len() + 1).sum();
    if cfg!(feature = "break-arg-max-64k")
        && proto_loader::arg_size(argv.clone().count(), envp.clone().count(), strings) > 64 * 1024
    {
        return Err(E2BIG);
    }
    let len = Block::len(path.len(), cwd.len(), strings) + proto_loader::DESCRIPTOR * count;
    let pages = (len.min(proto_loader::BLOCK_MAX) as u64).next_multiple_of(4096);
    let object = rt::sys::mem_create(pages).map_err(|_| ENOMEM)?;
    let _guard = SPAWN_LOCK.lock();
    let process = crate::allocation::process();
    rt::sys::mem_map(
        process,
        &object,
        0,
        pages,
        SPAWN_WINDOW,
        rt::abi::Access::ReadWrite,
    )
    .map_err(|_| ENOMEM)?;
    // SAFETY: the window maps `pages` bytes of the new object, which only
    // this call uses under SPAWN_LOCK.
    let out = unsafe { core::slice::from_raw_parts_mut(SPAWN_WINDOW as *mut u8, pages as usize) };
    let written = Block::write_with(out, path, cwd, umask, argv, envp, &descriptors[..count])
        .and_then(|len| Block::carry(&mut out[..len], carried).map(|()| len));
    // SAFETY: the mapping made above, which nothing uses after the write.
    let _ = unsafe { rt::sys::mem_unmap(process, SPAWN_WINDOW, pages) };
    match written {
        Ok(len) => Ok((len, object)),
        Err(BlockError::TooBig) => Err(E2BIG),
        Err(BlockError::NameTooLong) => Err(ENAMETOOLONG),
        Err(BlockError::Malformed) => Err(EINVAL),
    }
}

/// posix_spawn of the program in the file at `path` (5c, spec 2, 3.2):
/// the block of `argv` and `envp` goes to a new process's loader, which
/// opens the file through the session of the loaders and answers whether
/// the image is ready; the child gets clones of the caller's sessions
/// with the RAM files, the clock and the console's input, and lives once
/// the service commits it. Every error comes before the return, the child
/// gone: ENOENT, EACCES, ENOEXEC, ENOMEM, E2BIG, ENAMETOOLONG, ENOTDIR,
/// EPERM, EINVAL for a flag the service does not take, EAGAIN past its
/// limits.
pub fn spawn_file<'s, 'a>(
    path: &[u8],
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    envp: impl Iterator<Item = &'s [u8]> + Clone,
    attributes: SpawnAttributes,
    actions: impl Iterator<Item = FileAction<'a>>,
) -> Result<i32, i32> {
    spawn_search(path, None, argv, envp, attributes, actions)
}

/// posix_spawnp: `file` is a name with no slash, searched in the
/// directories of `search` (the value of PATH, `None` for the plain
/// posix_spawn of `file` as a path). The search comes after the file
/// actions, as an execvp in the child would make it: in the directory the
/// actions left as the current one, with the descriptors they made. A
/// directory that is empty stands for the current directory. The first file
/// the caller may execute is the program (a regular file, by the effective
/// IDs); ENOENT when none exists, EACCES when one exists that the caller may
/// not execute (a directory of that name counts).
pub fn spawn_search<'s, 'a>(
    file: &[u8],
    search: Option<&[u8]>,
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    envp: impl Iterator<Item = &'s [u8]> + Clone,
    attributes: SpawnAttributes,
    actions: impl Iterator<Item = FileAction<'a>>,
) -> Result<i32, i32> {
    use crate::constants::ENOENT;
    if file.is_empty() {
        return Err(ENOENT);
    }
    // A pathname of more than 511 bytes: its directory part is resolved piece by piece and the
    // checks that follow are made on the short path.
    if search.is_none() && file.len() > proto_loader::PATH_MAX {
        return spawn_long(file, argv, envp, attributes, actions);
    }
    // A program is never run from the data volume: EACCES before any request to the loader. A
    // relative path that passes 511 bytes with the current directory is ENAMETOOLONG of the route:
    // it is brought down like a long pathname.
    if search.is_none() {
        match crate::data::route(crate::names::AT_FDCWD, file) {
            Err(crate::constants::ENAMETOOLONG) => {
                return spawn_long(file, argv, envp, attributes, actions);
            }
            Err(error) => return Err(error),
            Ok(Some(_)) => return Err(crate::constants::EACCES),
            Ok(None) => {}
        }
    }
    // A path of the layered root goes through the layer service first: the layers that delete the
    // name make it ENOENT, and a name of a layer of the user is never run.
    // `posix_spawnp` (`search` set) is left out of the scripts of a layer of the user: its PATH search
    // takes lower programs alone. `execvp` of the C library searches by `execve`, which runs them.
    // The loader gets the path the service approved. A name of a layer of the user that is a script
    // runs through its interpreter, as for `exec`.
    let routed = match crate::layer::route(crate::names::AT_FDCWD, file) {
        Err(crate::constants::ENAMETOOLONG) if search.is_none() => {
            return spawn_long(file, argv, envp, attributes, actions);
        }
        // A name of the search is looked for in the directories of PATH: the route is no part of it.
        Err(crate::constants::ENAMETOOLONG) => None,
        other => other?,
    };
    let checked = match routed {
        Some(abs) if search.is_none() => match crate::layer::check_exec(&abs) {
            Err(crate::constants::EACCES) => {
                return spawn_refused(file, argv, envp, attributes, actions);
            }
            other => Some(other?),
        },
        _ => None,
    };
    let file = checked.as_ref().map_or(file, |abs| abs.bytes());
    spawn_approved(file, search, argv, envp, attributes, actions)
}

/// `spawn_search` of a pathname over 511 bytes, brought down against the current directory of the
/// caller (`names::shorten_path`).
#[cold]
#[inline(never)]
fn spawn_long<'s, 'a>(
    file: &[u8],
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    envp: impl Iterator<Item = &'s [u8]> + Clone,
    attributes: SpawnAttributes,
    actions: impl Iterator<Item = FileAction<'a>>,
) -> Result<i32, i32> {
    let mut short = [0; crate::names::MAX_PATH + 1];
    let length = crate::names::shorten_path(crate::names::AT_FDCWD, file, &mut short)?;
    spawn_search(&short[..length], None, argv, envp, attributes, actions)
}

/// `spawn_search` of a path that was refused with EACCES: a script of a layer of the user is
/// spawned through its interpreter, anything else stays refused. Apart from `spawn_search` so that
/// the script is not in its frame.
#[inline(never)]
fn spawn_refused<'s, 'a>(
    file: &[u8],
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    envp: impl Iterator<Item = &'s [u8]> + Clone,
    attributes: SpawnAttributes,
    actions: impl Iterator<Item = FileAction<'a>>,
) -> Result<i32, i32> {
    match script_of(file)? {
        Some(script) => spawn_script(file, &script, argv, envp, attributes, actions),
        None => Err(crate::constants::EACCES),
    }
}

/// `spawn_search` once the path of the program is the one the layer service approved.
#[inline(never)]
fn spawn_approved<'s, 'a>(
    file: &[u8],
    search: Option<&[u8]>,
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    envp: impl Iterator<Item = &'s [u8]> + Clone,
    attributes: SpawnAttributes,
    actions: impl Iterator<Item = FileAction<'a>>,
) -> Result<i32, i32> {
    use crate::constants::EINVAL;
    let pgroup = attributes.pgroup;
    if pgroup > i32::MAX as u32 || attributes.flags & !proto_process::SPAWN_FLAGS != 0 {
        return Err(EINVAL);
    }
    // The scheduling the child starts with is checked before anything is
    // made: EINVAL for a policy or priority out of range, EPERM for a
    // rise the caller may not make.
    let sched = crate::sched::for_child(attributes.sched)?;
    let mut shadow = Shadow::EMPTY;
    shadow.take()?;
    shadow.umask = attributes.umask;
    shadow.real_ids = attributes.flags & proto_process::SPAWN_RESETIDS != 0
        && (geteuid() != getuid() || getegid() != getgid());
    let spawned = actions
        .into_iter()
        .try_for_each(|action| shadow.apply(action))
        .and_then(|()| match search {
            None => {
                match spawn_shadowed(file, argv.clone(), envp.clone(), attributes, sched, &shadow) {
                    // The path and the current directory of the child pass 511 bytes together: the
                    // path against that directory, shortened.
                    Err(crate::constants::ENAMETOOLONG) if file.first() != Some(&b'/') => {
                        let mut full = [0; proto_loader::PATH_MAX];
                        let full = shadow.absolute(file, &mut full)?;
                        spawn_shadowed(full, argv, envp, attributes, sched, &shadow)
                    }
                    other => other,
                }
            }
            Some(search) => {
                let mut program = [0; proto_loader::PATH_MAX];
                let length = shadow.find_program(file, search, &mut program)?.len();
                let length = lower_name(&mut program, length)?;
                let program = &program[..length];
                spawn_shadowed(program, argv, envp, attributes, sched, &shadow)
            }
        });
    shadow.finish();
    spawned
}

/// The loader opens a lower name: the program that PATH found (the first `length` bytes of
/// `program`) goes through the same view as a direct spawn, which resolves aliases such as
/// /bin/echo. Gives the length of the name now in `program`. Apart from `spawn_approved`, so that
/// the two paths of the walk are gone from the stack before the child is made.
#[inline(never)]
fn lower_name(program: &mut [u8; proto_loader::PATH_MAX], length: usize) -> Result<usize, i32> {
    let Some(abs) = crate::layer::route(crate::names::AT_FDCWD, &program[..length])? else {
        return Ok(length);
    };
    let lower = crate::layer::check_exec(&abs)?;
    let bytes = lower.bytes();
    program
        .get_mut(..bytes.len())
        .ok_or(crate::constants::ENAMETOOLONG)?
        .copy_from_slice(bytes);
    Ok(bytes.len())
}

/// `spawn_file` of the interpreter of `script`, the path of the script and the caller's own
/// arguments after the interpreter's name (as `exec_script` does).
#[inline(never)]
fn spawn_script<'s, 'a>(
    path: &[u8],
    script: &crate::script::Script,
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    envp: impl Iterator<Item = &'s [u8]> + Clone,
    attributes: SpawnAttributes,
    actions: impl Iterator<Item = FileAction<'a>>,
) -> Result<i32, i32> {
    let interpreter = script.interpreter();
    let arguments = core::iter::once(interpreter)
        .chain(script.argument())
        .chain(core::iter::once(path))
        .chain(argv.skip(1).map(|argument| -> &[u8] { argument }));
    let environment = envp.map(|variable| -> &[u8] { variable });
    // The interpreter is a program like any other: none runs from the data volume or from a layer
    // of the user, and the path the loader opens is the lower set's canonical one.
    if crate::data::route(crate::names::AT_FDCWD, interpreter)?.is_some() {
        return Err(crate::constants::EACCES);
    }
    let approved = match crate::layer::route(crate::names::AT_FDCWD, interpreter)? {
        // The break: the loader is given the interpreter's path as it stands.
        Some(_) if cfg!(feature = "break-layer-script") => None,
        Some(abs) => Some(crate::layer::check_exec(&abs)?),
        None => None,
    };
    let file = approved.as_ref().map_or(interpreter, |abs| abs.bytes());
    spawn_approved(file, None, arguments, environment, attributes, actions)
}

/// X_OK of faccessat.
const X_OK: i32 = 1;

/// Whether the real IDs of the caller have the access `bits` (R_OK 4, W_OK 2,
/// X_OK 1) to `path`: EACCES or the error of the lookup.
fn real_access(path: &[u8], bits: i32) -> Result<(), i32> {
    crate::names::faccessat(crate::names::AT_FDCWD, path, bits, 0)
}

impl Shadow {
    /// An Open action under RESETIDS with differing IDs: what the real IDs
    /// may do to the file. An existing file needs the bits of the access
    /// mode (and write for O_TRUNC); a name to create needs write and search
    /// in its directory.
    fn real_open_allowed(&self, full: &[u8], flags: i32) -> Result<(), i32> {
        use crate::constants::{ENOENT, O_ACCMODE, O_CREAT, O_RDWR, O_TRUNC, O_WRONLY};
        match crate::names::fstatat(crate::names::AT_FDCWD, Some(full), 0) {
            Ok(_) => {
                let mut bits = match flags & O_ACCMODE {
                    O_WRONLY => 2,
                    O_RDWR => 6,
                    _ => 4,
                };
                if flags & O_TRUNC != 0 {
                    bits |= 2;
                }
                real_access(full, bits)
            }
            Err(ENOENT) if flags & O_CREAT != 0 => {
                let slash = full.iter().rposition(|&byte| byte == b'/').unwrap_or(0);
                let parent: &[u8] = if slash == 0 { b"/" } else { &full[..slash] };
                real_access(parent, 2 | X_OK)
            }
            // A lookup that fails otherwise (a missing directory above, no
            // search permission) is the answer of the open that follows.
            Err(_) => Ok(()),
        }
    }

    /// The path of `directory/file` of a candidate of the search of PATH that passes 511 bytes: the
    /// directory is resolved (`names::shorten_from` of the directory and a last `.`) and the name
    /// is added to its canonical path, so that a long directory takes the room of the name too.
    #[cold]
    #[inline(never)]
    fn long_candidate<'o>(
        &self,
        directory: &[u8],
        file: &[u8],
        out: &'o mut [u8; proto_loader::PATH_MAX],
    ) -> Result<&'o [u8], i32> {
        use crate::constants::ENAMETOOLONG;
        let mut joined = [0u8; posix_path::PATHNAME_MAX + 1];
        let length = directory.len() + 1 + file.len();
        if length > posix_path::PATHNAME_MAX {
            return Err(ENAMETOOLONG);
        }
        joined[..directory.len()].copy_from_slice(directory);
        joined[directory.len()] = b'/';
        joined[directory.len() + 1..length].copy_from_slice(file);
        self.absolute(&joined[..length], out)
    }

    /// The first directory of `search` with a file `file` the caller may
    /// execute, as an absolute path against the shadow's current directory.
    fn find_program<'o>(
        &self,
        file: &[u8],
        search: &[u8],
        out: &'o mut [u8; proto_loader::PATH_MAX],
    ) -> Result<&'o [u8], i32> {
        use crate::constants::{EACCES, ENOENT};
        let mut denied = false;
        for directory in search.split(|&byte| byte == b':') {
            let directory: &[u8] = if directory.is_empty() {
                b"."
            } else {
                directory
            };
            let mut candidate = [0; proto_loader::PATH_MAX];
            let length = directory.len() + 1 + file.len();
            let mut full = [0; proto_loader::PATH_MAX];
            let full = if length > candidate.len() {
                // A directory of PATH that is long: its canonical path first, the name after it.
                let Ok(full) = self.long_candidate(directory, file, &mut full) else {
                    continue;
                };
                full
            } else {
                candidate[..directory.len()].copy_from_slice(directory);
                candidate[directory.len()] = b'/';
                candidate[directory.len() + 1..length].copy_from_slice(file);
                let Ok(full) = self.absolute(&candidate[..length], &mut full) else {
                    continue;
                };
                full
            };
            // A candidate that execve would refuse is passed over, as execvp
            // passes it: a directory has the search permission for X_OK and
            // is no program (execve answers EACCES, which execvp remembers
            // and reports when no later directory has the program). The
            // permission is that of the effective IDs, as execve checks it.
            match crate::names::fstatat(crate::names::AT_FDCWD, Some(full), 0) {
                Ok(info) if info.kind == 2 => {}
                Ok(_) => {
                    denied = true;
                    continue;
                }
                Err(EACCES) => {
                    denied = true;
                    continue;
                }
                Err(_) => continue,
            }
            // With RESETIDS and differing IDs the child runs under the real
            // ones: they decide.
            let how = if self.real_ids {
                0
            } else {
                crate::names::AT_EACCESS
            };
            match crate::names::faccessat(crate::names::AT_FDCWD, full, X_OK, how) {
                Ok(()) => {
                    out[..full.len()].copy_from_slice(full);
                    return Ok(&out[..full.len()]);
                }
                Err(EACCES) => denied = true,
                Err(_) => {}
            }
        }
        Err(if denied { EACCES } else { ENOENT })
    }
}

/// spawn_file once the file actions shaped the child's descriptors and
/// current directory in `shadow`.
fn spawn_shadowed<'s>(
    path: &[u8],
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    envp: impl Iterator<Item = &'s [u8]> + Clone,
    attributes: SpawnAttributes,
    (level, sched): (u8, u64),
    shadow: &Shadow,
) -> Result<i32, i32> {
    use crate::constants::{EAGAIN, EIO};
    use proto_process::{Method, SpawnStart};
    let pgroup = attributes.pgroup;
    let (len, object) = block(
        path,
        argv,
        envp,
        attributes.umask,
        shadow,
        proto_loader::Carried::default(),
    )?;
    let block = &crate::threads::own_block;
    let mask = attributes
        .mask
        .unwrap_or_else(|| block().mask.load(Ordering::SeqCst));
    let start = SpawnStart {
        flags: attributes.flags,
        pgroup,
        level,
        mask,
        default: attributes.default,
        sched,
        name: proto_process::name_of(path),
    };
    let mut w = Writer::new();
    Method::SpawnStart.header().write(&mut w).map_err(|_| EIO)?;
    start.write(&mut w).map_err(|_| EIO)?;
    let mut buffer = [0; rt::abi::MESSAGE_MAX];
    let mut reply = send_start(w.as_bytes(), true).map_err(|_| EAGAIN)?;
    let mut r = proto_wire::Reader::new(reply.bytes(&mut buffer));
    let status = Status::from_code(r.u32().map_err(|_| EIO)?);
    if status != Status::Ok {
        return Err(start_errno(status));
    }
    let pid = r.u32().map_err(|_| EIO)?;
    let c = reply.handles.take::<Channel>(0).map_err(|_| EIO)?;
    let pid = i32::try_from(pid).map_err(|_| EIO)?;
    let finished = commit(&c, pid, len, object, shadow);
    if finished.is_err() {
        let _ = ask(&request(Method::SpawnAbort, &[pid as u32])?);
    }
    finished.map(|()| pid)
}

/// execve of the program in the file at `path` with `argv` and `envp`
/// (5c, spec 2, 3.2): the other threads stop and every signal of the
/// caller is held (step 1); the service makes the new process with the
/// loader for this record (ExecStart) and the loader opens and loads the
/// file (step 2); on "the image is ready" (step 3) the descriptors with
/// FD_CLOEXEC close and the sessions move to the loader as they are, the
/// descriptions, offsets and labels with them (step 4); ExecCommit moves
/// the record (step 5) and the service kills this process (step 7) while the loader
/// jumps (step 6). An error before step 4 comes back with every thread
/// and descriptor as it was: ENOENT, EACCES, ENOEXEC, ENOMEM, E2BIG,
/// ENAMETOOLONG, ENOTDIR, EPERM, EAGAIN.
pub fn exec<'s>(
    path: &[u8],
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    envp: impl Iterator<Item = &'s [u8]> + Clone,
    umask: u32,
) -> Result<core::convert::Infallible, i32> {
    let refused = exec_selected(ExecSource::Path(path), argv.clone(), envp.clone(), umask);
    // A name of a layer of the user is no program (EACCES), but a script that starts with `#!`
    // runs through its interpreter (`crate::script`). The check is made after the refusal, so that
    // a program costs no more than before and the frame of `exec_selected` is as it was (the main
    // stack of a program is 64 KiB).
    match refused {
        Err(crate::constants::ENOEXEC) if !cfg!(feature = "break-ram-script") => {
            exec_refused(path, argv, envp, umask, true)
        }
        Err(crate::constants::EACCES) => exec_refused(path, argv, envp, umask, false),
        Err(crate::constants::ENAMETOOLONG) => exec_long(path, argv, envp, umask),
        other => other,
    }
}

/// `exec` of a pathname that the loader's block does not take (over 511 bytes with the current
/// directory): the directory part is resolved piece by piece (`names::shorten_path`) and the
/// program runs again by the short path. The error comes before any thread, descriptor or session
/// is changed, so the second attempt starts from the same state. A script run this way sees the
/// short path as its name.
#[cold]
#[inline(never)]
fn exec_long<'s>(
    path: &[u8],
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    envp: impl Iterator<Item = &'s [u8]> + Clone,
    umask: u32,
) -> Result<core::convert::Infallible, i32> {
    let mut short = [0; crate::names::MAX_PATH + 1];
    let length = crate::names::shorten_path(crate::names::AT_FDCWD, path, &mut short)?;
    let short = &short[..length];
    match exec_selected(ExecSource::Path(short), argv.clone(), envp.clone(), umask) {
        Err(crate::constants::ENOEXEC) if !cfg!(feature = "break-ram-script") => {
            exec_refused(short, argv, envp, umask, true)
        }
        Err(crate::constants::EACCES) => exec_refused(short, argv, envp, umask, false),
        other => other,
    }
}

/// Keep the script head off the ordinary ELF start's stack.
#[inline(never)]
fn exec_refused<'s>(
    path: &[u8],
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    envp: impl Iterator<Item = &'s [u8]> + Clone,
    umask: u32,
    lower: bool,
) -> Result<core::convert::Infallible, i32> {
    let script = if lower {
        crate::script::read_lower(path)?
    } else {
        script_of(path)?.ok_or(crate::constants::EACCES)?
    };
    exec_script(path, &script, argv, envp, umask)
}

/// The script a refused `exec` of `path` is, when the path is a name of a layer of the user that
/// starts with `#!` and the caller may execute it; None leaves the refusal as it was. The
/// interpreter's path is checked the same way every program's is (ENOENT when the layers delete
/// it, EACCES when it lies in a layer of the user), by the `exec` that runs it.
#[inline(never)]
fn script_of(path: &[u8]) -> Result<Option<crate::script::Script>, i32> {
    use crate::layer::Runnable;
    let Some(abs) = crate::layer::route(crate::names::AT_FDCWD, path)? else {
        return Ok(None);
    };
    match crate::layer::runnable(&abs)? {
        Runnable::Layer => crate::script::read(&abs).map(Some),
        Runnable::Lower(_) => Ok(None),
    }
}

/// Runs the interpreter of `script`: its argument, the path of the script and the caller's
/// arguments after its own `argv[0]` follow the interpreter's name.
#[inline(never)]
fn exec_script<'s>(
    path: &[u8],
    script: &crate::script::Script,
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    envp: impl Iterator<Item = &'s [u8]> + Clone,
    umask: u32,
) -> Result<core::convert::Infallible, i32> {
    let interpreter = script.interpreter();
    let arguments = core::iter::once(interpreter)
        .chain(script.argument())
        .chain(core::iter::once(path))
        .chain(argv.skip(1).map(|argument| -> &[u8] { argument }));
    // The strings of the script's line live in this frame: the environment's borrow shortens to
    // match.
    let environment = envp.map(|variable| -> &[u8] { variable });
    exec_selected(ExecSource::Path(interpreter), arguments, environment, umask)
}

/// Execute the exact retained description; current offset and open mode are ignored.
pub fn fexec<'s>(
    fd: i32,
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    envp: impl Iterator<Item = &'s [u8]> + Clone,
    umask: u32,
) -> Result<core::convert::Infallible, i32> {
    let fd = u32::try_from(fd).map_err(|_| crate::constants::EBADF)?;
    exec_selected(ExecSource::Descriptor(fd), argv, envp, umask)
}

#[derive(Clone, Copy)]
enum ExecSource<'a> {
    Path(&'a [u8]),
    Descriptor(u32),
}

#[inline(never)]
fn exec_selected<'s>(
    source: ExecSource<'_>,
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    envp: impl Iterator<Item = &'s [u8]> + Clone,
    umask: u32,
) -> Result<core::convert::Infallible, i32> {
    use crate::constants::ENOENT;
    if matches!(source, ExecSource::Path(path) if path.is_empty()) {
        return Err(ENOENT);
    }
    // The session with the manager's mark moves to the new image as it is, so
    // a process that subscribed as the manager never execs.
    #[cfg(feature = "window")]
    if crate::window::manager_subscribed() {
        return Err(crate::constants::EPERM);
    }
    if let ExecSource::Path(path) = source
        && crate::data::route(crate::names::AT_FDCWD, path)?.is_some()
    {
        return Err(crate::constants::EACCES);
    }
    // The loader gets the path the service approved.
    let checked = match source {
        ExecSource::Path(path) => match crate::layer::route(crate::names::AT_FDCWD, path)? {
            Some(abs) => Some(crate::layer::check_exec(&abs)?),
            None => None,
        },
        ExecSource::Descriptor(_) => None,
    };
    let source = match &checked {
        Some(abs) => ExecSource::Path(abs.bytes()),
        None => source,
    };
    // The claimed network device stays with this image (spec 6, 3.9).
    if crate::fast::claimed() {
        return Err(crate::constants::EPERM);
    }
    let block = crate::threads::own_block();
    // Step 1: every signal of the caller held, the others stopped.
    let mask = block.mask.swap(!0, Ordering::SeqCst);
    if let Err(error) = crate::signals::prepare_exec_signals() {
        block.mask.store(mask, Ordering::SeqCst);
        crate::signals::route();
        crate::signals::deliver_now();
        return Err(error);
    }
    // A router on another CPU may have read the mask as it was and assigned a signal after
    // that return: with the others stopped, it comes back for good.
    let stopped = crate::signals::stop_others()
        .and_then(|()| crate::signals::prepare_exec_signals())
        .and_then(|()| crate::signals::stopped_threads_returned());
    let result = stopped.and_then(|()| {
        let pending = block.pending.load(Ordering::SeqCst) & !proto_process::job::MASK;
        exec_stopped(source, argv, envp, umask, mask, pending, Probe::None)
    });
    // Back from an exec that failed before step 4: all as it was.
    crate::signals::resume_others();
    block.mask.store(mask, Ordering::SeqCst);
    // The signals returned for the exec leave the page again.
    crate::signals::route();
    #[cfg(feature = "change-probe")]
    crate::signals::probe_exec_signal(1);
    crate::signals::deliver_now();
    #[cfg(feature = "change-probe")]
    crate::signals::probe_exec_signal(4);
    result
}

/// exec once the process stopped (steps 2 to 7).
#[inline(never)]
fn exec_stopped<'s>(
    source: ExecSource<'_>,
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    envp: impl Iterator<Item = &'s [u8]> + Clone,
    umask: u32,
    mask: u64,
    pending: u64,
    probe: Probe,
) -> Result<core::convert::Infallible, i32> {
    Err(crate::mmap::on_exec_stack(move || {
        let Err(error) = exec_on_private_stack(source, argv, envp, umask, mask, pending, probe);
        error
    }))
}

#[inline(never)]
fn exec_on_private_stack<'s>(
    source: ExecSource<'_>,
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    envp: impl Iterator<Item = &'s [u8]> + Clone,
    umask: u32,
    mask: u64,
    pending: u64,
    probe: Probe,
) -> Result<core::convert::Infallible, i32> {
    use crate::constants::{EAGAIN, EIO};
    use proto_process::{Method, SpawnStart};
    // Every other thread is stopped before selecting and retaining the source.
    let retained = if let ExecSource::Descriptor(fd) = source {
        let (channel, held) = crate::shared::with_files(|files| {
            let posix_fs::Target::Ram(target) = files.target(fd).map_err(crate::error)? else {
                return Err(crate::constants::EACCES);
            };
            Ok((files.sessions().0.raw(), target.prepared()))
        })?;
        let channel = core::mem::ManuallyDrop::new(Handle::<Channel>::from_raw(channel));
        let clone = rt::fs::Files::clone_exact_on(&channel, &[held])
            .map_err(|status| crate::error(posix_fs::FsError::from(status)))?;
        Some((clone, held))
    } else {
        None
    };
    let path = match source {
        ExecSource::Path(path) => path,
        ExecSource::Descriptor(_) => b"/",
    };
    // More descriptors stay open than a block carries: ENOMEM before any hold.
    let staying = crate::shared::with_files(|files| {
        Ok(files
            .descriptors()
            .filter(|(_, _, flags)| !flags.close_on_exec)
            .count())
    })?;
    if staying > proto_loader::DESCRIPTORS {
        return Err(crate::constants::ENOMEM);
    }
    let mut shadow = Shadow::EMPTY;
    shadow.take()?;
    let carried = proto_loader::Carried {
        pending,
        timers: 0,
        alarm: 0,
    };
    let built = block(path, argv, envp, umask, &shadow, carried);
    shadow.finish();
    let (len, object) = built?;
    // The new image keeps the policy and priority of the calling thread
    // (XSH exec); it starts at the top level and moves there.
    let (level, sched) = crate::sched::for_child(None)?;
    let start = SpawnStart {
        flags: 0,
        pgroup: 0,
        level,
        mask,
        default: 0,
        sched,
        name: match source {
            ExecSource::Path(path) => proto_process::name_of(path),
            ExecSource::Descriptor(_) => [0; proto_process::NAME_LEN],
        },
    };
    let mut w = Writer::new();
    Method::ExecStart.header().write(&mut w).map_err(|_| EIO)?;
    start.write(&mut w).map_err(|_| EIO)?;
    let mut buffer = [0; rt::abi::MESSAGE_MAX];
    let mut reply = send_start(w.as_bytes(), true).map_err(|_| EAGAIN)?;
    let mut r = proto_wire::Reader::new(reply.bytes(&mut buffer));
    let status = Status::from_code(r.u32().map_err(|_| EIO)?);
    if status != Status::Ok {
        return Err(start_errno(status));
    }
    let c = reply.handles.take::<Channel>(0).map_err(|_| EIO)?;
    let ready = image_ready(&c, len, object, retained);
    if let Err(errno) = ready {
        let _ = request(Method::ExecAbort, &[]).and_then(|w| ask(&w));
        return Err(errno);
    }
    // The probes of the window: the old image ends before ExecCommit.
    match probe {
        Probe::None | Probe::Outlive => {}
        Probe::Exit(code) => rt::sys::process_exit(code),
        Probe::Kill => {
            let pid = page().pid.load(Ordering::Acquire) as i32;
            let _ = kill(pid, crate::constants::SIGKILL);
            rt::sys::process_exit(1);
        }
    }
    // The probe of an old image that outlives its ExecCommit keeps a clone
    // of its clock session to ask with afterwards.
    let kept = match probe {
        Probe::Outlive => crate::clock::session().and_then(|clock| {
            rt::service::clone_session(clock, &proto_clock::Method::Clone.header().bytes()).ok()
        }),
        _ => None,
    };
    // Step 4: past this point the old image gives its sessions away, and
    // a failure ends it.
    if !move_files(&c) {
        // The loader refused the sessions (a pipe's end without the
        // session of the pipe service): the new image may not start with
        // descriptors it cannot use, and this one gave its sessions away.
        rt::sys::process_exit(127);
    }
    if request(Method::ExecCommit, &[])
        .and_then(|w| ask(&w))
        .is_err()
    {
        // A distinct probe status witnesses refusal while this image still runs.
        if crate::loader_probe::omit_completion() {
            rt::sys::process_exit(126);
        }
        rt::sys::process_exit(127);
    }
    if let Some(clock) = kept {
        outlived(clock);
    }
    // Step 7: the service killed this process at ExecCommit (for a record
    // of init's table, once init took the new one); the loader of the new
    // image jumps once the record is ready. An exit here ends it all the
    // same.
    rt::sys::process_exit(0)
}

/// What a probe of the window of exec makes of the old image once the
/// new one is ready: nothing; it ends with a code, or by its own SIGKILL,
/// before ExecCommit; or it asks the clock service to set the time after
/// ExecCommit's reply, should it get one.
#[derive(Clone, Copy)]
enum Probe {
    None,
    Exit(u64),
    Kill,
    Outlive,
}

/// The old image of the probe `Probe::Outlive` after ExecCommit: the
/// service should have killed it. It says so on the console and
/// asks the clock service to set the time with its own identity through
/// the clone of the clock session it kept; then it ends.
fn outlived(clock: Handle<Channel>) -> ! {
    rt::println!("posix-procs: the old image lived past ExecCommit");
    let client = posix_clock::Client::from_session(clock);
    let now = posix_time::Time {
        seconds: 1_800_000_000,
        nanos: 0,
    };
    if client.set(now, identity()).is_ok() {
        rt::println!("posix-procs: the old image set the clock");
    }
    rt::sys::process_exit(3)
}

/// The probes of the window of exec (5c): ExecCommit with no exec (the
/// service's status as an errno), an exec whose old image ends with
/// `code` once the new one is ready, before ExecCommit (by its own
/// SIGKILL for a code of 137), and an exec whose old image tries to set
/// the clock after ExecCommit.
pub fn probe_exec_commit() -> i32 {
    match request(proto_process::Method::ExecCommit, &[]).and_then(|w| ask(&w)) {
        Ok(_) => 0,
        Err(errno) => errno,
    }
}

pub fn probe_exec_then_exit<'s>(
    path: &[u8],
    argv: impl Iterator<Item = &'s [u8]> + Clone,
    code: u64,
) -> i32 {
    let probe = match code {
        137 => Probe::Kill,
        code => Probe::Exit(code),
    };
    probe_exec(path, argv, probe)
}

pub fn probe_exec_outlive<'s>(path: &[u8], argv: impl Iterator<Item = &'s [u8]> + Clone) -> i32 {
    probe_exec(path, argv, Probe::Outlive)
}

fn probe_exec<'s>(path: &[u8], argv: impl Iterator<Item = &'s [u8]> + Clone, probe: Probe) -> i32 {
    let block = crate::threads::own_block();
    let mask = block.mask.swap(!0, Ordering::SeqCst);
    let result = crate::signals::stop_others().and_then(|()| {
        exec_stopped(
            ExecSource::Path(path),
            argv,
            [].into_iter(),
            0o022,
            mask,
            0,
            probe,
        )
    });
    crate::signals::resume_others();
    block.mask.store(mask, Ordering::SeqCst);
    match result {
        Ok(never) => match never {},
        Err(errno) => errno,
    }
}

/// Start with the block and Go: Ok once the loader said "the image is
/// ready", else the errno of its answer.
fn image_ready(
    c: &Handle<Channel>,
    len: usize,
    object: Handle<rt::handle::Memory>,
    source: Option<(Handle<Channel>, rt::fs::PreparedOpen)>,
) -> Result<(), i32> {
    use crate::constants::{EIO, ENOMEM};
    use proto_loader::Method;
    let rights = rt::abi::Rights::MAP_READ | rt::abi::Rights::TRANSFER;
    let copy = rt::sys::handle_duplicate(&object, rights).map_err(|_| ENOMEM)?;
    let mut w = Writer::new();
    let mut outgoing = rt::handle::Outgoing::new();
    outgoing.push(copy.erase()).map_err(|_| EIO)?;
    match source {
        Some((source, held)) => {
            Method::StartExecFd
                .header()
                .write(&mut w)
                .map_err(|_| EIO)?;
            w.u32(len as u32).map_err(|_| EIO)?;
            w.u32(held.marked_fd()).map_err(|_| EIO)?;
            w.u64(held.generation).map_err(|_| EIO)?;
            outgoing.push(source.erase()).map_err(|_| EIO)?;
        }
        None => {
            Method::Start.header().write(&mut w).map_err(|_| EIO)?;
            w.u32(len as u32).map_err(|_| EIO)?;
        }
    }
    if ask_loader(c, &w, Some(outgoing)) != 0 {
        return Err(EIO);
    }
    drop(object);
    let mut w = Writer::new();
    Method::Go.header().write(&mut w).map_err(|_| EIO)?;
    match ask_loader(c, &w, None) {
        0 => Ok(()),
        code => Err(load_errno(code)),
    }
}

/// Step 4 of exec: the descriptors with FD_CLOEXEC close (their
/// descriptions with the last of them), then a fresh RAM session sharing
/// retained descriptions and the clock and console sessions go to the Loader.
/// The new image keeps descriptions and offsets under its authenticated binding.
/// Whether the Loader took them.
fn move_files(c: &Handle<Channel>) -> bool {
    use proto_loader::Slot;
    // The CLOSE requests that the stopped threads have not sent go now, and free their places
    // for the closes below.
    if !crate::close_record::send_all() {
        return false;
    }
    // One pass over the numbers in use (not the 1 024 a table may have).
    let mut from = 0;
    loop {
        let found = crate::shared::with_files(|files| {
            Ok(files.next_descriptor(from).map(|fd| {
                let close_on_exec = match files.descriptor_flags(fd) {
                    Ok(flags) => Ok(flags.close_on_exec),
                    Err(posix_fs::FsError::BadFileDescriptor) => Ok(false),
                    Err(error) => Err(crate::error(error)),
                };
                (fd, close_on_exec)
            }))
        });
        let (fd, close_on_exec) = match found {
            Err(_) => return false,
            Ok(None) => break,
            Ok(Some(next)) => next,
        };
        let Ok(close_on_exec) = close_on_exec else {
            return false;
        };
        if close_on_exec && crate::close(fd as i32).is_err() {
            return false;
        }
        from = fd + 1;
    }
    // The mappings go with the old image: the memfds that only they hold close here, before the
    // session moves on to the new image.
    crate::memfd::release_held_for_exec();
    #[cfg(feature = "data")]
    crate::filecache::volume::release_for_exec();
    // A stopped thread never ends the request it holds a description
    // for: a description whose last descriptor went meanwhile closes
    // here, or the new image would keep it in the service with no
    // descriptor.
    if !crate::relibc::detach_for_exec() {
        return false;
    }
    if !crate::shared::abandon_holds() {
        return false;
    }
    // The screen goes back with the old image (spec 3, 3.5).
    crate::display::release_for_exec();
    // And so is the window of the composition service.
    #[cfg(feature = "window")]
    crate::window::release_for_exec();
    #[cfg(feature = "wfd")]
    crate::wfd::release_for_exec();
    #[cfg(feature = "wfc")]
    crate::wfc::release_for_exec();
    // The operations of the stopped threads that wait in the session with the
    // network service go: the new image gets the session itself, with the
    // descriptions of the descriptors that stay.
    crate::net::exec_check();
    crate::net::abandon();
    let mut kept = [rt::fs::PreparedOpen {
        fd: 0,
        slot: 0,
        generation: 0,
        random: false,
    }; posix_fs::INHERITED_MAX];
    let sessions = crate::shared::with_files(|files| {
        let count = files.kept_by_exec(&mut kept).map_err(crate::error)?;
        let (channel, uart) = files.sessions();
        Ok((channel.raw(), uart.map(Handle::raw), count))
    });
    let clock = crate::clock::session().map(Handle::raw);
    let Ok((files, uart, count)) = sessions else {
        return false;
    };
    // The old image's session remains tied to its authority. The new image
    // receives a true unclaimed clone whose Pending binding the Loader authenticates.
    let Ok(files) =
        rt::fs::Files::clone_exact_all_on(&Handle::<Channel>::borrowed(files), &kept[..count])
    else {
        return false;
    };
    // The session with the pipe service moves as it is, with the ends of
    // the descriptors that stay. The operations that wait in it for the
    // threads of this image go first, or they would wait on in the new
    // image's session, and count against its limits: the stopped threads
    // never end them. The sessions of the RAM files and the clock keep no
    // waiting operation, so a general Abandon of long operations has
    // nothing else to do here.
    let Ok((pipes, terminal)) = crate::shared::with_files(|files| {
        Ok((
            files.pipes().map(Handle::raw),
            files.terminal().map(Handle::raw),
        ))
    }) else {
        return false;
    };
    if let Some(pipes) = pipes {
        crate::pipes::abandon(pipes);
    }
    // The terminal's session moves too, its waiting operations gone.
    if let Some(terminal) = terminal {
        crate::terminal::abandon(terminal);
    }
    // The handles move: this image's owner never uses them again.
    let moved = |raw: Option<rt::abi::Handle>| raw.map(Handle::<Channel>::from_raw);
    give_sessions(
        c,
        [
            (Slot::Files, Some(files)),
            (Slot::Clock, moved(clock)),
            (Slot::Driver, moved(uart)),
            (Slot::Pipes, moved(pipes)),
            (Slot::Terminal, moved(terminal)),
            (Slot::Entropy, moved(crate::random::live_session())),
            (Slot::Display, moved(crate::display::session())),
            (Slot::Net, moved(crate::net::session_passive())),
            (Slot::Packages, moved(crate::packages::session())),
            // The session with the data file service goes on with the descriptions of the
            // descriptors that stay: its binding lapses, and the new image binds it again.
            (Slot::Data, moved(crate::data::session_for_exec())),
            // The same for the session with the layer service.
            (Slot::Layer, moved(crate::layer::session_for_exec())),
        ],
    ) == 0
}

/// The errno of a refused Clone: EAGAIN for a service at its limit of
/// clones or sessions (a limit of the moment), ENOMEM, EIO otherwise.
pub(crate) fn clone_errno(status: Status) -> i32 {
    use crate::constants::{EAGAIN, EIO, ENOMEM};
    match status {
        Status::Kernel(rt::abi::Error::LimitReached) => EAGAIN,
        Status::Kernel(rt::abi::Error::NoMemory) => ENOMEM,
        // The file service has no place left for the clone (births, numbers or descriptions).
        Status::Unknown(proto_fs::TOO_MANY_OPEN_FILES | proto_fs::TOO_MANY_FILES_IN_SYSTEM) => {
            EAGAIN
        }
        _ => EIO,
    }
}

/// The parent's side of the loader's protocol for the child `pid`: Start
/// with the block, Go, Handles with clones of the caller's sessions, then
/// SpawnCommit.
fn commit(
    c: &Handle<Channel>,
    pid: i32,
    len: usize,
    object: Handle<rt::handle::Memory>,
    shadow: &Shadow,
) -> Result<(), i32> {
    use crate::constants::{EIO, ENOMEM};
    use proto_loader::{Method, Slot};
    let rights = rt::abi::Rights::MAP_READ | rt::abi::Rights::TRANSFER;
    let copy = rt::sys::handle_duplicate(&object, rights).map_err(|_| ENOMEM)?;
    let mut w = Writer::new();
    Method::Start.header().write(&mut w).map_err(|_| EIO)?;
    w.u32(len as u32).map_err(|_| EIO)?;
    let mut start = rt::handle::Outgoing::new();
    start.push(copy.erase()).map_err(|_| EIO)?;
    if DECOY.load(Ordering::Relaxed) {
        // A loader that sent through it would get PEER_CLOSED, and the
        // spawn would fail.
        let decoy = rt::sys::channel_create(1).map_err(|_| ENOMEM)?;
        let rights = rt::abi::Rights::SEND | rt::abi::Rights::TRANSFER;
        let copy = rt::sys::handle_duplicate(&decoy, rights).map_err(|_| ENOMEM)?;
        drop(decoy);
        start.push(copy.erase()).map_err(|_| EIO)?;
    }
    if ask_loader(c, &w, Some(start)) != 0 {
        return Err(EIO);
    }
    drop(object);
    // The other threads run on beside a spawn.
    let until = crate::fork::ask_until(true);
    // The child's own sessions: clones of the caller's, the one of the
    // RAM files sharing the descriptions the child starts with.
    let clock = crate::clock::session().ok_or(EIO)?;
    let clock = rt::service::clone_session(clock, &proto_clock::Method::Clone.header().bytes())
        .map_err(clone_errno)?;
    let (files, uart) = crate::shared::with_files(|fs| {
        let (files, uart) = fs.sessions();
        Ok((files.raw(), uart.map(Handle::raw)))
    })?;
    let (kept, count) = shadow.shared();
    let files = match crate::loader_probe::forged_files() {
        Some(forged) => forged,
        None => {
            rt::fs::Files::clone_exact_all_on(&Handle::<Channel>::borrowed(files), &kept[..count])
                .map_err(clone_errno)?
        }
    };
    let uart = match uart {
        Some(u) => Some(
            rt::service::clone_session(
                &Handle::<Channel>::borrowed(u),
                &proto_uart::Method::Clone.header().bytes(),
            )
            .map_err(clone_errno)?,
        ),
        None => None,
    };
    // The child's session with the pipe service: a clone of the caller's
    // that holds the ends the child starts with (none the probe of the
    // loader's refusal gives).
    let pipes = match crate::shared::with_files(|fs| Ok(fs.pipes().map(Handle::raw)))? {
        Some(_) if NO_PIPES_SESSION.load(Ordering::Relaxed) => None,
        Some(pipes) => {
            let (ends, count) = shadow.shared_pipes()?;
            Some(crate::fork::pipes_clone(pipes, &ends[..count], until)?)
        }
        None => None,
    };
    // The child's session with the terminal service: a clone of the
    // caller's.
    let terminal = match crate::shared::with_files(|fs| Ok(fs.terminal().map(Handle::raw)))? {
        Some(terminal) => {
            let (ids, count) = shadow.shared_terminals()?;
            Some(crate::terminal::clone_kept(
                terminal,
                Some(&ids[..count]),
                until,
            )?)
        }
        None => None,
    };
    let fake = FAKE_TERMINAL.load(Ordering::Acquire);
    let terminal = if fake != 0 {
        Some(
            rt::sys::handle_duplicate(
                &Handle::<Channel>::borrowed(rt::abi::Handle(fake)),
                rt::abi::Rights::SEND | rt::abi::Rights::TRANSFER,
            )
            .map_err(|_| EIO)?,
        )
    } else {
        terminal
    };
    let entropy = crate::fork::entropy_clone();
    let display = crate::display::clone_session();
    let packages = crate::packages::clone_session();
    let data = shadow.clone_data()?;
    let layer = shadow.clone_layer()?;
    let (nets, count) = shadow.shared_nets()?;
    // The child carries 64 descriptors at most: one portion.
    let net = crate::net::clone_kept(
        |out| {
            out[..count].copy_from_slice(&nets[..count]);
            Ok((count, false))
        },
        until,
    )?;
    let sessions = [
        (Slot::Files, Some(files)),
        (Slot::Clock, Some(clock)),
        (Slot::Driver, uart),
        (Slot::Pipes, pipes),
        (Slot::Terminal, terminal),
        (Slot::Entropy, entropy),
        (Slot::Display, display),
        (Slot::Net, net),
        (Slot::Packages, packages),
        (Slot::Data, data),
        (Slot::Layer, layer),
    ];
    match give_sessions(c, sessions) {
        0 => {}
        // The file service had no place for the child's session.
        proto_loader::AGAIN => return Err(crate::constants::EAGAIN),
        _ => return Err(EIO),
    }
    let packet_probe = TERMINAL_PACKET_PROBE.load(Ordering::Acquire);
    for (packet_index, packet) in shadow.terminal_opens[..shadow.terminal_count]
        .chunks(proto_loader::TERMINAL_PACKET)
        .enumerate()
    {
        if packet_probe == 4 {
            break;
        }
        let mut w = Writer::new();
        Method::TerminalActions
            .header()
            .write(&mut w)
            .map_err(|_| EIO)?;
        w.u32(packet.len() as u32).map_err(|_| EIO)?;
        for (i, &action) in packet.iter().enumerate() {
            let action = if packet_probe == 1 && packet_index == 0 && i == 1 {
                packet[0]
            } else if packet_probe == 2 && packet_index == 1 && i == 0 {
                proto_loader::TerminalAction {
                    flags: u32::MAX,
                    ..action
                }
            } else {
                action
            };
            action.write(&mut w).map_err(|_| EIO)?;
        }
        let code = ask_loader(c, &w, None);
        if code != 0 {
            return Err(load_errno(code));
        }
    }
    if packet_probe == 3 {
        let mut w = Writer::new();
        Method::TerminalActions
            .header()
            .write(&mut w)
            .map_err(|_| EIO)?;
        w.u32(1).map_err(|_| EIO)?;
        proto_loader::TerminalAction::default()
            .write(&mut w)
            .map_err(|_| EIO)?;
        let code = ask_loader(c, &w, None);
        if code != 0 {
            return Err(load_errno(code));
        }
    }
    let mut w = Writer::new();
    Method::Go.header().write(&mut w).map_err(|_| EIO)?;
    let code = ask_loader(c, &w, None);
    if code != 0 {
        return Err(load_errno(code));
    }
    ask(&request(proto_process::Method::SpawnCommit, &[pid as u32])?).map(drop)
}

/// A SpawnStart whose loader never gets a block, for the probes: the
/// child's PID and the parent's copy of C, or the errno of the refusal.
fn start_bare() -> Result<(u32, Handle<Channel>), i32> {
    use crate::constants::EIO;
    use proto_process::{Method, SpawnStart};
    let level = crate::threads::own_block()
        .base_level
        .load(Ordering::Relaxed) as u8;
    let start = SpawnStart {
        flags: 0,
        pgroup: 0,
        level,
        mask: 0,
        default: 0,
        sched: 0,
        name: [0; proto_process::NAME_LEN],
    };
    let mut w = Writer::new();
    Method::SpawnStart.header().write(&mut w).map_err(|_| EIO)?;
    start.write(&mut w).map_err(|_| EIO)?;
    let mut buffer = [0; rt::abi::MESSAGE_MAX];
    let mut reply = send_again(&w).map_err(|_| EIO)?;
    let mut r = proto_wire::Reader::new(reply.bytes(&mut buffer));
    let status = Status::from_code(r.u32().map_err(|_| EIO)?);
    if status != Status::Ok {
        return Err(start_errno(status));
    }
    let pid = r.u32().map_err(|_| EIO)?;
    let c = reply.handles.take::<Channel>(0).map_err(|_| EIO)?;
    Ok((pid, c))
}

/// The probe of a commit before the loader's image is ready: a
/// SpawnStart whose loader never gets a block, SpawnCommit at once, then
/// SpawnAbort; the child's PID in `pid`, and the errno SpawnCommit came
/// back with (0 had it been taken).
pub fn probe_commit_early(pid: &mut i32) -> i32 {
    use proto_process::Method;
    let (child, _c) = match start_bare() {
        Ok(started) => started,
        Err(errno) => return errno,
    };
    *pid = child as i32;
    let committed = request(Method::SpawnCommit, &[child]).and_then(|w| ask(&w));
    let _ = request(Method::SpawnAbort, &[child]).and_then(|w| ask(&w));
    committed.err().unwrap_or(0)
}

/// The parent's copies of C of the two loads `probe_load_start` made (a
/// record may have LOADERS_OF_PARENT, 2, at once).
static PROBE_LOAD_C: [core::sync::atomic::AtomicU64; 2] = [
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
];

/// A SpawnStart for the probe of the waits of other clients while a load
/// is made (the portions of the process service): the child's PID in `pid`
/// and 0, or the errno of the refusal. `place` (0 or 1) is the load's own
/// place for its copy of C; `probe_load_abort` ends the load.
pub fn probe_load_start(place: usize, pid: &mut i32) -> i32 {
    match start_bare() {
        Ok((child, c)) => {
            *pid = child as i32;
            PROBE_LOAD_C[place & 1].store(c.into_raw().0, Ordering::SeqCst);
            0
        }
        Err(errno) => errno,
    }
}

/// SpawnAbort of the load `probe_load_start` made, and the close of the
/// parent's copy of C: 0 or the errno.
pub fn probe_load_abort(place: usize, pid: i32) -> i32 {
    use proto_process::Method;
    let aborted = request(Method::SpawnAbort, &[pid as u32]).and_then(|w| ask(&w));
    let raw = PROBE_LOAD_C[place & 1].swap(0, Ordering::SeqCst);
    if raw != 0 {
        drop(Handle::<Channel>::from_raw(rt::abi::Handle(raw)));
    }
    aborted.err().unwrap_or(0)
}

/// The probe of the loads a record may have at once: up to
/// three SpawnStarts that wait together, then SpawnAbort of each; how
/// many the service took (LOADERS_OF_PARENT, 2, when no load of the
/// record was left behind).
pub fn probe_loads() -> i32 {
    use proto_process::Method;
    let mut started = [None, None, None];
    for slot in &mut started {
        match start_bare() {
            Ok(load) => *slot = Some(load),
            Err(_) => break,
        }
    }
    let mut count = 0;
    for (pid, _c) in started.into_iter().flatten() {
        count += 1;
        let _ = request(Method::SpawnAbort, &[pid]).and_then(|w| ask(&w));
    }
    count
}

/// The bytes of the service's quota left for children (Pool), for the
/// probe that the ends of loads give theirs back; 0 on an error.
/// TtySignal of `signal` to the group `pgid` through the process's own
/// session, for the probe that the process service takes it from the
/// notary session of the terminal service alone: the errno of the
/// refusal, 0 when it was taken.
pub fn probe_tty_signal(pgid: u32, signal: u32) -> i32 {
    match request(proto_process::Method::TtySignal, &[0, pgid, signal]).and_then(|w| ask(&w)) {
        Ok(_) => 0,
        Err(errno) => errno,
    }
}

pub fn probe_pool() -> u64 {
    pool_reply().map_or(0, |(pool, _)| pool)
}

/// How many starts of a child the process service refused, by reason (the
/// indices `proto_process::REFUSED_*`), into `out`; the number of counts
/// written, 0 on an error.
pub fn probe_start_refusals(out: &mut [u64]) -> usize {
    let Some((_, counts)) = pool_reply() else {
        return 0;
    };
    let n = out.len().min(counts.len());
    out[..n].copy_from_slice(&counts[..n]);
    n
}

/// The reply of Pool: the pool and the counts of refused starts.
fn pool_reply() -> Option<(u64, [u64; proto_process::REFUSALS])> {
    let w = request(proto_process::Method::Pool, &[]).ok()?;
    let mut buffer = [0; rt::abi::MESSAGE_MAX];
    let reply = send_again(&w).ok()?;
    let mut r = proto_wire::Reader::new(reply.bytes(&mut buffer));
    if r.u32() != Ok(0) {
        return None;
    }
    let pool = r.u64().ok()?;
    let mut counts = [0; proto_process::REFUSALS];
    for count in &mut counts {
        *count = r.u64().ok()?;
    }
    Some((pool, counts))
}

/// The probe of `addopen`: the descriptor an open action makes in the
/// caller's table while the spawn goes on has FD_CLOEXEC and FD_CLOFORK
/// whatever the action's flags say. 1 when it does, 0 when it does not, the negated
/// errno of a failure.
pub fn probe_addopen_cloexec(path: &[u8]) -> i32 {
    let mut shadow = Shadow::EMPTY;
    if shadow.take().is_err() {
        return -crate::constants::EIO;
    }
    let result = match shadow.apply(FileAction::Open {
        fd: 20,
        path,
        flags: 0,
        mode: 0,
    }) {
        Ok(()) => {
            let own = shadow.opened.iter().flatten().next().copied();
            let seen = crate::shared::with_files(|files| {
                Ok(own.map(|own| {
                    files.descriptors().any(|(fd, _, flags)| {
                        fd == own && flags.close_on_exec && flags.close_on_fork
                    })
                }))
            });
            match seen {
                Ok(Some(found)) => i32::from(found),
                _ => -crate::constants::EIO,
            }
        }
        Err(errno) => -errno,
    };
    shadow.finish();
    result
}

/// Arms the notification of the process's identity session in the process
/// service's channel of identity sessions, as a process that wants a
/// Vouch to take one more entry does (the probe of the longest Vouch). 0,
/// or EIO when the process has no identity session.
pub fn probe_notify_identity() -> i32 {
    match identity() {
        Some(own) if rt::sys::notify(own, 1).is_ok() => 0,
        _ => crate::constants::EIO,
    }
}

/// OPEN_EXEC through the process's bound RAM session, using a live paid
/// pathname proof and the current wire. A normal process receives EPERM.
/// A returned image gives 0; malformed replies and transport errors give EIO.
pub fn probe_open_exec(path: &[u8]) -> i32 {
    use crate::constants::{EIO, EPERM};
    let Ok(session) = crate::shared::with_files(|files| Ok(files.sessions().0.raw())) else {
        return EIO;
    };
    // The process keeps its session alive; this borrowed view closes no handle.
    // The paid request and its Proof cleanup execute outside the files lock.
    let files = core::mem::ManuallyDrop::new(rt::fs::Files::from_sessions(
        Handle::from_raw(session),
        None,
    ));
    match files.open_exec_bound(path) {
        Ok(image) => {
            drop(image);
            0
        }
        Err(proto_wire::Status::Unknown(proto_fs::PERMISSION)) => EPERM,
        Err(_) => EIO,
    }
}
