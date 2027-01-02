// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Long operations of services in two steps (spec 2, 3.4; design of 5a,
//! 1.7, 1.8; proto_wire::long), from the calling thread. "Start" goes
//! without a handle: a ready result comes in its reply, one round trip.
//! Otherwise the service answers WAIT k; the thread sends "take k" with a
//! copy of its own channel labelled k (NOTIFY) and waits in `receive` on
//! its channel until bit 0 comes in that slot, then takes the result. A
//! signal entry ends the wait with "cancel k" unless every handler that ran
//! had SA_RESTART: then it waits on, the operation still alive in the
//! service. A request of cancellation (bit CANCEL or an entry) cancels too,
//! and the caller's point takes it. A result that was ready when the cancel
//! came is returned: nothing is lost.
//!
//! A call that never comes back to its wait (a jump out of a handler, the end of the thread in
//! one) leaves the operation in the service, which holds a place for it. The thread's record of
//! the operation (`inflight::Long`) sends the cancel then, and takes no answer.
use crate::constants::*;
use core::cell::RefCell;
use core::sync::atomic::Ordering;
use posix_thread::flag;
use proto_wire::{Header, Status, Writer, long};
use rt::abi::{Error, MESSAGE_MAX, Rights, Source};
use rt::handle::{Channel, Handle, Incoming, Memory, Outgoing, Timer};
use rt::sys;

/// The errno of a refusal of the service's own, which `run_with` takes;
/// None leaves the refusal to the kernel's errors (EIO for the rest).
type Refusal<'a> = &'a dyn Fn(Status) -> Option<i32>;

/// Paid tcdrain record receives accepted keys/results before delivery opens.
pub(crate) trait Custody {
    fn record(&self, kind: u32, key: u64) -> Result<(), i32>;
}
/// The handles that travel with a long operation: those the start sends (SCM_RIGHTS
/// passes) and those its READY reply brought. The start's go with its first
/// request and are given back when the kernel returns them (a request that was
/// interrupted before a service took it), so that the start can go again.
pub(crate) struct Carried {
    pub out: Outgoing,
    pub back: Incoming,
}

impl Carried {
    pub(crate) fn new() -> Self {
        Carried {
            out: Outgoing::new(),
            back: Incoming::none(),
        }
    }
}

struct Mode<'a> {
    point: bool,
    authenticated: bool,
    /// The copy of the identity session may be duplicated by the service
    /// (it keeps it and has it vouched again when the credentials change).
    duplicable: bool,
    custody: Option<&'a dyn Custody>,
    /// The monotonic time in ns at which the wait ends with ETIMEDOUT.
    deadline: Option<u64>,
    /// Asked once after the start has answered WAIT and before the first
    /// take: false ends the operation with EAGAIN (a cancel).
    check: Option<&'a dyn Fn() -> bool>,
    /// A handler that ran since the operation began ends the wait whether
    /// or not it had SA_RESTART (connect, XSH: the connection goes on and
    /// the call fails with EINTR).
    every_handler: bool,
    /// The handles the start sends and the reply brings.
    carried: Option<&'a RefCell<Carried>>,
    page: Option<&'a Handle<Memory>>,
    /// A start the kernel took back from the queue goes again even after a handler without
    /// SA_RESTART ended the operation (a write that may not block): the service has changed
    /// nothing. If the start then answers WAIT, the ended operation takes its way out with
    /// EINTR as before, so only a start that the service can answer at once gains.
    start_again: bool,
    left: Left,
}

/// What a call that will not come back does with its operation (`inflight::Long`).
#[derive(Clone, Copy)]
enum Left {
    /// Its cancel: one that takes nothing of a result that is ready.
    Cancel,
    /// A request of its own, for a service whose cancel takes a ready result: its header, and
    /// the key follows it. A header is data, so `run_in` calls nothing indirect for it (the
    /// bound of the start path's stack, `cargo xtask start-stack`).
    Abandon(Header),
    /// Nothing: the service holds one operation, which the next start replaces.
    Stays,
}

impl Mode<'_> {
    fn plain(point: bool, authenticated: bool) -> Self {
        Self {
            point,
            authenticated,
            duplicable: false,
            custody: None,
            deadline: None,
            check: None,
            every_handler: false,
            carried: None,
            page: None,
            start_again: false,
            left: Left::Cancel,
        }
    }
}

/// The thread's timer, set for a deadline and cancelled when the wait is over.
struct Alarm<'a>(&'a posix_thread::Block, bool);

impl Alarm<'_> {
    /// The timer now: a handler may have made it again (posix_sync::wait_timer).
    fn timer(&self) -> core::mem::ManuallyDrop<Handle<Timer>> {
        Handle::<Timer>::borrowed(rt::abi::Handle(self.0.timer.load(Ordering::Relaxed)))
    }
}

impl Drop for Alarm<'_> {
    fn drop(&mut self) {
        if self.1 {
            let _ = sys::timer_cancel(&self.timer());
        }
    }
}

/// A short custody transition closes kernel and synchronous unlock delivery.
/// It covers one RPC at most; never the long receive or admission pause.
pub(crate) struct ShortScope {
    local: Option<posix_sync::DeliveryPreparation<'static>>,
    kernel: Option<rt::upcall::DeferredEntry>,
}
impl ShortScope {
    pub(crate) fn enter(enabled: bool) -> Result<Self, i32> {
        if !enabled {
            return Ok(Self {
                local: None,
                kernel: None,
            });
        }
        // Lifetime help can run before any TCB is published on a raw worker.
        // Such a caller cannot take local preparation and must not admit one.
        let block = unsafe { posix_thread::block().as_ref() }.ok_or(EIO)?;
        let kernel = rt::upcall::defer_entries().map_err(|_| EIO)?;
        let local = posix_sync::DeliveryPreparation::begin(block);
        Ok(Self {
            local: Some(local),
            kernel: Some(kernel),
        })
    }
}
impl Drop for ShortScope {
    fn drop(&mut self) {
        if self.local.is_some() {
            let block = crate::threads::own_block();
            if block.flags.load(Ordering::SeqCst) & flag::ENTRY_DEFERRED != 0 {
                let thread = Handle::<rt::handle::Thread>::borrowed(rt::abi::Handle(
                    block.thread.load(Ordering::Relaxed),
                ));
                sys::thread_upcall_request(&thread).expect("short custody delivery owner");
            }
        }
        drop(self.local.take());
        drop(self.kernel.take());
    }
}

/// One request to `service` and its long reply, copied into `out`: the
/// kind and, for READY, the length. EINTR when the kernel interrupted the
/// request before its reply; a refusal as `refusal` says.
#[allow(clippy::too_many_arguments)]
fn call(
    service: &Handle<Channel>,
    request: &[u8],
    handle: Option<Handle<Channel>>,
    out: &mut [u8],
    refusal: Refusal<'_>,
    authenticated: bool,
    duplicable: bool,
    custody: Option<&dyn Custody>,
    carried: Option<&RefCell<Carried>>,
    page: Option<&Handle<Memory>>,
) -> Result<(u32, usize, u64), i32> {
    let _scope = ShortScope::enter(custody.is_some())?;
    let identity = authenticated
        .then(|| identity_copy(duplicable).ok_or(EIO))
        .transpose()?;
    // The handles of the start go with the request that has none of its own.
    let carrying = match carried {
        Some(cell) if identity.is_none() && handle.is_none() && !cell.borrow().out.is_empty() => {
            Some((
                cell,
                core::mem::replace(&mut cell.borrow_mut().out, Outgoing::new()),
            ))
        }
        _ => None,
    };
    let reply = match (identity, handle) {
        (None, notify) if page.is_some() => {
            let copy = sys::handle_duplicate(page.unwrap(), Rights::MAP_READ | Rights::TRANSFER)
                .map_err(|_| EAGAIN)?;
            match notify {
                Some(h) => sys::send_handles(service, request, [copy.erase(), h.erase()]),
                None => sys::send_handles(service, request, [copy.erase()]),
            }
            .map_err(|refused| refused.error.into_errno())?
        }
        _ if carrying.is_some() => {
            let (cell, out) = carrying.expect("the handles of the start");
            sys::send_handles(service, request, out).map_err(|refused| {
                // An interrupted start gets its handles back for the next.
                if let Some(back) = refused.back {
                    cell.borrow_mut().out = back;
                }
                refused.error.into_errno()
            })?
        }
        (Some(identity), Some(handle)) => {
            sys::send_handles(service, request, [identity.erase(), handle.erase()])
                .map_err(|refused| refused.error.into_errno())?
        }
        (Some(identity), None) => sys::send_handles(service, request, [identity.erase()])
            .map_err(|refused| refused.error.into_errno())?,
        (None, None) => sys::send(service, request).map_err(|e| e.into_errno())?,
        (None, Some(handle)) => sys::send_handles(service, request, [handle.erase()])
            .map_err(|refused| refused.error.into_errno())?,
    };
    let mut buffer = [0; MESSAGE_MAX];
    let bytes = reply.bytes(&mut buffer);
    let len = bytes.len();
    let parsed = long::Reply::read(bytes);
    let result = match parsed {
        Ok(long::Reply::Ready(result)) => {
            let n = result.len().min(out.len());
            out[..n].copy_from_slice(&result[..n]);
            if let Some(cell) = carried {
                cell.borrow_mut().back = reply.handles;
            }
            Ok((long::READY, n, 0))
        }
        Ok(long::Reply::Wait(key)) => Ok((long::WAIT, 0, key)),
        Ok(long::Reply::Armed) => Ok((long::ARMED, 0, 0)),
        Ok(long::Reply::Cancelled) => Ok((long::CANCELLED, 0, 0)),
        Err(status) if refusal(status).is_some() => Err(refusal(status).unwrap_or(EIO)),
        Err(Status::Kernel(Error::LimitReached)) => Err(EAGAIN),
        Err(Status::Kernel(error)) => Err(error.into_errno()),
        Err(_) => Err(EIO),
    };
    // The reply's copy on the stack goes (a key of the entropy service
    // among them), and a child of fork finds none of it.
    posix_random::erase(&mut buffer[..len]);
    if let (Some(custody), Ok((kind, _, key))) = (custody, result)
        && matches!(kind, long::WAIT | long::READY | long::CANCELLED)
        && custody.record(kind, key).is_err()
    {
        // Accepted server state must never escape without its resident owner.
        sys::process_exit(127);
    }
    result
}

trait Errno {
    fn into_errno(self) -> i32;
}
impl Errno for Error {
    fn into_errno(self) -> i32 {
        match self {
            Error::Interrupted => EINTR,
            Error::LimitReached => EAGAIN,
            Error::BadState => EBUSY,
            _ => EIO,
        }
    }
}

/// Keeps the caller's NO_RESTART across a nested long operation: a
/// handler without SA_RESTART that ran while the outer one waited stays
/// seen by it, whatever the inner one clears (a handler may read too).
pub(crate) struct OuterRestart(posix_thread::restart::Saved);

impl OuterRestart {
    /// Opens a scope of the calling thread: the outermost one clears the bit and keeps what it
    /// found, an inner one only counts (`posix_thread::restart`), so a handler that ran before an
    /// inner wait began still ends it.
    pub(crate) fn enter(flags: &core::sync::atomic::AtomicU32) -> OuterRestart {
        OuterRestart(posix_thread::restart::enter(flags))
    }
}

impl Drop for OuterRestart {
    fn drop(&mut self) {
        posix_thread::restart::leave(&crate::threads::own_block().flags, self.0);
    }
}

/// Whether the wait of the operation ends with "cancel k": a request of
/// cancellation when the operation is a point of cancellation (`point`),
/// or a handler without SA_RESTART ran since it started.
pub(crate) fn ending(flags: &core::sync::atomic::AtomicU32, point: bool) -> bool {
    (point && crate::threads::cancel::requested())
        || flags.load(Ordering::SeqCst) & flag::NO_RESTART != 0
}

/// Runs a long operation on `service`: `start` is its first request,
/// `keyed(cancel, k)` writes "take k" or "cancel k". The result goes into
/// `out`; its length, or EINTR when a signal or cancellation ended it with
/// no effect. Once the service answered WAIT k, every way out of here
/// goes through a "take k" that brings the result or a "cancel k": a
/// "take" that the kernel took back from the queue (EINTR), or a labelled
/// copy that could not be made, ends as an entry in the wait does. The
/// service keeps the operation until then, or until the client's session
/// goes; a thread that leaves this function by a jump or by its end cancels
/// it on the way (`inflight::Long`).
pub fn run(
    service: &Handle<Channel>,
    start: &[u8],
    keyed: impl Fn(bool, u64, &mut Writer) -> Result<(), Status>,
    out: &mut [u8],
) -> Result<usize, i32> {
    run_with(service, start, keyed, out, &|_| None)
}

/// `run` for a service whose cancel answers with the result when one is ready and takes it (the
/// wait of the process service reaps the child): `abandon` heads the request that ends the
/// operation and takes nothing, sent with the key for a call that will not come back.
pub fn run_abandonable(
    service: &Handle<Channel>,
    start: &[u8],
    keyed: impl Fn(bool, u64, &mut Writer) -> Result<(), Status>,
    abandon: Header,
    out: &mut [u8],
) -> Result<usize, i32> {
    run_in(
        service,
        Start::Once(start),
        keyed,
        out,
        &|_| None,
        Mode {
            left: Left::Abandon(abandon),
            ..Mode::plain(true, false)
        },
    )
}

/// `run` for the read of the UART: its driver keeps one waiting read, which the next start
/// replaces, and its cancel takes the bytes that came.
pub(crate) fn run_single(
    service: &Handle<Channel>,
    start: &[u8],
    keyed: impl Fn(bool, u64, &mut Writer) -> Result<(), Status>,
    out: &mut [u8],
) -> Result<usize, i32> {
    run_in(
        service,
        Start::Once(start),
        keyed,
        out,
        &|_| None,
        Mode {
            left: Left::Stays,
            ..Mode::plain(true, false)
        },
    )
}

/// Sends the cancel of an operation a call left (`inflight::Long`), with no answer taken. The
/// caller masks the entries. It goes again while the kernel takes it back from the queue, and
/// needs little stack: a jump may run it on a small alternate stack.
pub(crate) fn send_left(session: u64, request: &[u8], authenticated: bool, duplicable: bool) {
    let service = Handle::<Channel>::borrowed(rt::abi::Handle(session));
    loop {
        let sent = if authenticated {
            let Some(identity) = identity_copy(duplicable) else {
                return;
            };
            sys::send_handles(&service, request, [identity.erase()]).map_err(|r| r.error)
        } else {
            sys::send(&service, request)
        };
        if !matches!(sent, Err(Error::Interrupted)) {
            return;
        }
    }
}

/// A copy of the identity session for one request.
fn identity_copy(duplicable: bool) -> Option<Handle<Channel>> {
    crate::process::identity().and_then(|identity| {
        sys::handle_duplicate(
            identity,
            if duplicable {
                Rights::NOTIFY | Rights::TRANSFER | Rights::DUPLICATE
            } else {
                Rights::NOTIFY | Rights::TRANSFER
            },
        )
        .ok()
    })
}

/// `run` with the errnos of the service's own refusals, `refusal`: those
/// of the start, of a take and of a cancel alike.
pub fn run_with(
    service: &Handle<Channel>,
    start: &[u8],
    keyed: impl Fn(bool, u64, &mut Writer) -> Result<(), Status>,
    out: &mut [u8],
    refusal: Refusal<'_>,
) -> Result<usize, i32> {
    run_in(
        service,
        Start::Once(start),
        keyed,
        out,
        refusal,
        Mode::plain(true, false),
    )
}

/// `run_with` for a call that may not block in the POSIX sense, a write: a start that a signal
/// took back from the queue goes again whatever SA_RESTART says (`Mode::start_again`).
pub fn run_nonblocking_start(
    service: &Handle<Channel>,
    page: Option<&Handle<Memory>>,
    start: &[u8],
    keyed: impl Fn(bool, u64, &mut Writer) -> Result<(), Status>,
    out: &mut [u8],
    refusal: Refusal<'_>,
) -> Result<usize, i32> {
    run_in(
        service,
        Start::Once(start),
        keyed,
        out,
        refusal,
        Mode {
            start_again: true,
            page,
            ..Mode::plain(true, false)
        },
    )
}

/// `run_with` that ends with ETIMEDOUT at the monotonic time `deadline` (ns)
/// if the service has not answered: the thread's timer wakes its wait, and
/// "cancel k" ends the operation in the service.
pub fn run_until(
    service: &Handle<Channel>,
    start: &[u8],
    keyed: impl Fn(bool, u64, &mut Writer) -> Result<(), Status>,
    out: &mut [u8],
    refusal: Refusal<'_>,
    deadline: u64,
    authenticated: bool,
) -> Result<usize, i32> {
    run_in(
        service,
        Start::Once(start),
        keyed,
        out,
        refusal,
        Mode {
            deadline: Some(deadline),
            duplicable: true,
            ..Mode::plain(true, authenticated)
        },
    )
}

/// A wait of a service the word of which the caller looks at once the service
/// has the waiter: `check` says whether to go on (false ends the operation
/// with EAGAIN, and the service passes a wake it had given the waiter on).
/// `deadline` ends the wait with ETIMEDOUT.
#[allow(clippy::too_many_arguments)]
pub fn run_checked(
    service: &Handle<Channel>,
    start: &[u8],
    keyed: impl Fn(bool, u64, &mut Writer) -> Result<(), Status>,
    out: &mut [u8],
    refusal: Refusal<'_>,
    deadline: Option<u64>,
    authenticated: bool,
    check: &dyn Fn() -> bool,
) -> Result<usize, i32> {
    run_in(
        service,
        Start::Once(start),
        keyed,
        out,
        refusal,
        Mode {
            deadline,
            duplicable: true,
            check: Some(check),
            ..Mode::plain(true, authenticated)
        },
    )
}

/// `run_with` for an operation that is no point of cancellation
/// (getentropy, getrandom, arc4random; XSH 2.9.5 allows no new points): a
/// request of cancellation leaves the wait alone and stays for the next
/// point; a handler without SA_RESTART still ends it with EINTR.
/// `run_with` for an operation whose start sends handles and whose READY reply
/// brings some (`carried`).
pub(crate) fn run_carrying(
    service: &Handle<Channel>,
    start: &[u8],
    keyed: impl Fn(bool, u64, &mut Writer) -> Result<(), Status>,
    out: &mut [u8],
    refusal: Refusal<'_>,
    carried: &RefCell<Carried>,
) -> Result<usize, i32> {
    run_in(
        service,
        Start::Once(start),
        keyed,
        out,
        refusal,
        Mode {
            carried: Some(carried),
            ..Mode::plain(true, false)
        },
    )
}

pub fn run_no_point(
    service: &Handle<Channel>,
    start: &[u8],
    keyed: impl Fn(bool, u64, &mut Writer) -> Result<(), Status>,
    out: &mut [u8],
    refusal: Refusal<'_>,
) -> Result<usize, i32> {
    run_in(
        service,
        Start::Once(start),
        keyed,
        out,
        refusal,
        Mode::plain(false, false),
    )
}

/// A terminal operation authenticates every actual request. The identity
/// precedes the optional notification handle; cancellation still only
/// removes the operation and does not check foreground access.
pub fn run_with_identity(
    service: &Handle<Channel>,
    start: &[u8],
    keyed: impl Fn(bool, u64, &mut Writer) -> Result<(), Status>,
    out: &mut [u8],
    refusal: Refusal<'_>,
) -> Result<usize, i32> {
    run_in(
        service,
        Start::Once(start),
        keyed,
        out,
        refusal,
        Mode::plain(true, true),
    )
}

/// `run_with_identity` with a copy of the identity session that the service
/// may duplicate, to keep and have vouched again (the IPC calls).
pub fn run_with_duplicable_identity(
    service: &Handle<Channel>,
    start: &[u8],
    keyed: impl Fn(bool, u64, &mut Writer) -> Result<(), Status>,
    out: &mut [u8],
    refusal: Refusal<'_>,
) -> Result<usize, i32> {
    run_in(
        service,
        Start::Once(start),
        keyed,
        out,
        refusal,
        Mode {
            duplicable: true,
            ..Mode::plain(true, true)
        },
    )
}

/// Terminal slave requests authenticate; master requests use their owning
/// service session and a notification in slot zero.
pub(crate) fn run_terminal(
    master: bool,
    service: &Handle<Channel>,
    start: &[u8],
    keyed: impl Fn(bool, u64, &mut Writer) -> Result<(), Status>,
    out: &mut [u8],
    refusal: Refusal<'_>,
) -> Result<usize, i32> {
    run_in(
        service,
        Start::Once(start),
        keyed,
        out,
        refusal,
        Mode::plain(true, !master),
    )
}

/// `run_with` for an operation that SA_RESTART does not restart: the wait
/// ends with EINTR as soon as any handler has run since the operation began.
/// The operation goes on in the service after "cancel k" (a connection
/// handshake), so a later call can see its end.
pub fn run_no_restart(
    service: &Handle<Channel>,
    start: &[u8],
    keyed: impl Fn(bool, u64, &mut Writer) -> Result<(), Status>,
    out: &mut [u8],
    refusal: Refusal<'_>,
) -> Result<usize, i32> {
    run_in(
        service,
        Start::Once(start),
        keyed,
        out,
        refusal,
        Mode {
            every_handler: true,
            ..Mode::plain(true, false)
        },
    )
}

// Private sentinel: only a decoded service START refusal produces it.
const ADMISSION_LIMIT: i32 = -31002;

enum Start<'a> {
    Once(&'a [u8]),
    Admission(&'a dyn Fn() -> Result<Writer, Status>),
}

/// Physical tcdrain waits for existing paid capacity before it captures a
/// prefix. Every retry refreshes job-control arguments. TAKE and CANCEL
/// retain their original identity and never retry as a new START.
pub(crate) fn run_drain(
    service: &Handle<Channel>,
    start: impl Fn() -> Result<Writer, Status>,
    keyed: impl Fn(bool, u64, &mut Writer) -> Result<(), Status>,
    refusal: Refusal<'_>,
    custody: Option<&dyn Custody>,
) -> Result<(), i32> {
    run_in(
        service,
        Start::Admission(&start),
        keyed,
        &mut [],
        refusal,
        Mode {
            point: true,
            authenticated: true,
            duplicable: false,
            custody,
            deadline: None,
            check: None,
            every_handler: false,
            carried: None,
            page: None,
            start_again: false,
            // A drain with a record of recovery (tcdrain) is taken up by it; one without
            // (tcsetattr) would keep its place in the service.
            left: if custody.is_some() {
                Left::Stays
            } else {
                Left::Cancel
            },
        },
    )
    .map(drop)
}

/// No server state is retained yet. Use the thread's already paid timer;
/// signal deferral closes the race between the flags check and receive.
pub(crate) fn admission_pause() -> Result<(), i32> {
    let block = crate::threads::own_block();
    let channel =
        Handle::<Channel>::borrowed(rt::abi::Handle(block.channel.load(Ordering::Relaxed)));
    posix_sync::wait_timer(block);
    let timer = || Handle::<Timer>::borrowed(rt::abi::Handle(block.timer.load(Ordering::Relaxed)));
    let deadline = rt::time::ticks_to_ns(rt::time::now()).saturating_add(1_000_000);
    let result = loop {
        let guard = match rt::upcall::defer_entries() {
            Ok(guard) => guard,
            Err(_) => break Err(EIO),
        };
        if ending(&block.flags, true) {
            drop(guard);
            break Err(EINTR);
        }
        if rt::time::reached(deadline) {
            drop(guard);
            break Ok(());
        }
        if sys::timer_set(&timer(), deadline).is_err() {
            drop(guard);
            break Err(EIO);
        }
        let got = crate::fast::receive(&channel);
        drop(guard);
        match got {
            Ok(_) | Err(Error::Interrupted) => {}
            Err(_) => break Err(EIO),
        }
    };
    let _ = sys::timer_cancel(&timer());
    result
}

fn run_in(
    service: &Handle<Channel>,
    start: Start<'_>,
    keyed: impl Fn(bool, u64, &mut Writer) -> Result<(), Status>,
    out: &mut [u8],
    refusal: Refusal<'_>,
    mode: Mode<'_>,
) -> Result<usize, i32> {
    let Mode {
        point,
        authenticated,
        duplicable,
        custody,
        deadline,
        check,
        every_handler,
        carried,
        page,
        start_again,
        left,
    } = mode;
    // From before the first request: a handler that ran on the way back
    // from a reply, outside `receive`, leaves its mark for the wait.
    let block = crate::threads::own_block();
    let _outer = OuterRestart::enter(&block.flags);
    let began = block.handled.load(Ordering::SeqCst);
    let stop = || {
        ending(&block.flags, point)
            || (every_handler && block.handled.load(Ordering::SeqCst) != began)
    };
    let admission = matches!(start, Start::Admission(_));
    let start_refusal = |status| {
        if admission && status == Status::Kernel(Error::LimitReached) {
            Some(ADMISSION_LIMIT)
        } else {
            refusal(status)
        }
    };
    let mut tries = 0;
    let key = loop {
        if admission && stop() {
            return Err(EINTR);
        }
        let built = match &start {
            Start::Once(_) => None,
            Start::Admission(build) => Some(build().map_err(|_| EIO)?),
        };
        // An entry that comes from the start to the record of a waiting operation stays
        // deferred: a handler that jumps finds the record (`inflight::Long`). It still ends a
        // start the service has not taken, and runs at the `leave` below.
        posix_sync::enter();
        let reply = match &start {
            Start::Once(bytes) => call(
                service,
                bytes,
                None,
                out,
                &start_refusal,
                authenticated,
                duplicable,
                custody,
                carried,
                page,
            ),
            Start::Admission(_) => call(
                service,
                built.as_ref().ok_or(EIO)?.as_bytes(),
                None,
                out,
                &start_refusal,
                authenticated,
                duplicable,
                custody,
                carried,
                page,
            ),
        };
        if !matches!(reply, Ok((long::WAIT, _, _))) {
            posix_sync::leave();
        }
        match reply {
            Ok((long::READY, n, _)) => return Ok(n),
            Ok((long::WAIT, _, key)) => break key,
            Err(ADMISSION_LIMIT) => admission_pause()?,
            // The kernel ends only a send whose request stands in the queue
            // of the channel and no service has taken (the wait for the
            // reply to a taken request is never ended), so the start can
            // go again whatever it asks. No handler that ends the operation
            // ran: an entry for a signal whose action ignores it, or a
            // handler with SA_RESTART. The caller holds no deferral of
            // entries around the operation: with one, the kernel would end
            // every wait and no handler would run, and the start would go
            // on for ever.
            Err(EINTR) if !stop() => {}
            // The handler ran on the way back from the send that ended. At most
            // `proto_wire::again::MAX` times in a row, so a flood of signals gives EINTR.
            // Not while a cancellation of the thread is pending: a cancelled write must not
            // complete by a resend.
            Err(EINTR)
                if start_again
                    && !(point && crate::threads::cancel::requested())
                    && proto_wire::again::ask_again(&mut tries) => {}
            Err(error) => return Err(error),
            Ok(_) => return Err(EIO),
        }
    };
    let request = |cancel: bool| {
        let mut w = Writer::new();
        keyed(cancel, key, &mut w).map(|()| w)
    };
    let behind = match left {
        Left::Cancel => request(true).ok(),
        Left::Abandon(header) => {
            let mut w = Writer::new();
            header
                .write(&mut w)
                .and_then(|()| w.u64(key))
                .ok()
                .map(|()| w)
        }
        Left::Stays => None,
    };
    let behind = behind.and_then(|w| {
        crate::inflight::Long::new(service.raw().0, authenticated, duplicable, w.as_bytes())
    });
    // Unlinked at every way out of this function; a cancel sent for an operation that is over
    // already names a key of another generation and is refused.
    let _record = behind.as_ref().and_then(crate::inflight::Long::enter);
    posix_sync::leave();
    let channel =
        Handle::<Channel>::borrowed(rt::abi::Handle(block.channel.load(Ordering::Relaxed)));
    let level = block.base_level.load(Ordering::Relaxed) as u8;
    posix_sync::wait_timer(block);
    let mut alarm = Alarm(block, false);
    // The first take brings the labelled copy: the service keeps it while
    // the operation waits. A take the kernel took back left the service
    // without it, and the next one brings a new copy.
    let mut armed = false;
    // The handlers that had run when the operation was last looked at: a
    // handler's own long operation on this thread receives from the same
    // channel and may take this one's notification, so once a handler ran
    // the wait asks again ("take k" with no handle) before it blocks.
    let mut handled = block.handled.load(Ordering::SeqCst);
    // The same for a park of a stop (exec, fork), which receives from the
    // channel too and takes a notification without running a handler.
    let mut parked = crate::signals::parks();
    let mut checked = check.is_none();
    let cancel = 'wait: loop {
        if !checked {
            checked = true;
            if check.is_some_and(|check| !check()) {
                break 'wait Some(EAGAIN);
            }
        }
        if armed
            && (block.handled.load(Ordering::SeqCst) != handled
                || crate::signals::parks() != parked)
        {
            handled = block.handled.load(Ordering::SeqCst);
            parked = crate::signals::parks();
            match call(
                service,
                request(false).map_err(|_| EIO)?.as_bytes(),
                None,
                out,
                refusal,
                authenticated,
                duplicable,
                custody,
                carried,
                page,
            ) {
                Ok((long::READY, n, _)) => return Ok(n),
                Ok((long::ARMED, _, _)) => {}
                Ok(_) => break 'wait Some(EIO),
                Err(EINTR) if stop() => break 'wait None,
                Err(EINTR) => armed = false,
                Err(error) => break 'wait Some(error),
            }
            continue;
        }
        if !armed {
            handled = block.handled.load(Ordering::SeqCst);
            parked = crate::signals::parks();
            // No user entry may abandon a newly created transfer clone before
            // the request has either transferred it or closed the refusal.
            let clone_guard = if custody.is_some() {
                Some(rt::upcall::defer_entries().map_err(|_| EIO)?)
            } else {
                None
            };
            let Ok(labelled) =
                sys::handle_label(&channel, Rights::NOTIFY | Rights::TRANSFER, key, level)
            else {
                break 'wait Some(EAGAIN);
            };
            let reply = call(
                service,
                request(false).map_err(|_| EIO)?.as_bytes(),
                Some(labelled),
                out,
                refusal,
                authenticated,
                duplicable,
                custody,
                carried,
                page,
            );
            drop(clone_guard);
            match reply {
                Ok((long::READY, n, _)) => return Ok(n),
                Ok((long::ARMED, _, _)) => armed = true,
                Ok(_) => break 'wait Some(EIO),
                Err(EINTR) if stop() => break 'wait None,
                Err(EINTR) => continue,
                Err(error) => break 'wait Some(error),
            }
        }
        // An entry that came outside `receive` ends the wait before it
        // blocks; one that comes from here on stays pending and makes
        // `receive` return at once.
        let guard = rt::upcall::defer_entries().map_err(|_| EIO)?;
        if stop() {
            drop(guard);
            break 'wait None;
        }
        // A handler that ran, or a park, since the look above: look again
        // first.
        if block.handled.load(Ordering::SeqCst) != handled || crate::signals::parks() != parked {
            drop(guard);
            continue;
        }
        if let Some(deadline) = deadline {
            if rt::time::reached(deadline) {
                drop(guard);
                break 'wait Some(ETIMEDOUT);
            }
            alarm.1 = sys::timer_set(&alarm.timer(), deadline).is_ok();
        }
        let got = crate::fast::receive(&channel);
        drop(guard);
        match got {
            Ok(sys::Received::Notification {
                source: Source::Session,
                label,
                bits,
                ..
            }) if label == key && bits & 1 != 0 => {
                match call(
                    service,
                    request(false).map_err(|_| EIO)?.as_bytes(),
                    None,
                    out,
                    refusal,
                    authenticated,
                    duplicable,
                    custody,
                    carried,
                    page,
                ) {
                    Ok((long::READY, n, _)) => return Ok(n),
                    Ok((long::ARMED, _, _)) => {}
                    Ok(_) => break 'wait Some(EIO),
                    Err(EINTR) if stop() => break 'wait None,
                    // The service told once and keeps the result for the
                    // next "take"; it tells no second time, so the take
                    // goes again with a new copy and does not wait.
                    Err(EINTR) => armed = false,
                    Err(error) => break 'wait Some(error),
                }
            }
            Ok(sys::Received::Notification {
                source: Source::Unlabeled,
                bits,
                ..
            }) if point
                && bits & posix_sync::bit::CANCEL != 0
                && crate::threads::cancel::requested() =>
            {
                break 'wait None;
            }
            Ok(_) => {}
            Err(Error::Interrupted) => {
                if stop() {
                    break 'wait None;
                }
                // Every handler that ran had SA_RESTART: wait on.
            }
            Err(error) => panic!("long operation receive: {error:?}"),
        }
    };
    // "Cancel k": the result if it was ready, nothing otherwise; the
    // error of the way out, EINTR for an entry or a cancellation.
    let request = request(true).map_err(|_| EIO)?;
    loop {
        match call(
            service,
            request.as_bytes(),
            None,
            out,
            refusal,
            authenticated,
            duplicable,
            custody,
            carried,
            None,
        ) {
            Ok((long::READY, n, _)) => return Ok(n),
            Ok((long::CANCELLED, _, _)) => return Err(cancel.unwrap_or(EINTR)),
            Err(EINTR) => {}
            Ok(_) => return Err(EIO),
            Err(error) => {
                // Deliberate breakage (`break-cancel-masks-error`): the refusal of the cancel is
                // the answer, and a writer asleep on a pipe whose reader ends gets EBUSY and no
                // SIGPIPE.
                let ended = cancel.filter(|_| !cfg!(feature = "break-cancel-masks-error"));
                return Err(crate::long_end::refused_cancel(ended, error));
            }
        }
    }
}
