// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Requests and their replies (spec 6.1, 6.3, 6.4, 6.6, 6.8): `Via`, `Wait`, receive, send with its fast path, reply, and the end of a wait.

use super::*;
use kcore::must::Must;

/// What a request went through (spec 5.3, 6.1): a handle to the channel
/// with no label, or one with a label, which names a session of the
/// channel; the receiver gets the label with the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Channel(NonNull<Channel>),
    Session(NonNull<Session>),
}

impl Via {
    /// The channel the request goes into.
    pub fn channel(self) -> NonNull<Channel> {
        match self {
            Via::Channel(c) => c,
            Via::Session(s) => session::channel(s),
        }
    }

    /// The label the receiver gets: the session's, or 0.
    fn label(self) -> u64 {
        match self {
            Via::Channel(_) => 0,
            Via::Session(s) => session::label(s),
        }
    }

    /// A request that waits in the queue holds what it went through from
    /// now on (spec 6.1): the channel, or one more copy of the session, so
    /// that CLIENT_GONE comes after the request (spec 5.3). Only counts, so
    /// it runs under OBJ.
    fn hold(self) {
        match self {
            Via::Channel(c) => retain(c, Rights::NONE),
            Via::Session(s) => session::retain(s, Rights::NONE),
        }
    }

    /// The reference a wait held goes at `cause`, which may queue what it
    /// held (spec 7.7); the last copy of a session posts CLIENT_GONE
    /// (session::release), so it runs after OBJ.
    ///
    /// # Safety
    /// The reference is the caller's: `hold` took it, or a wait in receive
    /// holds the channel.
    pub unsafe fn let_go(self, cause: u8) {
        match self {
            // SAFETY: the caller's promise.
            Via::Channel(c) => unsafe { release(c, Rights::NONE, cause) },
            // SAFETY: as above.
            Via::Session(s) => unsafe { session::release(s, Rights::NONE, cause) },
        }
    }
}

/// What a thread waits for, and where its own slot stands meanwhile (spec
/// 6.1, 8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// In receive on the channel, its slot in the channel's queue; the wait
    /// holds a reference to the channel.
    Receive(NonNull<Channel>),
    /// In send, its slot, its request, in the queue of the channel it went
    /// through; the wait holds that (`Via::hold`).
    Send(Via),
    /// Its request accepted by a thread of the process, its slot in the
    /// process's queue of accepted requests: it waits for the reply and
    /// holds nothing; the stage Replies of the process wakes it if the
    /// process ends first (spec 6.8).
    Reply(NonNull<Process>),
}

/// What the first look of receive at a channel's queue came to.
enum Looked {
    /// What it took under OBJ, if anything.
    Done(Option<Taken>),
    /// The request at the head, of this client, whose handles need room in
    /// the receiver's table first.
    Handles(NonNull<Thread>),
}

/// The description of the request of `client`, which waits in `send`: its
/// own x1, which the call checked.
///
/// # Safety
/// `client` is alive.
unsafe fn sent(client: NonNull<Thread>) -> Desc {
    // SAFETY: the caller's promise; only the register is read.
    Desc::from_send(unsafe { (*client.as_ptr()).regs.x[1] })
        .expect("a request's description was checked")
}

/// The level at which `t`, the running thread, releases what a message
/// carries or holds (spec 7.7, `Node::cleanup_level`).
///
/// # Safety
/// `t` is alive.
unsafe fn dropped_at(t: NonNull<Thread>) -> u8 {
    // SAFETY: the caller's promise; only the node is read.
    let t = unsafe { t.as_ref() };
    if cfg!(feature = "break-cleanup-transit-level") {
        t.priority()
    } else {
        t.cleanup_level()
    }
}

/// The handles `values` of a message of `t`, the running thread, go where
/// no table takes them (spec 6.1): out of its process's table, each
/// released at `t`'s cleanup level.
fn drop_handles(t: NonNull<Thread>, values: &[u64]) {
    // SAFETY: the running thread is alive and holds its process.
    let (p, cause) = unsafe { (t.as_ref().process(), dropped_at(t)) };
    let moving = process::take_handles(p, values);
    // SAFETY: the references were the handles', which left the table.
    unsafe { object::release_moving(moving, cause) };
}

/// receive (spec 6.1, 6.5, 6.6) for `t`, the running thread, on `c`, to
/// which it holds a handle with RECEIVE, so the channel is open; it writes
/// `t`'s result itself. First the boost of `t`'s last notification or
/// request ends. Then the head of the top level of the queue leaves it: a
/// slot, emptied into x0-x11, after which `t` works at the slot's priority
/// under its ceiling until its next receive, and the slot lets its owner
/// go at that priority after OBJ; or a request, which `t`
/// takes (`accept`) once its handles have room in the table of `t`'s
/// process (process::reserve_handles), the reference of its sender's wait
/// going after the lock. A request whose handles find no room fails its
/// sender with that error, LIMIT_REACHED or NO_MEMORY, and its handles go at
/// `t`'s priority; the call then starts over at its `svc` with its
/// registers as they were (syscall::restart), and takes the next head
/// (spec 6.1). The repeats of a receive that finds no room for the handles
/// of the head are at most the requests with handles that stood in the queue
/// when the call began: each takes one off, and a request that comes later
/// stands behind them (spec 6.1, one section and the limit of repeats).
/// With nothing queued, WOULD_BLOCK when `wait` is false;
/// otherwise `t` waits through its own slot at the tail of its level,
/// holding a reference to `c`, and gets its result when the wait ends
/// (`post`, `send`, `clean`). The look at the head, the room for its handles
/// and the take of the request are one section: the head cannot move in
/// between, and a test build checks the number of the section (`obj::mark`).
/// O(1).
pub fn receive(t: NonNull<Thread>, c: NonNull<Channel>, wait: bool) -> Result<(), Error> {
    // SAFETY: the current thread is held; inspect its private delivery state.
    if wait && unsafe { t.as_ref() }.upcall.interrupt_wait() {
        return Err(Error::Interrupted);
    }
    let ceiling = ceiling(t);
    // The look at the queue below, and the take of the request, are one
    // section.
    let mark = crate::obj::mark();
    let looked = sched::locked(|k| {
        // SAFETY: the running thread and the channel, which its handle
        // holds, are alive; the sender of a queued request waits, so it is
        // alive, and its wait holds what it went through.
        unsafe {
            settle_loan(k, t);
            k.s.unboost(t);
            crate::cmd::forget_boost(t);
            // The break: a thread that takes a notification and then receives
            // goes on holding it for the lift of the queue.
            #[cfg(not(feature = "break-notice-holder-keeps"))]
            {
                (*t.as_ptr()).boost_token = 0;
            }
            #[cfg(feature = "break-notice-holder-keeps")]
            if !is_notice((*t.as_ptr()).boost_token) {
                (*t.as_ptr()).boost_token = 0;
            }
            let q = queue(c, k.s);
            if !q.has_receivers()
                && let Some(slot) = q.head()
            {
                let owner = (*slot.as_ptr()).owner();
                if let Owner::Thread(client) = owner {
                    if sent(client).handles > 0 {
                        // Its handles need room first, which may take a page.
                        return Ok(Looked::Handles(client));
                    }
                    return Ok(Looked::Done(Some(take_request(
                        k,
                        t,
                        c,
                        client,
                        Ok(()),
                        mark,
                    ))));
                }
                q.take_slot();
                let (mut n, priority) = notice(slot);
                let lends = lends(c);
                n.level = notice_level(lends, priority, ceiling);
                syscall::set_notification(t, n);
                if lends {
                    sched::boost_in_place(k, t, priority, ceiling, false);
                }
                hold_notice(t, c);
                relift(k, t, c, abi::STAMP_HOLDER_NOTICE);
                return Ok(Looked::Done(Some(Taken::Slot(owner))));
            }
            if !wait {
                return Err(Error::WouldBlock);
            }
            // A request for the thread's entry that another CPU made while
            // this call was on its way found no wait to end (`sched::
            // request_upcall` decides under this lock): the call ends here,
            // and the entry comes on the way to EL0.
            #[cfg(not(feature = "break-block-check"))]
            if t.as_ref().upcall.deliverable() {
                return Err(Error::Interrupted);
            }
            let running = k.s.block(crate::arch::timer::now());
            assert!(running == t, "a thread that does not run waits");
            let slot = thread::slot(t);
            (*slot.as_ptr()).set_priority(t.as_ref().priority());
            queue(c, k.s).wait(slot);
            (*t.as_ptr()).waits = Some(Wait::Receive(c));
        }
        retain(c, Rights::NONE);
        Ok(Looked::Done(None))
    })?;
    let taken = match looked {
        Looked::Done(taken) => taken,
        Looked::Handles(client) => {
            // SAFETY: the client waits, so it is alive.
            let n = unsafe { sent(client) }.handles;
            // SAFETY: the running thread is alive and holds its process.
            let fit = process::reserve_handles(unsafe { t.as_ref() }.process(), n);
            #[cfg(feature = "break-one-section")]
            crate::window::split_section(t);
            // SAFETY: the call is still in the section of its look: the head
            // is the request that was looked at, which `take_request` checks
            // in a test build.
            sched::locked(|k| unsafe { Some(take_request(k, t, c, client, fit, mark)) })
        }
    };
    // SAFETY: the running thread is alive; the reference of the slot or of
    // the sender's wait goes, and so do the handles no table took; nothing
    // uses them afterwards.
    unsafe {
        match taken {
            Some(Taken::Slot(owner)) => owner.let_go(dropped_at(t)),
            Some(Taken::Request(via, sender)) => {
                let cause = dropped_at(t);
                if let Some(sender) = sender {
                    thread::drop_transit(sender, cause);
                }
                via.let_go(cause);
            }
            None => {}
        }
    }
    Ok(())
}

/// The request of `client`, the head of the queue of `c`, leaves it for
/// `t`'s receive (spec 6.1): with room for its handles (`fit`), `t` takes
/// it (`accept`); otherwise its sender wakes with that error in x0 alone,
/// at the tail of its level with a new quantum, and `t`'s call starts over
/// (syscall::restart). Returns what the request's wait held, and the
/// sender whose handles no table took, for after the lock. O(1).
///
/// # Safety
/// `t` runs; `c` is alive, and `client` waits in send at the head of its
/// queue; `k` is the locked scheduler; `mark` was taken at the look at the
/// head, in the same section.
unsafe fn take_request(
    k: &mut Locked<'_>,
    t: NonNull<Thread>,
    c: NonNull<Channel>,
    client: NonNull<Thread>,
    fit: Result<(), Error>,
    mark: crate::obj::Mark,
) -> Taken {
    mark.same_section();
    // SAFETY: the caller's promise; the client's wait holds what it went
    // through, and its handles lie in it.
    unsafe {
        let taken = queue(c, k.s).take_slot();
        assert!(
            taken == Some(thread::slot(client)),
            "the head of a channel's queue is not the request that was looked at"
        );
        let Some(Wait::Send(via)) = (*client.as_ptr()).waits else {
            unreachable!("a request whose thread does not send");
        };
        // A request that the take brought to the head may stand below every
        // one recorded before it: it is the one to remember.
        #[cfg(not(feature = "break-asker-not-next"))]
        {
            let q = queue(c, k.s);
            if !q.has_receivers()
                && let Some(next) = q.head()
                && let Owner::Thread(next) = (*next.as_ptr()).owner()
            {
                (*c.as_ptr()).asker = u32::from(thread::index(next));
            }
        }
        if let Err(e) = fit {
            (*client.as_ptr()).waits = None;
            syscall::set_result(client, Err(e));
            sched::wake(k, client, abi::WAKE_REPLY);
            syscall::restart(t);
            return Taken::Request(via, Some(client));
        }
        accept(k, t, client, via, sent(client));
        Taken::Request(via, None)
    }
}

/// send (spec 6.1, 6.3) for `t`, the running thread, through `via`, to
/// which it holds a handle with SEND, with the description `desc` and the
/// handles `values` of its process, all checked; the request is `t`'s own
/// x1-x9. The checks of state in the order of spec 11: BAD_STATE when `t`
/// has no count of requests left (spec 6.1); PEER_CLOSED once the channel
/// closed, and the handles go then, released at `t`'s cleanup level;
/// WOULD_BLOCK with NO_WAIT when no receiver waits. Otherwise the top
/// receiver that waits takes the request at once (`accept`) once its
/// handles have room in the receiver's table (process::reserve_handles):
/// LIMIT_REACHED or NO_MEMORY otherwise, the handles go and the receiver
/// waits on. With the request taken or no receiver waiting, `t` waits for
/// the reply (Ok), its own slot at the level of its effective priority and
/// its handles out of its process's table (process::take_handles): the
/// receiver becomes ready at the tail of its level with a new quantum, the
/// reference of its wait going after OBJ; or else the
/// slot goes to the tail of its level in the channel's queue (spec 6.3),
/// holding `via` and the handles (Thread::transit) until a receive takes
/// it. A message of registers alone may take the fast path (`fast_send`),
/// and Ok names the receiver then, which the caller runs at once. O(1).
pub fn send(
    t: NonNull<Thread>,
    via: Via,
    desc: Desc,
    values: &[u64],
) -> Result<Option<NonNull<Thread>>, Error> {
    let c = via.channel();
    // The look at the queue and the meeting with the receiver are one
    // section (spec 6.1).
    let mark = crate::obj::mark();
    sched::locked(|k| {
        // A thread that sends waits: the lift it had from a notification ends.
        // SAFETY: the running thread is alive.
        unsafe { end_notice(t) };
        k.tokens.check_count(thread::index(t))
    })?;
    if is_closed(c) {
        drop_handles(t, values);
        return Err(Error::PeerClosed);
    }
    // SAFETY: as above; a pending internal deferral cannot enter user code yet.
    // Match Interrupted's transfer contract even before the request is queued.
    if unsafe { t.as_ref() }.upcall.interrupt_wait() {
        drop_handles(t, values);
        return Err(Error::Interrupted);
    }
    if desc.len <= INLINE_MAX
        && values.is_empty()
        && let Some(r) = fast_send(t, via, desc, mark)
    {
        return Ok(r);
    }
    let receiver = sched::locked(|k| receiver_of(c, k));
    if desc.no_wait && receiver.is_none() {
        return Err(Error::WouldBlock);
    }
    if let Some(r) = receiver
        && !values.is_empty()
    {
        // SAFETY: a thread that waits is alive and holds its process.
        if let Err(e) = process::reserve_handles(unsafe { r.as_ref() }.process(), values.len()) {
            drop_handles(t, values);
            return Err(e);
        }
    }
    if !values.is_empty() {
        // SAFETY: the running thread holds its process, and its handles on
        // their way are its own.
        unsafe { thread::set_transit(t, process::take_handles(t.as_ref().process(), values)) };
    }
    let took = sched::locked(|k| {
        // SAFETY: the running thread and the channel, which its handle
        // holds, are alive; its handles are on their way, with room for
        // them in the table of the receiver's process; nothing changed the
        // queue since it was looked at: the call has held OBJ since (one
        // section, which `meet` checks in a test build). The receiver it
        // returns is alive.
        unsafe {
            // A request for the thread's entry that came while the call was
            // on its way found no wait to end (`sched::request_upcall`
            // decides under this lock): the call ends here, and the entry
            // comes on the way to EL0.
            #[cfg(not(feature = "break-block-check"))]
            if receiver.is_none() && t.as_ref().upcall.deliverable() {
                return Err(Error::Interrupted);
            }
            let r = meet(k, t, via, desc, crate::arch::timer::now(), mark);
            assert!(r == receiver, "the receiver of a request changed");
            match r {
                Some(r) => {
                    sched::wake(k, r, abi::WAKE_REQUEST);
                    Ok((true, None))
                }
                // The request waits: the thread that holds the channel's
                // last request works at the sender's level at least.
                None => Ok((false, lift_servers(t, k, queue_lifts()))),
            }
        }
    });
    let took = match took {
        Ok((took, lifted)) => {
            if let Some(w) = lifted {
                // SAFETY: the thread still waits in `w`.
                unsafe { raise(w) };
            }
            took
        }
        Err(e) => {
            // SAFETY: the handles on their way are the sender's own, and it
            // is alive.
            unsafe { thread::drop_transit(t, dropped_at(t)) };
            return Err(e);
        }
    };
    if took {
        // SAFETY: the reference was the receiver's wait's; the sender's
        // handle keeps the channel, and the sender is alive. The reference
        // is never the last one, so the level queues nothing and the call
        // path passes the priority.
        unsafe { release(c, Rights::NONE, t.as_ref().priority()) };
    }
    Ok(None)
}

/// The top receiver that waits in the queue of `c`, if there is one.
pub(super) fn receiver_of(c: NonNull<Channel>, k: &mut Locked<'_>) -> Option<NonNull<Thread>> {
    // SAFETY: the channel, which the sender's handle holds, is alive; a
    // thread that waits in receive is alive, and its slot lies in it.
    unsafe {
        let q = queue(c, k.s);
        q.has_receivers()
            .then(|| thread_of(q.head().must("a receiver")))
    }
}

/// The fast path of send (spec 6.4) for `t`, the running thread, through
/// `via`, with `desc`, a message of registers alone: the top receiver that
/// waits in the channel takes the request (`accept`) and runs at once in
/// place of `t` (sched::hand_off), when the top level of the cleanup queue
/// is below the receiver's effective priority after the boost the request
/// gives it, no interrupt is pending, and that priority is above every
/// ready thread's. The state is the one the slow path leaves. The
/// reference of the receiver's wait goes inside the section of the call.
/// Returns Some(Some(receiver)), which the caller runs; Some(None) when the
/// budgets' operations of the meeting put the receiver where a ready thread
/// or the cleanup comes first, and it was woken as the slow path wakes it;
/// None, with nothing changed, when a condition fails. O(1).
fn fast_send(
    t: NonNull<Thread>,
    via: Via,
    desc: Desc,
    mark: crate::obj::Mark,
) -> Option<Option<NonNull<Thread>>> {
    let c = via.channel();
    // The hint is the CPU's own, read before the section.
    let cleanup = cleanup::top();
    let r = sched::hand_off(cleanup, |k, now| {
        // SAFETY: the running thread and the channel, which its handle
        // holds, are alive; a thread that waits in receive is alive, and
        // its slot lies in it.
        unsafe {
            let q = queue(c, k.s);
            if !q.has_receivers() {
                return None;
            }
            let r = thread_of(q.head()?);
            if !sched::is_local(r) {
                // The receiver of another CPU wakes by a command: the slow path.
                return None;
            }
            let n = &r.as_ref().sched;
            let level = n.level_after_client_boost(t.as_ref().priority(), ceiling(r));
            if !k.s.can_hand_off(level, cleanup) || arch::irq_pending() || !testpoint::fast_path() {
                return None;
            }
            let taken = meet(k, t, via, desc, now, mark);
            assert!(taken == Some(r), "the receiver of a request changed");
            Some(r)
        }
    })?;
    // SAFETY: the reference was the receiver's wait's; the sender's handle
    // keeps the channel, and the sender is alive. The reference is never
    // the last one, so the priority serves, as in `send`.
    unsafe { release(c, Rights::NONE, t.as_ref().priority()) };
    Some(r)
}

/// The meeting of a request with a receiver, on both paths of send (spec
/// 6.1, 6.3, 6.4): `t`, the running thread, stops running, and its slot
/// goes into the queue of `via`'s channel at `t`'s effective priority. The
/// top receiver that waits there takes the request (`accept`), its wait
/// ended, and is returned; the caller wakes it or runs it. With no
/// receiver waiting, `t` waits in the queue instead, and `via` holds the
/// channel for the wait: None. O(1).
///
/// # Safety
/// Under OBJ `k`, at the counter value `now`: `t` runs and
/// sends through `via`, whose channel is alive, with `desc`; its handles are
/// on their way, and a receiver that waits has room for them in its
/// process's table. `mark` was taken at the first look at the queue, in the
/// same section.
/// Inlined into both paths: a call of its own costs each of them about 30
/// instructions.
#[inline(always)]
unsafe fn meet(
    k: &mut Locked<'_>,
    t: NonNull<Thread>,
    via: Via,
    desc: Desc,
    now: u64,
    mark: crate::obj::Mark,
) -> Option<NonNull<Thread>> {
    mark.same_section();
    // SAFETY: the caller's promise; a thread that waits in receive is
    // alive, and its slot lies in it.
    unsafe {
        let running = k.s.block(now);
        assert!(running == t, "a thread that does not run sends");
        let slot = thread::slot(t);
        (*slot.as_ptr()).set_priority(t.as_ref().priority());
        let Some(r) = queue(via.channel(), k.s).send(slot) else {
            record_asker(k, via.channel(), t);
            (*t.as_ptr()).waits = Some(Wait::Send(via));
            via.hold();
            return None;
        };
        let r = thread_of(r);
        (*r.as_ptr()).waits = None;
        accept(k, r, t, via, desc);
        Some(r)
    }
}

/// The sender `c` records (`Channel::asker`) while its number still names a
/// thread that waits in send into `c`: a stale or reused number names
/// nobody. O(1).
///
/// # Safety
/// `c` is alive; `k` is the locked scheduler, under OBJ.
unsafe fn asker(k: &Locked<'_>, c: NonNull<Channel>) -> Option<NonNull<Thread>> {
    // SAFETY: the caller's promise; a taken number names a live thread, and
    // the wait of a sender holds its channel.
    unsafe {
        let t = k.tokens.thread(u16::try_from((*c.as_ptr()).asker).ok()?)?;
        let Some(Wait::Send(via)) = (*t.as_ptr()).waits else {
            return None;
        };
        (via.channel() == c).then_some(t)
    }
}

/// Records `t` in `c`, as a number that was reused would.
///
/// # Safety
/// As `asker`; `t` is alive and holds its number.
#[cfg(feature = "ktest")]
pub unsafe fn pretend_asker(c: NonNull<Channel>, t: NonNull<Thread>) {
    // SAFETY: the caller's promise; only the field is written.
    unsafe { (*c.as_ptr()).asker = u32::from(thread::index(t)) };
}

/// `t` queued a request in `c`: it is recorded (`Channel::asker`) unless the
/// one recorded still waits at a higher level. On equal levels the later one
/// stays queued longer. O(1).
///
/// # Safety
/// As `asker`; `t` is alive and holds its number.
unsafe fn record_asker(k: &Locked<'_>, c: NonNull<Channel>, t: NonNull<Thread>) {
    // SAFETY: the caller's promise; a recorded sender waits, so it is alive.
    unsafe {
        if asker(k, c).is_none_or(|old| t.as_ref().priority() >= old.as_ref().priority()) {
            (*c.as_ptr()).asker = u32::from(thread::index(t));
        }
    }
}

/// Writes a message from `from`, its sender, into `to`, the thread it
/// comes to (spec 6.1, 6.2, 11): x0 0, x1 the description, x2-x9 bytes
/// 0-63 from the sender's registers, zero past the length; bytes 64 up to
/// the length go from the sender's message buffer into the receiver's, at
/// the same offsets (thread::copy_later); the handles on their way in
/// `from` (Thread::transit) go into the table of `to`'s process, which
/// made room for them, and their values and info words into `to`'s buffer
/// (process::put_handles, thread::write_handles). O(1): at most 960 bytes
/// and four handles.
///
/// # Safety
/// `to` and `from` are alive and differ; nothing else borrows their
/// registers or buffers; `from` carries `desc.handles` handles.
unsafe fn deliver(to: NonNull<Thread>, from: NonNull<Thread>, desc: Desc) {
    // SAFETY: the caller's promise; the two threads are two objects.
    unsafe {
        let x = &mut (*to.as_ptr()).regs.x;
        x[0] = 0;
        x[1] = desc.result();
        // Word by word: a copy of the slice would be a call of `memcpy`.
        let f = &from.as_ref().regs.x;
        [x[2], x[3], x[4], x[5], x[6], x[7], x[8], x[9]] =
            [f[2], f[3], f[4], f[5], f[6], f[7], f[8], f[9]];
        mask_tail(&mut x[2..10], desc.len);
        if desc.len > INLINE_MAX {
            thread::copy_later(to, from, INLINE_MAX..desc.len);
        }
        if desc.handles > 0 {
            let put = process::put_handles(to.as_ref().process(), thread::take_transit(from));
            thread::write_handles(to, &put[..desc.handles]);
        }
    }
}

/// The level a notification taken from a channel lends its receiver (spec
/// 6.6): what the boost takes, the lower of the priority of the slot and the
/// ceiling of the receiver's process, and 0 from a channel that does not
/// lend (`lends` false, a wait channel): no level. O(1).
#[inline(always)]
pub(super) fn notice_level(lends: bool, priority: u8, ceiling: u8) -> u8 {
    if cfg!(feature = "break-lent-notice") || lends {
        priority.min(ceiling)
    } else {
        0
    }
}

/// The request of `client` goes to `r`, the receiver, in its receive (spec
/// 6.1, 6.6): the client's count grows by 1 and the token names the
/// request; the client's own slot goes to the tail of its level in the
/// queue of accepted requests of `r`'s process, where the client waits for
/// the reply; x0-x11 of `r` get the message (`deliver`) with its handles,
/// the label of `via`, the token and, in bits 32-37 of x1, the level the
/// client asks at (`kcore::args::lent`, `kcore::sched::Node::asks_at`); and `r` works at the client's level,
/// under its own ceiling, until its reply with this token or its next
/// receive. O(1).
///
/// # Safety
/// `r` and `client` are alive and differ; `client` waits in send through
/// `via` with the description `desc` and carries its handles, its slot in
/// no queue; the table of `r`'s process has room for them; `r` has no
/// boost.
unsafe fn accept(
    k: &mut Locked<'_>,
    r: NonNull<Thread>,
    client: NonNull<Thread>,
    via: Via,
    desc: Desc,
) {
    let token = k.tokens.accept(thread::index(client));
    // SAFETY: the caller's promise; the two threads' registers are two
    // objects.
    unsafe {
        let p = r.as_ref().process();
        let slot = thread::slot(client);
        process::accepted(p, k.s).push_tail(slot);
        (*client.as_ptr()).waits = Some(Wait::Reply(p));
        deliver(r, client, desc);
        // The level the client gives, which the boost below takes too.
        let level = (*slot.as_ptr()).priority();
        let ceiling = ceiling(r);
        let to = &mut (*r.as_ptr()).regs.x;
        // The break tells the receiver's own base, which a client below a
        // service of a higher base never shows.
        #[cfg(feature = "break-lent-level")]
        let told = (*r.as_ptr()).sched.base();
        #[cfg(not(feature = "break-lent-level"))]
        let told = client.as_ref().sched.asks_at();
        to[1] |= kcore::args::lent(told, ceiling);
        to[10] = via.label();
        to[11] = token;
        sched::boost_in_place(k, r, level, ceiling, true);
        (*r.as_ptr()).boost_token = token;
        thread::set_server(client, r);
        let ch = via.channel().as_ptr();
        (*ch).server = u32::from(thread::index(r));
        (*ch).token = token;
    }
}

/// The work `t`, the running thread, did in the background for the client of
/// the request its boost carries (spec 8): the ticks its budget lent become
/// the debt of the client's budget, or of the client's own client when the
/// client is a server on loan in its turn, one hop along the chain for each
/// hop of the request. The loan is gone from `t` in any case. The debt is
/// dropped when the client has ended or has no budget; with no token the
/// stint that runs is closed and nobody pays it. Call it before the boost
/// ends. O(1):
/// one look at the token and one check of the client's budget (at most
/// `2 * MAX_REPLENISHMENTS` passes).
///
/// # Safety
/// `t` is the running thread and alive; `k` is the locked scheduler.
unsafe fn settle_loan(k: &mut Locked<'_>, t: NonNull<Thread>) {
    // SAFETY: the caller's promise.
    unsafe {
        if !(*t.as_ptr()).sched.has_budget() {
            return;
        }
        let now = crate::arch::timer::now();
        // The stint that runs is closed whatever the token: a thread that
        // kept running at `low` after its reply must not have that time
        // lent to the client of the request it takes next.
        let lent = k.s.take_loan(t, now);
        pay_loan(k, t, lent);
    }
}

/// The queued sender that is named to pay for `t`, with what it waits
/// through: the thread on the number `set_payer` left, while it still waits
/// in `send` into the channel `t`'s token stands for, the notification's
/// channel itself or the one whose last request `t` holds. A sender that
/// waits keeps its channel, so the token is compared and never followed. A
/// number that names another thread by now waits somewhere else, or not at
/// all, and no budget of an unrelated process is charged.
///
/// # Safety
/// `t` is alive; `k` is the locked scheduler.
unsafe fn live_payer(k: &Locked<'_>, t: NonNull<Thread>) -> Option<(NonNull<Thread>, Via)> {
    // SAFETY: the caller's promise; a taken number names a live thread, and
    // the wait of a sender holds its channel.
    unsafe {
        let token = (*t.as_ptr()).boost_token;
        if token == 0 {
            return None;
        }
        let sender = thread::payer(t).and_then(|n| k.tokens.thread(n))?;
        let Some(Wait::Send(via)) = (*sender.as_ptr()).waits else {
            return None;
        };
        let named = if is_notice(token) {
            notice_token(via.channel()) == token
        } else {
            (*via.channel().as_ptr()).token == token
        };
        (sender != t && named).then_some((sender, via))
    }
}

/// The level a queued sender or a client left with `t` is looked at again,
/// at the replenishment of `t`'s budget: it stays while somebody is named to
/// pay for it, the client of the request `t` holds or a queued sender
/// (`live_payer`). With a sender, the level becomes that of the head request
/// of its channel, whose sender takes the payment over, or the sender's own
/// when the head is a notification. With neither, the level goes and so do
/// the ticks lent for it, so a level nobody pays for lasts one period at
/// most. Three cases drop a level that a sender still waits behind, until the
/// next event of the queue: the client of a request ended and the senders
/// left had queued before the request was accepted; a notification stands
/// at the head when the payer goes and the channel records no sender that
/// still waits (`asker`); or the holder made a send of its own,
/// after which the word names the thread that serves it (`served_by`), so
/// the sender named for a request is lost, one that queues during that wait
/// is not recorded, and a holder of a notification stops being one. The holder
/// gets its own budget each period all the same. O(1).
///
/// # Safety
/// `t` is alive and of this CPU; `k` is the locked scheduler, under OBJ.
pub unsafe fn review_level(k: &mut Locked<'_>, t: NonNull<Thread>, now: u64) {
    // SAFETY: the caller's promise; a client whose token is taken is alive,
    // and so is the sender of a queued request.
    unsafe {
        if t.as_ref().sched.client() == 0 || cfg!(feature = "break-replenish-keeps-level") {
            return;
        }
        let token = (*t.as_ptr()).boost_token;
        if token != 0
            && !is_notice(token)
            && k.tokens.check(token).is_ok_and(|client| {
                (*client.as_ptr()).waits == Some(Wait::Reply(t.as_ref().process()))
            })
        {
            return;
        }
        let mut level = 0;
        if let Some((sender, via)) = live_payer(k, t) {
            level = sender.as_ref().priority();
            let q = queue(via.channel(), k.s);
            if !q.has_receivers()
                && let Some(top) = q.top()
                && let Some(slot) = q.head()
                && let Owner::Thread(head) = (*slot.as_ptr()).owner()
            {
                level = top;
                thread::set_payer(t, head);
            }
        }
        // What the review takes from the level is asked again.
        #[cfg(not(feature = "break-boost-keep-review"))]
        crate::cmd::forget_boost(t);
        k.s.review(t, level, ceiling(t), now);
    }
}

/// The sender `t` left the queue of `c`: when it was the one named to pay for
/// the holder of `c`, the sender of the request now at the head takes its
/// place; with a notification at the head, the sender the channel records
/// (`asker`); otherwise nobody.
///
/// # Safety
/// `c` is alive, `t` holds its number; `k` is the locked scheduler, under OBJ.
unsafe fn pass_payer(k: &mut Locked<'_>, t: NonNull<Thread>, c: NonNull<Channel>) {
    // SAFETY: the caller's promise; a taken number names a live thread, and
    // the sender of a queued request waits.
    unsafe {
        if cfg!(feature = "break-payer-not-passed") {
            return;
        }
        let (token, number) = ((*c.as_ptr()).token, (*c.as_ptr()).server);
        let Some(holder) = u16::try_from(number).ok().and_then(|n| k.tokens.thread(n)) else {
            return;
        };
        // A thread that waits for a reply uses the word for the thread that
        // serves it (`served_by`).
        if token == 0
            || (*holder.as_ptr()).boost_token != token
            || matches!((*holder.as_ptr()).waits, Some(Wait::Reply(_)))
            || thread::payer(holder) != Some(thread::index(t))
        {
            return;
        }
        let q = queue(c, k.s);
        if !q.has_receivers()
            && let Some(slot) = q.head()
            && let Owner::Thread(next) = (*slot.as_ptr()).owner()
        {
            thread::set_payer(holder, next);
        } else if !q.has_receivers()
            && !cfg!(feature = "break-pass-payer-no-asker")
            && let Some(next) = asker(k, c)
        {
            thread::set_payer(holder, next);
        } else {
            thread::clear_payer(holder);
        }
    }
}

/// `lent` ticks that `t` ran in the background for the client its boost
/// names are the debt of that client: of the client of the request whose
/// token the boost carries, or of the queued sender named for it
/// (`live_payer`), for a notification `t` holds (`hold_notice`) or a request
/// whose client ended. Nobody pays a boost that came from neither (a
/// notification no sender lifted for, a client that ended with no sender
/// named, a client with no budget): the time is S_srv for a request that
/// outlived its client, at most one step S_n for a notification. O(1).
///
/// # Safety
/// `t` is alive, with no stint open (`take_loan` or `unbind_budget` closed
/// it); `k` is the locked scheduler.
pub unsafe fn pay_loan(k: &mut Locked<'_>, t: NonNull<Thread>, lent: u64) {
    // SAFETY: the caller's promise; a client whose token is taken and that
    // waits for a reply from `t`'s process is alive, and until its wake its
    // CPU touches its budget only when the budget's event fires, under OBJ,
    // which this section holds.
    unsafe {
        let token = (*t.as_ptr()).boost_token;
        if token == 0 || lent == 0 {
            return;
        }
        // A token of a request that is still taken names a client that
        // waits for a reply from `t`'s process: a wait for a reply is not
        // withdrawn, and the reply that used the token up freed it. With a
        // notification's token, or a client that ended, the queued sender
        // that is named pays (`live_payer`).
        let asked = (!is_notice(token))
            .then(|| k.tokens.check(token).ok())
            .flatten();
        let Some(client) = asked.or_else(|| live_payer(k, t).map(|(sender, _)| sender)) else {
            return;
        };
        // A debtor with no token has no payer to pass the debt to: it pays.
        let passes = (*client.as_ptr()).boost_token != 0 || cfg!(feature = "break-owe-no-payer");
        k.s.owe(client, lent, passes);
    }
}

/// The top of the queue of `c` is a request, after a transition of `kind`
/// (abi::STAMP_HOLDER_*) that took from the holder `t` what a queued sender
/// had left with it: a receive that took a notification
/// (`STAMP_HOLDER_NOTICE`), or the reply of the first half of `reply_receive`
/// (`STAMP_HOLDER_REPLY`). `t` takes the sender's level again as
/// `queue_holder` has it when the request queues (`Scheduler::expect`): a
/// holder with its budget keeps its own level, and one whose budget is gone,
/// or goes, works at the sender's. The head sender of the top level pays
/// what `t` runs for it in the background (the loan, `pay_loan`) when it has
/// a budget and still waits in `c`; it is bounded by one step of the holder.
/// After a notification, and between the halves of `reply_receive`, the
/// record ends with the next receive of `t`; the reply to a request ends the
/// record of its holder.
///
/// With a notification at the head the level is that of the sender the
/// channel records (`asker`), at that sender's own level, and the sender pays
/// for it: the level of a notification is never taken, and a server whose
/// budget is gone serves a notification at its `low` when no request is
/// recorded. One sender is recorded: when it left (served or withdrawn) while
/// a notification stood at the head, the other queued requests leave no level
/// until the next request queues or a request becomes the head at a take. A
/// queue of waiting receivers leaves nothing.
/// The stamp (build feature `stamps`) marks a transition that raised `t`. One
/// look at the top of the queue (a count of leading zeros), and one write.
/// Under OBJ, on the CPU of `t`, which runs.
///
/// # Safety
/// `t`, the running thread, and `c` are alive; `k` is the locked scheduler.
#[inline(always)]
unsafe fn relift(k: &mut Locked<'_>, t: NonNull<Thread>, c: NonNull<Channel>, kind: u8) {
    // SAFETY: the caller's promise; the sender of a queued request waits, so
    // it is alive.
    unsafe {
        let q = queue(c, k.s);
        // The head of a queue of waiting receivers is a thread of the
        // service: no sender queues there to leave its level.
        if q.has_receivers() && !cfg!(feature = "break-relift-receiver") {
            return;
        }
        let Some(top) = q.top() else { return };
        let Some(slot) = q.head() else { return };
        // With a notification at the head the sender is the one the channel
        // records, at its own level, which its slot stands at.
        let (sender, top, under) = match (*slot.as_ptr()).owner() {
            Owner::Thread(sender) => (sender, top, false),
            _ => {
                if cfg!(feature = "break-relift-under-notice") {
                    return;
                }
                let Some(sender) = asker(k, c) else { return };
                (sender, sender.as_ref().priority(), true)
            }
        };
        #[cfg(feature = "break-relift-notice")]
        if kind == abi::STAMP_HOLDER_NOTICE {
            return;
        }
        #[cfg(feature = "break-relift-reply")]
        if kind == abi::STAMP_HOLDER_REPLY {
            return;
        }
        // The break: the level is left only with a holder that has no
        // budget left at this moment.
        if cfg!(feature = "break-queue-expect-demoted-only") && !t.as_ref().sched.is_demoted() {
            return;
        }
        hold_notice(t, c);
        if !(under && cfg!(feature = "break-asker-no-payer")) {
            thread::set_payer(t, sender);
        }
        let level = t.as_ref().priority();
        sched::expect_in_place(k, t, top, ceiling(t));
        if t.as_ref().priority() > level {
            crate::stamps::holder(t, kind, level, top);
        }
    }
}

/// The tag of the `boost_token` of a thread that holds a notification
/// (`hold_notice`): bit 63, which a token of a request has once its count
/// reaches 2^47 of one thread's requests; the rest names the channel.
const NOTICE: u64 = 1 << 63;

/// The `boost_token` of a holder of a notification of `c`: the tag and the
/// channel's address, which nothing dereferences.
fn notice_token(c: NonNull<Channel>) -> u64 {
    c.as_ptr() as u64 | NOTICE
}

/// Whether `token`, a thread's `boost_token`, is a notification's.
fn is_notice(token: u64) -> bool {
    token & NOTICE != 0
}

/// The thread `t` took a notification from `c` (a receive, or a post to a
/// receiver that waited): until it receives again or sends it is the holder
/// of `c`, which a request that queues lifts (`holder`, `queue_holder`): the
/// step of work the notification asks for runs at that sender's level, and
/// the time of the lift is a loan of the sender's budget when it has one
/// (`pay_loan`). The channel keeps this thread as the last one that took
/// something from it, as `accept` does for a request. The token names the
/// channel by its address, which the thread never dereferences. Under OBJ.
///
/// # Safety
/// `t` is alive and `c` is its channel's, alive.
pub unsafe fn hold_notice(t: NonNull<Thread>, c: NonNull<Channel>) {
    // SAFETY: the caller's promise.
    unsafe {
        let token = notice_token(c);
        (*t.as_ptr()).boost_token = token;
        thread::clear_payer(t);
        (*c.as_ptr()).server = u32::from(thread::index(t));
        (*c.as_ptr()).token = token;
    }
}

/// `t` sends and waits: the lift of a notification it held ends.
///
/// # Safety
/// `t` is alive.
unsafe fn end_notice(t: NonNull<Thread>) {
    // SAFETY: the caller's promise.
    unsafe {
        if is_notice((*t.as_ptr()).boost_token) {
            (*t.as_ptr()).boost_token = 0;
        }
    }
}

/// reply (spec 6.1, 6.6) of `t`, the running thread, with its x1-x9, the
/// description `desc` and the handles `values` of its process, all
/// checked, to the request `token` names. A reply with the token of `t`'s
/// boost ends the boost first, whatever comes of it (spec 6.6). Then
/// BAD_STATE when the token names no request that waits for a reply from
/// `t`'s process: a number outside the table, a count other than the
/// number's last, or a client that waits for no reply or for one from
/// another process; nothing else happens then. PEER_CLOSED when its client
/// ended while it waited (Table::mark_dead, spec 6.8), each time it is
/// tried, and the handles go. Otherwise the token is used up: the client
/// leaves the queue of accepted requests and becomes ready, at the head of
/// its level with the rest of its quantum or at the tail with a new one
/// (`sched::wake_replied`), its registers holding the message with
/// its handles (`deliver`) once they have room in the client's table
/// (process::reserve_handles); with no room the reply and the client's
/// send both fail with LIMIT_REACHED or NO_MEMORY, in x0 alone, and the
/// handles go. Handles that go are released at `t`'s cleanup level. Never
/// waits. O(1).
pub fn reply(t: NonNull<Thread>, token: u64, desc: Desc, values: &[u64]) -> Result<(), Error> {
    reply_on(t, token, desc, values, None)
}

/// `reply` of the first half of `reply_receive`, which receives next on `c`.
pub fn reply_on(
    t: NonNull<Thread>,
    token: u64,
    desc: Desc,
    values: &[u64],
    c: Option<NonNull<Channel>>,
) -> Result<(), Error> {
    let client = sched::locked(|k| {
        // SAFETY: the running thread is alive; so is a thread whose number
        // is taken (it gives the number back as it ends); a client that
        // waits is not `t`; the channel, which the receive handle names, is
        // alive.
        unsafe {
            let ended = token != 0 && (*t.as_ptr()).boost_token == token;
            if ended {
                settle_loan(k, t);
                k.s.unboost(t);
                crate::cmd::forget_boost(t);
                (*t.as_ptr()).boost_token = 0;
            }
            let checked = match k.tokens.check(token) {
                Ok(client)
                    if (*client.as_ptr()).waits != Some(Wait::Reply(t.as_ref().process())) =>
                {
                    Err(Error::BadState)
                }
                checked => checked,
            };
            // The call goes on to its receive after a reply that went, or
            // met PEER_CLOSED; after any other error it returns to EL0, and
            // the holder is not lifted for a step it does not take.
            if ended
                && matches!(checked, Ok(_) | Err(Error::PeerClosed))
                && let Some(c) = c
            {
                relift(k, t, c, abi::STAMP_HOLDER_REPLY);
            }
            checked
        }
    });
    let client = match client {
        Err(Error::PeerClosed) => {
            drop_handles(t, values);
            return Err(Error::PeerClosed);
        }
        client => client?,
    };
    // SAFETY: the running thread and the client that waits for its reply
    // are alive and hold their processes; the running thread's handles on
    // their way are its own.
    let fit = unsafe {
        if values.is_empty() {
            Ok(())
        } else {
            let fit = process::reserve_handles(client.as_ref().process(), values.len());
            thread::set_transit(t, process::take_handles(t.as_ref().process(), values));
            fit
        }
    };
    sched::locked(|k| {
        // SAFETY: as above; the process that took the request holds the
        // client's slot, and nothing changed since the check: the OBJ section
        // is held, and interrupts are masked in the kernel (spec 8.1).
        unsafe {
            let p = t.as_ref().process();
            process::accepted(p, k.s).remove(thread::slot(client));
            (*client.as_ptr()).waits = None;
            match fit {
                Ok(()) => {
                    deliver(client, t, desc);
                    sched::wake_replied(k, client);
                }
                Err(e) => {
                    syscall::set_result(client, Err(e));
                    sched::wake(k, client, abi::WAKE_REPLY);
                }
            }
        }
    });
    if fit.is_err() {
        // SAFETY: the running thread is alive, and no table took its
        // handles.
        unsafe { thread::drop_transit(t, dropped_at(t)) };
    }
    fit
}

/// Withdraw the send or receive of `t` (interrupt): its slot leaves the
/// channel's queue it stands in, wherever it stands there. What the wait
/// held, a channel or a session, goes to the caller, which lets it go once
/// the scheduler has let the thread go (`Via::let_go`); the handles of a
/// request stay in the thread until interrupt drops its transit. A wait
/// for the reply to an accepted request is never withdrawn: it stays as it
/// is, and None comes back, as for a thread that waits for nothing; the
/// reply comes once (spec 6.1). O(1).
///
/// # Safety
/// `t` is alive; `k` is the locked scheduler.
pub unsafe fn withdraw(t: NonNull<Thread>, k: &mut Locked<'_>) -> Option<Via> {
    let slot = thread::slot(t);
    // SAFETY: the caller's promise; a wait holds its channel or session.
    unsafe {
        let waits = &mut (*t.as_ptr()).waits;
        match *waits {
            Some(Wait::Receive(c)) => {
                *waits = None;
                queue(c, k.s).cancel(slot);
                Some(Via::Channel(c))
            }
            Some(Wait::Send(via)) => {
                *waits = None;
                queue(via.channel(), k.s).cancel(slot);
                pass_payer(k, t, via.channel());
                Some(via)
            }
            Some(Wait::Reply(_)) | None => None,
        }
    }
}

/// Abandon the current wait of `t` on exit: a send or receive is withdrawn
/// (`withdraw`); a slot in the queue of accepted requests of the process
/// that took its request leaves that queue, and its last accepted request
/// is marked dead (Table::mark_dead), so the reply finds PEER_CLOSED and a
/// new owner of the number never takes the old token. None for a thread
/// that waits for nothing, or for a reply. O(1).
///
/// # Safety
/// As for `withdraw`.
pub unsafe fn cancel(t: NonNull<Thread>, k: &mut Locked<'_>) -> Option<Via> {
    let slot = thread::slot(t);
    // SAFETY: the caller's promise; the process that accepted the request
    // holds the slot.
    unsafe {
        if let Some(Wait::Reply(p)) = (*t.as_ptr()).waits {
            (*t.as_ptr()).waits = None;
            process::accepted(p, k.s).remove(slot);
            k.tokens.mark_dead(thread::index(t));
            return None;
        }
        withdraw(t, k)
    }
}

/// The slot of a thread that waits follows the level of `t` (thread_set_priority,
/// a budget's replenishment, bind and unbind, a command of another CPU): in a
/// channel's queue or that of accepted requests, by the rules of the ready
/// queue (spec 6.1, 6.3). A client that waits for a reply and rose also raises
/// the thread that works on its request, and a sender that waits in a channel's
/// queue the thread that holds the channel's last request, and on along the
/// chain, up to LIFT_DEPTH (`lift_servers`, spec 6.6). Returns the wait of
/// `t`, for `raise` after OBJ. O(LIFT_DEPTH).
///
/// # Safety
/// As for `withdraw`.
pub unsafe fn requeue(t: NonNull<Thread>, k: &mut Locked<'_>) -> Option<Wait> {
    // SAFETY: the caller's promise.
    unsafe { requeue_lifting(t, k, true) }
}

/// `requeue` of a thread for which a command of another CPU came (BOOST,
/// LEVEL): the slot follows the level, and the lift goes on along the chain
/// only when the command raised the level (`rose`, spec 6.6, docs/smp.md).
///
/// # Safety
/// As for `requeue`.
pub unsafe fn requeue_after_command(
    t: NonNull<Thread>,
    k: &mut Locked<'_>,
    rose: bool,
) -> Option<Wait> {
    // SAFETY: the caller's promise.
    unsafe { requeue_lifting(t, k, rose || cfg!(feature = "break-lift-no-rise")) }
}

/// # Safety
/// As for `requeue`.
unsafe fn requeue_lifting(t: NonNull<Thread>, k: &mut Locked<'_>, lift: bool) -> Option<Wait> {
    // SAFETY: the caller's promise.
    let waits = unsafe { move_slot(t, k) };
    if let (true, Some(Wait::Reply(_) | Wait::Send(_))) = (lift, waits) {
        // The break: a sender that rose in its queue leaves the holder of
        // the channel where it was.
        let holders = !cfg!(feature = "break-requeue-no-holder-lift") && queue_lifts();
        // SAFETY: the caller's promise.
        unsafe { lift_servers(t, k, holders) };
    }
    waits
}

/// Whether a queued sender lifts the holder of its channel at all (the break
/// `break-budget-no-queue-lift`: it never does).
const fn queue_lifts() -> bool {
    !cfg!(feature = "break-budget-no-queue-lift")
}

/// How many threads a rise of priority climbs along the chain of requests:
/// the client's server, the server's own server, and so on (the layer's
/// inheritance goes as deep, lib/posix-abi/src/sched.rs). The count is for
/// one section: the CPU of a thread of the chain on another CPU goes on from
/// it (sched::serve_level).
const LIFT_DEPTH: usize = 8;

/// The thread working on the request `client` waits for the reply to, if it
/// still works on that request: it accepted it (`accept` noted its number)
/// and its boost still carries the request's token (the reply and its next
/// receive end it, and the number may name another thread by now).
///
/// # Safety
/// `client` is alive; `k` is the locked scheduler.
unsafe fn serving(client: NonNull<Thread>, k: &Locked<'_>) -> Option<NonNull<Thread>> {
    // SAFETY: the caller's promise; a taken number names a live thread.
    unsafe {
        if !matches!((*client.as_ptr()).waits, Some(Wait::Reply(_))) {
            return None;
        }
        let server = k.tokens.thread(thread::served_by(client)?)?;
        (server != client
            && (*server.as_ptr()).boost_token == k.tokens.last_token(thread::index(client)))
        .then_some(server)
    }
}

/// The threads that lifts have asked to raise, for the tests that bound a
/// lift over a cycle.
#[cfg(feature = "ktest")]
pub static LIFT_STEPS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The thread `from` waits at a level its server has to work at: it was
/// raised while it waited (`requeue`), or it has just queued a request
/// (`send`). One walk goes along the chain of requests. From a client that
/// waits for a reply the next thread is the one that works on its request
/// (`serving`); from a sender that waits in a channel's queue it is the holder
/// of the channel (`queue_holder`), when `holders` says so. Each thread of the
/// chain works at the level of the one before it at least, under its own
/// ceiling, as at `accept`, and its slot follows its new level. The walk
/// goes on past a thread only when the lift raised its level, so that a cycle
/// of senders ends: each step raises a thread, and there are 64 levels. It
/// takes LIFT_DEPTH threads at most. A thread of another CPU takes the command
/// BOOST, and its CPU goes on from it by the same rule, when the command
/// raised the thread (`requeue_after_command`). Returns the wait the first of the
/// chain moved in, for `raise` after OBJ. O(LIFT_DEPTH).
///
/// # Safety
/// As for `requeue`.
unsafe fn lift_servers(
    mut from: NonNull<Thread>,
    k: &mut Locked<'_>,
    holders: bool,
) -> Option<Wait> {
    let mut first = None;
    for hop in 0..LIFT_DEPTH {
        // SAFETY: the caller's promise; a thread of the chain is alive, and
        // the channel a sender waits in is held by its wait.
        unsafe {
            let (server, queued) = match (*from.as_ptr()).waits {
                Some(Wait::Reply(_)) => (serving(from, k), false),
                Some(Wait::Send(via)) if holders => (queue_holder(via.channel(), k, from), true),
                _ => (None, false),
            };
            let Some(server) = server else {
                break;
            };
            #[cfg(feature = "ktest")]
            LIFT_STEPS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            // The level of a thread of another CPU is that CPU's to read.
            let before = sched::is_local(server).then(|| server.as_ref().priority());
            let (level, top) = (from.as_ref().priority(), ceiling(server));
            let here = if queued {
                sched::expect(k, server, level, top)
            } else {
                sched::boost(k, server, level, top)
            };
            if !here {
                // The CPU of the server raises it, moves its slot and goes
                // on along the chain (sched::serve_level).
                break;
            }
            if before == Some(server.as_ref().priority()) && !cfg!(feature = "break-lift-no-rise") {
                break;
            }
            let waits = move_slot(server, k);
            if hop == 0 {
                first = waits;
            }
            from = server;
        }
    }
    first
}

/// The thread that holds the last request of `c`, if it still does: the
/// thread that `accept` last gave a request to (`Channel::server`) carries
/// the token of that request (`Channel::token`) in its boost. The client may
/// have ended meanwhile: the request is still the thread's work, and its
/// reply finds PEER_CLOSED. What it runs for it then is paid by a queued
/// sender when one is named (`live_payer`), and by nobody otherwise, at most
/// one request, S_srv. Otherwise that thread,
/// when it is between the two halves of `reply_receive` (`Long::Receive`,
/// set and cleared under OBJ) on a handle that names `c`: its reply went, and
/// its receive on this channel is next. Or else a thread that took a
/// notification from `c` (`hold_notice`) and has neither received nor sent
/// since: the work the notification asks for, a step of the service's own,
/// lifts for the senders that queue as a request does. A number that names a thread now at
/// work for another channel, or a thread of another process under a reused
/// number, fits neither: a token names one request.
///
/// # Safety
/// `c` is alive; `k` is the locked scheduler.
unsafe fn holder(c: NonNull<Channel>, k: &Locked<'_>) -> Option<NonNull<Thread>> {
    // SAFETY: the caller's promise; a taken number names a live thread, and
    // the tokens, the tables and `long` are read under OBJ, which this
    // section holds.
    unsafe {
        let (token, number) = ((*c.as_ptr()).token, (*c.as_ptr()).server);
        let server = k.tokens.thread(u16::try_from(number).ok()?)?;
        if token != 0 && (*server.as_ptr()).boost_token == token {
            return Some(server);
        }
        let Some(thread::Long::Receive(handle)) = thread::long(server) else {
            return None;
        };
        let named = server
            .as_ref()
            .process()
            .as_ref()
            .lookup(abi::Handle(handle), Rights::RECEIVE, Object::channel)
            .ok()?;
        (named == c).then_some(server)
    }
}

/// The request of `t` waits in the queue of `c`: the thread that holds the
/// last request of `c` (`holder`) is the next of the chain, to work at the
/// level of `t` at least once its budget is gone. A holder of this CPU takes
/// that level with the caller's `sched::expect` whether its budget is gone or
/// not: it keeps the level its client gave it while it has the budget, and
/// the walk ends there, since nothing rose. None when the holder already has
/// as high a level waiting for it. A holder of another CPU takes the command BOOST with no
/// look at its budget or level, which that CPU changes under its own lock and
/// this CPU cannot read whole: a stale answer "not demoted" would lose the
/// lift, so the remote path is wider than the local one; the ask is cheap, the
/// largest ask stands, and the CPU that serves it drops an ask that comes too
/// late (`serve_level`). A holder that has a request is a loan its client pays
/// (`settle_loan`); the holder of a notification works for no request, and the
/// sender that lifts it pays (`pay_loan`). The sender is named for the holder
/// of a request too, and pays once the client has ended. A holder between the two halves of
/// `reply_receive` carries a notification's token when a request was queued at
/// its reply (`relift`), and the sender then pays; with an empty queue at the
/// reply it holds none, and its time until the receive, one exit from the
/// kernel and one entry, is paid by nobody.
/// O(1).
///
/// # Safety
/// `c` is alive and `t` waits in it; `k` is the locked scheduler.
unsafe fn queue_holder(
    c: NonNull<Channel>,
    k: &Locked<'_>,
    t: NonNull<Thread>,
) -> Option<NonNull<Thread>> {
    // SAFETY: the caller's promise. The level and the budget of a holder of
    // this CPU are the CPU's own.
    unsafe {
        let level = t.as_ref().priority();
        let server = holder(c, k)?;
        if server == t {
            return None;
        }
        // The higher sender stays the payer: a lower one, whose ask the
        // command BOOST of another CPU's holder drops for the larger (the
        // remote path does not look at levels), does not take the payer over.
        // A holder in a send of its own uses the word for the thread that
        // serves it (`served_by`). The level kept is cut to the holder's
        // ceiling, so the cut level of the sender is compared with it: a
        // holder of this CPU whose kept level is below that has nobody named
        // above the sender, which takes the payment with no look at the one
        // named. A holder with a command BOOST still on its way keeps its old
        // level until the command is served, and a sender in the middle may
        // be named until the next review.
        let local = sched::is_local(server);
        let cut = level.min(ceiling(server));
        #[cfg(not(feature = "break-notice-payer-none"))]
        if (cfg!(feature = "break-payer-over-serving")
            || !matches!((*server.as_ptr()).waits, Some(Wait::Reply(_))))
            && (!cfg!(feature = "break-request-holder-no-payer")
                || is_notice((*server.as_ptr()).boost_token))
            && (local && server.as_ref().sched.client() < cut
                || !live_payer(k, server)
                    .is_some_and(|(p, _)| p != t && p.as_ref().priority() >= level))
        {
            thread::set_payer(server, t);
        }
        if local
            && (server.as_ref().sched.client() >= cut
                // The break: the level is left only with a holder that has
                // no budget left at this moment.
                || cfg!(feature = "break-queue-expect-demoted-only")
                    && !server.as_ref().sched.is_demoted())
        {
            return None;
        }
        Some(server)
    }
}

/// The slot of `t` moves in the queue it waits in to the level of its
/// effective priority; the wait comes back.
///
/// # Safety
/// As for `requeue`.
unsafe fn move_slot(t: NonNull<Thread>, k: &mut Locked<'_>) -> Option<Wait> {
    let slot = thread::slot(t);
    // SAFETY: the caller's promise, as in `withdraw`.
    unsafe {
        let level = t.as_ref().priority();
        let waits = (*t.as_ptr()).waits;
        match waits {
            Some(Wait::Receive(c)) => queue(c, k.s).move_to(slot, level),
            Some(Wait::Send(via)) => queue(via.channel(), k.s).move_to(slot, level),
            Some(Wait::Reply(p)) => process::accepted(p, k.s).move_to(slot, level),
            None => {}
        }
        waits
    }
}

/// After `requeue` of a thread that waits in `w`, once OBJ
/// went (sched::set_priority, spec 7.7): a channel at its stage Close, or a
/// process at its stage Replies, goes up in the cleanup queue to the level
/// of its top waiter when that is higher. O(1).
///
/// # Safety
/// The thread still waits in `w`, which keeps the channel, or the process's
/// shell, alive.
pub unsafe fn raise(w: Wait) {
    let c = match w {
        Wait::Receive(c) => c,
        Wait::Send(via) => via.channel(),
        // SAFETY: the caller's promise.
        Wait::Reply(p) => return unsafe { process::raise_replies(p) },
    };
    if !is_closed(c) {
        return;
    }
    // SAFETY: as above; a closed channel with a thread in its queue stands
    // in the cleanup queue at its stage Close.
    unsafe {
        let p = c.as_ptr();
        let top = sched::locked(|k| queue(c, k.s).top()).must("the thread's slot is queued");
        let item = NonNull::new_unchecked(&raw mut (*p).cleanup);
        cleanup::raise_above(item, top.max((*p).cause));
    }
}
