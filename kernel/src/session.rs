// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Sessions (spec 4, 5.3): what a channel handle with a label names. A
//! label goes on a copy of a channel handle once, in handle_duplicate,
//! which makes the session: a source of notifications of the channel
//! (channel::Source), which holds the channel with a counted reference,
//! the label and a notification slot of the priority the call gave, and
//! one of the channel's slots (abi::MAX_SLOTS) until it goes. It lies
//! in the pool of sessions of the process that made the call, which pays
//! for it by the page (spec 7.8), and holds that process's shell until its
//! slot goes back. It counts its copies: the handles that name it, and the
//! requests sent through them that wait in the channel's queue (spec 5.3,
//! 6.1). When the last one goes, through handle_close, with the table of a
//! process that ended, or as receive, the stage Close or the end of its
//! thread takes the last such request, CLIENT_GONE goes into its slot while
//! the channel is open (spec 5.3, 6.8): after every request of the label.
//! For a receiver of this CPU that has a budget it goes in a portion of
//! cleanup of the session's own (`release`, `clean`).
//! A session lives while references to it are left: its copies, the one
//! `create` hands out, and its slot's while the slot stands in the
//! channel's queue (spec 6.5), which receive and the channel's stage Close
//! let go when they take the slot; the last one queues it, and its portion
//! lets the channel and the payer's shell go.

use crate::channel::{self, Channel, Owner, Source};
use crate::cleanup::{self, Item};
use crate::object::{Live, Object, Refs};
use crate::process::{self, Process};
use abi::{CLIENT_GONE, Error, Rights};
use core::ptr::NonNull;
use kcore::must::Must;

pub struct Session {
    /// Its source of notifications, with its slot, its label and its
    /// channel: notify through its handles, and CLIENT_GONE once they went.
    source: Source,
    /// Its copies, the reference `create` hands out, and its slot's while
    /// the slot is queued: the references that keep it.
    refs: Refs,
    /// Handles that name it and requests through them that wait in the
    /// channel's queue (spec 5.3).
    copies: u32,
    /// The process whose pool of sessions holds it, and whose shell it
    /// holds.
    payer: NonNull<Process>,
    /// Its place in the cleanup queue once nothing refers to it.
    cleanup: Item,
    /// The last copy went, and CLIENT_GONE waits for the portion the
    /// session is queued for, which holds that copy's reference.
    gone_waits: bool,
}

// SAFETY: sessions are reached under the kernel's rules (spec 8.1): the OBJ
// section guards their state, interrupts are masked inside the kernel.
unsafe impl Send for Session {}

/// Sessions whose places have not gone back.
static LIVE: Live = Live::new();

/// A session of `c`, an open channel, with a `label` above 0 and a slot of
/// `priority`, 1-63 under the payer's ceiling, as handle_duplicate checked
/// them (spec 5.3): it takes one of the channel's slots, LIMIT_REACHED
/// past abi::MAX_SLOTS, then a place in the pool of sessions of `payer`,
/// the process of the thread that makes it, whose quota pays for a page
/// when the pool grows (spec 7.8), NO_MEMORY when it falls short. It holds
/// the channel and the payer's shell. The caller gets the first reference,
/// which is no copy and goes through `unref`.
pub fn create(
    payer: NonNull<Process>,
    c: NonNull<Channel>,
    label: u64,
    priority: u8,
) -> Result<NonNull<Session>, Error> {
    channel::reserve_source(c)?;
    let session = Session {
        source: Source::new(c),
        refs: Refs::one(),
        copies: 0,
        payer,
        cleanup: Item::new(),
        gone_waits: false,
    };
    let s = process::paid_alloc(payer, session).inspect_err(|_| channel::remove_source(c))?;
    // SAFETY: the session was just made, and nothing else refers to it.
    unsafe {
        (*s.as_ptr())
            .source
            .attach(Owner::Session(s), priority, label)
    };
    process::retain_shell(payer);
    LIVE.made();
    Ok(s)
}

/// The count of references to `s`, through the raw pointer.
///
/// # Safety
/// `s` is alive, and nothing else borrows the count.
#[must_use]
unsafe fn refs<'a>(s: NonNull<Session>) -> &'a mut Refs {
    // SAFETY: the caller's promise; only the field is borrowed.
    unsafe { &mut (*s.as_ptr()).refs }
}

/// The source of `s`, which lives as long as the session.
fn source(s: NonNull<Session>) -> NonNull<Source> {
    // SAFETY: the caller holds a reference to the session; only the
    // field's address is taken.
    unsafe { NonNull::new_unchecked(&raw mut (*s.as_ptr()).source) }
}

/// The channel `s` names, which it holds.
pub fn channel(s: NonNull<Session>) -> NonNull<Channel> {
    // SAFETY: the caller holds a reference to the session; only the field
    // is read.
    unsafe { (*s.as_ptr()).source.channel() }
}

/// The label of `s`, which receive reports with its slot (spec 5.3).
pub fn label(s: NonNull<Session>) -> u64 {
    // SAFETY: the caller holds a reference to the session, or its slot is
    // being taken; only the field is read.
    unsafe { (*s.as_ptr()).source.label() }
}

/// Adds a handle with `rights` that names `s`, or a request through one
/// that waits in the channel's queue (no rights): one more copy (spec
/// 5.3). A copy with RECEIVE counts toward the channel's handles with
/// RECEIVE as well, whose last one closes it. Only counts.
pub fn retain(s: NonNull<Session>, rights: Rights) {
    // SAFETY: the caller holds a reference, so the session is alive; only
    // the fields are touched.
    unsafe {
        refs(s).retain();
        let p = s.as_ptr();
        (*p).copies = (*p).copies.checked_add(1).must("session copies overflow");
        if rights.contains(Rights::RECEIVE) {
            channel::retain(channel(s), Rights::RECEIVE);
        }
    }
}

/// Drops a copy of `s` with `rights`, at `cause`: a handle, or a request
/// that left the channel's queue. A copy with RECEIVE first leaves the
/// channel's count, whose last one closes the channel. The last copy posts
/// CLIENT_GONE, bit 63, into the session's slot (spec 5.3, 6.8), where it
/// merges with the bits not yet received; a closed channel gets nothing
/// (channel::post). Then the copy's reference goes (`unref`), and with
/// nothing left the session goes. Where the post would wake a receiver with
/// a budget (`Source::wake_later`), the session goes to the cleanup queue
/// with the copy's reference, and its portion posts (`clean`): a section
/// that lets several last copies go wakes none of those receivers. Runs
/// inside the caller's section. O(1).
///
/// # Safety
/// The copy was the caller's, and it is gone.
pub unsafe fn release(s: NonNull<Session>, rights: Rights, cause: u8) {
    // SAFETY: the handle's reference keeps the session alive until its
    // `unref`; only the fields are touched.
    unsafe {
        refs(s).check();
        let p = s.as_ptr();
        if rights.contains(Rights::RECEIVE) {
            channel::release(channel(s), Rights::RECEIVE, cause);
        }
        (*p).copies = (*p)
            .copies
            .checked_sub(1)
            .must("a session's handle is released once too often");
        if (*p).copies == 0 {
            if let Some(level) = Source::wake_later(source(s), cause) {
                // The copy's reference goes to the queue: the item is free,
                // since that reference kept the session out of it.
                (*p).gone_waits = true;
                let item = NonNull::new_unchecked(&raw mut (*p).cleanup);
                cleanup::enqueue(item, Object::Session(s), level);
                return;
            }
            // PEER_CLOSED: the session goes at once (spec 5.3).
            let _ = Source::post(source(s), CLIENT_GONE, cause);
        }
        unref(s, cause);
    }
}

/// The slot of `s` just went into its channel's queue (channel::post), and
/// it holds the session from now on (spec 6.5): until receive or the stage
/// Close takes it and lets the reference go (`unref`).
pub fn hold(s: NonNull<Session>) {
    // SAFETY: the channel's caller holds a reference to the session; only
    // the count is touched.
    unsafe { refs(s) }.take();
}

/// Drops a reference to `s` that no handle held: the one `create` handed
/// out, or its slot's once receive or the stage Close took the slot. The
/// last reference queues the session for cleanup at `cause` (spec 7.7).
///
/// # Safety
/// The reference is the caller's, and the caller does not use it
/// afterwards.
pub unsafe fn unref(s: NonNull<Session>, cause: u8) {
    // SAFETY: the caller's reference keeps the session alive until here;
    // the pool keeps it in place until its portion.
    unsafe {
        if refs(s).release() {
            let item = NonNull::new_unchecked(&raw mut (*s.as_ptr()).cleanup);
            cleanup::enqueue(item, Object::Session(s), cause);
        }
    }
}

/// notify through a handle that names `s` (spec 5.3, 6.5): `bits` into
/// the session's slot, as channel::notify posts into the slot of label 0.
/// PEER_CLOSED once the channel closed. O(1).
pub fn notify(s: NonNull<Session>, bits: u64, cause: u8) -> Result<(), Error> {
    // SAFETY: the caller's handle holds the session, which is attached;
    // the slot lives as long as the session.
    unsafe { Source::post(source(s), bits, cause) }
}

/// The portion of a session in the cleanup queue (cleanup::portion), at
/// `level`. A session whose CLIENT_GONE waits (`release`) posts it, with
/// what has happened to the channel and its receiver since then, and lets
/// the reference go that the queue held. Any other session here has
/// nothing that refers to it: its source goes, which gives its slot in the
/// channel back and lets the channel go (Source::detach), its place goes
/// back to the payer's pool, and then the reference to the payer's shell
/// goes; each may queue what it held at `level`. Its slot is in no queue:
/// a queued slot holds the session. O(1).
///
/// # Safety
/// The session came out of the cleanup queue.
pub unsafe fn clean(s: NonNull<Session>, level: u8) {
    // SAFETY: the caller's promise; nothing uses the session afterwards;
    // the payer's pool is there, since the session holds the payer's
    // shell, whose reference goes last.
    unsafe {
        if (*s.as_ptr()).gone_waits {
            (*s.as_ptr()).gone_waits = false;
            let _ = Source::post(source(s), CLIENT_GONE, level);
            unref(s, level);
            return;
        }
        let payer = (*s.as_ptr()).payer;
        (*s.as_ptr()).source.detach(level);
        process::paid_free(payer, s);
        LIVE.gone(s);
        process::release_shell(payer, level);
    }
}

// The poison of a session that went (Live::gone) reaches its count.
const _: () = ::core::assert!(core::mem::offset_of!(Session, refs) >= 8);

#[cfg(feature = "ktest")]
pub use test_access::{in_use, payer, priority};

/// What the kernel tests read and steer here (crate::ktest).
#[cfg(feature = "ktest")]
mod test_access {
    use super::*;

    /// Sessions whose places have not gone back.
    pub fn in_use() -> usize {
        LIVE.count()
    }

    /// The priority of the slot of `s`, which the test holds.
    pub fn priority(s: NonNull<Session>) -> u8 {
        // SAFETY: the test holds a reference to the session; only the slot is
        // read.
        unsafe { (*s.as_ptr()).source.priority() }
    }

    /// The process that pays for `s`, which the test holds.
    pub fn payer(s: NonNull<Session>) -> NonNull<Process> {
        // SAFETY: the test holds a reference to the session; only the field is
        // read.
        unsafe { (*s.as_ptr()).payer }
    }
}
