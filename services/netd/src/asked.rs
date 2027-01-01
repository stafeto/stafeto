// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The requests that wait for the process service to say whom a right to a
//! port is for: a bind, PORT_HOLD and CLAIM (#1848). Their clients do not
//! repeat them, so the instance keeps the reply and the request's words,
//! the thread of `roots` asks, and the request goes on when the answer is
//! there. No request waits for the process service in the loop of an
//! instance.

use crate::net::Net;
use crate::{Driver, roots, switch};
use netd::identify::ASKS;
use proto_net::{Address, code};
use proto_wire::{Status, Writer};
use rt::handle::{Channel, Handle, Memory, Outgoing};
use rt::service::{Answer, Pending, Request, Session};

type Sess = Session<crate::net::Client, 0>;

/// What the request goes on with.
pub enum Asked {
    Bind {
        d: u32,
        address: Address,
    },
    PortHold(proto_net::switch::Hold),
    Claim {
        device: u32,
        pages: u32,
        rights: [rt::abi::Rights; 2],
        notify: Handle<Channel>,
        ring: Handle<Memory>,
    },
}

/// A request that waits, by its place in the queue of `roots`.
pub struct Parked {
    pending: Pending,
    asked: Asked,
    /// When it began to wait, in nanoseconds.
    since: u64,
}

/// How long a request waits while the thread of `roots` has no session with
/// the process service: then it is refused with NOT_ALLOWED.
const SILENT_NS: u64 = 5_000_000_000;
/// The notices that also ran a step of the stack and put an answer off, in a
/// row, at the most: a loaded stack does not hold an answer for good.
const PUT_OFF_MOST: u8 = 4;

fn now_ns() -> u64 {
    rt::time::ticks_to_ns(rt::time::now())
}

/// The places of the requests that wait, as an instance keeps them.
pub type Waits = [Option<Parked>; ASKS];

impl Net {
    /// Keeps the reply of `r` and asks who `identity` is; `asked` goes on
    /// with the answer. With no place in the queue for the user of the
    /// session the request is refused with `full`, and where no user can be
    /// named with NOT_ALLOWED.
    pub fn ask_for_right(
        &mut self,
        s: &mut Sess,
        r: &mut Request<'_>,
        identity: Handle<Channel>,
        asked: Asked,
        full: u32,
    ) -> Answer {
        let charged = self.charge_of(s);
        let Some(pending) = r.defer() else {
            return Answer::Status(Status::Kernel(abi::Error::BadState));
        };
        match roots::ask_for_reply(self.instance, s.label(), charged, identity) {
            Ok(at) => {
                self.waits[at] = Some(Parked {
                    pending,
                    asked,
                    since: now_ns(),
                })
            }
            Err(refusal) => {
                let status = match refusal {
                    roots::Refusal::Full => code(full),
                    roots::Refusal::Absent => code(proto_net::NOT_ALLOWED),
                };
                let _ = pending.answer(&proto_wire::reply(status), Outgoing::new());
            }
        }
        Answer::Deferred
    }

    /// The session `label` went: its requests that wait go, and their
    /// replies say PEER_CLOSED.
    pub fn drop_waits(&mut self, label: u64) {
        for wait in &mut self.waits {
            if wait.as_ref().is_some_and(|w| w.pending.label() == label) {
                *wait = None;
            }
        }
    }
}

impl Driver<'_> {
    /// Refuses the requests that waited `SILENT_NS` while there is no session
    /// with the process service: a service that never answers must not hold a
    /// `bind` for good. The beat of the loop brings it here.
    pub(crate) fn expire_waits(&mut self) {
        // Deliberate break (`cargo xtask posix-net bind-flood break`): a
        // request waits for the session without a bound.
        if cfg!(feature = "break-net-silent-wait") || roots::state() == roots::READY {
            return;
        }
        let now = now_ns();
        let instance = self.inst.net.instance;
        for (at, wait) in self.inst.net.waits.iter_mut().enumerate() {
            if wait
                .as_ref()
                .is_some_and(|w| now.saturating_sub(w.since) >= SILENT_NS)
                && let Some(Parked { pending, .. }) = wait.take()
            {
                // The other requests of the session keep their places: each ends by its own
                // time, or with the answer when the session with the process service comes.
                // Deliberate break (`cargo xtask posix-net bind-flood break`): all of them
                // lose their places, and one whose time was not over gets no answer.
                if cfg!(feature = "break-net-silent-forgets-all") {
                    roots::forget(instance, pending.label());
                } else {
                    roots::forget_place(at, instance, pending.label());
                }
                if cfg!(feature = "probe-late-notary") {
                    roots::EXPIRED.store(true, core::sync::atomic::Ordering::Release);
                }
                let status = code(proto_net::NOT_ALLOWED);
                let _ = pending.answer(&proto_wire::reply(status), Outgoing::new());
            }
        }
    }

    /// Goes on with one request whose answer is there, and tells the instance
    /// again when another is ready: each answer is a step of its own. A notice
    /// that also ran a step of the stack (`stepped`) puts the answer off to
    /// the next.
    pub(crate) fn rights_answered(&mut self, sessions: &mut [Option<Sess>], stepped: bool) {
        if stepped && self.inst.net.put_off < PUT_OFF_MOST {
            self.inst.net.put_off += 1;
            self.answer_again();
            return;
        }
        self.inst.net.put_off = 0;
        let instance = self.inst.net.instance;
        let mut answered = false;
        for at in 0..ASKS {
            let Some(label) = self.inst.net.waits[at].as_ref().map(|w| w.pending.label()) else {
                continue;
            };
            if answered {
                if roots::is_answered(at, instance, label) {
                    self.answer_again();
                    break;
                }
                continue;
            }
            let Some(who) = roots::answered(at, instance, label) else {
                continue;
            };
            let Some(Parked { pending, asked, .. }) = self.inst.net.waits[at].take() else {
                continue;
            };
            // A session that is not there any more gets PEER_CLOSED.
            let Some(s) = sessions.iter_mut().flatten().find(|s| s.label() == label) else {
                continue;
            };
            if let Some(who) = who {
                s.data.who = (!who.loader).then_some(who);
            }
            let uid = who.map(|who| who.euid);
            let mut w = Writer::new();
            let answer = match asked {
                Asked::Bind { d, address } => {
                    self.inst
                        .net
                        .bind_with(&mut self.inst.stack, s, d, address, uid)
                }
                Asked::PortHold(hold) => match uid {
                    Some(uid) => self.port_hold_as(s, hold, false, uid, &mut w),
                    None => Answer::Status(code(proto_net::NOT_ALLOWED)),
                },
                Asked::Claim {
                    device,
                    pages,
                    rights,
                    notify,
                    ring,
                } => {
                    if uid == Some(0) {
                        self.claim_as(s, (device, pages), rights, notify, ring, &mut w)
                    } else {
                        Answer::Status(code(proto_net::NOT_ALLOWED))
                    }
                }
            };
            let sent = match answer {
                Answer::Status(status) => {
                    pending.answer(&proto_wire::reply(status), Outgoing::new())
                }
                Answer::Reply(handles) => pending.answer(w.as_bytes(), handles),
                Answer::Deferred => Ok(()),
            };
            if sent.is_err() {
                rt::println!(
                    "net: a reply of a request that waited for a user could not be written"
                );
            }
            answered = true;
        }
        if answered {
            self.after_request();
        }
    }

    fn answer_again(&self) {
        switch::INNER.lanes[usize::from(self.inst.net.instance)].poke(roots::VOUCHED);
    }
}
