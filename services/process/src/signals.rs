// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the service decides of a signal for a process (spec 2, 3.3): who
//! may send it (`may_signal`, kill's rule), which it refuses until stops
//! come (`refused`), and how it lands on the record's page (`post`): an
//! ignored signal goes, the first sending's information stays until a
//! thread takes the signal, and the bit is set after it (Release), so
//! that a thread that sees the bit sees the information.

use core::sync::atomic::Ordering;
use proto_process::{
    Credentials, Page, SIGCONT, SIGKILL, SIGNAL_MAX, SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU,
};

/// Whether a process of `sender`'s credentials may send a signal to one of
/// `target`'s ([P24-KILL]): an effective UID of 0, or a real or effective
/// UID of the sender equal to the real or saved UID of the target; SIGCONT
/// also within one session (`same_session`).
pub const fn may_signal(
    sender: Credentials,
    target: Credentials,
    signal: u8,
    same_session: bool,
) -> bool {
    sender.euid == 0
        || sender.uid == target.uid
        || sender.uid == target.suid
        || sender.euid == target.uid
        || sender.euid == target.suid
        || (signal == SIGCONT && same_session)
}

/// The bit of `signal` (1 to SIGNAL_MAX) in the page's sets.
pub const fn bit(signal: u8) -> u64 {
    1 << (signal - 1)
}

/// Whether the service refuses `signal` for the target of `page` (EINVAL,
/// [P24-KILL] "unsupported signal"): past SIGNAL_MAX. Job signals have
/// their normal mask, disposition and process suspension effects.
pub fn refused(signal: u8, _page: &Page) -> bool {
    signal > SIGNAL_MAX
}

/// Cancel the opposite class before any effect; exhaustion changes nothing.
pub fn generation(stop: &mut u64, cont: &mut u64, page: &Page, signal: u8) -> Option<u64> {
    if signal == SIGCONT {
        let next = stop.checked_add(8)?;
        *stop = next;
        page.stop_word.store(next, Ordering::Release);
        Some(*cont)
    } else if matches!(signal, SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU) {
        let next = cont.checked_add(2)?;
        *cont = next;
        page.cont_word.store(next, Ordering::Release);
        Some(*stop)
    } else {
        None
    }
}

/// What became of a signal sent to a process (`post`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Posted {
    /// Its action ignores it: it goes.
    Ignored,
    /// It waits on the page now: the router's entry takes it.
    Pending,
    /// It waited already, with its first information.
    Merged,
    /// It waited already, and this occurrence waits behind it.
    Queued,
    /// It waited already and no place is left behind it (sigqueue: EAGAIN).
    Full,
}

/// The information of a sending: si_code, the sender's PID and real UID,
/// the child's status for SIGCHLD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub code: i32,
    pub pid: u32,
    pub uid: u32,
    pub status: i32,
    /// The bytes of sigval for SI_QUEUE and SI_TIMER, else 0.
    pub value: u64,
}

/// Posts `signal` (1 to SIGNAL_MAX except SIGKILL, which the service carries
/// out itself) with `info` on `page`. The service is the page's one
/// writer of the information and of the bits it sets; a thread of the
/// process clears a bit when it takes the signal.
pub fn post(page: &Page, signal: u8, info: Info) -> Posted {
    debug_assert!(signal != SIGKILL && (1..=SIGNAL_MAX).contains(&signal));
    let bit = bit(signal);
    if page.ignored.load(Ordering::Acquire) & bit != 0 {
        return Posted::Ignored;
    }
    let pending = page.pending.load(Ordering::Acquire)
        | proto_process::job::bits(
            page.stop_word.load(Ordering::Acquire),
            page.cont_word.load(Ordering::Acquire),
        );
    if pending & bit != 0 {
        return Posted::Merged;
    }
    let slot = &page.info[usize::from(signal - 1)];
    slot.code.store(info.code, Ordering::Relaxed);
    slot.pid.store(info.pid, Ordering::Relaxed);
    slot.uid.store(info.uid, Ordering::Relaxed);
    slot.status.store(info.status, Ordering::Relaxed);
    slot.value.store(info.value, Ordering::Relaxed);
    let previous = if let Some(c) = proto_process::job::class(signal) {
        let word = if signal == SIGCONT {
            &page.cont_word
        } else {
            &page.stop_word
        };
        if word.fetch_or(c.bit, Ordering::Release) & c.bit != 0 {
            bit
        } else {
            0
        }
    } else {
        page.pending.fetch_or(bit, Ordering::Release)
    };
    if previous & bit != 0 {
        return Posted::Merged;
    }
    Posted::Pending
}

/// Return a job assignment only while its epoch is live; ordinary signals use ticket 0. This service also
/// serializes new generations, so no cancellation or new sender can replace
/// the information between this check and publication. A pending sender wins.
pub fn return_signal(page: &Page, signal: u8, ticket: u64, info: Info) -> Option<Posted> {
    let Some(c) = proto_process::job::class(signal) else {
        return (ticket == 0
            && (1..=SIGNAL_MAX).contains(&signal)
            && !matches!(signal, SIGKILL | SIGSTOP))
        .then(|| post(page, signal, info));
    };
    let word = if signal == SIGCONT {
        &page.cont_word
    } else {
        &page.stop_word
    };
    if word.load(Ordering::Acquire) & !c.low != ticket || ticket & c.low != 0 {
        return None;
    }
    Some(post(page, signal, info))
}

/// The page of a new child: a spawned one's main thread starts with
/// `mask`, and the parent's SIG_IGN pass but those of `default`
/// ([P24-SPAWN]); a forked one takes the classes of its parent's actions
/// and its flags of SIGCHLD, which ForkStart named ([P24-FORK]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageStart {
    Spawn {
        mask: u64,
        default: u64,
        /// The scheduling of the main thread (`Page::start_sched`).
        sched: u64,
    },
    Fork {
        ignored: u64,
        caught: u64,
        flags: u64,
    },
}

impl PageStart {
    /// Writes the words of `page`, the child's, from `from`, its parent's;
    /// the service does so before the record is a target of any walk.
    pub fn write(self, page: &Page, from: &Page) {
        use core::sync::atomic::Ordering::{Acquire, Release};
        // The CPUs a process may use pass to its children.
        page.cpus.store(from.cpus.load(Acquire), Release);
        match self {
            PageStart::Spawn {
                mask,
                default,
                sched,
            } => {
                page.start_mask.store(mask, Release);
                page.start_sched.store(sched, Release);
                let ignored = from.ignored.load(Acquire) & !default;
                page.ignored.store(ignored, Release);
            }
            PageStart::Fork {
                ignored,
                caught,
                flags,
            } => {
                page.ignored.store(ignored, Release);
                page.caught.store(caught, Release);
                page.flags.store(flags, Release);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto_process::{SIGCHLD, SIGTERM, SIGUSR1};

    fn page() -> Box<Page> {
        // SAFETY: a Page is atomics and integers, for which zero is valid.
        unsafe { Box::new(core::mem::zeroed()) }
    }

    fn ids(uid: u32, euid: u32, suid: u32) -> Credentials {
        Credentials {
            uid,
            euid,
            suid,
            gid: 0,
            egid: 0,
            sgid: 0,
        }
    }

    /// kill's rule of permission, by the numbers.
    #[test]
    fn who_may_signal_whom() {
        let root = Credentials::ROOT;
        let nobody = Credentials::NOBODY;
        let user = ids(1000, 1000, 1000);
        assert!(may_signal(root, user, SIGTERM, false));
        assert!(may_signal(user, user, SIGTERM, false));
        assert!(!may_signal(user, root, SIGTERM, false));
        assert!(!may_signal(nobody, user, SIGTERM, false));
        // The sender's real or effective UID against the target's real or
        // saved one; the target's effective UID counts for nothing.
        assert!(may_signal(ids(1000, 5, 5), ids(7, 7, 1000), SIGTERM, false));
        assert!(may_signal(ids(5, 1000, 5), ids(1000, 7, 7), SIGTERM, false));
        assert!(!may_signal(
            ids(5, 5, 1000),
            ids(1000, 1000, 1000),
            SIGTERM,
            false
        ));
        assert!(!may_signal(user, ids(7, 1000, 7), SIGTERM, false));
        assert!(may_signal(user, root, SIGCONT, true));
        assert!(!may_signal(user, root, SIGCONT, false));
    }

    /// An ignored signal goes; the first sending's information stays.
    #[test]
    fn a_signal_lands_on_the_page_once() {
        let p = page();
        p.ignored.store(bit(SIGCHLD), Ordering::Relaxed);
        let info = |pid| Info {
            code: 0,
            pid,
            uid: 1000,
            status: 0,
            value: 0,
        };
        assert_eq!(post(&p, SIGCHLD, info(300)), Posted::Ignored);
        assert_eq!(p.pending.load(Ordering::Relaxed), 0);
        assert_eq!(post(&p, SIGTERM, info(300)), Posted::Pending);
        assert_eq!(post(&p, SIGTERM, info(301)), Posted::Merged);
        let slot = &p.info[usize::from(SIGTERM - 1)];
        assert_eq!(slot.pid.load(Ordering::Relaxed), 300, "the first siginfo");
        assert_eq!(p.pending.load(Ordering::Relaxed), bit(SIGTERM));
        // A thread took it: the next sending's information is kept.
        p.pending.fetch_and(!bit(SIGTERM), Ordering::Relaxed);
        assert_eq!(post(&p, SIGTERM, info(302)), Posted::Pending);
        assert_eq!(slot.pid.load(Ordering::Relaxed), 302);
    }

    /// Stop and continuation signals are supported with every disposition;
    /// numbers past 64 are refused.
    #[test]
    fn job_stops_are_supported() {
        let p = page();
        for signal in [SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU, SIGCONT] {
            assert!(!refused(signal, &p));
        }
        assert!(refused(65, &p));
    }

    #[test]
    fn epoch_exhaustion_preserves_both_classes() {
        let p = page();
        let (mut stop, mut cont) = (!7u64, 6);
        p.stop_word.store(stop | 3, Ordering::Relaxed);
        p.cont_word.store(cont | 1, Ordering::Relaxed);
        assert_eq!(generation(&mut stop, &mut cont, &p, SIGCONT), None);
        assert_eq!(p.stop_word.load(Ordering::Acquire), !7u64 | 3);
        assert_eq!(p.cont_word.load(Ordering::Acquire), 7);
        stop = 16;
        cont = !1u64;
        assert_eq!(generation(&mut stop, &mut cont, &p, SIGSTOP), None);
        assert_eq!(stop, 16);
    }

    #[test]
    fn ordinary_return_requires_zero_ticket_and_preserves_first_sender() {
        let p = page();
        let old = Info {
            code: 0,
            pid: 300,
            uid: 1000,
            status: 5,
            value: 0,
        };
        let fresh = Info {
            pid: 301,
            uid: 1001,
            status: 6,
            value: 0,
            ..old
        };
        assert_eq!(return_signal(&p, SIGUSR1, 8, old), None);
        assert_eq!(return_signal(&p, SIGKILL, 0, old), None);
        assert_eq!(return_signal(&p, SIGUSR1, 0, old), Some(Posted::Pending));
        assert_eq!(return_signal(&p, SIGUSR1, 0, fresh), Some(Posted::Merged));
        let slot = &p.info[usize::from(SIGUSR1 - 1)];
        assert_eq!(slot.pid.load(Ordering::Acquire), old.pid);
        assert_eq!(slot.uid.load(Ordering::Acquire), old.uid);
        assert_eq!(slot.status.load(Ordering::Acquire), old.status);
        p.pending.store(0, Ordering::Release);
        p.ignored.store(bit(SIGUSR1), Ordering::Release);
        assert_eq!(return_signal(&p, SIGUSR1, 0, fresh), Some(Posted::Ignored));
        assert_eq!(p.pending.load(Ordering::Acquire), 0);
    }

    /// Return never changes generations or overwrites a newer/coalesced sender.
    #[test]
    fn returned_job_keeps_live_epoch_and_first_information() {
        let p = page();
        let old = Info {
            code: 0,
            pid: 300,
            uid: 1000,
            status: 0,
            value: 0,
        };
        let fresh = Info { pid: 301, ..old };
        let (mut stop, mut cont) = (0, 0);
        assert_eq!(return_signal(&p, SIGTSTP, 0, old), Some(Posted::Pending));
        p.stop_word.fetch_and(!1, Ordering::Relaxed);
        assert_eq!(generation(&mut stop, &mut cont, &p, SIGCONT), Some(0));
        assert_eq!(generation(&mut stop, &mut cont, &p, SIGTSTP), Some(8));
        assert_eq!(post(&p, SIGTSTP, fresh), Posted::Pending);
        assert_eq!(return_signal(&p, SIGTSTP, 0, old), None);
        assert_eq!(return_signal(&p, SIGTSTP, 8, old), Some(Posted::Merged));
        assert_eq!(
            p.info[usize::from(SIGTSTP - 1)].pid.load(Ordering::Relaxed),
            301
        );
        assert_eq!(p.stop_word.load(Ordering::Relaxed), 9);
        p.stop_word.fetch_and(!1, Ordering::Relaxed);
        assert_eq!(return_signal(&p, SIGTSTP, 8, old), Some(Posted::Pending));
        assert_eq!(
            p.info[usize::from(SIGTSTP - 1)].pid.load(Ordering::Relaxed),
            300
        );
        assert_eq!(p.stop_word.load(Ordering::Relaxed), 9);
        p.ignored.store(bit(SIGTSTP), Ordering::Relaxed);
        p.stop_word.fetch_and(!1, Ordering::Relaxed);
        assert_eq!(return_signal(&p, SIGTSTP, 8, old), Some(Posted::Ignored));
    }

    /// A forked child's page has its parent's classes from its start, so
    /// a signal its parent ignores never waits on it; a spawned child's
    /// passes the parent's SIG_IGN but those set to the default.
    #[test]
    fn a_new_page_takes_what_its_child_starts_with() {
        use proto_process::{PAGE_NOCLDWAIT, SIGHUP, SIGTERM};
        let parent = page();
        parent
            .ignored
            .store(bit(SIGHUP) | bit(SIGTERM), Ordering::Relaxed);
        let forked = page();
        PageStart::Fork {
            ignored: bit(SIGHUP),
            caught: bit(SIGUSR1),
            flags: PAGE_NOCLDWAIT,
        }
        .write(&forked, &parent);
        assert_eq!(forked.ignored.load(Ordering::Relaxed), bit(SIGHUP));
        assert_eq!(forked.caught.load(Ordering::Relaxed), bit(SIGUSR1));
        assert_eq!(forked.flags.load(Ordering::Relaxed), PAGE_NOCLDWAIT);
        let info = Info {
            code: 0,
            pid: 2,
            uid: 0,
            status: 0,
            value: 0,
        };
        assert_eq!(post(&forked, SIGHUP, info), Posted::Ignored);
        assert_eq!(forked.pending.load(Ordering::Relaxed), 0);
        assert_eq!(post(&forked, SIGUSR1, info), Posted::Pending);
        let spawned = page();
        PageStart::Spawn {
            mask: 1 << 3,
            default: bit(SIGTERM),
            sched: 1 << 63 | 1 | 7 << 8,
        }
        .write(&spawned, &parent);
        assert_eq!(spawned.ignored.load(Ordering::Relaxed), bit(SIGHUP));
        assert_eq!(spawned.start_mask.load(Ordering::Relaxed), 1 << 3);
        assert_eq!(
            spawned.start_sched.load(Ordering::Relaxed),
            1 << 63 | 1 | 7 << 8
        );
        assert_eq!(spawned.caught.load(Ordering::Relaxed), 0);
    }
}
