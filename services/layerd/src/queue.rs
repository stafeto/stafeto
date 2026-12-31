// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The orders that wait for their turn (stafeto#838). FREEZE, ROLLBACK, REMOVE and SQUASH each hold
//! the lock of the changes, and only one runs at a time. An order that finds the service busy with
//! another order, a seal, a check or a write of COMPOSITION does not get BUSY: the service takes it,
//! answers WAIT with the key of a long operation like any other order, and starts it when its turn
//! comes. Each session has one place in the queue at most and the queue holds `QUEUE_MAX` orders
//! (a second order of a session, or an order that finds the queue full, is BUSY as before). The
//! order that waited longest starts first. A CANCEL takes an order out of the queue (CANCELLED,
//! nothing is done) and a session that goes takes its order with it. The queue lives in memory: a
//! restart of the service drops it, and the client meets the end of its session.

use proto_layer as l;

/// The orders that wait at most.
pub const QUEUE_MAX: usize = 4;

/// The keys of long operations (under way, or ended and not taken) one session holds at the most
/// (#857). The service has `JOBS_MAX` of them in all, and each result nobody takes keeps its place
/// until the session ends. With the cap one session keeps two of the places at the most; four
/// sessions with two each still fill the table, and every other session is BUSY until one of the
/// four takes a result or ends.
pub const HELD_MAX: usize = 2;

/// Whether a session that holds `held` keys may have one more: a FREEZE, ROLLBACK, REMOVE, SQUASH,
/// CHECK or a SEALED that waits is BUSY otherwise.
pub fn may_hold(held: usize) -> bool {
    held < HELD_MAX || cfg!(feature = "break-layerd-held-unbounded")
}

/// A new key for a session that holds `held`, taken by `start`, which answers None when the table of
/// long operations is full: BUSY for both refusals.
pub fn new_key(held: usize, start: impl FnOnce() -> Option<u64>) -> Result<u64, u32> {
    if !may_hold(held) {
        return Err(l::BUSY);
    }
    start().ok_or(l::BUSY)
}

/// An order that waits, with what is needed to start it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    Freeze { note: [u8; l::NOTE_MAX], len: u8 },
    Rollback(l::Selector),
    Remove(l::Selector),
    Squash(l::Selector, l::Selector),
}

impl Order {
    /// A FREEZE with the note (at most `NOTE_MAX` bytes; longer is cut, the service refuses it
    /// when the order starts).
    pub fn freeze(note: &[u8]) -> Order {
        let mut text = [0; l::NOTE_MAX];
        let len = note.len().min(l::NOTE_MAX);
        text[..len].copy_from_slice(&note[..len]);
        Order::Freeze {
            note: text,
            len: len as u8,
        }
    }
}

/// An order with the session and the key of its long operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waiting {
    pub label: u64,
    pub key: u64,
    /// The level of the request that asked for the order (`Request::level`): the level the order
    /// lends the worker and the hasher once it starts (`lent`), and nothing while it waits.
    pub level: u8,
    pub order: Order,
}

/// Why an order was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The queue holds `QUEUE_MAX` orders.
    Full,
    /// The session has an order in the queue already.
    Session,
}

pub struct Queue {
    items: [Option<Waiting>; QUEUE_MAX],
}

impl Default for Queue {
    fn default() -> Self {
        Self::new()
    }
}

impl Queue {
    pub const fn new() -> Queue {
        Queue {
            items: [None; QUEUE_MAX],
        }
    }

    pub fn is_empty(&self) -> bool {
        self.items[0].is_none()
    }

    pub fn len(&self) -> usize {
        self.items.iter().flatten().count()
    }

    /// Puts an order at the end.
    pub fn push(&mut self, label: u64, key: u64, level: u8, order: Order) -> Result<(), Refused> {
        if self.items.iter().flatten().any(|w| w.label == label) {
            return Err(Refused::Session);
        }
        let place = self.len();
        if place == QUEUE_MAX {
            return Err(Refused::Full);
        }
        self.items[place] = Some(Waiting {
            label,
            key,
            level,
            order,
        });
        Ok(())
    }

    /// The order that waited longest.
    pub fn front(&self) -> Option<Waiting> {
        self.items[0]
    }

    /// Takes the first order out.
    pub fn pop(&mut self) -> Option<Waiting> {
        let first = self.items[0].take();
        self.items.rotate_left(1);
        first
    }

    /// Takes the order `key` of the session `label` out; false when it is not in the queue.
    pub fn cancel(&mut self, label: u64, key: u64) -> bool {
        self.remove_where(|w| w.label == label && w.key == key)
    }

    /// Takes the order of a session that went out.
    pub fn drop_label(&mut self, label: u64) -> bool {
        self.remove_where(|w| w.label == label)
    }

    fn remove_where(&mut self, hit: impl Fn(&Waiting) -> bool) -> bool {
        let Some(at) = self.items.iter().position(|w| w.as_ref().is_some_and(&hit)) else {
            return false;
        };
        self.items[at] = None;
        self.items[at..].rotate_left(1);
        true
    }
}

/// What holds the head order of the queue, as flags the loop reads off its state (`Layerd::held`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Held {
    /// A ROLLBACK, REMOVE or SQUASH runs (`layer_op`).
    pub layer_op: bool,
    /// A FREEZE runs (`freeze_op`).
    pub freeze_op: bool,
    /// A check of the layers runs (`check_op`).
    pub check_op: bool,
    /// A write of COMPOSITION is going or ordered (`hash.committing`, no free commit place).
    pub composition: bool,
    /// A seal or a check holds the lock of the freezes (`work.busy`).
    pub sealing: bool,
    /// The reaper has items.
    pub reaping: bool,
    /// A change job (or the commit job of a copy) is in flight.
    pub jobs: bool,
    /// A copy up is in work.
    pub copying: bool,
    /// The index is not built (a build after a ROLLBACK, or before READY).
    pub building: bool,
}

/// Whether nothing but jobs and copies up is in the way of the head of the queue: no other order,
/// seal, check, write of COMPOSITION, reaping or index build. Behind any of those nothing is held,
/// since they end by themselves and the programs have no reason to be kept out.
fn jobs_and_copies_alone(held: &Held) -> bool {
    !held.layer_op
        && !held.freeze_op
        && !held.check_op
        && !held.composition
        && !held.sealing
        && !held.reaping
        && !held.building
}

/// Whether the head of the queue is a ROLLBACK or a REMOVE that nothing but jobs and copies up
/// blocks. While this holds no NEW copy up starts (`Core::copies_held`: a change that needs one is
/// answered STARTING with the cause `order`), and the copies in work end by themselves. A FREEZE
/// holds no copy: a program refused a copy meets EIO after 6.2 s, and a snapshot of a running
/// machine must leave its programs alone.
pub fn holds_copies(head: Option<&Order>, held: &Held) -> bool {
    matches!(head, Some(Order::Rollback(_) | Order::Remove(_))) && jobs_and_copies_alone(held)
}

/// The `check_op` flag of `Held`: a check the head of the queue waits for. A queued order waits for
/// a check of a session (it has a client) and the service's own check gives way to it, and neither
/// is a reason to keep new jobs out: `check_in_work` of the core is true from the run to the end of
/// its job at the hasher. A FREEZE does not look at the service's own check (`freeze_start` reads no
/// state of a check), so that check is no hold for it and runs on beside it.
/// (`break-layerd-freeze-stops-check`: a FREEZE is treated as the other orders are.)
pub fn check_held(head: Option<&Order>, session_check: bool, check_in_work: bool) -> bool {
    let passes = matches!(head, Some(Order::Freeze { .. }))
        && !cfg!(feature = "break-layerd-freeze-stops-check");
    if passes || cfg!(feature = "break-layerd-own-check-holds") {
        return session_check;
    }
    session_check || check_in_work
}

/// Whether the service holds new jobs: the head is a FREEZE, a ROLLBACK or a REMOVE that nothing
/// but jobs blocks, with no copy up in work, so the wait is the drain of the jobs in flight alone
/// (at most `jobs::JOBS`, each of bounded steps). Programs that keep writing have a job in flight at
/// every look of the step of the orders, so without the hold the order never starts (stafeto#853,
/// stafeto#1404). The hold does not end when the last job does: it lasts until the order starts
/// (`layer_op` or `freeze_op` is set) or leaves the head, so a request that was waiting in the
/// channel when the drain ended is not admitted ahead of the start. An order whose turn comes with no
/// jobs holds new jobs for the one step (kind 65) that starts it. A copy up in work is not waited for
/// with the jobs held out: it takes as long as its file is big (about 2.9 MiB/s), longer than the
/// clients wait.
pub fn quiescing(head: Option<&Order>, held: &Held) -> bool {
    let holds = match head {
        Some(Order::Rollback(_) | Order::Remove(_)) => true,
        // The deliberate break: a FREEZE waits beside the new jobs.
        Some(Order::Freeze { .. }) => !cfg!(feature = "break-layerd-freeze-admits"),
        _ => false,
    };
    holds && jobs_and_copies_alone(held) && !held.copying
}

/// How long a FREEZE at the head waits for jobs or a copy up before it is refused with BUSY.
pub const FREEZE_WAIT_MS: u64 = 10_000;

/// The wait of the FREEZE at the head for jobs or copies up. Copies are not held for it, so a stream
/// of copy ups could keep it waiting for ever: the step of the orders, which the end of a copy
/// brings, refuses it after `FREEZE_WAIT_MS`. A look that finds another cause starts the count anew,
/// since that cause ends by itself.
#[derive(Default)]
pub struct Patience {
    /// The session and the key of the FREEZE that waits, and the time of the first such look.
    since: Option<(u64, u64, u64)>,
}

impl Patience {
    pub const fn new() -> Patience {
        Patience { since: None }
    }

    /// Notes a look of the step of the orders that left the head waiting; true when the head is a
    /// FREEZE that has waited for jobs or copies up for longer than `FREEZE_WAIT_MS`.
    pub fn spent(&mut self, head: &Waiting, held: &Held, now_ms: u64) -> bool {
        let counts = matches!(head.order, Order::Freeze { .. })
            && waits(Some(&head.order), held) == 3
            && !held.building
            && !held.reaping;
        if !counts {
            self.since = None;
            return false;
        }
        let from = match self.since {
            Some((label, key, from)) if (label, key) == (head.label, head.key) => from,
            _ => {
                self.since = Some((head.label, head.key, now_ms));
                now_ms
            }
        };
        // The deliberate break: a FREEZE waits as long as the copies go on.
        now_ms - from > FREEZE_WAIT_MS && !cfg!(feature = "break-layerd-freeze-patient")
    }
}

/// What the head of the queue waits for, for STATUS: 0 nothing (the queue is empty), 1 an order in
/// progress, 2 a seal, a check or a write of COMPOSITION, 3 jobs (a copy up counts), 4 the build of
/// the index (or the reaper).
pub fn waits(head: Option<&Order>, held: &Held) -> u8 {
    if head.is_none() {
        0
    } else if held.layer_op || held.freeze_op {
        1
    } else if held.check_op || held.composition || held.sealing {
        2
    } else if held.jobs || held.copying {
        3
    } else if held.building || held.reaping {
        4
    } else {
        // Ready to start: the next step of the orders takes it.
        0
    }
}

/// The longest body of a result that waits for its TAKE (the record of a CHECK holds a path).
pub const BODY_MAX: usize = 600;

/// The bytes of a READY record, or the code of the refusal.
pub type Body = Result<([u8; BODY_MAX], usize), u32>;

/// A record as a result that waits; INVALID when it is longer than `BODY_MAX`.
pub fn body_of(bytes: &[u8]) -> Body {
    let mut out = [0; BODY_MAX];
    if bytes.len() > out.len() {
        return Err(l::INVALID);
    }
    out[..bytes.len()].copy_from_slice(bytes);
    Ok((out, bytes.len()))
}

/// The result of a long operation that has ended, kept until its client takes it (TAKE or CANCEL)
/// or goes. The operation itself is over: it holds no lock and no turn, so an order of another
/// session starts at once, and a client that never takes its result holds up no order. Each result
/// holds a key of the service's table of long operations, which has `JOBS_MAX` places, as many as
/// this table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finished {
    pub label: u64,
    pub key: u64,
    pub result: Body,
}

pub struct Results {
    items: [Option<Finished>; l::JOBS_MAX as usize],
}

impl Default for Results {
    fn default() -> Self {
        Self::new()
    }
}

impl Results {
    pub const fn new() -> Results {
        Results {
            items: [None; l::JOBS_MAX as usize],
        }
    }

    /// Keeps a result; false when the table is full.
    pub fn put(&mut self, label: u64, key: u64, result: Body) -> bool {
        match self.items.iter_mut().find(|x| x.is_none()) {
            Some(slot) => {
                *slot = Some(Finished { label, key, result });
                true
            }
            None => false,
        }
    }

    /// Keeps a result whose record `write` makes in place (it returns the length): the body is
    /// written into the slot, with no copy of the 600 bytes on the way (a step that holds the copy of
    /// the composition counts them). False when the table is full.
    pub fn put_with(
        &mut self,
        label: u64,
        key: u64,
        write: impl FnOnce(&mut [u8; BODY_MAX]) -> Result<usize, u32>,
    ) -> bool {
        let Some(slot) = self.items.iter_mut().find(|x| x.is_none()) else {
            return false;
        };
        let f = slot.insert(Finished {
            label,
            key,
            result: Ok(([0; BODY_MAX], 0)),
        });
        if let Ok((buf, n)) = &mut f.result {
            match write(buf) {
                Ok(len) => *n = len,
                Err(code) => f.result = Err(code),
            }
        }
        true
    }

    /// Takes the result of the operation `key` of the session `label` out.
    pub fn take(&mut self, label: u64, key: u64) -> Option<Finished> {
        self.items
            .iter_mut()
            .find(|x| x.is_some_and(|f| f.label == label && f.key == key))
            .and_then(Option::take)
    }

    /// Drops the results of a session that went.
    pub fn drop_label(&mut self, label: u64) {
        for slot in self.items.iter_mut() {
            if slot.is_some_and(|f| f.label == label) {
                *slot = None;
            }
        }
    }

    pub fn len(&self) -> usize {
        self.items.iter().flatten().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rollback(n: u32) -> Order {
        Order::Rollback(l::Selector::Number(n))
    }

    /// Three orders of one session that takes no result: the third gets no key, and the places
    /// that stay serve another session.
    #[test]
    fn a_session_with_two_keys_gets_no_third_one_and_another_session_does() {
        let mut held = [0usize; 2];
        let mut next = 0;
        let mut give = |session: usize| {
            let key = new_key(held[session], || {
                next += 1;
                Some(next)
            });
            held[session] += usize::from(key.is_ok());
            key
        };
        assert_eq!([give(0), give(0), give(0)], [Ok(1), Ok(2), Err(l::BUSY)]);
        assert_eq!(give(1), Ok(3));
        // A full table is BUSY as well.
        assert_eq!(new_key(0, || None), Err(l::BUSY));
        const { assert!(HELD_MAX * QUEUE_MAX <= l::JOBS_MAX as usize) };
    }

    #[test]
    fn orders_start_in_the_order_they_came() {
        let mut q = Queue::new();
        assert!(q.is_empty());
        for label in 1..=4 {
            assert_eq!(
                q.push(label, label * 10, 31, rollback(label as u32)),
                Ok(())
            );
        }
        assert_eq!(q.len(), QUEUE_MAX);
        for label in 1..=4 {
            let w = q.pop().expect("an order");
            assert_eq!((w.label, w.key), (label, label * 10));
        }
        assert!(q.is_empty());
        assert_eq!(q.pop(), None);
    }

    #[test]
    fn an_order_keeps_the_level_of_its_request_until_it_starts() {
        let mut q = Queue::new();
        q.push(1, 1, 27, rollback(1)).unwrap();
        q.push(2, 2, 31, rollback(2)).unwrap();
        assert_eq!(q.front().map(|w| w.level), Some(27));
        assert_eq!(q.pop().map(|w| w.level), Some(27));
        assert_eq!(q.pop().map(|w| w.level), Some(31));
    }

    #[test]
    fn a_second_order_of_a_session_and_a_full_queue_are_refused() {
        let mut q = Queue::new();
        assert_eq!(q.push(1, 1, 31, rollback(1)), Ok(()));
        assert_eq!(q.push(1, 2, 31, Order::freeze(b"x")), Err(Refused::Session));
        for label in 2..=4 {
            assert_eq!(q.push(label, 1, 31, rollback(1)), Ok(()));
        }
        assert_eq!(q.push(5, 1, 31, rollback(1)), Err(Refused::Full));
        // The refusals changed nothing.
        assert_eq!(q.len(), QUEUE_MAX);
        assert_eq!(q.front().map(|w| w.label), Some(1));
    }

    #[test]
    fn a_cancel_takes_one_order_out_and_the_rest_keep_their_turns() {
        let mut q = Queue::new();
        for label in 1..=3 {
            q.push(label, label, 31, rollback(1)).unwrap();
        }
        assert!(!q.cancel(2, 99), "another key");
        assert!(!q.cancel(9, 9), "another session");
        assert!(q.cancel(2, 2));
        assert!(!q.cancel(2, 2), "gone already");
        assert_eq!(q.pop().map(|w| w.label), Some(1));
        assert_eq!(q.pop().map(|w| w.label), Some(3));
        assert!(q.is_empty());
    }

    #[test]
    fn a_session_that_goes_takes_its_order_with_it() {
        let mut q = Queue::new();
        q.push(1, 1, 31, rollback(1)).unwrap();
        q.push(2, 2, 31, rollback(2)).unwrap();
        assert!(q.drop_label(1));
        assert!(!q.drop_label(1));
        assert_eq!(q.front().map(|w| w.label), Some(2));
        // The place is free for the session again.
        assert_eq!(q.push(1, 3, 31, rollback(3)), Ok(()));
    }

    #[test]
    fn a_note_longer_than_the_limit_is_cut_and_a_short_one_kept() {
        let long = [b'a'; l::NOTE_MAX + 10];
        let Order::Freeze { note, len } = Order::freeze(&long) else {
            panic!("a freeze");
        };
        assert_eq!(usize::from(len), l::NOTE_MAX);
        assert!(note.iter().all(|&b| b == b'a'));
        let Order::Freeze { note, len } = Order::freeze(b"hello") else {
            panic!("a freeze");
        };
        assert_eq!(&note[..usize::from(len)], b"hello");
    }

    /// The order of a session B starts (and ends) while the result of the order of a session A,
    /// which finished before it, waits for a TAKE that never comes: the result sits in `Results`
    /// and holds no turn.
    #[test]
    fn a_result_nobody_takes_holds_no_turn() {
        let mut q = Queue::new();
        let mut done = Results::new();
        // A's order started first and ended: its result is kept for A.
        assert!(done.put(1, 10, body_of(b"froze")));
        // B's order waits behind nothing: the queue is empty of A, so B is first.
        q.push(2, 20, 31, rollback(7)).unwrap();
        assert_eq!(q.front().map(|w| w.label), Some(2));
        let b = q.pop().unwrap();
        assert!(done.put(b.label, b.key, body_of(b"rolled")));
        // B takes its result while A's still waits; A takes it later, once.
        let got = done.take(2, 20).unwrap();
        assert_eq!(got.result, body_of(b"rolled"));
        assert_eq!(done.len(), 1);
        assert_eq!(done.take(1, 99), None);
        assert_eq!(done.take(1, 10).unwrap().result, body_of(b"froze"));
        assert_eq!(done.take(1, 10), None);
    }

    #[test]
    fn the_results_of_a_session_that_goes_are_dropped_and_the_table_is_bounded() {
        let mut done = Results::new();
        for key in 0..u64::from(l::JOBS_MAX) {
            assert!(done.put(1 + key % 2, key, Err(l::IO)));
        }
        assert!(!done.put(3, 99, Err(l::IO)), "full");
        done.drop_label(1);
        assert_eq!(done.len(), l::JOBS_MAX as usize / 2);
        assert!(done.put(3, 99, Err(l::IO)));
        assert_eq!(body_of(&[0; BODY_MAX + 1]), Err(l::INVALID));
    }

    fn rollback_head() -> Order {
        Order::Rollback(l::Selector::Number(3))
    }

    fn jobs_only() -> Held {
        Held {
            jobs: true,
            ..Held::default()
        }
    }

    #[test]
    fn the_queue_and_the_record_of_status_agree_on_its_size() {
        assert_eq!(QUEUE_MAX, usize::from(l::ORDERS_MAX));
    }

    #[test]
    fn a_rollback_or_a_remove_held_up_by_jobs_alone_quiesces() {
        assert!(quiescing(Some(&rollback_head()), &jobs_only()));
        assert!(quiescing(
            Some(&Order::Remove(l::Selector::Number(3))),
            &jobs_only()
        ));
        assert_eq!(waits(Some(&rollback_head()), &jobs_only()), 3);
    }

    #[test]
    fn a_freeze_held_up_by_writers_quiesces() {
        // Writes that go on leave a job in flight at every look: the freeze starts only once no new
        // job is taken.
        let freeze = Order::freeze(b"x");
        assert!(quiescing(Some(&freeze), &jobs_only()));
        let behind = Held {
            sealing: true,
            ..jobs_only()
        };
        assert!(!quiescing(Some(&freeze), &behind));
    }

    #[test]
    fn a_freeze_holds_no_copy_up_and_no_job_beside_one() {
        let freeze = Order::freeze(b"x");
        let copying = Held {
            copying: true,
            ..jobs_only()
        };
        assert!(!holds_copies(Some(&freeze), &copying));
        assert!(!holds_copies(Some(&freeze), &jobs_only()));
        assert!(!quiescing(Some(&freeze), &copying));
    }

    fn waiting(label: u64, key: u64, order: Order) -> Waiting {
        Waiting {
            label,
            key,
            level: 31,
            order,
        }
    }

    #[test]
    fn a_freeze_that_waits_ten_seconds_for_copies_is_given_up() {
        let freeze = waiting(1, 1, Order::freeze(b"x"));
        let copying = Held {
            copying: true,
            ..Held::default()
        };
        let mut p = Patience::new();
        assert!(!p.spent(&freeze, &copying, 100));
        assert!(!p.spent(&freeze, &jobs_only(), 100 + FREEZE_WAIT_MS));
        assert!(p.spent(&freeze, &copying, 101 + FREEZE_WAIT_MS));
        // Another order of the queue counts for itself.
        let next = waiting(2, 1, Order::freeze(b"y"));
        assert!(!p.spent(&next, &copying, 102 + FREEZE_WAIT_MS));
    }

    #[test]
    fn another_cause_starts_the_count_of_a_freeze_anew() {
        let freeze = waiting(1, 1, Order::freeze(b"x"));
        let copying = Held {
            copying: true,
            ..Held::default()
        };
        for other in [
            Held {
                sealing: true,
                ..copying
            },
            Held {
                check_op: true,
                ..copying
            },
            Held {
                composition: true,
                ..copying
            },
            Held {
                building: true,
                ..copying
            },
        ] {
            let mut p = Patience::new();
            assert!(!p.spent(&freeze, &copying, 0));
            assert!(!p.spent(&freeze, &other, 2 * FREEZE_WAIT_MS), "{other:?}");
            assert!(!p.spent(&freeze, &copying, 3 * FREEZE_WAIT_MS), "{other:?}");
        }
        // A ROLLBACK holds the copies and waits for them as long as they take.
        let rollback = waiting(1, 2, rollback_head());
        let mut p = Patience::new();
        assert!(!p.spent(&rollback, &copying, 0));
        assert!(!p.spent(&rollback, &copying, 3 * FREEZE_WAIT_MS));
    }

    #[test]
    fn the_hold_stays_when_the_jobs_have_drained() {
        // The last job ended: the order has not started yet, and no job is admitted before it does.
        assert!(quiescing(Some(&rollback_head()), &Held::default()));
        assert!(quiescing(
            Some(&Order::Remove(l::Selector::Number(3))),
            &Held::default()
        ));
        // It ends when the order starts (`layer_op` or `freeze_op` set), when a SQUASH comes, and
        // when the queue is empty (cancelled, session gone, refused).
        let started = Held {
            layer_op: true,
            ..Held::default()
        };
        assert!(!quiescing(Some(&rollback_head()), &started));
        let frozen = Held {
            freeze_op: true,
            ..Held::default()
        };
        assert!(!quiescing(Some(&Order::freeze(b"x")), &frozen));
        assert!(!quiescing(None, &Held::default()));
    }

    #[test]
    fn a_copy_in_work_stops_new_copies_and_not_the_jobs_until_it_ends() {
        let head = rollback_head();
        let copying = Held {
            copying: true,
            jobs: true,
            ..Held::default()
        };
        assert!(holds_copies(Some(&head), &copying));
        assert!(!quiescing(Some(&head), &copying));
        // The last copy ended: the full hold starts.
        assert!(quiescing(
            Some(&head),
            &Held {
                jobs: true,
                ..Held::default()
            }
        ));
        // Behind another order nothing is held, a copy or not.
        assert!(!holds_copies(
            Some(&head),
            &Held {
                layer_op: true,
                ..copying
            }
        ));
        assert!(!holds_copies(Some(&Order::freeze(b"x")), &copying));
        assert_eq!(waits(Some(&head), &copying), 3);
    }

    #[test]
    fn nothing_quiesces_behind_anything_else() {
        let head = rollback_head();
        assert!(!quiescing(None, &jobs_only()));
        // An empty queue and a SQUASH at the head hold nothing.
        assert!(!quiescing(
            Some(&Order::Squash(
                l::Selector::Number(1),
                l::Selector::Number(2)
            )),
            &jobs_only()
        ));
        let others = [
            Held {
                layer_op: true,
                ..jobs_only()
            },
            Held {
                freeze_op: true,
                ..jobs_only()
            },
            Held {
                check_op: true,
                ..jobs_only()
            },
            Held {
                composition: true,
                ..jobs_only()
            },
            Held {
                sealing: true,
                ..jobs_only()
            },
            Held {
                reaping: true,
                ..jobs_only()
            },
            Held {
                building: true,
                ..jobs_only()
            },
        ];
        for held in others {
            assert!(!quiescing(Some(&head), &held), "{held:?}");
        }
    }

    #[test]
    fn status_names_what_the_head_waits_for() {
        let head = rollback_head();
        assert_eq!(waits(None, &jobs_only()), 0);
        assert_eq!(
            waits(
                Some(&head),
                &Held {
                    freeze_op: true,
                    jobs: true,
                    ..Held::default()
                }
            ),
            1
        );
        assert_eq!(
            waits(
                Some(&head),
                &Held {
                    sealing: true,
                    jobs: true,
                    ..Held::default()
                }
            ),
            2
        );
        assert_eq!(
            waits(
                Some(&head),
                &Held {
                    copying: true,
                    ..Held::default()
                }
            ),
            3
        );
        assert_eq!(
            waits(
                Some(&head),
                &Held {
                    building: true,
                    ..Held::default()
                }
            ),
            4
        );
    }

    #[test]
    fn an_order_behind_the_services_own_check_holds_no_jobs() {
        // A rollback at the head with nothing but a check in work: the check of the service has no
        // session (`check_op` of the loop is false), and `check_held` counts it all the same.
        let rollback = Order::Rollback(proto_layer::Selector::Number(0));
        let held = Held {
            check_op: check_held(Some(&rollback), false, true),
            ..Held::default()
        };
        assert!(!holds_copies(Some(&rollback), &held));
        assert!(!quiescing(Some(&rollback), &held));
        // Behind a check of a session as well.
        let held = Held {
            check_op: check_held(Some(&rollback), true, true),
            ..Held::default()
        };
        assert!(!quiescing(Some(&rollback), &held));
        // With no check in work the jobs alone are in the way and are held out, as in #853.
        let jobs = Held {
            check_op: check_held(Some(&rollback), false, false),
            jobs: true,
            ..Held::default()
        };
        assert!(quiescing(Some(&rollback), &jobs));
    }
}
