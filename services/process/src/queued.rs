// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The occurrences of signals queued behind the one on a process's page
//! (sigqueue and the real-time signals): a page holds one occurrence of a
//! signal with its information, and the rest wait here, in the order they
//! came, in a pool shared by all records. When a thread takes the occurrence
//! off the page it asks for the next (`SIGNAL_NEXT`), and the service puts
//! it on the page.
//!
//! SIGQUEUE_MAX is counted at the sender (XSH sigqueue): the occurrences a
//! process sent that wait still, queued here or on the page of a receiver.
//! Those queued here are a count (`Sent::queued`); those on pages are a list
//! of at most SIGQUEUE_MAX places (`Waiting`) that `outstanding` checks against
//! the pages, since the service does not see a thread take an occurrence off
//! a page. The pool is the limit of the system: its end is EAGAIN as well.
//! The occurrences of kill that wait for one receiver stay at
//! SIGQUEUE_MAX - 1.
//!
//! An occurrence a thread held and gives back goes to the head of the queue
//! (`push_front`): it is older than those queued. A receiver has at most
//! RETURNED_MAX of these queued, and RETURNS places of the pool are for such
//! occurrences alone. The service takes the receiver's word for what it gives
//! back, so no sender counts it: its serial number is 0, which no sigqueue has.

use crate::signals::Info;
use proto_process::{RECORDS, SIGQUEUE_MAX};

/// Occurrences of senders the pool holds in all.
pub const POOL: usize = 512;
/// Places of the pool over those, for occurrences that come back from a thread alone
/// (`push_front`).
pub const RETURNS: usize = 64;
/// The most returned occurrences that wait in the queue of one receiver.
pub const RETURNED_MAX: usize = 32;
const PLACES: usize = POOL + RETURNS;
const NONE: u16 = u16::MAX;

#[derive(Clone, Copy)]
struct Entry {
    signal: u8,
    /// It came back from a thread (`push_front`).
    returned: bool,
    info: Info,
    next: u16,
}

const BLANK: Entry = Entry {
    signal: 0,
    returned: false,
    info: Info {
        code: 0,
        pid: 0,
        uid: 0,
        status: 0,
        value: 0,
    },
    next: NONE,
};

/// An occurrence of sigqueue on the page of a receiver: where it is and its
/// serial number (the `status` of its information on the page, which nothing
/// else uses for a sigqueue), by which the page says whether it is still
/// the one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waiting {
    pub receiver: u8,
    pub signal: u8,
    pub serial: u32,
}

/// What the table keeps of a `Waiting`: the low 16 bits of the serial number
/// (4 bytes in place of 8). The serial numbers come one by one, so the whole
/// number of an occurrence is the one with these low bits that lies at most
/// 65 535 behind the newest (`Queued::newest`); an occurrence older than that
/// is no longer found on its page (`outstanding` forgets it, which gives its
/// sender one place more, and only after 65 536 occurrences of sigqueue came
/// after it).
#[derive(Clone, Copy)]
struct Held {
    receiver: u8,
    signal: u8,
    low: u16,
}

const NO_HELD: Held = Held {
    receiver: 0,
    signal: 0,
    low: 0,
};

/// What the process with `pid` (the sender) has waiting.
#[derive(Clone, Copy)]
struct Sent {
    pid: u32,
    /// Occurrences queued in the pool.
    queued: u16,
    held: u8,
    list: [Held; SIGQUEUE_MAX],
}

const NO_SENT: Sent = Sent {
    pid: 0,
    queued: 0,
    held: 0,
    list: [NO_HELD; SIGQUEUE_MAX],
};

/// Whether the sender of the occurrence counts it: a sigqueue or the notice of an aio request that has its serial
/// number.
fn counted(info: Info) -> bool {
    proto_process::by_queue(info.code) && info.status != 0
}

pub struct Queued {
    entries: [Entry; PLACES],
    /// How many entries are in the lists.
    used: u16,
    /// The first free entry; the free ones are linked by `next`.
    free: u16,
    /// The first and the last occurrence of each record, and how many.
    head: [u16; RECORDS],
    tail: [u16; RECORDS],
    count: [u16; RECORDS],
    /// How many of those did not come by sigqueue (they have a limit of
    /// their own at a receiver).
    others: [u16; RECORDS],
    /// How many of those queued came back from a thread.
    returned: [u8; RECORDS],
    /// What each process sent (index: the record, `pid % RECORDS`).
    sent: [Sent; RECORDS],
    /// The newest serial number `hold` was given (see `Held`).
    newest: u32,
    /// The mark (id of a timer with its generation) of the timer whose
    /// occurrence waits in the pool, by the place of the timer; 0 for none.
    timer_mark: [u32; 256],
}

impl Default for Queued {
    fn default() -> Self {
        Self::new()
    }
}

impl Queued {
    /// What `new` makes, in place in zeroed memory (the service's `.bss`).
    ///
    /// # Safety
    /// `at` is valid for writes, exclusive and zeroed.
    #[cfg(target_os = "none")]
    pub unsafe fn initialize_at(at: *mut Self) {
        use core::ptr::addr_of_mut;
        // SAFETY: each field is in bounds and written once; `free` and
        // `count` are zero in `new`.
        unsafe {
            let entries = addr_of_mut!((*at).entries).cast::<Entry>();
            for i in 0..PLACES {
                let next = if i + 1 < PLACES { (i + 1) as u16 } else { NONE };
                entries.add(i).write(Entry { next, ..BLANK });
            }
            rt::bss::fill(addr_of_mut!((*at).head), NONE);
            rt::bss::fill(addr_of_mut!((*at).tail), NONE);
        }
    }

    pub const fn new() -> Self {
        let mut entries = [BLANK; PLACES];
        let mut i = 0;
        while i < PLACES {
            entries[i].next = if i + 1 < PLACES { (i + 1) as u16 } else { NONE };
            i += 1;
        }
        Self {
            entries,
            free: 0,
            used: 0,
            head: [NONE; RECORDS],
            tail: [NONE; RECORDS],
            count: [0; RECORDS],
            others: [0; RECORDS],
            returned: [0; RECORDS],
            sent: [NO_SENT; RECORDS],
            newest: 0,
            timer_mark: [0; 256],
        }
    }

    /// How many occurrences wait for the record.
    pub fn len(&self, record: usize) -> usize {
        usize::from(self.count[record])
    }

    /// Queues the occurrence behind the others of the record; false when the
    /// pool is empty, or the occurrence is not one of sigqueue and the record
    /// holds SIGQUEUE_MAX - 1 of those (a sigqueue is limited at its
    /// sender).
    pub fn push(&mut self, record: usize, signal: u8, info: Info) -> bool {
        let by_sigqueue = proto_process::by_queue(info.code);
        if usize::from(self.used) >= POOL
            || (!by_sigqueue && usize::from(self.others[record]) >= SIGQUEUE_MAX - 1)
        {
            return false;
        }
        let at = self.fill(record, signal, info, false, NONE);
        match self.tail[record] {
            NONE => self.head[record] = at,
            last => self.entries[usize::from(last)].next = at,
        }
        self.tail[record] = at;
        if counted(info) {
            self.sent_of(info.pid).queued += 1;
        }
        true
    }

    /// Queues an occurrence that a thread gave back ahead of the others of the record; false
    /// when the record has RETURNED_MAX of those queued, or every place of the pool is taken,
    /// those for returns too. No sender counts it.
    pub fn push_front(&mut self, record: usize, signal: u8, mut info: Info) -> bool {
        let full = usize::from(self.returned[record]) >= RETURNED_MAX
            && !cfg!(feature = "break-returns-unlimited");
        if self.free == NONE || full {
            return false;
        }
        if proto_process::by_queue(info.code) {
            info.status = 0;
        }
        let head = self.head[record];
        let at = self.fill(record, signal, info, true, head);
        self.head[record] = at;
        if head == NONE {
            self.tail[record] = at;
        }
        true
    }

    /// Takes a free place for the occurrence, whose successor in the list is `next`, and counts
    /// it at the receiver. A free place is there.
    fn fill(&mut self, record: usize, signal: u8, info: Info, returned: bool, next: u16) -> u16 {
        let at = self.free;
        self.free = self.entries[usize::from(at)].next;
        self.entries[usize::from(at)] = Entry {
            signal,
            returned,
            info,
            next,
        };
        self.used += 1;
        self.returned[record] += u8::from(returned);
        self.count[record] += 1;
        if !proto_process::by_queue(info.code) {
            self.others[record] += 1;
        }
        // Mark 0 is no timer's: its place would be that of a timer.
        if info.code == proto_process::SI_TIMER && info.status != 0 {
            self.timer_mark[(info.status as u32 & 0xFF) as usize] = info.status as u32;
        }
        at
    }

    /// Whether the occurrence of the timer with `mark` waits in the pool.
    pub fn timer_queued(&self, mark: u32) -> bool {
        mark != 0 && self.timer_mark[(mark & 0xFF) as usize] == mark
    }

    /// The row of the sender `pid`, new when the record has another process.
    fn sent_of(&mut self, pid: u32) -> &mut Sent {
        let row = &mut self.sent[(pid % RECORDS as u32) as usize];
        if row.pid != pid {
            *row = Sent { pid, ..NO_SENT };
        }
        row
    }

    /// How many occurrences of sigqueue the process `pid` has waiting: those
    /// queued, and those on pages that `alive` still finds there. The
    /// occurrences `alive` does not find are forgotten. O(SIGQUEUE_MAX).
    pub fn outstanding(&mut self, pid: u32, alive: impl Fn(Waiting) -> bool) -> usize {
        let newest = self.newest;
        let row = self.sent_of(pid);
        let list = row.list;
        let mut kept = 0;
        for held in &list[..usize::from(row.held)] {
            let behind = newest.wrapping_sub(u32::from(held.low)) & 0xFFFF;
            let whole = Waiting {
                receiver: held.receiver,
                signal: held.signal,
                serial: newest.wrapping_sub(behind),
            };
            if alive(whole) {
                row.list[kept] = *held;
                kept += 1;
            }
        }
        row.held = kept as u8;
        usize::from(row.queued) + kept
    }

    /// The occurrence `held` of the process `pid` is on a page. Room is
    /// there when `outstanding` said the process had a place; a list that is
    /// full of dead places is swept by `alive` first.
    pub fn hold(&mut self, pid: u32, held: Waiting, alive: impl Fn(Waiting) -> bool) {
        // The serial numbers come in order: this one is the newest unless it
        // is one that wrapped behind.
        if held.serial.wrapping_sub(self.newest) as i32 > 0 {
            self.newest = held.serial;
        }
        if usize::from(self.sent_of(pid).held) >= SIGQUEUE_MAX {
            self.outstanding(pid, alive);
        }
        let row = self.sent_of(pid);
        if usize::from(row.held) < SIGQUEUE_MAX {
            row.list[usize::from(row.held)] = Held {
                receiver: held.receiver,
                signal: held.signal,
                low: held.serial as u16,
            };
            row.held += 1;
        }
    }

    /// Takes the oldest occurrence of `signal` of the record.
    pub fn take(&mut self, record: usize, signal: u8) -> Option<Info> {
        let (mut before, mut at) = (NONE, self.head[record]);
        while at != NONE {
            let entry = self.entries[usize::from(at)];
            if entry.signal == signal {
                self.unlink(record, before, at);
                return Some(entry.info);
            }
            (before, at) = (at, entry.next);
        }
        None
    }

    /// Drops every occurrence of `signal` of the record.
    pub fn drop_signal(&mut self, record: usize, signal: u8) {
        while self.take(record, signal).is_some() {}
    }

    /// Drops everything the record has queued.
    pub fn clear(&mut self, record: usize) {
        while self.head[record] != NONE {
            let at = self.head[record];
            self.unlink(record, NONE, at);
        }
    }

    /// The signals the record has queued, bit n - 1 for signal n.
    pub fn signals(&self, record: usize) -> u64 {
        let (mut set, mut at) = (0, self.head[record]);
        while at != NONE {
            let entry = &self.entries[usize::from(at)];
            set |= 1 << (entry.signal - 1);
            at = entry.next;
        }
        set
    }

    fn unlink(&mut self, record: usize, before: u16, at: u16) {
        let next = self.entries[usize::from(at)].next;
        match before {
            NONE => self.head[record] = next,
            b => self.entries[usize::from(b)].next = next,
        }
        if self.tail[record] == at {
            self.tail[record] = before;
        }
        let info = self.entries[usize::from(at)].info;
        self.returned[record] -= u8::from(self.entries[usize::from(at)].returned);
        if counted(info) {
            // Only a sender that is still the process of its record counts.
            let row = &mut self.sent[(info.pid % RECORDS as u32) as usize];
            if row.pid == info.pid {
                row.queued = row.queued.saturating_sub(1);
            }
        } else if !proto_process::by_queue(info.code) {
            self.others[record] -= 1;
        }
        if info.code == proto_process::SI_TIMER && info.status != 0 {
            let slot = &mut self.timer_mark[(info.status as u32 & 0xFF) as usize];
            if *slot == info.status as u32 {
                *slot = 0;
            }
        }
        self.entries[usize::from(at)].next = self.free;
        self.free = at;
        self.used -= 1;
        self.count[record] -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(value: u64) -> Info {
        Info {
            code: proto_process::SI_QUEUE,
            pid: 7,
            uid: 0,
            // A sigqueue has its serial number.
            status: 1,
            value,
        }
    }

    #[test]
    fn a_returned_notice_of_aio_is_counted_at_no_sender() {
        let mut q = Queued::new();
        let notice = Info {
            code: proto_process::SI_ASYNCIO,
            ..info(1)
        };
        assert!(q.push_front(3, 40, notice));
        assert_eq!(q.outstanding(7, |_| false), 0);
        assert_eq!(
            q.take(3, 40).map(|i| (i.code, i.value)),
            Some((proto_process::SI_ASYNCIO, 1))
        );
    }

    #[test]
    fn a_returned_occurrence_goes_ahead_of_those_queued() {
        let mut q = Queued::new();
        assert!(q.push(3, 40, info(1)));
        assert!(q.push_front(3, 40, info(2)));
        assert!(q.push_front(4, 40, info(3)));
        assert_eq!(q.take(3, 40).map(|i| i.value), Some(2));
        assert_eq!(q.take(3, 40).map(|i| i.value), Some(1));
        assert_eq!(q.take(4, 40).map(|i| i.value), Some(3));
        // The head of an empty list is its tail too.
        assert!(q.push_front(3, 40, info(4)));
        assert!(q.push(3, 40, info(5)));
        assert_eq!(q.take(3, 40).map(|i| i.value), Some(4));
        assert_eq!(q.take(3, 40).map(|i| i.value), Some(5));
        assert_eq!(q.len(3), 0);
    }

    #[test]
    fn a_full_pool_has_places_for_returns_alone() {
        let mut q = Queued::new();
        for i in 0..POOL {
            assert!(q.push(i % 8, 40, info(0)));
        }
        assert!(!q.push(9, 40, info(0)));
        for record in 9..11 {
            for _ in 0..RETURNS / 2 {
                assert!(q.push_front(record, 40, info(0)));
            }
        }
        assert!(!q.push_front(11, 40, info(0)));
        q.clear(9);
        assert!(q.push_front(11, 40, info(0)));
    }

    #[test]
    fn a_receiver_has_a_limit_of_returned_occurrences() {
        let mut q = Queued::new();
        for _ in 0..RETURNED_MAX {
            assert!(q.push_front(3, 40, info(0)));
        }
        assert!(!q.push_front(3, 40, info(0)));
        // Another receiver and the senders go on.
        assert!(q.push_front(4, 40, info(0)));
        assert!(q.push(3, 40, info(0)));
        assert!(q.take(3, 40).is_some());
        assert!(q.push_front(3, 40, info(0)));
        q.clear(3);
        assert!(q.push_front(3, 40, info(0)));
    }

    #[test]
    fn a_returned_occurrence_charges_no_sender() {
        let mut q = Queued::new();
        let mut sent = info(0);
        sent.status = 5;
        assert!(q.push(3, 40, sent));
        assert!(q.push_front(3, 40, sent));
        assert_eq!(q.outstanding(7, |_| false), 1);
        assert_eq!(q.take(3, 40).map(|i| i.status), Some(0));
        assert_eq!(q.outstanding(7, |_| false), 1);
        assert_eq!(q.take(3, 40).map(|i| i.status), Some(5));
        assert_eq!(q.outstanding(7, |_| false), 0);
    }

    #[test]
    fn mark_0_leaves_the_mark_of_the_timer_in_place_0() {
        let mut q = Queued::new();
        let mut timer = info(0);
        timer.code = proto_process::SI_TIMER;
        timer.status = 0x100;
        assert!(q.push(3, 40, timer));
        timer.status = 0;
        assert!(q.push_front(3, 40, timer));
        assert!(q.timer_queued(0x100));
        q.take(3, 40);
        assert!(q.timer_queued(0x100));
    }

    #[test]
    fn more_than_255_occurrences_of_kill_and_returns_are_counted() {
        let mut q = Queued::new();
        let mut kill = info(0);
        kill.code = proto_process::SI_USER;
        for i in 0..POOL {
            assert!(q.push(3, 40, info(i as u64)));
        }
        assert_eq!(q.len(3), POOL);
        q.clear(3);
        for _ in 0..SIGQUEUE_MAX - 1 {
            assert!(q.push(3, 40, kill));
        }
        for _ in 0..RETURNED_MAX {
            assert!(q.push_front(3, 40, kill));
        }
        assert!(!q.push(3, 40, kill));
        assert_eq!(q.len(3), SIGQUEUE_MAX - 1 + RETURNED_MAX);
    }

    #[test]
    fn occurrences_leave_in_the_order_they_came_for_each_signal() {
        let mut q = Queued::new();
        assert!(q.push(3, 40, info(1)));
        assert!(q.push(3, 41, info(2)));
        assert!(q.push(3, 40, info(3)));
        assert_eq!(q.len(3), 3);
        assert_eq!(q.signals(3), 1 << 39 | 1 << 40);
        assert_eq!(q.take(3, 40).map(|i| i.value), Some(1));
        assert_eq!(q.take(3, 40).map(|i| i.value), Some(3));
        assert_eq!(q.take(3, 40).map(|i| i.value), None);
        assert_eq!(q.signals(3), 1 << 40);
        assert_eq!(q.take(3, 41).map(|i| i.value), Some(2));
        assert_eq!(q.len(3), 0);
    }

    fn kill_info(value: u64) -> Info {
        Info {
            code: proto_process::SI_USER,
            ..info(value)
        }
    }

    #[test]
    fn a_receiver_holds_one_less_than_the_limit_of_kills_and_the_pool_is_shared() {
        let mut q = Queued::new();
        for i in 0..SIGQUEUE_MAX - 1 {
            assert!(q.push(1, 35, kill_info(i as u64)));
        }
        assert!(!q.push(1, 35, kill_info(99)));
        // The limit of sigqueue is the sender's: the receiver takes more.
        assert!(q.push(1, 35, info(1)));
        q.clear(1);
        assert_eq!(q.len(1), 0);
        let mut taken = 0;
        'fill: for record in 0..RECORDS {
            for _ in 0..2 * SIGQUEUE_MAX {
                if !q.push(record, 36, info(0)) {
                    break 'fill;
                }
                taken += 1;
            }
        }
        assert_eq!(taken, POOL);
        q.clear(0);
        assert!(q.push(RECORDS - 1, 36, info(0)));
    }

    fn from(pid: u32, value: u64) -> Info {
        Info { pid, ..info(value) }
    }

    #[test]
    fn what_a_sender_has_waiting_is_the_queued_and_the_held_that_are_still_there() {
        let mut q = Queued::new();
        let held = |n: u32| Waiting {
            receiver: n as u8,
            signal: 40,
            serial: n,
        };
        assert_eq!(q.outstanding(7, |_| false), 0);
        for n in 0..3u64 {
            assert!(q.push(5, 40, from(7, n)));
        }
        for n in 1..=4 {
            q.hold(7, held(n), |_| true);
        }
        assert_eq!(q.outstanding(7, |_| true), 7);
        // The receivers took the ones with an even serial.
        assert_eq!(q.outstanding(7, |h| h.serial % 2 == 1), 5);
        assert_eq!(q.outstanding(7, |_| true), 5, "what was forgotten stays so");
        // An occurrence that leaves the queue is no longer counted there.
        assert_eq!(q.take(5, 40).map(|i| i.value), Some(0));
        assert_eq!(q.outstanding(7, |_| true), 4);
        q.clear(5);
        assert_eq!(q.outstanding(7, |_| true), 2);
        // Other senders have counts of their own.
        assert_eq!(q.outstanding(8, |_| true), 0);
    }

    #[test]
    fn the_limit_is_the_senders_and_a_new_process_of_a_record_starts_clean() {
        let mut q = Queued::new();
        // Two senders put SIGQUEUE_MAX each at one receiver.
        for n in 0..SIGQUEUE_MAX as u64 {
            assert!(q.push(1, 35, from(7, n)));
            assert!(q.push(1, 35, from(9, n)));
        }
        assert_eq!(q.outstanding(7, |_| true), SIGQUEUE_MAX);
        assert_eq!(q.outstanding(9, |_| true), SIGQUEUE_MAX);
        // The process 7 ended and its record has the pid 7 + RECORDS: it has
        // nothing waiting, and the queued occurrences of the old one do not
        // lower its count when they go.
        let reused = 7 + RECORDS as u32;
        assert_eq!(q.outstanding(reused, |_| true), 0);
        assert!(q.push(2, 35, from(reused, 1)));
        q.clear(1);
        assert_eq!(q.outstanding(reused, |_| true), 1);
        assert_eq!(q.outstanding(9, |_| true), 0);
    }

    #[test]
    fn a_list_full_of_dead_places_is_swept_to_take_a_new_one() {
        let mut q = Queued::new();
        let held = |n: u32| Waiting {
            receiver: 1,
            signal: 40,
            serial: n,
        };
        for n in 0..SIGQUEUE_MAX as u32 {
            q.hold(7, held(n), |_| true);
        }
        assert_eq!(q.outstanding(7, |_| true), SIGQUEUE_MAX);
        q.hold(7, held(99), |h| h.serial >= 30);
        assert_eq!(q.outstanding(7, |_| true), 3);
    }

    #[test]
    fn the_table_of_senders_is_half_of_what_whole_serial_numbers_take() {
        // A held place is 4 bytes (receiver, signal, 16 bits of the serial).
        assert_eq!(core::mem::size_of::<Held>(), 4);
        assert_eq!(core::mem::size_of::<Sent>(), 8 + 4 * SIGQUEUE_MAX);
        assert!(core::mem::size_of::<[Sent; RECORDS]>() <= 40 * 1024);
    }

    #[test]
    fn serial_numbers_that_pass_65535_are_still_told_apart() {
        let held = |n: u32| Waiting {
            receiver: 3,
            signal: 41,
            serial: n,
        };
        // Serials across the wrap of the 16 bits kept in the table, and
        // across the wrap of the 32 bits of the counter.
        for start in [0xFFFCu32, 0xFFFF_FFFC] {
            let mut q = Queued::new();
            q.newest = start.wrapping_sub(1);
            for n in 0..8u32 {
                q.hold(7, held(start.wrapping_add(n)), |_| true);
            }
            let seen = core::cell::RefCell::new(std::vec::Vec::new());
            assert_eq!(
                q.outstanding(7, |h| {
                    seen.borrow_mut().push(h.serial);
                    true
                }),
                8
            );
            // The serials come back whole, oldest first.
            let expected: std::vec::Vec<u32> = (0..8u32).map(|n| start.wrapping_add(n)).collect();
            assert_eq!(*seen.borrow(), expected);
            // The receiver took the ones with an odd offset: the others are
            // found by their whole serial numbers.
            assert_eq!(
                q.outstanding(7, |h| h.serial.wrapping_sub(start) % 2 == 0),
                4
            );
        }
    }

    #[test]
    fn dropping_a_signal_keeps_the_others_and_the_tail() {
        let mut q = Queued::new();
        q.push(2, 35, info(1));
        q.push(2, 36, info(2));
        q.push(2, 35, info(3));
        q.drop_signal(2, 35);
        assert_eq!(q.len(2), 1);
        assert!(q.push(2, 37, info(4)));
        assert_eq!(q.take(2, 36).map(|i| i.value), Some(2));
        assert_eq!(q.take(2, 37).map(|i| i.value), Some(4));
        assert_eq!(q.outstanding(7, |_| true), 0);
    }

    #[test]
    fn the_occurrence_of_a_timer_is_known_while_it_waits_in_the_pool() {
        let mut q = Queued::new();
        let timer = |mark: i32| Info {
            code: proto_process::SI_TIMER,
            pid: 0,
            uid: 0,
            status: mark,
            value: 7,
        };
        let (a, b): (i32, i32) = (1 << 8 | 3, 2 << 8 | 4);
        assert!(!q.timer_queued(a as u32));
        assert!(q.push(2, 36, timer(a)));
        assert!(q.push(2, 36, timer(b)));
        assert!(q.timer_queued(a as u32) && q.timer_queued(b as u32));
        assert_eq!(q.take(2, 36).map(|i| i.status), Some(a));
        assert!(!q.timer_queued(a as u32) && q.timer_queued(b as u32));
        q.clear(2);
        assert!(!q.timer_queued(b as u32));
        assert!(!q.timer_queued(0));
    }
}
