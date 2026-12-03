// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Waits that cannot block, parked while steps of the wire stand ahead of them.
//!
//! No step of the wire runs inside a request. A wait of a set with the steps of sending,
//! receiving or waking told ahead of it (or owed) is parked. The step of waking only counts: a
//! parked wait becomes due at the first step of waking after which neither sending nor receiving
//! is told, and at the latest at its third step (`WAKES`). The step `ZERO`, which follows the
//! step of waking, answers one due wait for a step, with whatever is ready then, which may be
//! nothing, and tells itself again while due waits remain. A flood that keeps the wire's steps
//! told cannot keep a request waiting for more than three steps of waking and the steps `ZERO`
//! of the waits due before it.
//!
//! The table has a place for every thread that can ask. A parked wait holds the reply of one
//! thread of a client, and the system has `THREADS` threads at most (the table of thread numbers
//! of the kernel), so a request that cannot block finds a place whenever it can be made. The
//! waits are kept in the order they were parked, with the count of the steps of waking at which
//! each came; the waits that are due are always the oldest ones, so the step of waking counts
//! once for all of them (no walk over the table) and the step `ZERO` takes the first.

/// The threads of the system at most (the table of thread numbers of the kernel): each can hold
/// one request of the service, so each can hold one place of the table.
pub const THREADS: usize = 1024;
/// The waits that may be parked at once: one for each thread of the system.
pub const PARKED_MAX: usize = THREADS;
/// The due waits the step `ZERO` answers at most (`Parked::take_due` called that many times): a
/// thread that asks for the records with no time to wait is answered in about
/// `ceil(waits ahead of it / ZERO_BATCH)` steps `ZERO`. Each answer costs about 1,500 ticks of
/// the step, so 8 keep the longest step (kind 65) near 14,200 against the bound 18,369.
pub const ZERO_BATCH: usize = 8;
/// The steps of waking a parked wait stands.
pub const WAKES: u8 = 3;

const _: () = assert!(PARKED_MAX >= THREADS && PARKED_MAX <= u16::MAX as usize);

/// A parked wait and the count of the steps of waking when it was parked.
pub struct Slot<T> {
    pub item: T,
    born: u32,
}

/// The parked waits in the order of their parking: a ring of `N` places.
pub struct Parked<T, const N: usize> {
    slots: [Option<Slot<T>>; N],
    /// The place of the oldest wait.
    head: usize,
    /// How many waits are parked.
    len: usize,
    /// The steps of waking counted since the service started (wrapping).
    wakes: u32,
    /// The count of the step of waking after which the wire was quiet last; no wait that was
    /// parked at or after that count is due by it.
    quiet: u32,
}

impl<T, const N: usize> Default for Parked<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> Parked<T, N> {
    pub const fn new() -> Self {
        Parked {
            slots: [const { None }; N],
            head: 0,
            len: 0,
            wakes: 0,
            quiet: 0,
        }
    }

    /// The table in place in zeroed memory.
    ///
    /// # Safety
    /// `at` is valid for writes, exclusive and zeroed.
    pub unsafe fn initialize_at(at: *mut Self) {
        // SAFETY: `at` is valid for writes and exclusive (the contract), so the places of the
        // array are in bounds and each is written once; the counts are zeros already.
        unsafe {
            let first = core::ptr::addr_of_mut!((*at).slots).cast::<Option<Slot<T>>>();
            for i in 0..N {
                first.add(i).write(None);
            }
        }
    }

    /// How many waits are parked.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether a wait can be parked.
    pub fn room(&self) -> bool {
        self.len < N
    }

    /// Parks `item`; it comes back when there is no room.
    pub fn park(&mut self, item: T) -> Result<(), T> {
        if self.len == N {
            return Err(item);
        }
        let at = (self.head + self.len) % N;
        self.slots[at] = Some(Slot {
            item,
            born: self.wakes,
        });
        self.len += 1;
        Ok(())
    }

    /// Whether the wait parked when the count was `born` is due: it has counted its third step
    /// of waking, or the wire was quiet after a step of waking it counted.
    fn is_due(&self, born: u32) -> bool {
        let counted = self.wakes.wrapping_sub(born);
        let at_quiet = self.quiet.wrapping_sub(born);
        counted >= u32::from(WAKES) || (at_quiet >= 1 && at_quiet <= counted)
    }

    /// The place of the `i`th wait in the order of parking.
    fn place(&self, i: usize) -> usize {
        (self.head + i) % N
    }

    /// Whether some wait stands and is not due: the step of waking has more to count.
    pub fn waiting(&self) -> bool {
        self.len != 0
            && self.slots[self.place(self.len - 1)]
                .as_ref()
                .is_some_and(|s| !self.is_due(s.born))
    }

    /// Whether some wait is due.
    pub fn due(&self) -> bool {
        self.len != 0
            && self.slots[self.head]
                .as_ref()
                .is_some_and(|s| self.is_due(s.born))
    }

    /// A step of waking ran. `quiet` says that neither sending nor receiving is told. Each wait
    /// that is not due counts the step; those that stand no more, or find the wire quiet,
    /// become due. No wait is answered here: the step `ZERO` answers one at a time
    /// (`take_due`). One count for all the waits.
    pub fn after_wake(&mut self, quiet: bool) {
        self.wakes = self.wakes.wrapping_add(1);
        if quiet {
            self.quiet = self.wakes;
        }
    }

    /// The oldest wait if it is due, taken off the table: one answer for a step.
    pub fn take_due(&mut self) -> Option<T> {
        if !self.due() {
            return None;
        }
        let slot = self.slots[self.head].take()?;
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Some(slot.item)
    }

    /// Up to `most` due waits, the oldest first, each passed to `answer`; how many were
    /// answered. The step `ZERO` calls it with `ZERO_BATCH`.
    pub fn answer_due(&mut self, most: usize, mut answer: impl FnMut(T)) -> usize {
        let mut done = 0;
        while done < most {
            let Some(item) = self.take_due() else { break };
            answer(item);
            done += 1;
        }
        done
    }

    /// The waits in the order of parking, each with whether it is due, for a dump.
    pub fn iter(&self) -> impl Iterator<Item = (&T, bool)> {
        (0..self.len).filter_map(|i| {
            self.slots[self.place(i)]
                .as_ref()
                .map(|s| (&s.item, self.is_due(s.born)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Table = Parked<u32, 4>;

    /// The step ZERO until nothing is due: each step answers one wait.
    fn zero_steps<const N: usize>(slots: &mut Parked<u32, N>) -> Vec<u32> {
        let mut answered = Vec::new();
        while let Some(item) = slots.take_due() {
            answered.push(item);
        }
        answered
    }

    #[test]
    fn a_wait_is_due_at_the_first_step_of_waking_after_which_the_wire_is_quiet() {
        let mut slots = Table::new();
        slots.park(7).unwrap();
        slots.after_wake(false);
        assert!(slots.waiting() && !slots.due());
        slots.after_wake(true);
        assert!(!slots.waiting() && slots.due());
        assert_eq!(slots.take_due(), Some(7));
        assert_eq!(slots.take_due(), None);
    }

    #[test]
    fn a_wait_under_a_flood_is_due_at_its_third_step_of_waking() {
        // The wire's steps are told again at every step: the wire is never quiet.
        let mut slots = Table::new();
        slots.park(1).unwrap();
        let mut wakes = 0;
        while !slots.due() {
            wakes += 1;
            slots.after_wake(false);
            assert!(wakes <= 3);
        }
        assert_eq!(wakes, 3);
        assert_eq!(slots.take_due(), Some(1));
    }

    #[test]
    fn the_step_of_waking_answers_nothing_and_each_zero_step_answers_one() {
        let mut slots = Table::new();
        for i in 0..4 {
            slots.park(i).unwrap();
        }
        slots.after_wake(true);
        // Four are due; one answer for a step, and the step tells itself again while due
        // waits remain.
        let mut steps = 0;
        let mut answered = Vec::new();
        while slots.due() {
            steps += 1;
            answered.push(slots.take_due().unwrap());
        }
        assert_eq!((steps, answered), (4, vec![0, 1, 2, 3]));
        assert!(!slots.due() && !slots.waiting());
    }

    #[test]
    fn a_wait_parked_later_counts_its_own_steps() {
        let mut slots = Table::new();
        slots.park(1).unwrap();
        slots.after_wake(false);
        slots.park(2).unwrap();
        slots.after_wake(false);
        slots.after_wake(false);
        assert_eq!(zero_steps(&mut slots), [1]);
        slots.after_wake(false);
        assert_eq!(zero_steps(&mut slots), [2]);
    }

    #[test]
    fn a_quiet_step_before_the_parking_makes_no_wait_due() {
        let mut slots = Table::new();
        slots.after_wake(true);
        slots.park(1).unwrap();
        assert!(!slots.due() && slots.waiting());
        slots.after_wake(false);
        assert!(!slots.due());
        slots.after_wake(true);
        assert_eq!(zero_steps(&mut slots), [1]);
    }

    #[test]
    fn a_wait_that_is_due_does_not_count_again() {
        let mut slots = Table::new();
        slots.park(1).unwrap();
        slots.after_wake(true);
        for _ in 0..5 {
            slots.after_wake(false);
        }
        assert_eq!(zero_steps(&mut slots), [1]);
    }

    #[test]
    fn a_full_table_gives_the_wait_back_and_the_ring_turns() {
        let mut slots = Table::new();
        for round in 0..10u32 {
            for i in 0..4 {
                assert!(slots.room());
                slots.park(round * 10 + i).unwrap();
            }
            assert!(!slots.room());
            assert_eq!(slots.park(99), Err(99));
            slots.after_wake(true);
            assert_eq!(
                zero_steps(&mut slots),
                [round * 10, round * 10 + 1, round * 10 + 2, round * 10 + 3]
            );
            assert!(slots.room() && slots.is_empty());
        }
    }

    #[test]
    fn the_table_holds_a_wait_for_every_thread_and_answers_each_in_its_turn() {
        // More waits than the table of sixteen places held before: each finds a place, and
        // every one is answered once after the third step of waking, in the order it came.
        let mut slots: Parked<usize, PARKED_MAX> = Parked::new();
        let count = THREADS;
        assert!(count > 16);
        for i in 0..count {
            assert!(slots.room());
            slots.park(i).unwrap();
        }
        assert_eq!(slots.len(), count);
        assert!(!slots.room());
        for _ in 0..WAKES {
            slots.after_wake(false);
        }
        assert!(slots.due() && !slots.waiting());
        let answered: Vec<usize> = std::iter::from_fn(|| slots.take_due()).collect();
        assert_eq!(answered, (0..count).collect::<Vec<_>>());
        assert!(slots.is_empty() && !slots.due() && !slots.waiting());
    }

    #[test]
    fn a_hundred_due_waits_are_answered_in_ceil_of_a_hundred_over_the_batch_steps() {
        let mut slots: Parked<usize, PARKED_MAX> = Parked::new();
        for i in 0..100 {
            slots.park(i).unwrap();
        }
        slots.after_wake(true);
        let mut steps = 0;
        let mut answered = Vec::new();
        while slots.due() {
            steps += 1;
            let done = slots.answer_due(ZERO_BATCH, |item| answered.push(item));
            assert!(done <= ZERO_BATCH);
        }
        assert_eq!(steps, 100usize.div_ceil(ZERO_BATCH));
        assert_eq!(answered, (0..100).collect::<Vec<_>>());
        assert!(slots.is_empty());
    }

    #[test]
    fn a_batch_stops_at_the_first_wait_that_is_not_due() {
        let mut slots = Table::new();
        slots.park(1).unwrap();
        slots.after_wake(true);
        slots.park(2).unwrap();
        let mut answered = Vec::new();
        assert_eq!(slots.answer_due(ZERO_BATCH, |i| answered.push(i)), 1);
        assert_eq!(answered, [1]);
        assert!(!slots.due() && slots.waiting());
    }

    #[test]
    fn the_counts_wrap_without_a_wrong_answer() {
        let mut slots = Table::new();
        slots.wakes = u32::MAX - 1;
        slots.quiet = u32::MAX - 1;
        slots.park(1).unwrap();
        slots.after_wake(false);
        slots.after_wake(false);
        assert!(!slots.due());
        slots.after_wake(true);
        assert_eq!(slots.take_due(), Some(1));
        slots.park(2).unwrap();
        slots.after_wake(false);
        assert!(!slots.due());
    }

    #[test]
    fn the_dump_lists_the_waits_in_order_with_their_state() {
        let mut slots = Table::new();
        slots.park(1).unwrap();
        slots.after_wake(true);
        slots.park(2).unwrap();
        let listed: Vec<(u32, bool)> = slots.iter().map(|(i, d)| (*i, d)).collect();
        assert_eq!(listed, [(1, true), (2, false)]);
    }
}
