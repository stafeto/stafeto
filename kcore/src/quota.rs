// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The memory quota of a process (spec 7.5): the limit its parent gave it,
//! the bytes of kernel memory charged to it, and the bytes that went back
//! to the parent. A charge that does not fit is NO_MEMORY; everything is
//! O(1). What is free when the process has given back all it can goes back
//! at once (`return_free`); memory freed afterwards goes back in the step
//! that frees it (`refund_through`), and the rest when the shell of the
//! process, the last thing charged to it, goes (`return_rest`). Together
//! the parts make the limit, and none comes before the memory is free.

use abi::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Account {
    limit: u64,
    used: u64,
    returned: u64,
    /// The free part went back: nothing is charged from then on.
    closed: bool,
}

impl Account {
    /// A quota of `limit` bytes with nothing charged.
    pub const fn new(limit: u64) -> Account {
        Account {
            limit,
            used: 0,
            returned: 0,
            closed: false,
        }
    }

    /// The quota the parent gave.
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Bytes charged and not refunded.
    pub fn used(&self) -> u64 {
        self.used
    }

    /// Bytes that went back to the parent.
    pub fn returned(&self) -> u64 {
        self.returned
    }

    /// Charges `bytes`: NO_MEMORY when they do not fit in what is left of
    /// the quota, or once the free part went back.
    pub fn charge(&mut self, bytes: u64) -> Result<(), Error> {
        match self.used.checked_add(bytes) {
            Some(used) if !self.closed && used <= self.limit - self.returned => {
                self.used = used;
                Ok(())
            }
            _ => Err(Error::NoMemory),
        }
    }

    /// Raises the limit by `bytes`: the budget of a lazy memory object
    /// takes the price of a page when its frame is taken, which the payer's
    /// quota paid first (spec 7.3, 7.5).
    pub fn grow(&mut self, bytes: u64) {
        self.limit = self
            .limit
            .checked_add(bytes)
            .unwrap_or_else(|| crate::fail_here!("a quota grows past u64"));
    }

    /// Gives back `bytes` that a charge took.
    pub fn refund(&mut self, bytes: u64) {
        self.used = self
            .used
            .checked_sub(bytes)
            .unwrap_or_else(|| crate::fail_here!("a refund of more than the quota holds"));
    }

    /// `refund`, and the bytes the parent is to get now: everything free in
    /// a quota whose free part went back, which counts as returned from
    /// here on, and 0 while the quota is open. Free bytes that a child of
    /// this process left here (the parent was closed too) go along.
    pub fn refund_through(&mut self, bytes: u64) -> u64 {
        self.refund(bytes);
        if !self.closed {
            return 0;
        }
        let free = self.limit - self.returned - self.used;
        if !cfg!(feature = "break-refund-twice") {
            self.returned += free;
        }
        free
    }

    /// The first part back to the parent: everything not charged now. The
    /// quota takes no charge afterwards; what is charged comes back with
    /// `refund_through` and `return_rest`. Every later call returns 0,
    /// refunds or not.
    pub fn return_free(&mut self) -> u64 {
        if self.closed {
            return 0;
        }
        let free = self.limit - self.returned - self.used;
        self.returned += free;
        self.closed = true;
        free
    }

    /// The rest back to the parent, when the last charge was refunded: the
    /// two parts add up to the limit.
    pub fn return_rest(&mut self) -> u64 {
        ::core::assert!(
            self.used == 0,
            "the rest of a quota goes back while {} bytes are charged",
            self.used
        );
        let rest = self.limit - self.returned;
        self.returned = self.limit;
        self.closed = true;
        #[cfg(all(kani, feature = "break-kani-refund"))]
        let rest = rest.saturating_sub(1);
        rest
    }
}

/// A share of a process (spec 7.5): a count of thread numbers or of timer
/// places its creator gave it, what is charged to it, and what went back to
/// the creator, in two parts as `Account` has them. A charge that does not
/// fit is LIMIT_REACHED. The counts are kept in 16 bits, so that two shares
/// fit what a process shell has left of its page; the limit may be up to
/// `Share::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Share {
    limit: u16,
    used: u16,
    returned: u16,
    closed: bool,
}

impl Share {
    /// The largest count a share holds.
    pub const MAX: u32 = u16::MAX as u32;

    /// A share of `limit`, at most `MAX`, with nothing charged.
    pub const fn new(limit: u32) -> Share {
        ::core::assert!(limit <= Self::MAX, "a share above what 16 bits hold");
        Share {
            limit: limit as u16,
            used: 0,
            returned: 0,
            closed: false,
        }
    }

    /// The count the creator gave.
    pub fn limit(&self) -> u32 {
        self.limit.into()
    }

    /// The count charged and not refunded.
    pub fn used(&self) -> u32 {
        self.used.into()
    }

    /// The count that went back to the creator.
    pub fn returned(&self) -> u32 {
        self.returned.into()
    }

    /// Charges `n`: LIMIT_REACHED when they do not fit in what is left of
    /// the share, or once the free part went back.
    pub fn charge(&mut self, n: u32) -> Result<(), Error> {
        let used = u32::from(self.used) + n.min(Self::MAX + 1);
        if !self.closed && used <= u32::from(self.limit - self.returned) {
            self.used = used as u16;
            Ok(())
        } else {
            Err(Error::LimitReached)
        }
    }

    /// Gives back `n` that a charge took.
    pub fn refund(&mut self, n: u32) {
        self.used = u32::from(self.used)
            .checked_sub(n)
            .unwrap_or_else(|| crate::fail_here!("a refund of more than the share holds"))
            as u16;
    }

    /// The first part back to the creator, as `Account::return_free`.
    pub fn return_free(&mut self) -> u32 {
        if self.closed {
            return 0;
        }
        let free = self.limit - self.returned - self.used;
        self.returned += free;
        self.closed = true;
        free.into()
    }

    /// The rest back to the creator, as `Account::return_rest`: stops
    /// while a number or a place is still charged.
    pub fn return_rest(&mut self) -> u32 {
        ::core::assert!(
            self.used == 0,
            "the rest of a share goes back while {} are charged",
            self.used
        );
        let rest = self.limit - self.returned;
        self.returned = self.limit;
        self.closed = true;
        rest.into()
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // One transition from any state satisfying the accounting invariant.
    // Use wider arithmetic for the expected result, including rejected charges.
    macro_rules! check_step {
        ($kind:ident, $wide:ty) => {{
            let mut q = $kind {
                limit: kani::any(),
                used: kani::any(),
                returned: kani::any(),
                closed: kani::any(),
            };
            let limit = <$wide>::from(q.limit());
            let used = <$wide>::from(q.used());
            let returned = <$wide>::from(q.returned());
            kani::assume(used + returned <= limit);
            let amount = kani::any();
            let n = <$wide>::from(amount);
            let closed = q.closed;
            let operation = kani::any::<u8>() & 3;
            let expected = match operation {
                0 => {
                    let fits = !q.closed && used + n + returned <= limit;
                    assert!(q.charge(amount).is_ok() == fits);
                    (if fits { used + n } else { used }, returned)
                }
                1 => {
                    kani::assume(n <= used);
                    q.refund(amount);
                    (used - n, returned)
                }
                2 => {
                    let free = if q.closed { 0 } else { limit - returned - used };
                    assert!(<$wide>::from(q.return_free()) == free);
                    (used, returned + free)
                }
                _ => {
                    kani::assume(used == 0);
                    assert!(<$wide>::from(q.return_rest()) == limit - returned);
                    (0, limit)
                }
            };
            assert!(q.closed == (closed || operation >= 2));
            assert!(<$wide>::from(q.limit()) == limit);
            assert!(<$wide>::from(q.used()) == expected.0);
            assert!(<$wide>::from(q.returned()) == expected.1);
            assert!(expected.0 + expected.1 <= limit);
        }};
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn account_arithmetic() {
        check_step!(Account, u128);
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn share_arithmetic() {
        check_step!(Share, u64);
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn two_children_close() {
        let limit = kani::any::<u64>();
        let split = kani::any::<u64>();
        kani::assume(split <= limit);
        let mut parent = Account::new(limit);
        let mut children = [Account::new(split), Account::new(limit - split)];
        for child in &mut children {
            parent.charge(child.limit()).unwrap();
            let used = kani::any();
            kani::assume(used <= child.limit());
            child.charge(used).unwrap();
        }
        for child in &mut children {
            parent.refund(child.return_free());
        }
        ::core::assert!(parent.used() == children[0].used() + children[1].used());
        let first = usize::from(kani::any::<bool>());
        for i in [first, 1 - first] {
            let child = &mut children[i];
            child.refund(child.used());
            parent.refund(child.return_rest());
            ::core::assert!(child.returned() == child.limit());
            ::core::assert!(parent.used() == children[1 - i].used());
        }
        ::core::assert!(parent.used() == 0);
    }

    // One `refund_through` from any valid state: the parent holds
    // `limit - returned` of the account before and after, so every byte is
    // returned once.
    #[kani::proof]
    #[kani::unwind(2)]
    fn refund_through_conserves() {
        let mut q = Account {
            limit: kani::any(),
            used: kani::any(),
            returned: kani::any(),
            closed: kani::any(),
        };
        kani::assume(q.returned <= q.limit && q.used <= q.limit - q.returned);
        let mut parent = Account::new(q.limit);
        parent.charge(q.limit - q.returned).unwrap();
        let n = kani::any();
        kani::assume(n <= q.used);
        let (used, returned, closed) = (q.used, q.returned, q.closed);
        let late = q.refund_through(n);
        parent.refund(late);
        assert!(q.used == used - n && q.closed == closed);
        assert!(parent.used() == q.limit - q.returned);
        if closed {
            assert!(q.returned == q.limit - q.used);
        } else {
            ::core::assert!(late == 0);
            assert!(q.returned == returned);
        }
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn quota_closure() {
        let limit = kani::any();
        let mut parent = Account::new(limit);
        parent.charge(limit).unwrap();
        let mut child = Account::new(limit);
        for _ in 0..2 {
            let _ = child.charge(kani::any());
            let refund = kani::any();
            kani::assume(refund <= child.used());
            child.refund(refund);
        }

        let free = child.return_free();
        parent.refund(free);
        assert!(parent.used() == child.used());
        assert!(child.returned() == free);
        assert!(child.charge(kani::any()).is_err());

        // A plain refund after closure (the shell's own pages) stays in the
        // account until the final return.
        let refund = kani::any();
        kani::assume(refund <= child.used());
        child.refund(refund);
        assert!(parent.used() == child.used() + refund);
        ::core::assert!(child.return_free() == 0);
        child.refund(child.used());
        let rest = child.return_rest();
        ::core::assert!(u128::from(free) + u128::from(rest) == u128::from(limit));
        parent.refund(rest);
        ::core::assert!(child.return_rest() == 0);
        assert!(parent.used() == 0 && child.returned() == limit);
        assert!(child.return_free() == 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KIB: u64 = 1024;

    #[test]
    fn a_grown_budget_takes_the_page_it_grew_for() {
        let mut a = Account::new(8 * KIB);
        assert_eq!(a.charge(8 * KIB), Ok(()));
        assert_eq!(a.charge(1), Err(Error::NoMemory));
        a.grow(4 * KIB);
        assert_eq!(a.limit(), 12 * KIB);
        assert_eq!(a.charge(4 * KIB), Ok(()));
        a.refund(12 * KIB);
        assert_eq!(a.return_free(), 12 * KIB);
        assert_eq!(a.return_rest(), 0);
    }

    #[test]
    fn charge_over_the_limit_is_no_memory() {
        let mut a = Account::new(64 * KIB);
        assert_eq!(a.charge(60 * KIB), Ok(()));
        assert_eq!(a.charge(4 * KIB + 1), Err(Error::NoMemory));
        assert_eq!(a.used(), 60 * KIB);
        assert_eq!(a.charge(4 * KIB), Ok(()));
        assert_eq!(a.charge(1), Err(Error::NoMemory));
        assert_eq!(a.charge(u64::MAX), Err(Error::NoMemory));
        a.refund(8 * KIB);
        assert_eq!((a.limit(), a.used(), a.returned()), (64 * KIB, 56 * KIB, 0));
        assert_eq!(a.charge(8 * KIB), Ok(()));
    }

    #[test]
    fn quota_comes_back_in_two_parts_and_adds_up() {
        let mut a = Account::new(64 * KIB);
        a.charge(12 * KIB).unwrap();
        a.charge(512).unwrap();
        // The quota stage: everything free goes back at once.
        let first = a.return_free();
        assert_eq!(first, 64 * KIB - 12 * KIB - 512);
        assert_eq!(a.returned(), first);
        assert_eq!(a.return_free(), 0);
        // The shells go one by one; the last one brings the rest.
        a.refund(512);
        a.refund(12 * KIB);
        let rest = a.return_rest();
        assert_eq!(rest, 12 * KIB + 512);
        assert_eq!(first + rest, 64 * KIB);
        assert_eq!((a.used(), a.returned()), (0, 64 * KIB));
    }

    #[test]
    fn rest_comes_back_only_with_the_shell() {
        let mut a = Account::new(16 * KIB);
        a.charge(4 * KIB).unwrap();
        a.charge(512).unwrap();
        // The free part only: what is charged stays charged.
        assert_eq!(a.return_free(), 16 * KIB - 4 * KIB - 512);
        assert_eq!((a.used(), a.returned()), (4 * KIB + 512, 12 * KIB - 512));
        a.refund(4 * KIB);
        a.refund(512);
        assert_eq!(a.return_rest(), 4 * KIB + 512);
    }

    #[test]
    #[should_panic(expected = "while 512 bytes are charged")]
    fn rest_before_the_last_refund_stops() {
        let mut a = Account::new(16 * KIB);
        a.charge(4 * KIB).unwrap();
        a.charge(512).unwrap();
        a.return_free();
        a.refund(4 * KIB);
        // The shell's 512 bytes are still charged.
        a.return_rest();
    }

    #[test]
    fn nothing_is_charged_after_the_free_part_went_back() {
        let mut a = Account::new(16 * KIB);
        a.charge(8 * KIB).unwrap();
        a.return_free();
        a.refund(4 * KIB);
        assert_eq!(a.charge(1), Err(Error::NoMemory));
        assert_eq!(a.used(), 4 * KIB);
        // The refund does not reopen the first part: it comes with the rest.
        assert_eq!(a.return_free(), 0);
        a.refund(4 * KIB);
        assert_eq!(a.return_rest(), 8 * KIB);
    }

    #[test]
    fn refund_through_passes_on_all_that_is_free_once_closed() {
        let mut a = Account::new(16 * KIB);
        a.charge(12 * KIB).unwrap();
        assert_eq!(a.refund_through(4 * KIB), 0);
        assert_eq!(a.return_free(), 8 * KIB);
        // A child's late refund that stayed here goes with the next one.
        a.refund(2 * KIB);
        assert_eq!(a.refund_through(4 * KIB), 6 * KIB);
        assert_eq!((a.used(), a.returned()), (2 * KIB, 14 * KIB));
        assert_eq!(a.refund_through(0), 0);
        a.refund(2 * KIB);
        assert_eq!(a.return_rest(), 2 * KIB);
    }

    #[test]
    #[should_panic(expected = "a refund of more than the quota holds")]
    fn refund_of_more_than_was_charged_stops() {
        let mut a = Account::new(16 * KIB);
        a.charge(4 * KIB).unwrap();
        a.refund(4 * KIB + 1);
    }

    #[test]
    fn share_charges_to_its_limit_with_limit_reached() {
        let mut s = Share::new(4);
        for _ in 0..4 {
            assert_eq!(s.charge(1), Ok(()));
        }
        assert_eq!(s.charge(1), Err(Error::LimitReached));
        assert_eq!(s.charge(u32::MAX), Err(Error::LimitReached));
        s.refund(1);
        assert_eq!(s.charge(1), Ok(()));
        assert_eq!((s.limit(), s.used(), s.returned()), (4, 4, 0));
    }

    #[test]
    fn share_comes_back_in_two_parts_and_adds_up() {
        let mut s = Share::new(8);
        s.charge(3).unwrap();
        let first = s.return_free();
        assert_eq!(first, 5);
        assert_eq!(s.return_free(), 0);
        assert_eq!(s.charge(1), Err(Error::LimitReached));
        s.refund(3);
        let rest = s.return_rest();
        assert_eq!(rest, 3);
        assert_eq!((s.used(), s.returned()), (0, 8));
    }

    #[test]
    #[should_panic(expected = "while 1 are charged")]
    fn share_rest_before_the_last_refund_stops() {
        let mut s = Share::new(2);
        s.charge(1).unwrap();
        s.return_free();
        s.return_rest();
    }

    #[test]
    #[should_panic(expected = "a refund of more than the share holds")]
    fn share_refund_of_more_than_was_charged_stops() {
        let mut s = Share::new(2);
        s.charge(1).unwrap();
        s.refund(2);
    }
}
