// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The lock for shared kernel data (spec 8.1). One CPU and interrupts
//! masked inside the kernel mean it is never contended; taking it twice is
//! a bug and panics. Multi-core support changes only the inside of this type.
//! Data that is set once and then only read needs no lock: `SetOnce`.

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
#[cfg(any(not(target_os = "none"), feature = "atomic-locks"))]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, Ordering};

pub struct Lock<T> {
    #[cfg(any(not(target_os = "none"), feature = "atomic-locks"))]
    locked: AtomicBool,
    #[cfg(all(target_os = "none", not(feature = "atomic-locks")))]
    locked: UnsafeCell<bool>,
    value: UnsafeCell<T>,
}

// SAFETY: host locks use an atomic flag. The target_os=none kernel runs on
// one core with interrupts masked while it holds a lock; its flag also
// rejects a second guard in that serial execution.
unsafe impl<T: Send> Sync for Lock<T> {}

impl<T> Lock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            #[cfg(any(not(target_os = "none"), feature = "atomic-locks"))]
            locked: AtomicBool::new(false),
            #[cfg(all(target_os = "none", not(feature = "atomic-locks")))]
            locked: UnsafeCell::new(false),
            value: UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> LockGuard<'_, T> {
        #[cfg(any(not(target_os = "none"), feature = "atomic-locks"))]
        let was_locked = self.locked.swap(true, Ordering::Acquire);
        #[cfg(all(target_os = "none", not(feature = "atomic-locks")))]
        let was_locked = unsafe {
            // SAFETY: the single core and masked interrupts serialize this
            // read and write, and no guard may be borrowed simultaneously.
            let flag = &mut *self.locked.get();
            let old = *flag;
            *flag = true;
            old
        };
        if was_locked {
            panic!("kernel lock re-entered");
        }
        LockGuard {
            lock: self,
            _not_auto: PhantomData,
        }
    }

    /// The value's address, for the one reader that may not wait for the
    /// lock: the kernel's panic, which reads what a holder it interrupted
    /// may have left half written, and never returns to that holder.
    pub fn as_ptr(&self) -> *const T {
        self.value.get()
    }
}

/// Access to a locked value; dropping the guard unlocks. A shared guard
/// hands out `&T`, so the guard is `Sync` only when `T` is:
///
/// ```compile_fail,E0277
/// fn shared<T: Sync>() {}
/// shared::<kcore::sync::LockGuard<'static, core::cell::Cell<u8>>>();
/// ```
pub struct LockGuard<'a, T> {
    lock: &'a Lock<T>,
    /// Turns off the automatic `Send` and `Sync`: they would follow
    /// `&Lock<T>` and make the guard `Sync` for every `T: Send`.
    _not_auto: PhantomData<*mut T>,
}

// SAFETY: moving the guard moves exclusive access to the value, as moving a
// `&mut T` does.
unsafe impl<T: Send> Send for LockGuard<'_, T> {}

// SAFETY: through a shared guard other threads reach only `&T`.
unsafe impl<T: Sync> Sync for LockGuard<'_, T> {}

impl<T> Deref for LockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: this guard is the only one.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for LockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: this guard is the only one.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for LockGuard<'_, T> {
    fn drop(&mut self) {
        #[cfg(any(not(target_os = "none"), feature = "atomic-locks"))]
        self.lock.locked.store(false, Ordering::Release);
        #[cfg(all(target_os = "none", not(feature = "atomic-locks")))]
        unsafe {
            // SAFETY: this guard is the only one on the single core.
            *self.lock.locked.get() = false;
        }
    }
}

/// A ticket lock, without data: a CPU takes the next ticket and waits until
/// the lock serves it, so the CPUs go in the order they came and none waits
/// for more than the sections of the CPUs ahead of it. The wait on AArch64
/// sleeps in `wfe` over an exclusive `ldaxrh` of the served number: the
/// holder's `stlrh` clears the monitor and wakes it, and the `sev` after the
/// store wakes a waiter whose monitor the emulator does not model. The
/// event stream of the generic timer (`CNTKCTL_EL1.EVNTEN`) wakes it at
/// least every few tens of microseconds in any case. The holder masks
/// interrupts (spec 8.1), so no section is preempted.
///
/// `G` lies between the two numbers: nothing by default, and `Gap` in the
/// lock of `TicketApart`, whose numbers have cache lines of their own.
#[repr(C)]
pub struct Ticket<G = ()> {
    next: AtomicU16,
    gap: G,
    serving: AtomicU16,
}

/// The size of the line `TicketApart` gives each number: 128 bytes, the line
/// of Apple's M series and two lines of a Neoverse N1.
pub const TICKET_LINE: usize = 128;

/// The bytes that put `serving` one line past `next`.
pub struct Gap(#[allow(dead_code)] [u8; TICKET_LINE - 2]);

/// A ticket lock for the lock many CPUs wait on: a CPU that draws a ticket
/// writes the line of `next` alone, so the CPUs that wait keep the line of
/// `serving`, and the holder writes it to release without a fight for it with
/// those that arrive. Nothing else shares the two lines.
#[repr(align(128))]
pub struct TicketApart(Ticket<Gap>);

impl TicketApart {
    pub const fn new() -> Self {
        Self(Ticket {
            next: AtomicU16::new(0),
            gap: Gap([0; TICKET_LINE - 2]),
            serving: AtomicU16::new(0),
        })
    }
}

impl core::ops::Deref for TicketApart {
    type Target = Ticket<Gap>;

    #[inline(always)]
    fn deref(&self) -> &Ticket<Gap> {
        &self.0
    }
}

impl Default for TicketApart {
    fn default() -> Self {
        Self::new()
    }
}

impl Ticket {
    pub const fn new() -> Self {
        Self {
            next: AtomicU16::new(0),
            gap: (),
            serving: AtomicU16::new(0),
        }
    }
}

impl<G> Ticket<G> {
    /// Waits for the lock and returns the ticket that `unlock` takes back.
    #[inline(always)]
    pub fn lock(&self) -> u16 {
        let ticket = self.next.fetch_add(1, Ordering::Relaxed);
        self.wait(ticket);
        ticket
    }

    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    #[inline(always)]
    fn wait(&self, ticket: u16) {
        // SAFETY: loads a halfword of the lock with acquire. `sevl` makes
        // the first `wfe` fall through, so the loop reads the number once
        // before it sleeps; after that each `wfe` sleeps until the monitor
        // of `ldaxrh` clears, a `sev` arrives or the event stream ticks.
        unsafe {
            core::arch::asm!(
                "sevl",
                "2:",
                "wfe",
                "ldaxrh {s:w}, [{p}]",
                "cmp {s:w}, {t:w}",
                "b.ne 2b",
                p = in(reg) self.serving.as_ptr(),
                t = in(reg) u32::from(ticket),
                s = out(reg) _,
                options(nostack),
            );
        }
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    #[inline(always)]
    fn wait(&self, ticket: u16) {
        while self.serving.load(Ordering::Acquire) != ticket {
            core::hint::spin_loop();
        }
    }

    /// Serves the next ticket: the `stlrh` that wakes the waiters.
    #[inline(always)]
    pub fn unlock(&self, ticket: u16) {
        self.serving
            .store(ticket.wrapping_add(1), Ordering::Release);
        wake();
    }

    /// Serves the next ticket for the holder, which has not kept its own:
    /// while the lock is held the number served is the holder's ticket.
    #[inline(always)]
    pub fn unlock_held(&self) {
        let ticket = self.serving.load(Ordering::Relaxed);
        self.serving
            .store(ticket.wrapping_add(1), Ordering::Release);
        wake();
    }

    /// The tickets handed out so far, modulo 2^16: how many times the lock
    /// was taken since an earlier count, by any CPU.
    #[inline(always)]
    pub fn tickets(&self) -> u16 {
        self.next.load(Ordering::Relaxed)
    }

    /// The ticket served now, modulo 2^16: while a CPU holds the lock it is
    /// the holder's own, and it is another number for each holder after it,
    /// so it names a section. Waiting CPUs do not change it.
    #[inline(always)]
    pub fn served(&self) -> u16 {
        self.serving.load(Ordering::Relaxed)
    }

    /// Whether no CPU holds or awaits the lock.
    pub fn is_free(&self) -> bool {
        self.next.load(Ordering::Relaxed) == self.serving.load(Ordering::Relaxed)
    }
}

/// The `sev` after a release: it wakes every CPU in `wfe`.
#[inline(always)]
fn wake() {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    // SAFETY: `sev` only signals an event.
    unsafe {
        core::arch::asm!("sev", options(nomem, nostack, preserves_flags));
    }
}

impl Default for Ticket {
    fn default() -> Self {
        Self::new()
    }
}

const EMPTY: u8 = 0;
const SETTING: u8 = 1;
const READY: u8 = 2;

/// A count of things the whole system holds, bounded by a maximum that no
/// race may pass: `take` checks the bound and counts in one step, so two
/// cores that each see room for one more cannot both take it.
pub struct Bounded(AtomicU32);

impl Bounded {
    pub const fn new() -> Self {
        Bounded(AtomicU32::new(0))
    }

    /// Counts one more unless `max` are counted already; false then. The
    /// compare-and-swap loop keeps the bound for callers outside the OBJ
    /// section too: a plain load and store would let two of them both take
    /// the last place.
    pub fn take(&self, max: u32) -> bool {
        self.0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < max).then_some(n + 1)
            })
            .is_ok()
    }

    /// Gives back one that `take` counted.
    pub fn give(&self) {
        let before = self.0.fetch_sub(1, Ordering::Relaxed);
        debug_assert!(before != 0, "a count gave back more than it took");
    }

    /// The count now.
    pub fn count(&self) -> u32 {
        self.0.load(Ordering::Relaxed)
    }
}

impl Default for Bounded {
    fn default() -> Self {
        Self::new()
    }
}

/// A value set once and read ever after, such as what the boot learns: it
/// lives in static data, because the kernel stack starts over on every
/// entry from EL0 (spec 8.1). A second `set` fails and hands its value back.
pub struct SetOnce<T> {
    state: AtomicU8,
    value: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: the value is written once, before READY is published, and after
// that only read: sharing hands out `&T` (T: Sync), and the value may come
// from another thread than the readers' (T: Send).
unsafe impl<T: Send + Sync> Sync for SetOnce<T> {}

impl<T> SetOnce<T> {
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(EMPTY),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Stores `value` and returns a reference to it; gives `value` back
    /// when a value is already set or being set.
    pub fn set(&self, value: T) -> Result<&T, T> {
        if self
            .state
            .compare_exchange(EMPTY, SETTING, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Err(value);
        }
        // SAFETY: the exchange made this call the only writer, and readers
        // wait for READY.
        let stored = unsafe { (*self.value.get()).write(value) };
        self.state.store(READY, Ordering::Release);
        Ok(stored)
    }

    pub fn get(&self) -> Option<&T> {
        // SAFETY: READY is published only after the value is written, and
        // nothing writes it again.
        (self.state.load(Ordering::Acquire) == READY)
            .then(|| unsafe { (*self.value.get()).assume_init_ref() })
    }
}

impl<T> Default for SetOnce<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Drop for SetOnce<T> {
    fn drop(&mut self) {
        if *self.state.get_mut() == READY {
            // SAFETY: READY means the value was written, and it drops once.
            unsafe { self.value.get_mut().assume_init_drop() };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Eight threads race for 1 000 places each; none is taken past the
    /// bound, and every place goes to exactly one thread.
    #[test]
    fn budget_never_passes_its_bound_under_a_race() {
        const MAX: u32 = 1_000;
        let budget = Bounded::new();
        let won: u32 = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        let mut won = 0;
                        for _ in 0..MAX {
                            if budget.take(MAX) {
                                won += 1;
                            }
                            std::thread::yield_now();
                        }
                        won
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).sum()
        });
        assert_eq!(won, MAX);
        assert_eq!(budget.count(), MAX);
        assert!(!budget.take(MAX));
        budget.give();
        assert!(budget.take(MAX), "a place given back was not free again");
    }

    #[test]
    fn guard_gives_access_and_keeps_changes() {
        let l = Lock::new(1);
        *l.lock() += 1;
        assert_eq!(*l.lock(), 2);
    }

    #[test]
    fn lock_is_free_again_after_the_guard_drops() {
        let l = Lock::new(0);
        {
            let _g = l.lock();
        }
        let _g = l.lock();
    }

    #[test]
    fn guard_is_send_and_sync_as_a_mut_reference_would_be() {
        fn send<T: Send>() {}
        fn sync<T: Sync>() {}
        send::<LockGuard<'static, u32>>();
        sync::<LockGuard<'static, u32>>();
        send::<LockGuard<'static, core::cell::Cell<u8>>>();
    }

    #[test]
    #[should_panic(expected = "kernel lock re-entered")]
    fn taking_the_lock_twice_panics() {
        let l = Lock::new(0);
        let _a = l.lock();
        let _b = l.lock();
    }

    /// Eight threads add to a plain counter under the lock, across the wrap
    /// of the 16-bit ticket: no addition is lost.
    #[test]
    fn ticket_lock_excludes_across_the_wrap() {
        struct Shared(core::cell::UnsafeCell<u64>);
        // SAFETY: the test touches the cell only under the lock.
        unsafe impl Sync for Shared {}
        impl Shared {
            /// # Safety
            /// The lock is held.
            unsafe fn add(&self) {
                // SAFETY: the caller holds the lock.
                unsafe { *self.0.get() += 1 };
            }
        }
        let lock = Ticket::new();
        lock.next.store(u16::MAX - 100, Ordering::Relaxed);
        lock.serving.store(u16::MAX - 100, Ordering::Relaxed);
        let shared = Shared(core::cell::UnsafeCell::new(0));
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..2_000 {
                        let t = lock.lock();
                        // SAFETY: the lock is held.
                        unsafe { shared.add() };
                        lock.unlock(t);
                    }
                });
            }
        });
        // SAFETY: the threads are done.
        assert_eq!(unsafe { *shared.0.get() }, 16_000);
        assert!(lock.is_free());
    }

    /// The ticket served names the section of the holder: it stays while
    /// others wait and changes with each hold.
    #[test]
    fn ticket_served_names_the_section() {
        let lock = Ticket::new();
        let a = lock.lock();
        let first = lock.served();
        let waiting = lock.next.fetch_add(1, Ordering::Relaxed);
        assert_eq!(lock.served(), first, "a waiting CPU changes the number");
        lock.unlock(a);
        assert_eq!(lock.served(), waiting, "the next holder has its own number");
        lock.unlock(waiting);
        let b = lock.lock();
        assert_ne!(lock.served(), first);
        assert_eq!(lock.served(), b);
        lock.unlock(b);
    }

    #[test]
    fn the_two_numbers_of_the_lock_apart_lie_on_lines_of_their_own() {
        use core::mem::{align_of, offset_of, size_of};
        let next = offset_of!(Ticket<Gap>, next);
        let serving = offset_of!(Ticket<Gap>, serving);
        assert_ne!(next / TICKET_LINE, serving / TICKET_LINE);
        assert_eq!(align_of::<TicketApart>(), TICKET_LINE);
        assert_eq!(size_of::<TicketApart>(), 2 * TICKET_LINE);
        let lock = TicketApart::new();
        let ticket = lock.lock();
        assert!(!lock.is_free());
        lock.unlock(ticket);
        assert!(lock.is_free());
    }

    /// The lock serves tickets in the order they were taken.
    #[test]
    fn ticket_lock_serves_in_order() {
        let lock = Ticket::new();
        let first = lock.lock();
        let order = std::sync::Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            let (lock, order) = (&lock, &order);
            for id in 0..3u32 {
                scope.spawn(move || {
                    let t = lock.lock();
                    order.lock().unwrap().push(id);
                    lock.unlock(t);
                });
                // The next thread starts after this one took its ticket.
                while lock.next.load(Ordering::Relaxed) != 2 + id as u16 {
                    std::thread::yield_now();
                }
            }
            lock.unlock(first);
        });
        assert_eq!(*order.lock().unwrap(), vec![0, 1, 2]);
    }

    #[test]
    fn set_once_is_empty_until_set() {
        let once: SetOnce<u32> = SetOnce::new();
        assert_eq!(once.get(), None);
        assert_eq!(once.set(5), Ok(&5));
        assert_eq!(once.get(), Some(&5));
    }

    #[test]
    fn second_set_hands_its_value_back() {
        let once = SetOnce::new();
        assert!(once.set(1).is_ok());
        assert_eq!(once.set(2), Err(2));
        assert_eq!(once.get(), Some(&1));
    }

    #[test]
    fn set_once_drops_its_value() {
        let value = std::rc::Rc::new(());
        {
            let once = SetOnce::new();
            assert!(once.set(value.clone()).is_ok());
            assert_eq!(std::rc::Rc::strong_count(&value), 2);
        }
        assert_eq!(std::rc::Rc::strong_count(&value), 1);
    }
}
