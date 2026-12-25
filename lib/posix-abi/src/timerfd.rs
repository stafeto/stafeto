// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! timerfd (timerfd_create(2)), in the layer and with no service. A timerfd is a descriptor of
//! `Target::Timerfd(id)` and a place of a small table of the process: its clock, its flag
//! NONBLOCK and the state of `posix_timerfd` (a deadline and a period). The count of expirations
//! is never stored: a `read` derives it from the clock and moves the deadline past it, a
//! `timerfd_settime` replaces the deadline and so clears it.
//!
//! The deadline is a time of the counter, or, after a set with TFD_TIMER_ABSTIME on a timerfd of
//! CLOCK_REALTIME, a time of the calendar: the timer expires when the calendar reaches it,
//! however the calendar is slewed or set meanwhile. A wait for such a timer sleeps at most
//! `LOOK_NS` at a time and reads the calendar again.
//!
//! The wake-ups come from the waiting thread's own timer of the kernel: a blocking `read` sleeps
//! on the thread's channel with its timer set to the deadline, and the waits of the layer
//! (`wait::Watching`) fold the deadline of a timerfd in their set into their own sleep. A
//! `timerfd_settime` of another thread tells the channels of the threads that stand in such a wait
//! (`flag::TIMERFD_WAIT`) to look again. A read costs one lock and a few words of arithmetic, no
//! message to a service.
//!
//! One lock, `LOCK`, guards the table. It is never held with the lock of the files, and no call of
//! the kernel runs under it.

use crate::constants::*;
use crate::{shared, threads};
use core::cell::UnsafeCell;
use core::ffi::c_int;
use core::sync::atomic::Ordering;
use posix_fs::Target;
use posix_sync::LayerLock;
use posix_thread::flag;
use posix_timerfd::State;
use posix_types::Timespec;
use rt::abi::Error;
use rt::handle::{Channel, Handle, Timer};
use rt::sys;

/// The timerfds of a process.
pub const TIMERFDS: usize = 32;

/// The clocks of `timerfd_create` (the numbers of Linux's time.h).
const CLOCK_BOOTTIME: c_int = 7;

/// The longest sleep of a wait for a deadline of the calendar, as `clock_nanosleep` has: a set
/// of the clock is noticed within it.
const LOOK_NS: u64 = 100_000_000;

/// The flags of `timerfd_settime`.
pub const TFD_TIMER_ABSTIME: c_int = 1;
pub const TFD_TIMER_CANCEL_ON_SET: c_int = 2;

#[derive(Clone, Copy)]
struct Slot {
    used: bool,
    nonblock: bool,
    realtime: bool,
    /// The deadline is a time of the calendar.
    calendar: bool,
    /// Grows each time the slot is given, so that a stale number is none.
    generation: u32,
    state: State,
}
impl Slot {
    const EMPTY: Slot = Slot {
        used: false,
        nonblock: false,
        realtime: false,
        calendar: false,
        generation: 0,
        state: State::DISARMED,
    };
}

struct Table(UnsafeCell<[Slot; TIMERFDS]>);
// SAFETY: every access is under `LOCK`.
unsafe impl Sync for Table {}
static TABLE: Table = Table(UnsafeCell::new([Slot::EMPTY; TIMERFDS]));
static LOCK: LayerLock = LayerLock::raising();

fn locked<R>(f: impl FnOnce(&mut [Slot; TIMERFDS]) -> R) -> R {
    let _guard = LOCK.lock();
    // SAFETY: the lock gives this borrow alone.
    f(unsafe { &mut *TABLE.0.get() })
}

fn now() -> u64 {
    rt::time::ticks_to_ns(rt::time::now())
}

/// The time on both scales. The calendar is read, outside the lock, for a timerfd of
/// CLOCK_REALTIME.
#[derive(Clone, Copy)]
struct Moment {
    mono: u64,
    calendar: Option<(proto_clock::page::Anchor, u64)>,
}

impl Moment {
    fn of(id: u32) -> Result<Moment, i32> {
        if !locked(|table| slot(table, id).map(|s| s.realtime))? {
            return Ok(Moment {
                mono: now(),
                calendar: None,
            });
        }
        let (anchor, mono) = crate::clock::realtime_anchor()?;
        let calendar = anchor
            .realtime_ns(mono)
            .map_or(0, |ns| ns.clamp(0, i128::from(u64::MAX)) as u64);
        Ok(Moment {
            mono,
            calendar: Some((anchor, calendar)),
        })
    }

    /// The time the state of `slot` is read at.
    fn on(&self, slot: &Slot) -> u64 {
        match self.calendar {
            Some((_, calendar)) if slot.calendar => calendar,
            _ => self.mono,
        }
    }

    /// The instant of the counter a wait for the deadline of `slot` sleeps to, when armed.
    fn wake(&self, slot: &Slot) -> Option<u64> {
        let deadline = slot.state.is_armed().then(|| slot.state.deadline())?;
        Some(match self.calendar {
            Some((anchor, _)) if slot.calendar => anchor
                .when(i128::from(deadline))
                .unwrap_or(u64::MAX)
                .min(self.mono.saturating_add(LOOK_NS)),
            _ => deadline,
        })
    }
}

/// The place of the timerfd `id`, when it is live.
fn slot(table: &mut [Slot; TIMERFDS], id: u32) -> Result<&mut Slot, i32> {
    let slot = table.get_mut((id & 0xff) as usize).ok_or(EBADF)?;
    if slot.used && slot.generation == id >> 8 {
        Ok(slot)
    } else {
        Err(EBADF)
    }
}

fn give(table: &mut [Slot; TIMERFDS], realtime: bool, nonblock: bool, state: State) -> Option<u32> {
    let (k, slot) = table.iter_mut().enumerate().find(|(_, s)| !s.used)?;
    let generation = match (slot.generation + 1) & 0xff_ffff {
        0 => 1,
        g => g,
    };
    *slot = Slot {
        used: true,
        nonblock,
        realtime,
        calendar: false,
        generation,
        state,
    };
    Some(k as u32 | generation << 8)
}

fn insert(id: u32, close_on_exec: bool) -> Result<c_int, i32> {
    let flags = posix_fs::DescriptorFlags {
        close_on_exec,
        close_on_fork: false,
    };
    let inserted = shared::growing(|files| {
        files
            .insert(Target::Timerfd(id), flags)
            .map(|fd| fd as c_int)
            .map_err(shared::page_error)
    });
    if inserted.is_err() {
        release(id);
    }
    inserted
}

/// timerfd_create: `clock` is CLOCK_REALTIME or CLOCK_MONOTONIC, or CLOCK_BOOTTIME (the same as
/// the monotonic clock, the system does not sleep); the `*_ALARM` clocks are EINVAL, a system
/// cannot be woken here. `flags` are O_CLOEXEC and O_NONBLOCK of the layer; EINVAL for another.
/// EMFILE when the table of the process is full.
pub fn create(clock: c_int, flags: c_int) -> Result<c_int, i32> {
    if flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
        return Err(EINVAL);
    }
    let realtime = match clock {
        crate::clock::CLOCK_REALTIME => true,
        crate::clock::CLOCK_MONOTONIC | CLOCK_BOOTTIME => false,
        _ => return Err(EINVAL),
    };
    let id = locked(|table| give(table, realtime, flags & O_NONBLOCK != 0, State::DISARMED))
        .ok_or(EMFILE)?;
    insert(id, flags & O_CLOEXEC != 0)
}

/// The timerfd a descriptor names: EBADF for none, EINVAL for a descriptor of another kind.
fn timerfd_of(fd: c_int) -> Result<u32, i32> {
    if fd < 0 {
        return Err(EBADF);
    }
    let target = shared::with_descriptors(&[fd as u32], |files| {
        files.target(fd as u32).map_err(crate::error)
    })?;
    match target {
        Target::Timerfd(id) => Ok(id),
        _ => Err(EINVAL),
    }
}

fn timespec(ns: u64) -> Timespec {
    Timespec {
        tv_sec: (ns / 1_000_000_000) as i64,
        tv_nsec: (ns % 1_000_000_000) as i64,
    }
}

fn spec(setting: posix_timerfd::Setting) -> crate::timers::Spec {
    crate::timers::Spec {
        interval: timespec(setting.period),
        value: timespec(setting.value),
    }
}

/// timerfd_gettime: the time left to the next expiration (always relative) and the period; zeros
/// for a timer that is not set or expired once.
pub fn gettime(fd: c_int) -> Result<crate::timers::Spec, i32> {
    let id = timerfd_of(fd)?;
    let moment = Moment::of(id)?;
    locked(|table| {
        let slot = slot(table, id)?;
        Ok(spec(slot.state.setting(moment.on(slot))))
    })
}

/// timerfd_settime: replaces the setting (a zero `value` disarms) and returns the one before. A
/// set clears the count of expirations. With TFD_TIMER_ABSTIME `new.value` is a time on the
/// clock of the timer, and one of CLOCK_REALTIME stays on the calendar.
/// TFD_TIMER_CANCEL_ON_SET is EINVAL.
pub fn settime(
    fd: c_int,
    flags: c_int,
    new: crate::timers::Spec,
) -> Result<crate::timers::Spec, i32> {
    if flags & !(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET) != 0
        || flags & TFD_TIMER_CANCEL_ON_SET != 0
    {
        return Err(EINVAL);
    }
    let id = timerfd_of(fd)?;
    let value = posix_timerfd::nanoseconds(new.value.tv_sec, new.value.tv_nsec).ok_or(EINVAL)?;
    let period =
        posix_timerfd::nanoseconds(new.interval.tv_sec, new.interval.tv_nsec).ok_or(EINVAL)?;
    let absolute = flags & TFD_TIMER_ABSTIME != 0;
    // The calendar is read before the lock: it may ask a service.
    let moment = Moment::of(id)?;
    let before = locked(|table| {
        let slot = slot(table, id)?;
        let before = slot.state.setting(moment.on(slot));
        slot.calendar = absolute && slot.realtime && value != 0;
        let at = moment.on(slot);
        let setting = (value != 0).then(|| {
            let deadline = if absolute {
                value
            } else {
                posix_timerfd::relative(at, value)
            };
            (deadline, period)
        });
        slot.state.set(at, setting);
        Ok::<_, i32>(before)
    })?;
    wake_waiters();
    Ok(spec(before))
}

/// What a look at a timerfd found.
enum Taken {
    Count(u64),
    /// Nothing expired: the deadline to wait for, when armed.
    Empty {
        nonblock: bool,
        deadline: Option<u64>,
    },
}

fn take(id: u32) -> Result<Taken, i32> {
    let moment = Moment::of(id)?;
    locked(|table| {
        let slot = slot(table, id)?;
        Ok(match slot.state.take(moment.on(slot)) {
            Some(count) => Taken::Count(count),
            None => Taken::Empty {
                nonblock: slot.nonblock,
                deadline: moment.wake(slot),
            },
        })
    })
}

/// read of 8 bytes: the count of expirations since the last read or set, and the timer moves on;
/// `size` is the room of the caller's buffer. EINVAL for a buffer under 8 bytes; EAGAIN with
/// O_NONBLOCK, otherwise the read waits for the deadline. A caught signal ends the wait with
/// EINTR unless its handler is SA_RESTART (then it waits again), and a request of cancellation
/// ends it.
pub fn read(id: u32, size: usize) -> Result<u64, i32> {
    if size < 8 {
        return Err(EINVAL);
    }
    match take(id)? {
        Taken::Count(count) => Ok(count),
        Taken::Empty { nonblock: true, .. } => Err(EAGAIN),
        Taken::Empty { .. } => wait(id),
    }
}

/// The blocking read: sleeps on the thread's channel with its own timer set to the deadline.
#[inline(never)]
fn wait(id: u32) -> Result<u64, i32> {
    let point = threads::cancel::Point::begin();
    let block = threads::own_block();
    let _outer = crate::long::OuterRestart::enter(&block.flags);
    let channel =
        Handle::<Channel>::borrowed(rt::abi::Handle(block.channel.load(Ordering::Relaxed)));
    // A handler that sleeps itself may make the timer again (posix_sync::wait_timer): the number
    // is read at each use.
    posix_sync::wait_timer(block);
    let timer = || Handle::<Timer>::borrowed(rt::abi::Handle(block.timer.load(Ordering::Relaxed)));
    let result = loop {
        // The flag before the look at the state: a set of another thread after the look sees it
        // and tells the channel, and the telling stays on the channel until the receive.
        block.flags.fetch_or(flag::TIMERFD_WAIT, Ordering::SeqCst);
        let deadline = match take(id) {
            Ok(Taken::Count(count)) => break Ok(count),
            Ok(Taken::Empty { deadline, .. }) => deadline,
            Err(errno) => break Err(errno),
        };
        if crate::long::ending(&block.flags, true) {
            break Err(EINTR);
        }
        #[cfg(feature = "thread-probe")]
        crate::signals::probe_gap();
        let Ok(guard) = rt::upcall::defer_entries() else {
            break Err(EIO);
        };
        // A handler that ran since the look above left no entry behind.
        if !cfg!(feature = "break-timerfd-late-restart") && crate::long::ending(&block.flags, true)
        {
            drop(guard);
            break Err(EINTR);
        }
        if let Some(deadline) = deadline {
            let _ = sys::timer_set(&timer(), deadline);
        }
        let got = crate::fast::receive(&channel);
        drop(guard);
        match got {
            Ok(_) | Err(Error::Interrupted) => {}
            Err(_) => break Err(EIO),
        }
    };
    block.flags.fetch_and(!flag::TIMERFD_WAIT, Ordering::SeqCst);
    let _ = sys::timer_cancel(&timer());
    point.finish();
    result
}

/// Tells the channel of each other thread that waits on a timerfd to look at it again.
fn wake_waiters() {
    let own = threads::own_block() as *const posix_thread::Block;
    threads::each_block(|block| {
        if !core::ptr::eq(block, own)
            && block.end.load(Ordering::SeqCst) == 0
            && block.flags.load(Ordering::SeqCst) & flag::TIMERFD_WAIT != 0
        {
            let channel =
                Handle::<Channel>::borrowed(rt::abi::Handle(block.channel.load(Ordering::Relaxed)));
            let _ = sys::notify(&channel, posix_sync::bit::WAKE);
        }
    });
}

/// What a wait needs to know of a timerfd in its set.
#[derive(Clone, Copy)]
pub(crate) struct Look {
    /// A read would find an expiration.
    pub ready: bool,
    /// The deadline to wake at when it is not ready yet (None when it is not armed).
    pub deadline: Option<u64>,
}

/// A look at the timerfd `id` at the time `at`, for a poll, a select or an epoll wait.
pub(crate) fn look(id: u32, at: u64) -> Look {
    let gone = Look {
        ready: false,
        deadline: None,
    };
    let Ok(mut moment) = Moment::of(id) else {
        return gone;
    };
    if moment.calendar.is_none() {
        moment.mono = at;
    }
    locked(|table| match slot(table, id) {
        Ok(slot) if slot.state.ready(moment.on(slot)) => Look {
            ready: true,
            deadline: None,
        },
        Ok(slot) => Look {
            ready: false,
            deadline: moment.wake(slot),
        },
        Err(_) => gone,
    })
}

/// F_GETFL (`set` None) or F_SETFL of a timerfd: O_RDWR with its O_NONBLOCK, or 0 once set.
pub(crate) fn status_flags(id: u32, set: Option<c_int>) -> Result<c_int, i32> {
    locked(|table| {
        let slot = slot(table, id)?;
        Ok(match set {
            None => O_RDWR | if slot.nonblock { O_NONBLOCK } else { 0 },
            Some(flags) => {
                slot.nonblock = flags & O_NONBLOCK != 0;
                0
            }
        })
    })
}

/// The last descriptor of the timerfd closed: its place is free.
pub fn release(id: u32) {
    locked(|table| {
        if let Ok(slot) = slot(table, id) {
            let generation = slot.generation;
            *slot = Slot::EMPTY;
            slot.generation = generation;
        }
    });
}

/// What an exec carries of the timerfd `id` (`proto_loader::Names::Timerfd`): the word, the
/// deadline and the period.
pub(crate) fn carried(id: u32) -> Option<(u32, u64, u64)> {
    locked(|table| {
        let slot = slot(table, id).ok()?;
        let clock = if slot.realtime {
            proto_loader::TIMERFD_REALTIME
        } else {
            proto_loader::TIMERFD_MONOTONIC
        };
        let mut word = clock;
        if slot.nonblock {
            word |= proto_loader::TIMERFD_NONBLOCK;
        }
        if slot.state.is_armed() {
            word |= proto_loader::TIMERFD_ARMED;
            if slot.calendar {
                word |= proto_loader::TIMERFD_CALENDAR;
            }
            Some((word, slot.state.deadline(), slot.state.period()))
        } else {
            Some((word, 0, 0))
        }
    })
}

/// The timerfd of a new image made from what the old one carried: its number, or None when the
/// table is full.
pub fn inherit(word: u32, deadline: u64, period: u64) -> Option<u32> {
    let state = if word & proto_loader::TIMERFD_ARMED != 0 {
        State::armed(deadline, period)
    } else {
        State::DISARMED
    };
    locked(|table| {
        let id = give(
            table,
            word & proto_loader::TIMERFD_CLOCK_MASK == proto_loader::TIMERFD_REALTIME,
            word & proto_loader::TIMERFD_NONBLOCK != 0,
            state,
        )?;
        slot(table, id).ok()?.calendar = word & proto_loader::TIMERFD_CALENDAR != 0;
        Some(id)
    })
}
