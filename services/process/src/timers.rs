// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The timers of processes: the alarm of a process (`alarm`,
//! ITIMER_REAL) and the timers of `timer_create`, in one table of the
//! service. A deadline lies on the scale of the kernel's `clock_now`
//! (nanoseconds), or, for a timer armed with an absolute time of
//! CLOCK_REALTIME, on the calendar: such a timer is due when the calendar
//! reaches it, however the calendar is slewed or set meanwhile. One kernel
//! timer serves the whole table: the service arms it at the earliest
//! deadline of the two scales (`earliest`, the calendar one turned into the
//! kernel's scale with the clock's page), arms it again when the clock
//! service tells of a change, and, when it fires, takes at
//! most EXPIRY_BUDGET of expired timers a step (`pass`, `expire`), so a
//! step stays bounded however many are due. A step walks the armed places
//! only, once: their bits stand in four maps (timers of root or of other
//! users, on the kernel's scale or on the calendar) and the instant of the
//! next look at each in an array beside them (stafeto#1944). No operation
//! calls the kernel.
//!
//! The due timers of root go first, the one due longest first. The timers of
//! all other users share one step of EXPIRY_BUDGET in each PACE_NS, with no
//! catching up, the users by turns: their number and periods take a bounded
//! share of the processor. A place of ROOT_SLOTS is never theirs.
//!
//! A timer on the processor time of its process has a place here as well
//! (`create_external`): the helper of the library keeps its deadline, tells
//! the service of each expiry (`fire`), and the service sends the signal
//! the way it does for the timers it keeps (code SI_TIMER, merging with a
//! signal that waits, the overrun count of `account`). The place counts in
//! the timers of the process.

/// The level of the places of the service's own repeating work in its queue:
/// the expired timers, the steps of walks and of the terminal. It stands above
/// every program and below every service that calls this one, so that a request
/// waits for one step at most (stafeto#1944). A notice at this level leaves the
/// service, whose own level is `level`, at that level.
pub const fn own_places(level: u8) -> u8 {
    if cfg!(feature = "break-own-steps-above-services") {
        level
    } else {
        levels::SERVICE_LOW
    }
}
/// The places of the table, for the timers of all processes.
pub const SLOTS: usize = 192;
/// The alarm of each record has a place of its own after the table, so that
/// no number of timers takes it (`alarm` has no error to give).
pub const ALARMS: usize = 256;
/// The places of SLOTS that only processes of root may fill, so that the
/// timers of other users never leave root without one.
pub const ROOT_SLOTS: usize = 32;
/// The timers of users other than root share one step in this many
/// nanoseconds, counted from the start of the step before.
pub const PACE_NS: u64 = 1_000_000;
/// The nearest looks at armed timers: on the kernel's scale and on the
/// calendar.
type Looks = (Option<u64>, Option<u64>);
/// The places of both kinds, and the words of a map with a bit for each.
const PLACES: usize = SLOTS + ALARMS;
const WORDS: usize = PLACES.div_ceil(64);
/// The maps of the armed places: CALENDAR added to the class of the owner.
const ROOT: usize = 0;
const OTHERS: usize = 2;
const CALENDAR: usize = 1;
/// The timers a process makes with `timer_create` (the alarm is one more).
pub const PER_PROCESS: usize = 32;
/// What a notification of the kernel's timer may spend: an ordinary signal
/// costs 1, a signal that stops or ends a process (SIGKILL, SIGSTOP, the
/// job signals: a call of the kernel and a report to the parent) costs
/// DEAR_COST. Four of the first took about 11,000 ticks, four of the second
/// 24,000 (term B is 20,410); with the cost of 2 a step takes two of them at
/// most and 16,197 ticks in the steps probe (the limit with a reserve is 18,369).
pub const EXPIRY_BUDGET: usize = 4;
pub const DEAR_COST: usize = 2;
/// DELAYTIMER_MAX: the overrun count stops here.
pub const DELAYTIMER_MAX: u32 = i32::MAX as u32;
/// The least time between two looks of the service at a periodic timer, in
/// nanoseconds: a timer that fires more often would hold the service. The
/// interval of such a timer stays what the program set; the expirations the
/// service did not look at are counted at the next look (`expire`), so that
/// the overrun count follows the interval.
pub const MIN_INTERVAL: u64 = 1_000_000;
/// A deadline farther than this from now is set at this distance (about
/// 146 years), so that the arithmetic of the kernel's timer never wraps.
pub const HORIZON: u64 = 1 << 62;

/// The time on both scales, taken together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    /// The kernel's `clock_now`, ns.
    pub mono: u64,
    /// CLOCK_REALTIME, ns since 1970 (0 before).
    pub calendar: u64,
}

impl Now {
    fn on(self, real: bool) -> u64 {
        if real { self.calendar } else { self.mono }
    }
}

/// What `expire` found of one timer that was due.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expired {
    /// The signal to send, 0 for SIGEV_NONE.
    pub signal: u8,
    /// The bytes of sigval the timer was made with.
    pub value: u64,
    /// Whether it is the alarm of the process (code SI_KERNEL) and not a
    /// timer of `timer_create` (SI_TIMER).
    pub alarm: bool,
    /// The record that owns it.
    pub owner: u8,
    /// How many times it expired since the last look, at least 1.
    pub count: u64,
    /// The place, for `account`.
    pub slot: usize,
}

#[derive(Clone, Copy)]
struct Slot {
    used: bool,
    alarm: bool,
    armed: bool,
    owner: u8,
    signal: u8,
    /// The overrun count of the signal that waits now, and of the one before
    /// it (the last that was delivered, which `timer_getoverrun` shows while
    /// the current one waits).
    overrun: u32,
    last: u32,
    /// The signal is one nobody takes (`account`): its expirations since the
    /// first count as overruns of it.
    unseen: bool,
    /// The deadline is an absolute time of CLOCK_REALTIME, and the interval
    /// counts on the calendar.
    real: bool,
    /// The library keeps the deadline (a timer on processor time): the place
    /// is never armed here and `fire` tells of an expiry.
    external: bool,
    deadline: u64,
    interval: u64,
    /// The service does not look at the timer before this time: a periodic
    /// timer with an interval below MIN_INTERVAL waits that long between
    /// looks.
    not_before: u64,
    value: u64,
}

const FREE: Slot = Slot {
    used: false,
    alarm: false,
    armed: false,
    owner: 0,
    signal: 0,
    overrun: 0,
    last: 0,
    unseen: false,
    real: false,
    external: false,
    deadline: 0,
    interval: 0,
    not_before: 0,
    value: 0,
};

/// The table.
pub struct Timers {
    slots: [Slot; SLOTS + ALARMS],
    /// The generation of each place, in the high bits of an id: an id of a
    /// timer that went names nothing even when its place is used again.
    generation: [u32; SLOTS],
    /// The next look at each armed place: the later of the deadline and
    /// `not_before` on the kernel's scale, or the deadline on the calendar.
    key: [u64; PLACES],
    /// The armed places, each in one of four maps (class of the owner, scale).
    armed: [[u64; WORDS]; 4],
    /// The real user of each record, as `classify` last told it. A record
    /// whose user is not 0 stands in the maps of the other users.
    uid: [u32; 256],
    /// No armed timer of another user is looked at sooner than this: a walk
    /// that leaves their maps out goes by it.
    others_next: Looks,
    /// The next step of ordinary timers starts at this time of the kernel's
    /// scale at the soonest.
    paced_until: u64,
    /// The user the last step of ordinary timers served first.
    turn: u32,
}

/// What one walk over the armed places finds.
#[derive(Clone, Copy, Debug)]
pub struct Pass {
    /// The places of up to EXPIRY_BUDGET due timers, the one due longest first.
    pub list: [usize; EXPIRY_BUDGET],
    pub count: usize,
    /// The nearest looks at the armed timers of root left out of the list and
    /// at those of other users.
    root: Looks,
    others: Looks,
    /// The walk went through the maps of the other users.
    open: bool,
    /// The user whose timer is the first of theirs in the list.
    first: Option<u32>,
}

/// Up to EXPIRY_BUDGET due places, by the instant each became due and then by place.
#[derive(Clone, Copy)]
struct Oldest {
    places: [usize; EXPIRY_BUDGET],
    since: [u64; EXPIRY_BUDGET],
    count: usize,
}

impl Oldest {
    const EMPTY: Self = Self {
        places: [0; EXPIRY_BUDGET],
        since: [0; EXPIRY_BUDGET],
        count: 0,
    };

    /// Takes `place`, due since `since`, into the list; the place that does
    /// not fit, if one is left out.
    fn add(&mut self, since: u64, place: usize) -> Option<usize> {
        // Most of a long due list does not fit: one comparison tells.
        let last = EXPIRY_BUDGET - 1;
        if self.count == EXPIRY_BUDGET && (since, place) > (self.since[last], self.places[last]) {
            return Some(place);
        }
        let mut at = self.count;
        while at > 0 && (self.since[at - 1], self.places[at - 1]) > (since, place) {
            at -= 1;
        }
        if at >= EXPIRY_BUDGET {
            return Some(place);
        }
        let out = (self.count == EXPIRY_BUDGET).then(|| self.places[EXPIRY_BUDGET - 1]);
        for k in (at..self.count.min(EXPIRY_BUDGET - 1)).rev() {
            self.places[k + 1] = self.places[k];
            self.since[k + 1] = self.since[k];
        }
        self.places[at] = place;
        self.since[at] = since;
        self.count = (self.count + 1).min(EXPIRY_BUDGET);
        out
    }
}

/// The due places of other users that a walk holds: up to EXPIRY_BUDGET of
/// each of the EXPIRY_BUDGET users that come first in turn. The entry of an
/// owner is searched once and remembered.
struct Users {
    held: [(u32, Oldest); EXPIRY_BUDGET],
    listed: usize,
    /// The entry of each owner, ENTRY_UNKNOWN before the search and
    /// ENTRY_NONE when its user comes too late in turn.
    entry: [u8; 256],
    /// A due place was left out.
    left: bool,
}

const ENTRY_UNKNOWN: u8 = 0xFF;
const ENTRY_NONE: u8 = 0xFE;

impl Users {
    fn new() -> Self {
        Self {
            held: [(u32::MAX, Oldest::EMPTY); EXPIRY_BUDGET],
            listed: 0,
            entry: [ENTRY_UNKNOWN; 256],
            left: false,
        }
    }

    fn add(&mut self, owner: u8, since: u64, place: usize, turn_of: impl Fn(u8) -> u32) {
        let mut at = self.entry[usize::from(owner)];
        if at == ENTRY_UNKNOWN {
            at = self.find(turn_of(owner));
            self.entry[usize::from(owner)] = at;
        }
        // A user that comes too late has no entry; a full one drops a place.
        let left = at == ENTRY_NONE || self.held[usize::from(at)].1.add(since, place).is_some();
        self.left |= left;
    }

    /// The entry of the user at `turn`: its own, a free one, or the one of
    /// the user that comes last, when that one comes later.
    fn find(&mut self, turn: u32) -> u8 {
        let held = &self.held[..self.listed];
        if let Some(at) = held.iter().position(|(t, _)| *t == turn) {
            return at as u8;
        }
        if self.listed < EXPIRY_BUDGET {
            self.held[self.listed].0 = turn;
            self.listed += 1;
            return (self.listed - 1) as u8;
        }
        let mut last = 0;
        for k in 1..EXPIRY_BUDGET {
            if self.held[k].0 > self.held[last].0 {
                last = k;
            }
        }
        if self.held[last].0 < turn {
            return ENTRY_NONE;
        }
        // The user that was last goes: what the owners are remembered as
        // goes with it.
        self.held[last] = (turn, Oldest::EMPTY);
        self.entry = [ENTRY_UNKNOWN; 256];
        self.left = true;
        last as u8
    }

    /// How many places the entries hold.
    fn held(&self) -> usize {
        self.held[..self.listed].iter().map(|(_, o)| o.count).sum()
    }

    /// Fills `list` from `count` on, the users by turns and each user's due
    /// longest first; how many it took, and the turn of the first user.
    fn fill(&mut self, list: &mut [usize; EXPIRY_BUDGET], count: &mut usize) -> (usize, u32) {
        let held = &mut self.held[..self.listed];
        held.sort_unstable_by_key(|(turn, _)| *turn);
        let from = *count;
        for round in 0..EXPIRY_BUDGET {
            for (_, places) in held.iter() {
                if round < places.count && *count < EXPIRY_BUDGET {
                    list[*count] = places.places[round];
                    *count += 1;
                }
            }
        }
        (*count - from, held.first().map_or(0, |(turn, _)| *turn))
    }
}

fn nearer(nearest: &mut Option<u64>, at: u64) {
    *nearest = Some(nearest.map_or(at, |n| n.min(at)));
}

fn nearest_of(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Why a call of the table failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    /// No place, or the process holds PER_PROCESS timers already.
    Again,
    /// No timer of that id belongs to the process.
    Invalid,
}

/// The time left and the interval of a timer, in nanoseconds; both 0 for
/// a timer that is not armed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Setting {
    pub remaining: u64,
    pub interval: u64,
}

impl Default for Timers {
    fn default() -> Self {
        Self::new()
    }
}

impl Timers {
    pub const fn new() -> Self {
        Self {
            slots: [FREE; PLACES],
            generation: [0; SLOTS],
            key: [0; PLACES],
            armed: [[0; WORDS]; 4],
            uid: [0; 256],
            others_next: (None, None),
            paced_until: 0,
            turn: 0,
        }
    }

    /// Puts `slot` into the map and the key its state asks for, or out of
    /// every map. Every change of `armed`, `real`, `deadline`, `not_before`
    /// and of the class of an owner ends here.
    fn index(&mut self, slot: usize) {
        let (word, bit) = (slot / 64, 1u64 << (slot % 64));
        for map in &mut self.armed {
            map[word] &= !bit;
        }
        let s = &self.slots[slot];
        if !(s.used && s.armed) {
            return;
        }
        let class = if self.is_root(s.owner) { ROOT } else { OTHERS };
        let (scale, key) = if s.real {
            (CALENDAR, s.deadline)
        } else {
            (0, s.deadline.max(s.not_before))
        };
        self.key[slot] = key;
        self.armed[class + scale][word] |= bit;
        if class == OTHERS {
            let next = if scale == CALENDAR {
                &mut self.others_next.1
            } else {
                &mut self.others_next.0
            };
            nearer(next, key);
        }
    }

    fn is_root(&self, owner: u8) -> bool {
        self.uid[usize::from(owner)] == 0
    }

    /// Whether a process of a user other than root may take one more place:
    /// they hold SLOTS - ROOT_SLOTS places together at most.
    pub fn ordinary_room(&self) -> bool {
        let held = self.slots[..SLOTS]
            .iter()
            .filter(|s| s.used && !self.is_root(s.owner))
            .count();
        held < SLOTS - ROOT_SLOTS
    }

    /// The time before which no step takes a timer of an ordinary user.
    fn gate(&self) -> u64 {
        if cfg!(feature = "break-timer-pacing-off") {
            0
        } else {
            self.paced_until
        }
    }

    /// Records the real user of `owner`: at the arming of a timer and at a
    /// change of the user. The one way it changes, so that the maps follow.
    pub fn classify(&mut self, owner: u8, uid: u32) {
        let old = core::mem::replace(&mut self.uid[usize::from(owner)], uid);
        if (old == 0) == (uid == 0) {
            return;
        }
        for slot in 0..PLACES {
            if self.slots[slot].used && self.slots[slot].owner == owner {
                self.index(slot);
            }
        }
    }

    /// The id of the timer in `slot`: its generation above 8 bits of place.
    fn id(&self, slot: usize) -> u32 {
        self.generation[slot] << 8 | slot as u32
    }

    /// The place of the timer `id` of `owner`.
    fn find(&self, owner: u8, id: u32) -> Option<usize> {
        let slot = (id & 0xFF) as usize;
        if slot >= SLOTS {
            return None;
        }
        let s = &self.slots[slot];
        (s.used && !s.alarm && s.owner == owner && self.id(slot) == id).then_some(slot)
    }

    fn alarm_of(&self, owner: u8) -> Option<usize> {
        let slot = SLOTS + usize::from(owner);
        self.slots[slot].used.then_some(slot)
    }

    fn take(&mut self, owner: u8, alarm: bool) -> Result<usize, Fail> {
        if alarm {
            let slot = SLOTS + usize::from(owner);
            self.slots[slot] = Slot {
                used: true,
                alarm,
                owner,
                ..FREE
            };
            return Ok(slot);
        }
        let slot = self.slots[..SLOTS]
            .iter()
            .position(|s| !s.used)
            .ok_or(Fail::Again)?;
        // The generation counts 24 bits and skips 0, so that an id is never 0.
        let mut generation = (self.generation[slot] + 1) & 0x00FF_FFFF;
        if generation == 0 {
            generation = 1;
        }
        self.generation[slot] = generation;
        self.slots[slot] = Slot {
            used: true,
            alarm,
            owner,
            ..FREE
        };
        Ok(slot)
    }

    /// A timer of `owner` that sends `signal` (0: none) with `value`, or
    /// with its own id as the value when `own_id`; its id. Again past
    /// PER_PROCESS timers of the owner or with the table full.
    pub fn create(&mut self, owner: u8, signal: u8, value: u64, own_id: bool) -> Result<u32, Fail> {
        self.make(owner, signal, value, own_id, false)
    }

    /// A place for a timer on processor time of `owner` that sends `signal`
    /// with `value`, whose expiries the library tells (`fire`); its id.
    pub fn create_external(&mut self, owner: u8, signal: u8, value: u64) -> Result<u32, Fail> {
        self.make(owner, signal, value, false, true)
    }

    fn make(
        &mut self,
        owner: u8,
        signal: u8,
        value: u64,
        own_id: bool,
        external: bool,
    ) -> Result<u32, Fail> {
        let held = self
            .slots
            .iter()
            .filter(|s| s.used && !s.alarm && s.owner == owner)
            .count();
        if held >= PER_PROCESS {
            return Err(Fail::Again);
        }
        let slot = self.take(owner, false)?;
        let id = self.id(slot);
        self.slots[slot].signal = signal;
        self.slots[slot].external = external;
        self.slots[slot].value = if own_id { u64::from(id) } else { value };
        Ok(id)
    }

    /// The library tells that the timer `id` of `owner`, a place made with
    /// `create_external`, expired `count` times (at least 1) since its last
    /// word: what `expire` gives for a timer the service keeps. Invalid for
    /// any other timer.
    pub fn fire(&self, owner: u8, id: u32, count: u64) -> Result<Expired, Fail> {
        let slot = self.find(owner, id).ok_or(Fail::Invalid)?;
        let s = &self.slots[slot];
        if !s.external || count == 0 {
            return Err(Fail::Invalid);
        }
        Ok(Expired {
            signal: s.signal,
            value: s.value,
            alarm: false,
            owner: s.owner,
            count,
            slot,
        })
    }

    /// Deletes the timer `id` of `owner`.
    pub fn delete(&mut self, owner: u8, id: u32) -> Result<(), Fail> {
        let slot = self.find(owner, id).ok_or(Fail::Invalid)?;
        self.slots[slot] = FREE;
        self.index(slot);
        Ok(())
    }

    /// Whether the armed `slot` is due, and the instant of the kernel's
    /// scale it became due at (the order of expiry).
    fn expiry(slot: &Slot, now: Now) -> Option<u64> {
        let at = if slot.real {
            now.mono
                .saturating_sub(now.calendar.checked_sub(slot.deadline)?)
        } else {
            slot.deadline
        };
        let at = at.max(slot.not_before);
        (at <= now.mono).then_some(at)
    }

    fn setting(slot: &Slot, now: Now) -> Setting {
        let now = now.on(slot.real);
        if slot.armed {
            // An armed timer never reads 0 (0 means disarmed). A deadline that
            // has passed and is not yet taken (the service is late) leaves a
            // periodic timer the rest of its current interval, the time to
            // its next expiry; a timer of one shot has its signal on the way
            // and shows the least time, 1 ns.
            let remaining = if now < slot.deadline {
                slot.deadline - now
            } else if slot.interval > 0 {
                slot.interval - (now - slot.deadline) % slot.interval
            } else {
                1
            };
            Setting {
                remaining,
                interval: slot.interval,
            }
        } else {
            Setting::default()
        }
    }

    fn arm(slot: &mut Slot, deadline: Option<u64>, interval: u64, now: Now, real: bool) {
        slot.real = real && deadline.is_some();
        let now = now.on(slot.real);
        match deadline {
            None => {
                slot.armed = false;
                slot.interval = 0;
            }
            Some(deadline) => {
                slot.armed = true;
                slot.deadline = deadline.min(now.saturating_add(HORIZON));
                slot.interval = interval.min(HORIZON);
                slot.not_before = 0;
            }
        }
        // A new setting starts a new signal: no overrun carries over.
        slot.overrun = 0;
        slot.last = 0;
        slot.unseen = false;
    }

    /// Arms the timer `id` of `owner` at `deadline` (None: disarms) with
    /// `interval` (0: once), on the calendar when `real`; the setting before.
    pub fn set(
        &mut self,
        owner: u8,
        id: u32,
        deadline: Option<u64>,
        interval: u64,
        now: Now,
        real: bool,
    ) -> Result<Setting, Fail> {
        let slot = self.find(owner, id).ok_or(Fail::Invalid)?;
        let old = Self::setting(&self.slots[slot], now);
        Self::arm(&mut self.slots[slot], deadline, interval, now, real);
        self.index(slot);
        Ok(old)
    }

    /// The setting of the timer `id` of `owner`.
    pub fn get(&self, owner: u8, id: u32, now: Now) -> Result<Setting, Fail> {
        let slot = self.find(owner, id).ok_or(Fail::Invalid)?;
        Ok(Self::setting(&self.slots[slot], now))
    }

    /// The overrun count of the timer `id` of `owner`.
    /// While the signal of the timer waits (`waiting`) it is the count of the
    /// signal delivered before; else the count of the one delivered last.
    pub fn overrun(&self, owner: u8, id: u32, waiting: bool) -> Result<u32, Fail> {
        let slot = self.find(owner, id).ok_or(Fail::Invalid)?;
        let s = &self.slots[slot];
        Ok(if waiting { s.last } else { s.overrun })
    }

    /// The signal of the timer `id` of `owner`.
    pub fn signal_of_id(&self, owner: u8, id: u32) -> Result<u8, Fail> {
        let slot = self.find(owner, id).ok_or(Fail::Invalid)?;
        Ok(self.slots[slot].signal)
    }

    /// Arms the alarm of `owner` (None: disarms) with `interval`; the
    /// setting before. A disarmed alarm gives its place back.
    pub fn alarm(
        &mut self,
        owner: u8,
        deadline: Option<u64>,
        interval: u64,
        now: Now,
    ) -> Result<Setting, Fail> {
        let Some(slot) = self.alarm_of(owner) else {
            let Some(deadline) = deadline else {
                return Ok(Setting::default());
            };
            let slot = self.take(owner, true)?;
            self.slots[slot].signal = proto_process::SIGALRM;
            Self::arm(&mut self.slots[slot], Some(deadline), interval, now, false);
            self.index(slot);
            return Ok(Setting::default());
        };
        let old = Self::setting(&self.slots[slot], now);
        if deadline.is_none() {
            self.slots[slot] = FREE;
        } else {
            Self::arm(&mut self.slots[slot], deadline, interval, now, false);
        }
        self.index(slot);
        Ok(old)
    }

    /// The setting of the alarm of `owner`.
    pub fn alarm_setting(&self, owner: u8, now: Now) -> Setting {
        self.alarm_of(owner).map_or(Setting::default(), |slot| {
            Self::setting(&self.slots[slot], now)
        })
    }

    /// Takes away what a process leaves: at its end all of it, at an exec
    /// the timers of `timer_create` (the alarm goes on in the new image).
    pub fn clear(&mut self, owner: u8, alarm_too: bool) {
        for slot in 0..PLACES {
            let s = &self.slots[slot];
            if s.used && s.owner == owner && (alarm_too || !s.alarm) {
                self.slots[slot] = FREE;
                self.index(slot);
            }
        }
    }

    /// One walk over the armed places at `now`: the due ones a step takes and
    /// the nearest looks at the rest. The maps of the other users are left
    /// out while the pace is closed or none of theirs is due.
    ///
    /// A due timer of another user that the step does not take costs little:
    /// the pace rounds its look anyway, so the walk only notes that one is
    /// left, and the look at the others is then wanted now.
    fn walk(&self, now: Now) -> Pass {
        let open = now.mono >= self.gate()
            && (self.others_next.0.is_some_and(|at| at <= now.mono)
                || self.others_next.1.is_some_and(|at| at <= now.calendar));
        let mut due = Oldest::EMPTY;
        let mut root: Looks = (None, None);
        let mut others: Looks = if open { (None, None) } else { self.others_next };
        let mut users = Users::new();
        for (map, words) in self.armed.iter().enumerate() {
            let ordinary = map & OTHERS != 0;
            if ordinary && !open {
                continue;
            }
            let on_calendar = map & CALENDAR != 0;
            let reached = if on_calendar { now.calendar } else { now.mono };
            let looks = if ordinary { &mut others } else { &mut root };
            for (word, &bits) in words.iter().enumerate() {
                let mut bits = bits;
                while bits != 0 {
                    let place = word * 64 + bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let key = self.key[place];
                    if key > reached {
                        // The key of a calendar timer is its deadline alone:
                        // its `not_before`, on the other scale, may be what it
                        // is looked at next by, even before it is due (a
                        // calendar set back). It is read from the place.
                        if on_calendar {
                            self.look(place, now, looks);
                        } else {
                            nearer(&mut looks.0, key);
                        }
                        continue;
                    }
                    let since = if on_calendar {
                        Self::expiry(&self.slots[place], now)
                    } else {
                        Some(key)
                    };
                    let Some(since) = since else {
                        self.look(place, now, looks);
                        continue;
                    };
                    if ordinary {
                        users.add(self.slots[place].owner, since, place, |owner| {
                            // The users after the one served first last time
                            // come first.
                            self.uid[usize::from(owner)]
                                .wrapping_sub(self.turn)
                                .wrapping_sub(1)
                        });
                    } else if let Some(out) = due.add(since, place) {
                        self.left_out(out, now, looks);
                    }
                }
            }
        }
        let mut list = due.places;
        let mut count = due.count;
        let of_root = count;
        let (taken, first) = users.fill(&mut list, &mut count);
        if users.left || taken < users.held() {
            nearer(&mut others.0, now.mono);
        }
        Pass {
            list,
            count,
            root,
            others,
            open,
            first: (count > of_root).then(|| first.wrapping_add(self.turn).wrapping_add(1)),
        }
    }

    /// The due places a step takes at `now` and the looks at the rest. A step
    /// with a timer of another user closes the pace for PACE_NS.
    pub fn pass(&mut self, now: Now) -> Pass {
        let pass = self.walk(now);
        if let Some(first) = pass.first {
            self.paced_until = now.mono.saturating_add(PACE_NS);
            self.turn = first;
        }
        pass
    }

    /// Joins the next look at `place`, if it is armed, to `looks`.
    fn look(&self, place: usize, now: Now, looks: &mut Looks) {
        let s = &self.slots[place];
        if !(s.used && s.armed) {
            return;
        }
        if !s.real {
            nearer(&mut looks.0, s.deadline.max(s.not_before));
        } else if s.not_before > now.mono {
            // A calendar timer looked at a moment ago waits for `not_before`,
            // which is on the kernel's scale. Once that instant has passed the
            // deadline on the calendar says when: the calendar may have been set
            // back under it.
            nearer(&mut looks.0, s.not_before);
        } else {
            nearer(&mut looks.1, s.deadline);
        }
    }

    /// `look` at a due place of root that a walk does not take; on the
    /// kernel's scale its key says enough.
    fn left_out(&self, place: usize, now: Now, looks: &mut Looks) {
        if self.slots[place].real {
            self.look(place, now, looks);
        } else {
            nearer(&mut looks.0, self.key[place]);
        }
    }

    /// The looks at the timers of root and of the other users after the step
    /// that took the places listed in `pass`.
    fn looks_after(&self, pass: &Pass, now: Now) -> (Looks, Looks) {
        let (mut root, mut others) = (pass.root, pass.others);
        for &place in &pass.list[..pass.count] {
            let looks = if self.is_root(self.slots[place].owner) {
                &mut root
            } else {
                &mut others
            };
            self.look(place, now, looks);
        }
        (root, others)
    }

    /// The nearest look at all: a timer of another user is wanted no sooner
    /// than the pace allows.
    fn joined(&self, root: Looks, mut others: Looks, now: Now) -> Looks {
        let gate = self.gate();
        if gate > now.mono {
            others.0 = others.0.map(|at| at.max(gate));
            // The calendar has reached it: it waits for the pace.
            if others.1.is_some_and(|at| at <= now.calendar) {
                others.1 = None;
                others.0 = nearest_of(others.0, Some(gate));
            }
        }
        (nearest_of(root.0, others.0), nearest_of(root.1, others.1))
    }

    /// The nearest looks at the armed timers after the step of `pass`: on the
    /// kernel's scale and on the calendar.
    pub fn nearest_after(&mut self, pass: &Pass, now: Now) -> (Option<u64>, Option<u64>) {
        let (root, others) = self.looks_after(pass, now);
        if pass.open {
            self.others_next = others;
        }
        self.joined(root, others, now)
    }

    /// The nearest deadlines of the armed timers: the one on the kernel's
    /// scale and the one on the calendar. It takes nothing from the pace.
    pub fn earliest(&self, now: Now) -> (Option<u64>, Option<u64>) {
        let pass = self.walk(now);
        let (root, others) = self.looks_after(&pass, now);
        self.joined(root, others, now)
    }

    /// The place of the armed timer that was due first at `now`.
    #[cfg(test)]
    pub fn next(&mut self, now: Now) -> Option<usize> {
        let (list, count) = self.due(now);
        (count > 0).then_some(list[0])
    }

    /// The due places of a pass and how many.
    #[cfg(test)]
    pub fn due(&mut self, now: Now) -> ([usize; EXPIRY_BUDGET], usize) {
        let pass = self.pass(now);
        (pass.list, pass.count)
    }

    /// The mark of the timer in `slot`: its id with the generation. It rides
    /// in the `status` of the information of each occurrence the timer sends,
    /// so that the service can tell its own occurrence from another's.
    pub fn mark(&self, slot: usize) -> u32 {
        if slot < SLOTS { self.id(slot) } else { 0 }
    }

    /// `mark` if it is that of a timer of `owner`, else 0. A receiver that gives a signal back
    /// names the mark itself.
    pub fn own_mark(&self, owner: u8, mark: u32) -> u32 {
        self.find(owner, mark).map_or(0, |_| mark)
    }

    /// The signal of the timer `mark` of `owner`, taken and given back, merges with a later one
    /// of the timer that waits: the expiry it told of and its overruns join the overrun of
    /// that one.
    pub fn merge_returned(&mut self, owner: u8, mark: u32) {
        if let Some(slot) = self.find(owner, mark) {
            let s = &mut self.slots[slot];
            s.overrun = s
                .overrun
                .saturating_add(s.last)
                .saturating_add(1)
                .min(DELAYTIMER_MAX);
        }
    }

    /// The signal the timer in `slot` sends (0: none).
    pub fn signal_of(&self, slot: usize) -> u8 {
        self.slots[slot].signal
    }

    /// Takes the expirations of the due timer in `slot`: a periodic timer
    /// goes on at the first multiple of its interval after `now`, a timer
    /// of one shot is disarmed.
    pub fn expire(&mut self, slot: usize, now: Now) -> Expired {
        let s = &mut self.slots[slot];
        // An interval of 0 is a timer of one shot.
        let count = match (now.on(s.real) - s.deadline).checked_div(s.interval) {
            None => {
                s.armed = false;
                1
            }
            Some(passed) => {
                let count = passed + 1;
                let next = u128::from(s.deadline) + u128::from(count) * u128::from(s.interval);
                match u64::try_from(next) {
                    Ok(next) => s.deadline = next,
                    Err(_) => s.armed = false,
                }
                // The next look comes MIN_INTERVAL after this one at the
                // soonest: the expirations in between join the next count.
                s.not_before = if s.interval < MIN_INTERVAL {
                    now.mono.saturating_add(MIN_INTERVAL)
                } else {
                    0
                };
                count
            }
        };
        let expired = Expired {
            signal: s.signal,
            value: s.value,
            alarm: s.alarm,
            owner: s.owner,
            count,
            slot,
        };
        self.index(slot);
        expired
    }

    /// Records what became of the signal of an expiration (`Expired`): sent
    /// as a new one, the overrun is the expirations that came with it
    /// beyond the first; found waiting, they all join the overrun.
    ///
    /// `unseen` says the signal is one nobody takes (ignored by default, no
    /// handler): after the first, its expirations join the overrun of the
    /// first, as if it waited.
    pub fn account(&mut self, slot: usize, count: u64, merged: bool, unseen: bool) {
        let s = &mut self.slots[slot];
        let count = u32::try_from(count).unwrap_or(u32::MAX);
        let merged = merged || (unseen && s.unseen);
        s.unseen = unseen;
        if !merged {
            s.last = s.overrun;
        }
        s.overrun = if merged {
            s.overrun.saturating_add(count)
        } else {
            count - 1
        }
        .min(DELAYTIMER_MAX);
    }

    /// The places of the table in use (not the alarms), for tests.
    pub fn used(&self) -> usize {
        self.slots[..SLOTS].iter().filter(|s| s.used).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    /// Both scales read the same: for the tests of the kernel's scale.
    fn both(t: u64) -> Now {
        Now {
            mono: t,
            calendar: t,
        }
    }

    #[test]
    fn a_timer_of_one_shot_expires_once_and_disarms() {
        let mut t = Timers::new();
        let id = t.create(3, 10, 0x1234, false).unwrap();
        assert_eq!(t.get(3, id, both(0)).unwrap(), Setting::default());
        assert_eq!(
            t.set(3, id, Some(100 * MS), 0, both(0), false).unwrap(),
            Setting::default()
        );
        assert_eq!(t.get(3, id, both(40 * MS)).unwrap().remaining, 60 * MS);
        assert_eq!(t.earliest(both(0)).0, Some(100 * MS));
        assert_eq!(t.next(both(99 * MS)), None);
        let slot = t.next(both(100 * MS)).unwrap();
        let e = t.expire(slot, both(100 * MS));
        assert_eq!(
            (e.signal, e.value, e.count, e.alarm, e.owner),
            (10, 0x1234, 1, false, 3)
        );
        assert_eq!(t.earliest(both(0)).0, None);
        assert_eq!(t.get(3, id, both(200 * MS)).unwrap(), Setting::default());
    }

    #[test]
    fn a_returned_mark_is_that_of_a_timer_of_the_receiver_alone() {
        let mut t = Timers::new();
        let id = t.create(3, 40, 1, false).unwrap();
        assert_eq!(t.own_mark(3, id), id);
        assert_eq!(t.own_mark(4, id), 0);
        assert_eq!(t.own_mark(3, id + 0x100), 0);
        assert_eq!(t.own_mark(3, 0), 0);
    }

    #[test]
    fn a_returned_signal_that_merges_joins_the_overrun() {
        let mut t = Timers::new();
        let id = t.create(3, 40, 1, false).unwrap();
        let slot = (id & 0xFF) as usize;
        // Three expiries in the signal that was taken, two in the one that waits now.
        t.account(slot, 3, false, false);
        t.account(slot, 2, false, false);
        t.merge_returned(3, id);
        assert_eq!(t.overrun(3, id, false).unwrap(), 4);
        t.merge_returned(4, id);
        assert_eq!(t.overrun(3, id, false).unwrap(), 4);
    }

    #[test]
    fn a_periodic_timer_counts_what_passed_and_goes_on_after_now() {
        let mut t = Timers::new();
        let id = t.create(1, 12, 7, false).unwrap();
        t.set(1, id, Some(200 * MS), 100 * MS, both(0), false)
            .unwrap();
        let slot = t.next(both(550 * MS)).unwrap();
        let e = t.expire(slot, both(550 * MS));
        assert_eq!(e.count, 4, "200, 300, 400, 500");
        assert_eq!(t.earliest(both(550 * MS)).0, Some(600 * MS));
        t.account(slot, e.count, false, false);
        assert_eq!(t.overrun(1, id, false).unwrap(), 3);
        // The next signal found the last one waiting: the overrun grows.
        let e = t.expire(slot, both(600 * MS));
        t.account(slot, e.count, true, false);
        assert_eq!(t.overrun(1, id, false).unwrap(), 4);
        // A new setting starts again.
        t.set(1, id, Some(700 * MS), 0, both(650 * MS), false)
            .unwrap();
        assert_eq!(t.overrun(1, id, false).unwrap(), 0);
    }

    #[test]
    fn a_calendar_timer_is_due_when_the_calendar_reaches_it() {
        let mut t = Timers::new();
        let (a, b) = (
            t.create(1, 12, 0, false).unwrap(),
            t.create(1, 12, 0, false).unwrap(),
        );
        let now = |mono, calendar| Now { mono, calendar };
        t.set(1, a, Some(50_000), 1_000_000, now(100, 40_000), true)
            .unwrap();
        t.set(1, b, Some(10_000), 0, now(100, 40_000), false)
            .unwrap();
        assert_eq!(t.earliest(now(100, 40_000)), (Some(10_000), Some(50_000)));
        assert_eq!(t.get(1, a, now(500, 40_400)).unwrap().remaining, 9_600);
        // The kernel's time alone does not make it due; b is.
        let (list, count) = t.due(now(20_000, 49_999));
        assert_eq!((count, t.mark(list[0])), (1, b));
        // Set ahead: due at once, and first, for it is due longest.
        let (list, count) = t.due(now(20_000, 70_000));
        assert_eq!((count, t.mark(list[0]), t.mark(list[1])), (2, a, b));
        let e = t.expire(list[0], now(20_000, 2_050_000));
        assert_eq!(e.count, 3, "50,000, 1,050,000 and 2,050,000");
        // The period stays on the calendar.
        assert_eq!(
            t.get(1, a, now(20_000, 2_050_000)).unwrap().remaining,
            1_000_000
        );
        // Set back: it waits the longer.
        assert_eq!(t.due(now(20_000, 50_000)).1, 1);
        assert_eq!(
            t.get(1, a, now(20_000, 50_000)).unwrap().remaining,
            3_000_000
        );
    }

    #[test]
    fn a_calendar_set_back_leaves_a_short_period_no_instant_in_the_past() {
        let mut t = Timers::new();
        let id = t.create(1, 12, 0, false).unwrap();
        let now = |mono, calendar| Now { mono, calendar };
        let second = 1_000 * MS;
        let (mono, calendar) = (100 * second, 500 * second);
        t.set(1, id, Some(calendar), MS / 2, now(mono, calendar), true)
            .unwrap();
        let slot = t.next(now(mono, calendar)).unwrap();
        t.expire(slot, now(mono, calendar));
        // Looked at again MIN_INTERVAL later at the soonest.
        assert_eq!(
            t.earliest(now(mono, calendar)),
            (Some(mono + MIN_INTERVAL), None)
        );
        // That instant passes with the calendar 10 s back: nothing is due, and the next
        // instant is the deadline on the calendar, which lies ahead.
        let later = now(mono + 2 * MIN_INTERVAL, calendar - 10 * second);
        assert_eq!(t.due(later).1, 0);
        let (kernel, on_calendar) = t.earliest(later);
        assert_eq!(kernel, None);
        assert!(
            on_calendar.is_some_and(|at| at > later.calendar),
            "{on_calendar:?}"
        );
    }

    #[test]
    fn a_waiting_signal_shows_the_count_of_the_one_delivered_before() {
        let mut t = Timers::new();
        let id = t.create(1, 12, 0, false).unwrap();
        let slot = t.find(1, id).unwrap();
        t.account(slot, 100, false, false);
        assert_eq!(t.overrun(1, id, false).unwrap(), 99);
        assert_eq!(t.overrun(1, id, true).unwrap(), 0);
        t.account(slot, 5, false, false);
        assert_eq!(t.overrun(1, id, true).unwrap(), 99);
        assert_eq!(t.overrun(1, id, false).unwrap(), 4);
    }

    #[test]
    fn the_overrun_stops_at_delaytimer_max() {
        let mut t = Timers::new();
        let id = t.create(1, 12, 0, false).unwrap();
        let slot = t.find(1, id).unwrap();
        t.slots[slot].overrun = DELAYTIMER_MAX - 1;
        t.account(slot, 5, true, false);
        assert_eq!(t.overrun(1, id, false).unwrap(), DELAYTIMER_MAX);
        t.account(slot, u64::MAX, false, false);
        assert_eq!(t.overrun(1, id, false).unwrap(), DELAYTIMER_MAX);
    }

    #[test]
    fn a_short_interval_is_kept_and_looked_at_rarely_and_a_far_deadline_cut() {
        let mut t = Timers::new();
        let id = t.create(1, 12, 0, false).unwrap();
        t.set(1, id, Some(u64::MAX), 1, both(10), false).unwrap();
        let s = t.get(1, id, both(10)).unwrap();
        assert_eq!(s.interval, 1);
        assert_eq!(s.remaining, HORIZON);
        // An interval of 16 ns: 100 expirations by the first look, and the
        // next look is MIN_INTERVAL later, with all that came meanwhile.
        t.set(1, id, Some(1_000), 16, both(0), false).unwrap();
        let slot = t.find(1, id).unwrap();
        let first = t.expire(slot, both(1_000 + 99 * 16));
        assert_eq!(first.count, 100);
        assert_eq!(
            t.earliest(both(1_000 + 99 * 16)).0,
            Some(1_000 + 99 * 16 + MIN_INTERVAL)
        );
        let later = 1_000 + 99 * 16 + MIN_INTERVAL;
        assert_eq!(t.due(both(later - 1)).1, 0);
        assert_eq!(t.due(both(later)).1, 1);
        assert_eq!(
            t.expire(slot, both(later)).count,
            (later - (1_000 + 100 * 16)) / 16 + 1
        );
    }

    #[test]
    fn ids_belong_to_their_owner_and_do_not_come_back() {
        let mut t = Timers::new();
        let id = t.create(1, 12, 0, false).unwrap();
        assert_eq!(t.get(2, id, both(0)), Err(Fail::Invalid));
        assert_eq!(t.delete(2, id), Err(Fail::Invalid));
        assert_eq!(t.delete(1, id), Ok(()));
        assert_eq!(t.get(1, id, both(0)), Err(Fail::Invalid));
        let again = t.create(1, 12, 0, false).unwrap();
        assert_ne!(again, id, "the place is used again, the id is not");
        assert_eq!(t.get(1, id, both(0)), Err(Fail::Invalid));
        assert_ne!(again, 0);
    }

    #[test]
    fn a_process_holds_per_process_timers_and_the_table_holds_slots() {
        let mut t = Timers::new();
        for _ in 0..PER_PROCESS {
            t.create(1, 12, 0, false).unwrap();
        }
        assert_eq!(t.create(1, 12, 0, false), Err(Fail::Again));
        // The alarm is one more, and other processes have their own.
        t.alarm(1, Some(5), 0, both(0)).unwrap();
        let mut owner = 2;
        while t.used() < SLOTS {
            for _ in 0..PER_PROCESS {
                if t.used() == SLOTS {
                    break;
                }
                t.create(owner, 12, 0, false).unwrap();
            }
            owner += 1;
        }
        assert_eq!(t.create(owner, 12, 0, false), Err(Fail::Again));
        // The alarm has its own place: a full table does not take it, and
        // every record has one.
        for process in 0..=255u8 {
            assert_eq!(
                t.alarm(process, Some(5), 0, both(0)).map(|s| s.remaining),
                Ok(if process == 1 { 5 } else { 0 })
            );
        }
    }

    #[test]
    fn an_armed_timer_with_a_passed_deadline_never_reads_zero() {
        let mut t = Timers::new();
        let once = t.create(3, 10, 0, false).unwrap();
        t.set(3, once, Some(100 * MS), 0, both(0), false).unwrap();
        assert_eq!(t.get(3, once, both(100 * MS)).unwrap().remaining, 1);
        assert_eq!(t.get(3, once, both(900 * MS)).unwrap().remaining, 1);
        let every = t.create(3, 10, 0, false).unwrap();
        t.set(3, every, Some(100 * MS), 30 * MS, both(0), false)
            .unwrap();
        // The rest of the current interval, never 0, whatever the lateness.
        let at = |now| t.get(3, every, both(now)).unwrap();
        assert_eq!(at(99 * MS).remaining, MS);
        assert_eq!(at(100 * MS).remaining, 30 * MS);
        assert_eq!(at(105 * MS).remaining, 25 * MS);
        assert_eq!(at(165 * MS).remaining, 25 * MS);
        assert_eq!(at(165 * MS).interval, 30 * MS);
        for now in (0..400).map(|n| n * MS / 7) {
            assert!(at(now).remaining > 0);
        }
        // The alarm shares the rule.
        t.alarm(4, Some(100 * MS), 30 * MS, both(0)).unwrap();
        assert_eq!(t.alarm_setting(4, both(105 * MS)).remaining, 25 * MS);
    }

    #[test]
    fn the_alarm_reports_the_time_left_and_survives_an_exec_but_not_the_end() {
        let mut t = Timers::new();
        assert_eq!(t.alarm(4, None, 0, both(0)).unwrap(), Setting::default());
        assert_eq!(
            t.alarm(4, Some(3000 * MS), 0, both(0)).unwrap(),
            Setting::default()
        );
        let s = t.alarm(4, Some(9000 * MS), 0, both(1000 * MS)).unwrap();
        assert_eq!(s.remaining, 2000 * MS);
        let id = t.create(4, 10, 0, false).unwrap();
        t.clear(4, false);
        assert_eq!(t.get(4, id, both(0)), Err(Fail::Invalid));
        assert_eq!(t.alarm_setting(4, both(2000 * MS)).remaining, 7000 * MS);
        let slot = t.next(both(9000 * MS)).unwrap();
        let e = t.expire(slot, both(9000 * MS));
        assert!(e.alarm);
        assert_eq!(e.signal, proto_process::SIGALRM);
        t.alarm(4, Some(20_000 * MS), 0, both(9000 * MS)).unwrap();
        t.clear(4, true);
        assert_eq!(t.used(), 0);
        // A cancel gives the place back.
        t.alarm(5, Some(MS), 0, both(0)).unwrap();
        assert_eq!(t.alarm(5, None, 0, both(0)).unwrap().remaining, MS);
        assert_eq!(t.used(), 0);
    }

    #[test]
    fn the_nearest_due_timer_comes_first() {
        let mut t = Timers::new();
        let a = t.create(1, 10, 1, false).unwrap();
        let b = t.create(1, 10, 2, false).unwrap();
        t.set(1, a, Some(30 * MS), 0, both(0), false).unwrap();
        t.set(1, b, Some(20 * MS), 0, both(0), false).unwrap();
        let first = t.next(both(100 * MS)).unwrap();
        assert_eq!(t.expire(first, both(100 * MS)).value, 2);
        let second = t.next(both(100 * MS)).unwrap();
        assert_eq!(t.expire(second, both(100 * MS)).value, 1);
        assert_eq!(t.next(both(100 * MS)), None);
    }

    #[test]
    fn a_timer_can_carry_its_own_id_as_the_value() {
        let mut t = Timers::new();
        let id = t.create(1, 14, 0xdead, true).unwrap();
        t.set(1, id, Some(5), 0, both(0), false).unwrap();
        let slot = t.next(both(5)).unwrap();
        assert_eq!(t.expire(slot, both(5)).value, u64::from(id));
    }

    #[test]
    fn due_gives_the_nearest_four_in_order() {
        let mut t = Timers::new();
        for (i, at) in [90u64, 10, 70, 30, 50, 20, 80, 60].into_iter().enumerate() {
            let id = t.create(1, 10, i as u64, false).unwrap();
            t.set(1, id, Some(at), 0, both(0), false).unwrap();
        }
        let (list, count) = t.due(both(75));
        assert_eq!(count, EXPIRY_BUDGET);
        let values: Vec<u64> = list.iter().map(|&s| t.slots[s].value).collect();
        // Deadlines 10, 20, 30, 50 are the values 1, 5, 3, 4.
        assert_eq!(values, [1, 5, 3, 4]);
        assert_eq!(t.due(both(5)).1, 0);
        assert_eq!(t.due(both(15)).1, 1);
    }

    #[test]
    fn a_timer_on_processor_time_is_told_of_and_counts_its_overrun() {
        let mut t = Timers::new();
        let id = t.create_external(2, 36, 0x55).unwrap();
        // It never arms here: a setting only starts a new signal.
        t.set(2, id, None, 0, both(0), false).unwrap();
        assert_eq!(t.earliest(both(0)).0, None);
        let e = t.fire(2, id, 1).unwrap();
        assert_eq!(
            (e.signal, e.value, e.count, e.alarm, e.owner),
            (36, 0x55, 1, false, 2)
        );
        t.account(e.slot, e.count, false, false);
        // Nine more expiries find the signal waiting: all join.
        for _ in 0..9 {
            let e = t.fire(2, id, 1).unwrap();
            t.account(e.slot, e.count, true, false);
        }
        assert_eq!(t.overrun(2, id, false).unwrap(), 9);
        let e = t.fire(2, id, 4).unwrap();
        t.account(e.slot, e.count, true, false);
        assert_eq!(t.overrun(2, id, false).unwrap(), 13);
        // Another process, a timer the service keeps and a count of 0 are none of it.
        assert_eq!(t.fire(3, id, 1), Err(Fail::Invalid));
        assert_eq!(t.fire(2, id, 0), Err(Fail::Invalid));
        let own = t.create(2, 36, 0, false).unwrap();
        assert_eq!(t.fire(2, own, 1), Err(Fail::Invalid));
        t.delete(2, id).unwrap();
        assert_eq!(t.fire(2, id, 1), Err(Fail::Invalid));
    }

    #[test]
    fn a_place_of_a_timer_on_processor_time_counts_in_the_timers_of_the_process() {
        let mut t = Timers::new();
        for _ in 0..PER_PROCESS {
            t.create_external(1, 36, 0).unwrap();
        }
        assert_eq!(t.create_external(1, 36, 0), Err(Fail::Again));
        assert_eq!(t.create(1, 36, 0, false), Err(Fail::Again));
    }

    /// The same choice and the same looks, from a walk over the whole table:
    /// the due places a step takes with the pace open or closed.
    fn full_list(t: &Timers, now: Now) -> Vec<usize> {
        let mut root: Vec<(u64, usize)> = Vec::new();
        let mut users: Vec<(u32, Vec<(u64, usize)>)> = Vec::new();
        for (place, s) in t.slots.iter().enumerate() {
            let Some(since) = (s.used && s.armed)
                .then(|| Timers::expiry(s, now))
                .flatten()
            else {
                continue;
            };
            if t.is_root(s.owner) {
                root.push((since, place));
            } else if now.mono >= t.paced_until {
                let turn = t.uid[usize::from(s.owner)]
                    .wrapping_sub(t.turn)
                    .wrapping_sub(1);
                match users.iter_mut().find(|(u, _)| *u == turn) {
                    Some((_, list)) => list.push((since, place)),
                    None => users.push((turn, vec![(since, place)])),
                }
            }
        }
        root.sort_unstable();
        let mut list: Vec<usize> = root.iter().map(|&(_, p)| p).take(EXPIRY_BUDGET).collect();
        users.sort_unstable_by_key(|&(turn, _)| turn);
        for (_, timers) in &mut users {
            timers.sort_unstable();
        }
        for round in 0..EXPIRY_BUDGET {
            for (_, timers) in &users {
                if list.len() < EXPIRY_BUDGET
                    && let Some(&(_, place)) = timers.get(round)
                {
                    list.push(place);
                }
            }
        }
        list
    }

    fn full_looks(t: &Timers, now: Now) -> Looks {
        let (mut root, mut others) = ((None, None), (None, None));
        for (place, s) in t.slots.iter().enumerate() {
            let looks = if t.is_root(s.owner) {
                &mut root
            } else {
                &mut others
            };
            t.look(place, now, looks);
        }
        t.joined(root, others, now)
    }

    /// `given` is the nearest of `full`, or sooner: a walk that left the other
    /// users out goes by a bound that may be old, never late.
    fn no_later(given: Looks, full: Looks, now: Now) -> bool {
        let at = |looks: Looks| {
            let calendar = looks.1.map(|c| now.mono + c.saturating_sub(now.calendar));
            nearest_of(looks.0, calendar).map(|at| at.max(now.mono))
        };
        match (at(given), at(full)) {
            (_, None) => true,
            (Some(given), Some(full)) => given <= full,
            (None, Some(_)) => false,
        }
    }

    #[test]
    fn the_maps_agree_with_a_walk_over_the_whole_table() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut random = move |bound: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % bound
        };
        let mut t = Timers::new();
        for owner in [1, 63, 200] {
            t.classify(owner, u32::from(owner));
        }
        let mut ids: Vec<(u8, u32)> = Vec::new();
        let mut now = Now {
            mono: 10 * MS,
            calendar: 10 * MS,
        };
        for step in 0..60_000 {
            let owner = [0u8, 1, 2, 63, 64, 200, 255][random(7) as usize];
            let real = random(3) == 0;
            let at = (random(8) != 0).then(|| {
                let base = if real { now.calendar } else { now.mono };
                (base + random(20 * MS)).saturating_sub(5 * MS)
            });
            let interval = [0, 0, MS / 4, MS, 7 * MS][random(5) as usize];
            match random(12) {
                0 | 1 => {
                    if let Ok(id) = t.create(owner, 10, 0, false) {
                        ids.push((owner, id));
                    }
                }
                2..=4 => {
                    if !ids.is_empty() {
                        let (owner, id) = ids[random(ids.len() as u64) as usize];
                        let _ = t.set(owner, id, at, interval, now, real);
                    }
                }
                5 => {
                    t.alarm(owner, at, interval, now).unwrap();
                }
                6 => {
                    if !ids.is_empty() {
                        let (owner, id) = ids.swap_remove(random(ids.len() as u64) as usize);
                        let _ = t.delete(owner, id);
                    }
                }
                7 => {
                    if random(8) == 0 {
                        let alarm_too = random(2) == 0;
                        t.clear(owner, alarm_too);
                        ids.retain(|&(o, _)| o != owner);
                    }
                }
                8 => {
                    let uid = [0, u32::from(owner), 7][random(3) as usize];
                    t.classify(owner, uid);
                }
                _ => {
                    // A step, which may leave some of its list for the next.
                    let want = full_list(&t, now);
                    let pass = t.pass(now);
                    assert_eq!(pass.list[..pass.count], want[..], "step {step}");
                    let taken = random(pass.count as u64 + 1) as usize;
                    for &place in &pass.list[..taken] {
                        t.expire(place, now);
                    }
                    let given = t.nearest_after(&pass, now);
                    let full = full_looks(&t, now);
                    assert!(
                        no_later(given, full, now),
                        "step {step}: {given:?} {full:?}"
                    );
                    // After a walk through the other users' maps the look on
                    // the kernel's scale is the exact one.
                    if pass.open {
                        let clamp = |looks: Looks| looks.0.map(|at| at.max(now.mono));
                        assert_eq!(clamp(given), clamp(full), "step {step}");
                    }
                }
            }
            now.mono += random(2 * MS);
            // The calendar runs, and now and then is set back or forward.
            now.calendar = match random(50) {
                0 => now.calendar.saturating_sub(random(30 * MS)),
                1 => now.calendar + random(30 * MS),
                _ => now.calendar + random(2 * MS),
            };
            let given = t.earliest(now);
            let full = full_looks(&t, now);
            assert!(
                no_later(given, full, now),
                "step {step}: {given:?} {full:?}"
            );
        }
    }

    /// A table whose records 1, 2 and 3 belong to the users 10, 20 and 30.
    fn mixed() -> Timers {
        let mut t = Timers::new();
        for owner in 1..=3 {
            t.classify(owner, u32::from(owner) * 10);
        }
        t
    }

    fn once(t: &mut Timers, owner: u8, at: u64) -> u32 {
        let id = t.create(owner, 10, u64::from(owner), false).unwrap();
        t.set(owner, id, Some(at), 0, both(0), false).unwrap();
        id
    }

    fn take(t: &mut Timers, now: u64) -> Vec<u8> {
        let pass = t.pass(both(now));
        let owners = pass.list[..pass.count]
            .iter()
            .map(|&slot| t.expire(slot, both(now)).owner)
            .collect();
        t.nearest_after(&pass, both(now));
        owners
    }

    #[test]
    fn the_timers_of_other_users_take_one_step_in_a_pace() {
        let mut t = mixed();
        for _ in 0..12 {
            once(&mut t, 1, 100);
        }
        assert_eq!(take(&mut t, 200).len(), EXPIRY_BUDGET);
        // Due timers wait for the pace, and the kernel's timer is wanted at
        // its end and no sooner.
        assert_eq!(take(&mut t, 200 + PACE_NS - 1), Vec::<u8>::new());
        assert_eq!(t.earliest(both(200)).0, Some(200 + PACE_NS));
        assert_eq!(take(&mut t, 200 + PACE_NS).len(), EXPIRY_BUDGET);
        // A late step gives one step: nothing is made up for.
        let late = 200 + 10 * PACE_NS;
        assert_eq!(take(&mut t, late).len(), EXPIRY_BUDGET);
        assert_eq!(take(&mut t, late + 1), Vec::<u8>::new());
    }

    #[test]
    fn the_timers_of_root_go_first_and_unpaced() {
        let mut t = mixed();
        for _ in 0..6 {
            once(&mut t, 1, 100);
        }
        for _ in 0..3 {
            once(&mut t, 0, 150);
        }
        assert_eq!(take(&mut t, 200), [0, 0, 0, 1]);
        once(&mut t, 0, 250);
        // The pace holds the ordinary timers and never those of root.
        assert_eq!(t.earliest(both(300)).0, Some(250));
        assert_eq!(take(&mut t, 300), [0]);
    }

    #[test]
    fn the_users_take_turns_in_a_step_and_between_steps() {
        let mut t = mixed();
        for _ in 0..6 {
            once(&mut t, 1, 100);
        }
        for _ in 0..2 {
            once(&mut t, 2, 180);
            once(&mut t, 3, 190);
        }
        // Each user once before one of them twice, although user 10 is due longest.
        assert_eq!(take(&mut t, 200), [1, 2, 3, 1]);
        // The next step begins after the user the last one began with.
        assert_eq!(take(&mut t, 200 + PACE_NS), [2, 3, 1, 1]);
    }

    #[test]
    fn the_calendar_timer_of_a_paced_user_waits_for_the_pace() {
        let mut t = mixed();
        for _ in 0..EXPIRY_BUDGET {
            once(&mut t, 1, 100);
        }
        let id = t.create(1, 12, 0, false).unwrap();
        t.set(1, id, Some(500), 0, both(0), true).unwrap();
        assert_eq!(take(&mut t, 200).len(), EXPIRY_BUDGET);
        // The calendar has reached it: the kernel's timer is wanted at the end
        // of the pace and not at once.
        let reached = Now {
            mono: 300,
            calendar: 600,
        };
        assert_eq!(t.earliest(reached), (Some(200 + PACE_NS), None));
    }

    #[test]
    fn other_users_leave_the_places_of_root() {
        let mut t = mixed();
        let mut owner = 1;
        while t.ordinary_room() {
            if t.create(owner, 10, 0, false).is_err() {
                owner += 1;
                t.classify(owner, u32::from(owner));
            }
        }
        assert_eq!(t.used(), SLOTS - ROOT_SLOTS);
        for _ in 0..ROOT_SLOTS {
            t.create(0, 10, 0, false).unwrap();
        }
        assert_eq!(t.used(), SLOTS);
    }

    #[test]
    fn a_change_of_the_real_user_moves_the_timers_of_the_record() {
        let mut t = Timers::new();
        for _ in 0..6 {
            once(&mut t, 1, 100);
        }
        // As root's they are all due at once, one step after another.
        assert_eq!(take(&mut t, 200).len(), EXPIRY_BUDGET);
        t.classify(1, 10);
        assert_eq!(take(&mut t, 200), [1, 1]);
        for _ in 0..6 {
            once(&mut t, 1, 300);
        }
        assert_eq!(take(&mut t, 300), Vec::<u8>::new());
        assert_eq!(take(&mut t, 200 + PACE_NS).len(), EXPIRY_BUDGET);
        // Root again: the two left do not wait for the pace.
        t.classify(1, 0);
        assert_eq!(take(&mut t, 200 + PACE_NS), [1, 1]);
        assert!(t.ordinary_room());
    }

    #[test]
    fn the_own_places_stand_below_the_services_that_call() {
        let at = own_places(levels::POSIX.level);
        for name in [
            "uart", "tty", "ramfs", "pipe", "clock", "nvme", "entropy", "datafs", "layerd",
        ] {
            let row = levels::TABLE.iter().find(|r| r.name == name).unwrap();
            assert!(
                at < row.level,
                "{name} at {} and the own places at {at}",
                row.level
            );
        }
    }
}
