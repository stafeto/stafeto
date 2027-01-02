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
//! step stays bounded however many are due. A step walks records: each record
//! holds the places of its armed timers and the instant of the next look at
//! them, and two maps tell which records of root and of other users hold any
//! (stafeto#1944). A step opens at most EXPIRY_BUDGET records, and none more
//! once it has read STEP_PLACES places, root's and the others' together: it
//! reads OPENED_MOST places at most, whatever else is armed. No operation
//! calls the kernel.
//!
//! The records take turns, each class from its own cursor: one timer a record,
//! its oldest due, then further rounds while places are free. Root's records go
//! first. Those of all other users share one step of EXPIRY_BUDGET in each
//! PACE_NS, with no catching up: their number and periods take a bounded share
//! of the processor. With R records of other users due, a round of them takes
//! at most ceil(R / EXPIRY_BUDGET) + 12 steps while root's leave places free (a
//! round reads at most 160 + R places, and a step the cap ends has read
//! STEP_PLACES of them), and N due timers of one record take at most N rounds.
//! A record whose look came early, after a disarm or a later setting, counts
//! among the R when a step opens it. A place of ROOT_SLOTS is never theirs.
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
/// A step opens no record more once it has read this many places: one full
/// record, its timers and its alarm.
pub const STEP_PLACES: usize = PER_PROCESS + 1;
/// The places a step reads, at most.
pub const OPENED_MOST: usize = STEP_PLACES - 1 + STEP_PLACES;
/// The places of SLOTS that only processes of root may fill, so that the
/// timers of other users never leave root without one.
pub const ROOT_SLOTS: usize = 32;
/// The timers of users other than root share one step in this many
/// nanoseconds, counted from the start of the step before.
pub const PACE_NS: u64 = 1_000_000;
/// The nearest looks at armed timers: on the kernel's scale and on the
/// calendar.
type Looks = (Option<u64>, Option<u64>);
/// The places of both kinds.
const PLACES: usize = SLOTS + ALARMS;
/// The words of the map of the timer places of one record.
const WORDS: usize = SLOTS.div_ceil(64);
/// The classes of records: of root and of other users.
const ROOT: usize = 0;
const OTHERS: usize = 1;
/// No look.
const NEVER: u64 = u64::MAX;
/// The key of a place that is not armed, and of one armed on the calendar,
/// whose Slot says when it is due. Every instant of the kernel's scale a timer
/// is armed at is below both.
const DISARMED: u64 = u64::MAX;
const CALENDAR: u64 = u64::MAX - 1;
/// The timers a process makes with `timer_create` (the alarm is one more).
pub const PER_PROCESS: usize = 32;
/// What a notification of the kernel's timer may spend: an ordinary signal
/// costs 1, a signal that stops or ends a process (SIGKILL, SIGSTOP, the
/// job signals: a call of the kernel and a report to the parent) costs
/// DEAR_COST, the whole budget: a step takes one of the second at most. Beside
/// a filled table two of them passed the 15,625 ticks a step of the timers of
/// ordinary users may take in the steps probe (stafeto#1944).
pub const EXPIRY_BUDGET: usize = 4;
pub const DEAR_COST: usize = 4;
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

/// The instant of the next look at the armed places of a record on the
/// kernel's scale and on the calendar, NEVER for none. Never later than the
/// true one; one that is too early costs a visit, which finds the true one. A
/// record with no armed place has NEVER on both and stands in neither map of
/// records. The two stand side by side, apart from the maps of places: a walk
/// passes many records by these alone.
#[derive(Clone, Copy)]
struct Next {
    mono: u64,
    calendar: u64,
}

const NO_NEXT: Next = Next {
    mono: NEVER,
    calendar: NEVER,
};

/// The table.
pub struct Timers {
    slots: [Slot; PLACES],
    /// What a walk reads of each place, so that it passes the Slot by: the instant of the
    /// kernel's scale it is due at, CALENDAR or DISARMED.
    key: [u64; PLACES],
    /// The generation of each place, in the high bits of an id: an id of a
    /// timer that went names nothing even when its place is used again.
    generation: [u32; SLOTS],
    /// The armed places of each record among SLOTS; its alarm has the place
    /// of its own.
    places: [[u64; WORDS]; ALARMS],
    next: [Next; ALARMS],
    /// The records with an armed timer, of root and of other users, a bit each.
    present: [[u64; 4]; 2],
    /// The record each class begins its walk at.
    cursor: [u8; 2],
    /// The records whose real user is other than root, a bit each.
    others: [u64; 4],
    /// No armed timer of another user is looked at sooner than this: a step
    /// that leaves their records out goes by it.
    others_next: Looks,
    /// The next step of ordinary timers starts at this time of the kernel's
    /// scale at the soonest.
    paced_until: u64,
}

/// A record a walk opened.
#[derive(Clone, Copy, Debug)]
struct Opened {
    record: u8,
    class: usize,
    /// Its due places, the one due longest first, and how many are held.
    due: Oldest,
    /// The looks at its places that the step does not take.
    looks: Looks,
    /// The armed places it holds, all read.
    read: usize,
}

const NOT_OPENED: Opened = Opened {
    record: 0,
    class: ROOT,
    due: Oldest::EMPTY,
    looks: (None, None),
    read: 0,
};

/// What one step finds.
#[derive(Clone, Copy, Debug)]
pub struct Pass {
    /// The places of the due timers the step takes, in the order it takes them.
    pub list: [usize; EXPIRY_BUDGET],
    pub count: usize,
    /// The entry of `opened` each listed place belongs to.
    from: [usize; EXPIRY_BUDGET],
    opened: [Opened; EXPIRY_BUDGET],
    open_count: usize,
    /// The places of the opened records.
    read: usize,
    /// The looks at the records of each class that were not opened.
    looks: [Looks; 2],
    /// The walk of the class ended with records left unseen.
    stopped: [bool; 2],
    /// The walk went through the records of the other users.
    walked_others: bool,
}

/// Up to EXPIRY_BUDGET due places, by the instant each became due and then by place.
#[derive(Clone, Copy, Debug)]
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

fn look_of(at: u64) -> Option<u64> {
    (at != NEVER).then_some(at)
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

fn bit(map: &[u64; 4], at: u8) -> bool {
    map[usize::from(at / 64)] & 1 << (at % 64) != 0
}

fn put(map: &mut [u64; 4], at: u8, on: bool) {
    let (word, bit) = (usize::from(at / 64), 1u64 << (at % 64));
    if on {
        map[word] |= bit;
    } else {
        map[word] &= !bit;
    }
}

/// The words of `map` from `from` on, going round once: each with the number
/// of its first bit. The word of `from` comes first with the bits from there
/// on and last with those before.
fn round(map: &[u64; 4], from: u8) -> [(usize, u64); 5] {
    let start = usize::from(from / 64);
    let below = (1u64 << (from % 64)) - 1;
    let mut words = [(0, 0); 5];
    for (k, entry) in words.iter_mut().enumerate() {
        let word = (start + k) % 4;
        *entry = (word * 64, map[word]);
    }
    words[0].1 &= !below;
    words[4].1 &= below;
    words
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
            key: [DISARMED; PLACES],
            generation: [0; SLOTS],
            places: [[0; WORDS]; ALARMS],
            next: [NO_NEXT; ALARMS],
            present: [[0; 4]; 2],
            cursor: [0; 2],
            others: [0; 4],
            others_next: (None, None),
            paced_until: 0,
        }
    }

    /// Brings the record of `owner` up to the state of `slot`, a place of its
    /// timer or alarm: the map of its places, and its next look lowered when the
    /// place is armed. Every change of `armed`, `real`, `deadline` and
    /// `not_before` ends here. A place that is freed or disarmed leaves the look
    /// as it was: too early at worst.
    fn index(&mut self, slot: usize, owner: u8) {
        let s = &self.slots[slot];
        let armed = s.used && s.armed && s.owner == owner;
        self.key[slot] = if !(s.used && s.armed) {
            DISARMED
        } else if s.real {
            CALENDAR
        } else {
            s.deadline.max(s.not_before)
        };
        if slot < SLOTS {
            let (word, bit) = (slot / 64, 1u64 << (slot % 64));
            let places = &mut self.places[usize::from(owner)];
            if armed {
                places[word] |= bit;
            } else {
                places[word] &= !bit;
            }
        }
        if !armed {
            if !self.holds(owner) {
                self.forget(owner);
            }
            return;
        }
        let class = usize::from(!self.is_root(owner));
        let s = &self.slots[slot];
        let record = &mut self.next[usize::from(owner)];
        let (next, at) = if s.real {
            (&mut record.calendar, s.deadline)
        } else {
            (&mut record.mono, s.deadline.max(s.not_before))
        };
        *next = (*next).min(at);
        put(&mut self.present[class], owner, true);
        if class == OTHERS {
            let next = if s.real {
                &mut self.others_next.1
            } else {
                &mut self.others_next.0
            };
            nearer(next, at);
        }
    }

    /// Takes a record that holds no armed place out of the maps of records.
    fn forget(&mut self, record: u8) {
        put(&mut self.present[ROOT], record, false);
        put(&mut self.present[OTHERS], record, false);
        self.next[usize::from(record)] = NO_NEXT;
    }

    fn is_root(&self, owner: u8) -> bool {
        !bit(&self.others, owner)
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
    /// change of the user. The one way its class changes.
    pub fn classify(&mut self, owner: u8, uid: u32) {
        if self.is_root(owner) == (uid == 0) {
            return;
        }
        let (from, to) = if uid == 0 {
            (OTHERS, ROOT)
        } else {
            (ROOT, OTHERS)
        };
        put(&mut self.others, owner, uid != 0);
        if !bit(&self.present[from], owner) {
            return;
        }
        put(&mut self.present[from], owner, false);
        put(&mut self.present[to], owner, true);
        let record = self.next[usize::from(owner)];
        if to == OTHERS {
            if record.mono != NEVER {
                nearer(&mut self.others_next.0, record.mono);
            }
            if record.calendar != NEVER {
                nearer(&mut self.others_next.1, record.calendar);
            }
        }
    }

    /// For the row timer-storm: the instant the timer in `place` is due, when
    /// it is one of root.
    #[cfg(feature = "cpu-report")]
    pub fn root_due(&self, place: usize) -> Option<u64> {
        let s = &self.slots[place];
        (self.is_root(s.owner) && !s.real).then_some(s.deadline)
    }

    /// For the row timer-storm: whether the timer `id` of `owner` has the value
    /// that asks for the steps kept.
    #[cfg(feature = "cpu-report")]
    pub fn asks_for_steps(&self, owner: u8, id: u32) -> bool {
        self.find(owner, id)
            .is_some_and(|slot| self.slots[slot].value as u32 == 0x57EC_0000)
    }

    /// For the steps probe only: the armed places.
    #[cfg(feature = "steps")]
    pub fn armed_count(&self) -> usize {
        self.slots.iter().filter(|s| s.used && s.armed).count()
    }

    /// For the steps probe only. A timer of `owner` whose value carries FILL
    /// asks for a table beside the step that is to come: the records whose
    /// timers are due OFFSET before this one are those of the step, and the
    /// places added are theirs. In the low bits of the value: the places of
    /// each such record of a user other than root (with 33 the alarm is one,
    /// unless the timers are of the calendar), in bits 8 to 11 how many of
    /// them stay root's with their own timer alone, and in bit 12 whether every
    /// other record up to IDLE gets an armed alarm of a user other than root,
    /// far from due. A value of FILL alone takes the added places away. A call
    /// adds or takes away at most PORTION places, so that it stays a step of the
    /// service; the case asked for.
    #[cfg(feature = "steps")]
    pub fn fill_table(&mut self, owner: u8, id: u32) -> Option<u32> {
        const FILL: u64 = 0x57E9_0000;
        const OFFSET: u64 = 100_000_000_000;
        const PORTION: usize = 4;
        /// The records of users other than root armed in a case with idle ones,
        /// the due ones among them: a user holds at most 160 processes and the
        /// last 48 records are kept for root.
        const IDLE: usize = 208;
        /// The value of an added place.
        const ADDED: u64 = 0x57E8_0000;
        /// The user of an added record.
        const USER: u32 = 1000;
        let asking = self.slots[self.find(owner, id)?];
        if asking.value & !0xFFFF != FILL {
            return None;
        }
        let case = (asking.value & 0xFFFF) as u32;
        let mut done = 0;
        if case == 0 {
            for slot in 0..PLACES {
                if done < PORTION && self.slots[slot].used && self.slots[slot].value == ADDED {
                    let record = self.slots[slot].owner;
                    self.slots[slot] = FREE;
                    self.index(slot, record);
                    self.classify(record, 0);
                    done += 1;
                }
            }
            return Some(case);
        }
        let per = (case & 0xFF) as usize;
        let root = ((case >> 8) & 0xF) as usize;
        let idle = case & 0x1000 != 0;
        // The places of the step: one of each record due at its instant.
        let mut due: [Option<Slot>; EXPIRY_BUDGET] = [None; EXPIRY_BUDGET];
        let mut records = 0;
        for s in &self.slots[..SLOTS] {
            let of_step = s.used
                && s.armed
                && s.owner != owner
                && s.value != ADDED
                && s.real == asking.real
                && s.deadline + OFFSET == asking.deadline;
            if of_step && records < EXPIRY_BUDGET {
                due[records] = Some(*s);
                records += 1;
            }
        }
        let added = |record: u8, deadline: u64, signal: u8, real: bool| Slot {
            used: true,
            armed: true,
            owner: record,
            signal,
            real,
            deadline,
            value: ADDED,
            ..FREE
        };
        for own in due.into_iter().flatten().skip(root) {
            let record = own.owner;
            self.classify(record, USER);
            let mut held = self.slots[..SLOTS]
                .iter()
                .filter(|s| s.used && s.owner == record)
                .count();
            while held < per.min(PER_PROCESS) && done < PORTION {
                let Some(slot) = self.slots[..SLOTS].iter().position(|s| !s.used) else {
                    break;
                };
                self.slots[slot] = added(record, own.deadline, own.signal, own.real);
                self.index(slot, record);
                held += 1;
                done += 1;
            }
            let alarm = SLOTS + usize::from(record);
            if per > PER_PROCESS && !own.real && !self.slots[alarm].used && done < PORTION {
                self.slots[alarm] = added(record, own.deadline, own.signal, false);
                self.slots[alarm].alarm = true;
                self.index(alarm, record);
                done += 1;
            }
        }
        let mut armed = if idle {
            self.present[OTHERS]
                .iter()
                .map(|w| w.count_ones() as usize)
                .sum()
        } else {
            0
        };
        let mut looks = self.slots[..SLOTS]
            .iter()
            .any(|s| s.used && s.value == ADDED && s.real);
        for record in 0..=u8::MAX {
            if !idle || armed >= IDLE || done >= PORTION {
                break;
            }
            if bit(&self.present[ROOT], record) || bit(&self.present[OTHERS], record) {
                continue;
            }
            self.classify(record, USER);
            let alarm = SLOTS + usize::from(record);
            self.slots[alarm] = added(record, asking.deadline, 0, false);
            // Far from due on either scale.
            self.slots[alarm].deadline = HORIZON;
            self.slots[alarm].alarm = true;
            self.index(alarm, record);
            armed += 1;
            done += 1;
            // One look on the calendar, as anyone can keep there: a step then
            // turns it into an instant of the kernel's scale.
            if !asking.real
                && !looks
                && let Some(slot) = self.slots[..SLOTS].iter().position(|s| !s.used)
            {
                self.slots[slot] = added(record, HORIZON, 0, true);
                self.index(slot, record);
                done += 1;
                looks = true;
            }
        }
        Some(case)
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
        self.index(slot, owner);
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
        self.index(slot, owner);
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
            self.index(slot, owner);
            return Ok(Setting::default());
        };
        let old = Self::setting(&self.slots[slot], now);
        if deadline.is_none() {
            self.slots[slot] = FREE;
        } else {
            Self::arm(&mut self.slots[slot], deadline, interval, now, false);
        }
        self.index(slot, owner);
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
                self.index(slot, owner);
            }
        }
    }

    /// The due places of one record and the looks at the rest of it. A due
    /// place that does not fit leaves a look that is now.
    fn open(&self, record: u8, class: usize, now: Now) -> Opened {
        let mut opened = Opened {
            record,
            class,
            ..NOT_OPENED
        };
        let mut left = false;
        let mut next = NEVER;
        let mut visit = |place: usize, opened: &mut Opened| {
            let key = self.key[place];
            opened.read += usize::from(key != DISARMED);
            if key <= now.mono {
                left |= opened.due.add(key, place).is_some();
            } else if key == CALENDAR {
                match Self::expiry(&self.slots[place], now) {
                    Some(since) => left |= opened.due.add(since, place).is_some(),
                    None => self.look(place, now, &mut opened.looks),
                }
            } else {
                // DISARMED leaves `next` as it is.
                next = next.min(key);
            }
        };
        for (word, &bits) in self.places[usize::from(record)].iter().enumerate() {
            let mut bits = bits;
            while bits != 0 {
                visit(word * 64 + bits.trailing_zeros() as usize, &mut opened);
                bits &= bits - 1;
            }
        }
        visit(SLOTS + usize::from(record), &mut opened);
        if next != NEVER {
            nearer(&mut opened.looks.0, next);
        }
        if left {
            nearer(&mut opened.looks.0, now.mono);
        }
        opened
    }

    /// Whether `record` holds an armed timer or alarm.
    fn holds(&self, record: u8) -> bool {
        let alarm = &self.slots[SLOTS + usize::from(record)];
        self.places[usize::from(record)] != [0; WORDS] || alarm.used && alarm.armed
    }

    /// Walks the records of `class` from its cursor and opens those whose next
    /// look has come, up to EXPIRY_BUDGET of both classes and until they hold
    /// STEP_PLACES places; the due places held.
    fn records_of(&self, class: usize, now: Now, pass: &mut Pass) -> usize {
        let mut held = 0;
        // The looks of the records passed by, NEVER for none.
        let (mut mono, mut calendar) = (NEVER, NEVER);
        'walk: for (first, mut bits) in round(&self.present[class], self.cursor[class]) {
            while bits != 0 {
                let record = first + bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let r = self.next[record];
                if r.mono > now.mono && r.calendar > now.calendar {
                    mono = mono.min(r.mono);
                    calendar = calendar.min(r.calendar);
                } else if pass.open_count == EXPIRY_BUDGET
                    || pass.read >= STEP_PLACES && !cfg!(feature = "break-timer-step-cap-off")
                {
                    pass.stopped[class] = true;
                    break 'walk;
                } else {
                    let opened = self.open(record as u8, class, now);
                    held += opened.due.count;
                    pass.read += opened.read;
                    pass.opened[pass.open_count] = opened;
                    pass.open_count += 1;
                }
            }
        }
        pass.looks[class] = (look_of(mono), look_of(calendar));
        held
    }

    /// Takes the due places of the opened records of `class` into the list: one
    /// a record, the oldest of each first, then further rounds while places are
    /// free.
    fn fill(pass: &mut Pass, class: usize) {
        for round in 0..EXPIRY_BUDGET {
            for k in 0..pass.open_count {
                let opened = &pass.opened[k];
                if opened.class == class && round < opened.due.count && pass.count < EXPIRY_BUDGET {
                    pass.list[pass.count] = opened.due.places[round];
                    pass.from[pass.count] = k;
                    pass.count += 1;
                }
            }
        }
    }

    /// One step's walk at `now`: root's records, then those of the other users
    /// while the pace is open and one of theirs may be due.
    pub fn pass(&self, now: Now) -> Pass {
        let mut pass = Pass {
            list: [0; EXPIRY_BUDGET],
            count: 0,
            from: [0; EXPIRY_BUDGET],
            opened: [NOT_OPENED; EXPIRY_BUDGET],
            open_count: 0,
            read: 0,
            looks: [(None, None); 2],
            stopped: [false; 2],
            walked_others: false,
        };
        let held = self.records_of(ROOT, now, &mut pass);
        Self::fill(&mut pass, ROOT);
        let due = self.others_next.0.is_some_and(|at| at <= now.mono)
            || self.others_next.1.is_some_and(|at| at <= now.calendar);
        if now.mono >= self.gate() && due && held < EXPIRY_BUDGET && !pass.stopped[ROOT] {
            pass.walked_others = true;
            self.records_of(OTHERS, now, &mut pass);
            Self::fill(&mut pass, OTHERS);
        } else {
            pass.looks[OTHERS] = self.others_next;
        }
        // A record with a due place the step does not take is due now.
        for k in 0..pass.open_count {
            let taken = pass.from[..pass.count].iter().filter(|&&f| f == k).count();
            if taken < pass.opened[k].due.count {
                nearer(&mut pass.opened[k].looks.0, now.mono);
            }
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

    /// Ends the step of `pass`, which took the first `taken` places of the
    /// list: the records it opened get their next looks, the cursors go behind
    /// the last record served, and the nearest looks at the armed timers come
    /// back, on the kernel's scale and on the calendar.
    pub fn nearest_after(
        &mut self,
        pass: &mut Pass,
        taken: usize,
        now: Now,
    ) -> (Option<u64>, Option<u64>) {
        for (&place, &k) in pass.list.iter().zip(&pass.from).take(pass.count) {
            self.look(place, now, &mut pass.opened[k].looks);
        }
        let mut looks = pass.looks;
        for o in &pass.opened[..pass.open_count] {
            let r = &mut self.next[usize::from(o.record)];
            r.mono = o.looks.0.unwrap_or(NEVER);
            r.calendar = o.looks.1.unwrap_or(NEVER);
            if !self.holds(o.record) {
                self.forget(o.record);
            }
            if let Some(at) = o.looks.0 {
                nearer(&mut looks[o.class].0, at);
            }
            if let Some(at) = o.looks.1 {
                nearer(&mut looks[o.class].1, at);
            }
        }
        // The opened records stand in the order of their walk. The next walk
        // of a class begins at the first of them with a due place and no turn,
        // else behind the last: a record with nothing due has had its turn, so
        // that early looks take one each and no more (stafeto#1944).
        for class in [ROOT, OTHERS] {
            let of_class = || (0..pass.open_count).filter(|&k| pass.opened[k].class == class);
            let passed = of_class().find(|&k| {
                pass.opened[k].due.count > 0 && !pass.from[..taken.min(pass.count)].contains(&k)
            });
            if let Some(k) = passed {
                self.cursor[class] = pass.opened[k].record;
            } else if let Some(k) = of_class().next_back() {
                self.cursor[class] = pass.opened[k].record.wrapping_add(1);
            }
            // Records left unseen may be due.
            if pass.stopped[class] {
                nearer(&mut looks[class].0, now.mono);
            }
        }
        self.close_pace(pass, taken, now);
        if pass.walked_others {
            self.others_next = looks[OTHERS];
        }
        self.joined(looks[ROOT], looks[OTHERS], now)
    }

    /// The step of `pass` closes the pace for PACE_NS when it is a step of the
    /// other users: it took a timer of theirs, or it opened a record of theirs
    /// and found nothing due there, an early look. A step whose budget root's
    /// signals spent leaves their due timers to the next one (stafeto#1944).
    fn close_pace(&mut self, pass: &Pass, taken: usize, now: Now) {
        let opened = &pass.opened[..pass.open_count];
        let theirs = |o: &Opened| o.class == OTHERS;
        let took = pass.from[..taken.min(pass.count)]
            .iter()
            .any(|&k| theirs(&opened[k]));
        let due = opened.iter().any(|o| theirs(o) && o.due.count > 0);
        if took || (!due && opened.iter().any(theirs)) {
            self.paced_until = now.mono.saturating_add(PACE_NS);
        }
    }

    /// The nearest looks at the armed timers, on the kernel's scale and on the
    /// calendar, as the records tell them: never later than the true ones.
    pub fn earliest(&self, now: Now) -> (Option<u64>, Option<u64>) {
        let mut looks = [(None, None); 2];
        for class in [ROOT, OTHERS] {
            let (mut mono, mut calendar) = (NEVER, NEVER);
            for (first, mut bits) in round(&self.present[class], 0) {
                while bits != 0 {
                    let r = self.next[first + bits.trailing_zeros() as usize];
                    bits &= bits - 1;
                    mono = mono.min(r.mono);
                    calendar = calendar.min(r.calendar);
                }
            }
            looks[class] = (look_of(mono), look_of(calendar));
        }
        self.joined(looks[ROOT], looks[OTHERS], now)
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
        self.index(slot, expired.owner);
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
        assert_eq!(full_looks(&t, both(550 * MS)).0, Some(600 * MS));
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
        let mut pass = t.pass(now(mono, calendar));
        t.expire(pass.list[0], now(mono, calendar));
        // Looked at again MIN_INTERVAL later at the soonest.
        assert_eq!(
            t.nearest_after(&mut pass, 1, now(mono, calendar)),
            (Some(mono + MIN_INTERVAL), None)
        );
        // That instant passes with the calendar 10 s back: nothing is due, and the next
        // instant is the deadline on the calendar, which lies ahead.
        let later = now(mono + 2 * MIN_INTERVAL, calendar - 10 * second);
        let mut pass = t.pass(later);
        assert_eq!(pass.count, 0);
        let (kernel, on_calendar) = t.nearest_after(&mut pass, 0, later);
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
            full_looks(&t, both(1_000 + 99 * 16)).0,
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
    /// The due places of `record`, the one due longest first, from the whole table.
    fn due_of(t: &Timers, record: u8, now: Now) -> Vec<usize> {
        let mut due: Vec<(u64, usize)> = t
            .slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.used && s.armed && s.owner == record)
            .filter_map(|(place, s)| Timers::expiry(s, now).map(|since| (since, place)))
            .collect();
        due.sort_unstable();
        due.into_iter().map(|(_, place)| place).collect()
    }

    /// The list a step takes, from the whole table and the records' looks. It
    /// fails when a record with a due timer has a look that has not come.
    fn full_list(t: &Timers, now: Now) -> Vec<usize> {
        let mut list = Vec::new();
        let (mut opened, mut read) = (0, 0);
        let mut all_root_seen = true;
        for class in [ROOT, OTHERS] {
            if class == OTHERS && (!all_root_seen || list.len() >= EXPIRY_BUDGET) {
                break;
            }
            if class == OTHERS && now.mono < t.paced_until {
                break;
            }
            let mut held = Vec::new();
            for k in 0..ALARMS {
                let record = t.cursor[class].wrapping_add(k as u8);
                if t.is_root(record) != (class == ROOT) {
                    continue;
                }
                let r = t.next[usize::from(record)];
                let come = r.mono <= now.mono || r.calendar <= now.calendar;
                let due = due_of(t, record, now);
                let present = bit(&t.present[class], record);
                assert!(due.is_empty() || present && come, "record {record}");
                assert_eq!(present, t.holds(record), "record {record}");
                if !(present && come) {
                    continue;
                }
                if opened == EXPIRY_BUDGET || read >= STEP_PLACES {
                    all_root_seen &= class != ROOT;
                    break;
                }
                opened += 1;
                read += t
                    .slots
                    .iter()
                    .filter(|s| s.used && s.armed && s.owner == record)
                    .count();
                held.push(due);
            }
            for round in 0..EXPIRY_BUDGET {
                for due in &held {
                    if list.len() < EXPIRY_BUDGET
                        && let Some(&place) = due.get(round)
                    {
                        list.push(place);
                    }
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
        // A calendar timer of another user that is reached before the pace
        // opens is wanted when it opens.
        let opens = t.gate();
        if opens > now.mono
            && others
                .1
                .is_some_and(|c: u64| now.mono + c.saturating_sub(now.calendar) <= opens)
        {
            others = (nearest_of(others.0, Some(opens)), None);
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
        for owner in [1, 63, 64, 65, 128, 200] {
            t.classify(owner, u32::from(owner));
        }
        let mut ids: Vec<(u8, u32)> = Vec::new();
        let mut now = Now {
            mono: 10 * MS,
            calendar: 10 * MS,
        };
        for step in 0..60_000 {
            let owner = [0u8, 1, 2, 3, 63, 64, 65, 128, 200, 255][random(10) as usize];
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
                    let mut pass = t.pass(now);
                    assert_eq!(pass.list[..pass.count], want[..], "step {step}");
                    let taken = random(pass.count as u64 + 1) as usize;
                    for &place in &pass.list[..taken] {
                        t.expire(place, now);
                    }
                    let given = t.nearest_after(&mut pass, taken, now);
                    // The looks of a record the step opened are the true ones.
                    for opened in &pass.opened[..pass.open_count] {
                        let record = opened.record;
                        let mut looks = (None, None);
                        for (place, s) in t.slots.iter().enumerate() {
                            if s.owner == record {
                                t.look(place, now, &mut looks);
                            }
                        }
                        let r = t.next[usize::from(record)];
                        let kept = (r.mono, r.calendar);
                        let true_looks = (looks.0.unwrap_or(NEVER), looks.1.unwrap_or(NEVER));
                        let due = |(mono, calendar): (u64, u64)| {
                            mono <= now.mono || calendar <= now.calendar
                        };
                        assert_eq!(due(kept), due(true_looks), "step {step}: record {record}");
                        if !due(kept) {
                            assert_eq!(kept, true_looks, "step {step}: record {record}");
                        }
                    }
                    let full = full_looks(&t, now);
                    assert!(
                        no_later(given, full, now),
                        "step {step}: {given:?} {full:?}"
                    );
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
        let mut pass = t.pass(both(now));
        let owners = pass.list[..pass.count]
            .iter()
            .map(|&slot| t.expire(slot, both(now)).owner)
            .collect();
        let count = pass.count;
        t.nearest_after(&mut pass, count, both(now));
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
    fn the_records_take_turns_in_a_step_and_between_steps() {
        let mut t = mixed();
        // Records 5 and 6 belong to one user: a turn is a record's.
        t.classify(4, 40);
        t.classify(5, 50);
        t.classify(6, 50);
        for _ in 0..6 {
            once(&mut t, 1, 100);
        }
        for owner in 2..=6 {
            once(&mut t, owner, 180);
            once(&mut t, owner, 190);
        }
        // One timer a record, although record 1 is due longest.
        assert_eq!(take(&mut t, 200), [1, 2, 3, 4]);
        // The next step begins behind the last record served.
        assert_eq!(take(&mut t, 200 + PACE_NS), [5, 6, 1, 2]);
        assert_eq!(take(&mut t, 200 + 2 * PACE_NS), [3, 4, 5, 6]);
        // Further rounds while places are free.
        assert_eq!(take(&mut t, 200 + 3 * PACE_NS), [1, 1, 1, 1]);
    }

    #[test]
    fn full_records_are_read_one_a_step_and_a_round_stays_bounded() {
        // R records of other users due, five of them full: a step reads
        // OPENED_MOST places at most, and each record has its turn in every
        // ceil(R / EXPIRY_BUDGET) + 12 steps.
        for records in [8usize, 40, 208] {
            let mut t = Timers::new();
            for owner in 0..records {
                let owner = owner as u8;
                t.classify(owner, 7);
                // The full ones stand apart, so that each ends a step.
                if usize::from(owner) % (records / 5).max(1) == 0
                    && t.used() + PER_PROCESS <= SLOTS - ROOT_SLOTS
                {
                    for _ in 0..PER_PROCESS {
                        let id = t.create(owner, 10, 0, false).unwrap();
                        t.set(owner, id, Some(1), MIN_INTERVAL, both(0), false)
                            .unwrap();
                    }
                }
                t.alarm(owner, Some(1), MIN_INTERVAL, both(0)).unwrap();
            }
            let round = records.div_ceil(EXPIRY_BUDGET) + 12;
            let mut last = vec![0usize; records];
            for step in 1..=8 * round {
                let now = both(step as u64 * PACE_NS);
                let mut pass = t.pass(now);
                assert!(pass.read <= OPENED_MOST, "{} places read", pass.read);
                for &place in &pass.list[..pass.count] {
                    last[usize::from(t.expire(place, now).owner)] = step;
                }
                let count = pass.count;
                t.nearest_after(&mut pass, count, now);
                for (owner, &at) in last.iter().enumerate() {
                    assert!(
                        step - at <= round,
                        "{records} records: record {owner} at step {step}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_due_record_waits_a_round_at_most() {
        // R records of other users that stay due: each gets an expiry in every
        // ceil(R / EXPIRY_BUDGET) steps, and each of its N timers in N times that.
        for records in [1usize, 3, 4, 5, 9, 40, 160] {
            let mut t = Timers::new();
            let period = MIN_INTERVAL;
            let mut places = Vec::new();
            for k in 0..records {
                let owner = (k * 255 / records) as u8 + 1;
                t.classify(owner, 7);
                let timers = if k == 0 {
                    3.min(SLOTS - ROOT_SLOTS - records + 1)
                } else {
                    1
                };
                for _ in 0..timers {
                    let id = t.create(owner, 10, 0, false).unwrap();
                    t.set(owner, id, Some(1), period, both(0), false).unwrap();
                    places.push((owner, t.find(owner, id).unwrap()));
                }
            }
            let round = records.div_ceil(EXPIRY_BUDGET);
            let mut last = vec![0usize; places.len()];
            let mut of_record = [0usize; 256];
            for step in 1..=20 * round {
                let now = both(step as u64 * PACE_NS);
                let mut pass = t.pass(now);
                for &place in &pass.list[..pass.count] {
                    let owner = t.expire(place, now).owner;
                    let at = places.iter().position(|&(_, p)| p == place).unwrap();
                    last[at] = step;
                    of_record[usize::from(owner)] = step;
                }
                let count = pass.count;
                t.nearest_after(&mut pass, count, now);
                for (at, &(owner, _)) in places.iter().enumerate() {
                    let n = places.iter().filter(|p| p.0 == owner).count();
                    assert!(
                        step - of_record[usize::from(owner)] <= round,
                        "{records} records: record {owner} at step {step}"
                    );
                    assert!(
                        step - last[at] <= n * round,
                        "{records} records: a timer of {owner} at step {step}"
                    );
                }
            }
        }
    }

    /// Records 1 to 4 of other users, each with a timer far ahead and one
    /// that `early` arms now and disarms, which leaves the record an early
    /// look with nothing due; record 5 has a periodic timer.
    fn with_early_looks() -> (Timers, [u32; 4]) {
        let mut t = Timers::new();
        let mut early = [0; 4];
        for owner in 1..=5 {
            t.classify(owner, 10);
        }
        for (owner, id) in (1..=4).zip(&mut early) {
            once(&mut t, owner, HORIZON);
            *id = t.create(owner, 10, 0, false).unwrap();
        }
        let honest = t.create(5, 10, 0, false).unwrap();
        t.set(5, honest, Some(1), MIN_INTERVAL, both(0), false)
            .unwrap();
        (t, early)
    }

    fn arm_and_disarm(t: &mut Timers, early: [u32; 4], now: u64) {
        for (owner, id) in (1..=4).zip(early) {
            t.set(owner, id, Some(now), 0, both(now), false).unwrap();
            t.set(owner, id, None, 0, both(now), false).unwrap();
        }
    }

    #[test]
    fn records_armed_and_disarmed_again_do_not_starve_the_others() {
        let (mut t, early) = with_early_looks();
        let mut served = 0;
        for step in 1..=20 {
            let now = step * PACE_NS;
            arm_and_disarm(&mut t, early, now);
            served += take(&mut t, now).len();
        }
        // Five records count, so each has a turn in every two steps.
        assert!(served >= 10, "{served} expiries in 20 steps");
    }

    #[test]
    fn a_step_that_opens_ordinary_records_and_takes_none_closes_the_pace() {
        let (mut t, early) = with_early_looks();
        arm_and_disarm(&mut t, early, PACE_NS);
        assert_eq!(take(&mut t, PACE_NS), Vec::<u8>::new());
        assert_eq!(t.earliest(both(PACE_NS)).0, Some(2 * PACE_NS));
        assert_eq!(take(&mut t, PACE_NS + 1), Vec::<u8>::new());
    }

    /// A step that spends its budget on a signal of root's timer takes no
    /// timer of another user though one is due: it is not their step, and the
    /// next one takes theirs.
    #[test]
    fn a_step_that_root_fills_leaves_the_pace_of_the_others_open() {
        let mut t = mixed();
        let root = (0..=u8::MAX).find(|&owner| t.is_root(owner)).unwrap();
        once(&mut t, root, 100);
        once(&mut t, 1, 100);
        let mut pass = t.pass(both(200));
        assert_eq!(pass.count, 2);
        assert_eq!(t.expire(pass.list[0], both(200)).owner, root);
        t.nearest_after(&mut pass, 1, both(200));
        assert_eq!(take(&mut t, 201), vec![1]);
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
