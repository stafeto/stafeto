// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The stack thread's books of the switch that need no system call: who owns a consumer
//! number, the groups of ports the registry holds for the switch, how many pages of rings
//! one step maps, and the small rules the review of Sh4b2 asked for. They build for the host,
//! where `cargo test -p netd` runs them; `consumers.rs` and `switch.rs` call them.

use crate::ports::{Binding, PortMap, Proto};
use crate::spsc::Spsc;
use crate::switchlogic::tables::{MAX_CONSUMERS, MAX_GROUPS, MAX_INSTANCES};
use proto_net::switch as sw;

/// The methods the session of the tunnel service uses: it attaches to the switch, holds its
/// UDP port and joins the group. Every other method, a method added later and a number that
/// names no method are closed to that session until someone lists them here.
pub const TUNNEL_METHODS: [proto_net::Method; 3] = [
    proto_net::Method::Attach,
    proto_net::Method::PortHold,
    proto_net::Method::Join,
];

/// The highest native tunnel generation survives departure of its session.
#[derive(Default)]
pub struct TunnelGeneration(u32);

impl TunnelGeneration {
    /// Whether a request of `method` on `label` is let through. A session that carries the
    /// tunnel mark of init (`proto_init::vpn_mark`) is let through for `TUNNEL_METHODS` alone;
    /// the mark comes from init's table at the making of the session and the client cannot
    /// widen it. Any other session is not limited here.
    pub fn admit(&mut self, label: u64, method: u16) -> bool {
        let Some(generation) = proto_init::vpn_generation(label) else {
            return true;
        };
        if generation < self.0 {
            return false;
        }
        self.0 = generation;
        cfg!(feature = "break-vpn-methods-open")
            || proto_net::Method::from_number(method).is_some_and(|m| TUNNEL_METHODS.contains(&m))
    }

    pub fn grants(&self, label: u64, used: bool, h: sw::Hold) -> bool {
        proto_init::vpn_generation(label) == Some(self.0)
            && !used
            && h == sw::Hold {
                protocol: 17,
                first: 51820,
                count: 1,
                flags: 0,
            }
    }
}

#[test]
fn vpn_grant_is_exclusive_and_generation_scoped() {
    let mut book = TunnelGeneration::default();
    let h = sw::Hold {
        protocol: 17,
        first: 51820,
        count: 1,
        flags: 0,
    };
    let old = proto_init::vpn_mark(0) | 1;
    let new = proto_init::vpn_mark(1) | 2;
    let method = proto_net::Method::PortHold.number();
    assert!(book.admit(old, method));
    assert!(book.grants(old, false, h));
    assert!(!book.grants(old, true, h));
    for other in [
        sw::Hold { protocol: 6, ..h },
        sw::Hold { first: 51821, ..h },
        sw::Hold { count: 2, ..h },
        sw::Hold {
            flags: sw::REUSEPORT,
            ..h
        },
    ] {
        assert!(!book.grants(old, false, other));
    }
    assert!(book.admit(new, method));
    assert!(!book.admit(old, method));
    assert!(!book.grants(old, false, h));
    assert!(book.grants(new, false, h));
    for m in proto_net::Method::ALL {
        assert_eq!(
            book.admit(new, m.number()),
            TUNNEL_METHODS.contains(&m),
            "{m:?}"
        );
        assert!(book.admit(1, m.number()), "{m:?}");
    }
    for number in [0, 46, 61, 64, u16::MAX] {
        assert!(proto_net::Method::from_number(number).is_none());
        assert!(!book.admit(new, number));
        assert!(book.admit(1, number));
    }
    for plain in [1, proto_net::ROOT, 1 << 63, proto_net::sockets::PASS] {
        assert!(!book.grants(plain, false, h));
    }
}

/// The ports of a group, `first` to `first + count - 1`, without a sum that can pass 65 535
/// in 16 bits (`first` 65 535 and `count` 1 is a whole group).
pub fn hold_ports(first: u16, count: u8) -> core::ops::RangeInclusive<u16> {
    let last = u32::from(first) + u32::from(count).saturating_sub(1);
    first..=last.min(65535) as u16
}

/// A consumer a session holds: its number and the generation the number had when it was
/// given. A number given again has another generation, so a session that kept the old pair
/// reaches nothing of the new consumer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mine {
    pub number: u8,
    pub generation: u32,
}

/// The generations of the consumer numbers that are in use.
pub struct Owners {
    generation: [Option<u32>; MAX_CONSUMERS],
}

impl Owners {
    pub const fn new() -> Owners {
        Owners {
            generation: [None; MAX_CONSUMERS],
        }
    }

    pub fn give(&mut self, number: u8, generation: u32) -> Mine {
        self.generation[usize::from(number)] = Some(generation);
        Mine { number, generation }
    }

    pub fn drop_number(&mut self, number: u8) {
        self.generation[usize::from(number)] = None;
    }

    /// Whether `mine` still names the consumer that holds its number.
    pub fn is_current(&self, mine: Mine) -> bool {
        self.generation
            .get(usize::from(mine.number))
            .copied()
            .flatten()
            == Some(mine.generation)
    }
}

impl Default for Owners {
    fn default() -> Owners {
        Owners::new()
    }
}

/// How a consumer that leaves gets out of the switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leave {
    /// The switch never had the ring: its number is free at once.
    Free,
    /// The switch has it: it is asked to detach, and answers.
    Detach,
}

/// The way out of a consumer whose ring the switch was given (`given`) or not.
pub const fn leave_by(given: bool) -> Leave {
    if given { Leave::Detach } else { Leave::Free }
}

/// The pages of rings that one step of the stack maps or unmaps in all: a step of the stack
/// is bound, and a page costs the kernel about 140 ticks.
pub struct Chunks {
    left: u64,
}

impl Chunks {
    pub const fn new(pages: u64) -> Chunks {
        Chunks { left: pages }
    }

    /// All `want` pages from what is left for this step, or nothing: a ring is mapped and
    /// unmapped in whole pieces.
    pub fn take(&mut self, want: u64) -> bool {
        if want > self.left {
            return false;
        }
        self.left -= want;
        true
    }
}

/// The mappings of the network service that its shared buffers and the rings of its consumers
/// draw on, one budget for both. The kernel gives a process 128 (`abi::MAX_MAPPINGS`); what the
/// service keeps for itself is `OWN_MAPPINGS`, and the rest is shared:
/// a buffer of a session takes one, a ring one for each chunk of `MAP_CHUNK` pages (11 for
/// `Layout::DEFAULT`, so eight rings take 88 and leave 14 buffers). A request that does not fit
/// is refused up front (BUFFER with its table full, ATTACH with `LimitReached`), and no
/// `mem_map` fails later for a caller that was told OK.
pub const NETD_MAPPINGS: u32 = abi::MAX_MAPPINGS - OWN_MAPPINGS;

/// The mappings of the service itself: its segments, stacks, device windows, rings and tables,
/// at most `WINDOW_MAPPINGS` in any configuration, and the guarded stacks of its threads (the
/// switch, the roots and one for each instance), each of which splits its segment in two more.
pub const OWN_MAPPINGS: u32 = WINDOW_MAPPINGS + 2 * (2 + MAX_INSTANCES as u32);
const WINDOW_MAPPINGS: u32 = 14;

/// What every instance's `Mappings::shared` draws on: the service has one process and one
/// budget, whatever the number of its instances.
static SHARED_USED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The mappings reserved from the budget: one for each buffer, one for each chunk of a ring.
pub struct Mappings {
    used: u32,
    /// The budget is the service's (`SHARED_USED`), and `used` counts what this table took.
    shared: bool,
}

impl Mappings {
    pub const fn new() -> Mappings {
        Mappings {
            used: 0,
            shared: false,
        }
    }

    /// A table that draws on the budget of the whole service.
    pub const fn shared() -> Mappings {
        Mappings {
            used: 0,
            shared: true,
        }
    }

    /// The mappings a ring of `bytes` bytes takes when it is mapped `chunk_pages` pages at a time.
    pub const fn for_ring(bytes: u64, page: u64, chunk_pages: u64) -> u32 {
        bytes.div_ceil(page).div_ceil(chunk_pages) as u32
    }

    /// Takes `n` mappings, or none when the budget lacks them.
    pub fn reserve(&mut self, n: u32) -> bool {
        use core::sync::atomic::Ordering;
        if self.shared {
            let taken = SHARED_USED.fetch_update(Ordering::AcqRel, Ordering::Acquire, |u| {
                u.checked_add(n).filter(|&sum| sum <= NETD_MAPPINGS)
            });
            if taken.is_err() {
                return false;
            }
            self.used += n;
            return true;
        }
        match self.used.checked_add(n) {
            Some(sum) if sum <= NETD_MAPPINGS => {
                self.used = sum;
                true
            }
            _ => false,
        }
    }

    pub fn release(&mut self, n: u32) {
        use core::sync::atomic::Ordering;
        let n = n.min(self.used);
        if self.shared {
            SHARED_USED.fetch_sub(n, Ordering::AcqRel);
        }
        self.used -= n;
    }

    pub fn used(&self) -> u32 {
        self.used
    }
}

impl Default for Mappings {
    fn default() -> Mappings {
        Mappings::new()
    }
}

/// A group of ports the registry holds for the switch: from a PORT_HOLD to the switch's
/// `Back::Freed`. All zeros is an unused slot.
#[derive(Clone, Copy, Default)]
pub struct Hold {
    pub used: bool,
    /// 6 or 17.
    pub proto: u8,
    pub count: u8,
    pub first: u16,
    /// Both holders set SO_REUSEPORT, and the effective user that did.
    pub shared: bool,
    pub uid: u32,
    /// Descriptions that hold the group (places); the last one letting go ends it.
    pub holders: u32,
    /// The switch refused the group: its ports are free, and the slot stays until the
    /// descriptions that name it have closed (their closes must not reach a later group).
    pub failed: bool,
}

impl Hold {
    /// What the registry compares a bind to `port` with: the group is a listening socket on
    /// every address.
    pub fn binding(&self, port: u16) -> Option<Binding> {
        let inside =
            port >= self.first && u32::from(port) < u32::from(self.first) + u32::from(self.count);
        (self.used && !self.failed && inside).then_some(Binding {
            proto: self.proto(),
            address: [0; 4],
            port,
            listening: true,
            connected: false,
            reuse: false,
            share_uid: self.shared.then_some(self.uid),
        })
    }

    pub fn proto(&self) -> Proto {
        if self.proto == 6 {
            Proto::Tcp
        } else {
            Proto::Udp
        }
    }
}

/// The groups, and the descriptions of ports that closed and whose group has not been told.
pub struct Holds {
    pub list: [Hold; MAX_GROUPS],
    /// LEAVEs owed to the switch, one place for each group and consumer number (the generation
    /// of the consumer that owes it): a session closed its last description of a group. A place
    /// cannot be lost to a full queue, and a number given again overwrites the old pair's.
    leaves: [[Option<u32>; MAX_CONSUMERS]; MAX_GROUPS],
    /// A count for each group (u32: a flood of closes cannot saturate it).
    due: [u32; MAX_GROUPS],
}

impl Holds {
    pub const fn new() -> Holds {
        Holds {
            list: [Hold {
                used: false,
                proto: 0,
                count: 0,
                first: 0,
                shared: false,
                uid: 0,
                holders: 0,
                failed: false,
            }; MAX_GROUPS],
            due: [0; MAX_GROUPS],
            leaves: [[None; MAX_CONSUMERS]; MAX_GROUPS],
        }
    }

    /// A session closed a description of group `group` (1-based): when none of the
    /// descriptions it still holds (`still`, their groups) is of that group, its consumer has to
    /// leave the group, or the switch goes on steering new connections to a socket nobody
    /// listens on. Returns whether a LEAVE is owed now (false: more descriptions of the group
    /// are held, or the session has no consumer). An owed LEAVE stays until it is sent.
    pub fn closed_by(
        &mut self,
        group: u8,
        mine: Option<Mine>,
        mut still: impl Iterator<Item = u8>,
    ) -> bool {
        let Some(mine) = mine else { return false };
        if group == 0 || usize::from(group) > MAX_GROUPS || still.any(|g| g == group) {
            return false;
        }
        match self.leaves[usize::from(group) - 1].get_mut(usize::from(mine.number)) {
            Some(place) => {
                *place = Some(mine.generation);
                true
            }
            None => false,
        }
    }

    /// A LEAVE owed, left in its place until `leave_told`.
    pub fn next_leave(&self) -> Option<(u8, Mine)> {
        self.leaves.iter().enumerate().find_map(|(g, row)| {
            row.iter().enumerate().find_map(|(n, place)| {
                place.map(|generation| {
                    (
                        g as u8 + 1,
                        Mine {
                            number: n as u8,
                            generation,
                        },
                    )
                })
            })
        })
    }

    pub fn leave_told(&mut self, group: u8, mine: Mine) {
        self.cancel_leave(group, mine);
    }

    /// The consumer `mine` is to join `group` again: a LEAVE it owes for the group is void (it
    /// would undo the join), unless it is a LEAVE of an older consumer of the number.
    pub fn cancel_leave(&mut self, group: u8, mine: Mine) {
        let place = usize::from(group)
            .checked_sub(1)
            .and_then(|g| self.leaves.get_mut(g))
            .and_then(|row| row.get_mut(usize::from(mine.number)));
        if let Some(place) = place.filter(|p| **p == Some(mine.generation)) {
            *place = None;
        }
    }

    /// The group (0-based) of the same ports that shares them with this user.
    pub fn same(&self, proto: u8, first: u16, count: u8, shared: bool, uid: u32) -> Option<usize> {
        self.list.iter().position(|h| {
            h.used
                && !h.failed
                && h.holders > 0
                && (h.proto, h.first, h.count) == (proto, first, count)
                && shared
                && h.shared
                && h.uid == uid
        })
    }

    pub fn free_slot(&self) -> Option<usize> {
        self.list.iter().position(|h| !h.used)
    }

    /// A description joined group `group` (1-based): one more holder, or a new group whose
    /// ports the registry takes. False, and no group, when another instance holds one of the
    /// ports.
    #[must_use]
    pub fn add(&mut self, group: u8, h: Hold, ports: &mut PortMap) -> bool {
        let book = &mut self.list[usize::from(group) - 1];
        if book.used {
            book.holders += 1;
            return true;
        }
        for port in hold_ports(h.first, h.count) {
            if !ports.hold(port) {
                for taken in h.first..port {
                    ports.release(taken);
                }
                return false;
            }
        }
        *book = Hold {
            used: true,
            holders: 1,
            ..h
        };
        true
    }

    /// The group is gone from the switch's tables: the slot and the ports go.
    pub fn freed(&mut self, group: u8, tcp: &mut PortMap, udp: &mut PortMap) {
        let book = &mut self.list[usize::from(group) - 1];
        if !book.used || book.failed {
            return;
        }
        let (proto, first, count) = (book.proto(), book.first, book.count);
        *book = Hold::default();
        self.due[usize::from(group) - 1] = 0;
        let map = if proto == Proto::Tcp { tcp } else { udp };
        for port in hold_ports(first, count) {
            map.release(port);
        }
    }

    /// A holder `add` counted goes before the switch heard of it (its command did not fit the
    /// ring): the ports of a group with no holder left go with it.
    pub fn unhold(&mut self, group: u8, tcp: &mut PortMap, udp: &mut PortMap) {
        let book = &mut self.list[usize::from(group) - 1];
        if !book.used {
            return;
        }
        book.holders = book.holders.saturating_sub(1);
        if book.holders > 0 {
            return;
        }
        let (proto, first, count, failed) = (book.proto(), book.first, book.count, book.failed);
        *book = Hold::default();
        if !failed {
            let map = if proto == Proto::Tcp { tcp } else { udp };
            for port in hold_ports(first, count) {
                map.release(port);
            }
        }
    }

    /// The switch refused the group's HOLD: it has no tables for it, so no `Freed` will come.
    /// The ports are free at once; the slot goes when the descriptions that name it have
    /// closed (`told`), so that a close never counts against a group made later in the slot.
    pub fn failed(&mut self, group: u8, tcp: &mut PortMap, udp: &mut PortMap) {
        let book = &mut self.list[usize::from(group) - 1];
        if !book.used || book.failed {
            return;
        }
        book.failed = true;
        let map = if book.proto() == Proto::Tcp { tcp } else { udp };
        for port in hold_ports(book.first, book.count) {
            map.release(port);
        }
        if book.holders == 0 {
            *book = Hold::default();
        }
    }

    /// Whether the switch has to hear of closes of this group (it has the group).
    pub fn switch_has(&self, group: u8) -> bool {
        let h = &self.list[usize::from(group) - 1];
        h.used && !h.failed
    }

    /// A description of group `group` (1-based) closed: its group is to hear of it. Not
    /// counted when the group is gone.
    pub fn closed(&mut self, group: u8) {
        let g = usize::from(group) - 1;
        if self.list[g].used {
            self.due[g] += 1;
        }
    }

    /// The next group (1-based) with closes to tell, and takes one of them from the count.
    pub fn next_due(&mut self) -> Option<u8> {
        let g = self.due.iter().position(|&n| n > 0)?;
        Some(g as u8 + 1)
    }

    pub fn told(&mut self, group: u8) {
        let g = usize::from(group) - 1;
        self.due[g] = self.due[g].saturating_sub(1);
        let h = &mut self.list[g];
        h.holders = h.holders.saturating_sub(1);
        if h.failed && h.holders == 0 {
            *h = Hold::default();
        }
    }

    pub fn due_of(&self, group: u8) -> u32 {
        self.due[usize::from(group) - 1]
    }
}

impl Default for Holds {
    fn default() -> Holds {
        Holds::new()
    }
}

/// The code a JOIN the switch refused is answered with (`why` is `Tables::why_join`'s number).
pub const fn join_refusal(why: u8) -> u32 {
    match why {
        2 => proto_net::BAD_FD,
        3 => proto_net::IN_USE,
        4 => proto_net::NO_SPACE,
        _ => proto_net::INVALID,
    }
}

/// One JOIN whose answer waits for the switch.
struct JoinWait<T> {
    group: u8,
    /// What answers the client (the deferred reply).
    held: T,
    /// The JOIN went into the ring of commands, behind the consumer's ATTACH.
    queued: bool,
}

/// The JOINs whose answers wait for the switch thread: one for each consumer number, so the
/// state is bound by `MAX_CONSUMERS`. The answer to a JOIN says the membership is in force: it
/// is given when the switch has applied the JOIN, which it does after the ATTACH of the
/// consumer and the HOLD of the group that went into the same ring before it (the ring is in
/// order), so one answer covers all three. The JOIN itself goes into the ring only after the
/// ATTACH did (`unsent`), since the ATTACH waits for the ring to be mapped.
pub struct JoinWaits<T> {
    slots: [Option<JoinWait<T>>; MAX_CONSUMERS],
}

impl<T> JoinWaits<T> {
    pub const fn new() -> JoinWaits<T> {
        JoinWaits {
            slots: [const { None }; MAX_CONSUMERS],
        }
    }

    /// Keeps the answer of consumer `c`'s JOIN of `group`. The answer comes back as the error
    /// when the consumer has a JOIN waiting already.
    pub fn begin(&mut self, c: u8, group: u8, held: T) -> Result<(), T> {
        match self.slots.get_mut(usize::from(c)) {
            Some(slot @ None) => {
                *slot = Some(JoinWait {
                    group,
                    held,
                    queued: false,
                });
                Ok(())
            }
            _ => Err(held),
        }
    }

    /// Whether consumer `c` has a JOIN waiting.
    pub fn waits(&self, c: u8) -> bool {
        self.slots.get(usize::from(c)).is_some_and(Option::is_some)
    }

    /// The group of the JOIN of consumer `c` that is to go into the ring of commands now: it
    /// has not gone and the consumer's ATTACH is in the ring (`attached`).
    pub fn unsent(&self, c: u8, attached: bool) -> Option<u8> {
        let wait = self.slots.get(usize::from(c))?.as_ref()?;
        (attached && !wait.queued).then_some(wait.group)
    }

    /// The JOIN of consumer `c` went into the ring of commands.
    pub fn sent(&mut self, c: u8) {
        if let Some(Some(wait)) = self.slots.get_mut(usize::from(c)) {
            wait.queued = true;
        }
    }

    /// The switch applied (or refused) the JOIN of consumer `c` to `group`: the answer that
    /// waited. None when no JOIN of that group was in the ring (a late word about a consumer
    /// that left).
    pub fn answered(&mut self, c: u8, group: u8) -> Option<T> {
        let slot = self.slots.get_mut(usize::from(c))?;
        match slot {
            Some(wait) if wait.queued && wait.group == group => slot.take().map(|w| w.held),
            _ => None,
        }
    }

    /// The JOIN of consumer `c` to `group` that has not gone into the ring ends (its description
    /// closed): its answer, to be given an error. None when the JOIN is of another group or
    /// is in the ring already (the LEAVE behind it undoes it).
    pub fn end_unsent(&mut self, c: u8, group: u8) -> Option<T> {
        let slot = self.slots.get_mut(usize::from(c))?;
        match slot {
            Some(wait) if !wait.queued && wait.group == group => slot.take().map(|w| w.held),
            _ => None,
        }
    }

    /// Consumer `c` left or never had the ring: its waiting answer, to be given an error.
    pub fn end(&mut self, c: u8) -> Option<T> {
        self.slots
            .get_mut(usize::from(c))?
            .take()
            .map(|wait| wait.held)
    }
}

impl<T> Default for JoinWaits<T> {
    fn default() -> JoinWaits<T> {
        JoinWaits::new()
    }
}

/// Whether PORT_HOLD may take these ports: none is inside a block of ephemeral ports a
/// consumer holds (the registry reserves the block, and a group there would be taken from
/// under it).
pub fn ports_free_of_blocks(map: &PortMap, first: u16, count: u8) -> bool {
    hold_ports(first, count).all(|p| !map.is_reserved(p))
}

/// The address the switch was last told, and whether a new one is still to be told. The
/// command ring can be full; the address stays due until a push succeeds.
pub struct AddressSync {
    told: ([u8; 4], u8),
}

impl AddressSync {
    pub const fn new() -> AddressSync {
        AddressSync { told: ([0; 4], 0) }
    }

    pub fn due(&self, now: ([u8; 4], u8)) -> bool {
        self.told != now
    }

    /// The push of `now` succeeded.
    pub fn done(&mut self, now: ([u8; 4], u8)) {
        self.told = now;
    }
}

impl Default for AddressSync {
    fn default() -> AddressSync {
        AddressSync::new()
    }
}

/// For each consumer number, the generation and DONE head the switch last woke it for. A new
/// consumer on a number starts from nothing, whatever the last one left.
pub struct Woken {
    seen: [(u32, u32); MAX_CONSUMERS],
}

impl Woken {
    pub const fn new() -> Woken {
        Woken {
            seen: [(0, 0); MAX_CONSUMERS],
        }
    }

    /// Whether DONE head `head` of consumer `c` of generation `generation` is news.
    pub fn news(&mut self, c: usize, generation: u32, head: u32) -> bool {
        let (g, h) = self.seen[c];
        let from = if g == generation { h } else { 0 };
        self.seen[c] = (generation, head);
        head != from
    }
}

impl Default for Woken {
    fn default() -> Woken {
        Woken::new()
    }
}

/// Puts `word` in `ring`; false when it is full (the caller drops the frame and gives its
/// buffer back: a full ring of frames for the stack is no fault of the books).
pub fn offer<const N: usize>(ring: &Spsc<N>, word: u32) -> bool {
    ring.push(word)
}

/// Whether a consumer's frame has to wait: it holds its share of the queue (`inflight` of
/// `cap`), or no buffer is free.
pub const fn blocked(inflight: usize, cap: usize, free: usize) -> bool {
    inflight >= cap || free == 0
}

/// Whether the switch has work now: a consumer has a frame in its TX ring that is not
/// blocked (a blocked one waits for the 1 ms timer or a returned buffer), or a command waits.
pub fn has_work(
    consumers: impl IntoIterator<Item = (bool, usize)>,
    cap: usize,
    free: usize,
    commands: bool,
) -> bool {
    commands
        || consumers
            .into_iter()
            .any(|(pending, inflight)| pending && !blocked(inflight, cap, free))
}

/// What a frame of the segmentation offload that the switch holds says to `has_work`, apart
/// from the other consumers' entries (their `blocked` rule is about buffers of one frame and does
/// not fit a frame that needs a chain): `copying` (its chain is taken, so a chunk is to copy),
/// `can_take` (the chain can be taken now), `completed` (the device posted used buffers that the
/// next step gives back, which may be what the frame waits for), `period_left`. A waiting frame
/// counts as work whenever `completed`, whatever `free` is: a step that gave the buffers to the
/// stack leaves `free` at 0 and the used entries that remain raise no interrupt of their own.
pub const fn tso_work(copying: bool, can_take: bool, completed: bool, period_left: bool) -> bool {
    period_left && (copying || can_take || completed)
}

/// Whether the entry of a consumer that holds no frame of the offload may take a buffer while a
/// frame of the offload of another waits for its chain (`waiting`): none may, so that the buffers
/// the device returns gather up to the chain. The device returns what it holds in finite time, and
/// the pool (`TX_BUFFERS - STACK_SHARE`, 64) is above the nine buffers of the longest chain, so a
/// waiting frame gets its chain after the buffers in flight return, however many consumers send.
pub const fn may_send_small(waiting: bool) -> bool {
    !waiting
}

/// What the end of a pass of the ENA switch decides about polling (the interrupt of the pair stays
/// closed and the passes come from a timer and from a consumer that is about to sleep), given
/// `polling` now, `quiet` passes in a row that moved no frame, `may_enter` (an interrupt came that
/// has not been acknowledged), `awake` (a consumer that is not sleeping) and `moved` (this pass
/// moved a frame). Returns the new state and count. A consumer that runs when the interrupt comes
/// starts polling; polling goes on while a consumer runs and passes find frames, and stops when
/// every consumer sleeps or `quiet_max` passes in a row find none.
pub const fn poll_next(
    polling: bool,
    quiet: u8,
    may_enter: bool,
    awake: bool,
    moved: bool,
    quiet_max: u8,
) -> (bool, u8) {
    if !awake {
        return (false, 0);
    }
    if polling {
        let quiet = if moved { 0 } else { quiet.saturating_add(1) };
        return (quiet < quiet_max, quiet);
    }
    (may_enter, 0)
}

/// The one timer of the ENA switch thread: the deadline it is set for, the deadline the polling
/// put there, and the earliest deadline the pass asked for. Times are absolute nanoseconds; the
/// caller's `set` is told `Some(at)` to set the timer and `None` to cancel it, and says whether
/// the call worked.
#[derive(Clone, Copy, Debug, Default)]
pub struct Alarm {
    due: Option<u64>,
    poll_at: Option<u64>,
    want: Option<u64>,
}

impl Alarm {
    pub const fn new() -> Alarm {
        Alarm {
            due: None,
            poll_at: None,
            want: None,
        }
    }

    /// The deadline the timer is set for, if it is set.
    pub const fn due(&self) -> Option<u64> {
        self.due
    }

    /// A pass begins: what the last one asked for is not wanted any more.
    pub fn begin(&mut self) {
        self.want = None;
    }

    /// The timer fired.
    pub fn fired(&mut self) {
        self.due = None;
    }

    /// The timer is set for `at`, unless it is set for an earlier time. True when it was set.
    pub fn arm(&mut self, at: u64, set: &mut dyn FnMut(Option<u64>) -> bool) -> bool {
        if self.due.is_none_or(|due| at < due) && set(Some(at)) {
            self.due = Some(at);
            return true;
        }
        false
    }

    /// The pass needs a timer at `at` (the sweep, entries that wait for a period). The request
    /// is kept until the pass ends, so that the end of a polling brings it back.
    pub fn request(&mut self, at: u64, set: &mut dyn FnMut(Option<u64>) -> bool) {
        self.want = Some(self.want.map_or(at, |w| w.min(at)));
        self.arm(at, set);
    }

    /// The polling asks for its period's deadline `at`: it is remembered when it is the timer's.
    pub fn poll(&mut self, at: u64, set: &mut dyn FnMut(Option<u64>) -> bool) {
        if self.arm(at, set) {
            self.poll_at = Some(at);
        }
    }

    /// The polling ended: the timer of its period would bring a pass for nothing and is
    /// cancelled, and the deadline a pass asked for that the polling's timer was ahead of is
    /// set again.
    pub fn polling_ended(&mut self, set: &mut dyn FnMut(Option<u64>) -> bool) {
        if self.poll_at.take().is_some_and(|at| self.due == Some(at)) {
            let _ = set(None);
            self.due = None;
            if cfg!(feature = "break-switch-timer-cancel") {
                return;
            }
            if let Some(at) = self.want {
                self.arm(at, set);
            }
        }
    }
}

/// Whether a step that has taken `taken` frames may take another: the first `base` go
/// whatever the time, the rest only while the step is short.
pub const fn may_take(taken: usize, base: usize, over_soft: bool) -> bool {
    taken < base || !over_soft
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polling_starts_at_an_interrupt_that_finds_a_consumer_running() {
        assert_eq!(poll_next(false, 0, true, true, true, 2), (true, 0));
        // No interrupt waiting for its acknowledgement: the vector is open, nothing to hold.
        assert_eq!(poll_next(false, 0, false, true, true, 2), (false, 0));
        // Every consumer sleeps: the old way (acknowledge, open the vector).
        assert_eq!(poll_next(false, 0, true, false, true, 2), (false, 0));
    }

    #[test]
    fn polling_goes_on_while_passes_move_frames_and_stops_when_the_consumers_sleep() {
        assert_eq!(poll_next(true, 1, false, true, true, 2), (true, 0));
        assert_eq!(poll_next(true, 0, false, false, true, 2), (false, 0));
    }

    #[test]
    fn polling_stops_after_the_quiet_passes_of_a_consumer_that_runs_and_does_nothing() {
        let (p, q) = poll_next(true, 0, false, true, false, 2);
        assert_eq!((p, q), (true, 1));
        let (p, q) = poll_next(p, q, false, true, false, 2);
        assert_eq!((p, q), (false, 2));
        // The count saturates, whatever the run.
        assert_eq!(
            poll_next(true, u8::MAX, false, true, false, 2),
            (false, u8::MAX)
        );
    }

    #[test]
    fn eight_default_rings_take_88_of_102_and_the_tenth_is_refused() {
        use proto_net::switch::{Layout, PAGE};
        let n = Mappings::for_ring(Layout::DEFAULT.total() as u64, PAGE as u64, 64);
        assert_eq!(n, 11);
        let mut m = Mappings::new();
        for _ in 0..8 {
            assert!(m.reserve(n));
        }
        assert_eq!(m.used(), 88);
        // The number of consumers is bound apart (`switch N`); the mappings allow nine.
        assert!(m.reserve(n));
        assert!(!m.reserve(n), "a refusal takes nothing");
        assert_eq!(m.used(), 99);
        m.release(n);
        assert!(m.reserve(n));
        // The biggest ring the layout allows takes three times what a default ring does:
        // two fit an empty budget and the third is refused.
        let big = Layout::new(4096, 512).unwrap();
        let chunks = Mappings::for_ring(big.total() as u64, PAGE as u64, 64);
        let mut m = Mappings::new();
        assert!(m.reserve(chunks) && m.reserve(chunks));
        assert!(!m.reserve(chunks));
        assert!(!Mappings::new().reserve(NETD_MAPPINGS + 1));
    }

    #[test]
    fn a_leave_is_owed_when_the_last_description_of_a_group_closes() {
        let mine = Mine {
            number: 2,
            generation: 7,
        };
        let mut h = Holds::new();
        // Another description of the group is still held: no leave.
        assert!(!h.closed_by(3, Some(mine), [3u8, 1].into_iter()));
        assert_eq!(h.next_leave(), None);
        // Descriptions of other groups and plain sockets (0) do not count.
        assert!(h.closed_by(3, Some(mine), [1u8, 0, 2].into_iter()));
        assert_eq!(h.next_leave(), Some((3, mine)));
        // The same pair twice is one leave.
        assert!(h.closed_by(3, Some(mine), core::iter::empty()));
        h.leave_told(3, mine);
        assert_eq!(h.next_leave(), None);
        // A session with no consumer, and a close of a plain socket, owe nothing.
        assert!(!h.closed_by(3, None, core::iter::empty()));
        assert!(!h.closed_by(0, Some(mine), core::iter::empty()));
    }

    #[test]
    fn no_leave_is_lost_to_a_full_command_ring_however_many_are_owed() {
        let mut h = Holds::new();
        // Every group and every number owes one: 32 x 8, none dropped.
        for g in 1..=32u8 {
            for n in 0..8u8 {
                let mine = Mine {
                    number: n,
                    generation: 1,
                };
                assert!(h.closed_by(g, Some(mine), core::iter::empty()));
            }
        }
        // The command ring refuses (nothing is told); the owed stay, in the same order.
        let first = h.next_leave();
        assert_eq!(h.next_leave(), first);
        let mut sent = 0;
        while let Some((g, m)) = h.next_leave() {
            h.leave_told(g, m);
            sent += 1;
        }
        assert_eq!(sent, 32 * 8);
    }

    #[test]
    fn a_number_given_again_replaces_the_owed_leave_of_the_old_pair() {
        let mut h = Holds::new();
        let old = Mine {
            number: 2,
            generation: 1,
        };
        let new = Mine {
            number: 2,
            generation: 2,
        };
        assert!(h.closed_by(5, Some(old), core::iter::empty()));
        assert!(h.closed_by(5, Some(new), core::iter::empty()));
        assert_eq!(h.next_leave(), Some((5, new)));
        // Telling the old pair's leave does not void the new one's.
        h.leave_told(5, old);
        assert_eq!(h.next_leave(), Some((5, new)));
    }

    #[test]
    fn a_join_after_the_close_voids_the_owed_leave_in_every_order() {
        let mine = Mine {
            number: 1,
            generation: 4,
        };
        let mut h = Holds::new();
        // close, hold again, join: the leave owed by the close is void.
        assert!(h.closed_by(7, Some(mine), core::iter::empty()));
        h.cancel_leave(7, mine);
        assert_eq!(h.next_leave(), None);
        // close, join, close again: the second close owes a leave again.
        assert!(h.closed_by(7, Some(mine), core::iter::empty()));
        assert_eq!(h.next_leave(), Some((7, mine)));
        // A join of another group, or of another consumer, voids nothing.
        h.cancel_leave(8, mine);
        h.cancel_leave(
            7,
            Mine {
                number: 1,
                generation: 5,
            },
        );
        assert_eq!(h.next_leave(), Some((7, mine)));
    }

    #[test]
    fn a_group_at_port_65535_has_that_port_and_no_wrapped_ones() {
        assert_eq!(hold_ports(65535, 1).collect::<Vec<_>>(), [65535]);
        assert_eq!(hold_ports(65530, 6).count(), 6);
        assert_eq!(hold_ports(80, 3).collect::<Vec<_>>(), [80, 81, 82]);
        let mut holds = Holds::new();
        let (mut tcp, mut udp) = (PortMap::new(), PortMap::new());
        let h = Hold {
            proto: 6,
            count: 1,
            first: 65535,
            ..Hold::default()
        };
        assert!(holds.add(1, h, &mut tcp));
        assert!(tcp.held(65535) && !tcp.held(0));
        holds.freed(1, &mut tcp, &mut udp);
        assert!(!tcp.held(65535) && !tcp.held(0));
    }

    #[test]
    fn a_session_with_an_old_pair_does_not_reach_the_new_consumer() {
        let mut owners = Owners::new();
        let old = owners.give(2, 7);
        assert!(owners.is_current(old));
        owners.drop_number(2);
        assert!(!owners.is_current(old));
        let new = owners.give(2, 8);
        assert!(!owners.is_current(old));
        assert!(owners.is_current(new));
    }

    #[test]
    fn a_ring_the_switch_never_had_frees_its_number_at_once() {
        assert_eq!(leave_by(false), Leave::Free);
        assert_eq!(leave_by(true), Leave::Detach);
    }

    #[test]
    fn eight_rings_share_one_chunk_per_step() {
        let mut step = Chunks::new(64);
        let got: Vec<bool> = (0..8).map(|_| step.take(64)).collect();
        assert_eq!(got.iter().filter(|g| **g).count(), 1);
        assert!(got[0]);
        assert!(!step.take(1));
        // A piece larger than what is left takes nothing.
        let mut step = Chunks::new(64);
        assert!(!step.take(65) && step.take(64));
        // A ring's last piece of 8 pages leaves room for another of 56.
        let mut step = Chunks::new(64);
        assert!(step.take(8) && step.take(56) && !step.take(1));
    }

    #[test]
    fn a_hold_inside_a_block_is_refused() {
        let mut map = PortMap::new();
        let first = crate::ports::EPHEMERAL_FIRST;
        assert!(ports_free_of_blocks(&map, first + 1000, 4));
        map.hold_run(first + 512, 512);
        assert!(!ports_free_of_blocks(&map, first + 600, 1));
        assert!(!ports_free_of_blocks(&map, first + 510, 4));
        assert!(ports_free_of_blocks(&map, first + 1024, 4));
    }

    #[test]
    fn a_group_over_a_port_of_another_instance_is_refused_whole() {
        let claims: &'static crate::ports::Claims =
            Box::leak(Box::new(crate::ports::Claims::new()));
        let (mut mine, mut other) = (Box::new(PortMap::new()), Box::new(PortMap::new()));
        mine.share(claims, 0, crate::ports::Proto::Tcp);
        other.share(claims, 1, crate::ports::Proto::Tcp);
        assert!(other.hold(8002));
        let mut holds = Holds::new();
        let h = Hold {
            proto: 6,
            count: 4,
            first: 8000,
            ..Hold::default()
        };
        assert!(!holds.add(1, h, &mut mine));
        // Nothing of the group is held, the slot is free, and the other's port stays its own.
        assert!(holds.free_slot() == Some(0) && !holds.list[0].used);
        assert!(!mine.held(8000) && !mine.held(8001) && !mine.held(8003));
        assert_eq!(claims.owner(crate::ports::Proto::Tcp, 8002), Some(1));
        assert_eq!(claims.owner(crate::ports::Proto::Tcp, 8000), None);
        other.release(8002);
        assert!(holds.add(1, h, &mut mine));
        assert!(!other.hold(8001) && claims.owner(crate::ports::Proto::Tcp, 8001) == Some(0));
    }

    #[test]
    fn a_failed_hold_gives_back_its_group_every_time() {
        let mut holds = Holds::new();
        let (mut tcp, mut udp) = (PortMap::new(), PortMap::new());
        for _ in 0..(MAX_GROUPS + 1) {
            let slot = holds
                .free_slot()
                .expect("a slot is free after each failure");
            let h = Hold {
                proto: 6,
                count: 2,
                first: 8000,
                ..Hold::default()
            };
            assert!(holds.add(slot as u8 + 1, h, &mut tcp));
            assert!(tcp.held(8000));
            holds.failed(slot as u8 + 1, &mut tcp, &mut udp);
            assert!(!tcp.held(8000) && !tcp.held(8001));
            // The description of the failed group closes: the slot is free again, and a
            // close that comes late reaches nothing.
            holds.closed(slot as u8 + 1);
            assert!(!holds.switch_has(slot as u8 + 1));
            let g = holds.next_due().expect("the close is due");
            holds.told(g);
        }
        assert!(holds.list.iter().all(|h| !h.used));
    }

    #[test]
    fn a_hold_the_ring_could_not_take_goes_back_with_its_ports() {
        let mut holds = Holds::new();
        let (mut tcp, mut udp) = (PortMap::new(), PortMap::new());
        let h = Hold {
            proto: 17,
            count: 1,
            first: 51820,
            ..Hold::default()
        };
        assert!(holds.add(1, h, &mut udp));
        assert!(udp.held(51820));
        // A second holder of the same group goes back first: the group stays.
        assert!(holds.add(1, h, &mut udp));
        holds.unhold(1, &mut tcp, &mut udp);
        assert!(udp.held(51820) && holds.switch_has(1));
        holds.unhold(1, &mut tcp, &mut udp);
        assert!(!udp.held(51820) && !holds.switch_has(1));
        assert_eq!(holds.free_slot(), Some(0));
    }

    #[test]
    fn a_consumer_has_one_waiting_join_and_an_old_word_answers_nothing() {
        let mut waits = JoinWaits::<u32>::new();
        assert!(waits.begin(2, 5, 100).is_ok());
        assert_eq!(waits.begin(2, 6, 101), Err(101), "one for each consumer");
        assert!(waits.begin(3, 5, 102).is_ok());
        // The JOIN goes behind the ATTACH only.
        assert_eq!(waits.unsent(2, false), None);
        assert_eq!(waits.unsent(2, true), Some(5));
        assert_eq!(waits.answered(2, 5), None, "nothing was queued yet");
        waits.sent(2);
        assert_eq!(waits.unsent(2, true), None);
        assert_eq!(waits.answered(2, 6), None, "another group's word");
        assert_eq!(waits.answered(2, 5), Some(100));
        assert_eq!(waits.answered(2, 5), None, "once");
        assert_eq!(waits.end_unsent(3, 6), None, "another group");
        assert_eq!(
            waits.end_unsent(2, 5),
            None,
            "queued: the LEAVE behind it undoes it"
        );
        assert_eq!(waits.end_unsent(3, 5), Some(102));
        assert_eq!(waits.begin(3, 5, 103), Ok(()));
        assert_eq!(waits.end(3), Some(103));
        assert_eq!(waits.end(3), None);
        assert!(!waits.waits(2) && !waits.waits(3));
        assert_eq!(waits.begin(200, 1, 7), Err(7), "no such consumer number");
    }

    #[test]
    fn tunnel_restart_waits_for_release_of_the_exclusive_group() {
        let mut holds = Holds::new();
        let (mut tcp, mut udp) = (PortMap::new(), PortMap::new());
        let h = Hold {
            proto: 17,
            first: 51820,
            count: 1,
            uid: u32::MAX,
            ..Hold::default()
        };
        assert!(holds.add(1, h, &mut udp));
        assert_eq!(holds.same(17, 51820, 1, true, h.uid), None);
        holds.closed(1);
        assert_eq!(holds.next_due(), Some(1));
        holds.told(1);
        assert!(udp.held(51820));
        holds.freed(1, &mut tcp, &mut udp);
        assert!(!udp.held(51820));
        assert!(holds.add(1, h, &mut udp));
    }

    #[test]
    fn closes_of_descriptions_are_counted_exactly() {
        let mut holds = Holds::new();
        let mut tcp = PortMap::new();
        let h = Hold {
            proto: 6,
            count: 1,
            first: 80,
            ..Hold::default()
        };
        assert!(holds.add(1, h, &mut tcp));
        for _ in 1..300 {
            assert!(holds.add(1, h, &mut tcp));
        }
        for _ in 0..300 {
            holds.closed(1);
        }
        assert_eq!(holds.due_of(1), 300);
        let mut told = 0;
        while let Some(g) = holds.next_due() {
            holds.told(g);
            told += 1;
        }
        assert_eq!(told, 300);
        assert_eq!(holds.list[0].holders, 0);
    }

    #[test]
    fn an_address_stays_due_until_a_push_succeeds() {
        let mut sync = AddressSync::new();
        let now = ([10, 0, 2, 15], 24);
        assert!(sync.due(now));
        // The push failed: nothing is recorded, so the next try finds it due.
        assert!(sync.due(now));
        sync.done(now);
        assert!(!sync.due(now));
        assert!(sync.due(([10, 0, 2, 16], 24)));
    }

    #[test]
    fn a_new_consumer_on_a_number_is_woken_for_the_same_head() {
        let mut woken = Woken::new();
        assert!(woken.news(1, 5, 3));
        assert!(!woken.news(1, 5, 3));
        // The next consumer of number 1 gets a frame at once: its head is 3 as the last one's.
        assert!(woken.news(1, 6, 3));
        assert!(!woken.news(1, 6, 3));
    }

    #[test]
    fn a_full_ring_of_frames_for_the_stack_refuses_without_ending_the_service() {
        let ring = Spsc::<256>::new();
        assert!((0..256).all(|i| offer(&ring, i)));
        assert!(!offer(&ring, 256));
        assert_eq!(ring.len(), 256);
    }

    #[test]
    fn blocked_consumers_give_the_switch_no_work() {
        let cap = 10;
        // One consumer waits and holds its whole share: the switch has nothing to run.
        assert!(!has_work([(true, 10)], cap, 5, false));
        // No buffer is free: nothing to run.
        assert!(!has_work([(true, 0)], cap, 0, false));
        // A consumer with room works; a command always works.
        assert!(has_work([(true, 3)], cap, 5, false));
        assert!(has_work([(false, 0)], cap, 5, true));
        assert!(!has_work([(false, 0)], cap, 5, false));
    }

    #[test]
    fn a_step_past_its_soft_time_stops_after_the_base_frames() {
        assert!(may_take(0, 3, true) && may_take(2, 3, true));
        assert!(!may_take(3, 3, true));
        assert!(may_take(3, 3, false) && may_take(7, 3, false));
    }

    #[test]
    fn a_waiting_frame_of_the_offload_is_work_while_used_buffers_wait_even_with_none_free() {
        // The interleaving: the device posted 30 buffers, the step took 16 and the stack got them,
        // `free` is 0, 14 used entries are left. The old rule (the frame as an entry of a consumer
        // with 0 in flight) said "no work" and the switch slept with them posted.
        assert!(!has_work([(true, 0)], 21, 0, false));
        assert!(tso_work(false, false, true, true));
        // Nothing posted, no chain to take: the frame waits for an interrupt and the switch sleeps.
        assert!(!tso_work(false, false, false, true));
        assert!(tso_work(false, true, false, true), "the chain can be taken");
        assert!(tso_work(true, false, false, true), "a chunk is to copy");
        // The share of the period spent: the timer of the next period looks again.
        assert!(!tso_work(true, true, true, false));
    }

    #[test]
    fn small_entries_wait_while_a_frame_of_the_offload_gathers_its_chain() {
        // 64 buffers in the pool, seven consumers keep one-buffer frames in flight, the device
        // returns eight in a round; the frame of nine needs nine free.
        let rounds = |reserve: bool| {
            let (mut free, mut flight) = (0usize, 56usize);
            for round in 1..=100 {
                let returned = flight.min(8);
                flight -= returned;
                free += returned;
                if free >= 9 {
                    return Some(round);
                }
                for _ in 0..7 {
                    if may_send_small(reserve) {
                        // They send while buffers are free, as seven consumers keep doing.
                        while free > 0 && flight < 56 {
                            free -= 1;
                            flight += 1;
                        }
                    }
                }
            }
            None
        };
        assert_eq!(
            rounds(true),
            Some(2),
            "with the reserve it has its chain in two rounds"
        );
        assert_eq!(rounds(false), None, "without it the frame starves");
        assert!(!may_send_small(true) && may_send_small(false));
    }
}
