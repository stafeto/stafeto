// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use crate::{Method, NONBLOCK, WRITE_END};
use proto_wire::{Reader, Status, Writer};

pub const NAMED_END: u32 = 1 << 31;
pub const RAM_BROKER: u64 = 1 << 61;
pub const NAMED_MAX: usize = 128;
pub const NAMED_ROOT_MAX: usize = 96;
pub const NAMED_MAX_WRITE: usize = crate::MAX_WRITE - 8;
const _: () = assert!(crate::ATOMIC <= NAMED_MAX_WRITE);
pub const APPEND: u32 = 4;
pub const NO_READER: u32 = 707;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Endpoint {
    pub id: u32,
    pub generation: u64,
}
impl Endpoint {
    pub const fn anonymous(id: u32) -> Self {
        Self { id, generation: 0 }
    }
    pub const fn named(slot: u32, generation: u64) -> Self {
        Self {
            id: NAMED_END | slot,
            generation,
        }
    }
    /// A socket of the service: `SOCK_END | slot`, no generation.
    pub const fn socket(slot: u32) -> Self {
        Self {
            id: crate::sock::SOCK_END | slot,
            generation: 0,
        }
    }
    /// An eventfd of the service: `EVENT_END | slot`, no generation.
    pub const fn event(slot: u32) -> Self {
        Self {
            id: crate::event::EVENT_END | slot,
            generation: 0,
        }
    }
    /// A memfd of the service: `MEMFD_END | slot`, no generation.
    pub const fn memfd(slot: u32) -> Self {
        Self {
            id: crate::memfd::MEMFD_END | slot,
            generation: 0,
        }
    }
    pub const fn is_named(self) -> bool {
        self.id & NAMED_END != 0
    }
    pub const fn is_sock(self) -> bool {
        self.id & crate::sock::SOCK_END != 0 && self.id & NAMED_END == 0
    }
    pub const fn is_event(self) -> bool {
        self.id & crate::event::EVENT_END != 0 && self.id & (NAMED_END | crate::sock::SOCK_END) == 0
    }
    /// A memfd: the number is below `sock::PASS` (a pass has bits 28 to 31 set) and has bit 28
    /// alone of the kinds.
    pub const fn is_memfd(self) -> bool {
        crate::memfd::is_memfd(self.id)
    }
    pub const fn slot(self) -> usize {
        (self.id
            & !(NAMED_END
                | crate::sock::SOCK_END
                | crate::event::EVENT_END
                | crate::memfd::MEMFD_END)) as usize
    }
    const fn valid(self) -> bool {
        const KINDS: u32 =
            NAMED_END | crate::sock::SOCK_END | crate::event::EVENT_END | crate::memfd::MEMFD_END;
        if self.id & crate::memfd::MEMFD_END != 0 {
            return self.id & !crate::memfd::MEMFD_END & KINDS == 0
                && self.generation == 0
                && self.slot() < crate::memfd::MEMFDS;
        }
        self.slot() < NAMED_MAX
            && self.is_named() == (self.generation != 0)
            && (self.id & crate::sock::SOCK_END == 0
                || (self.id & !crate::sock::SOCK_END & KINDS == 0
                    && self.slot() < crate::sock::SOCKETS))
            && (self.id & crate::event::EVENT_END == 0
                || (self.id & !crate::event::EVENT_END & KINDS == 0
                    && self.slot() < crate::event::EVENTFDS))
    }
    pub fn write(self, w: &mut Writer) -> Result<(), Status> {
        if !self.valid() {
            return Err(Status::BadSize);
        }
        w.u32(self.id)?;
        if self.is_named() {
            w.u64(self.generation)?;
        }
        Ok(())
    }
    pub fn parse(r: &mut Reader<'_>) -> Result<Self, Status> {
        let id = r.u32()?;
        let generation = if id & NAMED_END != 0 { r.u64()? } else { 0 };
        let endpoint = Self { id, generation };
        if !endpoint.valid() {
            return Err(Status::BadSize);
        }
        Ok(endpoint)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NamedTicket {
    pub slot: u32,
    pub generation: u64,
}
impl NamedTicket {
    /// Resident Open records use public slots 32 through 47 in the shared key domain.
    pub const fn is_open_key(self) -> bool {
        self.slot >= 32 && self.slot < 48 && self.generation != 0
    }

    pub fn write(self, w: &mut Writer) -> Result<(), Status> {
        w.u32(self.slot)?;
        w.u64(self.generation)
    }
    pub fn read(r: &mut Reader<'_>) -> Result<Self, Status> {
        let value = Self {
            slot: r.u32()?,
            generation: r.u64()?,
        };
        if value.generation == 0 {
            return Err(Status::BadSize);
        }
        Ok(value)
    }
    pub fn parse(mut r: Reader<'_>) -> Result<Self, Status> {
        let value = Self::read(&mut r)?;
        r.finish()?;
        Ok(value)
    }
    pub fn request(self, method: Method, w: &mut Writer) -> Result<(), Status> {
        method.header().write(w)?;
        self.write(w)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrokerPrepare {
    pub ticket: NamedTicket,
    pub client: u64,
    pub open: NamedTicket,
    pub inode: NamedTicket,
    pub flags: u32,
}
impl BrokerPrepare {
    pub fn write(self, w: &mut Writer) -> Result<(), Status> {
        Method::BrokerPrepare.header().write(w)?;
        self.ticket.write(w)?;
        w.u64(self.client)?;
        self.open.write(w)?;
        self.inode.write(w)?;
        w.u32(self.flags)
    }
    pub fn parse(mut r: Reader<'_>) -> Result<Self, Status> {
        let value = Self {
            ticket: NamedTicket::read(&mut r)?,
            client: r.u64()?,
            open: NamedTicket::read(&mut r)?,
            inode: NamedTicket::read(&mut r)?,
            flags: r.u32()?,
        };
        r.finish()?;
        if !value.open.is_open_key() || value.flags & !(NONBLOCK | WRITE_END | APPEND) != 0 {
            return Err(Status::BadSize);
        }
        Ok(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrokerCancel {
    pub client: u64,
    pub open: NamedTicket,
}
impl BrokerCancel {
    pub fn write(self, w: &mut Writer) -> Result<(), Status> {
        Method::BrokerCancel.header().write(w)?;
        w.u64(self.client)?;
        self.open.write(w)
    }
    pub fn parse(mut r: Reader<'_>) -> Result<Self, Status> {
        let value = Self {
            client: r.u64()?,
            open: NamedTicket::read(&mut r)?,
        };
        r.finish()?;
        if !value.open.is_open_key() {
            return Err(Status::BadSize);
        }
        Ok(value)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u32)]
pub enum NamedPhase {
    #[default]
    Witness = 0,
    Grant = 1,
    Waiting = 2,
    Ready = 3,
    Taken = 4,
    Failed = 5,
    Cancelled = 6,
    Preparing = 7,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamedReply {
    pub ticket: NamedTicket,
    pub phase: NamedPhase,
    pub result: u32,
    pub endpoint: Endpoint,
}
impl NamedReply {
    pub fn write(self, w: &mut Writer) -> Result<(), Status> {
        w.u32(0)?;
        self.ticket.write(w)?;
        w.u32(self.phase as u32)?;
        w.u32(self.result)?;
        w.u32(self.endpoint.id)?;
        w.u64(self.endpoint.generation)
    }
    pub fn parse(mut r: Reader<'_>) -> Result<Self, Status> {
        let code = r.u32()?;
        if code != 0 {
            return Err(Status::from_code(code));
        }
        let ticket = NamedTicket::read(&mut r)?;
        let phase = match r.u32()? {
            0 => NamedPhase::Witness,
            1 => NamedPhase::Grant,
            2 => NamedPhase::Waiting,
            3 => NamedPhase::Ready,
            4 => NamedPhase::Taken,
            5 => NamedPhase::Failed,
            6 => NamedPhase::Cancelled,
            7 => NamedPhase::Preparing,
            _ => return Err(Status::BadSize),
        };
        let result = r.u32()?;
        let endpoint = Endpoint {
            id: r.u32()?,
            generation: r.u64()?,
        };
        r.finish()?;
        if endpoint != Endpoint::default()
            && (!endpoint.is_named() || endpoint.slot() >= NAMED_MAX || endpoint.generation == 0)
        {
            return Err(Status::BadSize);
        }
        Ok(Self {
            ticket,
            phase,
            result,
            endpoint,
        })
    }
}

/// Readiness requests retain a full generation for every named item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatchSet {
    pub len: usize,
    pub items: [proto_wire::watch::Item; proto_wire::watch::MAX],
    pub generations: [u64; proto_wire::watch::MAX],
}
impl Default for WatchSet {
    fn default() -> Self {
        Self::new()
    }
}
/// The little-endian word at `at`, when the bytes hold it.
#[inline(always)]
fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    let word = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
}

impl WatchSet {
    pub const fn new() -> Self {
        Self {
            len: 0,
            items: [proto_wire::watch::Item {
                description: 0,
                events: 0,
            }; proto_wire::watch::MAX],
            generations: [0; proto_wire::watch::MAX],
        }
    }
    pub fn endpoint(&self, i: usize) -> Endpoint {
        Endpoint {
            id: self.items[i].description,
            // The word of an item with SINCE holds a count, no generation.
            generation: if self.items[i].events & proto_wire::watch::SINCE != 0 {
                0
            } else {
                self.generations[i]
            },
        }
    }
    /// The write count of an eventfd the layer saw last, for an item with `watch::SINCE` (a word
    /// that follows the events of the item on the wire; it lives in the generation word of the
    /// item, which an eventfd, no named end, does not use).
    pub fn since(&self, i: usize) -> u32 {
        self.generations[i] as u32
    }
    pub fn set_since(&mut self, i: usize, count: u32) {
        self.generations[i] = u64::from(count);
    }
    /// The set of a WatchStart body: the count, then for each element its
    /// endpoint (the id, and the generation of a named one) and its events.
    /// The elements are decoded from one slice of the body, with no call of
    /// the reader for each field (a set of 32 is decoded in a few
    /// hundred ticks under -icount).
    pub fn parse(mut body: Reader<'_>) -> Result<Self, Status> {
        let len = body.u32()? as usize;
        if len == 0 || len > proto_wire::watch::MAX {
            return Err(Status::BadSize);
        }
        let rest = body.bytes(body.left())?;
        let mut set = Self::new();
        set.len = len;
        let mut at = 0;
        for i in 0..len {
            let id = le32(rest, at).ok_or(Status::BadSize)?;
            at += 4;
            let generation = if id & NAMED_END != 0 {
                let low = u64::from(le32(rest, at).ok_or(Status::BadSize)?);
                let high = u64::from(le32(rest, at + 4).ok_or(Status::BadSize)?);
                at += 8;
                low | high << 32
            } else {
                0
            };
            let events = le32(rest, at).ok_or(Status::BadSize)?;
            at += 4;
            let bits =
                proto_wire::watch::EVENTS | proto_wire::watch::SEQ | proto_wire::watch::SINCE;
            if !(Endpoint { id, generation }).valid()
                || events & !bits != 0
                || events & proto_wire::watch::SINCE != 0 && events & proto_wire::watch::SEQ == 0
            {
                return Err(Status::BadSize);
            }
            set.items[i] = proto_wire::watch::Item {
                description: id,
                events,
            };
            set.generations[i] = generation;
            if events & proto_wire::watch::SINCE != 0 {
                // An eventfd is no named end, so its generation word is free for the count.
                if id & NAMED_END != 0 {
                    return Err(Status::BadSize);
                }
                set.set_since(i, le32(rest, at).ok_or(Status::BadSize)?);
                at += 4;
            }
        }
        if at != rest.len() {
            return Err(Status::BadSize);
        }
        Ok(set)
    }
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        if self.len == 0 || self.len > self.items.len() {
            return Err(Status::BadSize);
        }
        w.u32(self.len as u32)?;
        for i in 0..self.len {
            self.endpoint(i).write(w)?;
            let events = self.items[i].events;
            let bits =
                proto_wire::watch::EVENTS | proto_wire::watch::SEQ | proto_wire::watch::SINCE;
            if events & !bits != 0
                || events & proto_wire::watch::SINCE != 0 && events & proto_wire::watch::SEQ == 0
            {
                return Err(Status::BadSize);
            }
            w.u32(events)?;
            if events & proto_wire::watch::SINCE != 0 {
                w.u32(self.since(i))?;
            }
        }
        Ok(())
    }
    pub fn endpoints(&self) -> impl Iterator<Item = Endpoint> + '_ {
        (0..self.len)
            .filter(move |&i| !(0..i).any(|j| self.endpoint(j) == self.endpoint(i)))
            .map(|i| self.endpoint(i))
    }
    /// Whether an item asks for the write count of an eventfd (`watch::SEQ`): the reply to the set
    /// carries the counts, and only then.
    pub fn wants_seq(&self) -> bool {
        self.items[..self.len]
            .iter()
            .any(|item| item.events & proto_wire::watch::SEQ != 0)
    }
    pub fn ready(&self, mut readiness: impl FnMut(Endpoint) -> u32) -> proto_wire::watch::Ready {
        let mut ready = proto_wire::watch::Ready {
            len: self.len,
            events: [0; proto_wire::watch::MAX],
        };
        for i in 0..self.len {
            ready.events[i] =
                readiness(self.endpoint(i)) & (self.items[i].events | proto_wire::watch::ALWAYS);
        }
        ready
    }
    /// The readiness of every element of a set that `wants_seq`, with the write count of the
    /// eventfds: `count_of` gives the count of an endpoint that is an eventfd. An element with `SEQ`
    /// gets it in `counts` when it has an event to give; with `SINCE` the read events count only
    /// when the count is not the one the request holds.
    pub fn ready_counted(
        &self,
        mut readiness: impl FnMut(Endpoint) -> u32,
        mut count_of: impl FnMut(Endpoint) -> Option<u32>,
        counts: &mut [u32; proto_wire::watch::MAX],
    ) -> proto_wire::watch::Ready {
        use proto_wire::watch::{ALWAYS, READ, SEQ, SINCE, WIRE_EVENTS};
        let mut ready = proto_wire::watch::Ready {
            len: self.len,
            events: [0; proto_wire::watch::MAX],
        };
        *counts = [0; proto_wire::watch::MAX];
        for (i, slot) in counts[..self.len].iter_mut().enumerate() {
            let asked = self.items[i].events;
            let mut events = readiness(self.endpoint(i)) & ((asked & WIRE_EVENTS) | ALWAYS);
            let count = if asked & (SEQ | SINCE) != 0 {
                count_of(self.endpoint(i))
            } else {
                None
            };
            if let Some(now) = count {
                if asked & SINCE != 0 && now == self.since(i) {
                    events &= !READ;
                }
                if events != 0 {
                    *slot = now;
                }
            }
            ready.events[i] = events;
        }
        ready
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `WatchSet::parse` was before it decoded from one slice.
    fn reference(mut body: Reader<'_>) -> Result<WatchSet, Status> {
        let mut set = WatchSet::new();
        set.len = body.u32()? as usize;
        if set.len == 0 || set.len > set.items.len() {
            return Err(Status::BadSize);
        }
        for i in 0..set.len {
            let endpoint = Endpoint::parse(&mut body)?;
            let events = body.u32()?;
            if events & !proto_wire::watch::EVENTS != 0 {
                return Err(Status::BadSize);
            }
            set.items[i] = proto_wire::watch::Item {
                description: endpoint.id,
                events,
            };
            set.generations[i] = endpoint.generation;
        }
        body.finish()?;
        Ok(set)
    }

    #[test]
    fn the_set_parses_as_it_did_through_the_reader() {
        let ids = [
            0,
            5,
            127,
            128,
            NAMED_END,
            NAMED_END | 47,
            NAMED_END | NAMED_MAX as u32,
            crate::sock::SOCK_END | 3,
            crate::sock::SOCK_END | NAMED_END | 1,
            0xffff_ffff,
        ];
        let generations = [0u64, 1, 0x1_0000_0001, u64::MAX];
        let events = [
            0,
            proto_wire::watch::READ,
            proto_wire::watch::EVENTS,
            u32::MAX,
        ];
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 11) as usize % n
        };
        let (mut good, mut bad) = (0, 0);
        for round in 0..6000 {
            let len = round % 36;
            let mut body = (len as u32).to_le_bytes().to_vec();
            for _ in 0..len {
                let id = ids[next(ids.len())];
                body.extend(id.to_le_bytes());
                if id & NAMED_END != 0 || next(8) == 0 {
                    body.extend(generations[next(generations.len())].to_le_bytes());
                }
                body.extend(events[next(events.len())].to_le_bytes());
            }
            match next(6) {
                0 if !body.is_empty() => {
                    body.pop();
                }
                1 => body.push(0),
                _ => {}
            }
            let (new, old) = (
                WatchSet::parse(Reader::new(&body)),
                reference(Reader::new(&body)),
            );
            assert_eq!(new, old, "{body:?}");
            if new.is_ok() {
                good += 1;
            } else {
                bad += 1;
            }
        }
        assert!(good > 50 && bad > 50, "{good} good, {bad} bad");
    }

    #[test]
    fn broker_captures_the_existing_resident_open_key_domain() {
        for slot in [0, 15, 31, 32, 47, 48] {
            let open = NamedTicket {
                slot,
                generation: 0x2_0000_0001,
            };
            let prepare = BrokerPrepare {
                ticket: NamedTicket {
                    slot: 3,
                    generation: 1,
                },
                client: 99,
                open,
                inode: NamedTicket {
                    slot: 5,
                    generation: 1,
                },
                flags: NONBLOCK | WRITE_END,
            };
            let cancel = BrokerCancel { client: 99, open };
            let mut wire = Writer::new();
            prepare.write(&mut wire).unwrap();
            let parsed_prepare =
                BrokerPrepare::parse(Reader::new(&wire.as_bytes()[proto_wire::HEADER_LEN..]));
            let mut wire = Writer::new();
            cancel.write(&mut wire).unwrap();
            let parsed_cancel =
                BrokerCancel::parse(Reader::new(&wire.as_bytes()[proto_wire::HEADER_LEN..]));
            if (32..48).contains(&slot) {
                assert!(open.is_open_key());
                assert_eq!(parsed_prepare, Ok(prepare));
                assert_eq!(parsed_cancel, Ok(cancel));
            } else {
                assert!(!open.is_open_key());
                assert_eq!(parsed_prepare, Err(Status::BadSize));
                assert_eq!(parsed_cancel, Err(Status::BadSize));
            }
        }
    }

    #[test]
    fn named_wire_keeps_full_generations_and_maximum_atomic_payload() {
        let endpoint = Endpoint::named(127, 0xfedc_ba98_7654_3210);
        let mut w = Writer::new();
        endpoint.write(&mut w).unwrap();
        assert_eq!(
            Endpoint::parse(&mut Reader::new(w.as_bytes())),
            Ok(endpoint)
        );
        assert_eq!(
            Endpoint::parse(&mut Reader::new(&w.as_bytes()[..4])),
            Err(Status::BadSize)
        );
        let reply = NamedReply {
            ticket: NamedTicket {
                slot: 127,
                generation: 0x2_0000_0001,
            },
            phase: NamedPhase::Taken,
            result: 0,
            endpoint,
        };
        let mut w = Writer::new();
        reply.write(&mut w).unwrap();
        assert_eq!(w.as_bytes().len(), 36);
        assert_eq!(NamedReply::parse(Reader::new(w.as_bytes())), Ok(reply));
        for count in [NAMED_MAX_WRITE, NAMED_MAX_WRITE + 1] {
            let bytes = [0x5a; NAMED_MAX_WRITE + 1];
            let mut w = Writer::new();
            endpoint.write(&mut w).unwrap();
            w.bytes(&bytes[..count]).unwrap();
            let parsed = crate::Write::parse_endpoint(Reader::new(w.as_bytes()), false);
            if count == NAMED_MAX_WRITE {
                assert!(parsed.is_ok());
            } else {
                assert_eq!(parsed, Err(Status::BadSize));
            }
        }
    }

    #[test]
    fn watches_distinguish_same_slot_different_generations() {
        let mut set = WatchSet::new();
        set.len = 3;
        for i in 0..3 {
            set.items[i].description = NAMED_END | 7;
            set.items[i].events = proto_wire::watch::IN;
            set.generations[i] = if i == 1 { 0x2_0000_0001 } else { 0x1_0000_0001 };
        }
        let mut w = Writer::new();
        set.write(&mut w).unwrap();
        assert_eq!(WatchSet::parse(Reader::new(w.as_bytes())), Ok(set));
        assert_eq!(set.endpoints().count(), 2);
        let ready = set.ready(|e| {
            if e.generation == 0x2_0000_0001 {
                proto_wire::watch::NVAL
            } else {
                proto_wire::watch::IN
            }
        });
        assert_eq!(
            &ready.events[..3],
            &[
                proto_wire::watch::IN,
                proto_wire::watch::NVAL,
                proto_wire::watch::IN
            ]
        );
    }

    #[test]
    fn an_item_since_carries_the_count_the_layer_saw() {
        use proto_wire::watch::{IN, SEQ, SINCE};
        let mut set = WatchSet::new();
        set.len = 2;
        set.items[0] = proto_wire::watch::Item {
            description: crate::event::EVENT_END | 3,
            events: IN | SEQ | SINCE,
        };
        set.set_since(0, 0xdead_beef);
        set.items[1] = proto_wire::watch::Item {
            description: 5,
            events: IN,
        };
        let mut w = Writer::new();
        set.write(&mut w).unwrap();
        assert_eq!(WatchSet::parse(Reader::new(w.as_bytes())), Ok(set));
        // SINCE without SEQ, and the bits of no meaning, are refused.
        set.items[0].events = IN | SINCE;
        assert_eq!(set.write(&mut Writer::new()), Err(Status::BadSize));
        set.items[0].events = IN | 0x400;
        assert_eq!(set.write(&mut Writer::new()), Err(Status::BadSize));
    }
}
