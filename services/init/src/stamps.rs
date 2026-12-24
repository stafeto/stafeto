// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The stamps of init for the boot timeline (`cargo xtask boot-timeline`, docs/boot-timeline.md).
//! Init notes the counter (CNTVCT_EL0) when a record is held at its waits, queued for loading,
//! started and ready, once each for the first instance. The notes stay in memory until every
//! record has started, so that the console's time does not stretch the phases they measure;
//! later ones are printed as they come.

use crate::table::{MAX_RECORDS, Record};
use core::fmt;

/// What a stamp marks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// The first instruction of init's `main`.
    Entry,
    /// The record waits for the READY of the services it names.
    Held,
    /// The record's load is queued (a POSIX record: offered to the process service).
    Queued,
    /// The first thread of the record was started.
    Run,
    /// The first READY of the record.
    Ready,
    /// Every record has had its first start.
    Started,
}

impl Kind {
    fn word(self) -> &'static str {
        match self {
            Kind::Entry => "entry",
            Kind::Held => "held",
            Kind::Queued => "queued",
            Kind::Run => "run",
            Kind::Ready => "ready",
            Kind::Started => "started",
        }
    }

    /// Whether the stamp names a record.
    fn of_record(self) -> bool {
        !matches!(self, Kind::Entry | Kind::Started)
    }
}

/// One stamp: its kind, the record's place (0 for a stamp of init) and the counter.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stamp {
    pub kind: Kind,
    pub place: u8,
    pub ticks: u64,
}

/// The four stamps of each record and the two of init.
const ROOM: usize = 4 * MAX_RECORDS + 2;

/// The stamps not yet printed, and which have been taken.
pub struct Stamps {
    held: [Stamp; ROOM],
    len: usize,
    /// A bit for each kind, for each place.
    seen: [u8; MAX_RECORDS],
    live: bool,
}

impl Default for Stamps {
    fn default() -> Stamps {
        Stamps::new()
    }
}

impl Stamps {
    pub const fn new() -> Stamps {
        Stamps {
            held: [Stamp {
                kind: Kind::Entry,
                place: 0,
                ticks: 0,
            }; ROOM],
            len: 0,
            seen: [0; MAX_RECORDS],
            live: false,
        }
    }

    /// Takes the stamp `kind` of the record at `place` at `ticks`. The answer is the stamp to
    /// print now: after `flush`, a stamp seen for the first time.
    pub fn note(&mut self, kind: Kind, place: usize, ticks: u64) -> Option<Stamp> {
        if kind.of_record() {
            let bit = 1 << kind as u8;
            let seen = self.seen.get_mut(place)?;
            if *seen & bit != 0 {
                return None;
            }
            *seen |= bit;
        }
        let stamp = Stamp {
            kind,
            place: place as u8,
            ticks,
        };
        if self.live {
            return Some(stamp);
        }
        if self.len < ROOM {
            self.held[self.len] = stamp;
            self.len += 1;
        }
        None
    }

    /// The stamps held so far, in the order they were taken; from here on `note` gives each
    /// stamp back at once.
    pub fn flush(&mut self) -> impl Iterator<Item = Stamp> {
        let len = core::mem::take(&mut self.len);
        self.live = true;
        self.held.into_iter().take(len)
    }
}

/// The console line of a stamp: `init: stamp KIND RECORD TICKS`, `-` for a stamp of init, and
/// `after=a,b` for the services a held record waits for.
pub struct Line<'a> {
    pub stamp: Stamp,
    pub table: &'a [Record],
}

impl fmt::Display for Line<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Stamp { kind, place, ticks } = self.stamp;
        let record = if kind.of_record() {
            self.table.get(place as usize)
        } else {
            None
        };
        write!(
            f,
            "init: stamp {} {} {ticks}",
            kind.word(),
            record.map_or("-", |r| r.name)
        )?;
        if let (Kind::Held, Some(record)) = (kind, record) {
            for (i, wait) in record.waits.iter().enumerate() {
                let lead = if i == 0 { " after=" } else { "," };
                write!(f, "{lead}{}", wait.service)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::vec::Vec;

    #[test]
    fn a_record_has_one_stamp_of_each_kind_and_they_wait_for_the_flush() {
        let mut stamps = Stamps::new();
        assert_eq!(stamps.note(Kind::Entry, 0, 5), None);
        assert_eq!(stamps.note(Kind::Queued, 1, 10), None);
        assert_eq!(stamps.note(Kind::Run, 1, 20), None);
        // A restart queues the record again: the first boot is what counts.
        assert_eq!(stamps.note(Kind::Queued, 1, 90), None);
        let held: Vec<u64> = stamps.flush().map(|s| s.ticks).collect();
        assert_eq!(held, [5, 10, 20]);
        assert_eq!(
            stamps.note(Kind::Ready, 1, 30).map(|s| s.ticks),
            Some(30),
            "after the flush a new stamp is printed at once"
        );
        assert_eq!(stamps.note(Kind::Ready, 1, 40), None);
        assert_eq!(stamps.flush().count(), 0);
    }

    #[test]
    fn the_line_names_the_record_and_its_waits() {
        const WAITS: &[crate::table::Wait] = &[
            crate::table::Wait {
                service: "pkgd",
                deadline_ms: 30_000,
            },
            crate::table::Wait {
                service: "blk",
                deadline_ms: 10_000,
            },
        ];
        let table = [Record {
            name: "launcher",
            waits: WAITS,
            ..crate::table::base::LAUNCHER
        }];
        let line = |kind, ticks| {
            format!(
                "{}",
                Line {
                    stamp: Stamp {
                        kind,
                        place: 0,
                        ticks
                    },
                    table: &table,
                }
            )
        };
        assert_eq!(
            line(Kind::Held, 7),
            "init: stamp held launcher 7 after=pkgd,blk"
        );
        assert_eq!(line(Kind::Run, 8), "init: stamp run launcher 8");
        assert_eq!(line(Kind::Entry, 3), "init: stamp entry - 3");
    }
}
