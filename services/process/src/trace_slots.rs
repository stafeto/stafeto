// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A mapped slot outlives its writer until the reader releases that generation.
use proto_process::TRACE_SLOTS;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Entry {
    pub serial: u32,
    pub generation: u64,
    pub slot: usize,
    pub retired: bool,
}

struct Page<T> {
    entry: Entry,
    memory: T,
    mapped: bool,
}

pub struct Slots<T> {
    pages: [Option<Page<T>>; TRACE_SLOTS],
    reader: u32,
    generation: u64,
    pub refused: u64,
}

impl<T> Default for Slots<T> {
    fn default() -> Self {
        Self {
            pages: core::array::from_fn(|_| None),
            reader: 0,
            generation: 0,
            refused: 0,
        }
    }
}

impl<T> Slots<T> {
    pub fn register(&mut self, serial: u32, create: impl FnOnce() -> Option<T>) -> Option<Entry> {
        if serial == 0 {
            return None;
        }
        if let Some(p) = self
            .pages
            .iter()
            .flatten()
            .find(|p| p.entry.serial == serial && !p.entry.retired)
        {
            return Some(p.entry);
        }
        let Some(slot) = self.pages.iter().position(Option::is_none) else {
            self.refused = self.refused.saturating_add(1);
            return None;
        };
        let generation = self.generation.checked_add(1)?;
        let memory = create()?;
        self.generation = generation;
        let entry = Entry {
            serial,
            generation,
            slot,
            retired: false,
        };
        self.pages[slot] = Some(Page {
            entry,
            memory,
            mapped: false,
        });
        Some(entry)
    }

    /// Release and map happen synchronously inside the reader's call.
    /// None indicates refusal; the default entry describes an empty slot.
    pub fn visit(
        &mut self,
        reader: u32,
        slot: usize,
        release: u64,
        map: impl FnOnce(&T) -> bool,
        unmap: impl FnOnce() -> bool,
    ) -> Option<Entry> {
        if reader == 0 || (self.reader != 0 && self.reader != reader) {
            return None;
        }
        let cell = self.pages.get_mut(slot)?;
        self.reader = reader;
        let empty = Entry {
            slot,
            ..Entry::default()
        };
        let Some(p) = cell else { return Some(empty) };
        if release != 0 && release == p.entry.generation {
            if !p.entry.retired || !p.mapped || !unmap() {
                return None;
            }
            *cell = None;
            return Some(empty);
        }
        if !p.mapped {
            if !map(&p.memory) {
                self.refused = self.refused.saturating_add(1);
                return None;
            }
            p.mapped = true;
        }
        Some(p.entry)
    }

    pub fn end(&mut self, serial: u32) {
        if serial == 0 {
            return;
        }
        let reset = self.reader == serial;
        if reset {
            self.reader = 0;
        }
        for cell in &mut self.pages {
            let Some(p) = cell else { continue };
            if reset {
                p.mapped = false;
            }
            if p.entry.serial == serial {
                p.entry.retired = true;
            }
            if p.entry.retired && !p.mapped {
                *cell = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retired_page_survives_until_matching_release() {
        let mut slots = Slots::default();
        let a = slots.register(10, || Some(42)).unwrap();
        assert_eq!(slots.register(10, || panic!()), Some(a));
        assert_eq!(slots.visit(20, 0, 0, |_| false, || panic!()), None);
        assert_eq!(slots.refused, 1);
        assert_eq!(slots.visit(20, 0, 0, |m| *m == 42, || panic!()), Some(a));
        assert_eq!(
            slots.visit(20, 0, a.generation, |_| panic!(), || panic!()),
            None
        );
        slots.end(10);
        let retired = Entry { retired: true, ..a };
        assert_eq!(
            slots.visit(20, 0, 0, |_| panic!(), || panic!()),
            Some(retired)
        );
        assert_eq!(
            slots.visit(20, 0, a.generation, |_| panic!(), || false),
            None
        );
        assert_eq!(
            slots
                .visit(20, 0, a.generation, |_| panic!(), || true)
                .unwrap()
                .serial,
            0
        );
        let b = slots.register(11, || Some(43)).unwrap();
        assert_ne!(a.generation, b.generation);
        assert_eq!(
            slots.visit(20, 0, a.generation, |m| *m == 43, || panic!()),
            Some(b)
        );
    }

    #[test]
    fn reader_exit_drops_retired_slots_and_remaps_survivors() {
        let mut slots = Slots::default();
        for i in 1..=TRACE_SLOTS as u32 {
            let e = slots.register(i, || Some(i)).unwrap();
            assert_eq!(
                slots.visit(100, e.slot, 0, |m| *m == i, || panic!()),
                Some(e)
            );
        }
        slots.end(1);
        assert!(slots.register(17, || panic!()).is_none());
        assert_eq!(slots.refused, 1);
        assert!(slots.visit(101, 1, 0, |_| panic!(), || panic!()).is_none());
        slots.end(100);
        assert_eq!(slots.register(17, || Some(17)).unwrap().slot, 0);
        assert!(slots.visit(101, 1, 0, |_| false, || panic!()).is_none());
        assert_eq!(
            slots
                .visit(101, 1, 0, |m| *m == 2, || panic!())
                .unwrap()
                .serial,
            2
        );
    }
}
