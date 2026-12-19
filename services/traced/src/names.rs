// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The name of the program of a thread, for the attribute `process.executable.name`. The rings
//! carry thread numbers of the kernel's table. The kernel says which process holds a number now
//! (the serial of the process), and the services that made the processes say which name goes with
//! a serial: init for its records, the process service for the programs of POSIX. Nothing here is
//! a guess: a number with no process, or a serial no service knows, has no name, the attribute is
//! left off and the span is counted in `unnamed`.
//!
//! A number may pass to another process between the record of the ring and the question; the
//! answers of one pass are kept for that pass alone, so the window is a pass long (10 ms and the
//! 2 ms of the merge).

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::string::String;

/// The names kept at most. A program of short life leaves its name behind: the oldest serial goes
/// first.
pub const KEPT: usize = 512;
/// The least time between two asks of the services for their tables, in milliseconds.
pub const REFRESH_MS: u64 = 100;

/// What the program asks of the system.
pub trait Directory {
    /// The serial of the process that holds thread number `thread` now: 0 for a free number, None
    /// when the kernel cannot say.
    fn serial_of(&mut self, thread: u16) -> Option<u32>;
    /// Calls `add` with every serial and name the services tell now.
    fn refresh(&mut self, add: &mut dyn FnMut(u32, &[u8]));
}

#[derive(Default)]
pub struct Names {
    by_serial: BTreeMap<u32, Rc<str>>,
    /// The serial each number had at its first ask of this pass.
    pass: BTreeMap<u16, u32>,
    last_refresh_ms: Option<u64>,
    /// Endpoints of calls that no name could be found for.
    pub unnamed: u64,
    /// The asks of the services for their tables.
    pub refreshes: u64,
}

impl Names {
    pub fn new() -> Names {
        Names::default()
    }

    /// A new pass: the numbers are asked again.
    pub fn begin_pass(&mut self) {
        self.pass.clear();
    }

    /// Takes `name` for `serial`. Bytes that are no text or no name are dropped.
    pub fn learn(&mut self, serial: u32, name: &[u8]) {
        let Ok(text) = core::str::from_utf8(name) else {
            return;
        };
        if serial == 0 || text.is_empty() {
            return;
        }
        if self.by_serial.len() >= KEPT
            && !self.by_serial.contains_key(&serial)
            && let Some(oldest) = self.by_serial.keys().next().copied()
        {
            self.by_serial.remove(&oldest);
        }
        let known = self.by_serial.get(&serial).is_some_and(|k| &**k == text);
        if !known {
            self.by_serial.insert(serial, Rc::from(String::from(text)));
        }
    }

    /// The name of the program that runs thread `thread` now, at `now_ms`. A serial that has no
    /// name yet makes one ask of the services, and no more than one in `REFRESH_MS`.
    pub fn name(
        &mut self,
        thread: u16,
        now_ms: u64,
        directory: &mut impl Directory,
    ) -> Option<Rc<str>> {
        let serial = match self.pass.get(&thread) {
            Some(&serial) => serial,
            None => {
                let serial = directory.serial_of(thread).unwrap_or(0);
                self.pass.insert(thread, serial);
                serial
            }
        };
        if serial == 0 {
            self.unnamed += 1;
            return None;
        }
        if !self.by_serial.contains_key(&serial)
            && self
                .last_refresh_ms
                .is_none_or(|last| now_ms.saturating_sub(last) >= REFRESH_MS)
        {
            self.last_refresh_ms = Some(now_ms);
            self.refreshes += 1;
            let mut found: alloc::vec::Vec<(u32, String)> = alloc::vec::Vec::new();
            directory.refresh(&mut |serial, name| {
                if let Ok(text) = core::str::from_utf8(name) {
                    found.push((serial, String::from(text)));
                }
            });
            for (serial, name) in found {
                self.learn(serial, name.as_bytes());
            }
        }
        let name = self.by_serial.get(&serial).cloned();
        if name.is_none() {
            self.unnamed += 1;
        }
        name
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// A kernel and two services in memory.
    struct Fake {
        threads: Vec<(u16, u32)>,
        init: Vec<(u32, &'static str)>,
        process: Vec<(u32, &'static str)>,
        refreshes: u32,
    }

    impl Directory for Fake {
        fn serial_of(&mut self, thread: u16) -> Option<u32> {
            Some(
                self.threads
                    .iter()
                    .find(|t| t.0 == thread)
                    .map_or(0, |t| t.1),
            )
        }
        fn refresh(&mut self, add: &mut dyn FnMut(u32, &[u8])) {
            self.refreshes += 1;
            for (serial, name) in self.init.iter().chain(&self.process) {
                add(*serial, name.as_bytes());
            }
        }
    }

    fn fake() -> Fake {
        Fake {
            threads: vec![(5, 1), (9, 2), (12, 40)],
            init: vec![(1, "init"), (2, "netd")],
            process: vec![(40, "nginx")],
            refreshes: 0,
        }
    }

    #[test]
    fn a_thread_gets_the_name_of_its_process_from_either_service() {
        let (mut n, mut f) = (Names::new(), fake());
        assert_eq!(n.name(9, 0, &mut f).as_deref(), Some("netd"));
        assert_eq!(n.name(12, 1, &mut f).as_deref(), Some("nginx"));
        assert_eq!(n.name(5, 1, &mut f).as_deref(), Some("init"));
        assert_eq!(n.unnamed, 0);
        // The services were asked once: the first answer held every name.
        assert_eq!(f.refreshes, 1);
    }

    #[test]
    fn a_free_number_and_an_unknown_serial_have_no_name_and_are_counted() {
        let (mut n, mut f) = (Names::new(), fake());
        f.threads.push((77, 999));
        assert_eq!(n.name(3, 0, &mut f), None);
        assert_eq!(n.name(77, 0, &mut f), None);
        assert_eq!(n.unnamed, 2);
    }

    #[test]
    fn a_number_that_changed_process_between_passes_gets_the_new_name() {
        let (mut n, mut f) = (Names::new(), fake());
        assert_eq!(n.name(9, 0, &mut f).as_deref(), Some("netd"));
        f.threads[1].1 = 40;
        // Within a pass the first answer stands; the next pass asks again.
        assert_eq!(n.name(9, 1, &mut f).as_deref(), Some("netd"));
        n.begin_pass();
        assert_eq!(n.name(9, 2, &mut f).as_deref(), Some("nginx"));
        // A number that went free has no name.
        f.threads[1].1 = 0;
        n.begin_pass();
        assert_eq!(n.name(9, 3, &mut f), None);
    }

    #[test]
    fn the_services_are_asked_at_most_once_in_a_while_for_a_serial_they_do_not_know() {
        let (mut n, mut f) = (Names::new(), fake());
        f.threads.push((77, 999));
        for ms in 0..50 {
            n.begin_pass();
            assert_eq!(n.name(77, ms, &mut f), None);
        }
        assert_eq!(f.refreshes, 1);
        n.begin_pass();
        n.name(77, 100, &mut f);
        assert_eq!(f.refreshes, 2);
    }

    #[test]
    fn a_name_that_comes_later_is_found_at_the_next_ask() {
        let (mut n, mut f) = (Names::new(), fake());
        f.threads.push((77, 50));
        assert_eq!(n.name(77, 0, &mut f), None);
        f.process.push((50, "late"));
        n.begin_pass();
        assert_eq!(n.name(77, 150, &mut f).as_deref(), Some("late"));
    }

    #[test]
    fn the_table_is_bounded_and_the_oldest_serial_goes() {
        let mut n = Names::new();
        for serial in 1..=(KEPT as u32 + 10) {
            n.learn(serial, b"x");
        }
        assert_eq!(n.by_serial.len(), KEPT);
        assert!(!n.by_serial.contains_key(&1));
        assert!(n.by_serial.contains_key(&(KEPT as u32 + 10)));
        // Bytes that are no text are dropped.
        n.learn(5000, &[0xff, 0xfe]);
        assert!(!n.by_serial.contains_key(&5000));
    }
}
