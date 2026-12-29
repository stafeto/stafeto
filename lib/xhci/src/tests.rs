// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The driver against the model, by the model's clock.

use std::vec::Vec;

use usb::Speed;

use crate::jobs::interval;
use crate::model::{Device, Model};
use crate::regs::*;
use crate::{Boot, Fatal, Host, Note, Sink, assume};

#[derive(Default)]
struct Log {
    /// The devices that are there: (device, interface, keyboard or mouse).
    there: Vec<(u8, u8, Boot)>,
    reports: Vec<(u8, u8, Vec<u8>)>,
    gone: Vec<u8>,
    notes: Vec<Note>,
}

impl Sink for Log {
    fn attached(&mut self, device: u8, interface: u8, boot: Boot) {
        self.there.push((device, interface, boot));
    }
    fn report(&mut self, device: u8, interface: u8, bytes: &[u8]) {
        self.reports.push((device, interface, bytes.to_vec()));
    }
    fn detached(&mut self, device: u8) {
        self.there.retain(|d| d.0 != device);
        self.gone.push(device);
    }
    fn note(&mut self, note: Note) {
        self.notes.push(note);
    }
}

struct Rig {
    model: Model,
    host: Host,
    log: Log,
    now: u64,
}

impl Rig {
    fn unstarted() -> Rig {
        Rig {
            model: Model::new(false),
            host: Host::new(),
            log: Log::default(),
            now: 1,
        }
    }

    fn new(wide: bool) -> Rig {
        let mut rig = Rig {
            model: Model::new(wide),
            host: Host::new(),
            log: Log::default(),
            now: 1,
        };
        rig.model.tick(rig.now);
        rig.host.start(&mut rig.model, rig.now, &mut rig.log);
        rig
    }

    fn run(&mut self, ms: u64) {
        for _ in 0..ms {
            self.now += 1;
            self.model.tick(self.now);
            let mut turns = 0;
            if self.model.take_interrupt() {
                while self
                    .host
                    .interrupt(&mut self.model, self.now, &mut self.log)
                {
                    turns += 1;
                    assert!(turns < 64, "the events do not end");
                }
            }
            if self.host.deadline().is_some_and(|at| at <= self.now) {
                self.host.timer(&mut self.model, self.now, &mut self.log);
            }
        }
    }

    /// Nothing went wrong that the model sees.
    fn sound(&self) {
        assert_eq!(self.model.violations, [] as [&str; 0]);
    }

    fn keyboards(&self) -> usize {
        self.log
            .there
            .iter()
            .filter(|d| d.2 == Boot::Keyboard)
            .count()
    }

    fn type_key(&mut self, path: &[u8], code: u8) {
        let d = self.model.at(path).expect("a device");
        d.report(0, &[0, 0, code, 0, 0, 0, 0, 0]);
    }

    /// Types `code` at `path` and runs until it is there, at most `ms`.
    fn hears(&mut self, path: &[u8], code: u8, ms: u64) -> bool {
        let before = self.log.reports.len();
        self.type_key(path, code);
        self.run(ms);
        self.log.reports[before..]
            .iter()
            .any(|r| r.2.get(2) == Some(&code))
    }
}

#[test]
fn the_controller_comes_up_with_contexts_of_both_sizes() {
    for wide in [false, true] {
        let mut rig = Rig::new(wide);
        rig.model.plug(&[1], Device::keyboard(Speed::Full));
        rig.run(1000);
        assert!(rig.host.idle() && !rig.host.dead());
        assert_eq!(
            rig.log.there,
            [(0, 0, Boot::Keyboard)],
            "wide {wide}: {:?}",
            rig.log.notes
        );
        assert!(rig.hears(&[1], 4, 50), "wide {wide}");
        assert!(!rig.log.notes.contains(&Note::Polling));
        rig.sound();
    }
}

#[test]
fn devices_of_the_three_speeds_are_made_out() {
    for speed in [Speed::Low, Speed::Full, Speed::High] {
        let mut rig = Rig::new(false);
        rig.run(100);
        rig.model.plug(&[2], Device::keyboard(speed));
        rig.run(1000);
        assert_eq!(rig.keyboards(), 1, "{speed:?}: {:?}", rig.log.notes);
        assert!(rig.hears(&[2], 4, 50), "{speed:?}");
        let d = rig.model.at(&[2]).unwrap();
        assert!(d.configured && d.boot_protocols == 1);
        rig.sound();
    }
}

#[test]
fn a_combined_device_gives_two_interfaces_and_many_reports_arrive() {
    let mut rig = Rig::new(false);
    rig.model.plug(&[1], Device::combined(Speed::Full));
    rig.run(1000);
    assert_eq!(rig.log.there, [(0, 0, Boot::Keyboard), (0, 1, Boot::Mouse)]);
    // More than the rings and the event ring hold.
    for k in 0..600u32 {
        let d = rig.model.at(&[1]).unwrap();
        d.report(0, &[0, 0, (k % 90) as u8 + 4, 0, 0, 0, 0, 0]);
        d.report(1, &[0, 1, 1]);
        rig.run(2);
    }
    assert_eq!(rig.log.reports.len(), 1200);
    assert_eq!(rig.log.reports[1199], (0, 1, std::vec![0, 1, 1]));
    rig.sound();
}

#[test]
fn ports_of_usb_3_are_not_served() {
    let mut rig = Rig::new(false);
    rig.model.plug(&[3], Device::keyboard(Speed::High));
    rig.run(1000);
    assert!(rig.log.there.is_empty() && rig.model.slots_enabled() == 0);
}

#[test]
fn a_device_that_leaves_frees_its_slot() {
    let mut rig = Rig::new(false);
    for round in 0..40 {
        rig.model.plug(&[1], Device::keyboard(Speed::Full));
        rig.run(1000);
        assert_eq!(
            rig.keyboards(),
            1,
            "round {round}: {:?}",
            rig.log.notes.last()
        );
        rig.model.unplug(&[1]);
        // Three seconds apart: a port that connects five times in ten
        // seconds is muted.
        rig.run(2000);
        assert_eq!(
            (rig.keyboards(), rig.model.slots_enabled()),
            (0, 0),
            "round {round}"
        );
    }
    rig.sound();
}

#[test]
fn a_device_behind_two_hubs_has_its_route_and_translator() {
    let mut rig = Rig::new(false);
    rig.model.plug(&[1], Device::hub(Speed::High, 4));
    rig.run(1000);
    rig.model.plug(&[1, 2], Device::hub(Speed::Full, 4));
    rig.run(1500);
    rig.model.plug(&[1, 2, 3], Device::keyboard(Speed::Low));
    rig.run(1500);
    assert_eq!(
        rig.keyboards(),
        1,
        "no device behind the translator: {:?}",
        rig.log.notes
    );
    assert!(rig.hears(&[1, 2, 3], 7, 50));
    let (path, route, translator) = rig.model.addressed.last().unwrap().clone();
    assert_eq!(path, [1, 2, 3]);
    assert_eq!(route & 0xfffff, 0x32);
    // The high-speed hub in slot 1, its port 2.
    assert_eq!(translator & 0xffff, 1 | 2 << 8);
    rig.sound();
}

#[test]
fn a_hub_that_leaves_takes_its_tree_with_it() {
    let mut rig = Rig::new(false);
    rig.model.plug(&[1], Device::hub(Speed::High, 4));
    rig.run(1000);
    rig.model.plug(&[1, 1], Device::keyboard(Speed::Low));
    rig.model.plug(&[1, 4], Device::mouse(Speed::Full));
    rig.run(2000);
    assert_eq!(rig.log.there.len(), 2, "{:?}", rig.log.notes);
    rig.model.unplug(&[1]);
    rig.run(500);
    assert!(rig.log.there.is_empty());
    assert_eq!(rig.model.slots_enabled(), 0);
    rig.sound();
}

#[test]
fn one_root_port_has_six_places_at_most() {
    let mut rig = Rig::new(false);
    rig.model.plug(&[1], Device::hub(Speed::High, 7));
    rig.run(1000);
    for port in 1..=7 {
        rig.model.plug(&[1, port], Device::keyboard(Speed::Full));
        rig.run(1000);
    }
    assert_eq!(rig.keyboards(), 5);
    assert!(rig.log.notes.iter().any(|n| matches!(n, Note::Full { .. })));
    rig.model.plug(&[2], Device::keyboard(Speed::Full));
    rig.run(1000);
    assert_eq!(rig.keyboards(), 6);
    rig.sound();
}

#[test]
fn a_silent_device_costs_its_neighbour_nothing() {
    let mut rig = Rig::new(false);
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    rig.run(1000);
    let mut bad = Device::keyboard(Speed::Full);
    bad.behaviour.silent_after = Some(1);
    rig.model.plug(&[2], bad);
    // In the middle of the attempt the neighbour types, and again.
    rig.run(300);
    for code in [4, 5, 6] {
        assert!(
            rig.hears(&[1], code, 50),
            "the neighbour waits for the silent device"
        );
    }
    rig.run(20_000);
    assert!(
        rig.log.notes.contains(&Note::Closed { port: 2 }),
        "{:?}",
        rig.log.notes
    );
    assert_eq!(rig.model.slots_enabled(), 1);
    assert!(rig.hears(&[1], 7, 50));
    // It is taken again after it left.
    rig.model.unplug(&[2]);
    rig.run(200);
    rig.model.plug(&[2], Device::mouse(Speed::Full));
    rig.run(1000);
    assert_eq!(rig.log.there.len(), 2);
    rig.sound();
}

#[test]
fn a_command_that_never_ends_is_aborted() {
    for kind in [TYPE_ADDRESS, TYPE_CONFIGURE] {
        let mut rig = Rig::new(false);
        rig.run(100);
        rig.model.faults.ignore_command = Some((kind, 1));
        rig.model.plug(&[1], Device::keyboard(Speed::Full));
        rig.run(4000);
        assert_eq!(
            rig.keyboards(),
            1,
            "a command of type {kind} waits for ever"
        );
        assert!(!rig.log.notes.contains(&Note::Reset), "{kind}");
        assert_eq!(rig.model.slots_enabled(), 1, "{kind}");
        rig.sound();
    }
}

#[test]
fn an_abort_that_fails_resets_the_controller() {
    let mut rig = Rig::new(false);
    rig.run(100);
    rig.model.faults.ignore_command = Some((TYPE_ADDRESS, 1));
    rig.model.faults.no_abort = true;
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    rig.run(4000);
    assert!(rig.log.notes.contains(&Note::Reset));
    assert_eq!(rig.keyboards(), 1, "{:?}", rig.log.notes);
    rig.sound();
}

#[test]
fn every_limit_of_an_attempt_ends_it() {
    // The requests of an attempt at a keyboard: each one hangs in turn.
    for answered in 0..7 {
        let mut rig = Rig::new(false);
        let mut d = Device::keyboard(Speed::Full);
        d.behaviour.silent_after = Some(answered);
        rig.model.plug(&[1], d);
        rig.run(20_000);
        assert!(
            rig.log.notes.contains(&Note::Closed { port: 1 }),
            "after {answered} requests: {:?}",
            rig.log.notes
        );
        assert_eq!(rig.model.slots_enabled(), 0, "after {answered}");
        rig.sound();
    }
}

#[test]
fn a_controller_that_does_not_reset_is_given_up() {
    let mut rig = Rig::new(false);
    rig.model.faults.no_reset = true;
    rig.run(3000);
    assert!(rig.host.dead());
    assert_eq!(rig.log.notes, [Note::Dead(Fatal::NoAnswer)]);
    assert_eq!(rig.host.deadline(), None);
}

#[test]
fn a_controller_that_never_starts_is_given_up_and_stopped() {
    let mut rig = Rig::unstarted();
    rig.model.faults.no_start = true;
    rig.model.tick(rig.now);
    rig.host.start(&mut rig.model, rig.now, &mut rig.log);
    rig.run(5000);
    assert!(rig.host.dead());
    assert!(
        !rig.model.running(),
        "a controller that was given up still runs"
    );
}

#[test]
fn an_interrupt_while_the_controller_starts_is_cleared() {
    let mut rig = Rig::unstarted();
    rig.model.faults.no_start = true;
    rig.model.tick(rig.now);
    rig.host.start(&mut rig.model, rig.now, &mut rig.log);
    rig.run(100);
    rig.model.raise();
    assert!(!rig.host.interrupt(&mut rig.model, rig.now, &mut rig.log));
    assert!(!rig.model.raised(), "the pending bit stayed");
}

#[test]
fn a_controller_that_does_not_halt_is_reset_all_the_same() {
    let mut rig = Rig::new(false);
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    rig.run(1000);
    rig.model.faults.no_halt = true;
    rig.model.system_error();
    rig.run(2000);
    assert_eq!(rig.keyboards(), 1, "{:?}", rig.log.notes);
}

#[test]
fn a_system_error_releases_the_keys_and_the_fourth_in_a_minute_ends() {
    let mut rig = Rig::new(false);
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    rig.run(1000);
    for n in 0..3 {
        rig.model.system_error();
        rig.run(2000);
        assert_eq!(rig.log.gone.len(), n + 1);
        assert_eq!(rig.keyboards(), 1, "reset {n}: {:?}", rig.log.notes);
        assert!(rig.hears(&[1], 4, 50));
    }
    rig.model.system_error();
    rig.run(2000);
    assert!(rig.host.dead() && rig.keyboards() == 0);
    assert!(rig.log.notes.contains(&Note::Dead(Fatal::TooManyResets)));
    rig.sound();
}

#[test]
fn a_failed_endpoint_comes_back_and_a_broken_one_takes_its_device() {
    let mut rig = Rig::new(false);
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    rig.run(1000);
    for code in [CODE_STALL, CODE_TRANSACTION] {
        rig.model.at(&[1]).unwrap().fail(0, code);
        rig.run(100);
        assert!(rig.hears(&[1], 4, 50), "after code {code}");
    }
    assert_eq!(rig.model.at(&[1]).unwrap().halts_cleared, 2);
    assert!(rig.log.gone.is_empty());
    // The third failure within ten seconds: the device is made out again.
    rig.model.at(&[1]).unwrap().fail(0, CODE_TRANSACTION);
    rig.run(1000);
    assert_eq!(rig.log.gone, [0]);
    assert_eq!(rig.keyboards(), 1, "{:?}", rig.log.notes);
    assert!(rig.hears(&[1], 5, 50));
    rig.sound();
}

#[test]
fn a_refused_idle_request_is_allowed_and_a_refused_protocol_is_not() {
    let mut rig = Rig::new(false);
    let mut d = Device::keyboard(Speed::Full);
    d.behaviour.stall_idle = true;
    rig.model.plug(&[1], d);
    let mut d = Device::mouse(Speed::Full);
    d.behaviour.stall_protocol = true;
    rig.model.plug(&[2], d);
    rig.run(3000);
    assert_eq!(
        rig.log.there,
        [(0, 0, Boot::Keyboard)],
        "{:?}",
        rig.log.notes
    );
    assert!(rig.hears(&[1], 4, 50));
    assert!(
        rig.log
            .notes
            .iter()
            .any(|n| matches!(n, Note::Unserved { .. }))
    );
    assert_eq!(rig.model.slots_enabled(), 1);
    rig.sound();
}

#[test]
fn a_device_with_nothing_to_serve_gives_its_slot_back() {
    let mut rig = Rig::new(false);
    let mut d = Device::keyboard(Speed::Full);
    // One interface of the printer class.
    d.behaviour.configuration = Some(std::vec![
        9, 2, 18, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 0, 7, 1, 2, 0
    ]);
    rig.model.plug(&[1], d);
    rig.run(2000);
    assert_eq!(
        rig.log.notes,
        [Note::Unserved {
            vendor: 0x1234,
            product: 0x5678,
            class: 0
        }]
    );
    assert_eq!(rig.model.slots_enabled(), 0);
}

#[test]
fn a_slot_that_cannot_be_disabled_keeps_its_memory() {
    let mut rig = Rig::new(false);
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    rig.run(1000);
    rig.model.faults.fail_disable = 1;
    rig.model.unplug(&[1]);
    rig.run(500);
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    rig.run(1000);
    rig.sound();
    assert_eq!(rig.keyboards(), 1);
    assert!(rig.log.notes.contains(&Note::SlotKept));
}

#[test]
fn a_port_that_will_not_rest_is_muted_and_its_neighbour_types() {
    let mut rig = Rig::new(false);
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    rig.run(1000);
    for _ in 0..8 {
        rig.model.plug(&[2], Device::mouse(Speed::Full));
        rig.run(40);
        rig.model.unplug(&[2]);
        rig.run(40);
    }
    assert!(
        rig.log.notes.contains(&Note::Muted { port: 2 }),
        "{:?}",
        rig.log.notes
    );
    rig.model.plug(&[2], Device::mouse(Speed::Full));
    rig.run(1000);
    assert_eq!(rig.log.there.len(), 1);
    assert!(rig.hears(&[1], 4, 50));
    rig.run(31_000);
    assert_eq!(rig.log.there.len(), 2);
    rig.sound();
}

#[test]
fn a_device_that_leaves_at_any_moment_leaves_nothing() {
    // Directly and behind a hub: unplugged after every number of
    // milliseconds of its attempt, then plugged in again.
    for path in [&[2u8][..], &[1, 3]] {
        for after in (0..700).step_by(7) {
            let mut rig = Rig::new(false);
            rig.model.plug(&[1], Device::hub(Speed::High, 4));
            rig.run(600);
            rig.model.plug(path, Device::keyboard(Speed::Full));
            rig.run(after);
            rig.model.unplug(path);
            rig.run(5000);
            assert_eq!(
                (rig.keyboards(), rig.model.slots_enabled()),
                (0, 1),
                "{path:?} after {after}: {:?}",
                rig.log.notes
            );
            rig.model.plug(path, Device::keyboard(Speed::Full));
            rig.run(1500);
            assert_eq!(
                rig.keyboards(),
                1,
                "{path:?} after {after}: {:?}",
                rig.log.notes
            );
            rig.sound();
        }
    }
}

#[test]
fn a_device_that_leaves_while_its_slot_is_made_leaves_no_slot() {
    let mut rig = Rig::new(false);
    rig.run(100);
    rig.model.faults.command_delay = 20;
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    while rig.model.commands.last() != Some(&TYPE_ENABLE_SLOT) {
        rig.run(1);
    }
    rig.model.unplug(&[1]);
    rig.run(1000);
    assert_eq!(
        rig.model.slots_enabled(),
        0,
        "the slot of a device that left"
    );
    rig.sound();
}

#[test]
fn a_lost_interrupt_is_found_by_the_heartbeat() {
    let mut rig = Rig::new(false);
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    rig.run(1000);
    rig.model.faults.lose_interrupts = 1;
    assert!(rig.hears(&[1], 4, 600), "a lost interrupt is never found");
    assert!(!rig.log.notes.contains(&Note::Polling));
    assert!(rig.hears(&[1], 5, 50));
    rig.sound();
}

#[test]
fn without_interrupts_the_events_are_polled() {
    let mut rig = Rig::new(false);
    rig.model.faults.no_interrupts = true;
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    rig.run(5000);
    assert!(
        rig.log.notes.contains(&Note::Polling),
        "{:?}",
        rig.log.notes
    );
    assert_eq!(rig.keyboards(), 1, "{:?}", rig.log.notes);
    assert!(rig.hears(&[1], 4, 30));
    rig.sound();
}

/// More events than a step takes do not wait for the next poll.
#[test]
fn polled_events_past_a_step_come_at_once() {
    let mut rig = Rig::new(false);
    rig.model.faults.no_interrupts = true;
    let mut paths = std::vec::Vec::new();
    for root in [1, 2] {
        rig.model.plug(&[root], Device::hub(Speed::High, 7));
        rig.run(3000);
        for port in 1..=3 {
            rig.model.plug(&[root, port], Device::combined(Speed::Full));
            paths.push([root, port]);
        }
    }
    rig.run(20_000);
    assert_eq!(rig.keyboards(), 6, "{:?}", rig.log.notes);
    let before = rig.log.reports.len();
    for path in &paths {
        rig.type_key(path, 4);
        rig.model.at(path).expect("a device").report(1, &[0, 1, 1]);
    }
    rig.run(10);
    let heard = rig.log.reports.len() - before;
    assert_eq!(heard, 12, "a report waits for another poll");
    rig.sound();
}

#[test]
fn the_busy_bit_is_cleared_so_that_interrupts_go_on() {
    let mut rig = Rig::new(false);
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    rig.run(1000);
    for code in 4..10 {
        assert!(rig.hears(&[1], code, 20), "no interrupt for report {code}");
    }
    assert!(
        !rig.log.notes.contains(&Note::Polling),
        "the events are polled: the busy bit was kept"
    );
    rig.sound();
}

#[test]
fn every_trb_is_written_before_it_is_handed_over() {
    let mut rig = Rig::new(false);
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    rig.run(1000);
    for k in 0..100 {
        rig.type_key(&[1], k % 90 + 4);
        rig.run(2);
    }
    rig.sound();
}

#[test]
fn an_interrupt_endpoint_is_polled_at_8_ms_or_slower() {
    assert_eq!(interval(Speed::Full, 1), 6);
    assert_eq!(interval(Speed::Low, 10), 6);
    assert_eq!(interval(Speed::Full, 64), 9);
    assert_eq!(interval(Speed::Full, 255), 10);
    assert_eq!(interval(Speed::High, 1), 6);
    assert_eq!(interval(Speed::High, 12), 11);
    assert_eq!(interval(Speed::High, 16), 15);
}

#[test]
fn each_named_assumption_is_used() {
    let sources = [
        include_str!("host.rs"),
        include_str!("jobs.rs"),
        include_str!("ring.rs"),
    ];
    for name in assume::NAMES {
        let named = std::format!("assume::{name}");
        assert!(
            sources.iter().any(|s| s.contains(&named)),
            "{name} is not used"
        );
    }
}

/// A keyboard on root port 1 that is made out.
fn with_keyboard() -> Rig {
    let mut rig = Rig::new(false);
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    rig.run(1000);
    assert_eq!(rig.keyboards(), 1);
    rig
}

#[test]
fn a_late_answer_is_not_taken_for_the_next_command() {
    let mut rig = with_keyboard();
    // Both Stop Endpoint commands of the removal hang, each answers after
    // its abort, and Disable Slot is slower than that answer.
    rig.model.faults.ignore_command = Some((TYPE_STOP_ENDPOINT, 2));
    rig.model.faults.late_after_abort = Some(100);
    rig.model.faults.delay_command = Some((TYPE_DISABLE_SLOT, 200));
    rig.model.unplug(&[1]);
    rig.run(5000);
    assert_eq!(
        rig.model.violations,
        [] as [&str; 0],
        "a late answer was taken for the next command"
    );
    assert!(rig.log.notes.contains(&Note::Reset));
    assert_eq!(rig.model.slots_enabled(), 0);
}

#[test]
fn an_answer_that_comes_during_the_abort_is_used() {
    let mut rig = with_keyboard();
    rig.model.faults.delay_command = Some((TYPE_DISABLE_SLOT, 501));
    rig.model.unplug(&[1]);
    rig.run(3000);
    assert_eq!(rig.model.commands.last(), Some(&TYPE_DISABLE_SLOT));
    assert!(
        !rig.log.notes.contains(&Note::SlotKept),
        "the answer of the command was dropped"
    );
    assert!(!rig.log.notes.contains(&Note::Reset));
    assert_eq!(rig.model.slots_enabled(), 0);
    rig.sound();
}

#[test]
fn an_aborted_enable_slot_resets_the_controller() {
    let mut rig = Rig::new(false);
    rig.run(100);
    rig.model.faults.ignore_command = Some((TYPE_ENABLE_SLOT, 1));
    rig.model.faults.enables_when_hung = true;
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    rig.run(4000);
    assert_eq!(rig.keyboards(), 1, "{:?}", rig.log.notes);
    assert_eq!(
        rig.model.slots_enabled(),
        1,
        "a slot of unknown number is left enabled"
    );
    assert!(rig.log.notes.contains(&Note::Reset));
    rig.sound();
}

/// A hub on root port 1 that is made out.
fn with_hub() -> Rig {
    let mut rig = Rig::new(false);
    rig.model.plug(&[1], Device::hub(Speed::High, 4));
    rig.run(1500);
    assert!(rig.host.idle());
    assert_eq!(rig.model.slots_enabled(), 1);
    rig
}

fn any_failed(rig: &Rig) -> bool {
    rig.log
        .notes
        .iter()
        .any(|n| matches!(n, Note::Failed { .. }))
}

#[test]
fn an_endpoint_that_halts_before_the_stop_is_reset() {
    let mut rig = with_hub();
    rig.model.faults.halt_before_stop = 1;
    rig.model.at(&[1]).expect("the hub").behaviour.lost_statuses = 1;
    rig.model.plug(&[1, 2], Device::keyboard(Speed::Full));
    rig.run(8000);
    assert!(!any_failed(&rig), "the endpoint stayed halted");
    assert_eq!(rig.keyboards(), 1, "{:?}", rig.log.notes);
    assert!(rig.hears(&[1, 2], 5, 50));
    rig.sound();
}

#[test]
fn a_control_endpoint_that_cannot_be_repaired_takes_its_device() {
    let mut rig = with_hub();
    rig.model.faults.fail_dequeue = 1;
    rig.model.at(&[1]).expect("the hub").behaviour.lost_statuses = 1;
    rig.model.plug(&[1, 2], Device::keyboard(Speed::Full));
    rig.run(8000);
    assert!(
        any_failed(&rig),
        "a control endpoint that cannot be repaired is kept"
    );
    assert_eq!(rig.keyboards(), 1, "{:?}", rig.log.notes);
    rig.sound();
}

#[test]
fn a_hub_that_answers_nothing_about_its_ports_is_taken_away() {
    let mut rig = with_hub();
    let hub = rig.model.at(&[1]).expect("the hub");
    hub.behaviour.mute_ports = true;
    hub.behaviour.chatter = true;
    rig.model.plug(&[2], Device::keyboard(Speed::Full));
    rig.run(10_000);
    assert_eq!(rig.keyboards(), 1, "{:?}", rig.log.notes);
    rig.run(60_000);
    assert!(
        rig.log.notes.contains(&Note::Closed { port: 1 }),
        "the silent hub is kept"
    );
    assert_eq!(rig.model.slots_enabled(), 1);
    assert!(rig.hears(&[2], 6, 50));
    rig.sound();
}

#[test]
fn a_hub_that_reports_without_end_takes_turns_with_the_ports() {
    let mut rig = with_hub();
    let hub = rig.model.at(&[1]).expect("the hub");
    hub.behaviour.chatter = true;
    hub.behaviour.answer_ms = 5;
    rig.run(100);
    rig.model.plug(&[2], Device::keyboard(Speed::Full));
    rig.run(2000);
    assert_eq!(rig.keyboards(), 1, "the keyboard waits for the hub");
    assert!(rig.hears(&[2], 6, 50));
    rig.sound();
}

#[test]
fn a_ganged_hub_powers_its_ports() {
    // The driver reads the capabilities as it starts.
    let mut rig = Rig::unstarted();
    rig.model.without_port_power();
    rig.host.start(&mut rig.model, rig.now, &mut rig.log);
    let mut hub = Device::hub(Speed::High, 4);
    hub.behaviour.ganged = true;
    rig.model.plug(&[1], hub);
    rig.model.plug(&[1, 3], Device::keyboard(Speed::Full));
    rig.run(3000);
    assert_eq!(rig.keyboards(), 1, "a gang of ports got no power");
    rig.sound();
}

#[test]
fn a_repair_that_fails_on_a_hub_that_is_going_starts_nothing() {
    let mut rig = with_hub();
    rig.model.plug(&[1, 1], Device::hub(Speed::High, 4));
    rig.run(2000);
    rig.model
        .at(&[1, 1])
        .expect("the hub")
        .behaviour
        .lost_statuses = 1;
    rig.model.faults.fail_dequeue = 1;
    rig.model.plug(&[1, 1, 2], Device::keyboard(Speed::Full));
    rig.run(100);
    rig.model.unplug(&[1]);
    rig.run(10_000);
    assert_eq!(rig.model.slots_enabled(), 0);
    rig.model.plug(&[2], Device::keyboard(Speed::Full));
    rig.run(1000);
    assert_eq!(rig.keyboards(), 1);
    rig.sound();
}

#[test]
fn failures_far_apart_do_not_close_a_port() {
    let mut rig = with_keyboard();
    for episode in 0..4 {
        let d = rig.model.at(&[1]).expect("the keyboard");
        for _ in 0..3 {
            d.fail(0, CODE_TRANSACTION);
        }
        rig.run(90_000);
        assert_eq!(rig.keyboards(), 1, "closed at episode {episode}");
    }
    assert!(rig.hears(&[1], 8, 50));
    rig.sound();
}

#[test]
fn a_device_that_hangs_its_address_does_not_end_the_controller() {
    let mut rig = with_keyboard();
    rig.model.faults.address_hangs_at = Some(2);
    rig.model.plug(&[2], Device::keyboard(Speed::Full));
    rig.run(60_000);
    assert!(!rig.host.dead(), "one device ended the controller");
    assert!(rig.log.notes.contains(&Note::Closed { port: 2 }));
    assert_eq!(rig.keyboards(), 1, "{:?}", rig.log.notes);
    assert!(rig.hears(&[1], 8, 50));
    rig.sound();
}

/// The same device drops off and comes back again and again, with aborts the
/// controller confirms and with aborts it says nothing about.
#[test]
fn a_device_that_hangs_and_reconnects_does_not_end_the_controller() {
    for late in [None, Some(700)] {
        let mut rig = with_keyboard();
        rig.model.faults.address_hangs_at = Some(2);
        rig.model.faults.late_after_abort = late;
        for _ in 0..40 {
            rig.model.plug(&[2], Device::keyboard(Speed::Full));
            rig.run(5_500);
            assert!(
                !rig.host.dead(),
                "one device ended the controller, {late:?}"
            );
            rig.model.unplug(&[2]);
            rig.run(500);
        }
        let resets = rig.log.notes.iter().filter(|n| **n == Note::Reset).count();
        // 240 s: two resets a mute of 120 s, and the pair before it.
        assert!(resets <= 6, "{resets} resets, {late:?}");
        if late.is_none() {
            assert_eq!(resets, 0, "an abort that was confirmed needs no reset");
        }
        assert_eq!(rig.keyboards(), 1, "{late:?}: {:?}", rig.log.notes);
        assert!(rig.hears(&[1], 8, 50));
        rig.sound();
    }
}

/// The removal of a device that needs a reset each time counts against its
/// port, and the port is muted.
#[test]
fn a_removal_that_hangs_counts_against_its_port() {
    let mut rig = with_keyboard();
    rig.model.faults.no_abort = true;
    for _ in 0..3 {
        rig.model.plug(&[2], Device::keyboard(Speed::Full));
        rig.run(2_000);
        rig.model.faults.ignore_command = Some((TYPE_DISABLE_SLOT, 1));
        rig.model.unplug(&[2]);
        rig.run(4_000);
    }
    assert!(
        rig.log.notes.contains(&Note::Muted { port: 2 }),
        "no port is named: {:?}",
        rig.log.notes
    );
    assert!(!rig.host.dead());
    assert_eq!(rig.keyboards(), 1);
    rig.sound();
}

/// A hub full of devices that answer late holds a keyboard on another root
/// port for one of them at most.
#[test]
fn a_hub_of_slow_devices_does_not_hold_another_root_port() {
    let mut rig = Rig::new(false);
    rig.run(100);
    rig.model.plug(&[1], Device::hub(Speed::High, 7));
    rig.run(3_000);
    for port in 1..=7 {
        let mut slow = Device::keyboard(Speed::Full);
        slow.behaviour.silent_after = Some(1);
        rig.model.plug(&[1, port], slow);
    }
    rig.run(400);
    rig.model.plug(&[2], Device::keyboard(Speed::Full));
    let mut waited = 0;
    while rig.keyboards() == 0 && waited < 60_000 {
        rig.run(100);
        waited += 100;
    }
    assert!(
        waited <= 10_000,
        "the keyboard waited {waited} ms for the hub"
    );
    rig.sound();
}

#[test]
fn a_port_that_loses_its_device_in_a_reset_sees_the_next_one() {
    // Every moment around the reset of the port.
    for moment in 95..135 {
        let mut rig = Rig::new(false);
        rig.model.faults.event_on_first_change = true;
        rig.model.faults.port_reset_ms = 13;
        rig.run(50);
        rig.model.plug(&[1], Device::keyboard(Speed::Full));
        rig.run(moment);
        rig.model.unplug(&[1]);
        rig.run(500);
        rig.model.plug(&[1], Device::keyboard(Speed::Full));
        rig.run(2000);
        assert_eq!(
            rig.keyboards(),
            1,
            "the port does not see the next keyboard, unplugged at {moment}"
        );
        rig.sound();
    }
}

#[test]
fn registers_that_do_not_fit_the_window_are_refused() {
    const WINDOW: u32 = 1 << 20;
    for (offset, value) in [
        (DBOFF, WINDOW - 4),
        (RTSOFF, WINDOW - 32),
        (CAPLENGTH, 0x0110_0021),
        (HCSPARAMS1, 4 << 24),
    ] {
        let mut rig = Rig::unstarted();
        rig.model.set_register(offset, value);
        rig.host.start(&mut rig.model, rig.now, &mut rig.log);
        assert_eq!(
            rig.log.notes,
            [Note::Dead(Fatal::Capability)],
            "a register window that does not fit was taken: {offset:#x}"
        );
    }
}

#[test]
fn no_more_slots_are_enabled_than_the_controller_has() {
    let mut rig = Rig::unstarted();
    rig.model.set_register(HCSPARAMS1, 4 << 24 | 1 << 8 | 2);
    rig.host.start(&mut rig.model, rig.now, &mut rig.log);
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    rig.run(1000);
    assert_eq!(rig.model.config(), 2);
    assert_eq!(rig.keyboards(), 1);
    rig.sound();
}

#[test]
fn a_transfer_without_its_data_event_is_not_taken_as_whole() {
    let mut rig = Rig::new(false);
    rig.run(100);
    rig.model.faults.lose_data_event = Some(1);
    rig.model.plug(&[1], Device::keyboard(Speed::Full));
    rig.run(2000);
    assert!(
        any_failed(&rig),
        "a transfer without its data event was taken as whole"
    );
    assert_eq!(rig.keyboards(), 1);
    rig.sound();
}

#[test]
fn a_controller_that_halts_without_an_error_is_reset() {
    let mut rig = with_keyboard();
    rig.model.halt();
    rig.run(2000);
    assert!(
        rig.log.notes.contains(&Note::Reset),
        "a halted controller is left alone"
    );
    assert_eq!(rig.keyboards(), 1);
    assert!(rig.hears(&[1], 8, 50));
    rig.sound();
}

#[test]
fn the_ports_of_a_hub_are_looked_at_in_turn() {
    let mut rig = with_hub();
    let hub = rig.model.at(&[1]).expect("the hub");
    hub.behaviour.chatter = true;
    hub.behaviour.answer_ms = 5;
    rig.run(100);
    rig.model.plug(&[1, 4], Device::keyboard(Speed::Full));
    rig.run(4000);
    assert_eq!(rig.keyboards(), 1, "the last port waits for the first");
    rig.sound();
}
