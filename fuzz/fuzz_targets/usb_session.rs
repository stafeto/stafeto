// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The host driver of `lib/xhci` on its model of a controller, with devices and hubs whose
//! every answer the input changes, plugged and unplugged at the input's times, and faults of
//! the controller. A keyboard on root port 1 stays. Nothing panics; no address leaves the
//! object, no TRB is handed over early, no context page is shared (the model's violations);
//! and after everything else left, the neighbour still types and no slot of the others stays.

#![no_main]

use libfuzzer_sys::fuzz_target;
use usb::Speed;
use xhci::model::{Device, Model};
use xhci::{Boot, Host, Note, Sink};

#[derive(Default)]
struct Log {
    there: Vec<(u8, u8, Boot)>,
    last: Vec<u8>,
    kept: bool,
}

impl Sink for Log {
    fn attached(&mut self, device: u8, interface: u8, boot: Boot) {
        assert!(!self.there.iter().any(|d| (d.0, d.1) == (device, interface)));
        self.there.push((device, interface, boot));
    }
    fn report(&mut self, device: u8, interface: u8, bytes: &[u8]) {
        assert!(self.there.iter().any(|d| (d.0, d.1) == (device, interface)));
        assert!(bytes.len() <= 64);
        self.last = bytes.to_vec();
    }
    fn detached(&mut self, device: u8) {
        self.there.retain(|d| d.0 != device);
    }
    fn note(&mut self, note: Note) {
        self.kept |= note == Note::SlotKept;
    }
}

struct Session {
    model: Model,
    host: Host,
    log: Log,
    now: u64,
}

impl Session {
    /// Runs `ms` milliseconds of the model's clock in steps of `step`.
    fn run(&mut self, ms: u64, step: u64) {
        for _ in 0..ms / step {
            self.now += step;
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
}

const PATHS: [&[u8]; 6] = [&[2], &[2, 1], &[2, 2], &[2, 1, 1], &[1, 1], &[2, 4]];

fuzz_target!(|data: &[u8]| {
    let Some((&first, mut script)) = data.split_first() else {
        return;
    };
    let mut s = Session {
        model: Model::new(first & 1 != 0),
        host: Host::new(),
        log: Log::default(),
        now: 1,
    };
    s.model.faults.event_on_first_change = first & 2 != 0;
    s.host.start(&mut s.model, s.now, &mut s.log);
    s.model.plug(&[1], Device::keyboard(Speed::Full));
    s.run(700, 1);
    let mut errors = 0;
    let mut disable_failures = 0;
    let mut steps = 0;
    let mut take = |script: &mut &[u8]| {
        let (&b, rest) = script.split_first().unwrap_or((&0, &[]));
        *script = rest;
        b
    };
    while !script.is_empty() && steps < 24 {
        steps += 1;
        let op = take(&mut script);
        let path = PATHS[usize::from(take(&mut script)) % PATHS.len()];
        // The neighbour is never a target.
        match op % 8 {
            0 | 1 => {
                let speed = [Speed::Low, Speed::Full, Speed::High][usize::from(op >> 3) % 3];
                let kind = take(&mut script);
                let mut device = match kind % 5 {
                    0 => Device::keyboard(speed),
                    1 => Device::mouse(speed),
                    2 => Device::combined(speed),
                    n => Device::hub(
                        if n == 3 { Speed::High } else { Speed::Full },
                        1 + kind / 16,
                    ),
                };
                if kind & 0x20 != 0 {
                    device.behaviour.silent_after = Some(u32::from(take(&mut script) % 12));
                }
                device.behaviour.stall_idle = kind & 0x40 != 0;
                device.behaviour.stall_protocol = kind & 0x80 != 0;
                let n = usize::from(take(&mut script)).min(script.len());
                let (mask, rest) = script.split_at(n);
                script = rest;
                device.behaviour.mask = mask.iter().copied().collect();
                s.model.unplug(path);
                s.model.plug(path, device);
            }
            2 => s.model.unplug(path),
            3 => {
                let n = usize::from(op >> 3).min(script.len());
                let (report, rest) = script.split_at(n);
                script = rest;
                if let Some(d) = s.model.at(path) {
                    d.report(take(&mut script) % 2, report);
                }
            }
            4 => {
                if let Some(d) = s.model.at(path) {
                    d.fail(take(&mut script) % 2, take(&mut script) % 8);
                }
            }
            5 => match take(&mut script) % 9 {
                // Each of the two may cost a reset of the controller, and the
                // fourth in a minute ends it.
                0 if errors < 2 => {
                    errors += 1;
                    s.model.system_error();
                }
                1 if errors < 2 => {
                    errors += 1;
                    let kind = u32::from(take(&mut script) % 24);
                    s.model.faults.ignore_command = Some((kind, 1 + u32::from(kind % 2)));
                    s.model.faults.late_after_abort = (kind % 3 == 0).then(|| u64::from(kind) * 10);
                    s.model.faults.enables_when_hung = true;
                }
                3 => s.model.faults.halt_before_stop += 1,
                6 => s.model.faults.lose_data_event = Some(u32::from(take(&mut script) % 8)),
                7 => {
                    if let Some(d) = s.model.at(path) {
                        d.behaviour.ganged = true;
                    }
                }
                4 => s.model.faults.fail_dequeue += 1,
                5 => {
                    if let Some(d) = s.model.at(path) {
                        d.behaviour.lost_statuses += 1;
                        d.behaviour.chatter = true;
                    }
                }
                2 if disable_failures == 0 => {
                    disable_failures = 1;
                    s.model.faults.fail_disable = 1;
                }
                _ => s.model.faults.lose_interrupts += 1,
            },
            _ => {}
        }
        s.run(u64::from(take(&mut script)) * 8, 1);
    }
    for path in PATHS {
        s.model.unplug(path);
    }
    let strict = s.model.faults.event_on_first_change;
    s.model.faults = Default::default();
    s.model.faults.event_on_first_change = strict;
    // Long enough for three attempts and a mute of thirty seconds.
    s.run(45_000, 10);
    assert_eq!(s.model.violations, [] as [&str; 0]);
    assert!(!s.host.dead());
    // A slot that could not be disabled stays until a reset of the controller.
    let held = s.model.slots_enabled();
    assert!(held == 1 || (held == 2 && s.log.kept), "slots stay: {held}");
    let d = s.model.at(&[1]).expect("the neighbour");
    d.report(0, &[0, 0, 4, 0, 0, 0, 0, 0]);
    s.log.last.clear();
    s.run(100, 1);
    assert_eq!(s.log.last.get(2), Some(&4), "the neighbour is silent");
});
