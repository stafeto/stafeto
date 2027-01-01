// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The rule of the cache debt over the library and the model of a controller that drops its
//! volatile write cache at a reset.

extern crate std;

use crate::Debt;
use nvme::model::{Model, Scenario, region};
use nvme::{Config, Event, Nvme, Outcome};
use std::vec::Vec;

const MS: u64 = 1_000_000;

struct Rig {
    model: Model,
    dev: Nvme<Model>,
    debt: Debt,
}

impl Rig {
    fn new() -> Rig {
        let mem = region(nvme::device::MEM_BYTES, 0x4_0000_0000);
        let cells = region(nvme::device::CELLS_BYTES, 0x4_0001_0000);
        let scenario = Scenario {
            vwc: true,
            drop_cache_on_reset: true,
            ..Scenario::default()
        };
        let model = Model::new(mem, cells, scenario);
        // SAFETY: the regions are the model's heap blocks, which live on.
        let dev = unsafe { Nvme::open(model.platform(), mem, cells, Config::default()) };
        let mut rig = Rig {
            model,
            dev: dev.ok().unwrap(),
            debt: Debt::new(true, 0),
        };
        rig.until(|e| *e == Event::Up);
        rig
    }

    /// Steps until `stop` is true of an event, keeping the debt the way the service does.
    fn until(&mut self, stop: impl Fn(&Event) -> bool) -> Event {
        for _ in 0..100_000 {
            let event = self.dev.poll();
            if let Event::Reset(_) = event {
                self.debt.lost();
            }
            if stop(&event) {
                return event;
            }
            if event == Event::Idle {
                self.model.advance(MS);
            }
        }
        panic!("no such event");
    }

    fn done(&mut self) -> Outcome {
        match self.until(|e| matches!(e, Event::Done(_))) {
            Event::Done(done) => done.outcome,
            _ => unreachable!(),
        }
    }

    fn cell(&self) -> &'static mut [u8] {
        // SAFETY: the cell is the model's leaked block.
        unsafe { std::slice::from_raw_parts_mut(self.dev.cell_va(0) as *mut u8, 4096) }
    }

    fn write(&mut self) -> Vec<u8> {
        self.cell().fill(7);
        self.dev.write(0, 0, 8).unwrap();
        assert_eq!(self.done(), Outcome::Ok);
        self.debt.written();
        self.cell().to_vec()
    }

    /// FLUSH as the service answers it: true for READY, false for IO.
    fn flush(&mut self) -> bool {
        if self.debt.take() {
            return false;
        }
        self.debt.sent();
        self.dev.flush().unwrap();
        let ok = self.done() == Outcome::Ok;
        if ok {
            self.debt.flushed();
        }
        ok
    }

    fn reset(&mut self) {
        self.model.inject_fatal();
        self.until(|e| *e == Event::Up);
    }
}

#[test]
fn writes_lost_at_a_reset_are_told_at_the_next_flush_once() {
    let mut rig = Rig::new();
    let data = rig.write();
    rig.reset();
    assert_ne!(rig.model.view(0, 8), data, "the model kept its cache");
    assert!(!rig.flush(), "the FLUSH after the loss answers success");
    assert!(rig.flush());
}

#[test]
fn a_reset_after_a_good_flush_is_told_to_nobody() {
    let mut rig = Rig::new();
    let data = rig.write();
    assert!(rig.flush());
    rig.reset();
    assert_eq!(rig.model.view(0, 8), data);
    assert!(rig.flush());
}
