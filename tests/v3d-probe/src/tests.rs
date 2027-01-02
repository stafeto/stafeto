// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

extern crate std;

use super::*;
use std::cell::RefCell;
use std::string::String;
use std::vec::Vec;

/// A V3D of the model: the values a read of each register gives, and the reads made.
struct Model {
    reset: u32,
    sms: u32,
    ident0: u32,
    read: RefCell<Vec<usize>>,
}

impl Model {
    fn on() -> Model {
        Model {
            reset: PM_V3DRSTN,
            sms: regs::SMS_IDLE,
            ident0: regs::HUB_IDENT0_VHUB,
            read: RefCell::new(Vec::new()),
        }
    }
}

impl Hw for Model {
    fn read(&self, r: &Reg) -> u32 {
        let i = REGISTERS.iter().position(|x| x == r).unwrap();
        self.read.borrow_mut().push(i);
        match i {
            0 => self.reset,
            2 => self.sms,
            4 => self.ident0,
            _ => r.expect.value,
        }
    }

    fn settle(&self) {}
}

fn lines(m: &Model) -> (Report, String) {
    let mut out = String::new();
    let report = run(m, &mut out);
    (report, out)
}

#[test]
fn a_v3d_that_is_on_is_read_whole() {
    let m = Model::on();
    let (report, out) = lines(&m);
    assert_eq!(
        report,
        Report {
            read: READS,
            closed: None,
            differ: 0
        },
        "{out}"
    );
    assert_eq!(*m.read.borrow(), (0..READS).collect::<Vec<_>>());
}

#[test]
fn a_block_that_is_off_is_not_read() {
    for (model, reads, gate) in [
        (
            Model {
                reset: 0,
                ..Model::on()
            },
            1,
            Gate::Reset,
        ),
        (
            Model {
                sms: regs::SMS_RESETTING,
                ..Model::on()
            },
            3,
            Gate::Sms,
        ),
        (
            Model {
                ident0: 0,
                ..Model::on()
            },
            5,
            Gate::Hub,
        ),
    ] {
        let (report, out) = lines(&model);
        assert_eq!(model.read.borrow().len(), reads, "{out}");
        assert_eq!(report.closed, Some(gate), "{out}");
        assert!(out.contains(gate.says_off()), "{out}");
    }
}

#[test]
fn each_register_is_named_before_it_is_read() {
    let m = Model::on();
    let (_, out) = lines(&m);
    for (i, r) in REGISTERS.iter().enumerate() {
        let named = out.find(&std::format!("v3d: {}/{READS} reading {}", i + 1, r.name));
        let value = out.find(&std::format!("v3d: {}/{READS} {} = ", i + 1, r.name));
        assert!(named.is_some() && named < value, "{}", r.name);
    }
}

#[test]
fn every_register_lies_in_its_window() {
    for r in &REGISTERS {
        assert!(r.offset.is_multiple_of(4), "{}", r.name);
        assert!(r.offset + 4 <= r.page.bytes(), "{}", r.name);
    }
    // No window of the probe lies over another.
    for (i, a) in Page::ALL.iter().enumerate() {
        for b in &Page::ALL[i + 1..] {
            let apart =
                a.base() + a.bytes() as u64 <= b.base() || b.base() + b.bytes() as u64 <= a.base();
            assert!(apart, "{a:?} {b:?}");
        }
    }
}

#[test]
fn the_program_has_no_way_to_write() {
    for source in [include_str!("lib.rs"), include_str!("main.rs")] {
        for word in [
            "write32",
            "write64",
            "write_volatile",
            "mmio::write",
            "ptr::write",
        ] {
            assert!(!source.contains(word), "{word}");
        }
    }
}
