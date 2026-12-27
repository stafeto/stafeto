// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

extern crate std;

use super::*;
use core::cell::RefCell;
use std::collections::BTreeMap;
use std::string::String;
use std::vec::Vec;

/// A board as the notes expect it: made-up values, no measurement.
struct Model {
    bridge: BTreeMap<usize, u32>,
    words: BTreeMap<u64, u32>,
    reads: RefCell<Vec<u64>>,
    settles: RefCell<u32>,
}

impl Model {
    fn board() -> Model {
        let bridge = BTreeMap::from([
            (PCIE_STATUS, 0x30),
            (WIN0_BASE_LIMIT, 0x07f0_0000),
            (WIN0_BASE_HI, 0x1c),
            (WIN0_LIMIT_HI, 0x1c),
            (EXT_CFG_DATA, RP1_ID),
            (EXT_CFG_DATA + CFG_COMMAND, COMMAND_MEMORY),
            (EXT_CFG_DATA + CFG_BAR0, 0x41_0000),
            (EXT_CFG_DATA + CFG_BAR1, 0),
        ]);
        let mut words = BTreeMap::new();
        for x in XHCI {
            let base = BAR1 + x;
            words.insert(base, 0x0120_0020);
            words.insert(base + 0x04, 3 << 24 | 4 << 8 | 64);
            words.insert(base + 0x08, 0);
            words.insert(base + 0x10, 0x0220 << 16 | 0x0d);
            words.insert(base + 0x14, 0x480);
            words.insert(base + 0x18, 0x440);
            words.insert(base + 0x880, 2 | 4 << 8 | 0x02 << 24);
            words.insert(base + 0x888, 1 | 2 << 8);
            words.insert(base + 0x890, 2 | 0x03 << 24);
            words.insert(base + 0x898, 3 | 1 << 8);
            words.insert(base + 0x20 + 0x04, 1);
        }
        Model {
            bridge,
            words,
            reads: RefCell::default(),
            settles: RefCell::default(),
        }
    }

    fn printed(&self, group: u8) -> String {
        let mut out = String::new();
        run(group, self, &mut out);
        out
    }
}

impl Hw for Model {
    fn bridge(&self, offset: usize) -> u32 {
        self.bridge.get(&offset).copied().unwrap_or(0)
    }

    fn read(&self, address: u64) -> Option<u32> {
        self.reads.borrow_mut().push(address);
        Some(self.words.get(&address).copied().unwrap_or(0))
    }

    fn settle(&self) {
        *self.settles.borrow_mut() += 1;
    }
}

#[test]
fn a_link_that_is_down_reads_nothing_behind_it() {
    for group in 1..=GROUPS {
        let mut model = Model::board();
        model.bridge.insert(PCIE_STATUS, 0);
        let out = model.printed(group);
        assert!(
            model.reads.borrow().is_empty(),
            "read behind a link that is down"
        );
        assert!(out.contains("usb: the link is down"), "{out}");
    }
}

#[test]
fn a_bar_elsewhere_reads_nothing_behind_the_bridge() {
    for bar in [CFG_BAR0, CFG_BAR1] {
        let mut model = Model::board();
        model.bridge.insert(EXT_CFG_DATA + bar, 0x100_0000);
        model.printed(3);
        assert!(
            model.reads.borrow().is_empty(),
            "read through a BAR elsewhere"
        );
    }
}

#[test]
fn the_capabilities_and_the_ports_are_counted() {
    let model = Model::board();
    let out = model.printed(3);
    for line in [
        "usb: xhci0 caplength 0x20 version 0x0120 slots 64 vectors 4 ports 3",
        "usb: xhci1 64-bit 1 context 64 port power 1 scratchpads 0 doorbells 0x480 runtime 0x440",
    ] {
        assert!(out.lines().any(|l| l == line), "{line}\n{out}");
    }
    let out = model.printed(4);
    assert!(
        out.contains("usb: xhci0 ports 1..2 speak USB 2.00"),
        "{out}"
    );
    assert!(
        out.contains("usb: xhci0 ports 3..3 speak USB 3.00"),
        "{out}"
    );
    let out = model.printed(6);
    assert_eq!(out.matches(" portsc ").count(), 6, "{out}");
}

#[test]
fn a_controller_that_runs_is_named() {
    let mut model = Model::board();
    model.words.insert(BAR1 + XHCI[1] + 0x24, 0);
    let out = model.printed(5);
    assert!(out.contains("usb: STOP xhci1 runs"), "{out}");
    assert!(!out.contains("usb: STOP xhci0"), "{out}");
}

#[test]
fn a_list_of_capabilities_that_loops_ends() {
    let mut model = Model::board();
    for x in XHCI {
        model.words.insert(BAR1 + x + 0x880, 9 | 1 << 8);
        model.words.insert(BAR1 + x + 0x884, 9 | 1 << 8);
    }
    model.printed(4);
    assert!(model.reads.borrow().len() < 200);
}

#[test]
fn every_block_is_announced_before_its_first_read_and_stays_in_its_window() {
    for group in 1..=GROUPS {
        let model = Model::board();
        let out = model.printed(group);
        assert!(out.ends_with(std::format!("usb: group {group} done, nothing written\n").as_str()));
        if group > 1 {
            assert!(*model.settles.borrow() >= 2, "group {group} did not pause");
        }
        for &at in model.reads.borrow().iter() {
            let held = [
                (BAR1 + IO_BANK2, 0x1000),
                (BAR1 + RIO_BANK2, 0x1000),
                (BAR1 + PADS_BANK2, 0x1000),
                (BAR1 + XHCI[0], XHCI_LEN),
                (BAR1 + XHCI[1], XHCI_LEN),
                (BAR1 + MSIX_PAGE, 0x1000),
                (BAR0, 0x1000),
                (MIP, 0x1000),
            ]
            .iter()
            .any(|&(base, len)| at >= base && at + 4 <= base + len);
            assert!(held, "group {group} reads {at:#x} outside its windows");
        }
    }
}

#[test]
fn a_controller_that_does_not_answer_is_read_once_and_left() {
    for first in [0, u32::MAX, 0xdead_dead] {
        for group in 3..=7 {
            let mut model = Model::board();
            model.words.insert(BAR1 + XHCI[0], first);
            let out = model.printed(group);
            let inside = |n: usize| {
                let window = BAR1 + XHCI[n]..BAR1 + XHCI[n] + XHCI_LEN;
                model
                    .reads
                    .borrow()
                    .iter()
                    .filter(|&a| window.contains(a))
                    .count()
            };
            assert_eq!(inside(0), 1, "read past a dead controller: {out}");
            assert!(out.contains("usb: STOP xhci0 does not answer"), "{out}");
            assert!(inside(1) > 1, "the other controller was not read: {out}");
        }
    }
}

#[test]
fn all_ones_in_the_middle_leaves_that_controller() {
    let mut model = Model::board();
    model.words.insert(BAR1 + XHCI[0] + 0x20, u32::MAX);
    let out = model.printed(5);
    assert!(out.contains("usb: STOP xhci0 does not answer at"), "{out}");
    assert!(!out.contains("usb: xhci0 usbcmd"), "{out}");
    assert!(out.contains("usb: xhci1 usbcmd"), "{out}");
}
