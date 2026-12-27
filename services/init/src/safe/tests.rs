// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use super::*;
use crate::table::{self, aws};

fn filtered(table: &[Record], mode: Mode) -> &'static [Record] {
    let store = Box::leak(Box::new(Store::EMPTY));
    filter(table, mode, store)
}

fn names(table: &[Record]) -> Vec<&'static str> {
    table.iter().map(|r| r.name).collect()
}

/// The tables of the shell on EC2 and of their stand on QEMU.
fn ec2_tables() -> [(&'static str, &'static [Record]); 3] {
    [
        ("plain", aws::TABLE),
        ("layered", aws::TABLE_LAYERED),
        ("qemu", aws::QEMU_TABLE),
    ]
}

/// What the safe mode starts, and what the console alone does: a record that loses a mark or
/// gains one by the record it is made of shows here.
const CONSOLE: [&str; 8] = [
    "busybox-probe",
    "clock",
    "entropy",
    "pipe",
    "posix",
    "ramfs",
    "tty",
    "uart",
];
/// The services of the network in the safe mode, on EC2 and on QEMU.
const NETWORK: [&str; 2] = ["net", "netd"];
/// The service of the power button, and on the stand on QEMU the driver of its source of random
/// bytes.
const PLACE: [&str; 2] = ["power", "rng"];

#[test]
fn each_mode_starts_its_records_and_no_other() {
    for (what, t) in ec2_tables() {
        for mode in [Mode::Safe, Mode::Console] {
            let f = filtered(t, mode);
            let mut got: Vec<&str> = names(f)
                .into_iter()
                .filter(|n| !PLACE.contains(n))
                .collect();
            got.sort_unstable();
            let mut want: Vec<&str> = CONSOLE.to_vec();
            let network = names(f).iter().filter(|n| NETWORK.contains(n)).count();
            assert_eq!(network, usize::from(mode == Mode::Safe), "{what} {mode:?}");
            got.retain(|n| !NETWORK.contains(n));
            want.sort_unstable();
            assert_eq!(got, want, "{what} {mode:?}");
            table::check(f).unwrap_or_else(|e| panic!("{what} {mode:?}: {e}"));
        }
        assert_eq!(filtered(t, Mode::Normal), t);
    }
}

#[test]
fn a_record_that_stays_connects_to_records_that_stay() {
    for (what, t) in ec2_tables() {
        for mode in [Mode::Safe, Mode::Console] {
            let f = filtered(t, mode);
            for r in f {
                for to in r.connects {
                    assert!(names(f).contains(to), "{what} {mode:?}: {} -> {to}", r.name);
                }
                for wait in r.waits {
                    assert!(
                        names(f).contains(&wait.service),
                        "{what} {mode:?}: {}",
                        r.name
                    );
                }
                // The launcher alone loses a connection: to the service of packages, and with
                // the console alone to the network. Its programs work without both.
                let whole = t.iter().find(|w| w.name == r.name).unwrap();
                let lost: Vec<&str> = whole
                    .connects
                    .iter()
                    .filter(|c| !r.connects.contains(c))
                    .copied()
                    .collect();
                if r.name != "busybox-probe" {
                    assert!(lost.is_empty(), "{what} {mode:?}: {} lost {lost:?}", r.name);
                }
                assert!(
                    lost.iter()
                        .all(|l| *l == "pkgd" || (mode == Mode::Console && NETWORK.contains(l))),
                    "{what} {mode:?}: {lost:?}"
                );
            }
        }
    }
}

#[test]
fn a_table_with_no_marks_has_no_modes() {
    assert!(!has_modes(aws::VPN_TABLE));
    assert!(!has_modes(table::normal::TABLE));
    assert!(has_modes(aws::TABLE_LAYERED));
}

#[test]
fn the_start_is_read_from_the_boot_image() {
    let start = Start {
        count: 7,
        mode: Mode::Safe,
    };
    let file = boot_ladder::mode_file(start);
    let image = bootimg::write::image(&[
        ("init", b"init".as_slice()),
        (boot_ladder::MODE_FILE, &file),
    ])
    .unwrap();
    assert_eq!(start_of(&image), Some(start));
    let without = bootimg::write::image(&[("init", b"init".as_slice())]).unwrap();
    assert_eq!(start_of(&without), None);
}

#[test]
fn the_power_service_restarts_the_machine_out_of_a_mode() {
    for (what, t) in ec2_tables() {
        for (mode, after) in [
            (Mode::Safe, boot_ladder::EXIT_SAFE_S),
            (Mode::Console, boot_ladder::EXIT_CONSOLE_S),
        ] {
            let power = *filtered(t, mode)
                .iter()
                .find(|r| r.name == table::POWER_SERVICE)
                .unwrap_or_else(|| panic!("{what} {mode:?}: no power service"));
            assert_eq!(power.connects, ["ramfs"], "{what} {mode:?}");
            assert_eq!(power.args, after.to_le_bytes(), "{what} {mode:?}");
        }
        let whole = t.iter().find(|r| r.name == table::POWER_SERVICE).unwrap();
        assert!(whole.connects.is_empty() && whole.args.is_empty(), "{what}");
    }
}
