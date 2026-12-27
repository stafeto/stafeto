// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The safe mode of the system (stafeto#1536). The EFI loader counts the starts that did not
//! last and writes the mode of this one into the file `boot-mode` of the boot image
//! (`boot_ladder`). In a mode below the normal one init starts the records its table marks for
//! it (`Record::safe`) and no other: a record that stays loses its connections and waits that
//! lead to a record that goes. The boot script reads the same file (`/etc/boot-mode`).
//! A table with no marks has no safe mode and starts whole.

use boot_ladder::{EXIT_CONSOLE_S, EXIT_SAFE_S, Start, from_mode_file};

pub use boot_ladder::Mode;

use crate::resolve::MAX_NAMES;
use crate::table::{MAX_RECORDS, POWER_SERVICE, Record, Safety, WAITS_MAX, Wait};

/// The start the boot image `image` names; a normal one for an image with no file `boot-mode`,
/// or with one that says nothing.
pub fn start_of(image: &[u8]) -> Option<Start> {
    let image = bootimg::BootImage::parse(image).ok()?;
    let file = image.files().find(|f| f.name == boot_ladder::MODE_FILE)?;
    from_mode_file(file.data)
}

/// Whether a record with the mark `mark` starts in `mode`.
fn keeps(mark: Safety, mode: Mode) -> bool {
    match mode {
        Mode::Normal => true,
        Mode::Safe => mark != Safety::No,
        Mode::Console => mark == Safety::Console,
    }
}

/// Whether `table` has a mode below the normal one.
pub fn has_modes(table: &[Record]) -> bool {
    table.iter().any(|r| r.safe != Safety::No)
}

/// The room of the table of a mode, which lives as long as init.
pub struct Store {
    records: [Record; MAX_RECORDS],
    names: [&'static str; MAX_NAMES],
    waits: [Wait; MAX_RECORDS * WAITS_MAX],
}

impl Store {
    pub const EMPTY: Store = Store {
        records: [Record::EMPTY; MAX_RECORDS],
        names: [""; MAX_NAMES],
        waits: [Wait {
            service: "",
            deadline_ms: 0,
        }; MAX_RECORDS * WAITS_MAX],
    };
}

/// The arguments of the power service in a mode below the normal one: the seconds after which it
/// restarts the machine (`services/power`).
pub const SAFE_EXIT_ARGS: &[u8] = &EXIT_SAFE_S.to_le_bytes();
pub const CONSOLE_EXIT_ARGS: &[u8] = &EXIT_CONSOLE_S.to_le_bytes();
/// What the power service needs more of for its thread and its session with the file service.
const EXIT_QUOTA: u64 = 16 * crate::PAGE;

/// The table of `mode` out of `table`, built in `store`. The names fit: the connections of a
/// resolved table are within `MAX_NAMES`, and this takes no more than those of `table`.
pub fn filter(table: &[Record], mode: Mode, store: &'static mut Store) -> &'static [Record] {
    let Store {
        records,
        names,
        waits,
    } = store;
    let stays = |name: &str| table.iter().any(|r| r.name == name && keeps(r.safe, mode));
    let mut ranges = [(0, 0, 0, 0); MAX_RECORDS];
    let (mut len, mut name_at, mut wait_at) = (0, 0, 0);
    for r in table.iter().filter(|r| keeps(r.safe, mode)) {
        let (name_from, wait_from) = (name_at, wait_at);
        for &to in r.connects.iter().filter(|to| stays(to)) {
            names[name_at] = to;
            name_at += 1;
        }
        for &wait in r.waits.iter().filter(|w| stays(w.service)) {
            waits[wait_at] = wait;
            wait_at += 1;
        }
        records[len] = *r;
        if r.name == POWER_SERVICE && mode != Mode::Normal {
            // The restart that ends the mode: the power service looks for the file that cancels
            // it, and so it has a session with the file service in these modes alone.
            records[len].args = match mode {
                _ if cfg!(feature = "break-no-exit-timer") => &[],
                Mode::Safe => SAFE_EXIT_ARGS,
                Mode::Normal | Mode::Console => CONSOLE_EXIT_ARGS,
            };
            records[len].quota += EXIT_QUOTA;
            names[name_at] = "ramfs";
            name_at += 1;
        }
        ranges[len] = (name_from, name_at, wait_from, wait_at);
        len += 1;
    }
    let names: &'static [&'static str] = names;
    let waits: &'static [Wait] = waits;
    for (record, (name_from, name_to, wait_from, wait_to)) in
        records.iter_mut().zip(ranges).take(len)
    {
        record.connects = &names[name_from..name_to];
        record.waits = &waits[wait_from..wait_to];
    }
    let records: &'static [Record] = records;
    &records[..len]
}

#[cfg(test)]
mod tests;
