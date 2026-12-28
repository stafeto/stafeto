// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The ladder of the starts in a row (stafeto#1536). The EFI loader keeps the number of the
//! start and its time in a variable of the firmware. A start more than `WINDOW_S` after the one
//! before it is number 1 again; each start sooner than that adds one. From the fourth start on
//! the loader pauses, and from the sixth it asks the system for less: first the safe mode with
//! the network, then from the ninth the console alone and the safe mode in turn, so that a
//! restart from outside (an alarm, the API) out of the console alone brings the network back.
//! The loader writes the mode into the file `boot-mode` of
//! the boot image, where init reads it.
//!
//! Where the store or the clock fails, the start is a normal one: a ladder that cannot count
//! never holds a system back.

#![cfg_attr(not(test), no_std)]

/// A start that comes later than this after the one before is number 1 again.
pub const WINDOW_S: u64 = if cfg!(feature = "short") { 45 } else { 600 };

/// The pauses: before the fourth start, before the fifth, and before each start from the ninth
/// on. All are well inside the 5 minutes of the firmware's watchdog timer.
const PAUSE_FOURTH_S: u64 = if cfg!(feature = "short") { 2 } else { 30 };
const PAUSE_FIFTH_S: u64 = if cfg!(feature = "short") { 3 } else { 60 };
const PAUSE_LAST_S: u64 = if cfg!(feature = "short") { 4 } else { 120 };

/// What the loader asks of the system.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// Everything the image starts.
    Normal,
    /// The safe mode: the console, the network and SSH, no volumes and no packages.
    Safe,
    /// The console and the shell alone.
    Console,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Normal => "normal",
            Mode::Safe => "safe",
            Mode::Console => "console",
        }
    }
}

/// The pause before start number `count` and the mode of that start. The VPN image (`vpn`) has
/// no shell and no SSH: its mode is always the normal one and its ladder is the pauses alone.
pub fn step(count: u32, vpn: bool) -> (u64, Mode) {
    match count {
        0..=3 => (0, Mode::Normal),
        4 => (PAUSE_FOURTH_S, Mode::Normal),
        5 => (PAUSE_FIFTH_S, Mode::Normal),
        _ if vpn => (PAUSE_LAST_S, Mode::Normal),
        6..=8 => (0, Mode::Safe),
        _ if count.is_multiple_of(2) && !cfg!(feature = "break-no-turns") => {
            (PAUSE_LAST_S, Mode::Safe)
        }
        _ => (PAUSE_LAST_S, Mode::Console),
    }
}

/// The size of the variable: the version (u32), the number of the start (u32) and the seconds
/// since the epoch at which it was written (u64), little endian.
pub const RECORD_SIZE: usize = 16;
const VERSION: u32 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Record {
    pub count: u32,
    pub time: u64,
}

impl Record {
    pub fn encode(self) -> [u8; RECORD_SIZE] {
        let mut bytes = [0; RECORD_SIZE];
        bytes[..4].copy_from_slice(&VERSION.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.count.to_le_bytes());
        bytes[8..].copy_from_slice(&self.time.to_le_bytes());
        bytes
    }

    /// The record in `bytes`, or `None` for a variable of another size or version.
    pub fn decode(bytes: &[u8]) -> Option<Record> {
        let bytes: &[u8; RECORD_SIZE] = bytes.try_into().ok()?;
        if bytes[..4] != VERSION.to_le_bytes() {
            return None;
        }
        Some(Record {
            count: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            time: u64::from_le_bytes(bytes[8..].try_into().ok()?),
        })
    }
}

/// The number of the start that reads `last` at `now`.
pub fn count(last: Option<Record>, now: Option<u64>) -> u32 {
    let (Some(last), Some(now)) = (last, now) else {
        return 1;
    };
    let gap = if cfg!(feature = "break-backwards") {
        Some(now.saturating_sub(last.time))
    } else {
        now.checked_sub(last.time)
    };
    match gap {
        Some(gap) if gap <= WINDOW_S => last.count.saturating_add(1),
        _ => 1,
    }
}

/// What the ladder needs of the firmware.
pub trait Firmware {
    /// The seconds since the epoch, or `None` when the clock gives no time.
    fn now(&mut self) -> Option<u64>;
    /// The variable, read into `into`: its length, or `None` when there is none or the read
    /// failed.
    fn read(&mut self, into: &mut [u8; RECORD_SIZE]) -> Option<usize>;
    /// Writes the variable. False when the firmware refused.
    fn write(&mut self, record: &[u8; RECORD_SIZE]) -> bool;
    /// Waits `seconds` before start number `count`.
    fn pause(&mut self, count: u32, seconds: u64);
    /// The clock gave less than half of a pause as the time the pause took.
    fn clock_stands(&mut self);
}

/// The start as the ladder found it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Start {
    pub count: u32,
    pub mode: Mode,
}

/// Reads the variable, pauses as the step of this start says, and writes the variable once, with
/// the time taken after the pause: the window then measures the time the system ran. Without a
/// time nothing is written, and without a written record the start is a normal one. A clock that
/// does not move would keep every start within the window for good, so a clock that shows less
/// than half of the pause after it counts this start as number 1.
pub fn run(firmware: &mut impl Firmware, vpn: bool) -> Start {
    let mut bytes = [0; RECORD_SIZE];
    let last = firmware
        .read(&mut bytes)
        .and_then(|len| bytes.get(..len))
        .and_then(Record::decode);
    let before = firmware.now();
    let count = count(last, before);
    let (pause, mode) = step(count, vpn);
    if pause > 0 {
        firmware.pause(count, pause);
    }
    let after = firmware.now();
    let stands = !cfg!(feature = "break-standing-clock")
        && pause > 0
        && matches!((before, after), (Some(b), Some(a)) if a.saturating_sub(b) < pause / 2);
    let (count, mode) = if stands {
        firmware.clock_stands();
        (1, Mode::Normal)
    } else {
        (count, mode)
    };
    let time = if cfg!(feature = "break-time-first") {
        before
    } else {
        after
    };
    let written = match time {
        _ if cfg!(feature = "break-not-written") => true,
        Some(time) => firmware.write(&Record { count, time }.encode()),
        None => false,
    };
    Start {
        count,
        mode: if written { mode } else { Mode::Normal },
    }
}

/// The name of the file of the boot image with the mode of this start.
pub const MODE_FILE: &str = "boot-mode";
/// The signature of the file, then the mode and the number of the start, each a u32.
pub const MODE_MAGIC: [u8; 8] = *b"STAFMODE";
pub const MODE_SIZE: usize = 16;

/// How long a machine in the safe mode runs before the power service restarts it, in seconds:
/// an hour, so that a person has time to look. The next start is a normal one.
pub const EXIT_SAFE_S: u64 = if cfg!(feature = "short") {
    // Long enough for a login over SSH on an emulator before the restart.
    4 * WINDOW_S
} else {
    3600
};
/// The same with the console alone: just past the window that makes the next start a normal one.
pub const EXIT_CONSOLE_S: u64 = WINDOW_S + 60;

/// The file `boot-mode` with `start` in it.
pub const fn mode_file(start: Start) -> [u8; MODE_SIZE] {
    let mode: u32 = match start.mode {
        Mode::Normal => 0,
        Mode::Safe => 1,
        Mode::Console => 2,
    };
    let mut file = [0; MODE_SIZE];
    let (magic, rest) = file.split_at_mut(8);
    magic.copy_from_slice(&MODE_MAGIC);
    let (mode_word, count_word) = rest.split_at_mut(4);
    mode_word.copy_from_slice(&mode.to_le_bytes());
    count_word.copy_from_slice(&start.count.to_le_bytes());
    file
}

/// The start the contents of the file `boot-mode` hold, or `None` for a file that is none.
pub fn from_mode_file(file: &[u8]) -> Option<Start> {
    if file.len() < MODE_SIZE || file[..8] != MODE_MAGIC {
        return None;
    }
    let mode = match u32::from_le_bytes(file[8..12].try_into().ok()?) {
        0 => Mode::Normal,
        1 => Mode::Safe,
        2 => Mode::Console,
        _ => return None,
    };
    let count = u32::from_le_bytes(file[12..MODE_SIZE].try_into().ok()?);
    Some(Start { count, mode })
}

/// Writes `start` into the file `boot-mode` of the boot image `image`, in memory. False when
/// the image has no such file or the file has no signature; the image stays as it was.
pub fn stamp(image: &mut [u8], start: Start) -> bool {
    let offset = {
        let Ok(parsed) = bootimg::BootImage::parse(image) else {
            return false;
        };
        let Some(file) = parsed.files().find(|file| file.name == MODE_FILE) else {
            return false;
        };
        if from_mode_file(file.data).is_none() {
            return false;
        }
        file.offset as usize
    };
    let Some(file) = image.get_mut(offset..offset + MODE_SIZE) else {
        return false;
    };
    file.copy_from_slice(&mode_file(start));
    true
}

#[cfg(test)]
mod tests;
