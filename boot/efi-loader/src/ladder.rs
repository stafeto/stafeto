// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The firmware's side of the ladder of the starts in a row (`boot_ladder`, stafeto#1536): the
//! count lives in a UEFI variable, kept through a reset and a stop of the machine, with nothing
//! written to a disk. The variable holds the number of the start and its time, and the boot
//! services alone read it.

use crate::{firmware_time, say};
use alloc::format;
use alloc::string::String;
use boot_ladder::{Firmware, RECORD_SIZE};
#[cfg(feature = "probe-fill-store")]
use uefi::CString16;
use uefi::runtime::{VariableAttributes, VariableVendor, get_variable, set_variable};
use uefi::{CStr16, Status, boot, cstr16, guid};

const NAME: &CStr16 = cstr16!("StafetoStarts");
const VENDOR: VariableVendor = VariableVendor(guid!("bfca387e-d694-4ebc-98c2-b865077d9658"));

struct Uefi;

impl Firmware for Uefi {
    fn now(&mut self) -> Option<u64> {
        firmware_time().ok()
    }

    fn read(&mut self, into: &mut [u8; RECORD_SIZE]) -> Option<usize> {
        match get_variable(NAME, &VENDOR, into) {
            Ok((bytes, _)) => Some(bytes.len()),
            Err(e) => {
                if e.status() != Status::NOT_FOUND {
                    say(&format!(
                        "efi-loader: the count of starts is not read ({:?})\n",
                        e.status()
                    ));
                }
                None
            }
        }
    }

    fn write(&mut self, record: &[u8; RECORD_SIZE]) -> bool {
        let attributes = VariableAttributes::NON_VOLATILE | VariableAttributes::BOOTSERVICE_ACCESS;
        match set_variable(NAME, &VENDOR, attributes, record) {
            Ok(()) => true,
            Err(e) => {
                say(&format!(
                    "efi-loader: the count of starts is not written ({:?}): a normal start\n",
                    e.status()
                ));
                false
            }
        }
    }

    fn pause(&mut self, count: u32, seconds: u64) {
        let window = window();
        say(&format!(
            "efi-loader: start {count} in a row, the starts before it less than {window} apart: \
             waiting {seconds} s; the count starts again after {window} of running\n"
        ));
        boot::stall(core::time::Duration::from_secs(seconds));
    }

    fn clock_stands(&mut self) {
        say(
            "efi-loader: the clock did not move over the pause: this start counts as the first one\n",
        );
    }
}

/// The window, as the console says it.
fn window() -> String {
    let seconds = boot_ladder::WINDOW_S;
    if seconds.is_multiple_of(60) {
        format!("{} minutes", seconds / 60)
    } else {
        format!("{seconds} s")
    }
}

/// Writes variables until the firmware takes no more (the probe of a full store).
#[cfg(feature = "probe-fill-store")]
fn fill_store() {
    let attributes = VariableAttributes::NON_VOLATILE | VariableAttributes::BOOTSERVICE_ACCESS;
    let data = [0x5a; 1024];
    let (mut size, mut number) = (data.len(), 0u32);
    while size > 0 {
        let name = CString16::try_from(format!("StafetoFill{number:05}").as_str())
            .expect("the name is in UCS-2");
        if set_variable(&name, &VENDOR, attributes, &data[..size]).is_ok() {
            number += 1;
        } else {
            size /= 2;
        }
    }
    say(&format!(
        "efi-loader: probe: the store is full after {number} variables\n"
    ));
}

/// Counts this start, pauses as the ladder says, and writes the mode into the file `boot-mode`
/// of the boot image in memory.
pub fn start(image: &mut [u8]) {
    #[cfg(feature = "probe-fill-store")]
    fill_store();
    let start = boot_ladder::run(&mut Uefi, cfg!(feature = "vpn-identity"));
    say(&format!(
        "efi-loader: start {} in a row, mode {}\n",
        start.count,
        start.mode.name()
    ));
    if start.mode != boot_ladder::Mode::Normal {
        say(&format!(
            "efi-loader: the count starts again after {} of running\n",
            window()
        ));
    }
    if !boot_ladder::stamp(image, start) {
        say("efi-loader: mode normal, this image has no safe mode\n");
    }
}
