// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The firmware's side of the ladder of the starts in a row (`boot_ladder`, stafeto#1536): the
//! count lives in a UEFI variable, kept through a reset and a stop of the machine, with nothing
//! written to a disk. The variable holds the number of the start and its time, and the boot
//! services alone read it.

use crate::{firmware_time, say};
use alloc::format;
use boot_ladder::{Firmware, RECORD_SIZE};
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
        say(&format!(
            "efi-loader: start {count} in a row: waiting {seconds} s after starts that did not last\n"
        ));
        boot::stall(core::time::Duration::from_secs(seconds));
    }
}

/// Counts this start, pauses as the ladder says, and writes the mode into the file `boot-mode`
/// of the boot image in memory.
pub fn start(image: &mut [u8]) {
    let start = boot_ladder::run(&mut Uefi, cfg!(feature = "vpn-identity"));
    say(&format!(
        "efi-loader: start {} in a row, mode {}\n",
        start.count,
        start.mode.name()
    ));
    if !boot_ladder::stamp(image, start) {
        say("efi-loader: boot.img has no boot-mode file\n");
    }
}
