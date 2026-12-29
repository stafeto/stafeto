// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The place of the shell's side in a service built without the feature `shell`: a type with no
//! value. The shell on the screen asks for no password, so no image for a machine has the code.

use rt::Handle;
use rt::handle::Channel;
use screen::Pending;

pub const TTY_LABEL: u64 = 2;

pub enum Shell {}

impl Shell {
    pub fn start(&mut self, _: &Handle<Channel>, _: u64) {
        match *self {}
    }

    pub fn read_keys(&mut self, _: u64, _: bool) {
        match *self {}
    }

    pub fn write_typed(&mut self) {
        match *self {}
    }

    pub fn read_terminal(&mut self, _: &Handle<Channel>, _: &mut Pending) -> bool {
        match *self {}
    }

    pub fn take_lost(&mut self) -> bool {
        match *self {}
    }

    pub fn next_repeat(&self) -> Option<u64> {
        match *self {}
    }

    pub fn spoke(&self) -> bool {
        match *self {}
    }

    pub fn answering(&self) -> bool {
        match *self {}
    }

    pub fn answer(&mut self, _: &[u8]) {
        match *self {}
    }
}
