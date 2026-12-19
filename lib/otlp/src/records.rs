// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Counter-ordered inputs shared by net-trace and the span builder.

use alloc::string::String;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kev {
    pub t: u64,
    pub cpu: u8,
    pub point: u8,
    pub key: u32,
}

#[derive(Clone, Debug)]
pub struct Ev {
    pub t: u64,
    pub id: u8,
    pub key: u32,
    pub label: String,
}

#[derive(Clone, Copy, Debug)]
pub enum Item<'a> {
    User(&'a Ev),
    Kernel(&'a Kev),
}

impl Item<'_> {
    pub fn time(&self) -> u64 {
        match self {
            Item::User(e) => e.t,
            Item::Kernel(k) => k.t,
        }
    }
}
