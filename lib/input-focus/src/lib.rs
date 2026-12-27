// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What an input service decides about its readers (spec 3, 3.6), apart from
//! the device and the calls: who holds the focus (`focus`) and the ring of
//! the focus's events (`ring`). `virtio-input` uses it, and so will the
//! service of the USB keyboards. Tested on the host.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod focus;
pub mod ring;
