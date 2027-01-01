// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The V3D 7.1 of the Raspberry Pi 5 (stafeto#1901): what the driver service does with the GPU,
//! without system calls, so that the host tests run it against a model of the registers.
//!
//! The registers and their sources are in [`regs`], the page table of a program in [`table`].

#![no_std]

pub mod regs;
pub mod table;
