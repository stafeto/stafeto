// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The debug stub: `gdbproto` keeps the protocol, [`target::Stub`] answers it
//! from a debug session of the kernel, and the calls of the session are behind
//! [`Kernel`], so the decisions run on the host.

#![cfg_attr(not(test), no_std)]

pub mod elf;
pub mod event;
#[cfg(target_os = "none")]
pub mod kernel;
pub mod line;
pub mod options;
#[cfg(target_os = "none")]
pub mod output;
pub mod pages;
pub mod serial;
pub mod session;
pub mod target;

use abi::{DebugEvent, DebugMapping, Error, UPCALL_CONTEXT_SIZE};

/// The page a memory access and a copy stay in.
pub const PAGE: u64 = 4096;

/// The calls of one debug session, and the copy object it was opened with.
pub trait Kernel {
    /// debug_registers GET: the flags (`abi::DEBUG_REGS_FP`).
    fn registers(&mut self, thread: u64, out: &mut [u8; UPCALL_CONTEXT_SIZE])
    -> Result<u64, Error>;
    /// debug_registers SET.
    fn set_registers(
        &mut self,
        thread: u64,
        registers: &[u8; UPCALL_CONTEXT_SIZE],
    ) -> Result<u64, Error>;
    /// Reads bytes of one page, at most `abi::DEBUG_MEMORY_MAX`.
    fn read(&mut self, address: u64, out: &mut [u8]) -> Result<(), Error>;
    /// Writes bytes of one page, at most `abi::DEBUG_MEMORY_MAX`.
    fn write(&mut self, address: u64, data: &[u8]) -> Result<(), Error>;
    /// Shows page `slot` of the copy object at `page` of the process.
    fn patch(&mut self, page: u64, slot: usize) -> Result<(), Error>;
    fn unpatch(&mut self, page: u64) -> Result<(), Error>;
    /// The page `slot` of the copy object, below `abi::DEBUG_COPIES`.
    fn copy(&mut self, slot: usize) -> &mut [u8; PAGE as usize];
    /// The thread with the smallest number past `after`.
    fn thread_after(&mut self, after: u64) -> Option<u64>;
    /// The first mapping that ends past `address`.
    fn mapping(&mut self, address: u64) -> Option<DebugMapping>;
    fn resume(&mut self, thread: u64, flags: u64) -> Result<(), Error>;
    /// Returns once no thread of the process runs.
    fn stop(&mut self) -> Result<(), Error>;
    /// The event that waits (object_info DEBUG_EVENT).
    fn event(&mut self) -> Result<DebugEvent, Error>;
    /// Takes bytes of the output of a program the stub started, without
    /// waiting. None when no more can come: the program has no pipe of the
    /// stub's, or no writer of it is left.
    fn output(&mut self, _into: &mut [u8]) -> Option<usize> {
        None
    }
    /// Ends the program, one that the stub started.
    fn kill(&mut self) -> Result<(), Error> {
        Err(Error::AccessDenied)
    }
}

#[cfg(test)]
mod tests;
