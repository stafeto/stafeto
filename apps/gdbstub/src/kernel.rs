// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! [`Kernel`] over the calls of a debug session.

use crate::output::Pipe;
use crate::{Kernel, PAGE};
use abi::{
    DEBUG_COPIES, DEBUG_MEM_PATCH, DEBUG_MEM_READ, DEBUG_MEM_UNPATCH, DEBUG_MEM_WRITE,
    DEBUG_REGS_GET, DEBUG_REGS_SET, DebugEvent, DebugMapping, Error, UPCALL_CONTEXT_SIZE,
};
use rt::handle::{DebugSession, Handle};
use rt::{msgbuf, sys};

/// The bytes of the copy object.
pub const COPIES_LEN: u64 = DEBUG_COPIES as u64 * PAGE;

/// A session, and where the stub maps the copy object it was opened with.
pub struct Calls {
    session: Handle<DebugSession>,
    copies: *mut [u8; PAGE as usize],
    /// The program the stub started, which it may end.
    pub started: Option<i32>,
    /// The pipe the started program writes its output to.
    pub pipe: Option<Pipe>,
}

impl Calls {
    /// # Safety
    /// `copies` maps the `COPIES_LEN` bytes of the session's copy object for
    /// reading and writing, for as long as the value lives, and nothing else
    /// of the process reaches them.
    pub unsafe fn new(session: Handle<DebugSession>, copies: *mut u8) -> Self {
        Self {
            session,
            copies: copies.cast(),
            started: None,
            pipe: None,
        }
    }

    pub fn session(&self) -> &Handle<DebugSession> {
        &self.session
    }
}

impl Kernel for Calls {
    fn registers(
        &mut self,
        thread: u64,
        out: &mut [u8; UPCALL_CONTEXT_SIZE],
    ) -> Result<u64, Error> {
        let flags = sys::debug_registers(&self.session, thread, DEBUG_REGS_GET)?;
        msgbuf::read(0, out);
        Ok(flags)
    }

    fn set_registers(
        &mut self,
        thread: u64,
        registers: &[u8; UPCALL_CONTEXT_SIZE],
    ) -> Result<u64, Error> {
        msgbuf::write(0, registers);
        sys::debug_registers(&self.session, thread, DEBUG_REGS_SET)
    }

    fn read(&mut self, address: u64, out: &mut [u8]) -> Result<(), Error> {
        sys::debug_memory(&self.session, DEBUG_MEM_READ, address, out.len() as u64)?;
        msgbuf::read(0, out);
        Ok(())
    }

    fn write(&mut self, address: u64, data: &[u8]) -> Result<(), Error> {
        msgbuf::write(0, data);
        sys::debug_memory(&self.session, DEBUG_MEM_WRITE, address, data.len() as u64)
    }

    fn patch(&mut self, page: u64, slot: usize) -> Result<(), Error> {
        sys::debug_memory(&self.session, DEBUG_MEM_PATCH, page, slot as u64)
    }

    fn unpatch(&mut self, page: u64) -> Result<(), Error> {
        sys::debug_memory(&self.session, DEBUG_MEM_UNPATCH, page, 0)
    }

    fn copy(&mut self, slot: usize) -> &mut [u8; PAGE as usize] {
        assert!(slot < DEBUG_COPIES);
        // SAFETY: the slot lies in the mapping of `new`, which this value
        // alone reaches.
        unsafe { &mut *self.copies.add(slot) }
    }

    fn thread_after(&mut self, after: u64) -> Option<u64> {
        sys::debug_thread(&self.session, after)
            .ok()
            .flatten()
            .map(|thread| thread.number)
    }

    fn mapping(&mut self, address: u64) -> Option<DebugMapping> {
        sys::debug_mapping(&self.session, address).ok().flatten()
    }

    fn resume(&mut self, thread: u64, flags: u64) -> Result<(), Error> {
        sys::debug_resume(&self.session, thread, flags)
    }

    fn stop(&mut self) -> Result<(), Error> {
        sys::debug_stop(&self.session)
    }

    fn output(&mut self, into: &mut [u8]) -> Option<usize> {
        self.pipe.as_mut()?.take(into)
    }

    fn kill(&mut self) -> Result<(), Error> {
        let pid = self.started.ok_or(Error::AccessDenied)?;
        posix_abi::process::kill(pid, proto_process::SIGKILL.into())
            .map_err(|_| Error::AccessDenied)
    }

    fn event(&mut self) -> Result<DebugEvent, Error> {
        sys::debug_event(&self.session)
    }
}
