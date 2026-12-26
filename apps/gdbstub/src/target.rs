// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! [`gdbproto::Target`] over a debug session.

use crate::pages::Pages;
use crate::{Kernel, event};
use abi::{DEBUG_ONLY, DEBUG_PASS, DEBUG_REGS_FP, Error, UPCALL_CONTEXT_SIZE};
use gdbproto::{BREAKPOINTS_MAX, Fault, Region, Registers, Resume, Target};

const EPERM: Fault = Fault(1);
const EFAULT: Fault = Fault(14);

fn fault(error: Error) -> Fault {
    match error {
        Error::InvalidArgs | Error::AccessDenied => EFAULT,
        _ => EPERM,
    }
}

pub struct Stub<K> {
    pub kernel: K,
    pages: Pages,
    /// The word each breakpoint covers, by address; 0 marks a free entry.
    covered: [(u64, u32); BREAKPOINTS_MAX],
    name: [u8; 64],
    name_len: usize,
    /// The debugger asked a running process to stop, and no stop was told.
    pub interrupted: bool,
    /// The process runs: its next stop is to be told.
    pub running: bool,
    /// The debugger left.
    pub detached: bool,
    /// The stub started the program, so the debugger may end it.
    pub started: bool,
    /// The debugger has let the program run.
    pub resumed: bool,
}

impl<K: Kernel> Stub<K> {
    pub fn new(kernel: K, name: &[u8]) -> Self {
        let mut held = [0; 64];
        let name_len = name.len().min(held.len());
        held[..name_len].copy_from_slice(&name[..name_len]);
        Self {
            kernel,
            pages: Pages::new(),
            covered: [(0, 0); BREAKPOINTS_MAX],
            name: held,
            name_len,
            interrupted: false,
            running: false,
            detached: false,
            started: false,
            resumed: false,
        }
    }
}

impl<K: Kernel> Target for Stub<K> {
    fn output(&mut self, into: &mut [u8]) -> usize {
        self.kernel.output(into).unwrap_or(0)
    }

    fn thread_after(&mut self, prev: Option<u64>) -> Option<u64> {
        self.kernel.thread_after(prev.unwrap_or(0))
    }

    fn registers(&mut self, thread: u64, out: &mut Registers) -> Result<(), Fault> {
        let mut raw = [0; UPCALL_CONTEXT_SIZE];
        let flags = self.kernel.registers(thread, &mut raw).map_err(fault)?;
        event::read_registers(&raw, out);
        out.no_fp = flags & DEBUG_REGS_FP == 0;
        Ok(())
    }

    fn set_registers(&mut self, thread: u64, registers: &Registers) -> Result<(), Fault> {
        let mut raw = [0; UPCALL_CONTEXT_SIZE];
        self.kernel.registers(thread, &mut raw).map_err(fault)?;
        event::write_registers(registers, &mut raw);
        self.kernel.set_registers(thread, &raw).map_err(fault)?;
        Ok(())
    }

    fn read(&mut self, addr: u64, out: &mut [u8]) -> Result<usize, Fault> {
        self.kernel.read(addr, out).map_err(fault)?;
        Ok(out.len())
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Fault> {
        self.kernel.write(addr, data).map_err(fault)
    }

    fn insert_breakpoint(&mut self, addr: u64) -> Result<u32, Fault> {
        let free = self
            .covered
            .iter()
            .position(|&(a, _)| a == addr)
            .or_else(|| self.covered.iter().position(|&(a, _)| a == 0))
            .ok_or(EPERM)?;
        let original = self.pages.insert(&mut self.kernel, addr).map_err(fault)?;
        self.covered[free] = (addr, original);
        Ok(original)
    }

    fn remove_breakpoint(&mut self, addr: u64) -> Result<(), Fault> {
        let Some(at) = self.covered.iter().position(|&(a, _)| a == addr) else {
            return Ok(());
        };
        self.pages
            .remove(&mut self.kernel, addr, self.covered[at].1)
            .map_err(fault)?;
        self.covered[at] = (0, 0);
        Ok(())
    }

    fn resume(&mut self, how: Resume) -> Result<(), Fault> {
        let mut flags = 0;
        // Deliberate breakage `break-gdbstub-step-all`: a resume of one
        // thread resumes them all.
        if how.only && !cfg!(feature = "break-gdbstub-step-all") {
            flags |= DEBUG_ONLY;
        }
        if how.pass {
            flags |= DEBUG_PASS;
        }
        let thread = if flags == 0 { 0 } else { how.thread };
        self.interrupted = false;
        self.kernel.resume(thread, flags).map_err(fault)?;
        self.running = true;
        self.resumed = true;
        Ok(())
    }

    fn interrupt(&mut self) -> Result<(), Fault> {
        self.interrupted = true;
        Ok(())
    }

    fn detach(&mut self) {
        // The session closes with the end of the stub, which lets the process
        // run on whatever state it is in.
        self.detached = true;
    }

    fn kill(&mut self) -> Result<(), Fault> {
        // A program the debugger joined is not the debugger's to end.
        if !self.started {
            return Err(EPERM);
        }
        self.kernel.kill().map_err(fault)
    }

    fn attached(&mut self) -> bool {
        !self.started
    }

    fn region(&mut self, addr: u64) -> Option<Region> {
        self.kernel.mapping(addr).map(|m| event::region_of(&m))
    }

    fn exec_path(&mut self, out: &mut [u8]) -> usize {
        let n = self.name_len.min(out.len());
        out[..n].copy_from_slice(&self.name[..n]);
        n
    }
}
