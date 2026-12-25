// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the protocol asks of the program under the debugger. The server keeps
//! the protocol and the table of breakpoints; the target keeps the process.
//! Thread numbers are the kernel's, from 0; on the wire they are one higher.

/// The most bytes of one memory access, which stays inside one page.
pub const CHUNK_MAX: usize = 1024;
/// The page a memory access stays in.
pub const PAGE: u64 = 4096;

/// The registers of one thread, in the order the debugger numbers them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Registers {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub cpsr: u32,
    pub v: [u128; 32],
    pub fpsr: u32,
    pub fpcr: u32,
}

/// The target refuses: the number goes to the debugger as `E xx`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault(pub u8);

/// How to let the process go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Resume {
    /// The thread of `only` and of `pass`.
    pub thread: u64,
    /// Only that thread runs.
    pub only: bool,
    /// The event of that thread goes its usual way: to the handler of the
    /// program or to the end of the process.
    pub pass: bool,
}

/// A part of the address space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub start: u64,
    pub len: u64,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

/// Why the process stands. Signal numbers are the debugger's (`arm::gdb`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// A `BRK` in `thread`: a breakpoint of ours or the program's own.
    Trap { thread: u64 },
    /// A fault of `thread`.
    Signal { thread: u64, signal: u8 },
    /// The stop asked for by [`Target::interrupt`], and the stop of an attach.
    Interrupted { thread: u64 },
    /// The thread that ran alone ended.
    ThreadEnded { thread: u64 },
    /// `thread` asks for the end of the process and is held there.
    Exiting { thread: u64, code: u32 },
    /// The process is gone.
    Exited { code: u8 },
    /// The process is gone by a signal.
    Killed { signal: u8 },
}

pub trait Target {
    /// The least thread number above `prev`, or the least of all for None.
    fn thread_after(&mut self, prev: Option<u64>) -> Option<u64>;
    fn registers(&mut self, thread: u64, out: &mut Registers) -> Result<(), Fault>;
    fn set_registers(&mut self, thread: u64, registers: &Registers) -> Result<(), Fault>;
    /// Reads up to `out.len()` bytes of one page, at most [`CHUNK_MAX`].
    fn read(&mut self, addr: u64, out: &mut [u8]) -> Result<usize, Fault>;
    /// Writes bytes of one page, at most [`CHUNK_MAX`], all or none.
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Fault>;
    /// Puts a `BRK` at `addr` and returns the instruction it covers.
    fn insert_breakpoint(&mut self, addr: u64) -> Result<u32, Fault>;
    fn remove_breakpoint(&mut self, addr: u64) -> Result<(), Fault>;
    fn resume(&mut self, how: Resume) -> Result<(), Fault>;
    /// Asks a running process to stop. The answer is [`crate::Server::stopped`].
    fn interrupt(&mut self) -> Result<(), Fault>;
    fn detach(&mut self);
    fn kill(&mut self);
    /// The first region that ends above `addr`.
    fn region(&mut self, addr: u64) -> Option<Region>;
    /// The name of the program's file, as many bytes as fit.
    fn exec_path(&mut self, out: &mut [u8]) -> usize;
    /// Whether the debugger joined a running program. False for one it started.
    fn attached(&mut self) -> bool {
        true
    }
    /// Where a supervisor call of `thread` goes when that is elsewhere than
    /// the next instruction: the return from a signal handler.
    fn svc_next(&mut self, _thread: u64) -> Option<u64> {
        None
    }
}
