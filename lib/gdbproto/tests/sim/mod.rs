// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A simulated target, shared by the example `fake` and the replay of
//! recorded sessions.

use gdbproto::{Fault, Region, Registers, Resume, Stop, Target, arm, signal};

const CODE: u64 = 0x1000;
const STACK: u64 = 0x8000;

/// Two threads over one loop: three instructions that do nothing and a branch
/// back to the first.
pub struct Fake {
    code: [u32; 1024],
    stack: [u8; 4096],
    threads: [Registers; 2],
    breakpoints: Vec<u64>,
    /// The stop the last resume runs into.
    pub pending: Option<Stop>,
}

impl Fake {
    pub fn new() -> Self {
        let mut code = [0xD503_201F; 1024];
        code[7] = 0x17FF_FFF9; // b 0x1000
        let thread = |n: u64| Registers {
            pc: CODE + 4 * n,
            sp: STACK + 0x800,
            x: core::array::from_fn(|i| 0x100 * n + i as u64),
            ..Default::default()
        };
        Self {
            code,
            stack: [0; 4096],
            threads: [thread(0), thread(1)],
            breakpoints: Vec::new(),
            pending: None,
        }
    }

    fn word(&self, addr: u64) -> Option<u32> {
        if self.breakpoints.contains(&addr) {
            return Some(arm::BRK);
        }
        let i = addr.checked_sub(CODE)? / 4;
        self.code.get(i as usize).copied()
    }

    /// Runs the thread until a breakpoint, for a few turns of the loop.
    fn run(&mut self, thread: usize) {
        for _ in 0..64 {
            let pc = self.threads[thread].pc;
            if self.breakpoints.contains(&pc) {
                self.pending = Some(Stop::Trap {
                    thread: thread as u64,
                });
                return;
            }
            let x = self.threads[thread].x;
            let next = arm::next(pc, &x, &mut |a| self.word(a));
            match next.and_then(|n| n.as_slice().first().copied()) {
                Some(to) => self.threads[thread].pc = to,
                None => {
                    self.pending = Some(Stop::Signal {
                        thread: thread as u64,
                        signal: signal::SEGV,
                    });
                    return;
                }
            }
        }
    }
}

impl Target for Fake {
    fn thread_after(&mut self, prev: Option<u64>) -> Option<u64> {
        let next = prev.map_or(0, |p| p + 1);
        (next < 2).then_some(next)
    }
    fn registers(&mut self, thread: u64, out: &mut Registers) -> Result<(), Fault> {
        *out = *self.threads.get(thread as usize).ok_or(Fault(3))?;
        Ok(())
    }
    fn set_registers(&mut self, thread: u64, registers: &Registers) -> Result<(), Fault> {
        *self.threads.get_mut(thread as usize).ok_or(Fault(3))? = *registers;
        Ok(())
    }
    fn read(&mut self, addr: u64, out: &mut [u8]) -> Result<usize, Fault> {
        for (i, b) in out.iter_mut().enumerate() {
            let at = addr.wrapping_add(i as u64);
            let code = self
                .word(at & !3)
                .map(|w| w.to_le_bytes()[(at % 4) as usize]);
            let stack = at
                .checked_sub(STACK)
                .and_then(|i| self.stack.get(i as usize).copied());
            match code.or(stack) {
                Some(v) => *b = v,
                None if i > 0 => return Ok(i),
                None => return Err(Fault(14)),
            }
        }
        Ok(out.len())
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Fault> {
        let at = addr.checked_sub(STACK).ok_or(Fault(13))? as usize;
        self.stack
            .get_mut(at..at + data.len())
            .ok_or(Fault(14))?
            .copy_from_slice(data);
        Ok(())
    }
    fn insert_breakpoint(&mut self, addr: u64) -> Result<u32, Fault> {
        let original = self.word(addr).ok_or(Fault(14))?;
        self.breakpoints.push(addr);
        Ok(original)
    }
    fn remove_breakpoint(&mut self, addr: u64) -> Result<(), Fault> {
        self.breakpoints.retain(|&a| a != addr);
        Ok(())
    }
    fn resume(&mut self, how: Resume) -> Result<(), Fault> {
        self.run(if how.only { how.thread as usize } else { 0 });
        Ok(())
    }
    fn interrupt(&mut self) -> Result<(), Fault> {
        self.pending = Some(Stop::Interrupted { thread: 0 });
        Ok(())
    }
    fn detach(&mut self) {}
    fn kill(&mut self) -> Result<(), Fault> {
        // The program was joined.
        Err(Fault(1))
    }
    fn region(&mut self, addr: u64) -> Option<Region> {
        [(CODE, true), (STACK, false)]
            .into_iter()
            .find(|&(start, _)| addr < start + 0x1000)
            .map(|(start, exec)| Region {
                start,
                len: 0x1000,
                read: true,
                write: !exec,
                exec,
            })
    }
    fn exec_path(&mut self, out: &mut [u8]) -> usize {
        let name = b"/bin/fake";
        out[..name.len()].copy_from_slice(name);
        name.len()
    }
}
