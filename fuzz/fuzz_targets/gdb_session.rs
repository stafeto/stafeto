// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A debugging session as `lib/gdbproto` serves it: bytes from the debugger,
//! stops of the process and a target of a few threads, all chosen by the input.
//!
//! The input is lines. The first one is the code at `0x1000`. After it, `c`
//! and a body is a packet with its frame and checksum made here, `r` and bytes
//! go in as they are, `s` and three bytes are a stop of the process, and `h`
//! is the loss of the line.
//!
//! Besides a panic, the run fails when the server sends anything but `+`, `-`
//! and whole packets, when it asks the target for memory across a page or more
//! than a chunk, when it puts a breakpoint twice or takes away one it has not
//! put, or when it speaks after the session is over.

#![no_main]

use gdbproto::packet::{Framer, Input};
use gdbproto::{
    CHUNK_MAX, Fault, PACKET_MAX, PAGE, Region, Registers, Resume, Server, Stop, Target, arm,
};
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeSet;

const CODE: u64 = 0x1000;

struct Fake {
    code: Vec<u8>,
    threads: BTreeSet<u64>,
    registers: Registers,
    breakpoints: BTreeSet<u64>,
}

impl Fake {
    fn within_a_page(addr: u64, len: usize) {
        assert!(len <= CHUNK_MAX);
        if len > 0 {
            assert_eq!(addr / PAGE, addr.wrapping_add(len as u64 - 1) / PAGE);
        }
    }
}

impl Target for Fake {
    fn thread_after(&mut self, prev: Option<u64>) -> Option<u64> {
        let from = prev.map_or(Some(0), |p| p.checked_add(1))?;
        self.threads.range(from..).next().copied()
    }
    fn registers(&mut self, thread: u64, out: &mut Registers) -> Result<(), Fault> {
        if !self.threads.contains(&thread) {
            return Err(Fault(3));
        }
        *out = self.registers;
        Ok(())
    }
    fn set_registers(&mut self, _thread: u64, registers: &Registers) -> Result<(), Fault> {
        self.registers = *registers;
        Ok(())
    }
    fn read(&mut self, addr: u64, out: &mut [u8]) -> Result<usize, Fault> {
        Self::within_a_page(addr, out.len());
        let at = addr.checked_sub(CODE).ok_or(Fault(14))? as usize;
        let part = self.code.get(at..).ok_or(Fault(14))?;
        let n = out.len().min(part.len());
        out[..n].copy_from_slice(&part[..n]);
        for (i, byte) in out[..n].iter_mut().enumerate() {
            let at = addr.wrapping_add(i as u64);
            if self.breakpoints.contains(&(at & !3)) {
                *byte = arm::BRK.to_le_bytes()[(at % 4) as usize];
            }
        }
        Ok(n)
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Fault> {
        Self::within_a_page(addr, data.len());
        if addr % 3 == 0 {
            Err(Fault(13))
        } else {
            Ok(())
        }
    }
    fn insert_breakpoint(&mut self, addr: u64) -> Result<u32, Fault> {
        if addr < CODE || addr >= CODE + 0x1000 {
            return Err(Fault(14));
        }
        assert!(self.breakpoints.insert(addr), "a breakpoint put twice");
        Ok(0xD503201F)
    }
    fn remove_breakpoint(&mut self, addr: u64) -> Result<(), Fault> {
        assert!(self.breakpoints.contains(&addr), "a breakpoint never put");
        // Some breakpoints stay while thread 1 is gone.
        if addr & 0x10 != 0 && !self.threads.contains(&1) {
            return Err(Fault(16));
        }
        self.breakpoints.remove(&addr);
        Ok(())
    }
    fn resume(&mut self, how: Resume) -> Result<(), Fault> {
        if how.thread == 7 {
            Err(Fault(16))
        } else {
            Ok(())
        }
    }
    fn interrupt(&mut self) -> Result<(), Fault> {
        Ok(())
    }
    fn detach(&mut self) {}
    fn kill(&mut self) -> Result<(), Fault> {
        if self.threads.contains(&2) {
            Err(Fault(1))
        } else {
            Ok(())
        }
    }
    fn region(&mut self, addr: u64) -> Option<Region> {
        (addr < CODE + 0x1000).then_some(Region {
            start: CODE,
            len: 0x1000,
            read: true,
            write: false,
            exec: true,
        })
    }
    fn exec_path(&mut self, out: &mut [u8]) -> usize {
        let n = self.code.len().min(out.len());
        out[..n].copy_from_slice(&self.code[..n]);
        n
    }
    fn svc_next(&mut self, thread: u64) -> Option<u64> {
        (thread & 1 == 1).then_some(self.registers.x[0])
    }
}

/// The replies of one call: acknowledgements and whole packets.
fn check(out: &[Vec<u8>]) {
    for piece in out {
        if piece.as_slice() == b"+" || piece.as_slice() == b"-" {
            continue;
        }
        assert!(piece.len() <= PACKET_MAX + 4);
        let mut framer = Box::new(Framer::<PACKET_MAX>::new());
        let mut taken = 0;
        for &byte in piece {
            match framer.feed(byte) {
                Input::Packet => taken += 1,
                Input::None => {}
                other => panic!("a reply that reads as {other:?}"),
            }
        }
        assert_eq!(taken, 1, "{piece:?}");
    }
}

/// `body` in a frame, its bytes that mean something escaped.
fn frame(body: &[u8]) -> Vec<u8> {
    let mut wire = Vec::new();
    for &b in body {
        if matches!(b, b'#' | b'$' | b'}') {
            wire.extend_from_slice(&[b'}', b ^ 0x20]);
        } else {
            wire.push(b);
        }
    }
    let sum = wire.iter().fold(0u8, |s, &b| s.wrapping_add(b));
    let mut packet = vec![b'$'];
    packet.extend(wire);
    packet.extend_from_slice(format!("#{sum:02x}").as_bytes());
    packet
}

fuzz_target!(|data: &[u8]| {
    let mut lines = data.split(|&b| b == b'\n');
    let code = lines.next().unwrap_or_default();
    let mut target = Fake {
        code: code.iter().copied().take(4096).collect(),
        threads: [0, 1, 2].into(),
        registers: Registers {
            pc: CODE,
            ..Default::default()
        },
        breakpoints: BTreeSet::new(),
    };
    let mut server = Box::new(Server::new(Stop::Interrupted { thread: 0 }));
    for line in lines.take(256) {
        let Some((&tag, rest)) = line.split_first() else {
            continue;
        };
        let over = server.done();
        let mut out = Vec::new();
        let mut link = |b: &[u8]| out.push(b.to_vec());
        match tag {
            b'c' => server.input(&frame(rest), &mut target, &mut link),
            b'r' => server.input(rest, &mut target, &mut link),
            b'h' => server.hang_up(&mut target),
            _ => {
                let [kind, thread, value] = *rest else {
                    continue;
                };
                // The third byte also moves the program counter.
                target.registers.pc = CODE + 4 * u64::from(value % 32);
                let thread = u64::from(thread % 9);
                let stop = match kind % 8 {
                    0 => Stop::Trap { thread },
                    1 => Stop::Signal {
                        thread,
                        signal: value,
                    },
                    2 => Stop::Interrupted { thread },
                    3 => {
                        target.threads.remove(&thread);
                        Stop::ThreadEnded { thread }
                    }
                    4 => Stop::Exiting {
                        thread,
                        code: u32::from(value) | u32::from(kind & 8) << 5,
                    },
                    5 => Stop::Exited { code: value },
                    6 => Stop::Killed { signal: value },
                    _ => {
                        target.threads.insert(thread);
                        Stop::Trap { thread }
                    }
                };
                server.stopped(stop, &mut target, &mut link);
            }
        }
        assert!(!over || out.is_empty(), "the server spoke after the end");
        check(&out);
    }
});
