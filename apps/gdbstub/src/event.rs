// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The words of the kernel in the terms of the protocol: the event of a
//! session, a mapping, and the registers of a thread.

use abi::{DebugEvent, DebugMapping, UPCALL_CONTEXT_SIZE};
use gdbproto::{Region, Registers, Stop, signal};

/// The exception class of a `BRK` from EL0 (`ESR_ELx`).
const CLASS_BRK: u64 = 0x3C;
/// SIGKILL, in the protocol's numbers as in the system's.
const KILLED: u8 = 9;

/// The stop an event of the kernel says, or None for no event.
pub fn stop_of(event: &DebugEvent) -> Option<Stop> {
    let thread = event.thread;
    Some(match event.kind {
        abi::DEBUG_EVENT_FAULT if event.syndrome >> 26 & 0x3F == CLASS_BRK => Stop::Trap { thread },
        abi::DEBUG_EVENT_FAULT => Stop::Signal {
            thread,
            signal: signal::of_fault(event.syndrome),
        },
        abi::DEBUG_EVENT_THREAD_EXIT => Stop::ThreadEnded { thread },
        abi::DEBUG_EVENT_PROCESS_EXIT => Stop::Exiting {
            thread,
            code: event.syndrome as u32,
        },
        abi::DEBUG_EVENT_ENDED => end_of([event.thread, event.syndrome]),
        _ => return None,
    })
}

/// How the process ended, from the first two words of its state
/// (`abi::ProcessState`). The POSIX layer ends a process by a signal with the
/// code `0x100 | signal`, and bit 7 of the signal says that a core was taken.
fn end_of([state, value]: [u64; 2]) -> Stop {
    match state {
        1 if value & 0x100 != 0 => Stop::Killed {
            signal: signal::of_system(value as u8 & 0x7F),
        },
        1 => Stop::Exited { code: value as u8 },
        3 => Stop::Killed {
            signal: signal::of_fault(value),
        },
        _ => Stop::Killed { signal: KILLED },
    }
}

/// A mapping as the protocol lists it.
pub fn region_of(mapping: &DebugMapping) -> Region {
    let access = abi::Access::from_raw(mapping.access);
    Region {
        start: mapping.start,
        len: mapping.pages.saturating_mul(crate::PAGE),
        read: !matches!(access, None | Some(abi::Access::None)),
        write: access == Some(abi::Access::ReadWrite),
        exec: access == Some(abi::Access::ReadExec),
    }
}

// The layout of the upcall context: x0-x30, SP, PC, PSTATE, TPIDR_EL0,
// TPIDRRO_EL0, v0-v31, FPCR, FPSR.
const SP: usize = 248;
const PC: usize = 256;
const PSTATE: usize = 264;
const V: usize = 288;
const FPCR: usize = 800;
const FPSR: usize = 808;
const _: () = assert!(FPSR + 8 == UPCALL_CONTEXT_SIZE);

fn get(raw: &[u8; UPCALL_CONTEXT_SIZE], at: usize) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&raw[at..at + 8]);
    u64::from_le_bytes(bytes)
}

fn put(raw: &mut [u8; UPCALL_CONTEXT_SIZE], at: usize, value: u64) {
    raw[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

pub fn read_registers(raw: &[u8; UPCALL_CONTEXT_SIZE], out: &mut Registers) {
    for (i, x) in out.x.iter_mut().enumerate() {
        *x = get(raw, i * 8);
    }
    out.sp = get(raw, SP);
    out.pc = get(raw, PC);
    out.cpsr = get(raw, PSTATE) as u32;
    for (i, v) in out.v.iter_mut().enumerate() {
        let at = V + i * 16;
        *v = u128::from(get(raw, at)) | u128::from(get(raw, at + 8)) << 64;
    }
    out.fpcr = get(raw, FPCR) as u32;
    out.fpsr = get(raw, FPSR) as u32;
}

/// Writes `registers` over `raw`, which keeps the thread pointers and the
/// upper half of PSTATE.
pub fn write_registers(registers: &Registers, raw: &mut [u8; UPCALL_CONTEXT_SIZE]) {
    for (i, &x) in registers.x.iter().enumerate() {
        put(raw, i * 8, x);
    }
    put(raw, SP, registers.sp);
    put(raw, PC, registers.pc);
    let high = get(raw, PSTATE) & !0xFFFF_FFFF;
    put(raw, PSTATE, high | u64::from(registers.cpsr));
    for (i, &v) in registers.v.iter().enumerate() {
        let at = V + i * 16;
        put(raw, at, v as u64);
        put(raw, at + 8, (v >> 64) as u64);
    }
    put(raw, FPCR, registers.fpcr.into());
    put(raw, FPSR, registers.fpsr.into());
}
