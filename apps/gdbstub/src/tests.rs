// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The stub over a kernel of two pages of code and their copies.

use crate::line;
use crate::session::{Forward, NotAtEntry, Session, run_to_entry};
use crate::target::Stub;
use crate::{Kernel, PAGE, elf, event};
use abi::{DEBUG_COPIES, DebugEvent, DebugMapping, Error, UPCALL_CONTEXT_SIZE};
use gdbproto::arm::BRK;
use gdbproto::{Registers, Resume, Stop, Target};
use std::collections::BTreeMap;

const CODE: u64 = 0x20_0000;
const SECOND: u64 = CODE + PAGE;

struct Fake {
    /// The pages of the process, by address.
    memory: BTreeMap<u64, Vec<u8>>,
    /// The copy shown at a page: its slot.
    shown: BTreeMap<u64, usize>,
    copies: Vec<[u8; PAGE as usize]>,
    registers: [u8; UPCALL_CONTEXT_SIZE],
    resumed: Vec<(u64, u64)>,
    refuse_patch: bool,
    /// The flags of a read of registers.
    fp: u64,
    /// The event that waits, which a resume clears.
    event: DebugEvent,
    stops: u32,
    /// STOPs that answer WOULD_BLOCK before one succeeds.
    late: u32,
    /// The times the program was ended.
    killed: u32,
    /// The same, for a test that gives the stub away.
    ends: std::rc::Rc<std::cell::Cell<u32>>,
    /// What a resume brings: the next event.
    next: Vec<DebugEvent>,
    /// What waits in the program's pipe.
    pipe: Vec<u8>,
    /// Whether no writer of the pipe is left.
    closed: bool,
    /// A writer that fills the pipe again as fast as it is read.
    flood: bool,
}

fn fake() -> Fake {
    let page = |first: u32| {
        (0..PAGE as u32 / 4)
            .flat_map(|i| (first + i).to_le_bytes())
            .collect::<Vec<u8>>()
    };
    Fake {
        memory: BTreeMap::from([(CODE, page(0x1000)), (SECOND, page(0x2000))]),
        shown: BTreeMap::new(),
        copies: vec![[0; PAGE as usize]; DEBUG_COPIES],
        registers: [0; UPCALL_CONTEXT_SIZE],
        resumed: Vec::new(),
        fp: abi::DEBUG_REGS_FP,
        refuse_patch: false,
        event: DebugEvent::default(),
        stops: 0,
        late: 0,
        killed: 0,
        ends: Default::default(),
        next: Vec::new(),
        pipe: Vec::new(),
        closed: false,
        flood: false,
    }
}

impl Fake {
    /// The word the process runs at `address`.
    fn word(&mut self, address: u64) -> u32 {
        let mut bytes = [0; 4];
        self.read(address, &mut bytes).unwrap();
        u32::from_le_bytes(bytes)
    }

    /// The program unmaps the page and maps its file there again.
    fn remap(&mut self, page: u64) {
        self.shown.remove(&page);
    }
}

impl Kernel for Fake {
    fn output(&mut self, into: &mut [u8]) -> Option<usize> {
        if self.flood {
            into.fill(b'y');
            return Some(into.len());
        }
        let n = into.len().min(self.pipe.len());
        into[..n].copy_from_slice(&self.pipe[..n]);
        self.pipe.drain(..n);
        (n > 0 || !self.closed).then_some(n)
    }

    fn registers(
        &mut self,
        _thread: u64,
        out: &mut [u8; UPCALL_CONTEXT_SIZE],
    ) -> Result<u64, Error> {
        *out = self.registers;
        Ok(self.fp)
    }

    fn set_registers(
        &mut self,
        _thread: u64,
        registers: &[u8; UPCALL_CONTEXT_SIZE],
    ) -> Result<u64, Error> {
        self.registers = *registers;
        Ok(0)
    }

    fn read(&mut self, address: u64, out: &mut [u8]) -> Result<(), Error> {
        let page = address & !(PAGE - 1);
        let at = (address - page) as usize;
        assert!(at + out.len() <= PAGE as usize, "a read inside one page");
        let memory = self.memory.get(&page).ok_or(Error::InvalidArgs)?;
        let bytes: &[u8] = match self.shown.get(&page) {
            Some(&slot) => &self.copies[slot],
            None => memory,
        };
        out.copy_from_slice(&bytes[at..at + out.len()]);
        Ok(())
    }

    fn write(&mut self, address: u64, data: &[u8]) -> Result<(), Error> {
        let page = address & !(PAGE - 1);
        let at = (address - page) as usize;
        let memory = self.memory.get_mut(&page).ok_or(Error::InvalidArgs)?;
        memory[at..at + data.len()].copy_from_slice(data);
        Ok(())
    }

    fn patch(&mut self, page: u64, slot: usize) -> Result<(), Error> {
        if self.refuse_patch {
            return Err(Error::BadState);
        }
        self.shown.insert(page, slot);
        Ok(())
    }

    fn unpatch(&mut self, page: u64) -> Result<(), Error> {
        self.shown.remove(&page).map(drop).ok_or(Error::BadState)
    }

    fn copy(&mut self, slot: usize) -> &mut [u8; PAGE as usize] {
        &mut self.copies[slot]
    }

    fn thread_after(&mut self, after: u64) -> Option<u64> {
        [1, 4].into_iter().find(|&t| t > after)
    }

    fn mapping(&mut self, address: u64) -> Option<DebugMapping> {
        (address < CODE + PAGE).then_some(DebugMapping {
            start: CODE,
            pages: 1,
            access: abi::Access::ReadExec as u64,
            kind: abi::DEBUG_MEMORY,
        })
    }

    fn resume(&mut self, thread: u64, flags: u64) -> Result<(), Error> {
        self.resumed.push((thread, flags));
        self.event = self.next.pop().unwrap_or_default();
        Ok(())
    }

    fn kill(&mut self) -> Result<(), Error> {
        self.killed += 1;
        self.ends.set(self.killed);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), Error> {
        if self.late > 0 {
            self.late -= 1;
            return Err(Error::WouldBlock);
        }
        self.stops += 1;
        Ok(())
    }

    fn event(&mut self) -> Result<DebugEvent, Error> {
        Ok(self.event)
    }
}

fn stub() -> Stub<Fake> {
    Stub::new(fake(), b"/bin/looper")
}

#[test]
fn a_breakpoint_runs_a_brk_and_leaves_the_process_s_page_alone() {
    let mut s = stub();
    assert_eq!(s.insert_breakpoint(CODE + 8), Ok(0x1002));
    assert_eq!(s.kernel.word(CODE + 8), BRK);
    assert_eq!(s.kernel.word(CODE + 12), 0x1003);
    assert_eq!(s.kernel.memory[&CODE][8..12], 0x1002u32.to_le_bytes());
    assert_eq!(s.remove_breakpoint(CODE + 8), Ok(()));
    assert_eq!(s.kernel.word(CODE + 8), 0x1002);
    assert!(s.kernel.shown.is_empty());
}

#[test]
fn two_breakpoints_of_one_page_share_a_copy_and_the_last_gives_it_back() {
    let mut s = stub();
    s.insert_breakpoint(CODE).unwrap();
    assert_eq!(s.insert_breakpoint(CODE + 4), Ok(0x1001));
    s.insert_breakpoint(SECOND).unwrap();
    assert_eq!(s.kernel.shown.len(), 2);
    s.remove_breakpoint(CODE).unwrap();
    assert_eq!(s.kernel.word(CODE), 0x1000);
    assert_eq!(s.kernel.word(CODE + 4), BRK);
    s.remove_breakpoint(CODE + 4).unwrap();
    assert_eq!(s.kernel.shown.keys().copied().collect::<Vec<_>>(), [SECOND]);
}

#[test]
fn a_copy_the_program_took_away_is_made_anew() {
    let mut s = stub();
    s.insert_breakpoint(CODE).unwrap();
    s.kernel.remap(CODE);
    // The word of the page as it is now, and no stale BRK beside it.
    assert_eq!(s.insert_breakpoint(CODE + 4), Ok(0x1001));
    assert_eq!(s.kernel.word(CODE), 0x1000);
    assert_eq!(s.kernel.word(CODE + 4), BRK);
    s.kernel.remap(CODE);
    assert_eq!(s.remove_breakpoint(CODE + 4), Ok(()));
    assert_eq!(s.kernel.word(CODE + 4), 0x1001);
}

#[test]
fn a_refused_patch_changes_nothing() {
    let mut s = stub();
    s.kernel.refuse_patch = true;
    assert!(s.insert_breakpoint(CODE).is_err());
    s.kernel.refuse_patch = false;
    s.insert_breakpoint(CODE).unwrap();
    s.kernel.refuse_patch = true;
    assert!(s.insert_breakpoint(CODE + 4).is_err());
    assert_eq!(s.kernel.copies[0][4..8], 0x1001u32.to_le_bytes());
}

#[test]
fn the_slots_of_the_copy_object_run_out() {
    let mut s = stub();
    for i in 0..=DEBUG_COPIES as u64 {
        s.kernel
            .memory
            .insert(CODE + i * PAGE, vec![0; PAGE as usize]);
    }
    for i in 0..DEBUG_COPIES as u64 {
        s.insert_breakpoint(CODE + i * PAGE).unwrap();
    }
    assert!(
        s.insert_breakpoint(CODE + DEBUG_COPIES as u64 * PAGE)
            .is_err()
    );
}

#[test]
fn registers_go_out_and_come_back_with_the_thread_pointers_kept() {
    let mut s = stub();
    for (i, byte) in s.kernel.registers.iter_mut().enumerate() {
        *byte = (i % 251) as u8;
    }
    let raw = s.kernel.registers;
    let mut r = Registers::default();
    s.registers(1, &mut r).unwrap();
    s.set_registers(1, &r).unwrap();
    // FPCR and FPSR are 32 bits wide for the debugger.
    assert_eq!(s.kernel.registers[..800], raw[..800]);
    r.pc = 0x1234;
    r.x[30] = 7;
    r.v[31] = 9;
    s.set_registers(1, &r).unwrap();
    let mut back = Registers::default();
    s.registers(1, &mut back).unwrap();
    assert_eq!(back, r);
    assert_eq!(s.kernel.registers[272..288], raw[272..288]);
}

#[test]
fn resume_names_a_thread_for_a_flag_alone() {
    let mut s = stub();
    let how = |thread, only, pass| Resume { thread, only, pass };
    s.resume(how(3, false, false)).unwrap();
    s.resume(how(3, true, false)).unwrap();
    s.resume(how(4, false, true)).unwrap();
    assert_eq!(
        s.kernel.resumed,
        [(0, 0), (3, abi::DEBUG_ONLY), (4, abi::DEBUG_PASS)]
    );
}

#[test]
fn threads_are_listed_by_number() {
    let mut s = stub();
    assert_eq!(s.thread_after(None), Some(1));
    assert_eq!(s.thread_after(Some(1)), Some(4));
    assert_eq!(s.thread_after(Some(4)), None);
}

#[test]
fn the_events_of_the_kernel_become_stops() {
    let event = |kind, thread, syndrome| DebugEvent {
        kind,
        thread,
        syndrome,
        ..DebugEvent::default()
    };
    let stop = |kind, thread, syndrome| event::stop_of(&event(kind, thread, syndrome));
    use abi::{
        DEBUG_EVENT_ENDED as ENDED, DEBUG_EVENT_FAULT as FAULT, DEBUG_EVENT_NONE as NONE,
        DEBUG_EVENT_PROCESS_EXIT as EXIT, DEBUG_EVENT_THREAD_EXIT as GONE,
    };
    assert_eq!(stop(NONE, 0, 0), None);
    assert_eq!(stop(FAULT, 2, 0x3C << 26), Some(Stop::Trap { thread: 2 }));
    assert_eq!(
        stop(FAULT, 2, 0x24 << 26 | 7),
        Some(Stop::Signal {
            thread: 2,
            signal: 11
        })
    );
    assert_eq!(stop(GONE, 3, 0), Some(Stop::ThreadEnded { thread: 3 }));
    assert_eq!(
        stop(EXIT, 1, 0x106),
        Some(Stop::Exiting {
            thread: 1,
            code: 0x106
        })
    );
    // ENDED holds the words of the state: exited, killed, fault.
    assert_eq!(stop(ENDED, 1, 3), Some(Stop::Exited { code: 3 }));
    assert_eq!(
        stop(ENDED, 1, 0x100 | 11 | 0x80),
        Some(Stop::Killed { signal: 11 })
    );
    assert_eq!(
        stop(ENDED, 1, 0x100 | 10),
        Some(Stop::Killed { signal: 30 })
    );
    assert_eq!(stop(ENDED, 2, 0), Some(Stop::Killed { signal: 9 }));
    assert_eq!(
        stop(ENDED, 3, 0x24 << 26),
        Some(Stop::Killed { signal: 11 })
    );
}

/// `payload` as a packet.
fn packet(payload: &str) -> Vec<u8> {
    let sum = payload.bytes().fold(0u8, u8::wrapping_add);
    format!("${payload}#{sum:02x}").into_bytes()
}

fn say(session: &mut Session<Fake>, bytes: &[u8]) -> String {
    let mut out = Vec::new();
    session.input(bytes, &mut |part| out.extend_from_slice(part));
    String::from_utf8(out).unwrap()
}

fn notice(session: &mut Session<Fake>) -> String {
    let mut out = Vec::new();
    session.notified(&mut |part| out.extend_from_slice(part));
    String::from_utf8(out).unwrap()
}

#[test]
fn an_attach_stops_the_process_and_a_late_stop_is_asked_again() {
    let mut kernel = fake();
    kernel.late = 2;
    let mut session = Session::attach(Stub::new(kernel, b"/bin/looper")).unwrap();
    assert_eq!(session.stub.kernel.stops, 1);
    assert!(say(&mut session, &packet("?")).contains("thread:2;"));
}

#[test]
fn a_breakpoint_that_is_hit_is_told_once() {
    let mut session = Session::attach(stub()).unwrap();
    let z = packet(&format!("Z0,{:x},4", CODE + 8));
    assert!(say(&mut session, &z).contains("$OK#"));
    say(&mut session, &packet("vCont;c"));
    assert_eq!(session.stub.kernel.resumed, [(0, 0)]);
    // A notice with no event says nothing.
    assert_eq!(notice(&mut session), "");
    session.stub.kernel.event = DebugEvent {
        kind: abi::DEBUG_EVENT_FAULT,
        thread: 1,
        syndrome: 0x3C << 26,
        ..DebugEvent::default()
    };
    assert!(notice(&mut session).starts_with("$T05"));
    assert_eq!(notice(&mut session), "");
}

#[test]
fn the_end_of_a_program_that_stands_answers_the_next_resume() {
    let mut session = Session::attach(stub()).unwrap();
    session.stub.kernel.event = DebugEvent {
        kind: abi::DEBUG_EVENT_ENDED,
        // Ended by a signal: state 1, the code 0x100 | SIGKILL.
        thread: 1,
        syndrome: 0x100 | 9,
        ..DebugEvent::default()
    };
    assert_eq!(notice(&mut session), "");
    assert!(say(&mut session, &packet("vCont;c")).contains("$X09#"));
    assert!(session.done());
}

#[test]
fn registers_the_kernel_does_not_have_are_marked_unknown() {
    let mut kernel = fake();
    kernel.fp = 0;
    let mut s = Stub::new(kernel, b"/bin/looper");
    let mut r = Registers::default();
    s.registers(1, &mut r).unwrap();
    assert!(r.no_fp);
    s.kernel.fp = abi::DEBUG_REGS_FP;
    s.registers(1, &mut r).unwrap();
    assert!(!r.no_fp);
}

#[test]
fn a_program_that_does_not_stop_is_told_and_asked_again_by_the_next_interrupt() {
    let mut session = Session::attach(stub()).unwrap();
    say(&mut session, &packet("vCont;c"));
    session.stub.kernel.late = crate::session::STOP_TRIES;
    let told = say(&mut session, &[3]);
    // An `O` packet with the text in hexadecimal, and no stop reply.
    // "gdbstub:"
    assert!(told.starts_with("$O676462737475623a"), "{told}");
    assert!(!told.contains("$T"), "{told}");
    assert!(say(&mut session, &[3]).starts_with("$T02"));
}

#[test]
fn an_attach_gives_up_after_its_tries() {
    let mut kernel = fake();
    kernel.late = crate::session::STOP_TRIES;
    let attached = Session::attach(Stub::new(kernel, b"/bin/looper"));
    assert!(matches!(attached, Err(abi::Error::WouldBlock)));
}

#[test]
fn an_interrupt_stops_a_running_process() {
    let mut session = Session::attach(stub()).unwrap();
    say(&mut session, &packet("vCont;c"));
    assert!(say(&mut session, &[3]).starts_with("$T02"));
    assert_eq!(session.stub.kernel.stops, 2);
}

#[test]
fn a_detach_takes_the_breakpoints_out() {
    let mut session = Session::attach(stub()).unwrap();
    say(&mut session, &packet(&format!("Z0,{CODE:x},4")));
    assert!(say(&mut session, &packet("D")).contains("$OK#"));
    assert!(session.done() && session.stub.detached);
    assert!(session.stub.kernel.shown.is_empty());
}

#[test]
fn a_lost_line_leaves_the_program_running_with_no_breakpoint() {
    let mut session = Session::attach(stub()).unwrap();
    say(&mut session, &packet(&format!("Z0,{CODE:x},4")));
    session.hang_up();
    assert!(session.done() && session.stub.kernel.shown.is_empty());
}

/// Runs the input thread over `reads` and gives the pieces handed over.
fn pumped(reads: &[Result<&[u8], i32>], taken: usize) -> Vec<Vec<u8>> {
    let mut reads = reads.iter();
    let mut handed = Vec::new();
    line::pump(
        |piece| {
            let next = reads.next().expect("a read after the end of the line");
            next.map(|bytes| {
                piece[..bytes.len()].copy_from_slice(bytes);
                bytes.len()
            })
        },
        |piece| {
            handed.push(piece.to_vec());
            if handed.len() < taken {
                Ok(())
            } else {
                Err(32)
            }
        },
    )
    .ok();
    handed
}

#[test]
fn a_hand_over_that_a_signal_broke_off_is_made_again() {
    let mut reads = [Ok::<&[u8], i32>(b"a"), Ok(b"b"), Ok(b"")].into_iter();
    let mut broken = 2;
    let mut handed = Vec::new();
    let done = line::pump(
        |piece| {
            let next = reads.next().expect("a read after the end of the line");
            next.map(|bytes| {
                piece[..bytes.len()].copy_from_slice(bytes);
                bytes.len()
            })
        },
        |piece| {
            if broken > 0 {
                broken -= 1;
                return Err(line::EINTR);
            }
            handed.push(piece.to_vec());
            Ok(())
        },
    );
    assert_eq!(done, Ok(()));
    assert_eq!(handed, [b"a".to_vec(), b"b".to_vec(), Vec::new()]);
}

#[test]
fn the_input_thread_hands_each_piece_over_and_then_the_end() {
    assert_eq!(
        pumped(&[Ok(b"ab"), Err(4), Ok(b"c"), Ok(b"")], 9),
        [b"ab".to_vec(), b"c".to_vec(), Vec::new()]
    );
}

#[test]
fn a_broken_line_is_its_end() {
    assert_eq!(pumped(&[Err(5)], 9), [Vec::<u8>::new()]);
}

#[test]
fn the_input_thread_ends_when_nobody_takes_its_pieces() {
    assert_eq!(pumped(&[Ok(b"a"), Ok(b"b")], 1), [b"a".to_vec()]);
}

#[test]
fn a_write_in_parts_goes_on_and_a_refused_one_ends() {
    let mut out = Vec::new();
    let mut calls = 0;
    assert!(line::write_all(
        |bytes| {
            calls += 1;
            if calls == 2 {
                return Err(4);
            }
            let n = bytes.len().min(2);
            out.extend_from_slice(&bytes[..n]);
            Ok(n)
        },
        b"hello"
    ));
    assert_eq!(out, b"hello");
    assert!(!line::write_all(|_| Err(32), b"x"));
    assert!(!line::write_all(|_| Ok(0), b"x"));
}

#[test]
fn the_end_of_the_line_leaves_the_program_running_with_no_breakpoint() {
    let mut session = Session::attach(stub()).unwrap();
    session.piece(&packet(&format!("Z0,{CODE:x},4")), &mut |_| {});
    session.piece(&[], &mut |_| {});
    assert!(session.done() && session.stub.kernel.shown.is_empty());
}

/// A stub of a program it started, with `event` as what its run brings, and
/// the program counter at `pc`.
fn started(event: u64, pc: u64) -> Stub<Fake> {
    let mut s = stub();
    s.started = true;
    s.kernel.next.push(DebugEvent {
        kind: event,
        thread: 1,
        syndrome: 0x3C << 26,
        ..DebugEvent::default()
    });
    s.kernel.registers[256..264].copy_from_slice(&pc.to_le_bytes());
    s
}

#[test]
fn a_started_program_runs_to_its_entry_and_the_breakpoint_comes_out() {
    let mut s = started(abi::DEBUG_EVENT_FAULT, CODE + 8);
    let mut released = false;
    assert_eq!(
        run_to_entry(&mut s, CODE + 8, || released = true, || true),
        Ok(())
    );
    assert!(released);
    assert_eq!(s.kernel.killed, 0);
    assert_eq!(s.kernel.word(CODE + 8), 0x1002);
    assert_eq!(s.kernel.resumed, [(0, 0)]);
    assert!(!s.resumed, "the debugger has not let it run");
}

#[test]
fn a_program_that_does_not_get_to_its_entry_says_why() {
    for (event, pc, wait, why) in [
        (abi::DEBUG_EVENT_FAULT, CODE + 12, true, NotAtEntry::Faulted),
        (abi::DEBUG_EVENT_PROCESS_EXIT, 0, true, NotAtEntry::Ended),
        (abi::DEBUG_EVENT_ENDED, 0, true, NotAtEntry::Ended),
        (abi::DEBUG_EVENT_NONE, 0, false, NotAtEntry::Late),
    ] {
        let mut s = started(event, pc);
        assert_eq!(run_to_entry(&mut s, CODE + 8, || (), || wait), Err(why));
        assert_eq!(s.kernel.killed, 1, "{why:?}");
    }
}

#[test]
fn a_lost_line_ends_a_started_program_that_never_ran() {
    for (begun, resumed, killed) in [(true, false, 1), (true, true, 0), (false, false, 0)] {
        let mut s = stub();
        s.started = begun;
        let mut session = Session::attach(s).unwrap();
        if resumed {
            session.input(b"$c#63", &mut |_| {});
        }
        session.hang_up();
        session.hang_up();
        assert_eq!(session.stub.kernel.killed, killed);
        assert_eq!(session.stub.attached(), !begun);
    }
}

#[test]
fn the_debugger_ends_only_a_program_the_stub_started() {
    let mut s = stub();
    assert!(s.kill().is_err());
    s.started = true;
    assert!(s.kill().is_ok());
    assert_eq!(s.kernel.killed, 1);
}

#[test]
fn the_entry_comes_from_a_program_of_a_fixed_address() {
    let mut header = [0u8; elf::HEADER];
    header[..6].copy_from_slice(b"\x7fELF\x02\x01");
    header[16] = 2;
    header[18] = 183;
    header[24..32].copy_from_slice(&0x21_0040u64.to_le_bytes());
    assert_eq!(elf::entry(&header), Ok(0x21_0040));
    header[16] = 3;
    assert!(elf::entry(&header).is_err());
    assert!(elf::entry(&header[..20]).is_err());
    assert!(elf::entry(b"#!/bin/sh\n").is_err_and(|why| why.starts_with("a script")));
}

#[test]
fn a_program_that_cannot_be_attached_is_ended_if_the_stub_started_it() {
    for (started, killed) in [(true, 1), (false, 0)] {
        let mut kernel = fake();
        kernel.late = 100;
        let mut s = Stub::new(kernel, b"/bin/looper");
        s.started = started;
        // The session takes the stub: the count is read through the kernel's
        // own handle.
        let count = s.kernel.ends.clone();
        assert!(Session::attach(s).is_err());
        assert_eq!(count.get(), killed);
    }
}

/// The payloads of the packets of `told`, in order.
fn payloads(told: &str) -> Vec<String> {
    told.split('$')
        .skip(1)
        .filter_map(|p| p.split_once('#').map(|(payload, _)| payload.to_owned()))
        .collect()
}

/// The bytes the `O` packets of `payloads` carry.
fn carried(payloads: &[String]) -> Vec<u8> {
    payloads
        .iter()
        .filter(|p| p.starts_with('O') && *p != "OK")
        .flat_map(|p| {
            let hex = &p[1..];
            assert!(hex.len() % 2 == 0 && p.len() <= gdbproto::PACKET_MAX, "{p}");
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// A program the stub started, which the debugger has let run.
fn running() -> Session<Fake> {
    let mut stub = stub();
    stub.started = true;
    let mut session = Session::attach(stub).unwrap();
    say(&mut session, &packet("vCont;c"));
    session
}

/// The event that ends the program with `code`.
fn ends(session: &mut Session<Fake>, code: u64) {
    session.stub.kernel.event = DebugEvent {
        kind: abi::DEBUG_EVENT_ENDED,
        thread: 1,
        syndrome: code,
        ..DebugEvent::default()
    };
}

#[test]
fn the_output_goes_before_the_end() {
    let mut session = running();
    session.stub.kernel.pipe = b"last words\n".to_vec();
    ends(&mut session, 0);
    let told = payloads(&notice(&mut session));
    assert_eq!(told.last().unwrap(), "W00", "{told:?}");
    assert_eq!(carried(&told), b"last words\n");
    assert_eq!(told.len(), 2, "{told:?}");
}

#[test]
fn the_output_goes_before_a_stop_and_a_kill() {
    for (kind, syndrome, reply) in [
        (abi::DEBUG_EVENT_FAULT, 0x3Cu64 << 26, "T05"),
        (abi::DEBUG_EVENT_ENDED, 0x109, "X09"),
    ] {
        let mut session = running();
        session.stub.kernel.pipe = b"panic\n".to_vec();
        session.stub.kernel.event = DebugEvent {
            kind,
            thread: if kind == abi::DEBUG_EVENT_ENDED { 1 } else { 4 },
            syndrome,
            ..DebugEvent::default()
        };
        let told = payloads(&notice(&mut session));
        assert_eq!(carried(&told[..told.len() - 1]), b"panic\n", "{told:?}");
        assert!(told.last().unwrap().starts_with(reply), "{told:?}");
    }
}

#[test]
fn the_output_of_a_program_that_stands_waits_for_the_resume() {
    let mut stub = stub();
    stub.started = true;
    let mut session = Session::attach(stub).unwrap();
    session.stub.kernel.pipe = b"held".to_vec();
    let mut told = Vec::new();
    let forward = session.forward(&mut |bytes| told.extend_from_slice(bytes));
    assert_eq!(forward, Forward::Held);
    assert!(told.is_empty() && session.stub.kernel.pipe == b"held");
    say(&mut session, &packet("vCont;c"));
    let forward = session.forward(&mut |bytes| told.extend_from_slice(bytes));
    assert_eq!(forward, Forward::Sent);
    let told = payloads(core::str::from_utf8(&told).unwrap());
    assert_eq!(carried(&told), b"held");
    session.stub.kernel.closed = true;
    assert_eq!(session.forward(&mut |_| {}), Forward::Over);
}

#[test]
fn a_program_that_ended_while_it_stood_is_heard_at_the_resume() {
    let mut stub = stub();
    stub.started = true;
    let mut session = Session::attach(stub).unwrap();
    session.stub.kernel.pipe = b"before the kill".to_vec();
    ends(&mut session, 0x109);
    assert_eq!(notice(&mut session), "");
    let told = payloads(&say(&mut session, &packet("vCont;c")));
    assert_eq!(carried(&told), b"before the kill", "{told:?}");
    assert!(told.last().unwrap().starts_with("X09"), "{told:?}");
}

#[test]
fn a_writer_that_goes_on_does_not_hold_the_reply_back() {
    let mut session = running();
    session.stub.kernel.flood = true;
    ends(&mut session, 0);
    let told = payloads(&notice(&mut session));
    assert_eq!(told.last().unwrap(), "W00");
    assert_eq!(carried(&told).len(), gdbproto::DRAIN_MAX);
}

#[test]
fn long_output_with_zero_bytes_is_split_and_whole() {
    // Past one packet, with zero bytes and no line end.
    let wrote: Vec<u8> = (0..gdbproto::DRAIN_MAX).map(|i| (i % 7) as u8).collect();
    let mut session = running();
    session.stub.kernel.pipe = wrote.clone();
    let mut told = Vec::new();
    // One packet for each piece: an interrupt is read between two.
    let forward = session.forward(&mut |bytes| told.extend_from_slice(bytes));
    assert_eq!(forward, Forward::Sent);
    let first = payloads(core::str::from_utf8(&told).unwrap());
    assert_eq!(first.len(), 1);
    assert_eq!(carried(&first).len(), gdbproto::OUTPUT_PIECE);
    let stop = payloads(&say(&mut session, &[3]));
    assert!(stop.last().unwrap().starts_with("T02"), "{stop:?}");
    let mut all = carried(&first);
    all.extend(carried(&stop));
    assert_eq!(all, wrote);
}

#[test]
fn a_detach_leaves_the_output_to_the_stub() {
    let mut session = running();
    assert!(!session.leaves_output());
    say(&mut session, &[3]);
    say(&mut session, &packet("D"));
    assert!(session.leaves_output());
    let mut ended = running();
    ends(&mut ended, 0);
    notice(&mut ended);
    ended.hang_up();
    assert!(!ended.leaves_output());
}
