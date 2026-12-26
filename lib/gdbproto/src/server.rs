// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The server: all-stop. While the process runs the only thing taken from the
//! debugger is the interrupt byte; a command that lets the process go is
//! answered by the next stop.
//!
//! A step is made of breakpoints. The thread runs alone to the addresses its
//! instruction can reach. A thread that stays inside a short loop for
//! [`LOOP_STEPS`] steps waits for another thread, so the others run too from
//! then on, when the debugger's command lets them. A step over a supervisor
//! call lets them run at once, since the call may wait for one of them. A
//! thread that runs into a temporary breakpoint of another one's step is taken
//! over it by the server.

use crate::packet::{Framer, Input, digit};
use crate::reply::Reply;
use crate::target::{CHUNK_MAX, Fault, PAGE, Registers, Resume, Stop, Target};
use crate::xfer::{Window, target_description};
use crate::{BREAKPOINTS_MAX, DRAIN_MAX, OUTPUT_PIECE, PACKET_MAX, arm, signal};

/// The steps inside one short loop after which the other threads run.
const LOOP_STEPS: u32 = 16;
/// The span of addresses that counts as one short loop.
const LOOP_SPAN: u64 = 64;

/// The slots of the table that only the breakpoints of steps may take: one for
/// each address of the step named by the debugger and of the step that takes
/// another thread over it.
const STEP_SLOTS: usize = 2 * arm::NEXT_MAX;

/// The request is not one the server can act on.
const BAD: Fault = Fault(1);
/// The table of breakpoints is full.
const FULL: Fault = Fault(28);

const USER: u8 = 1;
/// A breakpoint of the step of the thread the debugger named.
const STEP: u8 = 2;
/// A breakpoint of the step that takes another thread over one of `STEP`.
const OVER: u8 = 4;

#[derive(Clone, Copy)]
struct Breakpoint {
    addr: u64,
    original: u32,
    /// `USER`, `STEP`, `OVER`; 0 is a free slot.
    by: u8,
}

/// Where the process is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Run {
    Stopped,
    Free,
    Step {
        thread: u64,
        others: bool,
    },
    /// Another thread goes over the breakpoint at `addr` of the step of
    /// `thread`.
    Over {
        thread: u64,
        addr: u64,
    },
    Gone,
}

/// The last stop, as `?` tells it again.
#[derive(Clone, Copy)]
struct Report {
    signal: u8,
    thread: u64,
    swbreak: bool,
}

/// What `C sig` can pass back: the event the process stands at.
#[derive(Clone, Copy)]
enum Event {
    None,
    /// A fault of the reported thread.
    Fault,
    /// The reported thread asks for the end of the process by this signal.
    End,
}

#[derive(Clone, Copy)]
enum Action {
    Continue,
    Step,
}

struct Core {
    out: Reply,
    breakpoints: [Breakpoint; BREAKPOINTS_MAX],
    run: Run,
    report: Report,
    event: Event,
    /// The thread of `g`, `G`, `p`, `P`.
    g_thread: u64,
    /// The thread of `c` and `s`.
    c_thread: Option<u64>,
    /// The next thread of `qsThreadInfo` is above this one.
    listed: Option<u64>,
    /// `W` or `X` of a process that ended while it stood.
    ended: Option<(u8, u8)>,
    /// The loop a thread is stepped in: thread, lowest and highest address, steps.
    loop_at: (u64, u64, u64, u32),
    /// The debugger has asked a running process to stop and has no answer yet.
    interrupted: bool,
    no_ack: bool,
    /// The line can spoil a packet: acknowledgements stay on.
    keep_acks: bool,
    /// The packets with a good checksum so far.
    packets: u64,
    swbreak: bool,
    /// The debugger takes `N`, the reply for "no resumed thread is left".
    no_resumed: bool,
    /// The debugger's last resume ran one thread and held the others.
    alone: bool,
    done: bool,
}

pub struct Server {
    framer: Framer<PACKET_MAX>,
    core: Core,
}

/// A hex number with no more than 64 bits.
fn number(text: &[u8]) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    text.iter().try_fold(0u64, |n, &c| {
        n.checked_mul(16)?.checked_add(u64::from(digit(c)?))
    })
}

/// Fills `out` from the hex digits of `text`, which holds exactly as many.
fn unhex(text: &[u8], out: &mut [u8]) -> Option<()> {
    if text.len() != out.len().checked_mul(2)? {
        return None;
    }
    for (slot, &[high, low]) in out.iter_mut().zip(text.as_chunks::<2>().0) {
        *slot = digit(high)? << 4 | digit(low)?;
    }
    Some(())
}

/// `text` at its first `by`: what is before it, and what is after it.
fn split(text: &[u8], by: u8) -> Option<(&[u8], &[u8])> {
    let at = text.iter().position(|&c| c == by)?;
    Some((text.get(..at)?, text.get(at + 1..)?))
}

fn pair(text: &[u8]) -> Option<(u64, u64)> {
    let (a, b) = split(text, b',')?;
    Some((number(a)?, number(b)?))
}

/// The bytes of the register the debugger numbers `n`, and their count.
fn register(r: &Registers, n: u64) -> Option<([u8; 16], usize)> {
    let mut out = [0u8; 16];
    let mut put = |bytes: &[u8]| {
        if let Some(head) = out.get_mut(..bytes.len()) {
            head.copy_from_slice(bytes);
        }
        bytes.len()
    };
    let n = usize::try_from(n).ok()?;
    let len = match n {
        0..=30 => put(&r.x.get(n)?.to_le_bytes()),
        31 => put(&r.sp.to_le_bytes()),
        32 => put(&r.pc.to_le_bytes()),
        33 => put(&r.cpsr.to_le_bytes()),
        34..=65 => put(&r.v.get(n - 34)?.to_le_bytes()),
        66 => put(&r.fpsr.to_le_bytes()),
        67 => put(&r.fpcr.to_le_bytes()),
        _ => return None,
    };
    Some((out, len))
}

const REGISTERS: u64 = 68;
/// The first of `v0`-`v31`, `fpsr` and `fpcr`.
const FIRST_FP: u64 = 34;

fn set_register(r: &mut Registers, n: u64, text: &[u8]) -> Option<()> {
    let (_, len) = register(r, n)?;
    let mut bytes = [0u8; 16];
    unhex(text, bytes.get_mut(..len)?)?;
    let wide = u128::from_le_bytes(bytes);
    let n = usize::try_from(n).ok()?;
    match n {
        0..=30 => *r.x.get_mut(n)? = wide as u64,
        31 => r.sp = wide as u64,
        32 => r.pc = wide as u64,
        33 => r.cpsr = wide as u32,
        34..=65 => *r.v.get_mut(n - 34)? = wide,
        66 => r.fpsr = wide as u32,
        _ => r.fpcr = wide as u32,
    }
    Some(())
}

impl Server {
    /// A server for a process that stands: `stop` is what `?` answers first.
    pub fn new(stop: Stop) -> Self {
        let thread = match stop {
            Stop::Trap { thread }
            | Stop::Signal { thread, .. }
            | Stop::Interrupted { thread }
            | Stop::ThreadEnded { thread }
            | Stop::Exiting { thread, .. } => thread,
            Stop::Exited { .. } | Stop::Killed { .. } => 0,
        };
        let free = Breakpoint {
            addr: 0,
            original: 0,
            by: 0,
        };
        Self {
            framer: Framer::new(),
            core: Core {
                out: Reply::new(),
                breakpoints: [free; BREAKPOINTS_MAX],
                run: Run::Stopped,
                report: Report {
                    signal: signal::TRAP,
                    thread,
                    swbreak: false,
                },
                event: Event::None,
                g_thread: thread,
                c_thread: None,
                listed: None,
                ended: None,
                loop_at: (0, 0, 0, 0),
                interrupted: false,
                no_ack: false,
                keep_acks: false,
                packets: 0,
                swbreak: false,
                no_resumed: false,
                alone: false,
                done: false,
            },
        }
    }

    /// For a line that can spoil a packet (a serial line with a log on it):
    /// the server does not offer to leave out acknowledgements and takes no
    /// request for it.
    pub fn keep_acks(&mut self) {
        self.core.keep_acks = !cfg!(feature = "break-serial-no-acks");
    }

    /// The packets with a good checksum the debugger has sent.
    pub fn packets(&self) -> u64 {
        self.core.packets
    }

    /// Takes bytes from the debugger. What goes back is given to `link`.
    pub fn input<T: Target>(&mut self, bytes: &[u8], target: &mut T, link: &mut dyn FnMut(&[u8])) {
        for &byte in bytes {
            if self.core.done {
                return;
            }
            match self.framer.feed(byte) {
                Input::None | Input::Ack => {}
                Input::Nak => {
                    if !self.core.no_ack && !self.core.out.frame().is_empty() {
                        link(self.core.out.frame());
                    }
                }
                Input::Bad => {
                    if !self.core.no_ack {
                        link(b"-");
                    }
                }
                Input::Interrupt => {
                    if self.core.run != Run::Stopped {
                        self.core.interrupted = true;
                        // A refusal leaves the process running; the debugger
                        // sends the byte again.
                        let _ = target.interrupt();
                    }
                }
                Input::Packet => {
                    self.core.packets = self.core.packets.wrapping_add(1);
                    if !self.core.no_ack {
                        link(b"+");
                    }
                    if self.core.run == Run::Stopped {
                        self.core.command(self.framer.payload(), target, link);
                        // A resume took: the answer before it is old, and a
                        // `-` while the program runs must not bring it back.
                        if self.core.run != Run::Stopped {
                            self.core.out.clear();
                        }
                    }
                }
            }
        }
    }

    /// The process stands, or is gone. After an event of the kernel the caller
    /// stops the whole process first.
    pub fn stopped<T: Target>(&mut self, stop: Stop, target: &mut T, link: &mut dyn FnMut(&[u8])) {
        if !self.core.done {
            self.core.stopped(stop, target, link);
        }
    }

    /// Text for the debugger's console while the program runs (an `O`
    /// packet). A debugger of a program that stands takes none.
    pub fn console(&mut self, text: &[u8], link: &mut dyn FnMut(&[u8])) {
        if self.core.done || self.core.run == Run::Stopped {
            return;
        }
        self.core.console(text, link);
    }

    /// The line to the debugger is lost: the breakpoints come out and the
    /// program is left to run on. Nothing is sent.
    pub fn hang_up<T: Target>(&mut self, target: &mut T) {
        if !self.core.done {
            self.core.leave(target);
        }
    }

    /// The session is over: the debugger left, or the program is gone.
    pub fn done(&self) -> bool {
        self.core.done
    }
}

impl Core {
    fn send(&mut self, link: &mut dyn FnMut(&[u8])) {
        self.out.finish();
        link(self.out.frame());
    }

    fn reply(&mut self, text: &str, link: &mut dyn FnMut(&[u8])) {
        self.out.start();
        self.out.text(text);
        self.send(link);
    }

    fn error(&mut self, fault: Fault, link: &mut dyn FnMut(&[u8])) {
        self.out.start();
        self.out.byte(b'E');
        self.out.hex(&[fault.0]);
        self.send(link);
    }

    fn exists<T: Target>(target: &mut T, thread: u64) -> bool {
        target.thread_after(thread.checked_sub(1)) == Some(thread)
    }

    /// The thread a number on the wire names, when it is one and it exists.
    fn thread<T: Target>(target: &mut T, text: &[u8]) -> Result<u64, Fault> {
        let thread = number(text).and_then(|n| n.checked_sub(1)).ok_or(BAD)?;
        Self::exists(target, thread).then_some(thread).ok_or(BAD)
    }

    // Breakpoints.

    fn slot(&mut self, addr: u64) -> Option<&mut Breakpoint> {
        self.breakpoints
            .iter_mut()
            .find(|b| b.by != 0 && b.addr == addr)
    }

    fn has(&self, addr: u64, by: u8) -> bool {
        self.breakpoints
            .iter()
            .any(|b| b.addr == addr && b.by & by != 0)
    }

    fn insert<T: Target>(&mut self, target: &mut T, addr: u64, by: u8) -> Result<(), Fault> {
        let users = self.breakpoints.iter().filter(|b| b.by & USER != 0);
        if by == USER && !self.has(addr, USER) && users.count() >= BREAKPOINTS_MAX - STEP_SLOTS {
            return Err(FULL);
        }
        if let Some(b) = self.slot(addr) {
            b.by |= by;
            return Ok(());
        }
        let free = self
            .breakpoints
            .iter_mut()
            .find(|b| b.by == 0)
            .ok_or(FULL)?;
        let original = target.insert_breakpoint(addr)?;
        *free = Breakpoint { addr, original, by };
        Ok(())
    }

    /// Takes the reasons `by` away from every breakpoint of `only` (all for
    /// None) and removes those with no reason left. One the target fails to
    /// remove stays as it was, for the next try, and the failure is returned.
    fn remove<T: Target>(
        &mut self,
        target: &mut T,
        only: Option<u64>,
        by: u8,
    ) -> Result<(), Fault> {
        let mut result = Ok(());
        for b in &mut self.breakpoints {
            if b.by & by == 0 || only.is_some_and(|a| a != b.addr) {
                continue;
            }
            let left = b.by & !by;
            if left != 0 {
                b.by = left;
                continue;
            }
            match target.remove_breakpoint(b.addr) {
                Ok(()) => b.by = 0,
                Err(fault) => result = Err(fault),
            }
        }
        result
    }

    /// Takes every breakpoint out and detaches. The end of the session releases
    /// what a failed removal leaves behind.
    fn leave<T: Target>(&mut self, target: &mut T) {
        let _ = self.remove(target, None, USER | STEP | OVER);
        target.detach();
        self.done = true;
    }

    // Memory.

    /// Reads as much of `out` as can be read, with the instructions that the
    /// breakpoints cover put back.
    fn read<T: Target>(
        &mut self,
        target: &mut T,
        addr: u64,
        out: &mut [u8],
    ) -> Result<usize, Fault> {
        let mut done = 0;
        while done < out.len() {
            let Some(at) = addr.checked_add(done as u64) else {
                break;
            };
            let page = (PAGE - at % PAGE) as usize;
            let page = if cfg!(feature = "break-gdb-page") {
                CHUNK_MAX
            } else {
                page
            };
            let chunk = page.min(CHUNK_MAX).min(out.len() - done);
            let Some(part) = out.get_mut(done..done + chunk) else {
                break;
            };
            match target.read(at, part) {
                Ok(n) => {
                    done += n.min(chunk);
                    if n < chunk {
                        break;
                    }
                }
                Err(fault) if done == 0 => return Err(fault),
                Err(_) => break,
            }
        }
        let end = addr.saturating_add(done as u64);
        for b in self.breakpoints.iter().filter(|b| b.by != 0) {
            if b.addr >= end || b.addr.saturating_add(4) <= addr {
                continue;
            }
            // The mapping may have changed under the breakpoint: what is there
            // now is shown as it is.
            let mut word = [0u8; 4];
            if target.read(b.addr, &mut word) != Ok(4) || word != arm::BRK.to_le_bytes() {
                continue;
            }
            for (i, byte) in b.original.to_le_bytes().into_iter().enumerate() {
                let index = b.addr.wrapping_add(i as u64).wrapping_sub(addr);
                if index < done as u64
                    && let Some(slot) = out.get_mut(index as usize)
                {
                    *slot = byte;
                }
            }
        }
        Ok(done)
    }

    fn write<T: Target>(&mut self, target: &mut T, addr: u64, data: &[u8]) -> Result<(), Fault> {
        let last = addr.checked_add(data.len() as u64).ok_or(BAD)?;
        if self
            .breakpoints
            .iter()
            .any(|b| b.by != 0 && b.addr < last && b.addr.wrapping_add(4) > addr)
        {
            return Err(BAD);
        }
        let mut done = 0;
        while done < data.len() {
            let at = addr.wrapping_add(done as u64);
            let page = (PAGE - at % PAGE) as usize;
            let chunk = page.min(CHUNK_MAX).min(data.len() - done);
            target.write(at, data.get(done..done + chunk).ok_or(BAD)?)?;
            done += chunk;
        }
        Ok(())
    }

    // Running.

    /// Puts the breakpoints of one step of `thread` in. True when the step goes
    /// over a supervisor call.
    fn prepare<T: Target>(&mut self, target: &mut T, thread: u64, by: u8) -> Result<bool, Fault> {
        let mut r = Registers::default();
        target.registers(thread, &mut r)?;
        let mut fetch = |addr: u64| {
            let mut word = [0u8; 4];
            (self.read(target, addr, &mut word) == Ok(4)).then(|| u32::from_le_bytes(word))
        };
        let insn = fetch(r.pc).ok_or(Fault(14))?;
        let mut next = arm::next(r.pc, &r.x, &mut fetch).ok_or(Fault(14))?;
        let svc = arm::is_svc(insn);
        if svc && let Some(to) = target.svc_next(thread) {
            next = arm::Next::one(to);
        }
        for &addr in next.as_slice() {
            if let Err(fault) = self.insert(target, addr, by) {
                let _ = self.remove(target, None, by);
                return Err(fault);
            }
        }
        Ok(svc)
    }

    /// Whether this step of `thread` lets the others run: the thread has
    /// turned in a short loop for long enough.
    fn turns_in_a_loop<T: Target>(&mut self, target: &mut T, thread: u64) -> bool {
        let mut r = Registers::default();
        if target.registers(thread, &mut r).is_err() {
            return false;
        }
        let (of, low, high, steps) = self.loop_at;
        let (low, high) = (low.min(r.pc), high.max(r.pc));
        if steps > 0 && of == thread && high - low < LOOP_SPAN {
            self.loop_at = (thread, low, high, steps.saturating_add(1));
        } else {
            self.loop_at = (thread, r.pc, r.pc, 1);
        }
        self.loop_at.3 > LOOP_STEPS
    }

    fn start_step<T: Target>(
        &mut self,
        target: &mut T,
        thread: u64,
        others_may: bool,
        pass: bool,
    ) -> Result<(), Fault> {
        let looping = others_may && self.turns_in_a_loop(target, thread);
        if looping {
            self.loop_at.3 = 0;
        }
        // The call may wait for another thread of the process.
        let svc = self.prepare(target, thread, STEP)?;
        let others = looping || (others_may && svc);
        let how = Resume {
            thread,
            only: !others,
            pass,
        };
        if let Err(fault) = target.resume(how) {
            let _ = self.remove(target, None, STEP);
            return Err(fault);
        }
        self.run = Run::Step { thread, others };
        self.interrupted = false;
        Ok(())
    }

    fn start_free<T: Target>(&mut self, target: &mut T, how: Resume) -> Result<(), Fault> {
        target.resume(how)?;
        self.loop_at.3 = 0;
        self.run = Run::Free;
        self.interrupted = false;
        Ok(())
    }

    /// Acts on the actions of `vCont`, `;action[:thread]` over and over.
    fn resume<T: Target>(
        &mut self,
        target: &mut T,
        actions: &[u8],
        link: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Fault> {
        if let Some((kind, value)) = self.ended {
            self.drain(target, link);
            self.gone(kind, value, link);
            return Ok(());
        }
        let mut threads = 0u32;
        let mut acted = 0u32;
        let mut only = 0;
        let mut step = None;
        let mut steps = 0u32;
        let mut pass = None;
        let mut at = None;
        while let Some(thread) = target.thread_after(at) {
            at = Some(thread);
            threads = threads.saturating_add(1);
            let Some((action, sig, named)) = Self::action(actions, thread)? else {
                continue;
            };
            acted = acted.saturating_add(1);
            only = thread;
            if let Action::Step = action {
                step = Some(thread);
                steps = steps.saturating_add(1);
            }
            if let Some(sig) = sig {
                // A signal goes to the thread that stopped, and only as the
                // event it stands at. Any other would be dropped in silence.
                if thread == self.report.thread {
                    if matches!(self.event, Event::None) || sig != self.report.signal {
                        return Err(BAD);
                    }
                    pass = Some(thread);
                } else if named {
                    return Err(BAD);
                }
            }
        }
        if acted == 0 || steps > 1 || (acted != 1 && acted != threads) {
            return Err(BAD);
        }
        let every = acted == threads;
        self.alone = !every;
        if let Event::End = self.event {
            // Whatever the command, the process was on its way out.
            let thread = self.report.thread;
            target.resume(Resume {
                thread,
                only: false,
                pass: true,
            })?;
            self.gone(b'X', self.report.signal, link);
            return Ok(());
        }
        match step {
            Some(thread) => {
                let others = every && threads > 1;
                self.start_step(target, thread, others, pass == Some(thread))
            }
            None => {
                let thread = pass.unwrap_or(if every { 0 } else { only });
                let how = Resume {
                    thread,
                    only: !every,
                    pass: pass.is_some(),
                };
                if !every && pass.is_some_and(|p| p != only) {
                    return Err(BAD);
                }
                self.start_free(target, how)
            }
        }
    }

    /// The leftmost action for `thread`: the action, its signal, and whether
    /// it names the thread.
    fn action(
        mut actions: &[u8],
        thread: u64,
    ) -> Result<Option<(Action, Option<u8>, bool)>, Fault> {
        let mut found = None;
        while !actions.is_empty() {
            let rest = actions.strip_prefix(b";").ok_or(BAD)?;
            let end = rest.iter().position(|&c| c == b';').unwrap_or(rest.len());
            let (one, tail) = rest.split_at_checked(end).ok_or(BAD)?;
            actions = tail;
            let (what, id) = match split(one, b':') {
                Some((what, id)) => (what, Some(id)),
                None => (one, None),
            };
            let (action, sig) = match what {
                b"c" => (Action::Continue, None),
                b"s" => (Action::Step, None),
                [b'C', sig @ ..] => (Action::Continue, Some(sig)),
                [b'S', sig @ ..] => (Action::Step, Some(sig)),
                _ => return Err(BAD),
            };
            let sig = match sig {
                Some(text) => Some(number(text).and_then(|n| u8::try_from(n).ok()).ok_or(BAD)?),
                None => None,
            };
            let (matches, named) = match id {
                None | Some(b"-1") => (true, false),
                Some(id) => {
                    let id = number(id).ok_or(BAD)?;
                    (id == 0 || thread.checked_add(1) == Some(id), id != 0)
                }
            };
            if matches && found.is_none() {
                found = Some((action, sig, named));
            }
        }
        Ok(found)
    }

    // Stops.

    /// The bytes of register `n` of `r`, or `x` for one that is unknown.
    fn value(&mut self, r: &Registers, n: u64, bytes: &[u8]) {
        if r.no_fp && n >= FIRST_FP {
            for _ in 0..2 * bytes.len() {
                self.out.byte(b'x');
            }
        } else {
            self.out.hex(bytes);
        }
    }

    fn stop_reply(&mut self, link: &mut dyn FnMut(&[u8])) {
        let report = self.report;
        self.out.start();
        self.out.byte(b'T');
        self.out.hex(&[report.signal]);
        if report.swbreak {
            self.out.text("swbreak:;");
        }
        self.out.text("thread:");
        self.out.number(report.thread.wrapping_add(1));
        self.out.byte(b';');
        self.send(link);
    }

    /// The process is gone: `W code` or `X signal`, and the session with it.
    fn gone(&mut self, kind: u8, value: u8, link: &mut dyn FnMut(&[u8])) {
        self.out.start();
        self.out.byte(kind);
        self.out.hex(&[value]);
        self.send(link);
        self.run = Run::Gone;
        self.done = true;
    }

    fn report<T: Target>(
        &mut self,
        target: &mut T,
        report: Report,
        event: Event,
        link: &mut dyn FnMut(&[u8]),
    ) {
        self.stand(target, report, event);
        self.stop_reply(link);
    }

    /// The process stands at `report`.
    fn stand<T: Target>(&mut self, target: &mut T, report: Report, event: Event) {
        let _ = self.remove(target, None, STEP | OVER);
        self.run = Run::Stopped;
        self.interrupted = false;
        self.report = report;
        self.event = event;
        self.g_thread = report.thread;
        self.c_thread = None;
    }

    /// A trap during a step that the server handles itself: a thread at a
    /// temporary breakpoint of another one's step. False when the debugger has
    /// to be told.
    fn step_over<T: Target>(
        &mut self,
        target: &mut T,
        thread: u64,
        pc: u64,
        link: &mut dyn FnMut(&[u8]),
    ) -> bool {
        let stepper = match self.run {
            Run::Step {
                thread: stepper,
                others: true,
            } if thread != stepper && self.has(pc, STEP) => stepper,
            Run::Over {
                thread: stepper, ..
            } if self.has(pc, STEP | OVER) && !(thread == stepper && self.has(pc, STEP)) => stepper,
            _ => return false,
        };
        if self.has(pc, USER) {
            return false;
        }
        // The stop the debugger asked for: the process stands already.
        if self.interrupted {
            let report = Report {
                signal: signal::INT,
                thread,
                swbreak: false,
            };
            self.report(target, report, Event::None, link);
            return true;
        }
        // The breakpoint of the step that was passed goes back first.
        if let Run::Over { addr, .. } = self.run {
            if self.remove(target, None, OVER).is_err() || self.insert(target, addr, STEP).is_err()
            {
                return false;
            }
            self.run = Run::Step {
                thread: stepper,
                others: true,
            };
            if thread == stepper || !self.has(pc, STEP) {
                return target.resume(Resume::default()).is_ok();
            }
        }
        if self.remove(target, Some(pc), STEP).is_err() {
            return false;
        }
        let Ok(svc) = self.prepare(target, thread, OVER) else {
            return false;
        };
        // A supervisor call may wait for another thread, so all of them run.
        // The one stepped may then pass `pc` before the breakpoint is back.
        let how = Resume {
            thread,
            only: !svc,
            pass: false,
        };
        if target.resume(how).is_err() {
            return false;
        }
        self.run = Run::Over {
            thread: stepper,
            addr: pc,
        };
        true
    }

    /// An `O` packet of `text`, at most [`OUTPUT_PIECE`] bytes of it.
    fn console(&mut self, text: &[u8], link: &mut dyn FnMut(&[u8])) {
        self.out.start();
        self.out.byte(b'O');
        self.out.hex(text.get(..OUTPUT_PIECE).unwrap_or(text));
        self.send(link);
    }

    /// Sends what the program wrote and the debugger has not been told, ahead
    /// of a reply of a stop or an end: at most [`DRAIN_MAX`] bytes, so that a
    /// writer that goes on does not hold the reply back.
    fn drain<T: Target>(&mut self, target: &mut T, link: &mut dyn FnMut(&[u8])) {
        // Deliberate breakage `break-gdb-output-late`: the reply goes
        // first.
        if cfg!(feature = "break-gdb-output-late") {
            return;
        }
        let mut piece = [0; OUTPUT_PIECE];
        let mut sent = 0;
        while sent < DRAIN_MAX {
            let room = (DRAIN_MAX - sent).min(OUTPUT_PIECE);
            let Some(into) = piece.get_mut(..room) else {
                break;
            };
            let n = target.output(into);
            let Some(wrote) = into.get(..n).filter(|wrote| !wrote.is_empty()) else {
                break;
            };
            self.console(wrote, link);
            sent += n;
        }
    }

    fn stopped<T: Target>(&mut self, stop: Stop, target: &mut T, link: &mut dyn FnMut(&[u8])) {
        let plain = |signal, thread| Report {
            signal,
            thread,
            swbreak: false,
        };
        if self.run == Run::Stopped {
            // The debugger waits for no stop now.
            match stop {
                Stop::Exited { code } => self.ended = Some((b'W', code)),
                Stop::Killed { signal: sig } => {
                    self.ended = Some((b'X', signal::of_system(sig)));
                }
                _ => {}
            }
            return;
        }
        self.drain(target, link);
        match stop {
            Stop::Trap { thread } => {
                let mut r = Registers::default();
                let pc = target.registers(thread, &mut r).ok().map(|()| r.pc);
                if pc.is_some_and(|pc| self.step_over(target, thread, pc, link)) {
                    return;
                }
                let stepped = matches!(self.run, Run::Step { thread: t, .. } if t == thread);
                let swbreak = self.swbreak && !stepped && pc.is_some_and(|pc| self.has(pc, USER));
                let report = Report {
                    swbreak,
                    ..plain(signal::TRAP, thread)
                };
                // With no breakpoint of ours there, the `BRK` is the program's.
                let ours = pc.is_none_or(|pc| self.has(pc, USER | STEP | OVER));
                let event = if ours { Event::None } else { Event::Fault };
                self.report(target, report, event, link);
            }
            Stop::Signal {
                thread,
                signal: sig,
            } => self.report(target, plain(sig, thread), Event::Fault, link),
            Stop::Interrupted { thread } => {
                self.report(target, plain(signal::INT, thread), Event::None, link)
            }
            Stop::ThreadEnded { thread } => {
                let other = target.thread_after(None).unwrap_or(thread);
                let report = plain(signal::TRAP, other);
                if self.alone && self.no_resumed {
                    // The others are held, so no thread is left that runs.
                    self.stand(target, report, Event::None);
                    self.reply("N", link);
                } else {
                    self.report(target, report, Event::None, link);
                }
            }
            Stop::Exiting { thread, code } => {
                if code & 0x100 != 0 {
                    let sig = signal::of_system(code as u8);
                    self.report(target, plain(sig, thread), Event::End, link);
                } else {
                    let _ = self.remove(target, None, USER | STEP | OVER);
                    // The process ends whether the answer is taken or not.
                    let _ = target.resume(Resume {
                        thread,
                        only: false,
                        pass: true,
                    });
                    self.gone(b'W', code as u8, link);
                }
            }
            Stop::Exited { code } => {
                let _ = self.remove(target, None, USER | STEP | OVER);
                self.gone(b'W', code, link);
            }
            Stop::Killed { signal: sig } => {
                let _ = self.remove(target, None, USER | STEP | OVER);
                self.gone(b'X', signal::of_system(sig), link);
            }
        }
    }

    // Commands.

    fn command<T: Target>(&mut self, p: &[u8], target: &mut T, link: &mut dyn FnMut(&[u8])) {
        if let Err(fault) = self.dispatch(p, target, link) {
            self.error(fault, link);
        }
    }

    fn dispatch<T: Target>(
        &mut self,
        p: &[u8],
        target: &mut T,
        link: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Fault> {
        let Some((&first, rest)) = p.split_first() else {
            self.reply("", link);
            return Ok(());
        };
        match first {
            b'?' if rest.is_empty() => self.stop_reply(link),
            b'g' if rest.is_empty() => {
                let mut r = Registers::default();
                target.registers(self.g_thread, &mut r)?;
                self.out.start();
                for n in 0..REGISTERS {
                    if let Some((bytes, len)) = register(&r, n) {
                        self.value(&r, n, bytes.get(..len).unwrap_or_default());
                    }
                }
                self.send(link);
            }
            b'G' => {
                let mut r = Registers::default();
                target.registers(self.g_thread, &mut r)?;
                let mut rest = rest;
                for n in 0..REGISTERS {
                    let (_, len) = register(&r, n).ok_or(BAD)?;
                    let (one, tail) = rest.split_at_checked(2 * len).ok_or(BAD)?;
                    if r.no_fp && n >= FIRST_FP {
                        // Unknown registers come back as they were shown, or
                        // as zeros; any other value would be lost.
                        if !one.iter().all(|&c| c == b'x' || c == b'0') {
                            return Err(BAD);
                        }
                    } else {
                        set_register(&mut r, n, one).ok_or(BAD)?;
                    }
                    rest = tail;
                }
                if !rest.is_empty() {
                    return Err(BAD);
                }
                target.set_registers(self.g_thread, &r)?;
                self.reply("OK", link);
            }
            b'p' => {
                let n = number(rest).ok_or(BAD)?;
                let mut r = Registers::default();
                target.registers(self.g_thread, &mut r)?;
                let (bytes, len) = register(&r, n).ok_or(BAD)?;
                self.out.start();
                self.value(&r, n, bytes.get(..len).ok_or(BAD)?);
                self.send(link);
            }
            b'P' => {
                let (n, value) = split(rest, b'=').ok_or(BAD)?;
                let n = number(n).ok_or(BAD)?;
                let mut r = Registers::default();
                target.registers(self.g_thread, &mut r)?;
                if r.no_fp && n >= FIRST_FP {
                    return Err(BAD);
                }
                set_register(&mut r, n, value).ok_or(BAD)?;
                target.set_registers(self.g_thread, &r)?;
                self.reply("OK", link);
            }
            b'm' => {
                let (addr, len) = pair(rest).ok_or(BAD)?;
                let mut data = [0u8; PACKET_MAX / 2];
                let want = usize::try_from(len).unwrap_or(usize::MAX).min(data.len());
                let part = data.get_mut(..want).ok_or(BAD)?;
                let n = self.read(target, addr, part)?;
                self.out.start();
                self.out.hex(data.get(..n).ok_or(BAD)?);
                self.send(link);
            }
            b'M' => {
                let (at, text) = split(rest, b':').ok_or(BAD)?;
                let (addr, len) = pair(at).ok_or(BAD)?;
                let mut data = [0u8; PACKET_MAX / 2];
                let len = usize::try_from(len).map_err(|_| BAD)?;
                let part = data.get_mut(..len).ok_or(BAD)?;
                unhex(text, part).ok_or(BAD)?;
                self.write(target, addr, part)?;
                self.reply("OK", link);
            }
            b'X' => {
                let (at, data) = split(rest, b':').ok_or(BAD)?;
                let (addr, len) = pair(at).ok_or(BAD)?;
                if len != data.len() as u64 {
                    return Err(BAD);
                }
                self.write(target, addr, data)?;
                self.reply("OK", link);
            }
            b'Z' | b'z' => {
                let Some(at) = rest.strip_prefix(b"0,") else {
                    self.reply("", link);
                    return Ok(());
                };
                let (addr, _) = pair(at).ok_or(BAD)?;
                if addr % 4 != 0 {
                    return Err(BAD);
                }
                if first == b'Z' {
                    self.insert(target, addr, USER)?;
                } else {
                    self.remove(target, Some(addr), USER)?;
                }
                self.reply("OK", link);
            }
            b'H' => {
                let (&op, id) = rest.split_first().ok_or(BAD)?;
                let thread = match id {
                    b"0" | b"-1" => None,
                    _ => Some(Self::thread(target, id)?),
                };
                match op {
                    b'g' => self.g_thread = thread.unwrap_or(self.report.thread),
                    b'c' => self.c_thread = thread,
                    _ => return Err(BAD),
                }
                self.reply("OK", link);
            }
            b'T' => {
                Self::thread(target, rest)?;
                self.reply("OK", link);
            }
            b'c' if rest.is_empty() => self.resume(target, b";c", link)?,
            b's' if rest.is_empty() => {
                self.legacy(target, b's', None, link)?;
            }
            b'C' => self.legacy(target, b'c', Some(rest), link)?,
            b'S' => self.legacy(target, b's', Some(rest), link)?,
            b'D' if rest.is_empty() || rest.starts_with(b";") => {
                self.leave(target);
                self.reply("OK", link);
            }
            b'k' if rest.is_empty() => {
                // A program the target does not end is left to run on.
                if target.kill().is_ok() {
                    let _ = self.remove(target, None, USER | STEP | OVER);
                    self.done = true;
                } else {
                    self.leave(target);
                }
                // lldb waits for an answer to `k`.
                self.reply("X09", link);
            }
            b'v' => {
                if p == b"vCont?" {
                    self.reply("vCont;c;C;s;S", link);
                } else if let Some(actions) = p.strip_prefix(b"vCont") {
                    self.resume(target, actions, link)?;
                } else if p.starts_with(b"vKill;") {
                    target.kill().map_err(|_| BAD)?;
                    let _ = self.remove(target, None, USER | STEP | OVER);
                    self.done = true;
                    self.reply("OK", link);
                } else {
                    self.reply("", link);
                }
            }
            b'q' | b'Q' => self.query(p, target, link)?,
            _ => self.reply("", link),
        }
        Ok(())
    }

    /// `c`, `s`, `C sig` and `S sig` as actions of `vCont`: a step is of the
    /// thread of `Hc`, or of the one that stopped, alone.
    fn legacy<T: Target>(
        &mut self,
        target: &mut T,
        what: u8,
        sig: Option<&[u8]>,
        link: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Fault> {
        let thread = self.c_thread.unwrap_or(self.report.thread);
        let mut actions = Reply::new();
        actions.start();
        actions.byte(b';');
        match sig {
            Some(sig) => {
                number(sig).ok_or(BAD)?;
                actions.byte(what.to_ascii_uppercase());
                sig.iter().take(4).for_each(|&b| actions.byte(b));
            }
            None => actions.byte(what),
        }
        if what == b's' {
            actions.byte(b':');
            actions.number(thread.wrapping_add(1));
        }
        self.resume(target, actions.frame().get(1..).ok_or(BAD)?, link)
    }

    fn query<T: Target>(
        &mut self,
        p: &[u8],
        target: &mut T,
        link: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Fault> {
        // The triple names the architecture alone. lldb takes a symbol file
        // whose triple agrees with this one, and the programs are linked with
        // the ABI byte of Linux in their ELF header, so a named system would
        // make lldb drop them.
        const HOST: &str = "triple:61617263683634;endian:little;ptrsize:8;";
        if let Some(id) = p.strip_prefix(b"qThreadStopInfo") {
            let thread = Self::thread(target, id)?;
            if thread == self.report.thread {
                self.stop_reply(link);
            } else {
                self.out.start();
                self.out.text("T00thread:");
                self.out.number(thread.wrapping_add(1));
                self.out.byte(b';');
                self.send(link);
            }
            return Ok(());
        }
        let (name, args) = split(p, b':').unwrap_or((p, b""));
        match name {
            b"qSupported" => {
                let offers = |name: &[u8]| args.split(|&c| c == b';').any(|f| f == name);
                self.swbreak = offers(b"swbreak+");
                self.no_resumed = offers(b"no-resumed+");
                self.out.start();
                self.out.text("PacketSize=");
                self.out.number(PACKET_MAX as u64);
                self.out.text(
                    ";qXfer:features:read+;qXfer:threads:read+;qXfer:exec-file:read+\
                     ;vContSupported+;swbreak+",
                );
                if !self.keep_acks {
                    self.out.text(";QStartNoAckMode+");
                }
                if self.no_resumed {
                    self.out.text(";no-resumed+");
                }
                self.send(link);
            }
            b"QStartNoAckMode" if !self.keep_acks => {
                self.reply("OK", link);
                self.no_ack = true;
            }
            b"qC" => {
                self.out.start();
                self.out.text("QC");
                self.out.number(self.g_thread.wrapping_add(1));
                self.send(link);
            }
            // The barrier of the filter of a serial line: the number comes
            // back, after the answers to what came before.
            b"qStafetoSync" => {
                self.out.start();
                self.out.text("sync:");
                for &digit in args.iter().take(8) {
                    self.out.byte(digit);
                }
                self.send(link);
            }
            b"qAttached" => {
                let attached = target.attached();
                self.reply(if attached { "1" } else { "0" }, link);
            }
            b"qfThreadInfo" | b"qsThreadInfo" => {
                if name == b"qfThreadInfo" {
                    self.listed = None;
                }
                self.out.start();
                let mut any = false;
                // Room for a separator and a number.
                while self.out.room() > 18 {
                    let Some(thread) = target.thread_after(self.listed) else {
                        break;
                    };
                    self.out.byte(if any { b',' } else { b'm' });
                    self.out.number(thread.wrapping_add(1));
                    self.listed = Some(thread);
                    any = true;
                }
                if !any {
                    self.out.byte(b'l');
                }
                self.send(link);
            }
            b"qHostInfo" => self.reply(HOST, link),
            b"qProcessInfo" => {
                self.out.start();
                self.out.text("pid:1;");
                self.out.text(HOST);
                self.send(link);
            }
            b"qMemoryRegionInfo" => {
                let addr = number(args).ok_or(BAD)?;
                let region = target.region(addr);
                self.out.start();
                self.out.text("start:");
                match region {
                    Some(r) if r.start <= addr => {
                        self.out.number(r.start);
                        self.out.text(";size:");
                        self.out.number(r.len);
                        self.out.text(";permissions:");
                        for (has, letter) in [(r.read, b'r'), (r.write, b'w'), (r.exec, b'x')] {
                            if has {
                                self.out.byte(letter);
                            }
                        }
                        self.out.byte(b';');
                    }
                    _ => {
                        self.out.number(addr);
                        self.out.text(";size:");
                        let end = region.map_or(u64::MAX, |r| r.start);
                        self.out.number(end.saturating_sub(addr));
                        self.out.byte(b';');
                    }
                }
                self.send(link);
            }
            b"qXfer" => self.xfer(args, target, link)?,
            _ => self.reply("", link),
        }
        Ok(())
    }

    /// `object:read:annex:offset,length`.
    fn xfer<T: Target>(
        &mut self,
        args: &[u8],
        target: &mut T,
        link: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Fault> {
        let (object, rest) = split(args, b':').ok_or(BAD)?;
        let Some(rest) = rest.strip_prefix(b"read:") else {
            self.reply("", link);
            return Ok(());
        };
        let (annex, at) = split(rest, b':').ok_or(BAD)?;
        let (offset, length) = pair(at).ok_or(BAD)?;
        match object {
            b"features" => {
                if annex != b"target.xml" {
                    return Err(Fault(0));
                }
                self.out.start();
                let mut w = Window::new(&mut self.out, offset, length);
                target_description(&mut w);
                w.finish();
            }
            b"threads" => {
                self.out.start();
                let mut w = Window::new(&mut self.out, offset, length);
                w.text("<?xml version=\"1.0\"?><threads>");
                let mut at = None;
                while let Some(thread) = target.thread_after(at) {
                    at = Some(thread);
                    w.text("<thread id=\"");
                    w.hex_number(thread.wrapping_add(1));
                    w.text("\"/>");
                }
                w.text("</threads>");
                w.finish();
            }
            b"exec-file" => {
                let mut name = [0u8; 256];
                let n = target.exec_path(&mut name);
                self.out.start();
                let mut w = Window::new(&mut self.out, offset, length);
                w.bytes(name.get(..n).unwrap_or(&name));
                w.finish();
            }
            _ => {
                self.reply("", link);
                return Ok(());
            }
        }
        self.send(link);
        Ok(())
    }
}
