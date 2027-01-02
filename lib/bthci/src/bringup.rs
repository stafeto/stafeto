// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The start of the chip up to its answer to `HCI_Reset` and to Read Local Version
//! (stafeto#1928), at 115,200 baud and with no firmware: the chip answers from its ROM.
//!
//! The order matters. The port stands off with its RTS down while `BT_ON` rises; set up, it
//! raises RTS, and only then does the chip drive its own RTS, our CTS, low. Every wait has a
//! limit, and every end, good or bad, takes the port out of use.
//!
//! The machine drives no clock and no interrupt: the caller tells it the time and the events
//! and does what [`Todo`] asks. The interrupt of the port stays masked unless [`Todo::ack`]
//! says to open it.

use crate::command::{Commands, PACKET};
use crate::event::{self, Event, Version};
use crate::h4::{Decoder, Packet};
use crate::{filter, opcode};
use core::fmt;
use uart16550::{Bus, FIFO, Port};

const _: () = assert!(filter::RESET == opcode(0x03, 0x003));

pub const BAUD: u32 = 115_200;
const MS: u64 = 1_000_000;
/// The wait for the answer to RAISE, which covers the time of the half to answer.
pub const RAISE_NS: u64 = 2_000 * MS;
/// The wait for CTS after the port is up.
pub const CTS_NS: u64 = 1_000 * MS;
/// The wait for the transmit FIFO to drain.
pub const DRAIN_NS: u64 = 1_000 * MS;
/// The whole start.
pub const RUN_NS: u64 = 10_000 * MS;
/// How often CTS and the drain are looked at.
const POLL_NS: u64 = MS;
/// The wakes of the interrupt in a row with nothing to show that end the start.
const IDLE_WAKES: u32 = 16;

/// What the caller has to do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Todo {
    /// Ask `radio-power` for `BT_ON`, and tell [`Bringup::raised`] how it went.
    pub raise: bool,
    /// Open the interrupt of the port.
    pub ack: bool,
    /// The start is over, well or not: close the session of `radio-power` and end.
    pub done: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    Raising,
    Cts,
    Reset,
    Version,
    Done,
}

/// The counts of a run, printed at its end.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub interrupts: u32,
    /// The well-formed events that answered nothing of ours.
    pub other_events: u32,
    /// The bytes that stood in the FIFO before the first command.
    pub stray: u32,
}

/// Where the lines of the machine go.
pub type Log<'a> = &'a mut dyn FnMut(fmt::Arguments<'_>);

pub struct Bringup<B: Bus> {
    port: Port<B>,
    decoder: Decoder,
    commands: Commands,
    state: State,
    counts: Counts,
    idle_wakes: u32,
    /// The last wake named no cause.
    none: bool,
    /// The end of the present wait of the state, and of the whole run.
    deadline: u64,
    run: u64,
    /// The end of the wait of an empty timeout, and of the drain of what was sent.
    empty: Option<u64>,
    drain: Option<u64>,
}

impl<B: Bus> Bringup<B> {
    pub fn new(bus: B) -> Bringup<B> {
        Bringup {
            port: Port::new(bus),
            decoder: Decoder::new(),
            commands: Commands::new(),
            state: State::Idle,
            counts: Counts::default(),
            idle_wakes: 0,
            none: false,
            deadline: u64::MAX,
            run: u64::MAX,
            empty: None,
            drain: None,
        }
    }

    pub fn port(&mut self) -> &mut Port<B> {
        &mut self.port
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }

    /// Takes the port off and asks for the power. CTS up already says a wrong pin or a chip
    /// that has power.
    pub fn start(&mut self, now: u64, log: Log<'_>) -> Todo {
        self.port.off();
        let msr = self.port.msr();
        log(format_args!("bthci: MSR={msr:02x} before RAISE"));
        self.run = now.saturating_add(RUN_NS);
        if self.port.cts() {
            return self.fail(
                format_args!("CTS is up before BT_ON: a wrong pin or a chip with power"),
                log,
            );
        }
        self.state = State::Raising;
        self.deadline = now.saturating_add(RAISE_NS);
        Todo {
            raise: true,
            ..Todo::default()
        }
    }

    /// RAISE was answered, well or not: the port comes up, and CTS is waited for.
    pub fn raised(&mut self, ok: bool, now: u64, log: Log<'_>) -> Todo {
        if self.state != State::Raising {
            return Todo::default();
        }
        if !ok {
            return self.fail(format_args!("radio-power refused BT_ON"), log);
        }
        let msr = self.port.msr();
        log(format_args!("bthci: MSR={msr:02x} after RAISE"));
        if let Err(why) = self.set_up(log) {
            return self.fail(why, log);
        }
        self.state = State::Cts;
        self.deadline = now.saturating_add(CTS_NS);
        Todo::default()
    }

    fn set_up(&mut self, log: Log<'_>) -> Result<(), fmt::Arguments<'static>> {
        if self.port.set_up(BAUD).is_err() {
            return Err(format_args!("the port was not set up"));
        }
        match self.port.read_back() {
            Ok([dll, dlm, lcr, mcr, ier]) => {
                log(format_args!(
                    "bthci: {BAUD}: DLL={dll:02x} DLM={dlm:02x} LCR={lcr:02x} MCR={mcr:02x} IER={ier:02x}"
                ));
                Ok(())
            }
            Err(m) => {
                log(format_args!(
                    "bthci: {} holds {:#04x}, wanted {:#04x}",
                    m.register, m.held, m.wanted
                ));
                Err(format_args!("a register did not read back"))
            }
        }
    }

    /// Does what is due at `now`.
    pub fn tick(&mut self, now: u64, log: Log<'_>) -> Todo {
        let mut todo = Todo::default();
        if matches!(self.state, State::Idle | State::Done) {
            return todo;
        }
        if now >= self.run {
            return self.fail(format_args!("the start took too long"), log);
        }
        if self.empty.is_some_and(|at| now >= at) {
            self.empty = None;
            self.port.end_empty_timeout();
            todo.ack = true;
        }
        if self.port.failed() {
            return self.fail(format_args!("an error of the line"), log);
        }
        match self.state {
            State::Raising if now >= self.deadline => {
                return self.fail(format_args!("radio-power did not answer"), log);
            }
            State::Cts if self.port.cts() || cfg!(feature = "break-bt-no-cts-wait") => {
                return self.begin(now, log);
            }
            State::Cts if now >= self.deadline => {
                return self.fail(format_args!("no CTS from the chip"), log);
            }
            State::Reset | State::Version => {
                if self.decoder.idle(now).is_err() {
                    return self.fail(format_args!("a packet stalled"), log);
                }
                if self.commands.overdue(now) {
                    return self.fail(format_args!("no answer from the chip"), log);
                }
                if self.drain.is_some_and(|at| now >= at) {
                    if !self.port.idle() {
                        return self.fail(format_args!("the command did not leave the port"), log);
                    }
                    self.drain = None;
                }
            }
            _ => {}
        }
        todo
    }

    /// CTS came: what stood in the FIFO is thrown away, the port is set up again and the chip
    /// is reset.
    fn begin(&mut self, now: u64, log: Log<'_>) -> Todo {
        let msr = self.port.msr();
        log(format_args!("bthci: MSR={msr:02x} when CTS came"));
        let mut buf = [0; FIFO];
        loop {
            match self.port.receive(&mut buf) {
                Ok(0) => break,
                Ok(n) => self.counts.stray = self.counts.stray.saturating_add(n as u32),
                Err(_) => break,
            }
            if self.counts.stray > 1024 {
                return self.fail(format_args!("the chip does not stop sending"), log);
            }
        }
        let errors = self.port.errors();
        log(format_args!(
            "bthci: {} stray bytes and the line errors {errors:?} before the reset",
            self.counts.stray
        ));
        if let Err(why) = self.set_up(log) {
            return self.fail(why, log);
        }
        self.state = State::Reset;
        self.send(filter::RESET, now, log)
    }

    fn send(&mut self, opcode: u16, now: u64, log: Log<'_>) -> Todo {
        let mut packet = [0; PACKET];
        let Ok(len) = self.commands.send(opcode, &[], now, &mut packet) else {
            return self.fail(format_args!("the chip takes no command"), log);
        };
        if self.port.send(&packet[..len]) != len {
            return self.fail(format_args!("the port took no command"), log);
        }
        self.drain = Some(now.saturating_add(DRAIN_NS));
        Todo {
            ack: true,
            ..Todo::default()
        }
    }

    /// The interrupt of the port came.
    pub fn interrupt(&mut self, now: u64, log: Log<'_>) -> Todo {
        if matches!(self.state, State::Idle | State::Done) {
            return Todo::default();
        }
        self.counts.interrupts = self.counts.interrupts.saturating_add(1);
        // Before CTS the interrupt stays masked: what came is taken once CTS is there.
        if matches!(self.state, State::Raising | State::Cts) {
            return Todo::default();
        }
        let mut buf = [0; FIFO];
        let served = match self.port.interrupt(&mut buf) {
            Ok(served) => served,
            Err(fault) => {
                return self.fail_line(format_args!("the port: {fault:?}"), log);
            }
        };
        // One wake with no cause may be a notice of what is taken already; a line that is up
        // wakes again at once, and the second one ends the start.
        if served.none {
            if self.none {
                return self.fail_line(format_args!("an interrupt with no cause"), log);
            }
            self.none = true;
            return Todo {
                ack: true,
                ..Todo::default()
            };
        }
        self.none = false;
        if served.received == 0 && !served.room {
            self.idle_wakes += 1;
            if self.idle_wakes >= IDLE_WAKES {
                return self.fail_line(format_args!("{IDLE_WAKES} wakes with nothing new"), log);
            }
        } else {
            self.idle_wakes = 0;
        }
        if let Some(wait) = served.empty_timeout {
            // The interrupt stays masked until the wait has ended.
            self.empty = Some(now.saturating_add(wait));
            return Todo::default();
        }
        for &byte in &buf[..served.received] {
            let todo = self.byte(byte, now, log);
            if todo.done.is_some() {
                return todo;
            }
        }
        Todo {
            ack: true,
            ..Todo::default()
        }
    }

    fn byte(&mut self, byte: u8, now: u64, log: Log<'_>) -> Todo {
        let (code, params) = match self.decoder.push(byte, now) {
            Ok(Some(Packet::Event { code, params })) => (code, params),
            Ok(_) => return Todo::default(),
            Err(fault) => {
                return self.fail(format_args!("the bytes of the chip: {fault:?}"), log);
            }
        };
        let Ok(event) = event::parse(code, params) else {
            return self.fail(format_args!("an event of a wrong length"), log);
        };
        let ours = match self.state {
            State::Reset => filter::RESET,
            State::Version => filter::READ_LOCAL_VERSION,
            _ => 0,
        };
        if !matches!(event, Event::CommandComplete { opcode, .. } if opcode == ours && ours != 0) {
            self.counts.other_events = self.counts.other_events.saturating_add(1);
            return Todo::default();
        }
        let (status, version) = match self.commands.event(&event, now) {
            Ok(Some(answer)) => (answer.status, Version::parse(answer.params)),
            _ => return self.fail(format_args!("a wrong answer"), log),
        };
        self.drain = None;
        if status != 0 {
            return self.fail(format_args!("the chip answered status {status:#04x}"), log);
        }
        match self.state {
            State::Reset => {
                self.state = State::Version;
                self.send(filter::READ_LOCAL_VERSION, now, log)
            }
            _ => {
                let Ok(v) = version else {
                    return self.fail(format_args!("a version of a wrong length"), log);
                };
                log(format_args!(
                    "bthci: HCI {}.{:04x}, manufacturer {}, LMP {} subversion {:#06x}",
                    v.hci, v.hci_revision, v.manufacturer, v.lmp, v.lmp_subversion
                ));
                self.finish(true, log)
            }
        }
    }

    fn fail_line(&mut self, why: fmt::Arguments<'_>, log: Log<'_>) -> Todo {
        let [iir, lsr, msr] = self.port.state();
        log(format_args!(
            "bthci: IIR={iir:02x} LSR={lsr:02x} MSR={msr:02x}"
        ));
        self.fail(why, log)
    }

    fn fail(&mut self, why: fmt::Arguments<'_>, log: Log<'_>) -> Todo {
        log(format_args!("bthci: FAILED: {why}"));
        self.finish(false, log)
    }

    fn finish(&mut self, ok: bool, log: Log<'_>) -> Todo {
        self.port.off();
        self.state = State::Done;
        self.empty = None;
        log(format_args!(
            "bthci: port off; {} interrupts, {} empty timeouts, {} other events, errors {:?}",
            self.counts.interrupts,
            self.port.empty_timeouts(),
            self.counts.other_events,
            self.port.errors()
        ));
        Todo {
            raise: false,
            ack: !ok && cfg!(feature = "break-bt-unmask-error"),
            done: Some(ok),
        }
    }

    /// The next moment [`Bringup::tick`] has something to do.
    pub fn next(&self, now: u64) -> Option<u64> {
        let state = match self.state {
            State::Idle | State::Done => return None,
            State::Raising => self.deadline,
            State::Cts => self.deadline.min(now + POLL_NS),
            State::Reset | State::Version => self
                .commands
                .until()
                .unwrap_or(u64::MAX)
                .min(if self.decoder.mid_packet() {
                    now + POLL_NS * 100
                } else {
                    u64::MAX
                })
                .min(self.drain.unwrap_or(u64::MAX)),
        };
        Some(state.min(self.run).min(self.empty.unwrap_or(u64::MAX)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chip::{Chip, Kind};
    use std::string::String;
    use std::vec::Vec;
    use uart16550::regs::MCR_AFE;

    /// A run of the machine over the model of the chip: the time passes in steps, RAISE is
    /// answered after 150 ms, and the interrupt is served while it is open.
    struct Run {
        machine: Bringup<Chip>,
        now: u64,
        /// The timer, armed after each call as the service arms it.
        timer: Option<u64>,
        open: bool,
        lines: Vec<String>,
        done: Option<bool>,
        /// Wakes of the interrupt after the start was over.
        late_wakes: u32,
        /// The port's RTS stood up while BT_ON was still to rise.
        rts_early: bool,
    }

    impl Run {
        fn new(kind: Kind) -> Run {
            Run {
                machine: Bringup::new(Chip::new(kind)),
                now: 0,
                timer: None,
                open: false,
                lines: Vec::new(),
                done: None,
                late_wakes: 0,
                rts_early: false,
            }
        }

        fn chip(&mut self) -> &mut Chip {
            self.machine.port().bus()
        }

        fn take(&mut self, todo: Todo) {
            self.timer = self.machine.next(self.now);
            if todo.ack {
                self.open = true;
            }
            if let Some(ok) = todo.done {
                self.done = Some(ok);
            }
        }

        /// Runs `step` of the machine and collects its lines.
        fn with(&mut self, step: impl FnOnce(&mut Bringup<Chip>, u64, Log<'_>) -> Todo) -> Todo {
            let (now, lines) = (self.now, &mut self.lines);
            let todo = step(&mut self.machine, now, &mut |a| lines.push(a.to_string()));
            self.take(todo);
            todo
        }

        fn raise(&mut self) {
            if self.with(|m, now, log| m.start(now, log)).raise {
                self.rts_early = self.chip().port.rts();
                self.now += 150 * MS;
                self.with(|m, now, log| m.raised(true, now, log));
            }
        }

        fn step(&mut self) {
            self.now += 100_000;
            self.chip().advance(100_000);
            if self.open && self.chip().port.irq() {
                self.open = false;
                if self.done.is_some() {
                    self.late_wakes += 1;
                    return;
                }
                self.with(|m, now, log| m.interrupt(now, log));
            }
            if self.timer.is_some_and(|at| self.now >= at) {
                self.with(|m, now, log| m.tick(now, log));
            }
        }

        fn go(&mut self) {
            for _ in 0..200_000 {
                if self.done.is_some() {
                    break;
                }
                self.step();
            }
        }

        fn said(&self, what: &str) -> bool {
            self.lines.iter().any(|l| l.contains(what))
        }

        fn off(&mut self) -> bool {
            let port = &mut self.chip().port;
            !port.rts() && !port.irq()
        }
    }

    fn run(kind: Kind) -> Run {
        let mut run = Run::new(kind);
        run.raise();
        run.go();
        run
    }

    #[test]
    fn a_chip_that_answers_ends_well_with_its_version() {
        let mut run = run(Kind::Answers);
        assert_eq!(run.done, Some(true), "{:?}", run.lines);
        assert!(run.said("manufacturer 305"), "{:?}", run.lines);
        assert!(run.said("subversion 0x6119"));
        assert!(!run.rts_early, "RTS was up before BT_ON");
        assert!(run.off(), "the port was left on");
    }

    #[test]
    fn a_chip_that_raises_cts_after_our_rts_is_waited_for() {
        // The model drives CTS only once it sees RTS: a wait that skipped it would send into
        // a chip that does not listen.
        let mut run = Run::new(Kind::NoCts);
        run.raise();
        run.go();
        assert_eq!(run.done, Some(false));
        assert!(
            run.said("no CTS"),
            "a command was sent with no CTS: {:?}",
            run.lines
        );
        assert!(
            run.chip().port.sent.is_empty(),
            "a command was sent with no CTS"
        );
        assert!(run.off());
    }

    #[test]
    fn cts_before_the_power_stops_the_start() {
        let run = run(Kind::Powered);
        assert_eq!(run.done, Some(false));
        assert!(run.said("CTS is up before BT_ON"));
    }

    #[test]
    fn a_silent_chip_is_given_two_seconds() {
        let run = run(Kind::Silent);
        assert_eq!(run.done, Some(false));
        assert!(run.said("no answer from the chip"), "{:?}", run.lines);
        assert!(
            run.now < 150 * MS + 2_300 * MS,
            "the wait had no end: {} {:?}",
            run.now,
            run.lines
        );
    }

    #[test]
    fn rubbish_ends_the_start() {
        let mut run = run(Kind::Rubbish);
        assert_eq!(run.done, Some(false));
        assert!(run.said("the bytes of the chip"), "{:?}", run.lines);
        assert!(run.off());
    }

    #[test]
    fn a_status_of_error_ends_the_start() {
        let run = run(Kind::Refuses);
        assert_eq!(run.done, Some(false));
        assert!(run.said("status 0x0c"), "{:?}", run.lines);
    }

    #[test]
    fn stray_bytes_and_other_events_are_counted_and_skipped() {
        let mut run = Run::new(Kind::Chatty);
        run.raise();
        // The stray bytes arrive before CTS is looked at.
        run.chip().advance(5 * MS);
        run.go();
        assert_eq!(run.done, Some(true), "{:?}", run.lines);
        assert!(run.said("3 stray bytes"), "{:?}", run.lines);
        assert_eq!(run.machine.counts().other_events, 2);
    }

    #[test]
    fn a_refusal_of_the_power_ends_the_start() {
        let mut run = Run::new(Kind::Answers);
        run.with(|m, now, log| m.start(now, log));
        run.with(|m, now, log| m.raised(false, now, log));
        assert_eq!(run.done, Some(false));
    }

    #[test]
    fn radio_power_that_never_answers_ends_the_start() {
        let mut run = Run::new(Kind::Answers);
        run.with(|m, now, log| m.start(now, log));
        run.go();
        assert_eq!(run.done, Some(false));
        assert!(run.said("radio-power did not answer"), "{:?}", run.lines);
        assert!(run.now <= RAISE_NS + MS);
    }

    #[test]
    fn an_empty_timeout_keeps_the_interrupt_masked_until_its_wait_ends() {
        let mut run = Run::new(Kind::Silent);
        run.raise();
        while !matches!(run.machine.state, State::Reset) {
            run.step();
        }
        // The command has left and its interrupt is open.
        run.chip().advance(5 * MS);
        run.chip().port.raise_empty_timeout();
        run.open = true;
        run.step();
        assert!(!run.open, "the interrupt was opened with the timeout up");
        run.step();
        run.step();
        run.step();
        run.step();
        assert!(run.open, "the interrupt stayed shut");
        assert_eq!(run.machine.port().empty_timeouts(), 1);
    }

    #[test]
    fn a_cause_that_never_clears_ends_the_start_and_stays_masked() {
        for cause in [0x00, 0x01, 0x0a] {
            let mut run = Run::new(Kind::Silent);
            run.raise();
            while !matches!(run.machine.state, State::Reset) {
                run.step();
            }
            run.chip().port.stuck_cause = Some(cause);
            run.open = true;
            run.go();
            for _ in 0..100 {
                run.step();
            }
            assert_eq!(run.done, Some(false));
            assert!(run.said("IIR="), "{:?}", run.lines);
            assert!(
                !run.open && run.late_wakes == 0,
                "the interrupt was opened after an error"
            );
            assert!(run.machine.counts().interrupts <= IDLE_WAKES);
        }
    }

    #[test]
    fn a_register_that_does_not_read_back_ends_the_start() {
        let mut run = Run::new(Kind::Answers);
        run.chip().port.stuck_mcr = MCR_AFE;
        run.raise();
        assert_eq!(run.done, Some(false));
        assert!(run.said("MCR holds"), "{:?}", run.lines);
    }
}
