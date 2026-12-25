// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `gdbstub --serial`: the protocol on the terminal of standard input, a
//! serial line of the console. The terminal passes every byte through while
//! the session runs and gets its mode back after it. The kernel log and the
//! output of other programs share the line: the debugger skips what comes
//! between packets, and a packet they cut is sent again, so the session keeps
//! acknowledgements.
//!
//! The idle limit holds on every line, `--serial` or not: a program that
//! stands with no packets for that long is let go, so that none stands for
//! ever behind a debugger that went silent.

use proto_tty::{
    ECHO, ECHONL, ICANON, ICRNL, IEXTEN, IGNCR, INLCR, ISIG, ISTRIP, NCCS, OPOST, VMIN, VTIME,
};

/// The idle limit with no `--idle`, in seconds.
pub const IDLE_SECONDS: u64 = 30 * 60;

/// The longest limit `--idle` takes, in seconds: a day.
pub const IDLE_MAX_SECONDS: u64 = 24 * 60 * 60;

/// The byte that gives up a serial line no debugger has spoken on (Ctrl-C).
/// After the first packet it is the debugger's interrupt.
pub const GIVE_UP: u8 = 0x03;

/// Whether `bytes` give up a line with `packets` packets so far: the byte
/// `GIVE_UP` before the first packet.
pub fn gives_up(bytes: &[u8], packets: u64) -> bool {
    packets == 0
        && bytes
            .iter()
            .take_while(|&&b| b != b'$')
            .any(|&b| b == GIVE_UP)
}

/// The command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub pid: u32,
    pub serial: bool,
    /// The idle limit in seconds.
    pub idle: u64,
}

/// `[--serial] [--idle SECONDS] PID`.
pub fn parse<'a>(mut words: impl Iterator<Item = &'a str>) -> Option<Options> {
    let mut serial = false;
    let mut idle = IDLE_SECONDS;
    let pid = loop {
        match words.next()? {
            "--serial" => serial = true,
            "--idle" => idle = words.next()?.parse().ok()?,
            word => break word.parse().ok()?,
        }
    };
    let whole = words.next().is_none() && (1..=IDLE_MAX_SECONDS).contains(&idle);
    whole.then_some(Options { pid, serial, idle })
}

/// relibc's `struct termios`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Termios {
    pub iflag: u32,
    pub oflag: u32,
    pub cflag: u32,
    pub lflag: u32,
    pub line: u8,
    pub cc: [u8; NCCS],
    pub ispeed: u32,
    pub ospeed: u32,
}

const _: () = assert!(size_of::<Termios>() == 60);

/// The flags of termios that `proto_tty` does not name (Linux).
const PARMRK: u32 = 0o10;
const IXON: u32 = 0o2000;
const BRKINT: u32 = 0o2;
const INPCK: u32 = 0o20;
const IXOFF: u32 = 0o10000;
const CSIZE: u32 = 0o60;
const CS8: u32 = 0o60;
const PARENB: u32 = 0o400;

/// The mode that passes every byte both ways: eight bits, no line editing,
/// no echo, no signals from characters, no mapping of CR and NL and no flow
/// control.
pub fn raw(mut mode: Termios) -> Termios {
    mode.iflag &= !(BRKINT | PARMRK | INPCK | ISTRIP | INLCR | IGNCR | ICRNL | IXON | IXOFF);
    mode.oflag &= !OPOST;
    mode.cflag = mode.cflag & !(CSIZE | PARENB) | CS8;
    mode.lflag &= !(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    mode.cc[VMIN] = 1;
    mode.cc[VTIME] = 0;
    mode
}

/// The idle limit. It counts while the program stands, from the stop or the
/// last packet: a running program makes the debugger silent, and the limit is
/// there so that no program is left stopped.
pub struct Idle {
    limit: u64,
    packets: u64,
    since: Option<u64>,
}

impl Idle {
    /// A limit of `limit` of the units `see` gets its time in.
    pub fn new(limit: u64) -> Self {
        Idle {
            limit,
            packets: 0,
            since: None,
        }
    }

    /// Takes the state of the session at `now`, with the packets it has had,
    /// and gives the moment the limit ends; `None` while the program runs.
    pub fn see(&mut self, now: u64, running: bool, packets: u64) -> Option<u64> {
        if running && !cfg!(feature = "break-serial-idle") {
            self.since = None;
        } else if self.since.is_none() || packets != self.packets {
            self.since = Some(now);
        }
        self.packets = packets;
        self.since.map(|since| since.saturating_add(self.limit))
    }
}

/// The terminal of standard input in raw mode. Its mode comes back when this
/// is dropped and on SIGHUP, SIGINT and SIGTERM; input not read by then is
/// thrown away, so that the debugger's last acknowledgement does not reach
/// the shell. SIGKILL leaves the raw mode (`stty sane` puts it right).
#[cfg(target_os = "none")]
pub struct Line;

#[cfg(target_os = "none")]
mod device {
    use super::{Line, Termios, raw};
    use core::cell::UnsafeCell;
    use core::ffi::c_int;

    /// tcsetattr: once the output written has gone, and the input that waits
    /// is thrown away.
    const TCSAFLUSH: c_int = 2;
    /// SIGHUP, SIGINT and SIGTERM.
    const ENDING: [c_int; 3] = [1, 2, 15];
    /// How long the last bytes of the debugger may take to arrive.
    const LAST_BYTES_US: u32 = 200_000;

    unsafe extern "C" {
        fn tcgetattr(fd: c_int, mode: *mut Termios) -> c_int;
        fn tcsetattr(fd: c_int, when: c_int, mode: *const Termios) -> c_int;
        fn tcgetpgrp(fd: c_int) -> c_int;
        fn getpgrp() -> c_int;
        fn signal(number: c_int, handler: extern "C" fn(c_int)) -> usize;
        fn usleep(microseconds: u32) -> c_int;
        fn _exit(status: c_int) -> !;
    }

    /// The mode before the raw one. Written once, before the raw mode and
    /// before any handler is set; read after that.
    struct Saved(UnsafeCell<Termios>);
    // SAFETY: as said at `Saved`.
    unsafe impl Sync for Saved {}
    static BEFORE: Saved = Saved(UnsafeCell::new(Termios {
        iflag: 0,
        oflag: 0,
        cflag: 0,
        lflag: 0,
        line: 0,
        cc: [0; proto_tty::NCCS],
        ispeed: 0,
        ospeed: 0,
    }));

    fn restore() {
        // SAFETY: the mode tcgetattr gave.
        unsafe { tcsetattr(0, TCSAFLUSH, BEFORE.0.get()) };
    }

    extern "C" fn ended(_: c_int) {
        restore();
        // SAFETY: _exit ends the process; the kernel closes the session.
        unsafe { _exit(1) }
    }

    impl Line {
        /// Puts the terminal of standard input into raw mode. It must be a
        /// terminal whose foreground group is this program's.
        pub fn open() -> Result<Self, &'static str> {
            // SAFETY: relibc's struct termios, writable; no handler reads it
            // yet.
            if unsafe { tcgetattr(0, BEFORE.0.get()) } != 0 {
                return Err("--serial needs a terminal on standard input");
            }
            // SAFETY: calls with no memory of the program.
            if unsafe { tcgetpgrp(0) != getpgrp() } {
                return Err("--serial must run in the foreground of its terminal");
            }
            for number in ENDING {
                // SAFETY: the handler calls async-signal-safe functions only.
                unsafe { signal(number, ended) };
            }
            // SAFETY: the mode is written, and read alone from here on.
            let mode = raw(unsafe { *BEFORE.0.get() });
            // SAFETY: a whole struct termios.
            if unsafe { tcsetattr(0, TCSAFLUSH, &mode) } != 0 {
                return Err("the terminal takes no raw mode");
            }
            Ok(Line)
        }
    }

    impl Drop for Line {
        fn drop(&mut self) {
            // SAFETY: a call with no memory of the program.
            unsafe { usleep(LAST_BYTES_US) };
            restore();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(line: &str) -> Option<Options> {
        parse(line.split_whitespace())
    }

    #[test]
    fn the_command_line_names_the_program_and_the_line() {
        let is = |serial, idle| {
            Some(Options {
                pid: 42,
                serial,
                idle,
            })
        };
        assert_eq!(options("42"), is(false, IDLE_SECONDS));
        assert_eq!(options("--serial 42"), is(true, IDLE_SECONDS));
        assert_eq!(options("--serial --idle 5 42"), is(true, 5));
        assert_eq!(options("--idle 86400 42"), is(false, IDLE_MAX_SECONDS));
        for wrong in [
            "",
            "--serial",
            "42 43",
            "--idle 0 42",
            "--idle 86401 42",
            "--serial --idle x 42",
            "--other 42",
        ] {
            assert_eq!(options(wrong), None, "{wrong:?}");
        }
    }

    #[test]
    fn the_raw_mode_passes_every_byte() {
        let cooked = Termios {
            iflag: BRKINT | ICRNL | IXON | IXOFF,
            oflag: OPOST,
            cflag: PARENB | 0o40,
            lflag: ISIG | ICANON | ECHO | IEXTEN,
            ..Termios::default()
        };
        let mode = raw(cooked);
        assert_eq!((mode.iflag, mode.oflag, mode.lflag), (0, 0, 0));
        assert_eq!(mode.cflag, CS8);
        assert_eq!((mode.cc[VMIN], mode.cc[VTIME]), (1, 0));
    }

    #[test]
    fn ctrl_c_gives_up_a_line_with_no_packet_yet() {
        assert!(gives_up(b"\x03", 0));
        assert!(gives_up(b"noise\x03$?#3f", 0));
        assert!(!gives_up(b"$X0,1:\x03#00", 0));
        assert!(!gives_up(b"\x03", 1));
        assert!(!gives_up(b"+", 0));
    }

    #[test]
    fn the_limit_counts_only_while_the_program_stands() {
        let mut idle = Idle::new(100);
        assert_eq!(idle.see(10, false, 0), Some(110));
        // A notice with no packet leaves the count.
        assert_eq!(idle.see(50, false, 0), Some(110));
        assert_eq!(idle.see(60, false, 1), Some(160));
        // It runs, and the debugger is silent.
        assert_eq!(idle.see(70, true, 2), None);
        assert_eq!(idle.see(900, true, 2), None);
        // A breakpoint: the count starts again.
        assert_eq!(idle.see(1000, false, 2), Some(1100));
    }
}
