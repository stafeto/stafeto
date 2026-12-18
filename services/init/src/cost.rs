// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The lines of the report of the CPU time of the records (feature `cost`, which only the images
//! of the measurement of where the time of a request goes turn on): every `PERIOD_NS` init
//! prints, from the time the kernel keeps for each process (`object_info` PROCESS_TIME), the ticks
//! of the counter every record's process has run since it started and the part of them it spent
//! in the kernel, and for each CPU the ticks since it started, those it slept in `wfi` and those
//! its entries from EL0 spent in the kernel. The numbers only grow: a reader takes the lines of
//! two reports and subtracts. A line is at most 63 bytes, so it is one write of the console and
//! comes whole whatever else prints. Without the feature the image has no timer, no line and no
//! call for them.
//!
//! ```text
//! init: cost at 123456789 hz 1000000000
//! init: cost net 5100000000 2300000000
//! init: cost cpu0 9900000000 1200000000 3100000000
//! ```

use core::fmt;

/// The time between two reports, in nanoseconds.
pub const PERIOD_NS: u64 = 10_000_000_000;

/// The first line of a report: the time on init's clock and the frequency of the counter, so
/// that a reader turns ticks into time.
pub fn head(now_ns: u64, hz: u64) -> impl fmt::Display {
    struct Head(u64, u64);
    impl fmt::Display for Head {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "init: cost at {} hz {}", self.0, self.1)
        }
    }
    Head(now_ns, hz)
}

/// The line of a record: its name, the ticks its process has run and those in the kernel. A
/// process that cannot be read (it ended between the look and the call) says `gone`.
pub fn row(name: &str, times: Option<(u64, u64)>) -> impl fmt::Display + '_ {
    struct Row<'a>(&'a str, Option<(u64, u64)>);
    impl fmt::Display for Row<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.1 {
                Some((ran, system)) => write!(f, "init: cost {} {ran} {system}", self.0),
                None => write!(f, "init: cost {} gone", self.0),
            }
        }
    }
    Row(name, times)
}

/// The line of the serial of a record's process in the samples of the program counter (feature
/// `pc-capture`, kernel feature `stamps-pc`): the program of the record and the serial.
#[cfg(feature = "pc-capture")]
pub fn pc_serial(program: &str, serial: u16) -> impl fmt::Display + '_ {
    struct Serial<'a>(&'a str, u16);
    impl fmt::Display for Serial<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "init: cost pcserial {} {}", self.0, self.1)
        }
    }
    Serial(program, serial)
}

/// The line of a CPU: the ticks since it started, those it was idle and those its entries from
/// EL0 spent in the kernel.
pub fn cpu(index: u64, since: u64, idle: u64, system: u64) -> impl fmt::Display {
    struct Cpu(u64, u64, u64, u64);
    impl fmt::Display for Cpu {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                f,
                "init: cost cpu{} {} {} {}",
                self.0, self.1, self.2, self.3
            )
        }
    }
    Cpu(index, since, idle, system)
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::string::ToString;

    #[test]
    fn the_lines_name_the_numbers_in_order_and_fit_one_write() {
        assert_eq!(
            head(123, 1_000_000_000).to_string(),
            "init: cost at 123 hz 1000000000"
        );
        assert_eq!(row("net", Some((5, 2))).to_string(), "init: cost net 5 2");
        assert_eq!(row("net", None).to_string(), "init: cost net gone");
        let widest = cpu(7, u64::MAX, u64::MAX, u64::MAX).to_string();
        assert_eq!(
            widest,
            std::format!("init: cost cpu7 {m} {m} {m}", m = u64::MAX)
        );
        assert!(widest.len() + 1 <= 96);
        #[cfg(feature = "pc-capture")]
        assert_eq!(
            pc_serial("netd", 7).to_string(),
            "init: cost pcserial netd 7"
        );
        let name = row("datafs-long-name-of-a-record", Some((u64::MAX, u64::MAX))).to_string();
        assert!(name.len() < 96);
    }
}
