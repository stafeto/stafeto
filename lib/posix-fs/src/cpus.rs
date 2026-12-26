// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The text the system shows of its CPUs: `/proc/stat`, `/proc/cpuinfo` and
//! the names of the directories of `/sys/devices/system/cpu`.

use core::fmt::Write;

/// The time of one CPU in hundredths of a second since it started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Times {
    pub user: u64,
    pub system: u64,
    pub idle: u64,
}

/// The idle time of all the CPUs of `rows` together: the second number of
/// `/proc/uptime`.
pub fn idle(rows: &[Times]) -> u64 {
    rows.iter().map(|row| row.idle).sum()
}

/// The lines of `/proc/stat` for the CPUs of `rows`: the sum first, then one
/// line for each. The fields are user, nice, system, idle, iowait, irq,
/// softirq, steal, guest and guest_nice.
pub fn stat(out: &mut impl Write, rows: &[Times]) -> core::fmt::Result {
    let mut sum = Times::default();
    for row in rows {
        sum.user += row.user;
        sum.system += row.system;
        sum.idle += row.idle;
    }
    writeln!(
        out,
        "cpu  {} 0 {} {} 0 0 0 0 0 0",
        sum.user, sum.system, sum.idle
    )?;
    for (i, row) in rows.iter().enumerate() {
        writeln!(
            out,
            "cpu{i} {} 0 {} {} 0 0 0 0 0 0",
            row.user, row.system, row.idle
        )?;
    }
    Ok(())
}

/// `/proc/cpuinfo`: one record for each of `cpus` CPUs, in the shape of
/// Linux's on aarch64, with the numbers htop and the scripts that count
/// "processor" lines read.
pub fn cpuinfo(out: &mut impl Write, cpus: usize) -> core::fmt::Result {
    for i in 0..cpus {
        write!(
            out,
            "processor\t: {i}\nBogoMIPS\t: 50.00\nFeatures\t: fp asimd\n\
             CPU implementer\t: 0x41\nCPU architecture: 8\nCPU variant\t: 0x0\n\
             CPU part\t: 0xd03\nCPU revision\t: 4\n\n"
        )?;
    }
    Ok(())
}

/// The name `cpuN` of CPU `cpu`, below 100, into `out`: its length.
pub fn directory_name(cpu: usize, out: &mut [u8]) -> usize {
    out[..3].copy_from_slice(b"cpu");
    let mut at = 3;
    if cpu >= 10 {
        out[at] = b'0' + (cpu / 10 % 10) as u8;
        at += 1;
    }
    out[at] = b'0' + (cpu % 10) as u8;
    at + 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;

    #[test]
    fn thirty_two_cpus_each_have_a_line_of_stat() {
        let rows: [Times; 32] = core::array::from_fn(|i| Times {
            user: i as u64,
            system: 1,
            idle: 2,
        });
        let mut text = String::new();
        stat(&mut text, &rows).unwrap();
        assert_eq!(text.lines().count(), 33);
        assert_eq!(text.lines().next(), Some("cpu  496 0 32 64 0 0 0 0 0 0"));
        assert_eq!(text.lines().last(), Some("cpu31 31 0 1 2 0 0 0 0 0 0"));
    }

    #[test]
    fn the_idle_time_of_uptime_is_summed_over_the_cpus() {
        let row = |user, idle| Times {
            user,
            system: 0,
            idle,
        };
        // One CPU busy the whole time takes nothing from the idle time of the other.
        assert_eq!(idle(&[row(100, 0), row(0, 100)]), 100);
        assert_eq!(idle(&[row(0, 100), row(0, 100)]), 200);
    }

    #[test]
    fn thirty_two_cpus_each_have_a_record_of_cpuinfo() {
        let mut text = String::new();
        cpuinfo(&mut text, 32).unwrap();
        assert_eq!(
            text.lines().filter(|l| l.starts_with("processor")).count(),
            32
        );
        assert!(text.contains("processor\t: 31\n"));
    }

    #[test]
    fn a_directory_of_a_cpu_has_one_or_two_digits() {
        let mut out = [0; 8];
        for (cpu, name) in [(0, "cpu0"), (9, "cpu9"), (10, "cpu10"), (31, "cpu31")] {
            let len = directory_name(cpu, &mut out);
            assert_eq!(&out[..len], name.as_bytes());
        }
    }
}
