// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The CPU times of a List reply. A caller reads in counter ticks the time of
//! a process it may signal (`signals::may_signal`, the rule of
//! `account_op::PROCESS_TIME`), and of any other process in whole hundredths
//! of a second, the unit of /proc. The time of the processes that ended is in
//! ticks for the superuser and in hundredths for everyone else.

use abi::time::Scale;
use proto_process::Credentials;

use crate::signals::may_signal;

/// A hundredth of a second, the clock tick of /proc.
const COARSE_NS: u64 = 10_000_000;

/// The time of a process of `target`'s credentials that has run `ticks`, as
/// `caller` reads it.
pub fn process_ticks(caller: Credentials, target: Credentials, ticks: u64, scale: Scale) -> u64 {
    shown(ticks, may_signal(caller, target, 0, false), scale)
}

/// The time the ended processes have run, `ticks`, as `caller` reads it.
pub fn ended_ticks(caller: Credentials, ticks: u64, scale: Scale) -> u64 {
    shown(ticks, caller.euid == 0, scale)
}

/// `ticks` as they are with `full`, else the first tick of the last whole
/// hundredth of a second they reach: the same number of hundredths.
fn shown(ticks: u64, full: bool, scale: Scale) -> u64 {
    if full || cfg!(feature = "break-list-full-ticks") {
        return ticks;
    }
    scale.ns_to_ticks(scale.ticks_to_ns(ticks) / COARSE_NS * COARSE_NS)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The counters of the machines we run on, and two that divide badly.
    const RATES: [u64; 6] = [
        24_000_000,
        54_000_000,
        62_500_000,
        121_875_000,
        1_000_000_000,
        19_200_001,
    ];

    fn ids(uid: u32) -> Credentials {
        Credentials {
            uid,
            euid: uid,
            suid: uid,
            gid: uid,
            egid: uid,
            sgid: uid,
        }
    }

    fn hundredths(ticks: u64, scale: Scale) -> u64 {
        scale.ticks_to_ns(ticks) / COARSE_NS
    }

    #[test]
    fn a_caller_reads_in_ticks_the_processes_it_may_signal() {
        let scale = Scale::new(24_000_000).expect("a counter");
        assert_eq!(
            process_ticks(ids(1000), ids(1000), 1_234_567, scale),
            1_234_567
        );
        assert_eq!(
            process_ticks(ids(0), ids(1000), 1_234_567, scale),
            1_234_567
        );
        assert_eq!(ended_ticks(ids(0), 1_234_567, scale), 1_234_567);
    }

    #[test]
    fn another_process_is_read_in_whole_hundredths() {
        for hz in RATES {
            let scale = Scale::new(hz).expect("a counter");
            for ticks in [0, 1, hz / 100 - 1, hz / 100, hz / 100 + 1, hz * 3 + 12_345] {
                let got = process_ticks(ids(1000), ids(1001), ticks, scale);
                assert!(got <= ticks);
                assert_eq!(hundredths(got, scale), hundredths(ticks, scale));
                let first = scale.ns_to_ticks(hundredths(ticks, scale) * COARSE_NS);
                assert_eq!(got, first);
                assert_eq!(process_ticks(ids(1000), ids(0), ticks, scale), first);
            }
        }
    }

    #[test]
    fn the_time_of_ended_processes_is_in_hundredths_but_for_the_superuser() {
        for hz in RATES {
            let scale = Scale::new(hz).expect("a counter");
            let ticks = hz * 7 + hz / 100 + 321;
            let got = ended_ticks(ids(1000), ticks, scale);
            assert_eq!(got, scale.ns_to_ticks(701 * COARSE_NS));
        }
    }

    /// What `/proc/stat` adds up never falls as a process leaves the live
    /// ones for the account of the ended.
    #[test]
    fn the_sum_of_the_times_never_falls_as_a_process_ends() {
        for hz in RATES {
            let scale = Scale::new(hz).expect("a counter");
            for (ended, ran) in [(0, 1), (hz / 100 - 1, 1), (hz / 150, hz / 150)] {
                let before = ended_ticks(ids(1000), ended, scale)
                    + process_ticks(ids(1000), ids(1001), ran, scale);
                let after = ended_ticks(ids(1000), ended + ran, scale);
                assert!(hundredths(after, scale) >= hundredths(before, scale));
            }
        }
    }
}
