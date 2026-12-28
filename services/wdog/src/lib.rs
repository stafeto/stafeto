// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the power service of the Raspberry Pi 5 decides apart from the device and the calls:
//! tested on the host.

#![no_std]

/// The count of seconds in `bytes`: digits, then at most white space; None for anything else.
pub fn parse_limit(bytes: &[u8]) -> Option<u64> {
    let end = bytes
        .iter()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(bytes.len());
    let (digits, rest) = bytes.split_at(end);
    if digits.is_empty() || digits.len() > 9 || !rest.iter().all(u8::is_ascii_whitespace) {
        return None;
    }
    digits.iter().try_fold(0u64, |n, d| {
        n.checked_mul(10)?.checked_add(u64::from(d - b'0'))
    })
}

/// The limit when the file of the image cannot be read: an unattended board must come back.
pub const DEFAULT_LIMIT_S: u64 = 600;

/// What the service found at `/etc/wdog-limit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitFile<'a> {
    /// There is no such file: no limit.
    Missing,
    /// It exists and cannot be opened or read, or the file service is not there.
    Unreadable,
    /// Its bytes.
    Bytes(&'a [u8]),
}

/// The limit in seconds, 0 for none. A missing file and a count of 0 mean no limit; a file that
/// cannot be read, or holds no count, means the default, since a board left alone must reset.
pub fn limit_seconds(file: LimitFile<'_>) -> u64 {
    match file {
        LimitFile::Missing => 0,
        LimitFile::Unreadable => DEFAULT_LIMIT_S,
        LimitFile::Bytes(bytes) => parse_limit(bytes).unwrap_or(DEFAULT_LIMIT_S),
    }
}

/// Whether the time limit has passed: `since_boot_ns` is the clock itself (the counter counts from
/// the boot), so a restart of the service never starts the limit again.
pub fn limit_passed(since_boot_ns: u64, limit_s: u64) -> bool {
    limit_s != 0 && since_boot_ns >= limit_s.saturating_mul(1_000_000_000)
}

/// Whether the power service feeds the watchdog at this step: init answered the last HEARTBEAT
/// with status 0 (`beat_answered`) and the time limit from the boot has not passed. The limit wins
/// over the answer, and the answer is the only proof of health the feed needs: the look at
/// `/run/reboot`, the file service and the programs have no part in it.
pub fn may_feed(since_boot_ns: u64, limit_s: u64, beat_answered: bool) -> bool {
    beat_answered && !limit_passed(since_boot_ns, limit_s)
}

/// How old the stamp of the last finished look at `/run/reboot` may get before the step of the
/// service lends the looking thread the service's own level (see `poll_overdue`).
pub const POLL_STALE_NS: u64 = 5_000_000_000;

/// Whether the thread that looks for `/run/reboot` is overdue: its last finished look is older
/// than `POLL_STALE_NS`. A thread below the programs that a busy program starves never finishes a
/// look, and the step lends it the level until it does.
pub fn poll_overdue(now_ns: u64, last_look_ns: u64) -> bool {
    now_ns.saturating_sub(last_look_ns) > POLL_STALE_NS
}

/// The looks in a row that find the channel of the file service closed before the service asks for
/// the shutdown: the file service is gone (it is never restarted) and the reset request could
/// never come again. Any other failure (a passing shortage of memory or slots) counts for nothing.
pub const LOOK_FAILS_MAX: u32 = 10;

/// The seconds from the boot during which a file service that has not answered once is still
/// taken to be starting.
pub const LOOK_GRACE_NS: u64 = 60_000_000_000;

/// What one look at `/run/reboot` found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    /// The file exists: the shell asked for the reset.
    Found,
    /// The file service answered that there is no such file.
    NoFile,
    /// Any other error that leaves the channel of the file service open: no count.
    Failed,
    /// The look failed and the channel of the file service is closed: its peer is gone.
    Closed,
}

/// What the service does after a look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Nothing,
    /// Ask init for the shutdown with kind reset: the shell asked for it.
    Reboot,
    /// Ask init for the shutdown with kind reset: the file service is gone for good.
    FilesLost,
}

/// The looks of the service, in order.
#[derive(Debug, Clone, Copy, Default)]
pub struct Looks {
    failed: u32,
    answered: bool,
}

impl Looks {
    pub const fn new() -> Looks {
        Looks {
            failed: 0,
            answered: false,
        }
    }

    /// Takes a look finished `since_boot_ns` after the boot. Failures count once the file service
    /// has answered a look, or the grace of `LOOK_GRACE_NS` after the boot has passed: a file
    /// service that starts slowly does not end the system.
    pub fn record(&mut self, look: Look, since_boot_ns: u64) -> Verdict {
        match look {
            Look::Found => {
                self.answered = true;
                self.failed = 0;
                Verdict::Reboot
            }
            Look::NoFile => {
                self.answered = true;
                self.failed = 0;
                Verdict::Nothing
            }
            Look::Failed => Verdict::Nothing,
            Look::Closed => {
                if !self.answered && since_boot_ns < LOOK_GRACE_NS {
                    return Verdict::Nothing;
                }
                self.failed += 1;
                if self.failed >= LOOK_FAILS_MAX {
                    Verdict::FilesLost
                } else {
                    Verdict::Nothing
                }
            }
        }
    }
}

/// What the service does at its start about the file service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesPlan {
    /// No file service (the connection failed): no reset request, the default limit.
    NoFiles,
    /// Both sessions are there: the look thread runs.
    Watch,
    /// The first session is there and the second, with which the service asks whether the file
    /// service is gone, is not: the service ends with an error, since a dead file service would
    /// never be seen and the board would be fed with no way to reset it.
    Refuse,
}

/// The plan for the sessions the start made.
pub fn files_plan(files: bool, probe: bool) -> FilesPlan {
    match (files, probe) {
        (false, _) => FilesPlan::NoFiles,
        (true, true) => FilesPlan::Watch,
        (true, false) => FilesPlan::Refuse,
    }
}

/// The status register of the SoC's temperature sensor, in the page of the AVS monitor of the
/// BCM2712 (`avs-monitor@7d542000`): bit 10 says that the code in bits 9:0 is valid, as the
/// ISC-licensed driver of OpenBSD reads it (`bcm2711_tmon.c`).
pub const TSENS_STATUS: usize = 0x200;
const TSENS_VALID: u32 = 1 << 10;

/// The temperature in thousandths of a degree Celsius that the status word gives, or None while
/// the word holds no valid code. The two numbers are the `coefficients` of the `cpu-thermal`
/// zone in the device tree of the Raspberry Pi 5.
pub fn soc_millicelsius(status: u32) -> Option<i32> {
    (status & TSENS_VALID != 0).then(|| 450_000 - 550 * (status & 0x3ff) as i32)
}

/// The change of temperature that earns a new line in the log. Readings a second apart differ by
/// some 3 degrees on an idle Raspberry Pi 5, so a smaller step would log the noise.
pub const TEMPERATURE_STEP: i32 = 5000;

/// Whether `now` is told: the first reading, and each one a step away from the last told.
pub fn temperature_told(last: Option<i32>, now: i32) -> bool {
    last.is_none_or(|last| now.abs_diff(last) >= TEMPERATURE_STEP as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_word_gives_the_temperature_of_the_tree_s_coefficients() {
        assert_eq!(soc_millicelsius(TSENS_VALID | 731), Some(47_950));
        assert_eq!(
            soc_millicelsius(0xffff_0000 | TSENS_VALID | 731),
            Some(47_950)
        );
        assert_eq!(soc_millicelsius(TSENS_VALID | 0x3ff), Some(-112_650));
        assert_eq!(soc_millicelsius(731), None);
    }

    #[test]
    fn a_temperature_is_told_at_first_and_after_a_step() {
        assert!(temperature_told(None, 47_950));
        assert!(!temperature_told(Some(47_950), 52_400));
        assert!(temperature_told(Some(47_950), 52_950));
        assert!(!temperature_told(Some(47_950), 43_500));
        assert!(temperature_told(Some(47_950), 42_950));
    }

    #[test]
    fn a_count_of_seconds_with_white_space_after_it() {
        assert_eq!(parse_limit(b"600"), Some(600));
        assert_eq!(parse_limit(b"600\n"), Some(600));
        assert_eq!(parse_limit(b"0"), Some(0));
    }

    #[test]
    fn an_unreadable_file_or_one_without_a_count_means_the_default() {
        assert_eq!(limit_seconds(LimitFile::Missing), 0);
        assert_eq!(limit_seconds(LimitFile::Bytes(b"0\n")), 0);
        assert_eq!(limit_seconds(LimitFile::Bytes(b"120\n")), 120);
        assert_eq!(limit_seconds(LimitFile::Unreadable), 600);
        assert_eq!(limit_seconds(LimitFile::Bytes(b"")), 600);
        assert_eq!(limit_seconds(LimitFile::Bytes(b"soon")), 600);
    }

    #[test]
    fn the_limit_counts_from_the_boot_so_a_restart_does_not_start_it_again() {
        let s = 1_000_000_000;
        assert!(!limit_passed(599 * s, 600));
        assert!(limit_passed(600 * s, 600));
        // The service restarted at 700 s of the boot: the limit has passed already.
        assert!(limit_passed(700 * s, 600));
        assert!(!limit_passed(u64::MAX, 0));
        // A limit too large for the counter never passes.
        assert!(!limit_passed(5 * s, u64::MAX));
    }

    #[test]
    fn anything_else_is_no_limit() {
        for bad in [
            &b""[..],
            b"\n",
            b"x",
            b"60s",
            b"-1",
            b" 5",
            b"1234567890",
            b"6 0",
        ] {
            assert_eq!(parse_limit(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_look_that_stays_unfinished_for_more_than_five_seconds_is_overdue() {
        let s = 1_000_000_000;
        assert!(!poll_overdue(5 * s, 0));
        assert!(poll_overdue(5 * s + 1, 0));
        assert!(!poll_overdue(10 * s, 8 * s));
        // A stamp from the future (the clock read in another order) is not overdue.
        assert!(!poll_overdue(3 * s, 4 * s));
    }

    #[test]
    fn the_file_is_found_and_the_reset_is_asked() {
        let mut looks = Looks::new();
        assert_eq!(looks.record(Look::NoFile, 1), Verdict::Nothing);
        assert_eq!(looks.record(Look::Found, 2), Verdict::Reboot);
    }

    #[test]
    fn ten_failures_in_a_row_after_an_answer_ask_for_the_shutdown() {
        let mut looks = Looks::new();
        assert_eq!(looks.record(Look::NoFile, 1), Verdict::Nothing);
        for _ in 0..LOOK_FAILS_MAX - 1 {
            assert_eq!(looks.record(Look::Closed, 2), Verdict::Nothing);
        }
        assert_eq!(looks.record(Look::Closed, 2), Verdict::FilesLost);
    }

    #[test]
    fn a_failure_that_leaves_the_channel_open_counts_for_nothing() {
        let mut looks = Looks::new();
        looks.record(Look::NoFile, 1);
        for _ in 0..10 * LOOK_FAILS_MAX {
            assert_eq!(looks.record(Look::Failed, 2), Verdict::Nothing);
        }
        // And it neither starts nor resets the count of closed looks.
        for _ in 0..LOOK_FAILS_MAX - 1 {
            assert_eq!(looks.record(Look::Closed, 3), Verdict::Nothing);
            assert_eq!(looks.record(Look::Failed, 3), Verdict::Nothing);
        }
        assert_eq!(looks.record(Look::Closed, 3), Verdict::FilesLost);
    }

    #[test]
    fn an_answer_between_failures_starts_the_count_again() {
        let mut looks = Looks::new();
        looks.record(Look::NoFile, 1);
        for _ in 0..LOOK_FAILS_MAX - 1 {
            looks.record(Look::Closed, 2);
        }
        assert_eq!(looks.record(Look::NoFile, 3), Verdict::Nothing);
        for _ in 0..LOOK_FAILS_MAX - 1 {
            assert_eq!(looks.record(Look::Closed, 4), Verdict::Nothing);
        }
        assert_eq!(looks.record(Look::Closed, 4), Verdict::FilesLost);
    }

    #[test]
    fn a_file_service_that_starts_slowly_does_not_end_the_system() {
        let mut looks = Looks::new();
        for _ in 0..100 {
            assert_eq!(
                looks.record(Look::Closed, LOOK_GRACE_NS - 1),
                Verdict::Nothing
            );
        }
        // Past the grace with no answer ever, the failures count.
        for _ in 0..LOOK_FAILS_MAX - 1 {
            assert_eq!(looks.record(Look::Closed, LOOK_GRACE_NS), Verdict::Nothing);
        }
        assert_eq!(
            looks.record(Look::Closed, LOOK_GRACE_NS),
            Verdict::FilesLost
        );
    }

    #[test]
    fn the_feed_needs_init_s_answer_and_a_limit_that_has_not_passed() {
        let s = 1_000_000_000;
        // An answered heartbeat and no limit, or a limit ahead: feed.
        assert!(may_feed(10 * s, 0, true));
        assert!(may_feed(10 * s, 600, true));
        // No answer, or an error: no feed, whatever the limit says.
        assert!(!may_feed(10 * s, 0, false));
        assert!(!may_feed(10 * s, 600, false));
        // The limit from the boot wins over an answer, and over a restart at any later time.
        assert!(!may_feed(600 * s, 600, true));
        assert!(!may_feed(900 * s, 600, true));
        assert!(!may_feed(900 * s, 600, false));
    }

    #[test]
    fn a_missing_second_session_ends_the_start() {
        assert_eq!(files_plan(true, true), FilesPlan::Watch);
        assert_eq!(files_plan(true, false), FilesPlan::Refuse);
        assert_eq!(files_plan(false, false), FilesPlan::NoFiles);
        assert_eq!(files_plan(false, true), FilesPlan::NoFiles);
    }
}
