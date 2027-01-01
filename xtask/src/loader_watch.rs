// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What a run through the EFI loader says before the kernel starts (stafeto#1838).
//!
//! The loader ends a failed run with a fixed marker and powers the machine off, or waits for
//! good; a run that waits for a line of the kernel has nothing left to wait for. One failure is
//! the host's: the firmware's NVMe command times out, the loader cannot read its file and
//! refuses. One run of one process of xtask gets one new boot for that, said in the output and in
//! the summary with its row. Every other failure of the loader, a second time-out and a second
//! row with a time-out fail.
//!
//! The loader itself asks the firmware twice more after a time-out (stafeto#1849), so this new
//! boot is for a stall that outlasts those repeats.

use std::cell::RefCell;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The line the loader ends a failed run with (`boot/efi-loader`, `FAILED_MARKER`).
pub const FAILED_MARKER: &str = "STAFETO-EFI-LOADER-FAILED";

/// What the firmware says when one of its NVMe commands gets no answer in its time.
const NVME_TIMEOUT: &str = "NvmExpressPassThru: Timeout occurs for an NVMe command";

/// How long a run that waits for the machine's end has after the marker: the loader stays 5 s
/// before it powers off.
pub const AFTER_FAILURE: Duration = Duration::from_secs(20);

/// The row that was given the one new boot of this process of xtask.
pub static NEW_BOOT: OnceLock<String> = OnceLock::new();

thread_local! {
    /// The name of the job or step of ci this thread runs.
    static ROW: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Runs `f` as the row `name`.
pub fn in_row<T>(name: &str, f: impl FnOnce() -> T) -> T {
    let before = ROW.replace(Some(name.to_owned()));
    let result = f();
    ROW.set(before);
    result
}

/// The row this thread runs: the job or step of ci, or the command of xtask outside them.
fn row() -> String {
    ROW.with_borrow(Clone::clone).unwrap_or_else(|| {
        let args: Vec<String> = std::env::args().skip(1).collect();
        format!("xtask {}", args.join(" "))
    })
}

/// The line of the summary of a run of ci, when a boot was made again.
pub fn new_boot_summary() -> Option<String> {
    summary(&NEW_BOOT)
}

fn summary(given: &OnceLock<String>) -> Option<String> {
    given.get().map(|row| {
        format!(
            "EFI-NEW-BOOT: 1 boot made again after a time-out of the firmware's NVMe command, in the row {row}"
        )
    })
}

/// What the lines of one run have said of its loader.
#[derive(Default)]
pub struct Loader {
    nvme_timeout: bool,
    refused_for_timeout: bool,
    booted: bool,
    /// When the marker came.
    failed: Option<Instant>,
}

impl Loader {
    pub fn line(&mut self, line: &str) {
        self.nvme_timeout |= line.contains(NVME_TIMEOUT);
        self.refused_for_timeout |=
            line.contains("efi-loader: refused:") && line.contains("UEFI Error TIMEOUT");
        self.booted |= crate::is_booting(line);
        if line.contains(FAILED_MARKER) {
            self.failed.get_or_insert_with(Instant::now);
        }
    }

    pub fn failed(&self) -> Option<Instant> {
        self.failed
    }

    /// Whether the run gets the new boot of `given` now. A true answer is given once for one
    /// `given`, names this row in it and clears the facts of the failed boot.
    pub fn take_new_boot(&mut self, given: &OnceLock<String>) -> bool {
        let due = self.failed.is_some()
            && self.nvme_timeout
            && self.refused_for_timeout
            && !self.booted
            && given.set(row()).is_ok();
        if due {
            *self = Loader::default();
        }
        due
    }
}

/// What the host says of its disk: the pressure of input and output and the memory not yet
/// written back, where the host tells them.
pub fn host_disk() -> String {
    let mut said = Vec::new();
    if let Ok(io) = std::fs::read_to_string("/proc/pressure/io") {
        said.extend(io.lines().map(|l| format!("io {l}")));
    }
    if let Ok(memory) = std::fs::read_to_string("/proc/meminfo") {
        said.extend(
            memory
                .lines()
                .filter(|l| l.starts_with("Dirty:") || l.starts_with("Writeback:"))
                .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")),
        );
    }
    if said.is_empty() {
        "this host tells nothing of its disk".to_owned()
    } else {
        said.join("; ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMED_OUT: [&str; 3] = [
        "NvmExpressPassThru: Timeout occurs for an NVMe command.",
        "efi-loader: refused: cannot open stafeto\\Image: UEFI Error TIMEOUT: ()",
        FAILED_MARKER,
    ];

    fn read(lines: &[&str]) -> Loader {
        let mut loader = Loader::default();
        lines.iter().for_each(|l| loader.line(l));
        loader
    }

    #[test]
    fn a_time_out_of_the_firmware_before_the_kernel_gives_one_new_boot() {
        let given = OnceLock::new();
        assert_eq!(summary(&given), None);
        let mut loader = read(&TIMED_OUT);
        assert!(in_row("efi one", || loader.take_new_boot(&given)));
        assert!(loader.failed().is_none());
        TIMED_OUT.iter().for_each(|l| loader.line(l));
        assert!(!loader.take_new_boot(&given));
        assert!(loader.failed().is_some());
        // Another row of the same process that needs a new boot gets none.
        assert!(!in_row("efi two", || read(&TIMED_OUT).take_new_boot(&given)));
        let said = summary(&given).unwrap();
        assert!(said.ends_with("in the row efi one"), "{said}");
    }

    #[test]
    fn every_other_failure_of_the_loader_gives_no_new_boot() {
        let other = "efi-loader: refused: stafeto\\Image is no arm64 Image";
        let cases: [&[&str]; 5] = [
            &[other, FAILED_MARKER],
            // A time-out the firmware got over, and then a refusal for another reason.
            &[TIMED_OUT[0], other, FAILED_MARKER],
            // A time-out of another protocol of the firmware.
            &[TIMED_OUT[1], FAILED_MARKER],
            // After the first line of the kernel.
            &[
                "stafeto 0.12.0 booting",
                TIMED_OUT[0],
                TIMED_OUT[1],
                FAILED_MARKER,
            ],
            // No marker yet.
            &[TIMED_OUT[0], TIMED_OUT[1]],
        ];
        for lines in cases {
            assert!(!read(lines).take_new_boot(&OnceLock::new()), "{lines:?}");
        }
    }

    /// The marker is the loader's own.
    #[test]
    fn the_marker_is_the_one_the_loader_prints() {
        let source = include_str!("../../boot/efi-loader/src/main.rs");
        assert!(source.contains(&format!("\"{FAILED_MARKER}\"")));
    }
}
