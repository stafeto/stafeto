// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Which images arm the kernel's watchdog (stafeto#998), and what follows for a run of one.
//!
//! An image that goes to a machine nobody watches arms it: every image whose table is no probe's
//! (init::table::IMAGE: the image that ships and those of EC2), and the images of the release
//! whose table is a probe's by its name (`table-base`: the base and full images; `pi5-shell-net`).
//! `ships` says so from the features of init, and `write_boot_image_files` adds init's feature
//! `watchdog`, so a new list of programs needs no line of its own.
//!
//! A panic resets such a machine, so QEMU runs them with `-no-reboot`: the run ends at the report,
//! and a probe that waits for a line of the first boot cannot take it from a second one. The
//! probes of the reset say that they want the reboot (`reboots`).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{LazyLock, Mutex, PoisonError};

use crate::ImageProgram;

/// The features of init whose image arms nothing through `ships`, each the start of a name:
/// `end-` and `wdog-arm-`, the probes of the kernel's end, where init ends or arms before its
/// table; `table-never-policy`, the probe of the policy of silent services, which has the kind of
/// the AWS image to have its policy.
const EXCEPTED: [&str; 3] = ["end-", "wdog-arm-", "table-never-policy"];

/// Whether init with `features` goes to a machine that nobody watches.
pub fn ships(features: &[&str]) -> bool {
    if features
        .iter()
        .any(|f| EXCEPTED.iter().any(|e| f.starts_with(e)))
    {
        return false;
    }
    features
        .iter()
        .any(|f| f.starts_with("table-aws") || matches!(*f, "table-base" | "pi5-shell-net"))
        || !features.iter().any(|f| f.starts_with("table-"))
}

/// `programs` with init's feature `watchdog` where the image ships. A test's program under the
/// name `init` (the package `test-init` and the like) has no watchdog to arm.
pub fn arm(programs: &[ImageProgram]) -> Vec<ImageProgram> {
    let mut list = programs.to_vec();
    for program in list.iter_mut().filter(|p| p.1 == "init") {
        if ships(program.3) && !program.3.contains(&"watchdog") {
            let mut features = program.3.to_vec();
            features.push("watchdog");
            program.3 = Box::leak(features.into_boxed_slice());
        }
    }
    list
}

/// Whether init of `programs` is built to arm.
pub fn is_armed(programs: &[ImageProgram]) -> bool {
    programs
        .iter()
        .any(|p| p.1 == "init" && p.3.contains(&"watchdog"))
}

/// The variable `--no-watchdog` sets: the images of this run arm nothing.
const OFF_VARIABLE: &str = "STAFETO_NO_WATCHDOG";

/// Takes `--no-watchdog` out of the arguments: an image for a machine whose watchdog cannot be
/// turned off on a command line (the loader of the EFI images has none).
pub fn take_option(args: &mut Vec<String>) {
    let had = args.len();
    args.retain(|a| a != "--no-watchdog");
    if args.len() != had {
        // SAFETY: xtask is single-threaded here, before any command started a thread.
        unsafe { std::env::set_var(OFF_VARIABLE, "1") };
    }
}

/// Whether this run was asked for images that arm nothing.
pub fn off() -> bool {
    std::env::var(OFF_VARIABLE).as_deref() == Ok("1")
}

static FILES: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(Default::default);

fn files() -> std::sync::MutexGuard<'static, HashSet<PathBuf>> {
    FILES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `file` is an image that arms, or a disk that holds one.
pub fn record(file: &Path) {
    files().insert(file.to_owned());
}

/// The next runs of `file` follow its resets into the next boot.
pub fn reboots(file: &Path) {
    files().remove(file);
}

pub fn arms(file: &Path) -> bool {
    files().contains(file)
}

/// Adds `-no-reboot` to the command that runs `file`, if it arms.
pub fn keep_off(command: &mut Command, file: &Path) {
    if arms(file) {
        command.arg("-no-reboot");
    }
}
