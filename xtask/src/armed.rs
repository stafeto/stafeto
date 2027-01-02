// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Which images arm the kernel's watchdog (stafeto#998), and what follows for a run of one.
//!
//! An image that goes to a machine nobody watches arms it: every image whose table is no probe's
//! (init::table::IMAGE: the image that ships and those of EC2), and the images of the release
//! whose table is a probe's by its name (`table-base`: the base and full images; `pi5-shell-net`).
//! Every image for the Raspberry Pi 5 arms it too, the probes among them: a CPU that a device
//! access holds is named by this watchdog alone (stafeto#1905). The QEMU twins of those images
//! stay as their probes built them.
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

/// The features of init that build it for QEMU's virt machine, beside `table-pi5`:
/// `pi5-ctl-one` and `pi5-feed-probe` turn `pi5-qemu` on by themselves.
const ON_QEMU: [&str; 3] = ["pi5-qemu", "pi5-ctl-one", "pi5-feed-probe"];

/// Whether init with `features` is built for the board of the Raspberry Pi 5.
fn for_the_board(features: &[&str]) -> bool {
    features.contains(&"table-pi5") && !features.iter().any(|f| ON_QEMU.contains(f))
}

/// Whether init with `features` arms the watchdog: it goes to a machine that nobody watches, or
/// to the board.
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
        || for_the_board(features)
        || !features.iter().any(|f| f.starts_with("table-"))
}

/// `programs` with init's feature `watchdog` where the image ships. A test's program under the
/// name `init` (the package `test-init` and the like) has no watchdog to arm.
pub fn arm(programs: &[ImageProgram]) -> Vec<ImageProgram> {
    with_init_feature(programs, "watchdog")
}

/// The bytes only an init built with the feature `unarmed-mark` carries
/// (`init::table::DEBUG_UNARMED_MARK`).
pub const MARK: &[u8] = b"stafeto-debug-no-watchdog";

/// `programs` of a run with `--no-watchdog`: init's feature `unarmed-mark` where the image
/// ships, so that its disk says what it is wherever it goes.
pub fn mark_unarmed(programs: &[ImageProgram]) -> Vec<ImageProgram> {
    with_init_feature(programs, "unarmed-mark")
}

/// `programs` with `feature` added to init where the image ships.
pub(crate) fn with_init_feature(
    programs: &[ImageProgram],
    feature: &'static str,
) -> Vec<ImageProgram> {
    let mut list = programs.to_vec();
    for program in list.iter_mut().filter(|p| p.1 == "init") {
        if ships(program.3) && !program.3.contains(&feature) {
            let mut features = program.3.to_vec();
            features.push(feature);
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

/// The builds of a release refuse to run when the variable of `--no-watchdog` is set, whatever
/// its value: nobody watches the machines their images go to.
pub fn refuse_off(command: &str) -> Result<(), String> {
    if std::env::var_os(OFF_VARIABLE).is_some() {
        return Err(format!(
            "{command}: --no-watchdog ({OFF_VARIABLE}) is set; every image of a release arms the watchdog"
        ));
    }
    Ok(())
}

/// An image of a release, or a disk that holds it, arms the watchdog.
pub fn require(file: &Path) -> Result<(), String> {
    if !arms(file) {
        return Err(format!(
            "{}: an image of a release must arm the watchdog, and its init is built without it",
            file.display()
        ));
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_builds_of_a_release_refuse_an_unarmed_image() {
        // SAFETY: no other test reads or writes the variable.
        unsafe { std::env::set_var(OFF_VARIABLE, "1") };
        // An argument no command takes follows: a command without the refusal stops at it, and
        // builds nothing.
        let release = crate::release::build_command(&["--bogus".into()]);
        let pi5 = crate::pi5::run(&["--release-image".into(), "--bogus".into()]);
        let vpn = crate::aws::vpn_image::run(&["--bogus".into()]);
        // SAFETY: as above.
        unsafe { std::env::remove_var(OFF_VARIABLE) };
        for refused in [release, pi5, vpn] {
            let why = refused.expect_err("an unarmed release was built");
            assert!(why.contains("every image of a release arms"), "{why}");
        }
        assert!(refuse_off("release-build").is_ok());
    }

    /// A publishing command: its file and source, the head of its function, and whether it has to
    /// refuse the switch and to require an armed image.
    type Publishing = (&'static str, &'static str, &'static str, bool, bool);

    /// The commands that build or stage an image somebody else may run, each with the refusal
    /// of the switch and, where the image is made, the check that it arms. A new command of
    /// this kind has its line here. Those without a cheap way to stop (the staging of the EC2
    /// disks, `dist`) are held by this reading of their sources alone.
    const PUBLISHING: [Publishing; 6] = [
        (
            "release.rs",
            include_str!("release.rs"),
            "pub fn build(",
            true,
            true,
        ),
        (
            "release.rs",
            include_str!("release.rs"),
            "pub fn build_command(",
            true,
            false,
        ),
        // The builder of the board's images: of the release, whose callers refuse the switch
        // (`build` and `pi5 --release-image`), and of the debug image.
        (
            "pi5.rs",
            include_str!("pi5.rs"),
            "fn network_boot_files(",
            false,
            true,
        ),
        (
            "aws_release.rs",
            include_str!("aws_release.rs"),
            "pub(crate) fn stage_disks(",
            true,
            true,
        ),
        (
            "aws_vpn.rs",
            include_str!("aws_vpn.rs"),
            "pub(crate) fn run(",
            true,
            false,
        ),
        // The disk of the VPN image, for `run` and for the stage of a release.
        (
            "aws_vpn.rs",
            include_str!("aws_vpn.rs"),
            "fn build_checked(",
            false,
            true,
        ),
    ];

    #[test]
    fn every_publishing_command_holds_the_guard() {
        // The release of the board comes to the check through its builder.
        let source = include_str!("pi5.rs");
        let release = &source[source.find("pub fn release_boot_files(").expect("release")..];
        let release = &release[..release.find("\n}\n").expect("the end of the function")];
        assert!(release.contains("network_boot_files("), "{release}");
        let vpn = include_str!("aws_vpn.rs");
        for head in ["pub(crate) fn run(", "fn stage_release_disk("] {
            let body = &vpn[vpn.find(head).expect(head)..];
            let body = &body[..body.find("\n}\n").expect("the end of the function")];
            assert!(body.contains("build_checked("), "{head}: {body}");
        }
        for (file, source, head, refuses, requires) in PUBLISHING {
            let body = &source[source.find(head).expect(head)..];
            let body = &body[..body.find("\n}\n").expect("the end of the function")];
            let held = |word: &str, wanted: bool| !wanted || body.contains(word);
            assert!(
                held("armed::refuse_off(", refuses),
                "{file}: {head} takes --no-watchdog"
            );
            assert!(
                held("armed::require(", requires),
                "{file}: {head} does not require an armed image"
            );
        }
    }

    #[test]
    fn every_stage_and_release_of_a_disk_refuses_a_marked_one() {
        let source = include_str!("aws_release.rs");
        for head in ["pub(crate) fn stage_disks(", "pub(super) fn run("] {
            let body = &source[source.find(head).expect(head)..];
            let body = &body[..body.find("\n}\n").expect("the end of the function")];
            assert!(
                body.contains("refuse_marked("),
                "{head} takes a marked disk"
            );
        }
    }

    #[test]
    fn an_unarmed_image_that_ships_carries_the_mark() {
        let programs: [ImageProgram; 2] = [
            ("init", "init", 0, &["table-aws"]),
            ("other", "other", 0, &[]),
        ];
        let marked = mark_unarmed(&programs);
        assert_eq!(marked[0].3, ["table-aws", "unarmed-mark"]);
        assert!(marked[1].3.is_empty());
        let probe: [ImageProgram; 1] = [("init", "init", 0, &["table-probe"])];
        assert_eq!(mark_unarmed(&probe)[0].3, ["table-probe"]);
    }

    #[test]
    fn an_image_of_a_release_is_required_to_arm() {
        let image = Path::new("boot-release-test.img");
        assert!(require(image).is_err());
        record(image);
        assert!(require(image).is_ok());
        reboots(image);
    }
}
