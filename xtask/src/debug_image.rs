// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The debug image: the image of the SSH server with the program `gdbstub`
//! and the process service built with the feature `debug`, which opens debug
//! sessions. No other image holds either (`keep_to_the_debug_image`).
//!
//! `cargo xtask debug-image` builds it, and `cargo xtask debug-run` boots it in
//! QEMU. SSH takes the public key named with `--key`; the image holds no key of
//! anyone's else. The Raspberry Pi 5 has a debug image of its own, the network
//! image of the board with the same additions (`cargo xtask pi5 --debug`).
//! The image of EC2 gets them with `cargo xtask aws image --debugger`: its
//! init carries a mark, and no release takes a disk that holds it.

use std::path::{Path, PathBuf};

use crate::qemu::{self, Forward, Proto};
use crate::{BOOT_PROFILE, ImageProgram, write_boot_image};

/// The port of this machine that `debug-run` forwards to the guest's SSH.
const SSH_PORT: u16 = 2222;
const USAGE: &str = "debug-image [--key FILE] | debug-run [--key FILE] [--ssh PORT] \
                     [--serial PORT]";

#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    key: Option<PathBuf>,
    ssh: Option<u16>,
    serial: Option<u16>,
}

fn options(args: &[String], run: bool) -> Result<Options, String> {
    let mut options = Options::default();
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let value = words.next().ok_or(USAGE)?;
        let port = || value.parse().map_err(|_| format!("no port: {value:?}"));
        match word.as_str() {
            "--key" => options.key = Some(value.into()),
            "--ssh" if run => options.ssh = Some(port()?),
            "--serial" if run => options.serial = Some(port()?),
            _ => return Err(USAGE.to_owned()),
        }
    }
    Ok(options)
}

/// The line of a public key file, as the boot script of the image writes it.
pub fn key_line(text: &str) -> Result<String, String> {
    let line = text.trim();
    let kind = line.split(' ').next().unwrap_or_default();
    if !kind.starts_with("ssh-") || line.contains(['\n', '\'']) {
        return Err("not the line of a public key of SSH".to_owned());
    }
    Ok(line.to_owned())
}

/// Builds the image with `key` for SSH, when one is given.
fn build(key: Option<&Path>) -> Result<PathBuf, String> {
    crate::local_relibc::refuse()?;
    match key {
        Some(file) => {
            let text =
                std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
            crate::net_ssh::set_key(key_line(&text)?)?;
        }
        None => println!("no --key: SSH of this image lets nobody in, the console does"),
    }
    // A fresh checkout has none of the parts of the image yet.
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::net_build()?;
    crate::relibc()?;
    write_boot_image(IMAGE, programs(), BOOT_PROFILE)
}

/// `cargo xtask debug-run`: the debug image in QEMU with SSH on a port of
/// this machine. The console is this terminal (Ctrl-A X quits), or with
/// `--serial` a port of TCP, as the serial line of a device.
pub fn run(args: &[String]) -> Result<(), String> {
    let options = options(args, true)?;
    let kernel = crate::probe_kernel(programs())?;
    let image = build(options.key.as_deref())?;
    let machine = &qemu::VIRT;
    let ssh = options.ssh.unwrap_or(SSH_PORT);
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::net_on(
        machine,
        &[Forward {
            proto: Proto::Tcp,
            host: ssh,
            guest: 22,
        }],
    ));
    println!("SSH of the guest: ssh -p {ssh} user@127.0.0.1");
    match options.serial {
        Some(port) => {
            println!("serial line of the guest: 127.0.0.1:{port}; it boots when you connect");
            cmd.args(["-display", "none", "-monitor", "none", "-serial"]);
            cmd.arg(format!("tcp:127.0.0.1:{port},server=on,wait=on"));
        }
        None => {
            cmd.arg("-nographic");
        }
    }
    let status = cmd.status().map_err(|e| format!("{cmd:?}: {e}"))?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| format!("QEMU ended with {status}"))
}

/// The name of the image.
pub const IMAGE: &str = "boot-debug.img";
/// The program of the image that no other image has.
pub const PROGRAM: &str = "gdbstub";
/// The program the probe debugs.
pub const TARGET: &str = "debug-target";

/// The programs of the image: those of the SSH server, the process service
/// with `debug`, and `gdbstub`, which goes into the image as its file alone.
pub fn programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| with_debugger(crate::net_ssh::programs()))
}

/// The debug image of the Raspberry Pi 5 (`cargo xtask pi5 --debug`).
pub const PI5_IMAGE: &str = "boot-pi5-debug.img";

/// The programs of that image: those of the board's network image with the
/// same additions.
pub fn pi5_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| with_debugger(crate::pi5::shell_net_programs()))
}

/// Set by `aws image --debugger` before anything is built.
pub const EC2_ENV: &str = "STAFETO_DEBUGGER";

/// The bytes only an init built with the feature `debugger-mark` carries
/// (`init::table::DEBUGGER_MARK`).
pub const MARK: &[u8] = b"stafeto-debug-gdbstub";

pub fn ec2_requested() -> bool {
    std::env::var(EC2_ENV).as_deref() == Ok("1")
}

/// The programs of the image of EC2 with the debugger.
pub fn ec2(programs: &[ImageProgram]) -> Vec<ImageProgram> {
    crate::armed::with_init_feature(&with_debugger(programs), "debugger-mark")
}

fn with_debugger(programs: &[ImageProgram]) -> Vec<ImageProgram> {
    let mut programs = programs.to_vec();
    for program in &mut programs {
        if program.1 == "posix-process-service" && !program.3.contains(&"debug") {
            let mut features = program.3.to_vec();
            features.push("debug");
            program.3 = Box::leak(features.into_boxed_slice());
        }
    }
    programs.push((PROGRAM, PROGRAM, 0, &[]));
    programs.push((TARGET, TARGET, 0, &[]));
    programs
}

/// Fails when an image other than the debug image would hold `gdbstub`, the
/// program of the probe or the process service with `debug`. Every boot image
/// is written by `write_shared_boot_image`, which asks here first, so that a
/// new image is asked too.
pub fn keep_to_the_debug_image(name: &str, programs: &[ImageProgram]) -> Result<(), String> {
    if name == IMAGE || name == PI5_IMAGE || (name == "boot-aws.img" && ec2_requested()) {
        return Ok(());
    }
    for (_, package, _, features) in programs {
        let debugger = *package == PROGRAM || *package == TARGET;
        if debugger || (*package == "posix-process-service" && features.contains(&"debug")) {
            return Err(format!(
                "the image {name} holds {package} of the debugger, which {IMAGE} alone may"
            ));
        }
    }
    Ok(())
}

pub fn command(args: &[String]) -> Result<(), String> {
    let image = build(options(args, false)?.key.as_deref())?;
    println!("image: {}", image.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_words_of_the_two_commands() {
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
        let run = options(&words("--key k.pub --ssh 23 --serial 4000"), true).unwrap();
        assert_eq!(run.key, Some("k.pub".into()));
        assert_eq!((run.ssh, run.serial), (Some(23), Some(4000)));
        assert!(options(&words("--ssh 23"), false).is_err());
        assert!(options(&words("--key"), true).is_err());
        assert_eq!(
            key_line("ssh-ed25519 AAAA me@host\n").as_deref(),
            Ok("ssh-ed25519 AAAA me@host")
        );
        assert!(key_line("ssh-ed25519 AAAA 'me'").is_err());
        assert!(key_line("no public key").is_err());
    }

    /// The writer of boot images itself, asked for the programs of the debug
    /// image under another name: it refuses before it builds anything.
    #[test]
    fn no_other_image_is_written_with_the_debugger() {
        let service = |features: &'static [&'static str]| {
            let package = "posix-process-service";
            [
                ("entropy", "entropy", 0, &[][..]),
                (package, package, 0, features),
            ]
        };
        let program = [
            ("entropy", "entropy", 0, &[][..]),
            (PROGRAM, PROGRAM, 0, &[][..]),
        ];
        let target = [
            ("entropy", "entropy", 0, &[][..]),
            (TARGET, TARGET, 0, &[][..]),
        ];
        for held in [&service(&["debug"])[..], &program, &target, programs()] {
            let written = crate::write_shared_boot_image(
                "boot-base.img",
                held,
                BOOT_PROFILE,
                &[],
                Vec::new(),
            );
            let refused = written.unwrap_err();
            assert!(refused.contains("of the debugger"), "{refused}");
        }
        assert_eq!(
            keep_to_the_debug_image("boot-base.img", &service(&[])),
            Ok(())
        );
        assert_eq!(keep_to_the_debug_image(IMAGE, programs()), Ok(()));
        assert_eq!(keep_to_the_debug_image(PI5_IMAGE, pi5_programs()), Ok(()));
        // The image of EC2 takes it where it was asked for, under its mark.
        let asked = ec2(crate::aws_programs());
        let init = asked.iter().find(|p| p.1 == "init").unwrap();
        assert!(init.3.contains(&"debugger-mark"), "{:?}", init.3);
        assert!(keep_to_the_debug_image("boot-aws.img", &asked).is_err());
        // The release's image of the board takes none of it.
        let release = crate::pi5::SHELL_NET_IMAGE;
        assert!(keep_to_the_debug_image(release, pi5_programs()).is_err());
        let files = |name: &str| crate::rootfs::files_of(name);
        let paths = |name: &str| files(name).iter().map(|f| f.path).collect::<Vec<_>>();
        for path in ["/bin/gdbstub", "/bin/debug-target", "/etc/wdog-limit"] {
            assert!(paths(PI5_IMAGE).contains(&path), "{path}");
            assert!(!paths(release).contains(&path), "{path}");
        }
        let layered = crate::rootfs::layered(PI5_IMAGE).unwrap().system;
        assert!(layered.iter().any(|f| f.path == "/bin/gdbstub"));
        // What the debug image is written from.
        let system = crate::rootfs::layered(IMAGE).unwrap().system;
        assert!(system.iter().any(|f| f.path == "/bin/gdbstub"));
    }
}
