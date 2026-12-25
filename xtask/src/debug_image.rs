// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The debug image: the image of the SSH server with the program `gdbstub`
//! and the process service built with the feature `debug`, which opens debug
//! sessions. No other image holds either (`keep_to_the_debug_image`).
//!
//! `cargo xtask debug-image` builds it.

use crate::{BOOT_PROFILE, ImageProgram, write_boot_image};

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
    LIST.get_or_init(|| {
        let mut programs = crate::net_ssh::programs().to_vec();
        for program in &mut programs {
            if program.1 == "posix-process-service" {
                program.3 = &["debug"];
            }
        }
        programs.push((PROGRAM, PROGRAM, 0, &[]));
        programs.push((TARGET, TARGET, 0, &[]));
        programs
    })
}

/// Fails when an image other than the debug image would hold `gdbstub`, the
/// program of the probe or the process service with `debug`. Every boot image
/// is written by `write_shared_boot_image`, which asks here first, so that a
/// new image is asked too.
pub fn keep_to_the_debug_image(name: &str, programs: &[ImageProgram]) -> Result<(), String> {
    if name == IMAGE {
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

pub fn command() -> Result<(), String> {
    crate::local_relibc::refuse()?;
    let image = write_boot_image(IMAGE, programs(), BOOT_PROFILE)?;
    println!("image: {}", image.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // What the debug image is written from.
        let system = crate::rootfs::layered(IMAGE).unwrap().system;
        assert!(system.iter().any(|f| f.path == "/bin/gdbstub"));
    }
}
