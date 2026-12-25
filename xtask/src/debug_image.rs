// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The debug image: the image of the SSH server with the program `gdbstub`
//! and the process service built with the feature `debug`, which opens debug
//! sessions. No released image holds either (the test below).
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

pub fn command() -> Result<(), String> {
    crate::local_relibc::refuse()?;
    let image = write_boot_image(IMAGE, programs(), BOOT_PROFILE)?;
    println!("image: {}", image.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What of the debugger a list of programs holds.
    fn debugger(programs: &[ImageProgram]) -> Vec<String> {
        let mut found = Vec::new();
        for (name, package, _, features) in programs {
            if *package == PROGRAM || *package == TARGET {
                found.push(format!("{name}: the program"));
            }
            if *package == "posix-process-service" && features.contains(&"debug") {
                found.push(format!("{name}: debug"));
            }
        }
        found
    }

    #[test]
    fn no_released_image_holds_gdbstub_or_opens_debug_sessions() {
        use crate::base_image::{BASE_IMAGE, FULL_IMAGE};
        let released: [(&str, Vec<ImageProgram>); 13] = [
            ("BOOT_PROGRAMS", crate::BOOT_PROGRAMS.to_vec()),
            ("aws layered", crate::aws_program_list(true, false)),
            ("aws layered timed", crate::aws_program_list(true, true)),
            ("aws plain", crate::aws_program_list(false, false)),
            (
                "aws qemu layered",
                crate::aws_qemu_program_list(true, false),
            ),
            ("aws qemu plain", crate::aws_qemu_program_list(false, false)),
            ("aws vpn", crate::aws::vpn_image::PROGRAMS.to_vec()),
            ("base", crate::base_image::programs(BASE_IMAGE).to_vec()),
            ("full", crate::base_image::programs(FULL_IMAGE).to_vec()),
            ("memory", crate::base_image::memory_programs().to_vec()),
            ("shell", crate::shell_programs().to_vec()),
            ("pi5", crate::pi5::programs().to_vec()),
            ("pi5 shell net", crate::pi5::shell_net_programs().to_vec()),
        ];
        for (name, programs) in &released {
            assert_eq!(debugger(programs), Vec::<String>::new(), "{name}");
            let files = |image| crate::rootfs::files_of(image);
            for image in [
                BASE_IMAGE,
                FULL_IMAGE,
                "boot-aws.img",
                crate::net_ssh::IMAGE,
            ] {
                assert!(
                    files(image).iter().all(|f| f.path != "/bin/gdbstub"),
                    "{image}"
                );
            }
        }
        // The check sees both, in the image that has them.
        assert_eq!(debugger(programs()).len(), 3, "{:?}", debugger(programs()));
        // What the image is written from.
        let system = crate::rootfs::layered(IMAGE).unwrap().system;
        assert!(system.iter().any(|f| f.path == "/bin/gdbstub"));
    }
}
