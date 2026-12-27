// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The room of a removed file (#1640): at the prompt of the shell image, a file of most of the
//! free room is written, removed, and the next one written at once, several times over. The file
//! service gives the pages of a removed file back one maintenance step at a time and wakes itself
//! while any wait; `ramfs-room break` takes them out of what wakes it, and a write must then find
//! the room still taken.

use super::*;

const IMAGE: &str = "boot-ramfs-room.img";
const BREAK_IMAGE: &str = "boot-ramfs-room-break.img";

/// Four turns of 8 MiB, of the 12 MiB a user has in the shell image; the line gives the status of
/// each write.
const TURNS: &str = "r=; for i in 1 2 3 4; do dd if=/dev/zero of=/tmp/big bs=1048576 count=8 \
     2>/dev/null; r=$r$?; rm /tmp/big; done; echo room:$r";

pub(crate) fn is_image(name: &str) -> bool {
    name == IMAGE || name == BREAK_IMAGE
}

fn planted_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = shell_programs().to_vec();
        for p in &mut programs {
            if p.1 == "ramfs" {
                p.3 = &["break-ramfs-reclaim-wake"];
            }
        }
        programs
    })
}

pub(crate) fn ramfs_room(planted: bool) -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let (name, programs) = if planted {
        (BREAK_IMAGE, planted_programs())
    } else {
        (IMAGE, shell_programs())
    };
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let said = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send(TURNS)?;
        let said = std::cell::RefCell::new(String::new());
        run.expect_line(
            "the status of the four writes",
            |line| {
                let found = line.starts_with("room:") && line.len() == "room:0000".len();
                if found {
                    said.replace(line.to_string());
                }
                found
            },
            DIALOG_STEP,
        )?;
        Ok::<_, String>(said.into_inner())
    })();
    let outcome = run.stop();
    symbolize::backtrace(&outcome.lines, &kernel.elf);
    let said = said?;
    let whole = said == "room:0000";
    match (planted, whole) {
        (false, true) => {
            println!("ramfs-room: each file found the room of the one removed before it");
            Ok(())
        }
        (true, false) => {
            println!(
                "ramfs-room break: the writes met the room still taken ({said}), and is caught"
            );
            Ok(())
        }
        (false, false) => Err(format!("ramfs-room: a write met a full disk ({said})")),
        (true, true) => Err("ramfs-room break: the planted fault went unseen".into()),
    }
}
