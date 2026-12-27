// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The room of a removed file (#1640): at the prompt of the shell image, a file of most of the
//! free room is written, removed, and the next one written at once, several times over, and the
//! room must come back with nothing asking for it. The file service gives the pages of a removed
//! file back in portions and wakes itself while any wait; `ramfs-room break` takes them out of
//! what wakes it and out of its maintenance, and `df` must then find the room still taken. Taking
//! the wake alone would leave the outcome to whatever else starts a turn of maintenance. A write that finds too little room
//! reclaims what it needs itself (a host test of the service pins that).

use super::*;

const IMAGE: &str = "boot-ramfs-room.img";
const BREAK_IMAGE: &str = "boot-ramfs-room-break.img";

/// Four turns of 8 MiB, of the 12 MiB a user has in the shell image, each written at once after
/// the removal of the one before (`room:` and the statuses of the writes); two seconds after the
/// last removal `df` must show the room that was free before the first write, with nothing asking
/// for it (`back:0`). The baseline is taken before any file is removed: a later one would count
/// pages that still wait as taken, and the check would pass while they stay.
const TURNS: &str = "set -- $(df -k /tmp); a=${11}; r=; for i in 1 2 3 4; do \
     dd if=/dev/zero of=/tmp/big bs=1048576 count=8 2>/dev/null; r=$r$?; rm /tmp/big; done; \
     echo room:$r; sleep 2; set -- $(df -k /tmp); [ ${11} -ge $((a - 64)) ]; echo back:$?";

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
        let mut said = Vec::new();
        for word in ["room:", "back:"] {
            let line = std::cell::RefCell::new(String::new());
            run.expect_line(
                "the statuses of the writes and of the room",
                |l| {
                    let found = l.starts_with(word) && !l.contains('$');
                    if found {
                        line.replace(l.to_string());
                    }
                    found
                },
                DIALOG_STEP,
            )?;
            said.push(line.into_inner());
        }
        Ok::<_, String>(said.join(" "))
    })();
    let outcome = run.stop();
    symbolize::backtrace(&outcome.lines, &kernel.elf);
    let said = said?;
    let whole = said == "room:0000 back:0";
    match (planted, whole) {
        (false, true) => {
            println!(
                "ramfs-room: each file found the room of the one removed before it, and it came back by itself"
            );
            Ok(())
        }
        (true, false) => {
            println!(
                "ramfs-room break: the room did not come back by itself ({said}), and is caught"
            );
            Ok(())
        }
        (false, false) => Err(format!(
            "ramfs-room: the room of removed files was late ({said})"
        )),
        (true, true) => Err("ramfs-room break: the planted fault went unseen".into()),
    }
}
