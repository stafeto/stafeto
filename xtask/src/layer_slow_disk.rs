// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask layer-slow-disk` (stafeto#1839): the full layered image of EC2 beside a data disk
//! whose controller fails after 16 s at every start (`probe-slow-fail`). The disk service looks
//! for the volume until init ends the search, 120 s on, and everything behind the data file
//! service waits with it. Through all of that no service is taken for silent, the machine does not
//! reset, and the shell comes up.

use crate::net_try::{self, DATA_SERIAL};
use crate::{efi, probe_kernel, qemu};
use std::time::{Duration, Instant};

/// The line of init that ends the search for the data volume.
const SEARCH_ENDS: &str = "broken: not found within 120 s";
/// The line of the boot script before the SSH server.
const SHELL_UP: &str = "dropbear: dropbear -F";
/// What init says when it gives a service up for its silence, and when it resets the machine.
const FORBIDDEN: [&str; 4] = [
    "resetting the system",
    "init: layerd went silent",
    "init: datakey silent",
    "init: datakey is silent",
];
/// The bound of the search, the bring-up under way, the boot and the shell behind it.
const WITHIN: Duration = Duration::from_secs(240);

/// Whether the boot is over: something forbidden was said, or the search ended and the shell is up.
fn over(lines: &[String]) -> bool {
    let has = |what: &str| lines.iter().any(|l| l.contains(what));
    FORBIDDEN.iter().any(|f| has(f)) || (has(SEARCH_ENDS) && has(SHELL_UP))
}

/// What the lines of a boot show, or the first thing that is wrong with them.
fn verdict(lines: &[String]) -> Result<(), String> {
    if let Some(line) = lines
        .iter()
        .find(|l| FORBIDDEN.iter().any(|f| l.contains(f)))
    {
        return Err(format!("init gave a service up while it waited: {line}"));
    }
    let ends = lines.iter().filter(|l| l.contains(SEARCH_ENDS)).count();
    if ends != 1 {
        return Err(format!("the search for the volume ended {ends} times"));
    }
    if !lines.iter().any(|l| l.contains(SHELL_UP)) {
        return Err("the shell did not come up".to_owned());
    }
    Ok(())
}

pub fn run() -> Result<(), String> {
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::net_build()?;
    let mut programs = crate::aws_qemu_program_list(true, false);
    programs
        .iter_mut()
        .find(|p| p.1 == "nvme-blk")
        .ok_or("no program nvme-blk")?
        .3 = &["probe-slow-fail"];
    let mut kernel = probe_kernel(&programs)?;
    kernel.boot_image = net_try::image_with_programs(&programs)?;
    let firmware = efi::firmware()?;
    let loader = efi::build_loader(&[])?;
    let dir = crate::target_dir().join(format!("layer-slow-disk-{}", crate::unique_id()));
    std::fs::create_dir(&dir).map_err(|e| e.to_string())?;
    let (esp, disk) = (dir.join("esp.raw"), dir.join("data.raw"));
    efi::make_disk(&loader, &kernel, &esp)?;
    qemu::store_file(&disk, 64 << 20, true)?;
    let mut cmd = efi::command(&efi::EFI_2G, &firmware, &esp, true, "layer-slow-disk")?;
    net_try::data_drive(&mut cmd, DATA_SERIAL, &disk);
    cmd.args(qemu::net(&[]));
    let began = Instant::now();
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    while began.elapsed() < WITHIN && !over(&run.lines()) {
        std::thread::sleep(Duration::from_millis(250));
    }
    let output = run.stop();
    let _ = std::fs::remove_dir_all(&dir);
    verdict(&output.lines).map_err(|e| format!("layer-slow-disk: {e}"))?;
    println!("layer-slow-disk: the search ends without a volume and the shell comes up: ok");
    Ok(())
}
