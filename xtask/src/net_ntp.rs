// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask net-ntp cost`: the time of `clock_gettime` in the shell image with the
//! network on two CPUs (stafeto#1000), the figure before the change of the time page.

use std::time::Duration;

use crate::{
    BOOT_PROFILE, BOOT_TIMEOUT, DIALOG_STEP, SERVICES_STARTED, build_boot_image, busybox_build,
    nano_build, net, probe_kernel, qemu, relibc, symbolize,
};

fn measure() -> Result<(), String> {
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    relibc()?;
    let programs = net::programs();
    let image = build_boot_image(net::IMAGE, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net(&[]));
    cmd.args(["-smp", "2"]);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let talked = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect_line(
            "the lease",
            |l| l.contains("net: lease 10.0.2.15/24"),
            BOOT_TIMEOUT,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        run.expect_seen("net: resolv.conf 10.0.2.3", DIALOG_STEP)?;
        run.send("ntp-watch cost")?;
        run.expect_line(
            "ntp-watch cost",
            |l| l.trim() == "ntp-watch: cost done",
            Duration::from_secs(300),
        )?;
        Ok::<(), String>(())
    })();
    let output = run.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    talked
}

pub fn command(args: &[String]) -> Result<(), String> {
    match args {
        [mode] if mode == "cost" => measure(),
        _ => Err("usage: cargo xtask net-ntp cost".into()),
    }
}
