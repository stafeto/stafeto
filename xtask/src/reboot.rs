// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask reboot`: the commands `reboot` and `poweroff` of BusyBox (stafeto#1699), on the
//! image of the SSH probe (`boot-ssh-probe.img`) on QEMU. The table of that image has no power
//! service: the process service asks init for the stop. From the root shell on the serial port,
//! `nobody` is refused both commands and a `kill -TERM 1`, root's `kill -0 1` and
//! `kill -HUP 1` do nothing, and nothing stops; `reboot` then stops the services in their
//! waves and resets the machine, which starts again; `poweroff` stops them and ends QEMU.
//!
//! `cargo xtask reboot break` plants a process service that lets any user stop the system
//! (`break-stop-any-user`), which the refused rows must catch.

use std::time::Duration;

use crate::{
    BOOT_PROFILE, BOOT_TIMEOUT, DIALOG_STEP, ImageProgram, SERVICES_STARTED, build_boot_image,
    busybox_build, nano_build, net_ssh, net_tls, probe_kernel, qemu, relibc, symbolize,
};

/// The stop of the system takes a few seconds with no large file to write out, and then comes the start.
const STOP_WITHIN: Duration = Duration::from_secs(120);
const REFUSED: &str = "Operation not permitted";
const RESET: &str = "init: stopping the system (reset)";
const OFF: &str = "init: stopping the system (off)";

fn programs(broken: bool) -> Vec<ImageProgram> {
    let mut programs = net_ssh::programs().to_vec();
    if broken {
        for p in programs
            .iter_mut()
            .filter(|p| p.0 == "posix-process-service")
        {
            let features: Vec<&'static str> =
                p.3.iter().copied().chain(["break-stop-any-user"]).collect();
            p.3 = features.leak();
        }
    }
    programs
}

/// What leaves the system alone: a signal of root's to PID 1 that asks for no stop (0 and
/// SIGHUP succeed), and a SIGTERM of `nobody`'s, which is refused.
fn untouched(run: &mut qemu::Run) -> Result<(), String> {
    for (command, marker, want) in [
        ("kill -0 1; echo rc=$?", "kill0", "rc=0"),
        ("kill -HUP 1; echo rc=$?", "killhup", "rc=0"),
        (
            "su -s /bin/ash nobody -c 'kill -TERM 1' 2>&1; echo rc=$?",
            "killterm",
            "rc=1",
        ),
    ] {
        let said = net_tls::capture(run, command, marker, DIALOG_STEP)?.join("\n");
        let refusal = marker != "killterm" || said.contains(REFUSED);
        if !said.contains(want) || !refusal {
            return Err(format!("{command}: {said:?}"));
        }
    }
    println!("reboot: kill -0 and -HUP of PID 1 do nothing, nobody's -TERM is refused");
    Ok(())
}

/// The refused rows: `nobody` asks for both commands, each with and without -f.
fn refused(run: &mut qemu::Run) -> Result<(), String> {
    for command in ["reboot", "poweroff", "reboot -f", "poweroff -f"] {
        let marker = command.replace(' ', "");
        let said = net_tls::capture(
            run,
            &format!("su -s /bin/ash nobody -c '/bin/{command}' 2>&1; echo rc=$?"),
            &marker,
            DIALOG_STEP,
        )?
        .join("\n");
        // The command's own line: a refusal of `su` would say nothing about it.
        let name = command.split(' ').next().unwrap_or(command);
        // BusyBox prints no text of its own before the error: `reboot: : Operation not permitted`.
        if !said.contains("only root may stop the system")
            || !said.contains(&format!("{name}: : {REFUSED}"))
            || !said.contains("rc=1")
        {
            return Err(format!("{command} by nobody was not refused: {said:?}"));
        }
        println!("reboot: {command} by nobody is refused");
    }
    Ok(())
}

fn prompt(run: &mut qemu::Run) -> Result<(), String> {
    run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
    run.expect("# ", DIALOG_STEP)?;
    run.send("S=ok")?;
    run.expect("# ", DIALOG_STEP).map(drop)
}

fn probe(broken: bool) -> Result<(), String> {
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    relibc()?;
    let programs: &'static [ImageProgram] = programs(broken).leak();
    let kernel = probe_kernel(programs)?;
    net_ssh::run_key()?;
    let image = build_boot_image(net_ssh::IMAGE, programs, BOOT_PROFILE)?;
    let machine = &qemu::VIRT;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net_on(machine, &[]));
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let talked = (|| -> Result<(), String> {
        prompt(&mut run)?;
        refused(&mut run)?;
        untouched(&mut run)?;
        run.send("reboot")?;
        run.expect(RESET, STOP_WITHIN)?;
        run.expect("init: stopped in ", STOP_WITHIN)?;
        prompt(&mut run)?;
        println!("reboot: root's reboot stops the services and the machine starts again");
        run.send("poweroff")?;
        run.expect(OFF, STOP_WITHIN)?;
        run.expect("init: stopped in ", STOP_WITHIN)?;
        println!("reboot: root's poweroff stops the services and the machine");
        Ok(())
    })();
    let output = run.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    talked?;
    if output
        .lines
        .iter()
        .any(|line| line.contains("process fault:") || line.contains("KERNEL PANIC"))
    {
        return Err("the image faulted".into());
    }
    Ok(())
}

pub fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None => probe(false),
        Some("break") => match probe(true) {
            Err(why) if why.contains("was not refused") => {
                println!("reboot break: break-stop-any-user is caught");
                Ok(())
            }
            other => Err(format!("reboot break: not caught: {other:?}")),
        },
        Some(other) => Err(format!("reboot: no argument {other}")),
    }
}
