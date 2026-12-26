// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The jobs of the queues of commands and of the stacks of the other CPUs.

use super::*;

/// `cargo xtask cmd-queue-break`: the kernel tests with a queue of commands
/// whose reader steps over a position that a writer took and did not fill
/// (`break-cmd-skip`) fail the test of the order and no other; the same test
/// passes in every other run of the kernel tests.
pub(crate) fn cmd_queue_break() -> Result<(), String> {
    let a = build(Variant::TestCmdSkip)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image));
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, TEST_TIMEOUT, None, &a.elf)?;
    let r = qemu::parse_report(&o.lines);
    match r.failed.as_slice() {
        [(name, why)] if name == "command_queue_keeps_the_order" => {
            println!("cmd-queue-break: a reader that steps over a position is caught ({why})");
            Ok(())
        }
        [] => Err("the break (a position stepped over) passed the kernel tests".into()),
        other => Err(format!("the break failed other tests: {other:?}")),
    }
}

/// `cargo xtask reclaim-break`: a section of the reclaim of qsbr that frees
/// every retired address space it finds (`break-reclaim-spaces`) fails the
/// test of one space a section and no other.
pub(crate) fn reclaim_break() -> Result<(), String> {
    let a = build(Variant::TestReclaimSpaces)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image));
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, TEST_TIMEOUT, None, &a.elf)?;
    let r = qemu::parse_report(&o.lines);
    match r.failed.as_slice() {
        [(name, why)] if name == "a_section_reclaims_one_address_space" => {
            println!("reclaim-break: a section that frees two spaces is caught ({why})");
            Ok(())
        }
        [] => Err("the break (no limit on the spaces) passed the kernel tests".into()),
        other => Err(format!("the break failed other tests: {other:?}")),
    }
}

/// `cargo xtask fp-switch-break`: the kernel tests with a break that leaves the save and load of the FP
/// registers out of their measurement: its test fails and no other.
pub(crate) fn fp_switch_break() -> Result<(), String> {
    let a = build(Variant::TestFpSwitchSkipped)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image));
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, TEST_TIMEOUT, None, &a.elf)?;
    let r = qemu::parse_report(&o.lines);
    match r.failed.as_slice() {
        [(name, why)] if name == "fp_switch_cost_is_measured" => {
            println!("fp-switch-break: a switch with no save and load is caught ({why})");
            Ok(())
        }
        [] => Err("the break (no save and load) passed the kernel tests".into()),
        other => Err(format!("the break failed other tests: {other:?}")),
    }
}

/// `cargo xtask smp-stacks`, on four CPUs: the stacks of the other CPUs are
/// taken from RAM at boot. CPU 1 recurses until its stack overflows (a kernel
/// built with `cpu1-overflow-probe`): the guard page stops it, and the report
/// names the stack of CPU 1. A kernel that finds no memory for the stack of
/// CPU 3 (`cpu-stack-refused`) says so in one line and goes on with three
/// CPUs. With the guard page mapped (`break-cpu-guard`) the kernel test of the
/// stacks fails and no other.
pub(crate) fn smp_stacks() -> Result<(), String> {
    let a = build(Variant::CpuOverflowProbe)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image));
    cmd.args(["-smp", &SMP_CPUS.to_string()]);
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, BOOT_TIMEOUT, None, &a.elf)?;
    qemu::expect_powered_off(&o)?;
    let nm = stdout_of(
        Command::new(llvm_tool("llvm-nm")?)
            .args(["--defined-only"])
            .arg(&a.elf),
    )?;
    let boot_top = nm
        .lines()
        .find_map(|l| l.strip_suffix(" boot_stack_top"))
        .and_then(|l| l.split_whitespace().next())
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .ok_or("boot_stack_top is not in the ELF file")?;
    // CPU 1's stack is the upper 64 KiB of the first slot of 128 KiB.
    let (bottom, top) = (boot_top + 0x1_0000, boot_top + 0x2_0000);
    let range = format!("(kernel stack {bottom:#x}..{top:#x})");
    let line = o
        .lines
        .iter()
        .find(|l| l.starts_with("kernel stack overflow"))
        .ok_or("no report of a stack overflow")?;
    let sp = line
        .split_once("at SP 0x")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .ok_or_else(|| format!("no SP in: {line}"))?;
    if !line.contains(&range) || !(bottom - 0x1000..bottom + 0x200).contains(&sp) {
        return Err(format!("the overflow is not that of CPU 1 {range}: {line}"));
    }
    println!("smp stacks: the guard page stops the overflow of CPU 1, ok");

    // A read of the guard page with room left on the stack: the report names
    // the CPU whose stack it is.
    let named = "kernel stack overflow: the guard page of CPU 1's stack at";
    for (variant, want) in [
        (Variant::CpuGuardProbe, true),
        (Variant::CpuGuardName, false),
    ] {
        let a = build(variant)?;
        let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image));
        cmd.args(["-smp", &SMP_CPUS.to_string()]);
        cmd.args(qemu::HEADLESS);
        let o = run_until(cmd, BOOT_TIMEOUT, None, &a.elf)?;
        qemu::expect_powered_off(&o)?;
        if o.lines.iter().any(|l| l.starts_with(named)) != want {
            return Err(format!("`{named}` in the report: expected {want}"));
        }
    }
    println!("smp stacks: the guard page of CPU 1 is named, and the break is caught, ok");

    let a = build(Variant::CpuStackRefused)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image));
    cmd.args(["-smp", &SMP_CPUS.to_string()]);
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, BOOT_TIMEOUT, Some(SHELL_CONNECTED), &a.elf)?;
    qemu::expect_stopped_on(&o, SHELL_CONNECTED)?;
    for want in [
        "smp        no memory for the stacks of other CPUs: 1 left out",
        "sgi        3 CPUs, all 6 pairs: ping and pong ok",
    ] {
        if !o.lines.iter().any(|l| l == want) {
            return Err(format!("the boot has no line `{want}`"));
        }
    }
    println!("smp stacks: a CPU with no memory for its stack is left out, ok");

    let a = build(Variant::TestCpuGuard)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image));
    cmd.args(["-smp", &SMP_CPUS.to_string()]);
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, TEST_TIMEOUT, None, &a.elf)?;
    let r = qemu::parse_report(&o.lines);
    match r.failed.as_slice() {
        [(name, why)] if name == "other_cpus_have_stacks_only_when_present" => {
            println!("smp stacks: a mapped guard page is caught ({why})");
            Ok(())
        }
        [] => Err("the break (a mapped guard page) passed the kernel tests".into()),
        other => Err(format!("the break failed other tests: {other:?}")),
    }
}
