// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask lpi-gate`: the limit on the rate of LPIs (spec 9) and its breaks.

use crate::{BOOT_TIMEOUT, Variant, build, kernel_tests, qemu, run_until};

/// The CPUs of the floods of `cargo xtask lpi-gate`.
const LPI_FLOOD_CPUS: usize = 4;

/// The kernel tests on four CPUs of the machine with an ITS: the floods of
/// LPIs run there (ktest::el0::lpi_gate) beside the tests of the gate.
fn lpi_flood() -> Result<(), String> {
    qemu::on_cpus(LPI_FLOOD_CPUS, || {
        kernel_tests(&qemu::VIRT_ITS, Variant::Test).map(drop)
    })
}

/// `cargo xtask lpi-gate`: the floods of LPIs (`lpi_flood`), then each break of
/// the limit on the rate of LPIs: the gate that never closes and the LPIs with
/// no binding left out of the count fail a test of each half of the kernel
/// tests, the fast path of send that forgets the gate fails its test, LPIs
/// at the priority of the lines and a check that finds the mask open make the
/// boot turn MSI off, and the walk of the
/// timers that forgets the end of a closed gate, and the one that keeps it after
/// it came, fail host tests.
pub fn run() -> Result<(), String> {
    lpi_flood()?;
    for (variant, test) in [
        (Variant::TestLpiGateOpen, "lpi_gate_closes_after_a_batch"),
        (Variant::TestLpiGateOpenEl0, "lpi_flood_acked_where_it_goes"),
        (Variant::TestLpiGateBoundOnly, "lpi_gate_counts_unbound"),
        (
            Variant::TestLpiGateBoundOnlyEl0,
            "lpi_flood_with_no_binding",
        ),
        (
            Variant::TestLpiGateHandOffEl0,
            "lpi_gate_survives_a_hand_off",
        ),
    ] {
        let run = qemu::on_cpus(LPI_FLOOD_CPUS, || kernel_tests(&qemu::VIRT_ITS, variant));
        match run {
            Err(why) if why.contains(test) => {
                println!("lpi-gate: the break is caught by {test}: {why}");
            }
            Err(why) => return Err(format!("the break failed another way: {why}")),
            Ok(_) => return Err(format!("the break passed the kernel tests ({test})")),
        }
    }
    let line = "its off: the priority mask does not hold LPIs";
    for (variant, broken) in [
        (Variant::LpiGatePriority, "the priority"),
        (Variant::LpiGateMask, "the mask"),
    ] {
        let a = build(variant)?;
        let mut cmd = qemu::command(&qemu::VIRT_ITS, &a.image, Some(&a.boot_image));
        cmd.args(qemu::HEADLESS);
        let o = run_until(cmd, BOOT_TIMEOUT, Some(line), &a.elf)?;
        qemu::expect_stopped_on(&o, line)?;
        println!("lpi-gate: the break of {broken} is caught at boot");
    }
    for feature in ["break-levels-drop-held", "break-levels-keep-held"] {
        crate::caught::host_break(
            &["-p", "kcore", "--features", feature],
            "timer::tests::a_held_deadline_stays_in_the_nearest_until_it_comes",
            "assertion `left == right` failed",
        )?;
        println!("lpi-gate: {feature} fails the host tests");
    }
    Ok(())
}
