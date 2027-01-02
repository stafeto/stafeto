// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask debug-breaks`: the deliberate breaks of the debug session.

use crate::{Variant, cargo, kernel_tests, qemu};

/// The breaks of the debug session: the features of the build, the name of
/// the build, the kernel test that fails and the CPUs it needs.
pub(crate) const DEBUG_BREAKS: [(&str, &str, &str, usize); 34] = [
    (
        "ktest,break-debug-no-right",
        "stafeto-ktest-debug-no-right",
        "debug_calls_check_their_arguments",
        1,
    ),
    (
        "ktest,break-debug-no-wait",
        "stafeto-ktest-debug-no-wait",
        "debug_stop_waits_for_the_mask_alone",
        4,
    ),
    (
        "ktest,break-debug-keep-gate",
        "stafeto-ktest-debug-keep-gate",
        "debug_close_lets_the_process_go",
        1,
    ),
    (
        "ktest,break-debug-one-bit",
        "stafeto-ktest-debug-one-bit",
        "debug_and_suspension_lift_in_either_order",
        1,
    ),
    (
        "ktest,break-debug-pass-lost",
        "stafeto-ktest-debug-pass-lost",
        "debug_faults_give_events_and_pass_exactly_once",
        1,
    ),
    (
        "ktest,break-debug-pass-sticky",
        "stafeto-ktest-debug-pass-sticky",
        "debug_faults_give_events_and_pass_exactly_once",
        1,
    ),
    (
        "ktest,break-debug-only-parked",
        "stafeto-ktest-debug-only-parked",
        "debug_gate_stops_and_lets_one_thread_run",
        1,
    ),
    (
        "ktest,break-debug-only-ending",
        "stafeto-ktest-debug-only-ending",
        "debug_gate_stops_and_lets_one_thread_run",
        1,
    ),
    (
        "ktest,break-debug-kick-all",
        "stafeto-ktest-debug-kick-all",
        "debug_stop_waits_for_the_mask_alone",
        4,
    ),
    (
        "ktest,break-debug-wait-all",
        "stafeto-ktest-debug-wait-all",
        "debug_stop_waits_for_the_mask_alone",
        4,
    ),
    (
        "ktest,break-debug-raise-lets-go",
        "stafeto-ktest-debug-raise-lets-go",
        "debug_a_stopped_service_stays_stopped_as_its_client_is_replenished",
        1,
    ),
    (
        "ktest,break-debug-regs-running",
        "stafeto-ktest-debug-regs-running",
        "debug_registers_of_a_thread",
        1,
    ),
    (
        "ktest,break-debug-regs-waiting",
        "stafeto-ktest-debug-regs-waiting",
        "debug_registers_of_a_waiting_thread",
        1,
    ),
    (
        "ktest,break-debug-close-keeps",
        "stafeto-ktest-debug-close-keeps",
        "debug_close_gives_the_pages_back_before_the_gate",
        1,
    ),
    (
        "ktest,break-debug-gate-first",
        "stafeto-ktest-debug-gate-first",
        "debug_close_gives_the_pages_back_before_the_gate",
        1,
    ),
    (
        "ktest,break-debug-stale-delivered",
        "stafeto-ktest-debug-stale-delivered",
        "debug_close_gives_the_pages_back_before_the_gate",
        1,
    ),
    (
        "ktest,break-debug-patch-unmap",
        "stafeto-ktest-debug-patch-unmap",
        "debug_patch_shows_a_copy_to_one_process",
        1,
    ),
    (
        "ktest,break-debug-shared-page",
        "stafeto-ktest-debug-shared-page",
        "debug_patch_shows_a_copy_to_one_process",
        1,
    ),
    (
        "ktest,break-debug-pass-copy",
        "stafeto-ktest-debug-pass-copy",
        "debug_patch_shows_a_copy_to_one_process",
        1,
    ),
    (
        "ktest,break-debug-no-icache",
        "stafeto-ktest-debug-no-icache",
        "debug_patch_shows_a_copy_to_one_process",
        1,
    ),
    (
        "ktest,break-debug-read-commits",
        "stafeto-ktest-debug-read-commits",
        "debug_memory_writes_a_lazy_page_at_the_cost_of_the_program",
        1,
    ),
    (
        "ktest,break-debug-stale-wild",
        "stafeto-ktest-debug-stale-wild",
        "debug_close_gives_the_pages_back_before_the_gate",
        1,
    ),
    (
        "ktest,break-debug-own",
        "stafeto-ktest-debug-own",
        "debug_memory_follows_the_table",
        1,
    ),
    (
        "ktest,break-debug-write-busy",
        "stafeto-ktest-debug-write-busy",
        "debug_memory_follows_the_table",
        1,
    ),
    (
        "ktest,break-debug-device",
        "stafeto-ktest-debug-device",
        "debug_memory_follows_the_table",
        1,
    ),
    (
        "ktest,break-debug-icache-under-obj",
        "stafeto-ktest-debug-icache-under-obj",
        "debug_patch_makes_code_coherent_outside_obj",
        1,
    ),
    (
        "ktest,break-debug-patch-unchecked",
        "stafeto-ktest-debug-patch-unchecked",
        "debug_patch_makes_code_coherent_outside_obj",
        1,
    ),
    (
        "ktest,break-debug-pass-own-brk",
        "stafeto-ktest-debug-pass-own-brk",
        "debug_patch_shows_a_copy_to_one_process",
        1,
    ),
    (
        "ktest,break-debug-nomemory",
        "stafeto-ktest-debug-nomemory",
        "debug_memory_writes_a_lazy_page_at_the_cost_of_the_program",
        1,
    ),
    (
        "ktest,break-debug-no-poll",
        "stafeto-ktest-debug-no-poll",
        "debug_memory_lets_an_interrupt_in_between_its_sections",
        1,
    ),
    (
        "ktest,break-debug-place-trusted",
        "stafeto-ktest-debug-place-trusted",
        "debug_memory_refuses_a_lazy_write_that_changed_in_between",
        1,
    ),
    (
        "ktest,break-fifo-ordinary",
        "stafeto-ktest-fifo-ordinary",
        "fifo_is_refused_at_the_ordinary_ceiling",
        1,
    ),
    // The rings a section owes go out after it: the waits of STOP and the
    // retired objects behind them.
    (
        "ktest,el0-half,break-ring-owed-all",
        "stafeto-ktest-ring-owed-all",
        "a_retire_in_a_section_reaches_a_cpu_that_runs_a_program",
        4,
    ),
    (
        "ktest,el0-half,break-ring-owed-set",
        "stafeto-ktest-ring-owed-set",
        "a_wait_in_a_section_reaches_a_cpu_that_runs_a_program",
        4,
    ),
];

/// `cargo xtask debug-breaks`: each break of the debug session fails the
/// kernel test that names it, and the break of the wait of STOP, a decision of
/// kcore, fails the host test of the order of two STOPs.
/// The units of a run of `ci`: the breaks in their order, this many to a
/// unit, and the break of `kcore` in the last one.
pub(crate) const PARTS: usize = 7;
const PER_PART: usize = 5;
const _: () = assert!(DEBUG_BREAKS.len() <= PARTS * PER_PART);

/// `cargo xtask debug-breaks [part]`: every break, or those of the unit
/// `part`, counted from 1.
pub(crate) fn run(part: Option<&str>) -> Result<(), String> {
    let parts = match part.map(str::parse::<usize>) {
        None => 0..PARTS,
        Some(Ok(n)) if (1..=PARTS).contains(&n) => n - 1..n,
        Some(_) => return Err(format!("usage: cargo xtask debug-breaks [1..{PARTS}]")),
    };
    parts.into_iter().try_for_each(unit)
}

/// The breaks of unit `part`, counted from 0.
fn unit(part: usize) -> Result<(), String> {
    for (i, (features, _, test, cpus)) in DEBUG_BREAKS
        .into_iter()
        .enumerate()
        .skip(part * PER_PART)
        .take(PER_PART)
    {
        let variant = Variant::TestDebug(i as u8);
        match qemu::on_cpus(cpus, || kernel_tests(&qemu::VIRT, variant)) {
            Err(why) if why.contains(test) => {
                println!("debug-breaks: {features} is caught by {test}");
            }
            Err(why) => return Err(format!("{features} failed another way: {why}")),
            Ok(_) => return Err(format!("{features} passed the kernel tests ({test})")),
        }
    }
    if part + 1 != PARTS {
        return Ok(());
    }
    let test = "a_stop_never_takes_the_epoch_of_one_wait_with_the_limit_of_another";
    let out = cargo()
        .args(["test", "-p", "kcore", "--lib", "--features"])
        .args(["break-debug-torn-wait", test])
        .output()
        .map_err(|e| format!("cargo test: {e}"))?;
    let said = String::from_utf8_lossy(&out.stdout);
    if out.status.success() || !said.contains("the pair of one wait") {
        return Err(format!("break-debug-torn-wait is not caught by {test}"));
    }
    println!("debug-breaks: break-debug-torn-wait is caught by {test}");
    Ok(())
}
