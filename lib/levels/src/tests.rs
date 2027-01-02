// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The table's own consistency and the order of the levels the tree relies on today. The
//! assertions of the order are the pairs whose placement is a reason written in the code (a
//! comment of a table of init or of a service's worker); the map of later changes moves some of
//! them, and each change that moves one says so here.

// The pairs compare the constants of the table with each other on purpose: a test that fails
// names the pair, which a build error of a constant block would not.
#![allow(clippy::assertions_on_constants)]

use super::*;

#[test]
fn rows_are_named_once() {
    for (i, a) in TABLE.iter().enumerate() {
        for b in &TABLE[i + 1..] {
            assert_ne!(a.name, b.name, "the row {:?} is twice", a.name);
        }
    }
}

#[test]
fn a_row_stands_inside_its_ceiling() {
    for r in TABLE {
        assert!(r.level <= r.ceiling, "{}: level above its ceiling", r.name);
        assert!(
            r.other <= r.ceiling,
            "{}: other level above ceiling",
            r.name
        );
        assert!(r.ceiling <= 63, "{}: no level above 63", r.name);
        if let Some(b) = r.budget {
            assert!(b.c_ns <= b.t_ns, "{}: budget over its period", r.name);
            assert!(b.low <= r.ceiling, "{}: low above ceiling", r.name);
        }
        // A thread that is lent levels and has no budget has one base, `level`.
        let has_other = match r.how {
            How::Lent => r.budget.is_some(),
            How::WithBudget | How::LowersForWalks | How::Overdue => true,
            _ => false,
        };
        assert_eq!(r.other != 0, has_other, "{}: other level and way", r.name);
    }
}

#[test]
fn a_service_below_its_budget_works_at_low_or_one() {
    // The request threads that spend their budget fall to SERVICE_LOW, which stands above
    // the POSIX programs, so a service never waits for a program once its budget is gone.
    for r in [&UART, &TTY, &RAMFS, &PIPE, &NVME, &DATAFS, &LAYERD] {
        assert_eq!(r.budget().low, SERVICE_LOW, "{}", r.name);
    }
    assert!(SERVICE_LOW > POSIX_CEILING);
    // The budgets of the network service and the workers fall to 1 and run on idle time.
    for r in [
        &NETD_SWITCH,
        &NETD_STACK0,
        &NETD_STACK1,
        &NETD_SWITCH_VPN,
        &NETD_STACK0_VPN,
        &DATAFS_WORKER,
        &LAYERD_HASHER,
    ] {
        assert_eq!(r.budget().low, 1, "{}", r.name);
    }
}

#[test]
fn the_levels_above_the_programs_have_a_reason() {
    // `free` is the programs' ceiling: a thread of a service with no budget never works above.
    assert_eq!(SERVICE_FREE, POSIX_CEILING);
    // A thread of the layer service with no budget stands with the programs, the hasher below
    // them; with its budget it stands at the floor of the services. Both are lent the level of the
    // request they serve.
    assert_eq!(LAYERD_WORKER.other, ORDINARY);
    assert_eq!(LAYERD_HASHER.other, 1);
    assert!(LAYERD_WORKER.level > POSIX_CEILING);
    assert!(LAYERD_WORKER.level <= LAYERD_WORKER.ceiling);
    // The compositor's thread for prepared images is cut at the programs' ceiling and the
    // compositor stands above it.
    assert_eq!(COMPOSITOR_PREP.ceiling, POSIX_CEILING);
    assert!(COMPOSITOR.level > COMPOSITOR_PREP.ceiling);
    assert!(DESK.ceiling <= POSIX_CEILING);
}

#[test]
fn a_worker_stands_below_the_loop_that_waits_for_it() {
    // The budgeted worker of the data file service is above SERVICE_FREE and SERVICE_LOW
    // (a program that spins on its CPU gives way at each wake-up) and below the loops that wait
    // for its work: the layer service's and its own.
    assert!(DATAFS_WORKER.other > SERVICE_LOW);
    // The loop of the layer service stands at the floor of the services (33), with the worker of
    // the data file service it calls under its budget: the order between the two is the turn of
    // their round robin (stafeto#752).
    assert!(DATAFS_WORKER.other <= LAYERD.level);
    assert!(LAYERD.level < DATAFS.level);
    // Without a budget it stands at the programs' base.
    assert_eq!(DATAFS_WORKER.level, ORDINARY);
    // The worker of the package service stands where the programs stand.
    assert_eq!(PKGD_WORKER.level, ORDINARY);
    assert!(PKGD_WORKER.level < PKGD.level);
}

#[test]
fn a_lent_worker_stays_inside_the_ceiling_of_its_service() {
    for r in [
        &LAYERD_WORKER,
        &LAYERD_HASHER,
        &LAYERD_DATA,
        &LAYERD_CHANGES,
    ] {
        assert_eq!(r.ceiling, LAYERD.ceiling, "{}", r.name);
    }
    assert!(DATAFS_WORKER.ceiling <= DATAFS.ceiling);
    // The package service is lent no higher than a program stands.
    assert!(PKGD_WORKER.ceiling <= PKGD.ceiling && PKGD_WORKER.ceiling <= POSIX_CEILING);
}

#[test]
fn the_threads_of_the_layer_service_stand_at_the_floor() {
    // The loop, the worker and the hasher of the layer service stand at the floor of the services
    // under their budgets, and each can be lent up to the ceiling of the process.
    assert_eq!(LAYERD.level, 33);
    assert_eq!(LAYERD_WORKER.level, LAYERD.level);
    assert_eq!(LAYERD_HASHER.level, LAYERD.level);
    assert_eq!(LAYERD_WORKER.ceiling, LAYERD.ceiling);
    assert_eq!(LAYERD_HASHER.ceiling, LAYERD.ceiling);
    assert!(LAYERD.level > POSIX_CEILING);
    // With no budget the worker shares the CPU with the programs and the hasher takes only what
    // they leave.
    assert_eq!(LAYERD_WORKER.other, ORDINARY);
    assert!(LAYERD_HASHER.other < ORDINARY);
    // The worker falls to `ORDINARY` once spent (round robin with the busiest program, as the pressed worker
    // stood), the hasher to 1: its jobs are hours of hashing that must not compete with programs.
    assert_eq!(LAYERD_WORKER.budget().low, WORKER_LOW);
    assert_eq!(LAYERD_HASHER.budget().low, 1);
    // Both budgets are on CPU 1.
    assert_eq!(LAYERD_WORKER.budget().cpu, 1);
    assert_eq!(LAYERD_HASHER.budget().cpu, 1);
    // The worker takes 0.5 ms of each 10 ms: the hasher's 1.5 ms is three times that.
    assert_eq!(LAYERD_WORKER.budget().c_ns, 500_000);
    assert_eq!(LAYERD_WORKER.budget().t_ns, 10_000_000);
}

#[test]
fn a_driver_stands_above_the_service_it_serves() {
    // The disk service stands above its client, the package service, and above the data
    // file service and the layer service whose workers call it.
    assert!(BLK.level > PKGD.ceiling);
    assert!(BLK.level > DATAFS.level);
    assert_eq!(NVME.level, BLK.level);
    // The random-number driver stands above the entropy service it feeds.
    assert!(RNG.level > ENTROPY.level);
    // The display driver stands above the compositor it draws for, and the input driver
    // above the display.
    assert!(DISPLAY.level > COMPOSITOR.level);
    assert!(INPUT.level > DISPLAY.level);
    // The console has no deadline: it stands under the switch of the network service and the worker
    // of init, above the process service and every client of the console.
    for r in TABLE {
        if r.name != "uart" && r.ceiling > UART.level {
            assert!(
                r.name.starts_with("netd-")
                    || [INIT.name, INIT_WORKER.name].contains(&r.name)
                    || BAND.contains(&r.name),
                "{} stands above the console",
                r.name
            );
        }
    }
    assert!(UART.level > POSIX.level && UART.level > POSIX_CEILING);
    assert!(UART.level < WORKER_MAX && WORKER_MAX < NETD_SWITCH.level);
}

#[test]
fn a_service_stands_no_lower_than_the_ceiling_of_its_clients() {
    // The network service calls the RAM file service (its address settings) and the entropy
    // service (a key, at its start and at each start again) from threads at the level of its stack,
    // 48: the record's `calls_at`, which the services stand at or above. The switch at 58 calls
    // no service.
    assert!(RAMFS.level >= NETD_STACK0.level);
    assert!(ENTROPY.level >= NETD_STACK0.level);
    // The clock is a client of nothing but is the file service's server: no lower than it.
    assert!(CLOCK.level >= RAMFS.level);
    // The terminal stands above the file and pipe services, the process service above the
    // terminal, and the lowered level for the walks of the terminal stands below it.
    assert!(TTY.level > RAMFS.level);
    assert_eq!(RAMFS.level, PIPE.level);
    assert!(POSIX.level > TTY.level);
    assert!(POSIX.other < TTY.level);
}

#[test]
fn the_switch_stands_above_every_service_but_init() {
    // The switch of the network service (period 1 ms) stands above every row with no deadline of
    // its own, in both images: only `init` (63) stands above it.
    for r in TABLE {
        let own = matches!(
            r.name,
            "netd-switch" | "netd-switch-frame" | "netd-switch-vpn" | "netd-stack0" | "netd-stack1"
        ) || r.name.starts_with("netd-stack");
        // The band is above it by its rule (`init::table::check_band`).
        if own || r.name == INIT.name || BAND.contains(&r.name) {
            continue;
        }
        assert!(
            r.ceiling < NETD_SWITCH.level,
            "{}: ceiling {} is not below the switch's {}",
            r.name,
            r.ceiling,
            NETD_SWITCH.level
        );
    }
    assert!(UART.level < NETD_SWITCH.level && INIT.level > NETD_SWITCH.level);
    assert_eq!(NETD_SWITCH_FRAME.level, NETD_SWITCH.level);
    // The stack stands above the services whose workers it waits for, and at the level of the
    // services it calls; its record's ceiling is the switch's level.
    assert!(NETD_STACK0.level > DATAFS.level);
    assert!(NETD_STACK0.level > LAYERD.level);
    assert!(NETD_STACK0.level > NVME.level);
    assert!(NETD_STACK0.level > BLK.level);
    assert_eq!(NETD_STACK0.level, NETD_STACK1.level);
    assert_eq!(NETD_STACK0_FRAME.level, NETD_STACK0.level);
    assert_eq!(NETD_STACK1_FRAME.level, NETD_STACK0.level);
    assert_eq!(NETD_SWITCH_VPN.level, NETD_SWITCH.level);
    assert_eq!(NETD_STACK0_VPN.level, NETD_STACK0.level);
    assert_eq!(NETD_STACK0.ceiling, NETD_SWITCH.level);
    assert!(NETD_SWITCH.level > NETD_STACK0.level);
    // The entropy service stands at the stack's level (a call at start-up counts), its driver one
    // above, and the process service's rejoiner follows the entropy service.
    assert_eq!(ENTROPY.level, NETD_STACK0.level);
    assert_eq!(RNG.level, ENTROPY.level + 1);
    assert_eq!(POSIX_REJOINER.level, ENTROPY.level);
    assert!(POSIX.level > POSIX_REJOINER.level);
}

#[test]
fn the_workers_of_init_stand_below_init() {
    assert!(INIT.level > INIT_WORKER.ceiling);
    // Init's worker works one above its service's ceiling and at most one under the switch of the
    // network service, which no job of init holds back: a record with a higher ceiling (the
    // network service's 58) is served at the cap.
    assert_eq!(WORKER_MAX, NETD_SWITCH.level - 1);
    assert_eq!(WORKER_MAX, 57);
}

#[test]
fn the_services_stand_above_the_programs() {
    for r in [
        &POSIX,
        &TTY,
        &RAMFS,
        &PIPE,
        &CLOCK,
        &BLK,
        &NVME,
        &RNG,
        &ENTROPY,
        &DATAFS,
        &LAYERD,
        &PKGD,
        &COMPOSITOR,
        &DISPLAY,
        &INPUT,
    ] {
        assert!(
            r.level > POSIX_CEILING,
            "{} stands above the programs",
            r.name
        );
    }
    assert!(IDLE.level < POSIX_PROGRAM.level);
}

#[test]
fn the_consumer_share_and_the_wire_reserve_fit_the_switch_budget() {
    for r in [&NETD_SWITCH, &NETD_SWITCH_FRAME, &NETD_SWITCH_VPN] {
        let c = r.budget().c_ns;
        let share = consumer_share_ns(Some(c));
        assert!(
            share + SWITCH_WIRE_RESERVE_NS <= c
                || (share == c / 4 && c < 2 * SWITCH_WIRE_RESERVE_NS),
            "{}: a share of {share} ns and a reserve of {SWITCH_WIRE_RESERVE_NS} ns fit a budget of {c} ns",
            r.name
        );
        assert!(
            share > 0 && share < c,
            "{}: the consumers go, and not all of it",
            r.name
        );
    }
    assert_eq!(consumer_share_ns(Some(400_000)), 250_000);
    assert_eq!(consumer_share_ns(Some(150_000)), 37_500);
    assert_eq!(consumer_share_ns(None), 800_000);
}

/// A thread between the free levels and the programs' ceiling that runs there with no limit takes
/// the CPU from every program below it for as long as it runs: a row with no budget, and a row
/// with one on the levels it has without it (before the bind, with no CPU for the budget, or once
/// the budget is spent). Each such level has its reason here.
#[test]
fn no_level_without_a_budget_stands_among_the_programs_without_a_reason() {
    for r in TABLE {
        if r.how == How::Program {
            continue;
        }
        let unbounded = match (r.budget, r.how) {
            (None, _) => [Some(r.level), None],
            (Some(b), How::Lent) => [Some(r.other), Some(b.low)],
            (Some(b), How::WithBudget) => [Some(r.level), Some(b.low)],
            (Some(b), _) => [Some(b.low), None],
        };
        for base in unbounded.into_iter().flatten() {
            if !(3..=POSIX_CEILING).contains(&base) {
                continue;
            }
            let reason = if base == ORDINARY {
                "the level of the ordinary programs"
            } else if base == SERVICE_FREE {
                "a registrar waits for one call and stands with the highest programs"
            } else if r.name == DESK.name {
                "the manager of the desk sets itself lower and starts its programs below it"
            } else if [WAKE_LATENCY.name, CTL_LOOP.name].contains(&r.name) {
                "a program of the band stays above the programs when its budget is spent"
            } else {
                ""
            };
            assert!(
                !reason.is_empty(),
                "{}: level {base} with no reason",
                r.name
            );
        }
    }
}

/// The rows whose record has its ceiling in the band: the measurement of the wake-ups, and the pin
/// service of the Raspberry Pi 5 with its one thread there, whose main thread init holds at 31, and
/// the control loop that calls it.
const BAND: [&str; 4] = [WAKE_LATENCY.name, GPIO.name, GPIO_BAND.name, CTL_LOOP.name];

/// The band stands above every service, whose threads end at the switch, and below init's.
#[test]
fn the_band_of_the_real_time_programs_has_the_named_rows_alone() {
    for r in TABLE.iter().filter(|r| r.ceiling >= BAND_LOW) {
        assert!(
            r.name == INIT.name || BAND.contains(&r.name),
            "{} stands in the band",
            r.name
        );
    }
    assert_eq!(NETD_SWITCH.ceiling + 1, BAND_LOW);
    assert!(BAND_TOP + 1 < INIT.level);
}

/// The places of the repeating work of the process service stand at SERVICE_LOW, below every
/// service that calls it and above every program (stafeto#1944).
#[test]
fn the_services_stand_above_the_own_places_of_the_process_service() {
    const { assert!(SERVICE_LOW > POSIX_CEILING) };
    for name in [
        "uart", "tty", "ramfs", "pipe", "clock", "nvme", "entropy", "datafs", "layerd",
    ] {
        let row = TABLE
            .iter()
            .find(|r| r.name == name)
            .unwrap_or_else(|| panic!("no row {name}"));
        assert!(row.level > SERVICE_LOW, "{name}");
    }
}
