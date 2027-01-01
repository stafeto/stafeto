// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Every image that holds a program with a use of randomness holds what gives it.

use super::*;

/// The program tables of the images, by name.
fn image_program_tables() -> Vec<(&'static str, &'static [ImageProgram])> {
    let tables: &[(&str, &[ImageProgram])] = &[
        ("blk_probe::PROGRAMS", &crate::blk_probe::PROGRAMS),
        ("data_probe::PROGRAMS", &crate::data_probe::PROGRAMS),
        ("display_probe::PROGRAMS", &crate::display_probe::PROGRAMS),
        ("entropy::PROGRAMS", &crate::entropy::PROGRAMS),
        ("entropy::SEED_PROGRAMS", &crate::entropy::SEED_PROGRAMS),
        (
            "entropy::SEED_BREAK_PROGRAMS",
            &crate::entropy::SEED_BREAK_PROGRAMS,
        ),
        ("entropy::VZ_PROGRAMS", &crate::entropy::VZ_PROGRAMS),
        ("comp_probe::PROGRAMS", &crate::comp_probe::PROGRAMS),
        ("focus_probe::PROGRAMS", &crate::focus_probe::PROGRAMS),
        ("focus_probe::WM_PROGRAMS", &crate::focus_probe::WM_PROGRAMS),
        (
            "focus_probe::WM_STEPS_PROGRAMS",
            &crate::focus_probe::WM_STEPS_PROGRAMS,
        ),
        (
            "focus_probe::STEPS_PROGRAMS",
            &crate::focus_probe::STEPS_PROGRAMS,
        ),
        (
            "comp_probe::STEPS_PROGRAMS",
            &crate::comp_probe::STEPS_PROGRAMS,
        ),
        ("gpu_probe::PROGRAMS", &crate::gpu_probe::PROGRAMS),
        (
            "gpu_probe::STEPS_PROGRAMS",
            &crate::gpu_probe::STEPS_PROGRAMS,
        ),
        ("input_probe::PROGRAMS", &crate::input_probe::PROGRAMS),
        (
            "input_probe::STEPS_PROGRAMS",
            &crate::input_probe::STEPS_PROGRAMS,
        ),
        ("main::BOOT_PROGRAMS", &BOOT_PROGRAMS),
        ("main::VZ_PROGRAMS", &VZ_PROGRAMS),
        ("main::RTBENCH_PROGRAMS", &RTBENCH_PROGRAMS),
        ("main::RTBENCH_POSIX_PROGRAMS", &RTBENCH_POSIX_PROGRAMS),
        (
            "main::RTBENCH_POSIX_VZ_PROGRAMS",
            &RTBENCH_POSIX_VZ_PROGRAMS,
        ),
        ("main::EXT4RO_PROGRAMS", &EXT4RO_PROGRAMS),
        ("main::RAMFS_PROGRAMS", &RAMFS_PROGRAMS),
        ("main::SERVICE_BUDGET_PROGRAMS", &SERVICE_BUDGET_PROGRAMS),
        (
            "main::SERVICE_BUDGET_RAMFS_UNBOUND",
            &SERVICE_BUDGET_RAMFS_UNBOUND,
        ),
        (
            "main::SERVICE_BUDGET_PIPE_UNBOUND",
            &SERVICE_BUDGET_PIPE_UNBOUND,
        ),
        (
            "main::SERVICE_BUDGET_TTY_UNBOUND",
            &SERVICE_BUDGET_TTY_UNBOUND,
        ),
        ("main::POSIX_FILES_PROGRAMS", &POSIX_FILES_PROGRAMS),
        ("main::LOADER_ABORT_PROGRAMS", &LOADER_ABORT_PROGRAMS),
        ("main::IMAGE_GATES_PROGRAMS", &IMAGE_GATES_PROGRAMS),
        ("main::RAMFS_GC_PROGRAMS", &RAMFS_GC_PROGRAMS),
        ("main::RAMFS_CLEANUP_PROGRAMS", &RAMFS_CLEANUP_PROGRAMS),
        ("main::POSIX_ABI_PROGRAMS", &POSIX_ABI_PROGRAMS),
        ("main::POSIX_ORPHAN_PROGRAMS", &POSIX_ORPHAN_PROGRAMS),
        ("main::POSIX_THREAD_PROGRAMS", &POSIX_THREAD_PROGRAMS),
        (
            "main::POSIX_CANCEL_INPUT_PROGRAMS",
            &POSIX_CANCEL_INPUT_PROGRAMS,
        ),
        ("main::VZ_WATCH_PROGRAMS", &VZ_WATCH_PROGRAMS),
        ("main::VZ_EARLY_PROGRAMS", &VZ_EARLY_PROGRAMS),
        ("main::RTBENCH_VZ_PROGRAMS", &RTBENCH_VZ_PROGRAMS),
        (
            "main::POSIX_VZ_CANCEL_INPUT_PROGRAMS",
            &POSIX_VZ_CANCEL_INPUT_PROGRAMS,
        ),
        ("main::POSIX_SHARED_PROGRAMS", &POSIX_SHARED_PROGRAMS),
        ("main::POSIX_TLS_PROGRAMS", &POSIX_TLS_PROGRAMS),
        ("main::POSIX_INPUT_PROGRAMS", &POSIX_INPUT_PROGRAMS),
        ("main::POSIX_VZ_INPUT_PROGRAMS", &POSIX_VZ_INPUT_PROGRAMS),
        ("main::POSIX_TTY_PROGRAMS", &POSIX_TTY_PROGRAMS),
        ("main::POSIX_TTY_STEPS_PROGRAMS", &POSIX_TTY_STEPS_PROGRAMS),
        (
            "main::POSIX_TTY_CONTROL_PROGRAMS",
            &POSIX_TTY_CONTROL_PROGRAMS,
        ),
        ("main::POSIX_TTY_VZ_PROGRAMS", &POSIX_TTY_VZ_PROGRAMS),
        ("main::POSIX_INTERRUPT_PROGRAMS", &POSIX_INTERRUPT_PROGRAMS),
        (
            "main::POSIX_VZ_INTERRUPT_PROGRAMS",
            &POSIX_VZ_INTERRUPT_PROGRAMS,
        ),
        ("main::POSIX_VZ_THREAD_PROGRAMS", &POSIX_VZ_THREAD_PROGRAMS),
        ("main::RELIBC_PROGRAMS", &RELIBC_PROGRAMS),
        ("main::POSIX_PROCS_PROGRAMS", &POSIX_PROCS_PROGRAMS),
        ("main::POSIX_LIFETIMES_PROGRAMS", &POSIX_LIFETIMES_PROGRAMS),
        (
            "main::POSIX_LOCK_LIFECYCLE_PROGRAMS",
            &POSIX_LOCK_LIFECYCLE_PROGRAMS,
        ),
        ("main::POSIX_LOCK_CORE_PROGRAMS", &POSIX_LOCK_CORE_PROGRAMS),
        ("main::POSIX_LOCK_PAGE_PROGRAMS", &POSIX_LOCK_PAGE_PROGRAMS),
        ("main::POSIX_LOCK_FIFO_PROGRAMS", &POSIX_LOCK_FIFO_PROGRAMS),
        ("main::POSIX_LOCK_RING_PROGRAMS", &POSIX_LOCK_RING_PROGRAMS),
        ("main::POSIX_SHARES_PROGRAMS", &POSIX_SHARES_PROGRAMS),
        (
            "main::POSIX_SPAWN_CHURN_PROGRAMS",
            &POSIX_SPAWN_CHURN_PROGRAMS,
        ),
        ("main::POSIX_MATH_PROGRAMS", &POSIX_MATH_PROGRAMS),
        ("main::POSIX_PARK_PROGRAMS", &POSIX_PARK_PROGRAMS),
        ("main::POSIX_GLOB_PROGRAMS", &POSIX_GLOB_PROGRAMS),
        ("main::POSIX_FIFO_PROGRAMS", &POSIX_FIFO_PROGRAMS),
        (
            "main::POSIX_FIFO_STEPS_PROGRAMS",
            &POSIX_FIFO_STEPS_PROGRAMS,
        ),
        ("main::POSIX_SYNC_PROGRAMS", &POSIX_SYNC_PROGRAMS),
        ("main::POSIX_RESOURCES_PROGRAMS", &POSIX_RESOURCES_PROGRAMS),
        ("main::POSIX_MAP_PROGRAMS", &POSIX_MAP_PROGRAMS),
        ("main::POSIX_MAP_BIG_PROGRAMS", &POSIX_MAP_BIG_PROGRAMS),
        ("main::POSIX_SO_PROGRAMS", &POSIX_SO_PROGRAMS),
        ("main::POSIX_SO_STEPS_PROGRAMS", &POSIX_SO_STEPS_PROGRAMS),
        ("main::POSIX_NAMES_PROGRAMS", &POSIX_NAMES_PROGRAMS),
        (
            "main::POSIX_NATIVE_SCOPE_PROGRAMS",
            &POSIX_NATIVE_SCOPE_PROGRAMS,
        ),
        (
            "main::POSIX_VZ_NATIVE_SCOPE_PROGRAMS",
            &POSIX_VZ_NATIVE_SCOPE_PROGRAMS,
        ),
        ("main::POSIX_STEPS_PROGRAMS", &POSIX_STEPS_PROGRAMS),
        (
            "main::POSIX_STEPS_GRID_PROGRAMS",
            &POSIX_STEPS_GRID_PROGRAMS,
        ),
        ("main::RELIBC_THREADS_PROGRAMS", &RELIBC_THREADS_PROGRAMS),
        ("main::BUSYBOX_PROGRAMS", &BUSYBOX_PROGRAMS),
        ("main::ASH_PROGRAMS", &ASH_PROGRAMS),
        ("main::SHELL_SERVICES", &SHELL_SERVICES),
        ("main::SHELL_SERVICES_LAST", &SHELL_SERVICES_LAST),
        ("main::TTY_PROGRAMS", &TTY_PROGRAMS),
        ("main::TTY_STEPS_PROGRAMS", &TTY_STEPS_PROGRAMS),
        ("main::TTY_VZ_PROGRAMS", &TTY_VZ_PROGRAMS),
        ("main::LS_PROGRAMS", &LS_PROGRAMS),
        ("main::TEST_PROGRAMS", &TEST_PROGRAMS),
        ("main::TEST_PLACE_LATE_PROGRAMS", &TEST_PLACE_LATE_PROGRAMS),
        ("main::TEST_TIMER_LOW_PROGRAMS", &TEST_TIMER_LOW_PROGRAMS),
        ("main::SVC_PROGRAMS", &SVC_PROGRAMS),
        ("main::CYCLE_PROGRAMS", &CYCLE_PROGRAMS),
        ("main::CEILING_PROGRAMS", &CEILING_PROGRAMS),
        ("main::END_OFF_PROGRAMS", &END_OFF_PROGRAMS),
        ("main::END_RESET_PROGRAMS", &END_RESET_PROGRAMS),
        ("main::POWER_BUTTON_PROGRAMS", &POWER_BUTTON_PROGRAMS),
        ("posix_fdx::PROGRAMS", &crate::posix_fdx::PROGRAMS),
        ("wl_pair::PROGRAMS", &crate::wl_pair::PROGRAMS),
        ("wl_pair::PROGRAMS_FILE", &crate::wl_pair::PROGRAMS_FILE),
        (
            "posix_fdx::PROGRAMS_STEPS",
            &crate::posix_fdx::PROGRAMS_STEPS,
        ),
        ("main::SOCK_PROGRAMS", &SOCK_PROGRAMS),
        ("main::SOCK_PROGRAMS_STEPS", &SOCK_PROGRAMS_STEPS),
        ("main::IPC_PROGRAMS", &IPC_PROGRAMS),
        ("main::IPC_PROGRAMS_STEPS", &IPC_PROGRAMS_STEPS),
        ("net_probe::PROGRAMS", &crate::net_probe::PROGRAMS),
        ("net_probe::ITS_PROGRAMS", &crate::net_probe::ITS_PROGRAMS),
        ("net_probe::TWO_PROGRAMS", &crate::net_probe::TWO_PROGRAMS),
        (
            "net_probe::TWO_STEPS_PROGRAMS",
            &crate::net_probe::TWO_STEPS_PROGRAMS,
        ),
        (
            "net_probe::STEPS_PROGRAMS",
            &crate::net_probe::STEPS_PROGRAMS,
        ),
        ("pkg_slot::PROGRAMS", &crate::pkg_slot::PROGRAMS),
        ("pkg_slot::BREAK_PROGRAMS", &crate::pkg_slot::BREAK_PROGRAMS),
        ("posix_display::PROGRAMS", &crate::posix_display::PROGRAMS),
        ("data_posix::PROGRAMS", &crate::data_posix::PROGRAMS),
        (
            "layer_names::programs",
            Box::leak(crate::layer_names::plain_programs().into_boxed_slice()),
        ),
        (
            "layer_load::programs",
            Box::leak(crate::layer_load::plain_programs().into_boxed_slice()),
        ),
        (
            "layer_restart::programs",
            Box::leak(crate::layer_restart::plain_programs().into_boxed_slice()),
        ),
        (
            "layer_steps::programs",
            Box::leak(crate::layer_steps::plain_programs().into_boxed_slice()),
        ),
        (
            "layer_posix::programs",
            Box::leak(crate::layer_posix::plain_programs().into_boxed_slice()),
        ),
        (
            "layer_posix::ash_programs",
            Box::leak(crate::layer_posix::plain_ash_programs().into_boxed_slice()),
        ),
        ("posix_window::PROGRAMS", &crate::posix_window::PROGRAMS),
        ("window_so::PROGRAMS", &crate::window_so::PROGRAMS),
        ("window_so::POLL_PROGRAMS", &crate::window_so::POLL_PROGRAMS),
        ("desk::PROGRAMS", &crate::desk::PROGRAMS),
        ("cxx_probe::PROGRAMS", &crate::cxx_probe::PROGRAMS),
        ("gles_pbuffer::PROGRAMS", &crate::gles_pbuffer::PROGRAMS),
        ("deqp::PROGRAMS", &crate::deqp::PROGRAMS),
        ("deqp::PROGRAMS_GLES2", &crate::deqp::PROGRAMS_GLES2),
        ("deqp::PROGRAMS_GLES3", &crate::deqp::PROGRAMS_GLES3),
        ("deqp::PROGRAMS_GLES31", &crate::deqp::PROGRAMS_GLES31),
        ("gles_window::PROGRAMS", &crate::gles_window::PROGRAMS),
        ("gles_probe::PROGRAMS", &crate::gles_probe::PROGRAMS),
        (
            "gles_probe::STEPS_PROGRAMS",
            &crate::gles_probe::STEPS_PROGRAMS,
        ),
        ("wfd::PROGRAMS", &crate::wfd::PROGRAMS),
        ("wfd::STEPS_PROGRAMS", &crate::wfd::STEPS_PROGRAMS),
        ("store_probe::PROGRAMS", &crate::store_probe::PROGRAMS),
        // The images whose lists are built at run time, EC2's among them.
        ("main::shell_programs", shell_programs()),
        ("main::aws_programs", aws_programs()),
        ("net::programs", crate::net::programs()),
        ("net::its_programs", crate::net::its_programs()),
        ("net::vz_programs(one)", crate::net::vz_programs(false)),
        ("net::vz_programs(two)", crate::net::vz_programs(true)),
        (
            "net::vz_steps_programs(one)",
            crate::net::vz_steps_programs(false),
        ),
        (
            "net::vz_steps_programs(two)",
            crate::net::vz_steps_programs(true),
        ),
        ("doom::programs", crate::doom::programs()),
        ("doom::steps_programs", crate::doom::steps_programs()),
        (
            "nginx_probe::steps_programs",
            crate::nginx_probe::steps_programs(),
        ),
    ];
    tables.to_vec()
}

/// "Posix means entropy": an image that starts a program on relibc has the
/// entropy service, since the start of such a program takes its stack
/// canary from it and ends without one.
#[test]
fn an_image_with_a_program_on_relibc_has_the_entropy_service() {
    let tables = image_program_tables();
    let root = root();
    assert!(
        relibc_packages(&root).unwrap().len() > 10,
        "the packages on relibc were not found"
    );
    let lacking: Vec<String> = tables
        .iter()
        .filter_map(|(name, programs)| {
            without_entropy(&root, programs)
                .unwrap()
                .map(|p| format!("{name}: {p}"))
        })
        .collect();
    assert!(lacking.is_empty(), "no entropy service: {lacking:#?}");
}

/// A POSIX process of an init table takes its stack canary from AT_RANDOM,
/// or, where the loader gave none, from a blocking `getrandom`, and ends if
/// it has neither: when the program of the record links relibc (it depends
/// on posix-crt, or its build script names relibc) the record connects to
/// the entropy service. The program's package comes from the program tables
/// of the images; a program that no table names is taken to be on relibc.
#[test]
fn a_posix_process_connects_to_the_entropy_service() {
    use init::table::{ALL_TABLES, aws, pkg};
    let root = root();
    let relibc = relibc_packages(&root).unwrap();
    assert!(relibc.len() > 10, "the packages on relibc were not found");
    let images = image_program_tables();
    let package_of = |program: &str| {
        images
            .iter()
            .flat_map(|(_, programs)| programs.iter())
            .find(|p| p.0 == program)
            .map(|p| p.1)
    };
    let mut lacking = Vec::new();
    let tables = ALL_TABLES.iter().copied().chain([
        aws::TABLE,
        pkg::PKG_SLOT_TABLE,
        pkg::STORE_PROBE_TABLE,
        pkg::INIT_WAIT_TABLE,
    ]);
    for (index, table) in tables.enumerate() {
        for r in table.iter().filter(|r| r.connects.contains(&"posix")) {
            let on_relibc = package_of(r.program)
                .map(|package| relibc.iter().any(|name| name == package))
                .unwrap_or(true);
            if on_relibc && !r.connects.contains(&"entropy") {
                lacking.push(format!("table {index}: {} ({})", r.name, r.program));
            }
        }
    }
    assert!(lacking.is_empty(), "no entropy service: {lacking:#?}");
}

/// The features of the first `nvme-blk` of a list that has any: the disk service of the data
/// volume ships with none. `crash` gives a client the method that ends the service, and each
/// `break-*` feature is a fault built in on purpose for a probe (`break-nvme-identity` makes
/// the check of the volume's identity always pass).
fn nvme_blk_features(programs: &[ImageProgram]) -> Option<&'static [&'static str]> {
    programs
        .iter()
        .find(|p| p.1 == "nvme-blk" && !p.3.is_empty())
        .map(|p| p.3)
}

#[test]
fn no_shipped_image_builds_nvme_blk_with_a_crash_or_a_break_feature() {
    let shipped: [(&str, &[ImageProgram]); 4] = [
        ("aws_programs", aws_programs()),
        ("aws_qemu_programs", aws_qemu_programs()),
        ("shell_programs", shell_programs()),
        ("doom::programs", crate::doom::programs()),
    ];
    for (name, programs) in shipped {
        assert_eq!(nvme_blk_features(programs), None, "{name}");
    }
    for (name, programs) in [
        ("aws_programs", aws_programs()),
        ("aws_qemu_programs", aws_qemu_programs()),
    ] {
        for program in ["nvme-blk", "datafsd", "datakey", "power"] {
            assert!(
                programs.iter().any(|p| p.1 == program),
                "{name} has no {program}"
            );
        }
    }
    // The check sees a build with a fault.
    let crashing = [("nvme-blk", "nvme-blk", 0, &["crash"][..])];
    assert_eq!(nvme_blk_features(&crashing), Some(&["crash"][..]));
    let broken = [("nvme-blk", "nvme-blk", 0, &["break-nvme-identity"][..])];
    assert!(nvme_blk_features(&broken).is_some());
}

/// Whether a feature of a program of a shipped image is built for a probe: `probe-*` hooks (the
/// service ends or changes behaviour on a name), `break-*` faults, `crash` and the `phase-*`
/// roles of a probe.
fn is_probe_feature(feature: &str) -> bool {
    feature.starts_with("probe-")
        || feature.starts_with("break-")
        || feature.starts_with("phase-")
        || feature == "crash"
        || feature == "demand-record"
}

/// The probe features of the programs of a list, as `program feature`.
fn probe_features(programs: &[ImageProgram]) -> Vec<String> {
    programs
        .iter()
        .flat_map(|p| {
            p.3.iter()
                .filter(|f| is_probe_feature(f))
                .map(move |f| format!("{} {f}", p.0))
        })
        .collect()
}

/// `probe-restart` of the layer service and the data file service lets any program end the
/// service by making a name that ends in `.die-after`, and `break-resend-all` of the C library
/// is a fault: no shipped image has a probe, break or crash feature in any program, and
/// `libc.so` (the features of `tools/layer-features.txt`) has none either.
#[test]
fn no_shipped_image_builds_a_program_with_a_probe_break_or_crash_feature() {
    let shipped: [(&str, Vec<ImageProgram>); 8] = [
        ("aws_programs", aws_programs().to_vec()),
        ("aws_qemu_programs", aws_qemu_programs().to_vec()),
        ("shell_programs", shell_programs().to_vec()),
        ("doom::programs", crate::doom::programs().to_vec()),
        ("aws_program_list layered", aws_program_list(true, false)),
        ("aws_program_list plain", aws_program_list(false, false)),
        (
            "aws_qemu_program_list layered",
            aws_qemu_program_list(true, false),
        ),
        (
            "aws_qemu_program_list plain",
            aws_qemu_program_list(false, false),
        ),
    ];
    for (name, programs) in &shipped {
        assert_eq!(probe_features(programs), Vec::<String>::new(), "{name}");
    }
    let libc = std::fs::read_to_string(root().join("tools/layer-features.txt")).unwrap();
    let libc: Vec<&str> = libc.trim().split(',').collect();
    assert!(libc.contains(&"layer"));
    assert!(
        !libc.iter().any(|f| is_probe_feature(f)),
        "libc.so features: {libc:?}"
    );
    // The check sees each kind of feature, for the two services that end on a name and for the
    // C library.
    for (program, feature) in [
        ("layerd", "probe-restart"),
        ("datafsd", "probe-restart"),
        ("datafsd", "probe-pred-check"),
        ("layerd", "break-layerd-epoch"),
        ("layer", "break-layer-check-exit"),
        ("nvme-blk", "crash"),
        ("layer-posix", "phase-restart"),
        ("layer-posix", "break-resend-all"),
        ("layer-posix", "break-restart-eintr"),
        ("layer-posix", "break-restart-no-firm"),
        ("layer-posix", "break-session-description-look"),
    ] {
        let features: &'static [&'static str] = Box::leak(Box::new([feature]));
        let list = [("x", program, 0, features)];
        assert_eq!(probe_features(&list).len(), 1, "{program} {feature}");
    }
}

/// The features of init in a list of programs.
fn init_features(programs: &[ImageProgram]) -> &'static [&'static str] {
    programs
        .iter()
        .find(|p| p.1 == "init")
        .map_or(&[][..], |p| p.3)
}

/// Every image that ships, or that the release has, arms the watchdog: those of the lists
/// below, without a line of their own.
#[test]
fn every_image_that_ships_arms_the_watchdog() {
    let shipped: [(&str, &[ImageProgram]); 7] = [
        ("BOOT_PROGRAMS", &BOOT_PROGRAMS),
        ("aws_programs", aws_programs()),
        ("aws_qemu_programs", aws_qemu_programs()),
        ("aws_vpn::PROGRAMS", &crate::aws::vpn_image::PROGRAMS),
        (
            "base_image::programs",
            crate::base_image::programs(crate::base_image::BASE_IMAGE),
        ),
        (
            "base_image::memory_programs",
            crate::base_image::memory_programs(),
        ),
        ("pi5::shell_net_programs", crate::pi5::shell_net_programs()),
    ];
    for (name, programs) in shipped {
        // An image that ships tells of long spells of overruns alone.
        assert!(
            !init_features(programs).contains(&"probe-overrun-lines"),
            "{name}"
        );
        assert!(
            crate::armed::is_armed(&crate::armed::arm(programs)),
            "{name}: {:?}",
            init_features(programs)
        );
    }
    // The probes of the kernel's end and of the tables arm nothing.
    for features in [
        &["end-panic"][..],
        &["wdog-arm-hang"],
        &["table-never-policy", "never-policy-probe"],
        &["table-svc"],
        &["table-busybox-dialog"],
    ] {
        assert!(!crate::armed::ships(features), "{features:?}");
    }
}

/// The features of init that belong to probes alone: the short silence before a reset, the
/// tables of the probes of the watchdog and each `break-*`.
fn is_probe_feature_of_init(feature: &str) -> bool {
    feature == "never-policy-probe"
        || feature == "table-never-policy"
        || feature == "table-late-connect"
        || feature == "table-watch-slow"
        || feature.starts_with("break-")
}

#[test]
fn no_shipped_image_builds_init_with_a_probe_feature() {
    let shipped: [(&str, &[ImageProgram]); 4] = [
        ("aws_programs", aws_programs()),
        ("aws_qemu_programs", aws_qemu_programs()),
        ("shell_programs", shell_programs()),
        ("doom::programs", crate::doom::programs()),
    ];
    for (name, programs) in shipped {
        let found: Vec<&&str> = init_features(programs)
            .iter()
            .filter(|f| is_probe_feature_of_init(f))
            .collect();
        assert!(found.is_empty(), "{name}: {found:?}");
    }
    // The check sees the probe features.
    let probe = [(
        "init",
        "init",
        0,
        &["table-never-policy", "never-policy-probe"][..],
    )];
    assert_eq!(
        init_features(&probe)
            .iter()
            .filter(|f| is_probe_feature_of_init(f))
            .count(),
        2
    );
    assert!(is_probe_feature_of_init("break-watch-through-connect"));
    assert!(!is_probe_feature_of_init("table-aws"));
}

/// A failing `cargo tree` gives an error.
#[test]
fn the_packages_on_relibc_fail_loudly_when_cargo_tree_does() {
    assert!(relibc_packages(Path::new("/nonexistent-workspace")).is_err());
    let dir = std::env::temp_dir();
    assert!(without_entropy(&dir, &[("hello", "relibc-hello", 0, &[][..])]).is_err());
}

#[test]
fn an_image_without_the_entropy_service_is_refused() {
    let root = root();
    let with = [
        ("init", "init", 0, &[][..]),
        ("hello", "relibc-hello", 0, &[][..]),
        ("entropy", "entropy", 0, &[][..]),
    ];
    assert_eq!(without_entropy(&root, &with), Ok(None));
    let without = &with[..2];
    assert_eq!(without_entropy(&root, without), Ok(Some("relibc-hello")));
    // A program of Rust alone needs none.
    assert_eq!(without_entropy(&root, &with[..1]), Ok(None));
}

#[test]
fn another_screen_is_for_the_commands_made_to_follow_it() {
    use proto_gpu::Mode;
    // The default mode runs every command; another mode only the commands of
    // `SCREEN_AWARE`, which a probe that has 640 by 400 in its lines must not be given.
    for command in [
        "doom-probe",
        "desk-probe",
        "gles-probe",
        "",
        "gpu-probe",
        "comp-probe",
    ] {
        assert_eq!(screen_allowed(command, Mode::DEFAULT), Ok(()), "{command}");
    }
    for command in SCREEN_AWARE {
        assert_eq!(
            screen_allowed(command, Mode::new(1024, 768)),
            Ok(()),
            "{command}"
        );
    }
    let refused = screen_allowed("desk-probe", Mode::new(1024, 768)).unwrap_err();
    assert!(
        refused.contains("default screen of 640x400 only"),
        "{refused}"
    );
    for command in SCREEN_AWARE {
        assert!(refused.contains(command), "{refused}");
    }
    // `--screen` is taken out of the arguments wherever it stands and its value is checked.
    let mut args: Vec<String> = ["frame-probe", "--screen"].map(String::from).to_vec();
    assert!(
        take_screen_option(&mut args)
            .unwrap_err()
            .contains("takes WIDTHxHEIGHT")
    );
}

#[test]
fn the_image_of_a_large_screen_has_the_init_with_the_large_buffers_and_the_files_of_its_image() {
    const PROGRAMS: &[ImageProgram] = &[
        ("init", "init", 0, &["table-gpu"]),
        ("virtio-gpu", "virtio-gpu", 0, &[]),
    ];
    let (name, programs) = large_image("boot-gpu.img", PROGRAMS);
    assert_eq!(name, "boot-gpu-large.img");
    assert_eq!(programs[0].3, ["table-gpu", "screen-large"]);
    assert_eq!(programs[1], PROGRAMS[1]);
    // Once for a name.
    assert!(std::ptr::eq(
        large_image("boot-gpu.img", PROGRAMS).1,
        programs
    ));
    // The files and the packages are those of the image it is made from.
    assert_eq!(rootfs::twin(name), "boot-gpu.img");
    assert_eq!(rootfs::twin("boot-gpu.img"), "boot-gpu.img");
    assert_eq!(
        rootfs::large_name("boot-display.img"),
        "boot-display-large.img"
    );
    // Only a screen above 256 pages asks for it.
    assert_eq!(qemu::SHIPPED_SCREEN_PAGES, 256);
    assert!(proto_gpu::Mode::DEFAULT.pages() <= qemu::SHIPPED_SCREEN_PAGES);
    assert!(qemu::with_screen(
        proto_gpu::Mode::new(800, 600),
        qemu::needs_large_buffers
    ));
    assert!(!qemu::with_screen(
        proto_gpu::Mode::new(480, 480),
        qemu::needs_large_buffers
    ));
}
